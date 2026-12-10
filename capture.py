"""
capture.py  (Member A)

Sniffs this laptop's traffic with Scapy, maps each packet to the process that
owns the connection (psutil), aggregates packets into flow rows every `window`
seconds and writes them through store.insert_flows(). DNS answers go to
store.set_domain().

Run standalone (needs admin / root, and Npcap on Windows):
    python capture.py
If store.py is not available yet, the flow rows are printed instead.
"""
import socket
import threading
import time
from collections import defaultdict

import psutil
from scapy.all import sniff, conf, IP, IPv6, TCP, UDP, DNS

try:
    import store  # Member C's module
except ImportError:  # not pulled yet: fall back to printing
    store = None

conf.sniff_promisc = False  # we only need this laptop's own traffic

CACHE_TTL = 30  # seconds to remember a (proto, port) -> pid mapping

_lock = threading.Lock()
_stop = threading.Event()
_conn_cache = {}   # (proto, local_port) -> (pid, last_seen)
_pid_names = {}    # pid -> process name
_local_ips = set()


def _new_counter():
    return {"bytes_up": 0, "bytes_down": 0, "packets": 0}


_window = defaultdict(_new_counter)  # (proto, local_port, dst_ip, dst_port) -> counters


# ---------------------------------------------------------------- process mapping
def _name_of(pid):
    if pid not in _pid_names:
        try:
            _pid_names[pid] = psutil.Process(pid).name()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            _pid_names[pid] = "unknown"
    return _pid_names[pid]


def get_process_for_port(local_port, proto):
    """Return (pid, process_name) for a local port, or (0, "unknown")."""
    hit = _conn_cache.get((proto, local_port))
    if not hit:
        return 0, "unknown"
    return hit[0], _name_of(hit[0])


def _refresh_local_ips():
    global _local_ips
    ips = set()
    for addrs in psutil.net_if_addrs().values():
        for a in addrs:
            if a.family in (socket.AF_INET, socket.AF_INET6):
                ips.add(a.address.split("%")[0])
    _local_ips = ips


def _refresher():
    """Rebuilds the port -> pid cache every second (short connections can still be missed)."""
    n = 0
    while not _stop.is_set():
        now = time.time()
        try:
            for c in psutil.net_connections(kind="inet"):
                if c.laddr and c.pid:
                    proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
                    _conn_cache[(proto, c.laddr.port)] = (c.pid, now)
        except psutil.AccessDenied:
            pass  # run as admin/root for full visibility
        for k in [k for k, v in _conn_cache.items() if now - v[1] > CACHE_TTL]:
            _conn_cache.pop(k, None)
        n += 1
        if n % 60 == 0:
            _refresh_local_ips()
        _stop.wait(0.5)


# ---------------------------------------------------------------- packet handling
def handle_dns(pkt):
    """Store the queried domain for every A/AAAA answer in a DNS response."""
    try:
        dns = pkt[DNS]
        if dns.qr != 1 or not dns.ancount or store is None:
            return
        domain = dns.qd.qname.decode().rstrip(".")
        for i in range(dns.ancount):
            rr = dns.an[i]
            if rr.type in (1, 28):  # A, AAAA
                store.set_domain(str(rr.rdata), domain)
    except Exception:
        pass  # malformed or unusual DNS packet: ignore


def _on_packet(pkt):
    if pkt.haslayer(DNS):
        handle_dns(pkt)

    ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
    if ip is None:
        return
    if pkt.haslayer(TCP):
        proto, l4 = "TCP", pkt[TCP]
    elif pkt.haslayer(UDP):
        proto, l4 = "UDP", pkt[UDP]
    else:
        return

    if ip.src in _local_ips:
        direction, local_port, remote_ip, remote_port = "up", l4.sport, ip.dst, l4.dport
    elif ip.dst in _local_ips:
        direction, local_port, remote_ip, remote_port = "down", l4.dport, ip.src, l4.sport
    else:
        return
    if remote_ip.startswith("127.") or remote_ip == "::1":
        return  # skip loopback

    key = (proto, local_port, remote_ip, remote_port)  # the app is resolved at flush time
    with _lock:
        agg = _window[key]
        agg["bytes_up" if direction == "up" else "bytes_down"] += len(pkt)
        agg["packets"] += 1


# ---------------------------------------------------------------- flushing
def _emit(rows):
    if store is not None:
        store.insert_flows(rows)
    else:
        for r in rows:
            print(r)


def _flush(window):
    global _window
    with _lock:
        data, _window = _window, defaultdict(_new_counter)
    if not data:
        return
    window_start = float(int(time.time() // window * window) - window)
    # Resolve the app now (not per packet): the port cache has had time to catch up,
    # so fewer connections end up as "unknown".
    merged = {}
    for (proto, local_port, dst_ip, dst_port), c in data.items():
        pid, name = get_process_for_port(local_port, proto)
        agg = merged.setdefault((pid, name, proto, dst_ip, dst_port), _new_counter())
        for k in agg:
            agg[k] += c[k]
    rows = [
        {
            "window_start": window_start,
            "pid": pid,
            "process": name,
            "proto": proto,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "bytes_up": c["bytes_up"],
            "bytes_down": c["bytes_down"],
            "packets": c["packets"],
        }
        for (pid, name, proto, dst_ip, dst_port), c in merged.items()
    ]
    _emit(rows)


def _flusher(window):
    while not _stop.wait(window):
        _flush(window)


def _sniffer(iface):
    try:
        sniff(prn=_on_packet, store=False, iface=iface, stop_filter=lambda p: _stop.is_set())
    except (PermissionError, OSError) as e:
        print(f"[capture] cannot sniff: {e}\n"
              "Run as admin/root, make sure Npcap is installed (Windows), "
              "or pass iface=<name>.")


# ---------------------------------------------------------------- public API
def start_capture(iface=None, window=5):
    """Start sniffing in background threads. Returns immediately."""
    if store is not None:
        store.init_db()
    _stop.clear()
    _refresh_local_ips()
    for target, args in ((_refresher, ()), (_flusher, (window,)), (_sniffer, (iface,))):
        threading.Thread(target=target, args=args, daemon=True).start()


def stop_capture():
    _stop.set()


if __name__ == "__main__":
    start_capture()
    print("Capturing... press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        stop_capture()