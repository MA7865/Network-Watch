
"""
enrich.py - Network Watch IP enrichment

Uses the free ipwho.is API to retrieve:
- Country and country code
- Continent
- Region and city
- Latitude and longitude
- ASN
- ISP and organisation
- Network domain

Successful results are stored in SQLite.
No API key is required for the basic ipwho.is endpoint.
"""

import ipaddress
import os
import time
import json
import urllib.request
import urllib.error

import store


API_URL = "https://ipwho.is/{}"

LOOKUP_INTERVAL = 5
REQUEST_TIMEOUT = 10

# Safety margin below ipwho.is free limit of 1,000/day.
MAX_LOOKUPS_PER_DAY = 900

# Avoid repeatedly retrying failed IPs.
RETRY_AFTER = 3600

TRACKER_DOMAINS = [
    "doubleclick.net",
    "google-analytics.com",
    "googletagmanager.com",
    "facebook.net",
    "facebook.com",
    "connect.facebook.net",
    "adnxs.com",
    "scorecardresearch.com",
    "hotjar.com",
    "mixpanel.com",
    "segment.io",
    "amplitude.com",
    "clarity.ms",
    "appsflyer.com",
    "adjust.com",
    "branch.io",
    "criteo.com",
    "taboola.com",
    "outbrain.com",
]

TRACKER_ORGS = [
    "doubleclick",
    "criteo",
    "taboola",
    "outbrain",
]

# In-memory request tracking.
_last_attempt = {}
_daily_count = 0
_current_day = time.strftime("%Y-%m-%d")


def is_global_ip(ip):
    """True only for globally routable public IP addresses."""

    try:
        return ipaddress.ip_address(str(ip)).is_global
    except ValueError:
        return False


def classify_tracker(domain=None, org=None, isp=None):
    """
    Classifies known tracker domains and organisations.

    Returns:
        1 = known tracker
        0 = no known tracker match
    """

    domain = str(domain or "").lower().strip(".")
    org = str(org or "").lower()
    isp = str(isp or "").lower()

    for tracker in TRACKER_DOMAINS:

        if domain == tracker or domain.endswith("." + tracker):
            return 1

    for tracker in TRACKER_ORGS:

        if tracker in org or tracker in isp:
            return 1

    return 0


def reverse_lookup(ip):
    """Best-effort DNS lookup if no captured DNS domain exists."""

    import socket

    try:
        return socket.gethostbyaddr(ip)[0]

    except (socket.herror, socket.gaierror, OSError):
        return None


def api_lookup(ip):
    """
    Queries ipwho.is for one public IP address.

    Returns the JSON response dictionary.
    Returns None if the request fails.
    """

    url = API_URL.format(ip)

    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "NetworkWatch/1.0"
        }
    )

    try:

        with urllib.request.urlopen(
            request,
            timeout=REQUEST_TIMEOUT
        ) as response:

            result = json.loads(
                response.read().decode("utf-8")
            )

        if not result.get("success"):
            print(
                f"[enrich] API lookup unsuccessful for {ip}: "
                f"{result.get('message', 'Unknown error')}"
            )
            return None

        return result

    except urllib.error.HTTPError as error:

        if error.code == 429:
            print("[enrich] API rate limit reached.")

        else:
            print(
                f"[enrich] HTTP error for {ip}: {error.code}"
            )

        return None

    except Exception as error:

        print(
            f"[enrich] Lookup failed for {ip}: {error}"
        )

        return None


def enrich_ip(ip, known_domain=None):
    """
    Enriches one destination IP.

    DNS information captured by Scapy takes priority
    over the API's network-domain information.
    """

    if not is_global_ip(ip):

        return {
            "ip": ip,
            "domain": known_domain,
            "country": "LAN",
            "country_code": None,
            "continent": None,
            "region": None,
            "city": "Local Network",
            "lat": None,
            "lon": None,
            "asn": None,
            "org": "Local Network",
            "isp": None,
            "connection_domain": None,
            "is_tracker": 0,
            "category": "Local",
        }

    result = api_lookup(ip)

    if result is None:
        return None

    connection = result.get("connection") or {}

    # Use captured DNS information first.
    domain = known_domain or reverse_lookup(ip)

    isp = connection.get("isp")
    org = connection.get("org")

    tracker = classify_tracker(
        domain=domain,
        org=org,
        isp=isp
    )

    return {
        "ip": ip,

        "domain": domain,

        "country": result.get("country"),
        "country_code": result.get("country_code"),
        "continent": result.get("continent"),
        "region": result.get("region"),
        "city": result.get("city"),

        "lat": result.get("latitude"),
        "lon": result.get("longitude"),

        "asn": connection.get("asn"),
        "org": org,
        "isp": isp,

        # Keep API domain separate from captured DNS domain.
        "connection_domain": connection.get("domain"),

        "is_tracker": tracker,

        "category": (
            "Tracker" if tracker else "Other"
        ),
    }


def run_enrichment_loop():
    """
    Main enrichment loop.
    Started automatically by run_backend.py.
    """

    global _daily_count
    global _current_day

    print("[enrich] IPWho enrichment loop started.")
    print("[enrich] Using https://ipwho.is/")
    print("[enrich] No API key required.")

    while True:

        try:

            # Reset the daily request counter.
            today = time.strftime("%Y-%m-%d")

            if today != _current_day:
                _current_day = today
                _daily_count = 0

            pending_ips = store.get_pending_ips()

            for ip in pending_ips:

                # Don't retry an IP too frequently.
                last = _last_attempt.get(ip, 0)

                if time.time() - last < RETRY_AFTER:
                    continue

                # Protect the free daily allowance.
                if _daily_count >= MAX_LOOKUPS_PER_DAY:
                    print(
                        "[enrich] Daily lookup safety limit reached."
                    )
                    break

                try:

                    known_domain = store.get_host_domain(ip)

                    if not is_global_ip(ip):

                        data = enrich_ip(
                            ip,
                            known_domain=known_domain
                        )

                    else:

                        _last_attempt[ip] = time.time()

                        data = enrich_ip(
                            ip,
                            known_domain=known_domain
                        )

                        _daily_count += 1

                    if data is not None:

                        store.upsert_host(data)

                        print(
                            f"[enrich] {ip} -> "
                            f"{data.get('city')}, "
                            f"{data.get('country')}"
                        )

                except Exception as error:

                    print(
                        f"[enrich] Error processing {ip}: {error}"
                    )

        except Exception as error:

            print(
                f"[enrich] Loop error: {error}"
            )

        time.sleep(LOOKUP_INTERVAL)


if __name__ == "__main__":

    run_enrichment_loop()
