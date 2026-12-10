"""
store.py - the single door to netwatch.db (SQLite).

Owner: Member C. This is a working starter version so the live pipeline runs
end to end from day 1. C may extend it, but keep these function names and
columns, because capture.py, enrich.py, analyze.py and the pages depend on them.
No fake or random data lives here: everything comes from the live capture.
"""
import os
import sqlite3
import time
from contextlib import contextmanager

import pandas as pd

# Absolute path next to this file, so the backend and Streamlit always share one DB
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "netwatch.db")

HOST_FIELDS = ("domain", "country", "city", "lat", "lon", "asn", "org", "is_tracker", "category")
FLOW_FIELDS = ("window_start", "pid", "process", "proto", "dst_ip", "dst_port",
               "bytes_up", "bytes_down", "packets")

SCHEMA = """
CREATE TABLE IF NOT EXISTS flows (
    window_start REAL, pid INTEGER, process TEXT, proto TEXT,
    dst_ip TEXT, dst_port INTEGER, bytes_up INTEGER, bytes_down INTEGER, packets INTEGER
);
CREATE INDEX IF NOT EXISTS idx_flows_time ON flows(window_start);
CREATE TABLE IF NOT EXISTS hosts (
    ip TEXT PRIMARY KEY, domain TEXT, country TEXT, city TEXT, lat REAL, lon REAL,
    asn INTEGER, org TEXT, is_tracker INTEGER, category TEXT
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, process TEXT,
    severity TEXT, kind TEXT, message TEXT
);
"""


@contextmanager
def _db():
    con = sqlite3.connect(DB_PATH, timeout=10)
    try:
        con.execute("PRAGMA journal_mode=WAL")  # lets the backend write while Streamlit reads
        yield con
        con.commit()
    finally:
        con.close()


def init_db():
    with _db() as con:
        con.executescript(SCHEMA)


# ---------------------------------------------------------------- writers
def insert_flows(rows):
    """rows: list of dicts with the FLOW_FIELDS keys (written by capture.py)."""
    if not rows:
        return
    cols = ",".join(FLOW_FIELDS)
    params = ",".join(":" + c for c in FLOW_FIELDS)
    with _db() as con:
        con.executemany(f"INSERT INTO flows ({cols}) VALUES ({params})", rows)


def set_domain(ip, domain):
    """Set only the domain of a host (used by capture.py for DNS answers)."""
    with _db() as con:
        con.execute(
            "INSERT INTO hosts (ip, domain) VALUES (?, ?) "
            "ON CONFLICT(ip) DO UPDATE SET domain = excluded.domain",
            (ip, domain),
        )


def upsert_host(row):
    """row: dict with 'ip' plus any HOST_FIELDS (used by enrich.py).
    A None value never overwrites an existing value."""
    fields = [f for f in HOST_FIELDS if f in row]
    cols = ",".join(["ip"] + fields)
    marks = ",".join("?" * (len(fields) + 1))
    updates = ",".join(f"{f} = COALESCE(excluded.{f}, hosts.{f})" for f in fields)
    with _db() as con:
        con.execute(
            f"INSERT INTO hosts ({cols}) VALUES ({marks}) ON CONFLICT(ip) DO UPDATE SET {updates}",
            [row["ip"]] + [row[f] for f in fields],
        )


def add_alert(process, severity, kind, message):
    with _db() as con:
        con.execute(
            "INSERT INTO alerts (ts, process, severity, kind, message) VALUES (?, ?, ?, ?, ?)",
            (time.time(), process, severity, kind, message),
        )


# ---------------------------------------------------------------- readers
def get_pending_ips():
    """Destination IPs seen in flows that have no country yet (enrich.py must always
    set a country, e.g. 'LAN' for private IPs or '??' if the lookup fails)."""
    with _db() as con:
        cur = con.execute(
            "SELECT DISTINCT f.dst_ip FROM flows f "
            "LEFT JOIN hosts h ON h.ip = f.dst_ip WHERE h.country IS NULL"
        )
        return [r[0] for r in cur.fetchall()]


def get_flows(since_seconds=300):
    """Flows of the last N seconds joined with host info, as a DataFrame."""
    cutoff = time.time() - since_seconds
    sql = (
        "SELECT f.*, h.domain, h.country, h.city, h.lat, h.lon, h.asn, h.org, "
        "h.is_tracker, h.category FROM flows f "
        "LEFT JOIN hosts h ON h.ip = f.dst_ip WHERE f.window_start >= ? "
        "ORDER BY f.window_start"
    )
    with _db() as con:
        return pd.read_sql_query(sql, con, params=(cutoff,))


def get_hosts():
    with _db() as con:
        return pd.read_sql_query("SELECT * FROM hosts", con)


def get_alerts(limit=50):
    with _db() as con:
        return pd.read_sql_query(
            "SELECT * FROM alerts ORDER BY ts DESC LIMIT ?", con, params=(limit,)
        )