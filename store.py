
"""
store.py - The single database interface for Network Watch.

Owner: Member C

Responsibilities:
- Store captured network flows.
- Store destination IP enrichment information.
- Store DNS domain information.
- Store generated alerts.
- Retrieve information for the Streamlit dashboard.

All network traffic data comes from live packet capture.
No fake or random data is generated here.
"""

import os
import sqlite3
import time

from contextlib import contextmanager

import pandas as pd


# --------------------------------------------------
# DATABASE CONFIGURATION
# --------------------------------------------------

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DB_PATH = os.path.join(BASE_DIR, "netwatch.db")



HOST_FIELDS = (
    "domain",
    "country",
    "country_code",
    "continent",
    "region",
    "city",
    "lat",
    "lon",
    "asn",
    "org",
    "isp",
    "connection_domain",
    "is_tracker",
    "category"
)



FLOW_FIELDS = (
    "window_start",
    "pid",
    "process",
    "proto",
    "dst_ip",
    "dst_port",
    "bytes_up",
    "bytes_down",
    "packets"
)


# --------------------------------------------------
# DATABASE SCHEMA
# --------------------------------------------------


SCHEMA = """

CREATE TABLE IF NOT EXISTS flows (
    window_start REAL,
    pid INTEGER,
    process TEXT,
    proto TEXT,
    dst_ip TEXT,
    dst_port INTEGER,
    bytes_up INTEGER,
    bytes_down INTEGER,
    packets INTEGER
);

CREATE INDEX IF NOT EXISTS idx_flows_time
ON flows(window_start);

CREATE TABLE IF NOT EXISTS hosts (
    ip TEXT PRIMARY KEY,
    domain TEXT,
    country TEXT,
    country_code TEXT,
    continent TEXT,
    region TEXT,
    city TEXT,
    lat REAL,
    lon REAL,
    asn INTEGER,
    org TEXT,
    isp TEXT,
    connection_domain TEXT,
    is_tracker INTEGER,
    category TEXT
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL,
    process TEXT,
    severity TEXT,
    kind TEXT,
    message TEXT
);

"""



# --------------------------------------------------
# DATABASE CONNECTION
# --------------------------------------------------

@contextmanager
def _db():
    """
    Opens a SQLite database connection.

    WAL mode allows the backend to write while
    Streamlit reads from the database.
    """

    con = sqlite3.connect(
        DB_PATH,
        timeout=10
    )

    try:

        con.execute("PRAGMA journal_mode=WAL")

        yield con

        con.commit()

    finally:

        con.close()


# --------------------------------------------------
# INITIALIZE DATABASE
# --------------------------------------------------


def init_db():
    """
    Creates tables and adds missing enrichment
    columns to an existing database.

    Existing traffic and alerts are preserved.
    """

    with _db() as con:

        con.executescript(SCHEMA)

        existing_columns = {
            row[1]
            for row in con.execute(
                "PRAGMA table_info(hosts)"
            ).fetchall()
        }

        new_columns = {
            "country_code": "TEXT",
            "continent": "TEXT",
            "region": "TEXT",
            "isp": "TEXT",
            "connection_domain": "TEXT",
        }

        for column, data_type in new_columns.items():

            if column not in existing_columns:

                con.execute(
                    f"ALTER TABLE hosts ADD COLUMN "
                    f"{column} {data_type}"
                )

    print("[store] Database initialized.")



# --------------------------------------------------
# WRITERS
# --------------------------------------------------

def insert_flows(rows):
    """
    Inserts captured network flow records.

    rows:
        List of dictionaries containing FLOW_FIELDS.
    """

    if not rows:
        return

    columns = ",".join(FLOW_FIELDS)

    placeholders = ",".join(
        ":" + column
        for column in FLOW_FIELDS
    )

    query = (
        f"INSERT INTO flows ({columns}) "
        f"VALUES ({placeholders})"
    )

    with _db() as con:

        con.executemany(
            query,
            rows
        )


def set_domain(ip, domain):
    """
    Stores a DNS domain associated with an IP.

    If the domain changes, the old tracker
    classification is invalidated.
    """

    with _db() as con:

        con.execute(
            """
            INSERT INTO hosts (ip, domain)

            VALUES (?, ?)

            ON CONFLICT(ip) DO UPDATE SET

                is_tracker = CASE

                    WHEN hosts.domain IS NOT excluded.domain
                    THEN NULL

                    ELSE hosts.is_tracker

                END,

                category = CASE

                    WHEN hosts.domain IS NOT excluded.domain
                    THEN NULL

                    ELSE hosts.category

                END,

                domain = excluded.domain
            """,
            (ip, domain)
        )


def upsert_host(row):
    """
    Inserts or updates destination host information.

    row:
        Dictionary containing an IP and optional
        HOST_FIELDS.

    None values do not overwrite existing values.
    """

    fields = [
        field
        for field in HOST_FIELDS
        if field in row
    ]

    if not fields:
        return

    columns = ",".join(
        ["ip"] + fields
    )

    placeholders = ",".join(
        "?" for _ in range(len(fields) + 1)
    )

    updates = ",".join(
        f"{field} = COALESCE(excluded.{field}, hosts.{field})"
        for field in fields
    )

    query = f"""
        INSERT INTO hosts ({columns})

        VALUES ({placeholders})

        ON CONFLICT(ip) DO UPDATE SET

        {updates}
    """

    with _db() as con:

        con.execute(
            query,
            [row["ip"]] + [
                row[field]
                for field in fields
            ]
        )


def add_alert(process, severity, kind, message):
    """
    Stores an alert generated by analyze.py.
    """

    with _db() as con:

        con.execute(
            """
            INSERT INTO alerts
            (ts, process, severity, kind, message)

            VALUES (?, ?, ?, ?, ?)
            """,
            (
                time.time(),
                process,
                severity,
                kind,
                message
            )
        )


# --------------------------------------------------
# READERS
# --------------------------------------------------


def get_pending_ips():
    """
    Returns destination IPs that need enrichment.

    Also retries old records marked as '??' so that
    previously unknown destinations can be resolved.
    """

    with _db() as con:

        cur = con.execute(
            """
            SELECT DISTINCT f.dst_ip

            FROM flows f

            LEFT JOIN hosts h
            ON h.ip = f.dst_ip

            WHERE h.ip IS NULL

               OR h.country IS NULL

               OR h.country = '??'

               OR (
                    h.domain IS NOT NULL
                    AND h.is_tracker IS NULL
               )
            """
        )

        return [
            row[0]
            for row in cur.fetchall()
        ]



def get_flows(since_seconds=300):
    """
    Returns recent flows with all available
    destination enrichment fields.
    """

    cutoff = time.time() - since_seconds

    query = """
        SELECT

            f.*,

            h.domain,
            h.country,
            h.country_code,
            h.continent,
            h.region,
            h.city,
            h.lat,
            h.lon,
            h.asn,
            h.org,
            h.isp,
            h.connection_domain,
            h.is_tracker,
            h.category

        FROM flows f

        LEFT JOIN hosts h
        ON h.ip = f.dst_ip

        WHERE f.window_start >= ?

        ORDER BY f.window_start DESC
    """

    with _db() as con:

        return pd.read_sql_query(
            query,
            con,
            params=(cutoff,)
        )


def get_hosts():
    """
    Returns all enriched destination hosts.
    """

    with _db() as con:

        return pd.read_sql_query(
            "SELECT * FROM hosts",
            con
        )


def get_host_domain(ip):
    """
    Returns the previously recorded domain
    associated with an IP address.

    Returns None if no domain is available.
    """

    with _db() as con:

        cur = con.execute(
            """
            SELECT domain

            FROM hosts

            WHERE ip = ?
            """,
            (ip,)
        )

        row = cur.fetchone()

    return row[0] if row else None


def get_alerts(limit=50):
    """
    Returns the most recent alerts.
    """

    with _db() as con:

        return pd.read_sql_query(
            """
            SELECT *

            FROM alerts

            ORDER BY ts DESC

            LIMIT ?
            """,
            con,
            params=(limit,)
        )
