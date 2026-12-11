
"""
Page 1 - Live Traffic dashboard (Member A)

Uses real captured flows from store.get_flows().
No simulated traffic, destinations, or locations.

Treemap:
- One flat block per application + destination domain.
- Block area represents actual bytes transferred.
- Clicking a block selects it and updates the details panel.
"""

import sys
import time
from datetime import datetime
from pathlib import Path

import numpy as np
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from streamlit_plotly_events import plotly_events

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import store  # noqa: E402


st.set_page_config(page_title="NetWatch | Live Traffic", layout="wide")

REFRESH_SECONDS = 3

UP = "#4F8BF9"
DOWN = "#2BB673"
TRACKER = "#E5484D"
NORMAL = "#4F8BF9"
UNKNOWN = "#9299A5"

LOCAL_TZ = datetime.now().astimezone().tzinfo

WINDOWS = {
    "1 min": 60,
    "5 min": 300,
    "15 min": 900,
    "30 min": 1800,
    "1 hour": 3600,
}

BUCKET_S = {
    60: 5,
    300: 10,
    900: 30,
    1800: 60,
    3600: 60,
}

PORT_NAMES = {
    53: "DNS",
    80: "HTTP",
    443: "HTTPS",
    123: "NTP",
    22: "SSH",
    853: "DNS over TLS",
    8080: "HTTP (alt)",
    5353: "mDNS",
}


# ---------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------

def human(n):
    try:
        n = float(n)
    except (TypeError, ValueError):
        n = 0

    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024

    return f"{n:.1f} PB"


def safe_text(value, fallback="Unknown"):
    if pd.isna(value) or str(value).strip() in ("", "nan", "None"):
        return fallback
    return str(value)


def safe_number(value):
    return pd.to_numeric(value, errors="coerce").fillna(0)


def style_plot(fig, height=320):
    fig.update_layout(
        height=height,
        margin=dict(l=8, r=8, t=24, b=8),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#D8DEE9"),
        legend=dict(orientation="h", y=1.12),
    )
    return fig


def app_choices():
    df = store.get_flows(since_seconds=3600)

    if df.empty or "process" not in df.columns:
        return []

    return sorted(
        df["process"].dropna().astype(str).unique().tolist()
    )


def load(window_s):
    """Load actual captured flows and apply sidebar filters."""

    df = store.get_flows(since_seconds=window_s)

    if df.empty:
        return df

    optional_columns = [
        "domain", "country", "country_code", "continent",
        "region", "city", "lat", "lon", "asn", "org",
        "isp", "connection_domain", "is_tracker", "category",
    ]

    for col in optional_columns:
        if col not in df.columns:
            df[col] = np.nan

    for col in ["bytes_up", "bytes_down", "window_start"]:
        if col not in df.columns:
            df[col] = 0
        df[col] = safe_number(df[col])

    df["tracker_known"] = df["is_tracker"].notna()
    df["is_tracker"] = safe_number(df["is_tracker"])

    df["total"] = df["bytes_up"] + df["bytes_down"]
    df["tracker_bytes"] = df["total"] * df["is_tracker"]

    df["tracker_state"] = np.select(
        [
            df["tracker_known"] & (df["is_tracker"] == 1),
            df["tracker_known"] & (df["is_tracker"] == 0),
        ],
        [
            "Known tracker",
            "Not identified as a known tracker",
        ],
        default="Unclassified",
    )

    df["time"] = pd.to_datetime(
        df["window_start"],
        unit="s",
        utc=True,
    ).dt.tz_convert(LOCAL_TZ)

    df["process"] = df["process"].fillna("unknown").astype(str)
    df["dst_ip"] = df["dst_ip"].fillna("Unknown").astype(str)

    # Use the resolved domain where available; otherwise show the IP.
    df["dest"] = df["domain"].fillna("").astype(str).str.strip()

    df.loc[
        df["dest"].isin(["", "nan", "None"]),
        "dest"
    ] = df["dst_ip"]

    ports = pd.to_numeric(df["dst_port"], errors="coerce")
    svc = ports.map(PORT_NAMES).astype(object)

    is_quic = (
        (ports == 443)
        & (df["proto"].astype(str).str.upper() == "UDP")
    )
    svc.loc[is_quic] = "QUIC (HTTP/3)"

    proto = df["proto"].fillna("Unknown").astype(str)
    df["service"] = svc.fillna("Other " + proto)

    # Sidebar filters.
    apps = st.session_state.get("lt_apps", [])

    if apps:
        df = df[df["process"].isin(apps)]

    if not st.session_state.get("lt_unknown", True):
        df = df[df["process"].str.lower() != "unknown"]

    if st.session_state.get("lt_trackers", False):
        df = df[df["is_tracker"] == 1]

    return df.copy()


# ---------------------------------------------------------------------
# Treemap and selected destination details
# ---------------------------------------------------------------------

def render_traffic_explorer(df):

    st.subheader("Who gets your data?")
    st.caption(
        "Each block represents one application communicating with "
        "a destination. Larger blocks mean more data transferred. "
        "Click a block to inspect that connection."
    )

    # Aggregate by application and destination.
    # Multiple remote IPs can belong to the same displayed domain.
    tm = (
        df.groupby(
            ["process", "dest"],
            dropna=False,
        )
        .agg(
            total=("total", "sum"),
            upload=("bytes_up", "sum"),
            download=("bytes_down", "sum"),
            flow_count=("dst_ip", "count"),
            ip_count=("dst_ip", "nunique"),
            tracker_bytes=("tracker_bytes", "sum"),
            tracker_known=("tracker_known", "max"),
            tracker=("is_tracker", "max"),
            country=("country", "first"),
            city=("city", "first"),
            isp=("isp", "first"),
        )
        .reset_index()
    )

    tm = tm[tm["total"] > 0].nlargest(120, "total").copy()

    if tm.empty:
        st.info("There is no traffic in this time window.")
        return

    tm["tracker_state"] = np.select(
        [
            tm["tracker_known"] & (tm["tracker"] == 1),
            tm["tracker_known"] & (tm["tracker"] == 0),
        ],
        [
            "Known tracker",
            "Not identified as a known tracker",
        ],
        default="Unclassified",
    )

    tm["kind"] = tm["tracker_state"].map(
        {
            "Known tracker": "Known tracker",
            "Not identified as a known tracker": "Other",
            "Unclassified": "Unclassified",
        }
    )

    colour_map = {
        "Known tracker": TRACKER,
        "Other": NORMAL,
        "Unclassified": UNKNOWN,
    }

    # Unique label for every application/domain pair.
    tm["tile_label"] = (
        tm["process"].astype(str)
        + "  |  "
        + tm["dest"].astype(str)
    )

    # Flat hierarchy: no application parent/child levels to zoom into.
    # Each tile is a destination selection.
    fig = px.treemap(
        tm,
        path=[px.Constant("Captured traffic"), "tile_label"],
        values="total",
        color="kind",
        color_discrete_map=colour_map,
        custom_data=[
            "process",
            "dest",
            "total",
            "upload",
            "download",
            "flow_count",
            "ip_count",
            "tracker_state",
        ],
    )

    fig.update_traces(
        textinfo="label",
        textfont=dict(size=13),
        marker=dict(
            line=dict(width=2, color="#171C27")
        ),
        hovertemplate=(
            "<b>%{customdata[0]}</b><br>"
            "Destination: %{customdata[1]}<br>"
            "Total traffic: %{customdata[2]:,.0f} bytes<br>"
            "Uploaded: %{customdata[3]:,.0f} bytes<br>"
            "Downloaded: %{customdata[4]:,.0f} bytes<br>"
            "Flow records: %{customdata[5]}<br>"
            "Remote IPs: %{customdata[6]}<br>"
            "Classification: %{customdata[7]}"
            "<extra></extra>"
        ),
        tiling=dict(
            pad=3,
            packing="squarify",
        ),
    )

    fig.update_layout(
        height=490,
        margin=dict(l=5, r=5, t=10, b=5),
        paper_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#E5EAF2"),
        uniformtext=dict(minsize=10, mode="hide"),
    )

    # streamlit-plotly-events listens to actual Plotly click events.
    # Because every destination is a leaf, clicking selects it rather
    # than navigating into another application level.
    clicked = plotly_events(
        fig,
        click_event=True,
        select_event=False,
        hover_event=False,
        override_height=490,
        override_width="100%",
        key="lt_treemap_clicks",
    )

    # Retain the last selection when the page refreshes.
    selected_process = st.session_state.get("lt_selected_process")
    selected_dest = st.session_state.get("lt_selected_dest")

    if clicked:
        custom = clicked[-1].get("customdata")

        if custom and len(custom) >= 2:
            selected_process = str(custom[0])
            selected_dest = str(custom[1])

            st.session_state["lt_selected_process"] = selected_process
            st.session_state["lt_selected_dest"] = selected_dest

    # Default selection: largest application/domain combination.
    valid_selection = (
        selected_process is not None
        and selected_dest is not None
        and not tm[
            (tm["process"] == selected_process)
            & (tm["dest"] == selected_dest)
        ].empty
    )

    if not valid_selection:
        first = tm.iloc[0]
        selected_process = str(first["process"])
        selected_dest = str(first["dest"])

        st.session_state["lt_selected_process"] = selected_process
        st.session_state["lt_selected_dest"] = selected_dest

    selected_row = tm[
        (tm["process"] == selected_process)
        & (tm["dest"] == selected_dest)
    ].iloc[0]

    detail = df[
        (df["process"] == selected_process)
        & (df["dest"] == selected_dest)
    ].copy()

    upload = detail["bytes_up"].sum()
    download = detail["bytes_down"].sum()
    total = upload + download

    # -------------------------------------------------------------
    # Selected destination information
    # -------------------------------------------------------------

    st.markdown("---")
    st.markdown("### Selected destination")

    title_col, classification_col = st.columns([3, 1])

    with title_col:
        st.markdown(f"#### {selected_dest}")
        st.caption(f"Application: **{selected_process}**")

    tracker_state = safe_text(
        selected_row["tracker_state"],
        "Unclassified",
    )

    with classification_col:
        if tracker_state == "Known tracker":
            st.error("Known tracker")
        elif tracker_state == "Not identified as a known tracker":
            st.success("Not identified as a known tracker")
        else:
            st.warning("Unclassified")

    k1, k2, k3, k4 = st.columns(4)

    k1.metric("Total traffic", human(total))
    k2.metric("Uploaded", human(upload))
    k3.metric("Downloaded", human(download))
    k4.metric("Flow records", f"{len(detail):,}")

    # Upload/download visual comparison.
    traffic_chart = pd.DataFrame({
        "Direction": ["Upload", "Download"],
        "Bytes": [upload, download],
    })

    bar = px.bar(
        traffic_chart,
        x="Bytes",
        y="Direction",
        orientation="h",
        color="Direction",
        color_discrete_map={
            "Upload": UP,
            "Download": DOWN,
        },
        text="Bytes",
    )

    bar.update_traces(
        texttemplate="%{x:,.0f} bytes",
        textposition="outside",
        hovertemplate="%{y}: %{x:,.0f} bytes<extra></extra>",
    )

    bar.update_layout(
        height=155,
        showlegend=False,
        margin=dict(l=5, r=70, t=5, b=5),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#D8DEE9"),
        xaxis=dict(showgrid=False, title="Bytes transferred"),
        yaxis=dict(title=""),
    )

    st.plotly_chart(
        bar,
        key="lt_selected_direction",
        use_container_width=True,
    )

    # Actual endpoint information from the selected flow records.
    ip_info = (
        detail.groupby("dst_ip")
        .agg(
            upload=("bytes_up", "sum"),
            download=("bytes_down", "sum"),
            country=("country", "first"),
            city=("city", "first"),
            isp=("isp", "first"),
            port=("dst_port", "first"),
            protocol=("proto", "first"),
        )
        .reset_index()
        .sort_values(
            by=["upload", "download"],
            ascending=False,
        )
    )

    st.markdown("#### Remote endpoints")

    display = ip_info.copy()
    display["Upload"] = display["upload"].map(human)
    display["Download"] = display["download"].map(human)

    display = display.rename(
        columns={
            "dst_ip": "Remote IP",
            "country": "Country",
            "city": "City",
            "isp": "ISP",
            "port": "Port",
            "protocol": "Protocol",
        }
    )

    st.dataframe(
        display[
            [
                "Remote IP",
                "Country",
                "City",
                "ISP",
                "Port",
                "Protocol",
                "Upload",
                "Download",
            ]
        ],
        hide_index=True,
        use_container_width=True,
    )

    st.caption(
        "These figures are calculated from captured flow records "
        "in the selected time window. IP locations are approximate."
    )


# ---------------------------------------------------------------------
# Main dashboard
# ---------------------------------------------------------------------

def live_view():

    window_s = WINDOWS[
        st.session_state.get("lt_window", "5 min")
    ]

    df = load(window_s)

    if df.empty:
        st.info(
            "No traffic to show. Make sure the backend is running "
            "(run_backend.py as Administrator), use the internet "
            "for a few seconds, and check your filters."
        )
        return

    age = time.time() - df["window_start"].max()

    status = (
        ":green[● LIVE]"
        if age < 20
        else ":orange[● waiting for new traffic]"
    )

    st.markdown(
        f"**{status}**  |  Updated {time.strftime('%H:%M:%S')}  "
        f"|  Last {window_s // 60 if window_s >= 60 else 1} minute(s)"
    )

    # -------------------------------------------------------------
    # KPIs
    # -------------------------------------------------------------

    recent = df[
        df["window_start"] >= time.time() - 35
    ]

    recent_upload_rate = recent["bytes_up"].sum() / 30
    recent_download_rate = recent["bytes_down"].sum() / 30

    total_bytes = df["total"].sum()

    tracker_bytes = df.loc[
        df["is_tracker"] == 1,
        "total",
    ].sum()

    known_tracker_share = (
        100 * tracker_bytes / max(total_bytes, 1)
    )

    tracker_display = (
        f"{known_tracker_share:.1f}%"
        if df["tracker_known"].any()
        else "n/a"
    )

    kpis = [
        ("Download rate", f"{human(recent_download_rate)}/s",
         "Average over the last 30 seconds"),
        ("Upload rate", f"{human(recent_upload_rate)}/s",
         "Average over the last 30 seconds"),
        ("Data moved", human(total_bytes),
         "Upload + download in selected window"),
        ("Applications", f"{df['process'].nunique():,}",
         "Applications associated with captured flows"),
        ("Destinations", f"{df['dst_ip'].nunique():,}",
         "Distinct remote IP addresses"),
        ("Known tracker traffic", tracker_display,
         "Share of bytes classified as known tracker traffic"),
    ]

    columns = st.columns(6)

    for col, (label, value, hint) in zip(columns, kpis):
        with col.container(border=True):
            st.metric(label, value, help=hint)

    tab_overview, tab_apps, tab_destinations = st.tabs(
        ["Overview", "Applications", "Destinations"]
    )

    # -------------------------------------------------------------
    # Overview
    # -------------------------------------------------------------

    with tab_overview:

        left, right = st.columns([3, 2])

        bucket = BUCKET_S[window_s]

        ts = (
            df.set_index("time")[["bytes_down", "bytes_up"]]
            .resample(f"{bucket}s")
            .sum()
            / (bucket * 1024)
        ).reset_index()

        ts = ts.rename(
            columns={
                "bytes_down": "Download",
                "bytes_up": "Upload",
            }
        )

        with left.container(border=True):
            st.subheader("Network throughput")

            fig = px.area(
                ts,
                x="time",
                y=["Download", "Upload"],
                color_discrete_map={
                    "Download": DOWN,
                    "Upload": UP,
                },
                labels={
                    "value": "KB/s",
                    "time": "",
                    "variable": "",
                },
            )

            fig.update_layout(
                hovermode="x unified",
                height=330,
                margin=dict(l=5, r=5, t=15, b=5),
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                font=dict(color="#D8DEE9"),
                legend=dict(orientation="h", y=1.12),
            )

            st.plotly_chart(
                fig,
                key="lt_throughput",
                use_container_width=True,
            )

        with right.container(border=True):
            st.subheader("Traffic by service")

            service_data = (
                df.groupby("service")["total"]
                .sum()
                .reset_index()
                .sort_values("total", ascending=False)
            )

            fig = px.pie(
                service_data,
                names="service",
                values="total",
                hole=0.58,
            )

            fig.update_traces(
                textinfo="percent+label",
                hovertemplate=(
                    "%{label}<br>%{value:,.0f} bytes<extra></extra>"
                ),
            )

            fig.update_layout(
                height=330,
                showlegend=False,
                margin=dict(l=5, r=5, t=15, b=5),
                paper_bgcolor="rgba(0,0,0,0)",
                font=dict(color="#D8DEE9"),
            )

            st.plotly_chart(
                fig,
                key="lt_services",
                use_container_width=True,
            )

        with st.container(border=True):
            render_traffic_explorer(df)

    # -------------------------------------------------------------
    # Applications
    # -------------------------------------------------------------

    with tab_apps:

        st.subheader("Application activity")
        st.caption(
            "Traffic grouped by the process associated with each captured flow."
        )

        apps = (
            df.groupby("process")
            .agg(
                upload=("bytes_up", "sum"),
                download=("bytes_down", "sum"),
                total=("total", "sum"),
                tracker_bytes=("tracker_bytes", "sum"),
                destinations=("dst_ip", "nunique"),
                flows=("dst_ip", "count"),
            )
            .reset_index()
            .sort_values("total", ascending=False)
        )

        t0 = df["window_start"].min()
        t1 = df["window_start"].max()
        bins = 24
        step = max((t1 - t0) / bins, 1)

        app_df = df.copy()
        app_df["_bin"] = (
            (app_df["window_start"] - t0) / step
        ).astype(int).clip(upper=bins - 1)

        pivot = (
            app_df.pivot_table(
                index="process",
                columns="_bin",
                values="total",
                aggfunc="sum",
                fill_value=0,
            )
            .reindex(columns=range(bins), fill_value=0)
        )

        table = pd.DataFrame({
            "Application": apps["process"],
            "Traffic trend": apps["process"].map(
                lambda p: pivot.loc[p].tolist()
            ),
            "Download (KB)": apps["download"] / 1024,
            "Upload (KB)": apps["upload"] / 1024,
            "Destinations": apps["destinations"],
            "Flow records": apps["flows"],
            "Known tracker traffic (KB)": apps["tracker_bytes"] / 1024,
        })

        config = {
            "Traffic trend": st.column_config.LineChartColumn(
                "Traffic trend",
                y_min=0,
            ),
            "Download (KB)": st.column_config.ProgressColumn(
                format="%.1f",
                min_value=0,
                max_value=float(max(table["Download (KB)"].max(), 1)),
            ),
            "Upload (KB)": st.column_config.ProgressColumn(
                format="%.1f",
                min_value=0,
                max_value=float(max(table["Upload (KB)"].max(), 1)),
            ),
            "Known tracker traffic (KB)": st.column_config.NumberColumn(
                format="%.1f"
            ),
        }

        st.dataframe(
            table,
            hide_index=True,
            height=440,
            use_container_width=True,
            column_config=config,
        )

        st.caption(
            "'unknown' means the capture system could not associate "
            "a flow with a process. It does not mean the traffic is malicious."
        )

        st.markdown("#### Top application destinations")

        top_destinations = (
            df.groupby(["process", "dest", "dst_ip"])
            .agg(
                upload=("bytes_up", "sum"),
                download=("bytes_down", "sum"),
                total=("total", "sum"),
                country=("country", "first"),
                city=("city", "first"),
                isp=("isp", "first"),
            )
            .reset_index()
            .sort_values("total", ascending=False)
            .head(30)
        )

        top_destinations["Upload"] = top_destinations["upload"].map(human)
        top_destinations["Download"] = top_destinations["download"].map(human)
        top_destinations["Total"] = top_destinations["total"].map(human)

        st.dataframe(
            top_destinations[
                [
                    "process", "dest", "dst_ip", "country",
                    "city", "isp", "Upload", "Download", "Total",
                ]
            ].rename(
                columns={
                    "process": "Application",
                    "dest": "Destination",
                    "dst_ip": "Remote IP",
                    "country": "Country",
                    "city": "City",
                    "isp": "ISP",
                }
            ),
            hide_index=True,
            use_container_width=True,
        )

    # -------------------------------------------------------------
    # Destinations
    # -------------------------------------------------------------

    with tab_destinations:

        st.subheader("Remote destinations")

        q = st.text_input(
            "Search by domain, IP, country, ISP or application",
            key="lt_search",
        )

        destinations = (
            df.groupby("dst_ip", dropna=False)
            .agg(
                Destination=("dest", "first"),
                Country=("country", "first"),
                City=("city", "first"),
                ISP=("isp", "first"),
                Applications=(
                    "process",
                    lambda s: ", ".join(sorted(set(s.astype(str)))[:5]),
                ),
                upload=("bytes_up", "sum"),
                download=("bytes_down", "sum"),
                total=("total", "sum"),
                tracker=("is_tracker", "max"),
                tracker_known=("tracker_known", "max"),
            )
            .reset_index()
            .rename(columns={"dst_ip": "IP"})
            .sort_values("total", ascending=False)
        )

        if q:
            searchable = [
                "Destination", "IP", "Country", "City",
                "ISP", "Applications",
            ]

            mask = pd.Series(False, index=destinations.index)

            for col in searchable:
                mask |= (
                    destinations[col]
                    .fillna("")
                    .astype(str)
                    .str.contains(q, case=False, regex=False)
                )

            destinations = destinations[mask]

        destinations["Upload"] = destinations["upload"].map(human)
        destinations["Download"] = destinations["download"].map(human)
        destinations["Total"] = destinations["total"].map(human)

        destinations["Classification"] = np.select(
            [
                destinations["tracker_known"]
                & (destinations["tracker"] == 1),
                destinations["tracker_known"]
                & (destinations["tracker"] == 0),
            ],
            [
                "Known tracker",
                "Not identified as a known tracker",
            ],
            default="Unclassified",
        )

        st.dataframe(
            destinations[
                [
                    "Destination", "IP", "Country", "City", "ISP",
                    "Applications", "Upload", "Download", "Total",
                    "Classification",
                ]
            ].head(500),
            hide_index=True,
            height=480,
            use_container_width=True,
        )

        st.download_button(
            "Download captured flows as CSV",
            data=df.to_csv(index=False).encode("utf-8"),
            file_name="netwatch_flows.csv",
            mime="text/csv",
            key="lt_csv",
        )

        st.caption(
            "Destination locations and ISP information are approximate "
            "IP-enrichment results. Private, reserved and unclassified "
            "addresses may not have public geographic information."
        )


# ---------------------------------------------------------------------
# Sidebar
# ---------------------------------------------------------------------

with st.sidebar:

    st.header("Traffic filters")

    st.selectbox(
        "Time window",
        list(WINDOWS),
        index=1,
        key="lt_window",
    )

    options = sorted(
        set(app_choices())
        | set(st.session_state.get("lt_apps", []))
    )

    st.multiselect(
        "Applications (empty = all)",
        options,
        key="lt_apps",
        placeholder="All applications",
    )

    st.toggle(
        "Include unattributed traffic",
        value=True,
        key="lt_unknown",
    )

    st.toggle(
        "Known trackers only",
        value=False,
        key="lt_trackers",
    )

    live = st.toggle(
        "Live refresh",
        value=True,
        key="lt_live",
    )

    st.divider()

    st.caption(
        "NetWatch displays traffic observed by the local packet-capture "
        "backend. It does not generate simulated connections."
    )


# ---------------------------------------------------------------------
# Page
# ---------------------------------------------------------------------

st.title("Live Traffic")

st.caption(
    "What is this laptop communicating with? "
    "Explore real network flows captured from this machine."
)

st.fragment(
    live_view,
    run_every=REFRESH_SECONDS if live else None,
)()
