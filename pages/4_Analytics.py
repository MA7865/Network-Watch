"""Protocols, rankings, upload vs download and tracker traffic."""
import sys
import time
from datetime import datetime
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import store  # noqa: E402
import ui  # noqa: E402

ui.setup("Analytics")

LOCAL_TZ = datetime.now().astimezone().tzinfo
WINDOWS = {"5 min": 300, "15 min": 900, "30 min": 1800, "1 hour": 3600}
PORTS = {53: "DNS", 80: "HTTP", 443: "HTTPS", 123: "NTP", 22: "SSH", 5353: "mDNS"}

with st.sidebar:
    st.header("Filters")
    st.selectbox("Time window", list(WINDOWS), index=1, key="an_window")
    live = st.toggle("Live refresh", value=True, key="an_live")


def analytics_view():
    df = store.get_flows(since_seconds=WINDOWS[st.session_state.get("an_window", "15 min")])
    if df.empty:
        st.info("No traffic yet. Start the backend (run_backend.py, as Administrator).")
        return
    df["is_tracker"] = pd.to_numeric(df["is_tracker"], errors="coerce").fillna(0)
    df["total"] = df["bytes_up"] + df["bytes_down"]
    df["tracker_bytes"] = df["total"] * df["is_tracker"]
    df["time"] = pd.to_datetime(df["window_start"], unit="s", utc=True).dt.tz_convert(LOCAL_TZ)
    df["dest"] = df["domain"].fillna(df["dst_ip"])
    svc = df["dst_port"].map(PORTS).astype(object)
    svc[(df["dst_port"] == 443) & (df["proto"] == "UDP")] = "QUIC"
    df["service"] = svc.fillna("Other " + df["proto"])
    enriched = df["country"].notna().any()
    ui.status(time.time() - df["window_start"].max() < 20)

    g = df.groupby(pd.Grouper(key="time", freq="30s"))
    total, up, down = df["total"].sum(), df["bytes_up"].sum(), df["bytes_down"].sum()
    share = f"{100 * df['tracker_bytes'].sum() / max(total, 1):.1f}%" if enriched else "n/a"
    ui.kpi_row([
        dict(title="Data moved", value=ui.human(total), series=g["total"].sum(), color=ui.BLUE,
             note=f"{df['process'].nunique()} applications"),
        dict(title="Uploaded", value=ui.human(up), series=g["bytes_up"].sum(), color=ui.PURPLE,
             note=f"{100 * up / max(total, 1):.0f}% of traffic"),
        dict(title="Downloaded", value=ui.human(down), series=g["bytes_down"].sum(), color=ui.GREEN,
             note=f"{100 * down / max(total, 1):.0f}% of traffic"),
        dict(title="Destinations", value=int(df["dst_ip"].nunique()), series=g["dst_ip"].nunique(),
             color=ui.TEAL, note="distinct remote IPs"),
        dict(title="Tracker traffic", value=share, series=g["tracker_bytes"].sum(), color=ui.RED,
             note="ads and telemetry" if enriched else "waiting for enrichment"),
    ])

    c1, c2 = st.columns(2)
    with c1:
        proto = df.groupby("proto")["total"].sum().reset_index()
        ui.card("Protocol distribution", px.bar(proto, x="proto", y="total", color="proto",
                color_discrete_map={"TCP": ui.BLUE, "UDP": ui.TEAL}), "an_proto", note="TCP and UDP, bytes")
    with c2:
        mix = ui.top_other(df.groupby("service")["total"].sum().reset_index(), "service", "total", 6)
        fig = px.pie(mix, names="service", values="total", hole=0.6)
        fig.update_traces(textinfo="none", hovertemplate="%{label}<br>%{value:,.0f} bytes<extra></extra>")
        ui.card("Protocol mix", fig, "an_mix", legend=True, note="by service")

    c3, c4 = st.columns([3, 2])
    with c3:
        vol = (df.set_index("time")["total"].resample("10s").sum() / (10 * 1024)).reset_index()
        ui.card("Traffic volume", px.area(vol, x="time", y="total", color_discrete_sequence=[ui.TEAL]),
                "an_volume", note="KB/s")
    with c4:
        alerts = store.get_alerts(limit=500)
        if alerts.empty:
            with st.container(border=True, key="nwcard_an_sev_empty"):
                st.markdown("**Alert severity**")
                st.caption("No alerts yet.")
        else:
            alerts["severity"] = alerts["severity"].astype(str).str.lower()
            sev = alerts.groupby("severity").size().reset_index(name="alerts")
            fig = px.pie(sev, names="severity", values="alerts", hole=0.6, color="severity",
                         color_discrete_map=ui.SEVERITY)
            fig.update_traces(textinfo="percent")
            ui.card("Alert severity", fig, "an_sev", legend=True, note="all alerts")

    c5, c6 = st.columns(2)
    with c5:
        top = df.groupby("dest")["bytes_up"].sum().nlargest(8).iloc[::-1].reset_index()
        ui.card("Top destinations by upload", px.bar(top, x="bytes_up", y="dest", orientation="h",
                color_discrete_sequence=[ui.ORANGE]), "an_top", note="bytes sent")
    with c6:
        rank = df.groupby("process")["total"].sum().nlargest(10).iloc[::-1].reset_index()
        ui.card("Application rankings", px.bar(rank, x="total", y="process", orientation="h",
                color_discrete_sequence=[ui.BLUE]), "an_rank", note="bytes")

    c7, c8 = st.columns(2)
    with c7:
        apps = df.groupby("process")[["bytes_up", "bytes_down"]].sum()
        top8 = apps.assign(t=apps.sum(axis=1)).nlargest(8, "t").drop(columns="t").reset_index()
        long = top8.melt(id_vars="process", var_name="direction", value_name="bytes")
        long["direction"] = long["direction"].map({"bytes_up": "Upload", "bytes_down": "Download"})
        ui.card("Upload vs download", px.bar(long, x="process", y="bytes", color="direction", barmode="group",
                color_discrete_map={"Upload": ui.PURPLE, "Download": ui.GREEN}), "an_updown", legend=True)
    with c8:
        trk = df[df["is_tracker"] > 0]
        if trk.empty:
            with st.container(border=True, key="nwcard_an_trk_empty"):
                st.markdown("**Tracker traffic by app**")
                st.caption("No known tracker traffic in this window." if enriched
                           else "Waiting for the enrichment module to classify destinations.")
        else:
            by_app = trk.groupby("process")["total"].sum().nlargest(8).iloc[::-1].reset_index()
            ui.card("Tracker traffic by app", px.bar(by_app, x="total", y="process", orientation="h",
                    color_discrete_sequence=[ui.RED]), "an_tracker", note="bytes")


ui.hero("Analytics", "Protocols, application rankings, upload versus download and tracker traffic, all from live capture.")
st.fragment(analytics_view, run_every=5 if live else None)()