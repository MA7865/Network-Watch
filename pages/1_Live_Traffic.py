"""
Page 1 - Live Traffic dashboard  (Member A)

Reads only through store.get_flows(). Run alone with:
    python -m streamlit run pages/1_Live_Traffic.py
Every number comes from the live capture; nothing is simulated.
"""
import sys
import time
from datetime import datetime
from pathlib import Path

import numpy as np
import pandas as pd
import plotly.express as px
import streamlit as st

# Streamlit puts pages/ on sys.path, not the repo root, so add the root to find store.py
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import store  # noqa: E402

st.set_page_config(page_title="NetWatch | Live Traffic", layout="wide")

REFRESH_SECONDS = 3
UP, DOWN = "#4F8BF9", "#2BB673"
TRACKER, NORMAL = "#E5484D", "#4F8BF9"  # red = tracker, same on every page
LOCAL_TZ = datetime.now().astimezone().tzinfo
WINDOWS = {"1 min": 60, "5 min": 300, "15 min": 900, "30 min": 1800, "1 hour": 3600}
BUCKET_S = {60: 5, 300: 10, 900: 30, 1800: 60, 3600: 60}  # chart resolution per window
PORT_NAMES = {53: "DNS", 80: "HTTP", 443: "HTTPS", 123: "NTP", 22: "SSH",
              853: "DNS over TLS", 8080: "HTTP (alt)", 5353: "mDNS"}


def human(n):
    n = float(n)
    for unit in ("B", "KB", "MB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


@st.cache_data(ttl=10)
def app_choices():
    df = store.get_flows(since_seconds=3600)
    return sorted(df["process"].dropna().unique().tolist()) if not df.empty else []


def load(window_s):
    """Live flows for the chosen window, with helper columns and the sidebar filters applied."""
    df = store.get_flows(since_seconds=window_s)
    if df.empty:
        return df
    if "is_tracker" not in df:
        df["is_tracker"] = 0
    df["is_tracker"] = pd.to_numeric(df["is_tracker"], errors="coerce").fillna(0)
    df["total"] = df["bytes_up"] + df["bytes_down"]
    df["tracker_bytes"] = df["total"] * df["is_tracker"]
    df["time"] = pd.to_datetime(df["window_start"], unit="s", utc=True).dt.tz_convert(LOCAL_TZ)
    df["dest"] = df["domain"].fillna(df["dst_ip"])
    svc = df["dst_port"].map(PORT_NAMES).astype(object)
    svc[(df["dst_port"] == 443) & (df["proto"] == "UDP")] = "QUIC (HTTP/3)"
    df["service"] = svc.fillna("Other " + df["proto"])

    apps = st.session_state.get("lt_apps", [])
    if apps:
        df = df[df["process"].isin(apps)]
    if not st.session_state.get("lt_unknown", True):
        df = df[df["process"] != "unknown"]
    if st.session_state.get("lt_trackers", False):
        df = df[df["is_tracker"] > 0]
    return df.copy()


def live_view():
    window_s = WINDOWS[st.session_state.get("lt_window", "5 min")]
    df = load(window_s)
    if df.empty:
        st.info("No traffic to show. Make sure the backend is running (run_backend.py, as admin), "
                "use the internet for a few seconds, and check your filters.")
        return

    age = time.time() - df["window_start"].max()
    status = ":green[● LIVE]" if age < 20 else ":orange[● waiting for new traffic]"
    st.markdown(f"**{status}** &nbsp;|&nbsp; updated {time.strftime('%H:%M:%S')} "
                f"&nbsp;|&nbsp; showing the last {window_s // 60} min")

    # ---------------------------------------------------------------- KPI cards
    enriched = df["country"].notna().any()
    recent = df[df["window_start"] >= time.time() - 35]
    tracker_share = f"{100 * df['tracker_bytes'].sum() / max(df['total'].sum(), 1):.1f}%" if enriched else "n/a"
    kpis = [
        ("Download", f"{human(recent['bytes_down'].sum() / 30)}/s", "Average over the last 30 seconds"),
        ("Upload", f"{human(recent['bytes_up'].sum() / 30)}/s", "Average over the last 30 seconds"),
        ("Data moved", human(df["total"].sum()), "Upload + download in the selected window"),
        ("Apps", int(df["process"].nunique()), None),
        ("Destinations", int(df["dst_ip"].nunique()), "Distinct remote IP addresses"),
        ("Trackers", tracker_share, "Share of bytes sent to known tracker domains. Needs the enrichment module."),
    ]
    for col, (label, value, hint) in zip(st.columns(len(kpis)), kpis):
        with col.container(border=True):
            st.metric(label, value, help=hint)

    tab_over, tab_apps, tab_dest = st.tabs(["Overview", "Apps", "Destinations"])

    # ---------------------------------------------------------------- Overview
    with tab_over:
        left, right = st.columns([3, 2])
        b = BUCKET_S[window_s]
        ts = (df.set_index("time")[["bytes_down", "bytes_up"]].resample(f"{b}s").sum() / (b * 1024)).reset_index()
        ts = ts.rename(columns={"bytes_down": "Download", "bytes_up": "Upload"})
        with left.container(border=True):
            st.subheader("Throughput")
            fig = px.area(ts, x="time", y=["Download", "Upload"],
                          color_discrete_map={"Download": DOWN, "Upload": UP},
                          labels={"value": "KB/s", "time": "", "variable": ""})
            fig.update_layout(hovermode="x unified", height=320, margin=dict(l=0, r=0, t=10, b=0),
                              legend=dict(orientation="h", y=1.12))
            st.plotly_chart(fig, key="lt_throughput")
        with right.container(border=True):
            st.subheader("Kind of traffic")
            svc = df.groupby("service")["total"].sum().reset_index()
            fig = px.pie(svc, names="service", values="total", hole=0.55)
            fig.update_traces(textinfo="percent+label")
            fig.update_layout(showlegend=False, height=320, margin=dict(l=0, r=0, t=10, b=0))
            st.plotly_chart(fig, key="lt_services")
        with st.container(border=True):
            st.subheader("Who gets your data (click a block to zoom, click the top bar to go back)")
            tm = df.groupby(["process", "dest"]).agg(total=("total", "sum"), tracker=("is_tracker", "max")).reset_index()
            tm = tm[tm["total"] > 0].nlargest(120, "total")
            tm["kind"] = np.where(tm["tracker"] > 0, "Tracker", "Normal")
            fig = px.treemap(tm, path=[px.Constant("All traffic"), "process", "dest"], values="total",
                             color="kind", color_discrete_map={"Normal": NORMAL, "Tracker": TRACKER, "(?)": "#2b2f36"})
            fig.update_traces(hovertemplate="%{label}<br>%{value:,.0f} bytes<extra></extra>")
            fig.update_layout(height=420, margin=dict(l=0, r=0, t=10, b=0))
            st.plotly_chart(fig, key="lt_treemap")

    # ---------------------------------------------------------------- Apps
    with tab_apps:
        apps = (df.groupby("process")
                .agg(up=("bytes_up", "sum"), down=("bytes_down", "sum"), total=("total", "sum"),
                     tracker_bytes=("tracker_bytes", "sum"), hosts=("dst_ip", "nunique"))
                .reset_index().sort_values("total", ascending=False))
        t0, t1, nb = df["window_start"].min(), df["window_start"].max(), 24
        step = max((t1 - t0) / nb, 1)
        df["_bin"] = ((df["window_start"] - t0) / step).astype(int).clip(upper=nb - 1)
        pv = (df.pivot_table(index="process", columns="_bin", values="total", aggfunc="sum", fill_value=0)
              .reindex(columns=range(nb), fill_value=0))
        table = pd.DataFrame({
            "App": apps["process"],
            "Trend": apps["process"].map(lambda p: pv.loc[p].tolist()),
            "Download (KB)": apps["down"] / 1024,
            "Upload (KB)": apps["up"] / 1024,
            "Destinations": apps["hosts"],
        })
        cfg = {
            "Trend": st.column_config.LineChartColumn("Trend", y_min=0),
            "Download (KB)": st.column_config.ProgressColumn(
                format="%.0f", min_value=0, max_value=float(max(table["Download (KB)"].max(), 1))),
            "Upload (KB)": st.column_config.ProgressColumn(
                format="%.0f", min_value=0, max_value=float(max(table["Upload (KB)"].max(), 1))),
        }
        if enriched:
            table["Tracker %"] = (100 * apps["tracker_bytes"] / apps["total"].where(apps["total"] > 0)).fillna(0).round(1)
            cfg["Tracker %"] = st.column_config.ProgressColumn(format="%.0f", min_value=0, max_value=100)
        st.dataframe(table, hide_index=True, height=440, column_config=cfg)
        st.caption("Click a column header to sort. 'unknown' is traffic whose app could not be matched "
                   "(very short connections or system services).")

    # ---------------------------------------------------------------- Destinations
    with tab_dest:
        if not enriched:
            st.info("Country, organisation and tracker flags appear once the enrichment module (Member B) is running.")
        q = st.text_input("Search by destination, IP or app", key="lt_search")
        d = (df.groupby("dest")
             .agg(IP=("dst_ip", "first"), Country=("country", "first"), Organisation=("org", "first"),
                  Apps=("process", lambda s: ", ".join(sorted(set(s))[:4])),
                  up=("bytes_up", "sum"), down=("bytes_down", "sum"), total=("total", "sum"),
                  tracker=("is_tracker", "max"))
             .reset_index().rename(columns={"dest": "Destination"}).sort_values("total", ascending=False))
        if q:
            mask = pd.Series(False, index=d.index)
            for col in ("Destination", "IP", "Apps"):
                mask |= d[col].astype(str).str.contains(q, case=False, regex=False)
            d = d[mask]
        d["Upload (KB)"] = d["up"] / 1024
        d["Download (KB)"] = d["down"] / 1024
        d["Tracker"] = d["tracker"] > 0
        cols = ["Destination", "IP", "Country", "Organisation", "Apps", "Upload (KB)", "Download (KB)", "Tracker"]
        st.dataframe(d[cols].head(500), hide_index=True, height=440,
                     column_config={"Upload (KB)": st.column_config.NumberColumn(format="%.1f"),
                                    "Download (KB)": st.column_config.NumberColumn(format="%.1f")})
        st.download_button("Download this data as CSV", df.drop(columns=["_bin"], errors="ignore").to_csv(index=False).encode(),
                           "netwatch_flows.csv", "text/csv", key="lt_csv")
        st.caption("The CSV opens in Excel or Tableau if you want extra charts for the report.")


# ---------------------------------------------------------------- sidebar + page
with st.sidebar:
    st.header("Filters")
    st.selectbox("Time window", list(WINDOWS), index=1, key="lt_window")
    options = sorted(set(app_choices()) | set(st.session_state.get("lt_apps", [])))
    st.multiselect("Apps (empty = all)", options, key="lt_apps", placeholder="All apps")
    st.toggle("Include unattributed ('unknown')", value=True, key="lt_unknown")
    st.toggle("Trackers only", value=False, key="lt_trackers")
    live = st.toggle("Live refresh", value=True, key="lt_live")

st.title("Live Traffic")
st.caption("What is this laptop talking to? Real packets captured live from this machine, nothing simulated.")
st.fragment(live_view, run_every=REFRESH_SECONDS if live else None)()