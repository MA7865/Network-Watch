"""
Page 1 - Live Traffic  (Member A)

Reads only through store.get_flows(). Run alone with:
    streamlit run pages/1_Live_Traffic.py
(needs store.py from Member C, ideally with seed_fake_data.py already run)

The live part is a st.fragment that refreshes itself every few seconds, so the
title and the controls stay still and nothing flickers. Needs Streamlit >= 1.37.
"""
import time

import pandas as pd
import plotly.express as px
import streamlit as st

import store

st.set_page_config(page_title="Live Traffic", layout="wide")

REFRESH_SECONDS = 3
UP_COLOR, DOWN_COLOR = "#4F8BF9", "#2BB673"
TRACKER_COLOR, NORMAL_COLOR = "#E5484D", "#4F8BF9"  # red = tracker, agreed across all pages
CHART_CONFIG = {"displayModeBar": False}


def human(n):
    n = float(n)
    for unit in ("B", "KB", "MB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


@st.fragment(run_every=REFRESH_SECONDS)
def live_view():
    # Member C's app.py sidebar sets st.session_state["window_seconds"]; default 5 min
    window = st.session_state.get("window_seconds", 300)
    top_n = st.session_state.get("lt_top_n", 3)

    df = store.get_flows(since_seconds=window)
    if df.empty:
        st.info("No traffic yet. Start the backend (python run_backend.py) or run seed_fake_data.py.")
        return

    if "is_tracker" not in df:
        df["is_tracker"] = 0
    df["is_tracker"] = df["is_tracker"].fillna(0)
    df["total"] = df["bytes_up"] + df["bytes_down"]
    df["tracker_bytes"] = df["total"] * df["is_tracker"]
    df["time"] = pd.to_datetime(df["window_start"], unit="s")

    summary = (
        df.groupby("process")
        .agg(
            bytes_up=("bytes_up", "sum"),
            bytes_down=("bytes_down", "sum"),
            total=("total", "sum"),
            tracker_bytes=("tracker_bytes", "sum"),
            hosts=("dst_ip", "nunique"),
        )
        .reset_index()
        .sort_values("total", ascending=False)
    )
    summary["normal_bytes"] = summary["total"] - summary["tracker_bytes"]
    summary["tracker_pct"] = (
        100 * summary["tracker_bytes"] / summary["total"].where(summary["total"] > 0)
    ).fillna(0).round(1)

    st.caption(f"Updated {time.strftime('%H:%M:%S')} | last {max(window // 60, 1)} min | refreshes every {REFRESH_SECONDS}s")

    # ---- headline numbers
    total_all = summary["total"].sum()
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Uploaded", human(summary["bytes_up"].sum()))
    c2.metric("Downloaded", human(summary["bytes_down"].sum()))
    c3.metric("Active apps", len(summary))
    c4.metric("Tracker share", f"{100 * summary['tracker_bytes'].sum() / total_all:.1f}%" if total_all else "0%")

    # ---- per-app table
    st.subheader("Apps")
    table = pd.DataFrame(
        {
            "App": summary["process"],
            "Upload": summary["bytes_up"].map(human),
            "Download": summary["bytes_down"].map(human),
            "Hosts contacted": summary["hosts"],
            "Tracker %": summary["tracker_pct"],
        }
    )
    st.dataframe(table, hide_index=True)

    # ---- charts
    left, right = st.columns(2)

    with left:
        st.subheader(f"Traffic over time (top {top_n} apps)")
        top_apps = summary["process"].head(top_n).tolist()
        ts = (
            df[df["process"].isin(top_apps)]
            .groupby("time")[["bytes_up", "bytes_down"]]
            .sum()
            .reset_index()
        )
        fig = px.line(
            ts,
            x="time",
            y=["bytes_up", "bytes_down"],
            labels={"value": "bytes per window", "time": "", "variable": ""},
            color_discrete_map={"bytes_up": UP_COLOR, "bytes_down": DOWN_COLOR},
        )
        fig.update_layout(margin=dict(l=0, r=0, t=10, b=0), legend=dict(orientation="h", y=1.1))
        st.plotly_chart(fig, config=CHART_CONFIG)

    with right:
        st.subheader("Top 5 talkers")
        fig = px.bar(
            summary.head(5),
            x="process",
            y=["normal_bytes", "tracker_bytes"],
            labels={"value": "bytes", "process": "", "variable": ""},
            color_discrete_map={"normal_bytes": NORMAL_COLOR, "tracker_bytes": TRACKER_COLOR},
        )
        fig.update_layout(margin=dict(l=0, r=0, t=10, b=0), legend=dict(orientation="h", y=1.1))
        st.plotly_chart(fig, config=CHART_CONFIG)


# ---- static part of the page (does not re-run on every refresh)
st.title("Live Traffic")
st.slider("Apps shown in the time chart", 1, 10, 3, key="lt_top_n")
live_view()