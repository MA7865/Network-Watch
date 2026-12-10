"""
Page 3 - Alerts and Privacy Scorecard (starter written by Member A; Member C owns this page).

Alerts come from analyze.py through store.get_alerts(). The scorecard is computed from
the live flows. Both stay empty until the data exists.
"""
import sys
from datetime import datetime
from pathlib import Path

import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import store  # noqa: E402

st.set_page_config(page_title="NetWatch | Alerts", layout="wide")

LOCAL_TZ = datetime.now().astimezone().tzinfo
WINDOWS = {"5 min": 300, "15 min": 900, "30 min": 1800, "1 hour": 3600}

with st.sidebar:
    st.header("Filters")
    st.selectbox("Scorecard window", list(WINDOWS), index=1, key="al_window")
    live = st.toggle("Live refresh", value=True, key="al_live")


def grade(tracker_pct):
    """Starter formula, Member C can change it: share of bytes sent to tracker domains."""
    for limit, letter in ((1, "A"), (5, "B"), (15, "C"), (30, "D")):
        if tracker_pct < limit:
            return letter
    return "F"


def alerts_view():
    left, right = st.columns([2, 3])

    with left:
        st.subheader("Alerts")
        alerts = store.get_alerts(limit=30)
        if alerts.empty:
            st.info("No alerts yet. They appear when the analysis module (Member C) detects something, "
                    "for example an app uploading while you are idle.")
        for _, a in alerts.iterrows():
            when = datetime.fromtimestamp(a["ts"], LOCAL_TZ).strftime("%H:%M:%S")
            show = {"high": st.error, "warn": st.warning}.get(a["severity"], st.info)
            show(f"**{when}** | {a['process']} | {a['message']}")

    with right:
        st.subheader("Privacy scorecard")
        df = store.get_flows(since_seconds=WINDOWS[st.session_state.get("al_window", "15 min")])
        if df.empty:
            st.info("No traffic yet. Start the backend (run_backend.py, as admin).")
            return
        if df["country"].notna().sum() == 0:
            st.info("Grades need the enrichment module (Member B) to flag tracker destinations.")
            return
        df["is_tracker"] = pd.to_numeric(df["is_tracker"], errors="coerce").fillna(0)
        df["total"] = df["bytes_up"] + df["bytes_down"]
        df["tracker_bytes"] = df["total"] * df["is_tracker"]
        sc = (df.groupby("process")
              .agg(total=("total", "sum"), tracker_bytes=("tracker_bytes", "sum"),
                   destinations=("dst_ip", "nunique"), countries=("country", "nunique"))
              .reset_index().sort_values("total", ascending=False))
        sc["Tracker %"] = (100 * sc["tracker_bytes"] / sc["total"].where(sc["total"] > 0)).fillna(0).round(1)
        sc["Grade"] = sc["Tracker %"].map(grade)
        out = sc.rename(columns={"process": "App", "destinations": "Destinations", "countries": "Countries"})
        st.dataframe(out[["App", "Grade", "Tracker %", "Destinations", "Countries"]], hide_index=True, height=420,
                     column_config={"Tracker %": st.column_config.ProgressColumn(format="%.1f", min_value=0, max_value=100)})
        st.caption("Grade by share of bytes sent to tracker domains: A under 1%, B under 5%, C under 15%, D under 30%, F above.")


st.title("Alerts and Scorecard")
st.caption("What deserves attention, and how privacy-friendly each app is.")
st.fragment(alerts_view, run_every=5 if live else None)()