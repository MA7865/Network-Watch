"""Alerts and privacy scorecard."""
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

ui.setup("Alerts")
LOCAL_TZ = datetime.now().astimezone().tzinfo
WINDOWS = {"5 min": 300, "15 min": 900, "30 min": 1800, "1 hour": 3600}

with st.sidebar:
    st.header("Filters")
    st.selectbox("Scorecard window", list(WINDOWS), index=1, key="al_window")
    st.multiselect("Severity", ["high", "warn", "info"], default=["high", "warn", "info"], key="al_sev")
    live = st.toggle("Live refresh", value=True, key="al_live")


def grade(pct):
    for limit, letter in ((1, "A"), (5, "B"), (15, "C"), (30, "D")):
        if pct < limit:
            return letter
    return "F"


def alerts_view():
    alerts = store.get_alerts(limit=300)
    flows = store.get_flows(since_seconds=WINDOWS[st.session_state.get("al_window", "15 min")])
    ui.status((not flows.empty) and time.time() - flows["window_start"].max() < 20)

    if not alerts.empty:
        alerts["severity"] = alerts["severity"].astype(str).str.lower().replace({"critical": "high", "medium": "warn"})
        alerts["time"] = pd.to_datetime(alerts["ts"], unit="s", utc=True).dt.tz_convert(LOCAL_TZ)
        alerts = alerts[alerts["severity"].isin(st.session_state.get("al_sev", ["high", "warn", "info"]))]
    counts = alerts["severity"].value_counts() if not alerts.empty else pd.Series(dtype=int)
    by5 = alerts.groupby(pd.Grouper(key="time", freq="5min")).size() if not alerts.empty else []
    ui.kpi_row([
        dict(title="Total alerts", value=len(alerts), series=by5, color=ui.BLUE, note="matching the filter"),
        dict(title="High", value=int(counts.get("high", 0)), color=ui.RED, note="needs attention"),
        dict(title="Warning", value=int(counts.get("warn", 0)), color=ui.AMBER, note="worth a look"),
        dict(title="Info", value=int(counts.get("info", 0)), color=ui.BLUE, note="for awareness"),
        dict(title="Applications flagged", value=int(alerts["process"].nunique()) if not alerts.empty else 0,
             color=ui.PURPLE, note="with at least one alert"),
    ])

    left, right = st.columns([3, 2])
    with left.container(border=True, key="nwcard_al_feed"):
        st.markdown("**Latest alerts**")
        q = st.text_input("Search", key="al_q", placeholder="Search by application or message",
                          label_visibility="collapsed")
        feed = alerts
        if q and not feed.empty:
            text = (feed["process"].astype(str) + " " + feed["message"].astype(str)).str.lower()
            feed = feed[text.str.contains(q.lower(), regex=False)]
        if feed.empty:
            st.caption("No alerts to show yet.")
        else:
            ui.table(["Time", "Severity", "Application", "Type", "Details"],
                     [[r.time.strftime("%H:%M:%S"), ui.badge(r.severity.upper(), ui.SEVERITY.get(r.severity, ui.BLUE)),
                       ui.esc(r.process), ui.esc(r.kind), ui.esc(r.message)] for r in feed.head(25).itertuples()])
    with right:
        if alerts.empty:
            with st.container(border=True, key="nwcard_al_sev_empty"):
                st.markdown("**Alert severity**")
                st.caption("Nothing to chart yet.")
        else:
            sev = counts.reset_index()
            sev.columns = ["severity", "count"]
            donut = px.pie(sev, names="severity", values="count", hole=0.62, color="severity",
                           color_discrete_map=ui.SEVERITY)
            donut.update_traces(textinfo="percent")
            ui.card("Alert severity", donut, "al_sev", 230, True)
            tl = alerts.groupby([pd.Grouper(key="time", freq="5min"), "severity"]).size().reset_index(name="alerts")
            ui.card("Alerts over time", px.bar(tl, x="time", y="alerts", color="severity",
                    color_discrete_map=ui.SEVERITY), "al_time", 230, False, "per 5 minutes")

    with st.container(border=True, key="nwcard_al_score"):
        st.markdown("**Application privacy scorecard**")
        flows["is_tracker"] = pd.to_numeric(flows["is_tracker"], errors="coerce")
        ok = flows[flows["is_tracker"].isin([0, 1])].copy()
        if ok.empty:
            st.caption("Waiting for the enrichment module to classify destinations.")
            return
        ok["total"] = ok["bytes_up"] + ok["bytes_down"]
        ok["trk"] = ok["total"] * ok["is_tracker"]
        sc = (ok.groupby("process").agg(total=("total", "sum"), trk=("trk", "sum"), dest=("dst_ip", "nunique"),
                                        countries=("country", "nunique")).reset_index()
              .sort_values("total", ascending=False).head(15))
        sc["pct"] = (100 * sc["trk"] / sc["total"].where(sc["total"] > 0)).fillna(0)
        rows = []
        for r in sc.itertuples():
            g = grade(r.pct)
            rows.append([ui.esc(r.process), ui.badge(g, ui.GRADE[g]), ui.bar(r.pct, ui.RED) + f"{r.pct:.1f}%",
                         ui.human(r.total), int(r.dest), int(r.countries)])
        ui.table(["Application", "Grade", "Tracker traffic", "Traffic", "Destinations", "Countries"], rows)
        st.caption(f"Grade by share of bytes sent to tracker or telemetry domains: A under 1%, B under 5%, "
                   f"C under 15%, D under 30%, F above. {len(flows) - len(ok)} unclassified flow records excluded.")


ui.hero("Alerts and Privacy", "What deserves attention, and how privacy-friendly each application is.")
st.fragment(alerts_view, run_every=5 if live else None)()