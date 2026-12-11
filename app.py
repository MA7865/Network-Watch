"""NetWatch home dashboard."""
import time
from datetime import datetime

import pandas as pd
import plotly.express as px
import streamlit as st

import store
import ui

ui.setup("Home")
LOCAL_TZ = datetime.now().astimezone().tzinfo


def overview():
    df = store.get_flows(since_seconds=900)
    alerts = store.get_alerts(limit=200)
    if df.empty:
        st.info("No traffic captured yet. Start the backend (python run_backend.py, as Administrator).")
        return
    df["is_tracker"] = pd.to_numeric(df["is_tracker"], errors="coerce")
    df["total"] = df["bytes_up"] + df["bytes_down"]
    df["time"] = pd.to_datetime(df["window_start"], unit="s", utc=True).dt.tz_convert(LOCAL_TZ)
    ui.status(time.time() - df["window_start"].max() < 20)

    g = df.groupby(pd.Grouper(key="time", freq="30s"))
    sev = alerts["severity"].astype(str).str.lower().value_counts() if not alerts.empty else pd.Series(dtype=int)
    up, down = df["bytes_up"].sum(), df["bytes_down"].sum()
    ui.kpi_row([
        dict(title="Data moved", value=ui.human(up + down), series=g["total"].sum(), color=ui.BLUE, note="last 15 minutes"),
        dict(title="Uploaded", value=ui.human(up), series=g["bytes_up"].sum(), color=ui.PURPLE,
             note=f"{100 * up / max(up + down, 1):.0f}% of traffic"),
        dict(title="Downloaded", value=ui.human(down), series=g["bytes_down"].sum(), color=ui.GREEN,
             note=f"{100 * down / max(up + down, 1):.0f}% of traffic"),
        dict(title="Applications", value=int(df["process"].nunique()), series=g["process"].nunique(),
             color=ui.TEAL, note="active in this window"),
        dict(title="Destinations", value=int(df["dst_ip"].nunique()), series=g["dst_ip"].nunique(),
             color=ui.AMBER, note="distinct remote IPs"),
        dict(title="Alerts", value=len(alerts), color=ui.RED, note=f"{int(sev.get('high', 0))} high severity"),
    ])

    left, right = st.columns([3, 2])
    with left:
        vol = (df.set_index("time")[["bytes_down", "bytes_up"]].resample("15s").sum() / (15 * 1024)).reset_index()
        vol = vol.rename(columns={"bytes_down": "Download", "bytes_up": "Upload"})
        ui.card("Traffic overview", px.area(vol, x="time", y=["Download", "Upload"],
                color_discrete_map={"Download": ui.GREEN, "Upload": ui.PURPLE}), "home_vol", 320, True, "KB/s")
    with right:
        apps = ui.top_other(df.groupby("process")["total"].sum().reset_index(), "process", "total", 6)
        fig = px.pie(apps, names="process", values="total", hole=0.62)
        fig.update_traces(textinfo="none")
        ui.card("Traffic by application", fig, "home_apps", 320, True, "share of bytes")

    c1, c2 = st.columns([3, 2])
    with c1.container(border=True, key="nwcard_home_alerts"):
        st.markdown("**Recent alerts**")
        if alerts.empty:
            st.caption("No alerts yet. They appear when the analysis module detects unusual activity.")
        else:
            rows = []
            for a in alerts.head(6).itertuples():
                key = str(a.severity).lower()
                rows.append([datetime.fromtimestamp(a.ts, LOCAL_TZ).strftime("%H:%M:%S"),
                             ui.badge(key.upper(), ui.SEVERITY.get(key, ui.BLUE)), ui.esc(a.process), ui.esc(a.message)])
            ui.table(["Time", "Severity", "Application", "Details"], rows)
    with c2.container(border=True, key="nwcard_home_status"):
        st.markdown("**System status**")
        attributed = 100 * df.loc[df["process"] != "unknown", "total"].sum() / max(df["total"].sum(), 1)
        located = 100 * df.groupby("dst_ip")["country"].first().notna().mean()
        classified = 100 * df.groupby("dst_ip")["is_tracker"].first().notna().mean()
        for label, pct, color in (("Traffic matched to an application", attributed, ui.BLUE),
                                  ("Destinations located", located, ui.TEAL),
                                  ("Destinations classified", classified, ui.PURPLE)):
            st.markdown(f"<div style='margin:12px 0 4px'>{label}<b style='float:right'>{pct:.0f}%</b></div>"
                        f"{ui.bar(pct, color, wide=True)}", unsafe_allow_html=True)


ui.hero("NetWatch", "Live view of what this laptop is talking to. Real captured traffic only.")
st.fragment(overview, run_every=5)()