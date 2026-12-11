"""World map with arcs from your laptop to every destination."""
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import plotly.graph_objects as go
import plotly.express as px
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import store  # noqa: E402
import ui  # noqa: E402

ui.setup("Map")

# Edit these numbers if your laptop is somewhere else
HOME = {"name": "Your laptop", "lat": 33.6844, "lon": 73.0479}
WINDOWS = {"1 min": 60, "5 min": 300, "15 min": 900, "1 hour": 3600}
NORMAL, TRACKER = ui.TEAL, ui.RED
human = ui.human

with st.sidebar:
    st.header("Map filters")
    st.selectbox("Time window", list(WINDOWS), index=1, key="map_window")
    st.slider("Hide destinations below (KB)", 0, 500, 0, key="map_min_kb")
    st.toggle("Trackers only", key="map_trackers")
    st.toggle("Draw arcs", value=True, key="map_arcs")
    live = st.toggle("Live refresh", value=True, key="map_live")


def map_view():
    df = store.get_flows(since_seconds=WINDOWS[st.session_state.get("map_window", "5 min")])
    if df.empty or df["lat"].notna().sum() == 0:
        st.info("Waiting for live traffic with locations. The enrichment loop looks up each new destination "
                "every few seconds.")
        return
    df["is_tracker"] = pd.to_numeric(df["is_tracker"], errors="coerce").fillna(0)
    df["total"] = df["bytes_up"] + df["bytes_down"]
    df["dest"] = df["domain"].fillna(df["dst_ip"])
    if st.session_state.get("map_trackers"):
        df = df[df["is_tracker"] > 0]

    geo = (df.dropna(subset=["lat", "lon"]).groupby("dst_ip")
           .agg(dest=("dest", "first"), lat=("lat", "first"), lon=("lon", "first"), city=("city", "first"),
                country=("country", "first"), org=("org", "first"), total=("total", "sum"),
                tracker=("is_tracker", "max"),
                apps=("process", lambda s: ", ".join(sorted(set(s))[:3]))).reset_index())
    geo = geo[geo["total"] >= st.session_state.get("map_min_kb", 0) * 1024]
    if geo.empty:
        st.info("No destinations match the filters.")
        return
    geo = geo.sort_values("total", ascending=False)
    is_tr = geo["tracker"] > 0
    ui.status(True)

    ui.kpi_row([
        dict(title="Destinations", value=len(geo), color=ui.BLUE, note="mapped"),
        dict(title="Countries", value=int(geo["country"].nunique()), color=ui.TEAL, note="reached"),
        dict(title="Trackers", value=int(is_tr.sum()), color=ui.RED, note="ads and telemetry"),
        dict(title="Data mapped", value=human(geo["total"].sum()), color=ui.PURPLE, note="selected window"),
    ])

    fig = go.Figure()
    if st.session_state.get("map_arcs", True):
        for flag, color in ((False, NORMAL), (True, TRACKER)):
            part = geo[is_tr == flag]
            lons, lats = [], []
            for la, lo in zip(part["lat"], part["lon"]):
                lons += [HOME["lon"], lo, None]
                lats += [HOME["lat"], la, None]
            if lons:
                fig.add_trace(go.Scattergeo(lon=lons, lat=lats, mode="lines", opacity=0.5,
                                            line=dict(width=1.2, color=color), hoverinfo="skip", showlegend=False))
    biggest = geo["total"].max()
    for flag, color, name in ((False, NORMAL, "Normal"), (True, TRACKER, "Tracker")):
        part = geo[is_tr == flag]
        if part.empty:
            continue
        hover = (part["dest"] + "<br>" + part["org"].fillna("") + "<br>" + part["city"].fillna("")
                 + ", " + part["country"].fillna("") + "<br>Apps: " + part["apps"]
                 + "<br>" + part["total"].map(human))
        fig.add_trace(go.Scattergeo(
            lon=part["lon"], lat=part["lat"], mode="markers", name=name, hovertext=hover.tolist(), hoverinfo="text",
            marker=dict(size=(6 + 24 * np.sqrt(part["total"] / biggest)).to_numpy(), color=color, opacity=0.85,
                        line=dict(width=0))))
    fig.add_trace(go.Scattergeo(lon=[HOME["lon"]], lat=[HOME["lat"]], mode="markers+text", name="Origin",
                                text=[HOME["name"]], textposition="top center", hoverinfo="text",
                                textfont=dict(color="#FFFFFF"),
                                marker=dict(size=14, color="#FFFFFF", line=dict(width=3, color="#00D1FF"))))
    fig.update_geos(projection_type="natural earth", showcountries=True, countrycolor="#2a3347",
                    coastlinecolor="#2a3347", showland=True, landcolor="#121828", showocean=True,
                    oceancolor="#0b0f1a", showframe=False, bgcolor="rgba(0,0,0,0)")
    fig.update_layout(height=560, margin=dict(l=0, r=0, t=0, b=0), paper_bgcolor="rgba(0,0,0,0)",
                      font=dict(color="#c5cde0"), legend=dict(orientation="h", y=0.02, x=0.01))

    left, right = st.columns([3, 1])
    with left.container(border=True, key="nwcard_map_world"):
        st.plotly_chart(fig, key="map_world")
    with right:
        top = geo.groupby("country")["total"].sum().nlargest(10).iloc[::-1].reset_index()
        ui.card("Top countries", px.bar(top, x="total", y="country", orientation="h",
                color_discrete_sequence=[ui.BLUE]), "map_countries", 520, False, "bytes")

    with st.container(border=True, key="nwcard_map_table"):
        st.markdown("**Destinations**")
        st.dataframe(pd.DataFrame({
            "Domain": geo["dest"], "IP": geo["dst_ip"], "Organisation": geo["org"], "City": geo["city"],
            "Country": geo["country"], "Apps": geo["apps"], "Data": geo["total"].map(human), "Tracker": is_tr,
        }), hide_index=True, height=320)


ui.hero("World Map", "Every line starts at your laptop and ends at a server it talked to. Red means a known tracker.")
st.fragment(map_view, run_every=5 if live else None)()