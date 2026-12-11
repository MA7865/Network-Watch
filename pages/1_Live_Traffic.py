"""Page 1 - Live Traffic. Real captured flows only (store.get_flows); nothing is simulated."""
import sys
import time
from datetime import datetime
from pathlib import Path

import numpy as np
import pandas as pd
import plotly.express as px
import streamlit as st
from streamlit_plotly_events import plotly_events

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import store  # noqa: E402
import ui  # noqa: E402

ui.setup("Live Traffic")

REFRESH_SECONDS = 3
LOCAL_TZ = datetime.now().astimezone().tzinfo
WINDOWS = {"1 min": 60, "5 min": 300, "15 min": 900, "30 min": 1800, "1 hour": 3600}
BUCKET_S = {60: 5, 300: 10, 900: 30, 1800: 60, 3600: 60}
PORT_NAMES = {53: "DNS", 80: "HTTP", 443: "HTTPS", 123: "NTP", 22: "SSH",
              853: "DNS over TLS", 8080: "HTTP (alt)", 5353: "mDNS"}
human = ui.human


@st.cache_data(ttl=10)
def app_choices():
    df = store.get_flows(since_seconds=3600)
    return sorted(df["process"].dropna().astype(str).unique().tolist()) if not df.empty else []


def load(window_s):
    """Real captured flows for the chosen window, with helper columns and sidebar filters applied."""
    df = store.get_flows(since_seconds=window_s)
    if df.empty:
        return df
    for col in ("domain", "country", "country_code", "continent", "region", "city", "lat", "lon", "asn",
                "org", "isp", "connection_domain", "is_tracker", "category"):
        if col not in df.columns:
            df[col] = np.nan
    for col in ("bytes_up", "bytes_down", "window_start"):
        df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0)

    df["tracker_known"] = df["is_tracker"].notna()
    df["is_tracker"] = pd.to_numeric(df["is_tracker"], errors="coerce").fillna(0)
    df["total"] = df["bytes_up"] + df["bytes_down"]
    df["tracker_bytes"] = df["total"] * df["is_tracker"]
    df["tracker_state"] = np.select(
        [df["tracker_known"] & (df["is_tracker"] == 1), df["tracker_known"] & (df["is_tracker"] == 0)],
        ["Known tracker", "Not identified as a known tracker"], default="Unclassified")
    df["time"] = pd.to_datetime(df["window_start"], unit="s", utc=True).dt.tz_convert(LOCAL_TZ)
    df["process"] = df["process"].fillna("unknown").astype(str)
    df["dst_ip"] = df["dst_ip"].fillna("Unknown").astype(str)
    dest = df["domain"].fillna("").astype(str).str.strip()
    df["dest"] = dest.where(~dest.isin(["", "nan", "None"]), df["dst_ip"])

    ports = pd.to_numeric(df["dst_port"], errors="coerce")
    svc = ports.map(PORT_NAMES).astype(object)
    svc.loc[(ports == 443) & (df["proto"].astype(str).str.upper() == "UDP")] = "QUIC (HTTP/3)"
    df["service"] = svc.fillna("Other " + df["proto"].fillna("Unknown").astype(str))

    apps = st.session_state.get("lt_apps", [])
    if apps:
        df = df[df["process"].isin(apps)]
    if not st.session_state.get("lt_unknown", True):
        df = df[df["process"].str.lower() != "unknown"]
    if st.session_state.get("lt_trackers", False):
        df = df[df["is_tracker"] == 1]
    return df.copy()


def render_traffic_explorer(df):
    st.markdown("**Who gets your data?**")
    st.caption("Each block is one destination, coloured by the application that talked to it. Larger blocks mean "
               "more data. Red blocks are known trackers. Click a block to inspect it.")

    tm = (df.groupby(["process", "dest"], dropna=False)
          .agg(total=("total", "sum"), upload=("bytes_up", "sum"), download=("bytes_down", "sum"),
               flow_count=("dst_ip", "count"), ip_count=("dst_ip", "nunique"),
               tracker_known=("tracker_known", "max"), tracker=("is_tracker", "max"))
          .reset_index())
    tm = tm[tm["total"] > 0].nlargest(45, "total").copy()
    if tm.empty:
        st.info("There is no traffic in this time window.")
        return
    tm["tracker_state"] = np.select(
        [tm["tracker_known"] & (tm["tracker"] == 1), tm["tracker_known"] & (tm["tracker"] == 0)],
        ["Known tracker", "Not identified as a known tracker"], default="Unclassified")
    tm["colour_key"] = np.where(tm["tracker_state"] == "Known tracker", "Known tracker", tm["process"])
    tm["tile_label"] = tm["dest"].astype(str) + "<br>" + tm["process"].astype(str)

    fig = px.treemap(
        tm, path=[px.Constant("Captured traffic"), "tile_label"], values="total", color="colour_key",
        color_discrete_sequence=ui.PALETTE, color_discrete_map={"Known tracker": ui.RED, "(?)": "rgba(0,0,0,0)"},
        custom_data=["process", "dest", "total", "upload", "download", "flow_count", "ip_count", "tracker_state"])
    fig.update_traces(
        textinfo="label", textposition="middle center", textfont=dict(size=12, color="#FFFFFF"),
        marker=dict(line=dict(width=2, color=ui.CARD)), root_color="rgba(0,0,0,0)",
        tiling=dict(pad=3, packing="squarify"),
        hovertemplate=("<b>%{customdata[0]}</b><br>Destination: %{customdata[1]}<br>"
                       "Total traffic: %{customdata[2]:,.0f} bytes<br>Uploaded: %{customdata[3]:,.0f} bytes<br>"
                       "Downloaded: %{customdata[4]:,.0f} bytes<br>Flow records: %{customdata[5]}<br>"
                       "Remote IPs: %{customdata[6]}<br>Classification: %{customdata[7]}<extra></extra>"))
    fig.update_layout(height=490, margin=dict(l=5, r=5, t=10, b=5), paper_bgcolor="rgba(0,0,0,0)",
                      font=dict(color="#E5EAF2"), uniformtext=dict(minsize=9, mode="hide"))

    clicked = plotly_events(fig, click_event=True, select_event=False, hover_event=False,
                            override_height=490, override_width="100%", key="lt_treemap_clicks")
    sel_p = st.session_state.get("lt_selected_process")
    sel_d = st.session_state.get("lt_selected_dest")
    if clicked:
        custom = clicked[-1].get("customdata")
        if custom and len(custom) >= 2:
            sel_p, sel_d = str(custom[0]), str(custom[1])
            st.session_state["lt_selected_process"], st.session_state["lt_selected_dest"] = sel_p, sel_d
    if sel_p is None or tm[(tm["process"] == sel_p) & (tm["dest"] == sel_d)].empty:
        sel_p, sel_d = str(tm.iloc[0]["process"]), str(tm.iloc[0]["dest"])
        st.session_state["lt_selected_process"], st.session_state["lt_selected_dest"] = sel_p, sel_d

    row = tm[(tm["process"] == sel_p) & (tm["dest"] == sel_d)].iloc[0]
    detail = df[(df["process"] == sel_p) & (df["dest"] == sel_d)]
    up, down = detail["bytes_up"].sum(), detail["bytes_down"].sum()

    st.markdown("---")
    head, tag = st.columns([3, 1])
    head.markdown(f"#### {sel_d}")
    head.caption(f"Application: **{sel_p}**")
    state = row["tracker_state"]
    colour = {"Known tracker": ui.RED, "Not identified as a known tracker": ui.GREEN}.get(state, ui.AMBER)
    tag.markdown(f"<div style='text-align:right;padding-top:10px'>{ui.badge(state, colour)}</div>",
                 unsafe_allow_html=True)
    ui.kpi_row([dict(title="Total traffic", value=human(up + down), color=ui.BLUE, note="selected connection"),
                dict(title="Uploaded", value=human(up), color=ui.PURPLE, note="sent from this laptop"),
                dict(title="Downloaded", value=human(down), color=ui.GREEN, note="received"),
                dict(title="Flow records", value=f"{len(detail):,}", color=ui.TEAL, note="captured windows")])

    comp = pd.DataFrame({"Direction": ["Upload", "Download"], "Bytes": [up, down]})
    bar = px.bar(comp, x="Bytes", y="Direction", orientation="h", color="Direction", text="Bytes",
                 color_discrete_map={"Upload": ui.PURPLE, "Download": ui.GREEN})
    bar.update_traces(texttemplate="%{x:,.0f} bytes", textposition="outside",
                      hovertemplate="%{y}: %{x:,.0f} bytes<extra></extra>")
    ui.style(bar, 160)
    bar.update_layout(margin=dict(l=0, r=90, t=10, b=0))
    st.plotly_chart(bar, key="lt_selected_direction")

    st.markdown("**Remote endpoints**")
    ips = (detail.groupby("dst_ip")
           .agg(upload=("bytes_up", "sum"), download=("bytes_down", "sum"), country=("country", "first"),
                city=("city", "first"), isp=("isp", "first"), port=("dst_port", "first"),
                protocol=("proto", "first"))
           .reset_index().sort_values(["upload", "download"], ascending=False))
    ips["Upload"], ips["Download"] = ips["upload"].map(human), ips["download"].map(human)
    st.dataframe(ips.rename(columns={"dst_ip": "Remote IP", "country": "Country", "city": "City", "isp": "ISP",
                                     "port": "Port", "protocol": "Protocol"})
                 [["Remote IP", "Country", "City", "ISP", "Port", "Protocol", "Upload", "Download"]],
                 hide_index=True)
    st.caption("Figures come from captured flow records in the selected window. IP locations are approximate.")


def live_view():
    window_s = WINDOWS[st.session_state.get("lt_window", "5 min")]
    df = load(window_s)
    if df.empty:
        st.info("No traffic to show. Make sure the backend is running (run_backend.py as Administrator), "
                "use the internet for a few seconds, and check your filters.")
        return
    ui.status(time.time() - df["window_start"].max() < 20)

    recent = df[df["window_start"] >= time.time() - 35]
    total_bytes = df["total"].sum()
    tracker_bytes = df.loc[df["is_tracker"] == 1, "total"].sum()
    tracker_txt = f"{100 * tracker_bytes / max(total_bytes, 1):.1f}%" if df["tracker_known"].any() else "n/a"
    g = df.groupby(pd.Grouper(key="time", freq="30s"))
    ui.kpi_row([
        dict(title="Download rate", value=f"{human(recent['bytes_down'].sum() / 30)}/s", series=g["bytes_down"].sum(),
             color=ui.GREEN, note="last 30 seconds"),
        dict(title="Upload rate", value=f"{human(recent['bytes_up'].sum() / 30)}/s", series=g["bytes_up"].sum(),
             color=ui.PURPLE, note="last 30 seconds"),
        dict(title="Data moved", value=human(total_bytes), series=g["total"].sum(), color=ui.BLUE,
             note="selected window"),
        dict(title="Applications", value=f"{df['process'].nunique():,}", series=g["process"].nunique(),
             color=ui.TEAL, note="with captured flows"),
        dict(title="Destinations", value=f"{df['dst_ip'].nunique():,}", series=g["dst_ip"].nunique(),
             color=ui.AMBER, note="distinct remote IPs"),
        dict(title="Known tracker traffic", value=tracker_txt, series=g["tracker_bytes"].sum(), color=ui.RED,
             note="ads and telemetry"),
    ])

    tab_over, tab_apps, tab_dest = st.tabs(["Overview", "Applications", "Destinations"])

    with tab_over:
        left, right = st.columns([3, 2])
        b = BUCKET_S[window_s]
        ts = (df.set_index("time")[["bytes_down", "bytes_up"]].resample(f"{b}s").sum() / (b * 1024)).reset_index()
        ts = ts.rename(columns={"bytes_down": "Download", "bytes_up": "Upload"})
        with left:
            fig = px.area(ts, x="time", y=["Download", "Upload"],
                          color_discrete_map={"Download": ui.GREEN, "Upload": ui.PURPLE})
            fig.update_layout(hovermode="x unified")
            ui.card("Network throughput", fig, "lt_throughput", 330, True, "KB/s")
        with right:
            svc = ui.top_other(df.groupby("service")["total"].sum().reset_index(), "service", "total", 6)
            fig = px.pie(svc, names="service", values="total", hole=0.6)
            fig.update_traces(textinfo="none", hovertemplate="%{label}<br>%{value:,.0f} bytes<extra></extra>")
            ui.card("Traffic by service", fig, "lt_services", 330, True)
        with st.container(border=True, key="nwcard_lt_tree"):
            render_traffic_explorer(df)

    with tab_apps:
        apps = (df.groupby("process")
                .agg(upload=("bytes_up", "sum"), download=("bytes_down", "sum"), total=("total", "sum"),
                     tracker_bytes=("tracker_bytes", "sum"), destinations=("dst_ip", "nunique"),
                     flows=("dst_ip", "count"))
                .reset_index().sort_values("total", ascending=False))
        t0, t1, bins = df["window_start"].min(), df["window_start"].max(), 24
        step = max((t1 - t0) / bins, 1)
        tmp = df.assign(_bin=((df["window_start"] - t0) / step).astype(int).clip(upper=bins - 1))
        pivot = (tmp.pivot_table(index="process", columns="_bin", values="total", aggfunc="sum", fill_value=0)
                 .reindex(columns=range(bins), fill_value=0))
        table = pd.DataFrame({
            "Application": apps["process"], "Traffic trend": apps["process"].map(lambda p: pivot.loc[p].tolist()),
            "Download (KB)": apps["download"] / 1024, "Upload (KB)": apps["upload"] / 1024,
            "Destinations": apps["destinations"], "Flow records": apps["flows"],
            "Known tracker traffic (KB)": apps["tracker_bytes"] / 1024})
        st.dataframe(table, hide_index=True, height=440, column_config={
            "Traffic trend": st.column_config.LineChartColumn("Traffic trend", y_min=0),
            "Download (KB)": st.column_config.ProgressColumn(
                format="%.1f", min_value=0, max_value=float(max(table["Download (KB)"].max(), 1))),
            "Upload (KB)": st.column_config.ProgressColumn(
                format="%.1f", min_value=0, max_value=float(max(table["Upload (KB)"].max(), 1))),
            "Known tracker traffic (KB)": st.column_config.NumberColumn(format="%.1f")})
        st.caption("'unknown' means the capture could not match a flow to a process. It does not mean the "
                   "traffic is malicious.")

        top = (df.groupby(["process", "dest", "dst_ip"])
               .agg(upload=("bytes_up", "sum"), download=("bytes_down", "sum"), total=("total", "sum"),
                    country=("country", "first"), city=("city", "first"), isp=("isp", "first"))
               .reset_index().sort_values("total", ascending=False).head(30))
        for col in ("upload", "download", "total"):
            top[col] = top[col].map(human)
        st.markdown("**Top application destinations**")
        st.dataframe(top.rename(columns={"process": "Application", "dest": "Destination", "dst_ip": "Remote IP",
                                         "country": "Country", "city": "City", "isp": "ISP", "upload": "Upload",
                                         "download": "Download", "total": "Total"}), hide_index=True)

    with tab_dest:
        q = st.text_input("Search by domain, IP, country, ISP or application", key="lt_search")
        dests = (df.groupby("dst_ip", dropna=False)
                 .agg(Destination=("dest", "first"), Country=("country", "first"), City=("city", "first"),
                      ISP=("isp", "first"),
                      Applications=("process", lambda s: ", ".join(sorted(set(s.astype(str)))[:5])),
                      upload=("bytes_up", "sum"), download=("bytes_down", "sum"), total=("total", "sum"),
                      tracker=("is_tracker", "max"), known=("tracker_known", "max"))
                 .reset_index().rename(columns={"dst_ip": "IP"}).sort_values("total", ascending=False))
        if q:
            mask = pd.Series(False, index=dests.index)
            for col in ("Destination", "IP", "Country", "City", "ISP", "Applications"):
                mask |= dests[col].fillna("").astype(str).str.contains(q, case=False, regex=False)
            dests = dests[mask]
        dests["Classification"] = np.select(
            [dests["known"] & (dests["tracker"] == 1), dests["known"] & (dests["tracker"] == 0)],
            ["Known tracker", "Not identified as a known tracker"], default="Unclassified")
        for col, name in (("upload", "Upload"), ("download", "Download"), ("total", "Total")):
            dests[name] = dests[col].map(human)
        st.dataframe(dests[["Destination", "IP", "Country", "City", "ISP", "Applications", "Upload", "Download",
                            "Total", "Classification"]].head(500), hide_index=True, height=480)
        st.download_button("Download captured flows as CSV", data=df.to_csv(index=False).encode("utf-8"),
                           file_name="netwatch_flows.csv", mime="text/csv", key="lt_csv")
        st.caption("Locations and ISP details are approximate IP-enrichment results. Private and reserved "
                   "addresses have no public location.")


with st.sidebar:
    st.header("Traffic filters")
    st.selectbox("Time window", list(WINDOWS), index=1, key="lt_window")
    options = sorted(set(app_choices()) | set(st.session_state.get("lt_apps", [])))
    st.multiselect("Applications (empty = all)", options, key="lt_apps", placeholder="All applications")
    st.toggle("Include unattributed traffic", value=True, key="lt_unknown")
    st.toggle("Known trackers only", value=False, key="lt_trackers")
    live = st.toggle("Live refresh", value=True, key="lt_live")
    st.divider()
    st.caption("NetWatch shows traffic observed by the local packet-capture backend. It never generates "
               "simulated connections.")

ui.hero("Live Traffic", "What is this laptop communicating with? Real network flows captured from this machine.")
st.fragment(live_view, run_every=REFRESH_SECONDS if live else None)()