
"""
Network Watch - Interactive Global Network Map

Displays actual captured network traffic:
- Laptop's approximate public IP location
- Remote destination locations
- Connection lines
- Upload and download volumes
- Tracker classification
- Country and ISP information

No simulated traffic or destinations.
"""

import sys
import time
import urllib.request
import json
from pathlib import Path

import pandas as pd
import plotly.graph_objects as go
import plotly.express as px
import streamlit as st

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import store


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

st.set_page_config(
    page_title="NetWatch | Global Network",
    page_icon="🌐",
    layout="wide"
)

WINDOWS = {
    "5 minutes": 300,
    "15 minutes": 900,
    "30 minutes": 1800,
    "1 hour": 3600
}

BG = "#0B1120"
PANEL = "#111B2E"
BLUE = "#4F8BF9"
CYAN = "#28C7D9"
RED = "#F05B68"
GREEN = "#2ECC91"
MUTED = "#8795AA"


# --------------------------------------------------
# CUSTOM STYLING
# --------------------------------------------------

st.markdown(
    """
    <style>
    .stApp {
        background-color: #0B1120;
    }

    [data-testid="stMetric"] {
        background: linear-gradient(135deg, #14223A, #101A2D);
        border: 1px solid #263650;
        padding: 17px;
        border-radius: 12px;
    }

    [data-testid="stMetricLabel"] {
        color: #A8B5CA;
    }

    [data-testid="stMetricValue"] {
        color: #F2F6FF;
    }

    .map-heading {
        font-size: 27px;
        font-weight: 700;
        color: #F2F6FF;
    }

    .map-subtitle {
        color: #8795AA;
        font-size: 13px;
    }

    .section-heading {
        font-size: 19px;
        font-weight: 650;
        color: #EAF0FC;
        margin-top: 10px;
    }

    div[data-testid="stVerticalBlockBorderWrapper"] {
        border-color: #263650;
        border-radius: 12px;
    }
    </style>
    """,
    unsafe_allow_html=True
)


# --------------------------------------------------
# FORMATTERS
# --------------------------------------------------

def human(value):

    value = float(value or 0)

    for unit in ["B", "KB", "MB", "GB", "TB"]:

        if value < 1024:

            if unit == "B":
                return f"{value:.0f} {unit}"

            return f"{value:.2f} {unit}"

        value /= 1024

    return f"{value:.2f} PB"


# --------------------------------------------------
# LAPTOP PUBLIC NETWORK LOCATION
# --------------------------------------------------

@st.cache_data(ttl=3600, show_spinner=False)
def get_origin():

    """
    Uses ipwho.is without an IP argument to identify
    the public IP seen by the external service.

    This represents the internet-facing connection,
    not necessarily the laptop's physical location.
    """

    try:

        request = urllib.request.Request(
            "https://ipwho.is/",
            headers={
                "User-Agent": "NetworkWatch/1.0"
            }
        )

        with urllib.request.urlopen(
            request,
            timeout=8
        ) as response:

            data = json.loads(
                response.read().decode("utf-8")
            )

        if not data.get("success"):
            return None

        return {
            "ip": data.get("ip"),
            "country": data.get("country"),
            "city": data.get("city"),
            "lat": data.get("latitude"),
            "lon": data.get("longitude"),
            "isp": (data.get("connection") or {}).get("isp")
        }

    except Exception:
        return None


# --------------------------------------------------
# LOAD TRAFFIC
# --------------------------------------------------

def load_data(seconds):

    df = store.get_flows(
        since_seconds=seconds
    )

    if df.empty:
        return df

    numeric_columns = [
        "bytes_up",
        "bytes_down",
        "lat",
        "lon",
        "is_tracker"
    ]

    for column in numeric_columns:

        if column in df.columns:

            df[column] = pd.to_numeric(
                df[column],
                errors="coerce"
            )

    df["bytes_up"] = df["bytes_up"].fillna(0)
    df["bytes_down"] = df["bytes_down"].fillna(0)

    df["total"] = (
        df["bytes_up"] + df["bytes_down"]
    )

    df["destination"] = (
        df["domain"]
        .fillna(df["dst_ip"])
    )

    df["country"] = (
        df["country"]
        .fillna("Unknown")
    )

    df["isp"] = (
        df["isp"]
        .fillna("Unknown ISP")
    )

    df["process"] = (
        df["process"]
        .fillna("Unknown")
    )

    return df


# --------------------------------------------------
# AGGREGATE DESTINATIONS
# --------------------------------------------------

def aggregate_destinations(df):

    if df.empty:
        return pd.DataFrame()

    valid = df.dropna(
        subset=["lat", "lon"]
    ).copy()

    valid = valid[
        valid["lat"].between(-90, 90)
        & valid["lon"].between(-180, 180)
    ]

    if valid.empty:
        return pd.DataFrame()

    locations = (
        valid.groupby("dst_ip")
        .agg(
            lat=("lat", "first"),
            lon=("lon", "first"),
            country=("country", "first"),
            city=("city", "first"),
            destination=("destination", "first"),
            isp=("isp", "first"),
            org=("org", "first"),
            tracker=("is_tracker", "max"),
            upload=("bytes_up", "sum"),
            download=("bytes_down", "sum"),
            traffic=("total", "sum"),
            applications=("process", "nunique"),
            packets=("packets", "sum")
        )
        .reset_index()
    )

    locations["type"] = locations["tracker"].map(
        lambda x: (
            "Tracker"
            if pd.notna(x) and x == 1
            else "Other"
        )
    )

    return locations


# --------------------------------------------------
# WORLD MAP
# --------------------------------------------------

def create_world_map(locations, origin):

    fig = go.Figure()

    # ----------------------------------------------
    # Connection lines
    # ----------------------------------------------

    if origin is not None:

        origin_lat = origin.get("lat")
        origin_lon = origin.get("lon")

        if origin_lat is not None and origin_lon is not None:

            for _, row in locations.iterrows():

                line_color = (
                    RED if row["type"] == "Tracker"
                    else BLUE
                )

                # Each line represents an observed
                # laptop-to-remote-endpoint relationship.
                fig.add_trace(
                    go.Scattergeo(
                        lat=[
                            origin_lat,
                            row["lat"],
                            None
                        ],
                        lon=[
                            origin_lon,
                            row["lon"],
                            None
                        ],
                        mode="lines",
                        line=dict(
                            width=(
                                1.5
                                if row["traffic"] > 0
                                else 1
                            ),
                            color=line_color
                        ),
                        opacity=0.35,
                        hoverinfo="skip",
                        showlegend=False
                    )
                )

    # ----------------------------------------------
    # Destination markers
    # ----------------------------------------------

    if not locations.empty:

        max_traffic = max(
            float(locations["traffic"].max()),
            1
        )

        marker_sizes = (
            9
            + 25
            * locations["traffic"].clip(lower=0)
            / max_traffic
        )

        customdata = locations[
            [
                "dst_ip",
                "country",
                "city",
                "destination",
                "isp",
                "upload",
                "download",
                "applications",
                "type"
            ]
        ].values

        fig.add_trace(
            go.Scattergeo(
                lat=locations["lat"],
                lon=locations["lon"],
                mode="markers",
                name="Remote destinations",

                customdata=customdata,

                marker=dict(
                    size=marker_sizes,
                    color=[
                        RED if t == "Tracker" else BLUE
                        for t in locations["type"]
                    ],
                    opacity=0.9,
                    line=dict(
                        color="#FFFFFF",
                        width=0.7
                    )
                ),

                hovertemplate=(
                    "<b>%{customdata[3]}</b><br>"
                    "IP: %{customdata[0]}<br>"
                    "Country: %{customdata[1]}<br>"
                    "City: %{customdata[2]}<br>"
                    "ISP: %{customdata[4]}<br>"
                    "Upload: %{customdata[5]:,.0f} bytes<br>"
                    "Download: %{customdata[6]:,.0f} bytes<br>"
                    "Applications: %{customdata[7]}<br>"
                    "Classification: %{customdata[8]}"
                    "<extra></extra>"
                )
            )
        )

    # ----------------------------------------------
    # Laptop origin marker
    # ----------------------------------------------

    if origin is not None:

        if (
            origin.get("lat") is not None
            and origin.get("lon") is not None
        ):

            fig.add_trace(
                go.Scattergeo(
                    lat=[origin["lat"]],
                    lon=[origin["lon"]],
                    mode="markers+text",
                    name="Your network origin",
                    text=["YOUR NETWORK"],
                    textposition="top center",

                    marker=dict(
                        size=17,
                        color=GREEN,
                        symbol="star",
                        line=dict(
                            color="white",
                            width=1.5
                        )
                    ),

                    hovertemplate=(
                        "<b>Your internet-facing connection</b><br>"
                        + str(origin.get("city"))
                        + ", "
                        + str(origin.get("country"))
                        + "<br>ISP: "
                        + str(origin.get("isp"))
                        + "<extra></extra>"
                    )
                )
            )

    # ----------------------------------------------
    # Layout
    # ----------------------------------------------

    fig.update_layout(
        height=610,
        margin=dict(
            l=0,
            r=0,
            t=15,
            b=0
        ),

        paper_bgcolor=BG,
        plot_bgcolor=BG,

        font=dict(
            color="#EAF0FC",
            family="Arial"
        ),

        legend=dict(
            orientation="h",
            yanchor="bottom",
            y=0.01,
            xanchor="left",
            x=0.02,
            bgcolor="rgba(11,17,32,0.7)"
        ),

        geo=dict(
            projection_type="natural earth",
            showland=True,
            landcolor="#1B2B42",
            showocean=True,
            oceancolor="#0B1526",
            showcountries=True,
            countrycolor="#34445E",
            showcoastlines=True,
            coastlinecolor="#536781",
            bgcolor=BG,
            showframe=False,
            lataxis_showgrid=True,
            lonaxis_showgrid=True,
            lataxis_gridcolor="#1D2B40",
            lonaxis_gridcolor="#1D2B40"
        )
    )

    return fig


# --------------------------------------------------
# MAIN DASHBOARD
# --------------------------------------------------

def map_view():

    window_name = st.session_state.get(
        "map_window",
        "15 minutes"
    )

    seconds = WINDOWS[window_name]

    df = load_data(seconds)

    origin = get_origin()

    # ----------------------------------------------
    # HEADER
    # ----------------------------------------------

    st.markdown(
        '<div class="map-heading">Global Network Activity</div>',
        unsafe_allow_html=True
    )

    st.markdown(
        '<div class="map-subtitle">'
        'Live geographical view of captured network connections'
        '</div>',
        unsafe_allow_html=True
    )

    st.write("")

    # ----------------------------------------------
    # EMPTY STATE
    # ----------------------------------------------

    if df.empty:

        st.warning(
            "No traffic has been recorded in this time window. "
            "Start the capture backend and generate network activity."
        )

        return

    # ----------------------------------------------
    # KPIs
    # ----------------------------------------------

    total_upload = df["bytes_up"].sum()
    total_download = df["bytes_down"].sum()
    total_traffic = total_upload + total_download

    destinations = df["dst_ip"].nunique()

    countries_count = df.loc[
        ~df["country"].isin(
            ["LAN", "??", "Unknown"]
        ),
        "country"
    ].nunique()

    tracker_count = df.loc[
        df["is_tracker"] == 1,
        "dst_ip"
    ].nunique()

    k1, k2, k3, k4, k5 = st.columns(5)

    k1.metric(
        "Destinations",
        f"{destinations:,}"
    )

    k2.metric(
        "Countries",
        f"{countries_count:,}"
    )

    k3.metric(
        "Upload",
        human(total_upload)
    )

    k4.metric(
        "Download",
        human(total_download)
    )

    k5.metric(
        "Known trackers",
        f"{tracker_count:,}"
    )

    st.write("")

    # ----------------------------------------------
    # MAP
    # ----------------------------------------------

    st.markdown(
        '<div class="section-heading">'
        'Live Connection Geography'
        '</div>',
        unsafe_allow_html=True
    )

    locations = aggregate_destinations(df)

    if locations.empty:

        st.info(
            "No destination coordinates are available yet. "
            "The enrichment process is still resolving IP addresses."
        )

        if origin:
            st.caption(
                f"Network origin detected: "
                f"{origin.get('city')}, {origin.get('country')}"
            )

    else:

        fig = create_world_map(
            locations,
            origin
        )

        event = st.plotly_chart(
            fig,
            use_container_width=True,
            key="global_network_map",
            on_select="rerun",
            selection_mode="points",
            config={
                "scrollZoom": True,
                "displayModeBar": True,
                "displaylogo": False
            }
        )

        st.caption(
            "Green star = your internet-facing connection. "
            "Blue = other destinations. Red = known trackers. "
            "Lines represent observed endpoint relationships, "
            "not physical internet routes."
        )

        # ------------------------------------------
        # MAP SELECTION
        # ------------------------------------------

        selected = None

        try:

            points = event.selection.points

            if points:

                point_index = points[0].get("point_index")

                if point_index is not None:

                    if 0 <= point_index < len(locations):
                        selected = locations.iloc[point_index]

        except Exception:
            pass

        if selected is not None:

            st.session_state["selected_map_ip"] = (
                selected["dst_ip"]
            )

    # ----------------------------------------------
    # ORIGIN INFORMATION
    # ----------------------------------------------

    if origin:

        st.caption(
            "Network origin: "
            f"{origin.get('city')}, "
            f"{origin.get('country')} "
            f" | ISP: {origin.get('isp')}"
        )

    else:

        st.caption(
            "Could not determine the public-network origin. "
            "Remote destination mapping still works."
        )

    # ----------------------------------------------
    # TRAFFIC BY COUNTRY
    # ----------------------------------------------

    st.divider()

    st.markdown(
        '<div class="section-heading">'
        'Global Traffic Distribution'
        '</div>',
        unsafe_allow_html=True
    )

    country_df = df[
        ~df["country"].isin(
            ["LAN", "??", "Unknown"]
        )
        & df["country"].notna()
    ]

    if country_df.empty:

        st.info(
            "Country statistics will appear as more IP addresses "
            "are successfully enriched."
        )

    else:

        country_stats = (
            country_df.groupby("country")
            .agg(
                Traffic=("total", "sum"),
                Upload=("bytes_up", "sum"),
                Download=("bytes_down", "sum"),
                Destinations=("dst_ip", "nunique"),
                Applications=("process", "nunique")
            )
            .reset_index()
            .sort_values(
                "Traffic",
                ascending=False
            )
        )

        left, right = st.columns(
            [3, 2]
        )

        with left:

            fig_country = px.bar(
                country_stats.head(12),
                x="Traffic",
                y="country",
                orientation="h",
                color="Traffic",
                color_continuous_scale=[
                    "#172A46",
                    "#2762A9",
                    "#4F8BF9"
                ],
                title="Top destination countries"
            )

            fig_country.update_layout(
                height=400,
                paper_bgcolor=BG,
                plot_bgcolor=BG,
                font_color="#EAF0FC",
                yaxis_title="",
                xaxis_title="Traffic (bytes)",
                coloraxis_showscale=False,
                yaxis=dict(
                    autorange="reversed"
                )
            )

            st.plotly_chart(
                fig_country,
                use_container_width=True
            )

        with right:

            fig_pie = px.pie(
                country_stats.head(8),
                names="country",
                values="Traffic",
                hole=0.65,
                title="Traffic share"
            )

            fig_pie.update_layout(
                height=400,
                paper_bgcolor=BG,
                font_color="#EAF0FC"
            )

            st.plotly_chart(
                fig_pie,
                use_container_width=True
            )

        st.dataframe(
            country_stats,
            hide_index=True,
            use_container_width=True
        )

    # ----------------------------------------------
    # UPLOAD VS DOWNLOAD
    # ----------------------------------------------

    st.divider()

    st.markdown(
        '<div class="section-heading">'
        'Traffic Direction'
        '</div>',
        unsafe_allow_html=True
    )

    direction_left, direction_right = st.columns(2)

    with direction_left:

        st.metric(
            "Outgoing data",
            human(total_upload),
            help="Data sent from your laptop to remote endpoints."
        )

    with direction_right:

        st.metric(
            "Incoming data",
            human(total_download),
            help="Data received by your laptop from remote endpoints."
        )

    # ----------------------------------------------
    # DESTINATION TABLE
    # ----------------------------------------------

    st.divider()

    st.markdown(
        '<div class="section-heading">'
        'Destination Explorer'
        '</div>',
        unsafe_allow_html=True
    )

    details = (
        df.groupby("dst_ip")
        .agg(
            Domain=("destination", "first"),
            Country=("country", "first"),
            City=("city", "first"),
            ISP=("isp", "first"),
            Upload=("bytes_up", "sum"),
            Download=("bytes_down", "sum"),
            Applications=("process", "nunique"),
            Packets=("packets", "sum"),
            Tracker=("is_tracker", "max")
        )
        .reset_index()
    )

    details["Tracker"] = details["Tracker"].map(
        lambda value: (
            "Yes"
            if pd.notna(value) and value == 1
            else "Unknown"
            if pd.isna(value)
            else "No"
        )
    )

    details["Upload"] = details["Upload"].map(human)
    details["Download"] = details["Download"].map(human)

    search = st.text_input(
        "Search destination, country, city or ISP",
        key="map_destination_search"
    )

    if search:

        mask = details.astype(str).apply(
            lambda column: column.str.contains(
                search,
                case=False,
                na=False
            )
        ).any(axis=1)

        details = details[mask]

    st.dataframe(
        details,
        hide_index=True,
        use_container_width=True,
        height=420
    )

    # ----------------------------------------------
    # DATA QUALITY
    # ----------------------------------------------

    st.divider()

    unknown_count = df[
        df["country"].isin(
            ["??", "Unknown"]
        )
    ]["dst_ip"].nunique()

    local_count = df[
        df["country"] == "LAN"
    ]["dst_ip"].nunique()

    col1, col2 = st.columns(2)

    with col1:

        st.metric(
            "Unresolved public destinations",
            unknown_count
        )

    with col2:

        st.metric(
            "Local network destinations",
            local_count
        )

    st.caption(
        "Unresolved IP addresses are excluded from the geographic map "
        "until their locations are successfully retrieved. "
        "Private network addresses do not have public geolocation."
    )


# --------------------------------------------------
# SIDEBAR
# --------------------------------------------------

with st.sidebar:

    st.title("🌐 Network Watch")

    st.caption("Global Network Monitor")

    st.divider()

    st.subheader("Map Controls")

    st.selectbox(
        "Time window",
        list(WINDOWS.keys()),
        index=1,
        key="map_window"
    )

    live = st.toggle(
        "Live refresh",
        value=True,
        key="map_live"
    )

    st.divider()

    st.caption("Map legend")

    st.markdown(
        f"""
        <span style="color:{GREEN}">●</span> Your network origin

        <span style="color:{BLUE}">●</span> Other destinations

        <span style="color:{RED}">●</span> Known trackers
        """,
        unsafe_allow_html=True
    )

    st.divider()

    st.caption(
        "Network Watch | Actual captured traffic"
    )


# --------------------------------------------------
# PAGE
# --------------------------------------------------

st.fragment(
    map_view,
    run_every=5 if live else None
)()
