"""
NetWatch home page (starter written by Member A; Member C owns app.py).

Run the whole app from the repo root:
    python -m streamlit run app.py
Streamlit finds the pages in pages/ and lists them in the sidebar.
"""
import time

import streamlit as st

import store

st.set_page_config(page_title="NetWatch", layout="wide")

st.title("NetWatch")
st.caption("Who is this laptop talking to? Live packets from this machine, matched to apps, "
           "destinations and trackers. Nothing is simulated.")

flows = store.get_flows(since_seconds=300)
if flows.empty:
    st.warning("No traffic captured in the last 5 minutes. Start the backend "
               "(python run_backend.py, as admin) and use the internet for a few seconds.")
elif time.time() - flows["window_start"].max() > 30:
    st.warning("The capture looks paused: no new traffic in the last 30 seconds.")
else:
    st.success(f"Capture is running: {flows['process'].nunique()} apps and "
               f"{flows['dst_ip'].nunique()} destinations in the last 5 minutes.")

cards = [
    ("pages/1_Live_Traffic.py", "Live Traffic", "Speeds, apps, protocols and who receives your data."),
    ("pages/2_Map.py", "Map and Destinations", "Where in the world your traffic goes."),
    ("pages/3_Alerts.py", "Alerts and Scorecard", "Unusual uploads, new trackers and a privacy grade per app."),
]
for col, (path, title, text) in zip(st.columns(3), cards):
    with col.container(border=True):
        st.subheader(title)
        st.write(text)
        st.page_link(path, label=f"Open {title}")