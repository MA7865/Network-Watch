"""ui.py - NetWatch design system: colours, CSS, KPI cards, pills, tables, chart style."""
import html
import time

import pandas as pd
import streamlit as st

CARD, BORDER, MUTED = "#121828", "#232b3d", "#8b95aa"
BLUE, GREEN, TEAL, PURPLE = "#4F8BF9", "#2BB673", "#3DD6D0", "#8B7CF6"
ORANGE, RED, AMBER = "#E8793A", "#E5484D", "#E5A93C"
SEVERITY = {"high": RED, "warn": AMBER, "info": BLUE}
GRADE = {"A": GREEN, "B": TEAL, "C": AMBER, "D": ORANGE, "F": RED}
PALETTE = [BLUE, TEAL, PURPLE, ORANGE, GREEN, AMBER, "#E86AA6", "#6FA8DC", "#9AA4B8"]

_CSS = """<style>
#MainMenu, footer {visibility: hidden;}
header[data-testid="stHeader"] {background: transparent;}
.block-container {padding: 1.8rem 2.2rem 3rem; max-width: 1500px;}
section[data-testid="stSidebar"] {background: #0d1322; border-right: 1px solid @BORDER;}
[data-testid="stSidebarNav"] a {border-radius: 10px; padding: .4rem .7rem; margin: 2px 0;}
[data-testid="stSidebarNav"] a[aria-current="page"] {background: rgba(79,139,249,.16); border-left: 3px solid @BLUE;}
h1 a, h2 a, h3 a, h4 a {display: none !important;}
div[class*="st-key-nwcard"] {background: @CARD; border: 1px solid @BORDER !important; border-radius: 14px; padding: .35rem .6rem;}
div[data-testid="stTabs"] button[aria-selected="true"] {color: @BLUE;}
.nw-hero h1 {font-size: 1.9rem; font-weight: 700; margin: 0; padding: 0;}
.nw-hero .sub {color: @MUTED; font-size: .92rem; margin: 2px 0 .9rem;}
.nw-pill {display: inline-block; padding: 3px 12px; border-radius: 999px; font-size: .75rem; font-weight: 600; border: 1px solid;}
.nw-kpi {background: @CARD; border: 1px solid @BORDER; border-radius: 14px; padding: 14px 16px; height: 100%;}
.nw-kpi .t {font-size: .8rem; color: @MUTED;}
.nw-kpi .v {font-size: 1.9rem; font-weight: 650; line-height: 1.25;}
.nw-kpi .d {font-size: .78rem; margin-bottom: 4px;}
.nw-badge {display: inline-block; padding: 2px 10px; border-radius: 999px; font-size: .72rem; font-weight: 700; letter-spacing: .03em;}
.nw-table {width: 100%; border-collapse: collapse; font-size: .86rem;}
.nw-table th {text-align: left; color: @MUTED; font-weight: 600; font-size: .7rem; text-transform: uppercase; letter-spacing: .05em; padding: 8px 10px; border-bottom: 1px solid @BORDER;}
.nw-table td {padding: 9px 10px; border-bottom: 1px solid #1a2133; vertical-align: middle;}
.nw-table tr:hover td {background: #161d30;}
.nw-bar {display: inline-block; width: 110px; height: 7px; background: #1d2538; border-radius: 99px; vertical-align: middle; overflow: hidden; margin-right: 8px;}
.nw-bar.wide {display: block; width: 100%; margin: 0;}
.nw-bar > div {height: 100%; border-radius: 99px;}
</style>"""
for _token, _value in {"@CARD": CARD, "@BORDER": BORDER, "@MUTED": MUTED, "@BLUE": BLUE}.items():
    _CSS = _CSS.replace(_token, _value)


def setup(title):
    """Call first on every page, in place of st.set_page_config."""
    st.set_page_config(page_title=f"NetWatch | {title}", layout="wide")
    st.markdown(_CSS, unsafe_allow_html=True)


def hero(title, subtitle=""):
    st.markdown(f'<div class="nw-hero"><h1>{title}</h1><div class="sub">{subtitle}</div></div>',
                unsafe_allow_html=True)


def status(live):
    color, text = (GREEN, "LIVE") if live else (AMBER, "WAITING FOR TRAFFIC")
    st.markdown(f'<div style="text-align:right;margin-bottom:.6rem"><span class="nw-pill" '
                f'style="color:{color};border-color:{color}55;background:{color}1a">'
                f'● {text} &nbsp;·&nbsp; {time.strftime("%H:%M:%S")}</span></div>', unsafe_allow_html=True)


def esc(text):
    return html.escape(str(text))


def human(n):
    n = float(n)
    for unit in ("B", "KB", "MB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


def spark(values, color, w=120, h=32):
    vals = [float(v) for v in values]
    if len(vals) < 2:
        return ""
    lo, hi = min(vals), max(vals)
    span = (hi - lo) or 1
    pts = " ".join(f"{i * w / (len(vals) - 1):.1f},{h - 3 - (v - lo) / span * (h - 6):.1f}"
                   for i, v in enumerate(vals))
    return (f'<svg width="100%" height="{h}" viewBox="0 0 {w} {h}" preserveAspectRatio="none">'
            f'<polyline points="{pts}" fill="none" stroke="{color}" stroke-width="2" '
            f'vector-effect="non-scaling-stroke"/></svg>')


def kpi_row(items):
    """items: dicts with title, value, and optionally series, color, note."""
    for col, it in zip(st.columns(len(items)), items):
        color = it.get("color", BLUE)
        col.markdown(f'<div class="nw-kpi"><div class="t">{it["title"]}</div><div class="v">{it["value"]}</div>'
                     f'<div class="d" style="color:{color}">{it.get("note", "")}</div>'
                     f'{spark(it.get("series", ()), color)}</div>', unsafe_allow_html=True)


def badge(text, color):
    return (f'<span class="nw-badge" style="background:{color}26;color:{color};'
            f'border:1px solid {color}66">{text}</span>')


def bar(pct, color, wide=False):
    pct = max(0.0, min(100.0, float(pct)))
    width = max(pct, 2) if pct > 0 else 0
    return f'<span class="nw-bar{" wide" if wide else ""}"><div style="width:{width}%;background:{color}"></div></span>'


def table(headers, rows):
    """Cells must already be HTML-safe: wrap raw text in ui.esc()."""
    head = "".join(f"<th>{h}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    st.markdown(f'<table class="nw-table"><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>',
                unsafe_allow_html=True)


def top_other(df, label, value, n=6):
    """Keep the n biggest slices and merge the rest into 'Other' so donuts stay readable."""
    d = df.sort_values(value, ascending=False)
    if len(d) <= n:
        return d
    rest = pd.DataFrame({label: ["Other"], value: [d.iloc[n:][value].sum()]})
    return pd.concat([d.iloc[:n], rest], ignore_index=True)


def style(fig, height=300, legend=False):
    fig.update_layout(height=height, margin=dict(l=0, r=0, t=8, b=0), showlegend=legend, colorway=PALETTE,
                      paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                      font=dict(color="#c5cde0", size=12), hoverlabel=dict(bgcolor=CARD),
                      legend=dict(orientation="h", y=-0.08, x=0, title=None))
    fig.update_xaxes(gridcolor=BORDER, zerolinecolor=BORDER, title=None)
    fig.update_yaxes(gridcolor=BORDER, zerolinecolor=BORDER, title=None)
    return fig


def card(title, fig, key, height=300, legend=False, note=""):
    with st.container(border=True, key=f"nwcard_{key}"):
        hint = f" <span style='color:{MUTED};font-size:.8rem;float:right'>{note}</span>" if note else ""
        st.markdown(f"**{title}**{hint}", unsafe_allow_html=True)
        st.plotly_chart(style(fig, height, legend), key=key)