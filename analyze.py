"""
analyze.py
Member C - Network Watch

Analyses captured network flows and generates alerts.
"""

import time
import math
from collections import deque

import store


CHECK_INTERVAL = 5

# Configurable thresholds
LARGE_UPLOAD_THRESHOLD = 5 * 1024 * 1024
TRACKER_UPLOAD_THRESHOLD = 512 * 1024

# Keep track of recently processed flows.
# The maximum size prevents unlimited memory growth.
MAX_PROCESSED_FLOWS = 10000

_processed = set()
_processed_order = deque()


def safe_number(value, default=0):
    """
    Safely converts a value into a number.
    Handles None, NaN and invalid values.
    """

    try:
        number = float(value)

        if math.isnan(number) or math.isinf(number):
            return default

        return number

    except (TypeError, ValueError):
        return default


def already_processed(key):
    """
    Checks whether a flow has already generated an alert.
    """

    if key in _processed:
        return True

    _processed.add(key)
    _processed_order.append(key)

    if len(_processed_order) > MAX_PROCESSED_FLOWS:
        oldest = _processed_order.popleft()
        _processed.discard(oldest)

    return False


def analyze_flows():

    flows = store.get_flows(since_seconds=60)

    if flows.empty:
        return

    for _, flow in flows.iterrows():

        timestamp = flow.get("window_start")
        process = str(flow.get("process") or "Unknown")
        destination = str(flow.get("dst_ip") or "Unknown")

        bytes_up = safe_number(flow.get("bytes_up"))
        is_tracker = safe_number(flow.get("is_tracker"))

        key = (
            str(timestamp),
            process,
            destination,
            int(is_tracker)
        )

        if already_processed(key):
            continue

        # Alert 1: Large upload to any destination.
        if bytes_up >= LARGE_UPLOAD_THRESHOLD:

            store.add_alert(
                process,
                "high",
                "Large Upload",
                (
                    f"{process} uploaded "
                    f"{bytes_up / (1024 * 1024):.2f} MB "
                    f"to {destination}"
                )
            )

        # Alert 2: Significant upload to a known tracker.
        elif is_tracker == 1 and bytes_up >= TRACKER_UPLOAD_THRESHOLD:

            store.add_alert(
                process,
                "warn",
                "Tracker Upload",
                (
                    f"{process} sent "
                    f"{bytes_up / 1024:.2f} KB "
                    f"to tracker {destination}"
                )
            )


def run_analysis_loop():

    print("[analyze] Analysis loop started.")

    while True:

        try:
            analyze_flows()

        except Exception as error:
            print(f"[analyze] Analysis error: {error}")

        time.sleep(CHECK_INTERVAL)


if __name__ == "__main__":

    print("Running Network Watch analysis...")

    try:
        run_analysis_loop()

    except KeyboardInterrupt:
        print("Analysis stopped.")