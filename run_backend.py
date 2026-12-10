"""
run_backend.py - starts the live pipeline. Run it as admin / root (sniffing needs it):

    python run_backend.py

Starts capture (Member A), then enrichment (B) and analysis (C) if their modules
exist yet. Everything works on the live traffic of this laptop; nothing is faked.
"""
import importlib
import threading
import time

import capture
import store


def _start_optional(module_name, func_name):
    try:
        func = getattr(importlib.import_module(module_name), func_name)
    except (ImportError, AttributeError) as e:
        print(f"[backend] {module_name}.{func_name} not started ({e})")
        return
    threading.Thread(target=func, daemon=True, name=module_name).start()
    print(f"[backend] {module_name} started")


if __name__ == "__main__":
    store.init_db()
    capture.start_capture()
    print("[backend] capture started")
    _start_optional("enrich", "run_enrichment_loop")
    _start_optional("analyze", "run_analysis_loop")
    print("[backend] running, press Ctrl+C to stop")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        capture.stop_capture()