"""Measure synthetic desktop load in a disposable data directory."""

import argparse
import json
import os
from math import ceil
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic

from PySide6.QtCore import QTimer
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

from gui.main_window import MainWindow
from tests._s7_fixtures import STAMP

_app = None


def write_fixture(count):
    data = Path("data")
    (data / "audit").mkdir(parents=True)
    with (data / "events.json").open("w", encoding="utf-8") as events, (
        data / "audit" / "audit.jsonl"
    ).open("w", encoding="utf-8") as audit:
        events.write("[")
        for index in range(count):
            if index:
                events.write(",\n")
            events.write(json.dumps({
                "event_uid": f"EVENT-{index}", "timestamp": STAMP,
                "source": "synthetic", "event_type": "authentication_failure",
                "severity": "HIGH", "host": "bench-host", "src_ip": "192.0.2.5",
                "user": f"account-{index:06d}", "raw_event": {"sample": "synthetic"},
            }))
            audit.write(json.dumps({
                "event_type": "S6_TOOL_EXECUTION_FINISHED", "timestamp": STAMP,
                "case_id": "CASE-BENCH", "details": {
                    "request_id": f"REQ-{index}", "tool_name": "QUERY_EVENT", "status": "COMPLETED"
                }
            }) + "\n")
        events.write("]")
    (data / "alerts.json").write_text("[]", encoding="utf-8")


def wait_for(predicate, timeout=25):
    deadline = monotonic() + timeout
    while not predicate() and monotonic() < deadline:
        QTest.qWait(5)
    if not predicate():
        raise AssertionError("Benchmark operation timed out")


def p95(samples):
    ordered = sorted(samples)
    return round(ordered[ceil(0.95 * len(ordered)) - 1] * 1000, 1)


def memory_kib(key):
    path = Path("/proc/self/status")
    if path.exists():
        for line in path.read_text().splitlines():
            if line.startswith(key + ":"):
                return int(line.split()[1])
    return None


def run_benchmark(count, repetitions, parent=None):
    cwd = Path.cwd()
    global _app
    _app = QApplication.instance() or QApplication([])
    _app.setQuitOnLastWindowClosed(False)
    with TemporaryDirectory(prefix="aisoc-s7-load-", dir=parent) as root:
        os.chdir(root)
        try:
            write_fixture(count)
            heartbeat, refreshes, queries = [], [], []
            timer = QTimer(interval=20)
            previous = monotonic()

            def beat():
                nonlocal previous
                now = monotonic()
                heartbeat.append(now - previous)
                previous = now

            timer.timeout.connect(beat)
            timer.start()
            started = monotonic()
            window = MainWindow()
            try:
                window.show()
                overview = window.pages["Overview"]
                wait_for(lambda: not overview.loader.running)
                cold_ms = round((monotonic() - started) * 1000, 1)
                if overview.metric_cards["events"].value_label.text() != str(count):
                    raise AssertionError("Overview failed to load the event fixture")
                if overview.metric_cards["audit"].value_label.text() != str(count):
                    raise AssertionError("Overview failed to count the audit fixture")

                window.switch_page("Audit Logs")
                audit_page = window.pages["Audit Logs"]
                wait_for(lambda: not audit_page.background.running)
                if len(audit_page.records) != count or audit_page.model.rowCount() > 200:
                    raise AssertionError("Audit snapshot or pagination is incorrect")
                window.switch_page("Security Events")
                page = window.pages["Security Events"]
                wait_for(lambda: not page.background.running)
                steady_start_kib = memory_kib("VmRSS")
                for index in range(repetitions):
                    page.search_input.clear()
                    refresh_start = monotonic()
                    page.refresh_data()
                    wait_for(lambda: not page.background.running)
                    refreshes.append(monotonic() - refresh_start)
                    if len(page.records) != count or page.model.rowCount() > 200:
                        raise AssertionError("Event snapshot or pagination is incorrect")

                    query_start = monotonic()
                    page.search_input.setText(f"account-{count - index - 1:06d}")
                    wait_for(lambda: page.model.rowCount() == 1)
                    queries.append(monotonic() - query_start)

                close_start = monotonic()
                window.close()
                wait_for(lambda: not window.isVisible())
                close_ms = round((monotonic() - close_start) * 1000, 1)
                return {
                    "records_per_store": count, "samples": repetitions,
                    "cold_dashboard_ms": cold_ms,
                    "refresh_p95_ms": p95(refreshes), "search_p95_ms": p95(queries),
                    "heartbeat_p95_ms": p95(heartbeat), "heartbeat_max_ms": round(max(heartbeat) * 1000, 1),
                    "peak_rss_kib": memory_kib("VmHWM"), "steady_start_rss_kib": steady_start_kib,
                    "steady_end_rss_kib": memory_kib("VmRSS"), "close_ms": close_ms,
                }
            finally:
                timer.stop()
                window.close()
                wait_for(lambda: not window.isVisible())
        finally:
            os.chdir(cwd)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("count", type=int, choices=(1000, 10_000, 100_000))
    parser.add_argument("--repetitions", type=int, default=7, choices=range(1, 11))
    parser.add_argument("--fixture-parent", type=Path)
    args = parser.parse_args()
    parent = args.fixture_parent.resolve() if args.fixture_parent else None
    print(json.dumps(run_benchmark(args.count, args.repetitions, parent), sort_keys=True))


if __name__ == "__main__":
    main()
