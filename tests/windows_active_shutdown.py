"""Measure the frozen S8 shutdown budget during a real Windows Qt snapshot read."""

import json
import os
import sys
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from time import perf_counter
from unittest.mock import patch

from PySide6.QtCore import QThreadPool, qVersion
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

from gui import read_store
from gui.main_window import MainWindow
from gui.theme import DARK_THEME
from s8.scenarios import frozen_inputs
from tests.benchmark_s7 import wait_for, write_fixture


def run_trial(pool, limit):
    started, finished = Event(), Event()
    original = read_store.open_data_file
    close_samples = []

    @contextmanager
    def observe_read(path):
        with original(path) as file:
            is_event_snapshot = Path(path) == Path("data/events.json")
            if is_event_snapshot:
                started.set()
            try:
                yield file
            finally:
                if is_event_snapshot:
                    finished.set()

    class ObservedWindow(MainWindow):
        def closeEvent(self, event):
            if not close_samples:
                loader = self.pages["Overview"].loader
                close_samples.append(started.is_set() and not finished.is_set()
                                     and loader.running and pool.activeThreadCount() > 0)
            super().closeEvent(event)

    with patch.object(read_store, "open_data_file", observe_read):
        window = ObservedWindow()
        loader = window.pages["Overview"].loader
        result = {"status": "INCONCLUSIVE", "active_snapshot_at_close": False}
        try:
            window.show()
            wait_for(started.is_set)
            start = perf_counter()
            window.close()
            if close_samples and close_samples[0]:
                while perf_counter() - start < limit and (
                    window.isVisible() or pool.activeThreadCount() or loader.running
                ):
                    QTest.qWait(1)
                drained = not window.isVisible() and pool.activeThreadCount() == 0 and not loader.running
                elapsed = perf_counter() - start
                result = {"status": "PASS" if drained and elapsed <= limit else "FAIL",
                          "active_snapshot_at_close": True, "drained": drained,
                          "elapsed_ms": round(elapsed * 1000, 3)}
        except AssertionError as error:
            result["error"] = str(error)
        finally:
            # Cleanup is outside the measured deadline and never converts a failure to a pass.
            window.close()
            try:
                wait_for(lambda: not window.isVisible() and not pool.activeThreadCount() and not loader.running)
            except AssertionError:
                result.update(status="FAIL", cleanup_timeout=True)
        return result


def main():
    if sys.platform != "win32":
        raise SystemExit("Run this measurement on native Windows.")
    app = QApplication([])
    if app.platformName() != "windows":
        raise SystemExit("Set QT_QPA_PLATFORM=windows in an interactive session.")
    app.setQuitOnLastWindowClosed(False)
    app.setStyle("Fusion")
    app.setStyleSheet(DARK_THEME)
    pool = QThreadPool.globalInstance()
    pool.setMaxThreadCount(4)
    specification, _, hashes = frozen_inputs("held_out")
    perf = specification["performance"]
    limit = perf["criteria"]["worker_shutdown_max_seconds"]
    cwd = Path.cwd()
    trials = []
    with TemporaryDirectory(prefix="aisoc-active-shutdown-") as temporary:
        try:
            os.chdir(temporary)
            write_fixture(100_000)
            for _ in range(perf["repeats"]):
                trial = run_trial(pool, limit)
                trials.append(trial)
                if trial.get("cleanup_timeout"):
                    break
        finally:
            os.chdir(cwd)

    print(json.dumps({"qt": qVersion(), "platform": app.platformName(), "records_per_store": 100_000,
                      "deadline_ms": limit * 1000, "frozen_sha256": hashes, "trials": trials}, indent=2))
    statuses = {trial["status"] for trial in trials}
    return 1 if "FAIL" in statuses else 2 if "INCONCLUSIVE" in statuses else 0


if __name__ == "__main__":
    raise SystemExit(main())
