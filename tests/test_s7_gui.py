import json
import os
import unittest
from contextlib import ExitStack
from hashlib import sha256
from threading import Event
from time import monotonic
from unittest.mock import patch

from PySide6.QtCore import QThread, QThreadPool, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QAbstractItemView, QFrame

from agents import specialist_agents
from gui.charts import SecurityChart
from gui.config import CHART_COLORS, NAVIGATION_ITEMS
from gui.main_window import MainWindow
from gui.pages.record_page import PAGE_SIZE, RecordPage, filter_records
from gui.theme import DARK_THEME
from gui.workers import BackgroundLoader, check_cancelled
from investigation import ai_client_adapter
from response import capabilities, controller, policy, response_orchestrator, secure_tool_executor
from storage import audit_store, event_store, execution_request_store
from tests._s7_fixtures import EVENT, STAMP, IsolatedData, create_full_fixture, create_legacy_case


class QtFixture(IsolatedData, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])
        cls.app.setQuitOnLastWindowClosed(False)
        QThreadPool.globalInstance().setMaxThreadCount(4)

    def wait_for(self, predicate, message="Qt operation did not settle", timeout=4):
        limit = monotonic() + timeout
        while not predicate() and monotonic() < limit:
            QTest.qWait(5)
        self.assertTrue(predicate(), message)

    def show_window(self):
        window = MainWindow()
        window.show()
        self.addCleanup(self.close_window, window)
        self.wait_for(lambda: not window.pages["Overview"].loader.running)
        return window

    def close_window(self, window):
        window.close()
        self.wait_for(lambda: not window.isVisible())
        self.wait_for(lambda: not QThreadPool.globalInstance().activeThreadCount())

    def current_page(self, window, name, tab=None):
        window.switch_page(name)
        page = window.pages[name]
        if hasattr(page, "tabs"):
            if tab is not None:
                page.tabs.setCurrentIndex(tab)
            page = page.tabs.currentWidget()
        loader = page.background if isinstance(page, RecordPage) else page.loader
        self.wait_for(lambda: not loader.running)
        return page


class DesktopPages(QtFixture):
    def test_all_navigation_entries_and_tabs_show_writer_generated_records(self):
        create_full_fixture()
        window = self.show_window()
        self.assertEqual(tuple(window.pages), NAVIGATION_ITEMS)
        self.assertEqual(window.pages["Overview"].metric_cards["events"].value_label.text(), "1")
        self.assertEqual(window.pages["Overview"].alert_model.rowCount(), 1)
        for name, tab_sizes in {
            "Security Events": (1,), "Alerts": (1,), "Cases": (1, None, 3),
            "AI Investigation": (2, 2, 1), "Reliability": (1, 1, 1, 1),
            "Secure Tools": (6, 1, 5, None), "Audit Logs": (None,)
        }.items():
            tabs = getattr(window.pages[name], "tabs", None)
            with self.subTest(page=name):
                if tabs:
                    self.assertEqual(tabs.count(), len(tab_sizes))
            for index, expected in enumerate(tab_sizes):
                with self.subTest(page=name, tab=index):
                    page = self.current_page(window, name, index if tabs else None)
                    if not isinstance(page, RecordPage):
                        self.assertEqual(page.cards["execution_finished"].value_label.text(), "1")
                        continue
                    self.assertGreater(page.model.rowCount(), 0, page.count_label.text())
                    if expected is not None:
                        self.assertEqual(page.model.rowCount(), expected)
                    self.assertEqual(page.table.editTriggers(), QAbstractItemView.EditTrigger.NoEditTriggers)
                    page.table.selectRow(0)
                    self.assertTrue(page.details.toPlainText())

    def test_alert_related_evidence_status_and_recovery(self):
        create_full_fixture()
        window = self.show_window()
        page = self.current_page(window, "Alerts")
        page.table.selectRow(0)
        self.wait_for(lambda: not page.evidence_worker.running)
        self.assertEqual(page.related_model.rowCount(), 1)
        self.assertIn("Missing 1", page.evidence_label.text())
        original = event_store.EVENT_STORE_PATH.read_bytes()
        event_store.EVENT_STORE_PATH.write_text("[invalid")
        QTest.mouseClick(page.refresh_button, Qt.MouseButton.LeftButton)
        self.wait_for(lambda: not page.background.running)
        self.assertEqual(page.model.rowCount(), 1)
        self.assertIn("Events unavailable", page.count_label.text())
        page.table.selectRow(0)
        self.wait_for(lambda: not page.evidence_worker.running)
        self.assertIn("Unverified 2", page.evidence_label.text())
        event_store.EVENT_STORE_PATH.write_bytes(original)
        self.current_page(window, "Alerts")
        self.assertNotIn("Events unavailable", page.count_label.text())

    def test_case_selection_carries_across_all_case_tabs(self):
        primary = create_full_fixture()
        other = create_legacy_case()
        window = self.show_window()
        cases = self.current_page(window, "Cases", 0)
        row = next(i for i in range(cases.model.rowCount())
                   if cases.model.get_record(i)["case_id"] == primary)
        cases.table.selectRow(row)
        for name, tab in (("Cases", 1), ("Cases", 2), ("AI Investigation", 1), ("Reliability", 3)):
            page = self.current_page(window, name, tab)
            self.assertEqual(page.case_selector.currentText(), primary)
            self.assertGreater(page.model.rowCount(), 0)
        page.case_selector.setCurrentText(other)
        self.wait_for(lambda: not page.background.running)
        self.assertEqual(page.model.rowCount(), 0)
        reports = self.current_page(window, "AI Investigation", 0)
        self.assertEqual(reports.case_selector.currentText(), other)
        self.assertEqual(reports.model.rowCount(), 0)

    def test_removed_selected_case_does_not_fall_through_to_another_case(self):
        primary = create_full_fixture()
        other = create_legacy_case()
        window = self.show_window()
        window.case_selection.select(primary)
        page = self.current_page(window, "AI Investigation", 0)
        (self.data / "cases" / f"{primary}.json").unlink()
        QTest.mouseClick(page.refresh_button, Qt.MouseButton.LeftButton)
        self.wait_for(lambda: not page.background.running)
        self.assertEqual(page.count_label.text(), "Selected case unavailable")
        self.assertEqual(page.model.rowCount(), 0)
        page.case_selector.setCurrentText(other)
        self.wait_for(lambda: not page.background.running)
        self.assertEqual(page.case_selector.currentText(), other)

    def test_paging_and_debounced_search_reach_records_beyond_page_one(self):
        self.data.mkdir()
        event_store.EVENT_STORE_PATH.write_text(json.dumps([
            {"event_uid": f"EV-{index}", "timestamp": STAMP,
             "event_type": f"type-{index}", "severity": "HIGH"}
            for index in range(PAGE_SIZE + 5)
        ]))
        page = self.current_page(self.show_window(), "Security Events")
        self.assertEqual(page.model.rowCount(), PAGE_SIZE)
        QTest.mouseClick(page.next_button, Qt.MouseButton.LeftButton)
        self.assertEqual(page.model.rowCount(), 5)
        QTest.mouseClick(page.previous_button, Qt.MouseButton.LeftButton)
        with patch("gui.pages.record_page.filter_records", wraps=filter_records) as filtering:
            QTest.keyClicks(page.search_input, f"type-{PAGE_SIZE + 4}")
            self.assertEqual(filtering.call_count, 0)
            self.wait_for(lambda: page.model.rowCount() == 1)
            self.assertEqual(filtering.call_count, 1)
            self.assertEqual(page.model.get_record(0)["event_uid"], f"EV-{PAGE_SIZE + 4}")

    def test_overview_auto_refresh_timer_stops_while_hidden(self):
        window = self.show_window()
        overview = window.pages["Overview"]
        overview.auto_refresh.setChecked(True)
        self.assertTrue(overview.timer.isActive())
        window.switch_page("Cases")
        self.assertFalse(overview.timer.isActive())
        window.switch_page("Overview")
        self.assertTrue(overview.timer.isActive())

    def test_charts_use_utc_labels_colors_and_reuse_chart(self):
        widget = SecurityChart()
        chart = widget.chart()
        widget.show_distribution("Reliability", {"Eligible": 1, "Excluded": 2})
        colors = {item.label().split(":")[0].upper(): item.color().name()
                  for item in chart.series()[0].slices()}
        self.assertEqual(colors["ELIGIBLE"], CHART_COLORS["ELIGIBLE"].lower())
        self.assertEqual(colors["EXCLUDED"], CHART_COLORS["EXCLUDED"].lower())
        widget.show_trend("UTC", [(0, 1), (86_400_000, 3)])
        self.assertEqual(chart.axes(Qt.Orientation.Horizontal)[0].categoriesLabels(), ["01 Jan", "02 Jan"])
        self.assertEqual(len(chart.series()), 1)
        widget.show_distribution("Empty", {})
        self.assertIs(chart, widget.chart())
        self.assertEqual(chart.series(), [])
        self.assertEqual(chart.axes(), [])


class DesktopBoundaries(QtFixture):
    def test_all_pages_read_only_with_no_approval_signing_ai_or_execution(self):
        create_full_fixture()
        def data_snapshot():
            return {
                path.relative_to(self.root): (
                    (sha256(path.read_bytes()).hexdigest(), path.stat().st_mtime_ns)
                    if path.is_file() else None
                )
                for path in self.root.rglob("*")
            }

        snapshot = data_snapshot()
        with ExitStack() as stack:
            guarded = [
                stack.enter_context(patch.object(module, name, side_effect=AssertionError(name)))
                for module, name in (
                    (controller, "propose_case_response"), (controller, "execute_approved_case_response"),
                    (capabilities, "sign_capability"), (response_orchestrator, "run_secure_read_workflow"),
                    (secure_tool_executor, "execute_secure_tool"), (execution_request_store, "load_execution_request"),
                    (policy, "evaluate_policy"), (audit_store, "write_audit_event"),
                    (specialist_agents, "get_client"), (ai_client_adapter, "create_ai_client")
                )
            ]
            guarded.append(stack.enter_context(patch("openai.OpenAI", side_effect=AssertionError("AI"))))
            window = self.show_window()
            for name in NAVIGATION_ITEMS:
                tabs = getattr(window.pages[name], "tabs", None)
                for index in range(tabs.count() if tabs else 1):
                    self.current_page(window, name, index if tabs else None)
            self.close_window(window)
            for mock in guarded:
                mock.assert_not_called()
        self.assertEqual(snapshot, data_snapshot())

    def test_worker_ignores_superseded_result_and_runs_latest_only(self):
        background = BackgroundLoader()
        started, release = Event(), Event()
        received, errors, calls = [], [], []
        background.result.connect(received.append)
        background.error.connect(errors.append)

        def old():
            self.assertIsNot(QThread.currentThread(), self.app.thread())
            started.set()
            release.wait(3)
            check_cancelled()
            raise ValueError("stale error")

        try:
            background.start(old)
            self.wait_for(started.is_set)
            background.start(lambda: calls.append("intermediate"))
            background.start(lambda: "latest")
        finally:
            release.set()
        self.wait_for(lambda: not background.running)
        self.assertEqual(received, ["latest"])
        self.assertEqual(errors, [])
        self.assertEqual(calls, [])

    def test_closing_while_read_in_flight_is_responsive_and_drains_workers(self):
        window = self.show_window()
        page = window.pages["Security Events"]
        started, release = Event(), Event()

        def slow_read():
            started.set()
            release.wait(3)
            check_cancelled()
            return []

        page.loader = slow_read
        try:
            window.switch_page("Security Events")
            self.wait_for(started.is_set)
            started_close = monotonic()
            window.close()
            self.assertLess(monotonic() - started_close, 0.5)
            self.assertTrue(window.isVisible())
            self.assertTrue(window.closing)
        finally:
            release.set()
        self.wait_for(lambda: not window.isVisible())
        self.assertFalse(QThreadPool.globalInstance().activeThreadCount())

    def test_stale_case_worker_cannot_replace_new_case_rows(self):
        primary = create_full_fixture()
        other = create_legacy_case()
        window = self.show_window()
        page = window.pages["AI Investigation"].tabs.widget(0)
        window.case_selection.select(primary)
        started, release = Event(), Event()

        def slow_or_current(case_id):
            if case_id == primary:
                started.set()
                release.wait(3)
            return [{"case_id": case_id}]

        page.loader = slow_or_current
        try:
            window.switch_page("AI Investigation")
            self.wait_for(started.is_set)
            window.case_selection.select(other)
        finally:
            release.set()
        self.wait_for(lambda: not page.background.running)
        self.assertEqual(page.case_selector.currentText(), other)
        self.assertEqual(page.model.get_record(0)["case_id"], other)

    @unittest.skipUnless(os.environ.get("AISOC_TEST_REAL_DISPLAY") == "1", "Real-display pass")
    def test_wslg_window_is_exposed_and_renders_every_page(self):
        create_full_fixture()
        self.addCleanup(self.app.setStyleSheet, self.app.styleSheet())
        self.app.setStyleSheet(DARK_THEME)
        window = self.show_window()
        if os.name == "nt":
            self.assertEqual(self.app.platformName(), "windows")
        else:
            self.assertNotIn(self.app.platformName(), ("offscreen", "minimal"))
        self.wait_for(lambda: window.windowHandle().isExposed(), "Qt did not expose the window")
        window.resize(1000, 650)
        sidebar = window.findChild(QFrame, "sidebar")
        self.assertIsNotNone(sidebar)
        self.assertEqual(sidebar.grab().toImage().pixelColor(4, 4).name(), "#111827")
        for name in NAVIGATION_ITEMS:
            page = self.current_page(window, name)
            self.assertTrue(page.isVisible())
            self.assertFalse(page.grab().isNull())
