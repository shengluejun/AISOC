
import importlib
import inspect
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from telemetry.security_event import SecurityEvent
from telemetry.security_alert import SecurityAlert

from storage import event_store
from storage import alert_manager

from detection.correlation_engine import (
    detect_brute_force,
    detect_password_spraying
)

class AISOCRegressionTests(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        root = Path(self.temp_dir.name)

        event_patch = patch.object(
            event_store,
            "EVENT_STORE_PATH",
            root / "events.json"
        )

        alert_patch = patch.object(
            alert_manager,
            "ALERT_STORE_PATH",
            root / "alerts.json"
        )

        event_patch.start()
        alert_patch.start()

        self.addCleanup(event_patch.stop)
        self.addCleanup(alert_patch.stop)

    def make_event(
        self,
        uid,
        timestamp="2026-11-10T10:00:00+00:00"
    ):
        return SecurityEvent(
            timestamp=timestamp,
            source="regression_test",
            event_type="authentication_failure",
            host="test-host",
            src_ip="192.0.2.10",
            dst_ip="192.0.2.20",
            user="alice",
            severity=2,
            message=f"Test event {uid}",
            raw_event={"test_id": uid},
            event_uid=uid
        )

    def make_alert(self, uid):
        return SecurityAlert(
            alert_id=f"REG-{uid}",
            title="Regression Test Alert",
            severity="HIGH",
            source="regression_test",
            timestamp="2026-11-10T10:00:00+00:00",
            description="Regression test only",
            related_ips=["192.0.2.10"],
            related_users=["alice"],
            related_hosts=["test-host"],
            event_ids=[uid]
        )

    def test_01_core_s1_modules_import(self):
        modules = [
            "telemetry.security_event",
            "telemetry.security_alert",
            "storage.event_store",
            "storage.alert_manager",
            "storage.case_manager",
            "storage.audit_store",
            "detection.correlation_engine",
            "detection.pipeline",
            "investigation.alert_investigation",
            "soc_pipeline"
        ]

        for module in modules:
            with self.subTest(module=module):
                imported = importlib.import_module(module)
                self.assertIsNotNone(imported)

    def test_02_critical_interfaces_exist(self):
        interfaces = {
            "storage.event_store": [
                "save_event",
                "get_event",
                "load_events",
                "search_events"
            ],
            "storage.alert_manager": [
                "save_alert",
                "get_alert",
                "update_alert_status"
            ],
            "detection.correlation_engine": [
                "detect_brute_force",
                "detect_password_spraying",
                "correlate_events"
            ],
            "investigation.alert_investigation": [
                "run_alert_investigation"
            ],
            "soc_pipeline": [
                "ingest_telemetry",
                "investigate_soc_alert"
            ]
        }

        for module_name, names in interfaces.items():
            module = importlib.import_module(module_name)

            for name in names:
                with self.subTest(
                    module=module_name,
                    function=name
                ):
                    self.assertTrue(
                        callable(getattr(module, name, None))
                    )

    def test_03_event_store_persistence(self):
        event = self.make_event("reg-event-001")

        self.assertTrue(event_store.save_event(event))

        stored = event_store.get_event(
            "reg-event-001"
        )

        self.assertIsNotNone(stored)
        self.assertEqual(
            stored["event_uid"],
            "reg-event-001"
        )

    def test_04_event_deduplication(self):
        event = self.make_event("reg-event-002")

        self.assertTrue(event_store.save_event(event))
        self.assertFalse(event_store.save_event(event))

        self.assertEqual(
            len(event_store.load_events()),
            1
        )

    def test_05_event_search(self):
        event_store.save_event(
            self.make_event("reg-event-003")
        )

        results = event_store.search_events(
            src_ip="192.0.2.10",
            user="alice"
        )

        self.assertEqual(len(results), 1)
        self.assertEqual(
            results[0]["event_uid"],
            "reg-event-003"
        )

    @patch(
        "storage.alert_manager.write_audit_event"
    )
    def test_06_alert_persistence(self, mock_audit):
        alert = self.make_alert("reg-event-004")

        result = alert_manager.save_alert(alert)

        self.assertTrue(result["created"])

        stored = alert_manager.get_alert(
            alert.alert_id
        )

        self.assertIsInstance(stored, dict)
        self.assertEqual(
            stored["alert_id"],
            alert.alert_id
        )

        mock_audit.assert_called()

    @patch(
        "storage.alert_manager.write_audit_event"
    )
    def test_07_alert_deduplication(self, mock_audit):
        alert = self.make_alert("reg-event-005")

        first = alert_manager.save_alert(alert)
        second = alert_manager.save_alert(alert)

        self.assertTrue(first["created"])
        self.assertFalse(second["created"])

        self.assertEqual(
            len(alert_manager.load_alerts()),
            1
        )

    @patch(
        "storage.alert_manager.write_audit_event"
    )
    def test_08_invalid_alert_status_blocked(
        self,
        mock_audit
    ):
        alert = self.make_alert("reg-event-006")
        alert_manager.save_alert(alert)

        with self.assertRaises(ValueError):
            alert_manager.update_alert_status(
                alert.alert_id,
                "INVALID_STATUS"
            )

    @patch(
        "storage.alert_manager.write_audit_event"
    )
    def test_09_closed_status_requires_approval(
        self,
        mock_audit
    ):
        alert = self.make_alert("reg-event-007")
        alert_manager.save_alert(alert)

        alert_manager.update_alert_status(
            alert.alert_id,
            "TRIAGED"
        )

        alert_manager.update_alert_status(
            alert.alert_id,
            "INVESTIGATING"
        )

        with self.assertRaises(PermissionError):
            alert_manager.update_alert_status(
                alert.alert_id,
                "CLOSED"
            )

        stored = alert_manager.get_alert(
            alert.alert_id
        )

        self.assertEqual(
            stored["status"],
            "INVESTIGATING"
        )

    def test_10_invalid_timestamps_are_ignored(self):
        events = []

        for index in range(6):
            event = self.make_event(
                f"invalid-{index}",
                timestamp="not-a-timestamp"
            )
            events.append(event.to_dict())

        self.assertEqual(
            detect_brute_force(events),
            []
        )

        self.assertEqual(
            detect_password_spraying(events),
            []
        )

    def test_11_brute_force_window_boundary(self):
        events = []

        for index, minute in enumerate(
            [0, 4, 8, 12, 16]
        ):
            event = self.make_event(
                f"window-{index}",
                timestamp=(
                    "2026-11-10T10:"
                    f"{minute:02d}:00+00:00"
                )
            )

            events.append(event.to_dict())

        self.assertEqual(
            detect_brute_force(events),
            []
        )

    def test_12_missing_alert_fails_safely(self):
        from soc_pipeline import investigate_soc_alert

        result = investigate_soc_alert(
            "NONEXISTENT-REGRESSION-ALERT",
            use_ai=False
        )

        self.assertFalse(result["success"])

    def test_13_event_model_contract(self):
        event = self.make_event("reg-event-013")

        data = event.to_dict()

        self.assertEqual(
            data["event_uid"],
            "reg-event-013"
        )

        self.assertTrue(event.fingerprint())

    def test_14_alert_model_contract(self):
        alert = self.make_alert("reg-event-014")

        data = alert.to_dict()

        self.assertEqual(
            data["alert_id"],
            "REG-reg-event-014"
        )

        self.assertEqual(
            data["status"],
            "NEW"
        )

    def test_15_no_automatic_response_execution(self):
        from soc_pipeline import ingest_telemetry

        source = inspect.getsource(ingest_telemetry)

        self.assertNotIn(
            "execute_response(",
            source
        )

        self.assertNotIn(
            "execute_action(",
            source
        )

if __name__ == "__main__":
    unittest.main()