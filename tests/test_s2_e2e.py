
import unittest
import tempfile

from pathlib import Path
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from telemetry.security_event import SecurityEvent

from storage import (
    event_store,
    alert_manager,
    audit_store,
    case_manager
)

from memory import investigation_memory as memory

from soc_pipeline import ingest_telemetry
from memory.s2_investigation import run_s2_investigation


BASE = datetime(
    2026, 11, 10, 0, 0,
    tzinfo=timezone.utc
)


class TestS2EndToEnd(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

        self.root = Path(self.tmp.name)

        patches = [
            patch.object(
                event_store,
                "EVENT_STORE_PATH",
                self.root / "events.json"
            ),
            patch.object(
                alert_manager,
                "ALERT_STORE_PATH",
                self.root / "alerts.json"
            ),
            patch.object(
                audit_store,
                "AUDIT_DIR",
                str(self.root / "audit")
            ),
            patch.object(
                audit_store,
                "AUDIT_FILE",
                str(self.root / "audit" / "audit.jsonl")
            ),
            patch.object(
                case_manager,
                "CASE_DIR",
                str(self.root / "cases")
            ),
            patch.object(
                memory,
                "MEMORY_STORE_PATH",
                self.root / "memory.json"
            )
        ]

        for patcher in patches:
            patcher.start()
            self.addCleanup(patcher.stop)

    def make_events(
        self,
        batch,
        user,
        ip="192.0.2.10",
        host="lab-pc"
    ):
        events = []

        for index in range(5):

            timestamp = BASE + timedelta(
                hours=batch,
                seconds=index * 20
            )

            event = SecurityEvent(
                timestamp=timestamp.isoformat(),
                source="windows_security",
                event_type="authentication_failure",
                host=host,
                src_ip=ip,
                user=user,
                event_id_source=(
                    f"{host}:Security:"
                    f"{batch * 1000 + index}"
                )
            )

            events.append(event)

        return events

    def create_alert(
        self,
        batch,
        user,
        ip="192.0.2.10",
        host="lab-pc"
    ):
        events = self.make_events(
            batch=batch,
            user=user,
            ip=ip,
            host=host
        )

        result = ingest_telemetry(
            "normalized",
            events=events
        )

        self.assertTrue(result["success"])

        self.assertEqual(
            result["saved_events"], 5
        )

        alerts = [
            alert
            for alert in result["created_alerts"]
            if alert["title"] == "Possible Account Brute Force"
            and user in alert.get("related_users", [])
        ]

        self.assertTrue(
            alerts,
            "Expected brute force alert was not created."
        )

        return alerts[0]["alert_id"]

    def investigate(self, batch, user, **kwargs):
        alert_id = self.create_alert(
            batch=batch,
            user=user,
            **kwargs
        )

        result = run_s2_investigation(
            alert_id,
            use_ai=False
        )

        self.assertTrue(result["success"])
        self.assertTrue(result["s2_success"])

        return result

    def test_01_first_investigation(self):
        result = self.investigate(
            batch=0,
            user="alice"
        )

        self.assertTrue(result["memory_saved"])

        self.assertEqual(
            result["historical_correlations"],
            []
        )

        case_id = result["case_id"]

        self.assertTrue(
            case_manager.load_case(case_id)["success"]
        )

        self.assertIsNotNone(
            memory.get_memory(case_id)
        )

    def test_02_two_real_investigations(self):
        first = self.investigate(
            batch=0,
            user="alice"
        )

        second = self.investigate(
            batch=1,
            user="bob"
        )

        self.assertNotEqual(
            first["case_id"],
            second["case_id"]
        )

        self.assertNotEqual(
            first["alert_id"],
            second["alert_id"]
        )

        correlations = second[
            "historical_correlations"
        ]

        self.assertEqual(len(correlations), 1)

        self.assertEqual(
            correlations[0]["case_id"],
            first["case_id"]
        )

        self.assertEqual(
            correlations[0]["correlation_score"],
            70
        )

        self.assertEqual(
            correlations[0]["correlation_level"],
            "STRONG"
        )

        self.assertEqual(
            len(memory.load_memories()),
            2
        )

    def test_03_real_evidence_references(self):
        first = self.investigate(
            batch=0,
            user="alice"
        )

        second = self.investigate(
            batch=1,
            user="bob"
        )

        correlation = second[
            "historical_correlations"
        ][0]

        evidence_ids = correlation["evidence_ids"]

        self.assertEqual(len(evidence_ids), 5)

        original_alert = alert_manager.get_alert(
            first["alert_id"]
        )

        self.assertEqual(
            set(evidence_ids),
            set(original_alert["event_ids"])
        )

        for event_id in evidence_ids:
            self.assertIsNotNone(
                event_store.get_event(event_id)
            )

    def test_04_real_audit_records(self):
        first = self.investigate(
            batch=0,
            user="alice"
        )

        second = self.investigate(
            batch=1,
            user="bob"
        )

        audit_events = audit_store.get_case_audit_events(
            second["case_id"]
        )

        event_types = [
            event["event_type"]
            for event in audit_events
        ]

        self.assertIn(
            "ALERT_INVESTIGATION_COMPLETED",
            event_types
        )

        self.assertIn(
            "S2_INVESTIGATION_COMPLETED",
            event_types
        )

        s2_events = [
            event
            for event in audit_events
            if event["event_type"]
            == "S2_INVESTIGATION_COMPLETED"
        ]

        self.assertEqual(len(s2_events), 1)

        self.assertEqual(
            s2_events[0]["details"]["related_case_ids"],
            [first["case_id"]]
        )

        self.assertEqual(
            s2_events[0]["details"]
            ["correlation_summary"]["highest_score"],
            70
        )

    def test_05_unrelated_investigation(self):
        self.investigate(
            batch=0,
            user="alice"
        )

        result = self.investigate(
            batch=1,
            user="carol",
            ip="192.0.2.99",
            host="another-pc"
        )

        self.assertEqual(
            result["historical_correlations"],
            []
        )

    def test_06_corrupted_memory_preserves_case(self):
        memory.MEMORY_STORE_PATH.write_text(
            "{invalid json",
            encoding="utf-8"
        )

        alert_id = self.create_alert(
            batch=0,
            user="alice"
        )

        result = run_s2_investigation(
            alert_id,
            use_ai=False
        )

        self.assertTrue(result["success"])
        self.assertFalse(result["s2_success"])

        self.assertTrue(
            case_manager.load_case(
                result["case_id"]
            )["success"]
        )

        audit_events = audit_store.get_case_audit_events(
            result["case_id"]
        )

        self.assertTrue(
            any(
                event["event_type"]
                == "S2_INVESTIGATION_FAILED"
                for event in audit_events
            )
        )

        self.assertEqual(
            memory.MEMORY_STORE_PATH.read_text(
                encoding="utf-8"
            ),
            "{invalid json"
        )

    def test_07_missing_alert_creates_no_memory(self):
        result = run_s2_investigation(
            "NONEXISTENT-ALERT",
            use_ai=False
        )

        self.assertFalse(result["success"])

        self.assertEqual(
            memory.load_memories(),
            []
        )

    def test_08_no_response_proposals_or_containment(self):
        result = self.investigate(
            batch=0,
            user="alice"
        )

        stored = case_manager.load_case(
            result["case_id"]
        )

        self.assertTrue(stored["success"])

        case = stored["case"]

        self.assertEqual(
            case["response_proposals"],
            []
        )

        self.assertEqual(
            case["status"],
            "OPEN"
        )

        self.assertFalse(
            result["ai_analysis_performed"]
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
