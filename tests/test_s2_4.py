
import unittest
import tempfile

from pathlib import Path
from unittest.mock import patch

from memory import investigation_memory

from memory.s2_investigation import (
    extract_event_types,
    build_investigation_memory,
    build_correlation_summary,
    run_s2_investigation
)


SAMPLE_ALERT = {
    "alert_id": "ALERT-NEW",
    "title": "Possible Brute Force",
    "severity": "HIGH",
    "related_ips": ["192.0.2.10"],
    "related_users": ["alice"],
    "related_hosts": ["PC-01"],
    "event_ids": ["EV-001", "EV-002"]
}


SAMPLE_RESULT = {
    "success": True,
    "alert_id": "ALERT-NEW",
    "case_id": "CASE-NEW",
    "case": {
        "findings": [
            {"description": "Failed login attempts"}
        ]
    },
    "missing_event_ids": [],
    "ai_analysis_performed": False
}


SAMPLE_EVENTS = {
    "EV-001": {
        "event_type": "authentication_failure"
    },
    "EV-002": {
        "event_type": "authentication_failure"
    }
}


class TestS24Integration(unittest.TestCase):

    def setUp(self):
        temp_dir = tempfile.TemporaryDirectory()

        self.addCleanup(temp_dir.cleanup)

        memory_path = (
            Path(temp_dir.name) / "memory.json"
        )

        memory_patch = patch.object(
            investigation_memory,
            "MEMORY_STORE_PATH",
            memory_path
        )

        memory_patch.start()
        self.addCleanup(memory_patch.stop)

        self.mock_investigation = self.start_patch(
            "investigate_soc_alert",
            return_value=SAMPLE_RESULT
        )

        self.mock_alert = self.start_patch(
            "get_alert",
            return_value=SAMPLE_ALERT
        )

        self.mock_event = self.start_patch(
            "get_event",
            side_effect=SAMPLE_EVENTS.get
        )

        self.mock_audit = self.start_patch(
            "write_audit_event"
        )

    def start_patch(self, name, **kwargs):
        patcher = patch(
            f"memory.s2_investigation.{name}",
            **kwargs
        )

        mock = patcher.start()

        self.addCleanup(patcher.stop)

        return mock

    def seed_history(self):
        record = investigation_memory.build_memory_record(
            case_id="CASE-OLD",
            alert_id="ALERT-OLD",
            summary={
                "title": "Historical Brute Force",
                "severity": "HIGH",
                "related_ips": ["192.0.2.10"],
                "related_users": ["alice"],
                "related_hosts": ["PC-01"],
                "event_types": ["authentication_failure"]
            },
            evidence_ids=["EV-OLD"]
        )

        investigation_memory.save_memory(record)

    def test_01_extract_event_types(self):
        result = extract_event_types(
            ["EV-001", "EV-002"]
        )

        self.assertEqual(
            result,
            ["authentication_failure"]
        )

    def test_02_missing_event_ignored(self):
        result = extract_event_types(
            ["EV-001", "EV-MISSING"]
        )

        self.assertEqual(
            result,
            ["authentication_failure"]
        )

    def test_03_build_memory_record(self):
        record = build_investigation_memory(
            SAMPLE_RESULT,
            SAMPLE_ALERT
        )

        self.assertEqual(
            record["case_id"], "CASE-NEW"
        )

        self.assertEqual(
            record["evidence_ids"],
            ["EV-001", "EV-002"]
        )

        self.assertEqual(
            record["related_users"],
            ["alice"]
        )

    def test_04_empty_correlation_summary(self):
        summary = build_correlation_summary([])

        self.assertEqual(
            summary["highest_score"], 0
        )

        self.assertEqual(
            summary["total_related_cases"], 0
        )

    def test_05_first_investigation(self):
        result = run_s2_investigation("ALERT-NEW")

        self.assertTrue(result["success"])
        self.assertTrue(result["s2_success"])
        self.assertTrue(result["memory_saved"])

        self.assertEqual(
            result["historical_correlations"],
            []
        )

    def test_06_historical_correlation(self):
        self.seed_history()

        result = run_s2_investigation("ALERT-NEW")

        correlations = result[
            "historical_correlations"
        ]

        self.assertEqual(len(correlations), 1)

        self.assertEqual(
            correlations[0]["case_id"],
            "CASE-OLD"
        )

        self.assertEqual(
            correlations[0]["correlation_score"],
            100
        )

        self.assertEqual(
            correlations[0]["evidence_ids"],
            ["EV-OLD"]
        )

    def test_07_memory_persistence(self):
        run_s2_investigation("ALERT-NEW")

        record = investigation_memory.get_memory(
            "CASE-NEW"
        )

        self.assertIsNotNone(record)

        self.assertEqual(
            record["alert_id"],
            "ALERT-NEW"
        )

    def test_08_duplicate_memory_and_self_exclusion(self):
        self.seed_history()

        run_s2_investigation("ALERT-NEW")

        result = run_s2_investigation("ALERT-NEW")

        self.assertFalse(result["memory_saved"])

        memories = investigation_memory.load_memories()

        self.assertEqual(len(memories), 2)

        case_ids = [
            item["case_id"]
            for item in result["historical_correlations"]
        ]

        self.assertNotIn("CASE-NEW", case_ids)

    def test_09_failed_s1_investigation(self):
        self.mock_investigation.return_value = {
            "success": False,
            "error": "Alert not found"
        }

        result = run_s2_investigation("ALERT-MISSING")

        self.assertFalse(result["success"])

        self.assertEqual(
            investigation_memory.load_memories(),
            []
        )

        self.mock_alert.assert_not_called()

    def test_10_s2_failure_preserves_s1(self):
        with patch(
            "memory.s2_investigation.correlate_case",
            side_effect=ValueError("Invalid memory")
        ):
            result = run_s2_investigation("ALERT-NEW")

        self.assertTrue(result["success"])
        self.assertFalse(result["s2_success"])

        self.assertEqual(
            result["case_id"],
            "CASE-NEW"
        )

        self.assertEqual(
            investigation_memory.load_memories(),
            []
        )

        self.mock_audit.assert_called_once()

        self.assertEqual(
            self.mock_audit.call_args.kwargs["event_type"],
            "S2_INVESTIGATION_FAILED"
        )

    def test_11_audit_record(self):
        self.seed_history()

        run_s2_investigation("ALERT-NEW")

        self.mock_audit.assert_called_once()

        audit_data = self.mock_audit.call_args.kwargs

        self.assertEqual(
            audit_data["event_type"],
            "S2_INVESTIGATION_COMPLETED"
        )

        self.assertEqual(
            audit_data["case_id"],
            "CASE-NEW"
        )

        self.assertEqual(
            audit_data["details"]["related_case_ids"],
            ["CASE-OLD"]
        )

    def test_12_missing_evidence_not_saved(self):
        result = {
            **SAMPLE_RESULT,
            "missing_event_ids": ["EV-002"]
        }

        record = build_investigation_memory(
            result,
            SAMPLE_ALERT
        )

        self.assertEqual(
            record["evidence_ids"],
            ["EV-001"]
        )


if __name__ == "__main__":
    unittest.main()
