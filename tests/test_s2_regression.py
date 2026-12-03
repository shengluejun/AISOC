
import unittest
import tempfile
import importlib

from pathlib import Path
from unittest.mock import patch

from memory import investigation_memory as memory
from memory.case_search import search_cases
from memory.case_correlation import correlate_case

from memory.s2_investigation import (
    run_s2_investigation
)


class TestS2FinalRegression(unittest.TestCase):

    def setUp(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)

        patcher = patch.object(
            memory,
            "MEMORY_STORE_PATH",
            Path(temp_dir.name) / "memory.json"
        )

        patcher.start()
        self.addCleanup(patcher.stop)

    def make_record(self, case_id="CASE-001"):
        return memory.build_memory_record(
            case_id=case_id,
            alert_id=f"ALERT-{case_id}",
            summary={
                "title": "Regression Test",
                "severity": "HIGH",
                "related_ips": ["192.0.2.10"],
                "related_users": ["alice"],
                "related_hosts": ["PC-01"],
                "event_types": [
                    "authentication_failure"
                ]
            },
            evidence_ids=["EV-001"]
        )

    def test_01_existing_modules_import(self):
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

        for name in modules:
            with self.subTest(module=name):
                module = importlib.import_module(name)
                self.assertIsNotNone(module)

    def test_02_existing_interfaces_preserved(self):
        interfaces = {
            "soc_pipeline": [
                "ingest_telemetry",
                "investigate_soc_alert"
            ],
            "storage.case_manager": [
                "create_case",
                "load_case",
                "save_case",
                "add_evidence",
                "add_finding",
                "add_recommendation",
                "add_response_proposal"
            ],
            "storage.audit_store": [
                "write_audit_event",
                "read_audit_event",
                "get_case_audit_events"
            ],
            "storage.alert_manager": [
                "save_alert",
                "get_alert",
                "update_alert_status"
            ]
        }

        for module_name, functions in interfaces.items():
            module = importlib.import_module(
                module_name
            )

            for name in functions:
                with self.subTest(
                    module=module_name,
                    function=name
                ):
                    self.assertTrue(
                        callable(
                            getattr(module, name, None)
                        )
                    )

    def test_03_duplicate_memory_preserves_original(self):
        original = self.make_record()

        memory.save_memory(original)

        modified = {
            **original,
            "severity": "LOW"
        }

        self.assertFalse(
            memory.save_memory(modified)
        )

        stored = memory.get_memory("CASE-001")

        self.assertEqual(stored, original)

    def test_04_search_does_not_modify_memory(self):
        memory.save_memory(self.make_record())

        before = memory.MEMORY_STORE_PATH.read_bytes()

        search_cases(
            related_ips="192.0.2.10"
        )

        after = memory.MEMORY_STORE_PATH.read_bytes()

        self.assertEqual(before, after)

    def test_05_correlation_does_not_modify_memory(self):
        memory.save_memory(self.make_record())

        before = memory.MEMORY_STORE_PATH.read_bytes()

        correlate_case(
            self.make_record("CASE-NEW")
        )

        after = memory.MEMORY_STORE_PATH.read_bytes()

        self.assertEqual(before, after)

    def test_06_correlation_score_is_bounded(self):
        memory.save_memory(self.make_record())

        current = self.make_record("CASE-NEW")

        current["related_ips"] = [
            "192.0.2.10",
            "192.0.2.10",
            "192.0.2.10"
        ]

        results = correlate_case(current)

        self.assertEqual(len(results), 1)

        score = results[0]["correlation_score"]

        self.assertEqual(score, 100)
        self.assertGreaterEqual(score, 0)
        self.assertLessEqual(score, 100)

    def test_07_unknown_fields_do_not_increase_score(self):
        memory.save_memory(self.make_record())

        current = self.make_record("CASE-NEW")

        current["unknown_field"] = [
            "unexpected value"
        ]

        results = correlate_case(current)

        self.assertEqual(
            results[0]["correlation_score"],
            100
        )

        fields = [
            reason["field"]
            for reason in
            results[0]["correlation_reasons"]
        ]

        self.assertNotIn(
            "unknown_field",
            fields
        )

    @patch(
        "memory.s2_investigation.investigate_soc_alert"
    )
    def test_08_invalid_parameters_block_investigation(
        self,
        mock_investigation
    ):
        with self.assertRaises(ValueError):
            run_s2_investigation(
                "ALERT-001",
                min_score=101
            )

        with self.assertRaises(ValueError):
            run_s2_investigation(
                "ALERT-001",
                limit=0
            )

        mock_investigation.assert_not_called()

    @patch(
        "memory.s2_investigation.write_audit_event"
    )
    @patch(
        "memory.s2_investigation.save_memory"
    )
    @patch(
        "memory.s2_investigation.correlate_case"
    )
    @patch(
        "memory.s2_investigation.investigate_soc_alert"
    )
    def test_09_failed_s1_blocks_s2(
        self,
        mock_investigation,
        mock_correlation,
        mock_save,
        mock_audit
    ):
        mock_investigation.return_value = {
            "success": False,
            "error": "Investigation failed"
        }

        result = run_s2_investigation(
            "ALERT-001"
        )

        self.assertFalse(result["success"])

        mock_correlation.assert_not_called()
        mock_save.assert_not_called()
        mock_audit.assert_not_called()

    def test_10_empty_memory_safe(self):
        self.assertEqual(
            search_cases(
                related_ips="192.0.2.10"
            ),
            []
        )

        self.assertEqual(
            correlate_case(
                self.make_record()
            ),
            []
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
