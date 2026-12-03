
import unittest
import tempfile

from pathlib import Path
from unittest.mock import patch

from memory import investigation_memory as memory
from memory.case_search import search_cases
from memory.case_correlation import correlate_case


class TestS25Regression(unittest.TestCase):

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

    def make_case(
        self,
        case_id,
        ip,
        user,
        host,
        event_type="authentication_failure"
    ):
        return memory.build_memory_record(
            case_id=case_id,
            alert_id=f"ALERT-{case_id}",
            summary={
                "title": "Regression Investigation",
                "severity": "HIGH",
                "related_ips": [ip],
                "related_users": [user],
                "related_hosts": [host],
                "event_types": [event_type]
            },
            evidence_ids=[f"EV-{case_id}"]
        )

    def seed_history(self):
        cases = [
            self.make_case(
                "CASE-001",
                "192.0.2.10",
                "alice",
                "PC-01"
            ),
            self.make_case(
                "CASE-002",
                "192.0.2.10",
                "bob",
                "PC-02"
            ),
            self.make_case(
                "CASE-003",
                "192.0.2.30",
                "carol",
                "PC-03",
                "network_alert"
            )
        ]

        for case in cases:
            memory.save_memory(case)

    def make_current_case(self):
        return self.make_case(
            "CASE-NEW",
            "192.0.2.10",
            "alice",
            "PC-01"
        )

    def test_01_memory_to_search(self):
        self.seed_history()

        results = search_cases(
            related_ips="192.0.2.10"
        )

        self.assertEqual(len(results), 2)

    def test_02_memory_to_correlation(self):
        self.seed_history()

        results = correlate_case(
            self.make_current_case()
        )

        scores = [
            item["correlation_score"]
            for item in results
        ]

        self.assertEqual(scores, [100, 50])

    def test_03_unrelated_case_excluded(self):
        self.seed_history()

        results = correlate_case(
            self.make_current_case()
        )

        case_ids = [
            item["case_id"]
            for item in results
        ]

        self.assertNotIn("CASE-003", case_ids)

    def test_04_score_threshold(self):
        self.seed_history()

        results = correlate_case(
            self.make_current_case(),
            min_score=70
        )

        self.assertEqual(len(results), 1)

        self.assertEqual(
            results[0]["case_id"],
            "CASE-001"
        )

    def test_05_evidence_reference_preserved(self):
        self.seed_history()

        results = correlate_case(
            self.make_current_case()
        )

        for result in results:
            original = memory.get_memory(
                result["case_id"]
            )

            self.assertEqual(
                result["evidence_ids"],
                original["evidence_ids"]
            )

    def test_06_self_correlation_blocked(self):
        self.seed_history()

        current = self.make_current_case()

        memory.save_memory(current)

        results = correlate_case(current)

        case_ids = [
            item["case_id"]
            for item in results
        ]

        self.assertNotIn("CASE-NEW", case_ids)

    def test_07_correlation_is_read_only(self):
        self.seed_history()

        before = memory.MEMORY_STORE_PATH.read_bytes()

        correlate_case(
            self.make_current_case()
        )

        after = memory.MEMORY_STORE_PATH.read_bytes()

        self.assertEqual(before, after)

    def test_08_weighted_ranking_before_limit(self):
        case_a = self.make_case(
            "CASE-A",
            "192.0.2.30",
            "carol",
            "PC-01"
        )

        case_b = self.make_case(
            "CASE-B",
            "192.0.2.10",
            "bob",
            "PC-02",
            "network_alert"
        )

        memory.save_memory(case_a)
        memory.save_memory(case_b)

        results = correlate_case(
            self.make_current_case(),
            limit=1
        )

        self.assertEqual(
            results[0]["case_id"],
            "CASE-B"
        )

        self.assertEqual(
            results[0]["correlation_score"],
            40
        )

    def test_09_corrupted_memory_fails(self):
        memory.MEMORY_STORE_PATH.write_text(
            "{invalid json",
            encoding="utf-8"
        )

        with self.assertRaises(ValueError):
            correlate_case(
                self.make_current_case()
            )

    def test_10_empty_history(self):
        results = correlate_case(
            self.make_current_case()
        )

        self.assertEqual(results, [])


if __name__ == "__main__":
    unittest.main()
