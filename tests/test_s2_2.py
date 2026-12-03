
import unittest
from unittest.mock import patch

from memory.case_search import search_cases


SAMPLE_MEMORIES = [
    {
        "case_id": "CASE-001",
        "alert_id": "ALERT-001",
        "title": "Brute Force",
        "severity": "HIGH",
        "related_ips": ["192.0.2.10"],
        "related_users": ["alice"],
        "related_hosts": ["PC-01"],
        "event_types": ["authentication_failure"],
        "evidence_ids": ["EV-001"],
        "created_at": "2026-11-10T10:00:00+00:00"
    },
    {
        "case_id": "CASE-002",
        "alert_id": "ALERT-002",
        "title": "Password Spraying",
        "severity": "HIGH",
        "related_ips": ["192.0.2.10"],
        "related_users": ["bob"],
        "related_hosts": ["PC-02"],
        "event_types": ["authentication_failure"],
        "evidence_ids": ["EV-002"],
        "created_at": "2026-11-10T11:00:00+00:00"
    },
    {
        "case_id": "CASE-003",
        "alert_id": "ALERT-003",
        "title": "Network Alert",
        "severity": "MEDIUM",
        "related_ips": ["192.0.2.20"],
        "related_users": ["carol"],
        "related_hosts": ["PC-03"],
        "event_types": ["network_alert"],
        "evidence_ids": ["EV-003"],
        "created_at": "2026-11-10T12:00:00+00:00"
    }
]


class TestS22CaseSearch(unittest.TestCase):

    def setUp(self):
        patcher = patch(
            "memory.case_search.load_memories",
            return_value=SAMPLE_MEMORIES
        )

        patcher.start()
        self.addCleanup(patcher.stop)

    def test_01_search_by_ip(self):
        results = search_cases(
            related_ips="192.0.2.10"
        )

        self.assertEqual(len(results), 2)

    def test_02_search_by_user(self):
        results = search_cases(
            related_users="alice"
        )

        self.assertEqual(
            results[0]["case_id"],
            "CASE-001"
        )

    def test_03_search_by_host(self):
        results = search_cases(
            related_hosts="pc-02"
        )

        self.assertEqual(
            results[0]["case_id"],
            "CASE-002"
        )

    def test_04_search_by_event_type(self):
        results = search_cases(
            event_types="network_alert"
        )

        self.assertEqual(
            results[0]["case_id"],
            "CASE-003"
        )

    def test_05_exclude_current_case(self):
        results = search_cases(
            related_ips="192.0.2.10",
            exclude_case_id="CASE-001"
        )

        self.assertEqual(len(results), 1)
        self.assertEqual(
            results[0]["case_id"],
            "CASE-002"
        )

    def test_06_no_query_returns_empty(self):
        self.assertEqual(search_cases(), [])

    def test_07_limit(self):
        results = search_cases(
            event_types="authentication_failure",
            limit=1
        )

        self.assertEqual(len(results), 1)

    def test_08_multiple_field_matches(self):
        results = search_cases(
            related_ips="192.0.2.10",
            related_users="alice"
        )

        self.assertEqual(
            results[0]["case_id"],
            "CASE-001"
        )

        self.assertEqual(
            len(results[0]["matched_fields"]),
            2
        )


if __name__ == "__main__":
    unittest.main()
