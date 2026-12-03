
import json
import unittest

from copy import deepcopy
from unittest.mock import patch, Mock

from investigation.context_builder import (
    build_investigation_context,
    build_event_context,
    sanitise_value,
    MAX_EVENTS,
    MAX_TEXT_LENGTH,
    MAX_NESTING_DEPTH
)

from investigation.ai_investigation_specialist import (
    build_analysis_prompt,
    parse_analysis_response,
    run_ai_investigation
)

from investigation.evidence_validator import (
    validate_ai_analysis
)


SAMPLE_ALERT = {
    "alert_id": "ALERT-001",
    "title": "Possible Account Brute Force",
    "severity": "HIGH",
    "event_ids": ["EV-001", "EV-002"],
    "related_ips": ["192.0.2.10"],
    "related_users": ["alice"]
}


SAMPLE_EVENTS = {
    "EV-001": {
        "event_uid": "EV-001",
        "event_type": "authentication_failure",
        "user": "alice",
        "raw_event": {
            "internal_data": "test"
        }
    },

    "EV-002": {
        "event_uid": "EV-002",
        "event_type": "authentication_failure",
        "user": "alice"
    }
}


SAMPLE_RESULT = {
    "success": True,
    "s2_success": True,
    "case_id": "CASE-001",
    "alert_id": "ALERT-001",

    "historical_correlations": [
        {
            "case_id": "CASE-OLD",
            "correlation_score": 70,
            "correlation_level": "STRONG"
        }
    ]
}


SAMPLE_ANALYSIS = {
    "summary": "Authentication failures detected.",

    "confirmed_facts": [
        {
            "statement": "Login failures were recorded.",
            "evidence_ids": ["EV-001", "EV-002"]
        }
    ],

    "hypotheses": [
        {
            "statement": "Possible brute force activity.",
            "confidence": "MEDIUM",
            "evidence_ids": ["EV-001", "EV-002"],
            "reasoning": "Repeated authentication failures."
        }
    ],

    "unknowns": [
        "Whether authentication eventually succeeded."
    ],

    "historical_insights": [
        {
            "case_id": "CASE-OLD",
            "statement": "A related historical case exists."
        }
    ],

    "recommended_steps": [
        {
            "action": "Review authentication logs.",
            "reason": "Check for successful logins.",
            "priority": "HIGH"
        }
    ]
}


class TestContextBuilder(unittest.TestCase):

    def setUp(self):

        alert_patch = patch(
            "investigation.context_builder.get_alert",
            return_value=deepcopy(SAMPLE_ALERT)
        )

        event_patch = patch(
            "investigation.context_builder.get_event",
            side_effect=SAMPLE_EVENTS.get
        )

        self.mock_alert = alert_patch.start()
        self.mock_event = event_patch.start()

        self.addCleanup(alert_patch.stop)
        self.addCleanup(event_patch.stop)

    def test_complete_context(self):

        context = build_investigation_context(
            SAMPLE_RESULT
        )

        self.assertEqual(
            context["case_id"], "CASE-001"
        )

        self.assertEqual(
            context["evidence"]["event_count"], 2
        )

        self.assertTrue(
            context["history"]["available"]
        )

    def test_raw_event_excluded(self):

        context = build_event_context(["EV-001"])

        self.assertNotIn(
            "raw_event",
            context["events"][0]
        )

    def test_missing_event(self):

        context = build_event_context(
            ["EV-001", "EV-MISSING"]
        )

        self.assertEqual(
            context["missing_event_ids"],
            ["EV-MISSING"]
        )

    def test_duplicate_event(self):

        context = build_event_context(
            ["EV-001", "EV-001"]
        )

        self.assertEqual(
            context["event_count"], 1
        )

    def test_event_limit(self):

        self.mock_event.side_effect = (
            lambda uid: {"event_uid": uid}
        )

        event_ids = [
            f"EV-{i}"
            for i in range(MAX_EVENTS + 5)
        ]

        context = build_event_context(event_ids)

        self.assertEqual(
            context["event_count"], MAX_EVENTS
        )

        self.assertEqual(
            context["omitted_event_count"], 5
        )

    def test_nested_text_limit(self):

        result = sanitise_value({
            "nested": [
                "A" * (MAX_TEXT_LENGTH + 100)
            ]
        })

        self.assertEqual(
            len(result["nested"][0]),
            MAX_TEXT_LENGTH
        )

    def test_nesting_limit(self):

        value = "test"

        for _ in range(MAX_NESTING_DEPTH + 2):

            value = [value]

        with self.assertRaises(ValueError):

            sanitise_value(value)

    def test_failed_s2_excludes_history(self):

        result = {
            **SAMPLE_RESULT,
            "s2_success": False
        }

        context = build_investigation_context(
            result
        )

        self.assertFalse(
            context["history"]["available"]
        )

        self.assertEqual(
            context["history"]["related_cases"],
            []
        )

    def test_failed_investigation(self):

        with self.assertRaises(ValueError):

            build_investigation_context({
                "success": False
            })

        self.mock_alert.assert_not_called()

    def test_security_constraints(self):

        context = build_investigation_context(
            SAMPLE_RESULT
        )

        self.assertFalse(
            context["constraints"]
            ["allow_response_execution"]
        )

        self.assertTrue(
            context["constraints"]
            ["human_approval_required"]
        )


class TestAISpecialist(unittest.TestCase):

    def setUp(self):

        self.context = {
            "case_id": "CASE-001",
            "evidence": {
                "events": [
                    {"event_uid": "EV-001"}
                ]
            }
        }

    def test_prompt_creation(self):

        prompt = build_analysis_prompt(
            self.context
        )

        self.assertIn("CASE-001", prompt)
        self.assertIn("EV-001", prompt)

    def test_valid_json(self):

        analysis = parse_analysis_response(
            json.dumps(SAMPLE_ANALYSIS)
        )

        self.assertEqual(
            analysis, SAMPLE_ANALYSIS
        )

    def test_invalid_json(self):

        with self.assertRaises(ValueError):

            parse_analysis_response(
                "invalid JSON"
            )

    def test_missing_field(self):

        analysis = deepcopy(SAMPLE_ANALYSIS)

        del analysis["summary"]

        with self.assertRaises(ValueError):

            parse_analysis_response(
                json.dumps(analysis)
            )

    def test_unexpected_field(self):

        analysis = deepcopy(SAMPLE_ANALYSIS)

        analysis["execute_command"] = "test"

        with self.assertRaises(ValueError):

            parse_analysis_response(
                json.dumps(analysis)
            )

    def test_duplicate_json_key(self):

        with self.assertRaises(ValueError):

            parse_analysis_response(
                '{"summary":"A","summary":"B"}'
            )

    def test_invalid_json_constant(self):

        with self.assertRaises(ValueError):

            parse_analysis_response(
                '{"summary":NaN}'
            )

    def test_wrong_field_type(self):

        analysis = deepcopy(SAMPLE_ANALYSIS)

        analysis["confirmed_facts"] = "invalid"

        with self.assertRaises(TypeError):

            parse_analysis_response(
                json.dumps(analysis)
            )

    def test_successful_ai_call(self):

        client = Mock(
            return_value=json.dumps(
                SAMPLE_ANALYSIS
            )
        )

        result = run_ai_investigation(
            self.context,
            client
        )

        self.assertTrue(result["success"])
        self.assertFalse(result["validated"])

        client.assert_called_once()

    def test_ai_client_failure(self):

        client = Mock(
            side_effect=RuntimeError(
                "Connection failed"
            )
        )

        result = run_ai_investigation(
            self.context,
            client
        )

        self.assertFalse(result["success"])
        self.assertIsNone(result["analysis"])


class TestEvidenceValidator(unittest.TestCase):

    def setUp(self):

        self.context = {
            "case_id": "CASE-001",

            "evidence": {
                "events": [
                    {"event_uid": "EV-001"},
                    {"event_uid": "EV-002"}
                ]
            },

            "history": {
                "available": True,
                "related_cases": [
                    {"case_id": "CASE-OLD"}
                ]
            }
        }

        self.ai_result = {
            "success": True,
            "case_id": "CASE-001",
            "analysis": deepcopy(SAMPLE_ANALYSIS)
        }

    def validate(self):

        return validate_ai_analysis(
            self.context,
            self.ai_result
        )

    def test_valid_analysis(self):

        result = self.validate()

        self.assertTrue(result["validated"])
        self.assertEqual(result["error_count"], 0)

    def test_fabricated_evidence(self):

        self.ai_result["analysis"][
            "confirmed_facts"
        ][0]["evidence_ids"] = ["EV-999"]

        result = self.validate()

        self.assertFalse(result["validated"])
        self.assertIsNone(result["analysis"])

    def test_missing_evidence(self):

        self.ai_result["analysis"][
            "confirmed_facts"
        ][0]["evidence_ids"] = []

        self.assertFalse(
            self.validate()["validated"]
        )

    def test_fabricated_historical_case(self):

        self.ai_result["analysis"][
            "historical_insights"
        ][0]["case_id"] = "CASE-FAKE"

        self.assertFalse(
            self.validate()["validated"]
        )

    def test_invalid_confidence(self):

        self.ai_result["analysis"][
            "hypotheses"
        ][0]["confidence"] = "CERTAIN"

        self.assertFalse(
            self.validate()["validated"]
        )

    def test_invalid_priority(self):

        self.ai_result["analysis"][
            "recommended_steps"
        ][0]["priority"] = "CRITICAL"

        self.assertFalse(
            self.validate()["validated"]
        )

    def test_case_id_mismatch(self):

        self.ai_result["case_id"] = "CASE-FAKE"

        self.assertFalse(
            self.validate()["validated"]
        )

    def test_unexpected_nested_field(self):

        self.ai_result["analysis"][
            "recommended_steps"
        ][0]["execute_command"] = "test"

        self.assertFalse(
            self.validate()["validated"]
        )

    def test_analysis_is_independent_copy(self):

        result = self.validate()

        result["analysis"][
            "confirmed_facts"
        ][0]["evidence_ids"].append("EV-NEW")

        self.assertNotIn(
            "EV-NEW",
            self.ai_result["analysis"][
                "confirmed_facts"
            ][0]["evidence_ids"]
        )

    def test_response_not_authorised(self):

        result = self.validate()

        self.assertTrue(
            result["human_review_required"]
        )

        self.assertFalse(
            result["response_execution_allowed"]
        )


if __name__ == "__main__":

    unittest.main(verbosity=2)
