import unittest
import tempfile

from copy import deepcopy
from pathlib import Path
from datetime import datetime, timezone, timedelta
from unittest.mock import patch, Mock

from investigation import evidence_quality as eq
from investigation import evidence_conflict as ec
from investigation import hypothesis_validator as hv
from investigation import self_correction as sc
from investigation import reliability_orchestrator as ro

from investigation.investigation_planner import (
    build_investigation_plan
)

from investigation.adaptive_investigation import (
    create_investigation_state
)

from storage import reliability_store as rs


# ==================================================
# Test Fixtures
# ==================================================

BASE_TIME = datetime(
    2026, 1, 1, 10, 0,
    tzinfo=timezone.utc
)


def make_event(
    event_id="EV-001",
    event_type="authentication_failure",
    minute=0,
    **overrides
):
    event = {
        "event_uid": event_id,
        "timestamp": (
            BASE_TIME + timedelta(minutes=minute)
        ).isoformat(),
        "source": "windows_security",
        "event_type": event_type,
        "host": "lab-pc",
        "src_ip": "192.0.2.10",
        "dst_ip": "192.0.2.20",
        "user": "alice",
        "severity": "MEDIUM",
        "message": "Synthetic security event"
    }

    event.update(overrides)

    return event


def make_events():
    return [
        make_event(
            event_id=f"EV-{index:03d}",
            minute=index
        )
        for index in range(1, 6)
    ]


def make_context(events=None):
    if events is None:
        events = make_events()

    return {
        "context_version": "1.0",
        "case_id": "CASE-001",
        "alert": {
            "alert_id": "ALERT-001",
            "title": "Possible Account Brute Force",
            "description": "Repeated authentication failures",
            "severity": "HIGH",
            "source": "test",
            "timestamp": BASE_TIME.isoformat(),
            "status": "OPEN",
            "related_ips": ["192.0.2.10"],
            "related_users": ["alice"],
            "related_hosts": ["lab-pc"]
        },
        "evidence": {
            "events": deepcopy(events),
            "event_count": len(events),
            "missing_event_ids": [],
            "omitted_event_count": 0,
            "truncated": False
        },
        "history": {
            "available": True,
            "related_cases": [],
            "total_related_cases": 0,
            "truncated": False
        },
        "constraints": {
            "evidence_based_analysis": True,
            "distinguish_facts_from_inferences": True,
            "require_evidence_references": True,
            "telemetry_is_untrusted": True,
            "historical_matches_are_not_proof": True,
            "allow_response_execution": False,
            "human_approval_required": True
        }
    }


def make_state(events=None):
    context = make_context(events)
    plan = build_investigation_plan(context)

    return create_investigation_state(
        plan=plan,
        context=context
    )


def make_lookup(events):
    records = {
        event["event_uid"]: deepcopy(event)
        for event in events
    }

    def lookup(event_id):
        return deepcopy(records.get(event_id))

    return lookup


def make_validation_report(state):
    return hv.validate_investigation_hypotheses(
        state,
        event_lookup=make_lookup(
            list(state["evidence"].values())
        )
    )


def make_action(action_type, target):
    return sc.build_correction_action(
        action_type=action_type,
        target=target,
        reason="Synthetic test correction"
    )


def make_correction_plan(state, correction_state, actions):
    actions = deepcopy(actions)

    return {
        "success": True,
        "case_id": state["case_id"],
        "alert_id": state["alert_id"],
        "plan_id": state["plan"]["plan_id"],
        "round_number": correction_state["round_count"] + 1,
        "status": "READY",
        "actions": actions,
        "action_count": len(actions),
        "review_actions": [],
        "investigation_fingerprint":
            sc.build_investigation_fingerprint(state),
        "evidence_fingerprint":
            sc.build_evidence_fingerprint(state),
        "plan_fingerprint":
            sc.build_plan_fingerprint(actions),
        "human_review_required": True,
        "response_execution_allowed": False
    }


def make_base_result(state):
    return {
        "success": True,
        "case_id": state["case_id"],
        "alert_id": state["alert_id"],
        "s2_success": True,
        "s4_success": True,
        "s4_status": "COMPLETED",
        "s4_audit_written": True,
        "investigation_state": deepcopy(state),
        "human_review_required": True,
        "response_execution_allowed": False
    }


# ==================================================
# S5.1 Evidence Quality
# ==================================================

class TestEvidenceQuality(unittest.TestCase):

    def setUp(self):
        self.events = make_events()
        self.context = make_context(self.events)
        self.lookup = make_lookup(self.events)

    def assess(self, event):
        return eq.assess_evidence(
            event=event,
            original_context=self.context,
            event_lookup=self.lookup
        )

    def test_valid_identifier(self):
        self.assertTrue(
            eq.is_valid_identifier("EV-001")
        )

    def test_empty_identifier(self):
        self.assertFalse(
            eq.is_valid_identifier("")
        )

    def test_path_traversal_identifier(self):
        self.assertFalse(
            eq.is_valid_identifier("../secret")
        )

    def test_non_string_identifier(self):
        self.assertFalse(
            eq.is_valid_identifier(123)
        )

    def test_valid_evidence(self):
        result = self.assess(self.events[0])

        self.assertTrue(result["usable"])
        self.assertIn("quality_score", result)
        self.assertIn("quality_level", result)
        self.assertIn("dimensions", result)

    def test_quality_score_range(self):
        result = self.assess(self.events[0])

        self.assertGreaterEqual(
            result["quality_score"], 0
        )

        self.assertLessEqual(
            result["quality_score"], 100
        )

    def test_missing_identifier(self):
        event = deepcopy(self.events[0])
        event.pop("event_uid")

        result = self.assess(event)

        self.assertFalse(result["usable"])

    def test_missing_timestamp(self):
        event = deepcopy(self.events[0])
        event.pop("timestamp")

        result = self.assess(event)

        self.assertFalse(result["usable"])

    def test_invalid_timestamp(self):
        event = deepcopy(self.events[0])
        event["timestamp"] = "invalid-time"

        result = self.assess(event)

        self.assertFalse(result["usable"])

    def test_invalid_ip_address(self):
        event = deepcopy(self.events[0])
        event["src_ip"] = "999.999.999.999"

        result = self.assess(event)

        self.assertTrue(result["issues"])

    def test_missing_source(self):
        event = deepcopy(self.events[0])
        event.pop("source")

        result = self.assess(event)

        self.assertTrue(result["issues"])

    def test_source_record_missing(self):
        result = eq.assess_evidence(
            event=self.events[0],
            original_context=self.context,
            event_lookup=lambda _: None
        )

        self.assertFalse(result["usable"])

    def test_source_lookup_failure(self):
        lookup = Mock(
            side_effect=OSError("Synthetic failure")
        )

        result = eq.assess_evidence(
            event=self.events[0],
            original_context=self.context,
            event_lookup=lookup
        )

        self.assertFalse(result["usable"])

    def test_source_record_mismatch(self):
        event = deepcopy(self.events[0])
        event["user"] = "different-user"

        result = self.assess(event)

        self.assertFalse(result["usable"])

    def test_input_not_modified(self):
        event = deepcopy(self.events[0])
        original = deepcopy(event)
        original_context = deepcopy(self.context)

        self.assess(event)

        self.assertEqual(event, original)

        self.assertEqual(
            self.context,
            original_context
        )

    def test_batch_assessment(self):
        report = eq.assess_investigation_evidence(
            events=self.events,
            original_context=self.context,
            event_lookup=self.lookup
        )

        self.assertEqual(
            len(report["assessments"]),
            len(self.events)
        )

        self.assertEqual(
            set(report["usable_evidence_ids"]),
            {
                event["event_uid"]
                for event in self.events
            }
        )

    def test_duplicate_evidence(self):
        events = [
            self.events[0],
            deepcopy(self.events[0])
        ]

        report = eq.assess_investigation_evidence(
            events=events,
            original_context=self.context,
            event_lookup=self.lookup
        )

        self.assertGreater(
            report["duplicate_count"], 0
        )

    def test_empty_evidence(self):
        report = eq.assess_investigation_evidence(
            events=[],
            original_context=self.context,
            event_lookup=self.lookup
        )

        self.assertEqual(
            report["usable_evidence_ids"], []
        )

    def test_mixed_quality_evidence(self):
        events = deepcopy(self.events)
        events[0]["timestamp"] = "invalid"

        report = eq.assess_investigation_evidence(
            events=events,
            original_context=self.context,
            event_lookup=self.lookup
        )

        self.assertIn(
            "EV-001",
            report["unusable_evidence_ids"]
        )

        self.assertTrue(
            report["requires_correction"]
        )


# ==================================================
# S5.2 Evidence Conflict
# ==================================================

class TestEvidenceConflict(unittest.TestCase):

    def setUp(self):
        self.events = make_events()
        self.lookup = make_lookup(self.events)

    def detect(self, events, **kwargs):
        return ec.detect_evidence_conflicts(
            events=events,
            event_lookup=self.lookup,
            **kwargs
        )

    def test_identical_records(self):
        event = self.events[0]

        fields = ec.get_conflicting_fields(
            event,
            deepcopy(event)
        )

        self.assertFalse(fields)

    def test_different_user(self):
        event = deepcopy(self.events[0])
        event["user"] = "bob"

        fields = ec.get_conflicting_fields(
            self.events[0],
            event
        )

        self.assertIn("user", fields)

    def test_different_host(self):
        event = deepcopy(self.events[0])
        event["host"] = "another-host"

        fields = ec.get_conflicting_fields(
            self.events[0],
            event
        )

        self.assertIn("host", fields)

    def test_clean_evidence(self):
        report = self.detect(self.events)

        self.assertEqual(
            report["blocking_evidence_ids"], []
        )

    def test_duplicate_id_conflict(self):
        event = deepcopy(self.events[0])
        event["user"] = "bob"

        report = self.detect([
            self.events[0],
            event
        ])

        conflict_types = {
            item["conflict_type"]
            for item in report["conflicts"]
        }

        self.assertIn(
            "DUPLICATE_ID_CONFLICT",
            conflict_types
        )

        self.assertIn(
            "EV-001",
            report["blocking_evidence_ids"]
        )

    def test_source_mismatch(self):
        event = deepcopy(self.events[0])
        event["src_ip"] = "192.0.2.99"

        report = self.detect([event])

        self.assertIn(
            "EV-001",
            report["blocking_evidence_ids"]
        )

    def test_source_record_missing(self):
        report = ec.detect_evidence_conflicts(
            events=self.events,
            event_lookup=lambda _: None
        )

        self.assertTrue(
            report["requires_correction"]
        )

    def test_source_lookup_failure(self):
        lookup = Mock(
            side_effect=OSError("Synthetic failure")
        )

        report = ec.detect_evidence_conflicts(
            events=self.events,
            event_lookup=lookup
        )

        self.assertTrue(
            report["requires_correction"]
        )

    def test_source_identifier_mismatch(self):
        wrong_event = make_event(
            event_id="EV-WRONG"
        )

        report = ec.detect_evidence_conflicts(
            events=[self.events[0]],
            event_lookup=lambda _: wrong_event
        )

        self.assertTrue(
            report["blocking_evidence_ids"]
        )

    def test_invalid_timestamp(self):
        event = deepcopy(self.events[0])
        event["timestamp"] = "invalid"

        report = self.detect([event])

        self.assertTrue(report["conflicts"])

    def test_timeline_order_anomaly(self):
        events = list(reversed(self.events))

        report = self.detect(
            events,
            expect_chronological_order=True
        )

        conflict_types = {
            item["conflict_type"]
            for item in report["conflicts"]
        }

        self.assertIn(
            "TIMELINE_ORDER_ANOMALY",
            conflict_types
        )

    def test_empty_evidence(self):
        report = self.detect([])

        self.assertEqual(
            report["blocking_evidence_ids"], []
        )

    def test_input_not_modified(self):
        original = deepcopy(self.events)

        self.detect(self.events)

        self.assertEqual(
            self.events,
            original
        )

    def test_investigation_conflict_report(self):
        state = make_state(self.events)

        report = ec.detect_investigation_conflicts(
            state=state,
            event_lookup=self.lookup
        )

        self.assertIn("conflicts", report)
        self.assertIn("summary", report)
        self.assertIn("assessment_complete", report)


# ==================================================
# S5.3 Hypothesis Validation
# ==================================================

class TestHypothesisValidation(unittest.TestCase):

    def setUp(self):
        self.state = make_state()

        self.lookup = make_lookup(
            list(self.state["evidence"].values())
        )

    def validate(self):
        return hv.validate_investigation_hypotheses(
            state=self.state,
            event_lookup=self.lookup
        )

    def test_hypothesis_registry(self):
        self.assertTrue(
            {"H01", "H02", "H03", "H04", "H05", "H06"}
            .issubset(hv.HYPOTHESIS_REGISTRY)
        )

    def test_registry_statements_unique(self):
        statements = [
            item["statement"]
            for item in hv.HYPOTHESIS_REGISTRY.values()
        ]

        self.assertEqual(
            len(statements),
            len(set(statements))
        )

    def test_validation_report(self):
        report = self.validate()

        self.assertIn("quality_report", report)
        self.assertIn("conflict_report", report)
        self.assertIn("hypotheses", report)
        self.assertIn("eligible_evidence_ids", report)

    def test_h01_validation(self):
        self.state["plan"]["hypotheses"] = [
            hv.HYPOTHESIS_REGISTRY["H01"]["statement"]
        ]

        report = self.validate()

        ids = {
            item["hypothesis_id"]
            for item in report["hypotheses"]
        }

        self.assertIn("H01", ids)

    def test_unknown_hypothesis(self):
        self.state["plan"]["hypotheses"] = [
            "Unregistered synthetic hypothesis"
        ]

        report = self.validate()

        self.assertGreater(
            report["unsupported_hypothesis_count"],
            0
        )

    def test_supporting_evidence_exists(self):
        report = self.validate()

        eligible = set(
            report["eligible_evidence_ids"]
        )

        for hypothesis in report["hypotheses"]:
            self.assertTrue(
                set(
                    hypothesis["supporting_evidence_ids"]
                ).issubset(eligible)
            )

    def test_invalid_evidence_excluded(self):
        self.state["evidence"]["EV-001"][
            "timestamp"
        ] = "invalid"

        report = self.validate()

        self.assertNotIn(
            "EV-001",
            report["eligible_evidence_ids"]
        )

    def test_conflicting_evidence_excluded(self):
        self.state["evidence"]["EV-001"][
            "user"
        ] = "bob"

        report = self.validate()

        self.assertNotIn(
            "EV-001",
            report["eligible_evidence_ids"]
        )

    def test_no_evidence_no_support(self):
        self.state["evidence"] = {}

        self.state["plan"]["hypotheses"] = [
            hv.HYPOTHESIS_REGISTRY["H01"]["statement"]
        ]

        report = self.validate()

        for hypothesis in report["hypotheses"]:
            self.assertNotEqual(
                hypothesis["status"],
                "SUPPORTED"
            )

    def test_no_response_permission(self):
        report = self.validate()

        self.assertFalse(
            report["response_execution_allowed"]
        )

        self.assertTrue(
            report["human_review_required"]
        )

    def test_state_not_modified(self):
        original = deepcopy(self.state)

        self.validate()

        self.assertEqual(
            self.state,
            original
        )



class TestCredentialAttackEvidence(unittest.TestCase):

    def assess(self, events, event_lookup=None, hypothesis_ids=("H01",)):
        state = make_state(events)
        state["plan"]["hypotheses"] = [
            hv.HYPOTHESIS_REGISTRY[hypothesis_id]["statement"]
            for hypothesis_id in hypothesis_ids
        ]
        original = deepcopy(state)
        if event_lookup is None:
            event_lookup = make_lookup(events)
        report = hv.validate_investigation_hypotheses(state, event_lookup)
        self.assertEqual(state, original)
        self.assertIs(report["human_review_required"], True)
        self.assertIs(report["response_execution_allowed"], False)
        for hypothesis in report["hypotheses"]:
            self.assertIs(hypothesis["confirmed_attack"], False)
        return report

    def test_no_authentication_failures_is_insufficient(self):
        for events in ([], [make_event(event_type="authentication_success")]):
            with self.subTest(has_telemetry=bool(events)):
                row = self.assess(events)["hypotheses"][0]
                self.assertEqual(row["status"], "INSUFFICIENT_EVIDENCE")
                self.assertEqual(row["supporting_evidence_ids"], [])
                self.assertEqual(row["contradicting_evidence_ids"], [])

    def test_brute_force_below_threshold_retains_failure_references(self):
        for count in (1, 4):
            with self.subTest(count=count):
                events = make_events()[:count]
                report = self.assess(events)
                row = report["hypotheses"][0]
                self.assertTrue(report["assessment_complete"])
                self.assertTrue(report["requires_correction"])
                self.assertEqual(row["status"], "INSUFFICIENT_EVIDENCE")
                self.assertEqual(row["supporting_evidence_ids"], [e["event_uid"] for e in events])
                self.assertEqual(row["missing_conditions"], ["H01_C02", "H01_C03"])

    def test_brute_force_at_threshold_includes_five_minute_endpoint(self):
        events = [make_event(f"EV-{i}", minute=1.25 * i) for i in range(5)]
        row = self.assess(events)["hypotheses"][0]
        self.assertEqual(row["status"], "SUPPORTED")
        self.assertEqual(row["conditions"][1]["evidence_ids"], [e["event_uid"] for e in events])
        self.assertFalse(row["conditions"][2]["matched"])
        self.assertEqual(row["missing_conditions"], [])

    def test_brute_force_above_threshold_is_supported(self):
        events = [make_event(f"EV-{i}", minute=i / 2) for i in range(7)]
        row = self.assess(events)["hypotheses"][0]
        self.assertEqual(row["status"], "SUPPORTED")
        self.assertEqual(row["conditions"][1]["evidence_ids"], [e["event_uid"] for e in events])

    def test_password_spray_at_and_above_threshold(self):
        for count, spacing in ((5, 2.5), (7, 1)):
            with self.subTest(count=count):
                events = [
                    make_event(f"EV-{i}", minute=spacing * i, user=f"account-{i}")
                    for i in range(count)
                ]
                row = self.assess(events)["hypotheses"][0]
                self.assertEqual(row["status"], "SUPPORTED")
                self.assertFalse(row["conditions"][1]["matched"])
                self.assertEqual(row["conditions"][2]["evidence_ids"], [e["event_uid"] for e in events])

    def test_failures_without_a_matching_window_or_group_are_insufficient(self):
        samples = {
            "brute-force window exceeded": [make_event(f"EV-{i}", minute=1.26 * i) for i in range(5)],
            "spray window exceeded": [
                make_event(f"EV-{i}", minute=2.51 * i, user=f"account-{i}") for i in range(5)
            ],
            "failures across sources": [make_event(f"EV-{i}", src_ip=f"192.0.2.{i + 21}") for i in range(6)],
            "five failures across four accounts": [
                make_event(f"EV-{i}", user=f"account-{i % 4}") for i in range(5)
            ],
        }
        for label, events in samples.items():
            with self.subTest(pattern=label):
                row = self.assess(events)["hypotheses"][0]
                self.assertEqual(row["status"], "INSUFFICIENT_EVIDENCE")
                self.assertEqual([c["matched"] for c in row["conditions"]], [True, False, False])
                self.assertEqual(row["contradicting_evidence_ids"], [])

    def test_source_conflict_removes_threshold_evidence(self):
        events = make_events()
        disputed = events[0]["event_uid"]
        source = [{**events[0], "user": "different-account"}, *events[1:]]
        report = self.assess(events, make_lookup(source))
        row = report["hypotheses"][0]
        valid_ids = [event["event_uid"] for event in events[1:]]
        self.assertTrue(report["assessment_complete"])
        self.assertIn(disputed, report["conflict_report"]["blocking_evidence_ids"])
        self.assertIn(disputed, report["excluded_evidence_ids"])
        self.assertEqual(report["eligible_evidence_ids"], valid_ids)
        self.assertEqual(row["status"], "INSUFFICIENT_EVIDENCE")
        self.assertEqual(row["supporting_evidence_ids"], valid_ids)
        self.assertEqual(row["contradicting_evidence_ids"], [])
        self.assertTrue(report["requires_correction"])

    def test_incomplete_source_assessment_cannot_supply_support(self):
        report = self.assess(make_events(), Mock(side_effect=OSError("Synthetic lookup failure")))
        row = report["hypotheses"][0]
        self.assertFalse(report["assessment_complete"])
        self.assertEqual(row["status"], "INSUFFICIENT_EVIDENCE")
        self.assertEqual(row["supporting_evidence_ids"], [])
        self.assertIn("COMPLETE_EVIDENCE_ASSESSMENT", row["missing_conditions"])

    def test_partial_support_requires_a_hypothesis_specific_relationship(self):
        events = [make_event(), make_event("EV-002", event_type="authentication_success", minute=1)]
        report = self.assess(events, hypothesis_ids=("H01", "H02"))
        h01, h02 = report["hypotheses"]
        self.assertEqual(h01["status"], "INSUFFICIENT_EVIDENCE")
        self.assertEqual(h02["status"], "PARTIALLY_SUPPORTED")
        self.assertEqual(h02["supporting_evidence_ids"], ["EV-001", "EV-002"])
        self.assertIn("UNAUTHORISED_ACCESS_VERIFICATION", h02["missing_conditions"])



# ==================================================
# S5.4 Self-Correction
# ==================================================

class TestSelfCorrection(unittest.TestCase):

    def setUp(self):
        self.state = make_state()

        self.correction = sc.create_correction_state(
            self.state
        )

    def make_plan(self):
        return make_correction_plan(
            self.state,
            self.correction,
            [
                make_action(
                    "EXCLUDE_EVIDENCE",
                    "EV-001"
                ),
                make_action(
                    "REASSESS_EVIDENCE",
                    "INVESTIGATION"
                )
            ]
        )

    def test_initial_state(self):
        self.assertEqual(
            self.correction["round_count"], 0
        )

        self.assertEqual(
            self.correction["total_actions"], 0
        )

        self.assertIsNone(
            self.correction["active_round"]
        )

    def test_fingerprint_key_order(self):
        self.assertEqual(
            sc.calculate_fingerprint({
                "a": 1, "b": 2
            }),
            sc.calculate_fingerprint({
                "b": 2, "a": 1
            })
        )

    def test_fingerprint_changes(self):
        self.assertNotEqual(
            sc.calculate_fingerprint({"a": 1}),
            sc.calculate_fingerprint({"a": 2})
        )

    def test_fingerprint_length(self):
        fingerprint = sc.calculate_fingerprint(
            {"test": True}
        )

        self.assertEqual(len(fingerprint), 64)

    def test_non_standard_json_rejected(self):
        with self.assertRaises(ValueError):
            sc.calculate_fingerprint({
                "value": float("nan")
            })

    def test_evidence_fingerprint_changes(self):
        before = sc.build_evidence_fingerprint(
            self.state
        )

        self.state["evidence"]["EV-001"][
            "user"
        ] = "bob"

        after = sc.build_evidence_fingerprint(
            self.state
        )

        self.assertNotEqual(before, after)

    def test_action_permissions(self):
        action = make_action(
            "REQUERY_EVIDENCE",
            "EV-001"
        )

        self.assertTrue(action["read_only"])
        self.assertTrue(action["automatic"])

        self.assertFalse(
            action["allow_scope_expansion"]
        )

        self.assertFalse(
            action["response_execution_allowed"]
        )

    def test_unknown_action_rejected(self):
        with self.assertRaises(ValueError):
            make_action(
                "DELETE_EVENT",
                "EV-001"
            )

    def test_unknown_tool_rejected(self):
        with self.assertRaises(ValueError):
            make_action(
                "ADD_INVESTIGATION_TASK",
                "RUN_POWERSHELL"
            )

    def test_unknown_hypothesis_rejected(self):
        with self.assertRaises(ValueError):
            make_action(
                "ADD_HYPOTHESIS",
                "H999"
            )

    def test_invalid_evidence_target(self):
        with self.assertRaises(ValueError):
            make_action(
                "REQUERY_EVIDENCE",
                "../secret"
            )

    def test_manual_review_not_automatic(self):
        action = make_action(
            "REQUEST_HUMAN_REVIEW",
            "INVESTIGATION"
        )

        self.assertFalse(action["automatic"])

    def test_action_deduplication(self):
        action = make_action(
            "EXCLUDE_EVIDENCE",
            "EV-001"
        )

        result = sc.deduplicate_actions([
            action,
            deepcopy(action)
        ])

        self.assertEqual(len(result), 1)

    def test_action_sorting(self):
        actions = [
            make_action(
                "REASSESS_EVIDENCE",
                "INVESTIGATION"
            ),
            make_action(
                "EXCLUDE_EVIDENCE",
                "EV-001"
            )
        ]

        result = sc.sort_actions(actions)

        self.assertEqual(
            result[0]["action_type"],
            "EXCLUDE_EVIDENCE"
        )

    def test_scope_tampering_rejected(self):
        self.state["original_scope"][
            "related_ips"
        ].append("192.0.2.99")

        with self.assertRaises(ValueError):
            sc.create_correction_state(self.state)

    def test_response_permission_tampering(self):
        self.state[
            "response_execution_allowed"
        ] = True

        with self.assertRaises(ValueError):
            sc.create_correction_state(self.state)

    def test_human_review_tampering(self):
        self.state["human_review_required"] = False

        with self.assertRaises(ValueError):
            sc.create_correction_state(self.state)

    def test_case_identity_mismatch(self):
        self.correction["case_id"] = "CASE-OTHER"

        with self.assertRaises(ValueError):
            sc.validate_correction_state(
                self.state,
                self.correction
            )

    def test_build_correction_plan(self):
        plan = sc.build_correction_plan(
            state=self.state,
            correction_state=self.correction,
            event_lookup=make_lookup(
                list(self.state["evidence"].values())
            )
        )

        self.assertFalse(
            plan["response_execution_allowed"]
        )

        self.assertLessEqual(
            plan["action_count"],
            sc.MAX_ACTIONS_PER_ROUND
        )

    def test_round_budget_reserved(self):
        plan = self.make_plan()

        updated = sc.start_correction_round(
            self.state,
            self.correction,
            plan
        )

        self.assertEqual(
            updated["round_count"], 1
        )

        self.assertEqual(
            updated["total_actions"], 2
        )

        self.assertIsNotNone(
            updated["active_round"]
        )

    def test_original_correction_not_modified(self):
        original = deepcopy(self.correction)

        sc.start_correction_round(
            self.state,
            self.correction,
            self.make_plan()
        )

        self.assertEqual(
            self.correction,
            original
        )

    def test_stale_plan_rejected(self):
        plan = self.make_plan()

        self.state["evidence"]["EV-001"][
            "user"
        ] = "bob"

        with self.assertRaises(ValueError):
            sc.start_correction_round(
                self.state,
                self.correction,
                plan
            )

    def test_action_permission_tampering(self):
        plan = self.make_plan()

        plan["actions"][0][
            "response_execution_allowed"
        ] = True

        with self.assertRaises(ValueError):
            sc.start_correction_round(
                self.state,
                self.correction,
                plan
            )

    def test_action_fingerprint_tampering(self):
        plan = self.make_plan()

        plan["actions"][0]["action_id"] = "fake"

        with self.assertRaises(ValueError):
            sc.start_correction_round(
                self.state,
                self.correction,
                plan
            )

    def test_unknown_evidence_rejected(self):
        plan = make_correction_plan(
            self.state,
            self.correction,
            [
                make_action(
                    "EXCLUDE_EVIDENCE",
                    "EV-UNKNOWN"
                ),
                make_action(
                    "REASSESS_EVIDENCE",
                    "INVESTIGATION"
                )
            ]
        )

        with self.assertRaises(ValueError):
            sc.start_correction_round(
                self.state,
                self.correction,
                plan
            )

    def test_round_limit(self):
        self.correction["round_count"] = (
            sc.MAX_CORRECTION_ROUNDS
        )

        with self.assertRaises(ValueError):
            sc.start_correction_round(
                self.state,
                self.correction,
                self.make_plan()
            )

    def test_total_action_limit(self):
        self.correction["total_actions"] = (
            sc.MAX_TOTAL_ACTIONS
        )

        with self.assertRaises(ValueError):
            sc.start_correction_round(
                self.state,
                self.correction,
                self.make_plan()
            )

    def test_action_attempt_limit(self):
        plan = self.make_plan()

        action_id = plan["actions"][0]["action_id"]

        self.correction["action_attempts"][
            action_id
        ] = sc.MAX_ACTION_ATTEMPTS

        with self.assertRaises(ValueError):
            sc.start_correction_round(
                self.state,
                self.correction,
                plan
            )

    def test_reassessment_required(self):
        plan = self.make_plan()
        plan["actions"].pop()

        with self.assertRaises(ValueError):
            sc.start_correction_round(
                self.state,
                self.correction,
                plan
            )

    def test_reassessment_must_be_last(self):
        plan = self.make_plan()
        plan["actions"].reverse()

        with self.assertRaises(ValueError):
            sc.start_correction_round(
                self.state,
                self.correction,
                plan
            )

    def test_duplicate_action_rejected(self):
        plan = self.make_plan()

        plan["actions"].insert(
            0,
            deepcopy(plan["actions"][0])
        )

        with self.assertRaises(ValueError):
            sc.start_correction_round(
                self.state,
                self.correction,
                plan
            )

    def test_finish_unchanged_round(self):
        plan = self.make_plan()

        active = sc.start_correction_round(
            self.state,
            self.correction,
            plan
        )

        results = [
            {
                "action_id": action["action_id"],
                "status": "COMPLETED"
            }
            for action in plan["actions"]
        ]

        finished = sc.finish_correction_round(
            self.state,
            active,
            results
        )

        self.assertEqual(
            finished["status"],
            "STALLED"
        )

        self.assertIsNone(
            finished["active_round"]
        )

    def test_finish_changed_round(self):
        plan = self.make_plan()

        active = sc.start_correction_round(
            self.state,
            self.correction,
            plan
        )

        self.state["evidence"]["EV-001"][
            "message"
        ] = "Updated synthetic observation"

        results = [
            {
                "action_id": action["action_id"],
                "status": "COMPLETED"
            }
            for action in plan["actions"]
        ]

        finished = sc.finish_correction_round(
            self.state,
            active,
            results
        )

        self.assertEqual(
            finished["status"],
            "READY"
        )

    def test_failed_round_requires_review(self):
        plan = self.make_plan()

        active = sc.start_correction_round(
            self.state,
            self.correction,
            plan
        )

        results = [
            {
                "action_id": action["action_id"],
                "status": "FAILED"
            }
            for action in plan["actions"]
        ]

        finished = sc.finish_correction_round(
            self.state,
            active,
            results
        )

        self.assertEqual(
            finished["status"],
            "HUMAN_REVIEW_REQUIRED"
        )

    def test_missing_action_results(self):
        active = sc.start_correction_round(
            self.state,
            self.correction,
            self.make_plan()
        )

        with self.assertRaises(ValueError):
            sc.finish_correction_round(
                self.state,
                active,
                []
            )

    def test_repeated_plan_detection(self):
        investigation_hash = (
            sc.build_investigation_fingerprint(
                self.state
            )
        )

        plan_hash = sc.build_plan_fingerprint(
            self.make_plan()["actions"]
        )

        self.correction["round_history"].append({
            "investigation_fingerprint":
                investigation_hash,
            "plan_fingerprint": plan_hash
        })

        self.assertTrue(
            sc.detect_repeated_plan(
                self.correction,
                investigation_hash,
                plan_hash
            )
        )


# ==================================================
# S5.5 Reliability Store
# ==================================================

class TestReliabilityStore(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()

        self.addCleanup(self.temp.cleanup)

        self.root = Path(self.temp.name)

        patcher = patch.object(
            rs,
            "RELIABILITY_DIR",
            self.root
        )

        patcher.start()

        self.addCleanup(patcher.stop)

        self.payload = {
            "case_id": "CASE-001",
            "status": "HUMAN_REVIEW_REQUIRED",
            "human_review_required": True,
            "response_execution_allowed": False
        }

    def save(self, record_type="FINAL_REPORT"):
        return rs.save_reliability_record(
            case_id="CASE-001",
            run_id="RUN-001",
            record_type=record_type,
            payload=self.payload
        )

    def test_save_final_report(self):
        record = self.save()

        self.assertEqual(
            record["record_type"],
            "FINAL_REPORT"
        )

        self.assertEqual(
            record["case_id"],
            "CASE-001"
        )

    def test_load_final_report(self):
        saved = self.save()

        records = rs.load_final_reliability_reports(
            "CASE-001"
        )

        self.assertEqual(len(records), 1)

        self.assertEqual(
            records[0]["record_id"],
            saved["record_id"]
        )

    def test_save_checkpoint(self):
        self.save("CHECKPOINT")

        records = rs.load_reliability_checkpoints(
            "CASE-001",
            "RUN-001"
        )

        self.assertEqual(len(records), 1)

    def test_record_type_filter(self):
        self.save("CHECKPOINT")
        self.save("FINAL_REPORT")

        reports = rs.load_final_reliability_reports(
            "CASE-001"
        )

        self.assertEqual(len(reports), 1)

    def test_missing_case(self):
        records = rs.load_reliability_records(
            "CASE-UNKNOWN"
        )

        self.assertEqual(records, [])

    def test_case_path_traversal(self):
        with self.assertRaises(ValueError):
            rs.save_reliability_record(
                case_id="../secret",
                run_id="RUN-001",
                record_type="FINAL_REPORT",
                payload=self.payload
            )

    def test_run_path_traversal(self):
        with self.assertRaises(ValueError):
            rs.save_reliability_record(
                case_id="CASE-001",
                run_id="../secret",
                record_type="FINAL_REPORT",
                payload=self.payload
            )

    def test_invalid_record_type(self):
        with self.assertRaises(ValueError):
            self.save("INVALID")

    def test_payload_case_mismatch(self):
        self.payload["case_id"] = "CASE-OTHER"

        with self.assertRaises(ValueError):
            self.save()

    def test_response_permission_rejected(self):
        self.payload[
            "response_execution_allowed"
        ] = True

        with self.assertRaises(ValueError):
            self.save()

    def test_human_review_required(self):
        self.payload["human_review_required"] = False

        with self.assertRaises(ValueError):
            self.save()

    def test_unique_record_ids(self):
        first = self.save()
        second = self.save()

        self.assertNotEqual(
            first["record_id"],
            second["record_id"]
        )

    def test_no_temporary_files_left(self):
        self.save()

        self.assertEqual(
            list(self.root.rglob("*.tmp")),
            []
        )

    def test_failed_serialisation_cleanup(self):
        self.payload["invalid"] = float("nan")

        with self.assertRaises(ValueError):
            self.save()

        self.assertEqual(
            list(self.root.rglob("*.tmp")),
            []
        )


# ==================================================
# S5.5 Reliability Execution
# ==================================================

class TestReliabilityExecution(unittest.TestCase):

    def setUp(self):
        self.state = make_state()
        self.runtime = ro.create_runtime(self.state)

        self.lookup = make_lookup(
            list(self.state["evidence"].values())
        )

        audit_patcher = patch.object(
            ro,
            "write_audit_event"
        )

        self.audit = audit_patcher.start()

        self.addCleanup(audit_patcher.stop)

        store_patcher = patch.object(
            ro,
            "save_reliability_record",
            return_value={
                "record_id": "TEST-RECORD"
            }
        )

        self.store = store_patcher.start()

        self.addCleanup(store_patcher.stop)

    def execute(self, action):
        return ro.execute_correction_action(
            state=self.state,
            runtime=self.runtime,
            action=action,
            event_lookup=self.lookup
        )

    def test_runtime_identity(self):
        self.assertEqual(
            self.runtime["case_id"],
            self.state["case_id"]
        )

        self.assertFalse(
            self.runtime["response_execution_allowed"]
        )

    def test_exclude_evidence(self):
        action = make_action(
            "EXCLUDE_EVIDENCE",
            "EV-001"
        )

        state, result = self.execute(action)

        self.assertEqual(
            result["status"], "COMPLETED"
        )

        self.assertIn(
            "EV-001",
            self.runtime["excluded_evidence_ids"]
        )

        self.assertIn(
            "EV-001",
            state["evidence"]
        )

    def test_exclusion_does_not_delete_evidence(self):
        original = deepcopy(self.state["evidence"])

        self.execute(
            make_action(
                "EXCLUDE_EVIDENCE",
                "EV-001"
            )
        )

        self.assertEqual(
            self.state["evidence"],
            original
        )

    def test_duplicate_exclusion(self):
        action = make_action(
            "EXCLUDE_EVIDENCE",
            "EV-001"
        )

        self.execute(action)

        _, result = self.execute(action)

        self.assertEqual(
            result["status"], "SKIPPED"
        )

    def test_unknown_evidence_exclusion(self):
        _, result = self.execute(
            make_action(
                "EXCLUDE_EVIDENCE",
                "EV-UNKNOWN"
            )
        )

        self.assertEqual(
            result["status"], "REJECTED"
        )

    def test_requery_valid_evidence(self):
        _, result = self.execute(
            make_action(
                "REQUERY_EVIDENCE",
                "EV-001"
            )
        )

        self.assertEqual(
            result["status"], "COMPLETED"
        )

        self.assertTrue(
            self.runtime["recovery_observations"]
        )

    def test_requery_missing_record(self):
        self.lookup = lambda _: None

        _, result = self.execute(
            make_action(
                "REQUERY_EVIDENCE",
                "EV-001"
            )
        )

        self.assertEqual(
            result["status"], "SKIPPED"
        )

    def test_requery_source_failure(self):
        self.lookup = Mock(
            side_effect=OSError("Synthetic failure")
        )

        _, result = self.execute(
            make_action(
                "REQUERY_EVIDENCE",
                "EV-001"
            )
        )

        self.assertEqual(
            result["status"], "FAILED"
        )

    def test_requery_wrong_identifier(self):
        self.lookup = lambda _: make_event(
            event_id="EV-WRONG"
        )

        _, result = self.execute(
            make_action(
                "REQUERY_EVIDENCE",
                "EV-001"
            )
        )

        self.assertEqual(
            result["status"], "REJECTED"
        )

    def test_requery_does_not_overwrite(self):
        original = deepcopy(
            self.state["evidence"]["EV-001"]
        )

        conflicting = deepcopy(original)
        conflicting["user"] = "bob"

        self.lookup = lambda _: conflicting

        state, result = self.execute(
            make_action(
                "REQUERY_EVIDENCE",
                "EV-001"
            )
        )

        self.assertEqual(
            state["evidence"]["EV-001"],
            original
        )

        self.assertNotEqual(
            result["status"], "COMPLETED"
        )

    def test_requery_observation_limit(self):
        self.runtime["recovery_observations"] = [
            {}
            for _ in range(
                ro.MAX_RECOVERY_OBSERVATIONS
            )
        ]

        _, result = self.execute(
            make_action(
                "REQUERY_EVIDENCE",
                "EV-001"
            )
        )

        self.assertEqual(
            result["status"], "SKIPPED"
        )

    def test_add_registered_hypothesis(self):
        self.state["plan"]["hypotheses"] = []

        state, result = self.execute(
            make_action(
                "ADD_HYPOTHESIS",
                "H01"
            )
        )

        self.assertEqual(
            result["status"], "COMPLETED"
        )

        self.assertIn(
            hv.HYPOTHESIS_REGISTRY["H01"]["statement"],
            state["plan"]["hypotheses"]
        )

    def test_duplicate_hypothesis(self):
        self.state["plan"]["hypotheses"] = [
            hv.HYPOTHESIS_REGISTRY["H01"]["statement"]
        ]

        _, result = self.execute(
            make_action(
                "ADD_HYPOTHESIS",
                "H01"
            )
        )

        self.assertEqual(
            result["status"], "SKIPPED"
        )

    def test_hypothesis_revision_limit(self):
        self.state["plan"]["hypotheses"] = []

        self.state["plan"]["revision"] = (
            ro.MAX_PLAN_REVISIONS
        )

        _, result = self.execute(
            make_action(
                "ADD_HYPOTHESIS",
                "H01"
            )
        )

        self.assertEqual(
            result["status"], "SKIPPED"
        )

    def test_tool_call_budget(self):
        self.runtime["tool_calls"] = (
            ro.MAX_CORRECTION_TOOL_CALLS
        )

        with patch.object(
            ro,
            "execute_investigation_task"
        ) as tool:

            _, result = self.execute(
                make_action(
                    "ADD_INVESTIGATION_TASK",
                    "SEARCH_AUTH_EVENTS"
                )
            )

        self.assertEqual(
            result["status"], "SKIPPED"
        )

        tool.assert_not_called()

    def test_read_only_required(self):
        action = make_action(
            "REQUERY_EVIDENCE",
            "EV-001"
        )

        action["read_only"] = False

        _, result = self.execute(action)

        self.assertEqual(
            result["status"], "REJECTED"
        )

    def test_scope_expansion_forbidden(self):
        action = make_action(
            "REQUERY_EVIDENCE",
            "EV-001"
        )

        action["allow_scope_expansion"] = True

        _, result = self.execute(action)

        self.assertEqual(
            result["status"], "REJECTED"
        )

    def test_response_execution_forbidden(self):
        action = make_action(
            "REQUERY_EVIDENCE",
            "EV-001"
        )

        action["response_execution_allowed"] = True

        _, result = self.execute(action)

        self.assertEqual(
            result["status"], "REJECTED"
        )

    def test_manual_action_rejected(self):
        _, result = self.execute(
            make_action(
                "REQUEST_HUMAN_REVIEW",
                "INVESTIGATION"
            )
        )

        self.assertEqual(
            result["status"], "REJECTED"
        )

    def test_final_validation_excludes_evidence(self):
        self.runtime["excluded_evidence_ids"] = [
            "EV-001"
        ]

        report = ro.build_reliability_validation(
            state=self.state,
            runtime=self.runtime,
            event_lookup=self.lookup
        )

        self.assertNotIn(
            "EV-001",
            report["eligible_evidence_ids"]
        )

        self.assertIn(
            "EV-001",
            report["excluded_evidence_ids"]
        )

    def test_final_report_no_confirmed_attack(self):
        validation = ro.build_reliability_validation(
            self.state,
            self.runtime,
            self.lookup
        )

        report = ro.build_final_report(
            self.state,
            self.runtime,
            validation,
            "HUMAN_REVIEW_REQUIRED",
            "TEST"
        )

        self.assertFalse(report["confirmed_attack"])

        self.assertFalse(
            report["response_execution_allowed"]
        )

        self.assertTrue(
            report["human_review_required"]
        )

    def test_expired_deadline(self):
        _, status, reason = ro.run_reliability_loop(
            state=self.state,
            runtime=self.runtime,
            event_lookup=self.lookup,
            deadline=0
        )

        self.assertEqual(
            status, "LIMIT_REACHED"
        )

        self.assertEqual(
            reason, "TIME_BUDGET_EXHAUSTED"
        )

    def test_round_limit(self):
        self.runtime["correction_state"][
            "round_count"
        ] = sc.MAX_CORRECTION_ROUNDS

        _, status, reason = ro.run_reliability_loop(
            state=self.state,
            runtime=self.runtime,
            event_lookup=self.lookup,
            deadline=ro.monotonic() + 60
        )

        self.assertEqual(
            status, "LIMIT_REACHED"
        )

        self.assertEqual(
            reason, "ROUND_LIMIT_REACHED"
        )

    def test_checkpoint_failure_prevents_execution(self):
        plan = make_correction_plan(
            self.state,
            self.runtime["correction_state"],
            [
                make_action(
                    "EXCLUDE_EVIDENCE",
                    "EV-001"
                ),
                make_action(
                    "REASSESS_EVIDENCE",
                    "INVESTIGATION"
                )
            ]
        )

        self.store.side_effect = OSError(
            "Synthetic storage failure"
        )

        with patch.object(
            ro,
            "execute_correction_action"
        ) as execute:

            with self.assertRaises(OSError):
                ro.execute_correction_round(
                    state=self.state,
                    runtime=self.runtime,
                    correction_plan=plan,
                    event_lookup=self.lookup,
                    deadline=ro.monotonic() + 60
                )

        execute.assert_not_called()

    def test_audit_failure_prevents_execution(self):
        plan = make_correction_plan(
            self.state,
            self.runtime["correction_state"],
            [
                make_action(
                    "EXCLUDE_EVIDENCE",
                    "EV-001"
                ),
                make_action(
                    "REASSESS_EVIDENCE",
                    "INVESTIGATION"
                )
            ]
        )

        self.audit.side_effect = OSError(
            "Synthetic audit failure"
        )

        with patch.object(
            ro,
            "execute_correction_action"
        ) as execute:

            with self.assertRaises(OSError):
                ro.execute_correction_round(
                    state=self.state,
                    runtime=self.runtime,
                    correction_plan=plan,
                    event_lookup=self.lookup,
                    deadline=ro.monotonic() + 60
                )

        execute.assert_not_called()


# ==================================================
# S5 Integration
# ==================================================

class TestS5Integration(unittest.TestCase):

    def setUp(self):
        self.state = make_state()

        self.base = make_base_result(
            self.state
        )

        self.lookup = make_lookup(
            list(self.state["evidence"].values())
        )

        self.temp = tempfile.TemporaryDirectory()

        self.addCleanup(self.temp.cleanup)

        patches = [
            patch.object(
                rs,
                "RELIABILITY_DIR",
                Path(self.temp.name)
            ),
            patch.object(
                ro,
                "run_s4_investigation",
                return_value=deepcopy(self.base)
            ),
            patch.object(
                ro,
                "write_audit_event"
            )
        ]

        self.mocks = []

        for patcher in patches:
            self.mocks.append(patcher.start())
            self.addCleanup(patcher.stop)

        self.s4 = self.mocks[1]
        self.audit = self.mocks[2]

    def run_s5(self):
        return ro.run_s5_investigation(
            alert_id="ALERT-001",
            event_lookup=self.lookup
        )

    def test_invalid_alert_id(self):
        with self.assertRaises(ValueError):
            ro.run_s5_investigation("")

    def test_invalid_timeout(self):
        with self.assertRaises(ValueError):
            ro.run_s5_investigation(
                "ALERT-001",
                timeout_seconds=0
            )

    def test_boolean_timeout_rejected(self):
        with self.assertRaises(TypeError):
            ro.run_s5_investigation(
                "ALERT-001",
                timeout_seconds=True
            )

    def test_invalid_lookup(self):
        with self.assertRaises(TypeError):
            ro.run_s5_investigation(
                "ALERT-001",
                event_lookup="invalid"
            )

    def test_s4_called_once(self):
        self.run_s5()

        self.s4.assert_called_once()

        self.assertTrue(
            self.s4.call_args.kwargs["return_state"]
        )

    def test_s4_failure(self):
        self.s4.return_value = {
            "success": False,
            "s4_status": "FAILED"
        }

        result = self.run_s5()

        self.assertEqual(
            result["s5_status"], "SKIPPED"
        )

        self.assertFalse(result["s5_success"])

    def test_s4_exception(self):
        self.s4.side_effect = OSError(
            "Synthetic failure"
        )

        result = self.run_s5()

        self.assertEqual(
            result["s5_status"], "FAILED"
        )

    def test_s4_audit_failure(self):
        self.base["s4_audit_written"] = False

        self.s4.return_value = self.base

        result = self.run_s5()

        self.assertEqual(
            result["s5_status"], "SKIPPED"
        )

    def test_s4_recovery_required(self):
        self.base["recovery_required"] = True

        self.s4.return_value = self.base

        result = self.run_s5()

        self.assertEqual(
            result["s5_status"], "SKIPPED"
        )

    def test_full_reliability_flow(self):
        result = self.run_s5()

        self.assertTrue(
            result["s5_success"],
            result
        )

        self.assertTrue(
            result["s5_audit_written"]
        )

        self.assertIsNotNone(
            result["reliability_record"]
        )

    def test_internal_state_not_exposed(self):
        result = self.run_s5()

        self.assertNotIn(
            "investigation_state",
            result
        )

    def test_final_report_persisted(self):
        result = self.run_s5()

        self.assertTrue(
            result["s5_success"],
            result
        )

        records = rs.load_final_reliability_reports(
            "CASE-001"
        )

        self.assertEqual(len(records), 1)

    def test_checkpoint_persisted(self):
        result = self.run_s5()

        self.assertTrue(
            result["s5_success"],
            result
        )

        records = rs.load_reliability_records(
            "CASE-001",
            record_type="CHECKPOINT"
        )

        self.assertGreater(len(records), 0)

    def test_original_s4_state_preserved(self):
        original = deepcopy(
            self.s4.return_value
        )

        self.run_s5()

        self.assertEqual(
            self.s4.return_value,
            original
        )

    def test_final_permissions(self):
        result = self.run_s5()

        self.assertFalse(
            result["response_execution_allowed"]
        )

        self.assertTrue(
            result["human_review_required"]
        )

    def test_storage_failure(self):
        with patch.object(
            ro,
            "save_reliability_record",
            side_effect=OSError("Storage failure")
        ):
            result = self.run_s5()

        self.assertEqual(
            result["s5_status"], "FAILED"
        )

        self.assertFalse(result["s5_success"])

    def test_initial_audit_failure(self):
        self.audit.side_effect = OSError(
            "Audit failure"
        )

        result = self.run_s5()

        self.assertFalse(result["s5_success"])

    def test_final_audit_failure(self):
        def audit_handler(
            event_type,
            details,
            case_id=None
        ):
            if event_type == "S5_INVESTIGATION_FINISHED":
                raise OSError("Final audit failure")

        self.audit.side_effect = audit_handler

        result = self.run_s5()

        self.assertEqual(
            result["s5_status"],
            "AUDIT_FAILED"
        )

        self.assertFalse(result["s5_success"])

        self.assertTrue(
            result["recovery_required"]
        )

        self.assertIn(
            "pending_record_id",
            result
        )

    def test_correction_budget_not_exceeded(self):
        result = self.run_s5()

        self.assertTrue(
            result["s5_success"],
            result
        )

        report = result[
            "reliability_record"
        ]["payload"]

        self.assertLessEqual(
            report["round_count"],
            sc.MAX_CORRECTION_ROUNDS
        )

        self.assertLessEqual(
            report["reserved_action_count"],
            sc.MAX_TOTAL_ACTIONS
        )

        self.assertLessEqual(
            report["correction_tool_calls"],
            ro.MAX_CORRECTION_TOOL_CALLS
        )


# ==================================================
# Real End-to-End Tests
# ==================================================

class TestS5EndToEnd(unittest.TestCase):

    def setUp(self):
        from storage import event_store
        from storage import alert_manager
        from storage import case_manager
        from storage import audit_store
        from storage import investigation_plan_store
        from memory import investigation_memory

        self.temp = tempfile.TemporaryDirectory()

        self.addCleanup(self.temp.cleanup)

        self.root = Path(self.temp.name)

        self.event_store = event_store
        self.audit_store = audit_store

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
                case_manager,
                "CASE_DIR",
                str(self.root / "cases")
            ),
            patch.object(
                audit_store,
                "AUDIT_DIR",
                str(self.root / "audit")
            ),
            patch.object(
                audit_store,
                "AUDIT_FILE",
                str(
                    self.root / "audit" / "audit.jsonl"
                )
            ),
            patch.object(
                investigation_memory,
                "MEMORY_STORE_PATH",
                self.root / "memory.json"
            ),
            patch.object(
                investigation_plan_store,
                "INVESTIGATION_PLAN_DIR",
                self.root / "plans"
            ),
            patch.object(
                rs,
                "RELIABILITY_DIR",
                self.root / "reliability"
            )
        ]

        for patcher in patches:
            patcher.start()
            self.addCleanup(patcher.stop)

    def create_alert(self):
        from telemetry.security_event import SecurityEvent
        from soc_pipeline import ingest_telemetry

        events = []

        for index in range(5):
            timestamp = (
                BASE_TIME
                + timedelta(seconds=index * 20)
            )

            event = SecurityEvent(
                timestamp=timestamp.isoformat(),
                source="windows_security",
                event_type="authentication_failure",
                host="lab-pc",
                src_ip="192.0.2.10",
                user="alice",
                message="Synthetic authentication failure",
                event_id_source=(
                    f"lab-pc:Security:{1000 + index}"
                )
            )

            events.append(event)

        result = ingest_telemetry(
            "normalized",
            events=events
        )

        self.assertTrue(
            result["success"],
            result
        )

        alerts = result["created_alerts"]

        self.assertTrue(alerts)

        return alerts[0]["alert_id"]

    def test_real_s4_default_interface(self):
        from investigation.investigation_orchestrator import (
            run_s4_investigation
        )

        alert_id = self.create_alert()

        result = run_s4_investigation(alert_id)

        self.assertIn("s4_status", result)

        self.assertNotIn(
            "investigation_state",
            result
        )

    def test_real_s4_state_interface(self):
        from investigation.investigation_orchestrator import (
            run_s4_investigation
        )

        alert_id = self.create_alert()

        result = run_s4_investigation(
            alert_id,
            return_state=True
        )

        self.assertIn(
            "investigation_state",
            result
        )

        state = result["investigation_state"]

        self.assertEqual(
            state["case_id"],
            result["case_id"]
        )

        self.assertFalse(
            state["response_execution_allowed"]
        )

    def test_real_s5_pipeline(self):
        alert_id = self.create_alert()

        result = ro.run_s5_investigation(
            alert_id=alert_id
        )

        self.assertTrue(
            result["s5_success"],
            result
        )

        self.assertIsNotNone(
            result["reliability_record"]
        )

        self.assertTrue(
            result["s5_audit_written"]
        )

    def test_real_s5_telemetry_preserved(self):
        alert_id = self.create_alert()

        before = deepcopy(
            self.event_store.load_events()
        )

        result = ro.run_s5_investigation(
            alert_id=alert_id
        )

        self.assertTrue(
            result["s5_success"],
            result
        )

        after = self.event_store.load_events()

        self.assertEqual(before, after)

    def test_real_s5_report_storage(self):
        alert_id = self.create_alert()

        result = ro.run_s5_investigation(
            alert_id=alert_id
        )

        self.assertTrue(
            result["s5_success"],
            result
        )

        reports = rs.load_final_reliability_reports(
            result["case_id"]
        )

        self.assertEqual(len(reports), 1)

    def test_real_s5_audit(self):
        alert_id = self.create_alert()

        result = ro.run_s5_investigation(
            alert_id=alert_id
        )

        self.assertTrue(
            result["s5_success"],
            result
        )

        audit_file = (
            self.root / "audit" / "audit.jsonl"
        )

        content = audit_file.read_text(
            encoding="utf-8"
        )

        self.assertIn(
            "S5_INVESTIGATION_STARTED",
            content
        )

        self.assertIn(
            "S5_INVESTIGATION_FINISHED",
            content
        )

    def test_real_s5_single_case(self):
        alert_id = self.create_alert()

        result = ro.run_s5_investigation(
            alert_id=alert_id
        )

        self.assertTrue(
            result["s5_success"],
            result
        )

        case_files = list(
            (self.root / "cases").rglob("*.json")
        )

        self.assertEqual(len(case_files), 1)

    def test_real_s5_security_boundary(self):
        alert_id = self.create_alert()

        result = ro.run_s5_investigation(
            alert_id=alert_id
        )

        self.assertTrue(
            result["s5_success"],
            result
        )

        report = result[
            "reliability_record"
        ]["payload"]

        self.assertFalse(
            report["response_execution_allowed"]
        )

        self.assertFalse(
            report["confirmed_attack"]
        )

        self.assertTrue(
            report["human_review_required"]
        )

        self.assertEqual(
            report["review_status"],
            "PENDING_HUMAN_REVIEW"
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)