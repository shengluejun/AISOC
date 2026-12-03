import json
import tempfile
import unittest

from copy import deepcopy
from pathlib import Path
from datetime import datetime, timedelta, timezone
from contextlib import ExitStack
from unittest.mock import patch


from investigation import alert_classifier as classifier
from investigation import investigation_planner as planner
from investigation import investigation_tool_registry as registry
from investigation import adaptive_investigation as adaptive
from investigation import investigation_orchestrator as orchestrator

from storage import investigation_plan_store as plan_store
from storage import event_store
from storage import alert_manager
from storage import audit_store
from storage import case_manager

from memory import investigation_memory

from telemetry.security_event import SecurityEvent
from soc_pipeline import ingest_telemetry


BASE_TIME = datetime(
    2026, 1, 1, 10, 0,
    tzinfo=timezone.utc
)


# ==================================================
# Test Data
# ==================================================


def make_event(
    event_id="EV-001",
    event_type="authentication_failure",
    minutes=0,
    user="alice",
    host="lab-pc",
    src_ip="192.0.2.10"
):

    return {
        "event_uid": event_id,
        "timestamp": (
            BASE_TIME + timedelta(minutes=minutes)
        ).isoformat(),
        "source": "test",
        "event_type": event_type,
        "user": user,
        "host": host,
        "src_ip": src_ip,
        "dst_ip": "192.0.2.20",
        "severity": "MEDIUM",
        "message": "Synthetic test event"
    }


def make_context(events=None):

    if events is None:

        events = [
            make_event(
                event_id=f"EV-{index:03d}",
                minutes=index
            )
            for index in range(5)
        ]

    return {
        "context_version": "1.0",
        "case_id": "CASE-001",
        "alert": {
            "alert_id": "ALERT-001",
            "title": "Possible Account Brute Force",
            "severity": "HIGH",
            "related_ips": ["192.0.2.10"],
            "related_users": ["alice"],
            "related_hosts": ["lab-pc"],
            "timestamp": BASE_TIME.isoformat()
        },
        "evidence": {
            "events": events,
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
            "allow_response_execution": False,
            "human_approval_required": True
        }
    }


def make_state(context=None):

    if context is None:

        context = make_context()

    plan = planner.build_investigation_plan(
        context
    )

    return adaptive.create_investigation_state(
        plan,
        context
    )


def get_task(state, task_type):

    for task in state["plan"]["tasks"]:

        if task["task_type"] == task_type:

            return task

    raise AssertionError(
        f"Task not found: {task_type}"
    )


def make_tool_result(
    task,
    events=None,
    status="COMPLETED",
    data=None
):

    if data is None:

        data = {
            "events": events or []
        }

    return registry.build_tool_result(
        task=task,
        status=status,
        data=data if status == "COMPLETED" else None,
        error=None if status == "COMPLETED" else "TEST_ERROR"
    )


# ==================================================
# S4.1 - Alert Classifier
# ==================================================


class TestAlertClassifier(unittest.TestCase):

    def test_identity_classification(self):

        context = make_context()

        result = classifier.classify_investigation_context(
            context
        )

        self.assertEqual(
            result["classification"],
            "IDENTITY"
        )

    def test_endpoint_classification(self):

        alert = {
            "title": "Suspicious process"
        }

        events = [
            make_event(
                event_type="process_creation"
            )
        ]

        result = classifier.classify_alert(
            alert,
            events
        )

        self.assertEqual(
            result["classification"],
            "ENDPOINT"
        )

    def test_network_classification(self):

        alert = {
            "title": "Port scan"
        }

        events = [
            make_event(
                event_type="network_connection"
            )
        ]

        result = classifier.classify_alert(
            alert,
            events
        )

        self.assertEqual(
            result["classification"],
            "NETWORK"
        )

    def test_multi_domain_classification(self):

        events = [
            make_event(
                event_type="authentication_failure"
            ),
            make_event(
                event_id="EV-002",
                event_type="process_creation"
            ),
            make_event(
                event_id="EV-003",
                event_type="network_connection"
            )
        ]

        result = classifier.classify_alert(
            {"title": "Multiple events"},
            events
        )

        self.assertEqual(
            result["classification"],
            "MULTI_DOMAIN"
        )

        self.assertEqual(
            len(result["matched_domains"]),
            3
        )

    def test_unknown_classification(self):

        result = classifier.classify_alert(
            {"title": "Unknown activity"},
            []
        )

        self.assertEqual(
            result["classification"],
            "UNKNOWN"
        )

        self.assertIsNone(
            result["primary_domain"]
        )

    def test_keyword_classification(self):

        result = classifier.classify_alert(
            {"title": "PASSWORD SPRAYING"},
            []
        )

        self.assertEqual(
            result["classification"],
            "IDENTITY"
        )

    def test_duplicate_event_types(self):

        events = [
            make_event(
                event_id=f"EV-{index}"
            )
            for index in range(10)
        ]

        result = classifier.classify_alert(
            {"title": "Test"},
            events
        )

        self.assertEqual(
            len(result["event_types"]),
            1
        )

    def test_invalid_alert(self):

        with self.assertRaises(TypeError):

            classifier.classify_alert(
                "invalid"
            )

    def test_invalid_events(self):

        with self.assertRaises(TypeError):

            classifier.classify_alert(
                {},
                "invalid"
            )

    def test_invalid_event_record(self):

        with self.assertRaises(TypeError):

            classifier.classify_alert(
                {},
                ["invalid"]
            )

    def test_classifier_security_flags(self):

        result = classifier.classify_investigation_context(
            make_context()
        )

        self.assertTrue(
            result["human_review_required"]
        )

        self.assertFalse(
            result["response_execution_allowed"]
        )


# ==================================================
# S4.2 - Investigation Planner
# ==================================================


class TestInvestigationPlanner(unittest.TestCase):

    def setUp(self):

        self.context = make_context()

        self.plan = planner.build_investigation_plan(
            self.context
        )

    def test_identity_plan(self):

        task_types = {
            task["task_type"]
            for task in self.plan["tasks"]
        }

        self.assertIn(
            "SEARCH_AUTH_EVENTS",
            task_types
        )

        self.assertIn(
            "CHECK_SUCCESSFUL_LOGINS",
            task_types
        )

        self.assertIn(
            "CHECK_RELATED_USERS",
            task_types
        )

    def test_common_tasks(self):

        task_types = {
            task["task_type"]
            for task in self.plan["tasks"]
        }

        self.assertIn(
            "REVIEW_HISTORICAL_CASES",
            task_types
        )

        self.assertIn(
            "IDENTIFY_EVIDENCE_GAPS",
            task_types
        )

    def test_task_priority_order(self):

        priorities = [
            planner.PRIORITY_ORDER[
                task["priority"]
            ]
            for task in self.plan["tasks"]
        ]

        self.assertEqual(
            priorities,
            sorted(priorities)
        )

    def test_unique_task_ids(self):

        task_ids = [
            task["task_id"]
            for task in self.plan["tasks"]
        ]

        self.assertEqual(
            len(task_ids),
            len(set(task_ids))
        )

    def test_unique_task_types(self):

        task_types = [
            task["task_type"]
            for task in self.plan["tasks"]
        ]

        self.assertEqual(
            len(task_types),
            len(set(task_types))
        )

    def test_initial_task_status(self):

        for task in self.plan["tasks"]:

            self.assertEqual(
                task["status"],
                "PENDING"
            )

            self.assertEqual(
                task["attempt_count"],
                0
            )

    def test_task_security_flags(self):

        for task in self.plan["tasks"]:

            self.assertTrue(
                task["read_only"]
            )

            self.assertFalse(
                task["response_execution_allowed"]
            )

    def test_scope_values(self):

        scope = self.plan["scope"]

        self.assertEqual(
            scope["related_ips"],
            ["192.0.2.10"]
        )

        self.assertEqual(
            scope["related_users"],
            ["alice"]
        )

        self.assertEqual(
            scope["related_hosts"],
            ["lab-pc"]
        )

        self.assertEqual(
            len(scope["evidence_ids"]),
            5
        )

    def test_scope_not_expanded_from_events(self):

        self.context["evidence"]["events"].append(
            make_event(
                event_id="EV-NEW",
                user="bob",
                src_ip="198.51.100.10"
            )
        )

        plan = planner.build_investigation_plan(
            self.context
        )

        self.assertNotIn(
            "bob",
            plan["scope"]["related_users"]
        )

        self.assertNotIn(
            "198.51.100.10",
            plan["scope"]["related_ips"]
        )

    def test_multi_domain_task_limit(self):

        self.context["evidence"]["events"].extend([
            make_event(
                event_id="EV-PROCESS",
                event_type="process_creation"
            ),
            make_event(
                event_id="EV-NETWORK",
                event_type="network_connection"
            )
        ])

        plan = planner.build_investigation_plan(
            self.context
        )

        self.assertLessEqual(
            len(plan["tasks"]),
            planner.MAX_PLAN_TASKS
        )

    def test_unknown_plan(self):

        context = make_context([])

        context["alert"]["title"] = "Unknown"

        plan = planner.build_investigation_plan(
            context
        )

        task_types = {
            task["task_type"]
            for task in plan["tasks"]
        }

        self.assertIn(
            "REVIEW_ALERT_EVIDENCE",
            task_types
        )

    def test_missing_case_id(self):

        del self.context["case_id"]

        with self.assertRaises(ValueError):

            planner.build_investigation_plan(
                self.context
            )

    def test_invalid_scope_values(self):

        self.context["alert"]["related_ips"] = "invalid"

        with self.assertRaises(TypeError):

            planner.build_investigation_plan(
                self.context
            )

    def test_invalid_evidence_id(self):

        self.context["evidence"]["events"][0][
            "event_uid"
        ] = ""

        with self.assertRaises(ValueError):

            planner.build_investigation_plan(
                self.context
            )

    def test_plan_revision(self):

        self.assertEqual(
            self.plan["revision"],
            1
        )

    def test_plan_does_not_modify_context(self):

        original = deepcopy(
            self.context
        )

        planner.build_investigation_plan(
            self.context
        )

        self.assertEqual(
            self.context,
            original
        )


# ==================================================
# S4.3 - Investigation Tool Registry
# ==================================================


class TestInvestigationToolRegistry(unittest.TestCase):

    def setUp(self):

        self.context = make_context()

        self.state = make_state(
            self.context
        )

        self.scope = self.state["original_scope"]

        self.task = get_task(
            self.state,
            "SEARCH_AUTH_EVENTS"
        )

    def test_registered_tools(self):

        self.assertEqual(
            len(registry.list_investigation_tools()),
            12
        )

    def test_valid_scope(self):

        result = registry.validate_scope(
            self.scope,
            self.context
        )

        self.assertEqual(
            result,
            self.scope
        )

    def test_scope_subset(self):

        scope = deepcopy(
            self.scope
        )

        scope["related_ips"] = []

        result = registry.validate_scope(
            scope,
            self.context
        )

        self.assertEqual(
            result["related_ips"],
            []
        )

    def test_scope_expansion_rejected(self):

        scope = deepcopy(
            self.scope
        )

        scope["related_ips"].append(
            "198.51.100.50"
        )

        result = registry.execute_investigation_task(
            self.task,
            scope,
            self.context
        )

        self.assertEqual(
            result["status"],
            "REJECTED"
        )

    def test_case_scope_mismatch(self):

        scope = deepcopy(
            self.scope
        )

        scope["case_id"] = "OTHER-CASE"

        with self.assertRaises(ValueError):

            registry.validate_scope(
                scope,
                self.context
            )

    def test_alert_scope_mismatch(self):

        scope = deepcopy(
            self.scope
        )

        scope["alert_id"] = "OTHER-ALERT"

        with self.assertRaises(ValueError):

            registry.validate_scope(
                scope,
                self.context
            )

    def test_unexpected_scope_field(self):

        scope = deepcopy(
            self.scope
        )

        scope["allow_all"] = True

        with self.assertRaises(ValueError):

            registry.validate_scope(
                scope,
                self.context
            )

    def test_unknown_tool_rejected(self):

        task = deepcopy(
            self.task
        )

        task["task_type"] = "EXECUTE_COMMAND"

        result = registry.execute_investigation_task(
            task,
            self.scope,
            self.context
        )

        self.assertEqual(
            result["error"],
            "TOOL_NOT_ALLOWED"
        )

    def test_response_tool_rejected(self):

        task = deepcopy(
            self.task
        )

        task["response_execution_allowed"] = True

        result = registry.execute_investigation_task(
            task,
            self.scope,
            self.context
        )

        self.assertEqual(
            result["status"],
            "REJECTED"
        )

    def test_non_read_only_rejected(self):

        task = deepcopy(
            self.task
        )

        task["read_only"] = False

        result = registry.execute_investigation_task(
            task,
            self.scope,
            self.context
        )

        self.assertEqual(
            result["error"],
            "READ_ONLY_REQUIRED"
        )

    def test_empty_scope_does_not_query_store(self):

        scope = deepcopy(
            self.scope
        )

        scope["related_ips"] = []
        scope["related_users"] = []
        scope["related_hosts"] = []

        with patch.object(
            registry,
            "load_events"
        ) as mocked_load:

            result = registry.execute_investigation_task(
                self.task,
                scope,
                self.context
            )

            mocked_load.assert_not_called()

        self.assertEqual(
            result["data"]["events"],
            []
        )

        self.assertFalse(
            result["data"]["query_performed"]
        )

    def test_invalid_timestamp(self):

        self.assertIsNone(
            registry.parse_timestamp("invalid")
        )

    def test_naive_timestamp_rejected(self):

        self.assertIsNone(
            registry.parse_timestamp(
                "2026-01-01T10:00:00"
            )
        )

    def test_utc_timestamp(self):

        result = registry.parse_timestamp(
            "2026-01-01T10:00:00Z"
        )

        self.assertEqual(
            result,
            BASE_TIME
        )

    def test_time_window(self):

        start, end = registry.build_time_window(
            self.context
        )

        self.assertEqual(
            start,
            BASE_TIME
        )

        self.assertEqual(
            end,
            BASE_TIME + timedelta(minutes=64)
        )

    def test_maximum_time_window(self):

        context = make_context([
            make_event(minutes=0),
            make_event(
                event_id="EV-LATE",
                minutes=3000
            )
        ])

        start, end = registry.build_time_window(
            context
        )

        self.assertLessEqual(
            end - start,
            timedelta(hours=24)
        )

    def test_accumulated_evidence_does_not_extend_window(self):

        original = registry.build_time_window(
            self.context
        )

        self.context["accumulated_events"] = [
            make_event(minutes=5000)
        ]

        updated = registry.build_time_window(
            self.context
        )

        self.assertEqual(
            original,
            updated
        )

    def test_missing_time_window(self):

        context = make_context([])

        self.assertIsNone(
            registry.build_time_window(
                context
            )
        )

    def test_event_type_filter(self):

        records = [
            make_event(),
            make_event(
                event_id="EV-PROCESS",
                event_type="process_creation"
            )
        ]

        with patch.object(
            registry,
            "load_events",
            return_value=records
        ):

            result = registry.search_auth_events(
                self.scope,
                self.context
            )

        self.assertEqual(
            len(result["events"]),
            1
        )

    def test_unrelated_event_excluded(self):

        unrelated = make_event(
            event_id="EV-OTHER",
            user="bob",
            host="other-pc",
            src_ip="198.51.100.20"
        )

        with patch.object(
            registry,
            "load_events",
            return_value=[unrelated]
        ):

            result = registry.search_auth_events(
                self.scope,
                self.context
            )

        self.assertEqual(
            result["events"],
            []
        )

    def test_event_outside_time_window(self):

        records = [
            make_event(
                event_id="EV-OLD",
                minutes=-100
            ),
            make_event(
                event_id="EV-LATE",
                minutes=1000
            )
        ]

        with patch.object(
            registry,
            "load_events",
            return_value=records
        ):

            result = registry.search_auth_events(
                self.scope,
                self.context
            )

        self.assertEqual(
            result["events"],
            []
        )

    def test_duplicate_events_removed(self):

        event = make_event()

        with patch.object(
            registry,
            "load_events",
            return_value=[event, deepcopy(event)]
        ):

            result = registry.search_auth_events(
                self.scope,
                self.context
            )

        self.assertEqual(
            len(result["events"]),
            1
        )

    def test_result_limit(self):

        records = [
            make_event(
                event_id=f"EV-{index}"
            )
            for index in range(100)
        ]

        with patch.object(
            registry,
            "load_events",
            return_value=records
        ):

            result = registry.search_auth_events(
                self.scope,
                self.context
            )

        self.assertEqual(
            len(result["events"]),
            registry.MAX_TOOL_RESULTS
        )

        self.assertTrue(
            result["truncated"]
        )

        self.assertEqual(
            result["matched_count"],
            100
        )

    def test_unapproved_event_fields_removed(self):

        event = make_event()

        event["unexpected_field"] = "test"

        with patch.object(
            registry,
            "load_events",
            return_value=[event]
        ):

            result = registry.search_auth_events(
                self.scope,
                self.context
            )

        self.assertNotIn(
            "unexpected_field",
            result["events"][0]
        )

    def test_successful_login_after_failure(self):

        event = make_event(
            event_id="EV-SUCCESS",
            event_type="authentication_success",
            minutes=10
        )

        with patch.object(
            registry,
            "load_events",
            return_value=[event]
        ):

            result = registry.check_successful_logins(
                self.scope,
                self.context
            )

        self.assertEqual(
            result["related_success_count"],
            1
        )

    def test_successful_login_wrong_user(self):

        event = make_event(
            event_id="EV-SUCCESS",
            event_type="authentication_success",
            minutes=10,
            user="bob"
        )

        with patch.object(
            registry,
            "load_events",
            return_value=[event]
        ):

            result = registry.check_successful_logins(
                self.scope,
                self.context
            )

        self.assertEqual(
            result["related_success_count"],
            0
        )

    def test_successful_login_before_failure(self):

        event = make_event(
            event_id="EV-SUCCESS",
            event_type="authentication_success",
            minutes=0
        )

        with patch.object(
            registry,
            "load_events",
            return_value=[event]
        ):

            result = registry.check_successful_logins(
                self.scope,
                self.context
            )

        self.assertEqual(
            result["related_success_count"],
            0
        )

    def test_successful_login_uses_accumulated_failures(self):

        failure = make_event(
            event_id="EV-NEW-FAILURE",
            minutes=10,
            user="bob"
        )

        success = make_event(
            event_id="EV-NEW-SUCCESS",
            event_type="authentication_success",
            minutes=11,
            user="bob"
        )

        self.context["accumulated_events"] = [
            failure
        ]

        with patch.object(
            registry,
            "load_events",
            return_value=[success]
        ):

            result = registry.check_successful_logins(
                self.scope,
                self.context
            )

        self.assertEqual(
            result["related_success_count"],
            1
        )

    def test_historical_cases(self):

        self.context["history"]["related_cases"] = [
            {"case_id": "CASE-OLD"}
        ]

        result = registry.review_historical_cases(
            self.scope,
            self.context
        )

        self.assertEqual(
            len(result["historical_cases"]),
            1
        )

    def test_history_unavailable(self):

        self.context["history"]["available"] = False

        result = registry.review_historical_cases(
            self.scope,
            self.context
        )

        self.assertFalse(
            result["history_available"]
        )

    def test_evidence_gaps(self):

        self.context["evidence"][
            "missing_event_ids"
        ] = ["EV-MISSING"]

        result = registry.identify_evidence_gaps(
            self.scope,
            self.context
        )

        self.assertGreater(
            result["gap_count"],
            0
        )

    def test_store_failure_handled(self):

        with patch.object(
            registry,
            "load_events",
            side_effect=OSError("Test failure")
        ):

            result = registry.execute_investigation_task(
                self.task,
                self.scope,
                self.context
            )

        self.assertEqual(
            result["status"],
            "FAILED"
        )

    def test_tool_result_security_flags(self):

        with patch.object(
            registry,
            "load_events",
            return_value=[]
        ):

            result = registry.execute_investigation_task(
                self.task,
                self.scope,
                self.context
            )

        self.assertTrue(
            result["read_only"]
        )

        self.assertFalse(
            result["response_execution_allowed"]
        )

        self.assertTrue(
            result["human_review_required"]
        )


# ==================================================
# S4.4 - Adaptive Investigation
# ==================================================


class TestAdaptiveInvestigation(unittest.TestCase):

    def setUp(self):

        self.context = make_context()

        self.state = make_state(
            self.context
        )

    def test_initial_state(self):

        self.assertEqual(
            self.state["status"],
            "IN_PROGRESS"
        )

        self.assertEqual(
            len(self.state["evidence"]),
            5
        )

    def test_original_context_is_copied(self):

        self.context["alert"]["title"] = "Changed"

        self.assertNotEqual(
            self.state["original_context"]["alert"]["title"],
            "Changed"
        )

    def test_new_evidence_added(self):

        event = make_event(
            event_id="EV-NEW",
            minutes=10
        )

        result = adaptive.merge_new_evidence(
            self.state,
            [event]
        )

        self.assertEqual(
            result["new_evidence_count"],
            1
        )

        self.assertEqual(
            len(self.state["evidence"]),
            6
        )

    def test_duplicate_evidence(self):

        event = self.context["evidence"]["events"][0]

        result = adaptive.merge_new_evidence(
            self.state,
            [event]
        )

        self.assertEqual(
            result["duplicate_count"],
            1
        )

        self.assertEqual(
            len(self.state["evidence"]),
            5
        )

    def test_invalid_evidence_rejected(self):

        result = adaptive.merge_new_evidence(
            self.state,
            ["invalid", {}]
        )

        self.assertEqual(
            result["rejected_count"],
            2
        )

    def test_out_of_scope_evidence_rejected(self):

        event = make_event(
            event_id="EV-OTHER",
            user="bob",
            host="other-pc",
            src_ip="198.51.100.10"
        )

        result = adaptive.merge_new_evidence(
            self.state,
            [event]
        )

        self.assertEqual(
            result["rejected_count"],
            1
        )

    def test_out_of_window_evidence_rejected(self):

        event = make_event(
            event_id="EV-LATE",
            minutes=5000
        )

        result = adaptive.merge_new_evidence(
            self.state,
            [event]
        )

        self.assertEqual(
            result["rejected_count"],
            1
        )

    def test_evidence_limit(self):

        events = [
            make_event(
                event_id=f"EV-NEW-{index}"
            )
            for index in range(300)
        ]

        result = adaptive.merge_new_evidence(
            self.state,
            events
        )

        self.assertEqual(
            len(self.state["evidence"]),
            adaptive.MAX_TOTAL_EVIDENCE
        )

        self.assertGreater(
            result["omitted_count"],
            0
        )

    def test_successful_login_triggers_r01(self):

        task = get_task(
            self.state,
            "CHECK_SUCCESSFUL_LOGINS"
        )

        event = make_event(
            event_id="EV-SUCCESS",
            event_type="authentication_success",
            minutes=10
        )

        updated = adaptive.apply_tool_result(
            self.state,
            make_tool_result(task, [event])
        )

        self.assertIn(
            "R01",
            updated["triggered_rules"]
        )

        self.assertEqual(
            updated["plan"]["revision"],
            2
        )

        self.assertEqual(
            get_task(
                updated,
                "CHECK_RELATED_USERS"
            )["priority"],
            "HIGH"
        )

        self.assertEqual(
            get_task(
                updated,
                "CHECK_HOST_ACTIVITY"
            )["status"],
            "PENDING"
        )

    def test_process_event_triggers_r02(self):

        event = make_event(
            event_id="EV-PROCESS",
            event_type="process_creation"
        )

        adaptive.adapt_investigation_plan(
            self.state,
            [event]
        )

        self.assertIn(
            "R02",
            self.state["triggered_rules"]
        )

        self.assertIsNotNone(
            get_task(
                self.state,
                "CHECK_PERSISTENCE_EVENTS"
            )
        )

    def test_network_event_triggers_r03(self):

        event = make_event(
            event_id="EV-NETWORK",
            event_type="network_connection"
        )

        adaptive.adapt_investigation_plan(
            self.state,
            [event]
        )

        self.assertIn(
            "R03",
            self.state["triggered_rules"]
        )

        self.assertIsNotNone(
            get_task(
                self.state,
                "CHECK_DNS_ACTIVITY"
            )
        )

    def test_persistence_event_triggers_r04(self):

        event = make_event(
            event_id="EV-REGISTRY",
            event_type="registry_modification"
        )

        adaptive.adapt_investigation_plan(
            self.state,
            [event]
        )

        self.assertIn(
            "R04",
            self.state["triggered_rules"]
        )

        self.assertIsNotNone(
            get_task(
                self.state,
                "SEARCH_PROCESS_EVENTS"
            )
        )

    def test_new_failure_triggers_r05(self):

        task = get_task(
            self.state,
            "CHECK_SUCCESSFUL_LOGINS"
        )

        task["status"] = "COMPLETED"
        task["attempt_count"] = 1

        event = make_event(
            event_id="EV-NEW-FAILURE",
            event_type="authentication_failure"
        )

        adaptive.adapt_investigation_plan(
            self.state,
            [event],
            source_task_type="SEARCH_AUTH_EVENTS"
        )

        self.assertIn(
            "R05",
            self.state["triggered_rules"]
        )

        self.assertEqual(
            task["status"],
            "PENDING"
        )

    def test_rule_only_triggers_once(self):

        event = make_event(
            event_type="authentication_success"
        )

        adaptive.adapt_investigation_plan(
            self.state,
            [event]
        )

        revision = self.state["plan"]["revision"]

        changes = adaptive.adapt_investigation_plan(
            self.state,
            [event]
        )

        self.assertEqual(
            changes,
            []
        )

        self.assertEqual(
            self.state["plan"]["revision"],
            revision
        )

    def test_task_cannot_trigger_itself(self):

        event = make_event(
            event_type="process_creation"
        )

        changes = adaptive.adapt_investigation_plan(
            self.state,
            [event],
            source_task_type="CHECK_HOST_ACTIVITY"
        )

        task_types = {
            change["task_type"]
            for change in changes
        }

        self.assertNotIn(
            "CHECK_HOST_ACTIVITY",
            task_types
        )

    def test_attempt_limit(self):

        task = get_task(
            self.state,
            "CHECK_RELATED_USERS"
        )

        task["status"] = "COMPLETED"

        task["attempt_count"] = (
            adaptive.MAX_TASK_ATTEMPTS
        )

        result = adaptive.schedule_follow_up_task(
            self.state,
            "CHECK_RELATED_USERS",
            "Test"
        )

        self.assertEqual(
            result,
            "ATTEMPT_LIMIT_REACHED"
        )

    def test_revision_limit(self):

        self.state["plan"]["revision"] = (
            adaptive.MAX_PLAN_REVISIONS
        )

        result = adaptive.adapt_investigation_plan(
            self.state,
            [
                make_event(
                    event_type="authentication_success"
                )
            ]
        )

        self.assertEqual(
            result,
            []
        )

    def test_insufficient_scope(self):

        self.state["original_scope"][
            "related_hosts"
        ] = []

        result = adaptive.schedule_follow_up_task(
            self.state,
            "CHECK_HOST_ACTIVITY",
            "Test"
        )

        self.assertEqual(
            result,
            "INSUFFICIENT_SCOPE"
        )

    def test_unknown_task_not_scheduled(self):

        result = adaptive.schedule_follow_up_task(
            self.state,
            "EXECUTE_COMMAND",
            "Test"
        )

        self.assertEqual(
            result,
            "TOOL_NOT_ALLOWED"
        )

    def test_failed_task_not_reopened(self):

        task = get_task(
            self.state,
            "CHECK_RELATED_USERS"
        )

        task["status"] = "FAILED"

        result = adaptive.schedule_follow_up_task(
            self.state,
            "CHECK_RELATED_USERS",
            "Test"
        )

        self.assertEqual(
            result,
            "TASK_NOT_ELIGIBLE"
        )

    def test_original_state_not_modified(self):

        task = get_task(
            self.state,
            "SEARCH_AUTH_EVENTS"
        )

        original = deepcopy(
            self.state
        )

        adaptive.apply_tool_result(
            self.state,
            make_tool_result(task)
        )

        self.assertEqual(
            self.state,
            original
        )

    def test_original_scope_not_expanded(self):

        task = get_task(
            self.state,
            "SEARCH_AUTH_EVENTS"
        )

        event = make_event(
            event_id="EV-NEW",
            user="bob",
            src_ip="198.51.100.20"
        )

        updated = adaptive.apply_tool_result(
            self.state,
            make_tool_result(task, [event])
        )

        self.assertEqual(
            updated["original_scope"],
            self.state["original_scope"]
        )

    def test_unknown_task_result_rejected(self):

        task = get_task(
            self.state,
            "SEARCH_AUTH_EVENTS"
        )

        result = make_tool_result(task)

        result["task_id"] = "UNKNOWN"

        with self.assertRaises(ValueError):

            adaptive.apply_tool_result(
                self.state,
                result
            )

    def test_task_type_mismatch(self):

        task = get_task(
            self.state,
            "SEARCH_AUTH_EVENTS"
        )

        result = make_tool_result(task)

        result["task_type"] = "CHECK_HOST_ACTIVITY"

        with self.assertRaises(ValueError):

            adaptive.apply_tool_result(
                self.state,
                result
            )

    def test_invalid_result_permission(self):

        task = get_task(
            self.state,
            "SEARCH_AUTH_EVENTS"
        )

        result = make_tool_result(task)

        result["response_execution_allowed"] = True

        with self.assertRaises(ValueError):

            adaptive.apply_tool_result(
                self.state,
                result
            )

    def test_inconsistent_success_status(self):

        task = get_task(
            self.state,
            "SEARCH_AUTH_EVENTS"
        )

        result = make_tool_result(task)

        result["success"] = False

        with self.assertRaises(ValueError):

            adaptive.apply_tool_result(
                self.state,
                result
            )

    def test_duplicate_result_rejected(self):

        task = get_task(
            self.state,
            "SEARCH_AUTH_EVENTS"
        )

        result = make_tool_result(task)

        updated = adaptive.apply_tool_result(
            self.state,
            result
        )

        with self.assertRaises(ValueError):

            adaptive.apply_tool_result(
                updated,
                result
            )

    def test_failed_result_creates_gap(self):

        task = get_task(
            self.state,
            "SEARCH_AUTH_EVENTS"
        )

        updated = adaptive.apply_tool_result(
            self.state,
            make_tool_result(
                task,
                status="FAILED"
            )
        )

        self.assertTrue(
            updated["evidence_gaps"]
        )

    def test_truncated_result_creates_gap(self):

        task = get_task(
            self.state,
            "SEARCH_AUTH_EVENTS"
        )

        updated = adaptive.apply_tool_result(
            self.state,
            make_tool_result(
                task,
                data={
                    "events": [],
                    "truncated": True
                }
            )
        )

        self.assertTrue(
            updated["evidence_gaps"]
        )

    def test_summary(self):

        summary = adaptive.build_adaptive_summary(
            self.state
        )

        self.assertEqual(
            summary["initial_evidence_count"],
            5
        )

        self.assertEqual(
            summary["new_evidence_count"],
            0
        )

        self.assertEqual(
            summary["pending_tasks"],
            5
        )

        self.assertFalse(
            summary["response_execution_allowed"]
        )


# ==================================================
# S4.5 - Investigation Plan Store
# ==================================================


class TestInvestigationPlanStore(unittest.TestCase):

    def setUp(self):

        self.temp_dir = tempfile.TemporaryDirectory()

        self.addCleanup(
            self.temp_dir.cleanup
        )

        self.root = Path(
            self.temp_dir.name
        )

        patcher = patch.object(
            plan_store,
            "INVESTIGATION_PLAN_DIR",
            self.root
        )

        patcher.start()

        self.addCleanup(
            patcher.stop
        )

        self.state = make_state()

        self.state["status"] = "COMPLETED"

        self.state["termination_reason"] = (
            "NO_PENDING_TASKS"
        )

        self.state["plan"]["status"] = "COMPLETED"

        for task in self.state["plan"]["tasks"]:

            task["status"] = "COMPLETED"

        self.summary = adaptive.build_adaptive_summary(
            self.state
        )

    def test_save_record(self):

        record = plan_store.save_investigation_plan(
            self.state,
            self.summary
        )

        file_path = (
            self.root
            / record["case_id"]
            / f"{record['record_id']}.json"
        )

        self.assertTrue(
            file_path.exists()
        )

    def test_load_record(self):

        saved = plan_store.save_investigation_plan(
            self.state,
            self.summary
        )

        records = plan_store.load_investigation_plans(
            "CASE-001"
        )

        self.assertEqual(
            len(records),
            1
        )

        self.assertEqual(
            records[0]["record_id"],
            saved["record_id"]
        )

    def test_multiple_records(self):

        first = plan_store.save_investigation_plan(
            self.state,
            self.summary
        )

        second = plan_store.save_investigation_plan(
            self.state,
            self.summary
        )

        self.assertNotEqual(
            first["record_id"],
            second["record_id"]
        )

        records = plan_store.load_investigation_plans(
            "CASE-001"
        )

        self.assertEqual(
            len(records),
            2
        )

    def test_missing_case(self):

        self.assertEqual(
            plan_store.load_investigation_plans(
                "MISSING-CASE"
            ),
            []
        )

    def test_path_traversal_rejected(self):

        with self.assertRaises(ValueError):

            plan_store.load_investigation_plans(
                "../outside"
            )

    def test_invalid_final_status(self):

        self.state["status"] = "IN_PROGRESS"

        with self.assertRaises(ValueError):

            plan_store.save_investigation_plan(
                self.state,
                self.summary
            )

    def test_summary_case_mismatch(self):

        self.summary["case_id"] = "OTHER-CASE"

        with self.assertRaises(ValueError):

            plan_store.save_investigation_plan(
                self.state,
                self.summary
            )

    def test_summary_plan_mismatch(self):

        self.summary["plan_id"] = "OTHER-PLAN"

        with self.assertRaises(ValueError):

            plan_store.save_investigation_plan(
                self.state,
                self.summary
            )

    def test_response_permission_rejected(self):

        self.state["response_execution_allowed"] = True

        with self.assertRaises(ValueError):

            plan_store.save_investigation_plan(
                self.state,
                self.summary
            )

    def test_raw_context_not_persisted(self):

        record = plan_store.save_investigation_plan(
            self.state,
            self.summary
        )

        self.assertNotIn(
            "original_context",
            record
        )

        self.assertNotIn(
            "evidence",
            record
        )

        self.assertIn(
            "evidence_ids",
            record
        )

    def test_record_requires_human_review(self):

        record = plan_store.save_investigation_plan(
            self.state,
            self.summary
        )

        self.assertEqual(
            record["review_status"],
            "PENDING_HUMAN_REVIEW"
        )

        self.assertFalse(
            record["response_execution_allowed"]
        )

    def test_temporary_file_cleanup(self):

        plan_store.save_investigation_plan(
            self.state,
            self.summary
        )

        temp_files = list(
            self.root.rglob("*.tmp")
        )

        self.assertEqual(
            temp_files,
            []
        )

    def test_failed_serialisation_cleanup(self):

        self.summary["invalid"] = object()

        with self.assertRaises(TypeError):

            plan_store.save_investigation_plan(
                self.state,
                self.summary
            )

        self.assertEqual(
            list(self.root.rglob("*.tmp")),
            []
        )

        self.assertEqual(
            list(self.root.rglob("*.json")),
            []
        )


# ==================================================
# S4.5 - Investigation Orchestrator
# ==================================================


class TestInvestigationOrchestrator(unittest.TestCase):

    def setUp(self):

        self.context = make_context()

        self.state = make_state(
            self.context
        )

        self.base_result = {
            "success": True,
            "s2_success": True,
            "case_id": "CASE-001",
            "alert_id": "ALERT-001"
        }

        self.stack = ExitStack()

        self.addCleanup(
            self.stack.close
        )

        self.mock_audit = self.stack.enter_context(
            patch.object(
                orchestrator,
                "write_audit_event"
            )
        )

        self.mock_save = self.stack.enter_context(
            patch.object(
                orchestrator,
                "save_investigation_plan",
                return_value={
                    "record_id": "RECORD-001"
                }
            )
        )

        self.mock_load = self.stack.enter_context(
            patch.object(
                registry,
                "load_events",
                return_value=deepcopy(
                    self.context["evidence"]["events"]
                )
            )
        )

    def run_loop(self, max_steps=20):

        return orchestrator.run_investigation_loop(
            base_result=self.base_result,
            state=self.state,
            max_steps=max_steps,
            timeout_seconds=60
        )

    def test_valid_execution_limits(self):

        orchestrator.validate_execution_limits(
            20,
            60
        )

    def test_invalid_step_limit(self):

        with self.assertRaises(ValueError):

            orchestrator.validate_execution_limits(
                0,
                60
            )

    def test_hard_step_limit(self):

        with self.assertRaises(ValueError):

            orchestrator.validate_execution_limits(
                orchestrator.HARD_MAX_STEPS + 1,
                60
            )

    def test_invalid_timeout(self):

        with self.assertRaises(ValueError):

            orchestrator.validate_execution_limits(
                20,
                0
            )

    def test_hard_timeout_limit(self):

        with self.assertRaises(ValueError):

            orchestrator.validate_execution_limits(
                20,
                orchestrator.HARD_TIMEOUT_SECONDS + 1
            )

    def test_boolean_step_limit_rejected(self):

        with self.assertRaises(TypeError):

            orchestrator.validate_execution_limits(
                True,
                60
            )

    def test_complete_investigation(self):

        result = self.run_loop()

        self.assertTrue(
            result["s4_success"]
        )

        self.assertEqual(
            result["s4_status"],
            "COMPLETED"
        )

        self.assertEqual(
            result["investigation_steps"],
            5
        )

    def test_step_budget(self):

        result = self.run_loop(
            max_steps=1
        )

        self.assertEqual(
            result["s4_status"],
            "LIMIT_REACHED"
        )

        self.assertEqual(
            result["termination_reason"],
            "STEP_BUDGET_EXHAUSTED"
        )

        self.assertEqual(
            result["investigation_steps"],
            1
        )

    def test_time_budget(self):

        with patch.object(
            orchestrator,
            "monotonic",
            side_effect=[0, 61]
        ):

            result = self.run_loop()

        self.assertEqual(
            result["termination_reason"],
            "TIME_BUDGET_EXHAUSTED"
        )

        self.assertEqual(
            result["investigation_steps"],
            0
        )

    def test_evidence_budget(self):

        self.state["evidence"] = {
            f"EV-{index}": make_event(
                event_id=f"EV-{index}"
            )
            for index in range(
                adaptive.MAX_TOTAL_EVIDENCE
            )
        }

        result = self.run_loop()

        self.assertEqual(
            result["termination_reason"],
            "EVIDENCE_BUDGET_EXHAUSTED"
        )

    def test_dynamic_investigation(self):

        records = deepcopy(
            self.context["evidence"]["events"]
        )

        records.extend([
            make_event(
                event_id="EV-SUCCESS",
                event_type="authentication_success",
                minutes=10
            ),
            make_event(
                event_id="EV-PROCESS",
                event_type="process_creation",
                minutes=11
            )
        ])

        self.mock_load.return_value = records

        result = self.run_loop()

        summary = result["investigation_summary"]

        self.assertGreater(
            summary["revision"],
            1
        )

        self.assertEqual(
            summary["new_evidence_count"],
            2
        )

        self.assertIn(
            "R01",
            summary["triggered_rules"]
        )

        self.assertIn(
            "R02",
            summary["triggered_rules"]
        )

        self.assertGreater(
            result["investigation_steps"],
            5
        )

    def test_execution_context_keeps_original_evidence(self):

        event = make_event(
            event_id="EV-NEW",
            minutes=10
        )

        adaptive.merge_new_evidence(
            self.state,
            [event]
        )

        context = orchestrator.build_execution_context(
            self.state
        )

        self.assertEqual(
            len(context["evidence"]["events"]),
            5
        )

        self.assertEqual(
            len(context["accumulated_events"]),
            6
        )

    def test_task_failure_results_in_partial(self):

        self.mock_load.side_effect = OSError(
            "Test failure"
        )

        result = self.run_loop()

        self.assertEqual(
            result["s4_status"],
            "PARTIAL"
        )

        self.assertFalse(
            result["s4_success"]
        )

    def test_storage_failure(self):

        self.mock_save.side_effect = OSError(
            "Storage unavailable"
        )

        result = self.run_loop()

        self.assertEqual(
            result["s4_error"],
            "INVESTIGATION_STORAGE_FAILED"
        )

        self.assertTrue(
            result["recovery_required"]
        )

    def test_task_start_audit_failure(self):

        def fail_start(**kwargs):

            if kwargs["event_type"] == "S4_TASK_STARTED":

                raise OSError("Audit unavailable")

        self.mock_audit.side_effect = fail_start

        with patch.object(
            orchestrator,
            "execute_investigation_task"
        ) as mocked_execute:

            result = self.run_loop()

            mocked_execute.assert_not_called()

        self.assertEqual(
            result["termination_reason"],
            "TASK_START_AUDIT_FAILED"
        )

    def test_task_finish_audit_failure(self):

        def fail_finish(**kwargs):

            if kwargs["event_type"] == "S4_TASK_FINISHED":

                raise OSError("Audit unavailable")

        self.mock_audit.side_effect = fail_finish

        result = self.run_loop()

        self.assertEqual(
            result["termination_reason"],
            "TASK_FINISH_AUDIT_FAILED"
        )

        self.assertEqual(
            result["investigation_steps"],
            1
        )

    def test_final_audit_failure(self):

        def fail_final(**kwargs):

            if kwargs["event_type"] == "S4_INVESTIGATION_COMPLETED":

                raise OSError("Audit unavailable")

        self.mock_audit.side_effect = fail_final

        result = self.run_loop()

        self.assertEqual(
            result["s4_status"],
            "AUDIT_FAILED"
        )

        self.assertTrue(
            result["recovery_required"]
        )

        self.assertEqual(
            result["pending_record_id"],
            "RECORD-001"
        )

    def test_task_processing_failure(self):

        with patch.object(
            orchestrator,
            "apply_tool_result",
            side_effect=ValueError("Invalid result")
        ):

            result = self.run_loop()

        self.assertEqual(
            result["s4_status"],
            "FAILED"
        )

        self.assertEqual(
            result["termination_reason"],
            "TASK_PROCESSING_FAILED"
        )

    def test_audit_start_finish_pairs(self):

        result = self.run_loop()

        events = [
            call.kwargs["event_type"]
            for call in self.mock_audit.call_args_list
        ]

        self.assertEqual(
            events.count("S4_TASK_STARTED"),
            result["investigation_steps"]
        )

        self.assertEqual(
            events.count("S4_TASK_FINISHED"),
            result["investigation_steps"]
        )

    def test_result_security_flags(self):

        result = self.run_loop()

        self.assertTrue(
            result["human_review_required"]
        )

        self.assertFalse(
            result["response_execution_allowed"]
        )

    def test_base_investigation_failure(self):

        with patch.object(
            orchestrator,
            "run_s2_investigation",
            return_value={"success": False}
        ):

            result = orchestrator.run_s4_investigation(
                "ALERT-001"
            )

        self.assertEqual(
            result["s4_status"],
            "SKIPPED"
        )

    def test_base_investigation_exception(self):

        with patch.object(
            orchestrator,
            "run_s2_investigation",
            side_effect=OSError("Test failure")
        ):

            result = orchestrator.run_s4_investigation(
                "ALERT-001"
            )

        self.assertEqual(
            result["s4_error"],
            "BASE_INVESTIGATION_ERROR"
        )

    def test_initialisation_failure(self):

        with patch.object(
            orchestrator,
            "run_s2_investigation",
            return_value=self.base_result
        ), patch.object(
            orchestrator,
            "build_investigation_context",
            side_effect=ValueError("Invalid context")
        ):

            result = orchestrator.run_s4_investigation(
                "ALERT-001"
            )

        self.assertEqual(
            result["s4_error"],
            "INVESTIGATION_SETUP_FAILED"
        )

    def test_no_initial_evidence(self):

        context = make_context([])

        with patch.object(
            orchestrator,
            "run_s2_investigation",
            return_value=self.base_result
        ), patch.object(
            orchestrator,
            "build_investigation_context",
            return_value=context
        ):

            result = orchestrator.run_s4_investigation(
                "ALERT-001"
            )

        self.assertEqual(
            result["s4_status"],
            "PARTIAL"
        )

        self.assertEqual(
            result["termination_reason"],
            "NO_INITIAL_EVIDENCE"
        )

    def test_s2_called_without_ai(self):

        with patch.object(
            orchestrator,
            "run_s2_investigation",
            return_value=self.base_result
        ) as mocked_s2, patch.object(
            orchestrator,
            "build_investigation_context",
            return_value=self.context
        ):

            orchestrator.run_s4_investigation(
                "ALERT-001"
            )

        self.assertFalse(
            mocked_s2.call_args.kwargs["use_ai"]
        )


# ==================================================
# End-to-End Tests
# Real local storage, no external API
# ==================================================


class TestS4EndToEnd(unittest.TestCase):

    def setUp(self):

        self.temp_dir = tempfile.TemporaryDirectory()

        self.addCleanup(
            self.temp_dir.cleanup
        )

        self.root = Path(
            self.temp_dir.name
        )

        self.stack = ExitStack()

        self.addCleanup(
            self.stack.close
        )

        patches = [
            (
                event_store,
                "EVENT_STORE_PATH",
                self.root / "events.json"
            ),
            (
                alert_manager,
                "ALERT_STORE_PATH",
                self.root / "alerts.json"
            ),
            (
                audit_store,
                "AUDIT_DIR",
                str(self.root / "audit")
            ),
            (
                audit_store,
                "AUDIT_FILE",
                str(
                    self.root
                    / "audit"
                    / "audit.jsonl"
                )
            ),
            (
                case_manager,
                "CASE_DIR",
                str(self.root / "cases")
            ),
            (
                investigation_memory,
                "MEMORY_STORE_PATH",
                self.root / "memory.json"
            ),
            (
                plan_store,
                "INVESTIGATION_PLAN_DIR",
                self.root / "plans"
            )
        ]

        for module, name, value in patches:

            self.stack.enter_context(
                patch.object(
                    module,
                    name,
                    value
                )
            )

    def create_alert(self):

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
                event_id_source=f"lab-pc:Security:{index}"
            )

            events.append(event)

        result = ingest_telemetry(
            "normalized",
            events=events
        )

        self.assertTrue(
            result["success"]
        )

        self.assertTrue(
            result["created_alerts"]
        )

        return result["created_alerts"][0]["alert_id"]

    def add_successful_login(self):

        event = SecurityEvent(
            timestamp=(
                BASE_TIME + timedelta(minutes=3)
            ).isoformat(),
            source="windows_security",
            event_type="authentication_success",
            host="lab-pc",
            src_ip="192.0.2.10",
            user="alice",
            message="Synthetic successful authentication",
            event_id_source="lab-pc:Security:100"
        )

        event_store.save_event(event)

    def test_full_investigation(self):

        alert_id = self.create_alert()

        result = orchestrator.run_s4_investigation(
            alert_id
        )

        self.assertIn(
            result["s4_status"],
            {"COMPLETED", "PARTIAL"}
        )

        self.assertIsNotNone(
            result["investigation_record"]
        )

        self.assertGreater(
            result["investigation_steps"],
            0
        )

    def test_dynamic_login_discovery(self):

        alert_id = self.create_alert()

        self.add_successful_login()

        result = orchestrator.run_s4_investigation(
            alert_id
        )

        summary = result["investigation_summary"]

        self.assertIsNotNone(summary)

        self.assertGreaterEqual(
            summary["new_evidence_count"],
            1
        )

        self.assertIn(
            "R01",
            summary["triggered_rules"]
        )

    def test_persisted_investigation_record(self):

        alert_id = self.create_alert()

        result = orchestrator.run_s4_investigation(
            alert_id
        )

        records = plan_store.load_investigation_plans(
            result["case_id"]
        )

        self.assertEqual(
            len(records),
            1
        )

        self.assertEqual(
            records[0]["record_id"],
            result["investigation_record"]["record_id"]
        )

    def test_real_audit_records(self):

        alert_id = self.create_alert()

        result = orchestrator.run_s4_investigation(
            alert_id
        )

        audit_file = Path(
            audit_store.AUDIT_FILE
        )

        self.assertTrue(
            audit_file.exists()
        )

        with audit_file.open(
            "r",
            encoding="utf-8"
        ) as file:

            records = [
                json.loads(line)
                for line in file
                if line.strip()
            ]

        event_types = {
            record.get("event_type")
            for record in records
        }

        self.assertIn(
            "S4_INVESTIGATION_STARTED",
            event_types
        )

        self.assertIn(
            "S4_TASK_STARTED",
            event_types
        )

        self.assertIn(
            "S4_TASK_FINISHED",
            event_types
        )

        self.assertIn(
            f"S4_INVESTIGATION_{result['s4_status']}",
            event_types
        )

    def test_end_to_end_step_budget(self):

        alert_id = self.create_alert()

        result = orchestrator.run_s4_investigation(
            alert_id,
            max_steps=1
        )

        self.assertEqual(
            result["s4_status"],
            "LIMIT_REACHED"
        )

        self.assertEqual(
            result["investigation_steps"],
            1
        )

    def test_no_response_execution(self):

        alert_id = self.create_alert()

        result = orchestrator.run_s4_investigation(
            alert_id
        )

        self.assertFalse(
            result["response_execution_allowed"]
        )

        record = result["investigation_record"]

        self.assertFalse(
            record["response_execution_allowed"]
        )

        self.assertEqual(
            record["review_status"],
            "PENDING_HUMAN_REVIEW"
        )

        for task in record["plan"]["tasks"]:

            self.assertTrue(
                task["read_only"]
            )

            self.assertFalse(
                task["response_execution_allowed"]
            )

    def test_existing_telemetry_not_modified(self):

        alert_id = self.create_alert()

        before = deepcopy(
            event_store.load_events()
        )

        orchestrator.run_s4_investigation(
            alert_id
        )

        after = event_store.load_events()

        self.assertEqual(
            before,
            after
        )


if __name__ == "__main__":

    unittest.main(
        verbosity=2
    )