"""Synthetic desktop fixtures persisted with the existing backend writers."""

import os
from pathlib import Path
from tempfile import TemporaryDirectory

from investigation.alert_investigation import run_alert_investigation
from investigation.investigation_planner import build_task
from investigation.reliability_orchestrator import build_action_result, save_checkpoint
from response.response_orchestrator import run_secure_read_workflow
from storage import ai_analysis_store, alert_manager, case_manager, event_store
from storage.investigation_plan_store import save_investigation_plan
from storage.reliability_store import save_reliability_record
from telemetry.security_alert import SecurityAlert
from telemetry.security_event import SecurityEvent

STAMP = "2026-01-03T13:00:00+00:00"
EVENT = "EVENT-S7"
ALERT = "ALERT-S7"
RUN = "RUN-S7"
PLAN = "PLAN-S7"
NO_RESPONSE = {"human_review_required": True, "response_execution_allowed": False}


class IsolatedData:
    def setUp(self):
        super().setUp()
        directory = TemporaryDirectory(prefix="aisoc-s7-fixture-")
        self.addCleanup(directory.cleanup)
        self.addCleanup(os.chdir, Path.cwd())
        self.root = Path(directory.name)
        self.data = self.root / "data"
        os.chdir(self.root)


def create_case_data():
    event = SecurityEvent(
        timestamp=STAMP, source="test", event_type="authentication_failure",
        event_uid=EVENT, severity="HIGH", host="fixture-host",
        message="excluded-synthetic-message", raw_event={"token": "excluded-synthetic-raw"}
    )
    event_store.save_event(event)
    alert_manager.save_alert(SecurityAlert(
        ALERT, "Synthetic authentication alert", "HIGH", "test", STAMP,
        event_ids=[EVENT, "EVENT-MISSING"]
    ))
    result = run_alert_investigation(ALERT)
    if not result["success"]:
        raise AssertionError("Synthetic S1 fixture could not be created")
    return result["case_id"]


def create_analysis(case_id):
    return ai_analysis_store.save_ai_analysis(case_id, {
        "success": True, "validated": True, "case_id": case_id,
        "analysis": {
            "summary": "Synthetic summary password='fixture secret words'",
            "confirmed_facts": [{"statement": "Observed event", "evidence_ids": [EVENT]}],
            "hypotheses": [{
                "statement": "Possible unusual authentication", "confidence": "LOW",
                "reasoning": "Single synthetic observation", "evidence_ids": [EVENT],
            }],
            "unknowns": ["No corroboration"],
            "historical_insights": [{"case_id": "CASE-OLDER", "statement": "Historical similarity"}],
            "recommended_steps": [{"action": "Review event", "reason": "Verify evidence", "priority": "MEDIUM"}]
        }
    })


def create_plan(case_id):
    task = build_task(
        {"task_type": "CHECK_SAMPLE", "description": "Review synthetic evidence", "priority": "HIGH"},
        "AUTHENTICATION"
    )
    return save_investigation_plan({
        **NO_RESPONSE, "case_id": case_id, "alert_id": ALERT,
        "status": "COMPLETED", "termination_reason": "NO_PENDING_TASKS",
        "plan": {
            "plan_id": PLAN, "case_id": case_id, "alert_id": ALERT, "tasks": [task],
            "scope": {"case_id": case_id, "alert_id": ALERT, "evidence_ids": [EVENT]},
        },
        "evidence": {EVENT: {"event_uid": EVENT}, "EVENT-PLAN-ONLY": {}},
        "task_results": [{
            "task_id": task["task_id"], "task_type": task["task_type"],
            "status": "FAILED", "attempt_count": 2, "timestamp": STAMP,
            "new_evidence_count": 0, "error": "Synthetic task failure",
            "adaptive_changes": [{"outcome": "REOPENED", "evidence_ids": [EVENT]}],
        }],
        "revision_history": [{
            "revision": 2, "timestamp": STAMP, "plan_modified": True,
            "changes": [{"outcome": "REOPENED", "rule_id": "RULE-S7", "reason": "Recheck", "evidence_ids": [EVENT]}],
        }],
        "evidence_gaps": ["Second source unavailable"],
    }, {"case_id": case_id, "plan_id": PLAN})


def create_reliability(case_id):
    action = build_action_result(
        {"action_id": "ACTION-S7", "action_type": "RECHECK_SOURCE", "target": "excluded-synthetic-target"},
        "COMPLETED", "Recheck succeeded"
    )
    final = save_reliability_record(case_id, RUN, "FINAL_REPORT", {
        **NO_RESPONSE, "case_id": case_id, "alert_id": ALERT, "plan_id": PLAN, "run_id": RUN,
        "status": "HUMAN_REVIEW_REQUIRED", "review_status": "PENDING_HUMAN_REVIEW", "round_count": 1,
        "eligible_evidence_ids": [EVENT], "excluded_evidence_ids": ["EVENT-MISSING"],
        "correction_history": [{"round_number": 1, "finished_at": STAMP, "action_results": [action]}],
        "validation_report": {"hypotheses": [{
            "hypothesis_id": "HYP-S7", "domain": "AUTHENTICATION", "statement": "Possible false positive",
            "status": "INSUFFICIENT_EVIDENCE", "reasoning": "One synthetic event",
            "supporting_evidence_ids": [EVENT], "contradicting_evidence_ids": [],
        }]},
    })
    save_checkpoint({
        "case_id": case_id, "alert_id": ALERT, "plan_id": PLAN, "run_id": RUN,
        "correction_state": {"round_count": 1, "status": "READY", "total_actions": 1},
        "excluded_evidence_ids": [], "recovery_observations": [], "action_history": [action], "tool_calls": 1,
    }, "ROUND_FINISHED")
    return final


def create_execution(case_id):
    return run_secure_read_workflow(
        case_id=case_id, alert_id=ALERT, tool_name="QUERY_EVENT",
        parameters={"event_uid": EVENT}, reason="Synthetic S7 fixture",
        identity_lookup=lambda: {
            "principal_id": "analyst-s7", "authenticated": True,
            "permissions": ["event:read", "alert:read", "case:read"],
            "allowed_case_ids": [case_id],
        }
    )


def create_full_fixture():
    case_id = create_case_data()
    create_analysis(case_id)
    create_plan(case_id)
    create_reliability(case_id)
    result = create_execution(case_id)
    if not result["success"]:
        raise AssertionError(f"S6 writer failed for synthetic fixture: {result['reason']}")
    return case_id


def create_legacy_case():
    case = case_manager.create_case("Synthetic V8 case", "mock", "192.0.2.1")
    case_manager.add_evidence(case, {"type": "telemetry", "data": {"events": [{"message": "hidden raw"}]}})
    case_manager.add_finding(case, "Legacy finding")
    return case["case_id"]
