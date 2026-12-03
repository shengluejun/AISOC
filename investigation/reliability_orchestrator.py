from copy import deepcopy
from time import monotonic
from uuid import uuid4
from datetime import datetime, timezone

from storage.event_store import get_event
from storage.audit_store import write_audit_event
from storage.reliability_store import save_reliability_record

from investigation.context_builder import (
    select_fields,
    ALLOWED_EVENT_FIELDS
)

from investigation.investigation_orchestrator import (
    run_s4_investigation,
    build_execution_context
)

from investigation.investigation_tool_registry import (
    execute_investigation_task
)

from investigation.adaptive_investigation import (
    apply_tool_result,
    schedule_follow_up_task,
    MAX_PLAN_REVISIONS,
    MAX_TOTAL_EVIDENCE
)

from investigation.investigation_planner import (
    sort_tasks,
    MAX_PLAN_TASKS
)

from investigation.evidence_quality import (
    assess_evidence
)

from investigation.evidence_conflict import (
    get_conflicting_fields
)

from investigation.hypothesis_validator import (
    HYPOTHESIS_REGISTRY,
    validate_investigation_hypotheses
)

from investigation.self_correction import (
    create_correction_state,
    build_correction_plan,
    start_correction_round,
    finish_correction_round,
    validate_investigation_state,
    can_schedule_task,
    MAX_CORRECTION_ROUNDS
)


RELIABILITY_VERSION = "1.0"

DEFAULT_TIMEOUT_SECONDS = 120

HARD_TIMEOUT_SECONDS = 300

MAX_CORRECTION_TOOL_CALLS = 12

MAX_RECOVERY_OBSERVATIONS = 60

VALID_BASE_STATUSES = {
    "COMPLETED",
    "PARTIAL",
    "LIMIT_REACHED"
}


def current_timestamp():
    return datetime.now(timezone.utc).isoformat()


def validate_timeout(timeout_seconds):
    if type(timeout_seconds) is not int:
        raise TypeError("Timeout must be an integer.")

    if not 1 <= timeout_seconds <= HARD_TIMEOUT_SECONDS:
        raise ValueError("Invalid reliability timeout.")


# ==================================================
# Runtime State
# ==================================================


def create_runtime(state):
    validate_investigation_state(state)

    return {
        "run_id": str(uuid4()),
        "case_id": state["case_id"],
        "alert_id": state["alert_id"],
        "plan_id": state["plan"]["plan_id"],
        "correction_state": create_correction_state(state),
        "excluded_evidence_ids": [],
        "recovery_observations": [],
        "action_history": [],
        "review_actions": [],
        "tool_calls": 0,
        "latest_validation": None,
        "created_at": current_timestamp(),
        "human_review_required": True,
        "response_execution_allowed": False
    }


def write_reliability_audit(
    runtime,
    event_type,
    details
):
    write_audit_event(
        event_type=event_type,
        case_id=runtime["case_id"],
        details={
            **details,
            "run_id": runtime["run_id"],
            "plan_id": runtime["plan_id"],
            "reliability_version": RELIABILITY_VERSION,
            "human_review_required": True,
            "response_execution_allowed": False
        }
    )


def save_checkpoint(runtime, phase):
    payload = {
        "case_id": runtime["case_id"],
        "alert_id": runtime["alert_id"],
        "plan_id": runtime["plan_id"],
        "phase": phase,
        "correction_state": deepcopy(
            runtime["correction_state"]
        ),
        "excluded_evidence_ids": list(
            runtime["excluded_evidence_ids"]
        ),
        "recovery_observations": deepcopy(
            runtime["recovery_observations"]
        ),
        "action_history": deepcopy(
            runtime["action_history"]
        ),
        "tool_calls": runtime["tool_calls"],
        "human_review_required": True,
        "response_execution_allowed": False
    }

    return save_reliability_record(
        case_id=runtime["case_id"],
        run_id=runtime["run_id"],
        record_type="CHECKPOINT",
        payload=payload
    )


def build_action_result(action, status, reason):
    return {
        "action_id": action["action_id"],
        "action_type": action["action_type"],
        "target": action["target"],
        "status": status,
        "reason": reason,
        "timestamp": current_timestamp(),
        "response_execution_allowed": False
    }


def add_excluded_evidence(runtime, event_id):
    excluded = set(runtime["excluded_evidence_ids"])
    excluded.add(event_id)

    runtime["excluded_evidence_ids"] = sorted(excluded)


def collect_review_actions(runtime, actions):
    for action in actions:
        if action not in runtime["review_actions"]:
            runtime["review_actions"].append(
                deepcopy(action)
            )


# ==================================================
# Evidence Exclusion
# ==================================================


def execute_exclude_evidence(state, runtime, action):
    event_id = action["target"]

    known_ids = (
        set(state["evidence"])
        | set(state["original_scope"]["evidence_ids"])
    )

    if event_id not in known_ids:
        return build_action_result(
            action,
            "REJECTED",
            "UNKNOWN_EVIDENCE_ID"
        )

    if event_id in runtime["excluded_evidence_ids"]:
        return build_action_result(
            action,
            "SKIPPED",
            "EVIDENCE_ALREADY_EXCLUDED"
        )

    add_excluded_evidence(runtime, event_id)

    return build_action_result(
        action,
        "COMPLETED",
        "EVIDENCE_EXCLUDED_FROM_FINAL_VALIDATION"
    )


# ==================================================
# Evidence Recovery
# ==================================================


def execute_requery_evidence(
    state,
    runtime,
    action,
    event_lookup
):
    event_id = action["target"]

    known_ids = (
        set(state["evidence"])
        | set(state["original_scope"]["evidence_ids"])
    )

    if event_id not in known_ids:
        return build_action_result(
            action,
            "REJECTED",
            "UNKNOWN_EVIDENCE_ID"
        )

    if len(runtime["recovery_observations"]) >= MAX_RECOVERY_OBSERVATIONS:
        return build_action_result(
            action,
            "SKIPPED",
            "RECOVERY_OBSERVATION_LIMIT"
        )

    try:
        source_record = event_lookup(event_id)

    except Exception:
        return build_action_result(
            action,
            "FAILED",
            "SOURCE_LOOKUP_FAILED"
        )

    if source_record is None:
        return build_action_result(
            action,
            "SKIPPED",
            "SOURCE_RECORD_STILL_MISSING"
        )

    if not isinstance(source_record, dict):
        return build_action_result(
            action,
            "REJECTED",
            "INVALID_SOURCE_RECORD"
        )

    if source_record.get("event_uid") != event_id:
        return build_action_result(
            action,
            "REJECTED",
            "SOURCE_IDENTIFIER_MISMATCH"
        )

    candidate = select_fields(
        source_record,
        ALLOWED_EVENT_FIELDS
    )

    assessment = assess_evidence(
        event=candidate,
        original_context=state["original_context"],
        event_lookup=lambda _: deepcopy(source_record)
    )

    existing = state["evidence"].get(event_id)

    differences = []

    if existing is not None:
        differences = get_conflicting_fields(
            existing,
            candidate
        )

    observation = {
        "event_uid": event_id,
        "source_found": True,
        "quality_score": assessment["quality_score"],
        "candidate_usable": assessment["usable"],
        "conflicting_fields": differences,
        "original_evidence_modified": False,
        "timestamp": current_timestamp()
    }

    runtime["recovery_observations"].append(observation)

    if differences:
        add_excluded_evidence(runtime, event_id)

        return build_action_result(
            action,
            "SKIPPED",
            "SOURCE_CONFLICT_REQUIRES_HUMAN_REVIEW"
        )

    if not assessment["usable"]:
        add_excluded_evidence(runtime, event_id)

        return build_action_result(
            action,
            "SKIPPED",
            "SOURCE_RECORD_FAILED_QUALITY_CHECK"
        )

    if existing is None:
        original_events = [
            event
            for event in state["original_context"][
                "evidence"
            ].get("events", [])
            if event.get("event_uid") == event_id
        ]

        if any(
            get_conflicting_fields(event, candidate)
            for event in original_events
        ):
            add_excluded_evidence(runtime, event_id)

            return build_action_result(
                action,
                "SKIPPED",
                "ORIGINAL_CONTEXT_CONFLICT"
            )

        if len(state["evidence"]) >= MAX_TOTAL_EVIDENCE:
            return build_action_result(
                action,
                "SKIPPED",
                "EVIDENCE_LIMIT_REACHED"
            )

        state["evidence"][event_id] = deepcopy(candidate)

    # The exclusion is retained until analyst review.
    # A successful lookup does not prove authenticity.

    return build_action_result(
        action,
        "COMPLETED",
        "SOURCE_RECORD_RECHECKED"
    )


# ==================================================
# Dynamic Hypothesis Addition
# ==================================================


def execute_add_hypothesis(state, runtime, action):
    hypothesis_id = action["target"]

    hypothesis = HYPOTHESIS_REGISTRY.get(hypothesis_id)

    if hypothesis is None:
        return build_action_result(
            action,
            "REJECTED",
            "UNKNOWN_HYPOTHESIS"
        )

    statement = hypothesis["statement"]

    if statement in state["plan"]["hypotheses"]:
        return build_action_result(
            action,
            "SKIPPED",
            "HYPOTHESIS_ALREADY_PRESENT"
        )

    if state["plan"]["revision"] >= MAX_PLAN_REVISIONS:
        return build_action_result(
            action,
            "SKIPPED",
            "PLAN_REVISION_LIMIT"
        )

    state["plan"]["hypotheses"].append(statement)

    state["plan"]["revision"] += 1

    state["revision_history"].append({
        "revision": state["plan"]["revision"],
        "timestamp": current_timestamp(),
        "plan_modified": True,
        "changes": [{
            "source": "S5_SELF_CORRECTION",
            "action": "ADD_HYPOTHESIS",
            "hypothesis_id": hypothesis_id
        }]
    })

    return build_action_result(
        action,
        "COMPLETED",
        "HYPOTHESIS_ADDED"
    )


# ==================================================
# Controlled Investigation Task Execution
# ==================================================


def execute_add_investigation_task(
    state,
    runtime,
    action
):
    task_type = action["target"]

    if runtime["tool_calls"] >= MAX_CORRECTION_TOOL_CALLS:
        return state, build_action_result(
            action,
            "SKIPPED",
            "CORRECTION_TOOL_BUDGET_EXHAUSTED"
        )

    if len(state["evidence"]) >= MAX_TOTAL_EVIDENCE:
        return state, build_action_result(
            action,
            "SKIPPED",
            "EVIDENCE_LIMIT_REACHED"
        )

    if not can_schedule_task(state, task_type):
        return state, build_action_result(
            action,
            "SKIPPED",
            "TASK_NOT_ELIGIBLE"
        )

    updated = deepcopy(state)

    task = next(
        (
            item
            for item in updated["plan"]["tasks"]
            if item["task_type"] == task_type
        ),
        None
    )

    if task is None:
        if len(updated["plan"]["tasks"]) >= MAX_PLAN_TASKS:
            return state, build_action_result(
                action,
                "SKIPPED",
                "TASK_LIMIT_REACHED"
            )

        if updated["plan"]["revision"] >= MAX_PLAN_REVISIONS:
            return state, build_action_result(
                action,
                "SKIPPED",
                "PLAN_REVISION_LIMIT"
            )

        outcome = schedule_follow_up_task(
            updated,
            task_type,
            "S5 reliability correction."
        )

        if outcome != "ADDED":
            return state, build_action_result(
                action,
                "SKIPPED",
                "TASK_COULD_NOT_BE_ADDED"
            )

        updated["plan"]["revision"] += 1

        updated["plan"]["tasks"] = sort_tasks(
            updated["plan"]["tasks"]
        )

        updated["plan"]["task_count"] = len(
            updated["plan"]["tasks"]
        )

        updated["revision_history"].append({
            "revision": updated["plan"]["revision"],
            "timestamp": current_timestamp(),
            "plan_modified": True,
            "changes": [{
                "source": "S5_SELF_CORRECTION",
                "action": "ADD_INVESTIGATION_TASK",
                "task_type": task_type
            }]
        })

        task = next(
            item
            for item in updated["plan"]["tasks"]
            if item["task_type"] == task_type
        )

    if task.get("read_only") is not True:
        return state, build_action_result(
            action,
            "REJECTED",
            "READ_ONLY_TASK_REQUIRED"
        )

    if task.get("response_execution_allowed") is not False:
        return state, build_action_result(
            action,
            "REJECTED",
            "RESPONSE_EXECUTION_FORBIDDEN"
        )

    runtime["tool_calls"] += 1

    # Persist the reserved tool-call budget before execution.
    save_checkpoint(
        runtime,
        "TOOL_CALL_RESERVED"
    )

    write_reliability_audit(
        runtime,
        "S5_TOOL_STARTED",
        {
            "task_id": task["task_id"],
            "task_type": task_type,
            "tool_calls": runtime["tool_calls"]
        }
    )

    execution_context = build_execution_context(updated)

    excluded_ids = set(
        runtime["excluded_evidence_ids"]
    )

    execution_context["accumulated_events"] = [
        event
        for event in execution_context["accumulated_events"]
        if event.get("event_uid") not in excluded_ids
    ]

    tool_result = execute_investigation_task(
        task=deepcopy(task),
        scope=deepcopy(updated["original_scope"]),
        context=execution_context
    )

    # Detect conflicting versions before S4 deduplicates them.
    data = tool_result.get("data")

    if isinstance(data, dict):
        returned_events = data.get("events", [])

        if isinstance(returned_events, list):
            for event in returned_events:
                if not isinstance(event, dict):
                    continue

                event_id = event.get("event_uid")

                if not isinstance(event_id, str):
                    continue

                existing = updated["evidence"].get(event_id)

                if existing is None:
                    continue

                differences = get_conflicting_fields(
                    existing,
                    event
                )

                if differences:
                    add_excluded_evidence(
                        runtime,
                        event_id
                    )

                    write_reliability_audit(
                        runtime,
                        "S5_NEW_EVIDENCE_CONFLICT",
                        {
                            "event_uid": event_id,
                            "conflicting_fields": differences
                        }
                    )

    updated = apply_tool_result(
        state=updated,
        tool_result=tool_result
    )

    validate_investigation_state(updated)

    write_reliability_audit(
        runtime,
        "S5_TOOL_FINISHED",
        {
            "task_id": task["task_id"],
            "task_type": task_type,
            "status": tool_result["status"]
        }
    )

    if tool_result["status"] != "COMPLETED":
        return updated, build_action_result(
            action,
            "FAILED",
            "INVESTIGATION_TOOL_FAILED"
        )

    return updated, build_action_result(
        action,
        "COMPLETED",
        "INVESTIGATION_TASK_EXECUTED"
    )


# ==================================================
# Final Evidence Eligibility
# ==================================================


def build_reliability_validation(
    state,
    runtime,
    event_lookup
):
    validation = validate_investigation_hypotheses(
        state,
        event_lookup=event_lookup
    )

    excluded_ids = set(
        runtime["excluded_evidence_ids"]
    )

    eligible_ids = set(
        validation["eligible_evidence_ids"]
    )

    final_eligible_ids = eligible_ids - excluded_ids

    validation["eligible_evidence_ids"] = sorted(
        final_eligible_ids
    )

    validation["excluded_evidence_ids"] = sorted(
        set(validation["excluded_evidence_ids"])
        | excluded_ids
    )

    affected_hypotheses = []

    for hypothesis in validation["hypotheses"]:
        supporting_ids = set(
            hypothesis["supporting_evidence_ids"]
        )

        if not supporting_ids & excluded_ids:
            continue

        hypothesis["status"] = "INSUFFICIENT_EVIDENCE"

        hypothesis["reasoning"] = (
            "Previously supporting evidence has been "
            "excluded pending analyst review."
        )

        hypothesis["supporting_evidence_ids"] = []

        for condition in hypothesis["conditions"]:
            condition["matched"] = False
            condition["evidence_ids"] = []

        hypothesis["missing_conditions"] = sorted({
            condition["condition_id"]
            for condition in hypothesis["conditions"]
        } | {"REVIEW_EXCLUDED_EVIDENCE"})

        affected_hypotheses.append(
            hypothesis["hypothesis_id"]
        )

    from investigation.hypothesis_validator import (
        build_validation_summary
    )

    validation["summary"] = build_validation_summary(
        validation["hypotheses"]
    )

    validation["affected_hypotheses"] = affected_hypotheses

    validation["requires_correction"] = (
        validation["requires_correction"]
        or bool(excluded_ids)
    )

    return validation


# ==================================================
# Correction Action Dispatcher
# ==================================================


def execute_correction_action(
    state,
    runtime,
    action,
    event_lookup
):
    validate_investigation_state(state)

    if action.get("automatic") is not True:
        return state, build_action_result(
            action,
            "REJECTED",
            "AUTOMATIC_ACTION_REQUIRED"
        )

    if action.get("read_only") is not True:
        return state, build_action_result(
            action,
            "REJECTED",
            "READ_ONLY_ACTION_REQUIRED"
        )

    if action.get("response_execution_allowed") is not False:
        return state, build_action_result(
            action,
            "REJECTED",
            "RESPONSE_EXECUTION_FORBIDDEN"
        )

    if action.get("allow_scope_expansion") is not False:
        return state, build_action_result(
            action,
            "REJECTED",
            "SCOPE_EXPANSION_FORBIDDEN"
        )

    if action.get("human_review_required") is not True:
        return state, build_action_result(
            action,
            "REJECTED",
            "HUMAN_REVIEW_REQUIRED"
        )

    action_type = action["action_type"]

    if action_type == "EXCLUDE_EVIDENCE":
        result = execute_exclude_evidence(
            state,
            runtime,
            action
        )

    elif action_type == "REQUERY_EVIDENCE":
        result = execute_requery_evidence(
            state,
            runtime,
            action,
            event_lookup
        )

    elif action_type == "ADD_HYPOTHESIS":
        result = execute_add_hypothesis(
            state,
            runtime,
            action
        )

    elif action_type == "ADD_INVESTIGATION_TASK":
        return execute_add_investigation_task(
            state,
            runtime,
            action
        )

    elif action_type == "REASSESS_EVIDENCE":
        runtime["latest_validation"] = (
            build_reliability_validation(
                state,
                runtime,
                event_lookup
            )
        )

        result = build_action_result(
            action,
            "COMPLETED",
            "EVIDENCE_REASSESSED"
        )

    else:
        result = build_action_result(
            action,
            "REJECTED",
            "UNKNOWN_CORRECTION_ACTION"
        )

    return state, result


# ==================================================
# Correction Round Execution
# ==================================================


def execute_correction_round(
    state,
    runtime,
    correction_plan,
    event_lookup,
    deadline
):
    runtime["correction_state"] = start_correction_round(
        state=state,
        correction_state=runtime["correction_state"],
        correction_plan=correction_plan
    )

    save_checkpoint(
        runtime,
        "ROUND_BUDGET_RESERVED"
    )

    write_reliability_audit(
        runtime,
        "S5_ROUND_STARTED",
        {
            "round_number": correction_plan["round_number"],
            "action_count": correction_plan["action_count"]
        }
    )

    action_results = []

    stop_reason = None

    for action in correction_plan["actions"]:
        if monotonic() >= deadline:
            stop_reason = "TIME_BUDGET_EXHAUSTED"

        if stop_reason is not None:
            result = build_action_result(
                action,
                "SKIPPED",
                stop_reason
            )

        else:
            write_reliability_audit(
                runtime,
                "S5_ACTION_STARTED",
                {
                    "action_id": action["action_id"],
                    "action_type": action["action_type"],
                    "target": action["target"]
                }
            )

            try:
                state, result = execute_correction_action(
                    state=state,
                    runtime=runtime,
                    action=action,
                    event_lookup=event_lookup
                )

            except Exception:
                result = build_action_result(
                    action,
                    "FAILED",
                    "CORRECTION_EXECUTION_FAILED"
                )

                stop_reason = "CORRECTION_EXECUTION_FAILED"

            if result["status"] in {"FAILED", "REJECTED"}:
                stop_reason = "CORRECTION_ACTION_FAILED"

        action_results.append(result)

        runtime["action_history"].append(
            deepcopy(result)
        )

        save_checkpoint(
            runtime,
            "ACTION_FINISHED"
        )

        write_reliability_audit(
            runtime,
            "S5_ACTION_FINISHED",
            {
                "action_id": action["action_id"],
                "status": result["status"],
                "reason": result["reason"]
            }
        )

    runtime["correction_state"] = finish_correction_round(
        state=state,
        correction_state=runtime["correction_state"],
        action_results=action_results
    )

    save_checkpoint(
        runtime,
        "ROUND_FINISHED"
    )

    write_reliability_audit(
        runtime,
        "S5_ROUND_FINISHED",
        {
            "round_number": correction_plan["round_number"],
            "status": runtime["correction_state"]["status"],
            "stop_reason": stop_reason
        }
    )

    return state, stop_reason


# ==================================================
# Reliability Loop
# ==================================================


def run_reliability_loop(
    state,
    runtime,
    event_lookup,
    deadline
):
    while True:
        if monotonic() >= deadline:
            return (
                state,
                "LIMIT_REACHED",
                "TIME_BUDGET_EXHAUSTED"
            )

        if runtime["correction_state"]["round_count"] >= MAX_CORRECTION_ROUNDS:
            return (
                state,
                "LIMIT_REACHED",
                "ROUND_LIMIT_REACHED"
            )

        correction_plan = build_correction_plan(
            state=state,
            correction_state=runtime["correction_state"],
            event_lookup=event_lookup
        )

        runtime["latest_validation"] = (
            correction_plan["validation_report"]
        )

        collect_review_actions(
            runtime,
            correction_plan["review_actions"]
        )

        if correction_plan["status"] != "READY":
            return (
                state,
                correction_plan["status"],
                correction_plan["termination_reason"]
            )

        state, stop_reason = execute_correction_round(
            state=state,
            runtime=runtime,
            correction_plan=correction_plan,
            event_lookup=event_lookup,
            deadline=deadline
        )

        if stop_reason is not None:
            status = (
                "LIMIT_REACHED"
                if stop_reason == "TIME_BUDGET_EXHAUSTED"
                else "HUMAN_REVIEW_REQUIRED"
            )

            return state, status, stop_reason

        correction_status = runtime[
            "correction_state"
        ]["status"]

        if correction_status == "STALLED":
            return (
                state,
                "STALLED",
                "NO_INVESTIGATION_PROGRESS"
            )

        if correction_status == "HUMAN_REVIEW_REQUIRED":
            return (
                state,
                "HUMAN_REVIEW_REQUIRED",
                "CORRECTION_ACTION_FAILED"
            )


# ==================================================
# Final Reliability Report
# ==================================================


def build_final_report(
    state,
    runtime,
    validation,
    status,
    reason
):
    correction_state = runtime["correction_state"]

    if (
        status == "NO_CORRECTION_REQUIRED"
        and validation["requires_correction"]
    ):
        status = "HUMAN_REVIEW_REQUIRED"
        reason = "UNRESOLVED_VALIDATION_ISSUES"

    if (
        status == "NO_CORRECTION_REQUIRED"
        and runtime["review_actions"]
    ):
        status = "HUMAN_REVIEW_REQUIRED"
        reason = "OUTSTANDING_REVIEW_ACTIONS"

    if (
        status == "NO_CORRECTION_REQUIRED"
        and state.get("evidence_gaps")
    ):
        status = "HUMAN_REVIEW_REQUIRED"
        reason = "UNRESOLVED_INVESTIGATION_GAPS"

    return {
        "reliability_version": RELIABILITY_VERSION,
        "run_id": runtime["run_id"],
        "case_id": state["case_id"],
        "alert_id": state["alert_id"],
        "plan_id": state["plan"]["plan_id"],
        "created_at": runtime["created_at"],
        "finished_at": current_timestamp(),
        "status": status,
        "termination_reason": reason,
        "round_count": correction_state["round_count"],
        "reserved_action_count": correction_state["total_actions"],
        "recorded_action_count": len(runtime["action_history"]),
        "correction_tool_calls": runtime["tool_calls"],
        "final_plan_revision": state["plan"]["revision"],
        "total_evidence_count": len(state["evidence"]),
        "eligible_evidence_ids": validation[
            "eligible_evidence_ids"
        ],
        "excluded_evidence_ids": validation[
            "excluded_evidence_ids"
        ],
        "validation_report": validation,
        "correction_history": deepcopy(
            correction_state["round_history"]
        ),
        "action_history": deepcopy(
            runtime["action_history"]
        ),
        "recovery_observations": deepcopy(
            runtime["recovery_observations"]
        ),
        "review_actions": deepcopy(
            runtime["review_actions"]
        ),
        "evidence_gaps": list(
            state.get("evidence_gaps", [])
        ),
        "confirmed_attack": False,
        "review_status": "PENDING_HUMAN_REVIEW",
        "human_review_required": True,
        "response_execution_allowed": False
    }


def build_s5_result(
    base_result,
    status,
    error=None,
    record=None,
    audit_written=False
):
    result = {
        key: value
        for key, value in base_result.items()
        if key != "investigation_state"
    }

    return {
        **result,
        "reliability_version": RELIABILITY_VERSION,
        "s5_success": (
            record is not None
            and audit_written
            and status not in {
                "FAILED",
                "AUDIT_FAILED",
                "SKIPPED"
            }
        ),
        "s5_status": status,
        "s5_error": error,
        "reliability_record": record,
        "s5_audit_written": audit_written,
        "human_review_required": True,
        "response_execution_allowed": False
    }


# ==================================================
# Public S5 Entry Point
# ==================================================


def run_s5_investigation(
    alert_id,
    min_score=20,
    limit=10,
    timeout_seconds=DEFAULT_TIMEOUT_SECONDS,
    event_lookup=None
):
    validate_timeout(timeout_seconds)

    if not isinstance(alert_id, str) or not alert_id.strip():
        raise ValueError("Alert ID is required.")

    if event_lookup is None:
        event_lookup = get_event

    if not callable(event_lookup):
        raise TypeError("Event lookup must be callable.")

    try:
        base_result = run_s4_investigation(
            alert_id=alert_id,
            min_score=min_score,
            limit=limit,
            return_state=True
        )

    except Exception:
        return build_s5_result(
            base_result={
                "success": False,
                "alert_id": alert_id
            },
            status="FAILED",
            error="BASE_INVESTIGATION_ERROR"
        )

    if (
        base_result.get("s4_status") not in VALID_BASE_STATUSES
        or base_result.get("s4_audit_written") is not True
        or base_result.get("recovery_required") is True
    ):
        return build_s5_result(
            base_result=base_result,
            status="SKIPPED",
            error="BASE_INVESTIGATION_NOT_AVAILABLE"
        )

    runtime = None
    record = None

    try:
        state = deepcopy(
            base_result["investigation_state"]
        )

        validate_investigation_state(state)

        state["status"] = "IN_PROGRESS"
        state["plan"]["status"] = "IN_PROGRESS"

        runtime = create_runtime(state)

        deadline = monotonic() + timeout_seconds

        write_reliability_audit(
            runtime,
            "S5_INVESTIGATION_STARTED",
            {
                "alert_id": alert_id,
                "initial_evidence_count": len(
                    state["evidence"]
                ),
                "timeout_seconds": timeout_seconds
            }
        )

        save_checkpoint(
            runtime,
            "INITIALISED"
        )

        state, status, reason = run_reliability_loop(
            state=state,
            runtime=runtime,
            event_lookup=event_lookup,
            deadline=deadline
        )

        validation = build_reliability_validation(
            state=state,
            runtime=runtime,
            event_lookup=event_lookup
        )

        report = build_final_report(
            state=state,
            runtime=runtime,
            validation=validation,
            status=status,
            reason=reason
        )

        record = save_reliability_record(
            case_id=runtime["case_id"],
            run_id=runtime["run_id"],
            record_type="FINAL_REPORT",
            payload=report
        )

    except Exception:
        audit_written = False

        if runtime is not None:
            try:
                write_reliability_audit(
                    runtime,
                    "S5_INVESTIGATION_FAILED",
                    {
                        "error": "RELIABILITY_PROCESSING_FAILED"
                    }
                )

                audit_written = True

            except Exception:
                pass

        result = build_s5_result(
            base_result=base_result,
            status="FAILED",
            error="RELIABILITY_PROCESSING_FAILED",
            audit_written=audit_written
        )

        if runtime is not None:
            result["run_id"] = runtime["run_id"]
            result["recovery_required"] = True

        return result

    try:
        write_reliability_audit(
            runtime,
            "S5_INVESTIGATION_FINISHED",
            {
                "record_id": record["record_id"],
                "status": report["status"],
                "round_count": report["round_count"],
                "termination_reason": report[
                    "termination_reason"
                ]
            }
        )

    except Exception:
        result = build_s5_result(
            base_result=base_result,
            status="AUDIT_FAILED",
            error="FINAL_AUDIT_WRITE_FAILED"
        )

        result["run_id"] = runtime["run_id"]

        result["pending_record_id"] = record["record_id"]

        result["recovery_required"] = True

        return result

    return build_s5_result(
        base_result=base_result,
        status=report["status"],
        record=record,
        audit_written=True
    )