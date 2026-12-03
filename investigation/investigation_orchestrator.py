from copy import deepcopy
from time import monotonic

from memory.s2_investigation import (
    run_s2_investigation
)

from investigation.context_builder import (
    build_investigation_context
)

from investigation.investigation_planner import (
    build_investigation_plan,
    MAX_PLAN_TASKS
)

from investigation.investigation_tool_registry import (
    execute_investigation_task
)

from investigation.adaptive_investigation import (
    create_investigation_state,
    apply_tool_result,
    get_pending_tasks,
    build_adaptive_summary,
    add_evidence_gap,
    current_timestamp,
    MAX_TOTAL_EVIDENCE,
    MAX_TASK_ATTEMPTS
)

from storage.investigation_plan_store import (
    save_investigation_plan
)

from storage.audit_store import (
    write_audit_event
)


ORCHESTRATOR_VERSION = "1.0"

DEFAULT_MAX_STEPS = 20

HARD_MAX_STEPS = (
    MAX_PLAN_TASKS * MAX_TASK_ATTEMPTS
)

DEFAULT_TIMEOUT_SECONDS = 60

HARD_TIMEOUT_SECONDS = 300


def validate_execution_limits(
    max_steps,
    timeout_seconds
):

    if type(max_steps) is not int:
        raise TypeError(
            "Max steps must be an integer."
        )

    if not 1 <= max_steps <= HARD_MAX_STEPS:
        raise ValueError(
            "Invalid maximum step count."
        )

    if type(timeout_seconds) is not int:
        raise TypeError(
            "Timeout must be an integer."
        )

    if not 1 <= timeout_seconds <= HARD_TIMEOUT_SECONDS:
        raise ValueError(
            "Invalid investigation timeout."
        )


def build_execution_context(state):

    context = deepcopy(
        state["original_context"]
    )

    context["accumulated_events"] = deepcopy(
        list(state["evidence"].values())
    )

    return context


def write_s4_audit(
    event_type,
    case_id,
    details
):

    write_audit_event(
        event_type=event_type,
        case_id=case_id,
        details={
            **details,
            "orchestrator_version": (
                ORCHESTRATOR_VERSION
            ),
            "human_review_required": True,
            "response_execution_allowed": False
        }
    )


def determine_final_status(state):

    summary = build_adaptive_summary(
        state
    )

    if summary["pending_tasks"] > 0:
        return "PARTIAL"

    if summary["failed_tasks"] > 0:
        return "PARTIAL"

    if summary["rejected_tasks"] > 0:
        return "PARTIAL"

    if summary["evidence_gaps"]:
        return "PARTIAL"

    return "COMPLETED"


def get_termination_condition(
    state,
    steps,
    max_steps,
    started_at,
    timeout_seconds
):

    if monotonic() - started_at >= timeout_seconds:

        return {
            "status": "LIMIT_REACHED",
            "reason": "TIME_BUDGET_EXHAUSTED"
        }

    pending_tasks = get_pending_tasks(
        state
    )

    if not pending_tasks:

        return {
            "status": determine_final_status(
                state
            ),
            "reason": "NO_PENDING_TASKS"
        }

    if steps >= max_steps:

        return {
            "status": "LIMIT_REACHED",
            "reason": "STEP_BUDGET_EXHAUSTED"
        }

    if len(state["evidence"]) >= MAX_TOTAL_EVIDENCE:

        return {
            "status": "LIMIT_REACHED",
            "reason": "EVIDENCE_BUDGET_EXHAUSTED"
        }

    return None


def build_s4_result(
    base_result,
    status,
    summary=None,
    record=None,
    error=None,
    termination_reason=None,
    audit_written=False,
    steps=0
):

    return {

        **base_result,

        "orchestrator_version": (
            ORCHESTRATOR_VERSION
        ),

        "s4_success": status == "COMPLETED",

        "s4_status": status,

        "s4_error": error,

        "termination_reason": termination_reason,

        "investigation_summary": summary,

        "investigation_record": record,

        "investigation_steps": steps,

        "s4_audit_written": audit_written,

        "human_review_required": True,

        "response_execution_allowed": False
    }


def finish_investigation(
    base_result,
    state,
    status,
    reason,
    steps,
    error=None
):

    state = deepcopy(state)

    state["status"] = status

    state["termination_reason"] = reason

    state["updated_at"] = current_timestamp()

    state["plan"]["status"] = status

    if status == "LIMIT_REACHED":

        add_evidence_gap(
            state,
            f"Investigation stopped: {reason}."
        )

    summary = build_adaptive_summary(
        state
    )

    summary["status"] = status

    summary["termination_reason"] = reason

    record = None

    try:

        record = save_investigation_plan(
            state=state,
            summary=summary
        )

    except Exception:

        try:

            write_s4_audit(
                event_type="S4_STORAGE_FAILED",
                case_id=state["case_id"],
                details={
                    "plan_id": state["plan"]["plan_id"],
                    "original_status": status,
                    "steps": steps
                }
            )

            audit_written = True

        except Exception:

            audit_written = False

        result = build_s4_result(
            base_result=base_result,
            status="FAILED",
            summary=summary,
            error="INVESTIGATION_STORAGE_FAILED",
            termination_reason=reason,
            audit_written=audit_written,
            steps=steps
        )

        result["recovery_required"] = True

        return result

    try:

        write_s4_audit(
            event_type=f"S4_INVESTIGATION_{status}",
            case_id=state["case_id"],
            details={
                "alert_id": state["alert_id"],
                "plan_id": state["plan"]["plan_id"],
                "record_id": record["record_id"],
                "status": status,
                "termination_reason": reason,
                "steps": steps,
                "revision": summary["revision"],
                "total_evidence_count": summary[
                    "total_evidence_count"
                ],
                "new_evidence_count": summary[
                    "new_evidence_count"
                ],
                "error": error
            }
        )

    except Exception:

        result = build_s4_result(
            base_result=base_result,
            status="AUDIT_FAILED",
            summary=summary,
            error="FINAL_AUDIT_WRITE_FAILED",
            termination_reason=reason,
            steps=steps
        )

        result["original_s4_status"] = status

        result["pending_record_id"] = record[
            "record_id"
        ]

        result["recovery_required"] = True

        return result

    return build_s4_result(
        base_result=base_result,
        status=status,
        summary=summary,
        record=record,
        error=error,
        termination_reason=reason,
        audit_written=True,
        steps=steps
    )

def finish_with_state(
    base_result,
    state,
    status,
    reason,
    steps,
    error=None,
    return_state=False
):
    result = finish_investigation(
        base_result=base_result,
        state=state,
        status=status,
        reason=reason,
        steps=steps,
        error=error
    )

    if return_state:
        result["investigation_state"] = deepcopy(state)

    return result


def run_investigation_loop(
    base_result,
    state,
    max_steps,
    timeout_seconds,
    return_state=False
):
    started_at = monotonic()
    steps = 0

    while True:
        termination = get_termination_condition(
            state=state,
            steps=steps,
            max_steps=max_steps,
            started_at=started_at,
            timeout_seconds=timeout_seconds
        )

        if termination is not None:
            return finish_with_state(
                base_result=base_result,
                state=state,
                status=termination["status"],
                reason=termination["reason"],
                steps=steps,
                return_state=return_state
            )

        pending_tasks = get_pending_tasks(state)
        task = pending_tasks[0]
        attempt_number = task["attempt_count"] + 1

        try:
            write_s4_audit(
                event_type="S4_TASK_STARTED",
                case_id=state["case_id"],
                details={
                    "plan_id": state["plan"]["plan_id"],
                    "task_id": task["task_id"],
                    "task_type": task["task_type"],
                    "attempt_number": attempt_number,
                    "revision": state["plan"]["revision"]
                }
            )

        except Exception:
            return finish_with_state(
                base_result=base_result,
                state=state,
                status="FAILED",
                reason="TASK_START_AUDIT_FAILED",
                error="AUDIT_WRITE_FAILED",
                steps=steps,
                return_state=return_state
            )

        steps += 1

        try:
            execution_context = build_execution_context(state)

            tool_result = execute_investigation_task(
                task=task,
                scope=deepcopy(state["original_scope"]),
                context=execution_context
            )

            state = apply_tool_result(
                state=state,
                tool_result=tool_result
            )

        except Exception:
            add_evidence_gap(
                state,
                "Investigation task processing failed."
            )

            return finish_with_state(
                base_result=base_result,
                state=state,
                status="FAILED",
                reason="TASK_PROCESSING_FAILED",
                error="INVESTIGATION_LOOP_ERROR",
                steps=steps,
                return_state=return_state
            )

        latest_result = state["task_results"][-1]

        try:
            write_s4_audit(
                event_type="S4_TASK_FINISHED",
                case_id=state["case_id"],
                details={
                    "plan_id": state["plan"]["plan_id"],
                    "task_id": task["task_id"],
                    "task_type": task["task_type"],
                    "status": latest_result["status"],
                    "attempt_number": attempt_number,
                    "new_evidence_count": latest_result[
                        "new_evidence_count"
                    ],
                    "duplicate_count": latest_result[
                        "duplicate_count"
                    ],
                    "rejected_count": latest_result[
                        "rejected_count"
                    ],
                    "revision": state["plan"]["revision"],
                    "adaptive_change_count": len(
                        latest_result["adaptive_changes"]
                    )
                }
            )

        except Exception:
            return finish_with_state(
                base_result=base_result,
                state=state,
                status="FAILED",
                reason="TASK_FINISH_AUDIT_FAILED",
                error="AUDIT_WRITE_FAILED",
                steps=steps,
                return_state=return_state
            )


def run_s4_investigation(
    alert_id,
    min_score=20,
    limit=10,
    max_steps=DEFAULT_MAX_STEPS,
    timeout_seconds=DEFAULT_TIMEOUT_SECONDS,
    return_state=False
):
    
    if type(return_state) is not bool:
        raise TypeError("Return state flag must be boolean.")

    validate_execution_limits(
        max_steps=max_steps,
        timeout_seconds=timeout_seconds
    )

    if (
        not isinstance(alert_id, str)
        or not alert_id.strip()
    ):
        raise ValueError(
            "Alert ID is required."
        )

    try:

        base_result = run_s2_investigation(
            alert_id=alert_id,
            use_ai=False,
            min_score=min_score,
            limit=limit
        )

    except Exception:

        return build_s4_result(
            base_result={
                "success": False,
                "alert_id": alert_id
            },
            status="FAILED",
            error="BASE_INVESTIGATION_ERROR"
        )

    if base_result.get("success") is not True:

        return build_s4_result(
            base_result=base_result,
            status="SKIPPED",
            error="BASE_INVESTIGATION_FAILED"
        )

    try:

        context = build_investigation_context(
            base_result
        )

        plan = build_investigation_plan(
            context
        )

        state = create_investigation_state(
            plan=plan,
            context=context
        )

    except Exception:

        try:

            write_s4_audit(
                event_type="S4_INITIALISATION_FAILED",
                case_id=base_result.get("case_id"),
                details={
                    "alert_id": alert_id,
                    "error": "INVESTIGATION_SETUP_FAILED"
                }
            )

            audit_written = True

        except Exception:

            audit_written = False

        return build_s4_result(
            base_result=base_result,
            status="FAILED",
            error="INVESTIGATION_SETUP_FAILED",
            audit_written=audit_written
        )

    try:

        write_s4_audit(
            event_type="S4_INVESTIGATION_STARTED",
            case_id=state["case_id"],
            details={
                "alert_id": alert_id,
                "plan_id": plan["plan_id"],
                "classification": plan["classification"],
                "initial_task_count": plan["task_count"],
                "initial_evidence_count": state[
                    "initial_evidence_count"
                ],
                "max_steps": max_steps,
                "timeout_seconds": timeout_seconds
            }
        )

    except Exception:

        return build_s4_result(
            base_result=base_result,
            status="FAILED",
            error="INITIAL_AUDIT_WRITE_FAILED"
        )

    if not state["evidence"]:
        add_evidence_gap(
            state,
            "No initial event evidence available."
        )

        result = finish_investigation(
            base_result=base_result,
            state=state,
            status="PARTIAL",
            reason="NO_INITIAL_EVIDENCE",
            steps=0
        )

        if return_state:
            result["investigation_state"] = deepcopy(state)

        return result

    return run_investigation_loop(
        base_result=base_result,
        state=state,
        max_steps=max_steps,
        timeout_seconds=timeout_seconds,
        return_state=return_state
    )