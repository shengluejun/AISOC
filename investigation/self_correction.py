import json

from copy import deepcopy
from hashlib import sha256
from datetime import datetime, timezone

from investigation.evidence_quality import (
    is_valid_identifier
)

from investigation.hypothesis_validator import (
    HYPOTHESIS_REGISTRY,
    validate_investigation_hypotheses
)

from investigation.alert_classifier import (
    classify_alert
)

from investigation.investigation_planner import (
    MAX_PLAN_TASKS,
    build_investigation_scope
)

from investigation.investigation_tool_registry import (
    list_investigation_tools
)

from investigation.adaptive_investigation import (
    MAX_TASK_ATTEMPTS,
    TASK_SCOPE_FIELDS
)


CORRECTION_VERSION = "1.0"

MAX_CORRECTION_ROUNDS = 3
MAX_ACTIONS_PER_ROUND = 20
MAX_ACTION_ATTEMPTS = 2

MAX_TOTAL_ACTIONS = (
    MAX_CORRECTION_ROUNDS * MAX_ACTIONS_PER_ROUND
)


ACTION_REGISTRY = {
    "REQUERY_EVIDENCE": {
        "priority": "HIGH",
        "automatic": True
    },
    "EXCLUDE_EVIDENCE": {
        "priority": "HIGH",
        "automatic": True
    },
    "ADD_INVESTIGATION_TASK": {
        "priority": "MEDIUM",
        "automatic": True
    },
    "ADD_HYPOTHESIS": {
        "priority": "MEDIUM",
        "automatic": True
    },
    "REASSESS_EVIDENCE": {
        "priority": "LOW",
        "automatic": True
    },
    "REQUEST_HUMAN_REVIEW": {
        "priority": "HIGH",
        "automatic": False
    }
}


PRIORITY_ORDER = {
    "HIGH": 0,
    "MEDIUM": 1,
    "LOW": 2
}


ACTION_ORDER = {
    "EXCLUDE_EVIDENCE": 0,
    "REQUERY_EVIDENCE": 1,
    "ADD_HYPOTHESIS": 2,
    "ADD_INVESTIGATION_TASK": 3,
    "REASSESS_EVIDENCE": 4,
    "REQUEST_HUMAN_REVIEW": 5
}


RECOVERABLE_QUALITY_ISSUES = {
    "MISSING_REQUIRED_FIELD",
    "INVALID_TIMESTAMP",
    "INVALID_IP_ADDRESS",
    "INVALID_FIELD_TYPE",
    "SOURCE_RECORD_NOT_FOUND",
    "SOURCE_LOOKUP_FAILED",
    "SOURCE_RECORD_MISMATCH"
}


RECOVERABLE_CONFLICTS = {
    "SOURCE_RECORD_MISSING",
    "SOURCE_LOOKUP_FAILED",
    "SOURCE_RECORD_MISMATCH"
}


HYPOTHESIS_TASK_MAP = {
    "H01": (
        "SEARCH_AUTH_EVENTS",
        "CHECK_RELATED_USERS"
    ),
    "H02": (
        "CHECK_SUCCESSFUL_LOGINS",
        "CHECK_RELATED_USERS",
        "CHECK_HOST_ACTIVITY"
    ),
    "H03": (
        "SEARCH_PROCESS_EVENTS",
        "CHECK_HOST_ACTIVITY"
    ),
    "H04": (
        "CHECK_PERSISTENCE_EVENTS",
        "CHECK_HOST_ACTIVITY",
        "SEARCH_PROCESS_EVENTS"
    ),
    "H05": (
        "SEARCH_NETWORK_EVENTS",
        "CHECK_RELATED_IPS"
    ),
    "H06": (
        "CHECK_RELATED_IPS",
        "CHECK_DNS_ACTIVITY"
    )
}


CORRECTION_SCOPE_FIELDS = {
    **TASK_SCOPE_FIELDS,
    "SEARCH_AUTH_EVENTS": (
        "related_ips",
        "related_users",
        "related_hosts"
    ),
    "SEARCH_NETWORK_EVENTS": (
        "related_ips",
        "related_hosts"
    )
}


VALID_ACTION_STATUSES = {
    "COMPLETED",
    "FAILED",
    "SKIPPED",
    "REJECTED"
}


def current_timestamp():
    return datetime.now(timezone.utc).isoformat()


# ==================================================
# Fingerprints
# ==================================================


def calculate_fingerprint(value):
    serialised = json.dumps(
        value,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False
    )

    return sha256(
        serialised.encode("utf-8")
    ).hexdigest()


def build_action_fingerprint(action_type, target):
    return calculate_fingerprint({
        "action_type": action_type,
        "target": target
    })


def build_evidence_fingerprint(state):
    return calculate_fingerprint({
        "case_id": state["case_id"],
        "evidence": state["evidence"]
    })


def build_investigation_fingerprint(state):
    tasks = [
        {
            "task_type": task["task_type"],
            "status": task["status"],
            "attempt_count": task["attempt_count"]
        }
        for task in state["plan"]["tasks"]
    ]

    tasks.sort(
        key=lambda task: task["task_type"]
    )

    return calculate_fingerprint({
        "case_id": state["case_id"],
        "evidence": state["evidence"],
        "scope": state["original_scope"],
        "hypotheses": sorted(
            state["plan"]["hypotheses"]
        ),
        "tasks": tasks
    })


# ==================================================
# Correction Action
# ==================================================


def validate_action_target(action_type, target):
    if action_type in {
        "REQUERY_EVIDENCE",
        "EXCLUDE_EVIDENCE"
    }:
        if not is_valid_identifier(target):
            raise ValueError("Invalid evidence target.")

    elif action_type == "ADD_INVESTIGATION_TASK":
        if target not in list_investigation_tools():
            raise ValueError("Unregistered investigation tool.")

    elif action_type == "ADD_HYPOTHESIS":
        if target not in HYPOTHESIS_REGISTRY:
            raise ValueError("Unknown hypothesis.")

    elif action_type == "REASSESS_EVIDENCE":
        if target != "INVESTIGATION":
            raise ValueError("Invalid reassessment target.")

    elif action_type == "REQUEST_HUMAN_REVIEW":
        if target != "INVESTIGATION":
            raise ValueError("Invalid review target.")

    else:
        raise ValueError("Unsupported correction action.")


def build_correction_action(
    action_type,
    target,
    reason,
    evidence_ids=None
):
    if action_type not in ACTION_REGISTRY:
        raise ValueError("Unknown correction action.")

    validate_action_target(action_type, target)

    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("Correction reason is required.")

    rule = ACTION_REGISTRY[action_type]

    fingerprint = build_action_fingerprint(
        action_type,
        target
    )

    return {
        "action_id": fingerprint,
        "action_type": action_type,
        "target": target,
        "reason": reason[:1000],
        "evidence_ids": sorted({
            event_id
            for event_id in (evidence_ids or [])
            if is_valid_identifier(event_id)
        }),
        "priority": rule["priority"],
        "automatic": rule["automatic"],
        "status": "PENDING",
        "read_only": True,
        "allow_scope_expansion": False,
        "human_review_required": True,
        "response_execution_allowed": False
    }


def deduplicate_actions(actions):
    unique_actions = {}

    for action in actions:
        action_id = action["action_id"]

        if action_id not in unique_actions:
            unique_actions[action_id] = deepcopy(action)
            continue

        existing = unique_actions[action_id]

        combined_ids = (
            set(existing["evidence_ids"])
            | set(action["evidence_ids"])
        )

        existing["evidence_ids"] = sorted(combined_ids)

    return list(unique_actions.values())


def sort_actions(actions):
    return sorted(
        actions,
        key=lambda action: (
            PRIORITY_ORDER[action["priority"]],
            ACTION_ORDER[action["action_type"]],
            action["target"]
        )
    )


# ==================================================
# Correction State
# ==================================================


def validate_investigation_state(state):
    if not isinstance(state, dict):
        raise TypeError("State must be a dictionary.")

    if state.get("response_execution_allowed") is not False:
        raise ValueError("Invalid response permission.")

    if state.get("human_review_required") is not True:
        raise ValueError("Human review is required.")

    context = state["original_context"]

    if state["case_id"] != context["case_id"]:
        raise ValueError("Case ID mismatch.")

    if state["alert_id"] != context["alert"]["alert_id"]:
        raise ValueError("Alert ID mismatch.")

    if state["plan"]["case_id"] != state["case_id"]:
        raise ValueError("Plan Case ID mismatch.")

    if state["plan"]["alert_id"] != state["alert_id"]:
        raise ValueError("Plan Alert ID mismatch.")

    trusted_scope = build_investigation_scope(context)

    if state["original_scope"] != trusted_scope:
        raise ValueError("Original scope mismatch.")

    if state["plan"]["scope"] != trusted_scope:
        raise ValueError("Plan scope mismatch.")

    if not isinstance(state["evidence"], dict):
        raise TypeError("Invalid evidence collection.")


def create_correction_state(state):
    validate_investigation_state(state)

    return {
        "correction_version": CORRECTION_VERSION,
        "case_id": state["case_id"],
        "alert_id": state["alert_id"],
        "plan_id": state["plan"]["plan_id"],
        "original_scope": deepcopy(state["original_scope"]),
        "round_count": 0,
        "total_actions": 0,
        "action_attempts": {},
        "round_history": [],
        "active_round": None,
        "created_at": current_timestamp(),
        "updated_at": current_timestamp(),
        "status": "READY",
        "human_review_required": True,
        "response_execution_allowed": False
    }


def validate_correction_state(state, correction_state):
    validate_investigation_state(state)

    if not isinstance(correction_state, dict):
        raise TypeError("Invalid correction state.")

    if correction_state["case_id"] != state["case_id"]:
        raise ValueError("Correction Case ID mismatch.")

    if correction_state["alert_id"] != state["alert_id"]:
        raise ValueError("Correction Alert ID mismatch.")

    if correction_state["plan_id"] != state["plan"]["plan_id"]:
        raise ValueError("Correction Plan ID mismatch.")

    if correction_state["original_scope"] != state["original_scope"]:
        raise ValueError("Correction scope mismatch.")

    if correction_state.get("response_execution_allowed") is not False:
        raise ValueError("Invalid correction permission.")

    if correction_state.get("human_review_required") is not True:
        raise ValueError("Human review is required.")

    if correction_state["active_round"] is not None:
        raise ValueError("A correction round is already active.")


# ==================================================
# Evidence Quality Corrections
# ==================================================


def build_quality_actions(quality_report):
    actions = []

    for assessment in quality_report["assessments"]:
        if assessment["usable"]:
            continue

        event_id = assessment.get("event_uid")

        if not is_valid_identifier(event_id):
            actions.append(
                build_correction_action(
                    "REQUEST_HUMAN_REVIEW",
                    "INVESTIGATION",
                    "Evidence contains an invalid identifier."
                )
            )

            continue

        actions.append(
            build_correction_action(
                "EXCLUDE_EVIDENCE",
                event_id,
                "Evidence failed quality assessment.",
                [event_id]
            )
        )

        issue_codes = {
            issue["code"]
            for issue in assessment["issues"]
        }

        if issue_codes & RECOVERABLE_QUALITY_ISSUES:
            actions.append(
                build_correction_action(
                    "REQUERY_EVIDENCE",
                    event_id,
                    "Recheck evidence against the original source.",
                    [event_id]
                )
            )

        else:
            actions.append(
                build_correction_action(
                    "REQUEST_HUMAN_REVIEW",
                    "INVESTIGATION",
                    "Evidence quality issue requires analyst review.",
                    [event_id]
                )
            )

    if (
        quality_report["truncated"]
        or quality_report["invalid_record_count"] > 0
        or quality_report["duplicate_count"] > 0
    ):
        actions.append(
            build_correction_action(
                "REQUEST_HUMAN_REVIEW",
                "INVESTIGATION",
                "Evidence quality assessment contains unresolved limitations."
            )
        )

    return actions


# ==================================================
# Evidence Conflict Corrections
# ==================================================


def build_conflict_actions(conflict_report):
    actions = []

    # Use the complete blocking ID summary, rather
    # than relying only on reported conflict details.
    for event_id in conflict_report["blocking_evidence_ids"]:
        actions.append(
            build_correction_action(
                "EXCLUDE_EVIDENCE",
                event_id,
                "Evidence is affected by a blocking conflict.",
                [event_id]
            )
        )

    for conflict in conflict_report["conflicts"]:
        conflict_type = conflict["conflict_type"]

        evidence_ids = conflict["evidence_ids"]

        if conflict_type in RECOVERABLE_CONFLICTS:
            for event_id in evidence_ids:
                actions.append(
                    build_correction_action(
                        "REQUERY_EVIDENCE",
                        event_id,
                        "Recheck evidence affected by a source conflict.",
                        [event_id]
                    )
                )

        else:
            actions.append(
                build_correction_action(
                    "REQUEST_HUMAN_REVIEW",
                    "INVESTIGATION",
                    "An evidence conflict requires analyst review.",
                    evidence_ids
                )
            )

    if (
        not conflict_report["assessment_complete"]
        or conflict_report["truncated"]
    ):
        actions.append(
            build_correction_action(
                "REQUEST_HUMAN_REVIEW",
                "INVESTIGATION",
                "Conflict assessment is incomplete or truncated."
            )
        )

    return actions


# ==================================================
# Investigation Task Corrections
# ==================================================


def find_existing_task(state, task_type):
    for task in state["plan"]["tasks"]:
        if task["task_type"] == task_type:
            return task

    return None


def task_has_required_scope(state, task_type):
    required_fields = CORRECTION_SCOPE_FIELDS.get(
        task_type,
        ()
    )

    scope = state["original_scope"]

    return any(
        scope.get(field)
        for field in required_fields
    )


def can_schedule_task(state, task_type):
    if task_type not in list_investigation_tools():
        return False

    if not task_has_required_scope(state, task_type):
        return False

    task = find_existing_task(state, task_type)

    if task is None:
        return (
            len(state["plan"]["tasks"]) < MAX_PLAN_TASKS
        )

    if task["attempt_count"] >= MAX_TASK_ATTEMPTS:
        return False

    # Existing completed tasks are not blindly repeated.
    # Pending tasks can still be executed by S5.5.
    return task["status"] == "PENDING"


def build_hypothesis_actions(state, validation_report):
    actions = []

    for hypothesis in validation_report["hypotheses"]:
        status = hypothesis["status"]

        if status == "SUPPORTED":
            continue

        hypothesis_id = hypothesis["hypothesis_id"]

        if status in {
            "UNSUPPORTED",
            "CONTRADICTED"
        }:
            # Do not search repeatedly just to force
            # evidence to support an existing hypothesis.
            continue

        task_types = HYPOTHESIS_TASK_MAP.get(
            hypothesis_id,
            ()
        )

        for task_type in task_types:
            if not can_schedule_task(state, task_type):
                continue

            actions.append(
                build_correction_action(
                    "ADD_INVESTIGATION_TASK",
                    task_type,
                    f"Collect additional evidence for {hypothesis_id}.",
                    hypothesis["supporting_evidence_ids"]
                )
            )

        actions.append(
            build_correction_action(
                "REQUEST_HUMAN_REVIEW",
                "INVESTIGATION",
                f"{hypothesis_id} requires further verification.",
                hypothesis["supporting_evidence_ids"]
            )
        )

    if validation_report["unsupported_hypothesis_count"] > 0:
        actions.append(
            build_correction_action(
                "REQUEST_HUMAN_REVIEW",
                "INVESTIGATION",
                "The plan contains unrecognised hypotheses."
            )
        )

    return actions


# ==================================================
# Dynamic Hypothesis Discovery
# ==================================================


def discover_new_hypotheses(state, validation_report):
    if not validation_report["assessment_complete"]:
        return []

    eligible_ids = set(
        validation_report["eligible_evidence_ids"]
    )

    events = [
        deepcopy(event)
        for event_id, event in state["evidence"].items()
        if event_id in eligible_ids
    ]

    if not events:
        return []

    classification = classify_alert(
        {},
        events
    )

    matched_domains = set(
        classification["matched_domains"]
    )

    existing_statements = set(
        state["plan"]["hypotheses"]
    )

    actions = []

    for hypothesis_id, hypothesis in HYPOTHESIS_REGISTRY.items():
        if hypothesis["domain"] not in matched_domains:
            continue

        if hypothesis["statement"] in existing_statements:
            continue

        actions.append(
            build_correction_action(
                "ADD_HYPOTHESIS",
                hypothesis_id,
                "Eligible evidence indicates an additional investigation domain."
            )
        )

    return actions


# ==================================================
# Correction Plan Generation
# ==================================================


def filter_exhausted_actions(actions, correction_state):
    eligible_actions = []

    exhausted_count = 0

    for action in actions:
        action_id = action["action_id"]

        attempts = correction_state[
            "action_attempts"
        ].get(action_id, 0)

        if attempts >= MAX_ACTION_ATTEMPTS:
            exhausted_count += 1
            continue

        eligible_actions.append(action)

    return {
        "actions": eligible_actions,
        "exhausted_count": exhausted_count
    }


def build_plan_fingerprint(actions):
    automatic_actions = sorted(
        action["action_id"]
        for action in actions
        if action["automatic"]
    )

    return calculate_fingerprint(
        automatic_actions
    )


def detect_repeated_plan(
    correction_state,
    investigation_fingerprint,
    plan_fingerprint
):
    for previous_round in correction_state["round_history"]:
        same_investigation = (
            previous_round["investigation_fingerprint"]
            == investigation_fingerprint
        )

        same_plan = (
            previous_round["plan_fingerprint"]
            == plan_fingerprint
        )

        if same_investigation and same_plan:
            return True

    return False


def build_correction_plan(
    state,
    correction_state,
    event_lookup=None
):
    validate_correction_state(
        state,
        correction_state
    )

    snapshot = deepcopy(state)

    validation_report = validate_investigation_hypotheses(
        snapshot,
        event_lookup=event_lookup
    )

    actions = []

    actions.extend(
        build_quality_actions(
            validation_report["quality_report"]
        )
    )

    actions.extend(
        build_conflict_actions(
            validation_report["conflict_report"]
        )
    )

    actions.extend(
        build_hypothesis_actions(
            snapshot,
            validation_report
        )
    )

    actions.extend(
        discover_new_hypotheses(
            snapshot,
            validation_report
        )
    )

    if (
        validation_report["requires_correction"]
        and not actions
    ):
        actions.append(
            build_correction_action(
                "REQUEST_HUMAN_REVIEW",
                "INVESTIGATION",
                "No safe automatic correction is available."
            )
        )

    actions = deduplicate_actions(actions)

    filtered = filter_exhausted_actions(
        actions,
        correction_state
    )

    actions = filtered["actions"]

    automatic_actions = [
        action
        for action in actions
        if action["automatic"]
    ]

    review_actions = [
        action
        for action in actions
        if not action["automatic"]
    ]

    if automatic_actions:
        reassessment = build_correction_action(
            "REASSESS_EVIDENCE",
            "INVESTIGATION",
            "Reassess evidence after correction actions."
        )

        automatic_actions.append(reassessment)

    automatic_actions = sort_actions(
        automatic_actions
    )

    investigation_fingerprint = (
        build_investigation_fingerprint(snapshot)
    )

    plan_fingerprint = build_plan_fingerprint(
        automatic_actions
    )

    repeated = detect_repeated_plan(
        correction_state,
        investigation_fingerprint,
        plan_fingerprint
    )

    remaining_budget = max(
        0,
        MAX_TOTAL_ACTIONS
        - correction_state["total_actions"]
    )

    action_limit = min(
        MAX_ACTIONS_PER_ROUND,
        remaining_budget
    )

    status = "READY"

    termination_reason = None

    if correction_state["round_count"] >= MAX_CORRECTION_ROUNDS:
        status = "LIMIT_REACHED"
        termination_reason = "ROUND_LIMIT_REACHED"

    elif action_limit < 2 and automatic_actions:
        status = "LIMIT_REACHED"
        termination_reason = "ACTION_BUDGET_EXHAUSTED"

    elif repeated and automatic_actions:
        status = "STALLED"
        termination_reason = "REPEATED_CORRECTION_PLAN"

    elif not automatic_actions:
        if (
            review_actions
            or validation_report["requires_correction"]
            or filtered["exhausted_count"] > 0
        ):
            status = "HUMAN_REVIEW_REQUIRED"
            termination_reason = "NO_SAFE_AUTOMATIC_ACTIONS"

        else:
            status = "NO_CORRECTION_REQUIRED"
            termination_reason = "NO_CORRECTION_ACTIONS"

    omitted_action_count = 0

    if status == "READY":
        # Reserve one slot for mandatory reassessment.
        correction_actions = [
            action
            for action in automatic_actions
            if action["action_type"] != "REASSESS_EVIDENCE"
        ]

        selected_actions = correction_actions[
            :action_limit - 1
        ]

        omitted_action_count = (
            len(correction_actions)
            - len(selected_actions)
        )

        selected_actions.append(reassessment)

    else:
        selected_actions = []

    if (
        status in {"STALLED", "LIMIT_REACHED"}
        or omitted_action_count > 0
        or filtered["exhausted_count"] > 0
    ):
        review_actions.append(
            build_correction_action(
                "REQUEST_HUMAN_REVIEW",
                "INVESTIGATION",
                "Correction limits prevent full automatic resolution."
            )
        )

    review_actions = deduplicate_actions(
        review_actions
    )

    return {
        "success": True,
        "correction_version": CORRECTION_VERSION,
        "case_id": snapshot["case_id"],
        "alert_id": snapshot["alert_id"],
        "plan_id": snapshot["plan"]["plan_id"],
        "round_number": correction_state["round_count"] + 1,
        "created_at": current_timestamp(),
        "status": status,
        "termination_reason": termination_reason,
        "actions": selected_actions,
        "action_count": len(selected_actions),
        "review_actions": review_actions,
        "exhausted_action_count": filtered["exhausted_count"],
        "omitted_action_count": omitted_action_count,
        "investigation_fingerprint": investigation_fingerprint,
        "evidence_fingerprint": build_evidence_fingerprint(snapshot),
        "plan_fingerprint": plan_fingerprint,
        "validation_report": validation_report,
        "human_review_required": True,
        "response_execution_allowed": False
    }


# ==================================================
# Correction Round Tracking
# ==================================================


def start_correction_round(
    state,
    correction_state,
    correction_plan
):
    validate_correction_state(
        state,
        correction_state
    )

    if correction_plan["status"] != "READY":
        raise ValueError("Correction plan is not executable.")

    for field in ("case_id", "alert_id", "plan_id"):
        if correction_plan[field] != correction_state[field]:
            raise ValueError("Correction plan identity mismatch.")

    if correction_plan["response_execution_allowed"] is not False:
        raise ValueError("Invalid correction plan permission.")

    if correction_plan["human_review_required"] is not True:
        raise ValueError("Human review is required.")

    if correction_plan["round_number"] != correction_state["round_count"] + 1:
        raise ValueError("Invalid correction round number.")

    if correction_state["round_count"] >= MAX_CORRECTION_ROUNDS:
        raise ValueError("Correction round limit reached.")

    current_fingerprint = build_investigation_fingerprint(
        state
    )

    if correction_plan["investigation_fingerprint"] != current_fingerprint:
        raise ValueError("Correction plan is stale.")

    actions = correction_plan["actions"]

    if not actions or len(actions) > MAX_ACTIONS_PER_ROUND:
        raise ValueError("Invalid correction action count.")

    if correction_state["total_actions"] + len(actions) > MAX_TOTAL_ACTIONS:
        raise ValueError("Total correction budget exceeded.")

    seen_actions = set()

    for action in actions:
        action_type = action["action_type"]
        target = action["target"]

        validate_action_target(action_type, target)

        if ACTION_REGISTRY[action_type]["automatic"] is not True:
            raise ValueError("Manual action cannot be executed.")

        if action["automatic"] is not True:
            raise ValueError("Invalid automatic action.")

        if action["response_execution_allowed"] is not False:
            raise ValueError("Invalid action permission.")

        if action["allow_scope_expansion"] is not False:
            raise ValueError("Scope expansion is forbidden.")

        if action["read_only"] is not True:
            raise ValueError("Read-only action required.")

        if action["human_review_required"] is not True:
            raise ValueError("Human review is required.")

        expected_id = build_action_fingerprint(
            action_type,
            target
        )

        if action["action_id"] != expected_id:
            raise ValueError("Action fingerprint mismatch.")

        if expected_id in seen_actions:
            raise ValueError("Duplicate correction action.")

        seen_actions.add(expected_id)

        if action_type == "ADD_INVESTIGATION_TASK":
            if not can_schedule_task(state, target):
                raise ValueError("Investigation task is not eligible.")

        if action_type in {
            "REQUERY_EVIDENCE",
            "EXCLUDE_EVIDENCE"
        }:
            known_ids = (
                set(state["evidence"])
                | set(state["original_scope"]["evidence_ids"])
            )

            if target not in known_ids:
                raise ValueError("Unknown evidence target.")

        if action_type != "REASSESS_EVIDENCE":
            attempts = correction_state[
                "action_attempts"
            ].get(expected_id, 0)

            if attempts >= MAX_ACTION_ATTEMPTS:
                raise ValueError("Correction attempt limit reached.")

    reassessment_count = sum(
        action["action_type"] == "REASSESS_EVIDENCE"
        for action in actions
    )

    if reassessment_count != 1:
        raise ValueError("Exactly one reassessment is required.")

    if actions[-1]["action_type"] != "REASSESS_EVIDENCE":
        raise ValueError("Reassessment must be the final action.")

    updated = deepcopy(correction_state)

    updated["round_count"] += 1

    # Reserve the budget before any action is executed.
    updated["total_actions"] += len(actions)

    for action in actions:
        action_id = action["action_id"]

        updated["action_attempts"][action_id] = (
            updated["action_attempts"].get(action_id, 0)
            + 1
        )

    updated["active_round"] = {
        "round_number": updated["round_count"],
        "started_at": current_timestamp(),
        "investigation_fingerprint": current_fingerprint,
        "evidence_fingerprint": build_evidence_fingerprint(state),
        "plan_fingerprint": correction_plan["plan_fingerprint"],
        "actions": deepcopy(actions)
    }

    updated["status"] = "IN_PROGRESS"

    updated["updated_at"] = current_timestamp()

    return updated


def finish_correction_round(
    state,
    correction_state,
    action_results
):
    validate_investigation_state(state)

    active_round = correction_state.get("active_round")

    if active_round is None:
        raise ValueError("No active correction round.")

    if state["case_id"] != correction_state["case_id"]:
        raise ValueError("Case ID mismatch.")

    if state["alert_id"] != correction_state["alert_id"]:
        raise ValueError("Alert ID mismatch.")

    if state["plan"]["plan_id"] != correction_state["plan_id"]:
        raise ValueError("Plan ID mismatch.")

    if state["original_scope"] != correction_state["original_scope"]:
        raise ValueError("Correction scope changed.")

    if not isinstance(action_results, list):
        raise TypeError("Action results must be a list.")

    expected_ids = [
        action["action_id"]
        for action in active_round["actions"]
    ]

    received_ids = []

    sanitised_results = []

    for result in action_results:
        if not isinstance(result, dict):
            raise TypeError("Invalid action result.")

        action_id = result.get("action_id")

        if action_id not in expected_ids:
            raise ValueError("Unknown action result.")

        if action_id in received_ids:
            raise ValueError("Duplicate action result.")

        status = result.get("status")

        if status not in VALID_ACTION_STATUSES:
            raise ValueError("Invalid action result status.")

        received_ids.append(action_id)

        sanitised_results.append({
            "action_id": action_id,
            "status": status
        })

    if received_ids != expected_ids:
        raise ValueError("Action results are missing or out of order.")

    updated = deepcopy(correction_state)

    current_fingerprint = build_investigation_fingerprint(
        state
    )

    evidence_fingerprint = build_evidence_fingerprint(
        state
    )

    investigation_changed = (
        current_fingerprint
        != active_round["investigation_fingerprint"]
    )

    evidence_changed = (
        evidence_fingerprint
        != active_round["evidence_fingerprint"]
    )

    failed_count = sum(
        result["status"] in {"FAILED", "REJECTED"}
        for result in sanitised_results
    )

    round_record = {
        **deepcopy(active_round),
        "finished_at": current_timestamp(),
        "action_results": sanitised_results,
        "failed_action_count": failed_count,
        "investigation_changed": investigation_changed,
        "evidence_changed": evidence_changed,
        "final_investigation_fingerprint": current_fingerprint,
        "final_evidence_fingerprint": evidence_fingerprint
    }

    updated["round_history"].append(round_record)

    updated["active_round"] = None

    if failed_count:
        updated["status"] = "HUMAN_REVIEW_REQUIRED"

    elif not investigation_changed:
        updated["status"] = "STALLED"

    else:
        updated["status"] = "READY"

    updated["updated_at"] = current_timestamp()

    return updated