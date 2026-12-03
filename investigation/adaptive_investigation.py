from copy import deepcopy

from datetime import datetime, timezone

from investigation.investigation_planner import (
    DOMAIN_PLANS,
    MAX_PLAN_TASKS,
    build_task,
    sort_tasks,
    build_investigation_scope
)

from investigation.investigation_tool_registry import (
    list_investigation_tools,
    validate_scope,
    matches_scope,
    build_time_window,
    parse_timestamp
)

from investigation.context_builder import (
    select_fields,
    ALLOWED_EVENT_FIELDS
)


ADAPTIVE_VERSION = "1.0"

MAX_TOTAL_EVIDENCE = 200

MAX_TASK_ATTEMPTS = 2

MAX_PLAN_REVISIONS = 10


ADAPTIVE_RULES = (

    {
        "rule_id": "R01",

        "event_types": {
            "authentication_success"
        },

        "reason": (
            "Successful authentication requires "
            "further account and host investigation."
        ),

        "follow_up_tasks": (
            "CHECK_RELATED_USERS",
            "CHECK_HOST_ACTIVITY"
        )
    },

    {
        "rule_id": "R02",

        "event_types": {
            "process_creation",
            "malware_detection"
        },

        "reason": (
            "Process activity requires further "
            "endpoint investigation."
        ),

        "follow_up_tasks": (
            "CHECK_PERSISTENCE_EVENTS",
            "CHECK_HOST_ACTIVITY"
        )
    },

    {
        "rule_id": "R03",

        "event_types": {
            "network_connection",
            "network_alert",
            "suricata_alert"
        },

        "reason": (
            "Network activity requires further "
            "IP and DNS investigation."
        ),

        "follow_up_tasks": (
            "CHECK_RELATED_IPS",
            "CHECK_DNS_ACTIVITY"
        )
    },

    {
        "rule_id": "R04",

        "event_types": {
            "registry_modification",
            "service_creation",
            "scheduled_task_creation"
        },

        "reason": (
            "Potential persistence-related activity "
            "requires further investigation."
        ),

        "follow_up_tasks": (
            "SEARCH_PROCESS_EVENTS",
            "CHECK_HOST_ACTIVITY"
        )
    },

    {
        "rule_id": "R05",
        "event_types": {
            "authentication_failure"
        },
        "reason": (
            "New authentication failures require "
            "another successful login check."
        ),
        "follow_up_tasks": (
            "CHECK_SUCCESSFUL_LOGINS",
        )
    }
)


TASK_SCOPE_FIELDS = {

    "CHECK_RELATED_USERS": (
        "related_users",
    ),

    "CHECK_HOST_ACTIVITY": (
        "related_hosts",
    ),

    "CHECK_PERSISTENCE_EVENTS": (
        "related_hosts",
    ),

    "SEARCH_PROCESS_EVENTS": (
        "related_hosts",
    ),

    "CHECK_RELATED_IPS": (
        "related_ips",
    ),

    "CHECK_SUCCESSFUL_LOGINS": (
    "related_ips",
    "related_users"
    ),

    "CHECK_DNS_ACTIVITY": (
        "related_ips",
        "related_hosts"
    )
}

def current_timestamp():

    return datetime.now(
        timezone.utc
    ).isoformat()


def create_investigation_state(plan, context):

    if not isinstance(plan, dict):

        raise TypeError(
            "Plan must be a dictionary."
        )

    if not isinstance(context, dict):

        raise TypeError(
            "Context must be a dictionary."
        )

    if plan.get("case_id") != context.get(
        "case_id"
    ):

        raise ValueError(
            "Case ID mismatch."
        )

    trusted_scope = build_investigation_scope(
        context
    )

    scope = validate_scope(
        plan["scope"],
        context
    )

    if scope != trusted_scope:

        raise ValueError(
            "Initial plan scope mismatch."
        )

    events = context["evidence"].get(
        "events", []
    )

    evidence = {}

    for event in events:

        event_id = event.get("event_uid")

        if (
            not isinstance(event_id, str)
            or not event_id.strip()
        ):

            raise ValueError(
                "Invalid evidence identifier."
            )

        if event_id not in evidence:

            evidence[event_id] = select_fields(
                event,
                ALLOWED_EVENT_FIELDS
            )

    if len(evidence) > MAX_TOTAL_EVIDENCE:

        raise ValueError(
            "Initial evidence exceeds limit."
        )

    return {

        "adaptive_version": ADAPTIVE_VERSION,

        "case_id": plan["case_id"],

        "alert_id": plan["alert_id"],

        "plan": deepcopy(plan),

        "original_context": deepcopy(context),

        "original_scope": deepcopy(scope),

        "evidence": evidence,

        "initial_evidence_count": len(evidence),

        "task_results": [],

        "triggered_rules": [],

        "evidence_gaps": [],

        "revision_history": [],

        "created_at": current_timestamp(),

        "updated_at": current_timestamp(),

        "status": "IN_PROGRESS",

        "human_review_required": True,

        "response_execution_allowed": False
    }

def add_evidence_gap(state, message):

    if message not in state["evidence_gaps"]:

        state["evidence_gaps"].append(
            message
        )


def evidence_within_scope(event, state):

    scope = state["original_scope"]

    context = state["original_context"]

    event_id = event.get("event_uid")

    if event_id in scope["evidence_ids"]:

        return True

    if not matches_scope(
        event,
        scope,
        ("ip", "user", "host")
    ):

        return False

    window = build_time_window(
        context
    )

    if window is None:

        return False

    timestamp = parse_timestamp(
        event.get("timestamp")
    )

    if timestamp is None:

        return False

    start, end = window

    return start <= timestamp <= end


def merge_new_evidence(state, events):

    if not isinstance(events, list):

        raise TypeError(
            "Events must be a list."
        )

    new_events = []

    duplicate_count = 0

    rejected_count = 0

    omitted_count = 0

    for event in events:

        if not isinstance(event, dict):

            rejected_count += 1

            continue

        event_id = event.get("event_uid")

        if (
            not isinstance(event_id, str)
            or not event_id.strip()
        ):

            rejected_count += 1

            continue

        if event_id in state["evidence"]:

            duplicate_count += 1

            continue

        if not evidence_within_scope(
            event,
            state
        ):

            rejected_count += 1

            continue

        if len(state["evidence"]) >= (
            MAX_TOTAL_EVIDENCE
        ):

            omitted_count += 1

            continue

        selected_event = select_fields(
            event,
            ALLOWED_EVENT_FIELDS
        )

        state["evidence"][event_id] = (
            selected_event
        )

        new_events.append(
            deepcopy(selected_event)
        )

    if rejected_count:

        add_evidence_gap(
            state,
            "Some returned evidence was rejected."
        )

    if omitted_count:

        add_evidence_gap(
            state,
            "Investigation evidence limit reached."
        )

    return {

        "new_events": new_events,

        "new_evidence_count": len(new_events),

        "duplicate_count": duplicate_count,

        "rejected_count": rejected_count,

        "omitted_count": omitted_count,

        "total_evidence_count": len(
            state["evidence"]
        )
    }

def find_task_template(task_type):

    for domain, plan in DOMAIN_PLANS.items():

        for template in plan["tasks"]:

            if template["task_type"] == task_type:

                return domain, template

    return None, None


def find_existing_task(plan, task_type):

    for task in plan["tasks"]:

        if task["task_type"] == task_type:

            return task

    return None


def task_has_scope(task_type, scope):

    required_fields = TASK_SCOPE_FIELDS.get(
        task_type
    )

    if required_fields is None:

        return False

    return any(

        scope.get(field)

        for field in required_fields
    )


def schedule_follow_up_task(
    state,
    task_type,
    reason
):

    plan = state["plan"]

    if task_type not in list_investigation_tools():

        return "TOOL_NOT_ALLOWED"

    if not task_has_scope(
        task_type,
        state["original_scope"]
    ):

        add_evidence_gap(
            state,
            f"Insufficient scope for {task_type}."
        )

        return "INSUFFICIENT_SCOPE"

    existing_task = find_existing_task(
        plan,
        task_type
    )

    if existing_task is not None:

        if existing_task["status"] == "PENDING":

            if existing_task["priority"] != "HIGH":

                existing_task["priority"] = "HIGH"

                existing_task["adaptive_reason"] = (
                    reason
                )

                return "REPRIORITISED"

            return "ALREADY_PENDING"

        if existing_task["status"] != "COMPLETED":

            return "TASK_NOT_ELIGIBLE"

        if existing_task["attempt_count"] >= (
            MAX_TASK_ATTEMPTS
        ):

            return "ATTEMPT_LIMIT_REACHED"

        existing_task["status"] = "PENDING"

        existing_task["priority"] = "HIGH"

        existing_task["adaptive_reason"] = reason

        return "REOPENED"

    if len(plan["tasks"]) >= MAX_PLAN_TASKS:

        add_evidence_gap(
            state,
            "Investigation task limit reached."
        )

        return "TASK_LIMIT_REACHED"

    domain, template = find_task_template(
        task_type
    )

    if template is None:

        return "TEMPLATE_NOT_FOUND"

    task = build_task(
        template,
        domain
    )

    task["priority"] = "HIGH"

    task["adaptive_reason"] = reason

    plan["tasks"].append(task)

    return "ADDED"


def adapt_investigation_plan(
    state,
    new_events,
    source_task_type=None
):

    plan = state["plan"]

    if plan["revision"] >= MAX_PLAN_REVISIONS:

        add_evidence_gap(
            state,
            "Investigation revision limit reached."
        )

        return []

    changes = []

    triggered_rules = set(
        state["triggered_rules"]
    )

    for rule in ADAPTIVE_RULES:

        rule_id = rule["rule_id"]

        if rule_id in triggered_rules:

            continue

        matching_events = [

            event

            for event in new_events

            if event.get("event_type")
            in rule["event_types"]
        ]

        if not matching_events:

            continue

        evidence_ids = [

            event["event_uid"]

            for event in matching_events
        ]

        state["triggered_rules"].append(
            rule_id
        )

        triggered_rules.add(rule_id)

        for task_type in rule["follow_up_tasks"]:

            if task_type == source_task_type:

                continue

            outcome = schedule_follow_up_task(
                state=state,
                task_type=task_type,
                reason=rule["reason"]
            )

            changes.append({

                "rule_id": rule_id,

                "task_type": task_type,

                "outcome": outcome,

                "reason": rule["reason"],

                "evidence_ids": evidence_ids
            })

    modified = any(

        change["outcome"] in {
            "ADDED",
            "REOPENED",
            "REPRIORITISED"
        }

        for change in changes
    )

    if modified:

        plan["revision"] += 1

        plan["tasks"] = sort_tasks(
            plan["tasks"]
        )

        plan["task_count"] = len(
            plan["tasks"]
        )

    if changes:

        state["revision_history"].append({

            "revision": plan["revision"],

            "timestamp": current_timestamp(),

            "plan_modified": modified,

            "changes": deepcopy(changes)
        })

    return changes

def find_task_by_id(plan, task_id):

    for task in plan["tasks"]:

        if task["task_id"] == task_id:

            return task

    return None


def apply_tool_result(state, tool_result):

    if not isinstance(state, dict):

        raise TypeError(
            "State must be a dictionary."
        )

    if not isinstance(tool_result, dict):

        raise TypeError(
            "Tool result must be a dictionary."
        )

    if state["status"] != "IN_PROGRESS":

        raise ValueError(
            "Investigation is not active."
        )

    updated_state = deepcopy(state)

    plan = updated_state["plan"]

    task = find_task_by_id(
        plan,
        tool_result.get("task_id")
    )

    if task is None:

        raise ValueError(
            "Unknown investigation task."
        )

    if task["task_type"] != tool_result.get(
        "task_type"
    ):

        raise ValueError(
            "Task type mismatch."
        )

    if task["status"] != "PENDING":

        raise ValueError(
            "Task is not pending."
        )

    if task["attempt_count"] >= MAX_TASK_ATTEMPTS:

        raise ValueError(
            "Task attempt limit reached."
        )

    if tool_result.get("read_only") is not True:

        raise ValueError(
            "Read-only tool result required."
        )

    if tool_result.get(
        "response_execution_allowed"
    ) is not False:

        raise ValueError(
            "Invalid response permission."
        )

    status = tool_result.get("status")

    if status not in {
        "COMPLETED",
        "FAILED",
        "REJECTED"
    }:

        raise ValueError(
            "Invalid tool result status."
        )

    if tool_result.get("success") is not (
        status == "COMPLETED"
    ):

        raise ValueError(
            "Inconsistent tool result."
        )

    task["attempt_count"] += 1

    task["status"] = status

    task["last_attempt_at"] = (
        current_timestamp()
    )

    merge_result = {

        "new_events": [],

        "new_evidence_count": 0,

        "duplicate_count": 0,

        "rejected_count": 0,

        "omitted_count": 0,

        "total_evidence_count": len(
            updated_state["evidence"]
        )
    }

    changes = []

    if status == "COMPLETED":

        data = tool_result.get("data")

        if not isinstance(data, dict):

            raise TypeError(
                "Invalid tool result data."
            )

        merge_result = merge_new_evidence(
            updated_state,
            data.get("events", [])
        )

        if data.get("truncated") is True:

            add_evidence_gap(
                updated_state,
                f"{task['task_type']} was truncated."
            )

        reason = data.get("reason")

        if reason in {
            "NO_VALID_TIME_WINDOW",
            "NO_RELEVANT_SCOPE"
        }:

            add_evidence_gap(
                updated_state,
                f"{task['task_type']}: {reason}"
            )

        gaps = data.get("evidence_gaps", [])

        if not isinstance(gaps, list):

            raise TypeError(
                "Evidence gaps must be a list."
            )

        for gap in gaps:

            if isinstance(gap, str) and gap.strip():

                add_evidence_gap(
                    updated_state,
                    gap[:2000]
                )

        changes = adapt_investigation_plan(
            state=updated_state,

            new_events=merge_result["new_events"],

            source_task_type=task["task_type"]
        )

    else:

        add_evidence_gap(
            updated_state,
            f"{task['task_type']} ended with {status}."
        )

    updated_state["task_results"].append({

        "task_id": task["task_id"],

        "task_type": task["task_type"],

        "status": status,

        "attempt_count": task["attempt_count"],

        "timestamp": current_timestamp(),

        "error": tool_result.get("error"),

        "new_evidence_count": merge_result[
            "new_evidence_count"
        ],

        "duplicate_count": merge_result[
            "duplicate_count"
        ],

        "rejected_count": merge_result[
            "rejected_count"
        ],

        "omitted_count": merge_result[
            "omitted_count"
        ],

        "adaptive_changes": changes
    })

    updated_state["updated_at"] = (
        current_timestamp()
    )

    return updated_state


def get_pending_tasks(state):

    tasks = [

        deepcopy(task)

        for task in state["plan"]["tasks"]

        if task["status"] == "PENDING"

        and task["attempt_count"] <
        MAX_TASK_ATTEMPTS
    ]

    return sort_tasks(tasks)


def build_adaptive_summary(state):

    tasks = state["plan"]["tasks"]

    completed_count = sum(

        task["status"] == "COMPLETED"

        for task in tasks
    )

    failed_count = sum(

        task["status"] == "FAILED"

        for task in tasks
    )

    rejected_count = sum(

        task["status"] == "REJECTED"

        for task in tasks
    )

    pending_count = len(
        get_pending_tasks(state)
    )

    total_evidence = len(
        state["evidence"]
    )

    return {

        "case_id": state["case_id"],

        "plan_id": state["plan"]["plan_id"],

        "revision": state["plan"]["revision"],

        "total_tasks": len(tasks),

        "completed_tasks": completed_count,

        "failed_tasks": failed_count,

        "rejected_tasks": rejected_count,

        "pending_tasks": pending_count,

        "total_attempts": len(
            state["task_results"]
        ),

        "initial_evidence_count": state[
            "initial_evidence_count"
        ],

        "total_evidence_count": total_evidence,

        "new_evidence_count": (

            total_evidence

            - state["initial_evidence_count"]
        ),

        "triggered_rules": list(
            state["triggered_rules"]
        ),

        "evidence_gaps": list(
            state["evidence_gaps"]
        ),

        "has_pending_tasks": pending_count > 0,

        "human_review_required": True,

        "response_execution_allowed": False
    }