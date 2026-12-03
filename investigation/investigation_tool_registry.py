from copy import deepcopy
from datetime import datetime, timedelta

from storage.event_store import load_events

from investigation.investigation_planner import (
    build_investigation_scope
)

from investigation.context_builder import (
    select_fields,
    ALLOWED_EVENT_FIELDS
)


REGISTRY_VERSION = "1.0"

MAX_TOOL_RESULTS = 50

MAX_SCOPE_VALUES = 100

MAX_INVESTIGATION_HOURS = 24

FOLLOW_UP_MINUTES = 60


AUTH_EVENT_TYPES = {
    "authentication_failure",
    "authentication_success",
    "account_lockout",
    "password_change",
    "account_creation",
    "privilege_escalation"
}


PROCESS_EVENT_TYPES = {
    "process_creation",
    "process_termination",
    "malware_detection"
}


PERSISTENCE_EVENT_TYPES = {
    "registry_modification",
    "service_creation",
    "scheduled_task_creation"
}


NETWORK_EVENT_TYPES = {
    "network_alert",
    "network_connection",
    "dns_query",
    "port_scan",
    "suricata_alert"
}


def parse_timestamp(value):

    if not isinstance(value, str):
        return None

    try:

        timestamp = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )

    except ValueError:

        return None

    if timestamp.tzinfo is None:

        return None

    return timestamp


def build_time_window(context):

    events = context["evidence"].get(
        "events", []
    )

    timestamps = []

    for event in events:

        timestamp = parse_timestamp(
            event.get("timestamp")
        )

        if timestamp is not None:

            timestamps.append(timestamp)

    if not timestamps:

        return None

    start = min(timestamps)

    end = max(timestamps) + timedelta(
        minutes=FOLLOW_UP_MINUTES
    )

    maximum_end = start + timedelta(
        hours=MAX_INVESTIGATION_HOURS
    )

    return start, min(end, maximum_end)


def validate_scope(scope, context):

    if not isinstance(scope, dict):

        raise TypeError(
            "Scope must be a dictionary."
        )

    trusted_scope = build_investigation_scope(
        context
    )

    if set(scope) != set(trusted_scope):

        raise ValueError(
            "Invalid scope fields."
        )

    for field in ("case_id", "alert_id"):

        if scope[field] != trusted_scope[field]:

            raise ValueError(
                "Investigation scope mismatch."
            )

    for field in (
        "related_ips",
        "related_users",
        "related_hosts",
        "evidence_ids"
    ):

        values = scope[field]

        if not isinstance(values, list):

            raise TypeError(
                "Invalid scope collection."
            )

        if len(values) > MAX_SCOPE_VALUES:

            raise ValueError(
                "Scope exceeds size limit."
            )

        for value in values:

            if not isinstance(value, str):

                raise TypeError(
                    "Invalid scope value."
                )

            if not value.strip():

                raise ValueError(
                    "Empty scope value."
                )

        if not set(values).issubset(
            trusted_scope[field]
        ):

            raise ValueError(
                "Unauthorised scope expansion."
            )

    return deepcopy(scope)

def get_stored_events():

    records = load_events()

    if isinstance(records, dict):

        records = list(records.values())

    if not isinstance(records, list):

        raise TypeError(
            "Invalid Event Store format."
        )

    for record in records:

        if not isinstance(record, dict):

            raise TypeError(
                "Invalid stored event."
            )

    return records


def matches_scope(event, scope, dimensions):

    checks = {

        "ip": (
            event.get("src_ip") in
            scope["related_ips"]

            or

            event.get("dst_ip") in
            scope["related_ips"]
        ),

        "user": (
            event.get("user") in
            scope["related_users"]
        ),

        "host": (
            event.get("host") in
            scope["related_hosts"]
        )
    }

    return any(
        checks[dimension]
        for dimension in dimensions
    )


def search_scoped_events(
    scope,
    context,
    event_types=None,
    dimensions=("ip", "user", "host")
):

    window = build_time_window(context)

    if window is None:

        return {
            "events": [],
            "matched_count": 0,
            "truncated": False,
            "query_performed": False,
            "reason": "NO_VALID_TIME_WINDOW"
        }

    scope_fields = {
        "ip": "related_ips",
        "user": "related_users",
        "host": "related_hosts"
    }

    has_scope = any(

        scope[scope_fields[dimension]]

        for dimension in dimensions
    )

    if not has_scope:

        return {
            "events": [],
            "matched_count": 0,
            "truncated": False,
            "query_performed": False,
            "reason": "NO_RELEVANT_SCOPE"
        }

    start, end = window

    matches = []

    seen_ids = set()

    for event in get_stored_events():

        if event_types is not None:

            if event.get(
                "event_type"
            ) not in event_types:

                continue

        if not matches_scope(
            event,
            scope,
            dimensions
        ):

            continue

        timestamp = parse_timestamp(
            event.get("timestamp")
        )

        if timestamp is None:

            continue

        if not start <= timestamp <= end:

            continue

        event_id = event.get("event_uid")

        if (
            not isinstance(event_id, str)
            or not event_id.strip()
        ):

            continue

        if event_id in seen_ids:

            continue

        seen_ids.add(event_id)

        matches.append(
            (timestamp, event)
        )

    matches.sort(
        key=lambda item: (
            item[0],
            item[1]["event_uid"]
        )
    )

    selected = matches[:MAX_TOOL_RESULTS]

    events = [

        select_fields(
            event,
            ALLOWED_EVENT_FIELDS
        )

        for _, event in selected
    ]

    return {

        "events": events,

        "matched_count": len(matches),

        "truncated": (
            len(matches) > MAX_TOOL_RESULTS
        ),

        "query_performed": True,

        "reason": None
    }

def search_auth_events(scope, context):

    return search_scoped_events(
        scope,
        context,
        event_types=AUTH_EVENT_TYPES,
        dimensions=("ip", "user", "host")
    )


def check_successful_logins(scope, context):

    result = search_scoped_events(
        scope,
        context,
        event_types={
            "authentication_success"
        },
        dimensions=("ip", "user")
    )

    failures = [
    event
    for event in context.get(
        "accumulated_events",
        context["evidence"].get("events", [])
    )
    if event.get("event_type") ==
    "authentication_failure"
    ]


    related_successes = []

    for event in result["events"]:

        success_time = parse_timestamp(
            event.get("timestamp")
        )

        for failure in failures:

            failure_time = parse_timestamp(
                failure.get("timestamp")
            )

            if (
                success_time is None
                or failure_time is None
            ):

                continue

            same_user = (

                bool(event.get("user"))

                and

                event.get("user") ==
                failure.get("user")
            )

            same_ip = (

                bool(event.get("src_ip"))

                and

                event.get("src_ip") ==
                failure.get("src_ip")
            )

            if (
                same_user
                and same_ip
                and success_time > failure_time
            ):

                related_successes.append(event)

                break

    result["events"] = related_successes

    result["related_success_count"] = len(
        related_successes
    )

    return result


def check_related_users(scope, context):

    return search_scoped_events(
        scope,
        context,
        event_types=AUTH_EVENT_TYPES,
        dimensions=("user",)
    )


def search_process_events(scope, context):

    return search_scoped_events(
        scope,
        context,
        event_types=PROCESS_EVENT_TYPES,
        dimensions=("host",)
    )


def check_host_activity(scope, context):

    return search_scoped_events(
        scope,
        context,
        dimensions=("host",)
    )


def check_persistence_events(scope, context):

    return search_scoped_events(
        scope,
        context,
        event_types=PERSISTENCE_EVENT_TYPES,
        dimensions=("host",)
    )


def search_network_events(scope, context):

    return search_scoped_events(
        scope,
        context,
        event_types=NETWORK_EVENT_TYPES,
        dimensions=("ip", "host")
    )


def check_related_ips(scope, context):

    return search_scoped_events(
        scope,
        context,
        dimensions=("ip",)
    )


def check_dns_activity(scope, context):

    return search_scoped_events(
        scope,
        context,
        event_types={"dns_query"},
        dimensions=("ip", "host")
    )


def review_alert_evidence(scope, context):

    allowed_ids = set(
        scope["evidence_ids"]
    )

    events = [

        deepcopy(event)

        for event in context[
            "evidence"
        ].get("events", [])

        if event.get("event_uid")
        in allowed_ids
    ]

    return {
        "events": events[:MAX_TOOL_RESULTS],
        "matched_count": len(events),
        "truncated": (
            len(events) > MAX_TOOL_RESULTS
        ),
        "query_performed": False
    }


def review_historical_cases(scope, context):

    history = context.get("history", {})

    if history.get("available") is not True:

        return {
            "events": [],
            "historical_cases": [],
            "history_available": False
        }

    cases = history.get(
        "related_cases", []
    )

    return {

        "events": [],

        "historical_cases": deepcopy(
            cases[:MAX_TOOL_RESULTS]
        ),

        "history_available": True,

        "truncated": (
            bool(history.get("truncated"))
            or len(cases) > MAX_TOOL_RESULTS
        )
    }


def identify_evidence_gaps(scope, context):

    evidence = context["evidence"]

    gaps = []

    if not evidence.get("events"):

        gaps.append(
            "No available event evidence."
        )

    if evidence.get("missing_event_ids"):

        gaps.append(
            "Some referenced events are missing."
        )

    if evidence.get("truncated"):

        gaps.append(
            "Initial evidence was truncated."
        )

    if not scope["related_ips"]:

        gaps.append(
            "No related IP addresses available."
        )

    if not scope["related_users"]:

        gaps.append(
            "No related users available."
        )

    if not scope["related_hosts"]:

        gaps.append(
            "No related hosts available."
        )

    if build_time_window(context) is None:

        gaps.append(
            "No valid investigation time window."
        )

    if context.get(
        "history", {}
    ).get("available") is not True:

        gaps.append(
            "Historical investigation data unavailable."
        )

    return {
        "events": [],
        "evidence_gaps": gaps,
        "gap_count": len(gaps)
    }

TOOL_REGISTRY = {

    "SEARCH_AUTH_EVENTS":
        search_auth_events,

    "CHECK_SUCCESSFUL_LOGINS":
        check_successful_logins,

    "CHECK_RELATED_USERS":
        check_related_users,

    "SEARCH_PROCESS_EVENTS":
        search_process_events,

    "CHECK_HOST_ACTIVITY":
        check_host_activity,

    "CHECK_PERSISTENCE_EVENTS":
        check_persistence_events,

    "SEARCH_NETWORK_EVENTS":
        search_network_events,

    "CHECK_RELATED_IPS":
        check_related_ips,

    "CHECK_DNS_ACTIVITY":
        check_dns_activity,

    "REVIEW_ALERT_EVIDENCE":
        review_alert_evidence,

    "REVIEW_HISTORICAL_CASES":
        review_historical_cases,

    "IDENTIFY_EVIDENCE_GAPS":
        identify_evidence_gaps
}


def list_investigation_tools():

    return sorted(
        TOOL_REGISTRY.keys()
    )


def build_tool_result(
    task,
    status,
    data=None,
    error=None
):

    return {

        "registry_version": REGISTRY_VERSION,

        "task_id": task.get("task_id"),

        "task_type": task.get("task_type"),

        "success": status == "COMPLETED",

        "status": status,

        "data": data,

        "error": error,

        "read_only": True,

        "response_execution_allowed": False,

        "human_review_required": True
    }


def execute_investigation_task(
    task,
    scope,
    context
):

    if not isinstance(task, dict):

        raise TypeError(
            "Task must be a dictionary."
        )

    task_type = task.get("task_type")

    if not isinstance(task_type, str):

        return build_tool_result(
            task,
            status="REJECTED",
            error="INVALID_TASK_TYPE"
        )

    if task_type not in TOOL_REGISTRY:

        return build_tool_result(
            task,
            status="REJECTED",
            error="TOOL_NOT_ALLOWED"
        )

    if task.get("read_only") is not True:

        return build_tool_result(
            task,
            status="REJECTED",
            error="READ_ONLY_REQUIRED"
        )

    if task.get(
        "response_execution_allowed"
    ) is not False:

        return build_tool_result(
            task,
            status="REJECTED",
            error="RESPONSE_EXECUTION_FORBIDDEN"
        )

    try:

        validated_scope = validate_scope(
            scope,
            context
        )

    except Exception:

        return build_tool_result(
            task,
            status="REJECTED",
            error="INVALID_INVESTIGATION_SCOPE"
        )

    tool = TOOL_REGISTRY[task_type]

    try:

        data = tool(
            validated_scope,
            context
        )

    except Exception:

        return build_tool_result(
            task,
            status="FAILED",
            error="INVESTIGATION_TOOL_FAILED"
        )

    return build_tool_result(
        task,
        status="COMPLETED",
        data=data
    )