from copy import deepcopy
from ipaddress import ip_address
from datetime import datetime, timezone

from storage.event_store import get_event

from investigation.context_builder import (
    select_fields,
    ALLOWED_EVENT_FIELDS
)

from investigation.investigation_planner import (
    build_investigation_scope
)

from investigation.investigation_tool_registry import (
    parse_timestamp,
    build_time_window,
    matches_scope
)

QUALITY_VERSION = "1.0"

MAX_ASSESSMENT_EVENTS = 200

MAX_IDENTIFIER_LENGTH = 128

QUALITY_WEIGHTS = {
    "completeness": 30,
    "validity": 30,
    "relevance": 25,
    "traceability": 15
}

BASE_REQUIRED_FIELDS = (
    "event_uid",
    "timestamp",
    "source",
    "event_type"
)

EVENT_REQUIRED_FIELDS = {
    "authentication_failure": (
        "user",
        "src_ip"
    ),
    "authentication_success": (
        "user",
        "src_ip"
    ),
    "account_lockout": (
        "user",
    ),
    "password_change": (
        "user",
    ),
    "account_creation": (
        "user",
    ),
    "privilege_escalation": (
        "user",
        "host"
    ),
    "process_creation": (
        "host",
        "process_name"
    ),
    "process_termination": (
        "host",
        "process_name"
    ),
    "malware_detection": (
        "host",
        "message"
    ),
    "network_connection": (
        "src_ip",
        "dst_ip"
    ),
    "network_alert": (
        "src_ip",
        "dst_ip"
    ),
    "suricata_alert": (
        "src_ip",
        "dst_ip"
    ),
    "port_scan": (
        "src_ip",
        "dst_ip"
    ),
    "dns_query": (
        "host",
        "message"
    ),
    "registry_modification": (
        "host",
        "message"
    ),
    "service_creation": (
        "host",
        "message"
    ),
    "scheduled_task_creation": (
        "host",
        "message"
    ),
    "file_creation": (
        "host",
        "message"
    )
}

CRITICAL_ISSUES = {
    "INVALID_EVENT_ID",
    "INVALID_TIMESTAMP",
    "INVALID_EVENT_TYPE",
    "INVALID_SOURCE",
    "INVALID_IP_ADDRESS",
    "OUTSIDE_INVESTIGATION_SCOPE",
    "OUTSIDE_TIME_WINDOW",
    "NO_VALID_TIME_WINDOW",
    "SOURCE_RECORD_NOT_FOUND",
    "SOURCE_RECORD_MISMATCH",
    "SOURCE_LOOKUP_FAILED"
}

def current_timestamp():

    return datetime.now(
        timezone.utc
    ).isoformat()

def is_non_empty_string(value):

    return (
        isinstance(value, str)
        and bool(value.strip())
    )

def is_valid_identifier(value):

    if not is_non_empty_string(value):
        return False

    if len(value) > MAX_IDENTIFIER_LENGTH:
        return False

    return all(
        char.isascii()
        and (
            char.isalnum()
            or char in "_-"
        )
        for char in value
    )

def is_valid_ip(value):

    if not is_non_empty_string(value):
        return False

    try:

        ip_address(value)

        return True

    except ValueError:

        return False

def build_issue(
    code,
    dimension,
    message,
    field=None
):

    return {
        "code": code,
        "dimension": dimension,
        "message": message,
        "field": field,
        "critical": code in CRITICAL_ISSUES
    }

def get_required_fields(event):

    event_type = event.get("event_type")

    if not isinstance(event_type, str):
        event_type = ""

    additional_fields = (
        EVENT_REQUIRED_FIELDS.get(
            event_type,
            ()
        )
    )

    return tuple(
        dict.fromkeys(
            BASE_REQUIRED_FIELDS
            + additional_fields
        )
    )

def assess_completeness(event):

    required_fields = get_required_fields(
        event
    )

    missing_fields = []

    issues = []

    for field in required_fields:

        if not is_non_empty_string(
            event.get(field)
        ):

            missing_fields.append(field)

            issues.append(
                build_issue(
                    code="MISSING_REQUIRED_FIELD",
                    dimension="completeness",
                    message=f"Required field missing: {field}.",
                    field=field
                )
            )

    present_count = (
        len(required_fields)
        - len(missing_fields)
    )

    score = round(
        present_count
        / len(required_fields)
        * 100
    )

    return {
        "score": score,
        "required_fields": list(required_fields),
        "missing_fields": missing_fields,
        "issues": issues
    }

def assess_validity(event):

    issues = []

    checks = [
        (
            "event_uid",
            is_valid_identifier(
                event.get("event_uid")
            ),
            "INVALID_EVENT_ID"
        ),
        (
            "timestamp",
            parse_timestamp(
                event.get("timestamp")
            ) is not None,
            "INVALID_TIMESTAMP"
        ),
        (
            "source",
            is_non_empty_string(
                event.get("source")
            ),
            "INVALID_SOURCE"
        ),
        (
            "event_type",
            is_non_empty_string(
                event.get("event_type")
            ),
            "INVALID_EVENT_TYPE"
        )
    ]

    for field in ("src_ip", "dst_ip"):

        value = event.get(field)

        if value is not None and value != "":

            checks.append(
                (
                    field,
                    is_valid_ip(value),
                    "INVALID_IP_ADDRESS"
                )
            )

    for field in (
        "user",
        "host",
        "message",
        "process_name"
    ):

        value = event.get(field)

        if value is not None and value != "":

            checks.append(
                (
                    field,
                    is_non_empty_string(value),
                    "INVALID_FIELD_TYPE"
                )
            )

    valid_count = 0

    for field, passed, code in checks:

        if passed:

            valid_count += 1

        else:

            issues.append(
                build_issue(
                    code=code,
                    dimension="validity",
                    message=f"Invalid field: {field}.",
                    field=field
                )
            )

    score = round(
        valid_count
        / len(checks)
        * 100
    )

    return {
        "score": score,
        "passed_checks": valid_count,
        "total_checks": len(checks),
        "issues": issues
    }

def assess_relevance(
    event,
    original_context
):

    issues = []

    scope = build_investigation_scope(
        original_context
    )

    event_id = event.get("event_uid")

    is_initial_evidence = (
        isinstance(event_id, str)
        and event_id in scope["evidence_ids"]
    )

    scope_match = (
        is_initial_evidence
        or matches_scope(
            event,
            scope,
            ("ip", "user", "host")
        )
    )

    if not scope_match:

        issues.append(
            build_issue(
                code="OUTSIDE_INVESTIGATION_SCOPE",
                dimension="relevance",
                message=(
                    "Event is outside the original "
                    "investigation scope."
                )
            )
        )

    window = build_time_window(
        original_context
    )

    timestamp = parse_timestamp(
        event.get("timestamp")
    )

    time_match = False

    if window is None:

        issues.append(
            build_issue(
                code="NO_VALID_TIME_WINDOW",
                dimension="relevance",
                message=(
                    "No valid investigation "
                    "time window is available."
                )
            )
        )

    elif timestamp is not None:

        start, end = window

        time_match = (
            start <= timestamp <= end
        )

        if not time_match:

            issues.append(
                build_issue(
                    code="OUTSIDE_TIME_WINDOW",
                    dimension="relevance",
                    message=(
                        "Event is outside the original "
                        "investigation time window."
                    ),
                    field="timestamp"
                )
            )

    score = (
        int(scope_match) * 50
        + int(time_match) * 50
    )

    return {
        "score": score,
        "scope_match": scope_match,
        "time_match": time_match,
        "is_initial_evidence": is_initial_evidence,
        "issues": issues
    }

def assess_traceability(
    event,
    event_lookup=None
):

    if event_lookup is None:

        event_lookup = get_event

    if not callable(event_lookup):

        raise TypeError(
            "Event lookup must be callable."
        )

    issues = []

    event_id = event.get("event_uid")

    if not is_valid_identifier(event_id):

        issues.append(
            build_issue(
                code="INVALID_EVENT_ID",
                dimension="traceability",
                message="Event cannot be traced.",
                field="event_uid"
            )
        )

        return {
            "score": 0,
            "source_found": False,
            "source_matches": False,
            "issues": issues
        }

    try:

        source_record = event_lookup(
            event_id
        )

        if source_record is not None:

            if not isinstance(
                source_record,
                dict
            ):

                raise TypeError(
                    "Invalid source record."
                )

            source_record = select_fields(
                source_record,
                ALLOWED_EVENT_FIELDS
            )

    except Exception:

        issues.append(
            build_issue(
                code="SOURCE_LOOKUP_FAILED",
                dimension="traceability",
                message="Source record lookup failed."
            )
        )

        return {
            "score": 0,
            "source_found": False,
            "source_matches": False,
            "issues": issues
        }

    if source_record is None:

        issues.append(
            build_issue(
                code="SOURCE_RECORD_NOT_FOUND",
                dimension="traceability",
                message="Original event record not found."
            )
        )

        return {
            "score": 0,
            "source_found": False,
            "source_matches": False,
            "issues": issues
        }

    selected_event = select_fields(
        event,
        ALLOWED_EVENT_FIELDS
    )

    source_matches = (
        selected_event == source_record
    )

    if not source_matches:

        issues.append(
            build_issue(
                code="SOURCE_RECORD_MISMATCH",
                dimension="traceability",
                message=(
                    "Evidence differs from the "
                    "stored event record."
                )
            )
        )

    return {
        "score": 100 if source_matches else 0,
        "source_found": True,
        "source_matches": source_matches,
        "issues": issues
    }

def calculate_quality_score(dimensions):

    total_score = sum(
        dimensions[name]["score"]
        * weight
        / 100
        for name, weight
        in QUALITY_WEIGHTS.items()
    )

    return round(total_score)

def get_quality_level(score):

    if score >= 85:
        return "HIGH"

    if score >= 65:
        return "MEDIUM"

    if score >= 40:
        return "LOW"

    return "POOR"

def assess_evidence(
    event,
    original_context,
    event_lookup=None
):

    if not isinstance(event, dict):

        raise TypeError(
            "Evidence must be a dictionary."
        )

    if not isinstance(
        original_context,
        dict
    ):

        raise TypeError(
            "Original context must be a dictionary."
        )

    dimensions = {
        "completeness": assess_completeness(
            event
        ),
        "validity": assess_validity(
            event
        ),
        "relevance": assess_relevance(
            event,
            original_context
        ),
        "traceability": assess_traceability(
            event,
            event_lookup
        )
    }

    issues = []

    for dimension in dimensions.values():

        issues.extend(
            dimension["issues"]
        )

    critical_issues = [
        issue
        for issue in issues
        if issue["critical"]
    ]

    quality_score = calculate_quality_score(
        dimensions
    )

    quality_level = get_quality_level(
        quality_score
    )

    usable = (
        not critical_issues
        and quality_score >= 65
        and not dimensions[
            "completeness"
        ]["missing_fields"]
        and not dimensions[
            "validity"
        ]["issues"]
    )

    return {
        "quality_version": QUALITY_VERSION,
        "event_uid": event.get("event_uid"),
        "event_type": event.get("event_type"),
        "quality_score": quality_score,
        "quality_level": quality_level,
        "usable": usable,
        "dimensions": dimensions,
        "issues": issues,
        "issue_count": len(issues),
        "critical_issue_count": len(
            critical_issues
        ),
        "human_review_required": True,
        "response_execution_allowed": False
    }

def build_quality_summary(assessments):

    quality_counts = {
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "POOR": 0
    }

    issue_counts = {}

    usable_count = 0

    critical_evidence_count = 0

    total_score = 0

    for assessment in assessments:

        quality_counts[
            assessment["quality_level"]
        ] += 1

        total_score += assessment[
            "quality_score"
        ]

        if assessment["usable"]:

            usable_count += 1

        if assessment["critical_issue_count"] > 0:

            critical_evidence_count += 1

        for issue in assessment["issues"]:

            code = issue["code"]

            issue_counts[code] = (
                issue_counts.get(code, 0)
                + 1
            )

    total_count = len(assessments)

    average_score = None

    if total_count:

        average_score = round(
            total_score / total_count,
            2
        )

    return {
        "total_evidence_count": total_count,
        "usable_evidence_count": usable_count,
        "unusable_evidence_count": (
            total_count - usable_count
        ),
        "critical_evidence_count": (
            critical_evidence_count
        ),
        "average_quality_score": average_score,
        "quality_distribution": quality_counts,
        "issue_distribution": issue_counts
    }

def assess_investigation_evidence(
    events,
    original_context,
    event_lookup=None
):

    if not isinstance(events, list):

        raise TypeError(
            "Events must be a list."
        )

    if not isinstance(
        original_context,
        dict
    ):

        raise TypeError(
            "Original context must be a dictionary."
        )

    if event_lookup is not None:

        if not callable(event_lookup):

            raise TypeError(
                "Event lookup must be callable."
            )

    assessments = []

    usable_evidence_ids = []

    unusable_evidence_ids = []

    seen_ids = set()

    duplicate_count = 0

    invalid_record_count = 0

    omitted_count = 0

    for event in events:

        if not isinstance(event, dict):

            invalid_record_count += 1

            continue

        event_id = event.get("event_uid")

        valid_id = is_valid_identifier(
            event_id
        )

        if valid_id and event_id in seen_ids:

            duplicate_count += 1

            continue

        if len(assessments) >= MAX_ASSESSMENT_EVENTS:

            omitted_count += 1

            continue

        if valid_id:

            seen_ids.add(event_id)

        assessment = assess_evidence(
            event=event,
            original_context=original_context,
            event_lookup=event_lookup
        )

        assessments.append(assessment)

        if valid_id:

            if assessment["usable"]:

                usable_evidence_ids.append(
                    event_id
                )

            else:

                unusable_evidence_ids.append(
                    event_id
                )

    summary = build_quality_summary(
        assessments
    )

    requires_correction = (
        summary["unusable_evidence_count"] > 0
        or invalid_record_count > 0
        or duplicate_count > 0
        or omitted_count > 0
        or not assessments
    )

    return {
        "success": True,
        "quality_version": QUALITY_VERSION,
        "case_id": original_context["case_id"],
        "alert_id": original_context["alert"]["alert_id"],
        "assessed_at": current_timestamp(),
        "summary": summary,
        "assessments": assessments,
        "usable_evidence_ids": usable_evidence_ids,
        "unusable_evidence_ids": unusable_evidence_ids,
        "duplicate_count": duplicate_count,
        "invalid_record_count": invalid_record_count,
        "omitted_count": omitted_count,
        "truncated": omitted_count > 0,
        "requires_correction": requires_correction,
        "assessment_method": "RULE_BASED",
        "assessment_scope": (
            "COMPLETENESS_VALIDITY_"
            "RELEVANCE_TRACEABILITY"
        ),
        "human_review_required": True,
        "response_execution_allowed": False
    }

def assess_investigation_state(
    state,
    event_lookup=None
):

    if not isinstance(state, dict):

        raise TypeError(
            "Investigation state must be a dictionary."
        )

    if state.get(
        "response_execution_allowed"
    ) is not False:

        raise ValueError(
            "Invalid response permission."
        )

    if state.get(
        "human_review_required"
    ) is not True:

        raise ValueError(
            "Human review is required."
        )

    original_context = deepcopy(
        state["original_context"]
    )

    if state["case_id"] != original_context["case_id"]:

        raise ValueError(
            "Case ID mismatch."
        )

    if state["alert_id"] != original_context["alert"]["alert_id"]:

        raise ValueError(
            "Alert ID mismatch."
        )

    trusted_scope = build_investigation_scope(
        original_context
    )

    if state["original_scope"] != trusted_scope:

        raise ValueError(
            "Original investigation scope mismatch."
        )

    evidence = state["evidence"]

    if not isinstance(evidence, dict):

        raise TypeError(
            "Invalid investigation evidence."
        )

    events = []

    for event_id, event in evidence.items():

        if not isinstance(event, dict):

            raise TypeError(
                "Invalid evidence record."
            )

        if event_id != event.get("event_uid"):

            raise ValueError(
                "Evidence identifier mismatch."
            )

        events.append(
            deepcopy(event)
        )

    return assess_investigation_evidence(
        events=events,
        original_context=original_context,
        event_lookup=event_lookup
    )