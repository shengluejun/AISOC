from copy import deepcopy
from datetime import datetime, timezone

from storage.event_store import get_event

from investigation.context_builder import (
    select_fields,
    ALLOWED_EVENT_FIELDS
)

from investigation.investigation_tool_registry import (
    parse_timestamp
)

from investigation.investigation_planner import (
    build_investigation_scope
)

from investigation.evidence_quality import (
    is_valid_identifier
)

CONFLICT_VERSION = "1.0"

MAX_CONFLICT_EVENTS = 400

MAX_REPORTED_CONFLICTS = 200

CONFLICT_RULES = {
    "DUPLICATE_ID_CONFLICT": {
        "severity": "HIGH",
        "blocking": True,
        "category": "INTEGRITY"
    },
    "SOURCE_RECORD_MISMATCH": {
        "severity": "HIGH",
        "blocking": True,
        "category": "INTEGRITY"
    },
    "IDENTIFIER_MISMATCH": {
        "severity": "HIGH",
        "blocking": True,
        "category": "INTEGRITY"
    },
    "TIMELINE_ORDER_ANOMALY": {
        "severity": "LOW",
        "blocking": False,
        "category": "TIMELINE"
    },
    "INVALID_EVIDENCE_TIMESTAMP": {
        "severity": "MEDIUM",
        "blocking": True,
        "category": "VALIDITY"
    },
    "SOURCE_RECORD_MISSING": {
        "severity": "HIGH",
        "blocking": True,
        "category": "TRACEABILITY"
    },
    "SOURCE_LOOKUP_FAILED": {
        "severity": "MEDIUM",
        "blocking": True,
        "category": "TRACEABILITY"
    },
    "INVALID_EVIDENCE_RECORD": {
        "severity": "HIGH",
        "blocking": True,
        "category": "VALIDITY"
    }
}

def current_timestamp():

    return datetime.now(
        timezone.utc
    ).isoformat()

def build_conflict(
    conflict_type,
    evidence_ids,
    description,
    conflicting_fields=None
):

    if conflict_type not in CONFLICT_RULES:
        raise ValueError(
            "Unsupported conflict type."
        )

    rule = CONFLICT_RULES[conflict_type]

    valid_ids = sorted({
        event_id
        for event_id in evidence_ids
        if is_valid_identifier(event_id)
    })

    return {
        "conflict_type": conflict_type,
        "category": rule["category"],
        "severity": rule["severity"],
        "blocking": rule["blocking"],
        "evidence_ids": valid_ids,
        "description": description,
        "conflicting_fields": sorted(
            set(conflicting_fields or [])
        ),
        "requires_correction": True
    }

def get_conflicting_fields(
    first_event,
    second_event
):

    first = select_fields(
        first_event,
        ALLOWED_EVENT_FIELDS
    )

    second = select_fields(
        second_event,
        ALLOWED_EVENT_FIELDS
    )

    fields = set(first) | set(second)

    missing = object()

    differences = []

    for field in fields:

        first_value = first.get(
            field,
            missing
        )

        second_value = second.get(
            field,
            missing
        )

        if field == "timestamp":

            first_time = parse_timestamp(
                first_value
            )

            second_time = parse_timestamp(
                second_value
            )

            if (
                first_time is not None
                and second_time is not None
            ):

                if first_time != second_time:

                    differences.append(field)

                continue

        if (
            type(first_value) is not type(second_value)
            or first_value != second_value
        ):

            differences.append(field)

    return sorted(differences)

def prepare_evidence(events):

    if not isinstance(events, list):
        raise TypeError(
            "Events must be a list."
        )

    prepared = []

    conflicts = []

    omitted_count = max(
        0,
        len(events) - MAX_CONFLICT_EVENTS
    )

    for event in events[:MAX_CONFLICT_EVENTS]:

        if not isinstance(event, dict):

            conflicts.append(
                build_conflict(
                    conflict_type="INVALID_EVIDENCE_RECORD",
                    evidence_ids=[],
                    description=(
                        "Evidence record is not "
                        "a dictionary."
                    )
                )
            )

            continue

        event_id = event.get("event_uid")

        if not is_valid_identifier(event_id):

            conflicts.append(
                build_conflict(
                    conflict_type="INVALID_EVIDENCE_RECORD",
                    evidence_ids=[],
                    description=(
                        "Evidence identifier is invalid."
                    ),
                    conflicting_fields=["event_uid"]
                )
            )

            continue

        try:

            selected_event = select_fields(
                event,
                ALLOWED_EVENT_FIELDS
            )

        except (TypeError, ValueError):

            conflicts.append(
                build_conflict(
                    conflict_type="INVALID_EVIDENCE_RECORD",
                    evidence_ids=[event_id],
                    description=(
                        "Evidence contains invalid data."
                    )
                )
            )

            continue

        prepared.append(selected_event)

    return {
        "events": prepared,
        "conflicts": conflicts,
        "omitted_count": omitted_count
    }

def detect_duplicate_id_conflicts(events):

    seen_events = {}

    conflicts = []

    identical_duplicate_count = 0

    conflicting_duplicate_count = 0

    for event in events:

        event_id = event["event_uid"]

        if event_id not in seen_events:

            seen_events[event_id] = deepcopy(
                event
            )

            continue

        original_event = seen_events[event_id]

        differences = get_conflicting_fields(
            original_event,
            event
        )

        if not differences:

            identical_duplicate_count += 1

            continue

        conflicting_duplicate_count += 1

        conflicts.append(
            build_conflict(
                conflict_type="DUPLICATE_ID_CONFLICT",
                evidence_ids=[event_id],
                description=(
                    "Multiple evidence records share "
                    "the same identifier but contain "
                    "different values."
                ),
                conflicting_fields=differences
            )
        )

    return {
        "conflicts": conflicts,
        "unique_evidence_count": len(seen_events),
        "identical_duplicate_count": (
            identical_duplicate_count
        ),
        "conflicting_duplicate_count": (
            conflicting_duplicate_count
        )
    }

def detect_source_conflicts(
    events,
    event_lookup=None
):

    if event_lookup is None:

        event_lookup = get_event

    if not callable(event_lookup):

        raise TypeError(
            "Event lookup must be callable."
        )

    conflicts = []

    source_cache = {}

    verified_ids = set()

    failed_ids = set()

    for event in events:

        event_id = event["event_uid"]

        if event_id not in source_cache:

            try:

                source_record = event_lookup(
                    event_id
                )

                if source_record is None:

                    source_cache[event_id] = (
                        "MISSING",
                        None
                    )

                elif not isinstance(
                    source_record,
                    dict
                ):

                    source_cache[event_id] = (
                        "FAILED",
                        None
                    )

                else:

                    source_cache[event_id] = (
                        "FOUND",
                        select_fields(
                            source_record,
                            ALLOWED_EVENT_FIELDS
                        )
                    )

            except Exception:

                source_cache[event_id] = (
                    "FAILED",
                    None
                )

        lookup_status, source_record = (
            source_cache[event_id]
        )

        if lookup_status == "FAILED":

            failed_ids.add(event_id)

            conflicts.append(
                build_conflict(
                    conflict_type="SOURCE_LOOKUP_FAILED",
                    evidence_ids=[event_id],
                    description=(
                        "Original evidence lookup failed."
                    )
                )
            )

            continue

        if lookup_status == "MISSING":

            failed_ids.add(event_id)

            conflicts.append(
                build_conflict(
                    conflict_type="SOURCE_RECORD_MISSING",
                    evidence_ids=[event_id],
                    description=(
                        "Original event record "
                        "could not be found."
                    )
                )
            )

            continue

        differences = get_conflicting_fields(
            event,
            source_record
        )

        if differences:

            failed_ids.add(event_id)

            conflicts.append(
                build_conflict(
                    conflict_type="SOURCE_RECORD_MISMATCH",
                    evidence_ids=[event_id],
                    description=(
                        "Investigation evidence differs "
                        "from its stored source record."
                    ),
                    conflicting_fields=differences
                )
            )

        else:

            verified_ids.add(event_id)

    verified_ids -= failed_ids

    return {
        "conflicts": conflicts,
        "source_lookup_count": len(source_cache),
        "verified_evidence_ids": sorted(
            verified_ids
        ),
        "failed_evidence_ids": sorted(
            failed_ids
        )
    }

def detect_timeline_conflicts(
    events,
    expect_chronological_order=False
):

    conflicts = []

    previous_event_id = None

    previous_timestamp = None

    valid_timestamp_count = 0

    invalid_timestamp_count = 0

    for event in events:

        event_id = event["event_uid"]

        timestamp = parse_timestamp(
            event.get("timestamp")
        )

        if timestamp is None:

            invalid_timestamp_count += 1

            conflicts.append(
                build_conflict(
                    conflict_type="INVALID_EVIDENCE_TIMESTAMP",
                    evidence_ids=[event_id],
                    description=(
                        "Evidence timestamp cannot "
                        "be parsed."
                    ),
                    conflicting_fields=["timestamp"]
                )
            )

            continue

        valid_timestamp_count += 1

        if (
            expect_chronological_order
            and previous_timestamp is not None
            and timestamp < previous_timestamp
        ):

            conflicts.append(
                build_conflict(
                    conflict_type="TIMELINE_ORDER_ANOMALY",
                    evidence_ids=[
                        previous_event_id,
                        event_id
                    ],
                    description=(
                        "Evidence is not arranged "
                        "in chronological order."
                    ),
                    conflicting_fields=["timestamp"]
                )
            )

        previous_event_id = event_id

        previous_timestamp = timestamp

    return {
        "conflicts": conflicts,
        "valid_timestamp_count": (
            valid_timestamp_count
        ),
        "invalid_timestamp_count": (
            invalid_timestamp_count
        ),
        "chronological_order_checked": (
            expect_chronological_order
        )
    }

def deduplicate_conflicts(conflicts):

    unique_conflicts = {}

    for conflict in conflicts:

        key = (
            conflict["conflict_type"],
            tuple(conflict["evidence_ids"]),
            tuple(conflict["conflicting_fields"])
        )

        if key not in unique_conflicts:

            unique_conflicts[key] = deepcopy(
                conflict
            )

    return list(
        unique_conflicts.values()
    )

def sort_conflicts(conflicts):

    severity_order = {
        "HIGH": 0,
        "MEDIUM": 1,
        "LOW": 2
    }

    return sorted(
        conflicts,
        key=lambda conflict: (
            not conflict["blocking"],
            severity_order[conflict["severity"]],
            conflict["conflict_type"],
            tuple(conflict["evidence_ids"])
        )
    )

def build_conflict_summary(conflicts):

    severity_counts = {
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0
    }

    category_counts = {}

    conflict_type_counts = {}

    affected_ids = set()

    blocking_ids = set()

    blocking_count = 0

    for conflict in conflicts:

        severity = conflict["severity"]

        category = conflict["category"]

        conflict_type = conflict["conflict_type"]

        severity_counts[severity] += 1

        category_counts[category] = (
            category_counts.get(category, 0)
            + 1
        )

        conflict_type_counts[conflict_type] = (
            conflict_type_counts.get(
                conflict_type,
                0
            )
            + 1
        )

        affected_ids.update(
            conflict["evidence_ids"]
        )

        if conflict["blocking"]:

            blocking_count += 1

            blocking_ids.update(
                conflict["evidence_ids"]
            )

    return {
        "total_conflict_count": len(conflicts),
        "blocking_conflict_count": blocking_count,
        "non_blocking_conflict_count": (
            len(conflicts) - blocking_count
        ),
        "severity_distribution": severity_counts,
        "category_distribution": category_counts,
        "conflict_type_distribution": (
            conflict_type_counts
        ),
        "affected_evidence_ids": sorted(
            affected_ids
        ),
        "blocking_evidence_ids": sorted(
            blocking_ids
        ),
        "affected_evidence_count": len(
            affected_ids
        )
    }

def determine_conflict_status(
    summary,
    assessment_complete
):

    if summary["blocking_conflict_count"] > 0:

        return "BLOCKING_CONFLICTS"

    if not assessment_complete:

        return "INCOMPLETE"

    if summary["total_conflict_count"] > 0:

        return "WARNINGS"

    return "NO_CONFLICTS"

def detect_evidence_conflicts(
    events,
    event_lookup=None,
    expect_chronological_order=False,
    additional_conflicts=None
):

    if type(expect_chronological_order) is not bool:

        raise TypeError(
            "Chronological order flag must be boolean."
        )

    prepared = prepare_evidence(events)

    valid_events = prepared["events"]

    conflicts = list(
        prepared["conflicts"]
    )

    duplicate_result = (
        detect_duplicate_id_conflicts(
            valid_events
        )
    )

    source_result = detect_source_conflicts(
        valid_events,
        event_lookup
    )

    timeline_result = detect_timeline_conflicts(
        valid_events,
        expect_chronological_order
    )

    conflicts.extend(
        duplicate_result["conflicts"]
    )

    conflicts.extend(
        source_result["conflicts"]
    )

    conflicts.extend(
        timeline_result["conflicts"]
    )

    if additional_conflicts is not None:

        conflicts.extend(
            deepcopy(additional_conflicts)
        )

    conflicts = deduplicate_conflicts(
        conflicts
    )

    conflicts = sort_conflicts(
        conflicts
    )

    summary = build_conflict_summary(
        conflicts
    )

    omitted_conflict_count = max(
        0,
        len(conflicts) - MAX_REPORTED_CONFLICTS
    )

    reported_conflicts = conflicts[
        :MAX_REPORTED_CONFLICTS
    ]

    lookup_failed = (
        summary["conflict_type_distribution"].get(
            "SOURCE_LOOKUP_FAILED",
            0
        ) > 0
    )

    assessment_complete = (
        bool(valid_events)
        and prepared["omitted_count"] == 0
        and not lookup_failed
    )

    status = determine_conflict_status(
        summary,
        assessment_complete
    )

    all_ids = {
        event["event_uid"]
        for event in valid_events
    }

    blocked_ids = set(
        summary["blocking_evidence_ids"]
    )

    conflict_free_ids = (
        all_ids - blocked_ids
    )

    return {
        "success": True,
        "conflict_version": CONFLICT_VERSION,
        "assessed_at": current_timestamp(),
        "status": status,
        "assessment_complete": assessment_complete,
        "summary": summary,
        "conflicts": reported_conflicts,
        "input_event_count": len(events),
        "assessed_event_count": len(valid_events),
        "unique_evidence_count": duplicate_result[
            "unique_evidence_count"
        ],
        "identical_duplicate_count": duplicate_result[
            "identical_duplicate_count"
        ],
        "conflicting_duplicate_count": duplicate_result[
            "conflicting_duplicate_count"
        ],
        "source_lookup_count": source_result[
            "source_lookup_count"
        ],
        "source_verified_evidence_ids": source_result[
            "verified_evidence_ids"
        ],
        "source_failed_evidence_ids": source_result[
            "failed_evidence_ids"
        ],
        "conflict_free_evidence_ids": sorted(
            conflict_free_ids
        ),
        "blocking_evidence_ids": sorted(
            blocked_ids
        ),
        "omitted_event_count": prepared[
            "omitted_count"
        ],
        "omitted_conflict_count": (
            omitted_conflict_count
        ),
        "truncated": (
            prepared["omitted_count"] > 0
            or omitted_conflict_count > 0
        ),
        "requires_correction": (
            bool(conflicts)
            or not assessment_complete
        ),
        "chronological_order_checked": (
            expect_chronological_order
        ),
        "assessment_method": "RULE_BASED",
        "human_review_required": True,
        "response_execution_allowed": False
    }

def detect_investigation_conflicts(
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

    original_context = state["original_context"]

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

    events = deepcopy(
        original_context["evidence"].get(
            "events",
            []
        )
    )

    additional_conflicts = []

    for event_id, event in evidence.items():

        if not isinstance(event, dict):

            additional_conflicts.append(
                build_conflict(
                    conflict_type="INVALID_EVIDENCE_RECORD",
                    evidence_ids=[event_id],
                    description=(
                        "Investigation evidence "
                        "record is invalid."
                    )
                )
            )

            continue

        actual_id = event.get("event_uid")

        if event_id != actual_id:

            additional_conflicts.append(
                build_conflict(
                    conflict_type="IDENTIFIER_MISMATCH",
                    evidence_ids=[
                        event_id,
                        actual_id
                    ],
                    description=(
                        "Evidence dictionary key "
                        "does not match Event UID."
                    ),
                    conflicting_fields=["event_uid"]
                )
            )

            continue

        events.append(
            deepcopy(event)
        )

    result = detect_evidence_conflicts(
        events=events,
        event_lookup=event_lookup,
        expect_chronological_order=False,
        additional_conflicts=additional_conflicts
    )

    return {
        **result,
        "case_id": state["case_id"],
        "alert_id": state["alert_id"]
    }