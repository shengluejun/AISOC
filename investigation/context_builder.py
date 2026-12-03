
from storage.alert_manager import get_alert
from storage.event_store import get_event


CONTEXT_VERSION = "1.0"

MAX_EVENTS = 50
MAX_HISTORICAL_CASES = 10
MAX_TEXT_LENGTH = 2000
MAX_COLLECTION_ITEMS = 100
MAX_NESTING_DEPTH = 5

ALLOWED_EVENT_FIELDS = (
    "event_uid",
    "timestamp",
    "source",
    "event_type",
    "host",
    "src_ip",
    "dst_ip",
    "user",
    "severity",
    "message",
    "process_id",
    "process_name"
)



def sanitise_text(value):

    if not isinstance(value, str):
        return value

    return value[:MAX_TEXT_LENGTH]


def sanitise_value(value, depth=0):

    if depth > MAX_NESTING_DEPTH:
        raise ValueError(
            "Context nesting limit exceeded."
        )

    if isinstance(value, str):

        return sanitise_text(value)

    if value is None:

        return None

    if type(value) in (bool, int, float):

        return value

    if isinstance(value, (list, tuple)):

        return [
            sanitise_value(item, depth + 1)
            for item in value[:MAX_COLLECTION_ITEMS]
        ]

    if isinstance(value, dict):

        if len(value) > MAX_COLLECTION_ITEMS:

            raise ValueError(
                "Context dictionary exceeds item limit."
            )

        result = {}

        for key, item in value.items():

            if not isinstance(key, str):

                raise TypeError(
                    "Context keys must be strings."
                )

            if len(key) > MAX_TEXT_LENGTH:

                raise ValueError(
                    "Context key exceeds length limit."
                )

            result[key] = sanitise_value(
                item,
                depth + 1
            )

        return result

    raise TypeError(
        "Unsupported context value type."
    )


def select_fields(record, allowed_fields):

    return {
        field: sanitise_value(record[field])
        for field in allowed_fields
        if field in record
    }



def build_event_context(event_ids):
    events = []
    missing_ids = []
    seen_ids = set()
    omitted_count = 0

    for event_id in event_ids:

        if event_id in seen_ids:
            continue

        seen_ids.add(event_id)

        event = get_event(event_id)

        if event is None:
            missing_ids.append(event_id)
            continue

        if len(events) >= MAX_EVENTS:
            omitted_count += 1
            continue

        events.append(
            select_fields(
                event,
                ALLOWED_EVENT_FIELDS
            )
        )

    return {
        "events": events,
        "event_count": len(events),
        "missing_event_ids": missing_ids,
        "omitted_event_count": omitted_count,
        "truncated": omitted_count > 0
    }


def build_alert_context(alert):
    allowed_fields = (
        "alert_id",
        "title",
        "severity",
        "source",
        "timestamp",
        "description",
        "status",
        "related_ips",
        "related_users",
        "related_hosts"
    )

    return select_fields(
        alert,
        allowed_fields
    )


def build_historical_context(correlations):
    allowed_fields = (
        "case_id",
        "alert_id",
        "title",
        "severity",
        "created_at",
        "correlation_score",
        "correlation_level",
        "correlation_reasons",
        "evidence_ids"
    )

    return [
        select_fields(
            correlation,
            allowed_fields
        )
        for correlation in
        correlations[:MAX_HISTORICAL_CASES]
    ]


def build_investigation_context(result):

    if not isinstance(result, dict):
        raise TypeError(
            "Investigation result must be a dictionary."
        )

    if not result.get("success"):
        raise ValueError(
            "Cannot build context from failed investigation."
        )

    alert_id = result.get("alert_id")
    case_id = result.get("case_id")

    if not alert_id or not case_id:
        raise ValueError(
            "Alert ID and Case ID are required."
        )

    alert = get_alert(alert_id)

    if alert is None:
        raise ValueError("Alert not found.")

    event_context = build_event_context(
        alert.get("event_ids", [])
    )

    historical_available = (
        result.get("s2_success") is True
    )

    correlations = (
        result.get("historical_correlations", [])
        if historical_available
        else []
    )

    historical_context = build_historical_context(
        correlations
    )

    return {
        "context_version": CONTEXT_VERSION,

        "case_id": case_id,

        "alert": build_alert_context(alert),

        "evidence": event_context,

        "history": {
            "available": historical_available,

            "related_cases": historical_context,

            "total_related_cases": len(
                correlations
            ),

            "truncated": (
                len(correlations)
                > MAX_HISTORICAL_CASES
            )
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
