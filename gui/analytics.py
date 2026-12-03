from datetime import datetime, timezone, timedelta
from collections import Counter

from gui.cancellation import check_cancelled


def parse_timestamp(value):
    if not isinstance(value, str):
        return None

    try:
        timestamp = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )

        if timestamp.tzinfo is None:
            return None

        return timestamp.astimezone(timezone.utc)

    except (ValueError, OverflowError):
        return None


def build_event_trend(events, days=7):
    if type(days) is not int or not 1 <= days <= 90:
        raise ValueError("Invalid trend period")

    today = datetime.now(timezone.utc).date()
    start = today - timedelta(days=days - 1)

    distribution = {
        start + timedelta(days=index): 0
        for index in range(days)
    }

    for event in events:
        check_cancelled()
        timestamp = parse_timestamp(event.get("timestamp"))

        if timestamp is None:
            continue

        day = timestamp.date()

        if day in distribution:
            distribution[day] += 1

    return [
        (
            int(datetime.combine(
                day,
                datetime.min.time(),
                tzinfo=timezone.utc
            ).timestamp() * 1000),
            count
        )
        for day, count in distribution.items()
    ]


def build_execution_statistics(records):
    event_types = Counter(
        record.get("event_type")
        for record in records
    )

    finished = [
        record for record in records
        if record.get("event_type")
        == "S6_TOOL_EXECUTION_FINISHED"
    ]

    final_states = {"COMPLETED", "DENIED", "FAILED", "TIMEOUT", "AUDIT_FAILED", "NOT_FOUND"}
    status_counts = Counter(
        record["status"] if record.get("status") in final_states else "UNKNOWN"
        for record in finished
    )

    return {
        "authorization_allowed": event_types[
            "S6_AUTHORIZATION_ALLOWED"
        ],
        "authorization_denied": event_types[
            "S6_AUTHORIZATION_DENIED"
        ],
        "requests_prepared": event_types[
            "S6_REQUEST_PREPARED"
        ],
        "requests_consumed": event_types[
            "S6_REQUEST_CONSUMED"
        ],
        "execution_started": event_types[
            "S6_TOOL_EXECUTION_STARTED"
        ],
        "execution_finished": len(finished),
        "execution_status": dict(status_counts)
    }