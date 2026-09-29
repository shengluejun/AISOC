from datetime import datetime, timezone

def normalise_timestamp(value):

    if not value:

        return datetime.now(timezone.utc).isoformat()

    if isinstance(value, datetime):

        return value.astimezone(timezone.utc).isoformat()

    return str(value)

def severity_to_number(severity):

    if isinstance(severity, int):

        return severity

    if not isinstance(severity, str):

        return 0

    severity=severity.lower()

    mapping = {
        "informational": 1,
        "low": 3,
        "medium": 5,
        "high": 7,
        "critical": 10
    }

    return mapping.get(severity, 0)