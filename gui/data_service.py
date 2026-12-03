import re
from datetime import datetime, timezone

from storage import alert_manager, event_store
from investigation.data_protection import redact_text

from gui.analytics import parse_timestamp
from gui.cancellation import check_cancelled
from gui.config import SEVERITY_COLORS
from gui.read_store import READ_ERRORS, collect_warnings, read_collection, warn

EVENT_FIELDS = (
    "event_uid", "timestamp", "source", "event_type", "severity",
    "host", "src_ip", "dst_ip", "user", "process_name"
)
ALERT_FIELDS = ("alert_id", "timestamp", "title", "source", "severity", "status")
ACTIVE_ALERT_STATUSES = {"NEW", "TRIAGED", "INVESTIGATING"}
MIN_TIMESTAMP = datetime.min.replace(tzinfo=timezone.utc)
IDENTIFIER = re.compile(r"[A-Za-z0-9_-]{1,128}")
SECRET = re.compile(
    r"(?i)(\b(?:pass(?:word|wd)?|secret|token|(?:[\w-]*[-_])?api[-_ ]?key|"
    r"(?:[\w-]*[-_])?signing[-_ ]?key|authorization|(?:[\w-]*[-_])?signature)"
    r"""["']?\s*[:=]\s*|\b(?:bearer|basic)\s+)"""
    r"""(?:bearer\s+|basic\s+)?(?:"(?:\\.|[^"\\])*"?|'(?:\\.|[^'\\])*'?|[^\s,;}]+)"""
)
PRIVATE_KEY = re.compile(r"-----BEGIN [^-]*PRIVATE KEY-----.*", re.I)
SEVERITY_SCORES = ("INFO", "LOW", "LOW", "MEDIUM", "MEDIUM", "HIGH", "HIGH", "HIGH", "CRITICAL", "CRITICAL")


def valid_identifier(value):
    return isinstance(value, str) and IDENTIFIER.fullmatch(value) is not None


def sanitize_display_value(value):
    if not isinstance(value, (str, int, float, bool)):
        return ""
    value = str(value)[:8192]
    if not value.isprintable():
        value = "".join(char if char.isprintable() else " " for char in value)
    if "PRIVATE KEY" in value.upper():
        value = PRIVATE_KEY.sub("[REDACTED]", value)
    if any(separator in value for separator in (":", "=", " ")):
        value = SECRET.sub(r"\1[REDACTED]", value)
    if any(prefix in value for prefix in ("sk-", "eyJ", "AKIA", "ASIA")):
        value, _ = redact_text(value)
    return value[:1000]


def valid_reference(value):
    # Event and alert references are data keys, never file path components.
    return (
        isinstance(value, str) and 0 < len(value) <= 1000 and bool(value.strip())
        and value.isprintable() and sanitize_display_value(value) == value
    )


def project_fields(record, fields):
    return {field: sanitize_display_value(record.get(field)) for field in fields}


def timestamp_key(record, field="timestamp"):
    value = record.get(field)
    timestamp = parse_timestamp(value)
    if timestamp is None and value:
        warn("Invalid timestamps placed outside the chronological sequence")
    return timestamp or MIN_TIMESTAMP


def normalize_severity(value):
    if type(value) is int:
        return SEVERITY_SCORES[value - 1] if 1 <= value <= len(SEVERITY_SCORES) else "UNKNOWN"
    if isinstance(value, str):
        severity = value.upper()
        if severity == "INFORMATIONAL":
            return "INFO"
        if severity in SEVERITY_COLORS:
            return severity
    return "UNKNOWN"


def get_security_events(*, required=False):
    records = read_collection(event_store.EVENT_STORE_PATH, "Events", required=required)
    events = []
    seen = set()
    for record in records:
        check_cancelled()
        identifier = record.get("event_uid")
        if not valid_reference(identifier) or identifier in seen:
            warn("Events: invalid or duplicate identifiers omitted")
            continue
        seen.add(identifier)
        event = project_fields(record, EVENT_FIELDS)
        event["severity"] = normalize_severity(record.get("severity"))
        events.append(event)
    return sorted(events, key=timestamp_key, reverse=True)


def get_security_alerts():
    records = read_collection(alert_manager.ALERT_STORE_PATH, "Alerts")
    alerts = []
    seen = set()
    for record in records:
        check_cancelled()
        identifier = record.get("alert_id")
        if not valid_reference(identifier) or identifier in seen:
            warn("Alerts: invalid or duplicate identifiers omitted")
            continue
        seen.add(identifier)
        alert = project_fields(record, ALERT_FIELDS)
        alert["severity"] = normalize_severity(record.get("severity"))
        event_ids = record.get("event_ids", [])
        if not isinstance(event_ids, list):
            warn("Alerts: invalid evidence references")
            event_ids = []
        ids = {}
        for uid in event_ids:
            check_cancelled()
            if valid_reference(uid):
                ids[uid] = None
            else:
                warn("Alerts: invalid evidence references")
        ids = list(ids)
        alert.update(event_ids=ids, event_count=len(ids))
        alerts.append(alert)
    return sorted(alerts, key=timestamp_key, reverse=True)


def index_events(events):
    return {event["event_uid"]: event for event in events}


def get_related_events(alert, events):
    indexed = events if isinstance(events, dict) else index_events(events)
    matches = []
    for uid in dict.fromkeys(alert.get("event_ids", [])):
        check_cancelled()
        if uid in indexed:
            matches.append(indexed[uid])
    return sorted(matches, key=timestamp_key, reverse=True)


def build_severity_distribution(records):
    distribution = {}
    for record in records:
        severity = (record.get("severity") or "UNKNOWN").upper()
        distribution[severity] = distribution.get(severity, 0) + 1
    return distribution


def build_overview_metrics(events, alerts):
    return {
        "events": len(events),
        "alerts": sum(alert.get("status") in ACTIVE_ALERT_STATUSES for alert in alerts)
    }


def load_event_index():
    with collect_warnings() as warnings:
        try:
            events = index_events(get_security_events(required=True))
        except READ_ERRORS:
            events = {}
            warnings.add("Events unavailable; evidence could not be checked")
    for warning in warnings:
        warn(warning)
    return events, not warnings


def load_alert_snapshot():
    return get_security_alerts(), load_event_index()
