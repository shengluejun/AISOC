from datetime import datetime, timezone

from storage.alert_manager import get_alert
from storage.event_store import get_event

from storage.case_manager import (
    create_case,
    add_evidence,
    add_finding,
    add_recommendation,
    update_case_status
)

from storage.audit_store import write_audit_event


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

    except ValueError:
        return None

def collect_alert_events(alert):
    events = []
    missing_ids = []
    seen = set()

    for event_uid in alert.get("event_ids", []):
        if event_uid in seen:
            continue

        seen.add(event_uid)

        event = get_event(event_uid)

        if event is None:
            missing_ids.append(event_uid)
        else:
            events.append(event)

    events.sort(
        key=lambda event:(
            parse_timestamp(event.get("timestamp"))
            or datetime.max.replace(tzinfo=timezone.utc)
        )
    )

    return events, missing_ids

def build_timeline(events):
    timeline = []

    for event in events:
        timeline.append({
            "timestamp": event.get("timestamp"),
            "event_uid": event.get("event_uid"),
            "source": event.get("source"),
            "event_type": event.get("event_type"),
            "host": event.get("host"),
            "src_ip": event.get("src_ip"),
            "dst_ip": event.get("dst_ip"),
            "user": event.get("user"),
            "message": event.get("message")
        })

    return timeline

def build_summary(alert, events):
    ips = set(alert.get("related_ips") or [])
    users = set(alert.get("related_users") or [])
    hosts = set(alert.get("related_hosts") or [])
    event_types = set()

    for event in events:
        if event.get("src_ip"):
            ips.add(event["src_ip"])

        if event.get("dst_ip"):
            ips.add(event["dst_ip"])

        if event.get("user"):
            users.add(event["user"])

        if event.get("host"):
            hosts.add(event["host"])

        if event.get("event_type"):
            event_types.add(event["event_type"])

    return {
        "alert_id": alert["alert_id"],
        "title": alert.get("title"),
        "severity": alert.get("severity"),
        "event_count": len(events),
        "related_ips": sorted(ips),
        "related_users": sorted(users),
        "related_hosts": sorted(hosts),
        "event_types": sorted(event_types)
    }

def run_alert_investigation(alert_id, use_ai=True):
    if not isinstance(alert_id, str) or not alert_id.strip():
        return {
            "success": False,
            "error": "A valid Alert ID is required."
        }

    alert = get_alert(alert_id)

    if alert is None:
        return {
            "success": False,
            "error": f"Alert not found: {alert_id}"
        }

    events, missing_ids = collect_alert_events(alert)

    if not events:
        return {
            "success": False,
            "error": "No stored evidence found for this alert.",
            "missing_event_ids": missing_ids
        }

    summary = build_summary(alert, events)
    timeline = build_timeline(events)

    case = create_case(
        title=f"Investigation: {alert.get('title', alert_id)}",
        source="aisoc_alert",
        target=alert_id
    )

    case_id = case["case_id"]

    write_audit_event(
        "ALERT_INVESTIGATION_STARTED",
        {
            "alert_id": alert_id,
            "event_count": len(events)
        },
        case_id
    )

    update_case_status(case, "INVESTIGATING")

    add_evidence(
        case,
        {
            "type": "source_alert",
            "data": alert
        }
    )

    add_evidence(
        case,
        {
            "type": "related_security_events",
            "data": events
        }
    )

    add_evidence(
        case,
        {
            "type": "event_timeline",
            "data": timeline
        }
    )

    add_evidence(
        case,
        {
            "type": "investigation_summary",
            "data": summary
        }
    )

    add_finding(
        case,
        {
            "source": "Alert Investigation",
            "text": (
                f"Alert {alert_id} is associated with "
                f"{len(events)} stored security events."
            )
        }
    )

    if missing_ids:
        add_finding(
            case,
            {
                "source": "Evidence Validation",
                "text": (
                    f"{len(missing_ids)} referenced events "
                    "could not be retrieved."
                )
            }
        )

        add_evidence(
            case,
            {
                "type": "missing_event_references",
                "data": missing_ids
            }
        )

    if summary["related_ips"]:
        add_finding(
            case,
            {
                "source": "Entity Extraction",
                "text": (
                    "Related IP addresses: "
                    + ", ".join(summary["related_ips"])
                )
            }
        )

    if summary["related_users"]:
        add_finding(
            case,
            {
                "source": "Entity Extraction",
                "text": (
                    "Related user accounts: "
                    + ", ".join(summary["related_users"])
                )
            }
        )

    add_recommendation(
        case,
        {
            "source": "Alert Investigation",
            "text": (
                "Review the event timeline and validate "
                "the alert against the original telemetry."
            )
        }
    )

    add_recommendation(
        case,
        {
            "source": "Alert Investigation",
            "text": (
                "Confirm the affected assets and accounts "
                "before proposing any response action."
            )
        }
    )

    if use_ai:
        add_finding(
            case,
            {
                "source": "system",
                "text": (
                    "AI specialist analysis is not connected "
                    "to this alert-based workflow yet."
                )
            }
        )

    update_case_status(case, "OPEN")

    write_audit_event(
        "ALERT_INVESTIGATION_COMPLETED",
        {
            "alert_id": alert_id,
            "event_count": len(events),
            "missing_event_count": len(missing_ids),
            "findings": len(case["findings"]),
            "recommendations": len(case["recommendations"]),
            "ai_analysis_performed": False
        },
        case_id
    )

    return {
        "success": True,
        "alert_id": alert_id,
        "case_id": case_id,
        "case": case,
        "summary": summary,
        "timeline": timeline,
        "missing_event_ids": missing_ids,
        "ai_analysis_performed": False
    }
