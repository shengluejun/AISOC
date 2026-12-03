
import json
import hashlib
from pathlib import Path

from storage.audit_store import write_audit_event
from telemetry.security_alert import SecurityAlert

ALERT_STORE_PATH = Path("data/alerts.json")

VALID_STATUSES = {
    "NEW",
    "TRIAGED",
    "INVESTIGATING",
    "CLOSED"
}

ALLOWED_TRANSITIONS = {
    "NEW": {"TRIAGED"},
    "TRIAGED": {"INVESTIGATING"},
    "INVESTIGATING": {"CLOSED"},
    "CLOSED": set()
}

def load_alerts():
    if not ALERT_STORE_PATH.exists():
        return []

    with ALERT_STORE_PATH.open("r", encoding="utf-8") as file:
        return json.load(file)

def write_alerts(alerts):
    ALERT_STORE_PATH.parent.mkdir(parents=True, exist_ok=True)

    temp_path = ALERT_STORE_PATH.with_suffix(".tmp")

    with temp_path.open("w", encoding="utf-8") as file:
        json.dump(alerts, file, indent=4)

    temp_path.replace(ALERT_STORE_PATH)

def alert_fingerprint(alert: SecurityAlert):
    identity = {
        "source": alert.source,
        "title": alert.title,
        "event_ids": sorted(set(alert.event_ids))
    }

    content = json.dumps(identity, sort_keys=True)

    return hashlib.sha256(
        content.encode("utf-8")
    ).hexdigest()

def merge_alert_evidence(existing, incoming):
    changed = False

    fields = [
        "event_ids",
        "related_ips",
        "related_users",
        "related_hosts"
    ]

    for field in fields:
        old_values = existing.get(field, [])
        new_values = getattr(incoming, field, [])

        merged = list(dict.fromkeys(old_values + new_values))

        if merged != old_values:
            existing[field] = merged
            changed = True

    return changed

def save_alert(alert: SecurityAlert):
    alerts = load_alerts()
    fingerprint = alert_fingerprint(alert)

    for existing in alerts:
        if existing.get("alert_id") == alert.alert_id:
            changed = merge_alert_evidence(existing, alert)

            if changed:
                write_alerts(alerts)

                write_audit_event(
                    "ALERT_EVIDENCE_UPDATED",
                    {
                        "alert_id": alert.alert_id,
                        "event_count": len(existing["event_ids"])
                    },
                    alert.alert_id
                )

            return {
                "created": False,
                "updated": changed,
                "alert": existing
            }

        if existing.get("fingerprint") == fingerprint:
            return {
                "created": False,
                "updated": False,
                "alert": existing
            }

    alert_data = alert.to_dict()
    alert_data["fingerprint"] = fingerprint

    alerts.append(alert_data)
    write_alerts(alerts)

    write_audit_event(
        "ALERT_CREATED",
        {
            "alert_id": alert.alert_id,
            "title": alert.title,
            "severity": alert.severity,
            "source": alert.source,
            "event_count": len(alert.event_ids)
        },
        alert.alert_id
    )

    return {
        "created": True,
        "updated": False,
        "alert": alert_data
    }

def get_alert(alert_id):
    for alert in load_alerts():
        if alert["alert_id"] == alert_id:
            return alert

    return None

def update_alert_status(
    alert_id,
    new_status,
    actor="system"
):
    if new_status not in VALID_STATUSES:
        raise ValueError("Invalid alert status")

    alerts = load_alerts()

    for alert in alerts:
        if alert["alert_id"] != alert_id:
            continue

        old_status = alert["status"]

        if new_status == old_status:
            return False

        allowed = ALLOWED_TRANSITIONS.get(
            old_status, set()
        )

        if new_status not in allowed:
            raise ValueError(
                f"Invalid transition: "
                f"{old_status} -> {new_status}"
            )

        if new_status == "CLOSED":
            raise PermissionError(
                "Closing alerts requires an authorised "
                "review workflow, not yet implemented."
            )

        alert["status"] = new_status
        write_alerts(alerts)

        write_audit_event(
            "ALERT_STATUS_CHANGED",
            {
                "alert_id": alert_id,
                "old_status": old_status,
                "new_status": new_status,
                "actor": actor
            },
            alert_id
        )

        return True

    return False