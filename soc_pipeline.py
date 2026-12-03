
import hashlib
from pathlib import Path

from telemetry.security_event import SecurityEvent
from telemetry.security_alert import SecurityAlert

from telemetry.adapters.windows_event import (
    load_windows_events
)
from telemetry.adapters.suricata import (
    load_suricata_events
)

from detection.pipeline import process_events
from storage.alert_manager import save_alert, get_alert
from storage.event_store import get_event, load_events
from storage.audit_store import write_audit_event

from investigation.alert_investigation import (
    run_alert_investigation
)


SUPPORTED_SOURCES = {
    "windows",
    "sysmon",
    "suricata",
    "normalized"
}


def load_source_events(source, file_path=None, events=None):

    if source not in SUPPORTED_SOURCES:
        raise ValueError(
            f"Unsupported telemetry source: {source}"
        )

    if source == "normalized":
        if events is None:
            raise ValueError(
                "Normalized source requires events."
            )

        if not isinstance(events, (list, tuple)):
            raise TypeError(
                "Events must be a list or tuple."
            )

        for event in events:
            if not isinstance(event, SecurityEvent):
                raise TypeError(
                    "Expected SecurityEvent objects."
                )

        return list(events)

    if file_path is None:
        raise ValueError(
            f"{source} requires a file path."
        )

    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError(str(path))

    if source in {"windows", "sysmon"}:
        loaded = load_windows_events(path)

        expected_source = {
            "windows": "windows_security",
            "sysmon": "windows_sysmon"
        }[source]

        return [
            event for event in loaded
            if event.source == expected_source
        ]

    if source == "suricata":
        return load_suricata_events(path)

    raise ValueError("Unsupported source.")


def build_network_alert(event, stored_event_uid=None):

    if event.event_type != "network_alert":
        return None

    event_uid = (
        stored_event_uid
        if stored_event_uid is not None
        else event.event_uid
    )

    raw_event = event.raw_event or {}
    raw_alert = raw_event.get("alert", {})

    if not isinstance(raw_alert, dict):
        raw_alert = {}

    signature = (
        raw_alert.get("signature")
        or "Suricata Network Alert"
    )

    identity = event.fingerprint()

    digest = hashlib.sha256(
        f"suricata-alert:{identity}".encode("utf-8")
    ).hexdigest()[:16]

    related_ips = sorted({
        ip
        for ip in [event.src_ip, event.dst_ip]
        if ip
    })

    return SecurityAlert(
        alert_id=f"AISOC-NET-{digest}",
        title=signature,
        severity=event.severity or "MEDIUM",
        source="suricata",
        timestamp=event.timestamp,
        description=(
            f"Suricata detected: {signature}"
        ),
        related_ips=related_ips,
        related_hosts=(
            [event.host] if event.host else []
        ),
        event_ids=[event_uid],
        raw_alert={
            "signature_id": raw_alert.get(
                "signature_id"
            ),
            "category": raw_alert.get("category"),
            "action": raw_alert.get("action"),
            "sensor": event.host
        }
    )


def build_stored_event_index():

    stored_by_fingerprint = {}

    for stored_event in load_events():

        fingerprint = stored_event.get(
            "fingerprint"
        )

        event_uid = stored_event.get(
            "event_uid"
        )

        if fingerprint and event_uid:
            stored_by_fingerprint.setdefault(
                fingerprint,
                event_uid
            )

    return stored_by_fingerprint


def save_network_alerts(events, stored_event_index=None):

    created = []
    updated = 0
    duplicates = 0

    if stored_event_index is None:
        stored_event_index = build_stored_event_index()

    for event in events:

        if event.event_type != "network_alert":
            continue

        fingerprint = event.fingerprint()

        stored_uid = stored_event_index.get(
            fingerprint
        )

        if stored_uid is None:
            raise ValueError(
                "Network alert evidence was not "
                f"found in Event Store: {fingerprint}"
            )

        if get_event(stored_uid) is None:
            raise ValueError(
                "Stored event UID could not "
                f"be retrieved: {stored_uid}"
            )

        alert = build_network_alert(
            event,
            stored_event_uid=stored_uid
        )

        if alert is None:
            continue

        result = save_alert(alert)

        if result["created"]:
            created.append(result["alert"])

        elif result["updated"]:
            updated += 1

        else:
            duplicates += 1

    return {
        "created_alerts": created,
        "updated_alerts": updated,
        "duplicate_alerts": duplicates
    }


def ingest_telemetry(
    source,
    file_path=None,
    events=None
):

    normalized_events = load_source_events(
        source=source,
        file_path=file_path,
        events=events
    )

    pipeline_result = process_events(
        normalized_events
    )

    if not pipeline_result.get("success"):
        return {
            "success": False,
            "source": source,
            "error": "Detection pipeline failed.",
            "pipeline_result": pipeline_result
        }

    network_events = [
        event
        for event in normalized_events
        if event.event_type == "network_alert"
    ]

    network_result = {
        "created_alerts": [],
        "updated_alerts": 0,
        "duplicate_alerts": 0
    }

    if network_events:

        stored_event_index = (
            build_stored_event_index()
        )

        try:
            network_result = save_network_alerts(
                network_events,
                stored_event_index
            )

        except ValueError as error:

            write_audit_event(
                "SOC_NETWORK_EVIDENCE_ERROR",
                {
                    "source": source,
                    "error": str(error)
                }
            )

            return {
                "success": False,
                "source": source,
                "error": str(error),
                "pipeline_result": pipeline_result
            }

    created_alerts = (
        pipeline_result.get(
            "created_alerts", []
        )
        + network_result["created_alerts"]
    )

    result = {
        "success": True,
        "source": source,
        "processed_events": len(
            normalized_events
        ),
        "saved_events": pipeline_result.get(
            "saved_events", 0
        ),
        "created_alerts": created_alerts,
        "updated_alerts": (
            pipeline_result.get(
                "updated_alerts", 0
            )
            + network_result["updated_alerts"]
        ),
        "duplicate_alerts": (
            pipeline_result.get(
                "duplicate_alerts", 0
            )
            + network_result["duplicate_alerts"]
        )
    }

    write_audit_event(
        "SOC_TELEMETRY_INGESTED",
        {
            "source": source,
            "processed_events": result[
                "processed_events"
            ],
            "saved_events": result[
                "saved_events"
            ],
            "created_alert_count": len(
                created_alerts
            )
        }
    )

    return result


def investigate_soc_alert(
    alert_id,
    use_ai=False
):

    alert = get_alert(alert_id)

    if alert is None:
        return {
            "success": False,
            "error": "Alert not found."
        }

    if not alert.get("event_ids"):
        return {
            "success": False,
            "error": (
                "Alert has no event references."
            )
        }

    missing_events = [
        event_uid
        for event_uid in alert["event_ids"]
        if get_event(event_uid) is None
    ]

    if missing_events:
        return {
            "success": False,
            "error": (
                "Alert references missing evidence."
            ),
            "missing_event_ids": missing_events
        }

    return run_alert_investigation(
        alert_id,
        use_ai=use_ai
    )
