import json
import hashlib
from datetime import datetime, timezone
from pathlib import Path

from telemetry.security_event import SecurityEvent


SUPPORTED_TYPES = {"alert", "flow", "dns"}

def normalize_timestamp(value):

    if not isinstance(value, str):
        return None

    try:
        timestamp = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )

        if timestamp.tzinfo is None:
            return None

        return timestamp.astimezone(timezone.utc).isoformat()

    except ValueError:
        return None

def to_int(value):

    if value is None:
        return None

    try:
        return int(value)

    except (TypeError, ValueError):
        return None

def map_severity(value):

    severity = to_int(value)

    if severity == 1:
        return "CRITICAL"

    if severity == 2:
        return "HIGH"

    if severity == 3:
        return "MEDIUM"

    if severity is not None:
        return "LOW"

    return None

def build_source_id(record, sensor_id):

    identity ={
        "sensor_id": sensor_id,
        "record": record
    }

    encoded = json.dumps(identity, sort_keys=True, default=str).encode("utf-8")

    return hashlib.sha256(encoded).hexdigest()

def normalize_suricata_event(record, sensor_id="suricata-lab"):

    if not isinstance(record, dict):
        return None

    eve_type = record.get("event_type")

    if eve_type not in SUPPORTED_TYPES:
        return None

    timestamp = normalize_timestamp(
        record.get("timestamp")
    )

    if timestamp is None:
        return None

    alert_data = record.get("alert") or {}
    dns_data = record.get("dns") or {}

    if not isinstance(alert_data, dict):
        alert_data = {}

    if not isinstance(dns_data, dict):
        dns_data = {}

    event_types = {
        "alert": "network_alert",
        "flow": "network_flow",
        "dns": "dns_query"
    }

    if eve_type == "alert":
        message = alert_data.get("signature")

    elif eve_type == "dns":
        message = (
            dns_data.get("rrname")
            or dns_data.get("type")
            or "DNS event"
        )

    else:
        message = "Network flow observed"

    return SecurityEvent(
        timestamp=timestamp,
        source="suricata",
        event_type=event_types[eve_type],
        host=sensor_id,
        src_ip=record.get("src_ip"),
        dst_ip=record.get("dest_ip"),
        src_port=to_int(record.get("src_port")),
        dst_port=to_int(record.get("dest_port")),
        protocol=record.get("proto"),
        severity=map_severity(
            alert_data.get("severity")
        ) if eve_type == "alert" else None,
        message=message,
        event_id=to_int(
            alert_data.get("signature_id")
        ) if eve_type == "alert" else None,
        event_id_source=build_source_id(
            record, sensor_id
        ),
        raw_event=record
    )

def load_suricata_events(
    file_path,
    sensor_id="suricata-lab"
):

    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError(file_path)

    events = []

    with path.open("r", encoding="utf-8-sig") as file:

        for line_number, line in enumerate(file, start=1):

            if not line.strip():
                continue

            try:
                record = json.loads(line)

            except json.JSONDecodeError as error:
                raise ValueError(
                    f"Invalid EVE JSON at line {line_number}"
                ) from error

            normalized = normalize_suricata_event(
                record,
                sensor_id=sensor_id
            )

            if normalized is not None:
                events.append(normalized)

    return events