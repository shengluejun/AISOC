from datetime import datetime, timezone
from pathlib import Path
import xml.etree.ElementTree as ET
from telemetry.security_event import SecurityEvent

EVENT_TYPES = {
    ("security", 4624): "authentication_success",
    ("security", 4625): "authentication_failure",
    ("security", 4688): "process_creation",
    ("sysmon", 1): "process_creation",
    ("sysmon", 3): "network_connection"
}

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

def get_text(element, path):
    result = element.find(path, NS)
    return result.text if result is not None else None

def parse_event_data(event):
    data = {}

    for item in event.findall(".//e:EventData/e:Data", NS):
        name = item.get("Name")

        if name: 
            data[name] = item.text

    return data

def normalise_timestamp(value):
    if not value:
        return None

    try:
        timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))

        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)

        return timestamp.astimezone(timezone.utc).isoformat()

    except ValueError:
        return None

def to_int(value):
    if value is None:
        return None

    try:
        return int(str(value),0)
    except(ValueError, TypeError):
        return None

def normalize_ip(value):
    if not value or value in ("-","::","0.0.0.0"):
        return None

    return value

def parse_windows_event(event):

    provider = get_text(event, "./e:System/e:Provider")

    provider_element = event.find("./e:System/e:Provider", NS)

    provider_name = (provider_element.get("Name", "")
                     if provider_element is not None
                     else "")

    if provider_name == "Microsoft-Windows-Security-Auditing":
        source = "security"

    elif provider_name == "Microsoft-Windows-Sysmon":
        source = "sysmon"

    else:
        return None

    event_id = to_int(get_text(event, "./e:System/e:EventID"))

    event_type = EVENT_TYPES.get((source, event_id))

    if event_type is None:
        return None

    time_element = event.find("./e:System/e:TimeCreated", NS)

    timestamp = normalise_timestamp(
        time_element.get("SystemTime")
        if time_element is not None
        else None)

    if timestamp is None:
        return None

    host = get_text(event, "./e:System/e:Computer")

    record_id = get_text(event, "./e:System/e:EventRecordID")

    channel = get_text(event, "./e:System/e:Channel")

    data = parse_event_data(event)

    user = (data.get("TargetUserName") or data.get("User") or data.get("SubjectUserName"))

    src_ip = normalize_ip(data.get("IpAddress") or data.get("SourceIp"))

    dst_ip = normalize_ip(data.get("DestinationIp"))

    process_name = (data.get("NewProcessName") or data.get("Image"))

    process_id = to_int(data.get("NewProcessId") or data.get("ProcessId"))

    parent_process_id = to_int(data.get("CreatorProcessId") or data.get("ParentProcessId"))

    source_record_id = None

    if record_id and host and channel:
        source_record_id = (f"{host}:{channel}:{record_id}")

    return SecurityEvent(
        timestamp=timestamp,
        source=f"windows_{source}",
        event_type=event_type,
        host=host,
        src_ip=src_ip,
        dst_ip=dst_ip,
        user=user,
        event_id=event_id,
        event_id_source=source_record_id,
        process_id=process_id,
        parent_process_id=parent_process_id,
        process_name=process_name,
        command_line=data.get("CommandLine"),
        src_port=to_int(data.get("SourcePort")),
        dst_port=to_int(data.get("DestinationPort")),
        protocol=data.get("Protocol"),
        message=f"{provider_name} Event ID {event_id}",
        raw_event=data
    )

def load_windows_events(file_path):

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(file_path)

    tree = ET.parse(path)
    root = tree.getroot()

    events = []

    if root.tag.endswith("Event"):
        event_elements = [root]
    else:
        event_elements = root.findall(".//e:Event", NS)

    for element in event_elements:

        normalized = parse_windows_event(element)

        if normalized is not None:
            events.append(normalized)

    return events