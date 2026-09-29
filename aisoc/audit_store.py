import json
import os

from datetime import datetime, timezone

AUDIT_DIR = os.path.join(
    "data",
    "audit"
)

AUDIT_FILE = os.path.join(
    AUDIT_DIR,
    "audit.jsonl"
)

def ensure_audit_directory():

    os.makedirs(AUDIT_DIR, exist_ok=True)

def current_time():

    return datetime.now(timezone.utc).isoformat()

def write_audit_event(event_type, details, case_id=None):

    ensure_audit_directory()

    event = {
        "timestamp": current_time(),

        "event_type": event_type,

        "case_id": case_id,

        "details": details
    }

    with open(AUDIT_FILE, "a", encoding="utf-8") as file:

        file.write(json.dumps(event, ensure_ascii=False) + "\n")

        return event

def read_audit_event():

    ensure_audit_directory()

    if not os.path.exists(AUDIT_FILE):

        return []

    events = []

    with open(AUDIT_FILE, "r", encoding="utf-8") as file:

        for line in file:

            line = line.strip()

            if not line:
                continue

            try:

                events.append(json.loads(line))

            except json.JSONDecodeError:

                continue
    
    return events

def get_case_audit_events(case_id):

    events = (read_audit_event())

    return [event for event in events if event.get("case_id") == case_id]

