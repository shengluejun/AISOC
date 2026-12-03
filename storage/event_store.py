
import json
from pathlib import Path

from telemetry.security_event import SecurityEvent


EVENT_STORE_PATH = Path("data/events.json")


def load_events():

    if not EVENT_STORE_PATH.exists():
        return []

    with EVENT_STORE_PATH.open("r", encoding="utf-8") as file:
        return json.load(file)


def save_event(event: SecurityEvent):

    events = load_events()

    event_data = event.to_dict()
    event_data["fingerprint"] = event.fingerprint()

    for existing in events:

        if existing.get("event_uid") == event.event_uid:
            return False

        if existing.get("fingerprint") == event_data["fingerprint"]:
            return False

    events.append(event_data)

    EVENT_STORE_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with EVENT_STORE_PATH.open("w", encoding="utf-8") as file:
        json.dump(events, file, indent=4)

    return True


def get_event(event_uid):

    events = load_events()

    for event in events:

        if event.get("event_uid") == event_uid:
            return event

    return None


def search_events(
    src_ip=None,
    user=None,
    host=None,
    event_type=None
):

    events = load_events()
    results = []

    for event in events:

        if src_ip is not None and event.get("src_ip") != src_ip:
            continue

        if user is not None and event.get("user") != user:
            continue

        if host is not None and event.get("host") != host:
            continue

        if event_type is not None and event.get("event_type") != event_type:
            continue

        results.append(event)

    return results
