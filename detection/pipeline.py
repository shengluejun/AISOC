
from telemetry.security_event import SecurityEvent
from storage.event_store import save_event, load_events
from storage.alert_manager import save_alert
from detection.correlation_engine import correlate_events


def process_events(events):

    saved_count = 0
    created_alerts = []
    duplicate_count = 0
    updated_count = 0

    # Save incoming security events
    for event in events:

        if not isinstance(event, SecurityEvent):
            raise TypeError("Expected SecurityEvent object")

        saved = save_event(event)

        if saved:
            saved_count += 1

    # Load all stored events
    stored_events = load_events()

    # Run correlation rules
    alerts = correlate_events(stored_events)

    # Save or update alerts
    for alert in alerts:

        result = save_alert(alert)

        if result["created"]:
            created_alerts.append(result["alert"])

        elif result["updated"]:
            updated_count += 1

        else:
            duplicate_count += 1

    return {
        "success": True,
        "processed_events": len(events),
        "saved_events": saved_count,
        "created_alerts": created_alerts,
        "updated_alerts": updated_count,
        "duplicate_alerts": duplicate_count
    }
