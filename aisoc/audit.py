from datetime import datetime

AUDIT_LOG = []

def record_audit_event(event_type, details):

    event = {
        "timestamp": datetime.now().isoformat(),
        "event_type": event_type,
        "details": details
    }

    AUDIT_LOG.append(event)

    return event

def get_audit_log():

    return list(AUDIT_LOG)

