from gui.data_service import get_security_events
from gui.pages.record_page import RecordPage

EVENT_COLUMNS = (
    ("timestamp", "Timestamp"), ("event_type", "Event Type"), ("severity", "Severity"),
    ("source", "Source"), ("host", "Host"), ("src_ip", "Source IP"), ("user", "User")
)
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN")


class EventsPage(RecordPage):
    def __init__(self):
        super().__init__(
            "Security Events", EVENT_COLUMNS, get_security_events,
            filter_field="severity", filter_options=SEVERITIES
        )
