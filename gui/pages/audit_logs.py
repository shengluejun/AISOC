from gui.pages.record_page import RecordPage

from gui.investigation_service import (
    get_audit_records
)


AUDIT_COLUMNS = (
    ("timestamp", "Timestamp"),
    ("event_type", "Event Type"),
    ("case_id", "Case ID"),
    ("tool_name", "Tool"),
    ("status", "Status")
)


class AuditLogsPage(RecordPage):
    def __init__(self):
        super().__init__(
            title="Security Audit Logs",
            columns=AUDIT_COLUMNS,
            loader=get_audit_records,
            description=(
                "Review persisted audit events, authorization "
                "decisions and secure tool execution records."
            )
        )