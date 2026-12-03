from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QTabWidget
)

from gui.pages.record_page import RecordPage
from gui.investigation_service import get_cases

from gui.timeline_service import (
    load_case_timeline,
    load_case_evidence
)


CASE_COLUMNS = (
    ("case_id", "Case ID"),
    ("title", "Title"),
    ("status", "Status"),
    ("source", "Source"),
    ("evidence_count", "Evidence"),
    ("finding_count", "Findings"),
    ("updated_at", "Last Updated")
)

TIMELINE_COLUMNS = (
    ("timestamp", "Timestamp"),
    ("category", "Category"),
    ("title", "Activity"),
    ("status", "Status")
)

EVIDENCE_COLUMNS = (
    ("event_uid", "Event ID"),
    ("availability", "Availability"),
    ("timestamp", "Timestamp"),
    ("event_type", "Event Type"),
    ("severity", "Severity"),
    ("host", "Host"),
    ("src_ip", "Source IP")
)


class CasesPage(QWidget):
    def __init__(self, case_selection=None):
        super().__init__()

        layout = QVBoxLayout(self)

        self.tabs = QTabWidget()

        self.case_page = RecordPage(
            title="Case Management",
            columns=CASE_COLUMNS,
            loader=get_cases,
            case_selection=case_selection,
            select_case_on_row=True,
            filter_field="status",
            filter_options=[
                "OPEN",
                "INVESTIGATING",
                "AWAITING_APPROVAL",
                "CONTAINED",
                "CLOSED"
            ]
        )

        self.timeline_page = RecordPage(
            title="Investigation Timeline",
            columns=TIMELINE_COLUMNS,
            loader=load_case_timeline,
            case_required=True,
            case_selection=case_selection,
            filter_field="category",
            filter_options=[
                "CASE", "AI", "PLAN",
                "RELIABILITY", "AUDIT"
            ]
        )

        self.evidence_page = RecordPage(
            title="Evidence Explorer",
            columns=EVIDENCE_COLUMNS,
            loader=load_case_evidence,
            case_required=True,
            case_selection=case_selection,
            filter_field="availability",
            filter_options=[
                "AVAILABLE", "MISSING", "UNVERIFIED"
            ],
            description=(
                "Stored evidence associations. "
                "Availability does not establish validity."
            )
        )

        self.tabs.addTab(self.case_page, "Cases")
        self.tabs.addTab(self.timeline_page, "Timeline")
        self.tabs.addTab(self.evidence_page, "Evidence")

        layout.addWidget(self.tabs)

        self.tabs.currentChanged.connect(
            self.refresh_data
        )

    def refresh_data(self, *_):
        page = self.tabs.currentWidget()
        page.refresh_data()