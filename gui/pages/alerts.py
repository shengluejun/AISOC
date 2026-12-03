from PySide6.QtCore import Slot
from PySide6.QtWidgets import QHBoxLayout, QLabel, QPushButton, QTableView

from gui.data_service import get_related_events, load_alert_snapshot
from gui.pages.events import SEVERITIES
from gui.pages.record_page import PAGE_SIZE, RecordPage, configure_table
from gui.table_model import RecordTableModel
from gui.workers import BackgroundLoader

ALERT_COLUMNS = (
    ("timestamp", "Timestamp"), ("title", "Alert"), ("severity", "Severity"),
    ("status", "Status"), ("source", "Source"), ("event_count", "Events")
)
RELATED_EVENT_COLUMNS = (
    ("event_uid", "Event ID"), ("timestamp", "Timestamp"), ("event_type", "Event Type"),
    ("severity", "Severity"), ("host", "Host"), ("src_ip", "Source IP")
)


class AlertsPage(RecordPage):
    def __init__(self):
        super().__init__(
            "Security Alerts", ALERT_COLUMNS, load_alert_snapshot, load_with_context=True,
            filter_field="severity", filter_options=SEVERITIES,
            extra_filters=(("status", ("NEW", "TRIAGED", "INVESTIGATING", "CLOSED")),)
        )
        self.event_index = {}
        self.event_index_complete = False
        self.records_loaded.connect(self.update_event_index)
        self.evidence_worker = BackgroundLoader(self)
        self.evidence_worker.result.connect(self.receive_evidence)
        self.evidence_worker.error.connect(self.show_evidence_error)
        self.related_model = RecordTableModel(RELATED_EVENT_COLUMNS)
        self.evidence_label = QLabel("Select an alert to view related security events")
        self.evidence_previous = QPushButton("Previous evidence")
        self.evidence_next = QPushButton("Next evidence")
        self.evidence_previous.clicked.connect(lambda: self.step_evidence(-1))
        self.evidence_next.clicked.connect(lambda: self.step_evidence(1))
        controls = QHBoxLayout()
        controls.addWidget(self.evidence_label, 1)
        controls.addWidget(self.evidence_previous)
        controls.addWidget(self.evidence_next)
        self.related_table = QTableView()
        configure_table(self.related_table, self.related_model)
        self.layout().addLayout(controls)
        self.layout().addWidget(self.related_table, 2)
        self.clear_details()

    def update_event_index(self, snapshot):
        self.event_index, self.event_index_complete = snapshot

    def refresh_data(self, *_):
        self.event_index = {}
        self.event_index_complete = False
        super().refresh_data()

    def clear_details(self):
        super().clear_details()
        self.evidence_worker.cancel()
        self.evidence_page = 0
        self.evidence_rows = []
        self.evidence_expected = 0
        self.related_model.set_records([])
        self.evidence_label.setText("Select an alert to view related security events")
        self.evidence_previous.setEnabled(False)
        self.evidence_next.setEnabled(False)

    def show_details(self, current, previous):
        super().show_details(current, previous)
        alert = self.model.get_record(current.row())
        if alert is None:
            return
        self.evidence_expected = alert["event_count"]
        self.evidence_label.setText("Loading related evidence…")
        self.evidence_worker.start(get_related_events, alert, self.event_index)

    @Slot(object)
    def receive_evidence(self, records):
        self.evidence_rows = records
        self.show_evidence_page()

    @Slot(str)
    def show_evidence_error(self, error):
        self.evidence_label.setText(f"Evidence unavailable ({error})")

    def step_evidence(self, delta):
        self.evidence_page += delta
        self.show_evidence_page()

    def show_evidence_page(self):
        start = self.evidence_page * PAGE_SIZE
        stop = min(start + PAGE_SIZE, len(self.evidence_rows))
        self.related_model.set_records(self.evidence_rows[start:stop])
        self.evidence_previous.setEnabled(start > 0)
        self.evidence_next.setEnabled(stop < len(self.evidence_rows))
        available = len(self.evidence_rows)
        unresolved = self.evidence_expected - available
        missing_label = "Missing" if self.event_index_complete else "Unverified"
        scope = f"{start + 1}–{stop}" if stop else "0"
        self.evidence_label.setText(
            f"Showing {scope} of {available} available · {missing_label} {unresolved}"
        )

    def hideEvent(self, event):
        self.evidence_worker.cancel()
        super().hideEvent(event)
