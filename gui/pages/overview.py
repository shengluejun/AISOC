from datetime import datetime, timezone

from PySide6.QtCore import QTimer, Slot
from PySide6.QtWidgets import (
    QWidget,
    QLabel,
    QFrame,
    QVBoxLayout,
    QHBoxLayout,
    QPushButton,
    QTableView,
    QHeaderView,
    QAbstractItemView,
    QCheckBox
)

from gui.data_service import (
    get_security_events, get_security_alerts, build_overview_metrics, build_severity_distribution
)
from gui.investigation_service import (
    get_case_metrics,
    count_audit_records
)
from gui.table_model import RecordTableModel
from gui.charts import SecurityChart
from gui.analytics import build_event_trend
from gui.read_store import READ_ERRORS
from gui.workers import BackgroundLoader


def load_dashboard_data():
    result = {
        "metrics": {
            "events": "N/A",
            "alerts": "N/A",
            "cases": "N/A",
            "audit": "N/A"
        },
        "alerts": [],
        "severity": {},
        "trend": [],
        "errors": []
    }

    try:
        events = get_security_events()
        result["metrics"]["events"] = len(events)
        result["severity"] = build_severity_distribution(events)
        result["trend"] = build_event_trend(events)
    except READ_ERRORS:
        result["errors"].append("Events")

    try:
        alerts = get_security_alerts()
        result["alerts"] = alerts[:10]
        result["metrics"]["alerts"] = build_overview_metrics([], alerts)["alerts"]
    except READ_ERRORS:
        result["errors"].append("Alerts")

    try:
        result["metrics"].update(get_case_metrics())

    except READ_ERRORS:
        result["errors"].append("Cases")

    try:
        result["metrics"]["audit"] = count_audit_records()

    except READ_ERRORS:
        result["errors"].append("Audit")

    result["loaded_at"] = datetime.now(
        timezone.utc
    ).isoformat()

    return result


class MetricCard(QFrame):
    def __init__(self, title, value="N/A"):
        super().__init__()
        self.setObjectName("metricCard")
        self.setMinimumHeight(100)

        layout = QVBoxLayout(self)

        self.title_label = QLabel(title)
        self.title_label.setObjectName("metricTitle")

        self.value_label = QLabel(str(value))
        self.value_label.setObjectName("metricValue")

        layout.addWidget(self.title_label)
        layout.addWidget(self.value_label)

    def set_value(self, value):
        self.value_label.setText(str(value))


class OverviewPage(QWidget):
    def __init__(self):
        super().__init__()

        self.metric_cards = {}
        self.loader = BackgroundLoader(self)
        self.timer = QTimer(self)

        self.build_ui()

        self.load_warnings = []
        self.loader.warnings.connect(self.receive_warnings)
        self.loader.result.connect(self.update_dashboard)
        self.loader.error.connect(self.show_error)
        self.loader.finished.connect(self.finish_loading)

        self.timer.timeout.connect(self.refresh_data)
        self.timer.setInterval(30000)

    def build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(12)

        title = QLabel("Security Operations Overview")
        title.setObjectName("pageTitle")
        layout.addWidget(title)

        subtitle = QLabel(
            "AISOC 2.0 | Read-only Security Console"
        )
        subtitle.setObjectName("subtitle")
        layout.addWidget(subtitle)

        metrics_layout = QHBoxLayout()

        metrics = {
            "events": "Security Events",
            "alerts": "Active Alerts",
            "cases": "Open Cases",
            "audit": "Audit Records"
        }

        for key, label in metrics.items():
            card = MetricCard(label)
            self.metric_cards[key] = card
            metrics_layout.addWidget(card)

        layout.addLayout(metrics_layout)

        toolbar = QHBoxLayout()

        self.refresh_button = QPushButton("Refresh")
        self.refresh_button.clicked.connect(
            self.refresh_data
        )

        self.auto_refresh = QCheckBox("Auto refresh (30s)")
        self.auto_refresh.toggled.connect(
            self.toggle_auto_refresh
        )

        self.refresh_label = QLabel("Data not loaded")
        self.refresh_label.setWordWrap(True)

        toolbar.addWidget(self.refresh_button)
        toolbar.addWidget(self.auto_refresh)
        toolbar.addWidget(self.refresh_label, 1)

        layout.addLayout(toolbar)

        charts_layout = QHBoxLayout()

        self.severity_chart = SecurityChart()
        self.severity_chart.setAccessibleName("Event severity distribution")
        self.trend_chart = SecurityChart()
        self.trend_chart.setAccessibleName("Event volume over time")

        charts_layout.addWidget(self.severity_chart, 1)
        charts_layout.addWidget(self.trend_chart, 2)

        layout.addLayout(charts_layout)

        recent_title = QLabel("Recent Alerts")
        recent_title.setObjectName("sectionTitle")
        layout.addWidget(recent_title)

        self.alert_model = RecordTableModel((
            ("timestamp", "Timestamp"),
            ("title", "Alert"),
            ("severity", "Severity"),
            ("status", "Status")
        ))

        self.alert_table = QTableView()
        self.alert_table.setModel(self.alert_model)

        self.alert_table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )

        self.alert_table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )

        self.alert_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )

        self.alert_table.verticalHeader().setVisible(False)
        self.alert_table.setAlternatingRowColors(True)

        layout.addWidget(self.alert_table, 1)

        security = QLabel(
            "Read-only GUI | Human approval required "
            "for responses | No tool execution"
        )
        security.setObjectName("securityStatus")
        security.setWordWrap(True)
        layout.addWidget(security)

    @Slot(bool)
    def toggle_auto_refresh(self, enabled):
        if enabled and self.isVisible():
            self.timer.start()
        else:
            self.timer.stop()

    def showEvent(self, event):
        super().showEvent(event)

        if self.auto_refresh.isChecked():
            self.timer.start()

    def hideEvent(self, event):
        self.timer.stop()
        self.loader.cancel()
        self.refresh_button.setEnabled(True)
        super().hideEvent(event)

    def refresh_data(self, *_):
        if self.sender() is self.timer and self.loader.running:
            return
        self.loader.start(load_dashboard_data)
        self.refresh_button.setEnabled(False)
        self.refresh_label.setText("Loading data...")

    @Slot(object)
    def receive_warnings(self, warnings):
        self.load_warnings = warnings

    @Slot(object)
    def update_dashboard(self, result):
        for key, value in result["metrics"].items():
            self.metric_cards[key].set_value(value)

        self.alert_model.set_records(result["alerts"])

        self.severity_chart.show_distribution(
            "Event Severity", result["severity"]
        )

        self.trend_chart.show_trend(
            "Events — Last 7 Days (UTC)",
            result["trend"]
        )

        status = f"Updated {result['loaded_at']}"
        if result["errors"]:
            status += " | Unavailable: " + ", ".join(result["errors"])
        if self.load_warnings:
            status += " | " + " · ".join(self.load_warnings)
        self.refresh_label.setText(status)

    @Slot(str)
    def show_error(self, error):
        for card in self.metric_cards.values():
            card.set_value("N/A")

        self.alert_model.set_records([])

        self.severity_chart.show_distribution(
            "Event Severity — Load failed", {}
        )
        self.trend_chart.show_trend(
            "Event Trend — Load failed", []
        )

        self.refresh_label.setText(
            f"Loading failed: {error}"
        )

    @Slot()
    def finish_loading(self):
        self.refresh_button.setEnabled(True)