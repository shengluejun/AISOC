from PySide6.QtCore import Slot
from PySide6.QtWidgets import (
    QWidget,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QHBoxLayout,
    QTabWidget
)

from gui.pages.record_page import RecordPage
from gui.pages.overview import MetricCard
from gui.investigation_service import get_secure_tools
from gui.execution_service import (
    get_execution_requests,
    get_execution_audit,
    get_execution_statistics
)
from gui.charts import SecurityChart
from gui.workers import BackgroundLoader


class ExecutionStatisticsPage(QWidget):
    def __init__(self):
        super().__init__()

        self.cards = {}
        self.loader = BackgroundLoader(self)

        layout = QVBoxLayout(self)

        title = QLabel("Secure Execution Monitoring")
        title.setObjectName("pageTitle")
        layout.addWidget(title)

        metrics = QHBoxLayout()

        fields = {
            "authorization_allowed": "Allowed",
            "authorization_denied": "Denied",
            "requests_consumed": "Consumed",
            "execution_finished": "Finished"
        }

        for key, label in fields.items():
            card = MetricCard(label)
            self.cards[key] = card
            metrics.addWidget(card)

        layout.addLayout(metrics)

        self.chart = SecurityChart()
        layout.addWidget(self.chart, 1)

        self.status_label = QLabel("Data not loaded")
        layout.addWidget(self.status_label)

        self.refresh_button = QPushButton("Refresh")
        self.refresh_button.clicked.connect(
            self.refresh_data
        )
        layout.addWidget(self.refresh_button)

        self.load_warnings = []
        self.loader.warnings.connect(self.receive_warnings)
        self.loader.result.connect(self.update_statistics)
        self.loader.error.connect(self.show_error)
        self.loader.finished.connect(self.finish_loading)

    def refresh_data(self, *_):
        self.loader.start(get_execution_statistics)
        self.refresh_button.setEnabled(False)
        self.status_label.setText("Loading...")

    @Slot(object)
    def receive_warnings(self, warnings):
        self.load_warnings = warnings

    @Slot(object)
    def update_statistics(self, statistics):
        for key, card in self.cards.items():
            card.set_value(statistics.get(key, "N/A"))

        self.chart.show_distribution(
            "Execution Finish Status",
            statistics["execution_status"]
        )

        status = "Counts represent audit records."
        if self.load_warnings:
            status += " | " + " · ".join(self.load_warnings)
        self.status_label.setText(status)

    @Slot(str)
    def show_error(self, error):
        for card in self.cards.values():
            card.set_value("N/A")

        self.chart.show_distribution(
            "Execution statistics unavailable", {}
        )
        self.status_label.setText(
            f"Loading failed: {error}"
        )

    def hideEvent(self, event):
        self.loader.cancel()
        self.refresh_button.setEnabled(True)
        super().hideEvent(event)

    @Slot()
    def finish_loading(self):
        self.refresh_button.setEnabled(True)


class SecureToolsPage(QWidget):
    def __init__(self):
        super().__init__()

        layout = QVBoxLayout(self)
        self.tabs = QTabWidget()

        registry = RecordPage(
            title="Secure Tool Registry",
            columns=(
                ("tool_name", "Tool"),
                ("category", "Category"),
                ("risk_level", "Risk"),
                ("enabled", "Registry Enabled"),
                ("read_only", "Read Only"),
                ("human_approval_required", "Approval")
            ),
            loader=get_secure_tools,
            filter_field="category",
            filter_options=["READ_ONLY", "RESPONSE"],
            description="Tool execution unavailable in GUI."
        )

        requests = RecordPage(
            title="Execution Request History",
            columns=(
                ("request_id", "Request ID"),
                ("case_id", "Case ID"),
                ("tool_name", "Tool"),
                ("latest_event", "Latest Event"),
                ("observed_status", "Latest Observed State"),
                ("execution_result", "Execution Result")
            ),
            loader=get_execution_requests,
            description="Observed audit events. A preparation event alone does not confirm a stored request."
        )

        authorization = RecordPage(
            title="Authorization & Execution Timeline",
            columns=(
                ("timestamp", "Timestamp"),
                ("event_type", "Event"),
                ("case_id", "Case ID"),
                ("tool_name", "Tool"),
                ("status", "Status")
            ),
            loader=get_execution_audit
        )

        statistics = ExecutionStatisticsPage()

        self.tabs.addTab(registry, "Registry")
        self.tabs.addTab(requests, "Requests")
        self.tabs.addTab(authorization, "Authorization")
        self.tabs.addTab(statistics, "Statistics")

        layout.addWidget(self.tabs)

        self.tabs.currentChanged.connect(
            self.refresh_data
        )

    def refresh_data(self, *_):
        self.tabs.currentWidget().refresh_data()