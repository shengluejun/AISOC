from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QTabWidget
)

from gui.pages.record_page import RecordPage
from gui.investigation_service import (
    get_reliability_records
)
from gui.analysis_service import (
    get_correction_history,
    get_hypothesis_records,
    get_checkpoint_records
)
from gui.charts import SecurityChart


class ReliabilityReportPage(RecordPage):
    def __init__(self, case_selection=None):
        super().__init__(
            title="Reliability Reports",
            columns=(
                ("run_id", "Run ID"),
                ("status", "Status"),
                ("round_count", "Rounds"),
                ("eligible_count", "Eligible"),
                ("excluded_count", "Excluded"),
                ("correction_count", "Corrections")
            ),
            loader=get_reliability_records,
            case_required=True,
            case_selection=case_selection
        )

        self.evidence_chart = SecurityChart()

        self.layout().insertWidget(
            3, self.evidence_chart
        )

        self.evidence_chart.show_distribution(
            "Select a reliability report", {}
        )

    def clear_details(self):
        super().clear_details()
        self.evidence_chart.show_distribution("Select a reliability report", {})

    def show_details(self, current, previous):
        super().show_details(current, previous)

        record = self.model.get_record(current.row())

        if record is None:
            return

        self.evidence_chart.show_distribution(
            "Evidence Eligibility",
            {
                "Eligible": record.get("eligible_count", 0),
                "Excluded": record.get("excluded_count", 0)
            }
        )


class ReliabilityPage(QWidget):
    def __init__(self, case_selection=None):
        super().__init__()

        layout = QVBoxLayout(self)
        self.tabs = QTabWidget()

        reports = ReliabilityReportPage(case_selection)

        corrections = RecordPage(
            title="Self-Correction History",
            columns=(
                ("run_id", "Run ID"),
                ("round_number", "Round"),
                ("action_type", "Action"),
                ("status", "Status"),
                ("reason", "Reason")
            ),
            loader=get_correction_history,
            case_required=True,
            case_selection=case_selection
        )

        hypotheses = RecordPage(
            title="Hypothesis Evaluation",
            columns=(
                ("hypothesis_id", "Hypothesis ID"),
                ("statement", "Hypothesis"),
                ("domain", "Domain"),
                ("status", "Status")
            ),
            loader=get_hypothesis_records,
            case_required=True,
            case_selection=case_selection
        )

        checkpoints = RecordPage(
            title="Reliability Checkpoints",
            columns=(
                ("created_at", "Created At"),
                ("run_id", "Run ID"),
                ("phase", "Phase"),
                ("round_count", "Rounds"),
                ("status", "State")
            ),
            loader=get_checkpoint_records,
            case_required=True,
            case_selection=case_selection
        )

        self.tabs.addTab(reports, "Final Reports")
        self.tabs.addTab(corrections, "Self-Correction")
        self.tabs.addTab(hypotheses, "Hypotheses")
        self.tabs.addTab(checkpoints, "Checkpoints")

        layout.addWidget(self.tabs)

        self.tabs.currentChanged.connect(
            self.refresh_data
        )

    def refresh_data(self, *_):
        self.tabs.currentWidget().refresh_data()