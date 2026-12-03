from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QTabWidget
)

from gui.pages.record_page import RecordPage
from gui.investigation_service import (
    get_investigation_records
)
from gui.analysis_service import (
    get_investigation_tasks,
    get_plan_revisions
)


class AIInvestigationPage(QWidget):
    def __init__(self, case_selection=None):
        super().__init__()

        layout = QVBoxLayout(self)
        self.tabs = QTabWidget()

        reports = RecordPage(
            title="AI Investigation Reports",
            columns=(
                ("created_at", "Created At"),
                ("record_type", "Record Type"),
                ("case_id", "Case ID"),
                ("analysis_id", "Analysis ID"),
                ("plan_id", "Plan ID"),
                ("status", "Status")
            ),
            loader=get_investigation_records,
            case_required=True,
            case_selection=case_selection,
            filter_field="record_type",
            filter_options=[
                "AI_ANALYSIS",
                "INVESTIGATION_PLAN"
            ],
            description="Stored reports require human review."
        )

        tasks = RecordPage(
            title="Investigation Task Explorer",
            columns=(
                ("plan_id", "Plan ID"),
                ("task_id", "Task ID"),
                ("record_type", "Record Type"),
                ("task_type", "Task"),
                ("attempt_count", "Attempts"),
                ("status", "Status")
            ),
            loader=get_investigation_tasks,
            case_required=True,
            case_selection=case_selection,
            filter_field="record_type",
            filter_options=[
                "PLANNED_TASK", "TASK_RESULT"
            ]
        )

        revisions = RecordPage(
            title="Plan Revision History",
            columns=(
                ("plan_id", "Plan ID"),
                ("revision", "Revision"),
                ("actions", "Actions"),
                ("plan_modified", "Plan Modified"),
                ("timestamp", "Timestamp")
            ),
            loader=get_plan_revisions,
            case_required=True,
            case_selection=case_selection
        )

        self.tabs.addTab(reports, "Reports")
        self.tabs.addTab(tasks, "Tasks")
        self.tabs.addTab(revisions, "Plan Revisions")

        layout.addWidget(self.tabs)

        self.tabs.currentChanged.connect(
            self.refresh_data
        )

    def refresh_data(self, *_):
        self.tabs.currentWidget().refresh_data()