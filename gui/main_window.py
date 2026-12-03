from PySide6.QtCore import QThreadPool, QTimer

from PySide6.QtWidgets import (
    QMainWindow,
    QWidget,
    QLabel,
    QPushButton,
    QButtonGroup,
    QFrame,
    QVBoxLayout,
    QHBoxLayout,
    QStackedWidget
)

from gui.config import (
    APP_NAME,
    GUI_VERSION,
    WINDOW_WIDTH,
    WINDOW_HEIGHT,
    MIN_WINDOW_WIDTH,
    MIN_WINDOW_HEIGHT,
    SIDEBAR_WIDTH,
    NAVIGATION_ITEMS
)

from gui.pages.overview import OverviewPage
from gui.pages.record_page import CaseSelection
from gui.workers import BackgroundLoader
from gui.pages.events import EventsPage
from gui.pages.alerts import AlertsPage
from gui.pages.cases import CasesPage
from gui.pages.ai_investigation import AIInvestigationPage
from gui.pages.reliability import ReliabilityPage
from gui.pages.secure_tools import SecureToolsPage
from gui.pages.audit_logs import AuditLogsPage


PAGE_CLASSES = {
    "Overview": OverviewPage,
    "Security Events": EventsPage,
    "Alerts": AlertsPage,
    "Cases": CasesPage,
    "AI Investigation": AIInvestigationPage,
    "Reliability": ReliabilityPage,
    "Secure Tools": SecureToolsPage,
    "Audit Logs": AuditLogsPage
}


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()

        self.case_selection = CaseSelection(self)
        self.closing = False
        self.close_timer = QTimer(self, interval=30)
        self.close_timer.timeout.connect(self.close)
        self.pages = {}
        self.navigation_buttons = {}

        self.setWindowTitle(APP_NAME)
        self.resize(WINDOW_WIDTH, WINDOW_HEIGHT)

        self.setMinimumSize(
            MIN_WINDOW_WIDTH,
            MIN_WINDOW_HEIGHT
        )

        self.build_ui()

    def build_ui(self):
        central_widget = QWidget()
        self.setCentralWidget(central_widget)

        main_layout = QHBoxLayout(central_widget)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)

        self.page_stack = QStackedWidget()

        sidebar = self.build_sidebar()

        main_layout.addWidget(sidebar)
        main_layout.addWidget(self.page_stack, 1)

        self.register_pages()
        self.switch_page("Overview")

    def build_sidebar(self):
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(SIDEBAR_WIDTH)

        layout = QVBoxLayout(sidebar)
        layout.setContentsMargins(16, 20, 16, 20)
        layout.setSpacing(8)

        title = QLabel(APP_NAME)
        title.setObjectName("appTitle")

        subtitle = QLabel("SOC Analyst Console")
        subtitle.setObjectName("subtitle")

        layout.addWidget(title)
        layout.addWidget(subtitle)
        layout.addSpacing(20)

        self.button_group = QButtonGroup(self)
        self.button_group.setExclusive(True)

        for page_name in NAVIGATION_ITEMS:
            button = QPushButton(page_name)
            button.setCheckable(True)

            button.clicked.connect(
                lambda checked, name=page_name:
                    self.switch_page(name)
            )

            self.button_group.addButton(button)
            self.navigation_buttons[page_name] = button

            layout.addWidget(button)

        layout.addStretch()

        security_label = QLabel("READ-ONLY MODE")
        security_label.setObjectName("securityStatus")

        layout.addWidget(security_label)
        layout.addWidget(QLabel(f"GUI v{GUI_VERSION}"))

        return sidebar

    def register_pages(self):
        for page_name in NAVIGATION_ITEMS:
            page_class = PAGE_CLASSES.get(page_name)

            if page_class is None:
                raise ValueError(
                    f"Unregistered page: {page_name}"
                )

            if page_class in (CasesPage, AIInvestigationPage, ReliabilityPage):
                page = page_class(self.case_selection)
            else:
                page = page_class()

            self.pages[page_name] = page
            self.page_stack.addWidget(page)

    def switch_page(self, page_name):
        if self.closing or page_name not in self.pages:
            return

        page = self.pages[page_name]

        self.page_stack.setCurrentWidget(page)

        self.navigation_buttons[page_name].setChecked(True)

        self.statusBar().showMessage(
            f"{page_name} | Read-only mode"
        )

        refresh = getattr(page, "refresh_data", None)

        if callable(refresh):
            refresh()

    def closeEvent(self, event):
        pool = QThreadPool.globalInstance()
        if not self.closing:
            self.closing = True
            self.centralWidget().setEnabled(False)
            for timer in self.centralWidget().findChildren(QTimer):
                timer.stop()
            for loader in self.findChildren(BackgroundLoader):
                loader.cancel()
        if pool.activeThreadCount():
            event.ignore()
            self.statusBar().showMessage("Finishing background reads…")
            self.close_timer.start()
        else:
            self.close_timer.stop()
            super().closeEvent(event)
