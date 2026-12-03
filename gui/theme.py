DARK_THEME = """
QMainWindow, QWidget {
    background-color: #0F172A;
    color: #E2E8F0;
    font-family: "Segoe UI";
    font-size: 13px;
}

QFrame#sidebar {
    background-color: #111827;
    border-right: 1px solid #334155;
}

QLabel#appTitle {
    font-size: 24px;
    font-weight: bold;
    color: #60A5FA;
}

QLabel#subtitle {
    font-size: 12px;
    color: #94A3B8;
}

QLabel#pageTitle {
    font-size: 26px;
    font-weight: bold;
}

QLabel#sectionTitle {
    font-size: 18px;
    font-weight: bold;
}

QLabel#securityStatus {
    color: #4ADE80;
    font-weight: bold;
}

QPushButton {
    background-color: #1E293B;
    border: 1px solid #334155;
    border-radius: 6px;
    padding: 10px;
    color: #CBD5E1;
}

QPushButton:focus, QTableView:focus, QPlainTextEdit:focus {
    border: 1px solid #93C5FD;
}

QPushButton:hover {
    background-color: #334155;
    border-color: #60A5FA;
}

QPushButton:pressed {
    background-color: #1D4ED8;
    color: white;
}

QPushButton:disabled {
    background-color: #111827;
    color: #94A3B8;
}

QFrame#sidebar QPushButton {
    background-color: transparent;
    border: none;
    text-align: left;
    padding: 12px;
}

QFrame#sidebar QPushButton:focus {
    border: 1px solid #93C5FD;
    padding: 11px;
}

QFrame#sidebar QPushButton:hover {
    background-color: #1E293B;
}

QFrame#sidebar QPushButton:checked {
    background-color: #1D4ED8;
    color: white;
}

QFrame#metricCard {
    background-color: #1E293B;
    border: 1px solid #334155;
    border-radius: 8px;
}

QLabel#metricTitle {
    background-color: transparent;
    color: #94A3B8;
    font-size: 13px;
}

QLabel#metricValue {
    background-color: transparent;
    font-size: 30px;
    font-weight: bold;
}

QLineEdit, QComboBox {
    background-color: #1E293B;
    border: 1px solid #334155;
    border-radius: 5px;
    padding: 8px;
}

QLineEdit:focus, QComboBox:focus {
    border-color: #60A5FA;
}

QComboBox QAbstractItemView {
    background-color: #1E293B;
    color: #E2E8F0;
    selection-background-color: #1D4ED8;
}

QTableView {
    background-color: #111827;
    alternate-background-color: #1E293B;
    border: 1px solid #334155;
    gridline-color: #334155;
    selection-background-color: #1E40AF;
    selection-color: white;
}

QHeaderView::section {
    background-color: #1E293B;
    color: #CBD5E1;
    border: none;
    border-bottom: 1px solid #475569;
    padding: 8px;
    font-weight: bold;
}

QPlainTextEdit {
    background-color: #111827;
    border: 1px solid #334155;
    border-radius: 5px;
    padding: 8px;
    font-family: "Consolas";
    font-size: 12px;
}

QTabWidget::pane {
    border: 1px solid #334155;
    border-radius: 5px;
}

QTabBar::tab {
    background-color: #111827;
    color: #94A3B8;
    padding: 12px 18px;
    border-bottom: 2px solid transparent;
}

QTabBar::tab:selected {
    background-color: #1E293B;
    color: #E2E8F0;
    border-bottom: 2px solid #60A5FA;
}

QTabBar::tab:hover {
    color: white;
    background-color: #334155;
}

QTabBar::tab:focus {
    border-bottom-color: #93C5FD;
}

QSplitter::handle {
    background-color: #334155;
}

QCheckBox {
    spacing: 8px;
}

QCheckBox::indicator {
    width: 16px;
    height: 16px;
    border: 1px solid #64748B;
    border-radius: 3px;
    background-color: #111827;
}

QCheckBox::indicator:checked {
    background-color: #2563EB;
    border-color: #60A5FA;
}

QScrollBar:vertical {
    background-color: #111827;
    width: 10px;
}

QScrollBar:horizontal {
    background-color: #111827;
    height: 10px;
}

QScrollBar::handle {
    background-color: #475569;
    border-radius: 4px;
    min-height: 20px;
    min-width: 20px;
}

QScrollBar::add-line,
QScrollBar::sub-line {
    width: 0px;
    height: 0px;
    border: none;
}

QScrollBar::add-page,
QScrollBar::sub-page {
    background: none;
}

QStatusBar {
    background-color: #111827;
    color: #94A3B8;
    border-top: 1px solid #334155;
}

QToolTip {
    background-color: #1E293B;
    color: #E2E8F0;
    border: 1px solid #475569;
    padding: 5px;
}
"""