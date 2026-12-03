import json

from PySide6.QtCore import QObject, QSignalBlocker, QTimer, Qt, Signal, Slot
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QHeaderView, QHBoxLayout, QLabel, QLineEdit,
    QPlainTextEdit, QPushButton, QSplitter, QTableView, QVBoxLayout, QWidget
)

from gui.cancellation import check_cancelled
from gui.investigation_service import get_case_ids
from gui.table_model import RecordTableModel
from gui.workers import BackgroundLoader

PAGE_SIZE = 200
DETAIL_CHARS = 32_000
SEARCH_CHARS = 8_000


class CaseSelection(QObject):
    changed = Signal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.case_id = ""

    def select(self, case_id):
        if self.case_id != case_id:
            self.case_id = case_id
            self.changed.emit(case_id)


def configure_table(table, model):
    table.setModel(model)
    table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
    table.horizontalHeader().setStretchLastSection(True)
    table.verticalHeader().setDefaultSectionSize(30)
    table.verticalHeader().setVisible(False)
    table.setAlternatingRowColors(True)


def search_text(record):
    # Index scalar list fields and detail previews while avoiding an unbounded dump.
    chunks, length = [], 0
    stack = [iter(record.values())]
    while stack and length < SEARCH_CHARS:
        try:
            value = next(stack[-1])
        except StopIteration:
            stack.pop()
            continue
        if isinstance(value, dict):
            stack.append(iter(value.values()))
        elif isinstance(value, list):
            stack.append(iter(value))
        else:
            chunk = str(value)[:SEARCH_CHARS - length]
            chunks.append(chunk)
            length += len(chunk) + 1
    return " ".join(chunks).casefold()


def filter_records(records, query, filters):
    if not query and not filters:
        return records
    matches = []
    for record in records:
        check_cancelled()
        if any((str(record.get(field, "")) or "UNKNOWN").upper() != value
               for field, value in filters):
            continue
        if not query or query in search_text(record):
            matches.append(record)
    return matches


def load_table_snapshot(loader, case_required, load_with_context, case_id):
    context = None
    if case_required:
        case_ids = get_case_ids()
        if case_id not in case_ids:
            if case_id:
                return [], case_ids, "", None, "Selected case unavailable"
            case_id = case_ids[0] if case_ids else ""
        records = loader(case_id) if case_id else []
    else:
        case_ids = []
        loaded = loader()
        if load_with_context:
            records, context = loaded
        else:
            records = loaded
    return records, case_ids, case_id, context, ""



class RecordPage(QWidget):
    records_loaded = Signal(object)

    def __init__(
        self, title, columns, loader, case_required=False, filter_field=None,
        filter_options=(), description="", *, case_selection=None,
        extra_filters=(), select_case_on_row=False, load_with_context=False
    ):
        super().__init__()
        self.loader = loader
        self.case_required = case_required
        self.case_selection = case_selection
        self.select_case_on_row = select_case_on_row
        self.load_with_context = load_with_context
        self.records = []
        self.filtered = []
        self.page_number = 0
        self.load_warnings = []
        self.loaded = False
        self.model = RecordTableModel(columns)
        self.background = BackgroundLoader(self)
        self.search_worker = BackgroundLoader(self)
        self.search_timer = QTimer(self, interval=180, singleShot=True)
        self.search_timer.timeout.connect(self.apply_filters)
        self.build_ui(title, description, [(filter_field, filter_options), *extra_filters])

        self.background.result.connect(self.receive_records)
        self.background.error.connect(self.show_load_error)
        self.background.warnings.connect(self.receive_warnings)
        self.search_worker.result.connect(self.receive_filtered)
        self.search_worker.error.connect(self.show_search_error)
        if case_required and case_selection is not None:
            case_selection.changed.connect(self.on_shared_case_changed)

    def build_ui(self, title, description, filters):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        label = QLabel(title, objectName="pageTitle")
        layout.addWidget(label)
        if description:
            subtitle = QLabel(description, objectName="subtitle", wordWrap=True)
            layout.addWidget(subtitle)

        toolbar = QHBoxLayout()
        self.search_input = QLineEdit(placeholderText="Search records…")
        self.search_input.setAccessibleName(f"Search {title}")
        self.search_input.setClearButtonEnabled(True)
        self.search_input.setMaxLength(200)
        self.search_input.textChanged.connect(self.schedule_search)
        toolbar.addWidget(self.search_input, 1)

        self.case_selector = QComboBox()
        self.case_selector.setAccessibleName("Investigation case")
        self.case_selector.currentTextChanged.connect(self.on_case_changed)
        if self.case_required:
            toolbar.addWidget(self.case_selector)
        self.filters = {}
        for field, options in filters:
            if field:
                selector = QComboBox()
                selector.setAccessibleName(field.capitalize())
                selector.addItems(["ALL", *options])
                selector.currentTextChanged.connect(self.schedule_search)
                toolbar.addWidget(selector)
                self.filters[field] = selector

        self.refresh_button = QPushButton("Refresh")
        self.refresh_button.clicked.connect(self.refresh_data)
        toolbar.addWidget(self.refresh_button)
        layout.addLayout(toolbar)

        paging = QHBoxLayout()
        self.count_label = QLabel("Data not loaded", wordWrap=True)
        self.count_label.setTextFormat(Qt.TextFormat.PlainText)
        paging.addWidget(self.count_label, 1)
        self.previous_button = QPushButton("Previous")
        self.next_button = QPushButton("Next")
        self.previous_button.clicked.connect(self.previous_page)
        self.next_button.clicked.connect(self.next_page)
        paging.addWidget(self.previous_button)
        paging.addWidget(self.next_button)
        layout.addLayout(paging)

        self.table = QTableView()
        self.table.setAccessibleName(title)
        configure_table(self.table, self.model)
        self.table.selectionModel().currentRowChanged.connect(self.show_details)

        detail_panel = QWidget()
        detail_layout = QVBoxLayout(detail_panel)
        detail_layout.setContentsMargins(0, 6, 0, 0)
        detail_layout.addWidget(QLabel("Record Details", objectName="sectionTitle"))
        self.details = QPlainTextEdit(readOnly=True, placeholderText="Select a record")
        self.details.setAccessibleName("Selected record details")
        detail_layout.addWidget(self.details)
        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.setAccessibleName("Resize table and record details")
        splitter.setChildrenCollapsible(False)
        splitter.addWidget(self.table)
        splitter.addWidget(detail_panel)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        layout.addWidget(splitter, 5)
        self.update_paging()

    def schedule_search(self, *_):
        self.search_worker.cancel()
        self.search_timer.start()

    def on_case_changed(self, case_id):
        if self.case_selection is not None:
            self.case_selection.select(case_id)
        else:
            self.refresh_data()

    @Slot(str)
    def on_shared_case_changed(self, _):
        if self.isVisible():
            self.refresh_data()

    def refresh_data(self, *_):
        self.loaded = False
        self.search_timer.stop()
        self.search_worker.cancel()
        self.records = []
        self.filtered = []
        self.model.set_records([])
        self.clear_details()
        self.update_paging()
        self.count_label.setText("Loading records…")
        case_id = self.case_selection.case_id if self.case_selection is not None else self.case_selector.currentText()
        self.background.start(
            load_table_snapshot, self.loader, self.case_required, self.load_with_context, case_id
        )

    @Slot(object)
    def receive_warnings(self, warnings):
        self.load_warnings = warnings

    @Slot(object)
    def receive_records(self, snapshot):
        records, case_ids, case_id, context, message = snapshot
        if self.case_required:
            with QSignalBlocker(self.case_selector):
                self.case_selector.clear()
                if not case_id:
                    self.case_selector.addItem("")
                self.case_selector.addItems(case_ids)
                self.case_selector.setCurrentText(case_id)
            if self.case_selection is not None and case_id and not self.case_selection.case_id:
                # Adopting the initial selection does not reload this snapshot.
                with QSignalBlocker(self.case_selection):
                    self.case_selection.select(case_id)
        if message:
            self.count_label.setText(message)
            return
        self.records = records
        self.loaded = True
        self.records_loaded.emit(context)
        self.apply_filters()

    @Slot(str)
    def show_load_error(self, error):
        self.count_label.setText(f"Failed to load records ({error})")

    @Slot(str)
    def show_search_error(self, error):
        self.count_label.setText(f"Search failed ({error})")

    @Slot()
    def apply_filters(self):
        if not self.loaded:
            return
        query = self.search_input.text().strip().casefold()
        filters = [(field, selector.currentText()) for field, selector in self.filters.items()
                   if selector.currentText() != "ALL"]
        if not query and not filters:
            self.receive_filtered(self.records)
        else:
            self.search_worker.start(filter_records, self.records, query, filters)

    @Slot(object)
    def receive_filtered(self, records):
        self.filtered = records
        self.page_number = 0
        self.show_page()

    def previous_page(self):
        if self.page_number:
            self.page_number -= 1
            self.show_page()

    def next_page(self):
        if (self.page_number + 1) * PAGE_SIZE < len(self.filtered):
            self.page_number += 1
            self.show_page()

    def update_paging(self):
        self.previous_button.setEnabled(self.page_number > 0 and bool(self.filtered))
        self.next_button.setEnabled((self.page_number + 1) * PAGE_SIZE < len(self.filtered))

    def show_page(self):
        start = self.page_number * PAGE_SIZE
        stop = min(start + PAGE_SIZE, len(self.filtered))
        self.model.set_records(self.filtered[start:stop])
        self.clear_details()
        self.update_paging()
        scope = f"{start + 1}–{stop}" if stop else "0"
        status = f"Showing {scope} of {len(self.filtered)} matching ({len(self.records)} loaded)"
        if not self.records:
            status = "No records available"
        elif not self.filtered:
            status = f"No records match the filters ({len(self.records)} loaded)"
        if self.load_warnings:
            status += " | " + " · ".join(self.load_warnings)
        self.count_label.setText(status)

    def clear_details(self):
        self.details.clear()

    def show_details(self, current, previous):
        self.clear_details()
        record = self.model.get_record(current.row())
        if record is None:
            return
        chunks = []
        remaining = DETAIL_CHARS
        for chunk in json.JSONEncoder(indent=2, ensure_ascii=False).iterencode(record):
            if len(chunk) > remaining:
                chunks.extend((chunk[:remaining], "\n[Detail truncated]"))
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        self.details.setPlainText("".join(chunks))
        if self.select_case_on_row and self.case_selection is not None:
            self.case_selection.select(record["case_id"])

    def hideEvent(self, event):
        self.background.cancel()
        self.search_worker.cancel()
        self.search_timer.stop()
        super().hideEvent(event)
