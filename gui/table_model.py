from PySide6.QtCore import (
    Qt,
    QModelIndex,
    QAbstractTableModel
)

from PySide6.QtGui import QColor

from gui.config import SEVERITY_COLORS


class RecordTableModel(QAbstractTableModel):

    def __init__(self, columns, records=None):
        super().__init__()

        self.columns = tuple(columns)
        self.records = list(records or [])

    def rowCount(self, parent=QModelIndex()):
        if parent.isValid():
            return 0

        return len(self.records)

    def columnCount(self, parent=QModelIndex()):
        if parent.isValid():
            return 0

        return len(self.columns)

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None

        record = self.records[index.row()]
        field, label = self.columns[index.column()]
        value = record.get(field, "")

        if role == Qt.ItemDataRole.DisplayRole:
            return str(value)

        if role == Qt.ItemDataRole.ForegroundRole:
            if field == "severity":
                color = SEVERITY_COLORS.get(
                    str(value).upper()
                )

                if color:
                    return QColor(color)

        return None

    def headerData(
        self,
        section,
        orientation,
        role=Qt.ItemDataRole.DisplayRole
    ):
        if role != Qt.ItemDataRole.DisplayRole:
            return None

        if orientation == Qt.Orientation.Horizontal:
            if 0 <= section < len(self.columns):
                return self.columns[section][1]

        return None

    def set_records(self, records):
        self.beginResetModel()
        self.records = list(records)
        self.endResetModel()

    def get_record(self, row):
        if 0 <= row < len(self.records):
            return dict(self.records[row])

        return None