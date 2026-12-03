from threading import Event

from PySide6.QtCore import QObject, QRunnable, QThreadPool, Signal, Slot

from gui.cancellation import Cancelled, check_cancelled, task_cancellation
from gui.read_store import collect_warnings


class WorkerSignals(QObject):
    finished = Signal(int, object, str, object)


class DataWorker(QRunnable):
    def __init__(self, generation, loader, args, cancelled):
        super().__init__()
        self.generation = generation
        self.loader = loader
        self.args = args
        self.cancelled = cancelled
        self.signals = WorkerSignals()

    @Slot()
    def run(self):
        result, error = None, ""
        with task_cancellation(self.cancelled), collect_warnings() as warnings:
            try:
                check_cancelled()
                result = self.loader(*self.args)
                check_cancelled()
            except Cancelled:
                pass
            except Exception as failure:
                error = type(failure).__name__
        self.signals.finished.emit(self.generation, result, error, sorted(warnings))


class BackgroundLoader(QObject):
    result = Signal(object)
    error = Signal(str)
    warnings = Signal(object)
    finished = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.pool = QThreadPool.globalInstance()
        self.generation = 0
        self.worker = None
        self.pending = None

    @property
    def running(self):
        return self.worker is not None

    def start(self, loader, *args):
        self.cancel()
        request = (self.generation, loader, args)
        if self.running:
            self.pending = request
        else:
            self.launch(request)

    def cancel(self):
        self.generation += 1
        self.pending = None
        if self.worker is not None:
            self.worker.cancelled.set()

    def launch(self, request):
        self.worker = DataWorker(*request, Event())
        self.worker.signals.finished.connect(self.handle_finished)
        self.pool.start(self.worker)

    @Slot(int, object, str, object)
    def handle_finished(self, generation, result, error, warnings):
        self.worker = None
        pending, self.pending = self.pending, None
        if pending is not None:
            self.launch(pending)
            return
        if generation == self.generation:
            self.warnings.emit(warnings)
            if error:
                self.error.emit(error)
            else:
                self.result.emit(result)
        self.finished.emit()
