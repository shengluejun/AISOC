import argparse
import os
import sys
from pathlib import Path
from time import monotonic

from PySide6.QtCore import QThreadPool, QTimer
from PySide6.QtWidgets import QApplication

from gui.config import APP_NAME
from gui.main_window import MainWindow
from gui.theme import DARK_THEME


def get_application_directory():
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def configure_working_directory(workspace=None):
    directory = workspace.resolve(strict=True) if workspace else get_application_directory()
    if not directory.is_dir():
        raise ValueError("Workspace must be a directory")
    os.chdir(directory)
    return directory


def verify_startup(app, window):
    overview = window.pages["Overview"]
    deadline = monotonic() + 12
    verification = QTimer(window)
    verification.setInterval(50)

    def inspect():
        if overview.loader.running and monotonic() < deadline:
            return
        verification.stop()
        count = overview.metric_cards["events"].value_label.text()
        ready = count.isdecimal() and int(count) > 0 and bool(overview.severity_chart.chart().series())
        if ready:
            window.close()
        else:
            app.exit(2)

    verification.timeout.connect(inspect)
    verification.start()


def main(argv=None):
    parser = argparse.ArgumentParser(description="AISOC read-only desktop console")
    parser.add_argument("--workspace", type=Path, help="Directory containing the desktop data folder")
    parser.add_argument("--verify-startup", action="store_true", help="Verify synthetic dashboard and close")
    args, qt_args = parser.parse_known_args(argv)
    if args.verify_startup and args.workspace is None:
        parser.error("Startup verification requires an explicit synthetic workspace")
    configure_working_directory(args.workspace)

    app = QApplication([sys.argv[0], *qt_args])
    app.setApplicationName(APP_NAME)
    app.setStyle("Fusion")
    app.setStyleSheet(DARK_THEME)
    QThreadPool.globalInstance().setMaxThreadCount(4)

    window = MainWindow()
    window.show()
    if args.verify_startup:
        verify_startup(app, window)
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
