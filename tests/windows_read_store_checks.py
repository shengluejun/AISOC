"""Verify the desktop's Windows path protections using disposable fixtures."""

import json
import os
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from gui.read_store import read_json


def rejection(name, path, expected, message):
    try:
        read_json(path)
    except Exception as error:
        expected_rejection = type(error) is expected and message in str(error)
        return {"check": name, "status": "PASS" if expected_rejection else "FAIL",
                "exception": type(error).__name__, "detail": str(error)}
    return {"check": name, "status": "FAIL", "detail": "Reader accepted the prohibited path"}


def check_link(name, create, has_expected_metadata, path, expected, message):
    try:
        create()
        if not has_expected_metadata():
            raise OSError("Fixture did not have the expected link metadata")
    except (OSError, subprocess.SubprocessError) as error:
        return {"check": name, "status": "BLOCKED", "detail": str(error),
                "winerror": getattr(error, "winerror", None),
                "stderr": getattr(error, "stderr", None)}
    return rejection(name, path, expected, message)


def create_junction(directory, target):
    executable = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    env = {**os.environ, "AISOC_WINDOWS_TEST_JUNCTION_TARGET": str(target)}
    subprocess.run(
        [str(executable), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
         "New-Item -Path . -Name junction -ItemType Junction "
         "-Value $env:AISOC_WINDOWS_TEST_JUNCTION_TARGET -ErrorAction Stop | Out-Null"],
        cwd=directory, env=env, capture_output=True, text=True, errors="replace", timeout=20, check=True,
    )


def run_checks(root):
    data = root / "data"
    outside = root / "outside"
    data.mkdir()
    outside.mkdir()
    fixture = [{"sample": "synthetic"}]
    regular = data / "ordinary.json"
    outside_file = outside / "events.json"
    for path in (regular, outside_file):
        path.write_text(json.dumps(fixture), encoding="utf-8")

    try:
        regular_ok = read_json(regular) == fixture
        results = [{"check": "ordinary_file", "status": "PASS" if regular_ok else "FAIL"}]
    except Exception as error:
        results = [{"check": "ordinary_file", "status": "FAIL",
                    "exception": type(error).__name__, "detail": str(error)}]

    symlink = data / "symbolic.json"
    hardlink = data / "hard.json"
    junction = data / "junction"
    results.extend((
        check_link("symbolic_link", lambda: symlink.symlink_to(outside_file), symlink.is_symlink,
                   symlink, PermissionError, "Unsafe desktop data path"),
        check_link("hard_link", lambda: os.link(outside_file, hardlink),
                   lambda: hardlink.lstat().st_nlink > 1,
                   hardlink, ValueError, "Unsupported desktop data file"),
        check_link("reparse_point_junction", lambda: create_junction(data, outside), junction.is_junction,
                   junction / outside_file.name, PermissionError, "Unsafe desktop data path"),
        rejection("outside_root_absolute", outside_file, ValueError, "subpath"),
        rejection("outside_root_parent", data / ".." / "outside" / outside_file.name, ValueError, "subpath"),
    ))
    return results


def main():
    if os.name != "nt":
        print(json.dumps({"status": "BLOCKED", "detail": "Native Windows is required"}))
        return 2
    start = Path.cwd()
    with TemporaryDirectory(prefix="aisoc-read-store-paths-") as temp:
        # Use the canonical workspace location, before setting up the deliberate links.
        root = Path(temp).resolve()
        try:
            os.chdir(root)
            results = run_checks(root)
        finally:
            os.chdir(start)
    print(json.dumps({"platform": "windows", "checks": results}, indent=2))
    statuses = {row["status"] for row in results}
    return 1 if "FAIL" in statuses else 2 if "BLOCKED" in statuses else 0


if __name__ == "__main__":
    raise SystemExit(main())
