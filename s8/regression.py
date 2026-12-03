"""Run unique repository regression tests in isolated, offline subprocesses."""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from s8.scenarios import ROOT

GROUPS = {
    "e2e": ("test_s2_e2e", "test_s3_e2e"),
    "integration": ("test_s2_regression", "test_s3_integration", "test_regression"),
    "security": ("test_s6", "test_data_protection"),
    "s7_storage": ("test_s7_storage",),
    "gui": ("test_s7_gui",),
    "gui_performance": ("test_s7_performance",),
    "s8": ("test_s8",),
}


def test_groups():
    claimed = {name for group in GROUPS.values() for name in group} | {"test_v8"}
    remaining = {path.stem for path in (ROOT / "tests").glob("test_*.py")} - claimed
    return {**GROUPS, "unit_and_mixed": sorted(remaining)}


def run_child(root, args, real_display):
    env = {"PATH": os.defpath, "PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1"}
    for name in ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "LD_LIBRARY_PATH"):
        if name in os.environ:
            env[name] = os.environ[name]
    for name in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "TMPDIR"):
        env[name] = str(root)
    if real_display:
        for name in ("DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "XAUTHORITY", "PULSE_SERVER"):
            if name in os.environ:
                env[name] = os.environ[name]
        env["AISOC_TEST_REAL_DISPLAY"] = "1"
        if os.name == "nt":
            env["QT_QPA_PLATFORM"] = "windows"
    else:
        env["QT_QPA_PLATFORM"] = "offscreen"
    try:
        result = subprocess.run([sys.executable, "-m", *args], cwd=root, env=env,
                                capture_output=True, text=True, encoding="utf-8", errors="replace",
                                timeout=180, check=False)
    except subprocess.TimeoutExpired:
        return None, "Test subprocess exceeded 180 seconds\n"
    return result.returncode, result.stdout + result.stderr


def count_unittest(status, output):
    run = re.search(r"^Ran (\d+) tests?\b", output, re.M)
    counters = {name: int(value) for name, value in re.findall(
        r"\b(failures|errors|skipped|expected failures|unexpected successes)=(\d+)", output)}
    import_errors = len(re.findall(r"^ERROR: .*\(unittest\.loader\._FailedTest\.", output, re.M))
    tested = int(run[1]) - import_errors if run else None
    failed = counters.get("failures", 0) + counters.get("unexpected successes", 0)
    errors = counters.get("errors", 0) - import_errors
    skipped = counters.get("skipped", 0)
    xfail = counters.get("expected failures", 0)
    return {"exit_code": status, "tested": tested, "passed": None if tested is None else
            tested - failed - errors - skipped - xfail, "failed": failed, "errors": errors,
            "skipped": skipped, "expected_failures": xfail, "import_errors": import_errors}


def regression(output, real_display=False):
    output.mkdir(parents=True, exist_ok=False)
    results = {}
    commands = [("v8", ["tests.test_v8"]), *((label, ["unittest", "-v", *(f"tests.{n}" for n in names)])
                                            for label, names in test_groups().items())]
    for label, command in commands:
        with TemporaryDirectory(prefix="aisoc-regression-") as temporary:
            root = Path(temporary)
            shutil.copytree(ROOT / "playbooks", root / "playbooks")
            status, log = run_child(root, command, real_display)
        (output / f"{label}.log").write_text(log, encoding="utf-8")
        if label == "v8":
            counts = {name.lower(): int(value) for name, value in re.findall(r"^(PASSED|FAILED|TOTAL)\s*:\s*(\d+)$", log, re.M)}
            results[label] = {"exit_code": status, "assertion_counts": counts,
                              "passed_gate": status == 0 and counts == {"passed": 143, "failed": 0, "total": 143}}
        else:
            results[label] = count_unittest(status, log)
    report = {"real_display_requested": real_display, "groups": results}
    (output / "results.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--real-display", action="store_true")
    args = parser.parse_args()
    report = regression(args.output, args.real_display)
    print(json.dumps(report, indent=2))
    return int(not report["groups"]["v8"]["passed_gate"] or any(
        row["exit_code"] != 0 for row in report["groups"].values()))


if __name__ == "__main__":
    raise SystemExit(main())
