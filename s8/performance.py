"""Bounded, repeatable production-pipeline and snapshot performance profiles."""

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter, process_time
from uuid import UUID

from detection.correlation_engine import correlate_events
from gui.data_service import get_security_events
from investigation.reliability_orchestrator import run_s5_investigation
from memory.case_search import search_cases
from response.response_orchestrator import run_secure_read_workflow
from soc_pipeline import ingest_telemetry, investigate_soc_alert
from storage import event_store
from telemetry.security_event import SecurityEvent

from s8.scenarios import ROOT, frozen_inputs, ingest_fixture, synthetic_identity, timestamp


def synthetic_event(index):
    return SecurityEvent(timestamp(index % 30), "s8-performance",
                         "authentication_failure" if index < 5 else "authentication_success",
                         host="fixture-perf-host", src_ip="192.0.2.80", user="fixture-analyst",
                         event_uid=str(UUID(int=index + 1)), event_id_source=f"fixture-{index}")


def measure(results, label, operation):
    started = perf_counter()
    result = operation()
    results[label] = perf_counter() - started
    return result


def write_snapshot(size):
    path = event_store.EVENT_STORE_PATH
    path.parent.mkdir(exist_ok=True)
    with path.open("w", encoding="utf-8") as stream:
        stream.write("[")
        for index in range(size):
            event = synthetic_event(index)
            if index:
                stream.write(",\n")
            stream.write(json.dumps({**event.to_dict(), "fingerprint": event.fingerprint()}, separators=(",", ":")))
        stream.write("]\n")


def small_case(timings, alert):
    alert_id = alert["alert_id"]
    case = measure(timings, "case_creation_s", lambda: investigate_soc_alert(alert_id))
    if not case["success"]:
        raise RuntimeError("Synthetic case creation failed")
    result = measure(timings, "investigation_s", lambda: run_s5_investigation(alert_id))
    if not result["s5_success"]:
        raise RuntimeError("Synthetic reliability investigation failed")
    case_id = result["case_id"]
    measure(timings, "memory_search_s", lambda: search_cases(related_ips=["192.0.2.80"]))
    secure = measure(timings, "secure_query_s", lambda: run_secure_read_workflow(
        case_id, alert_id, "QUERY_EVENT", {"event_uid": alert["event_ids"][0]}, "S8 synthetic benchmark",
        lambda: synthetic_identity(case_id)))
    if not secure["success"]:
        raise RuntimeError("Synthetic secure read failed")


def bound_worker(configuration):
    if sys.platform != "linux":
        raise RuntimeError("System benchmark requires Linux resource limits")
    import resource

    for kind, limit in ((resource.RLIMIT_AS, configuration["worker_memory_budget_bytes"]),
                        (resource.RLIMIT_FSIZE, configuration["size_budget_bytes"]),
                        (resource.RLIMIT_CPU, configuration["snapshot_worker_cap_seconds"])):
        _, hard = resource.getrlimit(kind)
        target = limit if hard == resource.RLIM_INFINITY else min(limit, hard)
        resource.setrlimit(kind, (target, target))
    return resource


def worker(mode, size, specification):
    resource = bound_worker(specification)
    cpu_start, wall_start = process_time(), perf_counter()
    timings = {}
    counts = {}
    if mode == "native":
        ingestion = measure(timings, "native_ingest_s", lambda: ingest_telemetry(
            "normalized", events=[synthetic_event(i) for i in range(size)]))
        counts.update(saved=ingestion["saved_events"], alerts=len(ingestion["created_alerts"]))
        if not ingestion["success"] or counts != {"saved": size, "alerts": 1}:
            raise RuntimeError("Unexpected native telemetry volume or alert count")
    elif mode == "snapshot":
        measure(timings, "snapshot_write_s", lambda: write_snapshot(size))
        events = measure(timings, "snapshot_read_s", event_store.load_events)
        if len(events) != size:
            raise RuntimeError("Unexpected snapshot row count")
        alerts = measure(timings, "detection_s", lambda: correlate_events(events))
        counts.update(saved=len(events), alerts=len(alerts))
        if counts["alerts"] != 1:
            raise RuntimeError("Unexpected correlation result")
        del events
        hits = measure(timings, "event_search_s", lambda: event_store.search_events(event_type="authentication_failure"))
        if len(hits) != 5:
            raise RuntimeError("Unexpected search result")
        gui_limit = 100_000
        if size <= gui_limit:
            projected = measure(timings, "gui_projection_s", get_security_events)
            if len(projected) != size:
                raise RuntimeError("Unexpected GUI projection row count")
            del projected
            with ThreadPoolExecutor(max_workers=2) as pool:
                concurrent = measure(timings, "concurrent_read_s", lambda: list(pool.map(
                    lambda _: len(event_store.load_events()), range(2))))
            if concurrent != [size, size]:
                raise RuntimeError("Inconsistent concurrent snapshots")
    else:
        fixture = {"kind": "brute_force", "count": 5, "variant": 80}
        alert = ingest_fixture(fixture, Path.cwd())["created_alerts"][0]
        small_case(timings, alert)
    wall = perf_counter() - wall_start
    cpu = process_time() - cpu_start
    return {"mode": mode, "events": size, "seconds": timings, "counts": counts,
            "cpu_seconds": cpu, "cpu_percent_of_one_core": 100 * cpu / wall,
            "work_seconds": wall, "peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            "data_bytes": sum(path.stat().st_size for path in Path("data").rglob("*") if path.is_file())}


def measure_process(root, mode, size, cap):
    with TemporaryDirectory(prefix="profile-", dir=root) as path:
        work = Path(path)
        shutil.copytree(ROOT / "playbooks", work / "playbooks")
        env = {"PATH": os.defpath, "HOME": str(work), "PYTHONPATH": str(ROOT),
               "PYTHONDONTWRITEBYTECODE": "1", "AISOC_S8_PERFORMANCE_ROOT": str(work.resolve())}
        started = perf_counter()
        try:
            process = subprocess.run([sys.executable, "-m", "s8.performance", "--worker", mode, str(size)],
                                     cwd=work, env=env, text=True, capture_output=True, timeout=cap, check=False)
        except subprocess.TimeoutExpired:
            return {"status": "TIME_LIMIT", "cap_seconds": cap}
        elapsed = perf_counter() - started
        if process.returncode:
            return {"status": "FAILED", "returncode": process.returncode,
                    "error": process.stderr.splitlines()[-1:]}
        report = json.loads(process.stdout)
        report["status"] = "MEASURED"
        report["process_overhead_seconds"] = max(0, elapsed - report["work_seconds"])
        return report


def summary(rows):
    measured = [row for row in rows if row["status"] == "MEASURED"]
    labels = sorted({name for row in measured for name in row["seconds"]})
    return {label: {"n": len(values), "p50_seconds": median(values), "min_seconds": min(values),
                    "max_seconds": max(values), "p95_seconds": None, "p99_seconds": None}
            for label in labels
            if (values := [row["seconds"][label] for row in measured if label in row["seconds"]])}


def system_info():
    versions = {}
    for package in ("requests", "PySide6", "openai", "pyinstaller"):
        try:
            versions[package] = version(package)
        except PackageNotFoundError:
            versions[package] = None
    mount = subprocess.run(["stat", "-f", "-c", "%T", str(ROOT), "/tmp"],
                           text=True, capture_output=True, check=False).stdout.splitlines()
    return {"os": platform.platform(), "python": platform.python_version(), "processor": platform.machine(),
            "logical_cpus": os.cpu_count(), "filesystem": {"repo": mount[0], "profile_temp": mount[1]} if len(mount) == 2 else {},
            "versions": versions}


def benchmark():
    specification, _, hashes = frozen_inputs("held_out")
    limits = specification["performance"]
    trials = []
    with TemporaryDirectory(prefix="aisoc-s8-perf-") as root:
        if shutil.disk_usage(root).free < limits["size_budget_bytes"]:
            raise RuntimeError("Insufficient temporary disk space for configured file budget")
        last_native = None
        last_snapshot = None
        for mode, size in [("small_case", 5), *((m, s) for s in limits["event_sizes"] for m in ("native", "snapshot"))]:
            cap = limits["native_ingest_run_cap_seconds"] if mode == "native" else limits["snapshot_worker_cap_seconds"]
            previous = last_native if mode == "native" else last_snapshot
            skip = None
            if previous and mode == "native":
                estimate = previous["work_seconds"] * size / previous["events"]
                if estimate > cap:
                    skip = "Previous native ingestion exceeded scaled wall-time budget"
            if mode == "native" and size > 1000 and last_native is None:
                skip = "Previous native ingestion failed or hit its wall-time limit"
            if mode == "snapshot" and size > 100000 and previous:
                ratio = size / previous["events"]
                if (previous["data_bytes"] * ratio > limits["size_budget_bytes"]
                        or previous["peak_rss_kib"] * 1024 * ratio > limits["worker_memory_budget_bytes"]
                        or previous["work_seconds"] * ratio > cap):
                    skip = "Previous snapshot projects beyond disk, memory or wall-time budget"
            if mode == "snapshot" and size > 100000 and not previous:
                skip = "No successful baseline snapshot for resource projection"
            rows = [] if skip else [measure_process(root, mode, size, cap) for _ in range(limits["repeats"])]
            measured = [row for row in rows if row["status"] == "MEASURED"]
            if measured and mode == "native":
                last_native = max(measured, key=lambda row: row["work_seconds"])
            if measured and mode == "snapshot":
                last_snapshot = max(measured, key=lambda row: row["peak_rss_kib"])
            trials.append({"mode": mode, "events": size, "skip": skip,
                           "trials": rows, "summary": summary(rows)})
    by_profile = {(row["mode"], row["events"]): row for row in trials}
    criteria = limits["criteria"]

    def check(mode, size, label, limit, minimum=False):
        datum = by_profile[mode, size]["summary"].get(label)
        if datum is None:
            return None
        value = datum["p50_seconds"]
        return 1000 / value >= limit if minimum else value <= limit

    gates = {
        "native_1000": check("native", 1000, "native_ingest_s", criteria["native_1000_min_events_per_second"], True),
        "snapshot_detection_100000": check("snapshot", 100000, "detection_s", criteria["snapshot_100000_max_detection_seconds"]),
        "snapshot_read_100000": check("snapshot", 100000, "snapshot_read_s", criteria["snapshot_100000_max_read_seconds"]),
        "case_creation": check("small_case", 5, "case_creation_s", criteria["small_case_max_seconds"]),
        "secure_query": check("small_case", 5, "secure_query_s", criteria["secure_query_max_seconds"]),
        "worker_shutdown": None,
    }
    return {"environment": system_info(), "frozen_sha256": hashes, "limits": limits, "profiles": trials,
            "threshold_checks": gates, "qt_application_timing": None,
            "worker_shutdown_timing": "Process overhead contains setup as well as shutdown; GUI shutdown unmeasured"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--worker", nargs=2, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.worker:
        root = Path.cwd()
        if (os.environ.get("AISOC_S8_PERFORMANCE_ROOT") != str(root)
                or not root.name.startswith("profile-") or not root.parent.name.startswith("aisoc-s8-perf-")
                or {path.name for path in root.iterdir()} != {"playbooks"}):
            parser.error("Benchmark worker requires a fresh isolated workspace")
        spec, _, _ = frozen_inputs("held_out")
        mode, size = args.worker
        size = int(size)
        if (mode == "small_case" and size != 5 or mode in {"native", "snapshot"}
                and size not in spec["performance"]["event_sizes"] or mode not in {"native", "snapshot", "small_case"}):
            parser.error("Unsupported benchmark worker profile")
        print(json.dumps(worker(mode, size, spec["performance"])))
        return 0
    result = benchmark()
    body = json.dumps(result, indent=2) + "\n"
    if args.output:
        args.output.write_text(body, encoding="utf-8")
    else:
        print(body, end="")
    return int(any(value is not True for name, value in result["threshold_checks"].items()
                   if name != "worker_shutdown"))


if __name__ == "__main__":
    raise SystemExit(main())
