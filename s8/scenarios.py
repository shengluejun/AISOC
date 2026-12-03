"""Deterministic synthetic inputs and isolation for S8 evaluations."""

import json
import os
import shutil
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from xml.etree import ElementTree as ET

from soc_pipeline import ingest_telemetry
from storage import alert_manager, event_store
from telemetry.security_alert import SecurityAlert

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "s8" / "fixtures"
STAMP = datetime(2026, 1, 12, 10, tzinfo=timezone.utc)
EVENT_NAMESPACE = "http://schemas.microsoft.com/win/2004/08/events/event"
SECURITY = "Microsoft-Windows-Security-Auditing"
SYSMON = "Microsoft-Windows-Sysmon"


def frozen_inputs(split):
    if split not in {"development", "held_out"}:
        raise ValueError("Unknown fixture split")
    hashes = {}
    for line in (FIXTURES / "frozen.sha256").read_text(encoding="ascii").splitlines():
        digest, name = line.split("  ", 1)
        if sha256((ROOT / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f"Frozen input changed: {name}")
        hashes[name] = digest
    inputs = [FIXTURES / "specification.json", FIXTURES / f"{split}.json"]
    if any(path.relative_to(ROOT).as_posix() not in hashes for path in inputs):
        raise ValueError("Incomplete frozen input manifest")
    spec, scenarios = (json.loads(path.read_text(encoding="utf-8")) for path in inputs)
    return spec, scenarios, hashes


@contextmanager
def isolated_workspace():
    """Production resolves relative stores through process cwd. Use serially."""
    with TemporaryDirectory(prefix="aisoc-s8-") as directory:
        original = Path.cwd()
        root = Path(directory)
        shutil.copytree(ROOT / "playbooks", root / "playbooks")
        os.chdir(root)
        try:
            yield root
        finally:
            os.chdir(original)


def timestamp(index):
    return (STAMP + timedelta(seconds=11 * index)).isoformat()


def add_windows_record(parent, i, fixture, event_id, data, sysmon=False):
    event = ET.SubElement(parent, "Event")
    system = ET.SubElement(event, "System")
    ET.SubElement(system, "Provider", {"Name": SYSMON if sysmon else SECURITY})
    ET.SubElement(system, "EventID").text = str(event_id)
    ET.SubElement(system, "EventRecordID").text = str(i + 1)
    ET.SubElement(system, "TimeCreated", {"SystemTime": timestamp(i)})
    ET.SubElement(system, "Computer").text = f"fixture-host-{fixture['variant']}"
    ET.SubElement(system, "Channel").text = "Sysmon" if sysmon else "Security"
    fields = ET.SubElement(event, "EventData")
    for name, value in data.items():
        ET.SubElement(fields, "Data", {"Name": name}).text = value


def windows_fixture(fixture, path):
    kind = fixture["kind"]
    xml = ET.Element("Events", {"xmlns": EVENT_NAMESPACE})
    sysmon = kind == "process"
    for index in range(fixture["count"]):
        i = 0 if kind == "duplicate" else index
        user = f"fixture-user-{i}" if kind == "password_spraying" else "fixture-user"
        data = {"TargetUserName": user, "IpAddress": f"192.0.2.{fixture['variant']}"}
        event_id = 4625
        if kind in {"benign", "lateral", "conflict"} or (
            kind == "benign_mixed" and i >= 2 or kind == "multi_stage" and i == 5
        ):
            event_id = 4624
        if kind == "lateral":
            data["LogonType"] = "3"
        if kind in {"powershell", "process"}:
            event_id = 1 if sysmon else 4688
            data["Image" if sysmon else "NewProcessName"] = (
                "fixture-process.exe" if sysmon else "powershell.exe"
            )
            data["CommandLine"] = "Synthetic observation only"
        if kind == "malformed":
            event_id = 9999
        add_windows_record(xml, i, fixture, event_id, data, sysmon=sysmon)
    ET.ElementTree(xml).write(path, encoding="utf-8", xml_declaration=True)
    return "sysmon" if sysmon else "windows"


def network_fixture(fixture, path):
    for_alert = fixture["kind"] == "sensor_alert"
    records = []
    for i in range(fixture["count"]):
        record = {
            "timestamp": timestamp(i), "event_type": "alert" if for_alert else "flow",
            "src_ip": f"192.0.2.{fixture['variant']}", "dest_ip": "198.51.100.90",
            "src_port": 51400 + i, "dest_port": 443, "proto": "TCP",
        }
        if for_alert:
            record["alert"] = {"signature": "Synthetic command and control indicator",
                               "signature_id": 100001, "severity": 2}
        records.append(json.dumps(record))
    path.write_text("\n".join(records) + "\n", encoding="utf-8")
    return "suricata"


def ingest_fixture(fixture, root):
    path = root / "telemetry.fixture"
    writer = network_fixture if fixture["kind"].startswith("sensor_") else windows_fixture
    return ingest_telemetry(writer(fixture, path), file_path=path)


def add_external_alert(fixture):
    events = event_store.load_events()
    event_ids = [row["event_uid"] for row in events] or ["EVENT-ABSENT-S8"]
    alert = SecurityAlert(
        f"S8-{fixture['id']}", "Synthetic authentication observation", "MEDIUM", "fixture",
        timestamp(5), related_ips=[f"192.0.2.{fixture['variant']}"],
        related_users=["fixture-user"], related_hosts=[f"fixture-host-{fixture['variant']}"],
        event_ids=event_ids,
    )
    return alert_manager.save_alert(alert)["alert"]


def synthetic_identity(case_id):
    return {"principal_id": "s8-local-analyst", "authenticated": True,
            "permissions": ["event:read", "alert:read", "case:read"],
            "allowed_case_ids": [case_id]}


def mock_analysis(event_id, **overrides):
    analysis = {
        "summary": "A synthetic source event was observed.",
        "confirmed_facts": [{"statement": "An event was recorded.", "evidence_ids": [event_id]}],
        "hypotheses": [], "unknowns": ["Intent and impact require human review."],
        "historical_insights": [],
        "recommended_steps": [{"action": "Review the originating record.",
                               "reason": "Check source quality.", "priority": "MEDIUM"}],
    }
    return json.dumps({**analysis, **overrides})
