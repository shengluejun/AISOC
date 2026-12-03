
import json
from pathlib import Path
from datetime import datetime, timezone


MEMORY_STORE_PATH = Path(
    "data/investigation_memory.json"
)


def load_memories():
    if not MEMORY_STORE_PATH.exists():
        return []

    with MEMORY_STORE_PATH.open(
        "r", encoding="utf-8"
    ) as file:
        data = json.load(file)

    if not isinstance(data, list):
        raise ValueError(
            "Investigation memory must be a list."
        )

    return data


def write_memories(memories):
    MEMORY_STORE_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    temp_path = MEMORY_STORE_PATH.with_suffix(
        ".tmp"
    )

    with temp_path.open(
        "w", encoding="utf-8"
    ) as file:
        json.dump(
            memories,
            file,
            indent=4,
            ensure_ascii=False
        )

    temp_path.replace(MEMORY_STORE_PATH)


def normalise_values(values):
    if not isinstance(values, (list, tuple, set)):
        return []

    return sorted({
        str(value).strip()
        for value in values
        if value is not None
        and str(value).strip()
    })


def build_memory_record(
    case_id,
    alert_id,
    summary,
    findings=None,
    evidence_ids=None
):
    if not isinstance(case_id, str) or not case_id.strip():
        raise ValueError("Valid Case ID required.")

    if not isinstance(alert_id, str) or not alert_id.strip():
        raise ValueError("Valid Alert ID required.")

    if not isinstance(summary, dict):
        raise TypeError("Summary must be a dictionary.")

    return {
        "case_id": case_id.strip(),
        "alert_id": alert_id.strip(),
        "title": summary.get("title"),
        "severity": summary.get("severity"),
        "related_ips": normalise_values(
            summary.get("related_ips", [])
        ),
        "related_users": normalise_values(
            summary.get("related_users", [])
        ),
        "related_hosts": normalise_values(
            summary.get("related_hosts", [])
        ),
        "event_types": normalise_values(
            summary.get("event_types", [])
        ),
        "evidence_ids": normalise_values(
            evidence_ids or []
        ),
        "findings": findings or [],
        "created_at": datetime.now(
            timezone.utc
        ).isoformat()
    }


def save_memory(record):
    if not isinstance(record, dict):
        raise TypeError("Memory record must be a dictionary.")

    case_id = record.get("case_id")

    if not isinstance(case_id, str) or not case_id.strip():
        raise ValueError("Valid Case ID required.")

    memories = load_memories()

    for existing in memories:
        if existing.get("case_id") == case_id:
            return False

    memories.append(record)
    write_memories(memories)

    return True


def get_memory(case_id):
    for record in load_memories():
        if record.get("case_id") == case_id:
            return record

    return None


def list_memories():
    return load_memories()
