import json
import tempfile

from copy import deepcopy
from pathlib import Path
from uuid import uuid4
from datetime import datetime, timezone

from investigation.evidence_quality import (
    is_valid_identifier
)


RELIABILITY_DIR = Path("data/reliability_reports")

STORE_VERSION = "1.0"

VALID_RECORD_TYPES = {
    "CHECKPOINT",
    "FINAL_REPORT"
}


def current_timestamp():
    return datetime.now(timezone.utc).isoformat()


def validate_record_identity(case_id, run_id):
    if not is_valid_identifier(case_id):
        raise ValueError("Invalid Case ID.")

    if not is_valid_identifier(run_id):
        raise ValueError("Invalid reliability Run ID.")


def atomic_write_json(file_path, record):
    file_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    temp_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=file_path.parent,
            suffix=".tmp",
            delete=False
        ) as file:
            temp_path = Path(file.name)

            json.dump(
                record,
                file,
                indent=4,
                ensure_ascii=False,
                allow_nan=False
            )

        temp_path.replace(file_path)

    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)


def save_reliability_record(
    case_id,
    run_id,
    record_type,
    payload
):
    validate_record_identity(case_id, run_id)

    if record_type not in VALID_RECORD_TYPES:
        raise ValueError("Invalid reliability record type.")

    if not isinstance(payload, dict):
        raise TypeError("Payload must be a dictionary.")

    if payload.get("case_id") != case_id:
        raise ValueError("Payload Case ID mismatch.")

    if payload.get("response_execution_allowed") is not False:
        raise ValueError("Invalid response permission.")

    if payload.get("human_review_required") is not True:
        raise ValueError("Human review is required.")

    record_id = str(uuid4())

    record = {
        "store_version": STORE_VERSION,
        "record_id": record_id,
        "record_type": record_type,
        "case_id": case_id,
        "run_id": run_id,
        "created_at": current_timestamp(),
        "payload": deepcopy(payload),
        "human_review_required": True,
        "response_execution_allowed": False
    }

    file_path = (
        RELIABILITY_DIR
        / case_id
        / run_id
        / f"{record_id}.json"
    )

    atomic_write_json(file_path, record)

    return record


def load_reliability_records(
    case_id,
    run_id=None,
    record_type=None
):
    if not is_valid_identifier(case_id):
        raise ValueError("Invalid Case ID.")

    if run_id is not None:
        validate_record_identity(case_id, run_id)

    if (
        record_type is not None
        and record_type not in VALID_RECORD_TYPES
    ):
        raise ValueError("Invalid record type.")

    case_dir = RELIABILITY_DIR / case_id

    if run_id is not None:
        case_dir = case_dir / run_id

    if not case_dir.exists():
        return []

    records = []

    for file_path in case_dir.rglob("*.json"):
        with file_path.open(
            "r",
            encoding="utf-8"
        ) as file:
            record = json.load(file)

        if not isinstance(record, dict):
            raise ValueError("Invalid reliability record.")

        if record.get("case_id") != case_id:
            raise ValueError("Stored Case ID mismatch.")

        if (
            run_id is not None
            and record.get("run_id") != run_id
        ):
            raise ValueError("Stored Run ID mismatch.")

        if record.get("record_type") not in VALID_RECORD_TYPES:
            raise ValueError("Invalid stored record type.")

        if record.get("response_execution_allowed") is not False:
            raise ValueError("Invalid stored permission.")

        if record.get("human_review_required") is not True:
            raise ValueError("Invalid stored review requirement.")

        if (
            record_type is not None
            and record["record_type"] != record_type
        ):
            continue

        records.append(record)

    records.sort(
        key=lambda record: (
            record["created_at"],
            record["record_id"]
        ),
        reverse=True
    )

    return records


def load_final_reliability_reports(case_id):
    return load_reliability_records(
        case_id=case_id,
        record_type="FINAL_REPORT"
    )


def load_reliability_checkpoints(case_id, run_id):
    return load_reliability_records(
        case_id=case_id,
        run_id=run_id,
        record_type="CHECKPOINT"
    )