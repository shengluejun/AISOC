
import json
import re
import tempfile

from pathlib import Path
from uuid import uuid4
from datetime import datetime, timezone


AI_ANALYSIS_DIR = Path("data/ai_analyses")

STORE_VERSION = "1.0"


def validate_case_id(case_id):

    if not isinstance(case_id, str):
        raise TypeError("Case ID must be a string.")

    if not re.fullmatch(
        r"[A-Za-z0-9_-]{1,128}",
        case_id
    ):
        raise ValueError("Invalid Case ID.")


def save_ai_analysis(case_id, validation_result):

    validate_case_id(case_id)

    if not isinstance(validation_result, dict):
        raise TypeError(
            "Validation result must be a dictionary."
        )

    if validation_result.get("success") is not True:
        raise ValueError("Validation was unsuccessful.")

    if validation_result.get("validated") is not True:
        raise ValueError("Analysis is not validated.")

    if validation_result.get("case_id") != case_id:
        raise ValueError("Case ID mismatch.")

    analysis = validation_result.get("analysis")

    if not isinstance(analysis, dict):
        raise ValueError("Valid analysis is required.")

    analysis_id = str(uuid4())

    record = {
        "store_version": STORE_VERSION,

        "analysis_id": analysis_id,

        "case_id": case_id,

        "created_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "status": "PENDING_HUMAN_REVIEW",

        "validation_scope": "SCHEMA_AND_REFERENCES",

        "human_review_required": True,

        "response_execution_allowed": False,

        "analysis": analysis
    }

    case_dir = AI_ANALYSIS_DIR / case_id

    case_dir.mkdir(
        parents=True,
        exist_ok=True
    )

    file_path = case_dir / f"{analysis_id}.json"

    temp_path = None

    try:

        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=case_dir,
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

            temp_path.unlink(
                missing_ok=True
            )

    return record


def load_case_analyses(case_id):

    validate_case_id(case_id)

    case_dir = AI_ANALYSIS_DIR / case_id

    if not case_dir.exists():
        return []

    records = []

    for file_path in case_dir.glob("*.json"):

        with file_path.open(
            "r",
            encoding="utf-8"
        ) as file:

            record = json.load(file)

        if not isinstance(record, dict):
            raise ValueError("Invalid analysis record.")

        if record.get("case_id") != case_id:
            raise ValueError("Stored Case ID mismatch.")

        records.append(record)

    records.sort(
        key=lambda item: item["created_at"],
        reverse=True
    )

    return records
