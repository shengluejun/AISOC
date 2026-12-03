import json
import re
import tempfile

from copy import deepcopy
from pathlib import Path
from uuid import uuid4
from datetime import datetime, timezone


INVESTIGATION_PLAN_DIR = Path(
    "data/investigation_plans"
)

STORE_VERSION = "1.0"


VALID_FINAL_STATUSES = {
    "COMPLETED",
    "PARTIAL",
    "LIMIT_REACHED",
    "FAILED"
}


def validate_case_id(case_id):

    if not isinstance(case_id, str):
        raise TypeError(
            "Case ID must be a string."
        )

    if not re.fullmatch(
        r"[A-Za-z0-9_-]{1,128}",
        case_id
    ):
        raise ValueError(
            "Invalid Case ID."
        )


def save_investigation_plan(state, summary):

    if not isinstance(state, dict):
        raise TypeError(
            "State must be a dictionary."
        )

    if not isinstance(summary, dict):
        raise TypeError(
            "Summary must be a dictionary."
        )

    case_id = state.get("case_id")

    validate_case_id(case_id)

    if summary.get("case_id") != case_id:
        raise ValueError(
            "Summary Case ID mismatch."
        )

    status = state.get("status")

    if status not in VALID_FINAL_STATUSES:
        raise ValueError(
            "Invalid final investigation status."
        )

    if state.get(
        "response_execution_allowed"
    ) is not False:
        raise ValueError(
            "Invalid response permission."
        )

    if state.get(
        "human_review_required"
    ) is not True:
        raise ValueError(
            "Human review is required."
        )

    plan = state["plan"]

    if plan.get("case_id") != case_id:
        raise ValueError(
            "Plan Case ID mismatch."
        )

    if summary.get("plan_id") != plan.get("plan_id"):
        raise ValueError(
            "Plan ID mismatch."
        )

    record_id = str(uuid4())

    record = {

        "store_version": STORE_VERSION,

        "record_id": record_id,

        "case_id": case_id,

        "alert_id": state["alert_id"],

        "plan_id": plan["plan_id"],

        "created_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "status": status,

        "termination_reason": state.get(
            "termination_reason"
        ),

        "plan": deepcopy(plan),

        "summary": deepcopy(summary),

        "evidence_ids": sorted(
            state["evidence"].keys()
        ),

        "task_results": deepcopy(
            state["task_results"]
        ),

        "revision_history": deepcopy(
            state["revision_history"]
        ),

        "evidence_gaps": list(
            state["evidence_gaps"]
        ),

        "review_status": "PENDING_HUMAN_REVIEW",

        "human_review_required": True,

        "response_execution_allowed": False
    }

    case_dir = INVESTIGATION_PLAN_DIR / case_id

    case_dir.mkdir(
        parents=True,
        exist_ok=True
    )

    file_path = case_dir / f"{record_id}.json"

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


def load_investigation_plans(case_id):

    validate_case_id(case_id)

    case_dir = INVESTIGATION_PLAN_DIR / case_id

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
            raise ValueError(
                "Invalid investigation record."
            )

        if record.get("case_id") != case_id:
            raise ValueError(
                "Stored Case ID mismatch."
            )

        records.append(record)

    records.sort(
        key=lambda item: item["created_at"],
        reverse=True
    )

    return records