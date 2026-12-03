import json
import sqlite3

from pathlib import Path
from contextlib import closing

from response.execution_request import (
    validate_execution_request,
    current_timestamp
)

from response.secure_tool_registry import (
    validate_identifier
)


REQUEST_DB_PATH = Path(
    "data/execution_requests.db"
)

STORE_VERSION = "1.0"


def connect_request_database():
    REQUEST_DB_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    connection = sqlite3.connect(
        str(REQUEST_DB_PATH),
        timeout=5
    )

    connection.row_factory = sqlite3.Row

    return connection


def initialize_request_store():
    with closing(
        connect_request_database()
    ) as connection:

        with connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS
                execution_requests (
                    request_id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL,
                    proposal_id TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    request_json TEXT NOT NULL,
                    scope_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    consumed_at TEXT
                )
            """)


def serialize_record(record):
    return json.dumps(
        record,
        sort_keys=True,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":")
    )


def save_execution_request(request, scope):
    validated = validate_execution_request(
        request
    )

    if not isinstance(scope, dict):
        raise TypeError("Invalid request scope.")

    binding_fields = (
        "case_id",
        "alert_id",
        "proposal_id",
        "request_fingerprint"
    )

    for field in binding_fields:
        if scope.get(field) != validated[field]:
            raise ValueError(
                f"Scope binding mismatch: {field}"
            )

    initialize_request_store()

    with closing(
        connect_request_database()
    ) as connection:

        with connection:
            connection.execute("""
                INSERT INTO execution_requests (
                    request_id,
                    case_id,
                    proposal_id,
                    fingerprint,
                    request_json,
                    scope_json,
                    status,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                validated["request_id"],
                validated["case_id"],
                validated["proposal_id"],
                validated["request_fingerprint"],
                serialize_record(validated),
                serialize_record(scope),
                "PENDING",
                current_timestamp().isoformat()
            ))

    return {
        "request_id": validated["request_id"],
        "status": "PENDING",
        "stored": True
    }


def load_execution_request(request_id):
    if not validate_identifier(request_id):
        raise ValueError("Invalid request ID.")

    initialize_request_store()

    with closing(
        connect_request_database()
    ) as connection:

        row = connection.execute("""
            SELECT *
            FROM execution_requests
            WHERE request_id = ?
        """, (request_id,)).fetchone()

    if row is None:
        return None

    request = json.loads(
        row["request_json"]
    )

    scope = json.loads(
        row["scope_json"]
    )

    if request["request_id"] != request_id:
        raise ValueError("Stored request ID mismatch.")

    if request["case_id"] != row["case_id"]:
        raise ValueError("Stored Case ID mismatch.")

    if request["proposal_id"] != row["proposal_id"]:
        raise ValueError("Stored Proposal ID mismatch.")

    if (
        request["request_fingerprint"]
        != row["fingerprint"]
    ):
        raise ValueError("Stored fingerprint mismatch.")

    if row["status"] not in {
        "PENDING",
        "CONSUMED"
    }:
        raise ValueError("Invalid stored status.")

    return {
        "store_version": STORE_VERSION,
        "request": request,
        "scope": scope,
        "status": row["status"],
        "created_at": row["created_at"],
        "consumed_at": row["consumed_at"]
    }


def consume_execution_request(
    request_id,
    fingerprint
):
    record = load_execution_request(
        request_id
    )

    if record is None:
        return {
            "consumed": False,
            "reason": "REQUEST_NOT_FOUND"
        }

    try:
        request = validate_execution_request(
            record["request"]
        )

    except (TypeError, ValueError):
        return {
            "consumed": False,
            "reason": "INVALID_STORED_REQUEST"
        }

    if (
        request["request_fingerprint"]
        != fingerprint
    ):
        return {
            "consumed": False,
            "reason": "FINGERPRINT_MISMATCH"
        }

    with closing(
        connect_request_database()
    ) as connection:

        with connection:
            cursor = connection.execute("""
                UPDATE execution_requests
                SET status = ?,
                    consumed_at = ?
                WHERE request_id = ?
                  AND fingerprint = ?
                  AND status = ?
            """, (
                "CONSUMED",
                current_timestamp().isoformat(),
                request_id,
                fingerprint,
                "PENDING"
            ))

            updated = cursor.rowcount

    if updated != 1:
        return {
            "consumed": False,
            "reason": "REQUEST_ALREADY_CONSUMED"
        }

    return {
        "consumed": True,
        "reason": "REQUEST_CONSUMED"
    }