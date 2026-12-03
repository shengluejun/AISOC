import json

from copy import deepcopy
from uuid import uuid4
from hashlib import sha256
from hmac import compare_digest
from datetime import datetime, timezone, timedelta

from response.secure_tool_registry import (
    REGISTRY_VERSION,
    validate_identifier,
    inspect_tool_request
)


REQUEST_VERSION = "1.0"

DEFAULT_TTL_SECONDS = 300
MAX_TTL_SECONDS = 900
MIN_TTL_SECONDS = 1

MAX_REASON_LENGTH = 1000

VALID_REQUEST_STATUS = "PENDING_AUTHORIZATION"

FINGERPRINT_FIELDS = (
    "request_version",
    "registry_version",
    "request_id",
    "case_id",
    "alert_id",
    "proposal_id",
    "requested_by",
    "tool_name",
    "parameters",
    "security_profile",
    "reason",
    "created_at",
    "expires_at",
    "ttl_seconds",
    "status",
    "policy_status",
    "approval_status",
    "execution_status",
    "execution_allowed"
)

REQUIRED_REQUEST_FIELDS = frozenset(
    FINGERPRINT_FIELDS
) | frozenset({
    "request_fingerprint"
})


# ==================================================
# Timestamp Utilities
# ==================================================

def current_timestamp():
    return datetime.now(timezone.utc)


def parse_request_timestamp(value):
    if not isinstance(value, str):
        raise TypeError(
            "Timestamp must be a string."
        )

    try:
        parsed = datetime.fromisoformat(value)

    except ValueError as exc:
        raise ValueError(
            "Invalid request timestamp."
        ) from exc

    if (
        parsed.tzinfo is None
        or parsed.utcoffset() is None
    ):
        raise ValueError(
            "Timestamp must include timezone."
        )

    return parsed.astimezone(timezone.utc)


def validate_ttl(ttl_seconds):
    if type(ttl_seconds) is not int:
        raise TypeError(
            "TTL must be an integer."
        )

    if not (
        MIN_TTL_SECONDS
        <= ttl_seconds
        <= MAX_TTL_SECONDS
    ):
        raise ValueError(
            "TTL exceeds allowed range."
        )

    return ttl_seconds


# ==================================================
# Request Metadata Validation
# ==================================================

def validate_request_identity(
    case_id,
    alert_id,
    proposal_id,
    requested_by
):
    identifiers = {
        "case_id": case_id,
        "alert_id": alert_id,
        "proposal_id": proposal_id,
        "requested_by": requested_by
    }

    for name, value in identifiers.items():
        if not validate_identifier(value):
            raise ValueError(
                f"Invalid identifier: {name}"
            )

    return identifiers


def validate_reason(reason):
    if not isinstance(reason, str):
        raise TypeError(
            "Reason must be a string."
        )

    reason = reason.strip()

    if not reason:
        raise ValueError(
            "Execution reason is required."
        )

    if len(reason) > MAX_REASON_LENGTH:
        raise ValueError(
            "Execution reason is too long."
        )

    if not reason.isprintable():
        raise ValueError(
            "Reason contains invalid characters."
        )

    return reason


# ==================================================
# Request Fingerprint
# ==================================================

def build_fingerprint_payload(request):
    if not isinstance(request, dict):
        raise TypeError(
            "Request must be a dictionary."
        )

    payload = {}

    for field in FINGERPRINT_FIELDS:
        if field not in request:
            raise ValueError(
                f"Missing fingerprint field: {field}"
            )

        payload[field] = deepcopy(
            request[field]
        )

    return payload


def calculate_request_fingerprint(request):
    payload = build_fingerprint_payload(
        request
    )

    serialized = json.dumps(
        payload,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False
    )

    return sha256(
        serialized.encode("utf-8")
    ).hexdigest()


def is_valid_fingerprint(value):
    if not isinstance(value, str):
        return False

    if len(value) != 64:
        return False

    return all(
        character in "0123456789abcdef"
        for character in value
    )


def verify_request_fingerprint(request):
    if not isinstance(request, dict):
        return False

    supplied = request.get(
        "request_fingerprint"
    )

    if not is_valid_fingerprint(supplied):
        return False

    try:
        expected = calculate_request_fingerprint(
            request
        )

    except (TypeError, ValueError):
        return False

    return compare_digest(
        supplied,
        expected
    )


# ==================================================
# Request Builder
# ==================================================

def build_execution_request(
    case_id,
    alert_id,
    proposal_id,
    requested_by,
    tool_name,
    parameters,
    reason,
    ttl_seconds=DEFAULT_TTL_SECONDS
):
    identity = validate_request_identity(
        case_id=case_id,
        alert_id=alert_id,
        proposal_id=proposal_id,
        requested_by=requested_by
    )

    reason = validate_reason(reason)

    ttl_seconds = validate_ttl(
        ttl_seconds
    )

    inspection = inspect_tool_request(
        tool_name=tool_name,
        parameters=parameters
    )

    created_at = current_timestamp()

    expires_at = (
        created_at
        + timedelta(seconds=ttl_seconds)
    )

    request = {
        "request_version": REQUEST_VERSION,
        "registry_version": REGISTRY_VERSION,
        "request_id": uuid4().hex,
        **identity,
        "tool_name": inspection["tool_name"],
        "parameters": deepcopy(
            inspection["parameters"]
        ),
        "security_profile": deepcopy(
            inspection["security_profile"]
        ),
        "reason": reason,
        "created_at": created_at.isoformat(),
        "expires_at": expires_at.isoformat(),
        "ttl_seconds": ttl_seconds,
        "status": VALID_REQUEST_STATUS,
        "policy_status": "NOT_EVALUATED",
        "approval_status": "NOT_EVALUATED",
        "execution_status": "NOT_EXECUTED",
        "execution_allowed": False
    }

    request["request_fingerprint"] = (
        calculate_request_fingerprint(request)
    )

    return request


# ==================================================
# Request Lifetime
# ==================================================

def get_request_lifetime(request):
    created_at = parse_request_timestamp(
        request["created_at"]
    )

    expires_at = parse_request_timestamp(
        request["expires_at"]
    )

    return (
        expires_at - created_at
    ).total_seconds()


def is_request_expired(request):
    expires_at = parse_request_timestamp(
        request["expires_at"]
    )

    return current_timestamp() >= expires_at


def get_remaining_seconds(request):
    expires_at = parse_request_timestamp(
        request["expires_at"]
    )

    remaining = (
        expires_at - current_timestamp()
    ).total_seconds()

    return max(0.0, remaining)


def validate_request_lifetime(request):
    ttl_seconds = validate_ttl(
        request["ttl_seconds"]
    )

    created_at = parse_request_timestamp(
        request["created_at"]
    )

    expires_at = parse_request_timestamp(
        request["expires_at"]
    )

    if expires_at <= created_at:
        raise ValueError(
            "Invalid request lifetime."
        )

    if created_at > current_timestamp():
        raise ValueError(
            "Request creation time is in the future."
        )

    actual_ttl = get_request_lifetime(
        request
    )

    if actual_ttl != ttl_seconds:
        raise ValueError(
            "Request lifetime mismatch."
        )

    if is_request_expired(request):
        raise ValueError(
            "Execution request has expired."
        )

    return True


# ==================================================
# Request Schema Validation
# ==================================================

def validate_request_schema(request):
    if not isinstance(request, dict):
        raise TypeError(
            "Request must be a dictionary."
        )

    actual_fields = set(request)

    missing_fields = (
        REQUIRED_REQUEST_FIELDS
        - actual_fields
    )

    unexpected_fields = (
        actual_fields
        - REQUIRED_REQUEST_FIELDS
    )

    if missing_fields:
        raise ValueError(
            "Missing required request fields."
        )

    if unexpected_fields:
        raise ValueError(
            "Unexpected request fields."
        )

    if request["request_version"] != REQUEST_VERSION:
        raise ValueError(
            "Unsupported request version."
        )

    if request["registry_version"] != REGISTRY_VERSION:
        raise ValueError(
            "Registry version mismatch."
        )

    request_id = request["request_id"]

    if (
        not isinstance(request_id, str)
        or len(request_id) != 32
        or not all(
            character in "0123456789abcdef"
            for character in request_id
        )
    ):
        raise ValueError(
            "Invalid request identifier."
        )

    validate_request_identity(
        case_id=request["case_id"],
        alert_id=request["alert_id"],
        proposal_id=request["proposal_id"],
        requested_by=request["requested_by"]
    )

    normalized_reason = validate_reason(
        request["reason"]
    )

    if normalized_reason != request["reason"]:
        raise ValueError(
            "Request reason is not normalized."
        )

    return True


# ==================================================
# Request Security Validation
# ==================================================

def validate_request_security(request):
    inspection = inspect_tool_request(
        tool_name=request["tool_name"],
        parameters=request["parameters"]
    )

    expected_profile = inspection[
        "security_profile"
    ]

    supplied_profile = request[
        "security_profile"
    ]

    if not isinstance(supplied_profile, dict):
        raise TypeError(
            "Invalid security profile."
        )

    if set(supplied_profile) != set(expected_profile):
        raise ValueError(
            "Invalid security profile fields."
        )

    for field, expected in expected_profile.items():
        supplied = supplied_profile[field]

        if (
            type(supplied) is not type(expected)
            or supplied != expected
        ):
            raise ValueError(
                f"Security profile mismatch: {field}"
            )

    if (
        request["parameters"]
        != inspection["parameters"]
    ):
        raise ValueError(
            "Request parameters are not normalized."
        )

    expected_statuses = {
        "status": VALID_REQUEST_STATUS,
        "policy_status": "NOT_EVALUATED",
        "approval_status": "NOT_EVALUATED",
        "execution_status": "NOT_EXECUTED"
    }

    for field, expected in expected_statuses.items():
        if request[field] != expected:
            raise ValueError(
                f"Invalid request status: {field}"
            )

    if request["execution_allowed"] is not False:
        raise ValueError(
            "Unauthorized execution permission."
        )

    return True


# ==================================================
# Complete Request Validation
# ==================================================

def validate_execution_request(request):
    if not isinstance(request, dict):
        raise TypeError(
            "Request must be a dictionary."
        )

    snapshot = deepcopy(request)

    validate_request_schema(snapshot)

    validate_request_security(snapshot)

    validate_request_lifetime(snapshot)

    if not verify_request_fingerprint(snapshot):
        raise ValueError(
            "Request fingerprint mismatch."
        )

    return snapshot


# ==================================================
# Authorization Preparation
# ==================================================

def prepare_authorization_request(request):
    validated = validate_execution_request(
        request
    )

    profile = validated[
        "security_profile"
    ]

    if profile["enabled"]:
        status = "READY_FOR_POLICY_EVALUATION"
        reason = "REQUEST_VALIDATED"

    else:
        status = "TOOL_DISABLED"
        reason = "TOOL_NOT_ENABLED"

    return {
        "request_version": REQUEST_VERSION,
        "request_id": validated["request_id"],
        "request_fingerprint": validated[
            "request_fingerprint"
        ],
        "case_id": validated["case_id"],
        "alert_id": validated["alert_id"],
        "proposal_id": validated["proposal_id"],
        "tool_name": validated["tool_name"],
        "status": status,
        "reason": reason,
        "request_validated": True,
        "tool_enabled": profile["enabled"],
        "policy_check_required": True,
        "scope_check_required": True,
        "human_approval_required": profile[
            "human_approval_required"
        ],
        "audit_required": True,
        "remaining_seconds": get_remaining_seconds(
            validated
        ),
        "policy_evaluated": False,
        "approval_verified": False,
        "execution_allowed": False
    }


# ==================================================
# Request Summary
# ==================================================

def build_request_summary(request):
    validated = validate_execution_request(
        request
    )

    profile = validated[
        "security_profile"
    ]

    return {
        "request_id": validated["request_id"],
        "case_id": validated["case_id"],
        "alert_id": validated["alert_id"],
        "proposal_id": validated["proposal_id"],
        "tool_name": validated["tool_name"],
        "category": profile["category"],
        "risk_level": profile["risk_level"],
        "tool_enabled": profile["enabled"],
        "created_at": validated["created_at"],
        "expires_at": validated["expires_at"],
        "remaining_seconds": get_remaining_seconds(
            validated
        ),
        "status": validated["status"],
        "policy_status": validated["policy_status"],
        "approval_status": validated["approval_status"],
        "execution_status": validated["execution_status"],
        "execution_allowed": False
    }