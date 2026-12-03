import json

from copy import deepcopy
from threading import Lock
from types import MappingProxyType
from time import monotonic
from datetime import timedelta

from investigation.data_protection import redact_text

from response.execution_request import (
    validate_execution_request,
    current_timestamp,
    parse_request_timestamp,
    is_request_expired
)

from response.execution_authorization import (
    authorize_execution_request
)

from storage.audit_store import (
    write_audit_event
)


EXECUTOR_VERSION = "1.0"

MAX_RESULT_BYTES = 32768
MAX_TEXT_LENGTH = 1000
MAX_LIST_ITEMS = 200
MAX_TRACKED_REQUESTS = 10000

REPLAY_RETENTION_SECONDS = 1800

DEFAULT_TIMEOUT_SECONDS = 10
MAX_TIMEOUT_SECONDS = 30


# ==================================================
# Fixed Tool Definitions
# ==================================================

TOOL_TARGET_FIELDS = MappingProxyType({
    "QUERY_EVENT": "event_uid",
    "QUERY_ALERT": "alert_id",
    "QUERY_CASE": "case_id"
})

EVENT_OUTPUT_FIELDS = (
    "event_uid",
    "timestamp",
    "source",
    "event_type",
    "host",
    "src_ip",
    "dst_ip",
    "user",
    "severity",
    "process_id",
    "process_name"
)

ALERT_OUTPUT_FIELDS = (
    "alert_id",
    "title",
    "severity",
    "source",
    "timestamp",
    "status",
    "related_ips",
    "related_users",
    "related_hosts"
)

CASE_OUTPUT_FIELDS = (
    "case_id",
    "title",
    "source",
    "status",
    "created_at",
    "updated_at"
)

TOOL_OUTPUT_FIELDS = MappingProxyType({
    "QUERY_EVENT": EVENT_OUTPUT_FIELDS,
    "QUERY_ALERT": ALERT_OUTPUT_FIELDS,
    "QUERY_CASE": CASE_OUTPUT_FIELDS
})


# ==================================================
# Replay Protection
# ==================================================

_CONSUMED_REQUESTS = {}

_REQUEST_LOCK = Lock()


def remove_expired_request_records(now):
    expired_ids = [
        request_id
        for request_id, record
        in _CONSUMED_REQUESTS.items()
        if record["retain_until"] <= now
    ]

    for request_id in expired_ids:
        del _CONSUMED_REQUESTS[request_id]


def reserve_execution_request(request):
    request_id = request["request_id"]

    with _REQUEST_LOCK:
        now = current_timestamp()

        remove_expired_request_records(now)

        if is_request_expired(request):
            return {
                "reserved": False,
                "reason": "REQUEST_EXPIRED"
            }

        if request_id in _CONSUMED_REQUESTS:
            return {
                "reserved": False,
                "reason": "REQUEST_ALREADY_CONSUMED"
            }

        if (
            len(_CONSUMED_REQUESTS)
            >= MAX_TRACKED_REQUESTS
        ):
            return {
                "reserved": False,
                "reason": "REPLAY_STORE_LIMIT_REACHED"
            }

        expires_at = parse_request_timestamp(
            request["expires_at"]
        )

        retain_until = max(
            expires_at,
            now + timedelta(
                seconds=REPLAY_RETENTION_SECONDS
            )
        )

        _CONSUMED_REQUESTS[request_id] = {
            "request_fingerprint":
                request["request_fingerprint"],
            "reserved_at": now,
            "retain_until": retain_until
        }

        return {
            "reserved": True,
            "reason": "REQUEST_RESERVED"
        }


# ==================================================
# Timeout Validation
# ==================================================

def validate_execution_timeout(timeout_seconds):
    if type(timeout_seconds) is not int:
        raise TypeError(
            "Timeout must be an integer."
        )

    if not (
        1 <= timeout_seconds <= MAX_TIMEOUT_SECONDS
    ):
        raise ValueError(
            "Invalid execution timeout."
        )

    return timeout_seconds


def has_execution_timed_out(deadline):
    return monotonic() >= deadline


# ==================================================
# Trusted Tool Providers
# ==================================================

def validate_tool_providers(providers):
    if not isinstance(providers, dict):
        raise TypeError(
            "Tool providers must be a dictionary."
        )

    if set(providers) != set(TOOL_TARGET_FIELDS):
        raise ValueError(
            "Invalid tool provider fields."
        )

    for tool_name, provider in providers.items():
        if not callable(provider):
            raise TypeError(
                f"Invalid provider: {tool_name}"
            )

    return MappingProxyType(dict(providers))


# ==================================================
# Output Sanitization
# ==================================================

def sanitize_text(value):
    if not isinstance(value, str):
        raise TypeError(
            "Expected string output."
        )

    # Detect credentials before removing whitespace and before clipping text.
    redacted, _ = redact_text(value)
    cleaned = "".join(
        character
        for character in redacted
        if character.isprintable()
    )
    if cleaned != redacted:
        cleaned, _ = redact_text(cleaned)

    return cleaned[:MAX_TEXT_LENGTH]


def sanitize_output_value(value):
    if value is None:
        return None

    if type(value) is bool:
        return value

    if type(value) is int:
        if value.bit_length() > 64:
            raise ValueError(
                "Integer output exceeds limit."
            )

        return value

    if isinstance(value, str):
        return sanitize_text(value)

    if isinstance(value, list):
        if len(value) > MAX_LIST_ITEMS:
            raise ValueError(
                "Output list exceeds limit."
            )

        sanitized = []

        for item in value:
            if not isinstance(item, str):
                raise ValueError(
                    "Unsupported list item."
                )

            sanitized.append(
                sanitize_text(item)
            )

        return sanitized

    raise ValueError(
        "Unsupported output value."
    )


def sanitize_tool_output(tool_name, record):
    if tool_name not in TOOL_OUTPUT_FIELDS:
        raise ValueError(
            "Unknown output schema."
        )

    if not isinstance(record, dict):
        raise TypeError(
            "Tool output must be a dictionary."
        )

    allowed_fields = TOOL_OUTPUT_FIELDS[
        tool_name
    ]

    sanitized = {}

    for field in allowed_fields:
        if field not in record:
            continue

        sanitized[field] = sanitize_output_value(
            record[field]
        )

    serialized = json.dumps(
        sanitized,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":")
    )

    result_size = len(
        serialized.encode("utf-8")
    )

    if result_size > MAX_RESULT_BYTES:
        raise ValueError(
            "Tool output exceeds size limit."
        )

    return sanitized


# ==================================================
# Tool Output Identity
# ==================================================

def verify_output_identity(request, record):
    if not isinstance(record, dict):
        return False

    tool_name = request["tool_name"]

    target_field = TOOL_TARGET_FIELDS.get(
        tool_name
    )

    if target_field is None:
        return False

    expected_target = request[
        "parameters"
    ][target_field]

    actual_target = record.get(
        target_field
    )

    return (
        isinstance(actual_target, str)
        and actual_target == expected_target
    )


# ==================================================
# Fixed Tool Dispatch
# ==================================================

def dispatch_read_only_tool(request, providers):
    tool_name = request["tool_name"]

    if tool_name not in TOOL_TARGET_FIELDS:
        raise ValueError(
            "Tool execution is not permitted."
        )

    profile = request["security_profile"]

    if profile["enabled"] is not True:
        raise ValueError(
            "Tool is disabled."
        )

    if profile["read_only"] is not True:
        raise ValueError(
            "Response execution is prohibited."
        )

    if profile["category"] != "READ_ONLY":
        raise ValueError(
            "Invalid tool category."
        )

    target_field = TOOL_TARGET_FIELDS[
        tool_name
    ]

    target = request["parameters"][
        target_field
    ]

    provider = providers[tool_name]

    record = provider(target)

    if record is None:
        return None

    if not verify_output_identity(
        request,
        record
    ):
        raise ValueError(
            "Tool output identity mismatch."
        )

    sanitized = sanitize_tool_output(
        tool_name,
        record
    )

    if not verify_output_identity(
        request,
        sanitized
    ):
        raise ValueError(
            "Sanitized identity mismatch."
        )

    return sanitized


# ==================================================
# Execution Result
# ==================================================

def build_execution_result(
    request,
    status,
    reason,
    authorization=None,
    data=None,
    request_consumed=False,
    tool_invoked=False
):
    request = (
        request
        if isinstance(request, dict)
        else {}
    )

    authorization = (
        authorization
        if isinstance(authorization, dict)
        else {}
    )

    return {
        "executor_version": EXECUTOR_VERSION,
        "request_id": request.get("request_id"),
        "request_fingerprint": request.get(
            "request_fingerprint"
        ),
        "authorization_id": authorization.get(
            "authorization_id"
        ),
        "case_id": request.get("case_id"),
        "alert_id": request.get("alert_id"),
        "proposal_id": request.get("proposal_id"),
        "tool_name": request.get("tool_name"),
        "status": status,
        "reason": reason,
        "success": False,
        "data": deepcopy(data),
        "request_consumed": request_consumed,
        "tool_invoked": tool_invoked,
        "read_only": True,
        "response_execution_allowed": False,
        "output_trusted_as_instruction": False,
        "audit_written": False,
        "finished_at":
            current_timestamp().isoformat()
    }


# ==================================================
# Execution Audit
# ==================================================

def write_execution_audit(
    event_type,
    request,
    authorization=None,
    status=None,
    reason=None
):
    authorization = (
        authorization
        if isinstance(authorization, dict)
        else {}
    )

    details = {
        "executor_version": EXECUTOR_VERSION,
        "request_id": request.get("request_id"),
        "request_fingerprint": request.get(
            "request_fingerprint"
        ),
        "authorization_id": authorization.get(
            "authorization_id"
        ),
        "tool_name": request.get("tool_name"),
        "alert_id": request.get("alert_id"),
        "proposal_id": request.get("proposal_id"),
        "status": status,
        "reason": reason,
        "read_only": True,
        "response_execution_allowed": False
    }

    write_audit_event(
        event_type,
        details,
        request.get("case_id")
    )


def finalize_execution(
    request,
    result,
    authorization=None
):
    snapshot = deepcopy(result)

    try:
        write_execution_audit(
            "S6_TOOL_EXECUTION_FINISHED",
            request,
            authorization=authorization,
            status=snapshot["status"],
            reason=snapshot["reason"]
        )

    except Exception:
        snapshot["status"] = "AUDIT_FAILED"
        snapshot["reason"] = "FINAL_AUDIT_FAILED"
        snapshot["success"] = False
        snapshot["audit_written"] = False
        snapshot["data"] = None

        return snapshot

    snapshot["audit_written"] = True

    snapshot["success"] = (
        snapshot["status"] == "COMPLETED"
    )

    if not snapshot["success"]:
        snapshot["data"] = None

    return snapshot


# ==================================================
# Failure Handling
# ==================================================

def deny_execution(
    request,
    reason,
    authorization=None,
    status="DENIED",
    request_consumed=False,
    tool_invoked=False
):
    result = build_execution_result(
        request,
        status=status,
        reason=reason,
        authorization=authorization,
        request_consumed=request_consumed,
        tool_invoked=tool_invoked
    )

    return finalize_execution(
        request,
        result,
        authorization
    )


# ==================================================
# Secure Execution Entry Point
# ==================================================

def execute_secure_tool(
    request,
    identity_lookup,
    scope_lookup,
    providers,
    timeout_seconds=DEFAULT_TIMEOUT_SECONDS
):
    try:
        timeout_seconds = (
            validate_execution_timeout(
                timeout_seconds
            )
        )

        validated = validate_execution_request(
            request
        )

    except Exception:
        return deny_execution(
            {},
            reason="INVALID_EXECUTION_REQUEST"
        )

    deadline = monotonic() + timeout_seconds

    # Validate trusted provider configuration.

    try:
        trusted_providers = (
            validate_tool_providers(providers)
        )

    except Exception:
        return deny_execution(
            validated,
            reason="INVALID_TOOL_PROVIDERS"
        )

    # Response tools remain disabled.

    if (
        validated["tool_name"]
        not in TOOL_TARGET_FIELDS
    ):
        return deny_execution(
            validated,
            reason="TOOL_NOT_PERMITTED"
        )

    # Re-authorize using trusted providers.

    try:
        authorization = (
            authorize_execution_request(
                validated,
                identity_lookup,
                scope_lookup
            )
        )

    except Exception:
        return deny_execution(
            validated,
            reason="AUTHORIZATION_FAILED"
        )

    if (
        authorization.get("status")
        != "READ_ACCESS_ALLOWED"
        or authorization.get(
            "audit_written"
        ) is not True
        or authorization.get(
            "policy_allowed"
        ) is not True
        or authorization.get(
            "identity_verified"
        ) is not True
        or authorization.get(
            "scope_verified"
        ) is not True
        or authorization.get(
            "request_validated"
        ) is not True
        or authorization.get(
            "execution_allowed"
        ) is not False
        or authorization.get(
            "response_execution_allowed"
        ) is not False
    ):
        return deny_execution(
            validated,
            reason="AUTHORIZATION_DENIED",
            authorization=authorization
        )

    # Verify authorization binding.

    binding_fields = (
        "request_id",
        "request_fingerprint",
        "case_id",
        "alert_id",
        "proposal_id",
        "tool_name",
        "requested_by",
        "expires_at"
    )

    if not all(
        authorization.get(field)
        == validated[field]
        for field in binding_fields
    ):
        return deny_execution(
            validated,
            reason="AUTHORIZATION_BINDING_MISMATCH",
            authorization=authorization
        )

    if is_request_expired(validated):
        return deny_execution(
            validated,
            reason="REQUEST_EXPIRED",
            authorization=authorization
        )

    if has_execution_timed_out(deadline):
        return deny_execution(
            validated,
            reason="TIME_BUDGET_EXHAUSTED",
            authorization=authorization,
            status="TIMEOUT"
        )

    # Reserve request before invoking any tool.

    reservation = reserve_execution_request(
        validated
    )

    if reservation["reserved"] is not True:
        return deny_execution(
            validated,
            reason=reservation["reason"],
            authorization=authorization
        )

    # Audit before tool invocation.

    try:
        write_execution_audit(
            "S6_TOOL_EXECUTION_STARTED",
            validated,
            authorization=authorization,
            status="STARTED"
        )

    except Exception:
        return deny_execution(
            validated,
            reason="PRE_EXECUTION_AUDIT_FAILED",
            authorization=authorization,
            status="AUDIT_FAILED",
            request_consumed=True
        )

    # Recheck time immediately before dispatch.

    if is_request_expired(validated):
        return deny_execution(
            validated,
            reason="REQUEST_EXPIRED",
            authorization=authorization,
            request_consumed=True
        )

    if has_execution_timed_out(deadline):
        return deny_execution(
            validated,
            reason="TIME_BUDGET_EXHAUSTED",
            authorization=authorization,
            status="TIMEOUT",
            request_consumed=True
        )

    # Execute fixed read-only tool.

    try:
        data = dispatch_read_only_tool(
            validated,
            trusted_providers
        )

    except Exception:
        return deny_execution(
            validated,
            reason="TOOL_EXECUTION_FAILED",
            authorization=authorization,
            status="FAILED",
            request_consumed=True,
            tool_invoked=True
        )

    # Discard results if time budget is exhausted.

    if has_execution_timed_out(deadline):
        return deny_execution(
            validated,
            reason="TIME_BUDGET_EXHAUSTED",
            authorization=authorization,
            status="TIMEOUT",
            request_consumed=True,
            tool_invoked=True
        )

    if is_request_expired(validated):
        return deny_execution(
            validated,
            reason="REQUEST_EXPIRED_DURING_EXECUTION",
            authorization=authorization,
            request_consumed=True,
            tool_invoked=True
        )

    if data is None:
        return deny_execution(
            validated,
            reason="RECORD_NOT_FOUND",
            authorization=authorization,
            status="NOT_FOUND",
            request_consumed=True,
            tool_invoked=True
        )

    result = build_execution_result(
        validated,
        status="COMPLETED",
        reason="READ_ONLY_TOOL_COMPLETED",
        authorization=authorization,
        data=data,
        request_consumed=True,
        tool_invoked=True
    )

    final_result = finalize_execution(
        validated,
        result,
        authorization
    )

    # Final expiry check before releasing data.

    if final_result["success"]:
        if (
            is_request_expired(validated)
            or has_execution_timed_out(deadline)
        ):
            return deny_execution(
                validated,
                reason="RESULT_RELEASE_EXPIRED",
                authorization=authorization,
                status="TIMEOUT",
                request_consumed=True,
                tool_invoked=True
            )

    return final_result


# ==================================================
# Execution Summary
# ==================================================

def build_execution_summary(result):
    if not isinstance(result, dict):
        raise TypeError(
            "Invalid execution result."
        )

    return {
        "request_id": result["request_id"],
        "authorization_id":
            result["authorization_id"],
        "tool_name": result["tool_name"],
        "status": result["status"],
        "reason": result["reason"],
        "success": result["success"],
        "request_consumed":
            result["request_consumed"],
        "tool_invoked": result["tool_invoked"],
        "audit_written": result["audit_written"],
        "read_only": True,
        "response_execution_allowed": False
    }