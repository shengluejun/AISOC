from copy import deepcopy
from uuid import uuid4
from types import MappingProxyType

from response.execution_request import (
    validate_execution_request,
    current_timestamp,
    is_request_expired,
    is_valid_fingerprint
)

from response.secure_tool_registry import (
    validate_identifier
)

from storage.audit_store import (
    write_audit_event
)


AUTHORIZATION_VERSION = "1.0"

MAX_SCOPE_EVIDENCE = 200

READ_TOOL_PERMISSIONS = MappingProxyType({
    "QUERY_EVENT": "event:read",
    "QUERY_ALERT": "alert:read",
    "QUERY_CASE": "case:read"
})

VALID_PERMISSIONS = frozenset(
    READ_TOOL_PERMISSIONS.values()
)

IDENTITY_FIELDS = frozenset({
    "principal_id",
    "authenticated",
    "permissions",
    "allowed_case_ids"
})

SCOPE_FIELDS = frozenset({
    "case_id",
    "alert_id",
    "proposal_id",
    "request_fingerprint",
    "evidence_ids"
})


# ==================================================
# Trusted Identity Validation
# ==================================================

def validate_identifier_list(values, max_items):
    if not isinstance(values, list):
        raise TypeError(
            "Identifiers must be a list."
        )

    if len(values) > max_items:
        raise ValueError(
            "Identifier limit exceeded."
        )

    if not all(
        validate_identifier(value)
        for value in values
    ):
        raise ValueError(
            "Invalid identifier in list."
        )

    if len(values) != len(set(values)):
        raise ValueError(
            "Duplicate identifiers."
        )

    return sorted(values)


def validate_trusted_identity(identity):
    if not isinstance(identity, dict):
        raise TypeError(
            "Invalid trusted identity."
        )

    if set(identity) != IDENTITY_FIELDS:
        raise ValueError(
            "Invalid identity fields."
        )

    if identity["authenticated"] is not True:
        raise ValueError(
            "Identity is not authenticated."
        )

    if not validate_identifier(
        identity["principal_id"]
    ):
        raise ValueError(
            "Invalid principal identifier."
        )

    permissions = identity["permissions"]

    if not isinstance(permissions, list):
        raise TypeError(
            "Permissions must be a list."
        )

    if not all(
        isinstance(permission, str)
        and permission in VALID_PERMISSIONS
        for permission in permissions
    ):
        raise ValueError(
            "Invalid identity permissions."
        )

    if len(permissions) != len(set(permissions)):
        raise ValueError(
            "Duplicate permissions."
        )

    allowed_case_ids = validate_identifier_list(
        identity["allowed_case_ids"],
        max_items=200
    )

    return {
        "principal_id": identity["principal_id"],
        "authenticated": True,
        "permissions": sorted(permissions),
        "allowed_case_ids": allowed_case_ids
    }


# ==================================================
# Trusted Scope Validation
# ==================================================

def validate_trusted_scope(scope):
    if not isinstance(scope, dict):
        raise TypeError(
            "Invalid trusted scope."
        )

    if set(scope) != SCOPE_FIELDS:
        raise ValueError(
            "Invalid scope fields."
        )

    for field in (
        "case_id",
        "alert_id",
        "proposal_id"
    ):
        if not validate_identifier(scope[field]):
            raise ValueError(
                f"Invalid scope identifier: {field}"
            )

    if not is_valid_fingerprint(
        scope["request_fingerprint"]
    ):
        raise ValueError(
            "Invalid scope fingerprint."
        )

    evidence_ids = validate_identifier_list(
        scope["evidence_ids"],
        max_items=MAX_SCOPE_EVIDENCE
    )

    return {
        "case_id": scope["case_id"],
        "alert_id": scope["alert_id"],
        "proposal_id": scope["proposal_id"],
        "request_fingerprint":
            scope["request_fingerprint"],
        "evidence_ids": evidence_ids
    }


# ==================================================
# Request Binding
# ==================================================

def verify_request_identity(request, identity):
    if (
        request["requested_by"]
        != identity["principal_id"]
    ):
        return False

    if (
        request["case_id"]
        not in identity["allowed_case_ids"]
    ):
        return False

    return True


def verify_request_binding(request, scope):
    binding_fields = (
        "case_id",
        "alert_id",
        "proposal_id",
        "request_fingerprint"
    )

    return all(
        request[field] == scope[field]
        for field in binding_fields
    )


# ==================================================
# Investigation Scope
# ==================================================

def verify_tool_scope(request, scope):
    tool_name = request["tool_name"]
    parameters = request["parameters"]

    if tool_name == "QUERY_EVENT":
        return (
            parameters["event_uid"]
            in scope["evidence_ids"]
        )

    if tool_name == "QUERY_ALERT":
        return (
            parameters["alert_id"]
            == scope["alert_id"]
        )

    if tool_name == "QUERY_CASE":
        return (
            parameters["case_id"]
            == scope["case_id"]
        )

    return False


# ==================================================
# Read Access Policy
# ==================================================

def evaluate_read_access_policy(
    request,
    identity,
    scope
):
    profile = request["security_profile"]

    if profile["enabled"] is not True:
        return {
            "allowed": False,
            "reason": "TOOL_DISABLED"
        }

    if profile["read_only"] is not True:
        return {
            "allowed": False,
            "reason": "RESPONSE_NOT_PERMITTED"
        }

    if profile["category"] != "READ_ONLY":
        return {
            "allowed": False,
            "reason": "INVALID_TOOL_CATEGORY"
        }

    permission = READ_TOOL_PERMISSIONS.get(
        request["tool_name"]
    )

    if permission is None:
        return {
            "allowed": False,
            "reason": "UNKNOWN_READ_PERMISSION"
        }

    if not verify_request_identity(
        request,
        identity
    ):
        return {
            "allowed": False,
            "reason": "IDENTITY_MISMATCH"
        }

    if not verify_request_binding(
        request,
        scope
    ):
        return {
            "allowed": False,
            "reason": "REQUEST_BINDING_MISMATCH"
        }

    if permission not in identity["permissions"]:
        return {
            "allowed": False,
            "reason": "PERMISSION_DENIED"
        }

    if not verify_tool_scope(request, scope):
        return {
            "allowed": False,
            "reason": "TARGET_OUTSIDE_SCOPE"
        }

    return {
        "allowed": True,
        "reason": "READ_POLICY_SATISFIED"
    }


# ==================================================
# Authorization Record
# ==================================================

def build_authorization_result(
    request,
    status,
    reason,
    request_validated=False,
    identity_verified=False,
    scope_verified=False,
    policy_evaluated=False,
    policy_allowed=False
):
    request = request if isinstance(
        request, dict
    ) else {}

    return {
        "authorization_version":
            AUTHORIZATION_VERSION,
        "authorization_id": uuid4().hex,
        "request_id": request.get("request_id"),
        "request_fingerprint": request.get(
            "request_fingerprint"
        ),
        "case_id": request.get("case_id"),
        "alert_id": request.get("alert_id"),
        "proposal_id": request.get("proposal_id"),
        "tool_name": request.get("tool_name"),
        "requested_by": request.get("requested_by"),
        "evaluated_at":
            current_timestamp().isoformat(),
        "expires_at": request.get("expires_at"),
        "status": status,
        "reason": reason,
        "request_validated": request_validated,
        "identity_verified": identity_verified,
        "scope_verified": scope_verified,
        "policy_evaluated": policy_evaluated,
        "policy_allowed": policy_allowed,
        "audit_written": False,
        "execution_allowed": False,
        "response_execution_allowed": False
    }


# ==================================================
# Authorization Audit
# ==================================================

def audit_authorization(result):
    snapshot = deepcopy(result)

    if snapshot["status"] == "READ_ACCESS_ALLOWED":
        event_type = "S6_AUTHORIZATION_ALLOWED"
    else:
        event_type = "S6_AUTHORIZATION_DENIED"

    case_id = snapshot.get("case_id")

    if not validate_identifier(case_id):
        case_id = None

    details = {
        "authorization_id":
            snapshot["authorization_id"],
        "status": snapshot["status"],
        "reason": snapshot["reason"],
        "request_validated":
            snapshot["request_validated"],
        "identity_verified":
            snapshot["identity_verified"],
        "scope_verified":
            snapshot["scope_verified"],
        "policy_evaluated":
            snapshot["policy_evaluated"],
        "policy_allowed":
            snapshot["policy_allowed"],
        "execution_allowed": False,
        "response_execution_allowed": False
    }

    for field in (
        "request_id",
        "alert_id",
        "proposal_id",
        "tool_name",
        "requested_by"
    ):
        value = snapshot.get(field)

        if validate_identifier(value):
            details[field] = value

    fingerprint = snapshot.get(
        "request_fingerprint"
    )

    if is_valid_fingerprint(fingerprint):
        details["request_fingerprint"] = fingerprint

    try:
        write_audit_event(
            event_type,
            details,
            case_id
        )

    except Exception:
        snapshot["status"] = "AUDIT_FAILED"
        snapshot["reason"] = "AUDIT_WRITE_FAILED"
        snapshot["audit_written"] = False
        snapshot["execution_allowed"] = False

        return snapshot

    snapshot["audit_written"] = True

    return snapshot


# ==================================================
# Authorization Entry Point
# ==================================================

def authorize_execution_request(
    request,
    identity_lookup,
    scope_lookup
):
    try:
        validated = validate_execution_request(
            request
        )

    except Exception:
        return audit_authorization(
            build_authorization_result(
                {},
                status="DENIED",
                reason="INVALID_EXECUTION_REQUEST"
            )
        )

    profile = validated["security_profile"]

    if profile["enabled"] is not True:
        return audit_authorization(
            build_authorization_result(
                validated,
                status="DENIED",
                reason="TOOL_DISABLED",
                request_validated=True
            )
        )

    if profile["category"] != "READ_ONLY":
        return audit_authorization(
            build_authorization_result(
                validated,
                status="DENIED",
                reason="RESPONSE_NOT_ENABLED",
                request_validated=True
            )
        )

    if (
        not callable(identity_lookup)
        or not callable(scope_lookup)
    ):
        return audit_authorization(
            build_authorization_result(
                validated,
                status="DENIED",
                reason="TRUSTED_PROVIDER_UNAVAILABLE",
                request_validated=True
            )
        )

    # Load identity from trusted application layer.

    try:
        identity = validate_trusted_identity(
            deepcopy(identity_lookup())
        )

    except Exception:
        return audit_authorization(
            build_authorization_result(
                validated,
                status="DENIED",
                reason="IDENTITY_VERIFICATION_FAILED",
                request_validated=True
            )
        )

    if not verify_request_identity(
        validated,
        identity
    ):
        return audit_authorization(
            build_authorization_result(
                validated,
                status="DENIED",
                reason="IDENTITY_OR_CASE_ACCESS_DENIED",
                request_validated=True
            )
        )

    # Load original scope from trusted records.

    try:
        scope = validate_trusted_scope(
            deepcopy(
                scope_lookup(
                    validated["case_id"],
                    validated["proposal_id"]
                )
            )
        )

    except Exception:
        return audit_authorization(
            build_authorization_result(
                validated,
                status="DENIED",
                reason="SCOPE_VERIFICATION_FAILED",
                request_validated=True,
                identity_verified=True
            )
        )

    if not verify_request_binding(
        validated,
        scope
    ):
        return audit_authorization(
            build_authorization_result(
                validated,
                status="DENIED",
                reason="REQUEST_BINDING_MISMATCH",
                request_validated=True,
                identity_verified=True
            )
        )

    if not verify_tool_scope(validated, scope):
        return audit_authorization(
            build_authorization_result(
                validated,
                status="DENIED",
                reason="TARGET_OUTSIDE_SCOPE",
                request_validated=True,
                identity_verified=True
            )
        )

    policy = evaluate_read_access_policy(
        validated,
        identity,
        scope
    )

    if policy["allowed"] is not True:
        return audit_authorization(
            build_authorization_result(
                validated,
                status="DENIED",
                reason=policy["reason"],
                request_validated=True,
                identity_verified=True,
                scope_verified=True,
                policy_evaluated=True
            )
        )

    # Recheck expiration after external lookups.

    if is_request_expired(validated):
        return audit_authorization(
            build_authorization_result(
                validated,
                status="DENIED",
                reason="REQUEST_EXPIRED",
                request_validated=True,
                identity_verified=True,
                scope_verified=True,
                policy_evaluated=True,
                policy_allowed=True
            )
        )

    return audit_authorization(
        build_authorization_result(
            validated,
            status="READ_ACCESS_ALLOWED",
            reason="AUTHORIZATION_CHECKS_PASSED",
            request_validated=True,
            identity_verified=True,
            scope_verified=True,
            policy_evaluated=True,
            policy_allowed=True
        )
    )


# ==================================================
# Authorization Summary
# ==================================================

def build_authorization_summary(result):
    if not isinstance(result, dict):
        raise TypeError(
            "Invalid authorization result."
        )

    return {
        "authorization_id":
            result["authorization_id"],
        "request_id": result["request_id"],
        "tool_name": result["tool_name"],
        "status": result["status"],
        "reason": result["reason"],
        "identity_verified":
            result["identity_verified"],
        "scope_verified":
            result["scope_verified"],
        "policy_allowed":
            result["policy_allowed"],
        "audit_written":
            result["audit_written"],
        "execution_allowed": False,
        "response_execution_allowed": False
    }