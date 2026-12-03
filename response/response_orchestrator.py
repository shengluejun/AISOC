from copy import deepcopy
from uuid import uuid4

from storage.event_store import get_event

from storage.case_manager import load_case

from storage.audit_store import write_audit_event

from storage.investigation_plan_store import (
    load_investigation_plans
)

from storage.execution_request_store import (
    save_execution_request,
    load_execution_request,
    consume_execution_request
)

from response.execution_request import (
    build_execution_request,
    validate_execution_request
)

from response.execution_authorization import (
    validate_trusted_identity,
    validate_trusted_scope,
    verify_request_identity,
    verify_request_binding,
    evaluate_read_access_policy
)

from response.secure_tool_registry import (
    validate_identifier
)

from response.secure_tool_executor import (
    execute_secure_tool
)

from storage.alert_manager import get_alert


ORCHESTRATOR_VERSION = "1.0"

MAX_SCOPE_EVIDENCE = 200

VALID_PLAN_STATUSES = {
    "COMPLETED",
    "PARTIAL",
    "LIMIT_REACHED"
}

ALLOWED_READ_TOOLS = frozenset({
    "QUERY_EVENT",
    "QUERY_ALERT",
    "QUERY_CASE"
})


# ==================================================
# Existing Storage Providers
# ==================================================

def get_case_record(case_id):
    if not validate_identifier(case_id):
        raise ValueError("Invalid Case ID.")

    result = load_case(case_id)

    if result.get("success") is not True:
        return None

    case = result.get("case")

    if not isinstance(case, dict):
        raise ValueError("Invalid case record.")

    if case.get("case_id") != case_id:
        raise ValueError("Case identity mismatch.")

    return deepcopy(case)


def get_alert_record(alert_id):
    if not validate_identifier(alert_id):
        raise ValueError("Invalid Alert ID.")

    alert = get_alert(alert_id)

    if alert is None:
        return None

    if not isinstance(alert, dict):
        raise ValueError("Invalid alert record.")

    if alert.get("alert_id") != alert_id:
        raise ValueError("Alert identity mismatch.")

    return deepcopy(alert)


def get_event_record(event_uid):
    if not validate_identifier(event_uid):
        raise ValueError("Invalid Event ID.")

    event = get_event(event_uid)

    if event is None:
        return None

    if not isinstance(event, dict):
        raise ValueError("Invalid event record.")

    if event.get("event_uid") != event_uid:
        raise ValueError("Event identity mismatch.")

    return deepcopy(event)


def build_tool_providers():
    return {
        "QUERY_EVENT": get_event_record,
        "QUERY_ALERT": get_alert_record,
        "QUERY_CASE": get_case_record
    }


# ==================================================
# Trusted Identity
# ==================================================

def resolve_current_identity(identity_lookup):
    if not callable(identity_lookup):
        raise TypeError(
            "Trusted identity provider required."
        )

    identity = identity_lookup()

    return validate_trusted_identity(
        deepcopy(identity)
    )


def verify_case_access(identity, case_id):
    if case_id not in identity["allowed_case_ids"]:
        raise PermissionError(
            "Case access denied."
        )

    return True


# ==================================================
# Investigation Record
# ==================================================

def get_investigation_record(
    case_id,
    alert_id
):
    if not validate_identifier(case_id):
        raise ValueError("Invalid Case ID.")

    if not validate_identifier(alert_id):
        raise ValueError("Invalid Alert ID.")

    records = load_investigation_plans(
        case_id
    )

    for record in records:
        if record.get("case_id") != case_id:
            continue

        if record.get("alert_id") != alert_id:
            continue

        if (
            record.get("status")
            not in VALID_PLAN_STATUSES
        ):
            continue

        if record.get(
            "response_execution_allowed"
        ) is not False:
            continue

        if record.get(
            "human_review_required"
        ) is not True:
            continue

        plan = record.get("plan")

        if not isinstance(plan, dict):
            continue

        if plan.get("case_id") != case_id:
            continue

        if plan.get("alert_id") != alert_id:
            continue

        if (
            plan.get("plan_id")
            != record.get("plan_id")
        ):
            continue

        return deepcopy(record)

    raise ValueError(
        "Valid investigation record not found."
    )


# ==================================================
# Trusted Evidence Scope
# ==================================================

def validate_evidence_ids(values):
    if not isinstance(values, list):
        raise TypeError("Invalid evidence list.")

    if len(values) > MAX_SCOPE_EVIDENCE:
        raise ValueError("Evidence limit exceeded.")

    if not all(
        validate_identifier(value)
        for value in values
    ):
        raise ValueError("Invalid evidence ID.")

    return set(values)


def build_case_scope(case_id, alert_id):
    case = get_case_record(case_id)

    if case is None:
        raise ValueError("Case not found.")

    alert = get_alert_record(alert_id)

    if alert is None:
        raise ValueError("Alert not found.")

    record = get_investigation_record(
        case_id,
        alert_id
    )

    plan_scope = record["plan"].get("scope")

    if not isinstance(plan_scope, dict):
        raise ValueError("Invalid plan scope.")

    if plan_scope.get("case_id") != case_id:
        raise ValueError("Scope Case ID mismatch.")

    if plan_scope.get("alert_id") != alert_id:
        raise ValueError("Scope Alert ID mismatch.")

    initial_ids = validate_evidence_ids(
        plan_scope.get("evidence_ids")
    )

    recorded_ids = validate_evidence_ids(
        record.get("evidence_ids")
    )

    alert_ids = validate_evidence_ids(
        alert.get("event_ids")
    )

    # Only allow evidence present in all three
    # trusted sources.

    allowed_ids = (
        initial_ids
        & recorded_ids
        & alert_ids
    )

    return {
        "case_id": case_id,
        "alert_id": alert_id,
        "evidence_ids": sorted(allowed_ids)
    }


# ==================================================
# Request Scope Binding
# ==================================================

def bind_request_scope(request, case_scope):
    scope = {
        "case_id": case_scope["case_id"],
        "alert_id": case_scope["alert_id"],
        "proposal_id": request["proposal_id"],
        "request_fingerprint":
            request["request_fingerprint"],
        "evidence_ids":
            deepcopy(case_scope["evidence_ids"])
    }

    validated = validate_trusted_scope(scope)

    if not verify_request_binding(
        request,
        validated
    ):
        raise ValueError(
            "Request scope binding failed."
        )

    return validated


# ==================================================
# Orchestrator Audit
# ==================================================

def write_orchestrator_audit(
    event_type,
    request,
    reason
):
    details = {
        "orchestrator_version":
            ORCHESTRATOR_VERSION,
        "request_id": request["request_id"],
        "request_fingerprint":
            request["request_fingerprint"],
        "alert_id": request["alert_id"],
        "proposal_id": request["proposal_id"],
        "tool_name": request["tool_name"],
        "requested_by": request["requested_by"],
        "reason": reason,
        "response_execution_allowed": False
    }

    return write_audit_event(
        event_type,
        details,
        request["case_id"]
    )


# ==================================================
# Prepare Read Request
# ==================================================

def prepare_read_request(
    case_id,
    alert_id,
    tool_name,
    parameters,
    reason,
    identity_lookup,
    ttl_seconds=300
):
    if tool_name not in ALLOWED_READ_TOOLS:
        raise PermissionError(
            "Only read tools are permitted."
        )

    identity = resolve_current_identity(
        identity_lookup
    )

    verify_case_access(identity, case_id)

    case_scope = build_case_scope(
        case_id,
        alert_id
    )

    request = build_execution_request(
        case_id=case_id,
        alert_id=alert_id,
        proposal_id="READ-" + uuid4().hex,
        requested_by=identity["principal_id"],
        tool_name=tool_name,
        parameters=parameters,
        reason=reason,
        ttl_seconds=ttl_seconds
    )

    scope = bind_request_scope(
        request,
        case_scope
    )

    policy = evaluate_read_access_policy(
        request,
        identity,
        scope
    )

    if policy["allowed"] is not True:
        write_orchestrator_audit(
            "S6_REQUEST_REJECTED",
            request,
            policy["reason"]
        )

        raise PermissionError(
            policy["reason"]
        )

    write_orchestrator_audit(
        "S6_REQUEST_PREPARED",
        request,
        "READ_REQUEST_VALIDATED"
    )

    save_execution_request(
        request,
        scope
    )

    return {
        "success": True,
        "status": "REQUEST_PREPARED",
        "request_id": request["request_id"],
        "request_fingerprint":
            request["request_fingerprint"],
        "expires_at": request["expires_at"],
        "tool_name": request["tool_name"],
        "execution_allowed": False,
        "response_execution_allowed": False
    }


# ==================================================
# Refresh Stored Scope
# ==================================================

def refresh_request_scope(request, stored_scope):
    stored_scope = validate_trusted_scope(
        stored_scope
    )

    if not verify_request_binding(
        request,
        stored_scope
    ):
        raise ValueError(
            "Stored scope binding mismatch."
        )

    current_scope = build_case_scope(
        request["case_id"],
        request["alert_id"]
    )

    original_ids = set(
        stored_scope["evidence_ids"]
    )

    current_ids = set(
        current_scope["evidence_ids"]
    )

    # Scope can shrink, but never expand.

    refreshed_scope = deepcopy(
        stored_scope
    )

    refreshed_scope["evidence_ids"] = sorted(
        original_ids & current_ids
    )

    return validate_trusted_scope(
        refreshed_scope
    )


# ==================================================
# Failure Result
# ==================================================

def build_orchestrator_failure(
    request_id,
    reason,
    request_consumed=False
):
    return {
        "orchestrator_version":
            ORCHESTRATOR_VERSION,
        "success": False,
        "request_id": request_id,
        "status": "DENIED",
        "reason": reason,
        "request_consumed": request_consumed,
        "data": None,
        "response_execution_allowed": False
    }


# ==================================================
# Execute Stored Request
# ==================================================

def execute_stored_read_request(
    request_id,
    identity_lookup,
    timeout_seconds=10
):
    consumed = False

    try:
        record = load_execution_request(
            request_id
        )

        if record is None:
            return build_orchestrator_failure(
                request_id,
                "REQUEST_NOT_FOUND"
            )

        if record["status"] != "PENDING":
            return build_orchestrator_failure(
                request_id,
                "REQUEST_ALREADY_CONSUMED"
            )

        request = validate_execution_request(
            record["request"]
        )

        identity = resolve_current_identity(
            identity_lookup
        )

        if not verify_request_identity(
            request,
            identity
        ):
            return build_orchestrator_failure(
                request_id,
                "IDENTITY_OR_CASE_ACCESS_DENIED"
            )

        scope = refresh_request_scope(
            request,
            record["scope"]
        )

        policy = evaluate_read_access_policy(
            request,
            identity,
            scope
        )

        if policy["allowed"] is not True:
            write_orchestrator_audit(
                "S6_REQUEST_REJECTED",
                request,
                policy["reason"]
            )

            return build_orchestrator_failure(
                request_id,
                policy["reason"]
            )

        # Persistent one-time reservation.

        reservation = consume_execution_request(
            request_id,
            request["request_fingerprint"]
        )

        if reservation["consumed"] is not True:
            return build_orchestrator_failure(
                request_id,
                reservation["reason"]
            )

        consumed = True

        write_orchestrator_audit(
            "S6_REQUEST_CONSUMED",
            request,
            "PERSISTENT_RESERVATION_COMPLETED"
        )

        # Trusted internal scope provider.

        def scope_lookup(case_id, proposal_id):
            if case_id != request["case_id"]:
                raise PermissionError(
                    "Case binding mismatch."
                )

            if proposal_id != request["proposal_id"]:
                raise PermissionError(
                    "Proposal binding mismatch."
                )

            return refresh_request_scope(
                request,
                scope
            )

        result = execute_secure_tool(
            request=request,
            identity_lookup=identity_lookup,
            scope_lookup=scope_lookup,
            providers=build_tool_providers(),
            timeout_seconds=timeout_seconds
        )

        return {
            **result,
            "orchestrator_version":
                ORCHESTRATOR_VERSION,
            "persistent_request_consumed": True,
            "response_execution_allowed": False
        }

    except Exception:
        return build_orchestrator_failure(
            request_id,
            "ORCHESTRATOR_PROCESSING_FAILED",
            request_consumed=consumed
        )


# ==================================================
# Combined Read Workflow
# ==================================================

def run_secure_read_workflow(
    case_id,
    alert_id,
    tool_name,
    parameters,
    reason,
    identity_lookup,
    ttl_seconds=300,
    timeout_seconds=10
):
    try:
        prepared = prepare_read_request(
            case_id=case_id,
            alert_id=alert_id,
            tool_name=tool_name,
            parameters=parameters,
            reason=reason,
            identity_lookup=identity_lookup,
            ttl_seconds=ttl_seconds
        )

    except Exception:
        return build_orchestrator_failure(
            None,
            "REQUEST_PREPARATION_FAILED"
        )

    return execute_stored_read_request(
        request_id=prepared["request_id"],
        identity_lookup=identity_lookup,
        timeout_seconds=timeout_seconds
    )