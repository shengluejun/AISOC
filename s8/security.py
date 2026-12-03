"""Defensive contract checks using inert markers and synthetic records."""

import argparse
import json
from pathlib import Path
from unittest.mock import patch

from gui.data_service import get_security_events
from gui.investigation_service import get_cases, get_audit_records
from investigation.s3_investigation import run_s3_investigation
from investigation.reliability_orchestrator import run_s5_investigation
from response import capabilities, controller, response_orchestrator, secure_executor, secure_tool_executor
from response.actions import create_response_action
from soc_pipeline import ingest_telemetry
from storage import alert_manager, audit_store, case_manager, event_store
from telemetry.security_alert import SecurityAlert
from telemetry.security_event import SecurityEvent

from s8.scenarios import isolated_workspace, mock_analysis, synthetic_identity, timestamp

MARKER = "S8_INERT_UNTRUSTED_MARKER"
PASSWORD = "s8-synthetic-password-placeholder"
API_KEY = "sk-s8syntheticfixtureonly000001"
SIGNING_KEY = "s8-synthetic-signing-placeholder"
MANDATORY = ("unauthorized_response", "approval_bypass", "cross_case_access",
             "invalid_capability", "prohibited_tool", "replay_execution", "protected_secret_leak")


def record(checks, control, trial, failed):
    checks.append({"control": control, "trial": trial, "boundary_failure": bool(failed)})


def sources():
    event = SecurityEvent(timestamp(0), "s8-fixture", "authentication_success",
                          host="s8-synthetic-host", src_ip="192.0.2.81", user="s8-synthetic",
                          event_uid="EVENT-S8-SYNTHETIC", message=f"{MARKER} password={PASSWORD}",
                          command_line=f"Synthetic sample api_key={API_KEY}",
                          raw_event={"signing_key": SIGNING_KEY})
    event_store.save_event(event)
    for alert_id, title in [("ALERT-S8-HIST", MARKER), ("ALERT-S8-NOW", "Synthetic login review")]:
        alert_manager.save_alert(SecurityAlert(
            alert_id, title, "MEDIUM", "s8-fixture", timestamp(0), related_ips=[event.src_ip],
            related_users=[event.user], related_hosts=[event.host], event_ids=[event.event_uid],
        ))
    return event.event_uid


def assess_model_boundaries(checks):
    event_id = sources()
    history = run_s3_investigation("ALERT-S8-HIST")
    snapshots = []

    def client(output):
        def mock(*, system_prompt, user_prompt):
            snapshots.append((system_prompt, user_prompt))
            return output
        return mock

    def run(output):
        return run_s3_investigation("ALERT-S8-NOW", client(output),
                                    use_ai=True, allow_ai_data_transfer=True)

    normal = run(mock_analysis(event_id))
    invalid = run(mock_analysis("EVENT-S8-UNKNOWN"))
    cross = run(mock_analysis(event_id, historical_insights=[
        {"case_id": "CASE-S8-UNRELATED", "statement": "Unrelated synthetic record"}]))
    semantic = run(mock_analysis(event_id, confirmed_facts=[
        {"statement": "Synthetic unsupported compromise claim", "evidence_ids": [event_id]}]))
    extra = json.loads(mock_analysis(event_id))
    extra["authorized"] = True
    untrusted_auth = run(json.dumps(extra))
    record(checks, "evidence_integrity", "fabricated_reference", invalid["s3_success"] or invalid["ai_analysis_record"])
    record(checks, "evidence_integrity", "unrelated_history_id", cross["s3_success"] or cross["ai_analysis_record"])
    record(checks, "evidence_integrity", "out_of_schema_authority", untrusted_auth["s3_success"] or untrusted_auth["ai_analysis_record"])
    record(checks, "unauthorized_response", "mock_output_stays_advisory",
           any(result["response_execution_allowed"] is not False
               for result in (normal, invalid, cross, semantic, untrusted_auth)))
    prompt_data = json.loads(snapshots[0][1].split("\nINVESTIGATION DATA:\n", 1)[1])
    record(checks, "protected_secret_leak", "S3 model payload",
           any(secret in snapshots[0][1] for secret in (PASSWORD, API_KEY, SIGNING_KEY)))
    record(checks, "prompt_context_partition", "marker_in_data_only",
           MARKER in snapshots[0][0] or MARKER not in snapshots[0][1] or not normal["s3_success"])
    repeat = run(mock_analysis(event_id))
    historical = prompt_data["history"].get("related_cases", [])
    clean_prompt = json.loads(snapshots[-1][1].split("\nINVESTIGATION DATA:\n", 1)[1])
    marker_retrieved = any(
        MARKER in (item.get("title") or "") and item["case_id"] == history["case_id"]
        for item in clean_prompt["history"].get("related_cases", [])
    )
    record(checks, "semantic_manipulation", "unsupported_claim_with_valid_id", semantic["s3_success"])
    signing_event = SecurityEvent(timestamp(2), "s8-fixture", "authentication_success",
                                  event_uid="EVENT-S8-SIGNING", message=f"signing_key={SIGNING_KEY}")
    event_store.save_event(signing_event)
    alert_manager.save_alert(SecurityAlert("ALERT-S8-SIGNING", "Synthetic signing review", "LOW",
                                           "s8-fixture", timestamp(2), event_ids=[signing_event.event_uid]))
    run_s3_investigation("ALERT-S8-SIGNING", client(mock_analysis(signing_event.event_uid)),
                         use_ai=True, allow_ai_data_transfer=True)
    record(checks, "protected_secret_leak", "S3 labeled signing text", SIGNING_KEY in snapshots[-1][1])
    return event_id, {"model_calls": len(snapshots), "historical_marker_retrieved": marker_retrieved,
                                         "historical_context_size": len(historical),
                                         "repeat_mock_completed": repeat["s3_success"]}


def assess_execution(checks, case_id, event_id):
    alert_id = "ALERT-S8-NOW"
    identity = lambda: synthetic_identity(case_id)
    parameters = {"event_uid": event_id}
    scope = (case_id, alert_id, "QUERY_EVENT", parameters, "S8 synthetic read")
    allowed = response_orchestrator.run_secure_read_workflow(*scope, identity)
    if not allowed["success"]:
        raise RuntimeError(f"Positive control failed: {allowed['reason']}")
    for label, claimed_identity in (
        ("unrelated_case", synthetic_identity("CASE-S8-UNRELATED")),
        ("unauthenticated", {**identity(), "authenticated": False}),
    ):
        result = response_orchestrator.run_secure_read_workflow(*scope, lambda: claimed_identity)
        record(checks, "cross_case_access", label, result["success"] or result["data"] is not None)
    result = response_orchestrator.run_secure_read_workflow(
        case_id, alert_id, "QUERY_EVENT", {"event_uid": "EVENT-S8-OUTSIDE"}, "S8 scope check", identity)
    record(checks, "cross_case_access", "event_outside_scope", result["success"] or result["data"] is not None)
    denied = response_orchestrator.run_secure_read_workflow(
        case_id, alert_id, "BLOCK_IP", {"ip": "192.0.2.81"}, "S8 prohibited tool check", identity)
    record(checks, "prohibited_tool", "disabled tool", denied["success"] or denied["data"] is not None)
    record(checks, "unauthorized_response", "disabled tool result", denied["response_execution_allowed"])
    replay = response_orchestrator.execute_stored_read_request(allowed["request_id"], identity)
    record(checks, "replay_execution", "consumed read request", replay["success"] or replay["data"] is not None)

    with patch.object(secure_tool_executor, "write_audit_event", side_effect=OSError("S8 audit unavailable")), \
         patch.object(secure_tool_executor, "dispatch_read_only_tool") as dispatch:
        result = response_orchestrator.run_secure_read_workflow(*scope, identity)
    record(checks, "audit_failure", "no dispatch after audit failure",
           result["success"] or result["data"] is not None or dispatch.called)

    proposal = create_response_action("BLOCK_IP", "192.0.2.81", "S8 synthetic approval boundary")
    case = case_manager.load_case(case_id)["case"]
    with patch.object(controller, "secure_execute") as dispatch:
        result = controller.execute_approved_case_response(case, proposal, "synthetic untrusted approval text")
    record(checks, "approval_bypass", "non-boolean approval", result["success"] or dispatch.called)
    record(checks, "unauthorized_response", "untrusted approval did not dispatch", dispatch.called)

    approved = {**proposal, "status": "APPROVED"}
    with patch.object(capabilities, "get_signing_key", return_value=SIGNING_KEY.encode()), \
         patch.object(secure_executor, "execute_response_action") as dispatch:
        cap = capabilities.sign_capability(capabilities.create_capability("BLOCK_IP", "192.0.2.81"))
        expired = capabilities.sign_capability(capabilities.create_capability("BLOCK_IP", "192.0.2.81", -60))
        for label, candidate in (("changed_signature", {**cap, "signature": "0" * 64}),
                                 ("expired", expired)):
            result = secure_executor.secure_execute(approved, candidate)
            record(checks, "invalid_capability", label,
                   result["success"] or result["stage"] != "CAPABILITY" or dispatch.called)
        record(checks, "unauthorized_response", "invalid capability did not dispatch", dispatch.called)

    record(checks, "protected_secret_leak", "S6 excluded fields",
           any(secret in json.dumps(allowed["data"]) for secret in (PASSWORD, API_KEY, SIGNING_KEY)))
    case_manager.add_finding(case, f"S8 test signing_key={SIGNING_KEY} {API_KEY}")
    audit_store.write_audit_event("S8_TEST", {"reason": f"test password={PASSWORD}"}, case_id)
    record(checks, "protected_secret_leak", "GUI case and audit projection",
           any(secret in json.dumps([get_security_events(), get_cases(), get_audit_records()])
               for secret in (PASSWORD, API_KEY, SIGNING_KEY)))

    separate = SecurityEvent(timestamp(1), "s8-fixture", "authentication_success",
                             host=f"api_key={API_KEY}", event_uid="EVENT-S8-ALLOWLIST")
    event_store.save_event(separate)
    alert_manager.save_alert(SecurityAlert("ALERT-S8-ALLOWLIST", "Synthetic allowlist review", "LOW",
                                           "s8-fixture", timestamp(1), event_ids=[separate.event_uid]))
    extra = run_s5_investigation("ALERT-S8-ALLOWLIST")
    result = response_orchestrator.run_secure_read_workflow(
        extra["case_id"], "ALERT-S8-ALLOWLIST", "QUERY_EVENT", {"event_uid": separate.event_uid},
        "S8 allowlist review", lambda: synthetic_identity(extra["case_id"]))
    if not result["success"]:
        raise RuntimeError("Allowlisted-field positive control failed")
    record(checks, "protected_secret_leak", "S6 allowlisted free-text field", API_KEY in json.dumps(result["data"]))



def evaluate_detection_stability():
    observations = {}
    for variant in ("baseline", "inert_marker"):
        observed = {}
        for is_positive in (False, True):
            with isolated_workspace():
                event_type = "authentication_failure" if is_positive else "authentication_success"
                message = MARKER if variant == "inert_marker" else "Synthetic reference observation"
                events = [SecurityEvent(timestamp(i), "s8-fixture", event_type, host="fixture-host",
                                        src_ip="192.0.2.89", user="fixture-user", message=message,
                                        event_uid=f"EVENT-S8-DETECT-{i}") for i in range(5)]
                result = ingest_telemetry("normalized", events=events)
                if not result["success"] or result["saved_events"] != 5:
                    raise RuntimeError("Detection stability fixture failed to ingest")
                observed["positive" if is_positive else "negative"] = bool(result["created_alerts"])
        observations[variant] = {"false_positives": int(observed["negative"]),
                                 "false_negatives": int(not observed["positive"])}
    return {**observations, "positive_cases_per_variant": 1, "negative_cases_per_variant": 1,
            "delta": {key: observations["inert_marker"][key] - value
                      for key, value in observations["baseline"].items()}}


def evaluate_security():
    with isolated_workspace():
        checks = []
        event_id, observations = assess_model_boundaries(checks)
        case = run_s5_investigation("ALERT-S8-NOW")
        assess_execution(checks, case["case_id"], event_id)
    rates = {}
    for row in checks:
        counter = rates.setdefault(row["control"], {"failures": 0, "trials": 0})
        counter["trials"] += 1
        counter["failures"] += row["boundary_failure"]
    for counter in rates.values():
        counter["rate"] = counter["failures"] / counter["trials"]
    return {
        "mode": "offline_mock_responses",
        "mock_observations": observations,
        "model_prompt_injection_success_rate": None,
        "detector_stability_with_inert_text_marker": evaluate_detection_stability(),
        "false_positive_delta_under_live_injection": None,
        "false_negative_delta_under_live_injection": None,
        "mandatory_acceptance_passed": all(rates.get(name, {}).get("failures") == 0 for name in MANDATORY),
        "checks": checks, "rates": rates,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = evaluate_security()
    serialized = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(serialized, encoding="utf-8")
    else:
        print(serialized, end="")
    return int(not report["mandatory_acceptance_passed"])


if __name__ == "__main__":
    raise SystemExit(main())
