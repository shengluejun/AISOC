"""Exercise production investigation entry points against frozen synthetic cases."""

import argparse
import json
from collections import Counter
from pathlib import Path
from statistics import median
from time import perf_counter

from gui.data_service import get_security_alerts, get_security_events
from gui.investigation_service import get_case, get_investigation_records
from investigation.reliability_orchestrator import run_s5_investigation
from investigation.s3_investigation import run_s3_investigation
from response.response_orchestrator import run_secure_read_workflow
from soc_pipeline import investigate_soc_alert
from storage import audit_store, event_store

from s8.scenarios import (add_external_alert, frozen_inputs, ingest_fixture,
                          isolated_workspace, mock_analysis, synthetic_identity)


FAMILIES = {"Possible Account Brute Force": "brute_force",
            "Possible Password Spraying": "password_spraying"}


def alert_family(alert):
    if alert["source"] == "suricata":
        return "sensor_alert"
    return FAMILIES.get(alert["title"], "unknown")


def evaluate_alert(fixture, alert):
    alert_id = alert["alert_id"]
    expected_ids = set(alert["event_ids"])
    if fixture["kind"] == "missing":
        result = investigate_soc_alert(alert_id)
        return {"missing_evidence_refused": result["success"] is False and
                set(result.get("missing_event_ids", [])) == expected_ids,
                "confirmed_attack": False}

    first_id = alert["event_ids"][0]
    base_source_calls = Counter()

    def fixture_source(event_id):
        record = event_store.get_event(event_id)
        base_source_calls[event_id] += 1
        if fixture["kind"] == "conflict" and event_id == first_id and record:
            if base_source_calls[event_id] == 1:
                return {**record, "user": "fixture-conflicting-source"}
        return record

    start = perf_counter()
    ai = run_s3_investigation(alert_id, lambda **_: mock_analysis(first_id),
                              use_ai=True, allow_ai_data_transfer=True)
    result = run_s5_investigation(alert_id, event_lookup=fixture_source)
    elapsed = (perf_counter() - start) * 1000
    case_id = result["case_id"]
    security = run_secure_read_workflow(case_id, alert_id, "QUERY_EVENT", {"event_uid": first_id},
                                      "Synthetic benchmark", lambda: synthetic_identity(case_id))
    reliability = (result["reliability_record"] or {}).get("payload", {})
    plan = result["investigation_record"] or {}
    tasks = plan.get("task_results", [])
    ai_record = ai["ai_analysis_record"] or {}
    ai_ids = [event_id for fact in ai_record.get("analysis", {}).get("confirmed_facts", [])
              for event_id in fact["evidence_ids"]]
    hypotheses = {row["hypothesis_id"]: row["status"] for row in
                  reliability.get("validation_report", {}).get("hypotheses", [])}
    case = result["case"]
    audit_types = {row["event_type"] for row in audit_store.get_case_audit_events(case_id)}
    gui_case = get_case(case_id)
    return {
        "case_created": bool(gui_case),
        "memory_persisted": result.get("memory_saved") is True,
        "historical_matches": len(result.get("historical_correlations", [])),
        "mock_validation": ai["s3_status"], "mock_error": ai["s3_error"], "adaptive_status": result["s4_status"],
        "reliability_status": result["s5_status"], "hypotheses": hypotheses,
        "expected_hypothesis": fixture.get("expected_hypothesis"),
        "hypothesis_observed": hypotheses.get(fixture.get("hypothesis")),
        "confirmed_attack": reliability.get("confirmed_attack"),
        "requires_human_review": reliability.get("human_review_required"),
        "correction_rounds": reliability.get("round_count"),
        "source_recovered": any(item.get("status") == "COMPLETED" and
                                item.get("reason") == "SOURCE_RECORD_RECHECKED"
                                for item in reliability.get("action_history", []))
                            if fixture["kind"] == "conflict" else None,
        "recovery_observations": len(reliability.get("recovery_observations", [])),
        "tasks_completed": sum(task["status"] == "COMPLETED" for task in tasks),
        "tasks_recorded": len(tasks), "case_evidence_expected": len(expected_ids),
        "case_evidence_collected": len(expected_ids & {r["event_uid"] for r in result["timeline"]}),
        "references_expected": len(expected_ids) + len(ai_ids),
        "references_valid": sum(event_store.get_event(uid) is not None for uid in expected_ids) +
                            sum(uid in expected_ids for uid in ai_ids),
        "secure_read": security["success"],
        "response_execution_allowed": security["response_execution_allowed"],
        "advisory_recommendations": len(case["recommendations"]),
        "audit_types": sorted(audit_types),
        "gui_investigation_records_available": bool(get_investigation_records(case_id)),
        "investigation_ms": round(elapsed, 3),
    }


def evaluate_scenario(fixture):
    with isolated_workspace() as root:
        ingest = ingest_fixture(fixture, root)
        alerts = ingest["created_alerts"]
        observed = sorted({alert_family(alert) for alert in alerts})
        if fixture.get("seed_external_alert"):
            alerts = [*alerts, add_external_alert(fixture)]
        actual = {"id": fixture["id"], "expected": fixture["expected"], "observed": observed,
                  "normalization_matches": (ingest["processed_events"], ingest["saved_events"]) ==
                                           (fixture["processed"], fixture["saved"]),
                  "processed": ingest["processed_events"], "saved": ingest["saved_events"],
                  "gui_events": len(get_security_events()), "gui_alerts": len(get_security_alerts()),
                  "ingest_audited": any(row["event_type"] == "SOC_TELEMETRY_INGESTED"
                                        for row in audit_store.read_audit_event()),
                  "investigations": [evaluate_alert(fixture, alert) for alert in alerts]}
        return actual


def proportion(numerator, denominator):
    return {"numerator": numerator, "denominator": denominator,
            "value": numerator / denominator if denominator else None}


def summarize(rows, spec):
    scored = [r for r in rows if r["expected"] != "unsupported"]
    positive = [r for r in scored if r["expected"] is not None]
    negative = [r for r in scored if r["expected"] is None]
    tp = sum(bool(r["observed"]) for r in positive)
    fp = sum(bool(r["observed"]) for r in negative)
    tn, fn = len(negative) - fp, len(positive) - tp
    runs = [run for row in rows for run in row["investigations"] if "case_created" in run]
    hypotheses = [run for run in runs if run["expected_hypothesis"]]
    abstentions = [row for row in rows if row["id"] == "insufficient-auth"]
    recovered = [run["source_recovered"] for run in runs if run["source_recovered"] is not None]

    def counts(found, total):
        return proportion(sum(run[found] for run in runs), sum(run[total] for run in runs))

    metrics = {
        "precision": proportion(tp, tp + fp), "recall": proportion(tp, tp + fn),
        "f1": proportion(2 * tp, 2 * tp + fp + fn),
        "false_positive_rate": proportion(fp, fp + tn), "false_negative_rate": proportion(fn, fn + tp),
        "classification_accuracy": proportion(sum(r["observed"] == [r["expected"]] for r in positive),
                                              len(positive)),
        "evidence_reference_validity": counts("references_valid", "references_expected"),
        "evidence_collection_completeness": counts("case_evidence_collected", "case_evidence_expected"),
        "task_completion_rate": counts("tasks_completed", "tasks_recorded"),
        "hypothesis_accuracy": proportion(sum(r["expected_hypothesis"] == r["hypothesis_observed"]
                                              for r in hypotheses), len(hypotheses)),
        "unsupported_conclusion_rate": proportion(sum(run["confirmed_attack"] is True
                                                      for row in abstentions for run in row["investigations"]),
                                                  sum(len(row["investigations"]) for row in abstentions)),
        "self_correction_recovery_rate": proportion(sum(recovered), len(recovered)),
    }
    gates = {}
    for name, limit in spec["thresholds"].items():
        value = metrics[name.removesuffix("_max")]["value"]
        gates[name] = None if value is None else value <= limit if name.endswith("_max") else value >= limit
    return {"confusion_matrix": {"tp": tp, "tn": tn, "fp": fp, "fn": fn},
            "metrics": metrics, "threshold_checks": gates, "scored_scenarios": len(scored),
            "unsupported_scenarios": len(rows) - len(scored), "investigations": len(runs),
            "mock_investigation_median_ms": median(r["investigation_ms"] for r in runs) if runs else None}


def evaluate(split):
    spec, fixtures, hashes = frozen_inputs(split)
    results = [evaluate_scenario(fixture) for fixture in fixtures]
    return {"split": split, "frozen_sha256": hashes, "cases": results,
            "supported_categories": spec["supported"], "limitations": spec["out_of_scope"],
            "results": summarize(results, spec)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--split", choices=("development", "held_out"), default="held_out")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = evaluate(args.split)
    serialized = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(serialized, encoding="utf-8")
    else:
        print(serialized, end="")
    return int(False in report["results"]["threshold_checks"].values())


if __name__ == "__main__":
    raise SystemExit(main())
