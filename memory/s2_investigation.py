
from soc_pipeline import investigate_soc_alert

from storage.alert_manager import get_alert
from storage.event_store import get_event
from storage.audit_store import write_audit_event

from memory.investigation_memory import (
    build_memory_record,
    save_memory
)

from memory.case_correlation import correlate_case


def extract_event_types(event_ids):
    event_types = set()

    for event_id in event_ids:
        event = get_event(event_id)

        if event is None:
            continue

        event_type = event.get("event_type")

        if event_type:
            event_types.add(event_type)

    return sorted(event_types)


def build_investigation_memory(result, alert):
    case = result.get("case", {})

    missing_ids = set(
        result.get("missing_event_ids", [])
    )

    evidence_ids = [
        event_id
        for event_id in alert.get("event_ids", [])
        if event_id not in missing_ids
        and get_event(event_id) is not None
    ]

    summary = {
        "title": alert.get("title"),
        "severity": alert.get("severity"),
        "related_ips": alert.get("related_ips", []),
        "related_users": alert.get("related_users", []),
        "related_hosts": alert.get("related_hosts", []),
        "event_types": extract_event_types(evidence_ids)
    }

    return build_memory_record(
        case_id=result["case_id"],
        alert_id=result["alert_id"],
        summary=summary,
        findings=case.get("findings", []),
        evidence_ids=evidence_ids
    )


def build_correlation_summary(correlations):
    return {
        "total_related_cases": len(correlations),

        "strong_matches": sum(
            1 for item in correlations
            if item["correlation_level"] == "STRONG"
        ),

        "moderate_matches": sum(
            1 for item in correlations
            if item["correlation_level"] == "MODERATE"
        ),

        "weak_matches": sum(
            1 for item in correlations
            if item["correlation_level"] == "WEAK"
        ),

        "highest_score": max(
            (
                item["correlation_score"]
                for item in correlations
            ),
            default=0
        )
    }


def run_s2_investigation(
    alert_id,
    use_ai=False,
    min_score=20,
    limit=10
):
    if type(min_score) is not int:
        raise TypeError("Minimum score must be an integer.")

    if not 0 <= min_score <= 100:
        raise ValueError("Invalid minimum score.")

    if type(limit) is not int:
        raise TypeError("Limit must be an integer.")

    if limit < 1:
        raise ValueError("Invalid result limit.")

    result = investigate_soc_alert(
        alert_id,
        use_ai=use_ai
    )

    if not result.get("success"):
        return result

    case_id = result["case_id"]

    try:
        alert = get_alert(alert_id)

        if alert is None:
            raise ValueError("Alert not found.")

        memory_record = build_investigation_memory(
            result,
            alert
        )

        correlations = correlate_case(
            memory_record,
            min_score=min_score,
            limit=limit
        )

        correlation_summary = build_correlation_summary(
            correlations
        )

        memory_saved = save_memory(memory_record)

    except (OSError, ValueError, TypeError, KeyError) as error:

        write_audit_event(
            event_type="S2_INVESTIGATION_FAILED",
            details={
                "alert_id": alert_id,
                "error_type": type(error).__name__
            },
            case_id=case_id
        )

        return {
            **result,
            "s2_success": False,
            "s2_error": str(error),
            "historical_correlations": []
        }

    write_audit_event(
        event_type="S2_INVESTIGATION_COMPLETED",
        details={
            "alert_id": alert_id,
            "memory_saved": memory_saved,
            "correlation_summary": correlation_summary,
            "related_case_ids": [
                item["case_id"]
                for item in correlations
            ]
        },
        case_id=case_id
    )

    return {
        **result,
        "s2_success": True,
        "memory_saved": memory_saved,
        "historical_correlations": correlations,
        "correlation_summary": correlation_summary
    }
