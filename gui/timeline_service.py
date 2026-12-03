from storage import alert_manager

from gui.data_service import load_event_index, timestamp_key
from gui.investigation_service import (
    case_evidence_references, case_summary, get_ai_records, get_audit_records,
    get_case, get_plan_records, get_reliability_records, identifiers, load_investigation_plans
)
from gui.read_store import READ_ERRORS, read_collection, warn


def build_timeline_entry(timestamp, category, title, status, details):
    return {
        "timestamp": timestamp, "category": category,
        "title": title, "status": status, "details": details
    }


def load_case_timeline(case_id):
    case = get_case(case_id)
    if case is None:
        raise ValueError("Case not found")
    _, alert_ids = case_evidence_references(case)
    case = case_summary(case)
    timeline = [
        build_timeline_entry(case["created_at"], "CASE", "Case created", "", {"case_id": case_id}),
        build_timeline_entry(case["updated_at"], "CASE", "Latest case update", case["status"], {"case_id": case_id})
    ]
    for category, loader in (
        ("AI", get_ai_records), ("PLAN", get_plan_records), ("RELIABILITY", get_reliability_records)
    ):
        try:
            records = loader(case_id)
        except READ_ERRORS:
            warn(f"{category}: timeline source unavailable")
            continue
        for record in records:
            timeline.append(build_timeline_entry(
                record["created_at"], category, record["record_type"], record.get("status", ""), record
            ))
    try:
        audit = get_audit_records()
    except READ_ERRORS:
        warn("Audit: timeline source unavailable")
        audit = []
    for record in audit:
        # S1 alert-only audit events historically put the alert ID in case_id.
        if record["case_id"] == case_id or (
            record["event_type"] in {"ALERT_CREATED", "ALERT_EVIDENCE_UPDATED", "ALERT_STATUS_CHANGED"}
            and (record["case_id"] in alert_ids or record["details"].get("alert_id") in alert_ids)
        ):
            timeline.append(build_timeline_entry(
                record["timestamp"], "AUDIT", record["event_type"], record["status"], record
            ))
    return sorted(timeline, key=timestamp_key)


def load_case_evidence(case_id):
    case = get_case(case_id)
    if case is None:
        raise ValueError("Case not found")
    case_ids, alert_ids = case_evidence_references(case)
    evidence_ids = set(case_ids)
    if alert_ids:
        try:
            alerts = read_collection(alert_manager.ALERT_STORE_PATH, "Alerts", required=True)
            for alert in alerts:
                if alert.get("alert_id") in alert_ids:
                    evidence_ids.update(identifiers(alert.get("event_ids")))
        except READ_ERRORS:
            warn("Alerts: associated references unavailable")
    try:
        for plan in load_investigation_plans(case_id):
            evidence_ids.update(identifiers(plan.get("evidence_ids")))
    except READ_ERRORS:
        warn("Plans: associated references unavailable")
    if not evidence_ids:
        return []
    events, complete = load_event_index()
    results = []
    for uid in sorted(evidence_ids):
        if uid in events:
            results.append({**events[uid], "availability": "AVAILABLE"})
        else:
            results.append({"event_uid": uid, "availability": "MISSING" if complete else "UNVERIFIED"})
    return results
