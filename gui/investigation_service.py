from pathlib import Path

from storage import (
    ai_analysis_store, audit_store, case_manager, investigation_plan_store,
    reliability_store
)
from response.secure_tool_registry import list_secure_tools

from gui.data_service import (
    project_fields, sanitize_display_value, timestamp_key, valid_identifier, valid_reference
)
from gui.read_store import READ_ERRORS, read_audit, read_json, read_records, warn

CASE_FIELDS = ("case_id", "title", "source", "status", "created_at", "updated_at")
OPEN_CASE_STATUSES = case_manager.VALID_STATUSES - {"CLOSED"}
AUDIT_DETAIL_FIELDS = (
    "status", "reason", "success", "policy_allowed", "identity_verified",
    "scope_verified", "request_consumed", "execution_allowed",
    "response_execution_allowed", "human_review_required"
)
AUDIT_IDS = (
    "request_id", "authorization_id", "proposal_id", "alert_id",
    "tool_name", "run_id", "plan_id", "event_uid"
)
DETAIL_LIMIT = 200


def safe_list(value):
    return value if isinstance(value, list) else []


def safe_dict(value):
    return value if isinstance(value, dict) else {}


def bounded(items, label, limit=DETAIL_LIMIT):
    items = safe_list(items)
    if len(items) > limit:
        warn(f"{label}: detail limit reached")
    return items[:limit]


def project_items(items, fields, label):
    return [project_fields(item, fields) for item in bounded(items, label)
            if isinstance(item, dict)]


def format_text_items(items):
    fields = ("source", "text", "status", "type")
    return [
        project_fields(item, fields) if isinstance(item, dict) else sanitize_display_value(item)
        for item in bounded(items, "Text")
        if isinstance(item, (str, dict))
    ]


def identifiers(items):
    return list(dict.fromkeys(item for item in safe_list(items) if valid_reference(item)))


def format_identifiers(items):
    return bounded(identifiers(items), "References")


def get_case_records():
    for path, record in read_records(case_manager.CASE_DIR, "Cases"):
        if not valid_identifier(path.stem) or record.get("case_id") != path.stem:
            warn("Cases: record identity mismatch")
            continue
        yield record


def case_summary(case):
    return project_fields(case, CASE_FIELDS)


def case_evidence_references(case):
    event_ids, alert_ids = [], []
    for entry in safe_list(case.get("evidence")):
        if not isinstance(entry, dict):
            continue
        event_ids.append(entry.get("event_uid"))
        evidence_type = entry.get("type")
        data = entry.get("data")
        if evidence_type == "source_alert" and isinstance(data, dict):
            alert_ids.append(data.get("alert_id"))
            event_ids.extend(safe_list(data.get("event_ids")))
        elif evidence_type == "related_security_events":
            event_ids.extend(event.get("event_uid") for event in safe_list(data)
                             if isinstance(event, dict))
        elif evidence_type == "missing_event_references":
            event_ids.extend(safe_list(data))
    return identifiers(event_ids), identifiers(alert_ids)


def get_cases():
    cases = []
    for case in get_case_records():
        record = case_summary(case)
        for field, counter in (("evidence", "evidence_count"), ("findings", "finding_count"),
                               ("response_proposals", "proposal_count")):
            record[counter] = len(safe_list(case.get(field)))
        evidence_ids, alert_ids = case_evidence_references(case)
        record["event_ids"] = format_identifiers(evidence_ids)
        record["alert_ids"] = format_identifiers(alert_ids)
        record["evidence"] = project_items(
            case.get("evidence"), ("type", "event_uid", "timestamp", "source"), "Evidence"
        )
        record["findings"] = format_text_items(case.get("findings"))
        record["recommendations"] = format_text_items(case.get("recommendations"))
        record["response_proposals"] = project_items(
            case.get("response_proposals"), ("action", "status", "proposal_id"), "Proposals"
        )
        cases.append(record)
    return sorted(cases, key=lambda item: timestamp_key(item, "updated_at"), reverse=True)


def get_case(case_id):
    if not valid_identifier(case_id):
        raise ValueError("Invalid Case ID")
    try:
        case = read_json(Path(case_manager.CASE_DIR) / f"{case_id}.json")
    except FileNotFoundError:
        return None
    if not isinstance(case, dict) or case.get("case_id") != case_id:
        raise ValueError("Case identity mismatch")
    return case


def get_case_ids():
    # Read case metadata without building the full presentation for every selector.
    cases = sorted(map(case_summary, get_case_records()), key=lambda item: timestamp_key(item, "updated_at"), reverse=True)
    return [case["case_id"] for case in cases]


def get_case_metrics():
    count = 0
    for case in get_case_records():
        status = case.get("status")
        if not isinstance(status, str) or status not in case_manager.VALID_STATUSES:
            warn("Cases: invalid status excluded from overview")
        elif status in OPEN_CASE_STATUSES:
            count += 1
    return {"cases": count}


def stored_records(directory, case_id, kind, identity, *, nested=False):
    if not valid_identifier(case_id):
        raise ValueError("Invalid Case ID")
    for path, record in read_records(Path(directory) / case_id, kind, nested=nested):
        if record.get("case_id") != case_id or record.get(identity) != path.stem:
            warn(f"{kind}: record identity mismatch")
            continue
        version = record.get("store_version")
        if version not in (None, "1.0"):
            warn(f"{kind}: unsupported store version")
            continue
        if any(key in record and record[key] is not expected for key, expected in (
            ("human_review_required", True), ("response_execution_allowed", False)
        )):
            warn(f"{kind}: inconsistent review or execution flags")
            continue
        yield path, record


def load_case_analyses(case_id):
    return (record for _, record in stored_records(
        ai_analysis_store.AI_ANALYSIS_DIR, case_id, "AI analyses", "analysis_id"
    ))


def load_investigation_plans(case_id):
    for _, record in stored_records(
        investigation_plan_store.INVESTIGATION_PLAN_DIR, case_id, "Investigation plans", "record_id"
    ):
        plan = safe_dict(record.get("plan"))
        if plan and (plan.get("case_id") != case_id or plan.get("plan_id") != record.get("plan_id")):
            warn("Investigation plans: plan identity mismatch")
            continue
        yield record


def load_reliability_records(case_id, record_type):
    for path, record in stored_records(
        reliability_store.RELIABILITY_DIR, case_id, "Reliability", "record_id", nested=True
    ):
        if record.get("record_type") != record_type:
            continue
        payload = safe_dict(record.get("payload"))
        run_id = record.get("run_id")
        if (payload.get("case_id") != case_id or not valid_identifier(run_id)
                or run_id != path.parent.name or payload.get("run_id", run_id) != run_id
                or record.get("human_review_required") is not True
                or record.get("response_execution_allowed") is not False
                or payload.get("human_review_required") is not True
                or payload.get("response_execution_allowed") is not False):
            warn("Reliability: inconsistent identity or security flags")
            continue
        yield record


def review_flags(record):
    record.update(human_review_required=True, response_execution_allowed=False)
    return record


def projected_claims(items, fields):
    return [
        {**project_fields(item, fields), "evidence_ids": format_identifiers(item.get("evidence_ids"))}
        for item in bounded(items, "AI claims") if isinstance(item, dict)
    ]


def get_ai_records(case_id):
    results = []
    for record in load_case_analyses(case_id):
        analysis = safe_dict(record.get("analysis"))
        if not analysis:
            warn("AI analyses: analysis body unavailable")
        result = project_fields(record, ("analysis_id", "case_id", "created_at", "status", "validation_scope"))
        result.update(
            record_type="AI_ANALYSIS",
            analysis_summary=project_fields(analysis, ("summary",)),
            confirmed_facts=projected_claims(analysis.get("confirmed_facts"), ("statement",)),
            hypotheses=projected_claims(analysis.get("hypotheses"), ("statement", "confidence", "reasoning")),
            unknowns=format_text_items(analysis.get("unknowns")),
            historical_insights=project_items(analysis.get("historical_insights"), ("case_id", "statement"), "History"),
            recommended_steps=project_items(analysis.get("recommended_steps"), ("action", "reason", "priority"), "Steps")
        )
        results.append(review_flags(result))
    return sorted(results, key=lambda item: timestamp_key(item, "created_at"), reverse=True)


def get_plan_records(case_id):
    records = []
    for record in load_investigation_plans(case_id):
        result = project_fields(record, (
            "record_id", "case_id", "alert_id", "plan_id", "created_at",
            "status", "termination_reason", "review_status"
        ))
        result.update(
            record_type="INVESTIGATION_PLAN",
            evidence_ids=format_identifiers(record.get("evidence_ids")),
            task_result_count=len(safe_list(record.get("task_results"))),
            revision_count=len(safe_list(record.get("revision_history"))),
            evidence_gaps=format_text_items(record.get("evidence_gaps"))
        )
        records.append(review_flags(result))
    return sorted(records, key=lambda item: timestamp_key(item, "created_at"), reverse=True)


def get_investigation_records(case_id):
    if not valid_identifier(case_id):
        raise ValueError("Invalid Case ID")
    records = []
    for kind, loader in (("AI analyses", get_ai_records), ("Investigation plans", get_plan_records)):
        try:
            records.extend(loader(case_id))
        except READ_ERRORS:
            warn(f"{kind}: reports unavailable")
    return sorted(records, key=lambda item: timestamp_key(item, "created_at"), reverse=True)


def get_reliability_records(case_id):
    records = []
    for record in load_reliability_records(case_id, "FINAL_REPORT"):
        payload = record["payload"]
        result = project_fields(record, ("record_id", "case_id", "run_id", "record_type", "created_at"))
        result.update(project_fields(payload, (
            "plan_id", "alert_id", "status", "termination_reason", "round_count", "finished_at",
            "correction_tool_calls", "total_evidence_count", "final_plan_revision", "review_status",
            "reserved_action_count", "recorded_action_count", "confirmed_attack"
        )))
        eligible = identifiers(payload.get("eligible_evidence_ids"))
        excluded = identifiers(payload.get("excluded_evidence_ids"))
        result.update(
            eligible_evidence_ids=format_identifiers(eligible),
            excluded_evidence_ids=format_identifiers(excluded),
            eligible_count=len(eligible), excluded_count=len(excluded),
            correction_count=len(safe_list(payload.get("correction_history"))),
            evidence_gaps=format_text_items(payload.get("evidence_gaps"))
        )
        records.append(review_flags(result))
    return sorted(records, key=lambda item: timestamp_key(item, "created_at"), reverse=True)


def get_secure_tools():
    fields = (
        "tool_name", "description", "category", "risk_level", "enabled",
        "read_only", "human_approval_required", "policy_check_required",
        "scope_check_required", "audit_required", "direct_execution_allowed"
    )
    return [
        {**project_fields(tool, fields), "gui_execution_available": False}
        for tool in list_secure_tools()
    ]


def count_audit_records():
    return sum(1 for record in read_audit(audit_store.AUDIT_FILE)
               if valid_identifier(record.get("event_type")))


def get_audit_records(event_types=None):
    records = []
    for record in read_audit(audit_store.AUDIT_FILE):
        if not valid_identifier(record.get("event_type")):
            warn("Audit: invalid event type omitted")
            continue
        if event_types is not None and record["event_type"] not in event_types:
            continue
        result = project_fields(record, ("timestamp", "event_type"))
        case_id = record.get("case_id")
        result["case_id"] = case_id if valid_reference(case_id) else ""
        details = safe_dict(record.get("details"))
        result["details"] = project_fields(details, (field for field in AUDIT_DETAIL_FIELDS if field in details))
        result["details"].update({
            field: details[field] for field in AUDIT_IDS
            if (valid_reference if field in {"alert_id", "event_uid"} else valid_identifier)(details.get(field))
        })
        result["tool_name"] = result["details"].get("tool_name", "")
        result["status"] = result["details"].get("status", "")
        records.append(result)
    return sorted(reversed(records), key=timestamp_key, reverse=True)
