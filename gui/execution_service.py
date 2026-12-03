from collections import defaultdict

from gui.analytics import build_execution_statistics
from gui.data_service import timestamp_key, valid_identifier
from gui.investigation_service import get_audit_records
from gui.read_store import warn

EXECUTION_EVENTS = {
    "S6_REQUEST_PREPARED": "PREPARED_EVENT",
    "S6_REQUEST_REJECTED": "REQUEST_REJECTED",
    "S6_REQUEST_CONSUMED": "CONSUMED",
    "S6_AUTHORIZATION_ALLOWED": "AUTHORIZED",
    "S6_AUTHORIZATION_DENIED": "AUTHORIZATION_DENIED",
    "S6_TOOL_EXECUTION_STARTED": "STARTED",
    "S6_TOOL_EXECUTION_FINISHED": "FINISHED"
}
HISTORY_LIMIT = 100


def get_execution_audit():
    records = []
    for record in get_audit_records(EXECUTION_EVENTS):
        event_type = record["event_type"]
        if event_type in EXECUTION_EVENTS:
            records.append({
                **record, "status": record["status"] or EXECUTION_EVENTS[event_type]
            })
    return records


def get_execution_requests():
    grouped = defaultdict(list)
    for record in get_execution_audit():
        request_id = record["details"].get("request_id")
        if not valid_identifier(request_id):
            continue
        grouped[record["case_id"], request_id].append(record)

    results = []
    for (case_id, request_id), records in grouped.items():
        # The audit store is UTC-sorted, with later file entries first for ties.
        latest = records[0]
        finished = next((item for item in records if item["event_type"] == "S6_TOOL_EXECUTION_FINISHED"), None)
        tool_names = {record["tool_name"] for record in records if record["tool_name"]}
        if len(records) > HISTORY_LIMIT:
            warn("Requests: audit history detail limit reached")
        results.append({
            "request_id": request_id,
            "case_id": case_id,
            "tool_name": next(iter(tool_names)) if len(tool_names) == 1 else "UNKNOWN_OR_CONFLICTING",
            "latest_event": latest["event_type"],
            "latest_timestamp": latest["timestamp"],
            "observed_status": latest["status"],
            "execution_result": finished["status"] if finished else "",
            "audit_count": len(records),
            "audit_history": records[:HISTORY_LIMIT],
            "gui_execution_available": False
        })
    return sorted(results, key=lambda item: timestamp_key(item, "latest_timestamp"), reverse=True)


def get_execution_statistics():
    return build_execution_statistics(get_execution_audit())
