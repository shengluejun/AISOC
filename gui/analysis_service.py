from gui.data_service import project_fields, timestamp_key
from gui.investigation_service import (
    bounded, format_identifiers, load_investigation_plans, load_reliability_records,
    project_items, review_flags, safe_dict
)


def plan_fields(record):
    return project_fields(record, ("case_id", "plan_id", "record_id", "created_at"))


def project_changes(items):
    changes = []
    for item in bounded(items, "Revision changes"):
        if not isinstance(item, dict):
            continue
        row = project_fields(item, (
            "action", "source", "rule_id", "reason", "task_type",
            "task_id", "hypothesis_id", "outcome"
        ))
        row["evidence_ids"] = format_identifiers(item.get("evidence_ids"))
        changes.append(row)
    return changes


def get_investigation_tasks(case_id):
    results = []
    for record in load_investigation_plans(case_id):
        parent = plan_fields(record)
        plan = safe_dict(record.get("plan"))
        for kind, tasks, fields in (
            ("PLANNED_TASK", plan.get("tasks"), ("description", "priority", "domain", "adaptive_reason")),
            ("TASK_RESULT", record.get("task_results"), (
                "timestamp", "error", "new_evidence_count", "duplicate_count",
                "rejected_count", "omitted_count"
            ))
        ):
            for task in bounded(tasks, "Tasks"):
                if not isinstance(task, dict):
                    continue
                row = project_fields(task, ("task_id", "task_type", "status", "attempt_count", *fields))
                if kind == "TASK_RESULT":
                    row["adaptive_changes"] = project_changes(task.get("adaptive_changes"))
                results.append({**parent, **row, "record_type": kind})
    return sorted(results, key=lambda item: timestamp_key(
        {"timestamp": item.get("timestamp") or item["created_at"]}
    ), reverse=True)


def get_plan_revisions(case_id):
    results = []
    for record in load_investigation_plans(case_id):
        for entry in bounded(record.get("revision_history"), "Revisions"):
            if not isinstance(entry, dict):
                continue
            changes = project_changes(entry.get("changes"))
            row = {
                **plan_fields(record),
                **project_fields(entry, ("revision", "timestamp", "plan_modified")),
                "changes": changes
            }
            outcomes = (change["outcome"] or change["action"] for change in changes)
            row["actions"] = ", ".join(dict.fromkeys(outcome for outcome in outcomes if outcome))[:1000]
            results.append(row)
    return sorted(results, key=timestamp_key, reverse=True)


def get_correction_history(case_id):
    results = []
    for record in load_reliability_records(case_id, "FINAL_REPORT"):
        payload = record["payload"]
        parent = project_fields(payload, ("case_id", "run_id", "plan_id"))
        for entry in bounded(payload.get("correction_history"), "Correction rounds"):
            if not isinstance(entry, dict):
                continue
            base = {**parent, **project_fields(entry, (
                "round_number", "started_at", "finished_at", "failed_action_count",
                "investigation_changed", "evidence_changed"
            ))}
            actions = project_items(entry.get("action_results"), (
                "action_id", "action_type", "status", "reason", "timestamp"
            ), "Correction actions")
            if not actions:
                results.append(review_flags(base))
            for action in actions:
                results.append(review_flags({**base, **action}))
    return sorted(results, key=lambda item: timestamp_key(
        {"timestamp": item.get("timestamp") or item["finished_at"]}
    ), reverse=True)


def get_hypothesis_records(case_id):
    results = []
    for record in load_reliability_records(case_id, "FINAL_REPORT"):
        payload = record["payload"]
        validation = safe_dict(payload.get("validation_report"))
        parent = project_fields(payload, ("case_id", "run_id", "plan_id"))
        for item in bounded(validation.get("hypotheses"), "Hypotheses"):
            if not isinstance(item, dict):
                continue
            row = {**parent, **project_fields(item, (
                "hypothesis_id", "domain", "statement", "status", "reasoning", "confirmed_attack"
            ))}
            for field in ("supporting_evidence_ids", "contradicting_evidence_ids"):
                row[field] = format_identifiers(item.get(field))
            results.append(review_flags(row))
    return results


def get_checkpoint_records(case_id):
    results = []
    for record in load_reliability_records(case_id, "CHECKPOINT"):
        payload = record["payload"]
        state = safe_dict(payload.get("correction_state"))
        row = project_fields(record, ("record_id", "case_id", "run_id", "created_at", "record_type"))
        row.update(project_fields(payload, ("phase", "plan_id", "tool_calls")))
        row.update(project_fields(state, ("status", "round_count", "total_actions")))
        results.append(review_flags(row))
    return sorted(results, key=lambda item: timestamp_key(item, "created_at"), reverse=True)
