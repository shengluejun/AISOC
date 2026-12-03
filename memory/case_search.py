
from memory.investigation_memory import load_memories

SEARCH_FIELDS = (
    "related_ips",
    "related_users",
    "related_hosts",
    "event_types"
)

def normalise_query(values):
    if values is None:
        return set()

    if isinstance(values, str):
        values = [values]

    if not isinstance(values, (list, tuple, set)):
        raise TypeError(
            "Search values must be a string or a collection."
        )

    return {
        str(value).strip().lower()
        for value in values
        if value is not None and str(value).strip()
    }

def search_cases(
    related_ips=None,
    related_users=None,
    related_hosts=None,
    event_types=None,
    exclude_case_id=None,
    limit=10
):
    if not isinstance(limit, int) or isinstance(limit, bool):
        raise TypeError("Limit must be an integer.")

    if limit < 1:
        raise ValueError("Limit must be at least 1.")

    queries = {
        "related_ips": normalise_query(related_ips),
        "related_users": normalise_query(related_users),
        "related_hosts": normalise_query(related_hosts),
        "event_types": normalise_query(event_types)
    }

    if not any(queries.values()):
        return []

    results = []

    for record in load_memories():
        case_id = record.get("case_id")

        if case_id == exclude_case_id:
            continue

        matches = {}

        for field in SEARCH_FIELDS:
            query_values = queries[field]

            if not query_values:
                continue

            stored_values = normalise_query(
                record.get(field, [])
            )

            common_values = query_values & stored_values

            if common_values:
                matches[field] = sorted(common_values)

        if not matches:
            continue

        results.append({
            "case_id": case_id,
            "alert_id": record.get("alert_id"),
            "title": record.get("title"),
            "severity": record.get("severity"),
            "created_at": record.get("created_at"),
            "matched_fields": matches,
            "evidence_ids": record.get("evidence_ids", [])
        })

    results.sort(
        key=lambda item: (
            -len(item["matched_fields"]),
            item["case_id"] or ""
        )
    )

    return results[:limit]