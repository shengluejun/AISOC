
from memory.case_search import search_cases


CORRELATION_WEIGHTS = {
    "related_ips": 40,
    "related_users": 30,
    "related_hosts": 20,
    "event_types": 10
}


FIELD_LABELS = {
    "related_ips": "IP address",
    "related_users": "Username",
    "related_hosts": "Host",
    "event_types": "Event type"
}


def get_correlation_level(score):
    if score >= 70:
        return "STRONG"

    if score >= 40:
        return "MODERATE"

    if score > 0:
        return "WEAK"

    return "NONE"


def calculate_correlation(match):
    matched_fields = match.get(
        "matched_fields", {}
    )

    score = 0
    reasons = []

    for field, weight in CORRELATION_WEIGHTS.items():

        values = matched_fields.get(field, [])

        if not values:
            continue

        score += weight

        reasons.append({
            "field": field,
            "label": FIELD_LABELS[field],
            "matched_values": values,
            "weight": weight
        })

    return {
        **match,
        "correlation_score": score,
        "correlation_level": get_correlation_level(score),
        "correlation_reasons": reasons
    }


def correlate_case(
    current_case,
    min_score=20,
    limit=10
):
    if not isinstance(current_case, dict):
        raise TypeError(
            "Current case must be a dictionary."
        )

    case_id = current_case.get("case_id")

    if not isinstance(case_id, str) or not case_id.strip():
        raise ValueError("Valid Case ID required.")

    if type(min_score) is not int:
        raise TypeError("Minimum score must be an integer.")

    if not 0 <= min_score <= 100:
        raise ValueError(
            "Minimum score must be between 0 and 100."
        )

    if type(limit) is not int:
        raise TypeError("Limit must be an integer.")

    if limit < 1:
        raise ValueError("Limit must be at least 1.")

    from memory.investigation_memory import load_memories

    candidate_limit = max(
        1, len(load_memories())
    )

    matches = search_cases(
        related_ips=current_case.get("related_ips"),
        related_users=current_case.get("related_users"),
        related_hosts=current_case.get("related_hosts"),
        event_types=current_case.get("event_types"),
        exclude_case_id=case_id,
        limit=candidate_limit
    )

    results = []

    for match in matches:
        correlation = calculate_correlation(match)

        if correlation["correlation_score"] >= min_score:
            results.append(correlation)

    results.sort(
        key=lambda item: (
            -item["correlation_score"],
            item["case_id"] or ""
        )
    )

    return results[:limit]
