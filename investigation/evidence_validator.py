
from copy import deepcopy

from investigation.ai_investigation_specialist import (
    REQUIRED_FIELDS
)


VALIDATION_VERSION = "1.0"

VALID_CONFIDENCE = {
    "LOW",
    "MEDIUM",
    "HIGH"
}

VALID_PRIORITY = {
    "LOW",
    "MEDIUM",
    "HIGH"
}

MAX_ITEMS = 50
MAX_STATEMENT_LENGTH = 2000


def is_valid_text(value):

    return (
        isinstance(value, str)
        and bool(value.strip())
        and len(value) <= MAX_STATEMENT_LENGTH
    )


def collect_evidence_ids(context):

    evidence_ids = set()

    events = context.get(
        "evidence", {}
    ).get("events", [])

    for event in events:

        event_id = event.get("event_uid")

        if is_valid_text(event_id):
            evidence_ids.add(event_id)

    return evidence_ids


def collect_historical_case_ids(context):

    case_ids = set()

    history = context.get("history", {})

    if history.get("available") is not True:
        return case_ids

    for case in history.get("related_cases", []):

        case_id = case.get("case_id")

        if is_valid_text(case_id):
            case_ids.add(case_id)

    return case_ids


def validate_evidence_references(
    evidence_ids,
    available_ids,
    location,
    errors
):

    if not isinstance(evidence_ids, list):

        errors.append(
            f"{location}: evidence_ids must be a list."
        )

        return

    if not evidence_ids:

        errors.append(
            f"{location}: evidence references are required."
        )

        return

    if len(evidence_ids) > MAX_ITEMS:

        errors.append(
            f"{location}: too many evidence references."
        )

        return

    for evidence_id in evidence_ids:

        if not is_valid_text(evidence_id):

            errors.append(
                f"{location}: invalid evidence ID."
            )

            continue

        if evidence_id not in available_ids:

            errors.append(
                f"{location}: unknown evidence ID "
                f"{evidence_id}."
            )


def validate_claims(
    claims,
    available_ids,
    field,
    errors
):

    for index, claim in enumerate(claims):

        location = f"{field}[{index}]"

        if not isinstance(claim, dict):

            errors.append(
                f"{location}: must be a dictionary."
            )

            continue

        allowed_fields = {
            "statement",
            "evidence_ids"
        }

        if field == "hypotheses":

            allowed_fields.update({
                "confidence",
                "reasoning"
            })

        if set(claim) != allowed_fields:

            errors.append(
                f"{location}: invalid claim fields."
            )

        if not is_valid_text(
            claim.get("statement")
        ):

            errors.append(
                f"{location}: invalid statement."
            )

        validate_evidence_references(
            claim.get("evidence_ids"),
            available_ids,
            location,
            errors
        )

        if field == "hypotheses":

            confidence = claim.get("confidence")

            if (
                not isinstance(confidence, str)
                or confidence not in VALID_CONFIDENCE
            ):

                errors.append(
                    f"{location}: invalid confidence."
                )

            if not is_valid_text(
                claim.get("reasoning")
            ):

                errors.append(
                    f"{location}: invalid reasoning."
                )


def validate_historical_insights(
    insights,
    available_case_ids,
    errors
):

    for index, insight in enumerate(insights):

        location = f"historical_insights[{index}]"

        if not isinstance(insight, dict):

            errors.append(
                f"{location}: must be a dictionary."
            )

            continue

        if set(insight) != {
            "case_id",
            "statement"
        }:

            errors.append(
                f"{location}: invalid insight fields."
            )

        case_id = insight.get("case_id")

        if (
            not is_valid_text(case_id)
            or case_id not in available_case_ids
        ):

            errors.append(
                f"{location}: unknown historical case."
            )

        if not is_valid_text(
            insight.get("statement")
        ):

            errors.append(
                f"{location}: invalid statement."
            )


def validate_recommended_steps(
    steps,
    errors
):

    for index, step in enumerate(steps):

        location = f"recommended_steps[{index}]"

        if not isinstance(step, dict):

            errors.append(
                f"{location}: must be a dictionary."
            )

            continue

        if set(step) != {
            "action",
            "reason",
            "priority"
        }:

            errors.append(
                f"{location}: invalid step fields."
            )

        for field in ("action", "reason"):

            if not is_valid_text(
                step.get(field)
            ):

                errors.append(
                    f"{location}: invalid {field}."
                )

        priority = step.get("priority")

        if (
            not isinstance(priority, str)
            or priority not in VALID_PRIORITY
        ):

            errors.append(
                f"{location}: invalid priority."
            )


def validate_analysis_structure(
    analysis,
    errors
):

    if not isinstance(analysis, dict):

        errors.append(
            "Analysis must be a dictionary."
        )

        return False

    if set(analysis) != set(REQUIRED_FIELDS):

        errors.append(
            "Analysis fields do not match the schema."
        )

        return False

    if not is_valid_text(
        analysis.get("summary")
    ):

        errors.append("Invalid analysis summary.")

    for field in REQUIRED_FIELDS:

        if field == "summary":
            continue

        items = analysis[field]

        if not isinstance(items, list):

            errors.append(
                f"{field} must be a list."
            )

            continue

        if len(items) > MAX_ITEMS:

            errors.append(
                f"{field} exceeds item limit."
            )

    return not errors


def validate_ai_analysis(context, ai_result):

    if not isinstance(context, dict):

        raise TypeError(
            "Context must be a dictionary."
        )

    if not isinstance(ai_result, dict):

        raise TypeError(
            "AI result must be a dictionary."
        )

    errors = []

    case_id = context.get("case_id")

    if not is_valid_text(case_id):

        errors.append(
            "Invalid context case ID."
        )

    if ai_result.get("success") is not True:

        errors.append(
            "AI investigation was not successful."
        )

    if ai_result.get("case_id") != case_id:

        errors.append(
            "AI result case ID does not match context."
        )

    analysis = ai_result.get("analysis")

    if not errors:

        structure_valid = validate_analysis_structure(
            analysis,
            errors
        )

        if structure_valid:

            try:

                available_ids = collect_evidence_ids(
                    context
                )

                available_case_ids = (
                    collect_historical_case_ids(
                        context
                    )
                )

            except (TypeError, AttributeError):

                errors.append(
                    "Invalid investigation context."
                )

            else:

                validate_claims(
                    analysis["confirmed_facts"],
                    available_ids,
                    "confirmed_facts",
                    errors
                )

                validate_claims(
                    analysis["hypotheses"],
                    available_ids,
                    "hypotheses",
                    errors
                )

                validate_historical_insights(
                    analysis["historical_insights"],
                    available_case_ids,
                    errors
                )

                validate_recommended_steps(
                    analysis["recommended_steps"],
                    errors
                )

                for index, unknown in enumerate(
                    analysis["unknowns"]
                ):

                    if not is_valid_text(unknown):

                        errors.append(
                            f"unknowns[{index}]: "
                            "invalid text."
                        )

    validated = not errors

    return {
        "success": validated,
        "case_id": case_id,
        "validation_version": VALIDATION_VERSION,
        "validated": validated,
        "validation_errors": errors,
        "error_count": len(errors),
        "analysis": (
            deepcopy(analysis)
            if validated
            else None
        ),
        "validation_scope": "SCHEMA_AND_REFERENCES",
        "human_review_required": True,
        "response_execution_allowed": False
    }
