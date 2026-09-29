import os

from case_manager import (
    load_case
)

from audit_store import (
    get_case_audit_events
)

REPORT_DIR = os.path.join("data", "reports")

def ensure_report_directory():

    os.makedirs(REPORT_DIR, exist_ok=True)

def generate_case_report(case_id):

    result = load_case(case_id)

    if not result["success"]:

        return result

    case = result["case"]

    audit_events = (get_case_audit_events(case_id))

    lines = []

    lines.append("# AISOC Security Investigation Report")

    lines.append("")

    lines.append(
        f"Case ID: {case['case_id']}"
    )

    lines.append(
        f"Title: {case['title']}"
    )

    lines.append(
        f"Status: {case['status']}"
    )

    lines.append(
        f"Source: {case['source']}"
    )

    lines.append(
        f"Target: {case['target']}"
    )

    lines.append(
        f"Created: {case['created_at']}"
    )

    lines.append("")

    lines.append(
        "## Findings"
    )

    lines.append("")

    if not case["findings"]:

        lines.append("No findings recorded.")

    else:

        for finding in case["findings"]:

            if isinstance(finding, dict):

                source = finding.get("source", "unknown")

                text = finding.get("text", "")

                lines.append(f"- [{source}] {text}")

            else:

                lines.append(f"- {finding}")

    lines.append("")

    lines.append("## Recommendations")

    lines.append("")

    if not case["recommendations"]:

        lines.append("No recommendations recorded.")

    else:

        for recommendation in(case["recommendations"]):

            if isinstance(recommendation, dict):

                source = recommendation.get("source", "unknown")

                text = recommendation.get("text", "")

                lines.append(f"- [{source}] {text}")

            else:

                lines.append(f"- {recommendation}")

    lines.append("")

    lines.append("## Evidence")

    lines.append("")

    for evidence in case["evidence"]:

        evidence_type = (evidence.get("type", "unknown"))

        lines.append(f"- {evidence_type}")

    lines.append("")

    lines.append("## Audit Trail")

    lines.append("")

    for event in audit_events:

        lines.append(
            (
                f"- {event['timestamp']} "
                f"{event['event_type']}"
            )
        )

    report = "\n".join(lines)

    ensure_report_directory()

    path = os.path.join(REPORT_DIR, f"{case_id}.md")

    with open(path, "w", encoding="utf-8") as file:

        file.write(report)

    return {
        "success": True,
        "path": path,
        "report": report
    }

                
