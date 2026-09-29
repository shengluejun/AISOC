from telemetry_tools import (
    investigate_telemetry_ip_tool
)

from threat_intel import (
    check_ip_reputation
)

from playbook_retriever import (
    search_playbooks
)

from specialist_agents import (
    investigation_agent,
    threat_intel_agent,
    response_advisor_agent
)

from case_manager import (
    create_case,
    add_evidence,
    add_finding,
    add_recommendation,
    update_case_status
)

from audit_store import (
    write_audit_event
)

def run_ip_investigation(ip, source="mock", use_ai=True):

    case = create_case(
        title=(f"Investigation of {ip}"),
        source=source,
        target=ip
    )

    case_id = case["case_id"]

    write_audit_event(
        "CASE_CREATED",
        {
            "target": ip,
            "source": source
        },
        case_id
    )

    update_case_status(case, "INVESTIGATING")

    telemetry = (investigate_telemetry_ip_tool(ip, source))

    if not  telemetry.get("success"):

        add_finding(case, 
            (
                "Telemetry retrieval "
                "failed."
            )
        )

        write_audit_event(
            "TELEMETRY_FAILED",
            telemetry,
            case_id
        )

        return{
            "success": False,
            "case": case,
            "error": telemetry.get(
                "error"
            )
        }

    add_evidence(
        case,
        {
            "type": "telemetry",
            "data": telemetry
        }
    )

    write_audit_event(
        "TELEMETRY_COLLECTED",
        {
            "event_count":
                telemetry["summary"]["total_events"]
        },
        case_id
    )

    threat_intel = (
        check_ip_reputation(ip)
    )

    add_evidence(
        case,
        {
            "type":
                "threat_intelligence",

            "data":
                threat_intel
        }
    )

    playbooks = search_playbooks(
        (
            "SSH authentication "
            "brute force suspicious login"
        )
    )

    playbook_summary = []

    for playbook in playbooks:

        playbook_summary.append(
            {
                "filename": playbook.get("filename"),
                "score": playbook.get("score")
            }
        )

    add_evidence(
        case,
        {
            "type": "playbook_matches",

            "data": playbook_summary
        }
    )

    if not use_ai:

        add_finding(
            case,
            (
                "AI specialist analysis "
                "was disabled."
            )
        )

        update_case_status(case, "OPEN")

        return{
            "success": True,
            "case": case
        }

    investigation_result = (investigation_agent({"telemetry": telemetry}))

    if investigation_result.get("success"):

        result = (investigation_result["result"])

        for finding in result.get("findings", []):

            add_finding(
                case,
                {
                    "source": "Investigation Agent",

                    "text": finding
                }
            )

        for recommendation in (result.get("recommendations", [])):

            add_recommendation(
                case,
                {
                    "source": "Investigation Agent",

                    "text": recommendation
                }

            )

    else:

        add_finding(
            case,
            {
                "source": "system",
                "text": (
                    "Investigation Agent "
                    "failed."
                )
            }
        )

    ti_result = (threat_intel_agent(
        {
            "telemetry": telemetry,

            "threat_intelligence": threat_intel
        }
    ))

    if ti_result.get("success"):

        result = ti_result["result"]

        for finding in result.get("findings",[]):

            add_finding(
                case,
                {
                    "source": "Threat Intelligence Agent",

                    "text": finding
                }
            )

        for recommendation in (result.get("recommendations", [])):

            add_recommendation(
                case,
                {
                    "source": "Threat Intelligence Agent",

                    "text": recommendation
                }
            )

    response_result = (
        response_advisor_agent(
            {
                "telemetry": telemetry,

                "threat_intelligence": threat_intel,

                "playbooks": playbook_summary
            }
        )
    )

    if response_result.get("success"):

        result = response_result["result"]

        for finding in result.get("findings",[]):

            add_finding(
                case,
                {
                    "source": "Response Advisor",

                    "text": finding
                }
            )

        for recommendation in (result.get("recommendations",[])):

            add_recommendation(
                case,
                {
                    "source": "Response Advisor",

                    "text": recommendation
                }
            )


        update_case_status(case, "OPEN")

        write_audit_event(

            "INVESTIGATION_COMPLETED",
            {
                "findings": len(case["findings"]),

                "recommendations": len(case["recommendations"])
            },

            case_id
        )

    return {
            "success": True,
    
            "case": case
            }  