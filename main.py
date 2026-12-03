import os
import getpass

from investigation.orchestrator import (
    run_ip_investigation
)

from response.controller import (
    propose_case_response,
    execute_approved_case_response
)

from reporting.report_generator import (
    generate_case_report
)


def print_case_summary(case):

    print()
    print("=" * 60)

    print(
        "AISOC CASE"
    )

    print("=" * 60)

    print(
        f"Case ID : "
        f"{case['case_id']}"
    )

    print(
        f"Target  : "
        f"{case['target']}"
    )

    print(
        f"Status  : "
        f"{case['status']}"
    )

    print()

    print("Findings:")

    for finding in case[
        "findings"
    ]:

        if isinstance(
            finding,
            dict
        ):

            print(
                "-",
                finding.get(
                    "text"
                )
            )

        else:

            print(
                "-",
                finding
            )

    print()

    print(
        "Recommendations:"
    )

    for recommendation in (
        case[
            "recommendations"
        ]
    ):

        if isinstance(
            recommendation,
            dict
        ):

            print(
                "-",
                recommendation.get(
                    "text"
                )
            )

        else:

            print(
                "-",
                recommendation
            )


def main():

    print()
    print(
        "================================="
    )

    print(
        "AISOC V8"
    )

    print(
        "Multi-Agent SOC Investigation"
    )

    print(
        "================================="
    )

    ip = input(
        "\nIP to investigate: "
    ).strip()

    if not ip:

        print(
            "IP is required."
        )

        return

    source = input(
        (
            "Telemetry source "
            "[mock/sentinel/splunk] "
            "(default mock): "
        )
    ).strip().lower()

    if not source:

        source = "mock"

    existing_key = os.getenv("OPENAI_API_KEY")

    if existing_key:
        api_key = getpass.getpass("OpenAI API Key (Enter to use existing): ").strip()

        if api_key:
            os.environ["OPENAI_API_KEY"] = api_key

    else:
        api_key = getpass.getpass("Enter OpenAI API Key: ").strip()

        if not api_key:
            print("OpenAI API Key is required.")
            return

        os.environ["OPENAI_API_KEY"] = api_key

    print()
    print(
        "Starting investigation..."
    )

    result = (
        run_ip_investigation(
            ip,
            source,
            use_ai=True
        )
    )

    if not result[
        "success"
    ]:

        print(
            "Investigation failed:"
        )

        print(
            result.get(
                "error"
            )
        )

        return

    case = result[
        "case"
    ]

    print_case_summary(
        case
    )

    print()
    print(
        "---------------------------------"
    )

    print(
        "Controlled Response"
    )

    print(
        "---------------------------------"
    )

    response_choice = input(
        (
            "Propose BLOCK_IP for "
            f"{ip}? [y/N]: "
        )
    ).strip().lower()

    if response_choice != "y":

        print(
            "No response proposed."
        )

        report_result = (
            generate_case_report(
                case[
                    "case_id"
                ]
            )
        )

        if report_result[
            "success"
        ]:

            print(
                "\nReport:"
            )

            print(
                report_result[
                    "path"
                ]
            )

        return

    reason = input(
        (
            "Reason for response: "
        )
    ).strip()

    if not reason:

        reason = (
            "Analyst selected "
            "containment after "
            "reviewing investigation."
        )

    proposal_result = (
        propose_case_response(
            case,
            "BLOCK_IP",
            ip,
            reason
        )
    )

    if not proposal_result[
        "success"
    ]:

        print(
            "Response proposal rejected."
        )

        print(
            proposal_result
        )

        return

    proposal = (
        proposal_result[
            "proposal"
        ]
    )

    print()
    print(
        "Response status: PROPOSED"
    )

    print(
        "Human approval required."
    )

    approval = input(
        (
            "Approve simulated "
            f"BLOCK_IP {ip}? "
            "[yes/NO]: "
        )
    ).strip().lower()

    human_approved = (
        approval == "yes"
    )

    execution_result = (
        execute_approved_case_response(
            case,
            proposal,
            human_approved
        )
    )

    print()
    print(
        "Response result:"
    )

    print(
        execution_result
    )

    report_result = (
        generate_case_report(
            case[
                "case_id"
            ]
        )
    )

    if report_result[
        "success"
    ]:

        print()
        print(
            "SOC report created:"
        )

        print(
            report_result[
                "path"
            ]
        )


if __name__ == "__main__":

    main()