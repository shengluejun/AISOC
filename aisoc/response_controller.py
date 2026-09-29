from response_actions import (
    create_response_action,
    validate_response_action,
    requires_approval,
    approve_response_action
)

from capabilities import (
    create_capability,
    sign_capability
)

from secure_executor import (
    secure_execute
)

from case_manager import (
    add_response_proposal,
    update_case_status
)

from audit_store import (
    write_audit_event
)

def propose_case_response(case, action, target, reason):

    proposal = (create_response_action(action, target, reason))

    validation = (validate_response_action(proposal))

    if not validation["valid"]:

        return {
            "success": False,
            "proposal": proposal,
            "validation": validation
        }

    add_response_proposal(case, proposal)

    approval_required = (requires_approval(proposal))

    if approval_required:

        update_case_status(case, "AWAITING_APPROVAL")

    write_audit_event(
        "RESPONSE_PROPOSED",
        {
            "action": action,

            "target": target,

            "reason": reason,

            "requires_approval": approval_required
        },

        case["case_id"]
    )

    return{
        "success": True,
        "proposal": proposal,
        "requires_approval": approval_required
    }

def execute_approved_case_response(case, proposal, human_approved):

    if human_approved is not True:

        rejected = (approve_response_action(proposal, False))

        write_audit_event(
            "RESPONSE_REJECTED",
            {
                "action": rejected.get("action"),

                "target": rejected.get("target")
            },
            case["case_id"]
        )

        update_case_status(case, "OPEN")

        return {
            "success": False,
            "status": "REJECTED"
        }

    validation = (validate_response_action(proposal))

    if not validation["valid"]:

        return {
            "success": False,
            "error": validation["reason"]
        }

    approved = (approve_response_action(proposal, True))

    capability = (create_capability(approved["action"], approved["target"]))

    capability = (sign_capability(capability))

    result = secure_execute(approved, capability)

    if result.get("success"):

        update_case_status(case, "CONTAINED")

        write_audit_event(
            "RESPONSE_EXECUTED",
            {
                "action":
                    approved[
                        "action"
                    ],

                "target":
                    approved[
                        "target"
                    ]
            },
            case["case_id"]
        )

    else:

        write_audit_event(
            "RESPONSE_EXECUTION_FAILED",
            {
                "result": result
            },
            case["case_id"]
        )

    return result