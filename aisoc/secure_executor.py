from policy_engine import evaluate_policy

from audit import record_audit_event

from capabilities import (
    validate_capability
)

from rate_limiter import (
    check_rate_limit,
    record_action
)

from response_actions import (
    execute_response_action
)

def secure_execute(response_action, capability):

    policy_result = evaluate_policy(response_action)

    if not policy_result["allowed"]:

        record_audit_event(
            "ACTION_DENIED",
            {
                "stage": "POLICY",
                "action": response_action
            }
        )

        return {
            "success": False,
            "stage": "POLICY",
            "error": policy_result["reason"]
        }

    capability_result = validate_capability(
        capability,
        response_action.get("action"),
        response_action.get("target")
    )


    if not capability_result["valid"]:

        record_audit_event(
            "ACTION_DENIED",
            {
                "stage": "CAPABILITY",
                "action": response_action
            }
        )        

        return {
            "success": False,
            "stage": "CAPABILITY",
            "error": capability_result["reason"]
        }

    rate_result = check_rate_limit(
        response_action.get("action")
    )

    if not rate_result["allowed"]:

        record_audit_event(
            "ACTION_DENIED",
            {
                "stage": "RATE_LIMIT",
                "action": response_action
            }
        )

        return {
            "success": False,
            "stage": "RATE_LIMIT",
            "error": rate_result["reason"]
        }

    execution_result = execute_response_action(
        response_action
    )

    if not execution_result["success"]:

        record_audit_event(
            "ACTION_FAILED",
            {
                "stage": "EXECUTION",
                "action": response_action
            }
        )

        return{
            "success": False,
            "stage": "EXECUTION",
            "error": execution_result["error"]
        }

    record_action(response_action.get("action"))

    record_audit_event(
        "ACTION_EXECUTED",
        {
            "action": response_action
        }
    )

    return {
        "success": True,
        "stage": "EXECUTED",
        "result": execution_result
    }