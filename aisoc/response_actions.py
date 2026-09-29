ALLOWED_ACTIONS = [
    "BLOCK_IP"
]

SIMULATED_BLOCKLIST = set()

def create_response_action(action, target, reason):

    return {
        "action": action,
        "target": target,
        "reason": reason,
        "status": "PROPOSED"
    }

def validate_response_action(response_action):

    action = response_action.get("action")
    target = response_action.get("target")
    reason = response_action.get("reason")

    if action not in ALLOWED_ACTIONS:
        return {
            "valid": False,
            "reason": "Action is not allowed"
        }

    if not isinstance(target, str) or not target:
        return {
            "valid": False,
            "reason": "Invalid target"
        }

    if not isinstance(reason, str) or not reason:
        return {
            "valid": False,
            "reason": "Response reason is required"
        }

    return {
        "valid": True,
        "reason": "Action passed validation"
    }

def requires_approval(response_action):

    high_risk_actions = [
        "BLOCK_IP"
    ]

    return response_action.get("action") in high_risk_actions

def approve_response_action(response_action, approved):

    if not approved:
        response_action["status"] = "REJECTED"
        return response_action

    response_action["status"] = "APPROVED"

    return response_action

def execute_response_action(response_action):

    if response_action.get("status") != "APPROVED":
        return {
            "success": False,
            "error": "Action has not been approved"

        }

    action = response_action.get("action")
    target = response_action.get("target")

    if action == "BLOCK_IP":

        SIMULATED_BLOCKLIST.add(target)

        response_action["status"] = "EXECUTED"

        return {
            "success": True,
            "action": response_action,
            "message": f"Simulated block applied to {target}"
        }

    return {
        "success": False,
        "error": "Unsupported action"
    }