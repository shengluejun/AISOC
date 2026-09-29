import time

ALLOWED_ACTIONS = {
    "BLOCK_IP"
}


def evaluate_policy(action):

    action_name = action.get("action")
    target = action.get("target")

    if action_name not in ALLOWED_ACTIONS:
        return {
            "allowed": False,
            "reason": "Action is not permitted by policy"
        }

    if not isinstance(target, str) or not target:
        return {
            "allowed": False,
            "reason": "Invalid action target"
        }

    if action.get("status") != "APPROVED":
        return {
            "allowed": False,
            "reason": "Human approval is required"
        }

    return {
        "allowed": True,
        "reason": "Policy requirements satisfied"
    }