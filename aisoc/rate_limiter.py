import time

ACTION_HISTORY = {}

MAX_ACTIONS = 3
WINDOW_SECONDS = 60

def check_rate_limit(action_name):

    now = time.time()

    history = ACTION_HISTORY.get(action_name, [])

    recent = []

    for timestamp in history:

        if now - timestamp <= WINDOW_SECONDS:
            recent.append(timestamp)

    ACTION_HISTORY[action_name] = recent

    if len(recent) >= MAX_ACTIONS:
        return {
            "allowed": False,
            "reason": "Rate limit exceeded"
        }

    return {
        "allowed": True,
        "reason": "Rate limit satisfied"
    }

def record_action(action_name):

    now = time.time()

    if action_name not in ACTION_HISTORY:
        ACTION_HISTORY[action_name] = []

    ACTION_HISTORY[action_name].append(now)

