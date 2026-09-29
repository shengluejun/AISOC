from tools import (
    get_ip_activity,
    analyse_ip,
    build_timeline,
    get_ip_events
)

LOG_PATH = "logs/test_auth.log"

activity = get_ip_activity(LOG_PATH)


def run_test(name, condition):
    if condition:
        print(f"[PASS] {name}")
    else:
        print(f"[FAIL] {name}")


# Test 1: Normal login should not trigger detection
data = activity["10.0.0.10"]

risk, reason, evidence, detections, risk_score = analyse_ip(data)

run_test(
    "Normal login has no detections",
    len(detections) == 0
)


# Test 2: Small number of failed logins should not trigger brute force
data = activity["10.0.0.20"]

risk, reason, evidence, detections, risk_score = analyse_ip(data)

run_test(
    "Two failed logins do not trigger brute force",
    "SSH_BRUTE_FORCE" not in detections
)


# Test 3: Brute force should be detected
data = activity["185.12.44.8"]

risk, reason, evidence, detections, risk_score = analyse_ip(data)

run_test(
    "Brute force detected",
    "SSH_BRUTE_FORCE" in detections
)


# Test 4: Password spraying should be detected
data = activity["203.0.113.50"]

risk, reason, evidence, detections, risk_score = analyse_ip(data)

run_test(
    "Password spraying detected",
    "PASSWORD_SPRAYING" in detections
)


# Test 5: Failed logins followed by success
data = activity["198.51.100.25"]

risk, reason, evidence, detections, risk_score = analyse_ip(data)

run_test(
    "Suspicious login success detected",
    "SUSPICIOUS_LOGIN_SUCCESS" in detections
)


# Test 6: Failures spread over many hours should NOT trigger brute force
data = activity["192.0.2.77"]

risk, reason, evidence, detections, risk_score = analyse_ip(data)

run_test(
    "Slow failed logins do not trigger brute force",
    "SSH_BRUTE_FORCE" not in detections
)


# Test 7: Timeline should contain 6 events
events = get_ip_events(activity, "198.51.100.25")
timeline = build_timeline(events)

run_test(
    "Timeline contains 6 events",
    len(timeline) == 6
)


# Test 8: Last timeline event should be successful
run_test(
    "Timeline ends with successful login",
    timeline[-1]["status"] == "SUCCESS"
)