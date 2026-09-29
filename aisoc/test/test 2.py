from tools import (
    get_ip_activity,
    analyse_ip,
    build_timeline,
    get_ip_events,
    failed_then_success,
    detect_brute_force,
    detect_password_spray
)

LOG_PATH = "logs/test_auth.log"

activity = get_ip_activity(LOG_PATH)

passed = 0
failed = 0


def run_test(name, condition):

    global passed, failed

    if condition:
        print(f"[PASS] {name}")
        passed += 1
    else:
        print(f"[FAIL] {name}")
        failed += 1


print("=== AISOC V2 Automated Tests ===\n")


# --------------------------------------------------
# Test 1: Normal login
# --------------------------------------------------

data = activity["10.0.0.10"]

risk, reason, evidence, detections, risk_score = analyse_ip(data)

run_test(
    "Normal login has no detections",
    len(detections) == 0
)

run_test(
    "Normal login risk score is 10",
    risk_score == 10
)


# --------------------------------------------------
# Test 2: Small number of failed logins
# --------------------------------------------------

data = activity["10.0.0.20"]

risk, reason, evidence, detections, risk_score = analyse_ip(data)

run_test(
    "Two failed logins do not trigger brute force",
    "SSH_BRUTE_FORCE" not in detections
)

run_test(
    "Two failed logins do not trigger password spraying",
    "PASSWORD_SPRAYING" not in detections
)


# --------------------------------------------------
# Test 3: Brute force detection
# --------------------------------------------------

data = activity["185.12.44.8"]

risk, reason, evidence, detections, risk_score = analyse_ip(data)

run_test(
    "Five failed logins within 5 minutes trigger brute force",
    "SSH_BRUTE_FORCE" in detections
)

run_test(
    "Brute force adds 40 risk points",
    risk_score == 40
)


# --------------------------------------------------
# Test 4: Password spraying
# --------------------------------------------------

data = activity["203.0.113.50"]

risk, reason, evidence, detections, risk_score = analyse_ip(data)

run_test(
    "Five different usernames trigger password spraying",
    "PASSWORD_SPRAYING" in detections
)

run_test(
    "Password spraying also triggers brute force under current rules",
    "SSH_BRUTE_FORCE" in detections
)

run_test(
    "Combined brute force + spray risk score is 80",
    risk_score == 80
)


# --------------------------------------------------
# Test 5: Failed logins followed by successful login
# --------------------------------------------------

data = activity["198.51.100.25"]

risk, reason, evidence, detections, risk_score = analyse_ip(data)

run_test(
    "Failed logins followed by success trigger suspicious login",
    "SUSPICIOUS_LOGIN_SUCCESS" in detections
)

run_test(
    "Failed-success sequence also triggers brute force",
    "SSH_BRUTE_FORCE" in detections
)

run_test(
    "Failed-success sequence risk score is 90",
    risk_score == 90
)


# --------------------------------------------------
# Test 6: Slow failures should NOT trigger brute force
# --------------------------------------------------

data = activity["192.0.2.77"]

risk, reason, evidence, detections, risk_score = analyse_ip(data)

run_test(
    "Five failures spread over hours do not trigger brute force",
    "SSH_BRUTE_FORCE" not in detections
)

run_test(
    "Slow failures do not trigger password spraying",
    "PASSWORD_SPRAYING" not in detections
)


# --------------------------------------------------
# Test 7: Timeline
# --------------------------------------------------

events = get_ip_events(activity, "198.51.100.25")
timeline = build_timeline(events)

run_test(
    "Timeline contains 6 events",
    len(timeline) == 6
)

run_test(
    "Timeline first event is FAIL",
    timeline[0]["status"] == "FAIL"
)

run_test(
    "Timeline final event is SUCCESS",
    timeline[-1]["status"] == "SUCCESS"
)

run_test(
    "Timeline username is root",
    timeline[-1]["username"] == "root"
)

run_test(
    "Timeline IP is correct",
    timeline[-1]["ip"] == "198.51.100.25"
)


# --------------------------------------------------
# Test 8: Unknown IP
# --------------------------------------------------

events = get_ip_events(activity, "1.2.3.4")

run_test(
    "Unknown IP returns empty event list",
    events == []
)


# --------------------------------------------------
# Test 9: Empty events
# --------------------------------------------------

run_test(
    "Empty event list does not trigger brute force",
    detect_brute_force([]) is False
)

run_test(
    "Empty event list does not trigger password spraying",
    detect_password_spray([]) is False
)

run_test(
    "Empty event list does not trigger failed-then-success",
    failed_then_success([]) is False
)


# --------------------------------------------------
# Test 10: Same username repeated should NOT be spray
# --------------------------------------------------

same_user_events = [
    "Sep 13 12:00:00 server sshd[2001]: Failed password for root from 8.8.8.8 port 50001 ssh2",
    "Sep 13 12:00:20 server sshd[2002]: Failed password for root from 8.8.8.8 port 50002 ssh2",
    "Sep 13 12:00:40 server sshd[2003]: Failed password for root from 8.8.8.8 port 50003 ssh2",
    "Sep 13 12:01:00 server sshd[2004]: Failed password for root from 8.8.8.8 port 50004 ssh2",
    "Sep 13 12:01:20 server sshd[2005]: Failed password for root from 8.8.8.8 port 50005 ssh2",
]

run_test(
    "Repeated attempts against one username are not password spraying",
    detect_password_spray(same_user_events) is False
)

run_test(
    "Repeated attempts against one username still trigger brute force",
    detect_brute_force(same_user_events) is True
)


# --------------------------------------------------
# Test 11: Successful login outside 5-minute window
# --------------------------------------------------

late_success_events = [
    "Sep 13 13:00:00 server sshd[3001]: Failed password for admin from 9.9.9.9 port 51001 ssh2",
    "Sep 13 13:00:20 server sshd[3002]: Failed password for admin from 9.9.9.9 port 51002 ssh2",
    "Sep 13 13:00:40 server sshd[3003]: Failed password for admin from 9.9.9.9 port 51003 ssh2",
    "Sep 13 13:01:00 server sshd[3004]: Failed password for admin from 9.9.9.9 port 51004 ssh2",
    "Sep 13 13:01:20 server sshd[3005]: Failed password for admin from 9.9.9.9 port 51005 ssh2",
    "Sep 13 13:10:00 server sshd[3006]: Accepted password for admin from 9.9.9.9 port 51006 ssh2",
]

run_test(
    "Success outside 5-minute window does not trigger suspicious login",
    failed_then_success(late_success_events) is False
)


# --------------------------------------------------
# Test 12: Exactly 300 seconds boundary
# --------------------------------------------------

boundary_events = [
    "Sep 13 14:00:00 server sshd[4001]: Failed password for root from 7.7.7.7 port 52001 ssh2",
    "Sep 13 14:01:00 server sshd[4002]: Failed password for root from 7.7.7.7 port 52002 ssh2",
    "Sep 13 14:02:00 server sshd[4003]: Failed password for root from 7.7.7.7 port 52003 ssh2",
    "Sep 13 14:03:00 server sshd[4004]: Failed password for root from 7.7.7.7 port 52004 ssh2",
    "Sep 13 14:05:00 server sshd[4005]: Failed password for root from 7.7.7.7 port 52005 ssh2",
]

run_test(
    "Exactly 300 seconds is inside brute-force window",
    detect_brute_force(boundary_events) is True
)


# --------------------------------------------------
# Test 13: Invalid user username parsing
# --------------------------------------------------

invalid_user_events = [
    "Sep 13 15:00:00 server sshd[5001]: Failed password for invalid user alice from 6.6.6.6 port 53001 ssh2",
    "Sep 13 15:00:20 server sshd[5002]: Failed password for invalid user bob from 6.6.6.6 port 53002 ssh2",
    "Sep 13 15:00:40 server sshd[5003]: Failed password for invalid user charlie from 6.6.6.6 port 53003 ssh2",
    "Sep 13 15:01:00 server sshd[5004]: Failed password for invalid user david from 6.6.6.6 port 53004 ssh2",
    "Sep 13 15:01:20 server sshd[5005]: Failed password for invalid user test from 6.6.6.6 port 53005 ssh2",
]

run_test(
    "Invalid-user password spray is detected",
    detect_password_spray(invalid_user_events) is True
)


# --------------------------------------------------
# Summary
# --------------------------------------------------

print("\n=== Test Summary ===")
print(f"Passed: {passed}")
print(f"Failed: {failed}")
print(f"Total:  {passed + failed}")

if failed == 0:
    print("\nAll tests passed. AISOC V2 detection engine looks good.")
else:
    print("\nSome tests failed. Fix them before closing V2.")