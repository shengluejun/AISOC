from agent import (
    analyse_ip_tool,
    get_events_tool,
    get_timeline_tool,
    execute_tool
)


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


print("=== AISOC V3 Tool Tests ===\n")


# ----------------------------------------
# Test 1: Analyse IP tool
# ----------------------------------------

result = analyse_ip_tool("198.51.100.25")

run_test(
    "Analyse tool returns correct IP",
    result["ip"] == "198.51.100.25"
)

run_test(
    "Analyse tool detects brute force",
    "SSH_BRUTE_FORCE" in result["detections"]
)

run_test(
    "Analyse tool detects suspicious login success",
    "SUSPICIOUS_LOGIN_SUCCESS" in result["detections"]
)


# ----------------------------------------
# Test 2: Events tool
# ----------------------------------------

result = get_events_tool("198.51.100.25")

run_test(
    "Events tool returns events",
    len(result["events"]) == 6
)


# ----------------------------------------
# Test 3: Timeline tool
# ----------------------------------------

result = get_timeline_tool("198.51.100.25")

run_test(
    "Timeline tool returns six events",
    len(result["timeline"]) == 6
)

run_test(
    "Timeline ends with success",
    result["timeline"][-1]["status"] == "SUCCESS"
)


# ----------------------------------------
# Test 4: Unknown IP
# ----------------------------------------

result = analyse_ip_tool("1.2.3.4")

run_test(
    "Unknown IP returns error",
    "error" in result
)


# ----------------------------------------
# Test 5: Dispatcher
# ----------------------------------------

result = execute_tool(
    "analyse_ip",
    {"ip": "185.12.44.8"}
)

run_test(
    "Dispatcher executes analyse_ip",
    "SSH_BRUTE_FORCE" in result["detections"]
)


# ----------------------------------------
# Test 6: Missing argument
# ----------------------------------------

result = execute_tool(
    "analyse_ip",
    {}
)

run_test(
    "Missing IP is rejected",
    "error" in result
)


# ----------------------------------------
# Test 7: Invalid argument type
# ----------------------------------------

result = execute_tool(
    "analyse_ip",
    {"ip": 12345}
)

run_test(
    "Invalid IP type is rejected",
    "error" in result
)


# ----------------------------------------
# Test 8: Unknown tool
# ----------------------------------------

result = execute_tool(
    "delete_everything",
    {"ip": "198.51.100.25"}
)

run_test(
    "Unknown tool is rejected",
    "error" in result
)


print("\n=== Test Summary ===")
print(f"Passed: {passed}")
print(f"Failed: {failed}")
print(f"Total:  {passed + failed}")

if failed == 0:
    print("\nAll V3 tool tests passed.")
else:
    print("\nSome V3 tests failed.")