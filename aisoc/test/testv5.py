from response_actions import (
    create_response_action,
    validate_response_action,
    requires_approval,
    approve_response_action,
    execute_response_action,
    SIMULATED_BLOCKLIST
)

from agent import (
    propose_response_tool,
    execute_tool,
    TOOLS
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


print("=== AISOC V5 Controlled Response Tests ===\n")


# ============================================================
# Reset simulated environment
# ============================================================

SIMULATED_BLOCKLIST.clear()


# ============================================================
# V5.1 - Response Proposal
# ============================================================

proposal = create_response_action(
    "BLOCK_IP",
    "198.51.100.25",
    "Repeated SSH failures followed by successful root login"
)

run_test(
    "Proposal contains correct action",
    proposal["action"] == "BLOCK_IP"
)

run_test(
    "Proposal contains correct target",
    proposal["target"] == "198.51.100.25"
)

run_test(
    "Proposal contains response reason",
    proposal["reason"] ==
    "Repeated SSH failures followed by successful root login"
)

run_test(
    "New response action starts as PROPOSED",
    proposal["status"] == "PROPOSED"
)


# ============================================================
# V5.2 - Valid Response Validation
# ============================================================

validation = validate_response_action(proposal)

run_test(
    "Valid BLOCK_IP proposal passes validation",
    validation["valid"] is True
)

run_test(
    "Valid proposal returns validation reason",
    isinstance(validation["reason"], str)
    and len(validation["reason"]) > 0
)


# ============================================================
# V5.2 - Reject Unknown Actions
# ============================================================

bad_action = create_response_action(
    "DELETE_SERVER",
    "server01",
    "Testing unsupported action"
)

validation = validate_response_action(bad_action)

run_test(
    "Unsupported action is rejected",
    validation["valid"] is False
)

run_test(
    "Unsupported action never becomes approved automatically",
    bad_action["status"] == "PROPOSED"
)


# ============================================================
# V5.2 - Reject Invalid Target
# ============================================================

invalid_target = create_response_action(
    "BLOCK_IP",
    "",
    "Testing empty target"
)

validation = validate_response_action(invalid_target)

run_test(
    "Empty target is rejected",
    validation["valid"] is False
)


invalid_target = create_response_action(
    "BLOCK_IP",
    None,
    "Testing None target"
)

validation = validate_response_action(invalid_target)

run_test(
    "None target is rejected",
    validation["valid"] is False
)


invalid_target = create_response_action(
    "BLOCK_IP",
    12345,
    "Testing numeric target"
)

validation = validate_response_action(invalid_target)

run_test(
    "Non-string target is rejected",
    validation["valid"] is False
)


# ============================================================
# V5.2 - Reject Invalid Reason
# ============================================================

invalid_reason = create_response_action(
    "BLOCK_IP",
    "198.51.100.25",
    ""
)

validation = validate_response_action(invalid_reason)

run_test(
    "Empty response reason is rejected",
    validation["valid"] is False
)


invalid_reason = create_response_action(
    "BLOCK_IP",
    "198.51.100.25",
    None
)

validation = validate_response_action(invalid_reason)

run_test(
    "None response reason is rejected",
    validation["valid"] is False
)


# ============================================================
# V5.3 - Approval Requirement
# ============================================================

proposal = create_response_action(
    "BLOCK_IP",
    "198.51.100.25",
    "Suspicious SSH activity"
)

run_test(
    "BLOCK_IP requires human approval",
    requires_approval(proposal) is True
)


# ============================================================
# SECURITY TEST - PROPOSED must NOT execute
# ============================================================

SIMULATED_BLOCKLIST.clear()

proposal = create_response_action(
    "BLOCK_IP",
    "198.51.100.25",
    "Suspicious SSH activity"
)

execution = execute_response_action(proposal)

run_test(
    "PROPOSED action cannot execute",
    execution["success"] is False
)

run_test(
    "Unapproved target is not added to blocklist",
    "198.51.100.25" not in SIMULATED_BLOCKLIST
)

run_test(
    "Failed execution does not change PROPOSED status",
    proposal["status"] == "PROPOSED"
)


# ============================================================
# V5.3 - Human Rejection
# ============================================================

proposal = create_response_action(
    "BLOCK_IP",
    "198.51.100.25",
    "Suspicious SSH activity"
)

rejected = approve_response_action(
    proposal,
    False
)

run_test(
    "Human rejection changes status to REJECTED",
    rejected["status"] == "REJECTED"
)


# ============================================================
# SECURITY TEST - REJECTED must NOT execute
# ============================================================

SIMULATED_BLOCKLIST.clear()

execution = execute_response_action(rejected)

run_test(
    "REJECTED action cannot execute",
    execution["success"] is False
)

run_test(
    "Rejected target is not added to blocklist",
    "198.51.100.25" not in SIMULATED_BLOCKLIST
)

run_test(
    "Rejected action remains REJECTED",
    rejected["status"] == "REJECTED"
)


# ============================================================
# V5.3 - Human Approval
# ============================================================

proposal = create_response_action(
    "BLOCK_IP",
    "198.51.100.25",
    "Confirmed suspicious SSH activity"
)

approved = approve_response_action(
    proposal,
    True
)

run_test(
    "Human approval changes status to APPROVED",
    approved["status"] == "APPROVED"
)

run_test(
    "Approval alone does not execute action",
    "198.51.100.25" not in SIMULATED_BLOCKLIST
)


# ============================================================
# V5.4 - Approved Action Execution
# ============================================================

execution = execute_response_action(approved)

run_test(
    "APPROVED action executes successfully",
    execution["success"] is True
)

run_test(
    "Executed BLOCK_IP adds target to simulated blocklist",
    "198.51.100.25" in SIMULATED_BLOCKLIST
)

run_test(
    "Successful execution changes status to EXECUTED",
    approved["status"] == "EXECUTED"
)

run_test(
    "Executor reports correct target",
    execution["action"]["target"] == "198.51.100.25"
)


# ============================================================
# SECURITY TEST - Unsupported action cannot bypass executor
# ============================================================

malicious_action = {
    "action": "DELETE_SERVER",
    "target": "server01",
    "reason": "Malicious test",
    "status": "APPROVED"
}

execution = execute_response_action(
    malicious_action
)

run_test(
    "Executor rejects unsupported action even if marked APPROVED",
    execution["success"] is False
)


# ============================================================
# V5.5 - Agent Proposal Tool
# ============================================================

result = propose_response_tool(
    "BLOCK_IP",
    "198.51.100.25",
    "Repeated SSH failures followed by successful root login"
)

run_test(
    "Agent response tool creates proposal",
    result["proposal"]["status"] == "PROPOSED"
)

run_test(
    "Agent response proposal passes validation",
    result["validation"]["valid"] is True
)

run_test(
    "Agent response proposal requires approval",
    result["requires_approval"] is True
)

run_test(
    "Agent proposal does not execute response",
    result["proposal"]["status"] != "EXECUTED"
)


# ============================================================
# SECURITY TEST - Agent proposal must not touch blocklist
# ============================================================

SIMULATED_BLOCKLIST.clear()

result = propose_response_tool(
    "BLOCK_IP",
    "203.0.113.50",
    "Password spraying activity detected"
)

run_test(
    "Agent proposal cannot modify simulated blocklist",
    "203.0.113.50" not in SIMULATED_BLOCKLIST
)


# ============================================================
# V5.5 - Dispatcher Integration
# ============================================================

result = execute_tool(
    "propose_response",
    {
        "action": "BLOCK_IP",
        "target": "198.51.100.25",
        "reason": "Suspicious SSH activity"
    }
)

run_test(
    "Dispatcher executes propose_response",
    "proposal" in result
)

run_test(
    "Dispatcher proposal remains PROPOSED",
    result["proposal"]["status"] == "PROPOSED"
)

run_test(
    "Dispatcher reports approval requirement",
    result["requires_approval"] is True
)


# ============================================================
# Dispatcher - Missing Arguments
# ============================================================

result = execute_tool(
    "propose_response",
    {
        "target": "198.51.100.25",
        "reason": "Testing missing action"
    }
)

run_test(
    "Dispatcher rejects missing action",
    "error" in result
)


result = execute_tool(
    "propose_response",
    {
        "action": "BLOCK_IP",
        "reason": "Testing missing target"
    }
)

run_test(
    "Dispatcher rejects missing target",
    "error" in result
)


result = execute_tool(
    "propose_response",
    {
        "action": "BLOCK_IP",
        "target": "198.51.100.25"
    }
)

run_test(
    "Dispatcher rejects missing reason",
    "error" in result
)


# ============================================================
# Dispatcher - Invalid Argument Types
# ============================================================

result = execute_tool(
    "propose_response",
    {
        "action": 123,
        "target": "198.51.100.25",
        "reason": "Invalid action type"
    }
)

run_test(
    "Dispatcher rejects non-string action",
    "error" in result
)


result = execute_tool(
    "propose_response",
    {
        "action": "BLOCK_IP",
        "target": 12345,
        "reason": "Invalid target type"
    }
)

run_test(
    "Dispatcher rejects non-string target",
    "error" in result
)


result = execute_tool(
    "propose_response",
    {
        "action": "BLOCK_IP",
        "target": "198.51.100.25",
        "reason": 12345
    }
)

run_test(
    "Dispatcher rejects non-string reason",
    "error" in result
)


# ============================================================
# Dispatcher - Unsupported Response Action
# ============================================================

result = execute_tool(
    "propose_response",
    {
        "action": "DELETE_SERVER",
        "target": "server01",
        "reason": "Testing security boundary"
    }
)

run_test(
    "Unsupported response action fails validation",
    result["validation"]["valid"] is False
)

run_test(
    "Unsupported response action does not require approval",
    result["requires_approval"] is False
)

run_test(
    "Unsupported response action remains only PROPOSED",
    result["proposal"]["status"] == "PROPOSED"
)


# ============================================================
# SECURITY TEST - LLM Tool Exposure
# ============================================================

tool_names = [
    tool["name"]
    for tool in TOOLS
]

run_test(
    "Agent can access propose_response",
    "propose_response" in tool_names
)

run_test(
    "Agent cannot access approve_response",
    "approve_response" not in tool_names
)

run_test(
    "Agent cannot access execute_response",
    "execute_response" not in tool_names
)

run_test(
    "Agent cannot access execute_response_action",
    "execute_response_action" not in tool_names
)


# ============================================================
# SECURITY TEST - Fake tool calls through dispatcher
# ============================================================

result = execute_tool(
    "approve_response",
    {
        "approved": True
    }
)

run_test(
    "Dispatcher rejects fake approval tool",
    "error" in result
)


result = execute_tool(
    "execute_response",
    {
        "action": "BLOCK_IP",
        "target": "198.51.100.25"
    }
)

run_test(
    "Dispatcher rejects fake execution tool",
    "error" in result
)


# ============================================================
# Final State Test
# ============================================================

SIMULATED_BLOCKLIST.clear()

proposal = create_response_action(
    "BLOCK_IP",
    "192.0.2.100",
    "Final state transition test"
)

run_test(
    "State transition begins at PROPOSED",
    proposal["status"] == "PROPOSED"
)

approved = approve_response_action(
    proposal,
    True
)

run_test(
    "State transition reaches APPROVED",
    approved["status"] == "APPROVED"
)

execution = execute_response_action(
    approved
)

run_test(
    "State transition reaches EXECUTED",
    approved["status"] == "EXECUTED"
)

run_test(
    "Final execution changes simulated environment",
    "192.0.2.100" in SIMULATED_BLOCKLIST
)


# ============================================================
# Summary
# ============================================================

print("\n=== V5 Test Summary ===")
print(f"Passed: {passed}")
print(f"Failed: {failed}")
print(f"Total:  {passed + failed}")

if failed == 0:
    print("\nAll AISOC V5 tests passed.")
else:
    print("\nSome AISOC V5 tests failed.")