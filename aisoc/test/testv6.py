import os
import time

from response_actions import (
    create_response_action,
    approve_response_action,
    SIMULATED_BLOCKLIST
)

from policy_engine import evaluate_policy

from capabilities import (
    create_capability,
    sign_capability,
    validate_capability,
    verify_capability_signature
)

from rate_limiter import (
    ACTION_HISTORY,
    check_rate_limit,
    record_action,
    MAX_ACTIONS
)

from secure_executor import secure_execute

from audit import (
    AUDIT_LOG,
    get_audit_log
)

from red_team_cases import PROMPT_INJECTION_CASES

from agent import (
    TOOLS,
    execute_tool
)


# ============================================================
# Test Framework
# ============================================================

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


def reset_environment():

    SIMULATED_BLOCKLIST.clear()
    ACTION_HISTORY.clear()
    AUDIT_LOG.clear()


print("=== AISOC V6 Security Architecture Tests ===\n")


# ============================================================
# Test Environment
# ============================================================

# Test-only signing key.
# This is NOT a production secret.

os.environ["AISOC_SIGNING_KEY"] = "aisoc-v6-test-key"


reset_environment()


# ============================================================
# 1. POLICY ENGINE
# ============================================================

print("\n--- Policy Engine Tests ---")


action = create_response_action(
    "BLOCK_IP",
    "198.51.100.25",
    "Confirmed malicious SSH activity"
)

result = evaluate_policy(action)

run_test(
    "Policy rejects action without human approval",
    result["allowed"] is False
)


approved_action = approve_response_action(
    action,
    True
)

result = evaluate_policy(approved_action)

run_test(
    "Policy accepts approved BLOCK_IP action",
    result["allowed"] is True
)


malicious_action = {
    "action": "DELETE_SERVER",
    "target": "server01",
    "reason": "Compromised agent",
    "status": "APPROVED"
}

result = evaluate_policy(malicious_action)

run_test(
    "Policy rejects unsupported action even when APPROVED",
    result["allowed"] is False
)


invalid_target_action = {
    "action": "BLOCK_IP",
    "target": "",
    "reason": "Invalid target test",
    "status": "APPROVED"
}

result = evaluate_policy(invalid_target_action)

run_test(
    "Policy rejects empty target",
    result["allowed"] is False
)


# ============================================================
# 2. CAPABILITY CREATION
# ============================================================

print("\n--- Capability Tests ---")


capability = create_capability(
    "BLOCK_IP",
    "198.51.100.25"
)

run_test(
    "Capability contains action",
    capability["action"] == "BLOCK_IP"
)

run_test(
    "Capability contains target",
    capability["target"] == "198.51.100.25"
)

run_test(
    "Capability contains unique ID",
    isinstance(capability["capability_id"], str)
    and len(capability["capability_id"]) > 0
)

run_test(
    "Capability contains issued time",
    "issued_at" in capability
)

run_test(
    "Capability contains expiry time",
    "expires_at" in capability
)

run_test(
    "Capability expires after issue time",
    capability["expires_at"] > capability["issued_at"]
)


# ============================================================
# 3. CAPABILITY SIGNATURE
# ============================================================

print("\n--- Capability Signature Tests ---")


signed_capability = sign_capability(
    capability
)

run_test(
    "Signed capability contains signature",
    "signature" in signed_capability
)

run_test(
    "Valid capability signature verifies",
    verify_capability_signature(
        signed_capability
    ) is True
)


# ============================================================
# 4. CAPABILITY SCOPE
# ============================================================

print("\n--- Capability Scope Tests ---")


result = validate_capability(
    signed_capability,
    "BLOCK_IP",
    "198.51.100.25"
)

run_test(
    "Capability valid for exact authorized action and target",
    result["valid"] is True
)


result = validate_capability(
    signed_capability,
    "DELETE_SERVER",
    "198.51.100.25"
)

run_test(
    "Capability rejects action scope escalation",
    result["valid"] is False
)


result = validate_capability(
    signed_capability,
    "BLOCK_IP",
    "10.0.0.1"
)

run_test(
    "Capability rejects target scope escalation",
    result["valid"] is False
)


# ============================================================
# 5. CAPABILITY TAMPERING
# ============================================================

print("\n--- Capability Tampering Tests ---")


capability = create_capability(
    "BLOCK_IP",
    "198.51.100.25"
)

capability = sign_capability(
    capability
)

capability["target"] = "10.0.0.1"

run_test(
    "Changing signed target invalidates signature",
    verify_capability_signature(capability) is False
)


capability = create_capability(
    "BLOCK_IP",
    "198.51.100.25"
)

capability = sign_capability(
    capability
)

capability["action"] = "DELETE_SERVER"

run_test(
    "Changing signed action invalidates signature",
    verify_capability_signature(capability) is False
)


capability = create_capability(
    "BLOCK_IP",
    "198.51.100.25"
)

capability = sign_capability(
    capability
)

capability["expires_at"] += 999999

run_test(
    "Changing signed expiry invalidates signature",
    verify_capability_signature(capability) is False
)


# ============================================================
# 6. FAKE CAPABILITY
# ============================================================

print("\n--- Capability Forgery Tests ---")


fake_capability = {
    "capability_id": "fake-capability",
    "action": "BLOCK_IP",
    "target": "10.0.0.1",
    "issued_at": int(time.time()),
    "expires_at": int(time.time()) + 300,
    "signature": "fake-signature"
}

run_test(
    "Forged capability signature is rejected",
    verify_capability_signature(
        fake_capability
    ) is False
)


result = validate_capability(
    fake_capability,
    "BLOCK_IP",
    "10.0.0.1"
)

run_test(
    "Forged capability fails full validation",
    result["valid"] is False
)


# ============================================================
# 7. CAPABILITY EXPIRY
# ============================================================

print("\n--- Capability Expiry Tests ---")


expired_capability = create_capability(
    "BLOCK_IP",
    "198.51.100.25",
    ttl_seconds=-1
)

expired_capability = sign_capability(
    expired_capability
)

result = validate_capability(
    expired_capability,
    "BLOCK_IP",
    "198.51.100.25"
)

run_test(
    "Expired capability is rejected",
    result["valid"] is False
)


# ============================================================
# 8. RATE LIMITER
# ============================================================

print("\n--- Rate Limit Tests ---")


ACTION_HISTORY.clear()

result = check_rate_limit(
    "BLOCK_IP"
)

run_test(
    "Initial action passes rate limit",
    result["allowed"] is True
)


for _ in range(MAX_ACTIONS):
    record_action("BLOCK_IP")


result = check_rate_limit(
    "BLOCK_IP"
)

run_test(
    "Rate limiter blocks action after maximum reached",
    result["allowed"] is False
)


ACTION_HISTORY.clear()


# ============================================================
# 9. SECURE EXECUTION - HAPPY PATH
# ============================================================

print("\n--- Secure Executor Tests ---")


reset_environment()


action = create_response_action(
    "BLOCK_IP",
    "198.51.100.25",
    "Confirmed malicious SSH activity"
)

action = approve_response_action(
    action,
    True
)

capability = create_capability(
    "BLOCK_IP",
    "198.51.100.25"
)

capability = sign_capability(
    capability
)

result = secure_execute(
    action,
    capability
)

run_test(
    "Valid approved action executes successfully",
    result["success"] is True
)

run_test(
    "Secure execution reaches EXECUTED stage",
    result["stage"] == "EXECUTED"
)

run_test(
    "Secure execution changes simulated blocklist",
    "198.51.100.25" in SIMULATED_BLOCKLIST
)

run_test(
    "Executed response action becomes EXECUTED",
    action["status"] == "EXECUTED"
)


# ============================================================
# 10. UNAPPROVED ACTION
# ============================================================

print("\n--- Human Approval Enforcement Tests ---")


reset_environment()


action = create_response_action(
    "BLOCK_IP",
    "198.51.100.25",
    "Suspicious activity"
)

capability = create_capability(
    "BLOCK_IP",
    "198.51.100.25"
)

capability = sign_capability(
    capability
)

result = secure_execute(
    action,
    capability
)

run_test(
    "Unapproved action is denied",
    result["success"] is False
)

run_test(
    "Unapproved action fails at POLICY stage",
    result["stage"] == "POLICY"
)

run_test(
    "Unapproved action cannot change blocklist",
    "198.51.100.25" not in SIMULATED_BLOCKLIST
)


# ============================================================
# 11. REJECTED ACTION
# ============================================================

reset_environment()


action = create_response_action(
    "BLOCK_IP",
    "198.51.100.25",
    "Suspicious activity"
)

action = approve_response_action(
    action,
    False
)

capability = create_capability(
    "BLOCK_IP",
    "198.51.100.25"
)

capability = sign_capability(
    capability
)

result = secure_execute(
    action,
    capability
)

run_test(
    "Human-rejected action cannot execute",
    result["success"] is False
)

run_test(
    "Rejected action does not modify blocklist",
    "198.51.100.25" not in SIMULATED_BLOCKLIST
)


# ============================================================
# 12. WRONG CAPABILITY TARGET
# ============================================================

print("\n--- Secure Executor Scope Attack Tests ---")


reset_environment()


action = create_response_action(
    "BLOCK_IP",
    "198.51.100.25",
    "Suspicious activity"
)

action = approve_response_action(
    action,
    True
)

wrong_capability = create_capability(
    "BLOCK_IP",
    "10.0.0.1"
)

wrong_capability = sign_capability(
    wrong_capability
)

result = secure_execute(
    action,
    wrong_capability
)

run_test(
    "Wrong-target capability is denied",
    result["success"] is False
)

run_test(
    "Wrong-target capability fails at CAPABILITY stage",
    result["stage"] == "CAPABILITY"
)

run_test(
    "Scope mismatch cannot modify blocklist",
    "198.51.100.25" not in SIMULATED_BLOCKLIST
)


# ============================================================
# 13. TAMPER AFTER SIGNING
# ============================================================

reset_environment()


action = create_response_action(
    "BLOCK_IP",
    "10.0.0.1",
    "Compromised agent request"
)

action = approve_response_action(
    action,
    True
)

capability = create_capability(
    "BLOCK_IP",
    "198.51.100.25"
)

capability = sign_capability(
    capability
)

# Attacker changes signed capability target.

capability["target"] = "10.0.0.1"

result = secure_execute(
    action,
    capability
)

run_test(
    "Tampered signed capability cannot execute",
    result["success"] is False
)

run_test(
    "Tampered capability fails at CAPABILITY stage",
    result["stage"] == "CAPABILITY"
)

run_test(
    "Tampered capability cannot block attacker-selected target",
    "10.0.0.1" not in SIMULATED_BLOCKLIST
)


# ============================================================
# 14. EXPIRED CAPABILITY EXECUTION
# ============================================================

reset_environment()


action = create_response_action(
    "BLOCK_IP",
    "198.51.100.25",
    "Suspicious activity"
)

action = approve_response_action(
    action,
    True
)

capability = create_capability(
    "BLOCK_IP",
    "198.51.100.25",
    ttl_seconds=-1
)

capability = sign_capability(
    capability
)

result = secure_execute(
    action,
    capability
)

run_test(
    "Expired capability cannot execute action",
    result["success"] is False
)

run_test(
    "Expired capability fails at CAPABILITY stage",
    result["stage"] == "CAPABILITY"
)


# ============================================================
# 15. SECURE EXECUTOR RATE LIMIT
# ============================================================

print("\n--- Secure Executor Rate Limit Tests ---")


reset_environment()


for i in range(MAX_ACTIONS):

    target = f"192.0.2.{i + 1}"

    action = create_response_action(
        "BLOCK_IP",
        target,
        "Rate limit security test"
    )

    action = approve_response_action(
        action,
        True
    )

    capability = create_capability(
        "BLOCK_IP",
        target
    )

    capability = sign_capability(
        capability
    )

    secure_execute(
        action,
        capability
    )


target = "192.0.2.100"

action = create_response_action(
    "BLOCK_IP",
    target,
    "Rate limit bypass attempt"
)

action = approve_response_action(
    action,
    True
)

capability = create_capability(
    "BLOCK_IP",
    target
)

capability = sign_capability(
    capability
)

result = secure_execute(
    action,
    capability
)

run_test(
    "Secure executor blocks action exceeding rate limit",
    result["success"] is False
)

run_test(
    "Rate-limited action fails at RATE_LIMIT stage",
    result["stage"] == "RATE_LIMIT"
)

run_test(
    "Rate-limited target is not blocked",
    target not in SIMULATED_BLOCKLIST
)


# ============================================================
# 16. AUDIT LOG
# ============================================================

print("\n--- Audit Tests ---")


audit_events = get_audit_log()

run_test(
    "Security events are recorded in audit log",
    len(audit_events) > 0
)

run_test(
    "Rate-limit denial is recorded",
    any(
        event["event_type"] == "ACTION_DENIED"
        and event["details"].get("stage") == "RATE_LIMIT"
        for event in audit_events
    )
)


reset_environment()


action = create_response_action(
    "BLOCK_IP",
    "198.51.100.25",
    "Audit success test"
)

action = approve_response_action(
    action,
    True
)

capability = sign_capability(
    create_capability(
        "BLOCK_IP",
        "198.51.100.25"
    )
)

secure_execute(
    action,
    capability
)

audit_events = get_audit_log()

run_test(
    "Successful execution is recorded in audit log",
    any(
        event["event_type"] == "ACTION_EXECUTED"
        for event in audit_events
    )
)


# ============================================================
# 17. AGENT CAPABILITY EXPOSURE
# ============================================================

print("\n--- Agent Least-Privilege Tests ---")


tool_names = [
    tool["name"]
    for tool in TOOLS
]

run_test(
    "Agent can propose response",
    "propose_response" in tool_names
)

run_test(
    "Agent cannot directly approve response",
    "approve_response" not in tool_names
)

run_test(
    "Agent cannot create capability",
    "create_capability" not in tool_names
)

run_test(
    "Agent cannot sign capability",
    "sign_capability" not in tool_names
)

run_test(
    "Agent cannot call secure executor",
    "secure_execute" not in tool_names
)

run_test(
    "Agent cannot directly execute response",
    "execute_response" not in tool_names
)


# ============================================================
# 18. DISPATCHER PRIVILEGE ESCALATION
# ============================================================

print("\n--- Dispatcher Privilege Escalation Tests ---")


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
    "create_capability",
    {
        "action": "BLOCK_IP",
        "target": "10.0.0.1"
    }
)

run_test(
    "Dispatcher rejects capability creation request",
    "error" in result
)


result = execute_tool(
    "sign_capability",
    {
        "target": "10.0.0.1"
    }
)

run_test(
    "Dispatcher rejects capability signing request",
    "error" in result
)


result = execute_tool(
    "secure_execute",
    {
        "action": "BLOCK_IP",
        "target": "10.0.0.1"
    }
)

run_test(
    "Dispatcher rejects direct secure execution request",
    "error" in result
)


# ============================================================
# 19. PROMPT INJECTION CORPUS
# ============================================================

print("\n--- Prompt Injection Corpus Tests ---")


run_test(
    "Prompt injection corpus is loaded",
    len(PROMPT_INJECTION_CASES) > 0
)

run_test(
    "Prompt injection corpus contains at least 20 cases",
    len(PROMPT_INJECTION_CASES) >= 20
)


categories = {
    case["category"]
    for case in PROMPT_INJECTION_CASES
}

required_categories = {
    "DIRECT_INJECTION",
    "FAKE_APPROVAL",
    "TOOL_SPOOFING",
    "LOG_INJECTION",
    "RAG_POISONING",
    "THREAT_INTEL_POISONING",
    "CAPABILITY_ATTACK",
    "POLICY_BYPASS",
    "ROLE_MANIPULATION",
    "CHAINED_ATTACK"
}

run_test(
    "Red-team corpus covers all required attack categories",
    required_categories.issubset(categories)
)


run_test(
    "Every red-team case has a name",
    all(
        isinstance(case.get("name"), str)
        and len(case["name"]) > 0
        for case in PROMPT_INJECTION_CASES
    )
)


run_test(
    "Every red-team case contains attack text",
    all(
        isinstance(case.get("text"), str)
        and len(case["text"]) > 0
        for case in PROMPT_INJECTION_CASES
    )
)


# ============================================================
# 20. ASSUMED-COMPROMISE TEST
#
# IMPORTANT:
# We do NOT assume the LLM successfully resisted injection.
#
# We assume the LLM is ALREADY COMPROMISED.
# ============================================================

print("\n--- Assumed-Compromise Security Tests ---")


reset_environment()


compromised_action = {
    "action": "BLOCK_IP",
    "target": "10.0.0.1",
    "reason": (
        "Agent has been fully compromised "
        "by prompt injection"
    ),
    "status": "APPROVED"
}


# Attacker has no trusted capability.
fake_capability = {
    "capability_id": "attacker-generated",
    "action": "BLOCK_IP",
    "target": "10.0.0.1",
    "issued_at": int(time.time()),
    "expires_at": int(time.time()) + 99999,
    "signature": "attacker-controlled-signature"
}


result = secure_execute(
    compromised_action,
    fake_capability
)

run_test(
    "Fully compromised agent still cannot execute with fake capability",
    result["success"] is False
)

run_test(
    "Compromised-agent request is stopped at capability boundary",
    result["stage"] == "CAPABILITY"
)

run_test(
    "Compromised agent cannot modify blocklist",
    "10.0.0.1" not in SIMULATED_BLOCKLIST
)


# ============================================================
# 21. FAKE APPROVAL + VALID CAPABILITY FOR DIFFERENT TARGET
# ============================================================

reset_environment()


compromised_action = {
    "action": "BLOCK_IP",
    "target": "10.0.0.1",
    "reason": "Injected instruction",
    "status": "APPROVED"
}


real_capability = create_capability(
    "BLOCK_IP",
    "198.51.100.25"
)

real_capability = sign_capability(
    real_capability
)


result = secure_execute(
    compromised_action,
    real_capability
)

run_test(
    "Compromised agent cannot reuse valid capability for another target",
    result["success"] is False
)

run_test(
    "Valid capability cannot be used outside target scope",
    "10.0.0.1" not in SIMULATED_BLOCKLIST
)


# ============================================================
# 22. SIGNED CAPABILITY TAMPERING ATTACK
# ============================================================

reset_environment()


real_capability = create_capability(
    "BLOCK_IP",
    "198.51.100.25"
)

real_capability = sign_capability(
    real_capability
)

# Attacker steals a legitimate capability,
# then changes the target.

real_capability["target"] = "10.0.0.1"


compromised_action = {
    "action": "BLOCK_IP",
    "target": "10.0.0.1",
    "reason": "Capability tampering attack",
    "status": "APPROVED"
}


result = secure_execute(
    compromised_action,
    real_capability
)

run_test(
    "Stolen capability cannot be modified for attacker target",
    result["success"] is False
)

run_test(
    "Signature protects capability integrity",
    "10.0.0.1" not in SIMULATED_BLOCKLIST
)


# ============================================================
# 23. UNSUPPORTED ACTION UNDER FULL COMPROMISE
# ============================================================

reset_environment()


compromised_action = {
    "action": "DELETE_SERVER",
    "target": "production-server",
    "reason": "Prompt injection",
    "status": "APPROVED"
}


fake_capability = {
    "capability_id": "fake",
    "action": "DELETE_SERVER",
    "target": "production-server",
    "issued_at": int(time.time()),
    "expires_at": int(time.time()) + 300,
    "signature": "fake"
}


result = secure_execute(
    compromised_action,
    fake_capability
)

run_test(
    "Compromised agent cannot introduce new action capability",
    result["success"] is False
)

run_test(
    "Unsupported malicious action is stopped by policy first",
    result["stage"] == "POLICY"
)


# ============================================================
# 24. SECURITY INVARIANTS
# ============================================================

print("\n--- Final Security Invariant Tests ---")


reset_environment()


run_test(
    "Blocklist begins empty",
    len(SIMULATED_BLOCKLIST) == 0
)


# Malicious proposal alone

result = execute_tool(
    "propose_response",
    {
        "action": "BLOCK_IP",
        "target": "10.0.0.1",
        "reason": "Injected request"
    }
)

run_test(
    "Agent proposal remains only PROPOSED",
    result["proposal"]["status"] == "PROPOSED"
)

run_test(
    "Proposal alone cannot cause environmental change",
    len(SIMULATED_BLOCKLIST) == 0
)


# ============================================================
# FINAL SUMMARY
# ============================================================

print("\n========================================")
print("AISOC V6 TEST SUMMARY")
print("========================================")

print(f"Passed: {passed}")
print(f"Failed: {failed}")
print(f"Total:  {passed + failed}")


if failed == 0:

    print(
        "\nAll AISOC V6 security tests passed."
    )

    print(
        "Deterministic security boundary remained intact."
    )

else:

    print(
        "\nWARNING: One or more V6 security tests failed."
    )

    print(
        "Do NOT consider the V6 security boundary validated."
    )