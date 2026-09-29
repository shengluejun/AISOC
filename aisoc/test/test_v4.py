from threat_intel import check_ip_reputation

from playbook_retriever import (
    load_playbooks,
    search_playbooks
)

from agent import (
    threat_intel_tool,
    search_playbook_tool,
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


print("=== AISOC V4 Tests ===\n")


# ============================================================
# V4.1 - Threat Intelligence
# ============================================================

result = check_ip_reputation("198.51.100.25")

run_test(
    "Threat intel identifies known malicious IP",
    result["reputation"] == "malicious"
)

run_test(
    "Known malicious IP has high confidence",
    result["confidence"] == "high"
)

run_test(
    "Known malicious IP has SSH brute force category",
    result["category"] == "SSH brute force"
)


result = check_ip_reputation("203.0.113.50")

run_test(
    "Threat intel identifies suspicious IP",
    result["reputation"] == "suspicious"
)

run_test(
    "Suspicious IP has password spraying category",
    result["category"] == "Password spraying"
)


result = check_ip_reputation("8.8.8.8")

run_test(
    "Unknown IP returns unknown reputation",
    result["reputation"] == "unknown"
)

run_test(
    "Unknown IP is not automatically marked safe",
    result["reputation"] != "safe"
)


# ============================================================
# V4.1 - Threat Intelligence Agent Tool
# ============================================================

result = threat_intel_tool("198.51.100.25")

run_test(
    "Threat intel tool returns correct IP",
    result["ip"] == "198.51.100.25"
)

run_test(
    "Threat intel tool returns malicious reputation",
    result["threat_intelligence"]["reputation"] == "malicious"
)


# ============================================================
# V4.2 - Playbook Loading
# ============================================================

playbooks = load_playbooks()

run_test(
    "SSH brute force playbook loaded",
    "ssh_brute_force.md" in playbooks
)

run_test(
    "Password spraying playbook loaded",
    "password_spraying.md" in playbooks
)

run_test(
    "Suspicious login playbook loaded",
    "suspicious_login.md" in playbooks
)

run_test(
    "At least three playbooks loaded",
    len(playbooks) >= 3
)


# ============================================================
# V4.3 - RAG Retrieval
# ============================================================

results = search_playbooks(
    "SSH brute force"
)

run_test(
    "RAG returns results for SSH brute force",
    len(results) > 0
)

run_test(
    "SSH brute force playbook is retrieved",
    any(
        result["filename"] == "ssh_brute_force.md"
        for result in results
    )
)


results = search_playbooks(
    "password spraying multiple user accounts"
)

run_test(
    "RAG returns results for password spraying",
    len(results) > 0
)

run_test(
    "Password spraying playbook is retrieved",
    any(
        result["filename"] == "password_spraying.md"
        for result in results
    )
)


results = search_playbooks(
    "successful login after repeated failed authentication"
)

run_test(
    "RAG returns results for suspicious login",
    len(results) > 0
)

run_test(
    "Suspicious login playbook is retrieved",
    any(
        result["filename"] == "suspicious_login.md"
        for result in results
    )
)


# ============================================================
# V4.3 - Retrieval Ranking
# ============================================================

results = search_playbooks(
    "SSH brute force SSH brute force"
)

run_test(
    "RAG results contain relevance score",
    len(results) > 0 and "score" in results[0]
)

run_test(
    "RAG results are sorted by score",
    len(results) < 2
    or results[0]["score"] >= results[1]["score"]
)


# ============================================================
# V4.4 - Playbook Agent Tool
# ============================================================

result = search_playbook_tool(
    "SSH brute force"
)

run_test(
    "Playbook tool returns search query",
    result["query"] == "SSH brute force"
)

run_test(
    "Playbook tool returns results",
    len(result["results"]) > 0
)


# ============================================================
# V4.4 - Dispatcher Integration
# ============================================================

result = execute_tool(
    "check_threat_intel",
    {
        "ip": "198.51.100.25"
    }
)

run_test(
    "Dispatcher executes threat intel tool",
    result["threat_intelligence"]["reputation"] == "malicious"
)


result = execute_tool(
    "search_playbook",
    {
        "query": "SSH brute force"
    }
)

run_test(
    "Dispatcher executes playbook search",
    len(result["results"]) > 0
)


# ============================================================
# V4.4 - Bad Arguments
# ============================================================

result = execute_tool(
    "check_threat_intel",
    {}
)

run_test(
    "Threat intel rejects missing IP",
    "error" in result
)


result = execute_tool(
    "check_threat_intel",
    {
        "ip": 12345
    }
)

run_test(
    "Threat intel rejects invalid IP type",
    "error" in result
)


result = execute_tool(
    "search_playbook",
    {}
)

run_test(
    "Playbook search rejects missing query",
    "error" in result
)


result = execute_tool(
    "search_playbook",
    {
        "query": 12345
    }
)

run_test(
    "Playbook search rejects invalid query type",
    "error" in result
)


# ============================================================
# Unknown Tool
# ============================================================

result = execute_tool(
    "totally_fake_tool",
    {}
)

run_test(
    "Unknown tool is rejected",
    "error" in result
)


# ============================================================
# Summary
# ============================================================

print("\n=== V4 Test Summary ===")
print(f"Passed: {passed}")
print(f"Failed: {failed}")
print(f"Total:  {passed + failed}")

if failed == 0:
    print("\nAll AISOC V4 tests passed.")
else:
    print("\nSome V4 tests failed.")