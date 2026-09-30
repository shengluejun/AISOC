# AISOC — Secure Agentic Security Operations Center

AISOC is a Python security project exploring how AI agents can assist SOC investigations while keeping security-critical authorization and execution outside direct LLM control.

> **Core principle:** the LLM is treated as untrusted. AI agents may investigate and recommend actions, but deterministic controls decide whether an action can execute.

## Architecture

```text
Security Telemetry (Mock / Sentinel / Splunk)
        ↓
Telemetry Normalization
        ↓
Investigation Orchestrator
   ├─ Investigation Agent
   ├─ Threat Intelligence Agent
   ├─ Response Advisor
   ├─ Threat Intelligence
   └─ SOC Playbooks
        ↓
Persistent Investigation Case
        ↓
Response Proposal
        ↓
Human Approval
        ↓
Deterministic Security Boundary
   ├─ Policy Engine
   ├─ HMAC-authenticated Capability
   ├─ Scope / Expiry Validation
   └─ Rate Limiting
        ↓
Secure Executor
        ↓
Simulated Response + Audit + Report
```

The security invariant is:

```text
AI recommendation
    ≠ response proposal
    ≠ human approval
    ≠ signed capability
    ≠ execution
```

## Project Structure

```text
aisoc/
├── main.py
├── agents/
│   └── specialist_agents.py
├── investigation/
│   ├── orchestrator.py
│   ├── threat_intel.py
│   └── playbook_retriever.py
├── telemetry/
│   ├── manager.py
│   ├── tools.py
│   ├── investigation.py
│   ├── security_event.py
│   ├── utils.py
│   └── adapters/
│       ├── mock.py
│       ├── sentinel.py
│       └── splunk.py
├── response/
│   ├── controller.py
│   ├── actions.py
│   ├── policy.py
│   ├── capabilities.py
│   ├── rate_limiter.py
│   ├── secure_executor.py
│   └── audit.py
├── storage/
│   ├── case_manager.py
│   └── audit_store.py
├── reporting/
│   └── report_generator.py
├── playbooks/
├── tests/
│   └── test_v8.py
└── legacy/
    ├── main_v0.py
    ├── agent.py
    ├── tools.py
    ├── v7_demo.py
    └── tests/
```

## Setup

Install dependencies:

```bash
pip install -r requirements.txt
```

Set secrets using environment variables. Do not hard-code API keys into source code.

Windows CMD:

```cmd
set OPENAI_API_KEY=YOUR_API_KEY
set AISOC_SIGNING_KEY=YOUR_SIGNING_KEY
```

## Run

```cmd
python main.py
```

For a local smoke test, use IP `198.51.100.25` and telemetry source `mock`.

## Test

```cmd
python -m tests.test_v8
```

The current V8 offline regression suite contains 143 tests covering case persistence, multi-agent orchestration, audit logging, prompt-injection side effects, capability validation, controlled response, reporting, and end-to-end architecture invariants.

## Security Model

AISOC assumes AI output and external evidence may be malicious, incorrect, or prompt-injected. Logs, telemetry, threat intelligence, playbooks, RAG content, and user input are therefore treated as untrusted data rather than authorization.

High-impact actions such as `BLOCK_IP` require a separate trusted response path. The current executor performs simulated response actions rather than production firewall changes.

## Development History

V0 introduced the Python CLI and SSH parsing; V1–V2 added deterministic detection, timelines, risk scoring and MITRE mapping; V3 added LLM tool use; V4 added threat intelligence and playbooks; V5 added controlled response; V6 added policy enforcement, capabilities, HMAC authentication, rate limiting and adversarial testing; V7 added telemetry adapters; V8 added persistent cases, multi-agent orchestration, persistent audit, controlled response and reporting.

## Status

AISOC is an educational/research project. Production deployment would require additional authentication, authorization, secrets management, telemetry validation, operational safeguards and integration testing.
