# AISOC 2.0

AISOC is a **security research prototype** for local telemetry triage, evidence collection, and analyst review. It exercises investigation and authorization boundaries with synthetic workloads. It has no production deployment or production SOC readiness claim.

## What it does

| Component | Scope |
| --- | --- |
| Python backend | Ingests supported Windows Security and Sysmon XML, Suricata EVE JSON, and normalized events. Correlates brute-force and password-spraying patterns, creates cases, and preserves evidence references. |
| Investigation workflow | Retrieves relevant case history and can run advisory AI analysis after explicit data-transfer opt-in. A separate rule-based workflow plans scoped investigations, checks evidence quality and hypotheses, and records correction attempts. |
| Authorization and audit | S6 allows fixed read-only tools within trusted caller, case, and evidence scope. SQLite records one-time request consumption. A separate V8 workflow exercises policy, explicit approval, and signed capabilities for simulated responses. |
| Windows desktop viewer | A read-only Qt app for events, alerts, cases, investigation reports, reliability records, secure-tool records, and audit history. It loads a local workspace and exposes no AI invocation, approvals, signing, or tool execution. |

The Python backend and the desktop viewer have separate entry points. The Windows one-directory package contains the viewer. [Architecture and data flow](docs/architecture.md) · [Security boundaries and limitations](docs/security.md)

## Install and run the synthetic desktop demo

Use Windows x64 Python 3.13, or Python 3.13/3.14 on Linux or WSL with a display and Qt platform dependencies. Run the commands from the source root. The demo writes its own fictional records into a new workspace and requires no model or signing key.

**Windows PowerShell**

```powershell
py -3.13 -m venv .venv-win
$python = '.\.venv-win\Scripts\python.exe'
& $python -m pip install -r requirements.txt
$demo = Join-Path $env:TEMP ('aisoc-demo-' + [Guid]::NewGuid().ToString('N'))
& $python -m s8.demo $demo
& $python desktop_app.py --workspace $demo
```

**Linux or WSLg**

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
aisoc_demo=$(mktemp -d)
.venv/bin/python -m s8.demo "$aisoc_demo/workspace"
.venv/bin/python desktop_app.py --workspace "$aisoc_demo/workspace"
```

Start at **Overview**, open a sample in **Cases**, then select the same case in **AI Investigation**, **Reliability**, and **Secure Tools**. Review **Audit Logs** for the synthetic request trail. Pass `--workspace` explicitly when opening a sandbox or demo so the viewer reads the intended `data` directory.

## Run the backend and evaluation offline

The frozen evaluator is a self-contained backend walkthrough. It ingests synthetic input through the real adapters, runs the investigation branches, and exercises authorized reads. It supplies a predetermined model response locally.

```bash
python -m s8.regression ./release-output/regression
python -m s8.evaluate --split development
python -m s8.evaluate --split held_out
python -m s8.security
```

Use a new regression output path and add `--real-display` to exercise the native Qt display. `python -m s8.performance` uses Linux/WSL resource limits. The Python entry points for integration are `soc_pipeline.ingest_telemetry`, `soc_pipeline.investigate_soc_alert`, `investigation.reliability_orchestrator.run_s5_investigation`, and `response.response_orchestrator.run_secure_read_workflow`. [Reproduction and validation results](docs/validation.md)

## Release status

The proposed `v2.0.0-rc.1` is source-only. Native Windows offline regression passed 752 of 753 checks with one platform skip. The local Windows x64 viewer passed packaged startup and read-only verification and received a successful user-reported GUI smoke test. Three native source tests closed the viewer and drained active workers within the frozen two-second budget. Release approval, Git history review, the source license decision, and binary redistribution clearance remain open. [Recorded results](docs/validation.md) · [Windows build and verification](docs/windows.md) · [Proposed release notes](release/GITHUB-RELEASE-NOTES.md)
