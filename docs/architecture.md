# Architecture

```mermaid
flowchart LR
  input[Windows Security XML / Sysmon XML / Suricata EVE / normalized records] --> ingest[S1 ingestion and deterministic correlation]
  ingest --> store[(Local event and alert stores)]
  store --> case[S1 case and cited evidence]
  case --> history[S2 history and case correlation]
  history --> ai[S3 opt-in redaction and advisory AI]
  ai --> verify[Schema and evidence-ID validation]
  verify --> review[Analyst review]
  history --> plan[S4 scoped plans and tasks]
  plan --> reliability[S5 evidence, hypothesis and correction rules]
  reliability --> review
  plan --> access[S6 identity and evidence-scoped read authorization]
  access --> requests[(SQLite one-time request consumption)]
  access --> audit[(Local audit trail)]
  store --> viewer[S7 read-only Qt viewer]
  case --> viewer
  verify --> viewer
  reliability --> viewer
  audit --> viewer
  approval[V8 explicit human approval] --> policy[Policy, HMAC capability and rate checks]
  policy --> simulation[Simulated response]
```

S3 and S5 follow separate branches from the case and history layer. S5 reads eligible telemetry and runs rule-based validation and bounded correction. A valid S3 evidence ID establishes that the cited record exists within scope. An analyst must check whether it supports the statement.

S6 binds a request to a trusted caller, case, alert, tool, and allowed evidence. Execution reevaluates scope, consumes the request once, and writes audit events. A failure to write the required audit prevents dispatch or result release at the corresponding boundary. These guarantees apply to the local S6 request path. V8 exercises a separate signed-capability path for simulated actions.

The desktop reads local projections from JSON, JSONL, and its supported audit representations. It performs no ingestion or investigation workflow. `desktop_app.py` is the viewer entry point. `soc_pipeline.py` and service modules implement the backend. `s8/` contains the reproducible evaluation harness. The PyInstaller build packages the viewer's reachable dependencies. [Security boundaries](security.md) · [Validation](validation.md)
