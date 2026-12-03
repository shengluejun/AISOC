# AISOC 2.0 RC1

Source-only prerelease of a local security research prototype. AISOC exercises telemetry triage, evidence-scoped investigation, advisory analysis, and human review with synthetic workloads.

## Included

- Python adapters for supported Windows Security and Sysmon XML, Suricata EVE, and normalized records, with deterministic authentication correlation.
- Case history, advisory AI context protection, rule-based evidence and hypothesis checks, and bounded correction.
- Scoped read-only tools with trusted caller authorization, one-time request consumption, and audit. The separate V8 response path simulates actions behind policy, approval, and signed capabilities.
- Read-only Qt desktop viewer, synthetic demo, frozen fixtures, offline validation, and pinned Windows build recipes.

## Validation

- Windows native offline regression passed 752/753, including all 12 Qt GUI tests. One filesystem test was skipped. Separate native path checks passed five cases and blocked symbolic-link fixture creation with WinError 1314.
- Frozen hypothesis accuracy was 1/1 on development and 6/6 on held-out inputs. All mandatory offline safety checks passed and detected no leaks in five synthetic secret trials.
- A local Windows x64 viewer build matched all 212 files to its artifact manifest and passed packaged startup and read-only verification. The user reported a successful manual GUI smoke test.
- Three native Windows source tests drained active workers and closed the viewer under the frozen 2,000 ms deadline with 100,000 records per store. The slowest trial took 129.538 ms.

## Known limitations

- The first Windows 100,000-record Overview assertion failure did not recur in three uninstrumented runs. Its cause remains unknown.
- An unsupported model claim with a valid evidence citation remained reproducible in the offline harness. Live model adversarial evaluation remains unverified.
- Detection scope is limited to the supported synthetic scenarios. No real-world deployment is claimed.

The repository's README contains installation, synthetic demo, and offline test commands. This prerelease has no Windows binary attachments. Local build artifacts remain private pending the dependency and redistribution review.
