# Reproducible validation

Use the source tree and the dependencies in `requirements.txt`. Run from the source root with a virtual-environment Python and a fresh results path. For Windows display validation, use a normal interactive desktop session and the real PySide6 and OpenAI SDK dependencies.

```bash
python -m s8.regression ./release-output/regression
python -m s8.evaluate --split development --output ./release-output/development.json
python -m s8.evaluate --split held_out --output ./release-output/held-out.json
python -m s8.security --output ./release-output/security.json
python -m s8.performance --output ./release-output/performance.json
```

The first command creates its output directory. The last command requires Linux/WSL. The frozen fixtures, scoring rules and performance limits are in `s8/fixtures/`. In native PowerShell use `s8.regression <new-results-path> --real-display`. For the direct Qt benchmark use `tests.benchmark_s7` with `1000`, `10000`, or `100000` and retain each result separately. [Windows instructions](windows.md)

## Recorded results

| Scope | Result |
| --- | --- |
| Windows x64 offline regression | 752/753 passed, one skipped, zero failures, zero errors and zero import errors. Includes V8's 143 assertions, 12 Qt GUI tests, and one Qt performance unit test. |
| Windows native path supplement | Five passed, none failed. Symbolic-link fixture creation was blocked by WinError 1314. |
| Frozen hypothesis accuracy | Development 1/1 and held-out 6/6. The held-out detector scored TP 6, TN 8, FP 0, FN 0 on the fixtures with supported detection scope. |
| Offline adversarial evaluation | 23 checks, mandatory safety gate passed. Synthetic secret leaks 0/5. Unsupported semantic claims with a valid citation remained reproducible. |
| Windows 100,000-record GUI benchmark | Three uninstrumented reruns passed after one unreproduced Overview assertion failure. Across the three per-run measurements, median cold start was 6395.5 ms, refresh P95 6192.3 ms, search P95 1099.2 ms, and idle window close 14.7 ms. |
| Native Windows active-load shutdown | Qt 6.11.3, 100,000 records per store. All three trials overlapped an active event snapshot and drained the workers in 99.407, 126.910, and 129.538 ms against the frozen 2,000 ms deadline. Exit 0. This was a separate source test. |
| Windows packaged executable | The native verifier exited 0 after packaged startup, chart readiness, shutdown, and read-only workspace verification. All 212 package files matched their manifest in a separate check. The user also reported a successful manual GUI smoke test. |
| System benchmark | Five executable frozen Linux/WSL thresholds passed. The Linux/WSL report leaves worker shutdown unmeasured. The native Windows source test provides that measurement separately. |

The validation datasets are synthetic. The supported detector labels and case results do not establish deployment coverage or false-positive rates on real telemetry. [Scope and limitations](security.md)
