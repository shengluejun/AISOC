# Changelog

## 2.0.0-rc.1 — Proposed source-only prerelease

### Added

- S8 frozen synthetic development and held-out scenarios, offline end-to-end evaluation, machine-readable results and gated benchmark reporting.
- Defensive security contract checks for advisory model output, evidence membership, approval, scope, signatures, replay, disabled tools, audit and synthetic secrets.
- Synthetic-only real-model runner with explicit execution opt-in and bounded usage, plus an isolated offline regression wrapper.
- Resource-bounded system performance profiles and Windows one-directory build and verification scripts.
- Technical, security, portfolio, evaluation, Git recovery and release documentation.

### Changed

- Desktop table and detail panes can be resized, with clearer empty states, focus and accessible control labels.
- Desktop projections recognize additional known credential formats. The viewer accepts a separate workspace path and a bounded synthetic startup check.
- S3 protects labeled signing keys before model transfer. S6 redacts recognized credentials in permitted read-only results.
- S5 reports insufficient evidence for H01 when authentication failures satisfy neither credential-attack pattern, while retaining the evidence references for review.
- Windows freezing uses a hash-pinned wheel set and records source, interpreter, dependency, and artifact inventories.
- Local records, credentials, build outputs and caches are excluded from the candidate source release.

### Release gates

- The mandatory offline synthetic secret gate and the frozen investigation hypothesis gate pass.
- Native Windows offline regression passed 752/753 with one platform skip. The local viewer passed packaged startup and read-only verification as well as a user-reported GUI smoke test.
- Three native active-load shutdown trials passed the frozen 2,000 ms deadline with 100,000 records per store. The slowest was 129.538 ms.
- The Windows symbolic-link check was blocked during fixture creation. The initial 100,000-record Overview failure did not recur in three uninstrumented reruns and its cause remains unknown. Offline semantic overclaim remains reproducible. Live adversarial model evaluation, Git history review, source licensing and binary redistribution clearance remain open.
