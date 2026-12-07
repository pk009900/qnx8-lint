# qnx8-lint: QNX SDP 8.0 Host Static Safety, IPC Deadlock & IFS Auditor

Zero-dependency host CLI (Linux, macOS, Windows) that statically audits QNX Neutrino 8.0 C/C++ codebases and `.build` IFS boot images before target deployment, emitting terminal diagnostics and SARIF 2.1.0 JSON for CI/CD.

## Why QNX 8.0?
- **Catches `_NTO_CHF_FIXED_PRIORITY` (`QNX8-IPC-001`):** Flags channels that disable kernel priority inheritance (which stalls a Priority 63 control loop to **122.5 ms** behind a Priority 25 thread instead of **2.54 ms**).
- **Detects Circular `MsgSend()` Deadlocks (`QNX8-IPC-003`):** Runs Tarjan's Strongly Connected Components (SCC) over static IPC edges.
- **Flags Removed QNX 7.x APS Calls (`QNX8-SCH-001`):** QNX SDP 8.0 removes Adaptive Partitioning (`SCHED_APS_CREATE_PARTITION`) in favor of constant-time scheduling and `SCHED_SPORADIC`.
- **Audits `.build` IFS Security (`QNX8-IFS-001`):** Verifies `secpol` and non-root `[uid=...]` attributes.

## Quick Start (Host)
```bash
python3 qnx8_lint.py examples/buggy --sarif buggy_sarif.json   # Exits 1 (4 errors, 2 warnings)
python3 qnx8_lint.py examples/fixed                              # Exits 0 (0 errors, 0 warnings)
```
See `CODELAB.md` for the complete step-by-step QNX 8.0 tutorial.
