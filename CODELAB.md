# Codelab: Catching Priority Inversions, IPC Deadlocks, and Legacy APS Calls Before Booting QNX SDP 8.0

**Target:** QNX SDP 8.0 (x86_64 QEMU & aarch64le Raspberry Pi 5) · **Host:** Linux / macOS / Windows (Python 3.10+, zero external dependencies)

## 1. Why Static Pre-Flight Auditing Matters in QNX 8.0
QNX Neutrino 8.0 introduces a constant-time microkernel scheduler and **removes the legacy QNX 7.x Adaptive Partitioning Scheduler (APS)**. At the same time, subtle flags like `_NTO_CHF_FIXED_PRIORITY` on `ChannelCreate()` silently disable kernel priority inheritance, causing a high-priority (Priority 63) control thread to stall **122.5 ms** behind a Priority 25 logger instead of **2.54 ms** (48× slower).

## 2. Step-by-Step Lab
1. **Run `qnx8-lint` on the Broken Resource Manager (`examples/buggy/`):**
   ```bash
   python3 qnx8_lint.py examples/buggy --sarif buggy_sarif.json
   ```
   Observe **4 errors + 2 warnings** (exit code `1`):
   - `QNX8-IPC-001`: `_NTO_CHF_FIXED_PRIORITY` disables priority inheritance.
   - `QNX8-IPC-002`: Missing `_NTO_CHF_UNBLOCK` on `ChannelCreate()`.
   - `QNX8-IPC-003`: Circular `MsgSend()` deadlock (`sensor_srv -> actuator_srv -> sensor_srv`) via Tarjan SCC.
   - `QNX8-SCH-001`: Deprecated `SCHED_APS_CREATE_PARTITION` call on QNX 8.0.
   - `QNX8-IFS-001`: Missing `secpol` / `[uid=100 gid=100]` least-privilege sandbox in `target.build`.

2. **Fix the 4 Defects for QNX SDP 8.0 (`examples/fixed/`):**
   - Replace `ChannelCreate(_NTO_CHF_FIXED_PRIORITY)` with `ChannelCreate(_NTO_CHF_UNBLOCK)`.
   - Replace `SCHED_APS_CREATE_PARTITION` with POSIX `SCHED_SPORADIC` (`sched_ss_low_priority`, `sched_ss_max_repl`).
   - Break the circular `MsgSend()` cycle with an upward non-blocking `MsgSendPulse()`.
   - Add `secpol` and `[uid=100 gid=100]` to `target.build`.

3. **Re-run & Gate CI/CD:**
   ```bash
   python3 qnx8_lint.py examples/fixed
   ```
   Output: `0 error(s), 0 warning(s)` (exit code `0`), ready for `qcc -Vgcc_ntox86_64` and `mkifs`.
