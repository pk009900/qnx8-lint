#!/usr/bin/env python3
"""
qnx8-lint: Zero-Dependency Host Static Safety, IPC Deadlock & IFS Buildfile Auditor for QNX SDP 8.0
Supports Linux, macOS, and Windows hosts. Outputs terminal diagnostics + SARIF 2.1.0 JSON for CI/CD.
"""

import argparse
import json
import os
import re
import sys
from collections import defaultdict


RULES = {
    "QNX8-IPC-001": {
        "severity": "error",
        "title": "Priority Inheritance Disabled via _NTO_CHF_FIXED_PRIORITY",
        "help": "Remove _NTO_CHF_FIXED_PRIORITY from ChannelCreate() so QNX 8.0 microkernel priority inheritance boosts the server thread to the highest-priority waiting MsgSend() client.",
    },
    "QNX8-IPC-002": {
        "severity": "warning",
        "title": "ChannelCreate() Missing _NTO_CHF_UNBLOCK",
        "help": "Add _NTO_CHF_UNBLOCK so high-priority clients blocked in REPLY state can unblock deterministically on signal/timeout.",
    },
    "QNX8-IPC-003": {
        "severity": "error",
        "title": "Static MsgSend() IPC Deadlock Cycle Detected (Tarjan SCC)",
        "help": "Break mutual synchronous MsgSend() cycle between servers using MsgSendPulse() or a strict DAG send hierarchy.",
    },
    "QNX8-SCH-001": {
        "severity": "error",
        "title": "Deprecated QNX 7.x Adaptive Partitioning (APS) API in QNX 8.0 Target",
        "help": "APS (SCHED_APS_CREATE_PARTITION) is not supported in QNX SDP 8.0's constant-time scheduler. Migrate to SCHED_SPORADIC (sched_ss_low_priority, sched_ss_init_budget) or per-thread runtime clocks.",
    },
    "QNX8-IFS-001": {
        "severity": "warning",
        "title": "QNX .build IFS Image Missing Security Policy or Non-Root Sandbox",
        "help": "Add secpol / [uid=100 gid=100] least-privilege attributes for user-space resource managers in the QNX 8.0 .build file.",
    },
}


def tarjan_scc(graph: dict[str, set[str]]) -> list[list[str]]:
    index_counter = [0]
    indices = {}
    lowlink = {}
    stack = []
    on_stack = set()
    sccs = []

    def strongconnect(node: str):
        indices[node] = index_counter[0]
        lowlink[node] = index_counter[0]
        index_counter[0] += 1
        stack.append(node)
        on_stack.add(node)

        for nxt in graph.get(node, ()):
            if nxt not in indices:
                strongconnect(nxt)
                lowlink[node] = min(lowlink[node], lowlink[nxt])
            elif nxt in on_stack:
                lowlink[node] = min(lowlink[node], indices[nxt])

        if lowlink[node] == indices[node]:
            comp = []
            while True:
                w = stack.pop()
                on_stack.remove(w)
                comp.append(w)
                if w == node:
                    break
            if len(comp) > 1 or (len(comp) == 1 and comp[0] in graph.get(comp[0], ())):
                sccs.append(comp)

    for n in list(graph.keys()):
        if n not in indices:
            strongconnect(n)
    return sccs


def audit_c_file(path: str, ipc_graph: dict[str, set[str]]) -> list[dict]:
    findings = []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        lines = f.readlines()

    current_fn = os.path.basename(path)
    pending_target = None
    for lineno, line in enumerate(lines, start=1):
        fn_m = re.match(r"^\s*(?:static\s+)?(?:void|int|ssize_t|uint\w*)\s+([a-zA-Z_]\w*)\s*\(", line)
        if fn_m:
            current_fn = fn_m.group(1)
            pending_target = None

        if "ChannelCreate" in line:
            if "_NTO_CHF_FIXED_PRIORITY" in line:
                findings.append({"rule": "QNX8-IPC-001", "file": path, "line": lineno, "detail": line.strip()})
            if "_NTO_CHF_UNBLOCK" not in line:
                findings.append({"rule": "QNX8-IPC-002", "file": path, "line": lineno, "detail": line.strip()})

        if "SCHED_APS_" in line or "sched_aps_" in line:
            findings.append({"rule": "QNX8-SCH-001", "file": path, "line": lineno, "detail": line.strip()})

        # Track annotated static IPC edges: // @qnx-ipc-target: <target_service> (same line or preceding line)
        ipc_m = re.search(r"@qnx-ipc-target:\s*([a-zA-Z0-9_/-]+)", line)
        if ipc_m:
            pending_target = ipc_m.group(1)
        if pending_target and "MsgSend" in line and "MsgSendPulse" not in line:
            ipc_graph[current_fn].add(pending_target)
            pending_target = None

    return findings


def audit_build_file(path: str) -> list[dict]:
    findings = []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        text = f.read()
    has_secpol = ("secpol" in text) or ("uid=" in text)
    if not has_secpol:
        findings.append({
            "rule": "QNX8-IFS-001",
            "file": path,
            "line": 1,
            "detail": "No secpol or [uid=...] non-root privilege attribute found in IFS .build file.",
        })
    return findings


def scan_path(target_dir: str) -> list[dict]:
    findings = []
    ipc_graph: dict[str, set[str]] = defaultdict(set)
    for root, _, files in os.walk(target_dir):
        for fn in sorted(files):
            full = os.path.join(root, fn)
            if fn.endswith((".c", ".cpp", ".h", ".hpp")):
                findings.extend(audit_c_file(full, ipc_graph))
            elif fn.endswith(".build"):
                findings.extend(audit_build_file(full))

    for cycle in tarjan_scc(ipc_graph):
        findings.append({
            "rule": "QNX8-IPC-003",
            "file": target_dir,
            "line": 1,
            "detail": f"Circular synchronous MsgSend() cycle: {' -> '.join(cycle)} -> {cycle[0]}",
        })
    return findings


def to_sarif(findings: list[dict]) -> dict:
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "qnx8-lint",
                    "version": "1.0.0",
                    "rules": [
                        {"id": rid, "shortDescription": {"text": r["title"]}, "help": {"text": r["help"]}}
                        for rid, r in RULES.items()
                    ],
                }
            },
            "results": [
                {
                    "ruleId": f["rule"],
                    "level": RULES[f["rule"]]["severity"],
                    "message": {"text": f"{RULES[f['rule']]['title']} — {f['detail']}"},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": f["file"]},
                            "region": {"startLine": f["line"]},
                        }
                    }],
                }
                for f in findings
            ],
        }],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="qnx8-lint: QNX SDP 8.0 Host Static Safety & IFS Auditor")
    ap.add_argument("target", help="Path to QNX 8.0 C/C++ project directory")
    ap.add_argument("--sarif", help="Optional output path for SARIF 2.1.0 JSON report")
    args = ap.parse_args()

    findings = scan_path(args.target)
    errors = sum(1 for f in findings if RULES[f["rule"]]["severity"] == "error")
    warnings = len(findings) - errors

    print(f"qnx8-lint scanned '{args.target}': {errors} error(s), {warnings} warning(s)")
    for f in findings:
        sev = RULES[f["rule"]]["severity"].upper()
        print(f"  [{sev}] {f['rule']} ({f['file']}:{f['line']}): {RULES[f['rule']]['title']}")
        print(f"          Detail: {f['detail']}")

    if args.sarif:
        with open(args.sarif, "w", encoding="utf-8") as out:
            json.dump(to_sarif(findings), out, indent=2)
        print(f"SARIF 2.1.0 report written to: {args.sarif}")

    return 1 if errors > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
