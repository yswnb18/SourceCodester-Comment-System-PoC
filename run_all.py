#!/usr/bin/env python3
"""Runner: executes the six check scripts and prints a matrix.

Usage:
    python run_all.py --base-url http://127.0.0.1:8098          # read-only probes
    python run_all.py --base-url http://127.0.0.1:8098 --write  # lab confirmation

Exit code: 1 if any script reported VULNERABLE (1), else 0 (or 2 if nothing conclusive).
"""
import argparse
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent

SCRIPTS = [
    ("V-1", "check_v1_add_comment_xss.py", "CWE-79", "/endpoint/add-comment.php"),
    ("V-4", "check_v4_add_reply_xss.py", "CWE-79", "/endpoint/add-reply.php"),
    ("V-2", "check_v2_update_comment_unauth.py", "CWE-862", "/endpoint/update-comment.php"),
    ("V-5", "check_v5_update_reply_unauth.py", "CWE-862", "/endpoint/update-reply.php"),
    ("V-6", "check_v6_delete_reply_unauth.py", "CWE-862", "/endpoint/delete-reply.php"),
    ("V-3", "check_v3_delete_comment_unauth.py", "CWE-862", "/endpoint/delete-comment.php"),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-url", required=True)
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()

    worst = 0
    rows = []
    for vid, script, cwe, route in SCRIPTS:
        cmd = [sys.executable, str(HERE / script), "--base-url", a.base_url]
        if a.write:
            cmd.append("--write")
        r = subprocess.run(cmd, capture_output=True, text=True)
        verdict = {0: "not vulnerable", 1: "VULNERABLE", 2: "inconclusive"}.get(r.returncode, "error")
        rows.append((vid, cwe, route, r.returncode, verdict))
        if r.returncode == 1:
            worst = max(worst, 1)
        print("=" * 70)
        print("%s  %s  %s  -> %s" % (vid, cwe, route, verdict))
        print((r.stdout or r.stderr).strip())

    print("=" * 70)
    print("%-4s %-8s %-32s %s" % ("ID", "CWE", "route", "verdict"))
    for vid, cwe, route, rc, verdict in rows:
        print("%-4s %-8s %-32s %s" % (vid, cwe, route, verdict))
    return worst


if __name__ == "__main__":
    sys.exit(main())
