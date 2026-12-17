#!/usr/bin/env python3
"""Validate each query in queries/**/*.yaml against the live Advanced Hunting schema.

Each query is rendered with harmless sample values (a 1-hour window) and sent to a runner command that takes the
KQL as its last argument and prints the Graph runHuntingQuery JSON. Supply an authenticated runner
for the target tenant:

    python3 tools/validate-queries.py --runner "<command that accepts KQL and returns Graph JSON>"
    python3 tools/validate-queries.py --print            # only render, no tenant call

Exit code 1 if any query fails. Syntax and schema errors (unknown table or column, reserved words) surface here;
empty results are fine. Needs ThreatHunting.Read.All for the runner's identity.
"""
import argparse, json, os, shlex, string, subprocess, sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from build_query_catalog import load_queries  # noqa: E402

SAMPLES = {
    "upn": "validation.user@contoso.com", "guid": "00000000-0000-0000-0000-000000000001", "device": "validation-pc",
    "ip": "203.0.113.10", "sha256": "0" * 64, "domain": "example.com", "url": "https://example.com/x",
    "agent": "validation-agent", "text": "validation.exe", "alert_id": "da00000000000000000_validation",
}


def render(q, hours=1):
    end = datetime.now(timezone.utc).replace(microsecond=0)
    start = end - timedelta(hours=hours)
    values = {"start": f"datetime({start:%Y-%m-%dT%H:%M:%SZ})", "end": f"datetime({end:%Y-%m-%dT%H:%M:%SZ})"}
    for name, spec in q["params"].items():
        kind = spec["type"]
        if kind == "int":
            values[name] = str(spec.get("default", spec.get("min", 1)))
        elif kind.endswith("[]"):
            values[name] = "dynamic([" + json.dumps(SAMPLES[kind[:-2]]) + "])"
        else:
            values[name] = json.dumps(SAMPLES[kind])
    return q["kql"].format(**values)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runner", help="command that runs one KQL query given as last argument and prints the JSON result")
    ap.add_argument("--print", action="store_true", help="only print the rendered queries")
    ap.add_argument("--only", nargs="*", help="query IDs to validate")
    a = ap.parse_args()
    failed = 0
    for q in load_queries():
        if a.only and q["id"] not in a.only:
            continue
        names = {f[1] for f in string.Formatter().parse(q["kql"]) if f[1]}
        undeclared = names - set(q["params"]) - {"start", "end"}
        if undeclared:
            print(f"FAIL {q['id']}: undeclared placeholders {sorted(undeclared)}"); failed += 1; continue
        kql = render(q)
        if "Timestamp" not in kql and not q.get("state_table"):
            print(f"FAIL {q['id']}: no Timestamp bound"); failed += 1; continue
        if a.print or not a.runner:
            print(f"--- {q['id']}\n{kql}\n"); continue
        out = subprocess.run(shlex.split(os.path.expanduser(a.runner)) + [kql], capture_output=True, text=True, timeout=120)
        try:
            rows = len(json.loads(out.stdout).get("results", []))
            print(f"OK   {q['id']} ({rows} rows)")
        except (json.JSONDecodeError, AttributeError):
            failed += 1
            print(f"FAIL {q['id']}: {(out.stdout or out.stderr).strip()[:400]}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
