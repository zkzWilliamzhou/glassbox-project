"""Run the specialist review agents as a gate.

Usage:
  python scripts/review_round.py --list
  python scripts/review_round.py                      # all agents, exit 1 on critical/major
  python scripts/review_round.py --round 3 --focus A03
  python scripts/review_round.py --all --json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from agents import AGENTS, CRITICAL, MAJOR, as_dicts, run_all, run_one  # noqa: E402

FOCUS_HINT = {
    "correctness": "A01", "security": "A02", "redaction": "A03",
    "coverage": "A04", "policy": "A05", "diff": "A06", "packaging": "A07",
    "performance": "A08", "docs": "A09", "architecture": "A10",
}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Glassbox review agents")
    parser.add_argument("--list", action="store_true", help="list agent charters")
    parser.add_argument("--round", type=int, default=0)
    parser.add_argument("--focus", default="", help="agent code or focus name")
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--root", default=str(ROOT))
    args = parser.parse_args(argv)

    if args.list:
        for code, (name, _) in AGENTS.items():
            print(f"{code}  {name}")
        return 0

    root = Path(args.root)
    if args.focus:
        code = args.focus.upper()
        code = FOCUS_HINT.get(args.focus.lower(), code)
        if code not in AGENTS:
            print("unknown focus: " + args.focus, file=sys.stderr)
            return 2
        findings = run_one(code, root)
        selected = [code]
    else:
        findings = run_all(root)
        selected = list(AGENTS)

    payload = {
        "round": args.round,
        "agents": selected,
        "finding_count": len(findings),
        "critical": sum(1 for f in findings if f.severity == CRITICAL),
        "major": sum(1 for f in findings if f.severity == MAJOR),
        "findings": as_dicts(findings),
    }
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"review round {args.round or '-'}  agents={len(selected)}  "
              f"findings={len(findings)}  critical={payload['critical']}  major={payload['major']}")
        for f in findings:
            tail = ("  evidence: " + f.evidence[:160]) if f.evidence else ""
            print(f"  [{f.severity.upper():8s}] {f.agent}: {f.message}{tail}")
        if not findings:
            print("  no findings from these agents in this round")
    blocking = any(f.severity in (CRITICAL, MAJOR) for f in findings)
    return 1 if blocking else 0


if __name__ == "__main__":
    raise SystemExit(main())
