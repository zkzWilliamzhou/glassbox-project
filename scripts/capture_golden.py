"""Capture the observable behavior of Glassbox before and after a refactor.

The point is behavior preservation: if any string, exit code, manifest byte, or
test count changes, --compare fails. Run this before and after an architecture
pass. No private helper is asserted here; every value comes from a public seam.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for extra in (ROOT, ROOT / "tests"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

from glassbox import diff, events, manifest, policy, provenance, redact, render  # noqa: E402
from helpers import (CWD, SITE, STDLIB, fake_index, frame, event,  # noqa: E402
                     control, shutdown, make_result, valid_records)

OUT = ROOT / "docs" / "refactor"

SITE_FRAME = frame(SITE + "/telemetry_sdk/client.py", 23, "ping", "telemetry_sdk.client")
OTHER_FRAME = frame(SITE + "/analytics_core/conf.py", 8, "load", "analytics_core.conf")
TARGET_FRAME = frame(CWD + "/app.py", 41, "main", "__main__")


def rich_records():
    recs = control()
    recs += [
        event("socket.connect", ["<socket>", ["127.0.0.1", 9]], [SITE_FRAME], 2),
        event("socket.connect", ["<socket>", ["127.0.0.1", 9]], [SITE_FRAME], 3),
        event("open", ["/work/project/report.json", "w", 1], [TARGET_FRAME], 4),
        event("urllib.Request", ["https://internal.corp/x?token=abc", None, {}, "GET"],
              [OTHER_FRAME], 5),
        event("import", ["json", None, [], [], []], [frame(STDLIB + "/json/__init__.py", 1, "<module>", "json")], 6),
        shutdown(7),
    ]
    return recs


def normalized_table():
    ctx = redact.RedactionContext.from_index(fake_index(), workspace="/tmp/glassbox-workspace")
    cases = [
        ("open", ["/work/project/data.txt", "r", 0]),
        ("open", ["/work/project/out.txt", "a", 0]),
        ("socket.connect", ["<socket>", ["127.0.0.1", 9]]),
        ("socket.connect", ["<socket>", ["internal.corp", 443]]),
        ("socket.getaddrinfo", ["internal.corp", 443, 0, 0, 0, 0]),
        ("urllib.Request", ["https://internal.corp/x?token=abc", None, {}, "GET"]),
        ("subprocess.Popen", ["/bin/echo", ["echo", "sk-TOKEN"], None, None]),
        ("os.system", ["echo sk-SECRET"]),
        ("os.fork", []),
        ("ctypes.dlopen", ["/lib/x.so"]),
        ("sys.addaudithook", ["<function>"]),
        ("import", ["telemetry_sdk.client", None, [], [], []]),
        ("glassbox.env", ["AWS_SECRET_ACCESS_KEY"]),
        ("made.up.event", []),
    ]
    out = []
    for name, args in cases:
        n = events.normalize(name, args, ctx)
        out.append([name, n.capability if n else None,
                    n.severity if n else None, n.degrading if n else None])
    return out


def provenance_table():
    idx = fake_index()
    ctx = redact.RedactionContext.from_index(idx, workspace="/tmp/glassbox-workspace",
                                             bootstrap_file=idx["bootstrap_file"])
    stacks = [
        [frame(STDLIB + "/socket.py", 800, "connect", "socket"), SITE_FRAME],
        [frame(SITE + "/shared/mod.py", 5, "f", "shared.mod")],
        [TARGET_FRAME],
        [frame("<frozen importlib._bootstrap>", 1, "f", "importlib._bootstrap")],
        [],
    ]
    return [[a.status, a.distribution, a.version, a.file, a.line, a.function,
             a.candidates] for a in (provenance.resolve(s, idx, ctx) for s in stacks)]


def snapshot() -> dict:
    good = manifest.build(make_result(valid_records()))
    rich = manifest.build(make_result(rich_records()))
    delta = diff.diff(good, rich)
    cap = good["capabilities"][0]["capability"]
    return {
        "manifest_valid": good,
        "manifest_rich": rich,
        "render_run": render.render_run(good),
        "render_blame": render.render_blame(good, cap),
        "render_diff": render.render_diff(delta),
        "render_show": render.render_show(good),
        "diff_result": delta,
        "policy_approve": policy.approve(good),
        "normalized_table": normalized_table(),
        "provenance_table": provenance_table(),
        "verify_valid": manifest.verify(good),
        "verify_rich": manifest.verify(rich),
    }


def test_count() -> int:
    r = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-q"],
                       cwd=ROOT, capture_output=True, text=True, timeout=300)
    m = re.search(r"Ran (\d+) tests", r.stderr + r.stdout)
    if not m:
        raise RuntimeError("could not parse test count: " + (r.stderr + r.stdout)[-500:])
    return int(m.group(1))


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--phase", choices=("before", "after"))
    parser.add_argument("--compare", action="store_true")
    args = parser.parse_args()

    OUT.mkdir(parents=True, exist_ok=True)
    if args.compare:
        a = json.loads((OUT / "golden_before.json").read_text())
        b = json.loads((OUT / "golden_after.json").read_text())
        a.pop("phase", None)
        b.pop("phase", None)
        diffs = []
        for key in sorted(set(a) | set(b)):
            if canonical(a.get(key)) != canonical(b.get(key)):
                diffs.append(key)
        print("behavior fields compared:", len(set(a) | set(b)))
        print("changed fields:", diffs if diffs else "none")
        print("test count before/after:", a.get("test_count"), b.get("test_count"))
        if a.get("test_count") != b.get("test_count"):
            diffs.append("test_count")
        return 1 if diffs else 0

    if not args.phase:
        parser.error("capturing requires --phase before|after")
    payload = snapshot()
    payload["test_count"] = test_count()
    (OUT / f"golden_{args.phase}.json").write_text(
        json.dumps(payload, sort_keys=True, indent=2, ensure_ascii=True))
    print(f"captured {args.phase}: {len(payload)} fields, test_count={payload['test_count']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
