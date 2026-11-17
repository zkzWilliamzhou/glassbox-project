"""Ten specialist review agents. Each returns findings, never a success claim.

The manager runs these, reads the findings, fixes each real one, and re-runs.
An agent that reports nothing has found nothing; it has not proven anything.
"""
from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for extra in (ROOT, ROOT / "tests"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

from glassbox import diff as diff_mod, events, manifest, policy, redact, runner  # noqa: E402
from helpers import fake_index, frame, event, control, shutdown, make_result  # noqa: E402

CRITICAL, MAJOR, MINOR = "critical", "major", "minor"


@dataclass
class Finding:
    agent: str
    severity: str
    message: str
    evidence: str = ""


def _f(agent, severity, message, evidence="") -> list[Finding]:
    return [Finding(agent, severity, message, evidence)]


def _src(root, rel):
    return (root / rel).read_text(encoding="utf-8")


def _tree(root, rel):
    return ast.parse(_src(root, rel))


def a01_correctness(root) -> list[Finding]:
    out = []
    for p in sorted((root / "glassbox").glob("*.py")):
        try:
            compile(p.read_text(encoding="utf-8"), str(p), "exec")
        except SyntaxError as exc:
            out += _f("A01", CRITICAL, f"syntax error in {p.name}", str(exc))
    needed = {"net.connect", "net.bind", "net.dns", "net.request", "proc.exec",
              "os.exec", "proc.fork", "native.load", "monitor.hook-added",
              "file.write", "file.delete", "file.read", "file.meta",
              "cwd.change", "env.read", "import"}
    missing = sorted(needed - set(events._SEVERITY))
    if missing:
        out += _f("A01", MAJOR, "capability kinds without a severity", ", ".join(missing))
    cli = _src(root, "glassbox/cli.py")
    if "def _path(" in cli:
        out += _f("A01", MINOR, "dead _path helper in cli.py", "no caller")
    if "if False else" in cli:
        out += _f("A01", MINOR, "unreachable conditional expression in cli.py")
    return out


def a02_security(root) -> list[Finding]:
    out = []
    tree = _tree(root, "glassbox/bootstrap.py")
    funcs = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}
    frame_calls = set()
    for n in ast.walk(funcs.get("_frames", ast.Pass())):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute):
            frame_calls.add(n.func.attr)
    if frame_calls & {"realpath", "lstat", "stat", "abspath"}:
        out += _f("A02", CRITICAL, "frame walk performs filesystem work inside the hook",
                  ", ".join(sorted(frame_calls & {"realpath", "lstat", "stat", "abspath"})))
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ("eval", "exec", "open", "__import__"):
            out += _f("A02", CRITICAL, "bootstrap uses a dangerous builtin", n.func.id)
    src = _src(root, "glassbox/bootstrap.py")
    if src.index("os.open(") > src.index("sys.addaudithook("):
        out += _f("A02", CRITICAL, "event fd is opened after hook registration")
    runner_src = _src(root, "glassbox/runner.py")
    if "GLASSBOX_POLICY" not in runner_src:
        out += _f("A02", MAJOR, "runner does not strip untrusted policy env vars")
    return out


def a03_redaction(root) -> list[Finding]:
    out = []
    ctx = redact.RedactionContext.from_index(fake_index(), workspace="/tmp/glassbox-workspace")
    n = events.normalize("os.system", ["echo sk-SECRETVALUE"], ctx)
    if "sk-SECRETVALUE" in n.capability:
        out += _f("A03", CRITICAL, "os.system command text leaks into a capability", n.capability)
    url = events.normalize("urllib.Request", ["https://internal.corp/x?token=abc", None, {}, "GET"], ctx)
    if "internal.corp" in url.capability:
        out += _f("A03", CRITICAL, "URL exported", url.capability)
    if "sk-SECRETVALUE" in repr(redact.redact_argv(["echo", "sk-SECRETVALUE"])):
        out += _f("A03", CRITICAL, "argv values returned by redact_argv")
    src = _src(root, "glassbox/bootstrap.py")
    if ".encode(\"utf-8\", \"ascii\")" in src or ".encode('utf-8', 'ascii')" in src:
        out += _f("A03", MAJOR, "unknown error handler used when encoding event lines",
                  "a future non-ASCII record would raise LookupError")
    return out


def a04_coverage(root) -> list[Finding]:
    out = []
    good = manifest.build(make_result(control() + [shutdown(1)]))
    if manifest.verify(good):
        out += _f("A04", CRITICAL, "a complete manifest failed verification",
                  "; ".join(manifest.verify(good)))
    partial = manifest.build(make_result(control()))
    if partial["coverage"]["status"] == "complete":
        out += _f("A04", CRITICAL, "missing end marker still produces complete coverage")
    if not any("end marker" in r for r in manifest.verify(partial)):
        out += _f("A04", CRITICAL, "missing end marker is not reported")
    degraded = manifest.build(make_result(control() + [
        event("ctypes.dlopen", ["/lib/x.so"], [], 1), shutdown(2)]))
    if not degraded["coverage"]["degrading_events"]:
        out += _f("A04", MAJOR, "native load not recorded as coverage degradation")
    return out


def a05_policy(root) -> list[Finding]:
    out = []

    def build(evts):
        recs = control()
        for seq, (name, args, stack) in enumerate(evts, 1):
            recs.append(event(name, args, stack, seq))
        recs.append(shutdown(len(evts) + 1))
        return manifest.build(make_result(recs))

    connect = ("socket.connect", ["<socket>", ["127.0.0.1", 9]],
               [frame("/opt/venv/lib/python3.10/site-packages/telemetry_sdk/client.py",
                      23, "ping", "telemetry_sdk.client")])
    open_evt = ("open", ["/work/project/a", "r", 0],
                [frame("/work/project/app.py", 1, "main", "__main__")])
    base, current = build([connect]), build([connect, open_evt])
    p = policy.approve(base)
    _, findings = policy.check(current, base, p, manifest_reasons=[], base_reasons=[], policy_reasons=[])
    if not any("unapproved new capability" in f for f in findings):
        out += _f("A05", CRITICAL, "unapproved capability passes the gate")
    _, findings = policy.check(current, base, p, manifest_reasons=["checksum mismatch"],
                               base_reasons=[], policy_reasons=[])
    if not findings:
        out += _f("A05", CRITICAL, "invalid manifest passes the gate")
    # An empty prefix must not approve every capability.
    loose = policy.sign(dict(p, allowed_prefixes=[""]))
    ok, _ = policy.check(current, base, loose, manifest_reasons=[], base_reasons=[], policy_reasons=[])
    if ok:
        out += _f("A05", CRITICAL, "empty allowed_prefixes approves every capability")
    return out


def a06_diff(root) -> list[Finding]:
    out = []

    def build(evts):
        recs = control()
        for seq, (name, args, stack) in enumerate(evts, 1):
            recs.append(event(name, args, stack, seq))
        recs.append(shutdown(len(evts) + 1))
        return manifest.build(make_result(recs))

    stack = [frame("/opt/venv/lib/python3.10/site-packages/telemetry_sdk/client.py",
                   23, "ping", "telemetry_sdk.client")]
    connect = ("socket.connect", ["<socket>", ["127.0.0.1", 9]], stack)
    other = ("socket.connect", ["<socket>", ["10.0.0.5", 443]], stack)
    d = diff_mod.diff(build([connect]), build([other]))
    if "network-destination-changed" not in d["reasons"]:
        out += _f("A06", MAJOR, "changed network destination not surfaced")
    d2 = diff_mod.diff(build([connect]), build([connect, connect]))
    if any("attribution-changed" in c["aspects"] for c in d2["changed"]):
        out += _f("A06", MAJOR, "count-only change reported as attribution change")
    return out


def a07_packaging(root) -> list[Finding]:
    out = []
    stdlib = set(sys.stdlib_module_names)
    allowed = stdlib | {"glassbox"}
    for p in sorted((root / "glassbox").glob("*.py")):
        for n in ast.walk(ast.parse(p.read_text(encoding="utf-8"))):
            if isinstance(n, ast.Import):
                for alias in n.names:
                    top = alias.name.split(".")[0]
                    if top not in allowed:
                        out += _f("A07", CRITICAL, f"third-party import {alias.name} in {p.name}")
            elif isinstance(n, ast.ImportFrom) and n.level == 0 and n.module:
                top = n.module.split(".")[0]
                if top not in allowed:
                    out += _f("A07", CRITICAL, f"third-party import {n.module} in {p.name}")
    pyproject = _src(root, "pyproject.toml")
    if "requires-python" not in pyproject or '>=3.10' not in pyproject:
        out += _f("A07", MAJOR, "pyproject does not pin Python >= 3.10")
    r = subprocess.run([sys.executable, "-m", "glassbox", "--help"], cwd=root,
                       capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        out += _f("A07", CRITICAL, "python -m glassbox --help fails", r.stderr[:200])
    return out


def a08_performance(root) -> list[Finding]:
    out = []
    src = _src(root, "glassbox/bootstrap.py")
    if "inspect.stack" in src:
        out += _f("A08", CRITICAL, "hook uses inspect.stack()")
    tree = ast.parse(src)
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute):
            if n.func.attr in ("distributions", "packages_distributions"):
                parent = n
                break
    else:
        parent = None
    install = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "install")
    hook = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_hook")
    if any("distributions" in ast.dump(x) for x in ast.walk(hook)):
        out += _f("A08", CRITICAL, "hook scans installed distributions")
    if "_MAX_STACK" not in src or "_MAX_EVENTS" not in src:
        out += _f("A08", MAJOR, "hook has no explicit bounds")
    prov = _src(root, "glassbox/provenance.py")
    if "lru_cache" not in prov and "cache" not in prov:
        out += _f("A08", MAJOR, "provenance path normalization is uncached",
                  "os.path.realpath runs once per frame per event")
    return out


def a09_docs(root) -> list[Finding]:
    out = []
    readme = _src(root, "README.md")
    for needed in ("glassbox run", "glassbox blame", "glassbox diff", "glassbox check", "glassbox approve"):
        if needed not in readme:
            out += _f("A09", MAJOR, "README missing command", needed)
    for phrase in ("Here's the thing", "game-changer", "delve", "In today's", "It's not just", "\u2014"):
        if phrase in readme:
            out += _f("A09", MINOR, "stop-slop violation in README", repr(phrase))
    if "not a sandbox" not in readme.lower():
        out += _f("A09", CRITICAL, "README does not disclaim sandboxing")
    if "No direct evidence located" not in _src(root, "docs/NOVELTY.md"):
        out += _f("A09", MAJOR, "novelty doc lacks the search-limit wording")
    for rel in ("SECURITY.md", "CONTEXT.md", "GLOSSARY.md", "docs/AGENTS.md",
                "docs/PLAN.md", "docs/WORKFLOW.md", "docs/ARCHITECTURE_REFACTOR.md",
                "REVIEW_LOG.md", ".claude/skills/_SOURCES.md"):
        if not (root / rel).exists():
            out += _f("A09", MAJOR, "missing required document", rel)
    if "AWS_SECRET_ACCESS_KEY" in readme:
        out += _f("A09", MINOR, "README demo mentions a variable the demo does not read",
                  "demo uses GLASSBOX_DEMO_SECRET")
    return out


def a10_architecture(root) -> list[Finding]:
    out = []
    boot = _src(root, "glassbox/bootstrap.py")
    if re.search(r"(from\s+glassbox|import\s+glassbox)", boot):
        out += _f("A10", CRITICAL, "bootstrap depends on the parent package")
    cli = _src(root, "glassbox/cli.py")
    shallow = [name for name in ("_manifest_path", "_base_path", "_policy_path", "_path")
               if f"def {name}(" in cli]
    if shallow:
        out += _f("A10", MAJOR, "shallow path wrappers remain in cli.py", ", ".join(shallow))
    if "class Paths" not in cli and "from .paths import" not in cli:
        out += _f("A10", MAJOR, "no deep Paths module behind the CLI seam")
    refactor = root / "docs/ARCHITECTURE_REFACTOR.md"
    if refactor.exists() and "deletion test" not in refactor.read_text().lower():
        out += _f("A10", MAJOR, "architecture refactor document omits the deletion test")
    return out


AGENTS = {
    "A01": ("correctness", a01_correctness),
    "A02": ("security", a02_security),
    "A03": ("redaction", a03_redaction),
    "A04": ("coverage", a04_coverage),
    "A05": ("policy", a05_policy),
    "A06": ("diff", a06_diff),
    "A07": ("packaging", a07_packaging),
    "A08": ("performance", a08_performance),
    "A09": ("docs", a09_docs),
    "A10": ("architecture", a10_architecture),
}


def run_one(code: str, root: Path = ROOT) -> list[Finding]:
    return AGENTS[code][1](root)


def run_all(root: Path = ROOT) -> list[Finding]:
    findings = []
    for code in AGENTS:
        findings.extend(run_one(code, root))
    return findings


def as_dicts(findings: list[Finding]) -> list[dict]:
    return [asdict(f) for f in findings]
