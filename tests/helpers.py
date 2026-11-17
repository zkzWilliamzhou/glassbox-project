"""Shared test fixtures. Tests live at public seams, not against internals."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from glassbox import runner  # noqa: E402

SITE = "/opt/venv/lib/python3.10/site-packages"
STDLIB = "/usr/local/lib/python3.10"
CWD = "/work/project"
HOME = "/home/dev"
WORKSPACE = "/tmp/glassbox-workspace"
BOOTSTRAP = WORKSPACE + "/_glassbox_bootstrap.py"


def fake_index() -> dict:
    return {
        "schema": 1,
        "top_level": {
            "telemetry_sdk": [["telemetry-sdk", "1.4.2"]],
            "analytics_core": [["analytics-core", "3.0.1"]],
            "shared": [["alpha", "1.0"], ["beta", "2.0"]],
        },
        "files": {
            SITE + "/telemetry_sdk/client.py": [["telemetry-sdk", "1.4.2"]],
            SITE + "/analytics_core/conf.py": [["analytics-core", "3.0.1"]],
            SITE + "/shared/mod.py": [["alpha", "1.0"], ["beta", "2.0"]],
        },
        "site_dirs": [SITE],
        "stdlib": STDLIB,
        "cwd": CWD,
        "home": HOME,
        "bootstrap_file": BOOTSTRAP,
        "runtime": {
            "python": "3.10.12",
            "implementation": "cpython",
            "platform": "linux",
            "version_info": [3, 10, 12],
        },
    }


def control(index: dict | None = None) -> list[dict]:
    idx = index or fake_index()
    return [
        {"t": "schema", "schema": 1},
        {"t": "index", "index": idx},
        {"t": "boot", "boot_complete": True, "install_method": "launcher"},
        # The child emits the probe through the hook, so it is a real t=e record.
        {"t": "e", "seq": 1, "event": "glassbox.probe", "args": ["ok"],
         "stack": [], "tid": 1},
        {"t": "probe", "probe_ok": True},
        {"t": "ready", "hook_installed_before_user_code": True},
    ]


def shutdown(seq: int = 0, **kw) -> dict:
    rec = {"t": "shutdown", "shutdown_complete": True,
           "end_event": "glassbox.shutdown", "events": seq,
           "truncated": False, "losses": 0}
    rec.update(kw)
    return rec


def event(name: str, args: list, stack: list, seq: int) -> dict:
    return {"t": "e", "seq": seq, "event": name, "args": args,
            "stack": stack, "tid": 1}


def frame(path: str, line: int, func: str, module: str) -> list:
    return [path, line, func, module]


def make_result(records: list[dict], *, index: dict | None = None,
                command: list[str] | None = None, exit_code: int = 0,
                invalid_reasons: list[str] | None = None,
                config: dict | None = None) -> runner.RunResult:
    return runner.RunResult(
        records=records,
        index=index or fake_index(),
        exit_code=exit_code,
        invalid_reasons=invalid_reasons or [],
        command=command or ["python", "app.py"],
        workspace=WORKSPACE,
        config=config or {"max_events": 20000, "show_hosts": False},
    )


def valid_records(stack: list | None = None) -> list[dict]:
    stack = stack or [frame(SITE + "/telemetry_sdk/client.py", 23, "ping", "telemetry_sdk.client")]
    recs = control()
    recs.append(event("socket.connect", ["<socket>", ["127.0.0.1", 9]], stack, 1))
    recs.append(shutdown(2))
    return recs


def run_cli(*args: str, cwd=None, timeout: int = 90):
    return subprocess.run(
        [sys.executable, "-m", "glassbox", *args],
        cwd=cwd or ROOT, capture_output=True, text=True, timeout=timeout,
    )


def demo(out_path: Path, *extra: str):
    return run_cli(
        "run", "--manifest", str(out_path),
        "--python-path", "examples/fake_site", "--track-env", *extra,
        "--", "python", "examples/sneaky_app.py",
    )
