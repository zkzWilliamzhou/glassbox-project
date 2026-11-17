"""Round 8: adversarial cases that try to make a bad run look good."""
from __future__ import annotations

import copy
import json
import os
import tempfile
import unittest
from pathlib import Path

from glassbox import events, manifest, policy, redact
from helpers import CWD, SITE, demo, fake_index, frame, event, control, shutdown, make_result, run_cli


class BypassTests(unittest.TestCase):
    def test_os_exit_skips_the_end_marker(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "m.json"
            result = run_cli("run", "--manifest", str(out), "--",
                             "python", "-c", "import os; os._exit(0)")
            self.assertEqual(0, result.returncode, result.stderr)
            obj, reasons = manifest.load(out)
            self.assertIsNotNone(obj)
            self.assertEqual("incomplete", obj["coverage"]["status"])
            self.assertTrue(any("end marker" in r for r in reasons), reasons)

    def test_hostile_interpreter_flag_is_refused_before_spawning(self):
        for flag in ("-E", "-I", "-S"):
            result = run_cli("run", "--", "python", flag, "-c", "print(1)")
            self.assertEqual(2, result.returncode, flag)
            self.assertIn("not supported", result.stderr)

    def test_native_load_is_a_degrading_event(self):
        recs = control() + [
            event("ctypes.dlopen", ["/lib/x86_64-linux-gnu/libc.so.6"], [], 2),
            shutdown(3),
        ]
        built = manifest.build(make_result(recs))
        self.assertIn("native.load", built["coverage"]["degrading_events"])
        self.assertEqual("incomplete", built["coverage"]["status"])

    def test_late_hook_registration_is_a_degrading_event(self):
        recs = control() + [
            event("sys.addaudithook", ["<function>"], [], 2),
            shutdown(3),
        ]
        built = manifest.build(make_result(recs))
        self.assertIn("monitor.hook-added", built["coverage"]["degrading_events"])

    def test_real_subprocess_transition_is_uninstrumented(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "m.json"
            result = run_cli("run", "--manifest", str(out), "--",
                             "python", "-c",
                             "import subprocess; subprocess.run(['python','-c','pass'], check=False)")
            self.assertEqual(0, result.returncode, result.stderr)
            obj, _ = manifest.load(out)
            self.assertIn("proc.exec", obj["coverage"]["degrading_events"])
            self.assertEqual("incomplete", obj["coverage"]["status"])


class FailClosedTests(unittest.TestCase):
    def test_tampered_policy_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            m, b, p = (str(Path(d) / x) for x in ("m.json", "b.json", "p.json"))
            run_cli("run", "--manifest", m, "--", "python", "examples/clean_app.py")
            run_cli("approve", "--manifest", m, "--base", b, "--policy", p)
            obj = json.loads(Path(p).read_text())
            obj["allowed"] = ["net.connect:evil:1"]
            Path(p).write_text(json.dumps(obj))
            result = run_cli("check", "--manifest", m, "--base", b, "--policy", p)
            self.assertEqual(1, result.returncode)
            self.assertIn("checksum mismatch", result.stdout)

    def test_duplicate_policy_keys_are_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "p.json"
            p.write_text('{"schema":1,"schema":1}')
            _, reasons = policy.load(p)
            self.assertTrue(any("duplicate JSON key" in r for r in reasons))

    def test_manifest_with_a_forged_coverage_field_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            m = str(Path(d) / "m.json")
            run_cli("run", "--manifest", m, "--max-events", "1", "--",
                    "python", "examples/clean_app.py")
            obj = json.loads(Path(m).read_text())
            obj["coverage"]["status"] = "complete"
            obj["coverage"]["invalid_reasons"] = []
            Path(m).write_text(json.dumps(obj))
            _, reasons = manifest.load(m)
            self.assertTrue(any("checksum mismatch" in r for r in reasons), reasons)

    def test_blame_and_diff_emit_valid_json(self):
        with tempfile.TemporaryDirectory() as d:
            m, b = str(Path(d) / "m.json"), str(Path(d) / "b.json")
            run_cli("run", "--manifest", m, "--", "python", "examples/clean_app.py")
            Path(b).write_text(Path(m).read_text())
            diff = run_cli("diff", b, m, "--json")
            self.assertEqual(0, diff.returncode)
            self.assertEqual("same", json.loads(diff.stdout)["decision"])
            obj = json.loads(Path(m).read_text())
            cap = obj["capabilities"][0]["capability"]
            blame = run_cli("blame", cap, "--manifest", m, "--json")
            self.assertEqual(0, blame.returncode)
            self.assertEqual(cap, json.loads(blame.stdout)["capability"])


class ShowHostsTests(unittest.TestCase):
    def test_show_hosts_exports_bare_host_but_never_a_url(self):
        ctx = redact.RedactionContext.from_index(fake_index(), show_hosts=True,
                                                 workspace="/tmp/glassbox-workspace")
        n = events.normalize("socket.connect", ["<socket>", ["internal.corp", 443]], ctx)
        self.assertEqual("net.connect:internal.corp:443", n.capability)
        u = events.normalize("urllib.Request",
                             ["https://internal.corp/path?token=abc", None, {}, "GET"], ctx)
        self.assertNotIn("internal.corp", u.capability)
        self.assertIn("<url:", u.capability)


if __name__ == "__main__":
    unittest.main()
