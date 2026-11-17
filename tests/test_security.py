import ast
import os
import tempfile
import unittest
from pathlib import Path

from glassbox import events, manifest, redact
from helpers import ROOT, demo, fake_index, frame, event, control, shutdown, make_result, run_cli


class HookSafetyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = (ROOT / "glassbox" / "bootstrap.py").read_text()
        cls.tree = ast.parse(cls.source)
        cls.funcs = {n.name: n for n in cls.tree.body if isinstance(n, ast.FunctionDef)}

    def _calls(self, name):
        node = self.funcs[name]
        out = []
        for n in ast.walk(node):
            if isinstance(n, ast.Call):
                if isinstance(n.func, ast.Name):
                    out.append(n.func.id)
                elif isinstance(n.func, ast.Attribute):
                    out.append(n.func.attr)
        return out

    def test_hook_does_not_open_files_or_import(self):
        calls = set(self._calls("_hook") + self._calls("_emit"))
        self.assertNotIn("open", calls)
        self.assertNotIn("__import__", calls)

    def test_frame_walk_does_no_filesystem_work(self):
        calls = set(self._calls("_frames"))
        self.assertNotIn("realpath", calls)
        self.assertNotIn("lstat", calls)
        self.assertNotIn("stat", calls)

    def test_event_fd_is_opened_before_hook_registration(self):
        src = (ROOT / "glassbox" / "bootstrap.py").read_text()
        self.assertLess(src.index("os.open("), src.index("sys.addaudithook("))

    def test_reentrancy_guard_exists(self):
        self.assertIn("busy", ast.dump(self.funcs["_emit"]))
        self.assertIn("busy", ast.dump(self.funcs["_hook"]))

    def test_runner_rejects_hostile_interpreter_flags(self):
        from glassbox import runner
        from glassbox.errors import GlassboxError
        for flag in ("-E", "-I", "-S"):
            with self.assertRaises(GlassboxError):
                runner.parse_command(["python", flag, "app.py"])


class LeakTests(unittest.TestCase):
    def setUp(self):
        self.ctx = redact.RedactionContext.from_index(
            fake_index(), workspace="/tmp/glassbox-workspace")

    def test_manifest_text_contains_no_secret_values(self):
        old = os.environ.get("GLASSBOX_DEMO_SECRET")
        os.environ["GLASSBOX_DEMO_SECRET"] = "sk-LIVE-SECRET-VALUE"
        try:
            with tempfile.TemporaryDirectory() as d:
                out = Path(d) / "m.json"
                demo(out)
                text = out.read_text()
                self.assertNotIn("sk-LIVE-SECRET-VALUE", text)
        finally:
            if old is None:
                os.environ.pop("GLASSBOX_DEMO_SECRET", None)
            else:
                os.environ["GLASSBOX_DEMO_SECRET"] = old

    def test_subprocess_arguments_never_reach_the_manifest(self):
        argv = ["tool", "--token", "sk-ARG-SECRET"]
        recs = control() + [
            event("subprocess.Popen", [None, argv, None, None], [], 1),
            shutdown(2),
        ]
        built = manifest.build(make_result(recs))
        self.assertNotIn("sk-ARG-SECRET", repr(built))

    def test_url_never_reaches_the_manifest(self):
        recs = control() + [
            event("urllib.Request", ["https://user:pw@internal.corp/path?token=abc", None, {}, "GET"], [], 1),
            shutdown(2),
        ]
        built = manifest.build(make_result(recs))
        self.assertNotIn("internal.corp", repr(built))
        self.assertNotIn("token=abc", repr(built))

    def test_event_budget_truncates_and_invalidates(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "m.json"
            result = run_cli("run", "--manifest", str(out), "--max-events", "1",
                             "--", "python", "examples/clean_app.py")
            self.assertEqual(0, result.returncode, result.stderr)
            obj, reasons = manifest.load(out)
            self.assertIn("coverage is incomplete", " ".join(reasons))

    def test_output_files_are_private(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / ".glassbox" / "m.json"
            manifest.atomic_write_private(p, manifest.build(make_result(control() + [shutdown(1)])))
            self.assertEqual(0o600, p.stat().st_mode & 0o777)


class CliFlowTests(unittest.TestCase):
    def test_version(self):
        result = run_cli("--version")
        self.assertEqual(0, result.returncode)
        self.assertIn("glassbox", result.stdout)

    def test_full_approve_and_check_flow(self):
        with tempfile.TemporaryDirectory() as d:
            m = str(Path(d) / "manifest.json")
            b = str(Path(d) / "base.json")
            p = str(Path(d) / "policy.json")
            self.assertEqual(0, run_cli("run", "--manifest", m, "--",
                                        "python", "examples/clean_app.py").returncode)
            self.assertEqual(0, run_cli("approve", "--manifest", m, "--base", b,
                                        "--policy", p).returncode)
            self.assertEqual(0, run_cli("check", "--manifest", m, "--base", b,
                                        "--policy", p).returncode)
            self.assertEqual(0, run_cli("blame", "file.read:$CWD/examples/clean_app.py",
                                        "--manifest", m).returncode)
            self.assertEqual(0, run_cli("diff", b, m).returncode)

    def test_show_works_on_an_incomplete_manifest(self):
        with tempfile.TemporaryDirectory() as d:
            m = str(Path(d) / "manifest.json")
            run_cli("run", "--manifest", m, "--max-events", "1", "--",
                    "python", "examples/clean_app.py")
            result = run_cli("show", "--manifest", m)
            self.assertEqual(0, result.returncode, result.stderr)

    def test_check_fails_without_a_baseline(self):
        with tempfile.TemporaryDirectory() as d:
            m = str(Path(d) / "manifest.json")
            run_cli("run", "--manifest", m, "--", "python", "examples/clean_app.py")
            result = run_cli("check", "--manifest", m,
                             "--base", str(Path(d) / "nope.json"),
                             "--policy", str(Path(d) / "nope.json"))
            self.assertEqual(1, result.returncode)


if __name__ == "__main__":
    unittest.main()
