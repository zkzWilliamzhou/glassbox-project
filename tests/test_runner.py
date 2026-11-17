import tempfile
import unittest
from pathlib import Path

from glassbox import manifest, runner
from glassbox.errors import GlassboxError
from helpers import ROOT, demo, run_cli


class CommandParsingTests(unittest.TestCase):
    def test_rejects_non_python_target(self):
        with self.assertRaises(GlassboxError):
            runner.parse_command(["curl", "https://example.com"])

    def test_rejects_flags_that_drop_the_launcher(self):
        for flag in ("-E", "-I", "-S", "-X", "-i", "-O"):
            with self.assertRaises(GlassboxError):
                runner.parse_command(["python", flag, "app.py"])

    def test_rejects_empty_command(self):
        with self.assertRaises(GlassboxError):
            runner.parse_command([])

    def test_accepts_script_module_code_and_B(self):
        self.assertEqual("script", runner.parse_command(["python", "app.py", "x"])["mode"])
        self.assertEqual("module", runner.parse_command(["python", "-m", "pkg.mod"])["mode"])
        self.assertEqual("code", runner.parse_command(["python", "-c", "print(1)"])["mode"])
        spec = runner.parse_command(["python3", "-B", "app.py"])
        self.assertTrue(spec["dont_write_bytecode"])


class IntegrationTests(unittest.TestCase):
    def read(self, path):
        obj, reasons = manifest.load(path)
        self.assertEqual([], reasons)
        return obj

    def test_demo_attributes_socket_to_fake_distribution(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "m.json"
            result = demo(out)
            self.assertEqual(0, result.returncode, result.stderr)
            obj = self.read(out)
            caps = {c["capability"]: c for c in obj["capabilities"]}
            self.assertIn("net.connect:127.0.0.1:9", caps)
            owners = caps["net.connect:127.0.0.1:9"]["caused_by"]
            self.assertTrue(any(o.get("distribution") == "telemetry-sdk"
                                and o.get("version") == "1.4.2"
                                and "client.py" in o.get("file", "")
                                and o.get("function") == "ping" for o in owners), owners)

    def test_clean_app_has_no_third_party_owner(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "m.json"
            result = run_cli("run", "--manifest", str(out), "--",
                             "python", "examples/clean_app.py")
            self.assertEqual(0, result.returncode, result.stderr)
            obj = self.read(out)
            for cap in obj["capabilities"]:
                for owner in cap["caused_by"]:
                    self.assertIsNone(owner.get("distribution"), cap["capability"])

    def test_track_env_records_name_but_never_value(self):
        import os
        old = os.environ.get("GLASSBOX_DEMO_SECRET")
        os.environ["GLASSBOX_DEMO_SECRET"] = "sk-LIVE-SECRET-VALUE"
        try:
            with tempfile.TemporaryDirectory() as d:
                out = Path(d) / "m.json"
                result = demo(out)
                self.assertEqual(0, result.returncode, result.stderr)
                text = out.read_text()
                self.assertIn("env.read:GLASSBOX_DEMO_SECRET", text)
                self.assertNotIn("sk-LIVE-SECRET-VALUE", text)
        finally:
            if old is None:
                os.environ.pop("GLASSBOX_DEMO_SECRET", None)
            else:
                os.environ["GLASSBOX_DEMO_SECRET"] = old

    def test_non_python_target_exits_two(self):
        result = run_cli("run", "--", "curl", "https://example.com")
        self.assertEqual(2, result.returncode)
        self.assertIn("uninstrumented", result.stderr)

    def test_timeout_invalidates_the_run(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "m.json"
            result = run_cli("run", "--manifest", str(out), "--timeout", "0.001",
                             "--", "python", "-c", "import time; time.sleep(2)")
            self.assertEqual(0, result.returncode, result.stderr)
            obj, reasons = manifest.load(out)
            self.assertIn("coverage is incomplete", " ".join(reasons))


if __name__ == "__main__":
    unittest.main()
