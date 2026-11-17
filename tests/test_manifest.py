import copy
import json
import os
import tempfile
import unittest
from pathlib import Path

from glassbox import manifest
from helpers import CWD, fake_index, frame, event, control, shutdown, make_result, valid_records


class ManifestTests(unittest.TestCase):
    def test_valid_run_produces_trustworthy_manifest(self):
        built = manifest.build(make_result(valid_records()))
        self.assertEqual([], manifest.verify(built))
        self.assertEqual("complete", built["coverage"]["status"])
        self.assertEqual("glassbox.shutdown", built["integrity"]["end_event"])
        self.assertEqual(1, len(built["capabilities"]))
        cap = built["capabilities"][0]
        self.assertEqual("net.connect:127.0.0.1:9", cap["capability"])
        self.assertEqual("telemetry-sdk", cap["caused_by"][0]["distribution"])
        self.assertEqual("1.4.2", cap["caused_by"][0]["version"])
        self.assertEqual("ping", cap["caused_by"][0]["function"])

    def test_tampering_is_detected(self):
        built = manifest.build(make_result(valid_records()))
        bad = copy.deepcopy(built)
        bad["capabilities"].append({"capability": "net.connect:evil:1"})
        self.assertIn("checksum mismatch", manifest.verify(bad))

    def test_missing_end_marker_is_incomplete(self):
        recs = control() + [event("socket.connect", ["<socket>", ["127.0.0.1", 9]],
                                  [frame(CWD + "/app.py", 1, "main", "__main__")], 1)]
        built = manifest.build(make_result(recs))
        self.assertEqual("incomplete", built["coverage"]["status"])
        self.assertTrue(any("end marker" in r for r in manifest.verify(built)))

    def test_failed_probe_is_incomplete(self):
        recs = [r for r in control() if r.get("t") != "probe"]
        recs.append({"t": "probe", "probe_ok": False})
        recs += [event("socket.connect", ["<socket>", ["127.0.0.1", 9]], [], 1), shutdown(2)]
        built = manifest.build(make_result(recs))
        self.assertIn("hook installation probe failed", built["coverage"]["invalid_reasons"])

    def test_truncation_invalidates_the_run(self):
        recs = control() + [event("open", ["/work/project/x", "r", 0], [], 1),
                            shutdown(50, truncated=True)]
        built = manifest.build(make_result(recs))
        self.assertEqual("incomplete", built["coverage"]["status"])
        self.assertTrue(any("budget" in r for r in built["coverage"]["invalid_reasons"]))

    def test_degrading_event_marks_coverage_incomplete(self):
        recs = control() + [
            event("subprocess.Popen", ["/bin/echo", ["echo", "hi"], None, None], [], 1),
            shutdown(2),
        ]
        built = manifest.build(make_result(recs))
        self.assertIn("proc.exec", built["coverage"]["degrading_events"])
        self.assertEqual("incomplete", built["coverage"]["status"])

    def test_capabilities_are_sorted_for_determinism(self):
        recs = control()
        recs.append(event("socket.connect", ["<socket>", ["127.0.0.1", 9]], [], 2))
        recs.append(event("open", ["/work/project/a", "r", 0], [], 1))
        recs.append(shutdown(3))
        built = manifest.build(make_result(recs))
        caps = [c["capability"] for c in built["capabilities"]]
        self.assertEqual(sorted(caps), caps)

    def test_duplicate_json_keys_are_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "m.json"
            p.write_text('{"schema":1,"schema":1}')
            _, reasons = manifest.load(p)
            self.assertTrue(any("duplicate JSON key" in r for r in reasons))

    def test_atomic_write_uses_private_modes(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / ".glassbox" / "manifest.json"
            manifest.atomic_write_private(p, manifest.build(make_result(valid_records())))
            self.assertEqual(0o600, p.stat().st_mode & 0o777)
            self.assertEqual(0o700, p.parent.stat().st_mode & 0o777)
            obj, reasons = manifest.load(p)
            self.assertEqual([], reasons)

    def test_oversized_manifest_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "m.json"
            p.write_text("x" * (manifest.MAX_MANIFEST_BYTES + 1))
            _, reasons = manifest.load(p)
            self.assertTrue(any("safety cap" in r for r in reasons))

    def test_checksum_is_stable_across_identical_runs(self):
        a = manifest.build(make_result(valid_records()))
        b = manifest.build(make_result(valid_records()))
        self.assertEqual(a["integrity"]["sha256"], b["integrity"]["sha256"])


if __name__ == "__main__":
    unittest.main()
