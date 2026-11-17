import unittest

from glassbox import provenance, redact
from helpers import SITE, STDLIB, CWD, WORKSPACE, BOOTSTRAP, fake_index, frame


class ProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.index = fake_index()
        self.ctx = redact.RedactionContext.from_index(
            self.index, workspace=WORKSPACE, bootstrap_file=BOOTSTRAP)

    def test_resolves_exact_file_ownership(self):
        stack = [
            frame(STDLIB + "/socket.py", 800, "connect", "socket"),
            frame(SITE + "/telemetry_sdk/client.py", 23, "ping", "telemetry_sdk.client"),
            frame(CWD + "/app.py", 12, "main", "__main__"),
        ]
        a = provenance.resolve(stack, self.index, self.ctx)
        self.assertEqual("resolved", a.status)
        self.assertEqual("telemetry-sdk", a.distribution)
        self.assertEqual("1.4.2", a.version)
        self.assertEqual(23, a.line)
        self.assertEqual("ping", a.function)
        self.assertEqual("site-packages/telemetry_sdk/client.py", a.file)

    def test_multiple_file_owners_is_ambiguous(self):
        stack = [frame(SITE + "/shared/mod.py", 5, "f", "shared.mod")]
        a = provenance.resolve(stack, self.index, self.ctx)
        self.assertEqual("ambiguous", a.status)
        self.assertEqual(2, len(a.candidates))
        self.assertIsNone(a.distribution)

    def test_target_source_tree(self):
        a = provenance.resolve([frame(CWD + "/app.py", 1, "main", "__main__")],
                               self.index, self.ctx)
        self.assertEqual("target", a.status)

    def test_unknown_absolute_path_is_not_claimed_as_target(self):
        a = provenance.resolve([frame("/opt/other/lib/pkg/mod.py", 9, "f", "pkg.mod")],
                               self.index, self.ctx)
        self.assertNotEqual("target", a.status)
        self.assertEqual("unmapped", a.status)

    def test_module_name_fallback_needs_site_membership(self):
        a = provenance.resolve(
            [frame("/opt/other/lib/pkg/mod.py", 9, "f", "telemetry_sdk.client")],
            self.index, self.ctx)
        self.assertIsNone(a.distribution)

    def test_namespace_package_reports_ambiguity(self):
        stack = [frame(SITE + "/shared/mod.py", 5, "f", "shared.mod")]
        a = provenance.resolve(stack, self.index, self.ctx)
        self.assertIn("ambiguous", provenance.aggregate([a])["attribution_status"])

    def test_stdlib_only_stack(self):
        a = provenance.resolve([frame(STDLIB + "/socket.py", 1, "connect", "socket")],
                               self.index, self.ctx)
        self.assertEqual("stdlib", a.status)

    def test_empty_stack(self):
        a = provenance.resolve([], self.index, self.ctx)
        self.assertEqual("no-python-frame", a.status)

    def test_frozen_stdlib_frame_is_not_unattributed(self):
        a = provenance.resolve([frame("<frozen importlib._bootstrap>", 1, "f", "importlib._bootstrap")],
                               self.index, self.ctx)
        self.assertEqual("stdlib", a.status)

    def test_unknown_synthetic_frame(self):
        a = provenance.resolve([frame("<string>", 1, "f", "__main__")],
                               self.index, self.ctx)
        self.assertEqual("unmapped", a.status)

    def test_bootstrap_frames_are_skipped(self):
        stack = [
            frame(BOOTSTRAP, 1, "_emit", "_glassbox_bootstrap"),
            frame(CWD + "/app.py", 1, "main", "__main__"),
        ]
        a = provenance.resolve(stack, self.index, self.ctx)
        self.assertIn("app.py", a.file)

    def test_aggregate_groups_by_call_site(self):
        a = provenance.resolve([frame(SITE + "/telemetry_sdk/client.py", 23, "ping",
                                      "telemetry_sdk.client")], self.index, self.ctx)
        out = provenance.aggregate([a, a])
        self.assertEqual(1, len(out["caused_by"]))
        self.assertEqual(2, out["caused_by"][0]["count"])


if __name__ == "__main__":
    unittest.main()
