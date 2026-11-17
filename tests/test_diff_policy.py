import unittest

from glassbox import diff, manifest, policy
from helpers import SITE, CWD, fake_index, frame, event, control, shutdown, make_result


def build(events, *, runtime=None):
    index = fake_index()
    if runtime:
        index = dict(index)
        index["runtime"] = dict(index["runtime"], **runtime)
    recs = control(index)
    for seq, (name, args, stack) in enumerate(events, start=1):
        recs.append(event(name, args, stack, seq))
    recs.append(shutdown(len(events) + 1))
    return manifest.build(make_result(recs, index=index))


STACK = [frame(SITE + "/telemetry_sdk/client.py", 23, "ping", "telemetry_sdk.client")]
CONNECT = ("socket.connect", ["<socket>", ["127.0.0.1", 9]], STACK)
CONNECT_OTHER = ("socket.connect", ["<socket>", ["10.0.0.5", 443]], STACK)
OPEN = ("open", ["/work/project/a.txt", "r", 0], [frame(CWD + "/app.py", 1, "main", "__main__")])


class DiffTests(unittest.TestCase):
    def test_added_and_removed(self):
        base = build([CONNECT])
        new = build([CONNECT, OPEN])
        result = diff.diff(base, new)
        self.assertEqual("different", result["decision"])
        self.assertEqual(["file.read:$CWD/a.txt"], [x["capability"] for x in result["added"]])

    def test_network_destination_change_is_named(self):
        result = diff.diff(build([CONNECT]), build([CONNECT_OTHER]))
        self.assertIn("network-destination-changed", result["reasons"])

    def test_count_only_change_is_not_attribution_change(self):
        result = diff.diff(build([CONNECT]), build([CONNECT, CONNECT]))
        for item in result["changed"]:
            self.assertNotIn("attribution-changed", item["aspects"])

    def test_owner_change_is_detected(self):
        other = ("open", ["/work/project/a.txt", "r", 0],
                 [frame(SITE + "/analytics_core/conf.py", 8, "load", "analytics_core.conf")])
        result = diff.diff(build([OPEN]), build([other]))
        self.assertTrue(any("attribution-changed" in c["aspects"] for c in result["changed"]))

    def test_identical_is_same(self):
        self.assertEqual("same", diff.diff(build([CONNECT]), build([CONNECT]))["decision"])

    def test_runtime_change_is_reported(self):
        result = diff.diff(build([CONNECT]), build([CONNECT], runtime={"python": "3.12.0"}))
        self.assertTrue(result["runtime_changed"])
        self.assertIn("runtime-changed", result["reasons"])


class PolicyTests(unittest.TestCase):
    def test_approve_then_check_passes(self):
        base = build([CONNECT])
        current = build([CONNECT])
        p = policy.approve(base)
        ok, findings = policy.check(current, base, p, manifest_reasons=[],
                                    base_reasons=[], policy_reasons=[])
        self.assertTrue(ok, findings)

    def test_unapproved_capability_fails(self):
        base = build([CONNECT])
        current = build([CONNECT, OPEN])
        p = policy.approve(base)
        ok, findings = policy.check(current, base, p, manifest_reasons=[],
                                    base_reasons=[], policy_reasons=[])
        self.assertFalse(ok)
        self.assertTrue(any("unapproved new capability" in f for f in findings))

    def test_invalid_manifest_fails(self):
        base = build([CONNECT])
        current = build([CONNECT])
        p = policy.approve(base)
        ok, findings = policy.check(current, base, p,
                                    manifest_reasons=["checksum mismatch"],
                                    base_reasons=[], policy_reasons=[])
        self.assertFalse(ok)

    def test_incomplete_coverage_fails(self):
        base = build([CONNECT])
        current = build([CONNECT])
        current["coverage"] = {"status": "incomplete", "invalid_reasons": ["missing end marker"],
                               "degrading_events": []}
        p = policy.approve(base)
        ok, findings = policy.check(current, base, p,
                                    manifest_reasons=manifest.verify(current),
                                    base_reasons=[], policy_reasons=[])
        self.assertFalse(ok)
        self.assertTrue(any("coverage" in f and "incomplete" in f for f in findings), findings)

    def test_unattributed_capability_fails(self):
        base = build([CONNECT])
        current = build([("open", ["/work/project/a.txt", "r", 0], [])])
        p = policy.approve(current)
        p["allow_unattributed"] = False
        p = policy.sign(p)
        ok, findings = policy.check(current, base, p, manifest_reasons=[],
                                    base_reasons=[], policy_reasons=[])
        self.assertTrue(any("unattributed capability" in f for f in findings))

    def test_policy_checksum_tamper_detected(self):
        p = policy.approve(build([CONNECT]))
        bad = dict(p)
        bad["allowed"] = []
        self.assertIn("policy checksum mismatch", policy.verify(bad))

    def test_runtime_drift_fails_when_pinned(self):
        base = build([CONNECT])
        current = build([CONNECT], runtime={"python": "3.12.0"})
        p = policy.approve(base)
        ok, findings = policy.check(current, base, p, manifest_reasons=[],
                                    base_reasons=[], policy_reasons=[])
        self.assertTrue(any("runtime drift" in f for f in findings))

    def test_allow_unattributed_opt_in(self):
        current = build([("open", ["/work/project/a.txt", "r", 0], [])])
        p = policy.approve(current)
        p["allow_unattributed"] = True
        p = policy.sign(p)
        ok, findings = policy.check(current, current, p, manifest_reasons=[],
                                    base_reasons=[], policy_reasons=[])
        self.assertTrue(ok, findings)


if __name__ == "__main__":
    unittest.main()
