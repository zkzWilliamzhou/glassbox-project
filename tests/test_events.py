import unittest

from glassbox import events, redact
from helpers import fake_index


class EventNormalizationTests(unittest.TestCase):
    def setUp(self):
        self.ctx = redact.RedactionContext.from_index(
            fake_index(), workspace="/tmp/glassbox-workspace")

    def test_open_read(self):
        n = events.normalize("open", ["/work/project/data.txt", "r", 0], self.ctx)
        self.assertEqual("file.read:$CWD/data.txt", n.capability)
        self.assertEqual("low", n.severity)

    def test_open_write_by_mode_and_flags(self):
        n = events.normalize("open", ["/work/project/out.txt", "a", 0], self.ctx)
        self.assertEqual("file.write:$CWD/out.txt", n.capability)
        import os
        n2 = events.normalize("open", ["/work/project/out.txt", "r",
                                       os.O_WRONLY | os.O_CREAT], self.ctx)
        self.assertEqual("file.write", n2.kind)

    def test_socket_connect_hashes_non_loopback_host(self):
        n = events.normalize("socket.connect", ["<socket>", ["internal.corp", 443]], self.ctx)
        self.assertTrue(n.capability.startswith("net.connect:host:"))
        self.assertTrue(n.capability.endswith(":443"))
        self.assertNotIn("internal.corp", n.capability)

    def test_loopback_is_readable(self):
        n = events.normalize("socket.connect", ["<socket>", ["127.0.0.1", 9]], self.ctx)
        self.assertEqual("net.connect:127.0.0.1:9", n.capability)
        self.assertEqual("high", n.severity)

    def test_subprocess_argv_values_never_appear(self):
        argv = ["curl", "-H", "Authorization: Bearer sk-TOKENVALUE", "https://internal/x"]
        n = events.normalize("subprocess.Popen", [None, argv, None, None], self.ctx)
        self.assertIn("#n=4/len=", n.capability)
        self.assertNotIn("sk-TOKENVALUE", n.capability)
        self.assertNotIn("internal", n.capability)
        self.assertTrue(n.degrading)

    def test_os_system_does_not_echo_the_command(self):
        n = events.normalize("os.system", ["echo sk-SECRETVALUE"], self.ctx)
        self.assertNotIn("sk-SECRETVALUE", n.capability)
        self.assertEqual("proc.exec", n.kind)

    def test_url_is_never_exported(self):
        n = events.normalize("urllib.Request", ["https://internal.corp/token=abc", None, {}, "GET"], self.ctx)
        self.assertTrue(n.capability.startswith("net.request:<url:"))
        self.assertNotIn("internal.corp", n.capability)
        self.assertIn("not proof of transfer", n.note)

    def test_import_uses_top_level_name(self):
        n = events.normalize("import", ["telemetry_sdk.client", None, [], [], []], self.ctx)
        self.assertEqual("import:telemetry_sdk", n.capability)

    def test_env_read_keeps_name_not_value(self):
        n = events.normalize("glassbox.env", ["AWS_SECRET_ACCESS_KEY"], self.ctx)
        self.assertEqual("env.read:AWS_SECRET_ACCESS_KEY", n.capability)
        self.assertIn("category=secret", n.note)

    def test_unknown_and_internal_events_are_dropped(self):
        self.assertIsNone(events.normalize("made.up.event", [], self.ctx))
        self.assertIsNone(events.normalize("glassbox.probe", ["ok"], self.ctx))

    def test_degrading_event_kinds(self):
        for name, args in (("os.fork", []), ("ctypes.dlopen", ["/lib/x.so"]),
                           ("sys.addaudithook", ["<function>"]), ("os.execv", ["/bin/sh", []])):
            n = events.normalize(name, args, self.ctx)
            self.assertTrue(n.degrading, name)


class RedactionTests(unittest.TestCase):
    def setUp(self):
        self.ctx = redact.RedactionContext.from_index(
            fake_index(), workspace="/tmp/glassbox-workspace")

    def test_sensitive_path_is_hidden(self):
        self.assertEqual("<redacted:sensitive-path>",
                         redact.redact_path("/home/dev/.ssh/id_rsa", self.ctx))
        self.assertEqual("<redacted:sensitive-path>",
                         redact.redact_path("/work/project/.env", self.ctx))

    def test_home_and_cwd_labels(self):
        self.assertEqual("$HOME/notes.txt", redact.redact_path("/home/dev/notes.txt", self.ctx))
        self.assertEqual("$CWD/app.py", redact.redact_path("/work/project/app.py", self.ctx))
        self.assertEqual("site-packages/telemetry_sdk/client.py",
                         redact.redact_path("/opt/venv/lib/python3.10/site-packages/telemetry_sdk/client.py", self.ctx))

    def test_host_hashing_and_opt_in(self):
        self.assertTrue(redact.redact_host("internal.corp", self.ctx).startswith("host:"))
        shown = redact.RedactionContext.from_index(fake_index(), show_hosts=True)
        self.assertEqual("internal.corp", redact.redact_host("user:pw@internal.corp/path?q=1", shown))

    def test_argv_returns_shape_only(self):
        count, length = redact.redact_argv(["a", "bb", "ccc"])
        self.assertEqual((3, 6), (count, length))
        self.assertNotIn("a", repr(redact.redact_argv(["sk-secret"])))

    def test_command_shape_never_contains_code(self):
        info = redact.redact_command(["python", "-c", "print('sk-secret')"], self.ctx)
        self.assertEqual("code", info["mode"])
        self.assertNotIn("sk-secret", repr(info))

    def test_scrub_strips_control_characters(self):
        self.assertEqual("abc", redact.scrub("a\x00b\x1fc"))

    def test_env_category(self):
        self.assertEqual("secret", redact.env_category("AWS_SECRET_ACCESS_KEY"))
        self.assertEqual("ordinary", redact.env_category("PATH"))


if __name__ == "__main__":
    unittest.main()
