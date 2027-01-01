"""Easy Setup uses the same parser and review flow for terminal and file answers."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch


class TerminalOutput(StringIO):
    def isatty(self):
        return True


@unittest.skipUnless(os.name == "posix", "GeoFilter uses a Linux terminal")
class SetupTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import runpy
        tools = Path(__file__).resolve().parents[1] / "tools"
        sys.path.insert(0, str(tools))
        try:
            import geofilter_ui
            cls.ui = geofilter_ui
            app = runpy.run_path(str(tools / "geoip-web.py"))
            cls.parse = staticmethod(app["load_settings"])
            cls.confirm = staticmethod(app["confirm"])
        finally:
            sys.path.remove(str(tools))

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.path = self.folder / "config.toml"
        self.answers = self.folder / "answers.toml"
        self.apply = Mock(return_value=True)
        self.send = Mock()
        self.sample = Mock(return_value=("audit", [("tcp/443", 12, 1)]))

    def web(self, action="save", countries="JP, US", route="direct", mail=False):
        return (f'scope="web"\nweb_countries="{countries}"\nweb_path="{route}"\nhttp=false\n'
                f'http3=true\nmail_enabled={str(mail).lower()}\naction="{action}"\n')

    def ssh(self, action="save"):
        return (f'scope="ssh"\nssh_policy="network"\nssh_port=2222\nssh_sources="192.0.2.10"\n'
                f'mail_enabled=false\naction="{action}"\n')

    def run_setup(self, text, *, interactive=False, preview=None):
        self.answers.write_text(text)
        self.answers.chmod(0o600)
        output = TerminalOutput() if interactive else StringIO()
        with redirect_stdout(output):
            self.ui.easy_setup(self.path, parse=self.parse, preview=preview or (lambda p, ip, port: "bypass"),
                               apply=self.apply, counters=self.sample, send_mail=self.send,
                               answers=None if interactive else self.answers)
        return output.getvalue()

    def test_answers_file_errors_name_the_failed_condition(self):
        def failure(path):
            with self.assertRaises(ValueError) as caught:
                self.ui.Questions(path)
            return str(caught.exception)

        with patch.dict(os.environ, {"LC_ALL": "C"}):
            self.answers.write_text("scope = ")
            self.answers.chmod(0o600)
            self.assertIn("not valid UTF-8 TOML", failure(self.answers))
            self.answers.write_text('scope="web"\n')
            self.answers.chmod(0o664)
            self.assertIn("writable by group or others", failure(self.answers))
            self.answers.chmod(0o600)
            if os.getuid() != 0:  # root owns every file, so the ownership rule cannot trip
                with patch.object(os, "geteuid", return_value=os.getuid() + 1):
                    self.assertIn("root under sudo", failure(self.answers))
            link = self.folder / "link.toml"
            link.symlink_to(self.answers)
            self.assertIn("symbolic link", failure(link))
            self.assertEqual(self.ui.Questions(self.answers).data["scope"], "web")

    def test_saved_notification_address_is_not_reported_as_delivered(self):
        text = self.web(mail=True) + 'mail_to="ops@example.test"\nmail_from="geofilter@example.test"\nsend_test=false\n'
        with patch.dict(os.environ, {"LC_ALL": "C"}):
            output = self.run_setup(text)
        self.assertIn("Notification address saved. Delivery has not been checked", output)
        self.send.assert_not_called()

    def test_precedence_and_safe_terminal_text(self):
        for env, expected in (({}, False), ({"LANG": "de_DE.UTF-8"}, False),
                              ({"LANG": "ja_JP.UTF-8"}, True),
                              ({"LC_MESSAGES": "en_US", "LANG": "ja"}, False),
                              ({"LC_ALL": "ja", "LC_MESSAGES": "fr"}, True),
                              ({"LC_ALL": "", "LC_MESSAGES": "ja-JP"}, True)):
            self.assertEqual(self.ui.japanese(env), expected)
        self.assertEqual(self.ui.screen_text("日本語", 4), "日本")
        self.assertNotIn("\x1b", self.ui.screen_text("bad\x1b[31m", 30))

    def test_generated_web_and_ssh_remain_in_position_across_edits(self):
        self.path.write_text(self.ui.template().replace("[debug]\nenabled = false", "[debug]\nenabled = true"))
        self.run_setup(self.web(route="mixed") + 'cdn_providers=["fastly"]\n')
        raw = self.parse(self.path.read_text())
        self.assertIn("fastly", raw["cdn"])
        self.assertTrue(raw["debug"]["enabled"])
        self.run_setup(self.ssh())
        first = self.path.read_text()
        self.run_setup(self.ssh())
        self.assertEqual(first, self.path.read_text())
        rows = self.parse(first)["rules"]
        self.assertEqual([row["action"] for row in rows[:2]], ["bypass", "block"])
        self.assertEqual(rows[0]["ports"], [2222])
        self.assertIn(["169.254.0.0/16", "fe80::/10"], [r["from"]["any_of"] for r in rows if isinstance(r["from"], dict) and "any_of" in r["from"]])
        self.run_setup(self.web(countries="CA"))
        self.assertEqual(self.parse(self.path.read_text())["rules"][:2], rows[:2])
        self.assertTrue(self.parse(self.path.read_text())["debug"]["enabled"])
        self.apply.assert_not_called()

    def cdn(self):
        return ('scope="web"\nweb_path="cdn_only"\ncdn_providers=["fastly", "cloudflare"]\n'
                'http=true\nhttp3=true\nmail_enabled=false\naction="save"\n')

    def identified(self, text):
        rows = self.parse(text)["rules"]
        _, chunks, _ = self.ui.split_rules(text, len(rows))
        return [(self.ui.managed_kind(chunk, row), row) for chunk, row in zip(chunks, rows)]

    def test_new_template_can_generate_each_route(self):
        self.assertIn(self.ui.CDN_EXAMPLE, self.ui.template())
        self.assertTrue(all(kind for kind, _ in self.identified(self.ui.template())))
        for route, answers, first in (
            ("direct", self.web(), "web.ai"),
            ("mixed", self.web(route="mixed") + 'cdn_providers=["cloudfront"]\n', "web.relay"),
            ("cdn_only", self.cdn(), "web.relay"),
            ("ssh", self.ssh(), "ssh.allow"),
        ):
            with self.subTest(route=route):
                self.path.write_text(self.ui.template())
                self.run_setup(answers)
                written = self.path.read_text()
                rows = self.identified(written)
                self.assertTrue(written.startswith(self.ui.ROUTE + route + " "))
                self.assertEqual(first, rows[0][0])
                self.assertTrue(all(kind and row["from"] != self.ui.TEMPLATE_COUNTRY for kind, row in rows))
                if route == "cdn_only":
                    self.assertEqual([k for k, _ in rows], ["web.relay", "web.deny", "web.relay", "web.deny",
                                                           "local.private", "local.link"])
                    self.assertEqual(rows[0][1]["from"]["any_of"], ["cdn:fastly", "cdn:cloudflare"])
                    self.assertEqual(rows[0][1]["ports"], [80, 443])
                if route in ("direct", "mixed"):
                    self.assertEqual(rows[-1][1]["from"], {"all_of": ["!JP", "!US"]})
                    self.assertIn("web.search", [k for k, _ in rows])
                if route == "ssh":
                    self.assertEqual([k for k, _ in rows], ["ssh.allow", "ssh.deny", "local.private", "local.link"])
                self.assertTrue(all(r["ports"] == [443] for _, r in rows if r["protocol"] == "udp"))
                self.run_setup(answers)
                self.assertEqual(self.path.read_text(), written)

    def test_file_answers_restrict_route_specific_options(self):
        for value in (self.web().replace('web_countries="JP, US"\n', ''), self.web(countries=""),
                      self.cdn() + 'ai_bypass=true\n', self.cdn() + 'web_countries="JP"\n',
                      self.ssh() + 'web_path="direct"\n', self.cdn().replace("fastly", "unknown"),
                      self.cdn() + 'proxy_sources="192.0.2.10"\n'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.run_setup(value)
            self.assertFalse(self.path.exists())
        self.run_setup(self.web(route="mixed") + 'proxy_sources="192.0.2.10"\nai_bypass=false\ncrawler_bypass=false\n')
        rows = self.identified(self.path.read_text())
        self.assertEqual(rows[0][1]["from"], "192.0.2.10")
        self.assertNotIn("web.ai", [k for k, _ in rows])
        self.assertNotIn("web.search", [k for k, _ in rows])

    def test_manual_rules_keep_position_and_conflict_reports_rule(self):
        manual = ('\n    # user-defined rule retained exactly\n'
                  '    { from = "192.0.2.10", protocol = "tcp", ports = [443], action = "bypass" },')
        changed = self.ui.template().replace("rules = [", "rules = [" + manual)
        self.path.write_text(changed)
        with self.assertRaisesRegex(ValueError, r"#1"):
            self.run_setup(self.cdn())
        self.assertEqual(self.path.read_text(), changed)
        self.run_setup(self.web())
        self.assertIn(manual, self.path.read_text())
        self.assertEqual(self.identified(self.path.read_text())[0][1]["from"], "192.0.2.10")

    def test_shorthand_manual_source_survives_repeated_setup(self):
        manual = '\n    { from = "all_of:JP,asn:10010", protocol = tcp, ports = [8443], action = block },'
        self.path.write_text(self.ui.template().replace("rules = [", "rules = [" + manual))
        for answers in (self.web(), self.ssh()):
            self.run_setup(answers)
            self.assertEqual(self.path.read_text().count(manual), 1)

    def test_kept_service_ports_checked_without_restricting_manual_rules(self):
        ssh443 = self.ssh().replace("2222", "443")
        for original, conflicting in ((self.cdn(), ssh443), (ssh443, self.cdn())):
            with self.subTest(original=original):
                self.path.write_text(self.ui.template())
                self.run_setup(original)
                before = self.path.read_bytes()
                with self.assertRaisesRegex(ValueError, "443"):
                    self.run_setup(conflicting)
                self.assertEqual(self.path.read_bytes(), before)
        # A hand-written rule on the same port is still evaluated in file order.
        manual = '{ from = "192.0.2.10", protocol = "tcp", ports = [443], action = "block" },'
        self.path.write_text(self.ui.template().replace("rules = [", "rules = [\n    " + manual))
        self.run_setup(self.web())
        self.assertIn(manual, self.path.read_text())

    def test_changed_marker_disables_route_default_and_placeholder_is_protected(self):
        changed = self.ui.template().replace("Easy Setup: web.ai ", "Easy Setup: renamed ")
        self.path.write_text(changed)
        with (patch.dict(os.environ, {"LC_ALL": "C"}), patch.object(sys.stdin, "isatty", return_value=True),
              patch("builtins.input", side_effect=EOFError()) as inputs, self.assertRaises(ValueError)):
            self.run_setup("", interactive=True)
        self.assertNotIn("(default)", inputs.call_args.args[0])
        changed = self.ui.template().replace("Easy Setup: web.country ", "Easy Setup: edited ")
        self.path.write_text(changed)
        with self.assertRaisesRegex(ValueError, r"#5"):
            self.run_setup(self.ssh())
        self.assertEqual(self.path.read_text(), changed)

    def test_atomic_cancel_conflict_and_invalid_answers(self):
        self.path.write_text(self.ui.template())
        self.run_setup(self.web(action="cancel"))
        self.assertEqual(self.path.read_text(), self.ui.template())
        for bad in (self.web().replace('http=false\n', ''), self.web() + 'ssh_port=22\n',
                    self.web().replace('http=false', 'http=7'), self.web(mail=True)):
            with self.assertRaises(ValueError):
                self.run_setup(bad)
            self.assertEqual(self.path.read_text(), self.ui.template())
        def edit_during_review(*args):
            self.path.write_text("# Concurrent edit\n" + self.ui.template())
        with self.assertRaises(ValueError):
            self.run_setup(self.web(), preview=edit_during_review)
        self.assertTrue(self.path.read_text().startswith("# Concurrent"))
        self.assertEqual(list(self.folder.glob(".geofilter-*")), [])

    def test_mail_delivery_only_with_explicit_confirmation(self):
        self.path.write_text(self.ui.template().replace("rules =", '"rules" =').replace('[debug]\nenabled = false', '')
                             + '\n[ "mail" ]\nfrom="old@site.test"\nto="ops@site.test"\n\n[ "debug" ]\nenabled=true\n')
        self.path.write_bytes(self.path.read_bytes().replace(b"\n", b"\r\n"))
        answers = self.web(mail=True) + 'mail_to="net@site.test"\nmail_from="filter@site.test"\nsend_test=false\n'
        self.run_setup(answers)
        self.assertEqual(self.parse(self.path.read_text())["mail"]["to"], "net@site.test")
        self.assertTrue(self.parse(self.path.read_text())["debug"]["enabled"])
        self.assertNotIn(b"\n", self.path.read_bytes().replace(b"\r\n", b""))
        self.send.assert_not_called()
        self.run_setup(answers.replace("send_test=false", "send_test=true"))
        self.send.assert_called_once()
        self.run_setup(self.web())
        self.assertNotIn("mail", self.parse(self.path.read_text()))

    def test_scripted_audit_observes_without_enforcing_and_ssh_requires_terminal(self):
        self.run_setup(self.web("audit") + 'audit_action="finish"\n')
        self.apply.assert_called_once_with(self.path, "audit", False)
        self.sample.assert_called_once()
        current = self.path.read_bytes()
        with patch.object(sys.stdin, "isatty", return_value=False), self.assertRaises(ValueError):
            self.run_setup(self.ssh("enforce"))
        self.assertEqual(current, self.path.read_bytes())

    def test_unsafe_answer_files_rejected(self):
        self.answers.write_text(self.web())
        link = self.folder / "symlink"
        link.symlink_to(self.answers)
        with self.assertRaises(ValueError):
            self.ui.Questions(link)
        self.answers.chmod(0o666)
        with self.assertRaises(ValueError):
            self.ui.Questions(self.answers)
        self.answers.chmod(0o600)
        self.answers.write_bytes(b"#" * 65537)
        with self.assertRaises(ValueError):
            self.ui.Questions(self.answers)

    def test_japanese_terminal_and_file_answers_make_same_configuration(self):
        self.run_setup(self.web())
        expected = self.path.read_bytes()
        self.path.unlink()
        with (patch.dict(os.environ, {"LC_ALL": "ja_JP", "SSH_CONNECTION": ""}),
              patch.object(sys.stdin, "isatty", return_value=True),
              patch("builtins.input", side_effect=["9", "1", "JP, US", "2", "1", "1", "1", "2", "2", "3"]) as inputs):
            output = self.run_setup("", interactive=True)
        prompts = [call.args[0] for call in inputs.call_args_list]
        self.assertIn("CDN を使っていますか？", prompts[0])
        self.assertEqual(prompts[0], prompts[1])
        self.assertIn("\n\n  1) いいえ", prompts[0])
        self.assertTrue(prompts[0].endswith("\n回答: "))
        for prompt, title, service in ((prompts[5], "AIサービスによるページ取得", "OpenAI や Google"),
                                       (prompts[6], "検索エンジンによるページ巡回", "Google や Bing")):
            self.assertIn(title + "\n\n" + service, prompt)
            self.assertIn("1) 許可した国以外からのアクセスも許可します（既定）\n  2) 国別の制限に従う", prompt)
        self.assertIn("問9 ", prompts[-1])
        self.assertIn("6～17問", output)
        self.assertIn("[4/4] 内容確認と適用", output)
        self.assertIn("評価順", output)
        self.assertEqual(self.path.read_bytes(), expected)

    def test_interactive_choice_aliases_and_defaults(self):
        answers = [" No ", "jp", " N ", "YeS", "", "y", "nO", "", " SaVe "]
        with (patch.object(sys.stdin, "isatty", return_value=True),
              patch("builtins.input", side_effect=answers) as inputs):
            self.run_setup("", interactive=True)
        expected = self.path.read_bytes()
        prompts = [call.args[0] for call in inputs.call_args_list]
        self.assertIn("[Y/n]", prompts[4])
        self.assertIn("[y/N]", prompts[7])
        self.path.unlink()
        self.run_setup(self.web(countries="JP"))
        self.assertEqual(self.path.read_bytes(), expected)
        with self.assertRaisesRegex(ValueError, "action"):
            self.run_setup(self.web(action="SAVE"))

    def test_confirmation_retries_and_cancels(self):
        with redirect_stderr(StringIO()):
            for answer in (" Y ", "YeS", "n", " NO ", "", EOFError(), KeyboardInterrupt()):
                with (self.subTest(answer=answer), patch("builtins.input", side_effect=["maybe", answer]) as ask):
                    self.assertEqual(self.ui.confirm_yes_no("Confirm?"), answer in (" Y ", "YeS"))
                    self.assertEqual(ask.call_args_list[0], ask.call_args_list[1])
                    self.assertIn("[y/N]", ask.call_args.args[0])

    def test_timed_confirmation_keeps_original_deadline_and_ssh_numbers(self):
        with (redirect_stdout(TerminalOutput()), redirect_stderr(StringIO()),
              patch.object(self.ui.select, "select", return_value=([True], [], [])) as ready):
            for answer in ("1", "2", " Yes ", "nO", ""):
                with patch.object(sys, "stdin", TerminalOutput(f"bad\n{answer}\n")):
                    self.assertEqual(self.ui.confirm_ssh(60, 60), answer in ("1", " Yes "))
            with (patch.object(sys, "stdin", TerminalOutput("bad\nYES\n")),
                  patch.object(self.ui.time, "monotonic", return_value=0) as clock):
                def wait_for_input(*args):
                    clock.return_value += 4
                    return ([True], [], [])
                ready.reset_mock()
                ready.side_effect = wait_for_input
                self.assertFalse(self.confirm("Apply?", timeout=5))
            self.assertEqual([call.args[3] for call in ready.call_args_list], [5, 1])

    def test_interactive_audit_only_enforces_on_monitor_request(self):
        for decision in ("finish", "enforce"):
            with (self.subTest(decision=decision), patch.object(sys.stdin, "isatty", return_value=True),
                  patch("builtins.input", side_effect=["1", "JP", "2", "2", "1", "1", "2", "2", "1"]),
                  patch.object(self.ui, "live_audit", return_value=decision)):
                self.apply.reset_mock()
                self.run_setup("", interactive=True)
                modes = [call.args[1] for call in self.apply.call_args_list]
                self.assertEqual(modes, ["audit", "enforce"] if decision == "enforce" else ["audit"])

    def test_interactive_question_counts_and_ssh_grouping(self):
        paths = [
            (["3", "22", "2", "JP", "2", "4"], 6),
            (["2", "1", "JP", "2", "2", "4", "192.0.2.10", "1", "1",
              "1", "22", "2", "JP", "1", "ops@example.test", "filter@example.test", "4"], 17),
        ]
        for answers, count in paths:
            with (self.subTest(count=count), patch.dict(os.environ, {"LC_ALL": "C"}),
                  patch.object(sys.stdin, "isatty", return_value=True),
                  patch("builtins.input", side_effect=answers) as inputs):
                output = self.run_setup("", interactive=True)
                prompts = [call.args[0] for call in inputs.call_args_list]
                self.assertEqual(len(prompts), count)
                self.assertTrue(prompts[-1].startswith(f"Q{count} "))
                port = next(i for i, prompt in enumerate(prompts) if "Which TCP port" in prompt)
                self.assertIn("identify allowed SSH sources", prompts[port + 1])
                self.assertIn("JP,US", prompts[port + 2])
                if count == 17:
                    self.assertIn("Edit which sources", prompts[port - 1])
                self.assertEqual([line[:5] for line in output.splitlines() if line.startswith("[") and "/4]" in line],
                                 ["[1/4]", "[2/4]", "[3/4]", "[4/4]"])
                self.assertFalse(self.path.exists())
                self.apply.assert_not_called()

    def test_monitor_restores_real_terminal_on_exit(self):
        import pty
        import select
        import subprocess
        import termios
        import time
        code = ('from geofilter_ui import live_audit; '
                'print(live_audit(lambda: ("enforce", [("tcp/443", 5, 2)])))')
        master, slave = pty.openpty()
        try:
            before = termios.tcgetattr(slave)
            env = dict(os.environ, TERM="xterm", LC_ALL="C", PYTHONPATH=str(Path(self.ui.__file__).parent))
            with subprocess.Popen([sys.executable, "-c", code], stdin=slave, stdout=slave, stderr=slave, env=env) as child:
                try:
                    data = b""
                    deadline = time.monotonic() + 5
                    while b"tcp/443" not in data and time.monotonic() < deadline:
                        if select.select([master], [], [], 0.2)[0]:
                            data += os.read(master, 4096)
                    self.assertIn(b"Blocked", data)
                    self.assertIn(b"tcp/443", data)
                    os.write(master, b"q")
                    self.assertEqual(child.wait(timeout=4), 0)
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait()
            self.assertEqual(termios.tcgetattr(slave), before)
        finally:
            os.close(master)
            os.close(slave)
