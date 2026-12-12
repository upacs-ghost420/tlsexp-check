import io
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from tlsexp import check
from tlsexp.cli import run

NOW = datetime(2024, 5, 1, 12, 0, tzinfo=timezone.utc)


def at(days):
    return NOW + timedelta(days=days)


class SplitHostTest(unittest.TestCase):
    def test_plain_host_uses_default_port(self):
        host = check.split_host("Example.test")
        self.assertEqual(host.name, "example.test")
        self.assertEqual(host.port, 443)
        self.assertEqual(host.label, "example.test:443")

    def test_explicit_port_is_kept(self):
        self.assertEqual(check.split_host("api.test:8443").port, 8443)

    def test_scheme_is_rejected(self):
        with self.assertRaises(check.HostListError):
            check.split_host("https://api.test")

    def test_bad_port_is_rejected(self):
        with self.assertRaises(check.HostListError):
            check.split_host("api.test:https")


class ParseLinesTest(unittest.TestCase):
    def test_comments_and_blank_lines_are_skipped(self):
        hosts = check.parse_lines(["# production", "", "api.test", "   "])
        self.assertEqual([host.label for host in hosts], ["api.test:443"])

    def test_duplicates_collapse(self):
        hosts = check.parse_lines(["api.test", "api.test:443", "api.test:8443"])
        self.assertEqual(len(hosts), 2)

    def test_error_mentions_the_line_number(self):
        with self.assertRaises(check.HostListError) as ctx:
            check.parse_lines(["api.test", "bad host"])
        self.assertIn("line 2", str(ctx.exception))


class ClassifyTest(unittest.TestCase):
    def test_far_future_is_ok(self):
        self.assertEqual(check.classify(at(90), NOW, 21), (check.OK, 90))

    def test_inside_window_is_warn(self):
        self.assertEqual(check.classify(at(10), NOW, 21), (check.WARN, 10))

    def test_past_timestamp_is_expired(self):
        status, _ = check.classify(at(-3), NOW, 21)
        self.assertEqual(status, check.EXPIRED)

    def test_missing_timestamp_is_unknown(self):
        self.assertEqual(check.classify(None, NOW, 21), (check.UNKNOWN, None))


class ExitCodeTest(unittest.TestCase):
    def test_expired_wins(self):
        rows = check.build_rows([("a.test", at(40)), ("b.test", at(-1))], NOW, 21)
        self.assertEqual(check.exit_code(rows), 2)

    def test_warning_beats_ok(self):
        rows = check.build_rows([("a.test", at(40)), ("b.test", at(5))], NOW, 21)
        self.assertEqual(check.exit_code(rows), 1)

    def test_all_clear(self):
        rows = check.build_rows([("a.test", at(40))], NOW, 21)
        self.assertEqual(check.exit_code(rows), 0)

    def test_table_is_sorted_by_status(self):
        rows = check.build_rows([("a.test", at(40)), ("b.test", at(-2))], NOW, 21)
        lines = check.render_table(rows).splitlines()
        self.assertIn("expired", lines[1])
        self.assertIn("ok", lines[2])


class RunTest(unittest.TestCase):
    def test_unreadable_input_exits_three(self):
        code = run(Path("/nonexistent/hosts.txt"), 21, lambda host: at(30), NOW, io.StringIO())
        self.assertEqual(code, 3)

    def test_json_report_carries_the_exit_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "hosts.txt"
            path.write_text("a.test\nb.test:8443\n", encoding="utf-8")
            out = io.StringIO()
            code = run(
                path,
                21,
                lambda host: at(30) if host.port == 443 else at(2),
                NOW,
                out,
                as_json=True,
            )
        payload = json.loads(out.getvalue())
        self.assertEqual(code, 1)
        self.assertEqual(payload["exit_code"], 1)
        self.assertEqual(len(payload["rows"]), 2)
