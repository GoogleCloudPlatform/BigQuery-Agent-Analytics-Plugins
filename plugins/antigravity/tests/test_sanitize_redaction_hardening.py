# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Targeted hardening tests for list-flag scaling, escaped line breaks, and standalone parity."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import importlib.util
import json
from pathlib import Path
import re
import shutil
import tempfile
import time
from typing import Any, Callable
import unittest
from unittest import mock

_TESTS_DIR = Path(__file__).resolve().parent
_SCRIPTS_DIR = _TESTS_DIR.parent / "scripts"
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import sanitize  # noqa: E402


class _CountingRegex:
    """Wraps a compiled regex to count scanned characters in linear-time checks."""

    def __init__(self, pattern: re.Pattern[str]) -> None:
        self._pattern = pattern
        self.scanned_chars = 0

    def search(self, text: str, pos: int = 0, endpos: int | None = None) -> re.Match[str] | None:
        limit = len(text) if endpos is None else min(endpos, len(text))
        match = self._pattern.search(text, pos, limit)
        stop = limit if match is None else match.end()
        self.scanned_chars += max(0, stop - pos)
        return match

    def __getattr__(self, name: str) -> Any:
        return getattr(self._pattern, name)


class TestSanitizeRedactionHardening(unittest.TestCase):
    """Verifies list-flag linear time, escaped-break bit math, and true standalone parity."""

    @classmethod
    def setUpClass(cls) -> None:
        # Load bigquery_rest.py from an isolated temporary directory that does
        # not contain sanitize.py so lazy _import_sibling("sanitize") stays None.
        cls._iso_tmp = tempfile.TemporaryDirectory(prefix="bq_standalone_hardening_")
        iso_dir = Path(cls._iso_tmp.name)
        shutil.copy2(_SCRIPTS_DIR / "bigquery_rest.py", iso_dir / "bigquery_rest.py")
        cls._iso_mod_name = "_bq_standalone_redaction_hardening"
        spec = importlib.util.spec_from_file_location(
            cls._iso_mod_name, iso_dir / "bigquery_rest.py"
        )
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        saved_san = sys.modules.pop("sanitize", None)
        saved_path = list(sys.path)
        sys.path = [p for p in sys.path if Path(p).resolve() != _SCRIPTS_DIR.resolve()]
        sys.modules[cls._iso_mod_name] = mod
        try:
            spec.loader.exec_module(mod)
            if mod._import_sibling("sanitize") is not None:
                raise AssertionError("Standalone bigquery_rest unexpectedly loaded sanitize")
        finally:
            sys.path = saved_path
            if saved_san is not None:
                sys.modules["sanitize"] = saved_san
        cls._bq_only = mod

    @classmethod
    def tearDownClass(cls) -> None:
        sys.modules.pop(cls._iso_mod_name, None)
        cls._iso_tmp.cleanup()

    def _standalone(self, text: str) -> str:
        saved_san = sys.modules.pop("sanitize", None)
        saved_path = list(sys.path)
        sys.path = [p for p in sys.path if Path(p).resolve() != _SCRIPTS_DIR.resolve()]
        try:
            self.assertIsNone(self._bq_only._import_sibling("sanitize"))
            return self._bq_only.redact_diagnostic(text, 0)
        finally:
            sys.path = saved_path
            if saved_san is not None:
                sys.modules["sanitize"] = saved_san

    def _surfaces(self) -> tuple[tuple[str, Callable[[str], str]], ...]:
        return (
            ("RT", sanitize.redact_text),
            ("RD", lambda text: sanitize.redact_diagnostic(text, 0)),
            ("ST", self._standalone),
        )

    def _assert_all_surfaces_exact(self, text: str, want: str) -> None:
        for label, fn in self._surfaces():
            with self.subTest(surface=label, text=text):
                got = fn(text)
                self.assertEqual(got, want)
                self.assertEqual(fn(got), got, f"Not idempotent on {label}")

    def test_list_flag_repeated_flag_like_fragments_scale_linearly(self) -> None:
        builders: tuple[tuple[str, Callable[[int], str]], ...] = (
            ("unclosed_sq", lambda n: '["--token", \'--x' * n),
            ("unclosed_dq", lambda n: "[" + "'--password', \"--x, " * n),
            ("closed_sq_tail", lambda n: '["--token", \'--x' * n + "' "),
        )
        for case_name, build in builders:
            big = build(1600)
            for label, fn, mod, attr in (
                ("RT", sanitize.redact_text, sanitize, "_QUOTE_EVENT_RE"),
                ("RD", lambda t: sanitize.redact_diagnostic(t, 0), sanitize, "_QUOTE_EVENT_RE"),
                ("ST", self._standalone, self._bq_only, "_DIAG_QUOTE_EVENT_RE"),
            ):
                with self.subTest(case=case_name, surface=label):
                    counts: list[int] = []
                    for n in (200, 1600):
                        payload = build(n)
                        counter = _CountingRegex(getattr(mod, attr))
                        t0 = time.perf_counter()
                        with mock.patch.object(mod, attr, counter):
                            out = fn(payload)
                        elapsed = time.perf_counter() - t0
                        counts.append(counter.scanned_chars)
                        if n == 1600:
                            self.assertLess(
                                elapsed,
                                0.5,
                                f"{case_name}/{label} N=1600 took {elapsed:.3f}s",
                            )
                            self.assertEqual(fn(out), out)
                    # 8x input size must remain linear (not ~64x quadratic).
                    self.assertLess(
                        counts[1],
                        16 * max(counts[0], 1),
                        f"{case_name}/{label} scanned_chars grew superlinearly: {counts}",
                    )
            self.assertTrue(big)

    def test_list_flag_consecutive_and_nested_flags_remain_redacted(self) -> None:
        for text, want in (
            (
                "['--password', '--token', 'S3cr3tTok1', '--host', 'db1']",
                "['--password', '--token', '[REDACTED]', '--host', 'db1']",
            ),
            (
                '["--token", \'--x\', "--password", "S3cr3tTok2", "--host", "db1"]',
                '["--token", \'--x\', "--password", "[REDACTED]", "--host", "db1"]',
            ),
            (
                '["--token", \'--x [" --password", "S3cr3tTok3"]\']',
                '["--token", \'--x [" --password", "S3cr3tTok3"]\']',
            ),
            (
                '["--token", \'--x ["--password", "S3cr3tTok4"]\']',
                '["--token", \'--x ["--password", "[REDACTED]"]\']',
            ),
        ):
            self._assert_all_surfaces_exact(text, want)

    def test_list_flag_continuation_chunks_starting_with_dashes_are_redacted(self) -> None:
        for text, want in (
            (
                "['--password', 'part1' '--S3cr3tVal987654', 'keep']",
                "['--password', '[REDACTED]' '[REDACTED]', 'keep']",
            ),
            (
                "['--password', 'part1' '-s', 'keep']",
                "['--password', '[REDACTED]' '[REDACTED]', 'keep']",
            ),
            (
                "['--password', '--verbose', 'keep']",
                "['--password', '--verbose', 'keep']",
            ),
            (
                "['--password', '-v', 'keep']",
                "['--password', '-v', 'keep']",
            ),
        ):
            self._assert_all_surfaces_exact(text, want)

    def test_standalone_list_flag_parity_for_secret_key_bearer_private_key(self) -> None:
        for text, want in (
            (
                "['--secret-key', 'S3cr3tKey1234', 'keep']",
                "['--secret-key', '[REDACTED]', 'keep']",
            ),
            (
                "['--aws-secret-key', 'S3cr3tKey5678', 'keep']",
                "['--aws-secret-key', '[REDACTED]', 'keep']",
            ),
            (
                "['--bearer', 'S3cr3tBear1234', 'keep']",
                "['--bearer', '[REDACTED]', 'keep']",
            ),
            (
                "['--auth-bearer', 'S3cr3tBear5678', 'keep']",
                "['--auth-bearer', '[REDACTED]', 'keep']",
            ),
            (
                "['--private-key', 'S3cr3tPriv1234', 'keep']",
                "['--private-key', '[REDACTED]', 'keep']",
            ),
            (
                "['--ssh-private-key', 'S3cr3tPriv5678', 'keep']",
                "['--ssh-private-key', '[REDACTED]', 'keep']",
            ),
        ):
            self._assert_all_surfaces_exact(text, want)

    def test_standalone_is_flag_forwarding_preserves_pipes_and_avoids_extra_quotes(self) -> None:
        cases = (
            # _diag_end_of_joined_parts -> _diag_value_end(..., is_flag=is_flag)
            (
                'tool --password " & api_key="a"xy|grep KEEP',
                "tool --password [REDACTED]|grep KEEP",
            ),
            # _diag_secret_value -> _diag_value_end(..., is_flag=is_flag)
            (
                "tool --password abc_token='def'xy|grep KEEP",
                "tool --password [REDACTED]|grep KEEP",
            ),
            # _diag_secret_value -> _diag_marker_before(text, end, is_flag)
            (
                "tool --password abc_token='def'|grep KEEP",
                "tool --password [REDACTED]|grep KEEP",
            ),
            # _diag_end_after_last_key -> _diag_value_end(..., is_flag=is_flag)
            (
                "tool --password ' & token: ':740261:'xy|grep KEEP",
                "tool --password [REDACTED]|grep KEEP",
            ),
        )
        for text, want in cases:
            with self.subTest(text=text):
                got = self._standalone(text)
                self.assertEqual(got, want)
                self.assertEqual(self._standalone(got), got)

    def test_escaped_newline_bit_math_in_no_open_sq_before(self) -> None:
        # 1 backslash before n/r inside JSON string is an escaped line break:
        # resets prior unclosed single quote so api_key value is redacted.
        for esc in ("\\n", "\\r"):
            text = '{"c": "echo \'oops' + esc + "api_key=',S3cr3tVal1\", \"k\": 1}"
            for label, fn in self._surfaces():
                with self.subTest(surface=label, esc=esc):
                    got = fn(text)
                    self.assertNotIn("S3cr3tVal1", got)
                    self.assertIn('"k": 1', got)
                    self.assertEqual(fn(got), got)

        # 2 backslashes before n/r inside JSON string is a literal backslash + n/r:
        # must NOT reset open single quote, so closing quote ends value and host=db1 stays.
        for esc in ("\\\\n", "\\\\r"):
            text = '{"c": "password=\'foo' + esc + 'token=\' host=db1", "k": 1}'
            for label, fn in self._surfaces():
                with self.subTest(surface=label, esc=esc):
                    got = fn(text)
                    self.assertNotIn("foo", got)
                    self.assertIn("host=db1", got)
                    self.assertIn('"k": 1', got)
                    self.assertEqual(fn(got), got)

        # Nested JSON string (opened=3, inner_unit=4): 2 backslashes (\\n) resets
        # open single quote, while 4 backslashes (\\\\n) is literal and keeps it open.
        nested_break = json.dumps(
            {"outer": json.dumps({"c": "echo 'oops\napi_key=',S3cr3tVal2", "k": 1})}
        )
        for label, fn in self._surfaces():
            with self.subTest(surface=label, case="nested_break"):
                got = fn(nested_break)
                self.assertNotIn("S3cr3tVal2", got)
                self.assertEqual(fn(got), got)

        nested_literal = json.dumps(
            {"outer": json.dumps({"c": "password='foo\\ntoken=' host=db2", "k": 1})}
        )
        for label, fn in self._surfaces():
            with self.subTest(surface=label, case="nested_literal"):
                got = fn(nested_literal)
                self.assertNotIn("foo", got)
                self.assertIn("host=db2", got)
                self.assertEqual(fn(got), got)

    def test_escaped_newline_resets_unquoted_dq_open_at_outer_and_inner_scans(self) -> None:
        # Outer loop: stray \" before \n/\r must not flip parity of inner JSON string.
        for brk in ("\n", "\r"):
            text = json.dumps(
                {
                    "cmd": (
                        f'echo "oops{brk}'
                        '{"a": "[\'--password\', \'S3cr3tVal1", "host": "db1.prod"}'
                    ),
                    "outer": 1,
                }
            )
            for label, fn in self._surfaces():
                with self.subTest(surface=label, kind="outer_dq", brk=repr(brk)):
                    got = fn(text)
                    self.assertNotIn("S3cr3tVal1", got)
                    self.assertIn("db1.prod", got)
                    self.assertIn('"outer": 1', got)
                    self.assertEqual(fn(got), got)

        # Inner single-quote loop: unclosed ' before \n/\r must break at escaped line
        # break rather than pairing with ' inside the next line's JSON string and hiding
        # the inner JSON opening quote.
        for brk in ("\n", "\r"):
            text = json.dumps(
                {
                    "cmd": (
                        f"echo 'oops{brk}"
                        '{"a": "[\'--password\', \'S3cr3tVal1", "host": "db1.prod"}'
                    ),
                    "outer": 1,
                }
            )
            for label, fn in self._surfaces():
                with self.subTest(surface=label, kind="inner_sq", brk=repr(brk)):
                    got = fn(text)
                    self.assertNotIn("S3cr3tVal1", got)
                    self.assertIn("db1.prod", got)
                    self.assertIn('"outer": 1', got)
                    self.assertEqual(fn(got), got)


if __name__ == "__main__":
    unittest.main()
