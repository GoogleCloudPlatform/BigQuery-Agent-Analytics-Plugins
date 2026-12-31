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
                expected = want if label == "RT" else re.sub(r"[\r\n]+", " ", want)
                got = fn(text)
                self.assertEqual(got, expected)
                self.assertEqual(fn(got), got, f"Not idempotent on {label}")

    def test_list_flag_repeated_flag_like_fragments_scale_linearly(self) -> None:
        builders: tuple[tuple[str, Callable[[int], str]], ...] = (
            ("unclosed_sq", lambda n: '["--token", \'--x' * n),
            ("unclosed_short_sq", lambda n: '["--token", \'-x' * n),
            ("unclosed_dq", lambda n: "[" + "'--password', \"--x, " * n),
            ("closed_sq_tail", lambda n: '["--token", \'--x' * n + "' "),
        )
        for case_name, build in builders:
            for label, fn, mod, attr in (
                ("RT", sanitize.redact_text, sanitize, "_QUOTE_EVENT_RE"),
                ("RD", lambda t: sanitize.redact_diagnostic(t, 0), sanitize, "_QUOTE_EVENT_RE"),
                ("ST", self._standalone, self._bq_only, "_DIAG_QUOTE_EVENT_RE"),
            ):
                with self.subTest(case=case_name, surface=label):
                    large = build(1600)
                    t0 = time.perf_counter()
                    out = fn(large)
                    elapsed = time.perf_counter() - t0
                    self.assertLess(
                        elapsed,
                        2.0,
                        f"{case_name}/{label} N=1600 unpatched took {elapsed:.3f}s",
                    )
                    self.assertEqual(fn(out), out)
                    counts: list[int] = []
                    for n in (200, 1600):
                        payload = build(n)
                        counter = _CountingRegex(getattr(mod, attr))
                        with mock.patch.object(mod, attr, counter):
                            fn(payload)
                        counts.append(counter.scanned_chars)
                    # 8x input size must remain linear (not ~64x quadratic).
                    self.assertLess(
                        counts[1],
                        16 * max(counts[0], 1),
                        f"{case_name}/{label} scanned_chars grew superlinearly: {counts}",
                    )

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
                "['--password', '-p' 'assw0rd1234', 'keep']",
                "['--password', '[REDACTED]' '[REDACTED]', 'keep']",
            ),
            (
                "['--password', '-x'\n'S3cr3tToken99', 'keep']",
                "['--password', '[REDACTED]'\n'[REDACTED]', 'keep']",
            ),
            (
                "['--password', '--' 'S3cr3tVal99', 'keep']",
                "['--password', '[REDACTED]' '[REDACTED]', 'keep']",
            ),
            (
                '[\'"\', "--password", "part1" "--S3cr3tVal987654", "keep"]',
                '[\'"\', "--password", "[REDACTED]" "[REDACTED]", "keep"]',
            ),
            (
                '[\'"\', "--password", "part1" "-s", "keep"]',
                '[\'"\', "--password", "[REDACTED]" "[REDACTED]", "keep"]',
            ),
            (
                '[\'"\', "--password", "-p" "-s", "keep"]',
                '[\'"\', "--password", "[REDACTED]" "[REDACTED]", "keep"]',
            ),
            (
                "['--password', '--verbose', 'keep']",
                "['--password', '--verbose', 'keep']",
            ),
            (
                "['--password', '-v', 'keep']",
                "['--password', '-v', 'keep']",
            ),
            (
                "['--password', '-p', 'keep']",
                "['--password', '-p', 'keep']",
            ),
            (
                '{"a": "[\'--password\', \'-p\'"}',
                '{"a": "[\'--password\', \'-p\'"}',
            ),
        ):
            self._assert_all_surfaces_exact(text, want)

    def test_list_flag_end_cache_clears_across_nul_segments(self) -> None:
        # Alternate quote styles across NUL segments so distinct cache keys
        # ('"', 1, 0) and ("'", 1, 0) would accumulate if end_cache were not
        # cleared when `stop` advances.
        segs = ['["--token", "--x' if i % 2 == 0 else "['--token', '--x" for i in range(12)]
        text = "\x00".join(segs)
        nul_bounds = tuple(i for i, ch in enumerate(text) if ch == "\x00")
        max_cache_size = 0
        orig = sanitize._list_string_end

        def spy(
            txt: str,
            quote_at: int,
            opened: int,
            stop: int,
            end_cache: dict[Any, Any] | None = None,
        ) -> tuple[int, bool]:
            nonlocal max_cache_size
            res = orig(txt, quote_at, opened, stop, end_cache)
            if end_cache is not None:
                max_cache_size = max(max_cache_size, len(end_cache))
            return res

        with mock.patch.object(sanitize, "_list_string_end", side_effect=spy):
            spans = sanitize._collect_list_flag_spans(text, nul_bounds)
        self.assertEqual(spans, [])
        self.assertEqual(max_cache_size, 1)

    def test_standalone_list_flag_parity_for_secret_key_bearer_private_key(self) -> None:
        # Differential parity between sanitize.is_sensitive_key and standalone
        # bigquery_rest._diag_is_sensitive_list_flag across sensitive & safe keys.
        parity_flags = (
            "secret-key",
            "secret_key",
            "secretKey",
            "aws-secret-key",
            "aws-secret-access-key",
            "awsSecretAccessKey",
            "access-key",
            "accessKey",
            "signing-key",
            "signingKey",
            "private-key",
            "private_key",
            "privateKey",
            "ssh-private-key",
            "api-key",
            "apiKey",
            "client-secret",
            "clientSecret",
            "auth-token",
            "authToken",
            "dbPassword",
            "password",
            "passwords",
            "passwd",
            "passphrase",
            "pwd",
            "token",
            "bearer",
            "auth-bearer",
            "authorization",
            "auth",
            "cookie",
            "cookies",
            "jwt",
            "credential",
            "credentials",
            "secret",
            "secrets",
            "secret2",
            "userAuthHeader",
            "myJwtValue",
            # Safe telemetry and non-secret flags must NOT be redacted.
            "max-tokens",
            "maxTokens",
            "input-tokens",
            "inputTokens",
            "output-tokens",
            "prompt-tokens",
            "completion-tokens",
            "total-tokens",
            "tokens",
            "token-count",
            "authorizer",
            "usage-metadata",
            "host",
            "verbose",
            "format",
        )
        for flag in parity_flags:
            with self.subTest(flag=flag):
                self.assertEqual(
                    self._bq_only._diag_is_sensitive_list_flag(flag),
                    sanitize.is_sensitive_key(flag),
                    f"List-flag sensitivity mismatch for --{flag}",
                )

        for text, want in (
            (
                "['--secret-key', 'S3cr3tKey1234', 'keep']",
                "['--secret-key', '[REDACTED]', 'keep']",
            ),
            (
                "['--secret_key', 'S3cr3tKey2345', 'keep']",
                "['--secret_key', '[REDACTED]', 'keep']",
            ),
            (
                "['--secretKey', 'S3cr3tKey3456', 'keep']",
                "['--secretKey', '[REDACTED]', 'keep']",
            ),
            (
                "['--aws-secret-key', 'S3cr3tKey5678', 'keep']",
                "['--aws-secret-key', '[REDACTED]', 'keep']",
            ),
            (
                "['--aws-secret-access-key', 'S3cr3tAws9012', 'keep']",
                "['--aws-secret-access-key', '[REDACTED]', 'keep']",
            ),
            (
                "['--awsSecretAccessKey', 'S3cr3tAws3456', 'keep']",
                "['--awsSecretAccessKey', '[REDACTED]', 'keep']",
            ),
            (
                "['--signing-key', 'S3cr3tSign1234', 'keep']",
                "['--signing-key', '[REDACTED]', 'keep']",
            ),
            (
                "['--access-key', 'S3cr3tAcc1234', 'keep']",
                "['--access-key', '[REDACTED]', 'keep']",
            ),
            (
                "['--apiKey', 'S3cr3tApi1234', 'keep']",
                "['--apiKey', '[REDACTED]', 'keep']",
            ),
            (
                "['--clientSecret', 'S3cr3tCli1234', 'keep']",
                "['--clientSecret', '[REDACTED]', 'keep']",
            ),
            (
                "['--dbPassword', 'S3cr3tPwd1234', 'keep']",
                "['--dbPassword', '[REDACTED]', 'keep']",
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
                "['--authorization', 'S3cr3tAuth1234', 'keep']",
                "['--authorization', '[REDACTED]', 'keep']",
            ),
            (
                "['--cookie', 'S3cr3tCook1234', 'keep']",
                "['--cookie', '[REDACTED]', 'keep']",
            ),
            (
                "['--jwt', 'S3cr3tJwt1234', 'keep']",
                "['--jwt', '[REDACTED]', 'keep']",
            ),
            (
                "['--pwd', 'S3cr3tPwd5678', 'keep']",
                "['--pwd', '[REDACTED]', 'keep']",
            ),
            (
                "['--private-key', 'S3cr3tPriv1234', 'keep']",
                "['--private-key', '[REDACTED]', 'keep']",
            ),
            (
                "['--private_key', 'S3cr3tPriv2345', 'keep']",
                "['--private_key', '[REDACTED]', 'keep']",
            ),
            (
                "['--privateKey', 'S3cr3tPriv3456', 'keep']",
                "['--privateKey', '[REDACTED]', 'keep']",
            ),
            (
                "['--ssh-private-key', 'S3cr3tPriv5678', 'keep']",
                "['--ssh-private-key', '[REDACTED]', 'keep']",
            ),
            # Safe telemetry flags stay unredacted across all 3 surfaces.
            (
                "['--max-tokens', '4096', '--maxTokens', '8192', '--input-tokens', '128', '--authorizer', 'oauth']",
                "['--max-tokens', '4096', '--maxTokens', '8192', '--input-tokens', '128', '--authorizer', 'oauth']",
            ),
            (
                "['--userAuthHeader', 'S3cr3tHdr1234', '--myJwtValue', 'S3cr3tJwt9876', 'keep']",
                "['--userAuthHeader', '[REDACTED]', '--myJwtValue', '[REDACTED]', 'keep']",
            ),
        ):
            self._assert_all_surfaces_exact(text, want)

    def test_standalone_is_flag_forwarding_preserves_pipes_and_avoids_extra_quotes(self) -> None:
        # Cross-surface parity across RT, RD, and standalone ST for all four
        # command-line flag forwarding cases plus key-text and non-flag controls.
        for text, want in (
            (
                'tool --password " & api_key="a"xy|grep KEEP',
                "tool --password [REDACTED]|grep KEEP",
            ),
            (
                "tool --password abc_token='def'xy|grep KEEP",
                "tool --password [REDACTED]|grep KEEP",
            ),
            (
                "tool --password abc_token='def'|grep KEEP",
                "tool --password [REDACTED]|grep KEEP",
            ),
            (
                "tool --password=abc_token='def'|grep KEEP",
                "tool --password=[REDACTED]|grep KEEP",
            ),
            (
                "tool --password ' & token: ':740261:'xy|grep KEEP",
                "tool --password [REDACTED]|grep KEEP",
            ),
            (
                "grep '--password=' f; mysql --password ' v'xy|grep KEEP",
                "grep '--password=[REDACTED]|grep KEEP",
            ),
            # Non-flag controls must keep env stop-char & quote semantics consistently.
            (
                'password=" & api_key="a"xy|grep KEEP',
                "password=[REDACTED] KEEP",
            ),
            (
                "password=abc_token='def'|grep KEEP",
                "password='[REDACTED]'|grep KEEP",
            ),
        ):
            self._assert_all_surfaces_exact(text, want)

    def test_standalone_quote_ends_cache_separates_flag_and_uses_4tuple_plain_key(self) -> None:
        mod = self._bq_only
        # End-to-end: non-flag and flag sharing (quote='"', depth=0, opened=0)
        # plus plain value on the same line.
        text = 'password="abc" token=abcd --password=" & api_key="a"xy|grep KEEP'
        got = self._standalone(text)
        self.assertEqual(got, 'password="abc" token=[REDACTED] --password=[REDACTED]|grep KEEP')
        self.assertEqual(self._standalone(got), got)

        # Direct _diag_secret_value check: quote_ends keys are strictly 4-tuples
        # (str, int, int, bool), plain values use ("", 0, 0, False), and
        # is_flag=False / is_flag=True entries sharing (quote, depth, opened)
        # never collide in quote_ends.
        quote_ends: dict[Any, Any] = {}
        levels = [0, 0]
        memo: dict[Any, Any] = {}
        pat = mod._DIAG_NAME_END_RE
        pos = 0
        while (m := pat.search(text, pos)) is not None:
            found = mod._diag_secret_value(text, m, quote_ends, levels, memo)
            pos = m.start() + 1 if found is None else found[0]
        self.assertIn(('"', 0, 0, False), quote_ends)
        self.assertIn(('"', 0, 0, True), quote_ends)
        self.assertIn(("", 0, 0, False), quote_ends)
        self.assertNotIn(("", 0, 0), quote_ends)
        for key in quote_ends:
            self.assertEqual(len(key), 4, f"Expected 4-tuple cache key, got {key!r}")
            self.assertIsInstance(key[3], bool)

        # Verify an already-populated is_flag=False entry covering body does NOT
        # poison an is_flag=True lookup sharing (quote, depth, opened).
        flag_text = 'tool --password=" & api_key="a"xy|grep KEEP'
        flag_match = pat.search(flag_text)
        assert flag_match is not None
        poisoned_cache: dict[Any, Any] = {('"', 0, 0, False): (0, len(flag_text), len(flag_text), None)}
        found = mod._diag_secret_value(flag_text, flag_match, poisoned_cache, [0, 0], {})
        self.assertIsNotNone(found)
        assert found is not None
        self.assertEqual(flag_text[found[0] :], "|grep KEEP")

    def test_escaped_newline_bit_math_in_no_open_sq_before(self) -> None:
        # 1 backslash (\n, \r, \r\n) and 3 backslashes (\\\n, \\\r: literal \ + newline,
        # run=3 -> run & -run == 1 < inner_unit=2, pinning bit math vs run < inner_unit).
        for esc in ("\\n", "\\r", "\\r\\n", "\\\\\\n", "\\\\\\r"):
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

        # Nested JSON string (opened=3, inner_unit=4):
        # - run=2 (\\n, \\r\\n) and run=6 (\\\\\\n, literal \ + newline: 6 & -6 == 2 < 4,
        #   pinning (run & -run) < inner_unit vs run < inner_unit) reset open single quote.
        # - run=4 (\\\\n) is literal and keeps it open.
        for case_name, inner_raw in (
            ("nested_break_lf", "echo 'oops\napi_key=',S3cr3tVal2"),
            ("nested_break_crlf", "echo 'oops\r\napi_key=',S3cr3tVal2"),
            ("nested_break_run6_lf", "echo 'oops\\\napi_key=',S3cr3tVal2"),
            ("nested_break_run6_cr", "echo 'oops\\\rapi_key=',S3cr3tVal2"),
        ):
            nested_break = json.dumps(
                {"outer": json.dumps({"c": inner_raw, "k": 1})}
            )
            for label, fn in self._surfaces():
                with self.subTest(surface=label, case=case_name):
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

        # Escaped break right at closing quote / EOF must not crash or over-redact.
        for eof_text in (
            '{"c": "echo \'oops\\n"}',
            '{"c": "echo \'oops\\r\\n"}',
            '{"c": "echo \'oops\\n',
            '{"c": "echo \'oops\\r',
        ):
            self._assert_all_surfaces_exact(eof_text, eof_text)

        # Direct pin on sanitize._no_open_sq_before for run=3 (\\\n -> 3&-3==1 < 2)
        # and nested run=6 (\\\\\\n -> 6&-6==2 < 4) where run < inner_unit fails.
        run3_text = '{"c": "echo \'oops\\\\\\napi_key=\',S3cr3tVal1", "k": 1}'
        self.assertTrue(
            sanitize._no_open_sq_before(run3_text, run3_text.rindex("'"), 1, {})
        )
        run6_text = json.dumps(
            {"outer": json.dumps({"c": "echo 'oops\\\napi_key=',S3cr3tVal2", "k": 1})}
        )
        self.assertTrue(
            sanitize._no_open_sq_before(run6_text, run6_text.rindex("'"), 3, {})
        )

    def test_escaped_newline_resets_unquoted_dq_open_at_outer_and_inner_scans(self) -> None:
        # Outer loop: stray \" before \n, \r, \r\n, and \\\n (run=3 -> 3 & -3 == 1 < 2)
        # must not flip parity of inner JSON string.
        for brk in ("\n", "\r", "\r\n", "\\\n", "\\\r"):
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

        # Inner single-quote loop: unclosed ' before \n, \r, \r\n, and \\\n (run=3)
        # must break at escaped line break rather than pairing with ' inside the next
        # line's JSON string and hiding the inner JSON opening quote.
        for brk in ("\n", "\r", "\r\n", "\\\n", "\\\r"):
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

        # Nested depth-2 (run=6: \\\\\\n) in outer and inner _unquoted_dq_open_at loops.
        for kind, prefix in (("nested_outer_dq", 'echo "oops\\\n'), ("nested_inner_sq", "echo 'oops\\\n")):
            nested = json.dumps(
                {
                    "wrap": json.dumps(
                        {
                            "cmd": (
                                prefix
                                + '{"a": "[\'--password\', \'S3cr3tVal2", "host": "db2.prod"}'
                            ),
                            "outer": 1,
                        }
                    )
                }
            )
            for label, fn in self._surfaces():
                with self.subTest(surface=label, kind=kind):
                    got = fn(nested)
                    self.assertNotIn("S3cr3tVal2", got)
                    self.assertIn("db2.prod", got)
                    self.assertEqual(fn(got), got)

    def test_list_string_end_cache_exclusive_upper_bound(self) -> None:
        cases = (
            (
                '["--password", "--x, [\'--secret\', "]MY_SECRET"]"]',
                "MY_SECRET",
            ),
            (
                '["--token", \'--x["--password", \' S3cr3t999\']',
                "S3cr3t999",
            ),
        )
        for text, secret in cases:
            for label, fn in self._surfaces():
                with self.subTest(surface=label, text=text):
                    got = fn(text)
                    self.assertNotIn(secret, got)
                    self.assertEqual(fn(got), got)

    def test_escaped_newline_literal_backslash_n_does_not_reset_scan(self) -> None:
        for prefix in ("echo 'hello\\n' ", 'echo "hello\\n" '):
            text = json.dumps(
                {
                    "cmd": (
                        prefix
                        + '{"a": "[\'--password\', \'S3cr3tVal1", "host": "db1"}'
                    ),
                    "outer": 1,
                }
            )
            for label, fn in self._surfaces():
                with self.subTest(surface=label, prefix=prefix):
                    got = fn(text)
                    self.assertNotIn("S3cr3tVal1", got)
                    self.assertIn('\\"host\\": \\"db1\\"', got)
                    self.assertIn('"outer": 1', got)
                    self.assertEqual(fn(got), got)

    def test_standalone_diag_value_end_preserves_flag_pipe_operator(self) -> None:
        text = "tool --password abc_token=' & api_key='a'xy|grep KEEP"
        for label, fn in self._surfaces():
            with self.subTest(surface=label):
                got = fn(text)
                self.assertNotIn("abc_token", got)
                self.assertIn("|grep KEEP", got)
                self.assertEqual(fn(got), got)


if __name__ == "__main__":
    unittest.main()
