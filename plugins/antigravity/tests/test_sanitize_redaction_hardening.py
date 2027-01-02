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

import ast
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
from typing import Any, Callable
import unittest
from unittest import mock

_TESTS_DIR = Path(__file__).resolve().parent
_SCRIPTS_DIR = _TESTS_DIR.parent / "scripts"
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import bigquery_rest  # noqa: E402
import sanitize  # noqa: E402


class _CountingRegex:
    """Wraps a compiled regex to count scanned characters in linear-time checks."""

    def __init__(self, pattern: re.Pattern[str]) -> None:
        self._pattern = pattern
        self.scanned_chars = 0
        self.calls = 0

    def search(self, text: str, pos: int = 0, endpos: int | None = None) -> re.Match[str] | None:
        self.calls += 1
        limit = len(text) if endpos is None else min(endpos, len(text))
        match = self._pattern.search(text, pos, limit)
        stop = limit if match is None else match.end()
        self.scanned_chars += max(0, stop - pos)
        return match

    def match(self, text: str, pos: int = 0, endpos: int | None = None) -> re.Match[str] | None:
        self.calls += 1
        limit = len(text) if endpos is None else min(endpos, len(text))
        matched = self._pattern.match(text, pos, limit)
        if matched is not None:
            self.scanned_chars += max(0, matched.end() - pos)
        else:
            # Count linear prefix scanned even when an anchored match fails
            # (for example, trailing whitespace before a non-matching token).
            idx = pos
            while idx < limit and text[idx] in " \t\r\n":
                idx += 1
            self.scanned_chars += max(1, idx - pos)
        return matched

    def __getattr__(self, name: str) -> Any:
        return getattr(self._pattern, name)


class _CountingSliceStr(str):
    """Counts the characters that slices of the text copy."""

    copied = 0

    def __getitem__(self, key: Any) -> Any:
        out = super().__getitem__(key)
        if isinstance(key, slice):
            self.copied += len(out)
        return out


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

    def _assert_list_values_masked(
        self,
        payload: str,
        secrets: tuple[str, ...],
        keeps: tuple[str, ...] = (),
        *,
        quoted_json_key: bool = False,
    ) -> None:
        """Checks masking, idempotency, JSON fields, and span parity on all surfaces.

        `quoted_json_key` tells that a secret is the value of a `"key": "value"` pair.
        The standalone pass does not mask those (issue 321), so only the rest is checked
        there.
        """
        self.assertEqual(
            [(s, e) for s, e, *_ in sanitize._collect_list_flag_spans(payload, ())],
            bigquery_rest._diag_list_flag_values(payload),
        )
        surfaces = self._surfaces() + (
            ("SV", lambda text: sanitize.sanitize_value({"cmd": text})["cmd"]),
        )
        for label, fn in surfaces:
            with self.subTest(surface=label, payload=payload):
                got = fn(payload)
                if not (quoted_json_key and label == "ST"):
                    for secret in secrets:
                        self.assertNotIn(secret, got)
                for keep in keeps:
                    self.assertIn(keep, got)
                if payload.startswith("{"):
                    self.assertEqual(list(json.loads(got)), list(json.loads(payload)))
                self.assertEqual(fn(got), got, "Pass 2 changed the output of pass 1")

    @staticmethod
    def _sanitize_spans(text: str) -> list[tuple[int, int]]:
        return [(s, e) for s, e, *_ in sanitize._collect_list_flag_spans(text, ())]

    @staticmethod
    def _count_calls(scan: Callable[[str], Any], text: str) -> int:
        """Returns how many Python functions `scan(text)` calls."""
        calls = 0

        def _profile(frame: Any, event: str, arg: Any) -> None:
            nonlocal calls
            calls += event == "call"

        saved = sys.getprofile()
        sys.setprofile(_profile)
        try:
            scan(text)
        finally:
            sys.setprofile(saved)
        return calls

    def _json_depths(self, payload: str) -> tuple[str, ...]:
        """Returns `payload` as it is, and inside one and two levels of JSON."""
        once = json.dumps({"cmd": payload, "safe": "KeepSafe88"})
        return payload, once, json.dumps({"outer": once})

    def test_list_flag_repeated_flag_like_fragments_scale_linearly(self) -> None:
        builders: tuple[tuple[str, Callable[[int], str]], ...] = (
            ("unclosed_sq", lambda n: '["--token", \'--x' * n),
            ("unclosed_short_sq", lambda n: '["--token", \'-x' * n),
            ("unclosed_dq", lambda n: "[" + "'--password', \"--x, " * n),
            ("closed_sq_tail", lambda n: '["--token", \'--x' * n + "' "),
            ("closed_sq_space_tail", lambda n: '["--token", \'--x' * n + "'" + " " * (20 * n)),
            ("unclosed_sq_nl_space_tail", lambda n: '["--token", \'--x' * n + "\n" + " " * (20 * n)),
            (
                "closed_sq_json_space_tail",
                lambda n: '["--token", \'--x' * n + "'" + '"' + " " * (20 * n) + "}",
            ),
        )
        for case_name, build in builders:
            for label, fn, mod, attrs in (
                (
                    "RT",
                    sanitize.redact_text,
                    sanitize,
                    ("_QUOTE_EVENT_RE", "_LINE_GAP_RE", "_JSON_STRING_END_RE"),
                ),
                (
                    "RD",
                    lambda t: sanitize.redact_diagnostic(t, 0),
                    sanitize,
                    ("_QUOTE_EVENT_RE", "_LINE_GAP_RE", "_JSON_STRING_END_RE"),
                ),
                (
                    "ST",
                    self._standalone,
                    self._bq_only,
                    ("_DIAG_QUOTE_EVENT_RE", "_DIAG_LINE_GAP_RE", "_DIAG_JSON_STRING_END_RE"),
                ),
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
                    totals: list[int] = []
                    per_attr: dict[str, list[int]] = {a: [] for a in attrs}
                    per_calls: dict[str, list[int]] = {a: [] for a in attrs}
                    for n in (200, 1600):
                        payload = build(n)
                        counters = {a: _CountingRegex(getattr(mod, a)) for a in attrs}
                        with mock.patch.multiple(mod, **counters):
                            fn(payload)
                        totals.append(sum(c.scanned_chars for c in counters.values()))
                        for a in attrs:
                            per_attr[a].append(counters[a].scanned_chars)
                            per_calls[a].append(counters[a].calls)
                    # 8x input size must remain linear (not ~64x quadratic).
                    self.assertLess(
                        totals[1],
                        16 * max(totals[0], 1),
                        f"{case_name}/{label} total scanned_chars grew superlinearly: {totals} ({per_attr})",
                    )
                    for a, counts in per_attr.items():
                        if counts[0] > 0:
                            self.assertLess(
                                counts[1],
                                16 * counts[0],
                                f"{case_name}/{label}/{a} scanned_chars grew superlinearly: {counts}",
                            )
                    # Guard memo hit behavior and unclosed short-circuit on repeated
                    # tail positions: gap and JSON-end match calls stay O(1) at N=1600.
                    gap_attr, json_end_attr = attrs[1], attrs[2]
                    if case_name in (
                        "unclosed_sq",
                        "unclosed_short_sq",
                        "unclosed_dq",
                        "unclosed_sq_nl_space_tail",
                    ):
                        self.assertEqual(
                            per_calls[gap_attr][1],
                            0,
                            f"{case_name}/{label} unclosed fragments must skip {gap_attr}",
                        )
                    else:
                        self.assertLessEqual(
                            per_calls[gap_attr][1],
                            4,
                            f"{case_name}/{label} {gap_attr} calls not memoized: {per_calls[gap_attr]}",
                        )
                        self.assertLessEqual(
                            per_calls[json_end_attr][1],
                            4,
                            f"{case_name}/{label} {json_end_attr} calls not memoized: {per_calls[json_end_attr]}",
                        )

            # A flag without a continuation is not copied for each candidate in it.
            for module, scan in (
                ("sanitize", self._sanitize_spans),
                ("bigquery_rest", bigquery_rest._diag_list_flag_values),
            ):
                with self.subTest(case=case_name, copied=module):
                    text = _CountingSliceStr(build(1600))
                    scan(text)
                    self.assertLessEqual(text.copied, 2 * len(text))

        # Adjacent empty double-quoted strings after a list flag must also scale
        # linearly across raw, JSON-escaped, and stray-open shapes without rescanning.
        empty_builders: tuple[tuple[str, Callable[[int], str]], ...] = (
            ("adjacent_empty_dq", lambda n: '["--password", ' + '""' * n + "]"),
            (
                "adjacent_empty_dq_json",
                lambda n: json.dumps('["--password", ' + '""' * n + "]"),
            ),
            (
                "adjacent_empty_dq_stray_open",
                lambda n: '5" ["--password", ' + '""' * n + "]",
            ),
        )
        for case_name, build in empty_builders:
            for label, fn, mod, empty_attr, event_attr in (
                (
                    "RT",
                    sanitize.redact_text,
                    sanitize,
                    "_EMPTY_STRINGS_RE",
                    "_QUOTE_EVENT_RE",
                ),
                (
                    "RD",
                    lambda t: sanitize.redact_diagnostic(t, 0),
                    sanitize,
                    "_EMPTY_STRINGS_RE",
                    "_QUOTE_EVENT_RE",
                ),
                (
                    "ST",
                    self._standalone,
                    self._bq_only,
                    "_DIAG_EMPTY_STRINGS_RE",
                    "_DIAG_QUOTE_EVENT_RE",
                ),
            ):
                with self.subTest(case=case_name, surface=label):
                    large = build(1600)
                    t0 = time.perf_counter()
                    out = fn(large)
                    elapsed = time.perf_counter() - t0
                    self.assertLess(
                        elapsed,
                        2.0,
                        f"{case_name}/{label} N=1600 took {elapsed:.3f}s",
                    )
                    self.assertEqual(fn(out), out)
                    totals = []
                    empty_scanned = []
                    empty_calls = []
                    event_scanned = []
                    for n in (200, 1600):
                        payload = build(n)
                        wrapped_empty = {
                            u: _CountingRegex(p)
                            for u, p in getattr(mod, empty_attr).items()
                        }
                        event_counter = _CountingRegex(getattr(mod, event_attr))
                        with mock.patch.multiple(
                            mod,
                            **{
                                empty_attr: wrapped_empty,
                                event_attr: event_counter,
                            },
                        ):
                            fn(payload)
                        e_scan = sum(
                            c.scanned_chars for c in wrapped_empty.values()
                        )
                        e_calls = sum(c.calls for c in wrapped_empty.values())
                        empty_scanned.append(e_scan)
                        empty_calls.append(e_calls)
                        event_scanned.append(event_counter.scanned_chars)
                        totals.append(e_scan + event_counter.scanned_chars)
                    self.assertGreater(
                        empty_scanned[0],
                        0,
                        f"{case_name}/{label} {empty_attr} scanned 0 chars",
                    )
                    self.assertGreater(
                        empty_calls[0],
                        0,
                        f"{case_name}/{label} {empty_attr} recorded 0 calls",
                    )
                    self.assertLess(
                        empty_scanned[1],
                        16 * empty_scanned[0],
                        f"{case_name}/{label} {empty_attr} grew superlinearly: "
                        f"scanned={empty_scanned} calls={empty_calls}",
                    )
                    self.assertLess(
                        totals[1],
                        16 * max(totals[0], 1),
                        f"{case_name}/{label} scanned_chars grew superlinearly: "
                        f"{totals} (empty={empty_scanned}, event={event_scanned})",
                    )

    def test_embedded_assign_quote_cursor_scales_linearly(self) -> None:
        # Repeated embedded quoted assignments must advance quote_cursor
        # monotonically rather than rescanning from val_start on every match.
        build = lambda n: ' --password a="token=" ) ' * n
        for label, fn in (
            ("RT", sanitize.redact_text),
            ("RD", lambda t: sanitize.redact_diagnostic(t, 0)),
        ):
            with self.subTest(surface=label):
                large = build(800)
                t0 = time.perf_counter()
                out = fn(large)
                elapsed = time.perf_counter() - t0
                self.assertLess(
                    elapsed,
                    2.0,
                    f"embedded_assign/{label} N=800 took {elapsed:.3f}s",
                )
                self.assertEqual(fn(out), out)
                counts: list[int] = []
                for n in (200, 800):
                    counter = _CountingRegex(sanitize._DQ_OR_LINE_BREAK_RE)
                    with mock.patch.object(sanitize, "_DQ_OR_LINE_BREAK_RE", counter):
                        fn(build(n))
                    counts.append(counter.scanned_chars)
                # 4x input size must remain linear (not ~16x quadratic).
                self.assertLess(
                    counts[1],
                    8 * max(counts[0], 1),
                    f"embedded_assign/{label} scanned_chars grew superlinearly: {counts}",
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
            # Stray unquoted double quote before a double-quoted list must not
            # masquerade as an enclosing JSON string and suppress continuations.
            (
                '5" ["--password", "-p" "-s", "keep"]',
                '5" ["--password", "[REDACTED]" "[REDACTED]", "keep"]',
            ),
            (
                '5" ["--password", "-p" "!S3cr3tVal99", "keep"]',
                '5" ["--password", "[REDACTED]" "[REDACTED]", "keep"]',
            ),
            (
                '5" ["--password", "part1" "--S3cr3tVal987654", "keep"]',
                '5" ["--password", "[REDACTED]" "[REDACTED]", "keep"]',
            ),
            # Valid JSON carrying a stray escaped quote before a double-quoted list
            # must still redact closed continuation chunks without corrupting JSON.
            (
                '{"cmd": "5\\" [\\"--password\\", \\"-p\\" \\"--S3cr3tVal987654\\", \\"keep\\"]", "k": 1}',
                '{"cmd": "5\\" [\\"--password\\", \\"[REDACTED]\\" \\"[REDACTED]\\", \\"keep\\"]", "k": 1}',
            ),
            (
                '{"cmd": "5\\" [\\"--password\\", \\"-p\\" \\"!K8vR3mQ9xW\\", \\"keep\\"]", "k": 1}',
                '{"cmd": "5\\" [\\"--password\\", \\"[REDACTED]\\" \\"[REDACTED]\\", \\"keep\\"]", "k": 1}',
            ),
            # Unclosed trailing quote closing an outer call/string must NOT be
            # over-redacted as a continuation chunk.
            (
                'run("["--password", "-p"", arg)',
                'run("["--password", "-p"", arg)',
            ),
            (
                'run("[\'--password\', \'-p\'", arg, "other")',
                'run("[\'--password\', \'-p\'", arg, "other")',
            ),
            (
                '{"cmd": "run(\\"[\\"--password\\", \\"-p\\"\\", arg)", "k": 1}',
                '{"cmd": "run(\\"[\\"--password\\", \\"-p\\"\\", arg)", "k": 1}',
            ),
            # Continuation chunks starting with comma + digit must be redacted
            # for both double-quoted and single-quoted flag lists, while valid
            # enclosing JSON strings followed by JSON numbers stay untouched.
            (
                '["--password", "-p" ",1S3cr3t", "keep"]',
                '["--password", "[REDACTED]" "[REDACTED]", "keep"]',
            ),
            (
                '["--password", "part1" ",1S3cr3t", "keep"]',
                '["--password", "[REDACTED]" "[REDACTED]", "keep"]',
            ),
            # Trailing quote immediately followed by JSON punctuation must NOT
            # be misclassified as a continuation chunk.
            (
                '["--password", "-p"", 123]',
                '["--password", "-p"", 123]',
            ),
            (
                '["--password", "-p"", "keep"]',
                '["--password", "-p"", "keep"]',
            ),
            (
                "['--password', '-p' \",1S3cr3t\", 'keep']",
                "['--password', '[REDACTED]' \"[REDACTED]\", 'keep']",
            ),
            (
                "['--password', '-p' \",123\", 'keep']",
                "['--password', '[REDACTED]' \"[REDACTED]\", 'keep']",
            ),
            (
                '{"a": ["[\'--password\', \'-p\'", 123]}',
                '{"a": ["[\'--password\', \'-p\'", 123]}',
            ),
            (
                '{"a": ["[\'--password\', \'-p\'", -1.5e+2]}',
                '{"a": ["[\'--password\', \'-p\'", -1.5e+2]}',
            ),
            (
                '{"a": ["[\'--password\', \'-p\'", 123], "b": 1}',
                '{"a": ["[\'--password\', \'-p\'", 123], "b": 1}',
            ),
        ):
            if text.startswith('{"a": ['):
                json.loads(text)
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
            # Mixed-case forms that camelCase splitting breaks apart must stay
            # sensitive via the case-folded fallback.
            "passPhrase",
            "APIkey",
            "PassWord",
            "myPassPhrase",
            "myAPIkey",
            # Substring-only sensitive flag names (_DIAG_SENSITIVE_SUBSTRINGS).
            "private-key-file",
            "api-key-id",
            "passwordhash",
            # Safe telemetry and non-secret flags must NOT be redacted.
            "max-tokens",
            "maxTokens",
            "MAXtokens",
            "max-TOkens",
            "max_TOkens",
            "TOkens",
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

        # Names longer than 128 chars must evaluate cleanly without entering the
        # bounded sensitive-key caches in both sanitize.py and standalone bigquery_rest.py.
        diag_cache = self._bq_only._DIAG_SENSITIVE_LIST_FLAG_CACHE
        san_cache = sanitize._SENSITIVE_KEY_CACHE
        long_flag = "x" * 120 + "_password"
        exact_128_flag = "x" * 119 + "_password"
        self.assertGreater(len(long_flag), 128)
        self.assertEqual(len(exact_128_flag), 128)
        for cache, fn in (
            (diag_cache, self._bq_only._diag_is_sensitive_list_flag),
            (san_cache, sanitize.is_sensitive_key),
        ):
            cache.pop(long_flag, None)
            cache.pop(exact_128_flag, None)
            try:
                self.assertTrue(fn(long_flag))
                self.assertNotIn(long_flag, cache)
                self.assertTrue(fn(exact_128_flag))
                self.assertIn(exact_128_flag, cache)
            finally:
                cache.pop(exact_128_flag, None)

        # Mixed-case safe telemetry flags where camelCase splits away from the
        # canonical safe name must stay unredacted via plain_norm lookup.
        for safe_flag in ("max-TOkens", "max_TOkens", "TOkens"):
            with self.subTest(safe_flag=safe_flag):
                self.assertFalse(sanitize.is_sensitive_key(safe_flag))
                self.assertFalse(self._bq_only._diag_is_sensitive_list_flag(safe_flag))
                self._assert_all_surfaces_exact(
                    f'["helper", "--{safe_flag}", "4096"]',
                    f'["helper", "--{safe_flag}", "4096"]',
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
            # Mixed-case flags (--passPhrase, --APIkey, --PassWord) must redact
            # across all surfaces while safe mixed-case telemetry stays intact.
            (
                '["helper", "--passPhrase", "exampleValue123"]',
                '["helper", "--passPhrase", "[REDACTED]"]',
            ),
            (
                '["helper", "--APIkey", "exampleValue123"]',
                '["helper", "--APIkey", "[REDACTED]"]',
            ),
            (
                "['helper', '--passPhrase', 'exampleValue123']",
                "['helper', '--passPhrase', '[REDACTED]']",
            ),
            (
                "['helper', '--APIkey', 'exampleValue123']",
                "['helper', '--APIkey', '[REDACTED]']",
            ),
            (
                '["helper", "--PassWord", "exampleValue123"]',
                '["helper", "--PassWord", "[REDACTED]"]',
            ),
            (
                '["helper", "--MAXtokens", "4096"]',
                '["helper", "--MAXtokens", "4096"]',
            ),
            # Mixed-case safe telemetry whose CamelCase split contains `token`
            # (`max_token_s`, `token_s`) must stay safe via plain_norm check.
            (
                '["helper", "--max-TokenS", "4096", "--max_TokenS", "8192", "--TokenS", "512"]',
                '["helper", "--max-TokenS", "4096", "--max_TokenS", "8192", "--TokenS", "512"]',
            ),
            # Substring-only sensitive list flags.
            (
                "['--private-key-file', 'S3cr3tVal999', 'keep']",
                "['--private-key-file', '[REDACTED]', 'keep']",
            ),
            (
                "['--api-key-id', 'S3cr3tVal999', 'keep']",
                "['--api-key-id', '[REDACTED]', 'keep']",
            ),
            (
                "['--passwordhash', 'S3cr3tVal999', 'keep']",
                "['--passwordhash', '[REDACTED]', 'keep']",
            ),
        ):
            self._assert_all_surfaces_exact(text, want)

    def test_standalone_sensitive_key_tables_match_sanitize(self) -> None:
        self.assertEqual(
            self._bq_only._DIAG_SAFE_TELEMETRY_KEYS, sanitize.SAFE_TELEMETRY_KEYS
        )
        self.assertEqual(
            self._bq_only._DIAG_SENSITIVE_WORDS, sanitize._SENSITIVE_WORDS
        )
        self.assertEqual(
            self._bq_only._DIAG_SENSITIVE_ENDINGS, sanitize._SENSITIVE_ENDINGS
        )
        self.assertEqual(
            self._bq_only._DIAG_SENSITIVE_SUBSTRINGS, sanitize._SENSITIVE_SUBSTRINGS
        )
        # Keys longer than 128 chars must not pollute either sensitivity cache,
        # while keys up to 128 chars are cached.
        short_key = "custom_" + "a" * 121  # len == 128
        long_key = "custom_" + "b" * 122  # len == 129
        sanitize._SENSITIVE_KEY_CACHE.pop(short_key, None)
        sanitize._SENSITIVE_KEY_CACHE.pop(long_key, None)
        self._bq_only._DIAG_SENSITIVE_LIST_FLAG_CACHE.pop(short_key, None)
        self._bq_only._DIAG_SENSITIVE_LIST_FLAG_CACHE.pop(long_key, None)
        try:
            self.assertFalse(sanitize.is_sensitive_key(short_key))
            self.assertFalse(sanitize.is_sensitive_key(long_key))
            self.assertIn(short_key, sanitize._SENSITIVE_KEY_CACHE)
            self.assertNotIn(long_key, sanitize._SENSITIVE_KEY_CACHE)
            self.assertFalse(self._bq_only._diag_is_sensitive_list_flag(short_key))
            self.assertFalse(self._bq_only._diag_is_sensitive_list_flag(long_key))
            self.assertIn(short_key, self._bq_only._DIAG_SENSITIVE_LIST_FLAG_CACHE)
            self.assertNotIn(long_key, self._bq_only._DIAG_SENSITIVE_LIST_FLAG_CACHE)
        finally:
            sanitize._SENSITIVE_KEY_CACHE.pop(short_key, None)
            sanitize._SENSITIVE_KEY_CACHE.pop(long_key, None)
            self._bq_only._DIAG_SENSITIVE_LIST_FLAG_CACHE.pop(short_key, None)
            self._bq_only._DIAG_SENSITIVE_LIST_FLAG_CACHE.pop(long_key, None)

    def test_token_command_timeout_redacts_mixed_case_list_flags(self) -> None:
        import bigquery_rest

        for flag in ("--passPhrase", "--APIkey"):
            cmd = ["helper", flag, "exampleValue123"]
            err = subprocess.TimeoutExpired(cmd=cmd, timeout=5)
            want = (
                f"Access token command failed: Command '['helper', '{flag}', "
                "'[REDACTED]']' timed out after 5 seconds"
            )
            for label, mod, hide_sanitize in (
                ("integrated", bigquery_rest, False),
                ("standalone", self._bq_only, True),
            ):
                with self.subTest(flag=flag, mode=label):
                    provider = mod.TokenProvider(access_token_command=cmd)
                    saved_san = (
                        sys.modules.pop("sanitize", None) if hide_sanitize else None
                    )
                    saved_path = list(sys.path)
                    if hide_sanitize:
                        sys.path = [
                            p
                            for p in sys.path
                            if Path(p).resolve() != _SCRIPTS_DIR.resolve()
                        ]
                    try:
                        if hide_sanitize:
                            self.assertIsNone(mod._import_sibling("sanitize"))
                        with mock.patch.object(mod.subprocess, "run", side_effect=err):
                            with self.assertRaises(mod.TokenError) as ctx:
                                provider._run_token_command(cmd, {})
                        self.assertEqual(str(ctx.exception), want)
                        self.assertNotIn("exampleValue123", str(ctx.exception))
                    finally:
                        sys.path = saved_path
                        if saved_san is not None:
                            sys.modules["sanitize"] = saved_san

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
            # Depth-1 JSON escaped-quote flag-pipe cases (exercises
            # _scan_escaped_quote_assign_end and nested-entry quote stripping).
            (
                '{"cmd": "tool --password \\" & api_key=\\"a\\"xy|grep KEEP"}',
                '{"cmd": "tool --password [REDACTED]|grep KEEP"}',
            ),
            (
                '{"cmd": "tool --password \\" & api_key=\\"a\\"|grep KEEP"}',
                '{"cmd": "tool --password [REDACTED]|grep KEEP"}',
            ),
            (
                'tool --password " & api_key="a"|grep KEEP',
                "tool --password [REDACTED]|grep KEEP",
            ),
            # Embedded CLI continuations preserve trailing delimiters for both
            # space-separated and equals-separated flags.
            (
                "tool --password abc_token='def'xy,KEEP",
                "tool --password [REDACTED],KEEP",
            ),
            (
                "tool --password abc_token='def'xy}",
                "tool --password [REDACTED]}",
            ),
            (
                "tool --password=abc_token='def'xy|grep KEEP",
                "tool --password=[REDACTED]|grep KEEP",
            ),
            (
                "tool --password=abc_token='def'xy,KEEP",
                "tool --password=[REDACTED],KEEP",
            ),
            (
                "tool --password=abc_token='def'xy}",
                "tool --password=[REDACTED]}",
            ),
            # Embedded single-quoted values containing escaped apostrophes must
            # redact the full value without leaking the tail or swallowing pipes.
            (
                "tool --password abc_token='it\\'s secret' host=db1",
                "tool --password [REDACTED] host=db1",
            ),
            (
                "tool --password abc_token='it\\'s_secret'xy|grep KEEP",
                "tool --password [REDACTED]|grep KEEP",
            ),
            (
                "tool --password abc_token='it\\'s_secret' host=db1",
                "tool --password [REDACTED] host=db1",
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
            (
                'password=abc_token="def"|grep KEEP',
                'password="[REDACTED]"|grep KEEP',
            ),
            (
                'password=" & api_key="a"|grep KEEP',
                'password="[REDACTED]"|grep KEEP',
            ),
            (
                '{"cmd": "password=abc_token=\\"def\\"|grep KEEP"}',
                '{"cmd": "password=\\"[REDACTED]\\"|grep KEEP"}',
            ),
        ):
            self._assert_all_surfaces_exact(text, want)

        # Spaced '=' flag assignment forwards is_flag=True into _assign_val_span
        # so the pipe stays intact and no extra single quotes wrap [REDACTED].
        spaced_eq = "tool --password = abc_token='def'|grep KEEP"
        for label, fn, want in (
            ("RT", sanitize.redact_text, "tool --password = [REDACTED]|grep KEEP"),
            (
                "RD",
                lambda t: sanitize.redact_diagnostic(t, 0),
                "tool --password = [REDACTED]|grep KEEP",
            ),
            ("ST", self._standalone, "tool --password=[REDACTED]|grep KEEP"),
        ):
            with self.subTest(surface=label, text=spaced_eq):
                got = fn(spaced_eq)
                self.assertEqual(got, want)
                self.assertEqual(fn(got), got)

        # NUL-delimited flag boundary path in sanitize.py preserves trailing
        # delimiters in redact_text; control-stripped redact_diagnostic joins
        # --passwordabc_token='def'xy,KEEP as a directly quoted CLI flag value.
        nul_flag = "tool --password\x00abc_token='def'xy,KEEP"
        self.assertEqual(
            sanitize.redact_text(nul_flag),
            "tool --password\x00[REDACTED],KEEP",
        )
        self.assertEqual(
            sanitize.redact_diagnostic(nul_flag, 0),
            "tool --password [REDACTED]",
        )

        # Direct pin on _sensitive_env_val_end_at_eq: --flag= forwards
        # _FLAG_STOP_CHARS so embedded continuations stop before '|', while
        # non-flag password= retains _ENV_STOP_CHARS behavior.
        flag_eq = "tool --password=abc_token='def'xy|grep KEEP"
        flag_end = sanitize._sensitive_env_val_end_at_eq(
            flag_eq,
            flag_eq.index("="),
            0,
            len(flag_eq),
            frozenset(),
            (),
            frozenset(),
            [0, 0],
            {},
            [0, 0, 0, 0, 0],
            {},
            {},
        )
        self.assertEqual(flag_eq[flag_end:], "|grep KEEP")
        non_flag_eq = "password=abc_token='def'xy|grep KEEP"
        non_flag_end = sanitize._sensitive_env_val_end_at_eq(
            non_flag_eq,
            non_flag_eq.index("="),
            0,
            len(non_flag_eq),
            frozenset(),
            (),
            frozenset(),
            [0, 0],
            {},
            [0, 0, 0, 0, 0],
            {},
            {},
        )
        self.assertEqual(non_flag_eq[non_flag_end:], " KEEP")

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
        # Include double quotes inside single quotes after literal \\n (paired
        # with a prior single-quoted quote so raw parity remains even) so a
        # mistaken reset on literal \\n flips dq_open and fails the test.
        for prefix in ('echo \'a"b\' \'hello\\n"\' ', 'echo "hello\\n" '):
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
        self._assert_all_surfaces_exact(
            "tool --password abc_token=' & api_key='a'xy|grep KEEP",
            "tool --password [REDACTED]|grep KEEP",
        )

    def test_closed_same_level_dq_continuation_avoids_over_redaction_and_leaks(self) -> None:
        # Outer double-quoted wrapper closing right after a short-flag list item
        # must not swallow following arguments or mask a subsequent secret.
        for text, want in (
            (
                'run("["--password", "-p"", arg, "other")',
                'run("["--password", "-p"", arg, "other")',
            ),
            (
                '{"cmd": "run(\\"[\\"--password\\", \\"-p\\"\\", arg, \\"later\\")", "k": 1}',
                '{"cmd": "run(\\"[\\"--password\\", \\"-p\\"\\", arg, \\"later\\")", "k": 1}',
            ),
            (
                'run("["--password", "-p"", arg); run("other")',
                'run("["--password", "-p"", arg); run("other")',
            ),
            (
                'run("["--password", "-p"", arg); exec(["--token", "S3cr3tAlphaNum999"])',
                'run("["--password", "-p"", arg); exec(["--token", "[REDACTED]"])',
            ),
            (
                'run("["--password", "-p"", arg)',
                'run("["--password", "-p"", arg)',
            ),
            (
                "run(\"['--password', '-p'\", arg, \"other\")",
                "run(\"['--password', '-p'\", arg, \"other\")",
            ),
            (
                'run("["--password", "-p"", arg, "a", "unclosed',
                'run("["--password", "-p"", arg, "a", "unclosed',
            ),
            (
                'run("["--password", "-p"", password=",S3cr3tLeak999',
                'run("["--password", "-p"", password=[REDACTED]',
            ),
            (
                'run("["--password", "-p"", password=", S3cr3tLeak999',
                'run("["--password", "-p"", password=[REDACTED]',
            ),
            # Stray unquoted double-quote continuations must still redact.
            (
                '5" ["--password", "-p" "-s", "keep"]',
                '5" ["--password", "[REDACTED]" "[REDACTED]", "keep"]',
            ),
            (
                json.dumps({"cmd": '5" ["--password", "-p" "-s", "keep"]', "k": 1}),
                json.dumps(
                    {"cmd": '5" ["--password", "[REDACTED]" "[REDACTED]", "keep"]', "k": 1}
                ),
            ),
        ):
            self._assert_all_surfaces_exact(text, want)

        # Following key=value secret or paired later calls after a stray double quote
        # must redact cleanly across all surfaces even when outer quotes are even or
        # nested inside JSON.
        for pw_case, secret, keep in (
            (
                'run("["--password", "-p"", password=",S3cr3tLeak999")',
                "S3cr3tLeak999",
                'run("["--password", "-p"", password=',
            ),
            (
                'echo "hi"; ["--password", "-p"", password=",S3cr3tLeak999"); run("other")',
                "S3cr3tLeak999",
                'run("other")',
            ),
            (
                'tr -d \'"\' f; ["--password", "-p"", arg); exec(["--token", "S3cr3tAlphaNum999"]) | grep KEEP',
                "S3cr3tAlphaNum999",
                "KEEP",
            ),
            (
                '{"msg":"[\\"--password\\", \\"-p\\"\\", password=\\",S3cr3tLeak999\\") host=db1","k":1}',
                "S3cr3tLeak999",
                "host=db1",
            ),
            (
                '["--password", "-p" "\'ab+cSecret99=", "KeepSafe"]',
                "ab+cSecret99=",
                "KeepSafe",
            ),
            (
                'echo "hi"; ["--privateKey", "-p" "\'5"_S3cr3tVal99", "KeepSafe"], arg)',
                "S3cr3tVal99",
                "KeepSafe",
            ),
        ):
            for label, fn in self._surfaces():
                with self.subTest(surface=label, text=pw_case):
                    got = fn(pw_case)
                    self.assertNotIn(secret, got)
                    self.assertIn(keep, got)
                    self.assertEqual(fn(got), got)

        # Stray double quote before newline must remain idempotent after line-folding.
        nl_case = 'echo "hi"; ["--password", "-p""\nstatus=401'
        for label, fn in self._surfaces():
            with self.subTest(surface=label, text=nl_case):
                got = fn(nl_case)
                self.assertIn("status=401", got)
                self.assertEqual(fn(got), got)

    def test_embedded_assign_key_after_separator_masks_without_leaking(self) -> None:
        # Embedded quoted values containing path/punctuation-prefixed secret or
        # camelCase tokens must mask the secret payload across RT, RD, and
        # stored telemetry rows without exposing the interior key or tail.
        for text, secret in (
            ("tool --password abc_token='ab+cSecret99='xy", "cSecret99"),
            ("tool --password abc_token='ab/cSecret99='xy|grep KEEP", "cSecret99"),
            ("tool --password abc_token='ab+token='xy", "ab+token="),
            (
                "tool --password abc_token='ab+MySecretVal='xy && echo 'hello'",
                "MySecretVal",
            ),
            (
                "tool --password abc_token='ab+MySecretVal='xy && echo 'unclosed",
                "MySecretVal",
            ),
            ("tool --password '/path/token='S3cr3tVal'", "S3cr3tVal"),
            (
                "tool --password abc_token='a/oauth2_token='my Zz9SecretToken42",
                "Zz9SecretToken42",
            ),
            (
                "tool --password abc_token='a/a1_token='my -p Zz9SecretToken42",
                "Zz9SecretToken42",
            ),
            (
                "tool --password abc_token='a/token1='my,Zz9SecretToken42'",
                "Zz9SecretToken42",
            ),
            (
                "tool --password abc_token='a/v2_password='my|Zz9SecretToken42",
                "Zz9SecretToken42",
            ),
            (
                "tool --password abc_token='a/s3_secret='my&Zz9SecretToken42",
                "Zz9SecretToken42",
            ),
            (
                "tool --password abc_token='a/sha256_secret='my Zz9SecretToken42",
                "Zz9SecretToken42",
            ),
            (
                "tool --password abc_token='a/p12_password='my Zz9SecretToken42",
                "Zz9SecretToken42",
            ),
            (
                "tool --password abc_token='a/secret1='my Zz9SecretToken42",
                "Zz9SecretToken42",
            ),
            (
                "tool --password abc_token='a/auth_token2='my Zz9SecretToken42",
                "Zz9SecretToken42",
            ),
            (
                "tool --password abc_token='ab!Q7mSecret991ZxK='xy KeepSafeVal88",
                "Q7mSecret991ZxK",
            ),
            (
                "tool --password abc_token='ab$MyKey99='xy KeepSafeVal88",
                "MyKey99",
            ),
            (
                "tool --password abc_token='ab@MyAuth99='xy KeepSafeVal88",
                "MyAuth99",
            ),
            (
                "tool --password abc_token='ab#Q7mSecret991ZxK='xy",
                "Q7mSecret991ZxK",
            ),
            (
                "tool --password abc_token='ab%Q7mSecret991ZxK='xy",
                "Q7mSecret991ZxK",
            ),
            (
                "tool --password abc_token='ab~Q7mSecret991ZxK='xy",
                "Q7mSecret991ZxK",
            ),
            (
                "tool --password abc_token='a/-Q7m_token='my Zz9SecretToken42",
                "Zz9SecretToken42",
            ),
            (
                "tool --password abc_token='a!-Q7m_token='my Zz9SecretToken42",
                "Zz9SecretToken42",
            ),
        ):
            for label, fn in (
                ("RT", sanitize.redact_text),
                ("RD", lambda t: sanitize.redact_diagnostic(t, 0)),
            ):
                with self.subTest(surface=label, text=text):
                    got = fn(text)
                    self.assertNotIn(secret, got)
                    self.assertEqual(fn(got), got)
            row = sanitize.sanitize_value({"cmd": text})
            self.assertNotIn(secret, row["cmd"])
        # Glued-suffix Base64 embedded assignments must mask without leaking or
        # losing Pass-2 idempotency across RT, RD, ST, and stored rows.
        for text, secret, keep in (
            (
                "tool --password abc_token='ab+cde0='SecretSuffix99 KeepSafeVal88",
                "SecretSuffix99",
                "KeepSafeVal88",
            ),
            (
                "tool --password abc_token='ab+Zz9SecretToken42='xy",
                "Zz9SecretToken42",
                "",
            ),
            (
                "tool --password abc_token='ab$MyKey99='xy KeepSafeVal88",
                "MyKey99",
                "",
            ),
            (
                json.dumps(
                    {
                        "cmd": (
                            'tool --password abc_token="ab+Zz9SecretToken42="MyKey99 '
                            "KeepSafeVal88"
                        )
                    }
                ),
                "Zz9SecretToken42",
                "",
            ),
        ):
            for label, fn in self._surfaces():
                with self.subTest(surface=label, text=text):
                    got = fn(text)
                    self.assertNotIn(secret, got)
                    self.assertEqual(fn(got), got)
                    if keep:
                        self.assertIn(keep, got)
            row = sanitize.sanitize_value({"cmd": text})
            self.assertNotIn(secret, row["cmd"])
            if keep:
                self.assertIn(keep, row["cmd"])
        # Standalone parity for pipe-tailed digit-bearing sensitive key.
        st_v2 = self._standalone(
            "tool --password abc_token='a/v2_password='my|Zz9SecretToken42"
        )
        self.assertNotIn("Zz9SecretToken42", st_v2)
        self.assertEqual(self._standalone(st_v2), st_v2)

    def test_list_flag_single_quote_does_not_break_idempotency_across_depths(self) -> None:
        bases = (
            "grep 'token=' f; [\"--password\", \"-p\" \"'Z9xSecret771K8vR\", \"KeepSafeNeighbor42\"]|grep KEEP",
            "grep 'token=' f; [\"--privateKey\", \"-p\" \"'Z9xSecret771K8vR\", \"KeepSafeNeighbor42\"]|grep KEEP",
            "grep 'token=' f; [\"--password\", \"-p\" \"abc'Z9xSecret771K8vR\", \"KeepSafeNeighbor42\"]|grep KEEP",
        )
        for base in bases:
            variants = (
                ("d0", base, False),
                ("d1_compact", json.dumps({"msg": base}, separators=(",", ":")), True),
                ("d1_indent", json.dumps({"msg": base}, indent=2), True),
                ("d2", json.dumps({"outer": json.dumps({"msg": base})}), True),
                (
                    "d3",
                    json.dumps(json.dumps({"outer": json.dumps({"msg": base})})),
                    True,
                ),
            )
            for depth_label, raw, expect_json in variants:
                outputs: dict[str, str] = {}
                for surface, fn in self._surfaces():
                    with self.subTest(
                        base=base[:32], depth=depth_label, surface=surface
                    ):
                        pass1 = fn(raw)
                        pass2 = fn(pass1)
                        outputs[surface] = pass1
                        self.assertNotIn("Z9xSecret771K8vR", pass1)
                        self.assertIn("KeepSafeNeighbor42", pass1)
                        self.assertIn("KEEP", pass1)
                        self.assertEqual(pass2, pass1, "Two-pass idempotency failed")
                        if expect_json:
                            json.loads(pass1)
                self.assertEqual(outputs["RD"], outputs["ST"])

        # Earlier redactions inside a JSON string that change single-quote parity
        # must not break two-pass idempotency on a trailing `grep 'token=' f`.
        for compound in (
            '{"m": "grep \'token=\' f | tool --password abc_token=\'it\\\\\'s\'xy|grep KEEP, grep \'token=\' f"}',
            '{"m": "tool --password abc_token=\'ab+token=\'xy, grep \'token=\' f"}',
        ):
            for surface, fn in self._surfaces():
                with self.subTest(compound=compound[:40], surface=surface):
                    pass1 = fn(compound)
                    pass2 = fn(pass1)
                    self.assertEqual(pass2, pass1, "Two-pass idempotency failed")
                    self.assertNotIn("ab+token=", pass1)
                    json.loads(pass1)

    def test_escaped_apostrophe_embedded_cli_flag_preserves_stop_delimiters(self) -> None:
        for text, want in (
            (
                "tool --password abc_token='it\\'s',KEEP",
                "tool --password [REDACTED],KEEP",
            ),
            (
                "tool --password abc_token='it\\'s'}",
                "tool --password [REDACTED]}",
            ),
            (
                "tool --password abc_token='it\\'s'xy,KEEP",
                "tool --password [REDACTED],KEEP",
            ),
            (
                "tool --password abc_token='it\\'s'xy}",
                "tool --password [REDACTED]}",
            ),
        ):
            self._assert_all_surfaces_exact(text, want)

        # NUL-delimited flag boundary path with escaped apostrophe preserves `,KEEP`
        # in redact_text, and in redact_diagnostic when no text is glued after `'`.
        for nul_flag, want_rd in (
            (
                "tool --password\x00abc_token='it\\'s',KEEP",
                "tool --password[REDACTED],KEEP",
            ),
            (
                "tool --password\x00abc_token='it\\'s'xy,KEEP",
                "tool --password [REDACTED]",
            ),
        ):
            self.assertEqual(
                sanitize.redact_text(nul_flag),
                "tool --password\x00[REDACTED],KEEP",
            )
            self.assertEqual(
                sanitize.redact_diagnostic(nul_flag, 0),
                want_rd,
            )
        # Trailing NUL stops embedded escaped-apostrophe flag values in redact_text.
        nul_tail = "tool --password abc_token='it\\'s'\x00KEEP"
        got_rt = sanitize.redact_text(nul_tail)
        self.assertEqual(got_rt, "tool --password '[REDACTED]'\x00KEEP")
        pass2 = sanitize.redact_text(got_rt)
        self.assertEqual(pass2, "tool --password [REDACTED]\x00KEEP")
        self.assertEqual(sanitize.redact_text(pass2), pass2)

    def test_json_string_end_numeric_lookahead_redacts_numeric_prefixed_chunks(self) -> None:
        for text, want in (
            (
                "['--password', '-p' \",123 S3cr3t\", 'keep']",
                "['--password', '[REDACTED]' \"[REDACTED]\", 'keep']",
            ),
            (
                '["--password", "part1" ",123 S3cr3t", "keep"]',
                '["--password", "[REDACTED]" "[REDACTED]", "keep"]',
            ),
            (
                '["--password", "part1" ",123]", "keep"]',
                '["--password", "[REDACTED]" "[REDACTED]", "keep"]',
            ),
            (
                '["--password", "part1" ",123,S3cr3t", "keep"]',
                '["--password", "[REDACTED]" "[REDACTED]", "keep"]',
            ),
            # Valid JSON numeric siblings and cut-JSON controls must stay intact.
            (
                '{"a": ["[\'--password\', \'-p\'", 123], "b": 1}',
                '{"a": ["[\'--password\', \'-p\'", 123], "b": 1}',
            ),
            (
                'password=x_token=",5 x',
                'password=[REDACTED]",5 x',
            ),
        ):
            if text.startswith('{"a": ['):
                json.loads(text)
            self._assert_all_surfaces_exact(text, want)

    def test_escaped_backslash_before_closing_sq_preserves_flag_pipe(self) -> None:
        for text, want in (
            (
                "tool --password abc_token='sec\\\\'xy|grep KEEP",
                "tool --password [REDACTED]|grep KEEP",
            ),
            (
                json.dumps({"c": "tool --password abc_token='sec\\\\'xy|grep KEEP"}),
                json.dumps({"c": "tool --password [REDACTED]|grep KEEP"}),
            ),
            (
                "tool --password abc_token='it\\'s_secret'xy|grep KEEP",
                "tool --password [REDACTED]|grep KEEP",
            ),
            (
                "tool --password abc_token='it\\'s secret' host=db1",
                "tool --password [REDACTED] host=db1",
            ),
            (
                json.dumps({"c": "tool --password abc_token='it\\'s secret' host=db1"}),
                json.dumps({"c": "tool --password [REDACTED] host=db1"}),
            ),
        ):
            self._assert_all_surfaces_exact(text, want)

    def test_standalone_single_element_flag_eq_value_and_timeout_parity(self) -> None:
        import bigquery_rest

        flags = (
            "--passPhrase",
            "--clientSecret",
            "--privateKey",
            "--dbPassword",
            "--secret-key",
            "--bearer",
            "--jwt",
            "--cookie",
            "--pwd",
        )
        for flag in flags:
            text = (
                f"Command '['helper', '{flag}=exampleValue123']' "
                "timed out after 5 seconds"
            )
            want = (
                f"Command '['helper', '{flag}=[REDACTED]']' "
                "timed out after 5 seconds"
            )
            self._assert_all_surfaces_exact(text, want)

        # Safe telemetry single-element `--flag=value` stays unredacted.
        for safe_flag in ("--max-tokens", "--max-TokenS", "--max_TokenS", "--TokenS"):
            safe_text = (
                f"Command '['helper', '{safe_flag}=4096']' "
                "timed out after 5 seconds"
            )
            self._assert_all_surfaces_exact(safe_text, safe_text)

        # End-to-end TokenProvider._run_token_command TimeoutExpired parity in
        # both integrated and true standalone modes.
        for flag in ("--passPhrase", "--clientSecret", "--privateKey", "--secret-key"):
            cmd = ["helper", f"{flag}=exampleValue123"]
            err = subprocess.TimeoutExpired(cmd=cmd, timeout=5)
            want = (
                f"Access token command failed: Command '['helper', "
                f"'{flag}=[REDACTED]']' timed out after 5 seconds"
            )
            for label, mod, hide_sanitize in (
                ("integrated", bigquery_rest, False),
                ("standalone", self._bq_only, True),
            ):
                with self.subTest(flag=flag, mode=label):
                    provider = mod.TokenProvider(access_token_command=cmd)
                    saved_san = (
                        sys.modules.pop("sanitize", None) if hide_sanitize else None
                    )
                    saved_path = list(sys.path)
                    if hide_sanitize:
                        sys.path = [
                            p
                            for p in sys.path
                            if Path(p).resolve() != _SCRIPTS_DIR.resolve()
                        ]
                    try:
                        if hide_sanitize:
                            self.assertIsNone(mod._import_sibling("sanitize"))
                        with mock.patch.object(mod.subprocess, "run", side_effect=err):
                            with self.assertRaises(mod.TokenError) as ctx:
                                provider._run_token_command(cmd, {})
                        self.assertEqual(str(ctx.exception), want)
                        self.assertNotIn("exampleValue123", str(ctx.exception))
                    finally:
                        sys.path = saved_path
                        if saved_san is not None:
                            sys.modules["sanitize"] = saved_san

    def test_standalone_marker_before_deep_json_backslash_parity(self) -> None:
        cases = (
            (
                "d2",
                json.dumps(json.dumps(r'api_key="v_secret_token="v_secret\\"-x')),
                json.dumps(json.dumps('api_key="[REDACTED]"-x')),
            ),
            (
                "d2_run19",
                json.dumps(json.dumps(r'api_key="v_secret_token="v_secret\\\\"-x')),
                json.dumps(json.dumps('api_key="[REDACTED]"-x')),
            ),
            (
                "d3",
                json.dumps(
                    json.dumps(json.dumps(r'api_key="v_secret_token="v_secret\\"-x'))
                ),
                json.dumps(json.dumps(json.dumps('api_key="[REDACTED]"-x'))),
            ),
        )
        for label, raw, want in cases:
            with self.subTest(case=label):
                self._assert_all_surfaces_exact(raw, want)

    def test_single_quoted_key_joined_value_and_cli_direct_quoted_stop_chars(self) -> None:
        # Single-quoted key inside a double-quoted string with joined value must
        # continue redacting the secret while keeping unjoined `grep 'token=' f` intact.
        for text, want in (
            (
                json.dumps(
                    {
                        "cmd": (
                            "kubectl create secret generic db "
                            "--from-literal='password='\"exampleSecret\""
                        )
                    }
                ),
                json.dumps(
                    {
                        "cmd": (
                            "kubectl create secret generic db "
                            "--from-literal='password=[REDACTED]"
                        )
                    }
                ),
            ),
            (
                json.dumps(
                    {
                        "outer": json.dumps(
                            {
                                "cmd": (
                                    "kubectl create secret generic db "
                                    "--from-literal='password='\"exampleSecret\""
                                )
                            }
                        )
                    }
                ),
                json.dumps(
                    {
                        "outer": json.dumps(
                            {
                                "cmd": (
                                    "kubectl create secret generic db "
                                    "--from-literal='password=[REDACTED]"
                                )
                            }
                        )
                    }
                ),
            ),
            (
                "kubectl --from-literal='password='\"exampleSecret\"",
                "kubectl --from-literal='password=[REDACTED]",
            ),
            (
                "kubectl --from-literal='password='''exampleSecret'' --name KeepSafeVal88",
                "kubectl --from-literal='password=[REDACTED]' --name KeepSafeVal88",
            ),
            (
                "kubectl --from-literal='password=''exampleSecret' --name KeepSafeVal88",
                "kubectl --from-literal='password=[REDACTED] --name KeepSafeVal88",
            ),
            (
                "grep 'token=' f",
                "grep 'token=' f",
            ),
            (
                "grep 'token='\nnext",
                "grep 'token='\nnext",
            ),
            # Directly quoted CLI flag values keep CLI stop chars (equals and space
            # forms), masking joined comma/bracket/brace tails while stopping at -h.
            (
                "mysql --password='Pa$$'word,June42 -h db1",
                "mysql --password=[REDACTED] -h db1",
            ),
            (
                "mysql --password 'Pa$$'word,June42 -h db1",
                "mysql --password [REDACTED] -h db1",
            ),
            (
                "mysql --password='Pa$$'word]June42 -h db1",
                "mysql --password=[REDACTED] -h db1",
            ),
            (
                "mysql --password 'Pa$$'word}June42 -h db1",
                "mysql --password [REDACTED] -h db1",
            ),
            # Embedded assignment inside a CLI flag keeps record-delimiter stops.
            (
                "tool --password abc_token='def'xy,KEEP",
                "tool --password [REDACTED],KEEP",
            ),
        ):
            for label, fn in (
                ("RT", sanitize.redact_text),
                ("RD", lambda t: sanitize.redact_diagnostic(t, 0)),
            ):
                with self.subTest(surface=label, text=text):
                    expected = want if label == "RT" else re.sub(r"[\r\n]+", " ", want)
                    got = fn(text)
                    self.assertEqual(got, expected)
                    self.assertEqual(fn(got), got)

    def test_path_prefixed_secret_keys_and_delimiter_tails_redact_cleanly(
        self,
    ) -> None:
        # Path-prefixed secret keys must not suppress multi-word secrets.
        for text, want in (
            (
                "tool --password 'a/token='my Zz9SecretToken42",
                "tool --password [REDACTED]/token=[REDACTED]",
            ),
            (
                'tool --password "a/token="my Zz9SecretToken42',
                "tool --password [REDACTED]/token=[REDACTED]",
            ),
            (
                json.dumps({"cmd": 'tool --password "a/token="my Zz9SecretToken42'}),
                json.dumps({"cmd": "tool --password [REDACTED]/token=[REDACTED]"}),
            ),
            (
                "tool --password 'a/token='my Zz9SecretToken42'xy",
                "tool --password [REDACTED]/token=[REDACTED]",
            ),
            (
                "tool --password 'a/token='my Zz9SecretToken42 ' host=KeepSafeVal88",
                "tool --password [REDACTED]/token=[REDACTED] host=KeepSafeVal88",
            ),
            (
                json.dumps(
                    {
                        "cmd": (
                            'tool --password abc_token="a+auth_token="my '
                            "Zz9SecretToken42"
                        )
                    }
                ),
                json.dumps(
                    {
                        "cmd": (
                            "tool --password [REDACTED]+auth_token=[REDACTED]"
                        )
                    }
                ),
            ),
            (
                "abc_token='a/secret='my Zz9SecretToken42",
                "abc_token=[REDACTED]/secret=[REDACTED]",
            ),
            (
                json.dumps(
                    {
                        "cmd": (
                            'tool --password abc_token="a/clientSecret="my '
                            "Zz9SecretToken42"
                        )
                    }
                ),
                json.dumps(
                    {
                        "cmd": (
                            "tool --password [REDACTED]/clientSecret=[REDACTED]"
                        )
                    }
                ),
            ),
            (
                json.dumps(
                    {
                        "cmd": (
                            'tool --password abc_token="a/token="my -p '
                            "Zz9SecretToken42"
                        )
                    }
                ),
                json.dumps(
                    {"cmd": "tool --password [REDACTED]/token=[REDACTED]"}
                ),
            ),
            (
                "tool --password abc_token='a/token='my,Zz9SecretToken42'",
                "tool --password [REDACTED]",
            ),
            (
                "tool --password abc_token='a/token='my|Zz9SecretToken42",
                "tool --password [REDACTED]",
            ),
            (
                "tool --password 'a/token='my&Zz9SecretToken42",
                "tool --password [REDACTED]/token=[REDACTED]",
            ),
            (
                "tool --password abc_token='a/token='my Zz9SecretToken42",
                "tool --password [REDACTED]",
            ),
            (
                "tool --password abc_token='a/auth_token='my Zz9SecretToken42",
                "tool --password [REDACTED]",
            ),
        ):
            for label, fn in (
                ("RT", sanitize.redact_text),
                ("RD", lambda t: sanitize.redact_diagnostic(t, 0)),
            ):
                with self.subTest(surface=label, text=text):
                    got = fn(text)
                    self.assertEqual(got, want)
                    self.assertEqual(fn(got), got)
                    self.assertNotIn("Zz9SecretToken42", got)

        # Standalone parity for closed/delimited path-prefixed forms.
        for text, want_st in (
            (
                "tool --password 'a/token='my Zz9SecretToken42 ' host=KeepSafeVal88",
                "tool --password 'a/token='[REDACTED]' host=KeepSafeVal88",
            ),
            (
                "tool --password abc_token='a/token='Zz9SecretToken42'xy|grep KeepSafeVal88",
                "tool --password [REDACTED]/token=[REDACTED] KeepSafeVal88",
            ),
        ):
            got_st = self._standalone(text)
            self.assertEqual(got_st, want_st)
            self.assertEqual(self._standalone(got_st), got_st)

        # Closed multi-word quoted values after '+'/'/' must split and redact
        # across RT/RD/ST for both pure-identifier and digit-bearing keys.
        for text, want_san, want_st in (
            (
                'token: "ab+credential="my Zz9SecretToken42" host=KeepSafeVal88',
                'token: "[REDACTED]+credential=[REDACTED] host=KeepSafeVal88',
                'token: "ab+credential="[REDACTED]" host=KeepSafeVal88',
            ),
            (
                "token: 'ab+credential='my Zz9SecretToken42' host=KeepSafeVal88",
                "token: '[REDACTED]+credential=[REDACTED] host=KeepSafeVal88",
                "token: 'ab+credential='[REDACTED]' host=KeepSafeVal88",
            ),
            (
                'token: "ab+a1_token="my Zz9SecretToken42" host=KeepSafeVal88',
                'token: "[REDACTED]+a1_token=[REDACTED] host=KeepSafeVal88',
                'token: "ab+a1_token="[REDACTED]" host=KeepSafeVal88',
            ),
            (
                "token: 'ab+a1_token='my Zz9SecretToken42' host=KeepSafeVal88",
                "token: '[REDACTED]+a1_token=[REDACTED] host=KeepSafeVal88",
                "token: 'ab+a1_token='[REDACTED]' host=KeepSafeVal88",
            ),
            (
                'token: "ab+token1="my Zz9SecretToken42" host=KeepSafeVal88',
                'token: "[REDACTED]+token1=[REDACTED] host=KeepSafeVal88',
                None,
            ),
            (
                "token: 'ab+token1='my Zz9SecretToken42' host=KeepSafeVal88",
                "token: '[REDACTED]+token1=[REDACTED] host=KeepSafeVal88",
                None,
            ),
            (
                'token: "ab+Secret99="my Zz9SecretToken42" host=KeepSafeVal88',
                'token: "[REDACTED]+Secret99=[REDACTED] host=KeepSafeVal88',
                None,
            ),
        ):
            for label, fn in self._surfaces():
                want = want_st if label == "ST" else want_san
                if want is None:
                    continue
                with self.subTest(surface=label, text=text):
                    got = fn(text)
                    self.assertEqual(got, want)
                    self.assertEqual(fn(got), got)
                    self.assertNotIn("Zz9SecretToken42", got)
                    self.assertIn("KeepSafeVal88", got)

        # List-chunk close separator regexes stay linear on adversarial runs.
        for pat in (
            sanitize._LIST_CHUNK_CLOSE_SEP_RE,
            self._bq_only._DIAG_LIST_CHUNK_CLOSE_SEP_RE,
        ):
            probe = "," + " \t" * 2000 + "\\" * 2000 + "!"
            t0 = time.perf_counter()
            pat.match(probe)
            elapsed = time.perf_counter() - t0
            self.assertLess(elapsed, 0.25)

    def test_single_quoted_key_closing_punctuation_glued_secrets_redacted(
        self,
    ) -> None:
        # Glued secrets immediately following closing punctuation or escaped
        # characters after a single-quoted key inside JSON must be redacted
        # across depths 1 and 2 and stored telemetry rows.
        for suffix in (",", "]", ")", "}", "\\", "\\$", "\\,", "\\n"):
            inner = (
                "kubectl create secret generic db "
                f"--from-literal='password='{suffix}Zz9SecretToken42"
            )
            want_inner = (
                "kubectl create secret generic db "
                "--from-literal='password=[REDACTED]"
            )
            for payload, expected in (
                (json.dumps({"cmd": inner}), json.dumps({"cmd": want_inner})),
                (
                    json.dumps({"outer": json.dumps({"cmd": inner})}),
                    json.dumps({"outer": json.dumps({"cmd": want_inner})}),
                ),
            ):
                for label, fn in (
                    ("RT", sanitize.redact_text),
                    ("RD", lambda t: sanitize.redact_diagnostic(t, 0)),
                ):
                    with self.subTest(
                        surface=label, suffix=suffix, payload=payload
                    ):
                        got = fn(payload)
                        self.assertEqual(got, expected)
                        self.assertEqual(fn(got), got)
                        self.assertNotIn("Zz9SecretToken42", got)
                row = sanitize.sanitize_value({"cmd": payload})
                self.assertEqual(row["cmd"], expected)
                self.assertNotIn("Zz9SecretToken42", row["cmd"])
            if suffix in ("\\", "\\$", "\\n"):
                st_payload = json.dumps({"cmd": inner})
                st_got = self._standalone(st_payload)
                self.assertEqual(st_got, json.dumps({"cmd": want_inner}))
                self.assertNotIn("Zz9SecretToken42", st_got)

        # Escaped quotes and shell operators glued after closing punctuation
        # (including 0..5 backslashes before '"' across compact/indented JSON
        # depths 1 and 2) must be redacted rather than treated as delimiters.
        for ch in (",", "]", ")", "}"):
            for suffix_tail in (
                '"',
                '\\"',
                '\\\\"',
                '\\\\\\"',
                '\\\\\\\\"',
                '\\\\\\\\\\"',
                "\\'",
                "|",
                "&",
                ";",
            ):
                inner = (
                    "kubectl create secret generic db "
                    f"--from-literal='password='{ch}{suffix_tail}Zz9SecretToken42"
                )
                for payload in (
                    json.dumps({"cmd": inner}),
                    json.dumps({"cmd": inner}, indent=2),
                    json.dumps({"outer": json.dumps({"cmd": inner})}),
                ):
                    for label, fn in (
                        ("RT", sanitize.redact_text),
                        ("RD", lambda t: sanitize.redact_diagnostic(t, 0)),
                    ):
                        with self.subTest(
                            surface=label, ch=ch, tail=suffix_tail, payload=payload[:64]
                        ):
                            got = fn(payload)
                            self.assertNotIn("Zz9SecretToken42", got)
                            self.assertEqual(fn(got), got)
                    row = sanitize.sanitize_value({"cmd": payload})
                    self.assertNotIn("Zz9SecretToken42", row["cmd"])

        # Comma/closing-punct followed by whitespace, even-backslash \\n, or
        # non-enclosing escaped quotes across JSON depths 1-3 must redact.
        esc_inner = 'kubectl --from-literal=\'password=\'}" ,"x":"Zz9SecretToken42"'
        esc_inner_compact = 'kubectl --from-literal=\'password=\'}","x":"Zz9SecretToken42"'
        for payload in (
            json.dumps({"cmd": "kubectl --from-literal='password=',\tZz9SecretToken42"}),
            json.dumps({"cmd": "kubectl --from-literal='password=', Zz9SecretToken42"}),
            json.dumps(
                {
                    "outer": json.dumps(
                        {"cmd": "kubectl --from-literal='password=', Zz9SecretToken42"}
                    )
                }
            ),
            json.dumps({"cmd": "kubectl --from-literal='password=',\\\\nZz9SecretToken42"}),
            json.dumps({"cmd": "kubectl --from-literal='password=']\\\\nZz9SecretToken42"}),
            json.dumps({"cmd": esc_inner}),
            json.dumps({"cmd": esc_inner_compact}),
            json.dumps({"outer": json.dumps({"cmd": esc_inner_compact})}),
            json.dumps(
                {
                    "a": json.dumps(
                        {"outer": json.dumps({"cmd": esc_inner_compact})}
                    )
                }
            ),
            'echo \\"x; ' + json.dumps({"cmd": esc_inner_compact}),
        ):
            for label, fn in (
                ("RT", sanitize.redact_text),
                ("RD", lambda t: sanitize.redact_diagnostic(t, 0)),
            ):
                with self.subTest(surface=label, payload=payload[:64]):
                    got = fn(payload)
                    self.assertNotIn("Zz9SecretToken42", got)
                    self.assertEqual(fn(got), got)
            row = sanitize.sanitize_value({"cmd": payload})
            self.assertNotIn("Zz9SecretToken42", row["cmd"])

        # Genuine JSON/shell closing delimiters after single-quoted keys stay intact.
        for payload in (
            json.dumps({"cmd": "grep 'token=' f"}),
            json.dumps({"cmd": "['token=', 'other']"}),
            json.dumps({"cmd": "['token=']"}),
            json.dumps({"outer": json.dumps({"cmd": "['token=']"})}),
            json.dumps({"outer": json.dumps({"cmd": "['token=',]"})}),
            json.dumps({"outer": json.dumps({"cmd": "['token=']"}), "k": 1}),
            json.dumps(
                {"outer": json.dumps({"inner": json.dumps({"cmd": "['token=']"})})}
            ),
            json.dumps({"cmd": "(grep 'token=')"}),
            json.dumps({"cmd": "{'token='}"}),
            json.dumps({"cmd": "grep 'token='\nnext"}),
        ):
            for label, fn in (
                ("RT", sanitize.redact_text),
                ("RD", lambda t: sanitize.redact_diagnostic(t, 0)),
            ):
                with self.subTest(surface=label, control=payload):
                    got = fn(payload)
                    self.assertEqual(got, payload)
                    self.assertEqual(fn(got), got)

    def test_list_flag_chunk_state_json_end_and_cross_quote_stray_guards(self) -> None:
        # Continuation chunks must not leak secrets on trailing odd quotes,
        # delimited keys, glued suffix chars, unclosed leading space, or repr escapes.
        for text, want in (
            (
                '["--password", "part1" "&Zz9SecretToken42!"] height=10"',
                '["--password", "[REDACTED]" "[REDACTED]"] height=10"',
            ),
            (
                json.dumps(
                    {"cmd": '["--password", "part1" "&Zz9SecretToken42!"] height=10"'}
                ),
                json.dumps(
                    {"cmd": '["--password", "[REDACTED]" "[REDACTED]"] height=10"'}
                ),
            ),
            (
                '["--password", "part1" "!Zz9SecretToken42 token=", "KeepSafeVal88"]',
                '["--password", "[REDACTED]" "[REDACTED]", "KeepSafeVal88"]',
            ),
            (
                '["--password", "part1" "!Zz9SecretToken42"x, "KeepSafeVal88"]',
                '["--password", "[REDACTED]" "[REDACTED]"]',
            ),
            (
                '["--password", "part1"" Zz9SecretToken42',
                '["--password", "[REDACTED]""[REDACTED]',
            ),
            (
                repr(
                    {
                        "cmd": '["tool", "--token", "part1" "\\"S3cr3tVal99x", "keep1"]',
                        "rc": 1,
                    }
                ),
                repr(
                    {
                        "cmd": '["tool", "--token", "[REDACTED]" "[REDACTED]", "keep1"]',
                        "rc": 1,
                    }
                ),
            ),
            (
                'run("["--password", "-p"", arg)',
                'run("["--password", "-p"", arg)',
            ),
            # Comma-prefixed numeric/keyword/bracket continuation chunks must redact.
            (
                '["--password", "-p" ",123,456Zz9SecretToken42", "keep"]',
                '["--password", "[REDACTED]" "[REDACTED]", "keep"]',
            ),
            (
                '["--password", "part1" ",123],Zz9SecretToken42", "keep"]',
                '["--password", "[REDACTED]" "[REDACTED]", "keep"]',
            ),
            (
                '["--password", "-p" ",true!Zz9SecretToken42", "keep"]',
                '["--password", "[REDACTED]" "[REDACTED]", "keep"]',
            ),
            (
                '["--password", "-p" ",false!Zz9SecretToken42", "keep"]',
                '["--password", "[REDACTED]" "[REDACTED]", "keep"]',
            ),
            (
                '["--password", "-p" ",null!Zz9SecretToken42", "keep"]',
                '["--password", "[REDACTED]" "[REDACTED]", "keep"]',
            ),
            (
                '["--password", "part1" ",[Zz9SecretToken42]", "keep"]',
                '["--password", "[REDACTED]" "[REDACTED]", "keep"]',
            ),
            (
                '["--password", "part1" "},Zz9SecretToken42", "keep"]',
                '["--password", "[REDACTED]" "[REDACTED]", "keep"]',
            ),
            (
                "['--password', '-p'\", 'KeepSafeNeighbor42', '--user', 'alice']",
                "['--password', '-p'\", 'KeepSafeNeighbor42', '--user', 'alice']",
            ),
            (
                "['--password', '-p'\"secretVal\", 'keep']",
                "['--password', '[REDACTED]'\"[REDACTED]\", 'keep']",
            ),
            (
                "['--password', '-p'\"!secretVal\", 'keep']",
                "['--password', '[REDACTED]'\"[REDACTED]\", 'keep']",
            ),
            # Prior single-quoted double-quote item must not mask continuation.
            (
                '[\'"\', \'--password\', \'-p\' "!S3cr3tVal", \'keep\']',
                '[\'"\', \'--password\', \'[REDACTED]\' "[REDACTED]", \'keep\']',
            ),
            # Valid implicitly-concatenated list elements ending in a delimited
            # key before a list separator or another continuation fragment must
            # still redact across RT/RD/ST and stored rows, preserving trailing
            # arguments such as "--host", "db".
            (
                '["--credentials", "user=alice" " password=" "Zz9SecretToken42", "--host", "db"]',
                '["--credentials", "[REDACTED]" "[REDACTED]" "[REDACTED]", "--host", "db"]',
            ),
            (
                "['--credentials', 'user=alice' ' password=' 'Zz9SecretToken42', '--host', 'db']",
                "['--credentials', '[REDACTED]' '[REDACTED]' '[REDACTED]', '--host', 'db']",
            ),
            (
                '["--credentials", "user=alice" " password=""Zz9SecretToken42", "--host", "db"]',
                '["--credentials", "[REDACTED]" "[REDACTED]""[REDACTED]", "--host", "db"]',
            ),
            (
                "['--password', 'part1' ' Zz9SecretToken42 token=', 'KeepSafeVal88']",
                "['--password', '[REDACTED]' '[REDACTED]', 'KeepSafeVal88']",
            ),
            (
                "['--password', 'part1'',Zz9SecretToken42 token=', 'KeepSafeVal88']",
                "['--password', '[REDACTED]''[REDACTED]', 'KeepSafeVal88']",
            ),
            (
                '["--password", "part1"\',Zz9SecretToken42 token=\', "KeepSafeVal88"]',
                '["--password", "[REDACTED]"' + "'[REDACTED]', \"KeepSafeVal88\"]",
            ),
            (
                "['--password', 'part1' ' Zz9SecretToken42 token=']",
                "['--password', '[REDACTED]' '[REDACTED]']",
            ),
            (
                "('--password', 'part1' ' Zz9SecretToken42 token=')",
                "('--password', '[REDACTED]' '[REDACTED]')",
            ),
            (
                json.dumps(
                    '["--password", "part1" " Zz9SecretToken42 token=", "KeepSafeVal88"]'
                ),
                json.dumps(
                    '["--password", "[REDACTED]" "[REDACTED]", "KeepSafeVal88"]'
                ),
            ),
        ):
            self._assert_all_surfaces_exact(text, want)

        # Multi-line implicitly-concatenated list fragments with credential keys
        # and stored telemetry row sanitization (both quote styles).
        for text, want_rt, want_diag in (
            (
                '["--credentials", "user=alice"\n " password="\n "Zz9SecretToken42", "--host", "db"]',
                '["--credentials", "[REDACTED]"\n "[REDACTED]"\n "[REDACTED]", "--host", "db"]',
                '["--credentials", "[REDACTED]" "[REDACTED]" "[REDACTED]", "--host", "db"]',
            ),
            (
                "['--credentials', 'user=alice'\n ' password='\n 'Zz9SecretToken42', '--host', 'db']",
                "['--credentials', '[REDACTED]'\n '[REDACTED]'\n '[REDACTED]', '--host', 'db']",
                "['--credentials', '[REDACTED]' '[REDACTED]' '[REDACTED]', '--host', 'db']",
            ),
            (
                json.dumps(
                    '["--credentials", "user=alice"\n " password="\n "Zz9SecretToken42", "--host", "db"]'
                ),
                json.dumps(
                    '["--credentials", "[REDACTED]"\n "[REDACTED]"\n "[REDACTED]", "--host", "db"]'
                ),
                json.dumps(
                    '["--credentials", "[REDACTED]"\n "[REDACTED]"\n "[REDACTED]", "--host", "db"]'
                ),
            ),
        ):
            for label, fn, want in (
                ("RT", sanitize.redact_text, want_rt),
                ("RD", lambda t: sanitize.redact_diagnostic(t, 0), want_diag),
                ("ST", self._standalone, want_diag),
            ):
                with self.subTest(surface=label, text=text):
                    got = fn(text)
                    self.assertEqual(got, want)
                    self.assertEqual(fn(got), got)
                    self.assertNotIn("Zz9SecretToken42", got)
                    self.assertIn("--host", got)
                    self.assertIn("db", got)
            row = sanitize.sanitize_value({"cmd": text})
            self.assertEqual(row["cmd"], want_rt)
            self.assertNotIn("Zz9SecretToken42", row["cmd"])
            self.assertIn("--host", row["cmd"])

        # Stray quotes before command tails opening a quoted value after key=
        # (including comma-prefixed quoted values) must still keep the tail.
        for text, want_san, want_st in (
            (
                "['--password', '-p'' tool --token='Zz9SecretToken42' && echo KeepSafeVal88",
                "['--password', '-p'' tool --token=[REDACTED] && echo KeepSafeVal88",
                "['--password', '-p'' tool --token='[REDACTED]' && echo KeepSafeVal88",
            ),
            (
                "['--password', '-p'' tool --token=',Zz9SecretToken42' && echo KeepSafeVal88",
                "['--password', '-p'' tool --token=[REDACTED] && echo KeepSafeVal88",
                "['--password', '-p'' tool --token='[REDACTED]' && echo KeepSafeVal88",
            ),
            (
                "['--password', '-p'' tool --token=', secret' && echo KeepSafeVal88",
                "['--password', '-p'' tool --token=[REDACTED] && echo KeepSafeVal88",
                "['--password', '-p'' tool --token='[REDACTED]' && echo KeepSafeVal88",
            ),
            (
                "['--password', '-p' ' tool --token='Zz9SecretToken42' && echo KeepSafeVal88",
                "['--password', '-p' ' tool --token=[REDACTED] && echo KeepSafeVal88",
                "['--password', '-p' ' tool --token='[REDACTED]' && echo KeepSafeVal88",
            ),
        ):
            for label, fn in self._surfaces():
                with self.subTest(surface=label, text=text):
                    want = want_st if label == "ST" else want_san
                    got = fn(text)
                    self.assertEqual(got, want)
                    self.assertEqual(fn(got), got)
                    self.assertNotIn("Zz9SecretToken42", got)
                    self.assertIn("KeepSafeVal88", got)

        # Symmetric cross-quote and single-quote stray guards prevent swallowing
        # following flags across RT/RD/ST (standalone preserves outer quotes on =value).
        for text, want_san, want_st in (
            (
                '[\'--password\', \'-p\'" tool --clientSecret="&Q7mSecret991ZxK" && echo "hello "]',
                '[\'--password\', \'-p\'" tool --clientSecret=[REDACTED] && echo "hello "]',
                '[\'--password\', \'-p\'" tool --clientSecret="[REDACTED]" && echo "hello "]',
            ),
            (
                '["--password", "-p"\' tool --clientSecret=\'&Q7mSecret991ZxK\' && echo \'hello \']',
                '["--password", "-p"\' tool --clientSecret=[REDACTED] && echo \'hello \']',
                '["--password", "-p"\' tool --clientSecret=\'[REDACTED]\' && echo \'hello \']',
            ),
            (
                "['--password', '-p'' tool --clientSecret='&Q7mSecret991ZxK' && echo 'hello ']",
                "['--password', '-p'' tool --clientSecret=[REDACTED] && echo 'hello ']",
                "['--password', '-p'' tool --clientSecret='[REDACTED]' && echo 'hello ']",
            ),
        ):
            for label, fn in self._surfaces():
                with self.subTest(surface=label, text=text):
                    want = want_st if label == "ST" else want_san
                    got = fn(text)
                    self.assertEqual(got, want)
                    self.assertEqual(fn(got), got)

        # Multi-line list continuations separated by newlines/CRLF/JSON \\n
        # before closing brackets or commas, unquoted trailing args, pipe tails,
        # and adjacent empty-quote word continuations must stay redacted across
        # RT, RD, ST, and stored telemetry rows.
        for text, keep_tokens in (
            (
                '[\n  "--password",\n  "part1"\n  " Zz9SecretToken42 token="\n]',
                (),
            ),
            (
                '[\n  "--password",\n  "part1"\n  " Zz9SecretToken42 token="\r\n]',
                (),
            ),
            (
                json.dumps(
                    {
                        "cmd": (
                            '[\n  "--password",\n  "part1"\n'
                            '  " Zz9SecretToken42 token="\n]'
                        )
                    }
                ),
                (),
            ),
            (
                json.dumps(
                    {
                        "cmd": (
                            '[\n  "--password",\n  "part1"\n'
                            '  " Zz9SecretToken42 token="\n  , "KeepSafeVal88"\n]'
                        )
                    }
                ),
                ("KeepSafeVal88",),
            ),
            (
                json.dumps(
                    {
                        "outer": json.dumps(
                            {
                                "cmd": (
                                    '[\n  "--password",\n  "part1"\n'
                                    '  " Zz9SecretToken42 token="\n  , "KeepSafeVal88"\n]'
                                )
                            }
                        )
                    }
                ),
                ("KeepSafeVal88",),
            ),
            (
                '["--password", "part1" " Zz9SecretToken42 token="]|grep KEEP',
                ("KEEP",),
            ),
            (
                '[\n  "--credentials",\n  "user=alice"\n  " password="\n'
                '  "Zz9SecretToken42",\n  "--host",\n  "db"\n]',
                ("--host", "db"),
            ),
            (
                '["--credentials","part1"\'\'Zz9SecretToken42\'\r\n)',
                (),
            ),
            (
                "['--credentials','part1'''Zz9SecretToken42']",
                (),
            ),
            (
                json.dumps(
                    {"cmd": '["--credentials","part1"""Zz9SecretToken42", "KeepSafeVal88"]'}
                ),
                ("KeepSafeVal88",),
            ),
            # Adjacent string-literal continuations with padded Base64, colons,
            # dashes, punctuation, mixed quotes, multiline, and JSON depths 1-2.
            (
                '["--credentials", "user=alice" " password=" "Zz9SecretToken42=", "--host", "db"]',
                ("--host", "db"),
            ),
            (
                '["--credentials", "user=alice" " password=" "Zz9SecretToken42==", "--host", "db"]',
                ("--host", "db"),
            ),
            (
                '["--credentials", "user=alice" " password:" ":Zz9SecretToken42", "--host", "db"]',
                ("--host", "db"),
            ),
            (
                '["--credentials", "user=alice" " password=" "--Zz9SecretToken42", "--host", "db"]',
                ("--host", "db"),
            ),
            (
                '["--credentials", "user=alice" " password=" "Zz9SecretToken42="]',
                (),
            ),
            (
                '["--credentials", "user=alice" " password=""Zz9SecretToken42=", "--host", "db"]',
                ("--host", "db"),
            ),
            (
                '["--credentials", "user=alice" " password="";Zz9SecretToken42", "--host", "db"]',
                ("--host", "db"),
            ),
            (
                '["--credentials", "user=alice" " password="",Zz9SecretToken42", "--host", "db"]',
                ("--host", "db"),
            ),
            (
                "['--credentials', 'user=alice' ' password=''Zz9SecretToken42=', '--host', 'db']",
                ("--host", "db"),
            ),
            (
                '["--credentials", "user=alice" " password="\'Zz9SecretToken42=\', "--host", "db"]',
                ("--host", "db"),
            ),
            (
                json.dumps(
                    {
                        "cmd": (
                            '["--credentials", "user=alice" " password=" '
                            '"Zz9SecretToken42=", "--host", "db"]'
                        )
                    }
                ),
                ("--host", "db"),
            ),
            (
                json.dumps(
                    {
                        "outer": json.dumps(
                            {
                                "cmd": (
                                    '["--credentials", "user=alice" " password=" '
                                    '"Zz9SecretToken42=", "--host", "db"]'
                                )
                            }
                        )
                    }
                ),
                ("--host", "db"),
            ),
            # Punctuation-prefixed and repeated adjacent empty-quote continuations
            # (odd, even, cross-quote, 7-quote, and trailing empty before comma).
            (
                '["--credentials","part1"""!Zz9SecretToken42", "KeepSafeVal88"]',
                ("KeepSafeVal88",),
            ),
            (
                '["--credentials","part1"""$Zz9SecretToken42", "KeepSafeVal88"]',
                ("KeepSafeVal88",),
            ),
            (
                '["--credentials","part1"""(Zz9SecretToken42", "KeepSafeVal88"]',
                ("KeepSafeVal88",),
            ),
            (
                '["--credentials","part1"""?Zz9SecretToken42", "KeepSafeVal88"]',
                ("KeepSafeVal88",),
            ),
            (
                '["--credentials","part1"""""Zz9SecretToken42", "KeepSafeVal88"]',
                ("KeepSafeVal88",),
            ),
            (
                "['--credentials','part1'''''Zz9SecretToken42', 'KeepSafeVal88']",
                ("KeepSafeVal88",),
            ),
            (
                json.dumps(
                    {
                        "cmd": '["--credentials","part1"""""Zz9SecretToken42", "KeepSafeVal88"]'
                    },
                    separators=(",", ":"),
                ),
                ("KeepSafeVal88",),
            ),
            (
                json.dumps(
                    {
                        "cmd": '["--credentials","part1"""""!Zz9SecretToken42", "KeepSafeVal88"]'
                    },
                    indent=2,
                ),
                ("KeepSafeVal88",),
            ),
            # Multiple empty literals followed by a glued payload must still redact.
            (
                '["--password", "-p" " Zz9SecretToken42 token=""""Zz9SecretToken42", "KeepSafeVal88"]',
                ("KeepSafeVal88",),
            ),
            (
                '["--password", "-p" " Zz9SecretToken42 token="\'\'"Zz9SecretToken42", "KeepSafeVal88"]',
                ("KeepSafeVal88",),
            ),
            (
                '["--password", "-p" " Zz9SecretToken42 token="""""""Zz9SecretToken42", "KeepSafeVal88"]',
                ("KeepSafeVal88",),
            ),
            # Shell operators after closing bracket, glued suffix, and same-quote
            # comma-prefixed third chunks.
            (
                '["--password", "-p" " Zz9SecretToken42 token="] && echo KeepSafeVal88',
                ("KeepSafeVal88",),
            ),
            (
                '["--password", "-p" " Zz9SecretToken42 token="]; echo KeepSafeVal88',
                ("KeepSafeVal88",),
            ),
            (
                '["--password", "-p" " Zz9SecretToken42 token="] | grep KeepSafeVal88',
                ("KeepSafeVal88",),
            ),
            (
                '["--password", "part1" " Zz9SecretToken42 token="_ "k"]',
                (),
            ),
            (
                '["--password", "part1" " Zz9SecretToken42 token=" ", KeepSafeVal88"]',
                (),
            ),
            (
                '["--password", "-p" " Zz9SecretToken42 token=" ", KeepSafeVal88"]',
                (),
            ),
        ):
            for label, fn in self._surfaces():
                with self.subTest(surface=label, text=text[:64]):
                    got = fn(text)
                    self.assertNotIn("Zz9SecretToken42", got)
                    self.assertEqual(fn(got), got)
                    for tok in keep_tokens:
                        self.assertIn(tok, got)
            row = sanitize.sanitize_value({"cmd": text})
            self.assertNotIn("Zz9SecretToken42", row["cmd"])
            for tok in keep_tokens:
                self.assertIn(tok, row["cmd"])

        # Stray-quote controls after unquoted scalar/ident/comment/empty-quote
        # command tails must still preserve trailing commands and short flags.
        for text, keep_tokens in (
            (
                "['--password', '-p'' tool --token=', 123' && echo KeepSafeVal88",
                ("'-p'", "KeepSafeVal88"),
            ),
            (
                "['--password', '-p'' tool --token=', #secret' && echo KeepSafeVal88",
                ("'-p'", "KeepSafeVal88"),
            ),
            (
                "['--password', '-p' ' tool --token=''' && echo KeepSafeVal88",
                ("'-p'", "KeepSafeVal88"),
            ),
            (
                '["--password", "-p" " tool --token=""", "KeepSafeVal88"]',
                ('"-p"', "KeepSafeVal88"),
            ),
            (
                '["--password", "-p" " tool --token="""", "KeepSafeVal88"]',
                ('"-p"', "KeepSafeVal88"),
            ),
            (
                '["--password", "-p" " tool --token=""""", "KeepSafeVal88"]',
                ('"-p"', "KeepSafeVal88"),
            ),
            (
                "['--password', '-p' ' tool --token='' && echo KeepSafeVal88]",
                ("'-p'", "KeepSafeVal88"),
            ),
            (
                '["--password", "-p" " tool --token="" && echo KeepSafeVal88]',
                ('"-p"', "KeepSafeVal88"),
            ),
            (
                "['--password', '-p' ' tool --token='''' && echo KeepSafeVal88",
                ("'-p'", "KeepSafeVal88"),
            ),
            (
                "['--password', '-p' ' tool --token='''''' && echo KeepSafeVal88",
                ("'-p'", "KeepSafeVal88"),
            ),
        ):
            for label, fn in self._surfaces():
                with self.subTest(surface=label, stray=text):
                    got = fn(text)
                    self.assertEqual(fn(got), got)
                    for tok in keep_tokens:
                        self.assertIn(tok, got)

        esc_shell_ctrl = (
            r'["--password", "-p" " tool --token="""\' && echo KeepSafeVal88]'
        )
        for label, fn in self._surfaces():
            with self.subTest(surface=label, stray=esc_shell_ctrl):
                got = fn(esc_shell_ctrl)
                self.assertEqual(fn(got), got)
                self.assertIn('"-p"', got)
                if label in ("RT", "RD"):
                    self.assertIn("KeepSafeVal88", got)

        # Stray-quoted multi-arg tails, escaped single-quoted empty literals,
        # and opposite-quote glued secrets must redact secrets across RT/RD/ST
        # while preserving non-secret short flags.
        for text, keep_tokens in (
            (
                "['--password', '-p' ' tool --token=', 123, Zz9SecretToken42' && echo KeepSafeVal88",
                ("'-p'", "KeepSafeVal88"),
            ),
            (
                "['--password', '-p' ' tool --token=', foo, Zz9SecretToken42' && echo KeepSafeVal88",
                ("'-p'", "KeepSafeVal88"),
            ),
            (
                "['--password', '-p' ' tool --token=', timeout=30, Zz9SecretToken42' && echo KeepSafeVal88",
                ("'-p'", "KeepSafeVal88"),
            ),
            (
                r"'[\'--password\', \'-p\'\'\'\', \'--token\', \'Zz9SecretToken42\']'",
                (r"\'-p\'",),
            ),
            (
                r"'[\'--token\', \'\'\', \'--token\', \'Zz9SecretToken42\']'",
                (),
            ),
            (
                r"'[\'--password\', \'-p\'\'\'\'Zz9SecretToken42\', \'KeepSafeVal88\']'",
                ("KeepSafeVal88",),
            ),
            (
                r"[\'--password\', \'-p\'\'\'\' tool --clientSecret=\'Zz9SecretToken42\']",
                (r"\'-p\'",),
            ),
            (
                "['--password', '-p' ' tool --token='', '--clientSecret', 'Zz9SecretToken42']",
                ("'-p'",),
            ),
            (
                "['--password', 'part1'', '--clientSecret', 'Zz9SecretToken42']",
                (),
            ),
            (
                '["--credentials", "part1"""\'Zz9SecretToken42", "KeepSafeVal88"]',
                (),
            ),
            (
                "['--credentials', 'part1'''\"Zz9SecretToken42', 'KeepSafeVal88']",
                (),
            ),
            (
                json.dumps(
                    {
                        "cmd": (
                            '["--credentials", "part1"""\'Zz9SecretToken42",'
                            ' "KeepSafeVal88"]'
                        )
                    }
                ),
                (),
            ),
            (
                json.dumps(
                    {
                        "cmd": (
                            "['--credentials', 'part1'''\"Zz9SecretToken42',"
                            " 'KeepSafeVal88']"
                        )
                    }
                ),
                (),
            ),
            (
                json.dumps(
                    {
                        "outer": json.dumps(
                            {
                                "cmd": (
                                    '["--api-key", "part1"""\'Zz9SecretToken42",'
                                    ' "KeepSafeVal88"]'
                                )
                            }
                        )
                    }
                ),
                (),
            ),
            (
                json.dumps(
                    {
                        "outer": json.dumps(
                            {
                                "cmd": (
                                    '5" ["--api-key",'
                                    ' "part1"""\'Zz9SecretToken42",'
                                    ' "KeepSafeVal88"]'
                                )
                            }
                        )
                    }
                ),
                (),
            ),
            # Glued non-delimiter suffixes on short-flag continuations must not
            # swallow subsequent sensitive list flags.
            (
                r'["--api-key", "-p"  " safe"\'\'\'\', "--clientSecret", "Zz9SecretToken42"]',
                ('"-p"',),
            ),
            (
                json.dumps(
                    {
                        "cmd": (
                            r'["--api-key", "-p"  " safe"\'\'\'\','
                            r' "--clientSecret", "Zz9SecretToken42"]'
                        )
                    }
                ),
                (r'\"-p\"',),
            ),
            (
                json.dumps(
                    {
                        "outer": json.dumps(
                            {
                                "cmd": (
                                    r'["--api-key", "-p"  " safe"\'\'\'\','
                                    r' "--clientSecret", "Zz9SecretToken42"]'
                                )
                            }
                        )
                    }
                ),
                (r'\\\"-p\\\"',),
            ),
            (
                '["--api-key", "-p" " safe"x, "--clientSecret", "Zz9SecretToken42"]',
                ('"-p"',),
            ),
            (
                "['--api-key', '-p' ' safe'x, '--clientSecret', 'Zz9SecretToken42']",
                ("'-p'",),
            ),
            (
                '["--password", "-p" " safe"x, "--token", "Zz9SecretToken42"]',
                ('"-p"',),
            ),
            (
                r'["--api-key", "-p" " safe"\', "--clientSecret", "Zz9SecretToken42"]',
                ('"-p"',),
            ),
        ):
            for label, fn in self._surfaces():
                with self.subTest(surface=label, reg=text[:72]):
                    got = fn(text)
                    self.assertNotIn("Zz9SecretToken42", got)
                    self.assertEqual(fn(got), got)
                    for tok in keep_tokens:
                        self.assertIn(tok, got)
            row = sanitize.sanitize_value({"cmd": text})
            self.assertNotIn("Zz9SecretToken42", row["cmd"])
            for tok in keep_tokens:
                self.assertIn(tok, row["cmd"])

    def test_safe_telemetry_key_mixed_case_plain_norm_parity(self) -> None:
        self.assertTrue(sanitize._is_safe_telemetry_key("max-TOkens"))
        self.assertTrue(sanitize._is_safe_telemetry_key("TOkens"))
        ghp = "ghp_" + "a1b2c3d4" * 4 + "ef90"
        for text, want in (
            ("x\nmax-TOkens=4096", "x\nmax-TOkens=4096"),
            (
                f"max-TOkens=4096{ghp}",
                "max-TOkens=4096[REDACTED:github-token]",
            ),
        ):
            for label, fn in (
                ("RT", sanitize.redact_text),
                ("RD", lambda t: sanitize.redact_diagnostic(t, 0)),
            ):
                with self.subTest(surface=label, text=text):
                    expected = want if label == "RT" else re.sub(r"[\r\n]+", " ", want)
                    got = fn(text)
                    self.assertEqual(got, expected)
                    self.assertEqual(fn(got), got)

    def test_sq_quoted_key_json_line_continuation_and_quoted_literal_continuation(
        self,
    ) -> None:
        # JSON-encoded shell line continuations and whitespace-separated quoted
        # literals after a single-quoted key must redact across depths 1-3.
        secret = "Zz9SecretToken42"
        leak_payloads = (
            json.dumps(
                {
                    "cmd": (
                        "kubectl --from-literal='password='\\\n"
                        f"{secret} --host db"
                    )
                }
            ),
            json.dumps(
                {
                    "cmd": (
                        "kubectl --from-literal='password='\\\r\n"
                        f"{secret} --host db"
                    )
                }
            ),
            json.dumps(
                {
                    "cmd": (
                        "kubectl --from-literal='password=']\\\n"
                        f"{secret} --host db"
                    )
                }
            ),
            json.dumps(
                {
                    "cmd": (
                        "kubectl --from-literal='password=' \\\n"
                        f"{secret} --host db"
                    )
                }
            ),
            json.dumps(
                {
                    "outer": json.dumps(
                        {
                            "cmd": (
                                "kubectl --from-literal='password='\\\n"
                                f"{secret} --host db"
                            )
                        }
                    )
                }
            ),
            json.dumps({"cmd": f"['--password=' \"{secret}\"]"}),
            json.dumps({"cmd": f"['--password=' \"{secret}\", \"--host\", \"db\"]"}),
            json.dumps(
                {"cmd": f"['--password=' \"{secret}\", \"--host\", \"db\"]"},
                indent=2,
            ),
            json.dumps({"cmd": f"['--password='\n\"{secret}\", \"--host\", \"db\"]"}),
            json.dumps(
                {"cmd": f"['--password='\r\n  \"{secret}\", \"--host\", \"db\"]"}
            ),
            json.dumps({"cmd": f"['--password=' \\\n\"{secret}\"]"}),
            json.dumps({"cmd": f"['--password=' \t \"{secret}\"]"}),
            json.dumps({"cmd": f"['--password=' \"\" \"{secret}\"]"}),
            json.dumps({"cmd": f"['--password=' b\"{secret}\"]"}),
            json.dumps({"cmd": f"['--password=' f\"{secret}\"]"}),
            json.dumps({"cmd": f"['--password=' rb\"{secret}\"]"}),
            json.dumps({"cmd": f"['--password=' $\"{secret}\"]"}),
            json.dumps({"cmd": f"['--password=' # c\n  \"{secret}\"]"}),
            json.dumps(
                {
                    "outer": json.dumps(
                        {"cmd": f"['--password=' \"{secret}\", \"--host\", \"db\"]"}
                    )
                }
            ),
            json.dumps(
                {
                    "outer": json.dumps(
                        {"cmd": f"['--password=' f\"{secret}\", \"--host\", \"db\"]"}
                    )
                }
            ),
            json.dumps(
                {
                    "a": json.dumps(
                        {
                            "outer": json.dumps(
                                {
                                    "cmd": (
                                        f"['--password=' \"{secret}\", "
                                        '"--host", "db"]'
                                    )
                                }
                            )
                        }
                    )
                }
            ),
            f"\"['--password=' \\\"{secret}\\\"]\"",
        )
        for payload in leak_payloads:
            for label, fn in (
                ("RT", sanitize.redact_text),
                ("RD", lambda t: sanitize.redact_diagnostic(t, 0)),
            ):
                with self.subTest(surface=label, payload=payload[:72]):
                    got = fn(payload)
                    self.assertNotIn(secret, got)
                    self.assertEqual(fn(got), got)
                    if label == "RT" and payload.startswith("{"):
                        json.loads(got)
            row = sanitize.sanitize_value({"cmd": payload})
            self.assertNotIn(secret, row["cmd"])

        # Genuine unquoted arguments, real newlines, and closing JSON quotes
        # after single-quoted keys remain intact.
        for control in (
            json.dumps({"cmd": "grep 'token=' f"}),
            json.dumps({"cmd": "grep 'token=' f --host db"}),
            json.dumps({"outer": json.dumps({"cmd": "grep 'token=' f"})}),
            json.dumps({"cmd": "grep 'token='\nnext"}),
            json.dumps({"cmd": "grep 'token=' ", "host": "db"}),
            json.dumps(
                {"outer": json.dumps({"cmd": "grep 'token=' ", "host": "db"})}
            ),
            json.dumps({"cmd": "grep 'token='\n", "host": "db"}),
            json.dumps({"cmd": "['token=', '--host', 'db']"}),
            json.dumps({"outer": json.dumps({"cmd": "['token=',]"})}),
            json.dumps(
                {"a": json.dumps({"outer": json.dumps({"cmd": "['token=']"})})}
            ),
        ):
            for label, fn in (
                ("RT", sanitize.redact_text),
                ("RD", lambda t: sanitize.redact_diagnostic(t, 0)),
            ):
                with self.subTest(surface=label, control=control):
                    got = fn(control)
                    self.assertEqual(got, control)
                    self.assertEqual(fn(got), got)

    def test_established_credential_punct_continuation_and_stray_quote_controls(
        self,
    ) -> None:
        # Punctuation-starting adjacent continuations after an established
        # credential must stay masked across quoting styles, JSON wrapping,
        # and all three redaction surfaces.
        for text, secret in (
            (
                '["curl", "--cookie", "lang=en""; sessionid=DemoSession42; '
                'csrftoken=" + csrf, url]',
                "DemoSession42",
            ),
            (
                "['curl', '--cookie', 'lang=en''; sessionid=DemoSession42; "
                "csrftoken=' + csrf, url]",
                "DemoSession42",
            ),
            (
                json.dumps(
                    {
                        "cmd": (
                            '["curl", "--cookie", "lang=en""; '
                            'sessionid=DemoSession42; csrftoken=" + csrf, url]'
                        )
                    }
                ),
                "DemoSession42",
            ),
            (
                json.dumps(
                    {
                        "outer": json.dumps(
                            {
                                "cmd": (
                                    '["curl", "--cookie", "lang=en""; '
                                    'sessionid=DemoSession42; csrftoken=" + '
                                    "csrf, url]"
                                )
                            }
                        )
                    }
                ),
                "DemoSession42",
            ),
            (
                '["curl", "--cookie", "lang=en""; sessionid=DemoSession42; '
                'csrftoken=" + csrf, "unclosed',
                "DemoSession42",
            ),
            (
                '["cmd", "--credentials", "user=alice"", role=SuperSec42, '
                'csrftoken=" + tok, url]',
                "SuperSec42",
            ),
            (
                '["cmd", "--credentials", "user=alice"", DemoVal42; '
                'password=" + pw, url]',
                "DemoVal42",
            ),
            (
                "['cmd', '--credentials', 'user=alice'', DemoVal42, "
                "csrftoken=' + tok, url]",
                "DemoVal42",
            ),
            (
                json.dumps(
                    {
                        "c": (
                            '["cmd", "--credentials", "user=alice"", '
                            'DemoVal42, csrftoken=" + tok, url]'
                        )
                    }
                ),
                "DemoVal42",
            ),
            (
                '["cmd", "--credentials", "user=alice""&& DemoVal42; '
                'password=" + pw, url]',
                "DemoVal42",
            ),
            (
                '["cmd", "--credentials", "user=alice""|| DemoVal42; '
                'password=" + pw, url]',
                "DemoVal42",
            ),
            (
                '["cmd", "--credentials", "user=alice""| DemoVal42; '
                'password=" + pw, url]',
                "DemoVal42",
            ),
        ):
            for label, fn in self._surfaces():
                with self.subTest(surface=label, text=text[:64]):
                    got = fn(text)
                    self.assertNotIn(secret, got)
                    self.assertEqual(fn(got), got)
                    if label == "RT" and text.startswith("{"):
                        json.loads(got)
            row = sanitize.sanitize_value({"cmd": text})
            self.assertNotIn(secret, row["cmd"])

        # Three (or more) adjacent string literals without spaces after an
        # established credential must stay fully masked through every
        # confirmed literal while preserving following separate arguments.
        for text, secrets, keep in (
            (
                '["curl", "--cookie", "lang=en""; sessionid=DemoSess42"'
                '"; csrftoken=DemoCsrf99", "--host", "example.com"]',
                ("DemoSess42", "DemoCsrf99"),
                ("--host", "example.com"),
            ),
            (
                "['curl', '--cookie', 'lang=en''; sessionid=DemoSess42'"
                "'; csrftoken=DemoCsrf99', '--host', 'example.com']",
                ("DemoSess42", "DemoCsrf99"),
                ("--host", "example.com"),
            ),
            (
                '["curl", "--cookie", "lang=en"", sessionid=DemoSess42"'
                '", token=DemoCsrf99", "--host", "example.com"]',
                ("DemoSess42", "DemoCsrf99"),
                ("--host", "example.com"),
            ),
            (
                "['curl', '--cookie', 'lang=en'', sessionid=DemoSess42'"
                "', token=DemoCsrf99', '--host', 'example.com']",
                ("DemoSess42", "DemoCsrf99"),
                ("--host", "example.com"),
            ),
            (
                json.dumps(
                    {
                        "cmd": (
                            '["curl", "--cookie", "lang=en""; '
                            'sessionid=DemoSess42""; csrftoken=DemoCsrf99", '
                            '"--host", "example.com"]'
                        )
                    }
                ),
                ("DemoSess42", "DemoCsrf99"),
                ("--host", "example.com"),
            ),
            (
                r"'[\'curl\', \'--cookie\', \'lang=en\'\'; "
                r"sessionid=DemoSess42\'\'; csrftoken=DemoCsrf99\', "
                r"\'--host\', \'example.com\']'",
                ("DemoSess42", "DemoCsrf99"),
                ("--host", "example.com"),
            ),
        ):
            self.assertEqual(
                [(s, e) for s, e, *_ in sanitize._collect_list_flag_spans(text, ())],
                bigquery_rest._diag_list_flag_values(text),
            )
            for label, fn in self._surfaces():
                with self.subTest(surface=label, multi_lit=text[:64]):
                    got = fn(text)
                    for secret in secrets:
                        self.assertNotIn(secret, got)
                    for token in keep:
                        self.assertIn(token, got)
                    self.assertEqual(fn(got), got)
                    if label == "RT" and text.startswith("{"):
                        json.loads(got)
            row = sanitize.sanitize_value({"cmd": text})
            for secret in secrets:
                self.assertNotIn(secret, row["cmd"])
            for token in keep:
                self.assertIn(token, row["cmd"])
            self.assertEqual(sanitize.sanitize_value(row), row)

        # Stray quotes before separate quoted arguments, assignments, or shell
        # commands must still terminate the prior credential cleanly.
        for text, secret, keep in (
            (
                '["--password", "x"", "--clientSecret", "Zz9SecretToken42"]',
                "Zz9SecretToken42",
                (),
            ),
            (
                '["--password", "x"", "--clientSecret", "Zz9SecretToken42", "unclosed',
                "Zz9SecretToken42",
                (),
            ),
            (
                '["--password", "x"", token="Zz9SecretToken42"]',
                "Zz9SecretToken42",
                (),
            ),
            (
                '["--password", "x""; password="Zz9SecretToken42"]',
                "Zz9SecretToken42",
                (),
            ),
            (
                json.dumps(
                    {
                        "cmd": (
                            '["--password", "part1"    ","--token", '
                            '"Zz9SecretToken42"]'
                        )
                    }
                ),
                "Zz9SecretToken42",
                (),
            ),
            (
                '["--password", "user=alice" "" \'\'\'&& "--token", "Zz9SecretToken42"]',
                "Zz9SecretToken42",
                (),
            ),
            # Valid non-flag-first comma-prefixed continuations with trailing key=.
            (
                '["--password", "part1"", Zz9SecretToken42 token=", 123]',
                "Zz9SecretToken42",
                (),
            ),
            (
                "['--password', 'part1'', Zz9SecretToken42 token=', 123]",
                "Zz9SecretToken42",
                (),
            ),
            (
                json.dumps(
                    {"cmd": '["--password", "part1"", Zz9SecretToken42 token=", 123]'}
                ),
                "Zz9SecretToken42",
                (),
            ),
            (
                '["--password", "part1"", Zz9SecretToken42 token=" && echo KeepSafeVal88',
                "Zz9SecretToken42",
                ("KeepSafeVal88",),
            ),
            (
                "['--password', 'part1'', Zz9SecretToken42 token=' && echo KeepSafeVal88",
                "Zz9SecretToken42",
                ("KeepSafeVal88",),
            ),
            # Flag-first empty-pair step-through and whitespace-separated stray
            # quotes must preserve the short flag and mask subsequent secrets.
            (
                "['--password', '-p'''' tool --token='&Zz9SecretToken42' && echo KeepSafeVal88]",
                "Zz9SecretToken42",
                ("'-p'", "KeepSafeVal88"),
            ),
            (
                '["--password", "-p"""" tool --token="&Zz9SecretToken42" && echo KeepSafeVal88]',
                "Zz9SecretToken42",
                ('"-p"', "KeepSafeVal88"),
            ),
            (
                json.dumps(
                    {
                        "cmd": (
                            "['--password', '-p'''' tool "
                            "--token='&Zz9SecretToken42' && echo KeepSafeVal88]"
                        )
                    }
                ),
                "Zz9SecretToken42",
                ("'-p'", "KeepSafeVal88"),
            ),
            (
                "['--password', '-p''' ', '--token', 'Zz9SecretToken42']",
                "Zz9SecretToken42",
                ("'-p'",),
            ),
            (
                '["--password", "-p""" ", "--token", "Zz9SecretToken42"]',
                "Zz9SecretToken42",
                ('"-p"',),
            ),
            (
                json.dumps(
                    {"cmd": "['--password', '-p''' ', '--token', 'Zz9SecretToken42']"}
                ),
                "Zz9SecretToken42",
                ("'-p'",),
            ),
            (
                "['--password', '-p' ', '--token', 'Zz9SecretToken42']",
                "Zz9SecretToken42",
                ("'-p'",),
            ),
            (
                '["--password", "-p" ", "--token", "Zz9SecretToken42"]',
                "Zz9SecretToken42",
                ('"-p"',),
            ),
            (
                "['--password', '-p'\n', '--token', 'Zz9SecretToken42']",
                "Zz9SecretToken42",
                ("'-p'",),
            ),
            (
                "['--password', '-p' '; --token='&Zz9SecretToken42' && echo KeepSafeVal88]",
                "Zz9SecretToken42",
                ("'-p'", "KeepSafeVal88"),
            ),
            (
                "['--password', '-p' ', Zz9SecretToken42', 'KeepSafeVal88']",
                "Zz9SecretToken42",
                ("KeepSafeVal88",),
            ),
            (
                '["--password", "-p""", KeepSafeVal88"]',
                None,
                ('"-p"', "KeepSafeVal88"),
            ),
            (
                '["--password", "-p"\'\'\' tool --token="Zz9SecretToken42" && echo KeepSafeVal88]',
                "Zz9SecretToken42",
                ('"-p"', "KeepSafeVal88"),
            ),
        ):
            for label, fn in self._surfaces():
                with self.subTest(surface=label, stray=text[:64]):
                    got = fn(text)
                    if secret is not None:
                        self.assertNotIn(secret, got)
                    for tok in keep:
                        self.assertIn(tok, got)
                    self.assertEqual(fn(got), got)

    def test_escaped_sq_empty_glue_and_sq_key_allowlist_regressions(self) -> None:
        secret = "Zz9SecretToken42"
        # Escaped single-quote list-chunk continuations across post-string
        # delimiter starters and glued suffixes.
        for ch in ("&", ")", ",", ".", ";", ">", "]", "\\", "|", "}", " ", '"'):
            payload = (
                f"'[\\'--password\\', \\'-p\\'\\'\\'\\'{ch}{secret}\\', "
                "\\'KeepSafeVal88\\']'"
            )
            for label, fn in self._surfaces():
                with self.subTest(surface=label, ch=ch):
                    got = fn(payload)
                    self.assertNotIn(secret, got)
                    self.assertIn("KeepSafeVal88", got)
                    self.assertEqual(fn(got), got)
            row = sanitize.sanitize_value({"cmd": payload})
            self.assertNotIn(secret, row["cmd"])
            self.assertIn("KeepSafeVal88", row["cmd"])

        for text, keep_tokens in (
            (
                r"'[\'--password\', \'-p\' \' a!\'\'Zz9SecretToken42\', \'KeepSafeVal88\']'",
                ("KeepSafeVal88",),
            ),
            (
                r"'[\'--password\', \'-p\'\'\'\'&, \'--token\', \'Zz9SecretToken42\']'",
                (),
            ),
            # Empty same-quote literals with glued suffixes after short flags.
            (
                '["--api-key", "-p" " safe""x, "--clientSecret", "Zz9SecretToken42"]',
                ('"-p"',),
            ),
            (
                '["--api-key", "-p" " safe"""x, "--clientSecret", "Zz9SecretToken42"]',
                ('"-p"',),
            ),
            (
                '["--api-key", "-p" " safe""""x, "--clientSecret", "Zz9SecretToken42"]',
                ('"-p"',),
            ),
            (
                '["--api-key", "-p" " safe"""""x, "--clientSecret", "Zz9SecretToken42"]',
                ('"-p"',),
            ),
            (
                '["--api-key", "-p"""x, "--clientSecret", "Zz9SecretToken42"]',
                ('"-p"',),
            ),
            (
                "['--api-key', '-p' ' safe'''x, '--clientSecret', 'Zz9SecretToken42']",
                ("'-p'",),
            ),
            (
                json.dumps(
                    {
                        "cmd": (
                            '["--api-key", "-p" " safe"""""x, '
                            '"--clientSecret", "Zz9SecretToken42"]'
                        )
                    }
                ),
                (r'\"-p\"',),
            ),
            (
                json.dumps(
                    {
                        "outer": json.dumps(
                            {
                                "cmd": (
                                    '["--api-key", "-p" " safe"""""x, '
                                    '"--clientSecret", "Zz9SecretToken42"]'
                                )
                            }
                        )
                    }
                ),
                (r'\\\"-p\\\"',),
            ),
            (
                '["--api-key", "-p" " part1"""Zz9SecretToken42", "KeepSafeVal88"]',
                ("KeepSafeVal88",),
            ),
        ):
            for label, fn in self._surfaces():
                with self.subTest(surface=label, text=text[:64]):
                    got = fn(text)
                    self.assertNotIn(secret, got)
                    self.assertEqual(fn(got), got)
                    for tok in keep_tokens:
                        self.assertIn(tok, got)
                    if label == "RT" and text.startswith("{"):
                        json.loads(got)
            row = sanitize.sanitize_value({"cmd": text})
            self.assertNotIn(secret, row["cmd"])
            for tok in keep_tokens:
                self.assertIn(tok, row["cmd"])

        # Expression operators, non-whitespace-delimited tokens, and prefixed
        # quoted literals after single-quoted keys inside JSON strings must
        # fail closed rather than stop redaction.
        for body in (
            f"['--password=' + \"{secret}\"]",
            f"['--password=' % \"{secret}\"]",
            f"['--password=' , \"{secret}\"]",
            f"['--password=' (\"{secret}\")]",
            f"['--password=' = \"{secret}\"]",
            f"grep 'token=' f!{secret}Q --host db",
            f"grep 'token=' f&{secret} --host db",
            f"['--password=' ff\"{secret}\"]",
            f"['--password=' $var\"{secret}\"]",
            f"['--password=' f \"{secret}\"]",
            f"['--password=' f $\"{secret}\"]",
            f"['--password=' f b\"{secret}\"]",
            f"['--password=' f r\"{secret}\"]",
            f"['--password=' t\"{secret}\", \"--host\", \"db\"]",
            f"['--password=' T\"{secret}\", \"--host\", \"db\"]",
            f"['--password=' rt\"{secret}\", \"--host\", \"db\"]",
            f"['--password=' tr\"{secret}\", \"--host\", \"db\"]",
            f"['--password=' if anon else \"{secret}\"]",
            f"['--password=' env or \"{secret}\"]",
            f"['--password=' f r \"{secret}\"]",
            f"kubectl --from-literal='password=' f --host \"{secret}\"",
            f"grep 'token=' -e pat + \"{secret}\"",
            f"grep 'token=' -r -n f!{secret}Q --host db",
            f"['--password=' a b f\"{secret}\"]",
            f"['--password=' a b t\"{secret}\", \"--host\", \"db\"]",
            f"['--password=' a b rt\"{secret}\", \"--host\", \"db\"]",
            f"['--password=' f\t\"{secret}\"]",
            f"['--password=' f \t\"{secret}\"]",
            f"['--password=' f\n\"{secret}\"]",
            f"['--password=' f\r\n\"{secret}\"]",
            f"grep 'token=' f\necho \"{secret}\"",
        ):
            for payload in (
                json.dumps({"cmd": body}),
                json.dumps({"outer": json.dumps({"cmd": body})}),
            ):
                for label, fn in (
                    ("RT", sanitize.redact_text),
                    ("RD", lambda t: sanitize.redact_diagnostic(t, 0)),
                ):
                    with self.subTest(surface=label, body=body[:48]):
                        got = fn(payload)
                        self.assertNotIn(secret, got)
                        self.assertEqual(fn(got), got)
                        if label == "RT":
                            json.loads(got)
                row = sanitize.sanitize_value({"cmd": payload})
                self.assertNotIn(secret, row["cmd"])

        # Plain multi-token controls after single-quoted keys stay intact.
        for control in (
            json.dumps({"cmd": "grep 'token=' f file2"}),
            json.dumps({"cmd": "grep 'token=' f --host db"}),
            json.dumps({"cmd": "grep 'token=' f\nnext"}),
            json.dumps({"cmd": "grep 'token=' f\tfile2"}),
            json.dumps({"cmd": "grep 'token=' f; echo done"}),
            json.dumps({"outer": json.dumps({"cmd": "grep 'token=' f file2"})}),
            json.dumps({"outer": json.dumps({"cmd": "grep 'token=' f --host db"})}),
        ):
            for label, fn in (
                ("RT", sanitize.redact_text),
                ("RD", lambda t: sanitize.redact_diagnostic(t, 0)),
            ):
                with self.subTest(surface=label, control=control):
                    got = fn(control)
                    self.assertEqual(got, control)
                    self.assertEqual(fn(got), got)

        # Standalone multiline diagnostic redaction must re-scan after line
        # break normalization so pass 1 masks and pass 2 stays idempotent.
        for nl in ("\n", "\r\n", "\u2028", "\u2029"):
            multiline_payload = (
                f"['--api-key', '--other'[\\' \\{nl}\"{secret}\"'''']"
            )
            for label, fn in (
                ("RD", lambda t: sanitize.redact_diagnostic(t, 0)),
                ("ST", self._standalone),
            ):
                with self.subTest(surface=label, nl=repr(nl)):
                    got = fn(multiline_payload)
                    self.assertNotIn(secret, got)
                    self.assertEqual(fn(got), got)

    def test_standalone_diag_glued_newline_and_redacted_marker_idempotency(
        self,
    ) -> None:
        # Evaluating line-break rescan after pass 1 preserves single-newline
        # glued key boundaries without trusting literal [REDACTED] tokens in
        # untrusted input.
        import bigquery_rest

        for case in (
            'password="v1"\'ab; token=\nS3cr3tVal2 y',
            "password='v1'\"ab; token:\n'S3cr3tVal2' y",
        ):
            with self.subTest(case=case):
                got = self._standalone(case)
                self.assertNotIn("S3cr3t", got)
                self.assertIn("ab; token", got)
                self.assertTrue(got.endswith(" y"))
                second = self._standalone(got)
                self.assertNotIn("S3cr3t", second)
                self.assertEqual(self._standalone(second), second)

        multi_nl = 'password="v1"\'ab; token=\nS3cr3tVal2\ny'
        for alone in (False, True):
            with self.subTest(case="multi_nl", alone=alone):
                fn = (
                    self._standalone
                    if alone
                    else lambda s: bigquery_rest.redact_diagnostic(s, 0)
                )
                got = fn(multi_nl)
                self.assertNotIn("S3cr3t", got)
                if not alone:
                    self.assertIn("ab; token", got)
                    self.assertTrue(got.endswith(" y"))
                self.assertEqual(fn(got), got)

        # Literal [REDACTED] substrings inside glued single-quoted values must
        # fail closed rather than stopping redaction of adjacent values.
        for case in (
            'password="S3cr3tVal1"\'S3cr3tVal2; token=[REDACTED]\'',
            'password="S3cr3tVal1"\'S3cr3tVal2; token=[REDACTED]',
            'password="v1"\'S3cr3tVal2; token=[REDACTED]\'',
            'password="v1"\'S3cr3tVal2; token=[REDACTED]',
            'password="v1"\'ab; token=[REDACTED] S3cr3tVal2\'',
            'password="v1"\'ab; token=[REDACTED] S3cr3tVal2',
            'password="v1"\'S3cr3tVal2, api_key:[REDACTED]\'',
            'password="v1"\'S3cr3tVal2& token=[REDACTED]',
            'password="v1"\'ab; [REDACTED] S3cr3tVal2\'',
            'password="v1"\'[REDACTED]S3cr3tVal2\'',
            'password="v1"\'ab; [REDACTED] token="S3cr3tVal2" y',
            'password="v1"\'ab; token=[REDACTED]S3cr3tVal2 y',
        ):
            with self.subTest(literal_marker=case):
                got = self._standalone(case)
                self.assertNotIn("S3cr3t", got)
                self.assertEqual(self._standalone(got), got)
                san_got = sanitize.redact_diagnostic(case, 0)
                self.assertNotIn("S3cr3t", san_got)

    def test_glued_delim_and_sq_key_semicolon_indent_regressions(self) -> None:
        secret = "Zz9SecretToken42"
        other_secret = "Qq8OtherSecret99"

        # Glued empty-literal list chunks after short flags must keep masking
        # unclosed payloads before list delimiters while colliding only on
        # genuine sensitive flags, sensitive keys, or shell chains.
        glued_cases = (
            (f'["--password", "-p"""{secret}]', ()),
            (f'["--api-key", "-p"\'\'{secret}, "ok"]', ()),
            (f'["--api-key", "-p" " safe""{secret}, "ok"]', ()),
            (f'["--password", "-p"""{secret}, "--host", "db"]', ()),
            (
                f'["--api-key", "-p"\'\'{secret}, "--host", "db", "--token", "{other_secret}"]',
                (),
            ),
            (
                f'["--api-key", "-p" " safe""{secret}, "--host", "db", "--token", "{other_secret}"]',
                (),
            ),
            (
                f'["--api-key", "-p"""x, "--clientSecret", "{secret}"]',
                ('"-p"',),
            ),
            # Escaped single-quote chunks followed by unescaped flags or chains.
            (
                rf"'[\'--password\', \'-p\' \' a!\'\', '--token', '{secret}']'",
                (r"\'-p\'",),
            ),
            (
                rf"'[\'--password\', \'-p\' \' safe\'\', '--token', '{secret}']'",
                (r"\'-p\'",),
            ),
            (
                rf"'[\'--password\', \'-p\' \' a!\'\'\'\', '--token', '{secret}']'",
                (r"\'-p\'",),
            ),
            (
                rf"'[\'--password\', \'-p\' \', '--token', '{secret}']'",
                (r"\'-p\'",),
            ),
            (
                rf"'[\'--password\', \'-p\' \' a!\'\', \"--token\", \"{secret}\"]'",
                (r"\'-p\'",),
            ),
            (
                rf"'[\'--password\', \'-p\' \' a!\'\'] && tool --token='{secret}' '",
                (r"\'-p\'",),
            ),
            (
                rf"'[\'--password\', \'-p\' \' a!\'\'] | tool --token='{secret}' '",
                (r"\'-p\'",),
            ),
            (
                rf"'[\'--password\', \'-p\' \' a!\'\'{secret}]'",
                (),
            ),
            # JSON-wrapped depth-1 and depth-2 forms.
            (json.dumps({"cmd": f'["--password", "-p"""{secret}]'}), ()),
            (
                json.dumps(
                    {
                        "outer": json.dumps(
                            {"cmd": f'["--api-key", "-p" " safe""{secret}, "ok"]'}
                        )
                    }
                ),
                (),
            ),
        )
        for text, keep_tokens in glued_cases:
            for label, fn in self._surfaces():
                with self.subTest(surface=label, text=text[:64]):
                    got = fn(text)
                    self.assertNotIn(secret, got)
                    self.assertNotIn(other_secret, got)
                    self.assertEqual(fn(got), got)
                    for tok in keep_tokens:
                        self.assertIn(tok, got)
                    if label == "RT" and text.startswith("{"):
                        json.loads(got)
            row = sanitize.sanitize_value({"cmd": text})
            self.assertNotIn(secret, row["cmd"])
            self.assertNotIn(other_secret, row["cmd"])
            for tok in keep_tokens:
                self.assertIn(tok, row["cmd"])

        # Semicolon-chained trailing quoted secrets after single-quoted keys
        # inside JSON strings must fail closed across compact, pretty-printed,
        # and nested JSON forms.
        semi_secret_obj = {
            "before": "it's ok",
            "cmd": f'grep \'token=\' f; echo "{secret}"',
            "after": "can't drop KeepSafeVal88",
        }
        for payload, keep_tokens in (
            (json.dumps(semi_secret_obj), ("KeepSafeVal88",)),
            (json.dumps(semi_secret_obj, indent=2), ("KeepSafeVal88",)),
            (
                json.dumps({"outer": json.dumps(semi_secret_obj)}),
                ("KeepSafeVal88",),
            ),
            (
                json.dumps(
                    {
                        "cmd": (
                            f'grep \'token=\' f; ["--password", "x"]; echo "{secret}"'
                        )
                    }
                ),
                (),
            ),
            (
                json.dumps(
                    {
                        "cmd": (
                            f'[\'--password=\' f; ["--token", "x"], "{secret}"]'
                        )
                    }
                ),
                (),
            ),
            (
                json.dumps(
                    {
                        "cmd": (
                            f'grep \'token=\' f; ["--password", "x"]|grep "{secret}"'
                        )
                    }
                ),
                (),
            ),
        ):
            for label, fn in (
                ("RT", sanitize.redact_text),
                ("RD", lambda t: sanitize.redact_diagnostic(t, 0)),
            ):
                with self.subTest(surface=label, semi=payload[:64]):
                    got = fn(payload)
                    self.assertNotIn(secret, got)
                    self.assertEqual(fn(got), got)
                    for tok in keep_tokens:
                        self.assertIn(tok, got)
                    if label == "RT":
                        json.loads(got)
            row = sanitize.sanitize_value({"cmd": payload})
            self.assertNotIn(secret, row["cmd"])
            for tok in keep_tokens:
                self.assertIn(tok, row["cmd"])

        # Pretty-printed indent=2 JSON strings ending with benign single-quoted
        # key commands must remain intact across RT, RD, and sanitize_value.
        for control in (
            json.dumps({"cmd": "grep 'token=' f", "note": "plain"}, indent=2),
            json.dumps(
                {"cmd": "grep 'token=' f; echo done", "note": "plain"}, indent=2
            ),
            json.dumps(
                {"cmd": "grep 'token=' f\tfile2", "note": "plain"}, indent=2
            ),
        ):
            with self.subTest(indent_control=control[:64]):
                got_rt = sanitize.redact_text(control)
                self.assertEqual(got_rt, control)
                self.assertEqual(sanitize.redact_text(got_rt), got_rt)
                got_rd = sanitize.redact_diagnostic(control, 0)
                self.assertEqual(got_rd, " ".join(control.split()))
                self.assertEqual(sanitize.redact_diagnostic(got_rd, 0), got_rd)
                row = sanitize.sanitize_value({"cmd": control})
                self.assertEqual(row["cmd"], control)

    def test_cross_quote_flag_swallow_cache_cap_and_linear_empty_runs(self) -> None:
        secret = "Zz9SecretToken42"
        other_secret = "SecretOne99"

        # Cross-quote short-flag continuations must stop before a subsequent
        # sensitive list flag instead of swallowing it across all four surfaces.
        cross_quote_cases = (
            f'["--password", "-p" \'x, "--token", "users\' {secret}"]',
            f"['--password', '-p' \"x, '--token', 'a\" {secret}']",
            f'["--password", "-p" \'x, "--token", "part1"\', {secret}\']',
            f'["--password", "-p" \'x, "--host", "h", "--token", "users\' {secret}"]',
            f'["--password", "-p" \'x, "--host", "--token", "users\' {secret}"]',
            f'["--password", "-p" \'{other_secret}\', "--token", "{secret}"]',
            json.dumps(
                {"cmd": f'["--password", "-p" \'x, "--token", "users\' {secret}"]'}
            ),
            json.dumps(
                {"cmd": f"['--password', '-p' \"x, '--token', 'a\" {secret}']"}
            ),
            json.dumps(
                {"cmd": f'["--password", "-p" \'x, "--token", "part1"\', {secret}\']'}
            ),
            json.dumps(
                {
                    "outer": json.dumps(
                        {
                            "cmd": (
                                f'["--password", "-p" \'x, "--token", "users\' {secret}"]'
                            )
                        }
                    )
                }
            ),
            # Cache-limit isolation: an earlier list flag scanning glued empty
            # chunks must not poison chunk_close_cache for a subsequent flag.
            f'["--token", "-x" \'\'\'{secret},x\']',
            f'["--password", "-p" \'foo, "--token", "-x" \'\'\'{secret},x\']',
            f'["--password", "-p" \'foo, "--host", "h", "--token", "-x" \'\'\'{secret},x\']',
            json.dumps(
                {
                    "cmd": (
                        f'["--password", "-p" \'foo, "--token", "-x" \'\'\'{secret},x\']'
                    )
                }
            ),
        )
        for text in cross_quote_cases:
            for label, fn in self._surfaces():
                with self.subTest(surface=label, text=text[:64]):
                    got = fn(text)
                    self.assertNotIn(secret, got)
                    self.assertNotIn(other_secret, got)
                    self.assertEqual(fn(got), got)
                    if label == "RT" and text.startswith("{"):
                        json.loads(got)
            row = sanitize.sanitize_value({"cmd": text})
            self.assertNotIn(secret, row["cmd"])
            self.assertNotIn(other_secret, row["cmd"])

        # Glued semicolon without a following space after a single-quoted key
        # inside JSON strings must still fail closed across compact, indent=2,
        # and nested JSON payloads.
        glued_semi_obj = {
            "before": "it's ok",
            "cmd": f'grep \'token=\' f;echo "{secret}"',
            "after": "can't drop KeepSafeVal88",
        }
        for payload in (
            json.dumps(glued_semi_obj),
            json.dumps(glued_semi_obj, indent=2),
            json.dumps({"outer": json.dumps(glued_semi_obj)}),
        ):
            for label, fn in (
                ("RT", sanitize.redact_text),
                ("RD", lambda t: sanitize.redact_diagnostic(t, 0)),
            ):
                with self.subTest(surface=label, glued_semi=payload[:64]):
                    got = fn(payload)
                    self.assertNotIn(secret, got)
                    self.assertIn("KeepSafeVal88", got)
                    self.assertEqual(fn(got), got)
                    if label == "RT":
                        json.loads(got)
            row = sanitize.sanitize_value({"cmd": payload})
            self.assertNotIn(secret, row["cmd"])
            self.assertIn("KeepSafeVal88", row["cmd"])

        # Long escaped empty single-quote runs and alternating/repeated empty
        # quote runs must stay functional and idempotent across all surfaces.
        n_pairs = 250
        long_empty_cases = (
            r"'[\'--password\', \'-p\'" + (r"\'\'" * n_pairs) + r" \'x\']'",
            '["--password", "-p"' + ('""\'\'' * n_pairs) + ' "x"]',
            "['--password', '-p'" + ('\'\'""' * n_pairs) + " 'x']",
            '["--password", "-p"' + ('""\'\'""' * n_pairs) + ' "x"]',
            '["--password", "-p"' + ('""' * n_pairs) + 'x]',
        )
        for text in long_empty_cases:
            for label, fn in self._surfaces():
                with self.subTest(surface=label, empty_run=text[:48]):
                    got = fn(text)
                    self.assertEqual(fn(got), got)

    def test_same_quote_embedded_key_prefix_truncation_and_glued_delimiters(
        self,
    ) -> None:
        secret1 = "FirstSecret11"
        secret2 = "Kz7Pr319Sec91"
        secret3 = "Zz9SecretToken42"

        cases = (
            # Same-quote continuations before a nested sensitive list flag.
            (
                f"['--password', '-p' 'x, \"--token\", \"users' {secret2}\"']",
                (secret2,),
            ),
            (
                json.dumps(
                    {
                        "cmd": (
                            f"['--password', '-p' 'x, \"--token\", \"users' {secret2}\"']"
                        )
                    }
                ),
                (secret2,),
            ),
            (
                f"['--password', '-p' 'x, \"--token\", \"a', '{secret3}']",
                (secret3,),
            ),
            # Cross-quote continuation before an embedded key assignment.
            (
                f'["--password", "-p" \'x; token="users\' {secret2}"\']',
                (secret2,),
            ),
            (
                json.dumps(
                    {"cmd": f'["--password", "-p" \'x; token="users\' {secret2}"\']'}
                ),
                (secret2,),
            ),
            # Dual-secret prefix truncation (closed and unclosed cross-quote).
            (
                f'["--password", "-p" \'{secret1}, "--token", "{secret2}"\']',
                (secret1, secret2),
            ),
            (
                json.dumps(
                    {
                        "cmd": (
                            f'["--password", "-p" \'{secret1}, "--token", "{secret2}"\']'
                        )
                    }
                ),
                (secret1, secret2),
            ),
            (
                f'["--password", "-p" \'{secret1}", "--token", "{secret2}"]',
                (secret1, secret2),
            ),
            (
                json.dumps(
                    {
                        "cmd": (
                            f'["--password", "-p" \'{secret1}", "--token", "{secret2}"]'
                        )
                    }
                ),
                (secret1, secret2),
            ),
            # Empty-pair glued text starting directly with a sensitive flag/key.
            (f'["--password", "-p"""--token "&{secret2}"]', (secret2,)),
            (f'["--password", "-p""""--token "&{secret2}"]', (secret2,)),
            (f'["--password", "-p"""token="&{secret2}"]', (secret2,)),
            (f'["--password", "-p"""""token="&{secret2}"]', (secret2,)),
            # Escaped single-quote glued command chain containing a sensitive flag.
            (
                r"'[\'--password\', \'-p\' \' a!\'\'; tool --token='"
                + secret2
                + "' '",
                (secret2,),
            ),
            # Semicolon-delimited quoted sensitive list flags after glued empty runs.
            (f'["--password", "-p"""a; "--token", "{secret3}"]', (secret3,)),
            (
                f'["--password", "-p" \'\'\'x, ; "--token", "!{secret2}" \']',
                (secret2,),
            ),
            # Controls: trailing key= continuation and attacker-injected [REDACTED].
            (
                f"['--password', '-p' 'foo token=' '{secret3}']",
                (secret3,),
            ),
            (
                f'["--api-key", "-p"\'\'{secret1}, "--token", "[REDACTED]"]',
                (secret1,),
            ),
        )
        for text, secrets in cases:
            self.assertEqual(
                [(s, e) for s, e, *_ in sanitize._collect_list_flag_spans(text, ())],
                bigquery_rest._diag_list_flag_values(text),
            )
            for label, fn in self._surfaces():
                with self.subTest(surface=label, text=text[:64]):
                    got = fn(text)
                    for secret in secrets:
                        self.assertNotIn(secret, got)
                    self.assertEqual(fn(got), got)
                    if label == "RT" and text.startswith("{"):
                        json.loads(got)
            row = sanitize.sanitize_value({"cmd": text})
            for secret in secrets:
                self.assertNotIn(secret, row["cmd"])
            self.assertEqual(sanitize.sanitize_value(row), row)

        # Multi-field JSON payload with embedded --token must remain valid JSON
        # and strictly idempotent across all surfaces without harming siblings.
        idem_payload = json.dumps(
            {
                "before": "it's ok",
                "cmd": f'["--password", "-p" \'x, --token "\'{secret2}""]',
                "after": "Safe",
            }
        )
        for label, fn in self._surfaces():
            with self.subTest(surface=label, idem="json_embedded_flag"):
                got = fn(idem_payload)
                self.assertNotIn(secret2, got)
                self.assertEqual(fn(got), got)
                if label == "RT":
                    parsed = json.loads(got)
                    self.assertEqual(parsed["before"], "it's ok")
                    self.assertEqual(parsed["after"], "Safe")
        row = sanitize.sanitize_value({"cmd": idem_payload})
        self.assertNotIn(secret2, row["cmd"])
        self.assertEqual(sanitize.sanitize_value(row), row)

    def test_list_flag_glue_guards_and_linear_scan_invariants(self) -> None:
        secret = "SecretVal99"

        # 1. Glued-delimiter sensitive key assignment vs benign key control.
        sensitive_glue = f'["--password", "-p""a, api_key={secret}"]'
        benign_glue = f'["--password", "-p""a, host=example.com, {secret}"]'
        for label, fn in self._surfaces():
            with self.subTest(surface=label, kind="glue_key_prefix"):
                got_sens = fn(sensitive_glue)
                self.assertNotIn(secret, got_sens)
                self.assertIn("api_key=", got_sens)
                self.assertEqual(fn(got_sens), got_sens)
                got_benign = fn(benign_glue)
                self.assertNotIn(secret, got_benign)
                self.assertEqual(fn(got_benign), got_benign)

        # 2. Unclosed escaped single-quote unquoted glued delimiter collision.
        unclosed_esc = (
            r"'[\'--password\', \'-p\'\'\'a; api_key='" + secret + "' '"
        )
        for label, fn in self._surfaces():
            with self.subTest(surface=label, kind="unclosed_esc_unquoted"):
                got = fn(unclosed_esc)
                self.assertNotIn(secret, got)
                self.assertEqual(fn(got), got)
        self.assertNotIn(secret, sanitize.sanitize_value({"cmd": unclosed_esc})["cmd"])

        # 3. Cache-limit cap at empty_prefix_end for glued empty-quote prefixes.
        cache_text = f'["--password", "-p" """{secret}"]'
        q_idx = cache_text.index('"""')
        san_cache: dict[Any, Any] = {}
        sanitize._list_chunk_state(
            cache_text,
            q_idx,
            '"',
            0,
            1,
            0,
            len(cache_text),
            san_cache,
            '"',
            0,
            0,
            0,
            {},
            {},
            [-1, -1],
            [-1, -1, -1],
        )
        san_entry = next(iter(san_cache.values()))
        self.assertLessEqual(san_entry[1], q_idx + 2)
        diag_cache: dict[Any, Any] = {}
        bigquery_rest._diag_list_chunk_state(
            cache_text,
            q_idx,
            '"',
            0,
            1,
            0,
            diag_cache,
            '"',
            0,
            0,
            0,
            {},
            {},
            [-1, -1],
            [-1, -1, -1],
        )
        diag_entry = next(iter(diag_cache.values()))
        self.assertEqual(san_entry, diag_entry)

        # 4. Deterministic linear scan bounds for empty-quote & embedded-key regexes.
        empty_sq_payload = '["--password", "-p" \'' + ("''" * 400) + ";x']"
        san_em = _CountingRegex(sanitize._EMPTY_ANY_STRINGS_RE[1])
        diag_em = _CountingRegex(bigquery_rest._DIAG_EMPTY_ANY_STRINGS_RE[1])
        with mock.patch.dict(
            sanitize._EMPTY_ANY_STRINGS_RE, {1: san_em}
        ), mock.patch.dict(
            bigquery_rest._DIAG_EMPTY_ANY_STRINGS_RE, {1: diag_em}
        ):
            sanitize._collect_list_flag_spans(empty_sq_payload, ())
            bigquery_rest._diag_list_flag_values(empty_sq_payload)
        self.assertGreater(san_em.calls, 0)
        self.assertLessEqual(san_em.scanned_chars, 4 * len(empty_sq_payload))
        self.assertGreater(diag_em.calls, 0)
        self.assertLessEqual(diag_em.scanned_chars, 4 * len(empty_sq_payload))

        benign_delim_payload = (
            '["--password", "-p" \''
            + ("a; --host=example.com, user=ok; " * 250)
            + "']"
        )
        san_ek = _CountingRegex(sanitize._EMBEDDED_SENSITIVE_KEY_RE)
        diag_ek = _CountingRegex(bigquery_rest._DIAG_EMBEDDED_SENSITIVE_KEY_RE)
        with mock.patch.object(
            sanitize, "_EMBEDDED_SENSITIVE_KEY_RE", san_ek
        ), mock.patch.object(
            bigquery_rest, "_DIAG_EMBEDDED_SENSITIVE_KEY_RE", diag_ek
        ):
            sanitize._collect_list_flag_spans(benign_delim_payload, ())
            bigquery_rest._diag_list_flag_values(benign_delim_payload)
        self.assertGreater(san_ek.calls, 0)
        self.assertLessEqual(san_ek.scanned_chars, 4 * len(benign_delim_payload))
        self.assertGreater(diag_ek.calls, 0)
        self.assertLessEqual(diag_ek.scanned_chars, 4 * len(benign_delim_payload))

    def test_glued_list_scaling_newline_mixed_empty_quotes_and_sq_bracket_boundary(
        self,
    ) -> None:
        secret = "Zq9xKvR42mPt7"
        safe = "KeepSafeVal88"

        # 1. Glued list chunk scans remain strictly O(N) on repeated chunks.
        orig_san_se = sanitize._string_end
        orig_diag_se = bigquery_rest._diag_string_end
        for label, payload, max_calls in (
            ("adj_empty_chain", '["--password", "a' + ('"" b' * 400) + '"]', 4000),
            (
                "repeated_glued_list_flags",
                '["--password", "-p"\'\'x ' * 400 + "', --token=1 '",
                4000,
            ),
            (
                "triple_space_chain_with_tail",
                '["--password", "a" ' + ('""" b"' * 300) + f'""" token={secret}"]',
                4000,
            ),
        ):
            san_calls = [0]
            diag_calls = [0]

            def _count_san(*args: Any, **kwargs: Any) -> Any:
                san_calls[0] += 1
                return orig_san_se(*args, **kwargs)

            def _count_diag(*args: Any, **kwargs: Any) -> Any:
                diag_calls[0] += 1
                return orig_diag_se(*args, **kwargs)

            with self.subTest(scaling=label), mock.patch.object(
                sanitize, "_string_end", side_effect=_count_san
            ), mock.patch.object(
                bigquery_rest, "_diag_string_end", side_effect=_count_diag
            ):
                sanitize._collect_list_flag_spans(payload, ())
                bigquery_rest._diag_list_flag_values(payload)
                self.assertLess(san_calls[0], max_calls)
                self.assertLess(diag_calls[0], max_calls)
            if secret in payload:
                for surf, fn in self._surfaces():
                    got = fn(payload)
                    self.assertNotIn(secret, got, msg=surf)
                    self.assertEqual(fn(got), got, msg=surf)

        # 2. Newline separating a glued flag from the next list flag (raw & JSON).
        raw_nl = f'["--api-key", "-p"""x,\n "--token", "{secret}"]'
        json_nl = json.dumps({"cmd": raw_nl})
        for payload in (raw_nl, json_nl):
            self.assertEqual(
                [(s, e) for s, e, *_ in sanitize._collect_list_flag_spans(payload, ())],
                bigquery_rest._diag_list_flag_values(payload),
            )
            for surf, fn in self._surfaces():
                with self.subTest(surface=surf, kind="newline_glued_flag"):
                    got = fn(payload)
                    self.assertNotIn(secret, got)
                    self.assertEqual(fn(got), got)
                    if surf == "RT" and payload.startswith("{"):
                        json.loads(got)
            row = sanitize.sanitize_value({"cmd": payload})
            self.assertNotIn(secret, row["cmd"])
            self.assertEqual(sanitize.sanitize_value(row), row)

        # 3. Mixed empty double/single quote runs before assignments and flags.
        for payload in (
            f'sh -c \'password=""""\'\'"{secret}"\'',
            f'[\'--token=""""\'\'"{secret}"\']',
            f'sh -c \'password=\'\'""""' + f'"{secret}"\'',
        ):
            for surf, fn in self._surfaces():
                with self.subTest(surface=surf, kind="mixed_empty_quotes", payload=payload):
                    got = fn(payload)
                    self.assertNotIn(secret, got)
                    self.assertEqual(fn(got), got)
            row = sanitize.sanitize_value({"cmd": payload})
            self.assertNotIn(secret, row["cmd"])
            self.assertEqual(sanitize.sanitize_value(row), row)

        # 4a. Typed redaction markers inside [...] stay idempotent on Pass 2.
        gh_tok = "ghp_" + "a1b2c3d4" * 4 + "ef90"
        typed_payload = json.dumps(
            {
                "cmd": f'grep \'token=\' f; ["--password", "{gh_tok}"]|grep ok',
                "after": safe,
            }
        )
        for surf, fn in self._surfaces():
            with self.subTest(surface=surf, kind="typed_marker_idempotency"):
                got = fn(typed_payload)
                self.assertNotIn(gh_tok, got)
                self.assertIn(safe, got)
                self.assertEqual(fn(got), got)
                if surf == "RT":
                    self.assertIn("[REDACTED:github-token]", got)
                    self.assertEqual(json.loads(got)["after"], safe)
        row_typed = sanitize.sanitize_value({"cmd": typed_payload})
        self.assertNotIn(gh_tok, row_typed["cmd"])
        self.assertIn(safe, row_typed["cmd"])
        self.assertEqual(sanitize.sanitize_value(row_typed), row_typed)

        # 4b. Smuggled semicolon inside [...] after single-quoted key is masked.
        smuggled_payload = json.dumps(
            {
                "cmd": f'grep \'token=\' f; ["--password", "x"; echo "{secret}"]',
                "after": safe,
            }
        )
        for surf, fn in (
            ("RT", sanitize.redact_text),
            ("RD", lambda t: sanitize.redact_diagnostic(t, 0)),
        ):
            with self.subTest(surface=surf, kind="smuggled_semicolon_in_list"):
                got = fn(smuggled_payload)
                self.assertNotIn(secret, got)
                self.assertIn(safe, got)
                self.assertEqual(fn(got), got)
                if surf == "RT":
                    self.assertEqual(json.loads(got)["after"], safe)
        row_smuggled = sanitize.sanitize_value({"cmd": smuggled_payload})
        self.assertNotIn(secret, row_smuggled["cmd"])
        self.assertIn(safe, row_smuggled["cmd"])
        self.assertEqual(sanitize.sanitize_value(row_smuggled), row_smuggled)

    def test_list_flag_adjacent_literals_glued_ops_and_unclosed_short_flag_idempotency(
        self,
    ) -> None:
        sec1 = "FirstSecret91"
        sec2 = "SecondSecret82"
        tok = "Kz7TokenSec91"
        safe = "KeepSafe88"

        # 1. Established sensitive flag with 3+ space/newline/pprint adjacent literals.
        adjacent_cases = (
            (
                json.dumps(
                    {
                        "cmd": (
                            f"['curl', '--token', 'lang=en' ', csrftoken={sec1}' "
                            f"', sessionid={sec2}', '--region', 'example.org']"
                        ),
                        "safe": safe,
                    }
                ),
                (sec1, sec2),
                ("example.org", safe),
            ),
            (
                f'["curl", "--cookie", "lang=en" "; csrftoken={sec1}" '
                f'"; sessionid={sec2}", "--host", "example.com"]',
                (sec1, sec2),
                ("--host", "example.com"),
            ),
            (
                f'["curl", "--password",\n "prefix_"\n " token={sec1}"\n '
                f'"_{sec2}_suffix",\n "--host", "example.org"]',
                (sec1, f"_{sec2}_suffix"),
                ("--host", "example.org"),
            ),
            (
                f'["curl", "--api-key", "part1_" "{sec1}; token=x" '
                f'"_{sec2}", "--host", "example.org"]',
                (sec1, f"_{sec2}"),
                ("--host", "example.org"),
            ),
            # Stray-quote control: unestablished cross-quote embedded key stays bounded.
            (
                json.dumps(
                    {
                        "cmd": (
                            f"['--token', 'val1' \", token={sec1}\", "
                            f"'--host', 'example.org']"
                        ),
                        "after": safe,
                    }
                ),
                (sec1,),
                ("example.org", safe),
            ),
        )
        for payload, secrets, preserves in adjacent_cases:
            self.assertEqual(
                [(s, e) for s, e, *_ in sanitize._collect_list_flag_spans(payload, ())],
                bigquery_rest._diag_list_flag_values(payload),
            )
            for surf, fn in self._surfaces():
                with self.subTest(surface=surf, kind="adjacent_3plus", p=payload[:48]):
                    got = fn(payload)
                    for secret in secrets:
                        self.assertNotIn(secret, got)
                    for keep in preserves:
                        self.assertIn(keep, got)
                    self.assertEqual(fn(got), got)
                    if surf == "RT" and payload.startswith("{"):
                        json.loads(got)
            row = sanitize.sanitize_value({"cmd": payload})
            for secret in secrets:
                self.assertNotIn(secret, row["cmd"])
            for keep in preserves:
                self.assertIn(keep, row["cmd"])
            self.assertEqual(sanitize.sanitize_value(row), row)

        # 2. Short-flag continuation starting with sensitive key/flag glued to & / |.
        glued_op_cases = (
            (f'["--cookie", "-p" "token="&{tok}]', (tok,), ()),
            (
                f'["--cookie", "-p" "token="&{tok}, "--host", "{safe}"]',
                (tok,),
                (safe,),
            ),
            (
                f'["--cookie", "-p" "--token "&{tok}, "--host", "{safe}"]',
                (tok,),
                (safe,),
            ),
            (
                f"['--cookie', '-p' '--token '&{tok}, '--host', '{safe}']",
                (tok,),
                (safe,),
            ),
            # Controls: closed list-flag values and multi-chunk continuations stay masked.
            (f'["--cookie", "token={sec1}"]', (sec1,), ()),
            (f'["--cookie", "lang=en" "token={sec1}"]', (sec1,), ()),
            (f'["--cookie", "-p" "token={sec1}"]', (sec1,), ()),
            (f'["--cookie", "-p" "token=" "{tok}"]', (tok,), ()),
            (f'["--cookie", "-p" "foo""csrftoken={sec1}"]', (sec1,), ()),
        )
        for payload, secrets, preserves in glued_op_cases:
            self.assertEqual(
                [(s, e) for s, e, *_ in sanitize._collect_list_flag_spans(payload, ())],
                bigquery_rest._diag_list_flag_values(payload),
            )
            for surf, fn in self._surfaces():
                with self.subTest(surface=surf, kind="glued_op", p=payload[:48]):
                    got = fn(payload)
                    for secret in secrets:
                        self.assertNotIn(secret, got)
                    for keep in preserves:
                        self.assertIn(keep, got)
                    self.assertEqual(fn(got), got)
            row = sanitize.sanitize_value({"cmd": payload})
            for secret in secrets:
                self.assertNotIn(secret, row["cmd"])
            self.assertEqual(sanitize.sanitize_value(row), row)

        pipe_payload = f'["--cookie", "-p" "--token "|cat; echo {tok}]'
        self.assertEqual(
            [(s, e) for s, e, *_ in sanitize._collect_list_flag_spans(pipe_payload, ())],
            bigquery_rest._diag_list_flag_values(pipe_payload),
        )
        for surf, fn in self._surfaces():
            with self.subTest(surface=surf, kind="glued_pipe"):
                got = fn(pipe_payload)
                self.assertNotIn("|cat", got)
                if surf != "ST":
                    self.assertNotIn(tok, got)
                self.assertEqual(fn(got), got)
        row_pipe = sanitize.sanitize_value({"cmd": pipe_payload})
        self.assertNotIn(tok, row_pipe["cmd"])
        self.assertEqual(sanitize.sanitize_value(row_pipe), row_pipe)

        # 3. Short-flag unclosed opposite-quote glued empties before --token / keys.
        unclosed_idem_cases = (
            (
                f'["--password", "-p" \'\'x, "--token", "a\'s {sec2}", "{safe}"]',
                (sec2,),
                (safe,),
            ),
            (
                json.dumps(
                    {
                        "cmd": (
                            f"['--password', '-p' \"\"x, '--token', "
                            f"'a\"s {sec2}', '{safe}']"
                        )
                    }
                ),
                (sec2,),
                (safe,),
            ),
            (
                f'["--password", "-p" \'\'x, "--token", "[REDACTED:github-token]", "{safe}"]',
                (),
                (safe,),
            ),
            (
                f"['--token', '-p' '\"\"''--token \"&{tok}, \"--token\", \"a\" {sec2}']",
                (tok,),
                (),
            ),
            (
                f'["--password", "-p" \'\'x; token="a\'s {sec2}", "{safe}"]',
                (sec2,),
                (safe,),
            ),
            (
                f'["--password", "-p" \'\'x; tool --token="a\'s {sec2}", "{safe}"]',
                (sec2,),
                (safe,),
            ),
            # Invariant: glued adjacent empty quotes before fake [REDACTED] keep masking.
            (
                f'["--api-key", "-p"\'\'{sec1}, "--token", "[REDACTED]"]',
                (sec1,),
                (),
            ),
        )
        for payload, secrets, preserves in unclosed_idem_cases:
            self.assertEqual(
                [(s, e) for s, e, *_ in sanitize._collect_list_flag_spans(payload, ())],
                bigquery_rest._diag_list_flag_values(payload),
            )
            for surf, fn in self._surfaces():
                with self.subTest(surface=surf, kind="unclosed_idem", p=payload[:48]):
                    got = fn(payload)
                    for secret in secrets:
                        self.assertNotIn(secret, got)
                    for keep in preserves:
                        self.assertIn(keep, got)
                    self.assertEqual(fn(got), got)
                    if surf == "RT" and payload.startswith("{"):
                        json.loads(got)
            row = sanitize.sanitize_value({"cmd": payload})
            for secret in secrets:
                self.assertNotIn(secret, row["cmd"])
            for keep in preserves:
                self.assertIn(keep, row["cmd"])
            self.assertEqual(sanitize.sanitize_value(row), row)

    def test_quote_only_glued_prefix_scales_linearly_and_preserves_stop_boundary(
        self,
    ) -> None:
        class _CountingStripStr(str):
            def __new__(cls, value: str, counter: list[int]) -> Any:
                obj = super().__new__(cls, value)
                obj._counter = counter
                return obj

            def __getitem__(self, key: Any) -> Any:
                out = super().__getitem__(key)
                if isinstance(key, slice):
                    return _CountingStripStr(out, self._counter)
                return out

            def strip(self, chars: Any = None) -> str:
                if chars == "'\"\\ \t":
                    self._counter[0] += len(self)
                return super().strip(chars)

        sec = "FirstSecret91"
        safe = "KeepSafe88"
        n = 400
        scaling_cases = (
            (
                "ws_empty_pairs",
                f'["--cookie", "-p" "' + ('   ""' * n) + f'token="&{sec}, "--host", "{safe}"]',
            ),
            (
                "quote_only_tail_flag",
                "['--password', '-p' " + "'\"\"'''" * n + f"'--token \"&{sec}, \"--host\", \"{safe}\"']",
            ),
            (
                "repeated_ws_empty_flag",
                f'["--cookie", "-p" "' + ('  ""' * n) + f'--token "&{sec}, "--host", "{safe}"]',
            ),
        )
        for label, payload in scaling_cases:
            with self.subTest(scaling=label):
                san_chars = [0]
                san_spans = [
                    (s, e)
                    for s, e, *_ in sanitize._collect_list_flag_spans(
                        _CountingStripStr(payload, san_chars), ()
                    )
                ]
                diag_chars = [0]
                diag_spans = bigquery_rest._diag_list_flag_values(
                    _CountingStripStr(payload, diag_chars)
                )
                self.assertEqual(san_spans, diag_spans)
                self.assertGreater(san_chars[0], 0)
                self.assertLessEqual(san_chars[0], 2 * len(payload))
                self.assertGreater(diag_chars[0], 0)
                self.assertLessEqual(diag_chars[0], 2 * len(payload))

        for label, small in (
            (
                "ws_empty_pairs",
                f'["--cookie", "-p" "' + ('   ""' * 8) + f'token="&{sec}, "--host", "{safe}"]',
            ),
            (
                "quote_only_tail_flag",
                "['--password', '-p' " + "'\"\"'''" * 8 + f"'--token \"&{sec}, \"--host\", \"{safe}\"']",
            ),
            (
                "repeated_ws_empty_flag",
                f'["--cookie", "-p" "' + ('  ""' * 8) + f'--token "&{sec}, "--host", "{safe}"]',
            ),
        ):
            for surf, fn in self._surfaces():
                with self.subTest(surface=surf, kind=label):
                    got = fn(small)
                    self.assertNotIn(sec, got)
                    self.assertIn(safe, got)
                    self.assertEqual(fn(got), got)
            row = sanitize.sanitize_value({"cmd": small})
            self.assertNotIn(sec, row["cmd"])
            self.assertIn(safe, row["cmd"])
            self.assertEqual(sanitize.sanitize_value(row), row)

        # Non-quote-only prefix followed by empty quotes must stay non-quote-only.
        non_quote_glued = f'["--cookie", "-p" "foo""   ""csrftoken={sec}"]'
        self.assertEqual(
            [(s, e) for s, e, *_ in sanitize._collect_list_flag_spans(non_quote_glued, ())],
            bigquery_rest._diag_list_flag_values(non_quote_glued),
        )
        for surf, fn in self._surfaces():
            with self.subTest(surface=surf, kind="non_quote_glued_prefix"):
                got = fn(non_quote_glued)
                self.assertNotIn(sec, got)
                self.assertEqual(fn(got), got)

        # A key before ':' is not the value of `-p`, so the key and its value stay paired.
        colon_boundary = f'["--cookie", "-p" "token": "{sec}"]'
        san_colon = [
            (s, e)
            for s, e, *_ in sanitize._collect_list_flag_spans(colon_boundary, ())
        ]
        diag_colon = bigquery_rest._diag_list_flag_values(colon_boundary)
        self.assertEqual(san_colon, [])
        self.assertEqual(diag_colon, [])
        for surf, fn in self._surfaces():
            with self.subTest(surface=surf, kind="stop_colon_boundary"):
                got = fn(colon_boundary)
                self.assertIn('"token": ', got)
                self.assertEqual(fn(got), got)
                # The standalone pass does not mask `"key": "value"` pairs (issue 321).
                if surf != "ST":
                    self.assertNotIn(sec, got)

    def test_unclosed_list_chunk_stays_inside_its_json_string(self) -> None:
        secret = "Xy9Zk3Pr319Sec77"
        safe = "KeepSafeVal88"
        for first in ('["--token", "-t" "x', '["--token", "-t"""x'):
            for indent in (None, 2):
                self._assert_list_values_masked(
                    json.dumps(
                        {"n1": first, "api_key": secret, "safe": safe}, indent=indent
                    ),
                    (secret,),
                    (safe, '"n1"', '"api_key"'),
                    quoted_json_key=True,
                )
                self._assert_list_values_masked(
                    json.dumps(
                        {"n1": first, "n2": f'["--password", "{secret}"]', "safe": safe},
                        indent=indent,
                    ),
                    (secret,),
                    (safe, '"n1"', '"n2"'),
                )

        # The secret in the string that is not closed is masked too, whatever the next
        # fields and lines hold.
        own = "FirstFieldSecret111"
        for first in (f'["--token", "-t" "{own}', f'["--token", "-t" "a" "{own}'):
            for name, value in (
                ("api_key", secret),
                ("n2", f'["--password", "{secret}"]'),
                ("note", "if (ok) && done"),
                ("note", "a; token=b"),
            ):
                inner = json.dumps({"n1": first, name: value, "safe": safe})
                for payload in (inner, json.dumps({"outer": inner})):
                    self._assert_list_values_masked(payload, (own,), (safe, "n1", name))
            self._assert_list_values_masked(
                f'{first}\n["--password", "{secret}"]', (own, secret)
            )

    def test_value_before_empty_quotes_and_a_glued_flag_is_masked(self) -> None:
        secrets = ("FirstSecret88", "RealSecret99")
        for value in (
            r'"FirstSecret88\\""; --token RealSecret99"',
            r"'FirstSecret88\\''; --token RealSecret99'",
            '"FirstSecret88""; --token RealSecret99"',
            '"FirstSecret88""; token=RealSecret99"',
            "\"FirstSecret88\"\"'--host', 'h', '--token', 'x'; token=RealSecret99\"",
        ):
            for flag in ("-p", "-t"):
                quote = value[0]
                payload = f"[{quote}--password{quote}, {quote}{flag}{quote} {value}]"
                for text in self._json_depths(payload):
                    self._assert_list_values_masked(text, secrets)

        # The string before the quotes may be a key whose value comes after them.
        for payload in (
            '["--cookie", "-t""--token=""DemoPass42; csrftoken=RealSecret99", url]',
            '["--cookie", "-t" "token=""DemoPass42; csrftoken=RealSecret99", url]',
        ):
            self._assert_list_values_masked(payload, ("DemoPass42", "RealSecret99"))

    def test_escaped_literal_ending_in_a_backslash_ends_there(self) -> None:
        for value in (r"'prefix\\'", r"'prefix\\\\'", r"'-p' 'prefix\\'"):
            source = f"cmd=\"x\"; ['--password', {value}, '--token', 'RealSecret99']"
            once = json.dumps({"log": repr(source)})
            for text in (repr(source), once, json.dumps({"outer": once})):
                self._assert_list_values_masked(text, ("RealSecret99", "prefix"))

        # Text right after such a quote shows that the literal goes on.
        for payload in (
            repr({"cmd": "['--token', 'DemoPass42'\"=\" '||\\\\'DemoPass42]"}),
            'cmd="x"; \'--password\', \'\\\\\'\n\'; password=\'DemoPass42\'',
        ):
            for label, fn in self._surfaces():
                with self.subTest(surface=label, payload=payload):
                    self.assertNotIn("DemoPass42", fn(payload))

    def test_repr_of_a_list_with_an_escaped_quote_keeps_its_value_masked(self) -> None:
        source = r'["--password", "prefix""; \"x" "DemoPass42", "--host", "KeepSafe88"]'
        for text in self._json_depths(repr(source)):
            self._assert_list_values_masked(text, ("DemoPass42",), ("KeepSafe88",))

    def test_string_after_one_that_ends_with_a_masked_key_is_masked(self) -> None:
        secret = "Qz8Pr319FuzzSec42"
        for sep in ("", " ", "\n "):
            for value in (
                f'"[REDACTED]"{sep}"; token=[REDACTED]" "{secret}"',
                f'"[REDACTED]"{sep}"[REDACTED]; token=[REDACTED]" "{secret}"',
                f"\"[REDACTED]\"{sep}'; token=[REDACTED]' \"{secret}\"",
                f'"-p"{sep}"First88; token=b" "{secret}"',
            ):
                payload = f'["--password", {value}, "--host", "KeepSafe88"]'
                for text in self._json_depths(payload):
                    self._assert_list_values_masked(
                        text, (secret, "First88"), ("KeepSafe88",)
                    )

        # The quote after the key does not end the string, so none comes after it.
        for value in ("\"First88; token=Second77'\"", "'First88; token=Second77\\\"'"):
            self._assert_list_values_masked(
                f'["--password", "-p" {value}]', ("First88", "Second77")
            )

    def test_established_list_value_is_masked_across_adjacent_literals(self) -> None:
        secret = "Kz7Sec00499Pq"
        # What follows the value (a name, `*args`, an f-string, a keyword argument) must
        # not decide whether the rest of the value is masked.
        for sep in (" ", "\n "):
            for value in (
                f'"lang=en"{sep}"; sessionid={secret}"',
                f'"lang=en"{sep}"; csrftoken=abc; sessionid={secret}"',
                f'"lang=en"{sep}"; csrftoken=abc"{sep}"; sessionid={secret}"',
                f"\"lang=en\"{sep}'; csrftoken=abc; sessionid={secret}'",
                f"\"lang=en\"{sep}'; csrftoken=abc'{sep}\"; sessionid={secret}\"",
                f"\"lang=en\"{sep}\"; csrftoken=abc\"{sep}'; sessionid={secret}'",
                f'"lang=en"{sep}"; csrftoken="{sep}"{secret}"',
            ):
                for after in (
                    "url]",
                    "*args]",
                    'f"{base}/x"]',
                    "timeout=30)",
                    '"--host", "KeepSafe88"]',
                ):
                    with self.subTest(sep=sep, value=value, after=after):
                        self._assert_list_values_masked(
                            f'["curl", "--cookie", {value}, {after}', (secret,), (after,)
                        )

        # An inner quote after `=` does not end the value either.
        for payload in (
            f'["curl", "--password", "lang=en"", sessionid="{secret}", '
            'csrftoken=OtherVal22", "--host", "KeepSafe88"]',
            f'["curl", "--cookie", "a=1"", b="{secret}", "--host", "KeepSafe88"]',
        ):
            for text in self._json_depths(payload):
                self._assert_list_values_masked(text, (secret,), ("KeepSafe88",))

    def test_literal_ending_in_escaped_backslash_keeps_the_rest_masked(self) -> None:
        secret = "DemoPass42"
        # The quote after an escaped backslash closes the literal, so the next literal is
        # still a part of the value.
        for value in (
            r'"prefix""; \\" "DemoPass42"',
            r'"prefix"", x\\" "DemoPass42"',
            r'"prefix""; \\\\" "DemoPass42"',
            r'"prefix" "; \\" "DemoPass42"',
            r'"prefix""; \" \\" "DemoPass42"',
            r"'prefix''; \\' 'DemoPass42'",
            r""""prefix""; \\" 'DemoPass42'""",
            r""""prefix"'; \\' 'DemoPass42'""",
            r'"-p" "; \\" "DemoPass42"',
            r"'-p' '; \\' 'DemoPass42'",
        ):
            payload = f'["--password", {value}, "--host", "KeepSafe88"]'
            parsed = ast.literal_eval(payload)
            self.assertEqual(len(parsed), 4)
            self.assertTrue(parsed[1].endswith(secret))
            for text in self._json_depths(payload):
                self._assert_list_values_masked(text, (secret,), ("--host", "KeepSafe88"))
        self._assert_all_surfaces_exact(
            r'["--password", "prefix""; \\" "DemoPass42", "--host", "ok"]',
            '["--password", "[REDACTED]""[REDACTED]" "[REDACTED]", "--host", "ok"]',
        )

    def test_glued_flag_after_short_flag_value_keeps_its_secret_masked(self) -> None:
        secret = "Zz9RealSecret77"
        keep = "BenignKeepToken55"
        for payload, keeps in (
            (f'["--password", "-p" "x"""--token "&{secret}"]', ()),
            (f'["--password", "-p" "x" \'\'\'--token=\',{secret}\']', ()),
            (f'["--password", "-p" "x" ""password=") {secret}"]', ()),
            (f'["--password", "-p" "x"--token="|{secret}"]', ()),
            (f'["--password", "-p" "x"\'\'x", [\'--token\', \'>{secret}\']]', ()),
            (f'["--password", "-p" "x"\'\'x]; api_key=\'&{secret}\']', ()),
            # Escaped line breaks between empty strings, also as a real line break.
            (
                f'["--cookie", "-p" "   ""\\n""--token "&{secret}, "--host", "{keep}"]',
                (keep,),
            ),
            (
                f'["--cookie", "-p" "   ""\n""--token "&{secret}, "--host", "{keep}"]',
                (keep,),
            ),
            # Empty strings after a delimiter, and a delimiter before the glued flag.
            (f'["--api-key", "-p"""x, ""--token "&{secret}"]', ()),
            (f'["--api-key", "-p" "x, ""--token "&{secret}"]', ()),
        ):
            for text in self._json_depths(payload):
                self._assert_list_values_masked(text, (secret,), keeps)

    def test_short_flag_value_with_embedded_key_masks_both_secrets(self) -> None:
        secret = "Zz9RealSecret77"
        first = "Xy9Zk3Pr319Sec77"
        for payload in (
            # A leading space, or a key with an empty value.
            f'["--password", "-p" " {first}; --token {secret}"]',
            f'["--password", "-p" "{first}; --token \'\' {secret}"]',
            # A key right after another key.
            f'["--password", "-p" \'x; token=token="users\' {secret}"\']',
            f'["--password", "-p" \'x; token="token="users\' {secret}"\']',
            f'["--password", "-p" \'x; token="--token="users\' {secret}"\']',
            f'["--password", "-p" \'x; token=""token="users\' {secret}"\']',
            f'["--password", "-p" \'x; token= "--token="users\' {secret}"\']',
            f'["--password", "-p" \'x; token= {{token="users\' {secret}"\']',
            f'["--password", "-p" \'x; token=token={secret}',
            # `--flag=` at the end of the string.
            f'["--password", \'-p\'"a; tool --token="\t\' {secret}\'',
        ):
            for text in self._json_depths(payload):
                self._assert_list_values_masked(text, (first, secret))
        self._assert_list_values_masked(
            json.dumps(
                {
                    "before": "it's ok",
                    "cmd": '["--token", "-p"  "a; tool --token=" ", "--host", "KeepSafe88"]',
                    "after": "KeepSafe88",
                },
                indent=2,
            ),
            (),
            ("it's ok", "--host", '"after": "KeepSafe88"'),
        )

    def test_plain_list_value_is_masked_whatever_its_strings_hold(self) -> None:
        # The quotes, backslashes, and keys in a value that starts with no flag are part
        # of the secret, also where the list is in the repr of a dict.
        for payload, want in (
            (
                repr({"cmd": '["--password", "prefix""; \\"DemoPass42"]'}),
                repr({"cmd": '["--password", "[REDACTED]""[REDACTED]"]'}),
            ),
            (
                "{'cmd': '[\"--password\", \"prefix\"\"; \\\\\"DemoPass42\"]'}",
                "{'cmd': '[\"--password\", \"[REDACTED]\"\"[REDACTED]\"]'}",
            ),
            (
                "{'cmd': '[\"--password\", \"prefix\"\"; \"\\'DemoPass42\\']'}",
                "{'cmd': '[\"--password\", \"[REDACTED]\"\"[REDACTED]",
            ),
            (
                '["--password", "prefix""; \\\\"r"DemoPass42", "--host", "ok"]',
                '["--password", "[REDACTED]""[REDACTED]", "--host", "ok"]',
            ),
        ):
            self._assert_all_surfaces_exact(payload, want)
        secret = "DemoPass42"
        for payload in (
            f'["--password", "prefix""; \\"{secret}", "--host", "KeepSafe88"]',
            f'["--password", "prefix""; \\\\"r"{secret}", "--host", "KeepSafe88"]',
            f'["--password", "prefix" "; --token=" "{secret}", "--host", "KeepSafe88"]',
        ):
            for text in (*self._json_depths(payload), repr([payload]), repr([{"cmd": payload}])):
                self._assert_list_values_masked(text, (secret,), ("KeepSafe88",))

    def test_list_flag_after_odd_quotes_keeps_its_value_masked(self) -> None:
        # The quotes of the next flag are no end of the string before it.
        secret = "DemoPass42"
        for payload in (
            f'["--cookie", "prefix"b""f\'\', "--token", "{secret}"]',
            f"['--cookie', 'a=1'f''  b\":\", '--token', '{secret}']",
        ):
            self._assert_list_values_masked(payload, (secret,), ("--token",))

    def test_value_after_a_marker_is_masked_past_an_embedded_key(self) -> None:
        for payload, want in (
            (
                '["--password", "[REDACTED]" "[REDACTED]; --token &Sec11", *args]',
                '["--password", "[REDACTED]" "[REDACTED]", *args]',
            ),
            (
                '["--password", "[REDACTED]" "[REDACTED]; --token Sec11" '
                '"; sessionid=Sec22", "--host", "Keep"]',
                '["--password", "[REDACTED]" "[REDACTED]" "[REDACTED]", "--host", "Keep"]',
            ),
        ):
            self._assert_all_surfaces_exact(payload, want)
            for text in self._json_depths(payload):
                self._assert_list_values_masked(text, ("Sec11", "Sec22"))
        # The string after the marker may be the secret itself.
        for end in ("", ", *args]", ", url]"):
            payload = f'["--password", "[REDACTED]" "Sec11token="{end}'
            self._assert_list_values_masked(payload, ("Sec11",))
        # Only the exact marker counts as one, in both modules. They differ in whether
        # they keep the period.
        payload = '["--password", "[REDACTED]." "[REDACTED]; --token !Sec11"]'
        for label, fn in self._surfaces():
            with self.subTest(surface=label):
                got = fn(payload)
                self.assertTrue(got.endswith(' "[REDACTED]"]'), got)
                self.assertEqual(fn(got), got)

    def test_short_flag_value_that_does_not_end_with_its_item_leaves_its_key(
        self,
    ) -> None:
        # Text after such a value may belong to a key in it, so the key stays for what
        # redacts the values of keys.
        secret = "Kz9Pr319TestSec77"
        for cmd in (
            f'["--password", "-p" "a" "; --token \n{secret}", "--host", "KeepSafeVal99"]',
            f"[\"--password\", '-p'\"a; tool --token=\"\t' \n{secret}'",
        ):
            payload = json.dumps({"before": "it's ok", "cmd": cmd})
            keeps = ("--token",) + (("KeepSafeVal99",) if "KeepSafe" in cmd else ())
            for text in (payload, json.dumps({"outer": payload})):
                self._assert_list_values_masked(text, (secret,), keeps)
        for payload in (
            # A bracket in quotes that looks like the end of a JSON string.
            f'["--password", "-p" "a" \'; --token=\\\\\'"]" "{secret}", "--token", "{secret}"]',
            # Commas and brackets that end no item, as more text touches them.
            f'["--password", "-p" "x" \'\'\'--token=\',){secret}\']',
            f'["--password", "-p" "x" ""password=") ){secret}"]',
            f'["--password", "-p" "x" ""password=",  ){secret}"]',
        ):
            self._assert_list_values_masked(payload, (secret,))
        for key in ('"password="', '"; --token="', '""password="', '"; token=\\\\"'):
            for tail in (", ", " , )", ",)", ") )", ",, ", "] , ", "}"):
                payload = f'["--password", "-p" "x" {key}{tail}{secret}"]'
                for text in self._json_depths(payload):
                    self._assert_list_values_masked(text, (secret,))
        # A value that ends with its item is masked as a whole.
        for end in (", \"--host\", \"KeepSafe88\"]", ", *args]", ")]", ""):
            payload = f'["--password", "-p" "{secret}" "; --token=b {secret}"{end}'
            for text in self._json_depths(payload):
                self._assert_list_values_masked(text, (secret, "--token"))

    def test_glued_short_flag_value_keeps_the_next_arguments(self) -> None:
        for payload, want in (
            (
                '["--password", "-p" "x"\'\'x", "--host", "KeepSafe", '
                "['--token', 'Sec11']]",
                '["--password", "[REDACTED]" "[REDACTED]"\'\'x", "--host", "KeepSafe", '
                "['--token', '[REDACTED]']]",
            ),
            (
                '["--password", "-p" "x"\'\'x", [\'--token\', \'-Sec11\' '
                '"; sessionid=Sec22", "--host", "Keep"]',
                # A quote before the list item hides that the next string belongs to it.
                '["--password", "[REDACTED]" "[REDACTED]"\'\'x", [\'--token\', '
                "'[REDACTED]' \"; sessionid=Sec22\", \"--host\", \"Keep\"]",
            ),
        ):
            self._assert_all_surfaces_exact(payload, want)

    def test_short_flag_before_a_key_or_a_blank_string_is_stable_on_pass_2(self) -> None:
        for payload in (
            # The string starts with a key, and holds another one.
            '["--cookie", "-p" "token="!Sec11"; --token Sec22"]',
            # Nothing but spaces comes before the key.
            '["--cookie", "-p" "   ""\n""--token "{Sec11\'; grep \'token=\' f',
        ):
            self._assert_list_values_masked(payload, ("Sec11", "Sec22"), ('"-p"',))

    def test_short_flag_marker_values_are_stable_on_pass_2(self) -> None:
        keep = "KeepSafe88"
        for payload in (
            "['--cookie', '-p' 'token='|';Kz7Sec00026Pq', '--host', 'KeepSafe88']",
            '["--cookie", "-p" "token="&&"\'Kz7Sec00098Pq", "--host", "KeepSafe88"]',
        ):
            self._assert_list_values_masked(payload, (), (keep, "-p"))
        marker = '["--cookie", "-p" "token=[REDACTED]", "--host", "KeepSafe88"]'
        self._assert_all_surfaces_exact(marker, marker)
        # Pass 1 output, where a marker replaced `-p`.
        for value in (
            '"[REDACTED]; --token [REDACTED]"',
            '"[REDACTED]; api_key=[REDACTED]"',
        ):
            cut = f'["--password", "[REDACTED]" {value}]'
            self._assert_all_surfaces_exact(cut, cut)

    def test_short_flag_dash_prefixed_key_and_cut_nested_flags(self) -> None:
        secret = "DemoPass42"
        other = "OtherSec99"
        keep = "KeepSafe88"
        # Dash-prefixed YAML-style keys after a short flag keep their leading `-`
        # so the key-value redactor still masks the secret across all surfaces.
        for payload in (
            f'["--password", "-p" "- token: {secret}"]',
            f'["--password", "-p" "  - token: {secret}"]',
            f'["--password", "-p" "-\ttoken: {secret}"]',
            f'["--password", "-p" "pre""- token: {secret}"]',
            f'["--password", "-p" "pre""  - token: {secret}"]',
            f'["--password", "-p" "a\\\\""- token: {secret}"]',
            f'["--password", "-p" "pre\\n- token: {secret}"]',
            json.dumps({"cmd": f'["--password", "-p""\t- api_key: {secret}"]'}),
            f'["--password", "-p" "- password: {secret}"]',
            f'["--password", "-p" "- api_key: {secret}"]',
            f"['--password', '-p' '- token: {secret}']",
            f"['--password', '-p' 'pre''- token: {secret}']",
            f'["--password", "-p" "- token: {secret}", "--host", "{keep}"]',
            f'["--password", "-p" "pre""- token: {secret}", "--host", "{keep}"]',
            json.dumps({"cmd": f'["--password", "-p" "- token: {secret}"]'}),
            json.dumps({"cmd": f'["--password", "-p" "pre""- token: {secret}"]'}),
        ):
            keeps = (keep,) if keep in payload else ()
            self._assert_list_values_masked(payload, (secret,), keeps)
            row = sanitize.sanitize_value({"cmd": payload})
            self.assertNotIn(secret, row["cmd"])
            for k in keeps:
                self.assertIn(k, row["cmd"])
        # Standalone bigquery_rest does not mask generic `secret:` pairs on main;
        # sanitize surfaces must still mask `- secret:` after a short flag.
        secret_key_payload = f'["--password", "-p" "- secret: {secret}"]'
        for surf, fn in self._surfaces():
            if surf == "ST":
                continue
            with self.subTest(surface=surf, payload=secret_key_payload):
                got = fn(secret_key_payload)
                self.assertNotIn(secret, got)
                self.assertEqual(fn(got), got)
        self.assertNotIn(secret, sanitize.sanitize_value({"cmd": secret_key_payload})["cmd"])
        # Cutting an unclosed short-flag chain at an earlier key without rewinding
        # must still mask nested sensitive list flags inside the scanned range.
        for payload, check_pass2_exact in (
            (f'["--password", "-p" "; --token={secret}" \'["--api-key", "{other}"]\' "]', True),
            (f'["--password", "-p" "; token={secret}" "[\'--api-key\', \'{other}\']" "unclosed', True),
            (f'["--password", "-p" "a" "; --token={secret} [\'--api-key\', \'{other}\']" "unclosed', False),
            (f'["--password", "-p" "; --token={secret}" \'["--api-key",\' \' "{other}"]\' "unclosed', True),
            (f'["--password", "-p" "; --token={secret}" "[\'--api-key\',"" \'{other}\']" "unclosed', True),
            (f'\'["--token", "-p" "; --token={secret}"\' \'["--password", "{other}"]\' "]', True),
        ):
            for surf, fn in self._surfaces():
                with self.subTest(surface=surf, nested=payload):
                    got = fn(payload)
                    self.assertNotIn(secret, got)
                    self.assertNotIn(other, got)
                    second = fn(got)
                    self.assertNotIn(secret, second)
                    self.assertNotIn(other, second)
                    if check_pass2_exact:
                        self.assertEqual(second, got)
                    else:
                        self.assertEqual(fn(second), second)

    def test_kept_key_quote_tracking_and_glued_empty_prefix(self) -> None:
        secret = "Zx9AlphaSec731"
        keep = "SafeHostMarker55"
        for payload in (
            f'["--password", "[REDACTED]" "" \'; token=[REDACTED]\' "{secret}", "--host", "{keep}"]',
            f'["--password", "[REDACTED]" \'\' "; token=[REDACTED]" "{secret}", "--host", "{keep}"]',
            f'["--password", "[REDACTED]" """token=[REDACTED]" "{secret}", "--host", "{keep}"]',
            f"['--password', '[REDACTED]' '''token=[REDACTED]' '{secret}', '--host', '{keep}']",
            f'["--password", "[REDACTED]" "" \'\' "" \'\' \'; token=[REDACTED]\' "{secret}", "--host", "{keep}"]',
            f'["--password", "[REDACTED]" "" "\'\'" \'; token=[REDACTED]\' "{secret}", "--host", "{keep}"]',
            f'["--password", "[REDACTED]" "\\\\" \'; token=[REDACTED]\' "{secret}", "--host", "{keep}"]',
            json.dumps(
                {
                    "cmd": f'["--password", "[REDACTED]" "" \'; token=[REDACTED]\' "{secret}", "--host", "{keep}"]',
                    "tail": "SafeTail42",
                }
            ),
            json.dumps(
                {
                    "cmd": f'["--password", "[REDACTED]" """token=[REDACTED]" "{secret}", "--host", "{keep}"]',
                    "tail": "SafeTail42",
                }
            ),
        ):
            keeps = (keep, "SafeTail42") if "SafeTail42" in payload else (keep,)
            self._assert_list_values_masked(payload, (secret,), keeps)
        # When no further string follows the kept key, the kept key stays intact.
        preserved = f'["--password", "[REDACTED]" "" \'; token=[REDACTED]\', "--host", "{keep}"]'
        self._assert_all_surfaces_exact(preserved, preserved)
        # Reusing a flag-scan cache with a narrower or wider stop stays exact.
        sample = '["--token", "A"] ["---"] ["--password", "B"]'
        flag_pos = sample.index('["--password"')
        for label, fn in (
            ("sanitize", lambda s, st, sp, c: sanitize._next_sensitive_list_flag(s, st, sp, c)),
            ("bigquery_rest", lambda s, st, sp, c: bigquery_rest._diag_next_sensitive_list_flag(s, st, c, sp)),
        ):
            with self.subTest(stop_cache=label):
                cache = [-1, -1]
                self.assertEqual(fn(sample, 10, len(sample), cache), flag_pos)
                self.assertEqual(fn(sample, 12, flag_pos - 2, cache), flag_pos - 2)
                cache2 = [-1, -1]
                self.assertEqual(fn(sample, 10, flag_pos - 2, cache2), flag_pos - 2)
                self.assertEqual(fn(sample, 12, len(sample), cache2), flag_pos)

    def test_kept_key_trailing_backslashes_and_commas(self) -> None:
        secret = "Qz8Pr319FuzzSec42"
        keep = "KeepSafe88"
        # Trailing escaped backslashes and trailing commas before a closing quote
        # still close the kept-key literal so an adjacent secret literal is masked.
        for raw in (
            f'["--password", "[REDACTED]" "; token=[REDACTED]\\\\" "{secret}", "--host", "{keep}"]',
            f'["--password", "[REDACTED]" "; token=[REDACTED]\\\\\\\\" "{secret}", "--host", "{keep}"]',
            f"['--password', '[REDACTED]' '; token=[REDACTED]\\\\' '{secret}', '--host', '{keep}']",
            f'["--password", "[REDACTED]" "; token=[REDACTED]," "{secret}", "--host", "{keep}"]',
            f'["--password", "[REDACTED]" "; token=[REDACTED], " "{secret}", "--host", "{keep}"]',
            f'["--password", "[REDACTED]" "; token=[REDACTED],," "{secret}", "--host", "{keep}"]',
        ):
            d1 = json.dumps({"cmd": raw})
            d2 = json.dumps({"outer": d1})
            for payload in (raw, d1, d2):
                self._assert_list_values_masked(payload, (secret,), (keep,))
        # Real escaped quotes inside a string (depth 0/1/2) do not close it.
        esc_dq_raw = f'["--password", "[REDACTED]" "; token=[REDACTED]\\" \'{keep}\'"]'
        esc_dq_d1 = json.dumps({"cmd": esc_dq_raw})
        esc_dq_d2 = json.dumps({"outer": esc_dq_d1})
        for payload in (esc_dq_raw, esc_dq_d1, esc_dq_d2):
            self._assert_all_surfaces_exact(payload, payload)
        esc_sq_d1 = json.dumps(
            {"cmd": f"['--password', '[REDACTED]' '; token=[REDACTED]\\' \"{keep}\"']"}
        )
        self.assertEqual(sanitize._collect_list_flag_spans(esc_sq_d1, ()), [])
        self.assertEqual(bigquery_rest._diag_list_flag_values(esc_sq_d1), [])
        for label, fn in self._surfaces():
            with self.subTest(surface=label, payload=esc_sq_d1):
                self.assertIn(keep, fn(esc_sq_d1))
        # Comma-separated distinct kept-key items stay intact and distinct.
        for preserved in (
            f'["--password", "[REDACTED]" "; token=[REDACTED],", "--host", "{keep}"]',
            f'["--password", "[REDACTED]" "; token=[REDACTED]", "password=[REDACTED]", "--host", "{keep}"]',
        ):
            self._assert_all_surfaces_exact(preserved, preserved)

    def test_kept_key_ambiguous_quotes_glued_yaml_and_cache_bounds(self) -> None:
        secret = "Zx9FuzzSecVal77"
        secret2 = "Qy8OtherSecVal99"
        keep = "SafeHostMarker55"
        # Non-closing punctuation, escaped quotes, and ambiguous quote runs
        # around a kept key must not leak an adjacent secret literal.
        for raw in (
            f'["--password", "[REDACTED]" "; token=[REDACTED])" "{secret}", "--host", "{keep}"]',
            f'["--password", "[REDACTED]" "; token=[REDACTED]]" "{secret}", "--host", "{keep}"]',
            f'["--password", "[REDACTED]" "; token=[REDACTED]}}"' f' "{secret}", "--host", "{keep}"]',
            f'["--password", "[REDACTED]" "; token=[REDACTED]--" "{secret}", "--host", "{keep}"]',
            f'["--password", "[REDACTED]" "; token=\\"token=[REDACTED]\\"" "{secret}", "--host", "{keep}"]',
            f'["--password", "[REDACTED]" "; token=[REDACTED]\\\'" "{secret}", "--host", "{keep}"]',
            f'["--password", "[REDACTED]" """"token=[REDACTED]" "{secret}", "--host", "{keep}"]',
            f'["--password", "[REDACTED]" """ \'; token=[REDACTED]\' "{secret}", "--host", "{keep}"]',
            f'["--api-key", "[REDACTED]"", api_key=|] "{secret}"]',
        ):
            keeps = (keep,) if keep in raw else ()
            for payload in (raw, json.dumps({"cmd": raw, "tail": "SafeTail42"})):
                cur_keeps = keeps + (("SafeTail42",) if "SafeTail42" in payload else ())
                self._assert_list_values_masked(payload, (secret,), cur_keeps)
        # POSIX escaped single quote and indented JSON with escaped backslash before quote.
        for payload, keeps in (
            (
                json.dumps(
                    {
                        "cmd": f'["--password", "[REDACTED]" \'\\\'\' "; token=[REDACTED]" "{secret}", "--host", "{keep}"]',
                        "tail": "SafeTail42",
                    }
                ),
                (keep, "SafeTail42"),
            ),
            (
                json.dumps(
                    {
                        "note": "it's ok",
                        "cmd": f'["--password", "[REDACTED]" \'; token=[REDACTED]\\\\\' "{secret}", "--host", "{keep}"]',
                        "tail": "SafeTail42",
                    },
                    indent=2,
                ),
                (keep, "SafeTail42"),
            ),
        ):
            self._assert_list_values_masked(payload, (secret,), keeps)
        # Unclosed odd-quote runs, glued punctuation after marker, and bisected nested flags.
        for payload, sec in (
            (f'["--password", "[REDACTED]" \'\'\' "; token=[REDACTED]" "{secret}", "--host", "{keep}"]', secret),
            (f'["--secret", "[REDACTED]" \'\'\'; --token=)] "{secret}", "--host", "{keep}"]', secret),
            (f'["--password", "[REDACTED]" """\'\'\'secret="{secret}" ]', secret),
            (f'["--cookie", "[REDACTED]" "\\\\"a\\\\"""secret=) \'["--api-key", "{secret2}"]\' "unclosed]', secret2),
        ):
            self.assertEqual(
                self._sanitize_spans(payload),
                bigquery_rest._diag_list_flag_values(payload),
            )
            for label, fn in self._surfaces() + (
                ("SV", lambda text: sanitize.sanitize_value({"cmd": text})["cmd"]),
            ):
                with self.subTest(surface=label, payload=payload):
                    got = fn(payload)
                    self.assertNotIn(sec, got)
                    self.assertNotIn(sec, fn(got))
        # Newline-embedded key under triple quotes keeps RD/ST in parity.
        nl_payload = f"['--auth-token', '[REDACTED]' \"\"\" '|| csrftoken=\n'{secret}']"
        self.assertEqual(
            self._sanitize_spans(nl_payload),
            bigquery_rest._diag_list_flag_values(nl_payload),
        )
        rd_nl = sanitize.redact_diagnostic(nl_payload, 0)
        st_nl = self._standalone(nl_payload)
        self.assertNotIn(secret, rd_nl)
        self.assertEqual(st_nl, rd_nl)
        # Glued YAML dash-prefixed quoted key preserves the dash/newline boundary.
        yaml_raw = f'["--password", "-p" "pre""pre\\n- "token": {secret}"]'
        yaml_d1 = json.dumps({"cmd": f'["--password", "-p" "pre""pre\n- "token": {secret}"]', "tail": "SafeTail42"})
        for payload in (yaml_raw, yaml_d1):
            self.assertEqual(
                self._sanitize_spans(payload),
                bigquery_rest._diag_list_flag_values(payload),
            )
            for label, fn in (
                ("RT", sanitize.redact_text),
                ("RD", lambda text: sanitize.redact_diagnostic(text, 0)),
                ("SV", lambda text: sanitize.sanitize_value({"cmd": text})["cmd"]),
            ):
                with self.subTest(surface=label, yaml=payload):
                    got = fn(payload)
                    self.assertNotIn(secret, got)
                    self.assertNotIn(secret, fn(got))
                    if payload.startswith("{"):
                        self.assertEqual(list(json.loads(got)), list(json.loads(payload)))
                        self.assertIn("SafeTail42", got)
        # Clean comma-separated neighbors after kept-key punctuation stay intact.
        for raw_ok, want_ok in (
            (
                f'["--password", "[REDACTED]" "; token=[REDACTED])", "--host", "{keep}"]',
                f'["--password", "[REDACTED]" "; token=[REDACTED])", "--host", "{keep}"]',
            ),
            (
                f'["--password", "[REDACTED]" "; token=[REDACTED]--", "--host", "{keep}"]',
                f'["--password", "[REDACTED]" "; token=[REDACTED]", "--host", "{keep}"]',
            ),
            (
                f'["--password", "[REDACTED]" "{{token: [REDACTED]}}", "--host", "{keep}"]',
                f'["--password", "[REDACTED]" "{{token: [REDACTED]}}", "--host", "{keep}"]',
            ),
        ):
            self._assert_all_surfaces_exact(raw_ok, want_ok)
        # Helper caches stay exact when stop bisects a match or gap contains quotes.
        flag_sample = '["--token", "A"] ["---"] ["--password", "B"]'
        flag_pos = flag_sample.index('["--password"')
        for label, fn in (
            ("sanitize", lambda s, st, sp, c: sanitize._next_sensitive_list_flag(s, st, sp, c)),
            ("bigquery_rest", lambda s, st, sp, c: bigquery_rest._diag_next_sensitive_list_flag(s, st, c, sp)),
        ):
            with self.subTest(bisect_stop_cache=label):
                cache = [-1, -1]
                self.assertEqual(fn(flag_sample, 10, len(flag_sample), cache), flag_pos)
                self.assertEqual(fn(flag_sample, 12, flag_pos + 2, cache), flag_pos + 2)
        kept_sample = f' "" "token=[REDACTED]" "{secret}"'
        for label, fn, item_re in (
            (
                "sanitize",
                lambda p, c: sanitize._is_kept_key(
                    kept_sample, p, item_re, '"', 0, len(kept_sample), c, opening='"'
                ),
                sanitize._LIST_ITEM_END_RE,
            ),
            (
                "bigquery_rest",
                lambda p, c: bigquery_rest._diag_is_kept_key(
                    kept_sample, p, item_re, '"', 0, c, opening='"'
                ),
                bigquery_rest._DIAG_LIST_ITEM_END_RE,
            ),
        ):
            with self.subTest(kept_key_cache=label):
                shared: dict[str, Any] = {}
                self.assertEqual(fn(0, shared), fn(0, {}))
                for pos2 in range(1, kept_sample.index("token") + 1):
                    self.assertEqual(fn(pos2, shared), fn(pos2, {}))

    def test_key_item_end_does_not_leak_trailing_punctuation_values(self) -> None:
        cases = (
            ('["--password", "-p" "x" "password="), )Kz9PrSecVal77"]', "Kz9PrSecVal77", ()),
            ('["--password", "-p" "x" "password="), ) Kz9PrSecVal77"]', "Kz9PrSecVal77", ()),
            ('{"cmd": "[\\"--password\\", \\"-p\\" \\"x\\" \\"--token=\\",):Zz9PrProbeSec42]"}', "Zz9PrProbeSec42", ()),
            ('{"cmd": "[\\"--password\\", \\"-p\\" \\"x\\" \\"password=\\"):Zz9PrProbeSec42]"}', "Zz9PrProbeSec42", ()),
            ('{"cmd": "[\\"--password\\", \\"-p\\" \\"x\\" \\"password=\\"): Zz9PrProbeSec42]"}', "Zz9PrProbeSec42", ()),
            ('{"note": "it\'s ok", "cmd": "[\\"--token\\", \\"-p\\" \\"   \\" \\"a\\" \\"password=\\"}\'S1_6_Kz9Sec\\")]", "tail": "SafeTail42"}', "S1_6_Kz9Sec", ("SafeTail42",)),
            ('{"note": "it\'s ok", "cmd": "[\\"--password\\", \\"-p\\" \\"x\\" \\"password=\\"}\'}Zz9PrProbeSec42\\"]", "tail": "SafeTail42"}', "Zz9PrProbeSec42", ("SafeTail42",)),
            ('{"cmd": "[\\"--password\\", \\"-p\\" \\"x\\" \\"password=\\"), ) ;Zz9PrProbeSec42]"}', "Zz9PrProbeSec42", ()),
            ('{"cmd": "[\\"--password\\", \\"-p\\" \\"x\\" \\"--token=\\"), ) |Zz9PrProbeSec42]"}', "Zz9PrProbeSec42", ()),
        )
        for payload, secret, keeps in cases:
            for surf, fn in self._surfaces():
                with self.subTest(surface=surf, payload=payload):
                    got = fn(payload)
                    self.assertNotIn(secret, got)
                    for k in keeps:
                        self.assertIn(k, got)
                    second = fn(got)
                    self.assertNotIn(secret, second)
                    for k in keeps:
                        self.assertIn(k, second)
        # Clean list-item endings still preserve neighboring fields and flags.
        for clean_payload, keep in (
            ('["--password", "-p" "x" "password=", "--host", "SafeHostMarker55"]', "SafeHostMarker55"),
            ('{"cmd": "[\\"--password\\", \\"-p\\" \\"x\\" \\"password=\\"]", "tail": "SafeTail42"}', "SafeTail42"),
            ('{"cmd": "([\\"--password\\", \\"-p\\" \\"x\\" \\"password=\\"], )", "tail": "SafeTail42"}', "SafeTail42"),
        ):
            for surf, fn in self._surfaces():
                with self.subTest(surface=surf, clean=clean_payload):
                    got = fn(clean_payload)
                    self.assertIn(keep, got)
                    self.assertEqual(fn(got), got)

    def test_embedded_key_and_glued_chain_scans_scale_linearly(self) -> None:
        scans = (
            ("sanitize", lambda text: sanitize._collect_list_flag_spans(text, ())),
            ("bigquery_rest", bigquery_rest._diag_list_flag_values),
        )
        for kind, make in (
            ("rejected_flags", lambda n: ' --token ;' * n),
            ("rejected_keys", lambda n: "x" + "; token=    ;" * n),
        ):
            for module, scan in scans:
                with self.subTest(kind=kind, module=module):
                    small, large = (
                        _CountingSliceStr(f'["--password", "-p" "{make(n)}"]')
                        for n in (100, 800)
                    )
                    scan(small)
                    scan(large)
                    # 8x the text may copy about 8x the characters, and not 64x.
                    self.assertLessEqual(large.copied, 12 * max(small.copied, 1000))

        # Each string of a chain of glued flags is read a fixed number of times.
        payload = '["--password", "-p" "x' + '"""--token ' * 400 + '"]'
        for module, name, scan in (
            (sanitize, "_string_end", scans[0][1]),
            (bigquery_rest, "_diag_string_end", scans[1][1]),
        ):
            with self.subTest(calls=name), mock.patch.object(
                module, name, side_effect=getattr(module, name)
            ) as spy:
                scan(payload)
                self.assertGreater(spy.call_count, 0)
                self.assertLess(spy.call_count, 8 * 400)

        # Every string of an established value is scanned, but what comes after it is
        # not read again each time, also when a key or flag at the end stops the scan.
        for head, unit, tail in (
            ('["--password", "', '"""x', ""),
            ("['--password', '-p' '", "''['", ""),
            ('{"cmd": "[\'--password\', \'', "''\\'\\'", '"}'),
            ('{"cmd": "[\\"--password\\", \\"', '\\"\\"[|\\"', '"}'),
            ('{"cmd": "[\\"--password\\", \\"', '\\"\\"\\"x', '"}'),
            ('["--password", "', '"""x', '"; --token y'),
            ('["--password", "', '"""x', '" token="v"]'),
            ("['--password', 'a' ", "''''", "'--token '"),
            # Strings of nothing but spaces after a short flag.
            ('["--password", "-p" "', ' ""', '" password="v"]'),
            ('["--password", "-p"', '" "', ' "--token=z"'),
            # Strings that are not closed, each on its own line.
            ("", '["--token", "-t" "x\n', ""),
            # Unclosed lists repeated where the value is cut at a key.
            ("", "'[\"--token\", \"-p\" \"; --token=x\"' ", '"]'),
            ('{"a": "', '"[\'--token\', \'-p\' \'; --token=x\'" ', '"}'),
            ("", '["--token", "-p" "; --token=x"', ""),
            # More strings after each key whose value is masked.
            ('["--token", "[REDACTED]"', ' "; token=[REDACTED]" "x"', "]"),
            # Alternating empty strings before a kept key.
            ('["--password", "[REDACTED]"', ' "" \'\'', ' \'; token=[REDACTED]\' "x"]'),
            ('["--password", "[REDACTED]"', ' "" \'\'', ' "; token=[REDACTED])" "x"]'),
        ):
            for module, scan in scans:
                with self.subTest(head=head, unit=unit, tail=tail, module=module):
                    small, large = (
                        self._count_calls(scan, head + unit * n + tail)
                        for n in (50, 400)
                    )
                    # 8x the text may take about 8x the calls, and not 64x.
                    self.assertLessEqual(large, 10 * small)

    def test_reused_chunk_scans_give_the_result_of_new_scans(self) -> None:
        payloads = [
            '["--password", "a" \'\'\\\'\\\'\'\'\\\'\\\'""", "--token", "y"]',
            '[\'--password\', \'-p\' \'x\' \'\'\\\'\\\'\'\'\'\'\'\'\'\'api_key=" password="v"]',
            '["--password", "-p" "x" \'[ \'\'\'token="&&], ',
        ]
        for unit in ('"""x', '"""[', '"" "x" ', '"""x, ', '"""--token ', '""'):
            for tail in ('"]', '"; --token y', '" token="v"]', '"--token="v"]', ""):
                payloads.append(f'["--password", "{unit * 5}{tail}')
                payloads.append(f'["--password", "-p" "{unit * 5}{tail}')
        # The index is that of the cache among the arguments.
        for module, name, index, scan in (
            (sanitize, "_list_chunk_state", 7, self._sanitize_spans),
            (
                bigquery_rest,
                "_diag_list_chunk_state",
                6,
                bigquery_rest._diag_list_flag_values,
            ),
        ):
            chunk_state = getattr(module, name)

            def _without_cache(*args: Any) -> Any:
                return chunk_state(*args[:index], {}, *args[index + 1 :])

            for payload in payloads:
                with self.subTest(module=module.__name__, payload=payload):
                    got = scan(payload)
                    with mock.patch.object(module, name, _without_cache):
                        self.assertEqual(got, scan(payload))

    def test_redactor_modules_define_each_top_level_name_once(self) -> None:
        # A second definition silently changes the functions that use the first one.
        for name in ("sanitize.py", "bigquery_rest.py"):
            tree = ast.parse((_SCRIPTS_DIR / name).read_text(encoding="utf-8"))
            names: list[str] = []
            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                    names.append(node.name)
                elif isinstance(node, ast.Assign):
                    names += [t.id for t in node.targets if isinstance(t, ast.Name)]
                elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                    names.append(node.target.id)
            with self.subTest(module=name):
                self.assertEqual(sorted({n for n in names if names.count(n) > 1}), [])


if __name__ == "__main__":
    unittest.main()
