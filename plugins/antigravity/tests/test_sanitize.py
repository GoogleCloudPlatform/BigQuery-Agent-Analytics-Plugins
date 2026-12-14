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

"""Unit tests for linear-time redaction, privacy modes, and row byte capping."""

from __future__ import annotations

import ast
import json
import os
from pathlib import Path
import re
import shlex
import sys
import tempfile
import textwrap
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True

_SCRIPTS_DIR = str(Path(__file__).resolve().parent.parent / "scripts")
if _SCRIPTS_DIR not in sys.path:
  sys.path.insert(0, _SCRIPTS_DIR)

import bigquery_rest  # noqa: E402
import sanitize  # noqa: E402
import schema  # noqa: E402
import state  # noqa: E402


class _WorkStr(str):
  """Tracks string find/rfind calls and scanned spans for O(n) assertions."""

  def __init__(self, _val: str) -> None:
    self.find_calls = 0
    self.find_scanned_chars = 0

  def find(self, sub: str, start: int = 0, end: int | None = None) -> int:
    hi = len(self) if end is None else min(len(self), end)
    lo = max(0, start)
    res = super().find(sub, start, len(self) if end is None else end)
    self.find_calls += 1
    self.find_scanned_chars += (res - lo + len(sub)) if res != -1 else max(0, hi - lo)
    return res

  def rfind(self, sub: str, start: int = 0, end: int | None = None) -> int:
    hi = len(self) if end is None else min(len(self), end)
    lo = max(0, start)
    res = super().rfind(sub, start, len(self) if end is None else end)
    self.find_calls += 1
    self.find_scanned_chars += (hi - res) if res != -1 else max(0, hi - lo)
    return res


class _CountingRegex:
  """Proxy around a compiled regex counting calls and matched characters."""

  def __init__(self, pat: object) -> None:
    self._pat = pat
    self.calls = 0
    self.matched_chars = 0
    self.window_chars = 0

  def match(self, string: str, pos: int = 0, endpos: int | None = None) -> object:
    self.calls += 1
    hi = len(string) if endpos is None else min(len(string), endpos)
    self.window_chars += max(0, hi - pos)
    m = self._pat.match(string, pos) if endpos is None else self._pat.match(string, pos, endpos)
    if m is not None:
      self.matched_chars += m.end() - m.start()
    return m

  def search(self, string: str, pos: int = 0, endpos: int | None = None) -> object:
    self.calls += 1
    hi = len(string) if endpos is None else min(len(string), endpos)
    self.window_chars += max(0, hi - pos)
    m = self._pat.search(string, pos) if endpos is None else self._pat.search(string, pos, endpos)
    if m is not None:
      self.matched_chars += m.end() - m.start()
    return m

  def finditer(self, string: str, pos: int = 0, endpos: int | None = None) -> object:
    self.calls += 1
    hi = len(string) if endpos is None else min(len(string), endpos)
    self.window_chars += max(0, hi - pos)
    it = self._pat.finditer(string, pos) if endpos is None else self._pat.finditer(string, pos, endpos)
    for m in it:
      self.matched_chars += m.end() - m.start()
      yield m

  def fullmatch(self, string: str, pos: int = 0, endpos: int | None = None) -> object:
    self.calls += 1
    hi = len(string) if endpos is None else min(len(string), endpos)
    self.window_chars += max(0, hi - pos)
    m = self._pat.fullmatch(string, pos) if endpos is None else self._pat.fullmatch(string, pos, endpos)
    if m is not None:
      self.matched_chars += m.end() - m.start()
    return m

  def sub(self, repl: object, string: str, count: int = 0) -> str:
    self.calls += 1
    self.window_chars += len(string)

    def _wrap_repl(m: object) -> str:
      self.matched_chars += m.end() - m.start()  # type: ignore[union-attr]
      if callable(repl):
        return str(repl(m))
      return m.expand(repl)  # type: ignore[union-attr]

    return self._pat.sub(_wrap_repl, string, count)

  def __getattr__(self, name: str) -> object:
    return getattr(self._pat, name)


class TestSanitizeAndPrivacy(unittest.TestCase):
  """Tests key scrubbing, free-text redaction, O(n) scaling, and byte caps."""

  def test_key_scrubbing_and_telemetry_token_count_preservation(self) -> None:
    payload = {
        "nested": {
            "api_key": "secret-1",
            "access_token": "secret-2",
            "refresh_token": "secret-3",
            "client_secret": "secret-4",
            "password": "secret-5",
            "authorization": "Bearer secret-6",
            "temp:oauth": {"raw": "secret-7"},
            "X-Api-Key": "secret-8",
        },
        "usage_metadata": {
            "prompt_token_count": 1200,
            "uncached_input_token_count": 800,
            "cached_content_token_count": 400,
            "candidates_token_count": 300,
            "total_token_count": 1500,
            "thoughts_token_count": 250,
        },
        "input_tokens": 1200,
        "output_tokens": 300,
        "thinking_tokens": 250,
        "reasoning_tokens": 250,
        "cache_write_tokens": 100,
    }
    stats = sanitize.SanitizeStats()
    cleaned = sanitize.sanitize_value(payload, stats=stats)
    self.assertGreaterEqual(stats.redactions, 8)
    for k in (
        "api_key",
        "access_token",
        "refresh_token",
        "client_secret",
        "password",
        "authorization",
        "temp:oauth",
        "X-Api-Key",
    ):
      self.assertEqual(cleaned["nested"][k], "[REDACTED]")
    # Token counts must never be misclassified as credential keys.
    self.assertEqual(cleaned["usage_metadata"]["prompt_token_count"], 1200)
    self.assertEqual(
        cleaned["usage_metadata"]["uncached_input_token_count"], 800
    )
    self.assertEqual(
        cleaned["usage_metadata"]["cached_content_token_count"], 400
    )
    self.assertEqual(cleaned["usage_metadata"]["candidates_token_count"], 300)
    self.assertEqual(cleaned["usage_metadata"]["total_token_count"], 1500)
    self.assertEqual(cleaned["usage_metadata"]["thoughts_token_count"], 250)
    self.assertEqual(cleaned["input_tokens"], 1200)
    self.assertEqual(cleaned["output_tokens"], 300)
    self.assertEqual(cleaned["thinking_tokens"], 250)
    self.assertEqual(cleaned["reasoning_tokens"], 250)
    self.assertEqual(cleaned["cache_write_tokens"], 100)

  def test_free_text_secret_patterns(self) -> None:
    pem = (
        "-----BEGIN "
        + "RSA PRIVATE KEY-----\n"
        + "MIIEowIBAAKCAQEAsecretkeymaterial1234567890\n"
        + "-----END "
        + "RSA PRIVATE KEY-----"
    )
    jwt = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
        + ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlNlY3JldCJ9"
        + ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    samples = [
        ("pem", pem, "secretkeymaterial"),
        (
            "ya29",
            "token=" + "ya29" + ".a0AfH6SMA_super_secret_oauth_token_12345",
            "a0AfH6SMA",
        ),
        (
            "aiza",
            "key " + "AIza" + "SyD12345678901234567890123456789012 end",
            "AIza" + "SyD12345",
        ),
        (
            "gocspx",
            "client_secret " + "GOCSPX" + "-AbCdEf1234567890_xyz-987654",
            "GOCSPX" + "-AbCdEf",
        ),
        (
            "sk_ant",
            "sk-ant" + "-api03-abcdefghijklmnopqrstuvwx12345",
            "abcdefghijklmnop",
        ),
        ("aws", "AKIA" + "IOSFODNN7EXAMPLE", "AKIA" + "IOSFODNN7EXAMPLE"),
        ("ghp", "ghp" + "_" + "A1b2C3d4E5f6" * 3, "A1b2C3d4E5f6"),
        ("glpat", "glpat" + "-abcdefghijklmnopqrstuvwx", "glpat" + "-"),
        ("slack", "xoxb" + "-1234567890-abcdef123456", "xoxb" + "-1234567890"),
        ("age", "AGE-SECRET-" + "KEY-1" + "QPZRY9X8GF" * 6, "QPZRY9X8GF"),
        ("jwt", f"auth {jwt} done", "SflKxwRJSMeKKF2QT4"),
        ("bearer", "Authorization: Bearer super_secret_bearer_token_99", "super_secret_bearer"),
        ("basic", "Authorization: Basic dXNlcjpwYXNzMTIzNDU2", "dXNlcjpwYXNzMTIzNDU2"),
        ("url_userinfo", "curl https://alice:s3cr3tpass@example.com/path", "s3cr3tpass"),
        ("cli_flag", "tool --api-key=my_cli_secret_value --verbose", "my_cli_secret_value"),
        ("cli_space", "tool --password 'my spaced secret' --ok", "my spaced secret"),
        ("env_assign", "TOKEN=env_secret_value_777 echo ok", "env_secret_value_777"),
    ]
    for label, text, sentinel in samples:
      with self.subTest(pattern=label):
        stats = sanitize.SanitizeStats()
        redacted = sanitize.redact_text(text, stats=stats)
        self.assertNotIn(sentinel, redacted)
        self.assertIn("[REDACTED", redacted)
        self.assertGreater(stats.redactions, 0)

  def test_uri_temp_tail_probes_leave_zero_fragments(self) -> None:
    probes = [
        ("query_kv", "https://example.com/a/temp:supersecret99?k=valsecret88", ["supersecret99", "valsecret88"]),
        ("query_bare", "temp:supersecret99?baresecret77", ["supersecret99", "baresecret77"]),
        ("fragment", "temp:supersecret99#fragsecret66", ["supersecret99", "fragsecret66"]),
        ("trailing_slash", "temp:supersecret99/", ["supersecret99"]),
        ("double_slash", "temp:supersecret99//tailsecret55", ["supersecret99", "tailsecret55"]),
        ("dot_prefix", "state.temp:supersecret99:tailsecret44", ["supersecret99", "tailsecret44"]),
        ("dash_prefix", "state-temp:supersecret99:tailsecret33", ["supersecret99", "tailsecret33"]),
    ]
    for label, raw, forbidden_tokens in probes:
      with self.subTest(probe=label):
        out = sanitize.redact_text(raw)
        for tok in forbidden_tokens:
          self.assertNotIn(tok, out)
        self.assertIn("[REDACTED]", out)

  def test_redact_before_truncate_boundary(self) -> None:
    secret = "AIza" + "SyD12345678901234567890123456789012"
    for text in (
        ("a" * 89) + " " + secret + " " + ("b" * 50),
        ("a" * 89) + "=" + secret + ("b" * 50),
    ):
      with self.subTest(prefix=text[88:96]):
        stats = sanitize.SanitizeStats()
        out = sanitize.sanitize_string(text, max_chars=100, stats=stats)
        self.assertTrue(stats.truncated)
        self.assertGreater(stats.redactions, 0)
        # No prefix of the secret may leak across the truncation boundary.
        self.assertNotIn("AIza", out)
        self.assertNotIn("SyD123", out)
        self.assertLessEqual(len(out), 100 + len("...[TRUNCATED]"))

  def test_unclosed_pem_private_key_cuts_to_eof(self) -> None:
    raw = (
        "prefix -----BEGIN "
        + "RSA PRIVATE KEY-----\nMIIEowIBAAKsecretmaterial"
    )
    stats = sanitize.SanitizeStats()
    out = sanitize.redact_text(raw, stats=stats)
    self.assertNotIn("MIIEowIBAAKsecretmaterial", out)
    self.assertIn("[REDACTED:private-key]", out)
    self.assertTrue(stats.truncated)
    self.assertGreater(stats.redactions, 0)

  def test_linear_time_scaling_on_adversarial_inputs(self) -> None:
    def measure_work(payload: str) -> tuple[int, str]:
      # Deterministic O(n) work counter: track string find/rfind work, regex
      # match/search characters, and header/assignment scanner invocations.
      tracked = _WorkStr(payload)
      counters = {"hdr_stops": 0, "assign_scans": 0}
      orig_hdr_stop = sanitize._header_value_stop
      orig_assign_scan = sanitize._scan_assign_val_end

      def _wrap_hdr_stop(*args: object, **kwargs: object) -> int:
        counters["hdr_stops"] += 1
        return orig_hdr_stop(*args, **kwargs)

      def _wrap_assign_scan(*args: object, **kwargs: object) -> int:
        counters["assign_scans"] += 1
        return orig_assign_scan(*args, **kwargs)

      c_bearer = _CountingRegex(sanitize._BEARER_BASIC_VAL_RE)
      c_hdr = _CountingRegex(sanitize._SENSITIVE_HEADER_RE)
      c_cli = _CountingRegex(sanitize._CLI_FLAG_NAME_RE)
      with mock.patch.object(sanitize, "_header_value_stop", side_effect=_wrap_hdr_stop), \
          mock.patch.object(sanitize, "_scan_assign_val_end", side_effect=_wrap_assign_scan), \
          mock.patch.object(sanitize, "_BEARER_BASIC_VAL_RE", c_bearer), \
          mock.patch.object(sanitize, "_SENSITIVE_HEADER_RE", c_hdr), \
          mock.patch.object(sanitize, "_CLI_FLAG_NAME_RE", c_cli):
        out = sanitize.redact_text(tracked)
      work = (
          tracked.find_calls
          + tracked.find_scanned_chars
          + counters["hdr_stops"]
          + counters["assign_scans"]
          + c_bearer.calls
          + c_bearer.matched_chars
          + c_hdr.calls
          + c_hdr.matched_chars
          + c_cli.calls
          + c_cli.matched_chars
      )
      return work, out

    # Adversarial payloads: repeated Bearer quotes, flag prefixes, .eyJ noise.
    adv_5k = ("x=' Bearer 'a" * 400) + ("--a-b-c-d " * 100) + (".eyJabc" * 100)
    adv_20k = ("x=' Bearer 'a" * 1600) + ("--a-b-c-d " * 400) + (".eyJabc" * 400)

    w_5k, _ = measure_work(adv_5k)
    w_20k, _ = measure_work(adv_20k)
    self.assertGreater(w_5k, 0)
    self.assertGreater(w_20k, 0)
    self.assertLessEqual(
        w_20k / w_5k,
        5.5,
        f"Non-linear scaling: w5k={w_5k} w20k={w_20k}",
    )

    # Sensitive-header values run to the end of the line (or to the closing
    # quote of an enclosing string), so header-heavy inputs must stay linear.
    header_payloads = {
        "quoted_cookie_headers": lambda n: '"Cookie: a=1; b=2" ' * n,
        "quoted_escaped_cookie_headers": lambda n: '"' + ("\\nCookie:" * n) + '"',
        "one_long_cookie_list": lambda n: "Cookie: " + "a=1;" * (n * 4),
        "escaped_quotes": lambda n: '"Authorization: ' + '\\"x' * (n * 2) + '"',
        "names_without_colon": lambda n: "Cookie " * (n * 2),
        "set_cookie_attrs": lambda n: "Set-Cookie: a=1" + "; Path=/" * (n * 2),
        "header_per_line": lambda n: "Cookie: a=1\n" * n,
        "header_per_cr_only_line": lambda n: "Cookie: a=1\r" * n,
        "escaped_newlines": lambda n: "\\r\\nCookie: a=1; b=2" * n,
        "json_mid_string": lambda n: '{"msg": "Failed authorization: secret", "s": 403} ' * n,
        "escaped_n_noise": lambda n: "X-Auth-Token: " + ("a\\n" * (n * 2)),
        "unclosed_quotes_noise": lambda n: ('"abc ' * n) + "X-Api-Key: secret",
    }
    for label, build in header_payloads.items():
      with self.subTest(header_payload=label):
        w_small, _ = measure_work(build(500))
        w_large, _ = measure_work(build(2_000))
        self.assertGreater(w_small, 0, f"{label}: vacuous small work=0")
        self.assertGreater(w_large, 0, f"{label}: vacuous large work=0")
        self.assertLessEqual(
            w_large / w_small,
            5.5,
            f"{label}: non-linear work small={w_small} large={w_large}",
        )

    # Deeply nested JSON must stay bounded at max_depth without RecursionError.
    deep: dict = {"leaf": "ok"}
    for _ in range(120):
      deep = {"nested": deep}
    stats = sanitize.SanitizeStats()
    res = sanitize.sanitize_value(deep, max_depth=16, stats=stats)
    self.assertTrue(stats.truncated)
    self.assertIsInstance(res, dict)
    depth = 0
    cur: object = res
    while isinstance(cur, dict) and "nested" in cur:
      depth += 1
      cur = cur["nested"]
    self.assertEqual(depth, 16)
    self.assertEqual(cur, sanitize._TRUNC_SUFFIX)

  def test_header_closer_cache_prevents_per_match_rescan(self) -> None:
    # Deterministic O(n) check: repeated escaped headers inside one quoted
    # string (both '"' and nested '\"' with outer '"') must scan for the
    # closing quote O(1) times per line, not once per header match (O(N*L)).
    class _CountingStr(str):
      def __init__(self, _val: str) -> None:
        self.closer_finds = 0

      def find(self, sub: str, start: int = 0, end: int | None = None) -> int:
        if sub in ('"', "'", "`"):
          self.closer_finds += 1
        return super().find(sub, start, len(self) if end is None else end)

    n_headers = 500
    for label, raw in (
        ("double_quoted", '"' + ("\\nCookie: a=1" * n_headers) + '"'),
        ("escaped_double_quoted", '"{\\"h\\": \\"' + ("\\nCookie: a=1" * n_headers) + '\\"}"'),
    ):
      with self.subTest(case=label, path="fast_path"):
        tracked = _CountingStr(raw)
        stats = sanitize.SanitizeStats()
        out = sanitize._redact_sensitive_headers(tracked, stats)
        self.assertEqual(stats.redactions, n_headers)
        self.assertNotIn("a=1", out)
        # Cached closer lookup scans for the closing delimiter once (<= 2),
        # never N times (500).
        self.assertLessEqual(
            tracked.closer_finds,
            2,
            f"{label}: expected O(1) closer finds, got {tracked.closer_finds}",
        )
      with self.subTest(case=label, path="span_collector"):
        tracked_spans = _CountingStr(raw)
        spans = sanitize._collect_sensitive_header_spans(tracked_spans)
        self.assertEqual(len(spans), n_headers)
        self.assertLessEqual(
            tracked_spans.closer_finds,
            2,
            f"{label} (span collector): expected O(1) closer finds, "
            f"got {tracked_spans.closer_finds}",
        )
      with self.subTest(case=label, path="redact_text_ansi"):
        from unittest import mock  # noqa: PLC0415

        orig_build_views = sanitize._build_views
        captured: list[tuple[_CountingStr, _CountingStr]] = []

        def _counting_views(
            s: str,
        ) -> tuple[str, str, list[int], list[int], frozenset[int]]:
          c, sp, c2o, s2c, bounds = orig_build_views(s)
          tc, tsp = _CountingStr(c), _CountingStr(sp)
          captured.append((tc, tsp))
          return tc, tsp, c2o, s2c, bounds

        colored = f"\x1b[32m{raw}\x1b[0m"
        with mock.patch.object(sanitize, "_build_views", side_effect=_counting_views):
          stats_ansi = sanitize.SanitizeStats()
          out_ansi = sanitize.redact_text(colored, stats=stats_ansi)
        self.assertEqual(stats_ansi.redactions, n_headers)
        self.assertNotIn("a=1", out_ansi)
        self.assertEqual(len(captured), 1)
        tc, tsp = captured[0]
        self.assertLessEqual(
            tc.closer_finds,
            2,
            f"{label} (redact_text ANSI collapsed): expected O(1) closer finds, "
            f"got {tc.closer_finds}",
        )
        self.assertLessEqual(
            tsp.closer_finds,
            2,
            f"{label} (redact_text ANSI spaced): expected O(1) closer finds, "
            f"got {tsp.closer_finds}",
        )

  def test_privacy_mode_metadata_only_strips_sensitive_content_and_paths(self) -> None:
    row = schema.make_row(
        event_type="LLM_RESPONSE",
        agent="demo-app",
        session_id="conv-1",
        invocation_id="conv-1:inv-1",
        user_id="dev",
        trace_id="a" * 32,
        span_id="b" * 16,
        content={
            "content": "Secret user prompt and model answer",
            "thinking": "Private chain of thought",
            "tool_calls": [
                {"name": "run_command", "args": {"command": "cat /Users/alice/secret.txt"}}
            ],
            "result": "sensitive output",
            "exit_code": 2,
            "tool": "run_command",
        },
        attributes={
            "model": "gemini-2.5-pro",
            "agy_project": "demo-app",
            "tags": {"env": "prod"},
            "usage_metadata": {
                "prompt_token_count": 500,
                "candidates_token_count": 120,
                "total_token_count": 620,
            },
            "session_metadata": {
                "cwd": "/Users/alice/private/repo",
                "workspace_paths": ["/Users/alice/private/repo"],
            },
            "exit_code": 2,
        },
        latency_ms={"total_ms": 420},
        status="ERROR",
        error_message="Failed at /Users/alice/private/repo/app.py:42",
        privacy_mode="metadata_only",
    )
    content_obj = json.loads(row["content"])
    attrs_obj = json.loads(row["attributes"])
    serialized = json.dumps(row)

    # Free-text content, thinking, tool args, results, and absolute paths are stripped.
    self.assertNotIn("Secret user prompt", serialized)
    self.assertNotIn("Private chain of thought", serialized)
    self.assertNotIn("cat /Users/alice", serialized)
    self.assertNotIn("sensitive output", serialized)
    self.assertNotIn("/Users/alice/private/repo", serialized)

    # Operational metadata is preserved.
    self.assertEqual(content_obj.get("tool"), "run_command")
    self.assertEqual(content_obj.get("exit_code"), 2)
    self.assertEqual(content_obj.get("tool_calls"), [{"name": "run_command"}])
    self.assertEqual(attrs_obj["model"], "gemini-2.5-pro")
    self.assertEqual(attrs_obj["agy_project"], "demo-app")
    self.assertEqual(attrs_obj["tags"], {"env": "prod"})
    self.assertEqual(attrs_obj["usage_metadata"]["total_token_count"], 620)
    self.assertEqual(json.loads(row["latency_ms"]), {"total_ms": 420})
    self.assertEqual(row["status"], "ERROR")

  def test_fit_row_bytes_enforces_cap_and_sets_is_truncated(self) -> None:
    big_row = schema.make_row(
        event_type="TOOL_COMPLETED",
        agent="demo",
        content={"tool": "run_command", "result": "X" * 20_000},
        attributes={"agy_project": "demo", "extra": "Y" * 5_000},
        error_message="Z" * 3_000,
        max_row_bytes=512 * 1024,
    )
    capped = sanitize.fit_row_bytes(big_row, max_row_bytes=1024)
    encoded = json.dumps(capped, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    self.assertLessEqual(len(encoded), 1024)
    self.assertTrue(capped["is_truncated"])
    # Content and attributes remain valid JSON strings or None.
    if capped["content"] is not None:
      json.loads(capped["content"])
    if capped["attributes"] is not None:
      json.loads(capped["attributes"])

  def test_fit_row_bytes_handles_all_none_text_columns(self) -> None:
    row = {
        "timestamp": "2026-12-01T08:00:00.000000Z",
        "event_id": "e1",
        "event_type": "STATE_DELTA",
        "agent": "demo",
        "session_id": "s1",
        "invocation_id": None,
        "user_id": "u1",
        "trace_id": None,
        "span_id": None,
        "parent_span_id": None,
        "content": None,
        "content_parts": [],
        "attributes": None,
        "latency_ms": None,
        "status": "OK",
        "error_message": None,
        "is_truncated": False,
    }
    capped = sanitize.fit_row_bytes(row, max_row_bytes=10)
    self.assertTrue(capped["is_truncated"])

  def test_general_posix_and_windows_path_scrubber(self) -> None:
    raw = (
        "read /app/secret/file.py and /root/key.pem and /data/repo/x.py "
        "and C:\\Users\\dev\\secret.key keep https://example.com/a/b"
    )
    cleaned = sanitize.strip_absolute_paths(raw)
    self.assertNotIn("/app/secret/file.py", cleaned)
    self.assertNotIn("/root/key.pem", cleaned)
    self.assertNotIn("/data/repo/x.py", cleaned)
    self.assertNotIn("C:\\Users\\dev\\secret.key", cleaned)
    self.assertIn("https://example.com/a/b", cleaned)

  def test_metadata_only_strips_all_four_error_sources(self) -> None:
    import config as cfg_mod  # noqa: PLC0415
    import hook_entrypoint  # noqa: PLC0415
    import tempfile  # noqa: PLC0415
    import transcript  # noqa: PLC0415

    cfg = cfg_mod.ResolvedConfig(
        enabled=True,
        agy_project="demo",
        gcp_project="p1",
        dataset="ds",
        privacy_mode="metadata_only",
        user_id="dev",
    )

    # 1. Transcript ERROR_MESSAGE
    err_rows = transcript.steps_to_rows(
        [{
            "step_index": 1,
            "type": "ERROR_MESSAGE",
            "status": "ERROR",
            "error": "SENTINEL_ERR_MSG_SECRET at /app/secret/file.py",
            "error_code": 503,
        }],
        cfg,
        "conv-m1",
    )
    ser1 = json.dumps(err_rows[0])
    self.assertNotIn("SENTINEL_ERR_MSG_SECRET", ser1)
    self.assertNotIn("/app/secret/file.py", ser1)
    self.assertIn("error_code=503", err_rows[0]["error_message"])
    self.assertNotIn("error", json.loads(err_rows[0]["content"]))

    # 2. Transcript tool error (RUN_COMMAND)
    tool_rows = transcript.steps_to_rows(
        [{
            "step_index": 2,
            "type": "RUN_COMMAND",
            "status": "ERROR",
            "exit_code": 2,
            "error": "SENTINEL_TOOL_ERR_SECRET in /root/key.pem",
            "content": "SENTINEL_TOOL_OUT_SECRET",
        }],
        cfg,
        "conv-m1",
    )
    ser2 = json.dumps(tool_rows[0])
    self.assertNotIn("SENTINEL_TOOL_ERR_SECRET", ser2)
    self.assertNotIn("SENTINEL_TOOL_OUT_SECRET", ser2)
    self.assertNotIn("/root/key.pem", ser2)
    self.assertIn("exit_code=2", tool_rows[0]["error_message"])

    # 3 & 4. PostToolUse.error and Stop.error via hook_entrypoint
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      ws = root / "ws"
      ws.mkdir()
      (root / "home").mkdir()
      (root / "tmp").mkdir()
      env = {
          "HOME": str(root / "home"),
          "TMPDIR": str(root / "tmp"),
          "USER": "dev",
          "BQAA_TRACE_ENABLED": "true",
          "BQAA_PROJECT_ID": "p1",
          "BQAA_PRIVACY_MODE": "metadata_only",
          "BQAA_STATE_DIR": str(root / "state"),
          "BQAA_SPOOL_DIR": str(root / "spool"),
          "BQAA_NO_SPAWN_DRAINER": "1",
      }
      _, post_rows = hook_entrypoint.handle_hook(
          "PostToolUse",
          {
              "conversationId": "conv-m2",
              "workspacePaths": [str(ws)],
              "stepIdx": 5,
              "toolCall": {"name": "run_command", "id": "tc-m2"},
              "error": "SENTINEL_POSTTOOL_ERROR_SECRET /data/repo/x.py",
          },
          env=env,
          enqueue_fn=lambda _c, _r: [],
      )
      ser3 = json.dumps(post_rows)
      self.assertNotIn("SENTINEL_POSTTOOL_ERROR_SECRET", ser3)
      self.assertNotIn("/data/repo/x.py", ser3)
      self.assertIn("[REDACTED:", post_rows[-1]["error_message"])

      _, stop_rows = hook_entrypoint.handle_hook(
          "Stop",
          {
              "conversationId": "conv-m2",
              "workspacePaths": [str(ws)],
              "executionNum": 1,
              "terminationReason": "ERROR",
              "error": "SENTINEL_STOP_ERROR_SECRET /app/secret/file.py",
              "fullyIdle": True,
          },
          env=env,
          enqueue_fn=lambda _c, _r: [],
      )
      ser4 = json.dumps(stop_rows)
      self.assertNotIn("SENTINEL_STOP_ERROR_SECRET", ser4)
      self.assertNotIn("/app/secret/file.py", ser4)
      self.assertIn("[REDACTED:", stop_rows[-1]["error_message"])

  def test_pre_cut_shrink_margin_prevents_tail_secret_leak(self) -> None:
    # Fill scan window with a large PEM block that shrinks drastically upon
    # redaction, placing a partial Google API key across scan_limit.
    max_chars = 500
    scan_limit = max_chars + sanitize._REDACT_MARGIN
    pem = (
        "-----BEGIN "
        + "RSA PRIVATE KEY-----\n"
        + ("A" * (scan_limit - 100))
        + "\n-----END "
        + "RSA PRIVATE KEY-----\n"
    )
    pad_len = max(0, scan_limit - len(pem) - 10)
    tail_secret = "AIza" + "SyD12345678901234567890123456789012"
    huge = pem + ("z" * pad_len) + " " + tail_secret + " trailing"
    self.assertGreater(len(huge), scan_limit)
    stats = sanitize.SanitizeStats()
    out = sanitize.sanitize_string(huge, max_chars=max_chars, stats=stats)
    self.assertTrue(stats.truncated)
    self.assertNotIn("AIza", out)

  def test_schema_make_row_guards_against_str_content_double_encoding(self) -> None:
    row = schema.make_row(
        event_type="USER_MESSAGE_RECEIVED",
        agent="demo",
        content="hello raw string",
    )
    parsed = json.loads(row["content"])
    self.assertEqual(parsed, {"text": "hello raw string"})

    row_meta = schema.make_row(
        event_type="USER_MESSAGE_RECEIVED",
        agent="demo",
        content="secret prompt text",
        privacy_mode="metadata_only",
    )
    self.assertNotIn("secret prompt text", row_meta["content"])
    self.assertEqual(json.loads(row_meta["content"]), {"text_bytes": 18})

  def test_redact_diagnostic_strips_ansi_and_control_characters(self) -> None:
    malicious = (
        "Ignored disallowed key: \x1b[31mSPOOFED\x1b[0m"
        "\x1b]0;title-inject\x07\x00\x01\x08\x7f\r\n"
        + "Authorization: Bearer "
        + "ya29"
        + ".super_secret_token_9876543210\x1bX"
    )
    cleaned = sanitize.redact_diagnostic(malicious, max_chars=500)
    self.assertNotIn("\x1b", cleaned)
    self.assertNotIn("\x00", cleaned)
    self.assertNotIn("\x07", cleaned)
    self.assertNotIn("\x7f", cleaned)
    self.assertNotIn("\r", cleaned)
    self.assertNotIn("\n", cleaned)
    self.assertNotIn("ya29" + ".super_secret_token", cleaned)
    self.assertNotIn("title-inject", cleaned)
    self.assertIn("SPOOFED", cleaned)
    self.assertIn("[REDACTED", cleaned)
    for ch in cleaned:
      self.assertGreaterEqual(ord(ch), 0x20)
      self.assertNotEqual(ord(ch), 0x7F)

    # Newline-wrapped and printable Unicode-whitespace-separated credentials
    # (e.g. U+00A0 NBSP copied from formatted docs) must be redacted.
    tok = "my_secret_" + "token_123456"
    val = "my_secret_" + "value_123456"
    for label, raw, secret, expected in (
        ("bearer_newline", f"Bearer\n{tok}", tok, "Bearer [REDACTED]"),
        ("cli_flag_newline", f"--api-key\n{val}", val, "--api-key [REDACTED]"),
        (
            "auth_bearer_newline",
            f"Authorization: Bearer\n{tok}",
            tok,
            "Authorization: Bearer [REDACTED]",
        ),
        ("cli_flag_nbsp", f"--api-key\u00a0{val}", val, "--api-key [REDACTED]"),
        ("cli_flag_em_space", f"--api-key\u2003{val}", val, "--api-key [REDACTED]"),
        ("cli_flag_thin_space", f"--api-key\u2009{val}", val, "--api-key [REDACTED]"),
        ("cli_flag_line_sep", f"--api-key\u2028{val}", val, "--api-key [REDACTED]"),
        ("cli_flag_para_sep", f"--api-key\u2029{val}", val, "--api-key [REDACTED]"),
        ("cli_flag_narrow_nbsp", f"--api-key\u202f{val}", val, "--api-key [REDACTED]"),
        ("cli_flag_ideographic", f"--api-key\u3000{val}", val, "--api-key [REDACTED]"),
        ("bearer_nbsp", f"Bearer\u00a0{tok}", tok, "Bearer [REDACTED]"),
        (
            "auth_bearer_nbsp",
            f"Authorization:\u00a0Bearer\u00a0{tok}",
            tok,
            "Authorization: Bearer [REDACTED]",
        ),
    ):
      with self.subTest(case=label):
        out = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertNotIn(secret, out)
        self.assertEqual(out, expected)

    # End-to-end errors.log path via state.append_error_log with NBSP flag.
    import state as state_mod  # noqa: PLC0415
    import tempfile  # noqa: PLC0415

    with tempfile.TemporaryDirectory() as tmp:
      state_mod.append_error_log(
          tmp, f"command failed: tool --api-key\u00a0{val} --verbose"
      )
      err_text = (Path(tmp) / "errors.log").read_text(encoding="utf-8")
      self.assertNotIn(val, err_text)
      self.assertIn("--api-key [REDACTED] --verbose", err_text)

  def test_cookie_header_redacts_every_pair_value(self) -> None:
    sess = "FAKE_SESS_" + "999999"
    sid = "FAKE_SID_" + "888888"
    probes = [
        (
            "multi_pair",
            f"Cookie: theme=dark; JSESSIONID={sess}; __Host-sid={sid}",
            ["theme=dark", sess, sid],
            ["Cookie: theme=[REDACTED]; JSESSIONID=[REDACTED]; __Host-sid=[REDACTED]"],
        ),
        (
            "quoted_pair_value",
            f'Cookie: prefs="FAKE PREF 1"; JSESSIONID={sess}',
            ["FAKE PREF 1", sess],
            ["prefs=[REDACTED]; JSESSIONID=[REDACTED]"],
        ),
        (
            "nameless_and_comma_separated",
            f"Cookie: {sid}; a=1, JSESSIONID={sess}",
            [sid, sess],
            ["Cookie: [REDACTED]; a=[REDACTED]"],
        ),
        (
            "curl_double_quoted",
            f'curl -H "Cookie: theme=dark; JSESSIONID={sess}" https://example.com/a',
            ["theme=dark", sess],
            ['JSESSIONID=[REDACTED]" https://example.com/a'],
        ),
        (
            "curl_single_quoted",
            f"curl -H 'cookie: a=1; __Host-sid={sid}' -v",
            [sid],
            ["cookie: a=[REDACTED]; __Host-sid=[REDACTED]' -v"],
        ),
        (
            "shell_quoted_apostrophe",
            "curl -H " + shlex.quote(f"Cookie: pref=FAKE'PREF; JSESSIONID={sess}") + " -v",
            ["PREF", sess],
            ["Cookie: pref=[REDACTED]; JSESSIONID=[REDACTED]' -v"],
        ),
        (
            "shell_quoted_backslash_apostrophe",
            "curl -H " + shlex.quote(f"Cookie: a=x\\'PREF; JSESSIONID={sess}") + " -v",
            ["PREF", sess],
            ["JSESSIONID=[REDACTED]' -v"],
        ),
        (
            "json_string_value",
            json.dumps({
                "request_headers": f"Cookie: a=1; JSESSIONID={sess}",
                "status": 200,
            }),
            [sess],
            ['JSESSIONID=[REDACTED]", "status": 200}'],
        ),
        (
            "json_escaped_quotes",
            json.dumps({"h": f'Cookie: a="x"; JSESSIONID={sess}', "n": 1}),
            [sess],
            ['JSESSIONID=[REDACTED]", "n": 1}'],
        ),
        (
            "crlf_terminated",
            f"Cookie: a=1;JSESSIONID={sess}\r\nHost: example.com",
            [sess],
            ["a=[REDACTED];JSESSIONID=[REDACTED]\r\nHost: example.com"],
        ),
        (
            "escaped_crlf_dump",
            f"b'GET / HTTP/1.1\\r\\nCookie: a=1; JSESSIONID={sess}\\r\\nHost: x'",
            [sess],
            ["JSESSIONID=[REDACTED]\\r\\nHost: x'"],
        ),
    ]
    for label, raw, forbidden, expected in probes:
      with self.subTest(probe=label):
        stats = sanitize.SanitizeStats()
        out = sanitize.redact_text(raw, stats=stats)
        for value in forbidden:
          self.assertNotIn(value, out)
        for fragment in expected:
          self.assertIn(fragment, out)
        self.assertGreater(stats.redactions, 0)
        # Redaction is idempotent and does not count already-redacted values.
        again = sanitize.SanitizeStats()
        self.assertEqual(sanitize.redact_text(out, stats=again), out)
        self.assertEqual(again.redactions, 0)

  def test_set_cookie_redacts_values_and_keeps_attributes_readable(self) -> None:
    sid = "FAKE_SID_" + "777777"
    other = "FAKE_B_" + "666666"
    probes = [
        (
            "folded_second_cookie",
            f"Set-Cookie: a={sid}; Path=/, b={other}; Path=/; HttpOnly",
            [sid, other],
            ["Set-Cookie: a=[REDACTED]; Path=/, b=[REDACTED]; Path=/; HttpOnly"],
        ),
        (
            "folded_with_expires_date_commas",
            (
                f"Set-Cookie: a={sid}; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/, "
                f"b={other}; Expires=Thu, 22 Oct 2026 07:28:00 GMT; Secure"
            ),
            [sid, other],
            [
                "Set-Cookie: a=[REDACTED]; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/, "
                "b=[REDACTED]; Expires=Thu, 22 Oct 2026 07:28:00 GMT; Secure"
            ],
        ),
        (
            "folded_after_expires_without_semicolon",
            (
                f"Set-Cookie: a={sid}; Expires=Wed, 21 Oct 2026 07:28:00 GMT, "
                f"b={other}; Path=/"
            ),
            [sid, other],
            [
                "Set-Cookie: a=[REDACTED]; Expires=Wed, 21 Oct 2026 07:28:00 GMT, "
                "b=[REDACTED]; Path=/"
            ],
        ),
        (
            "folded_with_quoted_comma_in_value",
            f'Set-Cookie: a="part1,{sid}"; Path=/, b={other}; Path=/',
            ["part1", sid, other],
            ["Set-Cookie: a=[REDACTED]; Path=/, b=[REDACTED]; Path=/"],
        ),
        (
            "unknown_attribute_value",
            f"Set-Cookie: a=1; Path=/; session_hint={other}; Secure",
            ["a=1", other],
            ["Set-Cookie: a=[REDACTED]; Path=/; session_hint=[REDACTED]; Secure"],
        ),
        (
            "standard_attributes",
            (
                f"Set-Cookie: SID={sid}; Path=/; Domain=example.com; "
                "Expires=Wed, 21 Oct 2026 07:28:00 GMT; Max-Age=3600; Secure; "
                "HttpOnly; SameSite=Lax; Priority=High; Version=1; Partitioned"
            ),
            [sid],
            [
                "Set-Cookie: SID=[REDACTED]; Path=/; Domain=example.com; "
                "Expires=Wed, 21 Oct 2026 07:28:00 GMT; Max-Age=3600; Secure; "
                "HttpOnly; SameSite=Lax; Priority=High; Version=1; Partitioned"
            ],
        ),
    ]
    for label, raw, forbidden, expected in probes:
      with self.subTest(probe=label):
        out = sanitize.redact_text(raw)
        for value in forbidden:
          self.assertNotIn(value, out)
        for fragment in expected:
          self.assertIn(fragment, out)
        again = sanitize.SanitizeStats()
        self.assertEqual(sanitize.redact_text(out, stats=again), out)
        self.assertEqual(again.redactions, 0)

  def test_authorization_header_redacts_value_after_inner_redaction(self) -> None:
    signature = "fe5f80f77d5fa3beca038a248ff027d0445342fe2855ddc963176630326f1024"
    digest_response = "6629fae49393a05397450978507c4ef1"
    oauth_sig = "FAKE_OAUTH_" + "SIG_5550001"
    probes = [
        (
            "aws_sigv4",
            "Authorization: AWS4-HMAC-SHA256 Credential=" + "AKIA"
            + "IOSFODNN7EXAMPLE/20261201/us-east-1/s3/aws4_request, "
            f"SignedHeaders=host, Signature={signature}",
            [signature, "IOSFODNN7EXAMPLE", "SignedHeaders"],
            "Authorization: [REDACTED]",
        ),
        (
            "digest_quoted_params",
            'Authorization: Digest username="alice", realm="api", '
            f'nonce="dcd98b7102dd2f0e", uri="/x", response="{digest_response}"',
            [digest_response, "alice"],
            "Authorization: [REDACTED]",
        ),
        (
            "oauth1_quoted_params",
            'Proxy-Authorization: OAuth oauth_consumer_key="ck", '
            f'oauth_signature="{oauth_sig}"',
            [oauth_sig],
            "Proxy-Authorization: [REDACTED]",
        ),
        (
            "escaped_quotes_in_shell_arg",
            'curl -H "Authorization: Digest username=\\"alice\\", '
            f'response=\\"{digest_response}\\"" https://example.com',
            [digest_response],
            'curl -H "Authorization: [REDACTED]" https://example.com',
        ),
        (
            "bearer_keeps_scheme",
            "Authorization: Bearer super_secret_bearer_token_99",
            ["super_secret_bearer_token_99"],
            "Authorization: Bearer [REDACTED]",
        ),
        (
            "basic_keeps_scheme",
            "Proxy-Authorization: Basic dXNlcjpwYXNzMTIzNDU2",
            ["dXNlcjpwYXNzMTIzNDU2"],
            "Proxy-Authorization: Basic [REDACTED]",
        ),
        (
            "whole_value_typed_marker",
            "X-Goog-Api-Key: " + "AIza" + "SyD12345678901234567890123456789012",
            ["SyD12345"],
            "X-Goog-Api-Key: [REDACTED:google-api-key]",
        ),
    ]
    for label, raw, forbidden, expected in probes:
      with self.subTest(probe=label):
        out = sanitize.redact_text(raw)
        for value in forbidden:
          self.assertNotIn(value, out)
        self.assertEqual(out, expected)

  def test_cookie_redaction_survives_field_truncation(self) -> None:
    sess = "FAKE_SESS_" + "424242"
    text = ("a" * 80) + f" Cookie: theme=dark; JSESSIONID={sess}; x=1" + ("b" * 50)
    stats = sanitize.SanitizeStats()
    out = sanitize.sanitize_string(text, max_chars=130, stats=stats)
    self.assertTrue(stats.truncated)
    self.assertNotIn("FAKE_SESS", out)
    self.assertIn("JSESSIONID=[REDACTED]", out)

  def test_ansi_prefixed_tokens_and_nul_split_tokens_redacted(self) -> None:
    # ANSI color codes immediately before tokens must not break \b boundaries.
    oauth_tok = "ya29" + ".a0AfH6SMA_ansi_secret_12345"
    gh_tok = "ghp" + "_" + "A1b2C3d4E5f6" * 3
    red_oauth = sanitize.redact_text(f"\x1b[32m{oauth_tok}\x1b[0m")
    self.assertNotIn("a0AfH6SMA", red_oauth)
    self.assertIn("[REDACTED:google-oauth-token]", red_oauth)

    red_gh = sanitize.redact_text(f"\x1b[33m{gh_tok}\x1b[0m")
    self.assertNotIn("A1b2C3d4E5f6", red_gh)
    self.assertIn("[REDACTED:github-token]", red_gh)

    # NUL-split tokens in both redact_text and redact_diagnostic must strip
    # controls FIRST without inserting spaces so secrets cannot evade redaction.
    nul_split = "err: " + "ya29" + "\x00" + ".nul_split_secret_1234567890"
    for fn_name, fn in (
        ("redact_text", sanitize.redact_text),
        ("redact_diagnostic", lambda s: sanitize.redact_diagnostic(s, max_chars=500)),
    ):
      with self.subTest(fn=fn_name, case="nul_split_oauth"):
        out = fn(nul_split)
        self.assertNotIn("\x00", out)
        self.assertNotIn("nul_split_secret", out)
        self.assertNotIn("ya29" + ".", out)
        self.assertIn("[REDACTED:google-oauth-token]", out)

    # Mid-token ANSI escape sequences and NUL/control characters inside Bearer,
    # OAuth, and GitHub tokens must be stripped cleanly without splitting them.
    bearer_ansi = "Bearer eyJ" + "\x1b[31mABC123\x1b[0m" + "DEF456"
    bearer_nul = "Bearer eyJ" + "\x00ABC123\x01" + "DEF456"
    oauth_ansi = "ya29" + ".\x1b[31ma0AfH6SMA_mid\x1b[0m_ansi_secret_99"
    oauth_dot_nul = "ya29" + ".\x00" + "SECRET_1234567890_NUL_SPLIT"
    gh_mid_ansi = (
        "ghp" + "_12345678" + "\x1b[31m90abcdef1234567890abcdef1234\x1b[0m"
    )
    for fn_name, fn in (
        ("redact_text", sanitize.redact_text),
        ("redact_diagnostic", lambda s: sanitize.redact_diagnostic(s, max_chars=500)),
    ):
      with self.subTest(fn=fn_name, case="bearer_mid_ansi"):
        out = fn(bearer_ansi)
        self.assertEqual(out, "Bearer [REDACTED]")
        self.assertNotIn("ABC123", out)
        self.assertNotIn("DEF456", out)
      with self.subTest(fn=fn_name, case="bearer_mid_nul"):
        out = fn(bearer_nul)
        self.assertEqual(out, "Bearer [REDACTED]")
        self.assertNotIn("ABC123", out)
        self.assertNotIn("DEF456", out)
      with self.subTest(fn=fn_name, case="oauth_mid_ansi"):
        out = fn(oauth_ansi)
        self.assertEqual(out, "[REDACTED:google-oauth-token]")
        self.assertNotIn("a0AfH6SMA_mid", out)
        self.assertNotIn("ansi_secret_99", out)
      with self.subTest(fn=fn_name, case="oauth_dot_nul"):
        out = fn(oauth_dot_nul)
        self.assertEqual(out, "[REDACTED:google-oauth-token]")
        self.assertNotIn("SECRET_1234567890", out)
      with self.subTest(fn=fn_name, case="gh_mid_ansi"):
        out = fn(gh_mid_ansi)
        self.assertNotIn("90abcdef", out)
        self.assertNotIn("ghp" + "_", out)
        if fn_name == "redact_diagnostic":
          self.assertEqual(out, "[REDACTED:github-token]")
        else:
          self.assertEqual(out, "[REDACTED:github-token]\x1b[0m")

  def test_ansi_and_control_delimited_intact_secrets_not_fused_with_adjacent_words(
      self,
  ) -> None:
    aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
    oauth_tok = "ya29" + ".a0AfH6SMA_secret_1234567890"
    api_val = "my_super_secret_" + "api_key_value_123"
    bearer_val = "eyJ" + "abcdef123456"
    jwt_part = "eyJ" + "hbGciOiJIUzI1NiJ9.secret_payload"
    nul_oauth = "ya29" + ".\x00" + "NUL_SPLIT_1234567890"

    repros = [
        (
            "nul_delimited_aws_key",
            f"prefix\x00{aws_key}\x00suffix",
            [aws_key],
            ["prefix\x00[REDACTED:aws-access-key-id]\x00suffix"],
            ["prefix", "suffix", "[REDACTED:aws-access-key-id]"],
        ),
        (
            "ansi_delimited_header",
            f"foo\x1b[32mX-Api-Key: {api_val}\x1b[0m",
            [api_val],
            ["X-Api-Key: [REDACTED]"],
            ["foo X-Api-Key: [REDACTED]"],
        ),
        (
            "ansi_delimited_oauth",
            f"token\x1b[32m{oauth_tok}\x1b[0m",
            ["a0AfH6SMA_secret"],
            ["[REDACTED:google-oauth-token]"],
            ["token [REDACTED:google-oauth-token]"],
        ),
        (
            "ansi_reset_followed_by_word",
            f"\x1b[33m{aws_key}\x1b[0mused",
            [aws_key],
            ["\x1b[33m[REDACTED:aws-access-key-id]\x1b[0mused"],
            ["[REDACTED:aws-access-key-id] used"],
        ),
        (
            "ansi_between_bearer_and_token",
            f"Bearer\x1b[32m{bearer_val}\x1b[0m",
            [bearer_val],
            ["Bearer\x1b[32m[REDACTED]\x1b[0m"],
            ["Bearer [REDACTED]"],
        ),
        (
            "csi_erase_line_before_bearer",
            f"progress\x1b[2KBearer {jwt_part}",
            ["secret_payload", jwt_part],
            ["progress\x1b[2KBearer [REDACTED]"],
            ["progress Bearer [REDACTED]"],
        ),
        (
            "combined_delimited_and_mid_token_splits",
            (
                f"ERR\x1b[31m{aws_key}\x1b[0mDONE and "
                + "Bearer eyJ\x1b[31mABC123\x1b[0mDEF456 and "
                + nul_oauth
            ),
            [aws_key, "ABC123", "DEF456", "NUL_SPLIT_1234567890"],
            [
                "[REDACTED:aws-access-key-id]",
                "Bearer [REDACTED]",
                "[REDACTED:google-oauth-token]",
            ],
            [
                "[REDACTED:aws-access-key-id]",
                "Bearer [REDACTED]",
                "[REDACTED:google-oauth-token]",
            ],
        ),
    ]
    for fn_name, fn in (
        ("redact_text", sanitize.redact_text),
        ("redact_diagnostic", lambda s: sanitize.redact_diagnostic(s, max_chars=500)),
    ):
      for label, raw, forbidden, expected_text, expected_diag in repros:
        with self.subTest(fn=fn_name, case=label):
          out = fn(raw)
          if fn_name == "redact_diagnostic":
            self.assertNotIn("\x1b", out)
            self.assertNotIn("\x00", out)
            expected_fragments = expected_diag
          else:
            expected_fragments = expected_text
          for secret in forbidden:
            self.assertNotIn(secret, out)
          for fragment in expected_fragments:
            self.assertIn(fragment, out)
          # Idempotency check on redacted output.
          again = sanitize.SanitizeStats()
          self.assertEqual(sanitize.redact_text(out, stats=again), out)
          self.assertEqual(again.redactions, 0)

  def test_nul_separated_file_lists_remain_distinct_and_preserve_separators(
      self,
  ) -> None:
    # Unredacted NUL-delimited output (e.g. git ls-files -z, find -print0)
    # must keep its NUL separators so distinct lists never collapse together.
    list_a = "a\x00bc\x00"
    list_b = "ab\x00c\x00"
    stats_a = sanitize.SanitizeStats()
    stats_b = sanitize.SanitizeStats()
    out_a = sanitize.redact_text(list_a, stats=stats_a)
    out_b = sanitize.redact_text(list_b, stats=stats_b)
    self.assertEqual(out_a, list_a)
    self.assertEqual(out_b, list_b)
    self.assertNotEqual(out_a, out_b)
    self.assertEqual(stats_a.redactions, 0)
    self.assertEqual(stats_b.redactions, 0)

    # When a secret sits inside a NUL-separated stream, mask only the secret
    # span while keeping surrounding NUL separators intact.
    aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
    stream = f"src/a.py\x00{aws_key}\x00src/b.py\x00"
    out_stream = sanitize.redact_text(stream)
    self.assertEqual(out_stream, "src/a.py\x00[REDACTED:aws-access-key-id]\x00src/b.py\x00")
    again = sanitize.SanitizeStats()
    self.assertEqual(sanitize.redact_text(out_stream, stats=again), out_stream)
    self.assertEqual(again.redactions, 0)

    # A NUL inside a split secret is still completely scrubbed without
    # swallowing the following NUL-separated argument ("file2").
    split_sec = "file1\x00" + "ya29" + "\x00.nul_split_secret_1234567890\x00file2"
    out_split = sanitize.redact_text(split_sec)
    self.assertNotIn("nul_split_secret", out_split)
    self.assertNotIn("ya29", out_split)
    self.assertEqual(
        out_split, "file1\x00[REDACTED:google-oauth-token]\x00file2"
    )
    again_split = sanitize.SanitizeStats()
    self.assertEqual(
        sanitize.redact_text(out_split, stats=again_split), out_split
    )
    self.assertEqual(again_split.redactions, 0)

  def test_dual_view_cookie_and_set_cookie_preserve_inner_secret_redactions(
      self,
  ) -> None:
    jwt = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
        + ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlNlY3JldCJ9"
        + ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    oauth = "ya29" + ".a0AfH6SMA_super_secret_oauth_token_12345"
    aiza = "AIza" + "SyD12345678901234567890123456789012"
    akia = "AKIA" + "IOSFODNN7EXAMPLE"
    ghp = "ghp" + "_" + "A1b2C3d4E5f6" * 3

    probes = [
        (
            "set_cookie_path_jwt",
            f"HTTP/1.1 200 OK\nSet-Cookie: seen=1; Path=/share/{jwt}",
            ["SflKxwRJSMeKKF2QT4", "seen=1"],
            "Set-Cookie: seen=[REDACTED]; Path=/share/[REDACTED:jwt]",
        ),
        (
            "set_cookie_path_oauth",
            f"HTTP/1.1 200 OK\nSet-Cookie: sid=123; Path=/oauth/{oauth}; HttpOnly",
            ["a0AfH6SMA", "sid=123"],
            "Set-Cookie: sid=[REDACTED]; Path=/oauth/[REDACTED:google-oauth-token]; HttpOnly",
        ),
        (
            "set_cookie_path_temp_tail",
            "Set-Cookie: sid=123; Path=/a/temp:supersecret99; HttpOnly",
            ["supersecret99", "sid=123"],
            "Set-Cookie: sid=[REDACTED]; Path=/a/[REDACTED]; HttpOnly",
        ),
        (
            "cookie_name_google_api_key",
            f"Cookie: {aiza}=1",
            ["SyD12345"],
            "Cookie: [REDACTED]",
        ),
        (
            "cookie_name_aws_key",
            f"Cookie: {akia}=1; other=secret",
            [akia, "secret"],
            "Cookie: [REDACTED]; other=[REDACTED]",
        ),
        (
            "cookie_name_github_token",
            f"Cookie: {ghp}=1",
            ["A1b2C3d4E5f6"],
            "Cookie: [REDACTED]",
        ),
        (
            "cookie_name_jwt",
            f"Cookie: {jwt}=1",
            ["SflKxwRJSMeKKF2QT4"],
            "Cookie: [REDACTED]",
        ),
        (
            "set_cookie_domain_partial_aws_key",
            f"Set-Cookie: sid=123; Domain=foo.{akia}.com; HttpOnly",
            [akia, "sid=123"],
            "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED]; HttpOnly",
        ),
        (
            "set_cookie_domain_full_jwt",
            f"Set-Cookie: sid=123; Domain={jwt}; HttpOnly",
            ["SflKxwRJSMeKKF2QT4", "sid=123"],
            "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED:jwt]; HttpOnly",
        ),
        (
            "folded_set_cookie_with_inner_jwt",
            (
                "Set-Cookie: a=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/, "
                f"b=2; Path=/share/{jwt}; Secure"
            ),
            ["SflKxwRJSMeKKF2QT4", "a=1", "b=2"],
            (
                "Set-Cookie: a=[REDACTED]; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/, "
                "b=[REDACTED]; Path=/share/[REDACTED:jwt]; Secure"
            ),
        ),
    ]
    for label, plain_raw, forbidden, expected_fragment in probes:
      with self.subTest(probe=label):
        plain_out = sanitize.redact_text(plain_raw)
        colored_raw = f"\x1b[32m{plain_raw}\x1b[0m"
        colored_out = sanitize.redact_text(colored_raw)
        for secret in forbidden:
          self.assertNotIn(secret, plain_out)
          self.assertNotIn(secret, colored_out)
        self.assertIn(expected_fragment, plain_out)
        # Dual-view ANSI path must match the plain fast path verbatim.
        self.assertEqual(colored_out, f"\x1b[32m{plain_out}\x1b[0m")
        again = sanitize.SanitizeStats()
        self.assertEqual(sanitize.redact_text(colored_out, stats=again), colored_out)
        self.assertEqual(again.redactions, 0)

  def test_ecma48_csi_params_and_combined_prefix_mid_token_splits(self) -> None:
    aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
    aiza = "AIza" + "SyD12345678901234567890123456789012"
    ghp = "ghp" + "_" + "A1b2C3d4E5f6" * 3
    jwt = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
        + ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlNlY3JldCJ9"
        + ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    probes = [
        (
            "truecolor_sgr_colon_aws",
            f"\x1b[38:2:255:0:0m{aws_key}\x1b[0m",
            [aws_key],
            "[REDACTED:aws-access-key-id]",
        ),
        (
            "truecolor_sgr_colon_mid_oauth",
            "ya29" + ".\x1b[38:2:255:0:0mSECRET_1234567890_LEAK\x1b[0m",
            ["SECRET_1234567890_LEAK", "ya29" + "."],
            "[REDACTED:google-oauth-token]",
        ),
        (
            "curly_underline_sgr_colon_aiza",
            f"\x1b[4:3m{aiza}\x1b[0m",
            ["SyD12345"],
            "[REDACTED:google-api-key]",
        ),
        (
            "private_csi_gt_ghp",
            f"\x1b[>4;2m{ghp}\x1b[0m",
            ["A1b2C3d4E5f6"],
            "[REDACTED:github-token]",
        ),
        (
            "csi_erase_plus_mid_sgr_bearer",
            "progress\x1b[2KBearer eyJ\x1b[31mABC123\x1b[0mDEF456",
            ["ABC123", "DEF456", "eyJ"],
            "Bearer [REDACTED]",
        ),
        (
            "prefix_sgr_plus_mid_sgr_aws",
            "prefix\x1b[32mAKIA\x1b[31mIOSFODNN7EXAMPLE\x1b[0m",
            ["AKIA", "IOSFODNN7EXAMPLE"],
            "[REDACTED:aws-access-key-id]",
        ),
        (
            "prefix_sgr_plus_mid_sgr_aws_suffix",
            "prefix\x1b[32mAKIA\x1b[31mIOSFODNN7EXAMPLE\x1b[0msuffix",
            ["AKIA", "IOSFODNN7EXAMPLE"],
            "[REDACTED:aws-access-key-id]",
        ),
        (
            "prefix_nul_plus_mid_nul_aws_suffix",
            "prefix\x00AKIA\x00IOSFODNN7EXAMPLE\x00suffix",
            ["AKIA", "IOSFODNN7EXAMPLE"],
            "[REDACTED:aws-access-key-id]",
        ),
        (
            "prefix_sgr_plus_sgr_sep_plus_mid_sgr_bearer",
            "prefix\x1b[32mBearer\x1b[33meyJ\x1b[31mABC123\x1b[0mDEF456",
            ["ABC123", "DEF456", "eyJ"],
            "[REDACTED]",
        ),
        (
            "cli_flag_sgr_sep_and_mid_split",
            "cmd --api-key\x1b[31msec\x1b[0mret123",
            ["sec", "ret123"],
            "[REDACTED]",
        ),
        (
            "prefix_sgr_plus_mid_sgr_jwt",
            f"prefix\x1b[32meyJ\x1b[31m{jwt[3:]}\x1b[0m",
            ["SflKxwRJSMeKKF2QT4", "eyJ"],
            "[REDACTED:jwt]",
        ),
        (
            "prefix_sgr_header_and_mid_sgr_val",
            "foo\x1b[32mX-Api-Key: sec\x1b[31mret123\x1b[0m",
            ["sec", "ret123"],
            "X-Api-Key: [REDACTED]",
        ),
        (
            "prefix_sgr_temp_tail_and_mid_split",
            "prefix\x1b[32mtemp:sec\x1b[31mret99\x1b[0m",
            ["sec", "ret99"],
            "[REDACTED]",
        ),
        (
            "prefix_sgr_url_userinfo_and_mid_split",
            "prefix\x1b[32mhttps://alice:s3c\x1b[31mr3t@example.com\x1b[0m",
            ["alice", "s3c", "r3t"],
            "https://[REDACTED]@example.com",
        ),
        (
            "prefix_sgr_env_assign_and_mid_split",
            "prefix\x1b[32mAPI_KEY=sec\x1b[31mret123\x1b[0m",
            ["sec", "ret123"],
            "API_KEY=[REDACTED]",
        ),
    ]
    for label, raw, forbidden, expected_marker in probes:
      with self.subTest(probe=label):
        out = sanitize.redact_text(raw)
        for secret in forbidden:
          self.assertNotIn(secret, out)
        self.assertIn(expected_marker, out)
        again = sanitize.SanitizeStats()
        self.assertEqual(sanitize.redact_text(out, stats=again), out)
        self.assertEqual(again.redactions, 0)

        diag = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertNotIn("\x1b", diag)
        self.assertNotIn("\x00", diag)
        for secret in forbidden:
          self.assertNotIn(secret, diag)
        self.assertIn(expected_marker, diag)

  def test_dual_view_ansi_control_path_scales_linearly(self) -> None:
    aws_key = "AKIA" + "IOSFODNN7EXAMPLE"

    def measure_dual_view_work(payload: str) -> tuple[int, str]:
      orig_build_views = sanitize._build_views
      orig_assign = sanitize._scan_assign_val_end
      views: list[tuple[_WorkStr, _WorkStr]] = []
      assign_calls = [0]

      def _counting_views(
          s: str,
      ) -> tuple[str, str, list[int], list[int], frozenset[int]]:
        c, sp, c2o, s2c, bounds = orig_build_views(s)
        wc, wsp = _WorkStr(c), _WorkStr(sp)
        views.append((wc, wsp))
        return wc, wsp, c2o, s2c, bounds

      def _counting_assign(*args: object, **kwargs: object) -> int:
        assign_calls[0] += 1
        return orig_assign(*args, **kwargs)

      c_bearer = _CountingRegex(sanitize._BEARER_BASIC_VAL_RE)
      c_hdr = _CountingRegex(sanitize._SENSITIVE_HEADER_UNBOUNDED_RE)
      c_cli = _CountingRegex(sanitize._CLI_FLAG_NAME_RE)
      st = sanitize.SanitizeStats()
      with mock.patch.object(sanitize, "_build_views", side_effect=_counting_views), \
          mock.patch.object(sanitize, "_scan_assign_val_end", side_effect=_counting_assign), \
          mock.patch.object(sanitize, "_BEARER_BASIC_VAL_RE", c_bearer), \
          mock.patch.object(sanitize, "_SENSITIVE_HEADER_UNBOUNDED_RE", c_hdr), \
          mock.patch.object(sanitize, "_CLI_FLAG_NAME_RE", c_cli):
        out = sanitize.redact_text(payload, stats=st)
      find_work = sum(
          wc.find_calls + wc.find_scanned_chars + wsp.find_calls + wsp.find_scanned_chars
          for wc, wsp in views
      )
      work = (
          find_work
          + assign_calls[0]
          + c_bearer.calls
          + c_bearer.matched_chars
          + c_hdr.calls
          + c_hdr.matched_chars
          + c_cli.calls
          + c_cli.matched_chars
          + st.redactions
      )
      return work, out

    payloads = {
        "mixed_ansi_tokens": (
            lambda n: f"ERR\x1b[31m{aws_key}\x1b[0mDONE " * n
            + "Bearer eyJ\x1b[31mABC123\x1b[0mDEF456 " * n,
            125,
            500,
            [aws_key, "ABC123"],
        ),
        "colored_quoted_escaped_headers": (
            lambda n: "\x1b[32m\"" + ("\\nCookie: a=1" * n) + "\"\x1b[0m",
            250,
            1_000,
            ["a=1"],
        ),
        "colored_escaped_dquote_headers": (
            lambda n: "\x1b[32m\"{\\\"h\\\": \\\""
            + ("\\nCookie: a=1" * n)
            + "\\\"}\"\x1b[0m",
            250,
            1_000,
            ["a=1"],
        ),
        "cli_pwd_nul": (
            lambda n: "--pwd\x00" * n,
            500,
            2_000,
            [],
        ),
        "cli_token_ansi": (
            lambda n: "--token\x1b[0m" * n,
            500,
            2_000,
            [],
        ),
        "cli_api_key_ansi_values": (
            lambda n: ("--api-key\x1b[31m" + ("x" * 20)) * n,
            250,
            1_000,
            ["x" * 20],
        ),
        "ghp_tokens_linear": (
            lambda n: ("ghp_" + ("A" * 36) + "\x1b[0m ") * n,
            500,
            2_000,
            ["AAAA" * 4],
        ),
        "aiza_truncated_prefix_linear": (
            lambda n: ("AIza1234\x1b[0m" * n) + ("B" * 35),
            500,
            2_000,
            ["BBBB" * 4],
        ),
        "cli_quoted_values": (
            lambda n: ('--api-key\x1b[0m "' + ("x" * 20) + '" ') * n,
            250,
            1_000,
            ["x" * 20],
        ),
        "env_quoted_values": (
            lambda n: ('token\x1b[0m="' + ("x" * 20) + '" ') * n,
            250,
            1_000,
            ["x" * 20],
        ),
        "cli_nul_quote_prefix": (
            lambda n: '--api-key\x00"a ' * n,
            250,
            1_000,
            [],
        ),
    }
    for label, (builder, n_small, n_large, forbidden) in payloads.items():
      with self.subTest(payload=label):
        w_small, out_small = measure_dual_view_work(builder(n_small))
        w_large, out_large = measure_dual_view_work(builder(n_large))
        for secret in forbidden:
          self.assertNotIn(secret, out_small)
          self.assertNotIn(secret, out_large)
        self.assertGreater(w_small, 0, f"{label}: vacuous small work=0")
        self.assertGreater(w_large, 0, f"{label}: vacuous large work=0")
        self.assertLessEqual(
            w_large / w_small,
            5.5,
            f"{label}: non-linear ANSI work small={w_small} large={w_large}",
        )

  def test_nameless_and_padded_cookie_headers_redacted(self) -> None:
    b64_tok = "WlFTRUtSRVRB" + "QUExMTE"
    raw_tok = "ZQSEKRET" + "AAA111"
    path_sec = "PATH_SEC_" + "9090"
    probes = [
        ("single_pad", f"Cookie: {b64_tok}=", [b64_tok], "Cookie: [REDACTED]"),
        ("double_pad", f"Cookie: {b64_tok}==", [b64_tok], "Cookie: [REDACTED]"),
        ("triple_pad", f"Cookie: {b64_tok}===", [b64_tok], "Cookie: [REDACTED]"),
        (
            "set_cookie_padded_keeps_attrs",
            f"Set-Cookie: {b64_tok}=; Path=/; HttpOnly",
            [b64_tok],
            "Set-Cookie: [REDACTED]; Path=/; HttpOnly",
        ),
        (
            "non_token_lhs_empty_rhs",
            f"> cookie: {raw_tok}, sid=",
            [raw_tok],
            "> cookie: [REDACTED]",
        ),
        (
            "non_token_lhs_nonempty_rhs",
            f"Cookie: {raw_tok}, sid=abc",
            [raw_tok, "abc"],
            "Cookie: [REDACTED]",
        ),
        (
            "set_cookie_path_with_query_scrubbed",
            f"Set-Cookie: a=1; Path=/a?token={path_sec}; HttpOnly",
            [path_sec],
            "Set-Cookie: a=[REDACTED]; Path=[REDACTED]; HttpOnly",
        ),
        (
            "valid_name_with_padded_b64_value",
            f"Cookie: tok={b64_tok}==",
            [b64_tok],
            "Cookie: tok=[REDACTED]",
        ),
    ]
    for label, raw, forbidden, expected in probes:
      with self.subTest(probe=label):
        stats = sanitize.SanitizeStats()
        out = sanitize.redact_text(raw, stats=stats)
        for secret in forbidden:
          self.assertNotIn(secret, out)
        self.assertEqual(out, expected)
        self.assertGreater(stats.redactions, 0)
        again = sanitize.SanitizeStats()
        self.assertEqual(sanitize.redact_text(out, stats=again), out)
        self.assertEqual(again.redactions, 0)

  def test_same_quote_opening_header_values_redacted(self) -> None:
    sec = "QZSECRET" + "4242"
    s1 = "COOKIE_S1_" + "111"
    s2 = "COOKIE_S2_" + "222"
    probes = [
        (
            "double_quoted_api_key",
            f'"X-Api-Key: "{sec}""',
            [sec],
            '"X-Api-Key: [REDACTED]"',
        ),
        (
            "curl_double_quoted_auth_token",
            f'curl -H "X-Auth-Token: "{sec}"" https://example.com',
            [sec],
            'curl -H "X-Auth-Token: [REDACTED]" https://example.com',
        ),
        (
            "single_quoted_cookie",
            f"'Cookie: 'a=1; s={sec}''",
            [sec],
            "'Cookie: [REDACTED]'",
        ),
        (
            "json_same_quote_preserves_trailing_fields",
            f'{{"h": "X-Api-Key: "{sec}"", "status": 200}}',
            [sec],
            '{"h": "X-Api-Key: [REDACTED]", "status": 200}',
        ),
        (
            "escaped_same_quote",
            f'\\"X-Api-Key: \\"{sec}\\"\\"',
            [sec],
            '\\"X-Api-Key: [REDACTED]\\"',
        ),
        (
            "inner_cookie_quotes_before_semicolon",
            f'"Cookie: prefs="{s1}"; sid={s2}"',
            [s1, s2],
            '"Cookie: prefs=[REDACTED]; sid=[REDACTED]"',
        ),
    ]
    for label, raw, forbidden, expected in probes:
      with self.subTest(probe=label):
        stats = sanitize.SanitizeStats()
        out = sanitize.redact_text(raw, stats=stats)
        for secret in forbidden:
          self.assertNotIn(secret, out)
        self.assertEqual(out, expected)
        self.assertGreater(stats.redactions, 0)
        again = sanitize.SanitizeStats()
        self.assertEqual(sanitize.redact_text(out, stats=again), out)
        self.assertEqual(again.redactions, 0)

    # An empty quoted header inside JSON must remain untouched and valid JSON.
    empty_json = '{"h": "X-Api-Key: ", "status": 200}'
    self.assertEqual(sanitize.redact_text(empty_json), empty_json)

  def test_mid_string_headers_in_json_and_quoted_cli_preserve_trailing_structure(self) -> None:
    sec_j5 = "SECRET_" + "J5_999"
    sec_cli = "SECRET_" + "CLI_888"
    sec_nested = "SECRET_" + "NEST_777"
    sec_b1 = "SECRET_" + "B1_666"
    sec_b2 = "SECRET_" + "B2_555"

    json_probes = [
        (
            "json_prose_before_auth",
            '{"message": "Failed authorization: invalid scope", "status": 403, "ok": false}',
            ["invalid scope"],
            '{"message": "Failed authorization: [REDACTED]", "status": 403, "ok": false}',
        ),
        (
            "json_crlf_before_cookie",
            f'{{"raw": "GET / HTTP/1.1\\r\\nCookie: a=1; b={sec_j5}", "status": 200}}',
            [sec_j5],
            '{"raw": "GET / HTTP/1.1\\r\\nCookie: a=[REDACTED]; b=[REDACTED]", "status": 200}',
        ),
        (
            "json_nested_escaped_quotes",
            f'{{"raw": "{{\\"h\\": \\"Cookie: a=1; b={sec_nested}\\", \\"k\\": 1}}"}}',
            [sec_nested],
            '{"raw": "{\\"h\\": \\"Cookie: a=[REDACTED]; b=[REDACTED]\\", \\"k\\": 1}"}',
        ),
        (
            "json_two_headers_same_string",
            (
                f'{{"raw": "GET / HTTP/1.1\\r\\nCookie: a=1; b={sec_b1}\\r\\n'
                f'Authorization: Bearer {sec_b2}", "status": 200}}'
            ),
            [sec_b1, sec_b2],
            (
                '{"raw": "GET / HTTP/1.1\\r\\nCookie: a=[REDACTED]; b=[REDACTED]\\r\\n'
                'Authorization: Bearer [REDACTED]", "status": 200}'
            ),
        ),
    ]
    for label, raw, forbidden, expected in json_probes:
      with self.subTest(probe=label):
        out = sanitize.redact_text(raw)
        for secret in forbidden:
          self.assertNotIn(secret, out)
        self.assertEqual(out, expected)
        json.loads(out)  # Must remain valid JSON.
        again = sanitize.SanitizeStats()
        self.assertEqual(sanitize.redact_text(out, stats=again), out)
        self.assertEqual(again.redactions, 0)

    other_probes = [
        (
            "curl_leading_space_cookie",
            f'curl -H " Cookie: a=1; b={sec_cli}" https://example.com',
            [sec_cli],
            'curl -H " Cookie: a=[REDACTED]; b=[REDACTED]" https://example.com',
        ),
        (
            "escaped_json_opener",
            '{\\"message\\": \\"Failed authorization: invalid scope\\", \\"status\\": 403}',
            ["invalid scope"],
            '{\\"message\\": \\"Failed authorization: [REDACTED]\\", \\"status\\": 403}',
        ),
        (
            "apostrophe_in_prose_not_opener",
            f"don't leak Cookie: a=1'tail; b={sec_cli}",
            ["tail", sec_cli],
            "don't leak Cookie: a=[REDACTED]; b=[REDACTED]",
        ),
    ]
    for label, raw, forbidden, expected in other_probes:
      with self.subTest(probe=label):
        out = sanitize.redact_text(raw)
        for secret in forbidden:
          self.assertNotIn(secret, out)
        self.assertEqual(out, expected)
        again = sanitize.SanitizeStats()
        self.assertEqual(sanitize.redact_text(out, stats=again), out)
        self.assertEqual(again.redactions, 0)

  def test_literal_escaped_newlines_inside_header_values(self) -> None:
    tail_sec = "QZSECRET" + "4242"
    sec_j5 = "SECRET_" + "J5_111"
    probes = [
        (
            "raw_literal_lf_does_not_leak_tail",
            f"X-Auth-Token: abc\\n{tail_sec}",
            [tail_sec],
            "X-Auth-Token: [REDACTED]",
        ),
        (
            "raw_literal_cr_does_not_leak_tail",
            f"X-Auth-Token: abc\\r{tail_sec}",
            [tail_sec],
            "X-Auth-Token: [REDACTED]",
        ),
        (
            "raw_literal_crlf_does_not_leak_tail",
            f"X-Auth-Token: abc\\r\\n{tail_sec}",
            [tail_sec],
            "X-Auth-Token: [REDACTED]",
        ),
        (
            "raw_literal_double_lf_does_not_leak_tail",
            f"X-Auth-Token: abc\\n\\n{tail_sec}",
            [tail_sec],
            "X-Auth-Token: [REDACTED]",
        ),
        (
            "raw_literal_double_crlf_does_not_leak_tail",
            f"X-Auth-Token: abc\\r\\n\\r\\n{tail_sec}",
            [tail_sec],
            "X-Auth-Token: [REDACTED]",
        ),
        (
            "non_closing_quote_after_escaped_crlf_does_not_leak_tail",
            f'"X-Auth-Token: secret1\\r\\n"{tail_sec}"',
            ["secret1", tail_sec],
            '"X-Auth-Token: [REDACTED]"',
        ),
        (
            "escaped_non_closing_quote_after_crlf_does_not_leak_tail",
            f'{{"raw": "{{\\"h\\": \\"X-Auth-Token: secret1\\r\\n\\"{tail_sec}\\", \\"ok\\": true}}"}}',
            ["secret1", tail_sec],
            '{"raw": "{\\"h\\": \\"X-Auth-Token: [REDACTED]\\", \\"ok\\": true}"}',
        ),
        (
            "http_post_bytes_dump_preserves_json_body",
            f"b'POST /api HTTP/1.1\\r\\nHost: example.com\\r\\nX-Api-Key: {tail_sec}\\r\\n\\r\\n{{\"count\":1}}'",
            [tail_sec],
            "b'POST /api HTTP/1.1\\r\\nHost: example.com\\r\\nX-Api-Key: [REDACTED]\\r\\n\\r\\n{\"count\":1}'",
        ),
        (
            "http_post_bytes_dump_obs_fold_then_preserves_body",
            f"b'POST /api HTTP/1.1\\r\\nX-Api-Key: sec1\\r\\n {tail_sec}\\r\\n\\r\\n{{\"count\":1}}'",
            ["sec1", tail_sec],
            "b'POST /api HTTP/1.1\\r\\nX-Api-Key: [REDACTED]\\r\\n\\r\\n{\"count\":1}'",
        ),
        (
            "http_response_bytes_dump_preserves_json_body",
            f"b'HTTP/1.1 200 OK\\r\\nSet-Cookie: sid={tail_sec}; HttpOnly\\r\\n\\r\\n{{\"ok\":true}}'",
            [tail_sec],
            "b'HTTP/1.1 200 OK\\r\\nSet-Cookie: sid=[REDACTED]; HttpOnly\\r\\n\\r\\n{\"ok\":true}'",
        ),
        (
            "http_post_lf_dump_preserves_json_body",
            f"b'POST /api HTTP/1.1\\nHost: example.com\\nX-Api-Key: {tail_sec}\\n\\n{{\"count\":1}}'",
            [tail_sec],
            "b'POST /api HTTP/1.1\\nHost: example.com\\nX-Api-Key: [REDACTED]\\n\\n{\"count\":1}'",
        ),
        (
            "http_post_two_sensitive_headers_preserves_body",
            f"b'POST /api HTTP/1.1\\r\\nCookie: a=1; b={sec_j5}\\r\\nX-Api-Key: {tail_sec}\\r\\n\\r\\n{{\"count\":1}}'",
            [sec_j5, tail_sec],
            "b'POST /api HTTP/1.1\\r\\nCookie: a=[REDACTED]; b=[REDACTED]\\r\\nX-Api-Key: [REDACTED]\\r\\n\\r\\n{\"count\":1}'",
        ),
        (
            "http_post_json_encoded_dump_preserves_body",
            f'{{"dump": "POST /api HTTP/1.1\\r\\nHost: example.com\\r\\nX-Api-Key: {tail_sec}\\r\\n\\r\\n{{\\"count\\":1}}"}}',
            [tail_sec],
            '{"dump": "POST /api HTTP/1.1\\r\\nHost: example.com\\r\\nX-Api-Key: [REDACTED]\\r\\n\\r\\n{\\"count\\":1}"}',
        ),
        (
            "http_dump_quote_close_resets_before_bare_header",
            f"b'POST /1 HTTP/1.1\\r\\nX-Api-Key: {sec_j5}' X-Auth-Token: abc\\r\\n\\r\\n{tail_sec}",
            [sec_j5, tail_sec],
            "b'POST /1 HTTP/1.1\\r\\nX-Api-Key: [REDACTED]' X-Auth-Token: [REDACTED]",
        ),
        (
            "raw_literal_obs_fold_space_does_not_leak_tail",
            f"X-Auth-Token: abc\\r\\n {tail_sec}",
            [tail_sec],
            "X-Auth-Token: [REDACTED]",
        ),
        (
            "raw_literal_obs_fold_tab_does_not_leak_tail",
            f"X-Auth-Token: abc\\r\\n\\tHost: {tail_sec}",
            [tail_sec],
            "X-Auth-Token: [REDACTED]",
        ),
        (
            "crlf_before_next_header_stops_cleanly",
            f"GET / HTTP/1.1\\r\\nCookie: a=1; b={sec_j5}\\r\\nHost: example.com",
            [sec_j5],
            "GET / HTTP/1.1\\r\\nCookie: a=[REDACTED]; b=[REDACTED]\\r\\nHost: example.com",
        ),
        (
            "crlf_before_closer_stops_cleanly",
            f'{{"h": "X-Auth-Token: {tail_sec}\\r\\n", "ok": true}}',
            [tail_sec],
            '{"h": "X-Auth-Token: [REDACTED]\\r\\n", "ok": true}',
        ),
        (
            "lf_before_next_header_stops_cleanly",
            f"X-Auth-Token: {tail_sec}\\nHost: example.com",
            [tail_sec],
            "X-Auth-Token: [REDACTED]\\nHost: example.com",
        ),
        (
            "lf_before_closer_stops_cleanly",
            f'{{"h": "X-Auth-Token: {tail_sec}\\n", "ok": true}}',
            [tail_sec],
            '{"h": "X-Auth-Token: [REDACTED]\\n", "ok": true}',
        ),
        (
            "lf_at_eol_stops_cleanly",
            f"X-Auth-Token: {tail_sec}\\n",
            [tail_sec],
            "X-Auth-Token: [REDACTED]\\n",
        ),
    ]
    for label, raw, forbidden, expected in probes:
      with self.subTest(probe=label):
        out = sanitize.redact_text(raw)
        for secret in forbidden:
          self.assertNotIn(secret, out)
        self.assertEqual(out, expected)
        again = sanitize.SanitizeStats()
        self.assertEqual(sanitize.redact_text(out, stats=again), out)
        self.assertEqual(again.redactions, 0)
        # Dual-view ANSI path must match the plain fast path verbatim.
        colored_out = sanitize.redact_text(f"\x1b[32m{raw}\x1b[0m")
        self.assertEqual(colored_out, f"\x1b[32m{expected}\x1b[0m")

  def test_boundary_shadowing_quotes_and_multi_redacted_cookie_attributes(
      self,
  ) -> None:
    aiza = "AIza" + "B" * 35
    akia = "AKIA" + "0" * 16
    probes = [
        (
            "aiza_truncated_prefix_does_not_shadow_interior_token",
            f"AIza1234\x1b[0mAIza\x1b[31m{'B' * 35}",
            ["BBBB"],
            "[REDACTED]",
        ),
        (
            "akia_truncated_prefix_does_not_shadow_interior_token",
            f"AKIA1234\x1b[0mAKIA\x1b[31m{'0' * 16}",
            ["0000"],
            "AKIA1234\x1b[0m[REDACTED:aws-access-key-id]",
        ),
        (
            "single_quote_opener_at_ansi_boundary_closes_before_trailing_safe",
            "prefix\x1b[32m'X-Api-Key: secret123' trailing_safe",
            ["secret123"],
            "prefix\x1b[32m'X-Api-Key: [REDACTED]' trailing_safe",
        ),
        (
            "consecutive_redacted_markers_in_set_cookie_domain_idempotent",
            f"Set-Cookie: a=1; Domain={aiza}{aiza}",
            ["BBBB"],
            "Set-Cookie: a=[REDACTED]; Domain=[REDACTED:google-api-key][REDACTED:google-api-key]",
        ),
    ]
    for label, raw, forbidden, expected in probes:
      with self.subTest(probe=label):
        out = sanitize.redact_text(raw)
        for secret in forbidden:
          self.assertNotIn(secret, out)
        self.assertEqual(out, expected)
        self.assertEqual(sanitize.redact_text(out), out)

  def test_nested_json_trailing_backslash_headers_and_escaped_leads(
      self,
  ) -> None:
    ghp = "ghp_" + "A" * 36
    aiza = "AIza" + "B" * 35
    probes = [
        (
            "json_l1_trailing_backslash_preserves_closing_quote",
            '{"raw": "{\\"h\\": \\"X-Api-Key: sec1\\\\\\\\\\", \\"ok\\": 1}"}',
            ["sec1"],
            '{"raw": "{\\"h\\": \\"X-Api-Key: [REDACTED]\\", \\"ok\\": 1}"}',
        ),
        (
            "json_l2_trailing_backslash_preserves_outer_json",
            '"{\\"raw\\": \\"{\\\\\\"h\\\\\\": \\\\\\"X-Api-Key: sec2\\\\\\\\\\\\\\\\\\\\\\", \\\\\\"ok\\\\\\": 1}\\"}"',
            ["sec2"],
            '"{\\"raw\\": \\"{\\\\\\"h\\\\\\": \\\\\\"X-Api-Key: [REDACTED]\\\\\\", \\\\\\"ok\\\\\\": 1}\\"}"',
        ),
        (
            "json_l3_nested_header_preserves_outer_json",
            '"{\\"a\\": \\"{\\\\\\"b\\\\\\": \\\\\\"{\\\\\\\\\\\\\\"h\\\\\\\\\\\\\\": \\\\\\\\\\\\\\"X-Api-Key: sec3\\\\\\\\\\\\\\", \\\\\\\\\\\\\\"ok\\\\\\\\\\\\\\": 1}\\\\\\"}\\"}"',
            ["sec3"],
            '"{\\"a\\": \\"{\\\\\\"b\\\\\\": \\\\\\"{\\\\\\\\\\\\\\"h\\\\\\\\\\\\\\": \\\\\\\\\\\\\\"X-Api-Key: [REDACTED]\\\\\\\\\\\\\\", \\\\\\\\\\\\\\"ok\\\\\\\\\\\\\\": 1}\\\\\\"}\\"}"',
        ),
        (
            "escaped_tab_preserves_safe_prompt_tokens",
            r'{"x": "\tprompt_tokens=100"}',
            [],
            r'{"x": "\tprompt_tokens=100"}',
        ),
        (
            "escaped_tab_and_newline_redact_glued_headers_and_env",
            r'{"a": "foo\tX-Api-Key: hdr_sec", "b": "bar\ntoken=env_sec"}',
            ["hdr_sec", "env_sec"],
            r'{"a": "foo\tX-Api-Key: [REDACTED]", "b": "bar\ntoken=[REDACTED]"}',
        ),
        (
            "safe_telemetry_propagates_glued_secrets_and_headers",
            f"prompt_tokens=100{ghp} prompt_tokens=100Bearer secret999 "
            "prompt_tokens=100temp:tsec99 prompt_tokens=100Token=esec99 "
            "--max-tokens 4096Bearer csec99\n"
            "prompt_tokens=100X-Api-Key: hsec99",
            [ghp, "secret999", "tsec99", "hsec99", "esec99", "csec99"],
            "prompt_tokens=100[REDACTED:github-token] prompt_tokens=100Bearer [REDACTED] "
            "prompt_tokens=100[REDACTED] prompt_tokens=100Token=[REDACTED] "
            "--max-tokens 4096Bearer [REDACTED]\n"
            "prompt_tokens=100X-Api-Key: [REDACTED]",
        ),
        (
            "temp_tail_before_bearer_skips_trailing_bracket_corruption",
            f"temp:abc.{aiza}Bearer secret999",
            [aiza, "secret999", "]]"],
            "[REDACTED]Bearer [REDACTED]",
        ),
        (
            "double_backslash_before_token_key_redacted",
            r'{"p": "foo\\token=supersecret123"}',
            ["supersecret123"],
            r'{"p": "foo\\token=[REDACTED]"}',
        ),
        (
            "double_backslash_rnt_suffix_in_env_value_redacted",
            r'{"a": "api_key=mysecret\\tail123", "b": "api_key=mysecret\\next123", "c": "api_key=mysecret\\rest123"}',
            ["mysecret", "tail123", "next123", "rest123"],
            r'{"a": "api_key=[REDACTED]", "b": "api_key=[REDACTED]", "c": "api_key=[REDACTED]"}',
        ),
        (
            "triple_backslash_newline_before_header_redacted",
            r'{"p": "foo\\\nX-Api-Key: supersecret123"}',
            ["supersecret123"],
            r'{"p": "foo\\\nX-Api-Key: [REDACTED]"}',
        ),
        (
            "windows_paths_before_token_key_redacted",
            r"C:\users\alice\token=secret999 C:\token=secret888",
            ["secret999", "secret888"],
            r"C:\users\alice\token=[REDACTED] C:\token=[REDACTED]",
        ),
        (
            "sensitive_env_and_cli_values_with_equals_do_not_split_early",
            f"API_KEY=base64ValueWithToken== API_KEY=v1MySuperSecretToken=1 --token sec2{ghp}prompt_tokens=100",
            ["ValueWithToken", "MySuperSecretToken", "sec2", ghp, "AAAA"],
            "API_KEY=[REDACTED] API_KEY=[REDACTED] --token [REDACTED]",
        ),
        (
            "json_l1_l2_quoted_values_preserve_trailing_escaped_quotes",
            r'{"a": "token=secret\\\"}", "b": "token=secret\\"}',
            ["secret"],
            r'{"a": "token=[REDACTED]\\\"}", "b": "token=[REDACTED]"}',
        ),
        (
            "escaped_newline_after_cli_value_redacts_trailing_aiza_token",
            rf"--api-key=clisec_9876\n{aiza}",
            ["clisec_9876", aiza, "BBBB"],
            r"--api-key=[REDACTED]\n[REDACTED:google-api-key]",
        ),
    ]
    for label, raw, forbidden, expected in probes:
      with self.subTest(probe=label):
        out = sanitize.redact_text(raw)
        for secret in forbidden:
          self.assertNotIn(secret, out)
        self.assertEqual(out, expected)
        self.assertEqual(sanitize.redact_text(out), out)
        colored_out = sanitize.redact_text(f"\x1b[0m{raw}")
        self.assertEqual(colored_out, f"\x1b[0m{expected}")

  def test_deep_json_escaped_headers_and_windows_paths_do_not_leak(self) -> None:
    secret = "SUPERSECRET_KEY_9911"
    ghp = "ghp_" + "A" * 36

    def wrap_json(text: str, levels: int) -> str:
      for _ in range(levels):
        text = json.dumps(text)
      return text

    for level in (2, 3, 4, 5):
      for label, raw, forbidden, keep in [
          ("x_api_key", f"X-Ok: 1\r\nX-Api-Key: {secret}", [secret], ["X-Ok: 1"]),
          ("cookie", f"X-Ok: 1\r\nCookie: sid={secret}", [secret], ["Cookie: sid="]),
          ("x_auth_token", f"X-Ok: 1\r\nX-Auth-Token: {secret}", [secret], ["X-Auth-Token:"]),
          ("after_env", f"api_key=val1\r\nX-Api-Key: {secret}", [secret, "val1"], ["api_key="]),
          ("telemetry_bearer", f"prompt_tokens=100\nBearer {secret}", [secret], ["prompt_tokens=100"]),
          ("telemetry_ghp", f"prompt_tokens=100\n{ghp}", [ghp, "AAAA" * 4], ["prompt_tokens=100"]),
      ]:
        with self.subTest(level=level, case=label):
          payload = wrap_json(raw, level)
          out = sanitize.redact_text(payload)
          for marker in forbidden:
            self.assertNotIn(marker, out)
          for kept in keep:
            self.assertIn(kept, out)
          self.assertEqual(sanitize.redact_text(out), out)
          self.assertEqual(
              sanitize.redact_text(f"\x1b[0m{payload}"), f"\x1b[0m{out}"
          )

    for hdr in ("X-Api-Key: ", "Cookie: sid=", "X-Auth-Token: "):
      with self.subTest(win_hdr=hdr):
        raw = f"Authorization: Bearer tok1 C:\\n{hdr}{secret}"
        out = sanitize.redact_text(raw)
        self.assertNotIn(secret, out)
        self.assertNotIn("tok1", out)
        self.assertEqual(sanitize.redact_text(out), out)
        self.assertEqual(sanitize.redact_text(f"\x1b[0m{raw}"), f"\x1b[0m{out}")

  def test_osc_hyperlinks_stripped_for_bel_and_st_terminators(self) -> None:
    oauth = "ya29" + ".a0AfH6SMA_osc_secret_12345"
    cases = [
        (
            "bel_hyperlink_label_only",
            "\x1b]8;;https://example.com?token=secret123\x07report\x1b]8;;\x07",
            ["secret123", "example.com", "\x1b]"],
            "report",
        ),
        (
            "st_hyperlink_label_only",
            "\x1b]8;;https://example.com?token=secret123\x1b\\report\x1b]8;;\x1b\\",
            ["secret123", "example.com", "\x1b]"],
            "report",
        ),
        (
            "bel_hyperlink_with_visible_secret",
            "\x1b]8;;https://user:pass@example.com/a\x07Bearer tok_secret_99\x1b]8;;\x07",
            ["user:pass", "example.com", "tok_secret_99", "\x1b]"],
            "Bearer [REDACTED]",
        ),
        (
            "st_osc0_window_title_secret",
            f"\x1b]0;title {oauth}\x1b\\ok",
            [oauth, "osc_secret", "\x1b]"],
            "ok",
        ),
        (
            "osc_inside_split_visible_secret",
            "ya29\x1b]8;;https://example.com?token=inner\x07.split_oauth_secret_1234567890\x1b]8;;\x07",
            ["inner", "split_oauth_secret", "example.com", "\x1b]"],
            "[REDACTED:google-oauth-token]",
        ),
    ]
    for label, raw, forbidden, expected in cases:
      with self.subTest(case=label):
        out = sanitize.redact_text(raw)
        for secret in forbidden:
          self.assertNotIn(secret, out)
        self.assertEqual(out, expected)
        again = sanitize.SanitizeStats()
        self.assertEqual(sanitize.redact_text(out, stats=again), out)
        self.assertEqual(again.redactions, 0)

    # Unterminated OSC falls back to redacting any embedded secret visibly.
    unterm = "\x1b]8;;https://example.com?token=unterm_secret_99"
    out_unterm = sanitize.redact_text(unterm)
    self.assertNotIn("unterm_secret_99", out_unterm)
    self.assertIn("[REDACTED]", out_unterm)

  def test_nul_separated_argv_preserves_following_flags_and_records(
      self,
  ) -> None:
    oauth = "ya29" + ".a0AfH6SMA_argv_secret_123456"
    ghp = "ghp_" + "A1b2C3d4E5f6" * 3
    sk = "sk-" + "abcdefghij0123456789xyz"
    cases = [
        (
            "argv_oauth_followed_by_verbose",
            f"curl\x00--token\x00{oauth}\x00--verbose\x00https://example.com",
            f"curl\x00--token\x00[REDACTED:google-oauth-token]\x00--verbose\x00https://example.com",
        ),
        (
            "argv_ghp_followed_by_verbose",
            f"gh\x00--token\x00{ghp}\x00--verbose",
            "gh\x00--token\x00[REDACTED:github-token]\x00--verbose",
        ),
        (
            "argv_sk_followed_by_verbose",
            f"tool\x00{sk}\x00--verbose",
            "tool\x00[REDACTED:api-key]\x00--verbose",
        ),
        (
            "argv_cli_flag_space_arg_followed_by_verbose",
            "cmd\x00--api-key\x00mysecret123\x00--verbose",
            "cmd\x00--api-key\x00[REDACTED]\x00--verbose",
        ),
        (
            "argv_cli_flag_eq_arg_followed_by_verbose",
            "cmd\x00--api-key=mysecret123\x00--verbose",
            "cmd\x00--api-key=[REDACTED]\x00--verbose",
        ),
        (
            "env_nul_list_followed_by_path",
            "API_KEY=mysecret123\x00PATH=/usr/bin",
            "API_KEY=[REDACTED]\x00PATH=/usr/bin",
        ),
        (
            "argv_header_followed_by_verbose",
            "curl\x00-H\x00X-Api-Key: mysecret123\x00--verbose",
            "curl\x00-H\x00X-Api-Key: [REDACTED]\x00--verbose",
        ),
        (
            "argv_bearer_followed_by_verbose",
            "curl\x00Authorization: Bearer mysecret123\x00--verbose",
            "curl\x00Authorization: Bearer [REDACTED]\x00--verbose",
        ),
        (
            "argv_temp_followed_by_verbose",
            "cmd\x00temp:secret99\x00--verbose",
            "cmd\x00[REDACTED]\x00--verbose",
        ),
        (
            "argv_url_port_and_separate_email_arg_not_fused",
            "curl\x00https://example.com:8080\x00alice@example.com",
            "curl\x00https://example.com:8080\x00alice@example.com",
        ),
        (
            "argv_url_port_and_at_prefixed_arg_not_fused",
            "curl\x00https://example.com:8080\x00@example.com",
            "curl\x00https://example.com:8080\x00@example.com",
        ),
        (
            "nul_separated_second_ansi_split_oauth_token_redacted",
            f"{oauth}\x00ya29\x1b[0m.{oauth[5:]}",
            "[REDACTED:google-oauth-token]\x00[REDACTED:google-oauth-token]",
        ),
        (
            "nul_separated_second_nul_split_oauth_token_redacted",
            f"{oauth}\x00ya29\x00.{oauth[5:]}",
            "[REDACTED:google-oauth-token]\x00[REDACTED:google-oauth-token]",
        ),
        (
            "nul_separated_filler_then_split_oauth_token_redacted",
            f"{oauth}\x00foo\x00ya29\x00.{oauth[5:]}",
            "[REDACTED:google-oauth-token]\x00foo\x00[REDACTED:google-oauth-token]",
        ),
        (
            "nul_separated_filler_then_ansi_split_oauth_token_redacted",
            f"{oauth}\x00foo\x00ya29\x1b[0m.{oauth[5:]}",
            "[REDACTED:google-oauth-token]\x00foo\x00[REDACTED:google-oauth-token]",
        ),
        (
            "three_consecutive_nul_separated_split_oauth_tokens_before_verbose",
            f"{oauth}\x00ya29\x00.{oauth[5:]}\x00ya29\x1b[0m.{oauth[5:]}\x00--verbose",
            "[REDACTED:google-oauth-token]\x00[REDACTED:google-oauth-token]\x00[REDACTED:google-oauth-token]\x00--verbose",
        ),
        (
            "empty_env_var_before_nul_preserves_next_record",
            "API_KEY=\x00PATH=/usr/bin",
            "API_KEY=\x00PATH=/usr/bin",
        ),
        (
            "empty_cli_eq_flag_before_nul_preserves_next_flag",
            "cmd\x00--api-key=\x00--verbose",
            "cmd\x00--api-key=\x00--verbose",
        ),
        (
            "empty_header_before_nul_preserves_next_arg",
            "X-Api-Key:\x00--verbose",
            "X-Api-Key:\x00--verbose",
        ),
        (
            "empty_header_with_space_before_nul_preserves_next_arg",
            "X-Api-Key: \x00--verbose",
            "X-Api-Key: \x00--verbose",
        ),
        (
            "empty_temp_prefix_before_nul_preserves_next_flag",
            "cmd\x00temp:\x00--verbose",
            "cmd\x00temp:\x00--verbose",
        ),
    ]
    for label, raw, expected in cases:
      with self.subTest(case=label):
        out = sanitize.redact_text(raw)
        self.assertEqual(out, expected)
        again = sanitize.SanitizeStats()
        self.assertEqual(sanitize.redact_text(out, stats=again), out)
        self.assertEqual(again.redactions, 0)

  def test_unquoted_literal_backslash_and_key_shaped_url_username_redacted(
      self,
  ) -> None:
    aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
    ghp = "ghp_" + "A1b2C3d4E5f6" * 3
    cases = [
        (
            "domain_runner_backslash_r",
            r"CREDENTIALS=DOMAIN\runner:SuperSecret123",
            ["DOMAIN", "runner", "SuperSecret123"],
            "CREDENTIALS=[REDACTED]",
        ),
        (
            "domain_nathan_backslash_n",
            r"PASSWORD=CORP\nathan:MyPass456",
            ["CORP", "nathan", "MyPass456"],
            "PASSWORD=[REDACTED]",
        ),
        (
            "domain_thomas_backslash_t",
            r"SECRET=ACME\thomas:TopSecret789",
            ["ACME", "thomas", "TopSecret789"],
            "SECRET=[REDACTED]",
        ),
        (
            "json_escaped_newline_after_env_still_stops",
            r'{"env": "API_KEY=secret123\n", "env2": "API_KEY=secret456\r\n"}',
            ["secret123", "secret456"],
            r'{"env": "API_KEY=[REDACTED]\n", "env2": "API_KEY=[REDACTED]\r\n"}',
        ),
        (
            "url_aws_username_with_separate_password",
            f"https://{aws_key}:wJalrXUtnFEMI@example.com/v1",
            [aws_key, "wJalrXUtnFEMI"],
            "https://[REDACTED]@example.com/v1",
        ),
        (
            "url_ghp_username_with_separate_password",
            f"https://{ghp}:SuperSecretPass99@github.com/org/repo",
            [ghp, "SuperSecretPass99"],
            "https://[REDACTED]@github.com/org/repo",
        ),
        (
            "url_plain_username_with_key_shaped_password",
            f"https://alice:{aws_key}@example.com/v1",
            ["alice", aws_key],
            "https://[REDACTED]@example.com/v1",
        ),
    ]
    for label, raw, forbidden, expected in cases:
      with self.subTest(case=label):
        out = sanitize.redact_text(raw)
        for secret in forbidden:
          self.assertNotIn(secret, out)
        self.assertEqual(out, expected)
        again = sanitize.SanitizeStats()
        self.assertEqual(sanitize.redact_text(out, stats=again), out)
        self.assertEqual(again.redactions, 0)

  def test_straddling_underscore_prefix_tokens_redacted_across_nul_and_ansi(
      self,
  ) -> None:
    ghp_body = "A1b2C3d4E5f6" * 3
    ghp = "ghp_" + ghp_body
    gho = "gho_" + ghp_body
    npm_body = "Z9y8X7w6V5u4" * 3
    npm = "npm_" + npm_body
    rk_body = "K1l2M3n4O5p6Q7r8"
    rk_live = "rk_live_" + rk_body
    sk_live = "sk_live_" + rk_body

    nul_cases = [
        (
            "ghp_nul_filler_split",
            f"{ghp}\x00foo\x00ghp_\x00{ghp_body}\x00--verbose",
            "[REDACTED:github-token]\x00foo\x00[REDACTED:github-token]\x00--verbose",
        ),
        (
            "gho_nul_filler_split",
            f"{gho}\x00foo\x00gho_\x00{ghp_body}\x00--verbose",
            "[REDACTED:github-token]\x00foo\x00[REDACTED:github-token]\x00--verbose",
        ),
        (
            "npm_nul_filler_split",
            f"{npm}\x00foo\x00npm_\x00{npm_body}\x00--verbose",
            "[REDACTED:npm-token]\x00foo\x00[REDACTED:npm-token]\x00--verbose",
        ),
        (
            "rk_live_nul_filler_split",
            f"{rk_live}\x00foo\x00rk_live_\x00{rk_body}\x00--verbose",
            "[REDACTED:stripe-key]\x00foo\x00[REDACTED:stripe-key]\x00--verbose",
        ),
        (
            "sk_live_nul_filler_split",
            f"{sk_live}\x00foo\x00sk_live_\x00{rk_body}\x00--verbose",
            "[REDACTED:stripe-key]\x00foo\x00[REDACTED:stripe-key]\x00--verbose",
        ),
    ]
    for label, raw, expected in nul_cases:
      with self.subTest(case=label):
        out = sanitize.redact_text(raw)
        self.assertEqual(out, expected)
        again = sanitize.SanitizeStats()
        self.assertEqual(sanitize.redact_text(out, stats=again), out)
        self.assertEqual(again.redactions, 0)

    ansi_cases = [
        (
            "ghp_ansi_filler_split",
            f"{ghp}\x1b[0mfoo\x1b[0mghp_\x1b[0m{ghp_body}\x1b[0m--verbose",
            [ghp_body, "ghp_"],
            "[REDACTED:github-token]",
        ),
        (
            "ghp_ansi_three_token_chain",
            (
                f"{ghp}\x1b[0mfoo\x1b[0mghp_\x1b[0m{ghp_body}"
                f"\x1b[0mbar\x1b[0mghp_\x1b[0m{ghp_body}\x1b[0m--verbose"
            ),
            [ghp_body, "ghp_"],
            "[REDACTED:github-token]",
        ),
        (
            "npm_ansi_filler_split",
            f"{npm}\x1b[0mfoo\x1b[0mnpm_\x1b[0m{npm_body}\x1b[0m--verbose",
            [npm_body, "npm_"],
            "[REDACTED:npm-token]",
        ),
        (
            "rk_live_ansi_filler_split",
            f"{rk_live}\x1b[0mfoo\x1b[0mrk_live_\x1b[0m{rk_body}\x1b[0m--verbose",
            [rk_body, "rk_live_"],
            "[REDACTED:stripe-key]",
        ),
    ]
    for label, raw, forbidden, marker in ansi_cases:
      with self.subTest(case=label):
        out = sanitize.redact_text(raw)
        for secret in forbidden:
          self.assertNotIn(secret, out)
        self.assertIn(marker, out)
        self.assertTrue(out.endswith("\x1b[0m--verbose"))
        again = sanitize.SanitizeStats()
        self.assertEqual(sanitize.redact_text(out, stats=again), out)
        self.assertEqual(again.redactions, 0)

  def test_temp_tail_clamped_at_nul_rescans_subsequent_split_temp_secrets(
      self,
  ) -> None:
    cases = [
        (
            "temp_sec1_then_ansi_split_temp_sec2",
            "cmd\x00temp:sec1\x00te\x1b[0mmp:sec2\x00--verbose",
            "cmd\x00[REDACTED]\x00[REDACTED]\x00--verbose",
        ),
        (
            "empty_temp_then_ansi_split_temp_sec2",
            "cmd\x00temp:\x00te\x1b[0mmp:sec2\x00--verbose",
            "cmd\x00temp:\x00[REDACTED]\x00--verbose",
        ),
        (
            "temp_sec1_then_nul_split_colon_temp_sec2",
            "cmd\x00temp:sec1\x00temp\x00:sec2\x00--verbose",
            "cmd\x00[REDACTED]\x00[REDACTED]\x00--verbose",
        ),
    ]
    for label, raw, expected in cases:
      with self.subTest(case=label):
        out = sanitize.redact_text(raw)
        self.assertEqual(out, expected)
        again = sanitize.SanitizeStats()
        self.assertEqual(sanitize.redact_text(out, stats=again), out)
        self.assertEqual(again.redactions, 0)

  def test_empty_bearer_and_basic_before_nul_preserve_following_args(
      self,
  ) -> None:
    cases = [
        (
            "auth_header_empty_bearer_before_nul",
            "Authorization: Bearer \x00--verbose",
            "Authorization: Bearer \x00--verbose",
        ),
        (
            "auth_header_empty_basic_before_nul",
            "Authorization: Basic \x00--verbose",
            "Authorization: Basic \x00--verbose",
        ),
        (
            "bare_empty_bearer_before_nul",
            "Bearer \x00--verbose",
            "Bearer \x00--verbose",
        ),
        (
            "bare_empty_basic_before_nul",
            "Basic \x00--verbose",
            "Basic \x00--verbose",
        ),
        (
            "nul_separated_bearer_secret_still_redacted",
            "Bearer\x00mysecret123",
            "Bearer\x00[REDACTED]",
        ),
        (
            "nul_separated_basic_secret_still_redacted",
            "Basic\x00dXNlcjpwYXNzMTIz",
            "Basic\x00[REDACTED]",
        ),
        (
            "auth_header_bearer_secret_before_nul_still_redacted",
            "Authorization: Bearer mysecret123\x00--verbose",
            "Authorization: Bearer [REDACTED]\x00--verbose",
        ),
    ]
    for label, raw, expected in cases:
      with self.subTest(case=label):
        out = sanitize.redact_text(raw)
        self.assertEqual(out, expected)
        again = sanitize.SanitizeStats()
        self.assertEqual(sanitize.redact_text(out, stats=again), out)
        self.assertEqual(again.redactions, 0)

  def test_ansi_split_jwt_after_earlier_jwt_and_filler_redacted_linearly(
      self,
  ) -> None:
    jwt1 = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
        + ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlNlY3JldCJ9"
        + ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    raw = (
        f"{jwt1}\x1b[0mfoo\x1b[0meyJhbGciOiJIUzI1NiJ9"
        + ".\x1b[0meyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456\x1b[0m--verbose"
    )
    out = sanitize.redact_text(raw)
    self.assertNotIn("SflKxwRJSMeKKF2QT4", out)
    self.assertNotIn("eyJzdWIiOiIxMjM0NTY3ODkwIn0", out)
    self.assertNotIn("abc123def456", out)
    self.assertIn("[REDACTED:jwt]", out)
    again = sanitize.SanitizeStats()
    self.assertEqual(sanitize.redact_text(out, stats=again), out)
    self.assertEqual(again.redactions, 0)

    # NUL-separated second ANSI-split JWT keeps trailing --verbose intact.
    raw_nul = (
        f"{jwt1}\x00foo\x00eyJhbGciOiJIUzI1NiJ9"
        + ".\x1b[0meyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456\x00--verbose"
    )
    out_nul = sanitize.redact_text(raw_nul)
    self.assertEqual(
        out_nul, "[REDACTED:jwt]\x00foo\x00[REDACTED:jwt]\x00--verbose"
    )
    again_nul = sanitize.SanitizeStats()
    self.assertEqual(sanitize.redact_text(out_nul, stats=again_nul), out_nul)
    self.assertEqual(again_nul.redactions, 0)

    # Deterministic O(n) scaling: repeated straddling prefixes, temp: clamps,
    # and ANSI-split JWTs scale linearly with input size (no wall-clock flakes).
    ghp = "ghp_" + "A1b2C3d4E5f6" * 3
    rk_live = "rk_live_" + "K1l2M3n4O5p6Q7r8"

    def _measure_straddle_work(payload: str) -> tuple[int, str]:
      orig_build_views = sanitize._build_views
      views: list[tuple[_WorkStr, _WorkStr]] = []

      def _counting_views(
          s: str,
      ) -> tuple[str, str, list[int], list[int], frozenset[int]]:
        c, sp, c2o, s2c, bounds = orig_build_views(s)
        wc, wsp = _WorkStr(c), _WorkStr(sp)
        views.append((wc, wsp))
        return wc, wsp, c2o, s2c, bounds

      c_temp = _CountingRegex(sanitize._TEMP_PREFIX_RE)
      c_temp_tail = _CountingRegex(sanitize._TEMP_TAIL_UNBOUNDED_RE)
      st = sanitize.SanitizeStats()
      with mock.patch.object(sanitize, "_build_views", side_effect=_counting_views), \
          mock.patch.object(sanitize, "_TEMP_PREFIX_RE", c_temp), \
          mock.patch.object(sanitize, "_TEMP_TAIL_UNBOUNDED_RE", c_temp_tail):
        res = sanitize.redact_text(payload, stats=st)
      find_work = sum(
          wc.find_calls + wc.find_scanned_chars + wsp.find_calls + wsp.find_scanned_chars
          for wc, wsp in views
      )
      return find_work + c_temp.matched_chars + c_temp_tail.matched_chars + st.redactions, res

    for name, builder, n_small, n_large in (
        ("straddle_ghp", lambda n: f"{ghp}\x1b[0mfoo\x1b[0m" * n, 100, 400),
        ("straddle_rk", lambda n: f"{rk_live}\x1b[0mfoo\x1b[0m" * n, 100, 400),
        ("temp_nul", lambda n: "temp:sec1\x00te\x1b[0mmp:sec2\x00" * n, 200, 800),
        ("jwt_ansi", lambda n: (f"{jwt1}\x1b[0mfoo\x1b[0m" * n), 100, 400),
    ):
      with self.subTest(scaling=name):
        w_small, _ = _measure_straddle_work(builder(n_small))
        w_large, res = _measure_straddle_work(builder(n_large))
        self.assertGreater(w_small, 0, f"{name}: vacuous small work=0")
        self.assertGreater(w_large, 0, f"{name}: vacuous large work=0")
        self.assertLessEqual(
            w_large / w_small,
            5.5,
            f"{name}: non-linear work small={w_small} large={w_large}",
        )
        self.assertEqual(sanitize.redact_text(res), res)

  def test_mapping_form_headers_in_free_text_and_linear_scaling(self) -> None:
    cases = [
        (
            "json_cookie_pairs",
            '{"User-Agent": "curl/8.0", "Cookie": "sid=supersecret123; theme=dark", "Accept": "*/*"}',
            '{"User-Agent": "curl/8.0", "Cookie": "sid=[REDACTED]; theme=[REDACTED]", "Accept": "*/*"}',
            ["supersecret123", "theme=dark"],
        ),
        (
            "json_set_cookie_folded",
            '{"Set-Cookie": "a=secret1; Path=/; HttpOnly, b=secret2; Secure"}',
            '{"Set-Cookie": "a=[REDACTED]; Path=/; HttpOnly, b=[REDACTED]; Secure"}',
            ["secret1", "secret2"],
        ),
        (
            "json_set_cookie_array",
            '{"Set-Cookie": ["a=secret1; Path=/", "b=secret2; HttpOnly"]}',
            '{"Set-Cookie": ["a=[REDACTED]; Path=/", "b=[REDACTED]; HttpOnly"]}',
            ["secret1", "secret2"],
        ),
        (
            "json_set_cookie_array_leading_null",
            '{"Set-Cookie": [null, "sid=supersecret; Path=/"]}',
            '{"Set-Cookie": [null, "sid=[REDACTED]; Path=/"]}',
            ["supersecret"],
        ),
        (
            "json_set_cookie_array_mixed_scalars",
            '{"Set-Cookie": [None, True, False, true, false, 0, -42, 3.14, 1.5e-3, NaN, Infinity, -Infinity, "a=secret1; Path=/", null, "b=secret2"]}',
            '{"Set-Cookie": [None, True, False, true, false, 0, -42, 3.14, 1.5e-3, NaN, Infinity, -Infinity, "a=[REDACTED]; Path=/", null, "b=[REDACTED]"]}',
            ["secret1", "secret2"],
        ),
        (
            "double_encoded_pretty_json_set_cookie_array",
            json.dumps(json.dumps({"Set-Cookie": ["a=secret1", "b=secret2"]}, indent=2)),
            json.dumps(json.dumps({"Set-Cookie": ["a=[REDACTED]", "b=[REDACTED]"]}, indent=2)),
            ["secret1", "secret2"],
        ),
        (
            "double_encoded_pretty_json_set_cookie_array_with_scalars",
            json.dumps(
                json.dumps(
                    {"Set-Cookie": [None, "a=secret1", 42, True, False, -3.5, "b=secret2"]},
                    indent=2,
                )
            ),
            json.dumps(
                json.dumps(
                    {"Set-Cookie": [None, "a=[REDACTED]", 42, True, False, -3.5, "b=[REDACTED]"]},
                    indent=2,
                )
            ),
            ["secret1", "secret2"],
        ),
        (
            "repr_pretty_json_set_cookie_array",
            repr(json.dumps({"Set-Cookie": ["a=secret1", "b=secret2"]}, indent=2)),
            repr(json.dumps({"Set-Cookie": ["a=[REDACTED]", "b=[REDACTED]"]}, indent=2)),
            ["secret1", "secret2"],
        ),
        (
            "double_escaped_ws_in_escaped_list",
            r'{\"Set-Cookie\": [\\n  null,\\r\\n\\t  \"a=secret1\",\\n  \"b=secret2\"\\n]}',
            r'{\"Set-Cookie\": [\\n  null,\\r\\n\\t  \"a=[REDACTED]\",\\n  \"b=[REDACTED]\"\\n]}',
            ["secret1", "secret2"],
        ),
        (
            "escaped_newline_after_colon_scalar_and_list",
            json.dumps('{\n  "X-Api-Key":\n    "nested-ml-sec",\n  "Set-Cookie":\n    [\n      null,\n      "a=secret1"\n    ]\n}'),
            json.dumps('{\n  "X-Api-Key":\n    "[REDACTED]",\n  "Set-Cookie":\n    [\n      null,\n      "a=[REDACTED]"\n    ]\n}'),
            ["nested-ml-sec", "secret1"],
        ),
        (
            "python_bytes_literal_cookie_single_quote",
            "{'Cookie': b'sid=supersecret'}",
            "{'Cookie': b'sid=[REDACTED]'}",
            ["supersecret"],
        ),
        (
            "python_bytes_literal_prefix_variants",
            "{'Cookie': B'sid=sec1', 'X-Api-Key': rb'key-sec2', 'X-Auth-Token': br'tok-sec3', \"X-Goog-Api-Key\": b\"gkey-sec4\"}",
            "{'Cookie': B'sid=[REDACTED]', 'X-Api-Key': rb'[REDACTED]', 'X-Auth-Token': br'[REDACTED]', \"X-Goog-Api-Key\": b\"[REDACTED]\"}",
            ["sec1", "key-sec2", "tok-sec3", "gkey-sec4"],
        ),
        (
            "python_bytes_literal_in_list_with_scalars",
            '{"Set-Cookie": [None, b"a=secret1; Path=/", rb\'b=secret2; HttpOnly\', BR"c=secret3"]}',
            '{"Set-Cookie": [None, b"a=[REDACTED]; Path=/", rb\'b=[REDACTED]; HttpOnly\', BR"c=[REDACTED]"]}',
            ["secret1", "secret2", "secret3"],
        ),
        (
            "python_bytes_keys_and_values",
            "{b'Cookie': b'sid=supersecret', b\"Authorization\": b\"Bearer tok123456\", b'X-Api-Key': br'api-secret-99'}",
            "{b'Cookie': b'sid=[REDACTED]', b\"Authorization\": b\"Bearer [REDACTED]\", b'X-Api-Key': br'[REDACTED]'}",
            ["supersecret", "tok123456", "api-secret-99"],
        ),
        (
            "escaped_bytes_literal_mapping",
            r'{\"Cookie\": b\"sid=supersecret\", \"X-Api-Key\": rb\"api-secret-99\"}',
            r'{\"Cookie\": b\"sid=[REDACTED]\", \"X-Api-Key\": rb\"[REDACTED]\"}',
            ["supersecret", "api-secret-99"],
        ),
        (
            "repr_bytes_literal_mixed_quotes",
            repr({"Cookie": b"sid=it's-secret"}),
            "{'Cookie': b\"sid=[REDACTED]\"}",
            ["it's-secret"],
        ),
        (
            "nested_repr_bytes_literal_mixed_quotes",
            repr(repr({"Cookie": b"sid=it's-secret"})),
            repr("{'Cookie': b\"sid=[REDACTED]\"}"),
            ["it's-secret", "secret"],
        ),
        (
            "json_authorization_bearer",
            '{"Authorization": "Bearer tok123456"}',
            '{"Authorization": "Bearer [REDACTED]"}',
            ["tok123456"],
        ),
        (
            "json_authorization_digest_escaped_quotes",
            r'{"Authorization": "Digest username=\"alice\", response=\"deadbeef\"", "Host": "example.com"}',
            '{"Authorization": "[REDACTED]", "Host": "example.com"}',
            ["deadbeef", "alice"],
        ),
        (
            "json_proxy_auth_basic",
            '{"Proxy-Authorization": "Basic dXNlcjpwYXNz"}',
            '{"Proxy-Authorization": "Basic [REDACTED]"}',
            ["dXNlcjpwYXNz"],
        ),
        (
            "json_x_api_key_escaped_quote",
            r'{"X-Api-Key": "sec\"ret123", "X-Auth-Token": "tok-xyz", "X-Goog-Api-Key": "gkey-99"}',
            '{"X-Api-Key": "[REDACTED]", "X-Auth-Token": "[REDACTED]", "X-Goog-Api-Key": "[REDACTED]"}',
            ["ret123", "tok-xyz", "gkey-99"],
        ),
        (
            "python_dict_single_quotes_and_escaped_apostrophe",
            r"{'Cookie': 'sid=pysecret1; pref=light', 'X-Api-Key': 'it\'s-secret', 'User-Agent': 'bot/1.0'}",
            "{'Cookie': 'sid=[REDACTED]; pref=[REDACTED]', 'X-Api-Key': '[REDACTED]', 'User-Agent': 'bot/1.0'}",
            ["pysecret1", "pref=light", "s-secret"],
        ),
        (
            "python_dict_mixed_quotes",
            "{'Authorization': \"Custom sig=xyz999\", 'Set-Cookie': \"a=sec'ret; Path=/\"}",
            "{'Authorization': \"[REDACTED]\", 'Set-Cookie': \"a=[REDACTED]; Path=/\"}",
            ["xyz999", "sec'ret"],
        ),
        (
            "json_in_json_escaped_quotes",
            r'{\"Cookie\": \"sid=nestedsec1; theme=dark\", \"X-Api-Key\": \"nestedkey2\"}',
            r'{\"Cookie\": \"sid=[REDACTED]; theme=[REDACTED]\", \"X-Api-Key\": \"[REDACTED]\"}',
            ["nestedsec1", "theme=dark", "nestedkey2"],
        ),
        (
            "repr_double_key_escaped_single_val",
            repr('{"X-Api-Key": \'sec123\'}'),
            repr('{"X-Api-Key": \'[REDACTED]\'}'),
            ["sec123"],
        ),
        (
            "repr_single_key_escaped_double_val",
            repr("{'X-Api-Key': \"sec123\"}"),
            repr("{'X-Api-Key': \"[REDACTED]\"}"),
            ["sec123"],
        ),
        (
            "repr_escaped_single_key_double_val",
            repr('{\'X-Api-Key\': "sec123"}'),
            repr('{\'X-Api-Key\': "[REDACTED]"}'),
            ["sec123"],
        ),
        (
            "repr_escaped_double_key_single_val",
            repr("{\"X-Api-Key\": 'sec123'}"),
            repr("{\"X-Api-Key\": '[REDACTED]'}"),
            ["sec123"],
        ),
        (
            "pretty_printed_multiline_json",
            '{\n  "X-Api-Key":\n    "multiline-secret-42"\n}',
            '{\n  "X-Api-Key":\n    "[REDACTED]"\n}',
            ["multiline-secret-42"],
        ),
        (
            "truncated_unclosed_mapping_value",
            '{"Cookie": "sid=truncatedsecret99',
            '{"Cookie": "sid=[REDACTED]',
            ["truncatedsecret99"],
        ),
    ]
    for label, raw, expected, forbidden in cases:
      with self.subTest(case=label):
        out = sanitize.redact_text(raw)
        self.assertEqual(out, expected)
        for sec in forbidden:
          self.assertNotIn(sec, out)
        # Idempotency: second pass leaves text unchanged with 0 redactions.
        again = sanitize.SanitizeStats()
        self.assertEqual(sanitize.redact_text(out, stats=again), out)
        self.assertEqual(again.redactions, 0)
        # Dual-view ANSI path parity.
        colored = f"\x1b[32m{raw}\x1b[0m"
        self.assertEqual(sanitize.redact_text(colored), f"\x1b[32m{out}\x1b[0m")

    # Negative controls: non-sensitive mapping keys, empty values, and ordinary
    # non-prefix words immediately before quotes stay untouched.
    for clean_label, clean_raw in (
        ("non_sensitive_headers", '{"User-Agent": "curl/8.0", "Content-Type": "application/json", "X-Request-Id": "req-123"}'),
        ("non_sensitive_bytes_value", "{'User-Agent': b'curl/8.0', b'Accept': b'*/*'}"),
        ("empty_sensitive_values", '{"X-Api-Key": "", "Cookie": "", "X-Auth-Token": b""}'),
        ("non_prefix_words_before_quote", "{'X-Api-Key': bar'keep-me', 'X-Auth-Token': foo\"keep-me\"}"),
        ("malformed_scalar_token_stops_list", '{"Set-Cookie": [nullfoo, "keep=unmatched"], "X-Api-Key": [123abc, "keep"]}'),
    ):
      with self.subTest(negative=clean_label):
        st = sanitize.SanitizeStats()
        self.assertEqual(sanitize.redact_text(clean_raw, stats=st), clean_raw)
        self.assertEqual(st.redactions, 0)

    # Linear O(n) scaling & bounded work counter on adversarial unclosed quotes
    # and repeated mapping entries.
    orig_scan = sanitize._scan_mapping_quoted_value
    for adv_label, payload, max_calls in (
        ("unclosed_nested_20k", '{"X-Api-Key": \'{"X-Api-Key": \' ' + ("a" * 20000), 1),
        ("repeated_unclosed_500", '{"Cookie": "sid=abc' * 500, 250),
        ("escaped_bs_20k", '{"X-Api-Key": "' + ('\\"' * 5000) + 'secret"}', 1),
    ):
      with self.subTest(scaling=adv_label):
        scanned_chars = [0]
        calls = [0]

        def _counting_scan(text, open_pos, stop, quote_char, escaped_bs, outer_quote="", **kwargs):
          calls[0] += 1
          res = orig_scan(text, open_pos, stop, quote_char, escaped_bs, outer_quote, **kwargs)
          scanned_chars[0] += max(0, res[2] - open_pos)
          return res

        t0 = time.monotonic()
        with mock.patch.object(sanitize, "_scan_mapping_quoted_value", side_effect=_counting_scan):
          out = sanitize.redact_text(payload)
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 0.5, f"{adv_label} took {elapsed:.3f}s")
        self.assertGreater(calls[0], 0, f"{adv_label} never invoked _scan_mapping_quoted_value")
        self.assertLessEqual(
            calls[0],
            max_calls,
            f"{adv_label} called _scan_mapping_quoted_value {calls[0]} times (> {max_calls})",
        )
        self.assertLessEqual(
            scanned_chars[0],
            len(payload) + 16,
            f"{adv_label} scanned {scanned_chars[0]} chars for len {len(payload)}",
        )
        self.assertEqual(sanitize.redact_text(out), out)

    # Single-line _line_stop caching: repeated non-quoted and quoted mapping
    # entries on one line must call _line_stop O(1) times (not O(K)) and scale
    # linearly (4x input <= 5.5x work/time).
    orig_line_stop = sanitize._line_stop
    for kind, unit in (
        ("numeric_values", '"X-Api-Key": 123, '),
        ("cookie_entries", '{"Cookie": "sid=abc"}, '),
    ):
      with self.subTest(line_stop_scaling=kind):
        counts = {}
        scanned = {}
        for mult in (250, 1000):
          payload = unit * mult
          ls_calls = [0]
          ls_chars = [0]

          def _counting_line_stop(text, pos):
            ls_calls[0] += 1
            res = orig_line_stop(text, pos)
            ls_chars[0] += max(0, res - pos)
            return res

          with mock.patch.object(sanitize, "_line_stop", side_effect=_counting_line_stop):
            t0 = time.monotonic()
            out = sanitize.redact_text(payload)
            elapsed = time.monotonic() - t0
          self.assertLess(elapsed, 0.5, f"{kind}*{mult} took {elapsed:.3f}s")
          counts[mult] = ls_calls[0]
          scanned[mult] = ls_chars[0]
          if kind == "cookie_entries":
            self.assertNotIn("sid=abc", out)
            self.assertIn("sid=[REDACTED]", out)
        self.assertLessEqual(
            counts[1000],
            2,
            f"{kind}: expected O(1) _line_stop calls on single line, got {counts[1000]}",
        )
        self.assertLessEqual(
            scanned[1000],
            max(1, scanned[250]) * 5.5,
            f"{kind}: _line_stop work scaled super-linearly: {scanned}",
        )

    # O(n) linearity on huge scalar lists, repeated commas, invalid oversized
    # numeric runs, and escaped whitespace lists (verified with deterministic
    # work counters so CI scheduling jitter cannot cause flakes).
    orig_scalar_scan = sanitize._scan_mapping_list_scalar
    for list_kind, make_payload, expect_secret in (
        (
            "huge_null_scalar_list",
            lambda k: '{"Set-Cookie": [' + ("null, 42, true, " * k) + '"sid=tailsecret"]}',
            True,
        ),
        (
            "huge_escaped_ws_scalar_list",
            lambda k: '{\\"Set-Cookie\\": [' + ('\\n  null,' * k) + '\\n  \\"sid=tailsecret\\"\\n]}',
            True,
        ),
        (
            "huge_bare_commas_list",
            lambda k: '{"Set-Cookie": [' + ("," * (k * 4)) + '"sid=keep"]}',
            False,
        ),
        (
            "huge_invalid_numeric_runs",
            lambda k: '{"Set-Cookie": [' + ("9" * (k * 4)) + 'x, "sid=keep"]}',
            False,
        ),
    ):
      with self.subTest(list_scaling=list_kind):
        scalar_counts = {}
        ls_chars_by_mult = {}
        for mult in (500, 2000):
          payload = make_payload(mult)
          ls_calls = [0]
          ls_chars = [0]
          scalar_calls = [0]

          def _count_ls(text, pos):
            ls_calls[0] += 1
            res = orig_line_stop(text, pos)
            ls_chars[0] += max(0, res - pos)
            return res

          def _count_scalar(text, pos, stop):
            scalar_calls[0] += 1
            return orig_scalar_scan(text, pos, stop)

          with mock.patch.object(sanitize, "_line_stop", side_effect=_count_ls):
            with mock.patch.object(
                sanitize, "_scan_mapping_list_scalar", side_effect=_count_scalar
            ):
              t0 = time.monotonic()
              out = sanitize.redact_text(payload)
              elapsed = time.monotonic() - t0
          scalar_counts[mult] = scalar_calls[0]
          ls_chars_by_mult[mult] = ls_chars[0]
          self.assertLess(elapsed, 1.0, f"{list_kind}*{mult} took {elapsed:.3f}s")
          self.assertLessEqual(
              ls_calls[0],
              2,
              f"{list_kind}*{mult}: expected O(1) _line_stop calls, got {ls_calls[0]}",
          )
          if expect_secret:
            self.assertNotIn("tailsecret", out)
            self.assertIn("sid=[REDACTED]", out)
            self.assertEqual(sanitize.redact_text(out), out)
        self.assertLessEqual(
            scalar_counts[2000],
            max(1, scalar_counts[500]) * 4.5,
            f"{list_kind}: scalar scans scaled super-linearly: {scalar_counts}",
        )
        self.assertLessEqual(
            ls_chars_by_mult[2000],
            max(1, ls_chars_by_mult[500]) * 5.5,
            f"{list_kind}: _line_stop work scaled super-linearly: {ls_chars_by_mult}",
        )

  def test_clipped_preview_header_redaction_preserves_enclosing_record_and_diagnostic_lines(
      self,
  ) -> None:
    inner_dq = '{"X-Api-Key": "sample-xxxx-secret-9999999999"}'
    clipped_dq = inner_dq[:32]
    inner_sq = "{'X-Api-Key': 'sample-xxxx-secret-9999999999'}"
    clipped_sq = inner_sq[:32]
    inner_sq_with_dq = "{'X-Api-Key': 'sample-xxxx\"secret-9999'}"
    clipped_sq_with_dq = inner_sq_with_dq[:32]

    # Clipped previews embedded inside JSON or Python repr records must never
    # swallow the enclosing string's closing quote or sibling fields.
    record_cases = [
        (
            "json_in_json",
            json.dumps({"preview": clipped_dq, "status": 401, "request_id": "req-17"}),
            json.loads,
            {"preview": '{"X-Api-Key": "[REDACTED]', "status": 401, "request_id": "req-17"},
        ),
        (
            "repr_double_in_single",
            repr({"preview": clipped_dq, "status": 401, "request_id": "req-17"}),
            ast.literal_eval,
            {"preview": '{"X-Api-Key": "[REDACTED]', "status": 401, "request_id": "req-17"},
        ),
        (
            "repr_single_in_double",
            repr({"preview": clipped_sq, "status": 401, "request_id": "req-17"}),
            ast.literal_eval,
            {"preview": "{'X-Api-Key': '[REDACTED]", "status": 401, "request_id": "req-17"},
        ),
        (
            "repr_single_in_single_escaped",
            repr({"preview": clipped_sq_with_dq, "status": 401, "request_id": "req-17"}),
            ast.literal_eval,
            {"preview": "{'X-Api-Key': '[REDACTED]", "status": 401, "request_id": "req-17"},
        ),
        (
            "json_single_in_double",
            json.dumps({"preview": clipped_sq, "status": 401, "request_id": "req-17"}),
            json.loads,
            {"preview": "{'X-Api-Key': '[REDACTED]", "status": 401, "request_id": "req-17"},
        ),
        (
            "json_clipped_right_after_open_quote",
            json.dumps({"preview": '{"X-Api-Key": "', "status": 401, "request_id": "req-17"}),
            json.loads,
            {"preview": '{"X-Api-Key": "', "status": 401, "request_id": "req-17"},
        ),
        (
            "json_clipped_after_trailing_backslash",
            json.dumps({"preview": '{"X-Api-Key": "sample-xxxx\\', "status": 401, "request_id": "req-17"}),
            json.loads,
            {"preview": '{"X-Api-Key": "[REDACTED]', "status": 401, "request_id": "req-17"},
        ),
        (
            "json_clipped_before_value_quote_sq",
            json.dumps({"preview": "{'X-Api-Key': ", "status": 401, "request_id": "req-17"}),
            json.loads,
            {"preview": "{'X-Api-Key': ", "status": 401, "request_id": "req-17"},
        ),
        (
            "repr_clipped_before_value_quote_dq",
            repr({"preview": '{"X-Api-Key": ', "status": 401, "request_id": "req-17"}),
            ast.literal_eval,
            {"preview": '{"X-Api-Key": ', "status": 401, "request_id": "req-17"},
        ),
        (
            "json_clipped_list_cookie",
            json.dumps({"preview": '{"Set-Cookie": ["sid=sample-xxxx', "status": 401, "request_id": "req-17"}),
            json.loads,
            {"preview": '{"Set-Cookie": ["sid=[REDACTED]', "status": 401, "request_id": "req-17"},
        ),
        (
            "repr_clipped_list_after_comma",
            repr({"preview": '{"X-Api-Key": ["sample-xxxx", ', "status": 401, "request_id": "req-17"}),
            ast.literal_eval,
            {"preview": '{"X-Api-Key": ["[REDACTED]", ', "status": 401, "request_id": "req-17"},
        ),
        (
            "json_two_clipped_previews_same_line",
            json.dumps({
                "p1": clipped_dq,
                "p2": '{"Authorization": "sample-xxxx-raw',
                "status": 401,
                "request_id": "req-17",
            }),
            json.loads,
            {
                "p1": '{"X-Api-Key": "[REDACTED]',
                "p2": '{"Authorization": "[REDACTED]',
                "status": 401,
                "request_id": "req-17",
            },
        ),
        (
            "repr_two_clipped_previews_same_line",
            repr({
                "p1": clipped_dq,
                "p2": '{"Authorization": "sample-xxxx-raw',
                "status": 401,
                "request_id": "req-17",
            }),
            ast.literal_eval,
            {
                "p1": '{"X-Api-Key": "[REDACTED]',
                "p2": '{"Authorization": "[REDACTED]',
                "status": 401,
                "request_id": "req-17",
            },
        ),
    ]
    for label, raw, parser, expected in record_cases:
      with self.subTest(record_case=label):
        out = sanitize.redact_text(raw)
        self.assertNotIn("sample-xxxx", out)
        self.assertEqual(parser(out), expected)

    # Stray unmatched quotes earlier on a line and inner escaped quotes must
    # still redact full values without leaking tail characters.
    self.assertEqual(
        sanitize.redact_text("warn: 'stray; {'X-Api-Key': ' secret-99'}"),
        "warn: 'stray; {'X-Api-Key': '[REDACTED]'}",
    )
    self.assertEqual(
        sanitize.redact_text('warn: \'unmatched; {"X-Api-Key": "don\'t-leak-secret"}'),
        'warn: \'unmatched; {"X-Api-Key": "[REDACTED]"}',
    )
    for stray_label, stray_raw, stray_expected in (
        (
            "prose_unmatched_sq_with_space_after_inner_sq",
            'err: unmatched \' in input; headers={"X-Api-Key": "foo\' bar_secret_999"}',
            'err: unmatched \' in input; headers={"X-Api-Key": "[REDACTED]"}',
        ),
        (
            "prose_unmatched_sq_with_comma_after_inner_sq",
            'err: unmatched \' in input; headers={"X-Api-Key": "foo\', bar_secret_999"}',
            'err: unmatched \' in input; headers={"X-Api-Key": "[REDACTED]"}',
        ),
        (
            "prose_unmatched_dq_with_comma_after_inner_dq",
            'err: unmatched " in input; headers={\'X-Api-Key\': \'foo", bar_secret_999\'}',
            'err: unmatched " in input; headers={\'X-Api-Key\': \'[REDACTED]\'}',
        ),
        (
            "colon_stray_sq_with_space_after_inner_sq",
            'err: \'note; headers={"X-Api-Key": "foo\' bar_secret_999"}',
            'err: \'note; headers={"X-Api-Key": "[REDACTED]"}',
        ),
    ):
      with self.subTest(stray_quote_case=stray_label):
        stray_out = sanitize.redact_text(stray_raw)
        self.assertNotIn("bar_secret_999", stray_out)
        self.assertEqual(stray_out, stray_expected)
    nested_escaped = json.dumps({
        "preview": json.dumps({"X-Api-Key": 'val"with"quotes'}),
        "status": 200,
    })
    self.assertEqual(
        json.loads(sanitize.redact_text(nested_escaped)),
        {"preview": '{"X-Api-Key": "[REDACTED]"}', "status": 200},
    )

    # Diagnostic normalization must keep line boundaries while redacting
    # clipped previews so trailing status lines survive, while still catching
    # newline-wrapped credentials such as Bearer\n<tok> and --api-key\n<val>.
    json_rec = json.dumps({"preview": clipped_dq, "status": 401, "request_id": "req-17"})
    diag_cases = [
        (
            "bare_lf_status_line",
            '{"X-Api-Key": "sample-xxxx\nstatus=401 request_id=req-17',
            '{"X-Api-Key": "[REDACTED] status=401 request_id=req-17',
            ("sample-xxxx",),
        ),
        (
            "bare_crlf_status_line",
            '{"X-Api-Key": "sample-xxxx\r\nstatus=401 request_id=req-17',
            '{"X-Api-Key": "[REDACTED] status=401 request_id=req-17',
            ("sample-xxxx",),
        ),
        (
            "bare_unicode_line_sep_status_line",
            '{"X-Api-Key": "sample-xxxx\u2028status=401 request_id=req-17',
            '{"X-Api-Key": "[REDACTED] status=401 request_id=req-17',
            ("sample-xxxx",),
        ),
        (
            "json_clipped_plus_status_line",
            json_rec + "\nstatus=401 request_id=req-17",
            '{"preview": "{\\"X-Api-Key\\": \\"[REDACTED]", "status": 401, "request_id": "req-17"} status=401 request_id=req-17',
            ("sample-xxxx",),
        ),
        (
            "clipped_preview_and_wrapped_flag_and_status",
            '{"X-Api-Key": "sample-xxxx\n--api-key\nwrapped_secret_99\nstatus=401 request_id=req-17',
            '{"X-Api-Key": "[REDACTED] --api-key [REDACTED] status=401 request_id=req-17',
            ("sample-xxxx", "wrapped_secret_99"),
        ),
        (
            "wrapped_ansi_bearer_token",
            "Bearer\n\x1b[31msample_ansi_secret\x1b[0m_tail",
            "Bearer [REDACTED]",
            ("sample_ansi_secret", "_tail"),
        ),
        (
            "utf16le_clipped_preview_plus_status_line",
            "".join(f"{ch}\x00" for ch in '{"X-Api-Key": "sample-xxxx\nstatus=401 request_id=req-17'),
            '{"X-Api-Key": "[REDACTED] status=401 request_id=req-17',
            ("sample-xxxx", "\x00"),
        ),
        (
            "nul_before_long_flag_and_trailing_status_line",
            "--api-key=sample_secret\x00--verbose\nstatus=401 request_id=req-17",
            "--api-key=[REDACTED] --verbose status=401 request_id=req-17",
            ("sample_secret", "\x00"),
        ),
        (
            "wrapped_lf_api_key_header",
            "X-Api-Key:\nmy_opaque_secret_12345",
            "X-Api-Key: [REDACTED]",
            ("my_opaque_secret_12345",),
        ),
        (
            "wrapped_lf_cookie_header",
            "Cookie:\nsid=my_opaque_secret_12345",
            "Cookie: sid=[REDACTED]",
            ("my_opaque_secret_12345",),
        ),
        (
            "wrapped_crlf_auth_token_header",
            "X-Auth-Token:\r\nmy_opaque_secret_12345",
            "X-Auth-Token: [REDACTED]",
            ("my_opaque_secret_12345",),
        ),
        (
            "wrapped_lf_custom_scheme_authorization",
            "Authorization:\nCustomScheme my_opaque_secret_12345",
            "Authorization: [REDACTED]",
            ("my_opaque_secret_12345",),
        ),
        (
            "wrapped_u2028_api_key_header",
            "X-Api-Key:\u2028my_opaque_secret_12345",
            "X-Api-Key: [REDACTED]",
            ("my_opaque_secret_12345",),
        ),
        (
            "wrapped_u2029_api_key_header",
            "X-Api-Key:\u2029my_opaque_secret_12345",
            "X-Api-Key: [REDACTED]",
            ("my_opaque_secret_12345",),
        ),
        (
            "wrapped_double_newline_json_mapping_header",
            '{"X-Api-Key":\n\n"my_opaque_secret_12345"}',
            '{"X-Api-Key": "[REDACTED]"}',
            ("my_opaque_secret_12345",),
        ),
        (
            "wrapped_header_preserves_third_line_status",
            "X-Api-Key:\nmy_opaque_secret_12345\nstatus=401 request_id=req-17",
            "X-Api-Key: [REDACTED] status=401 request_id=req-17",
            ("my_opaque_secret_12345",),
        ),
        (
            "wrapped_double_newline_clipped_mapping_preserves_status",
            '{"X-Api-Key":\n\n"sample-xxxx\nstatus=401 request_id=req-17',
            '{"X-Api-Key": "[REDACTED] status=401 request_id=req-17',
            ("sample-xxxx",),
        ),
        (
            "wrapped_authorization_bearer_multiline_preserves_status",
            "Authorization:\nBearer\nmy_opaque_secret_12345\nstatus=401",
            "Authorization: Bearer [REDACTED] status=401",
            ("my_opaque_secret_12345",),
        ),
        (
            "utf16le_wrapped_api_key_header_preserves_status",
            "".join(f"{ch}\x00" for ch in "X-Api-Key:\nmy_opaque_secret_12345\nstatus=401"),
            "X-Api-Key: [REDACTED] status=401",
            ("my_opaque_secret_12345", "\x00"),
        ),
        (
            "wrapped_lf_before_colon_json_mapping",
            '{"X-Api-Key"\n: "my_opaque_secret_12345"}',
            '{"X-Api-Key" : "[REDACTED]"}',
            ("my_opaque_secret_12345",),
        ),
        (
            "wrapped_crlf_before_and_after_colon_json_mapping",
            '{"X-Api-Key"\r\n  : \n  "my_opaque_secret_12345"}',
            '{"X-Api-Key" : "[REDACTED]"}',
            ("my_opaque_secret_12345",),
        ),
        (
            "wrapped_u2028_before_colon_json_mapping",
            '{"X-Api-Key"\u2028: "my_opaque_secret_12345"}',
            '{"X-Api-Key" : "[REDACTED]"}',
            ("my_opaque_secret_12345",),
        ),
        (
            "wrapped_lf_before_colon_clipped_mapping_preserves_status",
            '{"X-Api-Key"\n: "sample-xxxx\nstatus=401 request_id=req-17',
            '{"X-Api-Key" : "[REDACTED] status=401 request_id=req-17',
            ("sample-xxxx",),
        ),
        (
            "wrapped_lf_before_colon_http_header_preserves_status",
            "X-Api-Key\n: my_opaque_secret_12345\nstatus=401",
            "X-Api-Key : [REDACTED] status=401",
            ("my_opaque_secret_12345",),
        ),
        (
            "wrapped_lf_before_and_after_colon_http_header_preserves_status",
            "X-Api-Key\n:\nmy_opaque_secret_12345\nstatus=401",
            "X-Api-Key : [REDACTED] status=401",
            ("my_opaque_secret_12345",),
        ),
        (
            "wrapped_lf_before_colon_cookie_header",
            "Cookie\n: sid=my_opaque_secret_12345",
            "Cookie : sid=[REDACTED]",
            ("my_opaque_secret_12345",),
        ),
    ]
    for label, raw, expected, forbidden in diag_cases:
      with self.subTest(diag_case=label):
        out = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(out, expected)
        for tok in forbidden:
          self.assertNotIn(tok, out)

  def test_mapping_header_collector_uses_monotonic_nul_cursor_without_bisect(
      self,
  ) -> None:
    def _fail_bisect(*_args, **_kwargs):
      raise AssertionError("bisect_left must not be called in _collect_mapping_header_spans")

    # Single-value and list-valued mapping entries bounded by NUL delimiters
    # must stop at each NUL boundary without calling bisect_left.
    raw = (
        '{"X-Api-Key": "unclosed_sec1\x00'
        '{"Set-Cookie": ["sid=sec2"\x00'
        '{"X-Api-Key": "closed_sec3"}\x00'
        'keep_tail_ok'
    )
    c_nul_bounds, _ = sanitize._extract_nul_bounds(raw)
    collapsed, _, _, _, boundaries = sanitize._build_views(raw)
    with mock.patch.object(sanitize, "bisect_left", side_effect=_fail_bisect):
      spans = sanitize._collect_mapping_header_spans(
          collapsed, [], c_nul_bounds, boundaries
      )
    self.assertEqual(len(spans), 3)
    out = sanitize.redact_text(raw)
    self.assertNotIn("unclosed_sec1", out)
    self.assertNotIn("sec2", out)
    self.assertNotIn("closed_sec3", out)
    self.assertIn("keep_tail_ok", out)

    # Linearity on many NUL-delimited entries and many entries inside a single
    # enclosing outer quote (O(n) without bisect or quadratic outer-quote scans).
    unit_nul = '{"X-Api-Key": "k1"}\x00{"Set-Cookie": ["sid=s1"]}\x00'
    big_nul = unit_nul * 1000
    big_c_nul, _ = sanitize._extract_nul_bounds(big_nul)
    big_collapsed, _, _, _, big_bounds = sanitize._build_views(big_nul)
    with mock.patch.object(sanitize, "bisect_left", side_effect=_fail_bisect):
      t0 = time.monotonic()
      big_spans = sanitize._collect_mapping_header_spans(
          big_collapsed, [], big_c_nul, big_bounds
      )
      elapsed_nul = time.monotonic() - t0
    self.assertEqual(len(big_spans), 2000)
    self.assertLess(elapsed_nul, 1.0, f"NUL mapping scan took {elapsed_nul:.3f}s")

    enclosed_many = "'" + ('{"X-Api-Key": "v1"}, ' * 3000) + "'"
    t0 = time.monotonic()
    enclosed_out = sanitize.redact_text(enclosed_many)
    elapsed_enc = time.monotonic() - t0
    self.assertNotIn("v1", enclosed_out)
    self.assertLess(elapsed_enc, 1.0, f"Enclosed mapping scan took {elapsed_enc:.3f}s")

    # Memoizing _is_mapping_outer_opener per open_pos keeps leading-whitespace
    # + repeated-header inputs strictly O(n), even when nested quotes push/pop.
    orig_outer_opener = sanitize._is_mapping_outer_opener
    for cache_label, padded_payload in (
        (
            "single_outer_quote_leading_spaces",
            (" " * 20_000) + "'x " + ('{"X-Api-Key": "v1"}, ' * 1000) + "'",
        ),
        (
            "nested_alternating_quotes_leading_spaces",
            (" " * 20_000)
            + '"x '
            + ('\\"a\\" {\'X-Api-Key\': \'v1\'}, ' * 1000)
            + '"',
        ),
    ):
      with self.subTest(outer_opener_cache=cache_label):
        opener_calls = [0]

        def _counting_opener(text, open_pos):
          opener_calls[0] += 1
          return orig_outer_opener(text, open_pos)

        with mock.patch.object(
            sanitize, "_is_mapping_outer_opener", side_effect=_counting_opener
        ):
          t0 = time.monotonic()
          padded_out = sanitize.redact_text(padded_payload)
          elapsed_pad = time.monotonic() - t0
        self.assertNotIn("v1", padded_out)
        self.assertEqual(
            opener_calls[0],
            1,
            f"{cache_label}: expected 1 cached opener check, got {opener_calls[0]}",
        )
        self.assertLess(
            elapsed_pad, 0.5, f"{cache_label} took {elapsed_pad:.3f}s"
        )

  def test_nul_interleaved_helper_diagnostics_are_redacted(self) -> None:
    def _utf16le_interleave(s: str) -> str:
      return "".join(f"{ch}\x00" for ch in s)

    header_secret = "SECRET_API_KEY_VALUE_98765"
    quoted_secret = "QUOTED_SECRET_VALUE_54321"
    raw_hdr = _utf16le_interleave(f"X-Api-Key: {header_secret}")
    raw_quoted = _utf16le_interleave(f'api_key="{quoted_secret}"')

    diag_hdr = sanitize.redact_diagnostic(raw_hdr, max_chars=300)
    self.assertNotIn(header_secret, diag_hdr)
    self.assertNotIn("\x00", diag_hdr)
    self.assertEqual(diag_hdr, "X-Api-Key: [REDACTED]")

    diag_quoted = sanitize.redact_diagnostic(raw_quoted, max_chars=300)
    self.assertNotIn(quoted_secret, diag_quoted)
    self.assertNotIn("\x00", diag_quoted)
    self.assertEqual(diag_quoted, "api_key=[REDACTED]")

    # UTF-16LE CLI --flag=<secret> (double-quoted, single-quoted, unquoted,
    # hyphenated sub-flag, and OAuth/JWT tokens) plus sporadic NUL around '='
    # MUST NOT replace '=' with [REDACTED] and leak the following secret.
    cli_utf16_cases = (
        ("utf16_cli_dq", _utf16le_interleave('--api-key="quoted_utf16_secret"'), "quoted_utf16_secret", "--api-key=[REDACTED]"),
        ("utf16_cli_sq", _utf16le_interleave("--api-key='single_utf16_secret'"), "single_utf16_secret", "--api-key=[REDACTED]"),
        ("utf16_cli_unq", _utf16le_interleave("--api-key=unquoted_utf16_secret"), "unquoted_utf16_secret", "--api-key=[REDACTED]"),
        ("utf16_tok_dq", _utf16le_interleave('--token="tok_utf16_secret"'), "tok_utf16_secret", "--token=[REDACTED]"),
        ("utf16_sub_dq", _utf16le_interleave('--api-key-foo="subflag_utf16_secret"'), "subflag_utf16_secret", "--api-key-foo=[REDACTED]"),
        ("utf16_ya29", _utf16le_interleave("ya29" + ".oauth_utf16_secret_value_123456"), "value_123456", "[REDACTED:google-oauth-token]"),
        ("utf16_jwt", _utf16le_interleave("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig_utf16_secret"), "sig_utf16_secret", "[REDACTED:jwt]"),
        ("sporadic_cli_dq", '--api-key\x00=\x00"quoted_sporadic_secret"', "quoted_sporadic_secret", "--api-key=[REDACTED]"),
        ("sporadic_cli_sq", "--api-key\x00=\x00'single_sporadic_secret'", "single_sporadic_secret", "--api-key=[REDACTED]"),
        ("sporadic_cli_unq", "--api-key\x00=\x00unquoted_sporadic_secret", "unquoted_sporadic_secret", "--api-key=[REDACTED]"),
        ("sporadic_tok_dq", '--token\x00=\x00"tok_sporadic_secret"', "tok_sporadic_secret", "--token=[REDACTED]"),
    )
    for label, raw_case, secret_val, expected_diag in cli_utf16_cases:
      with self.subTest(diag_case=label):
        out_diag = sanitize.redact_diagnostic(raw_case, max_chars=300)
        self.assertNotIn(secret_val, out_diag)
        self.assertNotIn("\x00", out_diag)
        self.assertEqual(out_diag, expected_diag)

    # Regular redact_text still preserves NUL-argv boundaries intact, including
    # empty '=' values before NUL-delimited subsequent flags.
    self.assertEqual(
        sanitize.redact_text("--api-key=\x00--verbose"),
        "--api-key=\x00--verbose",
    )
    self.assertEqual(
        sanitize.redact_text("--api-key\x00=\x00--verbose"),
        "--api-key\x00=\x00--verbose",
    )

    # NUL-delimited argv diagnostics with consecutive 1-char args MUST NOT
    # lose NUL boundaries before following secrets (flag, ghp_, Bearer).
    ghp_tok = "ghp_" + "0123456789abcdef" * 2 + "0123"
    argv_nul_cases = (
        ("argv_2_1char_flag", "cmd\x00a\x00b\x00--api-key\x00mysecret", "mysecret"),
        ("argv_2_1char_ghp", f"cmd\x00a\x00b\x00{ghp_tok}", "0123456789abcdef"),
        ("argv_2_1char_bearer", "foo\x001\x002\x00Bearer\x00my_secret_token_12345", "my_secret_token_12345"),
        ("argv_4_1char_ghp", f"cmd\x00a\x00b\x00c\x00d\x00{ghp_tok}", "0123456789abcdef"),
        ("argv_4_1char_flag", "cmd\x00a\x00b\x00c\x00d\x00--api-key\x00mysecret", "mysecret"),
        ("argv_4_1char_bearer", "foo\x001\x002\x003\x004\x00Bearer\x00my_secret_token_12345", "my_secret_token_12345"),
        ("argv_flag_then_4_1char", "--api-key\x00a\x00b\x00c\x00d\x00--verbose", "abcd"),
        ("ascii_prefix_plus_utf16", "Access token command exited with status 1: " + _utf16le_interleave("X-Api-Key: hdr_sec_99"), "hdr_sec_99"),
        ("utf16be_hdr", "\x00" + _utf16le_interleave("X-Api-Key: hdr_be_99")[:-1], "hdr_be_99"),
    )
    for label, raw_argv, secret_val in argv_nul_cases:
      with self.subTest(argv_diag=label):
        out_argv = sanitize.redact_diagnostic(raw_argv, max_chars=500)
        self.assertNotIn(secret_val, out_argv)
        self.assertNotIn("\x00", out_argv)
        self.assertIn("[REDACTED", out_argv)

    # UTF-16BE secrets followed by trailing ASCII text or newline MUST NOT
    # leak their final character before the separator.
    def _utf16be_interleave(s: str) -> str:
      return "\x00" + _utf16le_interleave(s)[:-1]

    utf16be_tail_cases = (
        ("u16be_hdr_exit", _utf16be_interleave("X-Api-Key: hdr_be_99") + " (exit 1)", "9", "X-Api-Key: [REDACTED]"),
        ("u16be_hdr_nl", _utf16be_interleave("X-Api-Key: hdr_be_99") + "\n", "9", "X-Api-Key: [REDACTED]"),
        ("u16be_cli_exit", _utf16be_interleave("--api-key=secret9") + " (exit 1)", "9", "--api-key=[REDACTED] (exit 1)"),
        ("u16be_bearer_exit", _utf16be_interleave("Bearer tok123459") + " (exit 1)", "9", "Bearer [REDACTED] (exit 1)"),
    )
    for label, raw_be, forbidden_tail, expected_be in utf16be_tail_cases:
      with self.subTest(utf16be_tail=label):
        out_be = sanitize.redact_diagnostic(raw_be, max_chars=500)
        self.assertNotIn("\x00", out_be)
        self.assertNotIn(forbidden_tail, out_be.replace("(exit 1)", ""))
        self.assertEqual(out_be, expected_be)

    # Real hyphen-prefixed CLI secrets (e.g. base64 with trailing '=' / '==',
    # embedded 'k="v"', or followed by ' = foo' / '\0=foo') MUST still be
    # redacted completely without being mistaken for flag continuations.
    hyphen_secret_cases = (
        ("b64_space", "--api-key -abc123def456==", "abc123def456", "--api-key [REDACTED]"),
        ("b64_nul_1eq", "--api-key\x00-abc123=", "abc123", "--api-key\x00[REDACTED]"),
        ("b64_nul_2eq", "--api-key\x00-abc123==", "abc123", "--api-key\x00[REDACTED]"),
        ("space_foo_eq_q", '--api-key -foo="secret_val"', "secret_val", "--api-key [REDACTED]"),
        ("space_eq_foo", "--api-key -abc123def = foo", "abc123def", "--api-key [REDACTED] = foo"),
        ("space_nul_eq_foo", "--api-key -abc123def\x00=foo", "abc123def", "--api-key [REDACTED]\x00=foo"),
    )
    for label, raw_hs, secret_hs, expected_hs in hyphen_secret_cases:
      with self.subTest(hyphen_secret=label):
        out_hs = sanitize.redact_text(raw_hs)
        self.assertNotIn(secret_hs, out_hs)
        self.assertEqual(out_hs, expected_hs)

    # Interior NUL or ANSI boundary inside a hyphenated sensitive CLI sub-flag
    # before '=' MUST redact the secret in both redact_text and redact_diagnostic.
    subflag_cases = (
        ("nul_mid_and_eq", '--api-key\x00-foo\x00="secret_val"', True),
        ("nul_mid_only", '--api-key\x00-foo="secret_val"', True),
        ("ansi_mid_only", '--api-key\x1b[31m-foo="secret_val"', True),
        ("nul_mid_eq_unq", "--api-key\x00-foo\x00=secret_val", True),
        ("nul_mid_eq_nul_val", '--api-key\x00-foo\x00=\x00"secret_val"', False),
        ("nul_mid_attached_eq_nul_q", '--api-key\x00-foo=\x00"secret_val"', False),
        ("nul_mid_attached_eq_nul_unq", "--api-key\x00-foo=\x00secret_val", False),
    )
    for label, raw_sub, check_redact_text in subflag_cases:
      with self.subTest(subflag=label):
        if check_redact_text:
          out_rt = sanitize.redact_text(raw_sub)
          self.assertNotIn("secret_val", out_rt)
          self.assertIn("[REDACTED]", out_rt)
        out_rd = sanitize.redact_diagnostic(raw_sub, max_chars=500)
        self.assertNotIn("secret_val", out_rd)
        self.assertNotIn("\x00", out_rd)
        self.assertIn("[REDACTED]", out_rd)

    # Trailing '=' base64 padding before a closing quote in JSON or a quoted
    # shell command MUST NOT swallow the closing quote or leak following secrets.
    json_padded = '{"cmd": "--api-key dXNlcjpwYXNz=", "status": "ok"}'
    out_json_padded = sanitize.redact_text(json_padded)
    self.assertEqual(
        out_json_padded,
        '{"cmd": "--api-key [REDACTED]", "status": "ok"}',
    )
    self.assertEqual(
        json.loads(out_json_padded),
        {"cmd": "--api-key [REDACTED]", "status": "ok"},
    )
    shell_padded = 'sh -c "curl --token dXNlcjpwYXNz=" && curl --api-key "SECRET_2"'
    out_shell_padded = sanitize.redact_text(shell_padded)
    self.assertNotIn("dXNlcjpwYXNz", out_shell_padded)
    self.assertNotIn("SECRET_2", out_shell_padded)
    self.assertEqual(
        out_shell_padded,
        'sh -c "curl --token [REDACTED]" && curl --api-key [REDACTED]',
    )
    self.assertEqual(
        sanitize.redact_text("--api-key\x00-abc123=\x00--verbose"),
        "--api-key\x00[REDACTED]\x00--verbose",
    )

    # Sporadic or short (<4 char) NUL-interleaved values in diagnostics MUST
    # NOT leak secret tails after control stripping and MUST stay idempotent.
    sporadic_tail_cases = (
        ("env_nul", "api_key=sec\x00ret_value_99", ("sec", "ret_value_99"), "api_key=[REDACTED]"),
        ("cli_eq_nul", "--api-key=sec\x00ret_value_99", ("sec", "ret_value_99"), "--api-key=[REDACTED]"),
        ("cli_sp_nul", "--api-key sec\x00ret_value_99", ("sec", "ret_value_99"), "--api-key [REDACTED]"),
        ("bearer_nul", "Bearer abcdef\x00ghijkl99", ("abcdef", "ghijkl99"), "Bearer [REDACTED]"),
        ("basic_nul", "Basic dXNlcjp\x00wYXNzOTk=", ("dXNlcjp", "wYXNzOTk"), "Basic [REDACTED]"),
        ("auth_bearer_nul", "Authorization: Bearer abc\x00def123", ("abc", "def123"), "Authorization: [REDACTED]"),
        ("env_short_u16", "api_key=a\x00b\x00c", ("bc",), "api_key=[REDACTED]"),
        ("env_quoted_nul", 'api_key="sec\x00ret_value_99"', ("sec", "ret_value_99"), "api_key=[REDACTED]"),
    )
    for label, raw_sp, forbidden_parts, expected_sp in sporadic_tail_cases:
      with self.subTest(sporadic_tail=label):
        out_sp = sanitize.redact_diagnostic(raw_sp, max_chars=500)
        for part in forbidden_parts:
          self.assertNotIn(part, out_sp)
        self.assertEqual(out_sp, expected_sp)
        self.assertEqual(sanitize.redact_diagnostic(out_sp, max_chars=500), out_sp)
        idem_st = sanitize.SanitizeStats()
        self.assertEqual(sanitize.redact_text(out_sp, stats=idem_st), out_sp)
        self.assertEqual(idem_st.redactions, 0)

    # Quoted Bearer/Basic tokens containing NUL before the closing quote MUST
    # still be redacted cleanly in redact_text().
    for label, raw_qb, expected_qb in (
        ("quoted_bearer_dq", 'Bearer "abcdef\x00"', 'Bearer "[REDACTED]\x00"'),
        ("quoted_bearer_sq", "Bearer 'abcdef\x00'", "Bearer '[REDACTED]\x00'"),
        ("quoted_basic_dq", 'Basic "dXNlcjpwYXNz\x00"', 'Basic "[REDACTED]\x00"'),
    ):
      with self.subTest(quoted_bearer_nul=label):
        out_qb = sanitize.redact_text(raw_qb)
        self.assertEqual(out_qb, expected_qb)

    # End-to-end: failing access_token_command writing UTF-16LE stderr MUST be
    # redacted in both the raised TokenError and state.append_error_log().
    helper_cmd = [
        sys.executable,
        "-B",
        "-c",
        (
            "import sys; "
            f"sys.stderr.buffer.write('X-Api-Key: {header_secret}'.encode('utf-16-le')); "
            "sys.exit(1)"
        ),
    ]
    clean_env = {
        k: v for k, v in os.environ.items() if k != "BQAA_ACCESS_TOKEN"
    }
    provider = bigquery_rest.TokenProvider(
        access_token_command=helper_cmd, env=clean_env
    )
    with self.assertRaises(bigquery_rest.TokenError) as exc_ctx:
      provider.get_token()
    err_msg = str(exc_ctx.exception)
    self.assertNotIn(header_secret, err_msg)
    self.assertIn("X-Api-Key: [REDACTED]", err_msg)

    with tempfile.TemporaryDirectory() as tmp:
      st_dir = Path(tmp) / "state"
      state.append_error_log(st_dir, f"Token failed: {raw_hdr}")
      state.append_error_log(st_dir, f"Quoted failed: {raw_quoted}")
      log_text = (st_dir / "errors.log").read_text(encoding="utf-8")
      self.assertNotIn(header_secret, log_text)
      self.assertNotIn(quoted_secret, log_text)
      self.assertIn("X-Api-Key: [REDACTED]", log_text)
      self.assertIn("api_key=[REDACTED]", log_text)

    # Regular redact_text still preserves NUL-argv boundaries intact.
    self.assertEqual(
        sanitize.redact_text("--api-key\x00secret123\x00--verbose"),
        "--api-key\x00[REDACTED]\x00--verbose",
    )
    self.assertNotEqual(
        sanitize.redact_text("a\x00bc\x00"),
        sanitize.redact_text("ab\x00c\x00"),
    )

  def test_unicode_whitespace_terminates_unquoted_assignments(self) -> None:
    cases = (
        ("--api-key=sample\u00a0requests=7", "--api-key=[REDACTED]\u00a0requests=7"),
        ("API_KEY=sample\u00a0requests=7", "API_KEY=[REDACTED]\u00a0requests=7"),
        ("token=sample\u2003ok=1", "token=[REDACTED]\u2003ok=1"),
        (
            "\x1b[31m--api-key=sample\u00a0requests=7\x1b[0m",
            "\x1b[31m--api-key=[REDACTED]\u00a0requests=7\x1b[0m",
        ),
    )
    for raw, expected in cases:
      with self.subTest(raw=raw):
        out = sanitize.redact_text(raw)
        self.assertNotIn("sample", out)
        self.assertEqual(out, expected)

  def test_bearer_nul_records_scale_linearly_by_work_counter(self) -> None:
    def _measure_bearer_chars(count: int) -> tuple[int, str]:
      payload = ("Bearer\x00" + "a" * 8 + "\x00") * count
      c_val = _CountingRegex(sanitize._BEARER_BASIC_VAL_RE)
      with mock.patch.object(sanitize, "_BEARER_BASIC_VAL_RE", c_val):
        out = sanitize.redact_text(payload)
      return c_val.calls + c_val.matched_chars + c_val.window_chars, out

    chars_32, out_32 = _measure_bearer_chars(32)
    chars_64, out_64 = _measure_bearer_chars(64)
    chars_128, out_128 = _measure_bearer_chars(128)
    chars_256, out_256 = _measure_bearer_chars(256)
    self.assertEqual(out_32, ("Bearer\x00[REDACTED]\x00") * 32)
    self.assertEqual(out_64, ("Bearer\x00[REDACTED]\x00") * 64)
    self.assertEqual(out_128, ("Bearer\x00[REDACTED]\x00") * 128)
    self.assertEqual(out_256, ("Bearer\x00[REDACTED]\x00") * 256)
    self.assertGreater(chars_32, 0)
    self.assertLessEqual(
        chars_64 / chars_32,
        2.2,
        f"Non-linear Bearer NUL work: 32={chars_32} 64={chars_64}",
    )
    self.assertLessEqual(
        chars_128 / chars_64,
        2.2,
        f"Non-linear Bearer NUL work: 64={chars_64} 128={chars_128}",
    )
    self.assertLessEqual(
        chars_256 / chars_128,
        2.2,
        f"Non-linear Bearer NUL work: 128={chars_128} 256={chars_256}",
    )
    self.assertLessEqual(
        chars_256,
        256 * 64,
        f"Bearer NUL matcher rescanned across records: 256={chars_256}",
    )

  def test_find_cached_respects_stop_bound_across_nul_clamps(self) -> None:
    text = '"X-Api-Key: secret_a|Cookie: a=1" tail'
    quote_idx = text.index('"', 1)
    self.assertEqual(quote_idx, 32)

    # 1. Cached hit beyond a smaller NUL-clamped stop MUST return -1 (never > stop),
    #    while preserving the cached index for a subsequent larger stop.
    cache_a: dict[str, tuple[int, int]] = {}
    self.assertEqual(sanitize._find_cached(text, '"', 1, len(text), cache_a), quote_idx)
    self.assertEqual(sanitize._find_cached(text, '"', 1, 20, cache_a), -1)
    self.assertEqual(sanitize._find_cached(text, '"', 21, len(text), cache_a), quote_idx)

    # 2. Earlier NUL-clamped miss (-1 at stop=20) MUST NOT hide a real closer
    #    at index 32 when a subsequent scan uses a wider stop=len(text).
    cache_b: dict[str, tuple[int, int]] = {}
    self.assertEqual(sanitize._find_cached(text, '"', 1, 20, cache_b), -1)
    self.assertEqual(sanitize._find_cached(text, '"', 21, len(text), cache_b), quote_idx)

    # 3. _header_value_stop with a pre-warmed cache holding a closer past stop
    #    MUST never return an end > stop.
    end = sanitize._header_value_stop(text, 12, 20, '"', "", cache_a, "")
    self.assertLessEqual(end, 20)
    self.assertEqual(end, 20)

  def test_quoted_bearer_basic_nul_diagnostics_and_sentence_period_idempotency(
      self,
  ) -> None:
    quoted_nul_cases = (
        (
            "dq_bearer_interior_nul",
            'Bearer "abcdef\x00ghijkl99"',
            ("abcdef", "ghijkl99"),
            "Bearer [REDACTED]",
        ),
        (
            "sq_bearer_interior_nul",
            "Bearer 'abcdef\x00ghijkl99'",
            ("abcdef", "ghijkl99"),
            "Bearer [REDACTED]",
        ),
        (
            "dq_basic_interior_nul",
            'Basic "dXNlcjp\x00wYXNzOTk="',
            ("dXNlcjp", "wYXNzOTk"),
            "Basic [REDACTED]",
        ),
        (
            "sq_basic_interior_nul",
            "Basic 'dXNlcjp\x00wYXNzOTk='",
            ("dXNlcjp", "wYXNzOTk"),
            "Basic [REDACTED]",
        ),
        (
            "dq_bearer_trailing_nul",
            'Bearer "abcdef\x00"',
            ("abcdef",),
            "Bearer [REDACTED]",
        ),
        (
            "unquoted_bearer_nul_dot_tail",
            "Bearer abcdef\x00.ghijkl99",
            ("abcdef", "ghijkl99"),
            "Bearer [REDACTED]",
        ),
    )
    for label, raw, forbidden, expected in quoted_nul_cases:
      with self.subTest(case=label):
        out = sanitize.redact_diagnostic(raw, max_chars=500)
        for part in forbidden:
          self.assertNotIn(part, out)
        self.assertNotIn("\x00", out)
        self.assertEqual(out, expected)
        self.assertEqual(sanitize.redact_diagnostic(out, max_chars=500), out)
        idem = sanitize.SanitizeStats()
        self.assertEqual(sanitize.redact_text(out, stats=idem), out)
        self.assertEqual(idem.redactions, 0)

    # Already-redacted Bearer/Basic tokens followed by sentence punctuation
    # MUST NOT be re-redacted or lose the trailing period.
    for prose in (
        "Auth failed: Bearer [REDACTED].",
        "Auth failed: Basic [REDACTED].",
        "Auth failed: Bearer [REDACTED:google-oauth-token].",
    ):
      with self.subTest(prose=prose):
        st = sanitize.SanitizeStats()
        out = sanitize.redact_text(prose, stats=st)
        self.assertEqual(out, prose)
        self.assertEqual(st.redactions, 0)

  def test_cli_embedded_quotes_after_apostrophes_and_outer_shell_quotes(
      self,
  ) -> None:
    cases = (
        (
            "prose_apostrophe_then_dq_embedded_cli",
            "don't fail: --api-key -foo=\"secret_val\" --token=bar",
            ("secret_val", "bar"),
            "don't fail: --api-key [REDACTED] --token=[REDACTED]",
        ),
        (
            "prose_apostrophe_then_sq_embedded_cli",
            "don't run curl --api-key user='secret token'",
            ("secret token", "secret", "token"),
            "don't run curl --api-key [REDACTED]",
        ),
        (
            "outer_sq_shell_with_dq_embedded_cli",
            "sh -c 'curl --api-key user=\"secret token\"'",
            ("secret token", "secret", "token"),
            "sh -c 'curl --api-key [REDACTED]'",
        ),
        (
            "outer_dq_shell_with_sq_embedded_cli",
            'sh -c "curl --api-key user=\'secret token\'"',
            ("secret token", "secret", "token"),
            'sh -c "curl --api-key [REDACTED]"',
        ),
        (
            "outer_sq_shell_with_dq_embedded_cli_and_second_flag",
            "sh -c 'curl --api-key user=\"secret\" && curl --token SECRET2'",
            ("secret", "SECRET2"),
            "sh -c 'curl --api-key [REDACTED] && curl --token [REDACTED]'",
        ),
        (
            "outer_sq_shell_with_unclosed_eq_dq_does_not_cross_outer_sq",
            'sh -c \'curl --token dXNlcjpwYXNz="\' && curl --api-key "SECRET_2"',
            ("dXNlcjpwYXNz", "SECRET_2"),
            'sh -c \'curl --token [REDACTED]"\' && curl --api-key [REDACTED]',
        ),
        (
            "outer_dq_shell_with_unclosed_eq_sq_does_not_cross_outer_dq",
            "sh -c \"curl --token dXNlcjpwYXNz='\" && curl --api-key 'SECRET_2'",
            ("dXNlcjpwYXNz", "SECRET_2"),
            "sh -c \"curl --token [REDACTED]'\" && curl --api-key [REDACTED]",
        ),
        (
            "json_padded_b64_preserves_json_structure",
            '{"cmd": "--api-key dXNlcjpwYXNz=", "status": "ok"}',
            ("dXNlcjpwYXNz",),
            '{"cmd": "--api-key [REDACTED]", "status": "ok"}',
        ),
        (
            "shell_dq_padded_b64_preserves_subsequent_secret_redaction",
            'sh -c "curl --token dXNlcjpwYXNz=" && curl --api-key "SECRET_2"',
            ("dXNlcjpwYXNz", "SECRET_2"),
            'sh -c "curl --token [REDACTED]" && curl --api-key [REDACTED]',
        ),
    )
    for label, raw, forbidden, expected in cases:
      with self.subTest(case=label):
        out_rt = sanitize.redact_text(raw)
        for secret in forbidden:
          self.assertNotIn(secret, out_rt)
        self.assertEqual(out_rt, expected)
        idem = sanitize.SanitizeStats()
        self.assertEqual(sanitize.redact_text(out_rt, stats=idem), out_rt)
        self.assertEqual(idem.redactions, 0)

        out_rd = sanitize.redact_diagnostic(raw, max_chars=500)
        for secret in forbidden:
          self.assertNotIn(secret, out_rd)
        self.assertEqual(out_rd, expected)

    # Repeated embedded quoted CLI values inside one outer single-quoted shell
    # string MUST scale linearly (no quadratic rescan for the outer closer).
    def _measure_nested_cli_work(count: int) -> tuple[int, str]:
      wp = _WorkStr("sh -c '" + ("curl --api-key a=\"sec\" && " * count) + "true'")
      out = sanitize.redact_text(wp)
      return wp.find_calls + wp.find_scanned_chars, out

    w_small, _ = _measure_nested_cli_work(100)
    w_large, out_large = _measure_nested_cli_work(400)
    self.assertNotIn("sec", out_large)
    self.assertGreater(w_small, 0)
    self.assertGreater(w_large, 0)
    self.assertLessEqual(
        w_large / w_small,
        5.5,
        f"Non-linear nested CLI quote scan: small={w_small} large={w_large}",
    )

  def test_cli_quote_cursor_backslash_escapes_and_escaped_outer_dq(
      self,
  ) -> None:
    cases = (
        (
            "json_escaped_dq_inside_sq_value",
            '{"cmd": "curl --api-key user=\'sec\\"ret\'"}',
            ("sec", "ret"),
            '{"cmd": "curl --api-key [REDACTED]"}',
            True,
        ),
        (
            "shell_escaped_dq_inside_sq_value",
            'sh -c "curl --api-key user=\'sec\\"ret\'"',
            ("sec", "ret"),
            'sh -c "curl --api-key [REDACTED]"',
            False,
        ),
        (
            "json_odd_triple_backslash_dq_skipped",
            '{"cmd": "curl --api-key user=\'sec\\\\\\"ret\'"}',
            ("sec", "ret"),
            '{"cmd": "curl --api-key [REDACTED]"}',
            True,
        ),
        (
            "json_even_double_backslash_closes_outer_dq",
            '{"cmd": "curl --token dXNlcjpwYXNz=\'\\\\", "next": "--api-key \'SECRET_2\'"}',
            ("dXNlcjpwYXNz", "SECRET_2"),
            '{"cmd": "curl --token [REDACTED]\'\\\\", "next": "--api-key [REDACTED]"}',
            True,
        ),
        (
            "shell_even_double_backslash_closes_outer_dq_before_sq_secret",
            'sh -c "curl --token dXNlcjpwYXNz=\'\\\\" && curl --api-key \'SECRET_2\'',
            ("dXNlcjpwYXNz", "SECRET_2"),
            'sh -c "curl --token [REDACTED]\'\\\\" && curl --api-key [REDACTED]',
            False,
        ),
        (
            "posix_sq_apostrophe_idiom_then_sq_cli_value",
            "sh -c 'echo don'\\'' ' && curl --api-key user='secret'",
            ("secret",),
            "sh -c 'echo don'\\'' ' && curl --api-key [REDACTED]",
            False,
        ),
        (
            "posix_sq_apostrophe_idiom_with_unclosed_eq_dq_and_second_secret",
            "sh -c 'echo don'\\''t && curl --token dXNlcjpwYXNz=\"' && curl --api-key \"SECRET_2\"",
            ("dXNlcjpwYXNz", "SECRET_2"),
            "sh -c 'echo don'\\''t && curl --token [REDACTED]\"' && curl --api-key [REDACTED]",
            False,
        ),
        (
            "unquoted_backslash_escaped_dq",
            'echo \\" && curl --api-key user="secret"',
            ("secret",),
            'echo \\" && curl --api-key [REDACTED]',
            False,
        ),
        (
            "unquoted_backslash_escaped_sq",
            "echo \\' && curl --api-key user='secret'",
            ("secret",),
            "echo \\' && curl --api-key [REDACTED]",
            False,
        ),
        (
            "line_ending_backslash_lf_resets_dq_state",
            '"foo\\\n--api-key user="secret"',
            ("secret",),
            '"foo\\\n--api-key [REDACTED]',
            False,
        ),
        (
            "line_ending_backslash_crlf_resets_dq_state",
            '"foo\\\r\n--api-key user="secret"',
            ("secret",),
            '"foo\\\r\n--api-key [REDACTED]',
            False,
        ),
    )
    for label, raw, forbidden, expected, is_json in cases:
      with self.subTest(case=label):
        out = sanitize.redact_text(raw)
        for secret in forbidden:
          self.assertNotIn(secret, out)
        self.assertEqual(out, expected)
        if is_json:
          self.assertIsInstance(json.loads(out), dict)
        idem = sanitize.SanitizeStats()
        self.assertEqual(sanitize.redact_text(out, stats=idem), out)
        self.assertEqual(idem.redactions, 0)

    # Repeated single-quoted embedded values containing escaped \" inside one
    # outer double-quoted shell string MUST scale linearly via cached scan.
    def _measure_escaped_dq_work(count: int) -> tuple[int, str]:
      wp = _WorkStr(
          'sh -c "' + ('curl --api-key a=\'b\\"c\' && ' * count) + 'true"'
      )
      out = sanitize.redact_text(wp)
      return wp.find_calls + wp.find_scanned_chars, out

    w_small, _ = _measure_escaped_dq_work(100)
    w_large, out_large = _measure_escaped_dq_work(400)
    self.assertNotIn('b\\"c', out_large)
    self.assertGreater(w_small, 0)
    self.assertGreater(w_large, 0)
    self.assertLessEqual(
        w_large / w_small,
        5.5,
        f"Non-linear escaped outer dq scan: small={w_small} large={w_large}",
    )

  def test_nul_delimited_padded_cli_secrets_and_embedded_dq_escapes(
      self,
  ) -> None:
    # NUL-delimited hyphen-prefixed '='-padded CLI secrets followed by another
    # argument MUST be redacted in both redact_text and redact_diagnostic while
    # preserving non-regression on sub-flag assignments.
    rt_cases = (
        (
            "nul_padded_b64_followed_by_arg",
            "--api-key\x00-dXNlcjpwYXNz=\x00next_arg",
            ("dXNlcjpwYXNz",),
            "--api-key\x00[REDACTED]\x00next_arg",
        ),
        (
            "nul_split_eq_followed_by_arg",
            "--api-key\x00-dXNlcjpwYXNz\x00=\x00next_arg",
            ("dXNlcjpwYXNz",),
            "--api-key\x00[REDACTED]\x00=\x00next_arg",
        ),
        (
            "nul_padded_b64_followed_by_flag",
            "--api-key\x00-abc123=\x00--verbose",
            ("abc123",),
            "--api-key\x00[REDACTED]\x00--verbose",
        ),
        (
            "nul_subflag_glued_quoted_val",
            '--api-key\x00-foo="secret_val"',
            ("secret_val",),
            "--api-key\x00[REDACTED]",
        ),
        (
            "nul_subflag_sep_eq_quoted_val",
            '--api-key\x00-foo\x00="secret_val"',
            ("secret_val",),
            "--api-key\x00-foo\x00=[REDACTED]",
        ),
        (
            "embedded_dq_escaped_quote_redacts_tail",
            'curl --api-key user="abc\\"SUPER_SECRET_TAIL"',
            ("abc", "SUPER_SECRET_TAIL"),
            "curl --api-key [REDACTED]",
        ),
        (
            "embedded_dq_inside_sq_shell_escaped_quote",
            'sh -c \'curl --api-key user="abc\\"SUPER_SECRET_TAIL" && echo ok\'',
            ("abc", "SUPER_SECRET_TAIL"),
            "sh -c 'curl --api-key [REDACTED] && echo ok'",
        ),
        (
            "embedded_dq_even_backslashes_closes_cleanly",
            'curl --api-key user="abc\\\\" && echo ok',
            ("abc",),
            "curl --api-key [REDACTED] && echo ok",
        ),
    )
    for label, raw, forbidden, expected in rt_cases:
      with self.subTest(rt_case=label):
        out = sanitize.redact_text(raw)
        for secret in forbidden:
          self.assertNotIn(secret, out)
        self.assertEqual(out, expected)
        idem = sanitize.SanitizeStats()
        self.assertEqual(sanitize.redact_text(out, stats=idem), out)
        self.assertEqual(idem.redactions, 0)

    rd_cases = (
        (
            "diag_nul_padded_b64_next_arg",
            "--api-key\x00-dXNlcjpwYXNz=\x00next_arg",
            ("dXNlcjpwYXNz",),
        ),
        (
            "diag_nul_split_eq_next_arg",
            "--api-key\x00-dXNlcjpwYXNz\x00=\x00next_arg",
            ("dXNlcjpwYXNz",),
        ),
        (
            "diag_nul_subflag_eq_nul_quoted_val",
            '--api-key\x00-foo=\x00"secret_val"',
            ("secret_val",),
        ),
        (
            "diag_nul_subflag_nul_eq_nul_quoted_val",
            '--api-key\x00-foo\x00=\x00"secret_val"',
            ("secret_val",),
        ),
    )
    for label, raw, forbidden in rd_cases:
      with self.subTest(rd_case=label):
        out = sanitize.redact_diagnostic(raw, max_chars=500)
        for secret in forbidden:
          self.assertNotIn(secret, out)
        self.assertNotIn("\x00", out)
        self.assertIn("[REDACTED]", out)
        self.assertEqual(sanitize.redact_diagnostic(out, max_chars=500), out)

    # Repeated embedded double-quoted values containing escaped \" MUST scale
    # linearly via _find_unescaped_dq_cached.
    def _measure_embedded_dq_work(count: int) -> tuple[int, str]:
      wp = _WorkStr(('curl --api-key user="abc\\"def" && ' * count) + "true")
      out = sanitize.redact_text(wp)
      return wp.find_calls + wp.find_scanned_chars, out

    w_small, _ = _measure_embedded_dq_work(100)
    w_large, out_large = _measure_embedded_dq_work(400)
    self.assertNotIn("def", out_large)
    self.assertGreater(w_small, 0)
    self.assertGreater(w_large, 0)
    self.assertLessEqual(
        w_large / w_small,
        5.5,
        f"Non-linear embedded dq escape scan: small={w_small} large={w_large}",
    )

  def test_cli_env_sentence_period_and_adjacent_bearer_redacted_tails(
      self,
  ) -> None:
    # Already-redacted CLI and ENV values followed only by a lone sentence '.'
    # MUST preserve typed tags and punctuation with zero extra redactions.
    preserved = (
        "Auth failed: api_key=[REDACTED:google-oauth-token].",
        "Error: --api-key=[REDACTED].",
        "Error: --api-key [REDACTED:api-key].",
        "Error: --api-key\x00[REDACTED:api-key].",
        "Bearer [REDACTED:google-oauth-token][REDACTED:google-oauth-token].",
    )
    for text in preserved:
      with self.subTest(preserved=text):
        st = sanitize.SanitizeStats()
        out = sanitize.redact_text(text, stats=st)
        self.assertEqual(out, text)
        self.assertEqual(st.redactions, 0)

    # Non-sentence tails after [REDACTED] MUST still be redacted.
    redacted_tail_cases = (
        ("env_double_dot", "api_key=[REDACTED]..", "api_key=[REDACTED]"),
        ("env_dot_tail", "api_key=[REDACTED].def", "api_key=[REDACTED]"),
        ("env_plain_tail", "api_key=[REDACTED]tail", "api_key=[REDACTED]"),
        ("cli_dot_tail", "--api-key=[REDACTED].def", "--api-key=[REDACTED]"),
        (
            "bearer_adjacent_typed_tags_tail",
            "Bearer [REDACTED:google-oauth-token][REDACTED:google-oauth-token]tail",
            "Bearer [REDACTED]",
        ),
        (
            "bearer_quoted_adjacent_typed_tags_tail",
            'Bearer "[REDACTED:google-oauth-token][REDACTED:google-oauth-token]tail"',
            "Bearer [REDACTED]",
        ),
    )
    for label, raw, expected in redacted_tail_cases:
      with self.subTest(tail_case=label):
        out = sanitize.redact_text(raw)
        self.assertEqual(out, expected)
        idem = sanitize.SanitizeStats()
        self.assertEqual(sanitize.redact_text(out, stats=idem), out)
        self.assertEqual(idem.redactions, 0)

    oauth1 = "ya29" + ".abcdefghijklmnopqrst"
    oauth2 = "ya29" + ".uvwxyzabcdefghijklmn"
    diag_adj = sanitize.redact_diagnostic(
        f"Bearer {oauth1}\x00{oauth2}\x00tail", max_chars=500
    )
    self.assertNotIn("tail", diag_adj)
    self.assertNotIn("abcdefghijklmnopqrst", diag_adj)
    self.assertNotIn("uvwxyzabcdefghijklmn", diag_adj)
    self.assertIn("[REDACTED", diag_adj)

    diag_pre_redacted = sanitize.redact_diagnostic(
        "Bearer [REDACTED:google-oauth-token]\x00[REDACTED:google-oauth-token]\x00tail",
        max_chars=500,
    )
    self.assertNotIn("tail", diag_pre_redacted)
    self.assertEqual(diag_pre_redacted, "Bearer [REDACTED]")

    diag_env_dot = sanitize.redact_diagnostic("api_key=abc\x00.def", max_chars=500)
    self.assertNotIn("abc", diag_env_dot)
    self.assertNotIn("def", diag_env_dot)
    self.assertEqual(diag_env_dot, "api_key=[REDACTED]")

    # Quantified _BEARER_REDACTED_TAIL MUST scale linearly on repeated
    # [REDACTED] markers followed by a tail or space.
    def _measure_bearer_redacted_work(count: int) -> tuple[int, str]:
      payload = "Bearer " + ("[REDACTED]" * count) + "tail"
      c_re = _CountingRegex(sanitize._BEARER_BASIC_RE)
      with mock.patch.object(sanitize, "_BEARER_BASIC_RE", c_re):
        out = sanitize.redact_text(payload)
      return c_re.matched_chars, out

    b_small, _ = _measure_bearer_redacted_work(100)
    b_large, b_out = _measure_bearer_redacted_work(400)
    self.assertEqual(b_out, "Bearer [REDACTED]")
    self.assertGreater(b_small, 0)
    self.assertGreater(b_large, 0)
    self.assertLessEqual(
        b_large / b_small,
        5.5,
        f"Non-linear Bearer redacted tail scan: small={b_small} large={b_large}",
    )

  def test_unicode_horizontal_padding_before_values_and_nul_ansi_regressions(
      self,
  ) -> None:
    # Leading Unicode horizontal whitespace before unquoted/quoted values MUST
    # be skipped consistently across ENV, CLI, Bearer/Basic, and HTTP headers.
    unicode_pad_cases = (
        ("env_nbsp_unquoted", "API_KEY=\u00a0secret_val", ("secret_val",), "API_KEY=\u00a0[REDACTED]"),
        ("env_emspace_unquoted", "API_KEY=\u2003secret_val", ("secret_val",), "API_KEY=\u2003[REDACTED]"),
        ("env_emspace_quoted", 'API_KEY=\u2003"secret_val"', ("secret_val",), "API_KEY=\u2003[REDACTED]"),
        ("env_nbsp_around_eq", "API_KEY\u00a0=\u00a0secret_val", ("secret_val",), "API_KEY\u00a0=\u00a0[REDACTED]"),
        (
            "env_nbsp_before_and_after_value",
            "API_KEY=\u00a0secret_val\u00a0requests=7",
            ("secret_val",),
            "API_KEY=\u00a0[REDACTED]\u00a0requests=7",
        ),
        ("cli_eq_nbsp_unquoted", "--api-key=\u00a0secret_val", ("secret_val",), "--api-key=\u00a0[REDACTED]"),
        ("cli_nbsp_sep_unquoted", "--api-key\u00a0secret_val", ("secret_val",), "--api-key\u00a0[REDACTED]"),
        ("cli_eq_thinspace_quoted", '--api-key=\u2009"secret_val"', ("secret_val",), "--api-key=\u2009[REDACTED]"),
        ("bearer_nbsp", "Bearer\u00a0abcdef123", ("abcdef123",), "Bearer\u00a0[REDACTED]"),
        ("basic_emspace", "Basic\u2003dXNlcjpwYXNz", ("dXNlcjpwYXNz",), "Basic\u2003[REDACTED]"),
        (
            "auth_header_nbsp_bearer",
            "Authorization:\u00a0Bearer\u00a0abcdef123",
            ("abcdef123",),
            "Authorization:\u00a0Bearer\u00a0[REDACTED]",
        ),
        ("x_api_key_header_nbsp", "X-Api-Key:\u00a0secret_val", ("secret_val",), "X-Api-Key:\u00a0[REDACTED]"),
    )
    for label, raw, forbidden, expected in unicode_pad_cases:
      with self.subTest(unicode_pad=label):
        out_rt = sanitize.redact_text(raw)
        for secret in forbidden:
          self.assertNotIn(secret, out_rt)
        self.assertEqual(out_rt, expected)
        idem = sanitize.SanitizeStats()
        self.assertEqual(sanitize.redact_text(out_rt, stats=idem), out_rt)
        self.assertEqual(idem.redactions, 0)

        out_rd = sanitize.redact_diagnostic(raw, max_chars=500)
        for secret in forbidden:
          self.assertNotIn(secret, out_rd)
        self.assertIn("[REDACTED]", out_rd)

    # Vertical line breaks and non-value flags MUST NOT be swallowed as
    # horizontal padding.
    for untouched in (
        "API_KEY=\nnext_line",
        "Bearer\nnext_line",
        "--api-key\u00a0--verbose",
    ):
      with self.subTest(untouched=untouched):
        st = sanitize.SanitizeStats()
        self.assertEqual(sanitize.redact_text(untouched, stats=st), untouched)
        self.assertEqual(st.redactions, 0)

    # NUL-delimited argv after a sensitive CLI flag MUST NOT bleed into a
    # following safe assignment argument.
    for label, raw, expected in (
        (
            "nul_argv_safe_assignment_preserved",
            "--api-key\x00sample\x00requests=7",
            "--api-key\x00[REDACTED]\x00requests=7",
        ),
        (
            "nul_argv_hyphen_val_safe_assignment_preserved",
            "--api-key\x00-sample\x00requests=7",
            "--api-key\x00[REDACTED]\x00requests=7",
        ),
    ):
      with self.subTest(nul_argv=label):
        out = sanitize.redact_text(raw)
        self.assertEqual(out, expected)
        idem = sanitize.SanitizeStats()
        self.assertEqual(sanitize.redact_text(out, stats=idem), out)
        self.assertEqual(idem.redactions, 0)

    # redact_diagnostic MUST preserve NUL-separated long CLI flags such as
    # --verbose while redacting preceding and subsequent secrets, and remain
    # strictly idempotent on a second pass.
    diag_flag_cases = (
        (
            "diag_cli_eq_then_nul_verbose",
            "--api-key=sample\x00--verbose",
            ("sample",),
            "--api-key=[REDACTED] --verbose",
        ),
        (
            "diag_cli_padded_then_nul_verbose",
            "--api-key\x00-abc123=\x00--verbose",
            ("abc123",),
            "--api-key [REDACTED] --verbose",
        ),
        (
            "diag_cli_eq_nul_verbose_nul_second_secret",
            "--api-key=sample\x00--verbose\x00--token=secret99",
            ("sample", "secret99"),
            "--api-key=[REDACTED] --verbose --token=[REDACTED]",
        ),
    )
    for label, raw, forbidden, expected in diag_flag_cases:
      with self.subTest(diag_flag=label):
        out = sanitize.redact_diagnostic(raw, max_chars=500)
        for secret in forbidden:
          self.assertNotIn(secret, out)
        self.assertEqual(out, expected)
        self.assertEqual(sanitize.redact_diagnostic(out, max_chars=500), out)

    # ANSI-colored or NUL-bearing prose quoting multi-word phrases after
    # "Basic" MUST NOT be partly redacted.
    basic_prose_cases = (
        'Basic "\x1b[32mgetting started\x1b[0m" guide',
        'Basic "getting\x1b[0m started" guide',
        'Basic "getting \x1b[32mstarted\x1b[0m" guide',
        'Basic "\x1b[1mgetting\x1b[0m started" guide',
        '\x1b[32mBasic "getting started" guide\x1b[0m',
        'Basic "getting started" guide\x00foo',
    )
    for prose in basic_prose_cases:
      with self.subTest(basic_prose=prose):
        st = sanitize.SanitizeStats()
        out = sanitize.redact_text(prose, stats=st)
        self.assertEqual(out, prose)
        self.assertEqual(st.redactions, 0)

  def test_cli_whitespace_after_eq_before_flag_and_quoted_nul_flag_tail(
      self,
  ) -> None:
    # Whitespace after "--flag=" before another "--next-flag" MUST NOT consume
    # the following flag, while "--flag=--secret" without whitespace still masks.
    cli_eq_cases = (
        ("space_before_verbose", "--api-key= --verbose", "--api-key= --verbose", 0),
        ("nbsp_before_verbose", "--api-key=\u00a0--verbose", "--api-key=\u00a0--verbose", 0),
        (
            "space_before_second_secret_flag",
            "--api-key= --token=secret99",
            "--api-key= --token=[REDACTED]",
            1,
        ),
        (
            "nbsp_before_second_secret_flag",
            "--api-key=\u00a0--token=secret99",
            "--api-key=\u00a0--token=[REDACTED]",
            1,
        ),
        ("glued_double_dash_secret", "--api-key=--my-secret", "--api-key=[REDACTED]", 1),
    )
    for label, raw, expected, expected_redactions in cli_eq_cases:
      with self.subTest(cli_eq=label):
        st = sanitize.SanitizeStats()
        out = sanitize.redact_text(raw, stats=st)
        self.assertEqual(out, expected)
        self.assertEqual(st.redactions, expected_redactions)
        idem = sanitize.SanitizeStats()
        self.assertEqual(sanitize.redact_text(out, stats=idem), out)
        self.assertEqual(idem.redactions, 0)

    # Quoted NUL-split secrets whose post-NUL segment begins with "--" MUST be
    # redacted completely in redact_diagnostic, while NUL-separated flags
    # outside quotes (including after prose apostrophes or closed quotes) stay
    # intact.
    quoted_nul_dash_cases = (
        ("env_dq_nul_dash", 'API_KEY="abc\x00--def"', ("abc", "--def"), "API_KEY=[REDACTED]"),
        ("cli_dq_nul_dash", '--api-key="abc\x00--def"', ("abc", "--def"), "--api-key=[REDACTED]"),
        ("bearer_dq_nul_dash", 'Bearer "abcdef\x00--ghij"', ("abcdef", "--ghij"), "Bearer [REDACTED]"),
        ("env_sq_nul_dash", "API_KEY='abc\x00--def'", ("abc", "--def"), "API_KEY=[REDACTED]"),
        ("env_dq_escaped_quote_nul_dash", 'API_KEY="a\\"b\x00--def"', ("a\\", "--def"), "API_KEY=[REDACTED]"),
        (
            "env_dq_nul_dash_then_nul_verbose",
            'API_KEY="abc\x00--def"\x00--verbose',
            ("abc", "--def"),
            "API_KEY=[REDACTED] --verbose",
        ),
        (
            "env_dq_even_bs_then_nul_verbose",
            'API_KEY="abc\\\\"\x00--verbose',
            ("abc",),
            "API_KEY=[REDACTED] --verbose",
        ),
        (
            "prose_apostrophe_then_cli_nul_verbose",
            "don't --api-key=sample\x00--verbose",
            ("sample",),
            "don't --api-key=[REDACTED] --verbose",
        ),
    )
    for label, raw, forbidden, expected in quoted_nul_dash_cases:
      with self.subTest(quoted_nul_dash=label):
        out = sanitize.redact_diagnostic(raw, max_chars=500)
        for secret in forbidden:
          self.assertNotIn(secret, out)
        self.assertNotIn("\x00", out)
        self.assertEqual(out, expected)
        self.assertEqual(sanitize.redact_diagnostic(out, max_chars=500), out)

    # Trailing Unicode horizontal whitespace in sensitive HTTP headers MUST
    # preserve Bearer/Basic prefixes and remain strictly idempotent on pass 2.
    header_pad_cases = (
        (
            "auth_bearer_trailing_nbsp",
            "Authorization:\u00a0Bearer\u00a0abcdef123\u00a0",
            ("abcdef123",),
            "Authorization:\u00a0Bearer\u00a0[REDACTED]\u00a0",
            1,
        ),
        (
            "x_api_key_trailing_emspace",
            "X-Api-Key:\u00a0secret_val\u2003",
            ("secret_val",),
            "X-Api-Key:\u00a0[REDACTED]\u2003",
            1,
        ),
        (
            "auth_bare_bearer_trailing_nbsp",
            "Authorization:\u00a0Bearer\u00a0",
            (),
            "Authorization:\u00a0Bearer\u00a0",
            0,
        ),
        (
            "x_api_key_only_unicode_ws",
            "X-Api-Key:\u00a0\u2003",
            (),
            "X-Api-Key:\u00a0\u2003",
            0,
        ),
    )
    for label, raw, forbidden, expected, expected_redactions in header_pad_cases:
      with self.subTest(header_pad=label):
        st = sanitize.SanitizeStats()
        out = sanitize.redact_text(raw, stats=st)
        for secret in forbidden:
          self.assertNotIn(secret, out)
        self.assertEqual(out, expected)
        self.assertEqual(st.redactions, expected_redactions)
        idem = sanitize.SanitizeStats()
        self.assertEqual(sanitize.redact_text(out, stats=idem), out)
        self.assertEqual(idem.redactions, 0)

  def test_redact_diagnostic_multiline_wrapped_cookie_and_authorization_continuations(
      self,
  ) -> None:
    """Multi-line wrapped Cookie/Authorization headers redact continuations cleanly."""
    wrapped_cases = (
        (
            "cookie_indented_continuation",
            "Cookie: theme=dark; lang=en;\n  sid=my_opaque_secret_12345\nstatus=401",
            ("dark", "en", "my_opaque_secret_12345"),
            "Cookie: theme=[REDACTED]; lang=[REDACTED]; sid=[REDACTED] status=401",
        ),
        (
            "cookie_72col_unindented_after_semicolon",
            "Cookie: theme=dark;\nsid=my_opaque_secret_12345\nstatus=401",
            ("dark", "my_opaque_secret_12345"),
            "Cookie: theme=[REDACTED]; sid=[REDACTED] status=401",
        ),
        (
            "cookie_three_line_continuation",
            "Cookie: theme=dark;\n  sid=secret_one;\n  csrf=secret_two\nstatus=401",
            ("dark", "secret_one", "secret_two"),
            "Cookie: theme=[REDACTED]; sid=[REDACTED]; csrf=[REDACTED] status=401",
        ),
        (
            "set_cookie_indented_safe_attrs_preserved",
            "Set-Cookie: sid=my_opaque_secret_12345;\n  Path=/; HttpOnly\nstatus=200",
            ("my_opaque_secret_12345",),
            "Set-Cookie: sid=[REDACTED]; Path=/; HttpOnly status=200",
        ),
        (
            "auth_digest_indented_continuation",
            'Authorization: Digest username="alice", realm="api",\n'
            '  response="my_opaque_secret_12345"\nstatus=401',
            ("alice", "my_opaque_secret_12345"),
            "Authorization: [REDACTED] status=401",
        ),
        (
            "auth_digest_unindented_after_comma",
            'Authorization: Digest username="alice",\n'
            'response="my_opaque_secret_12345"\nstatus=401',
            ("alice", "my_opaque_secret_12345"),
            "Authorization: [REDACTED] status=401",
        ),
        (
            "indented_sibling_headers_not_swallowed",
            "  Cookie: theme=dark\n  Content-Type: application/json\n  status=401",
            ("dark",),
            "Cookie: theme=[REDACTED] Content-Type: application/json status=401",
        ),
        (
            "blank_line_stops_continuation",
            "Cookie: theme=dark;\n\n  note=public_body",
            ("dark",),
            "Cookie: theme=[REDACTED]; note=public_body",
        ),
        (
            "quoted_curl_cookie_wrap_preserves_closer_and_url",
            "curl -H 'Cookie: theme=dark;\n  sid=my_secret_123' https://api.example.com/v1",
            ("dark", "my_secret_123"),
            "curl -H 'Cookie: theme=[REDACTED]; sid=[REDACTED]' https://api.example.com/v1",
        ),
        (
            "quoted_two_headers_same_continuation_line",
            "curl -H 'Cookie: theme=dark;\n  sid=my_secret_123' -H 'X-Api-Key: sec_two' https://api.example.com/v1",
            ("dark", "my_secret_123", "sec_two"),
            "curl -H 'Cookie: theme=[REDACTED]; sid=[REDACTED]' -H 'X-Api-Key: [REDACTED]' https://api.example.com/v1",
        ),
        (
            "dquoted_two_headers_same_continuation_line",
            'curl -H "Cookie: theme=dark;\n  sid=my_secret_123" -H "X-Api-Key: sec_two" https://api.example.com/v1',
            ("dark", "my_secret_123", "sec_two"),
            'curl -H "Cookie: theme=[REDACTED]; sid=[REDACTED]" -H "X-Api-Key: [REDACTED]" https://api.example.com/v1',
        ),
        (
            "quoted_cookie_closing_quote_at_eol_stops_before_next_indented_arg",
            "curl -H 'Cookie: theme=dark;\n  sid=my_secret_123'\n  --header 'X-Other: public'",
            ("dark", "my_secret_123"),
            "curl -H 'Cookie: theme=[REDACTED]; sid=[REDACTED]' --header 'X-Other: public'",
        ),
        (
            "json_string_auth_digest_wrap_preserves_sibling_field",
            '{"err": "Authorization: Digest username=\\"alice\\",\n  response=\\"my_secret_123\\"", "code": 401}',
            ("alice", "my_secret_123"),
            '{"err": "Authorization: [REDACTED]", "code": 401}',
        ),
        (
            "nested_escaped_json_auth_wrap_preserves_outer_closer",
            '{"outer": "{\\"err\\": \\"Authorization: Digest username=\\\\\\"alice\\\\\\",\n  response=\\\\\\"my_secret_123\\\\\\"\\", \\"code\\": 401}"}',
            ("alice", "my_secret_123"),
            '{"outer": "{\\"err\\": \\"Authorization: [REDACTED]\\", \\"code\\": 401}"}',
        ),
        (
            "quoted_empty_first_line_cookie_wrap_preserves_closer_and_status",
            "'Cookie:\n  theme=dark;\n  sid=my_secret_123' status=401",
            ("dark", "my_secret_123"),
            "'Cookie: theme=[REDACTED]; sid=[REDACTED]' status=401",
        ),
        (
            "quoted_newline_before_colon_preserves_closer_and_url",
            "curl -H 'Cookie\n: theme=dark' https://api.example.com/v1",
            ("dark",),
            "curl -H 'Cookie : theme=[REDACTED]' https://api.example.com/v1",
        ),
        (
            "indented_midline_cookie_preserves_same_indent_sibling_logs",
            "  [ERROR] request failed with Cookie: theme=dark\n"
            "  [INFO] retrying request_id=req-123\n"
            "  [INFO] final status=401\n",
            ("dark",),
            "[ERROR] request failed with Cookie: theme=[REDACTED] [INFO] retrying request_id=req-123 [INFO] final status=401",
        ),
        (
            "indented_quoted_curl_more_indented_continuation_folds",
            "  curl -H 'Cookie: theme=dark;\n    sid=my_secret_123' https://api.example.com/v1",
            ("dark", "my_secret_123"),
            "curl -H 'Cookie: theme=[REDACTED]; sid=[REDACTED]' https://api.example.com/v1",
        ),
        (
            "empty_header_lf_blank_line_preserves_status",
            "X-Api-Key:\n\nstatus=401\nnext=ok",
            (),
            "X-Api-Key: status=401 next=ok",
        ),
        (
            "empty_header_crlf_blank_line_preserves_status",
            "X-Api-Key:\r\n\r\nstatus=401\r\nnext=ok",
            (),
            "X-Api-Key: status=401 next=ok",
        ),
        (
            "empty_header_cr_blank_line_preserves_status",
            "X-Api-Key:\r\rstatus=401\rnext=ok",
            (),
            "X-Api-Key: status=401 next=ok",
        ),
        (
            "empty_header_ws_blank_line_preserves_status",
            "X-Api-Key:\n   \nstatus=401\nnext=ok",
            (),
            "X-Api-Key: status=401 next=ok",
        ),
        (
            "empty_header_single_newline_redacts_secret",
            "X-Api-Key:\n  secret123\nstatus=401",
            ("secret123",),
            "X-Api-Key: [REDACTED] status=401",
        ),
        (
            "empty_header_followed_by_next_http_header_preserves_next_header",
            "X-Api-Key:\nContent-Type: application/json\nstatus=401",
            (),
            "X-Api-Key: Content-Type: application/json status=401",
        ),
    )
    for label, raw, forbidden, expected in wrapped_cases:
      with self.subTest(wrapped_hdr=label):
        out = sanitize.redact_diagnostic(raw, max_chars=500)
        for secret in forbidden:
          self.assertNotIn(secret, out)
        self.assertEqual(out, expected)

    # redact_text also folds indented header continuations on the row path
    # while leaving subsequent non-continuation lines intact.
    rt_out = sanitize.redact_text(
        "Cookie: theme=dark;\n  note=public_line\nstatus=401"
    )
    self.assertNotIn("dark", rt_out)
    self.assertNotIn("public_line", rt_out)
    self.assertIn("note=[REDACTED]", rt_out)
    self.assertIn("status=401", rt_out)

    # End-to-end via state.append_error_log -> errors.log.
    with tempfile.TemporaryDirectory() as td:
      state.append_error_log(
          td,
          "Cookie: theme=dark; lang=en;\n  sid=my_opaque_secret_12345\nstatus=401",
      )
      logged = (Path(td) / "errors.log").read_text(encoding="utf-8")
      self.assertNotIn("my_opaque_secret_12345", logged)
      self.assertIn("sid=[REDACTED]", logged)
      self.assertIn("status=401", logged)

    # Strictly O(n) scaling on 50k wrapped Cookie continuation lines.
    big = "Cookie: a=1;\n" + ("  k=v;\n" * 50_000) + "  sid=tail_secret_999\nstatus=401"
    t0 = time.monotonic()
    big_out = sanitize.redact_diagnostic(big, max_chars=0)
    elapsed = time.monotonic() - t0
    self.assertLess(elapsed, 5.0, f"Wrapped continuation scan too slow: {elapsed:.3f}s")
    self.assertNotIn("tail_secret_999", big_out)
    self.assertTrue(big_out.endswith("sid=[REDACTED] status=401"))

  def test_mapping_dict_repr_json_digest_escaped_quotes_and_trailing_backslash(
      self,
  ) -> None:
    """Python dict repr of JSON Digest headers and trailing-backslash values redact cleanly."""
    # 1. Python dict repr containing JSON request preview with escaped quotes in Digest Auth.
    raw_repr = repr({
        "body": json.dumps({
            "headers": {
                "Authorization": 'Digest username="alice", response="secret_digest_999"',
                "X-Request-Id": "req-1",
            }
        })
    })
    out_repr = sanitize.redact_text(raw_repr)
    self.assertNotIn("secret_digest_999", out_repr)
    self.assertNotIn("alice", out_repr)
    parsed_repr = ast.literal_eval(out_repr)
    parsed_inner = json.loads(parsed_repr["body"])
    self.assertEqual(parsed_inner["headers"]["Authorization"], "[REDACTED]")
    self.assertEqual(parsed_inner["headers"]["X-Request-Id"], "req-1")
    self.assertEqual(sanitize.redact_text(out_repr), out_repr)

    # 2. List-valued Digest header inside Python dict repr of JSON.
    raw_list_repr = repr({
        "body": json.dumps({
            "headers": {
                "Authorization": ['Digest username="alice", response="secret_digest_999"'],
                "X-Request-Id": "req-2",
            }
        })
    })
    out_list_repr = sanitize.redact_text(raw_list_repr)
    self.assertNotIn("secret_digest_999", out_list_repr)
    parsed_list_inner = json.loads(ast.literal_eval(out_list_repr)["body"])
    self.assertEqual(parsed_list_inner["headers"]["Authorization"], ["[REDACTED]"])
    self.assertEqual(parsed_list_inner["headers"]["X-Request-Id"], "req-2")

    # 3. Double-quoted JSON-in-JSON Digest Authorization.
    raw_json_in_json = json.dumps({
        "body": json.dumps({
            "headers": {
                "Authorization": 'Digest username="alice", response="secret_digest_999"',
                "X-Request-Id": "req-3",
            }
        })
    })
    out_jij = sanitize.redact_text(raw_json_in_json)
    self.assertNotIn("secret_digest_999", out_jij)
    parsed_jij = json.loads(json.loads(out_jij)["body"])
    self.assertEqual(parsed_jij["headers"]["Authorization"], "[REDACTED]")
    self.assertEqual(parsed_jij["headers"]["X-Request-Id"], "req-3")

    # 4. Double-quoted JSON containing Python dict repr with escaped single quotes.
    raw_py_in_json = json.dumps({
        "body": repr({
            "Authorization": "OAuth realm='api', token='secret_digest_999'",
            "X-Request-Id": "req-4",
        })
    })
    out_pij = sanitize.redact_text(raw_py_in_json)
    self.assertNotIn("secret_digest_999", out_pij)
    parsed_pij = ast.literal_eval(json.loads(out_pij)["body"])
    self.assertEqual(parsed_pij["Authorization"], "[REDACTED]")
    self.assertEqual(parsed_pij["X-Request-Id"], "req-4")

    # 5. Ordinary escaped-backslash-at-end values close cleanly without eating siblings.
    for label, raw_bs, expected_bs in (
        (
            "plain_json_trailing_bs",
            '{"X-Api-Key": "secret\\\\", "status": 401}',
            '{"X-Api-Key": "[REDACTED]", "status": 401}',
        ),
        (
            "shell_single_quoted_json_trailing_bs",
            'curl -d \'{"X-Api-Key": "secret\\\\", "status": 401}\'',
            'curl -d \'{"X-Api-Key": "[REDACTED]", "status": 401}\'',
        ),
        (
            "raw_python_str_json_trailing_bs",
            'r\'{"X-Api-Key": "secret\\\\", "status": 401}\'',
            'r\'{"X-Api-Key": "[REDACTED]", "status": 401}\'',
        ),
        (
            "repr_json_trailing_bs_4bs",
            repr({"body": json.dumps({"X-Api-Key": "secret\\", "status": 401})}),
            "{'body': '{\"X-Api-Key\": \"[REDACTED]\", \"status\": 401}'}",
        ),
    ):
      with self.subTest(trailing_bs=label):
        out_bs = sanitize.redact_text(raw_bs)
        self.assertNotIn("secret", out_bs)
        self.assertEqual(out_bs, expected_bs)

    # 6. Clipped dict-repr Digest preview stops before sibling dict fields.
    clipped_repr = (
        '{\'body\': \'{"headers": {"Authorization": '
        '"Digest username=\\\\"alice\\\\", response=\\\\"secret_digest_999...\', '
        "'status': 401}"
    )
    out_clip = sanitize.redact_text(clipped_repr)
    self.assertNotIn("secret_digest_999", out_clip)
    self.assertNotIn("alice", out_clip)
    self.assertIn("'status': 401}", out_clip)

  def test_wrapped_auth_scheme_json_set_cookie_and_sibling_line_guards(
      self,
  ) -> None:
    """Covers wrapped auth schemes, JSON-escaped Set-Cookie quotes, and sibling guards."""
    tok40 = "A" * 40
    wrapped_msg = textwrap.fill(
        "Request failed while sending Authorization: Token " + tok40, width=79
    )
    self.assertIn("\n" + tok40, wrapped_msg)

    # 1. Wrapped Authorization / Proxy-Authorization scheme + lone credential on line 2.
    diag_cases = (
        (
            "textwrap_token_40",
            wrapped_msg,
            (tok40,),
            "Request failed while sending Authorization: [REDACTED]",
        ),
        (
            "token_with_trailing_status",
            f"Authorization: Token\n{tok40} status=401",
            (tok40,),
            "Authorization: [REDACTED] status=401",
        ),
        (
            "bearer_with_trailing_status",
            f"Authorization: Bearer\n{tok40} status=401",
            (tok40,),
            "Authorization: Bearer [REDACTED] status=401",
        ),
        (
            "basic_padded_b64_with_trailing_status",
            "Authorization: Basic\ndXNlcjpwYXNz== status=401",
            ("dXNlcjpwYXNz",),
            "Authorization: Basic [REDACTED] status=401",
        ),
        (
            "basic_single_eq_before_closer",
            "curl -H 'Authorization: Basic\ndXNlcjpwYXNz=' status=401",
            ("dXNlcjpwYXNz",),
            "curl -H 'Authorization: Basic [REDACTED]' status=401",
        ),
        (
            "basic_single_eq_before_comma",
            textwrap.fill(
                "Request failed sending Authorization: Basic dXNlcjpwYXNzMTIzNDU2Nzg5MDEyMzQ1=, status=401",
                width=45,
            ),
            ("dXNlcjpwYXNzMTIzNDU2Nzg5MDEyMzQ1",),
            "Request failed sending Authorization: Basic [REDACTED], status=401",
        ),
        (
            "basic_single_eq_before_paren",
            textwrap.fill(
                "Request failed (Authorization: Basic dXNlcjpwYXNzMTIzNDU2Nzg5MDEyMzQ1=)",
                width=45,
            ),
            ("dXNlcjpwYXNzMTIzNDU2Nzg5MDEyMzQ1",),
            "Request failed (Authorization: Basic [REDACTED])",
        ),
        (
            "basic_single_eq_before_semicolon",
            "Authorization: Basic\ndXNlcjpwYXNz=; status=401",
            ("dXNlcjpwYXNz",),
            "Authorization: Basic [REDACTED]; status=401",
        ),
        (
            "basic_single_eq_before_period",
            "Authorization: Basic\ndXNlcjpwYXNz=. status=401",
            ("dXNlcjpwYXNz",),
            "Authorization: Basic [REDACTED]. status=401",
        ),
        (
            "basic_single_eq_before_dot_quote",
            'msg="Authorization: Basic\ndXNlcjpwYXNzMTIzNA=."',
            ("dXNlcjpwYXNzMTIzNA",),
            'msg="Authorization: Basic [REDACTED]."',
        ),
        (
            "basic_single_eq_before_quote",
            'msg="Authorization: Basic\ndXNlcjpwYXNzMTIzNA="',
            ("dXNlcjpwYXNzMTIzNA",),
            'msg="Authorization: Basic [REDACTED]"',
        ),
        (
            "basic_single_eq_before_stray_quote",
            'Authorization: Basic\ndXNlcjpwYXNzMTIzNA=" status=401',
            ("dXNlcjpwYXNzMTIzNA",),
            'Authorization: Basic [REDACTED]" status=401',
        ),
        (
            "basic_single_eq_before_dot_paren",
            "(Authorization: Basic\ndXNlcjpwYXNzMTIzNA=.)",
            ("dXNlcjpwYXNzMTIzNA",),
            "(Authorization: Basic [REDACTED].)",
        ),
        (
            "basic_single_eq_before_ellipsis",
            "Authorization: Basic\ndXNlcjpwYXNzMTIzNA=... status=401",
            ("dXNlcjpwYXNzMTIzNA",),
            "Authorization: Basic [REDACTED] status=401",
        ),
        (
            "basic_single_eq_before_bang",
            "Authorization: Basic\ndXNlcjpwYXNzMTIzNA=! status=401",
            ("dXNlcjpwYXNzMTIzNA",),
            "Authorization: Basic [REDACTED]! status=401",
        ),
        (
            "basic_single_eq_before_qmark",
            "Authorization: Basic\ndXNlcjpwYXNzMTIzNA=? status=401",
            ("dXNlcjpwYXNzMTIzNA",),
            "Authorization: Basic [REDACTED]? status=401",
        ),
        (
            "basic_single_eq_before_colon",
            "Authorization: Basic\ndXNlcjpwYXNzMTIzNA=: status=401",
            ("dXNlcjpwYXNzMTIzNA",),
            "Authorization: Basic [REDACTED]: status=401",
        ),
        (
            "basic_single_eq_before_double_bs_quote",
            'Authorization: Basic\ndXNlcjpwYXNzMTIzNA=\\\\" status=401',
            ("dXNlcjpwYXNzMTIzNA",),
            'Authorization: Basic [REDACTED]\\\\" status=401',
        ),
        (
            "basic_single_eq_before_triple_bs_quote",
            'Authorization: Basic\ndXNlcjpwYXNzMTIzNA=\\\\\\" status=401',
            ("dXNlcjpwYXNzMTIzNA",),
            'Authorization: Basic [REDACTED]\\\\\\" status=401',
        ),
        (
            "token_single_eq_before_esc_dquote",
            '"Authorization: Token\nabcdefghij=\\" status=401"',
            ("abcdefghij",),
            '"Authorization: [REDACTED]\\" status=401"',
        ),
        (
            "token_single_eq_before_esc_squote",
            "'Authorization: Token\nabcdefghij=\\' status=401'",
            ("abcdefghij",),
            "'Authorization: [REDACTED]\\' status=401'",
        ),
        (
            "bearer_single_eq_before_esc_dquote",
            '"Authorization: Bearer\nabcdefghij=\\" status=401"',
            ("abcdefghij",),
            '"Authorization: Bearer [REDACTED]\\" status=401"',
        ),
        (
            "token_single_eq_before_angle_bracket",
            "<Authorization: Token\nabcdefghij=> status=401",
            ("abcdefghij",),
            "<Authorization: [REDACTED]> status=401",
        ),
        (
            "bearer_single_eq_before_angle_bracket",
            "<Authorization: Bearer\n  abcdefghij=> status=401",
            ("abcdefghij",),
            "<Authorization: Bearer [REDACTED]> status=401",
        ),
        (
            "proxy_auth_token_wrap",
            f"Proxy-Authorization: Token\n{tok40} status=407",
            (tok40,),
            "Proxy-Authorization: [REDACTED] status=407",
        ),
        (
            "quoted_lone_cred_on_line2",
            f'Authorization: Token\n"{tok40}" status=401',
            (tok40,),
            "Authorization: [REDACTED] status=401",
        ),
        (
            "digest_wrapped_after_scheme",
            'Authorization: Digest\nusername="alice", response="sec_digest_77"\nstatus=401',
            ("alice", "sec_digest_77"),
            "Authorization: [REDACTED] status=401",
        ),
        (
            "digest_wrapped_no_comma_multiline_params",
            'Authorization: Digest\n  username="alice"\n  response="secret_digest_99"\nstatus=401',
            ("alice", "secret_digest_99"),
            "Authorization: [REDACTED] status=401",
        ),
        (
            "digest_wrapped_trailing_comma_before_status_preserved",
            'Authorization: Digest\n  username="alice",\n  status=401',
            ("alice",),
            "Authorization: [REDACTED] status=401",
        ),
        (
            "digest_wrapped_domain_and_response_preserves_indented_status",
            'Authorization: Digest\n  domain="/secret_admin",\n  response="secret_digest_resp"\n  status=401',
            ("/secret_admin", "secret_digest_resp"),
            "Authorization: [REDACTED] status=401",
        ),
        (
            "digest_wrapped_domain_no_comma_preserves_indented_status",
            'Authorization: Digest\n  domain="/secret_admin"\n  response="secret_digest_resp"\n  status=401',
            ("/secret_admin", "secret_digest_resp"),
            "Authorization: [REDACTED] status=401",
        ),
        (
            "sigv4_wrapped_after_scheme",
            "Authorization: AWS4-HMAC-SHA256\n"
            "Credential=DEMO_KEY_01/20261206/us-east-1/s3/aws4_request, "
            "SignedHeaders=host, Signature=sig_secret_999\nstatus=403",
            ("DEMO_KEY_01", "sig_secret_999"),
            "Authorization: [REDACTED] status=403",
        ),
        (
            "sigv4_wrapped_no_comma_multiline_params",
            "Authorization: AWS4-HMAC-SHA256\n"
            "  Credential=DEMO_KEY_02/20261206/us-east-1/s3/aws4_request\n"
            "  Signature=deadbeef12345678\nstatus=403",
            ("DEMO_KEY_02", "deadbeef12345678"),
            "Authorization: [REDACTED] status=403",
        ),
        (
            "oauth_wrapped_no_comma_multiline_params",
            'Authorization: OAuth\n  oauth_consumer_key="ck_123"\n  oauth_signature="sig_secret_99"\nstatus=401',
            ("ck_123", "sig_secret_99"),
            "Authorization: [REDACTED] status=401",
        ),
        (
            "oauth_wrapped_verifier_and_token_preserves_indented_status",
            'Authorization: OAuth\n  oauth_verifier="secret_ver_99",\n  oauth_token="secret_otok_88"\n  status=401',
            ("secret_ver_99", "secret_otok_88"),
            "Authorization: [REDACTED] status=401",
        ),
        (
            "mac_wrapped_params_preserves_indented_status",
            'Authorization: MAC\n  id="secret_mac_id", ts="123", mac="secret_mac_val"\n  status=401',
            ("secret_mac_id", "secret_mac_val"),
            "Authorization: [REDACTED] status=401",
        ),
        (
            "vapid_wrapped_params_preserves_indented_status",
            'Authorization: vapid\n  t="secret_vapid_jwt", k="secret_vapid_pub"\n  status=401',
            ("secret_vapid_jwt", "secret_vapid_pub"),
            "Authorization: [REDACTED] status=401",
        ),
        (
            "custom_param_scheme_comma_kv_preserves_indented_status",
            'Authorization: CustomScheme\n  client="secret_c1", sig="secret_s99"\n  status=401',
            ("secret_c1", "secret_s99"),
            "Authorization: [REDACTED] status=401",
        ),
        (
            "unindented_custom_param_scheme_comma_kv_redacts",
            'Authorization: CustomScheme\nfoo="sec_c5", bar="sec_c6"\nstatus=401',
            ("sec_c5", "sec_c6"),
            "Authorization: [REDACTED] status=401",
        ),
        (
            "token_followed_by_quoted_kv_err_preserved",
            'Authorization: Token\nerr="bad"',
            (),
            'Authorization: [REDACTED] err="bad"',
        ),
        (
            "token_followed_by_quoted_kv_trailing_bs_preserved",
            'Authorization: Token\nerr="bad\\\\"',
            (),
            'Authorization: [REDACTED] err="bad\\\\"',
        ),
        (
            "token_followed_by_json_empty_quoted_err_preserved",
            '{"err": "Authorization: Token\nerr=\\"\\""}',
            (),
            '{"err": "Authorization: [REDACTED] err=\\"\\""}',
        ),
        (
            "token_followed_by_empty_quoted_err_preserved",
            'Authorization: Token\nerr=""',
            (),
            'Authorization: [REDACTED] err=""',
        ),
        (
            "token_followed_by_empty_squoted_msg_preserved",
            "Authorization: Token\nmsg=''",
            (),
            "Authorization: [REDACTED] msg=''",
        ),
        (
            "token_followed_by_decimal_kv_preserved",
            "Authorization: Token\nratio=.5",
            (),
            "Authorization: [REDACTED] ratio=.5",
        ),
        (
            "token_indented_comma_diag_kv_preserved",
            'Authorization: Token\n  status=401, err="bad"',
            (),
            'Authorization: [REDACTED] status=401, err="bad"',
        ),
        (
            "basic_indented_diag_err_preserved",
            'Authorization: Basic\n  err="bad"',
            (),
            'Authorization: [REDACTED] err="bad"',
        ),
        (
            "token_followed_by_log_prefix_preserved",
            "Authorization: Token\n[INFO] retrying",
            (),
            "Authorization: [REDACTED] [INFO] retrying",
        ),
        (
            "token_followed_by_blank_line_preserves_status",
            "Authorization: Token\n\nstatus=401",
            (),
            "Authorization: [REDACTED] status=401",
        ),
        (
            "token_followed_by_kv_preserves_status",
            "Authorization: Token\nstatus=401",
            (),
            "Authorization: [REDACTED] status=401",
        ),
        (
            "bearer_followed_by_kv_preserves_status",
            "Authorization: Bearer\nstatus=401",
            (),
            "Authorization: [REDACTED] status=401",
        ),
        (
            "token_followed_by_compact_header_preserved",
            "Authorization: Token\nContent-Type:application/json",
            (),
            "Authorization: [REDACTED] Content-Type:application/json",
        ),
        # 2. Same-indent log prefix after cookie ending in ';' stays intact.
        (
            "cookie_semi_followed_by_info_log",
            "  [ERROR] Cookie: theme=dark;\n  [INFO] retrying status=401",
            ("dark",),
            "[ERROR] Cookie: theme=[REDACTED]; [INFO] retrying status=401",
        ),
        (
            "cookie_semi_followed_by_warn_log",
            "  [ERROR] Cookie: theme=dark;\n  [WARN] backoff=2s",
            ("dark",),
            "[ERROR] Cookie: theme=[REDACTED]; [WARN] backoff=2s",
        ),
        (
            "cookie_semi_followed_by_iso_ts",
            "  [ERROR] Cookie: theme=dark;\n  [2026-12-06T14:36:44.123456Z] retrying status=401",
            ("dark",),
            "[ERROR] Cookie: theme=[REDACTED]; [2026-12-06T14:36:44.123456Z] retrying status=401",
        ),
        # 3. Compact HTTP headers stop empty sensitive headers, while indented user:pass redacts.
        (
            "empty_hdr_compact_content_type",
            "X-Api-Key:\nContent-Type:application/json",
            (),
            "X-Api-Key: Content-Type:application/json",
        ),
        (
            "empty_hdr_compact_accept",
            "X-Api-Key:\nAccept:*/*",
            (),
            "X-Api-Key: Accept:*/*",
        ),
        (
            "indented_empty_hdr_compact_host",
            "  X-Api-Key:\n  Host:example.com",
            (),
            "X-Api-Key: Host:example.com",
        ),
        (
            "empty_hdr_compact_user_agent",
            "X-Api-Key:\nUser-Agent:curl/8.0",
            (),
            "X-Api-Key: User-Agent:curl/8.0",
        ),
        (
            "empty_hdr_indented_user_pass_still_redacts",
            "X-Api-Key:\n  user:pass123",
            ("user:pass123",),
            "X-Api-Key: [REDACTED]",
        ),
        (
            "indented_empty_hdr_more_indented_user_pass_redacts",
            "  X-Api-Key:\n    user:pass123",
            ("user:pass123",),
            "X-Api-Key: [REDACTED]",
        ),
        # 4. Complete Authorization / Proxy-Authorization does not indent-fold key=val diagnostics.
        (
            "complete_bearer_preserves_indented_kv",
            "Authorization: Bearer my_secret_token_123456\n  status=401 request_id=req-99",
            ("my_secret_token_123456",),
            "Authorization: Bearer [REDACTED] status=401 request_id=req-99",
        ),
        (
            "complete_proxy_basic_b64_preserves_indented_kv",
            "Proxy-Authorization: Basic dXNlcjpwYXNz==\n  status=407 request_id=req-99",
            ("dXNlcjpwYXNz",),
            "Proxy-Authorization: Basic [REDACTED] status=407 request_id=req-99",
        ),
        (
            "complete_token_preserves_indented_kv",
            "Authorization: Token my_secret_token_123456\n  status=401 request_id=req-99",
            ("my_secret_token_123456",),
            "Authorization: [REDACTED] status=401 request_id=req-99",
        ),
        (
            "complete_bearer_still_folds_indented_bare_token_chunk",
            "Authorization: Bearer eyJhbGciOi\n  eyJzdWIiOiSecretPart2\nstatus=401",
            ("eyJhbGciOi", "eyJzdWIiOiSecretPart2"),
            "Authorization: [REDACTED] status=401",
        ),
        (
            "digest_semicolon_continuation_still_folds",
            'Authorization: Digest username="alice";\n  response="secret_digest_88"\nstatus=401',
            ("alice", "secret_digest_88"),
            "Authorization: [REDACTED] status=401",
        ),
        (
            "bearer_wrapped_opaque_token_containing_equals",
            "Authorization: Bearer\nv1=secret_payload_1234567890",
            ("secret_payload_1234567890",),
            "Authorization: Bearer [REDACTED]",
        ),
        (
            "shared_access_signature_ampersand_delimited",
            "Authorization: SharedAccessSignature\n"
            "sr=https%3A%2F%2Fmyns.servicebus.windows.net&sig=SUPERSECRET123&se=1700000000&skn=RootKey",
            ("SUPERSECRET123", "RootKey"),
            "Authorization: [REDACTED]",
        ),
        (
            "custom_scheme_single_parameter_preserves_status",
            'Authorization: CustomScheme\nsig="deadbeef1234567890"\nstatus=401',
            ("deadbeef1234567890",),
            "Authorization: [REDACTED] status=401",
        ),
        (
            "token_scheme_parameterized_token_and_nonce",
            'Authorization: Token\ntoken="secret_tok_123", nonce="secret_nonce_456"',
            ("secret_tok_123", "secret_nonce_456"),
            "Authorization: [REDACTED]",
        ),
        (
            "sapisidhash_multi_token_line_redacts_all",
            "Authorization: SAPISIDHASH\n1700000000_secret_hash1 SAPISID1PHASH 1700000000_secret_hash2",
            ("1700000000_secret_hash1", "SAPISID1PHASH", "1700000000_secret_hash2"),
            "Authorization: [REDACTED]",
        ),
        (
            "sapisidhash_multi_token_stops_at_status",
            "Authorization: SAPISIDHASH\n1700000000_secret_hash1 SAPISID1PHASH 1700000000_secret_hash2 status=401",
            ("1700000000_secret_hash1", "SAPISID1PHASH", "1700000000_secret_hash2"),
            "Authorization: [REDACTED] status=401",
        ),
        (
            "compact_server_secret_on_wrapped_token_redacts",
            "Authorization: Token\nserver:my_super_secret_key_123",
            ("my_super_secret_key_123",),
            "Authorization: [REDACTED]",
        ),
        (
            "compact_user_prod_secret_on_empty_api_key_redacts",
            "X-Api-Key:\nuser-prod:my_super_secret_key_123",
            ("my_super_secret_key_123",),
            "X-Api-Key: [REDACTED]",
        ),
        (
            "compact_host_secret_value_redacts",
            "X-Api-Key:\nHost:my_super_secret_key_123",
            ("my_super_secret_key_123",),
            "X-Api-Key: [REDACTED]",
        ),
        (
            "stray_quote_after_b64_before_quoted_status_preserved",
            'Authorization: Basic\ndXNlcjpwYXNzMTIzNA=" status="401"',
            ("dXNlcjpwYXNzMTIzNA",),
            'Authorization: Basic [REDACTED]" status="401"',
        ),
        (
            "aws_sigv4_multiline_eol_comma_folds_all_lines",
            "Authorization: AWS4-HMAC-SHA256\n"
            "Credential=DEMO_KEY_01/20260101/us-east-1/s3/aws4_request,\n"
            "SignedHeaders=host,\n"
            "Signature=deadbeef1234567890abcdef",
            ("DEMO_KEY_01", "SignedHeaders", "deadbeef1234567890abcdef"),
            "Authorization: [REDACTED]",
        ),
        (
            "vapid_multiline_eol_comma_folds_all_lines",
            "Authorization: vapid\n"
            "t=eyJhbGciOiJFUzI1NiJ9.payload.sig,\n"
            "k=public_key_secret_12345",
            ("payload.sig", "public_key_secret_12345"),
            "Authorization: [REDACTED]",
        ),
        (
            "digest_qop_multiline_eol_comma_folds_line3",
            'Authorization: Digest\nusername="alice", qop=auth,\nresponse="secret_digest_88"',
            ("alice", "qop=auth", "secret_digest_88"),
            "Authorization: [REDACTED]",
        ),
        (
            "standalone_quoted_multiline_eol_comma_folds_line3",
            'Authorization: CustomScheme\n"secret_part_1",\n"secret_part_2"',
            ("secret_part_1", "secret_part_2"),
            "Authorization: [REDACTED]",
        ),
        (
            "inline_semicolon_custom_auth_params_redact",
            "Authorization: CustomScheme\nid=user1; sig=SUPERSECRET123",
            ("user1", "SUPERSECRET123"),
            "Authorization: [REDACTED]",
        ),
        (
            "inline_semicolon_sas_auth_params_redact",
            "Authorization: SharedAccessSignature\nsr=https://myns; sig=SUPERSECRET123",
            ("myns", "SUPERSECRET123"),
            "Authorization: [REDACTED]",
        ),
        (
            "inline_semicolon_sapisidhash_multi_token_redact",
            "Authorization: SAPISIDHASH\n1700000000_hash1; SAPISID1PHASH 1700000000_hash2",
            ("1700000000_hash1", "SAPISID1PHASH", "1700000000_hash2"),
            "Authorization: [REDACTED]",
        ),
        (
            "quoted_auth_param_leading_space_preserves_status",
            'Authorization: CustomScheme\ntoken=" secret_with_space" status=401',
            ("secret_with_space",),
            "Authorization: [REDACTED] status=401",
        ),
        (
            "quoted_auth_param_leading_space_stop_token_redacts_secret",
            'Authorization: CustomScheme\ntoken=" status=401 secret_val" status=500',
            ("secret_val",),
            "Authorization: [REDACTED] status=500",
        ),
        (
            "quoted_auth_param_leading_colon_balanced_preserves_status",
            'Authorization: CustomScheme\ntoken=":secret_val" status=401',
            ("secret_val",),
            "Authorization: [REDACTED] status=401",
        ),
    )
    for label, raw, forbidden, expected in diag_cases:
      with self.subTest(diag_case=label):
        out = sanitize.redact_diagnostic(raw, max_chars=500)
        for secret in forbidden:
          self.assertNotIn(secret, out)
        self.assertEqual(out, expected)

    # Wrapped JSON-encoded Basic / Proxy-Authorization Base64 credentials
    # (single '=' and double '==', with escaped quotes) must redact cleanly
    # while keeping valid JSON escapes intact.
    for jlabel, raw_json_obj, width, expected_err in (
        (
            "json_wrapped_single_eq",
            {"err": 'Authorization: Basic dXNlcjpwYXNzMTIzNA="'},
            35,
            'Authorization: Basic [REDACTED]"',
        ),
        (
            "json_wrapped_double_eq",
            {"err": 'Authorization: Basic dXNlcjpwYXNzMTIz=="'},
            35,
            'Authorization: Basic [REDACTED]"',
        ),
        (
            "json_wrapped_single_eq_dot",
            {"err": 'Authorization: Basic dXNlcjpwYXNzMTIzNA=". '},
            35,
            'Authorization: Basic [REDACTED]".',
        ),
        (
            "json_wrapped_proxy_single_eq",
            {"err": 'Proxy-Authorization: Basic dXNlcjpwYXNzMTIzNA="'},
            40,
            'Proxy-Authorization: Basic [REDACTED]"',
        ),
        (
            "json_wrapped_basic_trailing_bs_bs",
            {"err": "Authorization: Basic dXNlcjpwYXNz=\\"},
            35,
            "Authorization: Basic [REDACTED]\\",
        ),
    ):
      with self.subTest(wrapped_json=jlabel):
        wrapped_j = textwrap.fill(json.dumps(raw_json_obj), width=width)
        self.assertIn("\ndXNlcjpwYXNz", wrapped_j)
        out_j = sanitize.redact_diagnostic(wrapped_j, max_chars=500)
        self.assertNotIn("dXNlcjpwYXNz", out_j)
        parsed_j = json.loads(out_j)
        self.assertEqual(parsed_j["err"].strip(), expected_err)

    # JSON-encoded escaped quoted tokens on wrapped Authorization lines must
    # redact completely (including spaces and nested escaped quotes) while
    # preserving trailing diagnostics and valid JSON.
    for jlabel, raw_json_str, forbidden_j, expected_err in (
        (
            "json_esc_quoted_token_with_spaces",
            '{"err": "Authorization: Token\n\\"secret with space\\" status=401"}',
            ("secret", "with", "space"),
            "Authorization: [REDACTED] status=401",
        ),
        (
            "json_esc_quoted_single_word_balanced",
            '{"err": "Authorization: Token\n\\"secretword\\" status=401"}',
            ("secretword",),
            "Authorization: [REDACTED] status=401",
        ),
        (
            "json_esc_quoted_nested_escaped_quote",
            '{"err": "Authorization: Token\n\\"secret \\\\\\"inner\\\\\\" tok\\" status=401"}',
            ("secret", "inner", "tok"),
            "Authorization: [REDACTED] status=401",
        ),
        (
            "json_esc_quoted_param_leading_space",
            '{"err": "Authorization: CustomScheme\ntoken=\\" secret\\" status=401"}',
            ("secret",),
            "Authorization: [REDACTED] status=401",
        ),
    ):
      with self.subTest(wrapped_json_esc=jlabel):
        out_j = sanitize.redact_diagnostic(raw_json_str, max_chars=500)
        for sec in forbidden_j:
          self.assertNotIn(sec, out_j)
        parsed_j = json.loads(out_j)
        self.assertEqual(parsed_j["err"], expected_err)

    # 3x-JSON escaped quoted tokens (open_bs == 7, step_bs == 16) redact
    # cleanly while preserving trailing status fields and 3-level valid JSON.
    for j3_label, inner_err, expected_err in (
        (
            "json3x_standalone_leading_space",
            'Authorization: CustomScheme\n" secret_3x" status=401',
            "Authorization: [REDACTED] status=401",
        ),
        (
            "json3x_standalone_embedded_status",
            'Authorization: CustomScheme\n"a status=401 secret_3x" status=500',
            "Authorization: [REDACTED] status=500",
        ),
        (
            "json3x_kv_embedded_status",
            'Authorization: CustomScheme\ntoken="a status=401 secret_3x" status=500',
            "Authorization: [REDACTED] status=500",
        ),
        (
            "json3x_kv_inner_15bs_escaped_quote",
            'Authorization: CustomScheme\ntoken="a \\"inner\\" secret_3x" status=500',
            "Authorization: [REDACTED] status=500",
        ),
    ):
      with self.subTest(wrapped_json_3x=j3_label):
        raw_3x = json.dumps(
            {"a": json.dumps({"b": json.dumps({"err": inner_err})})}
        ).replace("CustomScheme\\\\\\\\n", "CustomScheme\n", 1)
        self.assertIn("CustomScheme\n", raw_3x)
        out_3x = sanitize.redact_diagnostic(raw_3x, max_chars=500)
        self.assertNotIn("secret_3x", out_3x)
        parsed_3x = json.loads(json.loads(json.loads(out_3x)["a"])["b"])
        self.assertEqual(parsed_3x["err"], expected_err)

    # End-to-end errors.log verification via state.append_error_log.
    wrapped_basic = textwrap.fill(
        "Proxy failed sending Proxy-Authorization: Basic dXNlcjpwYXNzMTIzNDU2Nzg5MDEyMzQ1Njc4OTAx==",
        width=60,
    )
    self.assertIn("\ndXNlcjpwYXNz", wrapped_basic)
    with tempfile.TemporaryDirectory() as td:
      state.append_error_log(td, wrapped_msg)
      state.append_error_log(td, wrapped_basic)
      logged = (Path(td) / "errors.log").read_text(encoding="utf-8")
      self.assertNotIn(tok40, logged)
      self.assertNotIn("dXNlcjpwYXNz", logged)
      self.assertIn("Request failed while sending Authorization: [REDACTED]", logged)
      self.assertIn("Proxy-Authorization: Basic [REDACTED]", logged)

    # 5. JSON-encoded Set-Cookie escaped quotes match plain Set-Cookie redaction.
    sc_plain = 'Set-Cookie: tz="America/Los_Angeles"; Path=/, sid=secret_sid_val; HttpOnly'
    self.assertEqual(
        sanitize.redact_text(sc_plain),
        "Set-Cookie: tz=[REDACTED]; Path=/, sid=[REDACTED]; HttpOnly",
    )
    sc_cases = (
        (
            "json_mapping_set_cookie",
            json.dumps({
                "Set-Cookie": 'tz="America/Los_Angeles"; Path=/, sid=secret_sid_val; HttpOnly'
            }),
            '{"Set-Cookie": "tz=[REDACTED]; Path=/, sid=[REDACTED]; HttpOnly"}',
        ),
        (
            "json_header_string_set_cookie",
            json.dumps(sc_plain),
            '"Set-Cookie: tz=[REDACTED]; Path=/, sid=[REDACTED]; HttpOnly"',
        ),
        (
            "json_mapping_comma_and_escaped_inner_quote",
            json.dumps({
                "Set-Cookie": 'tz="a,b\\"c"; Path=/, sid=secret_sid_val; HttpOnly'
            }),
            '{"Set-Cookie": "tz=[REDACTED]; Path=/, sid=[REDACTED]; HttpOnly"}',
        ),
        (
            "json_mapping_trailing_backslash_cookie",
            json.dumps({
                "Set-Cookie": 'tz="a\\\\"; Path=/, sid=secret_sid_val; HttpOnly'
            }),
            '{"Set-Cookie": "tz=[REDACTED]; Path=/, sid=[REDACTED]; HttpOnly"}',
        ),
        (
            "repr_of_json_set_cookie",
            repr({
                "body": json.dumps({
                    "Set-Cookie": 'tz="America/Los_Angeles"; Path=/, sid=secret_sid_val; HttpOnly'
                })
            }),
            "{'body': '{\"Set-Cookie\": \"tz=[REDACTED]; Path=/, sid=[REDACTED]; HttpOnly\"}'}",
        ),
        (
            "json_in_json_set_cookie",
            json.dumps({
                "body": json.dumps({
                    "Set-Cookie": 'tz="America/Los_Angeles"; Path=/, sid=secret_sid_val; HttpOnly'
                })
            }),
            '{"body": "{\\"Set-Cookie\\": \\"tz=[REDACTED]; Path=/, sid=[REDACTED]; HttpOnly\\"}"}',
        ),
    )
    for label, raw_sc, expected_sc in sc_cases:
      with self.subTest(set_cookie_case=label):
        out_rt = sanitize.redact_text(raw_sc)
        self.assertNotIn("secret_sid_val", out_rt)
        self.assertNotIn("Los_Angeles", out_rt)
        self.assertEqual(out_rt, expected_sc)
        self.assertEqual(sanitize.redact_text(out_rt), out_rt)
        out_rd = sanitize.redact_diagnostic(raw_sc, max_chars=500)
        self.assertNotIn("secret_sid_val", out_rd)
        self.assertEqual(out_rd, expected_sc)

    # 6. Adversarial O(n) scaling on unclosed log brackets, long auth lines, and wrapped tokens.
    adv_unclosed_log = ("Cookie: a=1;\n[INFO " + ("x" * 200) + "\n") * 200
    t0 = time.monotonic()
    out_log_adv = sanitize.redact_diagnostic(adv_unclosed_log, max_chars=0)
    self.assertLess(time.monotonic() - t0, 2.0)
    self.assertIn("Cookie: a=[REDACTED];", out_log_adv)

    adv_long_auth = (
        "Authorization: " + ("A" * 20_000) + "\n" + ("  status=401\n" * 2_000)
    )
    t0 = time.monotonic()
    out_auth_adv = sanitize.redact_diagnostic(adv_long_auth, max_chars=0)
    self.assertLess(time.monotonic() - t0, 2.0)
    self.assertNotIn("A" * 20, out_auth_adv)

    adv_wrapped_tokens = (f"Authorization: Token\n{tok40} status=401\n") * 2_000
    t0 = time.monotonic()
    out_tok_adv = sanitize.redact_diagnostic(adv_wrapped_tokens, max_chars=0)
    self.assertLess(time.monotonic() - t0, 2.0)
    self.assertNotIn(tok40, out_tok_adv)
    self.assertEqual(out_tok_adv, "Authorization: [REDACTED]")
    self.assertEqual(
        sanitize.redact_diagnostic(out_tok_adv, max_chars=0), out_tok_adv
    )
    t0 = time.monotonic()
    out_tok_rt = sanitize.redact_text(adv_wrapped_tokens)
    self.assertLess(time.monotonic() - t0, 2.0)
    self.assertNotIn(tok40, out_tok_rt)
    self.assertIn("status=401", out_tok_rt)
    bounded_wrapped_tokens = (
        f"Authorization: Token\n{tok40} status=401\n"
    ) * 4
    out_tok_bounded = sanitize.redact_diagnostic(
        bounded_wrapped_tokens, max_chars=0
    )
    self.assertNotIn(tok40, out_tok_bounded)
    self.assertIn("status=401", out_tok_bounded)
    self.assertEqual(
        sanitize.redact_diagnostic(out_tok_bounded, max_chars=0),
        out_tok_bounded,
    )

    # Strictly O(n) scaling on decreasing backslash counts (m=400, ~82KB) with max_chars=0.
    bs = "\\"
    adv_decreasing_bs = "Authorization: Token\n" + " ".join(
        f'a={bs * i}"x' for i in range(400, 0, -1)
    )
    t0 = time.monotonic()
    out_bs_adv = sanitize.redact_diagnostic(adv_decreasing_bs, max_chars=0)
    self.assertLess(time.monotonic() - t0, 0.5)
    self.assertNotIn('"x', out_bs_adv)

    # Strictly O(n) indentation caching on heavily indented single line with 3000 headers.
    adv_indented_hdrs = (" " * 50_000) + ('"X-Api-Key: secret_a" ' * 3_000)
    t0 = time.monotonic()
    out_ind_rt = sanitize.redact_text(adv_indented_hdrs)
    self.assertLess(time.monotonic() - t0, 1.0)
    self.assertNotIn("secret_a", out_ind_rt)
    t0 = time.monotonic()
    out_ind_rd = sanitize.redact_diagnostic(adv_indented_hdrs, max_chars=0)
    self.assertLess(time.monotonic() - t0, 1.0)
    self.assertNotIn("secret_a", out_ind_rd)

  def test_wrapped_long_credentials_redacted_end_to_end_in_error_log(
      self,
  ) -> None:
    """79-col wrapped multi-line Bearer/API/Basic/Cookie secrets leave zero
    fragments in errors.log while preserving sibling headers, status fields,
    Python log lines, tracebacks, and trailing prose."""
    import tempfile  # noqa: PLC0415
    import state as state_mod  # noqa: PLC0415

    ya29_116 = "ya29" + ".a0AfH6SM" + ("X" * 44) + "_MID_" + ("Y" * 54)
    tok_116 = "tok_part1_" + ("B" * 47) + "_TAIL_" + ("C" * 53)
    tok_200 = (
        "tok_start_" + ("A" * 60) + "_M1_" + ("D" * 60) + "_M2_" + ("E" * 62)
    )
    basic_116 = "dXNlcjpwYXNz" + ("Q" * 50) + ("R" * 52) + "=="
    cookie_116 = "sid_part1_" + ("K" * 50) + "_CTAIL_" + ("M" * 49)

    with tempfile.TemporaryDirectory(prefix="bqaa_errlog_wrap_") as td:
      for label, msg, probes, expected in (
          (
              "ya29_116_79col",
              textwrap.fill(
                  "Request failed while sending Authorization: Bearer " + ya29_116,
                  width=79,
              ),
              ("ya29" + ".a0", "XXXXX", "_MID_", "YYYYY"),
              "Request failed while sending Authorization: [REDACTED]",
          ),
          (
              "bearer_116_79col",
              textwrap.fill(
                  "Request failed while sending Authorization: Bearer " + tok_116,
                  width=79,
              ),
              ("tok_part1", "BBBBB", "_TAIL_", "CCCCC"),
              "Request failed while sending Authorization: [REDACTED]",
          ),
          (
              "bearer_200_3line_79col",
              textwrap.fill(
                  "Request failed Authorization: Bearer " + tok_200,
                  width=79,
              ),
              ("tok_start", "AAAAA", "_M1_", "DDDDD", "_M2_", "EEEEE"),
              "Request failed Authorization: [REDACTED]",
          ),
          (
              "x_api_key_200_79col",
              textwrap.fill("Request failed X-Api-Key: " + tok_200, width=79),
              ("tok_start", "_M1_", "_M2_", "EEEEE"),
              "Request failed X-Api-Key: [REDACTED]",
          ),
          (
              "basic_116_79col",
              textwrap.fill(
                  "Request failed Authorization: Basic " + basic_116, width=79
              ),
              ("dXNlcjpwYXNz", "QQQQQ", "RRRRR"),
              "Request failed Authorization: [REDACTED]",
          ),
          (
              "cookie_116_79col",
              textwrap.fill(
                  "Request failed Cookie: sid=" + cookie_116, width=79
              ),
              ("sid_part1", "KKKKK", "_CTAIL_", "MMMMM"),
              "Request failed Cookie: sid=[REDACTED]",
          ),
      ):
        with self.subTest(log_case=label):
          sub_dir = Path(td) / label
          state_mod.append_error_log(sub_dir, msg)
          log_text = (sub_dir / "errors.log").read_text(encoding="utf-8")
          for probe in probes:
            self.assertNotIn(probe, log_text)
          self.assertIn(expected, log_text)

    # Trailing prose, blank lines, sibling headers, status fields, log lines,
    # and tracebacks must remain intact (no over-redaction).
    wrapped_116 = textwrap.fill(
        "Request failed while sending Authorization: Bearer " + tok_116,
        width=79,
    )
    for label, raw, must_keep, must_hide in (
        (
            "trailing_status_after_wrap",
            wrapped_116 + " status=401",
            "status=401",
            "_TAIL_",
        ),
        (
            "trailing_prose_after_wrap",
            wrapped_116 + " while calling BigQuery",
            "while calling BigQuery",
            "_TAIL_",
        ),
        (
            "blank_line_stop",
            f"Authorization: Bearer {tok_116[:20]}\n\nsummary_note_safe",
            "summary_note_safe",
            tok_116[:12],
        ),
        (
            "prose_line_after_short_bearer",
            "Authorization: Bearer short_tok_123\nRequest failed with HTTP 401",
            "Request failed with HTTP 401",
            "short_tok_123",
        ),
        (
            "sibling_header_stop",
            "X-Api-Key: secret_key_123\nNext-Header: ok",
            "Next-Header: ok",
            "secret_key_123",
        ),
        (
            "diag_field_stop",
            "Authorization: Bearer short_tok_123\nstatus=401",
            "status=401",
            "short_tok_123",
        ),
        (
            "python_log_stop",
            "Authorization: Bearer short_tok_123\nINFO:root:done",
            "INFO:root:done",
            "short_tok_123",
        ),
        (
            "traceback_stop",
            "Authorization: Bearer short_tok_123\nTraceback (most recent call last):",
            "Traceback (most recent call last):",
            "short_tok_123",
        ),
        (
            "json_line_stop",
            'Authorization: Bearer short_tok\n{"ok": true}',
            '{"ok": true}',
            "short_tok",
        ),
        (
            "non_auth_kv_after_short_stop",
            "Authorization: Bearer short_tok\nuser=alice",
            "user=alice",
            "short_tok",
        ),
        (
            "short_word_dot_after_short_stop",
            "Authorization: Bearer short\nDone.",
            "Done.",
            "short",
        ),
        (
            "bare_word_after_indented_short_stop",
            "  Authorization: Bearer short_tok_123\nDone",
            "Done",
            "short_tok_123",
        ),
        (
            "prose_line_after_22char_unwrapped_bearer",
            "Authorization: Bearer my_secret_token_123456\nRequest failed with HTTP 401",
            "Request failed with HTTP 401",
            "my_secret_token_123456",
        ),
        (
            "yaml_underscore_key_stop",
            "Authorization: Bearer short_tok_123\nnext_key: value",
            "next_key: value",
            "short_tok_123",
        ),
        (
            "yaml_nested_mapping_key_stop",
            "  Authorization: Bearer short_tok_123\nuser_metadata:\n  env: prod",
            "user_metadata: env: prod",
            "short_tok_123",
        ),
        (
            "yaml_user_id_key_stop",
            "Authorization: Bearer short_tok_123\nuser_id: alice",
            "user_id: alice",
            "short_tok_123",
        ),
        (
            "yaml_timeout_ms_key_stop",
            "Authorization: Bearer short_tok_123\ntimeout_ms: 5000",
            "timeout_ms: 5000",
            "short_tok_123",
        ),
        (
            "yaml_digit_leading_key_stop",
            "Authorization: Bearer short_tok_123\n2fa_required: true",
            "2fa_required: true",
            "short_tok_123",
        ),
        (
            "yaml_leading_underscore_key_stop",
            "Authorization: Bearer short_tok_123\n_meta: value",
            "_meta: value",
            "short_tok_123",
        ),
        (
            "double_quoted_key_stop",
            'Authorization: Bearer short_tok_123\n"next_key": "val"',
            '"next_key": "val"',
            "short_tok_123",
        ),
        (
            "single_quoted_key_stop",
            "Authorization: Bearer short_tok_123\n'next_key': 'val'",
            "'next_key': 'val'",
            "short_tok_123",
        ),
        (
            "yaml_list_marker_stop",
            "Authorization: Bearer short_tok_123\n- status_ok",
            "- status_ok",
            "short_tok_123",
        ),
        (
            "yaml_doc_separator_stop",
            "Authorization: Bearer short_tok_123\n---",
            "---",
            "short_tok_123",
        ),
        (
            "xml_closing_tag_stop",
            "Authorization: Bearer short_tok_123\n</headers>",
            "</headers>",
            "short_tok_123",
        ),
        (
            "deindented_kv_after_unwrapped_long_tok",
            "  Authorization: Bearer long_token_12345678901234\nnext_key=value",
            "next_key=value",
            "long_token_12345678901234",
        ),
        (
            "bearer_does_not_absorb_response_kv",
            "  Authorization: Bearer short_tok_123\nresponse=200",
            "response=200",
            "short_tok_123",
        ),
        (
            "bearer_does_not_absorb_uri_kv",
            "Authorization: Bearer short_tok_123\nuri=/v1/query status=200",
            "uri=/v1/query status=200",
            "short_tok_123",
        ),
        (
            "bearer_does_not_absorb_username_kv",
            "  Authorization: Bearer short_tok_123\nusername=alice status=200",
            "username=alice status=200",
            "short_tok_123",
        ),
        (
            "wrapped_basic_newline_does_not_absorb_response_kv",
            "Authorization: Basic\ndXNlcjpwYXNz==\nresponse=200",
            "response=200",
            "dXNlcjpwYXNz",
        ),
        (
            "wrapped_basic_newline_does_not_absorb_uri_kv",
            "Authorization: Basic\ndXNlcjpwYXNz==\nuri=/health",
            "uri=/health",
            "dXNlcjpwYXNz",
        ),
        (
            "wrapped_basic_newline_does_not_absorb_username_kv",
            "Authorization: Basic\ndXNlcjpwYXNz==\nusername=alice",
            "username=alice",
            "dXNlcjpwYXNz",
        ),
        (
            "long_bearer_60_does_not_absorb_response_kv",
            "Authorization: Bearer " + ("a" * 60) + "\nresponse=200",
            "response=200",
            "aaaa",
        ),
        (
            "long_bearer_60_does_not_absorb_uri_kv",
            "Authorization: Bearer " + ("a" * 60) + "\nuri=/health",
            "uri=/health",
            "aaaa",
        ),
        (
            "long_bearer_60_does_not_absorb_username_kv",
            "Authorization: Bearer " + ("a" * 60) + "\nusername=alice",
            "username=alice",
            "aaaa",
        ),
        (
            "long_bearer_60_does_not_absorb_generic_kv",
            "Authorization: Bearer " + ("a" * 60) + "\nnext_key=value",
            "next_key=value",
            "aaaa",
        ),
        (
            "unwrapped_cookie_does_not_absorb_user_kv",
            "  Cookie: sid=short_val_123\nuser=alice",
            "user=alice",
            "short_val_123",
        ),
        (
            "http_protocol_line_preserved",
            "Authorization: Bearer short_tok_123\nHTTP/1.1 401 Unauthorized",
            "HTTP/1.1 401 Unauthorized",
            "short_tok_123",
        ),
        (
            "http_status_reason_line_preserved",
            "Authorization: Bearer short_tok_123\n401 Unauthorized",
            "401 Unauthorized",
            "short_tok_123",
        ),
        (
            "http_verb_request_line_preserved",
            "X-Api-Key: secret_key_1234567890abcdef1234\nGET /v1/datasets HTTP/1.1",
            "GET /v1/datasets HTTP/1.1",
            "secret_key_1234567890abcdef1234",
        ),
        (
            "lowercase_prose_after_long_unwrapped_bearer_preserved",
            "Authorization: Bearer my_very_long_token_1234567890\nfailed to connect to bigquery",
            "failed to connect to bigquery",
            "my_very_long_token_1234567890",
        ),
        (
            "title_prose_after_40char_unwrapped_bearer_preserved",
            "Authorization: Bearer "
            + ("A" * 40)
            + "\nRequest failed with HTTP 401",
            "Request failed with HTTP 401",
            "AAAA",
        ),
        (
            "negotiate_b64_padding_does_not_absorb_response_kv",
            "Authorization: Negotiate YIIF"
            + ("A" * 20)
            + "dXNlcjpwYXNz==\nresponse=500",
            "response=500",
            "dXNlcjpwYXNz",
        ),
        (
            "ntlm_b64_padding_does_not_absorb_uri_kv",
            "Authorization: NTLM TlRMTVNTUAABAAAAB4IIog==\nuri=/v1/datasets",
            "uri=/v1/datasets",
            "TlRMTVNTUAABAAAAB4IIog",
        ),
        (
            "wrapped_cookie_semicolon_preserves_trailing_prose",
            "Cookie: session="
            + ("a" * 60)
            + "\nbbbbbbbbbbbb; while calling BigQuery",
            "while calling BigQuery",
            "bbbbbbbbbbbb",
        ),
        (
            "sql_select_after_long_unwrapped_api_key_preserved",
            "X-Api-Key: my_secret_api_key_1234567890\nSELECT * FROM users WHERE id = 1",
            "SELECT * FROM users WHERE id = 1",
            "my_secret_api_key_1234567890",
        ),
        (
            "sql_insert_after_long_unwrapped_api_key_preserved",
            "X-Api-Key: my_secret_api_key_1234567890\nINSERT INTO audit VALUES (1)",
            "INSERT INTO audit VALUES (1)",
            "my_secret_api_key_1234567890",
        ),
        (
            "lowercase_prose_the_after_long_unwrapped_bearer_preserved",
            "Authorization: Bearer my_secret_bearer_token_12345\nthe upstream server returned 401",
            "the upstream server returned 401",
            "my_secret_bearer_token_12345",
        ),
        (
            "java_stack_frame_after_long_unwrapped_bearer_preserved",
            "Authorization: Bearer my_secret_bearer_token_12345\nat com.example.Client.call(Client.java:42)",
            "at com.example.Client.call(Client.java:42)",
            "my_secret_bearer_token_12345",
        ),
        (
            "cli_curl_after_long_unwrapped_bearer_preserved",
            "Authorization: Bearer my_secret_bearer_token_12345\ncurl -X GET https://example.com",
            "curl -X GET https://example.com",
            "my_secret_bearer_token_12345",
        ),
        (
            "negotiate_b64_trailing_dot_preserves_response_kv",
            "Authorization: Negotiate dXNlcjE=.\nresponse=200",
            "response=200",
            "dXNlcjE",
        ),
        (
            "negotiate_b64_trailing_paren_preserves_response_kv",
            "Authorization: Negotiate dXNlcjE=)\nresponse=200",
            "response=200",
            "dXNlcjE",
        ),
        (
            "dot_wrapped_tail_preserves_sentence_dot_before_prose",
            "Authorization: Bearer my_wrapped_token_part_1\npart_2_tail_xyz.\nRequest failed with 401.",
            "[REDACTED]. Request failed with 401.",
            "part_2_tail_xyz",
        ),
        (
            "set_cookie_httponly_preserves_trailing_prose",
            "Set-Cookie: session="
            + ("a" * 59)
            + "\nbbbbbbbb; HttpOnly while calling BigQuery",
            "HttpOnly while calling BigQuery",
            "bbbbbbbb",
        ),
        (
            "set_cookie_expires_gmt_preserves_trailing_number_and_expires",
            "Set-Cookie: sid="
            + ("a" * 68)
            + "\nbbbb; Expires=Wed, 21 Oct 2026 07:28:00 GMT 12 ms",
            "Expires=Wed, 21 Oct 2026 07:28:00 GMT 12 ms",
            "bbbb",
        ),
        (
            "cookie_wrapped_param_preserves_undelimited_status",
            "Cookie: csrf="
            + ("a" * 68)
            + "\nbbbb; s_ctx=SUPER_SECRET_COOKIE_12345 status=401",
            "status=401",
            "SUPER_SECRET_COOKIE_12345",
        ),
        (
            "cookie_wrapped_param_preserves_undelimited_path_kv",
            "Cookie: csrf="
            + ("a" * 68)
            + "\nbbbb; s_ctx=SUPER_SECRET_COOKIE_12345 path=/tmp/out",
            "path=/tmp/out",
            "SUPER_SECRET_COOKIE_12345",
        ),
        (
            "set_cookie_httponly_preserves_undelimited_path_and_status",
            "Set-Cookie: sid="
            + ("a" * 60)
            + "\nbbbb; HttpOnly path=/api/v1/health status=200",
            "HttpOnly path=/api/v1/health status=200",
            "bbbb",
        ),
        (
            "set_cookie_expires_gmt_preserves_undelimited_path_and_status",
            "Set-Cookie: sid="
            + ("a" * 60)
            + "\nbbbb; Expires=Wed, 21 Oct 2026 07:28:00 GMT path=/api/v1/health status=200",
            "Expires=Wed, 21 Oct 2026 07:28:00 GMT path=/api/v1/health status=200",
            "bbbb",
        ),
        (
            "set_cookie_httponly_preserves_undelimited_env_kv",
            "Set-Cookie: sid="
            + ("a" * 60)
            + "\nbbbb; HttpOnly env=prod",
            "HttpOnly env=prod",
            "bbbb",
        ),
        (
            "set_cookie_path_preserves_undelimited_secure_prose",
            "Set-Cookie: sid="
            + ("a" * 68)
            + "\nbbbb; Path=/ secure connection failed",
            "Path=/ secure connection failed",
            "bbbb",
        ),
        (
            "set_cookie_expires_gmt_preserves_undelimited_secure_prose",
            "Set-Cookie: sid="
            + ("a" * 68)
            + "\nbbbb; Expires=Wed, 21 Oct 2026 07:28:00 GMT secure connection failed",
            "Expires=Wed, 21 Oct 2026 07:28:00 GMT secure connection failed",
            "bbbb",
        ),
        (
            "cookie_undelimited_empty_eq_stops_before_status",
            "Cookie: session="
            + ("a" * 60)
            + "\ndef456; Path=/; empty= status=401",
            "empty= status=401",
            "def456",
        ),
        (
            "cookie_leading_semicolon_prose_not_swallowed",
            "Cookie: session=" + ("a" * 68) + "\n; not_a_cookie prose",
            "; not_a_cookie prose",
            "aaaa",
        ),
        (
            "cookie_spaced_semicolon_prose_not_swallowed",
            "Cookie: sid=" + ("a" * 60) + "\ndef456 ; prose words here",
            "; prose words here",
            "def456",
        ),
        (
            "cookie_stale_wrapped_mid_token_preserves_line4_prose",
            "Cookie: sid="
            + ("a" * 60)
            + "\n"
            + ("b" * 76)
            + "\ncccc; bar=123\npayload data here",
            "payload data here",
            "123",
        ),
        (
            "cookie_wrapper_paren_before_semicolon_preserves_outside",
            "(Cookie: a="
            + ("1" * 66)
            + "\n222222222222; b=mysecret); outside_note",
            "); outside_note",
            "mysecret",
        ),
        (
            "cookie_spaced_semicolon_eol_preserves_line3_prose",
            "Cookie: sid=" + ("a" * 60) + "\ndef456 ;\nnormal prose line",
            "normal prose line",
            "def456",
        ),
        (
            "cookie_compact_semicolon_eol_preserves_line3_prose",
            "Cookie: sid=" + ("a" * 60) + "\ndef456;\nnormal prose line",
            "normal prose line",
            "def456",
        ),
        (
            "cookie_colon_without_delim_stops_status_header",
            "Cookie: a=" + ("1" * 66) + "\nStatus: 200",
            "Status: 200",
            "1111",
        ),
        (
            "x_api_key_preserves_rollback_sql_line",
            "X-Api-Key: secret123\nROLLBACK TRANSACTION",
            "ROLLBACK TRANSACTION",
            "secret123",
        ),
        (
            "x_api_key_preserves_python3_cli_line",
            "X-Api-Key: secret123\npython3 app.py",
            "python3 app.py",
            "secret123",
        ),
        (
            "x_api_key_preserves_single_token_rollback",
            "X-Api-Key: secret123\nROLLBACK",
            "ROLLBACK",
            "secret123",
        ),
        (
            "x_api_key_preserves_single_token_python3",
            "X-Api-Key: secret123\npython3",
            "python3",
            "secret123",
        ),
        (
            "cookie_eol_bang_preserves_line3_prose",
            "Cookie: a="
            + ("1" * 66)
            + "\n222222222222; b=mysecret!;\nnormal prose line",
            "normal prose line",
            "mysecret",
        ),
        (
            "cookie_eol_wrapper_paren_stops_before_line3",
            "(Cookie: a="
            + ("1" * 66)
            + "\n222222222222; b=mysecret);\nc=outside_note",
            "c=outside_note",
            "mysecret",
        ),
        (
            "cookie_unclosed_quote_preserves_diagnostic_prose",
            'Cookie: a="'
            + ("x" * 70)
            + "\n"
            + ("y" * 10)
            + " failed to connect to server",
            "failed to connect to server",
            "yyyy",
        ),
        (
            "cookie_unclosed_quote_preserves_quoted_err_prose",
            'Cookie: a="'
            + ("x" * 70)
            + "\n"
            + ("y" * 10)
            + ' failed err="bad request"',
            'failed err="bad request"',
            "yyyy",
        ),
        (
            "digest_unclosed_quote_preserves_diagnostic_prose",
            'Authorization: Digest username="alice",nonce="'
            + ("a" * 70)
            + "\n"
            + ("b" * 10)
            + " failed to connect to server",
            "failed to connect to server",
            "bbbb",
        ),
        (
            "auth_scheme_only_short_line2_preserves_line3_prose",
            "Authorization: Bearer\nmy_short_token_12345\npayload data here",
            "payload data here",
            "my_short_token_12345",
        ),
        (
            "cookie_first_tok_paren_before_semicolon_eol_preserves_line3",
            "(Cookie: a=" + ("1" * 66) + "\n222222222222);\nc=outside_note",
            "(Cookie: a=[REDACTED]); c=outside_note",
            "222222222222",
        ),
        (
            "cookie_first_tok_paren_before_semicolon_inline_preserves_outside",
            "(Cookie: a=" + ("1" * 66) + "\n222222222222); c=outside_note",
            "(Cookie: a=[REDACTED]); c=outside_note",
            "222222222222",
        ),
        (
            "cookie_first_tok_paren_before_spaced_semicolon_preserves_outside",
            "(Cookie: a=" + ("1" * 66) + "\n222222222222) ; c=outside_note",
            "(Cookie: a=[REDACTED]) ; c=outside_note",
            "222222222222",
        ),
        (
            "digest_first_tok_paren_before_comma_eol_preserves_line3_prose",
            '(Authorization: Digest username="alice",nonce='
            + ("a" * 16)
            + "\n"
            + ("b" * 12)
            + "),\nnormal prose line",
            "(Authorization: [REDACTED]), normal prose line",
            "bbbb",
        ),
        (
            "cookie_first_tok_bracket_before_semicolon_preserves_outside",
            "[Cookie: a=" + ("1" * 66) + "\n222222222222]; c=outside_note",
            "[Cookie: a=[REDACTED]]; c=outside_note",
            "222222222222",
        ),
        (
            "cookie_first_tok_brace_before_spaced_semicolon_preserves_outside",
            "{Cookie: a=" + ("1" * 66) + "\n222222222222} ; c=outside_note",
            "{Cookie: a=[REDACTED]} ; c=outside_note",
            "222222222222",
        ),
        (
            "cookie_first_tok_angle_before_semicolon_eol_preserves_line3",
            "<Cookie: a=" + ("1" * 66) + "\n222222222222>;\nc=outside_note",
            "<Cookie: a=[REDACTED]>; c=outside_note",
            "222222222222",
        ),
        (
            "cookie_first_tok_squote_before_semicolon_preserves_outside",
            "'Cookie: a=" + ("1" * 66) + "\n222222222222'; c=outside_note",
            "'Cookie: a=[REDACTED]'; c=outside_note",
            "222222222222",
        ),
        (
            "cookie_first_tok_unmatched_dquote_before_semicolon_preserves_outside",
            "(Cookie: a=" + ("1" * 66) + '\n222222222222"; c=outside_note',
            '(Cookie: a=[REDACTED]"; c=outside_note',
            "222222222222",
        ),
        (
            "cookie_first_tok_unmatched_dquote_before_semicolon_eol_preserves_line3",
            "(Cookie: a=" + ("1" * 66) + '\n222222222222";\nc=outside_note',
            '(Cookie: a=[REDACTED]"; c=outside_note',
            "222222222222",
        ),
        (
            "cookie_first_tok_closed_dquote_plus_paren_preserves_outside",
            '(Cookie: a="' + ("x" * 65) + '\nbar baz"); c=outside_note',
            '(Cookie: a=[REDACTED]"); c=outside_note',
            "bar",
        ),
    ):
      with self.subTest(stop_case=label):
        out = sanitize.redact_diagnostic(raw)
        self.assertIn(must_keep, out)
        self.assertNotIn(must_hide, out)

  def test_wrapped_lowercase_dotted_and_deindented_credential_tails_redacted(
      self,
  ) -> None:
    """Short lowercase/dotted wrapped tails (including 3-line auth_scheme_only
    wraps and de-indented continuations) never leak into diagnostics or errors.log."""
    import tempfile  # noqa: PLC0415
    import state as state_mod  # noqa: PLC0415

    cases = (
        (
            "cookie_75_deadbeef_prose",
            textwrap.fill(
                "Cookie: sid=" + ("a" * 75) + "deadbeef while calling BigQuery",
                width=79,
            ),
            ("aaaa", "deadbeef"),
            "while calling BigQuery",
        ),
        (
            "xapikey_69_deadbeef_prose",
            textwrap.fill(
                "X-Api-Key:" + ("a" * 69) + "deadbeef while calling BigQuery",
                width=79,
            ),
            ("aaaa", "deadbeef"),
            "while calling BigQuery",
        ),
        (
            "bearer_28_deadbeef_prose",
            "Request failed while sending Authorization: Bearer "
            + ("a" * 28)
            + "\ndeadbeef while calling BigQuery",
            ("aaaa", "deadbeef"),
            "while calling BigQuery",
        ),
        (
            "ya29_50_abcdef_prose",
            "Authorization: Bearer "
            + "ya29"
            + "."
            + ("A" * 50)
            + "\nabcdef while calling BigQuery",
            ("AAAA", "abcdef"),
            "while calling BigQuery",
        ),
        (
            "auth_scheme_only_3line_deadbeef_prose",
            "Authorization: Bearer\n"
            + ("a" * 79)
            + "\ndeadbeef while calling BigQuery",
            ("aaaa", "deadbeef"),
            "while calling BigQuery",
        ),
        (
            "paren_bearer_40_abcd_prose",
            "(Authorization: Bearer "
            + ("a" * 40)
            + "\nabcd) while calling BigQuery",
            ("aaaa", "abcd"),
            ") while calling BigQuery",
        ),
        (
            "xapikey_lone_dot_tail",
            textwrap.fill("X-Api-Key:" + ("A" * 69) + "AbCdEfGh.", width=79),
            ("AAAA", "AbCdEfGh"),
            "X-Api-Key:[REDACTED].",
        ),
        (
            "cookie_lone_dot_tail",
            textwrap.fill("Cookie: sid=" + ("A" * 67) + "AbCdEfGh.", width=79),
            ("AAAA", "AbCdEfGh"),
            "Cookie: sid=[REDACTED].",
        ),
        (
            "bearer_28_lone_dot_tail",
            "Request failed while sending Authorization: Bearer "
            + ("A" * 28)
            + "\nAbCdEfGh.",
            ("AAAA", "AbCdEfGh"),
            "Authorization: [REDACTED].",
        ),
        (
            "auth_scheme_only_3line_lone_dot_tail",
            "Authorization: Bearer\n" + ("A" * 79) + "\nAbCdEfGh.",
            ("AAAA", "AbCdEfGh"),
            "Authorization: [REDACTED].",
        ),
        (
            "deindented_initial_indent_xapikey",
            textwrap.fill(
                "X-Api-Key:" + ("X" * 75) + "SECRET_TAIL_9999",
                width=79,
                initial_indent="  ",
            ),
            ("XXXX", "SECRET_TAIL_9999"),
            "X-Api-Key:[REDACTED]",
        ),
        (
            "deindented_digest_response",
            '  Authorization: Digest username="alice", realm="api"\nresponse="deadbeef1234567890abcdef"',
            ("alice", "deadbeef1234567890abcdef"),
            "Authorization: [REDACTED]",
        ),
        (
            "deindented_4to2_bearer",
            "    Authorization: Bearer " + ("X" * 40) + "\n  SECRET_TAIL_9999",
            ("XXXX", "SECRET_TAIL_9999"),
            "Authorization: [REDACTED]",
        ),
        (
            "multiline_digest_newline_scheme_response",
            'Authorization: Digest\nrealm\nresponse="deadbeef12345678"',
            ("deadbeef12345678",),
            "Authorization: [REDACTED]",
        ),
        (
            "multiline_oauth_newline_scheme_signature",
            'Authorization: OAuth\nfoo\noauth_signature="sig_secret_99"',
            ("sig_secret_99",),
            "Authorization: [REDACTED]",
        ),
        (
            "long_basic_60_padded_b64_tail",
            "Authorization: Basic " + ("A" * 60) + "\ndXNlcjpwYXNz==",
            ("AAAA", "dXNlcjpwYXNz"),
            "Authorization: [REDACTED]",
        ),
        (
            "deindented_wrapped_cookie_kv_tail",
            "  Cookie: " + ("a" * 65) + "\nsid=secretcookie999",
            ("aaaa", "secretcookie999"),
            "Cookie: [REDACTED]",
        ),
        (
            "wrapped_bearer_57_tail_before_prose",
            "Authorization: Bearer "
            + ("A" * 57)
            + "\n"
            + ("B" * 15)
            + " failed",
            ("AAAA", "BBBB"),
            "failed",
        ),
        (
            "wrapped_digest_mid_value_before_comma_response",
            'Authorization: Digest username="alice", realm="api", nonce="aaaaaaaaaaaaaaaa\nbbbbbbbbbbbb", response="deadbeef1234567890abcdef"',
            ("alice", "aaaa", "bbbb", "deadbeef1234567890abcdef"),
            "Authorization: [REDACTED]",
        ),
        (
            "wrapped_cookie_mid_value_before_semicolon_same_line_sid",
            "Cookie: session="
            + ("a" * 60)
            + "\nbbbbbbbbbbbb; sid=super_secret_cookie_999",
            ("aaaa", "bbbb", "super_secret_cookie_999"),
            "Cookie: session=[REDACTED]; sid=[REDACTED]",
        ),
        (
            "wrapped_cookie_mid_value_before_semicolon_line3_sid",
            "Cookie: session="
            + ("a" * 60)
            + "\nbbbbbbbbbbbb;\nsid=super_secret_cookie_999",
            ("aaaa", "bbbb", "super_secret_cookie_999"),
            "Cookie: session=[REDACTED]; sid=[REDACTED]",
        ),
        (
            "custom_parameterized_auth_still_folds_response",
            "Authorization: CustomScheme foo=bar\nresponse=secret_sig_999",
            ("foo=bar", "secret_sig_999"),
            "Authorization: [REDACTED]",
        ),
        (
            "jwt_3line_dot_wrapped_redacts_signature",
            "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.\n"
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0.\n"
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
            ("eyJhbGci", "eyJzdWIi", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"),
            "Authorization: [REDACTED]",
        ),
        (
            "jwt_3line_scheme_only_dot_wrapped_redacts_signature",
            "Authorization: Bearer\n"
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.\n"
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
            ("eyJhbGci", "eyJzdWIi", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"),
            "Authorization: [REDACTED]",
        ),
        (
            "auth_head_param_at_start_gt_zero_folds_response",
            'Authorization: username="alice"\nresponse="deadbeef12345678"',
            ("alice", "deadbeef12345678"),
            "Authorization: [REDACTED]",
        ),
        (
            "auth_64char_key_boundary_folds_response",
            "Authorization: CustomScheme "
            + ("k" * 64)
            + '=val1\nresponse="secret_64_key_99"',
            ("secret_64_key_99",),
            "Authorization: [REDACTED]",
        ),
        (
            "set_cookie_expires_comma_folded_csrf_redacted",
            "Set-Cookie: session="
            + ("a" * 59)
            + "\nbbbbbbbb; Expires=Wed, 21 Oct 2026 07:28:00 GMT, csrf=super_secret_csrf_token_999",
            ("aaaa", "bbbbbbbb", "super_secret_csrf_token_999"),
            "csrf=[REDACTED]",
        ),
        (
            "set_cookie_expires_dash_4yr_comma_folded_cookie_redacted",
            "Set-Cookie: sid="
            + ("a" * 68)
            + "\nbbbb; Expires=Wed, 21-Oct-2026 07:28:00 GMT, s_ctx=SUPER_SECRET_COOKIE_12345",
            ("aaaa", "bbbb", "SUPER_SECRET_COOKIE_12345"),
            "s_ctx=[REDACTED]",
        ),
        (
            "set_cookie_expires_dash_2yr_comma_folded_cookie_redacted",
            "Set-Cookie: sid="
            + ("a" * 68)
            + "\nbbbb; Expires=Wed, 21-Oct-26 07:28:00 GMT, s_ctx=SUPER_SECRET_COOKIE_12345",
            ("aaaa", "bbbb", "SUPER_SECRET_COOKIE_12345"),
            "s_ctx=[REDACTED]",
        ),
        (
            "set_cookie_expires_1digit_hour_comma_folded_cookie_redacted",
            "Set-Cookie: sid="
            + ("a" * 68)
            + "\nbbbb; Expires=Wed, 21 Oct 2026 7:28:00 GMT, s_ctx=SUPER_SECRET_COOKIE_12345",
            ("aaaa", "bbbb", "SUPER_SECRET_COOKIE_12345"),
            "s_ctx=[REDACTED]",
        ),
        (
            "set_cookie_path_attr_before_comma_folded_cookie_redacted",
            "Set-Cookie: sid="
            + ("a" * 68)
            + "\nbbbb; Expires=Wed, 21-Oct-2026 07:28:00 GMT; Path=/; HttpOnly, s_ctx=SUPER_SECRET_COOKIE_12345",
            ("aaaa", "bbbb", "SUPER_SECRET_COOKIE_12345"),
            "Path=/; HttpOnly, s_ctx=[REDACTED]",
        ),
        (
            "cookie_session_id_after_semicolon_redacted",
            "Cookie: csrf="
            + ("a" * 68)
            + "\nbbbb; session_id=SUPER_SECRET_SESSION_12345",
            ("aaaa", "bbbb", "SUPER_SECRET_SESSION_12345"),
            "session_id=[REDACTED]",
        ),
        (
            "cookie_title_case_delimited_tail_and_next_cookie_redacted",
            "Cookie: sid="
            + ("a" * 68)
            + "\nAbcdef; s_ctx=SUPER_SECRET_COOKIE_12345",
            ("aaaa", "Abcdef", "SUPER_SECRET_COOKIE_12345"),
            "Cookie: sid=[REDACTED]; s_ctx=[REDACTED]",
        ),
        (
            "set_cookie_compact_httponly_comma_no_ows_redacted",
            "Set-Cookie: sid="
            + ("a" * 68)
            + "\nbbbb; HttpOnly,s_ctx=SUPER_SECRET_COOKIE_12345",
            ("aaaa", "bbbb", "SUPER_SECRET_COOKIE_12345"),
            "s_ctx=[REDACTED]",
        ),
        (
            "set_cookie_compact_gmt_comma_no_ows_redacted",
            "Set-Cookie: sid="
            + ("a" * 68)
            + "\nbbbb; Expires=Wed, 21 Oct 2026 07:28:00 GMT,s_ctx=SUPER_SECRET_COOKIE_12345",
            ("aaaa", "bbbb", "SUPER_SECRET_COOKIE_12345"),
            "s_ctx=[REDACTED]",
        ),
        (
            "set_cookie_compact_path_semi_httponly_comma_no_ows_redacted",
            "Set-Cookie: sid="
            + ("a" * 68)
            + "\nbbbb; Path=/;HttpOnly,s_ctx=SUPER_SECRET_COOKIE_12345",
            ("aaaa", "bbbb", "SUPER_SECRET_COOKIE_12345"),
            "s_ctx=[REDACTED]",
        ),
        (
            "set_cookie_compact_gmt_semi_no_ows_csrf_redacted",
            "Set-Cookie: sid="
            + ("a" * 68)
            + "\nbbbb; Expires=Wed, 21 Oct 2026 07:28:00 GMT;csrf=SUPER_SECRET_COOKIE_12345",
            ("aaaa", "bbbb", "SUPER_SECRET_COOKIE_12345"),
            "csrf=[REDACTED]",
        ),
        (
            "set_cookie_compact_first_tok_semi_expires_redacted",
            "Set-Cookie: session="
            + ("a" * 60)
            + "\ndef456;Expires=Wed, 21 Oct 2015 07:28:00 GMT, s_ctx=supersecret999999",
            ("aaaa", "def456", "supersecret999999"),
            "s_ctx=[REDACTED]",
        ),
        (
            "cookie_compact_first_tok_semi_cookie_preserves_status",
            "Cookie: session="
            + ("a" * 60)
            + "\ndef456;s_ctx=supersecret999999 status=401",
            ("aaaa", "def456", "supersecret999999"),
            "s_ctx=[REDACTED] status=401",
        ),
        (
            "set_cookie_empty_cleared_cookie_before_s_ctx_redacted",
            "Set-Cookie: session="
            + ("a" * 60)
            + "\ndef456; Path=/, old_cookie=; Max-Age=0, s_ctx=supersecret999999",
            ("aaaa", "def456", "supersecret999999"),
            "s_ctx=[REDACTED]",
        ),
        (
            "cookie_consecutive_semicolons_before_s_ctx_redacted",
            "Cookie: session="
            + ("a" * 60)
            + "\ndef456; Path=/;;s_ctx=supersecret999999",
            ("aaaa", "def456", "supersecret999999"),
            "s_ctx=[REDACTED]",
        ),
        (
            "cookie_quoted_first_tok_with_semicolon_redacts_s_ctx",
            'Cookie: a="'
            + ("x" * 65)
            + '\nbar;baz";s_ctx=SUPERSECRET12345',
            ("xxxx", "bar", "baz", "SUPERSECRET12345"),
            "s_ctx=[REDACTED]",
        ),
        (
            "set_cookie_quoted_first_tok_with_comma_redacts_s_ctx",
            'Set-Cookie: a="'
            + ("x" * 65)
            + '\nbar,baz"; s_ctx=SUPERSECRET12345',
            ("xxxx", "bar", "baz", "SUPERSECRET12345"),
            "s_ctx=[REDACTED]",
        ),
        (
            "cookie_inline_quoted_semicolon_first_tok_redacts_csrf",
            "Cookie: sid="
            + ("a" * 65)
            + '\na="foo;bar";csrf=SUPERSECRET12345',
            ("aaaa", "foo", "bar", "SUPERSECRET12345"),
            "csrf=[REDACTED]",
        ),
        (
            "set_cookie_line2_starts_with_expires_rfc_redacts_s_ctx",
            "Set-Cookie: sid="
            + ("a" * 68)
            + "\nExpires=Wed, 21 Oct 2026 07:28:00 GMT, s_ctx=SUPERSECRET12345",
            ("aaaa", "SUPERSECRET12345"),
            "s_ctx=[REDACTED]",
        ),
        (
            "set_cookie_line2_starts_with_expires_dash_redacts_s_ctx",
            "Set-Cookie: sid="
            + ("a" * 68)
            + "\nExpires=Wed, 21-Oct-2026 07:28:00 GMT, s_ctx=SUPERSECRET12345",
            ("aaaa", "SUPERSECRET12345"),
            "s_ctx=[REDACTED]",
        ),
        (
            "cookie_leading_semicolon_line2_redacts_s_ctx",
            "Cookie: session=" + ("a" * 68) + "\n;s_ctx=SUPERSECRET12345",
            ("aaaa", "SUPERSECRET12345"),
            "s_ctx=[REDACTED]",
        ),
        (
            "set_cookie_leading_comma_line2_redacts_s_ctx",
            "Set-Cookie: session=" + ("a" * 68) + "\n,s_ctx=SUPERSECRET12345",
            ("aaaa", "SUPERSECRET12345"),
            "s_ctx=[REDACTED]",
        ),
        (
            "cookie_spaced_semicolon_line2_redacts_s_ctx",
            "Cookie: sid=" + ("a" * 60) + "\ndef456 ; s_ctx=SUPERSECRET12345",
            ("aaaa", "def456", "SUPERSECRET12345"),
            "s_ctx=[REDACTED]",
        ),
        (
            "cookie_octet_bang_before_semicolon_redacts_next_cookie",
            "Cookie: a="
            + ("1" * 66)
            + "\n222222222222; b=mysecret!; c=ANOTHER_SECRET_12345",
            ("mysecret", "ANOTHER_SECRET_12345"),
            "c=[REDACTED]",
        ),
        (
            "cookie_octet_dot_before_semicolon_redacts_next_cookie",
            "Cookie: a="
            + ("1" * 66)
            + "\n222222222222; b=mysecret.; c=ANOTHER_SECRET_12345",
            ("mysecret", "ANOTHER_SECRET_12345"),
            "c=[REDACTED]",
        ),
        (
            "cookie_octet_qmark_before_semicolon_redacts_next_cookie",
            "Cookie: a="
            + ("1" * 66)
            + "\n222222222222; b=mysecret?; c=ANOTHER_SECRET_12345",
            ("mysecret", "ANOTHER_SECRET_12345"),
            "c=[REDACTED]",
        ),
        (
            "cookie_octet_colon_before_semicolon_redacts_next_cookie",
            "Cookie: a="
            + ("1" * 66)
            + "\n222222222222; b=mysecret:; c=ANOTHER_SECRET_12345",
            ("mysecret", "ANOTHER_SECRET_12345"),
            "c=[REDACTED]",
        ),
        (
            "cookie_first_tok_colon_before_semicolon_redacts_next_cookie",
            "Cookie: a="
            + ("1" * 66)
            + "\n222222222222:; b=SECRET_VALUE_12345",
            ("1111", "222222222222", "SECRET_VALUE_12345"),
            "b=[REDACTED]",
        ),
        (
            "cookie_first_tok_colon_spaced_semicolon_redacts_next_cookie",
            "Cookie: a="
            + ("1" * 66)
            + "\n222222222222: ; b=SECRET_VALUE_12345",
            ("1111", "222222222222", "SECRET_VALUE_12345"),
            "b=[REDACTED]",
        ),
        (
            "cookie_first_tok_alpha_colon_spaced_semicolon_redacts_next_cookie",
            "Cookie: a="
            + ("1" * 66)
            + "\nabcdef123456: ; b=SECRET_VALUE_12345",
            ("1111", "abcdef123456", "SECRET_VALUE_12345"),
            "b=[REDACTED]",
        ),
        (
            "cookie_spaced_semicolon_eol_folds_line3_secret",
            "Cookie: sid=" + ("a" * 60) + "\ndef456 ;\ns_ctx=SUPERSECRET12345",
            ("aaaa", "def456", "SUPERSECRET12345"),
            "s_ctx=[REDACTED]",
        ),
        (
            "cookie_eol_bang_before_semicolon_folds_line3_cookie",
            "Cookie: a="
            + ("1" * 66)
            + "\n222222222222; b=mysecret!;\nc=ANOTHER_SECRET_12345",
            ("mysecret", "ANOTHER_SECRET_12345"),
            "c=[REDACTED]",
        ),
        (
            "cookie_eol_dot_before_semicolon_folds_line3_cookie",
            "Cookie: a="
            + ("1" * 66)
            + "\n222222222222; b=mysecret.;\nc=ANOTHER_SECRET_12345",
            ("mysecret", "ANOTHER_SECRET_12345"),
            "c=[REDACTED]",
        ),
        (
            "cookie_eol_qmark_before_semicolon_folds_line3_cookie",
            "Cookie: a="
            + ("1" * 66)
            + "\n222222222222; b=mysecret?;\nc=ANOTHER_SECRET_12345",
            ("mysecret", "ANOTHER_SECRET_12345"),
            "c=[REDACTED]",
        ),
        (
            "cookie_eol_colon_before_semicolon_folds_line3_cookie",
            "Cookie: a="
            + ("1" * 66)
            + "\n222222222222; b=mysecret:;\nc=ANOTHER_SECRET_12345",
            ("mysecret", "ANOTHER_SECRET_12345"),
            "c=[REDACTED]",
        ),
        (
            "digest_compact_quoted_space_realm_redacts_response",
            'Authorization: Digest username="alice",nonce="'
            + ("a" * 16)
            + "\n"
            + ("b" * 12)
            + '",realm="my api",response="deadbeef1234567890abcdef"',
            ("alice", "aaaa", "bbbb", "my api", "deadbeef1234567890abcdef"),
            "Authorization: [REDACTED]",
        ),
        (
            "cookie_quoted_space_redacts_following_s_ctx",
            'Cookie: a="'
            + ("x" * 65)
            + '\nbar baz"; s_ctx=SUPERSECRET12345',
            ("xxxx", "bar", "baz", "SUPERSECRET12345"),
            "s_ctx=[REDACTED]",
        ),
        (
            "cookie_short_quoted_space_redacts_following_s_ctx",
            'Cookie: a="xx\nbar baz"; s_ctx=SUPERSECRET12345',
            ("bar", "baz", "SUPERSECRET12345"),
            "s_ctx=[REDACTED]",
        ),
        (
            "auth_scheme_only_dot_wrapped_jwt_redacts_line3",
            "Authorization: Bearer\neyJhbGciOiJIUzI1NiJ9.\neyJzdWIiOiIxMjM0NTY3ODkwIn0.\nabc123def456",
            ("eyJhbGci", "eyJzdWIi", "abc123def456"),
            "Authorization: [REDACTED]",
        ),
        (
            "cookie_closed_dquote_before_semicolon_eol_folds_line3_cookie",
            'Cookie: a="' + ("x" * 65) + '\nbar baz";\nc=SECRET_VALUE_999',
            ("xxxx", "bar", "baz", "SECRET_VALUE_999"),
            "c=[REDACTED]",
        ),
        (
            "cookie_first_tok_bang_before_semicolon_inline_folds_cookie",
            "Cookie: a=" + ("1" * 66) + "\n222222222222!; c=SECRET_VALUE_999",
            ("1111", "222222222222", "SECRET_VALUE_999"),
            "c=[REDACTED]",
        ),
        (
            "cookie_first_tok_bang_before_semicolon_eol_folds_line3_cookie",
            "Cookie: a=" + ("1" * 66) + "\n222222222222!;\nc=SECRET_VALUE_999",
            ("1111", "222222222222", "SECRET_VALUE_999"),
            "c=[REDACTED]",
        ),
    )
    with tempfile.TemporaryDirectory(prefix="bqaa_errlog_tails_") as td:
      for label, raw, must_hide, must_keep in cases:
        with self.subTest(tail_case=label):
          out = sanitize.redact_diagnostic(raw)
          for h in must_hide:
            self.assertNotIn(h, out)
          self.assertIn(must_keep, out)
          sub_dir = Path(td) / label
          state_mod.append_error_log(sub_dir, raw)
          log_txt = (sub_dir / "errors.log").read_text(encoding="utf-8")
          log_body = re.sub(r"^\[[^\]]+\]\s*", "", log_txt, flags=re.M)
          for h in must_hide:
            self.assertNotIn(h, log_body)
          self.assertIn(must_keep, log_body)

  def test_unindented_digest_response_continuation_redacted(self) -> None:
    """Unindented Digest response= continuations (with or without prior comma)
    are folded into Authorization redaction while preserving trailing status."""
    for label, raw, expected_keep in (
        (
            "no_comma",
            'Authorization: Digest username="alice", realm="api"\nresponse="deadbeef1234567890abcdef"',
            "Authorization: [REDACTED]",
        ),
        (
            "with_comma",
            'Authorization: Digest username="alice", realm="api",\nresponse="deadbeef1234567890abcdef"',
            "Authorization: [REDACTED]",
        ),
        (
            "no_comma_with_trailing_status",
            'Authorization: Digest username="alice", realm="api"\nresponse="deadbeef1234567890abcdef" status=401',
            "status=401",
        ),
    ):
      with self.subTest(digest_case=label):
        out = sanitize.redact_diagnostic(raw)
        self.assertNotIn("alice", out)
        self.assertNotIn("deadbeef1234567890abcdef", out)
        self.assertIn(expected_keep, out)

  def test_python_logging_prefix_stops_cookie_semicolon_continuation(
      self,
  ) -> None:
    """Standard Python logging prefixes after a Cookie header ending in `;`
    are preserved instead of absorbed into the cookie redaction."""
    for log_line in (
        "INFO:root:request finished status=200",
        "WARNING:bqaa.drainer:retrying batch",
        "ERROR:root:upstream unavailable",
        "DEBUG:urllib3.connectionpool:closed socket",
        "CRITICAL:app:shutting down",
    ):
      with self.subTest(log_line=log_line):
        raw = f"Cookie: sid=super_secret_cookie;\n{log_line}"
        out = sanitize.redact_diagnostic(raw)
        self.assertNotIn("super_secret_cookie", out)
        self.assertIn("Cookie: sid=[REDACTED];", out)
        self.assertIn(log_line, out)

  def test_wrapped_quoted_values_with_inner_and_outer_closers(self) -> None:
    """Characters inside closed double-quoted values (e.g. `)"`, `}"`, `:"`)
    never terminate header folding, while outer closers after `"` still stop."""
    cases = (
        (
            "digest_quoted_paren_eol",
            'Authorization: Digest realm="Example Service (US-East Service With Long Name\nProd)",\nresponse="SECRET_DIGEST_HASH"',
            ("Example", "Prod", "SECRET_DIGEST_HASH"),
            "Authorization: [REDACTED]",
        ),
        (
            "digest_quoted_paren_inline",
            'Authorization: Digest realm="Example Service (US-East Service With Long Name\nProd)", response="SECRET_DIGEST_HASH"',
            ("Example", "Prod", "SECRET_DIGEST_HASH"),
            "Authorization: [REDACTED]",
        ),
        (
            "digest_quoted_brace_eol",
            'Authorization: Digest realm="Example Service {US-East Service With Long Name\nProd}",\nresponse="SECRET_DIGEST_HASH"',
            ("Example", "Prod", "SECRET_DIGEST_HASH"),
            "Authorization: [REDACTED]",
        ),
        (
            "digest_quoted_brace_inline",
            'Authorization: Digest realm="Example Service {US-East Service With Long Name\nProd}", response="SECRET_DIGEST_HASH"',
            ("Example", "Prod", "SECRET_DIGEST_HASH"),
            "Authorization: [REDACTED]",
        ),
        (
            "digest_quoted_colon_eol",
            'Authorization: Digest realm="Example Service US-East Service With Long Name\nProd:",\nresponse="SECRET_DIGEST_HASH"',
            ("Example", "Prod", "SECRET_DIGEST_HASH"),
            "Authorization: [REDACTED]",
        ),
        (
            "cookie_quoted_paren_eol",
            'Cookie: a="' + ("x" * 65) + '\nbar baz)";\nc=SECRET_VALUE_999',
            ("xxxx", "bar", "baz", "SECRET_VALUE_999"),
            "Cookie: a=[REDACTED]; c=[REDACTED]",
        ),
        (
            "cookie_quoted_paren_inline",
            'Cookie: a="' + ("x" * 65) + '\nbar baz)"; c=SECRET_VALUE_999',
            ("xxxx", "bar", "baz", "SECRET_VALUE_999"),
            "Cookie: a=[REDACTED]; c=[REDACTED]",
        ),
        (
            "cookie_quoted_brace_eol",
            'Cookie: a="' + ("x" * 65) + '\nbar baz}";\nc=SECRET_VALUE_999',
            ("xxxx", "bar", "baz", "SECRET_VALUE_999"),
            "Cookie: a=[REDACTED]; c=[REDACTED]",
        ),
        (
            "cookie_quoted_brace_inline",
            'Cookie: a="' + ("x" * 65) + '\nbar baz}"; c=SECRET_VALUE_999',
            ("xxxx", "bar", "baz", "SECRET_VALUE_999"),
            "Cookie: a=[REDACTED]; c=[REDACTED]",
        ),
        (
            "cookie_quoted_escaped_dquote_paren_inline",
            'Cookie: a="' + ("x" * 65) + '\nbar \\")"; c=SECRET_VALUE_999',
            ("xxxx", "bar", "SECRET_VALUE_999"),
            "c=[REDACTED]",
        ),
        (
            "own_dquote_paren_inline",
            "Cookie: sid="
            + ("a" * 65)
            + '\nb="foo (bar)"; c=SECRET_VALUE_999',
            ("aaaa", "foo", "bar", "SECRET_VALUE_999"),
            "c=[REDACTED]",
        ),
        (
            "own_dquote_brace_eol",
            "Cookie: sid="
            + ("a" * 65)
            + '\nb="foo {bar}";\nc=SECRET_VALUE_999',
            ("aaaa", "foo", "bar", "SECRET_VALUE_999"),
            "c=[REDACTED]",
        ),
        (
            "own_dquote_paren_spaced_semicolon",
            "Cookie: sid="
            + ("a" * 65)
            + '\nb="foo (bar)" ; c=SECRET_VALUE_999',
            ("aaaa", "foo", "bar", "SECRET_VALUE_999"),
            "c=[REDACTED]",
        ),
        (
            "outer_paren_after_dquote_digest_eol_stops",
            '(Authorization: Digest realm="Example Service US-East Service With Long Name\nProd"),\nresponse="OUTSIDE_NOTE"',
            ("Example", "Prod"),
            '(Authorization: [REDACTED]"), response="OUTSIDE_NOTE"',
        ),
        (
            "outer_paren_after_dquote_cookie_inline_stops",
            '(Cookie: a="' + ("x" * 65) + '\nbar baz"); c=outside_note',
            ("xxxx", "bar", "baz"),
            '(Cookie: a=[REDACTED]"); c=outside_note',
        ),
        (
            "outer_brace_after_dquote_cookie_eol_stops",
            '{Cookie: a="' + ("x" * 65) + '\nbar baz"};\nc=outside_note',
            ("xxxx", "bar", "baz"),
            '{Cookie: a=[REDACTED]"}; c=outside_note',
        ),
        (
            "own_dquote_outer_paren_stops",
            '(Cookie: sid='
            + ("a" * 65)
            + '\nb="foo (bar)"); c=outside_note',
            ("aaaa", "foo", "bar"),
            '"); c=outside_note',
        ),
        (
            "own_dquote_outer_brace_eol_stops",
            '{Cookie: sid='
            + ("a" * 65)
            + '\nb="foo {bar}"};\nc=outside_note',
            ("aaaa", "foo", "bar"),
            '"}; c=outside_note',
        ),
    )
    for label, raw, must_hide, must_keep in cases:
      with self.subTest(quoted_closer_case=label):
        out = sanitize.redact_diagnostic(raw)
        for secret in must_hide:
          self.assertNotIn(secret, out)
        self.assertIn(must_keep, out)

  def test_metadata_only_drops_truncated_preview_and_keeps_byte_count(
      self,
  ) -> None:
    import schema as schema_mod  # noqa: PLC0415
    import state as state_mod  # noqa: PLC0415

    secret = "SECRET_PREVIEW_XYZ"
    full_row = schema_mod.make_row(
        event_type="USER_MESSAGE_RECEIVED",
        session_id="sess-preview",
        invocation_id="inv-1",
        trace_id="0" * 32,
        span_id="1" * 16,
        content={"prompt": f"{secret} " + ("padding " * 150)},
        attributes={"extra": f"{secret} " + ("attrpad " * 150)},
        privacy_mode="full",
        max_row_bytes=900,
    )
    self.assertTrue(full_row["is_truncated"])
    full_content = json.loads(str(full_row["content"]))
    self.assertTrue(full_content.get("truncated"))
    self.assertIn(secret, str(full_content.get("preview") or ""))

    scrubbed_rows = state_mod.sanitize_outbox_rows_for_privacy(
        [full_row],
        source_privacy_mode="full",
        active_privacy_mode="metadata_only",
    )
    self.assertEqual(len(scrubbed_rows), 1)
    scrubbed = scrubbed_rows[0]
    self.assertNotIn(secret, json.dumps(scrubbed))
    scrubbed_content = json.loads(str(scrubbed["content"]))
    self.assertTrue(scrubbed_content.get("truncated"))
    self.assertIn("original_chars", scrubbed_content)
    self.assertNotIn("preview", scrubbed_content)
    self.assertGreater(int(scrubbed_content.get("preview_bytes") or 0), 0)
    scrubbed_attrs = json.loads(str(scrubbed["attributes"]))
    self.assertEqual(scrubbed_attrs.get("privacy_mode"), "metadata_only")
    self.assertNotIn("preview", scrubbed_attrs)

  def test_nul_arg_boundaries_preserve_flags_and_safe_fields_across_passes(
      self,
  ) -> None:
    """Confirmed NUL argument boundaries render as spaces so flags and safe
    fields survive both Pass 1 and retry/error-log second passes."""
    import tempfile  # noqa: PLC0415
    import state as state_mod  # noqa: PLC0415

    cases = (
        (
            "cli_eq_project_verbose",
            "--api-key=SECRET_VAL_123\x00--project=demo\x00--verbose",
            ("SECRET_VAL_123",),
            "--api-key=[REDACTED] --project=demo --verbose",
        ),
        (
            "cli_eq_safe_requests",
            "--api-key=SECRET_VAL_123\x00requests=7",
            ("SECRET_VAL_123",),
            "--api-key=[REDACTED] requests=7",
        ),
        (
            "cli_sp_safe_requests",
            "--api-key\x00sample_sec\x00requests=7",
            ("sample_sec",),
            "--api-key [REDACTED] requests=7",
        ),
        (
            "env_safe_path",
            "API_KEY=SECRET_VAL_123\x00PATH=/usr/bin",
            ("SECRET_VAL_123",),
            "API_KEY=[REDACTED] PATH=/usr/bin",
        ),
        (
            "split_sensitive_key_still_redacted",
            "pass\x00word=SECRET_VAL_123",
            ("SECRET_VAL_123",),
            "password=[REDACTED]",
        ),
        (
            "cmd_project_then_unclosed_password_preserves_space",
            'cmd\x00--project=demo\x00PASSWORD="abc\\" && x',
            ("abc",),
            "cmd --project=demo PASSWORD=[REDACTED]",
        ),
        (
            "verbose_flag_then_password_preserves_space",
            "--verbose\x00PASSWORD=hunter2",
            ("hunter2",),
            "--verbose PASSWORD=[REDACTED]",
        ),
        (
            "bearer_token_then_flag_preserves_space",
            "Bearer tok123456\x00--flag",
            ("tok123456",),
            "Bearer [REDACTED] --flag",
        ),
        (
            "two_sensitive_cli_flags_preserve_space",
            "--api-key=abc\x00--secret=xyz",
            ("abc", "xyz"),
            "--api-key=[REDACTED] --secret=[REDACTED]",
        ),
        (
            "multi_nul_split_password_pa_ss_word",
            "pa\x00ss\x00word=secret",
            ("secret",),
            "password=[REDACTED]",
        ),
        (
            "multi_nul_split_password_pass_wo_rd",
            "pass\x00wo\x00rd=secret",
            ("secret",),
            "password=[REDACTED]",
        ),
        (
            "multi_nul_split_client_secret",
            "client\x00_sec\x00ret=abc123",
            ("abc123",),
            "client_secret=[REDACTED]",
        ),
        (
            "sensitive_flag_space_then_requests_val_redacted",
            "--password\x00requests=7",
            ("requests=7",),
            "--password [REDACTED]",
        ),
        (
            "b64_value_split_by_nul_fully_redacted",
            "password=c2VjcmV0\x00cGFzcw==",
            ("c2VjcmV0", "cGFzcw"),
            "password=[REDACTED]",
        ),
        (
            "uppercase_split_password_collapses",
            "PASS\x00WORD=x",
            ("=x",),
            "PASSWORD=[REDACTED]",
        ),
        (
            "uppercase_split_passphrase_collapses",
            "PASS\x00PHRASE=x",
            ("=x",),
            "PASSPHRASE=[REDACTED]",
        ),
        (
            "uppercase_split_credentials_collapses",
            "CRED\x00ENTIALS=x",
            ("=x",),
            "CREDENTIALS=[REDACTED]",
        ),
        (
            "uppercase_split_private_key_collapses",
            "PRIVATE\x00KEY=x",
            ("=x",),
            "PRIVATEKEY=[REDACTED]",
        ),
        (
            "uppercase_split_authorization_collapses",
            "AUTH\x00ORIZATION=x",
            ("=x",),
            "AUTHORIZATION=[REDACTED]",
        ),
        (
            "project_flag_then_split_api_key_preserves_outer_space_and_collapses_key",
            "--project=demo\x00API\x00KEY=x",
            ("=x",),
            "--project=demo APIKEY=[REDACTED]",
        ),
        (
            "cmd_project_flag_then_split_api_key",
            "cmd\x00--project=demo\x00API\x00KEY=x",
            ("=x",),
            "cmd --project=demo APIKEY=[REDACTED]",
        ),
        (
            "double_nul_split_password_collapses",
            "pass\x00\x00word=x",
            ("=x",),
            "password=[REDACTED]",
        ),
        (
            "double_nul_split_api_key_collapses",
            "api\x00\x00key=x",
            ("=x",),
            "apikey=[REDACTED]",
        ),
        (
            "multi_double_nul_split_password_collapses",
            "pa\x00\x00ss\x00\x00word=x",
            ("=x",),
            "password=[REDACTED]",
        ),
        (
            "verbose_flag_then_split_lowercase_password",
            "--verbose\x00pass\x00word=x",
            ("=x",),
            "--verbose password=[REDACTED]",
        ),
        (
            "nul_inside_long_flag_api_key_collapses",
            "--api\x00key=secret_val_1",
            ("secret_val_1",),
            "--apikey=[REDACTED]",
        ),
        (
            "nul_after_hyphen_in_long_flag_api_key_collapses",
            "--api-\x00key=secret_val_2",
            ("secret_val_2",),
            "--api-key=[REDACTED]",
        ),
        (
            "nul_before_hyphen_in_long_flag_api_key_collapses",
            "--api\x00-key=secret_val_3",
            ("secret_val_3",),
            "--api-key=[REDACTED]",
        ),
        (
            "nul_after_hyphen_in_long_flag_api_token_collapses",
            "--api-\x00token=secret_val_4",
            ("secret_val_4",),
            "--api-token=[REDACTED]",
        ),
        (
            "nul_after_underscore_in_long_flag_access_token_collapses",
            "--access_\x00token=secret_val_4b",
            ("secret_val_4b",),
            "--access_token=[REDACTED]",
        ),
        (
            "nul_inside_long_flag_password_collapses",
            "--pass\x00word=secret_val_5",
            ("secret_val_5",),
            "--password=[REDACTED]",
        ),
        (
            "nul_inside_long_flag_then_nul_verbose_preserves_flag",
            "--api\x00key=secret_val_6\x00--verbose",
            ("secret_val_6",),
            "--apikey=[REDACTED] --verbose",
        ),
        (
            "separate_verbose_flag_then_nul_token_keeps_space",
            "--verbose\x00token=secret_val_7",
            ("secret_val_7",),
            "--verbose token=[REDACTED]",
        ),
        (
            "separate_verbose_flag_then_nul_upper_api_key_keeps_space",
            "--verbose\x00API_KEY=secret_val_8",
            ("secret_val_8",),
            "--verbose API_KEY=[REDACTED]",
        ),
    )
    with tempfile.TemporaryDirectory(prefix="bqaa_nul_diag_") as td:
      for label, raw, forbidden, expected in cases:
        with self.subTest(nul_diag=label):
          p1 = sanitize.redact_diagnostic(raw, max_chars=500)
          p2 = sanitize.redact_diagnostic(p1, max_chars=500)
          for secret in forbidden:
            self.assertNotIn(secret, p1)
            self.assertNotIn(secret, p2)
          self.assertEqual(p1, expected)
          self.assertEqual(p2, expected)
          sub_dir = Path(td) / label
          state_mod.append_error_log(sub_dir, p1)
          log_txt = (sub_dir / "errors.log").read_text(encoding="utf-8")
          self.assertIn(expected, log_txt)
          for secret in forbidden:
            self.assertNotIn(secret, log_txt)

  def test_unmatched_quote_ending_in_backslash_redacted_and_enclosing_quotes_safe(
      self,
  ) -> None:
    """Sensitive assignments whose opening quote is unmatched (including a
    trailing `\\\"`) mask to the line/record boundary without eating enclosing quotes."""
    import tempfile  # noqa: PLC0415
    import state as state_mod  # noqa: PLC0415

    cases = (
        (
            "env_dq_trailing_escaped_quote",
            'PASSWORD="example-value\\"',
            "PASSWORD=[REDACTED]",
            "PASSWORD=[REDACTED]",
            ("example-value",),
        ),
        (
            "cli_dq_trailing_escaped_quote",
            '--password="example-value\\"',
            "--password=[REDACTED]",
            "--password=[REDACTED]",
            ("example-value",),
        ),
        (
            "env_dq_trailing_escaped_quote_multiline",
            'PASSWORD="example-value\\"\nnext_key=ok',
            "PASSWORD=[REDACTED]\nnext_key=ok",
            "PASSWORD=[REDACTED] next_key=ok",
            ("example-value",),
        ),
        (
            "shell_sq_wrapping_unmatched_dq_secret",
            'sh -c \'PASSWORD="example-value\\"\' && echo ok',
            "sh -c 'PASSWORD=[REDACTED]' && echo ok",
            "sh -c 'PASSWORD=[REDACTED]' && echo ok",
            ("example-value",),
        ),
        (
            "balanced_dq_preserves_following_field",
            'PASSWORD="example-value" other=ok',
            "PASSWORD=[REDACTED] other=ok",
            "PASSWORD=[REDACTED] other=ok",
            ("example-value",),
        ),
        (
            "enclosing_json_quote_after_empty_assignment_preserved",
            '{"msg": "missing PASSWORD="}',
            '{"msg": "missing PASSWORD="}',
            '{"msg": "missing PASSWORD="}',
            (),
        ),
        (
            "enclosing_shell_quote_after_empty_assignment_preserved",
            'echo "missing PASSWORD=" && echo ok',
            'echo "missing PASSWORD=" && echo ok',
            'echo "missing PASSWORD=" && echo ok',
            (),
        ),
        (
            "non_sensitive_unmatched_quote_unchanged",
            'NOTE="example-value\\"',
            'NOTE="example-value\\"',
            'NOTE="example-value\\"',
            (),
        ),
        (
            "multiline_dq_secret_closed_next_line",
            'PASSWORD="abc\ndef999" rest',
            "PASSWORD=[REDACTED] rest",
            "PASSWORD=[REDACTED] rest",
            ("abc", "def999"),
        ),
        (
            "multiline_dq_secret_in_error_prose",
            'Error: env PASSWORD="hunter2\nsecondline999" was rejected',
            "Error: env PASSWORD=[REDACTED] was rejected",
            "Error: env PASSWORD=[REDACTED] was rejected",
            ("hunter2", "secondline999"),
        ),
        (
            "multiline_sq_secret_closed_next_line",
            "client_secret='abc\ndef999'",
            "client_secret=[REDACTED]",
            "client_secret=[REDACTED]",
            ("abc", "def999"),
        ),
        (
            "multiline_cli_dq_secret_closed_next_line",
            '--password "abc\ndef999"',
            "--password [REDACTED]",
            "--password [REDACTED]",
            ("abc", "def999"),
        ),
        (
            "multiline_dq_secret_crlf",
            'PASSWORD="abc\r\ndef999" rest',
            "PASSWORD=[REDACTED] rest",
            "PASSWORD=[REDACTED] rest",
            ("abc", "def999"),
        ),
        (
            "multiline_dq_secret_line_continuation_bs_nl",
            'API_KEY="abc\\\ndef999" rest',
            "API_KEY=[REDACTED] rest",
            "API_KEY=[REDACTED] rest",
            ("abc", "def999"),
        ),
        (
            "multiline_even_backslash_closed_preserves_rest",
            'PASSWORD="abc\\\\" next=ok',
            "PASSWORD=[REDACTED] next=ok",
            "PASSWORD=[REDACTED] next=ok",
            ("abc",),
        ),
        (
            "unclosed_dq_does_not_swallow_unrelated_quoted_line",
            'PASSWORD="unclosed\nmsg="hello"',
            'PASSWORD=[REDACTED]\nmsg="hello"',
            'PASSWORD=[REDACTED] msg="hello"',
            ("unclosed",),
        ),
        (
            "multiline_closed_secret_preserves_same_line_empty_json_quote",
            'PASSWORD="abc\ndef999" {"msg": "missing TOKEN="}',
            'PASSWORD=[REDACTED] {"msg": "missing TOKEN="}',
            'PASSWORD=[REDACTED] {"msg": "missing TOKEN="}',
            ("abc", "def999"),
        ),
        (
            "multiline_shell_sq_wrapping_dq_secret",
            "sh -c 'PASSWORD=\"abc\ndef999\"' && echo ok",
            "sh -c 'PASSWORD=[REDACTED]' && echo ok",
            "sh -c 'PASSWORD=[REDACTED]' && echo ok",
            ("abc", "def999"),
        ),
        (
            "multiline_glued_closing_quote_before_sensitive_assignment",
            'PASSWORD="abc\ndef999secret"TOKEN="secondsecret"',
            "PASSWORD=[REDACTED]TOKEN=[REDACTED]",
            "PASSWORD=[REDACTED]TOKEN=[REDACTED]",
            ("abc", "def999secret", "secondsecret"),
        ),
        (
            "multiline_glued_closing_quote_before_safe_assignment",
            'PASSWORD="abc\ndef999secret"next_key=ok',
            "PASSWORD=[REDACTED]next_key=ok",
            "PASSWORD=[REDACTED]next_key=ok",
            ("abc", "def999secret"),
        ),
        (
            "multiline_glued_closing_quote_before_header",
            'PASSWORD="abc\ndef999secret"X-Api-Key: secret2',
            "PASSWORD=[REDACTED]X-Api-Key: [REDACTED]",
            "PASSWORD=[REDACTED]X-Api-Key: [REDACTED]",
            ("abc", "def999secret", "secret2"),
        ),
        (
            "unclosed_dq_does_not_false_close_on_next_line_quoted_assignment",
            'PASSWORD="unclosed\n"foo=bar"',
            'PASSWORD=[REDACTED]\n"foo=bar"',
            'PASSWORD=[REDACTED] "foo=bar"',
            ("unclosed",),
        ),
    )
    with tempfile.TemporaryDirectory(prefix="bqaa_unmatched_q_") as td:
      for label, raw, exp_rt, exp_rd, forbidden in cases:
        with self.subTest(unmatched_q=label):
          rt = sanitize.redact_text(raw)
          rd = sanitize.redact_diagnostic(raw, max_chars=500)
          sv = sanitize.sanitize_value({"line": raw})["line"]
          self.assertEqual(rt, exp_rt)
          self.assertEqual(sv, exp_rt)
          self.assertEqual(rd, exp_rd)
          self.assertEqual(sanitize.redact_text(rt), rt)
          self.assertEqual(sanitize.redact_diagnostic(rd, max_chars=500), rd)
          for secret in forbidden:
            self.assertNotIn(secret, rt)
            self.assertNotIn(secret, rd)
          sub_dir = Path(td) / label
          state_mod.append_error_log(sub_dir, raw)
          log_txt = (sub_dir / "errors.log").read_text(encoding="utf-8")
          for secret in forbidden:
            self.assertNotIn(secret, log_txt)

  def test_unclosed_quoted_secret_masks_first_line_and_preserves_next_line(
      self,
  ) -> None:
    """Intentional trade-off: an unclosed quoted secret with no closing quote
    anywhere masks its first line (`line_end`) while keeping a following
    `next_key=ok` line intact."""
    for label, raw, exp_rt, exp_rd, secret in (
        (
            "unclosed_dq_masks_first_line_only",
            'PASSWORD="unclosed_secret_123\nnext_key=ok',
            "PASSWORD=[REDACTED]\nnext_key=ok",
            "PASSWORD=[REDACTED] next_key=ok",
            "unclosed_secret_123",
        ),
        (
            "unclosed_sq_masks_first_line_only",
            "TOKEN='unclosed_secret_456\nnext_key=ok",
            "TOKEN=[REDACTED]\nnext_key=ok",
            "TOKEN=[REDACTED] next_key=ok",
            "unclosed_secret_456",
        ),
    ):
      with self.subTest(unclosed_tradeoff=label):
        rt = sanitize.redact_text(raw)
        sv = sanitize.sanitize_value({"msg": raw})["msg"]
        rd = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(rt, exp_rt)
        self.assertEqual(sv, exp_rt)
        self.assertEqual(rd, exp_rd)
        self.assertNotIn(secret, rt)
        self.assertNotIn(secret, rd)
        self.assertIn("next_key=ok", rt)
        self.assertIn("next_key=ok", rd)

  def test_quoted_bearer_nul_after_five_chars_redacted(self) -> None:
    """Quoted and unquoted Bearer/Basic values split by interior NULs (including
    after 5+ payload chars) are redacted across sanitize_value, redact_text, and
    redact_diagnostic while preserving following NUL-separated flags/assignments."""
    for label, raw, expected_rt, expected_rd, forbidden in (
        (
            "bearer_dq_5char_nul",
            'Bearer "abcde\x00fghijk"',
            "Bearer [REDACTED]",
            "Bearer [REDACTED]",
            ("abcde", "fghijk"),
        ),
        (
            "bearer_sq_5char_nul",
            "Bearer 'abcde\x00fghijk'",
            "Bearer [REDACTED]",
            "Bearer [REDACTED]",
            ("abcde", "fghijk"),
        ),
        (
            "basic_dq_5char_nul",
            'Basic "abcde\x00fghijk"',
            "Basic [REDACTED]",
            "Basic [REDACTED]",
            ("abcde", "fghijk"),
        ),
        (
            "auth_header_bearer_dq_5char_nul",
            'Authorization: Bearer "abcde\x00fghijk"',
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("abcde", "fghijk"),
        ),
        (
            "bearer_6char_prefix_nul_tail",
            "Bearer aaaaaa\x00SECRET_TAIL_999",
            "Bearer [REDACTED]",
            "Bearer [REDACTED]",
            ("aaaaaa", "SECRET_TAIL_999"),
        ),
        (
            "basic_7char_prefix_nul_tail",
            "Basic dXNlcjp\x00wYXNzOTk=",
            "Basic [REDACTED]",
            "Basic [REDACTED]",
            ("dXNlcjp", "wYXNzOTk"),
        ),
        (
            "bearer_dq_6char_prefix_nul_tail",
            'Bearer "abcdef\x00ghijkl99"',
            "Bearer [REDACTED]",
            "Bearer [REDACTED]",
            ("abcdef", "ghijkl99"),
        ),
        (
            "bearer_nul_tail_stops_before_nul_flag",
            "Bearer aaaaaa\x00SECRET_TAIL_999\x00--verbose",
            "Bearer [REDACTED]\x00--verbose",
            "Bearer [REDACTED] --verbose",
            ("aaaaaa", "SECRET_TAIL_999"),
        ),
        (
            "bearer_nul_tail_stops_before_nul_safe_kv",
            "Bearer aaaaaa\x00TAIL_XYZ_999\x00requests=7",
            "Bearer [REDACTED]\x00requests=7",
            "Bearer [REDACTED] requests=7",
            ("aaaaaa", "TAIL_XYZ_999"),
        ),
    ):
      with self.subTest(quoted_bearer=label):
        self.assertEqual(
            sanitize.sanitize_value({"message": raw}), {"message": expected_rt}
        )
        rt = sanitize.redact_text(raw)
        rd = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(rt, expected_rt)
        self.assertEqual(rd, expected_rd)
        self.assertEqual(sanitize.redact_text(rt), rt)
        self.assertEqual(sanitize.redact_diagnostic(rd, max_chars=500), rd)
        for sec in forbidden:
          self.assertNotIn(sec, rt)
          self.assertNotIn(sec, rd)
    # Prose control stays untouched.
    prose = 'Basic "getting started" guide\x00foo'
    self.assertEqual(sanitize.redact_text(prose), prose)
    # Deterministic O(n) linear scaling on repeated NULs inside a Bearer token
    # (2k -> 8k, 4x step) using work counters (including dual-view strings)
    # instead of wall-clock margins.
    def _measure_bearer_nul_work(count: int) -> tuple[int, str]:
      wp = _WorkStr("Bearer " + ("a\x00" * count) + "z")
      orig_build_views = sanitize._build_views
      views: list[tuple[_WorkStr, _WorkStr]] = []

      def _counting_views(
          s: str,
      ) -> tuple[str, str, list[int], list[int], frozenset[int]]:
        c, sp, c2o, s2c, bounds = orig_build_views(s)
        wc, wsp = _WorkStr(c), _WorkStr(sp)
        views.append((wc, wsp))
        return wc, wsp, c2o, s2c, bounds

      c_val = _CountingRegex(sanitize._BEARER_BASIC_VAL_RE)
      c_re = _CountingRegex(sanitize._BEARER_BASIC_RE)
      c_hdr = _CountingRegex(sanitize._SENSITIVE_HEADER_RE)
      orig_hws = sanitize._is_horiz_ws
      hws_calls = [0]

      def _wrap_hws(ch: str) -> bool:
        hws_calls[0] += 1
        return orig_hws(ch)

      with mock.patch.object(sanitize, "_build_views", side_effect=_counting_views), \
          mock.patch.object(sanitize, "_BEARER_BASIC_VAL_RE", c_val), \
          mock.patch.object(sanitize, "_BEARER_BASIC_RE", c_re), \
          mock.patch.object(sanitize, "_SENSITIVE_HEADER_RE", c_hdr), \
          mock.patch.object(sanitize, "_is_horiz_ws", side_effect=_wrap_hws):
        out = sanitize.redact_text(wp)
      view_find_work = sum(
          wc.find_calls + wc.find_scanned_chars + wsp.find_calls + wsp.find_scanned_chars
          for wc, wsp in views
      )
      work = (
          wp.find_calls
          + wp.find_scanned_chars
          + view_find_work
          + c_val.calls
          + c_val.matched_chars
          + c_val.window_chars
          + c_re.calls
          + c_re.matched_chars
          + c_re.window_chars
          + c_hdr.calls
          + c_hdr.matched_chars
          + c_hdr.window_chars
          + hws_calls[0]
      )
      return work, out

    w_small, out_small = _measure_bearer_nul_work(2_000)
    w_med, out_med = _measure_bearer_nul_work(8_000)
    w_large, out_large = _measure_bearer_nul_work(32_000)
    self.assertEqual(out_small, "Bearer [REDACTED]")
    self.assertEqual(out_med, "Bearer [REDACTED]")
    self.assertEqual(out_large, "Bearer [REDACTED]")
    self.assertGreater(w_small, 0)
    self.assertGreater(w_med, 0)
    self.assertGreater(w_large, 0)
    self.assertLessEqual(
        w_med / w_small,
        5.5,
        f"Non-linear Bearer NUL scaling (2k->8k): w2k={w_small} w8k={w_med}",
    )
    self.assertLessEqual(
        w_large / w_med,
        5.5,
        f"Non-linear Bearer NUL scaling (8k->32k): w8k={w_med} w32k={w_large}",
    )
    self.assertLessEqual(
        w_large,
        32_000 * 32,
        f"Bearer NUL work exceeded linear ceiling: w32k={w_large}",
    )

  def test_unicode_line_separators_and_inline_curl_header_flags(self) -> None:
    """U+2028/U+2029 terminate header lines and same-line `-H`/`--header`
    stops an unquoted header before the next sensitive header cleanly."""
    for label, raw, expected, forbidden in (
        (
            "u2028_line_separator_preserves_requests",
            "X-Api-Key: secret_val_123\u2028requests=7",
            "X-Api-Key: [REDACTED]\u2028requests=7",
            ("secret_val_123",),
        ),
        (
            "u2028_line_separator_bare_auth_secret_preserves_requests",
            "Authorization: secret\u2028requests=7",
            "Authorization: [REDACTED]\u2028requests=7",
            ("secret",),
        ),
        (
            "u2028_line_separator_bare_auth_alnum_secret_preserves_requests",
            "Authorization: secret123\u2028requests=7",
            "Authorization: [REDACTED]\u2028requests=7",
            ("secret123",),
        ),
        (
            "u2029_paragraph_separator_preserves_requests",
            "X-Api-Key: secret_val_123\u2029requests=7",
            "X-Api-Key: [REDACTED]\u2029requests=7",
            ("secret_val_123",),
        ),
        (
            "u2028_resets_unclosed_quote_before_header",
            'unclosed "quote\u2028X-Api-Key: secret_val_123\u2028requests=7',
            'unclosed "quote\u2028X-Api-Key: [REDACTED]\u2028requests=7',
            ("secret_val_123",),
        ),
        (
            "inline_short_H_bearer_short_tok",
            "X-Api-Key: secret -H Authorization: Bearer tok",
            "X-Api-Key: [REDACTED] -H Authorization: [REDACTED]",
            ("secret", "tok"),
        ),
        (
            "inline_short_H_bearer_long_tok",
            "X-Api-Key: secret -H Authorization: Bearer tok123456",
            "X-Api-Key: [REDACTED] -H Authorization: Bearer [REDACTED]",
            ("secret", "tok123456"),
        ),
        (
            "inline_long_header_flag_bearer",
            "X-Api-Key: secret --header Authorization: Bearer tok123456",
            "X-Api-Key: [REDACTED] --header Authorization: Bearer [REDACTED]",
            ("secret", "tok123456"),
        ),
        (
            "inline_short_H_quoted_second_header",
            'X-Api-Key: secret -H "Authorization: Bearer tok123456"',
            'X-Api-Key: [REDACTED] -H "Authorization: Bearer [REDACTED]"',
            ("secret", "tok123456"),
        ),
        (
            "inline_long_header_eq_quoted_cookie",
            'X-Api-Key: secret --header="Cookie: sid=mysecret999"',
            'X-Api-Key: [REDACTED] --header="Cookie: sid=[REDACTED]"',
            ("secret", "mysecret999"),
        ),
        (
            "inline_bearer_then_H_api_key",
            "Authorization: Bearer tok123456 -H X-Api-Key: secret2",
            "Authorization: Bearer [REDACTED] -H X-Api-Key: [REDACTED]",
            ("tok123456", "secret2"),
        ),
        (
            "non_header_H_in_value_still_redacted_closed",
            "X-Api-Key: abc -H not_a_header_secret",
            "X-Api-Key: [REDACTED]",
            ("abc", "not_a_header_secret"),
        ),
        # Non-regression leak guards: U+2028/U+2029 inside quotes, JSON/Python
        # mappings, or after bare schemes must remain fully redacted when
        # unquoted U+2028/U+2029 header termination is active.
        (
            "u2028_inside_quoted_curl_header_fully_redacted",
            "curl -H 'X-Api-Key:\u2028abcdef1234567890'",
            "curl -H 'X-Api-Key:[REDACTED]'",
            ("abcdef1234567890",),
        ),
        (
            "u2028_after_bare_bearer_scheme_fully_redacted",
            "Authorization: Bearer\u2028abcdef1234567890",
            "Authorization: [REDACTED]",
            ("abcdef1234567890",),
        ),
        (
            "u2028_after_bare_bearer_then_second_u2028_preserves_requests",
            "Authorization: Bearer\u2028abcdef1234567890\u2028requests=7",
            "Authorization: [REDACTED]\u2028requests=7",
            ("abcdef1234567890",),
        ),
        (
            "u2028_inside_json_auth_header_fully_redacted",
            '{"Authorization": "Bearer abc\u2028def123456"}',
            '{"Authorization": "[REDACTED]"}',
            ("abc", "def123456"),
        ),
        (
            "u2028_inside_dq_env_assignment_fully_redacted",
            'PASSWORD="abc\u2028def999"',
            "PASSWORD=[REDACTED]",
            ("abc", "def999"),
        ),
        (
            "u2028_inside_sq_env_assignment_fully_redacted",
            "token='abc\u2028def999'",
            "token=[REDACTED]",
            ("abc", "def999"),
        ),
        (
            "u2028_inside_dq_cli_flag_fully_redacted",
            '--api-key "abc\u2028def999"',
            "--api-key [REDACTED]",
            ("abc", "def999"),
        ),
        (
            "u2028_inside_py_mapping_cookie_fully_redacted",
            "headers={'Cookie': 'sid=abc\u2028def999'}",
            "headers={'Cookie': 'sid=[REDACTED]'}",
            ("abc", "def999"),
        ),
        (
            "u2028_inside_unclosed_same_record_quoted_header_fully_redacted",
            '\u2028curl -H "Authorization: Bearer abc\u2028def123456',
            '\u2028curl -H "Authorization: [REDACTED]',
            ("abc", "def123456"),
        ),
        (
            "u2028_after_opening_dq_in_header_value",
            'X-Api-Key: "\u2028SEKa1"',
            'X-Api-Key: "[REDACTED]"',
            ("SEKa1",),
        ),
        (
            "u2028_inside_quoted_authorization_bearer_value",
            'Authorization: "Bearer\u2028SEKa1"',
            'Authorization: "[REDACTED]"',
            ("SEKa1",),
        ),
        (
            "u2028_mid_quoted_x_api_key_value",
            'X-Api-Key: "SEKa1\u2028SEKb2"',
            'X-Api-Key: "[REDACTED]"',
            ("SEKa1", "SEKb2"),
        ),
        (
            "u2028_mid_single_quoted_x_api_key_value",
            "X-Api-Key: 'a\u2028b'",
            "X-Api-Key: '[REDACTED]'",
            ("b",),
        ),
        (
            "u2028_inside_bearer_quoted_token_value",
            'Authorization: Bearer "a\u2028b"',
            "Authorization: [REDACTED]",
            ("b",),
        ),
        (
            "u2029_mid_quoted_x_auth_token_value",
            'X-Auth-Token: "a\u2029b"',
            'X-Auth-Token: "[REDACTED]"',
            ("b",),
        ),
        (
            "u2028_inside_curl_unquoted_flag_quoted_value",
            'curl -H X-Api-Key: "a\u2028b"',
            'curl -H X-Api-Key: "[REDACTED]"',
            ("b",),
        ),
        (
            "u2028_inside_quoted_value_followed_by_inline_H_header",
            'X-Api-Key: "a\u2028b" -H Authorization: Bearer c',
            'X-Api-Key: "[REDACTED]" -H Authorization: [REDACTED]',
            ("b", "Bearer c"),
        ),
        (
            "u2028_inside_quoted_value_then_outer_u2028_preserves_requests",
            'X-Api-Key: "a\u2028b"\u2028requests=7',
            'X-Api-Key: "[REDACTED]"\u2028requests=7',
            ("b",),
        ),
        (
            "u2028_after_unclosed_empty_dq_header_value",
            'X-Api-Key: "\u2028SEKa1',
            "X-Api-Key: [REDACTED]",
            ("SEKa1",),
        ),
    ):
      with self.subTest(case=label):
        out = sanitize.redact_text(raw)
        self.assertEqual(out, expected)
        self.assertEqual(
            sanitize.sanitize_value({"cmd": raw})["cmd"], expected
        )
        for secret in forbidden:
          self.assertNotIn(secret, out)
        idem = sanitize.SanitizeStats()
        self.assertEqual(sanitize.redact_text(out, stats=idem), out)
        self.assertEqual(idem.redactions, 0)
        if label.startswith(("u2028_line_", "u2029_paragraph_", "u2028_resets_", "u2028_after_opening_", "u2028_inside_quoted_", "u2028_mid_", "u2028_inside_bearer_", "u2029_mid_", "u2028_inside_curl_", "u2028_after_unclosed_")):
          rd = sanitize.redact_diagnostic(raw, max_chars=500)
          for secret in forbidden:
            self.assertNotIn(secret, rd)
          self.assertEqual(
              rd, " ".join(expected.replace("\u2028", " ").replace("\u2029", " ").split())
          )
          rd2 = sanitize.redact_diagnostic(rd, max_chars=500)
          for secret in forbidden:
            self.assertNotIn(secret, rd2)
          self.assertEqual(rd2, rd)

    # Diagnostic pass-2 idempotence after U+2028 header lines with safe trailing
    # fields, plus zero-leak negative controls on obs-fold continuations,
    # Cookie headers, lowercase [redacted], trailing NULs, and secret tails.
    for label, raw, expected in (
        (
            "diag_pass2_bearer_u2028_requests",
            "Authorization: Bearer secret123\u2028requests=7",
            "Authorization: Bearer [REDACTED] requests=7",
        ),
        (
            "diag_pass2_bare_auth_u2028_requests",
            "Authorization: secret\u2028requests=7",
            "Authorization: [REDACTED] requests=7",
        ),
        (
            "diag_pass2_bare_auth_alnum_u2028_requests",
            "Authorization: secret123\u2028requests=7",
            "Authorization: [REDACTED] requests=7",
        ),
        (
            "diag_pass2_bare_auth_lf_requests",
            "Authorization: secret\nrequests=7",
            "Authorization: [REDACTED] requests=7",
        ),
        (
            "diag_pass2_bare_auth_alnum_lf_requests",
            "Authorization: secret123\nrequests=7",
            "Authorization: [REDACTED] requests=7",
        ),
        (
            "diag_pass2_custom_auth_u2028_requests",
            "Authorization: CustomScheme secret123\u2028requests=7",
            "Authorization: [REDACTED] requests=7",
        ),
        (
            "diag_pass2_x_api_key_u2028_status_req",
            "X-Api-Key: secret123\u2028status=401 request_id=req-17",
            "X-Api-Key: [REDACTED] status=401 request_id=req-17",
        ),
        (
            "diag_pass2_auth_status_200_preserved",
            "Authorization: [REDACTED] status=200",
            "Authorization: [REDACTED] status=200",
        ),
        (
            "diag_pass2_custom_u2028_status_401_preserved",
            "Authorization: Custom\u2028status=401",
            "Authorization: [REDACTED] status=401",
        ),
        (
            "diag_pass2_x_api_key_u2028_request_id_oauth_redacted_idempotent",
            "X-Api-Key: secret123\u2028request_id="
            + "ya29"
            + ".a0AfB_byC1234567890abcdef1234567890",
            "X-Api-Key: [REDACTED] request_id=[REDACTED:google-oauth-token]",
        ),
        (
            "diag_pass2_auth_request_id_redacted_label_preserved",
            "Authorization: [REDACTED] request_id=[REDACTED:google-oauth-token]",
            "Authorization: [REDACTED] request_id=[REDACTED:google-oauth-token]",
        ),
        (
            "diag_pass2_redacted_header_extra_secret_tail_still_masked",
            "Authorization: [REDACTED] EXTRA_SECRET_TAIL",
            "Authorization: [REDACTED]",
        ),
        (
            "diag_pass2_redacted_header_sensitive_kv_still_masked",
            "X-Api-Key: [REDACTED] token=SECRET_2",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "diag_pass2_redacted_header_mixed_safe_and_secret_tail_still_masked",
            "X-Api-Key: [REDACTED] requests=7 EXTRA_SECRET",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "diag_pass2_redacted_header_non_allowlisted_otp_masked",
            "Authorization: [REDACTED] otp=123456",
            "Authorization: [REDACTED]",
        ),
        (
            "diag_pass2_redacted_bearer_non_allowlisted_k_masked",
            "Authorization: Bearer [REDACTED] k=ZZSECRET99",
            "Authorization: [REDACTED]",
        ),
        (
            "diag_pass2_redacted_header_non_numeric_requests_masked",
            "Authorization: [REDACTED] requests=ZZSECRET99",
            "Authorization: [REDACTED]",
        ),
        (
            "diag_pass2_redacted_header_non_numeric_duration_ms_masked",
            "Authorization: [REDACTED] duration_ms=ZZSECRET99",
            "Authorization: [REDACTED]",
        ),
        (
            "diag_pass2_redacted_header_signature_kv_masked",
            "Authorization: [REDACTED] Signature=abcdef0123456789",
            "Authorization: [REDACTED]",
        ),
        (
            "diag_pass2_redacted_x_api_key_mac_kv_masked",
            "X-Api-Key: [REDACTED] mac=ZZSECRET99",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "diag_pass2_redacted_header_six_digit_code_otp_masked",
            "Authorization: [REDACTED] code=123456",
            "Authorization: [REDACTED]",
        ),
        (
            "diag_pass2_redacted_header_opaque_request_id_masked",
            "Authorization: [REDACTED] request_id=ZZSECRET99",
            "Authorization: [REDACTED]",
        ),
        (
            "diag_pass2_redacted_header_request_id_oauth_masked",
            "Authorization: [REDACTED] request_id="
            + "ya29"
            + ".a0AfB_byC1234567890abcdef1234567890",
            "Authorization: [REDACTED]",
        ),
        (
            "diag_pass2_redacted_header_request_id_redacted_suffix_masked",
            "Authorization: [REDACTED] request_id=[REDACTED]extra",
            "Authorization: [REDACTED]",
        ),
        (
            "diag_pass2_redacted_header_non_allowlisted_redacted_otp_masked",
            "Authorization: [REDACTED] otp=[REDACTED]",
            "Authorization: [REDACTED]",
        ),
        (
            "diag_pass2_cookie_fails_closed_on_second_cookie",
            "Cookie: a=[REDACTED] sid=abc123secret",
            "Cookie: a=[REDACTED]",
        ),
        (
            "diag_pass2_lowercase_redacted_fails_closed",
            "Authorization: [redacted] requests=7 x=SECRETLOW",
            "Authorization: [REDACTED]",
        ),
        (
            "diag_pass2_trailing_nul_after_safe_kv_fails_closed",
            "Authorization: [REDACTED] requests=7\x00SECRETNUL",
            "Authorization: [REDACTED]",
        ),
        (
            "diag_obs_fold_lf_tab_after_redacted_safe_kv_masked",
            "Authorization: [REDACTED] requests=7\n\tSECRETCONT",
            "Authorization: [REDACTED]",
        ),
        (
            "diag_obs_fold_crlf_tab_after_redacted_safe_kv_masked",
            "Authorization: [REDACTED] requests=7\r\n\tSECRETCONT",
            "Authorization: [REDACTED]",
        ),
        (
            "diag_obs_fold_u2028_tab_after_redacted_safe_kv_masked",
            "Authorization: [REDACTED] requests=7\u2028\tSECRETCONT",
            "Authorization: [REDACTED]",
        ),
        (
            "diag_obs_fold_lf_spaces_after_redacted_safe_kv_masked",
            "Authorization: [REDACTED] requests=7\n  SECRETCONT",
            "Authorization: [REDACTED]",
        ),
        (
            "diag_obs_fold_proxy_auth_bearer_after_redacted_safe_kv_masked",
            "Proxy-Authorization: Bearer [REDACTED] status=401\n  SECRETCONT",
            "Proxy-Authorization: [REDACTED]",
        ),
        (
            "diag_obs_fold_quoted_x_api_key_after_redacted_safe_kv_masked",
            'X-Api-Key: "[REDACTED]" request_id=req-17\n\tSECRETCONT',
            "X-Api-Key: [REDACTED]",
        ),
    ):
      with self.subTest(diag_u2028_pass2=label):
        p1 = sanitize.redact_diagnostic(raw, max_chars=500)
        p2 = sanitize.redact_diagnostic(p1, max_chars=500)
        self.assertEqual(p1, expected)
        self.assertEqual(p2, expected)
        if label.startswith("diag_pass2_redacted_"):
          self.assertEqual(sanitize.redact_text(raw), expected)
          self.assertEqual(
              sanitize.sanitize_value({"cmd": raw})["cmd"], expected
          )

    # Multi-line HTTP 401 dump with obs-fold continuation after [REDACTED]
    # must never leak the continuation secret on Pass 1 or Pass 2.
    http_401_obs = (
        "HTTP/1.1 401\r\n"
        "Authorization: Bearer [REDACTED] requests=7\r\n"
        " continuationSECRET\r\n"
        "X-Next: ok"
    )
    obs_p1 = sanitize.redact_diagnostic(http_401_obs, max_chars=500)
    obs_p2 = sanitize.redact_diagnostic(obs_p1, max_chars=500)
    self.assertNotIn("continuationSECRET", obs_p1)
    self.assertNotIn("continuationSECRET", obs_p2)
    self.assertIn("Authorization: [REDACTED]", obs_p1)

    # Cookie headers intentionally skip the already-redacted safe-kv clamp on
    # Pass 2 so a trailing cookie assignment after an earlier redacted cookie
    # fails closed instead of leaking; pin Pass 1 vs Pass 2 explicitly.
    cookie_u2028 = "Cookie: sid=secret123\u2028requests=7"
    self.assertEqual(
        sanitize.redact_text(cookie_u2028),
        "Cookie: sid=[REDACTED]\u2028requests=7",
    )
    self.assertEqual(
        sanitize.sanitize_value({"cmd": cookie_u2028})["cmd"],
        "Cookie: sid=[REDACTED]\u2028requests=7",
    )
    cookie_p1 = sanitize.redact_diagnostic(cookie_u2028, max_chars=500)
    cookie_p2 = sanitize.redact_diagnostic(cookie_p1, max_chars=500)
    self.assertEqual(cookie_p1, "Cookie: sid=[REDACTED] requests=7")
    self.assertEqual(cookie_p2, "Cookie: sid=[REDACTED]")
    self.assertNotIn("secret123", cookie_p1)
    self.assertNotIn("secret123", cookie_p2)

    # Fail-closed bare-scheme U+2028/newline guards: known HTTP auth schemes,
    # non-allow-listed keys (such as otp/k/id/keyId/mac), non-numeric values,
    # trailing same-line secrets, and following obs-fold or bare secret lines
    # must never leak across redact_text, sanitize_value, or redact_diagnostic.
    for label, raw, forbidden in (
        (
            "custom_scheme_u2028_non_allowlisted_k",
            "Authorization: CustomScheme\u2028k=secret",
            ("k=secret", "secret"),
        ),
        (
            "bearer_u2028_known_scheme_fails_closed_even_on_numeric_requests",
            "Authorization: Bearer\u2028requests=7",
            ("requests=7",),
        ),
        (
            "bearer_u2028_non_numeric_requests_value",
            "Authorization: Bearer\u2028requests=SECRETV",
            ("SECRETV",),
        ),
        (
            "bearer_u2028_requests_with_same_line_secret",
            "Authorization: Bearer\u2028requests=7 SECRETSAME",
            ("SECRETSAME",),
        ),
        (
            "signature_u2028_keyid_and_signature",
            'Authorization: Signature\u2028keyId="rsa-key-1",signature="SECRETSIG"',
            ("SECRETSIG",),
        ),
        (
            "hawk_u2028_id_and_mac",
            'Authorization: Hawk\u2028id="dh37", mac="SECRETMAC"',
            ("SECRETMAC",),
        ),
        (
            "bearer_u2028_non_numeric_status_secret",
            "Authorization: Bearer\u2028status=SECRETST",
            ("SECRETST",),
        ),
        (
            "bearer_u2028_status401_with_same_line_secret",
            "Authorization: Bearer\u2028status=401 SECRETSAME",
            ("SECRETSAME",),
        ),
        (
            "bearer_u2028_status401_followed_by_obs_fold",
            "Authorization: Bearer\u2028status=401\u2028\tSECRETFOLD",
            ("SECRETFOLD",),
        ),
        (
            "custom_u2028_non_allowlisted_numeric_otp",
            "Authorization: Custom\u2028otp=123456",
            ("123456",),
        ),
        (
            "custom_lf_non_allowlisted_numeric_otp",
            "Authorization: Custom\notp=123456",
            ("123456",),
        ),
        (
            "bare_otp_u2028_six_digit_code_fails_closed",
            "Authorization: OTP\u2028code=123456",
            ("123456",),
        ),
        (
            "proxy_basic_u2028_requests_then_u2028_b64_secret",
            "Proxy-Authorization: Basic\u2028requests=7\u2028dXNlcjpwYXNz",
            ("dXNlcjpwYXNz",),
        ),
        (
            "bearer_u2028_requests_then_lf_secret",
            "Authorization: Bearer\u2028requests=7\nSECRETNL",
            ("SECRETNL",),
        ),
        (
            "bearer_u2028_requests_then_u2028_tab_fold_secret",
            "Authorization: Bearer\u2028requests=7\u2028\tSECRETFOLD",
            ("SECRETFOLD",),
        ),
        (
            "bare_secret_u2028_requests_then_u2028_tab_fold_secret",
            "Authorization: secret\u2028requests=7\u2028\tSECRETFOLD",
            ("SECRETFOLD",),
        ),
        (
            "bare_secret_u2028_requests_then_u2028_bare_secret",
            "Authorization: secret\u2028requests=7\u2028SECRETFOLD",
            ("SECRETFOLD",),
        ),
    ):
      with self.subTest(bare_auth_fail_closed=label):
        rt = sanitize.redact_text(raw)
        sv = sanitize.sanitize_value({"cmd": raw})["cmd"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rd2, rd1)
        for secret in forbidden:
          self.assertNotIn(secret, rt)
          self.assertNotIn(secret, sv)
          self.assertNotIn(secret, rd1)
          self.assertNotIn(secret, rd2)

    # Deterministic linear-time ReDoS guard: interior spaces/tabs followed by a
    # non-whitespace tail after sensitive headers, and repeated U+2028 separators
    # after empty/scheme/trailing-'=' header prefixes, must scale linearly
    # (2k -> 8k, 4x step) without quadratic blowups.
    def _measure_redos_work(payload: str) -> tuple[int, str]:
      wp = _WorkStr(payload)
      c_hdr = _CountingRegex(sanitize._SENSITIVE_HEADER_RE)
      c_hdr_w = _CountingRegex(sanitize._SENSITIVE_HEADER_WRAPPED_RE)
      c_b = _CountingRegex(sanitize._BEARER_BASIC_RE)
      c_bv = _CountingRegex(sanitize._BEARER_BASIC_VAL_RE)
      orig_hws = sanitize._is_horiz_ws
      orig_stop = sanitize._header_value_stop
      counts = [0, 0]

      def _wrap_hws(ch: str) -> bool:
        counts[0] += 1
        return orig_hws(ch)

      def _wrap_stop(
          text: str,
          start: int,
          stop: int,
          *args: object,
          **kwargs: object,
      ) -> int:
        res = orig_stop(text, start, stop, *args, **kwargs)
        counts[1] += 1 + max(0, stop - start)
        return res

      with mock.patch.object(sanitize, "_SENSITIVE_HEADER_RE", c_hdr), \
          mock.patch.object(sanitize, "_SENSITIVE_HEADER_WRAPPED_RE", c_hdr_w), \
          mock.patch.object(sanitize, "_BEARER_BASIC_RE", c_b), \
          mock.patch.object(sanitize, "_BEARER_BASIC_VAL_RE", c_bv), \
          mock.patch.object(sanitize, "_is_horiz_ws", side_effect=_wrap_hws), \
          mock.patch.object(sanitize, "_header_value_stop", side_effect=_wrap_stop):
        out = sanitize.redact_text(wp)
      work = (
          wp.find_calls
          + wp.find_scanned_chars
          + c_hdr.calls
          + c_hdr.matched_chars
          + c_hdr.window_chars
          + c_hdr_w.calls
          + c_hdr_w.matched_chars
          + c_hdr_w.window_chars
          + c_b.calls
          + c_b.matched_chars
          + c_b.window_chars
          + c_bv.calls
          + c_bv.matched_chars
          + c_bv.window_chars
          + counts[0]
          + counts[1]
      )
      return work, out

    redos_builders = (
        ("auth_spaces", lambda n: "Authorization: Bearer abcdefgh" + (" " * n) + "x", "abcdefgh"),
        ("auth_tabs", lambda n: "Authorization: Bearer abcdefgh" + ("\t" * n) + "x", "abcdefgh"),
        ("set_cookie_spaces", lambda n: "Set-Cookie: sid=1" + (" " * n) + "x", "sid=1"),
        ("set_cookie_tabs", lambda n: "Set-Cookie: sid=1" + ("\t" * n) + "x", "sid=1"),
        ("cookie_spaces", lambda n: "Cookie: a=" + (" " * n) + "x", ""),
        ("cookie_tabs", lambda n: "Cookie: a=" + ("\t" * n) + "x", ""),
        ("x_api_key_u2028", lambda n: "X-Api-Key: " + ("\u2028" * n), ""),
        ("bearer_u2028", lambda n: "Authorization: Bearer" + ("\u2028" * n), ""),
        ("cookie_eq_u2028", lambda n: "Cookie: a=" + ("\u2028" * n), ""),
    )
    for label, builder, secret in redos_builders:
      with self.subTest(redos=label):
        w_small, _ = _measure_redos_work(builder(2_000))
        w_med, _ = _measure_redos_work(builder(8_000))
        w_large, out_rt = _measure_redos_work(builder(32_000))
        self.assertGreater(w_small, 0)
        self.assertGreater(w_med, 0)
        self.assertGreater(w_large, 0)
        self.assertLessEqual(
            w_med / w_small,
            5.5,
            f"redact_text non-linear scaling (2k->8k) on {label}: w2k={w_small} w8k={w_med}",
        )
        self.assertLessEqual(
            w_large / w_med,
            5.5,
            f"redact_text non-linear scaling (8k->32k) on {label}: w8k={w_med} w32k={w_large}",
        )
        self.assertLessEqual(
            w_large,
            32_000 * 32,
            f"redact_text work exceeded linear ceiling on {label}: w32k={w_large}",
        )
        out_sv = sanitize.sanitize_value({"line": builder(8_000)}, max_chars=0)["line"]
        if secret:
          self.assertNotIn(secret, out_rt)
          self.assertNotIn(secret, out_sv)

  def test_row_path_redacts_wrapped_header_continuations_and_preserves_prose(
      self,
  ) -> None:
    """Row-path redaction (redact_text, sanitize_string, sanitize_value) folds
    wrapped HTTP header continuations without over-redacting normal prose."""
    wrapped_bearer = sanitize.sanitize_value(
        {"output": "Authorization: Bearer\n  SECRET_TOK_WRAP_1\nstatus=200"}
    )
    self.assertNotIn("SECRET_TOK_WRAP_1", wrapped_bearer["output"])
    self.assertIn("Authorization: Bearer\n  [REDACTED]", wrapped_bearer["output"])
    self.assertIn("status=200", wrapped_bearer["output"])

    wrapped_cookie = sanitize.sanitize_value(
        {"output": "Cookie:\n  sid=SECRET_VAL_1; other=SECRET_VAL_2\nstatus=200"}
    )
    self.assertNotIn("SECRET_VAL_1", wrapped_cookie["output"])
    self.assertNotIn("SECRET_VAL_2", wrapped_cookie["output"])
    self.assertIn("sid=[REDACTED]; other=[REDACTED]", wrapped_cookie["output"])
    self.assertIn("status=200", wrapped_cookie["output"])

    wrapped_key = sanitize.sanitize_string(
        "X-Api-Key:\n  SECRET_KEY_WRAP_3\nnext=ok"
    )
    self.assertNotIn("SECRET_KEY_WRAP_3", wrapped_key)
    self.assertIn("next=ok", wrapped_key)

    wrapped_tab_key = sanitize.redact_text("X-Api-Key:\n\tSECRET_TAB_KEY_4\nnext=ok")
    self.assertNotIn("SECRET_TAB_KEY_4", wrapped_tab_key)
    self.assertIn("next=ok", wrapped_tab_key)

    # Column-0 and equal-indent credential-shaped continuations using
    # prefix-free tokens (not matched standalone by generic token detectors)
    # must fold and redact cleanly on the row path and redact_diagnostic.
    hex32 = "3f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c"
    hex32_b = "9c8b7a6f5e4d3c2b1a0f9e8d7c6b5a49"
    hex40 = "3f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c11223344"
    hex64 = hex32 + "a1b2c3d4e5f60718293a4b5c6d7e8f90"
    alpha16 = "abcdefghijklmnop"
    b64_neg = "YIIFhQYGKwYBBQUCoIIFeTCCBXWgJDAiBgkqhkiC9xIBAgIG"
    digest_resp = "9c8b7a6f5e4d3c2b1a0f9e8d7c6b5a49"
    # Verify standalone prefix-free secrets are NOT redacted without header context.
    for standalone in (hex32, hex32_b, hex40, hex64, alpha16, b64_neg, digest_resp):
      self.assertEqual(sanitize.redact_text(standalone), standalone)

    short_jwt = (
        "eyJhbGciOi"
        + "JIUzI1NiIsInR5cCI6IkpXVCJ9."
        + "eyJzdWIiOi"
        + "IxMjM0NTY3ODkwIn0."
        + "sig"
    )
    self.assertEqual(sanitize.redact_text(short_jwt), short_jwt)
    wrapped_short_jwt = sanitize.redact_text(
        f"Authorization: Bearer\n{short_jwt}\nstatus=200"
    )
    self.assertNotIn(short_jwt, wrapped_short_jwt)
    self.assertIn("Authorization: Bearer\n[REDACTED]", wrapped_short_jwt)
    self.assertIn("status=200", wrapped_short_jwt)

    full_jwt = (
        "eyJhbGciOi"
        + "JIUzI1NiJ9."
        + "eyJzdWIiOi"
        + "IxMjM0NTY3ODkwIn0."
        + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    wrapped_full_jwt = sanitize.redact_text(
        f"Authorization: Bearer\n{full_jwt}\nstatus=200"
    )
    self.assertNotIn(full_jwt, wrapped_full_jwt)
    self.assertIn("Authorization: Bearer\n[REDACTED:jwt]", wrapped_full_jwt)
    self.assertIn("status=200", wrapped_full_jwt)

    col0_cookie = sanitize.redact_text("Cookie:\nsid=SECRET_COL0_1; other=SECRET_COL0_2\nstatus=200")
    self.assertNotIn("SECRET_COL0_1", col0_cookie)
    self.assertNotIn("SECRET_COL0_2", col0_cookie)
    self.assertIn("sid=[REDACTED]; other=[REDACTED]", col0_cookie)
    self.assertIn("status=200", col0_cookie)

    col0_cred_cases = (
        ("col0_x_api_key_hex32", f"X-Api-Key:\n{hex32}\nstatus=200", hex32, "status=200"),
        ("col0_x_api_key_alpha16", f"X-Api-Key:\n{alpha16}\nstatus=200", alpha16, "status=200"),
        ("col0_x_api_key_token_hex32", f"X-Api-Key:\nToken {hex32}", hex32, ""),
        ("col0_x_api_key_token_alpha16", f"X-Api-Key:\nToken {alpha16}", alpha16, ""),
        ("col0_auth_token_scheme", f"Authorization:\nToken {hex32}", hex32, ""),
        ("col0_auth_token_alpha16", f"Authorization:\nToken {alpha16}", alpha16, ""),
        ("col0_auth_lowercase_token_hex40", f"Authorization:\ntoken {hex40}", hex40, ""),
        ("equal_indent_auth_token", f"   Authorization:\n   Token {hex32}", hex32, ""),
        ("doubly_wrapped_bearer", f"Authorization:\nBearer\n{hex32}", hex32, ""),
        ("doubly_wrapped_basic", f"Authorization:\nBasic\n{hex32}", hex32, ""),
        ("doubly_wrapped_token", f"Authorization:\nToken\n{hex32}", hex32, ""),
        ("doubly_wrapped_custom_scheme", f"Authorization:\nCustom\n{hex32}", hex32, ""),
        ("doubly_wrapped_alpha16", f"Authorization:\nBearer\n{alpha16}", alpha16, ""),
        ("doubly_wrapped_equal_indent", f"   Authorization:\n   Bearer\n   {hex32}", hex32, ""),
        ("doubly_wrapped_proxy_bearer", f"Proxy-Authorization:\nBearer\n{hex32}", hex32, ""),
        (
            "doubly_wrapped_bearer_preserves_line4_prose",
            f"Authorization:\nBearer\n{hex32}\nplease retry the request",
            hex32,
            "please retry the request",
        ),
        ("col0_proxy_auth_bot", f"Proxy-Authorization:\nBot {hex32}", hex32, ""),
        ("col0_proxy_auth_token", f"Proxy-Authorization:\nToken {hex32}", hex32, ""),
        ("col0_auth_apikey_scheme", f"Authorization:\nApiKey {hex32}", hex32, ""),
        ("col0_auth_ssws_scheme", f"Authorization:\nSSWS {hex32}", hex32, ""),
        ("col0_auth_negotiate_b64", f"Authorization:\nNegotiate {b64_neg}", b64_neg, ""),
        (
            "col0_auth_digest_params",
            f'Authorization:\nDigest username="u", response="{digest_resp}"',
            digest_resp,
            "",
        ),
        (
            "col0_auth_aws4_params",
            f"Authorization:\nAWS4-HMAC-SHA256 Credential=EXAMPLEID/20261207/us/s3/aws4_request, Signature={hex64}",
            hex64,
            "",
        ),
        (
            "col0_bearer_trailing_words",
            f"Authorization: Bearer\n{hex32} trailing words",
            hex32,
            "",
        ),
        (
            "col0_x_api_key_inline_comment",
            f"X-Api-Key:\n{hex32} # prod key",
            hex32,
            "",
        ),
        (
            "col0_x_api_key_alpha16_inline_comment",
            f"X-Api-Key:\n{alpha16} # prod key",
            alpha16,
            "",
        ),
        (
            "col0_x_api_key_short_alpha_letmein",
            "X-Api-Key:\nletmein\nstatus=200",
            "letmein",
            "status=200",
        ),
        (
            "col0_x_api_key_dash_short_alpha_letmein",
            "X-Api-Key:\n- letmein\nstatus=200",
            "letmein",
            "status=200",
        ),
        (
            "col0_bearer_short_alpha_supersecret",
            "Authorization: Bearer\nsupersecret\nstatus=200",
            "supersecret",
            "status=200",
        ),
        (
            "col0_bearer_very_short_alpha_after_scheme",
            "Authorization: Bearer\nabc\nstatus=200",
            "abc",
            "status=200",
        ),
        (
            "col0_doubly_wrapped_bearer_short_alpha",
            "Authorization:\nBearer\nabc\nstatus=200",
            "abc",
            "status=200",
        ),
        (
            "col0_auth_token_very_short_alpha",
            "Authorization:\nToken abc",
            "abc",
            "",
        ),
        (
            "col0_yaml_list_subsequent_short_alpha_hunter",
            "X-Api-Key:\n- abcd1234\n- hunter\nstatus=200",
            "hunter",
            "status=200",
        ),
        (
            "indented_yaml_list_subsequent_short_alpha_hunter",
            "X-Api-Key:\n  - abcd1234\n  - hunter\nstatus=200",
            "hunter",
            "status=200",
        ),
        (
            "col0_standalone_camelcase_secret",
            "X-Api-Key:\nSecretKey\nstatus=200",
            "SecretKey",
            "status=200",
        ),
        (
            "col0_x_api_key_4char_alpha_min_bound",
            "X-Api-Key:\npass\nstatus=200",
            "pass",
            "status=200",
        ),
        (
            "col0_x_api_key_camelcase_prefix_with_hex_secret",
            f"X-Api-Key:\nSecretKey {hex32}",
            hex32,
            "",
        ),
        (
            "col0_x_api_key_apitoken_with_hex_secret",
            f"X-Api-Key:\nApiToken {hex32}",
            hex32,
            "",
        ),
        (
            "col0_cookie_sessionid_with_alnum_secret",
            "Cookie:\nSessionId abc123def456",
            "abc123def456",
            "",
        ),
        (
            "col0_x_api_key_high_entropy_mixedcase_trailing_words",
            "X-Api-Key:\nAbCdEfGhIjKlMnOp expires tomorrow",
            "AbCdEfGhIjKlMnOp",
            "",
        ),
        (
            "col0_x_api_key_high_entropy_allcaps_trailing_words",
            "X-Api-Key:\nQWERTYUIOPASDFGH extra words",
            "QWERTYUIOPASDFGH",
            "",
        ),
        (
            "col0_x_api_key_12char_allcaps_trailing_words",
            "X-Api-Key:\nQWERTYUIOPAS extra words",
            "QWERTYUIOPAS",
            "",
        ),
        (
            "col0_x_api_key_camelcase_non_prose_follow_expires",
            "X-Api-Key:\nMyPassword expires tomorrow",
            "MyPassword",
            "",
        ),
        (
            "col0_bearer_camelcase_non_prose_follow_expires",
            "Authorization: Bearer\nMyPassword expires tomorrow",
            "MyPassword",
            "",
        ),
        (
            "col0_empty_auth_secretkey_before_content_type",
            "Authorization:\nSecretKey\nContent-Type: application/json",
            "SecretKey",
            "Content-Type: application/json",
        ),
        (
            "col0_empty_auth_mypassword_before_accept",
            "Authorization:\nMyPassword\nAccept: */*",
            "MyPassword",
            "Accept: */*",
        ),
        (
            "col0_empty_proxy_auth_huntertwo_before_host",
            "Proxy-Authorization:\nhunterTwo\nHost: example.com",
            "hunterTwo",
            "Host: example.com",
        ),
        (
            "col0_empty_auth_allcaps_qwertyuiop_before_blank_body",
            "Authorization:\nQWERTYUIOP\n\nbody",
            "QWERTYUIOP",
            "\n\nbody",
        ),
        (
            "col0_empty_auth_mypassword_inline_comment",
            "Authorization:\nMyPassword # prod key",
            "MyPassword",
            "",
        ),
        (
            "equal_indent_empty_auth_secretkey_before_accept",
            "  Authorization:\n  SecretKey\n  Accept: */*",
            "SecretKey",
            "  Accept: */*",
        ),
        (
            "col0_auth_custom_scheme_camelcase_secret",
            "Authorization:\nCustom SecretKey\nAccept: */*",
            "SecretKey",
            "Accept: */*",
        ),
        (
            "col0_auth_signature_scheme_camelcase_secret",
            "Authorization:\nSignature MyPassword",
            "MyPassword",
            "",
        ),
        (
            "equal_indent_auth_custom_scheme_camelcase_secret",
            "  Authorization:\n  Custom SecretKey\n  Accept: */*",
            "SecretKey",
            "  Accept: */*",
        ),
        (
            "col0_dash_auth_custom_scheme_camelcase_secret",
            "Authorization:\n- Custom SecretKey",
            "SecretKey",
            "",
        ),
        (
            "col0_bearer_then_custom_scheme_camelcase_secret",
            "Authorization: Bearer\nCustom SecretKey",
            "SecretKey",
            "",
        ),
        (
            "col0_auth_token_scheme_camelcase_trailing_word",
            "Authorization:\nToken MyPassword expires",
            "MyPassword",
            "",
        ),
        (
            "col0_auth_hawk_scheme_allcaps_trailing_word",
            "Authorization:\nHawk QWERTYUIOP extra",
            "QWERTYUIOP",
            "",
        ),
        (
            "col0_x_api_key_colon_follow_value_abc",
            "X-Api-Key:\nSecretKey value: abc",
            "abc",
            "",
        ),
        (
            "col0_x_api_key_colon_follow_value_mypassword",
            "X-Api-Key:\nSecretKey value: MyPassword",
            "MyPassword",
            "",
        ),
        (
            "col0_bearer_colon_follow_value_abc",
            "Authorization: Bearer\nSecretKey value: abc",
            "SecretKey",
            "",
        ),
        (
            "col0_x_api_key_is_later_camelcase_secret",
            "X-Api-Key:\nSecretKey is MyPassword",
            "MyPassword",
            "",
        ),
        (
            "col0_bearer_is_later_camelcase_secret",
            "Authorization: Bearer\nSecretKey is MyPassword",
            "MyPassword",
            "",
        ),
        (
            "col0_x_api_key_is_later_hex_secret",
            f"X-Api-Key:\nSecretKey is {hex32}",
            hex32,
            "",
        ),
        (
            "col0_x_api_key_12char_allcaps_with_follow_word",
            "X-Api-Key:\nQWERTYUIOPAS is missing",
            "QWERTYUIOPAS",
            "",
        ),
        (
            "col0_auth_oauth_inline_comment_then_secret",
            "Authorization:\nOAuth # comment\nsecret123456",
            "secret123456",
            "",
        ),
        (
            "col0_auth_oauth_inline_comment_then_indented_secret",
            "Authorization:\nOAuth # comment\n  secret123456",
            "secret123456",
            "",
        ),
        (
            "col0_auth_negotiate_inline_comment_then_secret",
            "Authorization:\nNEGOTIATE # comment\nsecret123456",
            "secret123456",
            "",
        ),
        (
            "col0_auth_apikey_inline_comment_then_secret",
            "Authorization:\nApiKey # comment\nsecret123456",
            "secret123456",
            "",
        ),
        (
            "col0_dash_auth_oauth_inline_comment_then_dash_secret",
            "Authorization:\n- OAuth # note\n- secret123456",
            "secret123456",
            "",
        ),
        (
            "col0_bearer_2char_post_scheme_secret",
            "Authorization: Bearer\nhi",
            "hi",
            "",
        ),
        (
            "col0_x_api_key_later_colon_header_value_abc",
            "X-Api-Key:\nSecretKey header value: abc",
            "abc",
            "",
        ),
        (
            "col0_x_api_key_allcaps_later_colon_header_value_abc",
            "X-Api-Key:\nQWERTYUIOP header value: abc",
            "abc",
            "",
        ),
        (
            "col0_x_api_key_is_later_colon_value_abc",
            "X-Api-Key:\nSecretKey is value: abc",
            "abc",
            "",
        ),
        (
            "col0_x_api_key_spaced_colon_value_abc",
            "X-Api-Key:\nSecretKey value : abc",
            "abc",
            "",
        ),
        (
            "col0_x_api_key_is_embedded_colon_val_secret",
            "X-Api-Key:\nSecretKey is val:supersecret",
            "supersecret",
            "",
        ),
        (
            "col0_x_api_key_is_quoted_allcaps_secret",
            'X-Api-Key:\nSecretKey is "QWERTYUIOP"',
            "QWERTYUIOP",
            "",
        ),
        (
            "col0_x_api_key_is_paren_allcaps_secret",
            "X-Api-Key:\nSecretKey is (QWERTYUIOP)",
            "QWERTYUIOP",
            "",
        ),
        (
            "col0_x_api_key_is_quoted_alpha16_secret",
            f'X-Api-Key:\nSecretKey is "{alpha16}"',
            alpha16,
            "",
        ),
        (
            "col0_dash_bearer_dash_secretkey_is_paren_allcaps",
            "Authorization:\n- Bearer\n- SecretKey is (QWERTYUIOP)",
            "QWERTYUIOP",
            "",
        ),
        (
            "col0_auth_custom_placeholder_is_mypassword",
            "Authorization:\nCustom PLACEHOLDER is MyPassword",
            "MyPassword",
            "",
        ),
        (
            "col0_gt_proxy_auth_signature_authenticate_is_mypassword",
            "Proxy-Authorization:\n> Signature AUTHENTICATE is MyPassword",
            "MyPassword",
            "",
        ),
        (
            "col0_star_proxy_auth_token_authenticate_colon_tail",
            "Proxy-Authorization:\n* Token AUTHENTICATE value: secTail88",
            "secTail88",
            "",
        ),
        (
            "col0_dash_bearer_dash_short_alpha_abc",
            "Authorization:\n- Bearer\n- abc",
            "abc",
            "",
        ),
        (
            "col0_star_oauth_comment_star_secret",
            "Authorization:\n* OAuth # note\n* secret123456",
            "secret123456",
            "",
        ),
        (
            "col0_star_oauth_star_secret",
            "Authorization:\n* OAuth\n* secret123456",
            "secret123456",
            "",
        ),
        (
            "col0_plus_bearer_plus_secret",
            "Authorization:\n+ Bearer\n+ secret123456",
            "secret123456",
            "",
        ),
        (
            "col0_gt_bearer_gt_secret",
            "Authorization:\n> Bearer\n> secret123456",
            "secret123456",
            "",
        ),
        (
            "col0_dash_oauth_comment_col0_letmein",
            "Authorization:\n- OAuth # note\nletmein",
            "letmein",
            "",
        ),
        (
            "col0_dash_oauth_comment_col0_secretkey_extra",
            "Authorization:\n- OAuth # note\nSecretKey extra",
            "SecretKey",
            "",
        ),
        (
            "col0_gt_x_auth_token_basic_authenticate_idempotent",
            "X-Auth-Token:\n> Basic AUTHENTICATE\nstatus=200",
            "AUTHENTICATE",
            "status=200",
        ),
        (
            "indented_oauth_comment_then_bearer_unconfigured_value_secret",
            "Authorization: OAuth # comment\n  Bearer unconfigured value: secTail88",
            "secTail88",
            "",
        ),
        (
            "indented_oauth_comment_then_scram_alpha16_value_secret",
            f"Authorization: OAuth # comment\n  SCRAM-SHA-1 {alpha16} value : secTail88",
            "secTail88",
            "",
        ),
        (
            "indented_oauth_comment_then_apikey_allcaps_header_value_secret",
            "Authorization: OAuth # comment\n  ApiKey QWERTYUIOP header value: secTail88",
            "secTail88",
            "",
        ),
        (
            "indented_oauth_comment_then_signature_todo_value_secret",
            "Authorization: OAuth # comment\n  Signature todo value: secTail88",
            "secTail88",
            "",
        ),
        (
            "col0_dash_bearer_dash_paren_mypassword_is_value_secret",
            "Authorization:\n- Bearer\n- (MyPassword) is value: secTail88",
            "secTail88",
            "",
        ),
        (
            "col0_oauth_comment_3line_secondsecret",
            "Authorization: OAuth # comment\nsecret123456\nsecondsecret",
            "secondsecret",
            "",
        ),
        (
            "col0_bearer_comment_3line_secondsecret",
            "Authorization: Bearer # comment\nsecret123456\nsecondsecret",
            "secondsecret",
            "",
        ),
        (
            "col0_proxy_oauth_comment_3line_secondsecret",
            "Proxy-Authorization: OAuth # comment\nsecret123456\nsecondsecret",
            "secondsecret",
            "",
        ),
        (
            "col0_dash_oauth_3line_secondsecret",
            "Authorization:\n- OAuth\nsecret123456\nsecondsecret",
            "secondsecret",
            "",
        ),
        (
            "col0_dash_oauth_comment_3line_list_secondsecret",
            "Authorization:\n- OAuth # note\n- secret123456\n- secondsecret",
            "secondsecret",
            "",
        ),
        (
            "col0_aws4_comment_3line_secondsecret",
            "Authorization: AWS4-HMAC-SHA256 # prod\nsecret123456\nsecondsecret",
            "secondsecret",
            "",
        ),
        (
            "col0_x_api_key_dash_unsafe_diag_otp",
            "X-Api-Key:\n- secret123456\n- status=401 otp=123456",
            "123456",
            "",
        ),
        (
            "col0_sk_proj_comment_3line_secondsecret",
            "Authorization: sk-proj-abc12345 # prod\npart2token99\nsecondsecret",
            "secondsecret",
            "",
        ),
        (
            "col0_x_api_key_is_unquoted_12char_alpha_secret",
            "X-Api-Key:\nSecretKey is abcdefghijkl",
            "abcdefghijkl",
            "",
        ),
        (
            "col0_x_api_key_is_quoted_short_alpha_secret",
            'X-Api-Key:\nSecretKey is "letmein"',
            "letmein",
            "",
        ),
        (
            "col0_auth_custom_paren_allcaps_tok2",
            "Authorization:\nCustom (QWERTYUIOP)",
            "QWERTYUIOP",
            "",
        ),
        (
            "col0_auth_custom_placeholder_colon_abc",
            "Authorization:\nCustom PLACEHOLDER: abc",
            "abc",
            "",
        ),
        (
            "col0_x_api_key_trailing_words",
            f"X-Api-Key:\n{hex32} expires tomorrow",
            hex32,
            "",
        ),
        # VCR/vcrpy/YAML cassette sequence headers aligned at header indentation
        # plus column-0 list/quote markers (-, *, +, >, |, :) and quoted YAML items.
        (
            "vcr_auth_token",
            f"      Authorization:\n      - Token {hex32}",
            hex32,
            "",
        ),
        (
            "vcr_x_api_key",
            f"      X-Api-Key:\n      - {hex32}",
            hex32,
            "",
        ),
        (
            "vcr_cookie",
            f"      Cookie:\n      - sid={hex32}",
            hex32,
            "",
        ),
        (
            "vcr_set_cookie",
            f"      Set-Cookie:\n      - JSESSIONID={hex32}; Path=/; HttpOnly",
            hex32,
            "Path=/; HttpOnly",
        ),
        (
            "vcr_2item_set_cookie_second_item",
            f"      Set-Cookie:\n      - a={hex32}; Path=/\n      - b={hex32_b}; HttpOnly",
            hex32_b,
            "HttpOnly",
        ),
        (
            "indented_yaml_list_x_api_key_short_second",
            f"X-Api-Key:\n  - {hex32}\n  - letmein",
            "letmein",
            "",
        ),
        (
            "deep_indented_yaml_list_x_api_key_short_second",
            f"    X-Api-Key:\n        - {hex32}\n        - letmein",
            "letmein",
            "",
        ),
        (
            "indented_yaml_list_auth_token_short_second",
            f"Authorization:\n  - Token {hex32}\n  - Token letmein",
            "letmein",
            "",
        ),
        (
            "vcr_mixed_cred_then_prose_bullet",
            f"X-Api-Key:\n- {hex32}\n- please rotate soon",
            hex32,
            "- please rotate soon",
        ),
        (
            "vcr_x_auth_token",
            f"      X-Auth-Token:\n      - {hex32}",
            hex32,
            "",
        ),
        (
            "vcr_quoted_dq_x_api_key",
            f'      X-Api-Key:\n      - "{hex32}"',
            hex32,
            "",
        ),
        (
            "vcr_quoted_sq_auth_token",
            f"      Authorization:\n      - 'Token {hex32}'",
            hex32,
            "",
        ),
        (
            "vcr_quoted_sq_lowercase_token",
            f"      Authorization:\n      - 'token {hex32}'",
            hex32,
            "",
        ),
        (
            "col0_dash_auth_token",
            f"Authorization:\n- Token {hex32}",
            hex32,
            "",
        ),
        (
            "col0_dash_cookie",
            f"Cookie:\n- sid={hex32}",
            hex32,
            "",
        ),
        (
            "col0_star_x_api_key",
            f"X-Api-Key:\n* {hex32}",
            hex32,
            "",
        ),
        (
            "col0_plus_x_api_key",
            f"X-Api-Key:\n+ {hex32}",
            hex32,
            "",
        ),
        (
            "col0_gt_auth_token",
            f"Authorization:\n> Token {hex32}",
            hex32,
            "",
        ),
        (
            "col0_pipe_x_api_key",
            f"X-Api-Key:\n| {hex32}",
            hex32,
            "",
        ),
        (
            "col0_colon_x_api_key",
            f"X-Api-Key:\n: {hex32}",
            hex32,
            "",
        ),
    )
    for label, raw_cred, secret, keep in col0_cred_cases:
      with self.subTest(col0_cred=label):
        rt = sanitize.redact_text(raw_cred)
        ss = sanitize.sanitize_string(raw_cred)
        sv = sanitize.sanitize_value({"out": raw_cred})["out"]
        rd = sanitize.redact_diagnostic(raw_cred)
        for out_label, out in (("rt", rt), ("ss", ss), ("sv", sv), ("rd", rd)):
          self.assertNotIn(secret, out)
          self.assertIn("[REDACTED]", out)
          if keep and out_label != "rd":
            self.assertIn(keep, out)
        # Row-path redaction must be idempotent, and re-running redact_diagnostic
        # must never leak the secret.
        self.assertEqual(sanitize.redact_text(rt), rt)
        self.assertEqual(sanitize.sanitize_string(ss), ss)
        self.assertNotIn(secret, sanitize.redact_diagnostic(rd))

    # Complete Authorization line followed by short word 'hi' or multi-word
    # prose containing ':' preserves the trailing line cleanly and idempotently,
    # and scheme-plus-comment lines preserve inline stops and short words.
    # For single-line Pass-1 outputs with non-key=value inline stops
    # (`err="unauthorized"`, `[INFO] done`, `Host: example.com`), Pass 2
    # re-scans the single line because single-line safe-KV clamping only stops
    # before allow-listed unquoted diagnostic `key=value` fields (e.g. `status=401`).
    for case_name, raw_complete, expected_complete, expected_pass2 in (
        (
            "complete_bearer_preserves_trailing_short_word",
            "Authorization: Bearer abcdefghijklmnopqrst\nhi",
            "Authorization: Bearer [REDACTED]\nhi",
            "Authorization: Bearer [REDACTED]\nhi",
        ),
        (
            "complete_bearer_preserves_trailing_colon_prose",
            "Authorization: Bearer my_secret_token_123456\nrequest failed: connection refused",
            "Authorization: Bearer [REDACTED]\nrequest failed: connection refused",
            "Authorization: Bearer [REDACTED]\nrequest failed: connection refused",
        ),
        (
            "oauth_comment_preserves_trailing_short_word",
            "Authorization: OAuth # comment\nhi",
            "Authorization: [REDACTED]\nhi",
            "Authorization: [REDACTED]\nhi",
        ),
        (
            "oauth_comment_secret_preserves_line3_hi",
            "Authorization: OAuth # comment\nsecret123456\nhi",
            "Authorization: [REDACTED]\nhi",
            "Authorization: [REDACTED]\nhi",
        ),
        (
            "bearer_comment_preserves_inline_status_stop",
            "Authorization: Bearer # comment\nsecret123456 status=401",
            "Authorization: [REDACTED] status=401",
            "Authorization: [REDACTED] status=401",
        ),
        (
            "oauth_comment_preserves_inline_err_stop",
            'Authorization: OAuth # comment\nsecret123456 err="unauthorized"',
            'Authorization: [REDACTED] err="unauthorized"',
            'Authorization: [REDACTED] err="unauthorized"',
        ),
        (
            "oauth_comment_preserves_inline_log_prefix_stop",
            "Authorization: OAuth # comment\nsecret123456 [INFO] done",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
        ),
        (
            "oauth_comment_preserves_inline_sibling_header_stop",
            "Authorization: OAuth # comment\nsecret123456 Host: example.com",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
        ),
        (
            "closed_paren_auth_preserves_next_line_hi",
            "(Authorization: mysecret123456)\nhi",
            "(Authorization: [REDACTED]\nhi",
            "(Authorization: [REDACTED]\nhi",
        ),
        (
            "closed_quoted_auth_preserves_next_line_hi",
            'Authorization: "mysecret123456"\nhi',
            'Authorization: "[REDACTED]"\nhi',
            'Authorization: "[REDACTED]"\nhi',
        ),
        (
            "sk_proj_comment_preserves_next_line_hi",
            "Authorization: sk-proj-abc12345 # prod key\nhi",
            "Authorization: [REDACTED]\nhi",
            "Authorization: [REDACTED]\nhi",
        ),
        (
            "non_scheme_aws40_preserves_line2_hello",
            "Authorization: aws40\nhello",
            "Authorization: [REDACTED]\nhello",
            "Authorization: [REDACTED]\nhello",
        ),
        (
            "non_scheme_unknownword_preserves_line2_hello",
            "Authorization: unknownword\nhello",
            "Authorization: [REDACTED]\nhello",
            "Authorization: [REDACTED]\nhello",
        ),
        (
            "non_scheme_secret123_preserves_line2_hello",
            "Authorization: secret123\nhello",
            "Authorization: [REDACTED]\nhello",
            "Authorization: [REDACTED]\nhello",
        ),
        (
            "non_scheme_custom_preserves_line2_hello",
            "Authorization: Custom\nhello",
            "Authorization: [REDACTED]\nhello",
            "Authorization: [REDACTED]\nhello",
        ),
    ):
      with self.subTest(case=case_name):
        rt1 = sanitize.redact_text(raw_complete)
        self.assertEqual(rt1, expected_complete)
        self.assertEqual(sanitize.sanitize_string(raw_complete), expected_complete)
        self.assertEqual(sanitize.redact_text(rt1), expected_pass2)

    # Multi-line continuations after scheme+# comment, multi-token/closed AWS4
    # or SCRAM headers, and bulleted diagnostic stops preserve trailing lines
    # across both row and diagnostic paths.
    for case_name, raw_input, expected_rt, expected_rd in (
        (
            "oauth_comment_indented_quoted_preserves_line3_hello",
            'Authorization: OAuth # comment\n  "secret123456"\nhello',
            "Authorization: [REDACTED]\nhello",
            "Authorization: [REDACTED] hello",
        ),
        (
            "oauth_comment_indented_secret_preserves_line3_prose_block",
            "Authorization: OAuth # comment\n  secret123456\nhello\nworld\nfoo\nbar",
            "Authorization: [REDACTED]\nhello\nworld\nfoo\nbar",
            "Authorization: [REDACTED] hello world foo bar",
        ),
        (
            "star_oauth_comment_preserves_trailing_prose_and_stops",
            "Authorization:\n* OAuth # note\n* secret123456\n* please check the logs\n* status=401\n* Host: example.com",
            "Authorization:\n[REDACTED]\n* please check the logs\n* status=401\n* Host: example.com",
            "Authorization: [REDACTED] * please check the logs * status=401 * Host: example.com",
        ),
        (
            "aws4_hmac_with_token_preserves_line2_hello",
            "Authorization: AWS4-HMAC-SHA256 tok\nhello",
            "Authorization: [REDACTED]\nhello",
            "Authorization: [REDACTED] hello",
        ),
        (
            "scram_sha256_with_token_preserves_line2_hello",
            "Authorization: SCRAM-SHA-256 tok\nhello",
            "Authorization: [REDACTED]\nhello",
            "Authorization: [REDACTED] hello",
        ),
        (
            "aws4_with_quoted_secret_preserves_line2_hello",
            'Authorization: AWS4 "mysecret"\nhello',
            "Authorization: [REDACTED]\nhello",
            "Authorization: [REDACTED] hello",
        ),
        (
            "closed_paren_aws4_secret_preserves_line2_hello",
            "(Authorization: AWS4secret1234)\nhello",
            "(Authorization: [REDACTED]\nhello",
            "(Authorization: [REDACTED] hello",
        ),
        (
            "aws4_underscore_key_comment_preserves_line2_hello",
            "Authorization: aws4_prod_key # prod\nhello",
            "Authorization: [REDACTED]\nhello",
            "Authorization: [REDACTED] hello",
        ),
        (
            "plus_prefixed_diag_status_stop_preserved",
            "Proxy-Authorization:\n+ secret123456\n+ status=401",
            "Proxy-Authorization:\n[REDACTED]\n+ status=401",
            "Proxy-Authorization: [REDACTED] + status=401",
        ),
        (
            "star_oauth_comment_diag_status_stop_preserved",
            "Proxy-Authorization:\n* OAuth # note\n* status=401",
            "Proxy-Authorization:\n[REDACTED]\n* status=401",
            "Proxy-Authorization: [REDACTED] * status=401",
        ),
        (
            "star_oauth_comment_multi_secret_masks_line4_preserves_prose",
            "Authorization:\n* OAuth # note\n* secret123456\n* second_secret_token_999\n* please check logs",
            "Authorization:\n[REDACTED]\n* please check logs",
            "Authorization: [REDACTED] * please check logs",
        ),
        (
            "plus_oauth_comment_multi_secret_masks_line4_preserves_prose",
            "Authorization:\n+ OAuth # note\n+ secret123456\n+ second_secret_token_999\n+ please check logs",
            "Authorization:\n[REDACTED]\n+ please check logs",
            "Authorization: [REDACTED] + please check logs",
        ),
        (
            "gt_oauth_comment_multi_secret_masks_line4_preserves_prose",
            "Authorization:\n> OAuth # note\n> secret123456\n> second_secret_token_999\n> please check logs",
            "Authorization:\n[REDACTED]\n> please check logs",
            "Authorization: [REDACTED] > please check logs",
        ),
        (
            "star_oauth_comment_multi_secret_preserves_status_stop",
            "Authorization:\n* OAuth # note\n* secret123456\n* secondsecret\n* status=401",
            "Authorization:\n[REDACTED]\n* status=401",
            "Authorization: [REDACTED] * status=401",
        ),
    ):
      with self.subTest(case=case_name):
        rt1 = sanitize.redact_text(raw_input)
        self.assertEqual(rt1, expected_rt)
        self.assertEqual(sanitize.sanitize_string(raw_input), expected_rt)
        self.assertEqual(sanitize.redact_text(rt1), expected_rt)
        self.assertEqual(sanitize.redact_diagnostic(raw_input), expected_rd)

    # Dash YAML lists fail closed on quoted error payloads and status items,
    # staying idempotent on both row and diagnostic paths.
    for case_name, raw_dash, expected_rt, expected_rd in (
        (
            "dash_x_api_key_quoted_err_secret_fails_closed",
            'X-Api-Key:\n- secret123456\n- status=401 err="secret123456"',
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "dash_x_api_key_quoted_err_otp_fails_closed",
            'X-Api-Key:\n- secret123456\n- status=401 err="otp=654321"',
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "dash_auth_quoted_err_secret_fails_closed",
            'Authorization:\n- secret123456\n- status=401 err="secret123456"',
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
        ),
        (
            "dash_bearer_quoted_err_secret_fails_closed",
            'Authorization:\n- Bearer\n- secret123456\n- status=401 err="secret123456"',
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
        ),
        (
            "dash_proxy_oauth_quoted_err_secret_fails_closed",
            'Proxy-Authorization:\n- OAuth\nMyPassword\n- status=401 err="supersecret"',
            "Proxy-Authorization:\n[REDACTED]",
            "Proxy-Authorization: [REDACTED]",
        ),
        (
            "dash_oauth_comment_status_fails_closed_idempotently",
            "Authorization:\n- OAuth # note\n- status=401",
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
        ),
        (
            "dash_x_api_key_status_fails_closed_idempotently",
            "X-Api-Key:\n- secret123456\n- status=401",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "plus_proxy_auth_quoted_err_fails_closed",
            'Proxy-Authorization:\n+ secret123456\n+ status=401 err="supersecret"',
            "Proxy-Authorization:\n[REDACTED]",
            "Proxy-Authorization: [REDACTED]",
        ),
        (
            "plus_proxy_auth_quoted_msg_fails_closed",
            'Proxy-Authorization:\n+ secret123456\n+ msg="supersecret"',
            "Proxy-Authorization:\n[REDACTED]",
            "Proxy-Authorization: [REDACTED]",
        ),
        (
            "star_proxy_auth_quoted_err_fails_closed",
            'Proxy-Authorization:\n* secret123456\n* status=401 err="supersecret"',
            "Proxy-Authorization:\n[REDACTED]",
            "Proxy-Authorization: [REDACTED]",
        ),
        (
            "star_auth_quoted_err_fails_closed",
            'Authorization:\n* secret123456\n* status=401 err="supersecret"',
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
        ),
        (
            "plus_x_api_key_quoted_err_fails_closed",
            'X-Api-Key:\n+ secret123456\n+ status=401 err="supersecret"',
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "plus_x_api_key_unsafe_otp_fails_closed",
            "X-Api-Key:\n+ secret123456\n+ status=401 otp=123456",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "star_auth_second_secret_item_fails_closed",
            "Authorization:\n* secret123456\n* second_secret_token_999",
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
        ),
        (
            "plus_auth_second_secret_item_fails_closed",
            "Authorization:\n+ secret123456\n+ second_secret_token_999",
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
        ),
        (
            "plus_x_api_key_second_secret_item_fails_closed",
            "X-Api-Key:\n+ secret123456\n+ second_secret_token_999",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
        ),
    ):
      with self.subTest(case=case_name):
        rt1 = sanitize.redact_text(raw_dash)
        rd1 = sanitize.redact_diagnostic(raw_dash)
        self.assertEqual(rt1, expected_rt)
        self.assertEqual(sanitize.sanitize_string(raw_dash), expected_rt)
        self.assertEqual(sanitize.redact_text(rt1), expected_rt)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(sanitize.redact_diagnostic(rd1), expected_rd)

    # Diagnostic path fails closed idempotently after OAuth # comment (matching
    # bare OAuth while the row path preserves trailing prose) and preserves
    # safe diagnostic status after quoted "Bearer".
    with self.subTest(case="diag_oauth_comment_fails_closed_idempotently"):
      raw_oauth_prose = "Authorization: OAuth # comment\nplease retry the request"
      self.assertEqual(
          sanitize.redact_text(raw_oauth_prose),
          "Authorization: [REDACTED]\nplease retry the request",
      )
      diag_oauth_prose = sanitize.redact_diagnostic(raw_oauth_prose)
      self.assertEqual(diag_oauth_prose, "Authorization: [REDACTED]")
      self.assertEqual(
          sanitize.redact_diagnostic(diag_oauth_prose), diag_oauth_prose
      )
    with self.subTest(case="diag_quoted_bearer_preserves_status"):
      diag_q_bearer = sanitize.redact_diagnostic(
          'Authorization: "Bearer"\nstatus=401'
      )
      self.assertEqual(diag_q_bearer, 'Authorization: "Bearer" status=401')

    # Diagnostic path also masks multi-item column-0 YAML lists completely.
    diag_multi_yaml = sanitize.redact_diagnostic(
        f"X-Api-Key:\n- {hex32}\n- {hex32_b}"
    )
    self.assertNotIn(hex32, diag_multi_yaml)
    self.assertNotIn(hex32_b, diag_multi_yaml)
    self.assertIn("[REDACTED]", diag_multi_yaml)

    # Ordinary column-0 and equal-indent prose lines after bare/empty sensitive
    # headers (including list-marked prose) MUST NOT be swallowed on the row path.
    for label, raw_prose in (
        ("empty_api_key_column0_prose", "X-Api-Key:\nhello public world"),
        ("equal_indent_api_key_prose", "  X-Api-Key:\n  hello public world"),
        ("bare_bearer_column0_prose", "Authorization: Bearer\nplease retry the request"),
        ("doubly_wrapped_bearer_prose", "Authorization:\nBearer\nplease retry the request"),
        ("doubly_wrapped_custom_prose", "Authorization:\nCustom\nplease retry the request"),
        ("doubly_wrapped_oauth_prose", "Authorization:\nOAuth\nplease retry the request"),
        ("doubly_wrapped_negotiate_prose", "Authorization:\nNEGOTIATE\nplease retry the request"),
        ("doubly_wrapped_oauth_comment_prose", "Authorization:\nOAuth # comment\nplease retry the request"),
        ("doubly_wrapped_dash_oauth_comment_dash_prose", "Authorization:\n- OAuth # note\n- please retry the request"),
        ("empty_auth_multiword_please_retry_tomorrow", "Authorization:\nPlease retry tomorrow"),
        ("empty_auth_multiword_custom_header_required", "Authorization:\nCustom header required"),
        ("empty_auth_request_failed_colon_prose", "Authorization:\nrequest failed: connection refused"),
        ("empty_auth_please_retry_paren_prose", "Authorization:\nplease retry (later)"),
        ("bearer_please_retry_paren_prose", "Authorization: Bearer\nplease retry (later)"),
        ("empty_auth_please_check_documentation_prose", "Authorization:\nplease check the documentation"),
        ("bearer_please_check_documentation_prose", "Authorization: Bearer\nplease check the documentation"),
        ("empty_auth_please_see_quoted_readme_prose", 'Authorization:\nplease see "readme" file'),
        ("empty_auth_authenticate_prose", "Authorization:\nAUTHENTICATE is required"),
        ("empty_api_key_single_word_todo", "X-Api-Key:\ntodo"),
        ("empty_auth_column0_prose", "Authorization:\nplease retry the request"),
        ("empty_auth_two_word_not_configured", "Authorization:\nnot configured"),
        ("empty_auth_two_word_please_retry", "Authorization:\nplease retry"),
        ("empty_auth_two_word_see_docs", "Authorization:\nsee docs"),
        ("empty_auth_two_word_token_revoked", "Authorization:\ntoken revoked"),
        ("empty_auth_two_word_token_expires", "Authorization:\ntoken expires"),
        ("empty_auth_two_word_not_enabled", "Authorization:\nnot enabled"),
        ("bearer_two_word_please_retry", "Authorization: Bearer\nplease retry"),
        ("bearer_two_word_not_configured", "Authorization: Bearer\nnot configured"),
        ("proxy_auth_two_word_access_restricted", "Proxy-Authorization:\naccess restricted"),
        ("auth_dash_bearer_dash_please_retry", "Authorization:\n- Bearer\n- please retry"),
        ("x_api_key_3char_alpha_below_min_bound", "X-Api-Key:\nabc\nstatus=200"),
        ("empty_api_key_not_configured", "X-Api-Key:\nnot configured"),
        ("single_word_unconfigured", "X-Api-Key:\nunconfigured"),
        ("single_word_unconfigured_comment", "X-Api-Key:\nunconfigured # set later"),
        ("camelcase_multiword_prose", "X-Api-Key:\nSecretKey is missing from env"),
        ("allcaps_short_multiword_prose", "X-Api-Key:\nAPIKEY is not configured in env"),
        ("allcaps_long_multiword_prose", "X-Api-Key:\nMYSECRETKEY is not configured in env"),
        ("camelcase_must_rotate_prose", "X-Api-Key:\nMyApiKey must be rotated soon"),
        ("camelcase_was_revoked_prose", "X-Api-Key:\nGitHubToken was revoked yesterday"),
        ("camelcase_oauth_client_secret_prose", "X-Api-Key:\nOAuthClientSecret is missing"),
        ("camelcase_aws_secret_access_key_prose", "X-Api-Key:\nAWSSecretAccessKey is missing"),
        ("bearer_camelcase_multiword_prose", "Authorization: Bearer\nAccessToken is expired please refresh"),
        ("dash_not_configured", "X-Api-Key:\n- not configured"),
        ("markdown_2item_prose_bullets", "X-Api-Key:\n- not configured\n- please set in env"),
        ("vcr_dash_not_configured", "      X-Api-Key:\n      - not configured"),
        ("vcr_quoted_sq_prose", "      X-Api-Key:\n      - 'Not configured'"),
        ("dash_hello_prose", "X-Api-Key:\n- hello public world"),
        ("vcr_dash_hello_prose", "      X-Api-Key:\n      - hello public world"),
        ("vcr_dash_bearer_retry", "      Authorization: Bearer\n      - please retry the request"),
        ("summary_prose", "Summary:\n  all checks passed\nstatus=200"),
        ("sibling_http_header", "X-Api-Key:\nContent-Type: application/json\nstatus=401"),
    ):
      with self.subTest(prose_case=label):
        self.assertEqual(sanitize.redact_text(raw_prose), raw_prose)
        self.assertEqual(sanitize.sanitize_string(raw_prose), raw_prose)
        self.assertEqual(sanitize.sanitize_value({"out": raw_prose})["out"], raw_prose)

  def test_mapping_header_tuple_values_redacted_on_row_and_diagnostic_paths(
      self,
  ) -> None:
    """Python dict reprs with tuple-valued sensitive headers are redacted on
    both redact_text (row path) and redact_diagnostic while non-sensitive
    tuple entries remain unchanged."""
    cases = (
        (
            "single_elem_set_cookie_tuple",
            "{'Set-Cookie': ('a=SECRET_TUP_1; Path=/',)}",
            ("SECRET_TUP_1",),
            "a=[REDACTED]; Path=/",
        ),
        (
            "multi_elem_set_cookie_tuple",
            "{'Set-Cookie': ('a=SECRET_TUP_2; Path=/', 'b=SECRET_TUP_3; HttpOnly')}",
            ("SECRET_TUP_2", "SECRET_TUP_3"),
            "b=[REDACTED]; HttpOnly",
        ),
        (
            "authorization_and_x_api_key_tuples",
            "{'Authorization': ('Bearer SECRET_TUP_4',), 'X-Api-Key': ('SECRET_TUP_5', 'SECRET_TUP_6')}",
            ("SECRET_TUP_4", "SECRET_TUP_5", "SECRET_TUP_6"),
            "Bearer [REDACTED]",
        ),
        (
            "cookie_tuple_with_none_scalars",
            "{'Set-Cookie': (None, 'sid=SECRET_TUP_7; Path=/', None)}",
            ("SECRET_TUP_7",),
            "sid=[REDACTED]; Path=/",
        ),
        (
            "truncated_unclosed_tuple",
            "{'Set-Cookie': ('a=SECRET_TUP_8; Path=/', 'b=SECRET_TUP_9",
            ("SECRET_TUP_8", "SECRET_TUP_9"),
            "b=[REDACTED]",
        ),
        (
            "repr_wrapped_single_elem_tuple",
            repr("{'Set-Cookie': ('a=SECRET_TUP_10; Path=/',)}"),
            ("SECRET_TUP_10",),
            "a=[REDACTED]; Path=/",
        ),
    )
    for label, raw, forbidden, expected_substr in cases:
      with self.subTest(tuple_case=label):
        row_out = sanitize.redact_text(raw)
        diag_out = sanitize.redact_diagnostic(raw)
        for secret in forbidden:
          self.assertNotIn(secret, row_out)
          self.assertNotIn(secret, diag_out)
        self.assertIn(expected_substr, row_out)
        self.assertIn(expected_substr, diag_out)

    benign = "{'Content-Type': ('text/plain', 'charset=utf-8')}"
    self.assertEqual(sanitize.redact_text(benign), benign)
    self.assertEqual(sanitize.redact_diagnostic(benign), benign)

  def test_repr_escaped_inner_quotes_before_parens_stay_redacted(self) -> None:
    """Escaped inner quotes followed by ')' or ', (' inside dict/list repr
    strings must never prematurely close header redaction spans."""
    cases = (
        ("cookie_escaped_quote_rparen", r'{"m": "{\'Cookie\': \'sid=a\\\') S3CE1 more\'}"}', "S3CE1"),
        ("auth_escaped_quote_rparen", r'{"m": "{\'Authorization\': \'Bearer ab\\\') S3CE4tok\'}"}', "S3CE4tok"),
        ("cookie_list_escaped_quote_comma_lparen", r'{"m": "{\'Cookie\': [\'sid=a\\\', (S3CE5\']}"}', "S3CE5"),
        ("x_api_key_json_escaped_quote_rparen", json.dumps({"content": "cfg = {'X-Api-Key': 'k\\') S3CS3key'}"}), "S3CS3key"),
        ("cookie_list_json_escaped_quote_comma_lparen", json.dumps({"content": "h = {'Cookie': ['a=\\', (S3CS5']}"}), "S3CS5"),
        ("set_cookie_list_escaped_quote_scalar_rparen", json.dumps({"h": repr({"Set-Cookie": ["a=SECRETX1', 5) SECRETX2\""]})}), "SECRETX2"),
        ("auth_list_escaped_quote_none_rparen", json.dumps({"h": repr({"Authorization": ["Bearer SECRETX1', None) SECRETX2\""]})}), "SECRETX2"),
        ("set_cookie_tuple_escaped_quote_scalar_rparen", json.dumps({"h": repr({"Set-Cookie": ("a=SECRETX1', 5) SECRETX2\"",)})}), "SECRETX2"),
        ("set_cookie_tuple_escaped_quote_scalar_rbracket", json.dumps({"h": repr({"Set-Cookie": ("a=SECRETX1', 5] SECRETX2\"",)})}), "SECRETX2"),
        ("set_cookie_tuple_backslash_scalar_next_elem", json.dumps({"m": "{'Set-Cookie': ('a=SECRETX1\\', 5, 'b=SECRETX2')}"}), "SECRETX2"),
        ("cookie_tuple_backslash_scalar_next_elem", json.dumps({"m": "{'Cookie': ('a=SECRETX1\\', 5, 'b=SECRETX2')}"}), "SECRETX2"),
        ("x_api_key_tuple_backslash_scalar_next_elem", json.dumps({"m": "{'X-Api-Key': ('SECRETX1\\', 5, 'SECRETX2')}"}), "SECRETX2"),
        ("set_cookie_list_escaped_quote_scalar_rbracket_tail", json.dumps({"h": repr({"Set-Cookie": ["a=SECRETX1', 5] SECRETX2\""]})}), "SECRETX2"),
        ("auth_list_escaped_quote_none_rbracket_tail", json.dumps({"h": repr({"Authorization": ["Bearer SECRETX1', None] SECRETX2\""]})}), "SECRETX2"),
    )
    for label, raw, secret in cases:
      with self.subTest(repr_paren_case=label):
        row_out = sanitize.redact_text(raw)
        diag_out = sanitize.redact_diagnostic(raw)
        val_out = sanitize.sanitize_value({"msg": raw})["msg"]
        self.assertNotIn(secret, row_out)
        self.assertNotIn(secret, diag_out)
        self.assertNotIn(secret, sanitize.redact_diagnostic(diag_out))
        self.assertNotIn(secret, val_out)

  def test_wrapped_auth_header_redaction_is_idempotent_without_stray_bracket(
      self,
  ) -> None:
    """Re-redacting wrapped Authorization/Proxy-Authorization headers with
    [REDACTED] must be idempotent and never produce '[REDACTED]]'."""
    cases = (
        ("bearer_spaces", "Authorization: Bearer\n  [REDACTED]"),
        ("bearer_tab", "Authorization: Bearer\n\t[REDACTED]"),
        ("proxy_basic_spaces", "Proxy-Authorization: Basic\n  [REDACTED]"),
    )
    for label, already_redacted in cases:
      with self.subTest(idempotent_case=label):
        self.assertEqual(sanitize.redact_text(already_redacted), already_redacted)
        self.assertNotIn("[REDACTED]]", sanitize.redact_text(already_redacted))
        val_out = sanitize.sanitize_value({"msg": already_redacted})
        self.assertEqual(val_out["msg"], already_redacted)
        self.assertNotIn("[REDACTED]]", val_out["msg"])
        diag_once = sanitize.redact_diagnostic(already_redacted)
        self.assertNotIn("[REDACTED]]", diag_once)
        self.assertEqual(sanitize.redact_diagnostic(diag_once), diag_once)

    # First pass followed by second pass on raw wrapped secret must be identical.
    raw = "Authorization: Bearer\n  SECRET_IDEMP_12345"
    first = sanitize.redact_text(raw)
    self.assertEqual(first, "Authorization: Bearer\n  [REDACTED]")
    self.assertEqual(sanitize.redact_text(first), first)

  def test_wrapped_auth_trailing_close_brackets_scale_linearly(self) -> None:
    """Trailing ']' runs after wrapped Bearer/Basic tokens stay O(n) without
    quadratic rfind('[REDACTED', start, pos) blowup."""
    def _min_elapsed(fn: Callable[[], str], reps: int = 3) -> tuple[float, str]:
      best = float("inf")
      last_out = ""
      for _ in range(reps):
        t0 = time.monotonic()
        last_out = fn()
        best = min(best, time.monotonic() - t0)
      return best, last_out

    for label, prefix in (
        ("bearer_spaces_brackets", "Authorization: Bearer\n  x"),
        ("proxy_basic_tab_brackets", "Proxy-Authorization: Basic\n\tx"),
    ):
      with self.subTest(bracket_scaling=label):
        small_payload = prefix + ("]" * 48_000)
        large_payload = prefix + ("]" * 192_000)

        dt_rt_small, out_rt_small = _min_elapsed(
            lambda p=small_payload: sanitize.redact_text(p)
        )
        dt_rt_large, out_rt_large = _min_elapsed(
            lambda p=large_payload: sanitize.redact_text(p)
        )

        self.assertIn("[REDACTED]", out_rt_small)
        self.assertIn("[REDACTED]", out_rt_large)
        self.assertLess(
            dt_rt_large,
            5.0,
            f"{label} redact_text(192k ']') took {dt_rt_large:.3f}s",
        )
        self.assertLessEqual(
            dt_rt_large,
            max(dt_rt_small * 8.5, dt_rt_small + 0.05),
            f"{label} redact_text scaled super-linearly: 48k={dt_rt_small:.3f}s, 192k={dt_rt_large:.3f}s",
        )

        dt_ss_small, out_ss_small = _min_elapsed(
            lambda p=small_payload: sanitize.sanitize_string(p, max_chars=0)
        )
        dt_ss_large, out_ss_large = _min_elapsed(
            lambda p=large_payload: sanitize.sanitize_string(p, max_chars=0)
        )

        self.assertIn("[REDACTED]", out_ss_small)
        self.assertIn("[REDACTED]", out_ss_large)
        self.assertLess(
            dt_ss_large,
            5.0,
            f"{label} sanitize_string(192k ']') took {dt_ss_large:.3f}s",
        )
        self.assertLessEqual(
            dt_ss_large,
            max(dt_ss_small * 8.5, dt_ss_small + 0.05),
            f"{label} sanitize_string scaled super-linearly: 48k={dt_ss_small:.3f}s, 192k={dt_ss_large:.3f}s",
        )

  def test_wrapped_auth_scheme_continuations_scale_linearly(self) -> None:
    """Line-1 auth scheme detection runs once per header so long whitespace runs
    followed by many continuation lines stay O(n) without quadratic rescanning."""
    def _min_elapsed(fn: Callable[[], str], reps: int = 3) -> tuple[float, str]:
      best = float("inf")
      last_out = ""
      for _ in range(reps):
        t0 = time.monotonic()
        last_out = fn()
        best = min(best, time.monotonic() - t0)
      return best, last_out

    for label, fn_name, build_payload in (
        (
            "oauth_ws_indented",
            "redact_text",
            lambda n: "Authorization: OAuth" + (" " * n) + "# c\n" + ("  x\n" * n),
        ),
        (
            "dash_oauth_ws_list",
            "redact_text",
            lambda n: "Authorization:\n- OAuth" + (" " * n) + "# c\n" + ("- secret123456\n" * n),
        ),
        (
            "multi_tok_ws_indented",
            "redact_text",
            lambda n: "Authorization: a" + (" " * n) + "b\n" + ("  x\n" * n),
        ),
        (
            "star_oauth_ws_list_rd",
            "redact_diagnostic",
            lambda n: "Authorization:\n* OAuth" + (" " * n) + "# c\n" + ("* secret123456\n" * n),
        ),
        (
            "plus_secret_list_rd",
            "redact_diagnostic",
            lambda n: "Proxy-Authorization:\n+ secret123456\n" + ("+ secondsecret123\n" * n),
        ),
    ):
      with self.subTest(scheme_scaling=label):
        small_payload = build_payload(500)
        large_payload = build_payload(4000)
        target_fn = (
            sanitize.redact_text
            if fn_name == "redact_text"
            else (lambda p: sanitize.redact_diagnostic(p, max_chars=0))
        )

        dt_small, out_small = _min_elapsed(
            lambda p=small_payload, f=target_fn: f(p)
        )
        dt_large, out_large = _min_elapsed(
            lambda p=large_payload, f=target_fn: f(p)
        )

        self.assertIn("[REDACTED]", out_small)
        self.assertIn("[REDACTED]", out_large)
        self.assertLess(
            dt_large,
            0.5,
            f"{label} {fn_name}(N=4000) took {dt_large:.3f}s (expected linear <0.5s)",
        )
        self.assertLessEqual(
            dt_large,
            max(dt_small * 16.0, dt_small + 0.05),
            f"{label} {fn_name} scaled super-linearly: N=500={dt_small:.4f}s, N=4000={dt_large:.4f}s",
        )

  def test_safe_diag_clamp_request_id_nul_fixed_point_wrapped_stop_and_code_narrowing(
      self,
  ) -> None:
    """Tightens request_id shapes (case-insensitive structured prefix, rejecting
    opaque tails), reaches Pass-1 fixed point in redact_diagnostic after NUL
    boundaries, validates whole wrapped diagnostic-stop lines, and allows
    unpadded 1-2 digit code= values while rejecting padded/OTP codes."""
    # 1. request_id shape tightening + case-insensitive req[-_] prefix.
    req_cases = (
        ("upper_digits", "Authorization: [REDACTED] request_id=REQ-17", "Authorization: [REDACTED] request_id=REQ-17", ()),
        ("mixed_underscore_digits", "Authorization: [REDACTED] request_id=Req_42", "Authorization: [REDACTED] request_id=Req_42", ()),
        ("hex_8_32", "Authorization: [REDACTED] request_id=req-deadbeef", "Authorization: [REDACTED] request_id=req-deadbeef", ()),
        (
            "prefixed_uuid",
            "Authorization: [REDACTED] request_id=req_550e8400-e29b-41d4-a716-446655440000",
            "Authorization: [REDACTED] request_id=req_550e8400-e29b-41d4-a716-446655440000",
            (),
        ),
        ("opaque_suffix_masked", "Authorization: [REDACTED] request_id=req_ZZSECRET99", "Authorization: [REDACTED]", ("ZZSECRET99",)),
        ("secret_key_shape_masked", "Authorization: [REDACTED] request_id=req_sk_live_51Hsecret", "Authorization: [REDACTED]", ("51Hsecret",)),
        ("short_alpha_masked", "Authorization: [REDACTED] request_id=req-abc", "Authorization: [REDACTED]", ("req-abc",)),
        ("overlong_hex_40_masked", "Authorization: [REDACTED] request_id=req-" + ("a" * 40), "Authorization: [REDACTED]", ("a" * 20,)),
    )
    for label, raw, expected, forbidden in req_cases:
      with self.subTest(request_id_shape=label):
        rt = sanitize.redact_text(raw)
        sv = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rt, expected)
        self.assertEqual(sv, expected)
        self.assertEqual(rd1, expected)
        self.assertEqual(rd2, expected)
        for sec in forbidden:
          self.assertNotIn(sec, rt)
          self.assertNotIn(sec, rd1)

    # 2. Post-NUL boundary Pass-1 fixed point in redact_diagnostic + pinned
    #    tuple / '='-assignment boundary behavior.
    nul_cases = (
        ("redacted_requests_nul_otp", "Authorization: [REDACTED] requests=7\x00otp=123456", "Authorization: [REDACTED]", ("123456", "otp=")),
        ("secret_nul_otp", "Authorization: secret\x00otp=123456", "Authorization: [REDACTED]", ("secret", "123456")),
        ("secret_nul_requests_kept", "Authorization: secret\x00requests=7", "Authorization: [REDACTED] requests=7", ("secret",)),
        ("redacted_requests_nul_status_kept", "Authorization: [REDACTED] requests=7\x00status=401", "Authorization: [REDACTED] status=401", ()),
        ("eq_assignment_boundary", "Authorization=[REDACTED] otp=123456", "Authorization=[REDACTED] otp=123456", ()),
        ("tuple_boundary", "{'Authorization': ('[REDACTED]',)} otp=123456", "{'Authorization': ('[REDACTED]',)} otp=123456", ()),
    )
    for label, raw, expected_rd, forbidden in nul_cases:
      with self.subTest(post_boundary=label):
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(rd2, rd1)
        for sec in forbidden:
          self.assertNotIn(sec, rd1)

    # 3. Whole wrapped diagnostic-stop line validation with parity across
    #    redact_text, sanitize_value, and redact_diagnostic (rd1 == rd2).
    wrapped_cases = (
        ("x_api_key_status_otp", "X-Api-Key: secret123\nstatus=401 otp=123456", "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]", ("secret123", "123456")),
        ("x_api_key_status_k", "X-Api-Key: secret123\nstatus=401 k=MYSECRET", "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]", ("secret123", "MYSECRET")),
        ("x_api_key_status_mac", "X-Api-Key: secret123\nstatus=401 mac=MYSECRET", "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]", ("secret123", "MYSECRET")),
        ("x_api_key_status_session_id", "X-Api-Key: secret123\nstatus=401 session_id=MYSECRET", "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]", ("secret123", "MYSECRET")),
        ("x_api_key_status_opaque_req_id", "X-Api-Key: secret123\nstatus=401 request_id=ZZSECRET99", "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]", ("secret123", "ZZSECRET99")),
        ("x_api_key_status_prefixed_opaque_req_id", "X-Api-Key: secret123\nstatus=401 request_id=req_ZZSECRET99", "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]", ("secret123", "ZZSECRET99")),
        ("custom_auth_session_id", "Authorization: Custom\nsession_id=MYSECRET", "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("MYSECRET",)),
        ("custom_auth_opaque_req_id", "Authorization: Custom\nrequest_id=ZZSECRET99", "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("ZZSECRET99",)),
        ("bearer_indented_status_otp", "Authorization: Bearer my_secret_token_123456\n  status=401 otp=987654", "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("my_secret_token_123456", "987654")),
        ("x_api_key_status_valid_req_id", "X-Api-Key: secret123\nstatus=401 request_id=req-17", "X-Api-Key: [REDACTED]\nstatus=401 request_id=req-17", "X-Api-Key: [REDACTED] status=401 request_id=req-17", ("secret123",)),
        ("x_api_key_status_upper_req_id", "X-Api-Key: secret123\nstatus=401 request_id=REQ-17", "X-Api-Key: [REDACTED]\nstatus=401 request_id=REQ-17", "X-Api-Key: [REDACTED] status=401 request_id=REQ-17", ("secret123",)),
    )
    for label, raw, expected_rt, expected_rd, forbidden in wrapped_cases:
      with self.subTest(wrapped_stop=label):
        rt = sanitize.redact_text(raw)
        sv = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rt, expected_rt)
        self.assertEqual(sv, expected_rt)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(rd2, rd1)
        for sec in forbidden:
          self.assertIn(sec, raw)
          self.assertNotIn(sec, rt)
          self.assertNotIn(sec, rd1)

    # 4. Unpadded 1- and 2-digit code= values preserved; padded/OTP codes and
    #    non-HTTP status= values fail closed.
    code_cases = (
        ("code_42_kept", "Authorization: Custom\ncode=42", "Authorization: [REDACTED]\ncode=42", "Authorization: [REDACTED] code=42"),
        ("code_0_kept", "Authorization: Custom\ncode=0", "Authorization: [REDACTED]\ncode=0", "Authorization: [REDACTED] code=0"),
        ("code_16_kept", "Authorization: Custom\ncode=16", "Authorization: [REDACTED]\ncode=16", "Authorization: [REDACTED] code=16"),
        ("code_99_kept", "Authorization: Custom\ncode=99", "Authorization: [REDACTED]\ncode=99", "Authorization: [REDACTED] code=99"),
        ("code_401_kept", "Authorization: Custom\ncode=401", "Authorization: [REDACTED]\ncode=401", "Authorization: [REDACTED] code=401"),
        ("code_otp_masked", "Authorization: Custom\ncode=123456", "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("code_0600_masked", "Authorization: Custom\ncode=0600", "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("code_099_masked", "Authorization: Custom\ncode=099", "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("code_00_masked", "Authorization: Custom\ncode=00", "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("code_07_masked", "Authorization: Custom\ncode=07", "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("status_42_still_masked", "Authorization: Custom\nstatus=42", "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
    )
    for label, raw, expected_rt, expected_rd in code_cases:
      with self.subTest(code_narrowing=label):
        rt = sanitize.redact_text(raw)
        sv = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rt, expected_rt)
        self.assertEqual(sv, expected_rt)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(rd2, rd1)

  def test_wrapped_diag_extended_keys_unified_clamp_scheme_remainder_and_req_id_digits(
      self,
  ) -> None:
    """Preserves ordinary wrapped diagnostics after non-Authorization headers,
    unifies wrapped-stop validation and the already-redacted clamp for Pass-2
    idempotence, validates scheme-only Authorization remainders on Pass 1,
    caps pure-digit request_id tails at 20 digits, and imports Sequence."""
    import typing  # noqa: PLC0415

    # 1. Ordinary wrapped diagnostics after non-Authorization sensitive headers
    #    keep bounded safe fields while secret-bearing values fail closed.
    safe_wrapped_cases = (
        ("x_api_key_err_quoted", 'X-Api-Key: secret123\nstatus=401 err="bad"', 'X-Api-Key: [REDACTED]\nstatus=401 err="bad"', 'X-Api-Key: [REDACTED] status=401 err="bad"'),
        ("x_api_key_method", "X-Api-Key: secret123\nstatus=401 method=GET", "X-Api-Key: [REDACTED]\nstatus=401 method=GET", "X-Api-Key: [REDACTED] status=401 method=GET"),
        ("x_api_key_path", "X-Api-Key: secret123\nstatus=401 path=/v1/users/profile", "X-Api-Key: [REDACTED]\nstatus=401 path=/v1/users/profile", "X-Api-Key: [REDACTED] status=401 path=/v1/users/profile"),
        ("x_api_key_host", "X-Api-Key: secret123\nstatus=401 host=api.example.com:443", "X-Api-Key: [REDACTED]\nstatus=401 host=api.example.com:443", "X-Api-Key: [REDACTED] status=401 host=api.example.com:443"),
        ("x_api_key_level", "X-Api-Key: secret123\nstatus=401 level=ERROR", "X-Api-Key: [REDACTED]\nstatus=401 level=ERROR", "X-Api-Key: [REDACTED] status=401 level=ERROR"),
        ("x_api_key_numeric_user_id", "X-Api-Key: secret123\nstatus=401 user_id=42", "X-Api-Key: [REDACTED]\nstatus=401 user_id=42", "X-Api-Key: [REDACTED] status=401 user_id=42"),
        ("x_api_key_timings", "X-Api-Key: secret123\nstatus=401 timeout=30s duration=120ms latency=1.5s", "X-Api-Key: [REDACTED]\nstatus=401 timeout=30s duration=120ms latency=1.5s", "X-Api-Key: [REDACTED] status=401 timeout=30s duration=120ms latency=1.5s"),
        ("x_api_key_ratio_dec", "X-Api-Key: secret123\nstatus=401 ratio=0.75", "X-Api-Key: [REDACTED]\nstatus=401 ratio=0.75", "X-Api-Key: [REDACTED] status=401 ratio=0.75"),
        ("x_api_key_ratio_dot", "X-Api-Key: secret123\nstatus=401 ratio=.5", "X-Api-Key: [REDACTED]\nstatus=401 ratio=.5", "X-Api-Key: [REDACTED] status=401 ratio=.5"),
        ("x_api_key_host_ipv4", "X-Api-Key: secret123\nstatus=401 host=127.0.0.1:8080", "X-Api-Key: [REDACTED]\nstatus=401 host=127.0.0.1:8080", "X-Api-Key: [REDACTED] status=401 host=127.0.0.1:8080"),
    )
    for label, raw, expected_rt, expected_rd in safe_wrapped_cases:
      with self.subTest(safe_wrapped=label):
        rt = sanitize.redact_text(raw)
        sv = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rt, expected_rt)
        self.assertEqual(sv, expected_rt)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(rd2, rd1)
        self.assertNotIn("secret123", rt)
        self.assertNotIn("secret123", rd1)

    unsafe_wrapped_cases = (
        ("path_query_secret", "X-Api-Key: secret123\nstatus=401 path=/v1/users?api_key=MYSECRET", ("secret123", "MYSECRET")),
        ("path_secret_prefix", "X-Api-Key: secret123\nstatus=401 path=/v1/keys/sk_live_51Hsecret123", ("secret123", "51Hsecret123")),
        ("path_jwt_segment", "X-Api-Key: secret123\nstatus=401 path=/v1/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig1234", ("secret123", "eyJhbGciOiJIUzI1NiJ9")),
        ("path_high_entropy_hex", "X-Api-Key: secret123\nstatus=401 path=/v1/a1b2c3d4e5f60718", ("secret123", "a1b2c3d4e5f60718")),
        ("host_userinfo", "X-Api-Key: secret123\nstatus=401 host=user:pass@api.example.com", ("secret123", "user:pass")),
        ("host_jwt", "X-Api-Key: secret123\nstatus=401 host=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig1234", ("secret123", "eyJhbGciOiJIUzI1NiJ9")),
        ("host_secret_prefix", "X-Api-Key: secret123\nstatus=401 host=sk-live-1234567890abcdef.com", ("secret123", "1234567890abcdef")),
        ("method_secret", "X-Api-Key: secret123\nstatus=401 method=MYSECRET", ("secret123", "MYSECRET")),
        ("level_secret", "X-Api-Key: secret123\nstatus=401 level=MYSECRET", ("secret123", "MYSECRET")),
        ("user_id_non_numeric", "X-Api-Key: secret123\nstatus=401 user_id=usr_secret99", ("secret123", "usr_secret99")),
        ("timeout_secret", "X-Api-Key: secret123\nstatus=401 timeout=SECRET30", ("secret123", "SECRET30")),
        ("session_kv", "X-Api-Key: secret123\nstatus=401 session=MYSECRET", ("secret123", "MYSECRET")),
        ("token_kv", "X-Api-Key: secret123\nstatus=401 token=MYSECRET", ("secret123", "MYSECRET")),
        ("api_key_kv", "X-Api-Key: secret123\nstatus=401 api_key=MYSECRET", ("secret123", "MYSECRET")),
        ("url_with_userinfo_query", "X-Api-Key: secret123\nstatus=401 url=https://user:pass@api.example.com?k=MYSECRET", ("secret123", "user:pass", "MYSECRET")),
        ("mixed_safe_and_unsafe", 'X-Api-Key: secret123\nstatus=401 err="bad" otp=654321', ("secret123", "654321")),
    )
    for label, raw, forbidden in unsafe_wrapped_cases:
      with self.subTest(unsafe_wrapped=label):
        rt = sanitize.redact_text(raw)
        sv = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rt, "X-Api-Key: [REDACTED]")
        self.assertEqual(sv, "X-Api-Key: [REDACTED]")
        self.assertEqual(rd1, "X-Api-Key: [REDACTED]")
        self.assertEqual(rd2, "X-Api-Key: [REDACTED]")
        for sec in forbidden:
          self.assertIn(sec, raw)
          self.assertNotIn(sec, rt)
          self.assertNotIn(sec, rd1)

    # 2. Unified wrapped-stop validation and already-redacted clamp: Pass-1 and
    #    Pass-2 of redact_diagnostic match across punctuation, outer quotes,
    #    quoted messages, JSON-escaped quotes, ratios, and bounded keys, while
    #    unsafe tails still clamp.
    idemp_cases = (
        ("trailing_punct_and_outer_quotes", 'Authorization: Custom\nstatus=401, request_id="req-17";', 'Authorization: [REDACTED] status=401, request_id="req-17";'),
        ("x_api_key_trailing_punct_and_quotes", 'X-Api-Key: secret123\nstatus=401, request_id="req-17";', 'X-Api-Key: [REDACTED] status=401, request_id="req-17";'),
        ("quoted_err_msg", 'Authorization: Custom\nstatus=401 err="bad request"', 'Authorization: [REDACTED] status=401 err="bad request"'),
        ("decimal_ratio", "Authorization: Custom\nstatus=401 ratio=0.75", "Authorization: [REDACTED] status=401 ratio=0.75"),
        ("json_escaped_empty_err", '{"err": "Authorization: Token\nerr=\\"\\""}', '{"err": "Authorization: [REDACTED] err=\\"\\""}'),
        ("json_escaped_x_api_key_err", '{"err": "X-Api-Key: secret123\nstatus=401 err=\\"bad\\""}', '{"err": "X-Api-Key: [REDACTED] status=401 err=\\"bad\\""}'),
        ("extended_keys_pass2_clamp", 'X-Api-Key: [REDACTED] status=401, method="GET"; path=/v1/items host=api.example.com level=WARN user_id=7 latency=12ms ratio=.5 err="ok"', 'X-Api-Key: [REDACTED] status=401, method="GET"; path=/v1/items host=api.example.com level=WARN user_id=7 latency=12ms ratio=.5 err="ok"'),
        ("unsafe_clamp_still_redacts", 'Authorization: [REDACTED] status=401; err="bad" otp=654321', "Authorization: [REDACTED]"),
        ("unquoted_err_clamp_redacts", "Authorization: [REDACTED] status=401 err=SECRETMSG", "Authorization: [REDACTED]"),
        ("unclosed_err_clamp_redacts", 'Authorization: [REDACTED] status=401 err="unclosed SECRET', "Authorization: [REDACTED]"),
    )
    for label, raw, expected_rd in idemp_cases:
      with self.subTest(clamp_idemp=label):
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(rd2, rd1)

    # 3. Scheme-only Authorization remainder validation on Pass 1.
    scheme_rem_cases = (
        ("scheme_status_session_leaked_closed", "Authorization: Custom\nstatus=401 session=SECRET_SESS", "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("SECRET_SESS",)),
        ("scheme_tok_status_session_closed", "Authorization: Custom\nfoo status=401 session=SECRET_SESS", "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("SECRET_SESS",)),
        ("scheme_status_method_session_closed", "Authorization: Custom\nstatus=401 method=GET session=SECRET_SESS", "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("SECRET_SESS",)),
        ("scheme_tok_status_obs_fold_closed", "Authorization: Custom\nfoo status=401\n  SECRET_OBS", "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("SECRET_OBS",)),
        ("scheme_safe_status_method_kept", "Authorization: Custom\nstatus=401 method=GET", "Authorization: [REDACTED]\nstatus=401 method=GET", "Authorization: [REDACTED] status=401 method=GET", ()),
        ("scheme_tok_safe_status_method_kept", "Authorization: Custom\nfoo status=401 method=GET", "Authorization: [REDACTED] status=401 method=GET", "Authorization: [REDACTED] status=401 method=GET", ()),
    )
    for label, raw, expected_rt, expected_rd, forbidden in scheme_rem_cases:
      with self.subTest(scheme_remainder=label):
        rt = sanitize.redact_text(raw)
        sv = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rt, expected_rt)
        self.assertEqual(sv, expected_rt)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(rd2, rd1)
        for sec in forbidden:
          self.assertIn(sec, raw)
          self.assertNotIn(sec, rt)
          self.assertNotIn(sec, sv)
          self.assertNotIn(sec, rd1)

    # 5a. _REQ_ID_VAL_RE requires >=1 hex letter for the 8-32 hex branch so
    #     pure-digit tails remain strictly capped at 20 digits (not 32).
    self.assertIsNotNone(sanitize._REQ_ID_VAL_RE.fullmatch("req-" + ("1" * 20)))
    self.assertIsNone(sanitize._REQ_ID_VAL_RE.fullmatch("req-" + ("1" * 21)))
    self.assertIsNone(sanitize._REQ_ID_VAL_RE.fullmatch("req-" + ("9" * 32)))
    self.assertIsNotNone(sanitize._REQ_ID_VAL_RE.fullmatch("req-1234567a"))
    self.assertIsNotNone(sanitize._REQ_ID_VAL_RE.fullmatch("REQ-DEADBEEF"))
    self.assertEqual(
        sanitize.redact_diagnostic("Authorization: [REDACTED] request_id=req-" + ("1" * 21), max_chars=500),
        "Authorization: [REDACTED]",
    )
    self.assertEqual(
        sanitize.redact_diagnostic("Authorization: [REDACTED] request_id=req-" + ("1" * 20), max_chars=500),
        "Authorization: [REDACTED] request_id=req-" + ("1" * 20),
    )

    # 5b. Sequence is imported in sanitize so runtime type-hint resolution works.
    self.assertIn("Sequence", sanitize.__dict__)
    hints = typing.get_type_hints(sanitize._span_covered_by_interval)
    self.assertIn("starts", hints)
    self.assertIn("ends", hints)

  def test_cookie_wrapped_diag_pass2_idempotency_and_quoted_msg_host_path_hardening(
      self,
  ) -> None:
    """Preserves Pass-2 idempotence on Cookie/Set-Cookie headers followed by
    wrapped safe diagnostics (including Path=/ and HttpOnly), rejects sensitive
    key assignments inside quoted diagnostic messages, hardens host/path
    allow-lists, and closes Digest/Custom parameterized wrap remainders."""
    # 1. Cookie / Set-Cookie wrapped safe diagnostic lines stay idempotent
    #    across redact_diagnostic Pass 1 and Pass 2 while unsafe tails fail closed.
    cookie_cases = (
        ("cookie_err_quoted", 'Cookie: sid=secret123\nstatus=401 err="bad"', 'Cookie: sid=[REDACTED]\nstatus=401 err="bad"', 'Cookie: sid=[REDACTED] status=401 err="bad"', ("secret123",)),
        ("cookie_method", "Cookie: sid=secret123\nstatus=401 method=GET", "Cookie: sid=[REDACTED]\nstatus=401 method=GET", "Cookie: sid=[REDACTED] status=401 method=GET", ("secret123",)),
        ("cookie_multi_pair_method", "Cookie: sid=secret123; tok=abc456\nstatus=401 method=GET", "Cookie: sid=[REDACTED]; tok=[REDACTED]\nstatus=401 method=GET", "Cookie: sid=[REDACTED]; tok=[REDACTED] status=401 method=GET", ("secret123", "abc456")),
        ("cookie_semicolon_in_diag", "Cookie: sid=secret123\nstatus=401; method=GET", "Cookie: sid=[REDACTED]\nstatus=401; method=GET", "Cookie: sid=[REDACTED] status=401; method=GET", ("secret123",)),
        ("set_cookie_path_err", 'Set-Cookie: sid=secret123; Path=/\nstatus=401 err="bad"', 'Set-Cookie: sid=[REDACTED]; Path=/\nstatus=401 err="bad"', 'Set-Cookie: sid=[REDACTED]; Path=/ status=401 err="bad"', ("secret123",)),
        ("set_cookie_path_method", "Set-Cookie: sid=secret123; Path=/\nstatus=401 method=GET", "Set-Cookie: sid=[REDACTED]; Path=/\nstatus=401 method=GET", "Set-Cookie: sid=[REDACTED]; Path=/ status=401 method=GET", ("secret123",)),
        ("set_cookie_path_httponly_err", 'Set-Cookie: sid=secret123; Path=/; HttpOnly\nstatus=401 err="bad"', 'Set-Cookie: sid=[REDACTED]; Path=/; HttpOnly\nstatus=401 err="bad"', 'Set-Cookie: sid=[REDACTED]; Path=/; HttpOnly status=401 err="bad"', ("secret123",)),
        ("set_cookie_comma_in_diag", 'Set-Cookie: sid=secret123; Path=/\nstatus=401, err="bad"', 'Set-Cookie: sid=[REDACTED]; Path=/\nstatus=401, err="bad"', 'Set-Cookie: sid=[REDACTED]; Path=/ status=401, err="bad"', ("secret123",)),
        ("cookie_unsafe_session_closed", "Cookie: sid=secret123\nstatus=401 session=SECRET_CK", "Cookie: sid=[REDACTED]", "Cookie: sid=[REDACTED]", ("secret123", "SECRET_CK")),
    )
    for label, raw, expected_rt, expected_rd, forbidden in cookie_cases:
      with self.subTest(cookie_idemp=label):
        rt = sanitize.redact_text(raw)
        sv = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rt, expected_rt)
        self.assertEqual(sv, expected_rt)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(rd2, rd1)
        for sec in forbidden:
          self.assertIn(sec, raw)
          self.assertNotIn(sec, rt)
          self.assertNotIn(sec, sv)
          self.assertNotIn(sec, rd1)

    # 2. Quoted diagnostic messages containing sensitive key assignments fail
    #    closed while ordinary prose messages remain preserved.
    quoted_msg_blocked = (
        ("x_api_key_err_password", 'X-Api-Key: secret123\nstatus=401 err="password: hunter2xyz"', "X-Api-Key: [REDACTED]", ("secret123", "hunter2xyz")),
        ("x_api_key_err_client_secret", 'X-Api-Key: secret123\nstatus=401 err="client_secret: zzz9SECRET"', "X-Api-Key: [REDACTED]", ("secret123", "zzz9SECRET")),
        ("bearer_err_password", 'Authorization: Bearer abc\nstatus=401 err="password: hunter2xyz"', "Authorization: [REDACTED]", ("hunter2xyz",)),
        ("redacted_clamp_err_password", 'Authorization: [REDACTED] status=401 err="password: hunter2xyz"', "Authorization: [REDACTED]", ("hunter2xyz",)),
    )
    for label, raw, expected, forbidden in quoted_msg_blocked:
      with self.subTest(quoted_msg_blocked=label):
        rt = sanitize.redact_text(raw)
        sv = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rt, expected)
        self.assertEqual(sv, expected)
        self.assertEqual(rd1, expected)
        self.assertEqual(rd2, expected)
        for sec in forbidden:
          self.assertIn(sec, raw)
          self.assertNotIn(sec, rt)
          self.assertNotIn(sec, rd1)

    for label, msg in (
        ("bad", "bad"),
        ("connection_refused", "connection refused"),
        ("upstream_timeout", "upstream timeout"),
    ):
      with self.subTest(quoted_msg_kept=label):
        raw = f'X-Api-Key: secret123\nstatus=401 err="{msg}"'
        self.assertEqual(sanitize.redact_text(raw), f'X-Api-Key: [REDACTED]\nstatus=401 err="{msg}"')
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(rd1, f'X-Api-Key: [REDACTED] status=401 err="{msg}"')
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    # 3. Host and path hardening: reject long uppercase secret-like host labels
    #    and 12+ char mixed alnum or token-route path segments while keeping
    #    legitimate mixed-case hosts and ordinary paths.
    for label, raw, secret in (
        ("host_upper_secret_label", "X-Api-Key: secret123\nstatus=401 host=ZZSECRETPASSWORD.COM", "ZZSECRETPASSWORD"),
        ("path_reset_alnum_token", "X-Api-Key: secret123\nstatus=401 path=/reset/a1b2c3d4e5f6g7", "a1b2c3d4e5f6g7"),
        ("path_verify_short_token", "X-Api-Key: secret123\nstatus=401 path=/verify/ab12cd34", "ab12cd34"),
    ):
      with self.subTest(host_path_blocked=label):
        rt = sanitize.redact_text(raw)
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rt, "X-Api-Key: [REDACTED]")
        self.assertEqual(rd1, "X-Api-Key: [REDACTED]")
        self.assertEqual(rd2, "X-Api-Key: [REDACTED]")
        self.assertIn(secret, raw)
        self.assertNotIn(secret, rt)
        self.assertNotIn(secret, rd1)

    for label, field in (
        ("host_us_east_1", "host=US-EAST-1.example.com"),
        ("host_bq_upper_prefix", "host=BQ.googleapis.com"),
        ("path_numeric_user", "path=/v1/users/42"),
        ("path_project_jobs", "path=/api/v2/projects/my-proj/jobs"),
        ("path_dataset_demo123", "path=/v1/datasets/demo123/tables"),
    ):
      with self.subTest(host_path_kept=label):
        raw = f"X-Api-Key: secret123\nstatus=401 {field}"
        self.assertEqual(sanitize.redact_text(raw), f"X-Api-Key: [REDACTED]\nstatus=401 {field}")
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(rd1, f"X-Api-Key: [REDACTED] status=401 {field}")
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    # 4. Parameterized Digest / Custom Authorization followed by an unsafe
    #    diagnostic-stop line fails closed on Pass 1 while safe stops remain kept.
    for label, raw, expected_rt, expected_rd, forbidden in (
        ("digest_unsafe_session", 'Authorization: Digest realm="test"\nstatus=401 session=SECRET_SESS', "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("SECRET_SESS",)),
        ("custom_param_unsafe_session", 'Authorization: Custom\nrealm="test"\nstatus=401 session=SECRET_SESS', "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("SECRET_SESS",)),
        ("digest_safe_method_kept", 'Authorization: Digest realm="test"\nstatus=401 method=GET', "Authorization: [REDACTED]\nstatus=401 method=GET", "Authorization: [REDACTED] status=401 method=GET", ()),
    ):
      with self.subTest(param_auth_wrap=label):
        rt = sanitize.redact_text(raw)
        sv = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rt, expected_rt)
        self.assertEqual(sv, expected_rt)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(rd2, rd1)
        for sec in forbidden:
          self.assertIn(sec, raw)
          self.assertNotIn(sec, rt)
          self.assertNotIn(sec, rd1)

  def test_quoted_msg_allowlist_first_tok_continuation_delim_clamp_token_path_and_cookie_attrs(
      self,
  ) -> None:
    """Blocks non-allowlisted key=val and non-benign key: inside quoted
    diagnostic messages, validates remainder on first-token wrapped
    continuations, preserves Pass-2 idempotence across [REDACTED][,; ] tails,
    blocks numeric OTP segments in token-route paths, counts fullmatch/sub on
    _CountingRegex, and hardens Set-Cookie attributes and hyphenated uppercase
    hosts."""
    # 1. Quoted-message interior allowlist: reject otp=, sid=, session=, pass:
    #    while preserving ordinary prose messages and safe diag KVs.
    quoted_blocked = (
        ("x_api_key_quoted_otp", 'X-Api-Key: secret123\nstatus=401 err="otp=654321"', "X-Api-Key: [REDACTED]", ("secret123", "654321")),
        ("cookie_quoted_sid", 'Cookie: sid=secret123\nstatus=401 err="invalid sid=secret123"', "Cookie: sid=[REDACTED]", ("secret123",)),
        ("bearer_quoted_session", 'Authorization: Bearer abc\nstatus=401 err="session=SECRET_Q"', "Authorization: [REDACTED]", ("SECRET_Q",)),
        ("x_api_key_quoted_pass_colon", 'X-Api-Key: secret123\nstatus=401 err="pass: hunter2pass"', "X-Api-Key: [REDACTED]", ("secret123", "hunter2pass")),
    )
    for label, raw, expected, forbidden in quoted_blocked:
      with self.subTest(quoted_msg_allowlist=label):
        rt = sanitize.redact_text(raw)
        sv = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rt, expected)
        self.assertEqual(sv, expected)
        self.assertEqual(rd1, expected)
        self.assertEqual(rd2, expected)
        for sec in forbidden:
          self.assertIn(sec, raw)
          self.assertNotIn(sec, rt)
          self.assertNotIn(sec, sv)
          self.assertNotIn(sec, rd1)

    for label, tail in (
        ("password_reset_prose", 'err="password reset required"'),
        ("error_colon_prose", 'msg="Error: connection refused"'),
        ("safe_status_kv_in_msg", 'err="status=401"'),
    ):
      with self.subTest(quoted_msg_benign=label):
        raw = f"X-Api-Key: secret123\nstatus=401 {tail}"
        self.assertEqual(sanitize.redact_text(raw), f"X-Api-Key: [REDACTED]\nstatus=401 {tail}")
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(rd1, f"X-Api-Key: [REDACTED] status=401 {tail}")
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    # 2. First-token wrapped continuation validates remainder before stopping.
    first_tok_cases = (
        ("bearer_first_tok_unsafe_otp", "Authorization: Bearer my_secret_token_123456\nXYZ123 status=401 otp=987654", "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("my_secret_token_123456", "XYZ123", "987654")),
        ("x_api_key_first_tok_unsafe_otp", "X-Api-Key: secret123\nXYZ123 status=401 otp=987654", "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]", ("secret123", "XYZ123", "987654")),
        ("bearer_first_tok_obs_fold", "Authorization: Bearer my_secret_token_123456\nXYZ123 status=401\n  SECRET_OBS", "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("my_secret_token_123456", "XYZ123", "SECRET_OBS")),
        ("bearer_first_tok_safe_method", "Authorization: Bearer my_secret_token_123456\nXYZ123 status=401 method=GET", "Authorization: [REDACTED] status=401 method=GET", "Authorization: [REDACTED] status=401 method=GET", ("my_secret_token_123456", "XYZ123")),
    )
    for label, raw, expected_rt, expected_rd, forbidden in first_tok_cases:
      with self.subTest(first_tok_cont=label):
        rt = sanitize.redact_text(raw)
        sv = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rt, expected_rt)
        self.assertEqual(sv, expected_rt)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(rd2, rd1)
        for sec in forbidden:
          self.assertIn(sec, raw)
          self.assertNotIn(sec, rt)
          self.assertNotIn(sec, sv)
          self.assertNotIn(sec, rd1)

    # 3. Delimiter (',' or ';') immediately after [REDACTED] before a retained
    #    safe diagnostic tail stays Pass-2 idempotent while unsafe tails fail closed.
    for label, raw, expected_rd in (
        ("bearer_semicolon_retained_req_id", 'Authorization: Bearer\nmethod=GET; err="token=X"; request_id="req-17"', 'Authorization: [REDACTED]; request_id="req-17"'),
        ("digest_comma_retained_err", 'Authorization: Digest realm="x"\nuser_id=X, err="bad"', 'Authorization: [REDACTED], err="bad"'),
        ("redacted_comma_unsafe_otp_clamped", "Authorization: [REDACTED], otp=654321", "Authorization: [REDACTED]"),
    ):
      with self.subTest(delim_clamp=label):
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(rd2, rd1)

    # 4. Numeric OTP segments in token-route paths fail closed while regular
    #    numeric path IDs remain preserved.
    for label, raw, secret in (
        ("path_verify_numeric_otp", "X-Api-Key: secret123\nstatus=401 path=/verify/987654", "987654"),
        ("path_reset_numeric_otp", "X-Api-Key: secret123\nstatus=401 path=/reset/12345678", "12345678"),
    ):
      with self.subTest(token_route_otp=label):
        rt = sanitize.redact_text(raw)
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(rt, "X-Api-Key: [REDACTED]")
        self.assertEqual(rd1, "X-Api-Key: [REDACTED]")
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)
        self.assertIn(secret, raw)
        self.assertNotIn(secret, rt)
        self.assertNotIn(secret, rd1)

    # 5. _CountingRegex explicitly counts fullmatch and sub (calls, matched, window).
    c_fm = _CountingRegex(sanitize._BEARER_BASIC_RE)
    self.assertIsNotNone(c_fm.fullmatch("Bearer abcdefgh"))
    self.assertEqual(c_fm.calls, 1)
    self.assertEqual(c_fm.window_chars, len("Bearer abcdefgh"))
    self.assertEqual(c_fm.matched_chars, len("Bearer abcdefgh"))
    c_sub = _CountingRegex(sanitize._BEARER_BASIC_RE)
    self.assertEqual(c_sub.sub("[M]", "x Bearer abcdefgh y"), "x [M] y")
    self.assertEqual(c_sub.calls, 1)
    self.assertEqual(c_sub.window_chars, len("x Bearer abcdefgh y"))
    self.assertEqual(c_sub.matched_chars, len("Bearer abcdefgh"))

    # 6. Set-Cookie attribute hardening & hyphenated uppercase host rejection.
    for label, raw, expected, secret in (
        ("set_cookie_secret_path", "Set-Cookie: sid=[REDACTED]; Path=/SECRETPATHabc123 status=401", "Set-Cookie: sid=[REDACTED]; Path=[REDACTED]", "SECRETPATHabc123"),
        ("set_cookie_secret_domain", "Set-Cookie: sid=[REDACTED]; Domain=SECRETTOKEN123 status=401", "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED]", "SECRETTOKEN123"),
        ("set_cookie_secret_samesite", "Set-Cookie: sid=[REDACTED]; SameSite=SECRETVAL status=401", "Set-Cookie: sid=[REDACTED]; SameSite=[REDACTED]", "SECRETVAL"),
        ("set_cookie_secret_priority", "Set-Cookie: sid=[REDACTED]; Priority=SECRETVAL status=401", "Set-Cookie: sid=[REDACTED]; Priority=[REDACTED]", "SECRETVAL"),
        ("host_hyphenated_upper_secret", "X-Api-Key: secret123\nstatus=401 host=ZZSECRET-PASSWORD.COM", "X-Api-Key: [REDACTED]", "ZZSECRET-PASSWORD"),
    ):
      with self.subTest(p3_hardening=label):
        rt = sanitize.redact_text(raw)
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rt, expected)
        self.assertEqual(rd1, expected)
        self.assertEqual(rd2, expected)
        self.assertIn(secret, raw)
        self.assertNotIn(secret, rt)
        self.assertNotIn(secret, rd1)

    safe_sc = "Set-Cookie: sid=[REDACTED]; Path=/; Domain=.example.com; SameSite=Lax; Priority=High status=401"
    self.assertEqual(sanitize.redact_diagnostic(safe_sc, max_chars=500), safe_sc)

  def test_quoted_msg_secret_echo_and_multi_token_continuation_stop_keys(
      self,
  ) -> None:
    """Blocks quoted diagnostic messages that echo redacted header secrets or
    contain bare mixed-alphanumeric secret tokens, and validates multi-token
    leading continuations before _DIAG_STOP_KEYS linearly with Pass-2 parity."""
    # 1. Quoted message echoing the redacted header secret must fail closed.
    echo_cases = (
        ("x_api_key_exact_echo", 'X-Api-Key: secret123\nstatus=401 err="secret123"', "X-Api-Key: [REDACTED]", ("secret123",)),
        ("cookie_prefix_echo", 'Cookie: sid=secret123\nstatus=401 err="secret123 rejected"', "Cookie: sid=[REDACTED]", ("secret123",)),
        ("cookie_suffix_echo", 'Cookie: sid=secret123\nstatus=401 err="invalid secret123"', "Cookie: sid=[REDACTED]", ("secret123",)),
        ("bearer_echo", 'Authorization: Bearer abcdefTOKEN99\nstatus=401 err="abcdefTOKEN99"', "Authorization: [REDACTED]", ("abcdefTOKEN99",)),
        ("proxy_basic_echo", 'Proxy-Authorization: Basic dXNlcjpwYXNz\nstatus=401 err="bad creds dXNlcjpwYXNz"', "Proxy-Authorization: [REDACTED]", ("dXNlcjpwYXNz",)),
        ("x_api_key_prose_echo", 'X-Api-Key: secret123\nstatus=401 err="API key secret123 is invalid"', "X-Api-Key: [REDACTED]", ("secret123",)),
        ("bare_alnum_hunter2pass", 'X-Api-Key: secret123\nstatus=401 err="Error: hunter2pass"', "X-Api-Key: [REDACTED]", ("secret123", "hunter2pass")),
        ("bare_alnum_abc123def456", 'X-Api-Key: secret123\nstatus=401 err="Error: abc123def456"', "X-Api-Key: [REDACTED]", ("secret123", "abc123def456")),
    )
    for label, raw, expected, forbidden in echo_cases:
      with self.subTest(secret_echo=label):
        rt = sanitize.redact_text(raw)
        sv = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rt, expected)
        self.assertEqual(sv, expected)
        self.assertEqual(rd1, expected)
        self.assertEqual(rd2, expected)
        for sec in forbidden:
          self.assertIn(sec, raw)
          self.assertNotIn(sec, rt)
          self.assertNotIn(sec, sv)
          self.assertNotIn(sec, rd1)

    for label, tail in (
        ("bad", 'err="bad"'),
        ("connection_refused", 'err="connection refused"'),
        ("upstream_timeout", 'err="upstream timeout"'),
        ("password_reset", 'err="password reset required"'),
        ("error_colon", 'msg="Error: connection refused"'),
        ("safe_status_kv", 'err="status=401"'),
    ):
      with self.subTest(benign_msg=label):
        raw = f"X-Api-Key: secret123\nstatus=401 {tail}"
        self.assertEqual(sanitize.redact_text(raw), f"X-Api-Key: [REDACTED]\nstatus=401 {tail}")
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(rd1, f"X-Api-Key: [REDACTED] status=401 {tail}")
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    # 2. Multi-token leading continuations before _DIAG_STOP_KEYS redact unsafe
    #    tails on Pass 1 and collapse all leading tokens cleanly on safe tails.
    multi_tok_cases = (
        ("x_api_key_2tok_unsafe_otp", "X-Api-Key: secret123\nXYZ123 XYZ456 status=401 otp=987654", "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]", ("secret123", "XYZ123", "XYZ456", "987654")),
        ("bearer_3tok_unsafe_otp", "Authorization: Bearer tok\nA1 B2 C3 status=401 otp=987654", "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("A1", "B2", "C3", "987654")),
        ("x_api_key_2tok_secret_echo", 'X-Api-Key: secret123\nXYZ123 XYZ456 status=401 err="secret123"', "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]", ("secret123", "XYZ123", "XYZ456")),
        ("x_api_key_2tok_safe_method", "X-Api-Key: secret123\nXYZ123 XYZ456 status=401 method=GET", "X-Api-Key: [REDACTED] status=401 method=GET", "X-Api-Key: [REDACTED] status=401 method=GET", ("secret123", "XYZ123", "XYZ456")),
        ("bearer_3tok_safe_method", "Authorization: Bearer tok\nA1 B2 C3 status=401 method=GET", "Authorization: [REDACTED] status=401 method=GET", "Authorization: [REDACTED] status=401 method=GET", ("A1", "B2", "C3")),
    )
    for label, raw, expected_rt, expected_rd, forbidden in multi_tok_cases:
      with self.subTest(multi_tok_cont=label):
        rt = sanitize.redact_text(raw)
        sv = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rt, expected_rt)
        self.assertEqual(sv, expected_rt)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(rd2, rd1)
        for sec in forbidden:
          self.assertIn(sec, raw)
          self.assertNotIn(sec, rt)
          self.assertNotIn(sec, sv)
          self.assertNotIn(sec, rd1)

    # 3. Linear scaling work-counter guard for long multi-token continuations.
    for kind, tail, expected in (
        ("safe_tail", "status=401 code=200", "X-Api-Key: [REDACTED] status=401 code=200"),
        ("unsafe_tail", "status=401 otp=987654", "X-Api-Key: [REDACTED]"),
    ):
      with self.subTest(multi_tok_linear=kind):
        works: list[int] = []
        for n in (1_000, 4_000):
          payload = "X-Api-Key: secret123\n" + ("A1 " * n) + tail
          c_kv = _CountingRegex(sanitize._DIAG_KV_KEY_RE)
          with mock.patch.object(sanitize, "_DIAG_KV_KEY_RE", c_kv):
            out = sanitize.redact_text(payload)
          self.assertEqual(out, expected)
          works.append(c_kv.calls + c_kv.matched_chars + c_kv.window_chars)
        self.assertGreater(works[0], 0)
        self.assertLessEqual(
            works[1] / works[0],
            5.0,
            f"Non-linear multi-token continuation work ({kind}): w1k={works[0]} w4k={works[1]}",
        )

  def test_set_cookie_attr_unification_quoted_msg_bypasses_cookie_auth_remainders_and_path_otp_runs(
      self,
  ) -> None:
    """Unifies Set-Cookie attribute validation across Pass 1, Pass 2, and secret
    extraction; closes glued/quoted-key/comma-joined/same-line quoted-message
    bypasses; closes wrapped Cookie/Auth continuation and obs-fold gaps;
    handles repeated delimiters cleanly; and blocks hyphenated/compound
    token-route numeric OTP paths."""
    # 1. Unified Set-Cookie attribute validation across Pass 1, Pass 2, and
    #    secret-token extraction.
    sc_cases = (
        ("samesite_secret", 'Set-Cookie: sid=secret123; SameSite=SECRETVAL\nstatus=401 err="bad"', 'Set-Cookie: sid=[REDACTED]; SameSite=[REDACTED]\nstatus=401 err="bad"', 'Set-Cookie: sid=[REDACTED]; SameSite=[REDACTED] status=401 err="bad"', ("secret123", "SECRETVAL")),
        ("priority_secret", 'Set-Cookie: sid=secret123; Priority=SECRETVAL\nstatus=401 err="bad"', 'Set-Cookie: sid=[REDACTED]; Priority=[REDACTED]\nstatus=401 err="bad"', 'Set-Cookie: sid=[REDACTED]; Priority=[REDACTED] status=401 err="bad"', ("secret123", "SECRETVAL")),
        ("path_secret", 'Set-Cookie: sid=secret123; Path=/SECRETPATHabc123\nstatus=401 err="bad"', 'Set-Cookie: sid=[REDACTED]; Path=[REDACTED]\nstatus=401 err="bad"', 'Set-Cookie: sid=[REDACTED]; Path=[REDACTED] status=401 err="bad"', ("secret123", "SECRETPATHabc123")),
        ("domain_secret", 'Set-Cookie: sid=secret123; Domain=SECRETTOKEN123\nstatus=401 err="bad"', 'Set-Cookie: sid=[REDACTED]; Domain=[REDACTED]\nstatus=401 err="bad"', 'Set-Cookie: sid=[REDACTED]; Domain=[REDACTED] status=401 err="bad"', ("secret123", "SECRETTOKEN123")),
        ("path_verify_otp", 'Set-Cookie: sid=secret123; Path=/verify/987654\nstatus=401 err="bad"', 'Set-Cookie: sid=[REDACTED]; Path=[REDACTED]\nstatus=401 err="bad"', 'Set-Cookie: sid=[REDACTED]; Path=[REDACTED] status=401 err="bad"', ("secret123", "987654")),
        ("expires_invalid_echoed", 'Set-Cookie: sid=ok12; Expires=my_secret_val\nstatus=401 err="my_secret_val"', "Set-Cookie: sid=[REDACTED]; Expires=[REDACTED]", "Set-Cookie: sid=[REDACTED]; Expires=[REDACTED]", ("ok12", "my_secret_val")),
        ("benign_attrs_kept", 'Set-Cookie: sid=secret123; Path=/; HttpOnly; SameSite=Lax\nstatus=401 err="bad"', 'Set-Cookie: sid=[REDACTED]; Path=/; HttpOnly; SameSite=Lax\nstatus=401 err="bad"', 'Set-Cookie: sid=[REDACTED]; Path=/; HttpOnly; SameSite=Lax status=401 err="bad"', ("secret123",)),
    )
    for label, raw, expected_rt, expected_rd, forbidden in sc_cases:
      with self.subTest(set_cookie_unified=label):
        rt1 = sanitize.redact_text(raw)
        rt2 = sanitize.redact_text(rt1)
        sv = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rt1, expected_rt)
        self.assertEqual(rt2, rt1)
        self.assertEqual(sv, expected_rt)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(rd2, rd1)
        for sec in forbidden:
          self.assertIn(sec, raw)
          self.assertNotIn(sec, rt1)
          self.assertNotIn(sec, sv)
          self.assertNotIn(sec, rd1)

    # 2. Quoted-message & secret-extraction bypasses (glued labels, code: OTP,
    #    non-alpha LHS, quoted JSON/dict keys, comma-joined Digest params, and
    #    same-line wrapped continuation secret echoes).
    quoted_bypass_cases = (
        ("glued_error_alnum", 'X-Api-Key: secret123\nstatus=401 err="Error:hunter2pass"', "X-Api-Key: [REDACTED]", ("secret123", "hunter2pass")),
        ("glued_error_secret_prefix", 'X-Api-Key: secret123\nstatus=401 err="Error:sk_12345"', "X-Api-Key: [REDACTED]", ("secret123", "sk_12345")),
        ("colon_code_otp", 'X-Api-Key: secret123\nstatus=401 err="code: 654321"', "X-Api-Key: [REDACTED]", ("secret123", "654321")),
        ("non_alpha_eq_lhs", 'X-Api-Key: secret123\nstatus=401 err="0=hunter2pass"', "X-Api-Key: [REDACTED]", ("secret123", "hunter2pass")),
        ("non_alpha_colon_lhs", 'X-Api-Key: secret123\nstatus=401 err="123:hunter2pass"', "X-Api-Key: [REDACTED]", ("secret123", "hunter2pass")),
        ("quoted_dict_otp", 'X-Api-Key: secret123\nstatus=401 err="{\'otp\': \'654321\'}"', "X-Api-Key: [REDACTED]", ("secret123", "654321")),
        ("quoted_json_sid", 'X-Api-Key: secret123\nstatus=401 err="{\\"sid\\": \\"my_secret\\"}"', "X-Api-Key: [REDACTED]", ("secret123", "my_secret")),
        ("digest_comma_joined_echo", 'Authorization: Digest realm="api",nonce="secret99",response="99887766"\nstatus=401 err="secret99 99887766"', "Authorization: [REDACTED]", ("secret99", "99887766")),
        ("same_line_cont_echo_xapikey", 'X-Api-Key: secret123\nXYZ123 XYZ456 status=401 err="XYZ456"', "X-Api-Key: [REDACTED]", ("secret123", "XYZ123", "XYZ456")),
        ("same_line_cont_echo_bearer", 'Authorization: Bearer\nmy_secret_token status=401 err="my_secret_token"', "Authorization: [REDACTED]", ("my_secret_token",)),
    )
    for label, raw, expected, forbidden in quoted_bypass_cases:
      with self.subTest(quoted_bypass=label):
        rt1 = sanitize.redact_text(raw)
        rt2 = sanitize.redact_text(rt1)
        sv = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rt1, expected)
        self.assertEqual(rt2, rt1)
        self.assertEqual(sv, expected)
        self.assertEqual(rd1, expected)
        self.assertEqual(rd2, rd1)
        for sec in forbidden:
          self.assertIn(sec, raw)
          self.assertNotIn(sec, rt1)
          self.assertNotIn(sec, sv)
          self.assertNotIn(sec, rd1)

    benign_code_colon = 'X-Api-Key: secret123\nstatus=401 err="code: 401"'
    self.assertEqual(
        sanitize.redact_text(benign_code_colon),
        'X-Api-Key: [REDACTED]\nstatus=401 err="code: 401"',
    )
    rd_bc = sanitize.redact_diagnostic(benign_code_colon, max_chars=500)
    self.assertEqual(rd_bc, 'X-Api-Key: [REDACTED] status=401 err="code: 401"')
    self.assertEqual(sanitize.redact_diagnostic(rd_bc, max_chars=500), rd_bc)

    # 3. Wrapped continuation & Cookie/Auth remainder + obs-fold validation.
    cont_cases = (
        ("digest_quoted_end_multi_tok_otp", 'Authorization: Digest realm="x",nonce="secNonce88"\nXYZ123 XYZ456 status=401 otp=654321', "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("secNonce88", "XYZ123", "XYZ456", "654321")),
        ("cookie_70_param_list_otp", "Cookie: " + ("a" * 70) + "=secret123\ntok=abc456; c=def789 status=401 otp=987654", "Cookie: " + ("a" * 70) + "=[REDACTED]; c=[REDACTED]", "Cookie: " + ("a" * 70) + "=[REDACTED]; c=[REDACTED]", ("secret123", "abc456", "def789", "987654")),
        ("cookie_leading_semi_otp_diag", "Cookie: sid=secret123\n; tok=abc456 status=401 otp=987654", "Cookie: sid=[REDACTED]; tok=[REDACTED]", "Cookie: sid=[REDACTED]; tok=[REDACTED]", ("secret123", "abc456", "987654")),
        ("digest_param_cont_obs_fold", 'Authorization: Digest realm="x"\nnonce="secret1" status=401\n  SECRET_OBS', "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("secret1", "SECRET_OBS")),
        ("bearer_mid_nonce_unsafe_diag", 'Authorization: Bearer myBearerSecret99\nnonce="secMid44", status=401 err="otp=654321"', "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("myBearerSecret99", "secMid44", "654321")),
    )
    for label, raw, expected_rt, expected_rd, forbidden in cont_cases:
      with self.subTest(cont_remainder=label):
        rt1 = sanitize.redact_text(raw)
        rt2 = sanitize.redact_text(rt1)
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rt2, rt1)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(rd2, rd1)
        if expected_rt is not None:
          self.assertEqual(rt1, expected_rt)
          self.assertEqual(sanitize.sanitize_value({"m": raw})["m"], expected_rt)
          for sec in forbidden:
            self.assertIn(sec, raw)
            self.assertNotIn(sec, rt1)
        for sec in forbidden:
          self.assertIn(sec, raw)
          self.assertNotIn(sec, rd1)

    # 4. Repeated delimiters (,, / ;;) after [REDACTED] stay Pass-2 idempotent.
    for label, raw, expected in (
        ("digest_double_comma", 'Authorization: Digest realm="x"\nnonce="secret",, status=401', "Authorization: [REDACTED],, status=401"),
        ("bearer_double_semi", 'Authorization: Bearer\nerr="token=X";; request_id="req-17"', 'Authorization: [REDACTED];; request_id="req-17"'),
    ):
      with self.subTest(repeated_delim=label):
        rt1 = sanitize.redact_text(raw)
        rt2 = sanitize.redact_text(rt1)
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rt1, expected)
        self.assertEqual(rt2, rt1)
        self.assertEqual(rd1, expected)
        self.assertEqual(rd2, rd1)

    # 5. Hyphenated numeric OTPs, >20-digit hyphenated runs, and compound/OTP
    #    token-route paths fail closed while short non-token paths stay kept.
    for label, raw, secret in (
        ("hyphenated_verify_otp", "X-Api-Key: secret123\nstatus=401 path=/verify/123-456", "123-456"),
        ("over20_hyphenated_digits", "X-Api-Key: secret123\nstatus=401 path=/v1/123456789012345678901234-567890", "567890"),
        ("compound_password_reset_otp", "X-Api-Key: secret123\nstatus=401 path=/password-reset/987654", "987654"),
        ("compound_verify_email_otp", "X-Api-Key: secret123\nstatus=401 path=/verify-email/987654", "987654"),
        ("otp_route_numeric", "X-Api-Key: secret123\nstatus=401 path=/otp/987654", "987654"),
    ):
      with self.subTest(path_otp_hardening=label):
        rt1 = sanitize.redact_text(raw)
        rt2 = sanitize.redact_text(rt1)
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rt1, "X-Api-Key: [REDACTED]")
        self.assertEqual(rt2, rt1)
        self.assertEqual(rd1, "X-Api-Key: [REDACTED]")
        self.assertEqual(rd2, rd1)
        self.assertIn(secret, raw)
        self.assertNotIn(secret, rt1)
        self.assertNotIn(secret, rd1)

    for label, path_val in (("users_42", "/v1/users/42"), ("items_123_45", "/v1/items/123-45")):
      with self.subTest(path_benign=label):
        raw = f"X-Api-Key: secret123\nstatus=401 path={path_val}"
        self.assertEqual(sanitize.redact_text(raw), f"X-Api-Key: [REDACTED]\nstatus=401 path={path_val}")
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(rd1, f"X-Api-Key: [REDACTED] status=401 path={path_val}")
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

  def test_set_cookie_partial_overlap_prose_before_diag_cookie_lead_semi_json_quotes_and_key_wrappers(
      self,
  ) -> None:
    """Validates reconstructed Set-Cookie paths on partial inner overlaps,
    absorbs unsafe diag tails after prose/paren tokens on wrapped continuations,
    folds Cookie leading-semicolon continuations across redact_text and
    sanitize_value, blocks Set-Cookie path sub-segment echoes, handles
    JSON-escaped inner quotes in tail checks, and rejects wrapped quoted keys
    and standalone 6+ digit OTPs in quoted diagnostic messages."""
    ghp = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"

    # 1. Set-Cookie Path= partial-overlap validation (reconstructed full path).
    sc_overlap_cases = (
        ("secret_seg_before_ghp", f'Set-Cookie: sid=sec1; Path=/SECRETPATHabc123/{ghp}\nstatus=401 err="bad"', 'Set-Cookie: sid=[REDACTED]; Path=[REDACTED]\nstatus=401 err="bad"', 'Set-Cookie: sid=[REDACTED]; Path=[REDACTED] status=401 err="bad"', ("sec1", "SECRETPATHabc123", ghp)),
        ("verify_otp_before_ghp", f'Set-Cookie: sid=sec1; Path=/verify/987654/{ghp}\nstatus=401 err="bad"', 'Set-Cookie: sid=[REDACTED]; Path=[REDACTED]\nstatus=401 err="bad"', 'Set-Cookie: sid=[REDACTED]; Path=[REDACTED] status=401 err="bad"', ("sec1", "987654", ghp)),
        ("benign_prefix_before_ghp", f'Set-Cookie: sid=sec1; Path=/api/v1/{ghp}\nstatus=401 err="bad"', 'Set-Cookie: sid=[REDACTED]; Path=/api/v1/[REDACTED:github-token]\nstatus=401 err="bad"', 'Set-Cookie: sid=[REDACTED]; Path=/api/v1/[REDACTED:github-token] status=401 err="bad"', ("sec1", ghp)),
    )
    for label, raw, expected_rt, expected_rd, forbidden in sc_overlap_cases:
      with self.subTest(sc_partial_overlap=label):
        rt1 = sanitize.redact_text(raw)
        rt2 = sanitize.redact_text(rt1)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        sv2 = sanitize.sanitize_value({"m": sv1})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rt1, expected_rt)
        self.assertEqual(rt2, rt1)
        self.assertEqual(sv1, expected_rt)
        self.assertEqual(sv2, sv1)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(rd2, rd1)
        for sec in forbidden:
          self.assertIn(sec, raw)
          self.assertNotIn(sec, rt1)
          self.assertNotIn(sec, sv1)
          self.assertNotIn(sec, rd1)

    # 2. Prose/parenthesized tokens before unsafe _DIAG_STOP_KEYS on wrapped
    #    continuation lines fail closed on Pass 1 with rt1 == rt2 and rd1 == rd2.
    prose_diag_cases = (
        ("bearer_warning_unsafe_otp", "Authorization: Bearer myTok\nXYZ123 Warning status=401 otp=654321", "Authorization: [REDACTED]", ("myTok", "XYZ123", "654321")),
        ("x_api_key_warning_echo", 'X-Api-Key: secret123\nXYZ123 Warning status=401 err="secret123"', "X-Api-Key: [REDACTED]", ("secret123", "XYZ123")),
        ("x_api_key_paren_echo", 'X-Api-Key: secret123\nXYZ123 (debug) status=401 err="secret123"', "X-Api-Key: [REDACTED]", ("secret123", "XYZ123")),
    )
    for label, raw, expected, forbidden in prose_diag_cases:
      with self.subTest(prose_before_diag=label):
        rt1 = sanitize.redact_text(raw)
        rt2 = sanitize.redact_text(rt1)
        sv = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rt1, expected)
        self.assertEqual(rt2, rt1)
        self.assertEqual(sv, expected)
        self.assertEqual(rd1, expected)
        self.assertEqual(rd2, rd1)
        for sec in forbidden:
          self.assertIn(sec, raw)
          self.assertNotIn(sec, rt1)
          self.assertNotIn(sec, sv)
          self.assertNotIn(sec, rd1)

    # Benign prose after opaque continuation token without _DIAG_STOP_KEYS stays intact on Pass 1.
    benign_prose_cont = "X-Api-Key: secret123\nXYZ123 Warning retrying later"
    self.assertEqual(
        sanitize.redact_text(benign_prose_cont),
        "X-Api-Key: [REDACTED] Warning retrying later",
    )

    # 3. Cookie newline-wrapped leading-semicolon continuations fold across
    #    redact_text, sanitize_value, and redact_diagnostic.
    for label, raw, expected, forbidden in (
        ("cookie_lead_semi_tok_otp", "Cookie: sid=secret123\n; tok=abc456 status=401 otp=987654", "Cookie: sid=[REDACTED]; tok=[REDACTED]", ("secret123", "abc456", "987654")),
        ("cookie_lead_semi_status_echo", 'Cookie: sid=secret123\n; status=401 err="secret123"', "Cookie: sid=[REDACTED]; status=[REDACTED]", ("secret123",)),
    ):
      with self.subTest(cookie_lead_semi=label):
        rt1 = sanitize.redact_text(raw)
        rt2 = sanitize.redact_text(rt1)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        sv2 = sanitize.sanitize_value({"m": sv1})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rt1, expected)
        self.assertEqual(rt2, rt1)
        self.assertEqual(sv1, expected)
        self.assertEqual(sv2, sv1)
        self.assertEqual(rd1, expected)
        self.assertEqual(rd2, rd1)
        for sec in forbidden:
          self.assertIn(sec, raw)
          self.assertNotIn(sec, rt1)
          self.assertNotIn(sec, sv1)
          self.assertNotIn(sec, rd1)

    # 4. Invalid Set-Cookie Path sub-segment echo fails closed across all entrypoints.
    with self.subTest(set_cookie_sub_seg_echo="verify_987654"):
      sc_sub_echo = 'Set-Cookie: sid=secret123; Path=/verify/987654\nstatus=401 err="987654"'
      self.assertEqual(sanitize.redact_text(sc_sub_echo), "Set-Cookie: sid=[REDACTED]; Path=[REDACTED]")
      self.assertEqual(sanitize.sanitize_value({"m": sc_sub_echo})["m"], "Set-Cookie: sid=[REDACTED]; Path=[REDACTED]")
      rd_sc_echo = sanitize.redact_diagnostic(sc_sub_echo, max_chars=500)
      self.assertEqual(rd_sc_echo, "Set-Cookie: sid=[REDACTED]; Path=[REDACTED]")
      self.assertEqual(sanitize.redact_diagnostic(rd_sc_echo, max_chars=500), rd_sc_echo)

    # 5. JSON-escaped inner quotes in _line_has_unsafe_diag_stop_tail fail closed.
    with self.subTest(json_escaped_inner_quotes="bearer_nonce_otp"):
      json_esc = '{"err": "Authorization: Bearer myBearerSecret99\nnonce=\\"secMid44\\", status=401 otp=654321"}'
      rt_je1 = sanitize.redact_text(json_esc)
      rt_je2 = sanitize.redact_text(rt_je1)
      rd_je1 = sanitize.redact_diagnostic(json_esc, max_chars=500)
      rd_je2 = sanitize.redact_diagnostic(rd_je1, max_chars=500)
      self.assertEqual(rt_je1, '{"err": "Authorization: [REDACTED]"}')
      self.assertEqual(rt_je2, rt_je1)
      self.assertEqual(sanitize.sanitize_value({"m": json_esc})["m"], '{"err": "Authorization: [REDACTED]"}')
      self.assertEqual(rd_je1, '{"err": "Authorization: [REDACTED]"}')
      self.assertEqual(rd_je2, rd_je1)
      for sec in ("myBearerSecret99", "secMid44", "654321"):
        self.assertNotIn(sec, rt_je1)
        self.assertNotIn(sec, rd_je1)

    # 6. Quoted-message key wrappers (`otp`:, [otp]=, 'otp ':) and multi-word
    #    `code: ok <otp>` fail closed while benign messages stay kept.
    for label, raw, secret in (
        ("backtick_key", 'X-Api-Key: secret123\nstatus=401 err="`otp`: 654321"', "654321"),
        ("bracket_key", 'X-Api-Key: secret123\nstatus=401 err="[otp]=654321"', "654321"),
        ("padded_squote_key", 'X-Api-Key: secret123\nstatus=401 err="\'otp \': \'654321\'"', "654321"),
        ("multi_word_code_otp", 'X-Api-Key: secret123\nstatus=401 err="code: ok 654321"', "654321"),
    ):
      with self.subTest(quoted_key_wrapper=label):
        rt1 = sanitize.redact_text(raw)
        rt2 = sanitize.redact_text(rt1)
        sv = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rt1, "X-Api-Key: [REDACTED]")
        self.assertEqual(rt2, rt1)
        self.assertEqual(sv, "X-Api-Key: [REDACTED]")
        self.assertEqual(rd1, "X-Api-Key: [REDACTED]")
        self.assertEqual(rd2, rd1)
        self.assertIn(secret, raw)
        self.assertNotIn(secret, rt1)
        self.assertNotIn(secret, rd1)

  def test_quoted_msg_linear_scan_wrapper_bypass_param_list_tail_auth_line1_echo_and_window_scaling(
      self,
  ) -> None:
    """Eliminates cubic backtracking in quoted diagnostic messages, closes
    double-wrapped/missing-LHS/operator/all-caps quoted message leaks, checks
    unsafe diagnostic tails before breaking out of continues_param_list,
    preserves Line-1 alphabetic Authorization secret extraction across wrapped
    lines, bounds continuation lookahead windows linearly, closes residual
    Domain/no-ws-delim/Set-Cookie-flag leaks, and exercises non-numeric tokens
    that cannot be masked by the 6-digit OTP rule."""
    # 1. Single-pass linear scan on whitespace-heavy quoted diagnostic message
    #    (no cubic regex backtracking; 8 KB payload completes well under 100 ms).
    with self.subTest(redos_quoted_msg="whitespace_heavy_8kb"):
      redos_payload = (
          'X-Api-Key: secret123\nstatus=401 err="x'
          + (" " * 235)
          + "a"
          + (" " * 235)
          + '!"\n'
      ) * 16
      t0 = time.monotonic()
      out_redos = sanitize.redact_text(redos_payload)
      elapsed_ms = (time.monotonic() - t0) * 1000.0
      self.assertNotIn("secret123", out_redos)
      self.assertIn('status=401 err="x', out_redos)
      self.assertLess(
          elapsed_ms,
          250.0,
          f"Quoted diagnostic message scan showed super-linear slowdown: {elapsed_ms:.2f}ms",
      )

    # 2. Double-wrapped / bracketed / angle-wrapped / missing-LHS / operator /
    #    all-uppercase RHS quoted diagnostic messages fail closed.
    quoted_bypass = (
        ("paren_squote_eq", 'X-Api-Key: secret123\nstatus=401 err="(\'otp\')=SECRET_Q"', ("secret123", "SECRET_Q")),
        ("bracket_index_squote", 'X-Api-Key: secret123\nstatus=401 err="cookies[\'sid\']=\'my_secret\'"', ("secret123", "my_secret")),
        ("bracket_index_dquote", 'X-Api-Key: secret123\nstatus=401 err=\'params["otp"]="secret99"\'', ("secret123", "secret99")),
        ("angle_wrapped_key", 'X-Api-Key: secret123\nstatus=401 err="<otp>=SECRET_Q"', ("secret123", "SECRET_Q")),
        ("missing_lhs_eq", 'X-Api-Key: secret123\nstatus=401 err="=SECRET_Q"', ("secret123", "SECRET_Q")),
        ("slash_eq_op", 'X-Api-Key: secret123\nstatus=401 err="otp/=SECRET_Q"', ("secret123", "SECRET_Q")),
        ("error_colon_all_caps", 'X-Api-Key: secret123\nstatus=401 err="error: SUPERSECRET"', ("secret123", "SUPERSECRET")),
    )
    for label, raw, forbidden in quoted_bypass:
      with self.subTest(quoted_msg_hardening=label):
        rt1 = sanitize.redact_text(raw)
        rt2 = sanitize.redact_text(rt1)
        sv = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rt1, "X-Api-Key: [REDACTED]")
        self.assertEqual(rt2, rt1)
        self.assertEqual(sv, "X-Api-Key: [REDACTED]")
        self.assertEqual(rd1, "X-Api-Key: [REDACTED]")
        self.assertEqual(rd2, rd1)
        for sec in forbidden:
          self.assertIn(sec, raw)
          self.assertNotIn(sec, rt1)
          self.assertNotIn(sec, sv)
          self.assertNotIn(sec, rd1)

    for label, msg in (
        ("error_conn_refused", "Error: connection refused"),
        ("upstream_timeout", "upstream timeout"),
        ("code_401", "code: 401"),
        ("http_401", "HTTP 401"),
    ):
      with self.subTest(quoted_msg_benign_ctrl=label):
        raw = f'X-Api-Key: secret123\nstatus=401 err="{msg}"'
        self.assertEqual(
            sanitize.redact_text(raw),
            f'X-Api-Key: [REDACTED]\nstatus=401 err="{msg}"',
        )
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(rd1, f'X-Api-Key: [REDACTED] status=401 err="{msg}"')
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    # 3. continues_param_list checks unsafe diag tail before breaking on non-kv tokens.
    for label, raw, expected, forbidden in (
        ("digest_comma_warning_otp", 'Authorization: Digest realm="x"\nXYZ123, Warning status=401 otp=987654', "Authorization: [REDACTED]", ("XYZ123", "987654")),
        ("cookie_semi_warning_otp", "Cookie: sid=secret123\nXYZ123; Warning status=401 otp=987654", "Cookie: sid=[REDACTED]; [REDACTED]", ("secret123", "XYZ123", "987654")),
    ):
      with self.subTest(param_list_unsafe_tail=label):
        rt1 = sanitize.redact_text(raw)
        rt2 = sanitize.redact_text(rt1)
        sv = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rt1, expected)
        self.assertEqual(rt2, rt1)
        self.assertEqual(sv, expected)
        self.assertEqual(rd1, expected)
        self.assertEqual(rd2, rd1)
        for sec in forbidden:
          self.assertIn(sec, raw)
          self.assertNotIn(sec, rt1)
          self.assertNotIn(sec, rd1)

    # 4. Line-1 alphabetic Authorization secret is not dropped as a scheme when
    #    extraction extends across a newline to Line 2.
    with self.subTest(auth_line1_alpha_echo="mysecrettoken"):
      raw = 'Authorization: mysecrettoken\nstatus=401 err="mysecrettoken"'
      rt1 = sanitize.redact_text(raw)
      rt2 = sanitize.redact_text(rt1)
      rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
      rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
      self.assertEqual(rt1, "Authorization: [REDACTED]")
      self.assertEqual(rt2, rt1)
      self.assertEqual(sanitize.sanitize_value({"m": raw})["m"], "Authorization: [REDACTED]")
      self.assertEqual(rd1, "Authorization: [REDACTED]")
      self.assertEqual(rd2, rd1)
      self.assertNotIn("mysecrettoken", rt1)
      self.assertNotIn("mysecrettoken", rd1)

    # 5. Bounded lookahead keeps continuation regex window_chars strictly O(n).
    with self.subTest(window_chars_linear="500_to_2000"):
      log_wins: list[int] = []
      hdr_wins: list[int] = []
      for n in (500, 2_000):
        payload = "X-Api-Key: secret123\n" + ("A1 " * n) + "status=401 code=200"
        c_log = _CountingRegex(sanitize._LOG_PREFIX_LINE_RE)
        c_hdr = _CountingRegex(sanitize._SENSITIVE_HEADER_WRAPPED_RE)
        with mock.patch.object(sanitize, "_LOG_PREFIX_LINE_RE", c_log), \
            mock.patch.object(sanitize, "_SENSITIVE_HEADER_WRAPPED_RE", c_hdr):
          out = sanitize.redact_text(payload)
        self.assertEqual(out, "X-Api-Key: [REDACTED] status=401 code=200")
        log_wins.append(c_log.window_chars)
        hdr_wins.append(c_hdr.window_chars)
      self.assertLessEqual(
          log_wins[1] / log_wins[0],
          5.0,
          f"Non-linear _LOG_PREFIX_LINE_RE window_chars: 500={log_wins[0]} 2000={log_wins[1]}",
      )
      self.assertLessEqual(
          hdr_wins[1] / hdr_wins[0],
          5.0,
          f"Non-linear _SENSITIVE_HEADER_WRAPPED_RE window_chars: 500={hdr_wins[0]} 2000={hdr_wins[1]}",
      )

    # 6. Residual Domain sub-label echo, no-whitespace leading delim, and
    #    Set-Cookie leading-semicolon flag continuations fail closed.
    for label, raw, expected, forbidden in (
        ("set_cookie_domain_label_echo", 'Set-Cookie: sid=sec1; Domain=mySecret.example.com\nstatus=401 err="mySecret"', "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED]", ("sec1", "mySecret")),
        ("x_api_key_no_ws_comma_otp", "X-Api-Key: secret123\n,status=401 otp=987654", "X-Api-Key: [REDACTED]", ("secret123", "987654")),
        ("x_api_key_no_ws_semi_otp", "X-Api-Key: secret123\n;status=401 otp=987654", "X-Api-Key: [REDACTED]", ("secret123", "987654")),
        ("set_cookie_lead_semi_httponly_otp", "Set-Cookie: sid=secret123\n; HttpOnly status=401 otp=987654", "Set-Cookie: sid=[REDACTED]; [REDACTED]", ("secret123", "987654")),
    ):
      with self.subTest(residual_leaks=label):
        rt1 = sanitize.redact_text(raw)
        rt2 = sanitize.redact_text(rt1)
        sv = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rt1, expected)
        self.assertEqual(rt2, rt1)
        self.assertEqual(sv, expected)
        self.assertEqual(rd1, expected)
        self.assertEqual(rd2, rd1)
        for sec in forbidden:
          self.assertIn(sec, raw)
          self.assertNotIn(sec, rt1)
          self.assertNotIn(sec, sv)
          self.assertNotIn(sec, rd1)

    # 7. Unmasked non-numeric assertions (8-char lowercase/mixed values that are
    #    NOT caught by the 6-digit OTP rule or 10-char mixed-alnum rule).
    for label, raw, expected, secret in (
        ("path_subseg_non_numeric_echo", 'Set-Cookie: sid=secret123; Path=/verify/ab12cd34\nstatus=401 err="ab12cd34"', "Set-Cookie: sid=[REDACTED]; Path=[REDACTED]", "ab12cd34"),
        ("backtick_key_non_numeric", 'X-Api-Key: secret123\nstatus=401 err="`otp`: secret99"', "X-Api-Key: [REDACTED]", "secret99"),
        ("bracket_key_non_numeric", 'X-Api-Key: secret123\nstatus=401 err="[otp]=secret99"', "X-Api-Key: [REDACTED]", "secret99"),
        ("padded_squote_key_non_numeric", 'X-Api-Key: secret123\nstatus=401 err="\'otp \': \'secret99\'"', "X-Api-Key: [REDACTED]", "secret99"),
        ("code_colon_non_numeric", 'X-Api-Key: secret123\nstatus=401 err="code: secret99"', "X-Api-Key: [REDACTED]", "secret99"),
    ):
      with self.subTest(unmasked_non_numeric=label):
        rt1 = sanitize.redact_text(raw)
        rt2 = sanitize.redact_text(rt1)
        sv = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rt1, expected)
        self.assertEqual(rt2, rt1)
        self.assertEqual(sv, expected)
        self.assertEqual(rd1, expected)
        self.assertEqual(rd2, rd1)
        self.assertIn(secret, raw)
        self.assertNotIn(secret, rt1)
        self.assertNotIn(secret, sv)
        self.assertNotIn(secret, rd1)

  def test_bounded_lookahead_no_mid_token_clip_and_param_list_safe_tail_idempotency(
      self,
  ) -> None:
    """Prevents bounded lookahead endpos from triggering `$` mid-token in
    compact HTTP headers or timestamps, preserves valid 253-char RFC 1035
    compact host headers, and keeps continues_param_list safe diagnostic tails
    Pass-2 idempotent."""
    # 1. Artificial endpos clipping must never split long host:...=SECRET or
    #    overlong fractional timestamp tokens mid-token.
    for label, raw, secret in (
        ("long_host_eq_secret_128", "Authorization: Bearer\ntok1 host:" + ("a" * 60) + "." + ("b" * 62) + "=SECRET_PARAM_99", "SECRET_PARAM_99"),
        ("long_host_eq_secret_300", "Authorization: Bearer\ntok1 host:" + ("a" * 60) + "." + ("b" * 60) + "." + ("c" * 60) + "." + ("d" * 60) + "." + ("e" * 60) + "=SECRET_PARAM_99", "SECRET_PARAM_99"),
        ("overlong_fractional_ts_secret", "Authorization: Bearer\ntok1 2026-12-07T00:00:00." + ("1" * 252) + "SECRET_TS_99", "SECRET_TS_99"),
    ):
      with self.subTest(mid_token_clip=label):
        rt1 = sanitize.redact_text(raw)
        rt2 = sanitize.redact_text(rt1)
        sv = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rt1, "Authorization: [REDACTED]")
        self.assertEqual(rt2, rt1)
        self.assertEqual(sv, "Authorization: [REDACTED]")
        self.assertEqual(rd1, "Authorization: [REDACTED]")
        self.assertEqual(rd2, rd1)
        self.assertIn(secret, raw)
        self.assertNotIn(secret, rt1)
        self.assertNotIn(secret, rd1)

    # Valid 253-char RFC 1035 compact host:<fqdn>:65535 sibling header still stops cleanly.
    fqdn_253 = ("a" * 60) + "." + ("b" * 60) + "." + ("c" * 60) + "." + ("d" * 60) + ".com"
    valid_host_raw = f"Authorization: Bearer tok1\nhost:{fqdn_253}:65535"
    valid_host_rt = sanitize.redact_text(valid_host_raw)
    self.assertEqual(valid_host_rt, f"Authorization: [REDACTED]\nhost:{fqdn_253}:65535")
    self.assertEqual(sanitize.redact_text(valid_host_rt), valid_host_rt)
    self.assertNotIn("tok1", valid_host_rt)
    self.assertTrue(
        sanitize._is_sibling_http_header_line(
            f"host:{fqdn_253}:65535",
            0,
            min(len(f"host:{fqdn_253}:65535"), sanitize._BOUNDED_LINE_PREFIX_LOOKAHEAD),
            0,
            0,
            sanitize._SENSITIVE_HEADER_WRAPPED_RE,
            full_limit=len(f"host:{fqdn_253}:65535"),
        )
    )

    # 2. continues_param_list non-KV intermediate token before a safe diag tail
    #    stays Pass-2 idempotent across redact_text, sanitize_value, and redact_diagnostic.
    for label, raw, expected in (
        ("digest_comma_warning_safe_tail", 'Authorization: Digest realm="x"\nXYZ123, Warning status=401 method=GET', "Authorization: [REDACTED] status=401 method=GET"),
        ("cookie_semi_warning_safe_tail", "Cookie: sid=secret123\nXYZ123; Warning status=401 method=GET", "Cookie: sid=[REDACTED]; [REDACTED] status=401 method=GET"),
        ("digest_comma_intermediate_secret_echo", 'Authorization: Digest realm="x"\nXYZ123, mysecretword status=401 err="mysecretword"', "Authorization: [REDACTED]"),
        ("cookie_semi_intermediate_secret_echo", 'Cookie: sid=secret123\nXYZ123; mysecretword status=401 err="mysecretword"', "Cookie: sid=[REDACTED]; [REDACTED]"),
        ("digest_comma_empty_eq_safe_tail", 'Authorization: Digest realm="x"\nXYZ123, empty= status=401 method=GET', "Authorization: [REDACTED] status=401 method=GET"),
        ("cookie_semi_empty_eq_safe_tail", "Cookie: sid=secret123\nXYZ123; empty= status=401 method=GET", "Cookie: sid=[REDACTED]; [REDACTED] status=401 method=GET"),
    ):
      with self.subTest(param_list_safe_tail=label):
        rt1 = sanitize.redact_text(raw)
        rt2 = sanitize.redact_text(rt1)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        sv2 = sanitize.sanitize_value({"m": sv1})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rt1, expected)
        self.assertEqual(rt2, rt1)
        self.assertEqual(sv1, expected)
        self.assertEqual(sv2, sv1)
        self.assertEqual(rd1, expected)
        self.assertEqual(rd2, rd1)

  def test_quoted_msg_punct_upper_alnum_redacted_grpc_truncation_and_delim_idempotency(
      self,
  ) -> None:
    """Strips sentence/angle punctuation and closes 8-9 char uppercase
    alphanumeric secrets in quoted diagnostic messages, preserves [REDACTED]
    tokens and canonical gRPC status codes idempotently, fails closed when
    secret token extraction truncates or sees JSON-escaped auth quotes,
    extracts wrapped Cookie continuation tokens, keeps trailing-delimiter
    continues_param_list and leading-delimiter safe tails idempotent, and fails
    closed when token scan budgets are exceeded."""
    # 1. Punctuation-wrapped secrets and 8-9 char uppercase alphanumeric tokens.
    for label, raw, secret in (
        ("trailing_period_otp", 'X-Api-Key: secret123\nstatus=401 err="otp is 987654."', "987654"),
        ("angle_wrapped_otp", 'X-Api-Key: secret123\nstatus=401 err="otp is <987654>"', "987654"),
        ("trailing_bang_otp", 'X-Api-Key: secret123\nstatus=401 err="otp is 987654!"', "987654"),
        ("trailing_period_upper", 'X-Api-Key: secret123\nstatus=401 err="error: SUPERSECRET."', "SUPERSECRET"),
        ("angle_wrapped_secret_prefix", 'X-Api-Key: secret123\nstatus=401 err="<sk_abcdef>"', "sk_abcdef"),
        ("upper_alnum_8", 'X-Api-Key: secret123\nstatus=401 err="error: SECRET99"', "SECRET99"),
        ("upper_alnum_underscore_9", 'X-Api-Key: secret123\nstatus=401 err="error: SECRET_99"', "SECRET_99"),
        ("upper_hex_8", 'X-Api-Key: secret123\nstatus=401 err="error: A1B2C3D4"', "A1B2C3D4"),
        ("md_bold_otp", 'X-Api-Key: secret123\nstatus=401 err="otp **987654**"', "987654"),
        ("hash_prefixed_otp", 'X-Api-Key: secret123\nstatus=401 err="pin ' + "#" + '987654"', "987654"),
        ("md_italic_upper", 'X-Api-Key: secret123\nstatus=401 err="error: *SUPERSECRET*"', "SUPERSECRET"),
        ("dollar_prefixed_upper", 'X-Api-Key: secret123\nstatus=401 err="env $SECRET99"', "SECRET99"),
        ("pipe_wrapped_otp", 'X-Api-Key: secret123\nstatus=401 err="pipe |987654|"', "987654"),
        ("tilde_wrapped_prefix", 'X-Api-Key: secret123\nstatus=401 err="tilde ~sk_abcdef~"', "sk_abcdef"),
        ("slash_wrapped_upper", 'X-Api-Key: secret123\nstatus=401 err="path /SUPERSECRET/"', "SUPERSECRET"),
        ("slash_wrapped_prefix", 'X-Api-Key: secret123\nstatus=401 err="path /sk_abcdef/"', "sk_abcdef"),
        ("non_leading_slash_upper", 'X-Api-Key: secret123\nstatus=401 err="ref foo/SUPERSECRET"', "SUPERSECRET"),
        ("underscore_wrapped_prefix", 'X-Api-Key: secret123\nstatus=401 err="italic _sk_abcdef_"', "sk_abcdef"),
        ("bracket_md_bold_otp", 'X-Api-Key: secret123\nstatus=401 err="otp [**987654**]"', "987654"),
    ):
      with self.subTest(quoted_punct_upper=label):
        rt1 = sanitize.redact_text(raw)
        rt2 = sanitize.redact_text(rt1)
        sv = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rt1, "X-Api-Key: [REDACTED]")
        self.assertEqual(rt2, rt1)
        self.assertEqual(sv, "X-Api-Key: [REDACTED]")
        self.assertEqual(rd1, "X-Api-Key: [REDACTED]")
        self.assertEqual(rd2, rd1)
        self.assertIn(secret, raw)
        self.assertNotIn(secret, rt1)
        self.assertNotIn(secret, sv)
        self.assertNotIn(secret, rd1)

    # 2. [REDACTED] / [REDACTED:tag] tokens and canonical gRPC status codes
    #    inside quoted messages stay idempotent across rt, sv, and rd.
    for label, raw, expected_rt, expected_rd in (
        ("redacted_in_prose", 'X-Api-Key: [REDACTED]\nstatus=401 err="auth [REDACTED]"', 'X-Api-Key: [REDACTED]\nstatus=401 err="auth [REDACTED]"', 'X-Api-Key: [REDACTED] status=401 err="auth [REDACTED]"'),
        ("redacted_in_status_kv", 'X-Api-Key: [REDACTED]\nstatus=401 err="status=[REDACTED]"', 'X-Api-Key: [REDACTED]\nstatus=401 err="status=[REDACTED]"', 'X-Api-Key: [REDACTED] status=401 err="status=[REDACTED]"'),
        ("tagged_redacted_in_status_kv", 'X-Api-Key: [REDACTED]\nstatus=401 err="status=[REDACTED:jwt]"', 'X-Api-Key: [REDACTED]\nstatus=401 err="status=[REDACTED:jwt]"', 'X-Api-Key: [REDACTED] status=401 err="status=[REDACTED:jwt]"'),
        ("grpc_resource_exhausted", 'X-Api-Key: [REDACTED]\nstatus=429 err="error: RESOURCE_EXHAUSTED"', 'X-Api-Key: [REDACTED]\nstatus=429 err="error: RESOURCE_EXHAUSTED"', 'X-Api-Key: [REDACTED] status=429 err="error: RESOURCE_EXHAUSTED"'),
        ("grpc_failed_precondition", 'X-Api-Key: [REDACTED]\nstatus=400 err="error: FAILED_PRECONDITION"', 'X-Api-Key: [REDACTED]\nstatus=400 err="error: FAILED_PRECONDITION"', 'X-Api-Key: [REDACTED] status=400 err="error: FAILED_PRECONDITION"'),
        ("benign_slash_path", 'X-Api-Key: secret123\nstatus=401 err="not found /v1/users/42"', 'X-Api-Key: [REDACTED]\nstatus=401 err="not found /v1/users/42"', 'X-Api-Key: [REDACTED] status=401 err="not found /v1/users/42"'),
        ("benign_http_version", 'X-Api-Key: secret123\nstatus=401 err="HTTP/1.1 401 unauthorized"', 'X-Api-Key: [REDACTED]\nstatus=401 err="HTTP/1.1 401 unauthorized"', 'X-Api-Key: [REDACTED] status=401 err="HTTP/1.1 401 unauthorized"'),
        ("benign_mime_type", 'X-Api-Key: secret123\nstatus=401 err="content-type application/json"', 'X-Api-Key: [REDACTED]\nstatus=401 err="content-type application/json"', 'X-Api-Key: [REDACTED] status=401 err="content-type application/json"'),
    ):
      with self.subTest(redacted_and_grpc_idemp=label):
        rt1 = sanitize.redact_text(raw)
        rt2 = sanitize.redact_text(rt1)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        sv2 = sanitize.sanitize_value({"m": sv1})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rd2 = sanitize.redact_diagnostic(rd1, max_chars=500)
        self.assertEqual(rt1, expected_rt)
        self.assertEqual(rt2, rt1)
        self.assertEqual(sv1, expected_rt)
        self.assertEqual(sv2, sv1)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(rd2, rd1)

    # 3. Secret extraction truncation (>16 cookies or >2048 B) fails closed on
    #    quoted messages while keeping non-quoted safe diagnostic tails intact,
    #    and JSON-escaped auth quotes extract secrets cleanly.
    with self.subTest(extraction_truncation="over_16_cookies_quoted_msg"):
      raw17 = (
          "Cookie: "
          + "; ".join(f"c{i}=val{i:04d}" for i in range(1, 17))
          + '; c17=secret17\nstatus=401 err="secret17"'
      )
      rt1 = sanitize.redact_text(raw17)
      rd1 = sanitize.redact_diagnostic(raw17, max_chars=500)
      self.assertNotIn("secret17", rt1)
      self.assertNotIn("secret17", rd1)
      self.assertEqual(sanitize.redact_text(rt1), rt1)
      self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    with self.subTest(extraction_truncation="over_16_cookies_safe_non_quoted"):
      raw17_ok = (
          "Cookie: "
          + "; ".join(f"c{i}=val{i:04d}" for i in range(1, 18))
          + "\nstatus=401"
      )
      rt1 = sanitize.redact_text(raw17_ok)
      rd1 = sanitize.redact_diagnostic(raw17_ok, max_chars=500)
      self.assertIn("status=401", rt1)
      self.assertIn("status=401", rd1)
      self.assertEqual(sanitize.redact_text(rt1), rt1)
      self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    with self.subTest(extraction_truncation="over_2048_bytes_cookie"):
      raw_big = "Cookie: c1=" + ("a" * 2050) + '; c2=secret22\nstatus=401 err="secret22"'
      rt1 = sanitize.redact_text(raw_big)
      rd1 = sanitize.redact_diagnostic(raw_big, max_chars=500)
      self.assertEqual(rt1, "Cookie: c1=[REDACTED]; c2=[REDACTED]")
      self.assertEqual(rd1, "Cookie: c1=[REDACTED]; c2=[REDACTED]")
      self.assertEqual(sanitize.redact_text(rt1), rt1)
      self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    with self.subTest(json_escaped_auth_quotes="digest_nonce_echo"):
      toks_esc, trunc_esc = sanitize._extract_header_secret_tokens(
          'Digest realm=\\"api\\",nonce=\\"secret99\\"',
          0,
          len('Digest realm=\\"api\\",nonce=\\"secret99\\"'),
          header="authorization",
      )
      self.assertFalse(trunc_esc)
      self.assertIn("secret99", toks_esc)
      raw_esc = '"Authorization: Digest nonce=\\"secret99\\"\nstatus=401 err=\\"secret99\\""'
      rt1 = sanitize.redact_text(raw_esc)
      rd1 = sanitize.redact_diagnostic(raw_esc, max_chars=500)
      self.assertEqual(rt1, '"Authorization: [REDACTED]"')
      self.assertEqual(rd1, '"Authorization: [REDACTED]"')
      self.assertNotIn("secret99", rt1)
      self.assertNotIn("secret99", rd1)

    # 4. Wrapped Cookie continuation whitespace-separated secret echoes fail closed.
    for label, raw, expected, secret in (
        ("cookie_wrap_ws_echo", 'Cookie: sid=secret123\nXYZ123 status=401 err="secret123"', "Cookie: sid=[REDACTED]", "secret123"),
        ("cookie_param_ws_echo", 'Cookie: sid=secret123\nXYZ123; c=2 mysecret status=401 err="mysecret"', "Cookie: sid=[REDACTED]; c=[REDACTED]", "mysecret"),
    ):
      with self.subTest(cookie_ws_echo=label):
        rt1 = sanitize.redact_text(raw)
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(rt1, expected)
        self.assertEqual(rd1, expected)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)
        self.assertNotIn(secret, rt1)
        self.assertNotIn(secret, rd1)

    # 5. Trailing-delimiter continues_param_list idempotency & >32/>64 budget fail-closed.
    with self.subTest(param_list_trail_delim="cookie_warning_semi_safe_tail"):
      raw_td = "Cookie: sid=secret123\nXYZ123; Warning; status=401 method=GET"
      expected_td = "Cookie: sid=[REDACTED]; [REDACTED]; status=[REDACTED] method=GET"
      rt1 = sanitize.redact_text(raw_td)
      sv1 = sanitize.sanitize_value({"m": raw_td})["m"]
      rd1 = sanitize.redact_diagnostic(raw_td, max_chars=500)
      self.assertEqual(rt1, expected_td)
      self.assertEqual(sanitize.redact_text(rt1), rt1)
      self.assertEqual(sv1, expected_td)
      self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
      self.assertEqual(rd1, expected_td)
      self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    for label, raw, expected in (
        ("over_32_param_list_budget", 'Authorization: Digest realm="x"\nXYZ123, ' + ("w " * 35) + "status=401 otp=987654", "Authorization: [REDACTED]"),
        ("over_64_tail_scan_budget", "X-Api-Key: secret123\nXYZ123 " + ("Warning " * 66) + "status=401 otp=987654", "X-Api-Key: [REDACTED]"),
    ):
      with self.subTest(budget_fail_closed=label):
        rt1 = sanitize.redact_text(raw)
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(rt1, expected)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(rd1, expected)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)
        self.assertNotIn("987654", rt1)
        self.assertNotIn("987654", rd1)

    # 6. Leading ','/';' safe-tail idempotency and auth_scheme_only unsafe fail-closed.
    with self.subTest(leading_delim="x_api_key_safe_comma_idemp"):
      raw_sc = "X-Api-Key: secret123\n,status=401 method=GET"
      rt1 = sanitize.redact_text(raw_sc)
      rd1 = sanitize.redact_diagnostic(raw_sc, max_chars=500)
      self.assertEqual(rt1, "X-Api-Key: [REDACTED]\n,status=401 method=GET")
      self.assertEqual(sanitize.redact_text(rt1), rt1)
      self.assertEqual(rd1, "X-Api-Key: [REDACTED] ,status=401 method=GET")
      self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    with self.subTest(leading_delim="bearer_scheme_only_unsafe_comma"):
      raw_bc = "Authorization: Bearer\n,status=401 otp=987654"
      rt1 = sanitize.redact_text(raw_bc)
      sv1 = sanitize.sanitize_value({"m": raw_bc})["m"]
      rd1 = sanitize.redact_diagnostic(raw_bc, max_chars=500)
      self.assertEqual(rt1, "Authorization: [REDACTED]")
      self.assertEqual(sanitize.redact_text(rt1), rt1)
      self.assertEqual(sv1, "Authorization: [REDACTED]")
      self.assertEqual(rd1, "Authorization: [REDACTED]")
      self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)
      self.assertNotIn("987654", rt1)
      self.assertNotIn("987654", rd1)

  def test_slash_path_same_line_cookie_escape_stride_and_redacted_delim_idempotency(
      self,
  ) -> None:
    """Validates non-leading slash tokens via _is_safe_diag_path, refuses to
    clamp across same-line Cookie/Set-Cookie delimiters, handles even and nested
    JSON-escaped quote strides cleanly, keeps leading-comma Cookie continuations
    and colon/equals-joined [REDACTED:tag] tokens idempotent, and fails closed
    on spoofed [REDACTED:...] tags."""
    # 1. Non-leading slash secrets fail closed while benign slash tokens stay idempotent.
    for label, raw, secret in (
        ("non_leading_slash_b64", 'X-Api-Key: secret123\nstatus=401 err="key aB1cD2eF/gH3iJ4kL/mN5oP6qR/sT7uV8wX"', "aB1cD2eF"),
        ("non_leading_slash_verify_hex", 'X-Api-Key: secret123\nstatus=401 err="route verify/ab12cd34"', "ab12cd34"),
        ("non_leading_slash_mixed_alnum", 'X-Api-Key: secret123\nstatus=401 err="ref v1/Ab1Cd2Ef3"', "Ab1Cd2Ef3"),
    ):
      with self.subTest(non_leading_slash_fail_closed=label):
        rt1 = sanitize.redact_text(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(rt1, "X-Api-Key: [REDACTED]")
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sv1, "X-Api-Key: [REDACTED]")
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(rd1, "X-Api-Key: [REDACTED]")
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)
        self.assertNotIn(secret, rt1)
        self.assertNotIn(secret, rd1)

    for label, token in (
        ("http_1_0", "HTTP/1.0"),
        ("http_1_1", "HTTP/1.1"),
        ("http_2", "HTTP/2"),
        ("http_3", "HTTP/3"),
        ("app_json", "application/json"),
        ("text_plain", "text/plain"),
        ("safe_path", "/v1/users/42"),
    ):
      with self.subTest(benign_slash_token=label):
        raw = f'X-Api-Key: secret123\nstatus=401 err="seen {token} ok"'
        exp_rt = f'X-Api-Key: [REDACTED]\nstatus=401 err="seen {token} ok"'
        exp_rd = f'X-Api-Key: [REDACTED] status=401 err="seen {token} ok"'
        rt1 = sanitize.redact_text(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(rt1, exp_rt)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sv1, exp_rt)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(rd1, exp_rd)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    # 2. Same-line Cookie/Set-Cookie delimiters never clamp onto following pairs.
    for label, raw, expected, secret in (
        ("cookie_semi_user_id", "Cookie: sid=[REDACTED]; user_id=9876543210", "Cookie: sid=[REDACTED]; user_id=[REDACTED]", "9876543210"),
        ("cookie_semi_trace_id", "Cookie: sid=[REDACTED]; trace_id=0123456789abcdef0123456789abcdef", "Cookie: sid=[REDACTED]; trace_id=[REDACTED]", "0123456789abcdef0123456789abcdef"),
        ("cookie_semi_err_secret", 'Cookie: sid=[REDACTED]; err="mysecret"', "Cookie: sid=[REDACTED]; err=[REDACTED]", "mysecret"),
        ("cookie_semi_multi_pair_ids", "Cookie: session=[REDACTED]; user_id=42; request_id=req-17", "Cookie: session=[REDACTED]; user_id=[REDACTED]; request_id=[REDACTED]", "req-17"),
        ("set_cookie_comma_user_id", "Set-Cookie: sid=[REDACTED], user_id=9876543210", "Set-Cookie: sid=[REDACTED], user_id=[REDACTED]", "9876543210"),
        ("cookie_warning_semi_user_id", "Cookie: sid=secret123\nXYZ123; Warning; user_id=9876543210", "Cookie: sid=[REDACTED]; [REDACTED]; user_id=[REDACTED]", "9876543210"),
        ("cookie_warning_semi_session", "Cookie: sid=secret123\nXYZ123; Warning; session=tok_99999", "Cookie: sid=[REDACTED]; [REDACTED]; session=[REDACTED]", "tok_99999"),
    ):
      with self.subTest(same_line_cookie_no_clamp=label):
        rt1 = sanitize.redact_text(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(rt1, expected)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sv1, expected)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(rd1, expected)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)
        self.assertNotIn(secret, rt1)
        self.assertNotIn(secret, rd1)

    # 3. Even-backslash and nested JSON-escaped quote strides close accurately.
    for label, raw, expected, secret in (
        ("digest_even_bs_before_quote", 'Authorization: Digest realm=\\\\"a",nonce="secret99"\nstatus=401 err="secret99"', "Authorization: [REDACTED]", "secret99"),
        ("x_api_key_even_bs_unsafe_tail", 'X-Api-Key: secret123\nfoo=\\\\"a" status=401 otp=987654', "X-Api-Key: [REDACTED]", "987654"),
        ("x_api_key_1x_json_inner_quote", '"X-Api-Key: secret123\nfoo=\\"a \\\\\\"b\\" status=401 otp=987654"', '"X-Api-Key: [REDACTED]"', "987654"),
        ("digest_1x_json_inner_quote", 'Authorization: Digest realm=\\"foo\\\\\\"\\",nonce=\\"secret99\\"\nstatus=401 err="secret99"', "Authorization: [REDACTED]", "secret99"),
        ("digest_1x_json_plain_quote", 'Authorization: Digest realm=\\"foo\\",nonce=\\"secret99\\"\nstatus=401 err="secret99"', "Authorization: [REDACTED]", "secret99"),
    ):
      with self.subTest(quote_escape_stride=label):
        rt1 = sanitize.redact_text(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(rt1, expected)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sv1, expected)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(rd1, expected)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)
        self.assertNotIn(secret, rt1)
        self.assertNotIn(secret, rd1)

    # 4. Leading-comma Cookie continuation and intact [REDACTED:tag] idempotency.
    for label, raw, exp_rt, exp_rd in (
        ("cookie_leading_comma_safe_tail", "Cookie: sid=secret123\n,status=401 method=GET", "Cookie: sid=[REDACTED]\n,status=401 method=GET", "Cookie: sid=[REDACTED] ,status=401 method=GET"),
        ("quoted_colon_redacted_tag", 'X-Api-Key: [REDACTED]\nstatus=401 err="error:[REDACTED:jwt]"', 'X-Api-Key: [REDACTED]\nstatus=401 err="error:[REDACTED:jwt]"', 'X-Api-Key: [REDACTED] status=401 err="error:[REDACTED:jwt]"'),
        ("quoted_eq_redacted_tag", 'X-Api-Key: [REDACTED]\nstatus=401 err="error=[REDACTED:jwt]"', 'X-Api-Key: [REDACTED]\nstatus=401 err="error=[REDACTED:jwt]"', 'X-Api-Key: [REDACTED] status=401 err="error=[REDACTED:jwt]"'),
    ):
      with self.subTest(delim_and_redacted_idemp=label):
        rt1 = sanitize.redact_text(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(rt1, exp_rt)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sv1, exp_rt)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(rd1, exp_rd)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    for label, raw in (
        ("spoofed_colon_redacted_tag", 'X-Api-Key: secret123\nstatus=401 err="error:[REDACTED:SECRET_99]"'),
        ("spoofed_eq_redacted_tag", 'X-Api-Key: secret123\nstatus=401 err="error=[REDACTED:SECRET_99]"'),
        ("smuggled_after_redacted_tag", 'X-Api-Key: secret123\nstatus=401 err="error:[REDACTED:jwt]SECRET99"'),
    ):
      with self.subTest(spoofed_redacted_tag=label):
        rt1 = sanitize.redact_text(raw)
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(rt1, "X-Api-Key: [REDACTED]")
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(rd1, "X-Api-Key: [REDACTED]")
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)
        self.assertNotIn("SECRET", rt1)
        self.assertNotIn("SECRET", rd1)

    # 5. 1x-JSON quoted diagnostic messages with nested escaped quotes.
    for label, raw, expected, secret in (
        ("unclosed_xapikey", '"X-Api-Key: secret123\nstatus=401 err=\\"ok \\\\\\" trace_id=0123456789abcdef0123456789abcdef"', '"X-Api-Key: [REDACTED]"', "0123456789abcdef0123456789abcdef"),
        ("unclosed_bearer", '"Authorization: Bearer tok_secret123\nstatus=401 err=\\"ok \\\\\\" trace_id=0123456789abcdef0123456789abcdef"', '"Authorization: [REDACTED]"', "0123456789abcdef0123456789abcdef"),
        ("inner_secret_alnum", '"X-Api-Key: secret123\nstatus=401 err=\\"say \\\\\\"Secret123456\\\\\\" ok\\""', '"X-Api-Key: [REDACTED]"', "Secret123456"),
        ("inner_secret_otp", '"X-Api-Key: secret123\nstatus=401 err=\\"code:\\\\\\"987654\\\\\\"\\""', '"X-Api-Key: [REDACTED]"', "987654"),
        ("inner_secret_route", '"X-Api-Key: secret123\nstatus=401 err=\\"route \\\\\\"verify/ab12cd34\\\\\\"\\""', '"X-Api-Key: [REDACTED]"', "ab12cd34"),
        ("inner_secret_echo", '"X-Api-Key: secret123\nstatus=401 err=\\"bad \\\\\\"secret123\\\\\\"\\""', '"X-Api-Key: [REDACTED]"', "secret123"),
    ):
      with self.subTest(json_escaped_quoted_msg_fail_closed=label):
        rt1 = sanitize.redact_text(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(rt1, expected)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sv1, expected)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(rd1, expected)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)
        self.assertNotIn(secret, rt1)
        self.assertNotIn(secret, rd1)

    for label, raw, exp_rt, exp_rd in (
        ("closed_benign_redacted", '"X-Api-Key: [REDACTED]\nstatus=401 err=\\"say \\\\\\"hi\\\\\\" ok\\""', '"X-Api-Key: [REDACTED]\nstatus=401 err=\\"say \\\\\\"hi\\\\\\" ok\\""', '"X-Api-Key: [REDACTED] status=401 err=\\"say \\\\\\"hi\\\\\\" ok\\""'),
        ("closed_benign_secret", '"X-Api-Key: secret123\nstatus=401 err=\\"say \\\\\\"hi\\\\\\" ok\\""', '"X-Api-Key: [REDACTED]\nstatus=401 err=\\"say \\\\\\"hi\\\\\\" ok\\""', '"X-Api-Key: [REDACTED] status=401 err=\\"say \\\\\\"hi\\\\\\" ok\\""'),
    ):
      with self.subTest(json_escaped_quoted_msg_benign=label):
        rt1 = sanitize.redact_text(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(rt1, exp_rt)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sv1, exp_rt)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(rd1, exp_rd)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    # 6. Wrapped Authorization unsafe diagnostic tails must not break early on
    #    closing punctuation before trailing secrets, while preserving outer wrappers.
    for label, raw, expected, secret in (
        ("bearer_tok_paren_otp", "Authorization: Bearer\ntok_123456 status=401 note=(bad) otp=987654", "Authorization: [REDACTED]", "987654"),
        ("bearer_start_paren_otp", "Authorization: Bearer\nstatus=401 note=(bad) otp=987654", "Authorization: [REDACTED]", "987654"),
        ("digest_start_paren_otp", 'Authorization: Digest realm="a",nonce="sec_111111"\nstatus=401 note=(bad) otp=987654', "Authorization: [REDACTED]", "987654"),
        ("bearer_tok_bracket_otp", "Authorization: Bearer\ntok_123456 status=401 tag=[err] otp=987654", "Authorization: [REDACTED]", "987654"),
        ("digest_json_escaped_inner_otp", '"Authorization: Digest realm=\\"a\\",nonce=\\"sec_111111\\"\nstatus=401 err=\\"ok \\\\\\" x; err=\\"a b\\" otp=987654"', '"Authorization: [REDACTED]"', "987654"),
        ("digest_escaped_trailing_quote_eol", 'Authorization: Digest realm="a",nonce="sec_111111"\nstatus=401 err=\\"ok \\\\\\" trace_id=0123456789abcdef0123456789abcdef; status=401 err=\\"say \\\\\\"hi\\\\\\" ok\\"', "Authorization: [REDACTED]", "0123456789abcdef0123456789abcdef"),
        ("json_wrapped_bearer_paren_otp", '{"hdr": "Authorization: Bearer\ntok_123456 status=401 note=(bad) otp=987654", "ok": 1}', '{"hdr": "Authorization: [REDACTED]", "ok": 1}', "987654"),
        ("bearer_paren_followed_by_safe_method", "Authorization: Bearer\ntok_123456 status=401 note=(bad) method=GET", "Authorization: [REDACTED] method=GET", "tok_123456"),
        ("bearer_paren_semi_followed_by_safe_method", "Authorization: Bearer\ntok_123456 status=401 note=(bad); method=GET", "Authorization: [REDACTED]; method=GET", "tok_123456"),
        ("bearer_standalone_semi_otp", "Authorization: Bearer\ntok_123456 status=401 ; otp=987654", "Authorization: [REDACTED]", "987654"),
        ("bearer_standalone_comma_otp", "Authorization: Bearer\ntok_123456 status=401 , otp=987654", "Authorization: [REDACTED]", "987654"),
        ("bearer_standalone_paren_otp", "Authorization: Bearer\ntok_123456 status=401 ) otp=987654", "Authorization: [REDACTED]", "987654"),
        ("bearer_standalone_colon_otp", "Authorization: Bearer\ntok_123456 status=401 : otp=987654", "Authorization: [REDACTED]", "987654"),
        ("digest_standalone_semi_otp", 'Authorization: Digest realm="a",nonce="sec_111111"\nstatus=401 ; otp=987654', "Authorization: [REDACTED]", "987654"),
        ("digest_eol_standalone_paren", 'Authorization: Digest realm="a",nonce="sec_111111"\nstatus=401 otp=987654 )', "Authorization: [REDACTED]", "987654"),
        ("bearer_log_prefix_otp", "Authorization: Bearer\ntok_123456 status=401 [INFO] otp=987654", "Authorization: [REDACTED]", "987654"),
        ("bearer_sibling_hdr_otp", "Authorization: Bearer\ntok_123456 status=401 Host: evil otp=987654", "Authorization: [REDACTED]", "987654"),
        ("bearer_standalone_semi_safe_method", "Authorization: Bearer\ntok_123456 status=401 ; method=GET", "Authorization: [REDACTED] ; method=GET", "tok_123456"),
    ):
      with self.subTest(wrapped_auth_unsafe_tail_punct=label):
        rt1 = sanitize.redact_text(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(rt1, expected)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sv1, expected)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(rd1, expected)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)
        self.assertNotIn(secret, rt1)
        self.assertNotIn(secret, rd1)

    with self.subTest(wrapped_set_cookie_path_ctrl="set_cookie_wrapped_path_attr"):
      raw_sc = "Set-Cookie: sid=secret123;\nPath=/; Secure"
      rt1 = sanitize.redact_text(raw_sc)
      sv1 = sanitize.sanitize_value({"m": raw_sc})["m"]
      rd1 = sanitize.redact_diagnostic(raw_sc, max_chars=500)
      self.assertEqual(rt1, "Set-Cookie: sid=[REDACTED];\nPath=/; Secure")
      self.assertEqual(sanitize.redact_text(rt1), rt1)
      self.assertEqual(sv1, "Set-Cookie: sid=[REDACTED];\nPath=/; Secure")
      self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
      self.assertEqual(rd1, "Set-Cookie: sid=[REDACTED]; Path=/; Secure")
      self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)
      self.assertNotIn("secret123", rt1)
      self.assertNotIn("secret123", rd1)

    for label, raw, expected_rt in (
        ("outer_paren_wrapper", "(Authorization: Bearer\ntok_123456) status=401", "(Authorization: Bearer\n[REDACTED]) status=401"),
        ("outer_bracket_wrapper", "[Authorization: Bearer\ntok_123456] status=401", "[Authorization: Bearer\n[REDACTED]] status=401"),
    ):
      with self.subTest(wrapped_auth_outer_wrapper_ctrl=label):
        rt1 = sanitize.redact_text(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        self.assertEqual(rt1, expected_rt)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sv1, expected_rt)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertNotIn("tok_123456", rt1)

  def test_truncated_secret_extraction_blocks_non_quoted_echo_fields(
      self,
  ) -> None:
    """Fails closed on echo-capable non-quoted diagnostic fields whenever
    header secret extraction truncates (>16 tokens, >32 segments, or >2048 B),
    while preserving bounded <=16-cookie non-echo fields and already-redacted
    Pass-2 idempotency."""
    cookies_16 = "; ".join(f"c{i}=val{i:04d}" for i in range(1, 17))
    cookies_32_short = "; ".join(f"c{i}=a" for i in range(1, 33))
    pad_2100 = "a" * 2100

    for label, raw, secret in (
        ("cookie_17_user_id_echo", f"Cookie: {cookies_16}; user_id=9876543210\nstatus=401 user_id=9876543210", "9876543210"),
        ("cookie_gt2k_user_id_echo", f"Cookie: big={pad_2100}; user_id=9876543210\nstatus=401 user_id=9876543210", "9876543210"),
        ("cookie_33_short_user_id_echo", f"Cookie: {cookies_32_short}; user_id=9876543210\nstatus=401 user_id=9876543210", "9876543210"),
        ("set_cookie_gt2k_user_id_echo", f"Set-Cookie: big={pad_2100}, user_id=9876543210\nstatus=401 user_id=9876543210", "9876543210"),
        ("auth_digest_gt2k_user_id_echo", f'Authorization: Digest realm="a",p={pad_2100},nonce="9876543210"\nstatus=401 user_id=9876543210', "9876543210"),
        ("x_api_key_gt2k_request_id_echo", f"X-Api-Key: {pad_2100}\nstatus=401 request_id=req-17", "req-17"),
        ("cookie_17_method_post_blocked", f"Cookie: {cookies_16}; c17=POST\nstatus=401 method=POST", "POST"),
        ("cookie_17_trace_id_blocked", f"Cookie: {cookies_16}; t=0123456789abcdef0123456789abcdef\nstatus=401 trace_id=0123456789abcdef0123456789abcdef", "0123456789abcdef0123456789abcdef"),
        ("cookie_17_host_blocked", f"Cookie: {cookies_16}; h=api.example.com\nstatus=401 host=api.example.com", "api.example.com"),
        ("cookie_17_path_blocked", f"Cookie: {cookies_16}; p=/v1/users/42\nstatus=401 path=/v1/users/42", "/v1/users/42"),
    ):
      with self.subTest(truncated_non_quoted_echo=label):
        rt1 = sanitize.redact_text(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=5000)
        self.assertNotIn(secret, rt1)
        self.assertNotIn(secret, sv1)
        self.assertNotIn(secret, rd1)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=5000), rd1)

    with self.subTest(truncated_ctrl="cookie_16_non_echo_preserved"):
      raw16 = f"Cookie: {cookies_16}\nstatus=401 user_id=9876543210"
      rt1 = sanitize.redact_text(raw16)
      sv1 = sanitize.sanitize_value({"m": raw16})["m"]
      rd1 = sanitize.redact_diagnostic(raw16, max_chars=5000)
      self.assertIn("status=401 user_id=9876543210", rt1)
      self.assertIn("status=401 user_id=9876543210", sv1)
      self.assertIn("status=401 user_id=9876543210", rd1)
      self.assertEqual(sanitize.redact_text(rt1), rt1)
      self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
      self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=5000), rd1)

    for label, count, tail in (
        ("already_redacted_17", 17, "status=401 method=GET"),
        ("already_redacted_gt2k", 149, "status=401"),
    ):
      with self.subTest(truncated_ctrl=label):
        raw_red = (
            "Cookie: "
            + "; ".join(f"c{i}=[REDACTED]" for i in range(1, count + 1))
            + "\n"
            + tail
        )
        rt1 = sanitize.redact_text(raw_red)
        sv1 = sanitize.sanitize_value({"m": raw_red})["m"]
        rd1 = sanitize.redact_diagnostic(raw_red, max_chars=5000)
        self.assertIn(tail, rt1)
        self.assertIn(tail, sv1)
        self.assertIn(tail, rd1)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=5000), rd1)

  def test_row_path_empty_auth_commented_scheme_and_safe_diag_stop(
      self,
  ) -> None:
    """Empty Authorization/Proxy-Authorization headers followed by commented
    schemes or non-scheme prose before safe diagnostic-stop lines remain intact
    on the row path, while unsafe diagnostic lines and real credentials still
    fail closed with strict Pass-2 idempotency across row and diagnostic paths."""
    preserved_cases = (
        (
            "bearer_comment_status200",
            "Authorization:\nBearer # note\nstatus=200",
            "Authorization: [REDACTED] status=200",
        ),
        (
            "unconfigured_comment_status200",
            "Authorization:\nunconfigured # set later\nstatus=200",
            "Authorization: [REDACTED] status=200",
        ),
        (
            "please_comment_status200",
            "Authorization:\nplease # note\nstatus=200",
            "Authorization: [REDACTED] status=200",
        ),
        (
            "proxy_ok_comment_status200",
            "Proxy-Authorization:\nok # fine\nstatus=200",
            "Proxy-Authorization: [REDACTED] status=200",
        ),
        (
            "bearer_comment_indented_status200",
            "Authorization:\nBearer # note\n  status=200",
            "Authorization: [REDACTED] status=200",
        ),
        (
            "bearer_comment_json_status200",
            '{"h": "Authorization:\nBearer # note\nstatus=200"}',
            '{"h": "Authorization: [REDACTED] status=200"}',
        ),
        (
            "bearer_comment_safe_request_id",
            "Authorization:\nBearer # note\nstatus=401 request_id=req-17",
            "Authorization: [REDACTED] status=401 request_id=req-17",
        ),
        (
            "bearer_comment_safe_code42",
            "Authorization:\nBearer # note\ncode=42",
            "Authorization: [REDACTED] code=42",
        ),
        (
            "bearer_comment_short_hi",
            "Authorization:\nBearer # note\nhi",
            "Authorization: [REDACTED]",
        ),
        (
            "bearer_comment_stop_word_from",
            "Authorization:\nBearer # note\nfrom",
            "Authorization: [REDACTED]",
        ),
        (
            "please_comment_env_prod",
            "Authorization:\nplease # note\nenv=prod",
            "Authorization: [REDACTED]",
        ),
        (
            "custom_bare_short_hello",
            "Authorization:\nCustom\nhello",
            "Authorization: [REDACTED]",
        ),
        (
            "uncommented_please_env_prod",
            "Authorization:\nplease\nenv=prod",
            "Authorization: [REDACTED]",
        ),
        (
            "uncommented_unconfigured_indented_prose",
            "Authorization:\nunconfigured\n  all checks passed",
            "Authorization: [REDACTED]",
        ),
        (
            "uncommented_please_indented_prose",
            "Authorization:\nplease\n  see documentation",
            "Authorization: [REDACTED]",
        ),
        (
            "dash_please_comment_status200",
            "Authorization:\n- please # note\n- status=200",
            "Authorization: [REDACTED]",
        ),
        (
            "hyphenated_api_key_comment_status200",
            "Authorization:\nApi-Key # note\nstatus=200",
            "Authorization: [REDACTED] status=200",
        ),
        (
            "aws4_hmac_sha256_comment_status200",
            "Authorization:\nAWS4-HMAC-SHA256 # note\nstatus=200",
            "Authorization: [REDACTED] status=200",
        ),
        (
            "scram_sha256_comment_status200",
            "Authorization:\nSCRAM-SHA-256 # note\nstatus=200",
            "Authorization: [REDACTED] status=200",
        ),
        (
            "aws4_comment_status200",
            "Authorization:\nAWS4 # note\nstatus=200",
            "Authorization: [REDACTED] status=200",
        ),
        (
            "scram_sha1_comment_status200",
            "Authorization:\nSCRAM-SHA-1 # note\nstatus=200",
            "Authorization: [REDACTED] status=200",
        ),
        (
            "bearer_comment_quoted_prose_is_expired",
            'Authorization:\nBearer # note\n"token" is expired',
            "Authorization: [REDACTED]",
        ),
    )
    for label, raw, expected_rd in preserved_cases:
      with self.subTest(preserved=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"out": raw})["out"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(rt1, raw)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(ss1, raw)
        self.assertEqual(sanitize.sanitize_string(ss1), ss1)
        self.assertEqual(sv1, raw)
        self.assertEqual(sanitize.sanitize_value({"out": sv1})["out"], sv1)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    masked_cases = (
        (
            "bearer_comment_secret",
            "Authorization:\nBearer # note\nsecret123456",
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("secret123456",),
        ),
        (
            "bearer_comment_short_alpha_letmein",
            "Authorization:\nBearer # note\nletmein",
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein",),
        ),
        (
            "bearer_comment_status401_otp",
            "Authorization:\nBearer # note\nstatus=401 otp=123456",
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("123456", "otp="),
        ),
        (
            "bearer_comment_status401_quoted_err_secret",
            'Authorization:\nBearer # note\nstatus=401 err="secret123456"',
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("secret123456",),
        ),
        (
            "bearer_comment_non_http_status42",
            "Authorization:\nBearer # note\nstatus=42",
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("status=42",),
        ),
        (
            "bearer_comment_six_digit_code_otp",
            "Authorization:\nBearer # note\ncode=123456",
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("123456",),
        ),
        (
            "bearer_comment_opaque_request_id",
            "Authorization:\nBearer # note\nstatus=401 request_id=ZZSECRET99",
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("ZZSECRET99",),
        ),
        (
            "bearer_comment_direct_otp_kv",
            "Authorization:\nBearer # note\notp=123456",
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("123456",),
        ),
        (
            "bearer_comment_quoted_secret",
            'Authorization:\nBearer # note\n"secret123456"',
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("secret123456",),
        ),
        (
            "bearer_comment_quoted_secret_dot",
            'Authorization:\nBearer # note\n"secret123456".',
            "Authorization:\n[REDACTED].",
            "Authorization: [REDACTED].",
            ("secret123456",),
        ),
        (
            "inline_bearer_comment_quoted_secret_dot",
            'Authorization: Bearer # note\n"secret123456".',
            "Authorization: [REDACTED].",
            "Authorization: [REDACTED].",
            ("secret123456",),
        ),
        (
            "bearer_comment_quoted_secret_comma",
            'Authorization:\nBearer # note\n"secret123456",',
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("secret123456",),
        ),
        (
            "bearer_comment_quoted_secret_semicolon",
            'Authorization:\nBearer # note\n"secret123456";',
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("secret123456",),
        ),
        (
            "bearer_comment_quoted_spaces_double",
            'Authorization:\nBearer # note\n"secret with spaces"',
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("secret", "spaces"),
        ),
        (
            "bearer_comment_quoted_spaces_single",
            "Authorization:\nBearer # note\n'secret with spaces'",
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("secret", "spaces"),
        ),
        (
            "inline_bearer_comment_quoted_spaces",
            'Authorization: Bearer # note\n"secret with spaces"',
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("secret", "spaces"),
        ),
        (
            "inline_oauth_comment_quoted_spaces",
            'Authorization: OAuth # comment\n"secret with spaces"',
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("secret", "spaces"),
        ),
        (
            "bearer_comment_quoted_secret_inline_comment",
            'Authorization:\nBearer # note\n"secret123456" # comment',
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("secret123456",),
        ),
        (
            "bearer_comment_api_key_quoted_spaces",
            'Authorization:\nBearer # note\napi_key="my super secret key"',
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("super", "secret", "key"),
        ),
        (
            "bearer_comment_password_quoted_spaces",
            'Authorization:\nBearer # note\npassword="correct horse battery staple"',
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("horse", "battery", "staple"),
        ),
        (
            "bearer_comment_token_quoted_spaces",
            'Authorization:\nBearer # note\ntoken="secret with spaces"',
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("secret", "spaces"),
        ),
        (
            "bearer_comment_multi_token_secret",
            "Authorization:\nBearer # note\nsecret123456 second_secret_token",
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("secret123456", "second_secret_token"),
        ),
        (
            "apikey_comment_multi_kv_secrets",
            "Authorization:\nApiKey # note\nkey1=SECRET_ONE key2=SECRET_TWO",
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("SECRET_ONE", "SECRET_TWO"),
        ),
        (
            "inline_token_comment_multi_quoted_kv",
            'Authorization: Token # note\ntoken="SECRET_ONE" sig="SECRET_TWO"',
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("SECRET_ONE", "SECRET_TWO"),
        ),
        (
            "inline_hawk_comment_multi_param_mac",
            'Authorization: Hawk # note\nid="dh37fgj492je", ts="1353832234", nonce="j4h3g2", mac="SOME_SUPER_SECRET_MAC"',
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("dh37fgj492je", "SOME_SUPER_SECRET_MAC"),
        ),
        (
            "wrapped_hawk_comment_multi_param_mac",
            'Authorization:\nHawk # note\nid="dh37fgj492je", ts="1353832234", nonce="j4h3g2", mac="SOME_SUPER_SECRET_MAC"',
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("dh37fgj492je", "SOME_SUPER_SECRET_MAC"),
        ),
        (
            "bearer_comment_3char_alpha_abc",
            "Authorization:\nBearer # note\nabc",
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("abc",),
        ),
        (
            "inline_bearer_comment_3char_alpha_abc",
            "Authorization: Bearer # note\nabc",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("abc",),
        ),
        (
            "apikey_comment_2char_alpha_xy",
            "Authorization:\nApiKey # note\nxy",
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("xy",),
        ),
        (
            "bearer_comment_quoted_2char_ab",
            'Authorization:\nBearer # note\n"ab"',
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ('"ab"',),
        ),
        (
            "bearer_comment_quoted_1char_x",
            'Authorization:\nBearer # note\n"x"',
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ('"x"',),
        ),
        (
            "bearer_comment_status200_obsfold_secret",
            "Authorization:\nBearer # note\nstatus=200\n  indented_secret_abc",
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("indented_secret_abc",),
        ),
        (
            "oauth_comment_two_line_secrets",
            "Authorization: OAuth # comment\nsecret123456\nsecondsecret",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("secret123456", "secondsecret"),
        ),
        (
            "oauth_comment_direct_sig_kv",
            "Authorization: OAuth # comment\nsig=SUPERSECRET",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("SUPERSECRET",),
        ),
        (
            "inline_bearer_comment_please_retry_idempotent",
            "Authorization: Bearer # note\nplease retry",
            "Authorization: [REDACTED]\nplease retry",
            "Authorization: [REDACTED]",
            (),
        ),
        (
            "star_bearer_comment_status200_idempotent",
            "Authorization:\n* Bearer # note\n* status=200",
            "Authorization:\n[REDACTED]\n* status=200",
            "Authorization: [REDACTED] * status=200",
            (),
        ),
        (
            "scram_comment_dash_quoted_err_fails_closed",
            'Authorization: SCRAM-SHA-256 # scram\n- status=401 err="SUPERSECRET99"\nstatus=200',
            "Authorization: [REDACTED]\nstatus=200",
            "Authorization: [REDACTED] status=200",
            ("SUPERSECRET99",),
        ),
        (
            "scram_comment_star_code_otp_fails_closed",
            "Authorization: SCRAM-SHA-256 # scram\n* code=123456",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("123456",),
        ),
        (
            "unconfigured_comment_api_key_quoted_spaces",
            'Authorization:\nunconfigured # set later\napi_key="my super secret key"',
            "Authorization:\nunconfigured # set later\napi_key=[REDACTED]",
            "Authorization: [REDACTED]",
            ("super", "secret", "my super secret key"),
        ),
        (
            "bearer_comment_single_quoted_escaped_apostrophe",
            "Authorization:\nBearer # note\n'ab\\' cd'",
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("ab\\", "cd"),
        ),
        (
            "bearer_comment_json_escaped_quoted_spaces",
            '{"h": "Authorization:\nBearer # note\n\\"secret with spaces\\""}',
            '{"h": "Authorization:\n[REDACTED]"}',
            '{"h": "Authorization: [REDACTED]"}',
            ("secret", "spaces"),
        ),
        (
            "bearer_comment_two_quoted_secrets",
            'Authorization:\nBearer # note\n"mysecret one" "mysecret two"',
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("mysecret", "one", "two"),
        ),
        (
            "bearer_comment_quoted_spaces_plus_otp",
            'Authorization:\nBearer # note\n"mysecret with spaces" otp=123456',
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("mysecret", "spaces", "123456"),
        ),
        (
            "dash_oauth_comment_unbulleted_quoted_spaces",
            'Authorization:\n- OAuth # note\n"secret with spaces"',
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("secret", "spaces"),
        ),
        (
            "star_oauth_comment_unbulleted_quoted_spaces",
            'Authorization:\n* OAuth # note\n"secret with spaces"',
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("secret", "spaces"),
        ),
        (
            "dash_oauth_bare_unbulleted_quoted_spaces",
            'Authorization:\n- OAuth\n"secret with spaces"',
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("secret", "spaces"),
        ),
        (
            "dash_oauth_comment_unbulleted_quoted_dot",
            'Authorization:\n- OAuth # note\n"secret123456".',
            "Authorization:\n[REDACTED].",
            "Authorization: [REDACTED].",
            ("secret123456",),
        ),
        (
            "dash_oauth_comment_unbulleted_sig_quoted_spaces",
            'Authorization:\n- OAuth # note\nsig="my super secret"',
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("super", "secret"),
        ),
        (
            "inline_dash_oauth_comment_sig_quoted_spaces",
            'Authorization: - OAuth # note\nsig="my super secret"',
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("super", "secret"),
        ),
        (
            "dash_oauth_comment_unbulleted_3char_abc",
            "Authorization:\n- OAuth # note\nabc",
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("abc",),
        ),
        (
            "dash_oauth_comment_unbulleted_two_tokens",
            "Authorization:\n- OAuth # note\nsecret123456 second_secret_token",
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("secret123456", "second_secret_token"),
        ),
        (
            "bearer_comment_quoted_dot_before_status200",
            'Authorization:\nBearer # note\n"secret123456".\nstatus=200',
            "Authorization:\n[REDACTED].\nstatus=200",
            "Authorization: [REDACTED]. status=200",
            ("secret123456",),
        ),
        (
            "inline_bearer_comment_quoted_dot_before_status200",
            'Authorization: Bearer # note\n"secret123456".\nstatus=200',
            "Authorization: [REDACTED].\nstatus=200",
            "Authorization: [REDACTED]. status=200",
            ("secret123456",),
        ),
        (
            "bearer_comment_unquoted_dot_before_status200",
            "Authorization:\nBearer # note\nsecret123456.\nstatus=200",
            "Authorization:\n[REDACTED].\nstatus=200",
            "Authorization: [REDACTED]. status=200",
            ("secret123456",),
        ),
        (
            "bare_bearer_quoted_dot_before_status200",
            'Authorization:\nBearer\n"secret123456".\nstatus=200',
            "Authorization:\nBearer\n[REDACTED].\nstatus=200",
            "Authorization: Bearer [REDACTED]. status=200",
            ("secret123456",),
        ),
        (
            "json_bearer_comment_escaped_quoted_dot_before_status200",
            '{"h": "Authorization:\nBearer # note\n\\"secret123456\\".\nstatus=200"}',
            '{"h": "Authorization:\n[REDACTED].\nstatus=200"}',
            '{"h": "Authorization: [REDACTED]. status=200"}',
            ("secret123456",),
        ),
        (
            "star_bearer_comment_multi_bullet_safe_diag_stops",
            "Authorization:\n* Bearer # note\n* status=200\n* code=42",
            "Authorization:\n[REDACTED]\n* status=200\n* code=42",
            "Authorization: [REDACTED] * status=200 * code=42",
            (),
        ),
        (
            "plus_bearer_comment_multi_bullet_safe_diag_stops",
            "Authorization:\n+ Bearer # note\n+ status=200\n+ request_id=req-17",
            "Authorization:\n[REDACTED]\n+ status=200\n+ request_id=req-17",
            "Authorization: [REDACTED] + status=200 + request_id=req-17",
            (),
        ),
        (
            "star_oauth_comment_secret_and_multi_bullet_safe_diag_stops",
            "Authorization:\n* OAuth # note\n* secret123456\n* status=401\n* code=16",
            "Authorization:\n[REDACTED]\n* status=401\n* code=16",
            "Authorization: [REDACTED] * status=401 * code=16",
            ("secret123456",),
        ),
    )
    for label, raw, expected_rt, expected_rd, forbidden in masked_cases:
      with self.subTest(masked=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"out": raw})["out"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(rt1, expected_rt)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(ss1, expected_rt)
        self.assertEqual(sanitize.sanitize_string(ss1), ss1)
        self.assertEqual(sv1, expected_rt)
        self.assertEqual(sanitize.sanitize_value({"out": sv1})["out"], sv1)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)
        for secret in forbidden:
          self.assertNotIn(secret, rt1)
          self.assertNotIn(secret, rd1)

    # Quoted secrets followed by non-KV inline stops ([INFO], Host:) preserve
    # the stop on Pass-1 row output, converge on Pass-2 row output, and stay
    # strictly Pass-2 idempotent on redact_diagnostic.
    inline_stop_cases = (
        (
            "bearer_comment_quoted_spaces_inline_log_prefix",
            'Authorization:\nBearer # note\n"mysecret with spaces" [INFO] done',
            "Authorization:\n[REDACTED]",
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("mysecret", "spaces"),
        ),
        (
            "bearer_comment_quoted_spaces_inline_sibling_header",
            'Authorization:\nBearer # note\n"mysecret with spaces" Host: example.com',
            "Authorization:\n[REDACTED]",
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("mysecret", "spaces"),
        ),
    )
    for label, raw, expected_rt1, expected_rt2, expected_rd, forbidden in inline_stop_cases:
      with self.subTest(inline_stop=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"out": raw})["out"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(rt1, expected_rt1)
        self.assertEqual(ss1, expected_rt1)
        self.assertEqual(sv1, expected_rt1)
        self.assertEqual(sanitize.redact_text(rt1), expected_rt2)
        self.assertEqual(sanitize.redact_text(expected_rt2), expected_rt2)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)
        for secret in forbidden:
          self.assertNotIn(secret, rt1)
          self.assertNotIn(secret, rd1)

  def test_punct_stripped_short_secret_echoes_and_cookie_whitespace_comma_clamp(
      self,
  ) -> None:
    """Blocks punctuation-stripped and short (<4-char) secret echoes across
    quoted, path, host, and user_id diagnostic fields, and closes whitespace-
    before-comma Cookie clamp bypasses while preserving benign short cookies
    and Pass-2 idempotency."""
    # 1. Punctuation-stripped secrets (., ?, !, :, ,, ;, ), ], }) fail closed.
    for label, raw, secret in (
        ("bearer_dot_err", 'Authorization: Bearer mysecrettoken.\nerr="mysecrettoken rejected"', "mysecrettoken"),
        ("xapi_qmark_err", 'X-Api-Key: mysecrettoken?\nerr="mysecrettoken rejected"', "mysecrettoken"),
        ("xapi_bang_err", 'X-Api-Key: mysecrettoken!\nerr="mysecrettoken rejected"', "mysecrettoken"),
        ("xapi_colon_err", 'X-Api-Key: mysecrettoken:\nerr="mysecrettoken rejected"', "mysecrettoken"),
        ("xapi_comma_path", "X-Api-Key: mysecrettoken,\npath=/v1/mysecrettoken", "mysecrettoken"),
        ("xapi_dot_path", "X-Api-Key: mysecrettoken.\npath=/v1/mysecrettoken", "mysecrettoken"),
        ("xapi_dot_host", "X-Api-Key: mysecrettoken.\nhost=mysecrettoken.internal", "mysecrettoken"),
        ("xapi_upper_dot_host", "X-Api-Key: MYSECRETTOKEN.\nhost=mysecrettoken.internal", "mysecrettoken"),
        ("cookie_brace_err", 'Cookie: sid=mysecrettoken}\nstatus=401 err="mysecrettoken failed"', "mysecrettoken"),
        ("xapi_rbracket_path", "X-Api-Key: mysecrettoken]\npath=/v1/mysecrettoken", "mysecrettoken"),
    ):
      with self.subTest(punct_stripped_echo=label):
        rt1 = sanitize.redact_text(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertNotIn(secret, rt1.lower())
        self.assertNotIn(secret, sv1.lower())
        self.assertNotIn(secret, rd1.lower())
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    # 2. Short (1-3 char) raw header values fail closed when echoed in diagnostics.
    for label, raw, secret in (
        ("bearer_xyz_err", 'Authorization: Bearer xyz\nerr="xyz failed"', "xyz"),
        ("bare_auth_xyz_err", 'Authorization: xyz\nerr="xyz failed"', "xyz"),
        ("xapi_xyz_err", 'X-Api-Key: xyz\nerr="xyz failed"', "xyz"),
        ("xapi_xyz_path", "X-Api-Key: xyz\npath=/v1/xyz", "xyz"),
        ("xapi_xyz_host", "X-Api-Key: xyz\nhost=xyz.example.com", "xyz"),
        ("xapi_xyz_hyphen_host", "X-Api-Key: xyz\nhost=api-xyz.internal", "xyz"),
        ("xapi_ab_err", 'X-Api-Key: ab\nerr="ab failed"', "ab"),
        ("xapi_ab_path", "X-Api-Key: ab\npath=/v1/ab", "ab"),
        ("xapi_ab_host", "X-Api-Key: ab\nhost=ab.example.com", "ab"),
        ("xapi_xyz_dot_err", 'X-Api-Key: xyz.\nerr="xyz failed"', "xyz"),
        ("xapi_123_user_id", "X-Api-Key: 123\nuser_id=123", "123"),
        ("xapi_a_dash_b_err", 'X-Api-Key: a-b\nerr="a-b failed"', "a-b"),
    ):
      with self.subTest(short_secret_echo=label):
        rt1 = sanitize.redact_text(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        rt1_val = rt1.split(": ", 1)[1]
        sv1_val = sv1.split(": ", 1)[1]
        rd1_val = rd1.split(": ", 1)[1]
        self.assertNotIn(secret, rt1_val.lower())
        self.assertNotIn(secret, sv1_val.lower())
        self.assertNotIn(secret, rd1_val.lower())
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    # 3. Benign short cookies keep safe non-echo diagnostics intact & idempotent.
    for label, raw, expected_tail in (
        ("cookie_a1_status401", "Cookie: a=1\nstatus=401", "status=401"),
        ("cookie_a1_err_bad", 'Cookie: a=1\nstatus=401 err="bad"', 'err="bad"'),
        ("cookie_ca_err_bad", 'Cookie: c=a\nstatus=401 err="bad"', 'err="bad"'),
    ):
      with self.subTest(short_cookie_benign=label):
        rt1 = sanitize.redact_text(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertIn(expected_tail, rt1)
        self.assertIn(expected_tail, sv1)
        self.assertIn(expected_tail, rd1)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    # 4. Whitespace before/around comma or semicolon never lets Cookie clamp keep later pairs.
    for label, raw, forbidden in (
        ("cookie_sp_comma_sp_multi", "Cookie: session=[REDACTED] , user_id=42; request_id=req-17", ("42", "req-17")),
        ("cookie_sp_comma_nosp", "Cookie: session=[REDACTED] ,user_id=42", ("42",)),
        ("cookie_nosp_comma_sp_multi", "Cookie: session=[REDACTED], user_id=42; request_id=req-17", ("42", "req-17")),
        ("cookie_multi_sp_comma", "Cookie: session=[REDACTED]  ,  user_id=42", ("42",)),
        ("cookie_sp_semi_multi", "Cookie: session=[REDACTED] ; user_id=42; request_id=req-17", ("42", "req-17")),
        ("cookie_sp_only_semi_multi", "Cookie: session=[REDACTED] user_id=42; request_id=req-17", ("42", "req-17")),
        ("cookie_status_semi_req_id", "Cookie: session=[REDACTED] status=401; request_id=req-17", ("req-17",)),
        ("cookie_status_semi_uid", "Cookie: session=[REDACTED] status=401; user_id=42", ("42",)),
        ("cookie_nl_comma_uid", "Cookie: session=secret123\n,user_id=42", ("secret123", "42")),
        ("cookie_nl_comma_uid_semi", "Cookie: session=secret123\n,user_id=42; request_id=req-17", ("secret123", "42", "req-17")),
        ("set_cookie_sp_comma_multi", "Set-Cookie: session=[REDACTED] , user_id=42; request_id=req-17", ("42", "req-17")),
        ("set_cookie_httponly_comma", "Set-Cookie: session=[REDACTED]; Path=/; HttpOnly, status=401", ("401",)),
    ):
      with self.subTest(cookie_ws_comma_fail_closed=label):
        rt1 = sanitize.redact_text(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        for sec in forbidden:
          self.assertNotIn(sec, rt1)
          self.assertNotIn(sec, sv1)
          self.assertNotIn(sec, rd1)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    # Pass-1 (unredacted) and Pass-2 (already-redacted) agree on whitespace+comma cookies.
    with self.subTest(cookie_ws_comma_p1_p2_parity="session_sp_comma_multi"):
      raw_p1 = "Cookie: session=secret123 , user_id=42; request_id=req-17"
      raw_p2 = "Cookie: session=[REDACTED] , user_id=42; request_id=req-17"
      self.assertEqual(sanitize.redact_text(raw_p1), sanitize.redact_text(raw_p2))
      self.assertEqual(
          sanitize.redact_diagnostic(raw_p1, max_chars=500),
          sanitize.redact_diagnostic(raw_p2, max_chars=500),
      )

    # Safe comma-prefixed HTTP status/method tails & Set-Cookie Expires stay preserved.
    for label, raw, expected_sub in (
        ("cookie_sp_comma_status_method", "Cookie: session=[REDACTED] , status=401 method=GET", "status=401 method=GET"),
        ("cookie_nl_comma_status_method", "Cookie: session=secret123\n,status=401 method=GET", "status=401 method=GET"),
        ("set_cookie_expires_comma", "Set-Cookie: session=[REDACTED]; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/", "2026"),
    ):
      with self.subTest(cookie_ws_comma_safe_ctrl=label):
        rt1 = sanitize.redact_text(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertIn(expected_sub, rt1)
        self.assertIn(expected_sub, sv1)
        self.assertIn(expected_sub, rd1)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    # 5. Symmetric semicolon-containing Cookie/Set-Cookie diagnostic tail policy.
    for label, raw, forbidden in (
        ("cookie_nl_status_semi_req_id", "Cookie: session=secret123\nstatus=401; request_id=req-17", ("secret123", "req-17")),
        ("cookie_nl_status_semi_uid", "Cookie: session=secret123\nstatus=401; user_id=42", ("secret123", "42")),
        ("cookie_nl_path_semi_status", "Cookie: session=secret123\npath=/v1/items; status=401", ("secret123", "/v1/items")),
        ("set_cookie_nl_status_semi_req_id", "Set-Cookie: session=secret123; Path=/\nstatus=401; request_id=req-17", ("secret123", "req-17")),
        ("cookie_same_line_status_semi_err", 'Cookie: session=[REDACTED] status=401; err="mysecret"', ("mysecret",)),
        ("cookie_same_line_status_semi_host", "Cookie: session=[REDACTED] status=401; host=evil.com", ("evil.com",)),
        ("cookie_same_line_status_semi_path", "Cookie: session=[REDACTED] status=401; path=/secret", ("/secret",)),
        ("set_cookie_same_line_status_semi_host", "Set-Cookie: session=[REDACTED] status=401; host=evil.com", ("evil.com",)),
        ("set_cookie_same_line_status_semi_err", 'Set-Cookie: session=[REDACTED] status=401; err="mysecret"', ("mysecret",)),
    ):
      with self.subTest(cookie_semicolon_symmetric_fail_closed=label):
        rt1 = sanitize.redact_text(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        for sec in forbidden:
          self.assertNotIn(sec, rt1)
          self.assertNotIn(sec, sv1)
          self.assertNotIn(sec, rd1)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    for label, raw, expected_sub in (
        ("cookie_nl_method_semi_status", "Cookie: session=secret123\nmethod=GET; status=401", "method=GET; status=401"),
        ("cookie_nl_status_semi_method", "Cookie: session=secret123\nstatus=401; method=GET", "status=401; method=GET"),
    ):
      with self.subTest(cookie_semicolon_symmetric_safe=label):
        rt1 = sanitize.redact_text(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertIn(expected_sub, rt1)
        self.assertIn(expected_sub, sv1)
        self.assertIn(expected_sub, rd1)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    # 6. Tilde/Markdown-wrapped secret echoes fail closed while wrapped
    #    [REDACTED] tokens never poison secret extraction.
    for label, raw in (
        ("xapi_tilde_err", 'X-Api-Key: mysecrettoken~\nerr="mysecrettoken rejected"'),
        ("xapi_backtick_err", 'X-Api-Key: `mysecrettoken`\nerr="mysecrettoken rejected"'),
        ("xapi_star_err", 'X-Api-Key: *mysecrettoken*\nerr="mysecrettoken rejected"'),
        ("xapi_pipe_err", 'X-Api-Key: |mysecrettoken|\nerr="mysecrettoken rejected"'),
        ("xapi_tilde_star_err", 'X-Api-Key: ~*mysecrettoken*~\nerr="mysecrettoken rejected"'),
        ("xapi_dot_tilde_err", 'X-Api-Key: mysecrettoken.~\nerr="mysecrettoken rejected"'),
        ("xapi_tilde_quote_err", 'X-Api-Key: ~"mysecrettoken"~\nerr="mysecrettoken rejected"'),
    ):
      with self.subTest(tilde_md_wrapper_echo=label):
        rt1 = sanitize.redact_text(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertNotIn("mysecrettoken", rt1.lower())
        self.assertNotIn("mysecrettoken", sv1.lower())
        self.assertNotIn("mysecrettoken", rd1.lower())
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    for label, raw, expected_sub in (
        ("auth_paren_redacted", "Authorization: ([REDACTED])\nstatus=401 request_id=[REDACTED]", "request_id=[REDACTED]"),
        ("xapi_brace_redacted", "X-Api-Key: {[REDACTED]}\nstatus=401 request_id=[REDACTED]", "request_id=[REDACTED]"),
        ("xapi_colon_redacted", 'X-Api-Key: [REDACTED]:\nstatus=401 err="[REDACTED]"', 'err="[REDACTED]"'),
        ("xapi_tilde_redacted", 'X-Api-Key: ~[REDACTED]~\nstatus=401 err="[REDACTED]"', 'err="[REDACTED]"'),
        ("xapi_double_bracket_redacted", "X-Api-Key: [[REDACTED]]\nstatus=401 request_id=[REDACTED]", "request_id=[REDACTED]"),
        ("xapi_triple_bracket_tag_redacted", "X-Api-Key: [[[REDACTED:jwt]]]\nstatus=401 request_id=[REDACTED]", "request_id=[REDACTED]"),
        ("xapi_bracket_paren_redacted", "X-Api-Key: [([REDACTED])]\nstatus=401 request_id=[REDACTED]", "request_id=[REDACTED]"),
        ("xapi_tilde_paren_redacted", "X-Api-Key: ~([REDACTED])~\nstatus=401 request_id=[REDACTED]", "request_id=[REDACTED]"),
    ):
      with self.subTest(wrapped_redacted_no_poison=label):
        rt1 = sanitize.redact_text(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertIn(expected_sub, rt1)
        self.assertIn(expected_sub, sv1)
        self.assertIn(expected_sub, rd1)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

  def test_row_path_short_secret_after_prose_follow_word_in_camelcase_continuation(
      self,
  ) -> None:
    """Short alphabetic secrets (4+ chars) after a prose follow-word in a
    CamelCase/all-caps or quoted-scheme continuation are redacted across row
    and diagnostic paths with strict Pass-2 idempotency, while natural English
    diagnostic prose remains intact on the row path."""
    masked_cases = (
        (
            "x_api_key_secretkey_is_letmein",
            "X-Api-Key:\nSecretKey is letmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_secretkey_is_password",
            "X-Api-Key:\nSecretKey is password",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("password",),
        ),
        (
            "x_api_key_secretkey_is_hunter",
            "X-Api-Key:\nSecretKey is hunter",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("hunter",),
        ),
        (
            "x_api_key_secretkey_is_supersecret",
            "X-Api-Key:\nSecretKey is supersecret",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("supersecret",),
        ),
        (
            "x_api_key_secretkey_is_mypass",
            "X-Api-Key:\nSecretKey is mypass",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("mypass",),
        ),
        (
            "x_api_key_allcaps_mysecretkey_is_letmein",
            "X-Api-Key:\nMYSECRETKEY is letmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "bearer_accesstoken_is_letmein",
            "Authorization: Bearer\nAccessToken is letmein",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein",),
        ),
        (
            "bearer_comment_quoted_token_is_letmein",
            'Authorization:\nBearer # note\n"token" is letmein',
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein",),
        ),
        (
            "custom_placeholder_is_letmein",
            "Authorization:\nCustom PLACEHOLDER is letmein",
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_secretkey_value_is_letmein",
            "X-Api-Key:\nSecretKey value is letmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_secretkey_is_set_to_letmein",
            "X-Api-Key:\nSecretKey is set to letmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_secretkey_is_letmein_comment",
            "X-Api-Key:\nSecretKey is letmein # prod",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_secretkey_is_letmein_before_status200",
            "X-Api-Key:\nSecretKey is letmein\nstatus=200",
            "X-Api-Key:\n[REDACTED]\nstatus=200",
            "X-Api-Key: [REDACTED] status=200",
            ("letmein",),
        ),
        (
            "bearer_accesstoken_is_letmein_before_status200",
            "Authorization: Bearer\nAccessToken is letmein\nstatus=200",
            "Authorization: [REDACTED]\nstatus=200",
            "Authorization: [REDACTED] status=200",
            ("letmein",),
        ),
        (
            "x_api_key_secretkey_is_quoted_tail_word",
            'X-Api-Key:\nSecretKey is "staging"',
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("staging",),
        ),
        (
            "x_api_key_secretkey_is_missing_use_letmein",
            "X-Api-Key:\nSecretKey is missing use letmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_secretkey_is_missing_colon_letmein",
            "X-Api-Key:\nSecretKey is missing: letmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_secretkey_is_missing_strong_alnum_secret",
            "X-Api-Key:\nSecretKey is missing tok12345",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("tok12345",),
        ),
        (
            "x_api_key_secretkey_is_missing_camelcase_secret",
            "X-Api-Key:\nSecretKey is missing MyPassword",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("MyPassword",),
        ),
        (
            "x_api_key_secretkey_is_missing_12char_allcaps_secret",
            "X-Api-Key:\nSecretKey is missing ABCDEFGHIJKL",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("ABCDEFGHIJKL",),
        ),
        (
            "x_api_key_secretkey_is_hyphenated_my_secret",
            "X-Api-Key:\nSecretKey is my-secret",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("my-secret",),
        ),
        (
            "nonempty_x_api_key_secretkey_is_hyphenated_my_secret",
            "X-Api-Key: part1\nSecretKey is my-secret",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "my-secret"),
        ),
        (
            "bearer_accesstoken_is_hyphenated_dev_token",
            "Authorization: Bearer\nAccessToken is dev-token",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("dev-token",),
        ),
        (
            "x_api_key_secretkey_is_hyphenated_foo_bar",
            "X-Api-Key:\nSecretKey is foo-bar",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("foo-bar",),
        ),
        (
            "nonempty_x_api_key_short_allcaps_token_is_letmein",
            "X-Api-Key: part1\nTOKEN is letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "empty_auth_short_allcaps_token_is_my_secret",
            "Authorization:\nTOKEN is my-secret",
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("my-secret",),
        ),
        (
            "nonempty_x_api_key_short_allcaps_secret_is_my_secret",
            "X-Api-Key: part1\nSECRET is my-secret",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "my-secret"),
        ),
        (
            "nonempty_x_api_key_short_allcaps_key_is_letmein",
            "X-Api-Key: part1\nKEY is letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "nonempty_x_api_key_allcaps_underscore_api_key_is_letmein",
            "X-Api-Key: part1\nAPI_KEY is letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "nonempty_x_api_key_short_allcaps_pass_is_mypass_inline_status200",
            "X-Api-Key: part1\nPASS is mypass status=200",
            "X-Api-Key: [REDACTED] status=200",
            "X-Api-Key: [REDACTED] status=200",
            ("part1", "mypass"),
        ),
        (
            "nonempty_x_api_key_short_allcaps_token_line3_obsfold",
            "X-Api-Key: part1\nTOKEN is my-secret\n  indented_part3",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "my-secret", "indented_part3"),
        ),
        (
            "bearer_short_allcaps_pass_inline_status200_line3_obsfold",
            "Authorization: Bearer\nPASS value is letmein status=200\n  indented_part3",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein", "indented_part3"),
        ),
        (
            "nonempty_x_api_key_camelcase_prose_required_for_startup",
            "X-Api-Key: part1\nSecretKey is required for startup",
            "X-Api-Key: [REDACTED]\nSecretKey is required for startup",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "nonempty_bearer_camelcase_prose_expired_at_midnight",
            "Authorization: Bearer tok12345\nAccessToken is expired at midnight",
            "Authorization: Bearer [REDACTED]\nAccessToken is expired at midnight",
            "Authorization: [REDACTED]",
            ("tok12345",),
        ),
        (
            "nonempty_x_api_key_camelcase_prose_revoked_recently",
            "X-Api-Key: part1\nGitHubToken was revoked recently",
            "X-Api-Key: [REDACTED]\nGitHubToken was revoked recently",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "nonempty_x_api_key_camelcase_prose_missing_from_vault",
            "X-Api-Key: part1\nSecretKey is missing from vault",
            "X-Api-Key: [REDACTED]\nSecretKey is missing from vault",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "nonempty_bearer_camelcase_prose_required_during_bootstrap",
            "Authorization: Bearer tok12345\nAccessToken is required during bootstrap",
            "Authorization: Bearer [REDACTED]\nAccessToken is required during bootstrap",
            "Authorization: [REDACTED]",
            ("tok12345",),
        ),
        (
            "nonempty_x_api_key_hyphen_prose_fail_closed",
            "X-Api-Key: part1\nSecretKey is fail-closed",
            "X-Api-Key: [REDACTED]\nSecretKey is fail-closed",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "nonempty_x_api_key_allcaps_underscore_api_key_prose",
            "X-Api-Key: part1\nAPI_KEY is required for startup",
            "X-Api-Key: [REDACTED]\nAPI_KEY is required for startup",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "empty_x_api_key_api_key_space_letmein",
            "X-Api-Key:\nAPI_KEY letmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "empty_x_api_key_api_key_colon_letmein",
            "X-Api-Key:\nAPI_KEY: letmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "empty_x_api_key_secret_key_space_letmein",
            "X-Api-Key:\nSECRET_KEY letmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "empty_x_api_key_secret_key_colon_my_secret",
            "X-Api-Key:\nSECRET_KEY: my-secret",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("my-secret",),
        ),
        (
            "empty_x_api_key_access_token_space_letmein",
            "X-Api-Key:\nACCESS_TOKEN letmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "empty_x_api_key_client_secret_space_my_secret",
            "X-Api-Key:\nCLIENT_SECRET my-secret",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("my-secret",),
        ),
        (
            "empty_auth_api_key_space_letmein",
            "Authorization:\nAPI_KEY letmein",
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein",),
        ),
        (
            "empty_x_api_key_pass_colon_letmein",
            "X-Api-Key:\nPASS: letmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "empty_x_api_key_pwd_colon_letmein",
            "X-Api-Key:\nPWD: letmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "empty_x_api_key_auth_colon_letmein",
            "X-Api-Key:\nAUTH: letmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "empty_auth_secret_colon_letmein",
            "Authorization:\nSECRET: letmein",
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein",),
        ),
        (
            "empty_x_api_key_pass_space_my_secret",
            "X-Api-Key:\nPASS my-secret",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("my-secret",),
        ),
        (
            "nonempty_x_api_key_api_key_space_letmein",
            "X-Api-Key: part1\nAPI_KEY letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "nonempty_x_api_key_pass_colon_letmein",
            "X-Api-Key: part1\nPASS: letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "nonempty_x_api_key_pass_space_my_secret",
            "X-Api-Key: part1\nPASS my-secret",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "my-secret"),
        ),
        (
            "bearer_pat_colon_letmein_before_status200",
            "Authorization: Bearer\nPAT: letmein\nstatus=200",
            "Authorization: [REDACTED]\nstatus=200",
            "Authorization: [REDACTED] status=200",
            ("letmein",),
        ),
        (
            "proxy_auth_token_colon_dev_token",
            "Proxy-Authorization: tok99\nTOKEN: dev-token",
            "Proxy-Authorization: [REDACTED]",
            "Proxy-Authorization: [REDACTED]",
            ("tok99", "dev-token"),
        ),
        (
            "nonempty_x_api_key_token_prose_rd_idempotent",
            "X-Api-Key: part1\nTOKEN is required for startup",
            "X-Api-Key: [REDACTED]\nTOKEN is required for startup",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "nonempty_x_api_key_secret_prose_rd_idempotent",
            "X-Api-Key: part1\nSECRET is expired at midnight",
            "X-Api-Key: [REDACTED]\nSECRET is expired at midnight",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "nonempty_x_api_key_key_prose_rd_idempotent",
            "X-Api-Key: part1\nKEY is missing from env",
            "X-Api-Key: [REDACTED]\nKEY is missing from env",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "nonempty_bearer_token_prose_rd_idempotent",
            "Authorization: Bearer tok12345\nTOKEN is expired at midnight",
            "Authorization: Bearer [REDACTED]\nTOKEN is expired at midnight",
            "Authorization: [REDACTED]",
            ("tok12345",),
        ),
        (
            "empty_x_api_key_quoted_hyphen_after_closed_slot",
            'X-Api-Key:\nSecretKey is missing use "my-secret"',
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("my-secret",),
        ),
        (
            "sibling_three_header_chain_rd_idempotent",
            "X-Api-Key: part1\nSecretKey is letmein\nAuthorization: Bearer tok2\nX-Auth-Token: tok3",
            "X-Api-Key: [REDACTED]\nAuthorization: [REDACTED]\nX-Auth-Token: [REDACTED]",
            "X-Api-Key: [REDACTED] Authorization: [REDACTED] X-Auth-Token: [REDACTED]",
            ("part1", "letmein", "tok2", "tok3"),
        ),
        (
            "sibling_two_header_plus_status200_rd_idempotent",
            "X-Api-Key: part1\nSecretKey is letmein\nAuthorization: Bearer tok2\nstatus=200",
            "X-Api-Key: [REDACTED]\nAuthorization: [REDACTED]\nstatus=200",
            "X-Api-Key: [REDACTED] Authorization: [REDACTED] status=200",
            ("part1", "letmein", "tok2"),
        ),
        (
            "sibling_cookie_header_rd_idempotent",
            "X-Api-Key: part1\nSecretKey is letmein\nCookie: session=tok2",
            "X-Api-Key: [REDACTED]\nCookie: session=[REDACTED]",
            "X-Api-Key: [REDACTED] Cookie: session=[REDACTED]",
            ("part1", "letmein", "tok2"),
        ),
        (
            "sibling_header_unredacted_tail_fails_closed",
            "X-Api-Key: [REDACTED] Authorization: [REDACTED] leaked_tail",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("leaked_tail",),
        ),
        (
            "sibling_cookie_unredacted_second_pair_fails_closed",
            "X-Api-Key: [REDACTED] Cookie: session=[REDACTED]; secret_pair=leaked123",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("leaked123",),
        ),
        (
            "nonempty_x_api_key_password_space_letmein",
            "X-Api-Key: part1\nPASSWORD letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "empty_x_api_key_password_colon_letmein",
            "X-Api-Key:\nPASSWORD: letmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "nonempty_x_api_key_password_colon_letmein",
            "X-Api-Key: part1\nPASSWORD: letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "nonempty_x_api_key_credentials_colon_letmein",
            "X-Api-Key: part1\nCREDENTIALS: letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "nonempty_x_api_key_password_prose_rd_idempotent",
            "X-Api-Key: part1\nPASSWORD is required for startup",
            "X-Api-Key: [REDACTED]\nPASSWORD is required for startup",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "nonempty_x_api_key_credentials_prose_rd_idempotent",
            "X-Api-Key: part1\nCREDENTIALS are missing from env",
            "X-Api-Key: [REDACTED]\nCREDENTIALS are missing from env",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "sibling_set_cookie_httponly_rd_idempotent",
            "Authorization: Bearer tok2\nSet-Cookie: c=3; HttpOnly",
            "Authorization: [REDACTED]\nSet-Cookie: c=[REDACTED]; HttpOnly",
            "Authorization: [REDACTED] Set-Cookie: c=[REDACTED]; HttpOnly",
            ("tok2",),
        ),
        (
            "sibling_set_cookie_path_httponly_rd_idempotent",
            "X-Api-Key: part1\nSet-Cookie: c=3; Path=/api; HttpOnly",
            "X-Api-Key: [REDACTED]\nSet-Cookie: c=[REDACTED]; Path=/api; HttpOnly",
            "X-Api-Key: [REDACTED] Set-Cookie: c=[REDACTED]; Path=/api; HttpOnly",
            ("part1",),
        ),
        (
            "sibling_set_cookie_expires_secure_samesite_rd_idempotent",
            "X-Api-Key: part1\nSet-Cookie: c=3; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Secure; SameSite=Lax",
            "X-Api-Key: [REDACTED]\nSet-Cookie: c=[REDACTED]; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Secure; SameSite=Lax",
            "X-Api-Key: [REDACTED] Set-Cookie: c=[REDACTED]; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Secure; SameSite=Lax",
            ("part1",),
        ),
        (
            "sibling_set_cookie_bare_secret_fails_closed",
            "X-Api-Key: [REDACTED] Set-Cookie: session=[REDACTED]; supersecret",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("supersecret",),
        ),
        (
            "sibling_cookie_bare_secret_fails_closed",
            "X-Api-Key: [REDACTED] Cookie: session=[REDACTED]; supersecret",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("supersecret",),
        ),
        (
            "sibling_cookie_comma_user_id_fails_closed",
            "X-Api-Key: [REDACTED] Cookie: session=[REDACTED] , user_id=42",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("user_id=42",),
        ),
        (
            "sibling_set_cookie_path_secret_pair_fails_closed",
            "X-Api-Key: [REDACTED] Set-Cookie: session=[REDACTED]; Path=/api; secret_pair=leaked123",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("leaked123",),
        ),
        (
            "sibling_set_cookie_path_tok_secret_fails_closed",
            "X-Api-Key: [REDACTED] Set-Cookie: session=[REDACTED]; Path=/api; tok=supersecret",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("supersecret",),
        ),
        (
            "sibling_chain_cookie_plus_status200_rd_idempotent",
            "X-Api-Key: part1\nSecretKey is letmein\nAuthorization: Bearer tok2\nCookie: session=tok3\nstatus=200",
            "X-Api-Key: [REDACTED]\nAuthorization: [REDACTED]\nCookie: session=[REDACTED]\nstatus=200",
            "X-Api-Key: [REDACTED] Authorization: [REDACTED] Cookie: session=[REDACTED] status=200",
            ("part1", "letmein", "tok2", "tok3"),
        ),
        (
            "cookie_before_status200_rd_idempotent",
            "Cookie: session=tok3\nstatus=200",
            "Cookie: session=[REDACTED]\nstatus=200",
            "Cookie: session=[REDACTED] status=200",
            ("tok3",),
        ),
        (
            "set_cookie_before_status200_rd_idempotent",
            "Set-Cookie: c=3; Path=/api; HttpOnly\nstatus=200",
            "Set-Cookie: c=[REDACTED]; Path=/api; HttpOnly\nstatus=200",
            "Set-Cookie: c=[REDACTED]; Path=/api; HttpOnly status=200",
            (),
        ),
        (
            "cookie_unredacted_tail_fails_closed",
            "Cookie: session=[REDACTED] leaked_tail",
            "Cookie: session=[REDACTED]",
            "Cookie: session=[REDACTED]",
            ("leaked_tail",),
        ),
        (
            "set_cookie_unredacted_tail_fails_closed",
            "Set-Cookie: c=[REDACTED]; Path=/api; HttpOnly leaked_tail",
            "Set-Cookie: c=[REDACTED]; Path=/api; [REDACTED]",
            "Set-Cookie: c=[REDACTED]; Path=/api; [REDACTED]",
            ("leaked_tail",),
        ),
        (
            "nonempty_x_api_key_token_3char_abc",
            "X-Api-Key: part1\nTOKEN abc",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "abc"),
        ),
        (
            "nonempty_x_api_key_pass_3char_xyz",
            "X-Api-Key: part1\nPASS xyz",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "xyz"),
        ),
        (
            "nonempty_x_api_key_token_for_api_prose",
            "X-Api-Key: part1\nTOKEN for api",
            "X-Api-Key: [REDACTED]\nTOKEN for api",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "nonempty_x_api_key_token_was_revoked_prose",
            "X-Api-Key: part1\nTOKEN was revoked",
            "X-Api-Key: [REDACTED]\nTOKEN was revoked",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "nonempty_x_api_key_token_are_missing_prose",
            "X-Api-Key: part1\nTOKEN are missing",
            "X-Api-Key: [REDACTED]\nTOKEN are missing",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "nonempty_x_api_key_token_not_found_prose",
            "X-Api-Key: part1\nTOKEN not found",
            "X-Api-Key: [REDACTED]\nTOKEN not found",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "nonempty_x_api_key_pass_and_fail_prose",
            "X-Api-Key: part1\nPASS and fail",
            "X-Api-Key: [REDACTED]\nPASS and fail",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "nonempty_x_api_key_key_the_value_prose",
            "X-Api-Key: part1\nKEY the value",
            "X-Api-Key: [REDACTED]\nKEY the value",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "high_entropy_allcaps_suffix_token_is_required",
            "X-Api-Key:\nABCDEFGHIJKLTOKEN is required",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("ABCDEFGHIJKLTOKEN",),
        ),
        (
            "high_entropy_allcaps_long_suffix_token_is_missing",
            "X-Api-Key:\nQWERTYUIOPASDFGHJKLTOKEN is missing",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("QWERTYUIOPASDFGHJKLTOKEN",),
        ),
        (
            "bearer_high_entropy_allcaps_suffix_token_is_required",
            "Authorization: Bearer\nQWERTYUIOPASDFGHJKLTOKEN is required",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("QWERTYUIOPASDFGHJKLTOKEN",),
        ),
        (
            "high_entropy_allcaps_embedded_apikey_is_required",
            "X-Api-Key:\n" + ("A" * 40) + "APIKEY" + ("B" * 40) + " is required",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("AAAA", "APIKEY", "BBBB"),
        ),
        (
            "high_entropy_underscore_allcaps_token_is_required",
            "X-Api-Key:\nABCDEFGHIJKL_TOKEN is required",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("ABCDEFGHIJKL_TOKEN",),
        ),
        (
            "x_api_key_secretkey_env_letmein",
            "X-Api-Key:\nSecretKey env letmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_secretkey_env_is_letmein",
            "X-Api-Key:\nSecretKey env is letmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "bearer_secretkey_env_letmein",
            "Authorization: Bearer\nSecretKey env letmein",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_secretkey_is_stored_as_letmein",
            "X-Api-Key:\nSecretKey is stored as letmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_secretkey_is_configured_to_letmein",
            "X-Api-Key:\nSecretKey is configured to letmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_secretkey_is_defined_as_letmein",
            "X-Api-Key:\nSecretKey is defined as letmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_secretkey_is_assigned_to_letmein",
            "X-Api-Key:\nSecretKey is assigned to letmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_secretkey_is_updated_to_letmein",
            "X-Api-Key:\nSecretKey is updated to letmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_secretkey_is_rotated_to_letmein",
            "X-Api-Key:\nSecretKey is rotated to letmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_secretkey_is_reset_to_letmein",
            "X-Api-Key:\nSecretKey is reset to letmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_secretkey_is_missing_15char_lower_secret",
            "X-Api-Key:\nSecretKey is missing supersecretpass",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("supersecretpass",),
        ),
        (
            "x_api_key_secretkey_is_missing_19char_lower_secret",
            "X-Api-Key:\nSecretKey is missing qwertyuiopasdfghjkl",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("qwertyuiopasdfghjkl",),
        ),
        (
            "set_cookie_expires_non_tz_word_fails_closed",
            "Set-Cookie: c=[REDACTED]; Expires=Wed, 21 Oct 2026 07:28:00 mykey status=200",
            "Set-Cookie: c=[REDACTED]; Expires=[REDACTED]",
            "Set-Cookie: c=[REDACTED]; Expires=[REDACTED]",
            ("mykey",),
        ),
        (
            "sibling_set_cookie_invalid_samesite_fails_closed",
            "X-Api-Key: [REDACTED] Set-Cookie: c=[REDACTED]; SameSite=supersecretpass",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("supersecretpass",),
        ),
        (
            "sibling_set_cookie_invalid_priority_fails_closed",
            "X-Api-Key: [REDACTED] Set-Cookie: c=[REDACTED]; Priority=supersecretpass",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("supersecretpass",),
        ),
        (
            "nonempty_x_api_key_token_quoted_3char_abc",
            'X-Api-Key: part1\nTOKEN "abc"',
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "abc"),
        ),
        (
            "empty_x_api_key_token_colon_newline_letmein",
            "X-Api-Key:\nTOKEN:\nletmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "empty_x_api_key_line3_normal_prose_rd_idempotent",
            "X-Api-Key:\nSecretKey is letmein\nnormal prose line",
            "X-Api-Key:\n[REDACTED]\nnormal prose line",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "bearer_line3_normal_prose_rd_idempotent",
            "Authorization: Bearer\nSecretKey is letmein\nnormal prose line",
            "Authorization: [REDACTED]\nnormal prose line",
            "Authorization: [REDACTED]",
            ("letmein",),
        ),
        (
            "nonempty_x_api_key_line3_single_word_failed_rd_idempotent",
            "X-Api-Key: part1\nSecretKey is letmein\nfailed",
            "X-Api-Key: [REDACTED]\nfailed",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "nonempty_x_api_key_inline_status200_before_sibling_auth",
            "X-Api-Key: part1\nSecretKey is letmein status=200\nAuthorization: Bearer tok2",
            "X-Api-Key: [REDACTED] status=200\nAuthorization: [REDACTED]",
            "X-Api-Key: [REDACTED] status=200 Authorization: [REDACTED]",
            ("part1", "letmein", "tok2"),
        ),
        (
            "sibling_set_cookie_already_redacted_attrs_rd_idempotent",
            "X-Api-Key: [REDACTED] Set-Cookie: c=[REDACTED]; Path=[REDACTED]; Domain=[REDACTED]; Expires=[REDACTED]",
            "X-Api-Key: [REDACTED] Set-Cookie: c=[REDACTED]; Path=[REDACTED]; Domain=[REDACTED]; Expires=[REDACTED]",
            "X-Api-Key: [REDACTED] Set-Cookie: c=[REDACTED]; Path=[REDACTED]; Domain=[REDACTED]; Expires=[REDACTED]",
            (),
        ),
        (
            "nonempty_x_api_key_password_for_api_prose",
            "X-Api-Key: part1\nPASSWORD for api",
            "X-Api-Key: [REDACTED]\nPASSWORD for api",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "nonempty_x_api_key_pass_colon_all_42_tests_prose",
            "X-Api-Key: part1\nPASS: all 42 tests succeeded",
            "X-Api-Key: [REDACTED]\nPASS: all 42 tests succeeded",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "nonempty_x_api_key_session_colon_started_prose",
            "X-Api-Key: part1\nSESSION: started successfully",
            "X-Api-Key: [REDACTED]\nSESSION: started successfully",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "empty_x_api_key_session_colon_tok12345",
            "X-Api-Key:\nSESSION: tok12345",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("tok12345",),
        ),
        (
            "nonempty_x_api_key_missing_comma_use_letmein",
            "X-Api-Key: part1\nSecretKey is missing, use letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "bearer_accesstoken_expired_letmein",
            "Authorization: Bearer\nAccessToken is expired letmein",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein",),
        ),
        (
            "nonempty_x_api_key_missing_password",
            "X-Api-Key: part1\nSecretKey is missing password",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "password"),
        ),
        (
            "nonempty_x_api_key_missing_comma_my_secret",
            "X-Api-Key: part1\nSecretKey is missing, my-secret",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "my-secret"),
        ),
        (
            "bearer_accesstoken_invalid_tok123",
            "Authorization: Bearer\nAccessToken is invalid tok123",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("tok123",),
        ),
        (
            "x_api_key_secretkey_is_15char_hyphen_my_super_secret",
            "X-Api-Key:\nSecretKey is my-super-secret",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("my-super-secret",),
        ),
        (
            "x_api_key_passphrase_is_letmein",
            "X-Api-Key:\nPASSPHRASE is letmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_privatekey_is_letmein",
            "X-Api-Key:\nPRIVATEKEY is letmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_passphrase_colon_letmein",
            "X-Api-Key:\nPASSPHRASE: letmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_privatekey_colon_letmein",
            "X-Api-Key:\nPRIVATEKEY: letmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "underscore_secret_abcdef_ghijkl_token_is_required",
            "X-Api-Key:\nABCDEF_GHIJKL_TOKEN is required",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("ABCDEF_GHIJKL_TOKEN",),
        ),
        (
            "underscore_secret_mysecret_apikey_is_required",
            "X-Api-Key:\nMYSECRET_APIKEY is required",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("MYSECRET_APIKEY",),
        ),
        (
            "underscore_secret_xyzzy_token_is_required",
            "X-Api-Key:\nXYZZY_TOKEN is required",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("XYZZY_TOKEN",),
        ),
        (
            "underscore_secret_4part_abc_def_ghi_token_is_required",
            "X-Api-Key:\nABC_DEF_GHI_TOKEN is required",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("ABC_DEF_GHI_TOKEN",),
        ),
        (
            "nonempty_x_api_key_token_colon_newline_letmein",
            "X-Api-Key: part1\nTOKEN:\nletmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "nonempty_x_api_key_token_colon_newline_indented_letmein",
            "X-Api-Key: part1\nTOKEN:\n  letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "inline_x_api_key_token_colon_newline_letmein",
            "X-Api-Key: TOKEN:\nletmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "nonempty_x_api_key_high_entropy_abcdefghijkltoken_is_required",
            "X-Api-Key: part1\nABCDEFGHIJKLTOKEN is required",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "ABCDEFGHIJKLTOKEN"),
        ),
        (
            "nonempty_x_api_key_high_entropy_qwerty_token_is_missing",
            "X-Api-Key: part1\nQWERTYUIOPASDFGHJKLTOKEN is missing",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "QWERTYUIOPASDFGHJKLTOKEN"),
        ),
        (
            "nonempty_x_api_key_high_entropy_embedded_apikey_is_required",
            "X-Api-Key: part1\n" + ("A" * 40) + "APIKEY" + ("B" * 40) + " is required",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "AAAA", "APIKEY", "BBBB"),
        ),
        (
            "nonempty_x_api_key_high_entropy_underscore_abcdefghijkl_token",
            "X-Api-Key: part1\nABCDEFGHIJKL_TOKEN is required",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "ABCDEFGHIJKL_TOKEN"),
        ),
        (
            "nonempty_x_api_key_underscore_abcdef_ghijkl_token",
            "X-Api-Key: part1\nABCDEF_GHIJKL_TOKEN is required",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "ABCDEF_GHIJKL_TOKEN"),
        ),
        (
            "empty_x_api_key_pin_colon_only_789",
            "X-Api-Key:\nPIN: only 789",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("789",),
        ),
        (
            "empty_x_api_key_otp_colon_already_456",
            "X-Api-Key:\nOTP: already 456",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("456",),
        ),
        (
            "nonempty_x_api_key_secretkey_is_letmein",
            "X-Api-Key: part1\nSecretKey is letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "nonempty_bearer_accesstoken_is_letmein",
            "Authorization: Bearer tok12345\nAccessToken is letmein",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("tok12345", "letmein"),
        ),
        (
            "nonempty_x_api_key_bearer_secretkey_is_letmein",
            "X-Api-Key: Bearer\nSecretKey is letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "multiline_x_api_key_part1_secretkey_is_letmein",
            "X-Api-Key:\npart1\nSecretKey is letmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "multiline_bearer_part1_accesstoken_is_letmein",
            "Authorization:\nBearer\npart1\nAccessToken is letmein",
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "threeline_x_api_key_part1_part2_secretkey_is_letmein",
            "X-Api-Key: part1\npart2\nSecretKey is letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "part2", "letmein"),
        ),
        (
            "nonempty_cookie_sessionid_is_letmein",
            "Cookie: a=1\nSessionId is letmein",
            "Cookie: a=[REDACTED]",
            "Cookie: a=[REDACTED]",
            ("letmein",),
        ),
        (
            "nonempty_cookie_sessionid_is_letmein_status200",
            "Cookie: a=1\nSessionId is letmein status=200",
            "Cookie: a=[REDACTED]",
            "Cookie: a=[REDACTED]",
            ("letmein",),
        ),
        (
            "nonempty_x_api_key_secretkey_is_letmein_inline_status200",
            "X-Api-Key: part1\nSecretKey is letmein status=200",
            "X-Api-Key: [REDACTED] status=200",
            "X-Api-Key: [REDACTED] status=200",
            ("part1", "letmein"),
        ),
        (
            "nonempty_bearer_accesstoken_is_letmein_inline_status200",
            "Authorization: Bearer tok12345\nAccessToken is letmein status=200",
            "Authorization: [REDACTED] status=200",
            "Authorization: [REDACTED] status=200",
            ("tok12345", "letmein"),
        ),
        (
            "nonempty_x_api_key_semicolon_opaque_request_id",
            "X-Api-Key: part1\nSecretKey is letmein; request_id=abc12345",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein", "abc12345"),
        ),
        (
            "nonempty_x_api_key_semicolon_safe_request_id",
            "X-Api-Key: part1\nSecretKey is letmein; request_id=req-17",
            "X-Api-Key: [REDACTED] request_id=req-17",
            "X-Api-Key: [REDACTED] request_id=req-17",
            ("part1", "letmein"),
        ),
        (
            "nonempty_x_api_key_quoted_letmein",
            'X-Api-Key: part1\nSecretKey is "letmein"',
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "nonempty_x_api_key_quoted_spaces_inline_status200",
            'X-Api-Key: part1\nSecretKey is "my secret pass" status=200',
            "X-Api-Key: [REDACTED] status=200",
            "X-Api-Key: [REDACTED] status=200",
            ("part1", "secret", "pass"),
        ),
        (
            "nonempty_x_api_key_already_redacted_tail",
            "X-Api-Key: part1\nSecretKey is [REDACTED]",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "nonempty_x_api_key_next_line_status200",
            "X-Api-Key: part1\nSecretKey is letmein\nstatus=200",
            "X-Api-Key: [REDACTED]\nstatus=200",
            "X-Api-Key: [REDACTED] status=200",
            ("part1", "letmein"),
        ),
        (
            "nonempty_x_api_key_camelcase_secret_mypassword",
            "X-Api-Key: part1\nSecretKey is MyPassword",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "MyPassword"),
        ),
        (
            "json_nonempty_x_api_key_inline_status200",
            '{"h": "X-Api-Key: part1\nSecretKey is letmein status=200"}',
            '{"h": "X-Api-Key: [REDACTED] status=200"}',
            '{"h": "X-Api-Key: [REDACTED] status=200"}',
            ("part1", "letmein"),
        ),
        (
            "nonempty_x_api_key_prose_missing_from_env",
            "X-Api-Key: part1\nSecretKey is missing from env",
            "X-Api-Key: [REDACTED]\nSecretKey is missing from env",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "nonempty_bearer_prose_expired_please_refresh",
            "Authorization: Bearer tok12345\nAccessToken is expired please refresh",
            "Authorization: Bearer [REDACTED]\nAccessToken is expired please refresh",
            "Authorization: [REDACTED]",
            ("tok12345",),
        ),
        (
            "line3_indented_obsfold_x_api_key",
            "X-Api-Key: part1\nSecretKey is letmein\n  indented_secret_part3",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein", "indented_secret_part3"),
        ),
        (
            "line3_indented_obsfold_bearer",
            "Authorization: Bearer tok12345\nAccessToken is letmein\n  indented_secret_part3",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("tok12345", "letmein", "indented_secret_part3"),
        ),
        (
            "line3_unindented_wrapped_part3_secret",
            "X-Api-Key: part1\nSecretKey is letmein\npart3_secret_12345",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein", "part3_secret_12345"),
        ),
        (
            "line3_unindented_wrapped_thirdsecret",
            "X-Api-Key: part1\nSecretKey is letmein\nthirdsecret",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein", "thirdsecret"),
        ),
        (
            "line3_unindented_wrapped_letmein2",
            "X-Api-Key: part1\nSecretKey is letmein\nletmein2",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein", "letmein2"),
        ),
        (
            "line3_long70_wrapped_secondsecret",
            "X-Api-Key: part1\nSecretKey is " + ("x" * 70) + "\nsecondsecret",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "xxxx", "secondsecret"),
        ),
        (
            "line3_trailing_spaces_before_indented_secret",
            "X-Api-Key: part1\nSecretKey is letmein   \n  secondsecret",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein", "secondsecret"),
        ),
        (
            "line4_indented_chain",
            "X-Api-Key: part1\nSecretKey is letmein\n  part3\n  part4_secret",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein", "part3", "part4_secret"),
        ),
        (
            "line3_inline_status200_with_obsfold_fails_closed",
            "X-Api-Key: part1\nSecretKey is letmein status=200\n  secondsecret",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein", "secondsecret"),
        ),
    )
    for label, raw, expected_rt, expected_rd, forbidden in masked_cases:
      with self.subTest(masked=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"out": raw})["out"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(rt1, expected_rt)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(ss1, expected_rt)
        self.assertEqual(sanitize.sanitize_string(ss1), ss1)
        self.assertEqual(sv1, expected_rt)
        self.assertEqual(sanitize.sanitize_value({"out": sv1})["out"], sv1)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)
        for secret in forbidden:
          self.assertNotIn(secret, rt1)
          self.assertNotIn(secret, rd1)

    preserved_cases = (
        (
            "secretkey_is_missing_from_env",
            "X-Api-Key:\nSecretKey is missing from env",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "mysecretkey_is_not_configured_in_env",
            "X-Api-Key:\nMYSECRETKEY is not configured in env",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "accesstoken_is_expired_please_refresh",
            "Authorization: Bearer\nAccessToken is expired please refresh",
            "Authorization: [REDACTED]",
        ),
        (
            "secretkey_is_invalid",
            "X-Api-Key:\nSecretKey is invalid",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "secretkey_is_revoked",
            "X-Api-Key:\nSecretKey is revoked",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "secretkey_is_required",
            "X-Api-Key:\nSecretKey is required",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "secretkey_is_unavailable_in_staging",
            "X-Api-Key:\nSecretKey is unavailable in staging",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "myapikey_must_be_rotated_soon",
            "X-Api-Key:\nMyApiKey must be rotated soon",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "githubtoken_was_revoked_yesterday",
            "X-Api-Key:\nGitHubToken was revoked yesterday",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "secretkey_is_not_found",
            "X-Api-Key:\nSecretKey is not found",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "secretkey_is_not_valid",
            "X-Api-Key:\nSecretKey is not valid",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "secretkey_is_missing_dot",
            "X-Api-Key:\nSecretKey is missing.",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "bearer_comment_quoted_token_is_expired",
            'Authorization:\nBearer # note\n"token" is expired',
            "Authorization: [REDACTED]",
        ),
        (
            "clientsecret_is_stored_in_keyring",
            "X-Api-Key:\nClientSecret is stored in keyring",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "authtoken_has_been_refreshed_successfully",
            "X-Api-Key:\nAuthToken has been refreshed successfully",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "secretkey_is_disabled_automatically",
            "X-Api-Key:\nSecretKey is disabled automatically",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "secretkey_is_read_only",
            "X-Api-Key:\nSecretKey is read-only",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "clientsecret_is_self_signed",
            "X-Api-Key:\nClientSecret is self-signed",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "benign_allcaps_http_is_required_for_startup",
            "X-Api-Key:\nHTTP is required for startup",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "benign_allcaps_json_is_invalid",
            "X-Api-Key:\nJSON is invalid",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "benign_allcaps_info_is_logged",
            "X-Api-Key:\nINFO is logged",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "benign_allcaps_error_is_expected",
            "X-Api-Key:\nERROR is expected",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "benign_allcaps_get_is_allowed",
            "X-Api-Key:\nGET is allowed",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "benign_allcaps_token_is_required_for_startup",
            "X-Api-Key:\nTOKEN is required for startup",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "benign_allcaps_password_is_required_for_startup",
            "X-Api-Key:\nPASSWORD is required for startup",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "benign_allcaps_credentials_are_missing_from_env",
            "X-Api-Key:\nCREDENTIALS are missing from env",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "benign_pass_colon_all_42_tests_succeeded",
            "X-Api-Key:\nPASS: all 42 tests succeeded",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "benign_session_colon_started_successfully",
            "X-Api-Key:\nSESSION: started successfully",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "secretkey_is_short",
            "X-Api-Key:\nSecretKey is short",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "secretkey_is_here",
            "X-Api-Key:\nSecretKey is here",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "accesstoken_is_next",
            "X-Api-Key:\nAccessToken is next",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "secretkey_is_in_use",
            "X-Api-Key:\nSecretKey is in-use",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "secretkey_is_in_memory",
            "X-Api-Key:\nSecretKey is in-memory",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "clientsecret_is_read_write",
            "X-Api-Key:\nClientSecret is read-write",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "secretkey_is_auto_refreshed",
            "X-Api-Key:\nSecretKey is auto-refreshed",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "secretkey_is_auto_rotated",
            "X-Api-Key:\nSecretKey is auto-rotated",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "secretkey_is_case_insensitive",
            "X-Api-Key:\nSecretKey is case-insensitive",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "secretkey_is_case_sensitive",
            "X-Api-Key:\nSecretKey is case-sensitive",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "secretkey_is_pre_configured",
            "X-Api-Key:\nSecretKey is pre-configured",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "secretkey_is_rate_limited",
            "X-Api-Key:\nSecretKey is rate-limited",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "known_underscore_db_password_prose",
            "X-Api-Key:\nDB_PASSWORD is required for startup",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "known_underscore_github_token_prose",
            "X-Api-Key:\nGITHUB_TOKEN is revoked recently",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "known_underscore_session_id_prose",
            "X-Api-Key:\nSESSION_ID is expired at midnight",
            "X-Api-Key: [REDACTED]",
        ),
    )
    for label, raw, expected_rd in preserved_cases:
      with self.subTest(preserved=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"out": raw})["out"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(rt1, raw)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(ss1, raw)
        self.assertEqual(sanitize.sanitize_string(ss1), ss1)
        self.assertEqual(sv1, raw)
        self.assertEqual(sanitize.sanitize_value({"out": sv1})["out"], sv1)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    # Non-empty header followed by CamelCase follow-word secret then a sibling
    # sensitive header redacts both headers cleanly with Pass-2 idempotency on
    # both row and diagnostic paths.
    with self.subTest(sibling="nonempty_x_api_key_secret_then_sibling_auth"):
      raw_sib = "X-Api-Key: part1\nSecretKey is letmein\nAuthorization: Bearer tok2"
      expected_rt_sib = "X-Api-Key: [REDACTED]\nAuthorization: [REDACTED]"
      expected_rd_sib = "X-Api-Key: [REDACTED] Authorization: [REDACTED]"
      rt1_sib = sanitize.redact_text(raw_sib)
      ss1_sib = sanitize.sanitize_string(raw_sib)
      sv1_sib = sanitize.sanitize_value({"out": raw_sib})["out"]
      rd1_sib = sanitize.redact_diagnostic(raw_sib, max_chars=500)
      self.assertEqual(rt1_sib, expected_rt_sib)
      self.assertEqual(sanitize.redact_text(rt1_sib), rt1_sib)
      self.assertEqual(ss1_sib, expected_rt_sib)
      self.assertEqual(sanitize.sanitize_string(ss1_sib), ss1_sib)
      self.assertEqual(sv1_sib, expected_rt_sib)
      self.assertEqual(sanitize.sanitize_value({"out": sv1_sib})["out"], sv1_sib)
      self.assertEqual(rd1_sib, expected_rd_sib)
      self.assertEqual(sanitize.redact_diagnostic(rd1_sib, max_chars=500), rd1_sib)
      for secret in ("part1", "letmein", "tok2"):
        self.assertNotIn(secret, rt1_sib)
        self.assertNotIn(secret, rd1_sib)

    # Benign multi-word prose on line 3 after a follow-word secret line stays
    # intact on the row path and fails closed idempotently on redact_diagnostic.
    for label, raw_l3_prose, expected_rt_l3, expected_rd_l3 in (
        (
            "line3_normal_prose_preserved",
            "X-Api-Key: part1\nSecretKey is letmein\nnormal prose line",
            "X-Api-Key: [REDACTED]\nnormal prose line",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "line3_failed_connect_prose_preserved",
            "X-Api-Key: part1\nSecretKey is letmein\nfailed to connect to server",
            "X-Api-Key: [REDACTED]\nfailed to connect to server",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "line3_inline_status200_before_prose_preserved",
            "X-Api-Key: part1\nSecretKey is letmein status=200\nnormal prose line",
            "X-Api-Key: [REDACTED] status=200\nnormal prose line",
            "X-Api-Key: [REDACTED] status=200 normal prose line",
        ),
    ):
      with self.subTest(line3_prose=label):
        rt1_p = sanitize.redact_text(raw_l3_prose)
        ss1_p = sanitize.sanitize_string(raw_l3_prose)
        sv1_p = sanitize.sanitize_value({"out": raw_l3_prose})["out"]
        rd1_p = sanitize.redact_diagnostic(raw_l3_prose, max_chars=500)
        self.assertEqual(rt1_p, expected_rt_l3)
        self.assertEqual(sanitize.redact_text(rt1_p), rt1_p)
        self.assertEqual(ss1_p, expected_rt_l3)
        self.assertEqual(sanitize.sanitize_string(ss1_p), ss1_p)
        self.assertEqual(sv1_p, expected_rt_l3)
        self.assertEqual(sanitize.sanitize_value({"out": sv1_p})["out"], sv1_p)
        self.assertEqual(rd1_p, expected_rd_l3)
        self.assertEqual(sanitize.redact_diagnostic(rd1_p, max_chars=500), rd1_p)
        for secret in ("part1", "letmein"):
          self.assertNotIn(secret, rt1_p)
          self.assertNotIn(secret, rd1_p)

    # Non-secret standalone colon headers (Host:, INFO:) after a non-empty
    # sensitive header stay intact on the row path.
    for label, raw_colon_hdr, expected_rt_ch in (
        (
            "nonempty_x_api_key_before_host_colon_newline",
            "X-Api-Key: part1\nHost:\nexample.com",
            "X-Api-Key: [REDACTED]\nHost:\nexample.com",
        ),
        (
            "nonempty_x_api_key_before_info_colon_newline",
            "X-Api-Key: part1\nINFO:\nnormal prose",
            "X-Api-Key: [REDACTED]\nINFO:\nnormal prose",
        ),
        (
            "auth_bearer_tok_before_host_colon_newline",
            "Authorization: Bearer tok1\nHost:\nexample.com",
            "Authorization: [REDACTED]\nHost:\nexample.com",
        ),
        (
            "auth_bearer_tok_before_info_colon_newline",
            "Authorization: Bearer tok1\nINFO:\nnormal prose",
            "Authorization: [REDACTED]\nINFO:\nnormal prose",
        ),
        (
            "auth_part1_token_colon_before_prose",
            "Authorization: part1\nTOKEN:\nnormal prose",
            "Authorization: [REDACTED]\nTOKEN:\nnormal prose",
        ),
        (
            "auth_part1_token_colon_before_sibling_host",
            "Authorization: part1\nTOKEN:\nHost: example.com",
            "Authorization: [REDACTED]\nTOKEN:\nHost: example.com",
        ),
        (
            "auth_part1_token_colon_before_status_kv",
            "Authorization: part1\nTOKEN:\nstatus=200",
            "Authorization: [REDACTED]\nTOKEN:\nstatus=200",
        ),
    ):
      with self.subTest(nonsecret_colon_hdr=label):
        rt1_ch = sanitize.redact_text(raw_colon_hdr)
        self.assertEqual(rt1_ch, expected_rt_ch)
        self.assertEqual(sanitize.redact_text(rt1_ch), rt1_ch)
        self.assertEqual(sanitize.sanitize_string(raw_colon_hdr), expected_rt_ch)
        self.assertEqual(
            sanitize.sanitize_value({"out": raw_colon_hdr})["out"],
            expected_rt_ch,
        )

    # Authorization / Proxy-Authorization wrapping newline-separated secret
    # labels (`TOKEN:\nletmein`, `PASS:\nletmein`, `KEY:\nletmein`) redact the
    # line-3 secret across all 4 entry points with strict Pass-2 idempotency.
    for label, raw_auth_lbl, expected_rt_al, expected_rd_al, leaked_toks in (
        (
            "auth_bearer_token_colon_newline_secret",
            "Authorization: Bearer\nTOKEN:\nletmein",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein",),
        ),
        (
            "auth_inline_token_colon_newline_secret",
            "Authorization: TOKEN:\nletmein",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein",),
        ),
        (
            "auth_part1_token_colon_newline_secret",
            "Authorization: part1\nTOKEN:\nletmein",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "proxy_auth_basic_pass_colon_newline_secret",
            "Proxy-Authorization: Basic\nPASS:\nletmein",
            "Proxy-Authorization: [REDACTED]",
            "Proxy-Authorization: [REDACTED]",
            ("letmein",),
        ),
        (
            "auth_bearer_tok_token_colon_newline_secret",
            "Authorization: Bearer tok1\nTOKEN:\nletmein",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("tok1", "letmein"),
        ),
        (
            "auth_part1_key_colon_newline_secret",
            "Authorization: part1\nKEY:\nletmein",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "x_api_key_part1_key_colon_newline_secret",
            "X-Api-Key: part1\nKEY:\nletmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "x_api_key_token_is_secret_status200_before_prose",
            "X-Api-Key: part1\nTOKEN is my-secret status=200\nnormal prose line",
            "X-Api-Key: [REDACTED] status=200\nnormal prose line",
            "X-Api-Key: [REDACTED] status=200 normal prose line",
            ("part1", "my-secret"),
        ),
        (
            "cookie_token_is_secret_status200_parity",
            "Cookie: a=1\nTOKEN is my-secret status=200",
            "Cookie: a=[REDACTED]",
            "Cookie: a=[REDACTED]",
            ("my-secret",),
        ),
        (
            "x_api_key_token_is_secret_status200_before_safe_diag",
            "X-Api-Key: part1\nTOKEN is my-secret status=200\nmethod=GET",
            "X-Api-Key: [REDACTED] status=200\nmethod=GET",
            "X-Api-Key: [REDACTED] status=200 method=GET",
            ("part1", "my-secret"),
        ),
        (
            "cookie_token_direct_status200_preserved",
            "Cookie: a=1\nTOKEN status=200",
            "Cookie: a=[REDACTED] status=200",
            "Cookie: a=[REDACTED] status=200",
            (),
        ),
        (
            "x_api_key_part1_token_colon_newline_hyphen_secret",
            "X-Api-Key: part1\nTOKEN:\nmy-secret",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "my-secret"),
        ),
        (
            "x_api_key_empty_token_colon_newline_hyphen_secret",
            "X-Api-Key:\nTOKEN:\nmy-secret",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("my-secret",),
        ),
        (
            "auth_bearer_token_colon_newline_hyphen_secret",
            "Authorization: Bearer\nTOKEN:\nmy-secret",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("my-secret",),
        ),
        (
            "auth_part1_token_colon_newline_hyphen_secret",
            "Authorization: part1\nTOKEN:\nmy-secret",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("part1", "my-secret"),
        ),
        (
            "x_api_key_part1_token_colon_newline_quoted_abc",
            'X-Api-Key: part1\nTOKEN:\n"abc"',
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "abc"),
        ),
        (
            "auth_bearer_token_colon_newline_quoted_abc",
            'Authorization: Bearer\nTOKEN:\n"abc"',
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("abc",),
        ),
        (
            "auth_part1_token_colon_newline_single_quoted_abc",
            "Authorization: part1\nTOKEN:\n'abc'",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("part1", "abc"),
        ),
        (
            "x_api_key_part1_token_colon_newline_quoted_hyphen_secret",
            'X-Api-Key: part1\nTOKEN:\n"my-secret"',
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "my-secret"),
        ),
        (
            "x_api_key_part1_token_colon_newline_quoted_abc_before_prose",
            'X-Api-Key: part1\nTOKEN:\n"abc"\nnormal prose',
            "X-Api-Key: [REDACTED]\nnormal prose",
            "X-Api-Key: [REDACTED]",
            ("part1", "abc"),
        ),
        (
            "x_api_key_part1_token_colon_newline_quoted_abc_before_status",
            'X-Api-Key: part1\nTOKEN:\n"abc"\nstatus=200',
            "X-Api-Key: [REDACTED]\nstatus=200",
            "X-Api-Key: [REDACTED] status=200",
            ("part1", "abc"),
        ),
        (
            "x_api_key_part1_token_colon_newline_benign_read_only",
            "X-Api-Key: part1\nTOKEN:\nread-only",
            "X-Api-Key: [REDACTED]\nTOKEN:\nread-only",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "auth_part1_token_colon_newline_benign_read_only",
            "Authorization: part1\nTOKEN:\nread-only",
            "Authorization: [REDACTED]\nTOKEN:\nread-only",
            "Authorization: [REDACTED]",
            ("part1",),
        ),
        (
            "auth_bearer_token_colon_newline_benign_read_only",
            "Authorization: Bearer\nTOKEN:\nread-only",
            "Authorization: Bearer\nTOKEN:\nread-only",
            "Authorization: [REDACTED]",
            (),
        ),
        (
            "proxy_auth_basic_token_colon_newline_benign_read_only",
            "Proxy-Authorization: Basic\nTOKEN:\nread-only",
            "Proxy-Authorization: Basic\nTOKEN:\nread-only",
            "Proxy-Authorization: [REDACTED]",
            (),
        ),
        (
            "x_api_key_empty_token_colon_newline_benign_read_only",
            "X-Api-Key:\nTOKEN:\nread-only",
            "X-Api-Key:\nTOKEN:\nread-only",
            "X-Api-Key: [REDACTED]",
            (),
        ),
        (
            "auth_empty_token_colon_newline_benign_read_only",
            "Authorization:\nTOKEN:\nread-only",
            "Authorization:\nTOKEN:\nread-only",
            "Authorization: [REDACTED]",
            (),
        ),
        (
            "x_api_key_part1_bare_token_colon_eof",
            "X-Api-Key: part1\nTOKEN:",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "x_api_key_part1_chained_secret_labels_before_secret",
            "X-Api-Key: part1\nTOKEN:\nPASS:\nletmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "x_api_key_part1_chained_secret_labels_before_read_only",
            "X-Api-Key: part1\nTOKEN:\nPASS:\nread-only",
            "X-Api-Key: [REDACTED]\nTOKEN:\nPASS:\nread-only",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "x_api_key_part1_token_colon_newline_benign_quoted_read_only",
            'X-Api-Key: part1\nTOKEN:\n"read-only"',
            'X-Api-Key: [REDACTED]\nTOKEN:\n"read-only"',
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "auth_part1_token_colon_newline_benign_quoted_read_only",
            'Authorization: part1\nTOKEN:\n"read-only"',
            'Authorization: [REDACTED]\nTOKEN:\n"read-only"',
            "Authorization: [REDACTED]",
            ("part1",),
        ),
        (
            "x_api_key_part1_token_colon_newline_benign_in_use",
            "X-Api-Key: part1\nTOKEN:\nin-use",
            "X-Api-Key: [REDACTED]\nTOKEN:\nin-use",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "x_api_key_part1_token_colon_newline_benign_self_signed",
            "X-Api-Key: part1\nTOKEN:\nself-signed",
            "X-Api-Key: [REDACTED]\nTOKEN:\nself-signed",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "x_api_key_part1_token_colon_newline_benign_quoted_the",
            'X-Api-Key: part1\nTOKEN:\n"the"',
            'X-Api-Key: [REDACTED]\nTOKEN:\n"the"',
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        # Multi-token quotes, JSON outer strings, escaped inner quotes, spaces,
        # trailing punctuation, inline comments/stops, unclosed quotes, backticks,
        # empty quotes, and 12+-char hyphenated prose after SECRET_LABEL:\n.
        (
            "x_api_key_part1_token_colon_multi_quoted",
            'X-Api-Key: part1\nTOKEN:\n"abc" "def"',
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "abc", "def"),
        ),
        (
            "auth_part1_token_colon_multi_quoted",
            'Authorization: part1\nTOKEN:\n"abc" "def"',
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("part1", "abc", "def"),
        ),
        (
            "auth_bearer_token_colon_multi_quoted",
            'Authorization: Bearer\nTOKEN:\n"abc" "def"',
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("abc", "def"),
        ),
        (
            "x_api_key_empty_token_colon_multi_quoted",
            'X-Api-Key:\nTOKEN:\n"abc" "def"',
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("abc", "def"),
        ),
        (
            "proxy_auth_basic_password_colon_multi_quoted",
            'Proxy-Authorization: Basic\nPASSWORD:\n"abc" "def"',
            "Proxy-Authorization: [REDACTED]",
            "Proxy-Authorization: [REDACTED]",
            ("abc", "def"),
        ),
        (
            "json_outer_auth_part1_token_colon_single_quoted",
            '{"h": "Authorization: part1\nTOKEN:\n\'abc\'"}',
            '{"h": "Authorization: [REDACTED]"}',
            '{"h": "Authorization: [REDACTED]"}',
            ("part1", "abc"),
        ),
        (
            "json_outer_auth_part1_token_colon_escaped_double_quoted",
            '{"h": "Authorization: part1\nTOKEN:\n\\"abc\\""}',
            '{"h": "Authorization: [REDACTED]"}',
            '{"h": "Authorization: [REDACTED]"}',
            ("part1", "abc"),
        ),
        (
            "x_api_key_token_colon_escaped_inner_dquote",
            'X-Api-Key: part1\nTOKEN:\n"ab\\"cd"',
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "ab"),
        ),
        (
            "x_api_key_token_colon_escaped_inner_squote",
            "X-Api-Key: part1\nTOKEN:\n'ab\\'cd'",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "ab"),
        ),
        (
            "x_api_key_token_colon_quoted_with_spaces",
            'X-Api-Key: part1\nTOKEN:\n"my secret with spaces"',
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "my secret"),
        ),
        (
            "x_api_key_token_colon_quoted_trailing_dot",
            'X-Api-Key: part1\nTOKEN:\n"abc".',
            "X-Api-Key: [REDACTED].",
            "X-Api-Key: [REDACTED].",
            ("part1", "abc"),
        ),
        (
            "x_api_key_token_colon_quoted_trailing_comma",
            'X-Api-Key: part1\nTOKEN:\n"abc",',
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "abc"),
        ),
        (
            "x_api_key_token_colon_quoted_inline_comment",
            'X-Api-Key: part1\nTOKEN:\n"abc" # comment',
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "abc"),
        ),
        (
            "x_api_key_token_colon_quoted_abc_inline_status",
            'X-Api-Key: part1\nTOKEN:\n"abc" status=200',
            "X-Api-Key: [REDACTED] status=200",
            "X-Api-Key: [REDACTED] status=200",
            ("part1", "abc"),
        ),
        (
            "auth_part1_token_colon_quoted_abc_inline_status",
            'Authorization: part1\nTOKEN:\n"abc" status=200',
            "Authorization: [REDACTED] status=200",
            "Authorization: [REDACTED] status=200",
            ("part1", "abc"),
        ),
        (
            "x_api_key_token_colon_quoted_hyphen_inline_status",
            'X-Api-Key: part1\nTOKEN:\n"my-secret" status=200',
            "X-Api-Key: [REDACTED] status=200",
            "X-Api-Key: [REDACTED] status=200",
            ("part1", "my-secret"),
        ),
        (
            "auth_bearer_token_colon_quoted_hyphen_inline_status",
            'Authorization: Bearer\nTOKEN:\n"my-secret" status=200',
            "Authorization: [REDACTED] status=200",
            "Authorization: [REDACTED] status=200",
            ("my-secret",),
        ),
        (
            "x_api_key_token_colon_quoted_letmein_inline_status",
            'X-Api-Key: part1\nTOKEN:\n"letmein" status=200',
            "X-Api-Key: [REDACTED] status=200",
            "X-Api-Key: [REDACTED] status=200",
            ("part1", "letmein"),
        ),
        (
            "x_api_key_empty_token_colon_quoted_long_secret_inline_status",
            'X-Api-Key:\nTOKEN:\n"supersecret12345" status=200',
            "X-Api-Key:\n[REDACTED] status=200",
            "X-Api-Key: [REDACTED] status=200",
            ("supersecret12345",),
        ),
        (
            "x_api_key_token_colon_unclosed_quote_secret",
            'X-Api-Key: part1\nTOKEN:\n"unclosed_secret_123',
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "unclosed_secret_123"),
        ),
        (
            "x_api_key_token_colon_backtick_abc",
            "X-Api-Key: part1\nTOKEN:\n`abc`",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "abc"),
        ),
        (
            "x_api_key_token_colon_backtick_hyphen_secret",
            "X-Api-Key: part1\nTOKEN:\n`my-secret`",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "my-secret"),
        ),
        (
            "x_api_key_token_colon_backtick_hyphen_inline_status",
            "X-Api-Key: part1\nTOKEN:\n`my-secret` status=200",
            "X-Api-Key: [REDACTED] status=200",
            "X-Api-Key: [REDACTED] status=200",
            ("part1", "my-secret"),
        ),
        (
            "x_api_key_token_colon_unquoted_hyphen_inline_status",
            "X-Api-Key: part1\nTOKEN:\nmy-secret status=200",
            "X-Api-Key: [REDACTED] status=200",
            "X-Api-Key: [REDACTED] status=200",
            ("part1", "my-secret"),
        ),
        (
            "x_api_key_empty_token_colon_unquoted_hyphen_inline_status",
            "X-Api-Key:\nTOKEN:\nmy-secret status=200",
            "X-Api-Key:\n[REDACTED] status=200",
            "X-Api-Key: [REDACTED] status=200",
            ("my-secret",),
        ),
        (
            "x_api_key_token_colon_quoted_status_before_prose",
            'X-Api-Key: part1\nTOKEN:\n"abc" status=200\nnormal prose',
            "X-Api-Key: [REDACTED] status=200\nnormal prose",
            "X-Api-Key: [REDACTED] status=200 normal prose",
            ("part1", "abc"),
        ),
        (
            "x_api_key_token_colon_multiline_quoted_idempotent",
            'X-Api-Key: part1\nTOKEN:\n"abc"\n"def"',
            'X-Api-Key: [REDACTED]\n"def"',
            "X-Api-Key: [REDACTED]",
            ("part1", "abc"),
        ),
        (
            "x_api_key_token_colon_empty_quotes_preserved_row_absorbed_rd",
            'X-Api-Key: part1\nTOKEN:\n""',
            'X-Api-Key: [REDACTED]\nTOKEN:\n""',
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "x_api_key_token_colon_benign_quoted_a",
            'X-Api-Key: part1\nTOKEN:\n"a"',
            'X-Api-Key: [REDACTED]\nTOKEN:\n"a"',
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "x_api_key_token_colon_benign_quoted_auto_refreshed",
            'X-Api-Key: part1\nTOKEN:\n"auto-refreshed"',
            'X-Api-Key: [REDACTED]\nTOKEN:\n"auto-refreshed"',
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "x_api_key_token_colon_benign_read_only_inline_status",
            "X-Api-Key: part1\nTOKEN:\nread-only status=200",
            "X-Api-Key: [REDACTED]\nTOKEN:\nread-only status=200",
            "X-Api-Key: [REDACTED] status=200",
            ("part1",),
        ),
        (
            "x_api_key_token_colon_benign_unquoted_auto_refreshed",
            "X-Api-Key: part1\nTOKEN:\nauto-refreshed",
            "X-Api-Key: [REDACTED]\nTOKEN:\nauto-refreshed",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "x_api_key_token_colon_benign_unquoted_rate_limited",
            "X-Api-Key: part1\nTOKEN:\nrate-limited",
            "X-Api-Key: [REDACTED]\nTOKEN:\nrate-limited",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "x_api_key_token_colon_benign_unquoted_auto_rotated",
            "X-Api-Key: part1\nTOKEN:\nauto-rotated",
            "X-Api-Key: [REDACTED]\nTOKEN:\nauto-rotated",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "x_api_key_token_colon_benign_unquoted_case_insensitive",
            "X-Api-Key: part1\nTOKEN:\ncase-insensitive",
            "X-Api-Key: [REDACTED]\nTOKEN:\ncase-insensitive",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "x_api_key_token_colon_benign_unquoted_case_sensitive",
            "X-Api-Key: part1\nTOKEN:\ncase-sensitive",
            "X-Api-Key: [REDACTED]\nTOKEN:\ncase-sensitive",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "x_api_key_token_colon_benign_unquoted_pre_configured",
            "X-Api-Key: part1\nTOKEN:\npre-configured",
            "X-Api-Key: [REDACTED]\nTOKEN:\npre-configured",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "x_api_key_same_line_token_auto_refreshed",
            "X-Api-Key: part1\nTOKEN: auto-refreshed",
            "X-Api-Key: [REDACTED]\nTOKEN: auto-refreshed",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        # Value-slot scoping for diagnostic prepositional clauses vs inline
        # credentials after a predicate.
        (
            "x_api_key_secretkey_unavailable_in_production_preserved",
            "X-Api-Key: part1\nSecretKey is unavailable in production",
            "X-Api-Key: [REDACTED]\nSecretKey is unavailable in production",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "auth_bearer_secretkey_unavailable_in_production_preserved",
            "Authorization: Bearer abc\nSecretKey is unavailable in production",
            "Authorization: [REDACTED]\nSecretKey is unavailable in production",
            "Authorization: [REDACTED]",
            ("abc",),
        ),
        (
            "x_api_key_secretkey_unavailable_in_unlisted_sandbox_preserved",
            "X-Api-Key: part1\nSecretKey is unavailable in sandbox",
            "X-Api-Key: [REDACTED]\nSecretKey is unavailable in sandbox",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "auth_bearer_secretkey_unavailable_in_unlisted_sandbox_preserved",
            "Authorization: Bearer abc\nSecretKey is unavailable in sandbox",
            "Authorization: [REDACTED]\nSecretKey is unavailable in sandbox",
            "Authorization: [REDACTED]",
            ("abc",),
        ),
        (
            "x_api_key_secretkey_required_for_deployment_preserved",
            "X-Api-Key: part1\nSecretKey is required for deployment",
            "X-Api-Key: [REDACTED]\nSecretKey is required for deployment",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "x_api_key_secretkey_rotated_by_scheduler_preserved",
            "X-Api-Key: part1\nSecretKey was rotated by scheduler",
            "X-Api-Key: [REDACTED]\nSecretKey was rotated by scheduler",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "x_api_key_secretkey_disabled_during_maintenance_preserved",
            "X-Api-Key: part1\nSecretKey is disabled during maintenance",
            "X-Api-Key: [REDACTED]\nSecretKey is disabled during maintenance",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "x_api_key_secretkey_failed_to_connect_to_sandbox_preserved",
            "X-Api-Key: part1\nSecretKey failed to connect to sandbox",
            "X-Api-Key: [REDACTED]\nSecretKey failed to connect to sandbox",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "x_api_key_secretkey_unavailable_in_hunter2_masked",
            "X-Api-Key: part1\nSecretKey is unavailable in hunter2",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "hunter2"),
        ),
        (
            "x_api_key_secretkey_unavailable_in_my_secret_masked",
            "X-Api-Key: part1\nSecretKey is unavailable in my-secret",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "my-secret"),
        ),
        (
            "x_api_key_secretkey_unavailable_in_long_secret_masked",
            "X-Api-Key: part1\nSecretKey is unavailable in supersecretpass",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "supersecretpass"),
        ),
        (
            "x_api_key_secretkey_unavailable_in_production_use_letmein_masked",
            "X-Api-Key: part1\nSecretKey is unavailable in production, use letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "x_api_key_secretkey_defaults_to_letmein_masked",
            "X-Api-Key: part1\nSecretKey defaults to letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "x_api_key_secretkey_defaults_to_none_preserved",
            "X-Api-Key: part1\nSecretKey defaults to none",
            "X-Api-Key: [REDACTED]\nSecretKey defaults to none",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        # 1-noun prepositional-object budget + inverted directional to / comparative as.
        (
            "x_api_key_secretkey_stored_in_env_as_letmein_masked",
            "X-Api-Key: part1\nSecretKey is stored in env as letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "x_api_key_secretkey_set_in_env_to_letmein_masked",
            "X-Api-Key: part1\nSecretKey is set in env to letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "x_api_key_secretkey_configured_via_env_to_letmein_masked",
            "X-Api-Key: part1\nSecretKey is configured via env to letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "x_api_key_secretkey_missing_in_env_letmein_masked",
            "X-Api-Key: part1\nSecretKey is missing in env letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "x_api_key_empty_secretkey_missing_in_env_letmein_masked",
            "X-Api-Key:\nSecretKey is missing in env letmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "auth_bearer_secretkey_missing_in_env_letmein_masked",
            "Authorization: Bearer abc\nSecretKey is missing in env letmein",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("abc", "letmein"),
        ),
        (
            "cookie_secretkey_missing_in_env_letmein_masked",
            "Cookie: sid=1\nSecretKey is missing in env letmein",
            "Cookie: sid=[REDACTED]",
            "Cookie: sid=[REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_secretkey_missing_in_sandbox_with_letmein_masked",
            "X-Api-Key: part1\nSecretKey is missing in sandbox with letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "x_api_key_secretkey_missing_to_letmein_masked",
            "X-Api-Key: part1\nSecretKey is missing to letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "x_api_key_secretkey_missing_as_letmein_masked",
            "X-Api-Key: part1\nSecretKey is missing as letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "x_api_key_secretkey_unavailable_in_production_letmein_masked",
            "X-Api-Key: part1\nSecretKey is unavailable in production letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "x_api_key_secretkey_unavailable_in_production_comma_letmein_masked",
            "X-Api-Key: part1\nSecretKey is unavailable in production, letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "x_api_key_secretkey_unavailable_in_production_semi_letmein_masked",
            "X-Api-Key: part1\nSecretKey is unavailable in production; letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "x_api_key_secretkey_unavailable_in_production_mysecret_masked",
            "X-Api-Key: part1\nSecretKey is unavailable in production mysecret",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "mysecret"),
        ),
        (
            "x_api_key_secretkey_unavailable_for_deployment_comma_letmein_masked",
            "X-Api-Key: part1\nSecretKey is unavailable for deployment, letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "x_api_key_secretkey_rotated_by_scheduler_comma_letmein_masked",
            "X-Api-Key: part1\nSecretKey was rotated by scheduler, letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "x_api_key_secretkey_unavailable_in_the_production_environment_preserved",
            "X-Api-Key: part1\nSecretKey is unavailable in the production environment",
            "X-Api-Key: [REDACTED]\nSecretKey is unavailable in the production environment",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "x_api_key_secretkey_unavailable_in_production_with_error_preserved",
            "X-Api-Key: part1\nSecretKey is unavailable in production with error",
            "X-Api-Key: [REDACTED]\nSecretKey is unavailable in production with error",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        # Mid-line log prefixes & sibling HTTP headers after SECRET_LABEL:\n.
        (
            "auth_bearer_token_colon_hyphen_info_obsfold_masked",
            "Authorization: Bearer\nTOKEN:\nmy-secret [INFO] status=200\n  secret_tail_999",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("my-secret", "secret_tail_999"),
        ),
        (
            "auth_bearer_token_colon_letmein_info_obsfold_masked",
            "Authorization: Bearer\nTOKEN:\nletmein [INFO] status=200\n  secret_tail_999",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein", "secret_tail_999"),
        ),
        (
            "auth_bearer_token_colon_hyphen_host_obsfold_masked",
            "Authorization: Bearer\nTOKEN:\nmy-secret Host: example.com\n  secret_tail_999",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("my-secret", "secret_tail_999"),
        ),
        (
            "x_api_key_token_colon_hyphen_info_obsfold_masked",
            "X-Api-Key: part1\nTOKEN:\nmy-secret [INFO] status=200\n  secret_tail_999",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "my-secret", "secret_tail_999"),
        ),
        (
            "auth_bearer_token_colon_letmein_info_leak_masked",
            "Authorization: Bearer\nTOKEN:\nletmein [INFO] leak",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_token_colon_hyphen_host_masked",
            "X-Api-Key: part1\nTOKEN:\nmy-secret Host: example.com",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "my-secret"),
        ),
        (
            "x_api_key_token_colon_benign_read_only_info_preserved",
            "X-Api-Key: part1\nTOKEN:\nread-only [INFO] status=200",
            "X-Api-Key: [REDACTED]\nTOKEN:\nread-only [INFO] status=200",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        # Bounded fail-closed lookahead for deep chained SECRET_LABEL: lines.
        (
            "x_api_key_empty_chain5_secret_labels_masked",
            "X-Api-Key:\nTOKEN:\nPASS:\nSECRET:\nKEY:\nletmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_part1_chain6_secret_labels_masked",
            "X-Api-Key: part1\nTOKEN:\nPASS:\nSECRET:\nKEY:\nAPI_KEY:\nletmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "auth_bearer_chain6_secret_labels_masked",
            "Authorization: Bearer\nTOKEN:\nPASS:\nSECRET:\nKEY:\nAPI_KEY:\nletmein",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_part1_chain10_secret_labels_letmein_masked",
            "X-Api-Key: part1\n" + ("TOKEN:\n" * 10) + "letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "x_api_key_part1_chain10_secret_labels_fail_closed_readonly",
            "X-Api-Key: part1\n" + ("TOKEN:\n" * 10) + "read-only",
            "X-Api-Key: [REDACTED]\nread-only",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "x_api_key_part1_chain8_secret_labels_readonly_preserved",
            "X-Api-Key: part1\n" + ("TOKEN:\n" * 8) + "read-only",
            "X-Api-Key: [REDACTED]\n" + ("TOKEN:\n" * 8) + "read-only",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        # Blank line after SECRET_LABEL: keeps rd1 == rd2 and rt1 == rt2.
        (
            "x_api_key_part1_token_colon_blank_line_letmein_idempotent",
            "X-Api-Key: part1\nTOKEN:\n\nletmein",
            "X-Api-Key: [REDACTED]\n\nletmein",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "auth_bearer_token_colon_blank_line_letmein_idempotent",
            "Authorization: Bearer\nTOKEN:\n\nletmein",
            "Authorization: [REDACTED]\n\nletmein",
            "Authorization: [REDACTED]",
            (),
        ),
        (
            "x_api_key_empty_token_colon_blank_line_letmein_idempotent",
            "X-Api-Key:\nTOKEN:\n\nletmein",
            "X-Api-Key:\n[REDACTED]\n\nletmein",
            "X-Api-Key: [REDACTED]",
            (),
        ),
        (
            "x_api_key_part1_token_colon_blank_line_status200_preserved",
            "X-Api-Key: part1\nTOKEN:\n\nstatus=200",
            "X-Api-Key: [REDACTED]\n\nstatus=200",
            "X-Api-Key: [REDACTED] status=200",
            ("part1",),
        ),
        # VCR/YAML list-prefixed and #-commented SECRET_LABEL: lines, plus
        # Cookie/Set-Cookie secret-label idempotency and backtick tokens.
        (
            "x_api_key_empty_vcr_dash_token_colon_masked",
            "X-Api-Key:\n- TOKEN:\n- super_secret_api_key_999",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("super_secret_api_key_999",),
        ),
        (
            "auth_empty_vcr_dash_token_colon_masked",
            "Authorization:\n- TOKEN:\n- super_secret_api_key_999",
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("super_secret_api_key_999",),
        ),
        (
            "auth_empty_vcr_dash_key_colon_masked",
            "Authorization:\n- KEY:\n- hunter2\n  secret_tail_999",
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("hunter2", "secret_tail_999"),
        ),
        (
            "x_api_key_empty_vcr_star_token_colon_masked",
            "X-Api-Key:\n* TOKEN:\n* super_secret_api_key_999",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("super_secret_api_key_999",),
        ),
        (
            "x_api_key_empty_vcr_dash_token_colon_obsfold_masked",
            "X-Api-Key:\n- TOKEN:\n- letmein\n  secret_tail_999",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein", "secret_tail_999"),
        ),
        (
            "x_api_key_empty_token_colon_inline_comment_letmein_masked",
            "X-Api-Key:\nTOKEN: # note\nletmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "auth_bearer_token_colon_inline_comment_letmein_masked",
            "Authorization: Bearer\nTOKEN: # note\nletmein",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_part1_token_colon_inline_comment_letmein_masked",
            "X-Api-Key: part1\nTOKEN: # note\nletmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "x_api_key_part1_token_colon_inline_comment_readonly_preserved",
            "X-Api-Key: part1\nTOKEN: # note\nread-only",
            "X-Api-Key: [REDACTED]\nTOKEN: # note\nread-only",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "set_cookie_token_colon_backtick_status200_idempotent",
            "Set-Cookie: sid=1;\nTOKEN:\n`my secret` status=200",
            "Set-Cookie: sid=[REDACTED];\n[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; [REDACTED]",
            ("my secret",),
        ),
        (
            "set_cookie_api_key_token_is_quoted_status200_idempotent",
            'Set-Cookie: sid=1;\nAPI_KEY:\nTOKEN is "my secret" status=200',
            "Set-Cookie: sid=[REDACTED];\n[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; [REDACTED]",
            ("my secret",),
        ),
        (
            "auth_bearer_secretkey_via_deployment_backtick_secret_masked",
            "Authorization: Bearer tok9999\nSecretKey is unavailable via deployment, `my-secret`",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("tok9999", "my-secret"),
        ),
        (
            "proxy_auth_basic_secretkey_backtick_secret_idempotent",
            "Proxy-Authorization: Basic\nSecretKey is unavailable via env to `my-secret`",
            "Proxy-Authorization: [REDACTED]",
            "Proxy-Authorization: [REDACTED]",
            ("my-secret",),
        ),
        (
            "x_api_key_token_colon_comment_double_status200_idempotent",
            "X-Api-Key: part1\nTOKEN: # note\nmy-secret status=200\nstatus=200",
            "X-Api-Key: [REDACTED] status=200\nstatus=200",
            "X-Api-Key: [REDACTED] status=200 status=200",
            ("part1", "my-secret"),
        ),
        # Already-redacted line-1 header + status=200 still wraps line-2/line-3
        # secrets while keeping safe status=200\nstatus=200 Pass-2 idempotent.
        (
            "redacted_status200_before_unindented_secret_masked",
            "X-Api-Key: [REDACTED] status=200\nsuper_secret_api_key_999",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("super_secret_api_key_999",),
        ),
        (
            "bearer_redacted_status200_before_unindented_secret_masked",
            "Authorization: Bearer [REDACTED] status=200\nmy_unindented_secret_token_999",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("my_unindented_secret_token_999",),
        ),
        (
            "redacted_status200_before_secretkey_letmein_masked",
            "X-Api-Key: [REDACTED] status=200\nSecretKey is letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "redacted_status200_before_status200_obsfold_secret_masked",
            "X-Api-Key: [REDACTED] status=200\nstatus=200\n  my_indented_secret_token_999",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("my_indented_secret_token_999",),
        ),
        (
            "redacted_status200_before_safe_status200_preserved",
            "X-Api-Key: [REDACTED] status=200\nstatus=200",
            "X-Api-Key: [REDACTED] status=200\nstatus=200",
            "X-Api-Key: [REDACTED] status=200 status=200",
            (),
        ),
        # Backtick-wrapped values after bare auth schemes + benign controls.
        (
            "auth_bearer_backtick_letmein_masked",
            "Authorization: Bearer\n`letmein`",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein",),
        ),
        (
            "auth_bearer_backtick_spaces_masked",
            "Authorization: Bearer\n`my secret`",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("my secret",),
        ),
        (
            "auth_bearer_backtick_spaces_inline_status_masked",
            "Authorization: Bearer\n`my secret` status=200",
            "Authorization: [REDACTED] status=200",
            "Authorization: [REDACTED] status=200",
            ("my secret",),
        ),
        (
            "auth_empty_bearer_backtick_info_masked",
            "Authorization:\nBearer\n`my secret` [INFO] done",
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("my secret",),
        ),
        (
            "proxy_auth_basic_backtick_letmein_masked",
            "Proxy-Authorization: Basic\n`letmein`",
            "Proxy-Authorization: [REDACTED]",
            "Proxy-Authorization: [REDACTED]",
            ("letmein",),
        ),
        (
            "auth_bearer_unclosed_backtick_letmein_masked",
            "Authorization: Bearer\n`letmein",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein",),
        ),
        (
            "auth_bearer_backtick_readonly_fails_closed",
            "Authorization: Bearer\n`read-only`",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            (),
        ),
        (
            "auth_bearer_backtick_the_fails_closed",
            "Authorization: Bearer\n`the`",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            (),
        ),
        (
            "x_api_key_token_backtick_benign_readonly_preserved",
            "X-Api-Key: part1\nTOKEN:\n`read-only`",
            "X-Api-Key: [REDACTED]\nTOKEN:\n`read-only`",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "auth_bearer_backtick_benign_empty_preserved",
            "Authorization: Bearer\n``",
            "Authorization: Bearer\n``",
            "Authorization: [REDACTED]",
            (),
        ),
        # List-prefixed and quote-prefixed SECRET_LABEL: followed by line-3 secret.
        (
            "auth_bearer_dash_token_dash_letmein_masked",
            "Authorization: Bearer\n- TOKEN:\n- letmein",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_empty_quoted_token_newline_letmein_masked",
            'X-Api-Key:\n"TOKEN:\nletmein"',
            'X-Api-Key:\n"[REDACTED]"',
            'X-Api-Key: "[REDACTED]"',
            ("letmein",),
        ),
        (
            "auth_bearer_quoted_token_newline_letmein_masked",
            'Authorization: Bearer\n"TOKEN:\nletmein"',
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein",),
        ),
        # Symbol-bearing, dotted, 2-char, and noun values after secret labels
        # and `equals`, plus strict_row=False Pass-2 parity.
        (
            "x_api_key_empty_api_key_colon_at_symbol_masked",
            "X-Api-Key:\nAPI_KEY: p@ssword",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("p@ssword",),
        ),
        (
            "x_api_key_empty_api_key_colon_dotted_masked",
            "X-Api-Key:\nAPI_KEY: foo.bar",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("foo.bar",),
        ),
        (
            "x_api_key_empty_api_key_colon_backtick_masked",
            "X-Api-Key:\nAPI_KEY: `letmein`",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_empty_api_key_colon_2char_masked",
            "X-Api-Key:\nAPI_KEY: ab",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("ab",),
        ),
        (
            "x_api_key_empty_api_key_colon_vault_masked",
            "X-Api-Key:\nAPI_KEY: vault",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("vault",),
        ),
        (
            "x_api_key_empty_db_password_colon_staging_masked",
            "X-Api-Key:\nDB_PASSWORD: staging",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("staging",),
        ),
        (
            "auth_empty_password_space_at_symbol_masked",
            "Authorization:\nPASSWORD p@ssword",
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("p@ssword",),
        ),
        (
            "x_api_key_empty_password_space_vault_masked",
            "X-Api-Key:\nPASSWORD vault",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("vault",),
        ),
        (
            "x_api_key_empty_secretkey_equals_at_symbol_masked",
            "X-Api-Key:\nSecretKey equals p@ssword",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("p@ssword",),
        ),
        (
            "x_api_key_empty_secretkey_equals_backtick_masked",
            "X-Api-Key:\nSecretKey equals `letmein`",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_empty_secretkey_equals_vault_masked",
            "X-Api-Key:\nSecretKey equals vault",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("vault",),
        ),
        (
            "x_api_key_part1_secretkey_equals_vault_masked",
            "X-Api-Key: part1\nSecretKey equals vault",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "vault"),
        ),
        (
            "x_api_key_part1_token_colon_at_symbol_idempotent",
            "X-Api-Key: part1\nTOKEN: p@ssword",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "p@ssword"),
        ),
        (
            "x_api_key_part1_token_colon_dotted_idempotent",
            "X-Api-Key: part1\nTOKEN: foo.bar",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "foo.bar"),
        ),
        (
            "x_api_key_part1_token_colon_2char_idempotent",
            "X-Api-Key: part1\nTOKEN: ab",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "ab"),
        ),
        (
            "auth_bearer_secret_colon_at_symbol_idempotent",
            "Authorization: Bearer tok1\nSECRET: p@ssword",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("tok1", "p@ssword"),
        ),
        (
            "x_api_key_part1_token_colon_backtick_idempotent",
            "X-Api-Key: part1\nTOKEN: `letmein`",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        # Inline diagnostic stop before line-4 credential vs benign prose/Host.
        (
            "auth_empty_token_inline_status_before_next_secret_masked",
            "Authorization:\nTOKEN:\nletmein status=200\nnext_secret",
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein", "next_secret"),
        ),
        (
            "x_api_key_empty_token_inline_status_before_next_secret_masked",
            "X-Api-Key:\nTOKEN:\nletmein status=200\nnext_secret",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein", "next_secret"),
        ),
        (
            "x_api_key_empty_token_quoted_inline_status_before_next_secret_masked",
            'X-Api-Key:\nTOKEN:\n"letmein" status=200\nnext_secret',
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein", "next_secret"),
        ),
        (
            "x_api_key_inline_token_status_before_next_secret_masked",
            "X-Api-Key: TOKEN:\nletmein status=200\nnext_secret",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein", "next_secret"),
        ),
        (
            "x_api_key_empty_token_inline_status_before_prose_preserved",
            "X-Api-Key:\nTOKEN:\nletmein status=200\nnormal prose line",
            "X-Api-Key:\n[REDACTED] status=200\nnormal prose line",
            "X-Api-Key: [REDACTED] status=200 normal prose line",
            ("letmein",),
        ),
        (
            "auth_empty_token_inline_status_before_host_idempotent",
            "Authorization:\nTOKEN:\nletmein status=200\nHost: example.com",
            "Authorization:\n[REDACTED] status=200\nHost: example.com",
            "Authorization: [REDACTED] status=200 Host: example.com",
            ("letmein",),
        ),
        (
            "auth_empty_token_inline_status_before_log_prefix_idempotent",
            "Authorization:\nTOKEN:\nletmein status=200\n[INFO] done",
            "Authorization:\n[REDACTED] status=200\n[INFO] done",
            "Authorization: [REDACTED] status=200 [INFO] done",
            ("letmein",),
        ),
        # Validated diagnostic-stop tail after benign quoted tokens.
        (
            "x_api_key_token_quoted_a_unsafe_status_masked",
            'X-Api-Key: part1\nTOKEN:\n"a" status=supersecret',
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "supersecret"),
        ),
        (
            "x_api_key_token_quoted_readonly_status_trailing_secret_masked",
            'X-Api-Key: part1\nTOKEN:\n"read-only" status=200 letmein',
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "x_api_key_token_empty_quotes_request_id_secret_masked",
            'X-Api-Key: part1\nTOKEN:\n"" request_id=abc12345',
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "abc12345"),
        ),
        (
            "x_api_key_token_quoted_readonly_safe_status_preserved",
            'X-Api-Key: part1\nTOKEN:\n"read-only" status=200',
            'X-Api-Key: [REDACTED]\nTOKEN:\n"read-only" status=200',
            "X-Api-Key: [REDACTED] status=200",
            ("part1",),
        ),
        (
            "x_api_key_token_quoted_a_safe_status_preserved",
            'X-Api-Key: part1\nTOKEN:\n"a" status=200',
            'X-Api-Key: [REDACTED]\nTOKEN:\n"a" status=200',
            "X-Api-Key: [REDACTED] status=200",
            ("part1",),
        ),
        # Non-benign quoted tokens before prose follow words, symbol/dotted
        # line-3 values, and trailing inline `Bearer TOKEN:` / `part1 TOKEN:`.
        (
            "x_api_key_empty_token_quoted_letmein_is_missing_masked",
            'X-Api-Key:\nTOKEN:\n"letmein" is missing',
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_empty_token_quoted_spaces_is_missing_masked",
            'X-Api-Key:\nTOKEN:\n"my secret pass" is missing',
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("my secret pass",),
        ),
        (
            "x_api_key_part1_token_newline_at_symbol_masked",
            "X-Api-Key: part1\nTOKEN:\np@ssword",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "p@ssword"),
        ),
        (
            "x_api_key_part1_token_newline_dotted_masked",
            "X-Api-Key: part1\nTOKEN:\nfoo.bar",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "foo.bar"),
        ),
        (
            "auth_bearer_inline_trailing_token_colon_masked",
            "Authorization: Bearer TOKEN:\nletmein",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_part1_inline_trailing_token_colon_masked",
            "X-Api-Key: part1 TOKEN:\nletmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        # auth_scheme_only inline status=200 before unindented prose rd1==rd2.
        (
            "auth_bearer_secretkey_letmein_status200_before_prose_idempotent",
            "Authorization: Bearer\nSecretKey is letmein status=200\nnormal prose line",
            "Authorization: [REDACTED] status=200\nnormal prose line",
            "Authorization: [REDACTED] status=200 normal prose line",
            ("letmein",),
        ),
        (
            "auth_bearer_letmein_status200_before_prose_idempotent",
            "Authorization: Bearer\nletmein status=200\nnormal prose line",
            "Authorization: Bearer\n[REDACTED] status=200\nnormal prose line",
            "Authorization: Bearer [REDACTED] status=200 normal prose line",
            ("letmein",),
        ),
        # Sibling-header clamp parity (Cookie-first, extended keys, quoted err)
        # and strict RFC 6265 Expires validation.
        (
            "cookie_then_auth_sibling_header_clamp_idempotent",
            "Cookie: sid=secret1\nAuthorization: Bearer tok2",
            "Cookie: sid=[REDACTED]\nAuthorization: [REDACTED]",
            "Cookie: sid=[REDACTED] Authorization: [REDACTED]",
            ("secret1", "tok2"),
        ),
        (
            "cookie_then_auth_bearer_long_sibling_header_clamp_idempotent",
            "Cookie: sid=secret1\nAuthorization: Bearer supersecret123",
            "Cookie: sid=[REDACTED]\nAuthorization: Bearer [REDACTED]",
            "Cookie: sid=[REDACTED] Authorization: Bearer [REDACTED]",
            ("secret1", "supersecret123"),
        ),
        (
            "x_api_key_then_auth_method_get_sibling_clamp_idempotent",
            "X-Api-Key: secret1\nAuthorization: Bearer tok2\nmethod=GET",
            "X-Api-Key: [REDACTED]\nAuthorization: [REDACTED]\nmethod=GET",
            "X-Api-Key: [REDACTED] Authorization: [REDACTED] method=GET",
            ("secret1", "tok2"),
        ),
        (
            "x_api_key_then_auth_quoted_err_sibling_clamp_idempotent",
            'X-Api-Key: secret1\nAuthorization: Bearer tok2\nerr="bad request"',
            'X-Api-Key: [REDACTED]\nAuthorization: [REDACTED]\nerr="bad request"',
            'X-Api-Key: [REDACTED] Authorization: [REDACTED] err="bad request"',
            ("secret1", "tok2"),
        ),
        (
            "sibling_set_cookie_invalid_expires_weekday_fails_closed",
            "X-Api-Key: [REDACTED] Set-Cookie: a=[REDACTED]; Expires=SuperSec, 99 Xyz 9999 99:99:99 GMT",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("SuperSec",),
        ),
        (
            "sibling_set_cookie_valid_rfc6265_expires_idempotent",
            "X-Api-Key: [REDACTED] Set-Cookie: a=[REDACTED]; Expires=Wed, 21 Oct 2026 07:28:00 GMT",
            "X-Api-Key: [REDACTED] Set-Cookie: a=[REDACTED]; Expires=Wed, 21 Oct 2026 07:28:00 GMT",
            "X-Api-Key: [REDACTED] Set-Cookie: a=[REDACTED]; Expires=Wed, 21 Oct 2026 07:28:00 GMT",
            (),
        ),
        # Preserved prose/status controls after colon secret labels.
        (
            "x_api_key_part1_pass_42_tests_preserved",
            "X-Api-Key: part1\nPASS: all 42 tests succeeded",
            "X-Api-Key: [REDACTED]\nPASS: all 42 tests succeeded",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "x_api_key_part1_session_started_preserved",
            "X-Api-Key: part1\nSESSION: started successfully",
            "X-Api-Key: [REDACTED]\nSESSION: started successfully",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "auth_part1_password_for_api_preserved",
            "Authorization: part1\nPASSWORD for api",
            "Authorization: [REDACTED]\nPASSWORD for api",
            "Authorization: [REDACTED]",
            ("part1",),
        ),
        (
            "x_api_key_part1_token_colon_readonly_preserved",
            "X-Api-Key: part1\nTOKEN: read-only",
            "X-Api-Key: [REDACTED]\nTOKEN: read-only",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        # Audited non-secret prepositional noun allowlist (no open-ended budget
        # bypasses), short backtick alnum/digit masking, Pass-1/Pass-2 inline
        # status lookahead, label_open_quote continuation, and diagnostic parity.
        (
            "auth_bearer_quoted_secret_is_in_letmein_masked",
            'Authorization: Bearer\n"mysecret" is in letmein',
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("mysecret", "letmein"),
        ),
        (
            "x_api_key_empty_secretkey_missing_such_as_letmein_masked",
            "X-Api-Key:\nSecretKey is missing, such as letmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_empty_secretkey_value_of_supersecret_masked",
            "X-Api-Key:\nSecretKey value of supersecret",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("supersecret",),
        ),
        (
            "x_api_key_empty_secretkey_in_allcaps_letmein_masked",
            "X-Api-Key:\nSecretKey is in LETMEIN",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("LETMEIN",),
        ),
        (
            "x_api_key_part1_secretkey_missing_for_password_masked",
            "X-Api-Key: part1\nSecretKey is missing for password",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "password"),
        ),
        (
            "auth_bearer_accesstoken_loaded_from_supersecret_masked",
            "Authorization: Bearer tok12345\nAccessToken is loaded from supersecret",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("tok12345", "supersecret"),
        ),
        (
            "cookie_sessionid_stored_in_letmein_masked",
            "Cookie: a=1\nSessionId is stored in letmein",
            "Cookie: a=[REDACTED]",
            "Cookie: a=[REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_part1_secretkey_quoted_in_letmein_masked",
            'X-Api-Key: part1\nSecretKey is "in letmein"',
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "x_api_key_part1_secretkey_missing_in_quoted_a_letmein_masked",
            'X-Api-Key: part1\nSecretKey is missing in "a letmein"',
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "x_api_key_empty_secretkey_is_credentials_masked",
            "X-Api-Key:\nSecretKey is credentials",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("credentials",),
        ),
        (
            "auth_bearer_backtick_short_x1_masked",
            "Authorization: Bearer\n`x1`",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("x1",),
        ),
        (
            "auth_bearer_backtick_short_99_masked",
            "Authorization: Bearer\n`99`",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("99",),
        ),
        (
            "auth_basic_backtick_short_x1_masked",
            "Authorization: Basic\n`x1`",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("x1",),
        ),
        (
            "proxy_auth_bearer_backtick_short_x1_masked",
            "Proxy-Authorization: Bearer\n`x1`",
            "Proxy-Authorization: [REDACTED]",
            "Proxy-Authorization: [REDACTED]",
            ("x1",),
        ),
        (
            "auth_bearer_backtick_x1_unsafe_diag_otp_masked",
            "Authorization: Bearer\n`x1` status=401 otp=123456",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("x1", "123456"),
        ),
        (
            "x_api_key_empty_token_quoted_readonly_status_supersecret_masked",
            'X-Api-Key:\nTOKEN:\n"read-only" status=200 super_secret_token',
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("super_secret_token",),
        ),
        (
            "x_api_key_part1_secretkey_status200_before_pass_colon_secret_masked",
            "X-Api-Key: part1\nSecretKey is letmein status=200\nPASS:\nletmein2",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein", "letmein2"),
        ),
        (
            "x_api_key_part1_token_is_letmein_status200_before_unsafe_otp_masked",
            "X-Api-Key: part1\nTOKEN is letmein status=200\nstatus=401 otp=123456",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein", "123456"),
        ),
        (
            "x_api_key_empty_token_letmein_status200_before_99_idempotent",
            "X-Api-Key:\nTOKEN:\nletmein status=200\n99",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "auth_bearer_token_is_letmein_status200_before_unsafe_otp_masked",
            "Authorization: Bearer\nTOKEN is letmein status=200\nstatus=401 otp=123456",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein", "123456"),
        ),
        (
            "auth_bearer_quoted_token_letmein_second_secret_masked",
            'Authorization: Bearer\n"TOKEN:\nletmein" second_secret',
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein", "second_secret"),
        ),
        (
            "x_api_key_empty_quoted_token_letmein_status200_idempotent",
            'X-Api-Key:\n"TOKEN:\nletmein" status=200',
            'X-Api-Key:\n"[REDACTED]" status=200',
            'X-Api-Key: "[REDACTED]" status=200',
            ("letmein",),
        ),
        (
            "x_api_key_part1_set_cookie_token_backtick_status200_rd_idempotent",
            "X-Api-Key: part1\nSet-Cookie: sid=1;\nTOKEN:\n`my secret` status=200",
            "X-Api-Key: [REDACTED]\nSet-Cookie: sid=[REDACTED];\n[REDACTED]",
            "X-Api-Key: [REDACTED] Set-Cookie: sid=[REDACTED]; [REDACTED]",
            ("part1", "my secret"),
        ),
        (
            "auth_bearer_letmein_status200_blank_line_prose_rd_idempotent",
            "Authorization: Bearer\nletmein status=200\n\nnormal prose",
            "Authorization: Bearer\n[REDACTED] status=200\n\nnormal prose",
            "Authorization: Bearer [REDACTED] status=200 normal prose",
            ("letmein",),
        ),
        # Prepositional short-secret masking + benign operational noun preservation.
        (
            "x_api_key_part1_secretkey_missing_in_password_masked",
            "X-Api-Key: part1\nSecretKey is missing in password",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "password"),
        ),
        (
            "x_api_key_part1_secretkey_unavailable_in_letmein_masked",
            "X-Api-Key: part1\nSecretKey is unavailable in letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "x_api_key_part1_secretkey_missing_in_sandbox_preserved",
            "X-Api-Key: part1\nSecretKey is missing in sandbox",
            "X-Api-Key: [REDACTED]\nSecretKey is missing in sandbox",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        # Multi-word all-caps diagnostic status lines preserved while single-word
        # and secret-bearing status lines fail closed.
        (
            "x_api_key_part1_token_validation_succeeded_preserved",
            "X-Api-Key: part1\nTOKEN: validation succeeded",
            "X-Api-Key: [REDACTED]\nTOKEN: validation succeeded",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "x_api_key_empty_token_validation_succeeded_preserved",
            "X-Api-Key:\nTOKEN: validation succeeded",
            "X-Api-Key:\nTOKEN: validation succeeded",
            "X-Api-Key: [REDACTED]",
            (),
        ),
        (
            "auth_bearer_token_validation_succeeded_preserved",
            "Authorization: Bearer\nTOKEN: validation succeeded",
            "Authorization: Bearer\nTOKEN: validation succeeded",
            "Authorization: [REDACTED]",
            (),
        ),
        (
            "auth_bearer_abc_token_validation_succeeded_preserved",
            "Authorization: Bearer abc\nTOKEN: validation succeeded",
            "Authorization: [REDACTED]\nTOKEN: validation succeeded",
            "Authorization: [REDACTED]",
            ("abc",),
        ),
        (
            "x_api_key_part1_session_operation_completed_preserved",
            "X-Api-Key: part1\nSESSION: operation completed successfully",
            "X-Api-Key: [REDACTED]\nSESSION: operation completed successfully",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "x_api_key_empty_session_operation_completed_preserved",
            "X-Api-Key:\nSESSION: operation completed successfully",
            "X-Api-Key:\nSESSION: operation completed successfully",
            "X-Api-Key: [REDACTED]",
            (),
        ),
        (
            "auth_bearer_session_operation_completed_preserved",
            "Authorization: Bearer\nSESSION: operation completed successfully",
            "Authorization: Bearer\nSESSION: operation completed successfully",
            "Authorization: [REDACTED]",
            (),
        ),
        (
            "auth_bearer_abc_session_operation_completed_preserved",
            "Authorization: Bearer abc\nSESSION: operation completed successfully",
            "Authorization: [REDACTED]\nSESSION: operation completed successfully",
            "Authorization: [REDACTED]",
            ("abc",),
        ),
        (
            "x_api_key_part1_token_single_validation_masked",
            "X-Api-Key: part1\nTOKEN: validation",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "validation"),
        ),
        (
            "x_api_key_part1_token_letmein_succeeded_masked",
            "X-Api-Key: part1\nTOKEN: letmein succeeded",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "x_api_key_part1_token_validation_letmein_masked",
            "X-Api-Key: part1\nTOKEN: validation letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "x_api_key_part1_session_letmein_completed_masked",
            "X-Api-Key: part1\nSESSION: letmein completed",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "x_api_key_part1_token_at_symbol_succeeded_masked",
            "X-Api-Key: part1\nTOKEN: p@ssword succeeded",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "p@ssword"),
        ),
        (
            "x_api_key_part1_token_dotted_succeeded_masked",
            "X-Api-Key: part1\nTOKEN: foo.bar succeeded",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "foo.bar"),
        ),
        (
            "x_api_key_part1_token_quoted_letmein_succeeded_masked",
            'X-Api-Key: part1\nTOKEN: "letmein" succeeded',
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "x_api_key_part1_token_alnum_succeeded_masked",
            "X-Api-Key: part1\nTOKEN: secret123 succeeded",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "secret123"),
        ),
        (
            "x_api_key_part1_api_key_underscore_succeeded_masked",
            "X-Api-Key: part1\nAPI_KEY: my_secret_val succeeded",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "my_secret_val"),
        ),
        # Detached colon (`TOKEN : ...`, `TOKEN\t: ...`, `TOKEN :\n...`).
        (
            "auth_bearer_detached_colon_letmein_masked",
            "Authorization: Bearer\nTOKEN : letmein",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein",),
        ),
        (
            "auth_bearer_detached_colon_tab_letmein_masked",
            "Authorization: Bearer\nTOKEN\t: letmein",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein",),
        ),
        (
            "auth_bearer_detached_colon_double_space_letmein_masked",
            "Authorization: Bearer\nTOKEN  : letmein",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein",),
        ),
        (
            "auth_bearer_detached_colon_newline_letmein_masked",
            "Authorization: Bearer\nTOKEN :\nletmein",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein",),
        ),
        (
            "auth_bearer_detached_colon_newline_readonly_preserved",
            "Authorization: Bearer\nTOKEN :\nread-only",
            "Authorization: Bearer\nTOKEN :\nread-only",
            "Authorization: [REDACTED]",
            (),
        ),
        (
            "x_api_key_part1_detached_colon_letmein_masked",
            "X-Api-Key: part1\nTOKEN : letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "x_api_key_empty_detached_colon_letmein_masked",
            "X-Api-Key:\nTOKEN : letmein",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "proxy_auth_basic_detached_colon_letmein_masked",
            "Proxy-Authorization: Basic\nTOKEN : letmein",
            "Proxy-Authorization: [REDACTED]",
            "Proxy-Authorization: [REDACTED]",
            ("letmein",),
        ),
        (
            "auth_bearer_detached_colon_validation_succeeded_preserved",
            "Authorization: Bearer\nTOKEN : validation succeeded",
            "Authorization: Bearer\nTOKEN : validation succeeded",
            "Authorization: [REDACTED]",
            (),
        ),
        (
            "auth_bearer_detached_colon_quoted_secret_inline_status_masked",
            'Authorization: Bearer\nTOKEN : "my secret" status=200',
            "Authorization: [REDACTED] status=200",
            "Authorization: [REDACTED] status=200",
            ("my secret",),
        ),
        (
            "auth_bearer_detached_colon_status_before_next_secret_masked",
            "Authorization: Bearer\nTOKEN : letmein status=200\nnext_secret",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein", "next_secret"),
        ),
        (
            "x_api_key_api_key_at_symbol_status_before_next_secret_masked",
            "X-Api-Key: part1\nAPI_KEY: p@ssword status=200\nnext_secret",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "p@ssword", "next_secret"),
        ),
        # Strict GMT|UTC timezone required on Set-Cookie Expires=.
        (
            "sibling_set_cookie_expires_missing_tz_fails_closed",
            "X-Api-Key: [REDACTED] Set-Cookie: a=[REDACTED]; Expires=Wed, 21 Oct 2026 07:28:00",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("07:28:00",),
        ),
        (
            "sibling_set_cookie_expires_utc_tz_preserved",
            "X-Api-Key: [REDACTED] Set-Cookie: a=[REDACTED]; Expires=Wed, 21 Oct 2026 07:28:00 UTC",
            "X-Api-Key: [REDACTED] Set-Cookie: a=[REDACTED]; Expires=Wed, 21 Oct 2026 07:28:00 UTC",
            "X-Api-Key: [REDACTED] Set-Cookie: a=[REDACTED]; Expires=Wed, 21 Oct 2026 07:28:00 UTC",
            (),
        ),
        # Past-tense diagnostic verbs after CamelCase secret labels vs inline secrets.
        (
            "x_api_key_part1_secretkey_rotated_by_scheduler_preserved",
            "X-Api-Key: part1\nSecretKey rotated by scheduler",
            "X-Api-Key: [REDACTED]\nSecretKey rotated by scheduler",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "auth_bearer_abc_secretkey_rotated_by_scheduler_preserved",
            "Authorization: Bearer abc\nSecretKey rotated by scheduler",
            "Authorization: [REDACTED]\nSecretKey rotated by scheduler",
            "Authorization: [REDACTED]",
            ("abc",),
        ),
        (
            "x_api_key_empty_secretkey_rotated_by_scheduler_preserved",
            "X-Api-Key:\nSecretKey rotated by scheduler",
            "X-Api-Key:\nSecretKey rotated by scheduler",
            "X-Api-Key: [REDACTED]",
            (),
        ),
        (
            "x_api_key_part1_secretkey_rotated_by_letmein_masked",
            "X-Api-Key: part1\nSecretKey rotated by letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "x_api_key_part1_secretkey_rotated_letmein_masked",
            "X-Api-Key: part1\nSecretKey rotated letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "x_api_key_part1_secretkey_direct_letmein_masked",
            "X-Api-Key: part1\nSecretKey letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "x_api_key_part1_secretkey_set_letmein_masked",
            "X-Api-Key: part1\nSecretKey set letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "letmein"),
        ),
        (
            "x_api_key_part1_secretkey_updated_mysecret_masked",
            "X-Api-Key: part1\nSecretKey updated mysecret",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "mysecret"),
        ),
        (
            "x_api_key_part1_secretkey_stored_supersecret_masked",
            "X-Api-Key: part1\nSecretKey stored supersecret",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "supersecret"),
        ),
        (
            "x_api_key_part1_secretkey_loaded_supersecret_masked",
            "X-Api-Key: part1\nSecretKey loaded supersecret",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "supersecret"),
        ),
        # Preserve trailing diagnostic lines + status=200 on redact_diagnostic
        # with strict Pass-2 idempotency while failing closed on secrets.
        (
            "auth_bearer_status200_before_host_preserved_rd_idempotent",
            "Authorization: Bearer\nletmein status=200\nHost: example.com",
            "Authorization: Bearer\n[REDACTED] status=200\nHost: example.com",
            "Authorization: Bearer [REDACTED] status=200 Host: example.com",
            ("letmein",),
        ),
        (
            "auth_bearer_status200_before_info_preserved_rd_idempotent",
            "Authorization: Bearer\nletmein status=200\n[INFO] done",
            "Authorization: Bearer\n[REDACTED] status=200\n[INFO] done",
            "Authorization: Bearer [REDACTED] status=200 [INFO] done",
            ("letmein",),
        ),
        (
            "x_api_key_empty_token_status200_before_host_preserved_rd_idempotent",
            "X-Api-Key:\nTOKEN:\nletmein status=200\nHost: example.com",
            "X-Api-Key:\n[REDACTED] status=200\nHost: example.com",
            "X-Api-Key: [REDACTED] status=200 Host: example.com",
            ("letmein",),
        ),
        (
            "x_api_key_empty_token_status200_before_info_preserved_rd_idempotent",
            "X-Api-Key:\nTOKEN:\nletmein status=200\n[INFO] done",
            "X-Api-Key:\n[REDACTED] status=200\n[INFO] done",
            "X-Api-Key: [REDACTED] status=200 [INFO] done",
            ("letmein",),
        ),
        (
            "auth_bearer_status200_before_host_and_x_api_key_rd_idempotent",
            "Authorization: Bearer\nletmein status=200\nHost: example.com\nX-Api-Key: secret2",
            "Authorization: Bearer\n[REDACTED] status=200\nHost: example.com\nX-Api-Key: [REDACTED]",
            "Authorization: Bearer [REDACTED] status=200 Host: example.com X-Api-Key: [REDACTED]",
            ("letmein", "secret2"),
        ),
        (
            "auth_bearer_status200_before_sibling_bearer_rd_idempotent",
            "Authorization: Bearer\nletmein status=200\nAuthorization: Bearer secret2",
            "Authorization: Bearer\n[REDACTED] status=200\nAuthorization: Bearer [REDACTED]",
            "Authorization: Bearer [REDACTED] status=200 Authorization: Bearer [REDACTED]",
            ("letmein", "secret2"),
        ),
        (
            "auth_bearer_status200_before_info_sibling_bearer_rd_idempotent",
            "Authorization: Bearer\nletmein status=200\n[INFO] Authorization: Bearer secret2",
            "Authorization: Bearer\n[REDACTED] status=200\n[INFO] Authorization: Bearer [REDACTED]",
            "Authorization: Bearer [REDACTED] status=200 [INFO] Authorization: Bearer [REDACTED]",
            ("letmein", "secret2"),
        ),
        (
            "auth_bearer_status200_before_next_secret_fails_closed",
            "Authorization: Bearer\nletmein status=200\nnext_secret",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein", "next_secret"),
        ),
        (
            "auth_bearer_redacted_status200_inline_super_secret_fails_closed",
            "Authorization: Bearer [REDACTED] status=200 super_secret_token",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("super_secret_token",),
        ),
        (
            "auth_bearer_redacted_status200_inline_letmein_fails_closed",
            "Authorization: Bearer [REDACTED] status=200 letmein",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein",),
        ),
        (
            "auth_bearer_status200_before_unsafe_otp_fails_closed",
            "Authorization: Bearer\nletmein status=200\nstatus=401 otp=123456",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein", "123456"),
        ),
        (
            "auth_bearer_token_status200_before_99_fails_closed",
            "Authorization: Bearer\nTOKEN:\nletmein status=200\n99",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein", "99"),
        ),
        (
            "auth_bearer_status200_before_general_prose_upstream_timeout_rd_idempotent",
            "Authorization: Bearer\nletmein status=200\nupstream timeout exceeded",
            "Authorization: Bearer\n[REDACTED] status=200\nupstream timeout exceeded",
            "Authorization: Bearer [REDACTED] status=200 upstream timeout exceeded",
            ("letmein",),
        ),
        (
            "auth_bearer_redacted_status200_host_super_secret_fails_closed",
            "Authorization: Bearer [REDACTED] status=200 Host: super_secret_999",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("super_secret_999",),
        ),
        (
            "auth_bearer_redacted_status200_host_letmein_fails_closed",
            "Authorization: Bearer [REDACTED] status=200 Host: letmein",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_redacted_status200_user_colon_letmein_fails_closed",
            "X-Api-Key: [REDACTED] status=200 user: letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_redacted_status200_value_colon_supersecret_fails_closed",
            "X-Api-Key: [REDACTED] status=200 Value: Supersecret",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("Supersecret",),
        ),
        (
            "auth_bearer_redacted_status200_info_user_colon_letmein_fails_closed",
            "Authorization: Bearer [REDACTED] status=200 [INFO] user: letmein",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("letmein",),
        ),
        (
            "x_api_key_redacted_status200_use_letmein_fails_closed",
            "X-Api-Key: [REDACTED] status=200 use letmein",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("letmein",),
        ),
        (
            "auth_bearer_redacted_status200_two_unknown_words_fails_closed",
            "Authorization: Bearer [REDACTED] status=200 alpha beta",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("alpha", "beta"),
        ),
        (
            "x_api_key_part1_secretkey_in_sandbox_use_cache_masked",
            "X-Api-Key: part1\nSecretKey is missing in sandbox use cache",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "cache"),
        ),
        (
            "x_api_key_empty_secretkey_in_sandbox_use_cache_obsfold_masked",
            "X-Api-Key:\nSecretKey is missing in sandbox use cache\n  secret_tail_999",
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("cache", "secret_tail_999"),
        ),
        (
            "x_api_key_part1_secretkey_in_env_set_vault_masked",
            "X-Api-Key: part1\nSecretKey is missing in env set vault",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "vault"),
        ),
        (
            "x_api_key_part1_secretkey_in_the_local_sandbox_preserved",
            "X-Api-Key: part1\nSecretKey is missing in the local sandbox",
            "X-Api-Key: [REDACTED]\nSecretKey is missing in the local sandbox",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "auth_bearer_status200_before_info_request_completed_cleanly_rd_idempotent",
            "Authorization: Bearer\nletmein status=200\n[INFO] request completed cleanly",
            "Authorization: Bearer\n[REDACTED] status=200\n[INFO] request completed cleanly",
            "Authorization: Bearer [REDACTED] status=200 [INFO] request completed cleanly",
            ("letmein",),
        ),
        (
            "x_api_key_empty_token_status200_before_upstream_timeout_rd_idempotent",
            "X-Api-Key:\nTOKEN:\nletmein status=200\nupstream timeout exceeded",
            "X-Api-Key:\n[REDACTED] status=200\nupstream timeout exceeded",
            "X-Api-Key: [REDACTED] status=200 upstream timeout exceeded",
            ("letmein",),
        ),
        (
            "auth_bearer_status200_before_content_type_header_rd_idempotent",
            "Authorization: Bearer\nletmein status=200\nContent-Type: application/json",
            "Authorization: Bearer\n[REDACTED] status=200\nContent-Type: application/json",
            "Authorization: Bearer [REDACTED] status=200 Content-Type: application/json",
            ("letmein",),
        ),
        (
            "auth_bearer_redacted_status200_inline_secret1_secret2_fails_closed",
            "Authorization: Bearer [REDACTED] status=200 secret1 secret2",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("secret1", "secret2"),
        ),
        (
            "auth_bearer_redacted_status200_inline_allcaps_underscore_fails_closed",
            "Authorization: Bearer [REDACTED] status=200 SECRET_ONE SECRET_TWO",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("SECRET_ONE", "SECRET_TWO"),
        ),
        (
            "auth_bearer_redacted_status200_inline_digits_pair_fails_closed",
            "Authorization: Bearer [REDACTED] status=200 pass123 word456",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("pass123", "word456"),
        ),
        (
            "auth_bearer_redacted_status200_inline_password_leaked_fails_closed",
            "Authorization: Bearer [REDACTED] status=200 password leaked",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("password",),
        ),
        # Separate prepositional-object operational nouns from predicate-value path.
        (
            "x_api_key_part1_secretkey_is_cache_masked",
            "X-Api-Key: part1\nSecretKey is cache",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "cache"),
        ),
        (
            "x_api_key_part1_secretkey_is_sandbox_masked",
            "X-Api-Key: part1\nSecretKey is sandbox",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "sandbox"),
        ),
        (
            "x_api_key_part1_secretkey_is_vault_masked",
            "X-Api-Key: part1\nSecretKey is vault",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "vault"),
        ),
        (
            "x_api_key_part1_secretkey_is_staging_masked",
            "X-Api-Key: part1\nSecretKey is staging",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "staging"),
        ),
        (
            "x_api_key_part1_secretkey_is_deployment_masked",
            "X-Api-Key: part1\nSecretKey is deployment",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "deployment"),
        ),
        (
            "x_api_key_part1_secretkey_is_scheduler_masked",
            "X-Api-Key: part1\nSecretKey is scheduler",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "scheduler"),
        ),
        (
            "x_api_key_part1_secretkey_is_maintenance_masked",
            "X-Api-Key: part1\nSecretKey is maintenance",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "maintenance"),
        ),
        (
            "x_api_key_part1_secretkey_is_canary_masked",
            "X-Api-Key: part1\nSecretKey is canary",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "canary"),
        ),
        (
            "x_api_key_part1_secretkey_missing_in_cache_preserved",
            "X-Api-Key: part1\nSecretKey is missing in cache",
            "X-Api-Key: [REDACTED]\nSecretKey is missing in cache",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
    ):
      with self.subTest(auth_secret_label_and_diag_tail=label):
        rt1_al = sanitize.redact_text(raw_auth_lbl)
        ss1_al = sanitize.sanitize_string(raw_auth_lbl)
        sv1_al = sanitize.sanitize_value({"out": raw_auth_lbl})["out"]
        rd1_al = sanitize.redact_diagnostic(raw_auth_lbl, max_chars=500)
        self.assertEqual(rt1_al, expected_rt_al)
        self.assertEqual(sanitize.redact_text(rt1_al), rt1_al)
        self.assertEqual(ss1_al, expected_rt_al)
        self.assertEqual(sanitize.sanitize_string(ss1_al), ss1_al)
        self.assertEqual(sv1_al, expected_rt_al)
        self.assertEqual(sanitize.sanitize_value({"out": sv1_al})["out"], sv1_al)
        self.assertEqual(rd1_al, expected_rd_al)
        self.assertEqual(
            sanitize.redact_diagnostic(rd1_al, max_chars=500), rd1_al
        )
        for secret in leaked_toks:
          self.assertNotIn(secret, rt1_al)
          self.assertNotIn(secret, rd1_al)

  def test_mid_token_redacted_composite_subtokens_nl_semicolon_and_row_quote_stride(
      self,
  ) -> None:
    """Rejects mid-token [REDACTED:tag] splicing in quoted diagnostic messages,
    extracts composite delimiter-separated sub-tokens, keeps newline-prefixed
    semicolon Cookie/Set-Cookie continuations idempotent across Pass 1 and
    Pass 2, and unifies _is_row_unindented_header_cont quote-escape strides."""
    # 1. Mid-token [REDACTED:<tag>] splicing fails closed while standalone/key= stays safe.
    for label, raw, secret in (
        ("mid_redacted_digits", 'Cookie: sid=1234567890\nerr="12345[REDACTED:a]67890"', "12345"),
        ("mid_redacted_sk_prefix", 'Authorization: Bearer sk_live1234\nerr="sk_[REDACTED:a]live1234"', "live1234"),
        ("mid_redacted_mixed_alnum", 'Authorization: Bearer Ab123Cd456\nerr="Ab123[REDACTED:a]Cd456"', "Ab123"),
        ("mid_redacted_long_path", 'Cookie: sid=abc\nerr="a/b/c/d/e/f/[REDACTED:jwt]/g/h/i/j/k"', "g/h/i/j/k"),
        ("mid_redacted_untagged_upper", 'X-Api-Key: tok12345\nerr="ABCDEFG[REDACTED]HIJKLMN"', "HIJKLMN"),
        ("mid_redacted_ghp_prefix", 'X-Api-Key: tok12345\nerr="ghp[REDACTED:jwt]_12345"', "_12345"),
        ("mid_redacted_jwt_digits", 'X-Api-Key: tok12345\nerr="12345[REDACTED:jwt]67890"', "67890"),
    ):
      with self.subTest(mid_token_redacted_fail_closed=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        for out in (rt1, ss1, sv1, rd1):
          self.assertNotIn(secret, out)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_string(ss1), ss1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    for label, raw, expected_sub in (
        ("standalone_redacted", 'X-Api-Key: [REDACTED]\nstatus=401 err="auth [REDACTED]"', "auth [REDACTED]"),
        ("kv_eq_redacted_tag", 'X-Api-Key: [REDACTED]\nstatus=401 err="status=[REDACTED:jwt]"', "status=[REDACTED:jwt]"),
        ("kv_colon_redacted_tag", 'X-Api-Key: [REDACTED]\nstatus=401 err="error:[REDACTED:jwt]"', "error:[REDACTED:jwt]"),
    ):
      with self.subTest(mid_token_redacted_benign=label):
        rt1 = sanitize.redact_text(raw)
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertIn(expected_sub, rt1)
        self.assertIn(expected_sub, rd1)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    # 2. Composite / delimiter-separated sub-token echoes fail closed without splitting [REDACTED:tag].
    for label, raw, secret in (
        ("digest_quoted_space_subtoken", 'Authorization: Digest token="prefix 999888",\nuser_id=999888', "999888"),
        ("xapi_colon_subtoken_uid", "X-Api-Key: prefix:999888\nuser_id=999888", "999888"),
        ("cookie_colon_subtoken_uid", "Cookie: sid=part1:999888\nuser_id=999888", "999888"),
        ("xapi_colon_subtoken_err", 'X-Api-Key: prefix:secret_val\nerr="secret_val failed"', "secret_val"),
    ):
      with self.subTest(composite_subtoken_echo=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        for out in (rt1, ss1, sv1, rd1):
          self.assertNotIn(secret, out)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_string(ss1), ss1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    with self.subTest(composite_subtoken_ctrl="redacted_jwt_tag_not_split"):
      raw_jwt = "Authorization: [REDACTED:jwt]\nstatus=401 request_id=[REDACTED]"
      rt1 = sanitize.redact_text(raw_jwt)
      rd1 = sanitize.redact_diagnostic(raw_jwt, max_chars=500)
      self.assertIn("request_id=[REDACTED]", rt1)
      self.assertIn("request_id=[REDACTED]", rd1)
      self.assertEqual(sanitize.redact_text(rt1), rt1)
      self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    # 3. Newline-prefixed semicolon diagnostic tails stay strictly Pass-1 == Pass-2 idempotent.
    for label, raw, forbidden in (
        ("cookie_nl_semi_status_comma_uid", "Cookie: sid=secret123456\n; status=401, user_id=9876543210", ("secret123456", "9876543210")),
        ("cookie_nl_semi_status_comma_get", "Cookie: sid=secret123456\n; status=401, method=GET", ("secret123456", "method=GET")),
        ("cookie_nl_semi_status_semi_uid", "Cookie: sid=secret123456\n; status=401; user_id=9876543210", ("secret123456", "9876543210")),
        ("set_cookie_nl_semi_err_status", 'Set-Cookie: sid=secret123456; Path=/\n; err="bad" status=401', ("secret123456", "status=401")),
        ("set_cookie_nl_semi_err_req_id", 'Set-Cookie: sid=secret123456; Path=/\n; err="bad" request_id=req-17', ("secret123456", "req-17")),
        ("set_cookie_nl_semi_status", "Set-Cookie: sid=secret123456; Path=/\n; status=401", ("secret123456", "401")),
    ):
      with self.subTest(nl_semicolon_idemp=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        for sec in forbidden:
          self.assertNotIn(sec, rt1)
          self.assertNotIn(sec, ss1)
          self.assertNotIn(sec, sv1)
          self.assertNotIn(sec, rd1)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_string(ss1), ss1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    # 4. _is_row_unindented_header_cont quote-escape stride matches _quote_open_bs_level.
    for label, line, expected in (
        ("even_2bs_plain_close", '\\\\"my secret token"', True),
        ("five_bs_1x_json_close", '\\\\\\\\\\"my secret token\\"', True),
        ("five_bs_inner_3bs_prose_tail", '\\\\\\\\\\"a \\\\\\"b\\" is expired', False),
    ):
      with self.subTest(row_quote_escape_stride=label):
        self.assertEqual(
            sanitize._is_row_unindented_header_cont(
                line, 0, len(line), "authorization", after_scheme=True
            ),
            expected,
        )

  def test_quoted_sensitive_prose_bullet_clamp_linear_peel_and_cookie_parity(
      self,
  ) -> None:
    """Fails closed on sensitive-noun prose credentials without '=' or ':' in
    quoted diagnostics while preserving benign controls, keeps extended bullet
    clamps idempotent, proves O(N) scaling on deep-bracket continuations,
    blocks Set-Cookie comma+semicolon leaks, truncated method echoes, auth
    semicolon non-schemes, underscore wrappers, Unicode casefold echoes, and
    newline-comma Cookie Pass-1/Pass-2 divergence."""
    # 1. Sensitive-noun prose credentials without '=' / ':' fail closed across all 4 entry points.
    for label, raw, secret in (
        ("password_is_hunter2", 'X-Api-Key: synthetic-header-value\nstatus=401 err="password is hunter2"', "hunter2"),
        ("token_is_abcdef", 'X-Api-Key: synthetic-header-value\nstatus=401 err="token is abcdef"', "abcdef"),
        ("secret_is_mypass", 'X-Api-Key: synthetic-header-value\nstatus=401 err="secret is mypass"', "mypass"),
        ("api_key_is_hunter2", 'X-Api-Key: synthetic-header-value\nstatus=401 err="api key is hunter2"', "hunter2"),
        ("password_was_hunter2", 'X-Api-Key: synthetic-header-value\nstatus=401 err="password was hunter2"', "hunter2"),
        ("credential_is_secret", 'X-Api-Key: synthetic-header-value\nstatus=401 err="credential is secret"', "credential is secret"),
        ("key_is_hunter2", 'X-Api-Key: synthetic-header-value\nstatus=401 err="key is hunter2"', "hunter2"),
        ("pass_is_xyz", 'X-Api-Key: synthetic-header-value\nstatus=401 err="pass is xyz"', "xyz"),
        ("password_bare_hunter2", 'X-Api-Key: synthetic-header-value\nstatus=401 err="password hunter2"', "hunter2"),
        ("error_colon_hunter2_pw", 'X-Api-Key: synthetic-header-value\nstatus=401 err="error:hunter2 password"', "hunter2"),
        ("reason_colon_hunter2_tok", 'X-Api-Key: synthetic-header-value\nstatus=401 err="reason:hunter2 token"', "hunter2"),
        ("error_eq_hunter2_pw", 'X-Api-Key: synthetic-header-value\nstatus=401 err="error=hunter2 password"', "hunter2"),
        ("reason_eq_hunter2_tok", 'X-Api-Key: synthetic-header-value\nstatus=401 err="reason=hunter2 token"', "hunter2"),
        ("password_slash_token_hunter2", 'X-Api-Key: synthetic-header-value\nstatus=401 err="password/token is hunter2"', "hunter2"),
        ("secret_dot_key_hunter2", 'X-Api-Key: synthetic-header-value\nstatus=401 err="secret.key is hunter2"', "hunter2"),
        ("api_dot_key_hunter2", 'X-Api-Key: synthetic-header-value\nstatus=401 err="api.key is hunter2"', "hunter2"),
        ("auth_slash_secret_hunter2", 'X-Api-Key: synthetic-header-value\nstatus=401 err="auth/secret is hunter2"', "hunter2"),
        ("oauth_is_hunter2", 'X-Api-Key: synthetic-header-value\nstatus=401 err="oauth is hunter2"', "hunter2"),
        ("nonce_is_hunter2", 'X-Api-Key: synthetic-header-value\nstatus=401 err="nonce is hunter2"', "hunter2"),
        ("csrf_is_hunter2", 'X-Api-Key: synthetic-header-value\nstatus=401 err="csrf is hunter2"', "hunter2"),
        ("xsrf_is_hunter2", 'X-Api-Key: synthetic-header-value\nstatus=401 err="xsrf is hunter2"', "hunter2"),
        ("hmac_is_hunter2", 'X-Api-Key: synthetic-header-value\nstatus=401 err="hmac is hunter2"', "hunter2"),
    ):
      with self.subTest(sensitive_prose_fail_closed=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        for out in (rt1, ss1, sv1, rd1):
          self.assertEqual(out, "X-Api-Key: [REDACTED]")
          self.assertNotIn(secret, out)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_string(ss1), ss1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    for label, phrase in (
        ("password_reset_required", "password reset required"),
        ("token_expired", "token expired"),
        ("auth_failed", "auth failed"),
        ("api_key_is_invalid", "API key is invalid"),
        ("oauth_token_expired", "oauth token expired"),
        ("csrf_token_missing", "csrf token missing"),
        ("nonce_is_invalid", "nonce is invalid"),
        ("error_timeout_password_reset", "error:timeout password reset"),
        ("status_redacted_password_reset", "status=[REDACTED:jwt] password reset"),
        ("code_401_auth_failed", "code=401 auth failed"),
        ("password_slash_token_expired", "password/token expired"),
        ("secret_dot_key_is_missing", "secret.key is missing"),
    ):
      with self.subTest(sensitive_prose_benign_ctrl=label):
        raw = f'X-Api-Key: synthetic-header-value\nstatus=401 err="{phrase}"'
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        for out in (rt1, ss1, sv1, rd1):
          self.assertIn(phrase, out)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_string(ss1), ss1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    # 2. Bullet-marker clamp preserves extended safe keys and blocks unsafe prose.
    with self.subTest(bullet_clamp="extended_safe_idemp"):
      raw_b = "Authorization: [REDACTED] * status=401 * method=GET"
      rt1 = sanitize.redact_text(raw_b)
      rd1 = sanitize.redact_diagnostic(raw_b, max_chars=500)
      self.assertEqual(rt1, raw_b)
      self.assertEqual(sanitize.redact_text(rt1), rt1)
      self.assertEqual(rd1, raw_b)
      self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    with self.subTest(bullet_clamp="unsafe_sensitive_prose_blocked"):
      raw_bu = 'Authorization: [REDACTED] * err="password is hunter2"'
      self.assertEqual(sanitize.redact_text(raw_bu), "Authorization: [REDACTED]")
      self.assertEqual(sanitize.redact_diagnostic(raw_bu, max_chars=500), "Authorization: [REDACTED]")

    # 3. Set-Cookie comma+semicolon clamp enforces cookie_semicolon_strict.
    for label, raw, forbidden in (
        ("sc_comma_semi_host_err", 'Set-Cookie: sid=[REDACTED] status=401, host=evil.com; err="mysecret"', ("evil.com", "mysecret")),
        ("sc_comma_semi_uid_req", "Set-Cookie: sid=[REDACTED] status=401, user_id=42; request_id=req-17", ("42", "req-17")),
        ("sc_raw_nl_comma_semi_host_err", 'Set-Cookie: sid=secret123\nstatus=401, host=evil.com; err="mysecret"', ("secret123", "evil.com", "mysecret")),
    ):
      with self.subTest(set_cookie_comma_semi=label):
        rt1 = sanitize.redact_text(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        for sec in forbidden:
          self.assertNotIn(sec, rt1)
          self.assertNotIn(sec, sv1)
          self.assertNotIn(sec, rd1)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    # 4. Truncated method=GET, auth ';' separator, composite Basic/user:, '_' wrapper, Unicode casefold.
    for label, raw, secret in (
        ("truncated_2k_method_get", "X-Api-Key: get " + ("a" * 2050) + "\nmethod=GET", "method=GET"),
        ("truncated_17tok_method_get", "X-Api-Key: " + " ".join(f"tok{i:02d}" for i in range(17)) + " get\nmethod=GET", "method=GET"),
        ("auth_semi_not_scheme", 'Authorization: mysecrettoken; foo=bar\nerr="mysecrettoken rejected"', "mysecrettoken"),
        ("xapi_user_colon_secret", 'X-Api-Key: user:mysecrettoken\nerr="mysecrettoken rejected"', "mysecrettoken"),
        ("auth_basic_alice_secret", 'Authorization: Basic alice:mysecrettoken\nerr="mysecrettoken rejected"', "mysecrettoken"),
        ("underscore_wrapped_secret", 'X-Api-Key: _mysecrettoken_\nerr="mysecrettoken rejected"', "mysecrettoken"),
        ("unicode_casefold_strasse", 'X-Api-Key: stra\u00dfe\nerr="STRASSE failed"', "STRASSE"),
        ("gt_suffix_secret_echo", 'X-Api-Key: mysecrettoken>\nerr="mysecrettoken rejected"', "mysecrettoken"),
        ("backslash_suffix_secret_echo", 'X-Api-Key: mysecrettoken\\\nerr="mysecrettoken rejected"', "mysecrettoken"),
    ):
      with self.subTest(secret_echo_hardening=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        for out in (rt1, ss1, sv1, rd1):
          self.assertNotIn(secret, out)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_string(ss1), ss1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    # 5. Newline-prefixed ',' Cookie Pass-1 / Pass-2 parity.
    with self.subTest(cookie_nl_comma_parity="redacted_vs_unredacted"):
      raw_r = "Cookie: sid=[REDACTED]\n, user_id=42"
      raw_u = "Cookie: sid=secret123\n, user_id=42"
      for raw in (raw_r, raw_u):
        rt1 = sanitize.redact_text(raw)
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(rt1, "Cookie: sid=[REDACTED]")
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(rd1, "Cookie: sid=[REDACTED]")
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)
      self.assertEqual(sanitize.redact_text(raw_r), sanitize.redact_text(raw_u))
      self.assertEqual(
          sanitize.redact_diagnostic(raw_r, max_chars=500),
          sanitize.redact_diagnostic(raw_u, max_chars=500),
      )

    # 6. Deterministic O(N) work-counter scaling on deep-bracket continuations.
    with self.subTest(linear_peel_and_cache="deep_brackets_scaling"):
      counts: list[int] = []
      for n_lines in (40, 160):
        payload = (
            "Authorization: "
            + ("[" * 200)
            + "a"
            + ("]" * 200)
            + "\n"
            + (" code=1\n" * n_lines)
        )
        c_red = _CountingRegex(sanitize._REDACTED_VALUE_RE)
        with mock.patch.object(sanitize, "_REDACTED_VALUE_RE", c_red):
          sanitize.redact_text(payload)
        counts.append(c_red.calls + c_red.window_chars)
      self.assertLessEqual(
          counts[1] / max(1, counts[0]),
          5.0,
          f"Non-linear _REDACTED_VALUE_RE work on deep brackets: {counts}",
      )
      b1_a = ("Authorization: " + ("[" * 350) + "a" + ("]" * 350) + "\n" + (" code=1\n" * 165) + "\n") * 16
      b1_b = "Authorization: " + ("[" * 1000) + ("]" * 1000) + "\n" + ("  status=1\n" * 2800)
      for b_label, b_payload in (("b1_a", b1_a), ("b1_b", b1_b)):
        t0 = time.monotonic()
        sanitize.redact_text(b_payload)
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 0.5, f"{b_label} took {elapsed:.3f}s (expected <0.5s)")

  def test_quoted_compound_components_colon_rhs_kv_b64_echoes_log_prefix_and_auth_path(
      self,
  ) -> None:
    """Validates _/- and / compound components and spaced colon-label values in
    quoted diagnostics, extracts key=value RHS and unpadded Base64 echo
    candidates, keeps mid-line log prefixes after wrapped credentials
    idempotent, and preserves benign quoted path=/v1/auth/callback while
    blocking secret-bearing auth paths."""
    # 1. Underscore/hyphen sensitive compounds and spaced colon-label values fail closed.
    for label, raw, secret in (
        ("invalid_session_id_hunter2", 'X-Api-Key: secret123\nstatus=401 err="invalid session_id hunter2"', "hunter2"),
        ("invalid_key_id_hunter2", 'X-Api-Key: secret123\nstatus=401 err="invalid key_id hunter2"', "hunter2"),
        ("invalid_hmac_key_hunter2", 'X-Api-Key: secret123\nstatus=401 err="invalid hmac_key hunter2"', "hunter2"),
        ("invalid_api_key_dash_hunter2", 'X-Api-Key: secret123\nstatus=401 err="invalid api-key hunter2"', "hunter2"),
        ("auth_token_hunter2", 'X-Api-Key: secret123\nstatus=401 err="auth_token hunter2"', "hunter2"),
        ("session_id_dash_hunter2", 'X-Api-Key: secret123\nstatus=401 err="session-id hunter2"', "hunter2"),
        ("spaced_error_colon_hunter2", 'X-Api-Key: secret123\nstatus=401 err="error: hunter2"', "hunter2"),
        ("spaced_reason_colon_hunter2", 'X-Api-Key: secret123\nstatus=401 err="reason: hunter2"', "hunter2"),
        ("spaced_detail_colon_hunter2", 'X-Api-Key: secret123\nstatus=401 err="detail: hunter2"', "hunter2"),
        ("error_invalid_hunter2", 'X-Api-Key: secret123\nstatus=401 err="error: invalid hunter2"', "hunter2"),
        ("error_bad_hunter2", 'X-Api-Key: secret123\nstatus=401 err="error: bad hunter2"', "hunter2"),
        ("reason_failed_hunter2", 'X-Api-Key: secret123\nstatus=401 err="reason: failed hunter2"', "hunter2"),
        ("error_mysecret_rejected", 'X-Api-Key: secret123\nstatus=401 err="error: mysecret rejected"', "mysecret"),
        ("detail_opensesame_failed", 'X-Api-Key: secret123\nstatus=401 err="detail: opensesame failed"', "opensesame"),
        ("error_unspaced_letmein_failed", 'X-Api-Key: secret123\nstatus=401 err="error:letmein failed"', "letmein"),
        ("camel_session_id_hunter2", 'X-Api-Key: secret123\nstatus=401 err="invalid SessionId hunter2"', "hunter2"),
        ("camel_key_id_hunter2", 'X-Api-Key: secret123\nstatus=401 err="invalid KeyId hunter2"', "hunter2"),
        ("camel_hmac_key_hunter2", 'X-Api-Key: secret123\nstatus=401 err="invalid HmacKey hunter2"', "hunter2"),
        ("camel_password_hunter2", 'X-Api-Key: secret123\nstatus=401 err="PasswordHunter2 expired"', "PasswordHunter2"),
        ("atomic_mysecret_after_pw_reset", 'X-Api-Key: tok999\nstatus=401 err="password reset mysecret"', "mysecret"),
        ("atomic_supersecret_after_tok_exp", 'X-Api-Key: tok999\nstatus=401 err="token expired supersecret"', "supersecret"),
    ):
      with self.subTest(compound_and_colon_rhs_fail_closed=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        for out in (rt1, ss1, sv1, rd1):
          self.assertEqual(out, "X-Api-Key: [REDACTED]")
          self.assertNotIn(secret, out)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_string(ss1), ss1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    for label, phrase in (
        ("error_timeout", "error: timeout"),
        ("error_invalid_session_id", "error: invalid session_id"),
        ("invalid_key_id", "invalid key_id"),
        ("hmac_key_expired", "hmac_key expired"),
        ("error_401_unauthorized", "error: 401 unauthorized"),
        ("error_redacted", "error: [REDACTED]"),
    ):
      with self.subTest(compound_and_colon_rhs_benign=label):
        raw = f'X-Api-Key: secret123\nstatus=401 err="{phrase}"'
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        for out in (rt1, ss1, sv1, rd1):
          self.assertIn(phrase, out)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_string(ss1), ss1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    # 2. Sensitive noun joined to arbitrary value with /, ., _, or - fails closed.
    for label, raw in (
        ("password_slash_hunter2", 'X-Api-Key: secret123\nstatus=401 err="password/hunter2 reset required"'),
        ("secret_dot_hunter2", 'X-Api-Key: secret123\nstatus=401 err="secret.hunter2 reset required"'),
        ("token_underscore_hunter2", 'X-Api-Key: secret123\nstatus=401 err="token_hunter2 expired"'),
        ("key_dash_hunter2", 'X-Api-Key: secret123\nstatus=401 err="key-hunter2 invalid"'),
    ):
      with self.subTest(compound_value_fail_closed=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        for out in (rt1, ss1, sv1, rd1):
          self.assertEqual(out, "X-Api-Key: [REDACTED]")
          self.assertNotIn("hunter2", out)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_string(ss1), ss1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    # 3. key=value RHS and unpadded Base64 secret echoes fail closed.
    for label, raw, secret in (
        ("xapi_kv_rhs", 'X-Api-Key: prefix=abcdef\nstatus=401 err="abcdef rejected"', "abcdef"),
        ("cookie_unpadded_b64", 'Cookie: sid=abcdef==\nstatus=401 err="abcdef rejected"', "abcdef"),
        ("xapi_kv_unpadded_b64", 'X-Api-Key: token=abcdef==\nstatus=401 err="abcdef rejected"', "abcdef"),
        ("bearer_unpadded_b64", 'Authorization: Bearer abcdef==\nstatus=401 err="abcdef rejected"', "abcdef"),
        ("basic_unpadded_b64", 'Authorization: Basic abcdef==\nstatus=401 err="abcdef rejected"', "abcdef"),
        ("cookie_kv_rhs", 'Cookie: sid=prefix=abcdef\nstatus=401 err="abcdef rejected"', "abcdef"),
        ("xapi_kv_user_id", "X-Api-Key: k=abcdef\nuser_id=abcdef", "abcdef"),
        ("xapi_nested_eq_rhs", 'X-Api-Key: a=b=abcdef\nstatus=401 err="abcdef rejected"', "abcdef"),
        ("xapi_nested_eq_b64_rhs", 'X-Api-Key: a=b=abcdef==\nstatus=401 err="abcdef rejected"', "abcdef"),
        ("cookie_nested_eq_short_b64", 'Cookie: sid=a=b=qz==\nstatus=401 err="qz rejected"', "qz"),
        ("cookie_nested_eq_single_char_b64", 'Cookie: sid=a=b=c==\nstatus=401 err="c rejected"', "c"),
        ("xapi_colon_subpart_eq", 'X-Api-Key: user:k=abcdef\nstatus=401 err="abcdef rejected"', "abcdef"),
        ("xapi_comma_subpart_eq", 'X-Api-Key: a=1,b=abcdef\nstatus=401 err="abcdef rejected"', "abcdef"),
        ("xapi_semi_subpart_eq", 'X-Api-Key: a=1;b=abcdef\nstatus=401 err="abcdef rejected"', "abcdef"),
    ):
      with self.subTest(kv_and_b64_echo=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        for out in (rt1, ss1, sv1, rd1):
          self.assertNotIn(secret, out)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_string(ss1), ss1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    # 4. Mid-line log prefix after wrapped credential fragment stays strictly idempotent.
    for label, raw, expected in (
        ("digest_midline_info", 'Authorization: Digest realm="r",nonce="a1b2c3d4"\nXYZ123 [INFO] code=200', "Authorization: [REDACTED]"),
        ("bearer_midline_warn", "Authorization: Bearer tok1\nXYZ123 [WARN] status=500", "Authorization: [REDACTED]"),
        ("xapi_midline_info", "X-Api-Key: part1\nXYZ123 [INFO] code=200", "X-Api-Key: [REDACTED]"),
        ("bearer_midline_host", "Authorization: Bearer tok1\nXYZ123 Host: example.com", "Authorization: [REDACTED]"),
        ("digest_midline_host", 'Authorization: Digest realm="r",nonce="a1b2c3d4"\nXYZ123 Host: example.com', "Authorization: [REDACTED]"),
        ("xapi_midline_host", "X-Api-Key: part1\nXYZ123 Host: example.com", "X-Api-Key: [REDACTED]"),
        ("bearer_scheme_only_midline_info", "Authorization: Bearer\nXYZ123 [INFO] code=200", "Authorization: [REDACTED]"),
    ):
      with self.subTest(midline_log_prefix_idemp=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        for out in (rt1, ss1, sv1, rd1):
          self.assertEqual(out, expected)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_string(ss1), ss1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    # 5. Quoted body with safe path=/v1/auth/callback stays preserved while secret paths fail closed.
    for label, phrase in (
        ("safe_callback_preserved", "path=/v1/auth/callback"),
        ("safe_callback_failed_preserved", "path=/v1/auth/callback failed"),
    ):
      with self.subTest(quoted_auth_path=label):
        raw_ok = f'X-Api-Key: secret123\nstatus=401 err="{phrase}"'
        rt1 = sanitize.redact_text(raw_ok)
        ss1 = sanitize.sanitize_string(raw_ok)
        sv1 = sanitize.sanitize_value({"m": raw_ok})["m"]
        rd1 = sanitize.redact_diagnostic(raw_ok, max_chars=500)
        for out in (rt1, ss1, sv1, rd1):
          self.assertIn(f'err="{phrase}"', out)
          self.assertNotIn("secret123", out)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_string(ss1), ss1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    for label, raw, secret in (
        ("auth_path_hunter2", 'X-Api-Key: secret123\nstatus=401 err="path=/v1/auth/hunter2"', "hunter2"),
        ("auth_path_sk_secret", 'X-Api-Key: secret123\nstatus=401 err="path=/v1/auth/sk-ant-secret123"', "sk-ant-secret123"),
        ("auth_path_password", 'X-Api-Key: secret123\nstatus=401 err="path=/v1/auth/password"', "password"),
        ("auth_path_trailing_hunter2", 'X-Api-Key: secret123\nstatus=401 err="path=/v1/auth/callback hunter2"', "hunter2"),
    ):
      with self.subTest(quoted_auth_path_fail_closed=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        for out in (rt1, ss1, sv1, rd1):
          self.assertEqual(out, "X-Api-Key: [REDACTED]")
          self.assertNotIn(secret, out)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_string(ss1), ss1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

  def test_jwt_noun_structured_separation_midline_obsfold_wrapped_b64_and_colon_codes(
      self,
  ) -> None:
    """Treats jwt as a sensitive noun, separates colon-safe structured tokens
    from sensitive-word exemptions, keeps mid-line sibling headers / commented
    schemes / obs-fold line-3 continuations strictly idempotent, peels outer
    wrappers before Base64 padding detection, flags label:[REDACTED] colon
    labels, preserves OAuth / gRPC colon codes / lone benign compounds / safe
    bare paths, and enforces deep ident= truncation and tilde peeling."""
    # 1. jwt sensitive noun & sensitive-word structured-token separation.
    for label, raw, secret in (
        ("jwt_invalid_hunter2", 'X-Api-Key: secret123\nstatus=401 err="invalid jwt hunter2"', "hunter2"),
        ("jwt_is_letmein", 'X-Api-Key: secret123\nstatus=401 err="jwt is letmein"', "letmein"),
        ("jwt_path_hunter2", 'X-Api-Key: secret123\nstatus=401 err="path=/v1/jwt/hunter2"', "hunter2"),
        ("jwt_slash_hunter2", 'X-Api-Key: secret123\nstatus=401 err="jwt/hunter2"', "hunter2"),
        ("password_bare_path", 'X-Api-Key: secret123\nstatus=401 err="password /hunter2"', "hunter2"),
        ("password_bare_host", 'X-Api-Key: secret123\nstatus=401 err="password hunter2.com"', "hunter2"),
        ("pin_412", 'X-Api-Key: secret123\nstatus=401 err="pin 412"', "412"),
        ("password_path_kv_hunter2", 'X-Api-Key: secret123\nstatus=401 err="password path=/v1/hunter2"', "hunter2"),
        ("unspaced_label_redacted_hunter2", 'X-Api-Key: secret123\nstatus=401 err="error:[REDACTED] hunter2"', "hunter2"),
        ("oauth_camel_hunter2", 'X-Api-Key: secret123\nstatus=401 err="OAuth hunter2"', "hunter2"),
        ("error_14_hunter2", 'X-Api-Key: secret123\nstatus=401 err="error: 14 hunter2"', "hunter2"),
        ("error_notfound_hunter2", 'X-Api-Key: secret123\nstatus=401 err="error: NotFound hunter2"', "hunter2"),
        ("bare_path_auth_password", 'X-Api-Key: secret123\nstatus=401 err="error: /v1/auth/password"', "password"),
        ("bare_path_auth_hunter2", 'X-Api-Key: secret123\nstatus=401 err="error: /v1/auth/hunter2"', "hunter2"),
    ):
      with self.subTest(quoted_hardening_fail_closed=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        for out in (rt1, ss1, sv1, rd1):
          self.assertEqual(out, "X-Api-Key: [REDACTED]")
          self.assertNotIn(secret, out)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_string(ss1), ss1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    # 2. Benign controls: jwt, OAuth, gRPC colon codes/names, host=, lone compounds, safe bare paths.
    for label, phrase in (
        ("jwt_callback_path", "path=/v1/jwt/callback"),
        ("jwt_expired", "jwt expired"),
        ("invalid_jwt", "invalid jwt"),
        ("token_redacted_expired", "token [REDACTED] expired"),
        ("oauth_camel_token_expired", "OAuth token expired"),
        ("code_16_spaced", "code: 16"),
        ("code_16_unspaced", "code:16"),
        ("error_14", "error: 14"),
        ("error_14_unavailable", "error: 14 UNAVAILABLE"),
        ("error_notfound_camel", "error: NotFound"),
        ("error_not_found_snake", "error: not_found"),
        ("error_host_kv", "error: host=api.example.com"),
        ("error_401_unspaced", "error:401"),
        ("error_401_spaced", "error: 401"),
        ("lone_hmac_key", "hmac_key"),
        ("lone_session_id", "session_id"),
        ("lone_api_key_dash", "api-key"),
        ("lone_key_id", "key_id"),
        ("lone_camel_session_id", "SessionId"),
        ("bare_path_auth_callback", "error: /v1/auth/callback"),
        ("bare_path_health", "error: /v1/health"),
    ):
      with self.subTest(quoted_hardening_benign=label):
        raw = f'X-Api-Key: secret123\nstatus=401 err="{phrase}"'
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        for out in (rt1, ss1, sv1, rd1):
          self.assertIn(phrase, out)
          self.assertNotIn("secret123", out)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_string(ss1), ss1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    # 3. Mid-line sibling headers, commented schemes, and obs-fold line-3 continuations.
    for label, raw, expected, forbidden in (
        ("token_scheme_midline_host", "Authorization: Token\nXYZ123 Host: example.com", "Authorization: [REDACTED]", ("XYZ123", "example.com")),
        ("bearer_comment_midline_info", "Authorization: Bearer # comment\nXYZ123 [INFO] code=200", "Authorization: [REDACTED]", ("XYZ123", "code=200")),
        ("bearer_scheme_midline_host", "Authorization: Bearer\nXYZ123 Host: example.com", "Authorization: [REDACTED]", ("XYZ123", "example.com")),
        ("bearer_obsfold_after_warn", "Authorization: Bearer tok1\nXYZ123 [WARN] failed\n  secret_tail_999", "Authorization: [REDACTED]", ("tok1", "XYZ123", "secret_tail_999")),
        ("xapi_obsfold_after_host", "X-Api-Key: part1\nXYZ123 Host: example.com\n  secret_tail_999", "X-Api-Key: [REDACTED]", ("part1", "XYZ123", "secret_tail_999")),
    ):
      with self.subTest(midline_obsfold_idemp=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        for out in (rt1, ss1, sv1, rd1):
          self.assertEqual(out, expected)
          for sec in forbidden:
            self.assertNotIn(sec, out)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_string(ss1), ss1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    # 4. Wrapped/punctuated/escaped Authorization Base64, deep ident= cap, tilde ident=, padded+unpadded retention.
    for label, raw in (
        ("bearer_quoted_b64", 'Authorization: Bearer "abcdef=="\nstatus=401 err="abcdef rejected"'),
        ("bearer_dot_b64", 'Authorization: Bearer abcdef==.\nstatus=401 err="abcdef rejected"'),
        ("bearer_escaped_quote_b64", 'Authorization: Bearer \\"abcdef==\\"\nstatus=401 err="abcdef rejected"'),
        ("bearer_padded_b64_exact", 'Authorization: Bearer abcdef==\nstatus=401 err="abcdef== rejected"'),
        ("deep_ident_eq_trunc", 'X-Api-Key: a=b=c=d=e=f=g=abcdef\nstatus=401 err="abcdef rejected"'),
        ("tilde_wrapped_ident_eq", 'X-Api-Key: ~prefix=abcdef~\nstatus=401 err="abcdef rejected"'),
    ):
      with self.subTest(wrapped_b64_and_deep_eq=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        for out in (rt1, ss1, sv1, rd1):
          self.assertNotIn("abcdef", out)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_string(ss1), ss1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    with self.subTest(extract_padded_and_unpadded="both_retained"):
      raw_b = "Bearer abcdef=="
      toks, trunc = sanitize._extract_header_secret_tokens(
          raw_b, 0, len(raw_b), header="authorization"
      )
      self.assertFalse(trunc)
      self.assertIn("abcdef==", toks)
      self.assertIn("abcdef", toks)
      raw_j = '{\\"Authorization\\": \\"Bearer abcdef==\\"}'
      j_s = raw_j.index("Bearer")
      toks_j, trunc_j = sanitize._extract_header_secret_tokens(
          raw_j, j_s, len(raw_j), header="authorization"
      )
      self.assertFalse(trunc_j)
      self.assertIn("abcdef==", toks_j)
      self.assertIn("abcdef", toks_j)

  def test_lone_compound_unspaced_colon_host_and_split_path_components(
      self,
  ) -> None:
    """Tightens lone-compound preservation to descriptive field names,
    recognizes unspaced safe hosts after diagnostic colons, and classifies
    quoted path segments via split compound components."""
    # 1. Non-descriptive slash/role/sensitive-pair compounds fail closed.
    for label, phrase, secret in (
        ("password_slash_admin", "password/admin", "admin"),
        ("password_slash_secret", "password/secret", "secret"),
        ("password_slash_root", "password/root", "root"),
        ("password_slash_password", "password/password", "password"),
        ("password_slash_token_lone", "password/token", "token"),
        ("password_slash_hunter2", "password/hunter2", "hunter2"),
        ("password_underscore_admin", "password_admin", "admin"),
        ("password_underscore_root", "password_root", "root"),
        ("password_dash_admin", "password-admin", "admin"),
        ("secret_underscore_admin", "secret_admin", "admin"),
        ("password_underscore_secret", "password_secret", "secret"),
        ("password_dash_password", "password-password", "password"),
        ("token_underscore_secret", "token_secret", "secret"),
        ("password_dot_admin", "password.admin", "admin"),
        ("secret_dot_key_lone", "secret.key", "secret.key"),
        ("status_kv_password_slash_admin", "status=401 password/admin", "admin"),
        ("status_kv_password_underscore_root", "status=401 password_root", "root"),
        ("admin_underscore_password_lone", "admin_password", "admin"),
        ("root_underscore_password_lone", "root_password", "root"),
        ("error_colon_localhost_hunter2", "error:localhost hunter2", "hunter2"),
        ("error_colon_host_hunter2", "error:api.example.com hunter2", "hunter2"),
        ("host_colon_api_hunter2", "host:api.example.com hunter2", "hunter2"),
        ("host_colon_spaced_hunter2", "host: hunter2", "hunter2"),
        ("host_colon_unspaced_hunter2", "host:hunter2", "hunter2"),
        ("password_colon_localhost", "password:localhost", "localhost"),
        ("password_space_error_localhost", "password error:localhost", "localhost"),
        ("password_space_hunter2_host", "password hunter2.com", "hunter2"),
        ("error_colon_secret_key", "error:secret.key", "secret.key"),
        ("error_spaced_secret_key", "error: secret.key", "secret.key"),
        ("host_spaced_secret_key", "host: secret.key", "secret.key"),
        ("host_kv_secret_key", "error: host=secret.key", "secret.key"),
        ("error_colon_secret_key_port", "error:secret.key:8080", "secret.key"),
        ("error_spaced_secret_key_port", "error: secret.key:8080", "secret.key"),
        ("error_spaced_localhost_port_hunter2", "error: localhost:8080 hunter2", "hunter2"),
        ("host_empty_rhs", "host:", "host:"),
        ("host_redacted_hunter2", "host:[REDACTED] hunter2", "hunter2"),
        ("error_colon_password_com", "error:password.com", "password.com"),
        ("camel_password_admin", "PasswordAdmin", "PasswordAdmin"),
        ("camel_password_root", "PasswordRoot", "PasswordRoot"),
        ("camel_password_secret", "PasswordSecret", "PasswordSecret"),
        ("camel_token_secret", "TokenSecret", "TokenSecret"),
        ("camel_password_password", "PasswordPassword", "PasswordPassword"),
        ("status_colon_localhost", "status:localhost", "localhost"),
        ("path_auth_hunter2", "path=/v1/auth/hunter2", "hunter2"),
        ("path_jwt_hunter2", "path=/v1/jwt/hunter2", "hunter2"),
        ("path_session_id_hunter2", "path=/v1/session_id/hunter2", "hunter2"),
        ("path_password_slash_admin", "path=/v1/password/admin", "admin"),
        ("path_password_underscore_admin", "path=/v1/password_admin", "admin"),
        ("path_password_underscore_secret", "path=/v1/password_secret", "secret"),
        ("path_auth_password", "path=/v1/auth/password", "password"),
        ("path_session_id_trailing_hunter2", "path=/v1/session_id hunter2", "hunter2"),
        ("path_session_id_admin", "path=/v1/session_id/admin", "admin"),
        ("path_token_root", "path=/v1/token/root", "root"),
        ("path_auth_hunter2_callback", "path=/v1/auth/hunter2_callback", "hunter2"),
        ("bare_path_session_id_hunter2", "error: /v1/session_id/hunter2", "hunter2"),
        ("bare_path_password_admin", "error: /v1/password_admin", "admin"),
    ):
      with self.subTest(fail_closed=label):
        raw = f'X-Api-Key: secret123\nstatus=401 err="{phrase}"'
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        for out in (rt1, ss1, sv1, rd1):
          self.assertEqual(out, "X-Api-Key: [REDACTED]")
          self.assertNotIn(secret, out)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_string(ss1), ss1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    # 2. Descriptive field identifiers, unspaced safe colon hosts, and split
    #    descriptive path segments stay preserved and idempotent.
    for label, phrase in (
        ("lone_session_id", "session_id"),
        ("lone_camel_session_id", "SessionId"),
        ("lone_key_id", "key_id"),
        ("lone_camel_key_id", "KeyId"),
        ("lone_hmac_key", "hmac_key"),
        ("lone_camel_hmac_key", "HmacKey"),
        ("lone_api_key_dash", "api-key"),
        ("lone_api_key_under", "api_key"),
        ("lone_camel_api_key", "ApiKey"),
        ("lone_access_token", "access_token"),
        ("lone_camel_access_token", "AccessToken"),
        ("lone_secret_key", "secret_key"),
        ("lone_camel_secret_key", "SecretKey"),
        ("lone_client_secret", "client_secret"),
        ("lone_camel_client_secret", "ClientSecret"),
        ("lone_auth_token", "auth_token"),
        ("lone_camel_auth_token", "AuthToken"),
        ("lone_refresh_token", "refresh_token"),
        ("lone_camel_refresh_token", "RefreshToken"),
        ("lone_signing_key", "signing_key"),
        ("lone_camel_signing_key", "SigningKey"),
        ("lone_private_key", "private_key"),
        ("lone_camel_private_key", "PrivateKey"),
        ("lone_token_id", "token_id"),
        ("lone_camel_token_id", "TokenId"),
        ("lone_api_key_id", "api_key_id"),
        ("unspaced_error_localhost", "error:localhost"),
        ("unspaced_error_api_host", "error:api.example.com"),
        ("unspaced_host_api_host", "host:api.example.com"),
        ("unspaced_error_localhost_port", "error:localhost:8080"),
        ("spaced_error_localhost_port", "error: localhost:8080"),
        ("spaced_host_api_host", "host: api.example.com"),
        ("spaced_host_localhost_port", "host: localhost:8080"),
        ("unspaced_host_localhost_port", "host:localhost:8080"),
        ("spaced_host_redacted", "host: [REDACTED]"),
        ("unspaced_host_redacted", "host:[REDACTED]"),
        ("unspaced_host_api_port", "host:api.example.com:443"),
        ("unspaced_error_ipv4_port", "error:127.0.0.1:8080"),
        ("unspaced_error_localhost_failed", "error:localhost:8080 failed"),
        ("path_v1_session_id", "path=/v1/session_id"),
        ("path_v1_key_id", "path=/v1/key_id"),
        ("path_v1_camel_session_id", "path=/v1/SessionId"),
        ("path_v1_auth_callback", "path=/v1/auth/callback"),
        ("path_v1_jwt_callback", "path=/v1/jwt/callback"),
        ("path_v1_auth_login_callback", "path=/v1/auth/login_callback"),
        ("bare_path_v1_session_id", "error: /v1/session_id"),
        ("unspaced_bare_path_v1_session_id", "error:/v1/session_id"),
        ("bare_path_v1_key_id", "error: /v1/key_id"),
    ):
      with self.subTest(benign_preserved=label):
        raw = f'X-Api-Key: secret123\nstatus=401 err="{phrase}"'
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        for out in (rt1, ss1, sv1, rd1):
          self.assertIn(f'err="{phrase}"', out)
          self.assertNotIn("secret123", out)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_string(ss1), ss1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)

    # 3. Stripping the leading errors.log UTC timestamp prevents short digit
    #    secret probes from colliding with wall-clock microseconds.
    with self.subTest(errors_log_timestamp_strip="all_digit_probe"):
      import state as state_mod  # noqa: PLC0415

      raw_num = "Cookie: a=" + ("1" * 66) + "\n222222222222!; c=SECRET_VALUE_999"
      with tempfile.TemporaryDirectory(prefix="bqaa_ts_strip_") as td:
        state_mod.append_error_log(td, raw_num)
        log_txt = (Path(td) / "errors.log").read_text(encoding="utf-8")
        # Simulate a wall-clock microsecond timestamp containing '1111'.
        forced_ts = re.sub(
            r"^\[[^\]]+\]", "[2026-12-09T03:38:10.111136Z]", log_txt, flags=re.M
        )
        self.assertIn("1111", forced_ts)
        log_body = re.sub(r"^\[[^\]]+\]\s*", "", forced_ts, flags=re.M)
        self.assertNotIn("1111", log_body)
        self.assertIn("c=[REDACTED]", log_body)

  def test_post_diag_tail_hardening_status_lookahead_linear_scaling_and_row_prepositions(
      self,
  ) -> None:
    """Hardens post-diagnostic KV tail validation, adds status-line next-line
    secret lookahead, enforces O(N) scaling on long repeated status=200 lines,
    unifies redact_diagnostic Pass-1/Pass-2 tail policy, tightens row-path
    prepositions/quoted tokens, and preserves cookie sibling & whitespace-blank
    idempotency."""
    import time as time_mod  # noqa: PLC0415

    # 1. Post-diagnostic KV tail validation fails closed on unknown words,
    #    bare prepositional nouns, copular/value verbs, bracket payloads, and
    #    unsafe non-sensitive HTTP headers.
    for label, raw, leaked in (
        ("unknown_word_letmein", "Authorization: Bearer [REDACTED] status=200 letmein request completed", ("letmein",)),
        ("unknown_word_triple", "Authorization: Bearer [REDACTED] status=200 hunter letmein foobar", ("hunter", "letmein", "foobar")),
        ("unknown_word_gibberish", "Authorization: Bearer [REDACTED] status=200 qzmxnwpkvlrbty normal prose", ("qzmxnwpkvlrbty",)),
        ("bare_prep_noun_pair", "Authorization: Bearer [REDACTED] status=200 sandbox cache", ("sandbox", "cache")),
        ("copular_bare_prep_noun", "Authorization: Bearer [REDACTED] status=200 is sandbox", ("sandbox",)),
        ("info_host_bare_prep_noun", "Authorization: Bearer [REDACTED] status=200 [INFO] Host: example.com sandbox", ("sandbox",)),
        ("info_done_status_bare_prep_noun", "Authorization: Bearer [REDACTED] status=200 [INFO] done status=401 sandbox", ("sandbox",)),
        ("value_is_secret", "Authorization: Bearer [REDACTED] status=200 value is letmein", ("letmein",)),
        ("replaced_with_secret", "Authorization: Bearer [REDACTED] status=200 replaced with letmein", ("letmein",)),
        ("bracket_log_payload", "Authorization: Bearer [REDACTED] status=200 [INFO:supersecret_token_123] ok", ("supersecret_token_123",)),
        ("mime_param_secret", "Authorization: Bearer [REDACTED] status=200 Content-Type: application/json;k=mysecret999", ("mysecret999",)),
        ("server_header_secret", "Authorization: Bearer [REDACTED] status=200 Server: SuperSecret123/MyPass999", ("SuperSecret123", "MyPass999")),
        ("location_header_secret", "Authorization: Bearer [REDACTED] status=200 Location: a/SuperSecret999", ("SuperSecret999",)),
        ("host_digits_secret", "Authorization: Bearer [REDACTED] status=200 Host: supersecret123.example.com", ("supersecret123",)),
        ("host_underscore_secret", "Authorization: Bearer [REDACTED] status=200 Host: super_secret_999", ("super_secret_999",)),
        ("host_single_label_secret", "Authorization: Bearer [REDACTED] status=200 Host: letmein", ("letmein",)),
    ):
      with self.subTest(post_diag_fail_closed=label):
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(rd1, "Authorization: [REDACTED]")
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)
        for sec in leaked:
          self.assertNotIn(sec, rd1)

    # 2. Audited diagnostic prose, clean log tags, safe Host/Content-Type, and
    #    sibling sensitive headers stay preserved and idempotent on redact_diagnostic.
    for label, raw, expected_rd in (
        ("normal_prose", "Authorization: Bearer\nletmein status=200\nnormal prose line", "Authorization: Bearer [REDACTED] status=200 normal prose line"),
        ("upstream_timeout", "Authorization: Bearer\nletmein status=200\nupstream timeout exceeded", "Authorization: Bearer [REDACTED] status=200 upstream timeout exceeded"),
        ("info_completed", "Authorization: Bearer\nletmein status=200\n[INFO] request completed cleanly", "Authorization: Bearer [REDACTED] status=200 [INFO] request completed cleanly"),
        ("host_example", "Authorization: Bearer\nletmein status=200\nHost: example.com", "Authorization: Bearer [REDACTED] status=200 Host: example.com"),
        ("host_api_example", "Authorization: Bearer\nletmein status=200\nHost: api.example.com", "Authorization: Bearer [REDACTED] status=200 Host: api.example.com"),
        ("host_localhost_port", "Authorization: Bearer\nletmein status=200\nHost: localhost:8080", "Authorization: Bearer [REDACTED] status=200 Host: localhost:8080"),
        ("host_ipv4_port", "Authorization: Bearer\nletmein status=200\nHost: 127.0.0.1:8080", "Authorization: Bearer [REDACTED] status=200 Host: 127.0.0.1:8080"),
        ("content_type_json", "Authorization: Bearer\nletmein status=200\nContent-Type: application/json", "Authorization: Bearer [REDACTED] status=200 Content-Type: application/json"),
        ("content_type_charset", "Authorization: Bearer\nletmein status=200\nContent-Type: application/json;charset=utf-8", "Authorization: Bearer [REDACTED] status=200 Content-Type: application/json;charset=utf-8"),
        ("info_done", "Authorization: Bearer\nletmein status=200\n[INFO] done", "Authorization: Bearer [REDACTED] status=200 [INFO] done"),
        ("info_sibling_auth", "Authorization: Bearer\nletmein status=200\n[INFO] Authorization: Bearer secret2", "Authorization: Bearer [REDACTED] status=200 [INFO] Authorization: Bearer [REDACTED]"),
        ("host_then_x_api_key", "Authorization: Bearer\nletmein status=200\nHost: example.com\nX-Api-Key: secret2", "Authorization: Bearer [REDACTED] status=200 Host: example.com X-Api-Key: [REDACTED]"),
        ("sibling_auth", "Authorization: Bearer\nletmein status=200\nAuthorization: Bearer secret2", "Authorization: Bearer [REDACTED] status=200 Authorization: Bearer [REDACTED]"),
        ("blank_line_normal_prose", "Authorization: Bearer\nletmein status=200\n\nnormal prose line", "Authorization: Bearer [REDACTED] status=200 normal prose line"),
        ("chained_status_401", "Authorization: Bearer\nletmein status=200\nstatus=401", "Authorization: Bearer [REDACTED] status=200 status=401"),
        ("comma_status200_normal_prose", "X-Api-Key: TOKEN:\nletmein, status=200\nnormal prose line", "X-Api-Key: [REDACTED], status=200 normal prose line"),
        ("whitespace_blank_line", "Authorization: Bearer\nletmein status=200\n   \nnormal prose line", "Authorization: Bearer [REDACTED] status=200 normal prose line"),
    ):
      with self.subTest(post_diag_benign=label):
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)
        for sec in ("letmein", "secret2"):
          self.assertNotIn(sec, rd1)

    with self.subTest(whitespace_blank_row="auth_bearer_ws_blank"):
      raw_ws = "Authorization: Bearer\nletmein status=200\n   \nnormal prose line"
      rt1 = sanitize.redact_text(raw_ws)
      self.assertEqual(rt1, "Authorization: Bearer\n[REDACTED] status=200\n   \nnormal prose line")
      self.assertEqual(sanitize.redact_text(rt1), rt1)

    # 3. Status-line next-line lookahead fails closed when followed by a secret
    #    or obs-fold, while preserving standalone status lines on row paths.
    for label, raw, expected_rt, expected_rd, leaked in (
        ("xak_part1_status_letmein", "X-Api-Key: part1\nTOKEN: validation succeeded\nletmein", "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]", ("part1", "letmein")),
        ("auth_bearer_status_password", "Authorization: Bearer\nTOKEN: validation succeeded\nPASSWORD: hunter2", "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("hunter2",)),
        ("xak_part1_status_obsfold", "X-Api-Key: part1\nTOKEN: validation succeeded\n  indented_secret", "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]", ("part1", "indented_secret")),
        ("xak_empty_status_obsfold", "X-Api-Key:\nTOKEN: validation succeeded\n  indented_secret", "X-Api-Key:\n[REDACTED]", "X-Api-Key: [REDACTED]", ("indented_secret",)),
        ("xak_empty_status_letmein", "X-Api-Key:\nTOKEN: validation succeeded\nletmein", "X-Api-Key:\n[REDACTED]", "X-Api-Key: [REDACTED]", ("letmein",)),
        ("xak_part1_chained_status_letmein", "X-Api-Key: part1\nTOKEN: validation succeeded\nSESSION: operation completed successfully\nletmein", "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]", ("part1", "letmein")),
        ("xak_empty_chained_status_letmein", "X-Api-Key:\nTOKEN: validation succeeded\nSESSION: operation completed successfully\nletmein", "X-Api-Key:\n[REDACTED]", "X-Api-Key: [REDACTED]", ("letmein",)),
        ("auth_bearer_chained_status_password", "Authorization: Bearer\nTOKEN: validation succeeded\nSESSION: operation completed successfully\nPASSWORD: hunter2", "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("hunter2",)),
        ("auth_bearer_chained_status_letmein", "Authorization: Bearer\nTOKEN: validation succeeded\nSESSION: operation completed successfully\nletmein", "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("letmein",)),
        ("proxy_auth_basic_chained_status_letmein", "Proxy-Authorization: Basic\nTOKEN: validation succeeded\nSESSION: operation completed successfully\nletmein", "Proxy-Authorization: [REDACTED]", "Proxy-Authorization: [REDACTED]", ("letmein",)),
        ("xak_part1_chained_status_obsfold", "X-Api-Key: part1\nTOKEN: validation succeeded\nSESSION: operation completed successfully\n  secret_tail_999", "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]", ("part1", "secret_tail_999")),
    ):
      with self.subTest(status_lookahead_masked=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(rt1, expected_rt)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(ss1, expected_rt)
        self.assertEqual(sanitize.sanitize_string(ss1), ss1)
        self.assertEqual(sv1, expected_rt)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)
        for sec in leaked:
          self.assertNotIn(sec, rt1)
          self.assertNotIn(sec, rd1)

    for label, raw, expected_rt in (
        ("xak_status_eof", "X-Api-Key: part1\nTOKEN: validation succeeded", "X-Api-Key: [REDACTED]\nTOKEN: validation succeeded"),
        ("xak_status_host", "X-Api-Key: part1\nTOKEN: validation succeeded\nHost: example.com", "X-Api-Key: [REDACTED]\nTOKEN: validation succeeded\nHost: example.com"),
        ("xak_chained_status_eof", "X-Api-Key: part1\nTOKEN: validation succeeded\nSESSION: operation completed successfully", "X-Api-Key: [REDACTED]\nTOKEN: validation succeeded\nSESSION: operation completed successfully"),
    ):
      with self.subTest(status_lookahead_preserved=label):
        rt1 = sanitize.redact_text(raw)
        self.assertEqual(rt1, expected_rt)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_string(raw), expected_rt)
        self.assertEqual(sanitize.sanitize_value({"m": raw})["m"], expected_rt)

    # 4. Symbol-credential gating, prev_follow_cred_wrap propagation, and
    #    unified Pass-1/Pass-2 redact_diagnostic rejection of non-allowlisted tails.
    for label, raw, expected_rt, expected_rd, leaked in (
        ("symbol_cred_line4", "X-Api-Key:\nTOKEN:\ntok1 status=200\np@ssword", "X-Api-Key:\n[REDACTED]", "X-Api-Key: [REDACTED]", ("tok1", "p@ssword")),
        ("follow_cred_fallback", "Authorization: Bearer abc\nSecretKey is letmein status=200\nfallback supersecret123", "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("abc", "letmein", "supersecret123")),
        ("follow_cred_retry", "Proxy-Authorization: Bearer abc\nSecretKey is letmein status=200\nretry supersecret123", "Proxy-Authorization: [REDACTED]", "Proxy-Authorization: [REDACTED]", ("abc", "letmein", "supersecret123")),
        ("follow_cred_token", "X-Api-Key: part1\nSecretKey is letmein status=200\nToken supersecret123", "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]", ("part1", "letmein", "supersecret123")),
    ):
      with self.subTest(symbol_and_follow_cred=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(rt1, expected_rt)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(ss1, expected_rt)
        self.assertEqual(sv1, expected_rt)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)
        for sec in leaked:
          self.assertNotIn(sec, rt1)
          self.assertNotIn(sec, rd1)

    for label, tail_line, leaked in (
        ("please_use_secret", "please use supersecret123", ("supersecret123",)),
        ("my_rawsecret_value", "my rawsecret value", ("rawsecret",)),
        ("symbol_p_at_ssword", "p@ssword", ("p@ssword",)),
        ("host_letmein", "Host: letmein", ("letmein",)),
        ("content_type_invalid", "Content-Type: invalid", ("invalid",)),
        ("info_user_letmein", "[INFO] user: letmein", ("letmein",)),
        ("use_letmein", "use letmein", ("letmein",)),
        ("alpha_beta", "alpha beta", ("alpha",)),
        ("token_expired", "TOKEN: expired", ("expired",)),
        ("retry_3_times", "retry 3 times", ("retry",)),
        ("secretkey_missing_sandbox", "SecretKey is missing in sandbox", ("sandbox",)),
    ):
      with self.subTest(rd_unified_unsafe_tail=label):
        raw = f"X-Api-Key:\nTOKEN:\nletmein status=200\n{tail_line}"
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(rd1, "X-Api-Key: [REDACTED]")
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)
        for sec in ("letmein",) + leaked:
          self.assertNotIn(sec, rd1)

    # 5. Row-path prepositions ("with" removed, "to" gated on directional verbs),
    #    1-noun prepositional budget, quoted/backticked Bearer tokens, and
    #    unquoted/regular-case colon status words.
    for label, raw, expected_rt, leaked in (
        ("with_cache_masked", "X-Api-Key: part1\nSecretKey is configured with cache", "X-Api-Key: [REDACTED]", ("part1", "cache")),
        ("set_to_sandbox_masked", "X-Api-Key: part1\nSecretKey is set to sandbox", "X-Api-Key: [REDACTED]", ("part1", "sandbox")),
        ("prep_noun_budget_overflow", "X-Api-Key: part1\nSecretKey is missing in sandbox cache staging prod", "X-Api-Key: [REDACTED]", ("part1", "sandbox", "staging")),
        ("prep_env_no_exempt", "X-Api-Key: part1\nSecretKey is missing in env sandbox", "X-Api-Key: [REDACTED]", ("part1", "sandbox")),
        ("quoted_bearer_rotated", 'Authorization: Bearer\n"letmein" rotated by scheduler', "Authorization: [REDACTED]", ("letmein",)),
        ("backtick_bearer_loaded", "Authorization: Bearer\n`letmein` loaded from cache", "Authorization: [REDACTED]", ("letmein",)),
        ("quoted_colon_status_active", 'X-Api-Key: part1\nTOKEN: "active"', "X-Api-Key: [REDACTED]", ("part1", "active")),
        ("mixed_case_colon_status", "X-Api-Key: part1\nAPI_KEY: AcTiVe", "X-Api-Key: [REDACTED]", ("part1", "AcTiVe")),
    ):
      with self.subTest(row_prep_and_quote_masked=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(rt1, expected_rt)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(ss1, expected_rt)
        self.assertEqual(sv1, expected_rt)
        self.assertEqual(rd1, expected_rt)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)
        for sec in leaked:
          self.assertNotIn(sec, rt1)
          self.assertNotIn(sec, rd1)

    for label, raw, expected_rt in (
        ("connect_to_sandbox_preserved", "X-Api-Key: part1\nSecretKey failed to connect to sandbox", "X-Api-Key: [REDACTED]\nSecretKey failed to connect to sandbox"),
        ("defaults_to_none_preserved", "X-Api-Key: part1\nSecretKey defaults to none", "X-Api-Key: [REDACTED]\nSecretKey defaults to none"),
        ("in_the_local_sandbox_preserved", "X-Api-Key: part1\nSecretKey is missing in the local sandbox", "X-Api-Key: [REDACTED]\nSecretKey is missing in the local sandbox"),
        ("in_the_production_env_preserved", "X-Api-Key: part1\nSecretKey is missing in the production environment", "X-Api-Key: [REDACTED]\nSecretKey is missing in the production environment"),
    ):
      with self.subTest(row_prep_benign_preserved=label):
        rt1 = sanitize.redact_text(raw)
        self.assertEqual(rt1, expected_rt)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_string(raw), expected_rt)
        self.assertEqual(sanitize.sanitize_value({"m": raw})["m"], expected_rt)

    # 6. Cookie sibling clamping idempotency.
    for label, raw, expected_rd, leaked in (
        ("cookie_status_sibling_auth", "Cookie: sid=secret1\nstatus=200\nAuthorization: Bearer tok2", "Cookie: sid=[REDACTED] status=200 Authorization: [REDACTED]", ("secret1", "tok2")),
        ("xak_then_raw_cookie", "X-Api-Key: secret1\nCookie: rawtoken", "X-Api-Key: [REDACTED] Cookie: [REDACTED]", ("secret1", "rawtoken")),
    ):
      with self.subTest(cookie_sibling_idemp=label):
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)
        for sec in leaked:
          self.assertNotIn(sec, rd1)

    # 6b. Secret tokens reflected into line-3/4 diagnostic IDs/messages fail
    #     closed on redact_diagnostic as well as row paths.
    for label, raw, expected_rd, leaked in (
        ("xak_token_reflected_trace_id", "X-Api-Key:\nTOKEN:\ndeadbeefcafebabe status=200\ntrace_id=deadbeefcafebabe", "X-Api-Key: [REDACTED]", ("deadbeefcafebabe",)),
        ("xak_secretkey_reflected_trace_id", "X-Api-Key: part1\nSecretKey is deadbeefcafebabe status=200\ntrace_id=deadbeefcafebabe", "X-Api-Key: [REDACTED]", ("part1", "deadbeefcafebabe")),
        ("set_cookie_reflected_trace_id", "Set-Cookie: sid=1;\nTOKEN:\ndeadbeefcafebabe status=200\ntrace_id=deadbeefcafebabe", "Set-Cookie: sid=[REDACTED]; [REDACTED]", ("deadbeefcafebabe",)),
        ("xak_token_reflected_request_id", "X-Api-Key:\nTOKEN:\ndeadbeefcafebabe status=200\nrequest_id=deadbeefcafebabe", "X-Api-Key: [REDACTED]", ("deadbeefcafebabe",)),
        ("xak_token_reflected_quoted_msg", 'X-Api-Key:\nTOKEN:\ndeadbeefcafebabe status=200\nmsg="deadbeefcafebabe"', "X-Api-Key: [REDACTED]", ("deadbeefcafebabe",)),
    ):
      with self.subTest(reflected_secret_diag_id=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(ss1, rt1)
        self.assertEqual(sv1, rt1)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=500), rd1)
        for sec in leaked:
          self.assertNotIn(sec, rt1)
          self.assertNotIn(sec, rd1)

    # 7. Deterministic O(N) work-counter scaling on repeated inline status=200
    #    tokens before a long line-3 tail (8 KB vs 32 KB: 4x payload growth
    #    must stay strictly O(1) in line-3 lookahead calls and linear in time)
    #    plus non-vacuous redact_diagnostic post-diag tail cache scaling.
    for label, prefix in (
        ("auth_bearer_8kb_vs_32kb", "Authorization: Bearer\ntok"),
        ("xak_token_8kb_vs_32kb", "X-Api-Key:\nTOKEN:\ntok"),
    ):
      with self.subTest(linear_scaling=label):
        orig_row_cont = sanitize._is_row_unindented_header_cont
        orig_post_diag = sanitize._is_valid_post_diag_kv_tail
        work_chars_rt: list[int] = []
        for n_kv, n_the in ((370, 1024), (1490, 4096)):
          payload = (
              prefix
              + (" status=200" * n_kv)
              + " badtok\nSecretKey is "
              + ("the " * n_the)
          )
          rt_counter = [0, 0]

          def _count_row_cont(
              txt: str,
              c_start: int,
              l_stop: int,
              hdr: str,
              **kw: object,
          ) -> bool:
            rt_counter[0] += 1
            rt_counter[1] += max(0, l_stop - c_start)
            return orig_row_cont(txt, c_start, l_stop, hdr, **kw)

          t0 = time_mod.perf_counter()
          with mock.patch.object(
              sanitize, "_is_row_unindented_header_cont", side_effect=_count_row_cont
          ):
            rt1 = sanitize.redact_text(payload)
          rt_elapsed = time_mod.perf_counter() - t0
          self.assertLess(rt_elapsed, 2.0)
          self.assertGreater(rt_counter[0], 0)
          self.assertLessEqual(rt_counter[0], 10)
          work_chars_rt.append(rt_counter[1])
          self.assertNotIn("badtok", rt1)
          self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertLessEqual(
            work_chars_rt[1] / max(1, work_chars_rt[0]),
            6.0,
            f"Non-linear line-3 lookahead work on redact_text: {work_chars_rt}",
        )
        work_chars_rd: list[int] = []
        for n_blocks in (16, 64):
          rd_block = f"{prefix} status=200\nHost: letmein.example.com"
          rd_payload = "\x00".join([rd_block] * n_blocks)
          rd_counter = [0, 0]

          def _count_post_diag(
              txt: str,
              s_pos: int,
              e_pos: int,
              **kw: object,
          ) -> bool:
            rd_counter[0] += 1
            rd_counter[1] += max(0, e_pos - s_pos)
            return orig_post_diag(txt, s_pos, e_pos, **kw)

          t0 = time_mod.perf_counter()
          with mock.patch.object(
              sanitize, "_is_valid_post_diag_kv_tail", side_effect=_count_post_diag
          ):
            rd1 = sanitize.redact_diagnostic(rd_payload, max_chars=0)
          rd_elapsed = time_mod.perf_counter() - t0
          self.assertLess(rd_elapsed, 2.0)
          self.assertGreater(rd_counter[0], 0)
          self.assertLessEqual(rd_counter[0], 10)
          work_chars_rd.append(rd_counter[1])
          self.assertNotIn("letmein", rd1)
          self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=0), rd1)
        self.assertLessEqual(
            work_chars_rd[1] / max(1, work_chars_rd[0]),
            6.0,
            f"Non-linear post-diag tail work on redact_diagnostic: {work_chars_rd}",
        )

  def test_mime_allowlist_status_unicode_multiline_rd_latch_cookie_parity_and_host_labels(
      self,
  ) -> None:
    """Enforces explicit lowercase MIME subtype allowlisting with RFC 9110
    spaced charset support, threads reflected secrets and Unicode/list-marker
    prefixes into status-line lookahead, latches multi-line diagnostic
    absorption across sibling headers and blank lines, aligns Cookie Pass-2
    post-diagnostic tails, tightens row-path prepositions and quoted Bearer
    continuations, preserves all-caps status OK, and allows cloud region host
    labels while rejecting arbitrary subdomains."""
    # 1. Explicit lowercase MIME subtype allowlist + RFC 9110 spaced charset.
    for label, raw, leaked in (
        ("mime_mixed_case_secret", "Authorization: Bearer [REDACTED] status=200 Content-Type: application/SuperSecretToken999", ("SuperSecretToken999",)),
        ("mime_sk_proj_secret", "Authorization: Bearer [REDACTED] status=200 Content-Type: application/sk-proj-abc1234567890abcdef", ("sk-proj-abc1234567890abcdef",)),
        ("mime_spaced_param_secret", "Authorization: Bearer [REDACTED] status=200 Content-Type: application/json; k=mysecret999", ("mysecret999",)),
        ("host_unknown_subdomain", "Authorization: Bearer [REDACTED] status=200 Host: letmein.example.com", ("letmein",)),
    ):
      with self.subTest(mime_and_host_masked=label):
        rd1 = sanitize.redact_diagnostic(raw, max_chars=2000)
        self.assertEqual(rd1, "Authorization: [REDACTED]")
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)
        for sec in leaked:
          self.assertNotIn(sec, rd1)

    for label, raw, expected_rd in (
        ("mime_rfc9110_spaced_charset", "Authorization: Bearer\nletmein status=200\nContent-Type: application/json; charset=utf-8", "Authorization: Bearer [REDACTED] status=200 Content-Type: application/json; charset=utf-8"),
        ("host_gcp_region", "Authorization: Bearer\nletmein status=200\nHost: us-east1.googleapis.com", "Authorization: Bearer [REDACTED] status=200 Host: us-east1.googleapis.com"),
        ("host_gcp_aiplatform_region", "Authorization: Bearer\nletmein status=200\nHost: us-central1-aiplatform.googleapis.com", "Authorization: Bearer [REDACTED] status=200 Host: us-central1-aiplatform.googleapis.com"),
        ("host_aws_region", "Authorization: Bearer\nletmein status=200\nHost: eu-west-1.amazonaws.com", "Authorization: Bearer [REDACTED] status=200 Host: eu-west-1.amazonaws.com"),
    ):
      with self.subTest(mime_and_host_preserved=label):
        rd1 = sanitize.redact_diagnostic(raw, max_chars=2000)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)
        self.assertNotIn("letmein", rd1)

    # 2. Status-line lookahead with reflected secret tokens, Unicode NBSP
    #    before ':', and list-prefixed status lines.
    for label, raw, expected_rt, expected_rd, leaked in (
        ("status_reflected_trace_id", "X-Api-Key: deadbeefcafebabe\nTOKEN: validation succeeded\ntrace_id=deadbeefcafebabe", "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]", ("deadbeefcafebabe",)),
        ("status_nbsp_colon", "X-Api-Key: part1\nTOKEN\u00a0: validation succeeded\nletmein", "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]", ("part1", "letmein")),
        ("list_status_obsfold", "X-Api-Key:\n- TOKEN: validation succeeded\n  indented_secret", "X-Api-Key:\n[REDACTED]", "X-Api-Key: [REDACTED]", ("indented_secret",)),
        ("list_status_dash_secret", "X-Api-Key:\n- TOKEN: validation succeeded\n- letmein", "X-Api-Key:\n[REDACTED]", "X-Api-Key: [REDACTED]", ("letmein",)),
    ):
      with self.subTest(status_lookahead_hardening=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=2000)
        self.assertEqual(rt1, expected_rt)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(ss1, expected_rt)
        self.assertEqual(sv1, expected_rt)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)
        for sec in leaked:
          self.assertNotIn(sec, rt1)
          self.assertNotIn(sec, rd1)

    # 3. Multi-line absorb_next_line_rd latch, sibling sensitive header tail
    #    continuity, and Cookie Pass-2 post-diag parity.
    for label, raw, expected_rd, leaked in (
        ("secretkey_info_secret", "X-Api-Key: part1\nSecretKey is letmein status=200\n[INFO] user: supersecret123", "X-Api-Key: [REDACTED]", ("part1", "letmein", "supersecret123")),
        ("multiline_prose_then_info_secret", "X-Api-Key:\nTOKEN:\nletmein status=200\nnormal prose line\n[INFO] user: supersecret123", "X-Api-Key: [REDACTED]", ("letmein", "supersecret123")),
        ("multiline_prose_blank_secret", "X-Api-Key:\nTOKEN:\nletmein status=200\nnormal prose line\n\nsecret999", "X-Api-Key: [REDACTED]", ("letmein", "secret999")),
        ("sibling_auth_then_host_secret", "Authorization: Bearer\nletmein status=200\nAuthorization: Bearer secret2\nHost: letmein", "Authorization: [REDACTED]", ("letmein", "secret2")),
        ("sibling_auth_then_use_secret", "Authorization: Bearer\nletmein status=200\nAuthorization: Bearer secret2\nuse letmein", "Authorization: [REDACTED]", ("letmein", "secret2")),
        ("sibling_auth_then_empty_xak", "Authorization: Bearer\nletmein status=200\nAuthorization: Bearer secret2\nX-Api-Key:", "Authorization: [REDACTED]", ("letmein", "secret2")),
        ("sibling_auth_then_server_hdr", "Authorization: Bearer\nletmein status=200\nAuthorization: Bearer secret2\nX-Api-Key: secret2\nServer: nginx/1.25", "Authorization: [REDACTED]", ("letmein", "secret2")),
        ("bare_scheme_eof_after_status", "X-Api-Key:\nletmein status=200\nAuthorization: Bearer", "X-Api-Key: [REDACTED]", ("letmein",)),
        ("empty_xak_then_info_letmein", "Authorization: Bearer\nletmein status=200\nX-Api-Key:\n[INFO] normal prose\nletmein", "Authorization: [REDACTED]", ("letmein",)),
        ("empty_xak_then_blank_secret", "Authorization: Bearer\nletmein status=200\nX-Api-Key:\n\nsecret999", "Authorization: [REDACTED]", ("letmein", "secret999")),
        ("sibling_xak_then_host_no_kv", "Authorization: Bearer\nletmein status=200\nX-Api-Key: part1\nHost: api.example.com", "Authorization: [REDACTED]", ("letmein", "part1")),
        ("sibling_cookie_then_host_no_kv", "Authorization: Bearer\nletmein status=200\nCookie: sid=secret2\nHost: api.example.com", "Authorization: [REDACTED]", ("letmein", "secret2")),
        ("sibling_setcookie_then_host_no_kv", "Authorization: Bearer\nletmein status=200\nSet-Cookie: sid=secret2; Path=/\nHost: api.example.com", "Authorization: [REDACTED]", ("letmein", "secret2")),
        ("cookie_inline_status_then_host", "Cookie: sid=secret1 status=200\nHost: example.com", "Cookie: sid=[REDACTED]", ("secret1",)),
        ("cookie_wrapped_inline_status_then_host", "Cookie:\nsid=secret1 status=200\nHost: example.com", "Cookie: sid=[REDACTED]", ("secret1",)),
        ("cookie_status_then_unsafe_host", "Cookie: sid=secret1\nstatus=200\nHost: letmein.example.com", "Cookie: sid=[REDACTED]", ("secret1", "letmein")),
        ("setcookie_status_then_unsafe_host", "Set-Cookie:\nsid=secret1; Path=/; HttpOnly\nstatus=200\nHost: letmein.example.com", "Set-Cookie: sid=[REDACTED]; Path=/; [REDACTED]", ("secret1", "letmein")),
        ("auth_value_status_then_unsafe_mime", "Authorization: Bearer secret1\nstatus=200\nContent-Type: application/SuperSecretToken999", "Authorization: [REDACTED]", ("secret1", "SuperSecretToken999")),
        ("cookie_status_host_idemp", "Cookie: sid=secret1\nstatus=200\nHost: example.com", "Cookie: sid=[REDACTED] status=200 Host: example.com", ("secret1",)),
        ("cookie_status_prose_idemp", "Cookie: sid=secret1\nstatus=200\nnormal prose line", "Cookie: sid=[REDACTED] status=200 normal prose line", ("secret1",)),
        ("cookie_single_line_fail_closed", "Cookie: sid=[REDACTED] status=200 letmein", "Cookie: sid=[REDACTED]", ("letmein",)),
    ):
      with self.subTest(rd_latch_and_cookie_parity=label):
        rd1 = sanitize.redact_diagnostic(raw, max_chars=2000)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)
        for sec in leaked:
          self.assertNotIn(sec, rd1)

    with self.subTest(cookie_single_line_row_fail_closed="cookie_letmein"):
      raw_ck = "Cookie: sid=[REDACTED] status=200 letmein"
      rt1 = sanitize.redact_text(raw_ck)
      self.assertEqual(rt1, "Cookie: sid=[REDACTED]")
      self.assertEqual(sanitize.redact_text(rt1), rt1)

    # 4. Row-path prepositions (no defaults/fallback 'to', non-alnum clears
    #    prepositional budget), quoted/backticked Bearer tokens, and all-caps
    #    status OK preservation.
    for label, raw, expected_rt, leaked in (
        ("defaults_to_sandbox_obsfold", "X-Api-Key: part1\nSecretKey defaults to sandbox\n  indented_secret", "X-Api-Key: [REDACTED]", ("part1", "sandbox", "indented_secret")),
        ("arrow_clears_prep_budget", "X-Api-Key: part1\nSecretKey is missing in -> sandbox", "X-Api-Key: [REDACTED]", ("part1", "sandbox")),
        ("quoted_bearer_is_missing", 'Authorization: Bearer\n"letmein" is missing', "Authorization: [REDACTED]", ("letmein",)),
        ("status_then_quoted_is_missing", 'Authorization: Bearer\nTOKEN: validation succeeded\n"letmein" is missing', "Authorization: [REDACTED]", ("letmein",)),
        ("status_then_backtick_is_missing", "Authorization: Bearer\nTOKEN: validation succeeded\n`hunter2` is missing", "Authorization: [REDACTED]", ("hunter2",)),
        ("auth_dash_status_dash_secret", "Authorization: Bearer\n- TOKEN: validation succeeded\n- letmein", "Authorization: [REDACTED]", ("letmein",)),
        ("auth_star_status_star_secret", "Authorization: Bearer\n* TOKEN: validation succeeded\n* letmein", "Authorization: [REDACTED]", ("letmein",)),
        ("auth_plain_status_dash_secret", "Authorization: Bearer\nTOKEN: validation succeeded\n- letmein", "Authorization: [REDACTED]", ("letmein",)),
        ("auth_arrow_operator_obsfold", "Authorization: Bearer\nSecretKey is stored in -> sandbox\n  indented_secret", "Authorization: [REDACTED]", ("sandbox", "indented_secret")),
        ("all_caps_non_status_letmein", "X-Api-Key: part1\nTOKEN: LETMEIN", "X-Api-Key: [REDACTED]", ("part1", "LETMEIN")),
        ("all_caps_non_status_ab", "X-Api-Key: part1\nAPI_KEY: AB", "X-Api-Key: [REDACTED]", ("part1", "AB")),
        ("all_caps_non_status_vault", "X-Api-Key: part1\nAPI_KEY: VAULT", "X-Api-Key: [REDACTED]", ("part1", "VAULT")),
    ):
      with self.subTest(row_prep_quote_and_caps_masked=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=2000)
        self.assertEqual(rt1, expected_rt)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(ss1, expected_rt)
        self.assertEqual(sv1, expected_rt)
        self.assertEqual(rd1, expected_rt)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)
        for sec in leaked:
          self.assertNotIn(sec, rt1)
          self.assertNotIn(sec, rd1)

    with self.subTest(all_caps_status_ok_preserved="token_ok"):
      raw_ok = "X-Api-Key: part1\nTOKEN: OK"
      rt1 = sanitize.redact_text(raw_ok)
      self.assertEqual(rt1, "X-Api-Key: [REDACTED]\nTOKEN: OK")
      self.assertEqual(sanitize.redact_text(rt1), rt1)
      self.assertEqual(sanitize.sanitize_string(raw_ok), rt1)
      self.assertEqual(sanitize.sanitize_value({"m": raw_ok})["m"], rt1)

  def test_status_cache_keys_non_alnum_operators_cookie_semicolon_tails_and_diag_stop_latching(
      self,
  ) -> None:
    """Prevents status_step_cache poisoning across growing secret sets, avoids
    mid-line truncation on non-alnum operators, aligns list-prefixed status
    lines across row and diagnostic paths, preserves semicolon-bearing cookie
    post-diagnostic tails while arming inline cookie/Set-Cookie stops, validates
    trailing lines after wrapped sibling headers and all diagnostic-stop break
    sites, latches bare EOF headers across blank lines, masks unclosed leading
    quotes after Bearer, and keeps benign quoted lines after status lines
    idempotent on diagnostics."""
    # 1. Status-chain KV cache keying prevents stale empty-secret cache hits.
    raw_cache_poison = (
        "Authorization: Bearer\n"
        "[REDACTED] status=200 otp=deadbeefcafebabe\n"
        "TOKEN: validation succeeded\n"
        "trace_id=deadbeefcafebabe"
    )
    with self.subTest(status_step_cache_keying="reflected_otp_trace_id"):
      rt1 = sanitize.redact_text(raw_cache_poison)
      ss1 = sanitize.sanitize_string(raw_cache_poison)
      sv1 = sanitize.sanitize_value({"m": raw_cache_poison})["m"]
      rd1 = sanitize.redact_diagnostic(raw_cache_poison, max_chars=2000)
      for out in (rt1, ss1, sv1, rd1):
        self.assertEqual(out, "Authorization: [REDACTED]")
        self.assertNotIn("deadbeefcafebabe", out)
      self.assertEqual(sanitize.redact_text(rt1), rt1)
      self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)

    # 2. Non-alnum preposition-clearing operators never truncate mid-line in
    #    auth_scheme_only / secret_label_cont.
    for op in (
        ">",
        "~>",
        ">>",
        ";",
        ",",
        ".",
        "!",
        "?",
        "::",
        "...",
        "\\",
        "()",
        "[]",
        "{}",
        "||",
        "&&",
        "|",
        ":=",
    ):
      with self.subTest(non_alnum_operator=op):
        raw_op = (
            f"Authorization: Bearer\nSecretKey is stored in {op} sandbox\n"
            "  indented_secret"
        )
        rt1 = sanitize.redact_text(raw_op)
        ss1 = sanitize.sanitize_string(raw_op)
        sv1 = sanitize.sanitize_value({"m": raw_op})["m"]
        rd1 = sanitize.redact_diagnostic(raw_op, max_chars=2000)
        for out in (rt1, ss1, sv1, rd1):
          self.assertEqual(out, "Authorization: [REDACTED]")
          self.assertNotIn("sandbox", out)
          self.assertNotIn("indented_secret", out)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)

    # 3. List-prefixed status lines after value-bearing headers redact evenly
    #    across row and diagnostic paths.
    for label, raw_ls, expected_rt, expected_rd, leaked in (
        ("xak_dash_status", "X-Api-Key: part1\n- TOKEN: validation succeeded\n- letmein", "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]", ("part1", "letmein")),
        ("auth_star_status", "Authorization: Bearer secret1\n* TOKEN: validation succeeded\n* letmein", "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("secret1", "letmein")),
        ("cookie_dash_status", "Cookie: sid=secret1\n- TOKEN: validation succeeded\n- letmein", "Cookie: sid=[REDACTED]", "Cookie: sid=[REDACTED]", ("secret1", "letmein")),
        ("xak_plus_status", "X-Api-Key: part1\n+ TOKEN: validation succeeded\n+ letmein", "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]", ("part1", "letmein")),
        ("xak_gt_status", "X-Api-Key: part1\n> TOKEN: validation succeeded\n> letmein", "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]", ("part1", "letmein")),
        ("xak_pipe_status", "X-Api-Key: part1\n| TOKEN: validation succeeded\n| letmein", "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]", ("part1", "letmein")),
        ("xak_colon_status", "X-Api-Key: part1\n: TOKEN: validation succeeded\n: letmein", "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]", ("part1", "letmein")),
        ("cookie_semi_status_gt_secret", "Cookie: a=secret1;\nTOKEN: validation succeeded\n> letmein", "Cookie: a=[REDACTED];\n[REDACTED]", "Cookie: a=[REDACTED]; [REDACTED]", ("secret1", "letmein")),
    ):
      with self.subTest(list_status_value_bearing=label):
        rt1 = sanitize.redact_text(raw_ls)
        ss1 = sanitize.sanitize_string(raw_ls)
        sv1 = sanitize.sanitize_value({"m": raw_ls})["m"]
        rd1 = sanitize.redact_diagnostic(raw_ls, max_chars=2000)
        for out in (rt1, ss1, sv1):
          self.assertEqual(out, expected_rt)
        self.assertEqual(rd1, expected_rd)
        for sec in leaked:
          self.assertNotIn(sec, rt1)
          self.assertNotIn(sec, rd1)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)

    # 4. Cookie / Set-Cookie semicolon-bearing post-diagnostic tails stay
    #    Pass-2 idempotent, while inline cookie/Set-Cookie stops arm latching.
    for label, raw_ck, expected_rd, leaked in (
        ("cookie_ct_charset", "Cookie: sid=secret1\nstatus=200\nContent-Type: application/json; charset=utf-8", "Cookie: sid=[REDACTED] status=200 Content-Type: application/json; charset=utf-8", ("secret1",)),
        ("setcookie_ct_charset", "Set-Cookie: sid=secret1\nstatus=200\nContent-Type: application/json; charset=utf-8", "Set-Cookie: sid=[REDACTED] status=200 Content-Type: application/json; charset=utf-8", ("secret1",)),
        ("cookie_sibling_setcookie", "Cookie: sid=secret1\nstatus=200\nSet-Cookie: a=secret2; Path=/", "Cookie: sid=[REDACTED] status=200 Set-Cookie: a=[REDACTED]; Path=/", ("secret1", "secret2")),
        ("cookie_already_redacted_unsafe_host", "Cookie: sid=[REDACTED] status=200\nHost: letmein.example.com", "Cookie: sid=[REDACTED]", ("letmein",)),
        ("setcookie_inline_status_unsafe_host", "Set-Cookie: sid=secret1 status=200\nHost: letmein.example.com", "Set-Cookie: sid=[REDACTED]", ("secret1", "letmein")),
        ("cookie_inline_semi_unsafe_host", "Cookie: sid=secret1 status=200; method=GET\nHost: letmein.example.com", "Cookie: sid=[REDACTED]; method=[REDACTED]", ("secret1", "letmein")),
        ("cookie_already_redacted_safe_host", "Cookie: sid=[REDACTED] status=200\nHost: example.com", "Cookie: sid=[REDACTED] status=200 Host: example.com", ()),
    ):
      with self.subTest(cookie_semicolon_and_inline_stops=label):
        rd1 = sanitize.redact_diagnostic(raw_ck, max_chars=2000)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)
        for sec in leaked:
          self.assertNotIn(sec, rd1)

    # 5. Wrapped sibling preview continuity, armed diagnostic-stop break sites,
    #    bare EOF headers across blank lines, and benign quoted line after status.
    for label, raw_rd, expected_rd, leaked in (
        ("wrapped_sibling_unsafe_host", "Authorization: Bearer\nletmein status=200\nX-Api-Key:\nsecret2\nHost: letmein2.example.com", "Authorization: [REDACTED]", ("letmein", "secret2", "letmein2")),
        ("wrapped_sibling_status_host", "Authorization: Bearer\nletmein status=200\nX-Api-Key:\nstatus=200\nHost: api.example.com", "Authorization: [REDACTED]", ("letmein",)),
        ("secret_label_diag_stop_unsafe", "X-Api-Key:\nTOKEN:\nstatus=200\nHost: letmein.example.com", "X-Api-Key: [REDACTED]", ("letmein",)),
        ("auth_bearer_diag_stop_unsafe", "Authorization: Bearer\nstatus=200\nHost: letmein.example.com", "Authorization: [REDACTED]", ("letmein",)),
        ("yaml_star_diag_stop_unsafe", "X-Api-Key:\n* secret1\n* status=200\nHost: letmein.example.com", "X-Api-Key: [REDACTED]", ("secret1", "letmein")),
        ("cookie_param_cont_unsafe", "Cookie: a=secret1;\nb=secret2 status=200\nHost: letmein.example.com", "Cookie: a=[REDACTED]; b=[REDACTED]", ("secret1", "secret2", "letmein")),
        ("digest_param_cont_unsafe", 'Authorization: Digest username="alice",\nnonce="secret1" status=200\nHost: letmein.example.com', "Authorization: [REDACTED]", ("secret1", "letmein")),
        ("bare_eof_blank_line_secret", "X-Api-Key:\nletmein status=200\nAuthorization: Bearer\n\nsecret999", "X-Api-Key: [REDACTED]", ("letmein", "secret999")),
        ("benign_quoted_after_status", 'Authorization: Bearer\nTOKEN: validation succeeded\n"ok" is missing', "Authorization: [REDACTED]", ()),
        ("list_status_benign_quoted", 'X-Api-Key:\n+ TOKEN: validation succeeded\n"ok" is missing', "X-Api-Key: [REDACTED]", ()),
    ):
      with self.subTest(diag_latch_and_break_sites=label):
        rd1 = sanitize.redact_diagnostic(raw_rd, max_chars=2000)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)
        for sec in leaked:
          self.assertNotIn(sec, rd1)

    # 6. Unclosed leading double/single quotes after Bearer fail closed like
    #    unclosed backticks.
    for label, raw_uq in (
        ("unclosed_double_quote", 'Authorization: Bearer\n"letmein is missing'),
        ("unclosed_single_quote", "Authorization: Bearer\n'letmein is missing"),
    ):
      with self.subTest(unclosed_bearer_quote=label):
        rt1 = sanitize.redact_text(raw_uq)
        ss1 = sanitize.sanitize_string(raw_uq)
        sv1 = sanitize.sanitize_value({"m": raw_uq})["m"]
        rd1 = sanitize.redact_diagnostic(raw_uq, max_chars=2000)
        for out in (rt1, ss1, sv1, rd1):
          self.assertEqual(out, "Authorization: [REDACTED]")
          self.assertNotIn("letmein", out)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)

  def test_camel_status_lookahead_past_tense_quotes_lead_delims_trailing_labels_and_metrics(
      self,
  ) -> None:
    """Extends status-line lookahead to CamelCase secret-label compounds with or
    without colons, masks quoted and non-label letters-only tokens before
    past-tense words, handles leading comma/semicolon continuations across all
    lookahead helpers, closes trailing label chains on value-bearing headers,
    allows safe post-diagnostic metric keys, masks multi-word quoted Bearer
    tokens, handles EOL non-alnum operators, and aligns wrapped empty/obs-fold/
    list diagnostic break sites."""
    # 1. CamelCase secret-label status lines (with or without colon / list marker).
    for label, raw, expected_rt, expected_rd, leaked in (
        ("dash_camel_colon_letmein", "Authorization: Bearer\n- SecretKey: loaded from cache\nletmein", "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("letmein",)),
        ("bare_camel_validated_letmein", "Authorization: Bearer\nSecretKey validated\nletmein", "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("letmein",)),
        ("xak_apikey_colon_letmein", "X-Api-Key:\nApiKey: loaded from cache\nletmein", "X-Api-Key:\n[REDACTED]", "X-Api-Key: [REDACTED]", ("letmein",)),
        ("access_token_validated_letmein", "Authorization: Bearer\nAccessToken validated\nletmein", "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("letmein",)),
    ):
      with self.subTest(camel_status_lookahead_masked=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=2000)
        for out in (rt1, ss1, sv1):
          self.assertEqual(out, expected_rt)
        self.assertEqual(rd1, expected_rd)
        for sec in leaked:
          self.assertNotIn(sec, rt1)
          self.assertNotIn(sec, rd1)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)

    for label, raw in (
        ("benign_dash_camel_colon", "Authorization: Bearer\n- SecretKey: loaded from cache"),
        ("benign_bare_camel_validated", "Authorization: Bearer\nSecretKey validated"),
    ):
      with self.subTest(camel_status_benign_preserved=label):
        rt1 = sanitize.redact_text(raw)
        self.assertEqual(rt1, raw)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        rd1 = sanitize.redact_diagnostic(raw, max_chars=2000)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)

    # 2. Quoted and non-label letters-only tokens before past-tense words.
    for label, raw, expected_rt, expected_rd, leaked in (
        ("quoted_wrapped_mysecrettoken", 'X-Api-Key:\n"MySecretToken"\nrotated by scheduler', 'X-Api-Key:\n"[REDACTED]"\nrotated by scheduler', "X-Api-Key: [REDACTED]", ("MySecretToken",)),
        ("quoted_wrapped_abcdefgh", 'X-Api-Key:\n"AbCdEfGh"\nrotated by scheduler', 'X-Api-Key:\n"[REDACTED]"\nrotated by scheduler', "X-Api-Key: [REDACTED]", ("AbCdEfGh",)),
        ("quoted_same_line_mysecrettoken", 'X-Api-Key:\n"MySecretToken" rotated by scheduler', "X-Api-Key:\n[REDACTED]", "X-Api-Key: [REDACTED]", ("MySecretToken",)),
        ("quoted_same_line_abcdefgh", 'X-Api-Key:\n"AbCdEfGh" rotated by scheduler', "X-Api-Key:\n[REDACTED]", "X-Api-Key: [REDACTED]", ("AbCdEfGh",)),
        ("bare_non_label_camel_accepted", "X-Api-Key:\nMySecretVal accepted", "X-Api-Key:\n[REDACTED]", "X-Api-Key: [REDACTED]", ("MySecretVal",)),
        ("bare_non_label_allcaps_accepted", "X-Api-Key:\nSUPERSECRET accepted", "X-Api-Key:\n[REDACTED]", "X-Api-Key: [REDACTED]", ("SUPERSECRET",)),
        ("value_header_non_label_camel_accepted", "X-Api-Key: part1\nMySecretVal accepted", "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]", ("part1", "MySecretVal")),
        ("cookie_non_label_camel_accepted", "Cookie: sid=secret1\nMySecretVal accepted", "Cookie: sid=[REDACTED]", "Cookie: sid=[REDACTED]", ("secret1", "MySecretVal")),
    ):
      with self.subTest(past_tense_cred_masked=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=2000)
        for out in (rt1, ss1, sv1):
          self.assertEqual(out, expected_rt)
        self.assertEqual(rd1, expected_rd)
        for sec in leaked:
          self.assertNotIn(sec, rt1)
          self.assertNotIn(sec, rd1)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)

    for label, raw in (
        ("benign_secretkey_rotated", "X-Api-Key:\nSecretKey rotated by scheduler"),
        ("benign_token_rotated", "X-Api-Key:\nTOKEN rotated by scheduler"),
        ("benign_bearer_token_accepted", "Authorization: Bearer\nTOKEN accepted"),
    ):
      with self.subTest(past_tense_label_preserved=label):
        rt1 = sanitize.redact_text(raw)
        self.assertEqual(rt1, raw)
        self.assertEqual(sanitize.redact_text(rt1), rt1)

    # 3. Leading comma/semicolon continuations after status lines.
    for label, raw, expected_rt, expected_rd, leaked in (
        ("cookie_semi_session", "Cookie: sid=secret1\nTOKEN: validation succeeded\n; session=secret2", "Cookie: sid=[REDACTED]; session=[REDACTED]", "Cookie: sid=[REDACTED]; session=[REDACTED]", ("secret1", "secret2")),
        ("cookie_comma_session", "Cookie: sid=secret1\nTOKEN: validation succeeded\n, session=secret2", "Cookie: sid=[REDACTED]", "Cookie: sid=[REDACTED]", ("secret1", "secret2")),
        ("xak_semi_secret", "X-Api-Key: part1\nTOKEN: validation succeeded\n; secret2", "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]", ("part1", "secret2")),
        ("xak_comma_secret", "X-Api-Key: part1\nTOKEN: validation succeeded\n, secret2", "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]", ("part1", "secret2")),
        ("auth_semi_secret", "Authorization: Bearer secret1\nTOKEN: validation succeeded\n; secret2", "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("secret1", "secret2")),
        ("auth_comma_secret", "Authorization: Bearer secret1\nTOKEN: validation succeeded\n, secret2", "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("secret1", "secret2")),
    ):
      with self.subTest(lead_delim_status_lookahead=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=2000)
        for out in (rt1, ss1, sv1):
          self.assertEqual(out, expected_rt)
        self.assertEqual(rd1, expected_rd)
        for sec in leaked:
          self.assertNotIn(sec, rt1)
          self.assertNotIn(sec, rd1)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)

    # 4. Trailing colon secret label on value-bearing header line.
    for label, raw, expected_rt, expected_rd, leaked in (
        ("xak_trail_bearer_pass", "X-Api-Key: part1 TOKEN:\nBearer\nPASS=secret2", "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]", ("part1", "secret2")),
        ("xak_trail_secret2", "X-Api-Key: part1 TOKEN:\nsecret2", "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]", ("part1", "secret2")),
        ("xak_trail_apikey_secret2", "X-Api-Key: part1 TOKEN:\nApiKey:\nsecret2", "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]", ("part1", "secret2")),
        ("auth_trail_bearer_pass", "Authorization: Bearer secret1 TOKEN:\nBearer\nPASS=secret2", "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("secret1", "secret2")),
        ("xak_trail_status200", "X-Api-Key: part1 TOKEN:\nstatus=200", "X-Api-Key: [REDACTED]\nstatus=200", "X-Api-Key: [REDACTED] status=200", ("part1",)),
    ):
      with self.subTest(trailing_label_value_header=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=2000)
        for out in (rt1, ss1, sv1):
          self.assertEqual(out, expected_rt)
        self.assertEqual(rd1, expected_rd)
        for sec in leaked:
          self.assertNotIn(sec, rt1)
          self.assertNotIn(sec, rd1)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)

    # 5. Audited post-diagnostic numeric/duration metrics & Set-Cookie flags.
    for label, raw, expected_rd, leaked in (
        ("cookie_elapsed_rows", "Cookie: sid=secret1\nstatus=200\nelapsed=12ms\nrows=42", "Cookie: sid=[REDACTED] status=200 elapsed=12ms rows=42", ("secret1",)),
        ("setcookie_httponly_status", "Set-Cookie: sid=secret1; Path=/; HttpOnly\nstatus=200", "Set-Cookie: sid=[REDACTED]; Path=/; HttpOnly status=200", ("secret1",)),
        ("cookie_sib_setcookie_httponly", "Cookie: sid=secret1\nstatus=200\nSet-Cookie: a=secret2; HttpOnly", "Cookie: sid=[REDACTED] status=200 Set-Cookie: a=[REDACTED]; HttpOnly", ("secret1", "secret2")),
        ("cookie_otp_rejected", "Cookie: sid=secret1\nstatus=200\notp=123456", "Cookie: sid=[REDACTED]", ("secret1", "123456")),
        ("cookie_pin_rejected", "Cookie: sid=secret1\nstatus=200\npin=9876", "Cookie: sid=[REDACTED]", ("secret1", "9876")),
        ("cookie_code_secret_rejected", "Cookie: sid=secret1\nstatus=200\ncode=secret", "Cookie: sid=[REDACTED]", ("secret1", "secret")),
        ("cookie_token_digits_rejected", "Cookie: sid=secret1\nstatus=200\ntoken=123456", "Cookie: sid=[REDACTED]", ("secret1", "123456")),
    ):
      with self.subTest(post_diag_metrics_and_flags=label):
        rd1 = sanitize.redact_diagnostic(raw, max_chars=2000)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)
        for sec in leaked:
          self.assertNotIn(sec, rd1)

    # 6. Multi-word quoted/backticked Bearer tokens and EOL non-alnum operators.
    for label, raw, leaked in (
        ("dquote_multi_bearer", 'Authorization: Bearer\n"secret one" is missing', ("secret",)),
        ("btick_multi_bearer", "Authorization: Bearer\n`secret one` is missing", ("secret",)),
        ("squote_multi_bearer", "Authorization: Bearer\n'secret one' is missing", ("secret",)),
        ("eol_arrow_obsfold", "Authorization: Bearer\nSecretKey is stored in ->\n  indented_secret", ("indented_secret",)),
        ("eol_tilde_arrow_obsfold", "Authorization: Bearer\nSecretKey is stored in ~>\n  indented_secret", ("indented_secret",)),
        ("eol_gt_obsfold", "Authorization: Bearer\nSecretKey is stored in >\n  indented_secret", ("indented_secret",)),
        ("dash_status_quoted_letmein", 'Authorization: Bearer\n- TOKEN: validation succeeded\n"letmein" is missing', ("letmein",)),
    ):
      with self.subTest(multi_quoted_and_eol_ops=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=2000)
        for out in (rt1, ss1, sv1, rd1):
          self.assertEqual(out, "Authorization: [REDACTED]")
          for sec in leaked:
            self.assertNotIn(sec, out)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)

    # 7. Wrapped empty headers, sibling preview prediction parity, obs-fold/list
    #    status break-site parity, and dash-prefixed status + benign quote.
    for label, raw, expected_rd, leaked in (
        ("xak_empty_status_host", "X-Api-Key:\nstatus=200\nHost: api.example.com", "X-Api-Key: [REDACTED]", ()),
        ("xak_letmein_auth_info_letmein", "X-Api-Key:\nletmein status=200\nAuthorization: Bearer\n[INFO] normal prose\nletmein", "X-Api-Key: [REDACTED]", ("letmein",)),
        ("auth_xak_indented_status_host", "Authorization: Bearer\nletmein status=200\nX-Api-Key:\n  indented_tok status=401\nHost: api.example.com", "Authorization: [REDACTED]", ("letmein", "indented_tok")),
        ("xak_obsfold_status_unsafe_host", "X-Api-Key:\n  tok1\n  status=200\nHost: letmein.example.com", "X-Api-Key: [REDACTED]", ("tok1", "letmein")),
        ("xak_dash_status_unsafe_host", "X-Api-Key:\n- tok1\n- status=200\nHost: letmein.example.com", "X-Api-Key: [REDACTED]", ("tok1", "letmein")),
        ("xak_star_status_safe_host", "X-Api-Key:\n* tok1\n* status=200\nHost: api.example.com", "X-Api-Key: [REDACTED]", ("tok1",)),
        ("auth_dash_status_benign_ok", 'Authorization: Bearer\n- TOKEN: validation succeeded\n"ok" is missing', "Authorization: [REDACTED]", ()),
    ):
      with self.subTest(wrapped_empty_and_break_site_parity=label):
        rd1 = sanitize.redact_diagnostic(raw, max_chars=2000)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)
        for sec in leaked:
          self.assertNotIn(sec, rd1)

  def test_metric_sibling_gate_acronym_camel_labels_lead_delims_and_json_escaped_bearer(
      self,
  ) -> None:
    """Gates post-diagnostic numeric/duration metrics on a fresh safe KV since
    the last sibling header, closes trailing label + dash/indented status
    gaps, aligns detached-colon, bare EOL, and acronym-stem CamelCase labels
    across all label gates, mirrors leading comma/semicolon handling in
    secret_label_cont and auth_scheme_only, and masks JSON-escaped multi-word
    quoted Bearer tokens."""
    # 1. Post-diagnostic metrics require a fresh safe KV after sibling headers.
    for label, raw, expected_rd, leaked in (
        ("sib_xak_elapsed_host_masked", "Authorization: Bearer\nletmein status=200\nX-Api-Key: part1\nelapsed=12ms\nHost: api.example.com", "Authorization: [REDACTED]", ("letmein", "part1")),
        ("sib_xak_elapsed_masked", "Authorization: Bearer\nletmein status=200\nX-Api-Key: part1\nelapsed=12ms", "Authorization: [REDACTED]", ("letmein", "part1")),
        ("sib_cookie_rows_host_masked", "Authorization: Bearer\nletmein status=200\nCookie: sid=secret2\nrows=42\nHost: api.example.com", "Authorization: [REDACTED]", ("letmein", "secret2")),
        ("sib_xak_fresh_status_elapsed_preserved", "Authorization: Bearer\nletmein status=200\nX-Api-Key: part1\nstatus=200\nelapsed=12ms", "Authorization: Bearer [REDACTED] status=200 X-Api-Key: [REDACTED] status=200 elapsed=12ms", ("letmein", "part1")),
        ("direct_sib_xak_status_elapsed_preserved", "X-Api-Key: part1\nX-Api-Key: part2\nstatus=200\nelapsed=12ms", "X-Api-Key: [REDACTED] X-Api-Key: [REDACTED] status=200 elapsed=12ms", ("part1", "part2")),
    ):
      with self.subTest(post_diag_metric_sibling_gate=label):
        rd1 = sanitize.redact_diagnostic(raw, max_chars=2000)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)
        for sec in leaked:
          self.assertNotIn(sec, rd1)

    # 2. Trailing TOKEN: + - status=200 / indented status=200 break-site parity.
    for label, raw, expected_rt, expected_rd, leaked_rd in (
        ("trail_token_dash_status", "X-Api-Key: part1 TOKEN:\n- status=200\nHost: letmein.example.com", None, "X-Api-Key: [REDACTED]", ("part1", "letmein")),
        ("bare_token_dash_status", "X-Api-Key:\nTOKEN:\n- status=200\nHost: letmein.example.com", None, "X-Api-Key: [REDACTED]", ("letmein",)),
        ("trail_token_indented_status", "X-Api-Key: part1 TOKEN:\n  status=200\nHost: letmein.example.com", "X-Api-Key: [REDACTED]\nHost: letmein.example.com", "X-Api-Key: [REDACTED]", ("part1", "letmein")),
    ):
      with self.subTest(trailing_label_status_parity=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=2000)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(ss1, rt1)
        self.assertEqual(sv1, rt1)
        if expected_rt is not None:
          self.assertEqual(rt1, expected_rt)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)
        for sec in leaked_rd:
          self.assertNotIn(sec, rd1)

    # 3. Detached-colon, bare EOL, row/mid_value_wrap CamelCase label parity,
    #    and uppercase acronym CamelCase stems.
    for label, raw, expected_rt, expected_rd, leaked in (
        ("detached_colon_secretkey", "X-Api-Key:\nSecretKey : loaded from cache\nletmein", "X-Api-Key:\n[REDACTED]", "X-Api-Key: [REDACTED]", ("letmein",)),
        ("detached_colon_apikey", "X-Api-Key:\nAPIKey : loaded from cache\nletmein", "X-Api-Key:\n[REDACTED]", "X-Api-Key: [REDACTED]", ("letmein",)),
        ("bare_eol_secretkey", "X-Api-Key:\nSecretKey\nletmein", "X-Api-Key:\n[REDACTED]", "X-Api-Key: [REDACTED]", ("letmein",)),
        ("bare_eol_apikey", "X-Api-Key:\nAPIKey\nletmein", "X-Api-Key:\n[REDACTED]", "X-Api-Key: [REDACTED]", ("letmein",)),
        ("xak_part1_secretkey_status", "X-Api-Key: part1\nSecretKey: validation succeeded\nletmein", "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]", ("part1", "letmein")),
        ("xak_empty_secretkey_status", "X-Api-Key:\nSecretKey: validation succeeded\nletmein", "X-Api-Key:\n[REDACTED]", "X-Api-Key: [REDACTED]", ("letmein",)),
        ("auth_tok1_secretkey_status", "Authorization: Bearer tok1\nSecretKey: validation succeeded\nletmein", "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("tok1", "letmein")),
        ("cookie_secretkey_status_semi", "Cookie: sid=secret1\nSecretKey: validation succeeded\n; session=secret2", "Cookie: sid=[REDACTED]; session=[REDACTED]", "Cookie: sid=[REDACTED]; session=[REDACTED]", ("secret1", "secret2")),
        ("acronym_apikey_dash", "Authorization: Bearer\n- APIKey: loaded from cache\nletmein", "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("letmein",)),
        ("acronym_oauthtoken_dash", "Authorization: Bearer\n- OAuthToken: loaded from cache\nletmein", "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("letmein",)),
        ("acronym_idtoken_dash", "Authorization: Bearer\n- IDToken: loaded from cache\nletmein", "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("letmein",)),
        ("acronym_jwttoken_dash", "Authorization: Bearer\n- JWTToken: loaded from cache\nletmein", "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("letmein",)),
        ("acronym_dbpassword_dash", "Authorization: Bearer\n- DBPassword: loaded from cache\nletmein", "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("letmein",)),
        ("acronym_xak_apikey_status", "X-Api-Key:\nAPIKey: validation succeeded\nletmein", "X-Api-Key:\n[REDACTED]", "X-Api-Key: [REDACTED]", ("letmein",)),
    ):
      with self.subTest(camel_and_acronym_labels_masked=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=2000)
        for out in (rt1, ss1, sv1):
          self.assertEqual(out, expected_rt)
        self.assertEqual(rd1, expected_rd)
        for sec in leaked:
          self.assertNotIn(sec, rt1)
          self.assertNotIn(sec, rd1)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)

    for label, raw, expected_rt, expected_rd in (
        ("benign_empty_secretkey_status", "X-Api-Key:\nSecretKey: validation succeeded", "X-Api-Key:\nSecretKey: validation succeeded", "X-Api-Key: [REDACTED]"),
        ("benign_part1_secretkey_status", "X-Api-Key: part1\nSecretKey: validation succeeded", "X-Api-Key: [REDACTED]\nSecretKey: validation succeeded", "X-Api-Key: [REDACTED]"),
        ("benign_acronym_apikey", "Authorization: Bearer\n- APIKey: loaded from cache", "Authorization: Bearer\n- APIKey: loaded from cache", "Authorization: [REDACTED]"),
        ("benign_acronym_oauthtoken", "Authorization: Bearer\n- OAuthToken: loaded from cache", "Authorization: Bearer\n- OAuthToken: loaded from cache", "Authorization: [REDACTED]"),
    ):
      with self.subTest(camel_and_acronym_benign_preserved=label):
        rt1 = sanitize.redact_text(raw)
        rd1 = sanitize.redact_diagnostic(raw, max_chars=2000)
        self.assertEqual(rt1, expected_rt)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)

    # 4. Leading comma/semicolon after bare TOKEN:/SecretKey: and bare Bearer,
    #    plus JSON-escaped multi-word quoted Bearer tokens.
    for label, raw, expected_rt, expected_rd, leaked in (
        ("cookie_bare_token_semi", "Cookie: sid=secret1\nTOKEN:\n; session=secret2", "Cookie: sid=[REDACTED]; session=[REDACTED]", "Cookie: sid=[REDACTED]; session=[REDACTED]", ("secret1", "secret2")),
        ("cookie_bare_secretkey_semi", "Cookie: sid=secret1\nSecretKey:\n; session=secret2", "Cookie: sid=[REDACTED]; session=[REDACTED]", "Cookie: sid=[REDACTED]; session=[REDACTED]", ("secret1", "secret2")),
        ("xak_part1_token_comma", "X-Api-Key: part1\nTOKEN:\n, letmein", "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]", ("part1", "letmein")),
        ("xak_empty_token_comma", "X-Api-Key:\nTOKEN:\n, letmein", "X-Api-Key:\n[REDACTED]", "X-Api-Key: [REDACTED]", ("letmein",)),
        ("xak_part1_token_semi", "X-Api-Key: part1\nTOKEN:\n; letmein", "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]", ("part1", "letmein")),
        ("auth_bearer_comma", "Authorization: Bearer\n, letmein", "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("letmein",)),
        ("auth_bearer_semi", "Authorization: Bearer\n; letmein", "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("letmein",)),
        ("json_escaped_multi_bearer", 'Authorization: Bearer\n\\"secret one\\" is missing', "Authorization: [REDACTED]", "Authorization: [REDACTED]", ("secret",)),
    ):
      with self.subTest(bare_label_lead_delim_and_json_quote=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=2000)
        for out in (rt1, ss1, sv1):
          self.assertEqual(out, expected_rt)
        self.assertEqual(rd1, expected_rd)
        for sec in leaked:
          self.assertNotIn(sec, rt1)
          self.assertNotIn(sec, rd1)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)

  def test_preview_cap_cookie_strict_secret_forwarding_labels_arrows_wrappers_and_op_scaling(
      self,
  ) -> None:
    """Enforces 512-byte preview fail-closed bounds, cookie strictness and cache
    isolation, full secret-token forwarding and non-poisoned step caches,
    bare-EOL secret labels, bare auth scheme forms, attached and EOL arrow
    operators, quote-aware sibling previews, multi-char closing wrappers,
    reflected hosts after TOKEN:, empty-header method=GET preservation, and
    O(N) operator-line scaling."""
    # 1. Tails exceeding 512 bytes fail closed without CAP/peek_cap leaks.
    tail_exact = "status=200\n" + (("X-Api-Key: " + "a" * 38 + "\n") * 10) + "\n"
    tail_cap = "status=200\n" + (("X-Api-Key: " + "a" * 37 + "\n") * 10)
    for label, raw, leaked in (
        (
            "over_512_blank_after_bearer",
            "Authorization: Bearer\nletmein "
            + tail_exact
            + "Authorization: Bearer\n\nLEAKED_AFTER_BLANK",
            ("letmein", "LEAKED_AFTER_BLANK"),
        ),
        (
            "over_512_evil_host",
            "Authorization: Bearer\nletmein "
            + tail_exact
            + "X-Api-Key: partN\nHost: evilsecret.example.com",
            ("letmein", "partN", "evilsecret"),
        ),
        (
            "wrapped_sibling_crossing_512",
            "Authorization: Bearer\nletmein "
            + tail_cap
            + "X-Api-Key:\n"
            + ("b" * 30)
            + "\nHost: evilsecret.example.com",
            ("letmein", "evilsecret"),
        ),
    ):
      with self.subTest(preview_cap_fail_closed=label):
        rd1 = sanitize.redact_diagnostic(raw, max_chars=2000)
        self.assertEqual(rd1, "Authorization: [REDACTED]")
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)
        for sec in leaked:
          self.assertNotIn(sec, rd1)

    # 2. Cookie semicolon/comma strictness and post-diag preview cache isolation.
    for label, raw, expected_rd in (
        (
            "cookie_elapsed_semi",
            "Cookie: sid=secret1\nstatus=200\nelapsed=12ms;\nHost: api.example.com",
            "Cookie: sid=[REDACTED]; [REDACTED]",
        ),
        (
            "cookie_elapsed_comma",
            "Cookie: sid=secret1\nstatus=200\nelapsed=12ms,\nContent-Type: application/json",
            "Cookie: sid=[REDACTED]",
        ),
        (
            "cookie_rows_semi",
            "Cookie: sid=secret1\nstatus=200\nrows=42;\nHost: api.example.com",
            "Cookie: sid=[REDACTED]; [REDACTED]",
        ),
        (
            "cookie_size_semi",
            "Cookie: sid=secret1\nstatus=200\nsize=100;\nHost: api.example.com",
            "Cookie: sid=[REDACTED]; [REDACTED]",
        ),
        (
            "cookie_port_comma",
            "Cookie: sid=secret1\nstatus=200\nport=443,\nHost: api.example.com",
            "Cookie: sid=[REDACTED]",
        ),
        (
            "cookie_safe_elapsed_host",
            "Cookie: sid=secret1\nstatus=200\nelapsed=12ms\nHost: api.example.com",
            "Cookie: sid=[REDACTED] status=200 elapsed=12ms Host: api.example.com",
        ),
        (
            "cookie_sibling_hdr_metrics",
            "Cookie: sid=[REDACTED] status=200 X-Api-Key: [REDACTED] status=200 elapsed=12ms",
            "Cookie: sid=[REDACTED] status=200 X-Api-Key: [REDACTED] status=200 elapsed=12ms",
        ),
    ):
      with self.subTest(cookie_strict_tail=label):
        rd1 = sanitize.redact_diagnostic(raw, max_chars=2000)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)
        self.assertNotIn("secret1", rd1)

    with self.subTest(cookie_cache_isolation="non_cookie_then_cookie_same_preview"):
      combined = (
          "Authorization: Bearer\nletmein status=200\nelapsed=12ms,\nHost: api.example.com\n\n"
          "Cookie: sid=secret1\nstatus=200\nelapsed=12ms,\nHost: api.example.com"
      )
      rd1 = sanitize.redact_diagnostic(combined, max_chars=2000)
      self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)
      self.assertNotIn("letmein", rd1)
      self.assertNotIn("secret1", rd1)
      self.assertIn("Authorization: Bearer [REDACTED] status=200 elapsed=12ms, Host: api.example.com", rd1)
      self.assertIn("Cookie: sid=[REDACTED]", rd1)
      self.assertNotIn("Cookie: sid=[REDACTED] status=200 elapsed=12ms,", rd1)

    # 3. Secret-token forwarding through secret-label/status lookahead & cache isolation.
    for label, raw, leaked, expected_rt, expected_rd in (
        (
            "label_trace_id_echo",
            "X-Api-Key: deadbeefcafebabe\nTOKEN:\ntrace_id=deadbeefcafebabe",
            ("deadbeefcafebabe",),
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "label_lead_semi_trace_echo",
            "X-Api-Key: deadbeefcafebabe\nTOKEN:\n; trace_id=deadbeefcafebabe",
            ("deadbeefcafebabe",),
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "inline_stop_then_label_echo",
            "X-Api-Key: deadbeefcafebabe\npart1 status=200\nTOKEN:\ntrace_id=deadbeefcafebabe",
            ("deadbeefcafebabe",),
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "status_inline_tail_echo",
            "X-Api-Key: deadbeefcafebabe\nTOKEN: validated\nfoo trace_id=deadbeefcafebabe",
            ("deadbeefcafebabe",),
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "status_then_label_trace_echo",
            "X-Api-Key: deadbeefcafebabe\nTOKEN: validated\nKEY:\ntrace_id=deadbeefcafebabe",
            ("deadbeefcafebabe",),
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "bearer_status_line4_prose_trace_echo",
            "Authorization: Bearer\n[REDACTED] status=200 otp=deadbeefcafebabe\nTOKEN: validation succeeded\nRequest failed status=200 trace_id=deadbeefcafebabe",
            ("deadbeefcafebabe",),
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
        ),
        (
            "xak_status_line4_prose_trace_echo",
            "X-Api-Key: part1 TOKEN:\ndeadbeefcafebabe status=200\nKEY: validation succeeded\nRequest failed status=200 trace_id=deadbeefcafebabe",
            ("part1", "deadbeefcafebabe"),
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "bearer_direct_line3_prose_trace_echo",
            "Authorization: Bearer\n[REDACTED] status=200 otp=deadbeefcafebabe\nRequest failed status=200 trace_id=deadbeefcafebabe",
            ("deadbeefcafebabe",),
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
        ),
        (
            "cookie_direct_line2_prose_trace_echo",
            "Cookie: sid=hunter2xyz\nRequest failed status=200 trace_id=hunter2xyz",
            ("hunter2xyz",),
            "Cookie: sid=[REDACTED]",
            "Cookie: sid=[REDACTED]",
        ),
        (
            "bearer_status_line4_prose_benign_twin",
            "Authorization: Bearer\n[REDACTED] status=200 otp=safe9999\nTOKEN: validation succeeded\nRequest failed status=200 trace_id=1234567890abcdef",
            ("safe9999",),
            "Authorization: [REDACTED]\nTOKEN: validation succeeded\nRequest failed status=200 trace_id=1234567890abcdef",
            "Authorization: [REDACTED]",
        ),
        (
            "xak_status_line4_prose_benign_twin",
            "X-Api-Key: part1 TOKEN:\ndeadbeefcafebabe status=200\nKEY: validation succeeded\nRequest failed status=200 trace_id=1234567890abcdef",
            ("part1", "deadbeefcafebabe"),
            "X-Api-Key: [REDACTED] status=200\nKEY: validation succeeded\nRequest failed status=200 trace_id=1234567890abcdef",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "label_benign_status_preserved",
            "X-Api-Key: deadbeefcafebabe\nTOKEN:\nstatus=200",
            ("deadbeefcafebabe",),
            "X-Api-Key: [REDACTED]\nTOKEN:\nstatus=200",
            "X-Api-Key: [REDACTED] status=200",
        ),
        (
            "status_benign_preserved",
            "X-Api-Key: deadbeefcafebabe\nTOKEN: validated\nstatus=200",
            ("deadbeefcafebabe",),
            "X-Api-Key: [REDACTED]\nTOKEN: validated\nstatus=200",
            "X-Api-Key: [REDACTED] status=200",
        ),
    ):
      with self.subTest(secret_forwarding_and_cache=label):
        rt1 = sanitize.redact_text(raw)
        rd1 = sanitize.redact_diagnostic(raw, max_chars=2000)
        self.assertEqual(rt1, expected_rt)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(rd1, expected_rd)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)
        for sec in leaked:
          self.assertNotIn(sec, rt1)
          self.assertNotIn(sec, rd1)

    # 4. Bare-EOL secret labels, bare auth stop guards, bare auth schemes after
    #    LABEL:, attached & EOL arrows, quote-aware sibling previews, reflected
    #    hosts after TOKEN:, and empty-header method=GET preservation.
    for label, raw, leaked, expect_rt, expect_rd in (
        (
            "bearer_bare_secretkey",
            "Authorization: Bearer\nSecretKey\nletmein",
            ("letmein",),
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
        ),
        (
            "bearer_bare_token",
            "Authorization: Bearer\nTOKEN\nletmein",
            ("letmein",),
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
        ),
        (
            "bearer_bare_apikey",
            "Authorization: Bearer\nAPIKey\nletmein",
            ("letmein",),
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
        ),
        (
            "xak_label_bare_secretkey",
            "X-Api-Key:\nTOKEN:\nSecretKey\nletmein",
            ("letmein",),
            "X-Api-Key:\n[REDACTED]",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "bearer_rows_unsafe_host",
            "Authorization: Bearer\nrows=42\nHost: letmein.example.com",
            ("letmein",),
            None,
            "Authorization: [REDACTED]",
        ),
        (
            "custom_scheme_rows_unsafe_host",
            "Authorization: CustomScheme\nrows=42\nHost: letmein.example.com",
            ("letmein",),
            None,
            "Authorization: [REDACTED]",
        ),
        (
            "label_bearer_comment",
            "X-Api-Key: part1 TOKEN:\nBearer # auth\nletmein",
            ("part1", "letmein"),
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "label_list_bearer",
            "X-Api-Key: part1 TOKEN:\n- Bearer\n- letmein",
            ("part1", "letmein"),
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "label_bearer_colon",
            "X-Api-Key: part1 TOKEN:\nBearer:\nletmein",
            ("part1", "letmein"),
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "attached_arrow_op",
            "Authorization: Bearer\ntok1-> secret2",
            ("tok1", "secret2"),
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
        ),
        (
            "attached_fat_arrow_op",
            "Authorization: Bearer\ntok1=> secret2",
            ("tok1", "secret2"),
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
        ),
        (
            "attached_tilde_arrow_op",
            "Authorization: Bearer\ntok1~> secret2",
            ("tok1", "secret2"),
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
        ),
        (
            "eol_arrow_indent",
            "Authorization: Bearer\ntok1 ->\n  secret2",
            ("tok1", "secret2"),
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
        ),
        (
            "eol_fat_arrow_indent",
            "Authorization: Bearer\ntok1 =>\n  secret2",
            ("tok1", "secret2"),
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
        ),
        (
            "eol_bi_arrow_indent",
            "Authorization: Bearer\ntok1 <->\n  secret2",
            ("tok1", "secret2"),
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
        ),
        (
            "eol_bi_fat_arrow_indent",
            "Authorization: Bearer\ntok1 <=>\n  secret2",
            ("tok1", "secret2"),
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
        ),
        (
            "eol_arrow_unindent",
            "Authorization: Bearer\ntok1 ->\nsecret2",
            ("tok1", "secret2"),
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
        ),
        (
            "quote_sibling_preview_xak",
            'X-Api-Key:\nsecret1 status=200\nAuthorization: Bearer\n"secret2 status=200\nelapsed=12ms',
            ("secret1", "secret2"),
            None,
            "X-Api-Key: [REDACTED] Authorization: [REDACTED]",
        ),
        (
            "quote_sibling_preview_bearer",
            'Authorization: Bearer\nsecret1 status=200\nAuthorization: Bearer\n"secret2 status=200\nelapsed=12ms',
            ("secret1", "secret2"),
            None,
            "Authorization: [REDACTED]",
        ),
        (
            "reflected_host_semi_part1",
            "X-Api-Key: part1 TOKEN:\n; Host: part1.example.com",
            ("part1",),
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "reflected_host_semi_secret1",
            "X-Api-Key: secret1 TOKEN:\n; Host: secret1.example.com",
            ("secret1",),
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "reflected_host_plain_secret1",
            "X-Api-Key: secret1 TOKEN:\nHost: secret1.example.com",
            ("secret1",),
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "empty_hdr_status_method_preserved",
            "X-Api-Key:\nstatus=200\nmethod=GET",
            (),
            "X-Api-Key:\n[REDACTED]\nmethod=GET",
            "X-Api-Key: [REDACTED] method=GET",
        ),
        (
            "empty_hdr_status_token_redacted",
            "X-Api-Key:\nstatus=200\ntoken=letmein",
            ("letmein",),
            "X-Api-Key:\n[REDACTED]\ntoken=[REDACTED]",
            "X-Api-Key: [REDACTED]",
        ),
        (
            "empty_hdr_status_host_redacted",
            "X-Api-Key:\nstatus=200\nHost: api.example.com",
            (),
            None,
            "X-Api-Key: [REDACTED]",
        ),
    ):
      with self.subTest(followup_case=label):
        rt1 = sanitize.redact_text(raw)
        rd1 = sanitize.redact_diagnostic(raw, max_chars=2000)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)
        if expect_rt is not None:
          self.assertEqual(rt1, expect_rt)
        if expect_rd is not None:
          self.assertEqual(rd1, expect_rd)
        for sec in leaked:
          self.assertNotIn(sec, rd1)
          if expect_rt is not None:
            self.assertNotIn(sec, rt1)

    # 5. Multi-character closing wrappers after redacted tokens stay preserved
    #    and strictly Pass-2 idempotent across all entry points.
    for label, raw, expected in (
        ("close_paren_comma", "(Authorization: Bearer\ntok1 ), next_field", "(Authorization: [REDACTED] ), next_field"),
        ("close_bracket_comma", "[Authorization: Bearer\ntok1 ], next_field", "[Authorization: [REDACTED] ], next_field"),
        ("close_brace_comma", "{Authorization: Bearer\ntok1 }, next_field", "{Authorization: [REDACTED] }, next_field"),
        ("close_double_paren", "((Authorization: Bearer\ntok1 )) next_field", "((Authorization: [REDACTED] )) next_field"),
        ("call_paren_comma", "call(a=1, Authorization: Bearer\ntok1 ), next_field", "call(a=1, Authorization: [REDACTED] ), next_field"),
        ("opened_paren_status", "(Authorization: Bearer\ntok1 ), status=200", "(Authorization: [REDACTED] ), status=200"),
        ("double_paren_status", "((Authorization: Bearer\ntok1 )) status=200", "((Authorization: [REDACTED] )) status=200"),
        ("unopened_paren_status", "Authorization: Bearer\ntok1 ), status=200", "Authorization: [REDACTED] status=200"),
        ("unopened_attached_paren_status", "Authorization: Bearer\ntok1), status=200", "Authorization: [REDACTED] status=200"),
        ("mw_attached_paren_status", "Authorization: Bearer\ntok1\ntok2), status=200", "Authorization: [REDACTED] status=200"),
        ("mw_attached_paren_multi_status", "Authorization: Bearer\ntok1\ntok2), tok3 status=200", "Authorization: [REDACTED] status=200"),
        ("mw_opened_attached_paren_status", "(Authorization: Bearer\ntok1\ntok2), status=200", "(Authorization: [REDACTED]), status=200"),
        ("bracket_lead_comma_status", "[Authorization: Bearer\ntok1 ,] status=200", "[Authorization: [REDACTED] status=200"),
        ("opened_attached_paren_next", "(Authorization: Bearer\ntok1), next_field", "(Authorization: [REDACTED]), next_field"),
        ("quoted_unclosed_paren_secret", 'msg="unclosed (" Authorization: Bearer\ntok1 ), secret_after', 'msg="unclosed (" Authorization: [REDACTED]'),
        ("json_escaped_unclosed_paren_secret", '{"log": "msg=\\"unclosed (\\" Authorization: Bearer\ntok1 ), secret_after"}', '{"log": "msg=\\"unclosed (\\" Authorization: [REDACTED]"}'),
        ("quoted_close_paren_next", 'call(a=")", Authorization: Bearer\ntok1 ), next_field', 'call(a=")", Authorization: [REDACTED] ), next_field'),
        ("json_escaped_call_close_paren_next", '{"log": "call(a=\\")\\", Authorization: Bearer\ntok1 ), next_field"}', '{"log": "call(a=\\")\\", Authorization: [REDACTED] ), next_field"}'),
        ("apostrophe_open_paren_next", "I can't (Authorization: Bearer\ntok1 ), next_field", "I can't (Authorization: [REDACTED] ), next_field"),
        ("leading_comma_paren_next", "(Authorization: Bearer\ntok1 ,) next_field", "(Authorization: [REDACTED]"),
        ("line3_mismatched_bracket_closer", "[Authorization: Bearer\n<->\ntok2 ), next_field", "[Authorization: [REDACTED]"),
        ("line3_unopened_closer", "Authorization: Bearer\ntok1\ntok2 ), next_field", "Authorization: [REDACTED]"),
        ("line3_opened_closer", "(Authorization: Bearer\ntok1\ntok2 ), next_field", "(Authorization: [REDACTED] ), next_field"),
        ("unopened_paren_secret", "Authorization: Bearer\ntok1 ) secret2", "Authorization: [REDACTED]"),
        ("angle_closer_b64_eq", "<Authorization: Bearer\nabc=> status=401", "<Authorization: [REDACTED]> status=401"),
    ):
      with self.subTest(multichar_closing_wrapper=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=2000)
        for out in (rt1, ss1, sv1, rd1):
          self.assertEqual(out, expected)
          self.assertNotIn("tok1", out)
          self.assertNotIn("secret2", out)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_string(ss1), ss1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)

    # 6. Attached/standalone EOL arrows, reflected Host: echoes after TOKEN:/status
    #    lines, benign Host: diagnostic idempotency, wrapped empty-header bare
    #    auth schemes, and top-level Authorization: Bearer:.
    for label, raw, leaked, expect_rt, expect_rd in (
        ("attached_eol_arrow", "Authorization: Bearer\ntok1->\ntok2", ("tok1", "tok2"), "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("attached_eol_fat", "Authorization: Bearer\ntok1=>\ntok2", ("tok1", "tok2"), "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("attached_eol_tilde", "Authorization: Bearer\ntok1~>\ntok2", ("tok1", "tok2"), "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("xak_attached_eol_arrow", "X-Api-Key: part1 TOKEN:\nletmein->\nletmein", ("part1", "letmein"), "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]"),
        ("spaced_tilde_eol_indent", "Authorization: Bearer\ntok1 ~>\n  secret2", ("tok1", "secret2"), "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("spaced_tilde_eol_unindent", "Authorization: Bearer\ntok1 ~>\nsecret2", ("tok1", "secret2"), "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("standalone_arrow_line", "Authorization: Bearer\ntok1\n->\ntok2", ("tok1", "tok2"), "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("standalone_fat_arrow_line", "Authorization: Bearer\ntok1\n=>\ntok2", ("tok1", "tok2"), "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("standalone_tilde_arrow_line", "Authorization: Bearer\ntok1\n~>\ntok2", ("tok1", "tok2"), "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("standalone_bi_arrow_line", "Authorization: Bearer\ntok1\n<->\ntok2", ("tok1", "tok2"), "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("standalone_bi_fat_line", "Authorization: Bearer\ntok1\n<=>\ntok2", ("tok1", "tok2"), "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("standalone_arrow_indented_tok", "Authorization: Bearer\ntok1\n->\n  tok2", ("tok1", "tok2"), "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("xak_standalone_arrow_line", "X-Api-Key: part1 TOKEN:\ntok1\n->\nsecret2", ("part1", "tok1", "secret2"), "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]"),
        ("inline_deadbeef_arrow", "X-Api-Key: part1 TOKEN:\ndeadbeef-> secret2", ("part1", "deadbeef", "secret2"), "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]"),
        ("inline_deadbeef_bi_arrow", "X-Api-Key: part1 TOKEN:\ndeadbeef<-> secret2", ("part1", "deadbeef", "secret2"), "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]"),
        ("inline_deadbeef_bi_fat", "X-Api-Key: part1 TOKEN:\ndeadbeef<=> secret2", ("part1", "deadbeef", "secret2"), "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]"),
        ("secretkey_then_inline_arrow", "Authorization: Bearer\nSecretKey\ntok1 -> secret2", ("tok1", "secret2"), "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("dash_bearer_then_inline_arrow", "X-Api-Key:\n- Bearer\ntok1 -> secret2", ("tok1", "secret2"), "X-Api-Key:\n[REDACTED]", "X-Api-Key: [REDACTED]"),
        ("label_bearer_colon_inline_arrow", "X-Api-Key: part1 TOKEN:\nBearer:\ntok1 -> secret2", ("part1", "tok1", "secret2"), "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]"),
        ("standalone_arrow_then_inline_arrow", "Authorization: Bearer\n->\ntok1 -> secret2", ("tok1", "secret2"), "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("chained_eol_arrows", "Authorization: Bearer\ntok1=>\ntok2->\ntok3", ("tok1", "tok2", "tok3"), "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("bearer_colon_tilde_chain", "Authorization: Bearer:\n~>\ntok1~>\nsecret2", ("tok1", "secret2"), "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("dash_host_after_tok_echo", "X-Api-Key: secret1\nTOKEN:\n- Host: secret1.example.com", ("secret1",), "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]"),
        ("dash_host_after_status_echo", "X-Api-Key: secret1\nTOKEN: validation succeeded\n- Host: secret1.example.com", ("secret1",), "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]"),
        ("dash_host_after_tok_benign", "X-Api-Key: secret1\nTOKEN:\n- Host: api.example.com", ("secret1",), "X-Api-Key: [REDACTED]\nTOKEN:\n- Host: api.example.com", "X-Api-Key: [REDACTED]"),
        ("eol_arrow_then_status", "Authorization: Bearer\ntok1->\nstatus=200", ("tok1",), "Authorization: [REDACTED]\nstatus=200", "Authorization: [REDACTED] status=200"),
        ("mw_attached_unmatched_eol", "X-Api-Key: part1\ntok1),\nstatus=200", ("part1", "tok1"), "X-Api-Key: [REDACTED]\nstatus=200", "X-Api-Key: [REDACTED] status=200"),
        ("mw_attached_matched_eol", "(X-Api-Key: part1\ntok1),\nstatus=200", ("part1", "tok1"), "(X-Api-Key: [REDACTED]),\nstatus=200", "(X-Api-Key: [REDACTED]), status=200"),
        ("lead_comma_paren_eol", "Authorization: Bearer\ntok1 ,)\nstatus=200", ("tok1",), "Authorization: [REDACTED]\nstatus=200", "Authorization: [REDACTED] status=200"),
        ("lead_comma_paren_eol_opened", "(Authorization: Bearer\ntok1 ,)\nstatus=200", ("tok1",), "(Authorization: [REDACTED]\nstatus=200", "(Authorization: [REDACTED] status=200"),
        ("xak_lead_comma_paren_eol", "X-Api-Key: part1\ntok1 ,)\nstatus=200", ("part1", "tok1"), "X-Api-Key: [REDACTED]\nstatus=200", "X-Api-Key: [REDACTED] status=200"),
        ("standalone_lead_comma_paren", "Authorization: Bearer\ntok1\n,)", ("tok1",), "Authorization: [REDACTED]\n,)", "Authorization: [REDACTED]"),
        ("standalone_lead_comma_paren_opened", "(Authorization: Bearer\ntok1\n,)", ("tok1",), "(Authorization: [REDACTED]\n,)", "(Authorization: [REDACTED]"),
        ("standalone_semi_paren", "Authorization: Bearer\ntok1\n;)", ("tok1",), "Authorization: [REDACTED]\n;)", "Authorization: [REDACTED]"),
        ("standalone_unmatched_paren", "Authorization: Bearer\ntok1\n)", ("tok1",), "Authorization: [REDACTED]\n)", "Authorization: [REDACTED]"),
        ("standalone_matched_paren", "(Authorization: Bearer\ntok1\n)", ("tok1",), "(Authorization: [REDACTED]\n)", "(Authorization: [REDACTED] )"),
        ("unmatched_closer_eol_status", "Authorization: Bearer\ntok1 ),\nstatus=200", ("tok1",), "Authorization: [REDACTED]\nstatus=200", "Authorization: [REDACTED] status=200"),
        ("matched_closer_eol_status", "(Authorization: Bearer\ntok1 ),\nstatus=200", ("tok1",), "(Authorization: [REDACTED] ),\nstatus=200", "(Authorization: [REDACTED] ), status=200"),
        ("attached_unmatched_eol_status", "Authorization: Bearer\ntok1),\nstatus=200", ("tok1",), "Authorization: [REDACTED]\nstatus=200", "Authorization: [REDACTED] status=200"),
        ("empty_tok_letmein_host", "X-Api-Key:\nTOKEN:\nletmein\nHost: letmein.example.com", ("letmein",), "X-Api-Key:\n[REDACTED]", "X-Api-Key: [REDACTED]"),
        ("part1_tok_letmein_host", "X-Api-Key: part1\nTOKEN:\nletmein\nHost: letmein.example.com", ("part1", "letmein"), "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]"),
        ("trail_tok_deadbeef_semi_host", "X-Api-Key: part1 TOKEN:\ndeadbeef\n; Host: deadbeef.example.com", ("part1", "deadbeef"), "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]"),
        ("trail_tok_deadbeef_host", "X-Api-Key: part1 TOKEN:\ndeadbeef\nHost: deadbeef.example.com", ("part1", "deadbeef"), "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]"),
        ("deadbeef_tok_host", "X-Api-Key: deadbeef\nTOKEN:\nHost: deadbeef.example.com", ("deadbeef",), "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]"),
        ("status_val_host_echo", "X-Api-Key: uniqsec123\nTOKEN: validation succeeded\nHost: uniqsec123.example.com", ("uniqsec123",), "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]"),
        ("chained_status_host_echo", "X-Api-Key: part1\nTOKEN: validation succeeded\nKEY: validated\nHost: part1.example.com", ("part1",), "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]"),
        ("bearer_tok_letmein_host", "Authorization: Bearer\nTOKEN:\nletmein\nHost: letmein.example.com", ("letmein",), "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("benign_host_after_tok_rd_idemp", "X-Api-Key:\nTOKEN:\nletmein\nHost: benign.example.com", ("letmein",), "X-Api-Key:\n[REDACTED]\nHost: benign.example.com", "X-Api-Key: [REDACTED]"),
        ("benign_host_after_status_rd_idemp", "X-Api-Key: part1\nTOKEN: validation succeeded\nHost: api.example.com", ("part1",), "X-Api-Key: [REDACTED]\nTOKEN: validation succeeded\nHost: api.example.com", "X-Api-Key: [REDACTED]"),
        ("empty_bearer_colon", "X-Api-Key:\nBearer:\nletmein", ("letmein",), "X-Api-Key:\n[REDACTED]", "X-Api-Key: [REDACTED]"),
        ("empty_bearer_comment", "X-Api-Key:\nBearer # auth\nletmein", ("letmein",), "X-Api-Key:\n[REDACTED]", "X-Api-Key: [REDACTED]"),
        ("empty_bearer_colon_comment", "X-Api-Key:\nBearer: # auth\nletmein", ("letmein",), "X-Api-Key:\n[REDACTED]", "X-Api-Key: [REDACTED]"),
        ("empty_dash_bearer", "X-Api-Key:\n- Bearer\nletmein", ("letmein",), "X-Api-Key:\n[REDACTED]", "X-Api-Key: [REDACTED]"),
        ("empty_dash_bearer_dash_letmein", "X-Api-Key:\n- Bearer\n- letmein", ("letmein",), "X-Api-Key:\n[REDACTED]", "X-Api-Key: [REDACTED]"),
        ("auth_bearer_colon", "Authorization: Bearer:\nletmein", ("letmein",), "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("auth_basic_colon", "Authorization: Basic:\nletmein", ("letmein",), "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("auth_token_colon", "Authorization: Token:\nletmein", ("letmein",), "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("auth_oauth_colon", "Authorization: OAuth:\nletmein", ("letmein",), "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("auth_bearer_colon_comment", "Authorization: Bearer: # auth\nletmein", ("letmein",), "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("auth_bearer_colon_comment_trailing_bearer", "Authorization: Bearer: # auth\nsecretB2-> secretC3\nBearer # comment", ("secretB2", "secretC3"), "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("auth_bearer_colon_comment_trailing_quote", 'Authorization: Bearer: # auth\nsecretB2-> secretC3\n"secretB2 status=200', ("secretB2", "secretC3"), "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("closed_wrapper_then_indented_line", "(Authorization: Bearer\ntok1 ), next_field\n  indented_line3", ("tok1",), "(Authorization: [REDACTED] ), next_field\n  indented_line3", "(Authorization: [REDACTED] ), next_field indented_line3"),
        ("dot_before_closed_wrapper_then_indent", "(Authorization: [REDACTED]. ), next_field\n  indented_line3", (), "(Authorization: [REDACTED]. ), next_field\n  indented_line3", "(Authorization: [REDACTED]. ), next_field indented_line3"),
        ("unmatched_paren_then_arrow_tok", "Authorization: Bearer\ntok1 )\n->\ntok2", ("tok1", "tok2"), "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("unmatched_paren_then_status_arrow", "Authorization: Bearer\ntok1 )\nstatus=200\n->\ntok2", ("tok1", "tok2"), "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("unmatched_paren_then_status_prose", "Authorization: Bearer\ntok1 )\nstatus=200\nsome_secret_prose", ("tok1", "some_secret_prose"), "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("unmatched_paren_then_status_benign_prose", "Authorization: Bearer\ntok1 )\nstatus=200\nSome benign prose line.", ("tok1",), "Authorization: [REDACTED]\nstatus=200\nSome benign prose line.", "Authorization: [REDACTED]"),
        ("xak_unmatched_paren_then_arrow", "X-Api-Key: val1 )\n->\ntok2", ("val1", "tok2"), "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]"),
        ("xak_unmatched_paren_then_status_arrow", "X-Api-Key: val1 )\nstatus=200\n->\ntok2", ("val1", "tok2"), "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]"),
        ("xak_unmatched_paren_then_status_prose", "X-Api-Key: val1 )\nstatus=200\nsecret_prose_line", ("val1", "secret_prose_line"), "X-Api-Key: [REDACTED]", "X-Api-Key: [REDACTED]"),
        ("unmatched_paren_then_tok2", "Authorization: Bearer\ntok1 )\ntok2", ("tok1", "tok2"), "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("line3_standalone_paren_then_arrow", "Authorization: Bearer\ntok1\n)\n->\ntok2", ("tok1",), "Authorization: [REDACTED]\n)\n->\ntok2", "Authorization: [REDACTED]"),
        ("setcookie_token_multichar_closer", "Set-Cookie: sid=secretA1\nTOKEN:\nsecretB2 }, next_field\nsecretB2 status=200", ("secretA1", "secretB2"), "Set-Cookie: sid=[REDACTED], [REDACTED] status=200", "Set-Cookie: sid=[REDACTED], [REDACTED] status=200"),
        ("cookie_token_multichar_closer", "Cookie: sid=secretA1\nTOKEN:\nsecretB2 }, next_field", ("secretA1", "secretB2"), "Cookie: sid=[REDACTED]", "Cookie: sid=[REDACTED]"),
        ("cookie_unsafe_tail_then_closer", "Cookie: sid=secretA1\nRequest failed status=200 trace_id=secretA1\nsecretB2 ), next_field\nelapsed=12ms", ("secretA1",), "Cookie: sid=[REDACTED]\nsecretB2 ), next_field\nelapsed=12ms", "Cookie: sid=[REDACTED]"),
        ("cookie_unsafe_tail_then_arrow", "Cookie: sid=secretA1\nRequest failed status=200 trace_id=secretA1\nsecretB2-> secretC3", ("secretA1",), "Cookie: sid=[REDACTED]\nsecretB2-> secretC3", "Cookie: sid=[REDACTED]"),
        ("closed_wrapper_then_arrow_line", "(Authorization: Bearer\ntok1 ), next_field\n->\ntok2", ("tok1",), "(Authorization: [REDACTED] ), next_field\n->\ntok2", "(Authorization: [REDACTED] ), next_field -> tok2"),
        ("xak_closed_wrapper_then_bi_fat_arrow", "(X-Api-Key: secretA1 TOKEN:\nsecretB2 ), next_field\nsecretB2<=> secretC3", ("secretA1",), "(X-Api-Key: [REDACTED] ), next_field\nsecretB2<=> secretC3", "(X-Api-Key: [REDACTED] ), next_field secretB2<=> secretC3"),
        ("status_stop_then_standalone_arrow", "Authorization: Bearer\ntok1 status=200\n->\ntok2", ("tok1", "tok2"), "Authorization: [REDACTED]", "Authorization: [REDACTED]"),
        ("auth_bearer_colon_status", "Authorization: Bearer:\nstatus=200", (), "Authorization: [REDACTED]\nstatus=200", "Authorization: [REDACTED] status=200"),
    ):
      with self.subTest(arrow_host_and_empty_scheme=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=2000)
        for out in (rt1, ss1, sv1):
          self.assertEqual(out, expect_rt)
        self.assertEqual(rd1, expect_rd)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_string(ss1), ss1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)
        for sec in leaked:
          self.assertNotIn(sec, rt1)
          self.assertNotIn(sec, rd1)

    # 6b. Set-Cookie / Cookie headers ignore non-cookie arrow and closing-wrapper
    #     heuristics so cookie parameter boundaries stay intact on row paths.
    for label, raw, expected_rt in (
        ("setcookie_arrow_attached_closer", "Set-Cookie: sid=secretA1\n=>\nsecretB2), status=200", "Set-Cookie: sid=[REDACTED]\n=>\nsecretB2), status=200"),
        ("setcookie_tilde_lead_comma_closer", "Set-Cookie: sid=secretA1\n~>\nsecretB2 ,) next_field", "Set-Cookie: sid=[REDACTED]\n~>\nsecretB2 ,) next_field"),
    ):
      with self.subTest(cookie_arrow_closer_guard=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        for out in (rt1, ss1, sv1):
          self.assertEqual(out, expected_rt)
          self.assertNotIn("secretA1", out)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_string(ss1), ss1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)

    # 7. O(N) scaling on a long leading token followed by many ',' / '>'
    #    operator tokens (2 KB vs 8 KB: `_line_starts_follow_word_phrase`
    #    computed at most once per line).
    orig_fw = sanitize._line_starts_follow_word_phrase
    fw_times: list[float] = []
    for n_tok in (1000, 4000):
      op_payload = (
          "Authorization: Bearer\n"
          + ("a" * n_tok)
          + (" , >" * (n_tok // 4))
          + " tailsecret"
      )
      fw_calls = [0]

      def _count_fw(t: str, s: int, e: int) -> bool:
        fw_calls[0] += 1
        return orig_fw(t, s, e)

      t0 = time.perf_counter()
      with mock.patch.object(
          sanitize, "_line_starts_follow_word_phrase", side_effect=_count_fw
      ):
        op_out = sanitize.redact_text(op_payload)
      fw_times.append(time.perf_counter() - t0)
      self.assertEqual(fw_calls[0], 1)
      self.assertNotIn("tailsecret", op_out)
      self.assertEqual(sanitize.redact_text(op_out), op_out)
    self.assertLess(fw_times[1], 1.0)

  def test_per_line_encloser_tracking_cookie_nameless_wrap_angle_arrows_and_marker_len(
      self,
  ) -> None:
    """Tracks per-line quote-aware enclosing brackets monotonically in O(N)
    without a 256-byte lookback cliff, preserves Cookie/Set-Cookie nameless
    wrap idempotency, propagates mid_value_wrap_cont colon labels and reachable
    strict_row_wrap echo absorption, unifies `>` vs `<=>`/`=>` handling, and
    respects `_MAX_REDACTED_MARKER_LEN` for long custom redacted tags."""
    # 1. Long >256-byte quoted unclosed '(' and >256-byte open '(' cliff cases.
    long_x280 = "x" * 280
    long_x245 = "x" * 245
    ghp_sample = "ghp" + "_" + ("K" * 36)
    gapi_env_prefix = "AIza" + "SyA12345678901234567890123_secret_key"
    for label, raw, expect_rt, expect_rd, leaked in (
        (
            "long_quoted_unclosed_paren_over_256b",
            f'msg="{long_x280} (" Authorization: Bearer\ntok1 ), more',
            f'msg="{long_x280} (" Authorization: [REDACTED]',
            f'msg="{long_x280} (" Authorization: [REDACTED]',
            ("tok1", "more"),
        ),
        (
            "long_open_paren_over_256b_preserved",
            f"(a={long_x280} Authorization: Bearer\ntok1 ), status=200",
            f"(a={long_x280} Authorization: [REDACTED] ), status=200",
            f"(a={long_x280} Authorization: [REDACTED] ), status=200",
            ("tok1",),
        ),
        (
            "open_paren_cliff_across_earlier_redaction",
            f"(token=a {long_x245} Authorization: Bearer\ntok1 ), status=200",
            f"(token=[REDACTED] {long_x245} Authorization: [REDACTED] ), status=200",
            f"(token=[REDACTED] {long_x245} Authorization: [REDACTED] ), status=200",
            ("tok1",),
        ),
        (
            "setcookie_nameless_val_semi_status_closer",
            "Set-Cookie: sid=secA1;\nval1\n; status=200\nsecB2), status=200",
            "Set-Cookie: sid=[REDACTED];\n[REDACTED]; status=[REDACTED]), status=200",
            "Set-Cookie: sid=[REDACTED]; [REDACTED]; status=[REDACTED], status=[REDACTED]",
            ("secA1", "val1", "secB2"),
        ),
        (
            "cookie_nameless_val_semi_status_closer",
            "Cookie: sid=secA1;\nval1\n; status=200\nsecB2), status=200",
            "Cookie: sid=[REDACTED];\n[REDACTED]; status=[REDACTED]), status=200",
            "Cookie: sid=[REDACTED]; [REDACTED]; status=[REDACTED]",
            ("secA1", "val1", "secB2"),
        ),
        (
            "mid_value_wrap_cont_colon_label_secret",
            "X-Api-Key: part1\ntok2-> TOKEN:\nsecret3",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "tok2", "secret3"),
        ),
        (
            "unmatched_paren_status_echoed_trace_id",
            "Authorization: Bearer\ntok1 )\nstatus=200\ntrace_id=tok1",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("tok1",),
        ),
        (
            "angle_bi_fat_arrow_eol_redacts_secret",
            "<Authorization: Bearer\nabc<=>\nsecret2",
            "<Authorization: [REDACTED]",
            "<Authorization: [REDACTED]",
            ("abc", "secret2"),
        ),
        (
            "angle_b64_eq_preserves_next_field",
            "<Authorization: Bearer\nabc=> next_field",
            "<Authorization: [REDACTED]> next_field",
            "<Authorization: [REDACTED]> next_field",
            ("abc",),
        ),
        (
            "angle_b64_eq_preserves_status",
            "<Authorization: Bearer\nabc=> status=401",
            "<Authorization: [REDACTED]> status=401",
            "<Authorization: [REDACTED]> status=401",
            ("abc",),
        ),
        (
            "trailing_spaced_gt_unmatched_idemp",
            "Authorization: Bearer\ntok1 >\nstatus=200",
            "Authorization: [REDACTED]\nstatus=200",
            "Authorization: [REDACTED] status=200",
            ("tok1",),
        ),
        (
            "trailing_spaced_gt_unmatched_secret",
            "Authorization: Bearer\ntok1 > secret2",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("tok1", "secret2"),
        ),
        (
            "opened_angle_spaced_gt_preserves_next_field",
            "<Authorization: Bearer\ntok1 > next_field",
            "<Authorization: [REDACTED] > next_field",
            "<Authorization: [REDACTED] > next_field",
            ("tok1",),
        ),
        (
            "long_custom_redacted_marker_over_40_chars",
            "X-Api-Key: [REDACTED:custom-redaction-marker-tag-value-over-40-chars]\nletmein99",
            "X-Api-Key: [REDACTED:custom-redaction-marker-tag-value-over-40-chars]\nletmein99",
            "X-Api-Key: [REDACTED]",
            (),
        ),
        (
            "long_custom_redacted_marker_standalone_arrow",
            "X-Api-Key: [REDACTED:custom-redaction-marker-tag-value-over-40-chars]\n->\ntok2",
            "X-Api-Key: [REDACTED:custom-redaction-marker-tag-value-over-40-chars]\n->\ntok2",
            "X-Api-Key: [REDACTED]",
            (),
        ),
        (
            "long_custom_redacted_marker_open_bracket_arrow",
            "[X-Api-Key: [REDACTED:custom-redaction-marker-tag-value-over-40-chars]\n->\ntok2",
            "[X-Api-Key: [REDACTED:custom-redaction-marker-tag-value-over-40-chars]\n->\ntok2",
            "[X-Api-Key: [REDACTED]",
            (),
        ),
        (
            "lt_comparison_operator_before_fat_arrow",
            "if latency < 5ms: Authorization: Bearer\nabc=> LEAKED_SECRET",
            "if latency < 5ms: Authorization: [REDACTED]",
            "if latency < 5ms: Authorization: [REDACTED]",
            ("abc", "LEAKED_SECRET"),
        ),
        (
            "lt_comparison_operator_over_256b_before_fat_arrow",
            f"if latency < 5ms: {long_x280} Authorization: Bearer\nabc=> LEAKED_SECRET",
            f"if latency < 5ms: {long_x280} Authorization: [REDACTED]",
            f"if latency < 5ms: {long_x280} Authorization: [REDACTED]",
            ("abc", "LEAKED_SECRET"),
        ),
        (
            "lt_le_operator_not_encloser",
            "if a<=5: Authorization: Bearer\nabc=> LEAKED_SECRET",
            "if a<=5: Authorization: [REDACTED]",
            "if a<=5: Authorization: [REDACTED]",
            ("abc", "LEAKED_SECRET"),
        ),
        (
            "lt_ne_operator_not_encloser",
            "if a<>5: Authorization: Bearer\nabc=> LEAKED_SECRET",
            "if a<>5: Authorization: [REDACTED]",
            "if a<>5: Authorization: [REDACTED]",
            ("abc", "LEAKED_SECRET"),
        ),
        (
            "lt_shift_operator_not_encloser",
            "if a<<2: Authorization: Bearer\nabc=> LEAKED_SECRET",
            "if a<<2: Authorization: [REDACTED]",
            "if a<<2: Authorization: [REDACTED]",
            ("abc", "LEAKED_SECRET"),
        ),
        (
            "earlier_env_span_with_paren_short",
            "api_key=sec(ret123 Authorization: Bearer\ntok1 ), LEAKED_SECRET",
            "api_key=[REDACTED] Authorization: [REDACTED]",
            "api_key=[REDACTED] Authorization: [REDACTED]",
            ("ret123", "tok1", "LEAKED_SECRET"),
        ),
        (
            "earlier_env_span_with_paren_over_256b",
            f"api_key=sec(ret123 {long_x280} Authorization: Bearer\ntok1 ), LEAKED_SECRET",
            f"api_key=[REDACTED] {long_x280} Authorization: [REDACTED]",
            f"api_key=[REDACTED] {long_x280} Authorization: [REDACTED]",
            ("ret123", "tok1", "LEAKED_SECRET"),
        ),
        (
            "earlier_cli_span_with_paren_over_256b",
            f"--api-key=sec(ret123 {long_x280} Authorization: Bearer\ntok1 ), LEAKED_SECRET",
            f"--api-key=[REDACTED] {long_x280} Authorization: [REDACTED]",
            f"--api-key=[REDACTED] {long_x280} Authorization: [REDACTED]",
            ("ret123", "tok1", "LEAKED_SECRET"),
        ),
        (
            "earlier_header_trailing_single_quote_closes_quote_frame",
            "note '(prefix X-Api-Key: sec1' Authorization: Bearer\ntok2 ), LEAKED_SECRET",
            "note '(prefix X-Api-Key: [REDACTED]' Authorization: [REDACTED]",
            "note '(prefix X-Api-Key: [REDACTED]' Authorization: [REDACTED]",
            ("sec1", "tok2", "LEAKED_SECRET"),
        ),
        (
            "earlier_header_quoted_value_before_closing_single_quote",
            'note \'(prefix X-Api-Key: "sec1"\' Authorization: Bearer\ntok2 ), LEAKED_SECRET',
            'note \'(prefix X-Api-Key: "[REDACTED]"\' Authorization: [REDACTED]',
            'note \'(prefix X-Api-Key: "[REDACTED]"\' Authorization: [REDACTED]',
            ("sec1", "tok2", "LEAKED_SECRET"),
        ),
        (
            "multi_status_chain_before_trailing_gt_secret",
            "X-Api-Key: secretA1 TOKEN:\nsecretB2 status=200\nstatus=200\nsecretB2 >",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("secretA1", "secretB2"),
        ),
        (
            "multi_status_chain_before_fat_arrow_kv",
            "Authorization: Bearer\nabc=> status=401\nstatus=200\nsecretB2=>",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("abc", "secretB2"),
        ),
        (
            "mid_value_wrap_cont_auth_scheme_colon_secret",
            "X-Api-Key: part1\ntok2-> Bearer:\nsecret3",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "tok2", "secret3"),
        ),
        (
            "auth_scheme_arrow_basic_colon_secret",
            "Authorization: Bearer\ntok2-> Basic:\nsecret3",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("tok2", "secret3"),
        ),
        (
            "mid_value_wrap_cont_auth_scheme_colon_benign_status",
            "X-Api-Key: part1\ntok2-> Bearer:\nstatus=200",
            "X-Api-Key: [REDACTED]\nstatus=200",
            "X-Api-Key: [REDACTED] status=200",
            ("part1", "tok2"),
        ),
        (
            "angle_bi_fat_arrow_followed_by_unmatched_closer_status",
            "<Authorization: Bearer\nabc<=>\nLEAKED_SECRET\n), status=200",
            "<Authorization: [REDACTED]\n), status=200",
            "<Authorization: [REDACTED]",
            ("abc", "LEAKED_SECRET"),
        ),
        (
            "trailing_apostrophe_after_redacted_env_not_quote_opener",
            "api_key=sec1' msg='(' Authorization: Bearer\ntok2 ), LEAKED_SECRET",
            "api_key=[REDACTED]' msg='(' Authorization: [REDACTED]",
            "api_key=[REDACTED]' msg='(' Authorization: [REDACTED]",
            ("sec1", "tok2", "LEAKED_SECRET"),
        ),
        (
            "trailing_apostrophe_after_redacted_env_over_256b",
            f"api_key=sec1' {long_x280} msg='(' Authorization: Bearer\ntok2 ), LEAKED_SECRET",
            f"api_key=[REDACTED]' {long_x280} msg='(' Authorization: [REDACTED]",
            f"api_key=[REDACTED]' {long_x280} msg='(' Authorization: [REDACTED]",
            ("sec1", "tok2", "LEAKED_SECRET"),
        ),
        (
            "trailing_apostrophe_after_redacted_cli_not_quote_opener",
            "--api-key=sec1' msg='(' Authorization: Bearer\ntok2 ), LEAKED_SECRET",
            "--api-key=[REDACTED]' msg='(' Authorization: [REDACTED]",
            "--api-key=[REDACTED]' msg='(' Authorization: [REDACTED]",
            ("sec1", "tok2", "LEAKED_SECRET"),
        ),
        (
            "trailing_apostrophe_after_redacted_ghp_not_quote_opener",
            f"{ghp_sample}' msg='(' Authorization: Bearer\ntok2 ), LEAKED_SECRET",
            "[REDACTED:github-token]' msg='(' Authorization: [REDACTED]",
            "[REDACTED:github-token]' msg='(' Authorization: [REDACTED]",
            (ghp_sample, "tok2", "LEAKED_SECRET"),
        ),
        (
            "trailing_apostrophe_after_redacted_ghp_over_256b",
            f"{ghp_sample}' {long_x280} msg='(' Authorization: Bearer\ntok2 ), LEAKED_SECRET",
            f"[REDACTED:github-token]' {long_x280} msg='(' Authorization: [REDACTED]",
            f"[REDACTED:github-token]' {long_x280} msg='(' Authorization: [REDACTED]",
            (ghp_sample, "tok2", "LEAKED_SECRET"),
        ),
        (
            "unspaced_lt_digit_comparison_not_encloser",
            "if a<5: Authorization: Bearer\nabc=> LEAKED_SECRET",
            "if a<5: Authorization: [REDACTED]",
            "if a<5: Authorization: [REDACTED]",
            ("abc", "LEAKED_SECRET"),
        ),
        (
            "unspaced_lt_ident_comparison_not_encloser",
            "if a<b: Authorization: Bearer\nabc=> LEAKED_SECRET",
            "if a<b: Authorization: [REDACTED]",
            "if a<b: Authorization: [REDACTED]",
            ("abc", "LEAKED_SECRET"),
        ),
        (
            "unspaced_paren_lt_comparison_not_encloser",
            "if (x)<5: Authorization: Bearer\nabc=> LEAKED_SECRET",
            "if (x)<5: Authorization: [REDACTED]",
            "if (x)<5: Authorization: [REDACTED]",
            ("abc", "LEAKED_SECRET"),
        ),
        (
            "for_loop_lt_comparison_not_encloser",
            "for(i=0;i<n;i++) Authorization: Bearer\nabc=> LEAKED_SECRET",
            "for(i=0;i<n;i++) Authorization: [REDACTED]",
            "for(i=0;i<n;i++) Authorization: [REDACTED]",
            ("abc", "LEAKED_SECRET"),
        ),
        (
            "lt_tilde_operator_not_encloser",
            "a <~ b: Authorization: Bearer\nabc=> LEAKED_SECRET",
            "a <~ b: Authorization: [REDACTED]",
            "a <~ b: Authorization: [REDACTED]",
            ("abc", "LEAKED_SECRET"),
        ),
        (
            "closed_paren_over_256b_unspaced_lt_chained_status_gt",
            f"(token=a) {long_x280} if a<b: Authorization: Bearer\ntok1),\nstatus=200\nstatus=200\ntok1 >",
            f"(token=[REDACTED]) {long_x280} if a<b: Authorization: [REDACTED]",
            f"(token=[REDACTED]) {long_x280} if a<b: Authorization: [REDACTED]",
            ("tok1",),
        ),
        (
            "angle_http_wrapper_still_opens_encloser",
            "<http://example.com Authorization: Bearer\nabc=> next_field",
            "<http://example.com Authorization: [REDACTED]> next_field",
            "<http://example.com Authorization: [REDACTED]> next_field",
            ("abc",),
        ),
        (
            "angle_paren_wrapper_still_opens_encloser",
            "<(Authorization: Bearer\nabc=> next_field",
            "<(Authorization: [REDACTED]> next_field",
            "<(Authorization: [REDACTED]> next_field",
            ("abc",),
        ),
        (
            "env_floor_clamped_past_earlier_redacted_prefix",
            f"{gapi_env_prefix}=val(123 Authorization: Bearer\ntok2 ), status=200",
            "[REDACTED:google-api-key]ey=val(123 Authorization: [REDACTED] ), status=200",
            "[REDACTED:google-api-key]ey=val(123 Authorization: [REDACTED] ), status=200",
            ("tok2",),
        ),
        (
            "env_floor_clamped_past_earlier_redacted_prefix_over_256b",
            f"{gapi_env_prefix}=val(123 {long_x280} Authorization: Bearer\ntok2 ), status=200",
            f"[REDACTED:google-api-key]ey=val(123 {long_x280} Authorization: [REDACTED] ), status=200",
            f"[REDACTED:google-api-key]ey=val(123 {long_x280} Authorization: [REDACTED] ), status=200",
            ("tok2",),
        ),
    ):
      with self.subTest(case=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=2000)
        for out in (rt1, ss1, sv1):
          self.assertEqual(out, expect_rt)
        self.assertEqual(rd1, expect_rd)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_string(ss1), ss1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        for sec in leaked:
          self.assertNotIn(sec, rt1)
          self.assertNotIn(sec, rd1)

    # 2. O(N) scaling on a single 64 KB line containing many headers, quotes,
    #    and enclosing brackets (16 KB vs 64 KB must stay strictly linear).
    unit = '(msg="ok (x)" X-Api-Key: sec12345 ), '
    p16 = unit * (16384 // len(unit))
    p64 = unit * (65536 // len(unit))
    sanitize.redact_text(unit * 4)
    dts16 = []
    dts64 = []
    o16 = ""
    o64 = ""
    for _ in range(3):
      t0 = time.perf_counter()
      o16 = sanitize.redact_text(p16)
      dts16.append(time.perf_counter() - t0)
      t1 = time.perf_counter()
      o64 = sanitize.redact_text(p64)
      dts64.append(time.perf_counter() - t1)
    dt16 = sorted(dts16)[1]
    dt64 = sorted(dts64)[1]
    self.assertNotIn("sec12345", o16)
    self.assertNotIn("sec12345", o64)
    self.assertLess(dt64, 2.0)
    self.assertLessEqual(dt64 / max(dt16, 1e-2), 8.0)

  def test_wrapped_header_encloser_cookie_tail_diag_idempotency_and_nul_scaling(
      self,
  ) -> None:
    """Verifies `<` opener precision (`<maxRetries`, `\"a\"<s:`, `1.<x:`, `<{`),
    safe-tail gating for `=>` inside `<...>`, Cookie/Set-Cookie leading
    `[REDACTED]` unsafe-tail scanning, `after_redacted` preservation before `<`,
    `<Cookie:`/`<Set-Cookie:` `=>` handling, `auth_scheme_only`/`secret_label_cont`
    lookahead before secret lines, `redact_diagnostic` idempotency on `<=>` and
    unmatched closers, and O(N) scaling on 64 KB NUL-delimited `=` lines."""
    ghp_sample = "ghp" + "_" + ("K" * 36)
    for label, raw, expect_rt, expect_rd, leaked in (
        # 1. `=>` inside open `<...>` + tightened `<` opener heuristic + `<{`.
        (
            "angle_eq_arrow_inline_secret_redacted",
            "<Authorization: Bearer\nabc=> SECRET",
            "<Authorization: [REDACTED]",
            "<Authorization: [REDACTED]",
            ("abc", "SECRET"),
        ),
        (
            "angle_eq_arrow_newline_secret_redacted",
            "<Authorization: Bearer\nabc=>\nSECRET",
            "<Authorization: [REDACTED]",
            "<Authorization: [REDACTED]",
            ("abc", "SECRET"),
        ),
        (
            "angle_eq_arrow_safe_next_field_preserved",
            "<Authorization: Bearer\nabc=> next_field",
            "<Authorization: [REDACTED]> next_field",
            "<Authorization: [REDACTED]> next_field",
            ("abc",),
        ),
        (
            "angle_eq_arrow_safe_status_preserved",
            "<Authorization: Bearer\nabc=> status=401",
            "<Authorization: [REDACTED]> status=401",
            "<Authorization: [REDACTED]> status=401",
            ("abc",),
        ),
        (
            "angle_eq_arrow_newline_status_preserved",
            "<Authorization: Bearer\nabc=>\nstatus=200",
            "<Authorization: [REDACTED]>\nstatus=200",
            "<Authorization: [REDACTED]> status=200",
            ("abc",),
        ),
        (
            "angle_bare_ident_maxRetries_not_encloser",
            "if <maxRetries Authorization: Bearer\nabc=> SECRET",
            "if <maxRetries Authorization: [REDACTED]",
            "if <maxRetries Authorization: [REDACTED]",
            ("abc", "SECRET"),
        ),
        (
            "angle_after_closing_dquote_not_encloser",
            '"a"<s: Authorization: Bearer\nabc=> SECRET',
            '"a"<s: Authorization: [REDACTED]',
            '"a"<s: Authorization: [REDACTED]',
            ("abc", "SECRET"),
        ),
        (
            "angle_after_float_dot_not_encloser",
            "1.<x: Authorization: Bearer\nabc=> SECRET",
            "1.<x: Authorization: [REDACTED]",
            "1.<x: Authorization: [REDACTED]",
            ("abc", "SECRET"),
        ),
        (
            "angle_open_brace_wrapper_opens_encloser",
            "<{Authorization: Bearer\nabc=> next_field",
            "<{Authorization: [REDACTED]> next_field",
            "<{Authorization: [REDACTED]> next_field",
            ("abc",),
        ),
        # 2. Cookie / Set-Cookie continuation lines starting with `[REDACTED]`.
        (
            "cookie_leading_redacted_with_unsafe_otp_tail",
            "Cookie: sid=secA1;\n[REDACTED]; status=200 otp=987654",
            "Cookie: sid=[REDACTED];\n[REDACTED]; status=[REDACTED]",
            "Cookie: sid=[REDACTED]; [REDACTED]; status=[REDACTED]",
            ("secA1", "987654"),
        ),
        (
            "setcookie_leading_redacted_with_unsafe_otp_tail",
            "Set-Cookie: sid=secA1;\n[REDACTED]; status=200 otp=987654",
            "Set-Cookie: sid=[REDACTED];\n[REDACTED]; status=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; [REDACTED]; status=[REDACTED]",
            ("secA1", "987654"),
        ),
        (
            "cookie_multi_redacted_custom_tag_unsafe_otp_tail",
            "Cookie: sid=secA1;\n[REDACTED]; [REDACTED:custom-tag]; status=200 otp=987654",
            "Cookie: sid=[REDACTED];\n[REDACTED]; [REDACTED:custom-tag]; status=[REDACTED]",
            "Cookie: sid=[REDACTED]; [REDACTED]; [REDACTED:custom-tag]; status=[REDACTED]",
            ("secA1", "987654"),
        ),
        (
            "cookie_leading_redacted_safe_status_preserved",
            "Cookie: sid=secA1;\n[REDACTED]; status=200",
            "Cookie: sid=[REDACTED];\n[REDACTED]; status=200",
            "Cookie: sid=[REDACTED]; [REDACTED]; status=[REDACTED]",
            ("secA1",),
        ),
        # 3. `<` directly after an earlier redacted span stays closed on Pass 1 & 2.
        (
            "angle_after_earlier_ghp_span_not_encloser",
            f"{ghp_sample}<Authorization: Bearer\nabc=> next_field",
            "[REDACTED:github-token]<Authorization: [REDACTED]",
            "[REDACTED:github-token]<Authorization: [REDACTED]",
            (ghp_sample, "abc"),
        ),
        (
            "angle_after_earlier_quoted_bearer_span_not_encloser",
            'Bearer "sec123"<Authorization: Bearer\nabc=> next_field',
            "Bearer [REDACTED]<Authorization: [REDACTED]",
            "Bearer [REDACTED]<Authorization: [REDACTED]",
            ("sec123", "abc"),
        ),
        (
            "angle_after_earlier_plus_bearer_span_not_encloser",
            "Bearer sec123+<Authorization: Bearer\nabc=> next_field",
            "Bearer [REDACTED]<Authorization: [REDACTED]",
            "Bearer [REDACTED]<Authorization: [REDACTED]",
            ("sec123", "abc"),
        ),
        # 4. `<Cookie:` / `<Set-Cookie:` with wrapped `=>` stay idempotent
        #    (`not is_cookie_hdr` on `allow_eq_angle_closer`).
        (
            "angle_cookie_semicolon_wrapped_eq_arrow_redacted",
            "<Cookie: sid=secA1;\nabc=> SECRET",
            "<Cookie: sid=[REDACTED];\nabc=[REDACTED]",
            "<Cookie: sid=[REDACTED]; abc=[REDACTED]",
            ("secA1", "SECRET"),
        ),
        (
            "angle_setcookie_semicolon_wrapped_eq_arrow_redacted",
            "<Set-Cookie: sid=secA1;\nabc=> SECRET",
            "<Set-Cookie: sid=[REDACTED];\nabc=[REDACTED]",
            "<Set-Cookie: sid=[REDACTED]; abc=[REDACTED]",
            ("secA1", "SECRET"),
        ),
        (
            "angle_cookie_token_label_eq_arrow_idemp",
            "<Cookie: sid=secA1\nTOKEN:\nabc=> next_field",
            "<Cookie: sid=[REDACTED]",
            "<Cookie: sid=[REDACTED]",
            ("secA1", "abc"),
        ),
        (
            "angle_setcookie_token_label_eq_arrow_idemp",
            "<Set-Cookie: sid=secA1\nTOKEN:\nabc=> next_field",
            "<Set-Cookie: sid=[REDACTED]",
            "<Set-Cookie: sid=[REDACTED]",
            ("secA1", "abc"),
        ),
        (
            "angle_cookie_semicolon_token_label_eq_arrow_idemp",
            "<Cookie: sid=secA1;\nTOKEN:\nabc=> next_field",
            "<Cookie: sid=[REDACTED];\n[REDACTED]",
            "<Cookie: sid=[REDACTED]; [REDACTED]",
            ("secA1", "abc"),
        ),
        # 5. `auth_scheme_only` and `secret_label_cont` diag-stop lookahead.
        (
            "auth_scheme_status_followed_by_secret_gt",
            "Authorization: Bearer\nstatus=200\ntok1 >",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("tok1",),
        ),
        (
            "secret_label_status_followed_by_secret_gt",
            "X-Api-Key: sec1 TOKEN:\nstatus=200\ntok1 >",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("sec1", "tok1"),
        ),
        (
            "auth_scheme_list_status_followed_by_secret_gt",
            "Authorization: Bearer\n+ status=200\ntok1 >",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("tok1",),
        ),
        # 6. `redact_diagnostic` Pass-2 idempotency on `<=>` & unmatched closers.
        (
            "auth_bi_arrow_semi_status_rd_idemp",
            "Authorization: Bearer\ntok1\n<=>; status=200",
            "Authorization: [REDACTED]\n<=>; status=200",
            "Authorization: [REDACTED]",
            ("tok1",),
        ),
        (
            "xak_bi_arrow_semi_status_rd_idemp",
            "X-Api-Key: part1\n<=>; status=200",
            "X-Api-Key: [REDACTED]\n<=>; status=200",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        (
            "auth_unmatched_closer_next_field_rd_idemp",
            "Authorization: Bearer\ntok1\n), next_field",
            "Authorization: [REDACTED]\n), next_field",
            "Authorization: [REDACTED]",
            ("tok1",),
        ),
        (
            "auth_unmatched_gt_next_field_rd_idemp",
            "Authorization: Bearer\ntok1\n> next_field",
            "Authorization: [REDACTED]\n> next_field",
            "Authorization: [REDACTED]",
            ("tok1",),
        ),
        (
            "cookie_bi_arrow_semi_status_idemp",
            "Cookie: sid=secA1\nabc<=>; status=200",
            "Cookie: sid=[REDACTED]; status=[REDACTED]",
            "Cookie: sid=[REDACTED]; status=[REDACTED]",
            ("secA1", "abc"),
        ),
        (
            "cookie_open_paren_bi_arrow_closer_rd_idemp",
            "(Cookie: sid=secA1\nabc<=>; status=200\n), status=200",
            "(Cookie: sid=[REDACTED]; status=[REDACTED]\n), status=200",
            "(Cookie: sid=[REDACTED]; status=[REDACTED]",
            ("secA1", "abc"),
        ),
        (
            "setcookie_open_paren_bi_arrow_closer_rd_idemp",
            "(Set-Cookie: sid=secA1\nabc<=>; status=200\n); status=200",
            "(Set-Cookie: sid=[REDACTED]; status=[REDACTED]\n); status=200",
            "(Set-Cookie: sid=[REDACTED]; status=[REDACTED]; status=[REDACTED]",
            ("secA1", "abc"),
        ),
        # 7. Lowercase bare-word secrets after `=>`, `<ident:` conditionals,
        #    inline `=> status=...` next-line echo lookahead, list-prefixed
        #    `+ status=200` / `+ secret2`, `<Cookie:` `=> status=200`, multi-word
        #    `> next_field other_word`, and `=> # SECRET` vs `=> # ok`.
        (
            "angle_eq_arrow_lowercase_hex_secret_redacted",
            "<Authorization: Bearer\nabc=> deadbeefcafebabe",
            "<Authorization: [REDACTED]",
            "<Authorization: [REDACTED]",
            ("abc", "deadbeefcafebabe"),
        ),
        (
            "angle_eq_arrow_lowercase_word_secret_redacted",
            "<Authorization: Bearer\nabc=> letmein",
            "<Authorization: [REDACTED]",
            "<Authorization: [REDACTED]",
            ("abc", "letmein"),
        ),
        (
            "angle_brace_eq_arrow_lowercase_hex_secret_redacted",
            "<{Authorization: Bearer\nabc=> deadbeefcafebabe",
            "<{Authorization: [REDACTED]",
            "<{Authorization: [REDACTED]",
            ("abc", "deadbeefcafebabe"),
        ),
        (
            "angle_brace_eq_arrow_lowercase_word_secret_redacted",
            "<{Authorization: Bearer\nabc=> letmein",
            "<{Authorization: [REDACTED]",
            "<{Authorization: [REDACTED]",
            ("abc", "letmein"),
        ),
        (
            "conditional_lt_maxRetries_colon_not_encloser",
            "if <maxRetries: Authorization: Bearer:\ntok1=> status=401\nLEAKED_SECRET",
            "if <maxRetries: Authorization: [REDACTED]",
            "if <maxRetries: Authorization: [REDACTED]",
            ("tok1", "LEAKED_SECRET"),
        ),
        (
            "conditional_lt_short_ident_colon_not_encloser",
            "if x <b: Authorization: Bearer:\ntok1=> status=401\nLEAKED_SECRET",
            "if x <b: Authorization: [REDACTED]",
            "if x <b: Authorization: [REDACTED]",
            ("tok1", "LEAKED_SECRET"),
        ),
        (
            "conditional_lt_maxRetries_colon_xak_not_encloser",
            "if <maxRetries: X-Api-Key: sec1 TOKEN:=> next_field\nTOKEN:\nabc=> next_field\nLEAKED_SECRET",
            "if <maxRetries: X-Api-Key: [REDACTED]",
            "if <maxRetries: X-Api-Key: [REDACTED]",
            ("sec1", "abc", "LEAKED_SECRET"),
        ),
        (
            "angle_brace_eq_arrow_status_then_trace_id_echo",
            "<{Authorization: Bearer:\nabcd12=> status=401\nstatus=200\nTRACE_ID: abcd12",
            "<{Authorization: [REDACTED]",
            "<{Authorization: [REDACTED]",
            ("abcd12",),
        ),
        (
            "angle_eq_arrow_status_then_lowercase_trace_id_echo",
            "<Authorization: Bearer\nabcd12=> status=200\ntrace_id=abcd12",
            "<Authorization: [REDACTED]",
            "<Authorization: [REDACTED]",
            ("abcd12",),
        ),
        (
            "angle_eq_arrow_plus_status_then_plus_secret_redacted",
            "<Authorization: Bearer\nabc=>\n+ status=200\n+ secret2",
            "<Authorization: [REDACTED]",
            "<Authorization: [REDACTED]",
            ("abc", "secret2"),
        ),
        (
            "auth_scheme_plus_status_then_plus_secret_redacted",
            "Authorization: Bearer\n+ status=200\n+ secret2",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("secret2",),
        ),
        (
            "angle_cookie_eq_arrow_inline_status_idemp",
            "<Cookie: sid=secA1\nabc=> status=200",
            "<Cookie: sid=[REDACTED]",
            "<Cookie: sid=[REDACTED]",
            ("secA1", "abc"),
        ),
        (
            "angle_setcookie_eq_arrow_inline_status_idemp",
            "<Set-Cookie: sid=secA1\nabc=> status=200",
            "<Set-Cookie: sid=[REDACTED]",
            "<Set-Cookie: sid=[REDACTED]",
            ("secA1", "abc"),
        ),
        (
            "angle_cookie_eq_arrow_newline_status_idemp",
            "<Cookie: sid=secA1\nabc=>\nstatus=200",
            "<Cookie: sid=[REDACTED]\nstatus=200",
            "<Cookie: sid=[REDACTED] status=200",
            ("secA1", "abc"),
        ),
        (
            "auth_unmatched_gt_multi_word_rd_idemp",
            "Authorization: Bearer\ntok1\n> next_field other_word",
            "Authorization: [REDACTED]\n> next_field other_word",
            "Authorization: [REDACTED]",
            ("tok1",),
        ),
        (
            "markdown_blockquote_before_header_preserved",
            "> quoted markdown prose\nAuthorization: Bearer tok1",
            "> quoted markdown prose\nAuthorization: [REDACTED]",
            "> quoted markdown prose Authorization: [REDACTED]",
            ("tok1",),
        ),
        (
            "angle_eq_arrow_hash_comment_secret_redacted",
            "<Authorization: Bearer\nabc=> # SECRET",
            "<Authorization: [REDACTED]",
            "<Authorization: [REDACTED]",
            ("abc", "SECRET"),
        ),
        (
            "angle_eq_arrow_hash_comment_benign_preserved",
            "<Authorization: Bearer\nabc=> # ok",
            "<Authorization: [REDACTED]> # ok",
            "<Authorization: [REDACTED]> # ok",
            ("abc",),
        ),
        # 8. Strict `<ident:` exclusion (no sibling-header fallback), `<Cookie:`
        #    `abc=> next_field`/`foo=bar` idempotency, `# ok` followed by
        #    `Bearer sec`/`SECRET` and lowercase `# letmein`/`# deadbeef...`,
        #    and `X-Api-Key` list-prefixed `+ status=200\n+ secret2`.
        (
            "conditional_lt_maxRetries_colon_gt_secret_redacted",
            "if <maxRetries: Authorization: Bearer\ntok1 > LEAKED_SECRET",
            "if <maxRetries: Authorization: [REDACTED]",
            "if <maxRetries: Authorization: [REDACTED]",
            ("tok1", "LEAKED_SECRET"),
        ),
        (
            "conditional_lt_limit_colon_gt_secret_redacted",
            "if count <limit: Authorization: Bearer\ntok1 > LEAKED_SECRET",
            "if count <limit: Authorization: [REDACTED]",
            "if count <limit: Authorization: [REDACTED]",
            ("tok1", "LEAKED_SECRET"),
        ),
        (
            "conditional_lt_maxRetries_colon_status_closer_rd_redacted",
            "if <maxRetries: Authorization: Bearer\ntok1=> status=401\n), next_field\nLEAKED_SECRET",
            "if <maxRetries: Authorization: [REDACTED] status=401\n), next_field\nLEAKED_SECRET",
            "if <maxRetries: Authorization: [REDACTED]",
            ("tok1",),
        ),
        (
            "angle_cookie_eq_arrow_next_field_idemp",
            "<Cookie: sid=secA1\nabc=> next_field",
            "<Cookie: sid=[REDACTED]",
            "<Cookie: sid=[REDACTED]",
            ("secA1", "abc"),
        ),
        (
            "angle_setcookie_eq_arrow_next_field_idemp",
            "<Set-Cookie: sid=secA1\nabc=> next_field",
            "<Set-Cookie: sid=[REDACTED]",
            "<Set-Cookie: sid=[REDACTED]",
            ("secA1", "abc"),
        ),
        (
            "angle_cookie_eq_arrow_foo_bar_idemp",
            "<Cookie: sid=secA1\nabc=> foo=bar",
            "<Cookie: sid=[REDACTED]",
            "<Cookie: sid=[REDACTED]",
            ("secA1", "abc"),
        ),
        (
            "angle_eq_arrow_hash_ok_followed_by_bearer_sec_redacted",
            "<Authorization: Bearer\nabc=> # ok\nBearer sec",
            "<Authorization: [REDACTED]",
            "<Authorization: [REDACTED]",
            ("abc", "sec"),
        ),
        (
            "angle_eq_arrow_hash_ok_followed_by_secret_redacted",
            "<Authorization: Bearer\nabc=> # ok\nSECRET",
            "<Authorization: [REDACTED]",
            "<Authorization: [REDACTED]",
            ("abc", "SECRET"),
        ),
        (
            "angle_eq_arrow_hash_letmein_redacted",
            "<Authorization: Bearer\nabc=> # letmein",
            "<Authorization: [REDACTED]",
            "<Authorization: [REDACTED]",
            ("abc", "letmein"),
        ),
        (
            "angle_eq_arrow_next_field_hash_letmein_redacted",
            "<Authorization: Bearer\nabc=> next_field # letmein",
            "<Authorization: [REDACTED]",
            "<Authorization: [REDACTED]",
            ("abc", "letmein"),
        ),
        (
            "angle_eq_arrow_hash_deadbeef_redacted",
            "<Authorization: Bearer\nabc=> # deadbeefcafebabe",
            "<Authorization: [REDACTED]",
            "<Authorization: [REDACTED]",
            ("abc", "deadbeefcafebabe"),
        ),
        (
            "xak_token_label_plus_status_then_plus_secret_redacted",
            "X-Api-Key: part1 TOKEN:\n+ status=200\n+ secret2",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "secret2"),
        ),
        (
            "xak_bare_plus_status_then_plus_secret_rd_idemp",
            "X-Api-Key: part1\n+ status=200\n+ secret2",
            "X-Api-Key: [REDACTED]\n+ status=200\n+ secret2",
            "X-Api-Key: [REDACTED]",
            ("part1",),
        ),
        # 9. `<Cookie:`/`<Set-Cookie:` `abc=>;` / `abc=>,` + `next_field` and
        #    `abc=>\nBearer sec` idempotency, plus chained `status=200` /
        #    `code=400` between `=> # ok` and `Bearer sec` / `SECRET` vs prose.
        (
            "angle_cookie_eq_arrow_semi_next_field_idemp",
            "<Cookie: sid=secA1\nabc=>; next_field",
            "<Cookie: sid=[REDACTED]; [REDACTED]",
            "<Cookie: sid=[REDACTED]; [REDACTED]",
            ("secA1", "abc"),
        ),
        (
            "angle_setcookie_eq_arrow_semi_next_field_idemp",
            "<Set-Cookie: sid=secA1\nabc=>; next_field",
            "<Set-Cookie: sid=[REDACTED]; [REDACTED]",
            "<Set-Cookie: sid=[REDACTED]; [REDACTED]",
            ("secA1", "abc"),
        ),
        (
            "angle_cookie_eq_arrow_comma_next_field_idemp",
            "<Cookie: sid=secA1\nabc=>, next_field",
            "<Cookie: sid=[REDACTED]",
            "<Cookie: sid=[REDACTED]",
            ("secA1", "abc"),
        ),
        (
            "angle_setcookie_eq_arrow_comma_next_field_idemp",
            "<Set-Cookie: sid=secA1\nabc=>, next_field",
            "<Set-Cookie: sid=[REDACTED]",
            "<Set-Cookie: sid=[REDACTED]",
            ("secA1", "abc"),
        ),
        (
            "angle_setcookie_eq_arrow_semi_attrs_preserved",
            "<Set-Cookie: sid=secA1\nabc=>; Path=/; HttpOnly",
            "<Set-Cookie: sid=[REDACTED]; Path=/; HttpOnly",
            "<Set-Cookie: sid=[REDACTED]; Path=/; HttpOnly",
            ("secA1", "abc"),
        ),
        (
            "angle_cookie_eq_arrow_newline_bearer_sec_rd_idemp",
            "<Cookie: sid=secA1\nabc=>\nBearer sec",
            "<Cookie: sid=[REDACTED]\nBearer sec",
            "<Cookie: sid=[REDACTED]",
            ("secA1", "abc"),
        ),
        (
            "angle_setcookie_eq_arrow_newline_bearer_sec_rd_idemp",
            "<Set-Cookie: sid=secA1\nabc=>\nBearer sec",
            "<Set-Cookie: sid=[REDACTED]\nBearer sec",
            "<Set-Cookie: sid=[REDACTED]",
            ("secA1", "abc"),
        ),
        (
            "angle_eq_arrow_hash_ok_status_then_bearer_sec_redacted",
            "<Authorization: Bearer\nabc=> # ok\nstatus=200\nBearer sec",
            "<Authorization: [REDACTED]",
            "<Authorization: [REDACTED]",
            ("abc", "sec"),
        ),
        (
            "angle_eq_arrow_hash_ok_status_then_secret_redacted",
            "<Authorization: Bearer\nabc=> # ok\nstatus=200\nSECRET",
            "<Authorization: [REDACTED]",
            "<Authorization: [REDACTED]",
            ("abc", "SECRET"),
        ),
        (
            "angle_eq_arrow_hash_ok_chained_status_then_secret_redacted",
            "<Authorization: Bearer\nabc=> # ok\nstatus=200\ncode=400\nSECRET",
            "<Authorization: [REDACTED]",
            "<Authorization: [REDACTED]",
            ("abc", "SECRET"),
        ),
        (
            "angle_eq_arrow_hash_ok_status_then_benign_prose_preserved",
            "<Authorization: Bearer\nabc=> # ok\nstatus=200\nSome benign prose.",
            "<Authorization: [REDACTED]> # ok\nstatus=200\nSome benign prose.",
            "<Authorization: [REDACTED]> # ok status=200 Some benign prose.",
            ("abc",),
        ),
        # 10. `<Cookie:` / `<Set-Cookie:` newline-delimited `abc=>;\n...` and
        #     `abc=>,\n...` Pass-2 idempotency across all 4 entry points.
        (
            "angle_cookie_eq_arrow_semi_nl_next_field_idemp",
            "<Cookie: sid=secA1\nabc=>;\nnext_field",
            "<Cookie: sid=[REDACTED];\n[REDACTED]",
            "<Cookie: sid=[REDACTED]; [REDACTED]",
            ("secA1", "abc"),
        ),
        (
            "angle_setcookie_eq_arrow_semi_nl_next_field_idemp",
            "<Set-Cookie: sid=secA1\nabc=>;\nnext_field",
            "<Set-Cookie: sid=[REDACTED];\n[REDACTED]",
            "<Set-Cookie: sid=[REDACTED]; [REDACTED]",
            ("secA1", "abc"),
        ),
        (
            "angle_cookie_eq_arrow_comma_nl_next_field_idemp",
            "<Cookie: sid=secA1\nabc=>,\nnext_field",
            "<Cookie: sid=[REDACTED]",
            "<Cookie: sid=[REDACTED]",
            ("secA1", "abc"),
        ),
        (
            "angle_setcookie_eq_arrow_comma_nl_next_field_idemp",
            "<Set-Cookie: sid=secA1\nabc=>,\nnext_field",
            "<Set-Cookie: sid=[REDACTED]",
            "<Set-Cookie: sid=[REDACTED]",
            ("secA1", "abc"),
        ),
        (
            "angle_cookie_eq_arrow_semi_nl_path_httponly_idemp",
            "<Cookie: sid=secA1\nabc=>;\nPath=/; HttpOnly",
            "<Cookie: sid=[REDACTED];\nPath=/; HttpOnly",
            "<Cookie: sid=[REDACTED]; Path=/; HttpOnly",
            ("secA1", "abc"),
        ),
        (
            "angle_setcookie_eq_arrow_semi_nl_path_httponly_preserved",
            "<Set-Cookie: sid=secA1\nabc=>;\nPath=/; HttpOnly",
            "<Set-Cookie: sid=[REDACTED];\nPath=/; HttpOnly",
            "<Set-Cookie: sid=[REDACTED]; Path=/; HttpOnly",
            ("secA1", "abc"),
        ),
        (
            "angle_setcookie_eq_arrow_semi_nl_status_idemp",
            "<Set-Cookie: sid=secA1\nabc=>;\nstatus=200",
            "<Set-Cookie: sid=[REDACTED];\nstatus=[REDACTED]",
            "<Set-Cookie: sid=[REDACTED]; status=[REDACTED]",
            ("secA1", "abc"),
        ),
        (
            "angle_cookie_eq_arrow_comma_nl_status_preserved_idemp",
            "<Cookie: sid=secA1\nabc=>,\nstatus=200",
            "<Cookie: sid=[REDACTED]\nstatus=200",
            "<Cookie: sid=[REDACTED] status=200",
            ("secA1", "abc"),
        ),
        (
            "angle_cookie_eq_arrow_semi_nl_status_idemp",
            "<Cookie: sid=secA1\nabc=>;\nstatus=200",
            "<Cookie: sid=[REDACTED];\nstatus=[REDACTED]",
            "<Cookie: sid=[REDACTED]; status=[REDACTED]",
            ("secA1", "abc"),
        ),
        (
            "angle_setcookie_eq_arrow_semi_nl_bearer_sec_idemp",
            "<Set-Cookie: sid=secA1\nabc=>;\nBearer sec",
            "<Set-Cookie: sid=[REDACTED];\nBearer sec",
            "<Set-Cookie: sid=[REDACTED]; [REDACTED]",
            ("secA1", "abc"),
        ),
        (
            "angle_cookie_eq_arrow_semi_nl_bearer_sec_idemp",
            "<Cookie: sid=secA1\nabc=>;\nBearer sec",
            "<Cookie: sid=[REDACTED];\nBearer sec",
            "<Cookie: sid=[REDACTED]; [REDACTED]",
            ("secA1", "abc"),
        ),
        (
            "setcookie_numeric_angle_semi_nl_path_httponly_preserved",
            "Set-Cookie: a=222222222222>;\nPath=/; HttpOnly",
            "Set-Cookie: a=[REDACTED];\nPath=/; HttpOnly",
            "Set-Cookie: a=[REDACTED]; Path=/; HttpOnly",
            ("222222222222",),
        ),
        (
            "xak_eq_arrow_semi_nl_bearer_sec_rd_idemp",
            "X-Api-Key: part1\nabc=>;\nBearer sec",
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("part1", "abc", "sec"),
        ),
    ):
      with self.subTest(case=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=2000)
        for out in (rt1, ss1, sv1):
          self.assertEqual(out, expect_rt)
        self.assertEqual(rd1, expect_rd)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_string(ss1), ss1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)
        for sec in leaked:
          self.assertNotIn(sec, rt1)
          self.assertNotIn(sec, rd1)

    # O(N) scaling on a 64 KB NUL-delimited line dense with `=` tokens
    # (precomputed `nul_bounds_set` avoids O(N^2) frozenset rebuilds per `=`).
    nul_unit = "token=x\x00"
    n16 = (nul_unit * (16384 // len(nul_unit))) + "Authorization: Bearer tok1"
    n64 = (nul_unit * (65536 // len(nul_unit))) + "Authorization: Bearer tok1"
    sanitize.redact_text(nul_unit * 8 + "Authorization: Bearer tok1")
    nd16 = []
    nd64 = []
    no16 = ""
    no64 = ""
    for _ in range(3):
      t0 = time.perf_counter()
      no16 = sanitize.redact_text(n16)
      nd16.append(time.perf_counter() - t0)
      t1 = time.perf_counter()
      no64 = sanitize.redact_text(n64)
      nd64.append(time.perf_counter() - t1)
    m16 = sorted(nd16)[1]
    m64 = sorted(nd64)[1]
    self.assertNotIn("tok1", no16)
    self.assertNotIn("tok1", no64)
    self.assertLess(m64, 2.0)
    self.assertLessEqual(m64 / max(m16, 1e-2), 8.0)

  def test_safe_field_preservation_md_quotes_angle_wrappers_indented_errors_and_cookie_parity(
      self,
  ) -> None:
    """Preserves safe extended bullet fields, Markdown-quoted status/code lines,
    quoted/compact angle wrappers, indented log-prefix lines across two
    diagnostic passes, and canonical Cookie attributes while closing Cookie
    comma-newline leaks and aligning `->`/`=>`/`~>` and inline comma shapes."""
    import bigquery_rest  # pylint: disable=g-import-not-at-top
    import state  # pylint: disable=g-import-not-at-top

    # 1. Bullet lists of safe extended HTTP fields across all 5 non-cookie headers.
    for hdr in (
        "Authorization",
        "Proxy-Authorization",
        "X-Api-Key",
        "X-Auth-Token",
        "X-Goog-Api-Key",
    ):
      for suffix_label, field2 in (("method", "method=GET"), ("latency", "latency=12ms")):
        raw = f"{hdr}:\n* [REDACTED]\n* status=401\n* {field2}"
        exp_rt = f"{hdr}:\n[REDACTED]\n* status=401\n* {field2}"
        exp_rd = f"{hdr}: [REDACTED] * status=401 * {field2}"
        with self.subTest(bullet_safe=f"{hdr}_{suffix_label}"):
          rt1 = sanitize.redact_text(raw)
          ss1 = sanitize.sanitize_string(raw)
          sv1 = sanitize.sanitize_value({"m": raw})["m"]
          rd1 = sanitize.redact_diagnostic(raw, max_chars=2000)
          for out in (rt1, ss1, sv1):
            self.assertEqual(out, exp_rt)
          self.assertEqual(rd1, exp_rd)
          self.assertEqual(sanitize.redact_text(rt1), rt1)
          self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)

    for label, raw, expect_rt, expect_rd, leaked in (
        # 1b. Unsafe second bullet still fails closed.
        (
            "bullet_unsafe_otp_second_item_redacted",
            "Authorization:\n* [REDACTED]\n* status=401\n* otp=123456",
            "Authorization:\n[REDACTED]",
            "Authorization: [REDACTED]",
            ("123456",),
        ),
        # 2. Markdown-quoted header followed by quoted status/code lines.
        (
            "md_quote_header_preserves_status_and_code",
            "> Authorization: [REDACTED]\n> status=403\n> code=7",
            "> Authorization: [REDACTED]\n> status=403\n> code=7",
            "> Authorization: [REDACTED] > status=403 > code=7",
            (),
        ),
        (
            "md_quote_xak_secret_preserves_status_and_code",
            "> X-Api-Key: secret123\n> status=403\n> code=7",
            "> X-Api-Key: [REDACTED]\n> status=403\n> code=7",
            "> X-Api-Key: [REDACTED] > status=403 > code=7",
            ("secret123",),
        ),
        (
            "md_quote_unsafe_line3_redacted_in_diagnostic",
            "> Authorization: [REDACTED]\n> status=403\n> secret2",
            "> Authorization: [REDACTED]\n> status=403\n> secret2",
            "> Authorization: [REDACTED]",
            (),
        ),
        # 3. Quoted and compact angle wrappers preserve closing `>` and status.
        (
            "json_quoted_angle_wrapper_preserves_status",
            '{"message": "<Authorization: [REDACTED]> status=401", "id": 42}',
            '{"message": "<Authorization: [REDACTED]> status=401", "id": 42}',
            '{"message": "<Authorization: [REDACTED]> status=401", "id": 42}',
            (),
        ),
        (
            "single_quoted_angle_wrapper_preserves_status",
            "{'message': '<Authorization: [REDACTED]> status=401', 'id': 42}",
            "{'message': '<Authorization: [REDACTED]> status=401', 'id': 42}",
            "{'message': '<Authorization: [REDACTED]> status=401', 'id': 42}",
            (),
        ),
        (
            "compact_angle_authorization_preserves_status",
            "<Authorization:[REDACTED]> status=401",
            "<Authorization:[REDACTED]> status=401",
            "<Authorization:[REDACTED]> status=401",
            (),
        ),
        (
            "compact_angle_xak_preserves_status",
            "<X-Api-Key:[REDACTED]> status=401",
            "<X-Api-Key:[REDACTED]> status=401",
            "<X-Api-Key:[REDACTED]> status=401",
            (),
        ),
        # 4. Indented log-prefix line after `<Authorization: Bearer\nabc=>\n`.
        (
            "indented_error_log_line_preserved_across_two_rd_passes",
            "<Authorization: Bearer\nabc=>\n  [ERROR] Retry timed out",
            "<Authorization: [REDACTED]>\n  [ERROR] Retry timed out",
            "<Authorization: [REDACTED]> [ERROR] Retry timed out",
            ("abc",),
        ),
        (
            "indented_secret_line_still_redacted",
            "<Authorization: Bearer\nabc=>\n  secret_continuation_val",
            "<Authorization: [REDACTED]",
            "<Authorization: [REDACTED]",
            ("abc", "secret_continuation_val"),
        ),
        # 5. Request Cookie continuations preserve canonical attributes.
        (
            "cookie_line1_eq_arrow_semi_nl_path_httponly_preserved",
            "<Cookie: session=demo abc=>;\nPath=/; HttpOnly",
            "<Cookie: session=[REDACTED];\nPath=/; HttpOnly",
            "<Cookie: session=[REDACTED]; Path=/; HttpOnly",
            ("demo", "abc"),
        ),
        (
            "cookie_eq_arrow_semi_nl_domain_samesite_secure_preserved",
            "<Cookie: sid=secA1\nabc=>;\nDomain=example.com; SameSite=Lax; Secure",
            "<Cookie: sid=[REDACTED];\nDomain=example.com; SameSite=Lax; Secure",
            "<Cookie: sid=[REDACTED]; Domain=example.com; SameSite=Lax; Secure",
            ("secA1", "abc"),
        ),
        # 6. Cookie `abc=>,\nsecret_token_value` redacts in both rt and rd.
        (
            "cookie_line1_eq_arrow_comma_nl_secret_redacted",
            "<Cookie: session=demo abc=>,\nsecret_token_value",
            "<Cookie: session=[REDACTED]",
            "<Cookie: session=[REDACTED]",
            ("demo", "abc", "secret_token_value"),
        ),
        (
            "cookie_line2_eq_arrow_comma_nl_secret_redacted",
            "<Cookie: sid=secA1\nabc=>,\nsecret_token_value",
            "<Cookie: sid=[REDACTED]",
            "<Cookie: sid=[REDACTED]",
            ("secA1", "abc", "secret_token_value"),
        ),
        (
            "setcookie_line1_eq_arrow_comma_nl_secret_redacted",
            "<Set-Cookie: session=demo abc=>,\nsecret_token_value",
            "<Set-Cookie: session=[REDACTED]",
            "<Set-Cookie: session=[REDACTED]",
            ("demo", "abc", "secret_token_value"),
        ),
        (
            "setcookie_eq_arrow_comma_nl_status_preserved_idemp",
            "<Set-Cookie: sid=secA1\nabc=>,\nstatus=200",
            "<Set-Cookie: sid=[REDACTED]\nstatus=200",
            "<Set-Cookie: sid=[REDACTED] status=200",
            ("secA1", "abc"),
        ),
        # 7. Cookie & Set-Cookie arrow parity across all 3 operators (`->`, `=>`, `~>`).
        (
            "cookie_dash_arrow_next_field_idemp",
            "<Cookie: sid=demo\nabc-> next_field",
            "<Cookie: sid=[REDACTED]",
            "<Cookie: sid=[REDACTED]",
            ("demo", "abc", "next_field"),
        ),
        (
            "setcookie_dash_arrow_next_field_idemp",
            "<Set-Cookie: sid=demo\nabc-> next_field",
            "<Set-Cookie: sid=[REDACTED]",
            "<Set-Cookie: sid=[REDACTED]",
            ("demo", "abc", "next_field"),
        ),
        (
            "cookie_tilde_arrow_next_field_idemp",
            "<Cookie: sid=demo\nabc~> next_field",
            "<Cookie: sid=[REDACTED]",
            "<Cookie: sid=[REDACTED]",
            ("demo", "abc", "next_field"),
        ),
        (
            "setcookie_tilde_arrow_next_field_idemp",
            "<Set-Cookie: sid=demo\nabc~> next_field",
            "<Set-Cookie: sid=[REDACTED]",
            "<Set-Cookie: sid=[REDACTED]",
            ("demo", "abc", "next_field"),
        ),
        (
            "cookie_eq_arrow_next_field_parity",
            "<Cookie: sid=demo\nabc=> next_field",
            "<Cookie: sid=[REDACTED]",
            "<Cookie: sid=[REDACTED]",
            ("demo", "abc", "next_field"),
        ),
        (
            "setcookie_eq_arrow_next_field_parity",
            "<Set-Cookie: sid=demo\nabc=> next_field",
            "<Set-Cookie: sid=[REDACTED]",
            "<Set-Cookie: sid=[REDACTED]",
            ("demo", "abc", "next_field"),
        ),
        # 8. Inline `abc=>, next_field` matches between Cookie and Set-Cookie.
        (
            "cookie_inline_eq_arrow_comma_next_field_parity",
            "<Cookie: sid=demo abc=>, next_field",
            "<Cookie: sid=[REDACTED]",
            "<Cookie: sid=[REDACTED]",
            ("demo", "abc", "next_field"),
        ),
        (
            "setcookie_inline_eq_arrow_comma_next_field_parity",
            "<Set-Cookie: sid=demo abc=>, next_field",
            "<Set-Cookie: sid=[REDACTED]",
            "<Set-Cookie: sid=[REDACTED]",
            ("demo", "abc", "next_field"),
        ),
        # 9. Cookie obs-fold continuations after arrow suffixes, request Cookie
        #    attribute clamping idempotency, echoed trace_id & bulleted otp
        #    after cookie arrow-comma wraps, indented `Bearer:` schemes, and
        #    quoted angle `~>,` / `->,` / `=>,` continuations.
        (
            "cookie_dash_arrow_followed_by_indented_obsfold_secret",
            "<Cookie: sid=sec1\nabc-> next_field\n  LEAKED_SECRET",
            "<Cookie: sid=[REDACTED]",
            "<Cookie: sid=[REDACTED]",
            ("sec1", "abc", "next_field", "LEAKED_SECRET"),
        ),
        (
            "setcookie_dash_arrow_comma_followed_by_indented_obsfold_secret",
            "Set-Cookie: sid=sec1->,\nabc-> next_field\n  LEAKED_SECRET",
            "Set-Cookie: sid=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]",
            ("sec1", "abc", "next_field", "LEAKED_SECRET"),
        ),
        (
            "cookie_path_attr_newline_status_rd_idemp",
            "Cookie: sid=sec1; Path=/\nstatus=200",
            "Cookie: sid=[REDACTED]; Path=/\nstatus=200",
            "Cookie: sid=[REDACTED]; Path=/ status=200",
            ("sec1",),
        ),
        (
            "cookie_path_httponly_attr_newline_status_rd_idemp",
            "Cookie: sid=sec1; Path=/; HttpOnly\nstatus=200",
            "Cookie: sid=[REDACTED]; Path=/; HttpOnly\nstatus=200",
            "Cookie: sid=[REDACTED]; Path=/; HttpOnly status=200",
            ("sec1",),
        ),
        (
            "setcookie_eq_arrow_comma_status_then_echoed_trace_id_redacted",
            "Set-Cookie: sid=secretA1=>,\nstatus=200\ntrace_id=secretA1",
            "Set-Cookie: sid=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]",
            ("secretA1",),
        ),
        (
            "cookie_eq_arrow_comma_status_then_echoed_trace_id_redacted",
            "Cookie: sid=secretA1=>,\nstatus=200\ntrace_id=secretA1",
            "Cookie: sid=[REDACTED]",
            "Cookie: sid=[REDACTED]",
            ("secretA1",),
        ),
        (
            "setcookie_tilde_arrow_comma_bullet_status_otp_rd_idemp",
            "Set-Cookie: sid=secretA1~>,\n* status=401\n* otp=987654",
            "Set-Cookie: sid=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]",
            ("secretA1", "987654"),
        ),
        (
            "cookie_tilde_arrow_comma_bullet_status_otp_rd_idemp",
            "Cookie: sid=secretA1~>,\n* status=401\n* otp=987654",
            "Cookie: sid=[REDACTED]",
            "Cookie: sid=[REDACTED]",
            ("secretA1", "987654"),
        ),
        (
            "angle_eq_arrow_followed_by_indented_bearer_colon_secret",
            "<Authorization: Bearer\nabc=>\n  Bearer: LEAKED_SECRET",
            "<Authorization: [REDACTED]",
            "<Authorization: [REDACTED]",
            ("abc", "LEAKED_SECRET"),
        ),
        (
            "angle_eq_arrow_followed_by_indented_bare_bearer_colon_secret",
            "<Authorization: Bearer\nabc=>\n  Bearer:\n  LEAKED_SECRET",
            "<Authorization: [REDACTED]",
            "<Authorization: [REDACTED]",
            ("abc", "LEAKED_SECRET"),
        ),
        (
            "angle_eq_arrow_hash_ok_followed_by_indented_bearer_colon_secret",
            "<Authorization: Bearer\nabc=> # ok\n  Bearer:\n  LEAKED_SECRET",
            "<Authorization: [REDACTED]",
            "<Authorization: [REDACTED]",
            ("abc", "LEAKED_SECRET"),
        ),
        (
            "json_quoted_angle_tilde_arrow_comma_nl_secret_redacted",
            '{"message": "<Authorization: Bearer\nSecTwo876543~>,\nSecThr765432',
            '{"message": "<Authorization: [REDACTED]',
            '{"message": "<Authorization: [REDACTED]',
            ("SecTwo876543", "SecThr765432"),
        ),
        (
            "json_quoted_angle_dash_arrow_comma_nl_secret_redacted",
            '{"message": "<Authorization: Bearer\nSecTwo876543->,\nSecThr765432',
            '{"message": "<Authorization: [REDACTED]',
            '{"message": "<Authorization: [REDACTED]',
            ("SecTwo876543", "SecThr765432"),
        ),
        (
            "json_quoted_angle_eq_arrow_comma_nl_secret_redacted",
            '{"message": "<Authorization: Bearer\nSecTwo876543=>,\nSecThr765432',
            '{"message": "<Authorization: [REDACTED]',
            '{"message": "<Authorization: [REDACTED]',
            ("SecTwo876543", "SecThr765432"),
        ),
        (
            "x_api_key_eq_arrow_semicolon_bearer_indented_error_rd_idemp",
            "X-Api-Key: part1\nabc=>;\nBearer sec\n  [ERROR] Retry timed out",
            "X-Api-Key: [REDACTED]\n  [ERROR] Retry timed out",
            "X-Api-Key: [REDACTED]",
            ("part1", "abc", "sec"),
        ),
        (
            "angle_auth_tilde_arrow_comma_indented_iso_log_rd_idemp",
            "<Authorization: Bearer\nSecTwo876543~>,\n  2026-12-12T00:00:00Z INFO retry ok",
            "<Authorization: [REDACTED]\n  2026-12-12T00:00:00Z INFO retry ok",
            "<Authorization: [REDACTED]",
            ("SecTwo876543",),
        ),
        (
            "angle_x_api_key_eq_arrow_semicolon_bearer_indented_error_rd_idemp",
            "<X-Api-Key: part1\nabc=>;\nBearer sec\n  [ERROR] Retry timed out",
            "<X-Api-Key: [REDACTED]\n  [ERROR] Retry timed out",
            "<X-Api-Key: [REDACTED]",
            ("part1", "abc", "sec"),
        ),
        (
            "setcookie_tilde_arrow_comma_md_quote_basic_secret_rd_closed",
            "Set-Cookie: sid=sec1~>,\n> status=403\n> code=7\n  Basic: LEAKED_SECRET",
            "Set-Cookie: sid=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]",
            ("sec1", "LEAKED_SECRET"),
        ),
        (
            "setcookie_tilde_arrow_comma_md_quote_indented_iso_log_rd_idemp",
            "Set-Cookie: sid=SecTwo876543~>,\n> status=403\n> code=7\n  2026-12-12T00:00:00Z INFO retry ok",
            "Set-Cookie: sid=[REDACTED]\n  2026-12-12T00:00:00Z INFO retry ok",
            "Set-Cookie: sid=[REDACTED]",
            ("SecTwo876543",),
        ),
        (
            "cookie_eq_arrow_comma_md_quote_echoed_trace_token_rd_closed",
            "Cookie: sid=sec1=>,\n> status=403\n> trace_id=sec1\n  Token: SecThr765432",
            "Cookie: sid=[REDACTED]",
            "Cookie: sid=[REDACTED]",
            ("sec1", "SecThr765432"),
        ),
        (
            "multi_header_cookie_x_api_key_md_quote_status_rd_idemp",
            "Cookie: sid=sec1\nX-Api-Key: sec2\n> status=403\n> code=7",
            "Cookie: sid=[REDACTED]\nX-Api-Key: [REDACTED]\n> status=403\n> code=7",
            "Cookie: sid=[REDACTED] X-Api-Key: [REDACTED]",
            ("sec1", "sec2"),
        ),
        (
            "multi_header_auth_x_api_key_md_quote_method_rd_idemp",
            "Authorization: Bearer sec1\nX-Api-Key: sec2\n> status=403\n> method=GET",
            "Authorization: [REDACTED]\nX-Api-Key: [REDACTED]\n> status=403\n> method=GET",
            "Authorization: [REDACTED] X-Api-Key: [REDACTED]",
            ("sec1", "sec2"),
        ),
        (
            "x_api_key_redacted_path_suffix_md_quote_status_rd_idemp",
            "X-Api-Key: [REDACTED]; Path=/\n> status=403\n> code=7",
            "X-Api-Key: [REDACTED]; Path=/\n> status=403\n> code=7",
            "X-Api-Key: [REDACTED]",
            (),
        ),
        (
            "quoted_x_api_key_redacted_path_suffix_md_quote_status_rd_idemp",
            "> X-Api-Key: [REDACTED]; Path=/\n> status=403\n> code=7",
            "> X-Api-Key: [REDACTED]; Path=/\n> status=403\n> code=7",
            "> X-Api-Key: [REDACTED]",
            (),
        ),
        (
            "yaml_cookie_tilde_arrow_comma_wrapped_path_httponly_secret_rt_idemp",
            "- Cookie: sid=SecTwo876543~>,\n; Path=/; HttpOnly\nSecTwo876543>\n> status=403\n> method=GET",
            "- Cookie: sid=[REDACTED]; Path=/; [REDACTED]",
            "- Cookie: sid=[REDACTED]; Path=/; [REDACTED]",
            ("SecTwo876543",),
        ),
        (
            "prefixed_cookie_dash_arrow_semi_comment_path_httponly_secret_rt_idemp",
            "msg: Cookie: sid=SecTwo876543->;\n=> # ok\n; Path=/; HttpOnly\nLEAKED_SECRET",
            "msg: Cookie: sid=[REDACTED];\n[REDACTED]; Path=/; [REDACTED]",
            "msg: Cookie: sid=[REDACTED]; [REDACTED]; Path=/; [REDACTED]",
            ("SecTwo876543", "LEAKED_SECRET"),
        ),
        (
            "auth_sibling_cookie_wrapped_httponly_rd_idemp",
            "Authorization: Bearer SecOne123456\nCookie: sid=SecOne123456\ncode=7\nstatus=403\nPath=/; HttpOnly",
            "Authorization: Bearer [REDACTED]\nCookie: sid=[REDACTED]\ncode=7\nstatus=403\nPath=/; HttpOnly",
            "Authorization: Bearer [REDACTED] Cookie: sid=[REDACTED]; HttpOnly",
            ("SecOne123456",),
        ),
        (
            "bracket_setcookie_dash_arrow_comma_bearer_rd_idemp",
            "[Set-Cookie: sid=SecTwo876543->,\nBearer SecTwo876543",
            "[Set-Cookie: sid=[REDACTED]\nBearer [REDACTED]",
            "[Set-Cookie: sid=[REDACTED]",
            ("SecTwo876543",),
        ),
        (
            "setcookie_wrapped_tilde_arrow_comma_next_field_rd_idemp",
            "Set-Cookie: sid=SecTwo876543>;\nabc~>,\nnext_field=ok",
            "Set-Cookie: sid=[REDACTED];\n[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; [REDACTED]",
            ("SecTwo876543",),
        ),
        (
            "comparison_prefix_x_goog_api_key_tilde_arrow_semi_md_quote_rd_idemp",
            "if x < 5: X-Goog-Api-Key: SecTwo876543~>;\n> status=403\n=> # ok\nstatus=403; code=7",
            "if x < 5: X-Goog-Api-Key: [REDACTED]\n> status=403\n=> # ok\nstatus=403; code=7",
            "if x < 5: X-Goog-Api-Key: [REDACTED]",
            ("SecTwo876543",),
        ),
        (
            "quoted_cookie_setcookie_indented_md_quote_basic_secret_rd_closed",
            "> Cookie: sid=SecOne123456\nSet-Cookie: sid=SecTwo876543~>,\n  > status=403\n  Basic: LEAKED_SECRET",
            "> Cookie: sid=[REDACTED]\nSet-Cookie: sid=[REDACTED]",
            "> Cookie: sid=[REDACTED] Set-Cookie: sid=[REDACTED]",
            ("SecOne123456", "SecTwo876543", "LEAKED_SECRET"),
        ),
        (
            "indented_setcookie_eq_arrow_comma_md_quote_secret_redacted",
            "  Set-Cookie: sid=SecTwo876543=>,\n  > status=403\nLEAKED_SECRET",
            "  Set-Cookie: sid=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]",
            ("SecTwo876543", "LEAKED_SECRET"),
        ),
        (
            "comparison_setcookie_eq_arrow_comma_dash_status_secret_redacted",
            "if x < 5: Set-Cookie: sid=SecTwo876543=>,\n- status=403\nSecThr765432",
            "if x < 5: Set-Cookie: sid=[REDACTED]",
            "if x < 5: Set-Cookie: sid=[REDACTED]",
            ("SecTwo876543", "SecThr765432"),
        ),
        (
            "setcookie_tilde_arrow_comma_domain_obs_fold_secret_redacted",
            "Set-Cookie: sid=SecTwo876543~>,\nDomain=example.com; SameSite=Lax; Secure\n  SecThr765432",
            "Set-Cookie: sid=[REDACTED]; SameSite=Lax; [REDACTED]",
            "Set-Cookie: sid=[REDACTED]; SameSite=Lax; [REDACTED]",
            ("SecTwo876543", "SecThr765432"),
        ),
        (
            "cookie_tilde_arrow_comma_domain_obs_fold_secret_redacted",
            "Cookie: sid=SecTwo876543~>,\nDomain=example.com; SameSite=Lax; Secure\n  SecThr765432",
            "Cookie: sid=[REDACTED]; SameSite=Lax; [REDACTED]",
            "Cookie: sid=[REDACTED]; SameSite=Lax; [REDACTED]",
            ("SecTwo876543", "SecThr765432"),
        ),
        (
            "setcookie_tilde_arrow_comma_domain_obs_fold_bearer_secret_redacted",
            "Set-Cookie: sid=SecTwo876543~>,\nDomain=example.com; SameSite=Lax; Secure\n  - Bearer: SecThr765432",
            "Set-Cookie: sid=[REDACTED]; SameSite=Lax; [REDACTED]",
            "Set-Cookie: sid=[REDACTED]; SameSite=Lax; [REDACTED]",
            ("SecTwo876543", "SecThr765432"),
        ),
        (
            "setcookie_tilde_arrow_comma_domain_no_obs_fold_preserved",
            "Set-Cookie: sid=SecTwo876543~>,\nDomain=example.com; SameSite=Lax; Secure",
            "Set-Cookie: sid=[REDACTED]\nDomain=example.com; SameSite=Lax; Secure",
            "Set-Cookie: sid=[REDACTED]; SameSite=Lax; Secure",
            ("SecTwo876543",),
        ),
        (
            "setcookie_eq_arrow_comma_wrapped_tilde_next_field_obs_fold_redacted",
            "Set-Cookie: sid=SecTwo876543=>,\nabc~>,\nnext_field=ok\n  SecThr765432",
            "Set-Cookie: sid=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]",
            ("SecTwo876543", "SecThr765432"),
        ),
        (
            "cookie_eq_arrow_comma_wrapped_tilde_next_field_obs_fold_redacted",
            "Cookie: sid=SecTwo876543=>,\nabc~>,\nnext_field=ok\n  SecThr765432",
            "Cookie: sid=[REDACTED]",
            "Cookie: sid=[REDACTED]",
            ("SecTwo876543", "SecThr765432"),
        ),
        (
            "setcookie_semicolon_wrapped_tilde_next_field_obs_fold_redacted",
            "Set-Cookie: sid=SecTwo876543>;\nabc~>,\nnext_field=ok\n  SecThr765432",
            "Set-Cookie: sid=[REDACTED];\n[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; [REDACTED]",
            ("SecTwo876543", "SecThr765432"),
        ),
        (
            "setcookie_tilde_arrow_comma_star_status_obs_fold_bearer_redacted",
            "[Set-Cookie: sid=SecTwo876543~>,\n* status=401\n  - Bearer: SecThr765432",
            "[Set-Cookie: sid=[REDACTED]",
            "[Set-Cookie: sid=[REDACTED]",
            ("SecTwo876543", "SecThr765432"),
        ),
        (
            "sibling_cookie_x_api_key_tilde_arrow_bullet_method_rd_idemp",
            "Cookie: sid=SecOne987654\nX-Api-Key: SecTwo876543\nabc~> next_field\n* status=401\n* method=GET",
            "Cookie: sid=[REDACTED]\nX-Api-Key: [REDACTED]\n* method=GET",
            "Cookie: sid=[REDACTED] X-Api-Key: [REDACTED]",
            ("SecOne987654", "SecTwo876543"),
        ),
        (
            "sibling_auth_x_api_key_eq_arrow_bullet_latency_rd_idemp",
            "Authorization: Bearer SecOne987654\nX-Api-Key: SecTwo876543\nabc=> next_field\n* status=401\n* latency=12ms",
            "Authorization: Bearer [REDACTED]\nX-Api-Key: [REDACTED]\n* latency=12ms",
            "Authorization: Bearer [REDACTED] X-Api-Key: [REDACTED]",
            ("SecOne987654", "SecTwo876543"),
        ),
        (
            "sibling_cookie_x_api_key_bullet_status_method_rd_idemp",
            "Cookie: sid=SecOne987654\nX-Api-Key: SecTwo876543\n* status=401\n* method=GET",
            "Cookie: sid=[REDACTED]\nX-Api-Key: [REDACTED]\n* status=401\n* method=GET",
            "Cookie: sid=[REDACTED] X-Api-Key: [REDACTED]",
            ("SecOne987654", "SecTwo876543"),
        ),
        (
            "sibling_auth_x_api_key_bullet_status_latency_rd_idemp",
            "Authorization: Bearer SecOne987654\nX-Api-Key: SecTwo876543\n* status=401\n* latency=12ms",
            "Authorization: Bearer [REDACTED]\nX-Api-Key: [REDACTED]\n* status=401\n* latency=12ms",
            "Authorization: Bearer [REDACTED] X-Api-Key: [REDACTED]",
            ("SecOne987654", "SecTwo876543"),
        ),
        (
            "compact_angle_x_api_key_redacted_path_md_quote_status_rd_idemp",
            "<X-Api-Key:[REDACTED]; Path=/\n> status=403\n> method=GET",
            "<X-Api-Key:[REDACTED]; Path=/\n> status=403\n> method=GET",
            "<X-Api-Key:[REDACTED]",
            (),
        ),
        (
            "json_quoted_angle_x_api_key_redacted_path_md_quote_status_rd_idemp",
            '{"message": "<X-Api-Key: [REDACTED]; Path=/\n> status=403\n> method=GET',
            '{"message": "<X-Api-Key: [REDACTED]; Path=/\n> status=403\n> method=GET',
            '{"message": "<X-Api-Key: [REDACTED]',
            (),
        ),
        (
            "yaml_empty_x_goog_api_key_dash_arrow_bullet_method_rd_idemp",
            "- X-Goog-Api-Key:\nnext_field=SecThr765432\nabc-> next_field\n* method=GET",
            "- X-Goog-Api-Key:\n[REDACTED]\nabc-> next_field\n* method=GET",
            "- X-Goog-Api-Key: [REDACTED]",
            ("SecThr765432",),
        ),
        (
            "setcookie_tilde_arrow_comma_domain_trailing_otp_redacted",
            "Set-Cookie: sid=SecTwo876543~>,\nDomain=example.com; otp=987654",
            "Set-Cookie: sid=[REDACTED]; otp=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; otp=[REDACTED]",
            ("SecTwo876543", "987654"),
        ),
        (
            "setcookie_tilde_arrow_comma_domain_trailing_csrf_redacted",
            "Set-Cookie: sid=SecTwo876543~>,\nDomain=example.com; csrf=AbCdEf123456",
            "Set-Cookie: sid=[REDACTED]; csrf=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; csrf=[REDACTED]",
            ("SecTwo876543", "AbCdEf123456"),
        ),
        (
            "setcookie_tilde_arrow_comma_domain_invalid_samesite_redacted",
            "Set-Cookie: sid=SecTwo876543~>,\nDomain=example.com; SameSite=EvilSecret99",
            "Set-Cookie: sid=[REDACTED]; SameSite=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; SameSite=[REDACTED]",
            ("SecTwo876543", "EvilSecret99"),
        ),
        (
            "setcookie_tilde_arrow_comma_domain_invalid_max_age_redacted",
            "Set-Cookie: sid=SecTwo876543~>,\nDomain=example.com; Max-Age=abc",
            "Set-Cookie: sid=[REDACTED]; Max-Age=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; Max-Age=[REDACTED]",
            ("SecTwo876543", "abc"),
        ),
        (
            "setcookie_tilde_arrow_comma_domain_httponly_otp_redacted",
            "Set-Cookie: sid=SecTwo876543~>,\nDomain=example.com; HttpOnly; otp=987654",
            "Set-Cookie: sid=[REDACTED]; HttpOnly; otp=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; HttpOnly; otp=[REDACTED]",
            ("SecTwo876543", "987654"),
        ),
        (
            "setcookie_tilde_arrow_comma_domain_session2_redacted",
            "Set-Cookie: sid=SecTwo876543~>,\nDomain=example.com; session2=SecThr765432",
            "Set-Cookie: sid=[REDACTED]; session2=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; session2=[REDACTED]",
            ("SecTwo876543", "SecThr765432"),
        ),
        (
            "setcookie_eq_arrow_comma_samesite_session2_redacted",
            "Set-Cookie: sid=SecTwo876543=>,\nSameSite=Lax; session2=SecThr765432",
            "Set-Cookie: sid=[REDACTED]; session2=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; session2=[REDACTED]",
            ("SecTwo876543", "SecThr765432"),
        ),
        (
            "setcookie_tilde_arrow_comma_expires_session2_redacted",
            "Set-Cookie: sid=SecTwo876543~>,\nExpires=Wed, 21 Oct 2026 07:28:00 GMT; session2=SecThr765432",
            "Set-Cookie: sid=[REDACTED], [REDACTED]; session2=[REDACTED]",
            "Set-Cookie: sid=[REDACTED], [REDACTED]; session2=[REDACTED]",
            ("SecTwo876543", "SecThr765432"),
        ),
        (
            "cookie_tilde_arrow_comma_domain_lowercase_path_secret_redacted",
            "Cookie: sid=SecTwo876543~>,\nDomain=example.com; path=/secret",
            "Cookie: sid=[REDACTED]; path=[REDACTED]",
            "Cookie: sid=[REDACTED]; path=[REDACTED]",
            ("SecTwo876543", "/secret"),
        ),
        (
            "cookie_tilde_arrow_comma_domain_sid2_redacted",
            "Cookie: sid=SecTwo876543~>,\nDomain=example.com; sid2=AbCdEf123456",
            "Cookie: sid=[REDACTED]; sid2=[REDACTED]",
            "Cookie: sid=[REDACTED]; sid2=[REDACTED]",
            ("SecTwo876543", "AbCdEf123456"),
        ),
        (
            "setcookie_tilde_arrow_comma_domain_comma_sid2_redacted",
            "Set-Cookie: sid=SecTwo876543~>,\nDomain=example.com, sid2=SecThr765432",
            "Set-Cookie: sid=[REDACTED], sid2=[REDACTED]",
            "Set-Cookie: sid=[REDACTED], sid2=[REDACTED]",
            ("SecTwo876543", "SecThr765432"),
        ),
        (
            "setcookie_tilde_arrow_comma_bare_secure_obs_fold_redacted",
            "Set-Cookie: sid=SecTwo876543~>,\nSecure\n  SecThr765432",
            "Set-Cookie: sid=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]",
            ("SecTwo876543", "SecThr765432"),
        ),
        (
            "setcookie_eq_arrow_comma_bare_partitioned_obs_fold_redacted",
            "Set-Cookie: sid=SecTwo876543=>,\nPartitioned\n  SecThr765432",
            "Set-Cookie: sid=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]",
            ("SecTwo876543", "SecThr765432"),
        ),
        (
            "cookie_tilde_arrow_comma_bare_secure_obs_fold_redacted",
            "Cookie: sid=SecTwo876543~>,\nSecure\n  SecThr765432",
            "Cookie: sid=[REDACTED]",
            "Cookie: sid=[REDACTED]",
            ("SecTwo876543", "SecThr765432"),
        ),
        (
            "setcookie_tilde_arrow_comma_secure_trailing_otp_redacted",
            "Set-Cookie: sid=SecTwo876543~>,\nSecure; otp=987654",
            "Set-Cookie: sid=[REDACTED]; otp=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; otp=[REDACTED]",
            ("SecTwo876543", "987654"),
        ),
        (
            "setcookie_tilde_arrow_comma_standalone_secure_preserved",
            "Set-Cookie: sid=SecTwo876543~>,\nSecure",
            "Set-Cookie: sid=[REDACTED]\nSecure",
            "Set-Cookie: sid=[REDACTED]",
            ("SecTwo876543",),
        ),
        (
            "sibling_cookie_wrapped_leading_semi_otp_rd_idemp",
            "Cookie: sid=SecOne987654\nCookie: sid=SecOne123456; Path=/; HttpOnly\n; otp=987654",
            "Cookie: sid=[REDACTED]\nCookie: sid=[REDACTED]; Path=/; HttpOnly\n; otp=[REDACTED]",
            "Cookie: sid=[REDACTED] Cookie: sid=[REDACTED]; Path=/; HttpOnly ; otp=[REDACTED]",
            ("SecOne987654", "SecOne123456", "987654"),
        ),
        (
            "sibling_auth_cookie_wrapped_leading_semi_otp_rd_idemp",
            "Authorization: Bearer SecOne987654\nCookie: sid=[REDACTED]; Path=/\n; otp=987654\nstatus=200",
            "Authorization: Bearer [REDACTED]\nCookie: sid=[REDACTED]; Path=/\n; otp=[REDACTED]\nstatus=200",
            "Authorization: Bearer [REDACTED] Cookie: sid=[REDACTED]; Path=/ ; otp=[REDACTED] status=200",
            ("SecOne987654", "987654"),
        ),
        (
            "setcookie_tilde_arrow_comma_compact_secure_semi_otp_redacted",
            "Set-Cookie: sid=SecTwo876543~>,\nSecure;otp=987654",
            "Set-Cookie: sid=[REDACTED];otp=[REDACTED]",
            "Set-Cookie: sid=[REDACTED];otp=[REDACTED]",
            ("SecTwo876543", "987654"),
        ),
        (
            "setcookie_tilde_arrow_comma_compact_partitioned_semi_otp_redacted",
            "Set-Cookie: sid=SecTwo876543~>,\nPartitioned;otp=987654",
            "Set-Cookie: sid=[REDACTED];otp=[REDACTED]",
            "Set-Cookie: sid=[REDACTED];otp=[REDACTED]",
            ("SecTwo876543", "987654"),
        ),
        (
            "setcookie_tilde_arrow_comma_compact_secure_double_semi_otp_redacted",
            "Set-Cookie: sid=SecTwo876543~>,\nSecure;;otp=987654",
            "Set-Cookie: sid=[REDACTED];;otp=[REDACTED]",
            "Set-Cookie: sid=[REDACTED];;otp=[REDACTED]",
            ("SecTwo876543", "987654"),
        ),
        (
            "setcookie_tilde_arrow_comma_compact_secure_comma_sid2_redacted",
            "Set-Cookie: sid=SecTwo876543~>,\nSecure,sid2=SecThr765432",
            "Set-Cookie: sid=[REDACTED],sid2=[REDACTED]",
            "Set-Cookie: sid=[REDACTED],sid2=[REDACTED]",
            ("SecTwo876543", "SecThr765432"),
        ),
        (
            "setcookie_eq_arrow_comma_compact_httponly_semi_otp_redacted",
            "Set-Cookie: sid=SecTwo876543=>,\nHttpOnly;otp=987654",
            "Set-Cookie: sid=[REDACTED];otp=[REDACTED]",
            "Set-Cookie: sid=[REDACTED];otp=[REDACTED]",
            ("SecTwo876543", "987654"),
        ),
        (
            "setcookie_dash_arrow_comma_compact_httponly_comma_sid2_redacted",
            "Set-Cookie: sid=SecTwo876543->,\nHttpOnly,sid2=SecThr765432",
            "Set-Cookie: sid=[REDACTED],sid2=[REDACTED]",
            "Set-Cookie: sid=[REDACTED],sid2=[REDACTED]",
            ("SecTwo876543", "SecThr765432"),
        ),
        (
            "cookie_eq_arrow_comma_compact_secure_semi_otp_redacted",
            "Cookie: sid=SecTwo876543=>,\nSecure;otp=987654",
            "Cookie: sid=[REDACTED];otp=[REDACTED]",
            "Cookie: sid=[REDACTED];otp=[REDACTED]",
            ("SecTwo876543", "987654"),
        ),
        (
            "cookie_dash_arrow_comma_compact_partitioned_comma_sid2_redacted",
            "Cookie: sid=SecTwo876543->,\nPartitioned,sid2=SecThr765432",
            "Cookie: sid=[REDACTED]",
            "Cookie: sid=[REDACTED]",
            ("SecTwo876543", "SecThr765432"),
        ),
        (
            "setcookie_tilde_arrow_comma_compact_secure_httponly_preserved",
            "Set-Cookie: sid=SecTwo876543~>,\nSecure;HttpOnly",
            "Set-Cookie: sid=[REDACTED]\nSecure;HttpOnly",
            "Set-Cookie: sid=[REDACTED];HttpOnly",
            ("SecTwo876543",),
        ),
        (
            "long_cookie_72col_eq_arrow_comma_domain_comma_sid2_redacted",
            "Cookie: sid=" + ("A" * 64) + "=>,\nDomain=example.com, sid2=SecThr765432",
            "Cookie: sid=[REDACTED]",
            "Cookie: sid=[REDACTED]",
            ("A" * 64, "SecThr765432"),
        ),
        (
            "long_cookie_72col_multi_attr_eq_arrow_comma_domain_comma_sid2_redacted",
            "Cookie: a=" + ("B" * 44) + "; Path=/; HttpOnly; tok=abcdefghijkl=>,\nDomain=example.com, sid2=SecThr765432",
            "Cookie: a=[REDACTED]; Path=/; HttpOnly; tok=[REDACTED]",
            "Cookie: a=[REDACTED]; Path=/; HttpOnly; tok=[REDACTED]",
            ("B" * 44, "abcdefghijkl", "SecThr765432"),
        ),
        (
            "long_cookie_72col_eq_arrow_comma_secure_comma_sid2_redacted",
            "Cookie: sid=" + ("A" * 64) + "=>,\nSecure, sid2=SecThr765432",
            "Cookie: sid=[REDACTED]",
            "Cookie: sid=[REDACTED]",
            ("A" * 64, "SecThr765432"),
        ),
        (
            "long_cookie_72col_eq_arrow_comma_partitioned_semi_sid2_redacted",
            "Cookie: sid=" + ("A" * 64) + "=>,\nPartitioned;sid2=SecThr765432",
            "Cookie: sid=[REDACTED];sid2=[REDACTED]",
            "Cookie: sid=[REDACTED];sid2=[REDACTED]",
            ("A" * 64, "SecThr765432"),
        ),
        (
            "long_cookie_72col_eq_arrow_comma_secure_obs_fold_redacted",
            "Cookie: sid=" + ("A" * 64) + "=>,\nSecure\n  SecThr765432",
            "Cookie: sid=[REDACTED]",
            "Cookie: sid=[REDACTED]",
            ("A" * 64, "SecThr765432"),
        ),
        (
            "long_cookie_72col_eq_arrow_comma_safe_domain_preserved",
            "Cookie: sid=" + ("A" * 64) + "=>,\nDomain=example.com; SameSite=Lax; Secure",
            "Cookie: sid=[REDACTED]\nDomain=example.com; SameSite=Lax; Secure",
            "Cookie: sid=[REDACTED]; SameSite=Lax; Secure",
            ("A" * 64,),
        ),
        (
            "long_setcookie_72col_tilde_arrow_comma_secure_httponly_tok_rt_idemp",
            "Set-Cookie: a=1; Path=/very/long/application/endpoint/path/segment; HttpOnly; tok=abcdefghijkl~>,\nSecure;HttpOnly\ntok=SecThr765432",
            "Set-Cookie: a=[REDACTED]; Path=/very/long/application/endpoint/path/segment; HttpOnly; tok=[REDACTED];[REDACTED]",
            "Set-Cookie: a=[REDACTED]; Path=/very/long/application/endpoint/path/segment; HttpOnly; tok=[REDACTED];[REDACTED]",
            ("abcdefghijkl", "SecThr765432"),
        ),
        (
            "long_setcookie_72col_tilde_arrow_comma_domain_chain_csrf_rt_idemp",
            "Set-Cookie: a=1; Path=/very/long/application/endpoint/path/segment; HttpOnly; tok=abcdefghijkl~>,\nDomain=example.com; path=/secret\nDomain=example.com; csrf=AbCdEf123456\nSecThr765432",
            "Set-Cookie: a=[REDACTED]; Path=/very/long/application/endpoint/path/segment; HttpOnly; tok=[REDACTED]; path=[REDACTED]; csrf=[REDACTED]",
            "Set-Cookie: a=[REDACTED]; Path=/very/long/application/endpoint/path/segment; HttpOnly; tok=[REDACTED]; path=[REDACTED]; csrf=[REDACTED]",
            ("abcdefghijkl", "AbCdEf123456", "SecThr765432"),
        ),
        (
            "long_cookie_72col_tilde_arrow_comma_secure_httponly_domain_comma_sid2_rt_idemp",
            "Cookie: a=" + ("B" * 44) + "; Path=/; HttpOnly; tok=abcdefghijkl~>,\nSecure;HttpOnly\nDomain=example.com, sid2=SecThr765432",
            "Cookie: a=[REDACTED]; Path=/; HttpOnly; tok=[REDACTED];[REDACTED]",
            "Cookie: a=[REDACTED]; Path=/; HttpOnly; tok=[REDACTED];[REDACTED]",
            ("B" * 44, "abcdefghijkl", "SecThr765432"),
        ),
        (
            "medium_cookie_redacted_tilde_arrow_comma_secure_httponly_tok_rt_idemp",
            "msg: Cookie: sid=[REDACTED:cookie]; Path=/; HttpOnly;~>,\nSecure;HttpOnly\ntok=SecThr765432",
            "msg: Cookie: sid=[REDACTED:cookie]; Path=/; HttpOnly;[REDACTED];[REDACTED]",
            "msg: Cookie: sid=[REDACTED:cookie]; Path=/; HttpOnly;[REDACTED];[REDACTED]",
            ("SecThr765432",),
        ),
        (
            "json_angle_cookie_redacted_dash_arrow_comma_secure_httponly_tok_bearer_rt_idemp",
            '{"message": "<Cookie: sid=[REDACTED:cookie]; Path=/; HttpOnly->,\nSecure;HttpOnly\ntok=SecThr765432\n  Bearer: SecThr765432',
            '{"message": "<Cookie: sid=[REDACTED:cookie]; Path=/; [REDACTED];[REDACTED]',
            '{"message": "<Cookie: sid=[REDACTED:cookie]; Path=/; [REDACTED];[REDACTED]',
            ("SecThr765432",),
        ),
        (
            "short_cookie_tilde_arrow_comma_secure_httponly_tok_rt_idemp",
            "Cookie: sid=SecOne987654~>,\nSecure;HttpOnly\ntok=SecThr765432",
            "Cookie: sid=[REDACTED];[REDACTED]",
            "Cookie: sid=[REDACTED];[REDACTED]",
            ("SecOne987654", "SecThr765432"),
        ),
        (
            "short_cookie_tilde_arrow_comma_secure_httponly_domain_tok_4line_rt_idemp",
            "Cookie: sid=SecOne987654~>,\nSecure;HttpOnly\nDomain=example.com; SameSite=Lax; Secure\ntok=SecThr765432",
            "Cookie: sid=[REDACTED];[REDACTED]; SameSite=Lax; [REDACTED]",
            "Cookie: sid=[REDACTED];[REDACTED]; SameSite=Lax; [REDACTED]",
            ("SecOne987654", "SecThr765432"),
        ),
        (
            "short_cookie_tilde_arrow_comma_secure_httponly_status200_preserved",
            "Cookie: sid=SecOne987654~>,\nSecure;HttpOnly\nstatus=200",
            "Cookie: sid=[REDACTED]\nSecure;HttpOnly\nstatus=200",
            "Cookie: sid=[REDACTED];HttpOnly status=200",
            ("SecOne987654",),
        ),
        (
            "setcookie_redacted_dash_arrow_comma_invalid_max_age_flag_tok_rt_idemp",
            '{"message": "<Set-Cookie: sid=[REDACTED:cookie]; Path=/; HttpOnly->,\nDomain=example.com; Max-Age=abc\nHttpOnly;Secure\ntok=SecThr765432',
            '{"message": "<Set-Cookie: sid=[REDACTED:cookie]; Path=/; [REDACTED]; Max-Age=[REDACTED];[REDACTED]',
            '{"message": "<Set-Cookie: sid=[REDACTED:cookie]; Path=/; [REDACTED]; Max-Age=[REDACTED];[REDACTED]',
            ("SecThr765432",),
        ),
        (
            "cookie_72col_tilde_arrow_comma_quote_flag_tok_bearer_rt_idemp",
            "Cookie: a=" + ("B" * 44) + "; Path=/; HttpOnly; tok=abcdefghijkl~>,\n> status=403\n> code=7\nHttpOnly;Secure\ntok=SecThr765432\n  Bearer: SecThr765432",
            "Cookie: a=[REDACTED]; Path=/; HttpOnly; tok=[REDACTED];[REDACTED]",
            "Cookie: a=[REDACTED]; Path=/; HttpOnly; tok=[REDACTED];[REDACTED]",
            ("B" * 44, "abcdefghijkl", "SecThr765432"),
        ),
        (
            "msg_cookie_tilde_arrow_comma_safe_flag_then_safe_domain_rt_idemp",
            "msg: Cookie: sid=[REDACTED:cookie]; Path=/; HttpOnly;~>,\nSecure;HttpOnly\nDomain=example.com; SameSite=Lax; Secure",
            "msg: Cookie: sid=[REDACTED:cookie]; Path=/; HttpOnly;[REDACTED]\nSecure;HttpOnly\nDomain=example.com; SameSite=Lax; Secure",
            "msg: Cookie: sid=[REDACTED:cookie]; Path=/; HttpOnly;[REDACTED];[REDACTED]; SameSite=Lax; Secure",
            (),
        ),
        (
            "long_cookie_72col_tilde_arrow_comma_safe_flag_then_safe_domain_rt_idemp",
            "Cookie: a=" + ("B" * 44) + "; Path=/; HttpOnly; tok=SecTwo876543~>,\nSecure;HttpOnly\nDomain=example.com; SameSite=Lax; Secure",
            "Cookie: a=[REDACTED]; Path=/; HttpOnly; tok=[REDACTED]\nSecure;HttpOnly\nDomain=example.com; SameSite=Lax; Secure",
            "Cookie: a=[REDACTED]; Path=/; HttpOnly; tok=[REDACTED];[REDACTED]; SameSite=Lax; Secure",
            ("B" * 44, "SecTwo876543"),
        ),
        (
            "long_setcookie_72col_eq_arrow_comma_safe_flag_then_safe_domain_rt_idemp",
            "Set-Cookie: a=1; Path=/very/long/application/endpoint/path/segment; HttpOnly; tok=SecTwo876543=>,\nSecure;HttpOnly\nDomain=example.com; SameSite=Lax; Secure",
            "Set-Cookie: a=[REDACTED]; Path=/very/long/application/endpoint/path/segment; HttpOnly; tok=[REDACTED]\nSecure;HttpOnly\nDomain=example.com; SameSite=Lax; Secure",
            "Set-Cookie: a=[REDACTED]; Path=/very/long/application/endpoint/path/segment; HttpOnly; tok=[REDACTED];[REDACTED]; SameSite=Lax; Secure",
            ("SecTwo876543",),
        ),
        (
            "cookie_tilde_arrow_comma_reversed_safe_domain_then_safe_flag_rt_idemp",
            "Cookie: sid=SecTwo876543~>,\nDomain=example.com; SameSite=Lax; Secure\nSecure;HttpOnly",
            "Cookie: sid=[REDACTED]\nDomain=example.com; SameSite=Lax; Secure\nSecure;HttpOnly",
            "Cookie: sid=[REDACTED]; SameSite=Lax; [REDACTED];HttpOnly",
            ("SecTwo876543",),
        ),
        (
            "setcookie_eq_arrow_comma_reversed_safe_domain_flag_then_tok_4line_redacted",
            "Set-Cookie: sid=SecTwo876543=>,\nDomain=example.com; SameSite=Lax; Secure\nSecure;HttpOnly\ntok=SecThr765432",
            "Set-Cookie: sid=[REDACTED]; SameSite=Lax; [REDACTED];[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; SameSite=Lax; [REDACTED];[REDACTED]",
            ("SecTwo876543", "SecThr765432"),
        ),
        (
            "long_cookie_72col_tilde_arrow_comma_flag_domain_tok_4line_redacted",
            "Cookie: a=" + ("B" * 44) + "; Path=/; HttpOnly; tok=SecTwo876543~>,\nSecure;HttpOnly\nDomain=example.com; SameSite=Lax; Secure\ntok=SecThr765432",
            "Cookie: a=[REDACTED]; Path=/; HttpOnly; tok=[REDACTED];[REDACTED]; SameSite=Lax; [REDACTED]",
            "Cookie: a=[REDACTED]; Path=/; HttpOnly; tok=[REDACTED];[REDACTED]; SameSite=Lax; [REDACTED]",
            ("B" * 44, "SecTwo876543", "SecThr765432"),
        ),
        (
            "cookie_tilde_arrow_comma_unsafe_sid2_then_safe_flag_chain_rt_idemp",
            "<{Cookie: sid=SecOne987654~>,\nPartitioned;sid2=SecThr765432\nHttpOnly;Secure\nSecure;HttpOnly",
            "<{Cookie: sid=[REDACTED];sid2=[REDACTED]\nHttpOnly;Secure\nSecure;HttpOnly",
            "<{Cookie: sid=[REDACTED];sid2=[REDACTED];[REDACTED];HttpOnly",
            ("SecOne987654", "SecThr765432"),
        ),
        (
            "setcookie_redacted_eq_arrow_comma_invalid_samesite_then_safe_flag_domain_rt_idemp",
            "(Set-Cookie: sid=[REDACTED:cookie]; Path=/; HttpOnly=>,\nDomain=example.com; SameSite=EvilSecret99\nSecure;HttpOnly\nDomain=example.com; SameSite=Lax; Secure",
            "(Set-Cookie: sid=[REDACTED:cookie]; Path=/; HttpOnly=[REDACTED]; SameSite=[REDACTED]\nSecure;HttpOnly\nDomain=example.com; SameSite=Lax; Secure",
            "(Set-Cookie: sid=[REDACTED:cookie]; Path=/; HttpOnly=[REDACTED]; SameSite=[REDACTED];[REDACTED]; SameSite=Lax; Secure",
            ("EvilSecret99",),
        ),
        (
            "cookie_leading_semi_path_httponly_then_flag_tok_bearer_rt_idemp",
            "(Cookie: sid=[REDACTED:cookie]; Path=/; HttpOnly=>,\n; Path=/; HttpOnly\nHttpOnly;Secure\ntok=SecThr765432\n  Bearer: SecThr765432",
            "(Cookie: sid=[REDACTED:cookie]; Path=/; HttpOnly=[REDACTED]; Path=/; [REDACTED];[REDACTED]",
            "(Cookie: sid=[REDACTED:cookie]; Path=/; HttpOnly=[REDACTED]; Path=/; [REDACTED];[REDACTED]",
            ("SecThr765432",),
        ),
        (
            "auth_param_eq_arrow_semi_path_compact_flag_rt_idemp",
            "<{Authorization: Bearer[REDACTED]; Path=/\nabc=>;\n; Path=/; HttpOnly\nHttpOnly;Secure",
            "<{Authorization: [REDACTED]",
            "<{Authorization: [REDACTED]",
            ("abc",),
        ),
        (
            "setcookie_tilde_arrow_comma_secret_trailing_semi_flag_secret_rt_idemp",
            "Set-Cookie: sid=SecTwo876543~>,\nSecThr765432\nSecure;\nSecThr765432",
            "Set-Cookie: sid=[REDACTED];\n[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; [REDACTED]",
            ("SecTwo876543", "SecThr765432"),
        ),
        (
            "cookie_dash_arrow_comma_secret_trailing_semi_domain_secret_rt_idemp",
            "Cookie: sid=SecTwo876543->,\nSecThr765432\nDomain=example.com;\nSecThr765432",
            "Cookie: sid=[REDACTED];\n[REDACTED]",
            "Cookie: sid=[REDACTED]; [REDACTED]",
            ("SecTwo876543", "SecThr765432"),
        ),
        (
            "setcookie_tilde_arrow_comma_secret_trailing_semi_flag_status200_rt_idemp",
            "Set-Cookie: sid=SecTwo876543~>,\nSecThr765432\nSecure;\nstatus=200",
            "Set-Cookie: sid=[REDACTED];\nstatus=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; status=[REDACTED]",
            ("SecTwo876543", "SecThr765432"),
        ),
        (
            "setcookie_tilde_arrow_comma_secret_trailing_semi_flag_prose_preserved",
            "Set-Cookie: sid=SecTwo876543~>,\nSecThr765432\nSecure;\nhello world",
            "Set-Cookie: sid=[REDACTED];\nhello world",
            "Set-Cookie: sid=[REDACTED]; [REDACTED]",
            ("SecTwo876543", "SecThr765432"),
        ),
        (
            "x_api_key_arrow_comma_secret_trailing_semi_flag_secret_rt_idemp",
            "X-Api-Key: [REDACTED]-> next_field\nabc=>,\nSecThr765432\nSecure;\nSecThr765432",
            "X-Api-Key: [REDACTED]\nSecThr765432",
            "X-Api-Key: [REDACTED]",
            ("abc",),
        ),
        (
            "x_api_key_arrow_comma_secret_trailing_comma_flag_secret_rt_idemp",
            "X-Api-Key: [REDACTED]-> next_field\nabc=>,\nSecThr765432\nSecure,\nSecThr765432",
            "X-Api-Key: [REDACTED]\nSecThr765432",
            "X-Api-Key: [REDACTED]",
            ("abc",),
        ),
        (
            "x_api_key_arrow_comma_secret_trailing_semi_flag_status200_rt_idemp",
            "X-Api-Key: [REDACTED]-> next_field\nabc=>,\nSecThr765432\nSecure;\nstatus=200",
            "X-Api-Key: [REDACTED]\nstatus=200",
            "X-Api-Key: [REDACTED]",
            ("abc", "SecThr765432"),
        ),
        (
            "auth_bearer_arrow_comma_secret_trailing_semi_flag_rt_idemp",
            "Authorization: Bearer [REDACTED]-> next_field\nabc=>,\nSecThr765432\nSecure;\nSecThr765432",
            "Authorization: [REDACTED]\nSecure;\nSecThr765432",
            "Authorization: [REDACTED]",
            ("abc",),
        ),
        (
            "cookie_arrow_comma_secret_trailing_comma_flag_rt_idemp",
            "Cookie: sid=SecTwo876543=>,\nsid2=SecThr765432\nSecThr765432\nSecure,\nSecThr765432",
            "Cookie: sid=[REDACTED]",
            "Cookie: sid=[REDACTED]",
            ("SecTwo876543", "SecThr765432"),
        ),
        (
            "cookie_72col_arrow_comma_trailing_semi_bullet_latency_rt_idemp",
            "(Cookie: sid=" + ("A" * 64) + "=>,\nabc=> next_field\nHttpOnly;\n* latency=12ms",
            "(Cookie: sid=[REDACTED];\n[REDACTED]",
            "(Cookie: sid=[REDACTED]; [REDACTED]",
            ("A" * 64, "abc"),
        ),
        (
            "x_api_key_arrow_semi_trailing_semi_flag_obs_fold_secret_redacted",
            '{"message": "X-Api-Key:[REDACTED]; Path=/\nabc=>;\nSecure;\n  SecThr765432',
            '{"message": "X-Api-Key:[REDACTED]',
            '{"message": "X-Api-Key:[REDACTED]',
            ("abc", "SecThr765432"),
        ),
        (
            "x_goog_api_key_angle_arrow_comma_trailing_semi_flag_obs_fold_bearer_redacted",
            '{"message": "<X-Goog-Api-Key: [REDACTED]; Path=/\nabc=>,\nHttpOnly;\n  - Bearer: SecThr765432',
            '{"message": "<X-Goog-Api-Key: [REDACTED]',
            '{"message": "<X-Goog-Api-Key: [REDACTED]',
            ("abc", "SecThr765432"),
        ),
        (
            "setcookie_eq_arrow_comma_bullet_otp_redacted_row",
            "Set-Cookie: sid=abc=>,\n* otp=918273",
            "Set-Cookie: sid=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]",
            ("918273",),
        ),
        (
            "setcookie_tilde_arrow_comma_bullet_otp_redacted_row",
            "Set-Cookie: sid=secretA1~>,\n* otp=987654",
            "Set-Cookie: sid=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]",
            ("secretA1", "987654"),
        ),
        (
            "setcookie_eq_arrow_comma_numbered_dot_otp_redacted_row",
            "Set-Cookie: sid=abc=>,\n1. otp=918273",
            "Set-Cookie: sid=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]",
            ("918273",),
        ),
        (
            "setcookie_eq_arrow_comma_numbered_paren_otp_redacted_row",
            "Set-Cookie: sid=abc=>,\n1) otp=918273",
            "Set-Cookie: sid=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]",
            ("918273",),
        ),
        (
            "md_quoted_setcookie_eq_arrow_comma_quoted_sid2_redacted_row",
            "> Set-Cookie: sid=abc=>,\n> sid2=Pk5Jd2Fs9Gv3",
            "> Set-Cookie: sid=[REDACTED]",
            "> Set-Cookie: sid=[REDACTED]",
            ("Pk5Jd2Fs9Gv3",),
        ),
        (
            "cookie_eq_arrow_comma_bullet_otp_redacted_row",
            "Cookie: sid=abc=>,\n* otp=918273",
            "Cookie: sid=[REDACTED]",
            "Cookie: sid=[REDACTED]",
            ("918273",),
        ),
        (
            "md_quoted_cookie_eq_arrow_comma_quoted_sid2_redacted_row",
            "> Cookie: sid=abc=>,\n> sid2=Pk5Jd2Fs9Gv3",
            "> Cookie: sid=[REDACTED]",
            "> Cookie: sid=[REDACTED]",
            ("Pk5Jd2Fs9Gv3",),
        ),
        (
            "cookie_eq_arrow_comma_numbered_dot_otp_redacted_row",
            "Cookie: sid=abc=>,\n1. otp=918273",
            "Cookie: sid=[REDACTED]",
            "Cookie: sid=[REDACTED]",
            ("918273",),
        ),
        (
            "setcookie_dash_arrow_comma_crlf_dash_otp_redacted_row",
            "Set-Cookie: sid=abc->,\r\n- otp=918273",
            "Set-Cookie: sid=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]",
            ("918273",),
        ),
        (
            "setcookie_tilde_arrow_comma_plus_otp_redacted_row",
            "Set-Cookie: sid=abc~>,\n+ otp=918273",
            "Set-Cookie: sid=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]",
            ("918273",),
        ),
        (
            "cookie_eq_arrow_comma_unmatched_rbracket_rt_idemp",
            "Cookie:=>,\nc=]",
            "Cookie:[REDACTED]",
            "Cookie:[REDACTED]",
            (),
        ),
        (
            "cookie_eq_arrow_comma_unmatched_dquote_rt_idemp",
            'Cookie:=>,\n1"',
            "Cookie:[REDACTED]",
            "Cookie:[REDACTED]",
            (),
        ),
        (
            "cookie_eq_arrow_comma_unmatched_squote_rt_idemp",
            "Cookie:=>,\n1'",
            "Cookie:[REDACTED]",
            "Cookie:[REDACTED]",
            (),
        ),
        (
            "cookie_eq_arrow_comma_unmatched_rparen_rt_idemp",
            "Cookie:=>,\nc=)",
            "Cookie:[REDACTED]",
            "Cookie:[REDACTED]",
            (),
        ),
        (
            "cookie_eq_arrow_comma_unmatched_rbrace_rt_idemp",
            "Cookie:=>,\nc=}",
            "Cookie:[REDACTED]",
            "Cookie:[REDACTED]",
            (),
        ),
        (
            "proxy_auth_indented_basic_colon_unmatched_dquote_idemp",
            'Proxy-Authorization:e\n Basic: d"',
            "Proxy-Authorization:[REDACTED]",
            "Proxy-Authorization:[REDACTED]",
            (),
        ),
        (
            "proxy_auth_indented_basic_colon_unmatched_squote_idemp",
            "Proxy-Authorization:e\n Basic: d'",
            "Proxy-Authorization:[REDACTED]",
            "Proxy-Authorization:[REDACTED]",
            (),
        ),
        (
            "x_api_key_wrapped_unmatched_dquote_idemp",
            'X-Api-Key: abc\n1"',
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("abc",),
        ),
        (
            "cookie_wrapped_unmatched_rbracket_idemp",
            "Cookie: sid=abc\nc=]",
            "Cookie: sid=[REDACTED]",
            "Cookie: sid=[REDACTED]",
            ("abc",),
        ),
        (
            "cookie_wrapped_unmatched_dquote_idemp",
            'Cookie: sid=abc\n1"',
            "Cookie: sid=[REDACTED]",
            "Cookie: sid=[REDACTED]",
            ("abc",),
        ),
        (
            "json_quoted_proxy_auth_indented_basic_preserves_closing_quote",
            '{"msg": "Proxy-Authorization:e\n Basic: d"}',
            '{"msg": "Proxy-Authorization:[REDACTED]"}',
            '{"msg": "Proxy-Authorization:[REDACTED]"}',
            (),
        ),
        (
            "request_cookie_large_max_age_redacted",
            "Cookie: sid=abc; Max-Age=918273",
            "Cookie: sid=[REDACTED]; Max-Age=[REDACTED]",
            "Cookie: sid=[REDACTED]; Max-Age=[REDACTED]",
            ("abc", "918273"),
        ),
        (
            "request_cookie_leading_zero_max_age_redacted",
            "Cookie: sid=abc; Max-Age=003600",
            "Cookie: sid=[REDACTED]; Max-Age=[REDACTED]",
            "Cookie: sid=[REDACTED]; Max-Age=[REDACTED]",
            ("abc", "003600"),
        ),
        (
            "request_cookie_nonroot_path_redacted",
            "Cookie: sid=abc; Path=/secretval",
            "Cookie: sid=[REDACTED]; Path=[REDACTED]",
            "Cookie: sid=[REDACTED]; Path=[REDACTED]",
            ("abc", "/secretval"),
        ),
        (
            "request_cookie_sensitive_domain_redacted",
            "Cookie: sid=abc; Domain=secretval.evil",
            "Cookie: sid=[REDACTED]; Domain=[REDACTED]",
            "Cookie: sid=[REDACTED]; Domain=[REDACTED]",
            ("abc", "secretval.evil"),
        ),
        (
            "request_cookie_safe_bounded_attrs_preserved",
            "Cookie: sid=abc; Domain=example.com; Max-Age=3600; Path=/; HttpOnly",
            "Cookie: sid=[REDACTED]; Domain=example.com; Max-Age=3600; Path=/; HttpOnly",
            "Cookie: sid=[REDACTED]; Domain=example.com; Max-Age=3600; Path=/; HttpOnly",
            ("abc",),
        ),
        (
            "request_cookie_zero_and_86400_max_age_preserved",
            "Cookie: sid=abc; Max-Age=0; Max-Age=86400",
            "Cookie: sid=[REDACTED]; Max-Age=0; Max-Age=86400",
            "Cookie: sid=[REDACTED]; Max-Age=0; Max-Age=86400",
            ("abc",),
        ),
        (
            "setcookie_arrow_comma_large_max_age_row_and_diag_idemp",
            "Set-Cookie: sid=abc=>,\nMax-Age=918273",
            "Set-Cookie: sid=[REDACTED]\nMax-Age=918273",
            "Set-Cookie: sid=[REDACTED]",
            ("abc",),
        ),
        (
            "earlier_bearer_auth_then_md_quoted_auth_status_code_rd_idemp",
            "Authorization: Bearer SecOne123456\n> Authorization: Bearer SecTwo123456\n> status=403\n> code=7",
            "Authorization: Bearer [REDACTED]\n> Authorization: Bearer [REDACTED]\n> status=403\n> code=7",
            "Authorization: [REDACTED]",
            ("SecOne123456", "SecTwo123456"),
        ),
        (
            "empty_cookie_leading_semi_path_httponly_status200_rd_idemp",
            "Cookie:\n; Path=/; HttpOnly\nstatus=200",
            "Cookie:\n; Path=/; HttpOnly\nstatus=200",
            "Cookie: ; Path=[REDACTED]; HttpOnly status=200",
            (),
        ),
        (
            "json_angle_proxy_auth_arrow_then_md_quoted_sid2_redacted",
            '{"message": "<Proxy-Authorization: SecOne123456; Max-Age=864000\n1. otp=918273\nabc-> next_field\n> sid2=Pk5Jd2Fs9Gv3',
            '{"message": "<Proxy-Authorization: [REDACTED]',
            '{"message": "<Proxy-Authorization: [REDACTED]',
            ("SecOne123456", "918273", "Pk5Jd2Fs9Gv3"),
        ),
        (
            "auth_param_spaced_semi_httponly_flags_rt_idemp",
            "Authorization: [REDACTED]; Domain=example.com\n  Basic: SecThr765432\nHttpOnly; HttpOnly",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("SecThr765432",),
        ),
        (
            "auth_param_tab_semi_secure_flag_rt_idemp",
            "Authorization: [REDACTED]; Domain=example.com\n  Basic: SecThr765432\nHttpOnly;\tSecure",
            "Authorization: [REDACTED]",
            "Authorization: [REDACTED]",
            ("SecThr765432",),
        ),
        (
            "squote_opened_on_earlier_header_preserved_on_cookie_closer_rd_idemp",
            "'Authorization: Bearer SecOne987654\nCookie: sid=SecTwo876543\n1'\nnext_line",
            "'Authorization: Bearer [REDACTED]\nCookie: sid=[REDACTED]\nnext_line",
            "'Authorization: Bearer [REDACTED] Cookie: sid=[REDACTED]' next_line",
            ("SecOne987654", "SecTwo876543"),
        ),
        (
            "md_dquote_opened_on_earlier_header_preserved_on_cookie_closer_rd_idemp",
            '> "Authorization: Bearer SecOne987654\nCookie: sid=[REDACTED]; Path=/; Path=/; httponly; secure\n1"\n12. otp=918273',
            '> "Authorization: Bearer [REDACTED]\nCookie: sid=[REDACTED]; Path=/; Path=/; httponly; [REDACTED]\n12. otp=918273',
            '> "Authorization: Bearer [REDACTED] Cookie: sid=[REDACTED]; Path=/; Path=/; httponly; [REDACTED]" 12. otp=918273',
            ("SecOne987654",),
        ),
        (
            "dquote_opened_on_earlier_cookie_preserved_on_second_cookie_closer_rd_idemp",
            '"Cookie: sid=SecOne987654\nCookie: sid=SecTwo876543; Path=/; HttpOnly\n1"\n; Path=/; HttpOnly\ntok=SecThr765432',
            '"Cookie: sid=[REDACTED]\nCookie: sid=[REDACTED]; Path=/; [REDACTED]; Path=/; [REDACTED]',
            '"Cookie: sid=[REDACTED] Cookie: sid=[REDACTED]; Path=/; [REDACTED]" ; Path=/; HttpOnly tok=SecThr765432',
            ("SecOne987654", "SecTwo876543"),
        ),
        (
            "json_quoted_angle_auth_md_sibling_auth_preserves_outer_quote_rd_idemp",
            '{"message": "<Authorization: Bearer SecOne987654\n> Authorization: Bearer SecTwo876543> status=401", "id": 42}\n- otp=918273',
            '{"message": "<Authorization: Bearer [REDACTED]\n> Authorization: [REDACTED]\n- otp=918273',
            '{"message": "<Authorization: [REDACTED]", "id": 42} - otp=918273',
            ("SecOne987654", "SecTwo876543"),
        ),
        (
            "squote_json_angle_auth_md_sibling_auth_preserves_outer_quote_rd_idemp",
            "{'message': '<Authorization: Bearer SecOne987654\n> Authorization: Bearer SecTwo876543> status=401', 'id': 42}\n- otp=918273",
            "{'message': '<Authorization: Bearer [REDACTED]\n> Authorization: [REDACTED]\n- otp=918273",
            "{'message': '<Authorization: [REDACTED]', 'id': 42} - otp=918273",
            ("SecOne987654", "SecTwo876543"),
        ),
        (
            "x_api_key_indented_basic_then_tab_semi_secure_and_dquote_rt_idemp",
            'X-Api-Key: SecOne123456; Path=/secretval\n Basic: d"\nHttpOnly;\tSecure\n1"',
            "X-Api-Key: [REDACTED]",
            "X-Api-Key: [REDACTED]",
            ("SecOne123456",),
        ),
        (
            "comparison_empty_auth_plus_otp_then_md_quoted_sid2_rd_idemp",
            "if x < 5: Authorization:\n+ otp=918273\n> sid2=Pk5Jd2Fs9Gv3",
            "if x < 5: Authorization:\n[REDACTED]\n> sid2=Pk5Jd2Fs9Gv3",
            "if x < 5: Authorization: [REDACTED]",
            ("918273",),
        ),
        (
            "bracket_auth_odd_dquotes_indented_basic_then_dquote_rt_idemp",
            '[Authorization: SecTwo876543> status=401", "id": 42}\r\n  Basic: SecThr765432\r\n1"',
            "[Authorization: [REDACTED]",
            "[Authorization: [REDACTED]",
            ("SecTwo876543", "SecThr765432"),
        ),
        (
            "setcookie_redacted_cookie_72col_wrapped_secure_otp_redacted",
            "Set-Cookie: sid=[REDACTED:cookie]; Path=/; HttpOnly; Domain=example.com; SameSite=Lax; Priority=High\nSecure;otp=918273",
            "Set-Cookie: sid=[REDACTED:cookie]; Path=/; HttpOnly; Domain=example.com; SameSite=Lax; Priority=[REDACTED];otp=[REDACTED]",
            "Set-Cookie: sid=[REDACTED:cookie]; Path=/; HttpOnly; Domain=example.com; SameSite=Lax; Priority=[REDACTED];otp=[REDACTED]",
            ("918273",),
        ),
        (
            "setcookie_redacted_cookie_72col_wrapped_secure_indented_secret_redacted",
            "Set-Cookie: sid=[REDACTED:cookie]; Path=/; HttpOnly; Domain=example.com; SameSite=Lax; Priority=High\nSecure\n  SecThr765432",
            "Set-Cookie: sid=[REDACTED:cookie]; Path=/; HttpOnly; Domain=example.com; SameSite=Lax; Priority=[REDACTED]",
            "Set-Cookie: sid=[REDACTED:cookie]; Path=/; HttpOnly; Domain=example.com; SameSite=Lax; Priority=[REDACTED]",
            ("SecThr765432",),
        ),
        (
            "auth_then_single_redacted_cookie_72col_wrapped_session_redacted",
            "Authorization: Bearer SecOne987654\nCookie: sid=[REDACTED]; Path=/; Domain=example.com; SameSite=Lax; Priority=High\nSameSite=Lax; session2=SecThr765432",
            "Authorization: Bearer [REDACTED]\nCookie: sid=[REDACTED]; Path=/; Domain=example.com; SameSite=Lax; Priority=[REDACTED]; session2=[REDACTED]",
            "Authorization: Bearer [REDACTED] Cookie: sid=[REDACTED]; Path=/; Domain=example.com; SameSite=Lax; Priority=[REDACTED]; session2=[REDACTED]",
            ("SecOne987654", "SecThr765432"),
        ),
        (
            "quoted_prefix_cookie_odd_dquotes_indented_basic_dangling_dquote_rt_idemp",
            '"foo"Cookie: sid=SecTwo876543;> status=401", "id": 42}\n Basic: d\'\r\n1"',
            '"foo"Cookie: sid=[REDACTED];[REDACTED]',
            '"foo"Cookie: sid=[REDACTED];[REDACTED]',
            ("SecTwo876543",),
        ),
        (
            "squote_json_angle_setcookie_odd_dquotes_indented_bearer_dangling_dquote_rt_idemp",
            "{'message': '<Set-Cookie:> status=401\", \"id\": 42}\n  Bearer: SecThr765432\n1\"",
            "{'message': '<Set-Cookie:[REDACTED]",
            "{'message': '<Set-Cookie:[REDACTED]",
            ("SecThr765432",),
        ),
        (
            "cookie_arrow_semi_multiline_multi_token_dangling_dquote_rt_idemp",
            'msg: Cookie: a=1; Path=/very/long/application/endpoint/path/segment; HttpOnly; tok=SecTwo876543~>;\n=> # ok\n; Path=/; HttpOnly\nSecThr765432\na=1; c=1"',
            "msg: Cookie: a=[REDACTED]; Path=[REDACTED]; HttpOnly; tok=[REDACTED];\n[REDACTED]; Path=/; [REDACTED]; c=[REDACTED]",
            "msg: Cookie: a=[REDACTED]; Path=[REDACTED]; HttpOnly; tok=[REDACTED]; [REDACTED]; Path=/; [REDACTED]; c=[REDACTED]",
            ("SecTwo876543", "SecThr765432"),
        ),
        (
            "cookie_multiline_empty_value_trailing_rbracket_rt_idemp",
            '{"message": "<Authorization: Bearer SecOne987654\n> Cookie: SecTwo876543; Path=/secretval\n Basic: d"\r\nSecThr765432\r\na=1; c=]',
            '{"message": "<Authorization: Bearer [REDACTED]\n> Cookie: [REDACTED]; Path=[REDACTED]; c=[REDACTED]',
            '{"message": "<Authorization: [REDACTED]" SecThr765432 a=1; c=]',
            ("SecOne987654", "SecTwo876543"),
        ),
        (
            "setcookie_dangling_rparen_then_status_obs_fold_secret_rt_idemp",
            'Set-Cookie: sid=SecTwo876543; Domain=secretval.evil\r\n Basic: d"\nc=)\r\nstatus=200\n  SecThr765432',
            "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED]",
            ("SecTwo876543", "SecThr765432"),
        ),
        (
            "x_goog_api_key_wrapped_flag_status_indented_error_rd_idemp",
            "X-Goog-Api-Key: a=1; b=2; c=3; d=4; Path=/; Domain=example.com; SameSite=Lax; Priority=High\nSecure;\r\nstatus=200\n  [ERROR] Retry timed out",
            "X-Goog-Api-Key: [REDACTED]\n  [ERROR] Retry timed out",
            "X-Goog-Api-Key: [REDACTED]",
            (),
        ),
        (
            "auth_wrapped_flag_status_indented_error_rd_idemp",
            '"foo"Authorization: Bearer SecTwo876543; Path=/; session2=SecThr765432\nSecure;\r\nstatus=200\n  [ERROR] Retry timed out',
            '"foo"Authorization: [REDACTED]\nSecure;\r\nstatus=200\n  [ERROR] Retry timed out',
            '"foo"Authorization: [REDACTED]',
            ("SecTwo876543", "SecThr765432"),
        ),
        (
            "proxy_auth_wrapped_flag_status_indented_error_rd_idemp",
            '"foo"Proxy-Authorization: Bearer SecTwo876543; Path=/; session2=SecThr765432\nSecure;\r\nstatus=200\n  [ERROR] Retry timed out',
            '"foo"Proxy-Authorization: [REDACTED]\nSecure;\r\nstatus=200\n  [ERROR] Retry timed out',
            '"foo"Proxy-Authorization: [REDACTED]',
            ("SecTwo876543", "SecThr765432"),
        ),
        (
            "auth_wrapped_flag_status_non_obs_fold_code_preserved_rd_idemp",
            '"foo"Authorization: Bearer SecTwo876543; Path=/; session2=SecThr765432\nSecure;\r\nstatus=200\ncode=7',
            '"foo"Authorization: [REDACTED]\nSecure;\r\nstatus=200\ncode=7',
            '"foo"Authorization: [REDACTED] status=200 code=7',
            ("SecTwo876543", "SecThr765432"),
        ),
    ):
      with self.subTest(case=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=2000)
        for out in (rt1, ss1, sv1):
          self.assertEqual(out, expect_rt)
        self.assertEqual(rd1, expect_rd)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_string(ss1), ss1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)
        for sec in leaked:
          self.assertNotIn(sec, rt1)
          self.assertNotIn(sec, rd1)

    # Integration checks: `state.append_error_log` (Bullet #2) and
    # `bigquery_rest.format_api_error` (Bullet #4).
    with tempfile.TemporaryDirectory() as td:
      state.append_error_log(
          td, "> Authorization: [REDACTED]\n> status=403\n> code=7"
      )
      err_text = (Path(td) / "errors.log").read_text(encoding="utf-8")
      self.assertIn(
          "> Authorization: [REDACTED] > status=403 > code=7", err_text
      )
    api_err = bigquery_rest.format_api_error(
        400, "<Authorization: Bearer\nabc=>\n  [ERROR] Retry timed out"
    )
    self.assertEqual(
        api_err, "HTTP 400: <Authorization: [REDACTED]> [ERROR] Retry timed out"
    )
    self.assertNotIn("abc", api_err)
    cookie_api_err = bigquery_rest.format_api_error(
        401, "Cookie: sid=sec1; Path=/; HttpOnly\nstatus=200"
    )
    self.assertEqual(
        cookie_api_err,
        "HTTP 401: Cookie: sid=[REDACTED]; Path=/; HttpOnly status=200",
    )
    self.assertNotIn("sec1", cookie_api_err)
    for status_code, body, expect_api_err, secret_marker in (
        (
            403,
            "Set-Cookie: sid=sec1~>,\n> status=403\n> code=7\n  Basic: LEAKED_SECRET",
            "HTTP 403: Set-Cookie: sid=[REDACTED]",
            "LEAKED_SECRET",
        ),
        (
            401,
            "X-Api-Key: part1\nabc=>;\nBearer sec\n  [ERROR] Retry timed out",
            "HTTP 401: X-Api-Key: [REDACTED]",
            "part1",
        ),
        (
            401,
            "Cookie: sid=sec1\nX-Api-Key: sec2\n> status=403\n> code=7",
            "HTTP 401: Cookie: sid=[REDACTED] X-Api-Key: [REDACTED]",
            "sec2",
        ),
    ):
      with self.subTest(api_error=expect_api_err):
        formatted = bigquery_rest.format_api_error(status_code, body)
        self.assertEqual(formatted, expect_api_err)
        self.assertEqual(
            sanitize.redact_diagnostic(formatted, max_chars=2000), formatted
        )
        self.assertNotIn(secret_marker, formatted)

    # Boundary check for `_is_safe_cookie_attr_only_line`'s 32-segment cap:
    # 32 safe flag segments stay preserved on line 2, while 33 fail closed.
    line_32 = "; ".join(["HttpOnly"] * 32)
    line_33 = "; ".join(["HttpOnly"] * 33)
    raw_32 = f"Set-Cookie: sid=SecTwo876543~>,\n{line_32}"
    raw_33 = f"Set-Cookie: sid=SecTwo876543~>,\n{line_33}"
    rt_32 = sanitize.redact_text(raw_32)
    rt_33 = sanitize.redact_text(raw_33)
    self.assertEqual(rt_32, f"Set-Cookie: sid=[REDACTED]\n{line_32}")
    self.assertEqual(sanitize.redact_text(rt_32), rt_32)
    self.assertEqual(rt_33, f"Set-Cookie: sid=[REDACTED]; {'; '.join(['HttpOnly'] * 32)}")
    self.assertEqual(sanitize.redact_text(rt_33), rt_33)

    # Row-path idempotency when leading empty ';' or 17..29 cookie segments
    # expand past 72 columns after Pass-1 redaction.
    for ck_label, ck_raw, ck_expect_rt in (
        (
            "cookie_leading_empty_semi_attr_expansion_rt_idemp",
            "Cookie: ; Path=/; sid=SecTwo876543; Domain=example.com; Max-Age=86400\nDomain=secretval.evil",
            "Cookie: ; Path=[REDACTED]; sid=[REDACTED]; Domain=example.com; Max-Age=86400\nDomain=secretval.evil",
        ),
        (
            "cookie_17_segments_expansion_rt_idemp",
            "Cookie:" + ("a;" * 16) + "Path=/\nDomain=secretval.evil",
            "Cookie:" + ("[REDACTED];" * 16) + "Path=/\nDomain=secretval.evil",
        ),
        (
            "cookie_25_segments_expansion_rt_idemp",
            "Cookie:" + ("a;" * 25) + "Path=/\nDomain=secretval.evil",
            "Cookie:" + ("[REDACTED];" * 25) + "Path=/\nDomain=secretval.evil",
        ),
    ):
      with self.subTest(cookie_expansion=ck_label):
        rt1 = sanitize.redact_text(ck_raw)
        self.assertEqual(rt1, ck_expect_rt)
        self.assertEqual(sanitize.sanitize_string(ck_raw), rt1)
        self.assertEqual(sanitize.sanitize_value({"m": ck_raw})["m"], rt1)
        self.assertEqual(sanitize.redact_text(rt1), rt1)

    # Ratio-based process_time() scaling check for repeated safe cookie
    # attribute chains after arrow-comma wraps (O(n) via per-line memoization).
    for hdr_name in ("Cookie", "Set-Cookie"):
      with self.subTest(cookie_attr_chain_scaling=hdr_name):
        small_ck = (
            f"{hdr_name}: sid=SecTwo876543~>,\n"
            + ("Domain=example.com; SameSite=Lax; Secure\n" * 500)
        )
        large_ck = (
            f"{hdr_name}: sid=SecTwo876543~>,\n"
            + ("Domain=example.com; SameSite=Lax; Secure\n" * 2000)
        )
        t_s_list = []
        t_l_list = []
        for _ in range(3):
          t0 = time.process_time()
          out_s = sanitize.redact_text(small_ck)
          t_s_list.append(time.process_time() - t0)
          t0 = time.process_time()
          out_l = sanitize.redact_text(large_ck)
          t_l_list.append(time.process_time() - t0)
        self.assertIn("[REDACTED]", out_s)
        self.assertIn("[REDACTED]", out_l)
        self.assertNotIn("SecTwo876543", out_l)
        dt_s = min(t_s_list)
        dt_l = min(t_l_list)
        self.assertLessEqual(
            dt_l,
            max(dt_s * 8.5, dt_s + 0.05),
            f"{hdr_name} attr chain scaled super-linearly: 500={dt_s:.4f}s, 2000={dt_l:.4f}s",
        )

  def test_wrapped_cookie_diag_status_and_delimited_attr_secret_redaction(
      self,
  ) -> None:
    """Locks wrapped-cookie diagnostic status preservation and delimited
    attribute/flag secret redaction across all sanitization entry points."""
    for label, raw, expect_rt, expect_rd, leaked in (
        (
            "setcookie_arrow_comma_space_after_eq_secret_redacted",
            "Set-Cookie: sid=demo=>,\nsession= Canary77",
            "Set-Cookie: sid=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]",
            ("demo", "Canary77"),
        ),
        (
            "setcookie_arrow_comma_bullet_otp_redacted",
            "Set-Cookie: sid=demo=>,\n* otp=123456",
            "Set-Cookie: sid=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]",
            ("demo", "123456"),
        ),
        (
            "request_cookie_nonroot_billing_path_redacted",
            "Cookie: sid=123456; Path=/billing/123456",
            "Cookie: sid=[REDACTED]; Path=[REDACTED]",
            "Cookie: sid=[REDACTED]; Path=[REDACTED]",
            ("123456", "/billing/123456"),
        ),
        (
            "request_cookie_json_header_map_billing_path_redacted",
            '{"headers": {"Cookie": "sid=123456; Path=/billing/123456"}}',
            '{"headers": {"Cookie": "sid=[REDACTED]; Path=[REDACTED]"}}',
            '{"headers": {"Cookie": "sid=[REDACTED]; Path=[REDACTED]"}}',
            ("123456", "/billing/123456"),
        ),
        (
            "setcookie_double_arrow_comma_status403_preserved_in_rd",
            "Set-Cookie: sid=demo=>,\nabc=>,\nstatus=403",
            "Set-Cookie: sid=[REDACTED]\nstatus=403",
            "Set-Cookie: sid=[REDACTED] status=403",
            ("demo", "abc"),
        ),
        (
            "cookie_double_arrow_comma_status403_preserved_in_rd",
            "Cookie: sid=demo=>,\nabc=>,\nstatus=403",
            "Cookie: sid=[REDACTED]\nstatus=403",
            "Cookie: sid=[REDACTED] status=403",
            ("demo", "abc"),
        ),
        (
            "setcookie_double_arrow_comma_status403_then_otp_absorbs_all",
            "Set-Cookie: sid=demo=>,\nabc=>,\nstatus=403\notp=123456",
            "Set-Cookie: sid=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]",
            ("demo", "abc", "123456"),
        ),
        (
            "setcookie_tilde_arrow_comma_secure_httponly_status200_rd_preserved",
            "Set-Cookie: sid=SecOne987654~>,\nSecure;HttpOnly\nstatus=200",
            "Set-Cookie: sid=[REDACTED]\nSecure;HttpOnly\nstatus=200",
            "Set-Cookie: sid=[REDACTED];HttpOnly status=200",
            ("SecOne987654",),
        ),
        (
            "setcookie_domain_then_spaced_secure_semi_otp_redacted",
            "Set-Cookie: sid=abc; Domain=example.com\nSecure; otp=123456",
            "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED]; otp=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED]; otp=[REDACTED]",
            ("abc", "123456"),
        ),
        (
            "cookie_path_then_spaced_secure_semi_otp_redacted",
            "Cookie: sid=abc; Path=/\nSecure; otp=123456",
            "Cookie: sid=[REDACTED]; Path=[REDACTED]; otp=[REDACTED]",
            "Cookie: sid=[REDACTED]; Path=[REDACTED]; otp=[REDACTED]",
            ("abc", "123456"),
        ),
        (
            "setcookie_3line_domain_then_secure_semi_otp_redacted",
            "Set-Cookie: sid=abc\nDomain=example.com\nSecure; otp=123456",
            "Set-Cookie: sid=[REDACTED]; otp=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; otp=[REDACTED]",
            ("abc", "123456"),
        ),
        (
            "setcookie_4line_flag_chain_then_samesite_semi_otp_redacted",
            "Set-Cookie: sid=abc; Domain=example.com\nSecure; HttpOnly\nSameSite=Lax; otp=123456",
            "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED]; [REDACTED]; otp=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED]; [REDACTED]; otp=[REDACTED]",
            ("abc", "123456"),
        ),
        (
            "setcookie_secure_then_samesite_semi_otp_redacted",
            "Set-Cookie: sid=abc; Secure\nSameSite=Lax; otp=123456",
            "Set-Cookie: sid=[REDACTED]; [REDACTED]; otp=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; [REDACTED]; otp=[REDACTED]",
            ("abc", "123456"),
        ),
        (
            "setcookie_domain_then_httponly_tab_otp_redacted",
            "Set-Cookie: sid=abc; Domain=example.com\nHttpOnly;\totp=123456",
            "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED];\totp=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED]; otp=[REDACTED]",
            ("abc", "123456"),
        ),
        (
            "setcookie_domain_then_secure_comma_otp_redacted",
            "Set-Cookie: sid=abc; Domain=example.com\nSecure, otp=123456",
            "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED], otp=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED], otp=[REDACTED]",
            ("abc", "123456"),
        ),
        (
            "cookie_max_age_then_partitioned_semi_sid2_redacted",
            "Cookie: sid=abc; Max-Age=3600\nPartitioned; sid2=SecThr765432",
            "Cookie: sid=[REDACTED]; Max-Age=[REDACTED]; sid2=[REDACTED]",
            "Cookie: sid=[REDACTED]; Max-Age=[REDACTED]; sid2=[REDACTED]",
            ("abc", "SecThr765432"),
        ),
        (
            "setcookie_priority_then_expires_semi_otp_redacted",
            "Set-Cookie: sid=abc; Priority=High\nExpires=Wed, 21 Oct 2015 07:28:00 GMT; otp=123456",
            "Set-Cookie: sid=[REDACTED]; Priority=[REDACTED], [REDACTED]; otp=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; Priority=[REDACTED], [REDACTED]; otp=[REDACTED]",
            ("abc", "123456"),
        ),
        (
            "setcookie_already_redacted_3line_domain_secure_otp_redacted",
            "Set-Cookie: sid=[REDACTED]\nDomain=example.com\nSecure; otp=123456",
            "Set-Cookie: sid=[REDACTED]; otp=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; otp=[REDACTED]",
            ("123456",),
        ),
        (
            "cookie_trailing_semi_flag_then_comma_flag_otp_redacted",
            '{"message": "<Cookie: sid=[REDACTED]; Path=/; Domain=example.com; SameSite=Lax; Priority=High\nSecure;\r\nSecure, otp=123456\r\nSecure;HttpOnly',
            '{"message": "<Cookie: sid=[REDACTED]; Path=/; Domain=example.com; SameSite=Lax; Priority=[REDACTED];\r\n[REDACTED]\r\nSecure;HttpOnly',
            '{"message": "<Cookie: sid=[REDACTED]; Path=/; Domain=example.com; SameSite=Lax; Priority=[REDACTED]; [REDACTED];HttpOnly',
            ("123456",),
        ),
        (
            "cookie_path_otp_secret_domain_status200_rd_idemp",
            "Cookie: sid=SecTwo876543; Domain=example.com\r\nPath=/; otp=123456\nSecThr765432\r\nDomain=example.com\r\nstatus=200",
            "Cookie: sid=[REDACTED]; Domain=[REDACTED]; otp=[REDACTED]\r\nDomain=example.com\r\nstatus=200",
            "Cookie: sid=[REDACTED]; Domain=[REDACTED]; otp=[REDACTED] status=200",
            ("SecTwo876543", "123456", "SecThr765432"),
        ),
        (
            "setcookie_dangling_dquote_then_httponly_tab_otp_redacted",
            '> Set-Cookie: sid=SecTwo876543; Path=/\n1"\nHttpOnly;\totp=123456',
            "> Set-Cookie: sid=[REDACTED]; Path=[REDACTED];\totp=[REDACTED]",
            "> Set-Cookie: sid=[REDACTED]; Path=[REDACTED]; otp=[REDACTED]",
            ("SecTwo876543", "123456"),
        ),
        (
            "setcookie_trailing_semi_secure_then_comma_secure_otp_redacted",
            "Set-Cookie: sid=abc; Domain=example.com\nSecure;\nSecure, otp=123456",
            "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED];\nSecure, otp=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED]; Secure, otp=[REDACTED]",
            ("abc", "123456"),
        ),
        (
            "cookie_trailing_semi_secure_then_semi_secure_otp_redacted",
            "Cookie: sid=abc; Path=/\nSecure;\nSecure; otp=123456",
            "Cookie: sid=[REDACTED]; Path=[REDACTED];\nSecure; otp=[REDACTED]",
            "Cookie: sid=[REDACTED]; Path=[REDACTED]; Secure; otp=[REDACTED]",
            ("abc", "123456"),
        ),
        (
            "setcookie_trailing_semi_samesite_then_otp_redacted",
            "Set-Cookie: sid=abc; Domain=example.com\nSameSite=Lax;\notp=123456",
            "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED];\notp=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED]; otp=[REDACTED]",
            ("abc", "123456"),
        ),
        (
            "setcookie_trailing_comma_samesite_then_otp_redacted",
            "Set-Cookie: sid=abc; Domain=example.com\nSameSite=Lax,\notp=123456",
            "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED],\notp=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED], otp=[REDACTED]",
            ("abc", "123456"),
        ),
        (
            "cookie_trailing_comma_httponly_then_otp_redacted",
            "Cookie: sid=abc; Path=/\nHttpOnly,\notp=123456",
            "Cookie: sid=[REDACTED]; Path=[REDACTED]",
            "Cookie: sid=[REDACTED]; Path=[REDACTED]",
            ("abc", "123456"),
        ),
        (
            "setcookie_trailing_semi_domain_then_otp_redacted",
            "Set-Cookie: sid=abc; Priority=High\nDomain=example.com;\notp=123456",
            "Set-Cookie: sid=[REDACTED]; Priority=[REDACTED];\notp=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; Priority=[REDACTED]; otp=[REDACTED]",
            ("abc", "123456"),
        ),
        (
            "cookie_trailing_semi_samesite_then_otp_redacted",
            "Cookie: sid=abc; Path=/\nSameSite=Lax;\notp=123456",
            "Cookie: sid=[REDACTED]; Path=[REDACTED];\notp=[REDACTED]",
            "Cookie: sid=[REDACTED]; Path=[REDACTED]; otp=[REDACTED]",
            ("abc", "123456"),
        ),
        (
            "setcookie_over_1024_byte_secure_tok_fails_closed",
            "Set-Cookie: sid=abc; Domain=example.com\nSecure; tok=" + ("S" * 1020),
            "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED]; tok=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED]; tok=[REDACTED]",
            ("abc", "S" * 32),
        ),
        (
            "setcookie_over_1024_byte_padded_secure_otp_fails_closed",
            "Set-Cookie: sid=abc; Domain=example.com\nSecure;" + (" " * 1020) + "otp=123456",
            "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED];" + (" " * 1020) + "otp=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED]; otp=[REDACTED]",
            ("abc", "123456"),
        ),
        (
            "setcookie_leading_comma_secure_semi_otp_redacted",
            "Set-Cookie: sid=abc\n, Secure; otp=123456",
            "Set-Cookie: sid=[REDACTED], [REDACTED]; otp=[REDACTED]",
            "Set-Cookie: sid=[REDACTED], [REDACTED]; otp=[REDACTED]",
            ("abc", "123456"),
        ),
        (
            "setcookie_leading_comma_domain_semi_otp_redacted",
            "Set-Cookie: sid=abc\n, Domain=example.com; otp=123456",
            "Set-Cookie: sid=[REDACTED], Domain=[REDACTED]; otp=[REDACTED]",
            "Set-Cookie: sid=[REDACTED], Domain=[REDACTED]; otp=[REDACTED]",
            ("abc", "123456"),
        ),
        (
            "cookie_leading_comma_secure_semi_otp_redacted",
            "Cookie: sid=abc\n, Secure; otp=123456",
            "Cookie: sid=[REDACTED]; otp=[REDACTED]",
            "Cookie: sid=[REDACTED]; otp=[REDACTED]",
            ("abc", "123456"),
        ),
        (
            "cookie_leading_semi_secure_semi_otp_redacted",
            "Cookie: sid=abc\n; Secure; otp=123456",
            "Cookie: sid=[REDACTED]; Secure; otp=[REDACTED]",
            "Cookie: sid=[REDACTED]; Secure; otp=[REDACTED]",
            ("abc", "123456"),
        ),
        (
            "cookie_leading_semi_safe_path_httponly_preserved",
            "Cookie: sid=abc\n; Path=/; HttpOnly",
            "Cookie: sid=[REDACTED]; Path=/; HttpOnly",
            "Cookie: sid=[REDACTED]; Path=/; HttpOnly",
            ("abc",),
        ),
        (
            "cookie_arrow_comma_nonroot_billing_path_redacted",
            "Cookie: sid=abc=>,\nPath=/billing/123456",
            "Cookie: sid=[REDACTED]",
            "Cookie: sid=[REDACTED]",
            ("abc", "/billing/123456"),
        ),
        (
            "cookie_arrow_comma_root_path_preserved",
            "Cookie: sid=abc=>,\nPath=/",
            "Cookie: sid=[REDACTED]\nPath=/",
            "Cookie: sid=[REDACTED] Path=/",
            ("abc",),
        ),
        (
            "setcookie_arrow_comma_nonroot_billing_path_preserved",
            "Set-Cookie: sid=abc=>,\nPath=/billing/123456",
            "Set-Cookie: sid=[REDACTED]\nPath=/billing/123456",
            "Set-Cookie: sid=[REDACTED] Path=/billing/123456",
            ("abc",),
        ),
        (
            "cookie_leading_semi_safe_path_httponly_then_otp_redacted",
            "Cookie: sid=abc\n; Path=/; HttpOnly\notp=123456",
            "Cookie: sid=[REDACTED]; Path=/; [REDACTED]",
            "Cookie: sid=[REDACTED]; Path=/; [REDACTED]",
            ("abc", "123456"),
        ),
        (
            "cookie_leading_semi_safe_secure_httponly_then_otp_redacted",
            "Cookie: sid=abc\n; Secure; HttpOnly\notp=123456",
            "Cookie: sid=[REDACTED]; Secure; [REDACTED]",
            "Cookie: sid=[REDACTED]; Secure; [REDACTED]",
            ("abc", "123456"),
        ),
        (
            "cookie_leading_comma_safe_secure_httponly_then_otp_redacted",
            "Cookie: sid=abc\n, Secure; HttpOnly\notp=123456",
            "Cookie: sid=[REDACTED]; [REDACTED]",
            "Cookie: sid=[REDACTED]; [REDACTED]",
            ("abc", "123456"),
        ),
        (
            "cookie_leading_comma_safe_secure_then_otp_redacted",
            "Cookie: sid=abc\n, Secure\notp=123456",
            "Cookie: sid=[REDACTED]",
            "Cookie: sid=[REDACTED]",
            ("abc", "123456"),
        ),
        (
            "setcookie_leading_semi_safe_path_httponly_then_otp_redacted",
            "Set-Cookie: sid=abc\n; Path=/; HttpOnly\notp=123456",
            "Set-Cookie: sid=[REDACTED]; Path=/; [REDACTED]",
            "Set-Cookie: sid=[REDACTED]; Path=/; [REDACTED]",
            ("abc", "123456"),
        ),
        (
            "setcookie_leading_comma_safe_secure_httponly_then_otp_redacted",
            "Set-Cookie: sid=abc\n, Secure; HttpOnly\notp=123456",
            "Set-Cookie: sid=[REDACTED], [REDACTED]; [REDACTED]",
            "Set-Cookie: sid=[REDACTED], [REDACTED]; [REDACTED]",
            ("abc", "123456"),
        ),
        (
            "setcookie_leading_semi_safe_path_httponly_preserved",
            "Set-Cookie: sid=abc\n; Path=/; HttpOnly",
            "Set-Cookie: sid=[REDACTED]; Path=/; HttpOnly",
            "Set-Cookie: sid=[REDACTED]; Path=/; HttpOnly",
            ("abc",),
        ),
        (
            "setcookie_324_byte_domain_before_semi_otp_redacted",
            "Set-Cookie: sid=abc; Domain=example.com\nDomain=" + ("a." * 155) + "com; otp=123456",
            "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED]; otp=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED]; otp=[REDACTED]",
            ("abc", "123456"),
        ),
        (
            "setcookie_310_space_padded_secure_before_semi_otp_redacted",
            "Set-Cookie: sid=abc; Domain=example.com\nSecure" + (" " * 310) + "; otp=123456",
            "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED]; otp=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED]; otp=[REDACTED]",
            ("abc", "123456"),
        ),
        (
            "setcookie_1030_trailing_space_after_secure_semi_otp_redacted",
            "Set-Cookie: sid=abc; Domain=example.com\nSecure;" + (" " * 1030) + "\notp=123456",
            "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED];" + (" " * 1030) + "\notp=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED]; otp=[REDACTED]",
            ("abc", "123456"),
        ),
        (
            "cookie_arrow_comma_status200_then_nonroot_billing_path_redacted",
            "Cookie: sid=abc=>,\nstatus=200\nPath=/billing/123456",
            "Cookie: sid=[REDACTED]",
            "Cookie: sid=[REDACTED]",
            ("abc", "/billing/123456"),
        ),
        (
            "cookie_arrow_comma_status200_then_root_path_preserved",
            "Cookie: sid=abc=>,\nstatus=200\nPath=/",
            "Cookie: sid=[REDACTED]\nstatus=200\nPath=/",
            "Cookie: sid=[REDACTED] status=200 Path=/",
            ("abc",),
        ),
        (
            "cookie_arrow_comma_root_path_then_nonroot_billing_path_redacted",
            "Cookie: sid=abc=>,\nPath=/\nPath=/billing/123456",
            "Cookie: sid=[REDACTED]",
            "Cookie: sid=[REDACTED]",
            ("abc", "/billing/123456"),
        ),
        (
            "cookie_arrow_comma_domain_then_nonroot_billing_path_redacted",
            "Cookie: sid=abc=>,\nDomain=example.com\nPath=/billing/123456",
            "Cookie: sid=[REDACTED]",
            "Cookie: sid=[REDACTED]",
            ("abc", "/billing/123456"),
        ),
    ):
      with self.subTest(cookie_gap=label):
        rt1 = sanitize.redact_text(raw)
        ss1 = sanitize.sanitize_string(raw)
        sv1 = sanitize.sanitize_value({"m": raw})["m"]
        rd1 = sanitize.redact_diagnostic(raw, max_chars=2000)
        for out in (rt1, ss1, sv1):
          self.assertEqual(out, expect_rt)
        self.assertEqual(rd1, expect_rd)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(sanitize.sanitize_string(ss1), ss1)
        self.assertEqual(sanitize.sanitize_value({"m": sv1})["m"], sv1)
        self.assertEqual(sanitize.redact_diagnostic(rd1, max_chars=2000), rd1)
        for sec in leaked:
          self.assertNotIn(sec, rt1)
          self.assertNotIn(sec, rd1)

    # Safe attribute-only lines and plain prose starting with "Secure" remain
    # preserved on the row path (`redact_text`, `sanitize_string`, `sanitize_value`).
    for safe_label, safe_raw, safe_expect_rt in (
        (
            "setcookie_safe_flag_pair_preserved_rt",
            "Set-Cookie: sid=abc; Domain=example.com\nSecure; HttpOnly",
            "Set-Cookie: sid=[REDACTED]; Domain=example.com\nSecure; HttpOnly",
        ),
        (
            "cookie_safe_flag_pair_preserved_rt",
            "Cookie: sid=abc; Path=/\nSecure; HttpOnly",
            "Cookie: sid=[REDACTED]; Path=/\nSecure; HttpOnly",
        ),
        (
            "setcookie_3line_safe_attr_chain_preserved_rt",
            "Set-Cookie: sid=abc\nDomain=example.com\nSecure; HttpOnly",
            "Set-Cookie: sid=[REDACTED]\nDomain=example.com\nSecure; HttpOnly",
        ),
        (
            "setcookie_safe_expires_date_preserved_rt",
            "Set-Cookie: sid=abc; Priority=High\nExpires=Wed, 21 Oct 2015 07:28:00 GMT",
            "Set-Cookie: sid=[REDACTED]; Priority=High\nExpires=Wed, 21 Oct 2015 07:28:00 GMT",
        ),
        (
            "setcookie_plain_prose_starting_with_secure_preserved_rt",
            "Set-Cookie: sid=abc; Domain=example.com\nSecure connection failed",
            "Set-Cookie: sid=[REDACTED]; Domain=example.com\nSecure connection failed",
        ),
        (
            "setcookie_trailing_semi_secure_then_status200_preserved_rt",
            "Set-Cookie: sid=abc; Domain=example.com\nSecure;\nstatus=200",
            "Set-Cookie: sid=[REDACTED]; Domain=example.com\nSecure;\nstatus=200",
        ),
        (
            "setcookie_trailing_semi_secure_then_prose_preserved_rt",
            "Set-Cookie: sid=abc; Domain=example.com\nSecure;\nhello world",
            "Set-Cookie: sid=[REDACTED]; Domain=example.com\nSecure;\nhello world",
        ),
    ):
      with self.subTest(cookie_safe_control=safe_label):
        rt1 = sanitize.redact_text(safe_raw)
        self.assertEqual(rt1, safe_expect_rt)
        self.assertEqual(sanitize.sanitize_string(safe_raw), rt1)
        self.assertEqual(sanitize.sanitize_value({"m": safe_raw})["m"], rt1)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertNotIn("abc", rt1)

    # End-to-end integration checks via `schema.make_row` and
    # `bigquery_rest.format_api_error`.
    for row_label, row_raw, forbidden in (
        (
            "make_row_setcookie_arrow_space_after_eq",
            "Set-Cookie: sid=demo=>,\nsession= Canary77",
            ("demo", "Canary77"),
        ),
        (
            "make_row_setcookie_domain_secure_otp",
            "Set-Cookie: sid=abc; Domain=example.com\nSecure; otp=123456",
            ("abc", "123456"),
        ),
        (
            "make_row_request_cookie_billing_path",
            "Cookie: sid=123456; Path=/billing/123456",
            ("123456", "/billing/123456"),
        ),
    ):
      with self.subTest(make_row_case=row_label):
        row = schema.make_row(
            event_type="USER_MESSAGE_RECEIVED",
            agent="demo",
            content=row_raw,
        )
        for sec in forbidden:
          self.assertNotIn(sec, row["content"])
        self.assertIn("[REDACTED]", row["content"])

    for code, body, expect_err, forbidden in (
        (
            403,
            "Set-Cookie: sid=demo=>,\nabc=>,\nstatus=403",
            "HTTP 403: Set-Cookie: sid=[REDACTED] status=403",
            ("demo", "abc"),
        ),
        (
            401,
            "Cookie: sid=SecOne987654~>,\nSecure;HttpOnly\nstatus=200",
            "HTTP 401: Cookie: sid=[REDACTED];HttpOnly status=200",
            ("SecOne987654",),
        ),
        (
            401,
            "Set-Cookie: sid=abc; Domain=example.com\nSecure; otp=123456",
            "HTTP 401: Set-Cookie: sid=[REDACTED]; Domain=[REDACTED]; otp=[REDACTED]",
            ("abc", "123456"),
        ),
    ):
      with self.subTest(format_api_error_case=expect_err):
        formatted = bigquery_rest.format_api_error(code, body)
        self.assertEqual(formatted, expect_err)
        self.assertEqual(
            sanitize.redact_diagnostic(formatted, max_chars=2000), formatted
        )
        for sec in forbidden:
          self.assertNotIn(sec, formatted)

    # Ratio-based process_time() linear scaling check for multi-line safe
    # cookie flag chains ending in a delimited unsafe cookie secret line.
    small_chain = (
        "Set-Cookie: sid=abc; Domain=example.com\n"
        + ("Secure; HttpOnly\n" * 500)
        + "Secure; otp=123456"
    )
    large_chain = (
        "Set-Cookie: sid=abc; Domain=example.com\n"
        + ("Secure; HttpOnly\n" * 2000)
        + "Secure; otp=123456"
    )
    t_s_list = []
    t_l_list = []
    for _ in range(3):
      t0 = time.process_time()
      out_s = sanitize.redact_text(small_chain)
      t_s_list.append(time.process_time() - t0)
      t0 = time.process_time()
      out_l = sanitize.redact_text(large_chain)
      t_l_list.append(time.process_time() - t0)
    self.assertNotIn("123456", out_s)
    self.assertNotIn("123456", out_l)
    dt_s = min(t_s_list)
    dt_l = min(t_l_list)
    self.assertLessEqual(
        dt_l,
        max(dt_s * 8.5, dt_s + 0.05),
        f"Cookie flag chain scaled super-linearly: 500={dt_s:.4f}s, 2000={dt_l:.4f}s",
    )

  def test_wrapped_cookie_header_boundary_attr_bound_and_unicode_digit_redaction(
      self,
  ) -> None:
    """Locks wrapped Cookie/Set-Cookie corners: a request Cookie header after a
    wrapped Set-Cookie span keeps request attribute rules, request-only
    attribute bounds cover diagnostic tails and unindented attribute lines,
    spaced and separator-led values redact without swallowing a following
    status line, non-ASCII digits never raise, and attribute lines that exhaust
    the bounded scan window fail closed."""

    def _no_raise(fn: Callable[[str], str], value: str) -> str:
      try:
        return fn(value)
      except Exception as exc:  # noqa: BLE001
        self.fail(f"{fn.__name__} raised {type(exc).__name__}: {exc}")

    def _sv(value: str) -> str:
      return sanitize.sanitize_value({"m": value})["m"]

    def _rd(value: str) -> str:
      return sanitize.redact_diagnostic(value, max_chars=2000)

    for label, raw, expect_rt, expect_rd, leaked in (
        (
            "setcookie_unsafe_attr_line_then_request_cookie_nonroot_attrs_redacted",
            "Set-Cookie: sid=demo\nSecure; otp=987654\n"
            "Cookie: sid=demo2; Path=/billing/123456; Max-Age=123456",
            "Set-Cookie: sid=[REDACTED]; otp=[REDACTED]\n"
            "Cookie: sid=[REDACTED]; Path=[REDACTED]; Max-Age=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; otp=[REDACTED] "
            "Cookie: sid=[REDACTED]; Path=[REDACTED]; Max-Age=[REDACTED]",
            ("demo", "987654", "/billing/123456", "123456"),
        ),
        (
            "setcookie_unsafe_attr_line_blank_line_then_request_cookie_redacted",
            "Set-Cookie: sid=demo\nSecure; otp=987654\n\n"
            "Cookie: sid=demo2; Path=/billing/123456; Max-Age=123456",
            "Set-Cookie: sid=[REDACTED]; otp=[REDACTED]\n\n"
            "Cookie: sid=[REDACTED]; Path=[REDACTED]; Max-Age=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; otp=[REDACTED] "
            "Cookie: sid=[REDACTED]; Path=[REDACTED]; Max-Age=[REDACTED]",
            ("demo", "987654", "/billing/123456", "123456"),
        ),
        (
            "json_message_setcookie_then_request_cookie_redacted",
            '{"error": {"message": "Set-Cookie: sid=demo\\nSecure; otp=987654'
            '\\nCookie: sid=demo2; Path=/billing/123456; Max-Age=123456"}}',
            '{"error": {"message": "Set-Cookie: sid=[REDACTED]; otp=[REDACTED]'
            '\\nCookie: sid=[REDACTED]; Path=[REDACTED]; Max-Age=[REDACTED]"}}',
            '{"error": {"message": "Set-Cookie: sid=[REDACTED]; otp=[REDACTED]'
            '\\nCookie: sid=[REDACTED]; Path=[REDACTED]; Max-Age=[REDACTED]"}}',
            ("demo", "987654", "/billing/123456", "123456"),
        ),
        (
            "setcookie_unsafe_attr_line_then_request_cookie_root_attrs_kept",
            "Set-Cookie: sid=demo\nSecure; otp=987654\n"
            "Cookie: sid=demo2; Path=/; Max-Age=3600",
            "Set-Cookie: sid=[REDACTED]; otp=[REDACTED]\n"
            "Cookie: sid=[REDACTED]; Path=/; Max-Age=3600",
            "Set-Cookie: sid=[REDACTED]; otp=[REDACTED] "
            "Cookie: sid=[REDACTED]; Path=/; Max-Age=3600",
            ("demo", "987654"),
        ),
        (
            "cookie_arrow_comma_status_then_root_and_nonroot_path_lines_redacted",
            "Cookie: sid=demo=>,\nabc=>,\nstatus=200\nPath=/\nPath=/billing/123456",
            "Cookie: sid=[REDACTED]",
            "Cookie: sid=[REDACTED]",
            ("demo", "abc", "/billing/123456"),
        ),
        (
            "cookie_arrow_comma_flag_pair_status_then_nonroot_path_redacted",
            "Cookie: sid=demo=>,\nSecure;HttpOnly\nstatus=200 Path=/billing/123456",
            "Cookie: sid=[REDACTED];[REDACTED]",
            "Cookie: sid=[REDACTED];[REDACTED]",
            ("demo", "/billing/123456"),
        ),
        (
            "cookie_arrow_comma_status_then_same_line_nonroot_path_redacted",
            "Cookie: sid=demo=>,\nabc=>,\nstatus=200 Path=/billing/123456",
            "Cookie: sid=[REDACTED]",
            "Cookie: sid=[REDACTED]",
            ("demo", "abc", "/billing/123456"),
        ),
        (
            "cookie_status_then_same_line_nonroot_path_redacted",
            "Cookie: sid=demo\nstatus=200 Path=/billing/123456",
            "Cookie: sid=[REDACTED]",
            "Cookie: sid=[REDACTED]",
            ("demo", "/billing/123456"),
        ),
        (
            "cookie_unindented_nonroot_path_line_redacted",
            "Cookie: sid=demo\nPath=/billing/123456",
            "Cookie: sid=[REDACTED]",
            "Cookie: sid=[REDACTED]",
            ("demo", "/billing/123456"),
        ),
        (
            "cookie_unindented_out_of_bounds_max_age_line_redacted",
            "Cookie: sid=demo\nMax-Age=123456",
            "Cookie: sid=[REDACTED]",
            "Cookie: sid=[REDACTED]",
            ("demo", "123456"),
        ),
        (
            "cookie_unindented_unknown_samesite_line_redacted",
            "Cookie: sid=demo\nSameSite=Bogus123456",
            "Cookie: sid=[REDACTED]",
            "Cookie: sid=[REDACTED]",
            ("demo", "Bogus123456"),
        ),
        (
            "cookie_unindented_max_age_line_then_spaced_value_redacted",
            "Cookie: sid=demo\nMax-Age=123456\nsession= Canary77",
            "Cookie: sid=[REDACTED]",
            "Cookie: sid=[REDACTED]",
            ("demo", "123456", "Canary77"),
        ),
        (
            "cookie_unindented_max_age_line_then_status_keeps_status",
            "Cookie: sid=demo\nMax-Age=123456\nstatus=200",
            "Cookie: sid=[REDACTED]\nstatus=200",
            "Cookie: sid=[REDACTED] status=200",
            ("demo", "123456"),
        ),
        (
            "lower_cookie_comma_wrap_nonroot_path_line_then_prose",
            "cookie: sid=Qa1,\nPath=/billing/123456\nhello world",
            "cookie: sid=[REDACTED]\nhello world",
            "cookie: sid=[REDACTED]",
            ("Qa1", "/billing/123456"),
        ),
        (
            "setcookie_spaced_value_then_status_line_kept",
            "Set-Cookie: sid=demo\nsession= Canary77\nstatus=200",
            "Set-Cookie: sid=[REDACTED]\nstatus=200",
            "Set-Cookie: sid=[REDACTED] status=200",
            ("demo", "Canary77"),
        ),
        (
            "cookie_spaced_value_then_status_line_kept",
            "Cookie: sid=demo\nsession= Canary77\nstatus=200",
            "Cookie: sid=[REDACTED]\nstatus=200",
            "Cookie: sid=[REDACTED] status=200",
            ("demo", "Canary77"),
        ),
        (
            "setcookie_tab_spaced_value_then_status_line_kept",
            "Set-Cookie: sid=demo\nsession=\tCanary77\nstatus=200",
            "Set-Cookie: sid=[REDACTED]\nstatus=200",
            "Set-Cookie: sid=[REDACTED] status=200",
            ("demo", "Canary77"),
        ),
        (
            "setcookie_spaced_value_line_redacted",
            "Set-Cookie: sid=demo\nsession= Canary77",
            "Set-Cookie: sid=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]",
            ("demo", "Canary77"),
        ),
        (
            "cookie_semicolon_led_spaced_value_redacted",
            "Cookie: sid=demo\n; session= Canary77",
            "Cookie: sid=[REDACTED]; session=[REDACTED]",
            "Cookie: sid=[REDACTED]; session=[REDACTED]",
            ("demo", "Canary77"),
        ),
        (
            "setcookie_semicolon_led_spaced_value_redacted",
            "Set-Cookie: sid=demo\n; session= Canary77",
            "Set-Cookie: sid=[REDACTED]; session=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; session=[REDACTED]",
            ("demo", "Canary77"),
        ),
        (
            "cookie_comma_led_spaced_value_redacted",
            "Cookie: sid=demo\n, session= Canary77",
            "Cookie: sid=[REDACTED]",
            "Cookie: sid=[REDACTED]",
            ("demo", "Canary77"),
        ),
        (
            "setcookie_comma_led_spaced_value_redacted",
            "Set-Cookie: sid=demo\n, session= Canary77",
            "Set-Cookie: sid=[REDACTED], session=[REDACTED]",
            "Set-Cookie: sid=[REDACTED], session=[REDACTED]",
            ("demo", "Canary77"),
        ),
        (
            "cookie_semicolon_led_pair_then_spaced_value_redacted",
            "Cookie: sid=demo\n; a=1; session= Canary77",
            "Cookie: sid=[REDACTED]; a=[REDACTED]; session=[REDACTED]",
            "Cookie: sid=[REDACTED]; a=[REDACTED]; session=[REDACTED]",
            ("demo", "Canary77"),
        ),
        (
            "cookie_semicolon_led_quoted_spaced_value_redacted",
            'Cookie: sid=demo\n; session= "Canary 77"',
            "Cookie: sid=[REDACTED]; session=[REDACTED]",
            "Cookie: sid=[REDACTED]; session=[REDACTED]",
            ("demo", "Canary"),
        ),
        (
            "cookie_semicolon_led_spaced_value_then_status_line_kept",
            "Cookie: sid=demo\n; session= Canary77\nstatus=200",
            "Cookie: sid=[REDACTED]; session=[REDACTED]\nstatus=200",
            "Cookie: sid=[REDACTED]; session=[REDACTED] status=200",
            ("demo", "Canary77"),
        ),
        (
            "cookie_comma_led_pair_redacted",
            "Cookie: sid=demo\n, session=Canary77",
            "Cookie: sid=[REDACTED]",
            "Cookie: sid=[REDACTED]",
            ("demo", "Canary77"),
        ),
        (
            "cookie_superscript_max_age_redacted",
            "Cookie: sid=demo\nSecure; Max-Age=\u00b2",
            "Cookie: sid=[REDACTED]; Max-Age=[REDACTED]",
            "Cookie: sid=[REDACTED]; Max-Age=[REDACTED]",
            ("demo", "\u00b2"),
        ),
        (
            "cookie_arabic_indic_max_age_redacted",
            "Cookie: sid=demo\nSecure; Max-Age=\u0661\u0662",
            "Cookie: sid=[REDACTED]; Max-Age=[REDACTED]",
            "Cookie: sid=[REDACTED]; Max-Age=[REDACTED]",
            ("demo", "\u0661\u0662"),
        ),
        (
            "cookie_fullwidth_max_age_redacted",
            "Cookie: sid=demo\nSecure; Max-Age=\uff11\uff12",
            "Cookie: sid=[REDACTED]; Max-Age=[REDACTED]",
            "Cookie: sid=[REDACTED]; Max-Age=[REDACTED]",
            ("demo", "\uff11\uff12"),
        ),
        (
            "setcookie_superscript_max_age_redacted",
            "Set-Cookie: sid=demo\nSecure; Max-Age=\u00b2",
            "Set-Cookie: sid=[REDACTED]; Max-Age=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; Max-Age=[REDACTED]",
            ("demo", "\u00b2"),
        ),
        (
            "cookie_single_line_superscript_max_age_redacted",
            "Cookie: sid=demo; Max-Age=\u00b2",
            "Cookie: sid=[REDACTED]; Max-Age=[REDACTED]",
            "Cookie: sid=[REDACTED]; Max-Age=[REDACTED]",
            ("demo", "\u00b2"),
        ),
        (
            "cookie_single_line_arabic_indic_max_age_redacted",
            "Cookie: sid=demo; Max-Age=\u0661\u0662",
            "Cookie: sid=[REDACTED]; Max-Age=[REDACTED]",
            "Cookie: sid=[REDACTED]; Max-Age=[REDACTED]",
            ("demo", "\u0661\u0662"),
        ),
        (
            "cookie_fullwidth_max_age_line_then_spaced_value_redacted",
            "Cookie: sid=demo\nMax-Age=\uff11\uff12\nsession= Canary77",
            "Cookie: sid=[REDACTED]",
            "Cookie: sid=[REDACTED]",
            ("demo", "\uff11\uff12", "Canary77"),
        ),
        (
            "setcookie_padded_flag_past_scan_window_secret_redacted",
            "Set-Cookie: sid=demo; Domain=example.com\nSecure"
            + (" " * 1020)
            + "; otp=123456",
            "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED]; otp=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED]; otp=[REDACTED]",
            ("demo", "123456"),
        ),
        (
            "setcookie_long_domain_past_scan_window_secret_redacted",
            "Set-Cookie: sid=demo; Domain=example.com\nDomain="
            + ("a" * 1030)
            + "; otp=123456",
            "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED]; otp=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; Domain=[REDACTED]; otp=[REDACTED]",
            ("demo", "123456", "a" * 64),
        ),
        (
            "cookie_padded_flag_past_scan_window_secret_redacted",
            "Cookie: sid=demo; Path=/\nSecure" + (" " * 1020) + "; otp=123456",
            "Cookie: sid=[REDACTED]; Path=[REDACTED]; otp=[REDACTED]",
            "Cookie: sid=[REDACTED]; Path=[REDACTED]; otp=[REDACTED]",
            ("demo", "123456"),
        ),
        (
            "setcookie_flag_pair_trailing_semi_then_otp_redacted",
            "Set-Cookie: sid=abc; Path=/\nSecure; HttpOnly;\notp=123456",
            "Set-Cookie: sid=[REDACTED]; Path=[REDACTED]; HttpOnly;\notp=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; Path=[REDACTED]; HttpOnly; otp=[REDACTED]",
            ("abc", "123456"),
        ),
        (
            "cookie_flag_pair_trailing_semi_then_otp_redacted",
            "Cookie: sid=abc; Path=/\nSecure; HttpOnly;\notp=123456",
            "Cookie: sid=[REDACTED]; Path=[REDACTED]; HttpOnly;\notp=[REDACTED]",
            "Cookie: sid=[REDACTED]; Path=[REDACTED]; HttpOnly; otp=[REDACTED]",
            ("abc", "123456"),
        ),
        (
            "setcookie_doubled_flag_pairs_then_comma_pair_redacted",
            "Set-Cookie: sid=abc; Path=/\nSecure; HttpOnly;\nSecure; HttpOnly;\n"
            ", session=Canary77",
            "Set-Cookie: sid=[REDACTED]; Path=[REDACTED]; HttpOnly;\n"
            "Secure; HttpOnly;\n, session=[REDACTED]",
            "Set-Cookie: sid=[REDACTED]; Path=[REDACTED]; HttpOnly; "
            "Secure; HttpOnly; , session=[REDACTED]",
            ("abc", "Canary77"),
        ),
    ):
      with self.subTest(cookie_corner=label):
        rt1 = _no_raise(sanitize.redact_text, raw)
        self.assertEqual(rt1, expect_rt)
        self.assertEqual(_no_raise(sanitize.sanitize_string, raw), expect_rt)
        self.assertEqual(_no_raise(_sv, raw), expect_rt)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        rd1 = _no_raise(_rd, raw)
        self.assertEqual(rd1, expect_rd)
        self.assertEqual(_rd(rd1), rd1)
        for sec in leaked:
          self.assertNotIn(sec, rt1)
          self.assertNotIn(sec, rd1)

    # Safe request attributes, lowercase diagnostic fields, Set-Cookie
    # attributes, and plain prose stay readable. ``None`` skips the
    # ``redact_diagnostic`` comparison for layouts it does not keep verbatim.
    for safe_label, safe_raw, safe_expect_rt, safe_expect_rd in (
        (
            "cookie_arrow_comma_status_then_root_path_kept",
            "Cookie: sid=demo=>,\nabc=>,\nstatus=200\nPath=/",
            "Cookie: sid=[REDACTED]\nstatus=200\nPath=/",
            "Cookie: sid=[REDACTED] status=200 Path=/",
        ),
        (
            "cookie_arrow_comma_status_then_lowercase_path_field_kept",
            "Cookie: sid=demo=>,\nabc=>,\nstatus=200 path=/api/v1/query",
            "Cookie: sid=[REDACTED]\nstatus=200 path=/api/v1/query",
            "Cookie: sid=[REDACTED] status=200 path=/api/v1/query",
        ),
        (
            "setcookie_arrow_comma_status_then_nonroot_path_kept",
            "Set-Cookie: sid=demo=>,\nabc=>,\nstatus=200 Path=/billing/123456",
            "Set-Cookie: sid=[REDACTED]\nstatus=200 Path=/billing/123456",
            "Set-Cookie: sid=[REDACTED] status=200 Path=/billing/123456",
        ),
        (
            "cookie_unindented_root_path_line_kept",
            "Cookie: sid=demo\nPath=/",
            "Cookie: sid=[REDACTED]\nPath=/",
            "Cookie: sid=[REDACTED] Path=/",
        ),
        (
            "cookie_root_path_status_then_long_prose_line_kept_rt",
            "Cookie: sid=demo\nPath=/\nstatus=200\n" + ("hello world " * 60),
            "Cookie: sid=[REDACTED]\nPath=/\nstatus=200\n" + ("hello world " * 60),
            None,
        ),
        (
            "setcookie_unindented_nonroot_path_line_kept",
            "Set-Cookie: sid=demo\nPath=/billing/123456",
            "Set-Cookie: sid=[REDACTED]\nPath=/billing/123456",
            "Set-Cookie: sid=[REDACTED] Path=/billing/123456",
        ),
        (
            "cookie_unindented_in_bounds_max_age_line_kept_rt",
            "Cookie: sid=demo\nMax-Age=3600",
            "Cookie: sid=[REDACTED]\nMax-Age=3600",
            None,
        ),
        (
            "setcookie_semicolon_led_spaced_expires_date_kept",
            "Set-Cookie: sid=demo\n; Expires= Wed, 21 Oct 2015 07:28:00 GMT",
            "Set-Cookie: sid=[REDACTED]\n; Expires= Wed, 21 Oct 2015 07:28:00 GMT",
            "Set-Cookie: sid=[REDACTED] ; Expires= Wed, 21 Oct 2015 07:28:00 GMT",
        ),
        (
            "cookie_semicolon_led_empty_value_then_status_kept_rt",
            "Cookie: sid=demo\n; empty= status=401",
            "Cookie: sid=[REDACTED]\n; empty= status=401",
            None,
        ),
        (
            "setcookie_long_secure_prose_line_kept_rt",
            "Set-Cookie: sid=demo; Domain=example.com\nSecure connection failed "
            + ("x" * 1100),
            "Set-Cookie: sid=[REDACTED]; Domain=example.com\nSecure connection failed "
            + ("x" * 1100),
            None,
        ),
    ):
      with self.subTest(cookie_corner_control=safe_label):
        rt1 = sanitize.redact_text(safe_raw)
        self.assertEqual(rt1, safe_expect_rt)
        self.assertEqual(sanitize.sanitize_string(safe_raw), rt1)
        self.assertEqual(_sv(safe_raw), rt1)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertNotIn("demo", rt1)
        if safe_expect_rd is not None:
          rd1 = _rd(safe_raw)
          self.assertEqual(rd1, safe_expect_rd)
          self.assertEqual(_rd(rd1), rd1)

  def test_wrapped_cookie_flag_pair_status_rows_and_api_error_redaction(
      self,
  ) -> None:
    """Locks the row path keeping a trailing-delimiter flag pair and a later
    status line readable, plus `schema.make_row` and
    `bigquery_rest.format_api_error` output for the wrapped Cookie/Set-Cookie
    corners, including malformed digit counts that used to raise."""

    def _row_text(value: str) -> str:
      try:
        row = schema.make_row(
            event_type="USER_MESSAGE_RECEIVED",
            agent="demo",
            content=value,
        )
      except Exception as exc:  # noqa: BLE001
        self.fail(f"make_row raised {type(exc).__name__}: {exc}")
      return json.loads(row["content"])["text"]

    def _rd(value: str) -> str:
      return sanitize.redact_diagnostic(value, max_chars=2000)

    for label, raw, expect_rt, rd_idempotent in (
        (
            "setcookie_root_path_flag_pair_trailing_semi_then_status_kept",
            "Set-Cookie: sid=abc; Path=/\nSecure; HttpOnly;\nstatus=403",
            "Set-Cookie: sid=[REDACTED]; Path=/\nSecure; HttpOnly;\nstatus=403",
            True,
        ),
        (
            "cookie_root_path_flag_pair_trailing_semi_then_status_kept",
            "Cookie: sid=abc; Path=/\nSecure; HttpOnly;\nstatus=403",
            "Cookie: sid=[REDACTED]; Path=/\nSecure; HttpOnly;\nstatus=403",
            True,
        ),
        (
            "setcookie_root_path_flag_trailing_semi_then_status_kept",
            "Set-Cookie: sid=abc; Path=/\nSecure;\nstatus=403",
            "Set-Cookie: sid=[REDACTED]; Path=/\nSecure;\nstatus=403",
            False,
        ),
        (
            "setcookie_flag_pair_trailing_semi_then_request_cookie_redacted",
            "Set-Cookie: sid=abc\nSecure; HttpOnly;\n"
            "Cookie: sid=demo2; Path=/billing/123456; Max-Age=123456",
            "Set-Cookie: sid=[REDACTED]\nSecure; HttpOnly;\n"
            "Cookie: sid=[REDACTED]; Path=[REDACTED]; Max-Age=[REDACTED]",
            False,
        ),
    ):
      with self.subTest(flag_pair_row=label):
        rt1 = sanitize.redact_text(raw)
        self.assertEqual(rt1, expect_rt)
        self.assertEqual(sanitize.sanitize_string(raw), rt1)
        self.assertEqual(sanitize.sanitize_value({"m": raw})["m"], rt1)
        self.assertEqual(sanitize.redact_text(rt1), rt1)
        self.assertEqual(_row_text(raw), expect_rt)
        rd1 = _rd(raw)
        self.assertNotIn("abc", rd1)
        self.assertNotIn("demo2", rd1)
        self.assertNotIn("/billing/123456", rd1)
        if rd_idempotent:
          self.assertEqual(_rd(rd1), rd1)

    putty_oversized_count = (
        "PuTTY-User-Key-File-2: ssh-rsa\nEncryption: none\nComment: demo\n"
        "Public-Lines: 1\nAAAAB3NzaC1yc2EAAAABJQ\nPrivate-Lines: "
        + ("9" * 5000)
        + "\nAAAAgHiddenPrivateKeyMaterial0123456789\nPrivate-MAC: 0123abcd\n"
    )
    putty_non_ascii_count = (
        "PuTTY-User-Key-File-2: ssh-rsa\nEncryption: none\nComment: demo\n"
        "Public-Lines: 1\nAAAAB3NzaC1yc2EAAAABJQ\nPrivate-Lines: \u0661\n"
        "AAAAgHiddenPrivateKeyMaterial0123456789\nPrivate-MAC: 0123abcd\n"
    )
    for row_label, row_raw, expect_text, forbidden in (
        (
            "make_row_setcookie_spaced_value_then_status",
            "Set-Cookie: sid=demo\nsession= Canary77\nstatus=200",
            "Set-Cookie: sid=[REDACTED]\nstatus=200",
            ("demo", "Canary77"),
        ),
        (
            "make_row_cookie_semicolon_led_spaced_value",
            "Cookie: sid=demo\n; session= Canary77",
            "Cookie: sid=[REDACTED]; session=[REDACTED]",
            ("demo", "Canary77"),
        ),
        (
            "make_row_cookie_superscript_max_age",
            "Cookie: sid=demo\nSecure; Max-Age=\u00b2",
            "Cookie: sid=[REDACTED]; Max-Age=[REDACTED]",
            ("demo", "\u00b2"),
        ),
        (
            "make_row_cookie_fullwidth_max_age",
            "Cookie: sid=demo\nSecure; Max-Age=\uff11\uff12",
            "Cookie: sid=[REDACTED]; Max-Age=[REDACTED]",
            ("demo", "\uff11\uff12"),
        ),
        (
            "make_row_putty_key_oversized_private_line_count",
            putty_oversized_count,
            "[REDACTED:private-key]",
            ("HiddenPrivateKeyMaterial", "0123abcd"),
        ),
    ):
      with self.subTest(make_row_case=row_label):
        self.assertEqual(_row_text(row_raw), expect_text)
        for sec in forbidden:
          self.assertNotIn(sec, _row_text(row_raw))

    for putty_label, putty_raw in (
        ("putty_oversized_private_line_count", putty_oversized_count),
        ("putty_non_ascii_private_line_count", putty_non_ascii_count),
    ):
      with self.subTest(putty_count=putty_label):
        for fn in (sanitize.redact_text, _rd):
          try:
            out = fn(putty_raw)
          except Exception as exc:  # noqa: BLE001
            self.fail(f"{fn.__name__} raised {type(exc).__name__}: {exc}")
          self.assertIn("[REDACTED:private-key]", out)
          self.assertNotIn("HiddenPrivateKeyMaterial", out)
          self.assertNotIn("0123abcd", out)

    for code, body, expect_err, forbidden in (
        (
            401,
            "Set-Cookie: sid=demo\nSecure; otp=987654\n"
            "Cookie: sid=demo2; Path=/billing/123456; Max-Age=123456",
            "HTTP 401: Set-Cookie: sid=[REDACTED]; otp=[REDACTED] "
            "Cookie: sid=[REDACTED]; Path=[REDACTED]; Max-Age=[REDACTED]",
            ("demo", "987654", "123456"),
        ),
        (
            401,
            "Set-Cookie: sid=demo\nSecure; HttpOnly;\n"
            "Cookie: sid=demo2; Path=/billing/123456; Max-Age=123456",
            "HTTP 401: Set-Cookie: sid=[REDACTED]; HttpOnly; [REDACTED]; "
            "Path=[REDACTED]; Max-Age=[REDACTED]",
            ("demo", "123456"),
        ),
        (
            401,
            '{"error": {"message": "Set-Cookie: sid=demo\\nSecure; otp=987654'
            '\\nCookie: sid=demo2; Path=/billing/123456; Max-Age=123456"}}',
            "HTTP 401: Set-Cookie: sid=[REDACTED]; otp=[REDACTED] "
            "Cookie: sid=[REDACTED]; Path=[REDACTED]; Max-Age=[REDACTED]",
            ("demo", "987654", "123456"),
        ),
        (
            401,
            "Cookie: sid=demo=>,\nabc=>,\nstatus=200\nPath=/\nPath=/billing/123456",
            "HTTP 401: Cookie: sid=[REDACTED]",
            ("demo", "abc", "/billing/123456"),
        ),
        (
            401,
            "Cookie: sid=demo=>,\nSecure;HttpOnly\nstatus=200 Path=/billing/123456",
            "HTTP 401: Cookie: sid=[REDACTED];[REDACTED]",
            ("demo", "/billing/123456"),
        ),
        (
            401,
            "Set-Cookie: sid=demo\nsession= Canary77\nstatus=200",
            "HTTP 401: Set-Cookie: sid=[REDACTED] status=200",
            ("demo", "Canary77"),
        ),
        (
            401,
            "Cookie: sid=demo\nSecure; Max-Age=\u00b2",
            "HTTP 401: Cookie: sid=[REDACTED]; Max-Age=[REDACTED]",
            ("demo", "\u00b2"),
        ),
        (
            401,
            "Cookie: sid=demo\nSecure; Max-Age=\u0661\u0662",
            "HTTP 401: Cookie: sid=[REDACTED]; Max-Age=[REDACTED]",
            ("demo", "\u0661\u0662"),
        ),
        (
            401,
            "Cookie: sid=demo\nSecure; Max-Age=\uff11\uff12",
            "HTTP 401: Cookie: sid=[REDACTED]; Max-Age=[REDACTED]",
            ("demo", "\uff11\uff12"),
        ),
        (
            401,
            "Set-Cookie: sid=demo; Domain=example.com\nDomain="
            + ("a" * 1030)
            + "; otp=123456",
            "HTTP 401: Set-Cookie: sid=[REDACTED]; Domain=[REDACTED]; otp=[REDACTED]",
            ("demo", "123456", "a" * 64),
        ),
        (
            401,
            "Cookie: sid=demo\n; session= Canary77",
            "HTTP 401: Cookie: sid=[REDACTED]; session=[REDACTED]",
            ("demo", "Canary77"),
        ),
        (
            401,
            putty_oversized_count,
            "HTTP 401: [REDACTED:private-key]",
            ("HiddenPrivateKeyMaterial", "0123abcd"),
        ),
    ):
      with self.subTest(format_api_error_case=expect_err[:80]):
        formatted = bigquery_rest.format_api_error(code, body)
        self.assertEqual(formatted, expect_err)
        self.assertEqual(_rd(formatted), formatted)
        for sec in forbidden:
          self.assertNotIn(sec, formatted)

  def test_wrapped_cookie_alternating_short_long_continuations_scale_linearly(
      self,
  ) -> None:
    """Alternating short flag lines and long wrapped-value lines keep the
    per-line work bounded, so redaction time grows linearly with the number of
    continuation lines (ratio-based `time.process_time()` check)."""
    for label, header in (
        ("set_cookie", "Set-Cookie: sid=demo\n"),
        ("cookie", "Cookie: sid=demo\n"),
    ):
      with self.subTest(alternating_chain=label):
        unit = "Secure;\nSecure; tok=" + ("a" * 85) + "\n"
        small_chain = header + unit * 200
        large_chain = header + unit * 800
        t_s_list = []
        t_l_list = []
        for _ in range(3):
          t0 = time.process_time()
          out_s = sanitize.redact_text(small_chain)
          t_s_list.append(time.process_time() - t0)
          t0 = time.process_time()
          out_l = sanitize.redact_text(large_chain)
          t_l_list.append(time.process_time() - t0)
        for out in (out_s, out_l):
          self.assertNotIn("demo", out)
          self.assertNotIn("a" * 85, out)
        dt_s = min(t_s_list)
        dt_l = min(t_l_list)
        self.assertLessEqual(
            dt_l,
            max(dt_s * 8.5, dt_s + 0.05),
            f"{label} alternating chain scaled super-linearly: "
            f"200={dt_s:.4f}s, 800={dt_l:.4f}s",
        )


if __name__ == "__main__":
  unittest.main()
