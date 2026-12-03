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

import json
from pathlib import Path
import shlex
import sys
import time
import unittest

sys.dont_write_bytecode = True

_SCRIPTS_DIR = str(Path(__file__).resolve().parent.parent / "scripts")
if _SCRIPTS_DIR not in sys.path:
  sys.path.insert(0, _SCRIPTS_DIR)

import sanitize  # noqa: E402
import schema  # noqa: E402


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
    def run_timed(payload: str) -> float:
      # Warm up once, then take the minimum of 3 runs to filter runner jitter.
      sanitize.redact_text(payload)
      best = float("inf")
      for _ in range(3):
        t0 = time.perf_counter()
        sanitize.redact_text(payload)
        best = min(best, time.perf_counter() - t0)
      return best

    # Adversarial payloads: repeated Bearer quotes, flag prefixes, .eyJ noise.
    adv_5k = ("x=' Bearer 'a" * 400) + ("--a-b-c-d " * 100) + (".eyJabc" * 100)
    adv_20k = ("x=' Bearer 'a" * 1600) + ("--a-b-c-d " * 400) + (".eyJabc" * 400)

    t_5k = run_timed(adv_5k)
    t_20k = run_timed(adv_20k)
    self.assertLess(t_20k, 0.5, f"20KB adversarial input took {t_20k:.3f}s")
    self.assertLess(
        t_20k / max(t_5k, 0.005),
        10.0,
        f"Non-linear scaling: t5k={t_5k:.4f}s t20k={t_20k:.4f}s",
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
        t_small = run_timed(build(2_000))
        t_large = run_timed(build(8_000))
        self.assertLess(t_large, 0.5, f"{label}: large input took {t_large:.3f}s")
        self.assertLess(
            t_large / max(t_small, 0.005),
            10.0,
            f"{label}: non-linear scaling small={t_small:.4f}s large={t_large:.4f}s",
        )

    # Deeply nested JSON must stay bounded without RecursionError.
    deep: dict = {"leaf": "ok"}
    for _ in range(120):
      deep = {"nested": deep}
    stats = sanitize.SanitizeStats()
    t0 = time.perf_counter()
    res = sanitize.sanitize_value(deep, stats=stats)
    self.assertLess(time.perf_counter() - t0, 0.5)
    self.assertTrue(stats.truncated)
    self.assertIsInstance(res, dict)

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
      with self.subTest(case=label):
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

    # Newline-wrapped credentials must also be redacted in diagnostics.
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
    ):
      with self.subTest(case=label):
        out = sanitize.redact_diagnostic(raw, max_chars=500)
        self.assertNotIn(secret, out)
        self.assertEqual(out, expected)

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
        self.assertEqual(out, "[REDACTED:github-token]")
        self.assertNotIn("90abcdef", out)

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
            ["prefix", "suffix", "[REDACTED:aws-access-key-id]"],
        ),
        (
            "ansi_delimited_header",
            f"foo\x1b[32mX-Api-Key: {api_val}\x1b[0m",
            [api_val],
            ["X-Api-Key: [REDACTED]"],
        ),
        (
            "ansi_delimited_oauth",
            f"token\x1b[32m{oauth_tok}\x1b[0m",
            ["a0AfH6SMA_secret"],
            ["[REDACTED:google-oauth-token]"],
        ),
        (
            "ansi_reset_followed_by_word",
            f"\x1b[33m{aws_key}\x1b[0mused",
            [aws_key],
            ["[REDACTED:aws-access-key-id]used"],
        ),
        (
            "ansi_between_bearer_and_token",
            f"Bearer\x1b[32m{bearer_val}\x1b[0m",
            [bearer_val],
            ["Bearer[REDACTED]"],
        ),
        (
            "csi_erase_line_before_bearer",
            f"progress\x1b[2KBearer {jwt_part}",
            ["secret_payload", jwt_part],
            ["Bearer [REDACTED]"],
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
        ),
    ]
    for fn_name, fn in (
        ("redact_text", sanitize.redact_text),
        ("redact_diagnostic", lambda s: sanitize.redact_diagnostic(s, max_chars=500)),
    ):
      for label, raw, forbidden, expected_fragments in repros:
        with self.subTest(fn=fn_name, case=label):
          out = fn(raw)
          self.assertNotIn("\x1b", out)
          self.assertNotIn("\x00", out)
          for secret in forbidden:
            self.assertNotIn(secret, out)
          for fragment in expected_fragments:
            self.assertIn(fragment, out)
          # Idempotency check on redacted output.
          again = sanitize.SanitizeStats()
          self.assertEqual(sanitize.redact_text(out, stats=again), out)
          self.assertEqual(again.redactions, 0)

  def test_dual_view_ansi_control_path_scales_linearly(self) -> None:
    aws_key = "AKIA" + "IOSFODNN7EXAMPLE"

    def build_ansi_payload(count: int) -> str:
      return (
          f"ERR\x1b[31m{aws_key}\x1b[0mDONE " * count
          + "Bearer eyJ\x1b[31mABC123\x1b[0mDEF456 " * count
      )

    def run_timed(payload: str) -> tuple[float, str]:
      out = sanitize.redact_text(payload)
      best = float("inf")
      for _ in range(3):
        t0 = time.perf_counter()
        out = sanitize.redact_text(payload)
        best = min(best, time.perf_counter() - t0)
      return best, out

    t_small, out_small = run_timed(build_ansi_payload(250))
    t_large, out_large = run_timed(build_ansi_payload(1_000))
    self.assertNotIn(aws_key, out_small)
    self.assertNotIn("ABC123", out_small)
    self.assertNotIn(aws_key, out_large)
    self.assertNotIn("ABC123", out_large)
    self.assertLess(t_large, 0.5, f"Dual-view ANSI payload took {t_large:.3f}s")
    self.assertLess(
        t_large / max(t_small, 0.005),
        10.0,
        f"Non-linear ANSI scaling: small={t_small:.4f}s large={t_large:.4f}s",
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


if __name__ == "__main__":
  unittest.main()
