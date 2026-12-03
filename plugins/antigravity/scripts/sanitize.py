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

"""Linear-time secret redaction, privacy-mode filtering, and row byte capping."""

from __future__ import annotations

from dataclasses import dataclass
import json
import re
from typing import Any, Mapping

REDACTED = "[REDACTED]"

# Known telemetry/token-count keys that must never be treated as credentials.
SAFE_TELEMETRY_KEYS: frozenset[str] = frozenset({
    "input_tokens",
    "output_tokens",
    "cache_read_tokens",
    "cache_write_tokens",
    "thinking_tokens",
    "thoughts_token_count",
    "reasoning_tokens",
    "prompt_tokens",
    "completion_tokens",
    "total_tokens",
    "max_tokens",
    "prompt_token_count",
    "uncached_input_token_count",
    "candidates_token_count",
    "cached_content_token_count",
    "total_token_count",
    "cache_read_input_tokens",
    "cache_creation_input_tokens",
    "cache_creation_input_token_count",
    "usage_metadata",
    "authorizer",
    "token_count",
    "tokens",
})

_SENSITIVE_WORDS: frozenset[str] = frozenset({
    "apikey",
    "secret",
    "secrets",
    "password",
    "passwords",
    "passwd",
    "passphrase",
    "pwd",
    "token",
    "tokens",
    "authorization",
    "cookie",
    "cookies",
    "credential",
    "credentials",
    "auth",
    "bearer",
    "jwt",
})

_SENSITIVE_ENDINGS: tuple[str, ...] = (
    "apikey",
    "api_key",
    "access_key",
    "accesskey",
    "private_key",
    "privatekey",
    "secret_key",
    "secretkey",
    "signing_key",
    "signingkey",
    "client_secret",
    "access_token",
    "refresh_token",
    "id_token",
    "auth_token",
    "secret",
    "password",
    "passwd",
    "passphrase",
    "credential",
    "credentials",
    "authorization",
    "cookie",
    "token",
)

_SENSITIVE_SUBSTRINGS: tuple[str, ...] = (
    "password",
    "passwd",
    "apikey",
    "api_key",
    "private_key",
    "privatekey",
    "client_secret",
    "access_token",
    "refresh_token",
    "id_token",
    "credential",
)

_CAMEL_1_RE = re.compile(r"([a-z0-9])([A-Z])")
_CAMEL_2_RE = re.compile(r"([A-Z])([A-Z][a-z])")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")

# Private key block scanners (linear cursor advancement).
_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----")
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----")
_PGP_BEGIN = "-----BEGIN PGP PRIVATE KEY BLOCK-----"
_PGP_END = "-----END PGP PRIVATE KEY BLOCK-----"
_PUTTY_HDR_RE = re.compile(r"PuTTY-User-Key-File-[23]:[ \t]*[^\r\n]*")
_PUTTY_NEXT_HDR_RE = re.compile(r"\r?\nPuTTY-User-Key-File-\d+:")
_PUTTY_PRIV_LINES_RE = re.compile(r"\r?\nPrivate-Lines:[ \t]*(\d+)[ \t]*(?:\r?\n|$)")
_PUTTY_MAC_RE = re.compile(r"^Private-(?:MAC|Hash):[ \t]*[^\r\n]*")
_PUTTY_TRUNC_SUBHDR_RE = re.compile(r"^\r?\n(?:Encryption|Comment|Public-Lines):")

# Single-pass O(n) token patterns (disjoint character classes, bounded).
_TOKEN_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"\bAGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58,}\b", re.IGNORECASE),
        "[REDACTED:private-key]",
    ),
    (
        re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}"),
        "[REDACTED:api-key]",
    ),
    (
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "[REDACTED:aws-access-key-id]",
    ),
    (
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}"),
        "[REDACTED:google-api-key]",
    ),
    (
        re.compile(r"\bGOCSPX-[A-Za-z0-9_-]{20,}"),
        "[REDACTED:google-client-secret]",
    ),
    (
        re.compile(r"\bya29\.[0-9A-Za-z._-]{20,}"),
        "[REDACTED:google-oauth-token]",
    ),
    (
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})"),
        "[REDACTED:github-token]",
    ),
    (
        re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}"),
        "[REDACTED:gitlab-token]",
    ),
    (
        re.compile(r"\bnpm_[A-Za-z0-9]{36,}"),
        "[REDACTED:npm-token]",
    ),
    (
        re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}"),
        "[REDACTED:slack-token]",
    ),
    (
        re.compile(r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}"),
        "[REDACTED:stripe-key]",
    ),
)

# Generic sk-... API keys validated in callback to avoid false positives on prose.
_SK_GENERIC_RE = re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}")

# Bearer / Basic auth headers (zero backreferences -> strictly O(n)).
_BEARER_BASIC_RE = re.compile(
    r"(?i)\b(Bearer|Basic)([ \t]+)"
    r"(?:\"[A-Za-z0-9._~+/=-]{6,}\"|'[A-Za-z0-9._~+/=-]{6,}'|[A-Za-z0-9._~+/=-]{6,})"
)

# URL userinfo credentials: scheme://user:pass@host.
_URL_USERINFO_RE = re.compile(
    r"\b([A-Za-z][A-Za-z0-9+.-]{0,15}://)([^\s/@\"'<>]{1,128}):([^\s/@\"'<>]{1,256})@"
)

# URI & text temp: tails (covers ?<v>, #<v>, ?k=<v>, trailing /, //, .temp:, -temp:).
_TEMP_TAIL_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])temp:(?!\[REDACTED\])[^\s\"'<>)}\],;]+"
)

# CLI credential flags: --flag=val or --flag val (checked via is_sensitive_key).
_CLI_FLAG_RE = re.compile(
    r"(--[A-Za-z0-9][A-Za-z0-9_-]{1,63})(=|[ \t]+)"
    r"(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s\"'`;|&<>()]+)"
)

# Sensitive HTTP header names ("Header: value"). Values can legitimately hold
# ';', ',', quotes, and brackets (cookie lists, Digest/OAuth/SigV4 parameters),
# so _redact_sensitive_headers scans each value to the end of its line rather
# than stopping at the first such character. A header may also follow a
# literal "\r" / "\n" escape, as in escaped request dumps.
_SENSITIVE_HEADER_RE = re.compile(
    r"(?i)(?:(?<![A-Za-z0-9_-])|(?<=\\[rn]))"
    r"(Authorization|Proxy-Authorization|X-Api-Key|X-Auth-Token|X-Goog-Api-Key"
    r"|Set-Cookie|Cookie)"
    r"([ \t]*:[ \t]*)"
)

# A value that is already nothing but a redaction marker, optionally behind its
# Bearer/Basic scheme. Only such values are left as they are.
_REDACTED_VALUE_RE = re.compile(
    r"(?i)(?:(?:Bearer|Basic)[ \t]+)?\[REDACTED(?::[^\]\r\n]{0,64})?\]"
)
_LINE_BREAK_RE = re.compile(r"[\r\n]")
_COOKIE_NAME_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_QUOTE_SCAN_RE = re.compile(r"[\"'`\\\r\n]")
_CLOSER_BOUNDARY_CHARS = frozenset(" \t,}]\\)")
_ESCAPED_HEADER_NAME_RE = re.compile(r"[A-Za-z0-9-]{1,64}:")
_EXPIRES_DAY_RE = re.compile(r"[A-Za-z]{3,9}")

# Set-Cookie attributes stay readable only when they are known attributes with
# ordinary values; any other segment after the first pair counts as a value.
_SET_COOKIE_FLAG_ATTRS: frozenset[str] = frozenset(
    {"secure", "httponly", "partitioned"}
)
_SET_COOKIE_ATTR_SHAPES: dict[str, re.Pattern[str]] = {
    "path": re.compile(r"/[^\s;,\"'\\?#]{0,1024}"),
    "domain": re.compile(r"\.?[A-Za-z0-9.-]{1,253}"),
    "expires": re.compile(
        r"[A-Za-z]{3,9},? ?[0-9]{1,2}[ -][A-Za-z]{3}[ -][0-9]{2,4} "
        r"[0-9]{1,2}:[0-9]{2}:[0-9]{2}(?: ?[A-Za-z]{2,5})?"
    ),
    "max-age": re.compile(r"-?[0-9]{1,12}"),
    "samesite": re.compile(r"[A-Za-z]{1,16}"),
    "priority": re.compile(r"[A-Za-z]{1,16}"),
    "version": re.compile(r"[0-9]{1,4}"),
}

# KEY=VALUE assignments (checked via is_sensitive_key in callback).
_ENV_ASSIGN_RE = re.compile(
    r"(?<![A-Za-z0-9_-])([A-Za-z_][A-Za-z0-9_.-]{1,63})([ \t]*=[ \t]*)"
    r"(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s\"'`,;)}\]]+)"
)

# General POSIX (2+ path segments) and Windows absolute path scrubber.
_ABS_PATH_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_.:/-])/(?:[A-Za-z0-9._~+-]+/)+[A-Za-z0-9._~+-]*|"
    r"\b[A-Za-z]:\\[^\s\"'`,;:)}\]]+)"
)

# Terminal ANSI CSI/OSC/Fe escape sequences and non-printable control chars.
_ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\^_])"
)
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_INLINE_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_ANSI_OR_INLINE_CTRL_RE = re.compile(
    r"(?:\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\^_])"
    r"|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f])+"
)

_METADATA_ONLY_DROP_KEYS: frozenset[str] = frozenset({
    "prompt",
    "text",
    "text_summary",
    "content",
    "response",
    "thinking",
    "model_output",
    "model_thinking",
    "final_model_output",
    "args",
    "result",
    "stdout",
    "stderr",
    "output",
    "command",
    "media",
    "cwd",
    "workspace_paths",
    "transcript_path",
    "artifact_directory_path",
    "file_path",
    "path",
    "old_string",
    "new_string",
    "error",
    "message",
    "reason",
    "denied_reason",
})

_REDACT_MARGIN = 65_536
_PRE_CUT_TAIL_GUARD = 1024
_TRUNC_SUFFIX = "...[TRUNCATED]"
_B64URL_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
)
_WORD_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_"
)


@dataclass
class SanitizeStats:
  """Tracks redaction and truncation statistics across a row."""

  redactions: int = 0
  truncated: bool = False
  dropped_chars: int = 0


def _name_parts(name: str) -> list[str]:
  s = _CAMEL_1_RE.sub(r"\1 \2", name)
  s = _CAMEL_2_RE.sub(r"\1 \2", s).lower()
  return [p for p in _NON_ALNUM_RE.split(s) if p]


def is_sensitive_key(name: str) -> bool:
  """Returns True if a dict/env/flag key name indicates credential material."""
  low = name.strip().lower()
  if not low:
    return False
  if low.startswith("temp:"):
    return True
  parts = _name_parts(name)
  if not parts:
    return False
  norm = "_".join(parts)
  if norm in SAFE_TELEMETRY_KEYS:
    return False
  if norm in _SENSITIVE_WORDS:
    return True
  for ending in _SENSITIVE_ENDINGS:
    if norm.endswith(ending):
      return True
  for sub in _SENSITIVE_SUBSTRINGS:
    if sub in norm:
      return True
  for part in parts:
    bare = part.rstrip("0123456789")
    if bare in _SENSITIVE_WORDS:
      return True
    if bare.endswith("s") and bare[:-1] in _SENSITIVE_WORDS:
      return True
  return False


def _redact_private_keys(text: str, stats: SanitizeStats) -> str:
  current = text
  if "-----BEGIN " in current:
    # PEM PRIVATE KEY blocks (closed or unclosed).
    parts: list[str] = []
    copied = 0
    pos = 0
    while True:
      m = _PEM_BEGIN_RE.search(current, pos)
      if m is None:
        break
      parts.append(current[copied : m.start()])
      parts.append("[REDACTED:private-key]")
      stats.redactions += 1
      end_m = _PEM_END_RE.search(current, m.end())
      if end_m is not None:
        copied = end_m.end()
        pos = copied
      else:
        stats.truncated = True
        stats.dropped_chars += len(current) - m.end()
        copied = len(current)
        break
    if copied > 0:
      parts.append(current[copied:])
      current = "".join(parts)

    # PGP PRIVATE KEY BLOCK (closed or unclosed).
    if _PGP_BEGIN in current:
      parts = []
      copied = 0
      pos = 0
      while True:
        idx = current.find(_PGP_BEGIN, pos)
        if idx == -1:
          break
        parts.append(current[copied:idx])
        parts.append("[REDACTED:private-key]")
        stats.redactions += 1
        after_hdr = idx + len(_PGP_BEGIN)
        end_idx = current.find(_PGP_END, after_hdr)
        if end_idx != -1:
          copied = end_idx + len(_PGP_END)
          pos = copied
        else:
          stats.truncated = True
          stats.dropped_chars += len(current) - after_hdr
          copied = len(current)
          break
      if copied > 0:
        parts.append(current[copied:])
        current = "".join(parts)

  if "PuTTY-User-Key-File-" in current:
    parts = []
    copied = 0
    pos = 0
    while True:
      hm = _PUTTY_HDR_RE.search(current, pos)
      if hm is None:
        break
      if hm.start() < copied:
        pos = copied
        continue
      hdr_end = hm.end()
      window = current[hdr_end : hdr_end + 8256]
      next_hdr = _PUTTY_NEXT_HDR_RE.search(window)
      if next_hdr is not None:
        window = window[: next_hdr.start() + 1]
      pm = _PUTTY_PRIV_LINES_RE.search(window)
      if pm is not None and pm.start() <= 8192:
        line_count = int(pm.group(1))
        if line_count <= 0:
          pos = hdr_end
          continue
        cursor = hdr_end + pm.end()
        remaining = line_count
        while remaining > 0 and cursor < len(current):
          nl = current.find("\n", cursor)
          if nl == -1:
            cursor = len(current)
            remaining -= 1
            break
          cursor = nl + 1
          remaining -= 1
        if remaining > 0:
          parts.append(current[copied : hm.start()])
          parts.append("[REDACTED:private-key]")
          stats.redactions += 1
          stats.truncated = True
          stats.dropped_chars += len(current) - hdr_end
          copied = len(current)
          break
        mac_m = _PUTTY_MAC_RE.match(current[cursor : cursor + 256])
        if mac_m is not None:
          cursor += mac_m.end()
        parts.append(current[copied : hm.start()])
        parts.append("[REDACTED:private-key]")
        stats.redactions += 1
        copied = cursor
        pos = cursor
      elif _PUTTY_TRUNC_SUBHDR_RE.match(current[hdr_end : hdr_end + 256]):
        parts.append(current[copied : hm.start()])
        parts.append("[REDACTED:private-key]")
        stats.redactions += 1
        stats.truncated = True
        stats.dropped_chars += len(current) - hdr_end
        copied = len(current)
        break
      else:
        pos = hdr_end
    if copied > 0:
      parts.append(current[copied:])
      current = "".join(parts)

  return current


def _redact_jwts_linear(text: str, stats: SanitizeStats) -> str:
  """O(n) JWT scanner anchored on '.eyJ' with a monotonic backward floor."""
  pos = text.find(".eyJ")
  if pos == -1:
    return text
  parts: list[str] = []
  copied = 0
  floor = 0
  n = len(text)
  while pos != -1:
    p_end = pos + 4
    while p_end < n and text[p_end] in _B64URL_CHARS:
      p_end += 1
    if p_end - (pos + 1) < 11 or p_end >= n or text[p_end] != ".":
      floor = max(floor, p_end)
      pos = text.find(".eyJ", max(pos + 4, floor))
      continue
    sig_end = p_end + 1
    while sig_end < n and text[sig_end] in _B64URL_CHARS:
      sig_end += 1
    if sig_end - (p_end + 1) < 8:
      floor = max(floor, p_end + 1)
      pos = text.find(".eyJ", floor)
      continue
    run_start = pos
    while run_start > floor and text[run_start - 1] in _B64URL_CHARS:
      run_start -= 1
    hdr_start = -1
    max_start = pos - 11
    for k in range(run_start, max_start + 1):
      if text[k : k + 3] == "eyJ" and (k == 0 or text[k - 1] not in _WORD_CHARS):
        hdr_start = k
        break
    if hdr_start == -1:
      floor = max(floor, pos + 1)
      pos = text.find(".eyJ", p_end)
      continue
    parts.append(text[copied:hdr_start])
    parts.append("[REDACTED:jwt]")
    stats.redactions += 1
    copied = sig_end
    floor = sig_end
    pos = text.find(".eyJ", floor)
  if copied == 0:
    return text
  parts.append(text[copied:])
  return "".join(parts)


def _line_stop(text: str, pos: int) -> int:
  """Returns the index of the first CR or LF at or after pos, else len(text)."""
  m = _LINE_BREAK_RE.search(text, pos)
  return len(text) if m is None else m.start()


def _is_single_quote_opener(text: str, at: int) -> bool:
  """Returns True when a single quote at `at` opens a quoted string."""
  if at <= 0:
    return True
  prev = text[at - 1]
  if not prev.isalnum():
    return True
  # Python string prefixes (b', r', u', f', rb', br', rf', fr') at word start.
  if prev.lower() in "bruf" and (at == 1 or not text[at - 2].isalnum()):
    return True
  if (
      at >= 2
      and text[at - 2 : at].lower() in ("rb", "br", "rf", "fr")
      and (at == 2 or not text[at - 3].isalnum())
  ):
    return True
  # Short CLI flag immediately followed by a single-quoted value (e.g. -H'...').
  if at >= 2 and text[at - 2] == "-" and (at == 2 or text[at - 3] in " \t"):
    return True
  return False


def _advance_quote_state(
    text: str, pos: int, target: int, stack: list[str]
) -> int:
  """Advances enclosing-quote state monotonically from `pos` to `target`."""
  i = pos
  while i < target:
    m = _QUOTE_SCAN_RE.search(text, i, target)
    if m is None:
      return target
    i = m.start()
    ch = text[i]
    if ch == "\r" or ch == "\n":
      stack.clear()
      i += 1
      continue
    top = stack[-1] if stack else ""
    if not top:
      if ch == "\\":
        if i + 1 < target and text[i + 1] == '"':
          stack.append('\\"')
          i += 2
        elif i + 1 < target and text[i + 1] not in "\r\n":
          i += 2
        else:
          i += 1
      elif ch == '"' or ch == "`":
        stack.append(ch)
        i += 1
      else:
        if _is_single_quote_opener(text, i):
          stack.append("'")
        i += 1
    elif top == '"':
      if ch == "\\":
        if i + 1 < target and text[i + 1] == '"':
          stack.append('\\"')
          i += 2
        elif i + 1 < target and text[i + 1] not in "\r\n":
          i += 2
        else:
          i += 1
      elif ch == '"':
        stack.pop()
        i += 1
      else:
        i += 1
    elif top == '\\"':
      if ch == "\\":
        if text.startswith('\\\\\\"', i, target):
          i += 4
        elif text.startswith("\\\\", i, target):
          i += 2
        elif text.startswith('\\"', i, target):
          stack.pop()
          i += 2
        elif i + 1 < target and text[i + 1] not in "\r\n":
          i += 2
        else:
          i += 1
      elif ch == '"':
        if len(stack) >= 2 and stack[-2] == '"':
          stack.clear()
        i += 1
      else:
        i += 1
    elif top == "'":
      if ch == "'":
        skip = _shell_apostrophe_len(text, i, target)
        if skip:
          i += skip
        else:
          stack.pop()
          i += 1
      elif ch == "\\":
        skip = _shell_apostrophe_len(text, i + 1, target)
        if skip:
          i += 1 + skip
        elif i + 1 < target and text[i + 1] not in "\r\n":
          i += 2
        else:
          i += 1
      else:
        i += 1
    else:
      if ch == "\\":
        if i + 1 < target and text[i + 1] not in "\r\n":
          i += 2
        else:
          i += 1
      elif ch == "`":
        stack.pop()
        i += 1
      else:
        i += 1
  return i


def _is_closing_boundary(text: str, after: int, stop: int, closer: str) -> bool:
  """Returns True if `after` (immediately past `closer`) closes the string."""
  if after >= stop:
    return True
  if closer and text.startswith(closer, after, stop):
    return False
  return text[after] in _CLOSER_BOUNDARY_CHARS


def _escaped_break_stops(
    text: str, after_esc: int, stop: int, closer: str, outer_closer: str = ""
) -> bool:
  """Returns True if an escaped line break ending at `after_esc` ends a header.

  Callers advance `after_esc` past a single ``\\r\\n``, ``\\r``, or ``\\n``
  break before invoking this check. Leading SP/HTAB (or escaped ``\\t``) after
  a break is treated as HTTP obs-fold continuation so folded value tails cannot
  leak.
  """
  if after_esc >= stop:
    return True
  if text[after_esc] in " \t" or text.startswith("\\t", after_esc, stop):
    return False
  if closer and text.startswith(closer, after_esc, stop):
    if not (closer == "'" and _shell_apostrophe_len(text, after_esc, stop)):
      return True
  if outer_closer and text.startswith(outer_closer, after_esc, stop):
    return True
  return _ESCAPED_HEADER_NAME_RE.match(text, after_esc, stop) is not None


def _find_cached(
    text: str, ch: str, pos: int, stop: int, cache: dict[str, int] | None
) -> int:
  """Monotonic per-line cached ``text.find(ch, pos, stop)`` for O(n) scans."""
  if cache is None:
    return text.find(ch, pos, stop)
  cached = cache.get(ch, -2)
  if cached == -1 or cached >= pos:
    return cached
  found = text.find(ch, pos, stop)
  cache[ch] = found
  return found


def _header_value_stop(
    text: str,
    start: int,
    stop: int,
    closer: str,
    outer_closer: str = "",
    char_cache: dict[str, int] | None = None,
) -> int:
  """Returns the exclusive end of a header value starting at `start`.

  The value runs to `stop` (the end of its line), to an escaped line break
  followed by another header/closer/EOL, or, when the header sits inside
  a quoted string, to that string's closing delimiter followed by a boundary
  character. Backslash escapes such as \\" are skipped, and so are the shell
  idioms that put an apostrophe inside a single-quoted string ('"'"' and
  '\\''). When `char_cache` is shared across header matches on the same line,
  closer lookups are monotonic and strictly O(n) across the entire line.
  """
  if closer == '\\"':
    pos = start
    while pos < stop:
      outer_at = -1
      if outer_closer:
        outer_at = _find_cached(text, outer_closer, pos, stop, char_cache)
        if outer_at == -1:
          outer_closer = ""
      slash_at = text.find("\\", pos, outer_at if outer_closer else stop)
      if slash_at == -1:
        if not outer_closer:
          return stop
        if _is_closing_boundary(text, outer_at + 1, stop, outer_closer):
          return outer_at
        pos = outer_at + 1
        continue
      if text.startswith('\\\\\\"', slash_at, stop):
        pos = slash_at + 4
        continue
      if text.startswith("\\\\", slash_at, stop):
        pos = slash_at + 2
        continue
      if text.startswith('\\"', slash_at, stop):
        if _is_closing_boundary(text, slash_at + 2, stop, closer):
          return slash_at
        pos = slash_at + 2
        continue
      if text.startswith(("\\r", "\\n"), slash_at, stop):
        esc_len = 4 if text.startswith("\\r\\n", slash_at, stop) else 2
        if _escaped_break_stops(
            text, slash_at + esc_len, stop, closer, outer_closer
        ):
          return slash_at
        pos = slash_at + esc_len
        continue
      pos = slash_at + 2
    return stop

  pos = start
  while pos < stop:
    quote_at = -1
    if closer:
      quote_at = _find_cached(text, closer, pos, stop, char_cache)
      if quote_at == -1:
        closer = ""
    slash_at = text.find("\\", pos, quote_at if closer else stop)
    if slash_at == -1:
      if not closer:
        return stop
      skip = _shell_apostrophe_len(text, quote_at, stop) if closer == "'" else 0
      if skip:
        pos = quote_at + skip
        continue
      if _is_closing_boundary(text, quote_at + 1, stop, closer):
        return quote_at
      pos = quote_at + 1
      continue
    if text.startswith(("\\r", "\\n"), slash_at, stop):
      esc_len = 4 if text.startswith("\\r\\n", slash_at, stop) else 2
      if _escaped_break_stops(text, slash_at + esc_len, stop, closer):
        return slash_at
      pos = slash_at + esc_len
      continue
    # Inside single quotes a shell backslash is literal, so an apostrophe
    # idiom may follow it directly; otherwise treat it as an escape, which
    # keeps the value going rather than ending it early.
    skip = _shell_apostrophe_len(text, slash_at + 1, stop) if closer == "'" else 0
    pos = slash_at + 1 + skip if skip else slash_at + 2
  return stop


def _shell_apostrophe_len(text: str, at: int, stop: int) -> int:
  """Length of a shell apostrophe idiom ('"'"' or '\\'') at `at`, else 0."""
  if text.startswith("'\"'\"'", at, stop):
    return 5
  if text.startswith("'\\''", at, stop):
    return 4
  return 0


def _split_set_cookie_list(value: str) -> list[str]:
  """Splits comma-folded Set-Cookie headers in O(n), preserving quotes & Expires dates."""
  if "," not in value:
    return [value]
  parts: list[str] = []
  n = len(value)
  cookie_start = 0
  seg_start = 0
  seen_semicolon = False
  in_dquote = False
  i = 0
  while i < n:
    ch = value[i]
    if in_dquote:
      if ch == "\\" and i + 1 < n:
        i += 2
        continue
      if ch == '"':
        in_dquote = False
      i += 1
      continue
    if ch == '"':
      in_dquote = True
      i += 1
      continue
    if ch == ";":
      seen_semicolon = True
      seg_start = i + 1
      while seg_start < n and value[seg_start] in " \t":
        seg_start += 1
      i += 1
      continue
    if ch == ",":
      # Keep the weekday comma inside an Expires= HTTP-date attribute
      # (e.g. "Expires=Wed, 21 Oct 2026 07:28:00 GMT").
      if seen_semicolon and (i - seg_start) <= 32:
        attr_name, eq, attr_prefix = value[seg_start:i].partition("=")
        if (
            eq
            and attr_name.strip(" \t").lower() == "expires"
            and _EXPIRES_DAY_RE.fullmatch(attr_prefix.strip(" \t"))
        ):
          i += 1
          continue
      parts.append(value[cookie_start:i])
      cookie_start = i + 1
      seg_start = cookie_start
      while seg_start < n and value[seg_start] in " \t":
        seg_start += 1
      seen_semicolon = False
      i += 1
      continue
    i += 1
  parts.append(value[cookie_start:])
  return parts


def _redact_single_cookie_entry(
    value: str, set_cookie: bool, stats: SanitizeStats
) -> str:
  """Redacts one Cookie list or one Set-Cookie entry (semicolon-separated)."""
  out: list[str] = []
  for idx, segment in enumerate(value.split(";")):
    body = segment.lstrip(" \t")
    lead = segment[: len(segment) - len(body)]
    body = body.rstrip(" \t")
    if not body or _REDACTED_VALUE_RE.fullmatch(body):
      out.append(segment)
      continue
    name, eq, val = body.partition("=")
    is_attribute = set_cookie and idx > 0
    if not eq:
      if is_attribute and name.lower() in _SET_COOKIE_FLAG_ATTRS:
        out.append(segment)
        continue
      out.append(lead + REDACTED)
      stats.redactions += 1
      continue
    name_clean = name.strip(" \t")
    val_clean = val.strip(" \t")
    if not name_clean or not _COOKIE_NAME_RE.fullmatch(name_clean):
      out.append(lead + REDACTED)
      stats.redactions += 1
      continue
    if not val_clean or all(ch == "=" for ch in val_clean):
      out.append(lead + REDACTED)
      stats.redactions += 1
      continue
    if _REDACTED_VALUE_RE.fullmatch(val_clean):
      out.append(segment)
      continue
    if is_attribute:
      shape = _SET_COOKIE_ATTR_SHAPES.get(name_clean.lower())
      if shape is not None and shape.fullmatch(val_clean):
        out.append(segment)
        continue
    out.append(f"{lead}{name}={REDACTED}")
    stats.redactions += 1
  return ";".join(out)


def _redact_cookie_list(value: str, set_cookie: bool, stats: SanitizeStats) -> str:
  """Redacts every cookie value in a Cookie / Set-Cookie header value.

  Cookie names stay readable only when the left-hand side is a valid RFC 6265
  cookie-name token and the right-hand side is non-empty and not solely '='
  padding. In Set-Cookie, comma-folded cookies are split outside quotes and
  Expires HTTP-date commas, and segments after each cookie's first pair stay
  readable only when they are known attributes with ordinary values.
  """
  if set_cookie and "," in value:
    entries = _split_set_cookie_list(value)
    return ",".join(
        _redact_single_cookie_entry(entry, True, stats) for entry in entries
    )
  return _redact_single_cookie_entry(value, set_cookie, stats)


def _redact_sensitive_headers(text: str, stats: SanitizeStats) -> str:
  """Redacts sensitive HTTP header values with a monotonic O(n) cursor.

  Cookie and Set-Cookie values are redacted pair by pair. Any other sensitive
  header value is replaced as a whole unless it already is nothing but a
  redaction marker (optionally behind Bearer/Basic), so a partial redaction
  from an earlier pass (an AWS key id inside a SigV4 header, say) never
  shields the rest of the value.
  """
  parts: list[str] = []
  copied = 0
  pos = 0
  quote_pos = 0
  quote_stack: list[str] = []
  line_stop = -1
  char_cache: dict[str, int] = {}
  while True:
    m = _SENSITIVE_HEADER_RE.search(text, pos)
    if m is None:
      break
    quote_pos = _advance_quote_state(text, quote_pos, m.start(), quote_stack)
    start = m.end()
    if start > line_stop:
      line_stop = _line_stop(text, start)
      char_cache.clear()
    closer = quote_stack[-1] if quote_stack else ""
    outer_closer = (
        quote_stack[-2]
        if len(quote_stack) >= 2 and closer == '\\"'
        else ""
    )
    end = _header_value_stop(
        text, start, line_stop, closer, outer_closer, char_cache
    )
    pos = end
    quote_pos = end
    core_end = start + len(text[start:end].rstrip(" \t"))
    same_quote_open = bool(
        closer and start < core_end and text.startswith(closer, start, core_end)
    )
    if (
        not same_quote_open
        and core_end - start >= 2
        and text[start] in "\"'"
        and text[core_end - 1] == text[start]
    ):
      start += 1
      core_end -= 1
    value = text[start:core_end]
    header = m.group(1).lower()
    if header in ("cookie", "set-cookie") and not same_quote_open:
      new_value = _redact_cookie_list(value, header == "set-cookie", stats)
    elif value.strip(" \t") and not _REDACTED_VALUE_RE.fullmatch(
        value.strip(" \t")
    ):
      new_value = REDACTED
      stats.redactions += 1
    else:
      continue
    if new_value != value:
      parts.append(text[copied:start])
      parts.append(new_value)
      copied = core_end
  if not parts:
    return text
  parts.append(text[copied:])
  return "".join(parts)


def _build_collapsed_and_spaced(text: str) -> tuple[str, str, list[int]]:
  """Builds collapsed (ANSI/control stripped) and spaced (replaced with ' ') views.

  Returns ``(collapsed, spaced, spaced_to_collapsed)`` in a single O(n) pass,
  where ``spaced_to_collapsed[j]`` maps offset ``j`` in ``spaced``
  (``0 <= j <= len(spaced)``) to its exact character offset in ``collapsed``.
  """
  collapsed_parts: list[str] = []
  spaced_parts: list[str] = []
  s2c: list[int] = []
  c_pos = 0
  pos = 0
  for m in _ANSI_OR_INLINE_CTRL_RE.finditer(text):
    seg = text[pos : m.start()]
    if seg:
      collapsed_parts.append(seg)
      spaced_parts.append(seg)
      s2c.extend(range(c_pos, c_pos + len(seg)))
      c_pos += len(seg)
    spaced_parts.append(" ")
    s2c.append(c_pos)
    pos = m.end()
  tail = text[pos:]
  if tail:
    collapsed_parts.append(tail)
    spaced_parts.append(tail)
    s2c.extend(range(c_pos, c_pos + len(tail)))
    c_pos += len(tail)
  s2c.append(c_pos)
  return "".join(collapsed_parts), "".join(spaced_parts), s2c


def _collect_private_key_spans(
    text: str,
) -> tuple[list[tuple[int, int, str, int, int]], bool, int]:
  """Collects O(n) private-key redaction spans without mutating ``text``."""
  spans: list[tuple[int, int, str, int, int]] = []
  truncated = False
  dropped = 0
  if "-----BEGIN " in text:
    pos = 0
    while True:
      m = _PEM_BEGIN_RE.search(text, pos)
      if m is None:
        break
      end_m = _PEM_END_RE.search(text, m.end())
      if end_m is not None:
        spans.append((m.start(), end_m.end(), "[REDACTED:private-key]", 1, 0))
        pos = end_m.end()
      else:
        spans.append((m.start(), len(text), "[REDACTED:private-key]", 1, 0))
        truncated = True
        dropped += len(text) - m.end()
        break
    if _PGP_BEGIN in text:
      pos = 0
      while True:
        idx = text.find(_PGP_BEGIN, pos)
        if idx == -1:
          break
        after_hdr = idx + len(_PGP_BEGIN)
        end_idx = text.find(_PGP_END, after_hdr)
        if end_idx != -1:
          end_pos = end_idx + len(_PGP_END)
          spans.append((idx, end_pos, "[REDACTED:private-key]", 1, 0))
          pos = end_pos
        else:
          spans.append((idx, len(text), "[REDACTED:private-key]", 1, 0))
          truncated = True
          dropped += len(text) - after_hdr
          break
  if "PuTTY-User-Key-File-" in text:
    pos = 0
    while True:
      hm = _PUTTY_HDR_RE.search(text, pos)
      if hm is None:
        break
      hdr_end = hm.end()
      window = text[hdr_end : hdr_end + 8256]
      next_hdr = _PUTTY_NEXT_HDR_RE.search(window)
      if next_hdr is not None:
        window = window[: next_hdr.start() + 1]
      pm = _PUTTY_PRIV_LINES_RE.search(window)
      if pm is not None and pm.start() <= 8192:
        line_count = int(pm.group(1))
        if line_count <= 0:
          pos = hdr_end
          continue
        cursor = hdr_end + pm.end()
        remaining = line_count
        while remaining > 0 and cursor < len(text):
          nl = text.find("\n", cursor)
          if nl == -1:
            cursor = len(text)
            remaining -= 1
            break
          cursor = nl + 1
          remaining -= 1
        if remaining > 0:
          spans.append((hm.start(), len(text), "[REDACTED:private-key]", 1, 0))
          truncated = True
          dropped += len(text) - hdr_end
          break
        mac_m = _PUTTY_MAC_RE.match(text[cursor : cursor + 256])
        if mac_m is not None:
          cursor += mac_m.end()
        spans.append((hm.start(), cursor, "[REDACTED:private-key]", 1, 0))
        pos = cursor
      elif _PUTTY_TRUNC_SUBHDR_RE.match(text[hdr_end : hdr_end + 256]):
        spans.append((hm.start(), len(text), "[REDACTED:private-key]", 1, 0))
        truncated = True
        dropped += len(text) - hdr_end
        break
      else:
        pos = hdr_end
  return spans, truncated, dropped


def _collect_jwt_spans(text: str) -> list[tuple[int, int, str, int, int]]:
  """Collects O(n) JWT redaction spans anchored on '.eyJ'."""
  pos = text.find(".eyJ")
  if pos == -1:
    return []
  spans: list[tuple[int, int, str, int, int]] = []
  floor = 0
  n = len(text)
  while pos != -1:
    p_end = pos + 4
    while p_end < n and text[p_end] in _B64URL_CHARS:
      p_end += 1
    if p_end - (pos + 1) < 11 or p_end >= n or text[p_end] != ".":
      floor = max(floor, p_end)
      pos = text.find(".eyJ", max(pos + 4, floor))
      continue
    sig_end = p_end + 1
    while sig_end < n and text[sig_end] in _B64URL_CHARS:
      sig_end += 1
    if sig_end - (p_end + 1) < 8:
      floor = max(floor, p_end + 1)
      pos = text.find(".eyJ", floor)
      continue
    run_start = pos
    while run_start > floor and text[run_start - 1] in _B64URL_CHARS:
      run_start -= 1
    hdr_start = -1
    max_start = pos - 11
    for k in range(run_start, max_start + 1):
      if text[k : k + 3] == "eyJ" and (k == 0 or text[k - 1] not in _WORD_CHARS):
        hdr_start = k
        break
    if hdr_start == -1:
      floor = max(floor, pos + 1)
      pos = text.find(".eyJ", p_end)
      continue
    spans.append((hdr_start, sig_end, "[REDACTED:jwt]", 1, 0))
    floor = sig_end
    pos = text.find(".eyJ", floor)
  return spans


def _collect_sensitive_header_spans(
    text: str,
) -> list[tuple[int, int, str, int, int]]:
  """Collects O(n) sensitive HTTP header value spans on ``text``."""
  spans: list[tuple[int, int, str, int, int]] = []
  pos = 0
  quote_pos = 0
  quote_stack: list[str] = []
  line_stop = -1
  char_cache: dict[str, int] = {}
  while True:
    m = _SENSITIVE_HEADER_RE.search(text, pos)
    if m is None:
      break
    quote_pos = _advance_quote_state(text, quote_pos, m.start(), quote_stack)
    start = m.end()
    if start > line_stop:
      line_stop = _line_stop(text, start)
      char_cache.clear()
    closer = quote_stack[-1] if quote_stack else ""
    outer_closer = (
        quote_stack[-2]
        if len(quote_stack) >= 2 and closer == '\\"'
        else ""
    )
    end = _header_value_stop(
        text, start, line_stop, closer, outer_closer, char_cache
    )
    pos = end
    quote_pos = end
    core_end = start + len(text[start:end].rstrip(" \t"))
    same_quote_open = bool(
        closer and start < core_end and text.startswith(closer, start, core_end)
    )
    if (
        not same_quote_open
        and core_end - start >= 2
        and text[start] in "\"'"
        and text[core_end - 1] == text[start]
    ):
      start += 1
      core_end -= 1
    value = text[start:core_end]
    header = m.group(1).lower()
    if header in ("cookie", "set-cookie") and not same_quote_open:
      local_stats = SanitizeStats()
      new_value = _redact_cookie_list(value, header == "set-cookie", local_stats)
      if new_value != value:
        spans.append((start, core_end, new_value, max(1, local_stats.redactions), 2))
    elif value.strip(" \t") and not _REDACTED_VALUE_RE.fullmatch(
        value.strip(" \t")
    ):
      # Keep "Bearer " / "Basic " scheme prefixes intact when the entire header
      # value is a single Bearer/Basic token (already covered by _BEARER_BASIC_RE).
      if (
          header in ("authorization", "proxy-authorization")
          and _BEARER_BASIC_RE.fullmatch(value.strip(" \t"))
      ):
        continue
      spans.append((start, core_end, REDACTED, 1, 2))
  return spans


def _collect_redaction_spans(
    text: str, *, priority_offset: int = 0
) -> tuple[list[tuple[int, int, str, int, int]], bool, int]:
  """Collects all O(n) redaction spans on ``text`` for dual-view merging."""
  spans, truncated, dropped = _collect_private_key_spans(text)

  for pattern, replacement in _TOKEN_PATTERNS:
    for m in pattern.finditer(text):
      spans.append((m.start(), m.end(), replacement, 1, 0))

  for m in _SK_GENERIC_RE.finditer(text):
    if any(ch.isdigit() for ch in m.group(0)):
      spans.append((m.start(), m.end(), "[REDACTED:api-key]", 1, 0))

  spans.extend(_collect_jwt_spans(text))

  for m in _BEARER_BASIC_RE.finditer(text):
    val_start = m.start() + len(m.group(1)) + len(m.group(2))
    spans.append((val_start, m.end(), REDACTED, 1, 1))

  for m in _URL_USERINFO_RE.finditer(text):
    val_start = m.start() + len(m.group(1))
    spans.append((val_start, m.end() - 1, REDACTED, 1, 1))

  for m in _TEMP_TAIL_RE.finditer(text):
    spans.append((m.start(), m.end(), REDACTED, 1, 1))

  for m in _CLI_FLAG_RE.finditer(text):
    flag_token = m.group(1)
    sep = m.group(2)
    full = m.group(0)
    val = full[len(flag_token) + len(sep) :]
    if not is_sensitive_key(flag_token[2:]):
      continue
    if val.startswith(REDACTED) or val in ('""', "''"):
      continue
    if sep != "=" and val.startswith("--"):
      continue
    val_start = m.start() + len(flag_token) + len(sep)
    spans.append((val_start, m.end(), REDACTED, 1, 1))

  spans.extend(_collect_sensitive_header_spans(text))

  for m in _ENV_ASSIGN_RE.finditer(text):
    key, sep = m.group(1), m.group(2)
    full = m.group(0)
    val = full[len(key) + len(sep) :]
    if not is_sensitive_key(key):
      continue
    if val in ('""', "''") or val.startswith("[REDACTED"):
      continue
    val_start = m.start() + len(key) + len(sep)
    spans.append((val_start, m.end(), REDACTED, 1, 1))

  if priority_offset:
    spans = [
        (s, e, r, c, p + priority_offset) for s, e, r, c, p in spans
    ]
  return spans, truncated, dropped


def _redact_text_core(text: str, st: SanitizeStats) -> str:
  """Single-pass linear-time redaction on text free of ANSI/inline controls."""
  current = _redact_private_keys(text, st)

  for pattern, replacement in _TOKEN_PATTERNS:
    current, count = pattern.subn(replacement, current)
    st.redactions += count

  def _replace_sk(match: re.Match[str]) -> str:
    tok = match.group(0)
    if any(ch.isdigit() for ch in tok):
      st.redactions += 1
      return "[REDACTED:api-key]"
    return tok

  current = _SK_GENERIC_RE.sub(_replace_sk, current)
  current = _redact_jwts_linear(current, st)

  def _replace_bearer(match: re.Match[str]) -> str:
    st.redactions += 1
    return f"{match.group(1)}{match.group(2)}{REDACTED}"

  current = _BEARER_BASIC_RE.sub(_replace_bearer, current)

  def _replace_userinfo(match: re.Match[str]) -> str:
    st.redactions += 1
    return f"{match.group(1)}{REDACTED}@"

  current = _URL_USERINFO_RE.sub(_replace_userinfo, current)

  current, temp_count = _TEMP_TAIL_RE.subn(REDACTED, current)
  st.redactions += temp_count

  def _replace_cli_flag(match: re.Match[str]) -> str:
    flag_token = match.group(1)
    sep = match.group(2)
    full = match.group(0)
    val = full[len(flag_token) + len(sep) :]
    flag_name = flag_token[2:]
    if not is_sensitive_key(flag_name):
      return full
    if val.startswith(REDACTED) or val in ('""', "''"):
      return full
    if sep != "=" and val.startswith("--"):
      return full
    st.redactions += 1
    return f"{flag_token}{sep}{REDACTED}"

  current = _CLI_FLAG_RE.sub(_replace_cli_flag, current)
  current = _redact_sensitive_headers(current, st)

  def _replace_env_assign(match: re.Match[str]) -> str:
    key, sep = match.group(1), match.group(2)
    full = match.group(0)
    val = full[len(key) + len(sep) :]
    if not is_sensitive_key(key):
      return full
    if val in ('""', "''") or val.startswith("[REDACTED"):
      return full
    st.redactions += 1
    return f"{key}{sep}{REDACTED}"

  current = _ENV_ASSIGN_RE.sub(_replace_env_assign, current)
  return current


def redact_text(text: str, stats: SanitizeStats | None = None) -> str:
  """Single-pass linear-time redaction of known credentials in free text."""
  if not text:
    return text
  st = stats if stats is not None else SanitizeStats()

  # Fast path: zero overhead when no ANSI escape or inline control char exists.
  if "\x1b" not in text and _INLINE_CONTROL_CHARS_RE.search(text) is None:
    return _redact_text_core(text, st)

  # Dual-view O(n) path: collect spans on both the collapsed view (catches
  # mid-token ANSI/NUL splits) and the spaced view (preserves word/header
  # boundaries when ANSI/NUL separates intact secrets from adjacent words),
  # project spaced spans into collapsed coordinates, and merge in O(n).
  collapsed, spaced, s2c = _build_collapsed_and_spaced(text)
  c_spans, c_trunc, c_drop = _collect_redaction_spans(collapsed, priority_offset=0)
  s_spans, s_trunc, s_drop = _collect_redaction_spans(spaced, priority_offset=10)
  if c_trunc or s_trunc:
    st.truncated = True
    st.dropped_chars += max(c_drop, s_drop)

  all_spans: list[tuple[int, int, str, int, int]] = [
      span for span in c_spans if span[0] < span[1]
  ]
  for s_start, s_end, repl, red_count, prio in s_spans:
    p_start = s2c[s_start]
    p_end = s2c[s_end]
    if p_start < p_end:
      all_spans.append((p_start, p_end, repl, red_count, prio))

  if not all_spans:
    return collapsed

  all_spans.sort(key=lambda sp: (sp[0], -(sp[1] - sp[0]), sp[4]))
  merged: list[list[Any]] = []
  for s_start, s_end, repl, red_count, _prio in all_spans:
    if not merged:
      merged.append([s_start, s_end, repl, red_count])
      continue
    prev = merged[-1]
    if s_start >= prev[1]:
      merged.append([s_start, s_end, repl, red_count])
    elif s_end <= prev[1]:
      continue
    else:
      prev[1] = s_end
      prev[2] = REDACTED
      prev[3] = max(prev[3], red_count)

  out_parts: list[str] = []
  copied = 0
  for m_start, m_end, repl, red_count in merged:
    out_parts.append(collapsed[copied:m_start])
    out_parts.append(repl)
    st.redactions += red_count
    copied = m_end
  out_parts.append(collapsed[copied:])
  return "".join(out_parts)


def sanitize_string(
    text: str,
    max_chars: int = 32_768,
    stats: SanitizeStats | None = None,
) -> str:
  """Redacts credentials BEFORE truncating so secrets straddling caps never leak."""
  st = stats if stats is not None else SanitizeStats()
  if not text:
    return text
  scan_limit = max_chars + _REDACT_MARGIN if max_chars > 0 else len(text)
  pre_cut = False
  window = text
  if max_chars > 0 and len(text) > scan_limit:
    window = text[:scan_limit]
    pre_cut = True
  redacted = redact_text(window, st)
  if max_chars > 0 and (len(redacted) > max_chars or pre_cut):
    if pre_cut:
      # Drop a safety tail margin so a secret straddling scan_limit never leaks
      # even when earlier redactions shrink redacted below max_chars.
      safe_end = max(0, len(redacted) - _PRE_CUT_TAIL_GUARD)
      cut = min(safe_end, max_chars)
    else:
      cut = min(len(redacted), max_chars)
    # Avoid cutting inside a [REDACTED...] marker.
    open_bracket = redacted.rfind("[REDACTED", 0, cut)
    if open_bracket != -1:
      close_bracket = redacted.find("]", open_bracket)
      if close_bracket == -1 or close_bracket >= cut:
        cut = open_bracket
    st.truncated = True
    st.dropped_chars += max(0, len(text) - cut)
    return redacted[:cut] + _TRUNC_SUFFIX
  return redacted


def redact_diagnostic(text: str, max_chars: int = 1000) -> str:
  """Strips ANSI/control chars first, then redacts secrets for diagnostics."""
  if not text:
    return ""
  raw = str(text)
  scan_limit = max_chars + _REDACT_MARGIN if max_chars > 0 else len(raw)
  pre_cut = False
  window = raw
  if max_chars > 0 and len(raw) > scan_limit:
    window = raw[:scan_limit]
    pre_cut = True
  # Flatten line breaks/tabs to spaces BEFORE redact_text so newline-wrapped
  # credentials (e.g. "Bearer\n<token>", "--api-key\n<val>") are caught while
  # keeping ANSI/inline control characters intact for redact_text's dual-view
  # O(n) redactor, then strip any residual control characters.
  cleaned = window.replace("\r", " ").replace("\n", " ").replace("\t", " ")
  cleaned = redact_text(cleaned)
  cleaned = _CONTROL_CHARS_RE.sub("", cleaned)
  cleaned = " ".join(cleaned.split())
  if max_chars > 0 and (len(cleaned) > max_chars or pre_cut):
    if pre_cut:
      safe_end = max(0, len(cleaned) - _PRE_CUT_TAIL_GUARD)
      cut = min(safe_end, max(0, max_chars - 3))
    else:
      cut = max(0, max_chars - 3)
    open_bracket = cleaned.rfind("[REDACTED", 0, cut)
    if open_bracket != -1:
      close_bracket = cleaned.find("]", open_bracket)
      if close_bracket == -1 or close_bracket >= cut:
        cut = open_bracket
    return cleaned[:cut] + "..."
  return cleaned


def sanitize_value(
    value: Any,
    *,
    max_chars: int = 32_768,
    max_depth: int = 16,
    max_keys: int = 256,
    max_items: int = 256,
    stats: SanitizeStats | None = None,
    _depth: int = 0,
) -> Any:
  """Recursively scrubs sensitive keys, redacts free text, and enforces bounds."""
  st = stats if stats is not None else SanitizeStats()
  if value is None or isinstance(value, (bool, int, float)):
    return value
  if isinstance(value, str):
    return sanitize_string(value, max_chars=max_chars, stats=st)
  if _depth >= max_depth:
    st.truncated = True
    return _TRUNC_SUFFIX
  if isinstance(value, Mapping):
    out: dict[str, Any] = {}
    for idx, (k, v) in enumerate(value.items()):
      if idx >= max_keys:
        st.truncated = True
        break
      ks = str(k)
      if is_sensitive_key(ks):
        out[ks] = REDACTED
        st.redactions += 1
        continue
      out[ks] = sanitize_value(
          v,
          max_chars=max_chars,
          max_depth=max_depth,
          max_keys=max_keys,
          max_items=max_items,
          stats=st,
          _depth=_depth + 1,
      )
    return out
  if isinstance(value, (list, tuple, set)):
    out_list: list[Any] = []
    for idx, item in enumerate(value):
      if idx >= max_items:
        st.truncated = True
        break
      out_list.append(
          sanitize_value(
              item,
              max_chars=max_chars,
              max_depth=max_depth,
              max_keys=max_keys,
              max_items=max_items,
              stats=st,
              _depth=_depth + 1,
          )
      )
    return out_list
  return sanitize_string(str(value), max_chars=max_chars, stats=st)


def strip_absolute_paths(text: str) -> str:
  """Replaces absolute filesystem paths with [PATH] for metadata_only mode."""
  if not text:
    return text
  return _ABS_PATH_RE.sub("[PATH]", text)


def _filter_metadata_only_obj(value: Any, _depth: int = 0) -> Any:
  if _depth > 12 or value is None or isinstance(value, (bool, int, float)):
    return value
  if isinstance(value, str):
    return strip_absolute_paths(value)
  if isinstance(value, list):
    return [_filter_metadata_only_obj(item, _depth + 1) for item in value]
  if isinstance(value, Mapping):
    out: dict[str, Any] = {}
    for k, v in value.items():
      ks = str(k)
      kl = ks.lower()
      if kl == "tool_calls" and isinstance(v, list):
        out[ks] = [
            {"name": str(tc.get("name", ""))}
            for tc in v
            if isinstance(tc, Mapping) and tc.get("name")
        ]
        continue
      if kl in _METADATA_ONLY_DROP_KEYS:
        if isinstance(v, str) and v:
          byte_key = f"{kl}_bytes"
          if byte_key not in out and byte_key not in value:
            out[byte_key] = len(v.encode("utf-8", errors="replace"))
        elif isinstance(v, (dict, list)) and v:
          byte_key = f"{kl}_bytes"
          if byte_key not in out and byte_key not in value:
            out[byte_key] = len(
                json.dumps(v, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            )
        continue
      out[ks] = _filter_metadata_only_obj(v, _depth + 1)
    return out
  return value


def _extract_diag_int(
    attrs: Mapping[str, Any], content: Any, key: str
) -> int | None:
  for source in (attrs, content):
    if isinstance(source, Mapping):
      val = source.get(key)
      if isinstance(val, int) and not isinstance(val, bool):
        return val
  return None


def apply_privacy_mode(
    content: Any,
    attributes: Mapping[str, Any] | None,
    error_message: str | None,
    privacy_mode: str,
) -> tuple[Any, dict[str, Any], str | None]:
  """Filters content, attributes, and error_message for metadata_only mode."""
  attrs_copy = dict(attributes) if isinstance(attributes, Mapping) else {}
  if privacy_mode != "metadata_only":
    return content, attrs_copy, error_message
  filtered_content = (
      _filter_metadata_only_obj(content) if content is not None else None
  )
  filtered_attrs = _filter_metadata_only_obj(attrs_copy)
  if not isinstance(filtered_attrs, dict):
    filtered_attrs = {}
  filtered_err: str | None = None
  if error_message:
    raw_bytes = len(str(error_message).encode("utf-8", errors="replace"))
    codes: list[str] = []
    err_code = _extract_diag_int(attrs_copy, content, "error_code")
    exit_code = _extract_diag_int(attrs_copy, content, "exit_code")
    if err_code is not None and err_code != 0:
      codes.append(f"error_code={err_code}")
    if exit_code is not None and exit_code != 0:
      codes.append(f"exit_code={exit_code}")
    if codes:
      filtered_err = f"{' '.join(codes)} [REDACTED: {raw_bytes} bytes]"
    else:
      filtered_err = f"[REDACTED: {raw_bytes} bytes]"
  return filtered_content, filtered_attrs, filtered_err


def _shrink_json_column(text: str | None, keep: int) -> str | None:
  if not isinstance(text, str) or len(text) <= keep:
    return text
  return json.dumps(
      {
          "truncated": True,
          "original_chars": len(text),
          "preview": text[:keep],
      },
      ensure_ascii=False,
      separators=(",", ":"),
  )


def fit_row_bytes(row: dict[str, Any], max_row_bytes: int) -> dict[str, Any]:
  """Guarantees UTF-8 JSON row size <= max_row_bytes and sets is_truncated."""
  if max_row_bytes <= 0:
    return dict(row)

  def _encoded_len(obj: Mapping[str, Any]) -> int:
    return len(
        json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    )

  if _encoded_len(row) <= max_row_bytes:
    return dict(row)

  keep = max(
      (
          len(row.get(col) or "")
          for col in ("content", "attributes", "error_message")
          if isinstance(row.get(col), str)
      ),
      default=0,
  )
  fitted = dict(row)
  for _ in range(40):
    if keep <= 0:
      break
    keep //= 2
    candidate = dict(row)
    candidate["content"] = _shrink_json_column(candidate.get("content"), keep)
    candidate["attributes"] = _shrink_json_column(
        candidate.get("attributes"), keep
    )
    err = candidate.get("error_message")
    if isinstance(err, str) and len(err) > keep:
      candidate["error_message"] = err[:keep]
    candidate["is_truncated"] = True
    if _encoded_len(candidate) <= max_row_bytes:
      return candidate
    fitted = candidate

  # Final fallback if max_row_bytes is very small.
  fitted = dict(row)
  fitted["content"] = None
  fitted["error_message"] = None
  fitted["is_truncated"] = True
  if _encoded_len(fitted) <= max_row_bytes:
    return fitted
  fitted["attributes"] = "{}"
  if _encoded_len(fitted) <= max_row_bytes:
    return fitted
  fitted["attributes"] = None
  return fitted
