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

from bisect import bisect_left, bisect_right
from collections.abc import Sequence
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
# Each entry is (pattern_with_b, pattern_no_b, prefix_re, replacement, needs_end_b).
_TOKEN_PATTERN_SPECS: tuple[
    tuple[re.Pattern[str], re.Pattern[str], re.Pattern[str], str, bool], ...
] = (
    (
        re.compile(r"\bAGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58,}\b", re.IGNORECASE),
        re.compile(r"AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58,}", re.IGNORECASE),
        re.compile(r"AGE-SECRET-KEY-1", re.IGNORECASE),
        "[REDACTED:private-key]",
        True,
    ),
    (
        re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}"),
        re.compile(r"sk-ant-[A-Za-z0-9_-]{16,}"),
        re.compile(r"sk-ant-"),
        "[REDACTED:api-key]",
        False,
    ),
    (
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
        re.compile(r"(?:AKIA|ASIA)"),
        "[REDACTED:aws-access-key-id]",
        True,
    ),
    (
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}"),
        re.compile(r"AIza[0-9A-Za-z_-]{35}"),
        re.compile(r"AIza"),
        "[REDACTED:google-api-key]",
        False,
    ),
    (
        re.compile(r"\bGOCSPX-[A-Za-z0-9_-]{20,}"),
        re.compile(r"GOCSPX-[A-Za-z0-9_-]{20,}"),
        re.compile(r"GOCSPX-"),
        "[REDACTED:google-client-secret]",
        False,
    ),
    (
        re.compile(r"\bya29\.[0-9A-Za-z._-]{20,}"),
        re.compile(r"ya29\.[0-9A-Za-z._-]{20,}"),
        re.compile(r"ya29\."),
        "[REDACTED:google-oauth-token]",
        False,
    ),
    (
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})"),
        re.compile(r"(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})"),
        re.compile(r"(?:gh[pousr]_|github_pat_)"),
        "[REDACTED:github-token]",
        False,
    ),
    (
        re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}"),
        re.compile(r"glpat-[A-Za-z0-9_-]{20,}"),
        re.compile(r"glpat-"),
        "[REDACTED:gitlab-token]",
        False,
    ),
    (
        re.compile(r"\bnpm_[A-Za-z0-9]{36,}"),
        re.compile(r"npm_[A-Za-z0-9]{36,}"),
        re.compile(r"npm_"),
        "[REDACTED:npm-token]",
        False,
    ),
    (
        re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}"),
        re.compile(r"xox[abposr]-[A-Za-z0-9-]{10,}"),
        re.compile(r"xox[abposr]-"),
        "[REDACTED:slack-token]",
        False,
    ),
    (
        re.compile(r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}"),
        re.compile(r"[rs]k_(?:live|test)_[A-Za-z0-9]{16,}"),
        re.compile(r"[rs]k_(?:live|test)_"),
        "[REDACTED:stripe-key]",
        False,
    ),
)

# Generic sk-... API keys validated in callback to avoid false positives on prose.
_SK_GENERIC_RE = re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}")
_SK_GENERIC_UNBOUNDED_RE = re.compile(r"sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}")
_SK_GENERIC_PREFIX_RE = re.compile(r"sk-(?:proj-|svcacct-)?")

# Bearer / Basic auth headers (zero backreferences -> strictly O(n)).
# Also matches a glued `[REDACTED...]<tail>` (quoted or unquoted, never a lone
# trailing sentence '.') so Pass 2 in redact_diagnostic masks secret tails left
# behind after NUL clamping while remaining strictly idempotent.
_BEARER_REDACTED_TAIL = (
    r"(?:\[REDACTED(?::[a-z0-9-]+)?\])+"
    r"(?:[A-Za-z0-9_~+/=-]|\.[A-Za-z0-9._~+/=-])[A-Za-z0-9._~+/=-]*"
)
_BEARER_BASIC_VAL_BODY = (
    rf"\"(?:[A-Za-z0-9._~+/=-]{{6,}}|{_BEARER_REDACTED_TAIL})\""
    rf"|'(?:[A-Za-z0-9._~+/=-]{{6,}}|{_BEARER_REDACTED_TAIL})'"
    rf"|{_BEARER_REDACTED_TAIL}"
    r"|[A-Za-z0-9._~+/=-]{6,}"
)
_BEARER_VAL_CHARS: frozenset[str] = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~+/=-"
)
_HORIZ_WS_RE_CLASS = r"[^\S\r\n\x0b\x0c\x1c-\x1f\x85\u2028\u2029]"
_GLUED_ASSIGN_START_RE = re.compile(
    rf"[A-Za-z_][A-Za-z0-9_.-]{{0,63}}{_HORIZ_WS_RE_CLASS}*[:=]"
)
_EXACT_REDACTED_VALUE_RE = re.compile(
    rf"(?:(?i:Bearer|Basic){_HORIZ_WS_RE_CLASS}+)?"
    r"(?:\[REDACTED(?::[a-z0-9-]+)?\])+"
)
_VERT_WS_CHARS: frozenset[str] = frozenset(
    "\r\n\x0b\x0c\x1c\x1d\x1e\x1f\x85\u2028\u2029"
)


def _is_horiz_ws(ch: str) -> bool:
  """Returns True for ASCII/Unicode horizontal whitespace (never line breaks)."""
  if ch == " " or ch == "\t":
    return True
  return ch > "\x7f" and ch.isspace() and ch not in _VERT_WS_CHARS


def _is_ascii_digits(s: str) -> bool:
  """True iff `s` is non-empty and made only of ASCII digits `0`-`9`.

  `str.isdigit()` also accepts non-ASCII digits such as superscripts
  (U+00B2), fullwidth (U+FF11) and Arabic-Indic (U+0661) numerals, and
  `int()` raises on some of them, so safe-value checks and numeric parsing
  use this stricter test.
  """
  return s.isascii() and s.isdigit()


def _has_non_ascii_digit(text: str, start: int, end: int) -> bool:
  """True when `text[start:end]` has a digit that `_is_ascii_digits`
  rejects (U+00B2, U+FF11, U+0661, ...). Runs in O(end - start) time."""
  s = text[start:end]
  return not s.isascii() and any(not c.isascii() and c.isdigit() for c in s)


def _rstrip_horiz_ws(s: str) -> str:
  """Trims trailing ASCII/Unicode horizontal whitespace without stripping line breaks."""
  end = len(s)
  while end > 0 and _is_horiz_ws(s[end - 1]):
    end -= 1
  return s[:end]


def _ends_with_before_ws(text: str, start: int, end: int, ch: str) -> bool:
  """True when the last char of `text[start:end]`, ignoring trailing `\\r` and
  ASCII/Unicode horizontal whitespace (including `\\u00a0`), is `ch`."""
  while end > start and (text[end - 1] == "\r" or _is_horiz_ws(text[end - 1])):
    end -= 1
  return end > start and text[end - 1] == ch


def _strip_horiz_ws(s: str) -> str:
  """Trims leading and trailing ASCII/Unicode horizontal whitespace."""
  start = 0
  end = len(s)
  while start < end and _is_horiz_ws(s[start]):
    start += 1
  while end > start and _is_horiz_ws(s[end - 1]):
    end -= 1
  return s[start:end]


_BEARER_BASIC_RE = re.compile(
    rf"(?i)\b(Bearer|Basic)({_HORIZ_WS_RE_CLASS}+)(?:{_BEARER_BASIC_VAL_BODY})"
)
_BEARER_BASIC_SCHEME_RE = re.compile(r"(?i)(?:Bearer|Basic)")
_BEARER_BASIC_VAL_RE = re.compile(_BEARER_BASIC_VAL_BODY)

# URL userinfo credentials: scheme://user:pass@host.
_URL_USERINFO_RE = re.compile(
    r"\b([A-Za-z][A-Za-z0-9+.-]{0,15}://)([^\s/@\"'<>]{1,128}):([^\s/@\"'<>]{1,256})@"
)
_URL_USERINFO_UNBOUNDED_RE = re.compile(
    r"([A-Za-z][A-Za-z0-9+.-]{0,15}://)([^\s/@\"'<>]{1,128}):([^\s/@\"'<>]{1,256})@"
)

# URI & text temp: tails (covers ?<v>, #<v>, ?k=<v>, trailing /, //, .temp:, -temp:).
_TEMP_TAIL_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])temp:(?!\[REDACTED\])[^\s\"'<>)}\],;]+"
)
_TEMP_TAIL_UNBOUNDED_RE = re.compile(
    r"(?i)temp:(?!\[REDACTED\])[^\s\"'<>)}\],;]+"
)
_TEMP_PREFIX_RE = re.compile(r"(?i)temp:")

# CLI credential flags: --flag=val or --flag val (checked via is_sensitive_key).
_CLI_FLAG_NAME_RE = re.compile(r"--[A-Za-z0-9][A-Za-z0-9_-]{1,63}")
_CLI_STOP_CHARS = frozenset(" \t\r\n\"'`;|&<>()")
_ENV_STOP_CHARS = frozenset(" \t\r\n\"'`,;)}]")
_SAFE_GLUE_ANCHOR_RE = re.compile(
    r"(?:gh[pousr]_|github_pat_|glpat-|npm_|xox[abposr]-|[rs]k_(?:live|test)_"
    r"|sk-(?:ant-|proj-|svcacct-)?|AIza|AKIA|ASIA|GOCSPX-|ya29\."
    r"|(?i:AGE-SECRET-KEY-1)|eyJ"
    r"|(?i:Proxy-Authorization|Authorization|X-Api-Key|X-Auth-Token"
    r"|X-Goog-Api-Key|Set-Cookie|Cookie)[ \t]*:)"
)

# Sensitive HTTP header names ("Header: value"). Values can legitimately hold
# ';', ',', quotes, and brackets (cookie lists, Digest/OAuth/SigV4 parameters),
# so _redact_sensitive_headers scans each value to the end of its line rather
# than stopping at the first such character. A header may also follow a
# literal "\r" / "\n" / "\t" escape, as in escaped request dumps.
_SENSITIVE_HEADER_RE = re.compile(
    r"(?i)(?:(?<![A-Za-z0-9_-])|(?<=\\(?-i:[rnt])))"
    r"(Authorization|Proxy-Authorization|X-Api-Key|X-Auth-Token|X-Goog-Api-Key"
    r"|Set-Cookie|Cookie)"
    rf"({_HORIZ_WS_RE_CLASS}*:{_HORIZ_WS_RE_CLASS}*)"
)
_SENSITIVE_HEADER_WRAPPED_RE = re.compile(
    r"(?i)(?:(?<![A-Za-z0-9_-])|(?<=\\(?-i:[rnt])))"
    r"(Authorization|Proxy-Authorization|X-Api-Key|X-Auth-Token|X-Goog-Api-Key"
    r"|Set-Cookie|Cookie)"
    rf"([^\S\x0b\x0c\x1c-\x1f\x85\u2028\u2029]*:{_HORIZ_WS_RE_CLASS}*)"
)
_SENSITIVE_HEADER_UNBOUNDED_RE = re.compile(
    r"(?i)(Authorization|Proxy-Authorization|X-Api-Key|X-Auth-Token|X-Goog-Api-Key"
    r"|Set-Cookie|Cookie)"
    rf"({_HORIZ_WS_RE_CLASS}*:{_HORIZ_WS_RE_CLASS}*)"
)
_SENSITIVE_HEADER_UNBOUNDED_WRAPPED_RE = re.compile(
    r"(?i)(Authorization|Proxy-Authorization|X-Api-Key|X-Auth-Token|X-Goog-Api-Key"
    r"|Set-Cookie|Cookie)"
    rf"([^\S\x0b\x0c\x1c-\x1f\x85\u2028\u2029]*:{_HORIZ_WS_RE_CLASS}*)"
)
# A sensitive header name inside a `Cookie:` / `Set-Cookie:` value line (a
# request `Cookie:` after `Set-Cookie:`, a repeated cookie header, or an
# `Authorization:` / `X-Api-Key:` header joined onto the same line).
_INLINE_SENSITIVE_HDR_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])"
    r"(?:Authorization|Proxy-Authorization|X-Api-Key|X-Auth-Token"
    rf"|X-Goog-Api-Key|Set-Cookie|Cookie){_HORIZ_WS_RE_CLASS}*:"
)
# The line break after a cookie value and what comes before a sensitive header
# name on the next line that a `;` or `,` leads (`; X-Api-Key:`).
_LIST_LED_HDR_LINE_RE = re.compile(
    rf"({_HORIZ_WS_RE_CLASS}*(?:\r\n|\r|\n){_HORIZ_WS_RE_CLASS}*[;,]"
    rf"(?:[;,]|{_HORIZ_WS_RE_CLASS})*)"
    rf"(?=(?:Authorization|Proxy-Authorization|X-Api-Key|X-Auth-Token"
    rf"|X-Goog-Api-Key){_HORIZ_WS_RE_CLASS}*:)",
    re.IGNORECASE,
)
# A character that may not come before a name in `_INLINE_SENSITIVE_HDR_RE`,
# and the length of its longest name.
_INLINE_HDR_NAME_CHAR_RE = re.compile(r"(?i)[A-Za-z0-9_-]")
_MAX_INLINE_SENSITIVE_HDR_NAME = len("Proxy-Authorization")
# A `path` field that starts a `;` or `,` separated item (`; Path=/billing/1`,
# not `status = 403 path = /api`); group 1 is its value.
_COOKIE_PATH_FIELD_RE = re.compile(
    rf"(?i)[;,]{_HORIZ_WS_RE_CLASS}*path{_HORIZ_WS_RE_CLASS}*[=:]"
    rf"{_HORIZ_WS_RE_CLASS}*([^\s;,]*)"
)
_MAPPING_HEADER_NAMES = (
    r"Authorization|Proxy-Authorization|X-Api-Key|X-Auth-Token"
    r"|X-Goog-Api-Key|Set-Cookie|Cookie"
)
# Quoted-key mapping entries embedded in free text (JSON dumps, Python dict
# reprs, or JSON-in-JSON escaped dumps such as {"Cookie": "sid=..."}).
_MAPPING_HEADER_RE = re.compile(
    r"(?i)(?:"
    r"(\\\")(" + _MAPPING_HEADER_NAMES + r")\\\""
    r"|(\\')(" + _MAPPING_HEADER_NAMES + r")\\'"
    r"|(\")(" + _MAPPING_HEADER_NAMES + r")\""
    r"|(')(" + _MAPPING_HEADER_NAMES + r")'"
    r")([ \t]*:[ \t]*)"
)
_MAPPING_HEADER_WRAPPED_RE = re.compile(
    r"(?i)(?:"
    r"(\\\")(" + _MAPPING_HEADER_NAMES + r")\\\""
    r"|(\\')(" + _MAPPING_HEADER_NAMES + r")\\'"
    r"|(\")(" + _MAPPING_HEADER_NAMES + r")\""
    r"|(')(" + _MAPPING_HEADER_NAMES + r")'"
    r")([ \t\r\n]*:[ \t]*)"
)
_ESCAPED_HTTP_START_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_-])[A-Z]{3,16} [^\s\\]{1,2048} HTTP/\d(?:\.\d)?"
    r"|(?<![A-Za-z0-9_-])HTTP/\d(?:\.\d)? [1-5]\d\d(?: [^\r\n\\]{0,64})?)"
    r"(?:\\r)?\\n"
)

# A value that is already nothing but a redaction marker, optionally behind its
# Bearer/Basic scheme. Only such values are left as they are.
_REDACTED_VALUE_RE = re.compile(
    rf"(?i)(?:(?:Bearer|Basic)(?:{_HORIZ_WS_RE_CLASS}+|{_HORIZ_WS_RE_CLASS}*(?:\r\n|[\r\n]){_HORIZ_WS_RE_CLASS}*))?"
    r"(?:\[REDACTED(?::[^\]\r\n]{0,64})?\])+"
)
_LINE_BREAK_RE = re.compile(r"[\r\n]")
# One line break with the whitespace around it, so no blank line.
_ONE_LINE_BREAK_RE = re.compile(r"[^\S\r\n]*(?:\r\n|\r|\n)[^\S\r\n]*")
# A line break or a line or paragraph separator (U+2028, U+2029).
_LINE_BREAK_OR_SEP_RE = re.compile(r"[\r\n\u2028\u2029]")
_COOKIE_NAME_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_QUOTE_SCAN_RE = re.compile(r"[\"'`\\\r\n]")
_INLINE_CURL_HEADER_FLAG_HEAD_RE = re.compile(r"(?:-H|(?i:--header))")
_INLINE_CURL_HEADER_NAME_RE = re.compile(
    r"(?i:Authorization|Proxy-Authorization|X-Api-Key|X-Auth-Token"
    r"|X-Goog-Api-Key|Set-Cookie|Cookie)"
)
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
        r"(?:Mon(?:day)?|Tue(?:sday)?|Wed(?:nesday)?|Thu(?:rsday)?|"
        r"Fri(?:day)?|Sat(?:urday)?|Sun(?:day)?),? "
        r"(?:0?[1-9]|[12][0-9]|3[01])[ -]"
        r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[ -]"
        r"[0-9]{2,4} (?:[01]?[0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]"
        r" (?:GMT|UTC)",
        re.IGNORECASE,
    ),
    "max-age": re.compile(r"-?[0-9]{1,12}"),
    "samesite": re.compile(r"(?:Strict|Lax|None)", re.IGNORECASE),
    "priority": re.compile(r"(?:Low|Medium|High)", re.IGNORECASE),
    "version": re.compile(r"[0-9]{1,4}"),
}

# Known telemetry keys normalized identically to is_sensitive_key.

# General POSIX (2+ path segments) and Windows absolute path scrubber.
_ABS_PATH_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_.:/-])/(?:[A-Za-z0-9._~+-]+/)+[A-Za-z0-9._~+-]*|"
    r"\b[A-Za-z]:\\[^\s\"'`,;:)}\]]+)"
)

# Terminal ANSI CSI/OSC/Fe escape sequences and non-printable control chars.
# ECMA-48 CSI parameter bytes span 0x30-0x3F ([0-9:;<=>?]), covering truecolor
# colon SGR (\x1b[38:2:...m), curly underline (\x1b[4:3m), and private CSI.
_ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:\[[0-9:;<=>?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\^_])"
)
_OSC_ESCAPE_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_CONTROL_CHAR_SET: frozenset[str] = frozenset(
    chr(c) for c in (*range(0x00, 0x20), *range(0x7F, 0xA0))
)
_INLINE_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def _is_already_redacted_val(val: str) -> bool:
  """Returns True when val is only [REDACTED...] (optionally + sentence '.')."""
  if _REDACTED_VALUE_RE.fullmatch(val) is not None:
    return True
  return (
      val.endswith(".")
      and not val.endswith("..")
      and _REDACTED_VALUE_RE.fullmatch(val[:-1]) is not None
  )
_ANSI_OR_INLINE_CTRL_RE = re.compile(
    r"(?:\x1b(?:\[[0-9:;<=>?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\^_])"
    r"|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f])+"
)
# Horizontal tabs plus printable Unicode horizontal whitespace (e.g. U+00A0
# NBSP, U+2000-U+200A, U+202F, U+3000) normalized before diagnostic matching
# while preserving line breaks (\r, \n, U+2028, U+2029) so line-bounded
# redactors never swallow following diagnostic lines.
_DIAGNOSTIC_HWS_RE = re.compile(r"\t|[^\S\x00-\x1f\x7f-\x9f \u2028\u2029]")
# Matches a contiguous run of >=4 NUL-interleaved characters (e.g. UTF-16LE/BE ASCII).
_NUL_INTERLEAVED_RUN_RE = re.compile(r"(?:[^\x00]\x00){4,}")


def _collapse_nul_interleaved(text: str) -> str:
  """Collapses contiguous UTF-16LE/BE NUL-interleaved runs in O(n) while
  preserving NUL boundaries adjacent to multi-character non-interleaved tokens.
  """
  def _repl(m: re.Match[str]) -> str:
    run = m.group(0)
    start, end = m.start(), m.end()
    lead_keep = ""
    body = run
    if (
        start > 0
        and text[start - 1] in _WORD_CHARS
        and run[0] in _WORD_CHARS
    ):
      lead_keep = run[:2]
      body = run[2:]
    trail_keep = (
        "\x00"
        if end + 1 < len(text)
        and (text[end] in _WORD_CHARS or text[end] == "-")
        and (text[end + 1] in _WORD_CHARS or text[end + 1] == "-")
        else ""
    )
    return lead_keep + body[::2] + trail_keep

  return _NUL_INTERLEAVED_RUN_RE.sub(_repl, text)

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
    "preview",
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
_HEADER_PRE_CHARS = _WORD_CHARS | frozenset("-")
_ENV_KEY_START_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_"
)
_ENV_KEY_CHARS = _HEADER_PRE_CHARS | frozenset(".")


@dataclass
class SanitizeStats:
  """Tracks redaction and truncation statistics across a row."""

  redactions: int = 0
  truncated: bool = False
  dropped_chars: int = 0


_SENSITIVE_KEY_CACHE: dict[str, bool] = {}
_SAFE_TELEMETRY_KEY_CACHE: dict[str, bool] = {}


def _name_parts(name: str) -> list[str]:
  s = _CAMEL_1_RE.sub(r"\1 \2", name)
  s = _CAMEL_2_RE.sub(r"\1 \2", s).lower()
  return [p for p in _NON_ALNUM_RE.split(s) if p]


def is_sensitive_key(name: str) -> bool:
  """Returns True if a dict/env/flag key name indicates credential material."""
  cached = _SENSITIVE_KEY_CACHE.get(name)
  if cached is not None:
    return cached
  low = name.strip().lower()
  if not low:
    res = False
  elif low.startswith("temp:"):
    res = True
  else:
    parts = _name_parts(name)
    if not parts:
      res = False
    else:
      norm = "_".join(parts)
      if norm in SAFE_TELEMETRY_KEYS:
        res = False
      elif norm in _SENSITIVE_WORDS:
        res = True
      elif any(norm.endswith(ending) for ending in _SENSITIVE_ENDINGS):
        res = True
      elif any(sub in norm for sub in _SENSITIVE_SUBSTRINGS):
        res = True
      else:
        res = False
        for part in parts:
          bare = part.rstrip("0123456789")
          if bare in _SENSITIVE_WORDS or (
              bare.endswith("s") and bare[:-1] in _SENSITIVE_WORDS
          ):
            res = True
            break
  if len(name) <= 128:
    if len(_SENSITIVE_KEY_CACHE) >= 4096:
      _SENSITIVE_KEY_CACHE.clear()
    _SENSITIVE_KEY_CACHE[name] = res
  return res


def _line_stop(text: str, pos: int) -> int:
  """Returns the index of the first CR or LF at or after pos, else len(text)."""
  m = _LINE_BREAK_RE.search(text, pos)
  return len(text) if m is None else m.start()


def _is_single_quote_opener(
    text: str, at: int, boundaries: frozenset[int] = frozenset()
) -> bool:
  """Returns True when a single quote at `at` opens a quoted string."""
  if at <= 0 or at in boundaries:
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


def _matches_bs_quote_count(bs_cnt: int, bs_target: int) -> bool:
  """True when `bs_cnt` backslashes before '\"' represent k literal backslashes + closer."""
  return bs_cnt >= bs_target and (bs_cnt - bs_target) % ((bs_target + 1) << 1) == 0


def _quote_open_bs_level(bs_cnt: int) -> int:
  """Returns the effective JSON-escape backslash level (0, 1, 3, 7, ...) before an opening quote."""
  return ((bs_cnt + 1) & -(bs_cnt + 1)) - 1


def _advance_quote_state(
    text: str,
    pos: int,
    target: int,
    stack: list[str],
    boundaries: frozenset[int] = frozenset(),
    open_positions: list[int] | None = None,
) -> tuple[int, int]:
  """Advances enclosing-quote state monotonically from `pos` to `target`.

  Returns ``(new_pos, min_depth)`` where ``min_depth`` is the minimum depth of
  ``stack`` observed across ``[pos, target)`` (including resets on CR/LF).
  When ``open_positions`` is provided, keeps the opening index of each frame
  on ``stack`` in lockstep.
  """
  min_depth = len(stack)
  i = pos
  while i < target:
    m = _QUOTE_SCAN_RE.search(text, i, target)
    if m is None:
      return target, min_depth
    i = m.start()
    ch = text[i]
    if ch == "\r" or ch == "\n":
      stack.clear()
      if open_positions is not None:
        open_positions.clear()
      min_depth = 0
      i += 1
      continue
    top = stack[-1] if stack else ""
    if not top:
      if ch == "\\":
        j = i
        while j < target and text[j] == "\\":
          j += 1
        bs_cnt = j - i
        if j < target and text[j] == '"':
          if bs_cnt == 1:
            stack.append('\\"')
            if open_positions is not None:
              open_positions.append(i)
          i = j + 1
        elif (bs_cnt & 1) and j < target and text[j] not in "\r\n":
          i = j + 1
        else:
          i = j
      elif ch == '"' or ch == "`":
        stack.append(ch)
        if open_positions is not None:
          open_positions.append(i)
        i += 1
      else:
        if _is_single_quote_opener(text, i, boundaries):
          stack.append("'")
          if open_positions is not None:
            open_positions.append(i)
        i += 1
    elif top == '"':
      if ch == "\\":
        j = i
        while j < target and text[j] == "\\":
          j += 1
        bs_cnt = j - i
        if j < target and text[j] == '"':
          if _matches_bs_quote_count(bs_cnt, 0):
            stack.pop()
            if open_positions is not None:
              open_positions.pop()
            if len(stack) < min_depth:
              min_depth = len(stack)
          elif bs_cnt == 1:
            stack.append('\\"')
            if open_positions is not None:
              open_positions.append(i)
          i = j + 1
        elif (bs_cnt & 1) and j < target and text[j] not in "\r\n":
          i = j + 1
        else:
          i = j
      elif ch == '"':
        stack.pop()
        if open_positions is not None:
          open_positions.pop()
        if len(stack) < min_depth:
          min_depth = len(stack)
        i += 1
      else:
        i += 1
    elif top.endswith('\\"'):
      bs_target = len(top) - 1
      if ch == "\\":
        j = i
        while j < target and text[j] == "\\":
          j += 1
        bs_cnt = j - i
        if j < target and text[j] == '"':
          if _matches_bs_quote_count(bs_cnt, bs_target):
            stack.pop()
            if open_positions is not None:
              open_positions.pop()
            if len(stack) < min_depth:
              min_depth = len(stack)
          elif bs_cnt == ((bs_target << 1) | 1):
            stack.append(("\\" * bs_cnt) + '"')
            if open_positions is not None:
              open_positions.append(i)
          else:
            for s_idx in range(len(stack) - 2, -1, -1):
              frame = stack[s_idx]
              if frame == '"' or frame.endswith('\\"'):
                f_bs = 0 if frame == '"' else len(frame) - 1
                if _matches_bs_quote_count(bs_cnt, f_bs):
                  del stack[s_idx:]
                  if open_positions is not None:
                    del open_positions[s_idx:]
                  if len(stack) < min_depth:
                    min_depth = len(stack)
                  break
          i = j + 1
        elif (bs_cnt & 1) and j < target and text[j] not in "\r\n":
          i = j + 1
        else:
          i = j
      elif ch == '"':
        for s_idx in range(len(stack) - 2, -1, -1):
          if stack[s_idx] == '"':
            del stack[s_idx:]
            if open_positions is not None:
              del open_positions[s_idx:]
            if len(stack) < min_depth:
              min_depth = len(stack)
            break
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
          if open_positions is not None:
            open_positions.pop()
          if len(stack) < min_depth:
            min_depth = len(stack)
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
        if open_positions is not None:
          open_positions.pop()
        if len(stack) < min_depth:
          min_depth = len(stack)
        i += 1
      else:
        i += 1
  return i, min_depth


def _is_closing_boundary(text: str, after: int, stop: int, closer: str) -> bool:
  """Returns True if `after` (immediately past `closer`) closes the string."""
  if after >= stop:
    return True
  if closer and text.startswith(closer, after, stop):
    return False
  return text[after] in _CLOSER_BOUNDARY_CHARS


def _escaped_break_stops(
    text: str,
    after_esc: int,
    stop: int,
    closer: str,
    outer_closer: str = "",
    http_blank_eol: str = "",
) -> bool:
  """Returns True if an escaped line break ending at `after_esc` ends a header.

  Callers advance `after_esc` past a single ``\\r\\n``, ``\\r``, or ``\\n``
  break before invoking this check. Leading SP/HTAB (or escaped ``\\t``) after
  a break is treated as HTTP obs-fold continuation so folded value tails cannot
  leak. Inside a recognizable escaped HTTP request/response dump, a matching
  escaped blank line (``\\r\\n\\r\\n`` or ``\\n\\n``) terminates the header
  block so the HTTP body survives.
  """
  if after_esc >= stop:
    return True
  if text[after_esc] in " \t" or text.startswith("\\t", after_esc, stop):
    return False
  if http_blank_eol and text.startswith(http_blank_eol, after_esc, stop):
    return True
  if closer and text.startswith(closer, after_esc, stop):
    if not (closer == "'" and _shell_apostrophe_len(text, after_esc, stop)):
      if _is_closing_boundary(text, after_esc + len(closer), stop, closer):
        return True
  if outer_closer and text.startswith(outer_closer, after_esc, stop):
    if _is_closing_boundary(
        text, after_esc + len(outer_closer), stop, outer_closer
    ):
      return True
  if _ESCAPED_HEADER_NAME_RE.match(text, after_esc, stop) is not None:
    return True
  rm = _REDACTED_VALUE_RE.match(text, after_esc, stop)
  if rm is not None:
    after_r = rm.end()
    if after_r >= stop:
      return True
    if closer and text.startswith(closer, after_r, stop):
      if _is_closing_boundary(text, after_r + len(closer), stop, closer):
        return True
    if closer == '"' and text[after_r] == "\\":
      j = after_r + 1
      while j < stop and text[j] == "\\":
        j += 1
      if j < stop and text[j] == '"' and _is_closing_boundary(text, j + 1, stop, '"'):
        return True
    if outer_closer and text.startswith(outer_closer, after_r, stop):
      if _is_closing_boundary(text, after_r + len(outer_closer), stop, outer_closer):
        return True
  return False


_ENCLOSER_OPEN_TO_IDX = {"(": 0, "[": 1, "{": 2, "<": 3}
_ENCLOSER_CLOSE_TO_IDX = {")": 0, "]": 1, "}": 2, ">": 3}
_ENCLOSER_IDX_TO_CLOSE = (")", "]", "}", ">")


def _sensitive_env_val_end_at_eq(
    text: str,
    eq: int,
    floor: int,
    target: int,
    boundaries: frozenset[int],
    nul_bounds: tuple[int, ...],
    nul_bounds_set: frozenset[int],
    env_line_cache: list[int],
    env_no_quote: dict[str, int],
    env_quote_cursor: list[int],
    env_quote_find_cache: dict[str, tuple[int, int]],
) -> int:
  """Returns exclusive `val_end` (<= `target`) when `eq` is a sensitive
  `key=val` assignment that will be redacted by the env pass, else -1."""
  key_end = eq
  while key_end > floor and _is_horiz_ws(text[key_end - 1]):
    key_end -= 1
  key_start = key_end
  min_start = max(floor, key_end - 64)
  while key_start > min_start and text[key_start - 1] in _ENV_KEY_CHARS:
    if (
        text[key_start - 1] == "-"
        and key_start >= floor + 2
        and text[key_start - 2] == "-"
    ):
      break
    key_start -= 1
  if key_end - key_start < 2:
    return -1
  if (
      key_start >= floor + 1
      and text[key_start - 1] == "\\"
      and text[key_start] in ("r", "n", "t")
      and _escaped_lead_bs_ok(text, key_start)
  ):
    orig_key = text[key_start:key_end]
    stripped_key = text[key_start + 1 : key_end]
    if _is_safe_telemetry_key(stripped_key):
      return -1
    if not is_sensitive_key(orig_key) and is_sensitive_key(stripped_key):
      key_start += 1
      if key_end - key_start < 2:
        return -1
  if _is_safe_telemetry_key(text[key_start:key_end]):
    return -1
  matched_key = False
  for k in range(key_start, key_end - 1):
    if text[k] not in _ENV_KEY_START_CHARS:
      continue
    if (
        k == key_start
        or text[k - 1] not in _HEADER_PRE_CHARS
        or k in boundaries
        or text[k - 1].isdigit()
        or (text[k].isupper() and text[k - 1].islower())
    ):
      cand = text[k:key_end]
      if (
          k > key_start
          and (text[k - 1].isdigit() or text[k - 1] not in _HEADER_PRE_CHARS)
          and _is_safe_telemetry_key(cand)
      ):
        matched_key = False
        break
      if is_sensitive_key(cand):
        matched_key = True
        break
  if not matched_key:
    return -1
  val_start = eq + 1
  while (
      val_start < target
      and _is_horiz_ws(text[val_start])
      and val_start not in nul_bounds_set
  ):
    val_start += 1
  if val_start >= target:
    return -1
  if (
      key_start >= 2
      and text[key_start - 2 : key_start] == "--"
      and val_start > eq + 1
      and text.startswith("--", val_start)
  ):
    return -1
  val_end = _scan_assign_val_end(
      text,
      val_start,
      _ENV_STOP_CHARS,
      env_line_cache,
      env_no_quote,
      nul_bounds,
      stop_at_start_nul=True,
      quote_cursor=env_quote_cursor,
      quote_find_cache=env_quote_find_cache,
  )
  if val_end <= val_start or val_end > target:
    return -1
  val = text[val_start:val_end]
  if val in ('""', "''") or _is_already_redacted_val(val):
    return -1
  return val_end


class _HeaderScanContext:
  """Monotonic O(n) quote-stack, enclosing-bracket, and escaped-HTTP-dump tracker across a text."""

  __slots__ = (
      "quote_pos",
      "quote_stack",
      "quote_open_positions",
      "line_start",
      "line_stop",
      "trimmed_line_stop",
      "char_cache",
      "line_has_http",
      "http_search_pos",
      "http_blank_pos",
      "http_block_eol",
      "http_quote_depth",
      "uni_sep_scan_pos",
      "last_uni_sep",
      "encloser_pos",
      "encloser_base",
      "encloser_q_stack",
      "encloser_lead_bs",
      "encloser_after_redacted",
      "encloser_prev_open_quote",
      "encloser_skip_until",
      "encloser_env_floor",
      "env_line_cache",
      "env_no_quote",
      "env_quote_cursor",
      "env_quote_find_cache",
      "boundaries",
      "nul_bounds",
      "nul_bounds_set",
      "earlier_starts",
      "earlier_ends",
  )

  def __init__(
      self,
      boundaries: frozenset[int] = frozenset(),
      earlier_starts: list[int] | None = None,
      earlier_ends: list[int] | None = None,
      nul_bounds: tuple[int, ...] = (),
  ) -> None:
    self.quote_pos = 0
    self.quote_stack: list[str] = []
    self.quote_open_positions: list[int] = []
    self.line_start = 0
    self.line_stop = -1
    self.trimmed_line_stop = -1
    self.char_cache: dict[str, tuple[int, int]] = {}
    self.line_has_http = False
    self.http_search_pos = 0
    self.http_blank_pos = 0
    self.http_block_eol = ""
    self.http_quote_depth = 0
    self.uni_sep_scan_pos = 0
    self.last_uni_sep = -1
    self.encloser_pos = 0
    self.encloser_base: list[int] = [0, 0, 0, 0, 0, 0, 0, 0]
    self.encloser_q_stack: list[tuple[str, int, list[int]]] = []
    self.encloser_lead_bs = 0
    self.encloser_after_redacted = False
    self.encloser_prev_open_quote = False
    self.encloser_skip_until = 0
    self.encloser_env_floor = 0
    self.env_line_cache: list[int] = [-1]
    self.env_no_quote: dict[str, int] = {}
    self.env_quote_cursor: list[int] = [0, 0, 0]
    self.env_quote_find_cache: dict[str, tuple[int, int]] = {}
    self.boundaries = boundaries
    self.nul_bounds = nul_bounds
    self.nul_bounds_set = frozenset(nul_bounds) if nul_bounds else frozenset()
    self.earlier_starts = earlier_starts or []
    self.earlier_ends = earlier_ends or []

  def unclosed_enclosers_at(self, text: str, target: int) -> frozenset[str]:
    """Monotonically advances per-line quote-aware enclosing-bracket Dyck state
    from `line_start` to `target` in O(1) amortized time per character and
    returns the frozenset of closing brackets (`)`, `]`, `}`, `>`) currently
    unclosed before `target`."""
    idx = self.encloser_pos
    base = self.encloser_base
    q_stack = self.encloser_q_stack
    lead_bs = self.encloser_lead_bs
    after_redacted = self.encloser_after_redacted
    prev_open_quote = self.encloser_prev_open_quote
    line_s = self.line_start
    env_floor = self.encloser_env_floor if self.encloser_env_floor > line_s else line_s
    earlier_starts = self.earlier_starts
    earlier_ends = self.earlier_ends
    text_len = len(text)
    while idx < target:
      skip_after_seg = -1
      if earlier_starts:
        bi = bisect_right(earlier_starts, idx)
        if bi > 0 and earlier_ends[bi - 1] > idx:
          idx = min(target, earlier_ends[bi - 1])
          if idx > env_floor:
            env_floor = idx
          lead_bs = 0
          after_redacted = True
          prev_open_quote = False
          continue
        if bi > 0 and earlier_ends[bi - 1] > env_floor:
          env_floor = earlier_ends[bi - 1]
        if bi < len(earlier_starts) and earlier_starts[bi] < target:
          seg_end = earlier_starts[bi]
          skip_after_seg = earlier_ends[bi]
        else:
          seg_end = target
      else:
        seg_end = target
      while idx < seg_end:
        ch = text[idx]
        if ch == "\\":
          lead_bs += 1
          after_redacted = False
          prev_open_quote = False
          idx += 1
          continue
        if ch == '"':
          opened_q = False
          if lead_bs <= 7:
            matched_i = -1
            for si in range(len(q_stack) - 1, -1, -1):
              sq_ch, sq_lvl, _ = q_stack[si]
              if sq_ch == '"' and _matches_bs_quote_count(lead_bs, sq_lvl):
                matched_i = si
                break
            if matched_i != -1:
              del q_stack[matched_i:]
            elif len(q_stack) < 8:
              q_stack.append(
                  ('"', _quote_open_bs_level(lead_bs), [0, 0, 0, 0, 0, 0, 0, 0])
              )
              opened_q = True
          lead_bs = 0
          after_redacted = False
          prev_open_quote = opened_q
          idx += 1
          continue
        if ch == "'":
          opened_q = False
          if lead_bs <= 7:
            matched_i = -1
            for si in range(len(q_stack) - 1, -1, -1):
              sq_ch, sq_lvl, _ = q_stack[si]
              if sq_ch == "'" and _matches_bs_quote_count(lead_bs, sq_lvl):
                matched_i = si
                break
            if matched_i != -1:
              del q_stack[matched_i:]
            elif (
                lead_bs == 0
                and len(q_stack) < 8
                and not after_redacted
                and not _ends_with_redacted_marker(text, line_s, idx)
                and (
                    idx == line_s
                    or _is_single_quote_opener(text, idx, self.boundaries)
                )
            ):
              q_stack.append(("'", 0, [0, 0, 0, 0, 0, 0, 0, 0]))
              opened_q = True
          lead_bs = 0
          after_redacted = False
          prev_open_quote = opened_q
          idx += 1
          continue
        lead_bs = 0
        was_after_redacted = after_redacted
        after_redacted = False
        was_open_quote = prev_open_quote
        prev_open_quote = False
        if ch == "=":
          env_end = _sensitive_env_val_end_at_eq(
              text,
              idx,
              env_floor,
              target,
              self.boundaries,
              self.nul_bounds,
              self.nul_bounds_set,
              self.env_line_cache,
              self.env_no_quote,
              self.env_quote_cursor,
              self.env_quote_find_cache,
          )
          if env_end != -1:
            idx = env_end
            if env_end > env_floor:
              env_floor = env_end
            after_redacted = True
            if idx >= seg_end:
              break
            continue
        open_i = _ENCLOSER_OPEN_TO_IDX.get(ch)
        if open_i is not None:
          is_valid_open = True
          if ch == "<":
            is_valid_open = False
            if (
                not was_after_redacted
                and not _ends_with_redacted_marker(text, line_s, idx)
                and idx + 1 < text_len
                and (
                    idx == line_s
                    or was_open_quote
                    or _is_horiz_ws(text[idx - 1])
                    or text[idx - 1] in "([{:,;=+-*/|&!?"
                )
            ):
              nxt_ch = text[idx + 1]
              if nxt_ch in "\"'([{":
                is_valid_open = True
              elif nxt_ch.isalpha():
                # Open `<` only for genuine URI (`<http://...`) or sensitive
                # HTTP header (`<Authorization:...`, `<Cookie:...`) wrappers,
                # never bare unspaced identifiers or conditionals like `<maxRetries:`.
                tag_k = idx + 2
                tag_lim = min(text_len, idx + 34)
                while tag_k < tag_lim and (
                    text[tag_k].isalnum() or text[tag_k] in "_-"
                ):
                  tag_k += 1
                if tag_k < text_len and text[tag_k] == ":":
                  if text.startswith("://", tag_k):
                    is_valid_open = True
                  elif (
                      _SENSITIVE_HEADER_UNBOUNDED_RE.match(text, idx + 1)
                      is not None
                  ):
                    is_valid_open = True
          if is_valid_open:
            frame = q_stack[-1][2] if q_stack else base
            frame[open_i * 2 + 1] += 1
        else:
          close_i = _ENCLOSER_CLOSE_TO_IDX.get(ch)
          if close_i is not None:
            frame = q_stack[-1][2] if q_stack else base
            if frame[close_i * 2 + 1] > 0:
              frame[close_i * 2 + 1] -= 1
            else:
              frame[close_i * 2] += 1
        idx += 1
      if skip_after_seg > idx:
        idx = min(target, skip_after_seg)
        if idx > env_floor:
          env_floor = idx
        lead_bs = 0
        after_redacted = True
        prev_open_quote = False
    self.encloser_pos = idx
    self.encloser_lead_bs = lead_bs
    self.encloser_after_redacted = after_redacted
    self.encloser_prev_open_quote = prev_open_quote
    self.encloser_env_floor = env_floor
    open_closers: list[str] = []
    for b_idx in range(4):
      o = base[b_idx * 2 + 1]
      for _, _, f_dyck in q_stack:
        c2 = f_dyck[b_idx * 2]
        o2 = f_dyck[b_idx * 2 + 1]
        o = (o - c2 if o > c2 else 0) + o2
      if o > 0:
        open_closers.append(_ENCLOSER_IDX_TO_CLOSE[b_idx])
    return frozenset(open_closers)

  def skip_encloser_span(
      self, text: str, span_start: int, span_end: int
  ) -> None:
    """Advances encloser state across preserved text up to `span_start`, then
    skips the redacted span `[span_start, span_end)` (which becomes
    `[REDACTED]` on Pass 2) with `encloser_lead_bs = 0`."""
    if span_start > self.line_stop:
      if span_end > self.encloser_skip_until:
        self.encloser_skip_until = span_end
      return
    if span_start > self.encloser_pos:
      self.unclosed_enclosers_at(text, span_start)
    if span_end <= self.line_stop:
      if span_end > self.encloser_pos:
        self.encloser_pos = span_end
        if span_end > self.encloser_env_floor:
          self.encloser_env_floor = span_end
        self.encloser_lead_bs = 0
        self.encloser_after_redacted = True
        self.encloser_prev_open_quote = False
    else:
      self.encloser_pos = self.line_stop
      if self.line_stop > self.encloser_env_floor:
        self.encloser_env_floor = self.line_stop
      self.encloser_lead_bs = 0
      self.encloser_after_redacted = True
      self.encloser_prev_open_quote = False
      if span_end > self.encloser_skip_until:
        self.encloser_skip_until = span_end

  def last_uni_sep_before(self, text: str, target: int) -> int:
    """Returns the last U+2028/U+2029 index on the current line before `target`, else -1."""
    if target > self.uni_sep_scan_pos:
      ls = text.rfind("\u2028", self.uni_sep_scan_pos, target)
      ps = text.rfind("\u2029", self.uni_sep_scan_pos, target)
      best = max(ls, ps)
      if best != -1:
        self.last_uni_sep = best
      self.uni_sep_scan_pos = target
    return self.last_uni_sep

  def _advance_quotes(self, text: str, target: int) -> int:
    min_depth = len(self.quote_stack)
    while self.quote_pos < target:
      if self.earlier_starts:
        idx = bisect_right(self.earlier_starts, self.quote_pos)
        if idx > 0 and self.earlier_ends[idx - 1] > self.quote_pos:
          self.quote_pos = min(target, self.earlier_ends[idx - 1])
          continue
        if idx < len(self.earlier_starts) and self.earlier_starts[idx] < target:
          seg_end = self.earlier_starts[idx]
          self.quote_pos, seg_min = _advance_quote_state(
              text,
              self.quote_pos,
              seg_end,
              self.quote_stack,
              self.boundaries,
              self.quote_open_positions,
          )
          if seg_min < min_depth:
            min_depth = seg_min
          self.quote_pos = min(target, self.earlier_ends[idx])
          continue
      self.quote_pos, seg_min = _advance_quote_state(
          text,
          self.quote_pos,
          target,
          self.quote_stack,
          self.boundaries,
          self.quote_open_positions,
      )
      if seg_min < min_depth:
        min_depth = seg_min
    return min_depth

  def advance_to(self, text: str, match_start: int) -> None:
    """Advances quote and escaped-HTTP-block state monotonically to `match_start`."""
    if match_start > self.line_stop:
      prev_bound = max(0, self.line_stop)
      search_hi = match_start
      while True:
        prev_nl = text.rfind("\n", prev_bound, search_hi)
        prev_cr = text.rfind("\r", prev_bound, search_hi)
        brk = max(prev_nl, prev_cr)
        if brk == -1 or not self.earlier_starts:
          break
        p_s, _ = _covering_interval(self.earlier_starts, self.earlier_ends, brk)
        if p_s == -1:
          break
        search_hi = p_s
      self.line_start = brk + 1 if brk != -1 else prev_bound
      self.line_stop = _line_stop(text, match_start)
      while self.earlier_starts:
        _, p_end = _covering_interval(
            self.earlier_starts, self.earlier_ends, self.line_stop
        )
        if p_end <= self.line_stop:
          break
        self.line_stop = _line_stop(text, p_end)
      trimmed = self.line_stop
      # Trailing Unicode horizontal whitespace (`\u00a0`) ends a line like a
      # trailing space, so a wrapped value sees the same line end either way.
      while trimmed > self.line_start and _is_horiz_ws(text[trimmed - 1]):
        trimmed -= 1
      self.trimmed_line_stop = trimmed
      self.char_cache.clear()
      self.quote_stack.clear()
      self.quote_open_positions.clear()
      self.quote_pos = self.line_start
      self.uni_sep_scan_pos = self.line_start
      self.last_uni_sep = -1
      self.encloser_pos = self.line_start
      self.encloser_base = [0, 0, 0, 0, 0, 0, 0, 0]
      self.encloser_q_stack.clear()
      self.encloser_lead_bs = 0
      self.encloser_after_redacted = False
      self.encloser_prev_open_quote = False
      if self.encloser_skip_until > self.encloser_pos:
        self.encloser_pos = min(self.line_stop, self.encloser_skip_until)
        self.encloser_after_redacted = True
      self.encloser_env_floor = self.encloser_pos
      self.http_block_eol = ""
      self.http_quote_depth = 0
      self.line_has_http = text.find("HTTP/", self.line_start, self.line_stop) != -1
      self.http_search_pos = self.line_start
      self.http_blank_pos = self.line_start

    if not self.line_has_http:
      self._advance_quotes(text, match_start)
      return

    while self.http_search_pos < match_start:
      hm = _ESCAPED_HTTP_START_RE.search(text, self.http_search_pos, match_start)
      seg_limit = hm.start() if hm is not None else match_start
      if self.http_block_eol:
        blank = self.http_block_eol + self.http_block_eol
        blank_at = text.find(blank, self.http_blank_pos, seg_limit)
        min_depth = self._advance_quotes(text, seg_limit)
        if blank_at != -1 or min_depth < self.http_quote_depth:
          self.http_block_eol = ""
          self.http_quote_depth = 0
      if hm is None:
        if self.quote_pos < match_start:
          self._advance_quotes(text, match_start)
        self.http_search_pos = match_start
        self.http_blank_pos = match_start
        break
      self._advance_quotes(text, hm.end())
      eol = "\\r\\n" if hm.group(0).endswith("\\r\\n") else "\\n"
      self.http_block_eol = eol
      self.http_quote_depth = len(self.quote_stack)
      self.http_search_pos = hm.end()
      self.http_blank_pos = hm.end() - len(eol)

  def advance_past_value(self, end: int) -> None:
    """Moves monotonic cursors to the exclusive end of a scanned header value."""
    self.quote_pos = end
    self.http_search_pos = end
    self.http_blank_pos = end

  def quotes_unchanged_across(
      self,
      text: str,
      start: int,
      end: int,
      stack: list[str],
      open_positions: list[int],
  ) -> bool:
    """True when the quotes in `text[start:end]`, read as this context reads
    them from the open quotes `stack` (opened at `open_positions`), leave
    the same quotes open, so the text after it reads the same once that
    text is `[REDACTED]`. The context itself does not move. Runs in
    O(end - start) time."""
    saved = (self.quote_pos, self.quote_stack, self.quote_open_positions)
    self.quote_pos = start
    self.quote_stack = list(stack)
    self.quote_open_positions = list(open_positions)
    try:
      self._advance_quotes(text, end)
      return (
          self.quote_stack == stack
          and self.quote_open_positions == open_positions
      )
    finally:
      self.quote_pos, self.quote_stack, self.quote_open_positions = saved

  def forget_quotes(self, pos: int) -> None:
    """Drops the quotes open at `pos` on the current line, such as a quote
    that a wrapped header value carried over from its header line."""
    self.quote_stack.clear()
    self.quote_open_positions.clear()
    if self.quote_pos < pos:
      self.quote_pos = pos

  def snapshot(self) -> tuple:
    """Copies the state that `advance_to` changes, so a scan that looked at
    later lines can `restore` the current line. The assignment-value caches
    that `unclosed_enclosers_at` fills are copied too: they hold positions
    found from the furthest point scanned so far, which a rewind to an
    earlier point must not reuse. Each holds a few keys only."""
    return (
        self.quote_pos,
        list(self.quote_stack),
        list(self.quote_open_positions),
        self.line_start,
        self.line_stop,
        self.trimmed_line_stop,
        dict(self.char_cache),
        self.line_has_http,
        self.http_search_pos,
        self.http_blank_pos,
        self.http_block_eol,
        self.http_quote_depth,
        self.uni_sep_scan_pos,
        self.last_uni_sep,
        self.encloser_pos,
        list(self.encloser_base),
        [(q, lvl, list(fr)) for q, lvl, fr in self.encloser_q_stack],
        self.encloser_lead_bs,
        self.encloser_after_redacted,
        self.encloser_prev_open_quote,
        self.encloser_skip_until,
        self.encloser_env_floor,
        list(self.env_line_cache),
        dict(self.env_no_quote),
        list(self.env_quote_cursor),
        dict(self.env_quote_find_cache),
    )

  def restore(self, snap: tuple) -> None:
    """Restores the state that `snapshot` copied."""
    (
        self.quote_pos,
        quote_stack,
        quote_open_positions,
        self.line_start,
        self.line_stop,
        self.trimmed_line_stop,
        char_cache,
        self.line_has_http,
        self.http_search_pos,
        self.http_blank_pos,
        self.http_block_eol,
        self.http_quote_depth,
        self.uni_sep_scan_pos,
        self.last_uni_sep,
        self.encloser_pos,
        encloser_base,
        encloser_q_stack,
        self.encloser_lead_bs,
        self.encloser_after_redacted,
        self.encloser_prev_open_quote,
        self.encloser_skip_until,
        self.encloser_env_floor,
        env_line_cache,
        env_no_quote,
        env_quote_cursor,
        env_quote_find_cache,
    ) = snap
    self.env_line_cache[:] = env_line_cache
    self.env_no_quote.clear()
    self.env_no_quote.update(env_no_quote)
    self.env_quote_cursor[:] = env_quote_cursor
    self.env_quote_find_cache.clear()
    self.env_quote_find_cache.update(env_quote_find_cache)
    self.quote_stack[:] = quote_stack
    self.quote_open_positions[:] = quote_open_positions
    self.char_cache.clear()
    self.char_cache.update(char_cache)
    self.encloser_base = list(encloser_base)
    self.encloser_q_stack[:] = [
        (q, lvl, list(fr)) for q, lvl, fr in encloser_q_stack
    ]


def _find_cached(
    text: str,
    ch: str,
    pos: int,
    stop: int,
    cache: dict[str, tuple[int, int]] | None,
    *,
    cache_key: str | None = None,
) -> int:
  """Monotonic per-line cached ``text.find(ch, pos, stop)`` for O(n) scans."""
  if cache is None:
    return text.find(ch, pos, stop)
  key = ch if cache_key is None else cache_key
  entry = cache.get(key)
  if entry is not None:
    cached_idx, cached_stop = entry
    if cached_idx >= pos:
      return cached_idx if cached_idx < stop else -1
    if cached_idx == -1 and cached_stop >= stop:
      return -1
  found = text.find(ch, pos, stop)
  cache[key] = (found, stop)
  return found


def _find_line_sep_cached(
    text: str, ch: str, pos: int, stop: int, cache: dict
) -> int:
  """``text.find(ch, pos, stop)`` for a line or paragraph separator `ch`
  (U+2028, U+2029), from the positions of `ch` that the scans of the line
  have found so far. A cookie value cut at an inline header leaves the
  scan of that header's own value to start before where the scan of the
  cookie value looked, and unlike `_find_cached` this still meets each
  `ch` after that start. A scan that starts before the first one starts
  over; otherwise each character is scanned once, so a line costs O(n)."""
  key = "\x00sep" + ch
  entry = cache.get(key)
  if entry is None or pos < entry[0]:
    # [start of the scanned run, end of it, positions of `ch` in it]
    entry = [pos, pos, []]
    cache[key] = entry
  found = entry[2]
  i = bisect_left(found, pos)
  if i < len(found):
    return found[i] if found[i] < stop else -1
  while entry[1] < stop:
    at = text.find(ch, entry[1], stop)
    if at == -1:
      entry[1] = stop
      return -1
    found.append(at)
    entry[1] = at + 1
    if at >= pos:
      return at
  return -1


def _find_inline_curl_header_cached(
    text: str,
    pos: int,
    stop: int,
    cache: dict[str, tuple[int, int]] | None,
) -> int:
  """Monotonic O(n) cached search for a same-line ``-H``/``--header`` sensitive header."""
  key = "-H_hdr"
  if cache is not None:
    entry = cache.get(key)
    if entry is not None:
      cached_idx, cached_stop = entry
      if cached_idx >= pos:
        return cached_idx if cached_idx < stop else -1
      if cached_idx == -1 and cached_stop >= stop:
        return -1
  cur = pos
  found = -1
  while cur < stop:
    m = _INLINE_CURL_HEADER_FLAG_HEAD_RE.search(text, cur, stop)
    if m is None:
      break
    flag_start = m.start()
    cur = m.end()
    if flag_start <= pos or not _is_horiz_ws(text[flag_start - 1]):
      continue
    j = cur
    if j < stop and text[j] == "=":
      j += 1
      while j < stop and _is_horiz_ws(text[j]):
        j += 1
    elif j < stop and _is_horiz_ws(text[j]):
      while j < stop and _is_horiz_ws(text[j]):
        j += 1
    else:
      continue
    if j < stop and text[j] in ('"', "'"):
      j += 1
    hm = _INLINE_CURL_HEADER_NAME_RE.match(text, j, stop)
    if hm is None:
      cur = max(cur, j)
      continue
    k = hm.end()
    while k < stop and _is_horiz_ws(text[k]):
      k += 1
    if k < stop and text[k] == ":":
      ws_start = flag_start
      while ws_start > pos and _is_horiz_ws(text[ws_start - 1]):
        ws_start -= 1
      found = ws_start
      break
    cur = max(cur, k)
  if cache is not None:
    cache[key] = (found, stop)
  return found


def _inline_sensitive_header_value_end(
    text: str, start: int, hdr_at: int
) -> int:
  """Returns where a cookie value starting at `start` ends before the inline
  sensitive header name at `hdr_at`, or -1 when no `;`/`,` or whitespace
  boundary precedes the name or nothing but delimiters precede it."""
  v_e = hdr_at
  while v_e > start and _is_horiz_ws(text[v_e - 1]):
    v_e -= 1
  saw_sep = v_e < hdr_at
  while v_e > start and text[v_e - 1] in ";,":
    v_e -= 1
    saw_sep = True
  while v_e > start and _is_horiz_ws(text[v_e - 1]):
    v_e -= 1
  return v_e if saw_sep and v_e > start else -1


def _find_inline_sensitive_header(text: str, start: int, stop: int) -> int:
  """Returns where a cookie header value in `text[start:stop]` ends before
  an inline sensitive header that follows a `;`/`,` or whitespace boundary
  (`sid=abc; HttpOnly; Cookie: sid=demo` or `sid=abc; Authorization: x`),
  or -1. The value end excludes the delimiters and whitespace before the
  header name."""
  m = _INLINE_SENSITIVE_HDR_RE.search(text, start, stop)
  while m is not None:
    v_e = _inline_sensitive_header_value_end(text, start, m.start())
    if v_e != -1:
      return v_e
    m = _INLINE_SENSITIVE_HDR_RE.search(text, m.end(), stop)
  return -1


def _cookie_diag_tail_starts(text: str, start: int, stop: int) -> list[int]:
  """Returns, in order, the starts of the diagnostic fields that horizontal
  whitespace introduces in `text[start:stop]` (`status=403` or `status =
  403` after `Path=/ `). Whitespace after a `;` or `,`, which separates
  cookie list items, introduces none. Runs in O(stop - start) time."""
  out = []
  p = start
  while p < stop:
    if not _is_horiz_ws(text[p]):
      p += 1
      continue
    ws_s = p
    while p < stop and _is_horiz_ws(text[p]):
      p += 1
    if p >= stop or (ws_s > start and text[ws_s - 1] in ";,"):
      continue
    if _match_diag_kv_prefix(text, p, stop) in _DIAG_STOP_KEYS:
      out.append(p)
      continue
    sm = _SPACED_DIAG_KEY_RE.match(text, p, stop)
    if sm is not None and sm.group(1).lower() in _DIAG_STOP_KEYS:
      out.append(p)
  return out


def _cookie_header_name_starts(text: str, start: int, stop: int) -> list[int]:
  """Returns, in order, the starts of the cookie header names with their
  colon in `text[start:stop]` (`Cookie:`, `Set-Cookie :`, `set-cookie\t:`)
  that start a token: at `start`, or after whitespace, a `;` or a `,`.
  Runs in O(stop - start) time."""
  out = []
  p = start
  while p < stop:
    if p > start and not (_is_horiz_ws(text[p - 1]) or text[p - 1] in ";,"):
      p += 1
      continue
    n_e = -1
    for name in ("set-cookie", "cookie"):
      if text[p : p + len(name)].lower() == name:
        n_e = p + len(name)
        break
    if n_e == -1 or n_e > stop:
      p += 1
      continue
    q = n_e
    while q < stop and _is_horiz_ws(text[q]):
      q += 1
    if q < stop and text[q] == ":":
      out.append(p)
    p = max(p + 1, q)
  return out


def _redacted_inline_header_before_cookie_path(
    text: str,
    hdr_e: int,
    stop: int,
    memo: dict[int, tuple[int, list[int], list[int], list[int], list[int]]],
) -> bool:
  """Returns True when the inline header whose name and colon end at
  `hdr_e` in a request cookie value is not a cookie header, its value is
  only a redaction marker that a `;` or `,`, whitespace, or the line end
  follows (not `[REDACTED]junk`), and a `path` field other than `/`
  follows on the line up to `stop` (`sid=a; X-Api-Key: [REDACTED];
  Path=/billing/1`). A
  first pass leaves such a marker, and the request cookie bounds redact that
  path, so the cookie keeps that header and the path, as with no header
  inline. A `,` path spelled as the lowercase diagnostic key `path` after
  a diagnostic field that whitespace introduces and before the next `;`
  belongs to that diagnostic text and does not count (`Path=/ status=403,
  path=/api`, see `_cookie_diag_tail_starts`); any other spelling is a
  cookie attribute (`PATH`, `pATH`, see `_is_request_cookie_attr_name`).
  A cookie header after the marker (`[REDACTED] Set-Cookie: b=x;
  Path=/v1`, which a first `redact_diagnostic` pass leaves when it joins
  the next cookie header line) starts a list of its own, so no path from
  it on counts. `memo` maps `stop` to where its line was searched from,
  the starts of such paths from there, the start of the diagnostic field
  that each one follows that way (-1 for none), the starts of the paths
  that follow none, and the starts of the cookie header names from there
  (see `_cookie_header_name_starts`), so a line is searched once and the
  answer does not depend on the order of the calls."""
  n_e = hdr_e - 1
  while _is_horiz_ws(text[n_e - 1]):
    n_e -= 1
  n_s = n_e
  while n_s > 0 and (text[n_s - 1].isalnum() or text[n_s - 1] == "-"):
    n_s -= 1
  if text[n_s:n_e].lower() in ("cookie", "set-cookie"):
    return False
  p = hdr_e
  while p < stop and _is_horiz_ws(text[p]):
    p += 1
  q = text[p] if p < stop and text[p] in "\"'" else ""
  rm = _EXACT_REDACTED_VALUE_RE.match(text, p + len(q), stop)
  if rm is None or not text.startswith(q, rm.end(), stop):
    return False
  r = rm.end()
  b = r + len(q)
  if b < stop and text[b] not in ";," and not _is_horiz_ws(text[b]):
    return False
  hit = memo.get(stop)
  if hit is None or hit[0] > r:
    tails = _cookie_diag_tail_starts(text, r, stop)
    semis = []
    k = text.find(";", r, stop)
    while k != -1:
      semis.append(k)
      k = text.find(";", k + 1, stop)
    paths = []
    tail_of = []
    free = []
    pm = _COOKIE_PATH_FIELD_RE.search(text, r, stop)
    while pm is not None:
      if pm.group(1).strip("\"'") != "/":
        ps = pm.start()
        ns = ps + 1
        while _is_horiz_ws(text[ns]):
          ns += 1
        ti = bisect_left(tails, ps) - 1
        si = bisect_left(semis, ps) - 1
        tail = -1
        if (
            text[ps] == ","
            and text.startswith("path", ns)
            and ti >= 0
            and (si < 0 or tails[ti] > semis[si])
        ):
          tail = tails[ti]
        paths.append(ps)
        tail_of.append(tail)
        if tail == -1:
          free.append(ps)
      pm = _COOKIE_PATH_FIELD_RE.search(text, pm.end(), stop)
    hit = (r, paths, tail_of, free, _cookie_header_name_starts(text, r, stop))
    memo[stop] = hit
  paths, tail_of, free, sibs = hit[1], hit[2], hit[3], hit[4]
  si = bisect_left(sibs, r)
  cap = sibs[si] if si < len(sibs) else stop
  i = bisect_left(paths, r)
  if i == len(paths) or paths[i] >= cap:
    return False
  # A diagnostic field before `r` does not count. Past the first path, a
  # path in the same `;` item follows the same field or a later one.
  fi = bisect_left(free, r)
  return tail_of[i] < r or (fi < len(free) and free[fi] < cap)


class _FoldedLineMemo:
  """What `_folded_lines_go_on` has read of a text for one kind of cookie
  header. Each key holds the end (`limit`) that lines were read up to and
  the start of a line. `lines` holds the line's indent, where its text
  starts after that indent and where it stops (at a line break or
  `limit`), 1 when it starts or ends with `;` or `,`, else 0, or -1 when it
  is blank, and where the next line starts (-1 for none before `limit`).
  `runs` holds, for a line with text, the first line after it that is
  blank or less indented (-1 for none) and whether a line from it up to
  there starts or ends with `;` or `,`. `goes_on` holds whether a line goes
  on as a line right after the inline header would, and `answers` holds
  the answer for a line and the indent of the cookie header's line."""

  __slots__ = ("lines", "runs", "goes_on", "answers")

  def __init__(self) -> None:
    self.lines: dict[tuple[int, int], tuple[int, int, int, int, int]] = {}
    self.runs: dict[tuple[int, int], tuple[int, bool]] = {}
    self.goes_on: dict[tuple[int, int], bool] = {}
    self.answers: dict[tuple[int, int, int], bool] = {}


def _folded_line(
    text: str, ln: int, limit: int, memo: _FoldedLineMemo
) -> tuple[int, int, int, int, int]:
  """Returns what `memo.lines` holds for the line that starts at `ln`,
  read up to `limit`, and reads the line once."""
  key = (limit, ln)
  hit = memo.lines.get(key)
  if hit is not None:
    return hit
  s = ln
  while s < limit and _is_horiz_ws(text[s]):
    s += 1
  brk = _LINE_BREAK_RE.search(text, s, limit)
  e = limit if brk is None else brk.start()
  delim = -1
  if s < e:
    t = e
    while _is_horiz_ws(text[t - 1]):
      t -= 1
    delim = int(text[s] in ";," or text[t - 1] in ";,")
  nxt = -1
  if e < limit:
    nxt = e + 2 if text.startswith("\r\n", e) else e + 1
    if nxt >= limit:
      nxt = -1
  hit = (s - ln, s, e, delim, nxt)
  memo.lines[key] = hit
  return hit


def _folded_run(
    text: str, ln: int, limit: int, memo: _FoldedLineMemo
) -> tuple[int, bool]:
  """Returns what `memo.runs` holds for the line with text that starts at
  `ln`, read up to `limit`. A monotonic stack of the lines on the way that
  no less indented line has followed yet finds the same for each of them,
  and a run found before counts as one line, so each line is read once in
  all."""
  key = (limit, ln)
  hit = memo.runs.get(key)
  if hit is not None:
    return hit
  # Lines no less indented line has followed: [start, indent, delim seen].
  stack: list[list] = []
  j = ln
  while True:
    ind = -1
    info = None
    if j != -1:
      info = _folded_line(text, j, limit, memo)
      if info[3] != -1:
        ind = info[0]
    while stack and stack[-1][1] > ind:
      top = stack.pop()
      memo.runs[(limit, top[0])] = (j, top[2])
      if stack and top[2]:
        stack[-1][2] = True
    if info is None or ind == -1 or (not stack and j != ln):
      break
    seen = memo.runs.get((limit, j)) if j != ln else None
    if seen is not None:
      stack.append([j, ind, seen[1]])
      j = seen[0]
    else:
      stack.append([j, ind, info[3] == 1])
      j = info[4]
  return memo.runs.get(key, (-1, False))


def _folded_lines_go_on(
    text: str,
    ln: int,
    base_indent: int,
    limit: int,
    memo: _FoldedLineMemo,
    *,
    set_cookie: bool,
) -> bool:
  """Returns True when the line at `ln` is folded, indented more than
  `base_indent` (the indent of the cookie header's line), and a cookie
  list may go on past the run of folded lines from there, read up to
  `limit`: one of them starts or ends with `;` or `,` (` theme=light;`),
  or the line after them, indented no more than `base_indent`, goes on as
  a line right after the inline header would: it starts with one
  (` theme=light` then `; session=...`), or with a cookie flag or
  attribute that a `;` or `,` ends (` morekey` then `Secure;
  session=...`), also after flags that only whitespace parts from it or
  from a pair (`Secure theme=dark; ...`; see
  `_starts_cookie_list_segment`), or it is a lone flag or attribute that
  may run on in the cookie header that `set_cookie` names (see
  `_lone_cookie_attr_line_may_run_on`). A blank line, or `limit`, ends
  the run with no line after it. `memo` holds what was read for that kind
  of cookie header (see `_FoldedLineMemo`); from a folded line the search
  goes to the first less indented line after it (see `_folded_run`), so
  each line is read once and each call takes O(1) time per indent that it
  passes."""
  if ln >= limit:
    return False
  key = (limit, ln, base_indent)
  hit = memo.answers.get(key)
  if hit is not None:
    return hit
  ans = False
  info = _folded_line(text, ln, limit, memo)
  if info[3] != -1 and info[0] > base_indent:
    cur = ln
    while True:
      nxt, delim = _folded_run(text, cur, limit, memo)
      if delim or nxt == -1:
        ans = delim
        break
      info = _folded_line(text, nxt, limit, memo)
      if info[3] == -1:
        break
      if info[0] <= base_indent:
        # Not folded: it goes on as a line right after the header would.
        g_key = (limit, nxt)
        ans = memo.goes_on.get(g_key)
        if ans is None:
          s, e = info[1], info[2]
          ans = (
              text[s] in ";,"
              or _starts_cookie_list_segment(
                  text, s, e, set_cookie=set_cookie
              )
              or _lone_cookie_attr_line_may_run_on(
                  text, s, e, set_cookie=set_cookie, limit=limit
              )
          )
          memo.goes_on[g_key] = ans
        break
      cur = nxt
  memo.answers[key] = ans
  return ans


def _inline_value_is_redacted(text: str, name_end: int, stop: int) -> bool:
  """Returns True when the value of an inline header whose name and colon
  end at `name_end`, read up to `stop` without the horizontal whitespace
  around it, is only a redaction marker (`[REDACTED]`, `Bearer
  [REDACTED]`), as a first pass leaves it."""
  v_s = name_end
  v_e = stop
  while v_s < v_e and _is_horiz_ws(text[v_s]):
    v_s += 1
  while v_e > v_s and _is_horiz_ws(text[v_e - 1]):
    v_e -= 1
  return _REDACTED_VALUE_RE.fullmatch(text, v_s, v_e) is not None


def _uni_sep_in_line_pair(
    text: str, at: int, stop: int, limit: int, *, set_cookie: bool
) -> bool:
  """Returns True when a line or paragraph separator (U+2028, U+2029) is in
  text[at:stop] or in the line after a line break at `stop`, which is read
  up to `limit`. That line does not count when it starts, after horizontal
  whitespace, with `;` or `,` or with a cookie flag or attribute that goes
  on with a cookie list (`  ; theme=...`, or `  Domain=example.com`, then
  U+2028 and `; session=...`; see `_starts_cookie_list_segment`, which
  gets `set_cookie`)."""
  if (
      text.find("\u2028", at, stop) != -1
      or text.find("\u2029", at, stop) != -1
  ):
    return True
  if text.startswith("\r\n", stop, limit):
    nx = stop + 2
  elif stop < limit and text[stop] in "\r\n":
    nx = stop + 1
  else:
    return False
  m = _LINE_BREAK_RE.search(text, nx, limit)
  end = limit if m is None else m.start()
  while nx < end and _is_horiz_ws(text[nx]):
    nx += 1
  if text.startswith((";", ","), nx, end) or _starts_cookie_list_segment(
      text, nx, end, set_cookie=set_cookie
  ):
    return False
  return (
      text.find("\u2028", nx, end) != -1
      or text.find("\u2029", nx, end) != -1
  )


def _inline_cookie_cut_can_wait(
    text: str,
    start: int,
    end: int,
    cut: int,
    hdr_stop: int,
    closer: str,
    outer_closer: str,
    http_block_eol: str,
    full_value: bool,
    *,
    set_cookie: bool,
    base_indent: int,
    limit: int,
    fold_memo: _FoldedLineMemo,
    curl_cache: dict[str, tuple[int, int]],
) -> bool:
  """Returns True when a cookie value that `_find_inline_sensitive_header`
  ends at `cut` would otherwise run to `hdr_stop`, the end of its line, and
  the inline header there is not a cookie header. Then the value is also
  scanned as without the inline header, and a wrapped line that continues
  the cookie list (`; session=...`) stays in it when that scan ends after
  the inline header's own value. Only that header counts:
  the rest of the line is its value, so a `cookie:` inside it
  (`X-Api-Key: "my cookie: k"`) starts no header. `end` is the value end
  so far, which came from a scan without the inline header limit when
  `full_value` is set. An inline header whose value is only a redaction
  marker (`X-Api-Key: [REDACTED]`) is what a first pass leaves when it
  cut there, so it is cut at once again, and the lines after it keep that
  header's own rules on a second pass. It may wait as any other header
  when the next line, which is read only up to `limit`, continues the
  cookie list: it starts with `;` or `,`
  (`; Secure; session=...`), or with a cookie flag or attribute that a `;`
  or `,` ends (`Secure; session=...`, `SameSite=Lax; ...`), also after
  flags that only whitespace parts from it or from a pair (`Secure
  theme=dark; ...`; see `_starts_cookie_list_segment`), or it is a
  lone flag or attribute that another line follows or that the bounds of
  the cookie header (`set_cookie`) do not keep (see
  `_lone_cookie_attr_line_may_run_on`), or it is folded and the list goes
  on past the folded lines there (` theme=light;` then `session=...`, or
  ` morekey` then `Secure; session=...`, see `_folded_lines_go_on`, which
  reads lines up to `limit`, folds them under `base_indent`, the indent of
  the cookie header's line, and keeps what it read for that kind of cookie
  header in `fold_memo`). It may wait, too, when the next line has text
  that is folded (indented more than `base_indent`) or starts with a
  diagnostic stop field (`status=403`; see `_match_diag_kv_prefix`), and a
  line led by horizontal whitespace follows it (`  ; theme=...` in an
  indented log; see `_has_following_obs_fold`), or when that line starts
  with a stop field but is not a safe stop line on its own
  (`error=forbidden`): no stop line ends that header's value there (see
  `_is_safe_wrapped_diag_stop_line`), so the value would take in the next
  line, and a line after it, which may go on with the cookie list, could
  be left to neither value. It does not wait so when lines that go on with
  the cookie list after such lines end in a sensitive header name that a
  stop line follows (`, b=2, X-Api-Key: k`, then `status=500`; see
  `_list_header_line_before_stop_line`): the cookie value would mask that
  header as an item of its list and leave that stop line, which the value
  of the header read on its own may take in, to neither value. Neither the
  next line nor the line after it,
  unless that one goes on with the cookie list (`  ; theme=...`), may hold
  a line or paragraph separator (U+2028, U+2029; see
  `_uni_sep_in_line_pair`) then, as a scan of the cookie value may end at
  such a line on a first pass and take it in on a second.
  Without an enclosing quote, a line or paragraph
  separator (U+2028, U+2029) after the inline header lets it
  wait only when each such separator comes before a run that goes on with
  the cookie list (`X-Api-Key:`, U+2028, `; session=...`; see
  `_uni_seps_then_cookie_pairs`, which also reads the line after a run of
  cookie flags that ends this one, up to `limit`), but for one that only
  whitespace parts from the header name, whose run is that header's value.
  The search for a curl header option on the line (`-H X-Api-Key: ...`)
  shares `curl_cache`, the line's cache for
  `_find_inline_curl_header_cached`, and so does the scan of the value to
  the end of its line (see `_memo_header_value_stop`), so that each cookie
  value on a line that repeats them does not read the rest of the line
  again.
  """
  hm = _INLINE_SENSITIVE_HDR_RE.search(text, cut, end)
  if hm is None:
    return False
  if _inline_value_is_redacted(text, hm.end(), hdr_stop):
    nx = hdr_stop
    while nx < limit and _is_horiz_ws(text[nx]):
      nx += 1
    if text.startswith("\r\n", nx, limit):
      nx += 2
    elif nx < limit and text[nx] in "\r\n":
      nx += 1
    else:
      return False
    ln = nx
    while nx < limit and _is_horiz_ws(text[nx]):
      nx += 1
    nx_stop = min(_line_stop(text, nx), limit)
    stop_key = (
        nx < nx_stop
        and _match_diag_kv_prefix(text, nx, nx_stop, closer)
        in _DIAG_STOP_KEYS
    )
    if (
        not text.startswith((";", ","), nx, limit)
        and not _starts_cookie_list_segment(
            text, nx, nx_stop, set_cookie=set_cookie
        )
        and not _lone_cookie_attr_line_may_run_on(
            text, nx, nx_stop, set_cookie=set_cookie, limit=limit
        )
        and not _folded_lines_go_on(
            text, ln, base_indent, limit, fold_memo, set_cookie=set_cookie
        )
        and not (
            nx < nx_stop
            and (
                (
                    (nx - ln > base_indent or stop_key)
                    and _has_following_obs_fold(text, nx_stop)
                )
                or (
                    stop_key
                    and not _is_safe_wrapped_diag_stop_line(
                        text, nx, limit, closer, allow_quoted_msg=True
                    )
                    and not _list_header_line_before_stop_line(
                        text, nx_stop, limit, base_indent, set_cookie=set_cookie
                    )
                )
            )
            and not _uni_sep_in_line_pair(
                text, nx, nx_stop, limit, set_cookie=set_cookie
            )
        )
    ):
      return False
  if hm.group(0)[:-1].strip().lower() in ("cookie", "set-cookie"):
    return False
  if full_value:
    return end == hdr_stop
  if (
      _memo_header_value_stop(
          text,
          start,
          hdr_stop,
          closer,
          outer_closer,
          curl_cache,
          http_block_eol,
          find_cached=False,
      )
      != hdr_stop
  ):
    return False
  if closer:
    return True
  v = hm.end()
  while v < hdr_stop and _is_horiz_ws(text[v]):
    v += 1
  if v < hdr_stop and text[v] in "\u2028\u2029":
    v += 1
  return (
      _uni_seps_then_cookie_pairs(
          text,
          v,
          hdr_stop,
          set_cookie=set_cookie,
          next_line_limit=limit,
          base_indent=base_indent,
      )
      and _find_inline_curl_header_cached(text, start, hdr_stop, curl_cache)
      == -1
  )


def _inline_sensitive_header_limit(
    text: str,
    start: int,
    stop: int,
    cache: dict[str, tuple[int, int]],
) -> int:
  """Returns the end of the header name and colon that
  `_find_inline_sensitive_header(text, start, stop)` would stop before, or
  -1. The per-line cache keeps the first such header found for an earlier
  value on the line; a header that ends a value starting at `start` also
  ends any value starting later and before it, unless only delimiters come
  between, so repeated calls stay O(n) per line."""
  key = "inline_hdr"
  search_from = start
  entry = cache.get(key)
  if entry is not None:
    cached_at, cached_stop = entry
    if cached_at >= start:
      hm = _INLINE_SENSITIVE_HDR_RE.match(text, cached_at, stop)
      if hm is None:
        cache[key] = (-1, stop)
        return -1
      if _inline_sensitive_header_value_end(text, start, cached_at) != -1:
        return hm.end()
      search_from = hm.end()
    elif cached_at == -1 and cached_stop >= stop:
      return -1
  m = _INLINE_SENSITIVE_HDR_RE.search(text, search_from, stop)
  while m is not None:
    if _inline_sensitive_header_value_end(text, start, m.start()) != -1:
      cache[key] = (m.start(), stop)
      return m.end()
    m = _INLINE_SENSITIVE_HDR_RE.search(text, m.end(), stop)
  cache[key] = (-1, stop)
  return -1


def _header_value_stop(
    text: str,
    start: int,
    stop: int,
    closer: str,
    outer_closer: str = "",
    char_cache: dict[str, tuple[int, int]] | None = None,
    http_block_eol: str = "",
    limit: int = -1,
) -> int:
  """Returns the exclusive end of a header value starting at `start`.

  The value runs to `stop` (the end of its line), to an escaped line break
  followed by another header/closer/EOL (or an escaped blank line inside a
  recognizable HTTP request/response dump), or, when the header sits inside
  a quoted string, to that string's closing delimiter followed by a boundary
  character. Backslash escapes such as \\" are skipped, and so are the shell
  idioms that put an apostrophe inside a single-quoted string ('"'"' and
  '\\''). When `char_cache` is shared across header matches on the same line,
  closer lookups are monotonic and strictly O(n) across the entire line.
  A non-negative `limit` returns `stop` as soon as the value is known to
  reach `limit`, so a caller that ends the value there scans no further.
  """
  if closer.endswith('\\"'):
    bs_target = len(closer) - 1
    outer_is_dquote = outer_closer == '"' or outer_closer.endswith('\\"')
    outer_bs = (
        (0 if outer_closer == '"' else len(outer_closer) - 1)
        if outer_is_dquote
        else -1
    )
    pos = start
    while pos < stop:
      if 0 <= limit <= pos:
        return stop
      outer_at = -1
      if outer_closer and (not outer_is_dquote or outer_closer == '"'):
        outer_at = _find_cached(text, outer_closer, pos, stop, char_cache)
        if outer_at == -1:
          outer_closer = ""
          outer_is_dquote = False
          outer_bs = -1
      slash_stop = outer_at if outer_at != -1 else stop
      capped = 0 <= limit < slash_stop
      slash_at = text.find("\\", pos, limit if capped else slash_stop)
      if slash_at == -1:
        if capped:
          return stop
        if outer_at == -1:
          return stop
        if _is_closing_boundary(text, outer_at + 1, stop, outer_closer):
          return outer_at
        pos = outer_at + 1
        continue
      slash_end = slash_at + 1
      while slash_end < stop and text[slash_end] == "\\":
        slash_end += 1
      bs_cnt = slash_end - slash_at
      if slash_end < stop and text[slash_end] == '"':
        if _matches_bs_quote_count(bs_cnt, bs_target):
          if _is_closing_boundary(text, slash_end + 1, stop, closer):
            return slash_end - bs_target
        elif outer_is_dquote and _matches_bs_quote_count(bs_cnt, outer_bs):
          if _is_closing_boundary(text, slash_end + 1, stop, outer_closer):
            return slash_end - outer_bs
        pos = slash_end + 1
        continue
      if (bs_cnt & 1) and slash_end < stop and text[slash_end] in ("r", "n"):
        brk_at = slash_end - 1
        esc_len = 4 if text.startswith("\\r\\n", brk_at, stop) else 2
        blank_eol = (
            http_block_eol
            if http_block_eol
            and text.startswith(http_block_eol, brk_at, brk_at + esc_len)
            else ""
        )
        if _escaped_break_stops(
            text, brk_at + esc_len, stop, closer, outer_closer, blank_eol
        ):
          return brk_at
        pos = brk_at + esc_len
        continue
      pos = (
          slash_end + 1
          if (bs_cnt & 1) and slash_end < stop and text[slash_end] not in "\r\n"
          else slash_end
      )
    return stop

  pos = start
  while pos < stop:
    if 0 <= limit <= pos:
      return stop
    quote_at = -1
    if closer:
      quote_at = _find_cached(text, closer, pos, stop, char_cache)
      if quote_at == -1:
        closer = ""
    slash_stop = quote_at if closer else stop
    capped = 0 <= limit < slash_stop
    slash_at = text.find("\\", pos, limit if capped else slash_stop)
    if slash_at == -1:
      if capped:
        return stop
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
      blank_eol = (
          http_block_eol
          if http_block_eol
          and text.startswith(http_block_eol, slash_at, slash_at + esc_len)
          else ""
      )
      if _escaped_break_stops(
          text, slash_at + esc_len, stop, closer, "", blank_eol
      ):
        return slash_at
      pos = slash_at + esc_len
      continue
    # Inside single quotes a shell backslash is literal, so an apostrophe
    # idiom may follow it directly; otherwise treat it as an escape, which
    # keeps the value going rather than ending it early.
    skip = _shell_apostrophe_len(text, slash_at + 1, stop) if closer == "'" else 0
    pos = slash_at + 1 + skip if skip else slash_at + 2
  return stop


def _memo_header_value_stop(
    text: str,
    start: int,
    stop: int,
    closer: str,
    outer_closer: str,
    char_cache: dict[str, Any],
    http_block_eol: str,
    *,
    find_cached: bool = True,
) -> int:
  """`_header_value_stop` without a limit, reusing the line's last scan.

  The scan steps over whole units (an escape, a backslash run, an escaped
  line break, a shell apostrophe idiom). When `start` lies between an
  earlier scan's start and end and is not inside such a unit (the character
  before it is no backslash, quote or `r`), a scan from `start` meets the
  same units and ends where the earlier one did. So many values on one line
  that all run to the same end cost one scan between them, not one each.
  Without `find_cached`, the scan finds quotes without the line's cache of
  finds (see `_find_cached`), for a scan that may start before the places
  that other scans of the line searched from, and its last scan is kept
  apart from theirs.
  """
  key = "\x00hvs\x00%s\x00%s\x00%d\x00%s" % (
      closer,
      outer_closer,
      stop,
      http_block_eol,
  )
  if not find_cached:
    key = "x" + key
  entry = char_cache.get(key)
  if (
      entry is not None
      and entry[0] <= start <= entry[1]
      and (start == entry[0] or text[start - 1] not in "\\\"'r")
  ):
    return entry[1]
  end = _header_value_stop(
      text,
      start,
      stop,
      closer,
      outer_closer,
      char_cache if find_cached else None,
      http_block_eol,
  )
  char_cache[key] = (start, end)
  return end


def _sep_scan_quote_state(
    text: str,
    start: int,
    pos: int,
    state: int,
    target: int,
    char_cache: dict,
) -> int:
  """Returns the quote state at `target` of the line separator scan of the
  value that starts at `start`, given its `state` at `pos`.

  The states are 0 (no quote), 1 (in `"`), 2 (in `'`) and 3 (in `"` right
  after an escaping backslash), as the scan of a value for a U+2028/U+2029
  that ends it tracks them. One state at one position has one future, so
  the line keeps the states its last scan passed, and a later scan that
  meets one of them takes the rest from there: many values on a line that
  run to one separator cost one scan between them, not one each.

  The kept states are one unbroken run in which each state follows from the
  one before it. A scan that starts outside the run starts a new one, and a
  scan that leaves the run drops the states before the point where it
  leaves, so no later scan meets a gap or another scan's path. A quote at a
  value's first character always opens, which a scan from an earlier start
  need not do there, so a scan keeps states only after its first character.
  """
  if target <= pos:
    return state
  keep_from = pos + 1 if pos == start else pos
  trace = char_cache.get("\x00sepq")
  if trace is None or not trace[0] <= keep_from <= trace[1]:
    trace = [keep_from, keep_from - 1, bytearray()]
    char_cache["\x00sepq"] = trace
  elif pos == start or trace[2][pos - trace[0]] != state:
    del trace[2][: keep_from - trace[0]]
    trace[0] = keep_from
  base, hi, states = trace
  if len(states) <= target - base:
    states.extend(b"\xff" * (target - base + 1 - len(states)))
  p = pos
  st = state
  joined = False
  while True:
    if not joined and start < p <= hi and states[p - base] == st:
      if target <= hi:
        return states[target - base]
      joined = True
      p = hi
      st = states[hi - base]
    if p >= target:
      break
    if p >= base:
      states[p - base] = st
    ch = text[p]
    if st == 0:
      if ch == '"':
        st = 1
      elif ch == "'" and (p == start or _is_single_quote_opener(text, p)):
        st = 2
    elif st == 1:
      if ch == "\\":
        st = 3
      elif ch == '"':
        st = 0
    elif st == 2:
      if ch == "'":
        st = 0
    else:
      st = 1
    p += 1
  states[target - base] = st
  trace[1] = target
  return st


def _last_non_ws_before(
    text: str, pos: int, floor: int, char_cache: dict
) -> int:
  """Returns the index of the last non-whitespace character in
  `text[floor:pos]` (U+2028 and U+2029 count as whitespace), or -1.

  The line keeps its last answer, so many values that run to one separator
  look back once, and a caller that moves `floor` up to each separator it
  passes looks at each character once.
  """
  hi = pos
  entry = char_cache.get("\x00lnw")
  if entry is not None and entry[0] == pos:
    if entry[2] != -1:
      return entry[2] if entry[2] >= floor else -1
    if floor >= entry[1]:
      return -1
    hi = entry[1]
  at = hi - 1
  while at >= floor and text[at].isspace():
    at -= 1
  if at < floor:
    at = -1
  char_cache["\x00lnw"] = (pos, floor, at)
  return at


def _horiz_ws_trim_end(
    text: str, pos: int, start: int, char_cache: dict
) -> int:
  """Returns `pos` moved back over horizontal whitespace, but not before
  `start`, keeping the line's last answer so that many values that end at
  one separator trim its whitespace once."""
  entry = char_cache.get("\x00hws")
  if entry is not None and entry[0] == pos:
    if entry[1] > entry[2] or start >= entry[1]:
      return max(start, entry[1])
    end = entry[1]
  else:
    end = pos
  while end > start and _is_horiz_ws(text[end - 1]):
    end -= 1
  char_cache["\x00hws"] = (pos, end, start)
  return end


def _shell_apostrophe_len(text: str, at: int, stop: int) -> int:
  """Length of a shell apostrophe idiom ('"'"' or '\\'') at `at`, else 0."""
  if text.startswith("'\"'\"'", at, stop):
    return 5
  if text.startswith("'\\''", at, stop):
    return 4
  return 0


def _is_later_expires_weekday_comma(
    text: str, seg_start: int, comma: int, end: int
) -> bool:
  """True when the comma at `comma` is the weekday comma of a whole
  `Expires` date (`Wed, 21 Oct 2026 07:28:00 GMT`) whose attribute comes
  after other words of its segment and horizontal whitespace, as in
  `Secure Expires=Wed, 21 Oct 2026 07:28:00 GMT`. Such a date stays in one
  piece, as it does when `Expires` leads the segment. Runs in
  O(comma - seg_start) time."""
  eq = text.rfind("=", seg_start, comma)
  if eq == -1:
    return False
  d_s = eq + 1
  while d_s < comma and _is_horiz_ws(text[d_s]):
    d_s += 1
  if _EXPIRES_DAY_RE.fullmatch(text, d_s, comma) is None:
    return False
  n_e = eq
  while n_e > seg_start and _is_horiz_ws(text[n_e - 1]):
    n_e -= 1
  n_s = n_e - len("expires")
  if (
      n_s <= seg_start
      or text[n_s:n_e].lower() != "expires"
      or not _is_horiz_ws(text[n_s - 1])
  ):
    return False
  m_date = _SET_COOKIE_ATTR_SHAPES["expires"].match(text, d_s, end)
  return m_date is not None and m_date.end() > comma


def _split_set_cookie_ranges(
    text: str, start: int, end: int
) -> list[tuple[int, int]]:
  """Splits comma-folded Set-Cookie ranges in O(n), preserving quotes & Expires."""
  if text.find(",", start, end) == -1:
    return [(start, end)]
  ranges: list[tuple[int, int]] = []
  cookie_start = start
  seg_start = start
  seen_semicolon = False
  in_dquote = False
  quote_bs = 0
  quote_bs_step = 2
  bs_run = 0
  i = start
  while i < end:
    ch = text[i]
    if ch == "\\":
      bs_run += 1
      i += 1
      continue
    if in_dquote:
      if ch == '"' and (
          bs_run >= quote_bs and (bs_run - quote_bs) % quote_bs_step == 0
      ):
        in_dquote = False
      bs_run = 0
      i += 1
      continue
    if ch == '"':
      in_dquote = True
      if bs_run == 0:
        quote_bs = 0
        quote_bs_step = 2
      elif bs_run == 1:
        quote_bs = 1
        quote_bs_step = 4
      elif (
          bs_run in (2, 3)
          and (i - bs_run == start or text[i - bs_run - 1] in "=;,\t \r\n")
      ):
        quote_bs = bs_run
        quote_bs_step = 8
      elif (bs_run & 1) == 1:
        quote_bs = 1
        quote_bs_step = 4
      else:
        quote_bs = 0
        quote_bs_step = 2
      bs_run = 0
      i += 1
      continue
    bs_run = 0
    if ch == ";":
      seen_semicolon = True
      seg_start = i + 1
      while seg_start < end and text[seg_start] in " \t\r\n":
        seg_start += 1
      i += 1
      continue
    if ch == ",":
      # Do not split comma immediately following a wrapped arrow suffix
      # (`->,`, `=>,`, `~>,`) so Cookie and Set-Cookie emit identical shapes.
      if i - start >= 2 and text[i - 1] == ">" and text[i - 2] in "-=~":
        i += 1
        continue
      # Keep the weekday comma inside an Expires= HTTP-date attribute
      # (e.g. "Expires=Wed, 21 Oct 2026 07:28:00 GMT").
      if seen_semicolon and (i - seg_start) <= 32:
        attr_name, eq, attr_prefix = text[seg_start:i].partition("=")
        if (
            eq
            and attr_name.strip(" \t\r\n").lower() == "expires"
            and _EXPIRES_DAY_RE.fullmatch(attr_prefix.strip(" \t\r\n"))
        ):
          i += 1
          continue
      if seen_semicolon and _is_later_expires_weekday_comma(
          text, seg_start, i, end
      ):
        i += 1
        continue
      ranges.append((cookie_start, i))
      cookie_start = i + 1
      seg_start = cookie_start
      while seg_start < end and text[seg_start] in " \t\r\n":
        seg_start += 1
      seen_semicolon = False
      i += 1
      continue
    i += 1
  ranges.append((cookie_start, end))
  return ranges


def _apply_merged_spans(
    text: str,
    spans: list[tuple[int, int, str, int, int]],
    stats: SanitizeStats,
    trunc: bool = False,
    dropped: int = 0,
) -> str:
  """Merges overlapping redaction spans in O(k log k) and splices `text` once."""
  if trunc:
    stats.truncated = True
    stats.dropped_chars += dropped
  if not spans:
    return text
  spans.sort(key=lambda sp: (sp[0], -(sp[1] - sp[0]), sp[4]))
  merged: list[list[Any]] = []
  for s_start, s_end, repl, red_count, _prio in spans:
    if s_start >= s_end:
      continue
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
  if not merged:
    return text
  out_parts: list[str] = []
  copied = 0
  for m_start, m_end, repl, red_count in merged:
    out_parts.append(text[copied:m_start])
    out_parts.append(repl)
    stats.redactions += red_count
    copied = m_end
  out_parts.append(text[copied:])
  return "".join(out_parts)


def _redact_sensitive_headers(text: str, stats: SanitizeStats) -> str:
  """Redacts sensitive HTTP header values with a monotonic O(n) cursor."""
  return _apply_merged_spans(text, _collect_sensitive_header_spans(text), stats)


def _build_views(
    text: str,
) -> tuple[str, str, list[int], list[int], frozenset[int]]:
  """Builds collapsed/spaced detection views and O(n) coordinate maps.

  Returns ``(collapsed, spaced, c2o, s2c, boundaries)`` in a single O(n) pass:
  - ``collapsed`` strips all ANSI escape sequences and inline control runs.
  - ``spaced`` replaces each ANSI/inline-control run with a single ``' '``.
  - ``c2o[k]`` maps index ``k`` in ``collapsed`` (``0 <= k < len(collapsed)``)
    to its exact character index in ``text``.
  - ``s2c[j]`` maps offset ``j`` in ``spaced`` (``0 <= j <= len(spaced)``)
    to its exact character offset in ``collapsed``.
  - ``boundaries`` holds every offset in ``collapsed`` where an ANSI escape or
    inline control run was stripped.
  """
  collapsed_parts: list[str] = []
  spaced_parts: list[str] = []
  c2o: list[int] = []
  s2c: list[int] = []
  boundaries_set: set[int] = set()
  c_pos = 0
  pos = 0
  for m in _ANSI_OR_INLINE_CTRL_RE.finditer(text):
    seg_start = pos
    seg_end = m.start()
    if seg_end > seg_start:
      seg = text[seg_start:seg_end]
      collapsed_parts.append(seg)
      spaced_parts.append(seg)
      c2o.extend(range(seg_start, seg_end))
      s2c.extend(range(c_pos, c_pos + (seg_end - seg_start)))
      c_pos += seg_end - seg_start
    boundaries_set.add(c_pos)
    spaced_parts.append(" ")
    s2c.append(c_pos)
    pos = m.end()
  if pos < len(text):
    tail = text[pos:]
    collapsed_parts.append(tail)
    spaced_parts.append(tail)
    c2o.extend(range(pos, len(text)))
    s2c.extend(range(c_pos, c_pos + len(tail)))
    c_pos += len(tail)
  s2c.append(c_pos)
  return (
      "".join(collapsed_parts),
      "".join(spaced_parts),
      c2o,
      s2c,
      frozenset(boundaries_set),
  )


def _extract_nul_bounds(text: str) -> tuple[tuple[int, ...], tuple[int, ...]]:
  """Returns sorted NUL boundary offsets in collapsed and spaced view coords."""
  c_nul_bounds: list[int] = []
  s_nul_bounds: list[int] = []
  c_pos = 0
  s_pos = 0
  pos = 0
  for m in _ANSI_OR_INLINE_CTRL_RE.finditer(text):
    seg_len = m.start() - pos
    if seg_len > 0:
      c_pos += seg_len
      s_pos += seg_len
    if "\x00" in m.group(0):
      c_nul_bounds.append(c_pos)
      s_nul_bounds.append(s_pos)
    s_pos += 1
    pos = m.end()
  return tuple(c_nul_bounds), tuple(s_nul_bounds)


def _is_word_boundary_start(
    text: str, idx: int, boundaries: frozenset[int]
) -> bool:
  return idx == 0 or text[idx - 1] not in _WORD_CHARS or idx in boundaries


def _is_word_boundary_end(
    text: str, idx: int, boundaries: frozenset[int]
) -> bool:
  return idx == len(text) or text[idx] not in _WORD_CHARS or idx in boundaries


def _is_windows_drive_prefix(text: str, bs_start: int) -> bool:
  return (
      bs_start >= 2
      and text[bs_start - 1] == ":"
      and text[bs_start - 2].isalpha()
      and (bs_start == 2 or text[bs_start - 3] not in _WORD_CHARS)
  )


_ENV_BEARER_AT_EQ_RE = re.compile(rf"(?i)(?:Bearer|Basic){_HORIZ_WS_RE_CLASS}+")


def _escaped_lead_bs_ok(text: str, bs_end: int) -> bool:
  """Returns True when an escaped break ending before [rnt] has an odd '\\' run."""
  bs_start = bs_end
  while bs_start > 0 and text[bs_start - 1] == "\\":
    bs_start -= 1
  if _is_windows_drive_prefix(text, bs_start):
    return False
  return ((bs_end - bs_start) & 1) == 1


def _header_has_leading_boundary(
    text: str, idx: int, boundaries: frozenset[int]
) -> bool:
  if idx == 0 or idx in boundaries:
    return True
  if text[idx - 1] not in _HEADER_PRE_CHARS:
    return True
  return idx >= 2 and text[idx - 2 : idx] in ("\\r", "\\n", "\\t")


def _merge_intervals(
    spans: list[tuple[int, int, str, int, int]],
) -> list[tuple[int, int]]:
  """Returns sorted, disjoint (start, end) intervals covering all non-empty spans."""
  raw = sorted((s, e) for s, e, *_ in spans if s < e)
  if not raw:
    return []
  merged: list[tuple[int, int]] = [raw[0]]
  for s, e in raw[1:]:
    ps, pe = merged[-1]
    if s <= pe:
      if e > pe:
        merged[-1] = (ps, e)
    else:
      merged.append((s, e))
  return merged


def _interval_overlap_kind(
    intervals: list[tuple[int, int]],
    cursor: list[int],
    a: int,
    b: int,
) -> int:
  """Monotonic O(1)-amortized check of how `intervals` overlaps `[a, b)`.

  Returns 0 for no overlap, 1 for partial overlap, or 2 when a single merged
  interval completely covers `[a, b)`.
  """
  if a >= b or not intervals:
    return 0
  i = cursor[0]
  n = len(intervals)
  while i < n and intervals[i][1] <= a:
    i += 1
  cursor[0] = i
  if i >= n or intervals[i][0] >= b:
    return 0
  if intervals[i][0] <= a and intervals[i][1] >= b:
    return 2
  return 1


_CANONICAL_COOKIE_ATTR_NAMES = frozenset({
    "Path",
    "Domain",
    "Expires",
    "Max-Age",
    "SameSite",
    "Priority",
})
# Lowercased attribute names that open a request `Cookie` continuation line
# kept inside the cookie span when the line fails the request attribute
# bounds. `Path` and `Domain` lines have their own handling.
_REQ_COOKIE_VALUE_ATTR_LEADS = frozenset({
    "expires",
    "max-age",
    "samesite",
    "priority",
    "version",
})


def _is_cookie_attr_name_allowed(name_clean: str, set_cookie: bool) -> bool:
  """True when `name_clean` is eligible as a non-secret cookie attribute name.

  Per RFC 6265 §5.4, request `Cookie` headers only carry `name=value` pairs
  on the wire, though real logs often include copied `Set-Cookie` attributes
  such as `Path=/; HttpOnly`. `Set-Cookie` matches RFC 6265 attributes
  case-insensitively; request `Cookie` headers restrict preserved names to
  canonical capitalized `_CANONICAL_COOKIE_ATTR_NAMES` (paired with tighter
  value bounds in `_is_valid_set_cookie_attr(..., set_cookie=False)`) so
  arbitrary cookie values and lowercase diagnostic keys (`path=/secret`)
  fail closed.
  """
  return set_cookie or name_clean in _CANONICAL_COOKIE_ATTR_NAMES


def _collect_cookie_list_spans(
    text: str,
    start: int,
    end: int,
    set_cookie: bool,
    earlier_intervals: list[tuple[int, int]],
    earlier_cursor: list[int],
    out_spans: list[tuple[int, int, str, int, int]],
    *,
    after_pair: bool = False,
    folded: bool = False,
) -> None:
  """Appends value-only O(n) redaction sub-spans for Cookie / Set-Cookie values.

  Preserved cookie names and safe Set-Cookie attributes (such as Path, Domain,
  HttpOnly) remain uncovered so inner token/JWT/temp: redaction spans compose
  cleanly without being swallowed. With `after_pair`, the range goes on with
  a list after its first pair, so its first segment may be an attribute too,
  unless `folded` holds: the range is then on a line folded onto the line
  before it, and its first segment goes on with the last item of that line.
  """
  entries = (
      _split_set_cookie_ranges(text, start, end)
      if set_cookie and text.find(",", start, end) != -1
      else [(start, end)]
  )
  for entry_start, entry_end in entries:
    seg_idx = 0
    saw_nonempty_seg = after_pair and entry_start == start
    seg_start = entry_start
    while True:
      semi = text.find(";", seg_start, entry_end)
      seg_end = entry_end if semi == -1 else semi
      body_start = seg_start
      while body_start < seg_end and text[body_start] in " \t\r\n":
        body_start += 1
      body_end = seg_end
      while body_end > body_start and text[body_end - 1] in " \t\r\n":
        body_end -= 1
      if body_start < body_end:
        body = text[body_start:body_end]
        # A segment after the first pair of the entry may be an attribute,
        # with `after_pair` also the first segment of the range, whether a
        # `;` leads it or not (`Path=/; theme=...` or `; Path=/; ...`), but
        # not the first segment of a folded line.
        is_attribute = saw_nonempty_seg and (seg_idx > 0 or not folded)
        saw_nonempty_seg = True
        if not _REDACTED_VALUE_RE.fullmatch(body) and not (
            is_attribute
            and _is_safe_ws_parted_cookie_attr_run(
                text, body_start, body_end, set_cookie=set_cookie
            )
            and not _interval_overlap_kind(
                earlier_intervals, earlier_cursor, body_start, body_end
            )
        ):
          eq_idx = text.find("=", body_start, body_end)
          if eq_idx == -1:
            if not (is_attribute and body.lower() in _SET_COOKIE_FLAG_ATTRS):
              out_spans.append((body_start, seg_end, REDACTED, 1, 2))
          else:
            name_clean = text[body_start:eq_idx].strip(" \t\r\n")
            val_start = eq_idx + 1
            while val_start < body_end and text[val_start] in " \t\r\n":
              val_start += 1
            val_clean = text[val_start:body_end]
            name_overlaps = _interval_overlap_kind(
                earlier_intervals, earlier_cursor, body_start, eq_idx
            )
            if (
                name_overlaps
                or not name_clean
                or not _COOKIE_NAME_RE.fullmatch(name_clean)
                or not val_clean
                or all(ch == "=" for ch in val_clean)
            ):
              out_spans.append((body_start, seg_end, REDACTED, 1, 2))
            elif not _REDACTED_VALUE_RE.fullmatch(val_clean):
              keep_attr = False
              if is_attribute and _is_cookie_attr_name_allowed(
                  name_clean, set_cookie
              ):
                attr_low = name_clean.lower()
                val_overlap = _interval_overlap_kind(
                    earlier_intervals, earlier_cursor, val_start, body_end
                )
                if _is_valid_set_cookie_attr(
                    attr_low, val_clean, set_cookie=set_cookie
                ):
                  if attr_low == "path":
                    keep_attr = True
                  else:
                    keep_attr = val_overlap in (0, 2)
                elif val_overlap in (1, 2):
                  shape = _SET_COOKIE_ATTR_SHAPES.get(attr_low)
                  if shape is not None and shape.fullmatch(val_clean):
                    if attr_low == "path" and val_overlap == 1:
                      parts_p: list[str] = []
                      cur_p = val_start
                      idx_i = earlier_cursor[0]
                      n_iv = len(earlier_intervals)
                      while idx_i < n_iv and earlier_intervals[idx_i][0] < body_end:
                        iv_s, iv_e = earlier_intervals[idx_i]
                        if iv_e > cur_p:
                          ov_s = max(iv_s, cur_p)
                          ov_e = min(iv_e, body_end)
                          if ov_s > cur_p:
                            parts_p.append(text[cur_p:ov_s])
                          parts_p.append(REDACTED)
                          cur_p = ov_e
                        idx_i += 1
                      if cur_p < body_end:
                        parts_p.append(text[cur_p:body_end])
                      masked_path = "".join(parts_p)
                      keep_attr = _is_valid_set_cookie_attr(
                          "path", masked_path, set_cookie=set_cookie
                      )
                    else:
                      keep_attr = val_overlap == 2
              if not keep_attr:
                out_spans.append((eq_idx + 1, seg_end, REDACTED, 1, 2))
      if semi == -1:
        break
      seg_start = semi + 1
      seg_idx += 1


def _append_cookie_value_spans(
    text: str,
    start: int,
    end: int,
    set_cookie: bool,
    closer: str,
    trim_newlines: bool,
    intervals: list[tuple[int, int]],
    earlier_cursor: list[int],
    spans: list[tuple[int, int, str, int, int]],
    ctx: _HeaderScanContext,
    *,
    after_pair: bool = False,
    folded: bool = False,
) -> None:
  """Appends the spans for the `Cookie:` / `Set-Cookie:` header value
  `text[start:end]` and moves `ctx` past them. Trailing whitespace, and
  line breaks when `trim_newlines` is set, is dropped first, and so are
  matching quotes around the value. A value that starts with `closer`, the
  quote around the header, is one span unless it is already redacted.
  `after_pair` holds for lines that go on with a list after its first pair,
  and `folded` for such a line that is folded onto the line before it (see
  `_collect_cookie_list_spans`)."""
  core_end = end
  while core_end > start and (
      _is_horiz_ws(text[core_end - 1])
      or (trim_newlines and text[core_end - 1] in "\r\n")
  ):
    core_end -= 1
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
  prev_spans_len = len(spans)
  if not same_quote_open:
    _collect_cookie_list_spans(
        text,
        start,
        core_end,
        set_cookie,
        intervals,
        earlier_cursor,
        spans,
        after_pair=after_pair,
        folded=folded,
    )
  else:
    val_stripped = _strip_horiz_ws(text[start:core_end])
    if val_stripped and not _is_already_redacted_val(val_stripped):
      spans.append((start, core_end, REDACTED, 1, 2))
  for sp_i in range(prev_spans_len, len(spans)):
    ctx.skip_encloser_span(text, spans[sp_i][0], spans[sp_i][1])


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
        count_str = pm.group(1)
        # Parse only short ASCII counts; oversized or non-ASCII digit runs
        # (which `int()` may reject) fail closed to the end of the text.
        if _is_ascii_digits(count_str) and len(count_str) <= 9:
          line_count = int(count_str)
        else:
          line_count = len(text) + 1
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


def _collect_jwt_spans(
    text: str,
    boundaries: frozenset[int] = frozenset(),
    nul_bounds: tuple[int, ...] = (),
) -> list[tuple[int, int, str, int, int]]:
  """Collects O(n) JWT redaction spans anchored on '.eyJ'."""
  pos = text.find(".eyJ")
  if pos == -1:
    return []
  sorted_bounds = tuple(sorted(boundaries)) if boundaries else ()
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
    if nul_bounds:
      nb_idx = bisect_left(nul_bounds, p_end + 9)
      if nb_idx < len(nul_bounds) and nul_bounds[nb_idx] < sig_end:
        sig_end = nul_bounds[nb_idx]
    if sorted_bounds and text.startswith(".eyJ", sig_end):
      # If this signature greedily absorbed a boundary-anchored "eyJ..." header
      # of an immediately following JWT, stop before that header so the next
      # iteration matches the second JWT cleanly.
      b_lo = p_end + 9
      b_hi = sig_end - 11
      if b_lo <= b_hi:
        bi = bisect_left(sorted_bounds, b_lo)
        while bi < len(sorted_bounds) and sorted_bounds[bi] <= b_hi:
          cand_b = sorted_bounds[bi]
          if text.startswith("eyJ", cand_b):
            sig_end = cand_b
            break
          bi += 1
    run_start = pos
    while run_start > floor and text[run_start - 1] in _B64URL_CHARS:
      run_start -= 1
    hdr_start = -1
    max_start = pos - 11
    for k in range(run_start, max_start + 1):
      if text[k : k + 3] == "eyJ" and _is_word_boundary_start(
          text, k, boundaries
      ):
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


_HTTP_HEADER_LINE_RE = re.compile(
    rf"[A-Za-z][A-Za-z0-9-]{{0,63}}:(?:{_HORIZ_WS_RE_CLASS}|\r|\n|$)"
)
_HTTP_COMPACT_HEADER_LINE_RE = re.compile(
    r"(?i)(?:"
    r"(?:content-(?:type|length|encoding|language|disposition|location|range|security-policy)"
    r"|accept(?:-(?:charset|encoding|language|ranges))?"
    r"|cache-control|connection|user-agent|transfer-encoding"
    r"|if-(?:match|none-match|modified-since|unmodified-since|range)"
    r"|access-control-(?:allow|expose|max|request)-[a-z-]{1,32}"
    r"|strict-transport-security|referrer-policy|vary|etag|pragma"
    r"|traceparent|tracestate"
    r"|x-(?:request-id|correlation-id|trace-id|cloud-trace-context"
    r"|forwarded-(?:for|host|proto)|real-ip|frame-options"
    r"|content-type-options|ratelimit-[a-z-]{1,24})):"
    r"|host:(?:[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+|localhost|\[[0-9a-fA-F:]+\])"
    rf"(?::\d{{1,5}})?(?:{_HORIZ_WS_RE_CLASS}|\r|\n|$)"
    r")"
)
_LOG_PREFIX_LINE_RE = re.compile(
    r"(?:"
    r"(?i:\[(?:INFO|WARN|WARNING|ERROR|ERR|DEBUG|TRACE|FATAL|CRITICAL|NOTICE)\b[^\]\r\n]{0,64}\])"
    r"|(?i:\[?[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.,][0-9]{1,12})?(?:Z|[+-][0-9]{2}:?[0-9]{2})?\]?(?=\s|$))"
    r"|(?:INFO|WARN|WARNING|ERROR|DEBUG|TRACE|FATAL|CRITICAL):[A-Za-z_][A-Za-z0-9_.-]{0,63}:"
    r")"
)
_AUTH_SCHEME_ONLY_RE = re.compile(r"[A-Za-z][A-Za-z0-9._-]{0,31}")
_AUTH_CONT_PARAM_KEYS = frozenset({
    "response",
    "nonce",
    "cnonce",
    "opaque",
    "username",
    "realm",
    "uri",
    "qop",
    "nc",
    "algorithm",
    "userhash",
    "credential",
    "signedheaders",
    "signature",
    "oauth_consumer_key",
    "oauth_token",
    "oauth_signature",
    "oauth_signature_method",
    "oauth_timestamp",
    "oauth_nonce",
    "oauth_version",
})
_WRAPPED_VAL_END_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_+=/~.%-\"'>\\"
)
_WRAPPED_CRED_SYM_CHARS = frozenset("0123456789_+=/~%")
_STRUCTURED_KEY_PREFIX_RE = re.compile(
    r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}:(?=\s|$)"
)
_AUTH_PARAM_EQ_HEAD_RE = re.compile(
    r"[A-Za-z_][A-Za-z0-9_-]{0,63}=[^\s=,;)}\]>.!?:]"
)
_AUTH_PARAM_EQ_RE = re.compile(
    r"[\s,;][A-Za-z_][A-Za-z0-9_-]{0,63}=[^\s=,;)}\]>.!?:]"
)
_RFC_DATE_TOKEN_RE = re.compile(
    r"(?i)(?:"
    r"mon|tue|wed|thu|fri|sat|sun|jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec"
    r"|[0-9]{1,2}-(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)-[0-9]{2,4}"
    r"|[0-9]{1,2}|[0-9]{4}|[0-9]{1,2}:[0-9]{2}:[0-9]{2}|gmt|utc"
    r")[,;]?"
)
_EMPTY_DELIM_COOKIE_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}=[;,]")
_SQL_AND_CLI_STOP_WORDS = frozenset({
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "CREATE",
    "DROP",
    "ALTER",
    "WITH",
    "FROM",
    "WHERE",
    "BEGIN",
    "COMMIT",
    "ROLLBACK",
    "EXPLAIN",
})
_SHORT_PROSE_STOP_WORDS = frozenset({
    "the",
    "and",
    "for",
    "with",
    "from",
    "into",
    "that",
    "this",
    "when",
    "then",
    "else",
    "curl",
    "wget",
    "http",
    "https",
    "python",
    "python3",
    "node",
    "bash",
    "sh",
    "sudo",
    "ssh",
    "git",
    "at",
    "in",
    "on",
    "to",
    "of",
    "by",
    "as",
    "or",
    "if",
    "is",
    "no",
    "not",
    "all",
    "see",
    "run",
    "hi",
})
_HTTP_METHOD_WORDS = frozenset({
    "GET",
    "POST",
    "PUT",
    "PATCH",
    "DELETE",
    "HEAD",
    "OPTIONS",
    "CONNECT",
    "TRACE",
})
_HTTP_PROTO_PREFIX_RE = re.compile(r"HTTP/[0-9](?:\.[0-9]+)?(?=\s|$)")
_HTTP_STATUS_LINE_RE = re.compile(r"[1-5][0-9]{2}\s+[A-Z][A-Za-z-]{2,}")
_HTTP_STATUS_CODE_RE = re.compile(r"[1-5][0-9]{2}")
# A field after an HTTP status line (see `_http_status_line_after`): its name,
# and its value unless that is a redaction marker.
_HTTP_STATUS_LINE_FIELD_RE = re.compile(
    r"([A-Za-z_][A-Za-z0-9_-]{0,63})="
    r"(?:\[REDACTED\]|([A-Za-z0-9._~+/-]{1,256}))"
)
# The words of the reason phrases that a status line may end in (`401
# Unauthorized`, `404 Not Found`), in lower case. Any other word there may be
# a part of a wrapped cookie value (see `_http_status_line_after`).
_HTTP_REASON_WORDS = frozenset(
    word
    for phrase in (
        "continue switching protocols processing early hints ok created",
        "accepted non-authoritative information no content reset partial",
        "multi-status already reported im used multiple choices moved",
        "permanently temporarily found see other not modified use proxy",
        "temporary permanent redirect bad request unauthorized payment",
        "required forbidden method allowed acceptable authentication",
        "timeout time-out conflict gone length precondition failed payload",
        "content entity too large uri request-uri long unsupported media",
        "type range requested satisfiable expectation misdirected",
        "unprocessable locked dependency early upgrade many requests header",
        "fields unavailable for legal reasons internal server error",
        "implemented gateway service version supported http variant also",
        "negotiates insufficient storage loop detected extended network",
        "connection established",
    )
    for word in phrase.split()
)
_COMMON_PROSE_LEAD_WORDS = frozenset({
    "failed",
    "error",
    "request",
    "response",
    "unable",
    "cannot",
    "could",
    "timeout",
    "timed",
    "retrying",
    "retry",
    "connecting",
    "connected",
    "connection",
    "received",
    "sending",
    "expected",
    "invalid",
    "missing",
    "unknown",
    "unexpected",
    "warning",
    "notice",
    "starting",
    "stopped",
    "finished",
    "completed",
    "calling",
    "during",
    "after",
    "before",
    "while",
    "please",
    "check",
    "verify",
    "see",
    "note",
    "details",
    "reason",
    "cause",
    "server",
    "client",
    "upstream",
    "downstream",
    "network",
    "socket",
})


def _extract_auth_scheme(text: str, start: int, end: int) -> str:
  """Extracts the lowercased leading Authorization scheme token in O(1)."""
  s = start
  while s < end and _is_horiz_ws(text[s]):
    s += 1
  e = s
  limit = min(end, s + 32)
  while e < limit and not _is_horiz_ws(text[e]) and text[e] not in "\r\n":
    e += 1
  return text[s:e].lower()


def _looks_like_wrapped_cred_fragment(tok: str) -> bool:
  """True when a leading continuation token looks like a split credential fragment."""
  n = len(tok)
  if n >= 20:
    return True
  has_upper_after_first = False
  has_lower = False
  all_upper_alpha = True
  has_dot_or_dash = False
  for i, ch in enumerate(tok):
    if ch in _WRAPPED_CRED_SYM_CHARS:
      return True
    if ch in ".-":
      has_dot_or_dash = True
      all_upper_alpha = False
    elif "a" <= ch <= "z":
      has_lower = True
      all_upper_alpha = False
    elif "A" <= ch <= "Z":
      if i > 0:
        has_upper_after_first = True
    else:
      all_upper_alpha = False
  if all_upper_alpha and n >= 8:
    return True
  if has_upper_after_first and has_lower:
    return True
  if has_dot_or_dash and n >= 12:
    return True
  return False
_DIAG_STOP_KEYS = frozenset({
    "status",
    "code",
    "error",
    "err",
    "msg",
    "message",
    "reason",
    "level",
    "detail",
    "details",
    "trace_id",
    "request_id",
    "span_id",
    "session_id",
    "user_id",
    "method",
    "path",
    "url",
    "host",
    "retry",
    "attempt",
    "timeout",
    "duration",
    "latency",
    "ratio",
})
_KNOWN_HTTP_AUTH_SCHEMES = frozenset({
    "bearer",
    "basic",
    "digest",
    "oauth",
    "vapid",
    "aws4",
    "aws4-hmac-sha256",
    "signature",
    "hawk",
    "token",
    "apikey",
    "api-key",
    "ntlm",
    "negotiate",
    "hoba",
    "mutual",
    "scram-sha-1",
    "scram-sha-256",
})
_BARE_AUTH_SAFE_NUMERIC_KEYS = frozenset({
    "requests",
    "status",
    "status_code",
    "retries",
    "retry",
    "attempt",
    "latency_ms",
    "duration_ms",
    "elapsed_ms",
    "bytes",
    "count",
    "rows",
    "code",
    "rc",
    "exit_code",
})
_CLAMP_SAFE_HTTP_CODE_KEYS = frozenset({
    "status",
    "status_code",
    "code",
})
_CLAMP_SAFE_ID_KEYS = frozenset({
    "request_id",
    "trace_id",
    "span_id",
})
_EXACT_REDACTED_TOKEN_RE = re.compile(r"\[REDACTED(?::[a-z0-9-]+)?\]")
_UUID_ID_VAL_RE = re.compile(
    r"(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
)
_REQ_ID_VAL_RE = re.compile(
    r"(?i)req[-_](?:"
    r"[0-9]{1,20}"
    r"|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    r"|(?=[0-9]{0,31}[a-f])[0-9a-f]{8,32}"
    r")"
)
_WRAPPED_DIAG_QUOTED_MSG_KEYS = frozenset({
    "err",
    "error",
    "msg",
    "message",
    "reason",
    "detail",
    "details",
})
_SAFE_DIAG_HTTP_METHODS = frozenset({
    "GET",
    "POST",
    "PUT",
    "PATCH",
    "DELETE",
    "HEAD",
    "OPTIONS",
    "CONNECT",
    "TRACE",
})
_SAFE_DIAG_LOG_LEVELS = frozenset({
    "TRACE",
    "DEBUG",
    "INFO",
    "NOTICE",
    "WARN",
    "WARNING",
    "ERROR",
    "ERR",
    "CRITICAL",
    "CRIT",
    "FATAL",
    "ALERT",
    "EMERG",
    "EMERGENCY",
    "SEVERE",
    "OFF",
})
_SAFE_DIAG_DURATION_KEYS = frozenset({
    "timeout",
    "duration",
    "latency",
})
_SAFE_DIAG_EXTENDED_KEYS = frozenset({
    "method",
    "path",
    "host",
    "level",
    "user_id",
    "timeout",
    "duration",
    "latency",
    "ratio",
})
_SAFE_DIAG_DURATION_VAL_RE = re.compile(
    r"(?i)(?:[0-9]{1,9}(?:\.[0-9]{1,6})?|\.[0-9]{1,6})(?:ns|us|µs|ms|s|m|h)?"
)
_SAFE_DIAG_USER_ID_VAL_RE = re.compile(r"[0-9]{1,20}")
_DECIMAL_RATIO_VAL_RE = re.compile(r"(?:[0-9]{1,9}(?:\.[0-9]{1,6})?|\.[0-9]{1,6})")
_SAFE_DIAG_SECRET_PREFIXES: tuple[str, ...] = (
    "sk_",
    "sk-",
    "pk_",
    "pk-",
    "ghp_",
    "ghp-",
    "gho_",
    "gho-",
    "ghu_",
    "ghu-",
    "ghs_",
    "ghs-",
    "ghr_",
    "ghr-",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "ya29.",
    "aiza",
    "akia",
    "asia",
    "eyj",
)
_SAFE_DIAG_PATH_SENSITIVE_SUBSTRS: tuple[str, ...] = (
    "secret",
    "token",
    "apikey",
    "api_key",
    "api-key",
    "passwd",
    "password",
    "cookie",
    "bearer",
    "session",
    "credential",
)
_SAFE_DIAG_HOST_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?")
_SAFE_DIAG_PATH_ALLOWED_RE = re.compile(r"/[A-Za-z0-9/._-]{0,127}")
_SAFE_DIAG_TOKEN_ROUTE_WORDS = frozenset({
    "reset",
    "verify",
    "confirm",
    "invite",
    "magic",
    "activate",
    "otp",
    "pin",
    "token",
    "code",
})
_SAFE_DIAG_QUOTED_UPPER_WORDS = frozenset({
    # Canonical gRPC status names
    "OK",
    "CANCELLED",
    "UNKNOWN",
    "INVALID_ARGUMENT",
    "DEADLINE_EXCEEDED",
    "NOT_FOUND",
    "ALREADY_EXISTS",
    "PERMISSION_DENIED",
    "RESOURCE_EXHAUSTED",
    "FAILED_PRECONDITION",
    "ABORTED",
    "OUT_OF_RANGE",
    "UNIMPLEMENTED",
    "INTERNAL",
    "UNAVAILABLE",
    "DATA_LOSS",
    "UNAUTHENTICATED",
    # Common HTTP status names
    "UNAUTHORIZED",
    "FORBIDDEN",
    "RATE_LIMITED",
    "BAD_GATEWAY",
    "BAD_REQUEST",
    "CONFLICT",
    "TOO_MANY_REQUESTS",
    "SERVICE_UNAVAILABLE",
    "GATEWAY_TIMEOUT",
})
_SAFE_QUOTED_MSG_COLON_LABELS = frozenset({
    "error",
    "err",
    "warning",
    "warn",
    "info",
    "reason",
    "detail",
    "details",
    "cause",
    "status",
    "code",
    "note",
    "http",
    "grpc",
    "rpc",
    "retry",
    "timeout",
    "upstream",
    "downstream",
    "request",
    "response",
    "host",
})
_HEX_TRACE_ID_VAL_RE = re.compile(r"(?i)[0-9a-f]{16}(?:[0-9a-f]{16})?")
_HEX_SPAN_ID_VAL_RE = re.compile(r"(?i)[0-9a-f]{16}")
_DIAG_KV_KEY_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_.-]{0,63})=")
_DIAG_KV_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}")
# The name of a cookie pair with whitespace around its `=` or after
# cookie flags (`1PSID = ...`, `Secure 1PSID=...`): as `_DIAG_KV_NAME_RE`,
# but it may start with a digit, as a cookie name may.
_SPACED_COOKIE_NAME_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}")
_LONE_CRED_TRAIL_PUNCT = ",;)}]>.!?:\"'`\\"
_LONE_CRED_CLOSING_PUNCT = frozenset(")}]>.\"'!?:")


_MAX_REDACTED_MARKER_LEN = 80


def _strip_trailing_cred_punct_end(text: str, start: int, end: int) -> int:
  """Trims trailing wrapper/sentence punctuation and escape backslashes from [start, end)."""
  pos = end
  while pos > start and text[pos - 1] in _LONE_CRED_TRAIL_PUNCT:
    if text[pos - 1] == "]":
      lo = max(start, pos - _MAX_REDACTED_MARKER_LEN)
      open_b = text.rfind("[REDACTED", lo, pos)
      if open_b != -1 and _REDACTED_VALUE_RE.fullmatch(text, open_b, pos):
        break
    pos -= 1
  return pos


_BEARER_BASIC_WRAPPED_RE = re.compile(
    rf"(?i)(Bearer|Basic)(?:{_HORIZ_WS_RE_CLASS}|[\r\n])+(?:{_BEARER_BASIC_VAL_BODY})"
)


def _match_diag_kv_prefix(
    text: str, pos: int, limit: int, closer: str = ""
) -> str | None:
  """Returns lowercased key if `pos` starts a real `key=val` field, else None.

  Distinguishes real key=val assignments (including quoted values like
  `err="bad"`, `err=""`, `err="bad\\"`, `ratio=.5`) from Base64 tokens padded
  with trailing `=` or `==` followed by enclosing/sentence punctuation or
  escape backslashes (e.g. `=.`, `=."`, `=.)`, `=...`, `=!`, `=?`, `=:`,
  `=,`, `=;`, `=>`, `=\\"`, `=\\'`, `=\\\\"`). Runs in O(1) time.
  """
  m = _DIAG_KV_KEY_RE.match(text, pos, min(limit, pos + 65))
  if m is None:
    return None
  eq_end = m.end()
  if (
      eq_end >= limit
      or text[eq_end] == "="
      or _is_horiz_ws(text[eq_end])
      or text[eq_end] in "\r\n"
  ):
    return None
  tok_limit = min(limit, eq_end + 64)
  tok_end = eq_end
  while (
      tok_end < tok_limit
      and not _is_horiz_ws(text[tok_end])
      and text[tok_end] not in "\r\n"
  ):
    tok_end += 1
  tail = text[eq_end:tok_end]
  if closer:
    if len(closer) == 1:
      k = 0
      while k < len(tail):
        if tail[k] == "\\" and k + 1 < len(tail):
          k += 2
          continue
        if tail[k] == closer:
          tail = tail[:k]
          break
        k += 1
    else:
      c_idx = tail.find(closer)
      if c_idx != -1:
        tail = tail[:c_idx]
  if not tail:
    return None
  for empty_q in ('""', "''", '\\"\\"', "\\'\\'"):
    if tail.startswith(empty_q):
      rest = tail[len(empty_q) :].rstrip(",;)}]>.!?:")
      if not rest:
        return m.group(1).lower()
  if _strip_trailing_cred_punct_end(tail, 0, len(tail)) == 0:
    return None
  return m.group(1).lower()


def _is_spaced_pair_stop_field_at(
    text: str, pos: int, limit: int, closer: str = ""
) -> bool:
  """True when `text[pos:limit]` starts with a diagnostic stop field that
  ends a spaced cookie value (`status=200`, the lowercase diagnostic key
  `path=/api/v1`, or `Path=/`). Any other spelling of that key (`Path=`,
  `PATH=`, `pAtH=`) with a value other than `/` fails the request cookie
  bounds, so it stays inside the value. Runs in O(1) time."""
  if _match_diag_kv_prefix(text, pos, limit, closer) not in _DIAG_STOP_KEYS:
    return False
  if not _is_cookie_path_attr_at(text, pos, limit):
    return True
  v = pos + 5
  if v >= limit or text[v] != "/":
    return False
  v += 1
  return (
      v >= limit
      or text[v] in ";,\r\n"
      or _is_horiz_ws(text[v])
      or bool(closer and text.startswith(closer, v))
  )


def _is_spaced_cookie_pair_at(text: str, pos: int, limit: int) -> bool:
  """True when `text[pos:limit]` starts with a `name=` pair with horizontal
  whitespace before its value or before its `=` (e.g. `session= Canary77`,
  `session =Canary77`, `session = Canary77`), which `_match_diag_kv_prefix`
  deliberately rejects. Cookie attribute names match too (`SameSite =x`,
  `Path = /billing`), so a spaced attribute value is redacted like any other
  spaced value. An empty pair followed by a diagnostic field
  (`empty= status=401`) is not a spaced value, while one followed by any other
  pair (`empty= otp=987654`, `empty= Path=/billing`) is. Runs in O(1) time
  (bounded key and whitespace scans)."""
  m = _SPACED_COOKIE_NAME_RE.match(text, pos, min(limit, pos + 64))
  if m is None:
    return False
  eq = m.end()
  ws_stop = min(limit, eq + 64)
  while eq < ws_stop and _is_horiz_ws(text[eq]):
    eq += 1
  if eq >= limit or text[eq] != "=":
    return False
  v = eq + 1
  if eq == m.end() and (v >= limit or not _is_horiz_ws(text[v])):
    return False
  ws_stop = min(limit, v + 64)
  while v < ws_stop and _is_horiz_ws(text[v]):
    v += 1
  return (
      v < limit
      and text[v] not in ";,=\r\n"
      and not _is_spaced_pair_stop_field_at(text, v, limit)
  )


_BARE_COOKIE_VALUE_LINE_RE = re.compile(
    rf"[!#$%&*+\-./^_~0-9A-Za-z]{{1,512}}[,;]?{_HORIZ_WS_RE_CLASS}{{0,64}}"
)
_ASCII_ALNUM_RE = re.compile(r"[0-9A-Za-z]")


def _is_bare_cookie_value_line(text: str, pos: int, limit: int) -> bool:
  """True when `text[pos:limit]`, the rest of a line, is one cookie value
  token of at most 512 characters with a letter or digit in it, and maybe
  a `,` or `;` after it (`TestVal555`, `dGVzdA/x+y,`). Whitespace, `=`,
  `:`, quotes, and brackets rule it out, so no diagnostic field, header,
  log line, or prose matches. Runs in O(1) time."""
  m = _BARE_COOKIE_VALUE_LINE_RE.match(text, pos, limit)
  return (
      m is not None
      and m.end() == limit
      and _ASCII_ALNUM_RE.search(text, pos, limit) is not None
  )


_HORIZ_WS_RUN_RE = re.compile(rf"{_HORIZ_WS_RE_CLASS}*")
_HORIZ_WS_OR_ESCAPE_RUN_RE = re.compile(
    rf"(?:{_HORIZ_WS_RE_CLASS}|\\[rnt])*"
)


def _uni_sep_header_name_before_value(
    text: str, floor: int, sep_at: int, end: int
) -> int:
  """Where the sensitive header name starts whose name and colon end the
  run of a header value from `floor` to the line separator at `sep_at`
  (U+2028 or U+2029), when that name starts the run or follows a `;`/`,`
  or whitespace (`a=1; X-Api-Key:`) and the run after that separator,
  before `end`, may be that name's value: it starts, after any horizontal
  whitespace, with text that is neither another separator nor the start
  of a header of its own (`k`, not `Accept: */*`). Otherwise -1. A cookie
  header name (`a=1; Cookie:`) counts too, though its value may go on
  with its cookie list past more separators (see where the caller reads
  one). Runs in O(sep_at - floor) time plus the whitespace after the
  separator.
  """
  e = sep_at
  while e > floor and _is_horiz_ws(text[e - 1]):
    e -= 1
  if e <= floor or text[e - 1] != ":":
    return -1
  m = _INLINE_SENSITIVE_HDR_RE.search(text, max(floor, e - 64), e)
  while m is not None and m.end() != e:
    m = _INLINE_SENSITIVE_HDR_RE.search(text, m.end(), e)
  if m is None:
    return -1
  h = m.start()
  if h > floor and not (text[h - 1] in ";," or _is_horiz_ws(text[h - 1])):
    return -1
  v = sep_at + 1
  while v < end and _is_horiz_ws(text[v]):
    v += 1
  if v >= end or text[v] in "\r\n\u2028\u2029":
    return -1
  if _HTTP_HEADER_LINE_RE.match(
      text, v, end
  ) or _INLINE_SENSITIVE_HDR_RE.match(text, v, end):
    return -1
  return h


def _ends_in_inline_header_name(text: str, start: int, end: int) -> bool:
  """True when `text[start:end]`, before trailing horizontal whitespace,
  ends in a sensitive header name and its colon, whether the name follows
  the start, a `;`/`,` or whitespace (`b=1; X-Auth-Token:`) or another
  value character (`b=X-Auth-Token:`): the scan reads either as a header
  whose value comes after it. Runs in O(end - start) time, and reads at
  most 64 characters before that whitespace."""
  e = end
  while e > start and _is_horiz_ws(text[e - 1]):
    e -= 1
  if e <= start or text[e - 1] != ":":
    return False
  m = _INLINE_SENSITIVE_HDR_RE.search(text, max(start, e - 64), e)
  while m is not None and m.end() != e:
    m = _INLINE_SENSITIVE_HDR_RE.search(text, m.end(), e)
  return m is not None


def _has_run_ending_in_header_name(text: str, start: int, end: int) -> bool:
  """True when a run of `text[start:end]` up to a line or paragraph
  separator (U+2028, U+2029) or up to `end` ends in a sensitive header name
  (see `_ends_in_inline_header_name`): `; b=1; X-Auth-Token:` does, and so
  does `; b=authorization:`, U+2029, `k`, whose name has its value after
  the separator. Runs in O(end - start) time."""
  p = start
  n28 = text.find("\u2028", start, end)
  n29 = text.find("\u2029", start, end)
  while True:
    e = end
    if n28 != -1:
      e = n28
    if n29 != -1 and n29 < e:
      e = n29
    if _ends_in_inline_header_name(text, p, e):
      return True
    if e >= end:
      return False
    p = e + 1
    if e == n28:
      n28 = text.find("\u2028", p, end)
    if e == n29:
      n29 = text.find("\u2029", p, end)


def _uni_sep_run_ends_in_header_name(
    text: str,
    sep: int,
    stop: int,
    cache: dict,
    memo: dict[tuple[int, int], bool],
) -> bool:
  """True when the run after the line or paragraph separator at `sep`
  (U+2028, U+2029), after more such separators and horizontal whitespace,
  up to the next separator or `stop`, ends in a sensitive header name (see
  `_ends_in_inline_header_name`), as `Secure, X-Api-Key:` does between
  separators. `cache` is the scan's cache of separator positions (see
  `_find_line_sep_cached`), and `memo` maps separators and `stop` to
  answers: each separator in a run of separators and horizontal
  whitespace gets the answer of the first one, as all of them come before
  the same run, so the calls for the separators of such a run read it
  once. Runs in O(length of the runs it reads) time."""
  read: list[tuple[int, int]] = []
  ans = None
  p = sep
  while True:
    key = (p, stop)
    ans = memo.get(key)
    if ans is not None:
      break
    read.append(key)
    p += 1
    while p < stop and _is_horiz_ws(text[p]):
      p += 1
    if p >= stop or text[p] not in "\u2028\u2029":
      break
  if ans is None:
    e = stop
    for ch in "\u2028\u2029":
      at = _find_line_sep_cached(text, ch, p, e, cache)
      if at != -1:
        e = at
    ans = _ends_in_inline_header_name(text, p, e)
  for key in read:
    memo[key] = ans
  return ans


def _inline_header_value_wraps(
    text: str, pos: int, limit: int, outer_limit: int = -1
) -> bool:
  """True when a sensitive header name (`X-Api-Key:`) starts at `pos` and
  only horizontal whitespace follows it before `limit`, the end of its
  line, so its value is on the next line. A blank next line, the end of the
  text or of the caller's region (`outer_limit`, the text end when -1), or
  a next line that starts another header (`Authorization: ...`) leaves the
  name without a value, so the result is False there. Nothing at or after
  `outer_limit` is read. Costs the whitespace runs on each side of the line
  break."""
  stop = len(text) if outer_limit < 0 else outer_limit
  hm = _INLINE_SENSITIVE_HDR_RE.match(text, pos, limit)
  if hm is None:
    return False
  if _HORIZ_WS_RUN_RE.match(text, hm.end(), limit).end() < limit:
    return False
  if limit >= stop:
    return False
  v = _HORIZ_WS_RUN_RE.match(text, limit, stop).end()
  if v >= stop or text[v] not in "\r\n":
    return False
  nl = v + (2 if text.startswith("\r\n", v, stop) else 1)
  nl = _HORIZ_WS_OR_ESCAPE_RUN_RE.match(text, nl, stop).end()
  if nl >= stop or text[nl] in "\r\n":
    return False
  return not (
      _HTTP_HEADER_LINE_RE.match(text, nl, stop)
      or _INLINE_SENSITIVE_HDR_RE.match(text, nl, stop)
  )


def _wrapped_line_inline_header_cut(
    text: str,
    line_s: int,
    line_e: int,
    outer_limit: int = -1,
    *,
    delims: str = ";,",
) -> int:
  """Returns where a wrapped cookie line `text[line_s:line_e]` ends before a
  sensitive header name that ends the line with its value on the next line
  (`; a=1; X-Api-Key:`), without the `delims` and whitespace before that
  name, or -1. The name must follow the line start, one of `delims` or
  whitespace. The result is `line_s` when only delimiters and whitespace
  come before the name (`; X-Api-Key:`). The next line is read only before
  `outer_limit` (see `_inline_header_value_wraps`). Reads back from the
  end of the line, so many values on one line that all run to its end do
  not each read the line: runs in O(1) time plus the runs of whitespace
  and delimiters around that name.
  """
  e = line_e
  while e > line_s and _is_horiz_ws(text[e - 1]):
    e -= 1
  if e <= line_s or text[e - 1] != ":":
    return -1
  h = e - 1
  while h > line_s and _is_horiz_ws(text[h - 1]):
    h -= 1
  name_floor = max(line_s, h - _MAX_INLINE_SENSITIVE_HDR_NAME)
  while h > name_floor and _INLINE_HDR_NAME_CHAR_RE.match(text, h - 1):
    h -= 1
  # The name starts where its run of name characters does, so a longer run
  # (`my-X-Api-Key:`) does not match.
  m = _INLINE_SENSITIVE_HDR_RE.match(text, h, e)
  if m is None or m.end() != e:
    return -1
  if h > line_s and not (text[h - 1] in delims or _is_horiz_ws(text[h - 1])):
    return -1
  if not _inline_header_value_wraps(text, h, line_e, outer_limit):
    return -1
  while h > line_s and (text[h - 1] in delims or _is_horiz_ws(text[h - 1])):
    h -= 1
  return h


def _value_end_before_header_name(text: str, start: int, end: int) -> int:
  """Returns `end`, where a cookie value from `start` on ends, or when that is
  within or right after a sensitive header name that a line or paragraph
  separator (U+2028, U+2029) comes before (`; otp=...`, a separator,
  `X-Api-Key` and then `: ...`), where the text before that name ends, without
  the separators, whitespace, `;` and `,` there. A mask up to `end` would hide
  the name and leave the value of that header readable. Runs in O(1) time plus
  the run of separators and whitespace before the name."""
  h = end
  floor = max(start, end - _MAX_INLINE_SENSITIVE_HDR_NAME)
  while h > floor and _INLINE_HDR_NAME_CHAR_RE.match(text, h - 1):
    h -= 1
  m = _INLINE_SENSITIVE_HDR_RE.match(text, h)
  if m is None or m.end() <= end:
    return end
  k = h
  while k > start and _is_horiz_ws(text[k - 1]):
    k -= 1
  if k <= start or text[k - 1] not in "\u2028\u2029":
    return end
  while k > start and (
      text[k - 1] in "\u2028\u2029;," or _is_horiz_ws(text[k - 1])
  ):
    k -= 1
  return k if k > start else end


def _wrapped_line_inline_cookie_cut(
    text: str, line_s: int, line_e: int
) -> int:
  """Returns where a wrapped `Set-Cookie` line `text[line_s:line_e]` ends
  before a request `Cookie:` header with its value on that line
  (`theme = light; Cookie: sid=1; Path=/users/1`), without the `;`/`,` and
  whitespace before that name, or -1. The name must follow the line start,
  a `;`/`,` or whitespace. That header then keeps the request attribute
  bounds, as on a single line. Runs in O(line_e - line_s) time.
  """
  m = _INLINE_SENSITIVE_HDR_RE.search(text, line_s, line_e)
  while m is not None:
    h = m.start()
    v = m.end()
    while v < line_e and _is_horiz_ws(text[v]):
      v += 1
    if (
        v < line_e
        and m.group(0)[:-1].strip().lower() == "cookie"
        and (h == line_s or text[h - 1] in ";," or _is_horiz_ws(text[h - 1]))
    ):
      while h > line_s and (text[h - 1] in ";," or _is_horiz_ws(text[h - 1])):
        h -= 1
      return h
    m = _INLINE_SENSITIVE_HDR_RE.search(text, m.end(), line_e)
  return -1


def _wrapped_line_ends_in_glued_header_name(
    text: str, line_s: int, line_e: int
) -> bool:
  """True when a wrapped cookie line `text[line_s:line_e]` ends in a
  sensitive header name that follows another value character (`a=Cookie:`,
  `a=1/X-Api-Key:`). Such a name starts no header of its own (see
  `_wrapped_line_inline_header_cut`), so it stays in the cookie value with
  its colon, and so does its value on the next line, if any. Runs in
  O(line_e - line_s) time.
  """
  e = line_e
  while e > line_s and _is_horiz_ws(text[e - 1]):
    e -= 1
  if e <= line_s or text[e - 1] != ":":
    return False
  m = _INLINE_SENSITIVE_HDR_RE.search(text, line_s, e)
  while m is not None and m.end() != e:
    m = _INLINE_SENSITIVE_HDR_RE.search(text, m.end(), e)
  if m is None:
    return False
  h = m.start()
  return not (
      h == line_s or text[h - 1] in ";," or _is_horiz_ws(text[h - 1])
  )


def _next_line_ends_in_inline_header_name(
    text: str, pos: int, limit: int
) -> bool:
  """True when the line after the line end `pos` (before `limit`) ends in a
  sensitive header name whose value is on the line after it (see
  `_wrapped_line_inline_header_cut`). A cookie value that took that line in
  would be joined to it in the redacted text, and a later pass would read
  the name inside the joined line instead. Runs in O(length of that line)
  time.
  """
  p = pos
  while p < limit and _is_horiz_ws(text[p]):
    p += 1
  if p >= limit or text[p] not in "\r\n":
    return False
  p += 2 if text.startswith("\r\n", p) else 1
  line_e = min(_line_stop(text, p), limit)
  return _wrapped_line_inline_header_cut(text, p, line_e, limit) != -1


def _line_starts_with_delim(text: str, line_s: int, line_e: int) -> bool:
  """True when `text[line_s:line_e]` starts with `;` or `,` after any
  horizontal whitespace (`; Path=/`). Runs in O(line_e - line_s) time."""
  p = line_s
  while p < line_e and _is_horiz_ws(text[p]):
    p += 1
  return p < line_e and text[p] in ";,"


def _next_line_may_run_on(text: str, pos: int, limit: int) -> bool:
  """True when the line after the line end `pos` (before `limit`) may be
  more than one line's worth of a header value: it starts with `;` or `,`
  (`; Path=/`) or with a cookie attribute or flag name (`Secure`,
  `SameSite=Lax`), or it ends in a sensitive header name glued to the
  value before it (`a=1!Cookie:`), whose value is the line after it. Runs
  in O(length of that line) time.
  """
  p = pos
  while p < limit and _is_horiz_ws(text[p]):
    p += 1
  if p >= limit or text[p] not in "\r\n":
    return False
  p += 2 if text.startswith("\r\n", p) else 1
  line_e = min(_line_stop(text, p), limit)
  return (
      _line_starts_with_delim(text, p, line_e)
      or _starts_with_cookie_attr_or_flag_name(text, p, line_e)
      or _wrapped_line_ends_in_glued_header_name(text, p, line_e)
  )


def _is_plain_wrapped_value_line(text: str, pos: int, limit: int) -> bool:
  """True when the line after the line end `pos` (before `limit`), the
  value of a sensitive header name that ends the line at `pos`, holds no
  sensitive header name with its colon (`X-Api-Key:`, also glued to a
  word, as in `w1Authorization:`), does not end in a colon when a line
  comes after it (`b=1 :`, `api_key:`), as the scan may read that line as
  the value of a label that ends this one, and the line after it, if any,
  holds one only at its start (`X-Api-Key: ...`), if at all, so the value
  is that one line. Runs in O(length of those two lines) time."""
  p = pos
  while p < limit and _is_horiz_ws(text[p]):
    p += 1
  if p >= limit or text[p] not in "\r\n":
    return False
  p += 2 if text.startswith("\r\n", p) else 1
  line_e = min(_line_stop(text, p), limit)
  if _SENSITIVE_HEADER_UNBOUNDED_RE.search(text, p, line_e) is not None:
    return False
  if line_e >= limit:
    return True
  e = line_e
  while e > p and _is_horiz_ws(text[e - 1]):
    e -= 1
  if e > p and text[e - 1] == ":":
    return False
  q = line_e + (2 if text.startswith("\r\n", line_e) else 1)
  q_e = min(_line_stop(text, q), limit)
  while q < q_e and _is_horiz_ws(text[q]):
    q += 1
  return (
      _SENSITIVE_HEADER_UNBOUNDED_RE.match(text, q, q_e) is not None
      or _SENSITIVE_HEADER_UNBOUNDED_RE.search(text, q, q_e) is None
  )


def _plain_wrapped_value_lines(
    text: str, pos: int, limit: int, memo: dict[tuple[int, int], bool]
) -> bool:
  """True when `_is_plain_wrapped_value_line(text, pos, limit)` holds, or
  when the line after the line end `pos` ends in a sensitive header name
  other than `Cookie:` or `Set-Cookie:` whose value is on the line after it,
  with text before that name and no other such name in it (`k2;
  X-Api-Key:`, see `_wrapped_line_inline_header_cut`), and the same holds
  at the end of that line: a chain of such lines, each the value of the
  name that ends the line before it. Lines are read before `limit`. `memo`
  keeps the answer for each line end read, so a chain is read once. Runs
  in O(length of the lines read) time."""
  key = (pos, limit)
  if key in memo:
    return memo[key]
  seen = []
  p = pos
  while True:
    seen.append((p, limit))
    q = p
    while q < limit and _is_horiz_ws(text[q]):
      q += 1
    result = False
    if q >= limit or text[q] not in "\r\n":
      break
    q += 2 if text.startswith("\r\n", q) else 1
    line_e = min(_line_stop(text, q), limit)
    cut = _wrapped_line_inline_header_cut(text, q, line_e, limit)
    name_at = cut
    while q < name_at < line_e and (
        text[name_at] in ";," or _is_horiz_ws(text[name_at])
    ):
      name_at += 1
    if (
        cut <= q
        or text[name_at : name_at + 10]
        .lower()
        .startswith(("cookie", "set-cookie"))
        or _SENSITIVE_HEADER_UNBOUNDED_RE.search(text, q, name_at) is not None
    ):
      result = _is_plain_wrapped_value_line(text, p, limit)
      break
    p = line_e
    if (p, limit) in memo:
      result = memo[(p, limit)]
      break
  for k in seen:
    memo[k] = result
  return result


def _inline_header_chain_cuts_cleanly(
    text: str, pos: int, limit: int, memo: dict[tuple[int, int], bool]
) -> bool:
  """True when cuts before the sensitive header names that end a chain of
  lines leave each line in the value of the header that the cut above it
  starts: the line after the line end `pos`, and the line after each line
  that ends in such a name with text before it (`b=2; X-Api-Key:`), may
  not run on past itself (see `_next_line_may_run_on`). Lines are read
  before `limit`. `memo` keeps the answer for each line end read, so a
  chain is read once. Runs in O(length of the lines read) time.
  """
  key = (pos, limit)
  if key in memo:
    return memo[key]
  seen = []
  p = pos
  result = True
  while True:
    seen.append((p, limit))
    if _next_line_may_run_on(text, p, limit):
      result = False
      break
    q = p
    while q < limit and _is_horiz_ws(text[q]):
      q += 1
    if q >= limit or text[q] not in "\r\n":
      break
    q += 2 if text.startswith("\r\n", q) else 1
    line_e = min(_line_stop(text, q), limit)
    if _wrapped_line_inline_header_cut(text, q, line_e, limit) == -1:
      break
    p = line_e
    if (p, limit) in memo:
      result = memo[(p, limit)]
      break
  for k in seen:
    memo[k] = result
  return result


def _inline_header_chain_runs_on(
    text: str, pos: int, limit: int, memo: dict[tuple[int, int], bool]
) -> bool:
  """True when a cut before a sensitive header name that ends the line at
  `pos` (`a=1 X-Api-Key:`) could leave a line that may run on (see
  `_next_line_may_run_on`) out of a value of one line: the line after `pos`,
  which the header at the cut takes, or the line after that one. While the
  line that header takes ends in such a name of its own (`b=2;
  Authorization:`), the same holds for the header there. A line that header
  takes that is already a redaction marker stands for all the lines it took
  on an earlier pass (`status=200` twice), so the line after the marker is
  not read. A value that keeps the name runs on as before. `memo` keeps the
  answer for each line end read, so a chain of such lines is read once. Runs
  in O(length of the lines read) time.
  """
  key = (pos, limit)
  if key in memo:
    return memo[key]
  seen = []
  p = pos
  result = False
  while True:
    seen.append((p, limit))
    if _next_line_may_run_on(text, p, limit):
      result = True
      break
    q = p
    while q < limit and _is_horiz_ws(text[q]):
      q += 1
    if q >= limit or text[q] not in "\r\n":
      break
    q += 2 if text.startswith("\r\n", q) else 1
    line_e = min(_line_stop(text, q), limit)
    if _wrapped_line_inline_header_cut(text, q, line_e, limit) <= q:
      result = not _is_already_redacted_val(
          text[q:line_e].strip()
      ) and _next_line_may_run_on(text, line_e, limit)
      break
    p = line_e
    if (p, limit) in memo:
      result = memo[(p, limit)]
      break
  for k in seen:
    memo[k] = result
  return result


def _spaced_cookie_pair_end(
    text: str, pos: int, limit: int, closer: str = "", outer_limit: int = -1
) -> tuple[int, int]:
  """Returns the end of the spaced value of the pair that
  `_is_spaced_cookie_pair_at(text, pos, limit)` accepted, and where that
  value would end before an inline sensitive header (or -1).

  Like a single-line cookie value, the value runs through whitespace-separated
  words (and `"..."` quoted runs) up to the next `;`, the end of the line, or a
  following diagnostic stop field such as `status=200`, so a later pass sees
  the same `name=[REDACTED]` boundary. The second end, without the `,` and
  whitespace before it, is set when the value ends in a sensitive header
  whose own value is on the next line before `outer_limit` (`theme= light,
  X-Api-Key:`; see `_inline_header_value_wraps`). Runs in O(len) time.
  """
  end = text.index("=", pos, limit) + 1
  first = True
  hdr_cut = -1
  while True:
    w = end
    while w < limit and _is_horiz_ws(text[w]):
      w += 1
    if w >= limit or text[w] == ";":
      return end, hdr_cut
    if not first and _is_spaced_pair_stop_field_at(text, w, limit, closer):
      return end, hdr_cut
    if hdr_cut == -1 and _inline_header_value_wraps(
        text, w, limit, outer_limit
    ):
      hdr_cut = end
      while hdr_cut > pos and (
          text[hdr_cut - 1] == "," or _is_horiz_ws(text[hdr_cut - 1])
      ):
        hdr_cut -= 1
    first = False
    end = w
    if text[end] == '"':
      q_end = text.find('"', end + 1, limit)
      end = limit if q_end == -1 else q_end + 1
    while end < limit and not _is_horiz_ws(text[end]) and text[end] != ";":
      end += 1


def _line_ends_with_spaced_cookie_value(
    text: str, line_s: int, line_e: int
) -> bool:
  """True when the last `;`-separated pair of `text[line_s:line_e]` is a
  spaced pair (`session = value`). On a whole cookie line that value runs to
  the end of the line, a stop field such as `Path=/` included. Runs in
  O(line_e - line_s) time."""
  seg = max(line_s, text.rfind(";", line_s, line_e) + 1)
  while seg < line_e and (text[seg] == "," or _is_horiz_ws(text[seg])):
    seg += 1
  return _is_spaced_cookie_pair_at(text, seg, line_e)


_BOUNDED_LINE_PREFIX_LOOKAHEAD = 272


def _match_log_prefix_bounded(text: str, pos: int, next_end: int) -> bool:
  """Bounded O(1) log-prefix check that refuses mid-token `$` matches at an artificial clip."""
  look_end = min(next_end, pos + _BOUNDED_LINE_PREFIX_LOOKAHEAD)
  m = _LOG_PREFIX_LINE_RE.match(text, pos, look_end)
  if m is None:
    return False
  if (
      look_end < next_end
      and m.end() == look_end
      and not (
          _is_horiz_ws(text[look_end]) or text[look_end] in "\r\n\u2028\u2029"
      )
  ):
    return False
  return True


def _is_sibling_http_header_line(
    text: str,
    pos: int,
    limit: int,
    next_indent: int,
    base_indent: int,
    header_re: re.Pattern[str],
    *,
    full_limit: int | None = None,
) -> bool:
  """True when `pos` begins a sibling HTTP header (including compact forms)."""
  if header_re.match(text, pos, limit) is not None:
    return True
  m_hdr = _HTTP_HEADER_LINE_RE.match(text, pos, limit)
  if m_hdr is not None:
    colon_idx = text.find(":", pos, m_hdr.end())
    if colon_idx != -1 and _is_row_or_camel_secret_label(
        _strip_horiz_ws(text[pos:colon_idx])
    ):
      return False
    return True
  if next_indent <= base_indent:
    m = _HTTP_COMPACT_HEADER_LINE_RE.match(text, pos, limit)
    if m is not None:
      real_lim = limit if full_limit is None else full_limit
      if (
          limit < real_lim
          and m.end() == limit
          and not (
              _is_horiz_ws(text[limit]) or text[limit] in "\r\n\u2028\u2029"
          )
      ):
        return False
      return True
  return False


_ROW_KNOWN_AUTH_SCHEMES = frozenset({
    "bearer",
    "basic",
    "token",
    "digest",
    "oauth",
    "bot",
    "apikey",
    "api-key",
    "key",
    "secret",
    "ssws",
    "negotiate",
    "ntlm",
    "hawk",
    "vapid",
    "hoba",
    "mutual",
    "scram-sha-256",
    "aws4-hmac-sha256",
})
_ROW_PROSE_SINGLE_WORDS = frozenset({
    "unconfigured",
    "unavailable",
    "unauthorized",
    "configuration",
    "authenticated",
    "authentication",
    "authorization",
    "unauthenticated",
    "placeholder",
    "unspecified",
    "none",
    "null",
    "empty",
    "unset",
    "missing",
    "omitted",
    "redacted",
    "unknown",
    "default",
    "example",
    "disabled",
    "pending",
    "invalid",
    "expired",
    "skipped",
    "ignored",
    "required",
    "optional",
    "forbidden",
    "denied",
    "failed",
    "error",
    "timeout",
    "ok",
    "yes",
    "no",
    "nil",
    "tbd",
    "err",
    "true",
    "false",
    "revoked",
    "configured",
    "retry",
    "retrying",
    "restricted",
    "docs",
    "accepted",
    "rejected",
    "blocked",
    "allowed",
    "granted",
    "refreshed",
    "rotated",
    "present",
    "absent",
    "cleared",
    "removed",
    "deleted",
    "provided",
    "supplied",
    "malformed",
    "corrupted",
    "expected",
    "detected",
    "verified",
    "validated",
    "expires",
    "todo",
    "authenticate",
    "please",
})
_ROW_PAST_TENSE_FOLLOW_WORDS = frozenset({
    "set",
    "rotated",
    "updated",
    "refreshed",
    "created",
    "deleted",
    "changed",
    "loaded",
    "parsed",
    "stored",
    "cached",
    "synced",
    "masked",
    "cleared",
    "checked",
    "verified",
    "validated",
    "generated",
    "disabled",
    "enabled",
    "removed",
    "replaced",
    "returned",
    "rejected",
    "accepted",
    "expected",
    "detected",
    "resolved",
    "triggered",
    "blocked",
    "skipped",
    "retried",
})
_ROW_PROSE_FOLLOW_WORDS = (
    frozenset({
        "is",
        "are",
        "was",
        "were",
        "be",
        "been",
        "must",
        "should",
        "shall",
        "would",
        "could",
        "can",
        "cannot",
        "may",
        "might",
        "does",
        "do",
        "did",
        "has",
        "have",
        "had",
        "will",
        "not",
        "missing",
        "expired",
        "invalid",
        "required",
        "configured",
        "unconfigured",
        "unset",
        "empty",
        "unavailable",
        "unauthorized",
        "revoked",
        "failed",
        "needed",
        "absent",
        "omitted",
        "header",
        "value",
        "field",
        "env",
        "variable",
        "parameter",
        "defaults",
    })
    | _ROW_PAST_TENSE_FOLLOW_WORDS
)
# Explicit 11+ char lowercase diagnostic prose adverbs/nouns allowed in
# `_line_has_later_cred_token` (covering both the 12-char lowercase floor and
# `_ROW_PROSE_LATER_WORDS`).
_ROW_LONG_PROSE_WORDS = _ROW_PROSE_SINGLE_WORDS | frozenset({
    "automatically",
    "successfully",
    "temporarily",
    "periodically",
    "documentation",
    "initialization",
})
# Ordinary non-secret diagnostic prose words allowed after a CamelCase or
# all-caps secret label follow-word (e.g. "SecretKey is required for startup",
# "AccessToken is expired at midnight", "GitHubToken was revoked recently",
# "SecretKey is short", "SecretKey is here", "AccessToken is next").
# Deliberately excludes password/credential words ("letmein", "password",
# "hunter", "admin", "secret", "token", "key", "session", etc.).
_ROW_PROSE_LATER_WORDS = (
    _ROW_PROSE_SINGLE_WORDS
    | _ROW_PROSE_FOLLOW_WORDS
    | _ROW_LONG_PROSE_WORDS
    | _SHORT_PROSE_STOP_WORDS
    | _COMMON_PROSE_LEAD_WORDS
    | frozenset({
        "found",
        "valid",
        "active",
        "inactive",
        "passed",
        "checked",
        "stored",
        "saved",
        "written",
        "read",
        "loaded",
        "unloaded",
        "parsed",
        "reset",
        "defined",
        "undefined",
        "available",
        "ready",
        "blank",
        "stale",
        "fresh",
        "being",
        "needs",
        "used",
        "unused",
        "logged",
        "supported",
        "unsupported",
        "encrypted",
        "decrypted",
        "signed",
        "unsigned",
        "cached",
        "masked",
        "hidden",
        "public",
        "private",
        "deprecated",
        "obsolete",
        "locked",
        "unlocked",
        "closed",
        "open",
        "opened",
        "broken",
        "correct",
        "incorrect",
        "wrong",
        "assigned",
        "unassigned",
        "allocated",
        "attached",
        "detached",
        "bound",
        "unbound",
        "matched",
        "mismatched",
        "trimmed",
        "truncated",
        "quoted",
        "unquoted",
        "encoded",
        "decoded",
        "escaped",
        "unescaped",
        "hashed",
        "salted",
        "updated",
        "reused",
        "shared",
        "scoped",
        "limited",
        "throttled",
        "enabled",
        "refresh",
        "rotate",
        "rotation",
        "configure",
        "update",
        "provide",
        "supply",
        "revoke",
        "enable",
        "disable",
        "started",
        "running",
        "succeeded",
        "fail",
        "short",
        "long",
        "here",
        "there",
        "next",
        "last",
        "first",
        "later",
        "again",
        "soon",
        "today",
        "tomorrow",
        "yesterday",
        "recently",
        "locally",
        "globally",
        "manually",
        "currently",
        "already",
        "still",
        "always",
        "never",
        "only",
        "also",
        "since",
        "until",
        "because",
        "tests",
        "about",
        "another",
        "between",
        "both",
        "code",
        "contact",
        "date",
        "days",
        "debug",
        "each",
        "either",
        "even",
        "ever",
        "every",
        "failure",
        "fields",
        "format",
        "headers",
        "hours",
        "info",
        "input",
        "just",
        "less",
        "manual",
        "many",
        "message",
        "minutes",
        "months",
        "more",
        "most",
        "neither",
        "once",
        "onto",
        "other",
        "output",
        "over",
        "parameters",
        "seconds",
        "setting",
        "settings",
        "some",
        "status",
        "success",
        "such",
        "support",
        "than",
        "these",
        "those",
        "through",
        "time",
        "trace",
        "under",
        "values",
        "variables",
        "very",
        "warn",
        "weeks",
        "where",
        "without",
        "years",
        "connect",
        "connected",
        "connecting",
        "connection",
        "validation",
        "operation",
        "completed",
        "initialized",
        "terminated",
        "finished",
        "aborted",
        "canceled",
        "cancelled",
        "handshake",
        "renewal",
        "refreshing",
        "rotating",
        "checking",
        "verifying",
        "validating",
        "loading",
        "parsing",
        "saving",
        "writing",
        "reading",
        "starting",
        "stopping",
        "closing",
        "opening",
    })
)
# Prepositions introducing an operational/environment noun object (e.g.
# `SecretKey is missing in sandbox`, `SecretKey was rotated by scheduler`).
# Excludes `with` (value-passing, e.g. `configured with cache`) and gates `to`
# separately via `_ROW_TO_PREP_PREV` so `set to sandbox` fails closed.
_ROW_PREPOSITIONS = frozenset({
    "in",
    "on",
    "at",
    "for",
    "from",
    "by",
    "during",
    "into",
    "onto",
    "of",
    "without",
    "via",
    "per",
    "under",
    "over",
    "between",
    "through",
    "after",
    "before",
    "until",
    "since",
    "about",
})
_ROW_TO_PREP_PREV = frozenset({
    "connect",
    "connected",
    "connecting",
    "failed",
    "unable",
})
_ROW_PREP_ARTICLES = frozenset({
    "the",
    "a",
    "an",
    "this",
    "that",
    "our",
    "its",
})
_ROW_PREP_MODIFIERS = frozenset({
    "local",
    "remote",
    "default",
    "production",
})
_ROW_COPULAR_VERBS = frozenset({
    "is",
    "are",
    "was",
    "were",
    "be",
    "been",
    "equals",
    "remains",
    "seems",
    "appears",
    "looks",
    "becomes",
})
_ROW_PREP_CLEAR_WORDS = frozenset({
    "use",
    "using",
    "try",
    "pass",
    "fallback",
    "give",
    "given",
    "supply",
    "supplied",
    "provide",
    "provided",
    "and",
    "or",
})
# Operational/environment/system nouns permitted ONLY inside a prepositional
# phrase (e.g. `in cache`, `in sandbox`, `from vault`, `for deployment`,
# `by scheduler`), kept separate from direct predicate values (`SecretKey is
# cache`, `SecretKey is sandbox`) so those fail closed.
_ROW_PREP_OBJ_NOUNS = frozenset({
    "sandbox",
    "cache",
    "vault",
    "keyring",
    "staging",
    "prod",
    "production",
    "deployment",
    "scheduler",
    "maintenance",
    "canary",
    "midnight",
    "startup",
    "shutdown",
    "bootstrap",
    "boot",
    "init",
    "runtime",
    "process",
    "cluster",
    "region",
    "kubernetes",
    "container",
    "pipeline",
    "service",
    "server",
    "worker",
    "console",
    "gateway",
    "proxy",
    "backend",
    "frontend",
    "database",
    "storage",
    "bucket",
    "queue",
    "broker",
    "router",
    "network",
    "browser",
    "client",
    "plugin",
    "module",
    "handler",
    "endpoint",
    "dashboard",
    "workflow",
    "namespace",
    "tenant",
    "account",
    "workspace",
    "folder",
    "directory",
    "path",
    "file",
    "line",
    "config",
    "manifest",
    "schema",
    "table",
    "dataset",
    "project",
    "team",
    "owner",
    "guide",
    "readme",
    "logs",
    "environment",
    "environments",
    "local",
    "remote",
    "pod",
    "node",
    "host",
    "buffer",
    "repo",
    "branch",
    "commit",
    "terminal",
    "agent",
    "retries",
    "backoff",
    "health",
    "readiness",
    "liveness",
    "restart",
    "rollout",
    "release",
    "build",
    "deploy",
    "upgrade",
    "migration",
    "audit",
    "monitor",
    "monitoring",
    "telemetry",
    "metrics",
    "alerts",
    "incident",
    "oncall",
    "report",
    "summary",
    "request",
    "response",
    "payload",
    "body",
    "context",
    "scope",
    "query",
    "job",
    "task",
    "step",
    "stage",
    "phase",
    "turn",
    "run",
    "check",
    "test",
    "suite",
    "probe",
})
# Explicit single-word status predicates allowed after a colon secret label
# (e.g. `TOKEN: expired`, `TOKEN: ok`, `TOKEN: none`) while treating bare nouns
# like `API_KEY: vault` or `DB_PASSWORD: staging` as secret values.
_ROW_COLON_LABEL_STATUS_WORDS = _ROW_PROSE_SINGLE_WORDS | frozenset({
    "expired",
    "missing",
    "required",
    "revoked",
    "invalid",
    "none",
    "null",
    "nil",
    "ok",
    "unset",
    "disabled",
    "enabled",
    "empty",
    "absent",
    "omitted",
    "unknown",
    "unavailable",
    "unauthorized",
    "unconfigured",
    "pending",
    "failed",
    "skipped",
    "passed",
    "valid",
    "active",
    "inactive",
    "rotated",
    "refreshed",
    "cleared",
    "removed",
    "deleted",
    "redacted",
    "masked",
    "true",
    "false",
    "yes",
    "no",
    "tbd",
    "todo",
    "placeholder",
    "optional",
    "default",
    "blank",
    "stale",
    "ready",
    "available",
    "denied",
    "forbidden",
    "rejected",
    "blocked",
    "accepted",
    "granted",
    "verified",
    "validated",
    "corrupted",
    "malformed",
    "timeout",
    "error",
    "err",
})
_ROW_PROSE_HYPHEN_WORDS = frozenset({
    "read-only",
    "read-write",
    "write-only",
    "in-use",
    "in-memory",
    "non-empty",
    "non-null",
    "up-to-date",
    "out-of-date",
    "self-signed",
    "rate-limited",
    "fail-open",
    "fail-closed",
    "long-lived",
    "short-lived",
    "built-in",
    "well-known",
    "opt-in",
    "opt-out",
    "end-to-end",
    "time-out",
    "back-off",
    "re-enabled",
    "re-issued",
    "pre-configured",
    "auto-rotated",
    "auto-refreshed",
    "single-use",
    "multi-use",
    "client-side",
    "server-side",
    "case-sensitive",
    "case-insensitive",
})
_ROW_CRED_SYMBOL_CHARS = frozenset("@$!%^&*+=~|/?")


def _is_symbol_or_dotted_cred(tok: str) -> bool:
  """True when `tok` contains alnum chars plus a credential symbol or inner dot
  (e.g. `p@ssword`, `foo.bar`), excluding benign hyphenated prose words."""
  if len(tok) < 3 or tok.lower() in _ROW_PROSE_HYPHEN_WORDS:
    return False
  has_alnum = False
  has_sym = False
  has_inner_dot = False
  n = len(tok)
  for idx, ch in enumerate(tok):
    if ch.isalnum():
      has_alnum = True
    elif ch in _ROW_CRED_SYMBOL_CHARS:
      has_sym = True
    elif (
        ch == "."
        and 0 < idx < n - 1
        and tok[idx - 1].isalnum()
        and tok[idx + 1].isalnum()
    ):
      has_inner_dot = True
  return has_alnum and (has_sym or has_inner_dot)


_ROW_SHORT_SECRET_LABELS = frozenset({
    "token",
    "tokens",
    "secret",
    "secrets",
    "key",
    "pass",
    "pwd",
    "password",
    "passwords",
    "passwd",
    "passphrase",
    "auth",
    "authorization",
    "jwt",
    "pat",
    "otp",
    "pin",
    "cookie",
    "bearer",
    "oauth",
    "apikey",
    "secretkey",
    "accesstoken",
    "refreshtoken",
    "idtoken",
    "privatekey",
    "accesskey",
    "signingkey",
    "clientsecret",
    "authtoken",
    "cred",
    "creds",
    "credential",
    "credentials",
    "session",
    "signing",
    "hmac",
    "salt",
    "hash",
    "seed",
})


_ROW_SHORT_3CHAR_PROSE_WORDS = frozenset({
    "but",
    "yet",
    "nor",
    "via",
    "per",
    "out",
    "off",
    "any",
    "its",
    "our",
    "you",
    "who",
    "how",
    "why",
    "now",
    "too",
    "use",
    "get",
    "set",
    "put",
    "add",
    "new",
    "old",
    "bad",
    "due",
    "low",
    "raw",
    "dev",
    "api",
})


_ROW_UNDERSCORE_SECRET_LABEL_PARTS = frozenset({
    "api",
    "app",
    "auth",
    "access",
    "refresh",
    "client",
    "secret",
    "private",
    "public",
    "signing",
    "session",
    "service",
    "account",
    "bearer",
    "oauth",
    "jwt",
    "token",
    "key",
    "pass",
    "password",
    "pwd",
    "pin",
    "otp",
    "pat",
    "cred",
    "creds",
    "credential",
    "credentials",
    "db",
    "gcp",
    "aws",
    "github",
    "google",
    "stripe",
    "slack",
    "ssh",
    "tls",
    "ssl",
    "hmac",
    "csrf",
    "xsrf",
    "cookie",
    "master",
    "root",
    "admin",
    "user",
    "id",
    "webhook",
    "encryption",
})


def _is_row_secret_label(tok: str) -> bool:
  """True when `tok` is a known all-caps secret-label identifier (e.g. TOKEN, PASSWORD, API_KEY).

  Excludes arbitrary or high-entropy all-caps tokens (e.g. ``ABCDEFGHIJKLTOKEN``,
  ``ABCDEF_GHIJKL_TOKEN``, ``MYSECRET_APIKEY``, ``XYZZY_TOKEN``) so they are
  handled as credentials.
  """
  if not tok or not all(("A" <= ch <= "Z") or ch == "_" for ch in tok):
    return False
  if not any("A" <= ch <= "Z" for ch in tok):
    return False
  low = tok.lower()
  if low in _ROW_SHORT_SECRET_LABELS:
    return True
  if "_" in tok:
    parts = low.split("_")
    if (
        2 <= len(parts) <= 3
        and all(part in _ROW_UNDERSCORE_SECRET_LABEL_PARTS for part in parts)
        and any(part in _ROW_SHORT_SECRET_LABELS for part in parts)
    ):
      return True
  return False


_CAMEL_WORD_SPLIT_RE = re.compile(
    r"OAuth|[A-Z]+(?=[A-Z][a-z])|[A-Z][a-z]+|[A-Z]+$"
)


def _is_camel_secret_label(tok: str) -> bool:
  """True when `tok` is a CamelCase compound of 2-3 known secret-label words
  (including uppercase acronym stems such as ``SecretKey``, ``ApiKey``,
  ``APIKey``, ``OAuthToken``, ``IDToken``, ``JWTToken``, ``DBPassword``)."""
  if not tok or len(tok) > 36 or not tok.isascii() or not tok.isalpha():
    return False
  if not tok[0].isupper() or tok.isupper() or tok.islower():
    return False
  parts = _CAMEL_WORD_SPLIT_RE.findall(tok)
  if not (2 <= len(parts) <= 3) or sum(len(p) for p in parts) != len(tok):
    return False
  low_parts = [p.lower() for p in parts]
  return all(p in _ROW_UNDERSCORE_SECRET_LABEL_PARTS for p in low_parts) and any(
      p in _ROW_SHORT_SECRET_LABELS for p in low_parts
  )


def _is_row_or_camel_secret_label(tok: str) -> bool:
  """True when `tok` is either an ALL-CAPS or CamelCase secret-label identifier."""
  return _is_row_secret_label(tok) or _is_camel_secret_label(tok)


def _is_bare_secret_label_line(text: str, start: int, end: int) -> bool:
  """True when `text[start:end]` is a standalone ALL-CAPS or CamelCase secret
  label (no trailing colon), optionally preceded by a list marker or followed by
  an inline `#` comment (e.g. `SecretKey`, `TOKEN`, `APIKey`, `- SecretKey`)."""
  p = start
  while p < end and _is_horiz_ws(text[p]):
    p += 1
  if p + 1 < end and text[p] in "-*+>|:" and _is_horiz_ws(text[p + 1]):
    p += 1
    while p < end and _is_horiz_ws(text[p]):
      p += 1
  if p >= end:
    return False
  tok_e = p
  while tok_e < end and not _is_horiz_ws(text[tok_e]):
    tok_e += 1
  if tok_e <= p or tok_e - p > 36:
    return False
  rem = tok_e
  while rem < end and _is_horiz_ws(text[rem]):
    rem += 1
  if rem < end and text[rem] != "#":
    return False
  return _is_row_or_camel_secret_label(text[p:tok_e])


def _is_bare_auth_scheme_line(text: str, start: int, end: int) -> bool:
  """True when `text[start:end]` is a bare known HTTP auth scheme line,
  allowing an optional leading list marker, optional trailing `:`, and optional
  inline `#` comment (e.g. `Bearer`, `Bearer # auth`, `- Bearer`, `Bearer:`)."""
  p = start
  while p < end and _is_horiz_ws(text[p]):
    p += 1
  if p + 1 < end and text[p] in "-*+>|:" and _is_horiz_ws(text[p + 1]):
    p += 1
    while p < end and _is_horiz_ws(text[p]):
      p += 1
  if p >= end:
    return False
  tok_e = p
  while tok_e < end and not _is_horiz_ws(text[tok_e]):
    tok_e += 1
  if tok_e <= p or tok_e - p > 33:
    return False
  has_colon = tok_e > p + 1 and text[tok_e - 1] == ":"
  tok = text[p : tok_e - 1] if has_colon else text[p:tok_e]
  if not (1 <= len(tok) <= 32):
    return False
  rem = tok_e
  while rem < end and _is_horiz_ws(text[rem]):
    rem += 1
  if not has_colon and rem < end and text[rem] == ":":
    rem += 1
    while rem < end and _is_horiz_ws(text[rem]):
      rem += 1
  if rem < end and text[rem] != "#":
    return False
  return (
      tok.lower() in _ROW_KNOWN_AUTH_SCHEMES
      or _is_known_http_auth_scheme(tok)
  )


_ENCLOSING_BRACKET_OPEN_FOR_CLOSE = {
    ")": "(",
    "]": "[",
    "}": "{",
    ">": "<",
}
_ARROW_OP_TOKENS = frozenset({"->", "=>", "~>", "<->", "<=>"})


def _ends_with_redacted_marker(text: str, floor: int, pos: int) -> bool:
  """True when `text[floor:pos]` ends with an exact `[REDACTED...]` marker."""
  if pos <= floor or text[pos - 1] != "]":
    return False
  lb = text.rfind("[", max(floor, pos - _MAX_REDACTED_MARKER_LEN), pos)
  return lb != -1 and _EXACT_REDACTED_VALUE_RE.fullmatch(text, lb, pos) is not None


def _has_unclosed_encloser_before(
    text: str,
    line_start: int,
    match_start: int,
    close_ch: str,
    *,
    open_enclosers: frozenset[str] | None = None,
) -> bool:
  """True when an unmatched opening encloser for `close_ch` appears before
  `match_start` on the same line, using precomputed O(1) `_HeaderScanContext`
  state when provided or scanning from `line_start` with quote-level tracking."""
  if open_enclosers is not None:
    return close_ch in open_enclosers
  if close_ch not in _ENCLOSING_BRACKET_OPEN_FOR_CLOSE or match_start <= line_start:
    return False
  tmp_ctx = _HeaderScanContext()
  tmp_ctx.line_start = line_start
  tmp_ctx.encloser_pos = line_start
  return close_ch in tmp_ctx.unclosed_enclosers_at(text, match_start)


def _is_unmatched_closing_wrapper(
    text: str,
    s: int,
    e: int,
    line_start: int,
    match_start: int,
    *,
    open_enclosers: frozenset[str] | None = None,
) -> bool:
  """True when `text[s:e]` consists solely of closing brackets/delimiters
  (`)]}>,;`, containing at least one `)]}>`) that do NOT close an unclosed
  opening encloser before `match_start` on `line_start` (or start with `,`/`;`
  like `,)` which never matches Pass-2 bracket clamping)."""
  if s >= e:
    return False
  first_br = ""
  for idx in range(s, e):
    ch = text[idx]
    if ch not in ")]}>,;":
      return False
    if not first_br and ch in ")]}>":
      first_br = ch
  if not first_br:
    return False
  if text[s] in ",;":
    return True
  return not _has_unclosed_encloser_before(
      text,
      line_start,
      match_start,
      first_br,
      open_enclosers=open_enclosers,
  )


def _list_prefixed_sibling_header_start(
    text: str,
    pos: int,
    limit: int,
    indent: int,
    base_indent: int,
    header_re: re.Pattern[str],
) -> int:
  """Returns start offset of a non-sensitive sibling HTTP header after a list
  marker (`- `, `* `, `+ `, `> `, `| `, `: `), or -1 if none."""
  if (
      pos + 1 < limit
      and text[pos] in "-*+>|:"
      and _is_horiz_ws(text[pos + 1])
  ):
    item_p = pos + 1
    while item_p < limit and _is_horiz_ws(text[item_p]):
      item_p += 1
    if (
        item_p < limit
        and header_re.match(text, item_p, limit) is None
        and _is_sibling_http_header_line(
            text, item_p, limit, indent, base_indent, header_re
        )
    ):
      return item_p
  return -1


def _text_echoes_secret_tokens(
    text: str,
    start: int,
    end: int,
    secret_tokens: Sequence[str],
    secrets_truncated: bool,
) -> bool:
  """True when `text[start:end]` echoes any extracted header secret token (or
  header secret extraction was truncated)."""
  if start >= end:
    return False
  if secrets_truncated:
    return True
  if not secret_tokens:
    return False
  body_cf = text[start:end].casefold()
  for sec in secret_tokens:
    sec_cf = sec.casefold()
    if not any(ch.isalnum() for ch in sec_cf):
      continue
    if len(sec_cf) >= 4:
      if sec_cf in body_cf:
        return True
    elif _has_bounded_short_echo(body_cf, sec_cf):
      return True
  return False


def _arrow_op_at_token_end(
    text: str,
    tok_start: int,
    tok_end: int,
    k: int,
    *,
    allow_eq_angle_closer: bool = False,
) -> bool:
  """True when `text[tok_start:k]` is a bare arrow operator (`->`, `=>`, `~>`,
  `<->`, `<=>`) or an attached token ending with `->`, `=>`, or `~>` (optionally
  followed by `;` or `,`, while preserving Base64 `=` before an enclosing `>`
  when `allow_eq_angle_closer`)."""
  if text[tok_start:k] in _ARROW_OP_TOKENS:
    return True
  if (
      tok_end < k
      and text[tok_end:k] in (">", ">;", ">,")
      and tok_end > tok_start
      and text[tok_end - 1] in "-=~"
  ):
    if (
        allow_eq_angle_closer
        and text[tok_end - 1] == "="
        and not (tok_end - 2 >= tok_start and text[tok_end - 2] == "<")
    ):
      return False
    return True
  return False


def _is_cookie_arrow_suffix(
    text: str, tok_start: int, tok_end: int, tok_k: int
) -> bool:
  """True when `text[tok_start:tok_k]` ends with a wrapped arrow suffix
  (`->`, `=>`, `~>`, `<->`, `<=>`) optionally followed by `;` or `,`."""
  return (
      tok_end < tok_k
      and tok_end > tok_start
      and text[tok_end - 1] in "-=~"
      and text[tok_end:tok_k] in (">", ">;", ">,")
  )


def _ends_with_cookie_arrow_comma(text: str, floor: int, pos: int) -> bool:
  """True when `text[floor:pos]` ends with `->,`, `=>,`, or `~>,`."""
  return (
      pos - floor >= 3
      and text[pos - 1] == ","
      and text[pos - 2] == ">"
      and text[pos - 3] in "-=~"
  )


def _line_starts_follow_word_phrase(text: str, start: int, end: int) -> bool:
  """True when `text[start:end]` starts with a CamelCase/secret-label + follow-word."""
  p = start
  while p < end and _is_horiz_ws(text[p]):
    p += 1
  if p >= end:
    return False
  t1_e = p
  while t1_e < end and not _is_horiz_ws(text[t1_e]):
    t1_e += 1
  ws = t1_e
  while ws < end and _is_horiz_ws(text[ws]):
    ws += 1
  if ws >= end:
    return False
  c1_e = _strip_trailing_cred_punct_end(text, p, t1_e)
  if c1_e <= p:
    return False
  t1 = text[p:c1_e]
  if not (
      (t1.isalpha() and _looks_like_wrapped_cred_fragment(t1))
      or _is_row_secret_label(t1)
  ):
    return False
  t2_e = ws
  while t2_e < end and not _is_horiz_ws(text[t2_e]):
    t2_e += 1
  c2_e = _strip_trailing_cred_punct_end(text, ws, t2_e)
  if c2_e <= ws:
    return False
  w2_low = text[ws:c2_e].lower()
  return (
      w2_low in _ROW_PROSE_FOLLOW_WORDS
      or w2_low in _ROW_COPULAR_VERBS
  )


def _is_short_hyphen_cred(tok: str) -> bool:
  """True when `tok` is a short alphabetic hyphenated value outside diagnostic prose."""
  if "-" not in tok or len(tok) < 4:
    return False
  if not (tok[0].isalpha() and tok[-1].isalpha()):
    return False
  if not all(ch.isalpha() or ch == "-" for ch in tok):
    return False
  return tok.lower() not in _ROW_PROSE_HYPHEN_WORDS


def _is_high_entropy_alpha(tok: str) -> bool:
  """True when a purely alphabetic token looks random rather than a prose identifier.

  Flags 20+ char alphabetic tokens, 12+ char all-caps tokens (e.g.
  ``QWERTYUIOPAS``), and tokens with 3+ lower-to-upper case transitions.
  """
  n = len(tok)
  if n >= 20:
    return True
  if tok.isupper() and n >= 12:
    return True
  lower_to_upper = 0
  for i in range(1, n):
    if tok[i - 1].islower() and tok[i].isupper():
      lower_to_upper += 1
      if lower_to_upper >= 3:
        return True
  return False


def _strip_leading_cred_wrappers(text: str, start: int, end: int) -> int:
  """Advances `start` past leading quote/bracket wrapper characters."""
  i = start
  while i < end and text[i] in "\"'`([{":
    i += 1
  return i


def _line_has_later_cred_token(
    text: str,
    start: int,
    end: int,
    *,
    allow_short_int_count: bool = False,
) -> bool:
  """True when any non-comment token in `text[start:end]` is credential-shaped.

  Matches strong credential shapes anywhere on the line (colons,
  digits/symbols, high-entropy, CamelCase, 12+ alpha outside explicit long
  prose words, wrapped 3+ char tokens, or bare hyphenated/symbol/dotted tokens
  outside ``_ROW_PROSE_HYPHEN_WORDS``), as well as any bare 3+ char alphabetic
  token outside the audited non-secret diagnostic prose sets
  ``_ROW_PROSE_LATER_WORDS`` / ``_ROW_SHORT_3CHAR_PROSE_WORDS``.
  """
  i = start
  prep_noun_budget = 0
  prep_mod_used = False
  prev_low = ""
  while i < end:
    while i < end and _is_horiz_ws(text[i]):
      i += 1
    if i >= end or text[i] == "#":
      break
    j = i
    while j < end and not _is_horiz_ws(text[j]):
      j += 1
    if ":" in text[i:j]:
      return True
    if _REDACTED_VALUE_RE.fullmatch(text, i, j) is not None:
      return True
    k = _strip_leading_cred_wrappers(text, i, j)
    clean_j = _strip_trailing_cred_punct_end(text, k, j)
    has_clause_punct = any(ch in ",;" for ch in text[clean_j:j])
    if clean_j > k:
      tok = text[k:clean_j]
      if tok.isalpha():
        tok_low = tok.lower()
        is_prep_noun_ok = prep_noun_budget > 0 and tok_low in _ROW_PREP_OBJ_NOUNS
        if (
            (
                len(tok) >= 12
                and tok_low not in _ROW_LONG_PROSE_WORDS
                and not is_prep_noun_ok
            )
            or (
                k > i
                and len(tok) >= 3
                and tok_low not in _ROW_PROSE_SINGLE_WORDS
                and tok_low not in _ROW_SHORT_3CHAR_PROSE_WORDS
            )
            or (
                tok_low not in _ROW_PROSE_SINGLE_WORDS
                and _looks_like_wrapped_cred_fragment(tok)
            )
            or (
                len(tok) >= 3
                and tok_low not in _ROW_PROSE_LATER_WORDS
                and tok_low not in _ROW_SHORT_3CHAR_PROSE_WORDS
                and not is_prep_noun_ok
            )
        ):
          return True
        if has_clause_punct:
          prep_noun_budget = 0
          prep_mod_used = False
        elif tok_low in _ROW_PREPOSITIONS:
          prep_noun_budget = 1
          prep_mod_used = False
        elif tok_low == "to":
          prep_noun_budget = 1 if prev_low in _ROW_TO_PREP_PREV else 0
          prep_mod_used = False
        elif (
            tok_low in _ROW_COPULAR_VERBS
            or tok_low in _ROW_PREP_CLEAR_WORDS
            or (
                tok_low in _ROW_PROSE_FOLLOW_WORDS
                and tok_low not in _ROW_PREPOSITIONS
            )
        ):
          prep_noun_budget = 0
          prep_mod_used = False
        elif prep_noun_budget > 0:
          if tok_low in _ROW_PREP_ARTICLES:
            pass
          elif tok_low in _ROW_PREP_MODIFIERS and not prep_mod_used:
            next_p = j
            while next_p < end and _is_horiz_ws(text[next_p]):
              next_p += 1
            if next_p < end and text[next_p] != "#":
              prep_mod_used = True
            else:
              prep_noun_budget = 0
              prep_mod_used = False
          else:
            prep_noun_budget = 0
            prep_mod_used = False
        prev_low = tok_low
      else:
        if k == i and tok.lower() in _ROW_PROSE_HYPHEN_WORDS:
          if has_clause_punct:
            prep_noun_budget = 0
            prep_mod_used = False
          prev_low = tok.lower()
          i = j
          continue
        is_short_count = (
            allow_short_int_count
            and k == i
            and tok.isascii()
            and tok.isdigit()
            and 1 <= len(tok) <= 3
        )
        if not is_short_count and (
            _looks_like_wrapped_cred_fragment(tok)
            or _is_short_hyphen_cred(tok)
            or _is_symbol_or_dotted_cred(tok)
        ):
          return True
        if has_clause_punct or not any(ch.isalnum() for ch in tok):
          prep_noun_budget = 0
          prep_mod_used = False
        prev_low = tok.lower()
    else:
      prep_noun_budget = 0
      prep_mod_used = False
      prev_low = text[i:j]
    i = j
  return False


def _is_secret_label_line_cred(
    text: str,
    label: str,
    has_colon: bool,
    rest_start: int,
    line_end: int,
    *,
    strict_row: bool,
) -> bool:
  """True when a line starting with an all-caps secret label carries a credential value."""
  if rest_start >= line_end:
    return False
  if not strict_row:
    return True
  at_end = rest_start
  while at_end < line_end and not _is_horiz_ws(text[at_end]):
    at_end += 1
  at_k = _strip_leading_cred_wrappers(text, rest_start, at_end)
  at_clean_end = _strip_trailing_cred_punct_end(text, at_k, at_end)
  after_clean = text[at_k:at_clean_end] if at_clean_end > at_k else ""
  after_low = after_clean.lower()
  after_wrapped = at_k > rest_start
  after_ws = at_end
  while after_ws < line_end and _is_horiz_ws(text[after_ws]):
    after_ws += 1
  single_after = after_ws == line_end or text[after_ws] == "#"
  if single_after:
    is_plain_status_case = bool(
        not after_wrapped
        and after_clean
        and (
            after_clean.islower()
            or after_clean.isupper()
            or (
                after_clean[0].isupper()
                and (len(after_clean) == 1 or after_clean[1:].islower())
            )
        )
    )
    if is_plain_status_case and (
        after_low in _ROW_COLON_LABEL_STATUS_WORDS
        or after_low in _ROW_PROSE_HYPHEN_WORDS
        or (not has_colon and after_low in _ROW_PROSE_FOLLOW_WORDS)
    ):
      return False
    if len(after_clean) >= 2:
      return True
  if after_low in _ROW_PROSE_FOLLOW_WORDS:
    return _line_has_later_cred_token(text, rest_start, line_end)
  if after_clean and (
      after_low not in _ROW_PROSE_LATER_WORDS
      and after_low not in _ROW_SHORT_3CHAR_PROSE_WORDS
      and after_low not in _ROW_PROSE_HYPHEN_WORDS
  ):
    if (
        (after_clean.isalpha() and len(after_clean) >= 3)
        or _is_short_hyphen_cred(after_clean)
        or _is_symbol_or_dotted_cred(after_clean)
        or _looks_like_wrapped_cred_fragment(after_clean)
        or (after_wrapped and len(after_clean) >= 2)
    ):
      return True
  if (
      "_" in label
      and after_low not in _ROW_PROSE_LATER_WORDS
      and after_low not in _ROW_SHORT_3CHAR_PROSE_WORDS
      and after_low not in _ROW_PROSE_HYPHEN_WORDS
  ):
    return True
  if has_colon and label == "PASS" and after_low in _ROW_PROSE_LATER_WORDS:
    return _line_has_later_cred_token(
        text, rest_start, line_end, allow_short_int_count=True
    )
  return _line_has_later_cred_token(text, rest_start, line_end)


def _is_row_cred_token(
    tok: str,
    *,
    allow_long_alpha: bool = False,
    allow_short_alpha: bool = False,
    allow_alpha_cred_fragment: bool = False,
    allow_short_hyphen: bool = False,
    min_alpha_len: int = 4,
) -> bool:
  """True when a wrapped row-path token looks like a credential rather than prose."""
  if not tok:
    return False
  if tok.isalpha():
    low = tok.lower()
    if low in _ROW_PROSE_SINGLE_WORDS:
      return False
    if _is_high_entropy_alpha(tok):
      return True
    if allow_alpha_cred_fragment and _looks_like_wrapped_cred_fragment(tok):
      return True
    if allow_short_alpha and len(tok) >= min_alpha_len:
      return True
    if allow_long_alpha and len(tok) >= 12:
      return True
    return False
  if tok.lower() in _ROW_PROSE_HYPHEN_WORDS:
    return False
  if _is_symbol_or_dotted_cred(tok):
    return True
  if allow_short_hyphen and _is_short_hyphen_cred(tok):
    return True
  return _looks_like_wrapped_cred_fragment(tok)


def _has_following_nonblank_line(text: str, line_end: int, limit: int) -> bool:
  """True when a non-blank line immediately follows `line_end` before `limit`."""
  brk = line_end
  while brk < limit and _is_horiz_ws(text[brk]):
    brk += 1
  if brk >= limit or text[brk] not in "\r\n":
    return False
  nl = (
      brk + 2
      if (text[brk] == "\r" and brk + 1 < limit and text[brk + 1] == "\n")
      else brk + 1
  )
  p = nl
  while p < limit and _is_horiz_ws(text[p]):
    p += 1
  return p < limit and text[p] not in "\r\n"


def _is_row_unindented_header_cont(
    text: str,
    content_start: int,
    line_stop: int,
    header: str,
    *,
    after_scheme: bool = False,
    after_secret_label: bool = False,
    defer_colon_secret_label: bool = False,
    closer: str = "",
) -> bool:
  """True when an unindented line after a sensitive header looks like a header value.

  Used on the stored-row path (``redact_text`` / ``sanitize_string``) so
  ordinary column-0 multi-word prose (including CamelCase / all-caps sentences
  such as ``X-Api-Key:\\nSecretKey is missing from env`` and
  ``Authorization: Bearer\\nplease retry the request``) is preserved while
  standalone credential tokens (including short alphabetic secrets and tokens
  followed by ``# ...`` inline comments), VCR/YAML/Markdown list-marker values
  (``- ``, ``* ``, ``+ ``, ``> ``, ``| ``, ``: ``), auth schemes with
  credentials or parameters, and cookie pairs still fold. Unindented lines
  starting with arbitrary prose words are deliberately preserved on the row
  path (``redact_diagnostic`` still masks them).
  """
  trimmed_end = line_stop
  while trimmed_end > content_start and _is_horiz_ws(text[trimmed_end - 1]):
    trimmed_end -= 1
  if trimmed_end <= content_start:
    return False
  pos = content_start
  has_list_marker = False
  if (
      pos + 1 < trimmed_end
      and text[pos] in "-*+>|:"
      and _is_horiz_ws(text[pos + 1])
  ):
    has_list_marker = True
    pos += 1
    while pos < trimmed_end and _is_horiz_ws(text[pos]):
      pos += 1
  if (after_scheme or after_secret_label) and pos < trimmed_end:
    # A quoted value after a known auth scheme or secret label — plain
    # ("...", '...', or backtick `...` after a secret label) or JSON-escaped
    # (\"...\", \'...\', open_bs <= 7) — is credential-shaped even when it
    # contains spaces, escaped quotes, short tokens, or trailing tokens, unless
    # (a) after_secret_label (without after_scheme) sees a closed single-token
    # empty/short/prose quote with no second credential token, or (b) the
    # trailing words are plain prose (e.g. `"token" is expired`).
    q_bs_start = pos
    while q_bs_start < trimmed_end and text[q_bs_start] == "\\":
      q_bs_start += 1
    q_raw_bs = q_bs_start - pos
    if (
        q_bs_start < trimmed_end
        and q_raw_bs <= 7
        and (
            text[q_bs_start] in ('"', "'")
            or (
                (after_scheme or after_secret_label)
                and q_raw_bs == 0
                and text[q_bs_start] == "`"
            )
        )
    ):
      qch = text[q_bs_start]
      q_open_bs = _quote_open_bs_level(q_raw_bs)
      q_i = q_bs_start + 1
      q_bs = 0
      q_closed = -1
      while q_i < trimmed_end:
        qc = text[q_i]
        if qc == "\\":
          q_bs += 1
          q_i += 1
          continue
        if qc == qch and _matches_bs_quote_count(q_bs, q_open_bs):
          q_closed = q_i + 1
          break
        q_bs = 0
        q_i += 1
      if q_closed == -1:
        if after_secret_label or after_scheme or qch == "`":
          u_start = q_bs_start + 1
          while u_start < trimmed_end and _is_horiz_ws(text[u_start]):
            u_start += 1
          if u_start < trimmed_end:
            u_end = u_start
            while u_end < trimmed_end and not _is_horiz_ws(text[u_end]):
              u_end += 1
            u_clean = _strip_trailing_cred_punct_end(text, u_start, u_end)
            u_tok = text[u_start:u_clean] if u_clean > u_start else ""
            u_low = u_tok.lower()
            u_at_end = (
                u_end == trimmed_end
                or (
                    bool(closer)
                    and text.startswith(closer, u_end, trimmed_end)
                )
            )
            if (
                u_at_end
                and len(u_tok) >= 3
                and u_tok not in _SQL_AND_CLI_STOP_WORDS
                and u_low not in _SHORT_PROSE_STOP_WORDS
                and u_low not in _ROW_PROSE_SINGLE_WORDS
                and u_low not in _ROW_SHORT_3CHAR_PROSE_WORDS
                and u_low not in _ROW_PROSE_HYPHEN_WORDS
            ) or _line_has_later_cred_token(text, u_start, trimmed_end):
              return True
      else:
        q_rest = q_closed
        while q_rest < trimmed_end and text[q_rest] in ".,;":
          q_rest += 1
        while q_rest < trimmed_end and _is_horiz_ws(text[q_rest]):
          q_rest += 1
        q_at_end = (
            q_rest == trimmed_end
            or (bool(closer) and text.startswith(closer, q_rest, trimmed_end))
            or text[q_rest] == "#"
        )
        is_benign_single_quoted = False
        if after_secret_label and not after_scheme:
          q_inner_end = q_closed - 1 - q_open_bs
          inner = (
              text[q_bs_start + 1 : q_inner_end]
              if q_inner_end > q_bs_start + 1
              else ""
          )
          if not inner:
            is_benign_single_quoted = True
          elif not any(_is_horiz_ws(ch) for ch in inner):
            inner_low = inner.lower()
            if (
                (len(inner) < 3 and inner.isalpha())
                or inner in _SQL_AND_CLI_STOP_WORDS
                or inner_low in _SHORT_PROSE_STOP_WORDS
                or inner_low in _ROW_PROSE_SINGLE_WORDS
                or inner_low in _ROW_SHORT_3CHAR_PROSE_WORDS
                or inner_low in _ROW_PROSE_HYPHEN_WORDS
            ):
              is_benign_single_quoted = True
        if q_at_end:
          if is_benign_single_quoted:
            return False
          if q_closed > q_bs_start + 2:
            return True
        else:
          q_word_end = q_rest
          while q_word_end < trimmed_end and not _is_horiz_ws(text[q_word_end]):
            q_word_end += 1
          q_word_clean = _strip_trailing_cred_punct_end(text, q_rest, q_word_end)
          q_word_low = (
              text[q_rest:q_word_clean].lower() if q_word_clean > q_rest else ""
          )
          q_rest_has_diag_key = (
              _match_diag_kv_prefix(text, q_rest, trimmed_end, closer)
              in _DIAG_STOP_KEYS
          )
          q_rest_is_safe_diag = q_rest_has_diag_key and _is_safe_diag_kv_line(
              text,
              q_rest,
              trimmed_end,
              closer,
              allow_id_keys=True,
              allow_redacted_val=True,
              allow_trailing_punct=True,
              allow_quoted_msg=True,
              allow_extended_keys=True,
          )
          if is_benign_single_quoted:
            if q_rest_is_safe_diag:
              return False
            if q_rest_has_diag_key:
              return True
            if (
                q_word_low in _ROW_PROSE_FOLLOW_WORDS
                and not _line_has_later_cred_token(text, q_rest, trimmed_end)
            ):
              return False
            if text[q_rest] in ('"', "'", "`") or _line_has_later_cred_token(
                text, q_rest, trimmed_end
            ):
              return True
            return False
          q_inner_end = q_closed - 1 - q_open_bs
          q_inner = (
              text[q_bs_start + 1 : q_inner_end]
              if q_inner_end > q_bs_start + 1
              else ""
          )
          q_inner_is_cred = False
          if after_scheme and not after_secret_label and q_inner:
            if not any(_is_horiz_ws(ch) for ch in q_inner):
              q_in_low = q_inner.lower()
              if not (
                  (len(q_inner) < 3 and q_inner.isalpha())
                  or q_inner in _SQL_AND_CLI_STOP_WORDS
                  or q_in_low in _SHORT_PROSE_STOP_WORDS
                  or q_in_low in _ROW_PROSE_SINGLE_WORDS
                  or q_in_low in _ROW_SHORT_3CHAR_PROSE_WORDS
                  or q_in_low in _ROW_PROSE_HYPHEN_WORDS
                  or q_in_low in _ROW_SHORT_SECRET_LABELS
              ):
                q_inner_is_cred = True
            elif q_raw_bs <= 1 and any(len(w) >= 3 for w in q_inner.split()):
              q_inner_is_cred = True
          if q_closed > q_bs_start + 2 and (
              after_secret_label
              or q_inner_is_cred
              or q_word_low not in _ROW_PROSE_FOLLOW_WORDS
              or q_word_low in _ROW_PAST_TENSE_FOLLOW_WORDS
              or _line_has_later_cred_token(text, q_rest, trimmed_end)
          ):
            return True
  lead_quote_char = ""
  if pos < trimmed_end and (
      text[pos] in ('"', "'")
      or ((after_scheme or after_secret_label) and text[pos] == "`")
  ):
    lead_quote_char = text[pos]
    pos += 1
    while pos < trimmed_end and _is_horiz_ws(text[pos]):
      pos += 1
  if pos >= trimmed_end:
    return False
  tok_end = pos
  while tok_end < trimmed_end and not _is_horiz_ws(text[tok_end]):
    tok_end += 1
  rest_start = tok_end
  while rest_start < trimmed_end and _is_horiz_ws(text[rest_start]):
    rest_start += 1
  only_inline_comment = rest_start < trimmed_end and text[rest_start] == "#"
  rest_is_diag_stop = bool(
      rest_start < trimmed_end
      and not only_inline_comment
      and (
          _match_diag_kv_prefix(text, rest_start, trimmed_end, closer)
          in _DIAG_STOP_KEYS
          or _match_log_prefix_bounded(text, rest_start, trimmed_end)
          or _is_sibling_http_header_line(
              text,
              rest_start,
              min(trimmed_end, rest_start + _BOUNDED_LINE_PREFIX_LOOKAHEAD),
              0,
              0,
              _SENSITIVE_HEADER_RE,
              full_limit=trimmed_end,
          )
      )
  )
  single_value_token = tok_end == trimmed_end or only_inline_comment
  has_detached_colon = bool(
      not single_value_token
      and rest_start < trimmed_end
      and text[rest_start] == ":"
      and (
          rest_start + 1 == trimmed_end or _is_horiz_ws(text[rest_start + 1])
      )
  )
  detached_after_colon = rest_start
  detached_colon_eol = False
  if has_detached_colon:
    detached_after_colon = rest_start + 1
    while detached_after_colon < trimmed_end and _is_horiz_ws(
        text[detached_after_colon]
    ):
      detached_after_colon += 1
    detached_colon_eol = (
        detached_after_colon == trimmed_end
        or text[detached_after_colon] == "#"
    )
    if detached_colon_eol:
      single_value_token = True
  single_or_diag_stop = single_value_token or rest_is_diag_stop
  is_auth_hdr = header in ("authorization", "proxy-authorization")
  clean_end = _strip_trailing_cred_punct_end(text, pos, tok_end)
  tok1_text = text[pos:clean_end] if clean_end > pos else ""
  tok1_low = tok1_text.lower()
  has_attached_or_detached_colon_eol = (
      single_value_token
      and (
          (tok_end > pos + 1 and text[tok_end - 1] == ":")
          or (has_detached_colon and detached_colon_eol)
      )
  )
  # When an empty Authorization header wraps directly to a bare scheme word
  # (e.g. "Authorization:\nBearer\nplease retry" or "Authorization:\n- Bearer\n- please retry"),
  # defer bare schemes to _is_row_bare_scheme_followed_by_cred so bare schemes
  # before prose stay unredacted; once a scheme word is already present (or on
  # non-auth headers / non-scheme list items), treat standalone alphabetic
  # secrets as credentials, and still mask standalone CamelCase / all-caps
  # fragments (e.g. "Authorization:\nSecretKey") that are not known schemes.
  effective_after_scheme = after_scheme or after_secret_label
  is_bare_auth_scheme = (
      is_auth_hdr
      and not effective_after_scheme
      and single_value_token
      and not has_attached_or_detached_colon_eol
      and (
          tok1_low in _ROW_KNOWN_AUTH_SCHEMES
          or _is_known_http_auth_scheme(tok1_text)
      )
  )
  if is_bare_auth_scheme:
    return False
  if (
      defer_colon_secret_label
      and not after_secret_label
      and pos == content_start
      and has_attached_or_detached_colon_eol
      and _is_row_or_camel_secret_label(tok1_text)
  ):
    return False
  allow_short_first = (
      single_value_token
      and (effective_after_scheme or not is_auth_hdr or has_list_marker)
  ) or (rest_is_diag_stop and effective_after_scheme)
  min_first_alpha = 1 if after_scheme else (3 if after_secret_label else 4)
  first_is_cred = _REDACTED_VALUE_RE.fullmatch(text, pos, tok_end) is not None
  if (
      not first_is_cred
      and has_list_marker
      and has_attached_or_detached_colon_eol
      and _is_row_or_camel_secret_label(tok1_text)
  ):
    first_is_cred = True
  if not first_is_cred and tok1_text:
    is_multi_secret_label = not single_value_token and (
        _is_row_or_camel_secret_label(tok1_text)
    )
    if not is_multi_secret_label:
      if not (
          after_secret_label
          and not after_scheme
          and single_or_diag_stop
          and tok1_low in _ROW_SHORT_3CHAR_PROSE_WORDS
      ):
        first_is_cred = _is_row_cred_token(
            tok1_text,
            allow_long_alpha=single_value_token,
            allow_short_alpha=allow_short_first,
            allow_alpha_cred_fragment=(
                single_value_token and not is_bare_auth_scheme
            ),
            allow_short_hyphen=(single_or_diag_stop and effective_after_scheme),
            min_alpha_len=min_first_alpha,
        )
      if (
          not first_is_cred
          and clean_end < tok_end
          and text[clean_end:tok_end] == ">"
          and (
              tok1_text.endswith("<-")
              or tok1_text.endswith("<=")
              or tok1_text.endswith("-")
          )
      ):
        arrow_stem = (
            tok1_text[:-2]
            if tok1_text.endswith(("<-", "<="))
            else tok1_text[:-1]
        )
        if arrow_stem and _is_row_cred_token(
            arrow_stem,
            allow_long_alpha=True,
            allow_short_alpha=effective_after_scheme,
            allow_alpha_cred_fragment=True,
            allow_short_hyphen=True,
            min_alpha_len=min_first_alpha,
        ):
          first_is_cred = True
      if (
          not first_is_cred
          and after_secret_label
          and not single_value_token
          and tok_end > pos
          and text[tok_end - 1] in ('"', "'")
          and tok1_low not in _ROW_SHORT_3CHAR_PROSE_WORDS
      ):
        first_is_cred = _is_row_cred_token(
            tok1_text,
            allow_long_alpha=True,
            allow_short_alpha=True,
            allow_alpha_cred_fragment=True,
            allow_short_hyphen=True,
            min_alpha_len=3,
        )
    is_alpha_cred_lead = (
        not single_value_token
        and tok1_text.isalpha()
        and _looks_like_wrapped_cred_fragment(tok1_text)
    )
    if not first_is_cred and is_multi_secret_label:
      tok1_has_colon = (":" in text[pos:tok_end]) or has_detached_colon
      lbl_rest_start = (
          detached_after_colon if has_detached_colon else rest_start
      )
      if _is_secret_label_line_cred(
          text,
          tok1_text,
          tok1_has_colon,
          lbl_rest_start,
          trimmed_end,
          strict_row=True,
      ):
        first_is_cred = True
    elif not first_is_cred and is_alpha_cred_lead:
      next_tok_end = rest_start
      while next_tok_end < trimmed_end and not _is_horiz_ws(text[next_tok_end]):
        next_tok_end += 1
      next_clean_end = _strip_trailing_cred_punct_end(
          text, rest_start, next_tok_end
      )
      next_tok_low = (
          text[rest_start:next_clean_end].lower()
          if next_clean_end > rest_start
          else ""
      )
      is_past_tense_non_label = (
          next_tok_low in _ROW_PAST_TENSE_FOLLOW_WORDS
          and (
              bool(lead_quote_char)
              or not (
                  _is_row_secret_label(tok1_text)
                  or _is_camel_secret_label(tok1_text)
              )
          )
      )
      if (
          is_past_tense_non_label
          or next_tok_low not in _ROW_PROSE_FOLLOW_WORDS
          or _line_has_later_cred_token(text, rest_start, trimmed_end)
      ):
        first_is_cred = True
  if header in ("cookie", "set-cookie"):
    m_ck = _COOKIE_NAME_RE.match(text, pos, tok_end)
    if m_ck is not None and m_ck.end() < tok_end and text[m_ck.end()] == "=":
      return True
    if _is_spaced_cookie_pair_at(text, pos, trimmed_end):
      # `name =value` / `name = value`: whitespace before `=`.
      return True
    if _is_cookie_arrow_suffix(text, pos, clean_end, tok_end):
      return True
    return first_is_cred
  if first_is_cred:
    return True
  if tok_end < trimmed_end and not only_inline_comment and not has_detached_colon:
    if _BEARER_BASIC_RE.match(text, pos, trimmed_end) is not None:
      return True
    tok1_is_known_scheme = tok1_low in _ROW_KNOWN_AUTH_SCHEMES
    scheme_ok = (
        _AUTH_SCHEME_ONLY_RE.fullmatch(text, pos, tok_end) is not None
        if is_auth_hdr
        else tok1_is_known_scheme
    )
    if scheme_ok:
      tok2_start = rest_start
      if tok2_start < trimmed_end:
        if is_auth_hdr and (
            _AUTH_PARAM_EQ_HEAD_RE.match(text, tok2_start, trimmed_end)
            is not None
        ):
          return True
        tok2_end = tok2_start
        while tok2_end < trimmed_end and not _is_horiz_ws(text[tok2_end]):
          tok2_end += 1
        if _REDACTED_VALUE_RE.fullmatch(text, tok2_start, tok2_end) is not None:
          return True
        tok2_rest = tok2_end
        while tok2_rest < trimmed_end and _is_horiz_ws(text[tok2_rest]):
          tok2_rest += 1
        tok2_single_value = tok2_end == trimmed_end or (
            tok2_rest < trimmed_end and text[tok2_rest] == "#"
        )
        tok2_k = _strip_leading_cred_wrappers(text, tok2_start, tok2_end)
        tok2_clean_end = _strip_trailing_cred_punct_end(
            text, tok2_k, tok2_end
        )
        if tok2_clean_end > tok2_k and _is_row_cred_token(
            text[tok2_k:tok2_clean_end],
            allow_long_alpha=tok2_single_value,
            allow_short_alpha=(
                tok2_single_value
                and tok1_is_known_scheme
                and not effective_after_scheme
            ),
            allow_alpha_cred_fragment=True,
            min_alpha_len=1,
        ):
          return True
        if (
            not tok2_single_value
            and tok2_clean_end > tok2_k
            and _looks_like_wrapped_cred_fragment(text[tok2_k:tok2_clean_end])
            and (
                ":" in text[tok2_start:tok2_end]
                or _line_has_later_cred_token(text, tok2_rest, trimmed_end)
            )
        ):
          return True
  return False


def _is_row_bare_scheme_followed_by_cred(
    text: str,
    wrap_start: int,
    wrap_line_end: int,
    wrap_limit: int,
    base_indent: int,
    header: str,
    header_re: re.Pattern[str],
    closer: str = "",
    earlier_starts: Sequence[int] = (),
    earlier_ends: Sequence[int] = (),
) -> bool:
  """True when an empty Authorization header wraps to a bare scheme line whose
  immediate next line is an indented or credential-shaped value."""
  is_auth_hdr = header in ("authorization", "proxy-authorization")
  trimmed_end = wrap_line_end
  while trimmed_end > wrap_start and _is_horiz_ws(text[trimmed_end - 1]):
    trimmed_end -= 1
  if trimmed_end <= wrap_start:
    return False
  pos = wrap_start
  if (
      pos + 1 < trimmed_end
      and text[pos] in "-*+>|:"
      and _is_horiz_ws(text[pos + 1])
  ):
    pos += 1
    while pos < trimmed_end and _is_horiz_ws(text[pos]):
      pos += 1
  if pos < trimmed_end and text[pos] in ('"', "'"):
    pos += 1
    while pos < trimmed_end and _is_horiz_ws(text[pos]):
      pos += 1
  if pos >= trimmed_end:
    return False
  tok_end = pos
  while tok_end < trimmed_end and not _is_horiz_ws(text[tok_end]):
    tok_end += 1
  rest_start = tok_end
  while rest_start < trimmed_end and _is_horiz_ws(text[rest_start]):
    rest_start += 1
  has_inline_comment = rest_start < trimmed_end
  if has_inline_comment and text[rest_start] != "#":
    return False
  has_trailing_colon = tok_end > pos and text[tok_end - 1] == ":"
  clean_end = _strip_trailing_cred_punct_end(text, pos, tok_end)
  if clean_end <= pos or _AUTH_SCHEME_ONLY_RE.fullmatch(text, pos, clean_end) is None:
    return False
  tok = text[pos:clean_end]
  tok_low = tok.lower()
  is_known_scheme = (
      tok_low in _ROW_KNOWN_AUTH_SCHEMES
      or _is_known_http_auth_scheme(tok)
  )
  if has_trailing_colon and (not is_known_scheme or _is_row_secret_label(tok)):
    return False
  if not is_auth_hdr and (not is_known_scheme or _is_row_secret_label(tok)):
    return False
  if not is_known_scheme and (
      has_inline_comment
      or tok_low in _ROW_PROSE_SINGLE_WORDS
      or tok_low in _COMMON_PROSE_LEAD_WORDS
      or tok_low in _SHORT_PROSE_STOP_WORDS
  ):
    return False
  brk = wrap_line_end
  while brk < wrap_limit and _is_horiz_ws(text[brk]):
    brk += 1
  if brk >= wrap_limit or text[brk] not in "\r\n":
    return False
  if text[brk] == "\r" and brk + 1 < wrap_limit and text[brk + 1] == "\n":
    l3_line_start = brk + 2
  else:
    l3_line_start = brk + 1
  l3_start = l3_line_start
  while l3_start < wrap_limit and _is_horiz_ws(text[l3_start]):
    l3_start += 1
  if l3_start >= wrap_limit or text[l3_start] in "\r\n":
    return False
  l3_indent = l3_start - l3_line_start
  if _is_sibling_http_header_line(
      text, l3_start, wrap_limit, l3_indent, base_indent, header_re
  ):
    return False
  if _LOG_PREFIX_LINE_RE.match(text, l3_start, wrap_limit) is not None:
    return False
  if (
      _match_diag_kv_prefix(text, l3_start, wrap_limit, closer)
      in _DIAG_STOP_KEYS
      and _is_safe_wrapped_diag_stop_line(
          text,
          l3_start,
          wrap_limit,
          closer,
          allow_quoted_msg=(l3_indent > base_indent),
          earlier_starts=earlier_starts,
          earlier_ends=earlier_ends,
      )
  ):
    return False
  if l3_indent > base_indent:
    return True
  l3_end = min(_line_stop(text, l3_start), wrap_limit)
  if has_inline_comment:
    l3_trim_end = l3_end
    while l3_trim_end > l3_start and _is_horiz_ws(text[l3_trim_end - 1]):
      l3_trim_end -= 1
    if 0 < l3_trim_end - l3_start <= 12:
      l3_tok = text[l3_start:l3_trim_end]
      if (
          l3_tok in _SQL_AND_CLI_STOP_WORDS
          or l3_tok.lower() in _SHORT_PROSE_STOP_WORDS
      ):
        return False
  return _is_row_unindented_header_cont(
      text,
      l3_start,
      l3_end,
      header,
      after_scheme=is_known_scheme,
      closer=closer,
  )


def _is_colon_secret_label_line(
    text: str,
    start: int,
    end: int,
    *,
    allow_list_or_quote_prefix: bool = False,
    allow_trailing_token: bool = False,
) -> bool:
  """True when `text[start:end]` is a single secret label ending with ':'
  (optionally followed by a whitespace-preceded `# ...` inline comment), or
  when `allow_trailing_token=True` and the line's final non-comment token is a
  colon secret label (e.g. `Bearer TOKEN:`, `part1 TOKEN:`)."""
  p = start
  while p < end and _is_horiz_ws(text[p]):
    p += 1
  if p >= end:
    return False
  if allow_list_or_quote_prefix:
    if p + 1 < end and text[p] in "-*+>|:" and _is_horiz_ws(text[p + 1]):
      p += 1
      while p < end and _is_horiz_ws(text[p]):
        p += 1
    if p < end and text[p] in ('"', "'"):
      p += 1
      while p < end and _is_horiz_ws(text[p]):
        p += 1
    if p >= end:
      return False
  tok_end = p
  while tok_end < end and not _is_horiz_ws(text[tok_end]):
    tok_end += 1
  rest = tok_end
  while rest < end and _is_horiz_ws(text[rest]):
    rest += 1
  if rest == end or text[rest] == "#":
    if tok_end <= p + 1 or tok_end - p > 36 or text[tok_end - 1] != ":":
      return False
    lbl = text[p : tok_end - 1]
    return _is_row_secret_label(lbl) or _is_camel_secret_label(lbl)
  # Support detached colon (`TOKEN :`, `TOKEN\t: # note`).
  if text[rest] == ":":
    after_col = rest + 1
    while after_col < end and _is_horiz_ws(text[after_col]):
      after_col += 1
    if after_col == end or text[after_col] == "#":
      if tok_end <= p or tok_end - p > 36 or text[tok_end - 1] == ":":
        return False
      lbl = text[p:tok_end]
      return _is_row_secret_label(lbl) or _is_camel_secret_label(lbl)
  if not allow_trailing_token:
    return False
  # Scan bounded non-comment tokens to check if the last token is a colon secret
  # label (attached `TOKEN:` or detached `TOKEN :`).
  prev_s = p
  prev_e = tok_end
  last_s = p
  last_e = tok_end
  scan = rest
  steps = 0
  while scan < end and text[scan] != "#" and steps < 16:
    t_e = scan
    while t_e < end and not _is_horiz_ws(text[t_e]):
      t_e += 1
    prev_s, prev_e = last_s, last_e
    last_s = scan
    last_e = t_e
    steps += 1
    scan = t_e
    while scan < end and _is_horiz_ws(text[scan]):
      scan += 1
  if scan < end and text[scan] != "#":
    return False
  if last_e - last_s == 1 and text[last_s] == ":" and prev_e > prev_s:
    if prev_e - prev_s > 36 or text[prev_e - 1] == ":":
      return False
    lbl = text[prev_s:prev_e]
    return _is_row_secret_label(lbl) or _is_camel_secret_label(lbl)
  if last_e <= last_s + 1 or last_e - last_s > 36 or text[last_e - 1] != ":":
    return False
  lbl = text[last_s : last_e - 1]
  return _is_row_secret_label(lbl) or _is_camel_secret_label(lbl)


def _is_row_secret_label_followed_by_cred(
    text: str,
    wrap_start: int,
    wrap_line_end: int,
    wrap_limit: int,
    base_indent: int,
    header: str,
    header_re: re.Pattern[str],
    closer: str = "",
    earlier_starts: Sequence[int] = (),
    earlier_ends: Sequence[int] = (),
    secret_tokens: Sequence[str] = (),
    secrets_truncated: bool = False,
    cookie_semicolon_strict: bool = False,
) -> bool:
  """True when an unindented single-token secret label ending with ':' (e.g.
  ``TOKEN:``, ``PASS:``, ``KEY:``, optionally with a trailing ``# ...`` comment)
  wraps under a sensitive header and its immediate next line is an indented or
  credential-shaped value."""
  if not _is_colon_secret_label_line(text, wrap_start, wrap_line_end):
    return False
  cur_line_end = wrap_line_end
  for _ in range(8):
    brk = cur_line_end
    while brk < wrap_limit and _is_horiz_ws(text[brk]):
      brk += 1
    if brk >= wrap_limit or text[brk] not in "\r\n":
      return False
    if text[brk] == "\r" and brk + 1 < wrap_limit and text[brk + 1] == "\n":
      l3_line_start = brk + 2
    else:
      l3_line_start = brk + 1
    l3_start = l3_line_start
    while l3_start < wrap_limit and _is_horiz_ws(text[l3_start]):
      l3_start += 1
    if l3_start >= wrap_limit or text[l3_start] in "\r\n":
      return False
    l3_indent = l3_start - l3_line_start
    if _is_sibling_http_header_line(
        text, l3_start, wrap_limit, l3_indent, base_indent, header_re
    ) or (
        _list_prefixed_sibling_header_start(
            text, l3_start, wrap_limit, l3_indent, base_indent, header_re
        )
        != -1
    ):
      if header_re.match(text, l3_start, wrap_limit) is None and (
          _text_echoes_secret_tokens(
              text,
              l3_start,
              min(_line_stop(text, l3_start), wrap_limit),
              secret_tokens,
              secrets_truncated,
          )
      ):
        return True
      return False
    if _LOG_PREFIX_LINE_RE.match(text, l3_start, wrap_limit) is not None:
      return False
    if (
        _match_diag_kv_prefix(text, l3_start, wrap_limit, closer)
        in _DIAG_STOP_KEYS
    ):
      return not _is_safe_wrapped_diag_stop_line(
          text,
          l3_start,
          wrap_limit,
          closer,
          allow_quoted_msg=True,
          earlier_starts=earlier_starts,
          earlier_ends=earlier_ends,
          secret_tokens=secret_tokens,
          secrets_truncated=secrets_truncated,
          cookie_semicolon_strict=cookie_semicolon_strict,
      )
    if l3_indent > base_indent:
      return True
    l3_end = min(_line_stop(text, l3_start), wrap_limit)
    if text[l3_start] in ",;" and _is_row_lead_delim_cred_line(
        text,
        l3_start,
        l3_end,
        wrap_limit,
        header,
        closer=closer,
        earlier_starts=earlier_starts,
        earlier_ends=earlier_ends,
        secret_tokens=secret_tokens,
        secrets_truncated=secrets_truncated,
    ):
      return True
    l3_trim_end = l3_end
    while l3_trim_end > l3_start and _is_horiz_ws(text[l3_trim_end - 1]):
      l3_trim_end -= 1
    if (
        _is_colon_secret_label_line(text, l3_start, l3_trim_end)
        and _has_following_nonblank_line(text, l3_end, wrap_limit)
    ):
      cur_line_end = l3_end
      continue
    if _line_has_unsafe_diag_stop_tail(
        text,
        l3_start,
        wrap_limit,
        closer,
        earlier_starts=earlier_starts,
        earlier_ends=earlier_ends,
        secret_tokens=secret_tokens,
        secrets_truncated=secrets_truncated,
        cookie_semicolon_strict=cookie_semicolon_strict,
    ):
      return True
    if 0 < l3_trim_end - l3_start <= 12:
      l3_tok = text[l3_start:l3_trim_end]
      l3_low = l3_tok.lower()
      if (
          l3_tok in _SQL_AND_CLI_STOP_WORDS
          or l3_low in _SHORT_PROSE_STOP_WORDS
          or l3_low in _ROW_SHORT_3CHAR_PROSE_WORDS
          or (l3_tok.isalpha() and len(l3_tok) < 3)
      ):
        return False
    return _is_row_unindented_header_cont(
        text,
        l3_start,
        l3_end,
        header,
        after_secret_label=True,
        closer=closer,
    )
  return True


def _is_row_lead_delim_cred_line(
    text: str,
    l3_start: int,
    l3_end: int,
    wrap_limit: int,
    header: str,
    closer: str = "",
    earlier_starts: Sequence[int] = (),
    earlier_ends: Sequence[int] = (),
    secret_tokens: Sequence[str] = (),
    secrets_truncated: bool = False,
) -> bool:
  """True when a line starting with `,` or `;` carries an absorbable credential
  or unsafe diagnostic continuation (mirroring `is_cookie_lead_semi_kv` and
  `_is_lead_delim_unsafe_diag`)."""
  if l3_start >= l3_end or text[l3_start] not in ",;":
    return False
  is_cookie = header in ("cookie", "set-cookie")
  after_d = l3_start
  while after_d < l3_end and (
      text[after_d] in ",;" or _is_horiz_ws(text[after_d])
  ):
    after_d += 1
  if after_d >= l3_end:
    return False
  if _text_echoes_secret_tokens(
      text, after_d, l3_end, secret_tokens, secrets_truncated
  ):
    return True
  d_kv = _match_diag_kv_prefix(text, after_d, l3_end, closer)
  if is_cookie and _is_spaced_cookie_pair_at(text, after_d, l3_end):
    return True
  if (
      is_cookie
      and text[l3_start] == ","
      and d_kv is not None
      and d_kv not in _DIAG_STOP_KEYS
      and d_kv not in _SET_COOKIE_ATTR_SHAPES
  ):
    return True
  if is_cookie and text[l3_start] == ";":
    if d_kv is not None:
      return True
    if header == "set-cookie":
      f_end = after_d
      while (
          f_end < l3_end
          and not _is_horiz_ws(text[f_end])
          and text[f_end] not in ";,"
      ):
        f_end += 1
      if text[after_d:f_end].lower() in _SET_COOKIE_FLAG_ATTRS:
        return True
  if d_kv in _DIAG_STOP_KEYS:
    if (
        header == "cookie"
        and text[l3_start] == ","
        and (
            not _is_safe_cookie_comma_diag_tail(
                text,
                after_d,
                l3_end,
                closer,
                secret_tokens=secret_tokens,
                secrets_truncated=secrets_truncated,
            )
            or _has_following_obs_fold(text, l3_end)
        )
    ):
      return True
    return not _is_safe_wrapped_diag_stop_line(
        text,
        after_d,
        wrap_limit,
        closer,
        allow_quoted_msg=True,
        earlier_starts=earlier_starts,
        earlier_ends=earlier_ends,
        secret_tokens=secret_tokens,
        secrets_truncated=secrets_truncated,
        cookie_semicolon_strict=is_cookie,
    )
  if _line_has_unsafe_diag_stop_tail(
      text,
      after_d,
      wrap_limit,
      closer,
      earlier_starts=earlier_starts,
      earlier_ends=earlier_ends,
      secret_tokens=secret_tokens,
      secrets_truncated=secrets_truncated,
      cookie_semicolon_strict=is_cookie,
  ):
    return True
  return _is_row_unindented_header_cont(
      text,
      after_d,
      l3_end,
      header,
      after_secret_label=True,
      closer=closer,
  )


def _is_colon_secret_label_prefix(text: str, start: int, end: int) -> bool:
  """True when `text[start:end]` starts with an optional list marker and either
  a secret label (ALL-CAPS or CamelCase) followed by `:` (allowing Unicode
  horizontal whitespace), or a bare CamelCase/ALL-CAPS secret label followed by
  a prose follow/copular word (e.g. ``SecretKey validated``)."""
  p = start
  if p + 1 < end and text[p] in "-*+>|:" and _is_horiz_ws(text[p + 1]):
    p += 1
    while p < end and _is_horiz_ws(text[p]):
      p += 1
  if p >= end or not ("A" <= text[p] <= "Z"):
    return False
  tok_e = p
  while tok_e < end and not _is_horiz_ws(text[tok_e]):
    tok_e += 1
  if tok_e <= p:
    return False
  has_colon = tok_e > p + 1 and text[tok_e - 1] == ":"
  if not has_colon and tok_e < end:
    col_p = tok_e
    while col_p < end and _is_horiz_ws(text[col_p]):
      col_p += 1
    if col_p < end and text[col_p] == ":":
      has_colon = True
  if has_colon:
    lbl = (
        text[p : tok_e - 1]
        if tok_e > p + 1 and text[tok_e - 1] == ":"
        else text[p:tok_e]
    )
    return _is_row_secret_label(lbl) or _is_camel_secret_label(lbl)
  # Bare CamelCase/ALL-CAPS secret label followed by a follow/copular word
  # (e.g. `SecretKey validated`, `AccessToken validated`, `SecretKey is stored`).
  lbl_bare = text[p:tok_e]
  if not (_is_camel_secret_label(lbl_bare) or _is_row_secret_label(lbl_bare)):
    return False
  ws2 = tok_e
  while ws2 < end and _is_horiz_ws(text[ws2]):
    ws2 += 1
  if ws2 >= end:
    return False
  t2_e = ws2
  while t2_e < end and not _is_horiz_ws(text[t2_e]):
    t2_e += 1
  c2_e = _strip_trailing_cred_punct_end(text, ws2, t2_e)
  if c2_e <= ws2:
    return False
  w2_low = text[ws2:c2_e].lower()
  return w2_low in _ROW_PROSE_FOLLOW_WORDS or w2_low in _ROW_COPULAR_VERBS


def _is_row_status_line_followed_by_cred(
    text: str,
    wrap_start: int,
    wrap_line_end: int,
    wrap_limit: int,
    base_indent: int,
    header: str,
    header_re: re.Pattern[str],
    closer: str = "",
    earlier_starts: Sequence[int] = (),
    earlier_ends: Sequence[int] = (),
    cookie_semicolon_strict: bool = False,
    step_cache: dict[tuple[int, int, bool, bool], tuple[int, int]] | None = None,
    row_cont_fn: Any = None,
    secret_tokens: Sequence[str] = (),
    secrets_truncated: bool = False,
) -> bool:
  """True when an unindented secret-label status line (e.g.
  ``TOKEN: validation succeeded``, ``- SecretKey: loaded from cache``, or
  ``SecretKey validated``) is followed (directly or through up to 8 chained
  status lines) by an absorbable continuation line (obs-fold, unsafe diagnostic
  KV, leading-delimiter continuation, or secret continuation).

  Chains deeper than 8 status lines intentionally fail closed (``return True``)
  to guarantee bounded O(N) lookahead.
  """
  if not _is_colon_secret_label_prefix(text, wrap_start, wrap_line_end) or (
      _is_colon_secret_label_line(
          text, wrap_start, wrap_line_end, allow_list_or_quote_prefix=True
      )
  ):
    return False
  cur_line_end = wrap_line_end
  for _ in range(8):
    brk = cur_line_end
    while brk < wrap_limit and _is_horiz_ws(text[brk]):
      brk += 1
    if brk >= wrap_limit or text[brk] not in "\r\n":
      return False
    l3_line_start = (
        brk + 2
        if (
            text[brk] == "\r"
            and brk + 1 < wrap_limit
            and text[brk + 1] == "\n"
        )
        else brk + 1
    )
    static_step_key = (l3_line_start, -1, False, False)
    dyn_step_key = (
        l3_line_start,
        len(secret_tokens),
        secrets_truncated,
        cookie_semicolon_strict,
    )
    if step_cache is not None:
      cached_step = step_cache.get(static_step_key)
      if cached_step is None:
        cached_step = step_cache.get(dyn_step_key)
      if cached_step is not None:
        s_kind, s_end = cached_step
        if s_kind == 0:
          return False
        if s_kind == 1:
          return True
        cur_line_end = s_end
        continue
    l3_start = l3_line_start
    while l3_start < wrap_limit and _is_horiz_ws(text[l3_start]):
      l3_start += 1
    if l3_start >= wrap_limit or text[l3_start] in "\r\n":
      if step_cache is not None:
        step_cache[static_step_key] = (0, l3_start)
      return False
    l3_indent = l3_start - l3_line_start
    if _is_sibling_http_header_line(
        text, l3_start, wrap_limit, l3_indent, base_indent, header_re
    ) or (
        _list_prefixed_sibling_header_start(
            text, l3_start, wrap_limit, l3_indent, base_indent, header_re
        )
        != -1
    ):
      if header_re.match(text, l3_start, wrap_limit) is None:
        sib_echo = _text_echoes_secret_tokens(
            text,
            l3_start,
            min(_line_stop(text, l3_start), wrap_limit),
            secret_tokens,
            secrets_truncated,
        )
        if step_cache is not None:
          step_cache[dyn_step_key] = (1 if sib_echo else 0, l3_start)
        return sib_echo
      if step_cache is not None:
        step_cache[static_step_key] = (0, l3_start)
      return False
    if _LOG_PREFIX_LINE_RE.match(text, l3_start, wrap_limit) is not None:
      if step_cache is not None:
        step_cache[static_step_key] = (0, l3_start)
      return False
    l3_kv = _match_diag_kv_prefix(text, l3_start, wrap_limit, closer)
    if l3_kv in _DIAG_STOP_KEYS:
      res_kv = not _is_safe_wrapped_diag_stop_line(
          text,
          l3_start,
          wrap_limit,
          closer,
          allow_quoted_msg=True,
          earlier_starts=earlier_starts,
          earlier_ends=earlier_ends,
          secret_tokens=secret_tokens,
          secrets_truncated=secrets_truncated,
          cookie_semicolon_strict=cookie_semicolon_strict,
      )
      if step_cache is not None:
        step_cache[dyn_step_key] = (
            1 if res_kv else 0,
            l3_start,
        )
      return res_kv
    if l3_indent > base_indent:
      if step_cache is not None:
        step_cache[static_step_key] = (1, l3_start)
      return True
    l3_end = min(_line_stop(text, l3_start), wrap_limit)
    if text[l3_start] in ",;":
      res_ld = _is_row_lead_delim_cred_line(
          text,
          l3_start,
          l3_end,
          wrap_limit,
          header,
          closer=closer,
          earlier_starts=earlier_starts,
          earlier_ends=earlier_ends,
          secret_tokens=secret_tokens,
          secrets_truncated=secrets_truncated,
      )
      if step_cache is not None:
        step_cache[dyn_step_key] = (
            1 if res_ld else 0,
            l3_end,
        )
      return res_ld
    l3_trim_end = l3_end
    while l3_trim_end > l3_start and _is_horiz_ws(text[l3_trim_end - 1]):
      l3_trim_end -= 1
    l3_is_stop_word = False
    if 0 < l3_trim_end - l3_start <= 12:
      l3_tok = text[l3_start:l3_trim_end]
      l3_low = l3_tok.lower()
      if (
          l3_tok in _SQL_AND_CLI_STOP_WORDS
          or l3_low in _SHORT_PROSE_STOP_WORDS
          or l3_low in _ROW_SHORT_3CHAR_PROSE_WORDS
          or (l3_tok.isalpha() and len(l3_tok) < 3)
      ):
        l3_is_stop_word = True
    l3_is_bare_label = _is_colon_secret_label_line(text, l3_start, l3_trim_end)
    l3_defer = _has_following_nonblank_line(text, l3_end, wrap_limit)
    l3_is_cont = not l3_is_stop_word and not l3_is_bare_label and (
        row_cont_fn(
            l3_start,
            l3_end,
            after_secret_label=True,
            defer_colon_secret_label=l3_defer,
        )
        if row_cont_fn is not None
        else _is_row_unindented_header_cont(
            text,
            l3_start,
            l3_end,
            header,
            after_secret_label=True,
            defer_colon_secret_label=l3_defer,
            closer=closer,
        )
    )
    if l3_is_cont:
      if step_cache is not None:
        step_cache[static_step_key] = (1, l3_end)
      return True
    if _is_row_secret_label_followed_by_cred(
        text,
        l3_start,
        l3_end,
        wrap_limit,
        base_indent,
        header,
        header_re,
        closer=closer,
        earlier_starts=earlier_starts,
        earlier_ends=earlier_ends,
        secret_tokens=secret_tokens,
        secrets_truncated=secrets_truncated,
        cookie_semicolon_strict=cookie_semicolon_strict,
    ) or _line_has_unsafe_diag_stop_tail(
        text,
        l3_start,
        wrap_limit,
        closer,
        earlier_starts=earlier_starts,
        earlier_ends=earlier_ends,
        secret_tokens=secret_tokens,
        secrets_truncated=secrets_truncated,
        cookie_semicolon_strict=cookie_semicolon_strict,
    ):
      if step_cache is not None:
        step_cache[dyn_step_key] = (1, l3_end)
      return True
    if _is_colon_secret_label_prefix(text, l3_start, l3_end):
      if step_cache is not None:
        step_cache[dyn_step_key] = (2, l3_end)
      cur_line_end = l3_end
      continue
    if step_cache is not None:
      step_cache[dyn_step_key] = (0, l3_end)
    return False
  return True


def _is_known_http_auth_scheme(scheme: str) -> bool:
  """True when `scheme` is a known HTTP auth scheme name (case-insensitive)."""
  if _AUTH_SCHEME_ONLY_RE.fullmatch(scheme) is None:
    return False
  low = scheme.lower()
  return (
      low in _KNOWN_HTTP_AUTH_SCHEMES
      or low.startswith("aws4-")
      or low.startswith("scram-")
  )


def _hard_line_stop_bounded(
    text: str, pos: int, limit: int, max_scan: int = 513
) -> int:
  """Returns the next hard line terminator (`\\r`, `\\n`, U+2028, U+2029) within a bounded scan."""
  stop = min(limit, pos + max_scan)
  i = pos
  while i < stop and text[i] not in "\r\n\u2028\u2029":
    i += 1
  return i


def _is_safe_diag_host(val: str) -> bool:
  """True iff `val` is a bounded hostname[:port] or IPv4[:port] without userinfo or secret shapes."""
  if not val or len(val) > 128 or not val.isascii():
    return False
  if any(ch in "@/?#=_\\ \t\r\n\x00" for ch in val):
    return False
  colon_idx = val.find(":")
  if colon_idx != -1:
    if val.find(":", colon_idx + 1) != -1:
      return False
    host_part = val[:colon_idx]
    port_part = val[colon_idx + 1 :]
    if not (
        port_part
        and len(port_part) <= 5
        and port_part.isdigit()
        and not port_part.startswith("0")
        and 1 <= int(port_part) <= 65535
    ):
      return False
  else:
    host_part = val
  if not host_part:
    return False
  raw_labels = host_part.split(".")
  if len(raw_labels) == 1:
    return host_part.lower() == "localhost" and (
        host_part == host_part.lower() or host_part == host_part.upper()
    )
  if len(raw_labels) == 4 and all(
      lbl.isdigit()
      and (lbl == "0" or not lbl.startswith("0"))
      and 0 <= int(lbl) <= 255
      for lbl in raw_labels
  ):
    return True
  if not (2 <= len(raw_labels) <= 6):
    return False
  tld = raw_labels[-1].lower()
  if not (2 <= len(tld) <= 16 and tld.isalpha()):
    return False
  for raw_lbl in raw_labels:
    # Reject mixed-case labels (e.g. Base64/JWT segments) while allowing
    # single-case labels such as US-EAST-1 or BQ alongside lowercase domains.
    if raw_lbl != raw_lbl.lower() and raw_lbl != raw_lbl.upper():
      return False
    # Reject long all-uppercase alphanumeric labels (e.g. ZZSECRETPASSWORD.COM)
    # and hyphenated all-uppercase labels with >= 8 uppercase letters
    # (e.g. ZZSECRET-PASSWORD.COM), while allowing short region/service labels
    # such as US-EAST-1.example.com and BQ.googleapis.com.
    if raw_lbl.isupper() and (
        (raw_lbl.isalnum() and len(raw_lbl) >= 8)
        or sum(1 for c in raw_lbl if "A" <= c <= "Z") >= 8
    ):
      return False
    lbl = raw_lbl.lower()
    if _SAFE_DIAG_HOST_LABEL_RE.fullmatch(lbl) is None:
      return False
    if lbl.startswith(_SAFE_DIAG_SECRET_PREFIXES):
      return False
    if len(lbl) >= 16 and any(c.isdigit() for c in lbl) and any(
        c.isalpha() for c in lbl
    ):
      return False
  return True


def _is_safe_diag_path(val: str) -> bool:
  """True iff `val` is a bounded URL path without query/userinfo/secret-like segments."""
  if (
      not val
      or len(val) > 128
      or not val.isascii()
      or _SAFE_DIAG_PATH_ALLOWED_RE.fullmatch(val) is None
  ):
    return False
  segs = [seg for seg in val.split("/") if seg]
  if len(segs) > 10:
    return False
  prev_is_token_route = False
  for seg in segs:
    if len(seg) > 32 or seg.count(".") >= 2:
      return False
    low = seg.lower()
    if low.startswith(_SAFE_DIAG_SECRET_PREFIXES):
      return False
    is_digit_sep = (
        bool(seg)
        and all(c in "0123456789_-" for c in seg)
        and any("0" <= c <= "9" for c in seg)
    )
    if is_digit_sep:
      digit_count = sum(1 for c in seg if "0" <= c <= "9")
      if digit_count > 20 or (prev_is_token_route and digit_count >= 6):
        return False
      prev_is_token_route = False
      continue
    has_upper = any("A" <= c <= "Z" for c in seg)
    has_lower = any("a" <= c <= "z" for c in seg)
    has_digit = any("0" <= c <= "9" for c in seg)
    has_alpha = has_upper or has_lower
    is_hex = all(c in "0123456789abcdef" for c in low)
    if has_upper and has_lower and has_digit:
      return False
    if has_upper and not has_lower and len(seg) >= 8:
      return False
    if len(seg) >= 12 and has_alpha and has_digit:
      return False
    if len(seg) >= 12 and is_hex:
      return False
    if prev_is_token_route and len(seg) >= 6 and (
        (has_alpha and has_digit) or is_hex
    ):
      return False
    if has_digit and any(sub in low for sub in _SAFE_DIAG_PATH_SENSITIVE_SUBSTRS):
      return False
    prev_is_token_route = any(
        part in _SAFE_DIAG_TOKEN_ROUTE_WORDS for part in _name_parts(low)
    )
  return True


def _is_valid_set_cookie_attr(
    attr_low: str, val_clean: str, *, set_cookie: bool = True
) -> bool:
  """True iff `(attr_low, val_clean)` is a known safe cookie attribute pair.

  When `set_cookie` is False (request `Cookie` headers, where RFC 6265 §5.4
  does not define response attributes), apply tighter value bounds: `Path`
  allows only `/`, `Max-Age` allows only `0`..`86400` without leading zeros,
  and `Domain` rejects sensitive substrings.
  """
  if not val_clean:
    return False
  if attr_low == "path":
    if not set_cookie:
      return val_clean == "/"
    if _is_safe_diag_path(val_clean):
      return True
    # Allow already-redacted inner path segments (e.g. /share/[REDACTED:jwt])
    # by replacing exact redacted segments with a safe placeholder and
    # validating the full reconstructed path via `_is_safe_diag_path` so
    # cross-segment token-route checks and total-length bounds stay enforced.
    if "[REDACTED" in val_clean and val_clean.startswith("/") and len(val_clean) <= 256:
      segs = [s for s in val_clean.split("/") if s]
      if len(segs) <= 10:
        norm_segs = [
            "x" if _EXACT_REDACTED_VALUE_RE.fullmatch(s) is not None else s
            for s in segs
        ]
        if _is_safe_diag_path("/" + "/".join(norm_segs)):
          return True
    return False
  if attr_low == "domain":
    dom = val_clean[1:] if val_clean.startswith(".") else val_clean
    if ":" in dom or not _is_safe_diag_host(dom):
      return False
    if not set_cookie:
      dom_low = dom.lower()
      if any(sub in dom_low for sub in _SAFE_DIAG_PATH_SENSITIVE_SUBSTRS):
        return False
    return True
  if attr_low == "max-age" and not set_cookie:
    if val_clean == "0":
      return True
    return (
        _is_ascii_digits(val_clean)
        and len(val_clean) <= 5
        and not val_clean.startswith("0")
        and int(val_clean) <= 86400
    )
  if attr_low == "samesite":
    return val_clean.lower() in ("lax", "strict", "none")
  if attr_low == "priority":
    return val_clean.lower() in ("low", "medium", "high")
  shape = _SET_COOKIE_ATTR_SHAPES.get(attr_low)
  return shape is not None and shape.fullmatch(val_clean) is not None


_COOKIE_ATTR_LEAD_NAME_RE = re.compile(
    rf"{_HORIZ_WS_RE_CLASS}*([A-Za-z][A-Za-z-]{{0,15}})"
)
# A `;` or `,` and then a cookie pair (`; session=...`).
_DELIM_THEN_COOKIE_PAIR_RE = re.compile(
    rf"[;,]{_HORIZ_WS_RE_CLASS}*[!#$%&'*+\-.^_`|~0-9A-Za-z]+"
    rf"{_HORIZ_WS_RE_CLASS}*="
)
# Such a pair with a value that is not masked.
_DELIM_THEN_UNMASKED_PAIR_RE = re.compile(
    rf"{_DELIM_THEN_COOKIE_PAIR_RE.pattern}"
    rf"(?!{_HORIZ_WS_RE_CLASS}*[\"']?\[REDACTED)"
)


def _starts_with_cookie_attr_or_flag_name(
    text: str, start: int, end: int
) -> bool:
  """Cheap necessary condition for `_is_safe_cookie_attr_only_line`: the
  first segment must start with a cookie flag or attribute name."""
  m_name = _COOKIE_ATTR_LEAD_NAME_RE.match(text, start, end)
  if m_name is None:
    return False
  name_low = m_name.group(1).lower()
  return (
      name_low in _SET_COOKIE_FLAG_ATTRS or name_low in _SET_COOKIE_ATTR_SHAPES
  )


def _starts_delimited_cookie_attr_or_flag(
    text: str, start: int, end: int
) -> bool:
  """True when `text[start:end]` starts, after horizontal whitespace, with a
  cookie flag or attribute that a `;` or `,` on the line ends (`Secure;
  session=...`, `SameSite=Lax; ...`), so more of a cookie list may follow.
  A line or paragraph separator (U+2028, U+2029) may come before that `;`
  or `,`, after a flag as after an attribute value. A lone flag or
  attribute (`Version=1`) does not count. Runs in O(end - start) time."""
  m_name = _COOKIE_ATTR_LEAD_NAME_RE.match(text, start, end)
  if m_name is None:
    return False
  name_low = m_name.group(1).lower()
  p = m_name.end()
  while p < end and _is_horiz_ws(text[p]):
    p += 1
  if name_low in _SET_COOKIE_FLAG_ATTRS:
    while p < end and (_is_horiz_ws(text[p]) or text[p] in "\u2028\u2029"):
      p += 1
    return p < end and text[p] in ";,"
  if name_low not in _SET_COOKIE_ATTR_SHAPES or p >= end or text[p] != "=":
    return False
  return text.find(";", p, end) != -1 or text.find(",", p, end) != -1


def _ws_parted_cookie_flags_end(text: str, start: int, end: int) -> int:
  """Returns where the segment after one or more cookie flags at `start`
  starts when only horizontal whitespace parts each flag from what comes
  after it, and that segment, up to `end`, is a cookie flag or attribute
  that a `;` or `,` ends (see `_starts_delimited_cookie_attr_or_flag`) or
  a `name=value` pair, spaced or not, with a value, whether or not a `;`
  or `,` comes after it (`Secure Domain = example.com; ...`, `Secure
  theme=dark; ...`, `Secure session=...`), or with an empty value that a
  `;` or `,` and more of the line come after (`Secure a=; session=...`).
  A cookie list may then go on as after `Secure;`. A diagnostic field
  there (`Secure status = 403`, `Secure path=/v1/x`) does not count, but
  a request cookie `Path` attribute does (`Secure Path=/v1/x`; see
  `_is_request_cookie_attr_name`). Returns -1 otherwise. Runs in
  O(end - start) time."""
  p = start
  seg = -1
  while True:
    m = _COOKIE_ATTR_LEAD_NAME_RE.match(text, p, end)
    if m is None or m.group(1).lower() not in _SET_COOKIE_FLAG_ATTRS:
      break
    w = m.end()
    if w >= end or not _is_horiz_ws(text[w]):
      break
    while w < end and _is_horiz_ws(text[w]):
      w += 1
    if w >= end or text[w] in ";,":
      break
    p = seg = w
  if seg == -1:
    return -1
  if _starts_delimited_cookie_attr_or_flag(text, seg, end):
    return seg
  m = _SPACED_COOKIE_NAME_RE.match(text, seg, min(end, seg + 64))
  if m is None or (
      m.group(0).lower() in _DIAG_STOP_KEYS
      and not _is_request_cookie_attr_name(m.group(0))
  ):
    return -1
  eq = m.end()
  while eq < end and _is_horiz_ws(text[eq]):
    eq += 1
  if eq >= end or text[eq] != "=":
    return -1
  eq += 1
  while eq < end and _is_horiz_ws(text[eq]):
    eq += 1
  if eq >= end:
    return -1
  if text[eq] in ";,":
    # An empty value counts when more of the line comes after its `;` or
    # `,` (`Secure a=; session=...`), but not at the end (`Secure a=;`).
    after = eq + 1
    while after < end and (_is_horiz_ws(text[after]) or text[after] in ";,"):
      after += 1
    if after >= end:
      return -1
  return seg


def _ws_parted_cookie_pair_at(text: str, start: int, end: int) -> bool:
  """True when cookie flags at `start` that only horizontal whitespace
  parts from what comes after them come before a `name=value` pair, up to
  `end`, that is not a cookie flag or attribute that a `;` or `,` ends
  (`Secure session=...`, `Secure theme=dark; HttpOnly`, `Secure
  Path=/v1/x`; see `_ws_parted_cookie_flags_end`). Runs in O(end - start)
  time."""
  seg = _ws_parted_cookie_flags_end(text, start, end)
  return seg != -1 and not _starts_delimited_cookie_attr_or_flag(
      text, seg, end
  )


def _ws_parted_cookie_flags_skip(text: str, start: int, end: int) -> int:
  """Returns where the text after the cookie flags at `start` starts when
  only horizontal whitespace parts each flag from more text, up to `end`,
  that is not a `;` or `,` (`SameSite=Lax` in `Secure SameSite=Lax`,
  `HttpOnly` in `Secure HttpOnly`), or `start` when no such flag is there.
  Runs in O(end - start) time."""
  p = start
  while True:
    m = _COOKIE_ATTR_LEAD_NAME_RE.match(text, p, end)
    if m is None or m.group(1).lower() not in _SET_COOKIE_FLAG_ATTRS:
      return p
    w = m.end()
    if w >= end or not _is_horiz_ws(text[w]):
      return p
    while w < end and _is_horiz_ws(text[w]):
      w += 1
    if w >= end or text[w] in ";,":
      return p
    p = w


def _starts_with_ws_parted_cookie_flags(
    text: str, start: int, end: int
) -> bool:
  """True when `text[start:end]` starts, after `;`, `,` and horizontal
  whitespace, with cookie flags that only whitespace parts from more text
  (`; Secure SameSite=Lax`, `Secure HttpOnly`; see
  `_ws_parted_cookie_flags_skip`). Runs in O(end - start) time."""
  p = start
  while p < end and (text[p] in ";," or _is_horiz_ws(text[p])):
    p += 1
  return _ws_parted_cookie_flags_skip(text, p, end) > p


def _starts_cookie_list_segment(
    text: str, start: int, end: int, *, set_cookie: bool
) -> bool:
  """True when `text[start:end]` starts, after horizontal whitespace, with a
  cookie flag or attribute that a `;` or `,` ends (see
  `_starts_delimited_cookie_attr_or_flag`), or with cookie flags that only
  whitespace parts from a segment that is such a flag or attribute or that
  is not a safe cookie attribute in the cookie header that `set_cookie`
  names (`Secure Domain = example.com; ...`, `Secure theme=dark; ...`,
  `Secure session=...`, but not `Secure Path=/`; see
  `_ws_parted_cookie_flags_end`). More of a cookie list may then follow.
  Runs in O(end - start) time."""
  if _starts_delimited_cookie_attr_or_flag(text, start, end):
    return True
  seg = _ws_parted_cookie_flags_end(text, start, end)
  if seg == -1:
    return False
  if _starts_delimited_cookie_attr_or_flag(text, seg, end):
    return True
  e = end
  while e > seg and (text[e - 1] in ";," or _is_horiz_ws(text[e - 1])):
    e -= 1
  return not _is_safe_cookie_attr_only_line(
      text, seg, e, set_cookie=set_cookie
  )


def _next_line_may_go_on_with_cookie_list(
    text: str, line_end: int, limit: int, base_indent: int, *, set_cookie: bool
) -> bool:
  """True when the line break at `line_end` comes before a line, up to
  `limit`, that a cookie list may go on into: one folded deeper than
  `base_indent` (`  session=...`), or one that starts, after horizontal
  whitespace, with `;` or `,` (`; session=...`), with a cookie flag or
  attribute that a `;` or `,` ends (`Secure; session=...`), also after
  flags that only whitespace parts from it or from a pair (`Secure
  theme=dark; ...`; see `_starts_cookie_list_segment`), or with a lone
  flag or attribute that may run on (see
  `_lone_cookie_attr_line_may_run_on`). Runs in O(length of that line)
  time plus the whitespace that starts the line after it."""
  nx = line_end
  if text.startswith("\r\n", nx, limit):
    nx += 2
  elif nx < limit and text[nx] in "\r\n":
    nx += 1
  else:
    return False
  ln = nx
  while nx < limit and _is_horiz_ws(text[nx]):
    nx += 1
  if nx >= limit or text[nx] in "\r\n":
    return False
  if nx - ln > base_indent or text[nx] in ";,":
    return True
  nx_stop = min(_line_stop(text, nx), limit)
  return _starts_cookie_list_segment(
      text, nx, nx_stop, set_cookie=set_cookie
  ) or _lone_cookie_attr_line_may_run_on(
      text, nx, nx_stop, set_cookie=set_cookie, limit=limit
  )


def _lone_cookie_attr_line_may_run_on(
    text: str, start: int, end: int, *, set_cookie: bool, limit: int = -1
) -> bool:
  """True when `text[start:end]` holds, after horizontal whitespace, only
  a cookie flag (`Secure`) or attribute (`SameSite=Lax`, `Path =
  /billing/1`, or an `Expires` date with or without its comma, `Expires=Wed
  21 Oct 2026 07:28:00 GMT`), or a run of them that only horizontal
  whitespace parts (`Secure HttpOnly`, `SameSite=Lax Secure`; see
  `_ws_parted_cookie_attr_run_kind`), and either a non-blank line follows
  it or an attribute there is not one the cookie header keeps readable
  (`Path=/billing/1` in a request `Cookie:`, see
  `_is_valid_set_cookie_attr`). A cookie list may then run on past that
  line, as past the same flags and attributes with `;` between them. A
  lone flag or in-bounds attribute, or a run of them, that ends the text,
  or that a blank line follows (`Version=1`), does not count. The next line
  is read only up to `limit` (the end of the text when it is negative),
  and a NUL there ends the text. Runs in O(end - start) time plus the
  whitespace that starts the next line."""
  stop = len(text) if limit < 0 else min(len(text), limit)
  m_name = _COOKIE_ATTR_LEAD_NAME_RE.match(text, start, end)
  if m_name is None:
    return False
  name_low = m_name.group(1).lower()
  p = m_name.end()
  while p < end and _is_horiz_ws(text[p]):
    p += 1
  if name_low in _SET_COOKIE_FLAG_ATTRS:
    if p < end:
      kind = _ws_parted_cookie_attr_run_kind(
          text, start, end, set_cookie=set_cookie
      )
      if kind == 0:
        return False
      if kind == 1:
        return True
  else:
    if name_low not in _SET_COOKIE_ATTR_SHAPES or p >= end or text[p] != "=":
      return False
    p += 1
    while p < end and _is_horiz_ws(text[p]):
      p += 1
    v_s = p
    m_date = (
        _SET_COOKIE_ATTR_SHAPES["expires"].match(text, p, end)
        if name_low == "expires"
        else None
    )
    if m_date is not None:
      p = m_date.end()
    else:
      while p < end and not text[p].isspace() and text[p] not in ";,":
        p += 1
    v_e = p
    while p < end and _is_horiz_ws(text[p]):
      p += 1
    if v_e == v_s:
      return False
    if p < end:
      kind = _ws_parted_cookie_attr_run_kind(
          text, start, end, set_cookie=set_cookie
      )
      if kind == 0:
        return False
      if kind == 1:
        return True
    elif not _is_valid_set_cookie_attr(
        name_low, text[v_s:v_e], set_cookie=set_cookie
    ):
      return True
  nx = end
  if text.startswith("\r\n", nx, stop):
    nx += 2
  elif nx < stop and text[nx] in "\r\n":
    nx += 1
  else:
    return False
  while nx < stop and _is_horiz_ws(text[nx]):
    nx += 1
  return nx < stop and text[nx] not in "\r\n\x00"


def _is_lead_delim_plain_cookie_pair_line(
    text: str, start: int, end: int, *, set_cookie: bool, closer: str = ""
) -> bool:
  """True when `text[start:end]` starts with `;` (or with `,`, which also
  separates cookies in a `Set-Cookie` header) and then, after more
  delimiters and horizontal whitespace, a plain `name=value` pair that is
  neither a cookie flag or attribute nor a diagnostic stop field
  (`; session=abc`, `;; id = 7`, but not `; Path=/` or `; status=403`).
  Such a line goes on with the cookie list. Runs in O(end - start) time."""
  if start >= end or text[start] not in (";," if set_cookie else ";"):
    return False
  p = start + 1
  while p < end and (text[p] in ";," or _is_horiz_ws(text[p])):
    p += 1
  key = _match_diag_kv_prefix(text, p, end, closer)
  if key is None:
    if not _is_spaced_cookie_pair_at(text, p, end):
      return False
    key = text[p : _SPACED_COOKIE_NAME_RE.match(text, p, end).end()].lower()
  return (
      key not in _DIAG_STOP_KEYS
      and key not in _SET_COOKIE_ATTR_SHAPES
      and key not in _SET_COOKIE_FLAG_ATTRS
  )


def _is_cookie_list_cont_line(
    text: str,
    start: int,
    end: int,
    limit: int,
    *,
    set_cookie: bool,
    closer: str = "",
    comma_lead: bool = False,
    ws_runs: bool = False,
) -> bool:
  """True when `text[start:end]`, a line or a run between line or
  paragraph separators that starts after horizontal whitespace, goes on
  with a cookie list, as such a line does after a wrapped cookie value: a
  `;`-led plain pair (`; session=...`; see
  `_is_lead_delim_plain_cookie_pair_line`), a `;`-led diagnostic field that
  is not a safe stop line (`; session_id=...`, `; status=403; session=...`,
  or spaced as `; session_id = ...`; see `_is_unsafe_spaced_diag_field`), a
  `;`-led attribute out of the header's bounds (`; Path=/billing/1` in a
  request `Cookie`), or a cookie flag or attribute that a delimiter ends
  before more than flags and attributes (`; Secure; session=...`,
  `Secure; session=...`), also after cookie flags that only whitespace
  parts from it or from a pair (`; Secure Domain=example.com; session=...`;
  see `_ws_parted_cookie_flags_end`). A `Set-Cookie` line may also start
  with `,`, and so may a request `Cookie` line when `comma_lead` holds, as
  far as diagnostic fields and attributes go (`, Path=/billing/1`). With
  `ws_runs`, a led attribute that only whitespace parts from more flags
  and attributes, each of which the header keeps readable (`; SameSite=Lax
  Secure`; see `_ws_parted_cookie_attr_run_kind`), is read as the same run
  with `;` between them, not as one attribute with a value out of bounds.
  The diagnostic checks read no further than `limit`. Runs in O(end -
  start) time."""
  if _is_lead_delim_plain_cookie_pair_line(
      text, start, end, set_cookie=set_cookie, closer=closer
  ):
    return True
  lead = start < end and text[start] in (
      ";," if set_cookie or comma_lead else ";"
  )
  p = start
  while p < end and (text[p] in ";," or _is_horiz_ws(text[p])):
    p += 1
  if p >= end:
    return False
  if lead:
    if (
        (
            _match_diag_kv_prefix(text, p, end, closer) in _DIAG_STOP_KEYS
            and not _is_safe_wrapped_diag_stop_line(
                text,
                p,
                limit,
                closer,
                allow_quoted_msg=True,
                cookie_semicolon_strict=True,
                request_cookie=not set_cookie,
            )
        )
        or _is_unsafe_spaced_diag_field(text, p, end, limit, closer)
        or _line_has_unsafe_diag_stop_tail(
            text,
            p,
            limit,
            closer,
            cookie_semicolon_strict=True,
            spaced_keys=True,
            request_cookie=not set_cookie,
        )
    ):
      return True
    eq = text.find("=", p, min(end, p + 32))
    name_low = _strip_horiz_ws(text[p:eq]).lower() if eq != -1 else ""
    if name_low in _SET_COOKIE_ATTR_SHAPES:
      f_e = text.find(";", eq, end)
      if f_e == -1:
        f_e = end
      if f_e - eq > 1025:
        return True
      val = _strip_horiz_ws(text[eq + 1 : f_e])
      if (
          val
          and _EXACT_REDACTED_VALUE_RE.fullmatch(val) is None
          and not _is_valid_set_cookie_attr(
              name_low, val, set_cookie=set_cookie
          )
      ):
        if not (
            ws_runs
            and _ws_parted_cookie_attr_run_kind(
                text, p, f_e, set_cookie=set_cookie
            )
            == 2
        ):
          return True
        e = end
        while e > p and (text[e - 1] in ";," or _is_horiz_ws(text[e - 1])):
          e -= 1
        return not _is_safe_cookie_attr_only_line(
            text, p, e, set_cookie=set_cookie, flag_led=False
        )
  seg = _ws_parted_cookie_flags_end(text, p, end)
  if seg != -1:
    p = seg
  elif not _starts_delimited_cookie_attr_or_flag(text, p, end):
    return False
  e = end
  while e > p and (text[e - 1] in ";," or _is_horiz_ws(text[e - 1])):
    e -= 1
  return not _is_safe_cookie_attr_only_line(text, p, e, set_cookie=set_cookie)


def _is_own_header_value(text: str, start: int, end: int) -> bool:
  """True when `text[start:end]`, without the horizontal whitespace around
  it, is a header value of its own (`abc123`, `[REDACTED]`, `Bearer
  [REDACTED]`): not empty, not led by `;` or `,`, not ending in a header
  name (`X-Api-Key:`), and neither quoted nor bracketed unless it is a
  redaction marker. Runs in O(end - start) time."""
  p = start
  while p < end and _is_horiz_ws(text[p]):
    p += 1
  e = end
  while e > p and _is_horiz_ws(text[e - 1]):
    e -= 1
  if p >= e or text[p] in ";," or text[e - 1] == ":":
    return False
  return (
      text[p] not in ")}]{[\\\"'`<"
      or _REDACTED_VALUE_RE.match(text, p, e) is not None
  )


def _inline_header_name_ends_at(
    text: str, start: int, floor: int, e: int
) -> bool:
  """True when a sensitive header name and colon (`X-Api-Key:`) that
  starts at or after `floor` ends at `e`, after a cookie value that starts
  at `start` and a `;`/`,` or whitespace boundary (see
  `_inline_sensitive_header_value_end`). Runs in O(e - floor) time plus
  the delimiters and whitespace before the name."""
  m = _INLINE_SENSITIVE_HDR_RE.search(text, floor, e)
  while m is not None and m.end() != e:
    m = _INLINE_SENSITIVE_HDR_RE.search(text, m.end(), e)
  return (
      m is not None
      and _inline_sensitive_header_value_end(text, start, m.start()) != -1
  )


def _is_cookie_flag_or_attr_run(text: str, start: int, end: int) -> bool:
  """True when `text[start:end]` holds only cookie flags (`HttpOnly`),
  cookie attributes whose value is one word (`SameSite=Lax`, `Path =
  /billing/1`) or an `Expires` date, which holds a comma and spaces
  (`Expires=Wed, 21 Oct 2026 07:28:00 GMT`), `;` or `,`, and horizontal
  whitespace (`; HttpOnly`). Only horizontal whitespace may part a flag or
  attribute from the next one (`Secure SameSite=Lax`, `SameSite=Lax
  Secure`), as a `;` does. Runs in O(end - start) time."""
  p = start
  while True:
    while p < end and (text[p] in ";," or _is_horiz_ws(text[p])):
      p += 1
    if p >= end:
      return True
    m_name = _COOKIE_ATTR_LEAD_NAME_RE.match(text, p, end)
    if m_name is None:
      return False
    name_low = m_name.group(1).lower()
    p = m_name.end()
    while p < end and _is_horiz_ws(text[p]):
      p += 1
    if name_low in _SET_COOKIE_FLAG_ATTRS:
      if p < end and text[p] not in ";," and p == m_name.end():
        return False
      continue
    if name_low not in _SET_COOKIE_ATTR_SHAPES or p >= end or text[p] != "=":
      return False
    p += 1
    while p < end and _is_horiz_ws(text[p]):
      p += 1
    v_s = p
    m_date = (
        _SET_COOKIE_ATTR_SHAPES["expires"].match(text, p, end)
        if name_low == "expires"
        else None
    )
    if m_date is not None:
      p = m_date.end()
    else:
      while p < end and not text[p].isspace() and text[p] not in ";,":
        p += 1
    if p == v_s:
      return False
    v_e = p
    while p < end and _is_horiz_ws(text[p]):
      p += 1
    if p < end and text[p] not in ";," and p == v_e:
      return False


def _is_word_then_cookie_flags(
    text: str, start: int, end: int, *, scheme: bool = False
) -> bool:
  """True when `text[start:end]`, after any horizontal whitespace and line
  or paragraph separators (U+2028, U+2029), holds no more than one word,
  with no whitespace, `;` or `,` in it, and then a run that
  `_is_cookie_flag_or_attr_run` takes and that holds more than horizontal
  whitespace: a `;` or `,` (`abc; `), or cookie flags or attributes
  (`[REDACTED]; Secure; `, `; Secure; `, `abc; HttpOnly; SameSite=Lax `,
  `abc; Secure SameSite=Lax `). Only horizontal whitespace may follow the
  word when it is the mask (`[REDACTED] `), which such a value with cookie
  flags parted by whitespace becomes. With `scheme`, a `Bearer` or `Basic`
  scheme and horizontal whitespace may come before that word
  (`Bearer [REDACTED]; Secure; `, `Basic abc; `), but not alone
  (`Bearer `). Runs in O(end - start) time."""
  p = start
  while p < end and (_is_horiz_ws(text[p]) or text[p] in "\u2028\u2029"):
    p += 1
  if scheme:
    m_sc = _BEARER_BASIC_SCHEME_RE.match(text, p, end)
    if (
        m_sc is not None
        and m_sc.end() < end
        and _is_horiz_ws(text[m_sc.end()])
    ):
      q = m_sc.end()
      while q < end and _is_horiz_ws(text[q]):
        q += 1
      if q < end and not text[q].isspace() and text[q] not in ";,":
        p = q
  word_at = p
  while p < end and not text[p].isspace() and text[p] not in ";,":
    p += 1
  q = p
  while q < end and _is_horiz_ws(text[q]):
    q += 1
  if q >= end:
    return text[word_at:p] == REDACTED
  return _is_cookie_flag_or_attr_run(text, p, end)


def _starts_with_cookie_pair(text: str, start: int, end: int) -> bool:
  """True when `text[start:end]` starts with a cookie name, an `=` and a
  value character that is no whitespace, `;` or `,` (`sid=1`), a pair that
  a first pass keeps as one (`sid=[REDACTED]`). Runs in O(length of that
  name) time."""
  m = _COOKIE_NAME_RE.match(text, start, end)
  if m is None:
    return False
  e = m.end()
  return (
      e + 1 < end
      and text[e] == "="
      and not text[e + 1].isspace()
      and text[e + 1] not in ";,"
  )


def _starts_own_line(text: str, pos: int) -> bool:
  """True when only horizontal whitespace comes before `pos` on its line:
  between `pos` and the start of `text`, or a carriage return or line feed
  before it. Runs in O(length of that whitespace) time."""
  p = pos
  while p > 0 and _is_horiz_ws(text[p - 1]):
    p -= 1
  return p == 0 or text[p - 1] in "\r\n"


def _is_word_then_cookie_flags_and_headers(
    text: str,
    start: int,
    end: int,
    memo: dict[tuple[int, int], bool] | None = None,
) -> bool:
  """True when `text[start:end]` is a value that `_is_word_then_cookie_flags`
  passes, with a scheme allowed or not (`Bearer [REDACTED]; Secure; `), or
  such a value and then sensitive headers other than `Cookie` or
  `Set-Cookie`, each with such a value of its own (`[REDACTED];
  Authorization: Bearer [REDACTED]; Secure; `, `abc; Secure; X-Api-Key:
  def; `). `memo` keeps the answer for the value of each of those headers,
  so the values of a line that repeats them read it once between them. Runs
  in O(end - start) time."""
  if _is_word_then_cookie_flags(text, start, end):
    return True
  if memo is None:
    memo = {}
  seen = []
  p = start
  while True:
    while p < end and (_is_horiz_ws(text[p]) or text[p] in "\u2028\u2029"):
      p += 1
    result = memo.get((p, end))
    if result is not None:
      break
    seen.append((p, end))
    m = _INLINE_SENSITIVE_HDR_RE.search(text, p, end)
    if not _is_word_then_cookie_flags(
        text, p, end if m is None else m.start(), scheme=True
    ):
      result = False
      break
    if m is None:
      result = True
      break
    if m.group(0)[:-1].strip().lower() in ("cookie", "set-cookie"):
      result = False
      break
    p = m.end()
  for key in seen:
    memo[key] = result
  return result


def _ws_parted_cookie_attr_run_kind(
    text: str, start: int, end: int, *, set_cookie: bool
) -> int:
  """Returns the kind of run that `_ws_parted_cookie_attr_run_scan`
  finds in `text[start:end]`: 0, 1 or 2. Runs in O(end - start) time."""
  return _ws_parted_cookie_attr_run_scan(
      text, start, end, set_cookie=set_cookie
  )[0]


def _ws_parted_cookie_attr_run_scan(
    text: str, start: int, end: int, *, set_cookie: bool
) -> tuple[int, int]:
  """Returns `(kind, last)`. `kind` is 0 unless `text[start:end]` holds,
  with only horizontal whitespace around and between them, two or more
  cookie flags or attributes (`Secure SameSite=Lax`, `SameSite=Lax Secure`,
  `Secure HttpOnly`, `Secure Max-Age = 123456`), each attribute with a
  one-word value or an `Expires` date read whole, and no `;` or `,` outside
  such a date. Such a run reads as the same flags and attributes with `;`
  between them. `kind` is 2 when each of them also stays readable as a
  segment of its own in the cookie header that `set_cookie` names: a
  cookie flag, or an attribute that header keeps (see
  `_is_cookie_attr_name_allowed`) with a value in its bounds (see
  `_is_valid_set_cookie_attr`), and there are no more than 32 of them; 1
  otherwise. `last` is where the last flag or attribute of the run starts,
  or -1 when `kind` is 0. Runs in O(end - start) time."""
  p = start
  count = 0
  safe = True
  last = -1
  while True:
    while p < end and _is_horiz_ws(text[p]):
      p += 1
    if p >= end:
      if count < 2:
        return 0, -1
      return (2 if safe else 1), last
    m_name = _COOKIE_ATTR_LEAD_NAME_RE.match(text, p, end)
    if m_name is None:
      return 0, -1
    last = p
    name = m_name.group(1)
    name_low = name.lower()
    p = m_name.end()
    count += 1
    if count > 32:
      safe = False
    if name_low in _SET_COOKIE_FLAG_ATTRS:
      if p < end and not _is_horiz_ws(text[p]):
        return 0, -1
      continue
    while p < end and _is_horiz_ws(text[p]):
      p += 1
    if name_low not in _SET_COOKIE_ATTR_SHAPES or p >= end or text[p] != "=":
      return 0, -1
    p += 1
    while p < end and _is_horiz_ws(text[p]):
      p += 1
    v_s = p
    m_date = (
        _SET_COOKIE_ATTR_SHAPES["expires"].match(text, p, end)
        if name_low == "expires"
        else None
    )
    if m_date is not None:
      p = m_date.end()
    else:
      while p < end and not text[p].isspace() and text[p] not in ";,":
        p += 1
    if p == v_s or (p < end and not _is_horiz_ws(text[p])):
      return 0, -1
    if safe and not (
        _is_cookie_attr_name_allowed(name, set_cookie)
        and _is_valid_set_cookie_attr(
            name_low, text[v_s:p], set_cookie=set_cookie
        )
    ):
      safe = False


def _is_safe_ws_parted_cookie_attr_run(
    text: str,
    start: int,
    end: int,
    *,
    set_cookie: bool,
    flag_led: bool = False,
) -> bool:
  """True when `text[start:end]` holds two or more cookie flags or
  attributes that only horizontal whitespace parts, each of which stays
  readable as a segment of its own in the cookie header that `set_cookie`
  names (`Secure SameSite=Lax`, `Secure HttpOnly`, or `Secure Max-Age =
  123456` in a `Set-Cookie` header; see `_ws_parted_cookie_attr_run_kind`).
  A cookie value keeps such a run readable, as it keeps the same flags and
  attributes with `;` between them. With `flag_led`, a cookie flag must
  also lead the run: a run that an attribute leads (`SameSite=Lax Secure`)
  also reads as that attribute with a value that whitespace parts, so a
  line of it on its own is not taken as safe. Runs in O(end - start)
  time."""
  if flag_led:
    m_lead = _COOKIE_ATTR_LEAD_NAME_RE.match(text, start, end)
    if m_lead is None or m_lead.group(1).lower() not in _SET_COOKIE_FLAG_ATTRS:
      return False
  return (
      _ws_parted_cookie_attr_run_kind(text, start, end, set_cookie=set_cookie)
      == 2
  )


def _ws_parted_cookie_pair_in(text: str, start: int, end: int) -> bool:
  """True when `text[start:end]`, which comes after other text of its
  cookie segment, holds a `=` that text other than horizontal whitespace
  follows there, as a cookie pair does (`session=...`), with whitespace
  around its `=` or not (`session = ...`) and whatever its name holds
  (`a/b=...`, `=...`). Runs in O(end - start) time."""
  q = end
  while q > start and _is_horiz_ws(text[q - 1]):
    q -= 1
  if q - 1 <= start:
    return False
  return text.find("=", start, q - 1) != -1


def _ws_parted_word_then_cookie_pair_in(
    text: str, start: int, end: int
) -> bool:
  """True when `text[start:end]`, which comes after other text of its
  cookie segment, holds a word with no `=` that only horizontal whitespace
  parts from a cookie pair after it (`x session=...`, `while calling
  session=...`, `env=prod x session=...`; see `_ws_parted_cookie_pair_in`).
  A name that whitespace parts from its `=`, and a value that whitespace
  parts from the `=` before it, belong to that field (`status = 403`,
  `Path = /`, `status= 403`), so neither is such a word. Runs in O(end -
  start) time."""
  p = start
  while p < end and _is_horiz_ws(text[p]):
    p += 1
  value_next = False
  while p < end:
    t = p
    while t < end and not _is_horiz_ws(text[t]):
      t += 1
    n = t
    while n < end and _is_horiz_ws(text[n]):
      n += 1
    if value_next:
      value_next = False
    elif text.find("=", p, t) != -1:
      value_next = text[t - 1] == "="
    elif not text.startswith("=", n, end):
      return _ws_parted_cookie_pair_in(text, t, end)
    p = n
  return False


def _ws_parted_text_joins_cookie_segment(
    text: str, seg_start: int, tok_start: int, seg_end: int, line_end: int
) -> bool:
  """True when the text from `tok_start` to `seg_end`, which only
  horizontal whitespace parts from the cookie segment text before it
  (from `seg_start`, after a delimiter), reads as part of that segment, as
  one line of the same text does, rather than as text after the cookie
  value: a `;` at `seg_end` ends the segment on its line (`; SameSite=Lax
  Secure session=...;`, `; Secure x status=200;`); the segment opens with
  a token that holds `=` after its first character (an attribute or a
  pair) and the text from `tok_start` holds a pair (see
  `_ws_parted_cookie_pair_in`; `; SameSite=Lax session=...`, `; c=...
  session = ...`, `; a/b=... s=...`); or the segment opens with a flag or
  a word and the text from `tok_start` holds a word before a pair (see
  `_ws_parted_word_then_cookie_pair_in`; `; Secure x session=...`, `;
  HttpOnly while calling session=...`). Prose (`; Path=/ secure
  connection failed`, `; HttpOnly while calling BigQuery`) and a pair
  right after a flag that ends the line (`; HttpOnly env=prod`) stay text
  after the value. Runs in O(seg_end - seg_start) time."""
  if seg_end < line_end and text[seg_end] == ";":
    return True
  p = seg_start
  while p < seg_end and _is_horiz_ws(text[p]):
    p += 1
  lead_e = p
  while lead_e < seg_end and not _is_horiz_ws(text[lead_e]):
    lead_e += 1
  if text.find("=", p, lead_e) <= p:
    return _ws_parted_word_then_cookie_pair_in(
        text, max(tok_start, lead_e), seg_end
    )
  return _ws_parted_cookie_pair_in(text, max(tok_start, lead_e), seg_end)


def _lead_delim_cookie_line_goes_on(
    text: str, start: int, end: int, *, set_cookie: bool, lead_comma: bool
) -> bool:
  """True when `text[start:end]`, the text of a line after the `;` that
  leads it (or, with `lead_comma`, the `,` that leads a `Set-Cookie`
  line) and the delimiters and whitespace after it, goes on with a cookie
  list on the row path, as one line of the same text does: a flag after a
  `;` in `Set-Cookie` (`; Secure ...`); a first word or flag that only
  whitespace parts from a cookie pair before the `;` that ends its
  segment (`; Secure x session=...;`, `; while calling session=...;`); or
  a first word, or a flag and a word, before a pair with no `;` after it
  on the line (`; while calling session=...`, `; Secure x session=...`),
  as well as the same segments after a `,` in `Set-Cookie` (`, Secure x
  session=...;`). Runs in O(end - start) time."""
  f_end = start
  while (
      f_end < end and not _is_horiz_ws(text[f_end]) and text[f_end] not in ";,"
  ):
    f_end += 1
  lead_tok = text[start:f_end].lower()
  semi_i = text.find(";", f_end, end)
  if not lead_comma and set_cookie and lead_tok in _SET_COOKIE_FLAG_ATTRS:
    return True
  if semi_i != -1 and not lead_comma:
    return _ws_parted_cookie_pair_in(text, f_end, semi_i)
  if "=" in lead_tok:
    return False
  return _ws_parted_word_then_cookie_pair_in(
      text,
      f_end if lead_tok in _SET_COOKIE_FLAG_ATTRS else start,
      end if semi_i == -1 else semi_i,
  )


def _is_cookie_chain_run(text: str, start: int, end: int) -> bool:
  """True when `text[start:end]`, a line or a run between line or
  paragraph separators, may come between two parts of a cookie list, as a
  line of its own does once a later pass joins the lines: a run of only
  cookie flags and attributes (`; HttpOnly`; see
  `_is_cookie_flag_or_attr_run`), or a run led by cookie flags that only
  whitespace parts from more text (`; HttpOnly x`, `Secure connection
  failed`; see `_starts_with_ws_parted_cookie_flags`), which the cookie
  bounds redact with the flags. Runs in O(end - start) time."""
  return _is_cookie_flag_or_attr_run(
      text, start, end
  ) or _starts_with_ws_parted_cookie_flags(text, start, end)


def _uni_sep_then_cookie_pair(
    text: str,
    sep: int,
    stop: int,
    *,
    set_cookie: bool,
    closer: str = "",
    memo: dict[tuple[int, int, bool, str, int, int], bool] | None = None,
    next_line_limit: int = -1,
    base_indent: int = 0,
) -> bool:
  """True when the line or paragraph separator at `sep` (U+2028, U+2029)
  comes, after more such separators and horizontal whitespace, before a
  run, up to the next separator or `stop`, that goes on with a cookie list
  (`; session=...`, `; Secure; session=...`; see
  `_is_cookie_list_cont_line`), or before a run of only cookie flags and
  attributes, or one led by flags that only whitespace parts from more
  text (see `_is_cookie_chain_run`), and then a separator for which this
  holds (`Secure`, U+2028, `; HttpOnly`, U+2028, `; session=...`), as a
  line break before such lines does. Unless `next_line_limit` is -1, such
  a run that is not empty and reaches `stop`, where only horizontal
  whitespace parts it from a line break, holds when the line after that
  break, up to `next_line_limit`, may go on with the cookie list (`a=1`,
  U+2028, `; HttpOnly`, a line break, then `; session=...`; see
  `_next_line_may_go_on_with_cookie_list`, which folds lines under
  `base_indent`). `memo` maps separators, `stop`, the kind of cookie
  header, `closer`, `next_line_limit` and `base_indent` to answers, so the
  calls for the separators of a value read each run once. Each separator
  in a run of separators and horizontal whitespace gets the answer of the
  first one, as all of them come before the same run, so the calls for the
  separators of such a run read it once, in any order. Runs in O(length of
  the runs it reads) time, plus the line after `stop`."""
  read: list[tuple[int, int, bool, str, int, int]] = []
  ans = False
  while True:
    key = (sep, stop, set_cookie, closer, next_line_limit, base_indent)
    hit = memo.get(key) if memo is not None else None
    if hit is not None:
      break
    read.append(key)
    p = sep + 1
    while p < stop and (_is_horiz_ws(text[p]) or text[p] in "\u2028\u2029"):
      if memo is not None and text[p] in "\u2028\u2029":
        key = (p, stop, set_cookie, closer, next_line_limit, base_indent)
        hit = memo.get(key)
        if hit is not None:
          break
        read.append(key)
      p += 1
    if hit is not None:
      break
    e = p
    while e < stop and text[e] not in "\u2028\u2029":
      e += 1
    if _is_cookie_list_cont_line(
        text, p, e, stop, set_cookie=set_cookie, closer=closer
    ):
      ans = True
      break
    if e >= stop:
      if (
          next_line_limit != -1
          and p < e
          and _is_cookie_chain_run(text, p, e)
      ):
        brk = stop
        while brk < next_line_limit and _is_horiz_ws(text[brk]):
          brk += 1
        ans = _next_line_may_go_on_with_cookie_list(
            text, brk, next_line_limit, base_indent, set_cookie=set_cookie
        )
      break
    if not _is_cookie_chain_run(text, p, e):
      break
    sep = e
  if hit is not None:
    ans = hit
  if memo is not None:
    for key in read:
      memo[key] = ans
  return ans


def _uni_seps_then_cookie_pairs(
    text: str,
    pos: int,
    stop: int,
    *,
    set_cookie: bool,
    next_line_limit: int = -1,
    base_indent: int = 0,
) -> bool:
  """True when each line or paragraph separator (U+2028, U+2029) from `pos`
  up to `stop` comes before a run that goes on with a cookie list (see
  `_uni_sep_then_cookie_pair`, which gets `next_line_limit` and
  `base_indent`). Runs in O(stop - pos) time, plus the line after
  `stop`."""
  memo: dict[tuple[int, int, bool, str, int, int], bool] = {}
  nxt = [text.find("\u2028", pos, stop), text.find("\u2029", pos, stop)]
  while nxt[0] != -1 or nxt[1] != -1:
    sep = nxt[0] if nxt[1] == -1 or -1 < nxt[0] < nxt[1] else nxt[1]
    if not _uni_sep_then_cookie_pair(
        text,
        sep,
        stop,
        set_cookie=set_cookie,
        memo=memo,
        next_line_limit=next_line_limit,
        base_indent=base_indent,
    ):
      return False
    k = 0 if text[sep] == "\u2028" else 1
    nxt[k] = text.find(text[sep], sep + 1, stop)
  return True


def _text_ends_after_ws(text: str, pos: int, limit: int) -> bool:
  """True when only horizontal whitespace and line breaks (CR, LF) follow
  `pos` up to `limit` and `limit` ends the text (a NUL at `limit` does not
  end it). Runs in time linear in the whitespace it passes."""
  while pos < limit and (text[pos] in "\r\n" or _is_horiz_ws(text[pos])):
    pos += 1
  return pos >= limit and limit >= len(text)


def _cookie_list_stops_after_line(
    text: str, line_end: int, limit: int, base_indent: int, *, set_cookie: bool
) -> bool:
  """True when a cookie list stops for good at the line break at
  `line_end`, or at `limit`: only whitespace follows up to the end of the
  text (see `_text_ends_after_ws`), or only a safe diagnostic stop line
  folded no deeper than `base_indent` (`status=200`; see
  `_is_safe_wrapped_diag_stop_line`) does, as the last line. Runs in time
  linear in that line and the whitespace around it."""
  if _text_ends_after_ws(text, line_end, limit):
    return True
  nx = line_end
  if text.startswith("\r\n", nx, limit):
    nx += 2
  elif nx < limit and text[nx] in "\r\n":
    nx += 1
  else:
    return False
  ln = nx
  while nx < limit and _is_horiz_ws(text[nx]):
    nx += 1
  if nx >= limit or text[nx] in "\r\n" or nx - ln > base_indent:
    return False
  s_e = _hard_line_stop_bounded(text, nx, limit)
  return (
      (s_e >= limit or text[s_e] in "\r\n")
      and _match_diag_kv_prefix(text, nx, s_e, "") in _DIAG_STOP_KEYS
      and _is_safe_wrapped_diag_stop_line(
          text,
          nx,
          limit,
          "",
          allow_quoted_msg=True,
          cookie_semicolon_strict=True,
          request_cookie=not set_cookie,
      )
      and _text_ends_after_ws(text, s_e, limit)
  )


def _line_goes_on_with_cut_cookie_list(
    text: str,
    start: int,
    line_end: int,
    limit: int,
    base_indent: int,
    *,
    set_cookie: bool,
    comma_lead: bool = False,
) -> bool:
  """True when the line that starts at `start`, after horizontal
  whitespace, and ends at `line_end` goes on with a cookie list as such a
  line does after a wrapped cookie value (`; session=...`; see
  `_is_cookie_list_cont_line`, which gets `comma_lead`), up to its first
  line or paragraph separator (U+2028, U+2029), or when that run holds
  only cookie flags and attributes, or is led by flags that only
  whitespace parts from more text (`; Secure`; see
  `_is_cookie_chain_run`), and the list may go on after it: after that
  separator (see `_uni_sep_then_cookie_pair`) or on the next line, up to
  `limit` (see `_next_line_may_go_on_with_cookie_list`, which folds lines
  under `base_indent`). A line with no such separator before a place
  where the list stops (see `_cookie_list_stops_after_line`) reads a led
  attribute that only whitespace parts from more flags and attributes
  (`; SameSite=Lax Secure;` before `status=200`) as the same run with `;`
  between them (see `_is_cookie_list_cont_line`, which then gets
  `ws_runs`), so it keeps such a line as it keeps that run. Runs in
  O(line_end - start) time plus the time to read the line after
  `line_end` and the whitespace around it."""
  e = start
  while e < line_end and text[e] not in "\u2028\u2029":
    e += 1
  if _is_cookie_list_cont_line(
      text, start, e, limit, set_cookie=set_cookie, comma_lead=comma_lead
  ) and not (
      e == line_end
      and _cookie_list_stops_after_line(
          text, line_end, limit, base_indent, set_cookie=set_cookie
      )
      and not _is_cookie_list_cont_line(
          text,
          start,
          e,
          limit,
          set_cookie=set_cookie,
          comma_lead=comma_lead,
          ws_runs=True,
      )
  ):
    return True
  if start >= e or not _is_cookie_chain_run(text, start, e):
    return False
  if e < line_end:
    return _uni_sep_then_cookie_pair(
        text,
        e,
        line_end,
        set_cookie=set_cookie,
        next_line_limit=limit,
        base_indent=base_indent,
    )
  return _next_line_may_go_on_with_cookie_list(
      text, line_end, limit, base_indent, set_cookie=set_cookie
  )


def _line_goes_on_with_cut_cookie_lists(
    text: str,
    start: int,
    line_end: int,
    limit: int,
    base_indent: int,
    *,
    cookie: bool,
    set_cookie: bool,
) -> bool:
  """True when the line that starts at `start`, after horizontal
  whitespace, goes on with the list of a request `Cookie` header when
  `cookie` holds, or with that of a `Set-Cookie` header when `set_cookie`
  holds (see `_line_goes_on_with_cut_cookie_list`). A chain of cuts may
  pass both kinds of cookie header (`Set-Cookie: a=1`, then a folded
  `Cookie: b=2`, then a folded `X-Api-Key:`), and the list may then go on
  as either kind (`, session=...` as a `Set-Cookie` list, `;
  Path=/billing/1` as a request `Cookie` list). A request `Cookie` list
  also goes on with a line that starts with `,` and goes on with a
  `Set-Cookie` list, as a request `Cookie` value takes in such a wrapped
  line (`, session=...`), or with a `,`-led field or attribute that a
  request `Cookie` list goes on with after `;` (`, Path=/billing/1`). Runs
  in O(line_end - start) time plus the line after `line_end`."""
  if cookie and _line_goes_on_with_cut_cookie_list(
      text,
      start,
      line_end,
      limit,
      base_indent,
      set_cookie=False,
      comma_lead=True,
  ):
    return True
  return bool(
      set_cookie or (cookie and text.startswith(",", start, line_end))
  ) and _line_goes_on_with_cut_cookie_list(
      text, start, line_end, limit, base_indent, set_cookie=True
  )


def _cookie_list_lines_end(
    text: str,
    pos: int,
    limit: int,
    base_indent: int,
    *,
    cookie: bool,
    set_cookie: bool,
    memo: dict[tuple[int, int, int, bool, bool], int],
) -> int:
  """Returns where the lines end, before trailing horizontal whitespace,
  that come one after another after the end of a line at `pos`, each no
  deeper than `base_indent`, and that each go on with the list of a request
  `Cookie` header when `cookie` holds, or with that of a `Set-Cookie`
  header when `set_cookie` holds (`; c=...`; see
  `_line_goes_on_with_cut_cookie_lists`), or `pos` when no such line comes
  there (also when `pos` does not end a line). Lines are read before
  `limit`. `memo` maps line ends and the other arguments to answers, so a
  run of such lines is read once for all of its line ends. Runs in
  O(length of the lines read) time, plus the line after them."""
  read: list[tuple[int, int, int, bool, bool]] = []
  p = pos
  while True:
    key = (p, limit, base_indent, cookie, set_cookie)
    hit = memo.get(key)
    if hit is not None:
      p = hit
      break
    read.append(key)
    q = p
    while q < limit and _is_horiz_ws(text[q]):
      q += 1
    if q >= limit or text[q] not in "\r\n":
      break
    ln = q + (2 if text.startswith("\r\n", q, limit) else 1)
    c = ln
    while c < limit and _is_horiz_ws(text[c]):
      c += 1
    if c >= limit or text[c] in "\r\n" or c - ln > base_indent:
      break
    line_e = min(_line_stop(text, c), limit)
    if not _line_goes_on_with_cut_cookie_lists(
        text,
        c,
        line_e,
        limit,
        base_indent,
        cookie=cookie,
        set_cookie=set_cookie,
    ):
      break
    p = line_e
    while p > c and _is_horiz_ws(text[p - 1]):
      p -= 1
  for key in read:
    memo[key] = p
  return p


def _folded_lines_before_cut_list_line(
    text: str,
    line_end: int,
    limit: int,
    base_indent: int,
    *,
    cookie: bool,
    set_cookie: bool,
) -> int:
  """Returns where the indented lines after the line break at `line_end`
  end, when one or more come there and then a line that goes on with the
  list of a cookie value that a cut ended (`  more`, then `; c=...`; see
  `_line_goes_on_with_cut_cookie_lists`, which gets `cookie` and
  `set_cookie`), else -1. None of those indented lines may hold a line or
  paragraph separator (U+2028, U+2029). `limit` ends the lines read. Runs
  in O(length of those lines) time plus the line after them."""
  fold_end = -1
  p = line_end
  while True:
    if text.startswith("\r\n", p, limit):
      p += 2
    elif p < limit and text[p] in "\r\n":
      p += 1
    else:
      return -1
    q = p
    while p < limit and _is_horiz_ws(text[p]):
      p += 1
    e = min(_line_stop(text, p), limit)
    if p >= e:
      return -1
    if fold_end != -1 and _line_goes_on_with_cut_cookie_lists(
        text, p, e, limit, base_indent, cookie=cookie, set_cookie=set_cookie
    ):
      return fold_end
    if (
        p == q
        or text.find("\u2028", p, e) != -1
        or text.find("\u2029", p, e) != -1
    ):
      return -1
    fold_end = e
    p = e


def _cut_cookie_list_run_end(
    text: str,
    line_end: int,
    limit: int,
    base_indent: int,
    *,
    cookie: bool,
    set_cookie: bool,
) -> tuple[int, int]:
  """Returns where the lines after the line break at `line_end` that go on
  with the list of a cookie value that a cut ended (`; otp=...`, then `;
  theme=...`; see `_line_goes_on_with_cut_cookie_lists`, which gets
  `cookie` and `set_cookie`) end, before horizontal whitespace, or -1 when
  the line after that break does not go on with it, and where a sensitive
  header name that ends those lines starts, or -1. A line or paragraph
  separator (U+2028, U+2029) ends those lines, and so does `limit`. So
  does a sensitive header name on the last of those lines (`; otp=...;
  X-Api-Key:`), or a `Cookie` or `Set-Cookie` name on any of them, that
  starts its line or follows a `;`, `,` or whitespace, without the `;`,
  `,` and whitespace before it: that header is then read as at a cut of
  the cookie value, so a value of it that wraps onto the next line is
  masked too. On an earlier line, any other such header is masked as an
  item of the list, as it is inside a cookie value, and so is one whose
  line indented lines fold onto before a line that goes on with the list
  (see `_folded_lines_before_cut_list_line`); those lines go on with the
  list too. Runs in O(length of those lines) time plus the lines after
  them up to the first that is not indented."""
  run_end = -1
  # Where those lines end, and the header name that ends them starts, when
  # one on the last line read does; `clip_at` is -1 when none does.
  clip_end = -1
  clip_at = -1
  p = line_end
  while True:
    brk = p
    if text.startswith("\r\n", p, limit):
      p += 2
    elif p < limit and text[p] in "\r\n":
      p += 1
    else:
      break
    while p < limit and _is_horiz_ws(text[p]):
      p += 1
    e = min(_line_stop(text, p), limit)
    if p >= e:
      break
    if not _line_goes_on_with_cut_cookie_lists(
        text, p, e, limit, base_indent, cookie=cookie, set_cookie=set_cookie
    ):
      fold_end = -1
      if clip_at != -1:
        fold_end = _folded_lines_before_cut_list_line(
            text,
            brk,
            limit,
            base_indent,
            cookie=cookie,
            set_cookie=set_cookie,
        )
      if fold_end == -1:
        break
      clip_at = -1
      run_end = fold_end
      while _is_horiz_ws(text[run_end - 1]):
        run_end -= 1
      p = fold_end
      continue
    sep = e
    for ch in "\u2028\u2029":
      k = text.find(ch, p, sep)
      if k != -1:
        sep = k
    hm = _INLINE_SENSITIVE_HDR_RE.search(text, p, sep)
    while hm is not None and not (
        hm.start() == p
        or text[hm.start() - 1] in ";,"
        or _is_horiz_ws(text[hm.start() - 1])
    ):
      hm = _INLINE_SENSITIVE_HDR_RE.search(text, hm.end(), sep)
    clip_at = -1
    if hm is not None:
      clip_at = hm.start()
      clip_end = clip_at
      while clip_end > p and (
          text[clip_end - 1] in ";," or _is_horiz_ws(text[clip_end - 1])
      ):
        clip_end -= 1
      if clip_end == p:
        clip_end = run_end
      if sep < e or hm.group().lower().startswith(("cookie", "set-cookie")):
        break
    run_end = sep
    while run_end > p and _is_horiz_ws(text[run_end - 1]):
      run_end -= 1
    if sep < e:
      break
    p = e
  if clip_at == -1:
    return run_end, -1
  if clip_end == -1:
    return -1, -1
  return clip_end, clip_at


# Most safe stop lines read before the lines that go on with a cut cookie
# list (see `_stop_lines_then_cut_list_run`).
_MAX_STOP_LINES_BEFORE_CUT_LIST = 8


def _stop_lines_then_cut_list_run(
    text: str,
    line_end: int,
    limit: int,
    base_indent: int,
    closer: str,
    *,
    cookie: bool,
    set_cookie: bool,
    earlier_starts: Sequence[int],
    earlier_ends: Sequence[int],
    secret_tokens: Sequence[str],
    secrets_truncated: bool,
) -> tuple[int, int, int]:
  """Returns where the last of the lines after the line break at
  `line_end` that each start with a diagnostic stop field and are safe
  stop lines ends (`status=401`; see `_is_safe_wrapped_diag_stop_line`,
  which gets `closer` and the rest and here lets a line led by horizontal
  whitespace follow), when the lines after them go on with the list of a
  cookie value that a cut ended (`  ; otp=...`), and where those lines
  end and a sensitive header name that ends them starts (see
  `_cut_cookie_list_run_end`, which gets `base_indent`, `cookie` and
  `set_cookie`). Returns (-1, -1, -1) when no such lines come after the
  first `_MAX_STOP_LINES_BEFORE_CUT_LIST` stop lines or fewer, or when one
  of them holds a line or paragraph separator (U+2028, U+2029). So it does
  when the first of the lines that go on with the list does not start with
  `;` or `,` after horizontal whitespace (`  HttpOnly; theme=...`), or when
  they mask a sensitive header as an item of the list (see
  `_cut_list_run_masks_header`): the header's value would then take in
  those lines and the lines after them. Lines are read before `limit`.
  Runs in O(length of the lines read) time."""
  p = line_end
  for _ in range(_MAX_STOP_LINES_BEFORE_CUT_LIST):
    if text.startswith("\r\n", p, limit):
      q = p + 2
    elif p < limit and text[p] in "\r\n":
      q = p + 1
    else:
      break
    while q < limit and _is_horiz_ws(text[q]):
      q += 1
    e = min(_line_stop(text, q), limit)
    if (
        text.find("\u2028", q, e) != -1
        or text.find("\u2029", q, e) != -1
        or _match_diag_kv_prefix(text, q, e, closer) not in _DIAG_STOP_KEYS
        or not _is_safe_wrapped_diag_stop_line(
            text,
            q,
            limit,
            closer,
            allow_quoted_msg=True,
            earlier_starts=earlier_starts,
            earlier_ends=earlier_ends,
            secret_tokens=secret_tokens,
            secrets_truncated=secrets_truncated,
            fold_ok=True,
        )
    ):
      break
    run_end, hdr_at = _cut_cookie_list_run_end(
        text, e, limit, base_indent, cookie=cookie, set_cookie=set_cookie
    )
    if run_end != -1:
      q = e + (2 if text.startswith("\r\n", e, limit) else 1)
      while q < run_end and _is_horiz_ws(text[q]):
        q += 1
      if q >= run_end or text[q] not in ";,":
        break
      if _cut_list_run_masks_header(text, q, run_end):
        break
      return e, run_end, hdr_at
    p = e
  return -1, -1, -1


def _text_after_line_sep(text: str, at: int, end: int) -> tuple[int, int]:
  """Returns where the text after the first line or paragraph separator
  (U+2028, U+2029) in `text[at:end]` starts, after horizontal whitespace
  and more separators (`; session=...` after `status=500` and a
  separator), and where it ends: the end of its line before trailing
  horizontal whitespace, or (-1, -1) when no text comes there. Runs in
  O(end - at) time."""
  m = _LINE_SEP_RE.search(text, at, end)
  if m is None:
    return -1, -1
  k = m.end()
  e = min(_line_stop(text, k), end)
  while e > k and _is_horiz_ws(text[e - 1]):
    e -= 1
  while k < e and (_is_horiz_ws(text[k]) or text[k] in "\u2028\u2029"):
    k += 1
  return (k, e) if k < e else (-1, -1)


def _peer_stop_lines_end_block(
    text: str,
    content_start: int,
    limit: int,
    indent: int,
    closer: str = "",
    *,
    secret_tokens: Sequence[str] = (),
    secrets_truncated: bool = False,
) -> int:
  """Returns where the line whose text starts at `content_start` and the
  lines after it, up to the end of `text` or a blank line, end, before the
  break of the last one, when they are safe diagnostic stop lines
  (`status=403, path=/api/v1/query`; see `_is_safe_wrapped_diag_stop_line`)
  that all have `indent` characters of horizontal whitespace before them and
  no field after a `;` or `,` that may read as a cookie pair (`;
  user_id=123456`, see `_JOINED_DIAG_TAIL_KEYS`), else -1. There may be no
  more than `_MAX_STOP_LINES_BEFORE_CUT_LIST` of them. No other line comes
  after them that a header value could take in (`  ; otp=...`, `  abc`).
  `secret_tokens` holds only the values of the header above them, so the
  caller also checks them against the other values that the text masks (see
  `_tails_with_masked_text`). Runs in O(length of those lines) time."""
  p = content_start
  for _ in range(_MAX_STOP_LINES_BEFORE_CUT_LIST):
    e = _line_stop(text, p)
    if (
        e > limit
        or _LINE_SEP_RE.search(text, p, e) is not None
        or _match_diag_kv_prefix(text, p, e, closer) not in _DIAG_STOP_KEYS
        or not _has_only_joined_diag_tail_keys(
            text, p, e, after_delim_only=True
        )
        or not _is_safe_wrapped_diag_stop_line(
            text,
            p,
            limit,
            closer,
            secret_tokens=secret_tokens,
            secrets_truncated=secrets_truncated,
            fold_ok=True,
        )
    ):
      return -1
    p = e + (2 if text.startswith("\r\n", e) else 1)
    ln = p
    while p < len(text) and _is_horiz_ws(text[p]):
      p += 1
    if p >= len(text) or text[p] in "\r\n":
      return e
    if p - ln != indent:
      return -1
  return -1


# The most characters of a diagnostic tail, joined to one line, that is read to
# find out what a second pass does with it. `_cut_tail_is_joined_diag_line`
# keeps no tail that is longer.
_MAX_JOINED_TAIL = 512


def _stop_lines_end(text: str, line_end: int, limit: int, closer: str) -> int:
  """Returns where the last of the lines after the line break at `line_end`
  that each start, after horizontal whitespace, with a diagnostic stop field
  (`status=403`) ends, or `line_end` when the first does not. A blank line
  or `limit` ends those lines. Runs in O(length of those lines) time."""
  end = line_end
  while end < limit and text[end] in "\r\n":
    p = end + (2 if text.startswith("\r\n", end, limit) else 1)
    while p < limit and _is_horiz_ws(text[p]):
      p += 1
    e = min(_line_stop(text, p), limit)
    if (
        p >= e
        or _match_diag_kv_prefix(text, p, e, closer) not in _DIAG_STOP_KEYS
    ):
      break
    end = e
  return end


class _LineEnds:
  """Where the lines of a text end, before the CR or LF there or at the end of
  the text, as `_line_stop` finds it. All line breaks are read once, on first
  use, so many positions on one long line do not each read it to its end."""

  def __init__(self, text: str) -> None:
    self._text = text
    self._breaks: list[int] | None = None

  def end_of(self, pos: int) -> int:
    """Returns where the line that holds `pos` ends, in O(log n) time."""
    if self._breaks is None:
      self._breaks = [m.start() for m in _LINE_BREAK_RE.finditer(self._text)]
    i = bisect_left(self._breaks, pos)
    return self._breaks[i] if i < len(self._breaks) else len(self._text)


def _joined_stop_line_bounds(
    text: str, pos: int, limit: int, closer: str, line_ends: _LineEnds
) -> list[tuple[int, int]]:
  """Returns where the line whose text starts at `pos` and the lines after it
  that start, after horizontal whitespace, with a diagnostic stop field
  (`status=403`) start and end, up to `limit`, without the whitespace around
  each and without the blank lines there. Ends after the line with which they
  hold more than `_MAX_JOINED_TAIL` characters, with one between two lines.
  Reads no line to its end, so it runs in O(log n) time per line plus the
  whitespace around the lines."""
  bounds: list[tuple[int, int]] = []
  size = 0
  p = pos
  while size <= _MAX_JOINED_TAIL:
    while p < limit and (_is_horiz_ws(text[p]) or text[p] in "\r\n"):
      p += 1
    if p >= limit:
      break
    line_end = min(line_ends.end_of(p), limit)
    if (
        _match_diag_kv_prefix(text, p, line_end, closer) not in _DIAG_STOP_KEYS
    ):
      break
    e = line_end
    while _is_horiz_ws(text[e - 1]):
      e -= 1
    size += e - p + (1 if bounds else 0)
    bounds.append((p, e))
    p = line_end
  return bounds


def _diag_stop_lines(
    text: str, pos: int, line_ends: _LineEnds
) -> list[tuple[int, int]]:
  """Returns the start and end of each diagnostic line below the line that
  holds `pos`: one that starts, after horizontal whitespace, with a stop field
  (`status=403`). Leaves out the whitespace around it and what comes from a NUL
  or a sensitive header name in it on. Runs in O(len(text)) time."""
  bounds: list[tuple[int, int]] = []
  p = line_ends.end_of(pos)
  while p < len(text):
    if _is_horiz_ws(text[p]) or text[p] in "\r\n":
      p += 1
      continue
    line_end = line_ends.end_of(p)
    if _match_diag_kv_prefix(text, p, line_end) in _DIAG_STOP_KEYS:
      nul = text.find("\x00", p, line_end)
      e = line_end if nul == -1 else nul
      hm = _INLINE_SENSITIVE_HDR_RE.search(text, p, e)
      if hm is not None:
        e = hm.start()
      while e > p and _is_horiz_ws(text[e - 1]):
        e -= 1
      bounds.append((p, e))
    p = line_end
  return bounds


def _joined_tail_is_kept(
    set_cookie: bool, delim: str, header: str, tail: str
) -> bool:
  """True when a second `redact_diagnostic` pass keeps `tail`, the
  diagnostic lines after a sensitive header line (see
  `_joined_stop_line_bounds`) with one space between them,
  where that header is the first one after a `Cookie` header, or after a
  `Set-Cookie` one with `set_cookie`. A first pass joins those lines, so the
  second one reads `Cookie: a=[REDACTED]; X-Api-Key: [REDACTED] status=403`
  (with `delim`, the `;` or `,` that ended the line before the header, or
  nothing), which this scans. That line has no line break, so the scan does
  not come back here. Runs in O(len(tail)) time; a tail of more than
  `_MAX_JOINED_TAIL` characters is not kept."""
  if len(tail) > _MAX_JOINED_TAIL:
    return False
  name = "Set-Cookie" if set_cookie else "Cookie"
  line = f"{name}: a=[REDACTED]{delim} {header}: [REDACTED] {tail}"
  return not _collect_sensitive_header_spans(line, allow_wrapped_value=True)


def _line_sep_follows(text: str, at: int, limit: int) -> bool:
  """True when a line or paragraph separator (U+2028, U+2029) comes at `at`,
  after any horizontal whitespace, before `limit`."""
  while at < limit and _is_horiz_ws(text[at]):
    at += 1
  return at < limit and text[at] in "\u2028\u2029"


def _cut_list_run_past_line_seps(
    text: str,
    run_end: int,
    limit: int,
    base_indent: int,
    *,
    cookie: bool,
    set_cookie: bool,
) -> tuple[int, int]:
  """Returns where the lines that go on with a cookie list and end at
  `run_end` (see `_cut_cookie_list_run_end`) end when a line or paragraph
  separator (U+2028, U+2029) does not end them (`; otp=...`, a separator, `;
  theme=...`): at the end of that line, before horizontal whitespace, or of
  the list lines after it. Stops before a sensitive header name, which starts
  a header of its own, and the separators, whitespace, `;` and `,` before
  that name, and also returns where it starts, else -1. Runs in O(length of
  those lines) time."""
  while _line_sep_follows(text, run_end, limit):
    e = min(_line_stop(text, run_end), limit)
    hm = _INLINE_SENSITIVE_HDR_RE.search(text, run_end, e)
    trim = "\u2028\u2029"
    if hm is not None:
      e = hm.start()
      trim += ";,"
    while e > run_end and (_is_horiz_ws(text[e - 1]) or text[e - 1] in trim):
      e -= 1
    if hm is not None:
      return max(run_end, e), hm.start()
    if e <= run_end:
      break
    run_end = e
    nxt, nxt_hdr = _cut_cookie_list_run_end(
        text,
        run_end,
        limit,
        base_indent,
        cookie=cookie,
        set_cookie=set_cookie,
    )
    if nxt == -1 or _cut_list_run_masks_header(text, run_end, nxt):
      break
    run_end = nxt
    if nxt_hdr != -1:
      return run_end, nxt_hdr
  return run_end, -1


# An item of a cookie list that an earlier pass masked, with the `;` or `,`
# before it.
_MASKED_LIST_ITEM_RE = re.compile(
    r"[;,][ \t]*(?:[^\s;,=]+=)?\[REDACTED\](?=[ \t]*(?:[;,]|$))"
)


def _delim_flag_line_end(text: str, line_end: int, limit: int) -> int:
  """Returns the end of the line after the line break at `line_end` when it
  starts, after horizontal whitespace, with `;` or `,` and holds only cookie
  flags and attributes (`; Secure`; see `_is_cookie_flag_or_attr_run`) and
  items that an earlier pass masked (`, [REDACTED]; b=[REDACTED]`), -1 when
  it holds more (`; Secure`, then U+2029 and `session=...`), and `line_end`
  when it does not start so."""
  p = line_end + (2 if text.startswith("\r\n", line_end, limit) else 1)
  while p < limit and _is_horiz_ws(text[p]):
    p += 1
  if p >= limit or text[p] not in ";,":
    return line_end
  e = min(_line_stop(text, p), limit)
  line = _MASKED_LIST_ITEM_RE.sub("", text[p:e])
  return e if _is_cookie_flag_or_attr_run(line, 0, len(line)) else -1


def _deeper_line_follows(
    text: str,
    line_end: int,
    limit: int,
    indent: int,
    list_line_memo: dict[int, tuple[int, int, bool]] | None = None,
) -> bool:
  """True when the line after the line break at `line_end` is not blank and
  has more than `indent` characters of horizontal whitespace before its
  text, so that it folds under a header with that indent (`  X-Api-Key:
  ...`). With `list_line_memo`, only when a line from there on, up to a blank
  line or `limit`, also starts with `;` or `,` after horizontal whitespace
  (`; theme=...`). `list_line_memo` maps `limit` to where lines were last read
  from, the start of the line that ended that search and its answer, so many
  calls read each line once between them."""
  p = line_end
  while p < limit and _is_horiz_ws(text[p]):
    p += 1
  if text.startswith("\r\n", p, limit):
    p += 2
  elif p < limit and text[p] in "\r\n":
    p += 1
  else:
    return False
  k = p
  while k < limit and _is_horiz_ws(text[k]):
    k += 1
  if k - p <= indent or k >= limit or text[k] in "\r\n":
    return False
  if list_line_memo is None:
    return True
  hit = list_line_memo.get(limit)
  if hit is not None and hit[0] <= p <= hit[1]:
    return hit[2]
  ln = p
  while True:
    k = ln
    while k < limit and _is_horiz_ws(text[k]):
      k += 1
    if k >= limit or text[k] in "\r\n;,":
      found = k < limit and text[k] in ";,"
      break
    e = _line_stop(text, k)
    if e >= limit:
      found = False
      break
    ln = e + (2 if text.startswith("\r\n", e, limit) else 1)
  list_line_memo[limit] = (p, ln, found)
  return found


def _line_after_break_folds_in(
    text: str, brk: int, end: int, base_indent: int
) -> bool:
  """True when the line after the line break at `brk`, read before `end`,
  is led by horizontal whitespace but no more of it than `base_indent`, the
  indent of a header's line: a wrapped value of that header does not take
  in such a line, while a check of a stop line before it reads it as a
  folded line (see `_is_safe_wrapped_diag_stop_line`). Runs in O(length of
  the whitespace) time."""
  q = brk + (2 if text.startswith("\r\n", brk, end) else 1)
  k = q
  while k < end and _is_horiz_ws(text[k]):
    k += 1
  return q < k and k - q <= base_indent


def _cut_list_run_masks_header(text: str, at: int, end: int) -> bool:
  """True when a sensitive header name (`X-Api-Key:`) starts in
  `text[at:end]`, lines that go on with the list of a cookie value that a
  cut ended (see `_cut_cookie_list_run_end`), at `at`, at the start of a
  line or after a `;`, `,` or horizontal whitespace: those lines mask that
  header as an item of the list, so a value of it that wraps onto the
  lines after them is not masked with it. Runs in O(end - at) time."""
  hm = _INLINE_SENSITIVE_HDR_RE.search(text, at, end)
  while hm is not None:
    k = hm.start()
    if k == at or text[k - 1] in ";,\r\n" or _is_horiz_ws(text[k - 1]):
      return True
    hm = _INLINE_SENSITIVE_HDR_RE.search(text, hm.end(), end)
  return False


def _cut_list_run_holds_pair(text: str, at: int, end: int) -> bool:
  """True when a line in `text[at:end]`, lines that go on with the list of
  a cookie value that a cut ended (see `_cut_cookie_list_run_end`), holds
  more than cookie flags and attributes (see `_is_cookie_flag_or_attr_run`;
  `; theme=...`, not `; Secure`). Runs in O(end - at) time."""
  p = at
  while p < end:
    e = p
    while e < end and text[e] not in "\r\n":
      e += 1
    if not _is_cookie_flag_or_attr_run(text, p, e):
      return True
    p = e
    while p < end and text[p] in "\r\n":
      p += 1
  return False


_LINE_SEP_RE = re.compile("[\u2028\u2029]")
_DELIM_OR_LINE_SEP_RE = re.compile("[;,\u2028\u2029]")


def _stop_line_after(text: str, at: int) -> bool:
  """True when the line after the line that holds `at` starts, after
  horizontal whitespace, with a diagnostic stop field that has no spaces
  around its `=` (`status=500`, while a cookie list may go on over
  `status = 500`). Runs in O(length of the two lines) time."""
  e = _line_stop(text, at)
  if e >= len(text):
    return False
  s = e + (2 if text.startswith("\r\n", e) else 1)
  while s < len(text) and _is_horiz_ws(text[s]):
    s += 1
  e = _line_stop(text, s)
  return s < e and _match_diag_kv_prefix(text, s, e) in _DIAG_STOP_KEYS


def _list_header_line_before_stop_line(
    text: str,
    line_end: int,
    limit: int,
    base_indent: int,
    *,
    set_cookie: bool,
) -> bool:
  """True when, after the line break at `line_end` and any lines after it
  that start with a diagnostic stop field (`msg=denied`), up to
  `_MAX_STOP_LINES_BEFORE_CUT_LIST` of them, lines go on with a cookie list
  (see `_cut_cookie_list_run_end`, which gets `base_indent` and
  `set_cookie`), the last of them holds a sensitive header name (`, b=2,
  X-Api-Key: k`), and the line after it starts with a diagnostic stop
  field (see `_stop_line_after`). A cookie value that took in those lines
  would mask that header as an item of its list and end before that stop
  line, while the value of the header read on its own may take in the stop
  line and lines after it (`status=500`, U+2028 and `session=...`, which
  `redact_diagnostic` reads as two lines). Lines are read before `limit`.
  Runs in O(length of the lines read) time."""
  p = line_end
  for _ in range(_MAX_STOP_LINES_BEFORE_CUT_LIST):
    if text.startswith("\r\n", p, limit):
      q = p + 2
    elif p < limit and text[p] in "\r\n":
      q = p + 1
    else:
      return False
    while q < limit and _is_horiz_ws(text[q]):
      q += 1
    e = min(_line_stop(text, q), limit)
    if q >= e or _match_diag_kv_prefix(text, q, e) not in _DIAG_STOP_KEYS:
      break
    p = e
  else:
    return False
  run_end, hdr_at = _cut_cookie_list_run_end(
      text, p, limit, base_indent, cookie=not set_cookie, set_cookie=set_cookie
  )
  if run_end == -1:
    return False
  last = hdr_at if hdr_at != -1 else run_end
  if hdr_at == -1:
    ls = last
    while ls > p and text[ls - 1] not in "\r\n":
      ls -= 1
    if not _cut_list_run_masks_header(text, ls, run_end):
      return False
  return _stop_line_after(text, last)


# Most lines read after the line that follows the stop line after a header
# at the end of a cut cookie list (see `_list_tail_header_before_stop_line`).
_MAX_TAIL_TEXT_LINES = 8


def _no_list_line_before_blank(text: str, line_end: int) -> bool:
  """True when none of the lines after the line break at `line_end`, up to
  a blank line or the end of the text, starts with `;` or `,` after
  horizontal whitespace (`  ; z=1`), and a blank line or the end of the
  text comes after `_MAX_TAIL_TEXT_LINES` such lines or fewer. The value
  of a sensitive header that took in the lines before `line_end` stops
  before such a line, which a second pass then reads as going on with a
  cookie list. Runs in O(length of the lines read) time."""
  p = line_end
  for _ in range(_MAX_TAIL_TEXT_LINES + 1):
    if p >= len(text):
      return True
    q = p + (2 if text.startswith("\r\n", p) else 1)
    while q < len(text) and _is_horiz_ws(text[q]):
      q += 1
    e = _line_stop(text, q)
    if q >= e:
      return True
    if text[q] in ";,":
      return False
    p = e
  return False


def _list_tail_stop_line(
    text: str, at: int, end: int, hdr_after_sep: bool = False
) -> tuple[int, int]:
  """Returns where a sensitive header name other than `Cookie:` or
  `Set-Cookie:` (`Authorization:`) starts in `text[at:end]` after its last
  line break, at the start of a line or after a `;`, `,` or horizontal
  whitespace, and where the first line or paragraph separator (U+2028,
  U+2029) of the next line ends, when only horizontal whitespace follows
  `end` on its line and that line starts, after horizontal whitespace,
  with a diagnostic stop field and holds such a separator (`code=7`, a
  separator and `; session=...`). That line may hold no sensitive header
  name, or, with `hdr_after_sep`, none before its first separator.
  Returns (-1, -1) otherwise. Runs in O(end - at) time, plus the length of
  the next line and of the whitespace before it."""
  brk = max(text.rfind("\n", at, end), text.rfind("\r", at, end))
  if brk == -1:
    return -1, -1
  k = end
  while k < len(text) and _is_horiz_ws(text[k]):
    k += 1
  if k >= len(text) or text[k] not in "\r\n":
    return -1, -1
  s = k + (2 if text.startswith("\r\n", k) else 1)
  while s < len(text) and _is_horiz_ws(text[s]):
    s += 1
  e = _line_stop(text, s)
  if s >= e:
    return -1, -1
  if _match_diag_kv_prefix(text, s, e) not in _DIAG_STOP_KEYS:
    sm = _SPACED_DIAG_KEY_RE.match(text, s, e)
    if sm is None or sm.group(1).lower() not in _DIAG_STOP_KEYS:
      return -1, -1
  sep = _LINE_SEP_RE.search(text, s, e)
  if sep is None:
    return -1, -1
  hdr_stop = sep.start() if hdr_after_sep else e
  if _INLINE_SENSITIVE_HDR_RE.search(text, s, hdr_stop) is not None:
    return -1, -1
  hm = _INLINE_SENSITIVE_HDR_RE.search(text, brk + 1, end)
  while hm is not None:
    h = hm.start()
    if (
        text[h - 1] in ";,\r\n" or _is_horiz_ws(text[h - 1])
    ) and hm.group(0)[:-1].strip().lower() not in ("cookie", "set-cookie"):
      return h, sep.end()
    hm = _INLINE_SENSITIVE_HDR_RE.search(text, hm.end(), end)
  return -1, -1


def _list_tail_stop_line_rest(text: str, at: int, end: int) -> tuple[int, int]:
  """Returns where the text after the separators of the stop line that
  `_list_tail_stop_line` finds after `text[at:end]` starts, after
  horizontal whitespace and more separators (`; session=...`), and where
  it ends: where that line ends before trailing horizontal whitespace, or
  before the `;`, `,` or whitespace that comes before the first sensitive
  header name there (`; otp=...`, then `; X-Api-Key: ...`). Returns
  (-1, -1) when that function finds no such line, when no such boundary
  comes before that name, or when only horizontal whitespace, separators
  and delimiters come before that end. A cookie list that masks the
  header before that line as one of its items keeps the stop line, while
  the value of the header read on its own would take in that text (see
  `_list_tail_header_before_stop_line`); a sensitive header after that
  text keeps its own value. Runs in the time of that function."""
  hdr_at, k = _list_tail_stop_line(text, at, end, hdr_after_sep=True)
  if hdr_at == -1:
    return -1, -1
  e = _line_stop(text, k)
  while e > k and _is_horiz_ws(text[e - 1]):
    e -= 1
  while k < e and (_is_horiz_ws(text[k]) or text[k] in "\u2028\u2029"):
    k += 1
  hm = _INLINE_SENSITIVE_HDR_RE.search(text, k, e)
  if hm is not None:
    e = _inline_sensitive_header_value_end(text, k, hm.start())
  if k >= e:
    return -1, -1
  return k, e


def _list_tail_header_before_stop_line(text: str, at: int, end: int) -> int:
  """Returns where a sensitive header name other than `Cookie:` or
  `Set-Cookie:` (`Authorization:`) starts in `text[at:end]` after its last
  line break, at the start of a line or after a `;`, `,` or horizontal
  whitespace, when only horizontal whitespace follows `end` on its line,
  the next line starts, after horizontal whitespace, with a diagnostic stop
  field and holds a line or paragraph separator (U+2028, U+2029; `code=7`,
  a separator and `; session=...`), and the line after that holds text
  (`  plain text`). Neither of those two lines may hold a sensitive header
  name. When the line after the stop line holds cookie flags or attributes
  alone (`  HttpOnly`, `  SameSite=Lax`), they must be safe ones that only
  `;` parts (see `_is_safe_cookie_attr_only_line`; not `  HttpOnly
  Secure`), and only whitespace and line breaks may follow that line.
  Otherwise no line after it up to a blank line may start with `;` or `,`
  after horizontal whitespace (see `_no_list_line_before_blank`), and when
  it holds `=` (`  status=200`), it must hold no `;`, `,` or separator and
  the stop line must hold `=` after its first separator. Returns -1
  otherwise. `text[at:end]` is the rest,
  after an inline header, of the wrapped lines of a cookie value that the
  inline header cut (see `_collect_sensitive_header_spans`): a cookie list
  read there masks such a header as one of its items and stops before that
  stop line, while the value of the header read on its own may take in the
  stop line, as it does with no cookie header before it. The limits on the
  line after the stop line keep to shapes where that value takes in the
  stop line and a second pass gives the same text. Runs in O(end - at)
  time, plus the length of the lines read after `end`'s line and of the
  whitespace after them."""
  hdr_at, k = _list_tail_stop_line(text, at, end)
  if hdr_at == -1:
    return -1
  e = _line_stop(text, k)
  pair_after = text.find("=", k, e) != -1
  k = e + (2 if text.startswith("\r\n", e) else 1)
  while k < len(text) and _is_horiz_ws(text[k]):
    k += 1
  e = _line_stop(text, k)
  if k >= e or _INLINE_SENSITIVE_HDR_RE.search(text, k, e) is not None:
    return -1
  if _is_cookie_flag_or_attr_run(text, k, e):
    if not _is_safe_cookie_attr_only_line(text, k, e, set_cookie=False):
      return -1
    p = k
    while p < e:
      q = text.find(";", p, e)
      if q == -1:
        q = e
      if _ws_parted_cookie_attr_run_kind(text, p, q, set_cookie=False):
        return -1
      p = q + 1
    k = e
    while k < len(text) and (text[k] in "\r\n" or _is_horiz_ws(text[k])):
      k += 1
    if k < len(text):
      return -1
  else:
    if text.find("=", k, e) != -1 and (
        not pair_after or _DELIM_OR_LINE_SEP_RE.search(text, k, e)
    ):
      return -1
    if not _no_list_line_before_blank(text, e):
      return -1
  return hdr_at


def _spans_cover_line_breaks(
    text: str,
    start: int,
    end: int,
    spans: Sequence[tuple[int, int, str, int, int]],
    first: int,
) -> bool:
  """True when each line break and line or paragraph separator (U+2028,
  U+2029) in `text[start:end]` lies inside one of the spans of `spans` from
  index `first` on, which are in order of position, so that their masks
  replace it. Runs in O(end - start + len(spans) - first) time."""
  k = first
  for m in _LINE_BREAK_OR_SEP_RE.finditer(text, start, end):
    p = m.start()
    while k < len(spans) and spans[k][1] <= p:
      k += 1
    if k >= len(spans) or spans[k][0] > p:
      return False
  return True


def _line_is_delim_led(text: str, pos: int) -> bool:
  """True when the line that holds `pos` starts with `;` or `,` after any
  horizontal whitespace. Runs in O(length of that line) time."""
  k = pos
  while k > 0 and text[k - 1] not in "\r\n\u2028\u2029":
    k -= 1
  while k < len(text) and _is_horiz_ws(text[k]):
    k += 1
  return k < len(text) and text[k] in ";,"


def _fold_line_holds_only_cookie_flags(text: str, line_end: int) -> bool:
  """True when the line after the line break at `line_end` starts with
  horizontal whitespace and then `;` or `,`, and holds only cookie flags up
  to its end: flags without a value (`  ; Secure`) and `SameSite` and
  `Priority` attributes, whose values are a few fixed words (`\t; HttpOnly;
  SameSite=Lax`). It must also be the last line of `text`, as text on a
  line after it could go on with that line or the stop line. Runs in
  O(length of that line) time."""
  if text.startswith("\r\n", line_end):
    p = line_end + 2
  elif line_end < len(text) and text[line_end] in "\r\n\u2028\u2029":
    p = line_end + 1
  else:
    return False
  ws_at = p
  while p < len(text) and _is_horiz_ws(text[p]):
    p += 1
  if p == ws_at or p >= len(text) or text[p] not in ";,":
    return False
  e = _hard_line_stop_bounded(text, p, len(text))
  after = e + 2 if text.startswith("\r\n", e) else e + 1
  if e < len(text) and (
      text[e] not in "\r\n\u2028\u2029" or after < len(text)
  ):
    return False
  while True:
    while p < e and (text[p] in ";," or _is_horiz_ws(text[p])):
      p += 1
    if p >= e:
      return True
    m_name = _COOKIE_ATTR_LEAD_NAME_RE.match(text, p, e)
    if m_name is None:
      return False
    name_low = m_name.group(1).lower()
    p = m_name.end()
    if name_low in ("samesite", "priority"):
      if p >= e or text[p] != "=":
        return False
      m_val = _SET_COOKIE_ATTR_SHAPES[name_low].match(text, p + 1, e)
      if m_val is None:
        return False
      p = m_val.end()
    elif name_low not in _SET_COOKIE_FLAG_ATTRS:
      return False
    if p < e and text[p] not in ";," and not _is_horiz_ws(text[p]):
      return False


def _http_status_line_after(text: str, line_end: int, limit: int) -> int:
  """Returns the end of the line after the line break at `line_end`, after
  any horizontal whitespace before that break, when all of that line is an
  HTTP status line: a protocol version, a code and a reason phrase that may
  be missing (`HTTP/1.1 401 Unauthorized`, `HTTP/2 403`), or a code and a
  reason phrase (`401 Unauthorized`), else -1. The words of the phrase must
  be ones of standard phrases (see `_HTTP_REASON_WORDS`), and only fields
  whose value is masked, or gets masked by the name of the field, may
  follow (`token=...`; see `is_sensitive_key`). Any other text on the line
  may be a part of a wrapped cookie value (`HTTP/1.1 401 x; session=...`,
  `HTTP/1.1 abc`, `200 abc`), so the line does not match. One with a protocol
  starts with no whitespace, and no NUL byte ends the line (`limit`). Runs in
  O(length of that line) time."""
  p = line_end
  while p < limit and _is_horiz_ws(text[p]):
    p += 1
  if text.startswith("\r\n", p, limit):
    p += 2
  elif p < limit and text[p] in "\r\n":
    p += 1
  else:
    return -1
  line_e = _line_stop(text, p)
  if line_e > limit or line_e == p:
    return -1
  proto = _HTTP_PROTO_PREFIX_RE.match(text, p, line_e)
  k = p if proto is None else proto.end()
  saw_code = saw_word = saw_field = False
  while True:
    while k < line_e and _is_horiz_ws(text[k]):
      k += 1
    if k >= line_e:
      break
    tok_at = k
    while k < line_e and not _is_horiz_ws(text[k]):
      k += 1
    if not saw_code:
      if _HTTP_STATUS_CODE_RE.fullmatch(text, tok_at, k) is None:
        return -1
      saw_code = True
    elif not saw_field and text[tok_at:k].lower() in _HTTP_REASON_WORDS:
      saw_word = True
    else:
      m_field = _HTTP_STATUS_LINE_FIELD_RE.fullmatch(text, tok_at, k)
      if m_field is None or not (
          m_field.group(2) is None or is_sensitive_key(m_field.group(1))
      ):
        return -1
      saw_field = True
  if not saw_code or (proto is None and not saw_word):
    return -1
  return line_e


def _cut_cookie_flag_line_follows(text: str, line_end: int, limit: int) -> bool:
  """True when the line after the line break at `line_end` starts with `;`
  or `,`, after any horizontal whitespace, and holds only cookie flags and
  attributes (`; Secure`, `  ; SameSite=[REDACTED]`; see
  `_is_cookie_flag_or_attr_run`) up to its first line or paragraph
  separator (U+2028, U+2029) or `limit`. Runs in O(length of that line)
  time."""
  if text.startswith("\r\n", line_end, limit):
    p = line_end + 2
  elif line_end < limit and text[line_end] in "\r\n":
    p = line_end + 1
  else:
    return False
  while p < limit and _is_horiz_ws(text[p]):
    p += 1
  if p >= limit or text[p] not in ";,":
    return False
  e = min(_line_stop(text, p), limit)
  for ch in "\u2028\u2029":
    k = text.find(ch, p, e)
    if k != -1:
      e = k
  return _is_cookie_flag_or_attr_run(text, p, e)


def _inline_header_before_uni_sep_cookie_pair(
    text: str,
    hdr_e: int,
    stop: int,
    memo: dict[tuple[str, int], tuple[int, ...]],
    *,
    set_cookie: bool,
    next_line_limit: int = -1,
    base_indent: int = 0,
) -> bool:
  """Returns True when the inline header whose name and colon end at
  `hdr_e` in an unquoted cookie value is not a cookie header, and the first
  line or paragraph separator (U+2028, U+2029) after it on the line up to
  `stop` ends a value of that header and comes before a run that goes on
  with the cookie list (`sid=a; X-Api-Key: [REDACTED]`, the separator, then
  `; session=...`; see `_uni_sep_then_cookie_pair`, which gets
  `next_line_limit` and `base_indent`). When only whitespace comes before
  that separator, the value is the run after it, which must be a value of
  its own (see `_is_own_header_value`), and the next separator must come
  before such a run (`X-Api-Key:`, a separator, `[REDACTED]`, a
  separator, then `; session=...`). Such a run goes on with the cookie
  list, as one on the next line does after a line break (see
  `_inline_cookie_cut_can_wait`), so the cookie keeps that header, its
  value and the run. `memo` maps each separator and `stop` to where it was
  last searched from and where it was found (-1 for nowhere), the same for
  the search after a separator that ends a header name, and each
  separator and the kind of cookie header to `stop`, `next_line_limit`,
  `base_indent` and the answer for the run after it, so the calls for the
  headers on a line take O(length of that line) time in all, plus the
  line after `stop`."""
  n_e = hdr_e - 1
  while _is_horiz_ws(text[n_e - 1]):
    n_e -= 1
  n_s = n_e
  while n_s > 0 and (text[n_s - 1].isalnum() or text[n_s - 1] == "-"):
    n_s -= 1
  if text[n_s:n_e].lower() in ("cookie", "set-cookie"):
    return False
  sep = -1
  for ch in "\u2028\u2029":
    hit = memo.get((ch, stop))
    if hit is None or hit[0] > hdr_e or -1 < hit[1] < hdr_e:
      hit = (hdr_e, text.find(ch, hdr_e, stop))
      memo[(ch, stop)] = hit
    if hit[1] != -1 and (sep == -1 or hit[1] < sep):
      sep = hit[1]
  if sep == -1:
    return False
  v = hdr_e
  while v < sep and _is_horiz_ws(text[v]):
    v += 1
  if v == sep:
    v = sep + 1
    sep = -1
    for ch in "\u2028\u2029":
      hit = memo.get(("own" + ch, stop))
      if hit is None or hit[0] > v or -1 < hit[1] < v:
        hit = (v, text.find(ch, v, stop))
        memo[("own" + ch, stop)] = hit
      if hit[1] != -1 and (sep == -1 or hit[1] < sep):
        sep = hit[1]
    if sep == -1 or not _is_own_header_value(text, v, sep):
      return False
  key = ("pair-set" if set_cookie else "pair", sep)
  hit = memo.get(key)
  if hit is None or hit[:3] != (stop, next_line_limit, base_indent):
    ok = _uni_sep_then_cookie_pair(
        text,
        sep,
        stop,
        set_cookie=set_cookie,
        next_line_limit=next_line_limit,
        base_indent=base_indent,
    )
    hit = (stop, next_line_limit, base_indent, int(ok))
    memo[key] = hit
  return hit[3] == 1


def _header_value_line_then_cookie_pair(
    text: str,
    start: int,
    end: int,
    limit: int,
    *,
    set_cookie: bool,
    closer: str = "",
    memo: dict[tuple[int, int, bool, str], bool] | None = None,
) -> bool:
  """True when `text[start:end]`, the line after a cookie line that ends in
  an inline sensitive header name (`; X-Api-Key:`), is a value line of its
  own (`abc123`, `[REDACTED]` or `Bearer [REDACTED]`; not `; a=1`, a quoted
  or bracketed value, nor a line that ends in a header name; see
  `_is_own_header_value`), and the line after it, before `limit`, goes on
  with the cookie list (`; session=...`, `; Secure; session=...`; see
  `_is_cookie_list_cont_line`), also after lines of only cookie flags and
  attributes, or led by flags that only whitespace parts from more text
  (`; HttpOnly`, then `; session=...`; see `_is_cookie_chain_run`). A
  blank line, `limit`, or a line with no line break after it ends those
  lines. `memo` maps the start of each line read after the value line,
  `limit`, the kind of cookie header and `closer` to answers, so the calls
  for the value lines of a header read each line once. Runs in O(length of
  the lines it reads) time."""
  if not _is_own_header_value(text, start, end):
    return False
  q = end
  if q >= limit or text[q] not in "\r\n":
    return False
  q += 2 if text.startswith("\r\n", q, limit) else 1
  read: list[tuple[int, int, bool, str]] = []
  ans = False
  while True:
    while q < limit and _is_horiz_ws(text[q]):
      q += 1
    key = (q, limit, set_cookie, closer)
    hit = memo.get(key) if memo is not None else None
    if hit is not None:
      ans = hit
      break
    read.append(key)
    q_e = min(_line_stop(text, q), limit)
    if _is_cookie_list_cont_line(
        text, q, q_e, limit, set_cookie=set_cookie, closer=closer
    ):
      ans = True
      break
    if (
        q >= q_e
        or q_e >= limit
        or not _is_cookie_chain_run(text, q, q_e)
    ):
      break
    q = q_e + (2 if text.startswith("\r\n", q_e, limit) else 1)
  if memo is not None:
    for key in read:
      memo[key] = ans
  return ans


def _is_safe_cookie_attr_only_line(
    text: str,
    start: int,
    end: int,
    *,
    set_cookie: bool,
    flag_led: bool = True,
) -> bool:
  """True iff every `;`-separated segment in `text[start:end]` is a validated
  safe cookie attribute (`name=val`) or flag (`Secure`, `HttpOnly`, etc.), or
  a run of such flags and attributes that only horizontal whitespace parts
  (`Secure SameSite=Lax`; see `_is_safe_ws_parted_cookie_attr_run`), which
  a cookie value keeps readable as it keeps the same run with `;` between.
  With `flag_led`, a cookie flag must lead each such run; without it, an
  attribute may lead one too (`SameSite=Lax Secure`), for a line that a
  `;` or `,` leads and so cannot go on with the value before it.

  Intentionally splits only on `;` (not `,`) so comma-separated continuations
  such as `Secure, sid2=secret` fail closed and return `False`, while RFC 6265
  `Expires=Wed, 21 Oct 2015 07:28:00 GMT` dates remain single valid segments.
  """
  if end <= start or end - start > 1024:
    return False
  seg_start = start
  seg_count = 0
  while True:
    semi = text.find(";", seg_start, end)
    seg_end = end if semi == -1 else semi
    b_s = seg_start
    while b_s < seg_end and _is_horiz_ws(text[b_s]):
      b_s += 1
    b_e = seg_end
    while b_e > b_s and _is_horiz_ws(text[b_e - 1]):
      b_e -= 1
    if b_s >= b_e:
      return False
    seg_count += 1
    if seg_count > 32:
      return False
    eq_idx = text.find("=", b_s, b_e)
    if _is_safe_ws_parted_cookie_attr_run(
        text, b_s, b_e, set_cookie=set_cookie, flag_led=flag_led
    ):
      pass
    elif eq_idx == -1:
      if text[b_s:b_e].lower() not in _SET_COOKIE_FLAG_ATTRS:
        return False
    else:
      name_clean = text[b_s:eq_idx].strip(" \t\r\n")
      val_clean = text[eq_idx + 1 : b_e].strip(" \t\r\n")
      if (
          not name_clean
          or not val_clean
          or not _is_cookie_attr_name_allowed(name_clean, set_cookie)
          or not _is_valid_set_cookie_attr(
              name_clean.lower(), val_clean, set_cookie=set_cookie
          )
      ):
        return False
    if semi == -1:
      break
    seg_start = semi + 1
  return seg_count > 0


def _is_valid_safe_diag_kv(
    key_lower: str,
    val: str,
    *,
    allow_id_keys: bool = False,
    allow_redacted_val: bool = False,
    allow_extended_keys: bool = False,
) -> bool:
  """Validates an allow-listed safe diagnostic `key=val` pair."""
  if not val or "\x00" in val or any(c in ",;\"'" for c in val):
    return False
  is_http_code_key = key_lower in _CLAMP_SAFE_HTTP_CODE_KEYS
  is_numeric_key = key_lower in _BARE_AUTH_SAFE_NUMERIC_KEYS
  is_id_key = allow_id_keys and key_lower in _CLAMP_SAFE_ID_KEYS
  is_extended_key = allow_extended_keys and key_lower in _SAFE_DIAG_EXTENDED_KEYS
  if not (is_http_code_key or is_numeric_key or is_id_key or is_extended_key):
    return False
  if allow_redacted_val and _EXACT_REDACTED_TOKEN_RE.fullmatch(val) is not None:
    return True
  if is_http_code_key:
    if not (val.isascii() and val.isdigit()):
      return False
    if len(val) == 3 and 100 <= int(val) <= 599:
      return True
    if key_lower == "code":
      # Allow unpadded 1- or 2-digit non-HTTP codes (e.g., gRPC 0-16, exit
      # codes 0-99) while rejecting leading-zero padded forms (00, 07, 099,
      # 0600) and longer numeric strings such as 6-digit OTPs (123456).
      return val == "0" or (1 <= len(val) <= 2 and val[0] != "0")
    return False
  if is_numeric_key:
    return val.isascii() and val.isdigit()
  if is_id_key:
    if key_lower == "request_id":
      return (
          _REQ_ID_VAL_RE.fullmatch(val) is not None
          or _UUID_ID_VAL_RE.fullmatch(val) is not None
      )
    if key_lower == "trace_id":
      return (
          _HEX_TRACE_ID_VAL_RE.fullmatch(val) is not None
          or _UUID_ID_VAL_RE.fullmatch(val) is not None
      )
    if key_lower == "span_id":
      return _HEX_SPAN_ID_VAL_RE.fullmatch(val) is not None
  if is_extended_key:
    if key_lower == "method":
      return val.isascii() and val.upper() in _SAFE_DIAG_HTTP_METHODS
    if key_lower == "level":
      return val.isascii() and val.upper() in _SAFE_DIAG_LOG_LEVELS
    if key_lower == "user_id":
      return _SAFE_DIAG_USER_ID_VAL_RE.fullmatch(val) is not None
    if key_lower in _SAFE_DIAG_DURATION_KEYS:
      return _SAFE_DIAG_DURATION_VAL_RE.fullmatch(val) is not None
    if key_lower == "ratio":
      return _DECIMAL_RATIO_VAL_RE.fullmatch(val) is not None
    if key_lower == "host":
      return _is_safe_diag_host(val)
    if key_lower == "path":
      return _is_safe_diag_path(val)
  return False


def _span_covered_by_interval(
    starts: Sequence[int], ends: Sequence[int], a: int, b: int
) -> bool:
  """True iff `[a, b)` is completely contained in a sorted interval `(starts[i], ends[i])`."""
  if b <= a or not starts:
    return False
  idx = bisect_right(starts, a) - 1
  return idx >= 0 and ends[idx] >= b


_AUTH_NON_SECRET_PARAM_KEYS = frozenset({
    "realm",
    "qop",
    "algorithm",
    "charset",
    "version",
    "oauth_version",
    "oauth_signature_method",
})


def _has_bounded_short_echo(haystack_low: str, needle_low: str) -> bool:
  """True iff short `needle_low` appears in `haystack_low` on non-alnum boundaries."""
  n_len = len(needle_low)
  h_len = len(haystack_low)
  start = 0
  while True:
    idx = haystack_low.find(needle_low, start)
    if idx == -1:
      return False
    left_ok = idx == 0 or not haystack_low[idx - 1].isalnum()
    right_idx = idx + n_len
    right_ok = right_idx == h_len or not haystack_low[right_idx].isalnum()
    if left_ok and right_ok:
      return True
    start = idx + 1


_PEEL_NON_BRACKET_SET = frozenset(" \t\r\n,;(){}\"'\\:.!?<>`*|_")
_PEEL_NON_BRACKET_SET_TILDE = _PEEL_NON_BRACKET_SET | frozenset("~")


def _peel_outer_secret_token(raw: str, strip_tilde: bool) -> str:
  """Peels outer wrapper/bracket layers in O(len(raw)) without splitting [REDACTED...]."""
  non_b = _PEEL_NON_BRACKET_SET_TILDE if strip_tilde else _PEEL_NON_BRACKET_SET
  lo = 0
  hi = len(raw)
  while lo < hi:
    while lo < hi and raw[lo] in non_b:
      lo += 1
    while hi > lo and raw[hi - 1] in non_b:
      hi -= 1
    if lo >= hi:
      return ""
    if raw[hi - 1] == "]" and (
        raw[lo] == "[" or (hi - lo >= 16 and raw[lo] in "Bb")
    ):
      sub = raw[lo:hi]
      if _REDACTED_VALUE_RE.fullmatch(sub) is not None:
        return sub
    if raw[lo] == "[" and not raw.startswith("[REDACTED", lo, hi):
      while (
          lo < hi
          and raw[lo] == "["
          and not raw.startswith("[REDACTED", lo, hi)
      ):
        lo += 1
    elif raw[hi - 1] == "]":
      if raw.startswith("[REDACTED", lo, hi):
        close_b = raw.find("]", lo, hi)
        if close_b != -1 and close_b + 1 < hi:
          hi = close_b + 1
        else:
          hi -= 1
      else:
        while hi > lo and raw[hi - 1] == "]":
          hi -= 1
    elif raw[lo] == "[":
      lo += 1
    else:
      return raw[lo:hi]
  return ""


def _extract_header_secret_tokens_into(
    text: str,
    start: int,
    end: int,
    *,
    header: str,
    tokens: list[str],
    seen: set[str],
    seg_count: int = 0,
    is_continuation: bool = False,
    max_scan_end: int | None = None,
) -> tuple[int, bool]:
  """Incrementally extracts up to 16 bounded secret value tokens into `tokens`/`seen`."""
  if end <= start:
    return seg_count, False
  limit = start + 2048 if max_scan_end is None else max_scan_end
  scan_end = min(end, limit)
  truncated = scan_end < end
  if scan_end <= start:
    return seg_count, truncated

  def _add(
      raw_tok: str, *, split_composite: bool = True, peel_eq: bool = True
  ) -> None:
    nonlocal truncated
    tok = _peel_outer_secret_token(raw_tok, False)
    tok_no_tilde = _peel_outer_secret_token(raw_tok, True)
    if (
        _REDACTED_VALUE_RE.fullmatch(tok) is not None
        or _REDACTED_VALUE_RE.fullmatch(tok_no_tilde) is not None
    ):
      return
    candidates: list[str] = []
    for raw_c in (tok, tok_no_tilde):
      if not raw_c:
        continue
      if raw_c not in candidates:
        candidates.append(raw_c)
      unpad = raw_c.rstrip("=")
      if unpad and unpad != raw_c and unpad not in candidates:
        candidates.append(unpad)
      if raw_tok.endswith(("->", "<->", "<=>")):
        arrow_stem = (
            raw_c[:-2]
            if raw_c.endswith(("<-", "<="))
            else (raw_c[:-1] if raw_c.endswith("-") else "")
        )
        if arrow_stem and arrow_stem not in candidates:
          candidates.append(arrow_stem)
    for cand in candidates:
      if (
          not cand
          or cand in seen
          or _REDACTED_VALUE_RE.fullmatch(cand) is not None
      ):
        continue
      if len(tokens) >= 16:
        truncated = True
        return
      seen.add(cand)
      tokens.append(cand)
    if tok and not truncated:
      if peel_eq:
        peel_roots = [tok]
        if tok_no_tilde and tok_no_tilde != tok:
          peel_roots.append(tok_no_tilde)
        for root_eq in peel_roots:
          cur_eq = root_eq
          for _ in range(6):
            if truncated:
              break
            eq_p = cur_eq.find("=")
            if not (
                0 < eq_p < len(cur_eq) - 1
                and cur_eq[:eq_p].isascii()
                and all(c.isalnum() or c in "_-." for c in cur_eq[:eq_p])
                and cur_eq[eq_p + 1 :].strip("=")
            ):
              break
            rhs_eq = cur_eq[eq_p + 1 :]
            _add(rhs_eq, split_composite=False, peel_eq=False)
            cur_eq = _peel_outer_secret_token(rhs_eq, False)
          else:
            if not truncated:
              rem_eq = cur_eq.find("=")
              if (
                  0 < rem_eq < len(cur_eq) - 1
                  and cur_eq[:rem_eq].isascii()
                  and all(c.isalnum() or c in "_-." for c in cur_eq[:rem_eq])
                  and cur_eq[rem_eq + 1 :].strip("=")
              ):
                truncated = True
      if split_composite and not truncated and any(c in " \t\r\n:/;," for c in tok):
        sub_s = 0
        n_t = len(tok)
        while sub_s < n_t and not truncated:
          while sub_s < n_t and tok[sub_s] in " \t\r\n:/;,":
            sub_s += 1
          if sub_s >= n_t:
            break
          sub_e = sub_s
          while sub_e < n_t and tok[sub_e] not in " \t\r\n:/;,":
            sub_e += 1
          sub_part = tok[sub_s:sub_e]
          if sub_part != tok:
            _add(sub_part, split_composite=False, peel_eq=True)
          sub_s = sub_e

  if header in ("cookie", "set-cookie"):
    is_set_cookie = header == "set-cookie"
    entries = (
        _split_set_cookie_ranges(text, start, scan_end)
        if is_set_cookie and text.find(",", start, scan_end) != -1
        else [(start, scan_end)]
    )
    for entry_start, entry_end in entries:
      seg_idx = 1 if is_continuation else 0
      seg_start = entry_start
      while True:
        seg_count += 1
        if seg_count > 32:
          truncated = True
          break
        semi = text.find(";", seg_start, entry_end)
        seg_end = entry_end if semi == -1 else semi
        body = text[seg_start:seg_end].strip(" \t\r\n")
        if body:
          eq_idx = body.find("=")
          if eq_idx != -1:
            attr_low = body[:eq_idx].strip(" \t\r\n").lower()
            val_part = body[eq_idx + 1 :].strip(" \t\r\n")
            if not (
                is_set_cookie
                and seg_idx > 0
                and _is_valid_set_cookie_attr(attr_low, val_part)
            ):
              _add(val_part)
              if any(c in " \t\r\n" for c in val_part):
                for sub_v in val_part.split():
                  _add(sub_v)
              if (
                  is_set_cookie
                  and seg_idx > 0
                  and attr_low == "path"
                  and "/" in val_part
              ):
                prev_tok_route = False
                for p_seg in val_part.split("/"):
                  if not p_seg:
                    continue
                  p_low = p_seg.lower()
                  if len(p_seg) >= 4 and (
                      prev_tok_route or not _is_safe_diag_path("/" + p_seg)
                  ):
                    _add(p_seg)
                  prev_tok_route = any(
                      part in _SAFE_DIAG_TOKEN_ROUTE_WORDS
                      for part in _name_parts(p_low)
                  )
              elif (
                  is_set_cookie
                  and seg_idx > 0
                  and attr_low == "domain"
                  and "." in val_part
              ):
                for d_lbl in val_part.lstrip(".").split("."):
                  if len(d_lbl) >= 4 and not _is_safe_diag_host(
                      d_lbl + ".com"
                  ):
                    _add(d_lbl)
          elif not (
              is_set_cookie
              and seg_idx > 0
              and body.lower() in _SET_COOKIE_FLAG_ATTRS
          ):
            _add(body)
            if any(c in " \t\r\n" for c in body):
              for sub_b in body.split():
                _add(sub_b)
        if truncated or semi == -1:
          break
        seg_start = semi + 1
        seg_idx += 1
      if truncated:
        break
    return seg_count, truncated

  raw_slice = text[start:scan_end].strip(" \t\r\n")
  if not raw_slice:
    return seg_count, truncated
  is_auth = header in ("authorization", "proxy-authorization")
  first_sep_same_line = False
  if is_auth:
    # Split auth parameters on whitespace, ',', or ';' outside raw and escaped
    # quotes so comma-joined or JSON-escaped Digest/OAuth parameters yield each
    # secret value individually, while recording whether the first two tokens
    # share the same line.
    parts: list[str] = []
    part_spans: list[tuple[int, int]] = []
    p_idx = 0
    n_raw = len(raw_slice)
    while p_idx < n_raw:
      while p_idx < n_raw and raw_slice[p_idx] in " \t\r\n,;":
        p_idx += 1
      if p_idx >= n_raw:
        break
      seg_s = p_idx
      in_q = ""
      open_bs = 0
      bs_c = 0
      while p_idx < n_raw:
        ch = raw_slice[p_idx]
        if in_q:
          if ch == "\\":
            bs_c += 1
            p_idx += 1
            continue
          if ch == in_q and _matches_bs_quote_count(bs_c, open_bs):
            in_q = ""
            open_bs = 0
          bs_c = 0
          p_idx += 1
          continue
        if ch == "\\":
          bs_c += 1
          p_idx += 1
          continue
        if ch in " \t\r\n,;":
          break
        if ch in "\"'":
          in_q = ch
          open_bs = _quote_open_bs_level(bs_c)
          bs_c = 0
          p_idx += 1
          continue
        bs_c = 0
        p_idx += 1
      parts.append(raw_slice[seg_s:p_idx])
      part_spans.append((seg_s, p_idx))
    if len(part_spans) >= 2:
      sep_between = raw_slice[part_spans[0][1] : part_spans[1][0]]
      first_sep_same_line = bool(sep_between) and all(
          _is_horiz_ws(c) for c in sep_between
      )
  else:
    parts = raw_slice.split()
  for idx, part in enumerate(parts):
    if truncated:
      break
    if is_auth and idx == 0 and not is_continuation:
      scheme_clean = part.strip(",;\"'\\.!?<>").lower()
      if _is_known_http_auth_scheme(scheme_clean):
        continue
      if len(parts) > 1 and scheme_clean.isalpha() and first_sep_same_line:
        continue
    peeled_part = _peel_outer_secret_token(part, True)
    eq_idx = peeled_part.find("=")
    if is_auth and eq_idx > 0 and peeled_part[eq_idx + 1 :].strip("="):
      k_low = peeled_part[:eq_idx].strip(",;\"'\\").lower()
      if k_low in _AUTH_NON_SECRET_PARAM_KEYS:
        continue
      _add(peeled_part[eq_idx + 1 :])
    else:
      _add(part)
  if (
      not is_auth
      and not is_continuation
      and not truncated
      and len(parts) > 1
      and 4 <= len(raw_slice) <= 256
  ):
    _add(raw_slice, split_composite=False)
  return seg_count, truncated


def _extract_header_secret_tokens(
    text: str, start: int, end: int, *, header: str
) -> tuple[tuple[str, ...], bool]:
  """Extracts up to 16 bounded secret value tokens (including short/stripped forms) and a truncation flag."""
  tokens: list[str] = []
  seen: set[str] = set()
  _, truncated = _extract_header_secret_tokens_into(
      text, start, end, header=header, tokens=tokens, seen=seen
  )
  return tuple(tokens), truncated


_QUOTED_MSG_OUTER_STRIP_CHARS = ",;\"'(){}\\`.!?<>~|*+#@$%^&_-"


def _is_bare_secret_like_msg_part(part: str) -> bool:
  """True iff a stripped sub-token inside a quoted diagnostic message looks secret-like."""
  pre = part.strip(_QUOTED_MSG_OUTER_STRIP_CHARS)
  if not pre:
    return False
  if _EXACT_REDACTED_VALUE_RE.fullmatch(pre) is not None:
    return False
  tok_core = pre.strip(_QUOTED_MSG_OUTER_STRIP_CHARS + "[]")
  if not tok_core:
    return False
  if "/" in tok_core:
    if not _is_safe_diag_path("/" + tok_core.lstrip("/")):
      return True
    segs = [seg for seg in tok_core.split("/") if seg]
    return any(_is_bare_secret_like_msg_part(seg) for seg in segs)
  tok_low = tok_core.lower()
  if tok_low.startswith(_SAFE_DIAG_SECRET_PREFIXES):
    return True
  if (
      all(c in "0123456789_-" for c in tok_core)
      and sum(1 for c in tok_core if "0" <= c <= "9") >= 6
  ):
    return True
  if (
      len(tok_core) >= 8
      and tok_core.isascii()
      and tok_core.isupper()
      and all(c.isalnum() or c in "_-" for c in tok_core)
      and tok_core not in _SAFE_DIAG_QUOTED_UPPER_WORDS
      and _REQ_ID_VAL_RE.fullmatch(tok_core) is None
      and _UUID_ID_VAL_RE.fullmatch(tok_core) is None
  ):
    return True
  if (
      len(tok_core) >= 10
      and any(c.isalpha() for c in tok_core)
      and any(c.isdigit() for c in tok_core)
      and _REQ_ID_VAL_RE.fullmatch(tok_core) is None
      and _UUID_ID_VAL_RE.fullmatch(tok_core) is None
      and _SAFE_DIAG_DURATION_VAL_RE.fullmatch(tok_core) is None
      and not _is_safe_diag_host(tok_core)
      and not _is_safe_diag_path(tok_core)
  ):
    return True
  return False


_QUOTED_SENSITIVE_NOUNS = frozenset({
    "password",
    "passwd",
    "pass",
    "passphrase",
    "secret",
    "secrets",
    "token",
    "tokens",
    "key",
    "keys",
    "apikey",
    "api_key",
    "credential",
    "credentials",
    "auth",
    "authorization",
    "cookie",
    "cookies",
    "session",
    "bearer",
    "otp",
    "pin",
    "signature",
    "oauth",
    "nonce",
    "csrf",
    "xsrf",
    "hmac",
    "jwt",
})
_SAFE_QUOTED_SENSITIVE_STATUS_WORDS = frozenset({
    "reset",
    "required",
    "needed",
    "expired",
    "missing",
    "invalid",
    "failed",
    "failure",
    "rejected",
    "denied",
    "revoked",
    "unauthorized",
    "forbidden",
    "error",
    "errors",
    "timeout",
    "unavailable",
    "mismatch",
    "malformed",
    "empty",
    "blank",
    "disabled",
    "blocked",
    "locked",
    "stale",
    "bad",
    "not",
    "found",
    "set",
    "valid",
    "please",
    "refresh",
    "rotate",
    "rotated",
    "rotation",
    "retry",
    "again",
    "later",
    "check",
    "verification",
    "validation",
    "policy",
    "format",
    "header",
    "headers",
    "scheme",
    "type",
    "length",
    "scope",
    "scopes",
    "permission",
    "permissions",
    "grant",
    "client",
    "server",
    "service",
    "api",
    "from",
    "in",
    "for",
    "to",
    "or",
    "and",
    "the",
    "a",
    "an",
    "be",
    "has",
    "have",
    "must",
    "should",
    "cannot",
    "too",
    "short",
    "long",
    "old",
})
_SAFE_QUOTED_SENSITIVE_LINK_VERBS = frozenset({"is", "was", "are", "were"})
_SAFE_QUOTED_SENSITIVE_PREDICATES = frozenset({
    "reset",
    "required",
    "needed",
    "expired",
    "missing",
    "invalid",
    "failed",
    "rejected",
    "denied",
    "revoked",
    "unauthorized",
    "forbidden",
    "unavailable",
    "malformed",
    "empty",
    "blank",
    "disabled",
    "blocked",
    "locked",
    "stale",
    "bad",
    "not",
    "too",
})
_SAFE_QUOTED_SENSITIVE_QUALIFIERS = _SAFE_QUOTED_SENSITIVE_STATUS_WORDS | frozenset({
    "id",
    "ids",
    "user",
    "users",
    "app",
    "db",
    "account",
    "private",
    "public",
    "signing",
    "access",
    "refresh",
    "shared",
    "master",
    "root",
    "admin",
    "web",
    "http",
    "https",
    "tls",
    "ssl",
    "ssh",
    "pgp",
    "gpg",
    "kms",
    "gcp",
    "aws",
    "azure",
    "gke",
    "bq",
    "sql",
    "rpc",
    "grpc",
    "rest",
    "url",
    "uri",
    "env",
    "var",
    "config",
    "store",
    "cache",
    "file",
    "path",
    "host",
    "name",
    "value",
    "hash",
    "digest",
    "salt",
    "iv",
    "mac",
    "sig",
    "cert",
    "pem",
    "der",
    "jwk",
    "jwks",
    "oidc",
    "saml",
    "ldap",
    "sso",
    "mfa",
    "totp",
    "hotp",
    "fido",
    "passkey",
    "recovery",
    "backup",
    "primary",
    "secondary",
    "active",
    "next",
    "prev",
    "new",
    "temp",
    "tmp",
    "dev",
    "prod",
    "staging",
    "test",
    "v1",
    "v2",
    "v3",
    "v4",
    "callback",
    "login",
    "logout",
    "signin",
    "signout",
    "signup",
    "register",
    "verify",
    "confirm",
    "revoke",
    "exchange",
    "introspect",
    "userinfo",
    "authorize",
    "metadata",
    "status",
    "health",
    "ready",
    "live",
    "ping",
    "metrics",
})
_SAFE_QUOTED_PATH_SENSITIVE_SEGS = frozenset({
    "password",
    "passwd",
    "passphrase",
    "secret",
    "secrets",
})
_SAFE_LONE_DESCRIPTIVE_SENS_BIGRAMS = frozenset({
    ("secret", "key"),
    ("hmac", "key"),
    ("hmac", "signature"),
    ("auth", "token"),
    ("bearer", "token"),
    ("oauth", "token"),
    ("csrf", "token"),
    ("xsrf", "token"),
    ("session", "token"),
    ("session", "cookie"),
    ("jwt", "token"),
})
_SAFE_LONE_DESCRIPTIVE_PREFIXES = frozenset({
    "access",
    "refresh",
    "api",
    "client",
    "server",
    "service",
    "app",
    "private",
    "public",
    "signing",
    "shared",
    "master",
    "id",
    "tls",
    "ssl",
    "ssh",
    "pgp",
    "gpg",
    "kms",
    "oidc",
    "saml",
    "mfa",
    "totp",
    "hotp",
    "recovery",
    "backup",
    "primary",
    "secondary",
    "active",
    "web",
    "http",
    "https",
    "grpc",
    "rpc",
    "rest",
    "gcp",
    "aws",
    "azure",
    "gke",
    "bq",
    "sql",
    "db",
})
_SAFE_LONE_DESCRIPTIVE_SUFFIXES = frozenset({
    "id",
    "ids",
    "header",
    "headers",
    "scheme",
    "type",
    "format",
    "length",
    "name",
    "hash",
    "digest",
    "scope",
    "scopes",
    "policy",
    "store",
    "cache",
    "file",
    "path",
    "env",
    "var",
    "config",
    "metadata",
})
_SENSITIVE_COMPOUND_UNSAFE_TRAILING_QUALS = frozenset({
    "admin",
    "root",
    "user",
    "users",
    "account",
    "test",
    "dev",
    "prod",
    "staging",
    "temp",
    "tmp",
    "new",
    "old",
    "value",
})
_SAFE_GRPC_STATUS_NORM = frozenset(
    w.replace("_", "").lower() for w in _SAFE_DIAG_QUOTED_UPPER_WORDS
)
_SAFE_QUOTED_COLON_PROSE_WORDS = (
    _SAFE_QUOTED_SENSITIVE_STATUS_WORDS
    | _SAFE_QUOTED_SENSITIVE_LINK_VERBS
    | frozenset({
        "connection",
        "refused",
        "upstream",
        "downstream",
        "closed",
        "dropped",
        "network",
        "dns",
        "proxy",
        "gateway",
        "backend",
        "database",
        "query",
        "request",
        "response",
        "body",
        "payload",
        "json",
        "xml",
        "tls",
        "ssl",
        "handshake",
        "certificate",
        "rate",
        "limit",
        "exceeded",
        "quota",
        "throttled",
        "busy",
        "overloaded",
        "unreachable",
        "offline",
        "maintenance",
        "internal",
        "external",
        "unknown",
        "unexpected",
        "syntax",
        "parse",
        "decode",
        "encode",
        "read",
        "write",
        "open",
        "connect",
        "send",
        "receive",
        "broken",
        "pipe",
        "eof",
        "aborted",
        "cancelled",
        "canceled",
        "deadline",
        "unimplemented",
        "precondition",
        "resource",
        "exhausted",
        "conflict",
        "exists",
        "already",
        "range",
        "out",
        "of",
        "by",
        "on",
        "at",
        "with",
        "while",
        "when",
        "no",
        "non",
        "zero",
        "ok",
        "yes",
        "true",
        "false",
        "null",
        "none",
        "hi",
        "hello",
        "world",
        "done",
        "retryable",
        "transient",
        "permanent",
        "say",
    })
)


def _is_safe_quoted_diag_msg_body(
    text: str,
    start: int,
    end: int,
    *,
    secret_tokens: Sequence[str] = (),
    secrets_truncated: bool = False,
) -> bool:
  """True iff the interior of a quoted diagnostic message contains no unsafe assignments or secrets."""
  if secrets_truncated:
    return False
  if start >= end:
    return True
  if secret_tokens:
    body_cf = text[start:end].casefold()
    for sec in secret_tokens:
      sec_cf = sec.casefold()
      if len(sec_cf) >= 4:
        if sec_cf in body_cf:
          return False
      elif _has_bounded_short_echo(body_cf, sec_cf):
        return False
  # Single-pass O(end - start) scan over every '=' and ':' without regex
  # quantifier backtracking.
  prev_sep = start - 1
  i = start
  while i < end:
    ch = text[i]
    if ch == "[":
      rm = _EXACT_REDACTED_VALUE_RE.match(text, i, end)
      if rm is not None:
        i = rm.end()
        continue
    if ch not in ":=":
      i += 1
      continue
    if ch == "=":
      # Require an unwrapped identifier immediately before '=' (rejecting
      # missing LHS, whitespace before '=', operator prefixes like '/=', '+=',
      # ':=', and wrapped keys like ('otp')=, cookies['sid']=, <otp>=, [otp]=).
      if i <= start or not (
          text[i - 1].isascii()
          and (text[i - 1].isalnum() or text[i - 1] in "_.-")
      ):
        return False
      ident_start = i - 1
      while (
          ident_start > prev_sep + 1
          and text[ident_start - 1].isascii()
          and (
              text[ident_start - 1].isalnum()
              or text[ident_start - 1] in "_.-"
          )
      ):
        ident_start -= 1
      if ident_start > start and not (
          _is_horiz_ws(text[ident_start - 1])
          or text[ident_start - 1] in ",;"
      ):
        return False
      ident = text[ident_start:i]
      if (
          not ident
          or len(ident) > 64
          or (not ident[0].isalpha() and ident[0] != "_")
          or is_sensitive_key(ident)
      ):
        return False
      val_start = i + 1
      if val_start >= end or _is_horiz_ws(text[val_start]):
        return False
      val_end = val_start
      while val_end < end and not _is_horiz_ws(text[val_end]):
        val_end += 1
      raw_val_end = val_end
      while raw_val_end > val_start and text[raw_val_end - 1] in ",;.!?":
        raw_val_end -= 1
      val = text[val_start:raw_val_end]
      if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
        val = val[1:-1]
      if not (
          _is_valid_safe_diag_kv(
              ident.lower(),
              val,
              allow_id_keys=True,
              allow_redacted_val=True,
              allow_extended_keys=True,
          )
          or (
              ident.lower() in _SAFE_QUOTED_MSG_COLON_LABELS
              and _EXACT_REDACTED_VALUE_RE.fullmatch(val) is not None
          )
      ):
        return False
      prev_sep = i
      i = val_end
      continue
    # ch == ':'
    if i + 1 < end and text[i + 1] == "=":
      return False
    lhs_end = i
    while lhs_end > prev_sep + 1 and _is_horiz_ws(text[lhs_end - 1]):
      lhs_end -= 1
    if lhs_end <= start or not (
        text[lhs_end - 1].isascii()
        and (text[lhs_end - 1].isalnum() or text[lhs_end - 1] in "_.-")
    ):
      return False
    ident_start = lhs_end - 1
    while (
        ident_start > prev_sep + 1
        and text[ident_start - 1].isascii()
        and (
            text[ident_start - 1].isalnum()
            or text[ident_start - 1] in "_.-"
        )
    ):
      ident_start -= 1
    if ident_start > start and not (
        _is_horiz_ws(text[ident_start - 1])
        or text[ident_start - 1] in ",;("
    ):
      return False
    ident = text[ident_start:lhs_end]
    key_low = ident.lower()
    if (
        not ident
        or len(ident) > 64
        or is_sensitive_key(ident)
        or key_low not in _SAFE_QUOTED_MSG_COLON_LABELS
    ):
      return False
    if text[i + 1 : i + 3] == "//":
      return False
    rhs_s = i + 1
    while rhs_s < end and _is_horiz_ws(text[rhs_s]):
      rhs_s += 1
    if rhs_s < end:
      rhs_e = rhs_s
      while rhs_e < end and not _is_horiz_ws(text[rhs_e]):
        rhs_e += 1
      rhs_pre = text[rhs_s:rhs_e].strip(_QUOTED_MSG_OUTER_STRIP_CHARS)
      if _EXACT_REDACTED_VALUE_RE.fullmatch(rhs_pre) is not None:
        rhs_tok = rhs_pre
      else:
        rhs_tok = rhs_pre.strip("[]")
      if _is_bare_secret_like_msg_part(rhs_pre):
        return False
      if key_low == "host":
        if not (
            rhs_tok
            and (
                _EXACT_REDACTED_VALUE_RE.fullmatch(rhs_pre) is not None
                or _is_safe_diag_host(rhs_tok)
            )
        ):
          return False
      if (
          rhs_tok
          and ":" in rhs_tok
          and key_low not in _CLAMP_SAFE_HTTP_CODE_KEYS
          and _EXACT_REDACTED_VALUE_RE.fullmatch(rhs_pre) is None
          and _is_safe_diag_host(rhs_tok)
      ):
        prev_sep = rhs_e - 1
        i = rhs_e
        continue
      # Reject suspicious single-word or mixed-alphanumeric values immediately
      # after a diagnostic colon label (e.g. `error: hunter2`, `reason: hunter2`,
      # `detail: abcdef`) while preserving known status words, HTTP/gRPC codes,
      # canonical gRPC names, `[REDACTED]`, safe paths/hosts, and multi-word
      # plain alphabetic prose (e.g. `Error: connection refused`).
      if (
          rhs_tok
          and _EXACT_REDACTED_VALUE_RE.fullmatch(rhs_pre) is None
          and "=" not in rhs_tok
          and ":" not in rhs_tok
      ):
        rhs_low = rhs_tok.lower()
        is_known_rhs = (
            rhs_low in _SAFE_QUOTED_SENSITIVE_STATUS_WORDS
            or rhs_low in _QUOTED_SENSITIVE_NOUNS
            or rhs_tok in _SAFE_DIAG_QUOTED_UPPER_WORDS
            or rhs_tok.replace("_", "").lower() in _SAFE_GRPC_STATUS_NORM
            or _is_valid_safe_diag_kv(
                "status", rhs_tok, allow_redacted_val=True
            )
            or _is_valid_safe_diag_kv(
                "code", rhs_tok, allow_redacted_val=True
            )
            or (rhs_tok.startswith("/") and _is_safe_diag_path(rhs_tok))
            or _is_safe_diag_host(rhs_tok)
        )
        if not is_known_rhs:
          # Check whether additional prose tokens follow on the same body.
          after_rhs = rhs_e
          while after_rhs < end and _is_horiz_ws(text[after_rhs]):
            after_rhs += 1
          has_more_words = after_rhs < end
          if not has_more_words:
            return False
          if any(c.isdigit() for c in rhs_tok):
            return False
      if key_low in _CLAMP_SAFE_HTTP_CODE_KEYS and rhs_tok:
        if not (
            _is_valid_safe_diag_kv(
                key_low,
                rhs_tok,
                allow_id_keys=True,
                allow_redacted_val=True,
                allow_extended_keys=True,
            )
            or (
                rhs_tok.isascii()
                and rhs_tok.isalpha()
                and rhs_tok.islower()
                and len(rhs_tok) <= 16
            )
        ):
          return False
    elif key_low == "host":
      return False
    prev_sep = i
    i += 1
  def _split_quoted_word_components(word_core: str) -> list[str]:
    """Splits a quoted word on '/', '.', '_', '-', and CamelCase transitions."""
    comps: list[str] = []
    c_i = 0
    n_w = len(word_core)
    while c_i < n_w:
      while c_i < n_w and word_core[c_i] in "/._-":
        c_i += 1
      if c_i >= n_w:
        break
      c_e = c_i
      while c_e < n_w and word_core[c_e] not in "/._-":
        c_e += 1
      seg = word_core[c_i:c_e]
      seg_low = seg.lower()
      if (
          seg_low in _QUOTED_SENSITIVE_NOUNS
          or seg_low in _SAFE_QUOTED_SENSITIVE_QUALIFIERS
      ):
        comps.append(seg)
      else:
        s_start = 0
        n_seg = len(seg)
        for k in range(1, n_seg):
          if seg[k].isupper() and (
              seg[k - 1].islower()
              or seg[k - 1].isdigit()
              or (k + 1 < n_seg and seg[k - 1].isupper() and seg[k + 1].islower())
          ):
            comps.append(seg[s_start:k])
            s_start = k
        comps.append(seg[s_start:n_seg])
      c_i = c_e
    return comps

  def _classify_quoted_word(word_core: str) -> tuple[bool, bool, bool]:
    """Returns `(is_sensitive, has_unsafe_component, is_lone_descriptive)` for a quoted word."""
    if not word_core:
      return False, False, False
    # Split compound tokens on '/', '.', '_', '-', and CamelCase transitions so
    # every component is audited individually (e.g. `SessionId` / `HmacKey` /
    # `session_id` arm sensitive checking, `password/hunter2` fails closed, and
    # unknown wildcard matches like `mysecret` / `supersecret` fail closed
    # instead of being promoted to benign sensitive nouns).
    comps = _split_quoted_word_components(word_core)
    if not comps:
      return False, False, False
    if len(comps) == 1:
      word_low = comps[0].lower()
      if word_low in _QUOTED_SENSITIVE_NOUNS:
        return True, False, True
      if (
          comps[0].isascii()
          and comps[0].isalnum()
          and is_sensitive_key(comps[0])
      ):
        return True, True, False
      return False, False, False
    comp_flags: list[tuple[str, bool]] = []
    any_comp_sens = False
    for comp in comps:
      c_low = comp.lower()
      c_sens = c_low in _QUOTED_SENSITIVE_NOUNS
      if not c_sens and (
          comp.isascii()
          and comp.isalnum()
          and is_sensitive_key(comp)
      ):
        return True, True, False
      if c_sens:
        any_comp_sens = True
      comp_flags.append((c_low, c_sens))
    if not any_comp_sens:
      if (
          word_core.isascii()
          and all(c.isalnum() or c in "_-." for c in word_core)
          and is_sensitive_key(word_core)
      ):
        return True, True, False
      return False, False, False
    seen_sens_comp = False
    seen_sens_nouns: set[str] = set()
    for c_low, c_sens in comp_flags:
      if not c_sens and c_low not in _SAFE_QUOTED_SENSITIVE_QUALIFIERS:
        return True, True, False
      if seen_sens_comp:
        if (
            c_low in _SENSITIVE_COMPOUND_UNSAFE_TRAILING_QUALS
            or c_low in _SAFE_QUOTED_PATH_SENSITIVE_SEGS
            or (c_sens and c_low in seen_sens_nouns)
        ):
          return True, True, False
      if c_sens:
        seen_sens_comp = True
        seen_sens_nouns.add(c_low)
    # Only allow standalone (lone-word) preservation for clearly descriptive
    # `_`/`-`/CamelCase field identifiers (never slash/dot-separated compounds,
    # non-bigram sensitive+sensitive pairs, or credential+role pairs).
    is_lone_ok = False
    if (
        word_core.isascii()
        and all(c.isalnum() or c in "_-" for c in word_core)
    ):
      if len(comp_flags) == 2:
        (a_low, a_sens), (b_low, b_sens) = comp_flags
        if a_sens and b_sens:
          is_lone_ok = (a_low, b_low) in _SAFE_LONE_DESCRIPTIVE_SENS_BIGRAMS
        elif a_sens and not b_sens:
          is_lone_ok = b_low in _SAFE_LONE_DESCRIPTIVE_SUFFIXES
        elif not a_sens and b_sens:
          is_lone_ok = a_low in _SAFE_LONE_DESCRIPTIVE_PREFIXES
      elif len(comp_flags) == 3:
        (a_low, a_sens), (b_low, b_sens), (c_low, c_sens) = comp_flags
        if not a_sens and b_sens and not c_sens:
          is_lone_ok = (
              a_low in _SAFE_LONE_DESCRIPTIVE_PREFIXES
              and c_low in _SAFE_LONE_DESCRIPTIVE_SUFFIXES
          )
        elif not a_sens and b_sens and c_sens:
          is_lone_ok = (
              a_low in _SAFE_LONE_DESCRIPTIVE_PREFIXES
              and (b_low, c_low) in _SAFE_LONE_DESCRIPTIVE_SENS_BIGRAMS
          )
        elif a_sens and b_sens and not c_sens:
          is_lone_ok = (
              (a_low, b_low) in _SAFE_LONE_DESCRIPTIVE_SENS_BIGRAMS
              and c_low in _SAFE_LONE_DESCRIPTIVE_SUFFIXES
          )
    return True, False, is_lone_ok

  def _classify_quoted_path(path_val: str) -> tuple[bool, bool, bool]:
    """Returns `(is_ok, is_sens, all_qualifiers)` for a `/` path inside a quoted message."""
    if not _is_safe_diag_path(path_val):
      return False, False, False
    raw_segs = [seg for seg in path_val.split("/") if seg]
    if not raw_segs:
      return True, False, True
    p_sens = False
    all_qual = True
    for raw_seg in raw_segs:
      seg_low = raw_seg.lower()
      if seg_low in _SAFE_QUOTED_PATH_SENSITIVE_SEGS:
        return False, False, False
      s_sens, s_bad, s_lone_ok = _classify_quoted_word(raw_seg)
      if s_bad:
        return False, False, False
      if s_sens:
        if not s_lone_ok:
          return False, False, False
        p_sens = True
      else:
        seg_comps = _split_quoted_word_components(raw_seg)
        if not seg_comps:
          all_qual = False
        elif p_sens and any(
            c.lower() in ("admin", "root") for c in seg_comps
        ):
          all_qual = False
        elif not all(
            _is_ascii_digits(c)
            or c.lower() in _SAFE_QUOTED_SENSITIVE_QUALIFIERS
            for c in seg_comps
        ):
          all_qual = False
    if p_sens and not all_qual:
      return False, False, False
    return True, p_sens, all_qual

  scan = start
  # Each entry is `(w_low, is_sens_safe_structured, is_colon_safe_structured, is_sens, is_lone_ok)`.
  msg_words: list[tuple[str, bool, bool, bool, bool]] = []
  saw_sensitive_word = False
  saw_colon_label = False
  while scan < end:
    while scan < end and _is_horiz_ws(text[scan]):
      scan += 1
    if scan >= end:
      break
    tok_end = scan
    while tok_end < end and not _is_horiz_ws(text[tok_end]):
      tok_end += 1
    tok_raw = text[scan:tok_end]
    tok_pre = tok_raw.strip(_QUOTED_MSG_OUTER_STRIP_CHARS)
    if _EXACT_REDACTED_VALUE_RE.fullmatch(tok_pre) is not None:
      msg_words.append(("", True, True, False, False))
      scan = tok_end
      continue
    if "[REDACTED" in tok_raw:
      # Only allow `[REDACTED]` / `[REDACTED:tag]` embedded in a token when it
      # occupies the entire value side of a clean `key=[REDACTED...]` or
      # `key:[REDACTED...]` pair (never mid-token inside a secret or path).
      red_idx = tok_raw.find("[REDACTED")
      sep_idx = -1
      for idx_c in range(red_idx):
        if tok_raw[idx_c] in "=:":
          sep_idx = idx_c
          break
      if sep_idx <= 0:
        return False
      lhs_p = tok_raw[:sep_idx]
      rhs_pre = tok_raw[sep_idx + 1 :].strip(_QUOTED_MSG_OUTER_STRIP_CHARS)
      if (
          _EXACT_REDACTED_VALUE_RE.fullmatch(rhs_pre) is None
          or _is_bare_secret_like_msg_part(lhs_p)
      ):
        return False
      if tok_raw[sep_idx] == ":":
        saw_colon_label = True
      msg_words.append(("", True, True, False, False))
      scan = tok_end
      continue
    if "=" in tok_raw:
      eq_p = tok_raw.find("=")
      lhs_p = tok_raw[:eq_p]
      rhs_p = tok_raw[eq_p + 1 :]
      if _is_bare_secret_like_msg_part(lhs_p) or _is_bare_secret_like_msg_part(
          rhs_p
      ):
        return False
      lhs_low = lhs_p.strip(_QUOTED_MSG_OUTER_STRIP_CHARS + "[]").lower()
      rhs_pre = rhs_p.strip(_QUOTED_MSG_OUTER_STRIP_CHARS)
      rhs_core = rhs_pre.strip("[]")
      if (
          lhs_low in _CLAMP_SAFE_HTTP_CODE_KEYS
          or _EXACT_REDACTED_VALUE_RE.fullmatch(rhs_pre) is not None
          or not rhs_core
      ):
        msg_words.append(("", True, True, False, False))
      elif lhs_low == "path" and rhs_core.startswith("/"):
        p_ok, p_sens, p_all_qual = _classify_quoted_path(rhs_core)
        if not p_ok:
          return False
        if p_sens:
          saw_sensitive_word = True
        msg_words.append((rhs_core.lower(), p_all_qual, True, False, False))
      else:
        rhs_sens, rhs_bad, rhs_lone_ok = _classify_quoted_word(rhs_core)
        if rhs_bad:
          return False
        if rhs_sens:
          saw_sensitive_word = True
        is_valid_kv = _is_valid_safe_diag_kv(
            lhs_low,
            rhs_core,
            allow_id_keys=True,
            allow_redacted_val=True,
            allow_extended_keys=True,
        )
        msg_words.append(
            (rhs_core.lower(), False, is_valid_kv and not rhs_sens, rhs_sens, rhs_lone_ok)
        )
    elif ":" in tok_raw:
      tok_core_c = tok_pre.strip("[]")
      if _is_safe_diag_host(tok_core_c):
        host_part = tok_core_c.split(":", 1)[0]
        h_sens, h_bad, _ = _classify_quoted_word(host_part)
        if h_sens or h_bad or _is_bare_secret_like_msg_part(host_part):
          return False
        msg_words.append((tok_core_c.lower(), False, True, False, False))
        scan = tok_end
        continue
      saw_colon_label = True
      first_colon = tok_raw.find(":")
      lhs_raw = tok_raw[:first_colon]
      rhs_raw = tok_raw[first_colon + 1 :]
      lhs_low = lhs_raw.strip(_QUOTED_MSG_OUTER_STRIP_CHARS + "[]").lower()
      rhs_pre = rhs_raw.strip(_QUOTED_MSG_OUTER_STRIP_CHARS)
      rhs_core = rhs_pre.strip("[]")
      handled_host = False
      if (
          rhs_core
          and lhs_low not in _CLAMP_SAFE_HTTP_CODE_KEYS
          and _EXACT_REDACTED_VALUE_RE.fullmatch(rhs_pre) is None
          and not _is_bare_secret_like_msg_part(lhs_raw)
          and _is_safe_diag_host(rhs_core)
      ):
        host_part = rhs_core.split(":", 1)[0]
        h_sens, h_bad, _ = _classify_quoted_word(host_part)
        if h_bad or (":" in rhs_core and h_sens) or _is_bare_secret_like_msg_part(host_part):
          return False
        if not h_sens:
          msg_words.append((rhs_core.lower(), False, True, False, False))
          handled_host = True
      if not handled_host:
        sub_parts = tok_raw.split(":")
        for sub_p in sub_parts:
          if _is_bare_secret_like_msg_part(sub_p):
            return False
        appended_rhs = False
        for sub_p in sub_parts[1:]:
          sub_pre = sub_p.strip(_QUOTED_MSG_OUTER_STRIP_CHARS)
          sub_core = sub_pre.strip("[]")
          if not sub_core:
            continue
          appended_rhs = True
          if (
              _EXACT_REDACTED_VALUE_RE.fullmatch(sub_pre) is not None
              or sub_core in _SAFE_DIAG_QUOTED_UPPER_WORDS
              or (
                  lhs_low in _CLAMP_SAFE_HTTP_CODE_KEYS
                  and _is_ascii_digits(sub_core)
              )
          ):
            msg_words.append(("", True, True, False, False))
          elif (
              _is_valid_safe_diag_kv("status", sub_core, allow_redacted_val=True)
              or _is_valid_safe_diag_kv("code", sub_core, allow_redacted_val=True)
              or sub_core.replace("_", "").lower() in _SAFE_GRPC_STATUS_NORM
          ):
            msg_words.append((sub_core.lower(), False, True, False, False))
          elif sub_core.startswith("/"):
            p_ok, p_sens, p_all_qual = _classify_quoted_path(sub_core)
            if not p_ok:
              return False
            if p_sens:
              saw_sensitive_word = True
            msg_words.append((sub_core.lower(), p_all_qual, True, False, False))
          else:
            sub_sens, sub_bad, sub_lone_ok = _classify_quoted_word(sub_core)
            if sub_bad:
              return False
            if sub_sens:
              saw_sensitive_word = True
            msg_words.append((sub_core.lower(), False, False, sub_sens, sub_lone_ok))
        if not appended_rhs:
          msg_words.append(("", False, True, False, False))
    else:
      if _is_bare_secret_like_msg_part(tok_raw):
        return False
      word_core = tok_pre.strip(_QUOTED_MSG_OUTER_STRIP_CHARS + "[]")
      word_low = word_core.lower()
      if word_core.startswith("/"):
        p_ok, p_sens, p_all_qual = _classify_quoted_path(word_core)
        if not p_ok:
          return False
        if p_sens:
          saw_sensitive_word = True
        msg_words.append((word_low, p_all_qual, True, False, False))
      else:
        is_sens, is_bad, is_lone_ok = _classify_quoted_word(word_core)
        if is_bad:
          return False
        if is_sens:
          saw_sensitive_word = True
          msg_words.append((word_low, False, False, True, is_lone_ok))
        elif word_core in _SAFE_DIAG_QUOTED_UPPER_WORDS:
          msg_words.append(("", True, True, False, False))
        elif (
            _is_valid_safe_diag_kv("status", word_core, allow_redacted_val=True)
            or _is_valid_safe_diag_kv("code", word_core, allow_redacted_val=True)
            or word_core.replace("_", "").lower() in _SAFE_GRPC_STATUS_NORM
            or _is_safe_diag_host(word_core)
        ):
          msg_words.append((word_low, False, True, False, False))
        else:
          msg_words.append((word_low, False, False, False, False))
    scan = tok_end
  if saw_colon_label and not saw_sensitive_word:
    # Audit every non-structured word in a colon-labeled diagnostic message
    # (e.g. `error: invalid hunter2`, `error:letmein failed`) against the
    # benign diagnostic prose vocabulary so multi-word secret tails fail closed.
    for w_low, _, is_colon_structured, is_sens, _ in msg_words:
      if is_colon_structured or is_sens or not w_low:
        continue
      if w_low not in _SAFE_QUOTED_COLON_PROSE_WORDS:
        return False
  if saw_sensitive_word:
    # When a quoted message mentions a sensitive credential noun (e.g.
    # `password`, `token`, `secret`, `key`, `jwt`), fail closed unless every
    # other word is an explicitly allow-listed benign diagnostic status word
    # (or `[REDACTED]` / validated HTTP code KV / safe auth path), linking
    # verbs like `is`/`was` are followed by a status predicate, and either a
    # lone descriptive identifier name or at least one status/structured
    # token is present.
    n_words = len(msg_words)
    if n_words == 1 and msg_words[0][3] and msg_words[0][4]:
      return True
    saw_status_or_structured = False
    for w_idx, (w_low, is_sens_structured, _, is_sens, _) in enumerate(msg_words):
      if is_sens_structured:
        saw_status_or_structured = True
        continue
      if not w_low:
        continue
      if is_sens:
        if w_idx > 0 and (
            msg_words[w_idx - 1][0] in _SAFE_QUOTED_SENSITIVE_LINK_VERBS
            or (
                msg_words[w_idx - 1][3]
                and (msg_words[w_idx - 1][0], w_low)
                not in (
                    ("auth", "token"),
                    ("bearer", "token"),
                    ("session", "cookie"),
                    ("session", "token"),
                    ("oauth", "token"),
                    ("csrf", "token"),
                    ("xsrf", "token"),
                    ("hmac", "signature"),
                    ("jwt", "token"),
                )
            )
        ):
          return False
        continue
      if w_low in _SAFE_QUOTED_SENSITIVE_LINK_VERBS:
        if (
            w_idx + 1 >= n_words
            or msg_words[w_idx + 1][1]
            or msg_words[w_idx + 1][0] not in _SAFE_QUOTED_SENSITIVE_PREDICATES
        ):
          return False
        continue
      if w_low not in _SAFE_QUOTED_SENSITIVE_STATUS_WORDS:
        return False
      saw_status_or_structured = True
    if not saw_status_or_structured:
      return False
  return True


def _is_safe_diag_kv_line(
    text: str,
    pos: int,
    line_end: int,
    closer: str = "",
    *,
    allow_id_keys: bool = False,
    allow_redacted_val: bool = False,
    allow_trailing_punct: bool = False,
    allow_quoted_msg: bool = False,
    allow_extended_keys: bool = False,
    earlier_starts: Sequence[int] = (),
    earlier_ends: Sequence[int] = (),
    secret_tokens: Sequence[str] = (),
    secrets_truncated: bool = False,
    cookie_semicolon_strict: bool = False,
) -> bool:
  """True iff `text[pos:line_end]` contains only allow-listed safe `key=val` fields."""
  if line_end <= pos or line_end - pos > 512:
    return False
  if cookie_semicolon_strict and ";" in text[pos:line_end]:
    return _is_safe_cookie_comma_diag_tail(
        text,
        pos,
        line_end,
        closer,
        allow_semicolon=True,
        secret_tokens=secret_tokens,
        secrets_truncated=secrets_truncated,
    )
  short_secrets: list[str] = []
  if secret_tokens:
    line_slice_cf = text[pos:line_end].casefold()
    for sec in secret_tokens:
      sec_cf = sec.casefold()
      if len(sec_cf) >= 4:
        if sec_cf in line_slice_cf:
          return False
      else:
        short_secrets.append(sec_cf)
  scan = pos
  tokens = 0
  while scan < line_end:
    while scan < line_end and _is_horiz_ws(text[scan]):
      scan += 1
    if scan >= line_end:
      break
    tokens += 1
    if tokens > 16:
      return False
    key = _match_diag_kv_prefix(text, scan, line_end, closer)
    if key is None:
      return False
    eq_pos = scan + len(key)
    if eq_pos >= line_end or text[eq_pos] != "=":
      return False
    val_start = eq_pos + 1
    if val_start >= line_end:
      return False
    if allow_quoted_msg and key in _WRAPPED_DIAG_QUOTED_MSG_KEYS:
      # Support closed same-line raw quotes ("...", '...') and JSON-escaped
      # double quotes (\"...\") when embedded inside an outer double-quoted
      # string (`closer == '"'`).
      q_delim = ""
      q_pos = val_start
      if text[val_start] in ('"', "'"):
        q_delim = text[val_start]
        q_pos = val_start + 1
      elif (
          closer == '"'
          and val_start + 1 < line_end
          and text[val_start] == "\\"
          and text[val_start + 1] == '"'
      ):
        q_delim = '\\"'
        q_pos = val_start + 2
      if not q_delim:
        return False
      msg_body_start = q_pos
      msg_body_end = q_pos
      closed = False
      bs = 0
      while q_pos < line_end:
        ch = text[q_pos]
        if ch == "\x00":
          return False
        if q_delim == '\\"':
          if ch == "\\":
            if (
                q_pos + 1 < line_end
                and text[q_pos + 1] == '"'
                and _matches_bs_quote_count(bs + 1, 1)
            ):
              msg_body_end = q_pos
              q_pos += 2
              closed = True
              break
            bs += 1
            q_pos += 1
            continue
          bs = 0
          q_pos += 1
          continue
        if ch == "\\" and q_delim == '"':
          bs += 1
          q_pos += 1
          continue
        if ch == q_delim and (bs % 2 == 0):
          msg_body_end = q_pos
          q_pos += 1
          closed = True
          break
        bs = 0
        q_pos += 1
      if not closed:
        return False
      if not _is_safe_quoted_diag_msg_body(
          text,
          msg_body_start,
          msg_body_end,
          secret_tokens=secret_tokens,
          secrets_truncated=secrets_truncated,
      ):
        return False
      while allow_trailing_punct and q_pos < line_end and text[q_pos] in ",;":
        q_pos += 1
      if q_pos < line_end and not _is_horiz_ws(text[q_pos]):
        return False
      scan = q_pos
      continue
    val_end = val_start
    while val_end < line_end and not _is_horiz_ws(text[val_end]):
      val_end += 1
    raw_val_end = val_end
    val = text[val_start:val_end]
    if allow_trailing_punct:
      while raw_val_end > val_start and text[raw_val_end - 1] in ",;":
        raw_val_end -= 1
      val = text[val_start:raw_val_end]
      if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
        val = val[1:-1]
      elif (
          closer == '"'
          and len(val) >= 4
          and val.startswith('\\"')
          and val.endswith('\\"')
      ):
        val = val[2:-2]
    if (
        short_secrets
        and key not in _CLAMP_SAFE_HTTP_CODE_KEYS
        and not (
            allow_redacted_val
            and _EXACT_REDACTED_TOKEN_RE.fullmatch(val) is not None
        )
    ):
      val_cf = val.casefold()
      for sec_cf in short_secrets:
        if _has_bounded_short_echo(val_cf, sec_cf):
          return False
    if secrets_truncated and not (
        key in _CLAMP_SAFE_HTTP_CODE_KEYS
        or (
            allow_redacted_val
            and _EXACT_REDACTED_TOKEN_RE.fullmatch(val) is not None
        )
    ):
      return False
    if not _is_valid_safe_diag_kv(
        key,
        val,
        allow_id_keys=allow_id_keys,
        allow_redacted_val=allow_redacted_val,
        allow_extended_keys=allow_extended_keys,
    ):
      is_allowlisted_key = (
          key in _CLAMP_SAFE_HTTP_CODE_KEYS
          or key in _BARE_AUTH_SAFE_NUMERIC_KEYS
          or (allow_id_keys and key in _CLAMP_SAFE_ID_KEYS)
          or (allow_extended_keys and key in _SAFE_DIAG_EXTENDED_KEYS)
      )
      if not (
          allow_redacted_val
          and is_allowlisted_key
          and _span_covered_by_interval(
              earlier_starts, earlier_ends, val_start, raw_val_end
          )
      ):
        return False
    scan = val_end
  return tokens > 0


def _has_following_obs_fold(text: str, line_end: int) -> bool:
  """True iff the line immediately following `line_end` starts with horizontal whitespace."""
  if line_end >= len(text):
    return False
  if (
      text[line_end] == "\r"
      and line_end + 1 < len(text)
      and text[line_end + 1] == "\n"
  ):
    after_ln = line_end + 2
  elif text[line_end] in "\r\n\u2028\u2029":
    after_ln = line_end + 1
  else:
    return False
  ws_p = after_ln
  while ws_p < len(text) and _is_horiz_ws(text[ws_p]):
    ws_p += 1
  return ws_p > after_ln and ws_p < len(text) and text[ws_p] not in "\r\n\u2028\u2029"


def _line_has_unsafe_diag_stop_tail(
    text: str,
    content_start: int,
    next_nul: int,
    closer: str = "",
    *,
    earlier_starts: Sequence[int] = (),
    earlier_ends: Sequence[int] = (),
    secret_tokens: Sequence[str] = (),
    secrets_truncated: bool = False,
    cookie_semicolon_strict: bool = False,
    spaced_keys: bool = False,
    request_cookie: bool = False,
) -> bool:
  """True iff the bounded line at `content_start` contains a
  `_DIAG_STOP_KEYS` field whose tail is unsafe. With `request_cookie` (a
  wrapped request `Cookie` header), so is a tail with a cookie attribute
  out of the request bounds (`Secure Path=/v1/x`; see
  `_is_safe_wrapped_diag_stop_line`).

  With `spaced_keys`, a stop key that whitespace parts from its `=`
  (`status = 403; prefs=...`, see `_is_spaced_diag_stop_key_at`) counts
  too, also a cookie attribute name that whitespace, not a delimiter,
  parts from a cookie flag (`; Secure Path = /v1/x`), and its line is
  unsafe unless it stays readable after cookie flags (see
  `_is_safe_spaced_diag_stop_tail`)."""
  ln_end = _hard_line_stop_bounded(text, content_start, next_nul)
  if ln_end <= content_start:
    return False
  scan = content_start
  tokens = 0
  while scan < ln_end:
    while scan < ln_end and _is_horiz_ws(text[scan]):
      scan += 1
    if scan >= ln_end:
      break
    tokens += 1
    if tokens > 64:
      return True
    if scan > content_start:
      cand_kv = _match_diag_kv_prefix(text, scan, ln_end, closer)
      if cand_kv in _DIAG_STOP_KEYS:
        return not _is_safe_wrapped_diag_stop_line(
            text,
            scan,
            next_nul,
            closer,
            allow_quoted_msg=True,
            earlier_starts=earlier_starts,
            earlier_ends=earlier_ends,
            secret_tokens=secret_tokens,
            secrets_truncated=secrets_truncated,
            cookie_semicolon_strict=cookie_semicolon_strict,
            request_cookie=request_cookie,
        )
      if (
          spaced_keys
          and cand_kv is None
          and _is_spaced_diag_stop_key_at(
              text, scan, ln_end, cookie_attrs=True
          )
      ):
        return not _is_safe_spaced_diag_stop_tail(
            text,
            scan,
            next_nul,
            closer,
            secret_tokens=secret_tokens,
            secrets_truncated=secrets_truncated,
        )
    # Advance past one token (respecting raw and escaped inner quotes so
    # `nonce="a b",` and `nonce=\"a b\",` stay one token).
    in_q = ""
    open_bs = 0
    bs = 0
    while scan < ln_end:
      ch = text[scan]
      if in_q:
        if ch == "\\":
          bs += 1
          scan += 1
          continue
        if ch == in_q and _matches_bs_quote_count(bs, open_bs):
          in_q = ""
          open_bs = 0
        bs = 0
        scan += 1
        continue
      if ch == "\\":
        bs += 1
        scan += 1
        continue
      if _is_horiz_ws(ch):
        break
      if ch in "\"'":
        in_q = ch
        open_bs = _quote_open_bs_level(bs)
        bs = 0
        scan += 1
        continue
      bs = 0
      scan += 1
  return False


def _is_request_cookie_attr_name(name: str) -> bool:
  """True when `name` is a cookie attribute name inside a request `Cookie`
  header: a canonical `_CANONICAL_COOKIE_ATTR_NAMES` spelling, or any ASCII
  spelling of `Path` other than the lowercase diagnostic key `path`
  (`PATH`, `pAtH`), which is the only attribute name that is also a
  diagnostic stop key."""
  return name in _CANONICAL_COOKIE_ATTR_NAMES or (
      len(name) == 4
      and name != "path"
      and name.isascii()
      and name.lower() == "path"
  )


def _is_cookie_path_attr_at(text: str, pos: int, end: int) -> bool:
  """True when `text[pos:end]` starts with a `Path=` cookie attribute in any
  ASCII spelling except the lowercase diagnostic key `path=` (`Path=`,
  `PATH=`, `pAtH=`). Runs in O(1) time."""
  return (
      end - pos >= 5
      and text[pos + 4] == "="
      and _is_request_cookie_attr_name(text[pos : pos + 4])
  )


def _has_unsafe_request_cookie_attr_field(
    text: str, start: int, end: int
) -> bool:
  """True when a field of `text[start:end]` is a request cookie attribute
  with a value that request `Cookie` headers do not keep readable.

  Fields are split on whitespace, line breaks, `;` and `,`. A field counts
  as a cookie attribute only when `_is_request_cookie_attr_name` accepts its
  name (so lowercase diagnostic keys such as `path=/api/v1/query` are not
  affected while `PATH=/billing` is); its value must then pass
  `_is_valid_set_cookie_attr(..., set_cookie=False)` (`Path` only allows `/`)
  or be an exact redaction marker. An `Expires` value is matched as one
  date, which holds a comma and spaces (`Wed, 21 Oct 2015 07:28:00 GMT`).
  This keeps diagnostic tails after a wrapped request cookie
  (`status=200 Path=/billing/123456`) from preserving a path that the
  cookie attribute rules would redact. Ranges over 2048 chars fail closed.
  """
  if end - start > 2048:
    return True
  i = start
  while i < end:
    ch = text[i]
    if ch in ";," or ch in _VERT_WS_CHARS or _is_horiz_ws(ch):
      i += 1
      continue
    f_s = i
    while i < end:
      ch = text[i]
      if ch in ";," or ch in _VERT_WS_CHARS or _is_horiz_ws(ch):
        break
      i += 1
    eq = text.find("=", f_s, i)
    if eq <= f_s or not _is_request_cookie_attr_name(text[f_s:eq]):
      continue
    if text[f_s:eq] == "Expires":
      m_date = _SET_COOKIE_ATTR_SHAPES["expires"].match(text, eq + 1, end)
      if m_date is not None and (
          m_date.end() == end
          or text[m_date.end()] in ";,"
          or text[m_date.end()] in _VERT_WS_CHARS
          or _is_horiz_ws(text[m_date.end()])
      ):
        i = m_date.end()
        continue
    val = text[eq + 1 : i]
    if _EXACT_REDACTED_VALUE_RE.fullmatch(val) is None and not (
        _is_valid_set_cookie_attr(text[f_s:eq].lower(), val, set_cookie=False)
    ):
      return True
  return False


def _is_safe_wrapped_diag_stop_line(
    text: str,
    content_start: int,
    next_nul: int,
    closer: str = "",
    *,
    allow_quoted_msg: bool = True,
    allow_extended_keys: bool = True,
    earlier_starts: Sequence[int] = (),
    earlier_ends: Sequence[int] = (),
    secret_tokens: Sequence[str] = (),
    secrets_truncated: bool = False,
    cookie_semicolon_strict: bool = False,
    request_cookie: bool = False,
    fold_ok: bool = False,
) -> bool:
  """Validates an entire wrapped diagnostic-stop line and rejects obs-fold continuations.

  With `request_cookie=True` (a wrapped request `Cookie` header), any field
  that is a canonical cookie attribute must also pass the request attribute
  bounds, so `status=200 Path=/billing/123456` is not a safe stop line.
  With `fold_ok`, a line led by horizontal whitespace may follow, as the
  caller reads that line itself.
  """
  diag_ln_end = _hard_line_stop_bounded(text, content_start, next_nul)
  if (
      diag_ln_end <= content_start
      or (diag_ln_end < len(text) and text[diag_ln_end] == "\x00")
      or (
          diag_ln_end < next_nul
          and text[diag_ln_end] not in "\r\n\u2028\u2029"
      )
  ):
    return False
  # If embedded inside a quoted outer string (e.g., JSON `{"err": "...\nerr=\"\""}`),
  # stop the diagnostic line before the unescaped closing quote.
  effective_end = diag_ln_end
  if closer and len(closer) == 1:
    bs = 0
    k = content_start
    while k < diag_ln_end:
      ch = text[k]
      if ch == "\\":
        bs += 1
        k += 1
        continue
      if ch == closer and (bs % 2 == 0):
        # Stop before outer closer unless this closer opens a raw quoted message.
        if not (
            allow_quoted_msg
            and k > content_start
            and text[k - 1] == "="
        ):
          effective_end = k
          break
      bs = 0
      k += 1
  if not _is_safe_diag_kv_line(
      text,
      content_start,
      effective_end,
      closer,
      allow_id_keys=True,
      allow_redacted_val=True,
      allow_trailing_punct=True,
      allow_quoted_msg=allow_quoted_msg,
      allow_extended_keys=allow_extended_keys,
      earlier_starts=earlier_starts,
      earlier_ends=earlier_ends,
      secret_tokens=secret_tokens,
      secrets_truncated=secrets_truncated,
      cookie_semicolon_strict=cookie_semicolon_strict,
  ):
    return False
  if request_cookie and _has_unsafe_request_cookie_attr_field(
      text, content_start, effective_end
  ):
    return False
  # Fail closed if the immediately following line is an obs-fold
  # continuation, unless it holds only cookie flags (`  ; Secure`), which no
  # secret can be part of, and the stop line is not on a line led by `;` or
  # `,` (a second pass reads such a line on as part of the value before it).
  if (
      not fold_ok
      and _has_following_obs_fold(text, diag_ln_end)
      and (
          not _fold_line_holds_only_cookie_flags(text, diag_ln_end)
          or _line_is_delim_led(text, content_start)
      )
  ):
    return False
  return True


_SPACED_DIAG_KEY_RE = re.compile(
    rf"([A-Za-z_][A-Za-z0-9_.-]{{0,63}}){_HORIZ_WS_RE_CLASS}{{1,64}}="
)
_SPACED_EQ_RE = re.compile(rf"{_HORIZ_WS_RE_CLASS}*={_HORIZ_WS_RE_CLASS}*")


def _is_safe_spaced_diag_stop_line(
    text: str,
    pos: int,
    limit: int,
    closer: str = "",
    *,
    secret_tokens: Sequence[str] = (),
    secrets_truncated: bool = False,
) -> bool:
  """True when the line at `pos` starts with a key, whitespace and `=`
  (`status = 403`, `path =/api/v1/query`), and
  `_is_safe_wrapped_diag_stop_line` accepts it once the whitespace around
  each `=` is removed (`status=403`). The request cookie attribute bounds
  apply on `Cookie` and `Set-Cookie` alike (`Path=/billing/1` fails).
  Lines over 512 characters do not match. Runs in O(1) time (bounded line
  scan)."""
  if _SPACED_DIAG_KEY_RE.match(text, pos, limit) is None:
    return False
  ln_end = _hard_line_stop_bounded(text, pos, limit)
  if (ln_end < limit and text[ln_end] not in "\r\n\u2028\u2029") or (
      ln_end < len(text) and text[ln_end] == "\x00"
  ):
    return False
  norm = _SPACED_EQ_RE.sub("=", text[pos:ln_end])
  return (
      _match_diag_kv_prefix(norm, 0, len(norm), closer) in _DIAG_STOP_KEYS
      and _is_safe_wrapped_diag_stop_line(
          norm,
          0,
          len(norm),
          closer,
          secret_tokens=secret_tokens,
          secrets_truncated=secrets_truncated,
          cookie_semicolon_strict=True,
          request_cookie=True,
      )
      and not _has_following_obs_fold(text, ln_end)
  )


def _is_spaced_diag_stop_key_at(
    text: str, pos: int, end: int, *, cookie_attrs: bool = False
) -> bool:
  """True when the run at `pos`, up to `end`, starts with a diagnostic stop
  key (not a cookie attribute name such as `path`, unless `cookie_attrs`)
  that whitespace parts from its `=` on either side (`session_id = abc`,
  `status= 403`). Runs in O(1) time (bounded scans)."""
  m = _DIAG_KV_NAME_RE.match(text, pos, min(end, pos + 64))
  if m is None:
    return False
  key = m.group(0).lower()
  if key not in _DIAG_STOP_KEYS or (
      key in _SET_COOKIE_ATTR_SHAPES and not cookie_attrs
  ):
    return False
  eq = m.end()
  ws_stop = min(end, eq + 64)
  while eq < ws_stop and _is_horiz_ws(text[eq]):
    eq += 1
  if eq >= end or text[eq] != "=":
    return False
  return eq > m.end() or (eq + 1 < end and _is_horiz_ws(text[eq + 1]))


def _is_safe_spaced_diag_stop_tail(
    text: str,
    pos: int,
    limit: int,
    closer: str = "",
    *,
    secret_tokens: Sequence[str] = (),
    secrets_truncated: bool = False,
) -> bool:
  """True when the line at `pos`, up to `limit`, which starts with a
  diagnostic stop key that whitespace parts from its `=` (see
  `_is_spaced_diag_stop_key_at`), stays readable after cookie flags
  (`; Secure status = 403`) once the whitespace around each `=` is removed:
  it is then a safe stop line (see `_is_safe_spaced_diag_stop_line`, here
  also with whitespace only after the `=`: `status= 403`), or a strictly
  safe diagnostic tail with log text or a safe header after the field
  (`status = 403 [INFO] done`, `status = 403 Host: example.com`; see
  `_is_valid_post_diag_kv_tail`), as the cookie cut clamp of a second
  `redact_diagnostic` pass keeps it (see
  `_clamp_already_redacted_header_before_safe_kv`). A `;` and a pair after
  the field (`status = 403; prefs=...`), a closing bracket, a status in
  non-ASCII digits and a request cookie attribute out of bounds (`Path =
  /v1/x`) fail. Lines over 512 characters fail. Runs in O(1) time (bounded
  line scan)."""
  ln_end = _hard_line_stop_bounded(text, pos, limit)
  if (
      ln_end - pos > 512
      or (ln_end < limit and text[ln_end] not in "\r\n\u2028\u2029")
      or (ln_end < len(text) and text[ln_end] == "\x00")
      or _has_following_obs_fold(text, ln_end)
  ):
    return False
  norm = _SPACED_EQ_RE.sub("=", text[pos:ln_end])
  n = len(norm)
  if _match_diag_kv_prefix(norm, 0, n, closer) not in _DIAG_STOP_KEYS:
    return False
  return (
      _is_safe_wrapped_diag_stop_line(
          norm,
          0,
          n,
          closer,
          secret_tokens=secret_tokens,
          secrets_truncated=secrets_truncated,
          cookie_semicolon_strict=True,
          request_cookie=True,
      )
      or _is_valid_post_diag_kv_tail(
          norm,
          0,
          n,
          closer=closer,
          secret_tokens=secret_tokens,
          secrets_truncated=secrets_truncated,
          cookie_semicolon_strict=True,
      )
  ) and not _has_unsafe_request_cookie_attr_field(norm, 0, n)


def _is_unsafe_spaced_diag_field(
    text: str,
    pos: int,
    end: int,
    limit: int,
    closer: str = "",
    *,
    secret_tokens: Sequence[str] = (),
    secrets_truncated: bool = False,
) -> bool:
  """True when the run at `pos`, up to `end`, starts with a spaced
  diagnostic stop key (`session_id = abc`, `status= 403`; see
  `_is_spaced_diag_stop_key_at`), and the line is not a safe stop line once
  that whitespace is gone (`status = 403`; see
  `_is_safe_spaced_diag_stop_line`, which reads no further than `limit`).
  Runs in O(1) time (bounded scans)."""
  if not _is_spaced_diag_stop_key_at(text, pos, end):
    return False
  return not _is_safe_spaced_diag_stop_line(
      text,
      pos,
      limit,
      closer,
      secret_tokens=secret_tokens,
      secrets_truncated=secrets_truncated,
  )


def _is_bare_auth_safe_diag_stop_line(
    text: str,
    line_start: int,
    limit: int,
    scheme_word: str,
    *,
    header_re: re.Pattern[str],
    closer: str = "",
    base_indent: int = 0,
) -> bool:
  """True iff a bare single-word Authorization value may stop before `line_start`.

  Shared fail-closed validator used by both U+2028/U+2029 and newline
  `auth_scheme_only` checks:
  - Excludes known HTTP auth schemes (Bearer, Basic, Digest, OAuth, Vapid,
    AWS4*, Signature, Hawk, Token, ApiKey, NTLM, Negotiate, HOBA, Mutual,
    SCRAM*).
  - Requires the entire unindented line at `line_start` (with no NUL bytes or
    `,;"'`) to match strictly allow-listed safe diagnostic `key=value` fields.
  - Fails closed if the immediately following line starts with horizontal
    whitespace (obs-fold continuation) or is not EOF, a blank line, a sibling
    HTTP header, a log prefix, or another allow-listed safe diagnostic line.
  """
  if not scheme_word or _is_known_http_auth_scheme(scheme_word):
    return False
  if line_start >= limit or _is_horiz_ws(text[line_start]):
    return False
  ln_end = _hard_line_stop_bounded(text, line_start, limit)
  if ln_end < len(text) and text[ln_end] == "\x00":
    return False
  if ln_end < limit and text[ln_end] not in "\r\n\u2028\u2029":
    return False
  if not _is_safe_diag_kv_line(text, line_start, ln_end, closer):
    return False
  if ln_end >= len(text):
    return True
  if (
      text[ln_end] == "\r"
      and ln_end + 1 < len(text)
      and text[ln_end + 1] == "\n"
  ):
    next_line_start = ln_end + 2
  elif text[ln_end] in "\r\n\u2028\u2029":
    next_line_start = ln_end + 1
  else:
    return False
  if next_line_start >= len(text):
    return True
  if text[next_line_start] == "\x00":
    return False
  if text[next_line_start] in "\r\n\u2028\u2029":
    return True
  if _is_horiz_ws(text[next_line_start]):
    return False
  next_ln_end = _hard_line_stop_bounded(text, next_line_start, limit)
  if next_ln_end < len(text) and text[next_ln_end] == "\x00":
    return False
  if _is_sibling_http_header_line(
      text, next_line_start, next_ln_end, 0, base_indent, header_re
  ):
    return True
  if _LOG_PREFIX_LINE_RE.match(text, next_line_start, next_ln_end) is not None:
    return True
  if next_ln_end < limit and text[next_ln_end] not in "\r\n\u2028\u2029":
    return False
  return _is_safe_diag_kv_line(text, next_line_start, next_ln_end, closer)


def _is_already_redacted_cookie_segment(
    body: str, *, set_cookie: bool, is_attribute: bool
) -> tuple[bool, bool]:
  """Returns `(is_valid, saw_redacted)` for one Cookie/Set-Cookie segment."""
  if not body:
    return False, False
  if _EXACT_REDACTED_VALUE_RE.fullmatch(body) is not None:
    return True, True
  if is_attribute and _is_safe_ws_parted_cookie_attr_run(
      body, 0, len(body), set_cookie=set_cookie
  ):
    return True, False
  eq_idx = body.find("=")
  if eq_idx == -1:
    if is_attribute and body.lower() in _SET_COOKIE_FLAG_ATTRS:
      return True, False
    return False, False
  name_clean = body[:eq_idx].strip(" \t\r\n")
  val_clean = body[eq_idx + 1 :].strip(" \t\r\n")
  if (
      not name_clean
      or not _COOKIE_NAME_RE.fullmatch(name_clean)
      or not val_clean
  ):
    return False, False
  val_unq = (
      val_clean[1:-1]
      if len(val_clean) >= 2
      and val_clean[0] == val_clean[-1]
      and val_clean[0] in "\"'"
      else val_clean
  )
  if _EXACT_REDACTED_VALUE_RE.fullmatch(val_unq) is not None:
    return True, True
  if is_attribute and _is_cookie_attr_name_allowed(name_clean, set_cookie):
    if _is_valid_set_cookie_attr(
        name_clean.lower(), val_clean, set_cookie=set_cookie
    ):
      return True, False
  return False, False


def _is_safe_cookie_comma_diag_tail(
    text: str,
    pos: int,
    end: int,
    closer: str = "",
    *,
    allow_semicolon: bool = False,
    secret_tokens: Sequence[str] = (),
    secrets_truncated: bool = False,
) -> bool:
  """True iff `text[pos:end]` is a strict HTTP code/method tail on a Cookie/Set-Cookie line."""
  if end <= pos or end - pos > 256 or "," in text[pos:end]:
    return False
  if not allow_semicolon and ";" in text[pos:end]:
    return False
  short_secrets: list[str] = []
  if secret_tokens:
    slice_cf = text[pos:end].casefold()
    for sec in secret_tokens:
      sec_cf = sec.casefold()
      if len(sec_cf) >= 4:
        if sec_cf in slice_cf:
          return False
      else:
        short_secrets.append(sec_cf)
  scan = pos
  tokens = 0
  while scan < end:
    while scan < end and _is_horiz_ws(text[scan]):
      scan += 1
    if scan >= end:
      break
    tokens += 1
    if tokens > 8:
      return False
    key = _match_diag_kv_prefix(text, scan, end, closer)
    if key is None or (key not in _CLAMP_SAFE_HTTP_CODE_KEYS and key != "method"):
      return False
    eq_pos = scan + len(key)
    if eq_pos >= end or text[eq_pos] != "=":
      return False
    val_s = eq_pos + 1
    val_e = val_s
    while val_e < end and not _is_horiz_ws(text[val_e]):
      val_e += 1
    raw_val_e = val_e
    if allow_semicolon and raw_val_e > val_s and text[raw_val_e - 1] == ";":
      raw_val_e -= 1
    val = text[val_s:raw_val_e]
    if secrets_truncated and key == "method":
      return False
    if short_secrets and key not in _CLAMP_SAFE_HTTP_CODE_KEYS:
      val_cf = val.casefold()
      for sec_cf in short_secrets:
        if _has_bounded_short_echo(val_cf, sec_cf):
          return False
    if not _is_valid_safe_diag_kv(
        key,
        val,
        allow_id_keys=False,
        allow_redacted_val=True,
        allow_extended_keys=(key == "method"),
    ):
      return False
    scan = val_e
  return tokens > 0


def _clamp_already_redacted_cookie_before_safe_kv(
    text: str,
    start: int,
    end: int,
    *,
    set_cookie: bool,
    closer: str = "",
    allow_post_diag_tail: bool = False,
) -> int:
  """Clamps an already-redacted Cookie/Set-Cookie header before a safe _DIAG_STOP_KEYS tail.

  Preserves Pass-2 idempotence on ``redact_diagnostic`` outputs such as
  ``Cookie: sid=[REDACTED] status=401 err="bad"`` and
  ``Set-Cookie: sid=[REDACTED]; Path=/ status=401 method=GET`` while keeping
  unredacted cookies, trailing cookie assignments, and non-``_DIAG_STOP_KEYS``
  fields (such as ``requests=7``) failing closed.
  """
  if "\x00" in text[start:end]:
    return end
  entries = (
      _split_set_cookie_ranges(text, start, end)
      if set_cookie and text.find(",", start, end) != -1
      else [(start, end)]
  )
  saw_redacted = False
  for entry_start, entry_end in entries:
    seg_idx = 0
    seg_start = entry_start
    while True:
      semi = text.find(";", seg_start, entry_end)
      seg_end = entry_end if semi == -1 else semi
      body_start = seg_start
      while body_start < seg_end and _is_horiz_ws(text[body_start]):
        body_start += 1
      body_end = seg_end
      while body_end > body_start and _is_horiz_ws(text[body_end - 1]):
        body_end -= 1
      if body_start < body_end:
        is_attr = seg_idx > 0
        seg_ok, seg_red = _is_already_redacted_cookie_segment(
            text[body_start:body_end],
            set_cookie=set_cookie,
            is_attribute=is_attr,
        )
        if seg_ok:
          if seg_red:
            saw_redacted = True
        else:
          if end - body_start > 640:
            return end
          scan = body_start
          while scan < body_end:
            while scan < body_end and not _is_horiz_ws(text[scan]):
              scan += 1
            if scan >= body_end:
              break
            prefix_end = scan
            while scan < body_end and _is_horiz_ws(text[scan]):
              scan += 1
            if scan >= body_end:
              break
            kv_scan = scan
            is_comma_tail = not set_cookie and text[kv_scan] == ","
            if is_comma_tail:
              while kv_scan < end and (
                  text[kv_scan] == "," or _is_horiz_ws(text[kv_scan])
              ):
                kv_scan += 1
            kv_key = _match_diag_kv_prefix(text, kv_scan, end, closer)
            if (
                kv_key is None
                and allow_post_diag_tail
                and not is_comma_tail
                and _SPACED_DIAG_KEY_RE.match(text, kv_scan, end) is not None
            ):
              # A diagnostic tail with whitespace around `=` (`status = 403`)
              # that a first `redact_diagnostic` pass kept after a wrapped
              # cookie value, and joined to it, is kept again when the tail
              # passes the checks of its form without that whitespace.
              sp_ok, sp_red = _is_already_redacted_cookie_segment(
                  text[body_start:prefix_end],
                  set_cookie=set_cookie,
                  is_attribute=is_attr,
              )
              if sp_ok and (saw_redacted or sp_red) and semi == -1:
                sp_tail = _SPACED_EQ_RE.sub("=", text[kv_scan:end])
                if (
                    ";" not in sp_tail
                    and not _has_unsafe_request_cookie_attr_field(
                        sp_tail, 0, len(sp_tail)
                    )
                    and (
                        _is_safe_diag_kv_line(
                            sp_tail,
                            0,
                            len(sp_tail),
                            closer,
                            allow_id_keys=True,
                            allow_redacted_val=True,
                            allow_trailing_punct=True,
                            allow_quoted_msg=True,
                            allow_extended_keys=True,
                            cookie_semicolon_strict=True,
                        )
                        or _is_valid_post_diag_kv_tail(
                            sp_tail,
                            0,
                            len(sp_tail),
                            closer=closer,
                            cookie_semicolon_strict=True,
                        )
                    )
                ):
                  return prefix_end
              continue
            if kv_key not in _DIAG_STOP_KEYS:
              if (
                  not is_comma_tail
                  and _SENSITIVE_HEADER_RE.match(text, kv_scan, end) is not None
              ):
                pre_ok_sh, pre_red_sh = _is_already_redacted_cookie_segment(
                    text[body_start:prefix_end],
                    set_cookie=set_cookie,
                    is_attribute=is_attr,
                )
                if (
                    pre_ok_sh
                    and (saw_redacted or pre_red_sh)
                    and _is_valid_redacted_sibling_header_tail(
                        text,
                        kv_scan,
                        end,
                        closer=closer,
                        allow_post_diag_metrics=allow_post_diag_tail,
                    )
                ):
                  return prefix_end
              continue
            pre_ok, pre_red = _is_already_redacted_cookie_segment(
                text[body_start:prefix_end],
                set_cookie=set_cookie,
                is_attribute=is_attr,
            )
            if not (pre_ok and (saw_redacted or pre_red)):
              continue
            has_tail_semi = semi != -1 or ";" in text[kv_scan:end]
            if is_comma_tail:
              if not has_tail_semi and _is_safe_cookie_comma_diag_tail(
                  text, kv_scan, end, closer
              ):
                return prefix_end
              continue
            if has_tail_semi:
              if _is_safe_cookie_comma_diag_tail(
                  text, kv_scan, end, closer, allow_semicolon=True
              ):
                return prefix_end
              if not is_comma_tail and (
                  _is_valid_redacted_sibling_header_tail(
                      text,
                      kv_scan,
                      end,
                      closer=closer,
                      cookie_semicolon_strict=True,
                      allow_post_diag_metrics=allow_post_diag_tail,
                  )
                  or (
                      allow_post_diag_tail
                      and _is_valid_post_diag_kv_tail(
                          text,
                          kv_scan,
                          end,
                          closer=closer,
                          cookie_semicolon_strict=True,
                      )
                  )
              ):
                return prefix_end
              continue
            if _is_safe_diag_kv_line(
                text,
                kv_scan,
                end,
                closer,
                allow_id_keys=True,
                allow_redacted_val=True,
                allow_trailing_punct=True,
                allow_quoted_msg=True,
                allow_extended_keys=True,
                cookie_semicolon_strict=True,
            ):
              return prefix_end
            if not is_comma_tail and (
                _is_valid_redacted_sibling_header_tail(
                    text,
                    kv_scan,
                    end,
                    closer=closer,
                    cookie_semicolon_strict=True,
                    allow_post_diag_metrics=allow_post_diag_tail,
                )
                or (
                    allow_post_diag_tail
                    and _is_valid_post_diag_kv_tail(
                        text,
                        kv_scan,
                        end,
                        closer=closer,
                        cookie_semicolon_strict=True,
                    )
                )
            ):
              return prefix_end
          return end
      if semi == -1:
        break
      seg_start = semi + 1
      seg_idx += 1
  return end


def _match_already_redacted_cookie_header_end(
    text: str, pos: int, end: int, is_set_cookie: bool
) -> int:
  """Returns end offset of an already-redacted Cookie/Set-Cookie header value, or -1.

  Requires the leading pair to be exact-case ``name=[REDACTED]``. Subsequent
  ``;``-separated segments must be already-redacted ``name=[REDACTED]`` pairs
  (or, for ``Set-Cookie`` only, validated RFC 6265 attributes matching
  ``_SET_COOKIE_FLAG_ATTRS`` / ``_SET_COOKIE_ATTR_SHAPES``). Fails closed
  (returns -1) on any unredacted pair or unknown bare token.
  """
  v_p = pos
  while v_p < end and (_is_horiz_ws(text[v_p]) or text[v_p] == ";"):
    v_p += 1
  if v_p >= end:
    return -1
  rm_bare_first = _EXACT_REDACTED_VALUE_RE.match(text, v_p, end)
  if rm_bare_first is not None and (
      rm_bare_first.end() == end
      or text[rm_bare_first.end()] == ";"
      or _is_horiz_ws(text[rm_bare_first.end()])
  ):
    v_p = rm_bare_first.end()
  else:
    m_first = _COOKIE_NAME_RE.match(text, v_p, end)
    if m_first is None or m_first.end() >= end or text[m_first.end()] != "=":
      return -1
    rm_first = _EXACT_REDACTED_VALUE_RE.match(text, m_first.end() + 1, end)
    if rm_first is None:
      return -1
    v_p = rm_first.end()
  segs = 1
  while v_p < end:
    ws_semi = v_p
    while ws_semi < end and _is_horiz_ws(text[ws_semi]):
      ws_semi += 1
    if ws_semi >= end or text[ws_semi] != ";":
      break
    v_p = ws_semi + 1
    while v_p < end and (_is_horiz_ws(text[v_p]) or text[v_p] == ";"):
      v_p += 1
    if v_p >= end:
      break
    segs += 1
    if segs > 32:
      return -1
    rm_bare = _EXACT_REDACTED_VALUE_RE.match(text, v_p, end)
    if rm_bare is not None and (
        rm_bare.end() == end
        or text[rm_bare.end()] == ";"
        or _is_horiz_ws(text[rm_bare.end()])
    ):
      v_p = rm_bare.end()
      continue
    m_seg = _COOKIE_NAME_RE.match(text, v_p, end)
    if m_seg is None:
      return -1
    seg_end = m_seg.end()
    if seg_end < end and text[seg_end] == "=":
      av_start = seg_end + 1
      seg_name = text[v_p:seg_end]
      seg_low = seg_name.lower()
      if (
          _is_cookie_attr_name_allowed(seg_name, is_set_cookie)
          and seg_low in _SET_COOKIE_ATTR_SHAPES
      ):
        m_shape = _SET_COOKIE_ATTR_SHAPES[seg_low].match(text, av_start, end)
        if m_shape is not None and not _is_valid_set_cookie_attr(
            seg_low, text[av_start : m_shape.end()], set_cookie=is_set_cookie
        ):
          m_shape = None
        if m_shape is None:
          m_shape = _EXACT_REDACTED_VALUE_RE.match(text, av_start, end)
        if m_shape is None:
          return -1
        v_p = m_shape.end()
      else:
        rm_seg = _EXACT_REDACTED_VALUE_RE.match(text, av_start, end)
        if rm_seg is None:
          return -1
        v_p = rm_seg.end()
    elif text[v_p:seg_end].lower() in _SET_COOKIE_FLAG_ATTRS:
      v_p = seg_end
    else:
      return -1
    if v_p < end and text[v_p] != ";" and not _is_horiz_ws(text[v_p]):
      return -1
  if v_p < end and not _is_horiz_ws(text[v_p]):
    return -1
  return v_p


_SAFE_POST_DIAG_DURATION_KEYS = _SAFE_DIAG_DURATION_KEYS | frozenset({
    "elapsed",
})
_SAFE_POST_DIAG_NUMERIC_KEYS = _BARE_AUTH_SAFE_NUMERIC_KEYS | frozenset({
    "size",
    "port",
})


def _consume_safe_diag_kv_token(
    text: str,
    s_pos: int,
    end: int,
    *,
    closer: str = "",
    secret_tokens: Sequence[str] = (),
    secrets_truncated: bool = False,
    cookie_semicolon_strict: bool = False,
    allow_post_diag_metrics: bool = False,
) -> int:
  """Consumes one allow-listed safe diagnostic `key=val` token at `s_pos` and
  returns its end offset, or -1 if `s_pos` does not start a valid safe kv."""
  s_kv = _match_diag_kv_prefix(text, s_pos, end, closer)
  is_post_metric = (
      allow_post_diag_metrics
      and s_kv is not None
      and (
          s_kv in _SAFE_POST_DIAG_DURATION_KEYS
          or s_kv in _SAFE_POST_DIAG_NUMERIC_KEYS
      )
  )
  if s_kv not in _DIAG_STOP_KEYS and not is_post_metric:
    return -1
  eq_pos = s_pos + len(s_kv)
  if eq_pos >= end or text[eq_pos] != "=":
    return -1
  val_p = eq_pos + 1
  if val_p < end and text[val_p] in "\"'":
    qch = text[val_p]
    q_k = val_p + 1
    q_bs = 0
    val_end = -1
    while q_k < end:
      qc = text[q_k]
      if qc == "\\":
        q_bs += 1
        q_k += 1
        continue
      if qc == qch and (q_bs % 2 == 0):
        val_end = q_k + 1
        break
      q_bs = 0
      q_k += 1
    if val_end == -1:
      return -1
    while val_end < end and text[val_end] in ",;":
      val_end += 1
    if val_end < end and not _is_horiz_ws(text[val_end]):
      return -1
  else:
    val_end = val_p
    while val_end < end and not _is_horiz_ws(text[val_end]):
      val_end += 1
  if cookie_semicolon_strict and val_end > s_pos and text[val_end - 1] in ";,":
    return -1
  if s_kv not in _DIAG_STOP_KEYS:
    # Audited post-diagnostic numeric/duration metrics (e.g. `elapsed=12ms`,
    # `rows=42`, `bytes=1024`) after an initial validated `_DIAG_STOP_KEYS` kv.
    raw_val = text[val_p:val_end]
    if not cookie_semicolon_strict:
      raw_val = raw_val.rstrip(",;")
    if not raw_val or len(raw_val) > 16 or not raw_val.isascii():
      return -1
    if secrets_truncated:
      return -1
    if secret_tokens:
      val_cf = raw_val.casefold()
      for sec in secret_tokens:
        if len(sec) >= 3 and sec.casefold() in val_cf:
          return -1
    if s_kv in _SAFE_POST_DIAG_DURATION_KEYS:
      if _SAFE_DIAG_DURATION_VAL_RE.fullmatch(raw_val) is None:
        return -1
    elif not (_is_ascii_digits(raw_val) and len(raw_val) <= 12):
      return -1
    return val_end
  if not _is_safe_diag_kv_line(
      text,
      s_pos,
      val_end,
      closer,
      allow_id_keys=True,
      allow_redacted_val=True,
      allow_trailing_punct=not cookie_semicolon_strict,
      allow_quoted_msg=True,
      allow_extended_keys=True,
      secret_tokens=secret_tokens,
      secrets_truncated=secrets_truncated,
      cookie_semicolon_strict=cookie_semicolon_strict,
  ):
    return -1
  return val_end


def _consume_redacted_sibling_header(text: str, s_pos: int, end: int) -> int:
  """Consumes one already-redacted sensitive HTTP header at `s_pos` and returns
  its end offset, or -1 if `s_pos` is not an already-redacted sensitive header."""
  sm_hdr = _SENSITIVE_HEADER_RE.match(text, s_pos, end)
  if sm_hdr is None:
    return -1
  sh_name = sm_hdr.group(1).lower()
  v_p = sm_hdr.end()
  while v_p < end and _is_horiz_ws(text[v_p]):
    v_p += 1
  if v_p >= end:
    return -1
  if sh_name in ("cookie", "set-cookie"):
    return _match_already_redacted_cookie_header_end(
        text, v_p, end, sh_name == "set-cookie"
    )
  if sh_name in ("authorization", "proxy-authorization"):
    m_scheme = _BEARER_BASIC_SCHEME_RE.match(text, v_p, end)
    if (
        m_scheme is not None
        and m_scheme.end() < end
        and _is_horiz_ws(text[m_scheme.end()])
    ):
      v_p = m_scheme.end()
      while v_p < end and _is_horiz_ws(text[v_p]):
        v_p += 1
      if v_p >= end:
        return -1
  sh_end = -1
  if text[v_p] in "\"'":
    sq = text[v_p]
    rm_sh = _EXACT_REDACTED_VALUE_RE.match(text, v_p + 1, end)
    if rm_sh is not None and rm_sh.end() < end and text[rm_sh.end()] == sq:
      sh_end = rm_sh.end() + 1
  else:
    rm_sh = _EXACT_REDACTED_VALUE_RE.match(text, v_p, end)
    if rm_sh is not None:
      sh_end = rm_sh.end()
  if (
      sh_end != -1
      and sh_end < end
      and text[sh_end] in ".,;"
      and (sh_end + 1 == end or _is_horiz_ws(text[sh_end + 1]))
  ):
    sh_end += 1
  if sh_end == -1 or (sh_end < end and not _is_horiz_ws(text[sh_end])):
    return -1
  return sh_end


def _is_cookie_header_name_at(text: str, pos: int, end: int) -> bool:
  """True when a `Cookie` or `Set-Cookie` header name and its colon start
  at `pos` in `text[:end]` (`Cookie:b=`, `Set-Cookie : b=`)."""
  m_hdr = _SENSITIVE_HEADER_RE.match(text, pos, end)
  return m_hdr is not None and m_hdr.group(1).lower() in (
      "cookie",
      "set-cookie",
  )


def _is_valid_redacted_sibling_header_tail(
    text: str,
    start: int,
    end: int,
    *,
    closer: str = "",
    cookie_semicolon_strict: bool = False,
    allow_post_diag_metrics: bool = False,
    allow_spaced_kv: bool = False,
) -> bool:
  """True when `text[start:end]` is a bounded chain of already-redacted sibling
  sensitive HTTP headers optionally interleaved/followed by allow-listed safe
  diagnostic key=val fields.

  With `allow_spaced_kv`, a field with whitespace around its `=`
  (`status = 403`) counts too when the chain passes once that whitespace
  is removed, as a first `redact_diagnostic` pass keeps such a line after
  the line of a sibling header and joins it."""
  if end - start > 512:
    return False
  if (
      allow_spaced_kv
      and _SPACED_DIAG_KEY_RE.search(text, start, end) is not None
  ):
    sp_tail = _SPACED_EQ_RE.sub("=", text[start:end])
    if _is_valid_redacted_sibling_header_tail(
        sp_tail,
        0,
        len(sp_tail),
        closer=closer,
        cookie_semicolon_strict=cookie_semicolon_strict,
        allow_post_diag_metrics=allow_post_diag_metrics,
    ):
      return True
  s_pos = start
  s_tokens = 0
  saw_sibling_hdr = False
  saw_safe_kv_since_hdr = False
  while s_pos < end:
    while s_pos < end and _is_horiz_ws(text[s_pos]):
      s_pos += 1
    if s_pos >= end:
      break
    s_tokens += 1
    if s_tokens > 16:
      return False
    kv_end = _consume_safe_diag_kv_token(
        text,
        s_pos,
        end,
        closer=closer,
        cookie_semicolon_strict=cookie_semicolon_strict,
        allow_post_diag_metrics=(
            allow_post_diag_metrics and saw_safe_kv_since_hdr
        ),
    )
    if kv_end != -1:
      saw_safe_kv_since_hdr = True
      s_pos = kv_end
      continue
    sh_end = _consume_redacted_sibling_header(text, s_pos, end)
    if sh_end != -1:
      saw_sibling_hdr = True
      saw_safe_kv_since_hdr = False
      s_pos = sh_end
      continue
    return False
  return saw_sibling_hdr


_SAFE_POST_DIAG_HTTP_HEADERS = frozenset({
    "host",
    "content-type",
    "accept",
    "content-length",
    "connection",
    "transfer-encoding",
})
_SAFE_POST_DIAG_MIME_TYPES = frozenset({
    "application",
    "text",
    "image",
    "audio",
    "video",
    "font",
    "multipart",
})
_SAFE_POST_DIAG_MIME_SUBTYPES = frozenset({
    "json",
    "xml",
    "plain",
    "html",
    "csv",
    "octet-stream",
    "x-www-form-urlencoded",
    "form-data",
    "pdf",
    "javascript",
    "protobuf",
    "grpc",
    "ndjson",
    "x-ndjson",
    "event-stream",
    "yaml",
    "problem+json",
    "vnd.api+json",
    "xhtml+xml",
    "rss+xml",
    "atom+xml",
    "ld+json",
    "graphql",
    "css",
    "markdown",
    "png",
    "jpeg",
    "gif",
    "webp",
    "svg+xml",
    "gzip",
    "zip",
    "wasm",
})
_SAFE_POST_DIAG_CHARSET_RE = re.compile(
    r"^charset=(?:utf-8|ascii|iso-8859-1|latin1)$",
    re.IGNORECASE,
)


def _is_safe_post_diag_mime(val: str) -> bool:
  """Strictly validates an allow-listed lowercase MIME type with optional charset."""
  if ";" in val:
    parts = val.split(";")
    if len(parts) != 2:
      return False
    base, param = parts[0], parts[1]
    if _SAFE_POST_DIAG_CHARSET_RE.fullmatch(param) is None:
      return False
  else:
    base = val
  if "/" not in base:
    return False
  mtype, subtype = base.split("/", 1)
  return (
      mtype.lower() in _SAFE_POST_DIAG_MIME_TYPES
      and subtype in _SAFE_POST_DIAG_MIME_SUBTYPES
  )


_SAFE_POST_DIAG_LOG_TAG_RE = re.compile(
    r"(?:[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:?[0-9]{2})? )?"
    r"\[(?:INFO|WARN|WARNING|ERROR|DEBUG|TRACE|NOTICE|FATAL)\](?=$|[ \t])"
)
_POST_DIAG_DISALLOWED_VERBS = frozenset({
    "use",
    "using",
    "pass",
    "try",
    "fallback",
    "set",
    "equals",
    "give",
    "given",
    "supply",
    "provide",
    "is",
    "was",
    "are",
    "were",
    "be",
    "been",
    "being",
    "remains",
    "becomes",
    "seems",
    "appears",
    "looks",
    "replaced",
    "with",
    "value",
})
_AUDITED_POST_DIAG_PROSE_WORDS = (
    (
        _ROW_PROSE_LATER_WORDS
        | _ROW_PROSE_FOLLOW_WORDS
        | _ROW_SHORT_3CHAR_PROSE_WORDS
        | _ROW_PROSE_HYPHEN_WORDS
    )
    - _ROW_PREP_OBJ_NOUNS
    - _POST_DIAG_DISALLOWED_VERBS
    - _ROW_COPULAR_VERBS
) | frozenset({
    "normal",
    "prose",
    "line",
    "lines",
    "done",
    "ok",
    "upstream",
    "timeout",
    "exceeded",
    "request",
    "completed",
    "cleanly",
    "connection",
    "closed",
    "retrying",
    "aborted",
    "unreachable",
    "refused",
    "rejected",
})


_SAFE_POST_DIAG_HOST_LABELS = frozenset({
    "api",
    "www",
    "app",
    "web",
    "auth",
    "cdn",
    "dev",
    "prod",
    "staging",
    "internal",
    "gateway",
    "proxy",
    "service",
    "bigquery",
    "storage",
    "cloud",
    "aiplatform",
    "example",
    "localhost",
    "test",
    "demo",
    "docs",
    "status",
    "health",
    "metrics",
    "logs",
    "googleapis",
    "google",
    "github",
    "amazonaws",
    "azure",
    "cloudflare",
})
_SAFE_POST_DIAG_HOST_TLDS = frozenset({
    "com",
    "org",
    "net",
    "io",
    "dev",
    "app",
    "gov",
    "edu",
    "local",
    "internal",
})
_SAFE_POST_DIAG_CLOUD_REGION_RE = re.compile(
    r"^(?:us|eu|ap|asia|ca|sa|me|af|northamerica|southamerica|australia)-"
    r"(?:east|west|north|south|central|northeast|northwest|southeast|southwest)"
    r"(?:-?[1-9][0-9]?)"
    r"(?:-(?:aiplatform|bigquery|storage|run|cloudfunctions|pubsub|sql|compute|gke))?$",
    re.IGNORECASE,
)


def _is_safe_post_diag_host(hv_val: str) -> bool:
  """Tighter host validator for post-`status=200` `Host:` tails on diagnostics."""
  if not hv_val or len(hv_val) > 128 or not hv_val.isascii():
    return False
  if any(ch in "@/?#=_\\ \t\r\n\x00" for ch in hv_val):
    return False
  colon_idx = hv_val.find(":")
  if colon_idx != -1:
    if hv_val.find(":", colon_idx + 1) != -1:
      return False
    host_part = hv_val[:colon_idx]
    port_part = hv_val[colon_idx + 1 :]
    if not (
        port_part
        and len(port_part) <= 5
        and port_part.isdigit()
        and not port_part.startswith("0")
        and 1 <= int(port_part) <= 65535
    ):
      return False
  else:
    host_part = hv_val
  if not host_part:
    return False
  labels = host_part.split(".")
  if len(labels) == 4 and all(
      lbl.isdigit()
      and (lbl == "0" or not lbl.startswith("0"))
      and 0 <= int(lbl) <= 255
      for lbl in labels
  ):
    return True
  if len(labels) == 1:
    return host_part.lower() == "localhost" and (
        host_part == host_part.lower() or host_part == host_part.upper()
    )
  if not (2 <= len(labels) <= 6):
    return False
  if labels[-1].lower() not in _SAFE_POST_DIAG_HOST_TLDS:
    return False
  for lbl in labels[:-1]:
    if lbl != lbl.lower() and lbl != lbl.upper():
      return False
    lbl_low = lbl.lower()
    if (
        lbl_low not in _SAFE_POST_DIAG_HOST_LABELS
        and _SAFE_POST_DIAG_CLOUD_REGION_RE.fullmatch(lbl) is None
    ):
      return False
  return True


def _is_valid_post_diag_kv_tail(
    text: str,
    start: int,
    end: int,
    *,
    closer: str = "",
    secret_tokens: Sequence[str] = (),
    secrets_truncated: bool = False,
    cookie_semicolon_strict: bool = False,
) -> bool:
  """True when `text[start:end]` starts with at least one validated safe
  diagnostic `key=val` field (e.g. `status=200`) and every remaining token up
  to `end` is strictly validated as safe: safe `key=val`, already-redacted
  sibling sensitive HTTP headers, strictly validated `Host:`/`Content-Type:`/
  `Accept:`/`Content-Length:`/`Connection:`/`Transfer-Encoding:` headers, clean
  bracketed log tags (`[INFO]`), or audited plain diagnostic prose words with
  zero unknown-word or bare operational-noun loopholes."""
  if end - start > 512:
    return False
  s_pos = start
  items = 0
  saw_safe_kv = False
  saw_safe_kv_since_hdr = False
  saw_log_prefix = False
  prose_run = 0

  def _prose_run_valid() -> bool:
    if prose_run == 0:
      return True
    if prose_run == 1:
      return saw_log_prefix
    return True

  while s_pos < end:
    while s_pos < end and _is_horiz_ws(text[s_pos]):
      s_pos += 1
    if s_pos >= end:
      break
    items += 1
    if items > 24:
      return False
    kv_end = _consume_safe_diag_kv_token(
        text,
        s_pos,
        end,
        closer=closer,
        secret_tokens=secret_tokens,
        secrets_truncated=secrets_truncated,
        cookie_semicolon_strict=cookie_semicolon_strict,
        allow_post_diag_metrics=saw_safe_kv_since_hdr,
    )
    if kv_end != -1:
      if not _prose_run_valid():
        return False
      saw_safe_kv = True
      saw_safe_kv_since_hdr = True
      saw_log_prefix = False
      prose_run = 0
      s_pos = kv_end
      continue
    if not saw_safe_kv:
      return False
    # 1. Already-redacted sibling sensitive HTTP header.
    sh_end = _consume_redacted_sibling_header(text, s_pos, end)
    if sh_end != -1:
      if not _prose_run_valid():
        return False
      saw_safe_kv_since_hdr = False
      saw_log_prefix = False
      prose_run = 0
      s_pos = sh_end
      continue
    if not saw_safe_kv_since_hdr:
      return False
    # 2. Clean bracketed log level tag (e.g. `[INFO]`, `[WARN]`, `[ERROR]`,
    # optionally preceded by an ISO timestamp; rejects `[INFO:<payload>]`).
    m_lt = _SAFE_POST_DIAG_LOG_TAG_RE.match(text, s_pos, end)
    if m_lt is not None:
      if not _prose_run_valid():
        return False
      saw_log_prefix = True
      prose_run = 0
      s_pos = m_lt.end()
      continue
    # 3. Strictly allow-listed non-sensitive HTTP header with validated value.
    col_i = text.find(":", s_pos, min(end, s_pos + 32))
    if (
        col_i > s_pos
        and col_i + 1 < end
        and _is_horiz_ws(text[col_i + 1])
        and not any(_is_horiz_ws(ch) for ch in text[s_pos:col_i])
    ):
      hdr_low = text[s_pos:col_i].lower()
      if hdr_low not in _SAFE_POST_DIAG_HTTP_HEADERS:
        return False
      if not _prose_run_valid():
        return False
      hv_p = col_i + 1
      while hv_p < end and _is_horiz_ws(text[hv_p]):
        hv_p += 1
      hv_end = hv_p
      while hv_end < end and not _is_horiz_ws(text[hv_end]):
        hv_end += 1
      if hv_end <= hv_p:
        return False
      hv_val = text[hv_p:hv_end]
      if hdr_low == "host":
        if not _is_safe_post_diag_host(hv_val):
          return False
      elif hdr_low in ("content-type", "accept"):
        if hv_val.endswith(";"):
          p2 = hv_end
          while p2 < end and _is_horiz_ws(text[p2]):
            p2 += 1
          p2_e = p2
          while p2_e < end and not _is_horiz_ws(text[p2_e]):
            p2_e += 1
          if (
              p2 >= p2_e
              or not _is_safe_post_diag_mime(hv_val[:-1])
              or _SAFE_POST_DIAG_CHARSET_RE.fullmatch(text[p2:p2_e]) is None
          ):
            return False
          hv_end = p2_e
        elif not _is_safe_post_diag_mime(hv_val):
          return False
      elif hdr_low == "content-length":
        if not (hv_val.isascii() and hv_val.isdigit() and len(hv_val) <= 12):
          return False
      elif hdr_low in ("connection", "transfer-encoding"):
        if hv_val.lower() not in (
            "keep-alive",
            "close",
            "chunked",
            "gzip",
            "deflate",
            "br",
        ):
          return False
      else:
        return False
      saw_log_prefix = False
      prose_run = 0
      s_pos = hv_end
      continue
    # 4. Strictly audited plain diagnostic prose word (zero unknown words, zero
    # bare operational nouns, zero copular/value-intro verbs, no `:` strip).
    t_end = s_pos
    while t_end < end and not _is_horiz_ws(text[t_end]):
      t_end += 1
    clean_e = t_end
    while clean_e > s_pos and text[clean_e - 1] in ".,!?;":
      clean_e -= 1
    if clean_e <= s_pos:
      return False
    tok = text[s_pos:clean_e]
    tok_low = tok.lower()
    if tok_low in _POST_DIAG_DISALLOWED_VERBS:
      return False
    if tok_low in _ROW_PROSE_HYPHEN_WORDS:
      prose_run += 1
      s_pos = t_end
      continue
    if not (tok.isascii() and tok.isalpha() and 1 <= len(tok) <= 14):
      return False
    if len(tok) == 1:
      if tok_low not in ("a", "i"):
        return False
    elif not (tok.islower() or (tok[0].isupper() and tok[1:].islower())):
      return False
    if (
        is_sensitive_key(tok_low)
        or tok_low in _ROW_SHORT_SECRET_LABELS
        or tok_low not in _AUDITED_POST_DIAG_PROSE_WORDS
    ):
      return False
    prose_run += 1
    s_pos = t_end
  if not _prose_run_valid():
    return False
  return saw_safe_kv


def _cookie_cut_tail_has_pair(
    text: str, pos: int, end: int, *, set_cookie: bool, raw: bool
) -> bool:
  """Returns True when `text[pos:end]`, what follows the redaction marker
  of a header that ended a cookie value on its line, may hold a pair of
  that cookie list: a field that a `;` starts, or that a `,` starts with
  no field after whitespace before it in the same `;` item, other than a
  status or code field (`status=403`) or a root `Path=/`. A field that a
  `,` starts may be a folded Set-Cookie entry (`, user_id=123456`). A
  field that a `;` starts may also be a flag or an attribute that the
  bounds of the cookie header (`set_cookie`) keep (`; Secure`, or
  `; PATH=/billing` in a `Set-Cookie`).

  With `raw`, the cookie value before the header still held a value to
  mask, so the text is not what a first `redact_diagnostic` pass leaves
  when it joins a diagnostic line to the masked value. Then a field that
  whitespace starts may be a pair too (`[REDACTED] user_id=123456`), and
  so may one that a `,` starts after it, except a lowercase `path` field
  in a request cookie (`status=403, path=/x`, as in
  `_redacted_inline_header_before_cookie_path`). Without `raw`, a field
  that a `,` starts may be such a flag or attribute too (`, Secure`,
  `, SameSite=Lax`), as a first `redact_diagnostic` pass keeps a line of
  them after the header's line and joins it.

  A sensitive header there starts a header of its own that its own rules
  redact (`[REDACTED] Cookie: b=[REDACTED]; ...`, which a first
  `redact_diagnostic` pass leaves when it joins the next cookie header
  line to the masked value, or `; Authorization: Bearer [REDACTED]`), so
  no field from it on counts. That holds with no whitespace after its
  colon (`Cookie:b=[REDACTED]`) and with whitespace before it
  (`Set-Cookie : b=[REDACTED]`) too, but not for an empty header other
  than a cookie header (`; Authorization:` at the end of its line), as a
  first pass that joins the next line to it would read that line as its
  value."""
  ws_item = False
  p = pos
  while p < end:
    s = p
    while p < end and (_is_horiz_ws(text[p]) or text[p] in ";,"):
      p += 1
    if p >= end:
      break
    m_hdr = _SENSITIVE_HEADER_RE.match(text, p, end)
    if m_hdr is not None:
      hv = m_hdr.end()
      if m_hdr.group(1).lower() in ("cookie", "set-cookie") or (
          hv < end and text[hv] not in "\r\n\u2028\u2029"
      ):
        return False
    run = text[s:p]
    semi = ";" in run
    comma = not semi and "," in run
    # A field that this cookie header's bounds may keep as a flag or an
    # attribute: one that a `;` starts, or a `,` without `raw`.
    attr_lead = semi or (comma and not raw)
    k = p
    while p < end and not _is_horiz_ws(text[p]) and text[p] not in "=;,":
      p += 1
    name = text[k:p]
    key = name.lower()
    q = p
    while q < end and _is_horiz_ws(text[q]):
      q += 1
    val = None
    if q < end and text[q] == "=":
      q += 1
      while q < end and _is_horiz_ws(text[q]):
        q += 1
      v = q
      # An `Expires` date holds a comma and spaces (`; Expires=Wed, 21 Oct
      # 2026 07:28:00 GMT`), so it is read whole there.
      m_date = (
          _SET_COOKIE_ATTR_SHAPES["expires"].match(text, q, end)
          if attr_lead and key == "expires"
          else None
      )
      if m_date is not None:
        q = m_date.end()
      elif q < end and text[q] in "\"'":
        qc = text[q]
        q += 1
        while q < end and text[q] != qc:
          q += 2 if text[q] == "\\" and qc == '"' else 1
        q = min(q + 1, end)
      while q < end and not _is_horiz_ws(text[q]) and text[q] not in ";,":
        q += 1
      val = text[v:q]
      p = q
    if semi:
      ws_item = False
      strict = True
    elif comma:
      strict = not ws_item or (raw and (set_cookie or name != "path"))
    else:
      ws_item = True
      strict = raw
    if not strict:
      continue
    if attr_lead and (
        key in _SET_COOKIE_FLAG_ATTRS
        if val is None
        else (
            _is_cookie_attr_name_allowed(name, set_cookie)
            and _is_valid_set_cookie_attr(key, val, set_cookie=set_cookie)
        )
    ):
      continue
    if val is None:
      return True
    if key == "path" and val == "/":
      continue
    if key not in _CLAMP_SAFE_HTTP_CODE_KEYS or not _is_valid_safe_diag_kv(
        key, val, allow_redacted_val=True
    ):
      return True
  return False


def _semi_cookie_flags_end(
    text: str, pos: int, end: int, *, set_cookie: bool = False
) -> int:
  """Returns where the text after a run of cookie flags starts in
  `text[pos:end]` when a `;` or `,` comes before the first flag, and one
  of them or whitespace before each later flag (` ; Secure SameSite=Lax`),
  and whitespace comes after the last one (` ; Secure status=403` gives
  the start of `status`), or `end` when only whitespace, `;` or `,`
  follows the flags (` ; Secure`, ` , Secure`), else -1. An attribute that
  the bounds of the cookie header (`set_cookie`) keep counts as a flag
  here (` ; SameSite=Lax`, ` ; Expires=Wed, 21 Oct 2026 07:28:00 GMT`). A
  sensitive header that a `;` or `,` leads after such flags (` ; Secure ;
  Cookie: b=...`) starts the text after them too, also an empty cookie
  header whose value is on the next line (` ; Secure ; Cookie:`). An
  empty header of another kind does not get here, as
  `_cookie_cut_tail_has_pair` reads it as a pair. A first
  `redact_diagnostic` pass keeps such flags and attributes, and such a
  diagnostic tail or header, after a masked part of a cookie list (see
  `_clamp_already_redacted_cookie_before_safe_kv`), also when it joins a
  line of them to the line before it."""
  p = pos
  flags = 0
  while True:
    s = p
    while p < end and (_is_horiz_ws(text[p]) or text[p] in ";,"):
      p += 1
    if p >= end:
      return end if flags else -1
    delim = ";" in text[s:p] or "," in text[s:p]
    if not delim and not (flags and p > s):
      return -1
    if delim and flags and _SENSITIVE_HEADER_RE.match(text, p, end):
      return p
    k = p
    while p < end and text[p].isascii() and (
        text[p].isalpha() or text[p] == "-"
    ):
      p += 1
    name = text[k:p]
    key = name.lower()
    if p < end and text[p] == "=":
      v = p + 1
      m_date = (
          _SET_COOKIE_ATTR_SHAPES["expires"].match(text, v, end)
          if key == "expires"
          else None
      )
      if m_date is not None:
        p = m_date.end()
      else:
        p = v
        while p < end and not _is_horiz_ws(text[p]) and text[p] not in ";,":
          p += 1
      if not (
          _is_cookie_attr_name_allowed(name, set_cookie)
          and _is_valid_set_cookie_attr(key, text[v:p], set_cookie=set_cookie)
      ):
        return -1 if delim else k
    elif key not in _SET_COOKIE_FLAG_ATTRS:
      return -1 if delim else k
    if p < end and not (_is_horiz_ws(text[p]) or text[p] in ";,"):
      return -1 if delim else k
    flags += 1


# The keys of diagnostic text that is kept where a header's value could take it
# in and a `;` or `,` before one of its fields may as well start a pair of a
# cookie list: a tail after the redaction marker of a header that ended a
# cookie value (see `_cut_tail_is_joined_diag_line`), and stop lines indented
# under a cookie header (see `_peer_stop_lines_end_block`). The value of each
# has a shape of its own that a cookie value does not have: a status code, an
# HTTP method, a route, a `req-` ID or a quoted message. A key whose value is a
# plain number, name or hex string (`user_id=123456`, `retry=3`,
# `trace_id=...`) reads as a cookie pair there.
_JOINED_DIAG_TAIL_KEYS = (
    _CLAMP_SAFE_HTTP_CODE_KEYS
    | _WRAPPED_DIAG_QUOTED_MSG_KEYS
    | frozenset({"method", "path", "request_id"})
)
_JOINED_DIAG_TAIL_FIELD_RE = re.compile(
    r"([A-Za-z_]+)="
    r"(?:\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'"
    r"|\\\"(?:[^\"\\]|\\(?!\"))*\\\"|[^\s;,\"'\\]+)"
    r"(?=[\s;,]|$)"
)
# In the same text, a sensitive header that an earlier pass masked, and what may
# follow a masked cookie header there: its other masked pairs and its flags
# (see `_SET_COOKIE_ATTR_SHAPES` for its attributes).
_JOINED_DIAG_TAIL_HDR_RE = re.compile(
    r"([A-Za-z0-9_-]+):[ \t]*(?:(?:[A-Za-z]+[ \t]+)?|[^\s;,=]+=)\[REDACTED\]"
    r"(?=[\s;,]|$)"
)
_JOINED_DIAG_TAIL_COOKIE_ITEM_RE = re.compile(
    r"(?:(?:[^\s;,=\"']+=)?\[REDACTED\]|(?i:secure|httponly|partitioned))"
    r"(?=[\s;,]|$)"
)


def _has_only_joined_diag_tail_keys(
    text: str, pos: int, end: int, *, after_delim_only: bool = False
) -> bool:
  """True when every field of `text[pos:end]`, where whitespace, `;` and `,`
  part fields, is `key=value` with a key of `_JOINED_DIAG_TAIL_KEYS` in lower
  case (`PATH=/billing/1` is a cookie attribute), or a sensitive header that
  is already masked (`X-Api-Key: [REDACTED]`; after a masked cookie header,
  also its other masked pairs, its flags and its attributes). With
  `after_delim_only`, only a field after a `;` or `,` has to be one of those,
  as one that only whitespace parts from the text before it (`status=403
  latency=12ms`) starts no cookie pair. Does not check the values of the
  fields. Runs in O(end - pos) time."""
  p = pos
  in_cookie = False
  while True:
    after_delim = not after_delim_only
    while p < end and (_is_horiz_ws(text[p]) or text[p] in ";,"):
      after_delim = after_delim or text[p] in ";,"
      p += 1
    if p >= end:
      return True
    m = _JOINED_DIAG_TAIL_FIELD_RE.match(text, p, end)
    if m is not None and (
        m.group(1) in _JOINED_DIAG_TAIL_KEYS
        or not (after_delim or m.group(1).lower() != m.group(1))
    ):
      in_cookie = False
      p = m.end()
      continue
    if in_cookie:
      m = _JOINED_DIAG_TAIL_COOKIE_ITEM_RE.match(text, p, end)
      if m is None:
        m = _COOKIE_ATTR_LEAD_NAME_RE.match(text, p, end)
        shape = _SET_COOKIE_ATTR_SHAPES.get(m.group(1).lower()) if m else None
        if shape is not None and text.startswith("=", m.end(), end):
          m = shape.match(text, m.end() + 1, end)
        else:
          m = None
      if m is not None:
        p = m.end()
        continue
    m = _JOINED_DIAG_TAIL_HDR_RE.match(text, p, end)
    if m is None or _INLINE_SENSITIVE_HDR_RE.match(text, p, end) is None:
      if after_delim or _COOKIE_ATTR_LEAD_NAME_RE.match(text, p, end):
        return False
      while p < end and not (_is_horiz_ws(text[p]) or text[p] in ";,"):
        p += 1
      continue
    in_cookie = m.group(1).lower() in ("cookie", "set-cookie")
    p = m.end()


def _cut_tail_is_joined_diag_line(
    text: str, pos: int, end: int, *, led_by_delim: bool, raw: bool
) -> bool:
  """True when `text[pos:end]`, what follows the redaction marker of a
  header that ended a cookie value on its line, reads as a diagnostic line
  that a first `redact_diagnostic` pass joined to that header's line
  (`status=403; error="Permission denied"`, `status=403;
  request_id=req-1234`): only whitespace parts it from the marker (not
  `led_by_delim`), and every field of it after a `;` or `,` has a key that no
  cookie pair is likely to have (see `_JOINED_DIAG_TAIL_KEYS`). The caller
  then checks the value of each field as on such a line (see
  `_is_safe_diag_kv_line`), so a `;` before a field with a valid value does
  not make it a pair of that cookie list, while any other pair, a flag or a
  value that is not valid (`; user_id=123456`, `; Secure`, `;
  request_id=abc`) still does. With `raw`, the cookie value before the header
  still held a value to mask, so no pass joined the text.
  Runs in O(end - pos) time, for up to `_MAX_JOINED_TAIL` characters."""
  return (
      not raw
      and not led_by_delim
      and 0 < end - pos <= _MAX_JOINED_TAIL
      and _has_only_joined_diag_tail_keys(
          text, pos, end, after_delim_only=True
      )
  )


def _clamp_already_redacted_header_before_safe_kv(
    text: str,
    start: int,
    end: int,
    *,
    closer: str = "",
    header: str = "",
    allow_post_diag_tail: bool = False,
    line_start: int = 0,
    match_start: int = 0,
    open_enclosers: frozenset[str] | None = None,
    cookie_cut: bool = False,
    cookie_cut_set_cookie: bool = False,
    cookie_cut_raw: bool = False,
    kept_tails: list[tuple[int, int]] | None = None,
) -> int:
  """Clamps an already-redacted non-cookie diagnostic header before allow-listed
  safe key=val fields or already-redacted sibling sensitive HTTP headers.

  Shares the same token parser and safe-diagnostic policy as wrapped-stop
  validation so Pass-1 outputs of ``redact_diagnostic`` (including trailing
  ``,``/``;``, outer quotes, quoted messages, decimal ratios, bounded
  diagnostic keys, bulleted stops, chained already-redacted sibling headers,
  and validated post-`status=200` `Host:` / `[INFO]` / diagnostic prose tails)
  remain idempotent on Pass 2 while failing closed if the leading marker is not
  exact-case ``[REDACTED]``, if any NUL byte appears in the span, or if any
  trailing token falls outside the allow-list. With `cookie_cut`, the header
  ended a cookie value on its line (a `Set-Cookie` one with
  `cookie_cut_set_cookie`, and one that still held a value to mask with
  `cookie_cut_raw`), and no tail that may hold a pair of that cookie list
  is kept (see `_cookie_cut_tail_has_pair`), but cookie flags or kept
  attributes and then a diagnostic tail or a sensitive header are (see
  `_semi_cookie_flags_end`), and so is a tail of only status, code and
  method fields with valid values (`status=401; method=GET`, see
  `_is_safe_cookie_comma_diag_tail`), also after such flags or attributes,
  without `cookie_cut_raw`. With `kept_tails`, so is a tail that reads as a
  diagnostic line of its own (`status=403; error="Permission denied"`, see
  `_cut_tail_is_joined_diag_line`), and its start and end are added there:
  the caller checks it against the values that the text masks (see
  `_tails_with_masked_text`).
  """
  if "\x00" in text[start:end]:
    return end
  p = start
  while p < end and _is_horiz_ws(text[p]):
    p += 1
  if p >= end:
    return end
  if header in ("authorization", "proxy-authorization"):
    m_sc = _BEARER_BASIC_SCHEME_RE.match(text, p, end)
    if m_sc is not None and m_sc.end() < end and _is_horiz_ws(text[m_sc.end()]):
      p = m_sc.end()
      while p < end and _is_horiz_ws(text[p]):
        p += 1
      if p >= end:
        return end
  red_end = -1
  if text[p] in "\"'":
    qch = text[p]
    rm = _EXACT_REDACTED_VALUE_RE.match(text, p + 1, end)
    if rm is not None and rm.end() < end and text[rm.end()] == qch:
      red_end = rm.end() + 1
  else:
    rm = _EXACT_REDACTED_VALUE_RE.match(text, p, end)
    if rm is not None:
      red_end = rm.end()
  if (
      red_end != -1
      and red_end + 1 < end
      and text[red_end] == "."
      and _is_horiz_ws(text[red_end + 1])
  ):
    red_end += 1
  if red_end == -1 or red_end >= end:
    return end
  ws_close = red_end
  while ws_close < end and _is_horiz_ws(text[ws_close]):
    ws_close += 1
  if (
      ws_close < end
      and text[ws_close] in _ENCLOSING_BRACKET_OPEN_FOR_CLOSE
      and _has_unclosed_encloser_before(
          text,
          line_start,
          match_start,
          text[ws_close],
          open_enclosers=open_enclosers,
      )
  ):
    return red_end
  tail_pos = red_end
  saw_sep = False
  saw_delim = False
  while tail_pos < end and (
      _is_horiz_ws(text[tail_pos]) or text[tail_pos] in ",;"
  ):
    if _is_horiz_ws(text[tail_pos]):
      saw_sep = True
    else:
      saw_delim = True
    tail_pos += 1
  if not saw_sep or tail_pos >= end:
    return end
  if cookie_cut and not cookie_cut_raw:
    # Status, code and method fields with valid values hold no pair of
    # that cookie list to mask, also when a `;` parts them (`status=401;
    # method=GET`), as a first `redact_diagnostic` pass keeps such a line
    # after the header's line and joins it, also after cookie flags or
    # kept attributes that it kept before that line (`; Secure status=401;
    # method=GET`, see `_semi_cookie_flags_end`).
    if _is_safe_cookie_comma_diag_tail(
        text, tail_pos, end, closer, allow_semicolon=True
    ):
      return red_end
    flags_end = _semi_cookie_flags_end(
        text, red_end, end, set_cookie=cookie_cut_set_cookie
    )
    if flags_end not in (-1, end) and _is_safe_cookie_comma_diag_tail(
        text, flags_end, end, closer, allow_semicolon=True
    ):
      return red_end
  if cookie_cut and _cookie_cut_tail_has_pair(
      text,
      red_end,
      end,
      set_cookie=cookie_cut_set_cookie,
      raw=cookie_cut_raw,
  ):
    if kept_tails is None or not _cut_tail_is_joined_diag_line(
        text, tail_pos, end, led_by_delim=saw_delim, raw=cookie_cut_raw
    ):
      return end
    kept_tails.append((tail_pos, end))
  if cookie_cut:
    # Cookie flags and then a diagnostic tail (`; Secure status=403`), as
    # `_clamp_already_redacted_cookie_before_safe_kv` keeps them after a
    # masked part of the cookie list. The tail passes the checks below for
    # one with no flags before it, with `;` strict. So does one with
    # whitespace around an `=` (`; Secure status = 403`) once that
    # whitespace is removed, as a first `redact_diagnostic` pass keeps such
    # a line after the header's line and joins it.
    kv_pos = _semi_cookie_flags_end(
        text, red_end, end, set_cookie=cookie_cut_set_cookie
    )
    if kv_pos == end:
      return red_end
    if (
        kv_pos != -1
        and _SENSITIVE_HEADER_RE.match(text, kv_pos, end) is not None
    ):
      # A sensitive header after such flags (`; Secure Cookie: b=...`)
      # starts a header of its own, which the scan then masks by its own
      # rules, as a first `redact_diagnostic` pass keeps the flags when
      # that header starts the line after them and joins that line.
      return red_end
    if kv_pos != -1:
      kv_tails = [(text, kv_pos, end)]
      if allow_post_diag_tail and end - kv_pos <= 1024:
        sp_kv = _SPACED_EQ_RE.sub("=", text[kv_pos:end])
        if len(sp_kv) != end - kv_pos:
          kv_tails.append((sp_kv, 0, len(sp_kv)))
      for k_text, k_s, k_e in kv_tails:
        if _is_safe_diag_kv_line(
            k_text,
            k_s,
            k_e,
            closer,
            allow_id_keys=True,
            allow_redacted_val=True,
            allow_trailing_punct=True,
            allow_quoted_msg=True,
            allow_extended_keys=True,
            cookie_semicolon_strict=True,
        ) or (
            allow_post_diag_tail
            and _is_valid_post_diag_kv_tail(
                k_text, k_s, k_e, closer=closer, cookie_semicolon_strict=True
            )
        ):
          return red_end
  if _is_safe_diag_kv_line(
      text,
      tail_pos,
      end,
      closer,
      allow_id_keys=True,
      allow_redacted_val=True,
      allow_trailing_punct=True,
      allow_quoted_msg=True,
      allow_extended_keys=True,
  ):
    return red_end
  if allow_post_diag_tail and _is_valid_post_diag_kv_tail(
      text, tail_pos, end, closer=closer
  ):
    return red_end
  if (
      allow_post_diag_tail
      and end - tail_pos <= 1024
      and _SPACED_DIAG_KEY_RE.search(text, tail_pos, end) is not None
  ):
    # A diagnostic tail with whitespace around `=` (`error = "bad thing"`)
    # that a first `redact_diagnostic` pass kept after the header's line, and
    # joined to it, is kept again when it passes the checks above once that
    # whitespace is removed (see `_is_safe_spaced_diag_stop_line`).
    sp_tail = _SPACED_EQ_RE.sub("=", text[tail_pos:end])
    if _is_safe_diag_kv_line(
        sp_tail,
        0,
        len(sp_tail),
        closer,
        allow_id_keys=True,
        allow_redacted_val=True,
        allow_trailing_punct=True,
        allow_quoted_msg=True,
        allow_extended_keys=True,
    ) or _is_valid_post_diag_kv_tail(sp_tail, 0, len(sp_tail), closer=closer):
      return red_end
  if (
      allow_post_diag_tail
      and saw_delim
      and _is_cookie_header_name_at(text, tail_pos, end)
      and _is_valid_redacted_sibling_header_tail(
          text,
          tail_pos,
          end,
          closer=closer,
          allow_post_diag_metrics=True,
          allow_spaced_kv=True,
      )
  ):
    # A cookie header after a `;` or `,` starts a list of its own (see
    # `_cookie_cut_tail_has_pair`), and a first `redact_diagnostic` pass
    # keeps it when it joins the line of that header (`; Cookie:b=...`).
    return red_end
  if saw_delim or not _is_horiz_ws(text[red_end]):
    return end
  # Allow a chain of already-redacted sibling sensitive HTTP headers (optionally
  # interleaved/followed by allow-listed safe diagnostic key=val fields) within
  # a bounded O(1) window while failing closed on any unredacted tail.
  if _is_valid_redacted_sibling_header_tail(
      text,
      red_end,
      end,
      closer=closer,
      allow_post_diag_metrics=allow_post_diag_tail,
      allow_spaced_kv=allow_post_diag_tail,
  ):
    return red_end
  # Allow a consistent non-dash bullet marker before each safe diagnostic item
  # (e.g. `Authorization: [REDACTED] * status=401 * method=GET`), validating
  # each bulleted segment with the full `_is_safe_diag_kv_line` policy.
  t_pos = red_end
  bullet_marker = ""
  segments = 0
  while t_pos < end:
    while t_pos < end and _is_horiz_ws(text[t_pos]):
      t_pos += 1
    if t_pos >= end:
      break
    if (
        t_pos + 1 < end
        and text[t_pos] in "*+>|:"
        and _is_horiz_ws(text[t_pos + 1])
        and (not bullet_marker or text[t_pos] == bullet_marker)
    ):
      bullet_marker = text[t_pos]
      t_pos += 1
      while t_pos < end and _is_horiz_ws(text[t_pos]):
        t_pos += 1
      if t_pos >= end:
        return end
    elif not bullet_marker:
      return end
    seg_start = t_pos
    in_q = ""
    bs = 0
    while t_pos < end:
      ch = text[t_pos]
      if in_q:
        if ch == "\\" and in_q == '"':
          bs += 1
          t_pos += 1
          continue
        if ch == in_q and (bs % 2 == 0):
          in_q = ""
        bs = 0
        t_pos += 1
        continue
      if ch in ('"', "'") and t_pos > seg_start and text[t_pos - 1] == "=":
        in_q = ch
        t_pos += 1
        continue
      if (
          ch == bullet_marker
          and t_pos > seg_start
          and _is_horiz_ws(text[t_pos - 1])
          and t_pos + 1 < end
          and _is_horiz_ws(text[t_pos + 1])
      ):
        break
      t_pos += 1
    seg_end = t_pos
    while seg_end > seg_start and _is_horiz_ws(text[seg_end - 1]):
      seg_end -= 1
    segments += 1
    if segments > 16 or not _is_safe_diag_kv_line(
        text,
        seg_start,
        seg_end,
        closer,
        allow_id_keys=True,
        allow_redacted_val=True,
        allow_trailing_punct=True,
        allow_quoted_msg=True,
        allow_extended_keys=True,
    ):
      return end
  return red_end if segments > 0 else end


def _collect_sensitive_header_spans(
    text: str,
    earlier_intervals: list[tuple[int, int]] | None = None,
    boundaries: frozenset[int] = frozenset(),
    nul_bounds: tuple[int, ...] = (),
    *,
    allow_wrapped_value: bool = False,
    strict_row_wrap: bool = False,
    allow_safe_kv_clamp: bool = True,
    kept_tails: list[tuple[int, int]] | None = None,
    line_tails: list[tuple[int, int]] | None = None,
) -> list[tuple[int, int, str, int, int]]:
  """Collects O(n) sensitive HTTP header value spans on ``text``.

  Some diagnostic text that a header's value could take in stays readable:
  stop lines with the indent of a header that is folded under a cookie header
  (see `_peer_stop_lines_end_block`), a tail after a masked header in a cookie
  value whose fields a `;` parts (see `_cut_tail_is_joined_diag_line`), and,
  on the row path, stop lines after the lines of a cookie list below an HTTP
  status line (see `_row_value_ends_before_http_line`) and those between a
  header at a cookie cut and lines of that cookie list, or right after such a
  header. Where each starts and ends is added to `kept_tails`, for the caller
  to check, as the text there may repeat a value that is masked (see
  `_tails_with_masked_text`). `line_tails` gets the start and end of the
  diagnostic lines after each value of or after a cookie header in
  `redact_diagnostic`, and of each diagnostic line below the first cookie
  value there, for the same check.
  """
  if kept_tails is None:
    kept_tails = []
  spans: list[tuple[int, int, str, int, int]] = []
  intervals = earlier_intervals or []
  earlier_starts = [s for s, _ in intervals]
  earlier_ends = [e for _, e in intervals]
  earlier_cursor = [0]
  # Earlier secret spans become "[REDACTED...]", whose trailing ']' introduces
  # a header leading boundary on the fast path; include their end offsets here
  # so header detection matches the fast path and remains idempotent.
  header_boundaries = (
      boundaries | frozenset(earlier_ends)
      if intervals
      else boundaries
  )
  if allow_wrapped_value:
    header_re = (
        _SENSITIVE_HEADER_UNBOUNDED_WRAPPED_RE
        if header_boundaries
        else _SENSITIVE_HEADER_WRAPPED_RE
    )
  else:
    header_re = (
        _SENSITIVE_HEADER_UNBOUNDED_RE
        if header_boundaries
        else _SENSITIVE_HEADER_RE
    )
  pos = 0
  sens_hdr_seen_count = 0
  ctx = _HeaderScanContext(boundaries, earlier_starts, earlier_ends, nul_bounds)
  cached_indent_line_start = -1
  cached_base_indent = 0
  sib_preview_cache: dict[tuple[int, int, int, str], tuple[str, int] | None] = {}
  post_diag_preview_cache: dict[
      tuple[str, str, tuple[str, ...], bool, bool], bool
  ] = {}
  cookie_attr_line_cache: dict[tuple[int, int, bool], bool] = {}
  seg_q_pos = 0
  seg_dq_open = False
  seg_sq_open = False
  seg_q_bs = 0
  # A cookie value cut before an inline header at `pend_h` whose scan
  # without that cut ran on to `pend_ec` (see the deferred cut below): the
  # scan state there, the span count and cookie cursor before the cut
  # value's spans, the value start, its enclosing quote, and the header.
  # When a line separator follows that inline header, `pend_line_end` is
  # the end of its line before trailing whitespace, else -1. `pend_marker`
  # tells whether that header's value is only a redaction marker (see
  # `_inline_value_is_redacted`). The indent of the cookie header's line
  # and the bound of the lines read after it are `pend_base_indent` and
  # `pend_limit`.
  pend_h = -1
  pend_ec = -1
  pend_snap: tuple = ()
  pend_len = 0
  pend_cursor = 0
  pend_start = 0
  pend_closer = ""
  pend_set_cookie = False
  pend_line_end = -1
  pend_marker = False
  pend_base_indent = 0
  pend_limit = 0
  # Start of a sensitive header line that ended a forced
  # `redact_diagnostic` cookie span (see the wrapped loop below).
  rd_sib_force_at = -1
  # Start of a sensitive header name that ends a wrapped cookie line, where
  # a mid-value cut in the wrapped loop below ended the cookie value.
  cut_hdr_at = -1
  # Start of a sensitive header name that ends a wrapped value line, where
  # a cut ended the value of the header above (see where cuts apply below).
  wrap_hdr_at = -1
  # Start of a sensitive header name where a cut ended the value of the
  # header above, or of a header line folded under a cookie header that
  # ended that cookie value, and the indent that header's lines folded under.
  fold_hdr_at = -1
  fold_base_indent = 0
  # Start of an inline sensitive header name where a cut ended a cookie
  # value on the same line, or of such a folded header line, whether a
  # request `Cookie` or a `Set-Cookie` header is in the chain of such cuts
  # that ends there (a header at a cut may hand the cut on, see below), and
  # whether the header there is such a folded header line.
  ck_inline_cut_at = -1
  ck_inline_cut_cookie = False
  ck_inline_cut_set_cookie = False
  ck_inline_cut_folded = False
  # Start of a sensitive header name that ends the lines that go on with a
  # cookie list after a value at a cut (see the loop top), or -1. The value
  # of a header there takes in a stop line with a line or paragraph
  # separator (see the stop lines of the wrapped loop below).
  list_cut_at = -1
  # Start of such a header name where the value of a header before it
  # handed the cut on after a separator ended that value (see where the
  # walk over line separators below ends), or -1. A header there takes in
  # no run or line that ends in a sensitive header name.
  ck_chain_cut_at = -1
  # Start of an inline sensitive header name where a cookie value on the
  # same line was cut, also when the cut waited (see the deferred cut),
  # whether that cookie header is `Set-Cookie`, whether its value starts on
  # the line after its name with no cookie pair first (`Cookie:` and then
  # `a1; X-Api-Key: ...`, see `_starts_with_cookie_pair`) or after a name
  # that does not start its own line (`token= Cookie:`, see
  # `_starts_own_line`), and whether the cookie value before the cut still
  # held a value to mask.
  ck_cut_hdr_at = -1
  ck_cut_hdr_set_cookie = False
  ck_cut_hdr_wrapped = False
  ck_cut_hdr_raw = False
  # Answers of `_inline_header_chain_runs_on` per line end.
  chain_memo: dict[tuple[int, int], bool] = {}
  # Answers of `_inline_header_chain_cuts_cleanly` per line end.
  clean_chain_memo: dict[tuple[int, int], bool] = {}
  # Answers of `_plain_wrapped_value_lines` per line end.
  plain_lines_memo: dict[tuple[int, int], bool] = {}
  # See `_is_word_then_cookie_flags_and_headers`.
  word_flags_memo: dict[tuple[int, int], bool] = {}
  # See `_redacted_inline_header_before_cookie_path`.
  cookie_path_memo: dict[
      int, tuple[int, list[int], list[int], list[int], list[int]]
  ] = {}
  # See `_inline_header_before_uni_sep_cookie_pair`.
  uni_pair_memo: dict[tuple[str, int], tuple[int, ...]] = {}
  # See `_uni_sep_then_cookie_pair`.
  uni_chain_memo: dict[tuple[int, int, bool, str, int, int], bool] = {}
  # See `_uni_sep_run_ends_in_header_name`.
  uni_name_end_memo: dict[tuple[int, int], bool] = {}
  # See `name_runs` in the walk over line separators below.
  name_run_memo: dict[
      tuple[object, ...],
      dict[tuple[int, str, str, int], tuple[int, int, int]],
  ] = {}
  # See `_cookie_list_lines_end`.
  ck_lines_memo: dict[tuple[int, int, int, bool, bool], int] = {}
  # See `_header_value_line_then_cookie_pair`.
  value_line_memo: dict[tuple[int, int, bool, str], bool] = {}
  # See `_folded_lines_go_on`: one memo for `Cookie`, one for `Set-Cookie`.
  fold_memos = (_FoldedLineMemo(), _FoldedLineMemo())
  # See `_deeper_line_follows`.
  list_line_memo: dict[int, tuple[int, int, bool]] = {}
  # The cookie header before this one, when no other sensitive header that
  # starts its line comes between them, and whether a sensitive header other
  # than a cookie header comes before it.
  prev_cookie_hdr = ""
  prev_cookie_hdr_later = False
  # Answers of `_joined_tail_is_kept` per cookie header, `;` or `,`, header
  # and tail.
  joined_tail_memo: dict[tuple[str, str, str, str], bool] = {}
  line_ends = _LineEnds(text)
  # Whether a cookie header, and whether another sensitive header, comes before
  # this one, and the diagnostic lines after cookie headers that are masked (see
  # the check after each value).
  cookie_hdr_seen = False
  other_hdr_seen = False
  first_cookie_end = -1
  tail_spans: list[tuple[int, int, str, int, int]] = []
  # Where the lines after a safe diagnostic stop line that ended the value
  # of a header at a cookie cut, and that go on with that cookie list,
  # start and end, and whether they read as a `Set-Cookie` list (see the
  # wrapped loop below).
  cut_run_at = -1
  cut_run_end = -1
  cut_run_set_cookie = False
  # Start of a sensitive header name that ends those lines, or -1, and
  # whether a request `Cookie` or a `Set-Cookie` header is in the chain of
  # cuts that they go on after.
  cut_run_hdr_at = -1
  cut_run_chain = (False, False)
  # What a cookie value that an inline header cut, and that did not wait for
  # the end of that header's value, needs to run on past that header after
  # all (see the loop top): the end of its line, and the values of the
  # `pend_` names above, or None.
  redo_cut: tuple[int, tuple[Any, ...]] | None = None
  while True:
    m = header_re.search(text, pos)
    pend_redo = False
    if redo_cut is not None and pos > redo_cut[1][0]:
      # On the row path, the value of that header may take in more than one
      # line (`status=403`, `error=forbidden`) and end where lines come next
      # that go on with the cookie list (`; z=...`). The header has lost
      # those lines to its mask then, so a second pass reads the list right
      # after it, as a part of the cookie value. The cookie value runs on to
      # the end of the list here, too, as after a cut that waited, unless a
      # sensitive header ends the list before a stop line, which the value
      # of that header may take in (see `_list_header_line_before_stop_line`).
      if pend_h == -1 and cut_run_at == -1 and pos > redo_cut[0]:
        (
            pend_h,
            pend_ec,
            pend_snap,
            pend_len,
            pend_cursor,
            pend_start,
            pend_set_cookie,
            pend_base_indent,
            pend_limit,
        ) = redo_cut[1]
        pend_closer = ""
        pend_line_end = -1
        pend_redo = True
      redo_cut = None
    if pend_h != -1 and (pos > pend_h or m is None or m.start() != pend_h):
      # The inline header has been scanned with its own rules, or no header
      # starts there. When its value ended first, the cookie value keeps
      # the wrapped lines after all: drop the spans from the cut on and
      # redact the value to `pend_ec`, as without the inline header. After
      # a line separator, only a value that runs to the end of its line
      # ends first; one that a separator ends keeps the cut. On the row
      # path, a value that ends at a line end where lines that go on with
      # the cookie list come next (`  status=401`, then `; theme=...`),
      # when no stop line before them ended it (see `cut_run_at`), ends
      # first too, and the cookie value runs on to the end of those lines
      # (see `_cut_cookie_list_run_end`), as it does on a second pass,
      # which reads that value as the redaction marker this pass leaves.
      # The value keeps the cut when those lines hold cookie flags alone
      # (`; Secure`), which need no mask, or mask a sensitive header as an
      # item of the list (see `_cut_list_run_masks_header`).
      pend_end = pend_ec
      if (
          strict_row_wrap
          and pend_ec <= pos
          and pend_h < pos
          and pend_line_end == -1
          and cut_run_at == -1
      ):
        brk = pos
        while brk < pend_limit and _is_horiz_ws(text[brk]):
          brk += 1
        list_end, list_hdr_at = _cut_cookie_list_run_end(
            text,
            brk,
            pend_limit,
            pend_base_indent,
            cookie=not pend_set_cookie,
            set_cookie=pend_set_cookie,
        )
        if (
            list_end > pos
            and _cut_list_run_holds_pair(text, brk, list_end)
            and not _cut_list_run_masks_header(text, brk, list_end)
            and not (
                pend_redo
                and list_hdr_at != -1
                and _stop_line_after(text, list_hdr_at)
            )
        ):
          pend_end = list_end
          if list_hdr_at != -1:
            # A sensitive header name ends those lines: it is read as at
            # a cut of the cookie value, as after the lines below.
            ck_inline_cut_at = list_cut_at = list_hdr_at
            ck_inline_cut_cookie = not pend_set_cookie
            ck_inline_cut_set_cookie = pend_set_cookie
            ck_inline_cut_folded = True
      if pos < pend_end and not (pend_h < pos < pend_line_end):
        # On the row path, the cookie value ends before a sensitive header
        # name on the last line that it keeps when a stop line with a line
        # or paragraph separator comes next (see
        # `_list_tail_header_before_stop_line`): that name starts a header
        # of its own, whose value may take in the stop line. It does so only
        # when the masks of the value replace each line break before that
        # name (see `_spans_cover_line_breaks`), so that a second pass finds
        # the header on the cookie header's line, at a cut of the cookie
        # value, which is how it is read here.
        tail_at = -1
        val_end = pend_end
        list_tail = strict_row_wrap and pend_h < pos and pend_end == pend_ec
        tail_from = pos
        if list_tail:
          tail_at = _list_tail_header_before_stop_line(text, pos, pend_end)
          if tail_at != -1:
            val_end = tail_at
            while text[val_end - 1] in ";," or _is_horiz_ws(text[val_end - 1]):
              val_end -= 1
        while True:
          del spans[pend_len:]
          earlier_cursor[0] = pend_cursor
          ctx.restore(pend_snap)
          ctx.advance_past_value(val_end)
          _append_cookie_value_spans(
              text,
              pend_start,
              val_end,
              pend_set_cookie,
              pend_closer,
              True,
              intervals,
              earlier_cursor,
              spans,
              ctx,
          )
          if tail_at == -1 or _spans_cover_line_breaks(
              text, pend_start, val_end, spans, pend_len
          ):
            break
          tail_at, val_end = -1, pend_end
        pos = val_end
        if tail_at != -1:
          fold_hdr_at, fold_base_indent = tail_at, pend_base_indent
          ck_inline_cut_at = ck_cut_hdr_at = tail_at
          ck_inline_cut_cookie = not pend_set_cookie
          ck_inline_cut_set_cookie = pend_set_cookie
          ck_inline_cut_folded = False
          ck_cut_hdr_set_cookie = pend_set_cookie
          ck_cut_hdr_wrapped = False
          ck_cut_hdr_raw = len(spans) > pend_len
        elif list_tail:
          # Otherwise the stop line stays, and the text after its separator,
          # which that header's value would take in, is masked as items of
          # the cookie list up to a sensitive header there, which keeps its
          # own value (see `_list_tail_stop_line_rest`; `; session=` and a
          # mask), as a stop line that goes on with the list is.
          rest_at, rest_end = _list_tail_stop_line_rest(
              text, tail_from, pend_end
          )
          if rest_at != -1:
            ctx.advance_to(text, rest_at)
            pos = rest_end
            ctx.advance_past_value(pos)
            _append_cookie_value_spans(
                text,
                rest_at,
                rest_end,
                pend_set_cookie or text.startswith(",", rest_at, rest_end),
                "",
                True,
                intervals,
                earlier_cursor,
                spans,
                ctx,
                after_pair=True,
            )
        pend_h = -1
        continue
      pend_h = -1
    if cut_run_at != -1:
      run_at, cut_run_at = cut_run_at, -1
      run_hdr_at, cut_run_hdr_at = cut_run_hdr_at, -1
      if pos <= run_at:
        # Those lines go on with the cookie list, so their values are
        # masked as that list's, line by line, and the stop line before
        # them stays. A request `Cookie` list goes on with a `,`-led line
        # as a `Set-Cookie` list (see `_line_goes_on_with_cut_cookie_lists`),
        # so such a line is masked as one and keeps its names. So is the
        # text after a line or paragraph separator in the stop line
        # (`status=500`, a separator, `, session=...`), which the check of
        # a stop line does not read past.
        rest_at, rest_end = _text_after_line_sep(
            text, min(_line_stop(text, pos), run_at), run_at
        )
        if rest_at != -1:
          ctx.advance_to(text, rest_at)
          ctx.advance_past_value(rest_end)
          _append_cookie_value_spans(
              text,
              rest_at,
              rest_end,
              cut_run_set_cookie or text.startswith(",", rest_at, rest_end),
              "",
              True,
              intervals,
              earlier_cursor,
              spans,
              ctx,
              after_pair=True,
          )
        ctx.advance_to(text, run_at)
        pos = cut_run_end
        ctx.advance_past_value(pos)
        ln_at = run_at
        while ln_at < cut_run_end:
          ln_end = ln_at
          while ln_end < cut_run_end and text[ln_end] not in "\r\n":
            ln_end += 1
          # An indented line is folded onto the line before it (see
          # `_folded_lines_before_cut_list_line`) and goes on with its last
          # item (the value of a sensitive header masked as an item), so its
          # first segment is not read as an attribute of the list.
          _append_cookie_value_spans(
              text,
              ln_at,
              ln_end,
              cut_run_set_cookie or text.startswith(",", ln_at, ln_end),
              "",
              True,
              intervals,
              earlier_cursor,
              spans,
              ctx,
              after_pair=True,
              folded=_is_horiz_ws(text[ln_at - 1]),
          )
          ln_at = ln_end
          while ln_at < cut_run_end and (
              text[ln_at] in "\r\n" or _is_horiz_ws(text[ln_at])
          ):
            ln_at += 1
        if run_hdr_at != -1:
          # A sensitive header name ends those lines (see
          # `_cut_cookie_list_run_end`): it is read as at a cut of that
          # cookie value, and goes on with the chain of cuts there, so its
          # value takes in a line that goes on with that list.
          ck_inline_cut_at = run_hdr_at
          ck_inline_cut_cookie, ck_inline_cut_set_cookie = cut_run_chain
          ck_inline_cut_folded = True
        continue
    if m is None:
      break
    rd_sib_force = False
    if rd_sib_force_at != -1 and m.start() >= rd_sib_force_at:
      rd_sib_force = m.start() == rd_sib_force_at
      rd_sib_force_at = -1
    after_value_cut = False
    if cut_hdr_at != -1 and m.start() >= cut_hdr_at:
      after_value_cut = m.start() == cut_hdr_at
      cut_hdr_at = -1
    after_wrap_cut = after_value_cut
    if wrap_hdr_at != -1 and m.start() >= wrap_hdr_at:
      after_wrap_cut = after_wrap_cut or m.start() == wrap_hdr_at
      wrap_hdr_at = -1
    after_ck_inline_cut = False
    if ck_inline_cut_at != -1 and m.start() >= ck_inline_cut_at:
      after_ck_inline_cut = m.start() == ck_inline_cut_at
      ck_inline_cut_at = -1
    after_ck_fold_cut = after_ck_inline_cut and ck_inline_cut_folded
    after_list_cut = False
    if list_cut_at != -1 and m.start() >= list_cut_at:
      after_list_cut = after_ck_inline_cut and m.start() == list_cut_at
      list_cut_at = -1
    after_ck_chain_cut = False
    if ck_chain_cut_at != -1 and m.start() >= ck_chain_cut_at:
      after_ck_chain_cut = after_ck_inline_cut and (
          m.start() == ck_chain_cut_at
      )
      ck_chain_cut_at = -1
    after_ck_cut = False
    if ck_cut_hdr_at != -1 and m.start() >= ck_cut_hdr_at:
      after_ck_cut = m.start() == ck_cut_hdr_at
      ck_cut_hdr_at = -1
    header = m.group(1).lower()
    match_start = m.start()
    if header_boundaries and not _header_has_leading_boundary(
        text, match_start, header_boundaries
    ):
      if (
          header == "proxy-authorization"
          and (match_start + 6) in header_boundaries
      ):
        header = "authorization"
        match_start += 6
      elif header == "set-cookie" and (match_start + 4) in header_boundaries:
        header = "cookie"
        match_start += 4
      else:
        pos = m.end()
        continue
    has_earlier_sens_hdr = sens_hdr_seen_count > 0
    sens_hdr_seen_count += 1
    after_cookie_hdr = prev_cookie_hdr
    if after_cookie_hdr and prev_cookie_hdr_later:
      # A second pass masks all after a sensitive header above the cookie
      # header when a `;` or `,` parts this header from the cookie value.
      k = m.start()
      while k > 0 and (_is_horiz_ws(text[k - 1]) or text[k - 1] in "\r\n"):
        k -= 1
      if k > 0 and text[k - 1] in ";,":
        after_cookie_hdr = ""
    ctx.advance_to(text, match_start)
    if after_wrap_cut and strict_row_wrap:
      # A header where a cut ended the wrapped value of a header above reads
      # no quote opened on that header's line, as a later pass reads it once
      # the redacted value above no longer wraps onto this line.
      ctx.forget_quotes(match_start)
    hdr_open_enclosers = ctx.unclosed_enclosers_at(text, match_start)
    saved_quote_stack = list(ctx.quote_stack)
    saved_quote_open_positions = list(ctx.quote_open_positions)
    closer = saved_quote_stack[-1] if saved_quote_stack else ""
    outer_closer = (
        saved_quote_stack[-2]
        if len(saved_quote_stack) >= 2 and closer.endswith('\\"')
        else ""
    )
    if allow_wrapped_value:
      hdr_line_start = ctx.line_start
      if hdr_line_start != cached_indent_line_start:
        hdr_indent = 0
        while hdr_line_start + hdr_indent < match_start and _is_horiz_ws(
            text[hdr_line_start + hdr_indent]
        ):
          hdr_indent += 1
        cached_indent_line_start = hdr_line_start
        cached_base_indent = hdr_indent
      if header in ("cookie", "set-cookie"):
        prev_cookie_hdr = header
        prev_cookie_hdr_later = other_hdr_seen
      elif match_start == hdr_line_start + cached_base_indent:
        prev_cookie_hdr = ""
      base_indent = cached_base_indent
      if m.start() == fold_hdr_at:
        # Lines fold under the header at a cut as under the header above,
        # whose wrapped value line may hold its name.
        base_indent = min(base_indent, fold_base_indent)
      # The indent of this header's line when it starts that line, folded
      # under the header above it (`  X-Api-Key: ...` below `Cookie: ...`),
      # else -1. Diagnostic stop lines with the same indent (`  status=403`)
      # that end the block are peers of this header in an indented log, not
      # lines that fold under it (see `_peer_stop_lines_end_block`).
      peer_indent = (
          cached_base_indent
          if base_indent < cached_base_indent
          and match_start == hdr_line_start + cached_base_indent
          else -1
      )
      if not strict_row_wrap:
        while seg_q_pos < hdr_line_start:
          sq_ch = text[seg_q_pos]
          if sq_ch == "\x00":
            seg_dq_open = False
            seg_sq_open = False
            seg_q_bs = 0
          elif sq_ch == "\\":
            seg_q_bs += 1
          else:
            if sq_ch == '"' and (seg_q_bs % 2 == 0):
              seg_dq_open = not seg_dq_open
            elif sq_ch == "'" and (seg_q_bs % 2 == 0):
              seg_sq_open = not seg_sq_open
            seg_q_bs = 0
          seg_q_pos += 1
      hdr_seg_dq_open = seg_dq_open
      hdr_seg_sq_open = seg_sq_open
    else:
      base_indent = 0
      hdr_seg_dq_open = False
      hdr_seg_sq_open = False
    start = m.end()
    colon_idx = text.find(":", m.start() + len(m.group(1)), start)
    after_colon = colon_idx + 1 if colon_idx != -1 else start
    if allow_wrapped_value and after_colon > ctx.trimmed_line_stop:
      ctx.advance_to(text, after_colon)
      if saved_quote_stack and not ctx.quote_stack:
        ctx.quote_stack[:] = saved_quote_stack
        ctx.quote_open_positions[:] = saved_quote_open_positions
    hdr_stop = max(start, ctx.trimmed_line_stop)
    clamped_by_nul = False
    next_nul = len(text)
    if nul_bounds:
      nb_idx = bisect_left(nul_bounds, after_colon)
      if nb_idx < len(nul_bounds):
        next_nul = nul_bounds[nb_idx]
        if next_nul < hdr_stop:
          hdr_stop = next_nul
          clamped_by_nul = True
    in_yaml_list = False
    yaml_list_indent = 0
    yaml_list_marker = ""
    wrapped_empty_header = False
    wrapped_empty_status_before_cred = False
    rd_cut_empty_took_hdr = False
    if hdr_stop <= start:
      if allow_wrapped_value and not clamped_by_nul:
        # A header whose value wrapped onto the next line (e.g.
        # "X-Api-Key:\n<secret>" or "Cookie:\nsid=<secret>") has an empty first
        # line; cross strictly ONE line break (\r\n, \n, or \r) so a blank line
        # or subsequent HTTP header terminates an empty header.
        wrap_limit = next_nul
        brk = start
        while brk < wrap_limit and _is_horiz_ws(text[brk]):
          brk += 1
        if brk < wrap_limit and text[brk] in "\r\n":
          if text[brk] == "\r" and brk + 1 < wrap_limit and text[brk + 1] == "\n":
            wrap_line_start = brk + 2
          else:
            wrap_line_start = brk + 1
          wrap_start = wrap_line_start
          while wrap_start < wrap_limit and _is_horiz_ws(text[wrap_start]):
            wrap_start += 1
          wrap_indent = wrap_start - wrap_line_start
          wrap_line_end_cand = min(_line_stop(text, wrap_start), wrap_limit)
          wrap_ok = (
              wrap_start < wrap_limit
              and text[wrap_start] not in "\r\n"
              and (
                  _is_bare_auth_scheme_line(text, wrap_start, wrap_line_end_cand)
                  or not _is_sibling_http_header_line(
                      text,
                      wrap_start,
                      wrap_limit,
                      wrap_indent,
                      base_indent,
                      header_re,
                  )
              )
              and _LOG_PREFIX_LINE_RE.match(text, wrap_start, wrap_limit)
              is None
          )
          empty_run_end = -1
          if (
              wrap_ok
              and strict_row_wrap
              and wrap_indent <= base_indent
              and header not in ("cookie", "set-cookie")
              and (after_ck_inline_cut or after_ck_cut)
              and not closer
              and pend_h == -1
              and _match_diag_kv_prefix(text, wrap_start, wrap_limit)
              in _DIAG_STOP_KEYS
              and _is_safe_wrapped_diag_stop_line(
                  text,
                  wrap_start,
                  wrap_limit,
                  allow_quoted_msg=True,
                  earlier_starts=earlier_starts,
                  earlier_ends=earlier_ends,
              )
          ):
            # An empty header where a cut ended a cookie value ends before
            # a stop line that the cookie list goes on after (`status=403`,
            # then `; otp=...`), as the same header with a value does (see
            # the wrapped loop below), so the loop top masks those lines.
            empty_run_cookie = bool(
                (after_ck_inline_cut and ck_inline_cut_cookie)
                or (after_ck_cut and not ck_cut_hdr_set_cookie)
            )
            empty_run_set_cookie = bool(
                (after_ck_inline_cut and ck_inline_cut_set_cookie)
                or (after_ck_cut and ck_cut_hdr_set_cookie)
            )
            empty_run_end, empty_run_hdr = _cut_cookie_list_run_end(
                text,
                wrap_line_end_cand,
                wrap_limit,
                base_indent,
                cookie=empty_run_cookie,
                set_cookie=empty_run_set_cookie,
            )
            flag_line_next = (
                empty_run_end == -1
                and _cut_cookie_flag_line_follows(
                    text, wrap_line_end_cand, wrap_limit
                )
            )
            if empty_run_end != -1 or flag_line_next:
              kept_tails.append((wrap_start, wrap_line_end_cand))
            if empty_run_end != -1:
              wrap_ok = False
              cut_run_at = wrap_line_end_cand + (
                  2
                  if text.startswith("\r\n", wrap_line_end_cand, wrap_limit)
                  else 1
              )
              while cut_run_at < empty_run_end and _is_horiz_ws(
                  text[cut_run_at]
              ):
                cut_run_at += 1
              cut_run_end = empty_run_end
              cut_run_set_cookie = not empty_run_cookie
              cut_run_hdr_at = empty_run_hdr
              cut_run_chain = (empty_run_cookie, empty_run_set_cookie)
            elif flag_line_next:
              # Only cookie flags and attributes come after the stop line
              # (`; Secure`), so it stays as before the lines above.
              wrap_ok = False
          if wrap_ok and strict_row_wrap and wrap_indent <= base_indent:
            wrap_line_end = wrap_line_end_cand
            wrap_ok = (
                _is_row_unindented_header_cont(
                    text,
                    wrap_start,
                    wrap_line_end,
                    header,
                    defer_colon_secret_label=_has_following_nonblank_line(
                        text, wrap_line_end, wrap_limit
                    ),
                    closer=closer,
                )
                or _is_row_bare_scheme_followed_by_cred(
                    text,
                    wrap_start,
                    wrap_line_end,
                    wrap_limit,
                    base_indent,
                    header,
                    header_re,
                    closer=closer,
                    earlier_starts=earlier_starts,
                    earlier_ends=earlier_ends,
                )
                or _is_row_secret_label_followed_by_cred(
                    text,
                    wrap_start,
                    wrap_line_end,
                    wrap_limit,
                    base_indent,
                    header,
                    header_re,
                    closer=closer,
                    earlier_starts=earlier_starts,
                    earlier_ends=earlier_ends,
                    cookie_semicolon_strict=(header in ("cookie", "set-cookie")),
                )
                # A cookie list that starts with a flag or attribute that a
                # `;` or `,` ends, and that a pair follows (`Cookie:` then
                # `Secure; session=...`), or a line that the list may go on
                # into (`Secure; HttpOnly` then `; session=...`). Flags that
                # only whitespace parts from such a segment or from a pair
                # count as delimited (`Secure Domain = example.com; ...`,
                # `Secure session=...`).
                or (
                    header in ("cookie", "set-cookie")
                    and _starts_cookie_list_segment(
                        text,
                        wrap_start,
                        wrap_line_end,
                        set_cookie=(header == "set-cookie"),
                    )
                    and (
                        _DELIM_THEN_COOKIE_PAIR_RE.search(
                            text, wrap_start, wrap_line_end
                        )
                        is not None
                        or _ws_parted_cookie_pair_at(
                            text, wrap_start, wrap_line_end
                        )
                        or _next_line_may_go_on_with_cookie_list(
                            text,
                            wrap_line_end,
                            wrap_limit,
                            base_indent,
                            set_cookie=(header == "set-cookie"),
                        )
                    )
                )
                # So does a run of cookie flags and attributes that only
                # whitespace parts (`Secure HttpOnly`, `Secure SameSite=Lax`)
                # before such a line, as the same run with `;` between them
                # does (`Secure; HttpOnly` then `; session=...`).
                or (
                    header in ("cookie", "set-cookie")
                    and _ws_parted_cookie_attr_run_kind(
                        text,
                        wrap_start,
                        wrap_line_end,
                        set_cookie=(header == "set-cookie"),
                    )
                    != 0
                    and _next_line_may_go_on_with_cookie_list(
                        text,
                        wrap_line_end,
                        wrap_limit,
                        base_indent,
                        set_cookie=(header == "set-cookie"),
                    )
                )
                # An empty header where a cut ended a cookie value, on the
                # cookie header's line or folded under it, takes in a line no
                # deeper than the cookie header that goes on with its list
                # (`; session=...`), or with the list of this header when it
                # is a cookie header itself (`, session=...` after an empty
                # `Set-Cookie:`), as the same header with a value does, so
                # the list is not left out of both values. At a cut that a
                # value handed on after a separator (see `ck_chain_cut_at`),
                # it takes in no such line that ends in a sensitive header
                # name, as there (see `cut_list_line` in the wrapped loop).
                or (
                    after_ck_inline_cut
                    and not closer
                    and _line_goes_on_with_cut_cookie_lists(
                        text,
                        wrap_start,
                        wrap_line_end,
                        wrap_limit,
                        base_indent,
                        cookie=ck_inline_cut_cookie or header == "cookie",
                        set_cookie=(
                            ck_inline_cut_set_cookie
                            or header == "set-cookie"
                        ),
                    )
                    and not (
                        after_ck_chain_cut
                        and _has_run_ending_in_header_name(
                            text, wrap_start, wrap_line_end
                        )
                    )
                )
            )
            if not wrap_ok and _is_row_status_line_followed_by_cred(
                text,
                wrap_start,
                wrap_line_end,
                wrap_limit,
                base_indent,
                header,
                header_re,
                closer=closer,
                earlier_starts=earlier_starts,
                earlier_ends=earlier_ends,
                cookie_semicolon_strict=(header in ("cookie", "set-cookie")),
            ):
              wrap_ok = True
              wrapped_empty_status_before_cred = True
          if (
              not wrap_ok
              and not strict_row_wrap
              and (after_ck_inline_cut or after_ck_cut)
              and (
                  header_re.match(text, wrap_start, wrap_limit) is not None
                  or _HTTP_HEADER_LINE_RE.match(text, wrap_start, wrap_limit)
                  is not None
              )
          ):
            # `redact_diagnostic` joins an empty sensitive header where a cut
            # ended a cookie value (`; Cookie:`, `; X-Api-Key:`,
            # `; Authorization:`) to the header line after it, folded under
            # it or not (`X-Api-Key: ...`, `Set-Cookie: ...`, `token: ...` or
            # `Accept: ...`), and a second pass reads that line as this
            # header's value, so that line is taken in as its value here
            # too, as an empty header folded under a cookie value is taken
            # in by that value (see the wrapped loop below).
            wrap_ok = True
            rd_cut_empty_took_hdr = True
          if wrap_ok:
            wrapped_empty_header = True
            if (
                wrap_indent <= base_indent
                and text[wrap_start] in "-*+>|:"
                and wrap_start + 1 < wrap_limit
                and _is_horiz_ws(text[wrap_start + 1])
            ):
              in_yaml_list = True
              yaml_list_indent = wrap_indent
              yaml_list_marker = text[wrap_start]
            ctx.advance_to(text, wrap_start)
            if saved_quote_stack and not ctx.quote_stack:
              ctx.quote_stack[:] = saved_quote_stack
              ctx.quote_open_positions[:] = saved_quote_open_positions
            start = wrap_start
            hdr_stop = min(max(start, ctx.trimmed_line_stop), wrap_limit)
          elif (
              after_ck_inline_cut
              and wrap_indent > base_indent
              and header_re.match(text, wrap_start, wrap_limit) is not None
          ):
            # An empty header where a cut ended a cookie value hands that cut
            # on to a sensitive header line folded under the cookie header
            # right after it, which then reads the lines after it as folded
            # under the cookie header and goes on with its list, as after
            # the same header with a value. An empty cookie header joins its
            # kind to the chain, as its list may go on there too.
            fold_hdr_at = wrap_start
            ck_inline_cut_at = wrap_start
            ck_inline_cut_folded = True
            ck_inline_cut_cookie = ck_inline_cut_cookie or header == "cookie"
            ck_inline_cut_set_cookie = (
                ck_inline_cut_set_cookie or header == "set-cookie"
            )
          elif (
              strict_row_wrap
              and (after_ck_inline_cut or after_ck_cut)
              and header not in ("cookie", "set-cookie")
              and not closer
              and wrap_indent <= base_indent
          ):
            # A line that an earlier pass left after a cut before a sensitive
            # header name that ends it (`[REDACTED]; X-Api-Key:`, see where
            # this header hands its cut on below) is not taken in again, but
            # this header still hands its cut on to the header there, so a
            # second pass reads that header's lines as the first did.
            red_cut = _wrapped_line_inline_header_cut(
                text, wrap_start, wrap_line_end_cand, wrap_limit
            )
            if red_cut > wrap_start and _is_already_redacted_val(
                text[wrap_start:red_cut]
            ):
              cut_name_at = red_cut
              while text[cut_name_at] in ";," or _is_horiz_ws(
                  text[cut_name_at]
              ):
                cut_name_at += 1
              fold_hdr_at, fold_base_indent = cut_name_at, base_indent
              if not after_ck_inline_cut:
                ck_inline_cut_cookie = not ck_cut_hdr_set_cookie
                ck_inline_cut_set_cookie = ck_cut_hdr_set_cookie
              ck_inline_cut_at = cut_name_at
              ck_inline_cut_folded = True
      if hdr_stop <= start:
        pos = max(hdr_stop, after_colon)
        ctx.advance_past_value(pos)
        continue
    # A cookie value that reaches an inline sensitive header ends before it
    # (see below), so stop scanning there: otherwise each of many inline
    # headers on one line rescans the rest of the line. After an unclosed
    # quote and a line separator the full value end decides whether a later
    # separator ends the value, so that case reuses the line's last scan.
    unclosed_after_sep = bool(
        closer
        and saved_quote_open_positions
        and ctx.last_uni_sep_before(text, match_start)
        > saved_quote_open_positions[-1]
    )
    # Where the line after a run of cookie flags that ends the value line
    # after a line or paragraph separator may still go on with the cookie
    # list (see `_uni_sep_then_cookie_pair`); -1 when values do not wrap.
    uni_next_limit = (
        next_nul if allow_wrapped_value and not clamped_by_nul else -1
    )
    inline_lim = -1
    if unclosed_after_sep:
      end = _memo_header_value_stop(
          text,
          start,
          hdr_stop,
          closer,
          outer_closer,
          ctx.char_cache,
          ctx.http_block_eol,
      )
    else:
      if header in ("cookie", "set-cookie"):
        inline_lim = _inline_sensitive_header_limit(
            text, start, hdr_stop, ctx.char_cache
        )
        while inline_lim != -1 and (
            (
                header == "cookie"
                and _redacted_inline_header_before_cookie_path(
                    text, inline_lim, hdr_stop, cookie_path_memo
                )
            )
            or (
                not closer
                and _inline_header_before_uni_sep_cookie_pair(
                    text,
                    inline_lim,
                    hdr_stop,
                    uni_pair_memo,
                    set_cookie=header == "set-cookie",
                    next_line_limit=uni_next_limit,
                    base_indent=base_indent,
                )
            )
        ):
          inline_lim = _inline_sensitive_header_limit(
              text, inline_lim, hdr_stop, {}
          )
      if inline_lim == -1:
        # A value that no inline header ends reuses the line's last scan
        # (an API key value after each of many cookie headers on one line
        # runs to the same end), so the line is read once, not per value.
        end = _memo_header_value_stop(
            text,
            start,
            hdr_stop,
            closer,
            outer_closer,
            ctx.char_cache,
            ctx.http_block_eol,
        )
      else:
        end = _header_value_stop(
            text,
            start,
            hdr_stop,
            closer,
            outer_closer,
            ctx.char_cache,
            ctx.http_block_eol,
            limit=inline_lim,
        )
        if end > inline_lim:
          end = inline_lim
    unclosed_pre_sep = unclosed_after_sep and end == hdr_stop
    # Where a value ends that the walk over line separators below ends at
    # the separator after a sensitive header name in it, and the run after
    # that separator that holds the name's value and is masked as a span of
    # its own, or -1.
    name_cut_end = -1
    name_val_at = -1
    name_val_end = -1
    if (not closer or unclosed_pre_sep) and end > start:
      ls_at = _find_line_sep_cached(
          text, "\u2028", start, end, ctx.char_cache
      )
      ps_at = _find_line_sep_cached(
          text, "\u2029", start, end, ctx.char_cache
      )
      if ls_at != -1 or ps_at != -1:
        is_auth_hdr = header in ("authorization", "proxy-authorization")
        is_cookie_hdr = header in ("cookie", "set-cookie")
        scan_pos = start
        val_quote = ""
        first_non_ws = -1
        last_non_ws_char = ""
        scheme_buf: list[str] = []
        scheme_disqualified = not is_auth_hdr
        scheme_had_ws_after = False
        scheme_matched = False
        awaiting_scheme_cred_after_diag = False
        q_pos = start
        q_state = 0
        lnw_floor = start
        sep_pos = start
        # Where this value ends at the first separator that it went on past
        # to take in the value of a sensitive header name before it (see
        # below), and that separator, or -1.
        name_sep_end = -1
        name_sep_at = -1
        # Whether the walk went on past a separator after a request
        # `Cookie` header name (1) or a `Set-Cookie` one (2), as bits (see
        # below).
        name_ck_seen = 0
        # Whether a request `Cookie` or a `Set-Cookie` header is in the
        # chain of cuts that this header is at (see the separator loop
        # below).
        cut_ck = after_ck_inline_cut and ck_inline_cut_cookie
        cut_set_ck = after_ck_inline_cut and ck_inline_cut_set_cookie
        # The walk states (where it goes on, the open quote, the last
        # character that is not a space, `name_ck_seen`) once
        # `name_sep_end` is set; for each state from which an earlier walk
        # to the same end, for a header with the same facts (see below),
        # went on to end, how it ended: where the run after its
        # `name_sep_end` that it masks on its own ends when it ended there,
        # else -1, where its value ended, and its last `name_ck_seen`; and
        # that run end for this walk, or -1.
        name_walk: list[tuple[int, str, str, int]] = []
        name_runs: dict[tuple[int, str, str, int], tuple[int, int, int]] = {}
        name_run_end = -1
        while sep_pos < end:
          if name_sep_end != -1:
            # From here on the walk reads only the text, this state and the
            # header facts that `name_runs` is kept for, so from a state
            # where an earlier walk went on to end, this one ends the same
            # way: at its own `name_sep_end`, or where that walk's value
            # ended. Each of many names in a chain would otherwise walk the
            # rest of the line again: after a value that ends at its
            # `name_sep_end`, each name after its first one is read as a
            # header of its own, and so is each name after a value that a
            # curl header flag (`-H`) ends (see below).
            walk_state = (sep_pos, val_quote, last_non_ws_char, name_ck_seen)
            walk_end = name_runs.get(walk_state)
            if walk_end is not None:
              name_run_end, run_on_end, name_ck_seen = walk_end
              end = name_sep_end if name_run_end != -1 else run_on_end
              name_sep_end = -1
              break
            name_walk.append(walk_state)
          if ls_at != -1 and ls_at < sep_pos:
            ls_at = _find_line_sep_cached(
                text, "\u2028", sep_pos, end, ctx.char_cache
            )
          if ps_at != -1 and ps_at < sep_pos:
            ps_at = _find_line_sep_cached(
                text, "\u2029", sep_pos, end, ctx.char_cache
            )
          if ls_at == -1 and ps_at == -1:
            break
          uni_brk = (
              min(ls_at, ps_at)
              if (ls_at != -1 and ps_at != -1)
              else max(ls_at, ps_at)
          )
          if is_cookie_hdr:
            # A cookie value has no auth scheme, so only its quotes and its
            # last non-space character before the separator decide; get
            # them without rescanning the value, which each of many cookie
            # values that run to one separator would otherwise do.
            q_state = _sep_scan_quote_state(
                text, start, q_pos, q_state, uni_brk, ctx.char_cache
            )
            q_pos = uni_brk
            val_quote = ("", '"', "'", '"')[q_state]
            lnw_at = _last_non_ws_before(
                text, uni_brk, lnw_floor, ctx.char_cache
            )
            seg_floor = lnw_floor
            lnw_floor = uni_brk + 1
            if lnw_at != -1:
              first_non_ws = lnw_at
              last_non_ws_char = text[lnw_at]
            scan_pos = uni_brk
          while scan_pos < uni_brk:
            ch = text[scan_pos]
            if val_quote:
              if ch == "\\" and val_quote == '"' and scan_pos + 1 < uni_brk:
                last_non_ws_char = text[scan_pos + 1]
                scheme_disqualified = True
                scheme_matched = False
                scan_pos += 2
                continue
              if ch == val_quote:
                val_quote = ""
            else:
              if ch == '"':
                val_quote = '"'
              elif ch == "'" and (
                  scan_pos == start or _is_single_quote_opener(text, scan_pos)
              ):
                val_quote = "'"
            if ch not in ("\u2028", "\u2029") and not ch.isspace():
              if first_non_ws == -1:
                first_non_ws = scan_pos
              last_non_ws_char = ch
              if not scheme_disqualified:
                if scheme_had_ws_after or len(scheme_buf) >= 32:
                  scheme_disqualified = True
                  scheme_matched = False
                else:
                  scheme_buf.append(ch)
            elif first_non_ws != -1 and not scheme_disqualified:
              scheme_had_ws_after = True
            scan_pos += 1
          if val_quote or first_non_ws == -1:
            scan_pos = uni_brk + 1
            sep_pos = uni_brk + 1
            continue
          if not scheme_disqualified:
            if not scheme_matched:
              if _AUTH_SCHEME_ONLY_RE.fullmatch("".join(scheme_buf)) is not None:
                scheme_matched = True
              else:
                scheme_disqualified = True
            if scheme_matched:
              if _is_bare_auth_safe_diag_stop_line(
                  text,
                  uni_brk + 1,
                  next_nul,
                  "".join(scheme_buf),
                  header_re=header_re,
                  base_indent=base_indent,
              ):
                scheme_disqualified = True
                scheme_matched = False
              else:
                next_ln_end = _hard_line_stop_bounded(text, uni_brk + 1, end)
                if _is_safe_diag_kv_line(text, uni_brk + 1, next_ln_end):
                  awaiting_scheme_cred_after_diag = True
                scheme_had_ws_after = True
                scan_pos = uni_brk + 1
                sep_pos = uni_brk + 1
                continue
          if awaiting_scheme_cred_after_diag:
            awaiting_scheme_cred_after_diag = False
            next_start = uni_brk + 1
            if next_start < end and text[next_start] not in "\r\n\u2028\u2029":
              next_content = next_start
              while next_content < end and _is_horiz_ws(text[next_content]):
                next_content += 1
              if (
                  next_content < end
                  and text[next_content] not in "\r\n\u2028\u2029"
              ):
                next_ln_end = _hard_line_stop_bounded(text, next_content, end)
                if (
                    not _is_sibling_http_header_line(
                        text,
                        next_content,
                        next_ln_end,
                        next_content - next_start,
                        base_indent,
                        header_re,
                    )
                    and _LOG_PREFIX_LINE_RE.match(
                        text, next_content, next_ln_end
                    )
                    is None
                    and not _is_safe_diag_kv_line(
                        text, next_content, next_ln_end
                    )
                ):
                  scan_pos = uni_brk + 1
                  sep_pos = uni_brk + 1
                  continue
          if (
              is_auth_hdr
              and uni_brk + 1 < end
              and _is_horiz_ws(text[uni_brk + 1])
          ):
            next_content = uni_brk + 1
            while next_content < end and _is_horiz_ws(text[next_content]):
              next_content += 1
            if (
                next_content < end
                and text[next_content] not in "\r\n\u2028\u2029"
            ):
              next_ln_end = _hard_line_stop_bounded(text, next_content, end)
              if (
                  not _is_sibling_http_header_line(
                      text,
                      next_content,
                      next_ln_end,
                      next_content - (uni_brk + 1),
                      base_indent,
                      header_re,
                  )
                  and _LOG_PREFIX_LINE_RE.match(
                      text, next_content, next_ln_end
                  )
                  is None
                  and not _is_safe_diag_kv_line(text, next_content, next_ln_end)
              ):
                scan_pos = uni_brk + 1
                sep_pos = uni_brk + 1
                continue
          if is_cookie_hdr and (
              last_non_ws_char == "="
              # A separator before a run that goes on with the cookie list
              # (`\u2028; session=...`, `\u2028; Secure; session=...`) goes
              # on with it, as a line break before one does.
              or _uni_sep_then_cookie_pair(
                  text,
                  uni_brk,
                  end,
                  set_cookie=header == "set-cookie",
                  closer=closer,
                  memo=uni_chain_memo,
                  next_line_limit=uni_next_limit,
                  base_indent=base_indent,
              )
              # So does one after a sensitive header name whose value is the
              # run after it (`X-Api-Key:`, U+2028, `[REDACTED]`, U+2028,
              # `; session=...`).
              or (
                  last_non_ws_char == ":"
                  and lnw_at != -1
                  and not closer
                  and _inline_header_name_ends_at(
                      text, start, seg_floor, lnw_at + 1
                  )
                  and _inline_header_before_uni_sep_cookie_pair(
                      text,
                      lnw_at + 1,
                      hdr_stop,
                      uni_pair_memo,
                      set_cookie=header == "set-cookie",
                      next_line_limit=uni_next_limit,
                      base_indent=base_indent,
                  )
              )
          ):
            scan_pos = uni_brk + 1
            sep_pos = uni_brk + 1
            continue
          ck_pair = set_pair = False
          if not closer and (cut_ck or cut_set_ck or name_ck_seen):
            ck_pair = bool(
                (cut_ck or name_ck_seen & 1)
                and header != "cookie"
                and _uni_sep_then_cookie_pair(
                    text,
                    uni_brk,
                    end,
                    set_cookie=False,
                    memo=uni_chain_memo,
                    next_line_limit=uni_next_limit,
                    base_indent=base_indent,
                )
            )
            set_pair = bool(
                (cut_set_ck or name_ck_seen & 2)
                and header != "set-cookie"
                and _uni_sep_then_cookie_pair(
                    text,
                    uni_brk,
                    end,
                    set_cookie=True,
                    memo=uni_chain_memo,
                    next_line_limit=uni_next_limit,
                    base_indent=base_indent,
                )
            )
          if (ck_pair or set_pair) and (
              (
                  not after_ck_chain_cut
                  and ((cut_ck and ck_pair) or (cut_set_ck and set_pair))
              )
              or not _uni_sep_run_ends_in_header_name(
                  text, uni_brk, end, ctx.char_cache, uni_name_end_memo
              )
          ):
            # The value of an inline header that ended a cookie value on its
            # line takes in a separator before a run that goes on with that
            # cookie list (`X-Api-Key:`, U+2028, `; a=1`, U+2028, `; b=2`),
            # as the cookie value would have: a second pass reads the masked
            # value before that separator and keeps the header in the
            # cookie value (see `_inline_header_before_uni_sep_cookie_pair`).
            # A cookie header there also takes in one before a run that goes
            # on with the list of the other kind of cookie header in the
            # chain (`Set-Cookie: a=1; Cookie: b=2`, U+2028, `, c=3`). So
            # does a value that went on past a separator after a cookie
            # header name (`X-Api-Key:`, U+2028, `v; Cookie:`, U+2028,
            # `b=2`, U+2028, `; c=3`): the run after that separator is that
            # cookie header's value (see below). Such a value, or one at a
            # cut that such a value handed on (see below), takes in no run
            # that ends in a sensitive header name (`; b=2; X-Auth-Token:`,
            # U+2028, `k`): that name's value after the separator would be
            # left out of both values.
            scan_pos = uni_brk + 1
            sep_pos = uni_brk + 1
            continue
          if is_cookie_hdr and not closer:
            # A sensitive header line folded under this cookie header after
            # a separator (U+2028, `    X-Api-Key: k`) that ends the cookie
            # value there gets the cut handed on, as one folded under it
            # after a line break does (see the wrapped loop below), so its
            # value takes in a line no deeper than this header that goes on
            # with this cookie list.
            f_c = uni_brk + 1
            while f_c < end and _is_horiz_ws(text[f_c]):
              f_c += 1
            if (
                f_c - uni_brk - 1 > base_indent
                and header_re.match(text, f_c, next_nul) is not None
            ):
              fold_hdr_at, fold_base_indent = f_c, base_indent
              ck_inline_cut_at = f_c
              ck_inline_cut_folded = True
              ck_inline_cut_cookie = (
                  ck_inline_cut_cookie and after_ck_inline_cut
              ) or header == "cookie"
              ck_inline_cut_set_cookie = (
                  ck_inline_cut_set_cookie and after_ck_inline_cut
              ) or header == "set-cookie"
          name_at = -1
          if not is_cookie_hdr and last_non_ws_char == ":":
            name_at = _uni_sep_header_name_before_value(
                text, sep_pos, uni_brk, end
            )
          if name_at != -1:
            # A separator after a sensitive header name that ends the run
            # before it (`a=1; X-Api-Key:`, U+2028, `k`, U+2028) does not
            # end this value, which takes in that name's value too: a mask
            # takes in the separator, so the name could not keep its value
            # after a cut, and a second pass reads the masked run as one
            # value.
            if name_sep_end == -1:
              name_sep_end = _horiz_ws_trim_end(
                  text, uni_brk, start, ctx.char_cache
              )
              name_sep_at = uni_brk
              # The rest of the walk reads these besides the text and its
              # state (see the start of the loop).
              name_runs = name_run_memo.setdefault(
                  (
                      end,
                      is_auth_hdr,
                      bool(closer),
                      after_ck_inline_cut,
                      after_ck_chain_cut,
                      ck_inline_cut_cookie,
                      ck_inline_cut_set_cookie,
                      base_indent,
                      uni_next_limit,
                  ),
                  {},
              )
            ck_name = text[name_at : name_at + 10].lower()
            if ck_name.startswith(("cookie", "set-cookie")):
              # A cookie header name's value may go on with its cookie list
              # past more separators, so wherever the walk ends, this value
              # ends at the first separator it went on past and the rest is
              # masked on its own (see below): a header after the name's
              # value is still read as a header of its own, at a cut of that
              # cookie list.
              name_ck_seen |= 1 if ck_name.startswith("cookie") else 2
            scan_pos = uni_brk + 1
            sep_pos = uni_brk + 1
            continue
          if name_sep_end != -1 and (last_non_ws_char == ":" or name_ck_seen):
            # The value would still end in a name (`b=2#X-Api-Key:`), or it
            # went on past a separator after a cookie header name (see
            # above). It ends at the first separator it went on past, as
            # before, and the run after that one up to here is masked on its
            # own (see below).
            end = name_sep_end
            name_run_end = _horiz_ws_trim_end(
                text, uni_brk, start, ctx.char_cache
            )
          else:
            end = _horiz_ws_trim_end(text, uni_brk, start, ctx.char_cache)
          name_sep_end = -1
          break
        if name_sep_end != -1:
          # A value that went on past a separator after a name and then
          # runs to the end of its line ends at that separator after all,
          # unless no text follows and it went on past none after a cookie
          # header name: a value that runs to a line end may take in the
          # lines after it (see the wrapped loop below), which the name's
          # value read alone would not. The run after that separator to the
          # line end is masked on its own (see below).
          tail_at = end
          while tail_at < len(text) and _is_horiz_ws(text[tail_at]):
            tail_at += 1
          if tail_at < len(text) or name_ck_seen:
            name_run_end = end
            end = name_sep_end
            if (
                uni_next_limit != -1
                and not closer
                and (cut_ck or cut_set_ck or name_ck_seen)
            ):
              # That run takes in the lines after it that go on with the
              # cookie list of the chain of cuts that this header is at, or
              # of a cookie header name that the walk went on past (`v;
              # Cookie:`, U+2028, `b=2`, a line break, then `; c=3`), as
              # the value of a header at such a cut does (see
              # `cut_list_line` in the wrapped loop below).
              name_run_end = _cookie_list_lines_end(
                  text,
                  name_run_end,
                  uni_next_limit,
                  base_indent,
                  cookie=bool(cut_ck or name_ck_seen & 1),
                  set_cookie=bool(cut_set_ck or name_ck_seen & 2),
                  memo=ck_lines_memo,
              )
        for walk_state in name_walk:
          name_runs[walk_state] = (name_run_end, end, name_ck_seen)
        if name_run_end != -1:
          name_cut_end = end
          name_val_at = name_sep_at + 1
          name_val_end = name_run_end
          # Only the text before the first sensitive header name in that run
          # (`k` before `; X-Api-Key:`) is masked on its own, without the
          # separators, `;`/`,` and whitespace before that name. The scan
          # goes on after this value as before (see where the mask is
          # added), so a name there is read as a header of its own and keeps
          # all of its reach (a value on the next line or after more
          # separators, a cookie list after it), and a quote is read as
          # before. So that text is masked only before the word with its
          # first quote or backslash in it, as a mask just before a quote
          # would change how a second pass reads it, unless the quotes in
          # it close in it (`"k"`, `'k'`, `a="k"`, `\"k\"`, or `k\x` with
          # none), or it ends its line, so that what comes after it reads
          # the same once it is masked. When this header is at a cut of a
          # cookie list, or the walk went on past a cookie header name, that
          # header is read at a cut of that list, so its value takes in what
          # goes on with it.
          hm = _INLINE_SENSITIVE_HDR_RE.search(text, name_val_at, name_val_end)
          if hm is not None:
            name_val_end = hm.start()
            while name_val_end > name_val_at and (
                text[name_val_end - 1] in ";,\u2028\u2029"
                or _is_horiz_ws(text[name_val_end - 1])
            ):
              name_val_end -= 1
          stop_at = name_val_end
          for stop_ch in "\"'\\":
            ch_at = text.find(stop_ch, name_val_at, stop_at)
            if ch_at != -1:
              stop_at = ch_at
          if stop_at != name_val_end:
            rest_at = name_val_end
            while rest_at < len(text) and _is_horiz_ws(text[rest_at]):
              rest_at += 1
            if not (
                rest_at >= len(text)
                or text[rest_at] in "\r\n"
                or ctx.quotes_unchanged_across(
                    text,
                    name_val_at,
                    name_val_end,
                    saved_quote_stack,
                    saved_quote_open_positions,
                )
            ):
              name_val_end = stop_at
              while name_val_end > name_val_at and not (
                  text[name_val_end - 1] in ";,\u2028\u2029"
                  or _is_horiz_ws(text[name_val_end - 1])
              ):
                name_val_end -= 1
              while name_val_end > name_val_at and (
                  text[name_val_end - 1] in ";,\u2028\u2029"
                  or _is_horiz_ws(text[name_val_end - 1])
              ):
                name_val_end -= 1
          if hm is not None:
            hm_rest = _HORIZ_WS_RUN_RE.match(text, hm.end()).end()
            if (
                not closer
                and (cut_ck or cut_set_ck or name_ck_seen)
                and ck_inline_cut_at == -1
                and hm_rest < len(text)
                and text[hm_rest] not in "\r\n"
            ):
              # The cookie value before this chain no longer reaches past
              # it (a separator ended this value, see the deferred cut), so
              # that header's value takes in a line after it that goes on
              # with that cookie list, as a folded header line's does. Not
              # when that name ends its line: a second pass reads it after
              # this masked value, with no cookie header name before it, so
              # with no cut, and would read its value on the next line in
              # another way.
              fold_hdr_at, fold_base_indent = hm.start(), base_indent
              ck_inline_cut_at = ck_chain_cut_at = hm.start()
              ck_inline_cut_cookie = bool(cut_ck or name_ck_seen & 1)
              ck_inline_cut_set_cookie = bool(cut_set_ck or name_ck_seen & 2)
              ck_inline_cut_folded = True
    if (not closer or unclosed_pre_sep) and end > start:
      curl_hdr_at = _find_inline_curl_header_cached(
          text, start, end, ctx.char_cache
      )
      if curl_hdr_at != -1:
        end = curl_hdr_at
    deferred_cut = -1
    # Where an inline header cuts this cookie value, or 0 when the value waits
    # for the end of that header's value (see `pend_h`).
    cut_at_once = 0
    # Where the lines start and end that go on with the list of this cookie
    # value after an HTTP status line that the row keeps (see
    # `_row_value_ends_before_http_line`), or -1.
    http_list_run = (-1, -1, -1)
    cut_snap = None
    wrap_cut = -1
    wrap_cut_stop = -1
    wrap_snap = None
    mid_value_cut = -1
    ck_cut_at = -1
    ck_cut_stop = -1
    ck_snap = None
    ck_rd_force = False
    # Where a line led by `;` that a request cookie value takes in after a
    # line that ends with `,` ends before a sensitive header name that ends
    # it, which ends the value there (see the wrapped loop below), or -1.
    comma_cut_at = -1
    if header in ("cookie", "set-cookie") and end > start:
      # A sensitive header on the same line (also after `redact_diagnostic`
      # joins wrapped lines) ends the cookie value, as a sensitive header
      # line does after a wrapped cookie value, so that header is kept and
      # parsed with its own rules (a request `Cookie:` gets the request
      # attribute bounds) and a second pass reproduces the first.
      inline_hdr_at = _find_inline_sensitive_header(text, start, end)
      while inline_hdr_at != -1:
        # A request cookie keeps an inline header whose value a first pass
        # masked when a path its bounds redact follows on the line, and a
        # cookie keeps one whose value a line separator ends before a plain
        # pair that goes on with the cookie list.
        kept_hm = _INLINE_SENSITIVE_HDR_RE.search(text, inline_hdr_at, end)
        if kept_hm is None or not (
            (
                header == "cookie"
                and _redacted_inline_header_before_cookie_path(
                    text, kept_hm.end(), hdr_stop, cookie_path_memo
                )
            )
            or (
                not closer
                and _inline_header_before_uni_sep_cookie_pair(
                    text,
                    kept_hm.end(),
                    hdr_stop,
                    uni_pair_memo,
                    set_cookie=header == "set-cookie",
                    next_line_limit=uni_next_limit,
                    base_indent=base_indent,
                )
            )
        ):
          break
        inline_hdr_at = _find_inline_sensitive_header(text, kept_hm.end(), end)
      if inline_hdr_at == -1:
        pass
      elif (
          allow_wrapped_value
          and not clamped_by_nul
          and _inline_cookie_cut_can_wait(
              text,
              start,
              end,
              inline_hdr_at,
              hdr_stop,
              closer,
              outer_closer,
              ctx.http_block_eol,
              unclosed_after_sep,
              set_cookie=header == "set-cookie",
              base_indent=base_indent,
              limit=next_nul,
              fold_memo=fold_memos[header == "set-cookie"],
              curl_cache=ctx.char_cache,
          )
      ):
        # A wrapped line may still continue the cookie list after the
        # inline header (`sid=a; X-Api-Key: k` then `; session=b`); scan for
        # one as without that header. The value is cut before that header
        # either way, and the loop top keeps the longer scan once the
        # header's own value is known.
        deferred_cut = inline_hdr_at
        cut_snap = ctx.snapshot()
        end = hdr_stop
      else:
        hm_cut = _INLINE_SENSITIVE_HDR_RE.search(text, inline_hdr_at, end)
        end = inline_hdr_at
        if hm_cut is not None:
          if allow_wrapped_value and not clamped_by_nul:
            cut_at_once = inline_hdr_at
          fold_hdr_at, fold_base_indent = hm_cut.start(), base_indent
          ck_inline_cut_at = hm_cut.start()
          # A cookie header at a cut goes on with that chain of cuts.
          ck_inline_cut_cookie = (
              ck_inline_cut_cookie and after_ck_inline_cut
          ) or header == "cookie"
          ck_inline_cut_set_cookie = (
              ck_inline_cut_set_cookie and after_ck_inline_cut
          ) or header == "set-cookie"
          ck_inline_cut_folded = False
          ck_cut_hdr_at = hm_cut.start()
          ck_cut_hdr_set_cookie = header == "set-cookie"
          ck_cut_hdr_wrapped = wrapped_empty_header and not (
              _starts_own_line(text, match_start)
              and _starts_with_cookie_pair(text, start, hm_cut.start())
          )
    elif strict_row_wrap and wrapped_empty_header and end == hdr_stop:
      # A wrapped value line that ends in a sensitive header name whose value
      # is on the next line (`X-Api-Key:` then `theme= light X-Api-Key:`)
      # ends before that name, which starts a header of its own and keeps
      # that next line. A next line that may run on past itself (`; Path=/`,
      # `Secure`, `a=1!Cookie:`), or a line after it that may, leaves the
      # name in this value (see `_inline_header_chain_runs_on`). When only
      # the line after a next line that is neither (`S3cr...` before
      # `Secure`) may run on, the name stays only if this value takes in
      # that next line: a value that ends on this line anyway would leave
      # the name's value out of both values, so the cut applies then (see
      # where cuts apply below). If that next line ends in such a name of
      # its own, the cut applies then only when the chain of such lines
      # cuts cleanly (see `_inline_header_chain_cuts_cleanly`).
      line_cut = _wrapped_line_inline_header_cut(
          text, start, end, next_nul
      )
      if line_cut > start and not _inline_header_chain_runs_on(
          text, hdr_stop, next_nul, chain_memo
      ):
        end = line_cut
        wrap_hdr_at = line_cut
        while wrap_hdr_at < hdr_stop and (
            text[wrap_hdr_at] in ";," or _is_horiz_ws(text[wrap_hdr_at])
        ):
          wrap_hdr_at += 1
        fold_hdr_at, fold_base_indent = wrap_hdr_at, base_indent
        if after_ck_inline_cut or after_ck_cut:
          # A header at a cut of a cookie value, also one that waited (see
          # the deferred cut), hands that cut on to the header at this cut,
          # after whose value the cookie list may go on (`k2` and then
          # `; c=1`), so that value takes in such a line (see
          # `cut_list_line` in the wrapped loop below).
          if not after_ck_inline_cut:
            ck_inline_cut_cookie = not ck_cut_hdr_set_cookie
            ck_inline_cut_set_cookie = ck_cut_hdr_set_cookie
          ck_inline_cut_at = wrap_hdr_at
          ck_inline_cut_folded = True
      elif (
          line_cut > start
          and not _next_line_may_run_on(text, hdr_stop, next_nul)
          and (
              not _next_line_ends_in_inline_header_name(
                  text, hdr_stop, next_nul
              )
              or _inline_header_chain_cuts_cleanly(
                  text, hdr_stop, next_nul, clean_chain_memo
              )
          )
      ):
        wrap_cut = line_cut
        wrap_cut_stop = hdr_stop
        wrap_snap = ctx.snapshot()
    rejected_scheme_wrap = False
    if allow_wrapped_value and not clamped_by_nul and end == hdr_stop:
      cont_delims = (
          ";"
          if header == "cookie"
          else ";,"
          if header == "set-cookie"
          else ",;"
          if header in ("authorization", "proxy-authorization")
          else ""
      )
      is_auth_hdr = header in ("authorization", "proxy-authorization")
      is_cookie_hdr = header in ("cookie", "set-cookie")
      auth_scheme = _extract_auth_scheme(text, start, end) if is_auth_hdr else ""
      auth_eq_scanned_to = start
      auth_has_eq = False
      start_line_stop = -1
      cur_line_start = ctx.line_start
      cur_line_end = end
      cur_hdr_stop = hdr_stop
      consumed_scheme_cred = False
      wrapped_mid_token = False
      wrapped_delim_eol = False
      prev_whole_cookie_line = False
      # A value line that ends in a sensitive header name glued to the value
      # before it (`theme= light!X-Api-Key:`) keeps that name's value, the
      # next line, as a cookie line does, unless that line may run on past
      # itself or ends in a header name of its own.
      glued_value_wrap = bool(
          wrapped_empty_header
          and end == hdr_stop
          and _wrapped_line_ends_in_glued_header_name(text, start, end)
          and not _next_line_may_run_on(text, hdr_stop, next_nul)
          and not _next_line_ends_in_inline_header_name(
              text, hdr_stop, next_nul
          )
      )
      prev_follow_cred_wrap = bool(
          wrapped_empty_status_before_cred
          or (
              wrapped_empty_header
              and (
                  _is_bare_secret_label_line(text, start, end)
                  or _is_bare_auth_scheme_line(text, start, end)
              )
          )
          or glued_value_wrap
          or (
              wrapped_empty_header
              and not strict_row_wrap
              and (
                  _line_starts_follow_word_phrase(text, start, end)
                  or (
                      end - start >= 2
                      and text[start] in "\"'"
                      and text[end - 1] == text[start]
                  )
                  or (
                      _is_colon_secret_label_prefix(text, start, end)
                      and not _is_colon_secret_label_line(
                          text, start, end, allow_list_or_quote_prefix=True
                      )
                  )
                  or _is_row_status_line_followed_by_cred(
                      text,
                      start,
                      end,
                      next_nul,
                      base_indent,
                      header,
                      header_re,
                      closer=closer,
                      earlier_starts=earlier_starts,
                      earlier_ends=earlier_ends,
                      cookie_semicolon_strict=is_cookie_hdr,
                  )
              )
          )
      )
      # That header keeps the forced absorb of the lines after it, as the
      # cookie span would have, so the joined second pass adds nothing.
      absorb_next_line_rd = rd_sib_force
      saw_secret_label_wrap = bool(
          wrapped_empty_header
          and (
              _is_colon_secret_label_line(
                  text, start, end, allow_list_or_quote_prefix=True
              )
              or _is_bare_auth_scheme_line(text, start, end)
          )
      )
      next_line_absorb_cache: dict[tuple[int, int, bool], bool] = {}
      rd_tail_idemp_cache: dict[tuple[int, int, int, bool, str], bool] = {}
      row_cont_cache: dict[tuple[int, int, bool, bool, bool], bool] = {}
      status_step_cache: dict[tuple[int, int, bool, bool], tuple[int, int]] = {}

      def _cached_row_unindented_header_cont(
          s_pos: int,
          e_pos: int,
          after_scheme: bool = False,
          after_secret_label: bool = False,
          defer_colon_secret_label: bool = False,
      ) -> bool:
        rk = (
            s_pos,
            e_pos,
            after_scheme,
            after_secret_label,
            defer_colon_secret_label,
        )
        rv = row_cont_cache.get(rk)
        if rv is not None:
          return rv
        rv = _is_row_unindented_header_cont(
            text,
            s_pos,
            e_pos,
            header,
            after_scheme=after_scheme,
            after_secret_label=after_secret_label,
            defer_colon_secret_label=defer_colon_secret_label,
            closer=closer,
        )
        row_cont_cache[rk] = rv
        return rv
      param_in_dquote = False
      param_q_scanned_to = start
      hdr_secret_tokens_list: list[str] = []
      hdr_secret_tokens_seen: set[str] = set()
      hdr_secret_tokens_cache: tuple[str, ...] = ()
      hdr_secrets_truncated_cache = False
      hdr_secret_tokens_end = start
      hdr_secret_seg_count = 0
      hdr_secret_initialized = False

      def _get_hdr_secret_tokens(upto: int | None = None) -> tuple[str, ...]:
        nonlocal hdr_secret_tokens_cache, hdr_secrets_truncated_cache, hdr_secret_tokens_end, hdr_secret_seg_count, hdr_secret_initialized
        target_end = end if upto is None else max(end, upto)
        if hdr_secrets_truncated_cache:
          return hdr_secret_tokens_cache
        if hdr_secret_initialized and target_end <= hdr_secret_tokens_end:
          return hdr_secret_tokens_cache
        max_scan_end = start + 2048
        if not hdr_secret_initialized:
          l1_extract_end = target_end
          if (
              allow_safe_kv_clamp
              and not clamped_by_nul
              and not nul_bounds
              and header not in ("cookie", "set-cookie")
              and hdr_stop > start
          ):
            l1_end_cand = min(target_end, hdr_stop)
            # The bounds of a cookie value that this header cut hold here as
            # for the mask (see below), so flags and attributes of that
            # cookie that the mask keeps (`[REDACTED]; Path=/; Secure`) are
            # not read as this header's secrets either.
            clamped_l1 = _clamp_already_redacted_header_before_safe_kv(
                text,
                start,
                l1_end_cand,
                closer=closer,
                header=header,
                line_start=hdr_line_start,
                match_start=match_start,
                open_enclosers=hdr_open_enclosers,
                cookie_cut=after_ck_cut,
                cookie_cut_set_cookie=ck_cut_hdr_set_cookie,
                cookie_cut_raw=ck_cut_hdr_raw,
                kept_tails=kept_tails,
            )
            if clamped_l1 < l1_end_cand:
              l1_extract_end = clamped_l1
          hdr_secret_seg_count, hdr_secrets_truncated_cache = (
              _extract_header_secret_tokens_into(
                  text,
                  start,
                  l1_extract_end,
                  header=header,
                  tokens=hdr_secret_tokens_list,
                  seen=hdr_secret_tokens_seen,
                  seg_count=0,
                  is_continuation=False,
                  max_scan_end=max_scan_end,
              )
          )
          if (
              not hdr_secrets_truncated_cache
              and l1_extract_end < target_end
              and target_end > hdr_stop
          ):
            hdr_secret_seg_count, chunk_trunc = (
                _extract_header_secret_tokens_into(
                    text,
                    hdr_stop,
                    target_end,
                    header=header,
                    tokens=hdr_secret_tokens_list,
                    seen=hdr_secret_tokens_seen,
                    seg_count=hdr_secret_seg_count,
                    is_continuation=True,
                    max_scan_end=max_scan_end,
                )
            )
            if chunk_trunc:
              hdr_secrets_truncated_cache = True
          hdr_secret_initialized = True
        else:
          hdr_secret_seg_count, chunk_trunc = (
              _extract_header_secret_tokens_into(
                  text,
                  hdr_secret_tokens_end,
                  target_end,
                  header=header,
                  tokens=hdr_secret_tokens_list,
                  seen=hdr_secret_tokens_seen,
                  seg_count=hdr_secret_seg_count,
                  is_continuation=True,
                  max_scan_end=max_scan_end,
              )
          )
          if chunk_trunc:
            hdr_secrets_truncated_cache = True
        hdr_secret_tokens_end = min(target_end, max_scan_end)
        hdr_secret_tokens_cache = tuple(hdr_secret_tokens_list)
        return hdr_secret_tokens_cache

      def _get_hdr_secrets_truncated(upto: int | None = None) -> bool:
        _get_hdr_secret_tokens(upto)
        return hdr_secrets_truncated_cache

      def _is_lead_delim_unsafe_diag(
          at_pos: int, line_limit: int, nul_limit: int
      ) -> bool:
        after_d = at_pos
        while after_d < line_limit and (
            text[after_d] in ",;" or _is_horiz_ws(text[after_d])
        ):
          after_d += 1
        if after_d >= line_limit:
          return False
        d_kv = _match_diag_kv_prefix(text, after_d, line_limit, closer)
        if (
            is_cookie_hdr
            and text[at_pos] == ","
            and (
                (
                    d_kv is not None
                    and d_kv not in _DIAG_STOP_KEYS
                    and d_kv not in _SET_COOKIE_ATTR_SHAPES
                )
                or _is_spaced_cookie_pair_at(text, after_d, line_limit)
                or _is_unsafe_request_cookie_attr_lead_line(
                    after_d, line_limit
                )
            )
        ):
          # A comma-led cookie pair (`, session=abc`, `, session= abc`) or
          # request cookie attribute outside the request bounds
          # (`, Max-Age=123456`) continues the wrapped cookie value instead
          # of ending the header.
          return True
        if is_cookie_hdr and _is_unsafe_spaced_diag_field(
            text,
            after_d,
            line_limit,
            nul_limit,
            closer,
            secret_tokens=_get_hdr_secret_tokens(),
            secrets_truncated=_get_hdr_secrets_truncated(),
        ):
          # So does a diagnostic field with whitespace around its `=` that
          # is not a safe stop line (`; session_id = abc`, `; status = 403;
          # session=abc`), as the same field without that whitespace does.
          return True
        if d_kv in _DIAG_STOP_KEYS and (
            (
                header == "cookie"
                and text[at_pos] == ","
                and (
                    not _is_safe_cookie_comma_diag_tail(
                        text,
                        after_d,
                        line_limit,
                        closer,
                        secret_tokens=_get_hdr_secret_tokens(),
                        secrets_truncated=_get_hdr_secrets_truncated(),
                    )
                    or _has_following_obs_fold(text, line_limit)
                )
            )
            or not _is_safe_wrapped_diag_stop_line(
                text,
                after_d,
                nul_limit,
                closer,
                allow_quoted_msg=True,
                earlier_starts=earlier_starts,
                earlier_ends=earlier_ends,
                secret_tokens=_get_hdr_secret_tokens(),
                secrets_truncated=_get_hdr_secrets_truncated(),
                cookie_semicolon_strict=is_cookie_hdr,
                request_cookie=header == "cookie",
            )
        ):
          return True
        # In a cookie header, a later stop key with whitespace around its
        # `=` counts as well (`; Secure status = 403; session=abc`).
        return _line_has_unsafe_diag_stop_tail(
            text,
            after_d,
            nul_limit,
            closer,
            earlier_starts=earlier_starts,
            earlier_ends=earlier_ends,
            secret_tokens=_get_hdr_secret_tokens(),
            secrets_truncated=_get_hdr_secrets_truncated(),
            cookie_semicolon_strict=is_cookie_hdr,
            spaced_keys=is_cookie_hdr,
            request_cookie=header == "cookie",
        )

      def _cached_is_safe_cookie_attr_only_line(
          line_s: int, line_e: int, *, flag_led: bool = True
      ) -> bool:
        if not _starts_with_cookie_attr_or_flag_name(text, line_s, line_e):
          return False
        ck_sc = header == "set-cookie"
        ck_key = (line_s, line_e, ck_sc) if flag_led else (
            line_s, line_e, ck_sc, 4
        )
        cached_ck = cookie_attr_line_cache.get(ck_key)
        if cached_ck is not None:
          return cached_ck
        res_ck = _is_safe_cookie_attr_only_line(
            text, line_s, line_e, set_cookie=ck_sc, flag_led=flag_led
        )
        if len(cookie_attr_line_cache) < 4096:
          cookie_attr_line_cache[ck_key] = res_ck
        return res_ck

      def _is_unsafe_request_cookie_attr_lead_line(
          line_s: int, line_e: int
      ) -> bool:
        """True when a request `Cookie` continuation line starts with a
        value-bounded attribute name in any letter case (`Max-Age=123456`,
        `MAX-AGE=123456`, `SameSite=...`, `VERSION=...`) whose line fails the
        request attribute bounds, so it stays inside the cookie span. Only
        canonical names pass those bounds. Non-root `Path=` lines are handled
        by the diagnostic stop-line checks; a separate `Domain=` line keeps its
        existing line handling. Leading `;`/`,` and spaces are skipped first
        (`;Max-Age=\u0661`)."""
        if header != "cookie":
          return False
        while line_s < line_e and (
            text[line_s] in ";," or _is_horiz_ws(text[line_s])
        ):
          line_s += 1
        m_attr = _DIAG_KV_KEY_RE.match(text, line_s, min(line_e, line_s + 65))
        if (
            m_attr is None
            or m_attr.group(1).lower() not in _REQ_COOKIE_VALUE_ATTR_LEADS
        ):
          return False
        return not _cached_is_safe_cookie_attr_only_line(line_s, line_e)

      def _is_unsafe_cookie_attr_lead_line(line_s: int, line_e: int) -> bool:
        """Like `_is_unsafe_request_cookie_attr_lead_line`, plus `Set-Cookie`
        lines led by any attribute name (case-insensitive) whose line fails
        attribute validation (`Max-Age=` with non-ASCII digits). The value of
        such a line is redacted, so a later pass sees `Max-Age=[REDACTED]`,
        which this check also matches. On the row path a trailing `;`/`,`
        only ends the line (`SameSite=Lax;`). Leading `;`/`,` and spaces are
        skipped first."""
        if header != "set-cookie":
          return _is_unsafe_request_cookie_attr_lead_line(line_s, line_e)
        while line_s < line_e and (
            text[line_s] in ";," or _is_horiz_ws(text[line_s])
        ):
          line_s += 1
        m_attr = _DIAG_KV_KEY_RE.match(text, line_s, min(line_e, line_s + 65))
        if (
            m_attr is None
            or m_attr.group(1).lower() not in _SET_COOKIE_ATTR_SHAPES
        ):
          return False
        v_e = line_e
        while (
            strict_row_wrap
            and v_e > line_s
            and (text[v_e - 1] in ";," or _is_horiz_ws(text[v_e - 1]))
        ):
          v_e -= 1
        return not _cached_is_safe_cookie_attr_only_line(line_s, v_e)

      def _is_unsafe_delimited_cookie_attr_or_flag_line(
          line_s: int, line_e: int
      ) -> bool:
        """True when `text[line_s:line_e]` starts with an optional leading
        `;`/`,` delimiter followed by a delimited cookie flag (`Secure; ...`,
        `HttpOnly, ...`, `Partitioned;\\t...`) or cookie attribute
        (`SameSite=Lax; ...`, `Domain=example.com; ...`, etc.) with non-empty
        trailing content that fails safe-attribute-only validation. Cookie
        flags that only whitespace parts from such a segment or from a pair
        count as delimited (`Secure Domain = example.com; ...`; see
        `_ws_parted_cookie_flags_end`), and validation starts at that
        segment. Fails closed on >1024-byte lines in O(1) via bounded
        leading-segment scan."""
        if line_e <= line_s:
          return False
        ck_key = (line_s, line_e, header == "set-cookie", 1)
        cached_u = cookie_attr_line_cache.get(ck_key)
        if cached_u is not None:
          return cached_u

        def _store(val: bool) -> bool:
          if len(cookie_attr_line_cache) < 4096:
            cookie_attr_line_cache[ck_key] = val
          return val

        p_s = line_s
        lead_delim = False
        while p_s < line_e and (text[p_s] in ";," or _is_horiz_ws(text[p_s])):
          lead_delim = lead_delim or text[p_s] in ";,"
          p_s += 1
        if p_s >= line_e:
          return _store(False)
        ws_seg = _ws_parted_cookie_flags_end(text, p_s, line_e)
        if ws_seg != -1:
          p_s = ws_seg
        scan_lim = min(line_e, p_s + 1024)
        delim_pos = -1
        for dp in range(p_s, scan_lim):
          if text[dp] in ";,":
            delim_pos = dp
            break
        if delim_pos == -1:
          if ws_seg != -1:
            # One segment after the flags, with no delimiter on the line
            # (`; Secure session=...`, `; Secure Max-Age = 123456`), goes on
            # with the cookie list unless it is a safe attribute (`; Secure
            # Path=/`). A masked value there (`; Secure session=[REDACTED]`)
            # goes on too, so a pair after it is redacted as after a raw one.
            # So does a segment longer than 1024 bytes without its trailing
            # whitespace, as `_is_safe_cookie_attr_only_line` passes none.
            x_e = line_e
            while x_e > p_s and _is_horiz_ws(text[x_e - 1]):
              x_e -= 1
            if x_e - p_s > 1024:
              return _store(True)
            return _store(not _cached_is_safe_cookie_attr_only_line(p_s, x_e))
          if scan_lim >= line_e:
            return _store(False)
          x_e = line_e
          while x_e > scan_lim and _is_horiz_ws(text[x_e - 1]):
            x_e -= 1
          if x_e <= scan_lim:
            return _store(False)
          # The bounded window ended before any delimiter while content
          # continues past it. Fail closed when the line opens with one or
          # more cookie flags padded by horizontal whitespace up to the window
          # end (`Secure` + padding + `HttpOnly` + padding + `; otp=...`) or
          # with a known cookie attribute prefix (`Domain=<over-long value>;
          # otp=...`), since a delimiter and secret may follow. Prose such as
          # `Secure connection failed ...` has a non-flag word after the flag
          # inside the window and stays preserved. A line or paragraph
          # separator (U+2028, U+2029) pads a flag as whitespace does.
          w_s = p_s
          saw_flag = False
          while True:
            f_e = w_s
            while (
                f_e < scan_lim
                and text[f_e] != "="
                and not _is_horiz_ws(text[f_e])
                and text[f_e] not in "\u2028\u2029"
            ):
              f_e += 1
            w_e = f_e
            while w_e < scan_lim and (
                _is_horiz_ws(text[w_e]) or text[w_e] in "\u2028\u2029"
            ):
              w_e += 1
            lead_low = text[w_s:f_e].lower()
            if w_e >= scan_lim:
              return _store(
                  (saw_flag and f_e >= scan_lim)
                  or lead_low in _SET_COOKIE_FLAG_ATTRS
                  or lead_low in _SET_COOKIE_ATTR_SHAPES
              )
            if text[w_e] == "=" or lead_low not in _SET_COOKIE_FLAG_ATTRS:
              return _store(
                  text[w_e] == "=" and lead_low in _SET_COOKIE_ATTR_SHAPES
              )
            saw_flag = True
            w_s = w_e
        t_e = line_e
        while t_e > delim_pos + 1 and _is_horiz_ws(text[t_e - 1]):
          t_e -= 1
        # A lone flag or attribute with only a trailing delimiter (`Secure;`)
        # ends the line on the row path. `redact_diagnostic` joins lines with
        # spaces, so it treats the kept delimiter as unsafe, like the
        # multi-flag form below. Flags that whitespace parts from the segment
        # before that delimiter (`Secure theme=dark;`) are judged by that
        # segment below, as with no delimiter, so a pair there goes on with
        # the cookie list as it does after `Secure;`. A run of flags and
        # attributes that only whitespace parts (`SameSite=Lax Secure;`) is
        # judged below too, as the same run with `;` between them is.
        if (
            strict_row_wrap
            and ws_seg == -1
            and t_e <= delim_pos + 1
            and not (text[delim_pos] == "," and header == "set-cookie")
            and not _ws_parted_cookie_attr_run_kind(
                text, p_s, delim_pos, set_cookie=header == "set-cookie"
            )
        ):
          return _store(False)
        b_s = p_s
        while b_s < delim_pos and _is_horiz_ws(text[b_s]):
          b_s += 1
        # A line or paragraph separator may come before the delimiter, as in
        # `_starts_delimited_cookie_attr_or_flag` (`Secure`, U+2028, `;
        # session=...`).
        b_e = delim_pos
        while b_e > b_s and (
            _is_horiz_ws(text[b_e - 1]) or text[b_e - 1] in "\u2028\u2029"
        ):
          b_e -= 1
        if b_s >= b_e:
          return _store(False)
        # `_ws_parted_cookie_flags_end` has already read a segment after
        # flags that whitespace parts from it.
        eq_idx = text.find("=", b_s, b_e)
        if ws_seg == -1 and eq_idx == -1:
          if text[b_s:b_e].lower() not in _SET_COOKIE_FLAG_ATTRS:
            return _store(False)
        elif ws_seg == -1:
          name_clean = text[b_s:eq_idx].strip(" \t\r\n")
          val_clean = text[eq_idx + 1 : b_e].strip(" \t\r\n")
          if (
              not name_clean
              or not val_clean
              or name_clean.lower() not in _SET_COOKIE_ATTR_SHAPES
          ):
            return _store(False)
        # On the row path a trailing `;`/`,` only ends the line (`Secure;
        # HttpOnly;`); it does not open an empty segment, so validate the body
        # before it. `redact_diagnostic` joins lines with spaces, which would
        # turn a kept trailing delimiter into a new segment on a later pass,
        # so it keeps treating such lines as unsafe. In `Set-Cookie` a
        # trailing `,` starts the next folded cookie entry, so it is kept and
        # the line fails validation (`Secure; HttpOnly,` + `user_id=...`).
        s_e = t_e
        while (
            strict_row_wrap
            and s_e > delim_pos
            and (
                text[s_e - 1] == ";"
                or (text[s_e - 1] == "," and header != "set-cookie")
                or _is_horiz_ws(text[s_e - 1])
            )
        ):
          s_e -= 1
        # On the row path, after a leading `;` or `,`, a run of flags and
        # attributes that only whitespace parts may start with an attribute
        # (`; SameSite=Lax Secure;`), as the same run with `;` between them
        # may. `redact_diagnostic`, which joins the lines, still reads such a
        # run as that attribute with a value that whitespace parts.
        if s_e > p_s and _cached_is_safe_cookie_attr_only_line(
            p_s, s_e, flag_led=not (lead_delim and strict_row_wrap)
        ):
          return _store(False)
        if s_e > p_s and s_e - p_s <= 1024 and "[REDACTED" in text[p_s:s_e]:
          all_safe_or_red = True
          sg_s = p_s
          sg_cnt = 0
          while True:
            semi_i = text.find(";", sg_s, s_e)
            sg_e = s_e if semi_i == -1 else semi_i
            a_s = sg_s
            while a_s < sg_e and _is_horiz_ws(text[a_s]):
              a_s += 1
            a_e = sg_e
            while a_e > a_s and _is_horiz_ws(text[a_e - 1]):
              a_e -= 1
            if a_s >= a_e:
              all_safe_or_red = False
              break
            sg_cnt += 1
            if sg_cnt > 32:
              all_safe_or_red = False
              break
            if not (
                _cached_is_safe_cookie_attr_only_line(a_s, a_e)
                or _is_already_redacted_cookie_segment(
                    text[a_s:a_e],
                    set_cookie=(header == "set-cookie"),
                    is_attribute=True,
                )[0]
            ):
              all_safe_or_red = False
              break
            if semi_i == -1:
              break
            sg_s = semi_i + 1
          if all_safe_or_red and sg_cnt > 0:
            # A list line that is masked already ends the value, unless the
            # next line goes on with a pair that is not masked.
            nl_brk = _ONE_LINE_BREAK_RE.match(text, line_e)
            return _store(
                strict_row_wrap
                and lead_delim
                and nl_brk is not None
                and text.startswith((";", ","), nl_brk.end())
                and _DELIM_THEN_UNMASKED_PAIR_RE.search(
                    text, nl_brk.end(), _line_stop(text, nl_brk.end())
                )
                is not None
            )
        return _store(True)

      def _is_trailing_delim_cookie_attr_or_flag_line(
          line_s: int, line_e: int, *, request_bounds: bool = False
      ) -> bool:
        """True when `text[line_s:line_e]` is a cookie flag or attribute line
        terminated by a trailing `;` or `,` (e.g. `Secure;`, `HttpOnly,`,
        `SameSite=Lax;`, `SameSite=Lax,`, `Domain=example.com;`). With
        `request_bounds`, every attribute must also be within the request
        `Cookie` bounds (`Path=/`, `Max-Age=3600`), so `Path=/v1;` fails.
        On the row path, after a leading `;` or `,`, a run of flags and
        attributes that only whitespace parts may start with an attribute
        (`; SameSite=Lax Secure;`), as the same run with `;` between them
        may."""
        if line_e <= line_s:
          return False
        ck_key = (line_s, line_e, not request_bounds, 2)
        cached_t = cookie_attr_line_cache.get(ck_key)
        if cached_t is not None:
          return cached_t

        def _store(val: bool) -> bool:
          if len(cookie_attr_line_cache) < 4096:
            cookie_attr_line_cache[ck_key] = val
          return val

        t_e = line_e
        while t_e > line_s and _is_horiz_ws(text[t_e - 1]):
          t_e -= 1
        if t_e <= line_s or text[t_e - 1] not in ";,":
          return _store(False)
        body_e = t_e - 1
        while body_e > line_s and (
            text[body_e - 1] in ";," or _is_horiz_ws(text[body_e - 1])
        ):
          body_e -= 1
        p_s = line_s
        lead_delim = False
        while p_s < body_e and (text[p_s] in ";," or _is_horiz_ws(text[p_s])):
          lead_delim = lead_delim or text[p_s] in ";,"
          p_s += 1
        if p_s >= body_e or body_e - p_s > 1024:
          return _store(False)
        return _store(
            _is_safe_cookie_attr_only_line(
                text,
                p_s,
                body_e,
                set_cookie=not request_bounds,
                flag_led=not (lead_delim and strict_row_wrap),
            )
        )

      def _ends_with_unsafe_cookie_attr(line_s: int, line_e: int) -> bool:
        """True when the last `;` field of `text[line_s:line_e]` is a cookie
        attribute whose value is outside the request bounds
        (`Path=/billing/123456`, `Max-Age=123456`). A flag line after such a
        value is taken into it, so the value stays redacted. A value that is
        only a redaction marker (`Path=[REDACTED]`) does not count, so a later
        pass keeps the result. Nor does one whose parts after a `,` are each
        only a marker or a pair with one (`Domain=example.com, [REDACTED]`,
        `Max-Age=5, a=[REDACTED], b=[REDACTED]`) when the part before them
        is a marker or a value this header keeps readable: an earlier pass
        redacted the wrapped value up to there and kept the flag line. Text
        glued to a marker (`Path=[REDACTED]/billing/123456`) counts as any
        other value. A trailing `;` only closes that field. After a `;`, a
        field that holds a run of flags and attributes that only whitespace
        parts (`SameSite=Lax Secure`, `Secure Max-Age=123456`; see
        `_ws_parted_cookie_attr_run_scan`) is judged by the last of them, as
        the same run with `;` between them is. Fails closed when that field
        is longer than 1024 characters."""
        if line_e <= line_s:
          return False
        lim = max(line_s, line_e - 1024)
        while line_e > lim and (
            text[line_e - 1] == ";" or _is_horiz_ws(text[line_e - 1])
        ):
          line_e -= 1
        if line_e <= lim:
          return lim > line_s
        semi = text.rfind(";", lim, line_e)
        if semi == -1 and lim > line_s:
          return True
        f_s = line_s if semi == -1 else semi + 1
        if semi != -1:
          run_kind, run_last = _ws_parted_cookie_attr_run_scan(
              text, f_s, line_e, set_cookie=header == "set-cookie"
          )
          if run_kind:
            f_s = run_last
        eq_i = text.find("=", f_s, line_e)
        if eq_i == -1:
          return False
        name_low = _strip_horiz_ws(text[f_s:eq_i]).lower()
        if name_low not in _SET_COOKIE_ATTR_SHAPES:
          return False
        val_u = _strip_horiz_ws(text[eq_i + 1 : line_e])
        if val_u == REDACTED:
          return False
        parts = val_u.split(",")
        keep = len(parts)
        while keep > 1:
          part_u = _strip_horiz_ws(parts[keep - 1])
          part_eq = part_u.find("=")
          if part_u != REDACTED and not (
              part_eq > 0 and _strip_horiz_ws(part_u[part_eq + 1 :]) == REDACTED
          ):
            break
          keep -= 1
        if keep < len(parts):
          head_u = _strip_horiz_ws(",".join(parts[:keep]))
          return head_u != REDACTED and not _is_valid_set_cookie_attr(
              name_low, head_u, set_cookie=header == "set-cookie"
          )
        return not _is_valid_set_cookie_attr(name_low, val_u, set_cookie=False)

      def _is_leading_delim_safe_cookie_attr_line(
          line_s: int, line_e: int
      ) -> bool:
        """True when `text[line_s:line_e]` starts with `;` or `,` followed by
        validated safe cookie attributes/flags (e.g. `; Path=/; HttpOnly`,
        `; Secure; HttpOnly`, `, Secure; HttpOnly`, `, Secure`), or runs of
        them that only whitespace parts and that a flag leads, or on the row
        path an attribute too (`; SameSite=Lax Secure`), as the same runs
        with `;` between them."""
        if line_e <= line_s or text[line_s] not in ";,":
          return False
        ck_key = (line_s, line_e, header == "set-cookie", 3)
        cached_l = cookie_attr_line_cache.get(ck_key)
        if cached_l is not None:
          return cached_l
        p_s = line_s
        while p_s < line_e and (text[p_s] in ";," or _is_horiz_ws(text[p_s])):
          p_s += 1
        s_e = line_e
        while (
            strict_row_wrap
            and s_e > p_s
            and (
                text[s_e - 1] == ";"
                or (text[s_e - 1] == "," and header != "set-cookie")
                or _is_horiz_ws(text[s_e - 1])
            )
        ):
          s_e -= 1
        res_l = p_s < s_e and _cached_is_safe_cookie_attr_only_line(
            p_s, s_e, flag_led=not strict_row_wrap
        )
        if len(cookie_attr_line_cache) < 4096:
          cookie_attr_line_cache[ck_key] = res_l
        return res_l

      def _is_lead_delim_unsafe_cookie_attr_line(
          line_s: int, line_e: int
      ) -> bool:
        """True when `text[line_s:line_e]` starts with `;` or `,` and then a
        cookie attribute whose value fails this header's attribute bounds
        (`; Path=/billing/123456` or `; Max-Age=123456` in a request
        `Cookie`). A value that is only a redaction marker
        (`; Path=[REDACTED]`) does not count, so a later pass keeps the
        result. A value longer than 1024 characters counts."""
        if line_e <= line_s or text[line_s] not in ";,":
          return False
        p_s = line_s
        while p_s < line_e and (text[p_s] in ";," or _is_horiz_ws(text[p_s])):
          p_s += 1
        eq_i = text.find("=", p_s, min(line_e, p_s + 32))
        if eq_i == -1:
          return False
        name_low = _strip_horiz_ws(text[p_s:eq_i]).lower()
        if name_low not in _SET_COOKIE_ATTR_SHAPES:
          return False
        f_e = text.find(";", eq_i, line_e)
        if f_e == -1:
          f_e = line_e
        if f_e - eq_i > 1025:
          return True
        val = _strip_horiz_ws(text[eq_i + 1 : f_e])
        return (
            bool(val)
            and _EXACT_REDACTED_VALUE_RE.fullmatch(val) is None
            and not _is_valid_set_cookie_attr(
                name_low, val, set_cookie=header == "set-cookie"
            )
        )

      def _is_unmatched_trailing_closer(
          tok_s: int,
          tok_e: int,
          tok_end_k: int,
          line_cs: int,
          line_end_pos: int,
          *,
          in_dquote_open: bool = False,
      ) -> bool:
        """True when `text[tok_e:tok_end_k]` is an unmatched closing bracket
        (`)]}>` + optional `,`/`;`) or an unmatched EOL trailing quote (`"`/`'`
        + optional `,`/`;`) that Pass 2 would absorb onto Line 1."""
        if tok_e >= tok_end_k:
          return False
        if is_cookie_hdr and ";" in text[tok_e:tok_end_k]:
          return False
        if _is_unmatched_closing_wrapper(
            text,
            tok_e,
            tok_end_k,
            hdr_line_start,
            match_start,
            open_enclosers=(
                frozenset()
                if (strict_row_wrap and is_cookie_hdr and tok_end_k == line_end_pos)
                else hdr_open_enclosers
            ),
        ):
          return True
        if tok_end_k != line_end_pos:
          return False
        first_q = ""
        for qi in range(tok_e, tok_end_k):
          qch = text[qi]
          if qch not in "\"',;":
            return False
          if not first_q and qch in "\"'":
            first_q = qch
        if not first_q:
          return False
        if closer and (
            first_q in closer or text.startswith(closer, tok_e, next_nul)
        ):
          return False
        if start < end and text[start] == first_q:
          return False
        if tok_s < tok_e and text[tok_s] == first_q:
          return False
        if first_q == '"' and in_dquote_open:
          return False
        if not strict_row_wrap and (
            (first_q == '"' and hdr_seg_dq_open)
            or (first_q == "'" and hdr_seg_sq_open)
        ):
          return False
        if text.find(first_q, line_cs, tok_e) != -1:
          return False
        return True

      def _is_auth_scheme_colon_line(pos: int, ln_e: int) -> bool:
        """True when `text[pos:ln_e]` starts with a bare or colon-delimited
        HTTP auth scheme (e.g. `Bearer:`, `Bearer: <secret>`, `Basic: ...`)."""
        if _is_bare_auth_scheme_line(text, pos, ln_e):
          return True
        col_i = pos
        while col_i < ln_e and (text[col_i].isalnum() or text[col_i] == "-"):
          col_i += 1
        if col_i > pos and col_i < ln_e and text[col_i] == ":":
          sch = text[pos:col_i]
          return (
              sch.lower() in _ROW_KNOWN_AUTH_SCHEMES
              or _is_known_http_auth_scheme(sch)
          )
        return False

      def _is_indented_log_or_sibling_header(ob_nl: int) -> tuple[bool, bool]:
        """For an indented line starting at `ob_nl`, returns
        `(is_blank, is_log_or_sibling)` where `is_log_or_sibling` is True when
        the line is a log-prefix line or non-auth-scheme sibling HTTP header
        (never bare or valued auth schemes such as `Bearer:` or `Basic:`)."""
        ws_p = ob_nl
        while ws_p < next_nul and _is_horiz_ws(text[ws_p]):
          ws_p += 1
        if ws_p >= next_nul or text[ws_p] in "\r\n":
          return True, False
        if _LOG_PREFIX_LINE_RE.match(text, ws_p, next_nul) is not None:
          return False, True
        ln_e = min(_line_stop(text, ws_p), next_nul)
        if _is_auth_scheme_colon_line(ws_p, ln_e):
          return False, False
        return False, _is_sibling_http_header_line(
            text, ws_p, next_nul, ws_p - ob_nl, base_indent, header_re
        )

      req_cookie_tail_cache: dict[int, bool] = {}
      req_cookie_tail_line_cache: dict[int, tuple[int, int, int]] = {}

      def _req_cookie_tail_line(t_p: int) -> tuple[int, int, int]:
        """Classifies the line starting at `t_p` once as `(kind, line_end,
        lead_end)` for `_req_cookie_tail_has_unsafe_attr`: kind 0 is a blank,
        indented, log or sibling-header line, 1 a diagnostic-stop, flag or
        attribute line within the request bounds, 2 one holding an attribute
        outside them or led by one in any letter case (`MAX-AGE=123456`,
        `Version=1`), and 3 any other line."""
        cached_l = req_cookie_tail_line_cache.get(t_p)
        if cached_l is not None:
          return cached_l
        t_e = min(_line_stop(text, t_p), next_nul)
        f_p = t_p
        while f_p < t_e and (text[f_p] in ";," or _is_horiz_ws(text[f_p])):
          f_p += 1
        f_e = f_p
        while f_e < t_e and text[f_e] not in "=;," and not _is_horiz_ws(
            text[f_e]
        ):
          f_e += 1
        if (
            text[t_p] in "\r\n"
            or _is_horiz_ws(text[t_p])
            or _LOG_PREFIX_LINE_RE.match(text, t_p, next_nul) is not None
            or _is_sibling_http_header_line(
                text, t_p, next_nul, 0, base_indent, header_re
            )
        ):
          kind = 0
        elif _is_unsafe_request_cookie_attr_lead_line(f_p, t_e):
          kind = 2
        elif not (
            (
                f_e < t_e
                and text[f_e] == "="
                and _is_request_cookie_attr_name(text[f_p:f_e])
            )
            or text[f_p:f_e].lower() in _SET_COOKIE_FLAG_ATTRS
            or _match_diag_kv_prefix(text, t_p, t_e, closer)
            in _DIAG_STOP_KEYS
        ):
          kind = 3
        elif _has_unsafe_request_cookie_attr_field(text, t_p, t_e):
          kind = 2
        else:
          kind = 1
        res_l = (kind, t_e, f_e)
        req_cookie_tail_line_cache[t_p] = res_l
        return res_l

      def _req_cookie_tail_has_unsafe_attr(after_pos: int) -> bool:
        """For a request `Cookie` header, True when the run of unindented
        diagnostic-stop or cookie-attribute lines after the line ending at
        `after_pos` holds a cookie attribute outside the request bounds
        (`status=200\\nPath=/billing/123456`, `status=200\\nVersion=1`). The
        run stops at a blank, indented, sibling-header, log or other line, is
        bounded to 512 chars, and fails closed when that bound is reached
        mid-run (a line that ends the run, such as long prose, does not count
        against it)."""
        if header != "cookie":
          return False
        cached_t = req_cookie_tail_cache.get(after_pos)
        if cached_t is not None:
          return cached_t
        res_t = False
        t_p = after_pos
        budget_end = -1
        while True:
          while t_p < next_nul and _is_horiz_ws(text[t_p]):
            t_p += 1
          if t_p >= next_nul or text[t_p] not in "\r\n":
            break
          t_p = (
              t_p + 2
              if (
                  text[t_p] == "\r"
                  and t_p + 1 < next_nul
                  and text[t_p + 1] == "\n"
              )
              else t_p + 1
          )
          if t_p >= next_nul:
            break
          kind_t, t_e, f_e = _req_cookie_tail_line(t_p)
          if kind_t == 0:
            break
          if budget_end < 0:
            budget_end = min(next_nul, t_p + 512)
          # A line lead that is cut off by the bounded window while the line
          # continues fails closed.
          if t_e > budget_end and f_e >= budget_end:
            res_t = True
            break
          if kind_t == 3:
            break
          if t_e > budget_end or kind_t == 2:
            res_t = True
            break
          t_p = t_e
        req_cookie_tail_cache[after_pos] = res_t
        return res_t

      req_cookie_run_cache: dict[int, bool] = {}

      def _req_cookie_run_has_unsafe_attr(after_pos: int) -> bool:
        """Like `_req_cookie_tail_has_unsafe_attr`, for a stop line on the
        row path, but looks at no more than the next 16 lines and is False
        when the run goes on past them, so a long run of safe diagnostic
        lines after a request cookie stays readable. A line count, unlike a
        character count, does not change when a later pass shortens a
        line."""
        if header != "cookie":
          return False
        cached_r = req_cookie_run_cache.get(after_pos)
        if cached_r is not None:
          return cached_r
        res_r = False
        r_p = after_pos
        for _ in range(16):
          while r_p < next_nul and _is_horiz_ws(text[r_p]):
            r_p += 1
          if r_p >= next_nul or text[r_p] not in "\r\n":
            break
          r_p += (
              2
              if (
                  text[r_p] == "\r"
                  and r_p + 1 < next_nul
                  and text[r_p + 1] == "\n"
              )
              else 1
          )
          if r_p >= next_nul:
            break
          kind_r, r_p, _ = _req_cookie_tail_line(r_p)
          if kind_r != 1:
            res_r = kind_r == 2
            break
        req_cookie_run_cache[after_pos] = res_r
        return res_r

      def _next_line_absorbs_on_row_pass2_scan(
          after_pos: int, secret_upto: int
      ) -> bool:
        chain_keys: list[tuple[int, int, bool]] = []
        cur_after = after_pos

        def _finish(key: tuple[int, int, bool], res: bool) -> bool:
          next_line_absorb_cache[key] = res
          for ck in chain_keys:
            next_line_absorb_cache[ck] = res
          return res

        while True:
          static_key = (cur_after, -1, False)
          cached = next_line_absorb_cache.get(static_key)
          if cached is not None:
            for ck in chain_keys:
              next_line_absorb_cache[ck] = cached
            return cached
          ob_p = cur_after
          while ob_p < next_nul and _is_horiz_ws(text[ob_p]):
            ob_p += 1
          if ob_p >= next_nul or text[ob_p] not in "\r\n":
            return _finish(static_key, False)
          ob_nl = (
              ob_p + 2
              if (
                  text[ob_p] == "\r"
                  and ob_p + 1 < next_nul
                  and text[ob_p + 1] == "\n"
              )
              else ob_p + 1
          )
          if ob_nl >= next_nul or text[ob_nl] in "\r\n":
            return _finish(static_key, False)
          if _is_horiz_ws(text[ob_nl]):
            # Whitespace-only lines and indented log/sibling-header lines are
            # not obs-fold continuations.
            is_blank_i, is_log_or_sib_i = _is_indented_log_or_sibling_header(
                ob_nl
            )
            return _finish(static_key, not is_blank_i and not is_log_or_sib_i)
          nl_end = min(_line_stop(text, ob_nl), next_nul)
          if _is_sibling_http_header_line(
              text, ob_nl, next_nul, 0, base_indent, header_re
          ):
            return _finish(static_key, False)
          if _LOG_PREFIX_LINE_RE.match(text, ob_nl, next_nul) is not None:
            return _finish(static_key, False)
          if (
              not is_cookie_hdr
              and _strip_horiz_ws(text[ob_nl:nl_end]) in _ARROW_OP_TOKENS
              and _has_following_nonblank_line(text, nl_end, next_nul)
          ):
            return _finish(static_key, True)
          if is_cookie_hdr and _is_unsafe_delimited_cookie_attr_or_flag_line(
              ob_nl, nl_end
          ):
            return _finish(static_key, True)
          if is_cookie_hdr and _is_leading_delim_safe_cookie_attr_line(
              ob_nl, nl_end
          ):
            chain_keys.append(static_key)
            cur_after = nl_end
            continue
          if text[ob_nl] in ",;":
            cur_secrets = _get_hdr_secret_tokens(secret_upto)
            cur_trunc = _get_hdr_secrets_truncated(secret_upto)
            ld_key = (cur_after, len(cur_secrets), cur_trunc)
            cached_ld = next_line_absorb_cache.get(ld_key)
            if cached_ld is not None:
              for ck in chain_keys:
                next_line_absorb_cache[ck] = cached_ld
              return cached_ld
            # A row keeps its lines, so a second pass sees the redaction
            # marker where a first pass masked a value on this line. The
            # marker holds no secret, so its word does not count as an echo
            # of the header's secret here.
            res_ld = _is_row_lead_delim_cred_line(
                text,
                ob_nl,
                nl_end,
                next_nul,
                header,
                closer=closer,
                earlier_starts=earlier_starts,
                earlier_ends=earlier_ends,
                secret_tokens=(
                    [t for t in cur_secrets if t.casefold() != "redacted"]
                    if strict_row_wrap
                    else cur_secrets
                ),
                secrets_truncated=cur_trunc,
            )
            if (
                not res_ld
                and is_cookie_hdr
                and _starts_with_ws_parted_cookie_flags(text, ob_nl, nl_end)
            ):
              # A line led by cookie flags that only whitespace parts from
              # more text (`; Secure SameSite=Lax`) is taken in when the
              # line after it is, so that line decides, as after a line of
              # safe attributes. One whose flags come before a word and a
              # cookie pair (`; Secure x session=...`) is taken in itself,
              # as right after the cookie value.
              ld_comma = header == "set-cookie" and text[ob_nl] == ","
              ld_s = ob_nl
              while ld_s < nl_end and (
                  text[ld_s] in ";," or _is_horiz_ws(text[ld_s])
              ):
                ld_s += 1
              if (
                  text[ob_nl] == ";" or ld_comma
              ) and _lead_delim_cookie_line_goes_on(
                  text,
                  ld_s,
                  nl_end,
                  set_cookie=header == "set-cookie",
                  lead_comma=ld_comma,
              ):
                return _finish(ld_key, True)
              chain_keys.append(ld_key)
              cur_after = nl_end
              continue
            return _finish(ld_key, res_ld)
          if (
              not is_cookie_hdr
              and ob_nl + 1 < nl_end
              and text[ob_nl] in "*+>|:"
              and _is_horiz_ws(text[ob_nl + 1])
          ):
            li_p = ob_nl + 1
            while li_p < nl_end and _is_horiz_ws(text[li_p]):
              li_p += 1
            if _match_diag_kv_prefix(text, li_p, next_nul, closer) in _DIAG_STOP_KEYS:
              cur_secrets = _get_hdr_secret_tokens(secret_upto)
              cur_trunc = _get_hdr_secrets_truncated(secret_upto)
              li_key = (cur_after, len(cur_secrets), cur_trunc)
              cached_li = next_line_absorb_cache.get(li_key)
              if cached_li is not None:
                for ck in chain_keys:
                  next_line_absorb_cache[ck] = cached_li
                return cached_li
              res_li = not _is_safe_wrapped_diag_stop_line(
                  text,
                  li_p,
                  next_nul,
                  closer,
                  allow_quoted_msg=True,
                  allow_extended_keys=True,
                  earlier_starts=earlier_starts,
                  earlier_ends=earlier_ends,
                  secret_tokens=cur_secrets,
                  secrets_truncated=cur_trunc,
              )
              if res_li:
                return _finish(li_key, True)
              chain_keys.append(li_key)
              cur_after = nl_end
              continue
          nl_kv = _match_diag_kv_prefix(text, ob_nl, next_nul, closer)
          if nl_kv in _DIAG_STOP_KEYS:
            cur_secrets = _get_hdr_secret_tokens(secret_upto)
            cur_trunc = _get_hdr_secrets_truncated(secret_upto)
            kv_key = (
                cur_after,
                len(cur_secrets),
                cur_trunc,
            )
            cached_kv = next_line_absorb_cache.get(kv_key)
            if cached_kv is not None:
              for ck in chain_keys:
                next_line_absorb_cache[ck] = cached_kv
              return cached_kv
            res_kv = not _is_safe_wrapped_diag_stop_line(
                text,
                ob_nl,
                next_nul,
                closer,
                allow_quoted_msg=True,
                earlier_starts=earlier_starts,
                earlier_ends=earlier_ends,
                secret_tokens=cur_secrets,
                secrets_truncated=cur_trunc,
                cookie_semicolon_strict=is_cookie_hdr,
                request_cookie=header == "cookie",
            )
            if not res_kv and is_cookie_hdr:
              # That check ends at a line or paragraph separator, but a list
              # item after one there (`status=403`, U+2028, `; otp=...`) is
              # part of the cookie value.
              rest_at, rest_end = _text_after_line_sep(text, ob_nl, nl_end)
              res_kv = (
                  rest_at != -1
                  and text[rest_at] in ";,"
                  and not _is_cookie_flag_or_attr_run(text, rest_at, rest_end)
                  and _DELIM_THEN_UNMASKED_PAIR_RE.search(
                      text, rest_at, rest_end
                  )
                  is not None
              )
            if res_kv or (
                header == "cookie"
                and nl_kv == "path"
                and _is_cookie_path_attr_at(text, ob_nl, next_nul)
                and not _cached_is_safe_cookie_attr_only_line(ob_nl, nl_end)
            ):
              return _finish(kv_key, True)
            # On the row path a `Path=/,` line is looked through like
            # `Path=/`, matching the trailing-delimiter chaining below.
            if is_cookie_hdr and not (
                nl_kv == "path"
                and (
                    _cached_is_safe_cookie_attr_only_line(ob_nl, nl_end)
                    or (
                        strict_row_wrap
                        and _is_trailing_delim_cookie_attr_or_flag_line(
                            ob_nl, nl_end
                        )
                    )
                )
            ):
              return _finish(kv_key, _req_cookie_tail_has_unsafe_attr(nl_end))
            chain_keys.append(kv_key)
            cur_after = nl_end
            continue
          if (
              strict_row_wrap
              and is_cookie_hdr
              and _SPACED_DIAG_KEY_RE.match(text, ob_nl, nl_end) is not None
          ):
            cur_secrets = _get_hdr_secret_tokens(secret_upto)
            cur_trunc = _get_hdr_secrets_truncated(secret_upto)
            if _is_safe_spaced_diag_stop_line(
                text,
                ob_nl,
                next_nul,
                closer,
                secret_tokens=cur_secrets,
                secrets_truncated=cur_trunc,
            ):
              # A diagnostic line with whitespace around `=` (`status = 403`)
              # is looked through, so a run of them ends the cookie value
              # only when the line after the run is not taken into it.
              chain_keys.append((cur_after, len(cur_secrets), cur_trunc))
              cur_after = nl_end
              continue
          is_status_prefix = _is_colon_secret_label_prefix(
              text, ob_nl, nl_end
          ) and not _is_colon_secret_label_line(
              text, ob_nl, nl_end, allow_list_or_quote_prefix=True
          )
          if is_status_prefix:
            cur_secrets = _get_hdr_secret_tokens(secret_upto)
            cur_trunc = _get_hdr_secrets_truncated(secret_upto)
            st_key = (cur_after, len(cur_secrets), cur_trunc)
            cached_st = next_line_absorb_cache.get(st_key)
            if cached_st is not None:
              for ck in chain_keys:
                next_line_absorb_cache[ck] = cached_st
              return cached_st
            res_st = (
                _cached_row_unindented_header_cont(
                    ob_nl,
                    nl_end,
                    defer_colon_secret_label=_has_following_nonblank_line(
                        text, nl_end, next_nul
                    ),
                )
                or _is_row_status_line_followed_by_cred(
                    text,
                    ob_nl,
                    nl_end,
                    next_nul,
                    base_indent,
                    header,
                    header_re,
                    closer=closer,
                    earlier_starts=earlier_starts,
                    earlier_ends=earlier_ends,
                    cookie_semicolon_strict=is_cookie_hdr,
                    step_cache=status_step_cache,
                    row_cont_fn=_cached_row_unindented_header_cont,
                    secret_tokens=cur_secrets,
                    secrets_truncated=cur_trunc,
                )
            )
            return _finish(st_key, res_st)
          if is_cookie_hdr and _cached_is_safe_cookie_attr_only_line(
              ob_nl, nl_end
          ):
            chain_keys.append(static_key)
            cur_after = nl_end
            continue
          res_cont = _cached_row_unindented_header_cont(
              ob_nl,
              nl_end,
              defer_colon_secret_label=_has_following_nonblank_line(
                  text, nl_end, next_nul
              ),
          )
          if res_cont:
            return _finish(static_key, True)
          cur_secrets = _get_hdr_secret_tokens(secret_upto)
          cur_trunc = _get_hdr_secrets_truncated(secret_upto)
          dyn_key = (cur_after, len(cur_secrets), cur_trunc)
          cached_dyn = next_line_absorb_cache.get(dyn_key)
          if cached_dyn is not None:
            for ck in chain_keys:
              next_line_absorb_cache[ck] = cached_dyn
            return cached_dyn
          res_dyn = _is_row_secret_label_followed_by_cred(
              text,
              ob_nl,
              nl_end,
              next_nul,
              base_indent,
              header,
              header_re,
              closer=closer,
              earlier_starts=earlier_starts,
              earlier_ends=earlier_ends,
              secret_tokens=cur_secrets,
              secrets_truncated=cur_trunc,
              cookie_semicolon_strict=is_cookie_hdr,
          ) or _line_has_unsafe_diag_stop_tail(
              text,
              ob_nl,
              next_nul,
              closer,
              earlier_starts=earlier_starts,
              earlier_ends=earlier_ends,
              secret_tokens=cur_secrets,
              secrets_truncated=cur_trunc,
              cookie_semicolon_strict=is_cookie_hdr,
          )
          if (
              not res_dyn
              and strict_row_wrap
              and is_cookie_hdr
              and _is_trailing_delim_cookie_attr_or_flag_line(ob_nl, nl_end)
          ):
            # The row path keeps `Secure; HttpOnly;` lines readable, so one
            # that is not absorbed itself is looked through like a safe
            # attribute line, unless the value before it is an attribute
            # outside the request bounds (`Path=/billing/123456;`). The line
            # is taken into that value then, in either flag order.
            lf_lo = max(start, cur_after - 1025)
            lf_s = max(
                text.rfind("\n", lf_lo, cur_after),
                text.rfind("\r", lf_lo, cur_after),
            )
            if _is_trailing_delim_cookie_attr_or_flag_line(
                ob_nl, nl_end, request_bounds=True
            ) and _ends_with_unsafe_cookie_attr(
                lf_lo if lf_s == -1 else lf_s + 1, cur_after
            ):
              return _finish(dyn_key, True)
            chain_keys.append(dyn_key)
            cur_after = nl_end
            continue
          if (
              not res_dyn
              and is_cookie_hdr
              and _starts_with_ws_parted_cookie_flags(text, ob_nl, nl_end)
          ):
            # So is a line of cookie flags that only whitespace parts from
            # more text (`Secure SameSite=Lax`), as one led by `;` above.
            chain_keys.append(dyn_key)
            cur_after = nl_end
            continue
          return _finish(dyn_key, res_dyn)

      def _next_line_absorbs_on_row_pass2(
          after_pos: int, secret_upto: int
      ) -> bool:
        """`_next_line_absorbs_on_row_pass2_scan`, but a result that a scan
        cached for the line end `after_pos` is read first, without the line
        checks. A result that depends on the header secrets is read only
        once those up to `secret_upto` are extracted, under the key the scan
        would look up, so a line end that an earlier scan walked past is
        not checked again and the result is the scan's."""
        cached = next_line_absorb_cache.get((after_pos, -1, False))
        if cached is None and (
            hdr_secrets_truncated_cache
            or (
                hdr_secret_initialized
                and max(end, secret_upto) <= hdr_secret_tokens_end
            )
        ):
          cached = next_line_absorb_cache.get(
              (
                  after_pos,
                  len(hdr_secret_tokens_cache),
                  hdr_secrets_truncated_cache,
              )
          )
        if cached is not None:
          return cached
        return _next_line_absorbs_on_row_pass2_scan(after_pos, secret_upto)

      def _row_value_ends_before_http_line(
          after_pos: int, secret_upto: int
      ) -> bool:
        """For a line of cookie flags or attributes that ends at `after_pos`
        in a cookie value on the row path, True when an HTTP status line
        follows (see `_http_status_line_after`) and the lines after it are
        not taken into the value, also after stop lines (`status=403`), or
        are lines of the cookie list that `;` or `,` leads (`; otp=...`).
        `http_list_run` then gets the start and end of those lines, and where
        a sensitive header name that ends them starts, or -1. The loop top
        masks those lines as items of the list, so that the status line stays
        and a second pass reads the same lines. Any other line that the value
        takes in (`abc123`, or, with no stop lines before it, a list that ends
        in a sensitive header name) keeps the status line in the value. So
        does a list that this value
        would mask only a part of when it ended here: one with a line or
        paragraph separator (U+2028, U+2029) in it, or one with a line that
        folds under this header after it (`  X-Api-Key: ...`, see
        `_deeper_line_follows`), which may take in the lines after it.
        `kept_tails` gets the stop lines after a list that comes right after
        the status line."""
        nonlocal http_list_run
        http_end = _http_status_line_after(text, after_pos, next_nul)
        if http_end == -1:
          return False
        # A line with a protocol (`HTTP/1.1 401 Unauthorized`) is a status
        # line also before an indented line, unless a list line comes after
        # that.
        line_at = max(
            after_pos,
            text.rfind("\n", after_pos, http_end) + 1,
            text.rfind("\r", after_pos, http_end) + 1,
        )
        line_memo = (
            list_line_memo
            if _HTTP_PROTO_PREFIX_RE.match(text, line_at, http_end) is not None
            else None
        )
        brk = http_end
        after_stop_lines = False
        run_end, run_hdr = _cut_cookie_list_run_end(
            text,
            brk,
            next_nul,
            base_indent,
            cookie=header == "cookie",
            set_cookie=header == "set-cookie",
        )
        if run_end == -1:
          if _next_line_absorbs_on_row_pass2(brk, secret_upto):
            return False
          flags_end = _delim_flag_line_end(text, brk, next_nul)
          if flags_end == -1:
            return False
          if (
              line_memo is None
              and header == "cookie"
              and text[brk:flags_end].lstrip().startswith(",")
              and "[REDACTED]" not in text[brk:flags_end]
          ):
            # A `,` does not end a request cookie pair, so the value would go
            # on over that flag line (`, Path=/`) to the lines after it. A
            # line that an earlier pass masked as items of the list
            # (`, [REDACTED]; b=[REDACTED]`) stays as that pass left it.
            return False
          brk, run_end, run_hdr = _stop_lines_then_cut_list_run(
              text,
              brk,
              next_nul,
              base_indent,
              closer,
              cookie=header == "cookie",
              set_cookie=header == "set-cookie",
              earlier_starts=earlier_starts,
              earlier_ends=earlier_ends,
              secret_tokens=_get_hdr_secret_tokens(secret_upto),
              secrets_truncated=_get_hdr_secrets_truncated(secret_upto),
          )
          if run_end == -1:
            return not _deeper_line_follows(
                text, http_end, next_nul, base_indent, line_memo
            )
          after_stop_lines = True
        elif _line_sep_follows(
            text, run_end, next_nul
        ) or (
            _deeper_line_follows(
                text, run_end, next_nul, base_indent, line_memo
            )
            or _delim_flag_line_end(text, run_end, next_nul) == -1
        ):
          return False
        run_at = brk + (2 if text.startswith("\r\n", brk, next_nul) else 1)
        while run_at < run_end and _is_horiz_ws(text[run_at]):
          run_at += 1
        if (
            run_at >= run_end
            or text[run_at] not in ";,"
            or (run_hdr != -1 and not after_stop_lines)
            or closer
            or pend_h != -1
            or deferred_cut != -1
            or wrap_cut != -1
            or ck_cut_at != -1
            or _cut_list_run_masks_header(text, run_at, run_end)
            or (
                not after_stop_lines
                and _next_line_absorbs_on_row_pass2(run_end, secret_upto)
            )
        ):
          return False
        if after_stop_lines:
          # The value would end at the first of those stop lines, so it could
          # not take in the list after them. The list is masked up to its
          # end, also past a line or paragraph separator, or up to a sensitive
          # header name that ends it.
          if run_hdr == -1:
            run_end, run_hdr = _cut_list_run_past_line_seps(
                text,
                run_end,
                next_nul,
                base_indent,
                cookie=header == "cookie",
                set_cookie=header == "set-cookie",
            )
        else:
          brk = run_end
          while brk < next_nul and _is_horiz_ws(text[brk]):
            brk += 1
          tail_end = _stop_lines_end(text, brk, next_nul, closer)
          if tail_end != brk:
            # The value could take in those stop lines with the list, and
            # they may repeat a value of it (`msg="bad abc123"`).
            kept_tails.append((brk, tail_end))
        http_list_run = (run_at, run_end, run_hdr)
        return True

      flag_run_step_cache: dict[tuple[int, int, bool], int] = {}

      def _row_flag_line_run_step(cur_after: int, secret_upto: int) -> int:
        """One step of `_row_flag_line_run_continues` from the line end
        `cur_after`: -2 when the next line would be taken into the cookie
        value, -1 when the run stops before it, else the end of that next
        line, which is a diagnostic-stop or flag line of the run."""
        if _next_line_absorbs_on_row_pass2(cur_after, secret_upto):
          return -2
        ob_p = cur_after
        while ob_p < next_nul and _is_horiz_ws(text[ob_p]):
          ob_p += 1
        if ob_p >= next_nul or text[ob_p] not in "\r\n":
          return -1
        ob_nl = (
            ob_p + 2
            if (
                text[ob_p] == "\r"
                and ob_p + 1 < next_nul
                and text[ob_p + 1] == "\n"
            )
            else ob_p + 1
        )
        if (
            ob_nl >= next_nul
            or text[ob_nl] in "\r\n"
            or _is_horiz_ws(text[ob_nl])
        ):
          return -1
        nl_end = min(_line_stop(text, ob_nl), next_nul)
        if not (
            _match_diag_kv_prefix(text, ob_nl, next_nul, closer)
            in _DIAG_STOP_KEYS
            or _is_trailing_delim_cookie_attr_or_flag_line(
                ob_nl, nl_end, request_bounds=True
            )
            or (
                header == "set-cookie"
                and _is_trailing_delim_cookie_attr_or_flag_line(
                    ob_nl, nl_end
                )
            )
        ):
          return -1
        return nl_end

      def _row_flag_line_run_continues(
          after_pos: int, secret_upto: int
      ) -> bool:
        """For a flag line that ends at `after_pos` on the row path, True when
        a later line would be taken into the cookie value: the next line, or
        one after a run of diagnostic-stop or flag lines (`status=200` and
        then `; session=...`). On a `Set-Cookie` header a flag line of the
        run may hold an attribute valid there only (`Max-Age=123456;`).
        Looks at no more than 16 lines and is True when all of them are such
        lines, so a longer run fails closed. Once the header secrets up to
        `secret_upto` are extracted, each step is cached per line end and
        secret set, so the calls for the lines of a long run share their
        steps and the cache never changes when the secrets are extracted."""
        cur_after = after_pos
        for _ in range(16):
          step_key = None
          step = None
          if hdr_secrets_truncated_cache or (
              hdr_secret_initialized
              and max(end, secret_upto) <= hdr_secret_tokens_end
          ):
            step_key = (
                cur_after,
                len(hdr_secret_tokens_cache),
                hdr_secrets_truncated_cache,
            )
            step = flag_run_step_cache.get(step_key)
          if step is None:
            step = _row_flag_line_run_step(cur_after, secret_upto)
            if step_key is not None:
              flag_run_step_cache[step_key] = step
          if step < 0:
            return step == -2
          cur_after = step
        return True

      attr_run_flag_cache: dict[tuple[int, int, bool], bool] = {}

      def _row_attr_lines_reach_flag_run(
          after_pos: int, secret_upto: int
      ) -> bool:
        """For a safe attribute line that ends at `after_pos` on the row path,
        True when the safe attribute lines after it lead to a flag line that
        the row flag-line run takes into the value (`Max-Age=5`, then
        `Secure; HttpOnly;`, `status=200` and `; session=...`), so the
        attribute line is taken in as well. Results are cached per line
        end, so a long run of attribute lines is walked once."""
        cur_secrets = _get_hdr_secret_tokens(secret_upto)
        cur_trunc = _get_hdr_secrets_truncated(secret_upto)
        chain_keys: list[tuple[int, int, bool]] = []
        cur_after = after_pos
        res = False
        while True:
          ar_key = (cur_after, len(cur_secrets), cur_trunc)
          cached = attr_run_flag_cache.get(ar_key)
          if cached is not None:
            res = cached
            break
          chain_keys.append(ar_key)
          ob_p = cur_after
          while ob_p < next_nul and _is_horiz_ws(text[ob_p]):
            ob_p += 1
          if ob_p >= next_nul or text[ob_p] not in "\r\n":
            break
          ob_nl = (
              ob_p + 2
              if (
                  text[ob_p] == "\r"
                  and ob_p + 1 < next_nul
                  and text[ob_p + 1] == "\n"
              )
              else ob_p + 1
          )
          if (
              ob_nl >= next_nul
              or text[ob_nl] in "\r\n"
              or _is_horiz_ws(text[ob_nl])
          ):
            break
          nl_end = min(_line_stop(text, ob_nl), next_nul)
          if _cached_is_safe_cookie_attr_only_line(ob_nl, nl_end):
            cur_after = nl_end
            continue
          res = (
              _is_trailing_delim_cookie_attr_or_flag_line(
                  ob_nl, nl_end, request_bounds=True
              )
              or (
                  header == "set-cookie"
                  and _is_trailing_delim_cookie_attr_or_flag_line(
                      ob_nl, nl_end
                  )
              )
          ) and _row_flag_line_run_continues(nl_end, secret_upto)
          break
        for ck in chain_keys:
          attr_run_flag_cache[ck] = res
        return res

      eq_arrow_cont_cache: dict[tuple[int, int, bool], bool] = {}

      def _has_following_eq_arrow_cont_from(
          after_pos: int, secret_upto: int
      ) -> bool:
        """Iteratively checks in O(N) amortized time whether the lines after
        `after_pos` (chaining across consecutive safe `_DIAG_STOP_KEYS` lines)
        end in an absorbable secret continuation, including
        `after_secret_label=True` tokens such as `SECRET` or `Bearer sec`."""
        cur_secrets = _get_hdr_secret_tokens(secret_upto)
        cur_trunc = _get_hdr_secrets_truncated(secret_upto)
        chain_keys: list[tuple[int, int, bool]] = []
        cur_after = after_pos

        def _done(res: bool) -> bool:
          for ck in chain_keys:
            eq_arrow_cont_cache[ck] = res
          return res

        while True:
          ck = (cur_after, len(cur_secrets), cur_trunc)
          cached = eq_arrow_cont_cache.get(ck)
          if cached is not None:
            return _done(cached)
          chain_keys.append(ck)
          ob_p = cur_after
          while ob_p < next_nul and _is_horiz_ws(text[ob_p]):
            ob_p += 1
          if ob_p >= next_nul or text[ob_p] not in "\r\n":
            return _done(False)
          ob_nl = (
              ob_p + 2
              if (
                  text[ob_p] == "\r"
                  and ob_p + 1 < next_nul
                  and text[ob_p + 1] == "\n"
              )
              else ob_p + 1
          )
          if ob_nl >= next_nul or text[ob_nl] in "\r\n":
            return _done(False)
          if _is_horiz_ws(text[ob_nl]):
            is_blank_i, is_log_or_sib_i = _is_indented_log_or_sibling_header(
                ob_nl
            )
            return _done(not is_blank_i and not is_log_or_sib_i)
          nxt_e = min(_line_stop(text, ob_nl), next_nul)
          if (
              _is_sibling_http_header_line(
                  text, ob_nl, next_nul, 0, base_indent, header_re
              )
              or _LOG_PREFIX_LINE_RE.match(text, ob_nl, next_nul) is not None
          ):
            return _done(False)
          if _strip_horiz_ws(text[ob_nl:nxt_e]) in _ARROW_OP_TOKENS:
            return _done(True)
          if _match_diag_kv_prefix(text, ob_nl, nxt_e, closer) in _DIAG_STOP_KEYS:
            if not _is_safe_wrapped_diag_stop_line(
                text,
                ob_nl,
                next_nul,
                closer,
                allow_quoted_msg=True,
                earlier_starts=earlier_starts,
                earlier_ends=earlier_ends,
                secret_tokens=cur_secrets,
                secrets_truncated=cur_trunc,
                cookie_semicolon_strict=is_cookie_hdr,
                request_cookie=header == "cookie",
            ):
              return _done(True)
            cur_after = nxt_e
            continue
          return _done(
              _next_line_absorbs_on_row_pass2(cur_after, secret_upto)
              or _cached_row_unindented_header_cont(
                  ob_nl, nxt_e, after_secret_label=True
              )
          )

      def _peer_stop_lines_stay(at: int) -> bool:
        """True when the line whose text starts at `at`, with this header's
        indent, and those after it are peers of this header (see
        `_peer_stop_lines_end_block`), which `kept_tails` then gets."""
        peer_end = _peer_stop_lines_end_block(
            text,
            at,
            next_nul,
            peer_indent,
            closer,
            secret_tokens=_get_hdr_secret_tokens(),
            secrets_truncated=_get_hdr_secrets_truncated(),
        )
        if peer_end == -1:
          return False
        kept_tails.append((at, peer_end))
        return True

      def _joined_stop_lines_stay(at: int) -> bool:
        """True when a second `redact_diagnostic` pass keeps the diagnostic
        lines from `at` on, where this header is the first one after a cookie
        header (see `after_cookie_hdr` and `_joined_tail_is_kept`). A tail
        with no `;` or `,` holds no field that may be a cookie pair, so it is
        not read, and neither is one with only `,` after an inline header,
        where the cookie value that this header cut masks such a pair
        itself."""
        tail = " ".join(
            text[s:e]
            for s, e in _joined_stop_line_bounds(
                text, at, next_nul, closer, line_ends
            )
        )
        if ";" not in tail and (
            "," not in tail or after_ck_cut or after_ck_inline_cut
        ):
          return True
        k = match_start
        while k > 0 and (_is_horiz_ws(text[k - 1]) or text[k - 1] in "\r\n"):
          k -= 1
        delim = text[k - 1] if k > 0 and text[k - 1] in ";," else ""
        key = (after_cookie_hdr, delim, header, tail)
        kept = joined_tail_memo.get(key)
        if kept is None:
          kept = _joined_tail_is_kept(
              after_cookie_hdr == "set-cookie", delim, header, tail
          )
          joined_tail_memo[key] = kept
        return kept

      def _rd_inline_stop_tail_is_idempotent(
          scan_pos: int,
          line_end_pos: int,
          secret_upto: int,
          *,
          strip_list_marker: str = "",
          ignore_hdr_secrets: bool = False,
          spaced_eq: bool = False,
      ) -> bool:
        """True when stopping inline at `scan_pos` on `redact_diagnostic` will
        remain Pass-2 idempotent under `_is_valid_post_diag_kv_tail`. With
        `spaced_eq`, the whitespace around each `=` of the tail is removed
        first (`status = 403`) and the request cookie attribute bounds apply
        on `Set-Cookie` too, as the second-pass cookie clamp does."""
        if strip_list_marker and has_earlier_sens_hdr:
          return False
        if ignore_hdr_secrets:
          cur_secrets: tuple[str, ...] = ()
          cur_trunc = False
        else:
          cur_secrets = _get_hdr_secret_tokens(secret_upto)
          cur_trunc = _get_hdr_secrets_truncated(secret_upto)
        ck = (
            scan_pos,
            line_end_pos,
            len(cur_secrets),
            cur_trunc,
            strip_list_marker,
            spaced_eq,
        )
        cached = rd_tail_idemp_cache.get(ck)
        if cached is not None:
          return cached
        ob_p = line_end_pos
        while ob_p < next_nul and _is_horiz_ws(text[ob_p]):
          ob_p += 1
        if ob_p >= next_nul or text[ob_p] not in "\r\n":
          rd_tail_idemp_cache[ck] = True
          return True
        first_nl = (
            ob_p + 2
            if (
                text[ob_p] == "\r"
                and ob_p + 1 < next_nul
                and text[ob_p + 1] == "\n"
            )
            else ob_p + 1
        )
        if first_nl < next_nul and _is_horiz_ws(text[first_nl]):
          ws_p = first_nl
          while ws_p < next_nul and _is_horiz_ws(text[ws_p]):
            ws_p += 1
          if ws_p < next_nul and text[ws_p] not in "\r\n":
            rd_tail_idemp_cache[ck] = False
            return False
        if (
            header == "cookie"
            and first_nl < next_nul
            and _is_cookie_path_attr_at(text, first_nl, next_nul)
        ):
          p_e = min(_line_stop(text, first_nl), next_nul)
          if not _cached_is_safe_cookie_attr_only_line(first_nl, p_e):
            rd_tail_idemp_cache[ck] = False
            return False

        def _redacted_sibling_preview(
            h_pos: int, h_line_end: int
        ) -> tuple[str, int] | None:
          sp_key = (h_pos, h_line_end, base_indent, closer)
          if sp_key in sib_preview_cache:
            cached_sp = sib_preview_cache[sp_key]
            if cached_sp is None:
              return None
            if cached_sp[1] > preview_limit:
              return ("", h_line_end)
            return cached_sp
          m_sh = header_re.match(text, h_pos, h_line_end)
          if m_sh is None:
            sib_preview_cache[sp_key] = None
            return None
          sh_name = m_sh.group(1).lower()
          val_s = m_sh.end()
          while val_s < h_line_end and _is_horiz_ws(text[val_s]):
            val_s += 1
          val_e = h_line_end
          while val_e > val_s and _is_horiz_ws(text[val_e - 1]):
            val_e -= 1
          is_empty_or_bare_scheme = val_s >= val_e or (
              sh_name in ("authorization", "proxy-authorization")
              and _AUTH_SCHEME_ONLY_RE.fullmatch(text[val_s:val_e]) is not None
          )
          if is_empty_or_bare_scheme:
            # A wrapped multi-line sibling sensitive header must be followed by
            # a real non-diagnostic value line; substitute the wrapped value
            # with `[REDACTED]` (preserving any inline trailing diagnostic stop
            # field on that value line) and keep scanning subsequent lines so
            # trailing unsafe lines are never skipped.
            n_brk = h_line_end
            while n_brk < next_nul and _is_horiz_ws(text[n_brk]):
              n_brk += 1
            if n_brk < next_nul and text[n_brk] in "\r\n":
              n_ls = (
                  n_brk + 2
                  if (
                      text[n_brk] == "\r"
                      and n_brk + 1 < next_nul
                      and text[n_brk + 1] == "\n"
                  )
                  else n_brk + 1
              )
              n_cs = n_ls
              while n_cs < next_nul and _is_horiz_ws(text[n_cs]):
                n_cs += 1
              if (
                  n_cs < next_nul
                  and text[n_cs] not in "\r\n"
                  and header_re.match(text, n_cs, next_nul) is None
                  and not _is_sibling_http_header_line(
                      text,
                      n_cs,
                      next_nul,
                      n_cs - n_ls,
                      base_indent,
                      header_re,
                  )
                  and _LOG_PREFIX_LINE_RE.match(text, n_cs, next_nul) is None
                  and _match_diag_kv_prefix(text, n_cs, next_nul, closer)
                  not in _DIAG_STOP_KEYS
              ):
                n_le = min(_line_stop(text, n_cs), next_nul)
                # Check for an inline safe diagnostic stop on the wrapped value
                # line ONLY for bare-scheme Authorization headers (e.g.
                # `Authorization: Token\n<tok> status=401`), since empty headers
                # like `X-Api-Key:\n  tok status=401` absorb the full line.
                inline_kv_pos = -1
                if (
                    sh_name in ("authorization", "proxy-authorization")
                    and val_s < val_e
                ):
                  v_scan = n_cs
                  v_tok_count = 0
                  while v_scan < n_le:
                    lead_bs = 0
                    while (
                        v_scan + lead_bs < n_le
                        and text[v_scan + lead_bs] == "\\"
                    ):
                      lead_bs += 1
                    if (
                        v_scan + lead_bs < n_le
                        and text[v_scan + lead_bs] in "\"'"
                        and lead_bs <= 7
                        and not (
                            closer
                            and text.startswith(closer, v_scan, next_nul)
                        )
                    ):
                      qch = text[v_scan + lead_bs]
                      open_bs = _quote_open_bs_level(lead_bs)
                      q_k = v_scan + lead_bs + 1
                      q_bs = 0
                      closed_q = False
                      while q_k < n_le:
                        qc = text[q_k]
                        if qc == "\\":
                          q_bs += 1
                          q_k += 1
                          continue
                        if qc == qch and _matches_bs_quote_count(q_bs, open_bs):
                          q_k += 1
                          closed_q = True
                          break
                        q_bs = 0
                        q_k += 1
                      v_scan = q_k
                      if not closed_q:
                        break
                    else:
                      in_q = ""
                      in_q_bs = 0
                      bs_run = 0
                      while v_scan < n_le:
                        vc = text[v_scan]
                        if in_q:
                          if vc == "\\":
                            bs_run += 1
                            v_scan += 1
                            continue
                          if vc == in_q and _matches_bs_quote_count(
                              bs_run, in_q_bs
                          ):
                            in_q = ""
                          bs_run = 0
                          v_scan += 1
                          continue
                        if _is_horiz_ws(vc):
                          break
                        if vc == "\\":
                          bs_run += 1
                          v_scan += 1
                          continue
                        eq_p = v_scan - bs_run - 1
                        if (
                            vc in "\"'"
                            and bs_run <= 7
                            and eq_p > n_cs
                            and text[eq_p] == "="
                            and text[eq_p - 1] != "="
                        ):
                          in_q = vc
                          in_q_bs = _quote_open_bs_level(bs_run)
                          bs_run = 0
                          v_scan += 1
                          continue
                        bs_run = 0
                        v_scan += 1
                      if in_q:
                        break
                    v_tok_count += 1
                    while v_scan < n_le and _is_horiz_ws(text[v_scan]):
                      v_scan += 1
                    if v_scan >= n_le:
                      break
                    if (
                        v_tok_count >= 1
                        and _match_diag_kv_prefix(text, v_scan, n_le, closer)
                        in _DIAG_STOP_KEYS
                    ):
                      if _is_safe_diag_kv_line(
                          text,
                          v_scan,
                          n_le,
                          closer,
                          allow_id_keys=True,
                          allow_redacted_val=True,
                          allow_trailing_punct=True,
                          allow_quoted_msg=True,
                          allow_extended_keys=True,
                      ):
                        inline_kv_pos = v_scan
                      break
                res_sp = (
                    (
                        f"{text[h_pos : m_sh.end()]} [REDACTED] {text[inline_kv_pos:n_le]}",
                        n_le,
                    )
                    if inline_kv_pos != -1
                    else (f"{text[h_pos : m_sh.end()]} [REDACTED]", n_le)
                )
                sib_preview_cache[sp_key] = res_sp
                if n_le > preview_limit:
                  return ("", h_line_end)
                return res_sp
            sib_preview_cache[sp_key] = ("", h_line_end)
            return ("", h_line_end)
          res_sp = (f"{text[h_pos : m_sh.end()]} [REDACTED]", h_line_end)
          sib_preview_cache[sp_key] = res_sp
          return res_sp

        # Build a bounded collapsed single-line preview of the post-stop tail,
        # substituting value-bearing sibling sensitive headers with their
        # post-Pass-1 redacted form and continuing through remaining lines so
        # trailing unsafe lines after sibling headers are still validated.
        preview_limit = min(next_nul, scan_pos + 512)
        parts: list[str] = []
        p_cur = scan_pos
        while p_cur < preview_limit:
          if text[p_cur] in "\r\n":
            while p_cur < preview_limit and (
                text[p_cur] in "\r\n" or _is_horiz_ws(text[p_cur])
            ):
              p_cur += 1
            if p_cur >= preview_limit:
              break
            parts.append(" ")
            continue
          ln_s = p_cur
          ln_e = min(_line_stop(text, ln_s), preview_limit)
          if ln_s > scan_pos and strip_list_marker:
            if (
                ln_s + 1 < ln_e
                and text[ln_s] == strip_list_marker
                and _is_horiz_ws(text[ln_s + 1])
            ):
              st_p = ln_s + 1
              while st_p < ln_e and _is_horiz_ws(text[st_p]):
                st_p += 1
              if (
                  st_p < ln_e
                  and _match_diag_kv_prefix(text, st_p, ln_e, closer)
                  in _DIAG_STOP_KEYS
              ):
                ln_s = st_p
              else:
                rd_tail_idemp_cache[ck] = False
                return False
            else:
              rd_tail_idemp_cache[ck] = False
              return False
          if ln_s > scan_pos:
            sh_res = _redacted_sibling_preview(ln_s, ln_e)
            if sh_res is not None:
              sh_prev, sh_next = sh_res
              if not sh_prev:
                rd_tail_idemp_cache[ck] = False
                return False
              parts.append(sh_prev)
              p_cur = sh_next
              continue
            m_lt_in = _SAFE_POST_DIAG_LOG_TAG_RE.match(text, ln_s, ln_e)
            if m_lt_in is not None:
              after_lt = m_lt_in.end()
              while after_lt < ln_e and _is_horiz_ws(text[after_lt]):
                after_lt += 1
              if after_lt < ln_e:
                sh_lt_res = _redacted_sibling_preview(after_lt, ln_e)
                if sh_lt_res is not None:
                  sh_lt_prev, sh_lt_next = sh_lt_res
                  if not sh_lt_prev:
                    rd_tail_idemp_cache[ck] = False
                    return False
                  parts.append(f"{text[ln_s : m_lt_in.end()]} {sh_lt_prev}")
                  p_cur = sh_lt_next
                  continue
          parts.append(text[ln_s:ln_e])
          p_cur = ln_e
        if p_cur < next_nul:
          rd_tail_idemp_cache[ck] = False
          return False
        preview = "".join(parts)
        if spaced_eq:
          preview = _SPACED_EQ_RE.sub("=", preview)
        if (header == "cookie" or spaced_eq) and (
            _has_unsafe_request_cookie_attr_field(preview, 0, len(preview))
        ):
          # Request cookie attribute bounds apply to every field of the
          # bounded tail, including later lines (`status=200\nPath=/\n
          # Path=/billing/123456`), not just the first stop line.
          rd_tail_idemp_cache[ck] = False
          return False
        pvk = (preview, closer, cur_secrets, cur_trunc, is_cookie_hdr)
        res_pv = post_diag_preview_cache.get(pvk)
        if res_pv is None:
          res_pv = _is_valid_post_diag_kv_tail(
              preview,
              0,
              len(preview),
              closer=closer,
              secret_tokens=cur_secrets,
              secrets_truncated=cur_trunc,
              cookie_semicolon_strict=is_cookie_hdr,
          )
          if len(post_diag_preview_cache) < 256:
            post_diag_preview_cache[pvk] = res_pv
        rd_tail_idemp_cache[ck] = res_pv
        return res_pv

      def _next_line_is_safe_rd_diag_stop(
          after_pos: int, secret_upto: int
      ) -> bool:
        """True when the next line after `after_pos` is a safe `_DIAG_STOP_KEYS`
        diagnostic line whose post-stop tail is Pass-2 idempotent."""
        brk_p = after_pos
        while brk_p < next_nul and _is_horiz_ws(text[brk_p]):
          brk_p += 1
        if brk_p >= next_nul or text[brk_p] not in "\r\n":
          return False
        nl_ls = (
            brk_p + 2
            if (
                text[brk_p] == "\r"
                and brk_p + 1 < next_nul
                and text[brk_p + 1] == "\n"
            )
            else brk_p + 1
        )
        nl_cs = nl_ls
        while nl_cs < next_nul and _is_horiz_ws(text[nl_cs]):
          nl_cs += 1
        if (
            nl_cs >= next_nul
            or text[nl_cs] in "\r\n"
            or nl_cs - nl_ls > base_indent
        ):
          return False
        nl_kv = _match_diag_kv_prefix(text, nl_cs, next_nul, closer)
        if nl_kv not in _DIAG_STOP_KEYS:
          return False
        if not _is_safe_wrapped_diag_stop_line(
            text,
            nl_cs,
            next_nul,
            closer,
            allow_quoted_msg=True,
            earlier_starts=earlier_starts,
            earlier_ends=earlier_ends,
            secret_tokens=_get_hdr_secret_tokens(secret_upto),
            secrets_truncated=_get_hdr_secrets_truncated(secret_upto),
            cookie_semicolon_strict=is_cookie_hdr,
            request_cookie=header == "cookie",
        ):
          return False
        nl_le = min(_line_stop(text, nl_cs), next_nul)
        return _rd_inline_stop_tail_is_idempotent(nl_cs, nl_le, secret_upto)

      def _line_echoes_hdr_secret(line_s: int, line_e: int) -> bool:
        """True when `text[line_s:line_e]` echoes any extracted header secret
        (or header secret extraction was truncated)."""
        return _text_echoes_secret_tokens(
            text,
            line_s,
            line_e,
            _get_hdr_secret_tokens(),
            _get_hdr_secrets_truncated(),
        )

      def _is_unsafe_cookie_arrow_flag_line(
          line_cs: int, line_end: int, secret_upto: int
      ) -> bool:
        """True when a line starting with a cookie flag (`Secure`, `HttpOnly`,
        `Partitioned`, etc.) after an arrow-comma wrap either contains a
        non-safe trailing segment or is followed by an absorbable row."""
        if line_cs >= line_end:
          return False
        fl_e = line_cs
        while (
            fl_e < line_end
            and not _is_horiz_ws(text[fl_e])
            and text[fl_e] not in ";,\u2028\u2029"
        ):
          fl_e += 1
        return text[line_cs:fl_e].lower() in _SET_COOKIE_FLAG_ATTRS and (
            not _cached_is_safe_cookie_attr_only_line(line_cs, line_end)
            or _next_line_absorbs_on_row_pass2(line_end, secret_upto)
        )

      if (
          is_cookie_hdr
          and not strict_row_wrap
          and end == hdr_stop
          and end < next_nul
          and end - start <= 512
      ):
        ck_sp = start
        while ck_sp < end:
          while ck_sp < end and not _is_horiz_ws(text[ck_sp]):
            ck_sp += 1
          prev_ck_end = ck_sp
          while ck_sp < end and _is_horiz_ws(text[ck_sp]):
            ck_sp += 1
          if ck_sp >= end:
            break
          if prev_ck_end > start and text[prev_ck_end - 1] in ";,":
            continue
          ck_kv = _match_diag_kv_prefix(text, ck_sp, end, closer)
          if ck_kv in _DIAG_STOP_KEYS and not (
              header == "set-cookie" and ck_kv in _SET_COOKIE_ATTR_SHAPES
          ):
            ck_clamped = _clamp_already_redacted_cookie_before_safe_kv(
                text,
                start,
                end,
                set_cookie=(header == "set-cookie"),
                closer=closer,
                allow_post_diag_tail=True,
            )
            if ck_clamped < end:
              if not _rd_inline_stop_tail_is_idempotent(
                  ck_sp, hdr_stop, ck_clamped, ignore_hdr_secrets=True
              ):
                absorb_next_line_rd = True
            else:
              absorb_next_line_rd = True
            break
      elif (
          wrapped_empty_header
          and not is_cookie_hdr
          and not strict_row_wrap
          and end == hdr_stop
          and end < next_nul
          and _match_diag_kv_prefix(text, start, end, closer) in _DIAG_STOP_KEYS
          and not _next_line_is_safe_rd_diag_stop(hdr_stop, end)
      ):
        absorb_next_line_rd = True
      if (
          not strict_row_wrap
          and not is_cookie_hdr
          and end == hdr_stop
          and end < next_nul
          and (
              _wrapped_line_inline_header_cut(text, start, end, next_nul)
              != -1
              or _wrapped_line_ends_in_glued_header_name(text, start, end)
          )
          and not _next_line_is_safe_rd_diag_stop(hdr_stop, end)
      ):
        # In `redact_diagnostic`, which joins wrapped lines, a value line that
        # ends in a sensitive header name whose value is on the next line
        # (`; theme= light; X-Api-Key:`, or one glued to the value before it,
        # `; a=1!Cookie:`) takes that next line in, since a second pass over
        # the joined text absorbs it anyway.
        absorb_next_line_rd = True
      if (
          rd_cut_empty_took_hdr
          and end == hdr_stop
          and end < next_nul
          and not _next_line_is_safe_rd_diag_stop(hdr_stop, end)
      ):
        # The empty cookie header that took in the header line after it (see
        # above) takes in the lines after that line, as the header line that
        # ends a cookie span does (see the wrapped loop below), since a
        # second pass over the joined text reads them into its value as
        # well.
        absorb_next_line_rd = True

      if (
          allow_safe_kv_clamp
          and not is_cookie_hdr
          and not clamped_by_nul
          and not nul_bounds
          and end == hdr_stop
          and end > start
      ):
        # If Line 1 is already `[REDACTED]` immediately closed by a matched
        # enclosing bracket (e.g. `(Authorization: [REDACTED] ), next_field`),
        # clamp before entering the multi-line wrap loop so Pass 2 does not
        # absorb Line 2+ across the already-closed wrapper.
        cl_p = start
        while cl_p < end and _is_horiz_ws(text[cl_p]):
          cl_p += 1
        if cl_p < end and is_auth_hdr:
          m_cl_sc = _BEARER_BASIC_SCHEME_RE.match(text, cl_p, end)
          if (
              m_cl_sc is not None
              and m_cl_sc.end() < end
              and _is_horiz_ws(text[m_cl_sc.end()])
          ):
            cl_p = m_cl_sc.end()
            while cl_p < end and _is_horiz_ws(text[cl_p]):
              cl_p += 1
        cl_red_end = -1
        if cl_p < end:
          if text[cl_p] in "\"'":
            cl_q = text[cl_p]
            rm_cl = _EXACT_REDACTED_VALUE_RE.match(text, cl_p + 1, end)
            if rm_cl is not None and rm_cl.end() < end and text[rm_cl.end()] == cl_q:
              cl_red_end = rm_cl.end() + 1
          else:
            rm_cl = _EXACT_REDACTED_VALUE_RE.match(text, cl_p, end)
            if rm_cl is not None:
              cl_red_end = rm_cl.end()
        if (
            cl_red_end != -1
            and cl_red_end + 1 < end
            and text[cl_red_end] == "."
            and _is_horiz_ws(text[cl_red_end + 1])
        ):
          cl_red_end += 1
        if cl_red_end != -1 and cl_red_end < end:
          cl_ws = cl_red_end
          while cl_ws < end and _is_horiz_ws(text[cl_ws]):
            cl_ws += 1
          if (
              cl_ws < end
              and text[cl_ws] in _ENCLOSING_BRACKET_OPEN_FOR_CLOSE
              and _has_unclosed_encloser_before(
                  text,
                  hdr_line_start,
                  match_start,
                  text[cl_ws],
                  open_enclosers=hdr_open_enclosers,
              )
          ):
            end = cl_red_end
            cur_line_end = cl_red_end

      while cur_line_end == cur_hdr_stop and cur_line_end < next_nul:
        if ck_cut_at != -1 or comma_cut_at != -1:
          break
        brk = cur_line_end
        while brk < next_nul and _is_horiz_ws(text[brk]):
          brk += 1
        if brk >= next_nul or text[brk] not in "\r\n":
          break
        # Cross strictly one line break (\r\n, \n, or \r); a blank line ends
        # the HTTP header section.
        if text[brk] == "\r" and brk + 1 < next_nul and text[brk + 1] == "\n":
          line_start = brk + 2
        else:
          line_start = brk + 1
        prev_trim_end = cur_line_end
        while prev_trim_end > start and _is_horiz_ws(text[prev_trim_end - 1]):
          prev_trim_end -= 1
        ends_with_delim = bool(
            cont_delims
            and prev_trim_end > start
            and text[prev_trim_end - 1] in cont_delims
            and not (
                is_cookie_hdr
                and _ends_with_cookie_arrow_comma(text, start, prev_trim_end)
            )
        )
        auth_scheme_only = False
        row_after_scheme = False
        commented_scheme = False
        list_prefixed_scheme = False
        list_prefixed_has_comment = False
        if not consumed_scheme_cred:
          consumed_scheme_cred = True
          if is_auth_hdr and not ends_with_delim:
            cur_val_len = prev_trim_end - start
            if 1 <= cur_val_len <= 32:
              cur_val_s = _strip_horiz_ws(text[start:prev_trim_end])
              if _AUTH_SCHEME_ONLY_RE.fullmatch(cur_val_s) is not None:
                auth_scheme_only = True
                if (
                    cur_val_s.lower() in _ROW_KNOWN_AUTH_SCHEMES
                    or _is_known_http_auth_scheme(cur_val_s)
                ):
                  row_after_scheme = True
              elif (
                  cur_val_s.endswith(":")
                  and len(cur_val_s) >= 2
                  and (
                      cur_val_s[:-1].lower() in _ROW_KNOWN_AUTH_SCHEMES
                      or _is_known_http_auth_scheme(cur_val_s[:-1])
                  )
              ):
                auth_scheme_only = True
                row_after_scheme = True
                saw_secret_label_wrap = True
            if not auth_scheme_only:
              scheme_start = start
              while scheme_start < prev_trim_end and _is_horiz_ws(
                  text[scheme_start]
              ):
                scheme_start += 1
              has_list_prefix = False
              if (
                  scheme_start + 1 < prev_trim_end
                  and text[scheme_start] in "-*+>|:"
                  and _is_horiz_ws(text[scheme_start + 1])
              ):
                has_list_prefix = True
                scheme_start += 1
                while scheme_start < prev_trim_end and _is_horiz_ws(
                    text[scheme_start]
                ):
                  scheme_start += 1
              tok1_e = scheme_start
              while (
                  tok1_e < prev_trim_end
                  and not _is_horiz_ws(text[tok1_e])
                  and tok1_e - scheme_start <= 32
              ):
                tok1_e += 1
              ws_after = tok1_e
              while ws_after < prev_trim_end and _is_horiz_ws(text[ws_after]):
                ws_after += 1
              if ws_after == prev_trim_end or text[ws_after] == "#":
                r_len = tok1_e - scheme_start
                if 1 <= r_len <= 33:
                  r_s = text[scheme_start:tok1_e]
                  r_s_clean = (
                      r_s[:-1]
                      if r_s.endswith(":") and len(r_s) >= 2
                      else r_s
                  )
                  if _AUTH_SCHEME_ONLY_RE.fullmatch(r_s_clean) is not None and (
                      r_s_clean.lower() in _ROW_KNOWN_AUTH_SCHEMES
                      or _is_known_http_auth_scheme(r_s_clean)
                  ):
                    row_after_scheme = True
                    if r_s.endswith(":"):
                      saw_secret_label_wrap = True
                    if not has_list_prefix and ws_after < prev_trim_end:
                      auth_scheme_only = True
                      commented_scheme = True
                    elif has_list_prefix:
                      list_prefixed_scheme = True
                      list_prefixed_has_comment = ws_after < prev_trim_end
        prev_line_floor = max(start, cur_line_start)
        after_colon_secret_label = _is_colon_secret_label_line(
            text,
            prev_line_floor,
            prev_trim_end,
            allow_list_or_quote_prefix=True,
            allow_trailing_token=True,
        )
        label_open_quote = ""
        if after_colon_secret_label:
          lq_p = prev_line_floor
          while lq_p < prev_trim_end and _is_horiz_ws(text[lq_p]):
            lq_p += 1
          if (
              lq_p + 1 < prev_trim_end
              and text[lq_p] in "-*+>|:"
              and _is_horiz_ws(text[lq_p + 1])
          ):
            lq_p += 1
            while lq_p < prev_trim_end and _is_horiz_ws(text[lq_p]):
              lq_p += 1
          if lq_p < prev_trim_end and text[lq_p] in ('"', "'"):
            label_open_quote = text[lq_p]
        if not strict_row_wrap and (
            after_colon_secret_label or absorb_next_line_rd
        ):
          while line_start < next_nul:
            probe_c = line_start
            while probe_c < next_nul and _is_horiz_ws(text[probe_c]):
              probe_c += 1
            if probe_c >= next_nul or text[probe_c] not in "\r\n":
              break
            if (
                text[probe_c] == "\r"
                and probe_c + 1 < next_nul
                and text[probe_c + 1] == "\n"
            ):
              line_start = probe_c + 2
            else:
              line_start = probe_c + 1
        if line_start >= next_nul or text[line_start] in "\r\n":
          if auth_scheme_only and not strict_row_wrap:
            rejected_scheme_wrap = True
          break
        content_start = line_start
        while content_start < next_nul and _is_horiz_ws(text[content_start]):
          content_start += 1
        if content_start >= next_nul or text[content_start] in "\r\n":
          if auth_scheme_only and not strict_row_wrap:
            rejected_scheme_wrap = True
          break
        next_indent = content_start - line_start
        is_yaml_list_cont = (
            in_yaml_list
            and next_indent == yaml_list_indent
            and content_start + 1 < next_nul
            and text[content_start] == yaml_list_marker
            and _is_horiz_ws(text[content_start + 1])
            and (
                yaml_list_marker == "-"
                or strict_row_wrap
                or row_after_scheme
                or _is_row_unindented_header_cont(
                    text,
                    content_start,
                    min(_line_stop(text, content_start), next_nul),
                    header,
                    after_scheme=False,
                    closer=closer,
                )
            )
        )
        if list_prefixed_scheme and not is_yaml_list_cont:
          auth_scheme_only = True
          commented_scheme = list_prefixed_has_comment
        cur_after_follow_cred = prev_follow_cred_wrap
        prev_follow_cred_wrap = False
        cur_glued_value = glued_value_wrap
        glued_value_wrap = False
        cur_after_whole_cookie_line = prev_whole_cookie_line
        prev_whole_cookie_line = False
        cur_absorb_next_line_rd = absorb_next_line_rd
        absorb_next_line_rd = False
        if after_colon_secret_label:
          cur_after_follow_cred = True
          saw_secret_label_wrap = True
        absorb_status_line_before_cred = False
        cur_next_ln_end = min(_line_stop(text, content_start), next_nul)
        cur_trim_ln_end = cur_next_ln_end
        while cur_trim_ln_end > content_start and _is_horiz_ws(
            text[cur_trim_ln_end - 1]
        ):
          cur_trim_ln_end -= 1
        # The value of a header line folded under a cookie header that ended
        # that cookie value takes in a line no deeper than the cookie header
        # that goes on with its list (`; session=...`), or with the list of
        # another cookie header in that chain of cuts, as it takes in a line
        # or paragraph separator before such a run (see the separator loop
        # above), so the list is not left out of both values. At a cut that
        # a value handed on after a separator, it takes in no such line that
        # ends in a sensitive header name (`; b=2; X-Auth-Token:`), also
        # before a separator on that line (see
        # `_has_run_ending_in_header_name`), whose value after it would be
        # left out of both values.
        cut_list_line = bool(
            after_ck_fold_cut
            and not is_cookie_hdr
            and not closer
            and next_indent <= base_indent
            and _line_goes_on_with_cut_cookie_lists(
                text,
                content_start,
                cur_next_ln_end,
                next_nul,
                base_indent,
                cookie=ck_inline_cut_cookie,
                set_cookie=ck_inline_cut_set_cookie,
            )
            and not (
                after_ck_chain_cut
                and _has_run_ending_in_header_name(
                    text, content_start, cur_next_ln_end
                )
            )
        )
        is_standalone_arrow_line = bool(
            not is_cookie_hdr
            and _strip_horiz_ws(text[content_start:cur_next_ln_end])
            in _ARROW_OP_TOKENS
            and _has_following_nonblank_line(text, cur_next_ln_end, next_nul)
        )
        is_standalone_unmatched_closer_rd = False
        if not strict_row_wrap and content_start < cur_trim_ln_end:
          rd_closer_open = frozenset() if is_cookie_hdr else hdr_open_enclosers
          if _is_unmatched_closing_wrapper(
              text,
              content_start,
              cur_trim_ln_end,
              hdr_line_start,
              match_start,
              open_enclosers=rd_closer_open,
          ):
            is_standalone_unmatched_closer_rd = True
          else:
            uc_tok_end = content_start
            while uc_tok_end < cur_trim_ln_end and not _is_horiz_ws(
                text[uc_tok_end]
            ):
              uc_tok_end += 1
            uc_tok = text[content_start:uc_tok_end]
            if uc_tok in _ARROW_OP_TOKENS or (
                uc_tok.rstrip(",;") in _ARROW_OP_TOKENS
            ):
              is_standalone_unmatched_closer_rd = True
            elif uc_tok_end < cur_trim_ln_end and _is_unmatched_closing_wrapper(
                text,
                content_start,
                uc_tok_end,
                hdr_line_start,
                match_start,
                open_enclosers=rd_closer_open,
            ):
              if uc_tok != ">":
                is_standalone_unmatched_closer_rd = True
              elif not in_yaml_list or yaml_list_marker != ">":
                # Preserve Markdown blockquote lines (`> status=403\n> code=7`)
                # only when the header line itself is Markdown-quoted with no
                # earlier sensitive header span and no unclamped trailing suffix
                # so Pass 2 of `redact_diagnostic` stays idempotent.
                uc_gt_safe = False
                if not is_cookie_hdr:
                  hq_p = hdr_line_start
                  while hq_p < match_start and _is_horiz_ws(text[hq_p]):
                    hq_p += 1
                  hdr_is_md_quoted = (
                      hq_p + 1 < match_start
                      and text[hq_p] == ">"
                      and _is_horiz_ws(text[hq_p + 1])
                  )
                  if hdr_is_md_quoted and (
                      _clamp_already_redacted_header_before_safe_kv(
                          text,
                          start,
                          end,
                          closer=closer,
                          header=header,
                          allow_post_diag_tail=True,
                          line_start=hdr_line_start,
                          match_start=match_start,
                          open_enclosers=hdr_open_enclosers,
                      )
                      == end
                  ):
                    uc_rest = uc_tok_end
                    while uc_rest < cur_trim_ln_end and _is_horiz_ws(
                        text[uc_rest]
                    ):
                      uc_rest += 1
                    if (
                        uc_rest < cur_trim_ln_end
                        and _match_diag_kv_prefix(
                            text, uc_rest, cur_trim_ln_end, closer
                        )
                        in _DIAG_STOP_KEYS
                        and _is_safe_wrapped_diag_stop_line(
                            text,
                            uc_rest,
                            next_nul,
                            closer,
                            allow_quoted_msg=True,
                            earlier_starts=earlier_starts,
                            earlier_ends=earlier_ends,
                            secret_tokens=_get_hdr_secret_tokens(),
                            secrets_truncated=_get_hdr_secrets_truncated(),
                        )
                        and _rd_inline_stop_tail_is_idempotent(
                            uc_rest,
                            cur_trim_ln_end,
                            end,
                            strip_list_marker=">",
                        )
                    ):
                      uc_gt_safe = True
                if not uc_gt_safe:
                  is_standalone_unmatched_closer_rd = True
            elif (
                not is_cookie_hdr
                and uc_tok_end < cur_trim_ln_end
                and uc_tok in (">", ")", "]", "}")
                and uc_tok in hdr_open_enclosers
            ):
              if (
                  end == hdr_stop
                  and _clamp_already_redacted_header_before_safe_kv(
                      text,
                      start,
                      end,
                      closer=closer,
                      header=header,
                      allow_post_diag_tail=True,
                      line_start=hdr_line_start,
                      match_start=match_start,
                      open_enclosers=hdr_open_enclosers,
                  )
                  < end
              ):
                is_standalone_unmatched_closer_rd = True
              elif uc_tok == ">":
                uc_r = uc_tok_end
                while uc_r < cur_trim_ln_end and _is_horiz_ws(text[uc_r]):
                  uc_r += 1
                if uc_r < cur_trim_ln_end:
                  if (
                      closer
                      and text[uc_r] != closer
                      and _is_sibling_http_header_line(
                          text, uc_r, next_nul, 0, base_indent, header_re
                      )
                  ):
                    is_standalone_unmatched_closer_rd = True
                  elif (
                      _LOG_PREFIX_LINE_RE.match(text, uc_r, next_nul) is None
                      and not _is_sibling_http_header_line(
                          text, uc_r, next_nul, 0, base_indent, header_re
                      )
                      and not (
                          _match_diag_kv_prefix(
                              text, uc_r, cur_trim_ln_end, closer
                          )
                          in _DIAG_STOP_KEYS
                          and _is_safe_wrapped_diag_stop_line(
                              text,
                              uc_r,
                              next_nul,
                              closer,
                              allow_quoted_msg=True,
                              earlier_starts=earlier_starts,
                              earlier_ends=earlier_ends,
                              secret_tokens=_get_hdr_secret_tokens(),
                              secrets_truncated=_get_hdr_secrets_truncated(),
                          )
                      )
                  ):
                    is_standalone_unmatched_closer_rd = True
        is_non_sens_sib_or_list_hdr = bool(
            header_re.match(text, content_start, next_nul) is None
            and (
                _is_sibling_http_header_line(
                    text,
                    content_start,
                    next_nul,
                    next_indent,
                    base_indent,
                    header_re,
                )
                or _list_prefixed_sibling_header_start(
                    text,
                    content_start,
                    next_nul,
                    next_indent,
                    base_indent,
                    header_re,
                )
                != -1
            )
        )
        secret_label_echo_line = bool(
            (after_colon_secret_label or saw_secret_label_wrap or cur_after_follow_cred)
            and is_non_sens_sib_or_list_hdr
            and _line_echoes_hdr_secret(content_start, cur_next_ln_end)
        )
        has_unsafe_diag_tail_row = False
        if next_indent <= base_indent:
          if (
              is_cookie_hdr
              and _EXACT_REDACTED_VALUE_RE.match(
                  text, content_start, cur_next_ln_end
              )
              is not None
          ):
            # Advance past leading `[REDACTED...]` markers and already-redacted
            # `name=[REDACTED...]` cookie pairs so trailing unredacted tokens
            # (e.g. `[REDACTED]; status=200 otp=987654`) are still checked while
            # Pass-2 idempotent nameless wraps (`[REDACTED]; status=[REDACTED]),
            # status=200`) stay safe.
            ck_scan = content_start
            while ck_scan < cur_next_ln_end:
              while ck_scan < cur_next_ln_end and (
                  _is_horiz_ws(text[ck_scan]) or text[ck_scan] in ";,)]}"
              ):
                ck_scan += 1
              if ck_scan >= cur_next_ln_end:
                break
              rm_ck = _EXACT_REDACTED_VALUE_RE.match(
                  text, ck_scan, cur_next_ln_end
              )
              if rm_ck is not None:
                ck_scan = rm_ck.end()
                continue
              ck_eq = ck_scan
              while (
                  ck_eq < cur_next_ln_end
                  and not _is_horiz_ws(text[ck_eq])
                  and text[ck_eq] not in "=;,"
              ):
                ck_eq += 1
              if ck_eq > ck_scan and ck_eq < cur_next_ln_end and text[ck_eq] == "=":
                rm_kv = _EXACT_REDACTED_VALUE_RE.match(
                    text, ck_eq + 1, cur_next_ln_end
                )
                if rm_kv is not None:
                  ck_scan = rm_kv.end()
                  continue
              break
            if ck_scan < cur_next_ln_end:
              ck_rem_kv = _match_diag_kv_prefix(
                  text, ck_scan, cur_next_ln_end, closer
              )
              if ck_rem_kv in _DIAG_STOP_KEYS:
                has_unsafe_diag_tail_row = not _is_safe_wrapped_diag_stop_line(
                    text,
                    ck_scan,
                    next_nul,
                    closer,
                    allow_quoted_msg=True,
                    earlier_starts=earlier_starts,
                    earlier_ends=earlier_ends,
                    secret_tokens=_get_hdr_secret_tokens(end),
                    secrets_truncated=_get_hdr_secrets_truncated(end),
                    cookie_semicolon_strict=True,
                    request_cookie=header == "cookie",
                )
              else:
                has_unsafe_diag_tail_row = _line_has_unsafe_diag_stop_tail(
                    text,
                    ck_scan,
                    next_nul,
                    closer,
                    earlier_starts=earlier_starts,
                    earlier_ends=earlier_ends,
                    secret_tokens=_get_hdr_secret_tokens(end),
                    secrets_truncated=_get_hdr_secrets_truncated(end),
                    cookie_semicolon_strict=True,
                    spaced_keys=True,
                )
          else:
            has_unsafe_diag_tail_row = _line_has_unsafe_diag_stop_tail(
                text,
                content_start,
                next_nul,
                closer,
                earlier_starts=earlier_starts,
                earlier_ends=earlier_ends,
                secret_tokens=_get_hdr_secret_tokens(end),
                secrets_truncated=_get_hdr_secrets_truncated(end),
                cookie_semicolon_strict=is_cookie_hdr,
                spaced_keys=is_cookie_hdr,
            )
        # On the row path a line of flags and attributes within the request
        # bounds that ends with a delimiter is judged below the same way
        # whatever flag leads it (`Secure; HttpOnly;` as well as `HttpOnly;
        # Secure;`) and whatever the value before it ends with, so the flag
        # order never changes the result. A `Set-Cookie` line with an
        # attribute outside those bounds (`Secure; Max-Age=123456;`) counts
        # too when a later line of the run continues the cookie
        # (`status=200` and then `; session=...`).
        row_trailing_delim_flag_line = bool(
            strict_row_wrap
            and is_cookie_hdr
            and (
                _is_trailing_delim_cookie_attr_or_flag_line(
                    content_start, cur_next_ln_end, request_bounds=True
                )
                or (
                    header == "set-cookie"
                    and _is_trailing_delim_cookie_attr_or_flag_line(
                        content_start, cur_next_ln_end
                    )
                    and _row_flag_line_run_continues(cur_next_ln_end, end)
                )
            )
        )
        if strict_row_wrap and next_indent <= base_indent:
          next_line_end = min(_line_stop(text, content_start), next_nul)
          if commented_scheme:
            cs_trim_end = next_line_end
            while cs_trim_end > content_start and _is_horiz_ws(
                text[cs_trim_end - 1]
            ):
              cs_trim_end -= 1
            if 0 < cs_trim_end - content_start <= 12:
              cs_tok = text[content_start:cs_trim_end]
              if (
                  cs_tok in _SQL_AND_CLI_STOP_WORDS
                  or cs_tok.lower() in _SHORT_PROSE_STOP_WORDS
              ):
                break
          is_cookie_lead_semi_kv = False
          lead_comma = bool(
              header == "set-cookie" and text[content_start] == ","
          )
          if is_cookie_hdr and (text[content_start] == ";" or lead_comma):
            after_semi = content_start + 1
            # Repeated or mixed delimiters (`;; name=value`, `;, name=value`,
            # `; ; name=value`) open the same pair as a single `;`.
            while after_semi < next_line_end and (
                text[after_semi] in ";," or _is_horiz_ws(text[after_semi])
            ):
              after_semi += 1
            if after_semi < next_line_end:
              if not lead_comma and (
                  _match_diag_kv_prefix(
                      text, after_semi, next_line_end, closer
                  )
                  is not None
              ):
                is_cookie_lead_semi_kv = True
              elif not lead_comma and _is_spaced_cookie_pair_at(
                  text, after_semi, next_line_end
              ):
                is_cookie_lead_semi_kv = True
              else:
                # A segment that one line of the same text redacts whole
                # (`; Secure x session=...;`) goes on with the cookie list.
                is_cookie_lead_semi_kv = _lead_delim_cookie_line_goes_on(
                    text,
                    after_semi,
                    next_line_end,
                    set_cookie=header == "set-cookie",
                    lead_comma=lead_comma,
                )
          is_lead_delim_unsafe_diag = bool(
              not is_cookie_lead_semi_kv
              and text[content_start] in ",;"
              and (
                  _is_lead_delim_unsafe_diag(
                      content_start, next_line_end, next_nul
                  )
                  or (
                      (
                          cur_after_follow_cred
                          or row_after_scheme
                          or saw_secret_label_wrap
                      )
                      and _is_row_lead_delim_cred_line(
                          text,
                          content_start,
                          next_line_end,
                          next_nul,
                          header,
                          closer=closer,
                          earlier_starts=earlier_starts,
                          earlier_ends=earlier_ends,
                          secret_tokens=_get_hdr_secret_tokens(end),
                          secrets_truncated=_get_hdr_secrets_truncated(end),
                      )
                  )
              )
          )
          is_unsafe_after_row_diag_stop = bool(
              not is_cookie_hdr
              and _match_diag_kv_prefix(text, content_start, next_line_end, closer)
              in _DIAG_STOP_KEYS
              and (
                  _next_line_absorbs_on_row_pass2(next_line_end, end)
                  or (
                      cur_after_follow_cred
                      and _has_following_eq_arrow_cont_from(next_line_end, end)
                  )
              )
          )
          is_cookie_arrow_comma_flag_cont = bool(
              is_cookie_hdr
              and (
                  (
                      (
                          _ends_with_cookie_arrow_comma(
                              text, start, prev_trim_end
                          )
                          or cur_after_follow_cred
                      )
                      and _is_unsafe_cookie_arrow_flag_line(
                          content_start, next_line_end, end
                      )
                  )
                  or _is_unsafe_delimited_cookie_attr_or_flag_line(
                      content_start, next_line_end
                  )
                  or _is_unsafe_cookie_attr_lead_line(
                      content_start, next_line_end
                  )
                  or (
                      (
                          _cached_is_safe_cookie_attr_only_line(
                              content_start, next_line_end
                          )
                          or _is_trailing_delim_cookie_attr_or_flag_line(
                              content_start, next_line_end
                          )
                          or _is_leading_delim_safe_cookie_attr_line(
                              content_start, next_line_end
                          )
                          # Cookie flags that only whitespace parts from
                          # more of the line (`; Secure SameSite=Lax`).
                          or _starts_with_ws_parted_cookie_flags(
                              text, content_start, next_line_end
                          )
                      )
                      and _next_line_absorbs_on_row_pass2(next_line_end, end)
                  )
              )
          )
          # The value line of an inline header that ends the line before it
          # (`; Authorization:` and then `Bearer [REDACTED]`) is no status
          # line when the line after it goes on with the cookie list with a
          # plain pair (`; session=...`).
          row_inline_hdr_value_line = bool(
              is_cookie_hdr
              and prev_trim_end > start
              and text[prev_trim_end - 1] == ":"
              and _header_value_line_then_cookie_pair(
                  text,
                  content_start,
                  next_line_end,
                  next_nul,
                  set_cookie=header == "set-cookie",
                  closer=closer,
                  memo=value_line_memo,
              )
              and _wrapped_line_inline_header_cut(
                  text, prev_line_floor, prev_trim_end, next_nul
              )
              != -1
          )
          if (
              not is_cookie_lead_semi_kv
              and not cut_list_line
              and not is_cookie_arrow_comma_flag_cont
              and not row_trailing_delim_flag_line
              and not is_lead_delim_unsafe_diag
              and not has_unsafe_diag_tail_row
              and not is_unsafe_after_row_diag_stop
              and not secret_label_echo_line
              and not is_standalone_arrow_line
              and not row_inline_hdr_value_line
              and not _cached_row_unindented_header_cont(
                  content_start,
                  next_line_end,
                  after_scheme=row_after_scheme,
                  after_secret_label=cur_after_follow_cred,
                  defer_colon_secret_label=_has_following_nonblank_line(
                      text, next_line_end, next_nul
                  ),
              )
              and not (
                  cur_after_follow_cred
                  and _cached_row_unindented_header_cont(
                      content_start,
                      next_line_end,
                      after_scheme=row_after_scheme,
                      after_secret_label=False,
                      defer_colon_secret_label=_has_following_nonblank_line(
                          text, next_line_end, next_nul
                      ),
                  )
              )
              and not _is_row_secret_label_followed_by_cred(
                  text,
                  content_start,
                  next_line_end,
                  next_nul,
                  base_indent,
                  header,
                  header_re,
                  closer=closer,
                  earlier_starts=earlier_starts,
                  earlier_ends=earlier_ends,
                  secret_tokens=_get_hdr_secret_tokens(end),
                  secrets_truncated=_get_hdr_secrets_truncated(end),
                  cookie_semicolon_strict=is_cookie_hdr,
              )
          ):
            # If a preserved multi-word status line starting with a colon secret
            # label (e.g. `TOKEN: validation succeeded`) is followed (directly
            # or through up to 8 chained status lines) by an absorbable secret
            # continuation (bare secret, obs-fold, or secret-label line), fail
            # closed across the status line(s) and continuation.
            if _is_row_status_line_followed_by_cred(
                text,
                content_start,
                next_line_end,
                next_nul,
                base_indent,
                header,
                header_re,
                closer=closer,
                earlier_starts=earlier_starts,
                earlier_ends=earlier_ends,
                cookie_semicolon_strict=is_cookie_hdr,
                step_cache=status_step_cache,
                row_cont_fn=_cached_row_unindented_header_cont,
                secret_tokens=_get_hdr_secret_tokens(end),
                secrets_truncated=_get_hdr_secrets_truncated(end),
            ):
              absorb_status_line_before_cred = True
            else:
              break
        elif not strict_row_wrap and next_indent <= base_indent:
          next_line_end_rd = min(_line_stop(text, content_start), next_nul)
          if _is_row_status_line_followed_by_cred(
              text,
              content_start,
              next_line_end_rd,
              next_nul,
              base_indent,
              header,
              header_re,
              closer=closer,
              earlier_starts=earlier_starts,
              earlier_ends=earlier_ends,
              cookie_semicolon_strict=is_cookie_hdr,
              step_cache=status_step_cache,
              row_cont_fn=_cached_row_unindented_header_cont,
              secret_tokens=_get_hdr_secret_tokens(end),
              secrets_truncated=_get_hdr_secrets_truncated(end),
          ):
            absorb_status_line_before_cred = True
        auth_param_cont = False
        secret_label_cont = after_colon_secret_label and not auth_scheme_only
        mid_value_wrap = False
        prev_mid_long_token = False
        prev_wrapped_col = False
        inline_hdr_value_line = False

        def _is_param_auth() -> bool:
          nonlocal auth_eq_scanned_to, auth_has_eq
          if not is_auth_hdr:
            return False
          if auth_scheme in ("bearer", "basic"):
            return False
          if auth_scheme in ("digest", "oauth") or auth_scheme.startswith(
              "aws4-"
          ):
            return True
          if not auth_has_eq and auth_eq_scanned_to < prev_trim_end:
            if auth_eq_scanned_to == start:
              head_s = start
              while head_s < prev_trim_end and _is_horiz_ws(text[head_s]):
                head_s += 1
              if (
                  _AUTH_PARAM_EQ_HEAD_RE.match(text, head_s, prev_trim_end)
                  is not None
                  or _AUTH_PARAM_EQ_RE.search(text, head_s, prev_trim_end)
                  is not None
              ):
                auth_has_eq = True
            else:
              scan_from = max(start, auth_eq_scanned_to - 66)
              if (
                  _AUTH_PARAM_EQ_RE.search(text, scan_from, prev_trim_end)
                  is not None
              ):
                auth_has_eq = True
            auth_eq_scanned_to = prev_trim_end
          return auth_has_eq

        is_bare_eof_sens_hdr = False
        # A header line with no value and no value line (see below) is
        # taken in by a cookie value also right after another such line
        # that the value took in (`Cookie: a=...`, then `    X-Api-Key:`
        # and `    Authorization:`). The next header line with a value or a
        # value line then ends the span and takes in the lines after it,
        # so the cookie pairs after the run stay hidden and the joined
        # second pass adds nothing.
        if not strict_row_wrap and (
            not cur_absorb_next_line_rd or is_cookie_hdr
        ):
          cs_ln_end = min(_line_stop(text, content_start), next_nul)
          m_eof_sh = header_re.match(text, content_start, cs_ln_end)
          if m_eof_sh is not None:
            sh_vs = m_eof_sh.end()
            while sh_vs < cs_ln_end and _is_horiz_ws(text[sh_vs]):
              sh_vs += 1
            sh_ve = cs_ln_end
            while sh_ve > sh_vs and _is_horiz_ws(text[sh_ve - 1]):
              sh_ve -= 1
            is_unvalued_sh = sh_vs >= sh_ve or (
                m_eof_sh.group(1).lower()
                in ("authorization", "proxy-authorization")
                and _AUTH_SCHEME_ONLY_RE.fullmatch(text[sh_vs:sh_ve])
                is not None
            )
            if is_unvalued_sh:
              sh_has_val_line = False
              if _has_following_nonblank_line(text, cs_ln_end, next_nul):
                sh_brk = cs_ln_end
                while sh_brk < next_nul and _is_horiz_ws(text[sh_brk]):
                  sh_brk += 1
                sh_nl = (
                    sh_brk + 2
                    if (
                        sh_brk + 1 < next_nul
                        and text[sh_brk] == "\r"
                        and text[sh_brk + 1] == "\n"
                    )
                    else sh_brk + 1
                )
                sh_ns = sh_nl
                while sh_ns < next_nul and _is_horiz_ws(text[sh_ns]):
                  sh_ns += 1
                if (
                    sh_ns < next_nul
                    and text[sh_ns] not in "\r\n"
                    and _LOG_PREFIX_LINE_RE.match(text, sh_ns, next_nul) is None
                    and not _is_sibling_http_header_line(
                        text,
                        sh_ns,
                        next_nul,
                        sh_ns - sh_nl,
                        base_indent,
                        header_re,
                    )
                ):
                  sh_has_val_line = True
              if not sh_has_val_line:
                is_bare_eof_sens_hdr = True
                cur_absorb_next_line_rd = True
        is_cookie_arrow_comma_prev = bool(
            is_cookie_hdr
            and _ends_with_cookie_arrow_comma(text, start, prev_trim_end)
        )
        # Where a line led by `;` after a request cookie value that ends its
        # line with `,` ends before a sensitive header name that ends it
        # (see below), -1 when no such name ends it, or -2 when this is not
        # such a line.
        comma_semi_cut = -2
        if (
            not strict_row_wrap
            and not cur_absorb_next_line_rd
            and header == "cookie"
            and prev_trim_end > start
            and prev_trim_end == cur_line_end
            and text[prev_trim_end - 1] == ","
            and text.startswith(";", content_start, next_nul)
        ):
          comma_semi_cut = _wrapped_line_inline_header_cut(
              text, content_start, cur_next_ln_end, next_nul
          )
        if not strict_row_wrap and not cur_absorb_next_line_rd:
          if (
              (
                  is_standalone_unmatched_closer_rd
                  and not _next_line_is_safe_rd_diag_stop(cur_next_ln_end, end)
              )
              or (
                  is_cookie_arrow_comma_prev
                  and header_re.match(text, content_start, next_nul) is None
                  and not _next_line_is_safe_rd_diag_stop(cur_hdr_stop, end)
              )
              # `,` does not end a request cookie pair, so
              # `redact_diagnostic` takes a line led by `;` after a request
              # cookie value that ends its line with `,` into that value, a
              # bare value in it as well (`; S3cr...`), as after a value
              # that ends its line with `;`, and a second pass, which reads
              # the joined lines as one, masks the same text. A line that
              # ends in a sensitive header name whose value is on the line
              # after it (`; S3cr; X-Api-Key:`) is the last line of the
              # value, which is cut before that name, so the header there
              # keeps its value; one with only delimiters before the name
              # (`; X-Api-Key:`) ends the value before it.
              or comma_semi_cut == -1
              or comma_semi_cut > content_start
          ):
            cur_absorb_next_line_rd = True
            if comma_semi_cut > content_start:
              comma_cut_at = comma_semi_cut
          elif (
              after_cookie_hdr
              and not is_cookie_hdr
              and _match_diag_kv_prefix(
                  text, content_start, next_nul, closer
              )
              in _DIAG_STOP_KEYS
              and not _joined_stop_lines_stay(content_start)
          ):
            # A second pass, which reads the joined lines as one, drops these
            # diagnostic lines, as a field of them may be a pair of the
            # cookie list before this header (`status=403;
            # user_id=123456`), so this pass takes them in.
            cur_absorb_next_line_rd = True
        rd_force_absorb_line = bool(
            (cur_absorb_next_line_rd or is_bare_eof_sens_hdr)
            and not strict_row_wrap
        )
        if not (
            rd_force_absorb_line
            or absorb_status_line_before_cred
            or cut_list_line
            or (
                next_indent > base_indent
                and not (
                    next_indent == peer_indent
                    and _peer_stop_lines_stay(content_start)
                )
            )
            or ends_with_delim
            or auth_scheme_only
            or secret_label_cont
            or is_yaml_list_cont
        ):
          kv_cand = _match_diag_kv_prefix(
              text, content_start, next_nul, closer
          )
          # A line that ends in an inline sensitive header name
          # (`; X-Api-Key:`) takes that header's value, the next line, when
          # the line after it goes on with the cookie list with a plain pair
          # (`; session=...`).
          inline_hdr_value_line = bool(
              is_cookie_hdr
              and prev_trim_end > start
              and text[prev_trim_end - 1] == ":"
              and _header_value_line_then_cookie_pair(
                  text,
                  content_start,
                  cur_next_ln_end,
                  next_nul,
                  set_cookie=header == "set-cookie",
                  closer=closer,
                  memo=value_line_memo,
              )
              and _wrapped_line_inline_header_cut(
                  text, prev_line_floor, prev_trim_end, next_nul
              )
              != -1
          )
          if is_auth_hdr and kv_cand in _AUTH_CONT_PARAM_KEYS and _is_param_auth():
            auth_param_cont = True
          elif (
              is_auth_hdr
              and kv_cand in _DIAG_STOP_KEYS
              and _is_param_auth()
              and not _is_safe_wrapped_diag_stop_line(
                  text,
                  content_start,
                  next_nul,
                  closer,
                  allow_quoted_msg=True,
                  earlier_starts=earlier_starts,
                  earlier_ends=earlier_ends,
                  secret_tokens=_get_hdr_secret_tokens(),
                  secrets_truncated=_get_hdr_secrets_truncated(),
              )
          ):
            auth_param_cont = True
          elif row_after_scheme or cur_after_follow_cred or (
              prev_trim_end > start
              and prev_trim_end == cur_line_end
              and (
                  text[prev_trim_end - 1] in _WRAPPED_VAL_END_CHARS
                  or row_trailing_delim_flag_line
                  # `,` does not end a request cookie pair, so a value that
                  # ends its line with `,` wraps into a next line that starts
                  # with `;`, holds a spaced pair (`Priority =value`), opens
                  # a non-diagnostic pair (`otp=123456`), or is one bare
                  # value token (`TestVal555`).
                  or (
                      header == "cookie"
                      and text[prev_trim_end - 1] == ","
                      and (
                          text[content_start] == ";"
                          or _is_spaced_cookie_pair_at(
                              text, content_start, cur_next_ln_end
                          )
                          or (
                              kv_cand is not None
                              and kv_cand not in _DIAG_STOP_KEYS
                          )
                          or _is_bare_cookie_value_line(
                              text, content_start, cur_next_ln_end
                          )
                      )
                  )
                  # An out-of-bounds attribute line stays in the cookie
                  # value whatever character its value ends with (non-ASCII
                  # digits, punctuation), so the next line is judged as
                  # after any other wrapped value. The same holds for a
                  # continuation line led by a flag (`Secure; Max-Age=\u00b2`).
                  or _is_unsafe_cookie_attr_lead_line(
                      cur_line_start, prev_trim_end
                  )
                  or (
                      is_cookie_hdr
                      and cur_line_start > start
                      and _is_unsafe_delimited_cookie_attr_or_flag_line(
                          cur_line_start, prev_trim_end
                      )
                  )
                  # A wrapped line that ends in a header name glued to the
                  # value before it (`a=Cookie:`) keeps that name's value,
                  # the next line, in the cookie value.
                  or (
                      is_cookie_hdr
                      and cur_line_start > start
                      and _wrapped_line_ends_in_glued_header_name(
                          text, cur_line_start, prev_trim_end
                      )
                  )
                  or inline_hdr_value_line
                  or (
                      text[prev_trim_end - 1] in ":?!,;)]}`*|~_"
                      and (
                          (
                              kv_cand in _DIAG_STOP_KEYS
                              and not (
                                  _is_safe_wrapped_diag_stop_line(
                                      text,
                                      content_start,
                                      next_nul,
                                      closer,
                                      allow_quoted_msg=True,
                                      earlier_starts=earlier_starts,
                                      earlier_ends=earlier_ends,
                                      secret_tokens=_get_hdr_secret_tokens(),
                                      secrets_truncated=_get_hdr_secrets_truncated(),
                                      cookie_semicolon_strict=is_cookie_hdr,
                                      request_cookie=header == "cookie",
                                  )
                                  and (
                                      (
                                          strict_row_wrap
                                          and not _next_line_absorbs_on_row_pass2(
                                              cur_next_ln_end, end
                                          )
                                      )
                                      or (
                                          not strict_row_wrap
                                          and _rd_inline_stop_tail_is_idempotent(
                                              content_start,
                                              cur_next_ln_end,
                                              end,
                                          )
                                      )
                                  )
                              )
                          )
                          or (
                              not is_cookie_hdr
                              and (
                                  text[prev_trim_end - 1] in ")]}>"
                                  or (
                                      not strict_row_wrap
                                      and prev_trim_end >= start + 3
                                      and text[prev_trim_end - 1] in ";,"
                                      and text[prev_trim_end - 2] == ">"
                                      and text[prev_trim_end - 3] in "-=~"
                                  )
                              )
                              and (
                                  (
                                      not strict_row_wrap
                                      and _ends_with_redacted_marker(
                                          text, start, prev_trim_end
                                      )
                                  )
                                  or (
                                      not _ends_with_redacted_marker(
                                          text, start, prev_trim_end
                                      )
                                      and not _has_unclosed_encloser_before(
                                          text,
                                          hdr_line_start,
                                          match_start,
                                          text[prev_trim_end - 1],
                                          open_enclosers=hdr_open_enclosers,
                                      )
                                      and (
                                          is_standalone_arrow_line
                                          or is_standalone_unmatched_closer_rd
                                          or not strict_row_wrap
                                          or (
                                              kv_cand not in _DIAG_STOP_KEYS
                                              and _cached_row_unindented_header_cont(
                                                  content_start,
                                                  cur_next_ln_end,
                                                  after_secret_label=False,
                                              )
                                          )
                                      )
                                  )
                              )
                          )
                          or is_cookie_arrow_comma_prev
                          or (
                              is_cookie_hdr
                              and (
                                  _is_unsafe_delimited_cookie_attr_or_flag_line(
                                      content_start, cur_next_ln_end
                                  )
                                  or _is_unsafe_cookie_attr_lead_line(
                                      content_start, cur_next_ln_end
                                  )
                                  # A line that ends in a redaction marker
                                  # (`X-Api-Key: [REDACTED]`) or in other
                                  # punctuation (`***`) takes a next line
                                  # that goes on with the cookie list with
                                  # an attribute out of its bounds
                                  # (`; Path=/billing/123456`), as a line
                                  # that ends in a letter or digit does.
                                  or _is_lead_delim_unsafe_cookie_attr_line(
                                      content_start, cur_next_ln_end
                                  )
                                  # ... or with a plain pair (`;
                                  # session=...`). In `redact_diagnostic`,
                                  # a line that ends in a header name that
                                  # the next line may give a value (`a=1;
                                  # X-Api-Key:`) keeps that line out, but
                                  # not a name with no cookie value before
                                  # it (`Cookie: X-Api-Key:`) or that ends
                                  # no value there (`a=1; Foo:`). The other
                                  # entry points keep such a name in the
                                  # cookie value, as for one that the scan
                                  # as without an inline header reads (see
                                  # the deferred cut above), so a later
                                  # pass that reads the joined lines keeps
                                  # it the same way.
                                  or (
                                      (
                                          text[prev_trim_end - 1] != ":"
                                          or strict_row_wrap
                                          or _wrapped_line_inline_header_cut(
                                              text,
                                              prev_line_floor,
                                              prev_trim_end,
                                              next_nul,
                                          )
                                          <= start
                                      )
                                      and _is_lead_delim_plain_cookie_pair_line(
                                          text,
                                          content_start,
                                          cur_next_ln_end,
                                          set_cookie=header == "set-cookie",
                                          closer=closer,
                                      )
                                  )
                                  or (
                                      (
                                          _cached_is_safe_cookie_attr_only_line(
                                              content_start, cur_next_ln_end
                                          )
                                          or _is_trailing_delim_cookie_attr_or_flag_line(
                                              content_start, cur_next_ln_end
                                          )
                                          or _is_leading_delim_safe_cookie_attr_line(
                                              content_start, cur_next_ln_end
                                          )
                                          # Cookie flags that only
                                          # whitespace parts from more of
                                          # the line (`Secure SameSite=Lax`).
                                          or _starts_with_ws_parted_cookie_flags(
                                              text,
                                              content_start,
                                              cur_next_ln_end,
                                          )
                                      )
                                      and _next_line_absorbs_on_row_pass2(
                                          cur_next_ln_end, end
                                      )
                                  )
                              )
                          )
                          or (
                              is_cookie_hdr
                              and (
                                  (
                                      header == "cookie"
                                      and text[content_start] == ","
                                  )
                                  # A `;`-led line (or a `,`-led one in a
                                  # `Set-Cookie`) whose diagnostic field is
                                  # not a safe stop (`; session_id=...`,
                                  # `; status=403; session=...`) goes on
                                  # with the cookie list too, also after a
                                  # line that ends in a header name, as for
                                  # a plain pair above.
                                  or (
                                      text[content_start] in ";,"
                                      and (
                                          text[prev_trim_end - 1] != ":"
                                          or strict_row_wrap
                                          or _wrapped_line_inline_header_cut(
                                              text,
                                              prev_line_floor,
                                              prev_trim_end,
                                              next_nul,
                                          )
                                          <= start
                                      )
                                  )
                              )
                              and _is_lead_delim_unsafe_diag(
                                  content_start,
                                  min(_line_stop(text, content_start), next_nul),
                                  next_nul,
                              )
                          )
                      )
                  )
              )
          ):
            mid_value_wrap = True
            prev_tok_start = prev_trim_end
            prev_tok_floor = max(start, prev_trim_end - 24)
            while (
                prev_tok_start > prev_tok_floor
                and not _is_horiz_ws(text[prev_tok_start - 1])
                and text[prev_tok_start - 1] not in "\r\n"
            ):
              prev_tok_start -= 1
            prev_trailing_tok_len = prev_trim_end - prev_tok_start
            prev_line_len = prev_trim_end - cur_line_start
            if start_line_stop < 0 and strict_row_wrap and is_cookie_hdr:
              start_line_stop = _line_stop(text, start)
            prev_wrapped_col = wrapped_mid_token or (
                prev_line_len >= 72
                and prev_trailing_tok_len >= 12
                and not (
                    strict_row_wrap
                    and is_cookie_hdr
                    # An already-redacted header value never spans a line
                    # break, so only a first-line end can match below; this
                    # keeps the marker count off later continuation lines.
                    and prev_trim_end <= start_line_stop
                    and text[start:prev_trim_end].count("[REDACTED]") >= 2
                    and prev_line_len
                    - 9 * text[start:prev_trim_end].count("[REDACTED]")
                    < 72
                    and _match_already_redacted_cookie_header_end(
                        text,
                        start,
                        prev_trim_end,
                        header == "set-cookie",
                    )
                    == prev_trim_end
                )
            )
            prev_mid_long_token = (
                prev_wrapped_col or prev_trailing_tok_len >= 20
            )
          if not (auth_param_cont or mid_value_wrap):
            break
        colon_cookie_delim = False
        if mid_value_wrap and is_cookie_hdr and cont_delims:
          m_colon_tok = _STRUCTURED_KEY_PREFIX_RE.match(
              text, content_start, min(next_nul, content_start + 66)
          )
          if m_colon_tok is not None and (
              header_re.match(text, content_start, next_nul) is None
          ):
            ws_after_colon = m_colon_tok.end()
            while ws_after_colon < next_nul and _is_horiz_ws(
                text[ws_after_colon]
            ):
              ws_after_colon += 1
            if (
                ws_after_colon < next_nul
                and text[ws_after_colon] in cont_delims
            ):
              colon_cookie_delim = True
        if rd_force_absorb_line or cut_list_line:
          mid_value_wrap = False
          auth_scheme_only = False
          secret_label_cont = False
        if (
            not strict_row_wrap
            and _is_colon_secret_label_prefix(
                text, content_start, cur_next_ln_end
            )
        ):
          saw_secret_label_wrap = True
        if absorb_status_line_before_cred:
          mid_value_wrap = False
          auth_scheme_only = False
          secret_label_cont = False
          saw_secret_label_wrap = True
        if secret_label_echo_line:
          mid_value_wrap = False
          auth_scheme_only = False
          secret_label_cont = False
        if (
            not strict_row_wrap
            and saw_secret_label_wrap
            and not colon_cookie_delim
            and not rd_force_absorb_line
            and not secret_label_echo_line
            and is_non_sens_sib_or_list_hdr
        ):
          cur_absorb_next_line_rd = True
          rd_force_absorb_line = True
          mid_value_wrap = False
          auth_scheme_only = False
          secret_label_cont = False
        if (
            rd_force_absorb_line
            and is_cookie_hdr
            and not is_bare_eof_sens_hdr
            and header_re.match(text, content_start, next_nul) is not None
        ):
          # A sensitive header line after a wrapped cookie value (`Cookie:`
          # after `Set-Cookie:` or the reverse, a repeated `Set-Cookie:`,
          # `Authorization:`, `X-Api-Key:`) ends this span, so that header is
          # kept and parsed with its own rules (a request `Cookie:` gets the
          # stricter request attribute bounds) instead of being absorbed.
          # A header with no value and no value line (`Cookie:` before
          # `X-Api-Key: ...`) has nothing of its own to parse, and keeping
          # it would join it to the next header on a second pass, so the
          # span takes it in. The header that ends the span takes in the
          # lines after it as the span would have, which stops before a
          # safe diagnostic stop line (`status=403`).
          if not _next_line_is_safe_rd_diag_stop(
              cur_next_ln_end, cur_next_ln_end
          ):
            rd_sib_force_at = content_start
          break
        if (
            not colon_cookie_delim
            and not rd_force_absorb_line
            and not secret_label_echo_line
            and not (
                (secret_label_cont or wrapped_empty_header)
                and _is_bare_auth_scheme_line(
                    text,
                    content_start,
                    cur_next_ln_end,
                )
            )
            and not (
                (
                    next_indent > base_indent
                    or (
                        not is_cookie_hdr
                        and (cur_after_follow_cred or saw_secret_label_wrap)
                    )
                )
                and _is_auth_scheme_colon_line(content_start, cur_next_ln_end)
            )
            and _is_sibling_http_header_line(
                text, content_start, next_nul, next_indent, base_indent, header_re
            )
        ):
          if auth_scheme_only and not strict_row_wrap:
            rejected_scheme_wrap = True
          if (
              (is_cookie_hdr or after_ck_inline_cut)
              and next_indent > base_indent
              and header_re.match(text, content_start, next_nul) is not None
          ):
            # A sensitive header line folded under this cookie header that
            # ends its value here, also after the value of a header line
            # folded under it that way, reads the lines after it as folded
            # under this header, and its value takes in a line separator
            # before a run that goes on with this cookie list, as after a
            # cut before an inline header on the header line, and a line no
            # deeper than this header that goes on with that list, so that
            # list is not left out of both values. A cookie header folded
            # that way joins its kind to the chain of cuts (`Set-Cookie: a=1`
            # then a folded `Cookie: b=2`), as either list may go on there.
            # Under a header at a cut that a value handed on after a
            # separator (see `ck_chain_cut_at`), the folded header is at
            # such a cut too.
            fold_hdr_at, fold_base_indent = content_start, base_indent
            ck_inline_cut_at = content_start
            if after_ck_chain_cut:
              ck_chain_cut_at = content_start
            ck_inline_cut_folded = True
            ck_inline_cut_cookie = (
                ck_inline_cut_cookie and after_ck_inline_cut
            ) or header == "cookie"
            ck_inline_cut_set_cookie = (
                ck_inline_cut_set_cookie and after_ck_inline_cut
            ) or header == "set-cookie"
          break
        if (
            not (cur_absorb_next_line_rd and not strict_row_wrap)
            and _LOG_PREFIX_LINE_RE.match(text, content_start, next_nul)
            is not None
        ):
          if auth_scheme_only and not strict_row_wrap:
            rejected_scheme_wrap = True
          break
        leading_cookie_delim = False
        absorb_unsafe_diag_line = secret_label_echo_line
        if auth_scheme_only:
          if (
              (closer and text.startswith(closer, content_start, next_nul))
              or text[content_start] in ")}],;"
          ):
            if (
                not (
                    closer and text.startswith(closer, content_start, next_nul)
                )
                and text[content_start] in ",;"
            ):
              as_ln_end = min(_line_stop(text, content_start), next_nul)
              if _is_lead_delim_unsafe_diag(
                  content_start,
                  as_ln_end,
                  next_nul,
              ) or _is_row_lead_delim_cred_line(
                  text,
                  content_start,
                  as_ln_end,
                  next_nul,
                  header,
                  closer=closer,
                  earlier_starts=earlier_starts,
                  earlier_ends=earlier_ends,
                  secret_tokens=_get_hdr_secret_tokens(),
                  secrets_truncated=_get_hdr_secrets_truncated(),
              ):
                auth_scheme_only = False
                mid_value_wrap = False
              else:
                if not strict_row_wrap:
                  rejected_scheme_wrap = True
                break
            else:
              if not strict_row_wrap:
                rejected_scheme_wrap = True
              break
          if auth_scheme_only:
            if (
                next_indent <= base_indent
                and content_start + 1 < next_nul
                and text[content_start] in "-*+>|:"
                and _is_horiz_ws(text[content_start + 1])
            ):
              item_start = content_start + 1
              while item_start < next_nul and _is_horiz_ws(text[item_start]):
                item_start += 1
              item_kv = _match_diag_kv_prefix(
                  text, item_start, next_nul, closer
              )
              if text[content_start] != "-" and item_kv in _DIAG_STOP_KEYS and (
                  _is_safe_wrapped_diag_stop_line(
                      text,
                      item_start,
                      next_nul,
                      closer,
                      allow_quoted_msg=False,
                      allow_extended_keys=False,
                      earlier_starts=earlier_starts,
                      earlier_ends=earlier_ends,
                      secret_tokens=_get_hdr_secret_tokens(),
                      secrets_truncated=_get_hdr_secrets_truncated(),
                  )
              ):
                if (
                    strict_row_wrap
                    and not _next_line_absorbs_on_row_pass2(
                        cur_next_ln_end, end
                    )
                ) or (
                    not strict_row_wrap
                    and _rd_inline_stop_tail_is_idempotent(
                        item_start,
                        cur_next_ln_end,
                        end,
                        strip_list_marker=text[content_start],
                    )
                ):
                  if not strict_row_wrap:
                    rejected_scheme_wrap = True
                  break
                if not strict_row_wrap:
                  cur_absorb_next_line_rd = True
              absorb_unsafe_diag_line = True
            else:
              kv_key = _match_diag_kv_prefix(
                  text, content_start, next_nul, closer
              )
              is_diag_stop = bool(
                  kv_key in _DIAG_STOP_KEYS
                  and _is_safe_wrapped_diag_stop_line(
                      text,
                      content_start,
                      next_nul,
                      closer,
                      allow_quoted_msg=(
                          not commented_scheme or next_indent > base_indent
                      ),
                      earlier_starts=earlier_starts,
                      earlier_ends=earlier_ends,
                      secret_tokens=_get_hdr_secret_tokens(),
                      secrets_truncated=_get_hdr_secrets_truncated(),
                  )
              )
              if is_diag_stop:
                if (
                    strict_row_wrap
                    and not _next_line_absorbs_on_row_pass2(
                        cur_next_ln_end, end
                    )
                ) or (
                    not strict_row_wrap
                    and _rd_inline_stop_tail_is_idempotent(
                        content_start,
                        cur_next_ln_end,
                        end,
                    )
                ):
                  if not strict_row_wrap:
                    rejected_scheme_wrap = True
                  break
                if not strict_row_wrap:
                  cur_absorb_next_line_rd = True
                absorb_unsafe_diag_line = True
              elif _is_bare_auth_safe_diag_stop_line(
                  text,
                  line_start,
                  next_nul,
                  auth_scheme,
                  header_re=header_re,
                  closer=closer,
                  base_indent=base_indent,
              ):
                if (
                    strict_row_wrap
                    and not _next_line_absorbs_on_row_pass2(
                        cur_next_ln_end, end
                    )
                ) or (
                    not strict_row_wrap
                    and _rd_inline_stop_tail_is_idempotent(
                        content_start,
                        cur_next_ln_end,
                        end,
                    )
                ):
                  if not strict_row_wrap:
                    rejected_scheme_wrap = True
                  break
                if not strict_row_wrap:
                  cur_absorb_next_line_rd = True
                absorb_unsafe_diag_line = True
              if kv_key in _DIAG_STOP_KEYS and commented_scheme:
                absorb_unsafe_diag_line = True
        elif secret_label_cont:
          if (
              (closer and text.startswith(closer, content_start, next_nul))
              or text[content_start] in ")}],;"
          ):
            if (
                not (
                    closer and text.startswith(closer, content_start, next_nul)
                )
                and text[content_start] in ",;"
            ):
              sl_ln_end = min(_line_stop(text, content_start), next_nul)
              if _is_lead_delim_unsafe_diag(
                  content_start,
                  sl_ln_end,
                  next_nul,
              ) or _is_row_lead_delim_cred_line(
                  text,
                  content_start,
                  sl_ln_end,
                  next_nul,
                  header,
                  closer=closer,
                  earlier_starts=earlier_starts,
                  earlier_ends=earlier_ends,
                  secret_tokens=_get_hdr_secret_tokens(),
                  secrets_truncated=_get_hdr_secrets_truncated(),
              ):
                secret_label_cont = False
              else:
                break
            else:
              break
          if secret_label_cont:
            kv_key = _match_diag_kv_prefix(
                text, content_start, next_nul, closer
            )
            if kv_key in _DIAG_STOP_KEYS:
              if (
                  (next_indent <= base_indent or is_auth_hdr)
                  and _is_safe_wrapped_diag_stop_line(
                      text,
                      content_start,
                      next_nul,
                      closer,
                      allow_quoted_msg=True,
                      earlier_starts=earlier_starts,
                      earlier_ends=earlier_ends,
                      secret_tokens=_get_hdr_secret_tokens(),
                      secrets_truncated=_get_hdr_secrets_truncated(),
                      cookie_semicolon_strict=is_cookie_hdr,
                      request_cookie=header == "cookie",
                  )
              ):
                if (
                    strict_row_wrap
                    and (
                        is_cookie_hdr
                        or not _next_line_absorbs_on_row_pass2(
                            cur_next_ln_end, end
                        )
                    )
                ) or (
                    not strict_row_wrap
                    and _rd_inline_stop_tail_is_idempotent(
                        content_start,
                        cur_next_ln_end,
                        end,
                    )
                ):
                  break
                if not strict_row_wrap:
                  cur_absorb_next_line_rd = True
              absorb_unsafe_diag_line = True
              if not strict_row_wrap and next_indent > base_indent and not is_auth_hdr:
                cur_absorb_next_line_rd = True
            if (
                text.startswith("Traceback ", content_start, next_nul)
                or text.startswith('File "', content_start, next_nul)
            ):
              break
        elif mid_value_wrap:
          if is_standalone_arrow_line or is_standalone_unmatched_closer_rd:
            mid_value_wrap = False
          elif strict_row_wrap and (
              is_cookie_arrow_comma_prev
              or (is_cookie_hdr and cur_after_follow_cred)
          ):
            if (closer and text.startswith(closer, content_start, next_nul)) or (
                text.startswith("Traceback ", content_start, next_nul)
                or text.startswith('File "', content_start, next_nul)
            ):
              break
            if _cached_is_safe_cookie_attr_only_line(
                content_start, cur_next_ln_end
            ):
              if not _next_line_absorbs_on_row_pass2(cur_next_ln_end, end):
                break
              mid_value_wrap = False
              cur_after_follow_cred = True
            else:
              ck_ac_kv = _match_diag_kv_prefix(
                  text, content_start, next_nul, closer
              )
              if (
                  ck_ac_kv in _DIAG_STOP_KEYS
                  and not (
                      header == "cookie"
                      and ck_ac_kv == "path"
                      and _is_cookie_path_attr_at(text, content_start, next_nul)
                  )
                  # A `Set-Cookie` attribute line that keeps a trailing `,`
                  # (`Path=/,`) starts the next folded entry, so it stays in
                  # the value here as it does right after the value.
                  and not _is_unsafe_delimited_cookie_attr_or_flag_line(
                      content_start, cur_next_ln_end
                  )
                  and _is_safe_wrapped_diag_stop_line(
                      text,
                      content_start,
                      next_nul,
                      closer,
                      allow_quoted_msg=True,
                      earlier_starts=earlier_starts,
                      earlier_ends=earlier_ends,
                      secret_tokens=_get_hdr_secret_tokens(),
                      secrets_truncated=_get_hdr_secrets_truncated(),
                      cookie_semicolon_strict=True,
                      request_cookie=header == "cookie",
                  )
                  and not _next_line_absorbs_on_row_pass2(cur_next_ln_end, end)
              ):
                break
              mid_value_wrap = False
              cur_after_follow_cred = True
          if (
              mid_value_wrap
              and is_cookie_hdr
              and _is_unsafe_delimited_cookie_attr_or_flag_line(
                  content_start, cur_next_ln_end
              )
          ):
            mid_value_wrap = False
            cur_after_follow_cred = True
            if not strict_row_wrap:
              cur_absorb_next_line_rd = True
          if (
              mid_value_wrap
              and is_cookie_hdr
              and _cached_is_safe_cookie_attr_only_line(
                  content_start, cur_next_ln_end
              )
          ):
            if strict_row_wrap:
              if not _next_line_absorbs_on_row_pass2(
                  cur_next_ln_end, end
              ) and not _row_attr_lines_reach_flag_run(cur_next_ln_end, end):
                break
              mid_value_wrap = False
              cur_after_follow_cred = True
            elif _next_line_absorbs_on_row_pass2(cur_next_ln_end, end):
              mid_value_wrap = False
              cur_after_follow_cred = True
              cur_absorb_next_line_rd = True
          if (
              mid_value_wrap
              and is_cookie_hdr
              and (
                  _is_trailing_delim_cookie_attr_or_flag_line(
                      content_start, cur_next_ln_end
                  )
                  or _is_leading_delim_safe_cookie_attr_line(
                      content_start, cur_next_ln_end
                  )
              )
              and _next_line_absorbs_on_row_pass2(cur_next_ln_end, end)
          ):
            mid_value_wrap = False
            cur_after_follow_cred = True
            if not strict_row_wrap:
              cur_absorb_next_line_rd = True
          # On the row path such a flag line (`HttpOnly; Secure;`) that was
          # not taken in above ends the value and stays readable, whatever
          # flag leads it, unless the value before it is an attribute outside
          # the request bounds (`Path=/billing/123456`) or a later line of
          # the run continues the cookie (`status=200` and then `; session=`
          # ...). Then the line is taken into the value, in either order.
          if mid_value_wrap and row_trailing_delim_flag_line:
            if not _ends_with_unsafe_cookie_attr(
                max(start, cur_line_start), prev_trim_end
            ) and not _row_flag_line_run_continues(cur_next_ln_end, end):
              break
            mid_value_wrap = False
            cur_after_follow_cred = True
          if mid_value_wrap:
            leading_cookie_delim = (
                (is_cookie_hdr or (is_auth_hdr and _is_param_auth()))
                and bool(cont_delims)
                and text[content_start] in cont_delims
            )
            if (
                (closer and text.startswith(closer, content_start, next_nul))
                or (
                    not leading_cookie_delim
                    and not inline_hdr_value_line
                    and text[content_start] in ")}],;{[\\\"'`<"
                )
            ):
              if not leading_cookie_delim and text[content_start] in ",;":
                mw_ln_end = min(_line_stop(text, content_start), next_nul)
                if _is_lead_delim_unsafe_diag(
                    content_start,
                    mw_ln_end,
                    next_nul,
                ) or (
                    (cur_after_follow_cred or saw_secret_label_wrap)
                    and _is_row_lead_delim_cred_line(
                        text,
                        content_start,
                        mw_ln_end,
                        next_nul,
                        header,
                        closer=closer,
                        earlier_starts=earlier_starts,
                        earlier_ends=earlier_ends,
                        secret_tokens=_get_hdr_secret_tokens(),
                        secrets_truncated=_get_hdr_secrets_truncated(),
                    )
                ):
                  mid_value_wrap = False
                  if (
                      _is_unsafe_cookie_attr_lead_line(content_start, mw_ln_end)
                      and _has_non_ascii_digit(text, content_start, mw_ln_end)
                      and not _next_line_ends_in_inline_header_name(
                          text, mw_ln_end, next_nul
                      )
                  ):
                    # A `,`-led attribute line with non-ASCII digits, which
                    # fail the attribute bounds (`,Max-Age=` and fullwidth
                    # digits), carries the next line like the same line
                    # without the `,` (see below).
                    cur_after_follow_cred = True
                    if not strict_row_wrap and _next_line_absorbs_on_row_pass2(
                        mw_ln_end, end
                    ):
                      cur_absorb_next_line_rd = True
                  elif (
                      _wrapped_line_ends_in_glued_header_name(
                          text, content_start, mw_ln_end
                      )
                      and not _next_line_ends_in_inline_header_name(
                          text, mw_ln_end, next_nul
                      )
                  ):
                    # A line here that ends in a header name glued to the
                    # value before it (`, a=1!Cookie:`) also carries the next
                    # line, that name's value, as the parameter scan below
                    # does for a `;`-led cookie line.
                    cur_after_follow_cred = True
                else:
                  break
              elif (
                  cur_after_follow_cred
                  and not (
                      closer and text.startswith(closer, content_start, next_nul)
                  )
                  and text[content_start] in "\"'`"
                  and (
                      not strict_row_wrap
                      or _cached_row_unindented_header_cont(
                          content_start,
                          min(_line_stop(text, content_start), next_nul),
                          after_secret_label=True,
                      )
                  )
              ):
                mid_value_wrap = False
              else:
                break
          if (
              cur_after_follow_cred
              and content_start + 1 < next_nul
              and text[content_start] in "-*+>|:"
              and _is_horiz_ws(text[content_start + 1])
              and (
                  not strict_row_wrap
                  or _cached_row_unindented_header_cont(
                      content_start,
                      min(_line_stop(text, content_start), next_nul),
                      after_secret_label=True,
                  )
              )
          ):
            mid_value_wrap = False
          if (
              not strict_row_wrap
              and mid_value_wrap
              and content_start + 1 < next_nul
              and text[content_start] in "-*+>|:"
              and _is_horiz_ws(text[content_start + 1])
          ):
            rd_li_p = content_start + 1
            while rd_li_p < cur_next_ln_end and _is_horiz_ws(text[rd_li_p]):
              rd_li_p += 1
            if (
                _match_diag_kv_prefix(text, rd_li_p, cur_next_ln_end, closer)
                in _DIAG_STOP_KEYS
                and (
                    is_cookie_hdr
                    or not _rd_inline_stop_tail_is_idempotent(
                        rd_li_p,
                        cur_next_ln_end,
                        end,
                        strip_list_marker=text[content_start],
                    )
                )
            ):
              mid_value_wrap = False
              cur_absorb_next_line_rd = True
          if mid_value_wrap and text[content_start] == "-" and (
              content_start + 1 >= next_nul
              or _is_horiz_ws(text[content_start + 1])
              or text[content_start + 1] in "\r\n"
          ):
            break
          m_struct_key = (
              None
              if (not mid_value_wrap or colon_cookie_delim)
              else _STRUCTURED_KEY_PREFIX_RE.match(
                  text, content_start, min(next_nul, content_start + 66)
              )
          )
          if m_struct_key is not None and not _is_row_or_camel_secret_label(
              text[content_start : m_struct_key.end() - 1]
          ):
            if not is_cookie_hdr and _line_echoes_hdr_secret(
                m_struct_key.end(), cur_next_ln_end
            ):
              mid_value_wrap = False
            else:
              break
          if (
              mid_value_wrap
              and is_cookie_hdr
              and not cur_after_follow_cred
              and _SPACED_DIAG_KEY_RE.match(text, content_start, next_nul)
              is not None
              and _is_safe_spaced_diag_stop_line(
                  text,
                  content_start,
                  next_nul,
                  closer,
                  secret_tokens=_get_hdr_secret_tokens(),
                  secrets_truncated=_get_hdr_secrets_truncated(),
              )
              and (
                  (
                      strict_row_wrap
                      and not _req_cookie_run_has_unsafe_attr(cur_next_ln_end)
                      and not _ends_with_cookie_arrow_comma(
                          text, start, prev_trim_end
                      )
                      and not _next_line_absorbs_on_row_pass2(
                          cur_next_ln_end, end
                      )
                  )
                  or (
                      not strict_row_wrap
                      and _rd_inline_stop_tail_is_idempotent(
                          content_start, cur_next_ln_end, end, spaced_eq=True
                      )
                  )
              )
          ):
            # A diagnostic line with whitespace around `=` (`status = 403`)
            # ends a cookie value that ends its line without a delimiter, as
            # `status=403` does, unless the row path takes the line after it
            # into that value or a second `redact_diagnostic` pass would not
            # keep the tail.
            break
          kv_key = (
              _match_diag_kv_prefix(text, content_start, next_nul, closer)
              if mid_value_wrap
              else None
          )
          if kv_key in _DIAG_STOP_KEYS and not (
              header == "cookie"
              and kv_key == "path"
              and (is_cookie_arrow_comma_prev or cur_after_follow_cred)
              and _is_cookie_path_attr_at(text, content_start, next_nul)
              and not _cached_is_safe_cookie_attr_only_line(
                  content_start, cur_next_ln_end
              )
          ):
            if _is_safe_wrapped_diag_stop_line(
                text,
                content_start,
                next_nul,
                closer,
                allow_quoted_msg=True,
                earlier_starts=earlier_starts,
                earlier_ends=earlier_ends,
                secret_tokens=_get_hdr_secret_tokens(),
                secrets_truncated=_get_hdr_secrets_truncated(),
                cookie_semicolon_strict=is_cookie_hdr,
                request_cookie=header == "cookie",
            ):
              if (
                  strict_row_wrap
                  and not is_cookie_hdr
                  and (after_ck_cut or after_ck_inline_cut)
                  and not closer
                  and (pend_h == -1 or (pend_marker and pend_ec <= line_start))
                  and not (
                      after_list_cut
                      and _LINE_SEP_RE.search(
                          text, content_start, cur_next_ln_end
                      )
                      is not None
                  )
              ):
                # The value of a header at a cookie cut ends at a stop line
                # that the cookie list goes on after (`status=403`, then `;
                # otp=...`), as that cookie value would, and the loop top
                # masks the lines that go on with the list as its values, so
                # the stop line stays and a second pass reads the same lines.
                # So does a value that is only a redaction marker after a cut
                # that waited (see the deferred cut) when the scan without
                # the cut ended before the stop line, as the loop top then
                # keeps this value. A header that ends lines that go on with
                # the cookie list after a value at a cut (see `list_cut_at`)
                # takes in a stop line with a line or paragraph separator
                # (U+2028, U+2029), which the check of a stop line does not
                # read past, as such a header on a line of its own does.
                stop_run_cookie = bool(
                    (after_ck_inline_cut and ck_inline_cut_cookie)
                    or (after_ck_cut and not ck_cut_hdr_set_cookie)
                )
                stop_run_set_cookie = bool(
                    (after_ck_inline_cut and ck_inline_cut_set_cookie)
                    or (after_ck_cut and ck_cut_hdr_set_cookie)
                )
                stop_run_end, stop_run_hdr = _cut_cookie_list_run_end(
                    text,
                    cur_next_ln_end,
                    next_nul,
                    base_indent,
                    cookie=stop_run_cookie,
                    set_cookie=stop_run_set_cookie,
                )
                stop_run_brk = cur_next_ln_end
                if (
                    stop_run_end == -1
                    and text.find("\u2028", content_start, cur_next_ln_end)
                    == -1
                    and text.find("\u2029", content_start, cur_next_ln_end)
                    == -1
                ):
                  # More safe stop lines may come before the list goes on
                  # (`status=401`, then `  ; otp=...`), and they stay, too,
                  # unless this stop line holds a line or paragraph
                  # separator (U+2028, U+2029), which the check of a stop
                  # line does not read past.
                  stop_run_brk, stop_run_end, stop_run_hdr = (
                      _stop_lines_then_cut_list_run(
                          text,
                          cur_next_ln_end,
                          next_nul,
                          base_indent,
                          closer,
                          cookie=stop_run_cookie,
                          set_cookie=stop_run_set_cookie,
                          earlier_starts=earlier_starts,
                          earlier_ends=earlier_ends,
                          secret_tokens=_get_hdr_secret_tokens(),
                          secrets_truncated=_get_hdr_secrets_truncated(),
                      )
                  )
                  if (
                      stop_run_end != -1
                      and not _line_after_break_folds_in(
                          text, stop_run_brk, stop_run_end, base_indent
                      )
                      and (
                          _next_line_absorbs_on_row_pass2(
                              cur_next_ln_end, end
                          )
                          or (
                              cur_after_follow_cred
                              and _has_following_eq_arrow_cont_from(
                                  cur_next_ln_end, end
                              )
                          )
                      )
                  ):
                    # The value goes on as without those lines when it
                    # would not end at this stop line (see below) and the
                    # list line is not led by horizontal whitespace, or is
                    # indented deeper than the header's line: the value
                    # may then take in that line and lines after it,
                    # which ending it here would leave unmasked.
                    stop_run_brk = cur_next_ln_end
                    stop_run_end = stop_run_hdr = -1
                if stop_run_end != -1:
                  kept_tails.append((content_start, stop_run_brk))
                  cut_run_at = stop_run_brk + (
                      2
                      if text.startswith("\r\n", stop_run_brk, next_nul)
                      else 1
                  )
                  while cut_run_at < stop_run_end and _is_horiz_ws(
                      text[cut_run_at]
                  ):
                    cut_run_at += 1
                  cut_run_end = stop_run_end
                  cut_run_set_cookie = not stop_run_cookie
                  cut_run_hdr_at = stop_run_hdr
                  cut_run_chain = (stop_run_cookie, stop_run_set_cookie)
                  break
                if _cut_cookie_flag_line_follows(
                    text, cur_next_ln_end, next_nul
                ):
                  # Only cookie flags and attributes come after the stop
                  # line (`; Secure`), which no pass takes into the value.
                  # When a line or paragraph separator in the stop line
                  # comes before more than such flags (`; session=...`),
                  # the value may take in that line, so it does not end
                  # here.
                  rest_at, rest_end = _text_after_line_sep(
                      text, content_start, cur_next_ln_end
                  )
                  if rest_at == -1 or _is_cookie_flag_or_attr_run(
                      text, rest_at, rest_end
                  ):
                    kept_tails.append((content_start, cur_next_ln_end))
                    break
              if (
                  strict_row_wrap
                  # A later request attribute outside the request bounds
                  # (`status=200\nPath=/billing/123456`) keeps the stop line
                  # in the cookie value, as `redact_diagnostic` does.
                  and not (
                      header == "cookie"
                      and _req_cookie_run_has_unsafe_attr(cur_next_ln_end)
                  )
                  and (
                      (
                          is_cookie_hdr
                          and not _ends_with_cookie_arrow_comma(
                              text, start, prev_trim_end
                          )
                      )
                      or not (
                          _next_line_absorbs_on_row_pass2(cur_next_ln_end, end)
                          or (
                              cur_after_follow_cred
                              and _has_following_eq_arrow_cont_from(
                                  cur_next_ln_end, end
                              )
                          )
                      )
                  )
              ) or (
                  not strict_row_wrap
                  and _rd_inline_stop_tail_is_idempotent(
                      content_start,
                      cur_next_ln_end,
                      end,
                  )
              ):
                break
              if not strict_row_wrap:
                cur_absorb_next_line_rd = True
            elif header == "cookie" and _is_safe_wrapped_diag_stop_line(
                text,
                content_start,
                next_nul,
                closer,
                allow_quoted_msg=True,
                earlier_starts=earlier_starts,
                earlier_ends=earlier_ends,
                secret_tokens=_get_hdr_secret_tokens(),
                secrets_truncated=_get_hdr_secrets_truncated(),
                cookie_semicolon_strict=True,
            ):
              # Only the request attribute bounds reject this stop line
              # (`status=200 Path=/billing/123456`). It is absorbed, and the
              # next line is absorbed too unless it is a diagnostic field that
              # survives a second pass, as for other wrapped stop lines. The
              # row path keeps the value open after it, as after an absorbed
              # out-of-bounds attribute line, so a later out-of-bounds `PATH=`
              # line in the same run of stop lines is absorbed as well.
              if strict_row_wrap:
                cur_after_follow_cred = True
              else:
                cur_absorb_next_line_rd = True
            # Unsafe trailing tokens on a diagnostic-stop line (e.g.
            # `status=401 otp=123456` or `status=401 request_id=ZZSECRET99`):
            # fail closed and absorb the entire line into the redacted header.
            if (
                not strict_row_wrap
                and not is_cookie_hdr
                and _has_following_obs_fold(text, cur_next_ln_end)
            ):
              cur_absorb_next_line_rd = True
            mid_value_wrap = False
          elif kv_key is not None and (
              not is_cookie_hdr
              or not prev_wrapped_col
              or (
                  strict_row_wrap
                  and (
                      is_cookie_arrow_comma_prev
                      or (is_cookie_hdr and cur_after_follow_cred)
                  )
              )
          ):
            if (
                not strict_row_wrap
                and (
                    kv_key in _SAFE_POST_DIAG_DURATION_KEYS
                    or kv_key in _SAFE_POST_DIAG_NUMERIC_KEYS
                )
                and not _rd_inline_stop_tail_is_idempotent(
                    content_start,
                    min(_line_stop(text, content_start), next_nul),
                    end,
                )
            ):
              cur_absorb_next_line_rd = True
              mid_value_wrap = False
            elif (
                # A request `Cookie` line led by a canonical attribute that
                # fails the request bounds (`Max-Age=123456`) stays inside
                # the cookie value, matching non-root `Path=` lines.
                _is_unsafe_cookie_attr_lead_line(
                    content_start, cur_next_ln_end
                )
                # `,` does not end a request cookie pair, so a value that
                # ends its line with `,` keeps a non-diagnostic pair on the
                # next line (`otp=123456`) inside the cookie span.
                or (
                    header == "cookie"
                    and prev_trim_end > start
                    and text[prev_trim_end - 1] == ","
                    and kv_key not in _DIAG_STOP_KEYS
                )
                or (
                    cur_after_follow_cred
                    and (
                        is_sensitive_key(kv_key)
                        or kv_key in _ROW_SHORT_SECRET_LABELS
                    )
                )
                # The line after a header name glued to the value before it
                # (`a=1!Cookie:`) is that name's value, whatever pair it
                # holds (`foo=v`).
                or (strict_row_wrap and cur_glued_value)
                or (
                    (
                        (
                            (
                                strict_row_wrap
                                or (
                                    header == "cookie"
                                    and kv_key == "path"
                                    and _is_cookie_path_attr_at(
                                        text, content_start, next_nul
                                    )
                                )
                            )
                            and is_cookie_arrow_comma_prev
                        )
                        or (is_cookie_hdr and cur_after_follow_cred)
                    )
                    and (
                        (
                            not strict_row_wrap
                            and is_cookie_hdr
                            and cur_after_follow_cred
                        )
                        or _next_line_absorbs_on_row_pass2(
                            cur_next_ln_end, end
                        )
                        or not _cached_is_safe_cookie_attr_only_line(
                            content_start, cur_next_ln_end
                        )
                    )
                )
                or _line_has_unsafe_diag_stop_tail(
                text,
                content_start,
                next_nul,
                closer,
                earlier_starts=earlier_starts,
                earlier_ends=earlier_ends,
                secret_tokens=_get_hdr_secret_tokens(),
                secrets_truncated=_get_hdr_secrets_truncated(),
                cookie_semicolon_strict=is_cookie_hdr,
            ) or (
                not strict_row_wrap
                and is_auth_hdr
                and (
                    wrapped_empty_header
                    or kv_key in _SAFE_POST_DIAG_DURATION_KEYS
                    or kv_key in _SAFE_POST_DIAG_NUMERIC_KEYS
                )
                and not _is_safe_wrapped_diag_stop_line(
                    text,
                    content_start,
                    next_nul,
                    closer,
                    allow_quoted_msg=False,
                    earlier_starts=earlier_starts,
                    earlier_ends=earlier_ends,
                    secret_tokens=_get_hdr_secret_tokens(),
                    secrets_truncated=_get_hdr_secrets_truncated(),
                )
            )
            ):
              mid_value_wrap = False
              if _is_unsafe_cookie_attr_lead_line(
                  content_start, cur_next_ln_end
              ):
                # Like a safe attribute line, an absorbed out-of-bounds
                # attribute line carries a following line that a second pass
                # would absorb, whatever character the attribute value ends
                # with (for example non-ASCII digits).
                cur_after_follow_cred = True
                if not strict_row_wrap and _next_line_absorbs_on_row_pass2(
                    cur_next_ln_end, end
                ):
                  cur_absorb_next_line_rd = True
            else:
              break
          if mid_value_wrap and (
              text.startswith("Traceback ", content_start, next_nul)
              or text.startswith('File "', content_start, next_nul)
          ):
            break
        elif (
            not rd_force_absorb_line
            and is_yaml_list_cont
            and yaml_list_marker != "-"
            and not is_cookie_hdr
        ):
          if prev_trim_end > start and text[prev_trim_end - 1] != "\\":
            list_item_start = content_start + 1
            while list_item_start < next_nul and _is_horiz_ws(
                text[list_item_start]
            ):
              list_item_start += 1
            kv_key = _match_diag_kv_prefix(
                text, list_item_start, next_nul, closer
            )
            if kv_key in _DIAG_STOP_KEYS and _is_safe_wrapped_diag_stop_line(
                text,
                list_item_start,
                next_nul,
                closer,
                allow_quoted_msg=False,
                allow_extended_keys=False,
                earlier_starts=earlier_starts,
                earlier_ends=earlier_ends,
                secret_tokens=_get_hdr_secret_tokens(),
                secrets_truncated=_get_hdr_secrets_truncated(),
            ):
              if (
                  strict_row_wrap
                  and (
                      is_cookie_hdr
                      or not _next_line_absorbs_on_row_pass2(
                          cur_next_ln_end, end
                      )
                  )
              ) or (
                  not strict_row_wrap
                  and _rd_inline_stop_tail_is_idempotent(
                      list_item_start,
                      cur_next_ln_end,
                      end,
                      strip_list_marker=yaml_list_marker,
                  )
              ):
                break
              if not strict_row_wrap:
                cur_absorb_next_line_rd = True
        elif not rd_force_absorb_line and is_auth_hdr:
          # Fail closed for wrapped Authorization / Proxy-Authorization lines:
          # stop only when the entire wrapped line consists of validated
          # diagnostic stop fields so trailing secrets or unvalidated fields
          # on a status line are always redacted.
          if prev_trim_end > start and text[prev_trim_end - 1] != "\\":
            kv_key = _match_diag_kv_prefix(
                text, content_start, next_nul, closer
            )
            if kv_key in _DIAG_STOP_KEYS:
              if _is_safe_wrapped_diag_stop_line(
                  text,
                  content_start,
                  next_nul,
                  closer,
                  allow_quoted_msg=True,
                  earlier_starts=earlier_starts,
                  earlier_ends=earlier_ends,
                  secret_tokens=_get_hdr_secret_tokens(),
                  secrets_truncated=_get_hdr_secrets_truncated(),
              ):
                if (
                    strict_row_wrap
                    and (
                        (
                            is_cookie_hdr
                            and not _ends_with_cookie_arrow_comma(
                                text, start, prev_trim_end
                            )
                        )
                        or not (
                            _next_line_absorbs_on_row_pass2(
                                cur_next_ln_end, end
                            )
                            or (
                                cur_after_follow_cred
                                and _has_following_eq_arrow_cont_from(
                                    cur_next_ln_end, end
                                )
                            )
                        )
                    )
                ) or (
                    not strict_row_wrap
                    and _rd_inline_stop_tail_is_idempotent(
                        content_start,
                        cur_next_ln_end,
                        end,
                    )
                ):
                  break
                if not strict_row_wrap:
                  cur_absorb_next_line_rd = True
              elif not strict_row_wrap and _has_following_obs_fold(
                  text, cur_next_ln_end
              ):
                cur_absorb_next_line_rd = True
        ctx.advance_to(text, content_start)
        if saved_quote_stack and not ctx.quote_stack:
          ctx.quote_stack[:] = saved_quote_stack
          ctx.quote_open_positions[:] = saved_quote_open_positions
        next_hdr_stop = min(max(content_start, ctx.trimmed_line_stop), next_nul)
        if next_hdr_stop <= content_start:
          if auth_scheme_only and not strict_row_wrap:
            rejected_scheme_wrap = True
          break
        next_end = _header_value_stop(
            text,
            content_start,
            next_hdr_stop,
            closer,
            outer_closer,
            ctx.char_cache,
            ctx.http_block_eol,
        )
        if header == "set-cookie":
          ck_cut_at = _wrapped_line_inline_cookie_cut(
              text, content_start, next_end
          )
          if ck_cut_at != -1:
            # A request `Cookie:` header with its value on a wrapped line ends
            # the `Set-Cookie` value before it, as on the header line, so that
            # header gets the request attribute bounds: the value stops after
            # this line, and is cut there once it reaches that header.
            ck_cut_stop = next_hdr_stop
            ck_snap = ctx.snapshot()

        def _allow_eq_angle_closer_for_tok(
            k_pos: int, tok_end_pos: int
        ) -> bool:
          """True when `=>` inside an open `<...>` should be treated as Base64
          `=` plus a closing `>` rather than a fat-arrow continuation operator."""
          if is_cookie_hdr or not _has_unclosed_encloser_before(
              text,
              hdr_line_start,
              match_start,
              ">",
              open_enclosers=hdr_open_enclosers,
          ):
            return False
          def _is_safe_angle_hash_comment(c_start: int, c_end: int) -> bool:
            """True when a `# ...` comment after `=>` contains only explicit
            short benign comment words (never secrets, hex, or echoes)."""
            if _text_echoes_secret_tokens(
                text,
                c_start,
                c_end,
                _get_hdr_secret_tokens(tok_end_pos),
                _get_hdr_secrets_truncated(tok_end_pos),
            ):
              return False
            cp = c_start
            c_toks = 0
            while cp < c_end:
              while cp < c_end and _is_horiz_ws(text[cp]):
                cp += 1
              if cp >= c_end:
                break
              c_toks += 1
              if c_toks > 8:
                return False
              ce = cp
              while ce < c_end and not _is_horiz_ws(text[ce]):
                ce += 1
              ctok = text[cp:ce].rstrip(".,;:!?")
              if ctok and ctok not in (
                  "ok",
                  "done",
                  "note",
                  "end",
                  "tag",
                  "info",
                  "true",
                  "false",
                  "none",
                  "null",
                  "debug",
                  "retry",
                  "valid",
                  "error",
                  "warn",
                  "closed",
                  "benign",
                  "normal",
                  "check",
                  "status",
                  "header",
                  "metric",
                  "comment",
              ):
                return False
              cp = ce
            return True

          def _next_line_has_eq_arrow_cont() -> bool:
            """True when the lines following `next_hdr_stop` (chaining across
            consecutive safe `_DIAG_STOP_KEYS` lines) end in an absorbable
            secret continuation (including `SECRET` or `Bearer sec`)."""
            return next_end == next_hdr_stop and _has_following_eq_arrow_cont_from(
                next_hdr_stop, tok_end_pos
            )

          after_gt = k_pos
          while after_gt < next_end and _is_horiz_ws(text[after_gt]):
            after_gt += 1
          if after_gt < next_end:
            if _next_line_has_eq_arrow_cont():
              return False
            if text[after_gt] in ",;)]}\"'":
              return True
            if text[after_gt] == "#":
              return _is_safe_angle_hash_comment(after_gt + 1, next_end)
            if (
                _match_diag_kv_prefix(text, after_gt, next_end, closer)
                in _DIAG_STOP_KEYS
                and _is_safe_wrapped_diag_stop_line(
                    text,
                    after_gt,
                    next_end,
                    closer,
                    allow_quoted_msg=True,
                    earlier_starts=earlier_starts,
                    earlier_ends=earlier_ends,
                    secret_tokens=_get_hdr_secret_tokens(tok_end_pos),
                    secrets_truncated=_get_hdr_secrets_truncated(tok_end_pos),
                )
            ):
              return True
            if (
                _LOG_PREFIX_LINE_RE.match(text, after_gt, next_end) is not None
                or _is_sibling_http_header_line(
                    text,
                    after_gt,
                    next_end,
                    next_indent,
                    base_indent,
                    header_re,
                )
            ):
              return True
            t_e = after_gt
            while t_e < next_end and not _is_horiz_ws(text[t_e]):
              t_e += 1
            if t_e > after_gt:
              gt_tok = text[after_gt:t_e]
              if (
                  "_" in gt_tok
                  and not gt_tok.startswith("_")
                  and not gt_tok.endswith("_")
                  and all(("a" <= c <= "z") or c == "_" for c in gt_tok)
                  and not is_sensitive_key(gt_tok)
              ):
                r_p = t_e
                while r_p < next_end and _is_horiz_ws(text[r_p]):
                  r_p += 1
                if r_p >= next_end or text[r_p] in ",;)]}\"'":
                  return True
                if text[r_p] == "#":
                  return _is_safe_angle_hash_comment(r_p + 1, next_end)
                if (
                    _match_diag_kv_prefix(text, r_p, next_end, closer)
                    in _DIAG_STOP_KEYS
                    and _is_safe_wrapped_diag_stop_line(
                        text,
                        r_p,
                        next_end,
                        closer,
                        allow_quoted_msg=True,
                        earlier_starts=earlier_starts,
                        earlier_ends=earlier_ends,
                        secret_tokens=_get_hdr_secret_tokens(tok_end_pos),
                        secrets_truncated=_get_hdr_secrets_truncated(
                            tok_end_pos
                        ),
                    )
                ):
                  return True
            return False
          if next_end < next_hdr_stop:
            return True
          ob_p = next_hdr_stop
          while ob_p < next_nul and _is_horiz_ws(text[ob_p]):
            ob_p += 1
          if ob_p >= next_nul or text[ob_p] not in "\r\n":
            return True
          ob_nl = (
              ob_p + 2
              if (
                  text[ob_p] == "\r"
                  and ob_p + 1 < next_nul
                  and text[ob_p + 1] == "\n"
              )
              else ob_p + 1
          )
          if ob_nl >= next_nul or text[ob_nl] in "\r\n":
            return True
          if _is_horiz_ws(text[ob_nl]):
            is_blank_i, is_log_or_sib_i = _is_indented_log_or_sibling_header(
                ob_nl
            )
            return is_blank_i or is_log_or_sib_i
          nxt_e = min(_line_stop(text, ob_nl), next_nul)
          if (
              _is_sibling_http_header_line(
                  text, ob_nl, next_nul, 0, base_indent, header_re
              )
              or _LOG_PREFIX_LINE_RE.match(text, ob_nl, next_nul) is not None
          ):
            return True
          if _strip_horiz_ws(text[ob_nl:nxt_e]) in _ARROW_OP_TOKENS:
            return False
          if _match_diag_kv_prefix(text, ob_nl, nxt_e, closer) in _DIAG_STOP_KEYS:
            return _is_safe_wrapped_diag_stop_line(
                text,
                ob_nl,
                next_nul,
                closer,
                allow_quoted_msg=True,
                earlier_starts=earlier_starts,
                earlier_ends=earlier_ends,
                secret_tokens=_get_hdr_secret_tokens(tok_end_pos),
                secrets_truncated=_get_hdr_secrets_truncated(tok_end_pos),
            ) and not _next_line_absorbs_on_row_pass2(nxt_e, tok_end_pos)
          if _cached_row_unindented_header_cont(
              ob_nl, nxt_e, after_secret_label=True
          ) or _next_line_absorbs_on_row_pass2(next_hdr_stop, tok_end_pos):
            return False
          return True

        def _next_line_is_idempotent_rd_diag_kv(
            after_pos: int, tok_end_pos: int
        ) -> bool:
          """True when the next line after `after_pos` is an unindented,
          validated safe diagnostic KV stop line whose tail stays Pass-2
          idempotent after newline-to-space flattening in `redact_diagnostic`."""
          ob_p = after_pos
          while ob_p < next_nul and _is_horiz_ws(text[ob_p]):
            ob_p += 1
          if ob_p >= next_nul or text[ob_p] not in "\r\n":
            return False
          ob_nl = (
              ob_p + 2
              if (
                  text[ob_p] == "\r"
                  and ob_p + 1 < next_nul
                  and text[ob_p + 1] == "\n"
              )
              else ob_p + 1
          )
          if (
              ob_nl >= next_nul
              or text[ob_nl] in "\r\n"
              or _is_horiz_ws(text[ob_nl])
          ):
            return False
          nxt_e = min(_line_stop(text, ob_nl), next_nul)
          nxt_kv = _match_diag_kv_prefix(text, ob_nl, nxt_e, closer)
          m_sp_kv = (
              _SPACED_DIAG_KEY_RE.match(text, ob_nl, nxt_e)
              if is_cookie_hdr and nxt_kv is None
              else None
          )
          if m_sp_kv is not None:
            # A diagnostic line with whitespace around `=` (`path = /x`).
            if _is_request_cookie_attr_name(m_sp_kv.group(1)) or not (
                _is_safe_spaced_diag_stop_line(
                    text,
                    ob_nl,
                    next_nul,
                    closer,
                    secret_tokens=_get_hdr_secret_tokens(tok_end_pos),
                    secrets_truncated=_get_hdr_secrets_truncated(tok_end_pos),
                )
                and _rd_inline_stop_tail_is_idempotent(
                    ob_nl, nxt_e, tok_end_pos, spaced_eq=True
                )
            ):
              return False
          elif nxt_kv not in _DIAG_STOP_KEYS or (
              is_cookie_hdr
              and nxt_kv == "path"
              and _is_cookie_path_attr_at(text, ob_nl, next_nul)
          ):
            return False
          elif not (
              _is_safe_wrapped_diag_stop_line(
                  text,
                  ob_nl,
                  next_nul,
                  closer,
                  allow_quoted_msg=True,
                  earlier_starts=earlier_starts,
                  earlier_ends=earlier_ends,
                  secret_tokens=_get_hdr_secret_tokens(tok_end_pos),
                  secrets_truncated=_get_hdr_secrets_truncated(tok_end_pos),
                  cookie_semicolon_strict=is_cookie_hdr,
                  request_cookie=header == "cookie",
              )
              and _rd_inline_stop_tail_is_idempotent(ob_nl, nxt_e, tok_end_pos)
          ):
            return False
          if is_cookie_hdr and nxt_e < next_nul:
            # Do not stop before a diagnostic KV whose following line is a
            # capitalized cookie `Path=/...` attribute (which on `Cookie:` is
            # unbounded and on `Set-Cookie:` would be flattened without `;`).
            p2 = nxt_e
            while p2 < next_nul and _is_horiz_ws(text[p2]):
              p2 += 1
            if p2 < next_nul and text[p2] in "\r\n":
              p2_nl = (
                  p2 + 2
                  if (
                      text[p2] == "\r"
                      and p2 + 1 < next_nul
                      and text[p2 + 1] == "\n"
                  )
                  else p2 + 1
              )
              if p2_nl < next_nul and _is_cookie_path_attr_at(
                  text, p2_nl, next_nul
              ):
                p2_e = min(_line_stop(text, p2_nl), next_nul)
                if not _cached_is_safe_cookie_attr_only_line(p2_nl, p2_e) or (
                    header == "set-cookie"
                    and text[p2_nl + 5 : p2_e].strip() != "/"
                ):
                  return False
          return True
        continues_param_list = False
        mid_value_wrap_cont = False
        param_scan_start = content_start
        param_init_end = content_start
        init_expires_date_tokens = 0
        if (
            mid_value_wrap
            and inline_hdr_value_line
            and next_end == next_hdr_stop
        ):
          # The value line of an inline header that ends the line before it
          # is taken whole, also when it holds more than one token
          # (`Authorization:` and then `Bearer [REDACTED]`), so the line after
          # it, which goes on with the cookie list, is judged next.
          end = next_end
          cur_line_start = line_start
          cur_line_end = next_end
          cur_hdr_stop = next_hdr_stop
          wrapped_mid_token = False
          wrapped_delim_eol = False
          continue
        if (
            mid_value_wrap
            and is_cookie_hdr
            and not leading_cookie_delim
            and next_end == next_hdr_stop
            and _starts_with_ws_parted_cookie_flags(
                text, content_start, next_end
            )
            and _next_line_absorbs_on_row_pass2(next_hdr_stop, next_end)
            and not _next_line_ends_in_inline_header_name(
                text, next_hdr_stop, next_nul
            )
        ):
          # A line of cookie flags that only whitespace parts from more of
          # the line (`Secure SameSite=Lax`) after a value that the line
          # before leaves open is taken whole, as a lone flag line (`Secure`)
          # is, when the line after it goes on with the cookie list, so that
          # line is read as well, as for such flags after a delimiter (see
          # the parameter scan below).
          end = next_end
          cur_line_start = line_start
          cur_line_end = next_end
          cur_hdr_stop = next_hdr_stop
          wrapped_mid_token = False
          wrapped_delim_eol = False
          prev_follow_cred_wrap = True
          if not strict_row_wrap:
            absorb_next_line_rd = True
          continue
        if mid_value_wrap:
          # Same-indent or de-indented continuation after a mid-token line
          # break (e.g. a 79-column wrapped bearer/API/cookie token): consume
          # contiguous wrapped fragments while stopping on trailing prose.
          can_continue_params = bool(
              cont_delims and (is_cookie_hdr or _is_param_auth())
          )
          if leading_cookie_delim:
            scan_p = content_start
            # Skip the whole run of leading delimiters; a request cookie line
            # led by `;,` (`;, name=value`) opens a pair like `;;`.
            while scan_p < next_end and (
                text[scan_p] in cont_delims
                or (is_cookie_hdr and text[scan_p] == ",")
                or _is_horiz_ws(text[scan_p])
            ):
              scan_p += 1
            if scan_p >= next_end:
              break
            continues_param_list = True
            param_scan_start = scan_p
            param_init_end = content_start
          else:
            if can_continue_params:
              # Track unescaped double-quote parity incrementally across the
              # header so tok_k never splits inside a quoted value.
              q_i = param_q_scanned_to
              q_bs = 0
              while q_i < prev_trim_end:
                qc = text[q_i]
                if qc == "\\":
                  q_bs += 1
                else:
                  if qc == '"' and (q_bs % 2 == 0):
                    param_in_dquote = not param_in_dquote
                  q_bs = 0
                q_i += 1
              param_q_scanned_to = prev_trim_end
            tok_k = content_start
            in_dq = param_in_dquote if can_continue_params else False
            tok_bs = 0
            tok_saw_dquote = False
            last_close_dq_pos = -1
            first_ws_in_dq = -1
            while tok_k < next_end:
              tc = text[tok_k]
              if can_continue_params:
                if tc == "\\":
                  tok_bs += 1
                  tok_k += 1
                  continue
                if tc == '"' and (tok_bs % 2 == 0):
                  if (
                      in_dq
                      and first_ws_in_dq != -1
                      and tok_k + 1 < next_end
                      and not (
                          _is_horiz_ws(text[tok_k + 1])
                          or text[tok_k + 1] in cont_delims
                          or text[tok_k + 1] in _LONE_CRED_TRAIL_PUNCT
                      )
                  ):
                    # Quote immediately followed by a word after whitespace
                    # (e.g. `err="bad request"`) is an opening prose quote,
                    # not the closing quote of the wrapped header value.
                    tok_k = first_ws_in_dq
                    break
                  if in_dq:
                    last_close_dq_pos = tok_k
                  in_dq = not in_dq
                  tok_saw_dquote = True
                  tok_bs = 0
                  tok_k += 1
                  continue
                tok_bs = 0
                if _is_horiz_ws(tc):
                  if not in_dq:
                    break
                  if first_ws_in_dq == -1:
                    first_ws_in_dq = tok_k
                  tok_k += 1
                  continue
                if not in_dq and tc in cont_delims:
                  tok_k += 1
                  break
              else:
                if _is_horiz_ws(tc):
                  break
              tok_k += 1
            if in_dq and first_ws_in_dq != -1:
              # Quote never closed on this line: rewind to first horizontal
              # whitespace so unclosed-quote diagnostic prose is not absorbed.
              tok_k = first_ws_in_dq
            closed_dquote_on_line = bool(
                can_continue_params and param_in_dquote and not in_dq
            )
            tok_closed_own_dquote = bool(
                can_continue_params
                and not param_in_dquote
                and tok_saw_dquote
                and not in_dq
            )
            tok_end = _strip_trailing_cred_punct_end(text, content_start, tok_k)
            if (
                tok_closed_own_dquote
                and last_close_dq_pos >= tok_end
                and last_close_dq_pos < tok_k
                and not any(
                    ch in ")}]>'" for ch in text[last_close_dq_pos + 1 : tok_k]
                )
            ):
              tok_end = last_close_dq_pos + 1
            if tok_end == content_start:
              break
            after_ws = tok_k
            while after_ws < next_end and _is_horiz_ws(text[after_ws]):
              after_ws += 1
            raw_has_cont_delim = (
                can_continue_params
                and tok_end < tok_k
                and text[tok_k - 1] in cont_delims
            )
            raw_spaced_cont_delim = (
                can_continue_params
                and is_cookie_hdr
                and not raw_has_cont_delim
                and after_ws < next_end
                and text[after_ws] in cont_delims
            )
            closed_dq_ok = closed_dquote_on_line or tok_closed_own_dquote
            wrapper_closer_chars = ")}]>'" if closed_dq_ok else ")}]>'\""
            delim_slice_start = (
                max(tok_end, last_close_dq_pos + 1)
                if (closed_dq_ok and last_close_dq_pos >= 0)
                else tok_end
            )
            delim_slice_end = tok_k - 1 if raw_has_cont_delim else tok_k
            has_wrapper_closer_before_delim = (
                (raw_has_cont_delim or raw_spaced_cont_delim)
                and any(
                    ch in wrapper_closer_chars
                    for ch in text[delim_slice_start:delim_slice_end]
                )
            )
            has_cont_delim = (
                raw_has_cont_delim and not has_wrapper_closer_before_delim
            )
            spaced_cont_delim = (
                raw_spaced_cont_delim and not has_wrapper_closer_before_delim
            )
            if (
                tok_end < tok_k
                and text[tok_end] == ":"
                and not _is_row_or_camel_secret_label(
                    text[content_start:tok_end]
                )
                and not (
                    closed_dq_ok
                    and last_close_dq_pos >= 0
                    and tok_end < last_close_dq_pos
                )
                and not (
                    can_continue_params
                    and is_cookie_hdr
                    and (has_cont_delim or spaced_cont_delim)
                )
            ):
              break
            first_tok = text[content_start:tok_end]
            if not any(ch.isalnum() for ch in first_tok):
              break
            is_cookie_arrow_first_tok = is_cookie_hdr and _is_cookie_arrow_suffix(
                text, content_start, tok_end, tok_k
            )
            is_non_cred_keyword = (
                first_tok in _SQL_AND_CLI_STOP_WORDS
                or first_tok.lower() in _SHORT_PROSE_STOP_WORDS
            )
            mw_detached_colon = bool(
                after_ws < next_end
                and text[after_ws] == ":"
                and (
                    after_ws + 1 == next_end
                    or _is_horiz_ws(text[after_ws + 1])
                )
            )
            mw_after_colon_ws = after_ws
            mw_detached_colon_eol = False
            if mw_detached_colon:
              mw_after_colon_ws = after_ws + 1
              while mw_after_colon_ws < next_end and _is_horiz_ws(
                  text[mw_after_colon_ws]
              ):
                mw_after_colon_ws += 1
              mw_detached_colon_eol = (
                  mw_after_colon_ws == next_end
                  or text[mw_after_colon_ws] == "#"
              )
            if tok_k == next_end or (
                _is_row_or_camel_secret_label(first_tok)
                and (
                    (
                        after_ws < next_end
                        and text[after_ws] == "#"
                        and tok_end < tok_k
                        and text[tok_end:tok_k] == ":"
                    )
                    or (mw_detached_colon and mw_detached_colon_eol)
                )
            ):
              if (
                  _is_row_or_camel_secret_label(first_tok)
                  and (
                      (tok_end < tok_k and text[tok_end:tok_k] == ":")
                      or (mw_detached_colon and mw_detached_colon_eol)
                  )
              ):
                end = next_end
                cur_line_start = line_start
                cur_line_end = next_end
                cur_hdr_stop = next_hdr_stop
                wrapped_mid_token = False
                wrapped_delim_eol = False
                prev_follow_cred_wrap = True
                continue
              if (
                  not prev_mid_long_token
                  and not closed_dquote_on_line
                  and len(first_tok) <= 12
                  and (
                      is_non_cred_keyword
                      # A bare cookie flag line (`HttpOnly,`) is an attribute
                      # like `Secure,`, not a wrapped credential fragment.
                      or (
                          strict_row_wrap
                          and is_cookie_hdr
                          and first_tok.lower() in _SET_COOKIE_FLAG_ATTRS
                      )
                      or (
                          first_tok.isalpha()
                          and not _looks_like_wrapped_cred_fragment(first_tok)
                          and not (
                              (row_after_scheme or cur_after_follow_cred)
                              and len(first_tok) >= 3
                              and first_tok.lower()
                              not in _ROW_PROSE_SINGLE_WORDS
                              and first_tok.lower()
                              not in _ROW_SHORT_3CHAR_PROSE_WORDS
                          )
                      )
                  )
              ):
                if cur_after_follow_cred and not strict_row_wrap:
                  end = next_end
                  cur_line_start = line_start
                  cur_line_end = next_end
                  cur_hdr_stop = next_hdr_stop
                  wrapped_mid_token = False
                  wrapped_delim_eol = False
                  prev_follow_cred_wrap = True
                  continue
                break
              if has_cont_delim:
                # Preserve trailing ';' / ',' at EOL for Cookie and parameterized
                # Authorization headers so line 3 continues via ends_with_delim.
                end = tok_k
                cur_line_start = line_start
                cur_line_end = tok_k
                cur_hdr_stop = next_hdr_stop
                wrapped_mid_token = True
                wrapped_delim_eol = is_cookie_hdr
                continue
              if not is_cookie_hdr and _arrow_op_at_token_end(
                  text,
                  content_start,
                  tok_end,
                  tok_k,
                  allow_eq_angle_closer=_allow_eq_angle_closer_for_tok(
                      tok_k, tok_end
                  ),
              ):
                end = tok_k
                cur_line_start = line_start
                cur_line_end = tok_k
                cur_hdr_stop = next_hdr_stop
                wrapped_mid_token = False
                wrapped_delim_eol = False
                prev_follow_cred_wrap = True
                saw_secret_label_wrap = True
                if not strict_row_wrap and not _next_line_is_safe_rd_diag_stop(
                    next_hdr_stop, tok_k
                ):
                  absorb_next_line_rd = True
                continue
              if (
                  is_cookie_arrow_first_tok
                  or (
                      is_cookie_hdr
                      and tok_end < tok_k
                      and text[tok_end:tok_k] == ">"
                  )
              ):
                end = tok_k
                cur_line_start = line_start
                cur_line_end = tok_k
                cur_hdr_stop = next_hdr_stop
                wrapped_mid_token = bool(text[tok_k - 1] == ";")
                wrapped_delim_eol = False
                if (
                    not strict_row_wrap
                    and text[tok_k - 1] != ";"
                    and not _next_line_is_safe_rd_diag_stop(
                        next_hdr_stop, tok_k
                    )
                ):
                  absorb_next_line_rd = True
                continue
              if (
                  tok_end < tok_k
                  and _is_unmatched_trailing_closer(
                      content_start,
                      tok_end,
                      tok_k,
                      content_start,
                      next_end,
                      in_dquote_open=False,
                  )
              ):
                end = tok_k
                cur_line_start = line_start
                cur_line_end = tok_k
                cur_hdr_stop = next_hdr_stop
                wrapped_mid_token = False
                wrapped_delim_eol = False
                if is_cookie_hdr:
                  if _has_following_obs_fold(text, next_hdr_stop):
                    continue
                  if next_hdr_stop < next_nul:
                    ck_nl = next_hdr_stop
                    if text[ck_nl] == "\r":
                      ck_nl += 1
                    if ck_nl < next_nul and text[ck_nl] == "\n":
                      ck_nl += 1
                      ck_ln_e = min(_line_stop(text, ck_nl), next_nul)
                      if ck_ln_e > ck_nl and (
                          (
                              _match_diag_kv_prefix(
                                  text, ck_nl, ck_ln_e, closer
                              )
                              in _DIAG_STOP_KEYS
                              and _has_following_obs_fold(text, ck_ln_e)
                          )
                          or _is_unsafe_delimited_cookie_attr_or_flag_line(
                              ck_nl, ck_ln_e
                          )
                          or (
                              (
                                  _cached_is_safe_cookie_attr_only_line(
                                      ck_nl, ck_ln_e
                                  )
                                  or _is_trailing_delim_cookie_attr_or_flag_line(
                                      ck_nl, ck_ln_e
                                  )
                                  or _is_leading_delim_safe_cookie_attr_line(
                                      ck_nl, ck_ln_e
                                  )
                              )
                              and _next_line_absorbs_on_row_pass2(
                                  ck_ln_e, tok_k
                              )
                          )
                      ):
                        continue
                  break
                if (
                    not strict_row_wrap
                    and not _next_line_is_safe_rd_diag_stop(
                        next_hdr_stop, tok_k
                    )
                ):
                  absorb_next_line_rd = True
                continue
              end = tok_end
              cur_line_start = line_start
              cur_hdr_stop = next_hdr_stop
              wrapped_mid_token = not (
                  cur_after_follow_cred and not strict_row_wrap
              )
              wrapped_delim_eol = False
              if cur_after_follow_cred and not strict_row_wrap:
                prev_follow_cred_wrap = True
              if (
                  tok_end < tok_k
                  and text[tok_end:tok_k] == "."
                  and (
                      len(first_tok) >= 12
                      or prev_mid_long_token
                      or _looks_like_wrapped_cred_fragment(first_tok)
                  )
              ):
                # Keep `end` before the trailing '.' (so a sentence-ending dot
                # is preserved if line 3 is prose) while advancing cur_line_end
                # to EOL so a 3-line dot-wrapped JWT/token continues onto line 3.
                cur_line_end = tok_k
                continue
              cur_line_end = tok_end
              if (
                  tok_end < tok_k
                  and all(ch in ";," for ch in text[tok_end:tok_k])
                  and (
                      not is_cookie_hdr
                      or (
                          header == "cookie"
                          and all(ch == "," for ch in text[tok_end:tok_k])
                      )
                  )
              ):
                end = tok_k
                cur_line_end = tok_k
                if _next_line_absorbs_on_row_pass2(next_hdr_stop, tok_k):
                  continue
                break
              if tok_end < tok_k and any(
                  ch in _LONE_CRED_CLOSING_PUNCT for ch in text[tok_end:tok_k]
              ):
                break
              continue
            # Multi-token line: never swallow HTTP protocol/status/method lines
            # or plain English diagnostic prose after an unwrapped header.
            if (
                _HTTP_PROTO_PREFIX_RE.match(text, content_start, next_end)
                is not None
                or _HTTP_STATUS_LINE_RE.match(text, content_start, next_end)
                is not None
                or first_tok in _HTTP_METHOD_WORDS
            ):
              break
            is_title_prose_word = (
                len(first_tok) <= 14
                and first_tok[0].isupper()
                and first_tok[1:].islower()
                and first_tok.isalpha()
            )
            tok_unmatched_closer = bool(
                not is_cookie_hdr
                and tok_end < tok_k
                and _is_unmatched_closing_wrapper(
                    text,
                    tok_end,
                    tok_k,
                    hdr_line_start,
                    match_start,
                    open_enclosers=hdr_open_enclosers,
                )
            )
            has_attached_closer = (
                tok_end < tok_k
                and not tok_unmatched_closer
                and text[tok_end] in _LONE_CRED_CLOSING_PUNCT
            )
            is_prose_starter = (
                first_tok.isalpha()
                and not has_attached_closer
                and not (
                    prev_mid_long_token
                    and (has_cont_delim or spaced_cont_delim)
                )
                and (
                    is_title_prose_word
                    or first_tok.lower() in _COMMON_PROSE_LEAD_WORDS
                )
            )
            # Scan leading non-stop continuation tokens on this line in O(line_len)
            # to locate the first _DIAG_STOP_KEYS token (if any) before deciding
            # whether to stop before a validated safe tail or absorb the whole line.
            diag_stop_pos = -1
            diag_stop_end = tok_k if tok_unmatched_closer else tok_end
            if after_ws < next_end:
              first_after_kv = _match_diag_kv_prefix(
                  text, after_ws, next_end, closer
              )
              if first_after_kv in _DIAG_STOP_KEYS:
                diag_stop_pos = after_ws
              elif (
                  not has_cont_delim
                  and not spaced_cont_delim
                  and not is_prose_starter
                  and not has_attached_closer
                  and _LOG_PREFIX_LINE_RE.match(text, after_ws, next_end) is None
                  and not _is_sibling_http_header_line(
                      text,
                      after_ws,
                      next_end,
                      next_indent,
                      base_indent,
                      header_re,
                  )
              ):
                scan_cont = after_ws
                cont_end_acc = tok_end
                while scan_cont < next_end:
                  while scan_cont < next_end and _is_horiz_ws(text[scan_cont]):
                    scan_cont += 1
                  if scan_cont >= next_end:
                    break
                  cand_kv = _match_diag_kv_prefix(
                      text, scan_cont, next_end, closer
                  )
                  if cand_kv in _DIAG_STOP_KEYS:
                    diag_stop_pos = scan_cont
                    diag_stop_end = cont_end_acc
                    break
                  look_end = min(
                      next_end, scan_cont + _BOUNDED_LINE_PREFIX_LOOKAHEAD
                  )
                  if (
                      _match_log_prefix_bounded(text, scan_cont, next_end)
                      or _is_sibling_http_header_line(
                          text,
                          scan_cont,
                          look_end,
                          next_indent,
                          base_indent,
                          header_re,
                          full_limit=next_end,
                      )
                  ):
                    break
                  t_end = scan_cont
                  while t_end < next_end and not _is_horiz_ws(text[t_end]):
                    t_end += 1
                  if (
                      is_cookie_hdr
                      and text[scan_cont:t_end].lower() in _COMMON_PROSE_LEAD_WORDS
                  ):
                    break
                  cont_end_acc = t_end
                  scan_cont = t_end
            after_diag_is_safe = bool(
                diag_stop_pos != -1
                and _is_safe_diag_kv_line(
                    text,
                    diag_stop_pos,
                    next_end,
                    closer,
                    allow_id_keys=True,
                    allow_redacted_val=True,
                    allow_trailing_punct=True,
                    allow_quoted_msg=True,
                    allow_extended_keys=True,
                    earlier_starts=earlier_starts,
                    earlier_ends=earlier_ends,
                    secret_tokens=_get_hdr_secret_tokens(diag_stop_end),
                    secrets_truncated=_get_hdr_secrets_truncated(diag_stop_end),
                    cookie_semicolon_strict=is_cookie_hdr,
                )
                and not _has_following_obs_fold(text, next_hdr_stop)
                # A request cookie attribute outside the request bounds
                # (`session= Path=/billing/123456`) is not a safe tail.
                and not (
                    header == "cookie"
                    and _has_unsafe_request_cookie_attr_field(
                        text, diag_stop_pos, next_end
                    )
                )
            )
            rd_tail_unsafe_mw = False
            if (
                after_diag_is_safe
                and is_cookie_hdr
                and diag_stop_end < diag_stop_pos
                and (
                    (
                        not strict_row_wrap
                        and any(
                            ch in ")]}>,;"
                            for ch in text[diag_stop_end:diag_stop_pos]
                        )
                    )
                    or (
                        strict_row_wrap
                        and ">" in text[diag_stop_end:diag_stop_pos]
                    )
                )
            ):
              after_diag_is_safe = False
              if not strict_row_wrap:
                rd_tail_unsafe_mw = True
            if after_diag_is_safe and next_end == next_hdr_stop:
              if strict_row_wrap:
                if _next_line_absorbs_on_row_pass2(
                    next_hdr_stop, diag_stop_end
                ):
                  after_diag_is_safe = False
              elif not _rd_inline_stop_tail_is_idempotent(
                  diag_stop_pos, next_hdr_stop, diag_stop_end
              ):
                after_diag_is_safe = False
                rd_tail_unsafe_mw = True
            after_has_unsafe_diag = bool(
                diag_stop_pos != -1 and not after_diag_is_safe
            )
            after_log_prefix = bool(
                after_ws < next_end
                and _LOG_PREFIX_LINE_RE.match(text, after_ws, next_end)
                is not None
            )
            after_sibling_hdr = bool(
                after_ws < next_end
                and not (
                    not is_cookie_hdr
                    and _is_bare_auth_scheme_line(text, after_ws, next_end)
                )
                and _is_sibling_http_header_line(
                    text,
                    after_ws,
                    next_end,
                    next_indent,
                    base_indent,
                    header_re,
                )
            )
            after_is_stop = after_ws < next_end and (
                after_diag_is_safe
                or after_log_prefix
                or after_sibling_hdr
            )
            after_tok_low = ""
            if after_ws < next_end:
              at_end = after_ws
              while at_end < next_end and not _is_horiz_ws(text[at_end]):
                at_end += 1
              at_clean = _strip_trailing_cred_punct_end(
                  text, after_ws, at_end
              )
              if at_clean > after_ws:
                after_tok_low = text[after_ws:at_clean].lower()
            is_first_secret_label = _is_row_or_camel_secret_label(first_tok)
            first_has_colon = (
                (tok_end < tok_k and text[tok_end] == ":") or mw_detached_colon
            )
            label_rest_ws = (
                mw_after_colon_ws if mw_detached_colon else after_ws
            )
            label_scan_end = diag_stop_pos if after_diag_is_safe else next_end
            is_secret_label_follow_cred = (
                not (after_is_stop and not after_diag_is_safe)
                and not (after_diag_is_safe and diag_stop_pos <= label_rest_ws)
                and not is_prose_starter
                and is_first_secret_label
                and _is_secret_label_line_cred(
                    text,
                    first_tok,
                    first_has_colon,
                    label_rest_ws,
                    label_scan_end,
                    strict_row=strict_row_wrap,
                )
            )
            accept_first_tok = (
                after_is_stop
                or after_has_unsafe_diag
                or closed_dquote_on_line
                or is_secret_label_follow_cred
                or is_cookie_arrow_first_tok
                or (
                    # `name =value` / `name = value` cookie pair
                    is_cookie_hdr
                    and _is_spaced_cookie_pair_at(text, content_start, next_end)
                )
                or (
                    not is_cookie_hdr
                    and not strict_row_wrap
                    and _arrow_op_at_token_end(
                        text,
                        content_start,
                        tok_end,
                        tok_k,
                        allow_eq_angle_closer=_allow_eq_angle_closer_for_tok(
                            tok_k, tok_end
                        ),
                    )
                )
                or (
                    not is_prose_starter
                    and not is_first_secret_label
                    and (
                        (
                            not is_non_cred_keyword
                            and first_tok.lower() not in _ROW_PROSE_HYPHEN_WORDS
                            and _looks_like_wrapped_cred_fragment(first_tok)
                        )
                        or (
                            prev_mid_long_token
                            and (
                                has_attached_closer
                                or has_cont_delim
                                or spaced_cont_delim
                            )
                        )
                        or (
                            prev_wrapped_col
                            and not is_non_cred_keyword
                            and (len(first_tok) >= 6 or has_attached_closer)
                        )
                    )
                )
            )
            if not accept_first_tok:
              if cur_after_follow_cred:
                cur_follow_ok = not strict_row_wrap
                if strict_row_wrap:
                  cf_trim_end = next_end
                  while cf_trim_end > content_start and _is_horiz_ws(
                      text[cf_trim_end - 1]
                  ):
                    cf_trim_end -= 1
                  cf_is_stop = False
                  if 0 < cf_trim_end - content_start <= 12:
                    cf_tok = text[content_start:cf_trim_end]
                    cf_low = cf_tok.lower()
                    if (
                        cf_tok in _SQL_AND_CLI_STOP_WORDS
                        or cf_low in _SHORT_PROSE_STOP_WORDS
                        or cf_low in _ROW_SHORT_3CHAR_PROSE_WORDS
                        or (cf_tok.isalpha() and len(cf_tok) < 3)
                    ):
                      cf_is_stop = True
                  cur_follow_ok = not cf_is_stop and (
                      _cached_row_unindented_header_cont(
                          content_start, next_end, after_secret_label=True
                      )
                      or _cached_row_unindented_header_cont(
                          content_start, next_end, after_secret_label=False
                      )
                      or has_unsafe_diag_tail_row
                  )
                if cur_follow_ok:
                  end = next_end
                  cur_line_start = line_start
                  cur_line_end = next_end
                  cur_hdr_stop = next_hdr_stop
                  wrapped_mid_token = False
                  wrapped_delim_eol = False
                  if is_cookie_hdr and has_unsafe_diag_tail_row:
                    if strict_row_wrap:
                      break
                    absorb_next_line_rd = True
                    continue
                  prev_follow_cred_wrap = True
                  continue
              elif has_unsafe_diag_tail_row:
                end = next_end
                cur_line_start = line_start
                cur_line_end = next_end
                cur_hdr_stop = next_hdr_stop
                wrapped_mid_token = False
                wrapped_delim_eol = False
                if is_cookie_hdr:
                  if strict_row_wrap:
                    break
                  absorb_next_line_rd = True
                  continue
                prev_follow_cred_wrap = True
                continue
              break
            if has_cont_delim:
              # Wrapped Cookie / Digest / OAuth value ended with ';' or ','
              # before more params on the same line: scan the remaining params.
              continues_param_list = True
              param_scan_start = after_ws
              param_init_end = tok_end
              if (
                  header == "set-cookie"
                  and text[tok_k - 1] == ","
                  and _match_diag_kv_prefix(
                      text, content_start, tok_k, closer
                  )
                  == "expires"
              ):
                init_expires_date_tokens = 5
            elif spaced_cont_delim:
              scan_p = after_ws
              while scan_p < next_end and (
                  text[scan_p] in cont_delims or _is_horiz_ws(text[scan_p])
              ):
                scan_p += 1
              continues_param_list = True
              param_scan_start = scan_p
              param_init_end = next_end if scan_p == next_end else tok_end
            elif after_has_unsafe_diag or (
                not after_diag_is_safe
                and after_ws < next_end
                and _line_has_unsafe_diag_stop_tail(
                    text,
                    content_start,
                    next_nul,
                    closer,
                    earlier_starts=earlier_starts,
                    earlier_ends=earlier_ends,
                    secret_tokens=_get_hdr_secret_tokens(tok_end),
                    secrets_truncated=_get_hdr_secrets_truncated(tok_end),
                    cookie_semicolon_strict=is_cookie_hdr,
                )
            ):
              end = next_end
              cur_line_start = line_start
              cur_line_end = next_end
              cur_hdr_stop = next_hdr_stop
              wrapped_mid_token = False
              wrapped_delim_eol = False
              prev_follow_cred_wrap = True
              if rd_tail_unsafe_mw and not strict_row_wrap:
                absorb_next_line_rd = True
              continue
            else:
              if (
                  in_yaml_list
                  and row_after_scheme
                  and strict_row_wrap
                  and not after_is_stop
              ):
                end = next_end
                break
              after_tok_is_cred_frag = bool(
                  not after_is_stop
                  and not is_cookie_hdr
                  and after_ws < next_end
                  and at_clean > after_ws
                  and after_tok_low not in _ROW_PROSE_HYPHEN_WORDS
                  and _looks_like_wrapped_cred_fragment(
                      text[after_ws:at_clean]
                  )
              )
              is_cred_frag_follow_mw = (
                  not is_prose_starter
                  and _looks_like_wrapped_cred_fragment(first_tok)
                  and (
                      after_tok_low in _ROW_PROSE_FOLLOW_WORDS
                      or after_tok_low == "equals"
                      or after_tok_is_cred_frag
                      or (
                          first_tok.isalpha()
                          and first_tok.lower() in _ROW_SHORT_SECRET_LABELS
                      )
                  )
              )
              is_follow_cred = is_secret_label_follow_cred or (
                  is_cred_frag_follow_mw
                  and (
                      after_tok_low == "equals"
                      or after_tok_is_cred_frag
                      or (
                          first_tok.isalpha()
                          and first_tok.lower() in _ROW_SHORT_SECRET_LABELS
                          and after_tok_low not in _ROW_PROSE_FOLLOW_WORDS
                      )
                      or (
                          not strict_row_wrap
                          and not _is_high_entropy_alpha(first_tok)
                      )
                      or (
                          not prev_wrapped_col
                          and (
                              _is_high_entropy_alpha(first_tok)
                              or "_" in first_tok
                              or (
                                  after_tok_low in _ROW_PAST_TENSE_FOLLOW_WORDS
                                  and not (
                                      _is_row_secret_label(first_tok)
                                      or _is_camel_secret_label(first_tok)
                                  )
                              )
                          )
                      )
                      or _line_has_later_cred_token(
                          text, after_ws, next_end
                      )
                  )
              )
              if after_diag_is_safe and not (
                  is_follow_cred and (is_cookie_hdr or not strict_row_wrap)
              ):
                if cur_after_whole_cookie_line:
                  # Redacting across the line break joins this line onto a
                  # whole cookie line, and a later pass reads that joined
                  # line as one value up to `;`, so take the tail now too.
                  end = next_end
                  cur_line_start = line_start
                  cur_line_end = next_end
                  cur_hdr_stop = next_hdr_stop
                  wrapped_mid_token = False
                  wrapped_delim_eol = False
                  prev_whole_cookie_line = True
                  continue
                end = diag_stop_end
                break
              if is_follow_cred and (
                  not after_is_stop
                  or is_cookie_hdr
                  or (after_diag_is_safe and not strict_row_wrap)
              ):
                # Consume CamelCase/all-caps secret-label follow-word
                # continuations (e.g. `SecretKey is letmein`, `TOKEN is
                # my-secret`) across the full line rather than truncating at
                # `first_tok`, stopping only before a validated safe inline
                # diagnostic-stop tail on non-cookie headers.
                span_end = tok_end
                scan_p = after_ws
                stopped_inline = False
                saw_rd_tail_unsafe_fc = False
                while scan_p < next_end:
                  while scan_p < next_end and _is_horiz_ws(text[scan_p]):
                    scan_p += 1
                  if scan_p >= next_end:
                    break
                  if not is_cookie_hdr and next_end - scan_p <= 512:
                    tail_kv = _match_diag_kv_prefix(
                        text, scan_p, next_end, closer
                    )
                    if (
                        tail_kv in _DIAG_STOP_KEYS
                        and _is_safe_wrapped_diag_stop_line(
                            text,
                            scan_p,
                            next_end,
                            closer,
                            allow_quoted_msg=False,
                            earlier_starts=earlier_starts,
                            earlier_ends=earlier_ends,
                            secret_tokens=_get_hdr_secret_tokens(span_end),
                            secrets_truncated=_get_hdr_secrets_truncated(
                                span_end
                            ),
                        )
                    ):
                      can_stop_inline = True
                      if not strict_row_wrap and next_end == next_hdr_stop:
                        if not _rd_inline_stop_tail_is_idempotent(
                            scan_p, next_hdr_stop, span_end
                        ):
                          can_stop_inline = False
                          saw_rd_tail_unsafe_fc = True
                      elif (
                          strict_row_wrap
                          and next_end == next_hdr_stop
                          and _next_line_absorbs_on_row_pass2(
                              next_hdr_stop, span_end
                          )
                      ):
                        can_stop_inline = False
                      if can_stop_inline:
                        stopped_inline = True
                        break
                  if text[scan_p] in "\"'" and not (
                      closer and text.startswith(closer, scan_p, next_nul)
                  ):
                    qch = text[scan_p]
                    q_k = scan_p + 1
                    q_bs = 0
                    while q_k < next_end:
                      qc = text[q_k]
                      if qc == "\\":
                        q_bs += 1
                        q_k += 1
                        continue
                      if qc == qch and (q_bs % 2 == 0):
                        q_k += 1
                        break
                      q_bs = 0
                      q_k += 1
                    span_end = q_k
                    scan_p = q_k
                    continue
                  t_k = scan_p
                  while t_k < next_end and not _is_horiz_ws(text[t_k]):
                    t_k += 1
                  span_end = t_k
                  scan_p = t_k
                end = span_end
                if not stopped_inline and next_end == next_hdr_stop:
                  cur_line_start = line_start
                  cur_line_end = next_hdr_stop
                  cur_hdr_stop = next_hdr_stop
                  wrapped_mid_token = False
                  wrapped_delim_eol = False
                  prev_follow_cred_wrap = True
                  if saw_rd_tail_unsafe_fc and not strict_row_wrap:
                    absorb_next_line_rd = True
                  continue
                break
              if (after_log_prefix or after_sibling_hdr) and not after_diag_is_safe:
                end = next_end
                if is_cookie_hdr and next_end == next_hdr_stop:
                  line_cut = _wrapped_line_inline_header_cut(
                      text, content_start, next_end, next_nul
                  )
                  if (
                      line_cut != -1
                      and not (
                          _line_starts_with_delim(
                              text, cur_line_start, cur_line_end
                          )
                          and not _wrapped_line_ends_in_glued_header_name(
                              text, cur_line_start, cur_line_end
                          )
                      )
                      and not _inline_header_chain_runs_on(
                          text, next_hdr_stop, next_nul, chain_memo
                      )
                  ):
                    # As for a whole cookie line below (`a= Authorization:`),
                    # unless this value runs on from a line led by `;` or `,`
                    # (`; Max-Age=5`) that does not end in a glued header name
                    # (`; a=1!Cookie:`), which the redacted text joins to the
                    # name, so a later pass reads the name as part of that
                    # line, or the next line, or a line after it, may run on
                    # past itself (`; Path=/`, `a=1!Cookie:`).
                    wrap_cut = line_cut
                    wrap_cut_stop = next_hdr_stop
                    wrap_snap = ctx.snapshot()
                    mid_value_cut = line_cut
                if next_end == next_hdr_stop:
                  cur_line_start = line_start
                  cur_line_end = next_end
                  cur_hdr_stop = next_hdr_stop
                  wrapped_mid_token = False
                  wrapped_delim_eol = False
                  continue
                break
              mw_after_end = after_ws
              while mw_after_end < next_end and not _is_horiz_ws(
                  text[mw_after_end]
              ):
                mw_after_end += 1
              mw_after_raw = text[after_ws:mw_after_end]
              mw_first_is_arrow = (
                  not is_cookie_hdr
                  and _arrow_op_at_token_end(
                      text,
                      content_start,
                      tok_end,
                      tok_k,
                      allow_eq_angle_closer=_allow_eq_angle_closer_for_tok(
                          tok_k, tok_end
                      ),
                  )
              )
              mw_first_is_unmatched_closer = bool(
                  not is_cookie_hdr
                  and tok_end < tok_k
                  and _is_unmatched_closing_wrapper(
                      text,
                      tok_end,
                      tok_k,
                      hdr_line_start,
                      match_start,
                      open_enclosers=hdr_open_enclosers,
                  )
              )
              mw_after_is_arrow = (
                  not is_cookie_hdr and mw_after_raw in _ARROW_OP_TOKENS
              )
              mw_after_is_unmatched_closer = (
                  not is_cookie_hdr
                  and _is_unmatched_closing_wrapper(
                      text,
                      after_ws,
                      mw_after_end,
                      hdr_line_start,
                      match_start,
                      open_enclosers=hdr_open_enclosers,
                  )
              )
              if (
                  mw_first_is_arrow
                  or mw_first_is_unmatched_closer
                  or mw_after_is_arrow
                  or mw_after_is_unmatched_closer
              ):
                mid_value_wrap_cont = True
                param_scan_start = content_start
                param_init_end = content_start
              elif is_cookie_arrow_first_tok:
                end = next_end
                if next_end == next_hdr_stop:
                  cur_line_start = line_start
                  cur_line_end = next_end
                  cur_hdr_stop = next_hdr_stop
                  wrapped_mid_token = False
                  wrapped_delim_eol = False
                  if not strict_row_wrap and not _next_line_is_safe_rd_diag_stop(
                      next_hdr_stop, next_end
                  ):
                    absorb_next_line_rd = True
                  continue
                break
              elif (
                  strict_row_wrap
                  and header == "cookie"
                  and tok_end < next_end
                  and text[tok_end] == ","
                  and after_ws < next_end
              ) or (
                  is_cookie_hdr
                  and len(first_tok) <= 3
                  and first_tok.isdigit()
                  and tok_end < tok_k
                  and text[tok_end:tok_k] in (".", ")")
                  and after_ws < next_end
                  and text[after_ws] not in ";,"
              ):
                end = next_end
                if next_end == next_hdr_stop:
                  cur_line_start = line_start
                  cur_line_end = next_end
                  cur_hdr_stop = next_hdr_stop
                  wrapped_mid_token = prev_wrapped_col
                  wrapped_delim_eol = False
                  continue
                break
              elif (
                  not is_cookie_hdr
                  and tok_end < tok_k
                  and all(ch in ";," for ch in text[tok_end:tok_k])
                  and after_ws < next_end
              ):
                end = next_end
                if next_end == next_hdr_stop and (
                    not strict_row_wrap
                    or _next_line_absorbs_on_row_pass2(next_hdr_stop, next_end)
                ):
                  cur_line_start = line_start
                  cur_line_end = next_end
                  cur_hdr_stop = next_hdr_stop
                  wrapped_mid_token = False
                  wrapped_delim_eol = False
                  continue
                break
              elif (
                  is_cookie_hdr
                  and after_ws < next_end
                  and (
                      (tok_end > content_start and text[tok_end - 1] == "=")
                      # `name =value` / `name = value`
                      or _is_spaced_cookie_pair_at(
                          text, content_start, next_end
                      )
                  )
              ):
                end = next_end
                if next_end == next_hdr_stop:
                  line_cut = _wrapped_line_inline_header_cut(
                      text, content_start, next_end, next_nul
                  )
                  if (
                      line_cut != -1
                      and not (
                          _line_starts_with_delim(
                              text, cur_line_start, cur_line_end
                          )
                          and not _wrapped_line_ends_in_glued_header_name(
                              text, cur_line_start, cur_line_end
                          )
                      )
                      and not _inline_header_chain_runs_on(
                          text, next_hdr_stop, next_nul, chain_memo
                      )
                  ):
                    # As for a whole cookie line below (`a= b X-Api-Key:`),
                    # under the same conditions as above.
                    wrap_cut = line_cut
                    wrap_cut_stop = next_hdr_stop
                    wrap_snap = ctx.snapshot()
                    mid_value_cut = line_cut
                if next_end == next_hdr_stop and (
                    not strict_row_wrap
                    or _next_line_absorbs_on_row_pass2(next_hdr_stop, next_end)
                ):
                  cur_line_start = line_start
                  cur_line_end = next_end
                  cur_hdr_stop = next_hdr_stop
                  wrapped_mid_token = False
                  wrapped_delim_eol = False
                  if (
                      not strict_row_wrap
                      and not _next_line_is_idempotent_rd_diag_kv(
                          next_hdr_stop, next_end
                      )
                  ):
                    absorb_next_line_rd = True
                  if (
                      strict_row_wrap
                      and _wrapped_line_ends_in_glued_header_name(
                          text, content_start, next_end
                      )
                      and not _next_line_ends_in_inline_header_name(
                          text, next_hdr_stop, next_nul
                      )
                  ):
                    # A spaced value that ends the line in a header name glued
                    # to it (`theme= light!X-Api-Key:`) keeps that name's
                    # value, the next line, as a whole line does below.
                    prev_follow_cred_wrap = True
                    saw_secret_label_wrap = True
                  continue
                break
              else:
                # The line after a header name glued to the value before it
                # (`theme= light!X-Api-Key:`) is that name's value: take it
                # whole, as a later pass does, not up to its first space.
                end = next_end if cur_glued_value else tok_end
                if (
                    after_value_cut
                    and strict_row_wrap
                    and not is_cookie_hdr
                    and not cur_glued_value
                    and next_end == next_hdr_stop
                ):
                  # So is a line taken in by a header that starts where a
                  # cookie value was cut before its name (`a= b X-Api-Key:`),
                  # since the redacted text joins that line to the name's
                  # first value line, up to a header name that ends the line
                  # and starts a header of its own (see before this loop).
                  line_cut = _wrapped_line_inline_header_cut(
                      text, content_start, next_end, next_nul
                  )
                  if line_cut == -1 or _next_line_may_run_on(
                      text, next_hdr_stop, next_nul
                  ):
                    end = next_end
                  else:
                    end = max(end, line_cut)
                break
        elif ends_with_delim and wrapped_delim_eol and is_cookie_hdr:
          if (
              header == "cookie"
              and "," in text[content_start:next_end]
              and (
                  _is_unsafe_delimited_cookie_attr_or_flag_line(
                      content_start, next_end
                  )
                  # `,` is not a request cookie delimiter, so a flag or
                  # attribute line ending in `,` (`HttpOnly,`, `Path=/,`)
                  # after a trailing `;` keeps the value open like the same
                  # line without that `;`.
                  or _is_trailing_delim_cookie_attr_or_flag_line(
                      content_start, next_end
                  )
              )
          ):
            cur_after_follow_cred = True
            if not strict_row_wrap:
              cur_absorb_next_line_rd = True
          else:
            continues_param_list = True
            param_scan_start = content_start
            param_init_end = content_start
        elif ends_with_delim and is_cookie_hdr and (
            (
                header == "cookie"
                and _ends_with_before_ws(text, content_start, next_end, ",")
                and _is_trailing_delim_cookie_attr_or_flag_line(
                    content_start, next_end
                )
            )
            or (
                next_end == next_hdr_stop
                and _cached_is_safe_cookie_attr_only_line(
                    content_start, next_end
                )
                and _next_line_absorbs_on_row_pass2(next_hdr_stop, next_end)
            )
        ):
          # After a line ending in `;`, a flag or attribute line that leaves
          # the cookie value open keeps carrying it like the same line without
          # that `;`: a request cookie line ending in `,` (`HttpOnly,`,
          # `Path=/,`, since `,` is not a request cookie delimiter), or a safe
          # attribute line (`HttpOnly`) whose next line a second pass absorbs.
          # A row ends the value before that line when an HTTP status line
          # follows it (`HTTP/1.1 401 Unauthorized` in a transcript with no
          # blank line before it) and the value does not go on past that
          # status line, or only with lines of the cookie list (`; otp=...`),
          # which are then masked as such (see `http_list_run`).
          if strict_row_wrap and _row_value_ends_before_http_line(
              next_hdr_stop, next_end
          ):
            if deferred_cut != -1:
              # An inline sensitive header waits to cut this value (`;
              # X-Api-Key: ...;`, see `pend_h`). The value runs on over the
              # flag line, which it keeps readable, so that it masks that
              # header as an item of its list and keeps the `;` at the end of
              # the line, which a second pass needs to keep the flag line and
              # the status line as well.
              end = next_end
            break
          cur_after_follow_cred = True
          if not strict_row_wrap:
            cur_absorb_next_line_rd = True
        if (
            (
                auth_scheme_only
                and not absorb_unsafe_diag_line
                and not (commented_scheme and next_indent > base_indent)
            )
            or (secret_label_cont and not absorb_unsafe_diag_line)
            or auth_param_cont
            or continues_param_list
            or mid_value_wrap_cont
        ):
          # Scan one or more credential/parameter tokens on line 2 until EOL,
          # outer closer (`next_end`), or an inline diagnostic stop token (e.g.
          # `status=401`, `err="bad"`, `[INFO]`, or a sibling HTTP header).
          scan = param_scan_start
          if (
              secret_label_cont
              and scan == content_start
              and scan + 1 < next_end
              and text[scan] in "-*+>|:"
              and _is_horiz_ws(text[scan + 1])
          ):
            scan += 1
            while scan < next_end and _is_horiz_ws(text[scan]):
              scan += 1
          last_tok_end = param_init_end
          line_trail_dot_end = -1
          saw_eol_arrow_op = False
          saw_eol_colon_label = False
          line_starts_follow_phrase: bool | None = None

          def _get_line_starts_follow_phrase() -> bool:
            nonlocal line_starts_follow_phrase
            if line_starts_follow_phrase is None:
              line_starts_follow_phrase = _line_starts_follow_word_phrase(
                  text, content_start, next_end
              )
            return line_starts_follow_phrase

          expires_date_tokens = init_expires_date_tokens
          unclosed_q_on_line: set[tuple[str, int]] = set()
          saw_unsafe_diag_stop = bool(
              not is_cookie_hdr
              and _match_diag_kv_prefix(text, param_scan_start, next_end, closer)
              in _DIAG_STOP_KEYS
          )
          saw_rd_next_line_unsafe = bool(
              not strict_row_wrap
              and secret_label_cont
              and scan > param_scan_start
              and next_end == next_hdr_stop
              and next_end < next_nul
              and _match_diag_kv_prefix(text, scan, next_end, closer)
              in _DIAG_STOP_KEYS
          )
          ws_part_next_absorbs: bool | None = None
          ws_join_next_safe: bool | None = None
          ws_join_rd_next = False
          run_seg_s = -1
          run_seg_e = -1
          run_seg_is_run = False
          run_seg_led = False
          while scan < next_end:
            while scan < next_end and _is_horiz_ws(text[scan]):
              scan += 1
            if scan >= next_end:
              break
            tok_hdr_wraps = is_cookie_hdr and _inline_header_value_wraps(
                text, scan, next_end, next_nul
            )
            if tok_hdr_wraps:
              # A sensitive header that ends a wrapped cookie line with its
              # value on the next line (`; X-Api-Key:`) ends the cookie value
              # before it, as one on the header line does, so that header is
              # parsed with its own rules and keeps that value, unless the
              # cookie value takes in that next line anyway.
              cut = min(last_tok_end, scan)
              while cut > content_start and (
                  text[cut - 1] in ";," or _is_horiz_ws(text[cut - 1])
              ):
                cut -= 1
              if cut == content_start:
                last_tok_end = cut
                break
              wrap_cut = cut
              wrap_cut_stop = next_hdr_stop
              wrap_snap = ctx.snapshot()
            if (
                last_tok_end > content_start
                or leading_cookie_delim
                or (ends_with_delim and wrapped_delim_eol)
            ):
              tok_kv = _match_diag_kv_prefix(text, scan, next_end, closer)
              prev_ended_with_delim = False
              ws_seg_tok = False
              if continues_param_list and is_cookie_hdr:
                prev_raw_end = scan
                while prev_raw_end > content_start and _is_horiz_ws(
                    text[prev_raw_end - 1]
                ):
                  prev_raw_end -= 1
                prev_ended_with_delim = bool(
                    (
                        ends_with_delim
                        and wrapped_delim_eol
                        and prev_raw_end == content_start
                    )
                    or (
                        cont_delims
                        and prev_raw_end > content_start
                        and text[prev_raw_end - 1] in cont_delims
                    )
                    # The first token after a leading delimiter run that
                    # ends in `,` (`;, name=value`).
                    or (leading_cookie_delim and scan == param_scan_start)
                )
                # A token in a run of cookie flags and attributes that only
                # whitespace parts, after a delimiter, where this header keeps
                # each of them readable as a segment of its own (`; Secure
                # Max-Age=123456;` in `Set-Cookie`; see
                # `_ws_parted_cookie_attr_run_kind`), counts as delimited, as
                # it does in the same run with `;` between them. Each segment
                # up to a `;` is read once. A run that ends its line before a
                # line that a second pass would take in (`session=...`) is
                # read with that line, as one segment, so that line is masked
                # on the first pass as well; `redact_diagnostic`, which joins
                # the lines, reads it the same way. There a run that a `,`
                # leads is redacted as one value, which a second pass reads on
                # into the text that the join glues after it, so such a run
                # that ends its line also takes in the next line there, unless
                # that line is a diagnostic stop line (`status=200`).
                if (
                    not prev_ended_with_delim
                    and prev_raw_end < scan
                    and text[scan] not in ";,"
                ):
                  if scan >= run_seg_e:
                    run_semi = text.find(";", scan, next_end)
                    run_seg_e = next_end if run_semi == -1 else run_semi
                    run_lo = param_scan_start if leading_cookie_delim else (
                        content_start
                    )
                    run_seg_s = text.rfind(";", run_lo, scan)
                    if run_seg_s != -1:
                      run_seg_s += 1
                    elif leading_cookie_delim or (
                        ends_with_delim and wrapped_delim_eol
                    ):
                      run_seg_s = run_lo
                    run_seg_led = run_seg_s != -1
                    run_seg_is_run = (
                        run_seg_s != -1
                        and _ws_parted_cookie_attr_run_kind(
                            text,
                            run_seg_s,
                            run_seg_e,
                            set_cookie=header == "set-cookie",
                        )
                        == 2
                    )
                    if (
                        run_seg_is_run
                        and run_semi == -1
                        and next_end == next_hdr_stop
                    ):
                      if ws_part_next_absorbs is None:
                        ws_part_next_absorbs = _next_line_absorbs_on_row_pass2(
                            next_hdr_stop, next_end
                        )
                      run_seg_is_run = not ws_part_next_absorbs
                      if run_seg_is_run and not strict_row_wrap:
                        lead_p = run_seg_s
                        while lead_p > 0 and text[lead_p - 1].isspace():
                          lead_p -= 1
                        if (
                            lead_p > 0
                            and text[lead_p - 1] == ","
                            and not _next_line_is_safe_rd_diag_stop(
                                next_hdr_stop, next_end
                            )
                        ):
                          saw_rd_next_line_unsafe = True
                  prev_ended_with_delim = run_seg_is_run
                  ws_seg_tok = (
                      run_seg_led and not run_seg_is_run and not tok_hdr_wraps
                  )
                # Text that only horizontal whitespace parts from the
                # segment before it (`; Secure SameSite=Lax`, `; SameSite=Lax
                # Secure`, `; theme=dark x`) makes one segment with it,
                # which is redacted whole once a later pass joins the lines.
                # When the line after this one goes on with the cookie list
                # (`; session=...`), the rest of this line is taken in, so
                # that next line is read as well. A sensitive header name
                # whose value is the next line keeps its cut (see above).
                if (
                    not prev_ended_with_delim
                    and not tok_hdr_wraps
                    and next_end == next_hdr_stop
                    and prev_raw_end < scan
                    and text[scan] not in ";,"
                ):
                  if ws_part_next_absorbs is None:
                    ws_part_next_absorbs = _next_line_absorbs_on_row_pass2(
                        next_hdr_stop, next_end
                    )
                  if ws_part_next_absorbs:
                    last_tok_end = next_end
                    scan = next_end
                    break
              if (
                  tok_kv in _DIAG_STOP_KEYS
                  and not prev_ended_with_delim
                  and next_end - scan <= 512
              ):
                obs_fold_after = False
                if next_end == next_hdr_stop:
                  if strict_row_wrap:
                    if (
                        auth_scheme_only
                        or secret_label_cont
                        or (not is_cookie_hdr and mid_value_wrap_cont)
                    ) and _next_line_absorbs_on_row_pass2(
                        next_hdr_stop, last_tok_end
                    ):
                      obs_fold_after = True
                  else:
                    if not _rd_inline_stop_tail_is_idempotent(
                        scan, next_hdr_stop, last_tok_end
                    ):
                      obs_fold_after = True
                      saw_rd_next_line_unsafe = True
                if obs_fold_after or (
                    commented_scheme
                    and not strict_row_wrap
                    and not _is_safe_wrapped_diag_stop_line(
                        text,
                        scan,
                        next_end,
                        closer,
                        allow_quoted_msg=False,
                        earlier_starts=earlier_starts,
                        earlier_ends=earlier_ends,
                        secret_tokens=_get_hdr_secret_tokens(last_tok_end),
                        secrets_truncated=_get_hdr_secrets_truncated(
                            last_tok_end
                        ),
                    )
                ):
                  last_tok_end = next_end
                  scan = next_end
                  break
                if (
                    not (is_cookie_hdr and secret_label_cont)
                    and _is_safe_diag_kv_line(
                        text,
                        scan,
                        next_end,
                        closer,
                        allow_id_keys=True,
                        allow_redacted_val=True,
                        allow_trailing_punct=True,
                        allow_quoted_msg=True,
                        allow_extended_keys=True,
                        earlier_starts=earlier_starts,
                        earlier_ends=earlier_ends,
                        secret_tokens=_get_hdr_secret_tokens(last_tok_end),
                        secrets_truncated=_get_hdr_secrets_truncated(
                            last_tok_end
                        ),
                        cookie_semicolon_strict=is_cookie_hdr,
                    )
                    and not _has_following_obs_fold(text, next_hdr_stop)
                    # A request cookie attribute out of its bounds
                    # (`Secure Path=/v1/x`) does not end the value here.
                    and not (
                        header == "cookie"
                        and _has_unsafe_request_cookie_attr_field(
                            text, scan, next_end
                        )
                    )
                ):
                  break
                if is_cookie_hdr:
                  last_tok_end = next_end
                  scan = next_end
                  break
                saw_unsafe_diag_stop = True
              if (
                  is_cookie_hdr
                  and tok_kv is None
                  and not prev_ended_with_delim
                  and next_end - scan <= 512
                  and _is_spaced_diag_stop_key_at(
                      text, scan, next_end, cookie_attrs=True
                  )
                  and not _is_safe_spaced_diag_stop_tail(
                      text,
                      scan,
                      next_end,
                      closer,
                      secret_tokens=_get_hdr_secret_tokens(last_tok_end),
                      secrets_truncated=_get_hdr_secrets_truncated(
                          last_tok_end
                      ),
                  )
              ):
                # So does a stop key with whitespace around its `=` whose line
                # does not stay readable once that whitespace is gone
                # (`Secure status = 403; session=abc`, `Secure Path = /v1/x`;
                # see `_is_safe_spaced_diag_stop_tail`).
                last_tok_end = next_end
                scan = next_end
                break
              if (
                  is_cookie_hdr
                  and prev_ended_with_delim
                  and tok_kv in _DIAG_STOP_KEYS
                  and tok_kv not in _SET_COOKIE_ATTR_SHAPES
                  and not _is_safe_diag_kv_line(
                      text,
                      scan,
                      next_end,
                      closer,
                      allow_id_keys=True,
                      allow_redacted_val=True,
                      allow_trailing_punct=False,
                      allow_quoted_msg=False,
                      allow_extended_keys=True,
                      earlier_starts=earlier_starts,
                      earlier_ends=earlier_ends,
                      secret_tokens=_get_hdr_secret_tokens(last_tok_end),
                      secrets_truncated=_get_hdr_secrets_truncated(
                          last_tok_end
                      ),
                      cookie_semicolon_strict=True,
                  )
              ):
                last_tok_end = next_end
                scan = next_end
                break
              if not saw_unsafe_diag_stop:
                look_end = min(next_end, scan + _BOUNDED_LINE_PREFIX_LOOKAHEAD)
                if _match_log_prefix_bounded(text, scan, next_end):
                  last_tok_end = next_end
                  scan = next_end
                  break
                if (
                    not (
                        not is_cookie_hdr
                        and _is_bare_auth_scheme_line(text, scan, next_end)
                    )
                    and _is_sibling_http_header_line(
                        text,
                        scan,
                        look_end,
                        next_indent,
                        base_indent,
                        header_re,
                        full_limit=next_end,
                    )
                ):
                  last_tok_end = next_end
                  scan = next_end
                  break
                if continues_param_list:
                  def _find_safe_diag_stop_end(from_pos: int) -> int:
                    p_s = from_pos
                    p_prev = -1
                    n_steps = 0
                    saw_cookie_delim_kv = False
                    while p_s < next_end:
                      while p_s < next_end and _is_horiz_ws(text[p_s]):
                        p_s += 1
                      if p_s >= next_end:
                        break
                      n_steps += 1
                      if n_steps > 32:
                        return next_end
                      if p_prev != -1:
                        c_kv = _match_diag_kv_prefix(text, p_s, next_end, closer)
                        if (
                            c_kv is not None
                            and is_cookie_hdr
                            and cont_delims
                            and text[p_prev - 1] in cont_delims
                        ):
                          saw_cookie_delim_kv = True
                        elif c_kv in _DIAG_STOP_KEYS:
                          if (
                              _is_safe_diag_kv_line(
                                  text,
                                  p_s,
                                  next_end,
                                  closer,
                                  allow_id_keys=True,
                                  allow_redacted_val=True,
                                  allow_trailing_punct=True,
                                  allow_quoted_msg=True,
                                  allow_extended_keys=True,
                                  earlier_starts=earlier_starts,
                                  earlier_ends=earlier_ends,
                                  secret_tokens=_get_hdr_secret_tokens(p_prev),
                                  secrets_truncated=_get_hdr_secrets_truncated(
                                      p_prev
                                  ),
                                  cookie_semicolon_strict=is_cookie_hdr,
                              )
                              and not _has_following_obs_fold(
                                  text, next_hdr_stop
                              )
                          ):
                            if (
                                not strict_row_wrap
                                and next_end == next_hdr_stop
                                and not _rd_inline_stop_tail_is_idempotent(
                                    p_s, next_hdr_stop, p_prev
                                )
                            ):
                              nonlocal saw_rd_next_line_unsafe
                              saw_rd_next_line_unsafe = True
                              return next_end
                            if (
                                strict_row_wrap
                                and is_cookie_hdr
                                and not any(
                                    ch.isalnum()
                                    for ch in text[from_pos:p_prev]
                                )
                            ):
                              return next_end
                            return p_prev
                          else:
                            return next_end
                      t_e = p_s
                      while t_e < next_end and not _is_horiz_ws(text[t_e]):
                        t_e += 1
                      if (
                          is_cookie_hdr
                          and prev_wrapped_col
                          and t_e > p_s
                          and text[t_e - 1] == "="
                      ):
                        return -1
                      p_prev = t_e
                      p_s = t_e
                    return next_end if saw_cookie_delim_kv else -1

                  def _keep_ws_parted_segment(seg_e: int) -> bool:
                    """Keeps the value up to `seg_e`, the end of a segment
                    that text after whitespace joins, and returns True."""
                    nonlocal last_tok_end, scan, saw_rd_next_line_unsafe
                    nonlocal ws_join_next_safe, ws_join_rd_next
                    last_tok_end = seg_e
                    scan = seg_e
                    if not strict_row_wrap and next_end == next_hdr_stop:
                      # `redact_diagnostic` joins the next line onto this
                      # one. When the value runs on to the end of this line,
                      # a later pass reads that line as more of the last
                      # segment, or as a segment of its own after a `;`, as
                      # it does after the same segments with `;` between
                      # their parts (`; SameSite=Lax; session=...`), so that
                      # line is taken in unless it is a safe diagnostic stop
                      # line (`status=200`).
                      if ws_join_next_safe is None:
                        ws_join_next_safe = (
                            _next_line_is_idempotent_rd_diag_kv(
                                next_hdr_stop, next_end
                            )
                        )
                      if not ws_join_next_safe:
                        saw_rd_next_line_unsafe = True
                        ws_join_rd_next = True
                    return True

                  def _resolve_param_list_stop(from_pos: int) -> bool:
                    """Ends the value at the stop found from `from_pos`, or
                    keeps the rest of the `;` segment that the token there
                    is in and returns True when the scan goes on past it."""
                    nonlocal last_tok_end, scan
                    if _line_has_unsafe_diag_stop_tail(
                        text,
                        from_pos,
                        next_nul,
                        closer,
                        earlier_starts=earlier_starts,
                        earlier_ends=earlier_ends,
                        secret_tokens=_get_hdr_secret_tokens(last_tok_end),
                        secrets_truncated=_get_hdr_secrets_truncated(
                            last_tok_end
                        ),
                        cookie_semicolon_strict=is_cookie_hdr,
                        spaced_keys=is_cookie_hdr,
                        request_cookie=header == "cookie",
                    ):
                      last_tok_end = next_end
                      scan = next_end
                      return False
                    # Text that only whitespace parts from a delimited
                    # segment before it makes one segment with it up to the
                    # `;` that ends it on this line (`; Secure x
                    # status=200;`), as one line of the same text does, so
                    # that segment is redacted whole, a diagnostic field in
                    # it as well, and the scan goes on after it. So does a
                    # delimited word that only whitespace parts from a
                    # cookie pair before the next `;` (`; while calling
                    # session=...;`, `; while calling status=200;`).
                    word_lead = bool(
                        is_cookie_hdr
                        and prev_ended_with_delim
                        and not tok_hdr_wraps
                    )
                    seg_semi = -1
                    f_e = from_pos
                    if word_lead:
                      seg_semi = text.find(";", from_pos, next_end)
                      seg_e = next_end if seg_semi == -1 else seg_semi
                      while f_e < seg_e and not _is_horiz_ws(text[f_e]):
                        f_e += 1
                      if seg_semi != -1 and _ws_parted_cookie_pair_in(
                          text, f_e, seg_semi
                      ):
                        return _keep_ws_parted_segment(seg_semi)
                    elif (
                        ws_seg_tok
                        and run_seg_e < next_end
                        and text[run_seg_e] == ";"
                    ):
                      return _keep_ws_parted_segment(run_seg_e)
                    safe_stop_e = _find_safe_diag_stop_end(from_pos)
                    if safe_stop_e == next_end and is_cookie_hdr:
                      # A sensitive header name that ends the line with its
                      # value on the next line (`b; theme=x; X-Api-Key:`)
                      # is not passed over: the scan goes on at that name,
                      # which may end the cookie value before it, as it
                      # does after other segments (see `tok_hdr_wraps`).
                      hdr_cut = _wrapped_line_inline_header_cut(
                          text, from_pos, next_end, next_nul
                      )
                      if hdr_cut > from_pos:
                        last_tok_end = hdr_cut
                        scan = hdr_cut
                        while text[scan] in ";," or _is_horiz_ws(text[scan]):
                          scan += 1
                        return True
                    if safe_stop_e != -1:
                      last_tok_end = safe_stop_e
                      if safe_stop_e == next_end:
                        scan = next_end
                      return False
                    # With no `;` and no stop after it on this line, the
                    # segment runs to the end of the line and is kept whole
                    # when it holds a pair after an attribute, a pair or a
                    # word (see `_ws_parted_text_joins_cookie_segment`; `;
                    # SameSite=Lax session=...`, `; Secure x session=...`),
                    # or after a delimited word (`; while calling
                    # session=...`).
                    if ws_seg_tok and _ws_parted_text_joins_cookie_segment(
                        text, run_seg_s, from_pos, run_seg_e, next_end
                    ):
                      return _keep_ws_parted_segment(run_seg_e)
                    if (
                        word_lead
                        and seg_semi == -1
                        and text.find("=", from_pos, f_e) == -1
                        and _ws_parted_word_then_cookie_pair_in(
                            text, from_pos, next_end
                        )
                    ):
                      return _keep_ws_parted_segment(next_end)
                    return False

                  if tok_kv is not None:
                    if is_cookie_hdr and not prev_ended_with_delim:
                      if _resolve_param_list_stop(scan):
                        continue
                      break
                    # An `Expires` date holds a comma and spaces (`Wed, 21
                    # Oct 2015 07:28:00 GMT`), so its tokens stay in the value
                    # in request `Cookie` lines too.
                    if is_cookie_hdr and tok_kv == "expires":
                      expires_date_tokens = 5
                    else:
                      expires_date_tokens = 0
                  else:
                    if not is_cookie_hdr:
                      prev_lte = last_tok_end
                      _resolve_param_list_stop(scan)
                      if (
                          last_tok_end == prev_lte
                          and last_tok_end > content_start
                          and last_tok_end < scan
                          and text[last_tok_end] in cont_delims
                          and all(
                              _is_horiz_ws(text[wi])
                              for wi in range(last_tok_end + 1, scan)
                          )
                      ):
                        last_tok_end = next_end
                        scan = next_end
                      break
                    # A spaced delimiter (`Path=/v1 ; HttpOnly`) separates
                    # two attributes as an unspaced one does.
                    if text[scan] in cont_delims:
                      scan += 1
                      last_tok_end = scan
                      expires_date_tokens = 0
                      continue
                    if prev_ended_with_delim and _is_spaced_cookie_pair_at(
                        text, scan, next_end
                    ):
                      # A delimited `name= value` pair keeps its spaced value
                      # inside the cookie span instead of ending it at `name=`.
                      scan, sp_cut = _spaced_cookie_pair_end(
                          text, scan, next_end, closer, next_nul
                      )
                      while sp_cut > content_start and (
                          text[sp_cut - 1] in ";,"
                          or _is_horiz_ws(text[sp_cut - 1])
                      ):
                        sp_cut -= 1
                      if sp_cut > content_start:
                        # As for a sensitive header token below: cut before
                        # it unless the next line is taken in anyway.
                        wrap_cut = sp_cut
                        wrap_cut_stop = next_hdr_stop
                        wrap_snap = ctx.snapshot()
                      last_tok_end = scan
                      expires_date_tokens = 0
                      if (
                          strict_row_wrap
                          and scan == next_end
                          and _wrapped_line_ends_in_glued_header_name(
                              text, content_start, next_end
                          )
                          and not _next_line_ends_in_inline_header_name(
                              text, next_hdr_stop, next_nul
                          )
                      ):
                        # As for a token below that ends the line in a header
                        # name glued to the value before it (`a= b!Cookie:`),
                        # that name's value, the next line, stays in the
                        # cookie value with it, unless that line ends in a
                        # header name of its own.
                        saw_eol_colon_label = True
                      if not strict_row_wrap and next_end == next_hdr_stop:
                        sp_e = scan
                        while sp_e < next_end and _is_horiz_ws(text[sp_e]):
                          sp_e += 1
                        if (
                            sp_e >= next_end
                            and not _next_line_is_idempotent_rd_diag_kv(
                                next_hdr_stop, last_tok_end
                            )
                        ):
                          # `redact_diagnostic` joins the next line onto a
                          # spaced value that ends the line, where a later pass
                          # reads it as part of that value, so absorb it unless
                          # it is a safe diagnostic stop line (`status=200`).
                          last_tok_end = next_end
                          scan = next_end
                          saw_rd_next_line_unsafe = True
                      # Step over the delimiter that ends the spaced value
                      # (`session = v;otp=1`) as an unquoted token does, so
                      # the next pair stays in the cookie list; one at the
                      # end of the line stays in the span.
                      sp_d = scan
                      while sp_d < next_end and _is_horiz_ws(text[sp_d]):
                        sp_d += 1
                      if sp_d < next_end and text[sp_d] in cont_delims:
                        scan = sp_d + 1
                        if scan == next_end:
                          last_tok_end = scan
                      continue
                    flag_end = scan
                    while (
                        flag_end < next_end
                        and not _is_horiz_ws(text[flag_end])
                        and text[flag_end] not in cont_delims
                    ):
                      flag_end += 1
                    if flag_end < next_end and text[flag_end] in cont_delims:
                      flag_end += 1
                    raw_flag = text[scan:flag_end]
                    if (
                        prev_ended_with_delim
                        and _EMPTY_DELIM_COOKIE_RE.fullmatch(raw_flag) is not None
                    ):
                      scan = flag_end
                      last_tok_end = flag_end
                      expires_date_tokens = 0
                      continue
                    if (
                        prev_ended_with_delim
                        and flag_end == next_end
                        and not saw_unsafe_diag_stop
                    ):
                      flag_tok_e = _strip_trailing_cred_punct_end(
                          text, scan, flag_end
                      )
                      if (
                          flag_tok_e > scan + 1
                          and flag_tok_e < flag_end
                          and text[flag_tok_e - 1] == "="
                          and _EMPTY_DELIM_COOKIE_RE.fullmatch(
                              text[scan:flag_tok_e] + ";"
                          )
                          is not None
                          and _is_unmatched_trailing_closer(
                              scan,
                              flag_tok_e,
                              flag_end,
                              content_start,
                              next_end,
                              in_dquote_open=False,
                          )
                      ):
                        scan = flag_end
                        last_tok_end = flag_end
                        expires_date_tokens = 0
                        continue
                    if (
                        prev_ended_with_delim
                        and raw_flag.rstrip(";,").lower()
                        in _SET_COOKIE_FLAG_ATTRS
                    ):
                      expires_date_tokens = 0
                    elif (
                        expires_date_tokens > 0
                        and _RFC_DATE_TOKEN_RE.fullmatch(raw_flag) is not None
                    ):
                      expires_date_tokens -= 1
                      if raw_flag.endswith((",", ";")) or (
                          raw_flag.rstrip(",;").lower() in ("gmt", "utc")
                      ):
                        expires_date_tokens = 0
                    else:
                      if _resolve_param_list_stop(scan):
                        continue
                      break
            # Quoted token — plain ("..." / '...') or escaped (\"...\" / \'...\').
            bs_start = scan
            while bs_start < next_end and text[bs_start] == "\\":
              bs_start += 1
            raw_bs = bs_start - scan
            if (
                bs_start < next_end
                and raw_bs <= 7
                and (
                    text[bs_start] in "\"'"
                    or (
                        (auth_scheme_only or secret_label_cont)
                        and raw_bs == 0
                        and text[bs_start] == "`"
                    )
                )
                and not (
                    raw_bs == 0
                    and closer
                    and text.startswith(closer, scan, next_nul)
                )
            ):
              qch = text[bs_start]
              open_bs = _quote_open_bs_level(raw_bs)
              k = bs_start + 1
              bs_run = 0
              closed_at = -1
              while k < next_end:
                c = text[k]
                if c == "\\":
                  bs_run += 1
                  k += 1
                  continue
                if c == qch and _matches_bs_quote_count(bs_run, open_bs):
                  closed_at = k + 1
                  break
                bs_run = 0
                k += 1
              if closed_at != -1:
                scan = closed_at
                last_tok_end = closed_at
                while scan < next_end and text[scan] in ",;":
                  scan += 1
                if scan == next_end and scan > closed_at:
                  # Preserve trailing ',' / ';' at EOL so multi-line quoted
                  # continuations keep ends_with_delim active for lines 3+.
                  last_tok_end = scan
                continue
              last_tok_end = next_end
              scan = next_end
              break
            # Unquoted token (or key="val" / key=\"val\" auth parameter).
            k = scan
            in_q = ""
            in_q_bs = 0
            had_closed_inner_quote = False
            bs_run = 0
            while k < next_end:
              c = text[k]
              if in_q:
                if c == "\\":
                  bs_run += 1
                  k += 1
                  continue
                if c == in_q and _matches_bs_quote_count(bs_run, in_q_bs):
                  in_q = ""
                  had_closed_inner_quote = True
                bs_run = 0
                k += 1
                continue
              if _is_horiz_ws(c):
                break
              if continues_param_list and is_cookie_hdr and c in cont_delims:
                k += 1
                break
              if c == "\\":
                bs_run += 1
                k += 1
                continue
              eq_pos = k - bs_run - 1
              eff_bs = _quote_open_bs_level(bs_run) if bs_run <= 7 else -1
              if (
                  c in "\"'"
                  and bs_run <= 7
                  and (c, eff_bs) not in unclosed_q_on_line
                  and eq_pos > scan
                  and text[eq_pos] == "="
                  and text[eq_pos - 1] != "="
                  and k + 1 < next_end
              ):
                # Distinguish a genuine opening quote (including values starting
                # with whitespace or punctuation like token=" secret" or
                # token=":val") from a stray closing quote after Base64 '='
                # immediately before a diagnostic stop token (e.g. '=" status="401"').
                allow_open_q = True
                if _is_horiz_ws(text[k + 1]):
                  ws_end = k + 1
                  while ws_end < next_end and _is_horiz_ws(text[ws_end]):
                    ws_end += 1
                  if ws_end >= next_end:
                    allow_open_q = False
                  else:
                    ws_kv = _match_diag_kv_prefix(
                        text, ws_end, next_end, closer
                    )
                    if ws_kv in _DIAG_STOP_KEYS:
                      ws_eq = ws_end + len(ws_kv)
                      if ws_eq + 1 < next_end and text[ws_eq] == "=":
                        val_open = ws_eq + 1
                        bs_v = 0
                        while (
                            val_open + bs_v < next_end
                            and text[val_open + bs_v] == "\\"
                        ):
                          bs_v += 1
                        if (
                            _quote_open_bs_level(bs_v) == eff_bs
                            and val_open + bs_v < next_end
                            and text[val_open + bs_v] == c
                        ):
                          allow_open_q = False
                if allow_open_q:
                  in_q = c
                  in_q_bs = eff_bs
              bs_run = 0
              k += 1
            if in_q:
              # Opening quote after '=' never closed before EOL (e.g. stray
              # quote after Base64 '='): cache (in_q, in_q_bs) (bounded to
              # bs_run <= 7 -> <= 16 entries) so O(n) stays strictly linear, and
              # fall back to a plain whitespace-delimited token.
              unclosed_q_on_line.add((in_q, in_q_bs))
              k = scan
              while k < next_end and not _is_horiz_ws(text[k]):
                k += 1
              had_closed_inner_quote = False
            if had_closed_inner_quote:
              tok_end = k
              # Preserve trailing ',' / ';' at EOL so multi-line Digest/OAuth
              # continuations keep ends_with_delim active; strip inline ','
              # before a following diagnostic stop token.
              if k < next_end:
                while tok_end > scan and text[tok_end - 1] in ",;":
                  tok_end -= 1
              last_tok_end = tok_end
              scan = k
              continue
            if (
                (auth_scheme_only or secret_label_cont)
                and last_tok_end > content_start
                and text[scan] == "#"
            ):
              last_tok_end = next_end
              scan = next_end
              break
            tok_end = _strip_trailing_cred_punct_end(text, scan, k)
            if tok_end == scan:
              if (
                  (auth_scheme_only or secret_label_cont or mid_value_wrap_cont)
                  and last_tok_end > content_start
              ):
                if text[scan:k] == ":":
                  last_tok_end = k
                  scan = k
                  continue
                is_follow_phrase_op = _get_line_starts_follow_phrase()
                if (
                    k < next_end
                    or is_follow_phrase_op
                    or (
                        not is_cookie_hdr
                        and _is_unmatched_closing_wrapper(
                            text,
                            scan,
                            k,
                            hdr_line_start,
                            match_start,
                            open_enclosers=hdr_open_enclosers,
                        )
                    )
                ):
                  if k < next_end and all(ch in ",;" for ch in text[scan:k]):
                    scan = k
                    continue
                  is_enclosing_close_tok = False
                  if (
                      not is_follow_phrase_op
                      and text[scan] in (")]}\"'" if is_cookie_hdr else ")]}>\"'")
                      and all(
                          ch in (")]}\"',;" if is_cookie_hdr else ")]}>\"',;")
                          for ch in text[scan:k]
                      )
                      and (
                          len(text[scan:k]) == 1
                          if is_cookie_hdr
                          else not _is_unmatched_closing_wrapper(
                              text,
                              scan,
                              k,
                              hdr_line_start,
                              match_start,
                              open_enclosers=hdr_open_enclosers,
                          )
                      )
                  ):
                    is_enclosing_close_tok = True
                  if not is_enclosing_close_tok:
                    last_tok_end = k
                    scan = k
                    continue
              if saw_unsafe_diag_stop:
                if k == next_end or not all(ch in ",;" for ch in text[scan:k]):
                  last_tok_end = k
                scan = k
                continue
              if auth_scheme_only and last_tok_end == content_start and not strict_row_wrap:
                rejected_scheme_wrap = True
              break
            if k == next_end and tok_end < k and (
                all(ch in ",;" for ch in text[tok_end:k])
                or (
                    continues_param_list
                    and is_cookie_hdr
                    and text[k - 1] in cont_delims
                    and not any(ch in ")}]>\"'" for ch in text[tok_end : k - 1])
                )
            ):
              # Preserve trailing ',' / ';' at EOL so multi-line parameterized
              # continuations (e.g. AWS4-HMAC-SHA256, vapid, Digest qop=auth,)
              # and Cookie values ending in RFC 6265 punctuation before ';'
              # keep ends_with_delim active for lines 3+.
              last_tok_end = k
              scan = k
              continue
            tok_start = scan
            if saw_unsafe_diag_stop:
              if k == next_end:
                last_tok_end = k
              else:
                trim_e = k
                while trim_e > tok_end and text[trim_e - 1] in ",;":
                  trim_e -= 1
                last_tok_end = trim_e
            else:
              last_tok_end = tok_end
            scan = k
            if (
                auth_scheme_only
                and k == next_end
                and text[tok_end:k] == "."
                and (
                    tok_end - tok_start >= 12
                    or _looks_like_wrapped_cred_fragment(
                        text[tok_start:tok_end]
                    )
                )
            ):
              line_trail_dot_end = k
              break
            if tok_end < k:
              if (
                  (auth_scheme_only or secret_label_cont or mid_value_wrap_cont)
                  and text[tok_end:k] == ":"
                  and (
                      _is_row_secret_label(text[tok_start:tok_end])
                      or _is_camel_secret_label(text[tok_start:tok_end])
                      or text[tok_start:tok_end].lower()
                      in _ROW_KNOWN_AUTH_SCHEMES
                      or _is_known_http_auth_scheme(text[tok_start:tok_end])
                  )
              ):
                last_tok_end = k
                if k == next_end:
                  saw_eol_colon_label = True
                continue
              if (
                  is_cookie_hdr
                  and k == next_end
                  and _wrapped_line_ends_in_glued_header_name(
                      text, content_start, next_end
                  )
              ):
                # A header name glued to the value before it ends the line
                # (`a=Cookie:`), so its value, the next line, stays in the
                # cookie value with it, as after a line-end secret label.
                last_tok_end = k
                saw_eol_colon_label = True
                continue
              if (
                  secret_label_cont
                  and label_open_quote
                  and text[tok_end:k] == label_open_quote
                  and not (closer and text.startswith(closer, tok_end, next_nul))
              ):
                last_tok_end = k
                continue
              allow_eq_angle_closer = _allow_eq_angle_closer_for_tok(
                  k, tok_end
              )
              if not is_cookie_hdr and _arrow_op_at_token_end(
                  text,
                  tok_start,
                  tok_end,
                  k,
                  allow_eq_angle_closer=allow_eq_angle_closer,
              ):
                last_tok_end = k
                if k == next_end:
                  saw_eol_arrow_op = True
                else:
                  ar_ws = k
                  while ar_ws < next_end and _is_horiz_ws(text[ar_ws]):
                    ar_ws += 1
                  if ar_ws < next_end and text[ar_ws] == "#":
                    saw_eol_arrow_op = True
                continue
              if (
                  (auth_scheme_only or secret_label_cont or mid_value_wrap_cont)
                  and not any(ch.isalnum() for ch in text[tok_start:k])
                  and (k < next_end or _get_line_starts_follow_phrase())
              ):
                last_tok_end = k
                continue
              if (
                  (not is_cookie_hdr or k == next_end)
                  and not saw_unsafe_diag_stop
                  and _is_unmatched_trailing_closer(
                      tok_start,
                      tok_end,
                      k,
                      content_start,
                      next_end,
                      in_dquote_open=bool(
                          not is_cookie_hdr and label_open_quote == '"'
                      ),
                  )
              ):
                last_tok_end = k
                continue
              if (
                  continues_param_list
                  and is_cookie_hdr
                  and text[k - 1] in cont_delims
              ):
                # Inside a delimited Cookie/Set-Cookie parameter (e.g.
                # `b=mysecret!; c=...`), RFC 6265 cookie-octets `!`, `.`, `?`,
                # `:` before `;` are valid value chars; stop only on wrapper
                # brackets/quotes.
                if any(ch in ")}]>\"'" for ch in text[tok_end : k - 1]):
                  break
              elif not saw_unsafe_diag_stop and any(
                  text[cp] in _LONE_CRED_CLOSING_PUNCT
                  and not (
                      text[cp] == ">"
                      and cp > tok_start
                      and text[cp - 1] in "-=~"
                      and not (
                          not is_cookie_hdr
                          and allow_eq_angle_closer
                          and text[cp - 1] == "="
                          and not (
                              cp - 2 >= tok_start and text[cp - 2] == "<"
                          )
                      )
                  )
                  for cp in range(tok_end, k)
              ):
                break
          if last_tok_end == content_start:
            if (
                is_cookie_hdr
                and (
                    next_indent > base_indent
                    or (
                        strict_row_wrap
                        and ends_with_delim
                        and wrapped_delim_eol
                        and _cached_row_unindented_header_cont(
                            content_start,
                            next_end,
                            after_secret_label=False,
                        )
                    )
                )
                and not _is_safe_wrapped_diag_stop_line(
                    text,
                    content_start,
                    next_nul,
                    closer,
                    allow_quoted_msg=True,
                    earlier_starts=earlier_starts,
                    earlier_ends=earlier_ends,
                    secret_tokens=_get_hdr_secret_tokens(),
                    secrets_truncated=_get_hdr_secrets_truncated(),
                    cookie_semicolon_strict=True,
                    request_cookie=header == "cookie",
                )
            ):
              end = next_end
              cur_line_start = line_start
              cur_line_end = next_end
              cur_hdr_stop = next_hdr_stop
              wrapped_mid_token = False
              wrapped_delim_eol = False
              continue
            if auth_scheme_only and not strict_row_wrap:
              rejected_scheme_wrap = True
            break
          end = last_tok_end
          cur_line_start = line_start
          cur_line_end = (
              line_trail_dot_end if line_trail_dot_end != -1 else last_tok_end
          )
          cur_hdr_stop = next_hdr_stop
          if (
              auth_scheme_only
              and cur_line_end == next_hdr_stop
              and (
                  cur_line_end - line_start >= 72
                  or line_trail_dot_end != -1
                  or (
                      (commented_scheme or list_prefixed_scheme)
                      and next_indent <= base_indent
                  )
              )
          ):
            wrapped_mid_token = True
          else:
            wrapped_mid_token = False
          if continues_param_list and is_cookie_hdr:
            trim_e = last_tok_end
            while trim_e > content_start and _is_horiz_ws(text[trim_e - 1]):
              trim_e -= 1
            wrapped_delim_eol = bool(
                cont_delims
                and trim_e > content_start
                and text[trim_e - 1] in cont_delims
            )
          else:
            wrapped_delim_eol = False
          if cur_line_end == next_hdr_stop and (
              (
                  not strict_row_wrap
                  and (
                      secret_label_cont
                      or saw_rd_next_line_unsafe
                      or mid_value_wrap_cont
                      or (
                          auth_scheme_only
                          and (
                              _get_line_starts_follow_phrase()
                              or (
                                  _is_colon_secret_label_prefix(
                                      text, content_start, next_end
                                  )
                                  and not _is_colon_secret_label_line(
                                      text,
                                      content_start,
                                      next_end,
                                      allow_list_or_quote_prefix=True,
                                  )
                              )
                          )
                      )
                  )
              )
              or saw_eol_arrow_op
              or saw_eol_colon_label
              or (
                  not is_cookie_hdr
                  and content_start + 1 < next_end
                  and text[content_start] in "-*+>|:"
                  and _is_horiz_ws(text[content_start + 1])
                  and _next_line_absorbs_on_row_pass2(
                      next_hdr_stop, last_tok_end
                  )
              )
              or (auth_scheme_only and saw_secret_label_wrap)
              or (
                  (auth_scheme_only or secret_label_cont)
                  and _is_bare_secret_label_line(text, content_start, next_end)
              )
              or (
                  secret_label_cont
                  and _is_bare_auth_scheme_line(text, content_start, next_end)
              )
              or (
                  auth_scheme_only
                  and _is_row_status_line_followed_by_cred(
                      text,
                      content_start,
                      next_end,
                      next_nul,
                      base_indent,
                      header,
                      header_re,
                      closer=closer,
                      earlier_starts=earlier_starts,
                      earlier_ends=earlier_ends,
                      cookie_semicolon_strict=is_cookie_hdr,
                      step_cache=status_step_cache,
                      row_cont_fn=_cached_row_unindented_header_cont,
                      secret_tokens=_get_hdr_secret_tokens(last_tok_end),
                      secrets_truncated=_get_hdr_secrets_truncated(last_tok_end),
                  )
              )
          ):
            prev_follow_cred_wrap = True
            if saw_eol_arrow_op or saw_eol_colon_label:
              saw_secret_label_wrap = True
            if (
                saw_eol_arrow_op
                and not strict_row_wrap
                and not _next_line_is_safe_rd_diag_stop(
                    next_hdr_stop, last_tok_end
                )
            ):
              absorb_next_line_rd = True
            if saw_rd_next_line_unsafe:
              absorb_next_line_rd = True
              if ws_join_rd_next:
                # The next line is taken in whole there even after a `;`
                # that ends this line, as after a line of the same
                # segments with `;` between their parts, rather than read
                # on as the next segment of the list.
                wrapped_delim_eol = False
          if (
              is_cookie_hdr
              and cur_line_end == next_hdr_stop
              and _is_unsafe_cookie_attr_lead_line(content_start, next_end)
              and _has_non_ascii_digit(text, content_start, next_end)
              and _next_line_absorbs_on_row_pass2(next_hdr_stop, last_tok_end)
              and not _next_line_ends_in_inline_header_name(
                  text, next_hdr_stop, next_nul
              )
          ):
            # A scanned attribute line with non-ASCII digits, which fail the
            # attribute bounds (`;Max-Age=` and Arabic-Indic digits), carries
            # a next line that a second pass would absorb, like the same line
            # without its leading delimiter.
            prev_follow_cred_wrap = True
            if not strict_row_wrap:
              absorb_next_line_rd = True
          if (
              ws_part_next_absorbs
              and cur_line_end == next_hdr_stop
              and not _next_line_ends_in_inline_header_name(
                  text, next_hdr_stop, next_nul
              )
          ):
            # So does a line that the scan above took in whole after text
            # that only whitespace parts from the segment before it, as a
            # second pass absorbs the next line.
            prev_follow_cred_wrap = True
            if not strict_row_wrap:
              absorb_next_line_rd = True
          if (
              not strict_row_wrap
              and auth_scheme_only
              and next_indent <= base_indent
              and cur_line_end == next_hdr_stop
              and next_hdr_stop < next_nul
          ):
            as_kv = _match_diag_kv_prefix(text, content_start, next_end, closer)
            if (
                as_kv in _SAFE_POST_DIAG_NUMERIC_KEYS
                or as_kv in _SAFE_POST_DIAG_DURATION_KEYS
            ) and not _next_line_is_safe_rd_diag_stop(
                next_hdr_stop, last_tok_end
            ):
              absorb_next_line_rd = True
          continue
        if is_cookie_hdr and next_end == next_hdr_stop:
          # A whole wrapped cookie line (after a line that ends with `;`)
          # that ends in a sensitive header name with its value on the next
          # line (`; a=1; X-Api-Key:`) ends the cookie value before that
          # header, as in the parameter scan above, unless the cookie value
          # takes in the next line anyway.
          line_cut = _wrapped_line_inline_header_cut(
              text, content_start, next_end, next_nul
          )
          if line_cut != -1:
            wrap_cut = line_cut
            wrap_cut_stop = next_hdr_stop
            wrap_snap = ctx.snapshot()
        elif (
            strict_row_wrap
            and after_ck_fold_cut
            and not closer
            and text[content_start] in ";,"
            and next_end == next_hdr_stop
            and _wrapped_line_inline_header_cut(
                text, content_start, next_end, next_nul, delims=";,\u2028\u2029"
            )
            != -1
        ):
          # The value of a header line folded under a cookie header that takes
          # in such a line, a part of the cookie list, masks the header name
          # at its end, too, so it takes in the whole next line, the value of
          # that header, unless that is a diagnostic stop line or starts with
          # a log prefix.
          hv_line = next_hdr_stop
          while hv_line < next_nul and text[hv_line] not in "\r\n":
            hv_line += 1
          hv_line += 2 if text.startswith("\r\n", hv_line, next_nul) else 1
          hv_at = hv_line
          while hv_at < next_nul and _is_horiz_ws(text[hv_at]):
            hv_at += 1
          if (
              hv_at < next_nul
              and _LOG_PREFIX_LINE_RE.match(text, hv_at, next_nul) is None
              and not (
                  _match_diag_kv_prefix(text, hv_at, next_nul)
                  in _DIAG_STOP_KEYS
                  and _is_safe_wrapped_diag_stop_line(
                      text,
                      hv_at,
                      next_nul,
                      allow_quoted_msg=True,
                      earlier_starts=earlier_starts,
                      earlier_ends=earlier_ends,
                  )
              )
          ):
            line_start, content_start = hv_line, hv_at
            next_end = min(_line_stop(text, hv_at), next_nul)
            while _is_horiz_ws(text[next_end - 1]):
              next_end -= 1
            next_hdr_stop = next_end
        end = next_end
        cur_line_start = line_start
        cur_line_end = next_end
        cur_hdr_stop = next_hdr_stop
        wrapped_mid_token = bool(
            strict_row_wrap
            and is_cookie_hdr
            and prev_wrapped_col
            and next_end == next_hdr_stop
        )
        wrapped_delim_eol = False
        prev_whole_cookie_line = strict_row_wrap and is_cookie_hdr
        if is_standalone_arrow_line:
          saw_secret_label_wrap = True
        if (
            absorb_status_line_before_cred
            or is_standalone_arrow_line
            or (
                not is_cookie_hdr
                and cur_after_follow_cred
                and next_end == next_hdr_stop
                and _match_diag_kv_prefix(text, content_start, next_end, closer)
                in _DIAG_STOP_KEYS
            )
            or (
                (
                    (not is_cookie_hdr and (absorb_unsafe_diag_line or cur_after_follow_cred))
                    or (is_cookie_hdr and (cur_after_follow_cred or is_cookie_arrow_comma_prev))
                )
                and next_end == next_hdr_stop
                and _next_line_absorbs_on_row_pass2(next_hdr_stop, next_end)
                and (
                    is_cookie_hdr
                    or (
                        content_start + 1 < next_end
                        and text[content_start] in "-*+>|:"
                        and _is_horiz_ws(text[content_start + 1])
                    )
                )
            )
            or (
                absorb_unsafe_diag_line
                and (
                    (
                        not strict_row_wrap
                        and _is_colon_secret_label_prefix(
                            text, content_start, next_end
                        )
                        and not _is_colon_secret_label_line(
                            text,
                            content_start,
                            next_end,
                            allow_list_or_quote_prefix=True,
                        )
                    )
                    or _is_row_status_line_followed_by_cred(
                        text,
                        content_start,
                        next_end,
                        next_nul,
                        base_indent,
                        header,
                        header_re,
                        closer=closer,
                        earlier_starts=earlier_starts,
                        earlier_ends=earlier_ends,
                        cookie_semicolon_strict=is_cookie_hdr,
                        step_cache=status_step_cache,
                        row_cont_fn=_cached_row_unindented_header_cont,
                        secret_tokens=_get_hdr_secret_tokens(next_end),
                        secrets_truncated=_get_hdr_secrets_truncated(next_end),
                    )
                )
            )
        ):
          prev_follow_cred_wrap = True
        if (
            is_cookie_hdr
            and (
                cur_after_follow_cred
                or (header == "cookie" and text[prev_trim_end - 1] == ",")
                or text[content_start] == ","
            )
            and next_end == next_hdr_stop
            and _wrapped_line_ends_in_glued_header_name(
                text, content_start, next_end
            )
        ):
          # A whole line taken in after a line-end label or after a request
          # cookie line that ends in `,`, or a line led by `,`, that also
          # ends in a header name glued to the value before it (`a=1!Cookie:`)
          # keeps that name's value, the next line, as the parameter scan
          # above does for such a line.
          prev_follow_cred_wrap = True
          saw_secret_label_wrap = True
        elif (
            is_cookie_hdr
            and ends_with_delim
            and next_end == next_hdr_stop
            and _wrapped_line_ends_in_glued_header_name(
                text, content_start, next_end
            )
            and not _next_line_may_run_on(text, next_hdr_stop, next_nul)
            and not _next_line_ends_in_inline_header_name(
                text, next_hdr_stop, next_nul
            )
        ):
          # So does such a line after a line that ends in a delimiter (`;`, or
          # `,` in `Set-Cookie:`), unless the next line may run on past itself,
          # ends in a header name of its own or is a safe diagnostic stop line
          # (`status=200`).
          if strict_row_wrap:
            if _next_line_absorbs_on_row_pass2(next_hdr_stop, next_end):
              prev_follow_cred_wrap = True
              saw_secret_label_wrap = True
          elif not _next_line_is_safe_rd_diag_stop(next_hdr_stop, next_end):
            absorb_next_line_rd = True
        elif (
            not strict_row_wrap
            and not is_cookie_hdr
            and next_end == next_hdr_stop
            and next_end < next_nul
            and _wrapped_line_inline_header_cut(
                text, content_start, next_end, next_nul
            )
            != -1
            and not _next_line_is_safe_rd_diag_stop(next_hdr_stop, next_end)
        ):
          # As for a first value line that ends in a sensitive header name
          # whose value is on the next line (see before this loop).
          absorb_next_line_rd = True
        if (
            not strict_row_wrap
            and header == "cookie"
            and "," in text[content_start:next_end]
            and _is_unsafe_delimited_cookie_attr_or_flag_line(
                content_start, next_end
            )
        ):
          cur_absorb_next_line_rd = True
        if (
            not strict_row_wrap
            and is_cookie_hdr
            and ends_with_delim
            and next_end == next_hdr_stop
            and _line_ends_with_spaced_cookie_value(
                text, content_start, next_end
            )
        ):
          # A spaced value that ends a line after a delimiter takes in the next
          # line once `redact_diagnostic` joins the lines, like the same pair
          # inside a scanned parameter line.
          cur_absorb_next_line_rd = True
        if (
            cur_absorb_next_line_rd
            and not strict_row_wrap
            and not (
                is_cookie_hdr
                and next_end == next_hdr_stop
                and _next_line_is_idempotent_rd_diag_kv(next_hdr_stop, next_end)
            )
        ):
          absorb_next_line_rd = True
        elif (
            not strict_row_wrap
            and not is_cookie_hdr
            and next_end == next_hdr_stop
            and next_end < next_nul
            and (
                next_indent > base_indent
                or (is_yaml_list_cont and yaml_list_marker == "-")
            )
        ):
          abs_p = content_start
          if (
              is_yaml_list_cont
              and yaml_list_marker == "-"
              and abs_p + 1 < next_end
              and text[abs_p] == "-"
              and _is_horiz_ws(text[abs_p + 1])
          ):
            abs_p += 1
            while abs_p < next_end and _is_horiz_ws(text[abs_p]):
              abs_p += 1
          if abs_p < next_end:
            abs_kv = _match_diag_kv_prefix(text, abs_p, next_end, closer)
            if abs_kv in _DIAG_STOP_KEYS:
              absorb_next_line_rd = True
        elif (
            not strict_row_wrap
            and ends_with_delim
            and next_end == next_hdr_stop
            and next_end < next_nul
            and next_end - content_start <= 512
        ):
          # A delimited continuation line (e.g. Cookie/Digest line 2) that
          # absorbed an inline space-separated diagnostic stop field leaves no
          # diagnostic KV before line 3 on Pass 2; absorb line 3+ for parity.
          dl_sp = content_start
          while dl_sp < next_end:
            while dl_sp < next_end and not _is_horiz_ws(text[dl_sp]):
              dl_sp += 1
            prev_dl_end = dl_sp
            while dl_sp < next_end and _is_horiz_ws(text[dl_sp]):
              dl_sp += 1
            if dl_sp >= next_end:
              break
            if prev_dl_end > content_start and text[prev_dl_end - 1] in ";,":
              continue
            dl_kv = _match_diag_kv_prefix(text, dl_sp, next_end, closer)
            if dl_kv in _DIAG_STOP_KEYS and not (
                header == "set-cookie" and dl_kv in _SET_COOKIE_ATTR_SHAPES
            ):
              absorb_next_line_rd = True
              break
      if (
          ck_cut_at != -1
          and absorb_next_line_rd
          and not strict_row_wrap
          and ck_cut_at <= end <= ck_cut_stop
      ):
        # The request `Cookie:` header that the cut below keeps takes in the
        # line after its own, as this span would have once
        # `redact_diagnostic` joins the lines, but not a safe diagnostic stop
        # line (`status=403`), as for a sensitive header line that ends the
        # span (see the wrapped loop above).
        ck_rd_force = not _next_line_is_safe_rd_diag_stop(
            ck_cut_stop, ck_cut_stop
        )
    if header in ("cookie", "set-cookie") and end > hdr_stop:
      end = _value_end_before_header_name(text, start, end)
    if ck_cut_at != -1 and ck_cut_at <= end <= ck_cut_stop:
      wrap_cut, wrap_cut_stop, wrap_snap = ck_cut_at, ck_cut_stop, ck_snap
    if wrap_cut != -1 and wrap_cut <= end <= wrap_cut_stop:
      # A cut before a sensitive header name that ends a wrapped line
      # applies only when the value ends on that line anyway. The header at
      # the cut reads no quote carried from this header's line (see the loop
      # top).
      end = wrap_cut
      ctx.restore(wrap_snap)
      wrap_hdr_at = wrap_cut
      while wrap_hdr_at < wrap_cut_stop and (
          text[wrap_hdr_at] in ";," or _is_horiz_ws(text[wrap_hdr_at])
      ):
        wrap_hdr_at += 1
      fold_hdr_at, fold_base_indent = wrap_hdr_at, base_indent
      if wrap_cut == mid_value_cut:
        cut_hdr_at = wrap_hdr_at
      if ck_rd_force and wrap_cut == ck_cut_at:
        rd_sib_force_at = wrap_hdr_at
      if (after_ck_inline_cut or after_ck_cut) and header not in (
          "cookie",
          "set-cookie",
      ):
        # As where such a cut applies above, the header at a cut of a
        # cookie value hands that cut on.
        if not after_ck_inline_cut:
          ck_inline_cut_cookie = not ck_cut_hdr_set_cookie
          ck_inline_cut_set_cookie = ck_cut_hdr_set_cookie
        ck_inline_cut_at = wrap_hdr_at
        ck_inline_cut_folded = True
      elif wrap_cut == comma_cut_at:
        # The header at the cut of a request cookie value on a line led by
        # `;` after a line that ends with `,` (`; v; X-Api-Key:`, see
        # `comma_semi_cut` in the wrapped loop) is at a cut of that cookie
        # value, as at an inline cut on the header's own line, so its value
        # takes in a line that goes on with that list (`; c=1`), which a
        # second pass, reading the joined lines as one, takes in as well.
        ck_inline_cut_cookie = True
        ck_inline_cut_set_cookie = (
            ck_inline_cut_set_cookie and after_ck_inline_cut
        )
        ck_inline_cut_at = wrap_hdr_at
        ck_inline_cut_folded = True
    if deferred_cut != -1:
      # Cut before the inline header even when wrapped lines continued the
      # cookie value, so that header's own rules run first: they may take
      # in more lines (`SameSite =v` after `Authorization: Bearer k`). The
      # loop top keeps the longer of the two values.
      hm_at = _INLINE_SENSITIVE_HDR_RE.search(text, deferred_cut, hdr_stop)
      sep_line_end = -1
      if (
          hm_at is not None
          and not closer
          and (
              text.find("\u2028", hm_at.end(), hdr_stop) != -1
              or text.find("\u2029", hm_at.end(), hdr_stop) != -1
          )
      ):
        # After a line separator, the inline header is read as after a cut
        # that did not wait (see `_inline_cookie_cut_can_wait`), and only a
        # value of it that runs to the end of the line ends first. This cookie
        # header joins its kind to a chain of cuts that it is in.
        fold_hdr_at, fold_base_indent = hm_at.start(), base_indent
        ck_inline_cut_at = hm_at.start()
        ck_inline_cut_cookie = (
            ck_inline_cut_cookie and after_ck_inline_cut
        ) or header == "cookie"
        ck_inline_cut_set_cookie = (
            ck_inline_cut_set_cookie and after_ck_inline_cut
        ) or header == "set-cookie"
        ck_inline_cut_folded = False
        sep_line_end = hdr_stop
      if hm_at is not None:
        ck_cut_hdr_at = hm_at.start()
        ck_cut_hdr_set_cookie = header == "set-cookie"
        ck_cut_hdr_wrapped = wrapped_empty_header and not (
            _starts_own_line(text, match_start)
            and _starts_with_cookie_pair(text, start, hm_at.start())
        )
      if hm_at is not None and end > hdr_stop:
        pend_h = hm_at.start()
        pend_ec = end
        pend_snap = ctx.snapshot()
        pend_len = len(spans)
        pend_cursor = earlier_cursor[0]
        pend_start = start
        pend_closer = closer
        pend_set_cookie = header == "set-cookie"
        pend_line_end = sep_line_end
        pend_marker = _inline_value_is_redacted(text, hm_at.end(), hdr_stop)
        pend_base_indent = base_indent
        pend_limit = next_nul
      elif hm_at is not None and sep_line_end == -1:
        cut_at_once = deferred_cut
      end = deferred_cut
      rejected_scheme_wrap = False
      ctx.restore(cut_snap)
    if (
        allow_wrapped_value
        and allow_safe_kv_clamp
        and not clamped_by_nul
        and not nul_bounds
        and end <= hdr_stop
        and end > start
    ):
      if header in ("cookie", "set-cookie"):
        end = _clamp_already_redacted_cookie_before_safe_kv(
            text,
            start,
            end,
            set_cookie=(header == "set-cookie"),
            closer=closer,
            allow_post_diag_tail=(not strict_row_wrap),
        )
      else:
        flags_cut = -1
        if (
            strict_row_wrap
            and after_ck_cut
            and not ck_cut_hdr_wrapped
            and end == hdr_stop
        ):
          # A value at a cut of a cookie value on the cookie header's line
          # that holds no more than one word, after a `Bearer` or `Basic`
          # scheme or not, and then cookie flags (`[REDACTED]; Secure;`,
          # `Bearer [REDACTED]; Secure;`) or a `;` (`abc;`), also with other
          # sensitive headers with such values among them (`[REDACTED];
          # Authorization: [REDACTED]; Secure;`, see
          # `_is_word_then_cookie_flags_and_headers`), and whose line ends in
          # an empty sensitive header name other than `Cookie:` or
          # `Set-Cookie:` with a plain value line after it (`Authorization:`
          # and then `Bearer ...`), or a chain of lines that each end in such
          # a name and then such a line (see `_plain_wrapped_value_lines`),
          # ends before that name, which starts a header of its own and masks
          # that next line, as a wrapped value line does (see the wrapped
          # loop above). This header hands its cut on to that header, as
          # there. Any other value, such as words that are no flags (`a b`,
          # `Bearer`), keeps the name in its mask, as does a value after a
          # cookie header name that ends its own line with no cookie pair
          # first (`Cookie:` and then `a1; X-Api-Key: ...`), whose cut a
          # second pass does not read again once the first masks `a1`, or
          # after such a name with more than whitespace before it on its line
          # (`token= Cookie:`), which a first pass may mask as the value of
          # what comes before it.
          hdr_cut = _wrapped_line_inline_header_cut(
              text, start, end, next_nul
          )
          cut_name_at = hdr_cut
          if hdr_cut > start:
            while text[cut_name_at] in ";," or _is_horiz_ws(
                text[cut_name_at]
            ):
              cut_name_at += 1
            if (
                text[cut_name_at : cut_name_at + 10]
                .lower()
                .startswith(("cookie", "set-cookie"))
                or not _is_word_then_cookie_flags_and_headers(
                    text, start, cut_name_at, word_flags_memo
                )
                or not _plain_wrapped_value_lines(
                    text, end, next_nul, plain_lines_memo
                )
            ):
              hdr_cut = -1
          if hdr_cut > start:
            end = hdr_cut
            flags_cut = hdr_cut
            fold_hdr_at, fold_base_indent = cut_name_at, base_indent
            if not after_ck_inline_cut:
              ck_inline_cut_cookie = not ck_cut_hdr_set_cookie
              ck_inline_cut_set_cookie = ck_cut_hdr_set_cookie
            ck_inline_cut_at = cut_name_at
            ck_inline_cut_folded = True
        end = _clamp_already_redacted_header_before_safe_kv(
            text,
            start,
            end,
            closer=closer,
            header=header,
            allow_post_diag_tail=(not strict_row_wrap),
            line_start=hdr_line_start if allow_wrapped_value else ctx.line_start,
            match_start=match_start,
            open_enclosers=hdr_open_enclosers,
            cookie_cut=after_ck_cut,
            cookie_cut_set_cookie=ck_cut_hdr_set_cookie,
            cookie_cut_raw=ck_cut_hdr_raw,
            kept_tails=kept_tails,
        )
        if flags_cut != -1 and end < flags_cut:
          # The mask keeps a sensitive header after it (`[REDACTED]; Secure;
          # Authorization: [REDACTED]; Secure;`), which the scan reads next:
          # this header hands its cookie cut on to that one, whose value then
          # ends before the name at the end of the line as this one did.
          sib = _INLINE_SENSITIVE_HDR_RE.search(text, end, flags_cut)
          if sib is not None:
            ck_cut_hdr_at = sib.start()
    if (
        strict_row_wrap
        and cut_at_once
        and end == cut_at_once
        and not closer
        and pend_h == -1
    ):
      redo_cut = (
          hdr_stop,
          (
              ck_cut_hdr_at,
              end,
              ctx.snapshot(),
              len(spans),
              earlier_cursor[0],
              start,
              header == "set-cookie",
              base_indent,
              next_nul,
          ),
      )
    pos = end
    ctx.advance_past_value(end)
    if header in ("cookie", "set-cookie"):
      if not cookie_hdr_seen:
        first_cookie_end = end
      cookie_hdr_seen = True
    else:
      other_hdr_seen = True
    if (
        cookie_hdr_seen
        and line_tails is not None
        and allow_wrapped_value
        and not strict_row_wrap
    ):
      # Diagnostic lines after this value, also after a blank line. A second
      # `redact_diagnostic` pass reads the joined lines as one. Those that it
      # drops are dropped now. It may keep the others, but no longer knows
      # the values that the first one masked, so the caller checks them
      # against those now.
      tail_at = end
      while tail_at < next_nul and (
          _is_horiz_ws(text[tail_at]) or text[tail_at] in "\r\n"
      ):
        tail_at += 1
      stop_lines = _joined_stop_line_bounds(
          text, tail_at, next_nul, closer, line_ends
      )
      tail_end = stop_lines[-1][1] if stop_lines else tail_at
      hm_tail = _INLINE_SENSITIVE_HDR_RE.search(text, tail_at, tail_end)
      if hm_tail is not None:
        # That header has a value and diagnostic lines of its own.
        tail_end = hm_tail.start()
      if tail_end > tail_at:
        if (
            after_cookie_hdr
            and header not in ("cookie", "set-cookie")
            and _LINE_BREAK_RE.search(text, end, tail_at) is not None
            and not _joined_stop_lines_stay(tail_at)
        ):
          tail_spans.append((tail_at, tail_end, "", 1, 2))
        else:
          line_tails.append((tail_at, tail_end))
    elif strict_row_wrap and (after_ck_cut or after_ck_inline_cut):
      # The cookie value that this header cut would take in the diagnostic
      # lines after it where they repeat a value of that list (`error="denied
      # abc123"`), which this header does not know.
      tail_brk = _ONE_LINE_BREAK_RE.match(text, end, next_nul)
      if tail_brk is not None:
        tail_at = tail_end = tail_brk.end()
        for s, e in _joined_stop_line_bounds(
            text, tail_at, next_nul, closer, line_ends
        ):
          # A blank line ends them.
          if (
              s != tail_at
              if tail_end == tail_at
              else _ONE_LINE_BREAK_RE.fullmatch(text, tail_end, s) is None
          ):
            break
          tail_end = e
        if tail_end > tail_at:
          kept_tails.append((tail_at, tail_end))
    if header in ("cookie", "set-cookie"):
      n_ck_spans = len(spans)
      _append_cookie_value_spans(
          text,
          start,
          end,
          header == "set-cookie",
          closer,
          allow_wrapped_value,
          intervals,
          earlier_cursor,
          spans,
          ctx,
      )
      ck_cut_hdr_raw = len(spans) > n_ck_spans
      if http_list_run[0] != -1:
        cut_run_at, cut_run_end, cut_run_hdr_at = http_list_run
        cut_run_set_cookie = header == "set-cookie"
        cut_run_chain = (header == "cookie", header == "set-cookie")
      elif allow_wrapped_value and ck_inline_cut_at == -1:
        # A sensitive header that goes on with the cookie list on the next
        # line (`; X-Api-Key:`) is read as at a cut of the cookie value, so
        # its value takes in a line after it that goes on with that list
        # (`; theme=...`), as it does where the value above it ends in a cut
        # and where a second pass reads the joined lines as one.
        lead = _LIST_LED_HDR_LINE_RE.match(text, end, next_nul)
        if lead is not None:
          ck_inline_cut_at = lead.end(1)
          ck_inline_cut_cookie = header == "cookie"
          ck_inline_cut_set_cookie = header == "set-cookie"
          ck_inline_cut_folded = True
      continue
    core_end = end
    while core_end > start and (
        _is_horiz_ws(text[core_end - 1])
        or (allow_wrapped_value and text[core_end - 1] in "\r\n")
    ):
      core_end -= 1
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
    val_stripped = _strip_horiz_ws(text[start:core_end])
    if val_stripped and not _is_already_redacted_val(val_stripped):
      # Keep "Bearer " / "Basic " scheme prefixes intact when the entire
      # header value is a single Bearer/Basic token (already covered by
      # _BEARER_BASIC_RE) or a bare scheme keyword with no credential after
      # it (unless followed by a rejected diagnostic line in
      # redact_diagnostic, where Pass 2 would otherwise merge the bare scheme
      # with line 2).
      if header in ("authorization", "proxy-authorization"):
        if _BEARER_BASIC_RE.fullmatch(val_stripped) or (
            not rejected_scheme_wrap
            and _BEARER_BASIC_SCHEME_RE.fullmatch(val_stripped)
        ):
          continue
        if allow_wrapped_value and _BEARER_BASIC_WRAPPED_RE.fullmatch(
            val_stripped
        ):
          cred_start = start
          while cred_start < core_end and _is_horiz_ws(text[cred_start]):
            cred_start += 1
          while cred_start < core_end and text[cred_start].isalpha():
            cred_start += 1
          while cred_start < core_end and (
              _is_horiz_ws(text[cred_start]) or text[cred_start] in "\r\n"
          ):
            cred_start += 1
          if cred_start < core_end:
            spans.append((cred_start, core_end, REDACTED, 1, 2))
            ctx.skip_encloser_span(text, cred_start, core_end)
            continue
      spans.append((start, core_end, REDACTED, 1, 2))
      ctx.skip_encloser_span(text, start, core_end)
      if end == name_cut_end and name_val_end > name_val_at:
        # This value ends at a separator after a sensitive header name in
        # it (see the walk over line separators above), so the name is
        # masked with it and the run after that separator, which holds the
        # name's value, is masked as well. The scan goes on after this value
        # all the same, so a header in that run keeps its own value. A
        # second pass reads the two masks as they are: the first ends at the
        # separator, as a mask does not end in a name.
        spans.append((name_val_at, name_val_end, REDACTED, 1, 2))
        ctx.skip_encloser_span(text, name_val_at, name_val_end)
  spans.extend(tail_spans)
  if first_cookie_end != -1 and (
      line_tails is not None and allow_wrapped_value and not strict_row_wrap
  ):
    # The check after each value stops at the first other line (`; Secure`).
    # Without the lines that it drops, a second pass may keep a diagnostic
    # line after that one, so each of those is checked on its own.
    line_tails.extend(_diag_stop_lines(text, first_cookie_end, line_ends))
  return spans


def _leading_backslashes(text: str, pos: int) -> int:
  k = pos
  while k > 0 and text[k - 1] == "\\":
    k -= 1
  return pos - k


_MAPPING_OUTER_CLOSER_CHARS = frozenset(",}]);")
_MAPPING_OUTER_OPENER_PREV_CHARS = frozenset(":=,([{\r\n")


def _is_mapping_outer_opener(text: str, open_pos: int) -> bool:
  """True when the quote at ``open_pos`` plausibly opens an enclosing string literal.

  Rejects stray unmatched quotes inside free prose (e.g. ``err: unmatched ' in
  input; headers={...}``) while accepting JSON/Python/repr/logfmt string
  literals (preceded by ``:``, ``=``, ``,``, ``(``, ``[``, ``{``, BOL, or a
  Python string prefix, or immediately wrapping ``{`` / ``[``).
  """
  n = len(text)
  if open_pos + 1 < n and text[open_pos + 1] in "{[":
    return True
  p = open_pos - 1
  if p >= 0 and text[p].lower() in "bruf":
    if (
        p >= 1
        and text[p - 1 : p + 1].lower() in ("rb", "br", "rf", "fr")
        and (p == 1 or not text[p - 2].isalnum())
    ):
      p -= 2
    elif p == 0 or not text[p - 1].isalnum():
      p -= 1
  while p >= 0 and _is_horiz_ws(text[p]):
    p -= 1
  return p < 0 or text[p] in _MAPPING_OUTER_OPENER_PREV_CHARS


def _is_mapping_outer_closer(
    text: str, q: int, stop: int, outer_quote: str
) -> bool:
  """True when an unescaped ``outer_quote`` at ``q`` closes an enclosing string.

  Requires a structural outer delimiter (``,``, ``}``, ``]``, ``)``, ``;``, or
  EOL, optionally after horizontal whitespace) so stray quotes inside a secret
  followed by plain text (e.g. ``"foo' bar_secret"``) never terminate early.
  """
  if outer_quote == "'" and _shell_apostrophe_len(text, q, stop):
    return False
  after = q + 1
  if after >= stop:
    return True
  if text[after] == outer_quote:
    return False
  while after < stop and _is_horiz_ws(text[after]):
    after += 1
  if after >= stop:
    return True
  return text[after] in _MAPPING_OUTER_CLOSER_CHARS


def _is_raw_py_string_open(text: str, open_idx: int) -> bool:
  """True when the quote at ``open_idx`` has a Python raw-string prefix."""
  if (
      open_idx >= 1
      and text[open_idx - 1] in "rR"
      and (open_idx == 1 or not text[open_idx - 2].isalnum())
  ):
    return True
  if (
      open_idx >= 2
      and text[open_idx - 2 : open_idx].lower() in ("rb", "br", "rf", "fr")
      and (open_idx == 2 or not text[open_idx - 3].isalnum())
  ):
    return True
  return False


def _is_repr_escaped_inner_quote(
    text: str,
    q: int,
    stop: int,
    quote_char: str,
    outer_quote: str,
    in_list: bool = False,
    close_delim: str = "]",
) -> bool:
  """True when a ``(4k+2)``-backslash quote inside a different-quote string is escaped."""
  after = q + 1
  while after < stop and (text[after] in "\r\n" or _is_horiz_ws(text[after])):
    after += 1
  if after >= stop:
    return False
  nxt = text[after]
  if nxt == outer_quote:
    return False
  if nxt in ("}", "]"):
    after2 = after + 1
    while after2 < stop and (
        text[after2] in "\r\n" or _is_horiz_ws(text[after2])
    ):
      after2 += 1
    if after2 < stop and text[after2] == quote_char:
      return True
    return False
  if nxt == ",":
    after2 = after + 1
    while after2 < stop and (
        text[after2] in "\r\n" or _is_horiz_ws(text[after2])
    ):
      after2 += 1
    if after2 >= stop:
      return False
    c2 = text[after2]
    if c2 == quote_char:
      return False
    if in_list:
      if c2 in ("{", "["):
        return False
      scalar_end = (
          _scan_mapping_list_scalar(text, after2, stop)
          if close_delim == "]"
          else _scan_mapping_list_scalar(text, after2, stop, close_delim)
      )
      if scalar_end != -1:
        delim_pos = scalar_end
        while delim_pos < stop and _is_horiz_ws(text[delim_pos]):
          delim_pos += 1
        if delim_pos < stop and text[delim_pos] == ",":
          return False
        if delim_pos < stop and text[delim_pos] == close_delim:
          after_close = delim_pos + 1
          while after_close < stop and _is_horiz_ws(text[after_close]):
            after_close += 1
          if (
              after_close >= stop
              or text[after_close] in ",}])\r\n"
              or (outer_quote and text[after_close] == outer_quote)
          ):
            return False
    return True
  return True


def _scan_mapping_quoted_value(
    text: str,
    open_pos: int,
    stop: int,
    quote_char: str,
    escaped_bs: int,
    outer_quote: str = "",
    *,
    raw_outer: bool = False,
    in_list: bool = False,
    close_delim: str = "]",
) -> tuple[int, int, int, bool]:
  """Scans a quoted mapping value monotonically to its matching close quote.

  Returns ``(val_start, val_end, next_pos, closed)``. Never backtracks and
  respects backslash parity via ``_matches_bs_quote_count`` so escaped inner
  quotes (``\\"`` / ``\\'`` — including ``\\\\"`` inside ``repr()`` of JSON)
  stay inside the value. When a clipped preview sits inside an enclosing string
  (``outer_quote`` or unescaped ``quote_char`` around an escaped ``\\"`` /
  ``\\'`` value), terminates before the outer string's closing quote (with
  ``closed=False``) so sibling JSON/repr fields survive.
  Runs in strictly O(next_pos - val_start) time.
  """
  val_start = open_pos + escaped_bs + 1
  effective_outer = outer_quote or (quote_char if escaped_bs == 1 else "")
  same_outer = effective_outer == quote_char and escaped_bs == 1
  diff_outer = bool(effective_outer) and effective_outer != quote_char
  repr_bs_mode = False
  i = val_start
  next_inner_q = -2
  while i < stop:
    if next_inner_q == -2 or (next_inner_q != -1 and next_inner_q < i):
      next_inner_q = text.find(quote_char, i, stop)
    q = next_inner_q
    if diff_outer:
      outer_limit = q if q != -1 else stop
      oq = text.find(effective_outer, i, outer_limit)
      if oq != -1:
        bs_start = oq
        while bs_start > val_start and text[bs_start - 1] == "\\":
          bs_start -= 1
        bs_cnt = oq - bs_start
        if (bs_cnt & 1) == 0 and _is_mapping_outer_closer(
            text, oq, stop, effective_outer
        ):
          return val_start, oq, oq + 1, False
        i = oq + 1
        continue
    if q == -1:
      return val_start, stop, stop, False
    bs_start = q
    while bs_start > val_start and text[bs_start - 1] == "\\":
      bs_start -= 1
    bs_cnt = q - bs_start
    if _matches_bs_quote_count(bs_cnt, escaped_bs):
      if (
          diff_outer
          and escaped_bs == 0
          and not raw_outer
          and bs_cnt > 0
          and (bs_cnt & 3) == 2
      ):
        if repr_bs_mode or _is_repr_escaped_inner_quote(
            text, q, stop, quote_char, effective_outer, in_list, close_delim
        ):
          repr_bs_mode = True
          i = q + 1
          continue
      return val_start, q - escaped_bs, q + 1, True
    if same_outer and _matches_bs_quote_count(bs_cnt, 0):
      return val_start, q, q + 1, False
    i = q + 1
  return val_start, stop, stop, False


def _emit_mapping_header_value_spans(
    text: str,
    header: str,
    val_start: int,
    val_end: int,
    intervals: list[tuple[int, int]],
    earlier_cursor: list[int],
    out_spans: list[tuple[int, int, str, int, int]],
) -> None:
  """Emits cookie-pair or whole-value redaction spans for one mapping value."""
  if val_start >= val_end:
    return
  if header in ("cookie", "set-cookie"):
    _collect_cookie_list_spans(
        text,
        val_start,
        val_end,
        header == "set-cookie",
        intervals,
        earlier_cursor,
        out_spans,
    )
    return
  val_stripped = _strip_horiz_ws(text[val_start:val_end])
  if not val_stripped or _REDACTED_VALUE_RE.fullmatch(val_stripped):
    return
  if header in ("authorization", "proxy-authorization") and (
      _BEARER_BASIC_RE.fullmatch(val_stripped)
      or _BEARER_BASIC_SCHEME_RE.fullmatch(val_stripped)
  ):
    return
  out_spans.append((val_start, val_end, REDACTED, 1, 2))


_PY_STR_PREFIXES_1 = frozenset("bBrRuUfF")
_PY_STR_PREFIXES_2 = frozenset({
    "rb", "rB", "Rb", "RB",
    "br", "bR", "Br", "BR",
    "rf", "rF", "Rf", "RF",
    "fr", "fR", "Fr", "FR",
})
_MAPPING_LIST_SCALAR_KW = (
    "null", "None", "true", "false", "True", "False", "NaN", "Infinity",
)
_MAX_SCALAR_TOKEN_LEN = 64


def _match_mapping_val_opener(
    text: str, pos: int, stop: int, escaped_bs: int, key_quote: str = ""
) -> tuple[str, int, int] | None:
  """Returns ``(quote_char, val_bs, quote_open)`` if a matching quote opens at ``pos``.

  Supports matching quote depths (JSON ``"k": "v"``, Python ``'k': 'v'``,
  escaped ``\\"k\\": \\"v\\"``), mixed-escape ``repr()`` strings where key and
  value use different quote characters (e.g. ``repr('{"X-Api-Key": \\'s\\'}')``
  or ``repr("{'X-Api-Key': \\"s\\"}")``), and Python bytes/string literal
  prefixes (``b``, ``B``, ``rb``, ``br``, ``r``, ``u``, ``f``, etc.).
  """
  if pos >= stop:
    return None
  quote_pos = pos
  ch = text[quote_pos]
  if ch not in ('"', "'", "\\"):
    if (
        quote_pos + 2 < stop
        and text[quote_pos : quote_pos + 2] in _PY_STR_PREFIXES_2
    ):
      nxt = text[quote_pos + 2]
      if nxt in ('"', "'", "\\"):
        quote_pos += 2
        ch = nxt
      else:
        return None
    elif quote_pos + 1 < stop and ch in _PY_STR_PREFIXES_1:
      nxt = text[quote_pos + 1]
      if nxt in ('"', "'", "\\"):
        quote_pos += 1
        ch = nxt
      else:
        return None
    else:
      return None
  if ch in ('"', "'"):
    if escaped_bs == 0 or (key_quote and ch != key_quote):
      return ch, 0, quote_pos
    return None
  if ch == "\\" and quote_pos + 1 < stop and text[quote_pos + 1] in ('"', "'"):
    q = text[quote_pos + 1]
    if escaped_bs == 1 or (key_quote and q != key_quote):
      return q, 1, quote_pos
  return None


def _skip_mapping_ws(text: str, pos: int, stop: int) -> int:
  """Advances ``pos`` monotonically past raw and escaped (\\r/\\n/\\t) whitespace."""
  i = pos
  while i < stop:
    ch = text[i]
    if ch in " \t\r\n":
      i += 1
      continue
    if ch == "\\":
      if i + 1 < stop and text[i + 1] in "rnt":
        i += 2
        continue
      if i + 2 < stop and text[i + 1] == "\\" and text[i + 2] in "rnt":
        i += 3
        continue
    break
  return i


def _scan_mapping_list_scalar(
    text: str, pos: int, stop: int, close_delim: str = "]"
) -> int:
  """Scans one bounded non-string list/tuple scalar at ``pos`` in strictly O(1) time.

  Handles JSON/Python ``null``/``None``/booleans/``NaN``/``Infinity`` and
  bounded numeric literals. Returns the end index on match, or ``-1`` if
  ``pos`` does not start a valid scalar terminated by whitespace, ``,``,
  ``close_delim``, an escaped-whitespace lead ``\\``, or ``stop``.
  """
  if pos >= stop:
    return -1
  term_chars = " \t\r\n," + close_delim + "\\"
  ch = text[pos]
  if ch in "nNtTfFI":
    for kw in _MAPPING_LIST_SCALAR_KW:
      end = pos + len(kw)
      if end <= stop and text.startswith(kw, pos):
        if end == stop or text[end] in term_chars:
          return end
        return -1
    return -1
  if ch == "-" and pos + 9 <= stop and text.startswith("-Infinity", pos):
    end = pos + 9
    return end if (end == stop or text[end] in term_chars) else -1
  if ch not in "+-.0123456789":
    return -1
  limit = min(stop, pos + _MAX_SCALAR_TOKEN_LEN)
  i = pos
  if text[i] in "+-":
    i += 1
  int_start = i
  while i < limit and "0" <= text[i] <= "9":
    i += 1
  has_int = i > int_start
  has_frac = False
  if i < limit and text[i] == ".":
    i += 1
    frac_start = i
    while i < limit and "0" <= text[i] <= "9":
      i += 1
    has_frac = i > frac_start
  if not (has_int or has_frac):
    return -1
  if i < limit and text[i] in "eE":
    i += 1
    if i < limit and text[i] in "+-":
      i += 1
    exp_start = i
    while i < limit and "0" <= text[i] <= "9":
      i += 1
    if i == exp_start:
      return -1
  if i < stop and text[i] not in term_chars:
    return -1
  return i


def _collect_mapping_header_spans(
    text: str,
    earlier_intervals: list[tuple[int, int]] | None = None,
    nul_bounds: tuple[int, ...] = (),
    boundaries: frozenset[int] = frozenset(),
    *,
    allow_wrapped_colon: bool = False,
) -> list[tuple[int, int, str, int, int]]:
  """Collects O(n) redaction spans for quoted-key header mapping entries."""
  if ":" not in text or ('"' not in text and "'" not in text):
    return []
  spans: list[tuple[int, int, str, int, int]] = []
  intervals = earlier_intervals or []
  n_intervals = len(intervals)
  earlier_cursor = [0]
  n_nul = len(nul_bounds)
  nul_idx = 0
  quote_pos = 0
  quote_stack: list[str] = []
  quote_open_pos: list[int] = []
  outer_opener_cache: dict[int, bool] = {}
  q_int_idx = 0
  n = len(text)
  pos = 0
  cached_line_stop = -1
  mapping_re = (
      _MAPPING_HEADER_WRAPPED_RE if allow_wrapped_colon else _MAPPING_HEADER_RE
  )
  while pos < n:
    m = mapping_re.search(text, pos)
    if m is None:
      break
    if m.group(1) is not None:
      escaped_bs = 1
      key_quote = '"'
      header = m.group(2).lower()
      q_pos = m.start() + 1
    elif m.group(3) is not None:
      escaped_bs = 1
      key_quote = "'"
      header = m.group(4).lower()
      q_pos = m.start() + 1
    elif m.group(5) is not None:
      escaped_bs = 0
      key_quote = '"'
      header = m.group(6).lower()
      q_pos = m.start()
    else:
      escaped_bs = 0
      key_quote = "'"
      header = m.group(8).lower()
      q_pos = m.start()
    bs_before = _leading_backslashes(text, q_pos)
    if (bs_before & 1) != escaped_bs:
      pos = q_pos + 1
      continue

    match_start = m.start()
    if match_start > cached_line_stop and not intervals:
      prev_bound = max(quote_pos, max(0, cached_line_stop))
      prev_nl = text.rfind("\n", prev_bound, match_start)
      prev_cr = text.rfind("\r", prev_bound, match_start)
      brk = max(prev_nl, prev_cr)
      if brk != -1:
        quote_pos = brk + 1
        quote_stack.clear()
        quote_open_pos.clear()
    while quote_pos < match_start:
      while q_int_idx < n_intervals and intervals[q_int_idx][1] <= quote_pos:
        q_int_idx += 1
      if q_int_idx < n_intervals and intervals[q_int_idx][0] < match_start:
        iv_s, iv_e = intervals[q_int_idx]
        if quote_pos < iv_s:
          quote_pos, _ = _advance_quote_state(
              text, quote_pos, iv_s, quote_stack, boundaries, quote_open_pos
          )
        quote_pos = min(match_start, iv_e)
        continue
      quote_pos, _ = _advance_quote_state(
          text, quote_pos, match_start, quote_stack, boundaries, quote_open_pos
      )
    outer_quote = ""
    raw_outer = False
    if quote_stack:
      top = quote_stack[-1]
      if top in ('"', "'", "`"):
        if escaped_bs == 1:
          outer_quote = top
        elif top != key_quote and quote_open_pos:
          open_idx = quote_open_pos[-1]
          is_opener = outer_opener_cache.get(open_idx)
          if is_opener is None:
            is_opener = _is_mapping_outer_opener(text, open_idx)
            outer_opener_cache[open_idx] = is_opener
          if is_opener:
            outer_quote = top
            raw_outer = _is_raw_py_string_open(text, open_idx)
      elif top.endswith('\\"') and escaped_bs == 1:
        outer_quote = '"'

    val_open = m.end()
    ws_limit = n
    if n_nul:
      while nul_idx < n_nul and nul_bounds[nul_idx] < m.end():
        nul_idx += 1
      if nul_idx < n_nul:
        ws_limit = nul_bounds[nul_idx]
    # Allow horizontal whitespace (raw or escaped \t / \\t) plus any line
    # breaks (raw CR/LF or escaped \r/\n) between ':' and the quoted/list value
    # in pretty-printed or wrapped JSON/Python mappings.
    while val_open < ws_limit:
      ch_ws = text[val_open]
      if ch_ws in "\r\n" or _is_horiz_ws(ch_ws):
        val_open += 1
      elif ch_ws == "\\":
        if val_open + 1 < ws_limit and text[val_open + 1] in "rnt":
          val_open += 2
        elif (
            val_open + 2 < ws_limit
            and text[val_open + 1] == "\\"
            and text[val_open + 2] in "rnt"
        ):
          val_open += 3
        else:
          break
      else:
        break
    if val_open >= n:
      break

    if val_open >= cached_line_stop:
      cached_line_stop = _line_stop(text, val_open)
    hdr_stop = min(cached_line_stop, ws_limit)
    if val_open >= hdr_stop:
      pos = max(m.end(), val_open)
      continue
    if (
        outer_quote
        and text[val_open] == outer_quote
        and _is_mapping_outer_closer(text, val_open, hdr_stop, outer_quote)
    ):
      pos = max(val_open + 1, m.end())
      continue

    opener = _match_mapping_val_opener(
        text, val_open, hdr_stop, escaped_bs, key_quote
    )
    if opener is not None:
      quote_char, val_bs, quote_open = opener
      val_start, val_end, next_pos, _ = _scan_mapping_quoted_value(
          text,
          quote_open,
          hdr_stop,
          quote_char,
          val_bs,
          outer_quote,
          raw_outer=raw_outer,
      )
      _emit_mapping_header_value_spans(
          text, header, val_start, val_end, intervals, earlier_cursor, spans
      )
      pos = max(next_pos, m.end())
      continue

    # Support JSON / Python list- or tuple-valued headers, e.g.
    # {"Set-Cookie": ["a=1", "b=2"]} or {'Set-Cookie': ('a=1', 'b=2')}.
    if text[val_open] in ("[", "("):
      close_delim = "]" if text[val_open] == "[" else ")"
      cur = val_open + 1
      # Because val_open < hdr_stop <= nul_bounds[nul_idx], the monotonic cursor
      # nul_idx already points to the first NUL boundary strictly after val_open.
      list_limit = nul_bounds[nul_idx] if nul_idx < n_nul else n
      while cur < list_limit:
        cur = _skip_mapping_ws(text, cur, list_limit)
        if cur >= list_limit:
          break
        if text[cur] == close_delim:
          cur += 1
          break
        if cur >= cached_line_stop:
          cached_line_stop = _line_stop(text, cur)
        elem_stop = min(cached_line_stop, list_limit)
        if (
            outer_quote
            and text[cur] == outer_quote
            and _is_mapping_outer_closer(text, cur, elem_stop, outer_quote)
        ):
          cur += 1
          break
        elem_opener = _match_mapping_val_opener(
            text, cur, elem_stop, escaped_bs, key_quote
        )
        if elem_opener is not None:
          quote_char, val_bs, quote_open = elem_opener
          val_start, val_end, next_pos, closed = _scan_mapping_quoted_value(
              text,
              quote_open,
              elem_stop,
              quote_char,
              val_bs,
              outer_quote,
              raw_outer=raw_outer,
              in_list=True,
              close_delim=close_delim,
          )
          _emit_mapping_header_value_spans(
              text, header, val_start, val_end, intervals, earlier_cursor, spans
          )
          cur = next_pos
          if not closed:
            break
        else:
          scalar_end = (
              _scan_mapping_list_scalar(text, cur, elem_stop)
              if close_delim == "]"
              else _scan_mapping_list_scalar(text, cur, elem_stop, close_delim)
          )
          if scalar_end == -1:
            break
          cur = scalar_end
        cur = _skip_mapping_ws(text, cur, list_limit)
        if cur < list_limit and text[cur] == ",":
          cur += 1
          continue
        if cur < list_limit and text[cur] == close_delim:
          cur += 1
        break
      pos = max(cur, m.end())
      continue

    pos = m.end()
  return spans


def _collect_boundary_token_spans(
    text: str,
    pat_no_b: re.Pattern[str],
    prefix_re: re.Pattern[str],
    replacement: str,
    needs_end_b: bool,
    boundaries: frozenset[int],
    out_spans: list[tuple[int, int, str, int, int]],
    *,
    require_digit: bool = False,
    nul_bounds: tuple[int, ...] = (),
) -> None:
  """O(n) boundary-aware token collector for stripped ANSI/control views."""
  is_fixed_token = replacement in (
      "[REDACTED:aws-access-key-id]",
      "[REDACTED:google-api-key]",
  )
  n = len(text)
  emitted_end = -1
  digit_cursor = 0
  pos = 0
  while pos < n:
    pm = prefix_re.search(text, pos)
    if pm is None:
      break
    ks = pm.start()
    has_start = _is_word_boundary_start(text, ks, boundaries) or (
        replacement == "[REDACTED:google-api-key]" and ks == emitted_end
    )
    if not has_start:
      pos = ks + 1
      continue
    ks_digit = -1
    if require_digit:
      if digit_cursor < ks:
        digit_cursor = ks
      while digit_cursor < n and not text[digit_cursor].isdigit():
        digit_cursor += 1
      if digit_cursor >= n:
        break
      ks_digit = digit_cursor
    if is_fixed_token:
      km = pat_no_b.match(text, ks)
    else:
      end_limit = _clamp_token_end_to_nul(
          text, ks, n, replacement, nul_bounds, first_digit=ks_digit
      )
      km = pat_no_b.match(text, ks, end_limit)
    if km is None:
      pos = ks + 1
      continue
    ke = km.end()
    if require_digit and (ks_digit == -1 or ks_digit >= ke):
      pos = ke if not is_fixed_token else ks + 1
      continue
    if ke <= emitted_end or (
        needs_end_b and not _is_word_boundary_end(text, ke, boundaries)
    ):
      pos = ke if not is_fixed_token else ks + 1
      continue
    next_pos = ks + 1 if is_fixed_token else ke
    if not is_fixed_token and ke < n and text[ke] in "_-.":
      # A greedy token body that excludes '_', '-', or '.' can swallow the
      # leading characters of a boundary-anchored prefix straddling `ke`
      # (e.g. "ghp_...fooghp" right before "_..."). Backtrack to that prefix
      # in O(1) bounded lookback and trim this span if it stays valid.
      back_start = max(ks + 1, ke - 15)
      look_end = min(n, ke + 15)
      for sm in prefix_re.finditer(text, back_start, look_end):
        ps, pe = sm.start(), sm.end()
        if ps < ke < pe and _is_word_boundary_start(text, ps, boundaries):
          trimmed = pat_no_b.match(text, ks, ps)
          if (
              trimmed is not None
              and trimmed.end() == ps
              and (not needs_end_b or _is_word_boundary_end(text, ps, boundaries))
              and (not require_digit or (ks_digit != -1 and ks_digit < ps))
          ):
            ke = ps
          next_pos = ps
          break
    out_spans.append((ks, ke, replacement, 1, 0))
    emitted_end = max(emitted_end, ke)
    pos = next_pos


def _is_safe_telemetry_key(name: str) -> bool:
  """Returns True when `name` normalizes to a SAFE_TELEMETRY_KEYS entry."""
  if len(name) < 6:
    return False
  cached = _SAFE_TELEMETRY_KEY_CACHE.get(name)
  if cached is not None:
    return cached
  parts = _name_parts(name)
  res = bool(parts) and "_".join(parts) in SAFE_TELEMETRY_KEYS
  if len(name) <= 128:
    if len(_SAFE_TELEMETRY_KEY_CACHE) >= 4096:
      _SAFE_TELEMETRY_KEY_CACHE.clear()
    _SAFE_TELEMETRY_KEY_CACHE[name] = res
  return res


def _overlaps_any(starts: list[int], ends: list[int], a: int, b: int) -> bool:
  """Returns True in O(log k) if `[a, b)` overlaps any disjoint `[s, e)`."""
  if a >= b or not starts:
    return False
  idx = bisect_right(starts, a)
  if idx > 0 and ends[idx - 1] > a:
    return True
  return idx < len(starts) and starts[idx] < b


def _covering_interval(
    starts: list[int], ends: list[int], pos: int
) -> tuple[int, int]:
  """Returns `(s, e)` covering `pos` (`s <= pos < e`), or `(-1, -1)`."""
  if not starts:
    return -1, -1
  idx = bisect_right(starts, pos)
  if idx > 0 and ends[idx - 1] > pos:
    return starts[idx - 1], ends[idx - 1]
  return -1, -1


def _is_escaped_assign_break(
    text: str, after: int, stop_chars: frozenset[str]
) -> bool:
  """Returns True when an escaped \\r/\\n/\\t inside an assignment ends the value."""
  n = len(text)
  if after >= n or text[after] in stop_chars:
    return True
  if text.startswith(("\\r", "\\n", "\\t", '\\"', "\\'", "--", "[REDACTED"), after):
    return True
  if text.startswith(_ESCAPE_SECRET_PREFIXES, after) or (
      text[after : after + 17]
      .lower()
      .startswith(_ESCAPE_SECRET_LOWER_PREFIXES)
  ):
    return True
  return _SENSITIVE_HEADER_RE.match(text, after) is not None


def _find_unescaped_dq_cached(
    text: str,
    pos: int,
    stop: int,
    cache: dict[str, tuple[int, int]] | None,
    *,
    cache_key: str | None = None,
) -> int:
  """Monotonic per-line cached search for the next unescaped '"' in [pos, stop)."""
  key = 'u"' if cache_key is None else cache_key
  if cache is not None:
    entry = cache.get(key)
    if entry is not None:
      cached_idx, cached_stop = entry
      if cached_idx >= pos:
        return cached_idx if cached_idx < stop else -1
      if cached_idx == -1 and cached_stop >= stop:
        return -1
  search_pos = pos
  found = -1
  while search_pos < stop:
    idx = text.find('"', search_pos, stop)
    if idx == -1:
      break
    bs = idx - 1
    while bs >= 0 and text[bs] == "\\":
      bs -= 1
    if ((idx - 1 - bs) & 1) == 0:
      found = idx
      break
    search_pos = idx + 1
  if cache is not None:
    cache[key] = (found, stop)
  return found


def _advance_cli_quote_cursor(
    text: str, cursor: list[int], target: int
) -> tuple[int, int]:
  """Advances a monotonic per-line [pos, dq_open, sq_open] cursor to target in O(n) total."""
  pos, dq_open, sq_open = cursor[0], cursor[1], cursor[2]
  n = min(target, len(text))
  while pos < n:
    ch = text[pos]
    if ch in ("\r", "\n"):
      dq_open = 0
      sq_open = 0
      pos += 1
      continue
    if (
        ch == "\\"
        and not sq_open
        and pos + 1 < n
        and text[pos + 1] not in ("\r", "\n")
    ):
      pos += 2
      continue
    if ch == '"' and not sq_open:
      dq_open ^= 1
    elif ch == "'" and not dq_open:
      if sq_open:
        sq_open = 0
      elif _is_single_quote_opener(text, pos):
        sq_open = 1
    pos += 1
  cursor[0] = pos
  cursor[1] = dq_open
  cursor[2] = sq_open
  return dq_open, sq_open


def _scan_assign_val_end(
    text: str,
    val_start: int,
    stop_chars: frozenset[str],
    line_cache: list[int] | None = None,
    no_quote_before: dict[str, int] | None = None,
    nul_bounds: tuple[int, ...] = (),
    *,
    stop_at_start_nul: bool = False,
    quote_cursor: list[int] | None = None,
    quote_find_cache: dict[str, tuple[int, int]] | None = None,
) -> int:
  """Scans quoted or unquoted assignment value end monotonically in O(value_len)."""
  n = len(text)
  if val_start >= n:
    return val_start
  if nul_bounds:
    nb_idx = (
        bisect_left(nul_bounds, val_start)
        if stop_at_start_nul
        else bisect_right(nul_bounds, val_start)
    )
    if nb_idx < len(nul_bounds) and nul_bounds[nb_idx] < n:
      n = nul_bounds[nb_idx]
  if val_start >= n:
    return val_start
  first = text[val_start]
  if first in ('"', "'"):
    if line_cache is not None:
      if line_cache[0] <= val_start:
        line_cache[0] = _line_stop(text, val_start + 1)
      line_end = min(line_cache[0], n)
    else:
      line_end = min(_line_stop(text, val_start + 1), n)
    if (
        not nul_bounds
        and no_quote_before is not None
        and val_start + 1 <= no_quote_before.get(first, -1)
        and line_end == no_quote_before[first]
    ):
      q_end = -1
    elif first == '"':
      q_end = _find_unescaped_dq_cached(
          text, val_start + 1, line_end, quote_find_cache
      )
    else:
      q_end = text.find(first, val_start + 1, line_end)
    if q_end == -1:
      if not nul_bounds and no_quote_before is not None:
        no_quote_before[first] = line_end
      dq_open, sq_open = (
          _advance_cli_quote_cursor(text, quote_cursor, val_start)
          if quote_cursor is not None
          else (0, 0)
      )
      if (
          (first == '"' and dq_open) or (first == "'" and sq_open)
      ) and _is_closing_boundary(text, val_start + 1, line_end, first):
        return val_start
      outer_q = (
          "'"
          if (first == '"' and sq_open)
          else ('"' if (first == "'" and dq_open) else "")
      )
      if outer_q:
        outer_end = (
            _find_unescaped_dq_cached(
                text, val_start + 1, line_end, quote_find_cache
            )
            if outer_q == '"'
            else _find_cached(
                text, outer_q, val_start + 1, line_end, quote_find_cache
            )
        )
        if outer_end != -1:
          return outer_end
      if line_end < n and text[line_end] in "\r\n":
        ml_start = line_end + (
            2
            if text[line_end] == "\r"
            and line_end + 1 < n
            and text[line_end + 1] == "\n"
            else 1
        )
        if ml_start < n:
          ml_limit = n
          if outer_q:
            ml_outer = (
                _find_unescaped_dq_cached(
                    text, ml_start, n, quote_find_cache, cache_key='ml_u"'
                )
                if outer_q == '"'
                else _find_cached(
                    text,
                    outer_q,
                    ml_start,
                    n,
                    quote_find_cache,
                    cache_key="ml_'",
                )
            )
            if ml_outer != -1:
              ml_limit = ml_outer
          ml_end = (
              _find_unescaped_dq_cached(
                  text, ml_start, ml_limit, quote_find_cache, cache_key='ml_u"'
              )
              if first == '"'
              else _find_cached(
                  text,
                  first,
                  ml_start,
                  ml_limit,
                  quote_find_cache,
                  cache_key="ml_'",
              )
          )
          if ml_end != -1:
            after_ml = ml_end + 1
            prev_ch = text[ml_end - 1]
            is_opener_prev = prev_ch in (
                "=",
                ":",
                " ",
                "\t",
                "\r",
                "\n",
                "(",
                "[",
                "{",
                ",",
                "+",
                "/",
                "-",
                "'",
                '"',
            )
            ml_is_closer = (
                after_ml >= n
                or text[after_ml].isspace()
                or text[after_ml] in _CLOSER_BOUNDARY_CHARS
                or text[after_ml] in ";|&<>"
                or (bool(outer_q) and text[after_ml] == outer_q)
                or (
                    not is_opener_prev
                    and _GLUED_ASSIGN_START_RE.match(
                        text, after_ml, min(n, after_ml + 68)
                    )
                    is not None
                )
            )
            ml_valid = False
            if ml_is_closer:
              looks_like_line_opener = False
              if prev_ch in ("=", ":", " ", "\t", "\r", "\n", "(", "[", "{", ","):
                ml_line_end = min(_line_stop(text, after_ml), ml_limit)
                same_line_pair = (
                    _find_unescaped_dq_cached(text, after_ml, ml_line_end, None)
                    if first == '"'
                    else text.find(first, after_ml, ml_line_end)
                )
                if same_line_pair != -1:
                  looks_like_line_opener = True
              ml_valid = not looks_like_line_opener
            elif not is_opener_prev:
              ml_line_end = min(_line_stop(text, after_ml), ml_limit)
              same_line_pair = (
                  _find_unescaped_dq_cached(text, after_ml, ml_line_end, None)
                  if first == '"'
                  else text.find(first, after_ml, ml_line_end)
              )
              ml_valid = same_line_pair == -1
            if ml_valid:
              if quote_cursor is not None and ml_end + 1 > quote_cursor[0]:
                quote_cursor[0] = ml_end + 1
                quote_cursor[1] = 1 if outer_q == '"' else 0
                quote_cursor[2] = 1 if outer_q == "'" else 0
              return ml_end + 1
      if val_start + 1 >= line_end:
        return val_start
      return line_end
    return q_end + 1

  i = val_start
  while i < n:
    ch = text[i]
    if ch == "[":
      rm = _REDACTED_VALUE_RE.match(text, i, n)
      if rm is not None:
        if (
            i == val_start
            and rm.end() < n
            and _GLUED_ASSIGN_START_RE.match(
                text, rm.end(), min(n, rm.end() + 68)
            )
            is not None
        ):
          return rm.end()
        i = rm.end()
        continue
    if ch in stop_chars or ch.isspace():
      break
    if ch == "\\":
      j = i + 1
      while j < n and text[j] == "\\":
        j += 1
      bs_cnt = j - i
      if (
          (bs_cnt & 1)
          and j < n
          and text[j] in ("r", "n", "t")
          and _escaped_lead_bs_ok(text, j)
          and _is_escaped_assign_break(text, j + 1, stop_chars)
      ):
        return i
      if (bs_cnt & 1) and j < n and text[j] in ('"', "'") and i > val_start:
        return i
      i = j + (1 if (bs_cnt & 1) and j < n and text[j] not in "\r\n" else 0)
      continue
    if ch == "=" and i > val_start:
      if i + 1 < n and (
          _ENV_BEARER_AT_EQ_RE.match(text, i + 1)
          or _SENSITIVE_HEADER_RE.match(text, i + 1)
      ):
        return i + 1
      if (
          i + 1 < n
          and text[i + 1] in ('"', "'")
          and stop_chars is _CLI_STOP_CHARS
          and text[i - 1] != "="
      ):
        q = text[i + 1]
        if quote_cursor is not None:
          dq_open, sq_open = _advance_cli_quote_cursor(text, quote_cursor, i + 1)
        else:
          dq_open, sq_open = 0, 0
        # Never treat a closing quote of an enclosing JSON string or shell
        # command as opening an embedded quoted assignment value.
        can_open_embedded = (
            (q == '"' and not dq_open)
            or (q == "'" and not sq_open)
        )
        if can_open_embedded:
          if line_cache is not None:
            if line_cache[0] <= i + 1:
              line_cache[0] = _line_stop(text, i + 2)
            q_limit = min(line_cache[0], n)
          else:
            q_limit = min(_line_stop(text, i + 2), n)
          outer_q = "'" if (q == '"' and sq_open) else ('"' if (q == "'" and dq_open) else "")
          if outer_q == '"':
            outer_end = _find_unescaped_dq_cached(
                text, i + 2, q_limit, quote_find_cache
            )
            if outer_end != -1:
              q_limit = outer_end
          elif outer_q:
            outer_end = _find_cached(
                text, outer_q, i + 2, q_limit, quote_find_cache
            )
            if outer_end != -1:
              q_limit = outer_end
          if q == '"':
            q_end = _find_unescaped_dq_cached(
                text, i + 2, q_limit, quote_find_cache
            )
          else:
            q_end = _find_cached(text, q, i + 2, q_limit, quote_find_cache)
          if q_end != -1:
            return q_end + 1
    i += 1
  return i


def _scan_safe_telemetry_val(
    text: str,
    val_start: int,
    safe_floor: int,
    out_bounds: set[int],
) -> int:
  """Records numeric glue end and interior token/header glue anchors in O(1) amortized."""
  n = len(text)
  if val_start >= n or text[val_start] in _ENV_STOP_CHARS or text[val_start].isspace():
    return safe_floor
  if text[val_start].isdigit():
    gpos = val_start
    while gpos < n and text[gpos].isdigit():
      gpos += 1
    if (
        gpos < n
        and text[gpos] not in _ENV_STOP_CHARS
        and not text[gpos].isspace()
        and text[gpos] != "\\"
    ):
      out_bounds.add(gpos)
  scan_limit = val_start
  while (
      scan_limit < n
      and text[scan_limit] not in _ENV_STOP_CHARS
      and not text[scan_limit].isspace()
  ):
    if text[scan_limit] == "=" or text[scan_limit] == "\\":
      break
    scan_limit += 1
  scan_from = max(val_start, safe_floor)
  if scan_limit > scan_from:
    for m in _SAFE_GLUE_ANCHOR_RE.finditer(text, scan_from, scan_limit):
      out_bounds.add(m.start())
    return scan_limit
  return safe_floor


_ESCAPE_SECRET_PREFIXES = (
    "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
    "glpat-", "npm_", "xoxa-", "xoxb-", "xoxp-", "xoxo-", "xoxs-", "xoxr-",
    "rk_live_", "rk_test_", "sk_live_", "sk_test_", "sk-",
    "AIza", "AKIA", "ASIA", "GOCSPX-", "ya29.", "eyJ",
)
_ESCAPE_SECRET_LOWER_PREFIXES = ("bearer", "basic", "temp:", "age-secret-key-1")


def _collect_safe_telemetry_glue_bounds(text: str) -> frozenset[int]:
  """Pre-scans safe-telemetry values and escaped [rnt] token/Bearer prefixes."""
  glue: set[int] = set()
  n = len(text)
  if "\\" in text:
    pos = 0
    while pos < n:
      bs = text.find("\\", pos)
      if bs == -1:
        break
      j = bs + 1
      while j < n and text[j] == "\\":
        j += 1
      if j < n and text[j] in ("r", "n", "t"):
        after = j + 1
        if after < n and (
            text.startswith(_ESCAPE_SECRET_PREFIXES, after)
            or text[after : after + 17].lower().startswith(_ESCAPE_SECRET_LOWER_PREFIXES)
        ):
          glue.add(after)
      pos = j + 1
  if "=" in text:
    pos = 0
    safe_floor = 0
    while pos < n:
      eq = text.find("=", pos)
      if eq == -1:
        break
      key_end = eq
      while key_end > 0 and _is_horiz_ws(text[key_end - 1]):
        key_end -= 1
      key_start = key_end
      min_start = max(0, key_end - 64)
      while key_start > min_start and text[key_start - 1] in _ENV_KEY_CHARS:
        if (
            text[key_start - 1] == "-"
            and key_start >= 2
            and text[key_start - 2] == "-"
        ):
          break
        key_start -= 1
      if (
          key_start >= 1
          and text[key_start - 1] == "\\"
          and key_start < key_end
          and text[key_start] in ("r", "n", "t")
          and _escaped_lead_bs_ok(text, key_start)
          and _is_safe_telemetry_key(text[key_start + 1 : key_end])
      ):
        key_start += 1
      if key_end > key_start and _is_safe_telemetry_key(text[key_start:key_end]):
        val_start = eq + 1
        while val_start < n and _is_horiz_ws(text[val_start]):
          val_start += 1
        safe_floor = _scan_safe_telemetry_val(text, val_start, safe_floor, glue)
      pos = eq + 1
  if "--" in text:
    cli_pos = 0
    cli_safe_floor = 0
    while cli_pos < n:
      fm = _CLI_FLAG_NAME_RE.search(text, cli_pos)
      if fm is None:
        break
      f_start, f_end = fm.start(), fm.end()
      dd = text.find("--", f_start + 2, f_end)
      f_end_eff = dd if dd != -1 else f_end
      if f_end_eff < n and _is_horiz_ws(text[f_end_eff]):
        if _is_safe_telemetry_key(text[f_start + 2 : f_end_eff]):
          val_start = f_end_eff + 1
          while val_start < n and _is_horiz_ws(text[val_start]):
            val_start += 1
          cli_safe_floor = _scan_safe_telemetry_val(
              text, val_start, cli_safe_floor, glue
          )
      cli_pos = dd if dd != -1 else f_end
  return frozenset(glue)


def _match_token_or_jwt_at(
    text: str,
    g: int,
    tok_bounds: frozenset[int],
    spans: list[tuple[int, int, str, int, int]],
    nul_bounds: tuple[int, ...] = (),
) -> int:
  """Matches any token or JWT starting right at glued boundary `g`; returns max end."""
  n = len(text)
  max_end = -1
  for _, pat_no_b, _, repl, needs_end_b in _TOKEN_PATTERN_SPECS:
    km = pat_no_b.match(text, g)
    if km is not None:
      ke = _clamp_token_end_to_nul(text, g, km.end(), repl, nul_bounds)
      if not needs_end_b or _is_word_boundary_end(text, ke, tok_bounds):
        spans.append((g, ke, repl, 1, 0))
        if ke > max_end:
          max_end = ke
  km_sk = _SK_GENERIC_UNBOUNDED_RE.match(text, g)
  if km_sk is not None and any(ch.isdigit() for ch in km_sk.group(0)):
    ke_sk = _clamp_token_end_to_nul(
        text, g, km_sk.end(), "[REDACTED:api-key]", nul_bounds
    )
    spans.append((g, ke_sk, "[REDACTED:api-key]", 1, 0))
    if ke_sk > max_end:
      max_end = ke_sk
  if text.startswith("eyJ", g):
    p = g + 3
    while p < n and text[p] in _B64URL_CHARS:
      p += 1
    if p - g >= 11 and text.startswith(".eyJ", p):
      pe = p + 4
      while pe < n and text[pe] in _B64URL_CHARS:
        pe += 1
      if pe - (p + 1) >= 11 and pe < n and text[pe] == ".":
        se = pe + 1
        while se < n and text[se] in _B64URL_CHARS:
          se += 1
        if se - (pe + 1) >= 8:
          se = _clamp_token_end_to_nul(text, g, se, "[REDACTED:jwt]", nul_bounds)
          spans.append((g, se, "[REDACTED:jwt]", 1, 0))
          if se > max_end:
            max_end = se
  return max_end


def _trim_temp_escaped_quote(text: str, start: int, end: int) -> int:
  """Stops a `temp:` tail before an odd backslash-escaped quote (e.g. `\\\"`)."""
  if end < len(text) and text[end] in ('"', "'"):
    bs_start = end
    while bs_start > start + 5 and text[bs_start - 1] == "\\":
      bs_start -= 1
    if ((end - bs_start) & 1) == 1:
      return bs_start
  return end


def _clamp_token_end_to_nul(
    text: str,
    start: int,
    end: int,
    replacement: str,
    nul_bounds: tuple[int, ...],
    *,
    first_digit: int = -1,
) -> int:
  """Clamps a greedy token span to the earliest NUL record boundary once valid."""
  if not nul_bounds:
    return end
  min_end = -1
  if replacement == "[REDACTED:google-oauth-token]":
    min_end = start + 25
  elif replacement == "[REDACTED:google-client-secret]":
    min_end = start + 27
  elif replacement == "[REDACTED:github-token]":
    min_end = start + (33 if text.startswith("github_pat_", start) else 40)
  elif replacement == "[REDACTED:gitlab-token]":
    min_end = start + 26
  elif replacement == "[REDACTED:npm-token]":
    min_end = start + 40
  elif replacement == "[REDACTED:slack-token]":
    min_end = start + 15
  elif replacement == "[REDACTED:stripe-key]":
    min_end = start + 24
  elif replacement == "[REDACTED:private-key]":
    if text[start : start + 16].lower() == "age-secret-key-1":
      min_end = start + 74
  elif replacement == "[REDACTED:api-key]":
    if text.startswith("sk-ant-", start):
      min_end = start + 23
    else:
      plen = (
          11
          if text.startswith("sk-svcacct-", start)
          else (8 if text.startswith("sk-proj-", start) else 3)
      )
      digit_pos = first_digit
      if digit_pos < start + plen:
        digit_pos = -1
        for k in range(start + plen, end):
          if text[k].isdigit():
            digit_pos = k
            break
      if digit_pos != -1:
        min_end = max(start + plen + 20, digit_pos + 1)
  elif replacement == "[REDACTED:jwt]":
    dot1 = text.find(".", start + 3, end)
    if dot1 != -1:
      dot2 = text.find(".", dot1 + 1, end)
      if dot2 != -1:
        min_end = dot2 + 9
  if min_end == -1 or min_end >= end:
    return end
  idx = bisect_left(nul_bounds, min_end)
  if idx < len(nul_bounds) and nul_bounds[idx] < end:
    return nul_bounds[idx]
  return end


# Parts of a diagnostic line that do not repeat a value: a status code and the
# names of keys.
_SAFE_CODE_FIELD_RE = re.compile(
    r"(?i)\b(?:(?:status|status_code|code)=[0-9]{1,3}(?![0-9A-Za-z])|(?:"
    + "|".join(sorted(_DIAG_STOP_KEYS | _JOINED_DIAG_TAIL_KEYS))
    + r")=)"
)
_ECHO_WORD_RE = re.compile(r"[^\W_]{4,}")


def _tails_with_masked_text(
    text: str,
    tails: Sequence[tuple[int, int]],
    spans: Sequence[tuple[int, int, str, int, int]],
) -> list[tuple[int, int]]:
  """Returns the parts of `tails` (start and end of diagnostic text in `text`)
  that may repeat a value that one of `spans` masks anywhere in `text`, such
  as the cookie value above an indented `status=403; error="denied abc123"`.
  Text of a tail that a span masks does not count. Values are read
  and compared as those of one header are (see
  `_extract_header_secret_tokens_into` and `_text_echoes_secret_tokens`): one
  of four or more characters counts anywhere, a shorter one only on its own
  and not as a status code. A value that is too long, or has too many parts,
  to read that way counts when it holds a word of four or more characters of
  a tail. Status codes and the names of diagnostic keys do not count.
  Returns all of the tails when there is more to compare than a bound that
  grows with the length of `text`, so this takes O(len(text)) time."""
  starts: list[int] = []
  ends: list[int] = []
  for s, e, *_ in sorted(spans):
    if ends and s <= ends[-1]:
      ends[-1] = max(ends[-1], e)
    else:
      starts.append(s)
      ends.append(e)
  shown: dict[str, list[tuple[int, int]]] = {}
  for s, e in tails:
    parts = []
    at = s
    i = bisect_right(ends, s)
    while i < len(starts) and starts[i] < e:
      parts.append(text[at : max(at, starts[i])])
      at = max(at, ends[i])
      i += 1
    parts.append(text[at : max(at, e)])
    body = _SAFE_CODE_FIELD_RE.sub("", " ".join(parts))
    if body.strip():
      shown.setdefault(body, []).append((s, e))
  if not shown:
    return []
  tokens: dict[str, None] = {}
  long_values: list[str] = []
  for value in {text[s:e] for s, e, *_ in spans}:
    found, truncated = _extract_header_secret_tokens(
        value, 0, len(value), header=""
    )
    tokens.update(dict.fromkeys(found))
    if truncated:
      long_values.append(value.casefold())
  # Look in all of the tails at once first: most often none of them has any.
  joined = "\n".join(shown)
  size = len(joined)
  cost = size * (len(tokens) + sum(map(len, long_values)) // 4)
  if cost > 1024 * len(text) + 65536:
    return [place for places in shown.values() for place in places]
  repeated = [
      tok
      for tok in tokens
      if _text_echoes_secret_tokens(joined, 0, size, (tok,), False)
  ]
  if long_values:
    words = {w.group().casefold() for w in _ECHO_WORD_RE.finditer(joined)}
    repeated.extend(
        w for w in words if any(w in value for value in long_values)
    )
  if len(repeated) * len(shown) > 16 * len(text) + 4096:
    return [place for places in shown.values() for place in places]
  return [
      place
      for body, places in shown.items()
      if _text_echoes_secret_tokens(body, 0, len(body), repeated, False)
      for place in places
  ]


# A cookie flag, or a mask of an earlier pass, at the end of a line (`; Secure`,
# `HttpOnly;`) with a line or paragraph separator (U+2028, U+2029) in the
# whitespace before its line break, when the next line goes on with a cookie
# list (`; session=...`) or starts with a mask.
_FLAG_SEPS_THEN_LIST_LINE_RE = re.compile(
    r"(?i)(?:(?<![^\s;,])(?:secure|httponly|partitioned)|\[REDACTED\])"
    rf"(?:[;,]|{_HORIZ_WS_RE_CLASS})*[\u2028\u2029][^\S\r\n]*"
    rf"(?=(?:\r\n|\r|\n){_HORIZ_WS_RE_CLASS}*"
    rf"(?:[;,]{_HORIZ_WS_RE_CLASS}*[^\s;,]|\[REDACTED\]))"
)


def _flag_line_seps_as_spaces(text: str) -> str:
  """Returns `text` with a space for each line or paragraph separator (U+2028,
  U+2029) between a cookie flag, or a mask, and a line break that a line of a
  cookie list comes after (`; Secure`, a separator, then `; session=...` on the
  next line). It parts nothing there, so the lines read as those without it.
  The result has the length of `text`, so the positions in it are those in
  `text`. Runs in O(len(text)) time."""
  if "\u2028" not in text and "\u2029" not in text:
    return text
  return _FLAG_SEPS_THEN_LIST_LINE_RE.sub(
      lambda m: m.group().replace("\u2028", " ").replace("\u2029", " "), text
  )


def _absorbed_tail_spans(
    text: str,
    tails: Sequence[tuple[int, int]],
    spans: Sequence[tuple[int, int, str, int, int]],
) -> list[tuple[int, int, str, int, int]]:
  """Returns a span per tail of `tails` that masks it as a part of the value
  before it: the masked value that ends right before the tail, with only
  whitespace, `;` and `,` between, or the redaction marker of an earlier pass
  there. A tail after neither (the value of an empty header) is masked on its
  own. Runs in O(len(text) + k log k) time for k spans and tails."""
  starts: list[int] = []
  ends: list[int] = []
  out: list[tuple[int, int, str, int, int]] = []
  for s, e, *_ in sorted(spans):
    if s >= e:
      continue
    if ends and s < ends[-1]:
      ends[-1] = max(ends[-1], e)
    else:
      starts.append(s)
      ends.append(e)
  floor = 0
  for tail_start, tail_end in sorted(tails):
    at = tail_start
    while at > floor and (text[at - 1].isspace() or text[at - 1] in ";,"):
      at -= 1
    i = bisect_right(ends, tail_start) - 1
    value_start = tail_start
    if i >= 0 and ends[i] >= at:
      value_start = starts[i]
    elif at > floor and text[at - 1] == "]":
      marker = text.rfind("[REDACTED", max(floor, at - 64), at)
      if marker != -1 and _is_already_redacted_val(text[marker:at]):
        value_start = marker
    out.append((value_start, tail_end, REDACTED, 1, 2))
    floor = max(floor, tail_end)
  return out


def _collect_redaction_spans(
    text: str,
    *,
    priority_offset: int = 0,
    boundaries: frozenset[int] = frozenset(),
    nul_bounds: tuple[int, ...] = (),
    include_headers: bool = True,
    allow_wrapped_header_value: bool = False,
    strict_row_wrap: bool = False,
    allow_safe_kv_clamp: bool = True,
    rescan: list[tuple[int, int]] | None = None,
    one_view: bool = False,
) -> tuple[list[tuple[int, int, str, int, int]], bool, int]:
  """Collects all O(n) redaction spans on ``text`` for single-pass splicing.

  Some diagnostic text that a header's value could take in stays readable
  (see `kept_tails` in `_collect_sensitive_header_spans`), except where it
  repeats a value that any of the spans masks: the header's value takes in
  that text then, and only that (see `_absorbed_tail_spans`). Lines of
  `line_tails` there that repeat such a value are masked as well.

  On the row path, text with a line or paragraph separator after a cookie flag
  is read with and without it (see `_flag_line_seps_as_spaces`), unless
  `one_view` is set. In both cases `rescan` gets the start and end of that
  text, as a second pass over the masked text may mask more of it.
  """
  if strict_row_wrap and not one_view:
    view = _flag_line_seps_as_spaces(text)
    if view != text:
      # The spans of both readings, so that no value shows that either masks.
      if rescan is not None:
        rescan.append((0, len(text)))
      found, truncs, drops = zip(*(
          _collect_redaction_spans(
              t,
              priority_offset=priority_offset,
              boundaries=boundaries,
              nul_bounds=nul_bounds,
              include_headers=include_headers,
              allow_wrapped_header_value=allow_wrapped_header_value,
              strict_row_wrap=True,
              allow_safe_kv_clamp=allow_safe_kv_clamp,
              rescan=rescan,
              one_view=True,
          )
          for t in (text, view)
      ))
      return found[0] + found[1], any(truncs), max(drops)
  kept_tails: list[tuple[int, int]] = []
  line_tails: list[tuple[int, int]] = []
  nul_bounds_set = frozenset(nul_bounds) if nul_bounds else frozenset()
  glue_bounds = _collect_safe_telemetry_glue_bounds(text)
  tok_bounds = boundaries | glue_bounds if glue_bounds else boundaries
  spans, truncated, dropped = _collect_private_key_spans(text)

  if tok_bounds:
    for _, pat_no_b, prefix_re, replacement, needs_end_b in _TOKEN_PATTERN_SPECS:
      _collect_boundary_token_spans(
          text,
          pat_no_b,
          prefix_re,
          replacement,
          needs_end_b,
          tok_bounds,
          spans,
          nul_bounds=nul_bounds,
      )
    _collect_boundary_token_spans(
        text,
        _SK_GENERIC_UNBOUNDED_RE,
        _SK_GENERIC_PREFIX_RE,
        "[REDACTED:api-key]",
        False,
        tok_bounds,
        spans,
        require_digit=True,
        nul_bounds=nul_bounds,
    )
  else:
    for pat_b, pat_no_b, _, replacement, _ in _TOKEN_PATTERN_SPECS:
      for m in pat_b.finditer(text):
        spans.append((m.start(), m.end(), replacement, 1, 0))
        if replacement == "[REDACTED:google-api-key]":
          cur_end = m.end()
          while True:
            km = pat_no_b.match(text, cur_end)
            if km is None:
              break
            spans.append((cur_end, km.end(), replacement, 1, 0))
            cur_end = km.end()
    for m in _SK_GENERIC_RE.finditer(text):
      if any(ch.isdigit() for ch in m.group(0)):
        spans.append((m.start(), m.end(), "[REDACTED:api-key]", 1, 0))

  spans.extend(_collect_jwt_spans(text, tok_bounds, nul_bounds))

  n = len(text)
  if spans:
    has_eq_or_dash = "=" in text or "--" in text
    frontier = sorted({e for _, e, _, _, _ in spans if 0 < e < n})
    seen_frontier: set[int] = set(frontier)
    post_floor = 0
    while frontier:
      next_frontier: list[int] = []
      extra_glue: set[int] = set()
      for p_e in frontier:
        if p_e >= n:
          continue
        end_at = _match_token_or_jwt_at(
            text, p_e, tok_bounds, spans, nul_bounds
        )
        if end_at > p_e and end_at not in seen_frontier:
          seen_frontier.add(end_at)
          next_frontier.append(end_at)
        if has_eq_or_dash:
          k_start = p_e + 2 if text.startswith("--", p_e) else p_e
          if text[k_start : k_start + 1] in _ENV_KEY_START_CHARS:
            k_end = k_start
            k_limit = min(n, k_start + 64)
            while k_end < k_limit and text[k_end] in _ENV_KEY_CHARS:
              k_end += 1
            val_start = k_end
            while val_start < n and _is_horiz_ws(text[val_start]):
              val_start += 1
            is_assign = val_start < n and text[val_start] == "="
            is_cli_sp = k_start != p_e and val_start > k_end
            if (is_assign or is_cli_sp) and _is_safe_telemetry_key(
                text[k_start:k_end]
            ):
              rhs = val_start + 1 if is_assign else val_start
              while rhs < n and _is_horiz_ws(text[rhs]):
                rhs += 1
              post_floor = _scan_safe_telemetry_val(
                  text, rhs, post_floor, extra_glue
              )
      extra_new = extra_glue - tok_bounds
      if extra_new:
        tok_bounds = tok_bounds | extra_new
        for g in sorted(extra_new):
          end_at = _match_token_or_jwt_at(
              text, g, tok_bounds, spans, nul_bounds
          )
          if end_at > g and end_at not in seen_frontier:
            seen_frontier.add(end_at)
            next_frontier.append(end_at)
      frontier = next_frontier
  pre_intervals = _merge_intervals(spans)

  pre_starts = [s for s, _ in pre_intervals]
  pre_ends = [e for _, e in pre_intervals]
  all_bounds = tok_bounds | frozenset(pre_ends) if pre_ends else tok_bounds
  bearer_scheme_starts: set[int] = set()

  if all_bounds or nul_bounds:
    pos = 0
    while pos < n:
      sm = _BEARER_BASIC_SCHEME_RE.search(text, pos)
      if sm is None:
        break
      if _overlaps_any(pre_starts, pre_ends, sm.start(), sm.end()):
        pos = sm.end()
        continue
      if not _is_word_boundary_start(text, sm.start(), all_bounds):
        pos = sm.end()
        continue
      cur = sm.end()
      has_sep = cur in boundaries
      hit_empty_nul = False
      while cur < n and _is_horiz_ws(text[cur]):
        if cur in nul_bounds_set:
          if cur > sm.end():
            hit_empty_nul = True
            break
          # A NUL directly after Bearer/Basic (e.g. "Bearer\x00secret") acts as
          # separator on `spaced` without crossing any subsequent NUL.
          has_sep = True
          cur += 1
          break
        has_sep = True
        cur += 1
      if hit_empty_nul or (cur > sm.end() and cur in nul_bounds_set):
        pos = cur
        continue
      if not has_sep:
        pos = sm.end()
        continue
      val_end_limit = n
      is_quoted_val = cur < n and text[cur] in ('"', "'")
      min_payload_end = cur + (7 if is_quoted_val else 6)
      if nul_bounds:
        nb_idx = bisect_left(nul_bounds, min_payload_end)
        if boundaries:
          # In the collapsed view, continue across interior NUL splits inside
          # a Bearer/Basic token (e.g. `Bearer aaaaaa\x00SECRET_TAIL_999` or
          # `Bearer "abcdef\x00ghijkl99"`) while stopping at NUL boundaries
          # that start a new CLI flag, scheme, key=val assignment, sensitive
          # header, closing quote directly after NUL, or non-token delimiter.
          quote_ch = text[cur] if is_quoted_val else ""
          seg_p = cur + 1 if is_quoted_val else cur
          while nb_idx < len(nul_bounds):
            nb = nul_bounds[nb_idx]
            if nb >= val_end_limit:
              break
            # Verify the token remained contiguous up to `nb` (no whitespace,
            # closing quote, or non-token char before `nb`) in O(n) total.
            broke_before_nb = False
            while seg_p < nb:
              if text[seg_p] == "[":
                rm_seg = _REDACTED_VALUE_RE.match(text, seg_p, nb)
                if rm_seg is not None:
                  seg_p = rm_seg.end()
                  continue
              if text[seg_p] not in _BEARER_VAL_CHARS:
                broke_before_nb = True
                break
              seg_p += 1
            if broke_before_nb:
              val_end_limit = nb
              break
            next_nb = (
                nul_bounds[nb_idx + 1] if nb_idx + 1 < len(nul_bounds) else n
            )
            if (
                nb >= n
                or (is_quoted_val and text[nb] == quote_ch)
                or text[nb] not in _BEARER_VAL_CHARS
                or text.startswith("--", nb)
                or _match_diag_kv_prefix(text, nb, next_nb) is not None
                or _SENSITIVE_HEADER_RE.match(text, nb, next_nb) is not None
            ):
              val_end_limit = nb
              break
            sm_next = _BEARER_BASIC_SCHEME_RE.match(text, nb)
            if sm_next is not None and (
                sm_next.end() >= n
                or _is_horiz_ws(text[sm_next.end()])
                or sm_next.end() in nul_bounds_set
                or sm_next.end() in boundaries
            ):
              val_end_limit = nb
              break
            nb_idx += 1
        elif nb_idx < len(nul_bounds) and nul_bounds[nb_idx] < val_end_limit:
          val_end_limit = nul_bounds[nb_idx]
      vm = _BEARER_BASIC_VAL_RE.match(text, cur, val_end_limit)
      if (
          vm is None
          and nul_bounds
          and val_end_limit < n
          and is_quoted_val
      ):
        # Only when a NUL boundary clipped inside a quoted Bearer/Basic token
        # (e.g. 'Bearer "abcdef\x00"') match the unquoted token body up to that
        # NUL boundary, never partial words inside ordinary multi-word prose.
        inner_vm = _BEARER_BASIC_VAL_RE.match(text, cur + 1, val_end_limit)
        if inner_vm is not None and inner_vm.end() == val_end_limit:
          vm = inner_vm
      if vm is None:
        pos = cur
        continue
      v_start, v_end = vm.start(), vm.end()
      c_s, c_e = _covering_interval(pre_starts, pre_ends, v_start)
      if c_e != -1 and c_e < v_end and _BEARER_BASIC_SCHEME_RE.match(text, c_e):
        pos = c_e
        continue
      idx = bisect_right(pre_starts, v_start)
      if (
          idx < len(pre_starts)
          and pre_starts[idx] < v_end
          and pre_ends[idx] < v_end
          and _BEARER_BASIC_SCHEME_RE.match(text, pre_ends[idx])
      ):
        if v_start < pre_starts[idx]:
          spans.append((v_start, pre_starts[idx], REDACTED, 1, 1))
          bearer_scheme_starts.add(sm.start())
        pos = pre_ends[idx]
        continue
      spans.append((v_start, v_end, REDACTED, 1, 1))
      bearer_scheme_starts.add(sm.start())
      pos = v_end
  else:
    for m in _BEARER_BASIC_RE.finditer(text):
      val_start = m.start() + len(m.group(1)) + len(m.group(2))
      spans.append((val_start, m.end(), REDACTED, 1, 1))
      bearer_scheme_starts.add(m.start())

  if "://" in text and "@" in text:
    if all_bounds:
      for m in _URL_USERINFO_UNBOUNDED_RE.finditer(text):
        scheme_end = m.start() + len(m.group(1)) - 3
        val_start = m.start() + len(m.group(1))
        if nul_bounds:
          nb_idx = bisect_left(nul_bounds, val_start)
          if nb_idx < len(nul_bounds) and nul_bounds[nb_idx] <= m.end() - 1:
            continue
        if any(
            text[k].isalpha()
            and _is_word_boundary_start(text, k, all_bounds)
            and not _overlaps_any(pre_starts, pre_ends, k, scheme_end)
            for k in range(m.start(), scheme_end)
        ):
          spans.append((val_start, m.end() - 1, REDACTED, 1, 1))
    else:
      for m in _URL_USERINFO_RE.finditer(text):
        val_start = m.start() + len(m.group(1))
        spans.append((val_start, m.end() - 1, REDACTED, 1, 1))

  if ":" in text:
    if all_bounds:
      emitted_end = 0
      for m in _TEMP_TAIL_UNBOUNDED_RE.finditer(text):
        s, e = m.start(), m.end()
        if e <= emitted_end:
          continue
        cur = max(s, emitted_end)
        while cur < e:
          ks_match = -1
          if (
              cur == s
              and _is_word_boundary_start(text, s, all_bounds)
              and not _overlaps_any(pre_starts, pre_ends, s, min(e, s + 5))
          ):
            ks_match = s
          else:
            for pm in _TEMP_PREFIX_RE.finditer(text, cur, e):
              ks = pm.start()
              if (
                  _is_word_boundary_start(text, ks, all_bounds)
                  and not _overlaps_any(pre_starts, pre_ends, ks, min(e, ks + 5))
                  and not text.startswith("[REDACTED]", ks + 5)
              ):
                ks_match = ks
                break
          if ks_match == -1:
            break
          end = e
          if nul_bounds:
            nb_idx = bisect_left(nul_bounds, ks_match + 5)
            if nb_idx < len(nul_bounds) and nul_bounds[nb_idx] < end:
              end = nul_bounds[nb_idx]
          idx = bisect_right(pre_starts, ks_match)
          while idx < len(pre_starts) and pre_starts[idx] < end:
            p_e = pre_ends[idx]
            if p_e < end and (
                p_e in bearer_scheme_starts or _SENSITIVE_HEADER_RE.match(text, p_e)
            ):
              end = p_e
              break
            idx += 1
          end = _trim_temp_escaped_quote(text, ks_match, end)
          if end > ks_match + 5:
            spans.append((ks_match, end, REDACTED, 1, 1))
            emitted_end = end
          next_cur = max(end, ks_match + 5)
          if next_cur <= cur:
            break
          cur = next_cur
    else:
      for m in _TEMP_TAIL_RE.finditer(text):
        end = _trim_temp_escaped_quote(text, m.start(), m.end())
        spans.append((m.start(), end, REDACTED, 1, 1))

  cli_line_cache = [-1]
  cli_no_quote: dict[str, int] = {}
  cli_quote_cursor = [0, 0, 0]
  cli_quote_find_cache: dict[str, tuple[int, int]] = {}
  if "--" in text:
    cli_pos = 0
    while cli_pos < n:
      fm = _CLI_FLAG_NAME_RE.search(text, cli_pos)
      if fm is None:
        break
      f_start, f_end = fm.start(), fm.end()
      dd = text.find("--", f_start + 2, f_end)
      f_end_eff = dd if dd != -1 else f_end
      if f_start > 0 and text[f_start - 1] == "-":
        cli_pos = dd if dd != -1 else f_end
        continue
      handled_boundary = False
      if boundaries:
        full_eq_sensitive = (
            f_end_eff < n
            and text[f_end_eff] == "="
            and f_end_eff + 1 < n
            and f_end_eff + 1 not in nul_bounds_set
            and text[f_end_eff + 1] != "="
            and not text[f_end_eff + 1].isspace()
            and is_sensitive_key(text[f_start + 2 : f_end_eff])
            and all(
                text[ib] == "-"
                for ib in range(f_start + 4, f_end_eff)
                if ib in boundaries
            )
        )
        for b in range(f_start + 4, f_end_eff + 1):
          if b not in boundaries:
            continue
          if b == f_end_eff and b < n and (text[b] == "=" or _is_horiz_ws(text[b])):
            continue
          if full_eq_sensitive and b < f_end_eff:
            continue
          if text.startswith("--", b):
            cli_pos = b
            handled_boundary = True
            break
          if not is_sensitive_key(text[f_start + 2 : b]):
            continue
          val_end = _scan_assign_val_end(
              text,
              b,
              _CLI_STOP_CHARS,
              cli_line_cache,
              cli_no_quote,
              nul_bounds,
              quote_cursor=cli_quote_cursor,
              quote_find_cache=cli_quote_find_cache,
          )
          if val_end <= b:
            continue
          val = text[b:val_end]
          if (
              _is_already_redacted_val(val)
              or val in ('""', "''")
              or val.startswith("--")
              or (val == "-" and val_end < f_end_eff)
          ):
            continue
          spans.append((b, val_end, REDACTED, 1, 1))
          cli_pos = max(f_end_eff, val_end)
          handled_boundary = True
          break
      if handled_boundary:
        continue
      if f_end_eff < n and (text[f_end_eff] == "=" or _is_horiz_ws(text[f_end_eff])):
        sep = text[f_end_eff]
        val_start = f_end_eff + 1
        while (
            val_start < n
            and _is_horiz_ws(text[val_start])
            and val_start not in nul_bounds_set
        ):
          val_start += 1
        flag_name = text[f_start + 2 : f_end_eff]
        if not is_sensitive_key(flag_name):
          cli_pos = dd if dd != -1 else val_start
          continue
        if (sep != "=" or val_start > f_end_eff + 1) and text.startswith(
            "--", val_start
        ):
          cli_pos = val_start
          continue
        val_end = _scan_assign_val_end(
            text,
            val_start,
            _CLI_STOP_CHARS,
            cli_line_cache,
            cli_no_quote,
            nul_bounds,
            stop_at_start_nul=True,
            quote_cursor=cli_quote_cursor,
            quote_find_cache=cli_quote_find_cache,
        )
        if val_end <= val_start:
          cli_pos = dd if dd != -1 else val_start
          continue
        val = text[val_start:val_end]
        followed_by_eq = (
            sep != "="
            and f_end_eff in nul_bounds_set
            and val.startswith("-")
            and val_end in nul_bounds_set
            and val_end + 1 < n
            and text[val_end + 1] == "="
            and val_end + 2 < n
            and val_end + 2 not in nul_bounds_set
            and text[val_end + 2] not in ("=", " ", "\t", "\r", "\n")
            and not text.startswith("--", val_end + 2)
            and is_sensitive_key(flag_name + val)
        )
        if (
            _is_already_redacted_val(val)
            or val in ('""', "''")
            or (sep != "=" and val == "=")
            or followed_by_eq
        ):
          cli_pos = val_end
          continue
        spans.append((val_start, val_end, REDACTED, 1, 1))
        cli_pos = val_end
      else:
        cli_pos = dd if dd != -1 else f_end

  if include_headers:
    earlier_intervals = _merge_intervals(spans)
    spans.extend(
        _collect_sensitive_header_spans(
            text,
            earlier_intervals,
            all_bounds,
            nul_bounds,
            allow_wrapped_value=allow_wrapped_header_value,
            strict_row_wrap=strict_row_wrap,
            allow_safe_kv_clamp=allow_safe_kv_clamp,
            kept_tails=kept_tails,
            line_tails=line_tails,
        )
    )
    spans.extend(
        _collect_mapping_header_spans(
            text,
            earlier_intervals,
            nul_bounds,
            all_bounds,
            allow_wrapped_colon=allow_wrapped_header_value,
        )
    )

  if "=" in text:
    prior_intervals = _merge_intervals(spans)
    prior_starts = [s for s, _ in prior_intervals]
    prior_ends = [e for _, e in prior_intervals]
    n_prior = len(prior_starts)
    p_idx = 0
    prev_env_end = 0
    env_line_cache = [-1]
    env_no_quote: dict[str, int] = {}
    env_quote_cursor = [0, 0, 0]
    env_quote_find_cache: dict[str, tuple[int, int]] = {}
    pos = 0
    while pos < n:
      eq = text.find("=", pos)
      if eq == -1:
        break
      while p_idx < n_prior and prior_ends[p_idx] <= eq:
        p_idx += 1
      if p_idx < n_prior and prior_starts[p_idx] <= eq:
        pos = eq + 1
        continue
      key_end = eq
      while key_end > 0 and _is_horiz_ws(text[key_end - 1]):
        key_end -= 1
      key_start = key_end
      min_start = max(0, key_end - 64)
      while key_start > min_start and text[key_start - 1] in _ENV_KEY_CHARS:
        if (
            text[key_start - 1] == "-"
            and key_start >= 2
            and text[key_start - 2] == "-"
        ):
          break
        key_start -= 1
      # Clamp past any preceding already-redacted span (e.g. ghp_...token=sec
      # or a prior ENV secret value adjacent across a NUL record boundary).
      if p_idx > 0 and prior_ends[p_idx - 1] > key_start and prior_ends[p_idx - 1] <= key_end:
        key_start = max(key_start, prior_ends[p_idx - 1])
      if prev_env_end > key_start and prev_env_end <= key_end:
        key_start = prev_env_end
      if key_end - key_start < 2:
        pos = eq + 1
        continue
      # Skip or advance past valid escaped breaks (\r, \n, \t) at key start.
      if (
          key_start >= 1
          and text[key_start - 1] == "\\"
          and text[key_start] in ("r", "n", "t")
          and _escaped_lead_bs_ok(text, key_start)
      ):
        orig_key = text[key_start:key_end]
        stripped_key = text[key_start + 1 : key_end]
        if _is_safe_telemetry_key(stripped_key):
          pos = eq + 1
          continue
        if not is_sensitive_key(orig_key) and is_sensitive_key(stripped_key):
          key_start += 1
          if key_end - key_start < 2:
            pos = eq + 1
            continue
      if _is_safe_telemetry_key(text[key_start:key_end]):
        pos = eq + 1
        continue
      matched_key = False
      for k in range(key_start, key_end - 1):
        if text[k] not in _ENV_KEY_START_CHARS:
          continue
        if (
            k == key_start
            or text[k - 1] not in _HEADER_PRE_CHARS
            or k in all_bounds
            or text[k - 1].isdigit()
            or (text[k].isupper() and text[k - 1].islower())
        ):
          cand = text[k:key_end]
          if k > key_start and (text[k - 1].isdigit() or text[k - 1] not in _HEADER_PRE_CHARS) and _is_safe_telemetry_key(cand):
            matched_key = False
            break
          if is_sensitive_key(cand):
            matched_key = True
            break
      if not matched_key:
        pos = eq + 1
        continue
      val_start = eq + 1
      while (
          val_start < n
          and _is_horiz_ws(text[val_start])
          and val_start not in nul_bounds_set
      ):
        val_start += 1
      if (
          key_start >= 2
          and text[key_start - 2 : key_start] == "--"
          and val_start > eq + 1
          and text.startswith("--", val_start)
      ):
        pos = val_start
        continue
      val_end = _scan_assign_val_end(
          text,
          val_start,
          _ENV_STOP_CHARS,
          env_line_cache,
          env_no_quote,
          nul_bounds,
          stop_at_start_nul=True,
          quote_cursor=env_quote_cursor,
          quote_find_cache=env_quote_find_cache,
      )
      if val_end <= val_start:
        pos = eq + 1
        continue
      val = text[val_start:val_end]
      if val in ('""', "''") or _is_already_redacted_val(val):
        pos = val_end
        continue
      if p_idx < n_prior and prior_starts[p_idx] <= val_start and prior_ends[p_idx] >= val_end:
        pos = val_end
        continue
      spans.append((val_start, val_end, REDACTED, 1, 1))
      prev_env_end = val_end
      pos = val_end

  if kept_tails:
    repeating = _tails_with_masked_text(text, kept_tails, spans)
    if repeating:
      spans.extend(_absorbed_tail_spans(text, repeating, spans))
      if rescan is not None:
        rescan.extend(repeating)
  if line_tails:
    spans.extend(
        (s, e, "", 1, 2)
        for s, e in _tails_with_masked_text(text, line_tails, spans)
    )
  if priority_offset:
    spans = [
        (s, e, r, c, p + priority_offset) for s, e, r, c, p in spans
    ]
  return spans, truncated, dropped


def _redact_text_core(
    text: str,
    st: SanitizeStats,
    *,
    include_headers: bool = True,
    allow_wrapped_header_value: bool = False,
    strict_row_wrap: bool = False,
    rescan: list[tuple[int, int]] | None = None,
) -> str:
  """Single-pass linear-time redaction on text free of ANSI/inline controls."""
  spans, trunc, dropped = _collect_redaction_spans(
      text,
      include_headers=include_headers,
      allow_wrapped_header_value=allow_wrapped_header_value,
      strict_row_wrap=strict_row_wrap,
      rescan=rescan,
  )
  return _apply_merged_spans(text, spans, st, trunc, dropped)


def _collect_dual_view_spans(
    text: str,
    st: SanitizeStats,
    *,
    include_headers: bool = True,
    allow_wrapped_header_value: bool = False,
    strict_row_wrap: bool = False,
    rescan: list[tuple[int, int]] | None = None,
) -> list[tuple[int, int, str, int, int]]:
  """Collects redaction spans across collapsed/spaced views in original coordinates."""
  if "\x1b" not in text and _INLINE_CONTROL_CHARS_RE.search(text) is None:
    spans, trunc, dropped = _collect_redaction_spans(
        text,
        include_headers=include_headers,
        allow_wrapped_header_value=allow_wrapped_header_value,
        strict_row_wrap=strict_row_wrap,
        rescan=rescan,
    )
    if trunc:
      st.truncated = True
      st.dropped_chars += dropped
    return spans

  collapsed, spaced, c2o, s2c, boundaries = _build_views(text)
  c_nul_bounds, s_nul_bounds = (
      _extract_nul_bounds(text) if "\x00" in text else ((), ())
  )
  c_spans, c_trunc, c_drop = _collect_redaction_spans(
      collapsed,
      priority_offset=0,
      boundaries=boundaries,
      nul_bounds=c_nul_bounds,
      include_headers=include_headers,
      allow_wrapped_header_value=allow_wrapped_header_value,
      strict_row_wrap=strict_row_wrap,
      rescan=rescan,
  )
  s_spans, s_trunc, s_drop = _collect_redaction_spans(
      spaced,
      priority_offset=10,
      nul_bounds=s_nul_bounds,
      include_headers=include_headers,
      allow_wrapped_header_value=allow_wrapped_header_value,
      strict_row_wrap=strict_row_wrap,
      rescan=rescan,
  )
  if c_trunc or s_trunc:
    st.truncated = True
    st.dropped_chars += max(c_drop, s_drop)

  all_spans: list[tuple[int, int, str, int, int]] = []
  c_len = len(collapsed)
  for c_start, c_end, repl, red_count, prio in c_spans:
    if c_start < c_end:
      o_start = c2o[c_start]
      o_end = (
          len(text)
          if (c_trunc and repl == "[REDACTED:private-key]" and c_end == c_len)
          else c2o[c_end - 1] + 1
      )
      all_spans.append((o_start, o_end, repl, red_count, prio))
  for s_start, s_end, repl, red_count, prio in s_spans:
    p_start = s2c[s_start]
    p_end = s2c[s_end]
    if p_start < p_end:
      o_start = c2o[p_start]
      o_end = (
          len(text)
          if (s_trunc and repl == "[REDACTED:private-key]" and p_end == c_len)
          else c2o[p_end - 1] + 1
      )
      all_spans.append((o_start, o_end, repl, red_count, prio))

  if "\x1b]" in text:
    for om in _OSC_ESCAPE_RE.finditer(text):
      all_spans.append((om.start(), om.end(), "", 0, 20))
  return all_spans


def _preceding_token_is_argv_boundary(text: str, nul_pos: int) -> bool:
  """True when the token before ``nul_pos`` is a completed flag/assignment/path/token."""
  prev_end = nul_pos
  while prev_end > 0 and text[prev_end - 1] == "\x00":
    prev_end -= 1
  if prev_end == 0:
    return False
  prev_ch = text[prev_end - 1]
  if prev_ch not in _ENV_KEY_CHARS:
    return True
  arg_start = prev_end
  arg_floor = max(0, prev_end - 128)
  has_eq_or_sep = False
  while arg_start > arg_floor:
    ch = text[arg_start - 1]
    if ch == "\x00" or ch.isspace():
      break
    if ch in ("=", "/", "\\"):
      has_eq_or_sep = True
    arg_start -= 1
  if has_eq_or_sep:
    return True
  if text.startswith("--", arg_start) and prev_end - arg_start >= 4:
    return True
  if (
      prev_end - arg_start >= 2
      and text[arg_start] == "-"
      and text[arg_start + 1].isalpha()
  ):
    return True
  return False


def _is_confirmed_nul_arg_boundary(
    text: str, nul_pos: int, *, allow_redacted_sensitive_kv: bool = False
) -> bool:
  """True when a NUL outside quotes starts a confirmed CLI flag or safe key=val arg.

  When ``allow_redacted_sensitive_kv`` is True (used post-redaction in
  ``_replace_confirmed_nul_boundaries_with_space``), also treats a NUL before a
  complete already-redacted sensitive assignment (including NUL-split keys like
  ``API\\0KEY=[REDACTED]``) following a flag, assignment, path, or non-key token
  as a space boundary while keeping NUL-split sensitive keys themselves
  collapsed.
  """
  n = len(text)
  nxt = nul_pos + 1
  if nxt >= n:
    return False
  if _CLI_FLAG_NAME_RE.match(text, nxt) is not None:
    return True
  kv_key = _match_diag_kv_prefix(text, nxt, n)
  if kv_key is None:
    if not allow_redacted_sensitive_kv:
      return False
    if not text[nxt].isalnum():
      return False
    # Check if `nxt` begins a NUL-split already-redacted sensitive assignment
    # such as `API\x00KEY=[REDACTED]` after a confirmed preceding argv token.
    scan_i = nxt
    scan_limit = min(n, nxt + 64)
    fwd_chars: list[str] = []
    saw_inner_nul = False
    while scan_i < scan_limit:
      ch = text[scan_i]
      if ch in _ENV_KEY_CHARS:
        fwd_chars.append(ch)
        scan_i += 1
      elif ch == "\x00":
        saw_inner_nul = True
        scan_i += 1
      else:
        break
    if not saw_inner_nul or len(fwd_chars) < 2:
      return False
    while scan_i < n and _is_horiz_ws(text[scan_i]):
      scan_i += 1
    if scan_i >= n or text[scan_i] != "=":
      return False
    val_pos = scan_i + 1
    while val_pos < n and _is_horiz_ws(text[val_pos]):
      val_pos += 1
    if not text.startswith("[REDACTED", val_pos):
      return False
    fwd_key = "".join(fwd_chars)
    if not (is_sensitive_key(fwd_key) or is_sensitive_key(fwd_key.lower())):
      return False
    return _preceding_token_is_argv_boundary(text, nul_pos)
  raw_kv = text[nxt : nxt + len(kv_key)]
  if not is_sensitive_key(kv_key):
    seg_end = nul_pos
    prev_floor = max(0, nul_pos - 64)
    prev_segs: list[str] = []
    while seg_end > prev_floor:
      while seg_end > prev_floor and text[seg_end - 1] == "\x00":
        seg_end -= 1
      seg_start = seg_end
      while seg_start > prev_floor and text[seg_start - 1] in _ENV_KEY_CHARS:
        seg_start -= 1
      if seg_start == seg_end:
        break
      seg = text[seg_start:seg_end]
      if (
          seg_start > 0
          and not text[seg_start - 1].isspace()
          and text[seg_start - 1] != "\x00"
      ):
        break
      is_long_flag_seg = seg.startswith("--")
      seg_core = seg.lstrip("-") if is_long_flag_seg else seg
      if is_long_flag_seg and prev_segs and (
          is_sensitive_key(seg_core) or is_sensitive_key(seg_core.lower())
      ):
        # A complete sensitive flag (e.g. `--api-key`) followed by a separate
        # value segment (`sample_sec`) is NOT a split key prefix of `requests=7`.
        break
      if seg_core:
        prev_segs.append(seg_core)
        combined_orig = "".join(reversed(prev_segs)) + raw_kv
        if is_sensitive_key(combined_orig) or is_sensitive_key(
            combined_orig.lower()
        ):
          return False
      if is_long_flag_seg:
        if seg.endswith("-"):
          return False
        break
      if seg_start == 0 or text[seg_start - 1] != "\x00":
        break
      seg_end = seg_start - 1
    return True
  if not allow_redacted_sensitive_kv:
    return False
  if not kv_key[0].isalnum():
    return False
  eq_pos = nxt + len(kv_key)
  while eq_pos < n and _is_horiz_ws(text[eq_pos]):
    eq_pos += 1
  if eq_pos >= n or text[eq_pos] != "=":
    return False
  val_pos = eq_pos + 1
  while val_pos < n and _is_horiz_ws(text[val_pos]):
    val_pos += 1
  if not text.startswith("[REDACTED", val_pos):
    return False
  # Do not split a NUL-fragmented long flag name such as `--api\x00key=[REDACTED]`,
  # `--api-\x00key=[REDACTED]`, or `--access_\x00token=[REDACTED]`, while keeping
  # separate flags like `--verbose\x00token=[REDACTED]` and
  # `--verbose\x00API_KEY=[REDACTED]` spaced.
  prev_end = nul_pos
  while prev_end > 0 and text[prev_end - 1] == "\x00":
    prev_end -= 1
  prev_start = prev_end
  prev_floor = max(0, prev_end - 68)
  while prev_start > prev_floor and text[prev_start - 1] in _ENV_KEY_CHARS:
    prev_start -= 1
  if (
      prev_end - prev_start >= 3
      and text.startswith("--", prev_start)
      and (
          prev_start == 0
          or text[prev_start - 1].isspace()
          or text[prev_start - 1] == "\x00"
      )
  ):
    flag_stem = text[prev_start + 2 : prev_end]
    if (
        flag_stem.endswith(("-", "_"))
        or (flag_stem + raw_kv).lower() in _SENSITIVE_WORDS
    ):
      return False
  return _preceding_token_is_argv_boundary(text, nul_pos)


def _replace_confirmed_nul_boundaries_with_space(text: str) -> str:
  """Replaces confirmed NUL argv boundaries outside quotes with spaces."""
  if "\x00" not in text:
    return text
  out: list[str] = []
  n = len(text)
  dq_open = False
  sq_open = False
  escaped = False
  prev_emitted = ""
  for i, ch in enumerate(text):
    if ch == "\x00" and not dq_open and not sq_open:
      is_sep = _is_confirmed_nul_arg_boundary(
          text, i, allow_redacted_sensitive_kv=True
      )
      if not is_sep and text.startswith("[REDACTED", i + 1):
        close_b = text.find("]", i + 1, min(n, i + 80))
        if close_b != -1:
          after_r = close_b + 1
          clean_after = (
              after_r >= n
              or text[after_r].isspace()
              or (
                  text[after_r] == "\x00"
                  and _is_confirmed_nul_arg_boundary(
                      text, after_r, allow_redacted_sensitive_kv=True
                  )
              )
          )
          if clean_after:
            # Preserve space between a preceding `--flag` and `[REDACTED...]`.
            prev_s = i
            prev_floor = max(0, i - 68)
            while prev_s > prev_floor and text[prev_s - 1] in _ENV_KEY_CHARS:
              prev_s -= 1
            if (
                i - prev_s >= 4
                and text.startswith("--", prev_s)
                and text[i - 1] not in ("-", "_")
            ):
              is_sep = True
      if is_sep:
        out.append(" ")
        prev_emitted = " "
        continue
      out.append(ch)
      continue
    out.append(ch)
    if ch in _VERT_WS_CHARS:
      dq_open = False
      sq_open = False
      escaped = False
    elif escaped:
      escaped = False
    elif ch == "\\" and not sq_open:
      escaped = True
    elif ch == '"' and not sq_open:
      dq_open = not dq_open
    elif ch == "'" and not dq_open:
      if sq_open:
        sq_open = False
      elif not prev_emitted or not prev_emitted.isalnum():
        sq_open = True
    prev_emitted = ch
  return "".join(out)


def _strip_diagnostic_controls_with_map(text: str) -> tuple[str, list[int]]:
  """Strips ANSI escapes (to space) and control chars with orig-index map.

  A NUL immediately preceding a long CLI flag (e.g. ``--verbose``) outside an
  open quote emits a synthetic newline separator so following argv flags are
  not fused onto the previous flag value as a secret tail.
  """
  out_chars: list[str] = []
  char_to_orig: list[int] = []
  pos = 0
  n = len(text)
  dq_open = False
  sq_open = False
  escaped = False
  prev_emitted = ""

  def _emit_range(start: int, end: int) -> None:
    nonlocal dq_open, sq_open, escaped, prev_emitted
    for i in range(start, end):
      ch = text[i]
      if ch not in _CONTROL_CHAR_SET:
        out_chars.append(ch)
        char_to_orig.append(i)
        if ch in _VERT_WS_CHARS:
          dq_open = False
          sq_open = False
          escaped = False
        elif escaped:
          escaped = False
        elif ch == "\\" and not sq_open:
          escaped = True
        elif ch == '"' and not sq_open:
          dq_open = not dq_open
        elif ch == "'" and not dq_open:
          if sq_open:
            sq_open = False
          elif not prev_emitted or not prev_emitted.isalnum():
            sq_open = True
        prev_emitted = ch
      else:
        if ch in "\r\n":
          # Preserve explicit line breaks so Pass 1 of redact_diagnostic keeps
          # line-bounded headers and clipped mapping previews from swallowing
          # subsequent diagnostic lines.
          out_chars.append(ch)
          char_to_orig.append(i)
          dq_open = False
          sq_open = False
          escaped = False
          prev_emitted = ch
        elif ch in _VERT_WS_CHARS:
          dq_open = False
          sq_open = False
          escaped = False
          prev_emitted = ch
        elif (
            ch == "\x00"
            and not dq_open
            and not sq_open
            and _is_confirmed_nul_arg_boundary(text, i)
        ):
          out_chars.append("\n")
          char_to_orig.append(-1)
          prev_emitted = "\n"

  if "\x1b" in text:
    for m in _ANSI_ESCAPE_RE.finditer(text):
      s, e = m.start(), m.end()
      _emit_range(pos, s)
      out_chars.append(" ")
      char_to_orig.append(-1)
      escaped = False
      prev_emitted = " "
      pos = e
  _emit_range(pos, n)
  return "".join(out_chars), char_to_orig


def _redact_text_impl(
    text: str,
    stats: SanitizeStats | None = None,
    *,
    include_headers: bool = True,
    allow_wrapped_header_value: bool = True,
    strict_row_wrap: bool = True,
) -> str:
  """Linear-time redaction with optional header/mapping passes.

  One pass, and a second one over its result where a header's value took in
  diagnostic text that repeats a masked value (see `_absorbed_tail_spans`),
  as the lines after that text now come right after the masked value, where a
  later pass may read them as a part of it, or where the text was read in two
  ways (see `rescan` in `_collect_redaction_spans`)."""
  if not text:
    return text
  st = stats if stats is not None else SanitizeStats()
  rescan: list[tuple[int, int]] = []
  out = _redact_text_pass(
      text,
      st,
      include_headers=include_headers,
      allow_wrapped_header_value=allow_wrapped_header_value,
      strict_row_wrap=strict_row_wrap,
      rescan=rescan,
  )
  if rescan:
    out = _redact_text_pass(
        out,
        SanitizeStats(),
        include_headers=include_headers,
        allow_wrapped_header_value=allow_wrapped_header_value,
        strict_row_wrap=strict_row_wrap,
    )
  return out


def _redact_text_pass(
    text: str,
    st: SanitizeStats,
    *,
    include_headers: bool,
    allow_wrapped_header_value: bool,
    strict_row_wrap: bool,
    rescan: list[tuple[int, int]] | None = None,
) -> str:
  """Runs one pass of `_redact_text_impl`."""
  # Fast path: zero overhead when no ANSI escape or inline control char exists.
  if "\x1b" not in text and _INLINE_CONTROL_CHARS_RE.search(text) is None:
    return _redact_text_core(
        text,
        st,
        include_headers=include_headers,
        allow_wrapped_header_value=allow_wrapped_header_value,
        strict_row_wrap=strict_row_wrap,
        rescan=rescan,
    )

  # Dual-view O(n) path: collect spans on both the collapsed view (with
  # stripped ANSI/control boundary awareness for mid-token + prefix-adjacent
  # splits) and the spaced view (word/header boundaries), map every span back
  # into original `text` coordinates, and splice only masked spans so original
  # separators (e.g. NUL-delimited file lists) survive intact outside secrets.
  all_spans = _collect_dual_view_spans(
      text,
      st,
      include_headers=include_headers,
      allow_wrapped_header_value=allow_wrapped_header_value,
      strict_row_wrap=strict_row_wrap,
      rescan=rescan,
  )
  if all_spans:
    return _apply_merged_spans(text, all_spans, st)
  return text


def redact_text(text: str, stats: SanitizeStats | None = None) -> str:
  """Single-pass linear-time redaction of known credentials in free text."""
  return _redact_text_impl(text, stats, include_headers=True)


def _redact_diagnostic_pass(
    text: str,
    *,
    include_headers: bool,
    allow_wrapped_header_value: bool = False,
) -> str:
  """Runs one diagnostic redaction pass merging dual-view + control-stripped spans."""
  if "\x1b" not in text and _INLINE_CONTROL_CHARS_RE.search(text) is None:
    return _redact_text_core(
        text,
        SanitizeStats(),
        include_headers=include_headers,
        allow_wrapped_header_value=allow_wrapped_header_value,
    )
  st_diag = SanitizeStats()
  spans = _collect_dual_view_spans(
      text,
      st_diag,
      include_headers=include_headers,
      allow_wrapped_header_value=allow_wrapped_header_value,
  )
  raw_stripped, raw_s2o = _strip_diagnostic_controls_with_map(text)
  if raw_stripped != text:
    raw_spans, _, _ = _collect_redaction_spans(
        raw_stripped,
        priority_offset=5,
        include_headers=include_headers,
        allow_wrapped_header_value=allow_wrapped_header_value,
        allow_safe_kv_clamp=False,
    )
    for rs, re_, repl, red_count, prio in raw_spans:
      if rs >= re_:
        continue
      o_start = -1
      o_end = -1
      for k in range(rs, re_):
        oi = raw_s2o[k]
        if oi != -1:
          o_start = oi
          break
      for k in range(re_ - 1, rs - 1, -1):
        oi = raw_s2o[k]
        if oi != -1:
          o_end = oi + 1
          break
      if o_start != -1 and o_end > o_start:
        spans.append((o_start, o_end, repl, red_count, prio))
  if spans:
    return _apply_merged_spans(text, spans, st_diag)
  return text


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


def _normalize_diagnostic_uni_line_seps(text: str) -> str:
  """Converts U+2028/U+2029 to LF outside closed same-line quotes in O(n) time.
  A run of such separators that only horizontal whitespace parts becomes one
  LF, also when a quote that does not close on its line breaks at the first
  one, as the header scan reads the run as one separator (`Secure`, U+2028,
  U+2028, `; session=...`; see `_uni_sep_then_cookie_pair`)."""
  if "\u2028" not in text and "\u2029" not in text:
    return text
  out: list[str] = []
  val_quote = ""
  quote_has_non_ws = False
  escaped = False
  line_end = -1
  quote_cache: dict[str, tuple[int, int]] = {}
  # Length of `out` right after an LF that an unquoted separator became,
  # while only horizontal whitespace has followed it; else -1.
  sep_lf_at = -1
  for i, ch in enumerate(text):
    if ch in ("\r", "\n"):
      val_quote = ""
      quote_has_non_ws = False
      escaped = False
      line_end = -1
      quote_cache.clear()
      sep_lf_at = -1
      out.append(ch)
      continue
    if ch in ("\u2028", "\u2029"):
      if not val_quote:
        if sep_lf_at != -1:
          del out[sep_lf_at:]
        else:
          out.append("\n")
          sep_lf_at = len(out)
        continue
      if line_end <= i:
        line_end = _line_stop(text, i + 1)
      close_at = (
          _find_unescaped_dq_cached(text, i + 1, line_end, quote_cache)
          if val_quote == '"'
          else _find_cached(text, "'", i + 1, line_end, quote_cache)
      )
      if close_at != -1 or not quote_has_non_ws:
        out.append(ch)
        escaped = False
      else:
        val_quote = ""
        quote_has_non_ws = False
        escaped = False
        out.append("\n")
        # The unclosed quote broke here, so a following separator run joins
        # this LF like an unquoted one does.
        sep_lf_at = len(out)
      continue
    if val_quote:
      if escaped:
        escaped = False
        quote_has_non_ws = True
      elif ch == "\\" and val_quote == '"':
        escaped = True
        quote_has_non_ws = True
      elif ch == val_quote:
        val_quote = ""
        quote_has_non_ws = False
      elif not ch.isspace():
        quote_has_non_ws = True
    else:
      if ch == '"':
        val_quote = '"'
        quote_has_non_ws = False
      elif ch == "'" and _is_single_quote_opener(text, i):
        val_quote = "'"
        quote_has_non_ws = False
    if not _is_horiz_ws(ch):
      sep_lf_at = -1
    out.append(ch)
  return "".join(out)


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
  # Pass 1: Normalize horizontal tabs and printable Unicode spaces while
  # keeping line boundaries (\r, \n, and unquoted/unclosed U+2028/2029 -> \n)
  # intact so line-bounded redactors (HTTP headers and clipped mapping previews)
  # never swallow a following diagnostic line while closed quoted values
  # containing U+2028/2029 stay intact. Collapse contiguous UTF-16LE/BE
  # NUL-interleaved runs while keeping remaining ANSI/inline control characters
  # intact for dual-view + control-stripped span merging.
  cleaned = _DIAGNOSTIC_HWS_RE.sub(" ", window)
  if "\u2028" in cleaned or "\u2029" in cleaned:
    # After a cookie flag at the end of a line, one is no line of its own.
    cleaned = _normalize_diagnostic_uni_line_seps(
        _flag_line_seps_as_spaces(cleaned)
    )
  if "\x00" in cleaned:
    cleaned = _collapse_nul_interleaved(cleaned)
  had_line_break = bool(_LINE_BREAK_RE.search(cleaned))
  cleaned = _redact_diagnostic_pass(
      cleaned, include_headers=True, allow_wrapped_header_value=True
  )
  # Pass 2: Collapse line breaks to spaces (keeping ANSI/inline controls intact
  # for dual-view + control-stripped matching) and re-scan without
  # line-swallowing header redactors so credentials wrapped across a line break
  # (e.g. "Bearer\n<tok>", "--api-key\n<val>", "Authorization: Bearer\n<tok>")
  # are still caught.
  if had_line_break:
    cleaned = _LINE_BREAK_RE.sub(" ", cleaned)
    cleaned = _redact_diagnostic_pass(cleaned, include_headers=False)
  if "\x1b" in cleaned:
    cleaned = _ANSI_ESCAPE_RE.sub(" ", cleaned)
  replaced_nul_boundary = False
  if "\x00" in cleaned:
    cleaned = _replace_confirmed_nul_boundaries_with_space(cleaned)
    replaced_nul_boundary = True
  cleaned = _CONTROL_CHARS_RE.sub("", cleaned)
  cleaned = " ".join(cleaned.split())
  # Pass 3 (post-NUL boundary normalization): when NUL boundaries were replaced
  # with spaces, run one bounded header pass so non-allow-listed fields that
  # sat behind a NUL (e.g., `Authorization: [REDACTED] requests=7\x00otp=123456`)
  # reach their redacted fixed point on Pass 1 while allow-listed fields stay.
  if replaced_nul_boundary:
    cleaned = _redact_diagnostic_pass(
        cleaned, include_headers=True, allow_wrapped_header_value=True
    )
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
