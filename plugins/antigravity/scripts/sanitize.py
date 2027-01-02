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
import time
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
        # A Google API key has a fixed length, so it needs no word boundary: one
        # glued to the word before it ("key_AIza...") is masked too.
        re.compile(r"AIza[0-9A-Za-z_-]{35}"),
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


def _is_tcp_port(word: str) -> bool:
  """True iff `word` is an ASCII decimal TCP/UDP port in 1..65535."""
  if not _is_ascii_digits(word):
    return False
  stripped = word.lstrip("0")
  return bool(stripped) and len(stripped) <= 5 and 1 <= int(stripped) <= 65535


def _rstrip_horiz_ws(s: str) -> str:
  """Trims trailing ASCII/Unicode horizontal whitespace without stripping line breaks."""
  end = len(s)
  while end > 0 and _is_horiz_ws(s[end - 1]):
    end -= 1
  return s[:end]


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
# What ends the value of a flag after a part in quotes: an operator of the shell too.
_FLAG_STOP_CHARS = _ENV_STOP_CHARS | frozenset("|<>")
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
# The printable Unicode spaces of _DIAGNOSTIC_HWS_RE, without the tab.
_DIAGNOSTIC_UNI_HWS_RE = re.compile(r"[^\S\x00-\x1f\x7f-\x9f \u2028\u2029]")
# Horizontal whitespace other than a tab.
_DIAG_HWS_NO_TAB_CLASS = r"[^\S\t\r\n\x0b\x0c\x1c-\x1f\x85\u2028\u2029]"
# A raw tab before a possible mapping key ("host: ok\tpassword: x"), with
# spaces (U+00A0 too) and one YAML "- " marker between them. Row surfaces
# take such a tab as the start of the key. A later tab in the same run starts
# its own match, so the runs before the key hold no tab and the scan stays
# linear.
_DIAG_TAB_KEY_RE = re.compile(
    rf"\t(?={_DIAG_HWS_NO_TAB_CLASS}*(?:-{_DIAG_HWS_NO_TAB_CLASS}+)?"
    rf"([\"']?)([A-Za-z_][A-Za-z0-9_.\-]{{0,63}})\1{_HORIZ_WS_RE_CLASS}*:)"
)
# A mapping key at the start of a line whose one-word value ends at a raw
# tab ("password: x\tother: y"), the first column of a TSV row. The value
# holds no whitespace, so each match stays on its line and the scan stays
# linear.
_DIAG_LINE_KEY_TAB_RE = re.compile(
    rf"(?:^|(?<=[\r\n])){_DIAG_HWS_NO_TAB_CLASS}*"
    rf"(?:-{_DIAG_HWS_NO_TAB_CLASS}+)?"
    rf"([\"']?)([A-Za-z_][A-Za-z0-9_.\-]{{0,63}})\1"
    rf"{_DIAG_HWS_NO_TAB_CLASS}*:{_DIAG_HWS_NO_TAB_CLASS}*\S+\t"
)
# The same first-column key after an escaped CR or LF ("a\\npassword: x\t").
# Its value stops at the next escaped CR or LF, so each match stays inside
# one escaped line and the scan stays linear.
_DIAG_ESC_LINE_KEY_TAB_RE = re.compile(
    rf"(?<=\\[rn]){_DIAG_HWS_NO_TAB_CLASS}*"
    rf"(?:-{_DIAG_HWS_NO_TAB_CLASS}+)?"
    rf"([\"']?)([A-Za-z_][A-Za-z0-9_.\-]{{0,63}})\1"
    rf"{_DIAG_HWS_NO_TAB_CLASS}*:{_DIAG_HWS_NO_TAB_CLASS}*"
    r"(?:[^\s\\]|\\(?![rn]))+\t"
)
# How far after a tab a key split by ANSI or control characters is looked
# for ("\tclient_\x1b[31msecret: x").
_DIAG_TAB_KEY_CTRL_WINDOW = 1024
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
  # The time.monotonic() after which sanitize_value leaves out nested values.
  deadline: float | None = None

  def out_of_time(self) -> bool:
    return self.deadline is not None and time.monotonic() >= self.deadline


_SENSITIVE_KEY_CACHE: dict[str, bool] = {}
_SAFE_TELEMETRY_KEY_CACHE: dict[str, bool] = {}


def _name_parts(name: str) -> list[str]:
  s = _CAMEL_1_RE.sub(r"\1 \2", name)
  s = _CAMEL_2_RE.sub(r"\1 \2", s).lower()
  return [p for p in _NON_ALNUM_RE.split(s) if p]


def _is_sensitive_parts(parts: list[str]) -> bool:
  norm = "_".join(parts)
  if norm in _SENSITIVE_WORDS:
    return True
  if any(norm.endswith(ending) for ending in _SENSITIVE_ENDINGS):
    return True
  if any(sub in norm for sub in _SENSITIVE_SUBSTRINGS):
    return True
  for part in parts:
    bare = part.rstrip("0123456789")
    if bare in _SENSITIVE_WORDS or (
        bare.endswith("s") and bare[:-1] in _SENSITIVE_WORDS
    ):
      return True
  return False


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
      plain_parts = [p for p in _NON_ALNUM_RE.split(low) if p]
      plain_norm = "_".join(plain_parts)
      if norm in SAFE_TELEMETRY_KEYS or plain_norm in SAFE_TELEMETRY_KEYS:
        res = False
      else:
        res = _is_sensitive_parts(parts) or (
            plain_parts != parts and _is_sensitive_parts(plain_parts)
        )
  if len(name) <= 128:
    if len(_SENSITIVE_KEY_CACHE) >= 4096:
      _SENSITIVE_KEY_CACHE.clear()
    _SENSITIVE_KEY_CACHE[name] = res
  return res


# Head nouns of free-text mapping keys (JSON/YAML/dict reprs) whose values are
# secrets. Matching only the last one or two name parts keeps metadata keys
# such as password_policy, api_key_env, secret_name, or token_type readable.
_MAPPING_SECRET_ENDINGS: frozenset[str] = frozenset({
    "password", "passwords", "passwd", "passphrase", "passphrases", "pwd",
    "api_key", "apikey", "api_keys", "apikeys",
    "client_secret", "client_secrets", "app_secret", "webhook_secret",
    "jwt_secret", "signing_secret", "shared_secret", "secret_key",
    "secret_keys", "secretkey", "secretkeys", "secret", "secrets",
    "private_key", "private_keys", "privatekey", "privatekeys", "signing_key",
    "signing_keys", "signingkey", "encryption_key", "master_key",
    "access_key", "accesskey",
    "access_token", "access_tokens", "refresh_token", "refresh_tokens",
    "id_token", "id_tokens", "auth_token", "auth_tokens", "bearer_token",
    "session_token", "csrf_token", "xsrf_token", "api_token", "oauth_token",
    "token",
    "credential", "credentials", "authorization", "cookie", "cookies", "jwt",
    "bearer",
})
# Trailing name parts that only say the key holds the value itself
# (secret_value, api_key_raw).
_MAPPING_VALUE_SUFFIXES: frozenset[str] = frozenset(
    {"value", "val", "data", "raw", "plaintext", "str", "string"}
)
# Leading name parts of flags and counters (has_secret, require_password,
# count_tokens).
_MAPPING_NON_SECRET_PREFIXES: frozenset[str] = frozenset({
    "has", "is", "use", "uses", "enable", "enabled", "require", "requires",
    "required", "allow", "allows", "allowed", "skip", "num", "max", "min",
    "count",
})
_MAPPING_SECRET_KEY_CACHE: dict[str, bool] = {}


def _classify_mapping_secret_key(name: str) -> bool:
  low = name.strip().lower()
  if not low:
    return False
  if low.startswith("temp:"):
    return True
  parts = _name_parts(name)
  if not parts or "_".join(parts) in SAFE_TELEMETRY_KEYS:
    return False
  if len(parts) >= 2 and parts[0] in _MAPPING_NON_SECRET_PREFIXES:
    return False
  last = parts[-1]
  if len(parts) >= 2 and _is_ascii_digits(last):
    parts = parts[:-1]
  elif "0" <= last[-1] <= "9":
    bare = last.rstrip("0123456789")
    if bare:
      parts = parts[:-1] + [bare]
  if len(parts) >= 2 and parts[-1] in _MAPPING_VALUE_SUFFIXES:
    parts = parts[:-1]
  if "_".join(parts) in SAFE_TELEMETRY_KEYS:
    return False
  return parts[-1] in _MAPPING_SECRET_ENDINGS or (
      len(parts) >= 2 and f"{parts[-2]}_{parts[-1]}" in _MAPPING_SECRET_ENDINGS
  )


def _is_mapping_secret_key(name: str) -> bool:
  """Returns True if a free-text mapping key names a secret value.

  Stricter than is_sensitive_key: only the head noun of the key counts, after
  dropping a trailing index (api_key_1, password2) or value suffix
  (secret_value), so metadata keys such as password_policy, api_key_env,
  secret_name, token_type, has_secret, or input_tokens keep their values.
  """
  cached = _MAPPING_SECRET_KEY_CACHE.get(name)
  if cached is not None:
    return cached
  res = _classify_mapping_secret_key(name)
  if len(name) <= 128:
    if len(_MAPPING_SECRET_KEY_CACHE) >= 4096:
      _MAPPING_SECRET_KEY_CACHE.clear()
    _MAPPING_SECRET_KEY_CACHE[name] = res
  return res


_NON_SECRET_YAML_SCALARS: frozenset[str] = frozenset({
    "null", "none", "~", "true", "false", "yes", "no", "on", "off", "nan",
    "infinity", "+infinity", "-infinity",
})
# Type names in code annotations (`password: str`, `token: string;`).
_NON_SECRET_TYPE_SCALARS: frozenset[str] = frozenset({
    "str", "string", "int", "integer", "float", "number", "bool", "boolean",
    "bytes", "any", "unknown", "object",
})
_ASCII_NUMBER_RE = re.compile(
    r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?"
)


def _is_non_secret_yaml_scalar(val: str) -> bool:
  """True for null/boolean/numeric YAML scalars and bare type names."""
  low = val.lower()
  return (
      low in _NON_SECRET_YAML_SCALARS
      or low in _NON_SECRET_TYPE_SCALARS
      or _ASCII_NUMBER_RE.fullmatch(val) is not None
  )


def _line_stop(text: str, pos: int) -> int:
  """Returns the index of the first CR or LF at or after pos, else len(text)."""
  m = _LINE_BREAK_RE.search(text, pos)
  return len(text) if m is None else m.start()


def _line_stop_cached(text: str, pos: int, line: list[int]) -> int:
  """Returns _line_stop(text, pos). ``line`` keeps the start and the end of the last
  search, so calls for the same line read it once."""
  if not line[0] <= pos <= line[1]:
    line[:] = pos, _line_stop(text, pos)
  return line[1]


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


# The most backslashes before a single quote that are read as its escape. Each JSON
# string around a quote that a shell escapes doubles them.
_MAX_QUOTE_ESCAPE = 63


def _is_shell_escape(run: int) -> bool:
  """True for an even number of backslashes before a single quote in a JSON string,
  as a shell escapes one (``\\\\'v\\\\'``). JSON never does."""
  return run % 2 == 0 and 0 < run <= _MAX_QUOTE_ESCAPE


def _quote_open_bs_level(bs_cnt: int) -> int:
  """Returns the effective JSON-escape backslash level (0, 1, 3, 7, ...) before an opening quote."""
  return ((bs_cnt + 1) & -(bs_cnt + 1)) - 1


def _closes_shallower_quote(bs_cnt: int, depth: int) -> bool:
  """True when `bs_cnt` backslashes and a quote close a string outside `depth`.

  Quote depths are 0 (raw), 1 (one backslash), 3, and 7. A quote at a lower
  depth than `depth` ends the string that holds a value at that depth.
  """
  return any(
      _matches_bs_quote_count(bs_cnt, d) for d in (0, 1, 3, 7) if d < depth
  )


def _double_quote_ends_single(
    bs_cnt: int, depth: int, open_levels: int
) -> bool:
  """True when `bs_cnt` backslashes and a double quote end a value that
  opened with a single quote after an even `depth` of backslashes, above 0.

  JSON never escapes a single quote, so such backslashes come from the
  text in a JSON string (a shell escape, ``key=\\'v``), and each string
  around the value doubles them. `depth` is thus a multiple of 2, 4, or 8
  when the value may sit one, two, or three strings deep, and the double
  quote that closes any of those strings, after 0, 1, or 3 backslashes,
  ends the value. It does so only when that string is open around the
  value: bit ``d + 1`` of `open_levels` is set for an open string whose
  quotes have ``d`` backslashes (see _open_dq_levels). Any other double
  quote, as in plain text, is part of the value. This is the rule of
  bigquery_rest._diag_double_quote_level for a depth above 0.
  """
  return not depth & 1 and any(
      _matches_bs_quote_count(bs_cnt, d)
      for d in (0, 1, 3, 7)
      if open_levels & (d + 1) and depth % ((d + 1) << 1) == 0
  )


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
    env_pair_memo: dict[tuple[int, int, int, bool], bool],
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
  elif _key_after_nested_break(text, key_start, key_end):
    key_start += 1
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
  is_flag = key_start >= 2 and text[key_start - 2 : key_start] == "--"
  if (
      is_flag
      and val_start > eq + 1
      and text.startswith("--", val_start)
  ):
    return -1
  val_start = _skip_escaped_space(text, val_start, nul_bounds)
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
      pair_memo=env_pair_memo,
      later_chars=_FLAG_STOP_CHARS if is_flag else None,
  )
  if val_end <= val_start or val_end > target:
    return -1
  if _is_no_assign_val(
      text, val_start, val_end, len(text), env_quote_cursor, env_pair_memo
  ):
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
      "env_pair_memo",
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
    self.env_quote_cursor: list[int] = [0, 0, 0, 0, 0]
    self.env_quote_find_cache: dict[str, tuple[int, int]] = {}
    self.env_pair_memo: dict[tuple[int, int, int, bool], bool] = {}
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
              self.env_pair_memo,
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
      while trimmed > self.line_start and text[trimmed - 1] in " \t":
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


def _header_value_stop(
    text: str,
    start: int,
    stop: int,
    closer: str,
    outer_closer: str = "",
    char_cache: dict[str, tuple[int, int]] | None = None,
    http_block_eol: str = "",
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
      outer_at = -1
      if outer_closer and (not outer_is_dquote or outer_closer == '"'):
        outer_at = _find_cached(text, outer_closer, pos, stop, char_cache)
        if outer_at == -1:
          outer_closer = ""
          outer_is_dquote = False
          outer_bs = -1
      slash_at = text.find("\\", pos, outer_at if outer_at != -1 else stop)
      if slash_at == -1:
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


def _shell_apostrophe_len(text: str, at: int, stop: int) -> int:
  """Length of a shell apostrophe idiom ('"'"' or '\\'') at `at`, else 0."""
  if text.startswith("'\"'\"'", at, stop):
    return 5
  if text.startswith("'\\''", at, stop):
    return 4
  return 0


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


def _key_after_nested_break(text: str, start: int, end: int) -> bool:
  """True when the key at ``start`` is secret only without its first letter,
  which belongs to a line break or tab of JSON in JSON (``\\\\nsecret_name``)."""
  return (
      text[start : start + 1] in ("r", "n", "t")
      and text.endswith("\\\\", 0, start)
      and not is_sensitive_key(text[start:end])
      and is_sensitive_key(text[start + 1 : end])
  )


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
) -> None:
  """Appends value-only O(n) redaction sub-spans for Cookie / Set-Cookie values.

  Preserved cookie names and safe Set-Cookie attributes (such as Path, Domain,
  HttpOnly) remain uncovered so inner token/JWT/temp: redaction spans compose
  cleanly without being swallowed.
  """
  entries = (
      _split_set_cookie_ranges(text, start, end)
      if set_cookie and text.find(",", start, end) != -1
      else [(start, end)]
  )
  for entry_start, entry_end in entries:
    seg_idx = 0
    saw_nonempty_seg = False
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
        is_attribute = seg_idx > 0 and saw_nonempty_seg
        saw_nonempty_seg = True
        if not _REDACTED_VALUE_RE.fullmatch(body):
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


def _is_spaced_cookie_pair_at(text: str, pos: int, limit: int) -> bool:
  """True when `text[pos:limit]` starts with a `name=` pair whose value follows
  horizontal whitespace (e.g. `session= Canary77`), which `_match_diag_kv_prefix`
  deliberately rejects. Cookie attribute names (`Path`, `Expires`, ...) keep
  their attribute handling and never match, and an empty pair followed by
  another field (`empty= status=401`) is not a spaced value. Runs in O(1) time
  (bounded key and whitespace scan)."""
  m = _DIAG_KV_KEY_RE.match(text, pos, min(limit, pos + 65))
  if m is None or m.group(1).lower() in _SET_COOKIE_ATTR_SHAPES:
    return False
  v = m.end()
  ws_stop = min(limit, v + 64)
  if v >= ws_stop or not _is_horiz_ws(text[v]):
    return False
  while v < ws_stop and _is_horiz_ws(text[v]):
    v += 1
  return (
      v < limit
      and text[v] not in ";,=\r\n"
      and _DIAG_KV_KEY_RE.match(text, v, min(limit, v + 65)) is None
  )


# A spaced pair with nothing but delimiters after its value.
_SPACED_PAIR_ONLY_RE = re.compile(
    r"[^\s=]+=[ \t]+(?:\"[^\"]*\"|[^\s;,\"]+)[\s;,]*"
)
# A label inside a cookie value with its secret after a space (`x=token= abc`).
_NESTED_SPACED_LABEL_RE = re.compile(r"=[^\s;,=]{1,64}=[ \t]+[^\s;,]")
# A value that runs into an arrow with more text after it (`x=abc=>,; Path=/`).
_INLINE_ARROW_RE = re.compile(r"=>[ \t;,]*[^\s;,]")
# A word right before a quote, which may close a quoted header.
_WORD_BEFORE_QUOTE_RE = re.compile(
    r"(?<![^\s;,\"'`])([^\s;,\"'`]+)([ \t]*[\"'`])"
)
# A `label:` with no value at the end of a line, or a `--flag`.
_DANGLING_LABEL_RE = re.compile(r"[^;,]*:|--?[A-Za-z][A-Za-z0-9_-]*=?")
# Diagnostic fields whose value can only be one of a few fixed words or an HTTP
# status, so they never carry a secret (`status=403, path=/api/v1/query`).
_FIXED_DIAG_FIELD = (
    r"(?:(?:status|status_code|code)=[1-5][0-9]{2}"
    r"|method=(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)"
    r"|path=(?:/(?:api|v[0-9]|query|queries|jobs|insertAll))+)(?![^\s,;])"
)
_FIXED_DIAG_FIELDS = rf"{_FIXED_DIAG_FIELD}(?:[ \t,;]+{_FIXED_DIAG_FIELD})*"
_FIXED_DIAG_LINE_RE = re.compile(rf"{_FIXED_DIAG_FIELDS}[ \t]*")
_FIXED_DIAG_OR_BLANK_LINE_RE = re.compile(
    rf"[\s,;]*(?:{_FIXED_DIAG_FIELDS}\s*)?"
)


def _line_ends_in_label(text: str, line_s: int, line_e: int) -> bool:
  """True when the last word of `text[line_s:line_e]` may label a secret on the
  next line (`api_key:`, `token=`, `--token`, `Bearer`)."""
  while line_e > line_s and _is_horiz_ws(text[line_e - 1]):
    line_e -= 1
  w_s = line_e
  while (
      w_s > line_s
      and not _is_horiz_ws(text[w_s - 1])
      and text[w_s - 1] not in ";,"
  ):
    w_s -= 1
  m_key = _DIAG_KV_KEY_RE.fullmatch(text, w_s, line_e)
  if m_key is not None:
    return is_sensitive_key(m_key.group(1))
  return _DANGLING_LABEL_RE.fullmatch(
      text, w_s, line_e
  ) is not None or _is_known_http_auth_scheme(text[w_s:line_e])


def _last_label_at_quote(text: str, line_s: int, line_e: int) -> int:
  """Returns the start of the last word in `text[line_s:line_e]` whose secret
  label runs into a quote, else -1: `token="`, or ``token=abc` `` because a
  backtick counts as part of the value. The secret then hides that quote."""
  last = -1
  for m in _WORD_BEFORE_QUOTE_RE.finditer(text, line_s, line_e):
    word = m.group(1)
    if (word[-1] in "=:" or m.group(2) == "`") and any(
        len(label) <= 64 and is_sensitive_key(label)
        for label in re.split("[=:]", word)[:-1]
    ):
      last = m.start()
  return last


def _is_comma_led_cookie_pair_line(
    text: str, pos: int, limit: int, closer: str = ""
) -> bool:
  """True when the wrapped cookie line `text[pos:limit]` starts with `,` and a
  cookie pair (`, session=abc`, `, session= abc`) that is neither a diagnostic
  field nor a cookie attribute."""
  if text[pos] != ",":
    return False
  while pos < limit and (text[pos] in ",;" or _is_horiz_ws(text[pos])):
    pos += 1
  key = _match_diag_kv_prefix(text, pos, limit, closer)
  if key is None:
    return _is_spaced_cookie_pair_at(text, pos, limit)
  return key not in _DIAG_STOP_KEYS and key not in _SET_COOKIE_ATTR_SHAPES


_COOKIE_ATTR_FIELD_RE = re.compile(
    r"(?i)(?<![^\s;,])(?:Path|Domain|Expires|Max-Age|SameSite|Priority|Version)"
    r"[ \t]*="
)


# Safe-looking attributes whose value is not one of a few fixed words.
_FREE_VALUE_ATTR_RE = re.compile(r"(?i)(?:Domain|Expires)[ \t]*=")


def _open_attr_outside_request_bounds(text: str, start: int, end: int) -> int:
  """Returns the value start of the first cookie attribute that fails the
  request `Cookie` bounds (`Path=/billing/123456`) in the last `;` segment of
  `text[start:end]`, which a line after it could still extend, else -1.
  Looks back at most 1024 chars."""
  floor = max(start, end - 1024)
  seg_s = max(text.rfind(";", floor, end) + 1, floor)
  while seg_s < end:
    ln_e = min(_line_stop(text, seg_s), end)
    b_s, b_e = seg_s, ln_e
    while b_s < b_e and (text[b_s] == "," or _is_horiz_ws(text[b_s])):
      b_s += 1
    while b_e > b_s and (text[b_e - 1] == "," or _is_horiz_ws(text[b_e - 1])):
      b_e -= 1
    if b_s < b_e and not _is_safe_cookie_attr_only_line(
        text, b_s, b_e, set_cookie=False
    ):
      m_attr = _COOKIE_ATTR_FIELD_RE.search(text, b_s, b_e)
      if m_attr is not None:
        return m_attr.end()
    seg_s = ln_e + 1
  return -1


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


def _is_safe_cookie_attr_only_line(
    text: str,
    start: int,
    end: int,
    *,
    set_cookie: bool,
) -> bool:
  """True iff every `;`-separated segment in `text[start:end]` is a validated
  safe cookie attribute (`name=val`) or flag (`Secure`, `HttpOnly`, etc.).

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
    if eq_idx == -1:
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
) -> bool:
  """True iff the bounded line at `content_start` contains a `_DIAG_STOP_KEYS` field whose tail is unsafe."""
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


def _has_unsafe_request_cookie_attr_field(
    text: str, start: int, end: int
) -> bool:
  """True when a field of `text[start:end]` is a request cookie attribute
  with a value that request `Cookie` headers do not keep readable.

  Fields are split on whitespace, line breaks, `;` and `,`. A field counts
  as a cookie attribute only when its name exactly matches one of
  `_CANONICAL_COOKIE_ATTR_NAMES` (so lowercase diagnostic keys such as
  `path=/api/v1/query` are not affected); its value must then pass
  `_is_valid_set_cookie_attr(..., set_cookie=False)` (`Path` only allows `/`)
  or be an exact redaction marker. This keeps diagnostic tails after a wrapped
  request cookie (`status=200 Path=/billing/123456`) from preserving a path
  that the cookie attribute rules would redact. Ranges over 2048 chars fail
  closed.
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
    if eq <= f_s or text[f_s:eq] not in _CANONICAL_COOKIE_ATTR_NAMES:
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
) -> bool:
  """Validates an entire wrapped diagnostic-stop line and rejects obs-fold continuations.

  With `request_cookie=True` (a wrapped request `Cookie` header), any field
  that is a canonical cookie attribute must also pass the request attribute
  bounds, so `status=200 Path=/billing/123456` is not a safe stop line.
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
  # Fail closed if the immediately following line is an obs-fold continuation.
  if _has_following_obs_fold(text, diag_ln_end):
    return False
  return True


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


def _is_valid_redacted_sibling_header_tail(
    text: str,
    start: int,
    end: int,
    *,
    closer: str = "",
    cookie_semicolon_strict: bool = False,
    allow_post_diag_metrics: bool = False,
) -> bool:
  """True when `text[start:end]` is a bounded chain of already-redacted sibling
  sensitive HTTP headers optionally interleaved/followed by allow-listed safe
  diagnostic key=val fields."""
  if end - start > 512:
    return False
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
  trailing token falls outside the allow-list.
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
    extend_cookies: bool = True,
) -> list[tuple[int, int, str, int, int]]:
  """Collects O(n) sensitive HTTP header value spans on ``text``."""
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
  # Last scanned run of wrapped lines: (start, end, last label position).
  label_run = (0, -1, -1)

  def _later_line_labels_other_secret(line_s: int) -> bool:
    """True when the text from `line_s` on holds another sensitive header, or a
    label whose secret may follow on a later line.

    On the row path only the wrapped lines up to the next blank line or
    unindented sibling header count; `redact_diagnostic` joins all lines, so
    the whole text counts there. Each run is scanned once, so the total cost
    stays O(n)."""
    nonlocal label_run
    if not label_run[0] <= line_s < label_run[1]:
      last_label = -1
      pending_label = -1
      ln_s = line_s
      while True:
        ln_e = _line_stop(text, ln_s)
        if not text[ln_s:ln_e].isspace() and ln_s < ln_e:
          last_label = max(last_label, pending_label)
          hdr_m = _SENSITIVE_HEADER_UNBOUNDED_WRAPPED_RE.search(
              text, ln_s, ln_e
          )
          while hdr_m is not None:
            last_label = hdr_m.start()
            hdr_m = _SENSITIVE_HEADER_UNBOUNDED_WRAPPED_RE.search(
                text, hdr_m.end(), ln_e
            )
          nested_m = _NESTED_SPACED_LABEL_RE.search(text, ln_s, ln_e)
          if nested_m is not None:
            last_label = max(last_label, nested_m.start())
          last_label = max(last_label, _last_label_at_quote(text, ln_s, ln_e))
          arrow_m = _INLINE_ARROW_RE.search(text, ln_s, ln_e)
          if arrow_m is not None:
            last_label = max(last_label, arrow_m.start())
          if _line_ends_in_label(text, ln_s, ln_e):
            pending_label = ln_e
        ln_s = ln_e + (2 if text.startswith("\r\n", ln_e) else 1)
        if ln_s >= len(text) or (
            strict_row_wrap
            and (
                text[ln_s] in "\r\n"
                or _is_sibling_http_header_line(
                    text, ln_s, len(text), 0, 0, header_re
                )
            )
        ):
          break
      label_run = (line_s, ln_e + 1, last_label)
    return label_run[2] >= line_s

  # Last scanned tail: (start, end, start of its last other line).
  fixed_tail = (0, -1, -1)

  def _only_fixed_diag_lines_after(line_end: int, limit: int) -> bool:
    """True when every line after the line break at `line_end`, up to `limit`,
    is blank or holds only fixed-word diagnostic fields. Each tail is scanned
    once, so the total cost stays O(n)."""
    nonlocal fixed_tail
    if fixed_tail[1] != limit or line_end < fixed_tail[0]:
      last_other = -1
      ln_s = line_end
      while ln_s < limit:
        ln_e = min(_line_stop(text, ln_s), limit)
        if _FIXED_DIAG_OR_BLANK_LINE_RE.fullmatch(text, ln_s, ln_e) is None:
          last_other = ln_s
        ln_s = ln_e + 1
      fixed_tail = (line_end, limit, last_other)
    return fixed_tail[2] < line_end

  # Start of a request `Cookie:` header that ended a force-wrapped
  # `Set-Cookie:` span in `redact_diagnostic`; its next line stays forced.
  forced_wrap_hdr_start = -1
  while True:
    m = header_re.search(text, pos)
    if m is None:
      break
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
    ctx.advance_to(text, match_start)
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
      base_indent = cached_base_indent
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
      if hdr_stop <= start:
        pos = max(hdr_stop, after_colon)
        ctx.advance_past_value(pos)
        continue
    end = _header_value_stop(
        text,
        start,
        hdr_stop,
        closer,
        outer_closer,
        ctx.char_cache,
        ctx.http_block_eol,
    )
    unclosed_pre_sep = False
    if closer and end == hdr_stop and saved_quote_open_positions:
      if ctx.last_uni_sep_before(text, match_start) > saved_quote_open_positions[-1]:
        unclosed_pre_sep = True
    if (not closer or unclosed_pre_sep) and end > start:
      ls_at = _find_cached(text, "\u2028", start, end, ctx.char_cache)
      ps_at = _find_cached(text, "\u2029", start, end, ctx.char_cache)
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
        sep_pos = start
        while sep_pos < end:
          if ls_at != -1 and ls_at < sep_pos:
            ls_at = _find_cached(text, "\u2028", sep_pos, end, ctx.char_cache)
          if ps_at != -1 and ps_at < sep_pos:
            ps_at = _find_cached(text, "\u2029", sep_pos, end, ctx.char_cache)
          if ls_at == -1 and ps_at == -1:
            break
          uni_brk = (
              min(ls_at, ps_at)
              if (ls_at != -1 and ps_at != -1)
              else max(ls_at, ps_at)
          )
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
          if is_cookie_hdr and last_non_ws_char == "=":
            scan_pos = uni_brk + 1
            sep_pos = uni_brk + 1
            continue
          end = uni_brk
          while end > start and _is_horiz_ws(text[end - 1]):
            end -= 1
          break
    if (not closer or unclosed_pre_sep) and end > start:
      curl_hdr_at = _find_inline_curl_header_cached(
          text, start, end, ctx.char_cache
      )
      if curl_hdr_at != -1:
        end = curl_hdr_at
    rejected_scheme_wrap = False
    # Start of the first line that only the `extend_cookie_wrap` rules keep in
    # the cookie value in `redact_diagnostic`.
    extended_from = -1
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
      # Rules that mask more continuation lines than the shared wrap rules do
      # (comma-led and spaced pairs, request attribute bounds, the closed scan
      # bound). They stay off next to another sensitive header or a dangling
      # secret label, because cookie text would hide that label from the rules
      # that mask its secret. In `redact_diagnostic` they also stay off after
      # an earlier sensitive header: the text is joined into one line, and a
      # second pass masks the earlier tail only while the later one is unsafe.
      extend_cookie_wrap = bool(
          extend_cookies
          and is_cookie_hdr
          and (strict_row_wrap or not has_earlier_sens_hdr)
          and not _later_line_labels_other_secret(start)
      )
      bound_request_attrs = extend_cookie_wrap and header == "cookie"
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
      prev_follow_cred_wrap = bool(
          wrapped_empty_status_before_cred
          or (
              wrapped_empty_header
              and (
                  _is_bare_secret_label_line(text, start, end)
                  or _is_bare_auth_scheme_line(text, start, end)
              )
          )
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
      absorb_next_line_rd = False
      rd_force_rest = False
      # End of the last spaced pair kept in this cookie value.
      spaced_pair_end = -1
      spaced_pair_has_tail = False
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
            clamped_l1 = _clamp_already_redacted_header_before_safe_kv(
                text,
                start,
                l1_end_cand,
                closer=closer,
                header=header,
                line_start=hdr_line_start,
                match_start=match_start,
                open_enclosers=hdr_open_enclosers,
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
        if extend_cookie_wrap and _is_comma_led_cookie_pair_line(
            text, at_pos, line_limit, closer
        ):
          # A comma-led cookie pair (`, session=abc`, `, session= abc`)
          # continues the wrapped cookie value instead of ending the header.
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
                request_cookie=bound_request_attrs,
            )
        ):
          return True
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
        )

      def _cached_is_safe_cookie_attr_only_line(
          line_s: int, line_e: int
      ) -> bool:
        ck_sc = header == "set-cookie"
        ck_key = (line_s, line_e, ck_sc)
        cached_ck = cookie_attr_line_cache.get(ck_key)
        if cached_ck is not None:
          return cached_ck
        res_ck = _is_safe_cookie_attr_only_line(
            text, line_s, line_e, set_cookie=ck_sc
        )
        if len(cookie_attr_line_cache) < 4096:
          cookie_attr_line_cache[ck_key] = res_ck
        return res_ck

      def _is_unsafe_request_cookie_attr_lead_line(
          line_s: int, line_e: int
      ) -> bool:
        """True when a request `Cookie` continuation line starts with a
        canonical value-bounded attribute (`Max-Age=123456`,
        `SameSite=...`) whose line fails the request attribute bounds, so it
        stays inside the cookie span. Non-root `Path=` lines are handled by
        the diagnostic stop-line checks; a separate `Domain=` line keeps its
        existing line handling."""
        m_attr = _DIAG_KV_KEY_RE.match(text, line_s, min(line_e, line_s + 65))
        if (
            not bound_request_attrs
            or m_attr is None
            or m_attr.group(1) not in _CANONICAL_COOKIE_ATTR_NAMES
            or m_attr.group(1) in ("Path", "Domain")
            or text[m_attr.end() : line_e].isspace()
            or m_attr.end() >= line_e
        ):
          return False
        return not _cached_is_safe_cookie_attr_only_line(line_s, line_e)

      row_flag_tail_cache: dict[tuple[int, int], bool] = {}

      def _is_row_flag_line_with_safe_tail(line_s: int, line_e: int) -> bool:
        """True when a row-path attribute line that ends in `;`/`,` (`Secure;
        HttpOnly;`) may end the cookie value, so the status after it stays.

        A trailing delimiter normally means that the cookie list goes on. The
        line ends the value only when nothing it would keep readable can be a
        secret: the line itself, an attribute that the cookie value leaves
        open, the readable lines before it, and every line up to the next
        blank, sibling-header or log line must be safe attributes under the
        tighter request `Cookie` bounds or fixed-word diagnostic fields. Lines
        with redaction markers never qualify.
        The scan is bounded to 512 chars ahead and 1024 back and fails closed.
        `redact_diagnostic` joins lines with spaces, so a kept trailing
        delimiter would open a new segment there; it never qualifies."""
        if not strict_row_wrap:
          return False
        cached_f = row_flag_tail_cache.get((line_s, line_e))
        if cached_f is not None:
          return cached_f

        def _is_attr_line(a_s: int, a_e: int, src: str = text) -> bool:
          while a_s < a_e and (src[a_s] in ";," or _is_horiz_ws(src[a_s])):
            a_s += 1
          while a_e > a_s and (
              src[a_e - 1] in ";," or _is_horiz_ws(src[a_e - 1])
          ):
            a_e -= 1
          return (
              _is_safe_cookie_attr_only_line(src, a_s, a_e, set_cookie=False)
              and _FREE_VALUE_ATTR_RE.search(src, a_s, a_e) is None
          )

        def _tail_is_safe() -> bool:
          if not _is_attr_line(line_s, line_e):
            return False
          if line_s - end > 1024:
            return False
          prev_e = line_s
          while prev_e > end and (
              text[prev_e - 1] in ";," or _is_horiz_ws(text[prev_e - 1])
          ):
            prev_e -= 1
          if prev_e > end and text[prev_e - 1] in "\r\n":
            prev_e -= 1
          if any(
              _open_attr_outside_request_bounds(text, start, open_e) != -1
              for open_e in (end, prev_e)
          ):
            return False
          for kept in re.split(r"[\r\n]+", text[end:prev_e]):
            if (
                not _is_attr_line(0, len(kept), kept)
                and _FIXED_DIAG_OR_BLANK_LINE_RE.fullmatch(kept) is None
            ):
              return False
          pos = line_e
          scan_end = min(next_nul, line_e + 512)
          while True:
            while pos < scan_end and _is_horiz_ws(text[pos]):
              pos += 1
            if pos >= next_nul:
              return True
            if pos >= scan_end or text[pos] not in "\r\n":
              return False
            pos += 2 if text.startswith("\r\n", pos) else 1
            if (
                pos >= next_nul
                or text[pos] in "\r\n"
                or _LOG_PREFIX_LINE_RE.match(text, pos, next_nul) is not None
                or _is_sibling_http_header_line(
                    text, pos, next_nul, 0, base_indent, header_re
                )
            ):
              return True
            nl_e = min(_line_stop(text, pos), next_nul)
            if nl_e > scan_end or not (
                _is_attr_line(pos, nl_e)
                or _FIXED_DIAG_LINE_RE.fullmatch(text, pos, nl_e) is not None
            ):
              return False
            pos = nl_e

        res_f = _tail_is_safe()
        row_flag_tail_cache[(line_s, line_e)] = res_f
        return res_f

      def _is_unsafe_delimited_cookie_attr_or_flag_line(
          line_s: int, line_e: int
      ) -> bool:
        """True when `text[line_s:line_e]` starts with an optional leading
        `;`/`,` delimiter followed by a delimited cookie flag (`Secure; ...`,
        `HttpOnly, ...`, `Partitioned;\\t...`) or cookie attribute
        (`SameSite=Lax; ...`, `Domain=example.com; ...`, etc.) with non-empty
        trailing content that fails safe-attribute-only validation. Fails
        closed on >1024-byte lines in O(1) via bounded leading-segment scan."""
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
        while p_s < line_e and (text[p_s] in ";," or _is_horiz_ws(text[p_s])):
          p_s += 1
        if p_s >= line_e:
          return _store(False)
        scan_lim = min(line_e, p_s + 1024)
        delim_pos = -1
        for dp in range(p_s, scan_lim):
          if text[dp] in ";,":
            delim_pos = dp
            break
        if delim_pos == -1:
          if scan_lim >= line_e:
            return _store(False)
          x_e = line_e
          while x_e > scan_lim and _is_horiz_ws(text[x_e - 1]):
            x_e -= 1
          if x_e <= scan_lim:
            return _store(False)
          if not extend_cookie_wrap:
            return False
          # The bounded window ended before any delimiter while content
          # continues past it. Fail closed when the line opens with a cookie
          # flag padded by horizontal whitespace up to the window end
          # (`Secure` + padding + `; otp=...`) or with a known cookie
          # attribute prefix (`Domain=<over-long value>; otp=...`), since a
          # delimiter and secret may follow. Prose such as `Secure connection
          # failed ...` keeps its word after the flag and stays preserved.
          f_e = p_s
          while (
              f_e < scan_lim
              and text[f_e] != "="
              and not _is_horiz_ws(text[f_e])
          ):
            f_e += 1
          w_e = f_e
          while w_e < scan_lim and _is_horiz_ws(text[w_e]):
            w_e += 1
          lead_low = text[p_s:f_e].lower()
          if w_e >= scan_lim:
            return _store(
                lead_low in _SET_COOKIE_FLAG_ATTRS
                or lead_low in _SET_COOKIE_ATTR_SHAPES
            )
          return _store(
              text[w_e] == "=" and lead_low in _SET_COOKIE_ATTR_SHAPES
          )
        t_e = line_e
        while t_e > delim_pos + 1 and _is_horiz_ws(text[t_e - 1]):
          t_e -= 1
        if t_e <= delim_pos + 1:
          return _store(False)
        b_s = p_s
        while b_s < delim_pos and _is_horiz_ws(text[b_s]):
          b_s += 1
        b_e = delim_pos
        while b_e > b_s and _is_horiz_ws(text[b_e - 1]):
          b_e -= 1
        if b_s >= b_e:
          return _store(False)
        eq_idx = text.find("=", b_s, b_e)
        if eq_idx == -1:
          if text[b_s:b_e].lower() not in _SET_COOKIE_FLAG_ATTRS:
            return _store(False)
        else:
          name_clean = text[b_s:eq_idx].strip(" \t\r\n")
          val_clean = text[eq_idx + 1 : b_e].strip(" \t\r\n")
          if (
              not name_clean
              or not val_clean
              or name_clean.lower() not in _SET_COOKIE_ATTR_SHAPES
          ):
            return _store(False)
        if _cached_is_safe_cookie_attr_only_line(p_s, t_e):
          return _store(False)
        if _is_row_flag_line_with_safe_tail(p_s, line_e):
          return False
        if t_e - p_s <= 1024 and "[REDACTED" in text[p_s:t_e]:
          all_safe_or_red = True
          sg_s = p_s
          sg_cnt = 0
          while True:
            semi_i = text.find(";", sg_s, t_e)
            sg_e = t_e if semi_i == -1 else semi_i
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
            return _store(False)
        return _store(True)

      def _is_trailing_delim_cookie_attr_or_flag_line(
          line_s: int, line_e: int
      ) -> bool:
        """True when `text[line_s:line_e]` is a cookie flag or attribute line
        terminated by a trailing `;` or `,` (e.g. `Secure;`, `HttpOnly,`,
        `SameSite=Lax;`, `SameSite=Lax,`, `Domain=example.com;`)."""
        if line_e <= line_s:
          return False
        ck_key = (line_s, line_e, header == "set-cookie", 2)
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
        while p_s < body_e and (text[p_s] in ";," or _is_horiz_ws(text[p_s])):
          p_s += 1
        if p_s >= body_e or body_e - p_s > 1024:
          return _store(False)
        return _store(
            _is_safe_cookie_attr_only_line(text, p_s, body_e, set_cookie=True)
        )

      def _is_leading_delim_safe_cookie_attr_line(
          line_s: int, line_e: int
      ) -> bool:
        """True when `text[line_s:line_e]` starts with `;` or `,` followed by
        validated safe cookie attributes/flags (e.g. `; Path=/; HttpOnly`,
        `; Secure; HttpOnly`, `, Secure; HttpOnly`, `, Secure`)."""
        if line_e <= line_s or text[line_s] not in ";,":
          return False
        ck_key = (line_s, line_e, header == "set-cookie", 3)
        cached_l = cookie_attr_line_cache.get(ck_key)
        if cached_l is not None:
          return cached_l
        p_s = line_s
        while p_s < line_e and (text[p_s] in ";," or _is_horiz_ws(text[p_s])):
          p_s += 1
        res_l = p_s < line_e and _cached_is_safe_cookie_attr_only_line(
            p_s, line_e
        )
        if len(cookie_attr_line_cache) < 4096:
          cookie_attr_line_cache[ck_key] = res_l
        return res_l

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

      def _is_extended_wrap_line(line_s: int, line_e: int) -> bool:
        """True when only the `extend_cookie_wrap` rules may have kept the
        line in the cookie value: a comma-led pair, a spaced pair, or a
        request attribute outside its bounds."""
        while line_s < line_e and _is_horiz_ws(text[line_s]):
          line_s += 1
        p_s = line_s
        while p_s < line_e and (text[p_s] in ";," or _is_horiz_ws(text[p_s])):
          p_s += 1
        if not extend_cookie_wrap or line_s <= hdr_stop or p_s >= line_e:
          return False
        return (
            _is_comma_led_cookie_pair_line(text, line_s, line_e, closer)
            or _is_spaced_cookie_pair_at(text, p_s, line_e)
            or _is_unsafe_request_cookie_attr_lead_line(line_s, line_e)
            or (
                line_e - p_s > 1024
                and _is_unsafe_delimited_cookie_attr_or_flag_line(
                    line_s, line_e
                )
            )
            or (
                bound_request_attrs
                and _has_unsafe_request_cookie_attr_field(
                    text, line_s, min(line_e, line_s + 2048)
                )
            )
        )

      req_cookie_tail_cache: dict[int, bool] = {}

      def _req_cookie_tail_has_unsafe_attr(after_pos: int) -> bool:
        """For a request `Cookie` header, True when the run of unindented
        diagnostic-stop or cookie-attribute lines after the line ending at
        `after_pos` holds a canonical cookie attribute outside the request
        bounds (`status=200\\nPath=/billing/123456`). The run stops at a blank,
        indented, sibling-header, log or other line, is bounded to 512 chars,
        and fails closed when that bound is reached mid-run (a line that
        ends the run, such as long prose, does not count against it)."""
        if not bound_request_attrs:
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
          if (
              t_p >= next_nul
              or text[t_p] in "\r\n"
              or _is_horiz_ws(text[t_p])
              or _LOG_PREFIX_LINE_RE.match(text, t_p, next_nul) is not None
              or _is_sibling_http_header_line(
                  text, t_p, next_nul, 0, base_indent, header_re
              )
          ):
            break
          if budget_end < 0:
            budget_end = min(next_nul, t_p + 512)
          t_e = min(_line_stop(text, t_p), next_nul)
          # Classify the line from its lead inside the bounded window; a lead
          # that is cut off by the window while the line continues fails
          # closed.
          c_e = min(t_e, budget_end)
          f_p = t_p
          while f_p < c_e and (text[f_p] in ";," or _is_horiz_ws(text[f_p])):
            f_p += 1
          f_e = f_p
          while f_e < c_e and text[f_e] not in "=;," and not _is_horiz_ws(
              text[f_e]
          ):
            f_e += 1
          if f_e >= c_e and c_e < t_e:
            res_t = True
            break
          lead = text[f_p:f_e]
          if not (
              (
                  f_e < c_e
                  and text[f_e] == "="
                  and lead in _CANONICAL_COOKIE_ATTR_NAMES
              )
              or lead.lower() in _SET_COOKIE_FLAG_ATTRS
              or _match_diag_kv_prefix(text, t_p, t_e, closer)
              in _DIAG_STOP_KEYS
          ):
            break
          if t_e > budget_end:
            res_t = True
            break
          if _has_unsafe_request_cookie_attr_field(text, t_p, t_e):
            res_t = True
            break
          t_p = t_e
        req_cookie_tail_cache[after_pos] = res_t
        return res_t

      def _next_line_absorbs_on_row_pass2(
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
            res_ld = _is_row_lead_delim_cred_line(
                text,
                ob_nl,
                nl_end,
                next_nul,
                header,
                closer=closer,
                earlier_starts=earlier_starts,
                earlier_ends=earlier_ends,
                secret_tokens=cur_secrets,
                secrets_truncated=cur_trunc,
            )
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
                request_cookie=bound_request_attrs,
            )
            if res_kv or (
                header == "cookie"
                and nl_kv == "path"
                and text.startswith("Path=", ob_nl, next_nul)
                and not _cached_is_safe_cookie_attr_only_line(ob_nl, nl_end)
            ):
              return _finish(kv_key, True)
            if is_cookie_hdr and not (
                nl_kv == "path"
                and _cached_is_safe_cookie_attr_only_line(ob_nl, nl_end)
            ):
              return _finish(kv_key, _req_cookie_tail_has_unsafe_attr(nl_end))
            chain_keys.append(kv_key)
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
            # attribute line.
            chain_keys.append(dyn_key)
            cur_after = nl_end
            continue
          return _finish(dyn_key, res_dyn)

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
                request_cookie=bound_request_attrs,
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

      def _rd_inline_stop_tail_is_idempotent(
          scan_pos: int,
          line_end_pos: int,
          secret_upto: int,
          *,
          strip_list_marker: str = "",
          ignore_hdr_secrets: bool = False,
      ) -> bool:
        """True when stopping inline at `scan_pos` on `redact_diagnostic` will
        remain Pass-2 idempotent under `_is_valid_post_diag_kv_tail`."""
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
            and text.startswith("Path=", first_nl, next_nul)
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
        if bound_request_attrs and _has_unsafe_request_cookie_attr_field(
            preview, 0, len(preview)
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
            request_cookie=bound_request_attrs,
        ):
          return False
        nl_le = min(_line_stop(text, nl_cs), next_nul)
        return _rd_inline_stop_tail_is_idempotent(nl_cs, nl_le, secret_upto)

      def _starts_request_cookie_with_value(at_pos: int) -> bool:
        """True when a request `Cookie:` header with a value starts at
        `at_pos`. The value is on the same line or on the next one; an empty
        header before a blank, sibling-header or log line has none, and
        neither has a header line with only delimiters."""
        m_ck = header_re.match(text, at_pos, next_nul)
        if m_ck is None or m_ck.group(1).lower() != "cookie":
          return False
        v_s = m_ck.end()
        while v_s < next_nul and _is_horiz_ws(text[v_s]):
          v_s += 1
        if v_s >= next_nul or text[v_s] not in "\r\n":
          return bool(text[v_s : _line_stop(text, v_s)].strip(" \t;,"))
        v_ls = v_s + (2 if text.startswith("\r\n", v_s) else 1)
        v_s = v_ls
        while v_s < next_nul and _is_horiz_ws(text[v_s]):
          v_s += 1
        return (
            v_s < next_nul
            and text[v_s] not in "\r\n"
            and _LOG_PREFIX_LINE_RE.match(text, v_s, next_nul) is None
            and not _is_sibling_http_header_line(
                text, v_s, next_nul, v_s - v_ls, base_indent, header_re
            )
        )

      def _next_line_starts_sensitive_header(line_end: int) -> bool:
        """True when the line after the line break at `line_end` starts with
        a sensitive header, which its own rules mask."""
        nl_s = line_end + (2 if text.startswith("\r\n", line_end) else 1)
        while nl_s < next_nul and _is_horiz_ws(text[nl_s]):
          nl_s += 1
        return header_re.match(text, nl_s, next_nul) is not None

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
            and text[fl_e] not in ";,"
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
        if is_cookie_hdr and not strict_row_wrap:
          if extended_from == -1 and _is_extended_wrap_line(
              cur_line_start, cur_line_end
          ):
            extended_from = cur_line_start
          if match_start == forced_wrap_hdr_start:
            # The wrap of an earlier `Set-Cookie:` header goes on in this
            # header, so only status fields after it stay readable.
            if not _only_fixed_diag_lines_after(cur_hdr_stop, next_nul):
              absorb_next_line_rd = True
          elif (
              rd_force_rest or extended_from == cur_line_start
          ) and not (
              _only_fixed_diag_lines_after(cur_hdr_stop, next_nul)
              or _next_line_starts_sensitive_header(cur_hdr_stop)
          ):
            # With the last line masked, a second pass reads the joined lines
            # after it as finished text, so what that line would have hidden
            # there is masked now.
            rd_force_rest = True
            absorb_next_line_rd = True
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
                    request_cookie=bound_request_attrs,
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
          if is_cookie_hdr and text[content_start] == ";":
            after_semi = content_start + 1
            while after_semi < next_line_end and _is_horiz_ws(text[after_semi]):
              after_semi += 1
            if after_semi < next_line_end:
              if (
                  _match_diag_kv_prefix(
                      text, after_semi, next_line_end, closer
                  )
                  is not None
              ):
                is_cookie_lead_semi_kv = True
              elif extend_cookie_wrap and _is_spaced_cookie_pair_at(
                  text, after_semi, next_line_end
              ):
                is_cookie_lead_semi_kv = True
              elif header == "set-cookie":
                f_end = after_semi
                while (
                    f_end < next_line_end
                    and not _is_horiz_ws(text[f_end])
                    and text[f_end] not in ";,"
                ):
                  f_end += 1
                if text[after_semi:f_end].lower() in _SET_COOKIE_FLAG_ATTRS:
                  is_cookie_lead_semi_kv = True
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
                  or _is_unsafe_request_cookie_attr_lead_line(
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
                      )
                      and _next_line_absorbs_on_row_pass2(next_line_end, end)
                  )
              )
          )
          if (
              not is_cookie_lead_semi_kv
              and not is_cookie_arrow_comma_flag_cont
              and not is_lead_delim_unsafe_diag
              and not has_unsafe_diag_tail_row
              and not is_unsafe_after_row_diag_stop
              and not secret_label_echo_line
              and not is_standalone_arrow_line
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
        if not strict_row_wrap and not cur_absorb_next_line_rd:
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
        if not strict_row_wrap and not cur_absorb_next_line_rd:
          if (
              is_standalone_unmatched_closer_rd
              and not _next_line_is_safe_rd_diag_stop(cur_next_ln_end, end)
          ) or (
              is_cookie_arrow_comma_prev
              and header_re.match(text, content_start, next_nul) is None
              and not _next_line_is_safe_rd_diag_stop(cur_hdr_stop, end)
          ):
            cur_absorb_next_line_rd = True
        rd_force_absorb_line = bool(
            (cur_absorb_next_line_rd or is_bare_eof_sens_hdr)
            and not strict_row_wrap
        )
        if not (
            rd_force_absorb_line
            or absorb_status_line_before_cred
            or next_indent > base_indent
            or ends_with_delim
            or auth_scheme_only
            or secret_label_cont
            or is_yaml_list_cont
        ):
          kv_cand = _match_diag_kv_prefix(
              text, content_start, next_nul, closer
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
                  # An out-of-bounds request attribute line stays in the
                  # cookie value whatever character its value ends with
                  # (non-ASCII digits, punctuation), so the next line is
                  # judged as after any other wrapped value.
                  or _is_unsafe_request_cookie_attr_lead_line(
                      cur_line_start, prev_trim_end
                  )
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
                                      request_cookie=bound_request_attrs,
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
                                  or _is_unsafe_request_cookie_attr_lead_line(
                                      content_start, cur_next_ln_end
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
                                      )
                                      and _next_line_absorbs_on_row_pass2(
                                          cur_next_ln_end, end
                                      )
                                  )
                              )
                          )
                          or (
                              header == "cookie"
                              and text[content_start] == ","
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
                (
                    prev_line_len >= 72
                    # The markers put into a spaced pair's line can push it
                    # past 72 columns on a second pass, so it counts as full.
                    or (strict_row_wrap and prev_trim_end == spaced_pair_end)
                )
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
        if rd_force_absorb_line:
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
            and header == "set-cookie"
            and not has_earlier_sens_hdr
            and _starts_request_cookie_with_value(content_start)
        ):
          # A request `Cookie:` header after a wrapped `Set-Cookie:` ends
          # this span so it is parsed on its own with the stricter request
          # attribute rules instead of inheriting the response rules. The
          # forced wrap goes on in that header, so the lines after it stay
          # masked as they would in this span.
          forced_wrap_hdr_start = content_start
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
                      request_cookie=bound_request_attrs,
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
                      and text.startswith("Path=", content_start, next_nul)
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
                      request_cookie=bound_request_attrs,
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
              if not _next_line_absorbs_on_row_pass2(cur_next_ln_end, end):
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
          kv_key = (
              _match_diag_kv_prefix(text, content_start, next_nul, closer)
              if mid_value_wrap
              else None
          )
          if kv_key in _DIAG_STOP_KEYS and not (
              header == "cookie"
              and kv_key == "path"
              and (is_cookie_arrow_comma_prev or cur_after_follow_cred)
              and text.startswith("Path=", content_start, next_nul)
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
                request_cookie=bound_request_attrs,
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
            elif (
                not strict_row_wrap
                and bound_request_attrs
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
                )
            ):
              # Only the request attribute bounds reject this stop line
              # (`status=200 Path=/billing/123456`). It is absorbed, and the
              # next line is absorbed too unless it is a diagnostic field that
              # survives a second pass, as for other wrapped stop lines.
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
                _is_unsafe_request_cookie_attr_lead_line(
                    content_start, cur_next_ln_end
                )
                or (
                    cur_after_follow_cred
                    and (
                        is_sensitive_key(kv_key)
                        or kv_key in _ROW_SHORT_SECRET_LABELS
                    )
                )
                or (
                    (
                        (
                            (
                                strict_row_wrap
                                or (
                                    header == "cookie"
                                    and kv_key == "path"
                                    and text.startswith(
                                        "Path=", content_start, next_nul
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
              if _is_unsafe_request_cookie_attr_lead_line(
                  content_start, cur_next_ln_end
              ):
                # Like a safe attribute line, an absorbed out-of-bounds
                # attribute line carries a following line that a second pass
                # would absorb, whatever character the attribute value ends
                # with (for example non-ASCII digits).
                cur_after_follow_cred = True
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
          if nxt_kv not in _DIAG_STOP_KEYS or (
              is_cookie_hdr
              and nxt_kv == "path"
              and text.startswith("Path=", ob_nl, next_nul)
          ):
            return False
          if not (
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
                  request_cookie=bound_request_attrs,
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
              if p2_nl < next_nul and text.startswith("Path=", p2_nl, next_nul):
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
        if mid_value_wrap:
          # Same-indent or de-indented continuation after a mid-token line
          # break (e.g. a 79-column wrapped bearer/API/cookie token): consume
          # contiguous wrapped fragments while stopping on trailing prose.
          can_continue_params = bool(
              cont_delims and (is_cookie_hdr or _is_param_auth())
          )
          if leading_cookie_delim:
            scan_p = content_start
            while scan_p < next_end and (
                text[scan_p] in cont_delims or _is_horiz_ws(text[scan_p])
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
                  and tok_end > content_start
                  and text[tok_end - 1] == "="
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
                  if not strict_row_wrap and not _only_fixed_diag_lines_after(
                      next_hdr_stop, next_nul
                  ):
                    absorb_next_line_rd = True
                  continue
                break
              else:
                end = tok_end
                break
        elif ends_with_delim and wrapped_delim_eol and is_cookie_hdr:
          if (
              header == "cookie"
              and "," in text[content_start:next_end]
              and _is_unsafe_delimited_cookie_attr_or_flag_line(
                  content_start, next_end
              )
          ):
            cur_after_follow_cred = True
            if not strict_row_wrap:
              cur_absorb_next_line_rd = True
          else:
            continues_param_list = True
            param_scan_start = content_start
            param_init_end = content_start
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
          ends_with_spaced_pair = False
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
          while scan < next_end:
            while scan < next_end and _is_horiz_ws(text[scan]):
              scan += 1
            if scan >= next_end:
              break
            if (
                last_tok_end > content_start
                or leading_cookie_delim
                or (ends_with_delim and wrapped_delim_eol)
            ):
              tok_kv = _match_diag_kv_prefix(text, scan, next_end, closer)
              prev_ended_with_delim = False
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
                )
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
                ):
                  break
                if is_cookie_hdr:
                  last_tok_end = next_end
                  scan = next_end
                  break
                saw_unsafe_diag_stop = True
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

                  def _resolve_param_list_stop(from_pos: int) -> None:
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
                    ):
                      last_tok_end = next_end
                      scan = next_end
                    else:
                      safe_stop_e = _find_safe_diag_stop_end(from_pos)
                      if safe_stop_e != -1:
                        last_tok_end = safe_stop_e
                        if safe_stop_e == next_end:
                          scan = next_end

                  if tok_kv is not None:
                    if is_cookie_hdr and not prev_ended_with_delim:
                      _resolve_param_list_stop(scan)
                      break
                    if header == "set-cookie" and tok_kv == "expires":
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
                    if prev_ended_with_delim and text[scan] in cont_delims:
                      scan += 1
                      last_tok_end = scan
                      expires_date_tokens = 0
                      continue
                    if (
                        extend_cookie_wrap
                        and prev_ended_with_delim
                        and _is_spaced_cookie_pair_at(text, scan, next_end)
                    ):
                      # A delimited `name= value` pair keeps its spaced value
                      # and the rest of its line inside the cookie span
                      # instead of ending it at `name=`.
                      pair_s = scan
                      scan = next_end
                      while _is_horiz_ws(text[scan - 1]):
                        scan -= 1
                      last_tok_end = scan
                      expires_date_tokens = 0
                      ends_with_spaced_pair = scan == next_end
                      spaced_pair_end = scan
                      if strict_row_wrap:
                        # `name= value` with more text after it on the line.
                        spaced_pair_has_tail = spaced_pair_has_tail or (
                            _SPACED_PAIR_ONLY_RE.fullmatch(
                                text, pair_s, next_end
                            )
                            is None
                        )
                      elif extended_from == -1:
                        extended_from = content_start
                      if (
                          not strict_row_wrap
                          and scan == next_hdr_stop
                          and not _only_fixed_diag_lines_after(
                              next_hdr_stop, next_nul
                          )
                      ):
                        absorb_next_line_rd = True
                        rd_force_rest = True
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
                    elif header != "set-cookie":
                      _resolve_param_list_stop(scan)
                      break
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
                      _resolve_param_list_stop(scan)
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
                    request_cookie=bound_request_attrs,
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
          if (
              continues_param_list
              and is_cookie_hdr
              and not ends_with_spaced_pair
          ):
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
            not strict_row_wrap
            and header == "cookie"
            and "," in text[content_start:next_end]
            and _is_unsafe_delimited_cookie_attr_or_flag_line(
                content_start, next_end
            )
        ):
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

      def _mask_rest(pos: int) -> None:
        """Masks the text from `pos` to the end of the wrapped block, except
        for trailing status fields. Text that only the extended rules mask no
        longer makes a second pass mask what follows it."""
        rest_e = ln_s = pos
        while True:
          ln_e = min(_line_stop(text, ln_s), next_nul)
          if (
              _FIXED_DIAG_OR_BLANK_LINE_RE.fullmatch(text, ln_s, ln_e) is None
          ):
            rest_e = ln_e
          ln_s = ln_e + (2 if text.startswith("\r\n", ln_e) else 1)
          if (
              ln_s >= next_nul
              or text[ln_s] in "\r\n"
              or _next_line_starts_sensitive_header(ln_e)
              or strict_row_wrap
              and (
                  _LOG_PREFIX_LINE_RE.match(text, ln_s, next_nul) is not None
                  or _is_sibling_http_header_line(
                      text, ln_s, next_nul, 0, base_indent, header_re
                  )
              )
          ):
            break
        while pos < rest_e and (text[pos] in "\r\n" or _is_horiz_ws(text[pos])):
          pos += 1
        if closer:
          q = text.find(closer, pos, rest_e)
          if q != -1:
            rest_e = q
            while rest_e > pos and (
                text[rest_e - 1] in ";," or _is_horiz_ws(text[rest_e - 1])
            ):
              rest_e -= 1
        if pos < rest_e:
          spans.append((pos, rest_e, REDACTED, 1, 2))

      if spaced_pair_has_tail:
        _mask_rest(end)
      if is_cookie_hdr and not strict_row_wrap and end > hdr_stop:
        lst_e = min(_line_stop(text, end), next_nul)
        lst_s = 1 + max(
            text.rfind("\n", hdr_stop, end), text.rfind("\r", hdr_stop, end)
        )
        if end < lst_e and _is_extended_wrap_line(lst_s, lst_e):
          # The value ends inside a line that only the extended rules keep.
          if extended_from == -1:
            extended_from = lst_s
          _mask_rest(end)
      if extended_from != -1:
        # From such a line on, an attribute stays readable only within the
        # request bounds.
        ext_e = min(_line_stop(text, end), next_nul)
        attr_m = _COOKIE_ATTR_FIELD_RE.search(text, extended_from, ext_e)
        while attr_m is not None:
          fld_e = text.find(";", attr_m.end(), ext_e)
          fld_e = ext_e if fld_e == -1 else fld_e
          val_e = fld_e
          while text[val_e - 1] == "," or _is_horiz_ws(text[val_e - 1]):
            val_e -= 1
          if not _is_safe_cookie_attr_only_line(
              text, attr_m.start(), val_e, set_cookie=False
          ):
            _mask_rest(attr_m.end())
            break
          attr_m = _COOKIE_ATTR_FIELD_RE.search(text, fld_e, ext_e)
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
        )
    pos = end
    ctx.advance_past_value(end)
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
    value = text[start:core_end]
    if header == "set-cookie" and forced_wrap_hdr_start >= end:
      # The request `Cookie:` header that ended this span leaves the last
      # attribute open; it stays readable only within the request bounds.
      open_val_s = _open_attr_outside_request_bounds(text, start, core_end)
      if open_val_s != -1:
        spans.append((open_val_s, core_end, REDACTED, 1, 2))
    if header in ("cookie", "set-cookie") and not same_quote_open:
      prev_spans_len = len(spans)
      _collect_cookie_list_spans(
          text,
          start,
          core_end,
          header == "set-cookie",
          intervals,
          earlier_cursor,
          spans,
      )
      for sp_i in range(prev_spans_len, len(spans)):
        ctx.skip_encloser_span(text, spans[sp_i][0], spans[sp_i][1])
    else:
      val_stripped = _strip_horiz_ws(value)
      if val_stripped and not _is_already_redacted_val(val_stripped):
        # Keep "Bearer " / "Basic " scheme prefixes intact when the entire header
        # value is a single Bearer/Basic token (already covered by _BEARER_BASIC_RE)
        # or a bare scheme keyword with no credential after it (unless followed by
        # a rejected diagnostic line in redact_diagnostic, where Pass 2 would
        # otherwise merge the bare scheme with line 2).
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
    if escaped_bs >= 3 and _closes_shallower_quote(bs_cnt, escaped_bs):
      # JSON in JSON: a quote at a lower depth ends the string that holds
      # an unclosed value, so the fields after that string stay.
      return val_start, bs_start, q + 1, False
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
  escaped ``\\"k\\": \\"v\\"``, and ``\\\\\\"v\\\\\\"`` of JSON in JSON at
  ``escaped_bs`` 3), mixed-escape ``repr()`` strings where key and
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
  if (
      escaped_bs == 3
      and quote_pos + 3 < stop
      and text.startswith("\\\\\\", quote_pos)
      and text[quote_pos + 3] in ('"', "'")
  ):
    return text[quote_pos + 3], 3, quote_pos
  return None


def _match_mapping_list_item_opener(
    text: str, pos: int, stop: int, tried_bs: int
) -> tuple[str, int, int] | None:
  """Matches a list item's quote at another escape depth than ``tried_bs``.

  Items of a list inside a string need not share one depth: ``[null,
  \\"k1\\"]``, ``['ok', \\"k2\\"]``, or JSON in JSON with ``\\\\\\"k3\\\\\\"``.
  Tries the other of the raw and once-escaped depths, then three
  backslashes. Returns ``(quote_char, val_bs, quote_open)`` or None.
  """
  opener = _match_mapping_val_opener(text, pos, stop, 1 - tried_bs)
  if opener is not None:
    return opener
  if (
      pos + 3 < stop
      and text.startswith("\\\\\\", pos)
      and text[pos + 3] in ('"', "'")
  ):
    return text[pos + 3], 3, pos
  return None


def _continues_yaml_single_quote(
    text: str, pos: int, stop: int, escaped_bs: int, outer_quote: str
) -> bool:
  """True when a YAML ``''`` starts at ``pos``, right after a closing quote.

  YAML writes a quote inside a single-quoted scalar as ``''``. A Python
  repr that escapes its own single quotes writes that pair as ``\\'\\'``.
  """
  if pos >= stop:
    return False
  if escaped_bs == 0:
    return outer_quote != "'" and text[pos] == "'"
  return escaped_bs == 1 and text.startswith("\\'", pos, stop)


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


# Lower-cased header names that _collect_mapping_header_spans and the
# sensitive-header pass already redact (keeping cookie names readable).
_MAPPING_HEADER_NAME_SET: frozenset[str] = frozenset(
    name.lower() for name in _MAPPING_HEADER_NAMES.split("|")
)
# An unquoted mapping scalar ends at whitespace, a quote, or a delimiter. `#`
# is not listed: a YAML comment needs whitespace before it, so `abc#def` stays
# one scalar.
_MAPPING_SCALAR_STOP_CHARS = frozenset(" \t\r\n\"'`,;)}]")
_MAPPING_SCALAR_BAD_FIRST = frozenset("{[(|>\"'`&*!#%@,")
_MAPPING_SCALAR_END_CHARS = frozenset("#,}];")
_MAPPING_SCALAR_CLOSERS = {"(": ")", "[": "]", "{": "}"}


def _backslash_run_end(text: str, pos: int, stop: int) -> int:
  """Returns where the run of backslashes that starts at ``pos`` ends."""
  while pos < stop and text[pos] == "\\":
    pos += 1
  return pos


def _has_mapping_key_anchor(text: str, key_start: int, floor: int) -> bool:
  """True when a mapping key starts a line, a flow entry, or a list item.

  Walks back from ``key_start`` (never past ``floor``) over horizontal
  whitespace and one optional YAML ``- `` marker, then needs the text start,
  a CR/LF or tab (raw or escaped), ``{``, or ``,``. Prose such as "enter
  your password: x" has no such anchor.
  """
  j = key_start
  while j > floor and _is_horiz_ws(text[j - 1]):
    j -= 1
    if text[j] == "\t":
      return True
  if j < key_start and j > floor and text[j - 1] == "-":
    j -= 1
    while j > floor and _is_horiz_ws(text[j - 1]):
      j -= 1
      if text[j] == "\t":
        return True
  if j == 0:
    return True
  ch = text[j - 1]
  if ch in "\r\n{,":
    return True
  return ch in "rnt" and j >= 2 and text[j - 2] == "\\"


def _mapping_key_opens_string(
    text: str,
    key_open: int,
    floor: int,
    stack: list[str],
    open_positions: list[int],
) -> bool:
  """True when a mapping key is the first word of its enclosing string.

  YAML text inside a JSON string (``"password: x\\nhost: y"``) starts right
  after the string's opening quote, the top frame of ``stack``.
  """
  if not stack or len(open_positions) != len(stack):
    return False
  j = key_open
  while j > floor and _is_horiz_ws(text[j - 1]):
    j -= 1
  if j < key_open and j > floor and text[j - 1] == "-":
    # A YAML list item: "- db_password: x".
    j -= 1
    while j > floor and _is_horiz_ws(text[j - 1]):
      j -= 1
  return open_positions[-1] + len(stack[-1]) == j


def _scan_mapping_plain_scalar(text: str, start: int, stop: int) -> int:
  """Returns the end of a one-word unquoted scalar at ``start``, else -1.

  The scalar ends at whitespace, a quote, ``,``, ``;``, an unmatched closing
  bracket, or an escaped break, tab, or quote. The run of backslashes of an
  escaped break, tab, or quote stays whole after the scalar, however deep
  the JSON in JSON (``\\n``, ``\\\\n``, ``\\\\\\\\n``, ``\\\\\\\\\\\\\\\"``), so
  a scalar never holds part of the escape of a quote. Brackets opened
  inside it must close inside it, so code such as ``Optional[str]`` is
  never cut in half.
  """
  closers: list[str] = []
  i = start
  while i < stop:
    ch = text[i]
    if ch in _MAPPING_SCALAR_STOP_CHARS:
      if closers and ch == closers[-1]:
        closers.pop()
        i += 1
        continue
      break
    if ch == "\\":
      j = _backslash_run_end(text, i, stop)
      if j < stop and text[j] in "rnt\"'":
        break
      i = j
      continue
    closer = _MAPPING_SCALAR_CLOSERS.get(ch)
    if closer is not None:
      closers.append(closer)
    i += 1
  return -1 if closers or i == start else i


def _mapping_key_tab_anchored(text: str, key_start: int, floor: int) -> bool:
  """True when a raw or escaped tab sets off a mapping key, as in TSV.

  Walks back like _has_mapping_key_anchor, over horizontal whitespace and
  one optional YAML ``- `` marker, never past ``floor``.
  """
  j = key_start
  while j > floor and _is_horiz_ws(text[j - 1]):
    j -= 1
    if text[j] == "\t":
      return True
  if j < key_start and j > floor and text[j - 1] == "-":
    j -= 1
    while j > floor and _is_horiz_ws(text[j - 1]):
      j -= 1
      if text[j] == "\t":
        return True
  return j >= 2 and text[j - 1] == "t" and text[j - 2] == "\\"


def _mapping_key_line_start(text: str, key_start: int, floor: int) -> bool:
  """True when a mapping key starts a line, as the first column of TSV.

  Walks back like _has_mapping_key_anchor, over horizontal whitespace and
  one optional YAML ``- `` marker, never past ``floor``. The key starts a
  line at the start of the text or after a raw or escaped CR or LF.
  """
  j = key_start
  while j > floor and _is_horiz_ws(text[j - 1]):
    j -= 1
  if j < key_start and j > floor and text[j - 1] == "-":
    j -= 1
    while j > floor and _is_horiz_ws(text[j - 1]):
      j -= 1
  if j == 0:
    return True
  ch = text[j - 1]
  if ch in "\r\n":
    return True
  return ch in "rn" and j >= 2 and text[j - 2] == "\\"


def _mapping_scalar_ends(
    text: str, end: int, stop: int, enclosing: str, tab_ends: bool = False
) -> bool:
  """True when only whitespace sits between ``end`` and the scalar's end.

  The scalar may end the line (raw or escaped break), the NUL-bounded
  record, a flow entry (``,`` ``}`` ``]`` ``;``), start a comment (``#``),
  or close the string that encloses the mapping (``enclosing`` is the top
  quote frame there). Multi-word prose ("Password: please reset") fails.
  With ``tab_ends`` (a key set off by a tab), a raw or escaped tab ends the
  scalar too, as the next column of a TSV line. An escaped break or tab may
  have a run of backslashes of any length.
  """
  i = end
  while i < stop:
    ch = text[i]
    if ch == "\t" and tab_ends:
      return True
    if _is_horiz_ws(ch):
      i += 1
      continue
    if ch != "\\":
      break
    j = _backslash_run_end(text, i, stop)
    if j >= stop or text[j] != "t":
      break
    if tab_ends:
      return True
    i = j + 1
  if i >= stop:
    return True
  ch = text[i]
  if ch in _MAPPING_SCALAR_END_CHARS:
    return True
  if ch == "\\":
    j = _backslash_run_end(text, i, stop)
    if j < stop and text[j] in "rn":
      return True
  if not enclosing:
    return False
  if enclosing in ('"', "'", "`"):
    return ch == enclosing
  if enclosing.endswith('\\"'):
    closer = enclosing
    return text.startswith(closer, i, stop) and (
        i + len(closer) >= stop or text[i + len(closer)] != '"'
    )
  return False


def _mapping_outer_quote(
    text: str,
    stack: list[str],
    open_positions: list[int],
    escaped_bs: int,
    inner_quote: str,
    opener_cache: dict[int, bool],
) -> tuple[str, bool]:
  """Returns ``(outer_quote, raw_outer)`` of the string enclosing an entry.

  Mirrors the enclosing-string rules of _collect_mapping_header_spans.
  """
  if not stack:
    return "", False
  top = stack[-1]
  if top in ('"', "'", "`"):
    if escaped_bs == 1:
      return top, False
    if top != inner_quote and open_positions:
      open_idx = open_positions[-1]
      is_opener = opener_cache.get(open_idx)
      if is_opener is None:
        is_opener = _is_mapping_outer_opener(text, open_idx)
        opener_cache[open_idx] = is_opener
      if is_opener:
        return top, _is_raw_py_string_open(text, open_idx)
    return "", False
  if top.endswith('\\"') and escaped_bs == 1:
    return '"', False
  return "", False


def _outer_quote_in_value(
    text: str,
    val_start: int,
    val_end: int,
    closed: bool,
    stop: int,
    stack: list[str],
    opened: int,
    memo: dict[tuple[int, int, int, bool], bool],
) -> int:
  """Returns the double quote that ends the string around a value in plain single
  quotes, when the value took it in, or -1.

  Escaped quotes open the innermost string in ``stack``, and the value has no
  closing quote there (``{"c": "host=\\"; api_key: 'v", "k": 1}``). It then ends in
  the quote of a string further out, in an apostrophe (``"k": "it's"``), or not at
  all. The value ends at ``val_end``, and ``closed`` tells whether a quote closes it.
  A closed value ends only in the quote of a string further out, as it may hold
  escaped quotes itself (``api_key: 'v\\", v'``). A quote that opens the value of
  another secret ends no string. ``opened`` and ``memo`` are those of _quote_opens.
  """
  depth = len(stack[-1]) - 1
  first = -1
  q = text.find('"', val_start, val_end)
  while q != -1:
    level = _quote_open_bs_level(_leading_backslashes(text, q))
    if (
        level <= depth
        and "\\" * level + '"' in stack
        and (
            _is_mapping_outer_closer(text, q, stop, '"')
            or _match_json_string_end(text, q, stop) is not None
        )
        and not (
            _follows_secret_key(text, val_start, q - _leading_backslashes(text, q))
            and _opens_value(text, q, opened, stop, memo)
        )
    ):
      if first == -1:
        first = q
      if level < depth:
        return first
    q = text.find('"', q + 1, val_end)
  return first if not closed else -1


def _is_mapping_status_word(val: str) -> bool:
  """True for a one-word status predicate (`TOKEN: OK`, `token: expired`).

  Uses the words and letter-case rule of all-caps secret label lines, so
  bare nouns such as `API_KEY: vault` or `password: Hunter` stay secrets.
  Sentence punctuation after the word (`Token: expired.`) is ignored.
  """
  val = val.rstrip(".!?")
  if not val:
    return False
  if not (
      val.islower()
      or val.isupper()
      or (val[:1].isupper() and (len(val) == 1 or val[1:].islower()))
  ):
    return False
  low = val.lower()
  return low in _ROW_COLON_LABEL_STATUS_WORDS or low in _ROW_PROSE_HYPHEN_WORDS


def _emit_mapping_secret_value(
    text: str,
    val_start: int,
    val_end: int,
    out_spans: list[tuple[int, int, str, int, int]],
) -> None:
  """Emits one span for a non-empty value that is not already redacted."""
  if val_start >= val_end:
    return
  val = _strip_horiz_ws(text[val_start:val_end])
  if not val or _is_already_redacted_val(val):
    return
  out_spans.append((val_start, val_end, REDACTED, 1, 2))


def _next_entry_after_value(
    text: str,
    val_start: int,
    val_end: int,
    next_pos: int,
    stop: int,
    cursor: list[int],
    memo: dict[tuple[int, int, int, bool], bool],
) -> tuple[int, int] | None:
  """Finds the next entry at the quote that stopped a mapping value.

  _scan_mapping_quoted_value stopped at a quote at ``next_pos - 1`` when
  ``val_end < next_pos``: the value's own closing quote or the closing
  quote of a string around it. When that quote opens the value of the next
  entry instead (see _next_entry_before_quote), returns where the key of
  that entry starts and where the value ends, else None. ``cursor`` and ``memo``
  are those of _next_entry_before_quote.
  """
  if val_end >= next_pos:
    return None
  close_at = next_pos - 1
  run_start = close_at
  while run_start > val_start and text[run_start - 1] == "\\":
    run_start -= 1
  return _next_entry_before_quote(
      text, val_start, run_start, close_at, stop, cursor=cursor, memo=memo
  )


def _shell_escaped_mapping_value(
    text: str,
    val_open: int,
    stop: int,
    quote_stack: list[str],
    cursor: list[int],
    memo: dict[tuple[int, int, int, bool], bool],
) -> tuple[int, int, int] | None:
  """Scans a mapping value that opens with a quote after escaped backslashes.

  JSON never escapes a single quote, so an even run of backslashes before one at
  ``val_open`` is a shell escape in a JSON string (``token: \\\\'v`` for
  ``token: \\'v``, see _is_shell_escape). A double quote may come after an
  escaped backslash too (``token: \\\\"v``) when it opens a value (see
  _opens_value). Such a value runs as the same value after ``key=`` does
  (see _scan_escaped_quote_assign_end), and a double quote ends one in
  single quotes only when it closes a string open around the key, as
  ``quote_stack`` holds them. ``cursor`` and ``memo`` are those of
  _next_entry_before_quote. Returns where the value's text starts, where it
  ends, before its own closing quote when it has one, so that quote stays
  with the opening one, and where the scan goes on. Returns None for any
  other value.
  """
  run_end = val_open
  limit = min(stop, val_open + _MAX_QUOTE_ESCAPE + 1)
  while run_end < limit and text[run_end] == "\\":
    run_end += 1
  run = run_end - val_open
  quote = text[run_end : run_end + 1]
  if run in (0, 1, 3, 7) or run_end >= stop or quote not in "'\"":
    return None
  level = run
  if quote == '"':
    level = _quote_open_bs_level(run)
    opened = _open_dq_levels(text, cursor, val_open)
    if not _opens_value(text, run_end, opened, stop, memo):
      return None
  elif not _is_shell_escape(run):
    return None
  open_levels = 0
  for frame in quote_stack:
    # ", \", \\\", and so on: the bit of a string is its quote's length.
    if frame[-1] == '"' and len(frame) in (1, 2, 4, 8):
      open_levels |= len(frame)
  body = run_end + 1
  end = _scan_escaped_quote_assign_end(
      text,
      body,
      level,
      quote,
      stop,
      open_levels=open_levels,
      cursor=cursor,
      memo=memo,
  )
  if end - 1 - level >= body and text[end - 1] == quote:
    k = end - 1
    while k > body and text[k - 1] == "\\":
      k -= 1
    if end - 1 - k == run:
      return body, k, end
    if _matches_bs_quote_count(end - 1 - k, level):
      return body, end - 1 - level, end
  return body, end, end


# What comes between two strings of JSON, with the quotes around it, when the second one
# starts with a word (`"x", "y"`). The JSON may be a string itself (`\"x\", \"y\"`). A
# number ends at its last digit, so there is only one way to read a run of digits.
_JSON_GAP_SPACE = r"(?:\s|\\+[nrt])*"
_JSON_GAP_ATOM = (
    r"(?:[\[{}\],:]|-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?(?![0-9])"
    r"|true\b|false\b|null\b)"
)
_JSON_GAP_RE = re.compile(
    rf'(\\*)"{_JSON_GAP_SPACE}(?:[\]}}]{_JSON_GAP_SPACE})*,'
    rf'(?:{_JSON_GAP_SPACE}{_JSON_GAP_ATOM})*{_JSON_GAP_SPACE}\1"(?=\w)'
)
_WRAPPED_CRED_KEY_RE = re.compile(
    r"(\\*)(['\"])[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\1\2[ \t]*:"
)


def _collect_mapping_secret_spans(
    text: str,
    prior_intervals: list[tuple[int, int]] | None = None,
    nul_bounds: tuple[int, ...] = (),
    boundaries: frozenset[int] = frozenset(),
    *,
    allow_wrapped_colon: bool = False,
) -> list[tuple[int, int, str, int, int]]:
  """Collects O(n) spans for secret values of free-text mapping entries.

  Handles quoted keys (JSON, Python dict reprs, escaped JSON-in-JSON) with
  quoted, list/tuple, or one-word values, and unquoted YAML or flow keys
  (``api_key: "..."``, ``client_secret: raw``). Keys must pass
  _is_mapping_secret_key, so metadata keys keep their values; unquoted
  values also need a line-start/``{``/``,`` anchor before the key and must
  end the entry, so prose such as "Password: please reset" stays readable.
  Colons inside ``prior_intervals`` (spans redacted by earlier passes, such
  as HTTP headers) are skipped. Forward scans never overlap, and each
  backward walk stops at the previous colon or after 64 characters.
  """
  if ":" not in text:
    return []
  spans: list[tuple[int, int, str, int, int]] = []
  intervals = prior_intervals or []
  n_intervals = len(intervals)
  p_idx = 0
  n_nul = len(nul_bounds)
  nul_idx = 0
  quote_pos = 0
  quote_stack: list[str] = []
  quote_open_pos: list[int] = []
  outer_opener_cache: dict[int, bool] = {}
  dq_cursor = [0, 0, 0, 0, 0]
  last_cursor = [0, 0, 0, 0, 0]
  last_line = [0, -1]
  pair_memo: dict[tuple[int, int, int, bool], bool] = {}
  q_int_idx = 0
  cached_line_stop = -1
  n = len(text)
  floor = 0
  pos = 0
  while pos < n:
    colon = text.find(":", pos)
    if colon == -1:
      break
    lo = floor
    floor = colon + 1
    pos = colon + 1
    while p_idx < n_intervals and intervals[p_idx][1] <= colon:
      p_idx += 1
    if p_idx < n_intervals and intervals[p_idx][0] <= colon:
      floor = pos = max(pos, intervals[p_idx][1])
      continue
    if p_idx > 0 and intervals[p_idx - 1][1] > lo:
      lo = intervals[p_idx - 1][1]

    key_close = colon
    while key_close > lo and _is_horiz_ws(text[key_close - 1]):
      key_close -= 1
    if allow_wrapped_colon and key_close > lo and text[key_close - 1] in "\r\n":
      k = key_close - 1
      if text[k] == "\n" and k > lo and text[k - 1] == "\r":
        k -= 1
      while k > lo and _is_horiz_ws(text[k - 1]):
        k -= 1
      if k > lo and text[k - 1] in ('"', "'"):
        key_close = k
    if key_close <= lo:
      continue
    last = text[key_close - 1]
    if last in ('"', "'"):
      # Quoted key: "name", 'name', escaped \"name\", or \\\"name\\\" of
      # JSON in JSON.
      close_q = key_close - 1
      escaped_bs = 0
      while (
          escaped_bs < 4
          and close_q - escaped_bs > lo
          and text[close_q - escaped_bs - 1] == "\\"
      ):
        escaped_bs += 1
      if escaped_bs not in (0, 1, 3):
        continue
      body_end = close_q - escaped_bs
      k = body_end
      k_floor = max(lo, body_end - 64)
      while k > k_floor and text[k - 1] in _ENV_KEY_CHARS:
        k -= 1
      key_open = k - 1 - escaped_bs
      if (
          body_end - k < 2
          or key_open < lo
          or text[k] not in _ENV_KEY_START_CHARS
          or text[k - 1] != last
          or text[key_open : k - 1] != "\\" * escaped_bs
      ):
        continue
      b = k - 1
      while b > lo and text[b - 1] == "\\":
        b -= 1
      if escaped_bs == 3:
        if _quote_open_bs_level(k - 1 - b) != 3:
          continue
      elif ((k - 1 - b) & 1) != escaped_bs:
        continue
      key = text[k:body_end]
      key_quote = last
    elif last in _ENV_KEY_CHARS:
      # Unquoted YAML/flow key: name: value.
      k = key_close
      k_floor = max(lo, key_close - 64)
      while k > k_floor and text[k - 1] in _ENV_KEY_CHARS:
        k -= 1
      if k > 0 and text[k - 1] in _ENV_KEY_CHARS:
        continue
      if (
          text[k] in "rnt"
          and k > lo
          and text[k - 1] == "\\"
          and _is_mapping_secret_key(text[k + 1 : key_close])
      ):
        # The walk stopped on the letter of an escaped break or tab (\n,
        # \r\n, \t, or the doubled \\n of JSON in JSON), so "\npassword"
        # holds the key "password". The letter stays part of the key when
        # the shorter name is not a secret, so C:\token keeps "token".
        k += 1
      if text[k] not in _ENV_KEY_START_CHARS:
        continue
      key = text[k:key_close]
      key_open = k
      key_quote = ""
      escaped_bs = 0
    else:
      continue
    if (
        not _is_mapping_secret_key(key)
        or key.lower() in _MAPPING_HEADER_NAME_SET
    ):
      continue

    # Bring the enclosing-quote state up to the key (same rules as the
    # quoted-header pass), skipping spans that earlier passes redacted.
    if key_open > cached_line_stop and not intervals:
      prev_bound = max(quote_pos, max(0, cached_line_stop))
      brk = max(
          text.rfind("\n", prev_bound, key_open),
          text.rfind("\r", prev_bound, key_open),
      )
      if brk != -1:
        quote_pos = brk + 1
        quote_stack.clear()
        quote_open_pos.clear()
    while quote_pos < key_open:
      while q_int_idx < n_intervals and intervals[q_int_idx][1] <= quote_pos:
        q_int_idx += 1
      if q_int_idx < n_intervals and intervals[q_int_idx][0] < key_open:
        iv_s, iv_e = intervals[q_int_idx]
        if quote_pos < iv_s:
          quote_pos, _ = _advance_quote_state(
              text, quote_pos, iv_s, quote_stack, boundaries, quote_open_pos
          )
        quote_pos = min(key_open, iv_e)
        continue
      quote_pos, _ = _advance_quote_state(
          text, quote_pos, key_open, quote_stack, boundaries, quote_open_pos
      )

    ws_limit = n
    if n_nul:
      while nul_idx < n_nul and nul_bounds[nul_idx] <= colon:
        nul_idx += 1
      if nul_idx < n_nul:
        ws_limit = nul_bounds[nul_idx]
    val_open = colon + 1
    crossed_break = False
    if key_quote:
      # Like the quoted-header pass, a quoted key's value may follow raw or
      # escaped whitespace and line breaks (pretty-printed JSON).
      while val_open < ws_limit:
        ch = text[val_open]
        if ch in "\r\n":
          crossed_break = True
          val_open += 1
        elif _is_horiz_ws(ch):
          val_open += 1
        elif ch == "\\":
          if val_open + 1 < ws_limit and text[val_open + 1] in "rnt":
            crossed_break = crossed_break or text[val_open + 1] != "t"
            val_open += 2
          elif (
              val_open + 2 < ws_limit
              and text[val_open + 1] == "\\"
              and text[val_open + 2] in "rnt"
          ):
            crossed_break = crossed_break or text[val_open + 2] != "t"
            val_open += 3
          else:
            break
        else:
          break
    else:
      while val_open < ws_limit and _is_horiz_ws(text[val_open]):
        val_open += 1
      val_open = _skip_escaped_space(text, val_open, nul_bounds)
      if (
          val_open < ws_limit
          and text[val_open] in "\r\n"
          and key.lower().endswith(("credential", "credentials"))
      ):
        cand = val_open + (
            2 if text.startswith("\r\n", val_open) else 1
        )
        while cand < ws_limit and _is_horiz_ws(text[cand]):
          cand += 1
        q_cand = _backslash_run_end(text, cand, ws_limit)
        if (
            q_cand < ws_limit
            and text[q_cand] in "'\""
            and _WRAPPED_CRED_KEY_RE.match(text, cand, ws_limit) is None
        ):
          val_open = cand
    if val_open >= n:
      break
    if val_open >= cached_line_stop:
      cached_line_stop = _line_stop(text, val_open)
    hdr_stop = min(cached_line_stop, ws_limit)
    if val_open >= hdr_stop:
      pos = max(pos, val_open)
      continue

    if not key_quote and quote_stack:
      top = quote_stack[-1]
      top_bs = 0 if top in ('"', "'", "`") else len(top) - 1
      q_at = val_open + top_bs
      if (
          q_at < hdr_stop
          and text[q_at] == top[-1]
          and text.startswith("\\" * top_bs, val_open)
          and _is_mapping_outer_closer(text, q_at, hdr_stop, top[-1])
      ):
        opened_q = _open_dq_levels(text, dq_cursor, val_open)
        if top[-1] == '"':
          opened_q &= _quote_open_bs_level(top_bs)
        if not (
            not _closes_open_string(text, q_at, opened_q, pair_memo)
            and _may_open_value(text, q_at, opened_q, hdr_stop, pair_memo)
            # A quote in a string in single quotes opens none (`tr -d '"' f`).
            or top[-1] == '"'
            and _unquoted_dq_open_at(text, q_at, top_bs, pair_memo) == -1
            and _opens_punctuation_value(text, val_open, q_at, top_bs, hdr_stop)
        ):
          # The quote closes the string that holds the key, so the key has no
          # value there ({"cfg": "password:", "b": 1}). It never opens one.
          pos = max(pos, q_at + 1)
          continue

    if not key_quote:
      gap = _JSON_GAP_RE.match(text, val_open, hdr_stop)
      if gap is not None and (
          _open_dq_levels(text, dq_cursor, val_open)
          & (_quote_open_bs_level(len(gap[1])) + 1)
      ):
        # An escaped quote before the key may hide that the string ends here.
        pos = max(pos, gap.end() - 1)
        continue
      q_at = _backslash_run_end(text, val_open, hdr_stop)
      if (
          q_at < hdr_stop
          and text[q_at] in "'\""
          and _closes_before_next_value(
              text,
              q_at,
              val_open,
              hdr_stop,
              key.lower().endswith(("credential", "credentials")),
              dq_cursor,
              pair_memo,
          )
      ):
        pos = max(pos, q_at + 1)
        continue

    shell = _shell_escaped_mapping_value(
        text, val_open, hdr_stop, quote_stack, dq_cursor, pair_memo
    )
    if shell is not None:
      val_start, val_end, next_pos = shell
      quote = text[val_start - 1]
      if val_end < next_pos and text.find(quote, val_start, val_end) != -1:
        # The value took in that of the next entry. Both are masked as one, with
        # their quotes.
        spans.append(_assign_val_span(text, val_open, next_pos))
        quote_pos = next_pos
      else:
        _emit_mapping_secret_value(text, val_start, val_end, spans)
      pos = max(pos, next_pos)
      continue

    val_bs = escaped_bs
    inner_quote = key_quote
    if not key_quote:
      ch = text[val_open]
      if ch in ('"', "'"):
        inner_quote = ch
      elif ch == "\\":
        # An escaped quote opens the value: \"v\" in a JSON string, or
        # \\\"v\\\" in JSON in JSON. The text may be only a part of one.
        val_bs = (
            3
            if text.startswith("\\\\\\", val_open)
            and val_open + 3 < hdr_stop
            and text[val_open + 3] in ('"', "'")
            else 1
        )
      elif ch in ("[", "(") and quote_stack:
        # A flow list inside a JSON string: api_keys: [\"k1\", \"k2\"].
        first = _skip_mapping_ws(text, val_open + 1, hdr_stop)
        if (
            first + 1 < hdr_stop
            and text[first] == "\\"
            and text[first + 1] in ('"', "'")
        ):
          val_bs = 1
    outer_quote, raw_outer = _mapping_outer_quote(
        text, quote_stack, quote_open_pos, val_bs, inner_quote,
        outer_opener_cache,
    )
    if (
        outer_quote
        and text[val_open] == outer_quote
        and _is_mapping_outer_closer(text, val_open, hdr_stop, outer_quote)
    ):
      opened_q = _open_dq_levels(text, dq_cursor, val_open)
      if outer_quote == '"':
        opened_q &= 0
      if not (
          not _closes_open_string(text, val_open, opened_q, pair_memo)
          and _may_open_value(text, val_open, opened_q, hdr_stop, pair_memo)
          or outer_quote == '"'
          and _unquoted_dq_open_at(text, val_open, 0, pair_memo) == -1
          and _opens_punctuation_value(text, val_open, val_open, 0, hdr_stop)
      ):
        pos = max(pos, val_open + 1)
        continue

    opener = _match_mapping_val_opener(
        text, val_open, hdr_stop, val_bs, key_quote
    )
    if opener is not None:
      quote_char, q_bs, quote_open = opener
      val_start, val_end, next_pos, closed = _scan_mapping_quoted_value(
          text,
          quote_open,
          hdr_stop,
          quote_char,
          q_bs,
          outer_quote,
          raw_outer=raw_outer,
      )
      while (
          closed
          and quote_char == "'"
          and _continues_yaml_single_quote(
              text, next_pos, hdr_stop, q_bs, outer_quote
          )
      ):
        # YAML writes a quote inside a single-quoted scalar as ''.
        _, val_end, next_pos, closed = _scan_mapping_quoted_value(
            text,
            next_pos,
            hdr_stop,
            quote_char,
            q_bs,
            outer_quote,
            raw_outer=raw_outer,
        )
      if quote_char == "'" and q_bs == 0 and quote_stack:
        if quote_stack[-1].endswith('\\"'):
          opened_q = _open_dq_levels(text, last_cursor, val_open)
          at = _outer_quote_in_value(
              text,
              val_start,
              val_end,
              closed,
              hdr_stop,
              quote_stack,
              opened_q,
              pair_memo,
          )
          if at != -1:
            val_end = at - _quote_open_bs_level(_leading_backslashes(text, at))
            next_pos = at + 1
          elif closed:
            # The quote that seems to close the value may be in the next string.
            at = _end_with_json_string(
                text, val_open, val_end, opened_q, hdr_stop, pair_memo
            )
            if at != -1:
              val_end = next_pos = at
              closed = False
      entry_at = next_pos
      entry = _next_entry_after_value(
          text, val_start, val_end, next_pos, hdr_stop, dq_cursor, pair_memo
      )
      marker = _REDACTED_VALUE_RE.match(text, val_start, hdr_stop)
      if (
          marker is not None
          and (entry is not None or not closed)
          and _is_whole_value(text, marker.end(), hdr_stop)
      ):
        pos = max(pos, marker.end())
        continue
      if entry is not None:
        # The quote opens the value of the next entry instead (password:
        # "abc token: "xyz"), so this value ends before that entry, and the
        # scan goes on from its key.
        next_pos, val_end = entry
      else:
        rest = _ENV_STOP_CHARS, nul_bounds, last_cursor, last_line, pair_memo
        after_parts = (
            _end_after_parts(text, val_open, next_pos, *rest)
            if closed
            else next_pos
        )
        after = _end_after_last_key(text, val_open, after_parts, *rest)
        if key.lower().endswith(("credential", "credentials")):
          after = _end_around_pairs(
              text,
              val_start - 1,
              after,
              _open_dq_levels(text, last_cursor, val_open),
              ws_limit,
              last_line,
              pair_memo,
          )
        if after > next_pos:
          if after > cached_line_stop:
            cached_line_stop = _line_stop(text, after)
          next_pos = val_end = after
      if val_end > entry_at:
        # Both values are masked as one, with their quotes. The scan still goes on
        # from the key, as the second value may have taken in that of a third entry.
        spans.append(_assign_val_span(text, val_open, val_end))
        if entry is not None:
          quote_pos = val_end
      else:
        _emit_mapping_secret_value(text, val_start, val_end, spans)
      pos = max(pos, next_pos)
      continue

    if text[val_open] in ("[", "("):
      # A list or tuple of quoted strings ({"api_keys": ["k1", "k2"]}).
      close_delim = "]" if text[val_open] == "[" else ")"
      cur = val_open + 1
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
            text, cur, elem_stop, val_bs, key_quote
        )
        elem_outer, elem_raw_outer = outer_quote, raw_outer
        if elem_opener is None and not key_quote:
          # Each item of a list in a string has its own escape depth.
          elem_opener = _match_mapping_list_item_opener(
              text, cur, elem_stop, val_bs
          )
          if elem_opener is not None:
            elem_outer, elem_raw_outer = _mapping_outer_quote(
                text,
                quote_stack,
                quote_open_pos,
                elem_opener[1],
                elem_opener[0],
                outer_opener_cache,
            )
        if elem_opener is not None:
          quote_char, q_bs, quote_open = elem_opener
          val_start, val_end, next_pos, closed = _scan_mapping_quoted_value(
              text,
              quote_open,
              elem_stop,
              quote_char,
              q_bs,
              elem_outer,
              raw_outer=elem_raw_outer,
              in_list=True,
              close_delim=close_delim,
          )
          while (
              closed
              and quote_char == "'"
              and _continues_yaml_single_quote(
                  text, next_pos, elem_stop, q_bs, elem_outer
              )
          ):
            # A YAML flow item writes a quote inside a single-quoted
            # scalar as '' too ('it''s_a_secret').
            _, val_end, next_pos, closed = _scan_mapping_quoted_value(
                text,
                next_pos,
                elem_stop,
                quote_char,
                q_bs,
                elem_outer,
                raw_outer=elem_raw_outer,
                in_list=True,
                close_delim=close_delim,
            )
          entry_at = next_pos
          entry = _next_entry_after_value(
              text, val_start, val_end, next_pos, elem_stop, dq_cursor, pair_memo
          )
          if entry is not None:
            # The item ends before the next entry ("k1)token:"xyz"), which
            # ends the list, and the scan goes on from that entry's key.
            next_pos, val_end = entry
          if val_end > entry_at:
            # Both values are masked as one, with their quotes, and the list
            # goes on after them.
            spans.append(_assign_val_span(text, cur, val_end))
            next_pos = quote_pos = val_end
            entry = None
          else:
            _emit_mapping_secret_value(text, val_start, val_end, spans)
          cur = next_pos
          if not closed or entry is not None:
            break
        else:
          scalar_end = _scan_mapping_list_scalar(
              text, cur, elem_stop, close_delim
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
      pos = max(pos, cur)
      continue

    # One-word unquoted value on the key's line: "api_key": raw_val or
    # client_secret: raw_val. An unquoted key also needs whitespace after
    # the colon (urn:token:x, host:port).
    if crossed_break or (not key_quote and val_open == colon + 1):
      continue
    if text[val_open] in _MAPPING_SCALAR_BAD_FIRST:
      continue
    opens_string = _mapping_key_opens_string(
        text, key_open, lo, quote_stack, quote_open_pos
    )
    if not (opens_string or _has_mapping_key_anchor(text, key_open, lo)):
      continue
    val_end = _scan_mapping_plain_scalar(text, val_open, hdr_stop)
    if val_end == -1:
      continue
    enclosing = quote_stack[-1] if quote_stack else ""
    # A tab ends the value as the next TSV column when the key starts a
    # line, a string, or a column.
    if not _mapping_scalar_ends(
        text,
        val_end,
        hdr_stop,
        enclosing,
        tab_ends=(
            opens_string
            or _mapping_key_line_start(text, key_open, lo)
            or _mapping_key_tab_anchored(text, key_open, lo)
        ),
    ):
      continue
    val = text[val_open:val_end]
    if (
        _is_non_secret_yaml_scalar(val)
        or _is_already_redacted_val(val)
        or _is_mapping_status_word(val)
    ):
      continue
    spans.append((val_open, val_end, REDACTED, 1, 2))
    pos = max(pos, val_end)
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
    # A Google API key starts anywhere (see _TOKEN_PATTERN_SPECS).
    has_start = replacement == "[REDACTED:google-api-key]" or (
        _is_word_boundary_start(text, ks, boundaries)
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
  if not parts:
    res = False
  else:
    low = name.strip().lower()
    plain_norm = "_".join(p for p in _NON_ALNUM_RE.split(low) if p)
    res = "_".join(parts) in SAFE_TELEMETRY_KEYS or plain_norm in SAFE_TELEMETRY_KEYS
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
  """Returns True when an escaped \\r/\\n/\\t inside an assignment ends the value.

  A CRLF, a blank line, or an indent counts as one break, so the value
  goes on after it only when a word glued to the value comes next (see
  _glued_after_escaped_break). An entry with a secret key of its own ends the
  value after any break (see _secret_entry_starts).
  """
  n = len(text)
  if after >= n or text[after] in stop_chars:
    return True
  if text.startswith(("\\r", "\\n", "\\t"), after):
    return not _glued_after_escaped_break(text, after, n) or (
        _secret_entry_starts(text, _escaped_break_end(text, after, n), n)
    )
  if text.startswith(('\\"', "\\'", "--", "[REDACTED"), after):
    return True
  if text.startswith(_ESCAPE_SECRET_PREFIXES, after) or (
      text[after : after + 17]
      .lower()
      .startswith(_ESCAPE_SECRET_LOWER_PREFIXES)
  ):
    return True
  return _SENSITIVE_HEADER_RE.match(
      text, after
  ) is not None or _secret_entry_starts(text, after, n)


# The key and separator of an entry that starts a line. A colon needs a space
# or a quote after it, as in the scan for `key: value` secrets.
_BREAK_ENTRY_RE = re.compile(
    r"([A-Za-z_][A-Za-z0-9_.-]{0,63})[ \t]*(=|:(?=[ \t]|\\*['\"]))"
)
# The parts of an entry that starts a line (see _bare_secret_entry_starts):
# punctuation such as the `#` of a comment or the `--` of a flag, the key, the
# space after it, the separator, and what starts a value in quotes, after a
# space, or that an earlier pass masked. Escaped line breaks and tabs may come
# before the quote.
_BARE_ENTRY_RE = re.compile(
    r"([!#$%&()*+,/;<>?@\[\]^`{|}~-]*)([A-Za-z0-9_][A-Za-z0-9_.-]{0,63})"
    r"([ \t]*)([=:]?)"
    r"(?=([ \t]|(?:\\+[rnt][ \t]*)*(?:\\*['\"]|\[REDACTED))?)"
)


def _bare_secret_entry_starts(text: str, pos: int, stop: int) -> bool:
  """True when an entry with a secret key of its own starts at ``pos`` and an
  unquoted value that goes on there would take only its key.

  Such a value ends at a space or a quote, so it leaves the value of
  ``password="v"``, ``password = v``, and ``--password v`` bare. It takes
  ``password=v`` whole. A redaction marker counts as a value in quotes, so a
  second pass keeps the entry that the first one kept.
  """
  m = _BARE_ENTRY_RE.match(text, pos, stop)
  if m is None:
    return False
  lead, key, space, sep, opener = m.groups()
  if not sep:
    return bool(space) and lead.endswith("--") and is_sensitive_key(key)
  if not space and not opener:
    return False
  return is_sensitive_key(key) if sep == "=" else _is_mapping_secret_key(key)


def _secret_entry_starts(text: str, pos: int, stop: int) -> bool:
  """True when an entry with a secret key of its own starts at ``pos``.

  The key counts only if the scan for its separator masks its value too
  (``DB_PASSWORD='v'``, ``db_password: 'v'``), so a value that ends before it
  never leaves that one bare.
  """
  m = _BREAK_ENTRY_RE.match(text, pos, stop)
  if m is None:
    return _bare_secret_entry_starts(text, pos, stop)
  check = is_sensitive_key if m.group(2) == "=" else _is_mapping_secret_key
  return check(m.group(1))


# A word after an escaped line break or tab in an assignment value, up to a
# space, a quote, `,`, `;`, `}`, or a backslash.
_GLUED_WORD_RE = re.compile(r"\w[^\s'\",;}\\]*")
# Escaped line breaks right after another one, as in a CRLF or a blank line.
_MORE_LINE_BREAKS_RE = re.compile(r"(?:\\+[rn])*")
# Escaped tabs that indent a line.
_INDENT_TABS_RE = re.compile(r"(?:\\+t)*")
# A secret key that starts an entry of its own after an escaped line break
# or tab (`\npassword=v`). These are the keys of the fallback pattern in
# bigquery_rest.py, so both modules end values in the same places.
_BREAK_SECRET_KEYS = (
    r"(?:access_token|refresh_token|id_token|client_secret|api_key"
    r"|apikey|password|passwd|token)"
)
_BREAK_SECRET_KEY_RE = re.compile(rf"(?i){_BREAK_SECRET_KEYS}\s*[:=]")
_PLAIN_SECRET_KEY_RE = re.compile(rf"(?i)(?:--)?{_BREAK_SECRET_KEYS}")
# The separator of `key = v` after the key, what may come between `key=` and its
# value, and text that is no value of that key: another field
# (`token= host=db1`), a flag, a shell operator, a comment, or the line's end.
_KEY_SEPARATOR_RE = re.compile(r"[ \t]+[=:][ \t]+")
_VALUE_SPACE_RE = re.compile(r"(?:[ \t]|\\+[rnt])*")
_NO_VALUE_RE = re.compile(
    r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}(?:=[^\s=]|:(?!:))|[-&|;<>#\r\n]|\Z"
)
# The same at the end of a longer key, after a name and a colon or not
# (`\ndb:password=v`, `\nDB_PASSWORD=v`).
_BREAK_SECRET_ENTRY_RE = re.compile(
    r"(?i)(?:[a-z0-9_.-]{1,63}:)?"
    rf"((?:[a-z0-9_.-]{{0,63}}[_.-])?{_BREAK_SECRET_KEYS})\s*="
)
# Characters that a value in quotes may not start with. They follow the
# closing quote of a string (`"token=", "b": 1`), so a quote before them
# closes a string instead of opening a value.
_QUOTED_VALUE_BAD_START = "'\",;:}]"
# The characters that the value of the next entry may start with right after
# its opening quote (see _opens_next_entry_value). A quote before any other
# character closes the value before it instead.
_NEXT_ENTRY_VALUE_START = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
)
# The characters of the key of an entry that may follow an unclosed value.
_NEXT_ENTRY_KEY_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-"
)
# Punctuation that may set off such a key from the value before it: any
# ASCII punctuation except quotes, a backslash, ``=``, ``:``, and the ``.``,
# ``-``, and ``_`` that a key may hold.
_NEXT_ENTRY_GAP_CHARS = "!#$%&()*+,/;<>?@[]^`{|}~"
# The gap, key, and separator of an entry right after a marker, as in
# bigquery_rest._DIAG_ENTRY_RE.
_ENTRY_AFTER_MARKER_RE = re.compile(
    r"(?=\W)(?:[\s!#$%&()*+,/;<>?@\[\]^`{|}~'\"]|\\+[rnt]|(?:\\\\)*\\['\"])*[=:]?"
    r"(?:--)?([A-Za-z0-9_][A-Za-z0-9_.-]{0,63})(?:[ \t]|\\+t)*[:=](?:[ \t]|\\+t)*"
)


# Separators and closing brackets after a marker that are no part of its value
# (`f(--token [REDACTED], x)`).
_SEPARATORS_AFTER_MARKER_RE = re.compile(r"[,;)\]}]+(?=[\s'\"\\]|\Z)")


def _opens_quoted_value(text: str, pos: int, stop: int) -> bool:
  """True when a quote that could open a value starts at ``pos``.

  Any run of backslashes may come before the quote. The character after
  the quote must be able to start a value, as in
  bigquery_rest._diag_quoted_value_ok.
  """
  q = pos
  while q < stop and text[q] == "\\":
    q += 1
  return (
      q + 1 < stop
      and text[q] in "'\""
      and not text[q + 1].isspace()
      and text[q + 1] not in _QUOTED_VALUE_BAD_START
  )


# Escaped line breaks and tabs, and raw spaces after them, before a quote or a
# value that an earlier pass masked.
_ESCAPED_SPACE_RE = re.compile(
    r"(?:\\+[rnt][ \t]*)+(?=\\*['\"]|\[REDACTED\])"
)


def _skip_escaped_space(
    text: str, pos: int, nul_bounds: tuple[int, ...]
) -> int:
  """Returns where a value in quotes starts after escaped line breaks or tabs
  at ``pos`` (``password=\\t\\"v\\"`` in a JSON string), or ``pos`` when none
  does.

  A quote that closes the JSON string there (``"password=\\n"``) opens no
  value. This is part of bigquery_rest._diag_value_start.
  """
  nb_idx = bisect_left(nul_bounds, pos)
  stop = nul_bounds[nb_idx] if nb_idx < len(nul_bounds) else len(text)
  m = _ESCAPED_SPACE_RE.match(text, pos, stop)
  if m is None:
    return pos
  start = m.end()
  quote_at = _backslash_run_end(text, start, stop)
  if (
      text[start] == "["
      or _opens_quoted_value(text, start, stop)
      or _opens_punctuation_value(text, pos, quote_at, quote_at - start, stop)
  ):
    return start
  return pos


def _opens_next_entry_value(text: str, quote_at: int, stop: int) -> bool:
  """True when the quote at ``quote_at`` may open the value of the next entry.

  The value must start right after the quote, before ``stop``, with an ASCII
  letter, a digit, ``_``, or a redaction marker (``token="[REDACTED]"`` on a
  second pass). This is stricter than _opens_quoted_value: the last word of
  a closed value may end with ``=`` or ``:``, as padded Base64 does, and its
  closing quote is often followed by ``)``, ``.``, ``&``, a backtick, or the
  backslash of an escaped line break (``password="HMAC dG9rZW4xMjM=")``).
  Taking that quote as the start of the next entry would leave the last word
  bare. This is bigquery_rest._diag_next_value_starts.
  """
  nxt = quote_at + 1
  return (
      nxt < stop
      and text[quote_at] in "'\""
      and (
          text[nxt] in _NEXT_ENTRY_VALUE_START
          or _REDACTED_VALUE_RE.match(text, nxt, stop) is not None
      )
  )


# How a value in quotes starts when it starts with punctuation. `,`, `;`, `:`,
# `}`, and `]` often follow the closing quote of a JSON string instead, so a
# word must come after those, or text that a quote ends (`',12'`). The value may
# also start with a pair of quotes (`"'v'"`).
_PUNCTUATION_VALUE_RE = re.compile(
    r"[^A-Za-z0-9_\s'\",;:}\]\\]|\\+[^\\rnt'\"\s]"
    r"|[,;:}\]]+(?!(?:true|false|null)\b)[A-Za-z_]\w{2}"
    r"|[,;:}\]]+[^\s'\"\\,;:()\[\]{}][^\s'\"\\,;()\[\]{}]*(?=\\*['\"])"
    r"|(['\"])[^\s'\"\\,;:)}\]][^'\"\\\r\n]*\1"
)
# Text glued to such a quote when no quote closes it, as in text that was cut.
_GLUED_TAIL_RE = re.compile(r"[^\s'\"]{4}")
# A value that starts with a character that more often follows a closing quote:
# one word that the same quote ends (`'&v1'`).
_SYMBOL_VALUE_RE = re.compile(r"[)&|.>][^\s'\"\\=:(]{3,}\\*(['\"])")


# The gap and key of an entry whose value is in quotes (`" && token="`). The value
# of a flag may come after a space (`" --token "`). The other one also matches a
# value that is masked already (`" && token=[REDACTED]`).
_NEXT_SECRET_KEY = (
    r"(?:[\s!#$%&()*+,/;<>?@\[\]^`{|}~]|\\+[rnt])*"
    r"(?:(?P<flag>--)|[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}[:=])?"
    r"(?P<key>[A-Za-z0-9_][A-Za-z0-9_.-]{1,63})"
    r"(?:\s*[:=]\s*|(?(flag)(?:[ \t]|\\+[rnt])+|(?!)))"
)
_NEXT_SECRET_KEY_RE = re.compile(rf"{_NEXT_SECRET_KEY}\\*['\"]")
_NEXT_MASKED_KEY_RE = re.compile(rf"{_NEXT_SECRET_KEY}\[REDACTED[:\]]")
# A key, a flag, or an opening bracket with only whitespace before it.
_KEY_AFTER_SPACE_RE = re.compile(r"(?:\s|\\+[rnt])*(?:[A-Za-z0-9_{\[(]|--)")


# A quote or a line break, raw or escaped, and the backslashes before it. The
# lookbehind lets a search read a run of backslashes only once.
_QUOTE_EVENT_RE = re.compile(r"(?<!\\)\\*(?:['\"\r\n]|(?<=\\)[rn])")
# An escaped line break and its backslashes.
_ESCAPED_BREAK_RE = re.compile(r"(?<!\\)(\\+)[rn]")
# What follows an apostrophe in a word (`it's`, `the users' choice`).
_APOSTROPHE_REST_RE = re.compile(r"(?i)(?:s|t|re|ve|ll|d|m)\b|(?<=s') [a-z]")
# What often follows a quote that closes a string: a space, a separator, a
# closing bracket, another quote, an operator, `.`, or the end of the text.
_AFTER_STRING_RE = re.compile(
    r"[\s,;)\]}\"'`&|.>]|:(?=\s|\Z)|\\+[rnt\"]|\Z"
)
# What no code has right after a string: a word, or an escaped apostrophe, but
# for the one between two strings that a shell joins (`'it'\\''s'`).
_NOT_AFTER_STRING_RE = re.compile(r"\w|\\+'(?!')")


def _symbol_value_starts(text: str, pos: int, stop: int) -> bool:
  """True when a value as in _SYMBOL_VALUE_RE starts at ``pos``, right after its
  opening quote."""
  m = _SYMBOL_VALUE_RE.match(text, pos, stop)
  return m is not None and m.group(1) == text[pos - 1]


def _is_word_char(text: str, pos: int, stop: int) -> bool:
  """True when a letter, a digit, or ``_`` is at ``pos``, before ``stop``."""
  return pos < stop and (text[pos].isalnum() or text[pos] == "_")


def _is_outer_quote(run: int, unit: int, opened: int) -> bool:
  """True when a double quote after ``run`` backslashes is one of a string
  around the code (see _quotes_pair_up). It closes that string unless a word
  follows."""
  level = run + 1
  return bool(level % unit or opened & level & -level)


def _next_string(
    text: str, pos: int, unit: int, opened: int, stop: int
) -> int | None:
  """Returns where the text of the next string in the code at ``pos`` starts, or
  -1 when the code has no more strings, or None when a quote comes right after a
  word, where it opens none. See _quotes_pair_up for the other arguments."""
  while (m := _QUOTE_EVENT_RE.search(text, pos, stop)) is not None:
    start, pos = m.span()
    run = pos - 1 - start
    ch = text[pos - 1]
    if ch in "\r\n":
      return -1
    if ch in "rn":
      if run % unit:
        return -1
      continue
    if ch == '"':
      if _is_outer_quote(run, unit, opened):
        if _is_word_char(text, pos, stop):
          continue
        return -1
      if (run + 1) // unit % 2 == 0:
        continue
    elif run & unit:
      continue
    if (
        _is_single_quote_opener(text, start)
        or _escape_start_before(text, 0, start) != start
    ):
      return pos
    if ch == '"' or _APOSTROPHE_REST_RE.match(text, pos, stop) is None:
      return None
  return -1


def _string_end(
    text: str, pos: int, unit: int, opened: int, raw: bool, stop: int
) -> tuple[int, bool]:
  """Returns where the string whose text starts at ``pos`` ends, and whether a
  quote closes it. It then ends right after that quote, or else where its line
  or a string around it ends. See _quotes_pair_up for the other arguments."""
  quote = text[pos - 1]
  while (m := _QUOTE_EVENT_RE.search(text, pos, stop)) is not None:
    start, pos = m.span()
    run = pos - 1 - start
    ch = text[pos - 1]
    if ch in "\r\n":
      return pos - 1, False
    if ch in "rn":
      if run % unit:
        return pos - 1 - run % unit, False
    elif ch == '"':
      if _is_outer_quote(run, unit, opened):
        if not _is_word_char(text, pos, stop):
          return pos - 1 - _quote_open_bs_level(run), False
      elif quote == '"' and (run + 1) // unit % 2:
        return pos, True
    elif ch == quote and (raw or not run & unit):
      return pos, True
  return stop, False


# Empty strings that touch, up to the last one of them. The key is what the strings
# of JSON around the code turn one backslash into, so a double quote in the code has
# one backslash less.
_EMPTY_STRINGS_RE = {
    unit: re.compile(rf"(?:{quote}{quote})+(?={quote}{quote})")
    for unit, quote in ((1, '"'), (2, r'\\"'), (4, r'\\{3}"'), (8, r'\\{7}"'))
}
_EMPTY_ANY_STRINGS_RE = {
    unit: re.compile(rf"(?:''|{quote}{quote})+(?=''|{quote}{quote})")
    for unit, quote in ((1, '"'), (2, r'\\"'), (4, r'\\{3}"'), (8, r'\\{7}"'))
}
_EMPTY_SQ_STRINGS_RE = re.compile(r"(?:'')+(?='')")


def _last_empty_string(text: str, pos: int, opened: int, stop: int) -> int:
  """Returns where the last one of the empty strings that touch at ``pos`` starts, or
  ``pos``. A long run of them is so read once. ``opened`` tells which strings are open
  around the code (see _open_dq_levels). This is bigquery_rest._diag_last_empty_string.
  """
  run = _EMPTY_ANY_STRINGS_RE.get(1 << opened.bit_length())
  if run is None and pos < stop and text[pos] == "'":
    run = _EMPTY_SQ_STRINGS_RE
  m = None if run is None else run.match(text, pos, stop)
  return pos if m is None else m.end()


def _quotes_pair_up(
    text: str,
    pos: int,
    unit: int,
    opened: int,
    raw: bool,
    stop: int,
    memo: dict[tuple[int, int, int, bool], bool],
) -> bool:
  """True when ``pos`` may be in code, outside of any string: from there on,
  each quote that opens a string has a pair before the line or the string around
  the code ends, and no word is glued to either of them (but see
  _is_single_quote_opener, _APOSTROPHE_REST_RE, and _NOT_AFTER_STRING_RE).

  The JSON strings around the code turn one backslash into ``unit``, so a double
  quote after another number of them ends such a string. ``opened`` tells which
  other strings are open around the code (see _open_dq_levels). With ``raw``, a
  backslash escapes nothing in single quotes, as in a shell. ``memo`` keeps the
  answers for one text, so that each quote is read once. This is
  bigquery_rest._diag_quotes_pair_up.
  """
  path = []
  while (known := memo.get((pos, unit, opened, raw))) is None:
    path.append((pos, unit, opened, raw))
    if unit == 1 << opened.bit_length() and not (
        pos and _is_word_char(text, pos - 1, stop)
    ):
      last = _last_empty_string(text, pos, opened, stop)
      if last > pos:
        step_pos = pos
        while step_pos < last:
          step_pos += 2 if text[step_pos] == "'" else 2 * unit
          if step_pos < last:
            path.append((step_pos, unit, opened, raw))
        pos = last
        continue
    start = _next_string(text, pos, unit, opened, stop)
    if start is None or start == -1:
      known = start == -1
      break
    pos, closed = _string_end(text, start, unit, opened, raw, stop)
    if not closed or _NOT_AFTER_STRING_RE.match(text, pos, stop) is not None:
      known = False
      break
  for key in path:
    memo[key] = known
  return known


def _key_before_value(
    text: str, lo: int, pos: int
) -> tuple[int, int, bool] | None:
  """Finds the key of the entry whose value starts at ``pos``.

  ``key=`` or ``key:`` comes right before the value, or a flag (``--key``) and
  a space. Escaped line breaks and tabs may come there too (see
  _skip_escaped_space). A secret key may be in quotes (``'password': "v"``).
  Returns where the key starts and ends, and whether it is a flag, or None. The
  walk stops at ``lo``, and a key has at most 64 characters.
  """
  i = _entry_gap_start(text, lo, pos, True)
  while (start := _escape_start_before(text, lo, i)) != i:
    i = _entry_gap_start(text, lo, start, True)
  if i <= lo:
    return None
  is_flag = text[i - 1] not in "=:"
  if is_flag and i == pos:
    return None
  key_end = i if is_flag else _entry_gap_start(text, lo, i - 1, True)
  quote = text[key_end - 1] if text[i - 1] == ":" and key_end - 1 > lo else ""
  run = 0
  if quote and quote in "'\"":
    run = _leading_backslashes(text, key_end - 1)
    key_end = i = key_end - 1 - run
  else:
    i, quote = key_end, ""
  floor = max(lo, key_end - 64)
  while i > floor and text[i - 1] in _NEXT_ENTRY_KEY_CHARS:
    i -= 1
  if quote:
    if (
        i > lo
        and text[i - 1] == quote
        and _leading_backslashes(text, i - 1) == run
        and is_sensitive_key(text[i:key_end])
    ):
      return i, key_end, False
    return None
  if i < key_end and text[i] in "rnt" and i > lo and text[i - 1] == "\\":
    # The letter belongs to an escaped line break or tab (`\nhost=`).
    i += 1
  if is_flag:
    i = text.find("--", i, key_end)
    if i == -1:
      return None
  return i, key_end, is_flag


def _is_closer_before_secret_key(
    text: str, quote_at: int, stop: int, end: int = -1
) -> bool:
  """True when the quote at ``quote_at``, after a secret key, closes a string.

  Only the key of the next secret comes between that quote and the next one,
  which opens a value (``password="abc token: "&token="v"``). The first quote
  then opens no value of the key before it. Another word than a plain key right
  after that quote (``token: "x_token: "v"``) may be a secret instead. ``end`` is
  where the string ends that the first quote may open, if it may. When that string
  goes on after the next quote, both may be parts of one value
  (``token='password="a" otp="b"'``). This is
  bigquery_rest._diag_closes_before_secret_key.
  """
  m = _NEXT_SECRET_KEY_RE.match(text, quote_at + 1, stop)
  return (
      m is not None
      and end <= m.end()
      and is_sensitive_key(m["key"])
      and (
          not _is_word_char(text, quote_at + 1, stop)
          or _PLAIN_SECRET_KEY_RE.fullmatch(text, quote_at + 1, m.end("key"))
          is not None
      )
      and (
          _opens_quoted_value(text, m.end() - 1, stop)
          or _PUNCTUATION_VALUE_RE.match(text, m.end(), stop) is not None
      )
  )


def _escaped_quote_end(
    text: str, pos: int, run: int, unit: int, opened: int, stop: int
) -> tuple[int, bool]:
  """Returns where the string that starts at ``pos``, after a single quote with
  ``run`` backslashes, ends, or -1 after too many of them, and whether a quote
  closes it (see _string_end). A single quote after as many backslashes does, and
  one after fewer of them ends the string around it."""
  if run > _MAX_QUOTE_ESCAPE:
    return -1, False
  closed = True
  while closed:
    pos, closed = _string_end(text, pos, unit, opened, True, stop)
    escapes = _leading_backslashes(text, pos - 1)
    if closed and escapes < run:
      return pos - 1 - escapes, False
    # Each escaped backslash before the quote leaves it a closing one.
    if closed and (
        escapes == run
        or (escapes - run) % (4 * run) == 0
        and _LIST_CHUNK_ITEM_END_RE.match(text, pos, stop) is not None
    ):
      return pos, True
  return pos, False


def _quote_opens(
    text: str,
    quote_at: int,
    opened: int,
    stop: int,
    memo: dict[tuple[int, int, int, bool], bool],
) -> tuple[bool | None, int, bool]:
  """Tells from the quotes after the one at ``quote_at`` whether that one opens
  a string (True), closes one (False), or may do either (None). Also returns
  where the string that it may open ends, or -1 when it can open none, and
  whether a quote closes that one (see _string_end).

  The quotes pair up in only one of the two cases, unless the text was cut or
  holds a stray quote (see _quotes_pair_up). What comes right after it may tell
  too (see _NOT_AFTER_STRING_RE). ``opened`` tells which strings are open around
  the value before the quote (see _open_dq_levels). A single quote after
  backslashes pairs up only with the next one after as many of them. This is
  bigquery_rest._diag_quote_opens.
  """
  run = _leading_backslashes(text, quote_at)
  body = quote_at + 1
  if text[quote_at] == "'":
    if not run:
      # A quote that seems to open a string at a deeper level may be a stray one.
      unit = opened + 1 & ~opened
      res = _plain_quote_opens(text, quote_at, unit, opened, stop, memo)
      if res[0] is None and unit <= opened:
        unit = 1 << opened.bit_length()
        res = _plain_quote_opens(text, quote_at, unit, opened, stop, memo)
      return res
    # The next quote with the same escape closes the string, unless only the key
    # of another secret comes before it. That quote then opens the next value.
    unit = 1 << opened.bit_length()
    end, closed = _escaped_quote_end(text, body, run, unit, opened, stop)
    m = _NEXT_SECRET_KEY_RE.match(text, body, stop)
    if m is not None and m.end() == end and is_sensitive_key(m["key"]):
      return False, end, closed
    opens = closed and _AFTER_STRING_RE.match(text, end, stop) is not None
    return opens or None, end, closed
  unit = _quote_open_bs_level(run) + 1
  if unit > 8:
    return None, -1, False
  return _plain_quote_opens(text, quote_at, unit, opened, stop, memo)


def _plain_quote_opens(
    text: str,
    quote_at: int,
    unit: int,
    opened: int,
    stop: int,
    memo: dict[tuple[int, int, int, bool], bool],
) -> tuple[bool | None, int, bool]:
  """Answers _quote_opens for a quote of the code in which the strings around it
  turn one backslash into ``unit``. This is bigquery_rest._diag_plain_quote_opens.
  """
  body = quote_at + 1
  glued = _NOT_AFTER_STRING_RE.match(text, body, stop) is not None
  if opened & unit and text[quote_at] == '"':
    if not glued:
      return False, -1, False
    # The string that seems to be open here starts at a stray quote.
    opened &= unit - 1
  end, closed = _string_end(text, body, unit, opened, False, stop)
  if glued:
    return True, end, closed
  if not closed:
    return None, end, False
  opens = _NOT_AFTER_STRING_RE.match(
      text, end, stop
  ) is None and _quotes_pair_up(text, end, unit, opened, False, stop, memo)
  if opens == _quotes_pair_up(text, body, unit, opened, False, stop, memo):
    return None, end, True
  return opens, end, True


# The space between two parts of JSON, also when the JSON is a string itself.
_JSON_SPACE = r"(?:\s|\\+[nrt])*"
_JSON_NUM = r"-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?"
# The quote that ends a string of JSON, and what comes after it.
_JSON_STRING_END_RE = re.compile(
    rf'"{_JSON_SPACE}(?:[}}\]](?={_JSON_SPACE}(?:[,}}\]]|\\*"|\Z)|[ \t]*[\r\n])'
    rf'|,{_JSON_SPACE}(?:\\*"|[{{\[]'
    rf'|(?:{_JSON_NUM}|true|false|null)'
    rf'(?={_JSON_SPACE}(?:[}}\]](?:{_JSON_SPACE}(?:[,}}\]]|\Z)|[ \t]*[\r\n]|{_JSON_SPACE}(\\*)(?="))'
    rf'|,(?={_JSON_SPACE}(?:\\*"|[{{\[]|(?:{_JSON_NUM}|true|false|null)'
    rf'(?={_JSON_SPACE}(?:[,}}\]]|\Z)|[ \t]*[\r\n])))|\Z)))|\Z)'
)
# Cut JSON string ending before a number followed by whitespace (`",5 x`).
_CUT_JSON_NUM_END_RE = re.compile(
    rf'"{_JSON_SPACE},{_JSON_SPACE}'
    r'-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?(?=\s|\\+[nrt])'
)
# What comes after the next string, and what comes before a string.
_AFTER_JSON_STRING_RE = re.compile(rf"{_JSON_SPACE}[,:}}\]]")
_BEFORE_JSON_STRING_RE = re.compile(rf'(?:\A|[\[{{,:"]){_JSON_SPACE}\Z')


def _match_json_string_end(
    text: str, quote_at: int, stop: int | None = None
) -> re.Match[str] | None:
  """Matches ``_JSON_STRING_END_RE`` at ``quote_at``, requiring any quote after a
  numeric closing bracket to have fewer leading backslashes than ``quote_at``."""
  m = (
      _JSON_STRING_END_RE.match(text, quote_at)
      if stop is None
      else _JSON_STRING_END_RE.match(text, quote_at, stop)
  )
  if m is not None and m.group(1) is not None:
    if len(m.group(1)) >= _leading_backslashes(text, quote_at):
      return None
  return m


def _ends_json_string(text: str, quote_at: int, level: int, stop: int) -> bool:
  """True when the double quote at ``quote_at`` ends a string of JSON whose quotes have
  ``level`` backslashes. A string after it must end too, before more of that JSON.
  Otherwise the text is in a value, as in ``5" token='abc", "def'``. Instead, the
  string around it may end right after it. This is
  bigquery_rest._diag_ends_json_string."""
  after = _match_json_string_end(text, quote_at, stop)
  if after is None:
    outer_at = _backslash_run_end(text, quote_at + 1, stop)
    return outer_at - quote_at <= level and text.startswith('"', outer_at, stop)
  if after.end() == quote_at + 1 or text[after.end() - 1] != '"':
    return True
  at = text.find('"', after.end(), stop)
  while at != -1:
    found = _quote_open_bs_level(_leading_backslashes(text, at))
    if found <= level:
      return (
          found == level and _AFTER_JSON_STRING_RE.match(text, at + 1, stop) is not None
      )
    at = text.find('"', at + 1, stop)
  return False


def _nearest_state(memo: dict[Any, Any], key: Any, pos: int) -> Any:
  """Returns what _save_state kept in ``memo`` under ``key`` for the last position up to
  ``pos``, or None. Each walk over a text then reads it once, also when other walks came
  before it or run at the same time. This is bigquery_rest._diag_nearest_state."""
  positions, states = memo.setdefault(key, ([], []))
  i = bisect_right(positions, pos)
  return states[i - 1] if i else None


def _save_state(memo: dict[Any, Any], key: Any, pos: int, state: Any) -> None:
  """Keeps ``state`` for _nearest_state. This is bigquery_rest._diag_save_state."""
  positions, states = memo[key]
  i = bisect_left(positions, pos)
  if positions[i : i + 1] == [pos]:
    states[i] = state
  else:
    positions.insert(i, pos)
    states.insert(i, state)


def _unquoted_dq_open_at(
    text: str, pos: int, level: int, memo: dict[Any, Any] | None = None
) -> int:
  """Returns the start index of the open double quote of ``level`` before ``pos`` on
  its line outside closed single-quoted spans, or -1 if none is open."""
  unit = level + 1
  key = ("_dq", unit)
  st = _nearest_state(memo, key, pos) if memo is not None else None
  if st is not None:
    line_start, cur, dq_open_at, pend_sq_end, no_sq_until = st
    if pend_sq_end != -1:
      if pos < pend_sq_end:
        return -1
      cur = pend_sq_end
      pend_sq_end = -1
  else:
    line_start = max(text.rfind("\n", 0, pos), text.rfind("\r", 0, pos)) + 1
    if memo is None and text.find("'", line_start, pos) == -1:
      at = text.rfind('"', line_start, pos)
      while at != -1:
        start = at - _leading_backslashes(text, at)
        if _quote_open_bs_level(at - start) == level:
          return start
        at = text.rfind('"', line_start, start)
      return -1
    cur = line_start
    dq_open_at = -1
    pend_sq_end = -1
    no_sq_until = -1
  while (m := _QUOTE_EVENT_RE.search(text, cur, pos)) is not None:
    start, cur = m.span()
    ch = text[cur - 1]
    if ch in "\r\n":
      line_start = cur
      dq_open_at = -1
      pend_sq_end = -1
      no_sq_until = -1
      continue
    run = cur - 1 - start
    if ch in "rn":
      if run and (run & -run) < unit:
        dq_open_at = -1
        pend_sq_end = -1
      continue
    if ch == '"':
      q_level = _quote_open_bs_level(run)
      if q_level < level:
        dq_open_at = -1
      elif q_level == level:
        dq_open_at = start if dq_open_at == -1 else -1
    elif (
        ch == "'"
        and dq_open_at == -1
        and start >= no_sq_until
        and not (run & unit)
        and (
            _is_single_quote_opener(text, start)
            or _escape_start_before(text, line_start, start) != start
        )
    ):
      sq_cur = cur
      while (m2 := _QUOTE_EVENT_RE.search(text, sq_cur)) is not None:
        s2, sq_cur = m2.span()
        c2 = text[sq_cur - 1]
        if c2 in "\r\n":
          no_sq_until = s2
          break
        r2 = sq_cur - 1 - s2
        if c2 in "rn":
          if r2 and (r2 & -r2) < unit:
            no_sq_until = s2
            break
          continue
        if c2 == '"' and _quote_open_bs_level(r2) < level:
          no_sq_until = s2
          break
        if c2 == "'" and not (r2 & unit):
          if sq_cur <= pos:
            cur = sq_cur
            break
          if memo is not None:
            _save_state(
                memo, key, start, (line_start, start, -1, sq_cur, no_sq_until)
            )
          return -1
      else:
        no_sq_until = len(text)
  if memo is not None:
    # The next call reads a quote at ``pos`` with the backslashes before it.
    pos -= _leading_backslashes(text, pos)
    _save_state(
        memo, key, pos, (line_start, pos, dq_open_at, pend_sq_end, no_sq_until)
    )
  return dq_open_at


def _starts_json_string(
    text: str, pos: int, level: int, memo: dict[Any, Any] | None = None
) -> bool:
  """True when the string around ``pos`` starts where JSON has a string, and not
  after a word (``5" x``) or in a call (``run("x``). It is the last one whose quote
  has ``level`` backslashes, ignoring quotes inside closed single-quoted spans on
  its line. This is bigquery_rest._diag_starts_json_string."""
  dq_open_at = _unquoted_dq_open_at(text, pos, level, memo)
  if dq_open_at == -1:
    return False
  before = text[max(0, dq_open_at - 64) : dq_open_at]
  return _BEFORE_JSON_STRING_RE.search(before) is not None


def _ends_string_around(text: str, end: int, stop: int) -> bool:
  """True when the double quote after the backslashes at ``end`` seems to end a string
  of JSON around the value that ends there. The repr of such a string doubles the
  backslashes in it, so a quote with more of them than JSON writes is in that string
  (``PASSWORD=\\'[\\\\"abc\\\\", \\\\"def\\\\"]\\'``)."""
  quote_at = _backslash_run_end(text, end, stop)
  run = _leading_backslashes(text, quote_at)
  return (
      run == _quote_open_bs_level(run)
      and _match_json_string_end(text, quote_at, stop) is not None
  )


def _starts_line_of_quotes(text: str, quote_at: int) -> bool:
  """True when the single quote at ``quote_at`` is the first one on its line."""
  before = text.rfind("'", 0, quote_at)
  between = text[before + 1 : quote_at]
  return before == -1 or "\n" in between or "\r" in between


def _no_open_sq_before(
    text: str,
    quote_at: int,
    opened: int = 0,
    memo: dict[Any, Any] | None = None,
) -> bool:
  """True when no single-quoted string is open before ``quote_at`` on its line.
  ``opened`` tells which strings in double quotes seem to be open there (see
  _open_dq_levels)."""
  # A quote in a string in single quotes opens none (`tr -d '"' f`).
  while opened and (
      _unquoted_dq_open_at(text, quote_at, (1 << opened.bit_length() - 1) - 1, memo)
      == -1
  ):
    opened &= (1 << opened.bit_length() - 1) - 1
  inner_unit = 1 << opened.bit_length()
  key = ("_sq", inner_unit)
  st = _nearest_state(memo, key, quote_at) if memo is not None else None
  if st is not None:
    line_start, cur, dq_open, sq_open = st
  else:
    line_start = max(
        text.rfind("\n", 0, quote_at), text.rfind("\r", 0, quote_at)
    ) + 1
    if memo is None and text.find("'", line_start, quote_at) == -1:
      return True
    cur = line_start
    dq_open = False
    sq_open = False
  while (m := _QUOTE_EVENT_RE.search(text, cur, quote_at)) is not None:
    start, cur = m.span()
    ch = text[cur - 1]
    if ch in "\r\n":
      line_start = cur
      dq_open = False
      sq_open = False
      continue
    run = cur - 1 - start
    if ch in "rn":
      if run and (run & -run) < inner_unit:
        dq_open = False
        sq_open = False
      continue
    if ch == '"':
      q_unit = _quote_open_bs_level(run) + 1
      if q_unit < inner_unit:
        dq_open = False
        sq_open = False
      elif q_unit == inner_unit and not sq_open:
        dq_open = not dq_open
    elif ch == "'" and not dq_open:
      if sq_open:
        if not (run & inner_unit):
          sq_open = False
      elif not (run & inner_unit) and (
          _is_single_quote_opener(text, start)
          or _escape_start_before(text, line_start, start) != start
      ):
        sq_open = True
  if memo is not None:
    # The next call reads this quote with the backslashes before it.
    quote_at -= _leading_backslashes(text, quote_at)
    _save_state(memo, key, quote_at, (line_start, quote_at, dq_open, sq_open))
  return not sq_open


def _opens_value(
    text: str,
    quote_at: int,
    opened: int,
    stop: int,
    memo: dict[tuple[int, int, int, bool], bool],
) -> bool:
  """True when the quote at ``quote_at``, after a key, opens a value: no string is
  open before it, or the quotes after it do not show that it closes that string.

  ``opened`` tells which strings in double quotes are open before it. One in single
  quotes may be open when such a quote comes before it on its line, unless it
  comes after a backslash. The other arguments are those of _quote_opens. This is
  bigquery_rest._diag_opens_value.
  """
  if text[quote_at] == '"':
    level = _quote_open_bs_level(_leading_backslashes(text, quote_at)) + 1
    if not opened & level:
      return True
    # The string that seems to be open may start at a stray quote.
    opened &= level - 1
  elif _starts_line_of_quotes(text, quote_at) or text[quote_at - 1] == "\\":
    return True
  opens, end, closed = _quote_opens(text, quote_at, opened, stop, memo)
  if opens is None:
    # A string in double quotes that is open before the last such quote on its
    # line ends there.
    if closed:
      opens = _AFTER_STRING_RE.match(text, end, stop) is not None or (
          text[quote_at] == "'"
          and end - quote_at == _leading_backslashes(text, quote_at) + 2
          and _JOINED_WORD_RE.match(text, end, stop) is not None
          and _no_open_sq_before(text, quote_at, opened, memo)
      )
    else:
      opens = text[quote_at] == "'"
  return opens


def _end_around_strings(text: str, quote_at: int, stop: int, opened: int) -> int:
  """Returns where the string that the quote at ``quote_at`` opens ends, or -1. It
  may hold strings in the other kind of quotes.

  The quotes of a string have as many backslashes at both ends. One with more of
  them is escaped (``' password="a\\"b"'``), but for backslashes that are escaped
  themselves, and one with fewer ends the string around both. A quote of the first
  kind closes nothing in a string of the other kind (``' password="it's"'``). The
  string does not end after one of JSON around it, and ``opened`` tells which ones
  there are (see _open_dq_levels). This is bigquery_rest._diag_end_around_strings.
  """
  first = text[quote_at]
  run = _leading_backslashes(text, quote_at)
  unit = 1
  if first == '"':
    unit = _quote_open_bs_level(run) + 1
    opened &= unit - 1
  pos = quote_at + 1
  inner = -1
  while (m := _QUOTE_EVENT_RE.search(text, pos, stop)) is not None:
    start, pos = m.span()
    ch = text[pos - 1]
    if ch in "\r\n":
      break
    if ch in "rn":
      continue
    level = pos - 1 - start
    if ch == '"':
      level = _quote_open_bs_level(level)
      if opened & (level + 1) and _match_json_string_end(text, pos - 1):
        return -1
      if first != '"' and inner == -1:
        unit = level + 1
    elif not level & unit:
      level = 0
    if ch != first and inner == -1:
      inner = level
      continue
    goal = inner
    if ch == first:
      goal = unit - 1 if ch == '"' else run if run & unit else 0
    if level < goal:
      return -1
    if level == goal:
      if ch != first:
        inner = -1
      elif inner == -1:
        return pos
  return -1


# The key or flag of a pair that a value in quotes holds (`'user="a" --otp "b"'`), with
# its separator.
_PAIR_KEY = (
    r"(?:(?:\\*['\"])?[A-Za-z0-9_.-]{1,64}(?:\\*['\"])?[ \t]*([:=])[ \t]*"
    r"|--[A-Za-z0-9][A-Za-z0-9_-]{0,63}[ \t]+)"
)
_PAIR_KEY_END_RE = re.compile(rf"{_PAIR_KEY}\Z")
# A pair without quotes that comes after another one, and a line break before a pair
# whose value is in quotes.
_PLAIN_PAIR_RE = re.compile(rf"[ \t,;&]+{_PAIR_KEY}[^\s'\",;&\\]+")
_WRAPPED_PAIR_RE = re.compile(
    r"[ \t,;&]*(?:\r?\n|(?:\\+r)?\\+n)(?:[ \t]|\\+t)*"
    rf"(?={_PAIR_KEY}\\*(['\"]))"
)
# What comes after a string that is an item of a list or an object, also in Python.
_NEXT_ITEM_RE = re.compile(
    rf"{_JSON_SPACE}(?:[}}\])](?={_JSON_SPACE}(?:[,}}\])]|\\*['\"]|\Z)|[ \t]*[\r\n])"
    rf"|,{_JSON_SPACE}(?:\\*['\"]|[{{\[(]|-?[0-9]|(?i:true|false|null|none)\b)|\Z)"
)


def _end_around_pairs(
    text: str,
    quote_at: int,
    end: int,
    opened: int,
    stop: int,
    line: list[int],
    memo: dict[tuple[int, int, int, bool], bool],
) -> int:
  """Returns where the value of ``credentials`` ends that the quote at ``quote_at``
  opens and that seems to end at ``end``, when it holds pairs with values in the other
  kind of quotes.

  A quote of the first kind in such a value is an apostrophe
  (``'password="it's abc" otp="def"'``), unless the next item of a list comes after it
  or it leaves pairs of quotes for other strings. The first one after such a value ends
  all of them. In text that was cut, none may come. The value of ``credentials`` then ends
  after its last pair, or, when that one has no closing quote, with its line or with the
  string of JSON around it. A pair without quotes, or one on the next line, counts only
  with the separator of the pair before it. ``opened`` tells which strings are open around
  the value (see _open_dq_levels), ``line`` is that of _line_stop_cached, and ``memo`` that
  of _quotes_pair_up. This is bigquery_rest._diag_end_around_pairs.
  """
  first = text[quote_at]
  run = _leading_backslashes(text, quote_at)
  unit = 1 << opened.bit_length()
  # The level of the double quotes in this text, once one is known.
  level = _quote_open_bs_level(run) if first == '"' else -1
  lo = pos = quote_at + 1
  key = None
  # Each pass reads one line and starts after the one before it (see below), so there
  # are never more of them than characters.
  for _ in range(lo, stop + 1):
    line_end = min(_line_stop_cached(text, pos, line), stop)
    cut = line_end
    around = False
    opens = -1
    while (m := _QUOTE_EVENT_RE.search(text, pos, line_end)) is not None:
      start, pos = m.span()
      count = pos - 1 - start
      ch = text[pos - 1]
      if ch in "rn":
        if count % unit:
          cut = start
          break
        continue
      if ch == '"':
        count = _quote_open_bs_level(count)
        if count < level or (
            level == -1
            and opened & (count + 1)
            and _NEXT_ITEM_RE.match(text, pos) is not None
        ):
          # The string around the value ends.
          cut, around = pos - 1 - count, True
          break
        escaped = level not in (-1, count)
      else:
        escaped = count != run if run and ch == first else count & unit
      if escaped:
        continue
      if ch != first:
        if opens != -1:
          opens, end = -1, max(end, pos)
        elif found := _PAIR_KEY_END_RE.search(text, max(lo, start - 80), start):
          opens, key = pos, found
          if ch == '"':
            level = count
      elif opens == start or (
          _AFTER_STRING_RE.match(text, pos, stop) is not None
          and (
              opens == -1
              or _NEXT_ITEM_RE.match(text, pos) is not None
              or (_next_string(text, pos, level + 1, opened & level, stop) or -1) != -1
              and _quotes_pair_up(
                  text, pos, level + 1, opened & level, False, stop, memo
              )
          )
      ):
        return max(end, pos)
      elif opens == -1:
        # Another string starts.
        cut, around = start, True
        break
    if opens != -1:
      return max(end, cut)
    if key is None:
      return end
    while (m := _PLAIN_PAIR_RE.match(text, end, max(end, cut))) and m[1] == key[1]:
      end = m.end()
    m = None if around else _WRAPPED_PAIR_RE.match(text, end, stop)
    if m is None or m[1] != key[1] or m[2] == first:
      return end
    if m.end() <= lo:
      # This pass found the same line break again, as it read no pair on the line after
      # it (one whose quotes have other backslashes). That line belongs to the value too.
      return max(end, cut)
    lo = pos = m.end()
  return end


def _closes_before_next_value(
    text: str,
    quote_at: int,
    start: int,
    stop: int,
    pairs: bool,
    cursor: list[int],
    memo: dict[tuple[int, int, int, bool], bool],
) -> bool:
  """True when the quote at ``quote_at``, after a mapping key, closes a string and
  the next secret comes after it (see _is_closer_before_secret_key).

  When the same quote opens the value of that secret, both values may be masked as
  one, so the first quote then only closes a string that is open before it. When
  another quote does, the first one opens a value that holds the secret if it has
  a pair (``credentials: 'password="v" otp="w"'``), also when an earlier quote on
  the line has none (``5" token: ' password="v"'``). The text may also be cut, so
  the first one opens a value too when at most whitespace comes before the key, the
  flag, or the opening bracket after it (``token: ' --password "v" --otp "w``), or
  with ``pairs``, when the first key is one whose value often holds pairs
  (``credentials: ' & password="v" otp="w``). It closes a string otherwise
  (``token: " & password='v' host='db1'``).
  The value of that secret may be masked already. The backslashes before the quote
  start at ``start``, ``cursor`` is that of _open_dq_levels, and ``memo`` that of
  _quotes_pair_up.
  """
  m = _NEXT_MASKED_KEY_RE.match(text, quote_at + 1, stop)
  if m is not None:
    if not is_sensitive_key(m["key"]):
      return False
  else:
    m = _NEXT_SECRET_KEY_RE.match(text, quote_at + 1, stop)
    if m is None or not _is_closer_before_secret_key(text, quote_at, stop):
      return False
    gap = text[m.end("key") : m.end() - 1]
    if ":" in gap and gap.count("\\") > 3:
      # `key: "v"` is not read behind that many backslashes, so v is masked here.
      return False
  opened = _open_dq_levels(text, cursor, start)
  end = -1
  if _opens_value(text, quote_at, opened, stop, memo):
    if text[m.end() - 1] == text[quote_at]:
      return False
    opens, after, closed = _quote_opens(text, quote_at, opened, stop, memo)
    if opens or pairs or _KEY_AFTER_SPACE_RE.match(text, quote_at + 1, stop):
      return False
    if closed:
      end = after
  if end == -1 or _AFTER_STRING_RE.match(text, end, stop) is None:
    end = _end_around_strings(text, quote_at, stop, opened)
  return end == -1 or _AFTER_STRING_RE.match(text, end, stop) is None


def _opens_punctuation_value(
    text: str, lo: int, quote_at: int, run: int, stop: int
) -> bool:
  """True when the quote at ``quote_at``, after ``run`` backslashes, opens a
  value that starts with punctuation (``'$v'``).

  The same quote then closes the value on its line, or none does and text is
  glued to it (``'$v`` in text that was cut). A later quote that opens a value
  of its own (``") g(password="v"``) closes nothing. After a secret key, that
  value may start with spaces or punctuation too (``"&token=":v"``). The value
  before starts at ``lo``. This is bigquery_rest._diag_opens_punctuation_value.
  """
  body = quote_at + 1
  if _PUNCTUATION_VALUE_RE.match(text, body, stop) is None:
    return False
  i = body
  while True:
    m = _ESCAPED_QUOTE_VAL_SCAN_RE.search(text, i, stop)
    start = stop if m is None else m.start()
    j = _backslash_run_end(text, start, stop)
    if j >= stop or text[j] in "\r\n" or (j > start and text[j] in "rn"):
      # The scan of the next value would take a quote before `)` or `,` for
      # the one that closes the value before it.
      before_lo = _leading_backslashes(text, lo - 1)
      return _GLUED_TAIL_RE.match(text, body, start) is not None and not (
          text[body] in ",)]}"
          and text[lo - 1] == text[quote_at]
          and (before_lo % 2 == 0 or before_lo == run)
      )
    if text[j] == text[quote_at] and j - start == run:
      before = text[start - 1]
      if before not in "=:([{," and not before.isspace():
        return True
      if _opens_quoted_value(text, j, stop) and text[j + 1] not in ")&|.>":
        return False
      key = _key_before_value(text, body, start)
      return not (
          key is not None
          and is_sensitive_key(text[key[0] : key[1]])
          and (
              _symbol_value_starts(text, j + 1, stop)
              if text[j + 1 : j + 2] in tuple(")&|.>")
              else text[j + 1 : j + 2] in (" ", "\t")
              or _PUNCTUATION_VALUE_RE.match(text, j + 1, stop)
          )
      )
    i = j + 1


def _escaped_break_end(text: str, pos: int, stop: int) -> int:
  """Returns where the text after an escaped line break or tab starts.

  ``pos`` is right after the ``r``, ``n``, or ``t`` of the break, and the
  text after it is read up to ``stop``. More escaped line breaks right
  after it are part of the same break (``\\r\\n`` or ``\\n\\n``), and so are
  escaped tabs that indent the next line (``\\n\\t``). Tabs after a tab
  alone are not, as they may hold an empty column of tab-separated values
  (``\\t\\t``). This is bigquery_rest._diag_break_end.
  """
  end = _MORE_LINE_BREAKS_RE.match(text, pos, stop).end()
  if end > pos or text[pos - 1] in "rn":
    end = _INDENT_TABS_RE.match(text, end, stop).end()
  return end


def _glued_after_escaped_break(text: str, pos: int, stop: int) -> bool:
  """True when the text at ``pos`` is glued to the value before it.

  ``pos`` is right after an escaped line break or tab in an assignment
  value. The text is checked after the whole break, so a CRLF, a blank
  line, or an indent counts as one break (see _escaped_break_end). Glued
  text is a word that runs to ``stop`` or into a quote, ``,``, ``;``,
  ``}``, or a backslash (``\\nsecret_tail\\"``). A word before a space
  starts the next line (``\\nhost: ok``), and so does text that does not
  start with a letter, a digit, or ``_``. A secret key there starts a value
  of its own (``\\npassword=v``), and so does a word that ends with ``=`` or
  ``:`` before a quote that opens a value (``\\nhost=\\"db1\\"``) or before a
  redaction marker (``\\ndb:password=[REDACTED]``), so a second pass keeps an
  entry that the first one masked. This is the rule of
  bigquery_rest._diag_word_follows_break.
  """
  pos = _escaped_break_end(text, pos, stop)
  word = _GLUED_WORD_RE.match(text, pos, stop)
  if word is None or _BREAK_SECRET_KEY_RE.match(text, pos, stop) is not None:
    return False
  end = word.end()
  marker = text.find("[REDACTED", pos, end)
  if marker > pos and text[marker - 1] in "=:":
    return False
  if end >= stop:
    return True
  if text[end - 1] in "=:" and _opens_quoted_value(text, end, stop):
    return False
  return not text[end].isspace()


def _escape_start_before(text: str, lo: int, pos: int) -> int:
  """Returns where an escaped line break or tab that ends at ``pos`` starts.

  The escape is a run of backslashes and then ``r``, ``n``, or ``t``, and
  starts no earlier than ``lo``. Returns ``pos`` when no such escape ends
  there.
  """
  if pos - 2 < lo or text[pos - 1] not in "rnt" or text[pos - 2] != "\\":
    return pos
  i = pos - 2
  while i > lo and text[i - 1] == "\\":
    i -= 1
  return i


def _entry_gap_start(text: str, lo: int, pos: int, tabs_only: bool) -> int:
  """Returns where the gap that ends at ``pos`` starts, no earlier than ``lo``.

  With ``tabs_only``, the gap holds spaces and tabs, raw or escaped.
  Otherwise it holds whitespace, the punctuation in _NEXT_ENTRY_GAP_CHARS,
  escaped line breaks and tabs, and quotes. An odd run of backslashes
  before a quote escapes it and belongs to the gap. An even run is escaped
  backslashes and stays with the text before the gap. The ``]`` that
  closes a redaction marker is never part of the gap, so a second pass
  keeps the whole marker (``[REDACTED])token: "[REDACTED]"``). This is
  bigquery_rest._diag_gap_start.
  """
  i = pos
  while i > lo:
    ch = text[i - 1]
    if ch == "]" and _ends_with_redacted_marker(text, lo, i):
      break
    if ch in " \t" or (
        not tabs_only and (ch.isspace() or ch in _NEXT_ENTRY_GAP_CHARS)
    ):
      i -= 1
      continue
    if not tabs_only and ch in "'\"":
      run = i - 1
      while run > lo and text[run - 1] == "\\":
        run -= 1
      i = run if (i - 1 - run) % 2 == 1 else i - 1
      continue
    if tabs_only and ch != "t":
      break
    start = _escape_start_before(text, lo, i)
    if start == i:
      break
    i = start
  return i


def _end_of_joined_parts(
    text: str,
    lo: int,
    end: int,
    opened: int,
    stop: int,
    memo: dict[Any, Any],
    *,
    is_flag: bool = False,
) -> int:
  """Returns where the value whose text starts at ``lo`` ends with what a shell joins to
  its closing quote before ``end`` (see _next_part). ``opened`` tells which strings are
  open at ``lo``, and ``stop`` and ``memo`` are those of _quotes_pair_up.

  Such a part may take in the value of another entry, whose parts are read in the same
  way. After eight of them, the value ends with its line or with the string around it,
  so any text is read without too deep a recursion. This is
  bigquery_rest._diag_end_of_joined_parts."""
  part = _next_part(text, end, opened, stop, memo)
  if part is None:
    return end
  levels = _open_dq_levels(text, [0, 0, 0, lo, opened], part)
  stop = min(_line_stop_cached(text, part, memo.setdefault("line", [0, -1])), stop)
  depth = memo.get("depth", 0)
  if depth == 8:
    while (at := text.find('"', part, stop)) != -1:
      level = _quote_open_bs_level(_leading_backslashes(text, at))
      if levels & (level + 1):
        return max(end, at - level)
      part = at + 1
    return stop
  memo["depth"] = depth + 1
  after = _scan_assign_val_end(
      text,
      part,
      _FLAG_STOP_CHARS if is_flag else _ENV_STOP_CHARS,
      [stop],
      quote_cursor=[part, levels & 1, 0, part, levels],
      pair_memo=memo,
      later=True,
  )
  memo["depth"] = depth
  return max(end, after)


def _end_after_openers(
    text: str,
    lo: int,
    end: int,
    opened: int,
    stop: int,
    memo: dict[tuple[int, int, int, bool], bool],
    closed: bool,
    *,
    is_flag: bool = False,
) -> int:
  """Returns where a value after ``lo`` ends that seems to end before ``end``, after
  a quote. That quote opens the value of another entry when a secret key comes
  before it and the quotes after it show that it opens a string
  (``token=" & api_key="a' password="v"``). The value then ends after that one. When
  they do not tell, it ends before the gap ahead of that key. So it does after eight
  such quotes, as the many values of one line must not be read again for each of
  them. ``closed`` tells whether a quote closes the value, as a shell may join more to
  it then. The other arguments are those of _quote_opens. This is
  bigquery_rest._diag_end_after_openers."""
  for left in range(8, -1, -1):
    if text[end - 1] not in "'\"":
      break
    op_bs = _leading_backslashes(text, end - 1)
    key = _key_before_value(text, lo, end - 1 - op_bs)
    if key is None or not is_sensitive_key(text[key[0] : key[1]]):
      break
    opens, after, closed_op = _quote_opens(text, end - 1, opened, stop, memo)
    if opens is False:
      break
    if not opens or after <= end or not left:
      gap = _entry_gap_start(text, lo, key[0], False)
      return gap if lo < gap < key[0] else end
    if closed_op and after - end == op_bs + 1:
      after = _end_of_joined_parts(
          text, lo, after, opened, stop, memo, is_flag=is_flag
      )
    end, closed = after, closed_op
  if closed:
    end = _end_of_joined_parts(
        text, lo, end, opened, stop, memo, is_flag=is_flag
    )
  return _end_with_open_string(
      text, lo, end, opened, stop, memo, is_flag=is_flag
  )


def _next_entry_before_quote(
    text: str,
    lo: int,
    run_start: int,
    quote_at: int,
    stop: int,
    *,
    outer: bool = False,
    cursor: list[int] | None = None,
    memo: dict[tuple[int, int, int, bool], bool] | None = None,
    is_flag: bool = False,
) -> tuple[int, int] | None:
  """Finds the key of the next entry right before a quote.

  A value in quotes starts at ``lo``, and a quote that would end it is at
  ``quote_at``, after the backslashes from ``run_start``. When the value of an
  entry may start right after that quote (see _opens_next_entry_value) and
  ``key=`` or ``key:`` comes right before it, after whitespace, punctuation such
  as ``,``, ``&``, or a bracket, a quote, or an escaped line break or tab, the
  quote opens the value of the next entry (``password="abc host="db1"``,
  ``api_key=\\'abc"token='xyz'``). The value before it then has no closing quote
  of its own. A single quote may also come after an even run of backslashes, a
  shell escape in a JSON string (``password=\\\\'abc token=\\\\'v\\\\'``), and a
  double quote after an escaped backslash (``token=\\\\"v\\\\"``). After
  a secret key, the value may also start with punctuation, when the other quotes
  on the line show that this one opens it (see _quote_opens), or, when they do
  not tell, the text up to the next one or right after it does (see
  _opens_punctuation_value and _AFTER_STRING_RE). With ``outer``, the quote is a
  double quote that would close the string around a single-quoted value, and
  after a secret key any character may follow it
  (``token=\\\\'abc password=":v"``): the scan of that key then tells a value
  from the end of a JSON string. A flag with a secret name may have a space
  before its value instead (``--token 'abc --password 'v'``).

  Returns where the key starts and where the value ends, or None. The value ends
  before the gap ahead of the key, unless that word may be a part of the secret.
  It may be one in text that was cut, as the quote may close the value too, when
  nothing comes before it (``password="b_token="v"``), or when it comes after
  ``=`` or ``:`` and is no plain key (``password="a=b_token="v"``). The value
  then ends where that of the next entry does, and so does one that only holds a
  gap (``token=" & password="v"``), or one before a secret key in quotes
  (``api_key: "a, 'password': "v"``). Each walk stops at ``lo``, and a key has at
  most 64 characters. ``cursor`` is that of _open_dq_levels, and ``memo`` that
  of _quotes_pair_up. This is bigquery_rest._diag_next_entry.
  """
  if run_start - 1 > lo and text[run_start - 1] in "'\"":
    prev_bs = _leading_backslashes(text, run_start - 1)
    pair_at = run_start - 2 - prev_bs
    if not (
        pair_at - prev_bs >= lo
        and text[pair_at] == text[run_start - 1]
        and _leading_backslashes(text, pair_at) == prev_bs
    ):
      # The quote before this one opens the value, which starts with a quote.
      quote_at = run_start = run_start - 1
      run_start -= prev_bs
      outer = False
  run = quote_at - run_start
  if (
      run > _MAX_QUOTE_ESCAPE
      if text[quote_at] == "'"
      else _quote_open_bs_level(run) > 7
  ):
    # Many levels of JSON write the quote this way.
    return None
  key_pos = run_start
  while key_pos - 2 >= lo and text[key_pos - 1] in "'\"":
    eq_q = text[key_pos - 1]
    eq_bs = _leading_backslashes(text, key_pos - 1)
    prev_q = key_pos - 2 - eq_bs
    if (
        prev_q - eq_bs < lo
        or text[prev_q] != eq_q
        or _leading_backslashes(text, prev_q) != eq_bs
    ):
      break
    key_pos = prev_q - eq_bs
  if (
      key_pos == run_start
      and run == 0
      and run_start - 1 > lo
      and text[run_start - 1] in "'\""
      and text[run_start - 1] != text[quote_at]
      and _leading_backslashes(text, run_start - 1) == 0
  ):
    key_pos = run_start - 1
  key = _key_before_value(text, lo, key_pos)
  if key is None:
    return None
  i, key_end, key_is_flag = key
  secret = is_sensitive_key(text[i:key_end])
  if not secret and (key_is_flag or i >= key_end or text[i] in "0123456789.-"):
    return None
  opens: bool | None = _opens_next_entry_value(text, quote_at, stop) or None
  if not secret and not opens:
    return None
  string_end = -1
  opened = 0
  empty_joined = False
  one = closed = False
  tells: bool | None = None
  if secret and not outer:
    if memo is not None:
      depth = _leading_backslashes(text, lo - 1)
      opened = _open_dq_levels(text, cursor, lo - 1 - depth)
      if text[lo - 1] == '"':
        # A string that seems to be open at the level of this quote is not.
        opened &= _quote_open_bs_level(depth)
      tells, string_end, closed = _quote_opens(
          text, quote_at, opened, stop, memo
      )
      opens = opens or tells
      empty_joined = (
          closed
          and string_end - quote_at == run + 2
          and _next_part(text, string_end, opened, stop, memo) is not None
      )
      if empty_joined:
        opens = True
      one = opens is None and not closed and (not run or text[quote_at] == '"')
    if opens is False or (
        opens is None
        and not _opens_punctuation_value(text, lo, quote_at, run, stop)
        and not (closed and _AFTER_STRING_RE.match(text, string_end, stop))
        and not empty_joined
    ):
      return None
  if i <= lo:
    if not opens or string_end == -1:
      return None
    if empty_joined:
      string_end = _end_of_joined_parts(
          text, lo, string_end, opened, stop, memo, is_flag=is_flag
      )
    return i, _end_after_openers(
        text, lo, string_end, opened, stop, memo, closed, is_flag=is_flag
    )
  if not secret:
    gap = _entry_gap_start(text, lo, i, True)
    if _escape_start_before(text, lo, gap) == gap and _follows_secret_key(
        text, lo, gap
    ):
      # The word is the value of that key, or its start (``token: Zm9v="``).
      return None
  end = i
  if secret and text[i - 1] in "=:":
    # `db:` or `db=` may come right before a secret key.
    plain = _PLAIN_SECRET_KEY_RE.fullmatch(text, i, key_end) is not None
    if plain or string_end != -1:
      end -= 1
      one = one or not plain
  end = _entry_gap_start(text, lo, end, False)
  if end == i or end <= lo and string_end == -1:
    return None
  if (
      text[key_end:key_pos] == "="
      and end > lo
      and text[i - 1] not in " \t,;(&|=:'\"\\"
      and all(
          not text[j].isspace()
          and text[j] not in ";|&,()[]{}<>`"
          and not (text[j] == "\\" and j + 1 < i and text[j + 1] in "rnt")
          for j in range(lo, i)
      )
  ):
    if not secret:
      return None
    if (
        not closed
        and _PLAIN_SECRET_KEY_RE.fullmatch(text, i, key_end) is None
        and any(ch.isdigit() for ch in text[i:key_end])
    ):
      if string_end == -1:
        return None
      one = True
  if secret and not outer:
    # No string ends right before a word.
    fits = (
        not closed
        or empty_joined
        or _AFTER_STRING_RE.match(text, string_end, stop) is not None
    )
    if _is_closer_before_secret_key(text, quote_at, stop, string_end if fits else -1):
      return None
  if text[i - 1] in "'\"":
    # The scan for the value of a key in quotes knows fewer levels of JSON.
    one = one or text[_backslash_run_end(text, key_end, quote_at)] == text[i - 1]
  if opened & ~_open_dq_levels(text, [0, 0, 0, lo, opened], end):
    # The value took in the end of a string around it, so the strings of JSON
    # stay whole only when its closing quote is masked too. When no string ends
    # there, the text goes on in the value of the key, which is masked on its own.
    one = one or closed or _ends_string_around(text, string_end, stop)
  if string_end != -1 and (one or end <= lo):
    if empty_joined:
      string_end = _end_of_joined_parts(
          text, lo, string_end, opened, stop, memo, is_flag=is_flag
      )
    end = _end_after_openers(
        text, lo, string_end, opened, stop, memo, closed, is_flag=is_flag
    )
  return i, end


def _closes_open_string(
    text: str, quote_at: int, opened: int, memo: dict[Any, Any]
) -> bool:
  """True when the quote at ``quote_at`` closes a string that opens before it on
  its line, so it opens no value (``["api_key:", 1]``). A quote right after a word
  opens no string (``5" x``), and a line break escaped in the JSON around the text
  ends the line. ``opened`` is that of _no_open_sq_before."""
  run = _leading_backslashes(text, quote_at)
  if text[quote_at] == "'":
    if _no_open_sq_before(text, quote_at, opened, memo):
      return False
    # A string may end at `\'`, as in a shell, or go on, as in Python. It goes on
    # after the apostrophe of a contraction (`'it\'s api_key:'`).
    before = text.rfind("'", 0, quote_at)
    while (bs := _leading_backslashes(text, before)) > run and (
        text[before - bs - 1 : before - bs].isalpha()
        and text[before + 1].isalpha()
        and _APOSTROPHE_REST_RE.match(text, before + 1) is not None
    ):
      before = text.rfind("'", 0, before)
    return bs <= run
  at = _unquoted_dq_open_at(text, quote_at, _quote_open_bs_level(run), memo)
  return (
      at != -1
      # It reads only what is before the quote, which is the same for both kinds.
      and _is_single_quote_opener(text, at)
      and all(
          len(m[1]) > run for m in _ESCAPED_BREAK_RE.finditer(text, at, quote_at)
      )
  )


def _may_open_value(
    text: str,
    quote_at: int,
    opened: int,
    stop: int,
    memo: dict[tuple[int, int, int, bool], bool],
) -> bool:
  """True when the quote at ``quote_at``, right after a secret key, may open a
  value: the other quotes on the line show it (see _quote_opens), or, when they do
  not tell, what comes after it or after its string does. The other arguments are
  those of _quote_opens. This is bigquery_rest._diag_may_open_value."""
  opens, string_end, closed = _quote_opens(text, quote_at, opened, stop, memo)
  if opens is not None:
    return opens
  run = _leading_backslashes(text, quote_at)
  return (
      _opens_next_entry_value(text, quote_at, stop)
      or (
          closed
          and (
              _AFTER_STRING_RE.match(text, string_end, stop) is not None
              or (
                  string_end - quote_at == run + 2
                  and _next_part(text, string_end, opened, stop, memo) is not None
              )
          )
      )
  )


def _secret_key_at_end(
    text: str,
    lo: int,
    end: int,
    stop: int,
    cursor: list[int] | None,
    memo: dict[tuple[int, int, int, bool], bool],
) -> tuple[int, int, bool] | None:
  """Finds the secret key at the end of an unquoted value that starts at ``lo``
  and stops at ``end``, when the value of that key comes next.

  An unquoted value stops at a space or a quote, so it may take in the key of
  the next entry (``user=x&password='v'``, ``user=x&password = v``). It does not
  when the quote closes a string around the value (``"password=x_token="``), or
  when only a space follows (``password=x_token= host=db1``): the value itself
  may end so, as padded Base64 does. After a plain key or flag, the value may
  come after a space too (``user=x&token= v``, ``user=x&--token v``), but
  another field is none (see _NO_VALUE_RE).

  Returns where the value ends before the gap ahead of that key, where the value
  of the key starts, and whether the key is certain: a plain one such as
  ``password`` or ``--token``. Any other one (``x_token``) may be a part of the
  value. One ``=`` or ``:`` may end the gap (``db:password='v'``). A key has at
  most 64 characters. ``cursor`` and ``memo`` are those of
  _next_entry_before_quote. This is bigquery_rest._diag_secret_key_at_end.
  """
  sep = end - _leading_backslashes(text, end)
  while (start := _escape_start_before(text, lo, sep)) != sep:
    sep = start
  glued = sep > lo and text[sep - 1] in "=:"
  key_end = sep - 1 if glued else end
  key = key_end
  floor = max(lo, key_end - 64)
  while key > floor and text[key - 1] in _NEXT_ENTRY_KEY_CHARS:
    key -= 1
  if key < key_end and text[key] in "rnt" and text[key - 1] == "\\":
    key += 1
  if not _bare_secret_entry_starts(text, key, stop):
    return None
  plain = _PLAIN_SECRET_KEY_RE.fullmatch(text, key, key_end) is not None
  if glued or text.startswith("--", key):
    # A flag needs a space before its value, and only a plain key may have one.
    spaced = text[end : end + 1].isspace()
    if not (plain if spaced else glued):
      return None
    start = _VALUE_SPACE_RE.match(text, end, stop).end()
    if start == end:
      # The value holds the backslashes before a quote that a shell escapes.
      start -= _leading_backslashes(text, end)
    quote_at = _backslash_run_end(text, start, stop)
    if quote_at < stop and text[quote_at] in "'\"":
      opened = _open_dq_levels(text, cursor, lo)
      if not _may_open_value(text, quote_at, opened, stop, memo):
        return None
    elif _REDACTED_VALUE_RE.match(text, start, stop) is None and (
        not spaced or _NO_VALUE_RE.match(text, start, stop) is not None
    ):
      return None
  else:
    m = _KEY_SEPARATOR_RE.match(text, end, stop)
    if m is None:
      return None
    start = m.end()
  gap = key if key == lo else _entry_gap_start(
      text, lo, key - (text[key - 1] in "=:"), False
  )
  if lo < gap == key:
    return None
  return gap, start, plain


def _after_escaped_break(text: str, pos: int, stop: int) -> int:
  """Returns where the text after an escaped line break or tab at ``pos``
  starts, or -1 when none is there.

  Any run of backslashes may come before the ``r``, ``n``, or ``t``, so the
  break of JSON in JSON counts too.
  """
  j = pos
  while j < stop and text[j] == "\\":
    j += 1
  return j + 1 if pos < j < stop and text[j] in "rnt" else -1


def _marker_ends_at_escaped_break(text: str, pos: int, stop: int) -> bool:
  """True when an escaped line break or tab ends a value after a marker.

  ``pos`` is right after a redaction marker that starts an assignment
  value. The marker is the whole value unless the text after the break is
  glued to it (see _glued_after_escaped_break), so a second pass keeps the
  text that the first pass kept after an escaped break.
  """
  after = _after_escaped_break(text, pos, stop)
  return after != -1 and not _glued_after_escaped_break(text, after, stop)


def _entry_follows_marker(text: str, pos: int, stop: int) -> bool:
  """True when the next entry comes right after a marker that ends at
  ``pos``.

  The entry is a gap, ``key=`` or ``key:``, and then a quote that could
  open a value (see _opens_quoted_value) or a marker. After a secret key, any
  double quote could. A first pass ends a value before such an entry when its
  value starts as _next_entry_before_quote needs, so a second pass keeps the
  marker as the whole value. This is bigquery_rest._diag_entry_follows.
  """
  entry = _ENTRY_AFTER_MARKER_RE.match(text, pos, stop)
  if entry is None:
    return False
  rest = entry.end()
  q = rest
  while q < stop and text[q] == "\\":
    q += 1
  if q < stop and text[q] in "'\"":
    run = q - rest
    return (
        run in (0, 1, 3, 7) or (_is_shell_escape(run) and text[q] == "'")
    ) and (
        _opens_quoted_value(text, rest, stop)
        or (text[q] == '"' and is_sensitive_key(entry.group(1)))
    )
  return _REDACTED_VALUE_RE.match(text, rest, stop) is not None


def _is_whole_value(text: str, marker_end: int, stop: int) -> bool:
  """True when a marker that starts a value and ends at ``marker_end`` is all of it,
  so a second pass keeps the text that the first pass kept after it: the next entry, an
  operator that ends a command, a separator, or an escaped line break."""
  return marker_end < stop and (
      _GLUED_ASSIGN_START_RE.match(text, marker_end, min(stop, marker_end + 68))
      is not None
      or _marker_ends_at_escaped_break(text, marker_end, stop)
      or _entry_follows_marker(text, marker_end, stop)
      or _NEXT_MASKED_KEY_RE.match(text, marker_end, stop) is not None
      or _SEPARATORS_AFTER_MARKER_RE.match(text, marker_end, stop) is not None
      or text.startswith(("&&", "||"), marker_end)
  )


# The characters after the closing quote of a value in plain quotes that
# end a bare marker in place of the value. A second pass ends an assignment
# value at each of them, and bigquery_rest._scan_diag_plain_value ends a
# value at each one but ``)`` and ``]``, which bigquery_rest._diag_bracket_cut
# cuts when the value never opened them (``func(key=[REDACTED])``).
_BARE_MARKER_END_CHARS = frozenset(",;)}]\"'")


def _bare_marker_ends_at(text: str, pos: int) -> bool:
  """True when a bare marker that ends at ``pos`` ends the value there.

  That is so at the end of the text, before whitespace or a character in
  _BARE_MARKER_END_CHARS, and before an odd run of backslashes and then a
  quote, which is an escaped quote (``key=[REDACTED]\\"`` in a JSON
  string). A second pass and bigquery_rest end the value there too, so
  they keep the text after the marker.
  """
  n = len(text)
  if pos >= n or text[pos].isspace() or text[pos] in _BARE_MARKER_END_CHARS:
    return True
  j = pos
  while j < n and text[j] == "\\":
    j += 1
  return (j - pos) % 2 == 1 and j < n and text[j] in "'\""


def _glued_after_quote(text: str, pos: int) -> bool:
  """True when the text at ``pos``, right after the closing quote of a value,
  is glued to the value: text where a bare marker would not end the value (see
  _bare_marker_ends_at), or, after an escaped line break or tab, a glued word
  that does not start with the secret key of the next entry.
  """
  n = len(text)
  after = _after_escaped_break(text, pos, n)
  if after != -1:
    entry = _BREAK_SECRET_ENTRY_RE.match(text, _escaped_break_end(text, after, n))
    if entry is not None and is_sensitive_key(entry.group(1)):
      return False
    return _glued_after_escaped_break(text, after, n)
  return not _bare_marker_ends_at(text, pos)


# A word right after a closing quote. It is none when it is a key: `host=`, or
# `host": ` in text whose quotes do not pair up. Two equals signs may end Base64
# instead.
_JOINED_WORD_RE = re.compile(
    r"(?![A-Za-z0-9_][A-Za-z0-9_.-]{0,63}"
    r"(?:[ \t]*(?:[:=](?!=)|==(?:\w|['\"](?![\s,;:)}\]]|\Z)))|\\*['\"][ \t]*:))[\w$]"
)


# A word that ends in a flag, before its value (`'v's--token w`).
_GLUED_FLAG_RE = re.compile(
    r"[A-Za-z0-9_.-]{0,63}?--([A-Za-z0-9][A-Za-z0-9_.-]{0,63})(?:\s|\\+[rnt])+\S"
)
# A key in quotes right after a closing quote (`'v'"token": `). It is no part of the
# value before it.
_GLUED_KEY_RE = re.compile(
    r"(\\*)(['\"])[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\1\2(?:\s|\\+[rnt])*:"
)
# Such a key up to its value, also when no pass masks this value, as the key has no
# colon after it or two kinds of quotes around it (`'v'"token"="w"`).
_GLUED_QUOTED_KEY_RE = re.compile(
    r"\\*['\"]([A-Za-z0-9_][A-Za-z0-9_.-]{0,63})\\*['\"](?:\s|\\+[rnt])*[:=]"
    r"(?:\s|\\+[rnt])*(?=\S)"
)


# A quote between two strings that a shell joins: an apostrophe after a backslash, or
# one in double quotes (`'it'\''s'`, `'it'"'"'s'`).
_JOINED_QUOTE_RE = re.compile(r"(?:(\\+)'|(\\*)\"(\\*)'\2\")(?=(\\*)')")

# An apostrophe after a string: the one of a possessive or a contraction (``"abc"'s
# owner``), or one before an apostrophe that a shell command writes (``"abc"'\''``). It
# opens no string.
_APOSTROPHE_RE = re.compile(
    r"'(?:(?:s|t|re|ve|ll|d|m)(?=[\s,.;:!?)\]}]|(\\*)\"\s*[,:}\]]|\Z)|\\+'')"
)


# The code between two strings that an operator joins (`"token=" + quote("abc")`).
_CODE_GAP_RE = re.compile(r"\s*[+%]\s*(?:[\w.]*\()*[bfru]{0,2}", re.IGNORECASE)


# A word glued to an escaped apostrophe, which may start with any symbol, also
# one that JSON escapes (`\u00a3`), and the `=` or `:` after it when it ends in
# a key.
_APOSTROPHE_WORD_RE = re.compile(
    r"((?:[^\s'\",;}\\]|\\+[^\\rnt'\"\s]"
    r"|(?<![=:(\[{&|<>])(?:\\*\"(?=\w)|\\+'(?=[^\s'\",;:)}\]\\])))+)"
    r"(?:\s*[:=])?"
)
# The same after `,`, `;`, or a closing bracket, which often follow the quote
# that closes a value: one long word up to a quote or the end of the text.
_BRACKET_TAIL_RE = re.compile(
    r"[,;)}\]]+[^\s'\"\\,;:=()\[\]{}&|<>]{4,}"
    r"(?:'(?=[\s,;:)}\]\"\\]|\Z)|(?=\\*(?:\"|\Z)))"
)
# A flag or a scheme at the end of such a word: its value comes after a space.
_APOSTROPHE_FLAG_RE = re.compile(
    r"(?:--[A-Za-z0-9]\w*(?:-\w+)*|(?i:bearer|basic))$"
)
# Shell operators that end such a word: at its end, or `&` before the key of an
# entry whose value is in quotes (`&host='v'`). Any other one may be part of the
# secret, but `&&` and `||` end the word too when more text follows it and it
# holds no quotes.
_WORD_END_RE = re.compile(
    r"(?<![&|<>])(?:[&|<>]+(?=\s|\Z)"
    r"|&+(?=[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\s*[:=]\s*(?:'[^\s'\",;:)}\]\\]"
    r"|(\\*)\"[^\s'\",;:)}\]\\][^'\"\\\r\n]*\1\")))"
)
_COMMAND_END_RE = re.compile(rf"&&|\|\||{_WORD_END_RE.pattern}")
# What may come between a key's separator and the first character of its value.
_VALUE_GAP_RE = re.compile(r"(?:\s|\\+[rnt])*(\\*['\"])?")


def _escape_letter_in_secret(text: str, pos: int, run: int, stop: int) -> int:
  """Returns where the ``r``, ``n``, or ``t`` of an escape at ``pos`` is when the
  escape is part of a secret in quotes that ``run`` backslashes escape, or -1.

  Each JSON string around the secret doubles its backslashes. When ``run`` does
  not divide their number, the escape is a line break or tab of such a string.
  With more than ``run``, there are escaped ones of the secret among them
  (``'it\\'\\\\n1'``). With as many, the escape is one of the secret when text is
  glued to it (see _glued_after_escaped_break). The escapes right after it are
  then in the same break (``\\n\\t``), so the last one counts, and a long break is
  read once.
  """
  after = _backslash_run_end(text, pos, stop)
  count = after - pos
  if not count or count % run or after >= stop or text[after] not in "rnt":
    return -1
  if count == run:
    if not _glued_after_escaped_break(text, after + 1, stop):
      return -1
    nxt = after
    while nxt < stop and text[nxt] in "rnt":
      after = nxt
      nxt = _backslash_run_end(text, after + 1, stop)
      if nxt == after + 1 or (nxt - after - 1) % run:
        break
  return after


def _follows_secret_key(text: str, lo: int, pos: int) -> bool:
  """True when a secret key after ``lo`` comes right before ``pos`` (see
  _key_before_value). This is bigquery_rest._diag_follows_secret_key."""
  key = _key_before_value(text, lo, pos)
  return key is not None and is_sensitive_key(text[key[0] : key[1]])


def _next_plain_quote(
    text: str, lo: int, unit: int, stop: int, opened: int
) -> tuple[int, int, bool]:
  """Finds the first single quote after ``lo`` that _closing_quote_after may take.

  Returns where it starts and ends. When the line or the string around the value
  ends first, that is where the search stopped, and -1. The last item tells
  whether a double quote that no word holds comes before it.
  """
  at = lo
  loose = False
  break_end = -1
  while (m := _QUOTE_EVENT_RE.search(text, at, stop)) is not None:
    start, at = m.span()
    run = at - 1 - start
    ch = text[at - 1]
    if ch == '"':
      word_after = _is_word_char(text, at, stop)
      if _is_outer_quote(run, unit, opened) and not word_after:
        return start, -1, loose
      if not word_after or not _is_word_char(text, start - 1, stop):
        loose = True
    elif ch != "'":
      if ch in "\r\n":
        return start, -1, loose
      if at > break_end and _glued_after_escaped_break(text, at, stop):
        # The secret goes on after the line break, unless a key comes there.
        at = _escaped_break_end(text, at, stop)
        if text[_GLUED_WORD_RE.match(text, at, stop).end() - 1] in "=:":
          return start, -1, loose
      elif run % unit:
        return start, -1, loose
      elif at > break_end:
        break_end = _escaped_break_end(text, at, stop)
    elif not run & unit:
      return start, at, loose
  return stop, -1, loose


def _closing_quote_after(
    text: str,
    lo: int,
    unit: int,
    stop: int,
    glued: bool,
    opened: int,
    memo: dict[tuple[int, int, int, bool], bool],
) -> tuple[int, int] | None:
  """Finds the quote that closes a value in plain single quotes after an
  apostrophe in it that ``unit`` backslashes escape and that ends at ``lo``.

  It is the first single quote on the line, and in the string around the value,
  that is not escaped, unless it opens another value. After a word it opens
  none, so it closes the value when the text at ``lo`` is ``glued`` to the
  apostrophe, and only words hold double quotes up to there. Else what comes
  right after it may tell (see _NOT_AFTER_STRING_RE), or the quotes on the rest
  of the line do (see _quotes_pair_up): they pair up after the one that closes
  the value, or else after the apostrophe, which then ended the value itself, as
  in a shell (``'abc\\' && cut -d ',' f``). When neither or both is so, as in
  text that was cut, the character after the quote decides (see
  _AFTER_STRING_RE), unless a secret key comes right before the quote.

  Returns where the quote starts, with the backslashes before it, and where it
  ends, or None. As it is no later than the quote that opens the next such value,
  a line is read once for all of them. This is
  bigquery_rest._diag_closing_quote_after.
  """
  start, at, loose = _next_plain_quote(text, lo, unit, stop, opened)
  if at == -1:
    return None
  if (
      glued
      and not loose
      and not _is_single_quote_opener(text, start)
      and _escape_start_before(text, lo, start) == start
  ):
    return start, at
  if _NOT_AFTER_STRING_RE.match(text, at, stop) is not None:
    return None
  closes = _quotes_pair_up(text, at, unit, opened, False, stop, memo)
  # No string comes right after the one that the apostrophe ends.
  ended = text[_backslash_run_end(text, lo, stop)] != '"' and _quotes_pair_up(
      text, lo, unit, opened, True, stop, memo
  )
  if closes == ended:
    after = _AFTER_STRING_RE.match(text, at, stop)
    closes = after is not None and not _follows_secret_key(text, lo, start)
  return (start, at) if closes else None


def _secret_end_before_key(text: str, lo: int, pos: int) -> int:
  """Returns where a secret ends before a key at ``pos``, no earlier than ``lo``.

  It ends before the operators right ahead of the key (``x&token:``), if any, or
  else after its last word (``x).token:``). An escaped line break or tab after
  that word stays too. This is bigquery_rest._diag_secret_end_before_key.
  """
  end = pos
  while end > lo and text[end - 1] in "&|<>":
    end -= 1
  if end < pos:
    return end
  while end > lo:
    if (start := _escape_start_before(text, lo, end)) != end:
      end = start
    elif text[end - 1].isalnum() or text[end - 1] in "_$":
      break
    else:
      end -= 1
  return end


def _apostrophe_tail_end(
    text: str,
    val_start: int,
    val_end: int,
    nul_bounds: tuple[int, ...],
    masked: set[int],
    stop_chars: frozenset[str],
    dq_cursor: list[int],
    pair_memo: dict[tuple[int, int, int, bool], bool],
) -> tuple[int, bool, tuple[int, int] | None]:
  """Returns where the text ends that may belong to a value in plain single
  quotes after an escaped apostrophe, or ``val_end`` when none may, whether that
  text ends before a key that must stay in sight, and where the text in the
  quotes starts and ends, or None when no closing quote is found.

  After backslashes, a shell closes the value at the first quote (``'abc\\'``),
  but Python source and a JSON string that holds it escape an apostrophe
  (``'it\\'s'``). The text after that quote may then be the rest of the secret,
  up to the quote that closes it (see _closing_quote_after), and so may a word
  joined to that one, which ends at one of ``stop_chars``. ``dq_cursor`` tracks
  the open strings for calls with values in order (see _open_dq_levels), and
  ``pair_memo`` keeps what _quotes_pair_up found.

  Without a closing quote, as in text that was cut, the word glued to the first
  one may still belong to the secret, up to a shell operator that ends a command
  or comes before the next entry (see _WORD_END_RE). It does not when it starts
  with a secret key or flag. When it holds one whose value starts at none of the
  offsets in ``masked`` (``'abc\\'x&token: v``), the text ends before that key (see
  _secret_end_before_key): bigquery_rest may mask that value, but only while it
  can see the key.

  This only guesses, so callers mask this text but still scan it for other
  secrets.
  """
  n = len(text)
  quote_at = val_end - 1
  run = _leading_backslashes(text, quote_at)
  if text[val_start] not in "'\"\\":
    # An unquoted value may go on in quotes (see _secret_key_at_end).
    val_start = max(val_start, text.find("'", val_start, quote_at))
  if (
      text[val_start] != "'"
      or text[val_start - 1 : val_start] == "\\"
      or text[quote_at] != "'"
      or not 0 < run < quote_at - val_start
  ):
    return val_end, False, None
  # In JSON, the backslashes double at each level, so the lowest bit of the run is
  # the part that escapes the quote. The rest are backslashes of the secret.
  run_start = quote_at - run
  run &= -run
  nb_idx = bisect_right(nul_bounds, quote_at)
  stop = nul_bounds[nb_idx] if nb_idx < len(nul_bounds) else n
  after = _backslash_run_end(text, val_end, stop)
  body = max(val_end, _escape_letter_in_secret(text, val_end, run, stop))
  glued = text[after : after + 1] == "'" or _glued_after_quote(text, body)
  opened = _open_dq_levels(text, dq_cursor, val_start)
  if (
      run > 1 << opened.bit_length()
      and not _is_word_char(text, val_end, stop)
      and not _follows_secret_key(text, val_start, run_start)
  ):
    # Fewer strings are open around the value, so these backslashes are all part
    # of it (`'abc\\'` in Python source).
    return val_end, False, None
  closer = _closing_quote_after(
      text, val_end, run, stop, glued, opened, pair_memo
  )
  if closer is not None:
    start, end = closer
    literal = (val_start + 1, end - 1)
    if text[start - 1] == '"':
      # Both quotes stay, as after a word that ends there.
      return start - 1 - _leading_backslashes(text, start - 1), False, literal
    if _JOINED_WORD_RE.match(text, end, stop) is None:
      return end, False, literal
    i = end
    while i < stop and text[i] not in stop_chars and text[i] not in "\\\f\v":
      i += 1
    key = _secret_key_at_end(text, end, i, stop, dq_cursor, pair_memo)
    return key[0] if key is not None and key[2] else i, False, literal
  if not glued:
    tail = _BRACKET_TAIL_RE.match(text, val_end, stop)
    if tail is None:
      return val_end, False, None
    end = tail.end()
    after = _backslash_run_end(text, end, stop)
    return after - (after - end) % (2 * run), False, None
  word = _APOSTROPHE_WORD_RE.match(text, body, stop)
  if word is None:
    return val_end, False, None
  while (after := _escape_letter_in_secret(text, word.end(1), run, stop)) != -1:
    word = _APOSTROPHE_WORD_RE.match(text, after, stop)
  end = word.end(1)
  more = text[end : end + 1].isspace()
  # Backslashes after the word belong to the secret, but not one that escapes a
  # quote.
  after = _backslash_run_end(text, end, stop)
  if text[after : after + 1].isspace():
    end = after
  else:
    end = after - (after - end) % (2 * run)
    more = more or text[end : end + 1] == "'"
  more = more and text.find('"', body, end) == text.find("'", body, end) == -1
  op = (_COMMAND_END_RE if more else _WORD_END_RE).search(
      text, val_end, min(stop, word.end() + 80)
  )
  if op is not None and op.start() < end:
    end = op.start()
  keys = list(_GLUED_ASSIGN_START_RE.finditer(text, body, word.end()))
  keys.extend(_APOSTROPHE_FLAG_RE.finditer(text, body, word.end(1)))
  for key in keys:
    name = key.group().rstrip("=:").rstrip().lstrip("-")
    if name.lower() in ("bearer", "basic") or is_sensitive_key(name):
      start = key.start()
      gap = _VALUE_GAP_RE.match(text, key.end(), stop)
      if masked.isdisjoint((gap.start(1), gap.end())):
        if start == body:
          # The secret may run up to the last part of the name (`x.token:`),
          # which is all that bigquery_rest needs.
          part = _BREAK_SECRET_KEY_RE.search(text, body, key.end())
          start = body if part is None else part.start()
        return min(end, _secret_end_before_key(text, val_end, start)), True, None
      if start == body:
        return val_end, False, None
      if text[start - 1] in "&|<>":
        return min(end, _secret_end_before_key(text, val_end, start)), False, None
  return end, False, None


def _text_in_quotes(
    text: str, val_start: int, val_end: int
) -> tuple[int, int] | None:
  """Returns where the text in the quotes of a value starts and ends, or None
  when its own quote does not close it. The quotes may be escaped, also single
  ones by a shell, after an even run of backslashes."""
  bs = 0
  while val_start + bs < val_end and text[val_start + bs] == "\\":
    bs += 1
  body = val_start + bs + 1
  close_at = val_end - 1 - bs
  if close_at <= body:
    return None
  quote = text[val_start + bs]
  if quote not in ('"', "'") or text[val_end - 1] != quote:
    return None
  if bs not in (0, 1, 3, 7) and not (quote == "'" and _is_shell_escape(bs)):
    return None
  if bs:
    run_start = val_end - 1
    while run_start > body and text[run_start - 1] == "\\":
      run_start -= 1
    if not _matches_bs_quote_count(val_end - 1 - run_start, bs):
      return None
  return body, close_at


def _assign_val_span(
    text: str,
    val_start: int,
    val_end: int,
    keep_quotes: bool = False,
    *,
    is_flag: bool = False,
) -> tuple[int, int, str, int, int]:
  """Returns the span that masks an assignment value.

  A value in escaped quotes that its own quote closes (``key=\\"v\\"`` in a
  JSON string) is masked inside its quotes. Both quotes stay, so JSON stays
  valid and a second pass finds a value that is already redacted. A value
  in plain quotes is masked inside them when text glued to the value comes
  right after it (see _glued_after_quote), such as ``key="v"&next=1`` or
  ``key='v'\\nnext=1`` in a JSON string, and with ``keep_quotes``.
  So is a value in shell-escaped single quotes, after an even run of
  backslashes (``key=\\\\'v\\\\'&next=1`` in a JSON string), that its own
  quote closes. Without the quotes, a second pass, or bigquery_rest after
  this module, would mask that text with the marker before it. Any other
  value is masked whole. When such text follows one that ends in the quotes of
  another value (see _scan_assign_val_part), its marker is in quotes unless a
  shell operator already ends a bare marker there.
  """
  inner = _text_in_quotes(text, val_start, val_end)
  glued = _glued_after_quote(text, val_end)
  flag_op_glued = (
      text.startswith(("&&", "||"), val_end)
      or (is_flag and text[val_end : val_end + 1] in "|<>")
  )
  if inner is not None and not (
      is_flag
      and flag_op_glued
      and text[inner[0] - 1] in text[inner[0] : inner[1]]
  ) and (
      (inner[0] - val_start) % 2 == 0 or keep_quotes or glued
  ):
    return *inner, REDACTED, 1, 1
  if (
      inner is None
      and glued
      and text[val_end - 1] in "'\""
      and not flag_op_glued
  ):
    run = _quote_open_bs_level(_leading_backslashes(text, val_end - 1))
    quote = text[val_end - 1 - run : val_end]
    return val_start, val_end, f"{quote}{REDACTED}{quote}", 1, 1
  return val_start, val_end, REDACTED, 1, 1


# The text between two strings of JSON or of a Python repr (`, ` in
# `"a", "b"`): punctuation and whitespace, and numbers, booleans, or nulls
# between them (`,[1],` in `"a",[1],"b"`).
_STRING_GAP_RE = re.compile(
    r"[\s,:;{}\[\]()]*|\s*[,:}\]](?:[\s,:{}\[\]]"
    r"|(?:[Tt]rue|[Ff]alse|null|None|-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)"
    r"(?=[\s,:}\]]))*[,:{\[]\s*"
)

# A number or another word between two colons, which never comes between two strings.
_COLON_VALUE_RE = re.compile(r"\s*:[\s:]*[^\s,:;{}\[\]()]+[\s:]*:\s*")


def _is_blank_or_redacted_assign_val(val: str) -> bool:
  """True for an empty or already redacted assignment value.

  The value may sit in quotes, escaped ones too (``key=\\"[REDACTED]\\"``
  inside a JSON string), or in single quotes after an even run of
  backslashes, a shell escape in a JSON string
  (``key=\\\\'[REDACTED]\\\\'``), so such a value keeps both of its
  quotes. A value in quotes that holds only what may come between two
  strings (see _STRING_GAP_RE) is that gap, as in
  ``{"k": "password=", "b": 1}``: its first quote closes the string that
  holds the key, so there is no value to mask.
  """
  if val in ('""', "''") or _is_already_redacted_val(val):
    return True
  if (
      len(val) >= 2
      and val[0] in ('"', "'")
      and val[-1] == val[0]
      and _STRING_GAP_RE.fullmatch(val, 1, len(val) - 1) is not None
  ):
    return True
  bs = len(val) - len(val.lstrip("\\"))
  if (
      len(val) < 2 * bs + 2
      or not (bs & 1 or (_is_shell_escape(bs) and val[bs] == "'"))
      or val[bs] not in ('"', "'")
      or val[-1] != val[bs]
      or val[len(val) - 1 - bs : len(val) - 1] != "\\" * bs
  ):
    return False
  inner = val[bs + 1 : len(val) - 1 - bs]
  return (
      _STRING_GAP_RE.fullmatch(inner) is not None
      or _is_already_redacted_val(inner)
  )


def _is_no_assign_val(
    text: str,
    val_start: int,
    val_end: int,
    stop: int,
    cursor: list[int],
    memo: dict[tuple[int, int, int, bool], bool],
) -> bool:
  """True when the assignment value from ``val_start`` to ``val_end`` is none to
  mask (see _is_blank_or_redacted_assign_val).

  A number between punctuation in quotes (``password=":740261,"``) may also be the
  gap between two strings (``{"password=":740261,"b":1}``). It is a value unless the
  quotes after it, up to ``stop``, show that the first one closes a string. One
  between two colons is no such gap, and neither is any when no string is open before
  the first quote. A string that seems to be open there tells nothing, as it may start
  at a stray quote (``x="cut password=":740261,"``) or end with its line. ``cursor`` is
  that of _open_dq_levels, and ``memo`` that of _quotes_pair_up.
  """
  val = text[val_start:val_end]
  if not _is_blank_or_redacted_assign_val(val):
    return False
  quote_at = _backslash_run_end(text, val_start, val_end)
  if text[quote_at : quote_at + 1] not in ("'", '"') or not any(
      ch.isalnum() for ch in val
  ):
    return True
  if _REDACTED_VALUE_RE.match(text, quote_at + 1, val_end) is not None:
    return True
  end = val_end - 1 - _leading_backslashes(text, val_end - 1)
  if _COLON_VALUE_RE.fullmatch(text, quote_at + 1, end) is not None:
    return False
  opened = _open_dq_levels(text, cursor, val_start)
  if text[quote_at] == '"':
    level = _quote_open_bs_level(quote_at - val_start) + 1
    if not opened & level:
      return False
    opened &= level - 1
  elif _starts_line_of_quotes(text, quote_at):
    return False
  return _quote_opens(text, quote_at, opened, stop, memo)[0] is False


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


# A double quote or a line break, raw or escaped, for _open_dq_levels.
_DQ_OR_LINE_BREAK_RE = re.compile(r'["\r\n]|(?<=\\)[rn]')


def _open_dq_levels(
    text: str, cursor: list[int] | None, target: int
) -> int:
  """Returns which double-quoted strings are open at ``target``.

  Bit ``d + 1`` is set while a string whose quotes have ``d`` backslashes
  before them is open: 0 in plain text or JSON, 1 for JSON in a JSON
  string, then 3 and 7. A double quote after ``r`` backslashes is at the
  level whose bit is the lowest set bit of ``r + 1``, as the other
  backslashes are escaped ones. When that level is open, the quote closes
  it and every deeper one; else it opens it, so escaped JSON with no quote
  around it counts too. A raw line break closes them all, as a JSON string
  never holds one, and an escaped one closes those that JSON strings around
  the line hold. Single quotes do not count. ``cursor[3]`` and
  ``cursor[4]`` keep the position and bits of the last call, so calls with
  targets in order read each character once; any other call reads from
  the start of the line and leaves the cursor as it is.
  """
  if cursor is not None and len(cursor) >= 5 and cursor[3] <= target:
    pos, levels = cursor[3], cursor[4]
  else:
    cursor = None
    pos = max(text.rfind("\n", 0, target), text.rfind("\r", 0, target)) + 1
    levels = 0
  while True:
    m = _DQ_OR_LINE_BREAK_RE.search(text, pos, target)
    if m is None:
      break
    at = m.start()
    pos = at + 1
    if text[at] in "\r\n":
      levels = 0
      continue
    run = _leading_backslashes(text, at)
    if text[at] != '"':
      levels &= 2 * (run & -run) - 1
      continue
    bit = run + 1 & -(run + 1)
    if bit <= 8:
      levels = levels & (bit - 1) if levels & bit else levels | bit
  if cursor is not None:
    cursor[3] = target
    cursor[4] = levels
  return levels


_ESCAPED_QUOTE_VAL_SCAN_RE = re.compile(r"[\\\r\n\"']")


def _scan_escaped_quote_assign_end(
    text: str,
    body: int,
    depth: int,
    quote: str,
    stop: int,
    *,
    open_levels: int = 0,
    cursor: list[int] | None = None,
    memo: dict[tuple[int, int, int, bool], bool] | None = None,
    is_flag: bool = False,
) -> int:
  """Returns the end of an assignment value that opens with an escaped quote.

  The value's text starts at ``body``, right after ``quote`` escaped at
  ``depth`` (1 for ``key=\\"v\\"`` in a JSON string, 3 for JSON in JSON, or
  an even depth for the shell escape ``key=\\'v`` in a JSON string). It
  runs to the matching quote, so spaces, ``,``, ``;``, and quotes escaped
  more deeply stay inside it. A value with no matching quote ends before a
  raw line break, before an escaped line break at its depth or a lower one,
  or before a quote that closes an outer string, so the rest of the line
  stays. For a single quote at an even depth, that quote may be a double
  quote that closes a string open around the value, as ``open_levels``
  tells (see _double_quote_ends_single), so the JSON stays valid.
  Backslashes before such a quote that the quote does not need are
  escaped ones and stay in the value. An escaped line break does not end
  the value when the text after it is glued to the value (see
  _glued_after_escaped_break), so that text is masked with the value. A
  quote that would close the value or an outer string but opens the value
  of the next entry instead (see _next_entry_before_quote) ends the value
  before the gap ahead of that entry's key. ``cursor`` and ``memo`` are those of
  _next_entry_before_quote. Runs in O(end - body) time.
  """
  i = body
  while i < stop:
    m = _ESCAPED_QUOTE_VAL_SCAN_RE.search(text, i, stop)
    if m is None:
      return stop
    k = m.start()
    ch = text[k]
    if ch == "\r" or ch == "\n":
      return k
    if ch != "\\":
      if ch == quote:
        # An unescaped quote closes the string that holds the value.
        entry = _next_entry_before_quote(
            text, body, k, k, stop, cursor=cursor, memo=memo, is_flag=is_flag
        )
        return k if entry is None else entry[1]
      if (
          ch == '"'
          and quote == "'"
          and _double_quote_ends_single(0, depth, open_levels)
      ):
        entry = _next_entry_before_quote(text, body, k, k, stop, outer=True)
        return k if entry is None else entry[1]
      i = k + 1
      continue
    j = k + 1
    while j < stop and text[j] == "\\":
      j += 1
    if j >= stop:
      return stop
    run = j - k
    nxt = text[j]
    if nxt == quote:
      closes = _matches_bs_quote_count(run, depth)
      if closes or _closes_shallower_quote(run, depth):
        entry = _next_entry_before_quote(
            text, body, k, j, stop, cursor=cursor, memo=memo, is_flag=is_flag
        )
        if entry is not None:
          return entry[1]
        return j + 1 if closes else j - _quote_open_bs_level(run)
    elif nxt == "\r" or nxt == "\n":
      return j
    elif (
        nxt == '"'
        and quote == "'"
        and _double_quote_ends_single(run, depth, open_levels)
    ):
      entry = _next_entry_before_quote(text, body, k, j, stop, outer=True)
      # The backslashes that the quote does not need are escaped ones in the
      # value.
      return j - _quote_open_bs_level(run) if entry is None else entry[1]
    elif nxt in "rn" and run <= depth:
      if not _glued_after_escaped_break(text, j + 1, stop):
        return k
      # The glued text is part of the value, and so is the rest of the
      # break before it.
      i = _escaped_break_end(text, j + 1, stop)
      continue
    i = j + 1
  return stop


def _end_after_key_text(
    text: str,
    quote_at: int,
    end: int,
    opened: int,
    stop: int,
    memo: dict[tuple[int, int, int, bool], bool],
    *,
    is_flag: bool = False,
) -> int:
  """Returns where a value ends that the quote at ``quote_at`` seems to open and that
  the one before ``end`` seems to close.

  A string that holds only a secret key (``grep 'password=' f``) ends at the first
  quote. When a secret key comes before the other one too, that one opens the value
  of this key (``grep 'password=' f; mysql --password ' v'``), and both are masked as
  one. ``opened``, ``stop``, and ``memo`` are those of _quotes_pair_up. This is
  bigquery_rest._diag_end_after_key_text.
  """
  run = _leading_backslashes(text, quote_at)
  key = _key_before_value(text, 0, quote_at - run)
  if key is None:
    return end
  before = key[0] - 1
  if (
      before < 0
      or text[before] != text[quote_at]
      or _leading_backslashes(text, before) != run
      or not _follows_secret_key(text, quote_at + 1, end - 1 - run)
  ):
    return end
  if text[quote_at] == '"':
    # The string that is open before the first quote ends there.
    opened &= _quote_open_bs_level(run)
  _, after, closed = _quote_opens(text, end - 1, opened, stop, memo)
  if after <= end:
    return end
  return _end_after_openers(
      text, quote_at + 1, after, opened, stop, memo, closed, is_flag=is_flag
  )


# The space before the next text, on the same line or on another one.
_LINE_GAP_RE = re.compile(r"(?:\s|\\+[rnt])*")


def _holds_secret_key(text: str, quote_at: int, stop: int) -> bool:
  """True when a secret key comes right before a quote or a line break in the string
  that the quote at ``quote_at`` seems to open (``'s; token="v``).

  The value of that key may go on after the string, or on the next line, so the quote is
  an apostrophe. The string ends at the next quote of its kind with as many backslashes,
  or with the line. This is bigquery_rest._diag_holds_secret_key.
  """
  run = _leading_backslashes(text, quote_at)
  pos = lo = quote_at + 1
  while (m := _QUOTE_EVENT_RE.search(text, pos, stop)) is not None:
    start, pos = m.span()
    ch = text[pos - 1]
    if ch == text[quote_at] and pos - 1 - start == run:
      return _GLUED_KEY_RE.match(text, start, stop) is not None
    if _follows_secret_key(text, lo, start):
      gap_end = pos if ch in "'\"" else _LINE_GAP_RE.match(text, pos, stop).end()
      at = _backslash_run_end(text, gap_end, stop)
      # The value does not start at the quote that ends the string.
      return at < stop and (text[at] != text[quote_at] or at - gap_end != run)
    if ch in "\r\n":
      break
    # No key starts in the spaces and escaped line breaks that come next.
    pos = _VALUE_SPACE_RE.match(text, pos, stop).end()
  return False


# What comes between two items of a list in quotes, or after the last one, and what
# opens such a list or tuple or ends its line.
_LIST_ITEM_END_RE = re.compile(r",[ \t]*|[\])]")
_LIST_OPENER_RE = re.compile(r"'([\[(])|[\r\n]")


def _list_opens_before(
    text: str, item_end: str, at: int, memo: dict[Any, Any]
) -> bool:
  """True when a list in quotes, or a tuple when ``item_end`` is ``)``, opens before
  ``at`` on its line. ``memo`` keeps where they open and where the lines end, so the
  text is read once. This is bigquery_rest._diag_list_opens_before."""
  marks = memo.get("lists")
  if marks is None:
    marks = memo["lists"] = {"[": [], "(": [], "\n": []}
    for m in _LIST_OPENER_RE.finditer(text):
      marks[m[1] or "\n"].append(m.start())
  openers, breaks = marks["(" if item_end == ")" else "["], marks["\n"]
  last, line = bisect_left(openers, at), bisect_left(breaks, at)
  return last > 0 and (line == 0 or breaks[line - 1] < openers[last - 1])


def _contraction_opens_string(
    text: str,
    quote_at: int,
    opened: int,
    stop: int,
    memo: dict[tuple[int, int, int, bool], bool],
) -> bool:
  """True when the quote before what looks like the end of a contraction opens a string
  that a shell joins to the value (``"$a"'d!v'``).

  A quote then closes it, and without the first quote, the ones after it do not pair up,
  as they do in ``"v"'ll x --host='b'``. After backslashes, as in the repr of a command,
  _quote_opens tells. The other arguments are those of _quotes_pair_up. This is
  bigquery_rest._diag_contraction_opens_string.
  """
  if text.startswith("\\", quote_at + 1):
    return False
  opens, _, closed = _quote_opens(text, quote_at, opened, stop, memo)
  if text[quote_at - 1] == "\\":
    return opens is True
  return closed and not _quotes_pair_up(
      text, quote_at + 1, 1 << opened.bit_length(), opened, False, stop, memo
  )


def _next_part(
    text: str,
    end: int,
    opened: int,
    stop: int,
    memo: dict[tuple[int, int, int, bool], bool],
) -> int | None:
  """Returns where the next part of a value starts, or None when the value ends at
  ``end``, right after a part in quotes or a word that comes after such a part.

  A shell joins the word or string that is glued to a closing quote to the value
  (``"abc"def``, ``'abc'"def"``). A string starts there only when the quotes after its
  first one show that this one opens it, or do not tell and what comes right after both
  of its quotes fits a string. The key of the next entry is no part, nor is a secret flag
  or a string in which the value of a secret may start (see _holds_secret_key). When no
  pass masks the value of a secret key in quotes that comes next, this value is a part
  (``'abc'"token"="def"``). An apostrophe in the value is written as a part of its own
  (``'it'\\''s'``, ``'it'"'"'s'``), and the part after that one comes next.
  ``opened``, ``stop``, and ``memo`` are those of _quotes_pair_up. This is
  bigquery_rest._diag_next_part.
  """
  if _JOINED_WORD_RE.match(text, end, stop) is not None:
    flag = _GLUED_FLAG_RE.match(text, end, stop)
    return None if flag is not None and is_sensitive_key(flag[1]) else end
  if _GLUED_KEY_RE.match(text, end, stop) is not None:
    return None
  named = _GLUED_QUOTED_KEY_RE.match(text, end, stop)
  if named is not None and is_sensitive_key(named[1]):
    return named.end()
  if text[end - 1] == "'":
    run = _leading_backslashes(text, end - 1)
    if not run & 1:
      run = 0
    m = _JOINED_QUOTE_RE.match(text, end, stop)
    if m is not None and len(m[4]) == run:
      if len(m[1]) > run if m[3] is None else len(m[3]) == run:
        quote_at = m.end() + run
        if _GLUED_KEY_RE.match(text, m.end(), stop):
          return None
        return None if _holds_secret_key(text, quote_at, stop) else m.end()
  quote_at = _backslash_run_end(text, end, stop)
  if quote_at >= stop or text[quote_at] not in "'\"":
    # The second quote of an empty string opens one instead when text is glued to it and
    # the other quotes show it (`''*abc'`).
    at = end - 1 - _leading_backslashes(text, end - 1)
    if (
        at > 0
        and text[at - 1] == text[end - 1]
        and _leading_backslashes(text, at - 1) == end - 1 - at
        and _LINE_GAP_RE.match(text, end, stop).end() == end
    ):
      opens, _, closed = _quote_opens(text, end - 1, opened, stop, memo)
      return at if opens and closed else None
    return None
  m = _APOSTROPHE_RE.match(text, quote_at, stop)
  if (
      m is not None
      and (m[1] is None or opened & (_quote_open_bs_level(len(m[1])) + 1))
      and not _contraction_opens_string(text, quote_at, opened, stop, memo)
  ):
    # A double quote after it ends the string around the value.
    return None
  if text[quote_at] == text[end - 1]:
    # More or fewer backslashes make it another character of the text around it.
    if quote_at - end != _leading_backslashes(text, end - 1):
      return None
  opens, after, closed = _quote_opens(text, quote_at, opened, stop, memo)
  empty = closed and after - quote_at == quote_at - end + 2
  if opens is None:
    opens = (
        closed
        and (
            empty
            or not text[quote_at + 1].isspace()
            and text[quote_at + 1] not in _QUOTED_VALUE_BAD_START
        )
        and _AFTER_STRING_RE.match(text, after, stop) is not None
    )
  if not opens and empty:
    # The word after two quotes is glued to the value, also when the first one of them
    # closes a string and the other one opens the next.
    opens = _JOINED_WORD_RE.match(text, after, stop) is not None
  if not opens and not closed and text[end - 1] not in "'\"":
    # After a word, the quote ends a string around the value, and more may be joined to
    # that string (`'token="v1"v2'"v3"`).
    return _next_part(text, quote_at + 1, opened, stop, memo)
  if not opens or _holds_secret_key(text, quote_at, stop):
    return None
  if text[quote_at] == "'" and closed:
    # The end of an item in the repr of a list that is in quotes itself, as in the
    # message of CalledProcessError (`Command '['a', '--b="v"', 'c']' returned 1`).
    m = _LIST_ITEM_END_RE.fullmatch(text, quote_at + 1, after - 1 - (quote_at - end))
    if m is not None and _list_opens_before(text, m[0], quote_at, memo):
      return None
  return end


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
    pair_memo: dict[tuple[int, int, int, bool], bool] | None = None,
    later: bool = False,
    later_chars: frozenset[str] | None = None,
    prior_starts: list[int] | None = None,
    prior_ends: list[int] | None = None,
) -> int:
  """Scans quoted or unquoted assignment value end monotonically in
  O(value_len).

  A value may have more than one part (see _scan_assign_val_part), and ``later`` tells
  that one comes before ``val_start``. ``later_chars`` end the parts after the first
  one, and a redaction marker, when they are not those in ``stop_chars``.
  """
  end = val_start
  part: int | None = val_start
  self_end = 0
  if prior_starts and prior_ends:
    p = bisect_right(prior_starts, val_start) - 1
    if p >= 0 and prior_ends[p] > val_start:
      self_end = prior_ends[p]
  if later_chars is not None:
    marker = _REDACTED_VALUE_RE.match(text, val_start)
    if marker is not None and text[marker.end() : marker.end() + 1] in later_chars:
      return marker.end()
  while part is not None:
    is_later = later or part != val_start
    if is_later:
      nb_idx = bisect_right(nul_bounds, part)
      part = _last_empty_string(
          text,
          part,
          _open_dq_levels(text, quote_cursor, part),
          nul_bounds[nb_idx] if nb_idx < len(nul_bounds) else len(text),
      )
    part_end, part = _scan_assign_val_part(
        text,
        part,
        later_chars if is_later and later_chars is not None else stop_chars,
        line_cache,
        no_quote_before,
        nul_bounds,
        stop_at_start_nul=stop_at_start_nul,
        quote_cursor=quote_cursor,
        quote_find_cache=quote_find_cache,
        pair_memo={} if pair_memo is None else pair_memo,
        later=is_later,
        is_flag=stop_chars in (_CLI_STOP_CHARS, _FLAG_STOP_CHARS)
        or later_chars is _FLAG_STOP_CHARS,
        prior_starts=prior_starts,
        prior_ends=prior_ends,
        self_end=self_end,
    )
    end = max(end, part_end)
    stop_at_start_nul = False
  return end


def _end_with_json_string(
    text: str,
    val_start: int,
    val_end: int,
    opened: int,
    stop: int,
    memo: dict[Any, Any] | None = None,
) -> int:
  """Returns where the string of JSON around the value in plain single quotes at
  ``val_start`` ends when it does before ``val_end``, or -1. ``opened`` tells which
  strings in double quotes are open around the value. Such a string ends at the next
  quote after as many backslashes. When that one does not look like its end, the value
  holds JSON itself (``5" token='{"a": "abc", "b": "def"}'``)."""
  at = text.find('"', val_start + 1, val_end) if opened else -1
  while at != -1:
    run = _leading_backslashes(text, at)
    level = _quote_open_bs_level(run)
    if (
        _double_quote_ends_single(run, 0, opened)
        and _ends_json_string(text, at, level, stop)
        and _starts_json_string(text, val_start, level, memo)
    ):
      return at - level
    opened &= ~(level + 1)
    at = text.find('"', at + 1, val_end)
  return -1


def _end_after_parts(
    text: str,
    val_start: int,
    val_end: int,
    stop_chars: frozenset[str],
    nul_bounds: tuple[int, ...],
    cursor: list[int],
    line: list[int],
    memo: dict[tuple[int, int, int, bool], bool],
) -> int:
  """Returns where the value from ``val_start`` to ``val_end``, right after its closing
  quote, ends with the parts that a shell joins to it (see _next_part). The other
  arguments are those of _end_after_last_key."""
  nb_idx = bisect_right(nul_bounds, val_start)
  stop = nul_bounds[nb_idx] if nb_idx < len(nul_bounds) else len(text)
  opened = _open_dq_levels(text, cursor, val_start)
  _advance_cli_quote_cursor(text, cursor, val_start)
  part = _next_part(text, val_end, opened, stop, memo)
  if part is None:
    return val_end
  return max(
      val_end,
      _scan_assign_val_end(
          text,
          part,
          stop_chars,
          [_line_stop_cached(text, part, line)],
          nul_bounds=nul_bounds,
          quote_cursor=cursor[:],
          pair_memo=memo,
          later=True,
      ),
  )


# A word right after closing brackets, as no code has it (`")abcd"`).
_GLUED_BRACKET_RE = re.compile(r"[)\]}]+\w{4}")
# The text between a key at the end of a value and a quote after it.
_LAST_KEY_GAP_RE = re.compile(r"[ \t]*(?:[:=][ \t]*)?")


_SPACE_RE = re.compile(r"\s")


# A value with no quote after it, as in text that was cut, up to its first word.
_CUT_VALUE_RE = re.compile(r"""[ \t]*(?!&&|\|\|)[^\s\w)\]}'"]*\w""")


def _end_with_open_string(
    text: str,
    lo: int,
    end: int,
    opened: int,
    stop: int,
    memo: dict[tuple[int, int, int, bool], bool],
    *,
    is_flag: bool = False,
) -> int:
  """Returns where a value ends whose text starts at ``lo`` and that seems to end at
  ``end``, when the value of a secret key in it goes on there.

  An apostrophe in the string that such a key opens may look like the end of the value
  (``token=' & api_key='password="it's abc"``), and so may a quote that a shell joins to
  that string (``"token=" f; password='it'"'"'s'``). The value then ends with that of the
  key, or, in text that was cut, with its line. ``opened``, ``stop``, and ``memo`` are
  those of _quotes_pair_up. This is bigquery_rest._diag_end_with_open_string."""
  first = text[lo - 1 : lo]
  if first not in ("'", '"'):
    return end
  pos, at, run, closed_at = lo, -1, 0, -1
  while (m := _QUOTE_EVENT_RE.search(text, pos, end)) is not None:
    start, pos = m.span()
    ch = text[pos - 1]
    if ch not in "'\"":
      continue
    if at != -1 and ch == text[at] and pos - 1 - start == run:
      at, closed_at = -1, pos
    elif (at != -1 or ch != first) and _follows_secret_key(text, lo, start):
      at, run = pos - 1, pos - 1 - start
  if first == '"':
    # The value starts at the end of the string that is open there.
    opened &= _quote_open_bs_level(_leading_backslashes(text, lo - 1))
  if at != -1:
    if text[end - 1] in "'\"" and end - 2 - _leading_backslashes(text, end - 1) == at:
      # No text of that string comes before the end (`'token="' + v + '"'`).
      return end
    opens, closed_at, closed = _quote_opens(text, at, opened, stop, memo)
    if not closed and (
        text[end - 1] not in "'\"" or _AFTER_STRING_RE.match(text, end, stop) is None
    ):
      # The value ends in a word of that string, and not at a quote that closes one.
      return max(closed_at, end) if opens is not False else end
    if (
        not closed
        or opens is False
        or _AFTER_STRING_RE.match(text, closed_at, stop) is None
    ):
      return end
  if closed_at == -1 or _SPACE_RE.search(text, closed_at, end) is not None:
    return end
  return max(
      end,
      _end_of_joined_parts(
          text, lo, closed_at, opened, stop, memo, is_flag=is_flag
      ),
  )


def _end_after_last_key(
    text: str,
    lo: int,
    end: int,
    stop_chars: frozenset[str],
    nul_bounds: tuple[int, ...],
    cursor: list[int],
    line: list[int],
    memo: dict[tuple[int, int, int, bool], bool],
) -> int:
  """Returns where the value from ``lo`` to ``end`` ends with the one after it.

  A secret key may come right before the quote that ends the value, or before the first
  quote after it. When that quote may open the value of that key, the secret may be on
  either side of it, and both values are masked as one
  (``password=' & token: ':740261:'``). It may when no string ends before the text after
  it, when that text looks like a value (see _opens_punctuation_value), but not like the
  end of a call or a command (but see _GLUED_BRACKET_RE), or when the other quotes on
  the line do not show that it closes a string (see _quote_opens). ``cursor`` is that of _open_dq_levels and is left
  at ``lo``, for calls with values in order. ``line`` is that of _line_stop_cached, and
  ``memo`` that of _quotes_pair_up. This is bigquery_rest._diag_end_after_last_key.
  """
  nb_idx = bisect_right(nul_bounds, lo)
  stop = nul_bounds[nb_idx] if nb_idx < len(nul_bounds) else len(text)
  is_flag = stop_chars in (_CLI_STOP_CHARS, _FLAG_STOP_CHARS)
  while lo < end <= stop:
    opened = _open_dq_levels(text, cursor, lo)
    first = _backslash_run_end(text, lo, end - 1)
    end = _end_with_open_string(
        text, first + 1, end, opened, stop, memo, is_flag=is_flag
    )
    at = end - 1
    if text[at] not in "'\"":
      at = _backslash_run_end(text, _LAST_KEY_GAP_RE.match(text, end, stop).end(), stop)
      if text[at : at + 1] not in ("'", '"'):
        return end
    run = _leading_backslashes(text, at)
    start = at - run
    if not _follows_secret_key(text, lo, start):
      return end
    _advance_cli_quote_cursor(text, cursor, lo)
    cursor = cursor[:]
    if (
        _AFTER_STRING_RE.match(text, at + 1, stop) is not None
        and _GLUED_BRACKET_RE.match(text, at + 1, stop) is None
        and (
            text.startswith((")", "&&"), at + 1)
            or not _opens_punctuation_value(text, lo, at, run, stop)
        )
    ):
      if text[at] == '"':
        opened &= _quote_open_bs_level(run)
      opens, after, closed = _quote_opens(text, at, opened, stop, memo)
      if opens is False or (
          opens is None
          and (
              _AFTER_STRING_RE.match(text, after, stop) is None
              if closed
              else _CUT_VALUE_RE.match(text, at + 1, stop) is None
              or _match_json_string_end(text, at, stop) is not None
              or _CUT_JSON_NUM_END_RE.match(text, at, stop) is not None
              or text[at] == "'"
              and text.find("\\'", lo, at) == -1
              and not _no_open_sq_before(text, at, opened, memo)
          )
      ):
        return end
    after = _scan_assign_val_end(
        text,
        start,
        stop_chars,
        [_line_stop_cached(text, start, line)],
        nul_bounds=nul_bounds,
        quote_cursor=cursor[:],
        pair_memo=memo,
        later=True,
    )
    if after <= end:
      return end
    lo, end = start, after
  return end


def _is_sq_quoted_key(text: str, val_start: int) -> bool:
  """True when the single quote at ``val_start`` closes a single-quoted key ending
  in ``=`` or ``:`` (e.g. ``grep 'token=' f``), independent of earlier line edits."""
  i = val_start - 1
  while i >= 0 and text[i] in " \t":
    i -= 1
  if i <= 0 or text[i] not in "=:":
    return False
  i -= 1
  end = i
  while i >= 0 and (text[i].isalnum() or text[i] in "_.-"):
    i -= 1
  return (
      i < end
      and i >= 0
      and text[i] == "'"
      and (i == 0 or text[i - 1] != "\\")
      and _is_single_quote_opener(text, i)
  )


_SQ_PLAIN_ARG_RE = re.compile(r"[A-Za-z0-9_./-]+")


def _closes_enclosing_json_quote(
    text: str,
    pos: int,
    anchor: int,
    stop: int,
    opened: int,
    memo: dict[tuple[int, int, int, bool], bool],
) -> bool:
  if text[pos] == '"':
    return (
        bool(opened & 1)
        and _starts_json_string(text, anchor, 0, memo)
        and _ends_json_string(text, pos, 0, stop)
    )
  if text[pos] != "\\":
    return False
  after_bs = _backslash_run_end(text, pos, stop)
  bs_run = after_bs - pos
  if bs_run % 2 == 1 and after_bs < stop and text[after_bs] == '"':
    lvl = _quote_open_bs_level(bs_run)
    return (
        bs_run == lvl
        and bool(opened & (lvl + 1))
        and _starts_json_string(text, anchor, lvl, memo)
        and _ends_json_string(text, after_bs, lvl, stop)
    )
  return False


def _is_sq_quoted_key_boundary(
    text: str,
    after: int,
    stop: int,
    json_stop: int,
    opened: int,
    memo: dict[tuple[int, int, int, bool], bool],
) -> bool:
  """True when ``after`` (past closing ``'`` of a single-quoted key inside
  double quotes) is a genuine delimiter rather than a glued secret payload."""
  if after >= stop:
    return True
  anchor = after - 1
  ch = text[after]
  if ch in ",}])":
    nxt = after + 1
    while nxt < stop and text[nxt] in ",}])":
      nxt += 1
    if nxt >= stop or (
        (text[nxt] == '"' or text[nxt - 1] in "}])")
        and _closes_enclosing_json_quote(
            text, nxt, anchor, json_stop, opened, memo
        )
    ):
      return True
    if not (
        text[nxt - 1] in "}])"
        and text[nxt] == "\\"
        and _backslash_run_end(text, nxt, stop) - nxt == 1
        and nxt + 1 < stop
        and text[nxt + 1] in "rn"
    ):
      return False
    nxt += 2
  elif ch == "\\":
    after_bs = _backslash_run_end(text, after, stop)
    if after_bs - after != 1 or after_bs >= stop or text[after_bs] not in "rn":
      return False
    nxt = after_bs + 1
  elif ch in " \t":
    nxt = after + 1
  else:
    return False
  while True:
    while nxt < stop:
      c = text[nxt]
      if c in " \t":
        nxt += 1
      elif c == "\\":
        after_bs = _backslash_run_end(text, nxt, stop)
        bs_run = after_bs - nxt
        if bs_run == 1 and after_bs < stop and text[after_bs] in "rnt":
          nxt = after_bs + 1
        else:
          return (
              after_bs < stop
              and text[after_bs] == '"'
              and _closes_enclosing_json_quote(
                  text,
                  nxt if bs_run % 2 == 1 else after_bs,
                  anchor,
                  json_stop,
                  opened,
                  memo,
              )
          )
      else:
        break
    if nxt >= stop:
      return True
    if text[nxt] == '"':
      return _closes_enclosing_json_quote(
          text, nxt, anchor, json_stop, opened, memo
      )
    m = _SQ_PLAIN_ARG_RE.match(text, nxt, stop)
    if m is None:
      return False
    nxt = m.end()
    if nxt >= stop:
      return True
    if text[nxt] == ";":
      if nxt + 1 >= stop:
        return True
      if text[nxt + 1] not in " \t\"\\":
        return False
      nxt += 1
      while nxt < stop and text[nxt] in " \t":
        nxt += 1
      if nxt >= stop:
        return True
      if text[nxt] == "[":
        m_lf = _LIST_FLAG_RE.match(text, nxt, stop)
        if m_lf is None:
          return False
        f_q, f_run = m_lf[2], len(m_lf[1])
        if (
            f_run not in ((0, 1, 3, 7) if f_q == '"' else (0, 1, 2, 4, 8))
            or not _fits_list_quote(m_lf[5], len(m_lf[4]), f_q, f_run)
            or not is_sensitive_key(m_lf.group(3))
        ):
          return False
        p = m_lf.end()
        while True:
          rb = text.find("]", p, stop)
          if rb == -1:
            return False
          lb = text.rfind("[", max(p, rb - 80), rb)
          if (
              lb != -1
              and _EXACT_REDACTED_TOKEN_RE.fullmatch(text, lb, rb + 1)
              is not None
          ):
            p = rb + 1
            continue
          if ";" in text[m_lf.end() : rb]:
            return False
          nxt = rb + 1
          break
        if nxt < stop and text[nxt] == "|":
          nxt += 1
      continue
    if text[nxt] not in " \t\"\\":
      return False


def _find_quote_outside_prior(
    text: str,
    quote: str,
    pos: int,
    stop: int,
    prior_starts: list[int] | None,
    prior_ends: list[int] | None,
    cache: dict[str, tuple[int, int]] | None,
    self_end: int = 0,
) -> int:
  """Finds the next quote in [pos, stop) outside prior_intervals, cached monotonically."""
  if not prior_starts or not prior_ends:
    if quote == '"':
      return _find_unescaped_dq_cached(text, pos, stop, cache)
    return text.find(quote, pos, stop)
  if pos < self_end:
    inner_stop = min(self_end, stop)
    search_pos = pos
    while search_pos < inner_stop:
      idx = text.find(quote, search_pos, inner_stop)
      if idx == -1:
        break
      if quote == '"':
        bs = idx - 1
        while bs >= 0 and text[bs] == "\\":
          bs -= 1
        if ((idx - 1 - bs) & 1) != 0:
          search_pos = idx + 1
          continue
      return idx
    pos = inner_stop
    if pos >= stop:
      return -1
  key = 'p"' if quote == '"' else "p'"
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
    idx = text.find(quote, search_pos, stop)
    if idx == -1:
      break
    if quote == '"':
      bs = idx - 1
      while bs >= 0 and text[bs] == "\\":
        bs -= 1
      if ((idx - 1 - bs) & 1) != 0:
        search_pos = idx + 1
        continue
    p = bisect_right(prior_starts, idx) - 1
    if p >= 0 and prior_ends[p] > idx:
      search_pos = prior_ends[p]
      continue
    found = idx
    break
  if cache is not None:
    cache[key] = (found, stop)
  return found


def _scan_assign_val_part(
    text: str,
    val_start: int,
    stop_chars: frozenset[str],
    line_cache: list[int] | None,
    no_quote_before: dict[str, int] | None,
    nul_bounds: tuple[int, ...],
    *,
    stop_at_start_nul: bool,
    quote_cursor: list[int] | None,
    quote_find_cache: dict[str, tuple[int, int]] | None,
    pair_memo: dict[tuple[int, int, int, bool], bool],
    later: bool,
    is_flag: bool = False,
    prior_starts: list[int] | None = None,
    prior_ends: list[int] | None = None,
    self_end: int = 0,
) -> tuple[int, int | None]:
  """Scans one part of an assignment value, in quotes or not.

  What a shell joins to a closing quote (``password="abc"def``) belongs to the value
  (see _next_part). An unquoted value may end in a word that is a key when a value
  comes next (``password=ab_token="v"``). As that word may be a part of the secret,
  both values are masked as one (see _secret_key_at_end). Returns where the part
  ends and where the next one starts, or None when the value ends there. ``later``
  tells that another part comes before this one.
  """
  n = len(text)
  if val_start >= n:
    return val_start, None
  if nul_bounds:
    nb_idx = (
        bisect_left(nul_bounds, val_start)
        if stop_at_start_nul
        else bisect_right(nul_bounds, val_start)
    )
    if nb_idx < len(nul_bounds) and nul_bounds[nb_idx] < n:
      n = nul_bounds[nb_idx]
  if val_start >= n:
    return val_start, None

  def cut(end: int, quote_at: int) -> int:
    # Where a value ends that no quote closes. When its first quote ends a string, an
    # earlier pass masked the text after that string (`grep 'token='[REDACTED]&&x`).
    marker = _REDACTED_VALUE_RE.match(text, quote_at + 1, end)
    if marker is None or not _is_whole_value(text, marker.end(), n):
      return end
    opened = _open_dq_levels(text, quote_cursor, val_start)
    if text[quote_at] == '"':
      ends = opened & (_quote_open_bs_level(quote_at - val_start) + 1)
    else:
      ends = not _no_open_sq_before(text, quote_at, opened, pair_memo)
    return val_start if ends else end

  def joined(end: int, quote_at: int) -> tuple[int, int | None]:
    if text[end - 1] != text[quote_at]:
      return cut(end, quote_at), None
    opened = _open_dq_levels(text, quote_cursor, val_start)
    unit = _quote_open_bs_level(quote_at - val_start) + 1
    if text[quote_at] == '"' and opened & unit:
      if _unquoted_dq_open_at(text, quote_at, unit - 1, pair_memo) == -1:
        opened &= unit - 1
    if not later:
      after = _end_after_key_text(
          text, quote_at, end, opened, n, pair_memo, is_flag=is_flag
      )
      if after > end:
        return after, None
    next_part = _next_part(text, end, opened, n, pair_memo)
    # The gap between two JSON strings (`"password=","abc"`) is no value, and an
    # empty string is one only with what is glued to it (`password=''"abc"`).
    empty = end - quote_at == quote_at - val_start + 2
    if (
        next_part is None
        or later
        or not empty
        and _is_no_assign_val(text, val_start, end, n, quote_cursor, pair_memo)
    ):
      return end, next_part if later else None
    if _opens_value(text, quote_at, opened, n, pair_memo):
      return end, next_part
    run = quote_at - val_start
    if empty:
      # The first quote closes a string that ends in the key. What a shell joins to
      # that string is the value (`echo 'password=''abc'`).
      if text[quote_at] == '"':
        opened &= _quote_open_bs_level(run)
      part = _next_part(text, quote_at + 1, opened, n, pair_memo)
      return (end, next_part) if part is None else (quote_at + 1, part)
    # The code between two strings (`"token=" + quote("abc")`) is no value.
    code = _CODE_GAP_RE.fullmatch(text, quote_at + 1, end - 1 - run) is not None
    return val_start if code else end, None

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
    else:
      q_end = _find_quote_outside_prior(
          text,
          first,
          val_start + 1,
          line_end,
          prior_starts,
          prior_ends,
          quote_find_cache,
          self_end,
      )
    if q_end == -1:
      if not nul_bounds and no_quote_before is not None:
        no_quote_before[first] = line_end
      if cut(line_end, val_start) == val_start:
        return val_start, None
      dq_open, sq_open = (
          _advance_cli_quote_cursor(text, quote_cursor, val_start)
          if quote_cursor is not None
          else (0, 0)
      )
      if (
          (first == '"' and dq_open)
          or (
              first == "'"
              and (
                  sq_open
                  or (
                      not later
                      and dq_open
                      and _is_sq_quoted_key(text, val_start)
                      and _is_sq_quoted_key_boundary(
                          text,
                          val_start + 1,
                          line_end,
                          n,
                          _open_dq_levels(text, quote_cursor, val_start),
                          pair_memo,
                      )
                  )
              )
          )
      ) and _is_closing_boundary(text, val_start + 1, line_end, first):
        return val_start, None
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
          at = (
              _end_with_json_string(
                  text,
                  val_start,
                  outer_end,
                  _open_dq_levels(text, quote_cursor, val_start),
                  n,
                  pair_memo,
              )
              if first == "'"
              else -1
          )
          return (outer_end if at == -1 else at), None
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
              return ml_end + 1, None
      if val_start + 1 >= line_end:
        return val_start, None
      return line_end, None
    if first == "'":
      at = _end_with_json_string(
          text,
          val_start,
          q_end,
          _open_dq_levels(text, quote_cursor, val_start),
          n,
          pair_memo,
      )
      if at != -1:
        return at, None
    # A quote that opens the value of the next entry does not close this one
    # (password="abc host="db1"); the value ends before that entry's key.
    entry = _next_entry_before_quote(
        text,
        val_start + 1,
        q_end,
        q_end,
        n,
        cursor=quote_cursor,
        memo=pair_memo,
        is_flag=is_flag,
    )
    if entry is not None:
      return entry[1], None
    if first == "'" and text[q_end - 1] == "\\":
      # The quote may be an escaped apostrophe (see _apostrophe_tail_end).
      return q_end + 1, None
    return joined(q_end + 1, val_start)

  i = val_start
  nested_end = 0
  while i < n:
    ch = text[i]
    if ch == "[":
      rm = _REDACTED_VALUE_RE.match(text, i, n)
      if rm is not None:
        if i == val_start and _is_whole_value(text, rm.end(), n):
          return rm.end(), None
        key = _secret_key_at_end(text, val_start, i, n, quote_cursor, pair_memo)
        if key is not None and key[2]:
          # An earlier pass masked the value of the next entry.
          return key[0], None
        i = rm.end()
        continue
    if (
        ch in stop_chars
        or ch.isspace()
        or (later and ch in "&|" and text.startswith(("&&", "||"), i))
    ):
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
      ):
        if _is_escaped_assign_break(text, j + 1, stop_chars):
          break
        if text.startswith(("\\r", "\\n", "\\t"), j + 1):
          # A glued word comes after the whole break, so the scan goes on
          # there and reads each part of the break once.
          i = _escaped_break_end(text, j + 1, n)
          continue
      if not bs_cnt & 1 and nested_end <= j < n and text[j] in "rnt":
        # A line break or tab of JSON in JSON (`\\n`), or a backslash that the
        # value holds (`C:\\new`). The value ends there only when it would
        # leave a secret after it bare. The whole break is read once.
        nested_end = _escaped_break_end(text, j + 1, n)
        if _bare_secret_entry_starts(text, nested_end, n):
          return i, None
      if j < n and text[j] in ('"', "'") and (
          bs_cnt & 1
          or text[j] == '"'
          and i == val_start
          and _opens_value(
              text, j, _open_dq_levels(text, quote_cursor, i), n, pair_memo
          )
      ):
        if i == val_start:
          if (
              bs_cnt & 1
              and not later
              and _match_json_string_end(text, j)
              and not _opens_value(
                  text,
                  j,
                  _open_dq_levels(text, quote_cursor, i),
                  n,
                  pair_memo,
              )
          ):
            # The quote closes the string that ends in the key (\"token=\").
            return i, None
          # The value opens with an escaped quote (key=\"v w\" in a JSON
          # string, or key=\\"v w\\") and runs to its matching quote.
          end = _scan_escaped_quote_assign_end(
              text,
              j + 1,
              _quote_open_bs_level(bs_cnt),
              text[j],
              n,
              cursor=quote_cursor,
              memo=pair_memo,
              is_flag=is_flag,
          )
          return joined(end, j)
        break
      if (
          i == val_start
          and bs_cnt <= _MAX_QUOTE_ESCAPE
          and j < n
          and text[j] == "'"
      ):
        # JSON never escapes a single quote, so an even run before one is a
        # shell escape in a JSON string ("key=\\'v w" for key=\'v w). The
        # value runs to its matching quote or to the end of a string that
        # is open around it.
        end = _scan_escaped_quote_assign_end(
            text,
            j + 1,
            bs_cnt,
            "'",
            n,
            open_levels=_open_dq_levels(text, quote_cursor, val_start),
            cursor=quote_cursor,
            memo=pair_memo,
            is_flag=is_flag,
        )
        return joined(end, j)
      # JSON and the repr of a string double the backslash of an escaped shell operator
      # (`"a"b\\|c`), so any backslash before one makes it a part of the value.
      i = j + (
          1
          if j < n
          and (bs_cnt & 1 and text[j] not in "\r\n" or later and text[j] in "&|<>")
          else 0
      )
      continue
    if ch == "=" and i > val_start:
      if i + 1 < n and (
          _ENV_BEARER_AT_EQ_RE.match(text, i + 1)
          or _SENSITIVE_HEADER_RE.match(text, i + 1)
      ):
        return i + 1, None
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
          q_end = _find_quote_outside_prior(
              text,
              q,
              i + 2,
              q_limit,
              prior_starts,
              prior_ends,
              quote_find_cache,
              self_end,
          )
          if q_end != -1:
            entry = _next_entry_before_quote(
                text,
                i + 2,
                q_end,
                q_end,
                n,
                cursor=quote_cursor,
                memo=pair_memo,
                is_flag=is_flag,
            )
            if entry is not None:
              key_end = entry[0]
              while key_end < q_end and (
                  text[key_end].isalnum() or text[key_end] in "_.-"
              ):
                key_end += 1
              if is_sensitive_key(text[entry[0] : key_end]) or (
                  entry[0] > i + 2 and text[entry[0] - 1] in " \t,;(&|"
              ):
                return q_end + 1, None
            opened = _open_dq_levels(text, quote_cursor, i + 1)
            if q == "'":
              bs_run = _leading_backslashes(text, q_end)
              if bs_run and (bs_run & -bs_run) <= (1 << opened.bit_length()):
                # The quote may be an escaped apostrophe (see _apostrophe_tail_end).
                return q_end + 1, None
            return q_end + 1, _next_part(text, q_end + 1, opened, n, pair_memo)
    i += 1
  key = _secret_key_at_end(text, val_start, i, n, quote_cursor, pair_memo)
  if key is None:
    quote_at = _backslash_run_end(text, i, n) if later and i > val_start else n
    if quote_at == n or text[quote_at] not in "'\"":
      return i, None
    opened = _open_dq_levels(text, quote_cursor, val_start)
    return i, _next_part(text, i, opened, n, pair_memo)
  end, start, certain = key
  return (end, None) if certain else (i, start)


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


# Commands that take a password in a short flag, and the flag that takes it.
# Other commands use the same letters for other things (`mkdir -p`, `ls -a`,
# `ssh -p 22`), so a short flag counts only after one of these. Flags without
# a value may come before the letter (`curl -sSu`).
_MYSQL_PASSWORD_FLAG_RE = re.compile(r"-[ABCEfNnqstvX]*p")
_LOGIN_PASSWORD_FLAG_RE = re.compile(r"-p")
_REDIS_PASSWORD_FLAG_RE = re.compile(r"-a")
# These take `user:password`.
_CURL_USER_FLAG_RE = re.compile(
    r"-[#0-46aBfgGiIjJklLMnNOpqRsSvVZ]*[uU]"
    r"|--(?:proxy-)?user(?![A-Za-z0-9_-])"
)
_SHORT_PASSWORD_FLAGS: dict[str, re.Pattern[str]] = {
    "curl": _CURL_USER_FLAG_RE,
    "mysql": _MYSQL_PASSWORD_FLAG_RE,
    "mysqldump": _MYSQL_PASSWORD_FLAG_RE,
    "mariadb": _MYSQL_PASSWORD_FLAG_RE,
    "mariadb-dump": _MYSQL_PASSWORD_FLAG_RE,
    "sshpass": re.compile(r"-[ev]*p"),
    # Only after `login`, as `docker run -p` publishes a port.
    "docker": _LOGIN_PASSWORD_FLAG_RE,
    "docker-compose": _LOGIN_PASSWORD_FLAG_RE,
    "podman": _LOGIN_PASSWORD_FLAG_RE,
    "redis-cli": _REDIS_PASSWORD_FLAG_RE,
    "valkey-cli": _REDIS_PASSWORD_FLAG_RE,
}
_P_PASSWORD_FLAG_RES = (
    _MYSQL_PASSWORD_FLAG_RE,
    _LOGIN_PASSWORD_FLAG_RE,
    _SHORT_PASSWORD_FLAGS["sshpass"],
)
# Flags whose value is the next word, so that word is no command: a user or a
# host after `sudo` and the like, and any value of docker, ssh, and sshpass.
_NAME_VALUE_FLAG = (
    r"--(?:config|connection|context|env|env-file|file|group|host|hostname|link"
    r"|log-level|name|net|network|network-alias|project-name|publish|tlscacert"
    r"|tlscert|tlskey|url|user|volume|workdir)"
)
_NAME_VALUE_FLAG_RE = re.compile(rf"-[A-Za-z]*[ugh]|{_NAME_VALUE_FLAG}")
_DOCKER_VALUE_FLAG_RE = re.compile(
    rf"-[Dditq]*[acefHhlmpuvw]|{_NAME_VALUE_FLAG}"
)
_VALUE_FLAG_RES: dict[str, re.Pattern[str]] = {
    "docker": _DOCKER_VALUE_FLAG_RE,
    "docker-compose": _DOCKER_VALUE_FLAG_RE,
    "podman": _DOCKER_VALUE_FLAG_RE,
    "ssh": re.compile(r"-[46AaCfGgKkMNnqsTtVvXxYy]*[BbcDEeFIiJLlmOoPpQRSWw]"),
    "sshpass": re.compile(r"-[ev]*[fdP]"),
}
_ANY_FLAG_RE = re.compile(r"-.*", re.DOTALL)
_SHORT_FLAG_CMD_NAMES = "|".join(
    sorted(_SHORT_PASSWORD_FLAGS, key=len, reverse=True)
)
_SHORT_FLAG_CMD_RE = re.compile(_SHORT_FLAG_CMD_NAMES)
# Also commands whose arguments may be named like one of those
# (`psql -d mysql -p 5432`, `cp /var/lib/mysql -p /a`).
_CLI_NAMES = (
    rf"(?:{_SHORT_FLAG_CMD_NAMES}|awk|chmod|chown|cp|createdb|du|git|grep|ln|ls"
    r"|mkdir|mv|nc|nmap|node|pg_dump|ping|ps|psql|python3?|rg|rm|rsync|scp|sed"
    r"|ssh|tar)(?:\.exe)?"
)
_CLI_NAME_RE = re.compile(
    rf"((?:[A-Za-z]:)?[^=:]*[/\\])?(?P<name>{_CLI_NAMES})"
)
_CLI_NAME_AHEAD_RE = re.compile(rf"{_CLI_NAMES}\s")
# `&` is plain in a URL (`x?a=1&b=2`) and in `2>&1`.
_CLI_TOKEN_RE = re.compile(
    rf"(?P<escape>\\+)|(?P<quote>[\"'])|(?P<gap>{_HORIZ_WS_RE_CLASS}+)"
    rf"|(?P<line>\s+)|(?P<redirect>[<>])"
    rf"|(?P<plain>(?:[^\s\\\"'`;|&<>()]|&(?=[^\s&])(?!{_CLI_NAMES}\s))+)"
    r"|(?P<end>&&|[`;|&()])"
)
# A sign between JSON strings, but not an IPv6 address (`::1`).
_CLI_JSON_SIGN_RE = re.compile(r"[,}\]]|:(?!:)")
_CLI_PORTS_RE = re.compile(r"\d+:\d+")
_CLI_LETTER_FLAG_RE = re.compile(r"-[A-Za-z]")
_CLI_DOMAIN_USER_RE = re.compile(r"[\w.-]{1,64}:")  # `ACME\\nina:PW`
_CLI_WINDOWS_PATH_RE = re.compile(r"[A-Za-z]:\\(?!\\)")
# A single quote inside a string in single quotes: `'\\''` or `'"'"'`.
_CLI_NESTED_QUOTE_RE = re.compile(r"'(?:\\+'|\\*\"'\\*\")'")
_CLI_NESTED = -2
_CLI_GAP_RE = re.compile(rf"{_HORIZ_WS_RE_CLASS}*")
# Escaped tabs between a flag and its password (`"-a\\t\\t-PW"`). Before other
# text they may be a part of the password.
_CLI_ESCAPED_TABS_RE = re.compile(r"(?:(?:\\+t)+(?=\[REDACTED|\Z))?")
_CLI_LINE_END_RE = re.compile(r"[\r\n]|\Z")
# What comes after the last quote of a string, not after its first one.
_CLI_AFTER_STRING = frozenset(("", *" \t\r\n,.:;!?)]}|&<>`"))
_MAX_CLI_DEPTH = 16


class _CliString:
  """The command line in one string in quotes, or outside of all strings."""

  def __init__(self, level: int, start: int, unit: int) -> None:
    # 0 for a single quote, 1 for a plain double quote, 2 for one in a JSON
    # string (`\\"`), then 4 and 8. ``unit`` backslashes stand for one here.
    self.level = level
    self.unit = unit
    self.start = start
    self.word = -1  # Where the current word starts.
    # Where the strings in the word start and end, and their last quotes.
    self.parts: list[tuple[int, int, str]] = []
    self.new_command()

  def new_command(self) -> None:
    self.flags: tuple[re.Pattern[str], ...] = ()
    self.pending: re.Pattern[str] | None = None
    self.value_flag_re = _NAME_VALUE_FLAG_RE
    self.is_value = False  # The next word belongs to the word before it.
    self.in_args = False  # A command whose arguments are no commands.
    self.args_only = False  # No later word is a command, not even in prose.
    self.saw_flag = False  # If so, the end of a phrase leaves that as it is.
    # What the next word is after docker or ssh: a "subcommand", an "image", or
    # a "target" (a host or a container). With a "port", flags before that word
    # may take one, as ssh is then an argument, but sshpass may run it.
    self.want = ""

  def take_args(self) -> None:
    self.in_args = True
    self.value_flag_re = _ANY_FLAG_RE

  def add_flag(self, flag_re: re.Pattern[str]) -> None:
    self.args_only = True
    self.flags = (flag_re, *(f for f in self.flags if f is not flag_re))


def _collect_short_flag_spans(
    text: str, nul_bounds: tuple[int, ...] = ()
) -> list[tuple[int, int, str, int, int]]:
  """Collects the passwords in short flags of the commands that take one there
  (see _SHORT_PASSWORD_FLAGS), such as ``mysql -pPW`` and ``curl -u me:PW``.

  Reads the text once, word by word. Each string in quotes has a command line
  of its own (``curl -d "$(mysql -pPW)" -u me:PW``), and its end is the end of
  that command. A quote that may open or close a string opens one, and the
  command around it goes on in there, so no password is missed."""
  if _SHORT_FLAG_CMD_RE.search(text) is None:
    return []
  spans: list[tuple[int, int, str, int, int]] = []
  strings = [_CliString(-1, 0, 1)]

  def _mask(
      flag_re: re.Pattern[str],
      at: int,
      end: int,
      parts: list[tuple[int, int, str]],
  ) -> None:
    if flag_re is _CURL_USER_FLAG_RE:
      colon = text.find(":", at, end)
      if colon == -1 or text.startswith("//", colon + 1):
        return
      at = colon + 1
    repl = REDACTED
    for start, stop, quote in parts:
      if start < at < stop:  # The quotes stay in pairs.
        if stop == end:
          end -= len(quote)
        else:
          repl += quote
        break
    else:
      at, end = _assign_val_span(text, at, end)[:2]
    val = text[at:end]
    if (
        val[-1:] in ("'", '"')
        and not parts
        and _is_already_redacted_val(val[:-1])
    ):
      return
    # Punctuation alone ends a sentence (`Type mysql -p.`).
    if val.strip(".,:;!?") and not _is_blank_or_redacted_assign_val(val):
      spans.append((at, end, repl, 1, 1))

  def _end_word(end: int) -> None:
    line = strings[-1]
    start, line.word = line.word, -1
    if start == -1:
      return
    parts, line.parts = line.parts, []
    first_end, quote = 0, ""
    if parts and parts[0][0] == start:
      _, first_end, quote = parts[0]
    word = text[start:end].strip("\\\"'")
    pending, line.pending = line.pending, None
    if pending is not None:
      # mysql asks for the password when a space comes after `-p`, so a flag
      # there is no password. The others take one with a dash, but not `-h` or
      # a whole flag of another client (`-su`). Quoted tokens stay values.
      dashes = "-" if pending is _MYSQL_PASSWORD_FLAG_RE else "--"
      if (
          quote
          or (not word.startswith(dashes) and pending.match(word) is None)
      ) and not any(
          f.fullmatch(word) for f in (_CLI_LETTER_FLAG_RE, *line.flags)
      ):
        is_p_flag = pending in _P_PASSWORD_FLAG_RES
        if is_p_flag and line.want == "port":
          is_port = _is_tcp_port(word)
        else:  # `docker run -p 80:80`
          is_port = (
              is_p_flag
              and (dashes == "-" or line.want == "image")
              and _CLI_PORTS_RE.fullmatch(word) is not None
          )
        if not is_port:
          _mask(pending, start, end, parts)
        line.is_value = False
        return
    is_flag = False
    # A word may fit the flags of two clients (`-puser` is `-p -u ser` for
    # curl), so all of them count, and the mysql rule for `-p -PW` comes last.
    for flag_re in line.flags:
      flag = flag_re.match(text, start + len(quote), end)
      if flag is None:
        continue
      at = flag.end()
      if at + len(quote) == first_end:
        at = first_end
      if flag.group().startswith("--") and text.startswith("=", at, end):
        at += 1
      if at < first_end:
        at = _CLI_GAP_RE.match(text, at, end).end()  # `'-u me:PW'`
      at = _CLI_ESCAPED_TABS_RE.match(text, at, end).end()
      if at < end:
        _mask(flag_re, at, end, parts)
      elif line.pending in (None, _MYSQL_PASSWORD_FLAG_RE):
        line.pending = flag_re
      is_flag = True
    if is_flag:
      line.args_only = line.saw_flag = True
      line.is_value = False
      return
    ends_phrase = word[-1:] in (",", ".", ":") and word[-2:-1].isalnum()
    if (
        word.lower() in ("and", "or", "then")
        or (not line.is_value and _CLI_JSON_SIGN_RE.match(word))
        # `Run ls -la, mysql -pPW`. This misses no password, as only commands
        # that take none end here.
        or (ends_phrase and line.in_args and not line.flags)
    ):
      line.new_command()
    elif ends_phrase and not line.is_value and not line.saw_flag:
      line.args_only = False
    if word == "--":
      line.args_only = line.is_value = False  # `kubectl exec x -- mysql`
      return
    if line.want == "image" and word.startswith("--entrypoint="):
      word = word[len("--entrypoint=") :]  # This runs, not the image.
    if word.startswith("-"):
      line.args_only = line.saw_flag = True
      line.is_value = line.value_flag_re.fullmatch(word) is not None
      return
    is_value, line.is_value = line.is_value, False
    if is_value:
      return
    # The name may follow a comment sign or the like (`#mysql -pPW`).
    word = word.lstrip("#@*!%+{[,:}]\"'")
    want, line.want = line.want, ""
    if want == "subcommand":
      if word == "exec":
        line.want = "target"
      elif word in ("create", "run"):
        line.want = "image"
      elif word in ("compose", "container"):
        line.want = want
      else:
        line.take_args()
        if word == "login":
          line.add_flag(_LOGIN_PASSWORD_FLAG_RE)
      return
    if want == "target":
      return
    name_m = _CLI_NAME_RE.fullmatch(
        word.partition(":")[0] if want == "image" else word
    )
    name = name_m.group("name").removesuffix(".exe") if name_m else ""
    flag_re = _SHORT_PASSWORD_FLAGS.get(name)
    if want:
      if flag_re is not None:
        line.take_args()
        line.add_flag(flag_re)
      return
    if not line.in_args:
      line.flags = ()  # The command that sshpass runs starts here.
    if name_m is None:
      return
    if line.in_args:
      # Only prose has a command here (`Use ssh to run mysql -pPW`).
      if name_m.group(1) and not name_m.group(1).endswith(("bin/", "bin\\")):
        return
      if line.args_only:
        # An argument is no new command. In prose it may be one, so its flags
        # count as well.
        if line.flags and flag_re is _LOGIN_PASSWORD_FLAG_RE:
          line.want = "subcommand"
        elif line.flags and flag_re is not None:
          line.add_flag(flag_re)
        elif name == "ssh" and _SHORT_PASSWORD_FLAGS["sshpass"] in line.flags:
          line.want = "port"
        else:
          return
        line.value_flag_re = _VALUE_FLAG_RES.get(name, line.value_flag_re)
        return
    flags = line.flags
    line.new_command()
    line.value_flag_re = _VALUE_FLAG_RES.get(name, _ANY_FLAG_RE)
    if name == "ssh":
      line.want = "target"
    elif flag_re is _LOGIN_PASSWORD_FLAG_RE:
      line.want = "subcommand"
    elif flag_re is None:
      line.in_args = line.is_value = True
    else:
      # This may still be an argument (`mysql db. curl -pPW`).
      for known_flag_re in (*flags, flag_re):
        line.add_flag(known_flag_re)
      line.in_args = name != "sshpass"

  def _find_level(level: int) -> int:
    """Returns the innermost string with such quotes, or 0."""
    for i in range(len(strings) - 1, 0, -1):
      if strings[i].level == level:
        return i
    return 0

  def _read_quote(at: int, end: int, level: int) -> bool:
    """Opens or closes a string at the quote. False for any other quote."""
    line = strings[-1]
    before = text[at - 1 : at]
    after = text[end : end + 1]
    starts_word = after not in _CLI_AFTER_STRING and after not in "\\\"'$"
    is_opener = (line.word == -1 and before != ")") or before in "=([{,:" or (
        at - line.word < 32
        and any(f.fullmatch(text, line.word, at) for f in line.flags)
    )
    i = _find_level(level)
    if i and not (is_opener and starts_word):
      while len(strings) > i:
        _end_word(at)
        start = strings.pop().start
      strings[-1].parts.append((start, end, text[at:end]))
      return True
    if (
        not i
        and not starts_word
        and line.word != -1
        and text.endswith(REDACTED, line.word, at)
    ):
      return False
    if level > line.unit and not (
        line.unit == 1 and is_opener and starts_word
    ):
      return False  # Escaped in the shell.
    if not (
        is_opener
        or before in "\"'"
        or line.word != -1
        and text[line.word] == "-"
        or starts_word
        and (level > 0 or line.flags or not before.isalnum())
    ):
      return False  # An apostrophe, or a sign for inches.
    if len(strings) == _MAX_CLI_DEPTH:
      return False
    if line.word == -1:
      line.word = at
    inner = _CliString(level, at, 2 * level if level > 0 else line.unit)
    if i:
      for outer in reversed(strings):
        if outer.flags:
          inner.flags = outer.flags
          inner.take_args()
          break
    strings.append(inner)
    return True

  pos = 0
  for stop in (*nul_bounds, len(text)):
    while pos < stop:
      token = _CLI_TOKEN_RE.match(text, pos, stop)
      kind, end = token.lastgroup, token.end()
      line = strings[-1]
      if kind == "escape":
        run = end - pos
        char = text[end : min(end + 1, stop)]
        lowest = run & -run
        if char == '"':
          level = (run + 1) & -(run + 1)
          if line.word == -1 and level <= run:
            line.word = pos
          if _read_quote(end + 1 - level, end + 1, level):
            pos = end + 1
            continue
          end += 1
        elif char == "'":
          single = _find_level(0)
          unit = (strings[single] if single else line).unit
          if run // unit % 2:
            if not single:
              end += 1
            elif (
                _find_level(_CLI_NESTED)
                or text[end + 1 : end + 2] not in _CLI_AFTER_STRING
            ):
              if line.word == -1 and run > unit:
                line.word = pos
              if _read_quote(end - unit, end + 1, _CLI_NESTED):
                pos = end + 1
                continue
              end += 1
        elif char in ("\r", "\n"):
          if run % 2:
            kind = "gap"
            end += 2 if text.startswith("\r\n", end) else 1
        elif (
            char in ("r", "n", "t")
            and lowest <= max(line.unit // 2, 1)
            and (len(strings) > 1 or _CLI_NAME_AHEAD_RE.match(text, end + 1))
            and (
                line.word == -1
                or (char != "t" or text.startswith("-", end + 1))
                and _CLI_WINDOWS_PATH_RE.match(text, line.word) is None
                and not (
                    line.pending is _CURL_USER_FLAG_RE
                    and _CLI_DOMAIN_USER_RE.match(text, end)
                )
            )
        ):
          # An escaped line break or tab of the string around the command.
          kind = "gap" if char == "t" or run // lowest // 2 % 2 else "line"
          end += 1
          line_feed = "\\" * lowest + "n"
          if char == "r" and text.startswith(line_feed, end):
            end += len(line_feed)
        elif run // line.unit % 2:
          end = min(end + 1, stop)
      elif kind == "quote":
        level = int(text[pos] == '"')
        nested = _CLI_NESTED_QUOTE_RE.match(text, pos, stop)
        if nested is not None and _find_level(0):
          end, level = nested.end(), _CLI_NESTED
        if _read_quote(pos, end, level):
          pos = end
          continue
      if kind in ("gap", "line", "end", "redirect"):
        _end_word(pos)
        if kind == "redirect":
          line.pending = None
          line.is_value = bool(line.flags)  # The file, not a tag (`<b>`).
        elif kind != "gap":
          line.new_command()
      elif line.word == -1:
        line.word = pos
      pos = end
    _end_word(pos)
  while strings:
    line = strings[-1]
    _end_word(pos)
    strings.pop()
    # A quote that never closes takes the rest of its line.
    pos = _CLI_LINE_END_RE.search(text, line.start).start()
  return spans


def _collect_pattern_spans(
    text: str, boundaries: frozenset[int], nul_bounds: tuple[int, ...]
) -> tuple[list[tuple[int, int, str, int, int]], bool, int, frozenset[int]]:
  """Collects the spans of the secrets that a pattern finds by itself: private
  keys, tokens, auth schemes, passwords in URLs, and temporary file names. Also
  returns whether a private key has no end, how many characters were dropped, and
  the places at which a word can start."""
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
    for pat_b, pat_no_b, prefix_re, replacement, _ in _TOKEN_PATTERN_SPECS:
      if replacement == "[REDACTED:google-api-key]":
        # Try a key at each prefix, as one can start inside another
        # ("AIza1234AIza..."), where finditer would skip the later one. Each
        # try reads a fixed length, so the scan stays linear.
        pos = 0
        while True:
          pm = prefix_re.search(text, pos)
          if pm is None:
            break
          km = pat_no_b.match(text, pm.start())
          if km is not None:
            spans.append((km.start(), km.end(), replacement, 1, 0))
          pos = pm.start() + 1
        continue
      for m in pat_b.finditer(text):
        spans.append((m.start(), m.end(), replacement, 1, 0))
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
  return spans, truncated, dropped, all_bounds


# A flag in quotes that is an item of a list or a call, and the quote that opens the
# next item (`['--password', 'v']`).
_LIST_FLAG_RE = re.compile(
    rf"[\[,(;]{_JSON_SPACE}(\\*)(['\"])--([A-Za-z0-9][A-Za-z0-9_-]{{1,63}})\1\2"
    rf"{_JSON_SPACE},{_JSON_SPACE}(\\*)(['\"])"
)
# A flag of one letter, as a second name of a flag (`f('--password', '-p')`).
_SHORT_FLAG_RE = re.compile(r"-[A-Za-z0-9]")


def _fits_list_quote(quote: str, run: int, first: str, first_run: int) -> bool:
  """True when a string of a list may start with ``quote`` after ``run`` backslashes
  and another one with ``first`` after ``first_run`` of them. This is
  bigquery_rest._diag_fits_list_quote."""
  if quote == first:
    return run == first_run
  return run in (0, 1, 3, 7) if quote == '"' else not run


def _list_string_end(
    text: str,
    quote_at: int,
    opened: int,
    stop: int,
    end_cache: dict[tuple[str, int, int], tuple[int, int, int, bool]] | None = None,
) -> tuple[int, bool]:
  """Returns where the string of a list ends that the quote at ``quote_at`` opens, and
  whether a quote closes it (see _string_end). One before a word is an apostrophe.
  ``opened`` tells which strings of JSON are open around the list (see
  _open_dq_levels). This is bigquery_rest._diag_list_string_end."""
  quote = text[quote_at]
  run = _leading_backslashes(text, quote_at)
  unit = 1 << opened.bit_length()
  end = quote_at + 1
  if run and quote == "'":
    return _escaped_quote_end(text, end, run, unit, opened, stop)
  if quote == '"':
    unit = run + 1
    opened &= run
  cache_key = (quote, unit, opened)
  if end_cache is not None:
    cached = end_cache.get(cache_key)
    if cached is not None and cached[0] <= quote_at < cached[1]:
      return cached[2], cached[3]
  closed = True
  while closed:
    end, closed = _string_end(text, end, unit, opened, False, stop)
    if closed and _AFTER_STRING_RE.match(text, end, stop) is not None:
      break
  if end_cache is not None:
    limit = end - 1 if closed else end
    end_cache[cache_key] = (quote_at, limit, end, closed)
  return end, closed


_AFTER_PUNCT_STRAY_RE = re.compile(
    r"[,)\]}](?:[\s)\]}]|\\+[rnt]|\Z)|[ \t]*(?:&&|\|\||[;|])(?:[\s]|\\+[rnt]|\Z)"
    r"|[ \t]+(?:[\w.-]{1,64}[=:]|--)"
)
# What ends an item of a list right after its last string.
_LIST_CHUNK_ITEM_END_RE = re.compile(r"(?:\s|\\+[rnt])*(?:[,)\]}]|\Z)")
# The same after a flag, for a string that ends with a secret key. More text after the
# separators is the value of that key instead (`"--token=", v"`, `"--token=") )v"`).
_KEY_ITEM_END_RE = re.compile(
    r"(?:\s|\\+[rnt])*(?:,(?:\s|\\+[rnt])*(?:\\*['\"]|\Z)"
    r"|[)\]}][ \t]*(?:&&|\|\||[;|])(?:\s|\\+[rnt]|\Z)"
    r"|(?:,(?:\s|\\+[rnt])*)?[)\]}](?:[ \t]*(?:,(?:\s|\\+[rnt])*)?[)\]}])*"
    r"(?:[ \t]*\\*['\"](?:[ \t]*(?:\\*['\"]|[)\]}]))*)?[ \t]*"
    r"(?:[\r\n]|\\+[rn]|,(?:\s|\\+[rnt])*(?:\\*['\"]|\Z)|\Z)|\Z)"
)
_LIST_CHUNK_CLOSE_SEP_RE = re.compile(
    r"(?:,[ \t]*(?:['\"\\\]})\r\n]|\Z)|[\]})](?:[\s\]}),;|&\\'\"]|\Z))"
)


def _is_adj_empty_continuation(
    text: str,
    quote_at: int,
    quote: str,
    run: int,
    stop: int,
    cache: dict[tuple[str, int], tuple[int, int, bool]],
) -> bool:
  """True when ``quote_at`` (immediately following a closed list chunk) opens one
  or more adjacent empty same-quote literals followed by a glued continuation
  payload (word, punctuation, or opposite-quoted fragment) rather than a
  delimiter or stray quote. This is bigquery_rest._diag_is_adj_empty_continuation."""
  key = (quote, run)
  cached = cache.get(key)
  if cached is not None and cached[0] <= quote_at < cached[1]:
    return cached[2]
  probe = quote_at
  count = 0
  pos_after = quote_at
  has_trailing = False
  enter_loop = True
  if quote == '"':
    em_re = _EMPTY_STRINGS_RE.get(run + 1)
    if em_re is not None:
      em_m = em_re.match(text, quote_at - run, stop)
      if em_m is not None:
        count = 1
        pos_after = em_m.end()
        next_open = _backslash_run_end(text, pos_after, stop)
        if (
            next_open < stop
            and text[next_open] == quote
            and next_open - pos_after == run
        ):
          probe = next_open
          has_trailing = True
        else:
          enter_loop = False
  while enter_loop:
    after_nq = _backslash_run_end(text, probe + 1, stop)
    if (
        after_nq >= stop
        or text[after_nq] != quote
        or after_nq - (probe + 1) != run
    ):
      break
    count += 1
    pos_after = after_nq + 1
    has_trailing = False
    next_open = _backslash_run_end(text, pos_after, stop)
    if (
        next_open < stop
        and text[next_open] == quote
        and next_open - pos_after == run
    ):
      probe = next_open
      has_trailing = True
      continue
    break
  if count == 0:
    return False
  check_at = probe + 1 if has_trailing else pos_after
  if check_at >= stop:
    res = False
  elif _AFTER_STRING_RE.match(text, check_at, stop) is None:
    res = True
  else:
    opp = "'" if quote == '"' else '"'
    opp_at = _backslash_run_end(text, check_at, stop)
    res = (
        opp_at < stop
        and text[opp_at] == opp
        and opp_at + 1 < stop
        and _AFTER_STRING_RE.match(text, opp_at + 1, stop) is None
    )
  cache[key] = (quote_at, pos_after, res)
  return res


def _continues_list_chunk(
    text: str,
    end: int,
    first: str,
    first_run: int,
    list_opened: int,
    around: int,
    stop: int,
    pair_memo: dict[tuple[int, int, int, bool], bool],
    end_cache: dict[tuple[str, int, int], tuple[int, int, int, bool]],
) -> bool:
  """True when ``end`` (right after a closed continuation chunk) is followed by
  end-of-input, a list separator, or another quoted fragment that the list-flag
  loop will continue into rather than reject as a stray quote."""
  cur = end
  while cur < stop:
    q_open = _backslash_run_end(text, cur, stop)
    q_run = q_open - cur
    q_ch = text[q_open : q_open + 1]
    if q_ch not in ("'", '"') or not _fits_list_quote(
        q_ch, q_run, first, first_run
    ):
      break
    q_close = _backslash_run_end(text, q_open + 1, stop)
    if (
        q_close >= stop
        or text[q_close] != q_ch
        or q_close - (q_open + 1) != q_run
    ):
      break
    cur = q_close + 1
  if (
      cur > end
      and _AFTER_STRING_RE.match(text, cur, stop) is None
      and not (
          text[cur : cur + 1] == "\\"
          and text[(esc_q := _backslash_run_end(text, cur, stop)) : esc_q + 1]
          in ("'", '"')
      )
  ):
    return True
  next_start = _LINE_GAP_RE.match(text, cur, stop).end()
  if cur == end and (
      next_start >= stop
      or _LIST_CHUNK_CLOSE_SEP_RE.match(text, next_start, stop) is not None
  ):
    return True
  next_q_at = _backslash_run_end(text, next_start, stop)
  next_q = text[next_q_at : next_q_at + 1]
  next_run = next_q_at - next_start
  if next_q not in ("'", '"') or not _fits_list_quote(
      next_q, next_run, first, first_run
  ):
    return False
  same_dq = first == '"' and next_q == '"' and next_run == first_run
  raw_ends_json = (
      next_q == '"'
      and _match_json_string_end(text, next_q_at, stop) is not None
  )
  if raw_ends_json and not (same_dq and next_start > cur):
    return False
  if next_q == '"' and (list_opened & (next_run + 1)):
    if not _is_word_char(text, next_q_at + 1, stop):
      if not same_dq:
        return False
      if _quotes_pair_up(
          text,
          next_q_at + 1,
          next_run + 1,
          around & next_run,
          False,
          stop,
          pair_memo,
      ):
        return False
      if _AFTER_STRING_RE.match(text, next_q_at + 1, stop) is not None:
        _, next_closed = _list_string_end(
            text, next_q_at, around, stop, end_cache
        )
        if (
            not next_closed
            and _AFTER_PUNCT_STRAY_RE.match(text, next_q_at + 1, stop)
            is not None
        ):
          return False
    return True
  if (
      next_start == cur
      and _AFTER_STRING_RE.match(text, next_q_at + 1, stop) is not None
  ):
    _, next_closed = _list_string_end(text, next_q_at, around, stop, end_cache)
    if next_closed:
      if (next_q == '"' or next_run == 0) and _quotes_pair_up(
          text,
          next_q_at + 1,
          next_run + 1 if next_q == '"' else 1 << around.bit_length(),
          (around & next_run) if next_q == '"' else around,
          False,
          stop,
          pair_memo,
      ):
        return False
      return True
    return _AFTER_PUNCT_STRAY_RE.match(text, next_q_at + 1, stop) is None
  return True


def _adj_empty_glued_end(
    text: str, pos: int, quote: str, run: int, stop: int
) -> tuple[int, bool, int]:
  """When ``pos`` (immediately after a closed list chunk) starts adjacent empty
  same-quote literals (or a matching quote), returns
  ``(glued_pos, is_unquoted_glue, empty_end)`` where ``glued_pos`` is ``-1`` if
  no glued continuation follows and ``empty_end`` is the index after any skipped
  empty pairs. This is bigquery_rest._diag_adj_empty_glued_end."""
  cur = pos
  while True:
    q_open = _backslash_run_end(text, cur, stop)
    if q_open >= stop or text[q_open] != quote or q_open - cur != run:
      break
    q_close = _backslash_run_end(text, q_open + 1, stop)
    if q_close < stop and text[q_close] == quote and q_close - (q_open + 1) == run:
      cur = q_close + 1
      continue
    if q_open + 1 < stop:
      return q_open + 1, False, cur
    return -1, False, cur
  if cur > pos and _AFTER_STRING_RE.match(text, cur, stop) is None:
    return cur, True, cur
  return -1, False, cur


_GLUE_DELIM_RE = re.compile(r"[,;\])]")
# Quotes and spaces between two strings that touch, as far as they go. Each character
# matches in one way only.
_GLUE_RUN_RE = re.compile(r"(?:[\s'\"\\]|(?<=\\)[rnt])*")
_GLUE_CHAIN_AFTER_RE = re.compile(r"(?:&&|\|\||[|;])")
_GLUE_FLAG_AFTER_RE = re.compile(
    r"\{?[ \t]*\\*['\"]?--([A-Za-z0-9][A-Za-z0-9_-]{1,63})"
    r"(?=\\*['\"\s,;\]}):=]|$)"
)
_GLUE_KEY_PREFIX_RE = re.compile(
    r"\{?[ \t]*(?:-[ \t]+)?\\*['\"]?([A-Za-z0-9_.-]{1,64})"
    r"(?:\\*['\"])?[ \t]*[:=]"
)
_EMBEDDED_SENSITIVE_KEY_RE = re.compile(
    r"(?:(?:&&|\|\||[,;(&|])[ \t]*|"
    r"(?:(?<=\\n)|(?<=\\r)|(?<=\\t)|(?<![\w.-]))-[ \t]+|[ \t])"
    r"(?:--([A-Za-z0-9][A-Za-z0-9_-]{1,63})(?:[ \t]*[:=]|(?=\s|$))"
    r"|\\*(['\"]?)([A-Za-z0-9_.-]{1,64})(?:\\*\2)?[ \t]*[:=])"
)
_BLANK_RE = re.compile(r"\s*")
# A stray quote after a string, and the next item of the list, which is a flag.
_STRAY_QUOTE_FLAG_RE = re.compile(r"(['\"])[ \t]*,[ \t]*\\*\1--[A-Za-z0-9]")
# What comes before a key that _is_kept_key looks for, and that key. Each character
# of the former matches in one way only.
_KEPT_GAP_RE = re.compile(r"(?:[\s'\"\\,;(&|\])}{]|(?<=\\)[rnt])*")
_KEPT_QUOTE_RE = re.compile(r"\\*['\"]")
_KEPT_KEY_RE = re.compile(
    r"--([A-Za-z0-9][A-Za-z0-9_-]{1,63})(?:[ \t]*[:=]|(?=[ \t]|\\*['\"]))"
    r"|(?:-[ \t]+)?([A-Za-z0-9_.-]{1,64})(?:\\*['\"])?[ \t]*[:=]"
)
# The marker for the value of that key, or the quote that ends the string with it.
_KEPT_VALUE_RE = re.compile(
    r"(?:\s|\\+[rnt])*(?:(?:\\*['\"](?:\s|\\+[rnt])*,(?:\s|\\+[rnt])*)?"
    r"(\\*['\"])?(\[REDACTED\])(?(1)\1)|\\*['\"])"
)
# What comes after that marker when nothing else of the string was kept.
_KEPT_KEY_END_RE = re.compile(
    r"(?:\s|\\+[rnt])*(?:(?:,(?:\s|\\+[rnt])*)*(\\*['\"])"
    r"|,(?:\s|\\+[rnt])*(?![\w.-]{1,64}[=:])|[)\]}]|--|\Z)"
)
# An empty string that is all of the value of a key, as no more text touches it.
_EMPTY_KEY_VALUE_RE = re.compile(
    r"(\\*)(['\"])\1\2(?=\\*['\"]?(?:[\s;,&|)\]}]|\\+[rnt]|\Z))"
)


def _starts_sensitive_flag_or_key(text: str, pos: int, stop: int) -> bool:
  """True when ``text[pos:stop]`` begins with a sensitive flag or key."""
  fm = _GLUE_FLAG_AFTER_RE.match(text, pos, stop)
  if fm is not None and is_sensitive_key(fm.group(1)):
    return True
  km = _GLUE_KEY_PREFIX_RE.match(text, pos, stop)
  return km is not None and is_sensitive_key(km.group(1))


def _embedded_key_has_value(text: str, key_end: int, stop: int) -> bool:
  """True when a value may start at ``key_end``, right after a sensitive key that
  _EMBEDDED_SENSITIVE_KEY_RE found. A key without one gives way to the key after
  it, but only to one that _next_embedded_sensitive_key finds too. This is
  bigquery_rest._diag_embedded_key_has_value."""
  val = key_end
  while val < stop and text[val] in " \t":
    val += 1
  if val >= stop:
    return True
  if text[val] in ";,&|)]}":
    return False
  empty = _EMPTY_KEY_VALUE_RE.match(text, val, stop)
  gap = key_end
  if empty is not None:
    val = gap = empty.end()
    while val < stop and text[val] in " \t":
      val += 1
  is_found = (
      val > gap
      and (m := _EMBEDDED_SENSITIVE_KEY_RE.match(text, val - 1, stop)) is not None
      and is_sensitive_key(m.group(1) or m.group(3))
  )
  if empty is None:
    return not is_found
  return not is_found and _starts_sensitive_flag_or_key(text, val, stop)


def _next_embedded_sensitive_key(
    text: str, start: int, stop: int, state: list[int]
) -> tuple[int, int]:
  """Returns ``(match_start, match_end)`` of the first delimited sensitive
  flag or key assignment in ``[start, stop)``, or ``(stop, stop)``, memoized
  monotonically in ``state``. This is
  bigquery_rest._diag_next_embedded_sensitive_key."""
  if state[0] != -1 and state[0] <= start <= state[1]:
    return state[1], state[2]
  pos = start
  found_start = stop
  found_end = stop
  while (m := _EMBEDDED_SENSITIVE_KEY_RE.search(text, pos, stop)) is not None:
    key_name = m.group(1) or m.group(3)
    if key_name and is_sensitive_key(key_name):
      if _embedded_key_has_value(text, m.end(), stop):
        found_start = m.start()
        found_end = m.end()
        break
    pos = m.start() + 1
  state[0] = start
  state[1] = found_start
  state[2] = found_end
  return found_start, found_end


def _glue_delim_collides(
    text: str,
    scan_from: int,
    scan_end: int,
    stop: int,
    next_key_cache: list[int],
) -> bool:
  """True when a delimiter in ``text[scan_from:scan_end]`` introduces a shell
  chain or sensitive flag/key rather than continuing a glued value. This is
  bigquery_rest._diag_glue_delim_collides."""
  emb_start, emb_end = _next_embedded_sensitive_key(
      text, scan_from, stop, next_key_cache
  )
  if emb_start < scan_end and text[emb_end:scan_end].strip():
    return True
  pos = scan_from
  while (m := _GLUE_DELIM_RE.search(text, pos, scan_end)) is not None:
    d_pos = m.start()
    if (
        text[d_pos] == "]"
        and d_pos >= 9
        and text[d_pos - 9 : d_pos + 1] == "[REDACTED]"
    ):
      pos = d_pos + 1
      continue
    p = _LINE_GAP_RE.match(text, d_pos + 1, stop).end()
    if p < stop and _GLUE_CHAIN_AFTER_RE.match(text, p, stop) is not None:
      return True
    p = _GLUE_RUN_RE.match(text, p, stop).end()
    if p < stop and _starts_sensitive_flag_or_key(text, p, stop):
      return True
    pos = max(d_pos + 1, min(p, scan_end))
  return False


def _is_list_string_next(
    text: str, end: int, first: str, first_run: int, stop: int
) -> bool:
  """True when another string of the same item of the list comes at ``end``. This is
  bigquery_rest._diag_is_list_string_next."""
  gap_end = _LINE_GAP_RE.match(text, end, stop).end()
  next_q_at = _backslash_run_end(text, gap_end, stop)
  next_q = text[next_q_at : next_q_at + 1]
  return next_q in ("'", '"') and _fits_list_quote(
      next_q, next_q_at - gap_end, first, first_run
  )


def _ends_list_item(
    text: str,
    end: int,
    item_end_re: re.Pattern[str],
    first: str,
    first_run: int,
    stop: int,
) -> bool:
  """True when the string that ends at ``end``, with a secret key as the last thing
  in it, ends an item of the list as ``item_end_re`` tells, or another string of that
  item comes next. Else the value of the key does. This is
  bigquery_rest._diag_ends_list_item."""
  if item_end_re.match(text, end, stop) is not None:
    return True
  return _is_list_string_next(text, end, first, first_run, stop)


def _before_key_delim(text: str, lo: int, key_at: int) -> int:
  """Returns where the delimiter and the spaces before the key at ``key_at`` start,
  but not before ``lo``. This is bigquery_rest._diag_before_key_delim."""
  while key_at > lo and text[key_at - 1] in " \t,;(&|":
    key_at -= 1
  return key_at


def _closes_kept_quote(tok: str, opening: str, sq_unit: int = 1) -> bool:
  """True when quote token ``tok`` closes a string opened by ``opening`` at
  single-quote backslash unit ``sq_unit``. This is
  bigquery_rest._diag_closes_kept_quote."""
  if not opening or not tok or tok[-1] != opening[-1]:
    return False
  o_run, bs = len(opening) - 1, len(tok) - 1
  if opening[-1] == '"':
    return bs % (2 * (o_run + 1)) == o_run
  if o_run == 0:
    return bs % (2 * sq_unit) == 0
  return bs >= o_run and (bs - o_run) % (4 * o_run) == 0


def _is_kept_key(
    text: str,
    pos: int,
    item_end_re: re.Pattern[str],
    first: str,
    first_run: int,
    stop: int,
    state: dict[str, Any],
    opening: str = "",
    sq_unit: int = 1,
) -> bool:
  """Tells whether a secret key comes at ``pos``, or after quotes, spaces, and
  delimiters there, that an earlier pass kept when it cut a string before it (see
  _list_chunk_state), which it does not if the string that the key ends also ends the
  item as ``item_end_re`` tells. ``state`` keeps the last answer per opening quote, so
  that a long run of empty strings is read once. ``opening`` is the quote that opens
  the string, if more strings after it are of the same value. This is
  bigquery_rest._diag_is_kept_key."""
  cached = state.get(opening)
  if cached is not None and cached[0] <= pos <= cached[1]:
    return cached[2]
  gap_key = (stop, sq_unit, first, first_run, item_end_re)
  gap_memo = state.get("\x00")
  if (
      gap_memo is not None
      and gap_memo[0] <= pos <= gap_memo[1]
      and gap_memo[2] == gap_key
      and (pos == gap_memo[0] or text[pos - 1] != "\\")
  ):
    gap_end = key_at = gap_memo[1]
    quote_map: dict[tuple[str, str, int], bool] = gap_memo[3]
  else:
    gap_end = key_at = _KEPT_GAP_RE.match(text, pos, stop).end()
    quote_map = {}
    state["\x00"] = (pos, gap_end, gap_key, quote_map)
  cur_open = opening
  alt_open = ""
  safe_end = gap_end
  visited_states: list[tuple[str, str, int]] = []
  for qm in _KEPT_QUOTE_RE.finditer(text, pos, gap_end):
    q_start = qm.start()
    if safe_end == gap_end:
      safe_end = q_start
    st_key = (cur_open, alt_open, q_start)
    if st_key in quote_map:
      is_kept = quote_map[st_key]
      for prev_st in visited_states:
        quote_map[prev_st] = is_kept
      state[opening] = (pos, safe_end, is_kept)
      return is_kept
    visited_states.append(st_key)
    tok = qm.group()
    if not cur_open:
      cur_open = tok
      alt_open = ""
    elif _closes_kept_quote(tok, cur_open, sq_unit):
      cur_open = ""
      alt_open = ""
    elif not alt_open and _fits_list_quote(
        tok[-1], len(tok) - 1, first, first_run
    ):
      alt_open = tok
  key_end = -1
  # The value of a key may start with another key (`token=token=v`).
  for _ in range(4):
    m = _KEPT_KEY_RE.match(text, key_at, stop)
    if m is None or not is_sensitive_key(m.group(1) or m.group(2)):
      break
    key_end = m.end()
    key_at = _KEPT_GAP_RE.match(text, key_end, stop).end()
  is_kept = False
  if key_end != -1 and (m := _KEPT_VALUE_RE.match(text, key_end, stop)) is not None:
    # Its value is a marker, or comes after the quote that ends the string.
    if m.group(2) is not None:
      key_end_m = _KEPT_KEY_END_RE.match(text, m.end(), stop)
      if key_end_m is not None:
        is_kept = True
        # Another string after the one that the quote ends is more of the value.
        if "," not in m.group():
          line_end = stop
          for nl_ch in ("\r", "\n"):
            nl = text.find(nl_ch, m.end(), line_end)
            if nl != -1:
              line_end = nl
          cur_closed = False
          alt_next = False
          for qm in _KEPT_QUOTE_RE.finditer(text, m.end(), line_end):
            tok = qm.group()
            if cur_open and _closes_kept_quote(tok, cur_open, sq_unit):
              cur_closed = True
              if (
                  _AFTER_STRING_RE.match(text, qm.end(), stop) is None
                  or _is_list_string_next(text, qm.end(), first, first_run, stop)
              ):
                is_kept = False
              break
            if (
                _fits_list_quote(tok[-1], len(tok) - 1, first, first_run)
                or alt_open
                and _closes_kept_quote(tok, alt_open, sq_unit)
            ) and (
                _AFTER_STRING_RE.match(text, qm.end(), stop) is None
                or _is_list_string_next(text, qm.end(), first, first_run, stop)
            ):
              alt_next = True
              if not cur_open:
                is_kept = False
                break
          if not cur_closed and alt_next:
            is_kept = False
    else:
      q_end = m.end()
      q_tok = text[q_end - 1 - _leading_backslashes(text, q_end - 1) : q_end]
      is_kept = (
          bool(cur_open)
          and not alt_open
          and _closes_kept_quote(q_tok, cur_open, sq_unit)
          and not _ends_list_item(
              text, q_end, item_end_re, first, first_run, stop
          )
      )
  for prev_st in visited_states:
    quote_map[prev_st] = is_kept
  state[opening] = (pos, safe_end, is_kept)
  return is_kept


def _next_sensitive_list_flag(
    text: str, start: int, stop: int, state: list[int]
) -> int:
  """Returns the first sensitive ``_LIST_FLAG_RE`` match index in
  ``[start, stop)``, or ``stop`` if none exists, memoized monotonically in
  ``state``. This is bigquery_rest._diag_next_sensitive_list_flag."""
  if (
      state[0] != -1
      and state[0] <= start <= state[1]
      and (len(state) < 4 or state[3] >= stop)
  ):
    if state[1] >= stop:
      return stop
    if len(state) >= 4 and state[2] <= stop:
      return state[1]
  pos = start
  found = stop
  found_end = stop
  while (m := _LIST_FLAG_RE.search(text, pos, stop)) is not None:
    f_q, f_run = m[2], len(m[1])
    if (
        f_run in ((0, 1, 3, 7) if f_q == '"' else (0, 1, 2, 4, 8))
        and _fits_list_quote(m[5], len(m[4]), f_q, f_run)
        and is_sensitive_key(m[3])
    ):
      found = m.start()
      found_end = m.end()
      break
    next_pos = text.rfind(",", m.end(3), m.start(4))
    pos = next_pos if next_pos > m.start() else m.end()
  state[:] = start, found, found_end, stop
  return found


def _list_chunk_state(
    text: str,
    quote_at: int,
    quote: str,
    run: int,
    unit: int,
    opened: int,
    stop: int,
    cache: dict[tuple[str | int, ...], tuple[int, ...]],
    first: str,
    first_run: int,
    list_opened: int,
    around: int,
    pair_memo: dict[tuple[int, int, int, bool], bool],
    end_cache: dict[tuple[str, int, int], tuple[int, int, int, bool]],
    next_flag_cache: list[int],
    next_key_cache: list[int],
    established: bool = False,
    after_flag: bool = True,
) -> tuple[bool, bool, bool, int]:
  """Returns ``(closed, clean, collided, cut_at)`` for a quoted continuation
  chunk at ``quote_at``: whether a matching quote closes it before a valid
  post-string delimiter, whether that close avoids trailing a delimited secret
  key or quote collision, whether a quote collision occurred, and the truncation
  index ``cut_at`` (or ``-1`` if none) before an embedded sensitive flag or
  key. ``established`` tells that a string of the value that is no flag comes before
  the chunk, and ``after_flag`` that the first string of the value is a flag."""
  key = (
      quote,
      run,
      unit,
      opened,
      first,
      first_run,
      list_opened,
      around,
      established,
      after_flag,
  )
  cached = cache.get(key)
  if cached is not None and cached[0] <= quote_at < cached[1]:
    return cached[2], cached[3], cached[4], cached[5]
  end = quote_at + 1
  closed = True
  has_delimited_key = False
  collided = False
  cut_at = -1
  unquoted_scan_from = -1
  quoted_glue_start = -1
  quoted_scan_from = -1
  quoted_delim_from = -1
  first_iter = True
  empty_prefix_end = quote_at + 1
  quote_prefix_from = quote_at + 1
  quote_only_prefix = True
  glued_key_from = -1
  glued_empty_key_at = -1
  glued_empty_opening = ""
  is_whole_item = False
  item_end_re = _KEY_ITEM_END_RE if after_flag else _LIST_CHUNK_ITEM_END_RE
  # A glued scan of an established value goes on the same way from any string of it
  # that it comes to, so a scan that starts later takes over the result there.
  scan_states: list[tuple[str | int, ...]] = []
  known = None
  while closed:
    if established and (unquoted_scan_from != -1 or quoted_scan_from != -1):
      scan_state = (
          *key,
          end,
          unquoted_scan_from,
          quoted_scan_from,
          quoted_delim_from,
          quoted_glue_start == quoted_scan_from,
      )
      known = cache.get(scan_state)
      if known is not None:
        break
      scan_states.append(scan_state)
    if quote == "'" and run:
      end, closed = _escaped_quote_end(text, end, run, unit, opened, stop)
      if not closed:
        break
    else:
      end, closed = _string_end(text, end, unit, opened, False, stop)
      if not closed:
        break
      # Each escaped backslash before the quote leaves it a closing one (`"a\\"`).
      if _leading_backslashes(text, end - 1) % (2 * unit) != (
          unit - 1 if quote == '"' else 0
      ):
        continue
    content_end = end - unit if quote == '"' else end - 1 - run
    if unquoted_scan_from != -1:
      flag_at = _next_sensitive_list_flag(
          text, unquoted_scan_from, stop, next_flag_cache
      )
      if flag_at < content_end or _glue_delim_collides(
          text, unquoted_scan_from, content_end, stop, next_key_cache
      ):
        collided = True
        if established and flag_at < content_end:
          cut_at = quote_at + 1
        break
      unquoted_scan_from = content_end
    if quoted_scan_from != -1:
      flag_at = _next_sensitive_list_flag(
          text, quoted_delim_from, stop, next_flag_cache
      )
      if flag_at < content_end or _glue_delim_collides(
          text, quoted_delim_from, content_end, stop, next_key_cache
      ):
        collided = True
        if established and flag_at < content_end:
          cut_at = quote_at + 1
        elif (
            not (established or quote_only_prefix)
            and emb_start < content_end
            and not _starts_sensitive_flag_or_key(text, quote_at + 1, content_end)
        ):
          # What comes before the first key is the value of the flag.
          cut_at = emb_start
        break
      quoted_delim_from = content_end
      rb = text.find("]", quoted_scan_from, content_end)
      while rb != -1:
        if (
            rb > quoted_glue_start
            and rb + 1 < content_end
            and text[rb + 1] in " \t\r\n,;)]}"
            and not (rb >= 9 and text[rb - 9 : rb + 1] == "[REDACTED]")
        ):
          collided = True
          break
        rb = text.find("]", rb + 1, content_end)
      if collided:
        break
      quoted_scan_from = max(quoted_scan_from, content_end - 1)
    if unquoted_scan_from == -1 and quoted_scan_from == -1:
      flag_at = _next_sensitive_list_flag(
          text, quote_at + 1, stop, next_flag_cache
      )
      emb_start, emb_end = _next_embedded_sensitive_key(
          text, quote_at + 1, stop, next_key_cache
      )
      hit_at = flag_at if flag_at < content_end else content_end
      if (
          established
          and hit_at < content_end
          and _ends_list_item(text, end, item_end_re, first, first_run, stop)
      ):
        hit_at = content_end
      # The string before an established value is no flag, so all of the value is
      # secret, whatever keys it holds.
      if (
          not established
          and emb_start < content_end
          and text[emb_end:content_end].strip()
          and not _is_list_string_next(text, end, first, first_run, stop)
      ):
        # A key may come before it, at the start of the string.
        hit_at = min(
            hit_at,
            quote_at + 1
            if _starts_sensitive_flag_or_key(text, quote_at + 1, content_end)
            else emb_start,
        )
        is_whole_item = (
            _LIST_CHUNK_ITEM_END_RE.match(text, end, stop) is not None
            or _continues_list_chunk(
                text,
                end,
                first,
                first_run,
                list_opened,
                around,
                stop,
                pair_memo,
                end_cache,
            )
        )
      elif (
          not established
          and (
              emb_start < content_end
              or _starts_sensitive_flag_or_key(text, quote_at + 1, stop)
          )
          and not _continues_list_chunk(
              text,
              end,
              first,
              first_run,
              list_opened,
              around,
              stop,
              pair_memo,
              end_cache,
          )
      ):
        hit_at = min(
            hit_at, emb_start if emb_start < content_end else quote_at + 1
        )
      if hit_at < content_end:
        has_delimited_key = True
        cut_at = hit_at
        break
    key_info = (
        None
        if established
        else _key_before_value(text, quote_at + 1, content_end)
    )
    if (
        key_info is not None
        and key_info[0] > quote_at + 1
        and text[key_info[0] - 1] in " \t,;(&|"
        and is_sensitive_key(text[key_info[0] : key_info[1]])
        and not _continues_list_chunk(
            text,
            end,
            first,
            first_run,
            list_opened,
            around,
            stop,
            pair_memo,
            end_cache,
        )
    ):
      has_delimited_key = True
      if unquoted_scan_from == -1 and quoted_scan_from == -1:
        flag_at = _next_sensitive_list_flag(
            text, quote_at + 1, stop, next_flag_cache
        )
        cut_at = min(flag_at, key_info[0] - 1)
      break
    glued_at, is_unquoted_glue, empty_end = _adj_empty_glued_end(
        text, end, quote, run, stop
    )
    if first_iter:
      if content_end == quote_at + 1 and empty_end > end:
        empty_prefix_end = empty_end
      first_iter = False
    if glued_at != -1:
      if (
          established
          and not is_unquoted_glue
          and content_end > quote_at + 1
          and unquoted_scan_from == -1
      ):
        break
      if (
          quote_only_prefix
          and not established
          and content_end > quote_prefix_from
      ):
        if (
            text[quote_prefix_from:content_end].strip("'\"\\ \t")
            and _GLUE_RUN_RE.fullmatch(text, quote_prefix_from, content_end)
            is None
        ):
          quote_only_prefix = False
        quote_prefix_from = content_end
      if (
          glued_key_from == -1
          and (not established or content_end == quote_at + 1)
          and _starts_sensitive_flag_or_key(text, glued_at, stop)
      ):
        if established or quote_only_prefix:
          collided = True
          glued_empty_key_at = glued_at
          glued_empty_opening = "" if is_unquoted_glue else "\\" * run + quote
          break
        glued_key_from = content_end
      if is_unquoted_glue:
        if unquoted_scan_from == -1:
          unquoted_scan_from = glued_at
      elif quoted_glue_start == -1:
        quoted_glue_start = glued_at
        quoted_scan_from = glued_at
        quoted_delim_from = glued_at
      end = glued_at
      continue
    if empty_end > end:
      end = empty_end
      break
    if _AFTER_STRING_RE.match(text, end, stop) is None and not (
        quote == "'"
        and run
        and (after_q := _backslash_run_end(text, end, stop)) < stop
        and text[after_q] == "'"
        and after_q - end == run
    ):
      if (
          glued_key_from == -1
          and (not established or content_end == quote_at + 1)
          and _starts_sensitive_flag_or_key(text, end, stop)
      ):
        if content_end == quote_at + 1:
          collided = True
          glued_empty_key_at = end
          break
        kf = content_end
        while kf > quote_at + 1 and text[kf - 1] in " \t":
          kf -= 1
        if kf > quote_at + 1 and text[kf - 1] == "-":
          dash_at = kf - 1
          if dash_at == quote_at + 1 or text[dash_at - 1] in " \t\r\n'\"":
            kf = dash_at
            while kf > quote_at + 1 and text[kf - 1] in " \t":
              kf -= 1
            if kf > quote_at + 1 and text[kf - 1] in "\r\n":
              kf -= 1
          elif (esc_at := _escape_start_before(text, quote_at + 1, dash_at)) < dash_at:
            kf = esc_at
          else:
            kf = content_end
        else:
          kf = content_end
        glued_key_from = kf
      if content_end == quote_at + 1:
        if unquoted_scan_from == -1:
          unquoted_scan_from = end
        continue
      if content_end < quote_at + 1 or not (
          _is_word_char(text, content_end - 1, stop)
          or established
          and quote == first
          and run == first_run
          and text[content_end - 1] in "=:"
      ):
        if unquoted_scan_from != -1 or quoted_scan_from != -1:
          continue
        collided = True
        break
      continue
    break
  if known is not None:
    end, closed, collided, has_delimited_key, cut_at, unquoted_scan_from = known
  limit = end - 1 if closed else end
  if known is None and cut_at == -1 and not has_delimited_key:
    # A key whose value is not in the chunk comes from code after a stray quote
    # (`"x"--token="|v"`), so the chunk ends before that key.
    if glued_key_from != -1:
      if (
          collided
          or not closed
          or not _ends_list_item(
              text, end, _KEY_ITEM_END_RE, first, first_run, stop
          )
      ):
        cut_at = glued_key_from
    elif glued_empty_key_at != -1:
      if established:
        if _is_kept_key(
            text,
            glued_empty_key_at,
            _KEY_ITEM_END_RE,
            first,
            first_run,
            stop,
            {},
            glued_empty_opening,
            1 << around.bit_length(),
        ):
          cut_at = quote_at + 1
        else:
          # The same holds from each empty string before the key.
          limit = glued_empty_key_at - 1
    elif (
        closed
        and _AFTER_STRING_RE.match(text, end, stop) is not None
        and (key_info := _key_before_value(text, quote_at + 1, content_end))
        is not None
        and is_sensitive_key(text[key_info[0] : key_info[1]])
    ):
      key_cut_at = _before_key_delim(text, quote_at + 1, key_info[0])
      if not _ends_list_item(text, end, item_end_re, first, first_run, stop):
        cut_at = key_cut_at
    has_delimited_key = cut_at != -1
  if (
      known is None
      and not closed
      and quote == "'"
      and run
      and unquoted_scan_from != -1
      and _glue_delim_collides(
          text, unquoted_scan_from, end, stop, next_key_cache
      )
  ):
    collided = True
  if (
      known is None
      and not closed
      and not collided
      and quoted_scan_from != -1
  ):
    if quote == "'" and run:
      if _glue_delim_collides(
          text, quoted_delim_from, end, stop, next_key_cache
      ):
        collided = True
    else:
      rb = text.find("]", quoted_scan_from, end)
      while rb != -1:
        if (
            rb > quoted_glue_start
            and rb + 1 < end
            and text[rb + 1] in " \t\r\n,;)]}"
            and not (rb >= 9 and text[rb - 9 : rb + 1] == "[REDACTED]")
        ):
          collided = True
          break
        rb = text.find("]", rb + 1, end)
  for scan_state in scan_states:
    cache[scan_state] = (
        end,
        closed,
        collided,
        has_delimited_key,
        cut_at,
        unquoted_scan_from,
    )
  if not (has_delimited_key or collided):
    # A string that no quote closes ends with its line or the string around it, so
    # a key after ``end`` is not in it.
    scan_end = max(end, quote_at + 1)
    red_at = (
        -1
        if established
        else text.find("[REDACTED]", quote_at + 1, scan_end)
    )
    while red_at != -1:
      key_info = _key_before_value(text, quote_at + 1, red_at)
      if (
          key_info is not None
          and text[key_info[0] - 1] in " \t,;(&|'\"["
          and is_sensitive_key(text[key_info[0] : key_info[1]])
      ):
        has_delimited_key = True
        if not closed:
          limit = key_info[0]
        if unquoted_scan_from == -1 and quoted_scan_from == -1:
          k_pos = key_info[0]
          if k_pos >= quote_at + 3 and text[k_pos - 2 : k_pos] == "--":
            k_pos -= 2
          flag_at = _next_sensitive_list_flag(
              text, quote_at + 1, stop, next_flag_cache
          )
          emb_start, _ = _next_embedded_sensitive_key(
              text, quote_at + 1, stop, next_key_cache
          )
          hit = min(flag_at, emb_start, k_pos)
          if hit >= quote_at + 1:
            cut_at = hit
        break
      red_at = text.find("[REDACTED]", red_at + 10, scan_end)
    if not has_delimited_key and (closed or unquoted_scan_from == -1):
      flag_at = _next_sensitive_list_flag(
          text, quote_at + 1, stop, next_flag_cache
      )
      bisected_flag = (
          flag_at < scan_end
          and len(next_flag_cache) >= 4
          and next_flag_cache[1] == flag_at
          and next_flag_cache[2] > scan_end
      )
      hit_at = flag_at
      if (
          not (closed or established)
          and unquoted_scan_from == -1
          and quoted_scan_from == -1
      ):
        emb_start, emb_end = _next_embedded_sensitive_key(
            text, quote_at + 1, stop, next_key_cache
        )
        if emb_start < scan_end and text[emb_end:scan_end].strip():
          hit_at = min(hit_at, emb_start)
        if _starts_sensitive_flag_or_key(text, quote_at + 1, scan_end):
          hit_at = quote_at + 1
      if hit_at < scan_end and (
          bisected_flag
          or not (
              established
              and closed
              and _ends_list_item(text, end, item_end_re, first, first_run, stop)
          )
      ):
        has_delimited_key = True
        if bisected_flag or (unquoted_scan_from == -1 and quoted_scan_from == -1):
          cut_at = flag_at if bisected_flag else hit_at
        limit = min(limit, hit_at)
  if unquoted_scan_from != -1 or quoted_scan_from != -1:
    limit = min(limit, empty_prefix_end)
  if cut_at != -1:
    limit = min(limit, quote_at + 1)
    if (
        not established
        and not is_whole_item
        and text[quote_at + 1 : quote_at + 2] in (" ", "\t")
    ):
      # The quote may be a stray one, and what follows it no value of the flag
      # (`'-p'' tool --token='v'`).
      cut_at = quote_at + 1
  clean = not (has_delimited_key or collided)
  cache[key] = (quote_at, limit, closed, clean, collided, cut_at)
  return closed, clean, collided, cut_at


def _cut_list_value(
    text: str,
    spans: list[tuple[int, int, str, int, int]],
    first_span: int,
    key_at: int,
) -> None:
  """Takes what comes from ``key_at`` on out of the ``spans`` of a value, of which the
  first is that of a flag, keeping any range that holds a sensitive list flag so the
  outer scan never moves backward. This is bigquery_rest._diag_cut_list_value."""
  popped: list[tuple[int, int, str, int, int]] = []
  while len(spans) > first_span and spans[-1][1] > key_at:
    popped.append(spans.pop())
  if not popped:
    return
  limit = popped[0][1]
  cut = popped.pop()
  prefix_end = key_at
  while prefix_end > cut[0] and text[prefix_end - 1] in " \t\\'\"":
    prefix_end -= 1
  if prefix_end > cut[0]:
    spans.append((cut[0], prefix_end, *cut[2:]))
  elif len(spans) == first_span + 1:
    # Nothing but the flag is left.
    spans.pop()
  flag_at = _next_sensitive_list_flag(
      text, max(cut[0], key_at), limit, [-1, -1]
  )
  if flag_at < cut[1]:
    spans.append((flag_at, cut[1], *cut[2:]))
    spans.extend(reversed(popped))
  elif flag_at < limit:
    for span in reversed(popped):
      if span[1] > flag_at:
        spans.append(span)


def _collect_list_flag_spans(
    text: str, nul_bounds: tuple[int, ...]
) -> list[tuple[int, int, str, int, int]]:
  """Collects the spans of the values that come after a secret flag in the repr or the
  JSON of a list, or in a call (``['--password', 'v']``).

  A value may be more than one string, as Python joins them and ``pprint`` splits a long
  one. In text that was cut, it ends with its line or with the string of JSON around it.
  Another flag is no value, nor is a flag of one letter. This is
  bigquery_rest._diag_list_flag_values."""
  spans: list[tuple[int, int, str, int, int]] = []
  cursor = [0, 0, 0, 0, 0]
  memo: dict[Any, Any] = {}
  pair_memo: dict[tuple[int, int, int, bool], bool] = {}
  end_cache: dict[tuple[str, int, int], tuple[int, int, int, bool]] = {}
  chunk_close_cache: dict[tuple[str | int, ...], tuple[int, ...]] = {}
  empty_cache: dict[tuple[str, int], tuple[int, int, bool]] = {}
  esc_empty_cache: dict[int, tuple[int, int, bool]] = {}
  cont_cache: dict[int, tuple[int, int, bool]] = {}
  next_flag_cache = [-1, -1]
  next_key_cache = [-1, -1, -1]
  kept_key_cache: dict[str, Any] = {}
  cache_stop = -1
  pos = 0
  while (m := _LIST_FLAG_RE.search(text, pos)) is not None:
    # The next item may be a flag too.
    pos = text.rfind(",", m.end(3), m.start(4))
    first, first_run, quote_at = m[2], len(m[1]), m.end() - 1
    if (
        first_run not in ((0, 1, 3, 7) if first == '"' else (0, 1, 2, 4, 8))
        or not _fits_list_quote(m[5], len(m[4]), first, first_run)
        or not is_sensitive_key(m[3])
    ):
      continue
    nb_idx = bisect_right(nul_bounds, quote_at)
    stop = nul_bounds[nb_idx] if nb_idx < len(nul_bounds) else len(text)
    if stop != cache_stop:
      pair_memo.clear()
      end_cache.clear()
      chunk_close_cache.clear()
      empty_cache.clear()
      esc_empty_cache.clear()
      cont_cache.clear()
      next_flag_cache[:] = (-1, -1)
      next_key_cache[:] = (-1, -1, -1)
      cache_stop = stop
    # A quote in an item before the flag opens no string of JSON (`['"', '--password'`).
    opened = around = _open_dq_levels(text, cursor, m.start(4))
    for level in (0, 1, 3, 7):
      if opened & (level + 1):
        if _unquoted_dq_open_at(text, m.start(4), level, memo) == -1:
          opened &= ~(level + 1)
          around &= ~(level + 1)
        elif not _starts_json_string(text, m.start(4), level, memo):
          around &= ~(level + 1)
    first_chunk = True
    flag_first = False
    after_flag = False
    is_plain = False
    is_redacted_before = False
    kept_key_cache.clear()
    pending_flag: tuple[int, int] | None = None
    first_span = len(spans)
    while True:
      start = quote_at + 1
      run = _leading_backslashes(text, quote_at)
      end, closed = _list_string_end(text, quote_at, around, stop, end_cache)
      val_end = end - 1 - run if closed else end
      is_marker = val_end - start == 10 and text.startswith("[REDACTED]", start)
      is_blank = _BLANK_RE.match(text, start, val_end).end() == val_end
      if first_chunk:
        flag_first = text.startswith("--", start, val_end) or (
            val_end - start == 2
            and _SHORT_FLAG_RE.match(text, start, val_end) is not None
        )
        after_flag = flag_first
        # A marker may stand for a flag that an earlier pass masked.
        is_plain = not (flag_first or is_marker)
        first_chunk = False
      elif val_end > start:
        flag_first = False
      if pending_flag is not None and not is_blank:
        p_start, p_end = pending_flag
        if not _is_already_redacted_val(text[p_start:p_end]):
          spans.append((p_start, p_end, REDACTED, 1, 1))
        pending_flag = None
      is_flag_first = flag_first
      if not is_blank:
        is_redacted_before = is_marker
        is_plain = is_plain or not (after_flag or is_marker)
      if not closed:
        has_continuation = False
      else:
        cached_cont = cont_cache.get(end)
        if cached_cont is None:
          next_start = _LINE_GAP_RE.match(text, end, stop).end()
          next_quote_at = _backslash_run_end(text, next_start, stop)
          raw_ends_json = (
              text[next_quote_at : next_quote_at + 1] == '"'
              and _match_json_string_end(text, next_quote_at, stop) is not None
          )
          cached_cont = (next_start, next_quote_at, raw_ends_json)
          cont_cache[end] = cached_cont
        next_start, next_quote_at, raw_ends_json = cached_cont
        next_run = next_quote_at - next_start
        next_q = text[next_quote_at : next_quote_at + 1]
        same_dq = first == '"' and next_q == '"' and next_run == first_run
        ends_json = raw_ends_json and not (same_dq and next_start > end)
        # Where an earlier pass cut the next string. That pass put a marker before
        # the key there if it masked text of that string.
        earlier_cut_at = -1
        if (
            is_redacted_before and not is_flag_first and next_q in ("'", '"')
        ):
          has_marker = text.startswith("[REDACTED]", next_quote_at + 1)
          cut_at = next_quote_at + (11 if has_marker else 1)
          if _is_kept_key(
              text,
              cut_at,
              _LIST_CHUNK_ITEM_END_RE,
              first,
              first_run,
              stop,
              kept_key_cache,
              text[next_start : next_quote_at + 1],
              1 << around.bit_length(),
          ):
            earlier_cut_at = cut_at
        is_stray_quote = False
        check_unclosed = False
        chunk_closed = False
        chunk_collided = False
        chunk_cut_at = -1
        adj_empty_cont = (
            next_start == end
            and next_q in ("'", '"')
            and _is_adj_empty_continuation(
                text, next_quote_at, next_q, next_run, stop, empty_cache
            )
        )
        # All of a value that starts with no flag is secret, whatever keys, quotes, and
        # backslashes it holds. Only a quote that may close a string around the list
        # may end it.
        is_secret = (
            is_plain
            and not raw_ends_json
            and _STRAY_QUOTE_FLAG_RE.match(text, next_quote_at, stop) is None
            and not (
                next_q == '"'
                and opened & (next_run + 1)
                and not _is_word_char(text, next_quote_at + 1, stop)
            )
        )
        if is_secret and next_q in ("'", '"'):
          next_end, _ = _list_string_end(
              text, next_quote_at, around, stop, end_cache
          )
          flag_at = _next_sensitive_list_flag(
              text, next_quote_at + 1, stop, next_flag_cache
          )
          # No string holds another item of the list with its own kind of quote,
          # nor bisects a nested sensitive list flag before its value begins.
          is_secret = flag_at >= next_end or (
              not text.startswith(
                  "\\" * next_run + next_q,
                  _LINE_GAP_RE.match(text, flag_at + 1, stop).end(),
              )
              and not (
                  len(next_flag_cache) >= 4
                  and next_flag_cache[1] == flag_at
                  and next_flag_cache[2] > next_end
              )
          )
        if is_secret:
          pass
        elif not ends_json and not adj_empty_cont:
          if next_q == '"' and (opened & (next_run + 1)):
            if not _is_word_char(text, next_quote_at + 1, stop):
              if not same_dq:
                is_stray_quote = True
              elif _quotes_pair_up(
                  text,
                  next_quote_at + 1,
                  next_run + 1,
                  around & next_run,
                  False,
                  stop,
                  pair_memo,
              ):
                is_stray_quote = True
              elif _AFTER_STRING_RE.match(text, next_quote_at + 1, stop) is not None:
                chunk_closed, chunk_clean, _, chunk_cut_at = _list_chunk_state(
                    text,
                    next_quote_at,
                    '"',
                    next_run,
                    next_run + 1,
                    around & next_run,
                    stop,
                    chunk_close_cache,
                    first,
                    first_run,
                    opened,
                    around,
                    pair_memo,
                    end_cache,
                    next_flag_cache,
                    next_key_cache,
                    not is_flag_first,
                    after_flag,
                )
                is_stray_quote = not chunk_clean or (
                    not chunk_closed
                    and _AFTER_PUNCT_STRAY_RE.match(
                        text, next_quote_at + 1, stop
                    )
                    is not None
                )
          elif (
              next_q in ("'", '"')
              and (next_start == end or raw_ends_json)
              and (
                  _AFTER_STRING_RE.match(text, next_quote_at + 1, stop)
                  is not None
                  or (
                      next_q == "'"
                      and next_run > 0
                      and (
                          after_em := _backslash_run_end(
                              text, next_quote_at + 1, stop
                          )
                      )
                      < stop
                      and text[after_em] == "'"
                      and after_em - (next_quote_at + 1) == next_run
                  )
              )
          ):
            q_opened = (around & next_run) if next_q == '"' else around
            q_unit = (
                next_run + 1 if next_q == '"' else 1 << around.bit_length()
            )
            chunk_closed, chunk_clean, chunk_collided, chunk_cut_at = (
                _list_chunk_state(
                    text,
                    next_quote_at,
                    next_q,
                    next_run,
                    q_unit,
                    q_opened,
                    stop,
                    chunk_close_cache,
                    first,
                    first_run,
                    opened,
                    around,
                    pair_memo,
                    end_cache,
                    next_flag_cache,
                    next_key_cache,
                    not is_flag_first,
                    after_flag,
                )
            )
            is_empty_next = (
                (after_em := _backslash_run_end(text, next_quote_at + 1, stop))
                < stop
                and text[after_em] == next_q
                and after_em - (next_quote_at + 1) == next_run
            )
            punct_stray = (
                _AFTER_PUNCT_STRAY_RE.match(text, next_quote_at + 1, stop)
                is not None
            )
            closed_punct_stray = (
                punct_stray
                and text[next_quote_at + 1 : next_quote_at + 2] not in " \t"
            )
            esc_empty_stray = False
            if is_flag_first and is_empty_next and next_q == "'" and next_run > 0:
              em_start = after_em + 1
              em_cached = esc_empty_cache.get(next_run)
              if (
                  em_cached is not None
                  and em_cached[0] <= em_start <= em_cached[1]
                  and (em_start - em_cached[0]) % (2 * (next_run + 1)) == 0
              ):
                esc_empty_stray = em_cached[2]
              else:
                em_cur = em_start
                while True:
                  em_o = _backslash_run_end(text, em_cur, stop)
                  if em_o >= stop or text[em_o] != "'" or em_o - em_cur != next_run:
                    break
                  em_c = _backslash_run_end(text, em_o + 1, stop)
                  if (
                      em_c >= stop
                      or text[em_c] != "'"
                      or em_c - (em_o + 1) != next_run
                  ):
                    break
                  em_cur = em_c + 1
                esc_empty_stray = (
                    _AFTER_PUNCT_STRAY_RE.match(text, em_cur, stop) is not None
                )
                esc_empty_cache[next_run] = (em_start, em_cur, esc_empty_stray)
            if chunk_closed and (
                (is_flag_first and not chunk_clean)
                or (
                    (
                        (
                            closed_punct_stray
                            and (
                                after_flag
                                or _STRAY_QUOTE_FLAG_RE.match(
                                    text, next_quote_at, stop
                                )
                                is not None
                            )
                        )
                        or raw_ends_json
                    )
                    and chunk_collided
                )
                or esc_empty_stray
                or (
                    is_flag_first
                    and (next_q == '"' or next_run == 0)
                    and _quotes_pair_up(
                        text,
                        next_quote_at + 1,
                        q_unit,
                        q_opened,
                        False,
                        stop,
                        pair_memo,
                    )
                    and (
                        not is_empty_next
                        or _AFTER_PUNCT_STRAY_RE.match(
                            text, after_em + 1, stop
                        )
                        is not None
                    )
                )
            ):
              is_stray_quote = True
            elif not chunk_closed and is_flag_first and not is_empty_next:
              is_stray_quote = True
            elif not chunk_closed and is_flag_first and next_start > end:
              check_unclosed = True
          elif is_flag_first and next_q in ("'", '"'):
            q_opened = (around & next_run) if next_q == '"' else around
            q_unit = (
                next_run + 1 if next_q == '"' else 1 << around.bit_length()
            )
            chunk_closed, chunk_clean, _, chunk_cut_at = _list_chunk_state(
                text,
                next_quote_at,
                next_q,
                next_run,
                q_unit,
                q_opened,
                stop,
                chunk_close_cache,
                first,
                first_run,
                opened,
                around,
                pair_memo,
                end_cache,
                next_flag_cache,
                next_key_cache,
            )
            if not chunk_clean or (
                _AFTER_PUNCT_STRAY_RE.match(text, next_quote_at + 1, stop)
                is not None
                and (
                    not chunk_closed
                    or (
                        (next_q == '"' or next_run == 0)
                        and _quotes_pair_up(
                            text,
                            next_quote_at + 1,
                            q_unit,
                            q_opened,
                            False,
                            stop,
                            pair_memo,
                        )
                    )
                )
            ):
              is_stray_quote = True
            elif not chunk_closed and next_start > end:
              check_unclosed = True
          elif next_q in ("'", '"') and _fits_list_quote(
              next_q, next_run, first, first_run
          ):
            q_opened = (around & next_run) if next_q == '"' else around
            q_unit = (
                next_run + 1 if next_q == '"' else 1 << around.bit_length()
            )
            chunk_closed, _, chunk_collided, chunk_cut_at = _list_chunk_state(
                text,
                next_quote_at,
                next_q,
                next_run,
                q_unit,
                q_opened,
                stop,
                chunk_close_cache,
                first,
                first_run,
                opened,
                around,
                pair_memo,
                end_cache,
                next_flag_cache,
                next_key_cache,
                True,
                after_flag,
            )
            if chunk_cut_at != -1:
              is_stray_quote = True
          if check_unclosed:
            # What comes after its line or the string of JSON around it is not in it.
            next_end, _ = _list_string_end(
                text, next_quote_at, around, stop, end_cache
            )
            is_stray_quote = _next_sensitive_list_flag(
                text, next_quote_at + 1, stop, next_flag_cache
            ) < next_end or _glue_delim_collides(
                text, next_quote_at + 1, next_end, stop, next_key_cache
            )
        elif not ends_json and next_q in ("'", '"'):
          q_opened = (around & next_run) if next_q == '"' else around
          q_unit = next_run + 1 if next_q == '"' else 1 << around.bit_length()
          _, chunk_clean, _, chunk_cut_at = _list_chunk_state(
              text,
              next_quote_at,
              next_q,
              next_run,
              q_unit,
              q_opened,
              stop,
              chunk_close_cache,
              first,
              first_run,
              opened,
              around,
              pair_memo,
              end_cache,
              next_flag_cache,
              next_key_cache,
              not is_flag_first,
              after_flag,
          )
          if is_flag_first and not chunk_clean:
            is_stray_quote = True
        if earlier_cut_at != -1 and not is_plain:
          chunk_cut_at = earlier_cut_at
        if (
            chunk_cut_at != -1
            and not ends_json
            and _fits_list_quote(next_q, next_run, first, first_run)
        ):
          prefix_start = next_quote_at + 1
          prefix_end = chunk_cut_at
          while prefix_end > prefix_start:
            ch = text[prefix_end - 1]
            if ch in " \t":
              prefix_end -= 1
              continue
            if ch != first and ch != next_q:
              break
            bs = _leading_backslashes(text, prefix_end - 1)
            if (
                prefix_end - (1 + first_run) >= prefix_start
                and ch == first
                and (
                    bs % (2 * (first_run + 1)) == first_run
                    if first == '"'
                    else (
                        bs % 2 == 0
                        if first_run == 0
                        else bs >= first_run
                        and (bs - first_run) % (4 * first_run) == 0
                    )
                )
            ):
              prefix_end -= 1 + first_run
            elif (
                prefix_end - (1 + next_run) >= prefix_start
                and ch == next_q
                and (
                    bs % (2 * (next_run + 1)) == next_run
                    if next_q == '"'
                    else (
                        bs % 2 == 0
                        if next_run == 0
                        else bs >= next_run
                        and (bs - next_run) % (4 * next_run) == 0
                    )
                )
            ):
              prefix_end -= 1 + next_run
            else:
              break
          if text[prefix_start:prefix_end].strip():
            if pending_flag is not None:
              p_start, p_end = pending_flag
              if not _is_already_redacted_val(text[p_start:p_end]):
                spans.append((p_start, p_end, REDACTED, 1, 1))
            if val_end > start and not _is_already_redacted_val(
                text[start:val_end]
            ):
              spans.append((start, val_end, REDACTED, 1, 1))
            if not _is_already_redacted_val(text[prefix_start:prefix_end]):
              spans.append((prefix_start, prefix_end, REDACTED, 1, 1))
            pos = chunk_cut_at
            break
          is_stray_quote = True
        has_continuation = (
            next_q in ("'", '"')
            and _fits_list_quote(next_q, next_run, first, first_run)
            # Quotes before the list may hide that a string of JSON is open here.
            and not (ends_json or is_stray_quote)
        )
      if is_flag_first and not has_continuation:
        break
      if is_flag_first and text[quote_at] not in text[start:val_end]:
        if pending_flag is None and val_end > start:
          pending_flag = (start, val_end)
      else:
        flag_first = False
        bisected_at = -1
        if val_end > start:
          f_at = _next_sensitive_list_flag(text, start, stop, next_flag_cache)
          if (
              f_at < val_end
              and len(next_flag_cache) >= 4
              and next_flag_cache[1] == f_at
              and next_flag_cache[2] > val_end
          ):
            bisected_at = f_at
            val_end = f_at
            has_continuation = False
        if (
            val_end > start
            and (is_plain or not is_blank)
            and not _is_already_redacted_val(text[start:val_end])
        ):
          spans.append((start, val_end, REDACTED, 1, 1))
        if bisected_at != -1:
          pos = bisected_at
        elif not closed:
          sep = end
          while sep > start and text[sep - 1] in " \t\r":
            sep -= 1
          pos = sep - 1 if sep > start and text[sep - 1] == "," else end
        else:
          pos = end
      if not has_continuation:
        if after_flag:
          key_at, _ = _next_embedded_sensitive_key(
              text, m.end(), stop, next_key_cache
          )
          item_end_re = _LIST_CHUNK_ITEM_END_RE
          key_info = _key_before_value(
              text, start, val_end - _leading_backslashes(text, val_end)
          )
          if key_info is not None and is_sensitive_key(
              text[key_info[0] : key_info[1]]
          ):
            # The value of a key at the end may come after the string.
            item_end_re = _KEY_ITEM_END_RE
            is_flag_key = text.endswith("--", start, key_info[0])
            key_at = min(key_at, key_info[0] - 2 * is_flag_key)
          if key_at < end and not (
              closed
              and (
                  item_end_re.match(text, end, stop) is not None
                  or raw_ends_json
                  and opened & (next_run + 1)
                  or _STRAY_QUOTE_FLAG_RE.match(text, next_quote_at, stop)
                  is not None
              )
          ):
            # The value does not end with its item, so text after it may be the value
            # of a key in it. Leave all from that key on to what redacts such keys.
            _cut_list_value(text, spans, first_span, key_at)
        break
      quote_at = next_quote_at
  return spans


def _collect_spans_in_pass(
    text: str,
    pattern_spans: list[tuple[int, int, str, int, int]],
    all_bounds: frozenset[int],
    *,
    priority_offset: int = 0,
    boundaries: frozenset[int] = frozenset(),
    nul_bounds: tuple[int, ...] = (),
    include_headers: bool = True,
    allow_wrapped_header_value: bool = False,
    strict_row_wrap: bool = False,
    allow_safe_kv_clamp: bool = True,
    extend_cookies: bool = True,
) -> tuple[
    list[tuple[int, int, str, int, int]],
    list[tuple[int, int]],
    list[tuple[int, int, str, int, int]],
]:
  """Collects the spans for _collect_spans_once, the strings in which a value
  starts that ends after them, and the spans that a later pass keeps: those values
  that _crossed_strings returns, and headers that go on after such a string.
  ``pattern_spans`` and ``all_bounds`` come from _collect_pattern_spans."""
  n = len(text)
  nul_bounds_set = frozenset(nul_bounds) if nul_bounds else frozenset()
  spans = list(pattern_spans)
  assign_vals: list[tuple[int, int, int, bool, frozenset[str]]] = []
  items: list[tuple[int, int, str, int, int]] = []
  mapping_spans: list[tuple[int, int, str, int, int]] = []
  pair_memo: dict[tuple[int, int, int, bool], bool] = {}
  cli_line_cache = [-1]
  cli_no_quote: dict[str, int] = {}
  cli_quote_cursor = [0, 0, 0, 0, 0]
  cli_quote_find_cache: dict[str, tuple[int, int]] = {}
  if "--" in text:
    cli_pos = 0
    items = _collect_list_flag_spans(text, nul_bounds)
    item_ends = [end for _, end, *_ in items]
    while cli_pos < n:
      fm = _CLI_FLAG_NAME_RE.search(text, cli_pos)
      if fm is None:
        break
      f_start, f_end = fm.start(), fm.end()
      item = bisect_right(item_ends, f_start)
      if item < len(items) and items[item][0] <= f_start:
        # The flag is in a value that is masked already.
        cli_pos = item_ends[item]
        continue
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
          b_q = _backslash_run_end(text, b, n)
          b_stop = (
              _CLI_STOP_CHARS
              if b_q < n and text[b_q] in ("'", '"')
              else _FLAG_STOP_CHARS
          )
          val_end = _scan_assign_val_end(
              text,
              b,
              _CLI_STOP_CHARS,
              cli_line_cache,
              cli_no_quote,
              nul_bounds,
              quote_cursor=cli_quote_cursor,
              quote_find_cache=cli_quote_find_cache,
              pair_memo=pair_memo,
              later_chars=None if b_stop is _CLI_STOP_CHARS else _FLAG_STOP_CHARS,
          )
          if val_end <= b:
            continue
          val = text[b:val_end]
          if (
              _is_no_assign_val(
                  text, b, val_end, n, cli_quote_cursor, pair_memo
              )
              or val.startswith("--")
              or (val == "-" and val_end < f_end_eff)
          ):
            continue
          assign_vals.append((len(spans), b, val_end, False, b_stop))
          spans.append(_assign_val_span(text, b, val_end, is_flag=True))
          cli_pos = max(f_end_eff, val_end)
          handled_boundary = True
          break
      if handled_boundary:
        continue
      if f_end_eff < n and (text[f_end_eff] in "=\\" or _is_horiz_ws(text[f_end_eff])):
        sep = text[f_end_eff]
        val_start = f_end_eff + (sep != "\\")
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
        val_start = _skip_escaped_space(text, val_start, nul_bounds)
        if val_start == f_end_eff:
          cli_pos = f_end
          continue
        if (sep != "=" or val_start > f_end_eff + 1) and text.startswith(
            "--", val_start
        ):
          cli_pos = val_start
          continue
        val_q = _backslash_run_end(text, val_start, n)
        flag_stop = (
            _CLI_STOP_CHARS
            if val_q < n and text[val_q] in ("'", '"')
            else _FLAG_STOP_CHARS
        )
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
            pair_memo=pair_memo,
            later_chars=None if flag_stop is _CLI_STOP_CHARS else _FLAG_STOP_CHARS,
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
            _is_no_assign_val(
                text, val_start, val_end, n, cli_quote_cursor, pair_memo
            )
            or (sep != "=" and val == "=")
            or followed_by_eq
        ):
          cli_pos = val_end
          continue
        assign_vals.append(
            (len(spans), val_start, val_end, False, flag_stop)
        )
        spans.append(_assign_val_span(text, val_start, val_end, is_flag=True))
        cli_pos = val_end
      else:
        cli_pos = dd if dd != -1 else f_end

    spans.extend(items)

  headers_at = mapping_at = len(spans)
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
            extend_cookies=extend_cookies,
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
    # Secret keys of free-text JSON/YAML mappings, after every pass whose
    # spans they must not split (headers, cookies, tokens, CLI flags) and
    # before the `=` pass, so {"password": "a=b"} stays one value.
    mapping_at = len(spans)
    mapping_spans = _collect_mapping_secret_spans(
        text,
        _merge_intervals(spans),
        nul_bounds,
        all_bounds,
        allow_wrapped_colon=allow_wrapped_header_value,
    )
    spans.extend(mapping_spans)

  if "=" in text:
    prior_intervals = _merge_intervals(spans)
    prior_starts = [s for s, _ in prior_intervals]
    prior_ends = [e for _, e in prior_intervals]
    list_item_intervals = _merge_intervals(items) if items else []
    list_item_starts = [s for s, _ in list_item_intervals]
    list_item_ends = [e for _, e in list_item_intervals]
    n_prior = len(prior_starts)
    p_idx = 0
    prev_env_end = 0
    env_line_cache = [-1]
    env_no_quote: dict[str, int] = {}
    env_quote_cursor = [0, 0, 0, 0, 0]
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
      elif _key_after_nested_break(text, key_start, key_end):
        key_start += 1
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
      sep_end = val_start
      val_start = _skip_escaped_space(text, val_start, nul_bounds)
      later_chars = _ENV_STOP_CHARS
      if text.startswith("--", max(0, key_start - 2)) and (
          key_start < 3 or text[key_start - 3] not in _ENV_KEY_CHARS
      ):
        later_chars = _FLAG_STOP_CHARS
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
          pair_memo=pair_memo,
          later_chars=later_chars,
          prior_starts=list_item_starts,
          prior_ends=list_item_ends,
      )
      if val_end <= val_start:
        pos = eq + 1
        continue
      if _is_no_assign_val(
          text, val_start, val_end, n, env_quote_cursor, pair_memo
      ):
        pos = val_end
        continue
      if p_idx < n_prior and prior_starts[p_idx] <= val_start and prior_ends[p_idx] >= val_end:
        pos = val_end
        continue
      assign_vals.append(
          (len(spans), val_start, val_end, val_start > sep_end, later_chars)
      )
      # The quotes stay after an escaped break, as in bigquery_rest.
      spans.append(
          _assign_val_span(
              text,
              val_start,
              val_end,
              val_start > sep_end,
              is_flag=later_chars is _FLAG_STOP_CHARS,
          )
      )
      prev_env_end = val_end
      pos = val_end

  # These masks grow last, so no pass above skips a secret in the added text.
  masked = {span[0] for span in spans} if assign_vals else set()
  dq_cursor = [0, 0, 0, 0, 0]
  last_cursor = [0, 0, 0, 0, 0]
  last_line = [0, -1]
  reach = 0
  assign_vals.sort(key=lambda val: val[1])
  strings: list[tuple[int, int, int]] = []
  grown: dict[tuple[int, int], int] = {}
  for i, val_start, val_end, keep_quotes, stop_chars in assign_vals:
    if strings and val_start < strings[-1][2]:
      continue
    tail_end, before_key, inner = _apostrophe_tail_end(
        text,
        val_start,
        val_end,
        nul_bounds,
        masked,
        stop_chars,
        dq_cursor,
        pair_memo,
    )
    if (tail_end == val_end and text.startswith("\\'", val_end - 2)) or (
        inner is not None and tail_end == inner[1] + 1
    ):
      # The quote after the backslashes closes the value (`'abc\\'"def"`).
      tail_end = _end_after_parts(
          text,
          val_start,
          tail_end,
          stop_chars,
          nul_bounds,
          last_cursor,
          last_line,
          pair_memo,
      )
    str_end = val_end
    after = tail_end
    if val_start >= reach:
      after = reach = _end_after_last_key(
          text,
          val_start,
          tail_end,
          stop_chars,
          nul_bounds,
          last_cursor,
          last_line,
          pair_memo,
      )
      quote_at = _backslash_run_end(text, val_start, after)
      if text[quote_at : quote_at + 1] in (
          "'", '"'
      ) and _CREDENTIALS_KEY_RE.search(text, max(0, val_start - 32), val_start):
        nb_idx = bisect_right(nul_bounds, val_start)
        after = reach = _end_around_pairs(
            text,
            quote_at,
            after,
            _open_dq_levels(text, last_cursor, val_start),
            nul_bounds[nb_idx] if nb_idx < len(nul_bounds) else n,
            last_line,
            pair_memo,
        )
    if after > tail_end:
      # The quote after the string in the value may open one.
      tail_end = after
    elif inner is not None:
      str_end = inner[1] + 1
    else:
      inner = _text_in_quotes(text, val_start, val_end)
    if (
        inner is not None
        and _NOT_AFTER_STRING_RE.match(text, str_end) is None
        and not _is_gap_before_value(text, *inner)
    ):
      strings.append((*inner, str_end))
      if tail_end > str_end:
        grown[inner] = i
    if tail_end > val_end:
      spans[i] = _assign_val_span(
          text,
          val_start,
          tail_end,
          keep_quotes,
          is_flag=stop_chars in (_CLI_STOP_CHARS, _FLAG_STOP_CHARS),
      )
      if before_key and _glued_after_quote(text, tail_end):
        # Without quotes, bigquery_rest would take that key for a part of the
        # value.
        spans[i] = (val_start + 1, tail_end, f"{REDACTED}'", 1, 1)
  crossed, kept = _crossed_strings(
      strings,
      [
          (_backslash_run_end(text, start, end), end, i)
          for i, start, end, *_ in assign_vals
      ]
      + [
          (
              _backslash_run_end(text, start, end) - (text[start] not in "'\"\\"),
              end,
              mapping_at + i,
          )
          for i, (start, end, *_) in enumerate(mapping_spans)
      ],
  )
  # So is a value that seems to go on after such a string.
  kept += [grown[string] for string in crossed if string in grown]
  for i in range(headers_at, mapping_at) if crossed else ():
    at = bisect_right(crossed, (spans[i][0], n)) - 1
    if at >= 0 and spans[i][0] < crossed[at][1] < spans[i][1]:
      kept.append(i)

  if priority_offset:
    spans = [
        (s, e, r, c, p + priority_offset) for s, e, r, c, p in spans
    ]
  return spans, crossed, [spans[i] for i in kept]


def _is_gap_before_value(text: str, start: int, end: int) -> bool:
  """True when the text from ``start`` to ``end`` is more likely the gap between two
  strings than one itself, and the quote after it opens the value of a key.

  It then ends in a key in quotes and a colon (``{'n': "token=", 'password':
  "+v"}``), or in any secret key or flag after a separator (``f("token=",
  password="+v")``)."""
  if text[start] in ",;)}]" and _follows_secret_key(
      text, start, end - _leading_backslashes(text, end)
  ):
    return True
  head = text[start:end].rstrip()
  return head.endswith(":") and head[:-1].rstrip().endswith(("'", '"'))


def _crossed_strings(
    strings: list[tuple[int, int, int]], values: list[tuple[int, int, int]]
) -> tuple[list[tuple[int, int]], list[int]]:
  """Returns where the text of a string starts and ends for each one of
  ``strings`` in which a value starts that takes in its closing quote. A string
  is where its text starts and ends, and where that quote ends. A value is where
  its opening quote is, where it ends, and its number. Also returns the numbers of
  those values that start before that quote (``"token=" x --token 'a" b'``)."""
  crossed: list[tuple[int, int]] = []
  kept: list[int] = []
  i = 0
  for start, end, number in sorted(values) if strings else ():
    while i < len(strings) and strings[i][2] <= start:
      i += 1
    if i == len(strings):
      break
    if strings[i][0] <= start and strings[i][1] < end:
      if not crossed or crossed[-1] != strings[i][:2]:
        crossed.append(strings[i][:2])
      if start < strings[i][1]:
        kept.append(number)
  return crossed, kept


_NOT_BREAK_RE = re.compile(r"[^\r\n]")
# The key or flag before the value of credentials.
_CREDENTIALS_KEY_RE = re.compile(r"(?i)credentials?\s*[=:]?\s*\Z")


def _collect_spans_once(
    text: str, **kwargs: Any
) -> tuple[list[tuple[int, int, str, int, int]], bool, int]:
  """Collects all O(n) redaction spans on ``text`` for single-pass splicing.

  A secret in quotes may end in a key or a flag (``'abc --token '``). A pass
  that comes to that word first takes the closing quote for the start of a
  value, and may so skip the next secret. The spans are then collected again
  with other text in that string. A value that starts in the string and ends after
  it stays masked, as its own quotes may be the right ones. Three passes are enough
  for almost any text, and a fixed limit keeps the time linear. If more are needed,
  all text from the first such string on is masked.
  """
  pattern_spans, truncated, dropped, all_bounds = _collect_pattern_spans(
      text, kwargs.get("boundaries", frozenset()), kwargs.get("nul_bounds", ())
  )
  kept: list[tuple[int, int, str, int, int]] = []
  for _ in range(8):
    spans, crossed, more = _collect_spans_in_pass(
        text, pattern_spans, all_bounds, **kwargs
    )
    if not crossed:
      break
    kept += more
    parts = []
    last = 0
    for start, end in crossed:
      parts += text[last:start], _NOT_BREAK_RE.sub("x", text[start:end])
      last = end
    text = "".join(parts) + text[last:]
  else:
    kept.append((crossed[0][0], len(text), REDACTED, 1, 1))
  return spans + kept, truncated, dropped


_WRAPPED_COOKIE_RE = re.compile(r"(?i)cookie[\\\"']{0,4}[ \t]*:[^\r\n]*[\r\n]")


def _collect_redaction_spans(
    text: str, *, allow_wrapped_header_value: bool = False, **kwargs: Any
) -> tuple[list[tuple[int, int, str, int, int]], bool, int]:
  """Collects all O(n) redaction spans on ``text`` for single-pass splicing.

  With a wrapped cookie, the spans are collected with and without the rules
  that extend a cookie value over more lines, and both sets are masked. A line
  that those rules take into the cookie value can so never expose text that the
  shared wrap rules mask."""
  res = _collect_spans_once(
      text, allow_wrapped_header_value=allow_wrapped_header_value, **kwargs
  )
  if allow_wrapped_header_value and _WRAPPED_COOKIE_RE.search(text):
    res[0].extend(
        _collect_spans_once(
            text,
            allow_wrapped_header_value=True,
            extend_cookies=False,
            **kwargs,
        )[0]
    )
  # Only added at the end, so no other rule masks less because of these.
  res[0].extend(
      _collect_short_flag_spans(text, kwargs.get("nul_bounds", ()))
  )
  return res


def _redact_text_core(
    text: str,
    st: SanitizeStats,
    *,
    include_headers: bool = True,
    allow_wrapped_header_value: bool = False,
    strict_row_wrap: bool = False,
) -> str:
  """Single-pass linear-time redaction on text free of ANSI/inline controls."""
  spans, trunc, dropped = _collect_redaction_spans(
      text,
      include_headers=include_headers,
      allow_wrapped_header_value=allow_wrapped_header_value,
      strict_row_wrap=strict_row_wrap,
  )
  return _apply_merged_spans(text, spans, st, trunc, dropped)


def _collect_dual_view_spans(
    text: str,
    st: SanitizeStats,
    *,
    include_headers: bool = True,
    allow_wrapped_header_value: bool = False,
    strict_row_wrap: bool = False,
) -> list[tuple[int, int, str, int, int]]:
  """Collects redaction spans across collapsed/spaced views in original coordinates."""
  if "\x1b" not in text and _INLINE_CONTROL_CHARS_RE.search(text) is None:
    spans, trunc, dropped = _collect_redaction_spans(
        text,
        include_headers=include_headers,
        allow_wrapped_header_value=allow_wrapped_header_value,
        strict_row_wrap=strict_row_wrap,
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
  )
  s_spans, s_trunc, s_drop = _collect_redaction_spans(
      spaced,
      priority_offset=10,
      nul_bounds=s_nul_bounds,
      include_headers=include_headers,
      allow_wrapped_header_value=allow_wrapped_header_value,
      strict_row_wrap=strict_row_wrap,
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
  """Single-pass linear-time redaction with optional header/mapping passes."""
  if not text:
    return text
  st = stats if stats is not None else SanitizeStats()

  # Fast path: zero overhead when no ANSI escape or inline control char exists.
  if "\x1b" not in text and _INLINE_CONTROL_CHARS_RE.search(text) is None:
    return _redact_text_core(
        text,
        st,
        include_headers=include_headers,
        allow_wrapped_header_value=allow_wrapped_header_value,
        strict_row_wrap=strict_row_wrap,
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
  )
  if all_spans:
    return _apply_merged_spans(text, all_spans, st)
  return text


_MAX_AGE_VALUE_RE = re.compile(r"(?i)Max-Age[ \t]*=[ \t]*([^\s;,]{1,64})")
# A header block that may hold a cookie. Control characters can split the name.
_COOKIE_BLOCK_RE = re.compile(r"(?i)cookie|max-age")
# The end of a block of header lines: a line break and a blank line.
_BLANK_LINE_RE = re.compile(r"((?:\r\n|\n|\r(?!\n))[ \t]*[\r\n])")
# The first sensitive header name, or a marker whose header name is masked too.
_FIRST_MASKED_FIELD_RE = re.compile(
    rf"(?i)(?:{_MAPPING_HEADER_NAMES})[\\\"']{{0,4}} ?:|\[REDACTED\]"
)
_DIAG_TAIL_TOKEN_RE = re.compile(r"[^\s;,]+")
_KEPT_DIAG_TAIL_TOKEN_RE = re.compile(
    rf"[\"']?(?:[A-Za-z0-9_.-]{{1,64}}[\"']?[:=][\"']?)?\[REDACTED\][\"']?"
    rf"|(?i:{_MAPPING_HEADER_NAMES}):|{_FIXED_DIAG_FIELD}"
)


def _has_non_ascii_max_age(text: str) -> bool:
  """True when a `Max-Age` value holds a non-ASCII digit, such as a superscript
  two or a fullwidth one."""
  return not text.isascii() and any(
      c.isdigit() and not c.isascii()
      for m in _MAX_AGE_VALUE_RE.finditer(text)
      for c in m.group(1)
  )


def _mask_after_first_sensitive_header(text: str) -> str:
  """Keeps only `name=[REDACTED]` fields, sensitive header names and fixed-word
  diagnostic fields after the first sensitive header of a redacted `text`. A
  field right after a dangling label (`TOKEN:`) is masked with its name."""
  m_first = _FIRST_MASKED_FIELD_RE.search(text)
  if m_first is None:
    return text
  after_label = False

  def _mask(m: re.Match[str]) -> str:
    nonlocal after_label
    tok = m.group(0)
    is_kept = _KEPT_DIAG_TAIL_TOKEN_RE.fullmatch(tok) is not None
    is_masked = after_label and tok.endswith(REDACTED)
    after_label = not is_kept and tok[-1] in ":=>"
    return tok if is_kept and not is_masked else REDACTED

  return text[: m_first.end()] + _DIAG_TAIL_TOKEN_RE.sub(
      _mask, text[m_first.end() :]
  )


def redact_text(text: str, stats: SanitizeStats | None = None) -> str:
  """Single-pass linear-time redaction of known credentials in free text."""
  st = stats if stats is not None else SanitizeStats()
  out = _redact_text_impl(text, st, include_headers=True)
  if text and _has_non_ascii_max_age(text):
    # No real server sends such a `Max-Age`, so the line structure around it
    # cannot be trusted. Fail closed in each header block with a cookie.
    parts = _BLANK_LINE_RE.split(out)
    parts[::2] = [
        _mask_after_first_sensitive_header(p)
        if _COOKIE_BLOCK_RE.search(p)
        else p
        for p in parts[::2]
    ]
    masked = "".join(parts)
    st.redactions += masked != out
    out = masked
  return out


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
  """Converts U+2028/U+2029 to LF outside closed same-line quotes in O(n) time."""
  if "\u2028" not in text and "\u2029" not in text:
    return text
  out: list[str] = []
  val_quote = ""
  quote_has_non_ws = False
  escaped = False
  line_end = -1
  quote_cache: dict[str, tuple[int, int]] = {}
  for i, ch in enumerate(text):
    if ch in ("\r", "\n"):
      val_quote = ""
      quote_has_non_ws = False
      escaped = False
      line_end = -1
      quote_cache.clear()
      out.append(ch)
      continue
    if ch in ("\u2028", "\u2029"):
      if not val_quote:
        out.append("\n")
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
    out.append(ch)
  return "".join(out)


def _ctrl_split_line_key_before(text: str, lo: int, pos: int) -> bool:
  """True when a first-column secret key that ANSI or control characters
  split ("client_\x1b[31msecret: x\t") ends its one-word value at the raw
  tab at ``pos``.

  The key starts a line, no earlier than ``lo``: at the start of ``text``,
  after a raw CR or LF, or after an escaped one. The text from the start
  of that line to the tab is matched again without those characters, as
  _DIAG_LINE_KEY_TAB_RE and _DIAG_ESC_LINE_KEY_TAB_RE match it. Runs in
  O(pos - lo) time.
  """
  brk = max(text.rfind("\n", lo, pos), text.rfind("\r", lo, pos))
  if brk != -1:
    lo = brk + 1
  at_line_start = lo == 0 or text[lo - 1] in "\r\n"
  head = text[lo:pos]
  if "\x1b" not in head and _INLINE_CONTROL_CHARS_RE.search(head) is None:
    return False
  clean = _ANSI_OR_INLINE_CTRL_RE.sub("", head) + "\t"
  m = _DIAG_LINE_KEY_TAB_RE.match(clean) if at_line_start else None
  if m is not None and _is_mapping_secret_key(m.group(2)):
    return True
  esc = max(clean.rfind("\\n"), clean.rfind("\\r"))
  if esc == -1:
    return False
  m = _DIAG_ESC_LINE_KEY_TAB_RE.match(clean, esc + 2)
  return m is not None and _is_mapping_secret_key(m.group(2))


def _has_diag_tab_secret_key(text: str) -> bool:
  """True when a raw tab in ``text`` sets off a secret mapping key.

  The tab may come before the key, or after the one-word value of a key
  that starts a line after a raw or escaped CR or LF (the first column of a
  TSV row). A key that ANSI or control characters split
  ("\tclient_\x1b[31msecret:") counts too: the part of the text after each
  tab, up to the next tab or line break and at most
  _DIAG_TAB_KEY_CTRL_WINDOW characters, is matched again without them. So
  is the part before each tab, back to the tab before it, for a
  first-column key (see _ctrl_split_line_key_before). That part holds the
  whole value, which may be much longer than the key, so it has no limit.
  The parts after the tabs never overlap, and neither do the parts before
  them, so the scan is linear.
  """
  for m in _DIAG_TAB_KEY_RE.finditer(text):
    if _is_mapping_secret_key(m.group(2)):
      return True
  for line_re in (_DIAG_LINE_KEY_TAB_RE, _DIAG_ESC_LINE_KEY_TAB_RE):
    for m in line_re.finditer(text):
      if _is_mapping_secret_key(m.group(2)):
        return True
  if "\x1b" not in text and _INLINE_CONTROL_CHARS_RE.search(text) is None:
    return False
  n = len(text)
  prev = -1
  pos = text.find("\t")
  while pos != -1:
    nxt = text.find("\t", pos + 1)
    end = min(n if nxt == -1 else nxt, pos + _DIAG_TAB_KEY_CTRL_WINDOW)
    for brk in ("\n", "\r"):
      b = text.find(brk, pos, end)
      if b != -1:
        end = b
    part = text[pos:end]
    if "\x1b" in part or _INLINE_CONTROL_CHARS_RE.search(part) is not None:
      m = _DIAG_TAB_KEY_RE.match(_ANSI_OR_INLINE_CTRL_RE.sub("", part))
      if m is not None and _is_mapping_secret_key(m.group(2)):
        return True
    if _ctrl_split_line_key_before(text, prev + 1, pos):
      return True
    prev = pos
    pos = nxt
  return False


def _normalize_diag_hws(text: str) -> tuple[str, bool]:
  """Turns tabs and Unicode spaces into spaces for diagnostic Pass 1.

  When a raw tab sets off a secret mapping key, every raw tab stays a tab:
  row surfaces take such a tab as the start of the key, and the next tab
  as the end of its value (TSV), so a space in either place would hide the
  value. Returns the text and whether the tabs stayed.
  """
  if "\t" not in text or not _has_diag_tab_secret_key(text):
    return _DIAGNOSTIC_HWS_RE.sub(" ", text), False
  return _DIAGNOSTIC_UNI_HWS_RE.sub(" ", text), True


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
  cleaned, kept_tabs = _normalize_diag_hws(window)
  if "\u2028" in cleaned or "\u2029" in cleaned:
    cleaned = _normalize_diagnostic_uni_line_seps(cleaned)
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
  if kept_tabs:
    # The control-character strip below would glue the words around a tab.
    cleaned = cleaned.replace("\t", " ")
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
  if _has_non_ascii_max_age(window):
    # Fail closed as in `redact_text`; all lines are joined here.
    cleaned = _mask_after_first_sensitive_header(cleaned)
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
  """Recursively scrubs sensitive keys, redacts free text, and enforces bounds.

  Past the `deadline` of `stats`, what is left inside nested values is left out,
  as past `max_keys` and `max_items`. The top-level keys are always there.
  """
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
      if idx >= max_keys or (_depth and st.out_of_time()):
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
      if idx >= max_items or (_depth and st.out_of_time()):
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
