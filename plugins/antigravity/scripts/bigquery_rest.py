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

"""Zero-dependency BigQuery REST v2 transport client.

Uses Python standard library ``http.client`` with monotonic total wall-clock
deadlines across every HTTP phase (connect, request write, status line,
headers, and body reads), strict 2xx response validation, retry-first HTTP 403
classification, automatic table creation on table-missing 404, and an in-memory
access token cache.
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
import dataclasses
import errno
import http.client
import importlib
import json
import os
import re
import shutil
import socket
import ssl
import stat
import subprocess
import threading
import time
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import quote, urlencode, urlsplit

DEFAULT_API_BASE = "https://bigquery.googleapis.com/bigquery/v2"
OAUTH_TOKEN_URL = "https://oauth2.googleapis.com/token"
TOKEN_CACHE_TTL_S = 45 * 60
DEFAULT_HTTP_TIMEOUT_S = 15.0
DEFAULT_PER_OP_TIMEOUT_S = 10.0
MAX_RESPONSE_BYTES = 1 * 1024 * 1024  # 1 MiB safety cap
MAX_PARTITION_EXPIRATION_DAYS = 36_500
_MS_PER_DAY = 86_400_000
_UNSET: Any = object()
_MAX_VIEW_SQL_BYTES = 2 * 1024 * 1024  # 2 MiB safety cap for SQL templates

# Client attribution sent with BigQuery API requests, so BigQuery's own request
# and audit logs can tell this plugin's requests, and its versions, apart. It
# is the plugin's name and version only: no user, session, project, dataset,
# table, or path. OAuth token requests never carry it. The name and version
# repeat PLUGIN_NAME and PLUGIN_VERSION in schema.py (and plugin.json) rather
# than import them, so that sending a request never loads schema.py and,
# through it, sanitize.py; tests/test_client_attribution.py holds them equal.
CLIENT_ATTRIBUTION = "bigquery-agent-analytics-antigravity/0.1.0"

# Canonical Antigravity BigQuery views in strict dependency order:
# (view_name, sql_filename, deploy_in_raw_dataset)
CANONICAL_VIEW_SPECS: tuple[tuple[str, str, bool], ...] = (
    ("v_antigravity_events_dedup", "v_antigravity_events_dedup.sql", True),
    ("v_antigravity_daily_usage_by_project", "v_antigravity_daily_usage_by_project.sql", False),
    ("v_antigravity_daily_usage_by_model", "v_antigravity_daily_usage_by_model.sql", False),
    ("v_antigravity_daily_usage_by_user", "v_antigravity_daily_usage_by_user.sql", False),
    ("v_antigravity_tool_health", "v_antigravity_tool_health.sql", False),
)

_GCP_PROJECT_ID_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+:)?"
    r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\Z",
    re.ASCII,
)
_BQ_DATASET_ID_RE = re.compile(r"^[A-Za-z0-9_]{1,1024}\Z", re.ASCII)
_BQ_TABLE_ID_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_-]{0,1023}\Z", re.ASCII)
_BQ_LOCATION_RE = re.compile(
    r"^[A-Za-z][A-Za-z0-9-]{0,62}[A-Za-z0-9]\Z", re.ASCII
)
# What no valid name holds: a terminal escape sequence, also one with characters
# that are not ASCII in it, and a run of hidden characters, spaces, or any other
# characters that are not ASCII.
_NOT_IN_A_NAME_RE = re.compile(
    r"\x1b[^\x00-\x7f]*(?:\[(?:[ -?]|[^\x00-\x7f])*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))"
    r"|[^!-~]+"
)
# A longer invalid name is not searched for secrets, so it is not shown either.
_NAME_SCAN_MAX_CHARS = 65_536
_SQL_PLACEHOLDER_RE = re.compile(r"\{(PROJECT|RAW_DATASET|DATASET|TABLE)\}")
_UNRESOLVED_PLACEHOLDER_RE = re.compile(r"\{[A-Za-z_][A-Za-z0-9_]*\}")
_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "::1", "localhost"})
# Visible US-ASCII VCHARs only (RFC 6750 / RFC 9110 header-value safe):
# rejects CR, LF, NUL, spaces, tabs, control chars, and non-ASCII chars.
_BEARER_TOKEN_RE = re.compile(r"^[\x21-\x7e]+\Z", re.ASCII)
# A table etag echoed back in an If-Match header must be the same kind of
# visible US-ASCII header value (RFC 9110 entity-tag characters).
_ETAG_RE = re.compile(r"^[\x21-\x7e]{1,1024}\Z", re.ASCII)

# Reasons BigQuery returns when the caller should retry later rather than
# quarantining rows into dead-letter storage.
RETRYABLE_REASONS: frozenset[str] = frozenset({
    "rateLimitExceeded",
    "quotaExceeded",
    "userRateLimitExceeded",
    "backendError",
    "internalError",
    "timeout",
    "stopped",
})

# Lowercased markers checked across error messages before classifying HTTP 403
# as a permanent permission error.
_RETRYABLE_MESSAGE_MARKERS: tuple[str, ...] = (
    "ratelimitexceeded",
    "quotaexceeded",
    "userratelimitexceeded",
    "rate limit",
    "quota exceeded",
    "exceeded rate limits",
    "backenderror",
    "internalerror",
    "timeout",
)

_DATASET_MISSING_RE = re.compile(r"not\s+found\s*:\s*dataset\b", re.IGNORECASE)

# Fallback 17-column agent_events v2 REST TableSchema used if scripts/schema.py
# is not yet available.
_FALLBACK_AGENT_EVENTS_TABLE_SCHEMA: dict[str, Any] = {
    "fields": [
        {
            "name": "timestamp",
            "type": "TIMESTAMP",
            "mode": "REQUIRED",
            "description": "The UTC time at which the event was logged.",
        },
        {
            "name": "event_id",
            "type": "STRING",
            "description": "Unique ID assigned before enqueue; also the insertAll insertId.",
        },
        {
            "name": "event_type",
            "type": "STRING",
            "description": "The type of event (e.g. 'LLM_RESPONSE', 'TOOL_COMPLETED').",
        },
        {
            "name": "agent",
            "type": "STRING",
            "description": "The agent or project identifier associated with the event.",
        },
        {
            "name": "session_id",
            "type": "STRING",
            "description": "The coding-agent session id.",
        },
        {
            "name": "invocation_id",
            "type": "STRING",
            "description": "The turn (invocation) id within the session.",
        },
        {
            "name": "user_id",
            "type": "STRING",
            "description": "The user associated with the session.",
        },
        {
            "name": "trace_id",
            "type": "STRING",
            "description": "32-char hex trace id, one per main-loop turn.",
        },
        {
            "name": "span_id",
            "type": "STRING",
            "description": "16-char hex span id for this operation.",
        },
        {
            "name": "parent_span_id",
            "type": "STRING",
            "description": "16-char hex span id of the immediate caller.",
        },
        {
            "name": "content",
            "type": "JSON",
            "description": "The event-specific payload.",
        },
        {
            "name": "content_parts",
            "type": "RECORD",
            "mode": "REPEATED",
            "description": "Detailed content parts for multi-modal data.",
            "fields": [
                {"name": "mime_type", "type": "STRING"},
                {"name": "uri", "type": "STRING"},
                {
                    "name": "object_ref",
                    "type": "RECORD",
                    "fields": [
                        {"name": "uri", "type": "STRING"},
                        {"name": "version", "type": "STRING"},
                        {"name": "authorizer", "type": "STRING"},
                        {"name": "details", "type": "JSON"},
                    ],
                },
                {"name": "text", "type": "STRING"},
                {"name": "part_index", "type": "INTEGER"},
                {"name": "part_attributes", "type": "STRING"},
                {"name": "storage_mode", "type": "STRING"},
            ],
        },
        {
            "name": "attributes",
            "type": "JSON",
            "description": "Metadata: model, token usage, writer, project tags.",
        },
        {
            "name": "latency_ms",
            "type": "JSON",
            "description": "Latency measurements (total_ms, time_to_first_token_ms).",
        },
        {
            "name": "status",
            "type": "STRING",
            "description": "'OK' or 'ERROR'.",
        },
        {
            "name": "error_message",
            "type": "STRING",
            "description": "Sanitized error or termination diagnostic.",
        },
        {
            "name": "is_truncated",
            "type": "BOOLEAN",
            "description": "True when content or metadata was truncated.",
        },
    ]
}

# A flag with a secret name, whose value may come after a space.
_DIAG_SECRET_FLAG = (
    r"--(?:[a-z0-9][a-z0-9_-]{0,61}[_-])?"
    r"(?:client[_-]secret|api[_-]?key|password|passwd|token"
    r"|credentials?(?=(?:[ \t]|\\+[rnt])+\\*['\"]))"
)
# A flag in quotes that is an item of a list or a call, and the quote that opens
# the next item. Filtered by _diag_is_sensitive_list_flag to match
# sanitize._LIST_FLAG_RE + sanitize.is_sensitive_key.
_DIAG_LIST_FLAG_RE = re.compile(
    r"[\[,(;](?:\s|\\+[rnt])*(\\*)(['\"])--([A-Za-z0-9][A-Za-z0-9_-]{1,63})\1\2"
    r"(?:\s|\\+[rnt])*,(?:\s|\\+[rnt])*(\\*)(['\"])"
)
_DIAG_CAMEL_1_RE = re.compile(r"([a-z0-9])([A-Z])")
_DIAG_CAMEL_2_RE = re.compile(r"([A-Z])([A-Z][a-z])")
_DIAG_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_DIAG_SAFE_TELEMETRY_KEYS: frozenset[str] = frozenset({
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
_DIAG_SENSITIVE_WORDS: frozenset[str] = frozenset({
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
_DIAG_SENSITIVE_ENDINGS: tuple[str, ...] = (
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
_DIAG_SENSITIVE_SUBSTRINGS: tuple[str, ...] = (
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
_DIAG_SENSITIVE_LIST_FLAG_CACHE: dict[str, bool] = {}
_DIAG_KEY_NAMES = (
    r"access_token|refresh_token|id_token|client_secret|api_key|apikey"
    r"|password|passwd|token"
)
_DIAG_SECRET_KEYS = (
    rf"({_DIAG_KEY_NAMES}|client-secret|api-key"
    r"|credentials?(?=\s*[:=](?:\s|\\+[rnt])*\\*['\"]))\s*[:=]\s*"
)
# Linear-time fallback diagnostic redaction patterns (used when sanitize.py is
# unavailable or for compact error messages).
_DIAG_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}"),
    re.compile(r"\bya29\.[0-9A-Za-z._-]{10,}"),
    # A Google API key has a fixed length, so it needs no word boundary, and
    # one can start inside another (see _sub_overlapping).
    re.compile(r"AIza[0-9A-Za-z_-]{35}"),
    re.compile(r"\b(?:sk-ant-|sk-)[A-Za-z0-9_-]{12,}"),
    re.compile(r"\b(?:ghp|gho|ghs|ghu|github_pat|glpat)_[A-Za-z0-9_-]{12,}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}"),
    re.compile(r"(https?://)([^/\s:@]{1,128}):([^/\s@]{1,256})@"),
    # The key and separator of a `key=value` secret; _redact_diag_key_values
    # finds where each value ends and masks it. A key may also follow an
    # escaped line break or tab (`\npassword: v` in a JSON string), where
    # `\b` does not match.
    re.compile(rf"(?i)(?:\b|(?<=\\[nrt]))({_DIAG_KEY_NAMES})\s*[:=]\s*"),
)
# The same for text that sanitize.py did not see, where such a key may also end
# a longer name (`DB_PASSWORD=v`), have hyphens (`--api-key=v`), or be a flag
# (`--password 'v'`), and where `credentials: 'user="u" otp="v"'` may hold any
# secret. After sanitize.py, which masks those, only names whose values it keeps
# (`has_password: true`, `invalid credentials: x`) are left.
_DIAG_NAME_END_RE = re.compile(
    r"(?i)(?:\b|(?<=\\[nrt])|(?<=_))"
    rf"{_DIAG_SECRET_KEYS}|({_DIAG_SECRET_FLAG})(?:[ \t]|\\+t)+(?=[^\s=:-])"
    r"|(?<!-)(--[A-Za-z0-9][A-Za-z0-9_-]{1,63})\s*=\s*"
)
_DIAG_MARKER_RE = re.compile(r"\[REDACTED(?::[a-z0-9-]+)?\]", re.IGNORECASE)
_DIAG_BRACKET_PAIRS = {")": "(", "]": "["}
# A run of backslashes.
_DIAG_BACKSLASHES_RE = re.compile(r"\\+")
# The first character that may end a secret value that is not in quotes:
# a space, a quote, `,`, `;`, `}`, or a backslash that may start an escape.
_DIAG_PLAIN_STOP_RE = re.compile(r"[\s'\",;}\\]")
# A word after an escaped line break or tab in a secret value, up to a
# space, a quote, `,`, `;`, `}`, or a backslash.
_DIAG_WORD_RE = re.compile(r"\w[^\s'\",;}\\]*")
# Escaped line breaks right after another one, as in a CRLF or a blank line.
_DIAG_LINE_BREAKS_RE = re.compile(r"(?:\\+[rn])*")
# Escaped tabs that indent a line.
_DIAG_INDENT_RE = re.compile(r"(?:\\+t)*")
# The characters that may end a secret value in quotes: quotes, backslashes,
# and raw line breaks.
_DIAG_QUOTE_SCAN_RE = re.compile(r"[\"'\\\r\n]")
# A double quote or a raw line break, for _diag_open_levels.
_DIAG_DQ_OR_BREAK_RE = re.compile(r'["\r\n]|(?<=\\)[rn]')
_DIAG_LINE_BREAK_RE = re.compile(r"[\r\n]")
# Characters that a value in quotes may not start with. They follow the
# closing quote of a JSON string (`"token=", "b": 1`), so a quote before them
# closes a string instead of opening a value.
_DIAG_QUOTED_BAD_START = "'\",;:}]"
# The text between two strings of JSON or of a Python repr (`, ` or `,[1],`), which
# is no value. This is sanitize._STRING_GAP_RE.
_DIAG_STRING_GAP = (
    r"(?:[\s,:;{}\[\]()]*|\s*[,:}\]](?:[\s,:{}\[\]]"
    r"|(?:[Tt]rue|[Ff]alse|null|None|-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)"
    r"(?=[\s,:}\]]))*[,:{\[]\s*)\Z"
)
_DIAG_STRING_GAP_RE = re.compile(_DIAG_STRING_GAP)
# A number or another word between two colons, which never comes between two strings.
# This is sanitize._COLON_VALUE_RE.
_DIAG_COLON_VALUE_RE = re.compile(r"\s*:[\s:]*[^\s,:;{}\[\]()]+[\s:]*:\s*\Z")
# The start of a secret value in quotes that starts with one of them after all:
# a word follows, which is no literal between two JSON strings (`"token=",true`,
# `"token=",[1]`), or it starts with a pair of quotes (`"'v'"`).
_DIAG_PUNCTUATION_VALUE_RE = re.compile(
    rf"(?!{_DIAG_STRING_GAP})"
    r"(?:[:\]][^\s'\",;}]{3}"
    r"|[,;}][,;:}\]]*(?!(?:true|false|null)\b|[-0-9])[^\s'\",;}]{4}"
    r"|[,;}][^\s'\",;:()\[\]{}]{3,}\Z"
    r"|(['\"])[^\s'\",;:}\]][^'\"]{2,}\1\Z)"
)
# The characters that the value of the next entry may start with right after
# its opening quote (see _diag_next_value_starts). A quote before any other
# character closes the value before it instead.
_DIAG_NEXT_VALUE_START = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
)
# Terminal escape sequences and control characters other than whitespace.
# Text that sanitize.py did not clean still holds them when the patterns
# run, and one may split a key or a token (`client_\x1b[31msecret: v`).
_DIAG_CONTROL_RE = re.compile(
    r"\x1b(?:\[[0-9:;<=>?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\^_])"
    r"|[\x00-\x08\x0e-\x1f\x7f-\x9f]"
)
# The characters of the key of a `key=value` entry.
_DIAG_KEY_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-"
)
# Punctuation that may set off the key of an entry from the text before it:
# any ASCII punctuation except quotes, a backslash, `=`, `:`, and the `.`,
# `-`, and `_` that a key may hold.
_DIAG_KEY_GAP_CHARS = "!#$%&()*+,/;<>?@[]^`{|}~"
# The gap, key, and separator of an entry right after a marker. As in
# _diag_gap_start, the gap holds whitespace, the punctuation in
# _DIAG_KEY_GAP_CHARS, escaped line breaks and tabs, and quotes after no
# backslashes or an odd run of them. The key may also be a secret flag.
_DIAG_ENTRY_RE = re.compile(
    r"(?=\W)(?:[\s!#$%&()*+,/;<>?@\[\]^`{|}~'\"]|\\+[rnt]|(?:\\\\)*\\['\"])*[=:]?"
    r"(?:(?:--)?([A-Za-z0-9_][A-Za-z0-9_.-]{0,63})(?:[ \t]|\\+t)*[:=](?:[ \t]|\\+t)*"
    rf"|(?i:{_DIAG_SECRET_FLAG})(?:[ \t]|\\+t)+)"
)
# The secret key of an entry that starts a line, and what may come before it: the
# `#` of a comment, the `--` of a flag, or the first parts of the key
# (`db.password`, `db:password`, `DB_PASSWORD`).
_DIAG_SECRET_ENTRY_RE = re.compile(
    r"(?i)[!#$%&()*+,/;<>?@\[\]^`{|}~-]*(?:[a-z0-9_.-]{0,63}[:_.-])?"
    + _DIAG_SECRET_KEYS
    + rf"|(?i:{_DIAG_SECRET_FLAG})(?:[ \t]|\\+[rnt])"
)
# A plain key or flag, the separator of `key = v`, what may come between `key=`
# and its value, and text that is no value of that key. These are
# sanitize._PLAIN_SECRET_KEY_RE, _KEY_SEPARATOR_RE, _VALUE_SPACE_RE, and
# _NO_VALUE_RE.
_DIAG_PLAIN_KEY_RE = re.compile(rf"(?i)(?:--)?(?:{_DIAG_KEY_NAMES})")
_DIAG_KEY_SEPARATOR_RE = re.compile(r"[ \t]+[=:][ \t]+")
_DIAG_VALUE_SPACE_RE = re.compile(r"(?:[ \t]|\\+[rnt])*")
_DIAG_NO_VALUE_RE = re.compile(
    r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}(?:=[^\s=]|:(?!:))|[-&|;<>#\r\n]|\Z"
)
# A plain key, also after other names (`db.password`), and what may come between a key
# that is a whole value and the value of its own (`password =v`).
_DIAG_OWN_KEY_RE = re.compile(rf"(?i)(?:[a-z0-9_.-]*[.-])?(?:{_DIAG_KEY_NAMES})")
_DIAG_LONE_SEPARATOR_RE = re.compile(r"[ \t]+[=:](?![=:])[ \t]*")
# A line break in such a space, and an operator or a comment sign alone.
_DIAG_BREAK_RE = re.compile(r"[\r\n]|\\[rn]")
_DIAG_LONE_SIGN_RE = re.compile(r"[-&|;<>#]*(?:\s|\Z)")


# Escaped line breaks and tabs, and raw whitespace after them, before a quote
# or a value that an earlier pass masked.
_DIAG_ESCAPED_SPACE_RE = re.compile(
    r"(?:\\+[rnt]\s*)+(?=\\*['\"]|\[REDACTED\])"
)
# How a value in quotes starts when it starts with punctuation. `,`, `;`, `:`,
# `}`, and `]` often follow the closing quote of a JSON string instead, so a
# word must come after those, or text that a quote ends (`',12'`). The value may
# also start with a pair of quotes (`"'v'"`).
_DIAG_PUNCTUATION_START_RE = re.compile(
    r"[^A-Za-z0-9_\s'\",;:}\]\\]|\\+[^\\rnt'\"\s]"
    r"|[,;:}\]]+(?!(?:true|false|null)\b)[A-Za-z_]\w{2}"
    r"|[,;:}\]]+[^\s'\"\\,;:()\[\]{}][^\s'\"\\,;()\[\]{}]*(?=\\*['\"])"
    r"|(['\"])[^\s'\"\\,;:)}\]][^'\"\\\r\n]*\1"
)
# Text glued to such a quote when no quote closes it, as in text that was cut.
_DIAG_GLUED_TAIL_RE = re.compile(r"[^\s'\"]{4}")
# A value that starts with a character that more often follows a closing quote:
# one word that the same quote ends (`'&v1'`).
_DIAG_SYMBOL_VALUE_RE = re.compile(r"[)&|.>][^\s'\"\\=:(]{3,}\\*(['\"])")
# A quote or a line break, raw or escaped, and the backslashes before it; what
# follows an apostrophe in a word; and what often follows a quote that closes a
# string, or never does. These are sanitize._QUOTE_EVENT_RE, _APOSTROPHE_REST_RE,
# _AFTER_STRING_RE, and _NOT_AFTER_STRING_RE. The lookbehind lets a search read a
# run of backslashes once.
_DIAG_QUOTE_EVENT_RE = re.compile(r"(?<!\\)\\*(?:['\"\r\n]|(?<=\\)[rn])")
_DIAG_APOSTROPHE_REST_RE = re.compile(
    r"(?i)(?:s|t|re|ve|ll|d|m)\b|(?<=s') [a-z]"
)
_DIAG_AFTER_STRING_RE = re.compile(
    r"[\s,;)\]}\"'`&|.>]|:(?=\s|\Z)|\\+[rnt\"]|\Z"
)
_DIAG_NOT_AFTER_STRING_RE = re.compile(r"\w|\\+'(?!')")
# A word right after a closing quote, but not a key (`host=`, `host": `). Two equals
# signs may end Base64 instead. This is sanitize._JOINED_WORD_RE.
_DIAG_JOINED_WORD_RE = re.compile(
    r"(?![A-Za-z0-9_][A-Za-z0-9_.-]{0,63}"
    r"(?:[ \t]*(?:[:=](?!=)|==(?:\w|['\"](?![\s,;:)}\]]|\Z)))|\\*['\"][ \t]*:))[\w$]"
)
# A word that ends in a flag, before its value. This is sanitize._GLUED_FLAG_RE.
_DIAG_GLUED_FLAG_RE = re.compile(
    r"[A-Za-z0-9_.-]{0,63}?--([A-Za-z0-9][A-Za-z0-9_.-]{0,63})(?:\s|\\+[rnt])+\S"
)
# The code between two strings that an operator joins (`'token=' + quote('abc')`). This
# is sanitize._CODE_GAP_RE.
_DIAG_CODE_GAP_RE = re.compile(r"\s*[+%]\s*(?:[\w.]*\()*[bfru]{0,2}", re.IGNORECASE)
# The space before the next text, on the same line or on another one. This is
# sanitize._LINE_GAP_RE.
_DIAG_LINE_GAP_RE = re.compile(r"(?:\s|\\+[rnt])*")
# A word right after closing brackets, as no code has it (`")abcd"`). This is
# sanitize._GLUED_BRACKET_RE.
_DIAG_GLUED_BRACKET_RE = re.compile(r"[)\]}]+\w{4}")
# The text between a key at the end of a value and a quote after it. This is
# sanitize._LAST_KEY_GAP_RE.
_DIAG_LAST_KEY_GAP_RE = re.compile(r"[ \t]*(?:[:=][ \t]*)?")
# A key in quotes right after a closing quote. This is sanitize._GLUED_KEY_RE.
_DIAG_GLUED_KEY_RE = re.compile(
    r"(\\*)(['\"])[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\1\2(?:\s|\\+[rnt])*:"
)
# Such a key up to its value, also with an equals sign or two kinds of quotes. This is
# sanitize._GLUED_QUOTED_KEY_RE.
_DIAG_GLUED_QUOTED_KEY_RE = re.compile(
    r"\\*['\"]([A-Za-z0-9_][A-Za-z0-9_.-]{0,63})\\*['\"](?:\s|\\+[rnt])*[:=]"
    r"(?:\s|\\+[rnt])*(?=\S)"
)
# A quote between two strings that a shell joins: an apostrophe after a backslash, or
# one in double quotes (`'it'\''s'`, `'it'"'"'s'`). This is
# sanitize._JOINED_QUOTE_RE.
_DIAG_JOINED_QUOTE_RE = re.compile(r"(?:(\\+)'|(\\*)\"(\\*)'\2\")(?=(\\*)')")
# An apostrophe after a string: the one of a possessive or a contraction (`"abc"'s
# owner`), or one before an apostrophe that a shell command writes (`"abc"'\''`). This
# is sanitize._APOSTROPHE_RE.
_DIAG_APOSTROPHE_RE = re.compile(
    r"'(?:(?:s|t|re|ve|ll|d|m)(?=[\s,.;:!?)\]}]|(\\*)\"\s*[,:}\]]|\Z)|\\+'')"
)
# Text after an escaped apostrophe that may still belong to a secret in single
# quotes, and what ends it. These are sanitize._APOSTROPHE_WORD_RE,
# _BRACKET_TAIL_RE, _WORD_END_RE, and _COMMAND_END_RE.
_DIAG_APOSTROPHE_WORD_RE = re.compile(
    r"((?:[^\s'\",;}\\]|\\+[^\\rnt'\"\s]"
    r"|(?<![=:(\[{&|<>])(?:\\*\"(?=\w)|\\+'(?=[^\s'\",;:)}\]\\])))+)"
    r"(?:\s*[:=])?"
)
_DIAG_BRACKET_TAIL_RE = re.compile(
    r"[,;)}\]]+[^\s'\"\\,;:=()\[\]{}&|<>]{4,}"
    r"(?:'(?=[\s,;:)}\]\"\\]|\Z)|(?=\\*(?:\"|\Z)))"
)
_DIAG_WORD_END_RE = re.compile(
    r"(?<![&|<>])(?:[&|<>]+(?=\s|\Z)"
    r"|&+(?=[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\s*[:=]\s*(?:'[^\s'\",;:)}\]\\]"
    r"|(\\*)\"[^\s'\",;:)}\]\\][^'\"\\\r\n]*\1\")))"
)
_DIAG_COMMAND_END_RE = re.compile(rf"&&|\|\||{_DIAG_WORD_END_RE.pattern}")
# The key of the next secret in such text.
_DIAG_TAIL_KEY_RE = re.compile(
    rf"(?i)(?:\b|(?<=\\[nrt])|(?<=_)){_DIAG_SECRET_KEYS}|({_DIAG_SECRET_FLAG})\Z"
)
# An apostrophe that a shell command without quotes follows, so it closed the
# value after all.
_DIAG_SHELL_END_RE = re.compile(r"\\'(?=(?:&&|\|\|)[^\s'\"]*(?:\s|\Z))")
# The gap and key of an entry whose value is in quotes (`" && token="`). The value
# of a flag may come after a space (`" --token "`).
_DIAG_NEXT_SECRET_KEY_RE = re.compile(
    r"(?i)(?:[\s!#$%&()*+,/;<>?@\[\]^`{|}~]|\\+[rnt])*(?:"
    r"(?:--|[a-z0-9_][a-z0-9_.-]{0,62}[:=])?(?:_|[a-z0-9_][a-z0-9_.-]{0,62}[_.-])?"
    + _DIAG_SECRET_KEYS
    + rf"|{_DIAG_SECRET_FLAG}(?:[ \t]|\\+[rnt])+)\\*['\"]"
)


def _diag_backslashes_end(text: str, pos: int) -> int:
    """Returns where the run of backslashes at `pos` ends."""
    run = _DIAG_BACKSLASHES_RE.match(text, pos)
    return run.end() if run is not None else pos


def _diag_value_start(text: str, pos: int) -> int:
    """Returns where a secret value starts after its key and separator.

    The match of the pattern already holds the raw whitespace after the
    separator. An escaped line break or tab there, after an odd run of
    backslashes, is skipped in the same way, with the raw whitespace after
    it (`password=\\tabcd` in a JSON string). After an even run, as in JSON
    inside JSON, it is skipped only before a quote.
    """
    n = len(text)
    i = pos
    while i < n and text[i] == "\\":
        stop = _diag_backslashes_end(text, i)
        if (stop - i) % 2 == 0 or stop >= n or text[stop] not in "rnt":
            break
        i = stop + 1
        while i < n and text[i].isspace():
            i += 1
    escaped = _DIAG_ESCAPED_SPACE_RE.match(text, i)
    return i if escaped is None else escaped.end()


def _diag_escape_start(text: str, lo: int, pos: int) -> int:
    """Returns where an escaped line break or tab that ends at `pos` starts.

    The escape is a run of backslashes and then `r`, `n`, or `t`, and starts
    no earlier than `lo`. Returns `pos` when no such escape ends there.
    """
    if pos - 2 < lo or text[pos - 1] not in "rnt" or text[pos - 2] != "\\":
        return pos
    i = pos - 2
    while i > lo and text[i - 1] == "\\":
        i -= 1
    return i


def _diag_is_after_space(text: str, pos: int) -> bool:
    """True when whitespace or an escaped line break or tab comes before `pos`."""
    return text[pos - 1].isspace() or _diag_escape_start(text, 0, pos) != pos


def _diag_marker_ends_at(text: str, lo: int, pos: int) -> bool:
    """True when a redaction marker ends at `pos`, no earlier than `lo`."""
    start = text.rfind("[", max(lo, pos - 80), pos)
    return (
        start != -1 and _DIAG_MARKER_RE.fullmatch(text, start, pos) is not None
    )


def _diag_gap_start(text: str, lo: int, pos: int, tabs_only: bool) -> int:
    """Returns where the gap that ends at `pos` starts, no earlier than `lo`.

    With `tabs_only`, the gap holds spaces and tabs, raw or escaped.
    Otherwise it holds whitespace, the punctuation in _DIAG_KEY_GAP_CHARS,
    escaped line breaks and tabs, and quotes. An odd run of backslashes
    before a quote escapes it and belongs to the gap. An even run is
    escaped backslashes and stays with the text before the gap. The `]`
    that closes a redaction marker is never part of the gap, so a second
    pass keeps the whole marker (`[REDACTED])token="[REDACTED]"`).
    """
    i = pos
    while i > lo:
        char = text[i - 1]
        if char == "]" and _diag_marker_ends_at(text, lo, i):
            break
        if char in " \t" or (
            not tabs_only and (char.isspace() or char in _DIAG_KEY_GAP_CHARS)
        ):
            i -= 1
            continue
        if not tabs_only and char in "'\"":
            run = i - 1
            while run > lo and text[run - 1] == "\\":
                run -= 1
            i = run if (i - 1 - run) % 2 == 1 else i - 1
            continue
        if tabs_only and char != "t":
            break
        start = _diag_escape_start(text, lo, i)
        if start == i:
            break
        i = start
    return i


def _diag_next_value_starts(text: str, pos: int) -> bool:
    """True when the value of the next entry may start at `pos`, right
    after the quote that would open it.

    The value must start with an ASCII letter, a digit, `_`, or a
    redaction marker (`token="[REDACTED]"` on a second pass). This is
    stricter than _diag_quoted_value_ok: the last word of a closed value
    may end with `=` or `:`, as padded Base64 does, and its closing quote
    is often followed by `)`, `.`, `&`, a backtick, or the backslash of an
    escaped line break (`password="HMAC dG9rZW4xMjM=")`). Taking that
    quote as the start of the next entry would leave the last word bare.
    """
    return pos < len(text) and (
        text[pos] in _DIAG_NEXT_VALUE_START
        or _DIAG_MARKER_RE.match(text, pos) is not None
    )


def _diag_key_before_value(
    text: str, lo: int, pos: int
) -> tuple[int, int] | None:
    """Finds the key of the entry whose value starts at `pos`.

    `key=` or `key:` comes right before the value, or a flag (`--key`) and a
    space. Escaped line breaks and tabs may come there too (see
    _diag_value_start). Returns where the key starts and ends, or None. The
    walk stops at `lo`, and a key has at most 64 characters.
    """
    i = _diag_gap_start(text, lo, pos, True)
    while (space := _diag_escape_start(text, lo, i)) != i:
        i = _diag_gap_start(text, lo, space, True)
    if i <= lo:
        return None
    is_flag = text[i - 1] not in "=:"
    if is_flag and i == pos:
        return None
    key_end = i if is_flag else _diag_gap_start(text, lo, i - 1, True)
    i = key_end
    floor = max(lo, key_end - 64)
    while i > floor and text[i - 1] in _DIAG_KEY_CHARS:
        i -= 1
    if i < key_end and text[i] in "rnt" and i > lo and text[i - 1] == "\\":
        # The letter belongs to an escaped line break or tab (`\nhost=`).
        i += 1
    if is_flag:
        i = text.find("--", i, key_end)
        if i == -1:
            return None
    return i, key_end


def _diag_symbol_value_starts(text: str, pos: int) -> bool:
    """True when a value as in _DIAG_SYMBOL_VALUE_RE starts at `pos`, right after
    its opening quote."""
    found = _DIAG_SYMBOL_VALUE_RE.match(text, pos)
    return found is not None and found.group(1) == text[pos - 1]


def _diag_is_word_char(text: str, pos: int) -> bool:
    """True when a letter, a digit, or `_` is at `pos`."""
    return pos < len(text) and (text[pos].isalnum() or text[pos] == "_")


def _diag_quote_may_open(text: str, pos: int) -> bool:
    """True when a quote at `pos` may open a string: no word comes right before
    it but a string prefix (`b'v'`) or a short flag (`-p'v'`). An escaped line
    break or tab is no word. This is sanitize._is_single_quote_opener."""
    start = pos
    while start > max(0, pos - 3) and text[start - 1].isalnum():
        start -= 1
    word = text[start:pos].lower()
    return (
        word in ("", "b", "r", "u", "f", "rb", "br", "rf", "fr")
        or (len(word) == 1 and text[max(0, start - 2) : start] in ("-", " -", "\t-"))
        or _diag_escape_start(text, 0, pos) != pos
    )


def _diag_is_outer_quote(run: int, unit: int, opened: int) -> bool:
    """True when a double quote after `run` backslashes is one of a string around
    the code (see _diag_quotes_pair_up). It closes that string unless a word
    follows. This is sanitize._is_outer_quote."""
    level = run + 1
    return bool(level % unit or opened & level & -level)


def _diag_next_string(text: str, pos: int, unit: int, opened: int) -> int | None:
    """Returns where the text of the next string in the code at `pos` starts, or
    -1 when the code has no more strings, or None when a quote comes right after a
    word, where it opens none. This is sanitize._next_string."""
    while (found := _DIAG_QUOTE_EVENT_RE.search(text, pos)) is not None:
        start, pos = found.span()
        run = pos - 1 - start
        char = text[pos - 1]
        if char in "\r\n":
            return -1
        if char in "rn":
            if run % unit:
                return -1
            continue
        if char == '"':
            if _diag_is_outer_quote(run, unit, opened):
                if _diag_is_word_char(text, pos):
                    continue
                return -1
            if (run + 1) // unit % 2 == 0:
                continue
        elif run & unit:
            continue
        if _diag_quote_may_open(text, start):
            return pos
        if char == '"' or _DIAG_APOSTROPHE_REST_RE.match(text, pos) is None:
            return None
    return -1


def _diag_string_end(
    text: str, pos: int, unit: int, opened: int, raw: bool
) -> tuple[int, bool]:
    """Returns where the string whose text starts at `pos` ends, and whether a
    quote closes it. It then ends right after that quote, or else where its line
    or a string around it ends. This is sanitize._string_end."""
    quote = text[pos - 1]
    while (found := _DIAG_QUOTE_EVENT_RE.search(text, pos)) is not None:
        start, pos = found.span()
        run = pos - 1 - start
        char = text[pos - 1]
        if char in "\r\n":
            return pos - 1, False
        if char in "rn":
            if run % unit:
                return pos - 1 - run % unit, False
        elif char == '"':
            if _diag_is_outer_quote(run, unit, opened):
                if not _diag_is_word_char(text, pos):
                    return pos - (run + 1 & -(run + 1)), False
            elif quote == '"' and (run + 1) // unit % 2:
                return pos, True
        elif char == quote and (raw or not run & unit):
            return pos, True
    return len(text), False


# Empty strings that touch, up to the last one of them. This is
# sanitize._EMPTY_STRINGS_RE.
_DIAG_EMPTY_STRINGS_RE = {
    unit: re.compile(rf"(?:{quote}{quote})+(?={quote}{quote})")
    for unit, quote in ((1, '"'), (2, r'\\"'), (4, r'\\{3}"'), (8, r'\\{7}"'))
}
_DIAG_EMPTY_ANY_STRINGS_RE = {
    unit: re.compile(rf"(?:''|{quote}{quote})+(?=''|{quote}{quote})")
    for unit, quote in ((1, '"'), (2, r'\\"'), (4, r'\\{3}"'), (8, r'\\{7}"'))
}
_DIAG_EMPTY_SQ_STRINGS_RE = re.compile(r"(?:'')+(?='')")


def _diag_last_empty_string(text: str, pos: int, opened: int) -> int:
    """Returns where the last one of the empty strings that touch at `pos` starts, or
    `pos`. A long run of them is so read once. This is sanitize._last_empty_string."""
    run = _DIAG_EMPTY_ANY_STRINGS_RE.get(1 << opened.bit_length())
    if run is None and pos < len(text) and text[pos] == "'":
        run = _DIAG_EMPTY_SQ_STRINGS_RE
    found = None if run is None else run.match(text, pos)
    return pos if found is None else found.end()


def _diag_quotes_pair_up(
    text: str,
    pos: int,
    unit: int,
    opened: int,
    raw: bool,
    memo: dict[tuple[int, int, int, bool], bool],
) -> bool:
    """True when `pos` may be in code, outside of any string: from there on, each
    quote that opens a string has a pair before the line or the string around the
    code ends, and no word is glued to either of them (but see
    _diag_quote_may_open, _DIAG_APOSTROPHE_REST_RE, and
    _DIAG_NOT_AFTER_STRING_RE).

    The JSON strings around the code turn one backslash into `unit`, so a double
    quote after another number of them ends such a string. `opened` tells which
    other strings are open around the code (see _diag_open_levels). With `raw`, a
    backslash escapes nothing in single quotes, as in a shell. `memo` keeps the
    answers for one text, so that each quote is read once. This is
    sanitize._quotes_pair_up.
    """
    path = []
    while (known := memo.get((pos, unit, opened, raw))) is None:
        path.append((pos, unit, opened, raw))
        if unit == 1 << opened.bit_length() and not (
            pos and _diag_is_word_char(text, pos - 1)
        ):
            last = _diag_last_empty_string(text, pos, opened)
            if last > pos:
                step_pos = pos
                while step_pos < last:
                    step_pos += 2 if text[step_pos] == "'" else 2 * unit
                    if step_pos < last:
                        path.append((step_pos, unit, opened, raw))
                pos = last
                continue
        start = _diag_next_string(text, pos, unit, opened)
        if start is None or start == -1:
            known = start == -1
            break
        pos, closed = _diag_string_end(text, start, unit, opened, raw)
        if not closed or _DIAG_NOT_AFTER_STRING_RE.match(text, pos) is not None:
            known = False
            break
    for step in path:
        memo[step] = known
    return known


# The most backslashes before a quote that are read as its escape. This is
# sanitize._MAX_QUOTE_ESCAPE.
_DIAG_MAX_QUOTE_ESCAPE = 63


def _diag_leading_backslashes(text: str, pos: int) -> int:
    """Returns how many backslashes come right before `pos`."""
    start = pos
    while start > 0 and text[start - 1] == "\\":
        start -= 1
    return pos - start


def _diag_escaped_quote_end(
    text: str, pos: int, run: int, unit: int, opened: int
) -> tuple[int, bool]:
    """Returns where the string that starts at `pos`, after a single quote with
    `run` backslashes, ends, or -1 after too many of them, and whether a quote
    closes it (see _diag_string_end). A single quote after as many backslashes
    does, and one after fewer of them ends the string around it. This is
    sanitize._escaped_quote_end."""
    if run > _DIAG_MAX_QUOTE_ESCAPE:
        return -1, False
    closed = True
    while closed:
        pos, closed = _diag_string_end(text, pos, unit, opened, True)
        escapes = _diag_leading_backslashes(text, pos - 1)
        if closed and escapes < run:
            return pos - 1 - escapes, False
        # Each escaped backslash before the quote leaves it a closing one.
        if closed and (
            escapes == run
            or (escapes - run) % (4 * run) == 0
            and _DIAG_LIST_CHUNK_ITEM_END_RE.match(text, pos) is not None
        ):
            return pos, True
    return pos, False


def _diag_quote_opens(
    text: str,
    quote_at: int,
    opened: int,
    memo: dict[tuple[int, int, int, bool], bool],
    end: int = -1,
) -> tuple[bool | None, int, bool]:
    """Tells from the quotes after the one at `quote_at` whether that one opens a
    string (True), closes one (False), or may do either (None). Also returns where
    the string that it may open ends, or -1 when it can open none, and whether a
    quote closes that one (see _diag_string_end).

    The quotes pair up in only one of the two cases, unless the text was cut or
    holds a stray quote (see _diag_quotes_pair_up). What comes right after it may
    tell too (see _DIAG_NOT_AFTER_STRING_RE). `opened` tells which strings are open
    around the value before the quote (see _diag_open_levels). `end` is where the
    string that it may open ends, when that is known. A single quote after
    backslashes pairs up only with the next one after as many of them. This is
    sanitize._quote_opens.
    """
    run = _diag_leading_backslashes(text, quote_at)
    body = quote_at + 1
    if text[quote_at] == "'":
        if not run:
            # A quote that seems to open a string at a deeper level may be a stray
            # one.
            unit = opened + 1 & ~opened
            res = _diag_plain_quote_opens(text, quote_at, unit, opened, memo, end)
            if res[0] is None and unit <= opened:
                unit = 1 << opened.bit_length()
                res = _diag_plain_quote_opens(text, quote_at, unit, opened, memo, end)
            return res
        # The next quote with the same escape closes the string, unless only the
        # key of another secret comes before it. That quote then opens the next
        # value.
        unit = 1 << opened.bit_length()
        end, closed = _diag_escaped_quote_end(text, body, run, unit, opened)
        found = _DIAG_NEXT_SECRET_KEY_RE.match(text, body)
        if found is not None and found.end() == end:
            return False, end, closed
        opens = closed and _DIAG_AFTER_STRING_RE.match(text, end) is not None
        return opens or None, end, closed
    unit = run + 1 & -(run + 1)
    if unit > 8:
        return None, -1, False
    return _diag_plain_quote_opens(text, quote_at, unit, opened, memo, end)


def _diag_plain_quote_opens(
    text: str,
    quote_at: int,
    unit: int,
    opened: int,
    memo: dict[tuple[int, int, int, bool], bool],
    end: int,
) -> tuple[bool | None, int, bool]:
    """Answers _diag_quote_opens for a quote of the code in which the strings around
    it turn one backslash into `unit`. This is sanitize._plain_quote_opens."""
    body = quote_at + 1
    glued = _DIAG_NOT_AFTER_STRING_RE.match(text, body) is not None
    if opened & unit and text[quote_at] == '"':
        if not glued:
            return False, -1, False
        # The string that seems to be open here starts at a stray quote.
        opened &= unit - 1
    closed = end != -1
    if not closed:
        end, closed = _diag_string_end(text, body, unit, opened, False)
    if glued:
        return True, end, closed
    if not closed:
        return None, end, False
    opens = _DIAG_NOT_AFTER_STRING_RE.match(
        text, end
    ) is None and _diag_quotes_pair_up(text, end, unit, opened, False, memo)
    if opens == _diag_quotes_pair_up(text, body, unit, opened, False, memo):
        return None, end, True
    return opens, end, True


def _diag_starts_line_of_quotes(text: str, at: int) -> bool:
    """True when no single quote comes before `at` on its line."""
    before = text.rfind("'", 0, at)
    between = text[before + 1 : at]
    return before == -1 or "\n" in between or "\r" in between


def _diag_nearest_state(memo: dict[Any, Any], key: Any, pos: int) -> Any:
    """Returns what _diag_save_state kept in `memo` under `key` for the last position up
    to `pos`, or None. Each walk over a text then reads it once, also when other walks
    came before it or run at the same time. This is sanitize._nearest_state."""
    positions, states = memo.setdefault(key, ([], []))
    i = bisect_right(positions, pos)
    return states[i - 1] if i else None


def _diag_save_state(memo: dict[Any, Any], key: Any, pos: int, state: Any) -> None:
    """Keeps `state` for _diag_nearest_state. This is sanitize._save_state."""
    positions, states = memo[key]
    i = bisect_left(positions, pos)
    if positions[i : i + 1] == [pos]:
        states[i] = state
    else:
        positions.insert(i, pos)
        states.insert(i, state)


def _diag_no_open_sq_before(
    text: str,
    at: int,
    opened: int = 0,
    memo: dict[Any, Any] | None = None,
) -> bool:
    """True when no single-quoted string is open before `at` on its line. `opened`
    tells which strings in double quotes seem to be open there (see _diag_open_levels).
    This is sanitize._no_open_sq_before."""
    # A quote in a string in single quotes opens none (`tr -d '"' f`).
    while opened and (
        _diag_unquoted_dq_open_at(text, at, 1 << opened.bit_length() - 1, memo) == -1
    ):
        opened &= (1 << opened.bit_length() - 1) - 1
    inner_unit = 1 << opened.bit_length()
    key = ("_sq", inner_unit)
    st = _diag_nearest_state(memo, key, at) if memo is not None else None
    if st is not None:
        line_start, cur, dq_open, sq_open = st
    else:
        line_start = max(text.rfind("\n", 0, at), text.rfind("\r", 0, at)) + 1
        if memo is None and text.find("'", line_start, at) == -1:
            return True
        cur = line_start
        dq_open = False
        sq_open = False
    while (found := _DIAG_QUOTE_EVENT_RE.search(text, cur, at)) is not None:
        start, cur = found.span()
        char = text[cur - 1]
        if char in "\r\n":
            line_start = cur
            dq_open = False
            sq_open = False
            continue
        run = cur - 1 - start
        if char in "rn":
            if run and (run & -run) < inner_unit:
                dq_open = False
                sq_open = False
            continue
        if char == '"':
            q_unit = (run + 1) & -(run + 1)
            if q_unit < inner_unit:
                dq_open = False
                sq_open = False
            elif q_unit == inner_unit and not sq_open:
                dq_open = not dq_open
        elif char == "'" and not dq_open:
            if sq_open:
                if not (run & inner_unit):
                    sq_open = False
            elif not (run & inner_unit) and _diag_quote_may_open(text, start):
                sq_open = True
    if memo is not None:
        # The next call reads this quote with the backslashes before it.
        at -= _diag_leading_backslashes(text, at)
        _diag_save_state(memo, key, at, (line_start, at, dq_open, sq_open))
    return not sq_open


def _diag_opens_value(
    text: str,
    key_at: int,
    quote_at: int,
    opened: int,
    memo: dict[tuple[int, int, int, bool], bool],
    end: int = -1,
) -> bool:
    """True when the quote at `quote_at`, after a key at `key_at`, opens a value,
    as it has no string to close. `opened` tells which strings in double quotes are
    open before it. One in single quotes may be open when such a quote comes before
    the key on its line, and then the quotes after it tell. The last three
    arguments are those of _diag_quote_opens."""
    if text[quote_at] == '"':
        level = _diag_leading_backslashes(text, quote_at) + 1
        level &= -level
        if not opened & level:
            return True
        # The string that seems to be open may start at a stray quote.
        opened &= level - 1
    else:
        if _diag_starts_line_of_quotes(text, key_at) or text[quote_at - 1] == "\\":
            return True
    opens, end, closed = _diag_quote_opens(text, quote_at, opened, memo, end)
    if opens is None:
        # A string in double quotes that is open before the last such quote on its
        # line ends there.
        if closed:
            opens = _DIAG_AFTER_STRING_RE.match(text, end) is not None or (
                text[quote_at] == "'"
                and end - quote_at == _diag_leading_backslashes(text, quote_at) + 2
                and _DIAG_JOINED_WORD_RE.match(text, end) is not None
                and _diag_no_open_sq_before(text, quote_at, opened, memo)
            )
        else:
            opens = text[quote_at] == "'"
    return opens


def _diag_is_quoted_value(
    text: str,
    key_at: int,
    quote_at: int,
    content: str,
    opened: int,
    memo: dict[tuple[int, int, int, bool], bool],
    end: int = -1,
) -> bool:
    """True when `content` is a secret value after a key at `key_at`. It is the text
    after the quote at `quote_at`, and the other arguments are those of
    _diag_opens_value.

    A number between punctuation may also be the gap between two JSON strings
    (`"password=":740261,"b"`), so it is a value unless the quotes after it show
    that the first one closes a string. One between two colons is no such gap. The
    string that seems to be open before the first quote tells nothing, as it may
    start at a stray quote (`x="cut password=":740261,"`) or end with its line. This
    is sanitize._is_no_assign_val.
    """
    if _diag_quoted_value_ok(content) or _DIAG_PUNCTUATION_VALUE_RE.match(content):
        return True
    if _DIAG_STRING_GAP_RE.match(content) is None:
        return _diag_opens_value(text, key_at, quote_at, opened, memo, end)
    if not any(char.isalnum() for char in content):
        return False
    if _DIAG_COLON_VALUE_RE.match(content) is not None:
        return True
    if text[quote_at] == '"':
        level = _diag_leading_backslashes(text, quote_at) + 1
        level &= -level
        if not opened & level:
            return True
        opened &= level - 1
    elif _diag_starts_line_of_quotes(text, key_at):
        return True
    return _diag_quote_opens(text, quote_at, opened, memo, end)[0] is not False


def _diag_closes_before_secret_key(text: str, stop: int, end: int = -1) -> bool:
    """True when the quote at `stop`, after a secret key, closes a string.

    Only the key of the next secret comes between that quote and the next one,
    which opens a value (`password="abc token="&token="v"`). The first quote
    then opens no value of the key before it. Another word than a plain key right
    after that quote (`token="x_token="v"`) may be a secret instead. `end` is where
    the string ends that the first quote may open, if it may. When that string goes
    on after the next quote, both may be parts of one value
    (`token='password="a" otp="b"'`). This is sanitize._is_closer_before_secret_key.
    """
    m = _DIAG_NEXT_SECRET_KEY_RE.match(text, stop + 1)
    return (
        m is not None
        and end <= m.end()
        and (not _diag_is_word_char(text, stop + 1) or m.start(1) == stop + 1)
        and (
            _diag_quoted_value_ok(text[m.end() : m.end() + 1])
            or _DIAG_PUNCTUATION_START_RE.match(text, m.end()) is not None
        )
    )


def _diag_opens_punctuation_value(
    text: str, lo: int, quote_at: int, run: int
) -> bool:
    """True when the quote at `quote_at`, after `run` backslashes, opens a
    value that starts with punctuation (`'$v'`).

    The same quote then closes the value on its line, or none does and text
    is glued to it (`'$v` in text that was cut). A later quote that opens a
    value of its own (`") g(password="v"`) closes nothing. After a secret key,
    that value may start with spaces or punctuation too (`"&token=":v"`). The
    value before starts at `lo`.
    """
    body = quote_at + 1
    if _DIAG_PUNCTUATION_START_RE.match(text, body) is None:
        return False
    i = body
    while True:
        found = _DIAG_QUOTE_SCAN_RE.search(text, i)
        start = len(text) if found is None else found.start()
        stop = _diag_backslashes_end(text, start)
        char = text[stop : stop + 1]
        if char in ("", "\r", "\n") or (stop > start and char in "rn"):
            # A quote before `)` or `,` closes the value before it instead,
            # when the same quote opened that one.
            before_lo = _diag_leading_backslashes(text, lo - 1)
            return _DIAG_GLUED_TAIL_RE.match(text, body, start) is not None and not (
                text[body] in ",)]}"
                and text[lo - 1] == text[quote_at]
                and (before_lo % 2 == 0 or before_lo == run)
            )
        if char == text[quote_at] and stop - start == run:
            after = text[stop + 1 : stop + 2]
            before = text[start - 1]
            if before not in "=:([{," and not before.isspace():
                return True
            if _diag_quoted_value_ok(after) and after not in ")&|.>":
                return False
            key = _diag_key_before_value(text, body, start)
            return not (
                key is not None
                and _DIAG_SECRET_ENTRY_RE.match(text, key[0]) is not None
                and (
                    _diag_symbol_value_starts(text, stop + 1)
                    if after in tuple(")&|.>")
                    else after in (" ", "\t")
                    or _DIAG_PUNCTUATION_START_RE.match(text, stop + 1)
                )
            )
        i = stop + 1


def _diag_end_of_joined_parts(
    text: str,
    end: int,
    opened: int,
    memo: dict[Any, Any],
    *,
    is_flag: bool = False,
) -> int:
    """Returns where a value ends with what a shell joins to its closing quote before
    `end` (see _diag_next_part). `opened` and `memo` are those of _diag_quotes_pair_up.

    Such a part may take in the value of another entry, whose parts are read in the same
    way. After eight of them, the value ends with its line or with the string around it,
    so any text is read without too deep a recursion. This is
    sanitize._end_of_joined_parts."""
    part = _diag_next_part(text, end, opened, memo)
    if part == -1:
        return end
    depth = memo.get("depth", 0)
    if depth == 8:
        stop = _diag_line_end(text, part, memo.setdefault("line", [0, -1]))
        while (at := text.find('"', part, stop)) != -1:
            unit = _diag_leading_backslashes(text, at) + 1
            unit &= -unit
            if opened & unit:
                return max(end, at + 1 - unit)
            part = at + 1
        return stop
    memo["depth"] = depth + 1
    after = _diag_value_end(text, part, opened, memo, later=True, is_flag=is_flag)
    memo["depth"] = depth
    return max(end, after)


def _diag_end_after_openers(
    text: str,
    lo: int,
    end: int,
    opened: int,
    memo: dict[tuple[int, int, int, bool], bool],
    closed: bool,
    *,
    is_flag: bool = False,
) -> int:
    """Returns where a value after `lo` ends that seems to end before `end`, after a
    quote. That quote opens the value of another entry when a secret key comes
    before it and the quotes after it show that it opens a string
    (`token=" & api_key="a' password="v"`). The value then ends after that one. When
    they do not tell, it ends before the gap ahead of that key. So it does after eight
    such quotes, as the many values of one line must not be read again for each of
    them. `closed` tells whether a quote closes the value, as a shell may join more to
    it then. This is sanitize._end_after_openers."""
    for left in range(8, -1, -1):
        if text[end - 1] not in "'\"":
            break
        start = end - 1 - _diag_leading_backslashes(text, end - 1)
        key = _diag_key_before_value(text, lo, start)
        if key is None or _DIAG_SECRET_ENTRY_RE.match(text, key[0]) is None:
            break
        opens, after, closed_op = _diag_quote_opens(text, end - 1, opened, memo)
        if opens is False:
            break
        if not opens or after <= end or not left:
            gap = _diag_gap_start(text, lo, key[0], False)
            return gap if lo < gap < key[0] else end
        if closed_op and after - end == end - start:
            after = _diag_end_of_joined_parts(
                text, after, opened, memo, is_flag=is_flag
            )
        end, closed = after, closed_op
    if closed:
        end = _diag_end_of_joined_parts(text, end, opened, memo, is_flag=is_flag)
    return _diag_end_with_open_string(text, lo, end, opened, memo, is_flag=is_flag)


def _diag_next_entry(
    text: str,
    lo: int,
    start: int,
    stop: int,
    opened: int,
    memo: dict[tuple[int, int, int, bool], bool],
    *,
    outer: bool = False,
    is_flag: bool = False,
) -> tuple[int, int] | None:
    """Finds the key of the next entry right before a quote.

    A value in quotes starts at `lo`, and a quote that would end it is at
    `stop`, after the backslashes from `start`. When the value of an entry may
    start right after that quote (see _diag_next_value_starts) and `key=` or
    `key:` comes right before it, after whitespace, punctuation such as `,`,
    `&`, or a bracket, a quote, or an escaped line break or tab, the quote opens
    the value of the next entry (`password="abc host="db1"`,
    `api_key=\\'abc"token='xyz'`). The value before it then has no closing quote
    of its own. A single quote may also come after an even run of backslashes, a
    shell escape in a JSON string (`password=\\\\'abc token=\\\\'v\\\\'`), and a
    double quote after an escaped backslash (`token=\\\\"v\\\\"`). After
    a secret key, the value may also start with punctuation, when the other
    quotes on the line show that this one opens it (see _diag_quote_opens), or,
    when they do not tell, the text up to the next one or right after it does
    (see _diag_opens_punctuation_value and _DIAG_AFTER_STRING_RE). With `outer`,
    the quote is a double quote that would close the string around a single-quoted
    value, and after a secret key any character may follow it (`token=\\\\'abc
    password=":v"`): the scan of that key then tells a value from the end of a
    JSON string. A flag with a secret name may have a space before its value
    instead (`token=\\'abc --password 'v'`).

    Returns where the key starts and where the value ends, or None. The value
    ends before the gap ahead of the key, unless that word may be a part of the
    secret. It may be one in text that was cut, as the quote may close the value
    too, when nothing comes before it (`password="b_token="v"`), or when it
    comes after `=` or `:` and is no plain key (`password="a=b_token="v"`). The
    value then ends where that of the next entry does, and so does one that only
    holds a gap (`token=" & password="v"`). Each walk stops at `lo`, and a key
    has at most 64 characters. `opened` and `memo` are those of
    _diag_quotes_pair_up.
    """
    if start - 1 > lo and text[start - 1] in "'\"":
        prev_bs = _diag_leading_backslashes(text, start - 1)
        pair_at = start - 2 - prev_bs
        if not (
            pair_at - prev_bs >= lo
            and text[pair_at] == text[start - 1]
            and _diag_leading_backslashes(text, pair_at) == prev_bs
        ):
            # The quote before this one opens the value, which starts with a quote.
            stop = start = start - 1
            start -= prev_bs
            outer = False
    run = stop - start
    if run > _DIAG_MAX_QUOTE_ESCAPE if text[stop] == "'" else run % 16 == 15:
        # Many levels of JSON write the quote this way.
        return None
    key_pos = start
    while key_pos - 2 >= lo and text[key_pos - 1] in "'\"":
        eq_q = text[key_pos - 1]
        eq_bs = _diag_leading_backslashes(text, key_pos - 1)
        prev_q = key_pos - 2 - eq_bs
        if (
            prev_q - eq_bs < lo
            or text[prev_q] != eq_q
            or _diag_leading_backslashes(text, prev_q) != eq_bs
        ):
            break
        key_pos = prev_q - eq_bs
    if (
        key_pos == start
        and run == 0
        and start - 1 > lo
        and text[start - 1] in "'\""
        and text[start - 1] != text[stop]
        and _diag_leading_backslashes(text, start - 1) == 0
    ):
        key_pos = start - 1
    key = _diag_key_before_value(text, lo, key_pos)
    if key is None:
        return None
    i, key_end = key
    secret = _DIAG_SECRET_ENTRY_RE.match(text, i) is not None
    if not secret and (i >= key_end or text[i] in "0123456789.-"):
        return None
    opens: bool | None = _diag_next_value_starts(text, stop + 1) or None
    if not secret and not opens:
        return None
    string_end = -1
    empty_joined = False
    one = closed = False
    tells: bool | None = None
    if secret and not outer:
        tells, string_end, closed = _diag_quote_opens(text, stop, opened, memo)
        opens = opens or tells
        empty_joined = (
            closed
            and string_end - stop == run + 2
            and _diag_next_part(text, string_end, opened, memo) != -1
        )
        if empty_joined:
            opens = True
        one = opens is None and not closed and (not run or text[stop] == '"')
        if opens is False or (
            opens is None
            and not _diag_opens_punctuation_value(text, lo, stop, run)
            and not (closed and _DIAG_AFTER_STRING_RE.match(text, string_end))
            and not empty_joined
        ):
            return None
    if i <= lo:
        if not opens or string_end == -1:
            return None
        if empty_joined:
            string_end = _diag_end_of_joined_parts(
                text, string_end, opened, memo, is_flag=is_flag
            )
        return i, _diag_end_after_openers(
            text, lo, string_end, opened, memo, closed, is_flag=is_flag
        )
    if not secret:
        gap = _diag_gap_start(text, lo, i, True)
        if _diag_escape_start(text, lo, gap) == gap and _diag_follows_secret_key(
            text, lo, gap
        ):
            # The word is the value of that key, or its start (`token: Zm9v="`).
            return None
    end = i
    if secret and text[i - 1] in "=:":
        # `db:` or `db=` may come right before a secret key.
        plain = _DIAG_PLAIN_KEY_RE.fullmatch(text, i, key_end) is not None
        if plain or string_end != -1:
            end -= 1
            one = one or not plain
    end = _diag_gap_start(text, lo, end, False)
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
            and _DIAG_PLAIN_KEY_RE.fullmatch(text, i, key_end) is None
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
            or _DIAG_AFTER_STRING_RE.match(text, string_end) is not None
        )
        if _diag_closes_before_secret_key(text, stop, string_end if fits else -1):
            return None
    if string_end != -1 and (one or end <= lo):
        if empty_joined:
            string_end = _diag_end_of_joined_parts(
                text, string_end, opened, memo, is_flag=is_flag
            )
        end = _diag_end_after_openers(
            text, lo, string_end, opened, memo, closed, is_flag=is_flag
        )
    return i, end


def _diag_may_open_value(
    text: str,
    quote_at: int,
    opened: int,
    memo: dict[tuple[int, int, int, bool], bool],
) -> bool:
    """True when the quote at `quote_at`, right after a secret key, may open a value:
    the other quotes on the line show it (see _diag_quote_opens), or, when they do
    not tell, what comes after it or after its string does. This is
    sanitize._may_open_value."""
    opens, string_end, closed = _diag_quote_opens(text, quote_at, opened, memo)
    if opens is not None:
        return opens
    run = _diag_leading_backslashes(text, quote_at)
    return _diag_next_value_starts(text, quote_at + 1) or (
        closed
        and (
            _DIAG_AFTER_STRING_RE.match(text, string_end) is not None
            or (
                string_end - quote_at == run + 2
                and _diag_next_part(text, string_end, opened, memo) != -1
            )
        )
    )


def _diag_secret_key_at_end(
    text: str,
    lo: int,
    end: int,
    opened: int,
    memo: dict[tuple[int, int, int, bool], bool],
) -> tuple[int, int, bool] | None:
    """Finds the secret key at the end of a value that is not in quotes, starts at
    `lo`, and stops at `end`, when the value of that key comes next.

    Such a value stops at a space or a quote, so it may take in the key of the
    next entry (`user=x&password='v'`, `user=x&password = v`). It does not when
    the quote closes a string around the value (`"password=x_token="`), or when
    only a space follows (`password=x_token= host=db1`): the value itself may end
    so, as padded Base64 does. After a plain key or flag, the first word after an
    escaped line break, or a word that is the whole value, the value may come after a
    space too (`user=x&token= v`, `user=x&--token v`), but another field is none
    (see _DIAG_NO_VALUE_RE). A word is the whole value when only the key of an entry
    without a value comes before it, as in `auth_token:` before a line with
    `db.password: v`: after a space, or when it ends in a plain key. What comes after
    it is then the value of its key, whatever it looks like (`password: user:v`,
    `password =v`), unless it is the next flag after a flag. So is text on the same
    line after a plain key that is such a first word.

    Returns where the value ends before the gap ahead of that key, where the
    value of the key starts, and whether the key is certain: a plain one such as
    `password` or `--token`. Any other one (`x_token`) may be a part of the value.
    One `=` or `:` may end the gap (`db:password='v'`). A key has at most 64
    characters. `opened` and `memo` are those of _diag_quotes_pair_up. This is
    sanitize._secret_key_at_end, where an escaped line break always ends the value
    before such a word.
    """
    sep = end
    while sep > lo and text[sep - 1] == "\\":
        sep -= 1
    while (start := _diag_escape_start(text, lo, sep)) != sep:
        sep = start
    glued = sep > lo and text[sep - 1] in "=:"
    key_end = sep - 1 if glued else end
    key = key_end
    floor = max(lo, key_end - 64)
    while key > floor and text[key - 1] in _DIAG_KEY_CHARS:
        key -= 1
    if key < key_end and text[key] in "rnt" and text[key - 1] == "\\":
        key += 1
    if _DIAG_SECRET_ENTRY_RE.match(text, key) is None:
        return None
    plain = _DIAG_PLAIN_KEY_RE.fullmatch(text, key, key_end) is not None
    # The other pattern of secret keys finds the `password` in `db.password` too.
    own = _DIAG_OWN_KEY_RE.fullmatch(text, key, key_end) is not None
    whole = (own or _diag_is_after_space(text, key)) and (
        _DIAG_VALUE_SPACE_RE.fullmatch(text, lo, key) is not None
    )
    if glued or text.startswith("--", key):
        # A flag needs a space before its value.
        start = _DIAG_VALUE_SPACE_RE.match(text, end).end()
        first = _diag_escape_start(text, lo, key) != key
        if whole:
            first = True
            while text[start : start + 1].isspace():
                start += 1
        spaced = start > end
        if not ((plain or first) if spaced else glued):
            return None
        if not spaced:
            # The value holds the backslashes before a quote that a shell escapes.
            start -= _diag_leading_backslashes(text, end)
        quote_at = _diag_backslashes_end(text, start)
        if text[quote_at : quote_at + 1] in ("'", '"'):
            if not _diag_may_open_value(text, quote_at, opened, memo) and (
                not whole
                or not (own and _DIAG_AFTER_STRING_RE.match(text, quote_at + 1) is None)
                and _diag_quote_opens(text, quote_at, opened, memo)[0] is False
            ):
                return None
        elif _DIAG_MARKER_RE.match(text, start) is None:
            no_value = _DIAG_NO_VALUE_RE
            if (
                whole
                or (first and plain and _DIAG_BREAK_RE.search(text, end, start) is None)
            ) and (glued or text[start : start + 1] != "-"):
                no_value = _DIAG_LONE_SIGN_RE
            if not spaced or no_value.match(text, start) is not None:
                return None
    else:
        found = (_DIAG_LONE_SEPARATOR_RE if whole else _DIAG_KEY_SEPARATOR_RE).match(
            text, end
        )
        if found is None:
            return None
        start = found.end()
    gap = key
    if key > lo:
        gap = _diag_gap_start(text, lo, key - (text[key - 1] in "=:"), False)
        if gap == key:
            return None
    return gap, start, plain


def _diag_quote_closes(run: int, depth: int) -> bool:
    """True when `run` backslashes and a quote close a value in quotes.

    The value's opening quote had `depth` backslashes before it. Each level
    of JSON string around the value doubles the backslashes, so the closing
    quote has the same `depth` backslashes, after any number of escaped
    backslashes that end the value itself.
    """
    return run >= depth and (run - depth) % (2 * depth + 2) == 0


def _diag_open_levels(text: str, levels: list[int], target: int) -> int:
    """Returns which double-quoted strings are open at `target`.

    Bit `d + 1` is set while a string whose quotes have `d` backslashes
    before them is open: 0 in plain text or JSON, 1 for JSON in a JSON
    string, then 3 and 7. A double quote after `r` backslashes is at the
    level whose bit is the lowest set bit of `r + 1`, as the other
    backslashes are escaped ones. When that level is open, the quote closes
    it and every deeper one; else it opens it, so escaped JSON with no quote
    around it counts too. A raw line break closes them all, as a JSON string
    never holds one, and an escaped one closes those that JSON strings around the
    line hold. Single quotes do not count. `levels` keeps the position
    and bits of the last call, so calls with targets in order read each
    character once; any other call reads from the start of the line and
    leaves `levels` as it is. This is sanitize._open_dq_levels.
    """
    keep = levels[0] <= target
    if keep:
        pos, opened = levels[0], levels[1]
    else:
        pos = max(text.rfind("\n", 0, target), text.rfind("\r", 0, target))
        pos += 1
        opened = 0
    while True:
        found = _DIAG_DQ_OR_BREAK_RE.search(text, pos, target)
        if found is None:
            break
        at = found.start()
        pos = at + 1
        if text[at] in "\r\n":
            opened = 0
            continue
        run = _diag_leading_backslashes(text, at)
        if text[at] != '"':
            opened &= 2 * (run & -run) - 1
            continue
        bit = run + 1 & -(run + 1)
        if bit <= 8:
            opened = opened & (bit - 1) if opened & bit else opened | bit
    if keep:
        levels[0] = target
        levels[1] = opened
    return opened


# The space between two parts of JSON, also when the JSON is a string itself.
_DIAG_JSON_SPACE = r"(?:\s|\\+[nrt])*"
_DIAG_JSON_NUM = r"-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?"
# The quote that ends a string of JSON, and what comes after it.
_DIAG_JSON_STRING_END_RE = re.compile(
    rf'"{_DIAG_JSON_SPACE}(?:[}}\]](?={_DIAG_JSON_SPACE}(?:[,}}\]]|\\*"|\Z)'
    r"|[ \t]*[\r\n])"
    rf'|,{_DIAG_JSON_SPACE}(?:\\*"|[{{\[]'
    rf"|(?:{_DIAG_JSON_NUM}|true|false|null)"
    rf'(?={_DIAG_JSON_SPACE}(?:[}}\]](?:{_DIAG_JSON_SPACE}(?:[,}}\]]|\Z)|[ \t]*[\r\n]|{_DIAG_JSON_SPACE}(\\*)(?="))'
    rf'|,(?={_DIAG_JSON_SPACE}(?:\\*"|[{{\[]|(?:{_DIAG_JSON_NUM}|true|false|null)'
    rf"(?={_DIAG_JSON_SPACE}(?:[,}}\]]|\Z)|[ \t]*[\r\n])))|\Z)))|\Z)"
)
_DIAG_CUT_JSON_NUM_END_RE = re.compile(
    rf'"{_DIAG_JSON_SPACE},{_DIAG_JSON_SPACE}'
    r"-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?(?=\s|\\+[nrt])"
)
# What comes after the next string, and what comes before a string.
_DIAG_AFTER_JSON_STRING_RE = re.compile(rf"{_DIAG_JSON_SPACE}[,:}}\]]")
_DIAG_BEFORE_JSON_STRING_RE = re.compile(rf'(?:\A|[\[{{,:"]){_DIAG_JSON_SPACE}\Z')


def _diag_match_json_string_end(text: str, quote_at: int) -> re.Match[str] | None:
    """Matches _DIAG_JSON_STRING_END_RE at `quote_at`, requiring any quote after a
    numeric closing bracket to have fewer leading backslashes than `quote_at`.
    This is sanitize._match_json_string_end."""
    m = _DIAG_JSON_STRING_END_RE.match(text, quote_at)
    if m is not None and m.group(1) is not None:
        if len(m.group(1)) >= _diag_leading_backslashes(text, quote_at):
            return None
    return m


def _diag_ends_json_string(text: str, quote_at: int, unit: int) -> bool:
    """True when the double quote at `quote_at` ends a string of JSON whose quotes have
    `unit - 1` backslashes. A string after it must end too, before more of that JSON.
    Otherwise the text is in a value, as in `5" token='abc", "def'`. Instead, the
    string around it may end right after it. This is sanitize._ends_json_string."""
    after = _diag_match_json_string_end(text, quote_at)
    if after is None:
        outer_at = _diag_backslashes_end(text, quote_at + 1)
        return outer_at - quote_at < unit and text.startswith('"', outer_at)
    if after.end() == quote_at + 1 or text[after.end() - 1] != '"':
        return True
    at = text.find('"', after.end())
    while at != -1:
        run = _diag_leading_backslashes(text, at) + 1
        if run & -run <= unit:
            return (
                run & -run == unit
                and _DIAG_AFTER_JSON_STRING_RE.match(text, at + 1) is not None
            )
        at = text.find('"', at + 1)
    return False


def _diag_unquoted_dq_open_at(
    text: str, pos: int, unit: int, memo: dict[Any, Any] | None = None
) -> int:
    """Returns the start index of the open double quote of `unit` before `pos` on its
    line outside closed single-quoted spans, or -1 if none is open."""
    key = ("_dq", unit)
    st = _diag_nearest_state(memo, key, pos) if memo is not None else None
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
                start = at - _diag_leading_backslashes(text, at)
                run = at - start + 1
                if run & -run == unit:
                    return start
                at = text.rfind('"', line_start, start)
            return -1
        cur = line_start
        dq_open_at = -1
        pend_sq_end = -1
        no_sq_until = -1
    while (found := _DIAG_QUOTE_EVENT_RE.search(text, cur, pos)) is not None:
        start, cur = found.span()
        char = text[cur - 1]
        if char in "\r\n":
            line_start = cur
            dq_open_at = -1
            pend_sq_end = -1
            no_sq_until = -1
            continue
        run = cur - 1 - start
        if char in "rn":
            if run and (run & -run) < unit:
                dq_open_at = -1
                pend_sq_end = -1
            continue
        if char == '"':
            q_unit = (run + 1) & -(run + 1)
            if q_unit < unit:
                dq_open_at = -1
            elif q_unit == unit:
                dq_open_at = start if dq_open_at == -1 else -1
        elif (
            char == "'"
            and dq_open_at == -1
            and start >= no_sq_until
            and not (run & unit)
            and _diag_quote_may_open(text, start)
        ):
            sq_cur = cur
            while (m2 := _DIAG_QUOTE_EVENT_RE.search(text, sq_cur)) is not None:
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
                if c2 == '"' and ((r2 + 1) & -(r2 + 1)) < unit:
                    no_sq_until = s2
                    break
                if c2 == "'" and not (r2 & unit):
                    if sq_cur <= pos:
                        cur = sq_cur
                        break
                    if memo is not None:
                        state = line_start, start, -1, sq_cur, no_sq_until
                        _diag_save_state(memo, key, start, state)
                    return -1
            else:
                no_sq_until = len(text)
    if memo is not None:
        # The next call reads a quote at `pos` with the backslashes before it.
        pos -= _diag_leading_backslashes(text, pos)
        state = line_start, pos, dq_open_at, pend_sq_end, no_sq_until
        _diag_save_state(memo, key, pos, state)
    return dq_open_at


def _diag_starts_json_string(
    text: str, pos: int, unit: int, memo: dict[Any, Any] | None = None
) -> bool:
    """True when the string around `pos` starts where JSON has a string, and not after a
    word (`5" x`) or in a call (`run("x`). It is the last one whose quote has `unit - 1`
    backslashes, ignoring quotes inside closed single-quoted spans on its line. This is
    sanitize._starts_json_string."""
    dq_open_at = _diag_unquoted_dq_open_at(text, pos, unit, memo)
    if dq_open_at == -1:
        return False
    before = text[max(0, dq_open_at - 64) : dq_open_at]
    return _DIAG_BEFORE_JSON_STRING_RE.search(before) is not None


def _diag_double_quote_level(run: int, depth: int, opened: int) -> int:
    """Returns how many of `run` backslashes a double quote needs to end a
    value that opened with a single quote after `depth` backslashes, or -1
    when the quote does not end it.

    JSON never escapes a single quote, so an even `depth` comes from the
    text in a JSON string (a shell escape, `key=\\'v`), and each string
    around the value doubles it. `depth` is thus a multiple of 2, 4, or 8
    when the value may sit one, two, or three strings deep, and the double
    quote that closes any of those strings, after 0, 1, or 3 backslashes,
    ends the value. With no backslashes the value may sit in plain text,
    where `\\"` is part of it (`echo password='a \\"b\\" c'`), so only a
    double quote that closes the outermost string ends it. Either way, the
    quote ends the value only when that string is open around it: bit
    `outer + 1` of `opened` is set for an open string whose quotes have
    `outer` backslashes (see _diag_open_levels). Any other double quote, as
    in plain text (`echo password='a "b" c'`), is part of the value. No
    double quote ends a value whose `depth` is odd. The other backslashes
    before the quote are escaped ones in the value.
    """
    if depth % 2:
        return -1
    for outer in (0, 1, 3, 7) if depth else (0,):
        if (
            opened & (outer + 1)
            and depth % (2 * outer + 2) == 0
            and _diag_quote_closes(run, outer)
        ):
            return outer
    return -1


def _diag_quote_end(
    text: str,
    pos: int,
    quote: str,
    depth: int,
    opened: int,
    memo: dict[tuple[int, int, int, bool], bool],
    *,
    is_flag: bool = False,
) -> tuple[int, int, bool | None]:
    """Finds where a secret value in quotes ends.

    The value opened with `quote` after `depth` backslashes, and its text
    starts at `pos`. Returns `(event, end, closed)`. When the value's own
    closing quote comes first, `closed` is True and `end` is just past that
    quote. Otherwise `closed` is False and `end` is where the value stops:
    at a raw line break; at an escaped line break with no more backslashes
    than the opening quote, which ends the JSON string around the value,
    unless the text after it is glued to the value (see
    _diag_word_follows_break); at a quote that closes a string around the
    value, after any backslashes that the quote does not need, which are
    escaped ones in the value; or, for a single quote, at a double quote
    that closes a JSON string open around it, as `opened` tells (see
    _diag_double_quote_level). A quote that would close the value or the
    string around it but opens the value of the next entry instead (see
    _diag_next_entry) does not close it: the value ends before the gap
    ahead of that entry's key, and `closed` is None. `event` is where that
    quote, stop, or key starts, and no other one comes between `pos` and
    `event`. `opened` and `memo` are those of _diag_quotes_pair_up.
    """
    n = len(text)
    i = pos
    # Backslashes before a quote in plain single quotes escape an apostrophe.
    plain = quote == "'" and not depth
    escaped = False
    passed = 0
    if quote == '"':
        # A string that seems to be open at the level of this quote is not.
        opened &= (depth + 1 & -(depth + 1)) - 1
    while True:
        found = _DIAG_QUOTE_SCAN_RE.search(text, i)
        if found is None:
            return n, n, False
        start = found.start()
        stop = _diag_backslashes_end(text, start)
        if stop >= n:
            return n, n, False
        run = stop - start
        char = text[stop]
        if char in "\r\n":
            return start, start, False
        if char == quote:
            if _diag_quote_closes(run, depth):
                entry = _diag_next_entry(
                    text,
                    pos,
                    stop if plain else start,
                    stop,
                    opened,
                    memo,
                    is_flag=is_flag,
                )
                if entry is not None:
                    return entry[0], entry[1], None
                return start, stop + 1, True
            if plain and not escaped:
                escaped = True
                closer = _diag_closing_quote_after(
                    text, stop + 1, run & -run, False, opened, memo
                )
                if closer is not None and text[closer[0] - 1] != '"':
                    return closer[0], closer[1], True
            for outer in (0, 1, 3, 7, 15, 31):
                if outer < depth and _diag_quote_closes(run, outer):
                    entry = _diag_next_entry(
                        text, pos, start, stop, opened, memo, is_flag=is_flag
                    )
                    if entry is not None:
                        return entry[0], entry[1], None
                    return start, stop - outer, False
        elif char in "rn" and 1 <= run <= depth:
            if not _diag_word_follows_break(text, stop + 1):
                return start, start, False
            # The glued text is part of the value, and so is the rest of
            # the break before it.
            i = _diag_break_end(text, stop + 1)
            continue
        elif char == '"' and quote == "'":
            outer = _diag_double_quote_level(run, depth, opened)
            unit = run + 1 & -(run + 1)
            if outer == -1 and plain and opened & unit & ~passed:
                # The first one in a string of JSON in JSON, before more of that JSON.
                if _diag_ends_json_string(
                    text, stop, unit
                ) and _diag_starts_json_string(text, pos - 1, unit, memo):
                    outer = unit - 1
            elif plain and outer != -1:
                if _diag_unquoted_dq_open_at(text, pos - 1, unit, memo) == -1:
                    outer = -1
            passed |= unit
            # No word comes right after the end of a string.
            if outer != -1 and not _diag_is_word_char(text, stop + 1):
                entry = _diag_next_entry(
                    text,
                    pos,
                    start,
                    stop,
                    opened,
                    memo,
                    outer=True,
                    is_flag=is_flag,
                )
                if entry is not None:
                    return entry[0], entry[1], None
                return start, stop - outer, False
        i = stop + 1


def _diag_break_end(text: str, pos: int) -> int:
    """Returns where the text after an escaped line break or tab starts.

    `pos` is right after the `r`, `n`, or `t` of the break. More escaped
    line breaks right after it are part of the same break (`\\r\\n` or
    `\\n\\n`), and so are escaped tabs that indent the next line
    (`\\n\\t`). Tabs after a tab alone are not, as they may hold an empty
    column of tab-separated values (`\\t\\t`).
    """
    end = _DIAG_LINE_BREAKS_RE.match(text, pos).end()
    if end > pos or text[pos - 1] in "rn":
        end = _DIAG_INDENT_RE.match(text, end).end()
    return end


def _diag_word_follows_break(text: str, pos: int) -> bool:
    """True when the text at `pos`, after an escaped line break or tab in a
    secret value, is glued to the value.

    The text is checked after the whole break, so a CRLF, a blank line, or
    an indent counts as one break (see _diag_break_end). Glued text is a
    word that ends the text or runs into a quote, `,`, `;`, `}`, or a
    backslash (`[REDACTED]\\nsecret_999:`). A word before a space starts
    the next line (`\\nhost: ok`), and so does text that does not start
    with a letter, a digit, or `_` (`\\n- item`, `\\n# note`, `\\n{`, or
    `\\n\\"host\\"`). A secret key there starts a value of its own
    (`\\npassword=v`), and so does a word that ends with `=` or `:` before
    a quote that opens a value (`\\nhost=\\"db1\\"`) or before a redaction
    marker (`\\nSECRET_KEY=[REDACTED]`), so a second pass keeps an entry that
    the first one masked.
    """
    pos = _diag_break_end(text, pos)
    word = _DIAG_WORD_RE.match(text, pos)
    if word is None or _DIAG_SECRET_PATTERNS[7].match(text, pos) is not None:
        return False
    end = word.end()
    entry = _DIAG_SECRET_ENTRY_RE.match(text, pos)
    marker = text.find("[REDACTED", pos, end)
    if marker > pos and text[marker - 1] in "=:":
        return False
    if end >= len(text):
        return True
    if text[end - 1] in "=:":
        quote_at = _diag_backslashes_end(text, end)
        if _diag_quote_may_start_value(text, quote_at, entry is not None):
            return False
    return not text[end].isspace()


def _diag_quote_may_start_value(text: str, quote_at: int, secret: bool) -> bool:
    """True when a quote at `quote_at`, after `key=`, may open a value. The value of
    a `secret` key may start with punctuation too. Another quote closes a string
    that ends in that key (`"x_token=", "b": 1`)."""
    return text[quote_at : quote_at + 1] in ("'", '"') and (
        _diag_quoted_value_ok(text[quote_at + 1 : quote_at + 2])
        or (
            secret
            and _DIAG_PUNCTUATION_START_RE.match(text, quote_at + 1) is not None
        )
    )


def _diag_bare_entry_starts(text: str, pos: int) -> bool:
    """True when an entry with a secret key starts at `pos` and a value that
    is not in quotes and goes on there would take only its key.

    Such a value ends at a space or a quote, so it leaves the value of
    `password="v"`, `password = v`, and `--password v` bare. It takes
    `password=v` whole. A redaction marker counts as a value in quotes, so a
    second pass keeps the entry that the first one kept. A word such as `x_token`
    may be a part of the value before a space, or before a quote that closes a
    string.
    """
    entry = _DIAG_SECRET_ENTRY_RE.match(text, pos)
    if entry is None:
        return False
    start = _diag_value_start(text, entry.end())
    if entry.group(1) is None or _DIAG_MARKER_RE.match(text, start) is not None:
        return True
    quote_at = _diag_backslashes_end(text, start)
    spaced = start - entry.end(1) > 1
    if text[pos : entry.start(1)].endswith(("_", ":")):
        return not spaced and _diag_quote_may_start_value(text, quote_at, True)
    return spaced or text[quote_at : quote_at + 1] in ("'", '"')


def _scan_diag_plain_value(text: str, pos: int) -> int:
    """Returns where a secret value that is not in quotes ends.

    The value ends at a space, a quote, `,`, `;`, or `}`. An even run of
    backslashes is part of it, unless it starts a line break or tab of JSON
    in JSON (`\\\\n`) before an entry that would be left without its key
    (see _diag_bare_entry_starts). So is the character after an odd run,
    except an escaped quote or space, which ends the value before the run.
    So does an escaped line break or tab, unless the text after it is glued
    to the value (see _diag_word_follows_break). An odd run at the end of
    the text is part of the value.
    """
    n = len(text)
    i = pos
    nested_end = 0
    while True:
        found = _DIAG_PLAIN_STOP_RE.search(text, i)
        if found is None:
            return n
        start = found.start()
        if text[start] != "\\":
            return start
        stop = _diag_backslashes_end(text, start)
        if (stop - start) % 2 == 0 or stop >= n:
            if nested_end <= stop < n and text[stop] in "rnt":
                # The whole break is read once. When the value starts with it, a
                # word such as `x_token` after it may be a part of the value.
                nested_end = _diag_break_end(text, stop + 1)
                if (
                    start > pos
                    or _DIAG_SECRET_PATTERNS[7].match(text, nested_end) is not None
                ) and _diag_bare_entry_starts(text, nested_end):
                    return start
            i = stop
            continue
        char = text[stop]
        if char in "'\"" or char.isspace():
            return start
        if char in "rnt":
            if not _diag_word_follows_break(text, stop + 1):
                return start
            i = _diag_break_end(text, stop + 1)
            continue
        i = stop + 1


def _diag_bracket_cut(value: str) -> int:
    """Returns where the closing brackets at the end of `value` that the
    value never opened start; they belong to the text around it."""
    closes = {")": value.count(")"), "]": value.count("]")}
    opens = {"(": value.count("("), "[": value.count("[")}
    end = len(value)
    while end > 0:
        closer = value[end - 1]
        opener = _DIAG_BRACKET_PAIRS.get(closer)
        if opener is None or closes[closer] <= opens[opener]:
            break
        closes[closer] -= 1
        end -= 1
    return end


def _diag_quoted_value_ok(content: str) -> bool:
    """True when the text of a value in quotes may be a secret value."""
    return bool(content) and not (
        content[0].isspace() or content[0] in _DIAG_QUOTED_BAD_START
    )


def _diag_entry_follows(text: str, pos: int) -> bool:
    """True when the next entry comes right after a marker that ends at
    `pos`.

    The entry is a gap, `key=` or `key:`, and then a quote that could open a
    value (see _diag_quoted_value_ok) or a marker
    (`[REDACTED]&host=\\'db1\\'`, `[REDACTED])token=[REDACTED]`). After a
    plain secret key, any double quote could (`[REDACTED]&token=":v"`), but
    `x_token` may be a part of the value (`[REDACTED]\\nx_token=", "b": 1`). As in
    _diag_next_entry, a single quote may come after an even run of
    backslashes (`[REDACTED]&token=\\\\'[REDACTED]\\\\'`). A first pass ends a
    value before such an entry when its value starts as _diag_next_entry
    needs, so a second pass keeps the marker as the whole value.
    """
    entry = _DIAG_ENTRY_RE.match(text, pos)
    if entry is None:
        return False
    rest = entry.end()
    quote_at = _diag_backslashes_end(text, rest)
    if quote_at < len(text) and text[quote_at] in "'\"":
        run = quote_at - rest
        shell = text[quote_at] == "'" and (
            run % 2 == 0 and 0 < run <= _DIAG_MAX_QUOTE_ESCAPE
        )
        key = entry.start(1)
        return (run in (0, 1, 3, 7) or shell) and (
            _diag_quote_may_start_value(
                text,
                quote_at,
                key != -1 and _DIAG_SECRET_ENTRY_RE.match(text, key) is not None,
            )
            or (
                text[quote_at] == '"'
                and (key == -1 or _DIAG_SECRET_PATTERNS[7].match(text, key) is not None)
            )
        )
    return _DIAG_MARKER_RE.match(text, rest) is not None


def _diag_escape_letter_in_secret(text: str, pos: int, run: int) -> int:
    """Returns where the `r`, `n`, or `t` of an escape at `pos` is when the
    escape is part of a secret in quotes that `run` backslashes escape, or -1.
    This is sanitize._escape_letter_in_secret."""
    after = _diag_backslashes_end(text, pos)
    count = after - pos
    if not count or count % run or text[after : after + 1] not in ("r", "n", "t"):
        return -1
    if count == run:
        if not _diag_word_follows_break(text, after + 1):
            return -1
        nxt = after
        while text[nxt : nxt + 1] in ("r", "n", "t"):
            after = nxt
            nxt = _diag_backslashes_end(text, after + 1)
            if nxt == after + 1 or (nxt - after - 1) % run:
                break
    return after


def _diag_follows_secret_key(text: str, lo: int, pos: int) -> bool:
    """True when a secret key after `lo` comes right before `pos`. This is
    sanitize._follows_secret_key."""
    key = _diag_key_before_value(text, lo, pos)
    return key is not None and _DIAG_SECRET_ENTRY_RE.match(text, key[0]) is not None


def _diag_next_plain_quote(
    text: str, lo: int, unit: int, opened: int
) -> tuple[int, int, bool]:
    """Finds the first single quote after `lo` that _diag_closing_quote_after may
    take. Returns where it starts and ends. When the line or the string around the
    value ends first, that is where the search stopped, and -1. The last item tells
    whether a double quote that no word holds comes before it. This is
    sanitize._next_plain_quote."""
    at = lo
    loose = False
    break_end = -1
    while (found := _DIAG_QUOTE_EVENT_RE.search(text, at)) is not None:
        start, at = found.span()
        run = at - 1 - start
        char = text[at - 1]
        if char == '"':
            word_after = _diag_is_word_char(text, at)
            if _diag_is_outer_quote(run, unit, opened) and not word_after:
                return start, -1, loose
            if not word_after or not _diag_is_word_char(text, start - 1):
                loose = True
        elif char != "'":
            if char in "\r\n":
                return start, -1, loose
            if at > break_end and _diag_word_follows_break(text, at):
                # The secret goes on after the line break, unless a key comes there.
                at = _diag_break_end(text, at)
                if text[_DIAG_WORD_RE.match(text, at).end() - 1] in "=:":
                    return start, -1, loose
            elif run % unit:
                return start, -1, loose
            elif at > break_end:
                break_end = _diag_break_end(text, at)
        elif not run & unit:
            return start, at, loose
    return len(text), -1, loose


def _diag_closing_quote_after(
    text: str,
    lo: int,
    unit: int,
    glued: bool,
    opened: int,
    memo: dict[tuple[int, int, int, bool], bool],
) -> tuple[int, int] | None:
    """Finds the quote that closes a value in plain single quotes after an
    apostrophe in it that `unit` backslashes escape and that ends at `lo`.

    `glued` tells that the text there is glued to the apostrophe, and `opened` and
    `memo` are those of _diag_quotes_pair_up. Returns where the quote starts, with
    the backslashes before it, and where it ends, or None. As it is no later than
    the quote that opens the next such value, a line is read once for all of them.
    This is sanitize._closing_quote_after.
    """
    start, at, loose = _diag_next_plain_quote(text, lo, unit, opened)
    if at == -1:
        return None
    if glued and not loose and not _diag_quote_may_open(text, start):
        return start, at
    if _DIAG_NOT_AFTER_STRING_RE.match(text, at) is not None:
        return None
    closes = _diag_quotes_pair_up(text, at, unit, opened, False, memo)
    # No string comes right after the one that the apostrophe ends.
    ended = text[_diag_backslashes_end(text, lo)] != '"' and _diag_quotes_pair_up(
        text, lo, unit, opened, True, memo
    )
    if closes == ended:
        after = _DIAG_AFTER_STRING_RE.match(text, at)
        closes = after is not None and not _diag_follows_secret_key(text, lo, start)
    return (start, at) if closes else None


def _diag_secret_end_before_key(text: str, lo: int, pos: int) -> int:
    """Returns where a secret ends before a key at `pos`, no earlier than `lo`.
    This is sanitize._secret_end_before_key."""
    end = pos
    while end > lo and text[end - 1] in "&|<>":
        end -= 1
    if end < pos:
        return end
    while end > lo:
        if (start := _diag_escape_start(text, lo, end)) != end:
            end = start
        elif text[end - 1].isalnum() or text[end - 1] in "_$":
            break
        else:
            end -= 1
    return end


def _diag_apostrophe_tail_end(
    text: str,
    lo: int,
    end: int,
    opened: int,
    memo: dict[tuple[int, int, int, bool], bool],
    *,
    is_flag: bool = False,
) -> int:
    """Returns where the text ends that may belong to a value in plain single
    quotes after an escaped apostrophe, or `end` when none may.

    The value starts at `lo`, `end` is right after a quote in it, and `opened`
    and `memo` are those of _diag_quotes_pair_up. This is
    sanitize._apostrophe_tail_end for one pass: the text that it takes in is not
    scanned for other secrets, so without a closing quote it also ends before
    the key of the next secret.
    """
    quote_at = end - 1
    run_start = quote_at
    while run_start > lo and text[run_start - 1] == "\\":
        run_start -= 1
    run = quote_at - run_start
    if not run or end >= len(text):
        return end
    # In JSON, the backslashes double at each level, so the lowest bit of the run
    # is the part that escapes the quote. The rest are backslashes of the secret.
    run &= -run
    if (
        run > 1 << opened.bit_length()
        and not _diag_is_word_char(text, end)
        and not _diag_follows_secret_key(text, lo, run_start)
    ):
        # Fewer strings are open around the value, so these backslashes are all part
        # of it (`'abc\\'` in Python source).
        return end
    glued = not text[end].isspace() and text[end] not in ",;)}]"
    body = max(end, _diag_escape_letter_in_secret(text, end, run))
    closer = _diag_closing_quote_after(text, end, run, glued, opened, memo)
    if closer is not None:
        start, tail = closer
        if text[start - 1] == '"':
            # Both quotes stay, as after a word that ends there.
            tail = start - 1
            while text[tail - 1] == "\\":
                tail -= 1
        return tail
    if not glued:
        bracket = _DIAG_BRACKET_TAIL_RE.match(text, end)
        if bracket is None:
            return end
        tail = bracket.end()
        after = _diag_backslashes_end(text, tail)
        return after - (after - tail) % (2 * run)
    word = _DIAG_APOSTROPHE_WORD_RE.match(text, body)
    if word is None:
        return end
    while (after := _diag_escape_letter_in_secret(text, word.end(1), run)) != -1:
        word = _DIAG_APOSTROPHE_WORD_RE.match(text, after)
    tail = word.end(1)
    more = text[tail : tail + 1].isspace()
    # Backslashes after the word belong to the secret, but not one that escapes a
    # quote.
    after = _diag_backslashes_end(text, tail)
    if text[after : after + 1].isspace():
        tail = after
    else:
        tail = after - (after - tail) % (2 * run)
        more = more or text[tail : tail + 1] == "'"
    more = more and text.find('"', body, tail) == text.find("'", body, tail) == -1
    found = (_DIAG_COMMAND_END_RE if more else _DIAG_WORD_END_RE).search(
        text, end, word.end() + 80
    )
    if found is not None and found.start() < tail:
        tail = found.start()
    if is_flag and run > 1 << opened.bit_length():
        op_m = _DIAG_JOINED_FLAG_OP_RE.search(text, end, tail)
        if op_m is not None:
            tail = op_m.start()
    found = _DIAG_TAIL_KEY_RE.search(text, end, word.end())
    if found is None:
        return tail
    key = found.start()
    while key > body and not found.group(2) and text[key - 1] in _DIAG_KEY_CHARS:
        key -= 1
    if key == body and found.group().rstrip().endswith(":"):
        # The secret may run up to the last part of the name (`x.token:`).
        key = found.start()
    return min(tail, _diag_secret_end_before_key(text, end, key))


def _diag_end_around_strings(text: str, quote_at: int, opened: int) -> int:
    """Returns where the string that the quote at `quote_at` opens ends, or -1. It may
    hold strings in the other kind of quotes, and a quote of the first kind closes
    nothing in those (`' password="it's"'`). It does not end after a string of JSON
    around it, and `opened` tells which ones there are. This is
    sanitize._end_around_strings."""
    first = text[quote_at]
    run = _diag_leading_backslashes(text, quote_at)
    unit = 1
    if first == '"':
        unit = run + 1 & -(run + 1)
        opened &= unit - 1
    pos = quote_at + 1
    inner = -1
    while (found := _DIAG_QUOTE_EVENT_RE.search(text, pos)) is not None:
        start, pos = found.span()
        char = text[pos - 1]
        if char in "\r\n":
            break
        if char in "rn":
            continue
        level = pos - 1 - start
        if char == '"':
            level = (level + 1 & -(level + 1)) - 1
            if opened & (level + 1) and _diag_match_json_string_end(text, pos - 1):
                return -1
            if first != '"' and inner == -1:
                unit = level + 1
        elif not level & unit:
            level = 0
        if char != first and inner == -1:
            inner = level
            continue
        goal = inner
        if char == first:
            goal = unit - 1 if char == '"' else run if run & unit else 0
        if level < goal:
            return -1
        if level == goal:
            if char != first:
                inner = -1
            elif inner == -1:
                return pos
    return -1


# The key or flag of a pair that a value in quotes holds, a pair without quotes that
# comes after another one, a line break before a pair whose value is in quotes, and what
# comes after a string that is an item of a list or an object. These are
# sanitize._PAIR_KEY, _PAIR_KEY_END_RE, _PLAIN_PAIR_RE, _WRAPPED_PAIR_RE, and
# _NEXT_ITEM_RE.
_DIAG_PAIR_KEY = (
    r"(?:(?:\\*['\"])?[A-Za-z0-9_.-]{1,64}(?:\\*['\"])?[ \t]*([:=])[ \t]*"
    r"|--[A-Za-z0-9][A-Za-z0-9_-]{0,63}[ \t]+)"
)
_DIAG_PAIR_KEY_END_RE = re.compile(rf"{_DIAG_PAIR_KEY}\Z")
_DIAG_PLAIN_PAIR_RE = re.compile(rf"[ \t,;&]+{_DIAG_PAIR_KEY}[^\s'\",;&\\]+")
_DIAG_WRAPPED_PAIR_RE = re.compile(
    r"[ \t,;&]*(?:\r?\n|(?:\\+r)?\\+n)(?:[ \t]|\\+t)*"
    rf"(?={_DIAG_PAIR_KEY}\\*(['\"]))"
)
_DIAG_NEXT_ITEM_RE = re.compile(
    rf"{_DIAG_JSON_SPACE}(?:[}}\])](?={_DIAG_JSON_SPACE}(?:[,}}\])]|\\*['\"]|\Z)"
    r"|[ \t]*[\r\n])"
    rf"|,{_DIAG_JSON_SPACE}"
    r"(?:\\*['\"]|[{\[(]|-?[0-9]|(?i:true|false|null|none)\b)|\Z)"
)


def _diag_line_end(text: str, pos: int, line: list[int]) -> int:
    """Returns where the line at `pos` ends. `line` keeps the start and the end of the
    last search, so calls for the same line read it once. This is
    sanitize._line_stop_cached."""
    if not line[0] <= pos <= line[1]:
        found = _DIAG_LINE_BREAK_RE.search(text, pos)
        line[:] = pos, len(text) if found is None else found.start()
    return line[1]


def _diag_end_around_pairs(
    text: str,
    quote_at: int,
    end: int,
    opened: int,
    line: list[int],
    memo: dict[tuple[int, int, int, bool], bool],
) -> int:
    """Returns where the value of `credentials` ends that the quote at `quote_at` opens
    and that seems to end at `end`, when it holds pairs with values in the other kind of
    quotes.

    A quote of the first kind in such a value is an apostrophe
    (`'password="it's abc" otp="def"'`), unless the next item of a list comes after it
    or it leaves pairs of quotes for other strings. The first one after such a value ends
    all of them. In text that was cut, none may come. The value of `credentials` then ends
    after its last pair, or, when that one has no closing quote, with its line or with
    the string of JSON around it. A pair without quotes, or one on the next line, counts
    only with the separator of the pair before it. `opened` tells which strings are open
    around the value (see _diag_open_levels), `line` is that of _diag_line_end, and `memo` that of
    _diag_quotes_pair_up. This is sanitize._end_around_pairs."""
    first = text[quote_at]
    run = _diag_leading_backslashes(text, quote_at)
    unit = 1 << opened.bit_length()
    # The level of the double quotes in this text, once one is known.
    level = (run + 1 & -(run + 1)) - 1 if first == '"' else -1
    lo = pos = quote_at + 1
    key = None
    # Each pass reads one line and starts after the one before it (see below), so there
    # are never more of them than characters.
    for _ in range(lo, len(text) + 1):
        cut = line_end = _diag_line_end(text, pos, line)
        around = False
        opens = -1
        while (
            event := _DIAG_QUOTE_EVENT_RE.search(text, pos, line_end)
        ) is not None:
            start, pos = event.span()
            count = pos - 1 - start
            char = text[pos - 1]
            if char in "rn":
                if count % unit:
                    cut = start
                    break
                continue
            if char == '"':
                count = (count + 1 & -(count + 1)) - 1
                if count < level or (
                    level == -1
                    and opened & (count + 1)
                    and _DIAG_NEXT_ITEM_RE.match(text, pos) is not None
                ):
                    # The string around the value ends.
                    cut, around = pos - 1 - count, True
                    break
                escaped = level not in (-1, count)
            else:
                escaped = count != run if run and char == first else count & unit
            if escaped:
                continue
            if char != first:
                if opens != -1:
                    opens, end = -1, max(end, pos)
                elif found := _DIAG_PAIR_KEY_END_RE.search(
                    text, max(lo, start - 80), start
                ):
                    opens, key = pos, found
                    if char == '"':
                        level = count
            elif opens == start or (
                _DIAG_AFTER_STRING_RE.match(text, pos) is not None
                and (
                    opens == -1
                    or _DIAG_NEXT_ITEM_RE.match(text, pos) is not None
                    or (_diag_next_string(text, pos, level + 1, opened & level) or -1)
                    != -1
                    and _diag_quotes_pair_up(
                        text, pos, level + 1, opened & level, False, memo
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
        while (
            plain := _DIAG_PLAIN_PAIR_RE.match(text, end, max(end, cut))
        ) and plain[1] == key[1]:
            end = plain.end()
        wrapped = None if around else _DIAG_WRAPPED_PAIR_RE.match(text, end)
        if wrapped is None or wrapped[1] != key[1] or wrapped[2] == first:
            return end
        if wrapped.end() <= lo:
            # This pass found the same line break again, as it read no pair on the line
            # after it (one whose quotes have other backslashes). That line belongs to
            # the value too.
            return max(end, cut)
        lo = pos = wrapped.end()
    return end


def _diag_marker_before(text: str, end: int, is_flag: bool = False) -> str:
    """Returns the marker for a value that ends at `end`. It is in quotes when a
    second pass would take the text after a bare marker for a part of the value."""
    if text.startswith(("&&", "||"), end) or (
        is_flag and text[end : end + 1] in "|<>"
    ):
        return "[REDACTED]"
    rest = text[end : _scan_diag_plain_value(text, end)]
    if not rest.strip(")]\\"):
        return "[REDACTED]"
    if end > 0 and text[end - 1] == '"':
        run = _diag_leading_backslashes(text, end - 1)
        eff_run = ((run + 1) & -(run + 1)) - 1
        quote = text[end - 1 - eff_run : end]
        return f"{quote}[REDACTED]{quote}"
    return "'[REDACTED]'"


def _diag_end_after_overlap(
    text: str,
    lo: int,
    end: int,
    opened: int,
    memo: dict[tuple[int, int, int, bool], bool],
) -> int:
    """Returns where a value from `lo` to its closing quote before `end` ends when that
    quote may be a part of the value of another secret, whose own quote is still open
    there (`'password=' x --password="it's"`). Both values are then masked as one."""
    other = "'" if text[end - 1] == '"' else '"'
    quote_at = text.rfind(other, lo, end - 1)
    if quote_at == -1:
        return end
    run = _diag_leading_backslashes(text, quote_at)
    if not _diag_follows_secret_key(text, lo, quote_at - run):
        return end
    opens, stop, closed = _diag_quote_opens(text, quote_at, opened, memo)
    if opens is False or not closed or _DIAG_AFTER_STRING_RE.match(text, stop) is None:
        return end
    return max(end, stop)


def _diag_end_after_key_text(
    text: str,
    quote_at: int,
    end: int,
    opened: int,
    memo: dict[tuple[int, int, int, bool], bool],
    *,
    is_flag: bool = False,
) -> int:
    """Returns where a value ends that the quote at `quote_at` seems to open and that
    the one before `end` seems to close.

    A string that holds only a secret key (`grep 'password=' f`) ends at the first
    quote. When a secret key comes before the other one too, that one opens the value of
    this key (`grep 'password=' f; mysql --password ' v'`), and both are masked as one.
    `opened` and `memo` are those of _diag_quotes_pair_up. This is
    sanitize._end_after_key_text."""
    run = _diag_leading_backslashes(text, quote_at)
    key = _diag_key_before_value(text, 0, quote_at - run)
    if key is None:
        return end
    before = key[0] - 1
    if (
        before < 0
        or text[before] != text[quote_at]
        or _diag_leading_backslashes(text, before) != run
        or not _diag_follows_secret_key(text, quote_at + 1, end - 1 - run)
    ):
        return end
    if text[quote_at] == '"':
        # The string that is open before the first quote ends there.
        opened &= (run + 1 & -(run + 1)) - 1
    _, after, closed = _diag_quote_opens(text, end - 1, opened, memo)
    if after <= end:
        return end
    return _diag_end_after_openers(
        text, quote_at + 1, after, opened, memo, closed, is_flag=is_flag
    )


def _diag_holds_secret_key(text: str, quote_at: int) -> bool:
    """True when a secret key comes right before a quote or a line break in the string
    that the quote at `quote_at` seems to open (`'s; token="v`).

    The value of that key may go on after the string, or on the next line, so the
    quote is an apostrophe. The string ends at the next quote of its kind with as many
    backslashes, or with the line. This is sanitize._holds_secret_key."""
    run = _diag_leading_backslashes(text, quote_at)
    pos = lo = quote_at + 1
    while (found := _DIAG_QUOTE_EVENT_RE.search(text, pos)) is not None:
        start, pos = found.span()
        char = text[pos - 1]
        if char == text[quote_at] and pos - 1 - start == run:
            return _DIAG_GLUED_KEY_RE.match(text, start) is not None
        if _diag_follows_secret_key(text, lo, start):
            gap_end = pos if char in "'\"" else _DIAG_LINE_GAP_RE.match(text, pos).end()
            at = _diag_backslashes_end(text, gap_end)
            # The value does not start at the quote that ends the string.
            return at < len(text) and (text[at] != text[quote_at] or at - gap_end != run)
        if char in "\r\n":
            break
        # No key starts in the spaces and escaped line breaks that come next.
        pos = _DIAG_VALUE_SPACE_RE.match(text, pos).end()
    return False


# What comes between two items of a list in quotes, or after the last one, and what
# opens such a list or tuple or ends its line. These are sanitize._LIST_ITEM_END_RE and
# _LIST_OPENER_RE.
_DIAG_LIST_ITEM_END_RE = re.compile(r",[ \t]*|[\])]")
_DIAG_LIST_OPENER_RE = re.compile(r"'([\[(])|[\r\n]")


def _diag_list_opens_before(
    text: str, item_end: str, at: int, memo: dict[Any, Any]
) -> bool:
    """True when a list in quotes, or a tuple when `item_end` is `)`, opens before `at`
    on its line. `memo` keeps where they open and where the lines end, so the text is
    read once. This is sanitize._list_opens_before."""
    marks = memo.get("lists")
    if marks is None:
        marks = memo["lists"] = {"[": [], "(": [], "\n": []}
        for found in _DIAG_LIST_OPENER_RE.finditer(text):
            marks[found[1] or "\n"].append(found.start())
    openers, breaks = marks["(" if item_end == ")" else "["], marks["\n"]
    last, line = bisect_left(openers, at), bisect_left(breaks, at)
    return last > 0 and (line == 0 or breaks[line - 1] < openers[last - 1])


def _diag_contraction_opens_string(
    text: str,
    quote_at: int,
    opened: int,
    memo: dict[tuple[int, int, int, bool], bool],
) -> bool:
    """True when the quote before what looks like the end of a contraction opens a
    string that a shell joins to the value (`"$a"'d!v'`).

    A quote then closes it, and without the first quote, the ones after it do not pair
    up, as they do in `"v"'ll x --host='b'`. After backslashes, as in the repr of a
    command, _diag_quote_opens tells. The other arguments are those of
    _diag_quotes_pair_up. This is sanitize._contraction_opens_string."""
    if text.startswith("\\", quote_at + 1):
        return False
    opens, _, closed = _diag_quote_opens(text, quote_at, opened, memo)
    if text[quote_at - 1] == "\\":
        return opens is True
    return closed and not _diag_quotes_pair_up(
        text, quote_at + 1, 1 << opened.bit_length(), opened, False, memo
    )


def _diag_next_part(
    text: str,
    end: int,
    opened: int,
    memo: dict[tuple[int, int, int, bool], bool],
) -> int:
    """Returns where the next part of a value starts, or -1 when the value ends at
    `end`, right after a part in quotes or a word that comes after such a part.

    A shell joins the word or string that is glued to a closing quote to the value
    (`"abc"def`, `'abc'"def"`). A string starts there only when the quotes after its
    first one show that this one opens it, or do not tell and what comes right after
    both of its quotes fits a string. The key of the next entry is no part, nor is a
    secret flag or a string in which the value of a secret may start (see
    _diag_holds_secret_key). The value of a secret key in quotes that comes next is a
    part (`'abc'"token": "def"`), as no pattern finds such a key. An apostrophe in the
    value is written as a part of its own (`'it'\\''s'`, `'it'"'"'s'`), and the part
    after that one comes next. `opened` and `memo` are those of _diag_quotes_pair_up.
    This is sanitize._next_part, which leaves the keys that its other passes find.
    """
    if _DIAG_JOINED_WORD_RE.match(text, end) is not None:
        flag = _DIAG_GLUED_FLAG_RE.match(text, end)
        if flag is None or _DIAG_SECRET_ENTRY_RE.match(f"--{flag[1]}=") is None:
            return end
        return -1
    named = _DIAG_GLUED_QUOTED_KEY_RE.match(text, end)
    if named is not None and _DIAG_SECRET_ENTRY_RE.match(f"{named[1]}=") is not None:
        return named.end()
    if text[end - 1] == "'":
        run = _diag_leading_backslashes(text, end - 1)
        if not run & 1:
            run = 0
        found = _DIAG_JOINED_QUOTE_RE.match(text, end)
        if found is not None and len(found[4]) == run:
            if len(found[1]) > run if found[3] is None else len(found[3]) == run:
                if _DIAG_GLUED_KEY_RE.match(text, found.end()) is not None:
                    return -1
                holds = _diag_holds_secret_key(text, found.end() + run)
                return -1 if holds else found.end()
    quote_at = _diag_backslashes_end(text, end)
    if text[quote_at : quote_at + 1] not in ("'", '"'):
        # The second quote of an empty string opens one instead when text is glued to it
        # and the other quotes show it (`''*abc'`).
        at = end - 1 - _diag_leading_backslashes(text, end - 1)
        if (
            at > 0
            and text[at - 1] == text[end - 1]
            and _diag_leading_backslashes(text, at - 1) == end - 1 - at
            and _DIAG_LINE_GAP_RE.match(text, end).end() == end
        ):
            opens, _, closed = _diag_quote_opens(text, end - 1, opened, memo)
            return at if opens and closed else -1
        return -1
    if _DIAG_GLUED_KEY_RE.match(text, end) is not None:
        return -1
    found = _DIAG_APOSTROPHE_RE.match(text, quote_at)
    if (
        found is not None
        and (
            found[1] is None
            or opened & (len(found[1]) + 1 & -(len(found[1]) + 1))
        )
        and not _diag_contraction_opens_string(text, quote_at, opened, memo)
    ):
        # A double quote after it ends the string around the value.
        return -1
    if text[quote_at] == text[end - 1]:
        # More or fewer backslashes make it another character of the text around it.
        if quote_at - end != _diag_leading_backslashes(text, end - 1):
            return -1
    opens, stop, closed = _diag_quote_opens(text, quote_at, opened, memo)
    empty = closed and stop - quote_at == quote_at - end + 2
    if opens is None:
        opens = (
            closed
            and (empty or _diag_quoted_value_ok(text[quote_at + 1 : quote_at + 2]))
            and _DIAG_AFTER_STRING_RE.match(text, stop) is not None
        )
    if not opens and empty:
        # The word after two quotes is glued to the value, also when the first one of
        # them closes a string and the other one opens the next.
        opens = _DIAG_JOINED_WORD_RE.match(text, stop) is not None
    if not opens and not closed and text[end - 1] not in "'\"":
        # After a word, the quote ends a string around the value, and more may be joined
        # to that string (`'token="v1"v2'"v3"`).
        return _diag_next_part(text, quote_at + 1, opened, memo)
    if not opens or _diag_holds_secret_key(text, quote_at):
        return -1
    if text[quote_at] == "'" and closed:
        # The end of an item in the repr of a list that is in quotes itself, as in the
        # message of CalledProcessError (`Command '['a', '--b="v"', 'c']' returned 1`).
        found = _DIAG_LIST_ITEM_END_RE.fullmatch(
            text, quote_at + 1, stop - 1 - (quote_at - end)
        )
        if found is not None and _diag_list_opens_before(
            text, found[0], quote_at, memo
        ):
            return -1
    return end


def _diag_gap_before_key(text: str, lo: int, end: int) -> int:
    """Returns where the gap ahead of the key starts when the word from `lo` to `end`
    ends in a secret key and its separator (`x&token:`), or -1. What comes next, also
    on the next line, is then masked as the value of that key."""
    space = _DIAG_VALUE_SPACE_RE.match(text, end)
    key = _diag_key_before_value(text, lo, space.end())
    if key is None or _DIAG_SECRET_ENTRY_RE.match(text, key[0]) is None:
        return -1
    gap = _diag_gap_start(text, lo, key[0], False)
    return gap if gap < key[0] else -1


# An operator of the shell after a part in quotes. One after a backslash is escaped, and
# belongs to the value.
_DIAG_JOINED_SHELL_OP_RE = re.compile(r"(?<!\\)(?:&&|\|\|)")
_DIAG_JOINED_FLAG_OP_RE = re.compile(r"(?<!\\)(?:&&|\|\||[|<>])")


def _diag_value_end(
    text: str,
    start: int,
    opened: int,
    memo: dict[tuple[int, int, int, bool], bool],
    later: bool = False,
    *,
    is_flag: bool = False,
) -> int:
    """Returns where a value that starts at `start` ends, in quotes or not.

    A value that is not in quotes may end in a word that is a key when a value
    comes next. As that word may be a part of the secret, both values are masked as
    one (see _diag_secret_key_at_end). What a shell joins to a closing quote belongs to
    the value too (see _diag_next_part), and `later` tells that a part in quotes comes
    before `start`. `opened` and `memo` are those of _diag_quotes_pair_up."""
    while True:
        if later:
            start = _diag_last_empty_string(text, start, opened)
        body = _diag_backslashes_end(text, start)
        if text[body : body + 1] in ("'", '"'):
            _, end, closed = _diag_quote_end(
                text, body + 1, text[body], body - start, opened, memo, is_flag=is_flag
            )
            if text[body] == "'" and body == start and closed is not None:
                if not closed:
                    # Text that was cut: the value may go on after an apostrophe.
                    escaped = text.find("\\'", body + 1, end)
                    if escaped == -1:
                        return end
                    end = escaped + 2
                tail = _diag_apostrophe_tail_end(
                    text, body + 1, end, opened, memo, is_flag=is_flag
                )
                if tail > end or not closed:
                    if closed and text[tail - 1] == "'":
                        end = tail
                    else:
                        return tail
            part = _diag_next_part(text, end, opened, memo) if closed else -1
            if part == -1:
                return end
            start = part
            later = True
            continue
        end = _scan_diag_plain_value(text, start)
        if later:
            op_pat = _DIAG_JOINED_FLAG_OP_RE if is_flag else _DIAG_JOINED_SHELL_OP_RE
            op_m = op_pat.search(text, start, end)
            if op_m is not None:
                return op_m.start()
        found = _diag_secret_key_at_end(text, start, end, opened, memo)
        if found is None:
            if not later:
                return end
            gap = _diag_gap_before_key(text, start, end)
            if gap != -1:
                return gap
            quote_at = _diag_backslashes_end(text, end)
            if end > start and text[quote_at : quote_at + 1] in ("'", '"'):
                start = _diag_next_part(text, end, opened, memo)
                if start != -1:
                    continue
            return end
        gap, start, certain = found
        if certain:
            return gap


def _diag_match_raw_key(match: re.Match[str]) -> str | None:
    """Returns the `key=` / `--flag=` name from a `_DIAG_NAME_END_RE` or
    `_DIAG_SECRET_PATTERNS[7]` match, or None for a space-separated flag."""
    if match.group(1) is not None:
        return match.group(1)
    if match.re.groups >= 3:
        return match.group(3)
    return None


def _diag_is_flag(text: str, match: re.Match[str]) -> bool:
    """True when the key that `match` found is a CLI flag, or the last part of one
    (`--db-password=`)."""
    start = match.start()
    floor = max(0, start - 64)
    while start > floor and text[start - 1] in _DIAG_KEY_CHARS:
        start -= 1
    return match.group(1) is None or text.startswith("--", start)


def _diag_secret_value(
    text: str,
    match: re.Match[str],
    quote_ends: dict[tuple[str, int, int, bool], tuple[int, int, int, bool | None]],
    levels: list[int],
    memo: dict[tuple[int, int, int, bool], bool],
) -> tuple[int, str] | None:
    """Masks the value after one match of the `key=value` secret pattern.

    Returns where the value ends and the text that replaces the match and
    the value, or None when the value is too short to be a secret.

    A value in quotes, escaped ones too, that its own closing quote closes
    is masked inside them (`api_key=\\"[REDACTED]\\"`), so no quote is left
    dangling. The escaped line breaks or tabs that _diag_value_start
    skipped before the opening quote stay (`password=\\t'[REDACTED]'`).
    Without them, sanitize.py would mask `password='[REDACTED]'` again as
    `password=[REDACTED]` on a second pass. A value whose opening quote has
    backslashes but that is not closed is masked up to where it stops,
    before the escaped line break or the quote that ends the string around
    it. So is one in single quotes that ends with a string of JSON in JSON,
    unless sanitize.py has already masked a part of it.
    So is a value at any depth that the next entry ends (see
    _diag_next_entry), up to the gap ahead of that entry's key
    (`password=[REDACTED]&token="[REDACTED]"`), or up to an apostrophe before
    `&&` or `||`. Text after an escaped apostrophe may still belong to the
    value (see _diag_apostrophe_tail_end). Any other value ends where
    _scan_diag_plain_value finds, or before a key at its end that the next
    value belongs to, or with that value (see _diag_secret_key_at_end).
    Closing brackets at its end that it never opened belong to the text
    around it, so `(api_key=abcd)` becomes
    `(api_key=[REDACTED])`. A value that is already exactly a redaction
    marker (`api_key: "[REDACTED]"`, `[api_key: [REDACTED]]`) is left as
    it is; text glued to a marker (`[REDACTED]tail`) is still masked. A
    marker before an escaped line break or tab, after any run of
    backslashes, is the whole value unless the text after the break is
    glued to it, and so is a marker before the next entry (see
    _diag_entry_follows), so a second pass keeps what the first pass kept.

    `quote_ends` keeps the last scan for each kind of opening quote and the
    strings open around it, which `levels` tracks (see _diag_open_levels),
    and the last one for a value without quotes. A scan from `pos` that
    stopped at `event` holds for any later value of the same kind whose text
    starts between the two. `memo` keeps what _diag_quotes_pair_up found.
    """
    raw_key = _diag_match_raw_key(match)
    if (
        match.group(1) is None
        and match.re.groups >= 3
        and match.group(3) is not None
        and not _diag_is_sensitive_list_flag(match.group(3)[2:])
    ):
        return None
    is_flag = _diag_is_flag(text, match)
    is_cred = (raw_key or match.group(2) or "").lower().endswith(
        ("credential", "credentials")
    )
    if raw_key is None:
        key = match.group(2) + " "
    else:
        key = raw_key + "="
    start = _diag_value_start(text, match.end())
    run_end = _diag_backslashes_end(text, start)
    depth = run_end - start
    plain_start = start
    opened = _diag_open_levels(text, levels, start)
    quoted = (
        depth <= _DIAG_MAX_QUOTE_ESCAPE
        and run_end < len(text)
        and text[run_end] in "'\""
    )
    if quoted:
        quote = text[run_end]
        body = run_end + 1
        kind = (quote, depth, opened, is_flag)
        last = quote_ends.get(kind)
        if last is not None and last[0] <= body <= last[1]:
            event, end, closed = last[1], last[2], last[3]
        else:
            event, end, closed = _diag_quote_end(
                text, body, quote, depth, opened, memo, is_flag=is_flag
            )
            quote_ends[kind] = (body, event, end, closed)
        # Behind so many backslashes, the quotes on the line do not tell which one
        # opens a value, so only the text of a secret does.
        quoted = depth <= 11 or _diag_quoted_value_ok(text[body : body + 1])
    if quoted:
        if closed is False and quote == "'" and not depth:
            # Text that was cut: the value may go on after an apostrophe.
            escaped = text.find("\\'", body, end)
            if escaped != -1:
                end = escaped + 2
                closed = True
        if closed:
            close_at = end - 1 - depth
            content = text[body:close_at]
            other = content.rfind("'" if quote == '"' else '"')
            before = content[:other].rstrip("\\")
            if (
                other != -1
                and not before[-1:].isalnum()
                and (
                    _diag_is_word_char(text, end)
                    or _diag_key_before_value(content, 0, len(before)) is not None
                    and (
                        text[end : end + 1] in "'\"\\"
                        or not _diag_entry_follows(text, end)
                    )
                )
            ):
                # The quote at `end` may be an apostrophe in a string that the value
                # holds: a word is glued to it, or a key comes before the last quote in
                # the value and no other entry comes next. Text in quotes at `end` may
                # be the rest of that string, a key in quotes too.
                around = _diag_end_around_strings(text, run_end, opened)
                if (
                    around > end
                    and _DIAG_AFTER_STRING_RE.match(text, around) is not None
                    and not _diag_follows_secret_key(
                        text, body, around - 1 - _diag_leading_backslashes(text, around - 1)
                    )
                ):
                    return around, key + _diag_marker_before(text, around, is_flag)
            if quote == "'" and not depth:
                tail = _diag_apostrophe_tail_end(
                    text, body, end, opened, memo, is_flag=is_flag
                )
                if tail > end and tail - body >= 4:
                    if text[tail - 1] == "'":
                        part_after = _diag_next_part(text, tail, opened, memo)
                        if part_after != -1:
                            tail = _diag_value_end(
                                text, part_after, opened, memo, later=True, is_flag=is_flag
                            )
                            return tail, key + _diag_marker_before(text, tail, is_flag)
                        return tail, f"{key}'[REDACTED]'"
                    return tail, key + _diag_marker_before(text, tail, is_flag)
            # No string is open that the first quote may end.
            unit = depth + 1 & -(depth + 1)
            if quote == '"' and opened & unit:
                if _diag_unquoted_dq_open_at(text, run_end, unit, memo) == -1:
                    opened &= unit - 1
            while quote == "'" and opened:
                # A quote in a string in single quotes opens none (`tr -d '"' f`).
                level = 1 << opened.bit_length() - 1
                if _diag_unquoted_dq_open_at(text, run_end, level, memo) != -1:
                    break
                opened &= level - 1
            unopened = (
                not opened & unit
                if quote == '"'
                else _diag_no_open_sq_before(text, run_end, opened, memo)
            )
            # The code between two strings (`\'token=\'+\'abc\'`) joins no word, and
            # neither does a marker that sanitize.py wrote for it. More than an operator
            # is code only when a string may be open (`"%v1("'v2'`).
            code = _DIAG_CODE_GAP_RE.fullmatch(content) is not None and (
                len(content.strip()) == 1 or quote == "'" and depth or not unopened
            )
            part = -1
            if not code and _DIAG_MARKER_RE.fullmatch(content) is None:
                part = _diag_next_part(text, end, opened, memo)
            unopened_prefix = part != -1 and "," not in content and unopened
            if (
                end - 1 - body < 4 and part == -1
            ) or (
                (content and not unopened_prefix or part == -1)
                and not _diag_is_quoted_value(
                    text, match.start(), run_end, content, opened, memo, end
                )
            ):
                return None
            if part != -1 and _diag_opens_value(
                text, match.start(), run_end, opened, memo, end
            ):
                # A shell joins what is glued to the closing quote to the value.
                tail = _diag_value_end(
                    text, part, opened, memo, later=True, is_flag=is_flag
                )
                if tail - body >= 4:
                    return tail, key + _diag_marker_before(text, tail, is_flag)
            elif part != -1 and not content:
                # The first quote closes a string that ends in the key. What a shell
                # joins to that string is the value (`echo 'password=''abc'`).
                around = opened
                if quote == '"':
                    around &= (depth + 1 & -(depth + 1)) - 1
                other = _diag_next_part(text, body, around, memo)
                tail = _diag_value_end(
                    text,
                    part if other == -1 else other,
                    around,
                    memo,
                    later=True,
                    is_flag=is_flag,
                )
                if tail - body >= 4:
                    return tail, key + _diag_marker_before(text, tail, is_flag)
            if end - 1 - body < 4:
                return None
            tail = _diag_end_after_overlap(text, body, end, opened, memo)
            if tail == end:
                tail = _diag_end_after_key_text(
                    text, run_end, end, opened, memo, is_flag=is_flag
                )
            if tail > end:
                return tail, key + _diag_marker_before(text, tail, is_flag)
            if _DIAG_MARKER_RE.fullmatch(content) is not None:
                return end, text[match.start() : end]
            if depth > 11:
                # sanitize.py does not read such quotes, so a second pass would mask
                # the marker in them again.
                return end, key + _diag_marker_before(text, end, is_flag)
            lead = text[match.end() : body]
            return end, f"{key}{lead}[REDACTED]{text[close_at:end]}"
        lead_end = _diag_backslashes_end(text, body)
        if (
            depth > 0
            or closed is None
            or (
                (
                    is_cred
                    # A value without quotes would end before these characters.
                    or text[body : body + 1] in tuple(",;)}]")
                    and _DIAG_MARKER_RE.search(text, body, end) is None
                    and (
                        quote == '"'
                        or _diag_no_open_sq_before(text, run_end, opened, memo)
                    )
                )
                and _diag_opens_value(text, match.start(), run_end, opened, memo)
            )
            or text[end : end + 1] == "\\"
            and text[lead_end] not in "'\""
            and _DIAG_MARKER_RE.search(text, body, end) is None
        ):
            content = text[body:end]
            if end - body < 4 or not _diag_is_quoted_value(
                text, match.start(), run_end, content, opened, memo
            ):
                return None
            if _DIAG_MARKER_RE.fullmatch(content) is not None:
                return end, text[match.start() : end]
            if quote == "'" and not depth:
                found = _DIAG_SHELL_END_RE.search(text, body, end)
                if found is not None:
                    return found.end(), f"{key}'[REDACTED]'"
            if closed is None and text[end - 1] in "'\"":
                return end, key + _diag_marker_before(text, end, is_flag)
            return end, f"{key}[REDACTED]"
        plain_start = body
    # The escapes that _diag_value_start skipped count toward the length of a
    # value that is not in quotes, as they did before it skipped them.
    floor = match.end() if plain_start == start else plain_start
    marker = _DIAG_MARKER_RE.match(text, plain_start)
    if marker is not None:
        brk = _diag_backslashes_end(text, marker.end())
        if (
            (
                brk > marker.end()
                and brk < len(text)
                and text[brk] in "rnt"
                and not _diag_word_follows_break(text, brk + 1)
            )
            or _diag_entry_follows(text, marker.end())
            or text.startswith(("&&", "||"), marker.end())
            or (is_flag and text[marker.end() : marker.end() + 1] in "|<>")
        ):
            return marker.end(), text[match.start() : marker.end()]
    # One scan may read many values that end before a marker, so it is used again
    # for the values after the first one.
    last = quote_ends.get(("", 0, 0, False))
    if last is not None and last[0] <= plain_start < last[1]:
        end = last[1]
    else:
        end = _scan_diag_plain_value(text, plain_start)
        quote_ends[("", 0, 0, False)] = (plain_start, end, end, None)
    if end - floor < 4:
        return None
    part = plain_start
    marker = _DIAG_MARKER_RE.search(text, part + 1, end)
    if marker is not None:
        found = _diag_secret_key_at_end(text, part, marker.start(), opened, memo)
        if found is not None and found[2]:
            # An earlier pass masked the value of the next entry.
            end = marker.start()
    found = _diag_secret_key_at_end(text, part, end, opened, memo)
    if found is not None:
        gap, part, certain = found
        # When it is not certain, that word may be a part of this value, so both
        # values are masked as one.
        end = (
            gap
            if certain
            else _diag_value_end(text, part, opened, memo, is_flag=is_flag)
        )
        if end > plain_start and text[end - 1] in "'\"":
            return end, key + _diag_marker_before(text, end, is_flag)
    elif raw_key is None:
        # The value of that key may be masked already.
        stop = end if marker is None else marker.start()
        gap = _diag_gap_before_key(text, part, stop)
        end = end if gap == -1 else gap
    if end <= plain_start:
        return None
    value = text[plain_start:end]
    cut = _diag_bracket_cut(value)
    # An earlier pass kept an escaped apostrophe after the marker.
    masked = value[:cut].rstrip("\\" if text.startswith("'", end) else "")
    if _DIAG_MARKER_RE.fullmatch(masked) is not None:
        return end, text[match.start() : end]
    return end, f"{key}[REDACTED]{value[cut:]}"


_DIAG_SPACE_RE = re.compile(r"\s")


# A value with no quote after it, as in text that was cut, up to its first word.
_DIAG_CUT_VALUE_RE = re.compile(r"""[ \t]*(?!&&|\|\|)[^\s\w)\]}'"]*\w""")


def _diag_end_with_open_string(
    text: str,
    lo: int,
    end: int,
    opened: int,
    memo: dict[tuple[int, int, int, bool], bool],
    *,
    is_flag: bool = False,
) -> int:
    """Returns where a value ends whose text starts at `lo` and that seems to end at
    `end`, when the value of a secret key in it goes on there.

    An apostrophe in the string that such a key opens may look like the end of the value
    (`token=' & api_key='password="it's abc"`), and so may a quote that a shell joins to
    that string (`"token=" f; password='it'"'"'s'`). The value then ends with that of the
    key, or, in text that was cut, with its line. `opened` and `memo` are those of
    _diag_quotes_pair_up. This is sanitize._end_with_open_string."""
    first = text[lo - 1 : lo]
    if first not in ("'", '"'):
        return end
    pos, at, run, closed_at = lo, -1, 0, -1
    while (found := _DIAG_QUOTE_EVENT_RE.search(text, pos, end)) is not None:
        start, pos = found.span()
        char = text[pos - 1]
        if char not in "'\"":
            continue
        if at != -1 and char == text[at] and pos - 1 - start == run:
            at, closed_at = -1, pos
        elif (at != -1 or char != first) and _diag_follows_secret_key(text, lo, start):
            at, run = pos - 1, pos - 1 - start
    if first == '"':
        # The value starts at the end of the string that is open there.
        unit = _diag_leading_backslashes(text, lo - 1) + 1
        opened &= (unit & -unit) - 1
    if at != -1:
        run = _diag_leading_backslashes(text, end - 1)
        if text[end - 1] in "'\"" and end - 2 - run == at:
            # No text of that string comes before the end (`'token="' + v + '"'`).
            return end
        opens, closed_at, closed = _diag_quote_opens(text, at, opened, memo)
        if not closed and (
            text[end - 1] not in "'\""
            or _DIAG_AFTER_STRING_RE.match(text, end) is None
        ):
            # The value ends in a word of that string, and not at a quote that closes
            # one.
            return max(closed_at, end) if opens is not False else end
        if (
            not closed
            or opens is False
            or _DIAG_AFTER_STRING_RE.match(text, closed_at) is None
        ):
            return end
    if closed_at == -1 or _DIAG_SPACE_RE.search(text, closed_at, end) is not None:
        return end
    return max(
        end, _diag_end_of_joined_parts(text, closed_at, opened, memo, is_flag=is_flag)
    )


def _diag_end_after_last_key(
    text: str,
    lo: int,
    end: int,
    opened: int,
    memo: dict[tuple[int, int, int, bool], bool],
    *,
    is_flag: bool = False,
) -> int:
    """Returns where the value from `lo` to `end` ends with the one after it.

    A secret key may come right before the quote that ends the value, or before the
    first quote after it. When that quote may open the value of that key, the secret
    may be on either side of it, and both values are masked as one
    (`password=' & token: ':740261:'`). It may when no string ends before the text
    after it, when that text looks like a value (see _diag_opens_punctuation_value),
    but not like the end of a call or a command (but see _DIAG_GLUED_BRACKET_RE), or when
    the other quotes on the line do not show that it closes a string (see
    _diag_quote_opens). `opened` and `memo`
    are those of _diag_quotes_pair_up. This is sanitize._end_after_last_key.
    """
    while True:
        first = min(_diag_backslashes_end(text, lo), end - 1)
        end = _diag_end_with_open_string(
            text, first + 1, end, opened, memo, is_flag=is_flag
        )
        at = end - 1
        if text[at] not in "'\"":
            at = _diag_backslashes_end(text, _DIAG_LAST_KEY_GAP_RE.match(text, end).end())
            if text[at : at + 1] not in ("'", '"'):
                return end
        run = _diag_leading_backslashes(text, at)
        start = at - run
        if not _diag_follows_secret_key(text, lo, start):
            return end
        if (
            _DIAG_AFTER_STRING_RE.match(text, at + 1) is not None
            and _DIAG_GLUED_BRACKET_RE.match(text, at + 1) is None
            and (
                text.startswith((")", "&&"), at + 1)
                or not _diag_opens_punctuation_value(text, lo, at, run)
            )
        ):
            opens, after, closed = _diag_quote_opens(
                text,
                at,
                opened & (run + 1 & -(run + 1)) - 1 if text[at] == '"' else opened,
                memo,
            )
            if opens is False or (
                opens is None
                and (
                    _DIAG_AFTER_STRING_RE.match(text, after) is None
                    if closed
                    else _DIAG_CUT_VALUE_RE.match(text, at + 1) is None
                    or _diag_match_json_string_end(text, at) is not None
                    or _DIAG_CUT_JSON_NUM_END_RE.match(text, at) is not None
                    or text[at] == "'"
                    and text.find("\\'", lo, at) == -1
                    and not _diag_no_open_sq_before(text, at, opened, memo)
                )
            ):
                return end
        after = _diag_value_end(
            text, start, opened, memo, later=True, is_flag=is_flag
        )
        if after <= end:
            return end
        lo, end = start, after


def _redact_diag_key_values(text: str, pat: re.Pattern[str]) -> str:
    """Masks the value of each `key=value` secret in `text`, where `pat` finds
    the key and separator.

    As in a regex substitution, a match whose value is too short is skipped
    and the search goes on one character later. Values start in order, so
    each scan for the end of a value is used again while it holds, the
    strings open before each value are tracked in one forward walk, and the
    pass takes linear time.
    """
    quote_ends: dict[tuple[str, int, int, bool], tuple[int, int, int, bool | None]] = {}
    levels = [0, 0]
    line = [0, -1]
    memo: dict[tuple[int, int, int, bool], bool] = {}
    parts: list[str] = []
    last = 0
    pos = 0
    while True:
        match = pat.search(text, pos)
        if match is None:
            break
        found = _diag_secret_value(text, match, quote_ends, levels, memo)
        if found is None:
            pos = match.start() + 1
            continue
        end, replacement = found
        start = _diag_value_start(text, match.end())
        opened_start = _diag_open_levels(text, levels, start)
        is_flag = _diag_is_flag(text, match)
        after = _diag_end_after_last_key(
            text, start, end, opened_start, memo, is_flag=is_flag
        )
        quote_at = _diag_backslashes_end(text, start)
        raw_key = _diag_match_raw_key(match)
        if text[quote_at : quote_at + 1] in ("'", '"') and (
            raw_key or match.group(2)
        ).lower().endswith(("credential", "credentials")):
            after = _diag_end_around_pairs(
                text, quote_at, after, opened_start, line, memo
            )
        if after > end:
            end = after
            key = match.group(2) + " " if raw_key is None else raw_key + "="
            replacement = key + _diag_marker_before(text, end, is_flag)
        parts.append(text[last : match.start()])
        parts.append(replacement)
        last = pos = end
    if not parts:
        return text
    parts.append(text[last:])
    return "".join(parts)


# A flag of one letter, as a second name of a flag. This is sanitize._SHORT_FLAG_RE.
_DIAG_SHORT_FLAG_RE = re.compile(r"-[A-Za-z0-9]")


def _diag_fits_list_quote(quote: str, run: int, first: str, first_run: int) -> bool:
    """True when a string of a list may start with `quote` after `run` backslashes and
    another one with `first` after `first_run` of them. This is
    sanitize._fits_list_quote."""
    if quote == first:
        return run == first_run
    return run in (0, 1, 3, 7) if quote == '"' else not run


def _diag_list_string_end(
    text: str,
    quote_at: int,
    opened: int,
    end_cache: dict[tuple[str, int, int], tuple[int, int, int, bool]] | None = None,
) -> tuple[int, bool]:
    """Returns where the string of a list ends that the quote at `quote_at` opens, and
    whether a quote closes it (see _diag_string_end). One before a word is an
    apostrophe. `opened` tells which strings of JSON are open around the list (see
    _diag_open_levels). This is sanitize._list_string_end."""
    quote = text[quote_at]
    run = _diag_leading_backslashes(text, quote_at)
    unit = 1 << opened.bit_length()
    end = quote_at + 1
    if run and quote == "'":
        return _diag_escaped_quote_end(text, end, run, unit, opened)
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
        end, closed = _diag_string_end(text, end, unit, opened, False)
        if closed and _DIAG_AFTER_STRING_RE.match(text, end) is not None:
            break
    if end_cache is not None:
        limit = end - 1 if closed else end
        end_cache[cache_key] = (quote_at, limit, end, closed)
    return end, closed


def _diag_is_sensitive_parts(parts: list[str]) -> bool:
    norm = "_".join(parts)
    if norm in _DIAG_SENSITIVE_WORDS:
        return True
    if any(norm.endswith(ending) for ending in _DIAG_SENSITIVE_ENDINGS):
        return True
    if any(sub in norm for sub in _DIAG_SENSITIVE_SUBSTRINGS):
        return True
    for part in parts:
        bare = part.rstrip("0123456789")
        if bare in _DIAG_SENSITIVE_WORDS or (
            bare.endswith("s") and bare[:-1] in _DIAG_SENSITIVE_WORDS
        ):
            return True
    return False


def _diag_is_sensitive_list_flag(name: str) -> bool:
    """True when a list flag name matches sanitize.is_sensitive_key."""
    cached = _DIAG_SENSITIVE_LIST_FLAG_CACHE.get(name)
    if cached is not None:
        return cached
    s = _DIAG_CAMEL_1_RE.sub(r"\1 \2", name)
    s = _DIAG_CAMEL_2_RE.sub(r"\1 \2", s).lower()
    parts = [p for p in _DIAG_NON_ALNUM_RE.split(s) if p]
    if not parts:
        res = False
    else:
        norm = "_".join(parts)
        plain_parts = [p for p in _DIAG_NON_ALNUM_RE.split(name.lower()) if p]
        plain_norm = "_".join(plain_parts)
        if norm in _DIAG_SAFE_TELEMETRY_KEYS or plain_norm in _DIAG_SAFE_TELEMETRY_KEYS:
            res = False
        else:
            res = _diag_is_sensitive_parts(parts) or (
                plain_parts != parts and _diag_is_sensitive_parts(plain_parts)
            )
    if len(name) <= 128:
        if len(_DIAG_SENSITIVE_LIST_FLAG_CACHE) >= 4096:
            _DIAG_SENSITIVE_LIST_FLAG_CACHE.clear()
        _DIAG_SENSITIVE_LIST_FLAG_CACHE[name] = res
    return res


_DIAG_AFTER_PUNCT_STRAY_RE = re.compile(
    r"[,)\]}](?:[\s)\]}]|\\+[rnt]|\Z)|[ \t]*(?:&&|\|\||[;|])(?:[\s]|\\+[rnt]|\Z)"
    r"|[ \t]+(?:[\w.-]{1,64}[=:]|--)"
)
# What ends an item of a list right after its last string.
_DIAG_LIST_CHUNK_ITEM_END_RE = re.compile(r"(?:\s|\\+[rnt])*(?:[,)\]}]|\Z)")
# The same after a flag, for a string that ends with a secret key. More text after the
# separators is the value of that key instead (`"--token=", v"`, `"--token=") )v"`).
_DIAG_KEY_ITEM_END_RE = re.compile(
    r"(?:\s|\\+[rnt])*(?:,(?:\s|\\+[rnt])*(?:\\*['\"]|\Z)"
    r"|[)\]}][ \t]*(?:&&|\|\||[;|])(?:\s|\\+[rnt]|\Z)"
    r"|(?:,(?:\s|\\+[rnt])*)?[)\]}](?:[ \t]*(?:,(?:\s|\\+[rnt])*)?[)\]}])*"
    r"(?:[ \t]*\\*['\"](?:[ \t]*(?:\\*['\"]|[)\]}]))*)?[ \t]*"
    r"(?:[\r\n]|\\+[rn]|,(?:\s|\\+[rnt])*(?:\\*['\"]|\Z)|\Z)|\Z)"
)
_DIAG_LIST_CHUNK_CLOSE_SEP_RE = re.compile(
    r"(?:,[ \t]*(?:['\"\\\]})\r\n]|\Z)|[\]})](?:[\s\]}),;|&\\'\"]|\Z))"
)


def _diag_is_adj_empty_continuation(
    text: str,
    quote_at: int,
    quote: str,
    run: int,
    cache: dict[tuple[str, int], tuple[int, int, bool]],
) -> bool:
    """True when `quote_at` (immediately following a closed list chunk) opens one
    or more adjacent empty same-quote literals followed by a glued continuation
    payload (word, punctuation, or opposite-quoted fragment) rather than a
    delimiter or stray quote. This is sanitize._is_adj_empty_continuation."""
    key = (quote, run)
    cached = cache.get(key)
    if cached is not None and cached[0] <= quote_at < cached[1]:
        return cached[2]
    n = len(text)
    probe = quote_at
    count = 0
    pos_after = quote_at
    has_trailing = False
    enter_loop = True
    if quote == '"':
        em_re = _DIAG_EMPTY_STRINGS_RE.get(run + 1)
        if em_re is not None:
            em_m = em_re.match(text, quote_at - run)
            if em_m is not None:
                count = 1
                pos_after = em_m.end()
                next_open = _diag_backslashes_end(text, pos_after)
                if (
                    next_open < n
                    and text[next_open] == quote
                    and next_open - pos_after == run
                ):
                    probe = next_open
                    has_trailing = True
                else:
                    enter_loop = False
    while enter_loop:
        after_nq = _diag_backslashes_end(text, probe + 1)
        if (
            after_nq >= n
            or text[after_nq] != quote
            or after_nq - (probe + 1) != run
        ):
            break
        count += 1
        pos_after = after_nq + 1
        has_trailing = False
        next_open = _diag_backslashes_end(text, pos_after)
        if (
            next_open < n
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
    if check_at >= n:
        res = False
    elif _DIAG_AFTER_STRING_RE.match(text, check_at) is None:
        res = True
    else:
        opp = "'" if quote == '"' else '"'
        opp_at = _diag_backslashes_end(text, check_at)
        res = (
            opp_at < n
            and text[opp_at] == opp
            and opp_at + 1 < n
            and _DIAG_AFTER_STRING_RE.match(text, opp_at + 1) is None
        )
    cache[key] = (quote_at, pos_after, res)
    return res


def _diag_continues_list_chunk(
    text: str,
    end: int,
    first: str,
    first_run: int,
    list_opened: int,
    around: int,
    pair_memo: dict[tuple[int, int, int, bool], bool],
    end_cache: dict[tuple[str, int, int], tuple[int, int, int, bool]],
) -> bool:
    """True when `end` (right after a closed continuation chunk) is followed by
    end-of-input, a list separator, or another quoted fragment that the list-flag
    loop will continue into rather than reject as a stray quote. This is
    sanitize._continues_list_chunk."""
    n = len(text)
    cur = end
    while cur < n:
        q_open = _diag_backslashes_end(text, cur)
        q_run = q_open - cur
        q_ch = text[q_open : q_open + 1]
        if q_ch not in ("'", '"') or not _diag_fits_list_quote(
            q_ch, q_run, first, first_run
        ):
            break
        q_close = _diag_backslashes_end(text, q_open + 1)
        if (
            q_close >= n
            or text[q_close] != q_ch
            or q_close - (q_open + 1) != q_run
        ):
            break
        cur = q_close + 1
    if (
        cur > end
        and _DIAG_AFTER_STRING_RE.match(text, cur) is None
        and not (
            text[cur : cur + 1] == "\\"
            and text[(esc_q := _diag_backslashes_end(text, cur)) : esc_q + 1]
            in ("'", '"')
        )
    ):
        return True
    next_start = _DIAG_LINE_GAP_RE.match(text, cur).end()
    if cur == end and (
        next_start >= n
        or _DIAG_LIST_CHUNK_CLOSE_SEP_RE.match(text, next_start) is not None
    ):
        return True
    next_q_at = _diag_backslashes_end(text, next_start)
    next_q = text[next_q_at : next_q_at + 1]
    next_run = next_q_at - next_start
    if next_q not in ("'", '"') or not _diag_fits_list_quote(
        next_q, next_run, first, first_run
    ):
        return False
    same_dq = first == '"' and next_q == '"' and next_run == first_run
    raw_ends_json = (
        next_q == '"'
        and _diag_match_json_string_end(text, next_q_at) is not None
    )
    if raw_ends_json and not (same_dq and next_start > cur):
        return False
    if next_q == '"' and (list_opened & (next_run + 1)):
        if not _diag_is_word_char(text, next_q_at + 1):
            if not same_dq:
                return False
            if _diag_quotes_pair_up(
                text,
                next_q_at + 1,
                next_run + 1,
                around & next_run,
                False,
                pair_memo,
            ):
                return False
            if _DIAG_AFTER_STRING_RE.match(text, next_q_at + 1) is not None:
                _, next_closed = _diag_list_string_end(
                    text, next_q_at, around, end_cache
                )
                if (
                    not next_closed
                    and _DIAG_AFTER_PUNCT_STRAY_RE.match(text, next_q_at + 1)
                    is not None
                ):
                    return False
        return True
    if (
        next_start == cur
        and _DIAG_AFTER_STRING_RE.match(text, next_q_at + 1) is not None
    ):
        _, next_closed = _diag_list_string_end(
            text, next_q_at, around, end_cache
        )
        if next_closed:
            if (next_q == '"' or next_run == 0) and _diag_quotes_pair_up(
                text,
                next_q_at + 1,
                next_run + 1 if next_q == '"' else 1 << around.bit_length(),
                (around & next_run) if next_q == '"' else around,
                False,
                pair_memo,
            ):
                return False
            return True
        return _DIAG_AFTER_PUNCT_STRAY_RE.match(text, next_q_at + 1) is None
    return True


def _diag_adj_empty_glued_end(
    text: str, pos: int, quote: str, run: int
) -> tuple[int, bool, int]:
    """When `pos` (immediately after a closed list chunk) starts adjacent empty
    same-quote literals (or a matching quote), returns
    `(glued_pos, is_unquoted_glue, empty_end)` where `glued_pos` is `-1` if no
    glued continuation follows and `empty_end` is the index after any skipped
    empty pairs. This is sanitize._adj_empty_glued_end."""
    n = len(text)
    cur = pos
    while True:
        q_open = _diag_backslashes_end(text, cur)
        if q_open >= n or text[q_open] != quote or q_open - cur != run:
            break
        q_close = _diag_backslashes_end(text, q_open + 1)
        if q_close < n and text[q_close] == quote and q_close - (q_open + 1) == run:
            cur = q_close + 1
            continue
        if q_open + 1 < n:
            return q_open + 1, False, cur
        return -1, False, cur
    if cur > pos and _DIAG_AFTER_STRING_RE.match(text, cur) is None:
        return cur, True, cur
    return -1, False, cur


_DIAG_GLUE_DELIM_RE = re.compile(r"[,;\])]")
# Quotes and spaces between two strings that touch, as far as they go. Each character
# matches in one way only.
_DIAG_GLUE_RUN_RE = re.compile(r"(?:[\s'\"\\]|(?<=\\)[rnt])*")
_DIAG_GLUE_CHAIN_AFTER_RE = re.compile(r"(?:&&|\|\||[|;])")
_DIAG_GLUE_FLAG_AFTER_RE = re.compile(
    r"\{?[ \t]*\\*['\"]?--([A-Za-z0-9][A-Za-z0-9_-]{1,63})"
    r"(?=\\*['\"\s,;\]}):=]|$)"
)
_DIAG_GLUE_KEY_PREFIX_RE = re.compile(
    r"\{?[ \t]*(?:-[ \t]+)?\\*['\"]?([A-Za-z0-9_.-]{1,64})"
    r"(?:\\*['\"])?[ \t]*[:=]"
)
_DIAG_EMBEDDED_SENSITIVE_KEY_RE = re.compile(
    r"(?:(?:&&|\|\||[,;(&|])[ \t]*|"
    r"(?:(?<=\\n)|(?<=\\r)|(?<=\\t)|(?<![\w.-]))-[ \t]+|[ \t])"
    r"(?:--([A-Za-z0-9][A-Za-z0-9_-]{1,63})(?:[ \t]*[:=]|(?=\s|$))"
    r"|\\*(['\"]?)([A-Za-z0-9_.-]{1,64})(?:\\*\2)?[ \t]*[:=])"
)
_DIAG_BLANK_RE = re.compile(r"\s*")
# A stray quote after a string, and the next item of the list, which is a flag.
_DIAG_STRAY_QUOTE_FLAG_RE = re.compile(
    r"(['\"])[ \t]*,[ \t]*\\*\1--[A-Za-z0-9]"
)
# What comes before a key that _diag_is_kept_key looks for, and that key. Each
# character of the former matches in one way only.
_DIAG_KEPT_GAP_RE = re.compile(r"(?:[\s'\"\\,;(&|\])}{]|(?<=\\)[rnt])*")
_DIAG_KEPT_QUOTE_RE = re.compile(r"\\*['\"]")
_DIAG_KEPT_KEY_RE = re.compile(
    r"--([A-Za-z0-9][A-Za-z0-9_-]{1,63})(?:[ \t]*[:=]|(?=[ \t]|\\*['\"]))"
    r"|(?:-[ \t]+)?([A-Za-z0-9_.-]{1,64})(?:\\*['\"])?[ \t]*[:=]"
)
# The marker for the value of that key, or the quote that ends the string with it.
_DIAG_KEPT_VALUE_RE = re.compile(
    r"(?:\s|\\+[rnt])*(?:(?:\\*['\"](?:\s|\\+[rnt])*,(?:\s|\\+[rnt])*)?"
    r"(\\*['\"])?(\[REDACTED\])(?(1)\1)|\\*['\"])"
)
# What comes after that marker when nothing else of the string was kept.
_DIAG_KEPT_KEY_END_RE = re.compile(
    r"(?:\s|\\+[rnt])*(?:(?:,(?:\s|\\+[rnt])*)*(\\*['\"])"
    r"|,(?:\s|\\+[rnt])*(?![\w.-]{1,64}[=:])|[)\]}]|--|\Z)"
)
# An empty string that is all of the value of a key, as no more text touches it.
_DIAG_EMPTY_KEY_VALUE_RE = re.compile(
    r"(\\*)(['\"])\1\2(?=\\*['\"]?(?:[\s;,&|)\]}]|\\+[rnt]|\Z))"
)


def _diag_starts_sensitive_flag_or_key(
    text: str, pos: int, stop: int | None = None
) -> bool:
    """True when ``text[pos:stop]`` begins with a sensitive flag or key."""
    end = len(text) if stop is None else stop
    fm = _DIAG_GLUE_FLAG_AFTER_RE.match(text, pos, end)
    if fm is not None and _diag_is_sensitive_list_flag(fm.group(1)):
        return True
    km = _DIAG_GLUE_KEY_PREFIX_RE.match(text, pos, end)
    return km is not None and _diag_is_sensitive_list_flag(km.group(1))


def _diag_embedded_key_has_value(text: str, key_end: int) -> bool:
    """True when a value may start at `key_end`, right after a sensitive key that
    _DIAG_EMBEDDED_SENSITIVE_KEY_RE found. A key without one gives way to the key after
    it, but only to one that _diag_next_embedded_sensitive_key finds too. This is
    sanitize._embedded_key_has_value."""
    val = key_end
    while val < len(text) and text[val] in " \t":
        val += 1
    if val >= len(text):
        return True
    if text[val] in ";,&|)]}":
        return False
    empty = _DIAG_EMPTY_KEY_VALUE_RE.match(text, val)
    gap = key_end
    if empty is not None:
        val = gap = empty.end()
        while val < len(text) and text[val] in " \t":
            val += 1
    is_found = (
        val > gap
        and (m := _DIAG_EMBEDDED_SENSITIVE_KEY_RE.match(text, val - 1)) is not None
        and _diag_is_sensitive_list_flag(m.group(1) or m.group(3))
    )
    if empty is None:
        return not is_found
    return not is_found and _diag_starts_sensitive_flag_or_key(text, val)


def _diag_next_embedded_sensitive_key(
    text: str, start: int, state: list[int]
) -> tuple[int, int]:
    """Returns `(match_start, match_end)` of the first delimited sensitive flag
    or key assignment at or after `start`, or `(len(text), len(text))`,
    memoized monotonically in `state`. This is
    sanitize._next_embedded_sensitive_key."""
    if state[0] != -1 and state[0] <= start <= state[1]:
        return state[1], state[2]
    pos = start
    stop = len(text)
    found_start = stop
    found_end = stop
    while (m := _DIAG_EMBEDDED_SENSITIVE_KEY_RE.search(text, pos)) is not None:
        key_name = m.group(1) or m.group(3)
        if key_name and _diag_is_sensitive_list_flag(key_name):
            if _diag_embedded_key_has_value(text, m.end()):
                found_start = m.start()
                found_end = m.end()
                break
        pos = m.start() + 1
    state[0] = start
    state[1] = found_start
    state[2] = found_end
    return found_start, found_end


def _diag_glue_delim_collides(
    text: str, scan_from: int, scan_end: int, next_key_cache: list[int]
) -> bool:
    """True when a delimiter in ``text[scan_from:scan_end]`` introduces a shell
    chain or sensitive flag/key rather than continuing a glued value. This is
    sanitize._glue_delim_collides."""
    emb_start, emb_end = _diag_next_embedded_sensitive_key(
        text, scan_from, next_key_cache
    )
    if emb_start < scan_end and text[emb_end:scan_end].strip():
        return True
    stop = len(text)
    pos = scan_from
    while (m := _DIAG_GLUE_DELIM_RE.search(text, pos, scan_end)) is not None:
        d_pos = m.start()
        if (
            text[d_pos] == "]"
            and d_pos >= 9
            and text[d_pos - 9 : d_pos + 1] == "[REDACTED]"
        ):
            pos = d_pos + 1
            continue
        p = _DIAG_LINE_GAP_RE.match(text, d_pos + 1).end()
        if p < stop and _DIAG_GLUE_CHAIN_AFTER_RE.match(text, p) is not None:
            return True
        p = _DIAG_GLUE_RUN_RE.match(text, p).end()
        if p < stop and _diag_starts_sensitive_flag_or_key(text, p):
            return True
        pos = max(d_pos + 1, min(p, scan_end))
    return False


def _diag_is_list_string_next(
    text: str, end: int, first: str, first_run: int
) -> bool:
    """True when another string of the same item of the list comes at `end`. This is
    sanitize._is_list_string_next."""
    gap_end = _DIAG_LINE_GAP_RE.match(text, end).end()
    next_q_at = _diag_backslashes_end(text, gap_end)
    next_q = text[next_q_at : next_q_at + 1]
    return next_q in ("'", '"') and _diag_fits_list_quote(
        next_q, next_q_at - gap_end, first, first_run
    )


def _diag_ends_list_item(
    text: str,
    end: int,
    item_end_re: re.Pattern[str],
    first: str,
    first_run: int,
) -> bool:
    """True when the string that ends at `end`, with a secret key as the last thing
    in it, ends an item of the list as `item_end_re` tells, or another string of that
    item comes next. Else the value of the key does. This is
    sanitize._ends_list_item."""
    if item_end_re.match(text, end) is not None:
        return True
    return _diag_is_list_string_next(text, end, first, first_run)


def _diag_before_key_delim(text: str, lo: int, key_at: int) -> int:
    """Returns where the delimiter and the spaces before the key at `key_at` start,
    but not before `lo`. This is sanitize._before_key_delim."""
    while key_at > lo and text[key_at - 1] in " \t,;(&|":
        key_at -= 1
    return key_at


def _diag_closes_kept_quote(
    tok: str, opening: str, sq_unit: int = 1
) -> bool:
    """True when quote token `tok` closes a string opened by `opening` at
    single-quote backslash unit `sq_unit`. This is
    sanitize._closes_kept_quote."""
    if not opening or not tok or tok[-1] != opening[-1]:
        return False
    o_run, bs = len(opening) - 1, len(tok) - 1
    if opening[-1] == '"':
        return bs % (2 * (o_run + 1)) == o_run
    if o_run == 0:
        return bs % (2 * sq_unit) == 0
    return bs >= o_run and (bs - o_run) % (4 * o_run) == 0


def _diag_is_kept_key(
    text: str,
    pos: int,
    item_end_re: re.Pattern[str],
    first: str,
    first_run: int,
    state: dict[str, Any],
    opening: str = "",
    sq_unit: int = 1,
) -> bool:
    """Tells whether a secret key comes at `pos`, or after quotes, spaces, and
    delimiters there, that an earlier pass kept when it cut a string before it (see
    _diag_list_chunk_state), which it does not if the string that the key ends also ends
    the item as `item_end_re` tells. `state` keeps the last answer per opening quote, so
    that a long run of empty strings is read once. `opening` is the quote that opens
    the string, if more strings after it are of the same value. This is
    sanitize._is_kept_key."""
    cached = state.get(opening)
    if cached is not None and cached[0] <= pos <= cached[1]:
        return cached[2]
    gap_key = (sq_unit, first, first_run, item_end_re)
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
        gap_end = key_at = _DIAG_KEPT_GAP_RE.match(text, pos).end()
        quote_map = {}
        state["\x00"] = (pos, gap_end, gap_key, quote_map)
    cur_open = opening
    alt_open = ""
    safe_end = gap_end
    visited_states: list[tuple[str, str, int]] = []
    for qm in _DIAG_KEPT_QUOTE_RE.finditer(text, pos, gap_end):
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
        elif _diag_closes_kept_quote(tok, cur_open, sq_unit):
            cur_open = ""
            alt_open = ""
        elif not alt_open and _diag_fits_list_quote(
            tok[-1], len(tok) - 1, first, first_run
        ):
            alt_open = tok
    key_end = -1
    # The value of a key may start with another key (`token=token=v`).
    for _ in range(4):
        m = _DIAG_KEPT_KEY_RE.match(text, key_at)
        if m is None or not _diag_is_sensitive_list_flag(m.group(1) or m.group(2)):
            break
        key_end = m.end()
        key_at = _DIAG_KEPT_GAP_RE.match(text, key_end).end()
    is_kept = False
    if key_end != -1 and (m := _DIAG_KEPT_VALUE_RE.match(text, key_end)) is not None:
        # Its value is a marker, or comes after the quote that ends the string.
        if m.group(2) is not None:
            key_end_m = _DIAG_KEPT_KEY_END_RE.match(text, m.end())
            if key_end_m is not None:
                is_kept = True
                # Another string after the one that the quote ends is more of the value.
                if "," not in m.group():
                    line_end = len(text)
                    for nl_ch in ("\r", "\n"):
                        nl = text.find(nl_ch, m.end(), line_end)
                        if nl != -1:
                            line_end = nl
                    cur_closed = False
                    alt_next = False
                    for qm in _DIAG_KEPT_QUOTE_RE.finditer(text, m.end(), line_end):
                        tok = qm.group()
                        if cur_open and _diag_closes_kept_quote(tok, cur_open, sq_unit):
                            cur_closed = True
                            if (
                                _DIAG_AFTER_STRING_RE.match(text, qm.end()) is None
                                or _diag_is_list_string_next(
                                    text, qm.end(), first, first_run
                                )
                            ):
                                is_kept = False
                            break
                        if (
                            _diag_fits_list_quote(
                                tok[-1], len(tok) - 1, first, first_run
                            )
                            or alt_open
                            and _diag_closes_kept_quote(tok, alt_open, sq_unit)
                        ) and (
                            _DIAG_AFTER_STRING_RE.match(text, qm.end()) is None
                            or _diag_is_list_string_next(
                                text, qm.end(), first, first_run
                            )
                        ):
                            alt_next = True
                            if not cur_open:
                                is_kept = False
                                break
                    if not cur_closed and alt_next:
                        is_kept = False
        else:
            q_end = m.end()
            q_tok = text[q_end - 1 - _diag_leading_backslashes(text, q_end - 1) : q_end]
            is_kept = (
                bool(cur_open)
                and not alt_open
                and _diag_closes_kept_quote(q_tok, cur_open, sq_unit)
                and not _diag_ends_list_item(
                    text, q_end, item_end_re, first, first_run
                )
            )
    for prev_st in visited_states:
        quote_map[prev_st] = is_kept
    state[opening] = (pos, safe_end, is_kept)
    return is_kept


def _diag_next_sensitive_list_flag(
    text: str, start: int, state: list[int], stop: int | None = None
) -> int:
    """Returns the first sensitive `_DIAG_LIST_FLAG_RE` match index in
    `[start, stop)`, or `stop` (default `len(text)`) if none exists, memoized
    monotonically in `state`. This is sanitize._next_sensitive_list_flag."""
    end = len(text) if stop is None else stop
    if (
        state[0] != -1
        and state[0] <= start <= state[1]
        and (len(state) < 4 or state[3] >= end)
    ):
        if state[1] >= end:
            return end
        if len(state) >= 4 and state[2] <= end:
            return state[1]
    pos = start
    found = end
    found_end = end
    while (m := _DIAG_LIST_FLAG_RE.search(text, pos, end)) is not None:
        f_q, f_run = m[2], len(m[1])
        if (
            f_run in ((0, 1, 3, 7) if f_q == '"' else (0, 1, 2, 4, 8))
            and _diag_fits_list_quote(m[5], len(m[4]), f_q, f_run)
            and _diag_is_sensitive_list_flag(m[3])
        ):
            found = m.start()
            found_end = m.end()
            break
        next_pos = text.rfind(",", m.end(3), m.start(4))
        pos = next_pos if next_pos > m.start() else m.end()
    state[:] = start, found, found_end, end
    return found


def _diag_list_chunk_state(
    text: str,
    quote_at: int,
    quote: str,
    run: int,
    unit: int,
    inner_opened: int,
    chunk_close_cache: dict[tuple[str | int, ...], tuple[int, ...]],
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
    """Returns `(closed, clean, collided, cut_at)` for a quoted continuation
    chunk at `quote_at`: whether a matching quote closes it before a valid
    post-string delimiter, whether that close avoids trailing a delimited secret
    key or quote collision, whether a quote collision occurred, and the
    truncation index `cut_at` (or `-1` if none) before an embedded sensitive
    flag or key. `established` tells that a string of the value that is no flag
    comes before the chunk, and `after_flag` that the first string of the value is
    a flag. This is sanitize._list_chunk_state."""
    cache_key = (
        quote,
        run,
        unit,
        inner_opened,
        first,
        first_run,
        list_opened,
        around,
        established,
        after_flag,
    )
    cached = chunk_close_cache.get(cache_key)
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
    item_end_re = _DIAG_KEY_ITEM_END_RE if after_flag else _DIAG_LIST_CHUNK_ITEM_END_RE
    # A glued scan of an established value goes on the same way from any string of it
    # that it comes to, so a scan that starts later takes over the result there.
    scan_states: list[tuple[str | int, ...]] = []
    known = None
    while closed:
        if established and (unquoted_scan_from != -1 or quoted_scan_from != -1):
            scan_state = (
                *cache_key,
                end,
                unquoted_scan_from,
                quoted_scan_from,
                quoted_delim_from,
                quoted_glue_start == quoted_scan_from,
            )
            known = chunk_close_cache.get(scan_state)
            if known is not None:
                break
            scan_states.append(scan_state)
        if quote == "'" and run:
            end, closed = _diag_escaped_quote_end(
                text, end, run, unit, inner_opened
            )
            if not closed:
                break
        else:
            end, closed = _diag_string_end(text, end, unit, inner_opened, False)
            if not closed:
                break
            # Each escaped backslash before the quote leaves it a closing one (`"a\\"`).
            if _diag_leading_backslashes(text, end - 1) % (2 * unit) != (
                unit - 1 if quote == '"' else 0
            ):
                continue
        content_end = end - unit if quote == '"' else end - 1 - run
        if unquoted_scan_from != -1:
            flag_at = _diag_next_sensitive_list_flag(
                text, unquoted_scan_from, next_flag_cache
            )
            if flag_at < content_end or _diag_glue_delim_collides(
                text, unquoted_scan_from, content_end, next_key_cache
            ):
                collided = True
                if established and flag_at < content_end:
                    cut_at = quote_at + 1
                break
            unquoted_scan_from = content_end
        if quoted_scan_from != -1:
            flag_at = _diag_next_sensitive_list_flag(
                text, quoted_delim_from, next_flag_cache
            )
            if flag_at < content_end or _diag_glue_delim_collides(
                text, quoted_delim_from, content_end, next_key_cache
            ):
                collided = True
                if established and flag_at < content_end:
                    cut_at = quote_at + 1
                elif (
                    not (established or quote_only_prefix)
                    and emb_start < content_end
                    and not _diag_starts_sensitive_flag_or_key(
                        text, quote_at + 1, content_end
                    )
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
            flag_at = _diag_next_sensitive_list_flag(
                text, quote_at + 1, next_flag_cache
            )
            emb_start, emb_end = _diag_next_embedded_sensitive_key(
                text, quote_at + 1, next_key_cache
            )
            hit_at = flag_at if flag_at < content_end else content_end
            if (
                established
                and hit_at < content_end
                and _diag_ends_list_item(text, end, item_end_re, first, first_run)
            ):
                hit_at = content_end
            # The string before an established value is no flag, so all of the value
            # is secret, whatever keys it holds.
            if (
                not established
                and emb_start < content_end
                and text[emb_end:content_end].strip()
                and not _diag_is_list_string_next(text, end, first, first_run)
            ):
                # A key may come before it, at the start of the string.
                hit_at = min(
                    hit_at,
                    quote_at + 1
                    if _diag_starts_sensitive_flag_or_key(
                        text, quote_at + 1, content_end
                    )
                    else emb_start,
                )
                is_whole_item = (
                    _DIAG_LIST_CHUNK_ITEM_END_RE.match(text, end) is not None
                    or _diag_continues_list_chunk(
                        text,
                        end,
                        first,
                        first_run,
                        list_opened,
                        around,
                        pair_memo,
                        end_cache,
                    )
                )
            elif (
                not established
                and (
                    emb_start < content_end
                    or _diag_starts_sensitive_flag_or_key(text, quote_at + 1)
                )
                and not _diag_continues_list_chunk(
                    text,
                    end,
                    first,
                    first_run,
                    list_opened,
                    around,
                    pair_memo,
                    end_cache,
                )
            ):
                hit_at = min(
                    hit_at,
                    emb_start if emb_start < content_end else quote_at + 1,
                )
            if hit_at < content_end:
                has_delimited_key = True
                cut_at = hit_at
                break
        key_info = (
            None
            if established
            else _diag_key_before_value(text, quote_at + 1, content_end)
        )
        if (
            key_info is not None
            and key_info[0] > quote_at + 1
            and text[key_info[0] - 1] in " \t,;(&|"
            and _diag_is_sensitive_list_flag(text[key_info[0] : key_info[1]])
            and not _diag_continues_list_chunk(
                text,
                end,
                first,
                first_run,
                list_opened,
                around,
                pair_memo,
                end_cache,
            )
        ):
            has_delimited_key = True
            if unquoted_scan_from == -1 and quoted_scan_from == -1:
                flag_at = _diag_next_sensitive_list_flag(
                    text, quote_at + 1, next_flag_cache
                )
                cut_at = min(flag_at, key_info[0] - 1)
            break
        glued_at, is_unquoted_glue, empty_end = _diag_adj_empty_glued_end(
            text, end, quote, run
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
                    and _DIAG_GLUE_RUN_RE.fullmatch(
                        text, quote_prefix_from, content_end
                    )
                    is None
                ):
                    quote_only_prefix = False
                quote_prefix_from = content_end
            if (
                glued_key_from == -1
                and (not established or content_end == quote_at + 1)
                and _diag_starts_sensitive_flag_or_key(text, glued_at)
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
        if _DIAG_AFTER_STRING_RE.match(text, end) is None and not (
            quote == "'"
            and run
            and (after_q := _diag_backslashes_end(text, end)) < len(text)
            and text[after_q] == "'"
            and after_q - end == run
        ):
            if (
                glued_key_from == -1
                and (not established or content_end == quote_at + 1)
                and _diag_starts_sensitive_flag_or_key(text, end)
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
                    elif (esc_at := _diag_escape_start(text, quote_at + 1, dash_at)) < dash_at:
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
                _diag_is_word_char(text, content_end - 1)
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
                or not _diag_ends_list_item(
                    text, end, _DIAG_KEY_ITEM_END_RE, first, first_run
                )
            ):
                cut_at = glued_key_from
        elif glued_empty_key_at != -1:
            if established:
                if _diag_is_kept_key(
                    text,
                    glued_empty_key_at,
                    _DIAG_KEY_ITEM_END_RE,
                    first,
                    first_run,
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
            and _DIAG_AFTER_STRING_RE.match(text, end) is not None
            and (key_info := _diag_key_before_value(text, quote_at + 1, content_end))
            is not None
            and _diag_is_sensitive_list_flag(text[key_info[0] : key_info[1]])
        ):
            key_cut_at = _diag_before_key_delim(text, quote_at + 1, key_info[0])
            if not _diag_ends_list_item(
                text, end, item_end_re, first, first_run
            ):
                cut_at = key_cut_at
        has_delimited_key = cut_at != -1
    if (
        known is None
        and not closed
        and quote == "'"
        and run
        and unquoted_scan_from != -1
        and _diag_glue_delim_collides(
            text, unquoted_scan_from, end, next_key_cache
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
            if _diag_glue_delim_collides(
                text, quoted_delim_from, end, next_key_cache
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
        chunk_close_cache[scan_state] = (
            end,
            closed,
            collided,
            has_delimited_key,
            cut_at,
            unquoted_scan_from,
        )
    if not (has_delimited_key or collided):
        # A string that no quote closes ends with its line or the string around it, so
        # a key after `end` is not in it.
        scan_end = max(end, quote_at + 1)
        red_at = (
            -1
            if established
            else text.find("[REDACTED]", quote_at + 1, scan_end)
        )
        while red_at != -1:
            key_info = _diag_key_before_value(text, quote_at + 1, red_at)
            if (
                key_info is not None
                and text[key_info[0] - 1] in " \t,;(&|'\"["
                and _diag_is_sensitive_list_flag(text[key_info[0] : key_info[1]])
            ):
                has_delimited_key = True
                if not closed:
                    limit = key_info[0]
                if unquoted_scan_from == -1 and quoted_scan_from == -1:
                    k_pos = key_info[0]
                    if k_pos >= quote_at + 3 and text[k_pos - 2 : k_pos] == "--":
                        k_pos -= 2
                    flag_at = _diag_next_sensitive_list_flag(
                        text, quote_at + 1, next_flag_cache
                    )
                    emb_start, _ = _diag_next_embedded_sensitive_key(
                        text, quote_at + 1, next_key_cache
                    )
                    hit = min(flag_at, emb_start, k_pos)
                    if hit >= quote_at + 1:
                        cut_at = hit
                break
            red_at = text.find("[REDACTED]", red_at + 10, scan_end)
        if not has_delimited_key and (closed or unquoted_scan_from == -1):
            flag_at = _diag_next_sensitive_list_flag(
                text, quote_at + 1, next_flag_cache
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
                emb_start, emb_end = _diag_next_embedded_sensitive_key(
                    text, quote_at + 1, next_key_cache
                )
                if emb_start < scan_end and text[emb_end:scan_end].strip():
                    hit_at = min(hit_at, emb_start)
                if _diag_starts_sensitive_flag_or_key(
                    text, quote_at + 1, scan_end
                ):
                    hit_at = quote_at + 1
            if hit_at < scan_end and (
                bisected_flag
                or not (
                    established
                    and closed
                    and _diag_ends_list_item(text, end, item_end_re, first, first_run)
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
    chunk_close_cache[cache_key] = (
        quote_at,
        limit,
        closed,
        clean,
        collided,
        cut_at,
    )
    return closed, clean, collided, cut_at


def _diag_cut_list_value(
    text: str,
    found: list[tuple[int, int]],
    first_span: int,
    key_at: int,
) -> None:
    """Takes what comes from `key_at` on out of the spans in `found` of a value, of
    which the first is that of a flag, keeping any range that holds a sensitive list
    flag so the outer scan never moves backward. This is sanitize._cut_list_value."""
    popped: list[tuple[int, int]] = []
    while len(found) > first_span and found[-1][1] > key_at:
        popped.append(found.pop())
    if not popped:
        return
    limit = popped[0][1]
    cut = popped.pop()
    prefix_end = key_at
    while prefix_end > cut[0] and text[prefix_end - 1] in " \t\\'\"":
        prefix_end -= 1
    if prefix_end > cut[0]:
        found.append((cut[0], prefix_end))
    elif len(found) == first_span + 1:
        # Nothing but the flag is left.
        found.pop()
    flag_at = _diag_next_sensitive_list_flag(
        text, max(cut[0], key_at), [-1, -1], limit
    )
    if flag_at < cut[1]:
        found.append((flag_at, cut[1]))
        found.extend(reversed(popped))
    elif flag_at < limit:
        for span in reversed(popped):
            if span[1] > flag_at:
                found.append(span)


def _diag_list_flag_values(text: str) -> list[tuple[int, int]]:
    """Returns where the values start and end that come after a secret flag in the repr
    or the JSON of a list, or in a call (`['--password', 'v']`).

    A value may be more than one string, as Python joins them and `pprint` splits a long
    one. In text that was cut, it ends with its line or with the string of JSON around
    it. Another flag is no value, nor is a flag of one letter. This is
    sanitize._collect_list_flag_spans."""
    found: list[tuple[int, int]] = []
    levels = [0, 0]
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
    pos = 0
    while (m := _DIAG_LIST_FLAG_RE.search(text, pos)) is not None:
        # The next item may be a flag too.
        pos = text.rfind(",", m.end(3), m.start(4))
        first, first_run, quote_at = m[2], len(m[1]), m.end() - 1
        if (
            first_run not in ((0, 1, 3, 7) if first == '"' else (0, 1, 2, 4, 8))
            or not _diag_fits_list_quote(m[5], len(m[4]), first, first_run)
            or not _diag_is_sensitive_list_flag(m[3])
        ):
            continue
        # A quote in an item before the flag opens no string of JSON
        # (`['"', '--password'`).
        opened = around = _diag_open_levels(text, levels, m.start(4))
        for unit in (1, 2, 4, 8):
            if opened & unit:
                if _diag_unquoted_dq_open_at(text, m.start(4), unit, memo) == -1:
                    opened &= ~unit
                    around &= ~unit
                elif not _diag_starts_json_string(text, m.start(4), unit, memo):
                    around &= ~unit
        first_chunk = True
        flag_first = False
        after_flag = False
        is_plain = False
        is_redacted_before = False
        kept_key_cache.clear()
        pending_flag: tuple[int, int] | None = None
        first_span = len(found)
        while True:
            start = quote_at + 1
            run = _diag_leading_backslashes(text, quote_at)
            end, closed = _diag_list_string_end(text, quote_at, around, end_cache)
            val_end = end - 1 - run if closed else end
            is_marker = val_end - start == 10 and text.startswith(
                "[REDACTED]", start
            )
            is_blank = _DIAG_BLANK_RE.match(text, start, val_end).end() == val_end
            if first_chunk:
                flag_first = text.startswith("--", start, val_end) or (
                    val_end - start == 2
                    and _DIAG_SHORT_FLAG_RE.match(text, start, val_end)
                    is not None
                )
                after_flag = flag_first
                # A marker may stand for a flag that an earlier pass masked.
                is_plain = not (flag_first or is_marker)
                first_chunk = False
            elif val_end > start:
                flag_first = False
            if pending_flag is not None and not is_blank:
                p_start, p_end = pending_flag
                if _DIAG_MARKER_RE.fullmatch(text, p_start, p_end) is None:
                    found.append((p_start, p_end))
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
                    next_start = _DIAG_LINE_GAP_RE.match(text, end).end()
                    next_quote_at = _diag_backslashes_end(text, next_start)
                    raw_ends_json = (
                        text[next_quote_at : next_quote_at + 1] == '"'
                        and _diag_match_json_string_end(text, next_quote_at)
                        is not None
                    )
                    cached_cont = (next_start, next_quote_at, raw_ends_json)
                    cont_cache[end] = cached_cont
                next_start, next_quote_at, raw_ends_json = cached_cont
                next_run = next_quote_at - next_start
                next_q = text[next_quote_at : next_quote_at + 1]
                same_dq = first == '"' and next_q == '"' and next_run == first_run
                ends_json = raw_ends_json and not (same_dq and next_start > end)
                # Where an earlier pass cut the next string. That pass put a marker
                # before the key there if it masked text of that string.
                earlier_cut_at = -1
                if (
                    is_redacted_before
                    and not is_flag_first
                    and next_q in ("'", '"')
                ):
                    has_marker = text.startswith("[REDACTED]", next_quote_at + 1)
                    cut_at = next_quote_at + (11 if has_marker else 1)
                    if _diag_is_kept_key(
                        text,
                        cut_at,
                        _DIAG_LIST_CHUNK_ITEM_END_RE,
                        first,
                        first_run,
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
                    and _diag_is_adj_empty_continuation(
                        text, next_quote_at, next_q, next_run, empty_cache
                    )
                )
                # All of a value that starts with no flag is secret, whatever keys,
                # quotes, and backslashes it holds. Only a quote that may close a string
                # around the list may end it.
                is_secret = (
                    is_plain
                    and not raw_ends_json
                    and _DIAG_STRAY_QUOTE_FLAG_RE.match(text, next_quote_at) is None
                    and not (
                        next_q == '"'
                        and opened & (next_run + 1)
                        and not _diag_is_word_char(text, next_quote_at + 1)
                    )
                )
                if is_secret and next_q in ("'", '"'):
                    next_end, _ = _diag_list_string_end(
                        text, next_quote_at, around, end_cache
                    )
                    flag_at = _diag_next_sensitive_list_flag(
                        text, next_quote_at + 1, next_flag_cache
                    )
                    # No string holds another item of the list with its own kind of quote,
                    # nor bisects a nested sensitive list flag before its value begins.
                    is_secret = flag_at >= next_end or (
                        not text.startswith(
                            "\\" * next_run + next_q,
                            _DIAG_LINE_GAP_RE.match(text, flag_at + 1).end(),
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
                        if not _diag_is_word_char(text, next_quote_at + 1):
                            if not same_dq:
                                is_stray_quote = True
                            elif _diag_quotes_pair_up(
                                text,
                                next_quote_at + 1,
                                next_run + 1,
                                around & next_run,
                                False,
                                pair_memo,
                            ):
                                is_stray_quote = True
                            elif (
                                _DIAG_AFTER_STRING_RE.match(text, next_quote_at + 1)
                                is not None
                            ):
                                chunk_closed, chunk_clean, _, chunk_cut_at = (
                                    _diag_list_chunk_state(
                                        text,
                                        next_quote_at,
                                        '"',
                                        next_run,
                                        next_run + 1,
                                        around & next_run,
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
                                is_stray_quote = not chunk_clean or (
                                    not chunk_closed
                                    and _DIAG_AFTER_PUNCT_STRAY_RE.match(
                                        text, next_quote_at + 1
                                    )
                                    is not None
                                )
                    elif (
                        next_q in ("'", '"')
                        and (next_start == end or raw_ends_json)
                        and (
                            _DIAG_AFTER_STRING_RE.match(text, next_quote_at + 1)
                            is not None
                            or (
                                next_q == "'"
                                and next_run > 0
                                and (
                                    after_em := _diag_backslashes_end(
                                        text, next_quote_at + 1
                                    )
                                )
                                < len(text)
                                and text[after_em] == "'"
                                and after_em - (next_quote_at + 1) == next_run
                            )
                        )
                    ):
                        q_opened = (around & next_run) if next_q == '"' else around
                        q_unit = (
                            next_run + 1
                            if next_q == '"'
                            else 1 << around.bit_length()
                        )
                        chunk_closed, chunk_clean, chunk_collided, chunk_cut_at = (
                            _diag_list_chunk_state(
                                text,
                                next_quote_at,
                                next_q,
                                next_run,
                                q_unit,
                                q_opened,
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
                            (
                                after_em := _diag_backslashes_end(
                                    text, next_quote_at + 1
                                )
                            )
                            < len(text)
                            and text[after_em] == next_q
                            and after_em - (next_quote_at + 1) == next_run
                        )
                        punct_stray = (
                            _DIAG_AFTER_PUNCT_STRAY_RE.match(
                                text, next_quote_at + 1
                            )
                            is not None
                        )
                        closed_punct_stray = (
                            punct_stray
                            and text[next_quote_at + 1 : next_quote_at + 2]
                            not in " \t"
                        )
                        esc_empty_stray = False
                        if (
                            is_flag_first
                            and is_empty_next
                            and next_q == "'"
                            and next_run > 0
                        ):
                            em_start = after_em + 1
                            em_cached = esc_empty_cache.get(next_run)
                            if (
                                em_cached is not None
                                and em_cached[0] <= em_start <= em_cached[1]
                                and (em_start - em_cached[0]) % (2 * (next_run + 1))
                                == 0
                            ):
                                esc_empty_stray = em_cached[2]
                            else:
                                em_cur = em_start
                                n_text = len(text)
                                while True:
                                    em_o = _diag_backslashes_end(text, em_cur)
                                    if (
                                        em_o >= n_text
                                        or text[em_o] != "'"
                                        or em_o - em_cur != next_run
                                    ):
                                        break
                                    em_c = _diag_backslashes_end(text, em_o + 1)
                                    if (
                                        em_c >= n_text
                                        or text[em_c] != "'"
                                        or em_c - (em_o + 1) != next_run
                                    ):
                                        break
                                    em_cur = em_c + 1
                                esc_empty_stray = (
                                    _DIAG_AFTER_PUNCT_STRAY_RE.match(text, em_cur)
                                    is not None
                                )
                                esc_empty_cache[next_run] = (
                                    em_start,
                                    em_cur,
                                    esc_empty_stray,
                                )
                        if chunk_closed and (
                            (is_flag_first and not chunk_clean)
                            or (
                                (
                                    (
                                        closed_punct_stray
                                        and (
                                            after_flag
                                            or _DIAG_STRAY_QUOTE_FLAG_RE.match(
                                                text, next_quote_at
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
                                and _diag_quotes_pair_up(
                                    text,
                                    next_quote_at + 1,
                                    q_unit,
                                    q_opened,
                                    False,
                                    pair_memo,
                                )
                                and (
                                    not is_empty_next
                                    or _DIAG_AFTER_PUNCT_STRAY_RE.match(
                                        text, after_em + 1
                                    )
                                    is not None
                                )
                            )
                        ):
                            is_stray_quote = True
                        elif not chunk_closed and is_flag_first and not is_empty_next:
                            is_stray_quote = True
                        elif (
                            not chunk_closed
                            and is_flag_first
                            and next_start > end
                        ):
                            check_unclosed = True
                    elif is_flag_first and next_q in ("'", '"'):
                        q_opened = (around & next_run) if next_q == '"' else around
                        q_unit = (
                            next_run + 1
                            if next_q == '"'
                            else 1 << around.bit_length()
                        )
                        chunk_closed, chunk_clean, _, chunk_cut_at = (
                            _diag_list_chunk_state(
                                text,
                                next_quote_at,
                                next_q,
                                next_run,
                                q_unit,
                                q_opened,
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
                        )
                        if not chunk_clean or (
                            _DIAG_AFTER_PUNCT_STRAY_RE.match(
                                text, next_quote_at + 1
                            )
                            is not None
                            and (
                                not chunk_closed
                                or (
                                    (next_q == '"' or next_run == 0)
                                    and _diag_quotes_pair_up(
                                        text,
                                        next_quote_at + 1,
                                        q_unit,
                                        q_opened,
                                        False,
                                        pair_memo,
                                    )
                                )
                            )
                        ):
                            is_stray_quote = True
                        elif not chunk_closed and next_start > end:
                            check_unclosed = True
                    elif next_q in ("'", '"') and _diag_fits_list_quote(
                        next_q, next_run, first, first_run
                    ):
                        q_opened = (
                            (around & next_run) if next_q == '"' else around
                        )
                        q_unit = (
                            next_run + 1
                            if next_q == '"'
                            else 1 << around.bit_length()
                        )
                        chunk_closed, _, chunk_collided, chunk_cut_at = (
                            _diag_list_chunk_state(
                                text,
                                next_quote_at,
                                next_q,
                                next_run,
                                q_unit,
                                q_opened,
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
                        )
                        if chunk_cut_at != -1:
                            is_stray_quote = True
                    if check_unclosed:
                        # What comes after its line or the string of JSON around it is not
                        # in it.
                        next_end, _ = _diag_list_string_end(
                            text, next_quote_at, around, end_cache
                        )
                        is_stray_quote = _diag_next_sensitive_list_flag(
                            text, next_quote_at + 1, next_flag_cache
                        ) < next_end or _diag_glue_delim_collides(
                            text, next_quote_at + 1, next_end, next_key_cache
                        )
                elif not ends_json and next_q in ("'", '"'):
                    q_opened = (around & next_run) if next_q == '"' else around
                    q_unit = (
                        next_run + 1
                        if next_q == '"'
                        else 1 << around.bit_length()
                    )
                    _, chunk_clean, _, chunk_cut_at = _diag_list_chunk_state(
                        text,
                        next_quote_at,
                        next_q,
                        next_run,
                        q_unit,
                        q_opened,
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
                    and _diag_fits_list_quote(
                        next_q, next_run, first, first_run
                    )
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
                        bs = _diag_leading_backslashes(text, prefix_end - 1)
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
                            if (
                                _DIAG_MARKER_RE.fullmatch(text, p_start, p_end)
                                is None
                            ):
                                found.append((p_start, p_end))
                        if (
                            val_end > start
                            and _DIAG_MARKER_RE.fullmatch(text, start, val_end)
                            is None
                        ):
                            found.append((start, val_end))
                        if (
                            _DIAG_MARKER_RE.fullmatch(
                                text, prefix_start, prefix_end
                            )
                            is None
                        ):
                            found.append((prefix_start, prefix_end))
                        pos = chunk_cut_at
                        break
                    is_stray_quote = True
                has_continuation = (
                    next_q in ("'", '"')
                    and _diag_fits_list_quote(next_q, next_run, first, first_run)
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
                    f_at = _diag_next_sensitive_list_flag(
                        text, start, next_flag_cache
                    )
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
                    and _DIAG_MARKER_RE.fullmatch(text, start, val_end) is None
                ):
                    found.append((start, val_end))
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
                    key_at, _ = _diag_next_embedded_sensitive_key(
                        text, m.end(), next_key_cache
                    )
                    item_end_re = _DIAG_LIST_CHUNK_ITEM_END_RE
                    key_info = _diag_key_before_value(
                        text,
                        start,
                        val_end - _diag_leading_backslashes(text, val_end),
                    )
                    if key_info is not None and _diag_is_sensitive_list_flag(
                        text[key_info[0] : key_info[1]]
                    ):
                        # The value of a key at the end may come after the string.
                        item_end_re = _DIAG_KEY_ITEM_END_RE
                        is_flag_key = text.endswith("--", start, key_info[0])
                        key_at = min(key_at, key_info[0] - 2 * is_flag_key)
                    if key_at < end and not (
                        closed
                        and (
                            item_end_re.match(text, end) is not None
                            or raw_ends_json
                            and opened & (next_run + 1)
                            or _DIAG_STRAY_QUOTE_FLAG_RE.match(text, next_quote_at)
                            is not None
                        )
                    ):
                        # The value does not end with its item, so text after it may be
                        # the value of a key in it. Leave all from that key on to what
                        # redacts such keys.
                        _diag_cut_list_value(text, found, first_span, key_at)
                break
            quote_at = next_quote_at
    return found


def _redact_diag_list_flags(text: str) -> str:
    """Masks the values that _diag_list_flag_values finds."""
    parts: list[str] = []
    last = 0
    for start, end in _diag_list_flag_values(text) if "--" in text else ():
        parts += (text[last:start], "[REDACTED]")
        last = end
    return "".join(parts) + text[last:]


def _apply_diag_patterns(text: str, sanitized: bool = False) -> str:
    """Runs each linear fallback secret pattern over `text` once.

    `sanitized` tells that sanitize.py has masked the text already.
    """
    if not sanitized:
        text = _redact_diag_list_flags(text)
    for idx, pat in enumerate(_DIAG_SECRET_PATTERNS):
        if idx == 0:
            text = pat.sub(r"\1 [REDACTED]", text)
        elif idx == 2:
            text = _sub_overlapping(pat, "[REDACTED]", text)
        elif idx == 6:
            text = pat.sub(r"\1[REDACTED]:[REDACTED]@", text)
        elif idx == 7:
            text = _redact_diag_key_values(
                text, pat if sanitized else _DIAG_NAME_END_RE
            )
        else:
            text = pat.sub("[REDACTED]", text)
    return text


# Status prefix kept when sanitize.py is present but fails on an input.
_HTTP_STATUS_PREFIX_RE = re.compile(r"HTTP [0-9]{3}: ")


def _sub_overlapping(pat: re.Pattern[str], repl: str, text: str) -> str:
    """`pat.sub(repl, text)`, where a match may start inside the one before it.

    A match is tried at every start, and overlapping matches are replaced as one.
    Only for a pattern whose matches have a bounded length, so it stays linear.
    """
    spans: list[list[int]] = []
    m = pat.search(text)
    while m is not None:
        start, end = m.span()
        if spans and start < spans[-1][1]:
            spans[-1][1] = max(spans[-1][1], end)
        else:
            spans.append([start, end])
        m = pat.search(text, start + 1)
    if not spans:
        return text
    parts: list[str] = []
    last = 0
    for start, end in spans:
        parts.append(text[last:start])
        parts.append(repl)
        last = end
    parts.append(text[last:])
    return "".join(parts)


def _import_sibling(module_name: str) -> Any | None:
    """Import a sibling module whether loaded as a package or standalone script."""
    pkg = __package__
    if pkg:
        try:
            return importlib.import_module(f"{pkg}.{module_name}")
        except ImportError:
            pass
    try:
        return importlib.import_module(module_name)
    except ImportError:
        return None


def _get_table_schema() -> dict[str, Any]:
    """Load canonical table schema from sibling schema.py with local fallback."""
    schema_mod = _import_sibling("schema")
    if schema_mod is not None and hasattr(schema_mod, "AGENT_EVENTS_TABLE_SCHEMA"):
        return schema_mod.AGENT_EVENTS_TABLE_SCHEMA
    return _FALLBACK_AGENT_EVENTS_TABLE_SCHEMA


def redact_diagnostic(
    text: str, max_chars: int = 1000, *, keep_status_prefix: bool = True
) -> str:
    """Redact credentials from diagnostic text BEFORE truncating to max_chars.

    When sanitize.py is present but fails on the text, the result is a
    redaction marker, alone or after the text's leading status prefix
    (`HTTP 403: `) when `keep_status_prefix` is set.
    """
    if not text:
        return ""
    cleaned = str(text)
    sanitize_mod = _import_sibling("sanitize")
    if sanitize_mod is not None:
        diag_fn = getattr(sanitize_mod, "redact_diagnostic", None)
        used_diag = False
        if callable(diag_fn):
            try:
                diag_limit = max(max_chars * 2, 4096) if max_chars > 0 else 0
                res = diag_fn(cleaned, max_chars=diag_limit)
                if isinstance(res, str):
                    cleaned = res
                    used_diag = True
            except Exception:
                pass
        if not used_diag:
            text_fn = getattr(sanitize_mod, "redact_text", None)
            used_text = False
            # The row sanitizer is only a stand-in when redact_diagnostic is
            # missing; when it is present but fails, fail closed below.
            if callable(text_fn) and not callable(diag_fn):
                try:
                    res = text_fn(cleaned)
                    # Only a `(text, ...)` tuple whose text is a string is
                    # a result; anything else fails closed below.
                    if isinstance(res, tuple):
                        if res and isinstance(res[0], str):
                            cleaned = res[0]
                            used_text = True
                    elif isinstance(res, str):
                        cleaned = res
                        used_text = True
                except Exception:
                    pass
            if not used_text and (callable(diag_fn) or callable(text_fn)):
                # sanitize.py is present but failed on this input: fail closed
                # instead of returning text only the fallback patterns saw.
                prefix = (
                    _HTTP_STATUS_PREFIX_RE.match(cleaned)
                    if keep_status_prefix
                    else None
                )
                cleaned = (prefix.group(0) if prefix else "") + "[REDACTED]"
    cleaned = _apply_diag_patterns(cleaned, sanitize_mod is not None)
    if _DIAG_CONTROL_RE.search(cleaned) is not None:
        # Without sanitize.py, escape sequences and control characters are
        # still in the text. Drop them and run the patterns again, so that a
        # key or token one of them split (`pass\x1b[31mword=v`) is masked.
        cleaned = _apply_diag_patterns(
            _DIAG_CONTROL_RE.sub("", cleaned), sanitize_mod is not None
        )
    had_line_break = any(c in cleaned for c in ("\n", "\r", "\u2028", "\u2029"))
    cleaned = " ".join(cleaned.split())
    if had_line_break and sanitize_mod is None:
        cleaned = _apply_diag_patterns(cleaned, False)
    if max_chars > 0 and len(cleaned) > max_chars:
        cut = max(0, max_chars - 3)
        open_bracket = cleaned.rfind("[REDACTED", 0, cut)
        if open_bracket != -1:
            close_bracket = cleaned.find("]", open_bracket)
            if close_bracket == -1 or close_bracket >= cut:
                cut = open_bracket
        return cleaned[:cut] + "..."
    return cleaned


class TransportError(Exception):
    """Base network/HTTP transport error."""


class DeadlineExceededError(TransportError):
    """Raised when an HTTP request exceeds its total monotonic wall-clock deadline."""


class TransientTimeoutError(TransportError):
    """Raised on a single per-operation socket timeout before the overall deadline."""


class TokenError(Exception):
    """Raised when no access token can be obtained."""


@dataclasses.dataclass(frozen=True)
class HttpResponse:
    """Raw HTTP response returned by ``http_request``."""

    status: int
    text: str
    headers: dict[str, str] = dataclasses.field(default_factory=dict)


@dataclasses.dataclass
class InsertOutcome:
    """Structured classification of a BigQuery ``tabledata.insertAll`` response."""

    kind: str  # "ok" | "partial" | "retry" | "auth" | "not_found" | "rejected"
    message: str = ""
    permission: bool = False
    dataset_missing: bool = False
    rejected_rows: dict[int, str] = dataclasses.field(default_factory=dict)
    retry_rows: set[int] = dataclasses.field(default_factory=set)
    status_code: int = 0
    # True only when this call created the table (``tables.insert`` returned
    # 2xx). An HTTP 409 "already exists" response is ``kind="ok"`` but False.
    table_created: bool = False


def _remaining_or_raise(deadline: float, triggered: bool) -> float:
    remaining = deadline - time.monotonic()
    if triggered or remaining <= 0.0:
        raise DeadlineExceededError("HTTP request exceeded total wall-clock deadline")
    return remaining


class _DeadlineConnMixin:
    """Mixin adding thread-safe socket registration and hard deadline abort."""

    _deadline: float
    _per_op_timeout_s: float
    _lock: threading.Lock
    _deadline_triggered: bool

    def _init_deadline(self, deadline: float, per_op_timeout_s: float) -> None:
        self._deadline = deadline
        self._per_op_timeout_s = max(0.05, float(per_op_timeout_s))
        self._lock = threading.Lock()
        self._deadline_triggered = False

    @property
    def deadline_triggered(self) -> bool:
        with self._lock:
            return self._deadline_triggered

    def _arm_socket_timeout(self) -> None:
        remaining = _remaining_or_raise(self._deadline, self.deadline_triggered)
        sock = getattr(self, "sock", None)
        if sock is not None:
            sock.settimeout(min(self._per_op_timeout_s, remaining))

    def abort_for_deadline(self) -> None:
        with self._lock:
            self._deadline_triggered = True
            sock = getattr(self, "sock", None)
        # Wake any blocked recv/readline via shutdown without calling
        # self.close() from the watchdog thread (which races HTTPResponse.fp).
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except (OSError, AttributeError, ValueError):
                try:
                    sock.close()
                except (OSError, AttributeError, ValueError):
                    pass


class _DeadlineHTTPConnection(_DeadlineConnMixin, http.client.HTTPConnection):
    """HTTPConnection enforcing a monotonic total wall-clock deadline."""

    def __init__(
        self,
        host: str,
        port: int | None,
        *,
        deadline: float,
        per_op_timeout_s: float,
    ) -> None:
        self._init_deadline(deadline, per_op_timeout_s)
        remaining = _remaining_or_raise(deadline, False)
        super().__init__(host, port=port, timeout=min(self._per_op_timeout_s, remaining))

    def connect(self) -> None:
        remaining = _remaining_or_raise(self._deadline, self.deadline_triggered)
        self.timeout = min(self._per_op_timeout_s, remaining)
        super().connect()
        with self._lock:
            if self._deadline_triggered:
                sock = self.sock
                self.sock = None
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
                raise DeadlineExceededError("HTTP request exceeded total wall-clock deadline")
        self._arm_socket_timeout()


class _DeadlineHTTPSConnection(_DeadlineConnMixin, http.client.HTTPSConnection):
    """HTTPSConnection enforcing a monotonic total wall-clock deadline."""

    def __init__(
        self,
        host: str,
        port: int | None,
        *,
        deadline: float,
        per_op_timeout_s: float,
        context: ssl.SSLContext | None = None,
    ) -> None:
        self._init_deadline(deadline, per_op_timeout_s)
        remaining = _remaining_or_raise(deadline, False)
        super().__init__(
            host,
            port=port,
            timeout=min(self._per_op_timeout_s, remaining),
            context=context or ssl.create_default_context(),
        )

    def connect(self) -> None:
        remaining = _remaining_or_raise(self._deadline, self.deadline_triggered)
        self.timeout = min(self._per_op_timeout_s, remaining)
        super().connect()
        with self._lock:
            if self._deadline_triggered:
                sock = self.sock
                self.sock = None
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
                raise DeadlineExceededError("HTTP request exceeded total wall-clock deadline")
        self._arm_socket_timeout()


def http_request(
    method: str,
    url: str,
    *,
    headers: Mapping[str, str] | None = None,
    body: bytes | None = None,
    timeout_s: float = DEFAULT_HTTP_TIMEOUT_S,
    per_op_timeout_s: float | None = None,
    ssl_context: ssl.SSLContext | None = None,
    max_response_bytes: int = MAX_RESPONSE_BYTES,
) -> HttpResponse:
    """Execute an HTTP/HTTPS request under a strict monotonic wall-clock deadline.

    A watchdog timer closes the active socket if ``time.monotonic()`` reaches
    ``deadline``, guaranteeing that slow-drip status lines, headers, chunk-size
    lines, or response bodies cannot extend execution past ``timeout_s``.
    """
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise TransportError(f"Unsupported URL scheme: {scheme!r}")
    if not parsed.hostname:
        raise TransportError("URL is missing hostname")

    total_timeout = max(0.05, float(timeout_s))
    op_cap = (
        max(0.05, float(per_op_timeout_s))
        if per_op_timeout_s is not None
        else min(DEFAULT_PER_OP_TIMEOUT_S, total_timeout)
    )
    deadline = time.monotonic() + total_timeout

    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    conn: _DeadlineHTTPConnection | _DeadlineHTTPSConnection
    if scheme == "https":
        conn = _DeadlineHTTPSConnection(
            parsed.hostname,
            parsed.port,
            deadline=deadline,
            per_op_timeout_s=op_cap,
            context=ssl_context,
        )
    else:
        conn = _DeadlineHTTPConnection(
            parsed.hostname,
            parsed.port,
            deadline=deadline,
            per_op_timeout_s=op_cap,
        )

    watchdog = threading.Timer(total_timeout, conn.abort_for_deadline)
    watchdog.daemon = True
    watchdog.start()

    try:
        req_headers = dict(headers or {})
        # Header names are case-insensitive: a caller's own "connection"
        # header, however it is spelled, stands in place of the default.
        if not any(name.lower() == "connection" for name in req_headers):
            req_headers["Connection"] = "close"
        conn.connect()
        conn._arm_socket_timeout()
        conn.request(method.upper(), path, body=body, headers=req_headers)
        conn._arm_socket_timeout()
        resp = conn.getresponse()

        chunks: list[bytes] = []
        total_read = 0
        while True:
            remaining = _remaining_or_raise(deadline, conn.deadline_triggered)
            sock = getattr(conn, "sock", None)
            if sock is not None:
                try:
                    sock.settimeout(min(op_cap, remaining))
                except OSError:
                    if conn.deadline_triggered or time.monotonic() >= deadline:
                        raise DeadlineExceededError(
                            "HTTP request exceeded total wall-clock deadline"
                        )
            to_read = min(65536, max_response_bytes - total_read + 1)
            chunk = resp.read(to_read)
            if not chunk:
                break
            total_read += len(chunk)
            if total_read > max_response_bytes:
                raise TransportError(
                    f"HTTP response exceeded safety cap of {max_response_bytes} bytes"
                )
            chunks.append(chunk)

        if conn.deadline_triggered or time.monotonic() > deadline:
            raise DeadlineExceededError("HTTP request exceeded total wall-clock deadline")

        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        text = b"".join(chunks).decode("utf-8", errors="replace")
        return HttpResponse(status=int(resp.status), text=text, headers=resp_headers)
    except DeadlineExceededError:
        raise
    except (socket.timeout, TimeoutError) as exc:
        if conn.deadline_triggered or time.monotonic() >= deadline:
            raise DeadlineExceededError(
                "HTTP request exceeded total wall-clock deadline"
            ) from exc
        raise TransientTimeoutError(f"HTTP socket operation timed out: {exc}") from exc
    except (OSError, http.client.HTTPException, ValueError, AttributeError, RuntimeError) as exc:
        if conn.deadline_triggered or time.monotonic() >= deadline:
            raise DeadlineExceededError(
                "HTTP request exceeded total wall-clock deadline"
            ) from exc
        raise TransportError(f"HTTP transport error: {exc}") from exc
    finally:
        watchdog.cancel()
        try:
            conn.close()
        except (OSError, AttributeError):
            pass


def insert_all_url(
    gcp_project: str,
    dataset: str,
    table: str,
    *,
    api_base: str = DEFAULT_API_BASE,
) -> str:
    base = api_base.rstrip("/")
    return (
        f"{base}/projects/{quote(gcp_project, safe='')}"
        f"/datasets/{quote(dataset, safe='')}"
        f"/tables/{quote(table, safe='')}/insertAll"
    )


def tables_url(
    gcp_project: str,
    dataset: str,
    *,
    api_base: str = DEFAULT_API_BASE,
) -> str:
    base = api_base.rstrip("/")
    return (
        f"{base}/projects/{quote(gcp_project, safe='')}"
        f"/datasets/{quote(dataset, safe='')}/tables"
    )


def dataset_url(
    gcp_project: str,
    dataset: str,
    *,
    api_base: str = DEFAULT_API_BASE,
    dataset_view: str | None = None,
) -> str:
    base = api_base.rstrip("/")
    url = (
        f"{base}/projects/{quote(gcp_project, safe='')}"
        f"/datasets/{quote(dataset, safe='')}"
    )
    if dataset_view:
        url = f"{url}?{urlencode({'datasetView': dataset_view})}"
    return url


def table_url(
    gcp_project: str,
    dataset: str,
    table: str,
    *,
    api_base: str = DEFAULT_API_BASE,
) -> str:
    base = api_base.rstrip("/")
    return (
        f"{base}/projects/{quote(gcp_project, safe='')}"
        f"/datasets/{quote(dataset, safe='')}"
        f"/tables/{quote(table, safe='')}"
    )


def build_insert_all_body(rows: Sequence[Mapping[str, Any]]) -> bytes:
    """Build a BigQuery REST v2 ``tabledata.insertAll`` JSON payload."""
    entries: list[dict[str, Any]] = []
    for row in rows:
        item: dict[str, Any] = {"json": dict(row)}
        event_id = row.get("event_id")
        if isinstance(event_id, str) and event_id:
            item["insertId"] = event_id
        entries.append(item)
    payload = {
        "kind": "bigquery#tableDataInsertAllRequest",
        "skipInvalidRows": True,
        "ignoreUnknownValues": True,
        "rows": entries,
    }
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _validate_partition_expiration_days(
    partition_expiration_days: int | None,
) -> int | None:
    if partition_expiration_days is None:
        return None
    if isinstance(partition_expiration_days, bool) or not isinstance(
        partition_expiration_days, int
    ):
        raise ValueError(
            "partition_expiration_days must be an integer in "
            f"1..{MAX_PARTITION_EXPIRATION_DAYS}"
        )
    if (
        partition_expiration_days < 1
        or partition_expiration_days > MAX_PARTITION_EXPIRATION_DAYS
    ):
        raise ValueError(
            "partition_expiration_days must be an integer in "
            f"1..{MAX_PARTITION_EXPIRATION_DAYS}"
        )
    return partition_expiration_days


def build_create_table_body(
    gcp_project: str,
    dataset: str,
    table: str,
    *,
    table_schema: Mapping[str, Any] | None = None,
    partition_expiration_days: int | None = None,
) -> bytes:
    """Build a BigQuery REST v2 ``tables.insert`` payload for ``agent_events`` v2."""
    exp_days = _validate_partition_expiration_days(partition_expiration_days)
    time_partitioning: dict[str, Any] = {"type": "DAY", "field": "timestamp"}
    if exp_days is not None:
        time_partitioning["expirationMs"] = str(exp_days * _MS_PER_DAY)
    payload = {
        "tableReference": {
            "projectId": gcp_project,
            "datasetId": dataset,
            "tableId": table,
        },
        "schema": dict(table_schema) if table_schema is not None else _get_table_schema(),
        "timePartitioning": time_partitioning,
        "clustering": {"fields": ["event_type", "agent", "user_id"]},
        "description": (
            "BigQuery Agent Analytics events written by the "
            "bigquery-agent-analytics-antigravity plugin."
        ),
    }
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _parse_json_object(text: str) -> dict[str, Any] | None:
    try:
        parsed = json.loads(text)
    except (ValueError, TypeError):
        return None
    return parsed if isinstance(parsed, dict) else None


def format_api_error(status: int, text: str) -> str:
    """Format a redacted diagnostic message from a BigQuery HTTP response."""
    body = _parse_json_object(text)
    error_obj = body.get("error") if isinstance(body, dict) else None
    raw_msg = ""
    if isinstance(error_obj, dict) and isinstance(error_obj.get("message"), str):
        raw_msg = error_obj["message"]
    else:
        raw_msg = text
    # Redact before cutting so credentials straddling the truncation boundary
    # cannot leak a prefix. A body that fails closed keeps no status prefix
    # of its own, so the message gets only the response's status.
    redacted_body = redact_diagnostic(
        raw_msg, max_chars=900, keep_status_prefix=False
    )
    return redact_diagnostic(f"HTTP {status}: {redacted_body}", max_chars=1000)


def _has_retryable_marker(text: str) -> bool:
    low = text.lower()
    return any(marker in low for marker in _RETRYABLE_MESSAGE_MARKERS)


def is_dataset_missing(message: str, errors_list: Sequence[Mapping[str, Any]] = ()) -> bool:
    """Return True when a 404 refers to a missing dataset rather than a missing table."""
    if _DATASET_MISSING_RE.search(message or ""):
        return True
    for entry in errors_list:
        entry_msg = entry.get("message")
        if isinstance(entry_msg, str) and _DATASET_MISSING_RE.search(entry_msg):
            return True
    return False


def _is_retryable_error_entry(entry: Mapping[str, Any]) -> bool:
    reason = str(entry.get("reason") or "")
    if reason in RETRYABLE_REASONS:
        return True
    msg = str(entry.get("message") or "")
    return bool(msg and _has_retryable_marker(msg))


def classify_insert_response(response: HttpResponse, row_count: int) -> InsertOutcome:
    """Classify a BigQuery ``tabledata.insertAll`` HTTP response.

    Guarantees:
    - Unparseable, non-object, proxy-HTML, error-bearing, or out-of-range 2xx
      bodies are treated as retryable (never silently dropping rows).
    - HTTP 403 inspects EVERY entry in ``error.errors[]`` plus rate-limit and
      quota message markers BEFORE classifying as permanent permission denied.
    """
    status = response.status
    if 200 <= status < 300:
        unknown = InsertOutcome(
            kind="retry",
            message=(
                f"HTTP {status} with an invalid insertAll response body; "
                "keeping rows in spool for retry"
            ),
            status_code=status,
        )
        body = _parse_json_object(response.text)
        if body is None or "error" in body:
            return unknown
        insert_errors = body.get("insertErrors")
        if insert_errors is None:
            return InsertOutcome(kind="ok", status_code=status)
        if not isinstance(insert_errors, list):
            return unknown

        rejected_rows: dict[int, str] = {}
        retry_rows: set[int] = set()
        for entry in insert_errors:
            if not isinstance(entry, dict):
                return unknown
            idx = entry.get("index")
            # bool is a subclass of int in Python; reject booleans explicitly.
            if isinstance(idx, bool) or not isinstance(idx, int) or idx < 0 or idx >= row_count:
                return unknown
            errs = entry.get("errors")
            if not isinstance(errs, list) or any(not isinstance(e, dict) for e in errs):
                return unknown
            if errs and all(_is_retryable_error_entry(e) for e in errs):
                if idx not in rejected_rows:
                    retry_rows.add(idx)
            else:
                retry_rows.discard(idx)
                parts = [
                    f"{e.get('reason') or 'error'}: {e.get('message') or ''}".strip()
                    for e in errs
                ]
                reason_str = redact_diagnostic("; ".join(parts), max_chars=1000) or "rejected"
                rejected_rows[idx] = reason_str

        if not rejected_rows and not retry_rows:
            return InsertOutcome(kind="ok", status_code=status)
        return InsertOutcome(
            kind="partial",
            rejected_rows=rejected_rows,
            retry_rows=retry_rows,
            status_code=status,
        )

    body = _parse_json_object(response.text)
    error_obj = body.get("error") if isinstance(body, dict) else None
    raw_errors = error_obj.get("errors") if isinstance(error_obj, dict) else None
    errors_list: list[dict[str, Any]] = (
        [e for e in raw_errors if isinstance(e, dict)] if isinstance(raw_errors, list) else []
    )
    error_message = (
        error_obj.get("message")
        if isinstance(error_obj, dict) and isinstance(error_obj.get("message"), str)
        else ""
    )
    error_status = (
        str(error_obj.get("status") or "") if isinstance(error_obj, dict) else ""
    )
    message = format_api_error(status, response.text)

    if status == 401:
        return InsertOutcome(kind="auth", message=message, status_code=status)

    if status == 404:
        return InsertOutcome(
            kind="not_found",
            message=message,
            dataset_missing=is_dataset_missing(error_message or response.text, errors_list),
            status_code=status,
        )

    if status == 403:
        # Check EVERY entry in error.errors[] and message text for rate-limit /
        # quota / transient markers BEFORE treating 403 as permission denied.
        if any(_is_retryable_error_entry(e) for e in errors_list):
            return InsertOutcome(kind="retry", message=message, status_code=status)
        if _has_retryable_marker(error_message or response.text):
            return InsertOutcome(kind="retry", message=message, status_code=status)
        is_perm = error_status.upper() == "PERMISSION_DENIED" or any(
            str(e.get("reason") or "") == "accessDenied" for e in errors_list
        )
        return InsertOutcome(
            kind="rejected",
            message=message,
            permission=is_perm,
            status_code=status,
        )

    if status in (408, 429) or status >= 500:
        return InsertOutcome(kind="retry", message=message, status_code=status)

    if status == 400:
        return InsertOutcome(kind="rejected", message=message, status_code=status)

    return InsertOutcome(kind="retry", message=message, status_code=status)


def _has_unexpanded_tilde(path: str | os.PathLike[str]) -> bool:
    return os.fspath(path).lstrip().startswith("~")


def _dot_tilde_path(raw: str | os.PathLike[str]) -> str | None:
    """`raw` taken against the current directory if it is ./~name, else None.

    pathlib drops a leading ./ (.\\ on Windows), which would turn ./~name into
    ~name, a path in a home directory. The rest is joined to os.getcwd() as
    given, never normalized, so the system resolves a ".." after a link or a
    missing directory, as it does in ./name/../x. A path that cannot be taken
    against the current directory (it holds a NUL byte, or os.getcwd() gives no
    full path, as when the current directory is gone) is returned in its ~ form,
    which callers refuse as a `~` that cannot be expanded.
    """
    if _has_unexpanded_tilde(raw):
        return None
    pure = PureWindowsPath if os.name == "nt" else PurePosixPath
    shortened = os.fspath(pure(raw))
    if not _has_unexpanded_tilde(shortened):
        return None
    if "\x00" not in os.fspath(raw):
        try:
            cwd = os.getcwd()
        except (OSError, ValueError):
            cwd = ""
        if "\x00" not in cwd and pure(cwd).is_absolute():
            # "./" keeps a first part such as "~:x" from reading as a drive.
            return os.fspath(pure(cwd) / f"./{shortened}")
    return shortened


def _expand_tilde_user_fallback(
    cleaned: str, env: Mapping[str, str], home_path: Path | None
) -> Path:
    """Expands `~user`; `home_path` is what `~` expands to, or None."""
    sep_idx = -1
    for idx, ch in enumerate(cleaned):
        if ch in ("/", "\\"):
            sep_idx = idx
            break
    if sep_idx == -1:
        user_prefix = cleaned
        rest = ""
    else:
        user_prefix = cleaned[:sep_idx]
        rest = cleaned[sep_idx + 1 :]
    target_user = user_prefix[1:]
    if (
        not target_user
        or target_user != target_user.strip()
        or not target_user.strip(" .")
        or target_user.endswith(".")
        or ":" in target_user
    ):
        return Path(cleaned)

    user_dir: Path | None = None
    if os.name == "nt":
        # Windows has no lookup for another account's profile directory, so only
        # the current user's name (USERNAME or USER) expands, to ~ itself.
        names = {(env.get(var) or "").strip().casefold() for var in ("USERNAME", "USER")}
        if target_user.casefold() in names - {""}:
            user_dir = home_path
    else:
        try:
            expanded_user = Path(user_prefix).expanduser()
        except (RuntimeError, KeyError, OSError):
            return Path(cleaned)
        if not _has_unexpanded_tilde(expanded_user) and expanded_user.is_absolute():
            user_dir = expanded_user

    if user_dir is None:
        return Path(cleaned)
    suffix = rest.lstrip("/\\")
    return user_dir / f"./{suffix}" if suffix else user_dir


def _expand_path_with_env(raw: str, env: Mapping[str, str]) -> Path:
    """Expands `~` as config.expand_home_path() does, with or without config.py.

    A ./~name path is taken against the current directory (_dot_tilde_path()).
    """
    anchored = _dot_tilde_path(raw)
    if anchored is not None:
        return Path(anchored)
    pkg = __package__
    config_mod = None
    try:
        config_mod = importlib.import_module(f"{pkg}.config" if pkg else "config")
    except Exception:
        config_mod = None
    expand_fn = (
        (
            getattr(config_mod, "expand_home_path", None)
            or getattr(config_mod, "_expand_path", None)
        )
        if config_mod is not None
        else None
    )
    if callable(expand_fn):
        return Path(expand_fn(raw, env))
    cleaned = raw.strip()
    home = (env.get("HOME") or "").strip() or (env.get("USERPROFILE") or "").strip()
    if not home and os.name == "nt":
        homedrive = (env.get("HOMEDRIVE") or "").strip()
        homepath = (env.get("HOMEPATH") or "").strip()
        if homedrive and homepath and homepath[:1] in ("/", "\\"):
            home = homedrive + homepath
    if not home and os.name != "nt" and env is os.environ and "HOME" not in env:
        # Only the live environment with HOME unset may use the passwd home.
        try:
            import pwd  # noqa: PLC0415

            home = pwd.getpwuid(os.getuid()).pw_dir or ""
        except (ImportError, KeyError, OSError, AttributeError, TypeError):
            home = ""
    home_path: Path | None = None
    if home and "\x00" not in home:
        cand_home = Path(home)
        if cand_home.is_absolute():
            home_path = cand_home
    if cleaned == "~":
        return home_path if home_path is not None else Path(cleaned)
    if cleaned.startswith("~/") or cleaned.startswith("~\\"):
        if home_path is None:
            return Path(cleaned)
        suffix = cleaned[2:].lstrip("/\\")
        return home_path / f"./{suffix}" if suffix else home_path
    if cleaned.startswith("~"):
        return _expand_tilde_user_fallback(cleaned, env, home_path)
    return Path(raw)


def _find_adc_path(env: Mapping[str, str]) -> Path | None:
    explicit = env.get("GOOGLE_APPLICATION_CREDENTIALS", "").strip()
    if explicit:
        p = _expand_path_with_env(explicit, env)
        if _has_unexpanded_tilde(p):
            return None
        return p if p.is_file() else None
    appdata = env.get("APPDATA", "").strip()
    candidates: list[Path] = []
    if appdata:
        appdata_path = _expand_path_with_env(appdata, env)
        if not _has_unexpanded_tilde(appdata_path):
            candidates.append(
                appdata_path / "gcloud" / "application_default_credentials.json"
            )
    home_dir = _expand_path_with_env("~", env)
    if not _has_unexpanded_tilde(home_dir):
        candidates.append(home_dir / ".config" / "gcloud" / "application_default_credentials.json")
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def _decode_process_output(raw: bytes | str | None) -> str:
    """Decodes helper process output safely across UTF-8/16/32 BOMs and invalid UTF-8."""
    if raw is None:
        return ""
    if isinstance(raw, str):
        return raw
    data = bytes(raw)
    if not data:
        return ""
    if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return data.decode("utf-32", errors="replace")
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    return data.decode("utf-8-sig", errors="replace")


def _validate_bearer_token(
    token: Any, *, exc_cls: type[Exception] = TokenError
) -> str:
    """Validate a Bearer token before caching or Authorization header construction.

    Never echoes the raw token value in error messages so opaque or malformed
    credentials containing CR/LF or control characters cannot leak into logs.
    """
    if not isinstance(token, str) or not token or not _BEARER_TOKEN_RE.match(token):
        raise exc_cls(
            "Invalid OAuth access token (contains disallowed whitespace, "
            "control, or non-ASCII characters)"
        )
    return token


def _validate_view_mutation_response(
    parsed: dict[str, Any] | None,
    *,
    expected_project: str,
    expected_dataset: str,
    expected_view: str,
    operation: str,
    status: int,
) -> str | None:
    """Validate a 2xx BigQuery ``tables.insert`` / ``tables.patch`` JSON body.

    Returns a descriptive error string when the body is empty, carries an error
    payload, or lacks a ``VIEW`` type and a complete, matching
    ``tableReference`` (``projectId``, ``datasetId``, ``tableId``); returns
    ``None`` when valid. A partial 2xx body never counts as success.
    """
    if not parsed or "error" in parsed:
        return f"HTTP {status} with invalid {operation} response body"
    kind = parsed.get("kind")
    if kind is not None and kind != "bigquery#table":
        return (
            f"HTTP {status} with invalid {operation} response body "
            "(unexpected resource kind)"
        )
    table_ref = parsed.get("tableReference")
    if not isinstance(table_ref, dict):
        return (
            f"HTTP {status} with invalid {operation} response body "
            "(missing tableReference metadata)"
        )
    for key, expected in (
        ("tableId", expected_view),
        ("datasetId", expected_dataset),
        ("projectId", expected_project),
    ):
        value = table_ref.get(key)
        if not isinstance(value, str) or not value.strip():
            return (
                f"HTTP {status} with invalid {operation} response body "
                f"(missing tableReference.{key})"
            )
        if value.lower() != expected.lower():
            return (
                f"HTTP {status} with invalid {operation} response body "
                f"(tableReference.{key} mismatch)"
            )
    resp_type = parsed.get("type")
    if not isinstance(resp_type, str) or resp_type.upper() != "VIEW":
        return (
            f"HTTP {status} with invalid {operation} response body "
            "(expected VIEW resource type)"
        )
    return None


class TokenProvider:
    """In-memory bearer token resolver with a 45-minute cache TTL.

    Tokens live strictly in process memory and are never written to disk.
    """

    def __init__(
        self,
        *,
        access_token_command: Sequence[str] = (),
        access_token_command_malformed: bool = False,
        env: Mapping[str, str] | None = None,
        token_ttl_s: float = TOKEN_CACHE_TTL_S,
        http_timeout_s: float = DEFAULT_HTTP_TIMEOUT_S,
        oauth_token_url: str = OAUTH_TOKEN_URL,
        token_fetcher: Callable[[], str] | None = None,
    ) -> None:
        if isinstance(access_token_command, (str, bytes, bytearray)) or not isinstance(
            access_token_command, Sequence
        ):
            raise TypeError(
                "access_token_command must be a sequence of string arguments, not "
                + type(access_token_command).__name__
            )
        cmd_list = list(access_token_command)
        if cmd_list and (
            not all(isinstance(a, str) for a in cmd_list) or not cmd_list[0].strip()
        ):
            raise ValueError(
                "access_token_command must contain string arguments with a non-empty executable"
            )
        self._access_token_command = cmd_list
        self._access_token_command_malformed = bool(access_token_command_malformed)
        self._env = env
        self._token_ttl_s = max(1.0, float(token_ttl_s))
        self._http_timeout_s = max(1.0, float(http_timeout_s))
        self._oauth_token_url = oauth_token_url
        self._token_fetcher = token_fetcher
        self._cached_token: str | None = None
        self._expires_at: float = 0.0
        self._lock = threading.Lock()

    def invalidate(self) -> None:
        with self._lock:
            self._cached_token = None
            self._expires_at = 0.0

    def get_token(self, *, force_refresh: bool = False) -> str:
        now = time.monotonic()
        with self._lock:
            if not force_refresh and self._cached_token and now < self._expires_at:
                return self._cached_token
        token = _validate_bearer_token(self._fetch_fresh_token(), exc_cls=TokenError)
        with self._lock:
            self._cached_token = token
            self._expires_at = time.monotonic() + self._token_ttl_s
        return token

    def _current_env(self) -> Mapping[str, str]:
        return self._env if self._env is not None else os.environ

    def _fetch_fresh_token(self) -> str:
        if self._token_fetcher is not None:
            tok = self._token_fetcher().strip()
            if not tok:
                raise TokenError("Configured token fetcher returned an empty token")
            return tok

        env = self._current_env()
        env_token = env.get("BQAA_ACCESS_TOKEN", "").strip()
        if env_token:
            return env_token

        if self._access_token_command_malformed:
            raise TokenError(
                "Configured access_token_command is malformed (invalid shell quoting or type); "
                "refusing to fall back to built-in credentials."
            )

        if self._access_token_command:
            return self._run_token_command(self._access_token_command, env)

        adc_error: str | None = None
        adc_path = _find_adc_path(env)
        if adc_path is not None:
            try:
                tok = self._refresh_authorized_user_adc(adc_path)
                if tok:
                    return tok
            except Exception as exc:
                adc_error = redact_diagnostic(str(exc), max_chars=300)

        gcloud = shutil.which("gcloud", path=env.get("PATH"))
        if gcloud:
            for args in (
                [gcloud, "auth", "application-default", "print-access-token"],
                [gcloud, "auth", "print-access-token"],
            ):
                try:
                    return self._run_token_command(args, env)
                except TokenError as exc:
                    adc_error = redact_diagnostic(str(exc), max_chars=300)

        detail = f" ({adc_error})" if adc_error else ""
        raise TokenError(
            "Unable to obtain a Google Cloud access token. "
            "Run 'gcloud auth application-default login', set BQAA_ACCESS_TOKEN, "
            f"or configure access_token_command.{detail}"
        )

    def _run_token_command(self, cmd: Sequence[str], env: Mapping[str, str]) -> str:
        try:
            proc = subprocess.run(
                list(cmd),
                shell=False,
                capture_output=True,
                timeout=min(15.0, self._http_timeout_s),
                env=dict(env),
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise TokenError(
                f"Access token command failed: {redact_diagnostic(str(exc), 300)}"
            ) from exc
        if proc.returncode != 0:
            raw_err = proc.stderr if proc.stderr else proc.stdout
            err = redact_diagnostic(_decode_process_output(raw_err), 300)
            raise TokenError(
                f"Access token command exited with status {proc.returncode}: {err}"
            )
        tok = _decode_process_output(proc.stdout).strip()
        if not tok:
            raise TokenError("Access token command produced empty stdout")
        return tok

    def _refresh_authorized_user_adc(self, adc_path: Path) -> str | None:
        raw = json.loads(adc_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or raw.get("type") != "authorized_user":
            return None
        raw_client_id = raw.get("client_id")
        raw_client_secret = raw.get("client_secret")
        raw_refresh_token = raw.get("refresh_token")
        if not (
            isinstance(raw_client_id, str)
            and isinstance(raw_client_secret, str)
            and isinstance(raw_refresh_token, str)
        ):
            return None
        client_id = raw_client_id.strip()
        client_secret = raw_client_secret.strip()
        refresh_token = raw_refresh_token.strip()
        if not (client_id and client_secret and refresh_token):
            return None
        form = urlencode({
            "client_id": client_id,
            "client_secret": client_secret,
            "refresh_token": refresh_token,
            "grant_type": "refresh_token",
        }).encode("utf-8")
        resp = http_request(
            "POST",
            self._oauth_token_url,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body=form,
            timeout_s=self._http_timeout_s,
        )
        if resp.status < 200 or resp.status >= 300:
            raise TokenError(format_api_error(resp.status, resp.text))
        parsed = _parse_json_object(resp.text)
        tok = str((parsed or {}).get("access_token") or "").strip()
        if not tok:
            raise TokenError("OAuth token refresh returned no access_token")
        return tok


def _normalize_api_base(raw: str) -> str:
    cleaned = raw.strip().rstrip("/")
    if not cleaned:
        return DEFAULT_API_BASE
    if cleaned.endswith("/bigquery/v2"):
        return cleaned
    return f"{cleaned}/bigquery/v2"


def _endpoint_text(value: Any) -> str:
    """`value` without surrounding whitespace and trailing slashes, or "" if not a str."""
    return value.strip().rstrip("/") if isinstance(value, str) else ""


def resolve_api_base(
    cfg: Any = None,
    *,
    api_base: str | None = None,
    env: Mapping[str, str] | None = None,
) -> str:
    """Resolve the BigQuery REST v2 base URL.

    `api_base` wins, then BQAA_BIGQUERY_API_BASE, then the config's
    http_endpoint, then BQAA_HTTP_ENDPOINT. The config resolves http_endpoint
    from a project rule before BQAA_HTTP_ENDPOINT, so the variable must not
    override it here; it only applies to a caller without that setting. A blank
    value, or one that is not a string, is skipped.
    """
    if _endpoint_text(api_base):
        return _normalize_api_base(api_base)
    active_env = env if env is not None else os.environ
    env_api_base = _endpoint_text(active_env.get("BQAA_BIGQUERY_API_BASE"))
    if env_api_base:
        return _normalize_api_base(env_api_base)
    cfg_ep = getattr(cfg, "http_endpoint", None) if cfg is not None else None
    if _endpoint_text(cfg_ep):
        return _normalize_api_base(cfg_ep)
    env_ep = _endpoint_text(active_env.get("BQAA_HTTP_ENDPOINT"))
    if env_ep:
        return _normalize_api_base(env_ep)
    return DEFAULT_API_BASE


class BigQueryRestClient:
    """BigQuery REST v2 client for ``tabledata.insertAll`` and ``tables.insert``."""

    def __init__(
        self,
        *,
        token_provider: TokenProvider | None = None,
        api_base: str | None = None,
        http_timeout_s: float = DEFAULT_HTTP_TIMEOUT_S,
        per_op_timeout_s: float | None = None,
        ssl_context: ssl.SSLContext | None = None,
        env: Mapping[str, str] | None = None,
        partition_expiration_days: int | None = None,
    ) -> None:
        self.api_base = resolve_api_base(api_base=api_base, env=env)
        self.http_timeout_s = max(0.05, float(http_timeout_s))
        self.per_op_timeout_s = per_op_timeout_s
        self.ssl_context = ssl_context
        self.partition_expiration_days = _validate_partition_expiration_days(
            partition_expiration_days
        )
        self.token_provider = token_provider or TokenProvider(
            env=env, http_timeout_s=self.http_timeout_s
        )

    @classmethod
    def from_config(
        cls,
        cfg: Any,
        *,
        api_base: str | None = None,
        env: Mapping[str, str] | None = None,
        token_provider: TokenProvider | None = None,
    ) -> BigQueryRestClient:
        timeout = float(getattr(cfg, "http_timeout_s", DEFAULT_HTTP_TIMEOUT_S))
        raw_cmd = getattr(cfg, "access_token_command", ())
        cmd_malformed = bool(getattr(cfg, "access_token_command_malformed", False))
        cmd: list[str] = []
        if raw_cmd is not None:
            if isinstance(raw_cmd, (list, tuple)):
                if raw_cmd:
                    if not all(isinstance(item, str) for item in raw_cmd) or not raw_cmd[0].strip():
                        cmd_malformed = True
                    else:
                        cmd = list(raw_cmd)
            elif not (isinstance(raw_cmd, str) and not raw_cmd.strip()):
                cmd_malformed = True
        provider = token_provider or TokenProvider(
            access_token_command=cmd,
            access_token_command_malformed=cmd_malformed,
            env=env,
            http_timeout_s=timeout,
        )
        return cls(
            token_provider=provider,
            api_base=resolve_api_base(cfg, api_base=api_base, env=env),
            http_timeout_s=timeout,
            env=env,
            partition_expiration_days=getattr(cfg, "partition_expiration_days", None),
        )

    def _authed_request(
        self,
        method: str,
        url: str,
        *,
        body: bytes | None = None,
        token: str,
        extra_headers: Mapping[str, str] | None = None,
    ) -> HttpResponse:
        safe_token = _validate_bearer_token(token, exc_cls=TransportError)
        own = {
            "Authorization": f"Bearer {safe_token}",
            "Accept": "application/json",
            "User-Agent": CLIENT_ATTRIBUTION,
            "X-Goog-Api-Client": CLIENT_ATTRIBUTION,
        }
        if body is not None:
            own["Content-Type"] = "application/json; charset=utf-8"
        # Header names are case-insensitive: a caller's own spelling of a
        # header set here ("user-agent") is dropped, or it would go out as a
        # second line beside this one.
        taken = {name.lower() for name in own}
        headers = {
            name: value
            for name, value in (extra_headers or {}).items()
            if name.lower() not in taken
        }
        headers.update(own)
        return http_request(
            method,
            url,
            headers=headers,
            body=body,
            timeout_s=self.http_timeout_s,
            per_op_timeout_s=self.per_op_timeout_s,
            ssl_context=self.ssl_context,
        )

    def _create_table(
        self,
        gcp_project: str,
        dataset: str,
        table: str,
        *,
        token: str,
        table_schema: Mapping[str, Any] | None = None,
        partition_expiration_days: Any = _UNSET,
    ) -> tuple[InsertOutcome, str]:
        """Attempt ``tables.insert``; returns ``(outcome, active_token)``."""
        eff_exp = (
            self.partition_expiration_days
            if partition_expiration_days is _UNSET
            else _validate_partition_expiration_days(partition_expiration_days)
        )
        url = tables_url(gcp_project, dataset, api_base=self.api_base)
        body = build_create_table_body(
            gcp_project,
            dataset,
            table,
            table_schema=table_schema,
            partition_expiration_days=eff_exp,
        )
        active_token = token
        for auth_attempt in range(2):
            try:
                resp = self._authed_request("POST", url, body=body, token=active_token)
            except TransportError as exc:
                return (
                    InsertOutcome(
                        kind="retry",
                        message=redact_diagnostic(str(exc), 1000),
                    ),
                    active_token,
                )
            if 200 <= resp.status < 300:
                return (
                    InsertOutcome(
                        kind="ok", status_code=resp.status, table_created=True
                    ),
                    active_token,
                )
            if resp.status == 409:
                return InsertOutcome(kind="ok", status_code=resp.status), active_token
            if resp.status == 401 and auth_attempt == 0:
                self.token_provider.invalidate()
                try:
                    active_token = self.token_provider.get_token(force_refresh=True)
                except TokenError as exc:
                    return (
                        InsertOutcome(
                            kind="retry",
                            message=redact_diagnostic(str(exc), 1000),
                            status_code=401,
                        ),
                        active_token,
                    )
                continue
            outcome = classify_insert_response(resp, row_count=0)
            if outcome.kind == "auth":
                outcome = InsertOutcome(
                    kind="retry", message=outcome.message, status_code=401
                )
            elif outcome.kind == "not_found":
                outcome = InsertOutcome(
                    kind="rejected",
                    message=outcome.message,
                    dataset_missing=outcome.dataset_missing,
                    status_code=404,
                )
            return outcome, active_token
        return (
            InsertOutcome(
                kind="retry", message="HTTP 401 during tables.insert", status_code=401
            ),
            active_token,
        )

    def ensure_table(
        self,
        gcp_project: str,
        dataset: str,
        table: str,
        *,
        table_schema: Mapping[str, Any] | None = None,
        partition_expiration_days: Any = _UNSET,
    ) -> InsertOutcome:
        """Create ``agent_events`` table if absent (treats HTTP 409 as ok)."""
        eff_exp = (
            self.partition_expiration_days
            if partition_expiration_days is _UNSET
            else _validate_partition_expiration_days(partition_expiration_days)
        )
        try:
            token = self.token_provider.get_token()
        except TokenError as exc:
            return InsertOutcome(kind="retry", message=redact_diagnostic(str(exc), 1000))
        outcome, _ = self._create_table(
            gcp_project,
            dataset,
            table,
            token=token,
            table_schema=table_schema,
            partition_expiration_days=eff_exp,
        )
        return outcome

    def insert_rows(
        self,
        gcp_project: str,
        dataset: str,
        table: str,
        rows: Sequence[Mapping[str, Any]],
        *,
        auto_create_table: bool = True,
        table_schema: Mapping[str, Any] | None = None,
        partition_expiration_days: Any = _UNSET,
    ) -> InsertOutcome:
        """Stream rows via ``tabledata.insertAll`` with 401 refresh and 404 auto-create.

        An explicit ``partition_expiration_days`` is validated up front (even for
        an empty batch) so a bad value fails fast instead of only when a table
        happens to be auto-created. The returned outcome has
        ``table_created=True`` when this call created the table.
        """
        if partition_expiration_days is not _UNSET:
            partition_expiration_days = _validate_partition_expiration_days(
                partition_expiration_days
            )
        if not rows:
            return InsertOutcome(kind="ok", status_code=200)
        try:
            token = self.token_provider.get_token()
        except TokenError as exc:
            return InsertOutcome(kind="retry", message=redact_diagnostic(str(exc), 1000))

        url = insert_all_url(gcp_project, dataset, table, api_base=self.api_base)
        body = build_insert_all_body(rows)

        refreshed_auth = False
        created_table = False
        table_created = False

        def _finish(result: InsertOutcome) -> InsertOutcome:
            if table_created and not result.table_created:
                return dataclasses.replace(result, table_created=True)
            return result

        while True:
            try:
                resp = self._authed_request("POST", url, body=body, token=token)
            except TransportError as exc:
                return _finish(
                    InsertOutcome(kind="retry", message=redact_diagnostic(str(exc), 1000))
                )

            outcome = classify_insert_response(resp, row_count=len(rows))

            if outcome.kind == "auth":
                if refreshed_auth:
                    return _finish(
                        InsertOutcome(
                            kind="retry", message=outcome.message, status_code=401
                        )
                    )
                refreshed_auth = True
                self.token_provider.invalidate()
                try:
                    token = self.token_provider.get_token(force_refresh=True)
                except TokenError as exc:
                    return _finish(
                        InsertOutcome(
                            kind="retry",
                            message=redact_diagnostic(str(exc), 1000),
                            status_code=401,
                        )
                    )
                continue

            if outcome.kind == "not_found":
                if outcome.dataset_missing or not auto_create_table:
                    return _finish(
                        InsertOutcome(
                            kind="rejected",
                            message=outcome.message,
                            dataset_missing=outcome.dataset_missing,
                            status_code=404,
                        )
                    )
                if created_table:
                    # Newly created tables can lag briefly in BigQuery streaming
                    # metadata; keep rows in spool for backoff retry.
                    return _finish(
                        InsertOutcome(
                            kind="retry",
                            message=outcome.message,
                            status_code=404,
                        )
                    )
                created_table = True
                create_outcome, token = self._create_table(
                    gcp_project,
                    dataset,
                    table,
                    token=token,
                    table_schema=table_schema,
                    partition_expiration_days=partition_expiration_days,
                )
                if create_outcome.kind == "ok":
                    table_created = bool(create_outcome.table_created)
                    continue
                return create_outcome

            return _finish(outcome)

    def check_access(
        self, gcp_project: str, dataset: str, table: str
    ) -> dict[str, Any]:
        """Read-only reachability check for ``bqaa_agy.py doctor --live``."""
        result: dict[str, Any] = {
            "token_ok": False,
            "dataset_exists": False,
            "table_exists": False,
            "error": None,
        }
        try:
            token = self.token_provider.get_token()
            result["token_ok"] = True
        except TokenError as exc:
            result["error"] = redact_diagnostic(str(exc), 500)
            return result

        try:
            ds_resp = self._authed_request(
                "GET",
                dataset_url(
                    gcp_project,
                    dataset,
                    api_base=self.api_base,
                    dataset_view="METADATA",
                ),
                token=token,
            )
            if 200 <= ds_resp.status < 300:
                result["dataset_exists"] = True
            else:
                result["error"] = format_api_error(ds_resp.status, ds_resp.text)
                return result

            tbl_resp = self._authed_request(
                "GET",
                table_url(gcp_project, dataset, table, api_base=self.api_base),
                token=token,
            )
            if 200 <= tbl_resp.status < 300:
                result["table_exists"] = True
            elif tbl_resp.status == 404:
                result["table_exists"] = False
            else:
                result["error"] = format_api_error(tbl_resp.status, tbl_resp.text)
        except TransportError as exc:
            result["error"] = redact_diagnostic(str(exc), 500)
        return result

    def _authed_request_with_refresh(
        self,
        method: str,
        url: str,
        *,
        body: bytes | None = None,
        token: str,
        extra_headers: Mapping[str, str] | None = None,
    ) -> tuple[HttpResponse, str]:
        """Execute an authenticated request, refreshing the token once on HTTP 401."""
        active_token = token
        resp = self._authed_request(
            method, url, body=body, token=active_token, extra_headers=extra_headers
        )
        if resp.status == 401:
            self.token_provider.invalidate()
            active_token = self.token_provider.get_token(force_refresh=True)
            resp = self._authed_request(
                method, url, body=body, token=active_token, extra_headers=extra_headers
            )
        return resp, active_token

    def create_or_update_view(
        self,
        gcp_project: str,
        dataset: str,
        view_name: str,
        query: str,
        *,
        description: str = "",
        source_file: str = "",
        token: str | None = None,
    ) -> tuple[ViewApplyResult, str]:
        """Create a BigQuery Standard SQL view or update an existing VIEW in place.

        Refuses to overwrite non-VIEW resources (such as a base TABLE) on HTTP 409.
        """
        gcp_project = validate_gcp_project(gcp_project)
        dataset = validate_dataset_id(dataset, label="dataset")
        view_name = validate_view_id(view_name, label="view_name")
        if not isinstance(query, str) or not query.strip():
            raise ValueError(f"View query for {view_name} must be a non-empty string")
        _validate_view_api_base(self.api_base)

        full_id = f"{gcp_project}.{dataset}.{view_name}"
        active_token = token or ""
        if not active_token:
            try:
                active_token = self.token_provider.get_token()
            except TokenError as exc:
                return (
                    ViewApplyResult(
                        name=view_name,
                        dataset=dataset,
                        full_id=full_id,
                        source_file=source_file,
                        status="error",
                        description=description,
                        query_chars=len(query),
                        error=redact_diagnostic(str(exc), 1000),
                    ),
                    "",
                )

        create_url = tables_url(gcp_project, dataset, api_base=self.api_base)
        create_body = build_create_view_body(
            gcp_project, dataset, view_name, query, description=description
        )
        try:
            resp, active_token = self._authed_request_with_refresh(
                "POST", create_url, body=create_body, token=active_token
            )
        except (TransportError, TokenError) as exc:
            return (
                ViewApplyResult(
                    name=view_name,
                    dataset=dataset,
                    full_id=full_id,
                    source_file=source_file,
                    status="error",
                    description=description,
                    query_chars=len(query),
                    error=redact_diagnostic(str(exc), 1000),
                ),
                active_token,
            )

        if 200 <= resp.status < 300:
            parsed = _parse_json_object(resp.text)
            invalid_reason = _validate_view_mutation_response(
                parsed,
                expected_project=gcp_project,
                expected_dataset=dataset,
                expected_view=view_name,
                operation="tables.insert",
                status=resp.status,
            )
            if invalid_reason is not None:
                return (
                    ViewApplyResult(
                        name=view_name,
                        dataset=dataset,
                        full_id=full_id,
                        source_file=source_file,
                        status="error",
                        description=description,
                        query_chars=len(query),
                        error=invalid_reason,
                        status_code=resp.status,
                    ),
                    active_token,
                )
            return (
                ViewApplyResult(
                    name=view_name,
                    dataset=dataset,
                    full_id=full_id,
                    source_file=source_file,
                    status="created",
                    description=description,
                    query_chars=len(query),
                    status_code=resp.status,
                ),
                active_token,
            )

        if resp.status != 409:
            return (
                ViewApplyResult(
                    name=view_name,
                    dataset=dataset,
                    full_id=full_id,
                    source_file=source_file,
                    status="error",
                    description=description,
                    query_chars=len(query),
                    error=format_api_error(resp.status, resp.text),
                    status_code=resp.status,
                ),
                active_token,
            )

        # HTTP 409 ALREADY_EXISTS: inspect existing resource first and refuse to
        # overwrite anything that is not a VIEW (e.g., base TABLE).
        item_url = table_url(gcp_project, dataset, view_name, api_base=self.api_base)
        try:
            get_resp, active_token = self._authed_request_with_refresh(
                "GET", item_url, token=active_token
            )
        except (TransportError, TokenError) as exc:
            return (
                ViewApplyResult(
                    name=view_name,
                    dataset=dataset,
                    full_id=full_id,
                    source_file=source_file,
                    status="error",
                    description=description,
                    query_chars=len(query),
                    error=redact_diagnostic(str(exc), 1000),
                ),
                active_token,
            )

        if not (200 <= get_resp.status < 300):
            return (
                ViewApplyResult(
                    name=view_name,
                    dataset=dataset,
                    full_id=full_id,
                    source_file=source_file,
                    status="error",
                    description=description,
                    query_chars=len(query),
                    error=format_api_error(get_resp.status, get_resp.text),
                    status_code=get_resp.status,
                ),
                active_token,
            )

        existing = _parse_json_object(get_resp.text)
        if existing is None or "error" in existing:
            return (
                ViewApplyResult(
                    name=view_name,
                    dataset=dataset,
                    full_id=full_id,
                    source_file=source_file,
                    status="error",
                    description=description,
                    query_chars=len(query),
                    error=(
                        f"HTTP {get_resp.status} with invalid tables.get response body"
                    ),
                    status_code=get_resp.status,
                ),
                active_token,
            )

        existing_type = existing.get("type")
        if not isinstance(existing_type, str) or existing_type.upper() != "VIEW":
            type_label = (
                redact_diagnostic(str(existing_type), 64)
                if existing_type is not None and str(existing_type).strip()
                else "UNKNOWN"
            )
            return (
                ViewApplyResult(
                    name=view_name,
                    dataset=dataset,
                    full_id=full_id,
                    source_file=source_file,
                    status="error",
                    description=description,
                    query_chars=len(query),
                    error=(
                        f"Refusing to overwrite existing BigQuery resource {full_id} "
                        f"of type {type_label} (expected VIEW)"
                    ),
                    status_code=409,
                ),
                active_token,
            )

        # Make the PATCH conditional on the VIEW version inspected above, so a
        # concurrent replacement or edit fails with HTTP 412 instead of being
        # overwritten.
        etag = existing.get("etag")
        patch_headers: dict[str, str] = {}
        if etag is not None and etag != "":
            if not isinstance(etag, str) or not _ETAG_RE.match(etag):
                return (
                    ViewApplyResult(
                        name=view_name,
                        dataset=dataset,
                        full_id=full_id,
                        source_file=source_file,
                        status="error",
                        description=description,
                        query_chars=len(query),
                        error=(
                            f"Refusing to update existing BigQuery view {full_id}: "
                            "tables.get returned an invalid etag"
                        ),
                        status_code=409,
                    ),
                    active_token,
                )
            patch_headers["If-Match"] = etag

        patch_body = build_patch_view_body(query, description=description)
        try:
            patch_resp, active_token = self._authed_request_with_refresh(
                "PATCH",
                item_url,
                body=patch_body,
                token=active_token,
                extra_headers=patch_headers,
            )
        except (TransportError, TokenError) as exc:
            return (
                ViewApplyResult(
                    name=view_name,
                    dataset=dataset,
                    full_id=full_id,
                    source_file=source_file,
                    status="error",
                    description=description,
                    query_chars=len(query),
                    error=redact_diagnostic(str(exc), 1000),
                ),
                active_token,
            )

        if 200 <= patch_resp.status < 300:
            parsed_patch = _parse_json_object(patch_resp.text)
            invalid_patch_reason = _validate_view_mutation_response(
                parsed_patch,
                expected_project=gcp_project,
                expected_dataset=dataset,
                expected_view=view_name,
                operation="tables.patch",
                status=patch_resp.status,
            )
            if invalid_patch_reason is not None:
                return (
                    ViewApplyResult(
                        name=view_name,
                        dataset=dataset,
                        full_id=full_id,
                        source_file=source_file,
                        status="error",
                        description=description,
                        query_chars=len(query),
                        error=invalid_patch_reason,
                        status_code=patch_resp.status,
                    ),
                    active_token,
                )
            return (
                ViewApplyResult(
                    name=view_name,
                    dataset=dataset,
                    full_id=full_id,
                    source_file=source_file,
                    status="updated",
                    description=description,
                    query_chars=len(query),
                    status_code=patch_resp.status,
                ),
                active_token,
            )

        return (
            ViewApplyResult(
                name=view_name,
                dataset=dataset,
                full_id=full_id,
                source_file=source_file,
                status="error",
                description=description,
                query_chars=len(query),
                error=format_api_error(patch_resp.status, patch_resp.text),
                status_code=patch_resp.status,
            ),
            active_token,
        )

    def init_views(self, views: Sequence[RenderedView]) -> list[ViewApplyResult]:
        """Deploy rendered views in strict dependency order, stopping on first error."""
        if not views:
            return []
        _validate_view_api_base(self.api_base)
        try:
            active_token = self.token_provider.get_token()
        except TokenError as exc:
            first = views[0]
            return [
                ViewApplyResult(
                    name=first.name,
                    dataset=first.dataset,
                    full_id=first.full_id,
                    source_file=first.source_file,
                    status="error",
                    description=first.description,
                    query_chars=len(first.query),
                    error=redact_diagnostic(str(exc), 1000),
                )
            ]

        results: list[ViewApplyResult] = []
        for view in views:
            res, active_token = self.create_or_update_view(
                view.gcp_project,
                view.dataset,
                view.name,
                view.query,
                description=view.description,
                source_file=view.source_file,
                token=active_token,
            )
            results.append(res)
            if res.status == "error":
                break
        return results


def _name_holds_secret(value: str) -> bool:
    """Whether redaction finds a secret in an invalid name, read in any of several ways.

    What no valid name holds may split a secret, which then reads whole only without
    it, or separate one from the text before it, which hides where the secret starts
    without it. So each piece of it is deleted, replaced by a space, and replaced by a
    control character, which redaction takes for either. As _DIAG_CONTROL_RE also
    takes the letter after a lone escape character, that is done with and without it.
    """
    views = {value}
    for gap in ("", " ", "\x01"):
        for text in (value, _DIAG_CONTROL_RE.sub(gap, value)):
            views.add(_NOT_IN_A_NAME_RE.sub(gap, text))
    return any("[REDACTED" in redact_diagnostic(view, 0) for view in views)


def _shown_name(value: str) -> str:
    """An invalid name as an error shows it: redacted, cut to 80 characters, and quoted.

    A value that holds a secret is hidden whole. What cannot be printed is left
    out, and the error says so: repr() would turn it into text such as `\\u200b`,
    which keeps a secret from being recognized when the error is redacted again.
    """
    if len(value) > _NAME_SCAN_MAX_CHARS or _name_holds_secret(value):
        return "'[REDACTED]'"
    printable = "".join(c for c in _DIAG_CONTROL_RE.sub("", value) if c.isprintable())
    shown = repr(redact_diagnostic(printable, 80))
    if printable != value:
        shown += " (without characters that cannot be shown)"
    return shown


def validate_gcp_project(value: Any, *, label: str = "gcp_project") -> str:
    """Validate a GCP project ID (standard or domain-scoped) strictly."""
    if not isinstance(value, str) or not value:
        raise ValueError(f"Invalid {label}: must be a non-empty GCP project ID")
    if len(value) > 128 or not _GCP_PROJECT_ID_RE.match(value):
        raise ValueError(
            f"Invalid {label} {_shown_name(value)}: "
            "must be a valid GCP project ID (lowercase letters, digits, hyphens, "
            "and optional 'domain:' prefix)"
        )
    return value


def validate_dataset_id(value: Any, *, label: str = "dataset") -> str:
    """Validate a BigQuery dataset ID (ASCII letters, digits, and underscores)."""
    if not isinstance(value, str) or not value:
        raise ValueError(f"Invalid {label}: must be a non-empty BigQuery dataset ID")
    if not _BQ_DATASET_ID_RE.match(value):
        raise ValueError(
            f"Invalid {label} {_shown_name(value)}: "
            "BigQuery dataset IDs may contain only ASCII letters, digits, and underscores (1-1024 chars)"
        )
    return value


def validate_table_id(value: Any, *, label: str = "table") -> str:
    """Validate a BigQuery table or view ID (ASCII letters, digits, underscores, hyphens)."""
    if not isinstance(value, str) or not value:
        raise ValueError(f"Invalid {label}: must be a non-empty BigQuery table ID")
    if not _BQ_TABLE_ID_RE.match(value):
        raise ValueError(
            f"Invalid {label} {_shown_name(value)}: "
            "BigQuery table/view IDs must start with an ASCII letter, digit, or underscore "
            "and contain only ASCII letters, digits, underscores, and hyphens (1-1024 chars)"
        )
    return value


def validate_view_id(value: Any, *, label: str = "view_name") -> str:
    """Validate a BigQuery view ID."""
    return validate_table_id(value, label=label)


def validate_location(value: Any) -> str:
    """Validate a BigQuery location: a region or multi-region (``us-central1``, ``US``)."""
    if not isinstance(value, str) or not value:
        raise ValueError("Invalid BigQuery location: must be a non-empty region name")
    if "--" in value or not _BQ_LOCATION_RE.match(value):
        raise ValueError(
            f"Invalid BigQuery location {_shown_name(value)}: "
            "expected region/multi-region name such as US or us-central1"
        )
    return value


def _validate_view_api_base(api_base: str) -> None:
    """Enforce HTTPS for remote BigQuery endpoints (allowing loopback HTTP for tests)."""
    parsed = urlsplit(api_base)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if not host:
        raise TransportError("BigQuery API base URL is missing a hostname")
    if parsed.username is not None or parsed.password is not None:
        raise TransportError(
            "BigQuery API base URL must not contain userinfo or credentials"
        )
    if parsed.query or parsed.fragment or "?" in api_base or "#" in api_base:
        raise TransportError(
            "BigQuery API base URL must not contain a query string or fragment"
        )
    if scheme == "https":
        return
    if scheme == "http" and host in _LOOPBACK_HOSTS:
        return
    raise TransportError(
        f"Refusing insecure non-HTTPS BigQuery API base URL scheme {scheme!r} for host {host!r}"
    )


def build_create_view_body(
    gcp_project: str,
    dataset: str,
    view_name: str,
    query: str,
    *,
    description: str = "",
) -> bytes:
    """Build a BigQuery REST v2 ``tables.insert`` JSON payload for a Standard SQL view."""
    payload: dict[str, Any] = {
        "tableReference": {
            "projectId": gcp_project,
            "datasetId": dataset,
            "tableId": view_name,
        },
        "view": {
            "query": query,
            "useLegacySql": False,
        },
    }
    if description:
        payload["description"] = description
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def build_patch_view_body(
    query: str,
    *,
    description: str = "",
) -> bytes:
    """Build a BigQuery REST v2 ``tables.patch`` JSON payload for updating a view."""
    payload: dict[str, Any] = {
        "view": {
            "query": query,
            "useLegacySql": False,
        },
    }
    if description:
        payload["description"] = description
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


@dataclasses.dataclass(frozen=True)
class RenderedView:
    """Validated, placeholder-resolved BigQuery view definition."""

    name: str
    gcp_project: str
    dataset: str
    source_file: str
    description: str
    query: str

    @property
    def full_id(self) -> str:
        return f"{self.gcp_project}.{self.dataset}.{self.name}"


@dataclasses.dataclass(frozen=True)
class ViewApplyResult:
    """Per-view outcome from ``init-views`` dry-run or BigQuery REST deployment."""

    name: str
    dataset: str
    full_id: str
    source_file: str
    status: str  # "created" | "updated" | "planned" | "error"
    description: str = ""
    query_chars: int = 0
    error: str = ""
    status_code: int = 0


def _skip_ws_and_sql_comments(sql: str, idx: int) -> int:
    n = len(sql)
    while idx < n:
        ch = sql[idx]
        if ch.isspace():
            idx += 1
            continue
        if ch == "#":
            nl = sql.find("\n", idx + 1)
            idx = n if nl == -1 else nl + 1
            continue
        if ch == "-" and idx + 1 < n and sql[idx + 1] == "-":
            nl = sql.find("\n", idx + 2)
            idx = n if nl == -1 else nl + 1
            continue
        if ch == "/" and idx + 1 < n and sql[idx + 1] == "*":
            end = sql.find("*/", idx + 2)
            if end == -1:
                raise ValueError("Unterminated block comment in SQL view template")
            idx = end + 2
            continue
        break
    return idx


def _read_sql_word(sql: str, idx: int) -> tuple[str, int]:
    n = len(sql)
    start = idx
    if idx < n and (sql[idx].isalpha() or sql[idx] == "_"):
        idx += 1
        while idx < n and (sql[idx].isalnum() or sql[idx] == "_"):
            idx += 1
    return sql[start:idx], idx


def _parse_sql_quoted_string(sql: str, start: int) -> tuple[str, int]:
    quote_ch = sql[start]
    if quote_ch not in ("'", '"'):
        raise ValueError(f"Expected SQL string literal at offset {start}")
    n = len(sql)
    out: list[str] = []
    triple = quote_ch * 3
    if sql[start : start + 3] == triple:
        i = start + 3
        while i < n:
            if sql[i : i + 3] == triple:
                return "".join(out), i + 3
            ch = sql[i]
            if ch == "\\" and i + 1 < n:
                nxt = sql[i + 1]
                if nxt == quote_ch:
                    out.append(quote_ch)
                elif nxt == "\\":
                    out.append("\\")
                elif nxt == "n":
                    out.append("\n")
                elif nxt == "t":
                    out.append("\t")
                elif nxt == "r":
                    out.append("\r")
                else:
                    out.append("\\" + nxt)
                i += 2
                continue
            out.append(ch)
            i += 1
        raise ValueError("Unterminated triple-quoted string literal in SQL view template")

    i = start + 1
    while i < n:
        ch = sql[i]
        if ch == quote_ch:
            if i + 1 < n and sql[i + 1] == quote_ch:
                out.append(quote_ch)
                i += 2
                continue
            return "".join(out), i + 1
        if ch == "\\" and i + 1 < n:
            nxt = sql[i + 1]
            if nxt == quote_ch:
                out.append(quote_ch)
            elif nxt == "\\":
                out.append("\\")
            elif nxt == "n":
                out.append("\n")
            elif nxt == "t":
                out.append("\t")
            elif nxt == "r":
                out.append("\r")
            else:
                out.append("\\" + nxt)
            i += 2
            continue
        out.append(ch)
        i += 1
    raise ValueError("Unterminated string literal in SQL view template")


def _parse_options_description(sql: str, open_paren_idx: int) -> tuple[str, int]:
    """Parse ``OPTIONS (...)``, returning ``(description, index_after_closing_paren)``."""
    if open_paren_idx >= len(sql) or sql[open_paren_idx] != "(":
        raise ValueError("Expected '(' after OPTIONS in SQL view template")
    idx = open_paren_idx + 1
    n = len(sql)
    depth = 1
    description = ""
    while idx < n and depth > 0:
        idx = _skip_ws_and_sql_comments(sql, idx)
        if idx >= n:
            break
        ch = sql[idx]
        if ch == "(":
            depth += 1
            idx += 1
            continue
        if ch == ")":
            depth -= 1
            idx += 1
            continue
        if ch in ("'", '"'):
            _, idx = _parse_sql_quoted_string(sql, idx)
            continue
        if depth == 1 and (ch.isalpha() or ch == "_"):
            word, next_idx = _read_sql_word(sql, idx)
            idx = _skip_ws_and_sql_comments(sql, next_idx)
            if word.lower() == "description" and idx < n and sql[idx] == "=":
                idx = _skip_ws_and_sql_comments(sql, idx + 1)
                if idx >= n or sql[idx] not in ("'", '"'):
                    raise ValueError(
                        "OPTIONS description value must be a quoted string literal"
                    )
                description, idx = _parse_sql_quoted_string(sql, idx)
                continue
            continue
        idx += 1
    if depth != 0:
        raise ValueError("Unterminated OPTIONS (...) block in SQL view template")
    return description, idx


def _strip_trailing_semicolon_and_assert_single_statement(query: str) -> str:
    """Strip one optional trailing top-level ``;`` (even before trailing comments)
    and reject multi-statement SQL bodies."""
    n = len(query)
    idx = 0
    while idx < n:
        ch = query[idx]
        if ch == "#":
            nl = query.find("\n", idx + 1)
            idx = n if nl == -1 else nl + 1
            continue
        if ch == "-" and idx + 1 < n and query[idx + 1] == "-":
            nl = query.find("\n", idx + 2)
            idx = n if nl == -1 else nl + 1
            continue
        if ch == "/" and idx + 1 < n and query[idx + 1] == "*":
            end = query.find("*/", idx + 2)
            if end == -1:
                raise ValueError("Unterminated block comment in SQL view query")
            idx = end + 2
            continue
        if ch in ("'", '"'):
            _, idx = _parse_sql_quoted_string(query, idx)
            continue
        if ch == "`":
            end = query.find("`", idx + 1)
            if end == -1:
                raise ValueError("Unterminated backtick identifier in SQL view query")
            idx = end + 1
            continue
        if ch == ";":
            after_semi = _skip_ws_and_sql_comments(query, idx + 1)
            if after_semi < n:
                raise ValueError(
                    "SQL view query must contain a single SELECT/WITH statement"
                )
            return query[:idx].rstrip()
        idx += 1
    return query.strip()


def _assert_single_sql_statement(query: str) -> None:
    """Reject multi-statement SQL bodies (unquoted/uncommented semicolons)."""
    n = len(query)
    idx = 0
    while idx < n:
        ch = query[idx]
        if ch == "#":
            nl = query.find("\n", idx + 1)
            idx = n if nl == -1 else nl + 1
            continue
        if ch == "-" and idx + 1 < n and query[idx + 1] == "-":
            nl = query.find("\n", idx + 2)
            idx = n if nl == -1 else nl + 1
            continue
        if ch == "/" and idx + 1 < n and query[idx + 1] == "*":
            end = query.find("*/", idx + 2)
            if end == -1:
                raise ValueError("Unterminated block comment in SQL view query")
            idx = end + 2
            continue
        if ch in ("'", '"'):
            _, idx = _parse_sql_quoted_string(query, idx)
            continue
        if ch == "`":
            end = query.find("`", idx + 1)
            if end == -1:
                raise ValueError("Unterminated backtick identifier in SQL view query")
            idx = end + 1
            continue
        if ch == ";":
            raise ValueError("SQL view query must contain a single SELECT/WITH statement")
        idx += 1


def parse_view_sql_template(
    raw_sql: str, *, expected_view_name: str | None = None
) -> tuple[str, str]:
    """Extract ``(description, query_template)`` from a ``CREATE OR REPLACE VIEW`` DDL file."""
    if not isinstance(raw_sql, str) or not raw_sql.strip():
        raise ValueError("SQL view template is empty")
    sql = raw_sql.replace("\r\n", "\n").replace("\r", "\n")
    idx = _skip_ws_and_sql_comments(sql, 0)

    word, idx = _read_sql_word(sql, idx)
    if word.upper() != "CREATE":
        raise ValueError("SQL view template must begin with CREATE [OR REPLACE] VIEW")
    idx = _skip_ws_and_sql_comments(sql, idx)

    word, idx = _read_sql_word(sql, idx)
    if word.upper() == "OR":
        idx = _skip_ws_and_sql_comments(sql, idx)
        word, idx = _read_sql_word(sql, idx)
        if word.upper() != "REPLACE":
            raise ValueError("Expected REPLACE after CREATE OR in SQL view template")
        idx = _skip_ws_and_sql_comments(sql, idx)
        word, idx = _read_sql_word(sql, idx)
    if word.upper() != "VIEW":
        raise ValueError("Expected VIEW keyword in SQL view template")
    idx = _skip_ws_and_sql_comments(sql, idx)

    # Optional IF NOT EXISTS
    peek_word, after_peek = _read_sql_word(sql, idx)
    if peek_word.upper() == "IF":
        idx = _skip_ws_and_sql_comments(sql, after_peek)
        w2, idx = _read_sql_word(sql, idx)
        idx = _skip_ws_and_sql_comments(sql, idx)
        w3, idx = _read_sql_word(sql, idx)
        if w2.upper() != "NOT" or w3.upper() != "EXISTS":
            raise ValueError("Invalid IF NOT EXISTS clause in SQL view template")
        idx = _skip_ws_and_sql_comments(sql, idx)

    # Target view identifier (backticked or unquoted)
    if idx >= len(sql):
        raise ValueError("Missing view name in SQL view template")
    if sql[idx] == "`":
        end_bt = sql.find("`", idx + 1)
        if end_bt == -1:
            raise ValueError("Unterminated backtick view identifier in SQL view template")
        target_ident = sql[idx + 1 : end_bt].strip()
        idx = end_bt + 1
    else:
        start_id = idx
        while idx < len(sql) and not sql[idx].isspace() and sql[idx] not in ("(", ";"):
            idx += 1
        target_ident = sql[start_id:idx].strip()

    if not target_ident:
        raise ValueError("Empty view identifier in SQL view template")
    if expected_view_name is not None:
        declared_leaf = target_ident.rsplit(".", 1)[-1]
        if declared_leaf != expected_view_name:
            raise ValueError(
                f"SQL view template declares {declared_leaf!r}, expected {expected_view_name!r}"
            )

    idx = _skip_ws_and_sql_comments(sql, idx)
    description = ""
    word, after_word = _read_sql_word(sql, idx)
    if word.upper() == "OPTIONS":
        idx = _skip_ws_and_sql_comments(sql, after_word)
        description, idx = _parse_options_description(sql, idx)
        idx = _skip_ws_and_sql_comments(sql, idx)
        word, after_word = _read_sql_word(sql, idx)

    if word.upper() != "AS":
        raise ValueError("Expected AS keyword before view query in SQL view template")

    query_body = _strip_trailing_semicolon_and_assert_single_statement(
        sql[after_word:].strip()
    )
    if not query_body:
        raise ValueError("SQL view template has an empty query body after AS")

    q_start = _skip_ws_and_sql_comments(query_body, 0)
    if q_start >= len(query_body):
        raise ValueError("SQL view template query body contains only comments")
    if query_body[q_start] != "(":
        first_kw, _ = _read_sql_word(query_body, q_start)
        if first_kw.upper() not in ("WITH", "SELECT"):
            raise ValueError(
                f"SQL view query must start with WITH or SELECT, got {first_kw!r}"
            )

    _assert_single_sql_statement(query_body)
    return description, query_body


_IO_REPARSE_TAG_MOUNT_POINT = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)
_IO_REPARSE_TAG_SYMLINK = getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0xA000000C)


def _is_reparse_or_junction(path: Path, st: os.stat_result) -> bool:
    """Detect Windows NTFS junctions / mount points and symlink reparse points."""
    isjunction_fn = getattr(os.path, "isjunction", None)
    if callable(isjunction_fn):
        try:
            if isjunction_fn(path):
                return True
        except OSError:
            pass
    reparse_tag = getattr(st, "st_reparse_tag", 0)
    return reparse_tag in (_IO_REPARSE_TAG_MOUNT_POINT, _IO_REPARSE_TAG_SYMLINK)


def _resolve_strict(path: Path, label: str) -> Path:
    """Resolve ``path`` strictly, normalizing Python 3.9-3.12 symlink-loop RuntimeError."""
    try:
        return path.resolve(strict=True)
    except RuntimeError as exc:
        raise ValueError(f"Refusing symlink loop in {label}: {path}") from exc
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"Refusing symlink loop in {label}: {path}") from exc
        raise


def _assert_contained_under(parent_real: Path, child_real: Path, label: str) -> None:
    """Verify ``child_real`` is canonically contained under ``parent_real`` (cross-drive safe)."""
    try:
        common = os.path.commonpath([str(parent_real), str(child_real)])
    except ValueError as exc:
        raise ValueError(
            f"{label} {child_real} escapes canonical root {parent_real}"
        ) from exc
    if common != str(parent_real):
        raise ValueError(f"{label} {child_real} escapes canonical root {parent_real}")


def _assert_real_dir(path: Path, label: str) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"Missing {label}: {path}") from exc
    except OSError as exc:
        raise ValueError(f"Cannot inspect {label} {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or _is_reparse_or_junction(path, st):
        raise ValueError(f"Refusing symlink or junction {label}: {path}")
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"Expected directory for {label}: {path}")


def _read_view_template_file(
    views_dir: Path,
    filename: str,
    *,
    plugin_root: Path | None = None,
) -> str:
    """Safely read a SQL view template under ``sql/views/``, refusing symlinks,
    Windows junctions, and directory traversal."""
    if (
        not isinstance(filename, str)
        or not filename
        or "/" in filename
        or "\\" in filename
        or filename in (".", "..")
        or Path(filename).name != filename
    ):
        raise ValueError(f"Invalid SQL view template filename: {filename!r}")

    if plugin_root is not None:
        root_real = _resolve_strict(plugin_root, "plugin root")
        sql_dir = root_real / "sql"
        _assert_real_dir(sql_dir, "SQL directory")
        sql_real = _resolve_strict(sql_dir, "SQL directory")
        if sql_real != root_real / "sql":
            raise ValueError(
                f"SQL directory {sql_dir} escapes canonical plugin root {root_real}"
            )
        expected_views_dir = sql_real / "views"
        _assert_real_dir(expected_views_dir, "SQL views directory")
        views_root = _resolve_strict(expected_views_dir, "SQL views directory")
        if views_root != root_real / "sql" / "views":
            raise ValueError(
                f"SQL views directory {expected_views_dir} escapes canonical plugin root {root_real}"
            )
        _assert_contained_under(root_real, views_root, "SQL views directory")
        _assert_real_dir(views_dir, "SQL views directory")
        if _resolve_strict(views_dir, "SQL views directory") != views_root:
            raise ValueError(
                f"SQL views directory {views_dir} escapes canonical plugin root {root_real}"
            )
    else:
        _assert_real_dir(views_dir, "SQL views directory")
        views_root = _resolve_strict(views_dir, "SQL views directory")

    candidate = views_root / filename
    try:
        cand_st = os.lstat(candidate)
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"Missing SQL view template: {candidate}") from exc
    if stat.S_ISLNK(cand_st.st_mode) or _is_reparse_or_junction(candidate, cand_st):
        raise ValueError(f"Refusing symlink SQL view template: {filename}")
    # Refuse directories and other non-regular entries before os.open(): on
    # Windows, opening a directory fails with EACCES instead of succeeding.
    if not stat.S_ISREG(cand_st.st_mode):
        raise ValueError(f"Refusing non-regular SQL view template: {filename}")

    base_flags = (
        os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0)
    )
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    odir = getattr(os, "O_DIRECTORY", 0)
    leaf_flags = base_flags | getattr(os, "O_NONBLOCK", 0) | nofollow

    fd: int | None = None
    dir_fd: int | None = None
    try:
        if os.open in getattr(os, "supports_dir_fd", set()) and odir and nofollow:
            dir_fd = os.open(str(views_root), base_flags | odir | nofollow)
            fd = os.open(filename, leaf_flags, dir_fd=dir_fd)
        else:
            fd = os.open(str(candidate), leaf_flags)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"Refusing non-regular SQL view template: {filename}")
        if info.st_size > _MAX_VIEW_SQL_BYTES:
            raise ValueError(
                f"SQL view template {filename} exceeds {_MAX_VIEW_SQL_BYTES} bytes"
            )
        cand_real = _resolve_strict(candidate, f"SQL view template {filename}")
        if cand_real.parent != views_root:
            raise ValueError(
                f"SQL view template {filename} resolves outside {views_root}"
            )
        _assert_contained_under(views_root, cand_real, f"SQL view template {filename}")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(_MAX_VIEW_SQL_BYTES + 1)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EMLINK, errno.ENOTDIR):
            raise ValueError(f"Refusing symlink SQL view template: {filename}") from exc
        if exc.errno == errno.EISDIR:
            raise ValueError(f"Refusing non-regular SQL view template: {filename}") from exc
        if exc.errno in (errno.EACCES, errno.EPERM):
            # Windows os.open() fails with EACCES on a directory instead of
            # opening it, so fstat() never runs. Re-check the entry so only a
            # real permission problem on a regular file surfaces as one.
            try:
                denied_st = os.lstat(candidate)
            except OSError:
                denied_st = None
            if denied_st is not None:
                if stat.S_ISLNK(denied_st.st_mode) or _is_reparse_or_junction(
                    candidate, denied_st
                ):
                    raise ValueError(
                        f"Refusing symlink SQL view template: {filename}"
                    ) from exc
                if not stat.S_ISREG(denied_st.st_mode):
                    raise ValueError(
                        f"Refusing non-regular SQL view template: {filename}"
                    ) from exc
        raise
    finally:
        if fd is not None and fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if dir_fd is not None:
            try:
                os.close(dir_fd)
            except OSError:
                pass

    if len(raw) > _MAX_VIEW_SQL_BYTES:
        raise ValueError(
            f"SQL view template {filename} exceeds {_MAX_VIEW_SQL_BYTES} bytes"
        )
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(
            f"SQL view template {filename} is not valid UTF-8: {exc}"
        ) from exc


def render_canonical_views(
    gcp_project: str,
    raw_dataset: str,
    table: str,
    *,
    views_dataset: str | None = None,
    plugin_root: Path | None = None,
    views_dir: Path | None = None,
) -> list[RenderedView]:
    """Validate identifiers and render all 5 canonical Antigravity BigQuery views.

    Returns views in strict dependency order: ``v_antigravity_events_dedup``
    first (in ``raw_dataset``), followed by the 4 rollup views (in
    ``views_dataset``, defaulting to ``raw_dataset``).
    """
    project = validate_gcp_project(gcp_project, label="gcp_project")
    raw_ds = validate_dataset_id(raw_dataset, label="dataset")
    tbl = validate_table_id(table, label="table")
    if views_dataset is None:
        rollup_ds = raw_ds
    else:
        rollup_ds = validate_dataset_id(views_dataset, label="views_dataset")

    effective_plugin_root: Path | None
    effective_views_dir: Path
    if views_dir is not None:
        effective_plugin_root = plugin_root
        effective_views_dir = Path(views_dir)
    else:
        effective_plugin_root = (
            Path(plugin_root)
            if plugin_root is not None
            else Path(__file__).resolve().parent.parent
        )
        effective_views_dir = (
            _resolve_strict(effective_plugin_root, "plugin root") / "sql" / "views"
        )

    rendered: list[RenderedView] = []
    for view_name, filename, is_raw_view in CANONICAL_VIEW_SPECS:
        validate_view_id(view_name, label="view_name")
        raw_sql = _read_view_template_file(
            effective_views_dir,
            filename,
            plugin_root=effective_plugin_root,
        )
        description_tmpl, query_tmpl = parse_view_sql_template(
            raw_sql, expected_view_name=view_name
        )
        target_ds = raw_ds if is_raw_view else rollup_ds
        replacements = {
            "PROJECT": project,
            "RAW_DATASET": raw_ds,
            "DATASET": target_ds,
            "TABLE": tbl,
        }
        rendered_query = _SQL_PLACEHOLDER_RE.sub(
            lambda m: replacements[m.group(1)], query_tmpl
        )
        rendered_desc = _SQL_PLACEHOLDER_RE.sub(
            lambda m: replacements[m.group(1)], description_tmpl
        )
        leftover_q = _UNRESOLVED_PLACEHOLDER_RE.findall(rendered_query)
        if leftover_q:
            raise ValueError(
                f"Unresolved SQL placeholder(s) in {view_name}: "
                + ", ".join(sorted(set(leftover_q)))
            )
        leftover_d = _UNRESOLVED_PLACEHOLDER_RE.findall(rendered_desc)
        if leftover_d:
            raise ValueError(
                f"Unresolved placeholder(s) in {view_name} description: "
                + ", ".join(sorted(set(leftover_d)))
            )
        rendered.append(
            RenderedView(
                name=view_name,
                gcp_project=project,
                dataset=target_ds,
                source_file=filename,
                description=rendered_desc,
                query=rendered_query,
            )
        )
    return rendered
