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

"""BigQuery Agent Analytics agent_events v2 row builder and REST TableSchema.

BigQuery REST `tabledata.insertAll` expects `JSON`-typed columns (`content`,
`attributes`, `latency_ms`) to be serialized as JSON-encoded text strings in
each row's `json` payload. `make_row` enforces this wire convention and wraps
raw non-empty `str` values passed to `content` in `{"text": ...}` so they are
never double-encoded as bare JSON strings.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import importlib
import json
import math
import re
import time
from typing import Any, Mapping
import uuid

_pkg = __package__ or ""
config_mod = importlib.import_module(f"{_pkg}.config" if _pkg else "config")
sanitize_mod = importlib.import_module(f"{_pkg}.sanitize" if _pkg else "sanitize")

PLUGIN_NAME = "bigquery-agent-analytics-antigravity"
PLUGIN_VERSION = "0.1.0"

AGENT_EVENTS_COLUMNS: tuple[str, ...] = (
    "timestamp",
    "event_id",
    "event_type",
    "agent",
    "session_id",
    "invocation_id",
    "user_id",
    "trace_id",
    "span_id",
    "parent_span_id",
    "content",
    "content_parts",
    "attributes",
    "latency_ms",
    "status",
    "error_message",
    "is_truncated",
)

AGENT_EVENTS_TABLE_SCHEMA: dict[str, Any] = {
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
            "description": "The coding-agent conversation or session id.",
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
            "description": "32-char hex trace id, one per turn.",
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
            "description": "Metadata: model, token usage, writer, project tags, session metadata.",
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

# Per-field character cap for row content and attributes. Text the hooks keep
# in local state for a later row uses the same cap.
MAX_FIELD_CHARS = 32_768
_ERROR_MESSAGE_MAX_CHARS = 4096
# Hooks are killed after 5 s (hooks.json), so one row of many values may take
# only about this long to redact. What is left of its nested values is cut.
_ROW_MAX_SECONDS = 1.5
_ISO_DATE_OR_DATETIME_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})"
    r"(?:[Tt ](\d{2}):(\d{2})(?::(\d{2})(?:\.(\d+))?)?"
    r"([Zz]|([+-])(\d{2}):?(\d{2})(?::(\d{2}))?)?)?$"
)


def _parse_iso_datetime(raw: str) -> datetime | None:
  """Parses supported ISO-8601 strings without interpreter fromisoformat quirks."""
  match = _ISO_DATE_OR_DATETIME_RE.match(raw)
  if match is None:
    return None
  year = int(match.group(1))
  month = int(match.group(2))
  day = int(match.group(3))
  hour = int(match.group(4) or 0)
  minute = int(match.group(5) or 0)
  second = int(match.group(6) or 0)
  frac = match.group(7)
  microsecond = int(frac[:6].ljust(6, "0")) if frac else 0
  tz_full = match.group(8)
  if tz_full is None or tz_full in ("Z", "z"):
    tzinfo = timezone.utc
  else:
    sign = -1 if match.group(9) == "-" else 1
    tz_h = int(match.group(10))
    tz_m = int(match.group(11))
    tz_s = int(match.group(12) or 0)
    if tz_h > 23 or tz_m > 59 or tz_s > 59:
      raise ValueError(f"Invalid timezone offset in timestamp: {raw!r}")
    delta = timedelta(hours=tz_h, minutes=tz_m, seconds=tz_s)
    if sign < 0:
      delta = -delta
    tzinfo = timezone(delta)
  dt = datetime(year, month, day, hour, minute, second, microsecond, tzinfo=tzinfo)
  return dt.astimezone(timezone.utc)


def parse_iso_timestamp(value: str) -> datetime | None:
  """Parses ISO-8601 / RFC3339 timestamps to UTC datetime on Python 3.9+."""
  raw = value.strip()
  if not raw:
    return None
  try:
    return _parse_iso_datetime(raw)
  except (ValueError, OverflowError):
    return None


def iso_timestamp(value: datetime | str | None = None) -> str:
  """Formats a UTC RFC3339 timestamp with microsecond precision and Z suffix."""
  if isinstance(value, str) and value.strip():
    parsed = parse_iso_timestamp(value)
    if parsed is not None:
      return parsed.isoformat(timespec="microseconds").replace("+00:00", "Z")
  dt = value if isinstance(value, datetime) else datetime.now(timezone.utc)
  try:
    if dt.tzinfo is None:
      dt = dt.replace(tzinfo=timezone.utc)
    else:
      dt = dt.astimezone(timezone.utc)
  except OverflowError:
    dt = datetime.now(timezone.utc)
  return dt.isoformat(timespec="microseconds").replace("+00:00", "Z")


def deterministic_event_id(
    conversation_id: str,
    event_type: str,
    step_index: int | str,
    subkey: str = "",
) -> str:
  """Returns a 32-char deterministic event_id shared by live hooks and import."""
  seed = f"agy:{conversation_id}:{event_type}:{step_index}:{subkey}"
  return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:32]


def deterministic_span(seed: str, chars: int = 16) -> str:
  """Returns a deterministic hex span/trace id from a seed string."""
  if not seed:
    return uuid.uuid4().hex[:chars]
  return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:chars]


def _serialize_json_col(value: Any) -> str | None:
  if value is None:
    return None
  return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def preserve_metadata_only_marker(
    fitted: dict[str, Any], max_row_bytes: int
) -> dict[str, Any]:
  """Ensures ``attributes`` retains a top-level ``privacy_mode: metadata_only``."""
  raw_attrs = fitted.get("attributes")
  parsed: Any = None
  if isinstance(raw_attrs, str) and raw_attrs:
    try:
      parsed = json.loads(raw_attrs)
    except ValueError:
      parsed = None
  elif isinstance(raw_attrs, dict):
    parsed = raw_attrs
  if isinstance(parsed, dict) and parsed.get("privacy_mode") == "metadata_only":
    return fitted

  def _fits(obj: Mapping[str, Any]) -> bool:
    if max_row_bytes <= 0:
      return True
    encoded = json.dumps(
        obj, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    return len(encoded) <= max_row_bytes

  out = dict(fitted)
  out["is_truncated"] = True
  if (
      isinstance(parsed, dict)
      and parsed.get("truncated") is True
      and isinstance(parsed.get("preview"), str)
  ):
    base_attrs: dict[str, Any] = {
        "privacy_mode": "metadata_only",
        "truncated": True,
    }
    if "original_chars" in parsed:
      base_attrs["original_chars"] = parsed["original_chars"]
    preview = parsed["preview"]
    lo, hi = 0, len(preview)
    best_attrs: dict[str, Any] | None = None
    while lo <= hi:
      mid = (lo + hi) // 2
      cand_attrs = dict(base_attrs)
      if mid > 0:
        cand_attrs["preview"] = preview[:mid]
      out["attributes"] = json.dumps(
          cand_attrs, ensure_ascii=False, separators=(",", ":")
      )
      if _fits(out):
        best_attrs = cand_attrs
        lo = mid + 1
      else:
        hi = mid - 1
    if best_attrs is not None:
      out["attributes"] = json.dumps(
          best_attrs, ensure_ascii=False, separators=(",", ":")
      )
      return out

  minimal_trunc = json.dumps(
      {"privacy_mode": "metadata_only", "truncated": True},
      ensure_ascii=False,
      separators=(",", ":"),
  )
  for drop_payload in (False, True):
    cand = dict(out)
    if drop_payload:
      cand["content"] = None
      cand["error_message"] = None
    cand["attributes"] = minimal_trunc
    if _fits(cand):
      return cand
  out["content"] = None
  out["error_message"] = None
  out["attributes"] = minimal_trunc
  return out


def make_row(
    *,
    event_type: str,
    agent: str | None = None,
    session_id: str | None = None,
    invocation_id: str | None = None,
    user_id: str | None = None,
    trace_id: str | None = None,
    span_id: str | None = None,
    parent_span_id: str | None = None,
    content: Any = None,
    attributes: Mapping[str, Any] | None = None,
    latency_ms: Mapping[str, int | float] | None = None,
    status: str = "OK",
    error_message: str | None = None,
    event_id: str | None = None,
    timestamp: datetime | str | None = None,
    privacy_mode: str | None = None,
    writer_mode: str = "hook+transcript",
    max_field_chars: int = MAX_FIELD_CHARS,
    max_row_bytes: int | None = None,
    is_truncated: bool = False,
    cfg: Any = None,
) -> dict[str, Any]:
  """Builds a redacted, byte-capped 17-column agent_events v2 row dict.

  `content`, `attributes`, and `latency_ms` are serialized as JSON strings per
  the BigQuery REST `tabledata.insertAll` JSON column wire format.
  """
  # Guard against accidental double-encoding when callers pass a raw string.
  if isinstance(content, str):
    content = {"text": content} if content else None
  eff_agent = agent or (cfg.agy_project if cfg is not None else "antigravity")
  eff_user = (
      user_id
      if user_id is not None
      else (cfg.user_id if cfg is not None else None)
  )
  eff_privacy = privacy_mode or (cfg.privacy_mode if cfg is not None else "full")
  eff_max_row_bytes = (
      max_row_bytes
      if max_row_bytes is not None
      else (cfg.max_row_bytes if cfg is not None else 512 * 1024)
  )

  attrs_in: dict[str, Any] = {}
  if isinstance(attributes, Mapping) and "privacy_mode" in attributes:
    attrs_in["privacy_mode"] = attributes["privacy_mode"]
  else:
    attrs_in["privacy_mode"] = eff_privacy
  if isinstance(attributes, Mapping):
    for key, value in attributes.items():
      if key != "privacy_mode":
        attrs_in[key] = value
  if cfg is not None:
    attrs_in.setdefault("agy_project", cfg.agy_project)
    if cfg.tags and "tags" not in attrs_in:
      attrs_in["tags"] = dict(cfg.tags)
  writer_meta = attrs_in.get("writer")
  if not isinstance(writer_meta, dict):
    attrs_in["writer"] = {
        "plugin": PLUGIN_NAME,
        "version": PLUGIN_VERSION,
        "mode": writer_mode,
    }
  else:
    writer_copy = dict(writer_meta)
    writer_copy.setdefault("plugin", PLUGIN_NAME)
    writer_copy.setdefault("version", PLUGIN_VERSION)
    writer_copy.setdefault("mode", writer_mode)
    attrs_in["writer"] = writer_copy

  filtered_content, filtered_attrs, filtered_err = (
      sanitize_mod.apply_privacy_mode(
          content, attrs_in, error_message, eff_privacy
      )
  )

  stats = sanitize_mod.SanitizeStats()
  if writer_mode != "import":
    stats.deadline = time.monotonic() + _ROW_MAX_SECONDS
  clean_content = (
      None
      if filtered_content is None
      else sanitize_mod.sanitize_value(
          filtered_content, max_chars=max_field_chars, stats=stats
      )
  )
  clean_attrs = sanitize_mod.sanitize_value(
      filtered_attrs, max_chars=max_field_chars, stats=stats
  )
  if not isinstance(clean_attrs, dict):
    clean_attrs = {}

  clean_err: str | None = None
  if filtered_err:
    clean_err = sanitize_mod.sanitize_string(
        str(filtered_err), max_chars=_ERROR_MESSAGE_MAX_CHARS, stats=stats
    )

  if stats.redactions > 0:
    clean_attrs["redaction"] = {
        "values": stats.redactions,
        "dropped_chars": stats.dropped_chars,
    }

  clean_latency_str: str | None = None
  if isinstance(latency_ms, Mapping):
    clean_lat: dict[str, int] = {}
    for k, v in latency_ms.items():
      if (
          isinstance(v, (int, float))
          and not isinstance(v, bool)
          and math.isfinite(v)
      ):
        clean_lat[str(k)] = max(0, int(round(v)))
    if clean_lat:
      clean_latency_str = _serialize_json_col(clean_lat)

  norm_status = "ERROR" if str(status).upper() == "ERROR" else "OK"
  final_event_id = (event_id or "").strip() or uuid.uuid4().hex

  row: dict[str, Any] = {
      "timestamp": iso_timestamp(timestamp),
      "event_id": final_event_id,
      "event_type": str(event_type),
      "agent": str(eff_agent),
      "session_id": session_id,
      "invocation_id": invocation_id,
      "user_id": eff_user,
      "trace_id": trace_id,
      "span_id": span_id,
      "parent_span_id": parent_span_id,
      "content": _serialize_json_col(clean_content),
      "content_parts": [],
      "attributes": _serialize_json_col(clean_attrs),
      "latency_ms": clean_latency_str,
      "status": norm_status,
      "error_message": clean_err,
      "is_truncated": bool(is_truncated or stats.truncated),
  }
  fitted = sanitize_mod.fit_row_bytes(row, eff_max_row_bytes)
  if (
      eff_privacy == "metadata_only"
      or clean_attrs.get("privacy_mode") == "metadata_only"
  ):
    return preserve_metadata_only_marker(fitted, eff_max_row_bytes)
  return fitted


def add_latency(
    row: dict[str, Any], latency_ms: Mapping[str, int], max_row_bytes: int
) -> bool:
  """Sets `latency_ms` of a finished row, unless that takes it over its limit.

  A row without room for it stays as it is: nothing else is cut for a latency,
  and an error here never costs the row. Each value is a count of milliseconds.
  """
  try:
    values = dict(latency_ms)
    if not values or not all(type(v) is int and v >= 0 for v in values.values()):
      return False
    timed = {**row, "latency_ms": _serialize_json_col(values)}
    size = len(json.dumps(timed, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
  except Exception:
    return False
  if 0 < max_row_bytes < size:
    return False
  row["latency_ms"] = timed["latency_ms"]
  return True
