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

"""Safe incremental transcript_full.jsonl reader and step-to-row normalizer."""

from __future__ import annotations

import errno
import hashlib
import importlib
import json
import math
import os
from pathlib import Path
import re
import stat
from typing import Any, Callable, Collection, Mapping, Sequence

_pkg = __package__ or ""
schema_mod = importlib.import_module(f"{_pkg}.schema" if _pkg else "schema")

_MAX_SINGLE_LINE_BYTES = 4 * 1024 * 1024
# How much of each text cut_step keeps.
_CUT_FIELD_CHARS = 2_048
_UTF8_BOM = b"\xef\xbb\xbf"
_CMD_EXIT_LINE_RE = re.compile(r"^Command exited with code (\d+)\.\s*$")
_CMD_TIMESTAMP_HDR_RE = re.compile(r"^(?:Created|Completed)\s+At:\s+")
_CMD_BODY_MARKERS = frozenset({
    "Command output:",
    "No output from the command.",
})
_COMMAND_TOOL_NAMES = frozenset({
    "run_command",
    "bash",
    "shell",
    "execute_command",
    "command_status",
})
_KNOWN_NON_COMMAND_TOOLS = frozenset({
    "read_file",
    "view_file",
    "view_file_outline",
    "view_code_item",
    "edit_file",
    "write_file",
    "write_to_file",
    "replace_file_content",
    "multi_replace_file_content",
    "code_action",
    "grep_search",
    "code_search",
    "list_dir",
    "list_directory",
    "find_by_name",
    "search_web",
    "read_url_content",
    "view_content_chunk",
    "send_message",
    "invoke_subagent",
    "define_subagent",
    "manage_subagents",
    "manage_task",
    "update_focus",
    "schedule",
    "skill_search",
    "call_mcp_tool",
    "mcp_tool",
    "list_resources",
    "read_resource",
})
_READ_FILE_TOOL_NAMES = frozenset({
    "read_file",
    "view_file",
})
_LIST_DIR_TOOL_NAMES = frozenset({
    "list_dir",
    "list_directory",
})
_WRITE_FILE_TOOL_NAMES = frozenset({
    "write_file",
    "write_to_file",
})
_CODE_ACTION_TOOL_NAMES = frozenset({
    "code_action",
    "write_to_file",
    "write_file",
    "edit_file",
    "replace_file_content",
    "multi_replace_file_content",
})
_MCP_GENERIC_TOOL_NAMES = frozenset({
    "mcp_tool",
    "call_mcp_tool",
})
_MCP_TOOL_NAMES = frozenset({
    "mcp_tool",
    "call_mcp_tool",
    "list_resources",
    "read_resource",
})
_SEARCH_CODE_TOOL_NAMES = frozenset({
    "grep_search",
    "code_search",
})
_KNOWN_STEP_TYPE_FAMILIES: Mapping[str, str] = {
    "RUN_COMMAND": "run_command",
    "COMMAND_STATUS": "run_command",
    "VIEW_FILE": "read_file",
    "READ_FILE": "read_file",
    "LIST_DIRECTORY": "list_dir",
    "LIST_DIR": "list_dir",
    "CODE_ACTION": "code_action",
    "WRITE_TO_FILE": "code_action",
    "WRITE_FILE": "code_action",
    "EDIT_FILE": "code_action",
    "REPLACE_FILE_CONTENT": "code_action",
    "MULTI_REPLACE_FILE_CONTENT": "code_action",
    "MCP_TOOL": "mcp_tool",
    "CALL_MCP_TOOL": "mcp_tool",
    "GREP_SEARCH": "grep_search",
    "CODE_SEARCH": "grep_search",
    "FIND_BY_NAME": "find_by_name",
    "SEARCH_WEB": "search_web",
    "READ_URL_CONTENT": "read_url_content",
    "VIEW_CONTENT_CHUNK": "view_content_chunk",
    "VIEW_FILE_OUTLINE": "view_file_outline",
    "VIEW_CODE_ITEM": "view_code_item",
}
_KNOWN_BUILTIN_NON_MCP_FAMILIES = frozenset(
    fam for fam in _KNOWN_STEP_TYPE_FAMILIES.values() if fam != "mcp_tool"
)
_UNRESOLVED_TOOL_NAMES = frozenset({"", "generic", "tool", "unknown"})
_MIN_INT64 = -(1 << 63)
_MAX_INT64 = (1 << 63) - 1
_MAX_PLANNER_CALL_HISTORY = 64
# A model call that takes longer gets no time. The live hooks use the same
# bound (`llm_timing._MAX_CALL_MS`), which this module does not import.
_MAX_CALL_MS = 3_600_000
# The names that `latency_ms` of a step can give its first token's time by.
_FIRST_TOKEN_KEYS = ("time_to_first_token_ms", "ttft_ms", "first_token_ms")
_EXPLICIT_TOOL_DENIAL_PHRASES = (
    "rejected by hook",
    "blocked by hook",
    "denied by hook",
    "tool execution denied",
    "tool call denied",
    "tool denied",
    "tool blocked",
    "command denied",
    "command blocked",
)


def iter_transcript_steps(
    path: Path | str,
    offset: int = 0,
    max_bytes: int = 262_144,
    *,
    prev_inode: int | None = None,
    include_unterminated_eof: bool = False,
    gaps: list[str] | None = None,
    skipped_out: list[dict[str, int]] | None = None,
    step_end_offsets_out: list[int] | None = None,
) -> tuple[list[dict[str, Any]], int, int]:
  """Tails complete JSONL lines from a regular non-symlink transcript file.

  Args:
    path: Path to transcript_full.jsonl (or transcript.jsonl).
    offset: Byte offset to resume reading from.
    max_bytes: Maximum bytes to read in one call (<= 0 reads to EOF).
    prev_inode: Optional prior inode to detect file replacement/rotation.
    include_unterminated_eof: Also return a final line that has no trailing
      newline, when the read stopped at end-of-file and the line is a complete
      JSON object. Live tails keep the default so a line the writer has not
      finished stays pending; a static import of a finished file sets it so the
      last step is not dropped.
    gaps: Optional list that gets a note for what the returned steps leave out:
      "skipped" for a line that no later read returns either, and "unread" for
      data after the returned offset.
    skipped_out: Optional list that gets one record of integers for a line
      skipped as longer than the single-line cap: its inode, start offset, size
      in bytes and the cap. It never holds line content or paths. A line that is
      still unterminated at end-of-file is not skipped, so it gets no record.
    step_end_offsets_out: Optional list that gets, for each returned step, the
      file offset just past the newline that ends its line (the end of the file
      for a final line read without one). A cursor saved at any of them starts
      at a line boundary.

  Returns:
    Tuple of (parsed_steps, new_offset, file_inode).
  """
  tpath = Path(path)
  if os.path.islink(tpath):
    raise PermissionError(f"Refusing symlink transcript file: {tpath}")

  flags = (
      os.O_RDONLY
      | getattr(os, "O_BINARY", 0)
      | getattr(os, "O_NOFOLLOW", 0)
      | getattr(os, "O_CLOEXEC", 0)
      | getattr(os, "O_NONBLOCK", 0)
  )
  try:
    fd = os.open(tpath, flags)
  except OSError as exc:
    if exc.errno in (errno.ELOOP, errno.EMLINK):
      raise PermissionError(f"Refusing symlink transcript file: {tpath}") from exc
    raise

  skipped_oversized_offset: int | None = None
  at_eof = False
  try:
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
      raise PermissionError(f"Refusing non-regular transcript file: {tpath}")
    inode = int(info.st_ino)
    file_size = int(info.st_size)

    eff_offset = offset
    if prev_inode is not None and prev_inode > 0 and inode != prev_inode:
      eff_offset = 0
    if eff_offset < 0 or eff_offset > file_size:
      eff_offset = 0
    if eff_offset == file_size:
      return [], eff_offset, inode

    os.lseek(fd, eff_offset, os.SEEK_SET)
    if max_bytes <= 0:
      chunks: list[bytes] = []
      while True:
        chunk = os.read(fd, 65_536)
        if not chunk:
          break
        chunks.append(chunk)
      raw = b"".join(chunks)
    else:
      raw = os.read(fd, max_bytes)
      # If a single line exceeds max_bytes and more data exists in the file,
      # read forward up to _MAX_SINGLE_LINE_BYTES. If the line still has no
      # newline beyond that cap, stream-skip past its terminating newline so
      # the cursor never stalls on an oversized line.
      if raw and b"\n" not in raw and (eff_offset + len(raw)) < file_size:
        chunks = [raw]
        total = len(raw)
        cap = max(max_bytes, _MAX_SINGLE_LINE_BYTES)
        found_nl = False
        while total < cap:
          more = os.read(fd, min(65_536, cap - total))
          if not more:
            break
          chunks.append(more)
          total += len(more)
          if b"\n" in more:
            found_nl = True
            break
        if found_nl:
          raw = b"".join(chunks)
        elif (eff_offset + total) < file_size:
          scan_pos = eff_offset + total
          while True:
            skip_chunk = os.read(fd, 65_536)
            if not skip_chunk:
              break
            nl_idx = skip_chunk.find(b"\n")
            if nl_idx != -1:
              skipped_oversized_offset = scan_pos + nl_idx + 1
              break
            scan_pos += len(skip_chunk)
          raw = b""
        else:
          raw = b"".join(chunks)
    if include_unterminated_eof and raw and not raw.endswith(b"\n"):
      # Only a read that stopped at end-of-file may treat its tail as a whole
      # line; a tail cut off by max_bytes is still a partial line.
      at_eof = not os.read(fd, 1)
  finally:
    os.close(fd)

  if gaps is None:
    gaps = []
  if skipped_oversized_offset is not None:
    gaps.append("skipped")
    if skipped_oversized_offset < file_size:
      gaps.append("unread")
    if skipped_out is not None:
      skipped_out.append({
          "inode": inode,
          "offset": eff_offset,
          "bytes": skipped_oversized_offset - eff_offset,
          "limit": max(max_bytes, _MAX_SINGLE_LINE_BYTES),
      })
    return [], skipped_oversized_offset, inode

  if not raw:
    gaps.append("unread")
    return [], eff_offset, inode

  last_nl = raw.rfind(b"\n")
  if last_nl == -1 and not at_eof:
    # Trailing partial line without newline: defer until writer completes line.
    gaps.append("unread")
    return [], eff_offset, inode

  # A UTF-8 byte-order mark can only open the file. Parse past it, but keep the
  # offsets counting the bytes on disk.
  parse_start = 0
  if eff_offset == 0 and raw.startswith(_UTF8_BOM):
    parse_start = len(_UTF8_BOM)
  complete = raw[parse_start : last_nl + 1]
  new_offset = eff_offset + last_nl + 1

  steps: list[dict[str, Any]] = []
  step_ends: list[int] = []
  # Lines end at each newline, so every step's end offset is just past one. A
  # bare carriage return inside a line still splits it as before, but its parts
  # share the end of that line: a cursor saved there never starts mid-line.
  scan = 0
  while scan < len(complete):
    nl = complete.find(b"\n", scan)
    if nl < 0:
      break
    line_end = eff_offset + parse_start + nl + 1
    for raw_line in complete[scan:nl].splitlines():
      stripped = raw_line.strip()
      if not stripped:
        continue
      try:
        obj = json.loads(stripped.decode("utf-8", errors="replace"))
      except (ValueError, RecursionError):
        obj = None
      if isinstance(obj, dict):
        steps.append(obj)
        step_ends.append(line_end)
      else:
        gaps.append("skipped")
    scan = nl + 1
  if at_eof:
    # A JSON object is self-delimiting, so one that parses whole at end-of-file
    # is a finished step even without its newline. Anything else (cut-off or
    # non-object text) stays unconsumed, exactly as without the option.
    tail = raw[max(parse_start, last_nl + 1) :].strip()
    try:
      obj = json.loads(tail.decode("utf-8", errors="replace")) if tail else None
    except (ValueError, RecursionError):
      obj = None
    if isinstance(obj, dict):
      steps.append(obj)
      new_offset = eff_offset + len(raw)
      step_ends.append(new_offset)
  if new_offset < file_size:
    gaps.append("unread")
  if step_end_offsets_out is not None:
    step_end_offsets_out.extend(step_ends)
  return steps, new_offset, inode


def extract_user_request_text(raw: str) -> str:
  """Unwraps <USER_REQUEST>...</USER_REQUEST> and strips metadata wrappers."""
  if not raw:
    return ""
  s = raw.strip()
  if s.endswith("</ADDITIONAL_METADATA>"):
    meta_idx = s.rfind("<ADDITIONAL_METADATA>")
    if meta_idx >= 0:
      s = s[:meta_idx].rstrip()
  if s.startswith("<USER_REQUEST>"):
    close_idx = s.rfind("</USER_REQUEST>")
    if close_idx >= len("<USER_REQUEST>"):
      s = s[len("<USER_REQUEST>") : close_idx].strip()
  return s


def _parse_int64_digits(digits: str) -> int | None:
  if not (digits.isascii() and digits.isdigit()):
    return None
  trimmed = digits.lstrip("0") or "0"
  if len(trimmed) > 19:
    return None
  val = int(trimmed)
  return val if _MIN_INT64 <= val <= _MAX_INT64 else None


def _structured_exit_code(step: Mapping[str, Any]) -> int | None:
  raw_code = step.get("exit_code")
  if (
      isinstance(raw_code, int)
      and not isinstance(raw_code, bool)
      and _MIN_INT64 <= raw_code <= _MAX_INT64
  ):
    return raw_code
  return None


def extract_tool_exit_code(
    step: Mapping[str, Any], *, tool_name: str = ""
) -> int | None:
  """Extracts exit_code from explicit step field or command tool header."""
  stype = str(step.get("type") or "").strip().upper()
  tname = tool_name.strip().lower()
  is_cmd = stype == "RUN_COMMAND" or tname in _COMMAND_TOOL_NAMES
  structured = _structured_exit_code(step)
  if structured is not None:
    if is_cmd or (
        stype in ("GENERIC", "TOOL")
        and tname not in _UNRESOLVED_TOOL_NAMES
        and tname not in _KNOWN_NON_COMMAND_TOOLS
    ):
      return structured
  if not is_cmd:
    return None
  cached = step.get("_text_exit_code")
  if (
      isinstance(cached, int)
      and not isinstance(cached, bool)
      and _MIN_INT64 <= cached <= _MAX_INT64
  ):
    return cached
  content = step.get("content")
  if not isinstance(content, str) or not content:
    return None
  lines = content.splitlines()
  idx = 0
  saw_timestamp_header = False
  while idx < len(lines):
    stripped = lines[idx].strip()
    if not stripped:
      idx += 1
      continue
    if _CMD_TIMESTAMP_HDR_RE.match(stripped):
      saw_timestamp_header = True
      idx += 1
      continue
    break
  non_empty = [ln.strip() for ln in lines[idx:] if ln.strip()]
  if not non_empty:
    return None
  has_body_marker = any(ln in _CMD_BODY_MARKERS for ln in non_empty[1:])
  m_first = _CMD_EXIT_LINE_RE.match(non_empty[0])
  if m_first is not None:
    if (
        saw_timestamp_header
        or stype == "RUN_COMMAND"
        or has_body_marker
        or len(non_empty) == 1
    ):
      return _parse_int64_digits(m_first.group(1))
    return None
  if "Command output:" not in content and len(non_empty) > 1:
    m_last = _CMD_EXIT_LINE_RE.match(non_empty[-1])
    if m_last is not None:
      return _parse_int64_digits(m_last.group(1))
  return None


def cut_step(step: Mapping[str, Any]) -> dict[str, Any]:
  """Returns a planner or tool step cut down to what makes a row quickly.

  Long texts are redacted and cut, tool calls keep only their names (and IDs
  when present), and other lists and objects are left out. `truncated_fields`
  names all of these, so the row is marked as truncated. The exit code of a
  command is kept without turning text-only command lines on non-command steps
  into structured `exit_code` fields. Steps of other types stay as they are.
  """
  out = dict(step)
  stype_upper = str(step.get("type") or "").strip().upper()
  if stype_upper != "PLANNER_RESPONSE" and not step_is_tool_step(step):
    return out
  known = step.get("truncated_fields")
  cut = [f for f in known if isinstance(f, str)] if isinstance(known, list) else []
  structured_code = _structured_exit_code(step)
  if structured_code is not None:
    out["exit_code"] = structured_code
  elif stype_upper == "RUN_COMMAND":
    exit_code = extract_tool_exit_code(step, tool_name="run_command")
    if exit_code is not None:
      out["exit_code"] = exit_code
  elif step_is_tool_step(step):
    text_code = extract_tool_exit_code(step, tool_name="run_command")
    if text_code is not None:
      out["_text_exit_code"] = text_code
  for key, value in step.items():
    if isinstance(value, str) and len(value) > _CUT_FIELD_CHARS:
      out[key] = schema_mod.sanitize_mod.sanitize_string(
          value, max_chars=_CUT_FIELD_CHARS
      )
    elif key == "tool_calls" and isinstance(value, list) and value:
      trimmed_calls: list[dict[str, str]] = []
      for call in value:
        if not isinstance(call, Mapping):
          continue
        raw_cid = call.get("id")
        if not (isinstance(raw_cid, str) and raw_cid):
          alt_cid = call.get("tool_call_id")
          raw_cid = alt_cid if isinstance(alt_cid, str) and alt_cid else ""
        cname = str(call.get("name") or "")[:128]
        cid = raw_cid[:128] if isinstance(raw_cid, str) and raw_cid else ""
        if cname or cid:
          c_entry: dict[str, str] = {"name": cname}
          if cid:
            c_entry["id"] = cid
          trimmed_calls.append(c_entry)
      out[key] = trimmed_calls
    elif key != "truncated_fields" and isinstance(value, (list, dict)) and value:
      del out[key]
    else:
      continue
    if key not in cut:
      cut.append(key)
  if cut:
    out["truncated_fields"] = cut[:32]
  return out


def user_input_hash(text: str) -> str:
  """Returns a stable short hash for deduplicating user input messages."""
  normalized = extract_user_request_text(text)
  return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:24]


def _step_key(step: Mapping[str, Any]) -> int | str:
  step_idx = step.get("step_index")
  if isinstance(step_idx, int) and not isinstance(step_idx, bool):
    return step_idx
  canonical = json.dumps(step, sort_keys=True, separators=(",", ":"))
  return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def _extract_correlation_attrs(
    hook_context: Mapping[str, Any] | None,
) -> dict[str, Any]:
  if not isinstance(hook_context, Mapping):
    return {}
  out: dict[str, Any] = {}
  for src_key, dst_key in (
      ("agentName", "agent_name"),
      ("parentConversationId", "parent_conversation_id"),
      ("rootConversationId", "root_conversation_id"),
      ("executionId", "execution_id"),
  ):
    val = hook_context.get(src_key)
    if val is not None and val != "":
      out[dst_key] = val
  return out


def _is_denied_tool_error(step: Mapping[str, Any]) -> bool:
  """Identifies tool-denial errors without misclassifying API permission errors."""
  if step.get("tool_calls"):
    return True
  combined = f"{step.get('error', '')} {step.get('content', '')}".lower()
  if any(phrase in combined for phrase in _EXPLICIT_TOOL_DENIAL_PHRASES):
    return True
  has_tool_subject = any(
      marker in combined for marker in ("tool ", "tool_", "command ", "hook ")
  )
  has_denial_verb = any(
      verb in combined for verb in ("denied", "blocked", "rejected")
  )
  return has_tool_subject and has_denial_verb


def step_is_tool_step(step: Mapping[str, Any]) -> bool:
  """Returns True when a transcript step represents a tool execution."""
  stype = str(step.get("type") or "").upper()
  return bool(stype) and stype not in (
      "USER_INPUT",
      "PLANNER_RESPONSE",
      "ERROR_MESSAGE",
      "SYSTEM_MESSAGE",
      "CHECKPOINT",
      "EPHEMERAL_MESSAGE",
  )


def unhooked_tool_matches_hook(unhooked_tool: str, hook_tool: str) -> bool:
  """Returns True when an emitted unhooked transcript tool matches a late hook."""
  u = unhooked_tool.strip().lower()
  h = hook_tool.strip().lower()
  if not u or u in _UNRESOLVED_TOOL_NAMES or not h or h == "unknown":
    return True
  return tools_compatible(u, h)


def _step_tool_identity(step: Mapping[str, Any]) -> tuple[str, str]:
  """Returns `(explicit_tool_name, explicit_tool_call_id)` from `step`."""
  explicit_name = ""
  step_call_id = ""
  raw_id = step.get("tool_call_id")
  if isinstance(raw_id, str) and raw_id:
    step_call_id = raw_id[:128]
  tool_calls = step.get("tool_calls")
  if (
      isinstance(tool_calls, list)
      and tool_calls
      and isinstance(tool_calls[0], Mapping)
  ):
    tc0 = tool_calls[0]
    if tc0.get("name"):
      explicit_name = str(tc0["name"])[:128]
    if not step_call_id:
      tc_id = tc0.get("id")
      if not (isinstance(tc_id, str) and tc_id):
        tc_id = tc0.get("tool_call_id")
      if isinstance(tc_id, str) and tc_id:
        step_call_id = tc_id[:128]
  return explicit_name, step_call_id


def _extract_planner_slots(step: Mapping[str, Any]) -> list[dict[str, str]]:
  """Extracts normalized `[{"name": ..., "id": ...}]` slots from a planner step."""
  raw_calls = step.get("tool_calls")
  if not isinstance(raw_calls, list):
    return []
  slots: list[dict[str, str]] = []
  for tc in raw_calls[:64]:
    if not isinstance(tc, Mapping):
      continue
    raw_name = tc.get("name")
    raw_id = tc.get("id")
    if not (isinstance(raw_id, str) and raw_id) and isinstance(
        tc.get("tool_call_id"), str
    ):
      raw_id = tc.get("tool_call_id")
    name = str(raw_name)[:128] if raw_name is not None and str(raw_name) else ""
    cid = raw_id[:128] if isinstance(raw_id, str) and raw_id else ""
    if name or cid:
      slot: dict[str, str] = {"name": name}
      if cid:
        slot["id"] = cid
      slots.append(slot)
  return slots


def _created_bounds_ms(created_at: Any) -> tuple[int | None, int | None]:
  """Returns `(floor_ms, ceil_ms)` for an ISO timestamp, accounting for 1s granularity."""
  if not isinstance(created_at, str) or not created_at:
    return None, None
  dt = schema_mod.parse_iso_timestamp(created_at)
  if dt is None:
    return None, None
  floor_ms = int(round(dt.timestamp() * 1000.0))
  ceil_ms = floor_ms if dt.microsecond != 0 else (floor_ms + 999)
  return floor_ms, ceil_ms


def _nonneg_int(value: Any) -> int:
  if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
    return value
  return 0


def step_type_compat_key(step_type: str) -> str:
  """Returns the canonical tool-family key for a known step type, or '' if unknown."""
  st = step_type.strip().upper()
  if not st or st in ("GENERIC", "TOOL"):
    return ""
  return _KNOWN_STEP_TYPE_FAMILIES.get(st, "")


def tool_compat_key(name: str) -> str:
  """Returns the canonical tool-alias key for a tool or step-derived name."""
  raw = name.strip().lower()
  if not raw or raw in _UNRESOLVED_TOOL_NAMES:
    return ""
  if raw in _COMMAND_TOOL_NAMES:
    return "run_command"
  if raw in _READ_FILE_TOOL_NAMES:
    return "read_file"
  if raw in _LIST_DIR_TOOL_NAMES:
    return "list_dir"
  if raw in _SEARCH_CODE_TOOL_NAMES:
    return "grep_search"
  if raw in _WRITE_FILE_TOOL_NAMES:
    return "write_file"
  if raw in _MCP_GENERIC_TOOL_NAMES:
    return "mcp_tool"
  return raw


def tool_compat_family(name: str) -> str:
  """Returns the canonical compatibility family key for umbrella bucketing."""
  tk = tool_compat_key(name)
  if not tk:
    return ""
  if tk in _CODE_ACTION_TOOL_NAMES:
    return "code_action"
  if tk in _MCP_TOOL_NAMES or _mcp_family_compatible(tk):
    return "mcp_tool"
  return tk


def _mcp_family_compatible(other_raw: str) -> bool:
  other_key = tool_compat_key(other_raw)
  if not other_key or other_raw in _MCP_TOOL_NAMES or other_raw.startswith("mcp_"):
    return True
  return (
      other_key not in _KNOWN_BUILTIN_NON_MCP_FAMILIES
      and other_raw not in _KNOWN_NON_COMMAND_TOOLS
      and other_raw not in _COMMAND_TOOL_NAMES
  )


def step_type_compatible_with_tool(step_type: str, tool_name: str) -> bool:
  """Returns True when `step_type` is compatible with `tool_name`.

  Unrecognized step types are treated as unknown (compatible with any tool),
  while known step types must match their compatible tool family.
  """
  sk = step_type_compat_key(step_type)
  if not sk:
    return True
  tn = tool_name.strip().lower()
  tk = tool_compat_key(tn)
  if not tk:
    return True
  if sk == tk:
    return True
  if sk == "code_action":
    return tn in _CODE_ACTION_TOOL_NAMES
  if sk == "mcp_tool":
    return _mcp_family_compatible(tn)
  return False


def _tool_names_compatible(
    a: str, b: str, *, allow_command_aliases: bool = False
) -> bool:
  al = a.strip().lower()
  bl = b.strip().lower()
  if al == bl:
    return True
  if al in _READ_FILE_TOOL_NAMES and bl in _READ_FILE_TOOL_NAMES:
    return True
  if al in _LIST_DIR_TOOL_NAMES and bl in _LIST_DIR_TOOL_NAMES:
    return True
  if al in _SEARCH_CODE_TOOL_NAMES and bl in _SEARCH_CODE_TOOL_NAMES:
    return True
  if al in _WRITE_FILE_TOOL_NAMES and bl in _WRITE_FILE_TOOL_NAMES:
    return True
  if (al == "code_action" and bl in _CODE_ACTION_TOOL_NAMES) or (
      bl == "code_action" and al in _CODE_ACTION_TOOL_NAMES
  ):
    return True
  if (al in _MCP_GENERIC_TOOL_NAMES and _mcp_family_compatible(bl)) or (
      bl in _MCP_GENERIC_TOOL_NAMES and _mcp_family_compatible(al)
  ):
    return True
  if (
      allow_command_aliases
      and al in _COMMAND_TOOL_NAMES
      and bl in _COMMAND_TOOL_NAMES
  ):
    return True
  return False


def tools_compatible(a: str, b: str, *, step_type: str = "") -> bool:
  """Shared tool/step-type compatibility helper for transcript and inspector."""
  if step_type and not step_type_compat_key(step_type):
    st_l = step_type.strip().lower()
    if a.strip().lower() == st_l or b.strip().lower() == st_l:
      return True
  ka = tool_compat_key(a)
  kb = tool_compat_key(b)
  if not ka or not kb:
    return True
  return _tool_names_compatible(a, b, allow_command_aliases=True)


def _slot_name_matches_hint(
    slot_name: str, *, tool_name: str = "", step_type: str = ""
) -> bool:
  sn = slot_name.strip().lower()
  if not sn:
    return False
  tn = tool_name.strip().lower()
  if tn and tn != "unknown":
    return _tool_names_compatible(sn, tn, allow_command_aliases=True)
  st = step_type.strip().upper()
  if st:
    return step_type_compatible_with_tool(st, sn)
  return True


def _planner_slot_with_step_key(
    step_idx: int,
    planner_tool_calls: Mapping[str, Sequence[Mapping[str, Any]]] | None,
    emitted_tool_steps: Collection[int] | None,
    *,
    used_planner_slots: Mapping[str, Collection[int]] | None = None,
    call_id: str = "",
    tool_name: str = "",
    step_type: str = "",
) -> tuple[str, Sequence[Mapping[str, Any]] | None, int]:
  """Finds `(planner_key, best_calls, pos)` for `step_idx`."""
  if not isinstance(planner_tool_calls, Mapping) or not planner_tool_calls:
    return "", None, 0
  best_p = -1
  best_key = ""
  best_calls: Sequence[Mapping[str, Any]] | None = None
  for raw_k, raw_v in planner_tool_calls.items():
    if not (
        isinstance(raw_k, str)
        and raw_k.isascii()
        and raw_k.isdigit()
        and len(raw_k) <= 19
        and isinstance(raw_v, Sequence)
    ):
      continue
    p_idx = int(raw_k)
    if best_p < p_idx < step_idx:
      best_p = p_idx
      best_key = raw_k
      best_calls = raw_v
  if best_calls is None:
    return "", None, 0
  used_set: set[int] = set()
  if isinstance(used_planner_slots, Mapping):
    raw_used = used_planner_slots.get(best_key)
    if isinstance(raw_used, Collection) and not isinstance(
        raw_used, (str, bytes, bytearray)
    ):
      used_set = {
          int(u)
          for u in raw_used
          if isinstance(u, int)
          and not isinstance(u, bool)
          and 0 <= u < len(best_calls)
      }
  if call_id:
    id_matches = [
        i
        for i, slot in enumerate(best_calls)
        if isinstance(slot, Mapping) and str(slot.get("id") or "") == call_id
    ]
    unused_id_matches = [i for i in id_matches if i not in used_set]
    if len(unused_id_matches) == 1:
      return best_key, best_calls, unused_id_matches[0]
    if len(id_matches) == 1:
      return best_key, best_calls, id_matches[0]
  emitted_count = 0
  if emitted_tool_steps:
    for s_idx in emitted_tool_steps:
      if (
          isinstance(s_idx, int)
          and not isinstance(s_idx, bool)
          and best_p < s_idx <= step_idx
      ):
        emitted_count += 1
  unused_indices = [i for i in range(len(best_calls)) if i not in used_set]
  extra_untracked = max(0, emitted_count - len(used_set))
  pos = (
      unused_indices[extra_untracked]
      if extra_untracked < len(unused_indices)
      else len(best_calls)
  )
  has_hint = bool(
      (tool_name and tool_name.strip().lower() != "unknown")
      or (step_type and step_type.strip().upper() not in ("", "GENERIC", "TOOL"))
  )
  if has_hint:
    pos_matches = (
        pos < len(best_calls)
        and isinstance(best_calls[pos], Mapping)
        and _slot_name_matches_hint(
            str(best_calls[pos].get("name") or ""),
            tool_name=tool_name,
            step_type=step_type,
        )
    )
    if not pos_matches:
      unused_hint_matches = [
          i
          for i in unused_indices
          if isinstance(best_calls[i], Mapping)
          and _slot_name_matches_hint(
              str(best_calls[i].get("name") or ""),
              tool_name=tool_name,
              step_type=step_type,
          )
      ]
      if unused_hint_matches:
        return best_key, best_calls, unused_hint_matches[0]
      if not used_set:
        hint_matches = [
            i
            for i, slot in enumerate(best_calls)
            if isinstance(slot, Mapping)
            and _slot_name_matches_hint(
                str(slot.get("name") or ""),
                tool_name=tool_name,
                step_type=step_type,
            )
        ]
        if len(hint_matches) == 1:
          return best_key, best_calls, hint_matches[0]
      if step_type and step_type_compat_key(step_type):
        return best_key, best_calls, len(best_calls)
  return best_key, best_calls, pos


def _planner_slot_id_is_unambiguous(
    best_calls: Sequence[Mapping[str, Any]] | None,
    slot_pos: int,
    *,
    used_planner_slots: Mapping[str, Collection[int]] | None = None,
    explicit_used_planner_slots: Mapping[str, Collection[int]] | None = None,
    planner_key: str = "",
    tool_name: str = "",
    step_type: str = "",
) -> bool:
  """Returns True when `best_calls[slot_pos]["id"]` can be safely synthesized.

  Suppresses ID synthesis onto an ID-less step unless every other compatible
  sibling slot in the same planner batch was already explicitly consumed by its
  own `tool_call_id`, so out-of-order completion cannot mislabel one call with a
  sibling's ID.
  """
  if (
      best_calls is None
      or not (0 <= slot_pos < len(best_calls))
      or not isinstance(best_calls[slot_pos], Mapping)
  ):
    return False
  chosen_id = str(best_calls[slot_pos].get("id") or "")
  if not chosen_id:
    return False
  hint_tool = tool_name if tool_name and tool_name.strip().lower() != "unknown" else ""
  hint_stype = step_type if step_type_compat_key(step_type) else ""
  unidentified = not hint_tool and not hint_stype
  explicit_used_set: set[int] = set()
  if planner_key and isinstance(explicit_used_planner_slots, Mapping):
    raw_explicit = explicit_used_planner_slots.get(planner_key)
    if isinstance(raw_explicit, Collection) and not isinstance(
        raw_explicit, (str, bytes, bytearray)
    ):
      explicit_used_set = {
          int(u)
          for u in raw_explicit
          if isinstance(u, int)
          and not isinstance(u, bool)
          and 0 <= u < len(best_calls)
      }
  for i, slot in enumerate(best_calls):
    if i == slot_pos or not isinstance(slot, Mapping):
      continue
    s_id = str(slot.get("id") or "")
    if s_id == chosen_id:
      continue
    if i not in explicit_used_set and (
        unidentified
        or _slot_name_matches_hint(
            str(slot.get("name") or ""),
            tool_name=hint_tool,
            step_type=hint_stype,
        )
    ):
      return False
  return True


def _planner_slot_for_step(
    step_idx: int,
    planner_tool_calls: Mapping[str, Sequence[Mapping[str, Any]]] | None,
    emitted_tool_steps: Collection[int] | None,
    *,
    used_planner_slots: Mapping[str, Collection[int]] | None = None,
    call_id: str = "",
    tool_name: str = "",
    step_type: str = "",
) -> tuple[Sequence[Mapping[str, Any]] | None, int]:
  """Finds `(best_calls, pos)` for `step_idx` from the latest planner `< step_idx`."""
  _, best_calls, pos = _planner_slot_with_step_key(
      step_idx,
      planner_tool_calls,
      emitted_tool_steps,
      used_planner_slots=used_planner_slots,
      call_id=call_id,
      tool_name=tool_name,
      step_type=step_type,
  )
  return best_calls, pos


def tool_step_signature(
    step: Mapping[str, Any], *, privacy_mode: str | None = "full"
) -> str:
  """Returns a bounded, privacy-aware signature for a transcript tool step.

  Under ``metadata_only``, only structural metadata and UTF-8 byte counts are
  hashed (prefix ``m:``) so no content or error text digest persists on disk.
  Under ``full`` (default), both the content+error digest and the structural
  metadata digest are recorded (``f:<full16>:<meta16>``) so a mid-turn
  downgrade to ``metadata_only`` can strip the content digest while preserving
  the structural digest for reused-step detection.
  """
  stype = str(step.get("type") or "").strip().upper()
  sstatus = str(step.get("status") or "").strip().upper()
  exp_name, exp_cid = _step_tool_identity(step)
  exit_code = _structured_exit_code(step)
  err_code = str(step.get("error_code") or "")
  created_at = str(step.get("created_at") or "")
  raw_content = str(step.get("content") or "")
  raw_err = str(step.get("error") or "")
  content_bytes = len(raw_content.encode("utf-8", errors="replace"))
  err_bytes = len(raw_err.encode("utf-8", errors="replace"))
  ec_str = "" if exit_code is None else str(exit_code)
  meta_part = (
      f"{stype}\0{sstatus}\0{exp_name.lower()}\0{exp_cid}\0"
      f"{ec_str}\0{err_code}\0{created_at}\0{content_bytes}\0{err_bytes}"
  )
  meta_digest = hashlib.sha256(meta_part.encode("utf-8")).hexdigest()[:16]
  if privacy_mode == "metadata_only":
    return f"m:{meta_digest}"
  full_part = f"{meta_part}\0{raw_content}\0{raw_err}"
  full_digest = hashlib.sha256(
      full_part.encode("utf-8", errors="replace")
  ).hexdigest()[:16]
  return f"f:{full_digest}:{meta_digest}"


def _tool_sig_matches(
    step: Mapping[str, Any], prev_sig: str, *, privacy_mode: str
) -> bool:
  """Returns True when ``step`` matches ``prev_sig`` under ``privacy_mode``."""
  if prev_sig.startswith("m:"):
    return tool_step_signature(step, privacy_mode="metadata_only") == prev_sig
  if prev_sig.startswith("f:"):
    parts = prev_sig.split(":")
    if privacy_mode == "metadata_only":
      if len(parts) == 3 and parts[2]:
        return (
            tool_step_signature(step, privacy_mode="metadata_only")
            == f"m:{parts[2]}"
        )
      if len(parts) == 2 and parts[1]:
        return (
            tool_step_signature(step, privacy_mode="full").split(":")[1]
            == parts[1]
        )
      return False
    if len(parts) == 3:
      return tool_step_signature(step, privacy_mode="full") == prev_sig
    if len(parts) == 2 and parts[1]:
      return (
          tool_step_signature(step, privacy_mode="full").split(":")[1]
          == parts[1]
      )
    return False
  return False


def _step_meta_candidates(
    step_tool_meta: Mapping[str, Any] | None,
    step_tool_meta_queue: Mapping[str, Sequence[Mapping[str, Any]]] | None,
    s_key: str,
) -> list[Mapping[str, Any]]:
  """Returns ordered metadata candidates (FIFO queue entries, then primary)."""
  ordered: list[Mapping[str, Any]] = []
  span_pos: dict[str, int] = {}

  def _add(item: Any) -> None:
    if not isinstance(item, Mapping):
      return
    s_id = str(item.get("span_id") or "")
    if s_id and s_id in span_pos:
      ordered[span_pos[s_id]] = item
    else:
      if s_id:
        span_pos[s_id] = len(ordered)
      ordered.append(item)

  if isinstance(step_tool_meta_queue, Mapping):
    queued = step_tool_meta_queue.get(s_key)
    if isinstance(queued, Sequence) and not isinstance(
        queued, (str, bytes, bytearray)
    ):
      for q_item in queued:
        _add(q_item)
  if isinstance(step_tool_meta, Mapping):
    primary = step_tool_meta.get(s_key)
    if isinstance(primary, Mapping):
      _add(primary)
    elif isinstance(primary, Sequence) and not isinstance(
        primary, (str, bytes, bytearray)
    ):
      for p_item in primary:
        _add(p_item)
  return ordered


_UNIQUE_ID_TIMESTAMP_SKEW_MS = 3_000


def _has_newer_non_failed_tool_step(
    steps: Sequence[Mapping[str, Any]],
    cur_pos: int,
    step_idx: int,
    *,
    tool_name: str = "",
    tool_call_id: str = "",
) -> bool:
  """Returns True when a later same-turn compatible non-failed tool step exists."""
  if cur_pos < 0 or step_idx < 0:
    return False
  for nxt in steps[cur_pos + 1 :]:
    if not isinstance(nxt, Mapping):
      continue
    n_type = str(nxt.get("type") or "").upper()
    if n_type == "USER_INPUT":
      break
    n_idx = nxt.get("step_index")
    if (
        not isinstance(n_idx, int)
        or isinstance(n_idx, bool)
        or n_idx != step_idx
        or not step_is_tool_step(nxt)
    ):
      continue
    n_name, n_cid = _step_tool_identity(nxt)
    if tool_call_id and n_cid and n_cid != tool_call_id:
      continue
    eff_n = n_name or ("" if n_type in ("GENERIC", "TOOL") else n_type.lower())
    if (
        tool_name
        and tool_name != "unknown"
        and eff_n
        and not _tool_names_compatible(tool_name, eff_n)
    ):
      continue
    n_ec = extract_tool_exit_code(nxt, tool_name=tool_name or eff_n)
    n_status = str(nxt.get("status") or "").upper()
    n_failed = (
        n_status in ("ERROR", "INVALID")
        or bool(str(nxt.get("error") or ""))
        or (n_ec is not None and n_ec != 0)
    )
    if not n_failed:
      return True
  return False


def _has_newer_non_failed_if_needed(
    steps: Sequence[Any],
    cur_pos: int,
    step_idx: int,
    cand: Any,
    *,
    prior_acc: bool = False,
) -> bool:
  if not (
      isinstance(cand, Mapping)
      and cand.get("ended_ms") is not None
      and cand.get("failed") is None
      and cand.get("exit_code") is None
      and (
          cand.get("prior_tx_caught_up") is True
          or cand.get("reused_step") is True
          or prior_acc
      )
  ):
    return False
  return _has_newer_non_failed_tool_step(
      steps,
      cur_pos,
      step_idx,
      tool_name=str(cand.get("tool_name") or ""),
      tool_call_id=str(cand.get("tool_call_id") or ""),
  )


def _prior_attempts_accounted_for_cand(
    s_key: str,
    cand_idx: int,
    cand: Mapping[str, Any],
    raw_cands: Sequence[Mapping[str, Any]],
    *,
    consumed_meta_entries: Collection[tuple[str, int]],
    consumed_spans: Collection[str],
    reconciled_tool_spans: Collection[str] | None = None,
) -> bool:
  """Returns True when ended outcome-less `cand`'s prior attempts at `s_key` are accounted for."""
  if (
      not s_key or cand_idx <= 0 or not isinstance(cand, Mapping)
      or not (isinstance(cand.get("ended_ms"), int) and not isinstance(cand.get("ended_ms"), bool))
      or cand.get("failed") is not None or cand.get("exit_code") is not None
  ):
    return False
  cand_trace = str(cand.get("trace_id") or "")
  cand_cid = str(cand.get("tool_call_id") or "")
  cand_tool = str(cand.get("tool_name") or "")
  req_same_cid = bool(cand_cid and _nonneg_int(cand.get("same_id_after_ms")) > 0)
  saw_prior = False
  for p_idx in range(min(cand_idx, len(raw_cands))):
    prev_c = raw_cands[p_idx]
    if not isinstance(prev_c, Mapping) or prev_c.get("stale") is True:
      continue
    prev_trace = str(prev_c.get("trace_id") or "")
    if cand_trace and prev_trace and prev_trace != cand_trace:
      continue
    prev_cid = str(prev_c.get("tool_call_id") or "")
    if (req_same_cid and prev_cid != cand_cid) or (cand_cid and prev_cid and prev_cid != cand_cid):
      continue
    prev_tool = str(prev_c.get("tool_name") or "")
    if cand_tool and cand_tool != "unknown" and prev_tool and prev_tool != "unknown" and not _tool_names_compatible(cand_tool, prev_tool):
      continue
    prev_span = str(prev_c.get("span_id") or "")
    if not (
        prev_c.get("reconciled") is True
        or (s_key, p_idx) in consumed_meta_entries
        or (bool(prev_span) and (prev_span in consumed_spans or (reconciled_tool_spans is not None and prev_span in reconciled_tool_spans)))
    ):
      return False
    saw_prior = True
  return saw_prior


def _is_timeout_meta(entry: Mapping[str, Any]) -> bool:
  """Returns True for an ended call that failed without an exit code."""
  return bool(
      entry.get("failed") is True
      and entry.get("exit_code") is None
      and entry.get("ended_ms") is not None
  )


def _meta_started_ms(entry: Mapping[str, Any]) -> int | None:
  ended, latency = entry.get("ended_ms"), entry.get("latency_ms")
  if ended is None or not isinstance(latency, Mapping) or "total_ms" not in latency:
    return None
  return _nonneg_int(ended) - _nonneg_int(latency["total_ms"])


def _is_prior_stopped_only_meta(entry: Mapping[str, Any], trace_id: str | None) -> bool:
  e_tr, e_end, e_stop = str(entry.get("trace_id") or ""), entry.get("ended_ms"), entry.get("stopped_ms")
  return bool(
      not (isinstance(e_end, int) and not isinstance(e_end, bool))
      and isinstance(e_stop, int) and not isinstance(e_stop, bool) and e_stop > 0
      and trace_id and e_tr and e_tr != trace_id
  )


def step_matches_tool_meta(
    step: Mapping[str, Any],
    meta: Mapping[str, Any] | None,
    *,
    trace_id: str | None = None,
    planner_tool_calls: Mapping[str, Sequence[Mapping[str, Any]]] | None = None,
    emitted_tool_steps: Collection[int] | None = None,
    used_planner_slots: Mapping[str, Collection[int]] | None = None,
    explicit_used_planner_slots: Mapping[str, Collection[int]] | None = None,
    allow_zero_exit_override: bool = False,
    has_newer_non_failed_step: bool = False,
    prior_attempts_accounted: bool = False,
) -> tuple[bool, str]:
  """Returns `(matched, matched_planner_slot_name)` if `meta` belongs to `step`."""
  if (
      not isinstance(meta, Mapping)
      or meta.get("stale") is True
      or meta.get("reconciled") is True
  ):
    return False, ""
  raw_idx = step.get("step_index")
  has_idx = isinstance(raw_idx, int) and not isinstance(raw_idx, bool) and raw_idx >= 0
  if not has_idx:
    return False, ""
  step_idx = int(raw_idx)

  explicit_name, step_call_id = _step_tool_identity(step)
  stype = str(step.get("type") or "").strip().upper()
  meta_tool = str(meta.get("tool_name") or "")
  meta_id = str(meta.get("tool_call_id") or "")

  if step_call_id and meta_id and step_call_id != meta_id:
    return False, ""
  id_proven = bool(step_call_id and meta_id and step_call_id == meta_id)

  if explicit_name:
    if (
        meta_tool
        and meta_tool != "unknown"
        and not _tool_names_compatible(explicit_name, meta_tool)
    ):
      if not (
          id_proven
          and meta_tool.lower() in _COMMAND_TOOL_NAMES
          and explicit_name.lower() not in _KNOWN_NON_COMMAND_TOOLS
      ):
        return False, ""
  elif meta_tool and meta_tool != "unknown":
    if not step_type_compatible_with_tool(stype, meta_tool):
      return False, ""

  active_p_key, best_calls, pos = _planner_slot_with_step_key(
      step_idx,
      planner_tool_calls,
      emitted_tool_steps,
      used_planner_slots=used_planner_slots,
      call_id=step_call_id or meta_id,
      tool_name=explicit_name or (meta_tool if meta_tool != "unknown" else ""),
      step_type=stype,
  )
  slot_name = ""
  slot_id = ""
  other_declared_ids: set[str] = set()
  if best_calls is not None and pos < len(best_calls):
    slot = best_calls[pos]
    slot_name = str(slot.get("name") or "")
    slot_id = str(slot.get("id") or "")
    if meta_id and isinstance(planner_tool_calls, Mapping):
      for raw_pk, raw_calls in planner_tool_calls.items():
        if not isinstance(raw_calls, Sequence):
          continue
        for idx_c, call_item in enumerate(raw_calls):
          if raw_pk == active_p_key and idx_c == pos:
            continue
          if isinstance(call_item, Mapping):
            cid = str(call_item.get("id") or "")
            if cid:
              other_declared_ids.add(cid)

  floor_c, ceil_c = _created_bounds_ms(step.get("created_at"))
  meta_trace = str(meta.get("trace_id") or "")
  same_turn = (not meta_trace) or (not trace_id) or (meta_trace == trace_id)
  unnumbered_bleed = meta.get("unnumbered_bleed") is True
  proven_same_turn = bool(meta_trace and trace_id and meta_trace == trace_id)

  id_proven_same_turn = bool(
      proven_same_turn and not unnumbered_bleed and id_proven
  )

  turn_ms = _nonneg_int(meta.get("turn_ms"))
  after_ms = _nonneg_int(meta.get("after_ms"))
  same_id_after_ms = _nonneg_int(meta.get("same_id_after_ms"))
  eff_after_ms = same_id_after_ms if id_proven else after_ms
  floor_ms = turn_ms if id_proven else max(turn_ms, after_ms)

  if floor_ms > 0 and floor_c is not None and ceil_c is not None:
    skew_tol = _UNIQUE_ID_TIMESTAMP_SKEW_MS if id_proven_same_turn else 0
    if ceil_c + skew_tol < floor_ms:
      return False, ""
  if (
      eff_after_ms > 0
      and ceil_c is not None
      and ceil_c < eff_after_ms
      and (
          meta.get("reused_step") is True
          or (ceil_c // 1000) < (eff_after_ms // 1000)
      )
  ):
    return False, ""

  if not same_turn:
    ended_raw = meta.get("ended_ms")
    if not (isinstance(ended_raw, int) and not isinstance(ended_raw, bool)):
      ended_raw = meta.get("stopped_ms")
    if not (isinstance(ended_raw, int) and not isinstance(ended_raw, bool)):
      return False, ""
    if floor_c is None or floor_c > ended_raw:
      return False, ""

  stale_raw = meta.get("stale_ms")
  if isinstance(stale_raw, int) and not isinstance(stale_raw, bool):
    if floor_c is None or floor_c >= stale_raw:
      return False, ""

  eff_tool = (
      meta_tool
      if meta_tool and meta_tool != "unknown"
      else (explicit_name or stype.lower())
  )
  step_code = extract_tool_exit_code(step, tool_name=eff_tool)
  step_err = str(step.get("error") or "")
  step_status = str(step.get("status") or "").upper()
  step_failed = (
      step_status in ("ERROR", "INVALID")
      or bool(step_err)
      or (step_code is not None and step_code != 0)
  )
  raw_meta_code = meta.get("exit_code")
  meta_code = (
      raw_meta_code
      if isinstance(raw_meta_code, int) and not isinstance(raw_meta_code, bool)
      else None
  )
  raw_meta_failed = meta.get("failed")
  meta_failed = raw_meta_failed if isinstance(raw_meta_failed, bool) else None

  if (
      not id_proven
      and after_ms > 0
      and floor_c is not None
      and floor_c < after_ms
  ):
    coarse_overlap = bool(
        ceil_c is not None and ceil_c > floor_c and ceil_c >= after_ms
    )
    if not coarse_overlap:
      return False, ""
    if meta_code is not None:
      outcomes_agree = (meta_code != 0) == step_failed and (
          step_code is None or step_code == meta_code
      )
    elif meta_failed is not None:
      outcomes_agree = step_failed == meta_failed
    elif (
        meta.get("ended_ms") is not None
        and (meta.get("prior_tx_caught_up") is True or prior_attempts_accounted)
        and not (step_failed and has_newer_non_failed_step)
    ):
      outcomes_agree = True
    else:
      outcomes_agree = not step_failed
    if not outcomes_agree:
      return False, ""

  if (
      id_proven
      and meta.get("reused_step") is True
      and same_id_after_ms > 0
      and floor_c is not None
      and floor_c < same_id_after_ms
  ):
    coarse_overlap = bool(
        ceil_c is not None and ceil_c > floor_c and ceil_c >= same_id_after_ms
    )
    if not coarse_overlap:
      return False, ""
    if step_failed and (
        meta_code == 0
        or meta_failed is False
        or (
            meta_code is None
            and meta_failed is None
            and not (
                meta.get("ended_ms") is not None
                and (meta.get("prior_tx_caught_up") is True or prior_attempts_accounted)
                and not has_newer_non_failed_step
            )
        )
    ):
      return False, ""
    if (
        not step_failed
        and meta_code is not None
        and meta_code != 0
        and step_code in (None, 0)
        and not allow_zero_exit_override
    ):
      return False, ""

  if not id_proven_same_turn:
    if meta_code is not None:
      if step_code is not None and step_code != meta_code:
        if not (
            allow_zero_exit_override
            and step_code == 0
            and meta_code != 0
            and not unnumbered_bleed
            and proven_same_turn
        ):
          return False, ""
      elif meta_code != 0 and not step_failed:
        if not (
            allow_zero_exit_override
            and step_code in (None, 0)
            and not unnumbered_bleed
            and proven_same_turn
        ):
          return False, ""
      if meta_code == 0 and step_failed:
        return False, ""
    elif meta_failed is True:
      if not step_failed:
        # A timeout or hook-only error may occur on a transcript step already
        # marked DONE with no exit_code (or a contradicted zero exit code on a
        # single compatible open-call step); accept when positively identified
        # in the same turn.
        if not (
            not unnumbered_bleed
            and (
                (step_code is None and (id_proven or proven_same_turn))
                or (
                    allow_zero_exit_override
                    and step_code == 0
                    and proven_same_turn
                )
            )
        ):
          return False, ""
    elif meta_failed is False:
      if step_failed and eff_tool.lower() not in _COMMAND_TOOL_NAMES:
        if not (not unnumbered_bleed and (id_proven or proven_same_turn)):
          return False, ""

  structured = _structured_exit_code(step)
  has_cmd_proof = (
      structured is not None and meta_code in (None, structured)
  ) or (meta_code is not None and step_code == meta_code)
  if best_calls is not None and pos < len(best_calls):
    if slot_id:
      if step_call_id and slot_id != step_call_id:
        return False, ""
      if meta_id:
        if slot_id == meta_id:
          return True, slot_name
        # Planner call ID differs from hook call ID: only accept when both belong
        # to the same proven active turn, hook ID is not declared on another
        # planner slot, and tool name or command outcome confirms the call.
        if (
            not proven_same_turn
            or unnumbered_bleed
            or meta_id in other_declared_ids
        ):
          return False, ""
        if slot_name and meta_tool and _tool_names_compatible(slot_name, meta_tool):
          return True, slot_name
        if (
            meta_tool.lower() in _COMMAND_TOOL_NAMES
            and slot_name.lower() not in _KNOWN_NON_COMMAND_TOOLS
            and has_cmd_proof
        ):
          return True, slot_name
        return False, ""
      if slot_name and meta_tool and meta_tool != "unknown":
        if not _tool_names_compatible(slot_name, meta_tool):
          if not (
              meta_tool.lower() in _COMMAND_TOOL_NAMES
              and slot_name.lower() not in _KNOWN_NON_COMMAND_TOOLS
              and has_cmd_proof
              and not unnumbered_bleed
          ):
            return False, ""
      if unnumbered_bleed and not id_proven:
        return False, ""
      return True, slot_name

    if unnumbered_bleed and not id_proven:
      return False, ""
    if meta_id and meta_id in other_declared_ids:
      return False, ""
    if not meta_tool or meta_tool == "unknown" or (
        slot_name and _tool_names_compatible(slot_name, meta_tool)
    ):
      return True, slot_name
    if (
        meta_tool.lower() in _COMMAND_TOOL_NAMES
        and slot_name.lower() not in _KNOWN_NON_COMMAND_TOOLS
        and (
            has_cmd_proof
            or (
                id_proven
                and proven_same_turn
                and slot_name.lower() in _COMMAND_TOOL_NAMES
            )
        )
    ):
      return True, slot_name
    return False, ""

  if unnumbered_bleed and not id_proven:
    return False, ""
  return True, ""


def zero_exit_override_allowed(
    step: Mapping[str, Any],
    meta: Mapping[str, Any],
    *,
    trace_id: str = "",
    planner_tool_calls: Mapping[str, Sequence[Mapping[str, Any]]] | None = None,
    emitted_tool_steps: Collection[int] | None = None,
    used_planner_slots: Mapping[str, Collection[int]] | None = None,
    explicit_used_planner_slots: Mapping[str, Collection[int]] | None = None,
) -> bool:
  """Returns True when `meta` may override a contradicted exit_code==0 on `step`.

  Allowed when backed by an open call (`opened=True`), or for a completion-only
  callback with positive current-turn evidence and exactly one compatible
  planned call with no conflicting ID or sibling call.
  """
  if not isinstance(meta, Mapping):
    return False
  if meta.get("opened") is True:
    return True
  if meta.get("unnumbered_bleed") is True:
    return False
  raw_ec = meta.get("exit_code")
  meta_ec = (
      raw_ec
      if isinstance(raw_ec, int) and not isinstance(raw_ec, bool)
      else None
  )
  if meta.get("failed") is not True and not (
      meta_ec is not None and meta_ec != 0
  ):
    return False
  raw_idx = step.get("step_index")
  if not (
      isinstance(raw_idx, int) and not isinstance(raw_idx, bool) and raw_idx >= 0
  ):
    return False
  step_idx = int(raw_idx)
  explicit_name, step_call_id = _step_tool_identity(step)
  stype = str(step.get("type") or "").strip().upper()
  meta_tool = str(meta.get("tool_name") or "")
  meta_id = str(meta.get("tool_call_id") or "")
  if step_call_id and meta_id and step_call_id != meta_id:
    return False
  meta_trace = str(meta.get("trace_id") or "")
  proven_same_turn = bool(meta_trace and trace_id and meta_trace == trace_id)
  if not proven_same_turn:
    return False
  eff_hint = explicit_name or (meta_tool if meta_tool != "unknown" else "")
  active_p_key, best_calls, slot_pos = _planner_slot_with_step_key(
      step_idx,
      planner_tool_calls,
      emitted_tool_steps,
      used_planner_slots=used_planner_slots,
      call_id=step_call_id or meta_id,
      tool_name=eff_hint,
      step_type=stype,
  )
  if best_calls is None or not (0 <= slot_pos < len(best_calls)):
    return False
  slot = best_calls[slot_pos]
  if not isinstance(slot, Mapping):
    return False
  slot_id = str(slot.get("id") or "")
  if step_call_id and slot_id and slot_id != step_call_id:
    return False
  if meta_id and slot_id and slot_id != meta_id:
    return False
  if meta_id and isinstance(planner_tool_calls, Mapping):
    for raw_pk, raw_calls in planner_tool_calls.items():
      if not isinstance(raw_calls, Sequence):
        continue
      for idx_c, call_item in enumerate(raw_calls):
        if raw_pk == active_p_key and idx_c == slot_pos:
          continue
        if (
            isinstance(call_item, Mapping)
            and str(call_item.get("id") or "") == meta_id
        ):
          return False
  explicit_used_set: set[int] = set()
  if active_p_key and isinstance(explicit_used_planner_slots, Mapping):
    raw_exp = explicit_used_planner_slots.get(active_p_key)
    if isinstance(raw_exp, Collection) and not isinstance(
        raw_exp, (str, bytes, bytearray)
    ):
      explicit_used_set = {
          int(u)
          for u in raw_exp
          if isinstance(u, int)
          and not isinstance(u, bool)
          and 0 <= u < len(best_calls)
      }
  compat_slots = [
      i
      for i, sl in enumerate(best_calls)
      if i not in explicit_used_set
      and isinstance(sl, Mapping)
      and _slot_name_matches_hint(
          str(sl.get("name") or ""), tool_name=eff_hint, step_type=stype
      )
  ]
  return len(compat_slots) == 1 and compat_slots[0] == slot_pos


def calls_of_last_lines(
    lines: Sequence[Mapping[str, Any]],
    calls: Sequence[Mapping[str, Any]],
    *,
    trace_id: str = "",
    **slots: Any,
) -> list[tuple[Mapping[str, Any], str]]:
  """Returns the call and planner slot name of each line, or an empty list.

  This is for the `calls` without a line at a step with a timeout, if the hooks
  of the others tell nothing. In one second, only the order tells whose line is
  whose: the last lines are those of the last calls, and a call without a line
  must have timed out.
  """
  skipped = len(calls) - len(lines)
  timeouts = [_is_timeout_meta(call) for call in calls]
  if not lines or skipped < 0 or not all(timeouts[:skipped]):
    return []
  found: list[tuple[Mapping[str, Any], str]] = []
  for line, call, timed_out in zip(lines, calls[skipped:], timeouts[skipped:]):
    if not timed_out and (
        call.get("ended_ms") is None
        or call.get("failed") is not None
        or call.get("exit_code") is not None
    ):
      return []
    floor_ms, ceil_ms = _created_bounds_ms(line.get("created_at"))
    started_ms = _meta_started_ms(call)
    if ceil_ms is not None and started_ms is not None and ceil_ms < started_ms:
      return []
    if timed_out and floor_ms is not None and floor_ms > _nonneg_int(call["ended_ms"]):
      return []
    fits, slot_name = step_matches_tool_meta(
        line, call, trace_id=trace_id, prior_attempts_accounted=True, **slots
    )
    if not fits and timed_out and zero_exit_override_allowed(
        line, call, trace_id=trace_id, **slots
    ):
      fits, slot_name = step_matches_tool_meta(
          line, call, trace_id=trace_id, allow_zero_exit_override=True, **slots
      )
    if not fits:
      return []
    found.append((call, slot_name))
  return found


def line_may_be_of_skipped_call(
    line: Mapping[str, Any], calls: Sequence[Mapping[str, Any]], line_count: int
) -> bool:
  """Returns True if a timeout without one of the last lines may have this one."""
  floor_ms, _ = _created_bounds_ms(line.get("created_at"))
  return len(calls) > line_count and (
      floor_ms is None
      or floor_ms <= _nonneg_int(calls[-line_count - 1].get("ended_ms"))
  ) and any(
      _line_id_allows(line, call, calls[-line_count:])
      for call in calls[:-line_count]
  )


def _line_id_allows(
    line: Mapping[str, Any],
    call: Mapping[str, Any],
    others: Sequence[Mapping[str, Any]],
) -> bool:
  """Returns False if the ID on `line` shows that it is not the line of `call`."""
  line_id = _step_tool_identity(line)[1]
  call_id = str(call.get("tool_call_id") or "")
  if not line_id or line_id == call_id:
    return True
  return not call_id and all(
      str(other.get("tool_call_id") or "") != line_id for other in others
  )


def _safe_int(value: Any, default: int = 0) -> int:
  if value is None or isinstance(value, bool):
    return default
  return int(value)


def _call_ms(value: Any) -> int | None:
  """Returns `value` as whole milliseconds from 0 to `_MAX_CALL_MS`, or None."""
  if isinstance(value, bool) or not isinstance(value, (int, float)):
    return None
  if isinstance(value, float) and not math.isfinite(value):
    return None
  if value < 0:
    return None
  ms = int(round(value))
  return ms if ms <= _MAX_CALL_MS else None


def _import_latency_ms(step: Mapping[str, Any]) -> dict[str, int] | None:
  """Returns the `latency_ms` that a step of an imported transcript gives.

  An import has no hooks to time a call, so only the step can say how long it
  took: the first of `latency_ms.total_ms` (or a number in `latency_ms`),
  `duration_ms`, and `completed_at` minus `started_at` that the step gives.
  `created_at` is when the step was written, not when its call started, so it
  never counts. A first field that is no count of milliseconds from 0 to an
  hour gives no time, and neither does a difference of times under 1 ms. The
  time to the first token comes only from `latency_ms`, by the first of
  `_FIRST_TOKEN_KEYS` that it gives, and is kept only within the total.
  """
  raw = step.get("latency_ms")
  given = raw if isinstance(raw, Mapping) else {"total_ms": raw}
  if given.get("total_ms") is not None:
    total = _call_ms(given["total_ms"])
  elif step.get("duration_ms") is not None:
    total = _call_ms(step["duration_ms"])
  else:
    total = None
    start, end = step.get("started_at"), step.get("completed_at")
    if isinstance(start, str) and isinstance(end, str):
      t0 = schema_mod.parse_iso_timestamp(start)
      t1 = schema_mod.parse_iso_timestamp(end)
      if t0 is not None and t1 is not None:
        ms = (t1 - t0).total_seconds() * 1000.0
        total = _call_ms(ms) if ms >= 1.0 else None
  if total is None:
    return None
  latency = {"total_ms": total}
  for key in _FIRST_TOKEN_KEYS:
    if given.get(key) is not None:
      first = _call_ms(given[key])
      if first is None or first > total:
        return None
      latency["time_to_first_token_ms"] = first
      break
  return latency


def _call_number(value: Any) -> int | None:
  if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
    return value
  return None


def _planner_call(
    step: Mapping[str, Any],
    planner_call_indices: list[int | None] | None,
    planner_call_inferred: list[bool] | None,
    hook_context: Mapping[str, Any] | None,
    do: Callable[..., None] | None = None,
) -> tuple[int | None, bool]:
  """Returns the call number of a planner step's row, and if it is inferred.

  The step's own `call_index` comes first. Else, given `planner_call_indices`,
  the step takes the next number of that list, and its flag from
  `planner_call_inferred`; else the hook's `invocationNum`. A number that is
  taken leaves its list, so the planner steps of a batch take them in order.
  With `do`, it leaves through `do(pop, 0)`, which can put that off.
  """
  own = _call_number(step.get("call_index"))
  if own is not None:
    return own, False
  if planner_call_indices is not None:
    if not planner_call_indices:
      return None, False
    call = _call_number(planner_call_indices[0])
    inferred = bool(planner_call_inferred[0]) if planner_call_inferred else False
    for taken in (planner_call_indices, planner_call_inferred):
      if taken and do is not None:
        do(taken.pop, 0)
      elif taken:
        taken.pop(0)
    return (call, inferred) if call is not None else (None, False)
  if isinstance(hook_context, Mapping):
    return _call_number(hook_context.get("invocationNum")), False
  return None, False


def planner_calls(
    steps: Sequence[Any],
    *,
    emitted_steps: Collection[int] | None = None,
    planner_call_indices: Sequence[int | None] | None = None,
    planner_call_inferred: Sequence[bool] | None = None,
    hook_context: Mapping[str, Any] | None = None,
) -> list[int | None]:
  """Returns the confirmed call number of the row of each step, by position.

  It is the `call_index` that `steps_to_rows`, given these arguments, gives
  the row of each planner step, unless it is inferred. Other steps, and steps
  that it skips, get None. The arguments do not change.
  """
  emitted = set(emitted_steps) if emitted_steps is not None else None
  indices = (
      list(planner_call_indices) if planner_call_indices is not None else None
  )
  inferred = (
      list(planner_call_inferred) if planner_call_inferred is not None else None
  )
  calls: list[int | None] = []
  for step in steps:
    call = None
    if isinstance(step, Mapping):
      idx = step.get("step_index")
      has_idx = isinstance(idx, int) and not isinstance(idx, bool)
      stype = str(step.get("type") or "").upper()
      if not (has_idx and emitted is not None and idx in emitted):
        if stype == "PLANNER_RESPONSE":
          num, guessed = _planner_call(step, indices, inferred, hook_context)
          call = None if guessed else num
        # As in steps_to_rows: the steps that it writes count as written.
        writes = stype in ("USER_INPUT", "PLANNER_RESPONSE", "ERROR_MESSAGE")
        if has_idx and emitted is not None and (
            writes or step_is_tool_step(step)
        ):
          emitted.add(idx)
    calls.append(call)
  return calls


def steps_to_rows(
    steps: list[dict[str, Any]],
    cfg: Any,
    conversation_id: str,
    *,
    invocation_id: str | None = None,
    trace_id: str | None = None,
    parent_span_id: str | None = None,
    emitted_steps: set[int] | None = None,
    emitted_planner_steps: set[int] | None = None,
    emitted_user_input_hashes: set[str] | None = None,
    pending_user_input_hashes: list[str] | None = None,
    turn_emitted_user_hashes: set[str] | None = None,
    transcript_emitted_user_hashes: list[str] | None = None,
    step_tool_meta: Mapping[str, Any] | None = None,
    step_tool_meta_queue: Mapping[str, Sequence[Mapping[str, Any]]] | None = None,
    pending_planner_tool_names: list[str] | None = None,
    planner_tool_calls: dict[str, list[dict[str, str]]] | None = None,
    used_planner_slots: dict[str, list[int]] | None = None,
    explicit_used_planner_slots: dict[str, list[int]] | None = None,
    emitted_tool_steps: set[int] | None = None,
    emitted_tool_spans: list[str] | None = None,
    reconciled_tool_spans: list[str] | None = None,
    unhooked_tool_steps: dict[str, str] | None = None,
    emitted_tool_sigs: dict[str, str] | None = None,
    planner_call_indices: list[int | None] | None = None,
    planner_call_inferred: list[bool] | None = None,
    emitted_planner_meta: list[dict[str, int | None]] | None = None,
    hook_context: Mapping[str, Any] | None = None,
    writer_mode: str = "hook+transcript",
    max_total_bytes: int | None = None,
    budget_stopped_out: dict[str, int] | None = None,
    stop_before: Callable[[int], bool] | None = None,
    step_overrides: Mapping[int, Mapping[str, Any]] | None = None,
) -> list[dict[str, Any]]:
  """Converts parsed transcript steps into normalized 17-column BQAA rows.

  With `max_total_bytes` > 0 the rows' serialized size is capped: conversion
  stops before the first step whose row would pass the cap, though the first
  row is always kept so a caller always moves forward. A stop fills
  `budget_stopped_out` with `processed_steps` (the index of the first step left
  out) and the counts behind it. The steps left out change none of the passed
  sets, lists or queues, so a later call on `steps[processed_steps:]` with the
  same ones, and the same trace and invocation IDs, carries on as if both had
  been one call. Conversion also stops, in the same way, before the first step
  whose index `stop_before` is true for. It never stops between a step that
  became an error and the `ERROR_MESSAGE` that names its row (`echo` below).

  `step_overrides` is the complete plan of the batch by step index (see
  `llm_links`). `{"error": text}` makes a planner step without an error of its
  own an `LLM_ERROR` row with that error, which keeps its event id. `{"echo":
  i}` gives an `ERROR_MESSAGE` row `attributes.error_of`, the event id of step
  `i` if this call made it an error, and `{"error_of": event_id}` gives it that
  one. `{"fallback_event_id": event_id}` gives a planner row, or an
  `ERROR_MESSAGE` row that is not a denied tool call, the event id of the hook
  row of the same call. Without a plan, `llm_errors.plan_errors` plans the
  batch from its own steps; if that fails, no step becomes an error.

  With `writer_mode="import"`, the `LLM_RESPONSE` row of a planner step takes
  the time that the step gives (see `_import_latency_ms`), when the row still
  fits `max_row_bytes` with it. Other planner rows get none here: the live
  hooks time model calls themselves.
  """
  rows: list[dict[str, Any]] = []
  budget = (
      max_total_bytes
      if isinstance(max_total_bytes, int)
      and not isinstance(max_total_bytes, bool)
      and max_total_bytes > 0
      else 0
  )
  # Under a budget, a step's changes to the caller's collections wait until its
  # row is admitted, so a step left out changes nothing.
  pending_ops: list[tuple[Any, tuple[Any, ...]]] | None = [] if budget else None

  def _do(fn: Any, *args: Any) -> None:
    if pending_ops is None:
      fn(*args)
    else:
      pending_ops.append((fn, args))

  def _apply_pending() -> None:
    if pending_ops:
      for fn, args in pending_ops:
        fn(*args)
      pending_ops.clear()

  if isinstance(step_overrides, Mapping):
    overrides: Mapping[Any, Any] = step_overrides
  else:
    try:
      overrides = importlib.import_module(
          f"{_pkg}.llm_errors" if _pkg else "llm_errors"
      ).plan_errors(steps, emitted_steps or (), denied=_is_denied_tool_error)
    except Exception:
      overrides = {}  # As before: no step becomes an error.
  relabeled: dict[int, str] = {}
  extra_1p = _extract_correlation_attrs(hook_context)
  fallback_model = (
      str(hook_context.get("modelName") or "")
      if isinstance(hook_context, Mapping)
      else ""
  )
  planner_tool_queue: list[str] = (
      pending_planner_tool_names
      if pending_planner_tool_names is not None
      else []
  )
  eff_planner_calls: dict[str, list[dict[str, str]]] = (
      planner_tool_calls if planner_tool_calls is not None else {}
  )
  eff_used_slots: dict[str, list[int]] = (
      used_planner_slots if used_planner_slots is not None else {}
  )
  eff_explicit_used_slots: dict[str, list[int]] = (
      explicit_used_planner_slots
      if explicit_used_planner_slots is not None
      else {}
  )
  eff_emitted_tools: set[int] = (
      emitted_tool_steps if emitted_tool_steps is not None else set()
  )
  eff_emitted_sigs: dict[str, str] = (
      emitted_tool_sigs if emitted_tool_sigs is not None else {}
  )
  eff_sig_pm = (
      "metadata_only"
      if getattr(cfg, "privacy_mode", None) == "metadata_only"
      else "full"
  )
  batch_consumed_spans: set[str] = set()
  batch_consumed_meta_entries: set[tuple[str, int]] = set()

  def _record_reconciled_tool_span(span_val: str) -> None:
    if not span_val:
      return
    batch_consumed_spans.add(span_val)
    if (
        reconciled_tool_spans is not None
        and span_val not in reconciled_tool_spans
    ):
      reconciled_tool_spans.append(span_val)
      if len(reconciled_tool_spans) > 4096:
        del reconciled_tool_spans[:-4096]

  def _record_emitted_tool_sig(step_i: int, sig: str) -> None:
    s_key = str(step_i)
    eff_emitted_sigs.pop(s_key, None)
    eff_emitted_sigs[s_key] = sig
    while len(eff_emitted_sigs) > 4096:
      oldest_k = next(iter(eff_emitted_sigs))
      eff_emitted_sigs.pop(oldest_k, None)

  def _record_emitted_tool_span(span_val: str) -> None:
    if (
        emitted_tool_spans is not None
        and span_val
        and span_val not in emitted_tool_spans
    ):
      emitted_tool_spans.append(span_val)
      if len(emitted_tool_spans) > 4096:
        del emitted_tool_spans[:-4096]

  def _record_unhooked_tool_step(step_i: int, t_name: str) -> None:
    if unhooked_tool_steps is None:
      return
    s_key = str(step_i)
    unhooked_tool_steps.pop(s_key, None)
    unhooked_tool_steps[s_key] = t_name[:128] or "unknown"
    while len(unhooked_tool_steps) > 256:
      oldest_k = next(iter(unhooked_tool_steps))
      unhooked_tool_steps.pop(oldest_k, None)

  def _clear_unhooked_tool_step(step_i: int) -> None:
    if unhooked_tool_steps is not None:
      unhooked_tool_steps.pop(str(step_i), None)

  def _record_used_planner_slot(p_key: str, slot_i: int) -> None:
    if not p_key or slot_i < 0:
      return
    cur = eff_used_slots.get(p_key)
    if not isinstance(cur, list):
      eff_used_slots[p_key] = [slot_i]
    elif slot_i not in cur:
      cur.append(slot_i)
      cur.sort()

  def _record_explicit_used_planner_slot(p_key: str, slot_i: int) -> None:
    if not p_key or slot_i < 0:
      return
    cur = eff_explicit_used_slots.get(p_key)
    if not isinstance(cur, list):
      eff_explicit_used_slots[p_key] = [slot_i]
    elif slot_i not in cur:
      cur.append(slot_i)
      cur.sort()

  turn_planner_steps: set[int] = {
      int(rk)
      for rk in eff_planner_calls
      if isinstance(rk, str) and rk.isascii() and rk.isdigit() and len(rk) <= 19
  }
  batch_max_step_idx: int | None = None

  def _note_batch_step_idx(idx: int) -> None:
    nonlocal batch_max_step_idx
    if batch_max_step_idx is None or idx > batch_max_step_idx:
      batch_max_step_idx = idx

  def _prune_planner_tracking_from(idx: int) -> None:
    reused_epoch = idx in eff_emitted_tools
    for rk in list(eff_planner_calls):
      if (
          isinstance(rk, str)
          and rk.isascii()
          and rk.isdigit()
          and len(rk) <= 19
          and int(rk) >= idx
      ):
        eff_planner_calls.pop(rk, None)
        eff_used_slots.pop(rk, None)
        eff_explicit_used_slots.pop(rk, None)
        reused_epoch = True
    if reused_epoch:
      for k in [ek for ek in eff_emitted_tools if ek >= idx]:
        eff_emitted_tools.discard(k)

  def _reset_planner_on_user_input(idx: int | None) -> None:
    eff_planner_calls.clear()
    eff_used_slots.clear()
    eff_explicit_used_slots.clear()
    turn_planner_steps.clear()
    if idx is not None and idx >= 0:
      for k in [ek for ek in eff_emitted_tools if ek >= idx]:
        eff_emitted_tools.discard(k)

  def _record_planner_slots(idx: int, slots: list[dict[str, str]]) -> None:
    _prune_planner_tracking_from(idx)
    if not slots:
      eff_planner_calls.clear()
      eff_used_slots.clear()
      eff_explicit_used_slots.clear()
      eff_emitted_tools.clear()
      return
    eff_planner_calls[str(idx)] = slots
    eff_used_slots.pop(str(idx), None)
    eff_explicit_used_slots.pop(str(idx), None)
    if len(eff_planner_calls) > _MAX_PLANNER_CALL_HISTORY:
      keep_keys = {
          str(k)
          for k in sorted(
              int(rk)
              for rk in eff_planner_calls
              if isinstance(rk, str)
              and rk.isascii()
              and rk.isdigit()
              and len(rk) <= 19
          )[-_MAX_PLANNER_CALL_HISTORY:]
      }
      for rk in list(eff_planner_calls):
        if rk not in keep_keys:
          eff_planner_calls.pop(rk, None)
          eff_used_slots.pop(rk, None)
          eff_explicit_used_slots.pop(rk, None)

  # Offline import derives stable per-turn trace/invocation IDs when none supplied.
  turn_num = 0
  cur_trace_id = trace_id
  cur_inv_id = invocation_id
  cur_parent_span = parent_span_id

  def _ensure_turn_ids(bump: bool = False) -> tuple[str, str, str | None]:
    nonlocal turn_num, cur_trace_id, cur_inv_id, cur_parent_span
    if trace_id is not None and invocation_id is not None:
      return trace_id, invocation_id, parent_span_id
    if bump or cur_trace_id is None or cur_inv_id is None:
      turn_num += 1
      cur_trace_id = schema_mod.deterministic_span(
          f"agy:trace:{conversation_id}:{turn_num}", chars=32
      )
      cur_inv_id = f"{conversation_id}:inv-{turn_num}"
      cur_parent_span = schema_mod.deterministic_span(
          f"agy:invspan:{conversation_id}:{turn_num}", chars=16
      )
    return cur_trace_id, cur_inv_id, cur_parent_span

  def _unconsumed_meta_candidates(
      s_key_step: str,
  ) -> list[tuple[int, Mapping[str, Any]]]:
    if not s_key_step:
      return []
    raw_candidates = _step_meta_candidates(
        step_tool_meta, step_tool_meta_queue, s_key_step
    )
    out_cands: list[tuple[int, Mapping[str, Any]]] = []
    for cand_idx, cand in enumerate(raw_candidates):
      cand_span_id = str(cand.get("span_id") or "")
      if (
          cand.get("reconciled") is True
          or (
              bool(cand_span_id)
              and (
                  cand_span_id in batch_consumed_spans
                  or (
                      reconciled_tool_spans is not None
                      and cand_span_id in reconciled_tool_spans
                  )
              )
          )
          or (s_key_step, cand_idx) in batch_consumed_meta_entries
      ):
        continue
      out_cands.append((cand_idx, cand))
    return out_cands

  def _prior_acc(s_key_a: str, cand_idx_a: int, cand_a: Mapping[str, Any]) -> bool:
    if not s_key_a or cand_idx_a <= 0:
      return False
    return _prior_attempts_accounted_for_cand(
        s_key_a, cand_idx_a, cand_a,
        _step_meta_candidates(step_tool_meta, step_tool_meta_queue, s_key_a),
        consumed_meta_entries=batch_consumed_meta_entries,
        consumed_spans=batch_consumed_spans,
        reconciled_tool_spans=reconciled_tool_spans,
    )

  def _mark_meta_reconciled_failed(meta_obj: dict[str, Any]) -> None:
    meta_obj["reconciled_failed"] = True

  def _match_zero_exit_override_meta(
      cand_step: Mapping[str, Any],
      candidates: Sequence[tuple[int, Mapping[str, Any]]],
      *,
      step_index: int,
      cur_step_pos: int,
      t_id_val: str,
  ) -> tuple[int, Mapping[str, Any], str] | None:
    if not candidates:
      return None
    turn_lo = 0
    for idx_u in range(cur_step_pos - 1, -1, -1):
      s_u = steps[idx_u]
      if isinstance(s_u, Mapping) and str(s_u.get("type") or "").upper() == "USER_INPUT":
        turn_lo = idx_u + 1
        break
    turn_hi = len(steps)
    for idx_u in range(cur_step_pos + 1, len(steps)):
      s_u = steps[idx_u]
      if isinstance(s_u, Mapping) and str(s_u.get("type") or "").upper() == "USER_INPUT":
        turn_hi = idx_u
        break
    same_idx_steps = sum(
        1
        for s_other in steps[turn_lo:turn_hi]
        if isinstance(s_other, Mapping)
        and s_other.get("step_index") == step_index
        and step_is_tool_step(s_other)
    )
    if same_idx_steps != 1:
      return None
    matches: list[tuple[int, Mapping[str, Any], str]] = []
    for c_idx, cand in candidates:
      if _is_prior_stopped_only_meta(cand, t_id_val):
        continue
      z_ok, z_slot = step_matches_tool_meta(
          cand_step,
          cand,
          trace_id=t_id_val,
          planner_tool_calls=eff_planner_calls,
          emitted_tool_steps=eff_emitted_tools,
          used_planner_slots=eff_used_slots,
          explicit_used_planner_slots=eff_explicit_used_slots,
          allow_zero_exit_override=True,
      )
      if z_ok:
        matches.append((c_idx, cand, z_slot))
    if len(matches) != 1:
      return None
    only_idx, only_cand, z_slot = matches[0]
    if only_cand.get("failed") is not True:
      return None
    if not zero_exit_override_allowed(
        cand_step,
        only_cand,
        trace_id=t_id_val,
        planner_tool_calls=eff_planner_calls,
        emitted_tool_steps=eff_emitted_tools,
        used_planner_slots=eff_used_slots,
        explicit_used_planner_slots=eff_explicit_used_slots,
    ):
      return None
    return only_idx, only_cand, z_slot

  def _convert_step(
      step: Mapping[str, Any], cur_step_pos: int = 0
  ) -> dict[str, Any] | None:
    step_idx = step.get("step_index")
    has_int_idx = isinstance(step_idx, int) and not isinstance(step_idx, bool)
    prev_batch_max = batch_max_step_idx
    if has_int_idx and step_idx >= 0:
      _do(_note_batch_step_idx, step_idx)
    stype = str(step.get("type") or "").upper()
    allow_tool_reuse = False
    if has_int_idx and emitted_steps is not None and step_idx in emitted_steps:
      if stype == "USER_INPUT":
        u_text_r = extract_user_request_text(str(step.get("content") or ""))
        u_hash_r = user_input_hash(u_text_r) if u_text_r else ""
        seen_u = bool(
            u_hash_r
            and (
                (
                    pending_user_input_hashes is not None
                    and u_hash_r in pending_user_input_hashes
                )
                or (
                    emitted_user_input_hashes is not None
                    and u_hash_r in emitted_user_input_hashes
                )
                or (
                    turn_emitted_user_hashes is not None
                    and u_hash_r in turn_emitted_user_hashes
                )
            )
        )
        rewound = bool(
            step_idx >= 0
            and prev_batch_max is not None
            and step_idx <= prev_batch_max
        )
        if not seen_u or rewound:
          _do(planner_tool_queue.clear)
          _do(_reset_planner_on_user_input, step_idx)
        return None
      if stype == "PLANNER_RESPONSE":
        if step_idx >= 0:
          reused_slots = _extract_planner_slots(step)
          existing_slots = eff_planner_calls.get(str(step_idx))
          slots_changed = (
              existing_slots != reused_slots
              if isinstance(existing_slots, list)
              else bool(reused_slots)
          )
          if step_idx not in turn_planner_steps or slots_changed:
            _do(planner_tool_queue.clear)
            _do(_record_planner_slots, step_idx, reused_slots)
            for slot_r in reused_slots:
              if slot_r.get("name"):
                _do(planner_tool_queue.append, slot_r["name"])
            _do(turn_planner_steps.add, step_idx)
        return None
      if step_is_tool_step(step):
        prev_sig = eff_emitted_sigs.get(str(step_idx))
        if prev_sig is not None and not _tool_sig_matches(
            step, prev_sig, privacy_mode=eff_sig_pm
        ):
          allow_tool_reuse = True
        elif step_idx >= 0:
          t_id_peek = (
              trace_id
              if trace_id is not None and invocation_id is not None
              else cur_trace_id
          )
          unconsumed_peek = _unconsumed_meta_candidates(str(step_idx))
          for cand_idx_p, cand in unconsumed_peek:
            prior_acc_p = _prior_acc(str(step_idx), cand_idx_p, cand)
            c_ok, _ = step_matches_tool_meta(
                step,
                cand,
                trace_id=t_id_peek,
                planner_tool_calls=eff_planner_calls,
                emitted_tool_steps=eff_emitted_tools,
                used_planner_slots=eff_used_slots,
                explicit_used_planner_slots=eff_explicit_used_slots,
                has_newer_non_failed_step=_has_newer_non_failed_if_needed(
                    steps, cur_step_pos, step_idx, cand, prior_acc=prior_acc_p
                ),
                prior_attempts_accounted=prior_acc_p,
            )
            if c_ok:
              allow_tool_reuse = True
              break
          if not allow_tool_reuse and _match_zero_exit_override_meta(
              step,
              unconsumed_peek,
              step_index=step_idx,
              cur_step_pos=cur_step_pos,
              t_id_val=t_id_peek,
          ) is not None:
            allow_tool_reuse = True
      if not allow_tool_reuse:
        return None
    elif (
        has_int_idx
        and step_idx >= 0
        and step_is_tool_step(step)
        and str(step_idx) in eff_emitted_sigs
    ):
      prev_sig = eff_emitted_sigs.get(str(step_idx))
      if prev_sig is not None and not _tool_sig_matches(
          step, prev_sig, privacy_mode=eff_sig_pm
      ):
        allow_tool_reuse = True
      else:
        t_id_peek = (
            trace_id
            if trace_id is not None and invocation_id is not None
            else cur_trace_id
        )
        unconsumed_peek2 = _unconsumed_meta_candidates(str(step_idx))
        for cand_idx_p2, cand in unconsumed_peek2:
          prior_acc_p2 = _prior_acc(str(step_idx), cand_idx_p2, cand)
          c_ok, _ = step_matches_tool_meta(
              step,
              cand,
              trace_id=t_id_peek,
              planner_tool_calls=eff_planner_calls,
              emitted_tool_steps=eff_emitted_tools,
              used_planner_slots=eff_used_slots,
              explicit_used_planner_slots=eff_explicit_used_slots,
              has_newer_non_failed_step=_has_newer_non_failed_if_needed(
                  steps, cur_step_pos, step_idx, cand, prior_acc=prior_acc_p2
              ),
              prior_attempts_accounted=prior_acc_p2,
          )
          if c_ok:
            allow_tool_reuse = True
            break
        if not allow_tool_reuse and _match_zero_exit_override_meta(
            step,
            unconsumed_peek2,
            step_index=step_idx,
            cur_step_pos=cur_step_pos,
            t_id_val=t_id_peek,
        ) is not None:
          allow_tool_reuse = True
      if not allow_tool_reuse:
        return None

    sstatus = str(step.get("status") or "").upper()
    created_at = step.get("created_at")
    skey = _step_key(step)
    span_id = schema_mod.deterministic_span(
        f"agy:{conversation_id}:step:{skey}", chars=16
    )

    if stype == "USER_INPUT":
      _do(planner_tool_queue.clear)
      _do(_reset_planner_on_user_input, step_idx if has_int_idx else None)
      t_id, inv_id, p_span = _ensure_turn_ids(bump=True)
      text = extract_user_request_text(str(step.get("content") or ""))
      uhash = user_input_hash(text) if text else ""
      if uhash and pending_user_input_hashes is not None:
        if uhash in pending_user_input_hashes:
          _do(pending_user_input_hashes.remove, uhash)
          if has_int_idx and emitted_steps is not None:
            _do(emitted_steps.add, step_idx)
          return None
      elif (
          uhash
          and emitted_user_input_hashes is not None
          and uhash in emitted_user_input_hashes
      ):
        if has_int_idx and emitted_steps is not None:
          _do(emitted_steps.add, step_idx)
        return None
      if uhash and turn_emitted_user_hashes is not None:
        _do(turn_emitted_user_hashes.add, uhash)
      if uhash and transcript_emitted_user_hashes is not None:
        _do(transcript_emitted_user_hashes.append, uhash)
      if uhash and emitted_user_input_hashes is not None:
        _do(emitted_user_input_hashes.add, uhash)
      attrs: dict[str, Any] = {
          "step_type": stype,
          "source": step.get("source") or "USER_EXPLICIT",
          **extra_1p,
      }
      if has_int_idx:
        attrs["step_index"] = step_idx
      if step.get("media"):
        attrs["media"] = step["media"]
      row = schema_mod.make_row(
          event_type="USER_MESSAGE_RECEIVED",
          session_id=conversation_id,
          invocation_id=inv_id,
          trace_id=t_id,
          span_id=span_id,
          parent_span_id=p_span,
          content={"text_summary": text},
          attributes=attrs,
          status="OK",
          event_id=schema_mod.deterministic_event_id(
              conversation_id, "USER_MESSAGE_RECEIVED", skey, "user"
          ),
          timestamp=created_at,
          writer_mode=writer_mode,
          cfg=cfg,
      )
      if has_int_idx and emitted_steps is not None:
        _do(emitted_steps.add, step_idx)
      if has_int_idx and step_idx >= 0:
        _do(_clear_unhooked_tool_step, step_idx)
      return row

    if stype == "PLANNER_RESPONSE":
      t_id, inv_id, p_span = _ensure_turn_ids(bump=False)
      _do(planner_tool_queue.clear)
      call_index_val, call_index_inferred = _planner_call(
          step, planner_call_indices, planner_call_inferred, hook_context, do=_do
      )

      err_str = str(step.get("error") or "")
      is_err = sstatus in ("ERROR", "INVALID") or bool(err_str)
      # The event id keeps the type of the step's own error, so a step that the
      # plan makes an error keeps its id.
      id_type = event_type = "LLM_ERROR" if is_err else "LLM_RESPONSE"
      planned = overrides.get(step_idx) if has_int_idx else None
      if not isinstance(planned, Mapping):
        planned = {}
      echo_err = None if is_err else planned.get("error")
      if isinstance(echo_err, str) and echo_err.strip():
        event_type, err_str, is_err = "LLM_ERROR", echo_err, True

      in_tok = step.get("input_tokens")
      cache_tok = step.get("cache_read_tokens")
      cache_write_tok = step.get("cache_write_tokens")
      out_tok = step.get("output_tokens")
      usage_metadata: dict[str, int] = {}
      if any(
          v is not None for v in (in_tok, cache_tok, cache_write_tok, out_tok)
      ):
        in_i = _safe_int(in_tok, 0)
        cache_i = _safe_int(cache_tok, 0)
        out_i = _safe_int(out_tok, 0)
        has_cache_write = (
            isinstance(cache_write_tok, int)
            and not isinstance(cache_write_tok, bool)
            and cache_write_tok >= 0
        )
        cache_write_i = cache_write_tok if has_cache_write else 0
        # In Antigravity transcripts, input_tokens is uncached input and
        # cache_read_tokens is disjoint cached input.
        prompt_i = in_i + cache_i
        usage_metadata = {
            "prompt_token_count": prompt_i,
            "uncached_input_token_count": in_i,
            "cached_content_token_count": cache_i,
            "candidates_token_count": out_i,
            "total_token_count": prompt_i + cache_write_i + out_i,
        }
        if has_cache_write:
          usage_metadata["cache_creation_input_token_count"] = cache_write_i

      raw_content = str(step.get("content") or "")
      raw_thinking = str(step.get("thinking") or "")
      content_obj: dict[str, Any] = {
          "content": raw_content,
          "content_bytes": len(raw_content.encode("utf-8", errors="replace")),
      }
      if raw_thinking:
        content_obj["thinking"] = raw_thinking
        content_obj["thinking_bytes"] = len(
            raw_thinking.encode("utf-8", errors="replace")
        )
      planner_tcalls = step.get("tool_calls")
      planner_slots = _extract_planner_slots(step)
      if has_int_idx and step_idx >= 0:
        _do(_record_planner_slots, step_idx, planner_slots)
        _do(turn_planner_steps.add, step_idx)
      if planner_tcalls:
        content_obj["tool_calls"] = planner_tcalls
        for slot in planner_slots:
          if slot.get("name"):
            _do(planner_tool_queue.append, slot["name"])
      if step.get("truncated_fields"):
        content_obj["truncated_fields"] = step["truncated_fields"]

      attrs = {
          "step_type": stype,
          "source": step.get("source") or "MODEL",
          **extra_1p,
      }
      if has_int_idx:
        attrs["step_index"] = step_idx
      if call_index_val is not None:
        attrs["call_index"] = call_index_val
        attrs["call_index_inferred"] = bool(call_index_inferred)
      model_name = str(step.get("model") or fallback_model or "")
      if model_name:
        attrs["model"] = model_name
      if usage_metadata:
        attrs["usage_metadata"] = usage_metadata
      if step.get("truncated_fields"):
        attrs["truncated_fields"] = step["truncated_fields"]
      if step.get("error_code"):
        attrs["error_code"] = step["error_code"]
      if step.get("media"):
        attrs["media"] = step["media"]
      link = planned.get("fallback_event_id")
      if isinstance(link, str) and link:
        attrs["fallback_event_id"] = link
      call_latency: dict[str, int] | None = None
      if writer_mode == "import" and event_type == "LLM_RESPONSE":
        try:
          call_latency = _import_latency_ms(step)
        except Exception:
          call_latency = None  # A time never costs the row.

      row = schema_mod.make_row(
          event_type=event_type,
          session_id=conversation_id,
          invocation_id=inv_id,
          trace_id=t_id,
          span_id=span_id,
          parent_span_id=p_span,
          content=content_obj,
          attributes=attrs,
          status="ERROR" if is_err else "OK",
          error_message=err_str or None,
          event_id=schema_mod.deterministic_event_id(
              conversation_id, id_type, skey, "planner"
          ),
          timestamp=created_at,
          writer_mode=writer_mode,
          is_truncated=bool(step.get("truncated_fields")),
          cfg=cfg,
      )
      if call_latency:
        # Only once the row fits, as the hooks add theirs: a time never cuts
        # the row's other fields.
        schema_mod.add_latency(
            row, call_latency, getattr(cfg, "max_row_bytes", 512 * 1024)
        )
      if event_type != id_type:
        relabeled[step_idx] = row["event_id"]
      if has_int_idx and emitted_steps is not None:
        _do(emitted_steps.add, step_idx)
      if has_int_idx and step_idx >= 0:
        _do(_clear_unhooked_tool_step, step_idx)
      if has_int_idx and emitted_planner_steps is not None:
        _do(emitted_planner_steps.add, step_idx)
      if emitted_planner_meta is not None:
        _do(
            emitted_planner_meta.append,
            {
                "step_index": step_idx if has_int_idx else None,
                "call_index": call_index_val,
            },
        )
      return row

    if stype == "ERROR_MESSAGE":
      t_id, inv_id, p_span = _ensure_turn_ids(bump=False)
      denied = _is_denied_tool_error(step)
      event_type = "TOOL_COMPLETED" if denied else "LLM_ERROR"
      err_str = str(step.get("error") or step.get("content") or "Unknown error")
      attrs = {
          "step_type": stype,
          "source": step.get("source") or "SYSTEM",
          **extra_1p,
      }
      if has_int_idx:
        attrs["step_index"] = step_idx
      err_call_index: int | None = None
      if not denied:
        raw_err_call = step.get("call_index")
        if (
            isinstance(raw_err_call, int)
            and not isinstance(raw_err_call, bool)
            and raw_err_call >= 0
        ):
          err_call_index = raw_err_call
          attrs["call_index"] = err_call_index
      if denied:
        attrs["denied"] = True
      planned = overrides.get(step_idx) if has_int_idx and not denied else None
      if isinstance(planned, Mapping):
        # The message repeats the error of an echo, which counts the failure.
        error_of = planned.get("error_of")
        if isinstance(planned.get("echo"), int):
          error_of = relabeled.get(planned["echo"])
        if isinstance(error_of, str) and error_of:
          attrs["error_of"] = error_of
        link = planned.get("fallback_event_id")
        if isinstance(link, str) and link:
          attrs["fallback_event_id"] = link
      if step.get("error_code"):
        attrs["error_code"] = step["error_code"]

      content_obj = {"error": err_str}
      if denied and step.get("tool_calls"):
        content_obj["tool_calls"] = step["tool_calls"]

      row = schema_mod.make_row(
          event_type=event_type,
          session_id=conversation_id,
          invocation_id=inv_id,
          trace_id=t_id,
          span_id=span_id,
          parent_span_id=p_span,
          content=content_obj,
          attributes=attrs,
          status="ERROR",
          error_message=err_str,
          event_id=schema_mod.deterministic_event_id(
              conversation_id, event_type, skey, "error"
          ),
          timestamp=created_at,
          writer_mode=writer_mode,
          cfg=cfg,
      )
      if has_int_idx and emitted_steps is not None:
        _do(emitted_steps.add, step_idx)
      if has_int_idx and step_idx >= 0:
        _do(_clear_unhooked_tool_step, step_idx)
      if denied and has_int_idx and step_idx >= 0:
        d_name, d_cid = _step_tool_identity(step)
        d_pkey, d_calls, d_pos = _planner_slot_with_step_key(
            step_idx,
            eff_planner_calls,
            eff_emitted_tools,
            used_planner_slots=eff_used_slots,
            call_id=d_cid,
            tool_name=d_name,
        )
        if d_pkey and d_calls is not None and 0 <= d_pos < len(d_calls):
          _do(_record_used_planner_slot, d_pkey, d_pos)
          if d_cid and str(d_calls[d_pos].get("id") or "") == d_cid:
            _do(_record_explicit_used_planner_slot, d_pkey, d_pos)
        _do(eff_emitted_tools.add, step_idx)
      if not denied:
        if has_int_idx and emitted_planner_steps is not None:
          _do(emitted_planner_steps.add, step_idx)
        if emitted_planner_meta is not None:
          _do(
              emitted_planner_meta.append,
              {
                  "step_index": step_idx if has_int_idx else None,
                  "call_index": err_call_index,
                  "is_error": 1,
              },
          )
      return row

    if step_is_tool_step(step):
      t_id, inv_id, p_span = _ensure_turn_ids(bump=False)
      explicit_name, step_call_id = _step_tool_identity(step)
      s_key_step = str(step_idx) if has_int_idx and step_idx >= 0 else ""
      unconsumed_candidates = _unconsumed_meta_candidates(s_key_step)

      meta: Mapping[str, Any] | None = None
      matched_slot_name = ""
      matched_cand_idx: int | None = None
      matched_id_candidates: list[tuple[int, Mapping[str, Any], str]] = []
      if step_call_id and unconsumed_candidates:
        for cand_idx, cand in unconsumed_candidates:
          if str(cand.get("tool_call_id") or "") != step_call_id:
            continue
          prior_acc_id = _prior_acc(s_key_step, cand_idx, cand)
          c_ok, c_slot = step_matches_tool_meta(
              step,
              cand,
              trace_id=t_id,
              planner_tool_calls=eff_planner_calls,
              emitted_tool_steps=eff_emitted_tools,
              used_planner_slots=eff_used_slots,
              explicit_used_planner_slots=eff_explicit_used_slots,
              has_newer_non_failed_step=(
                  _has_newer_non_failed_if_needed(
                      steps, cur_step_pos, step_idx, cand, prior_acc=prior_acc_id
                  )
                  if has_int_idx
                  else False
              ),
              prior_attempts_accounted=prior_acc_id,
          )
          if c_ok:
            matched_id_candidates.append((cand_idx, cand, c_slot))
      if len(matched_id_candidates) == 1:
        matched_cand_idx, meta, matched_slot_name = matched_id_candidates[0]
      in_order: list[tuple[Mapping[str, Any], str]] = []
      if s_key_step and unconsumed_candidates and any(
          _is_timeout_meta(cand)
          for cand in _step_meta_candidates(
              step_tool_meta, step_tool_meta_queue, s_key_step
          )
      ):
        lines_left: list[Mapping[str, Any]] = []
        for s_left in steps[cur_step_pos:]:
          if not isinstance(s_left, Mapping):
            continue
          if str(s_left.get("type") or "").upper() == "USER_INPUT":
            break
          if s_left.get("step_index") == step_idx and step_is_tool_step(s_left):
            lines_left.append(s_left)
        calls_left = [
            (cand_idx, cand)
            for cand_idx, cand in unconsumed_candidates
            if cand.get("stale") is not True
            and not _is_prior_stopped_only_meta(cand, t_id)
        ]
        in_order = calls_of_last_lines(
            lines_left,
            [cand for _, cand in calls_left],
            trace_id=t_id,
            planner_tool_calls=eff_planner_calls,
            emitted_tool_steps=eff_emitted_tools,
            used_planner_slots=eff_used_slots,
            explicit_used_planner_slots=eff_explicit_used_slots,
        )
        if in_order:
          matched_cand_idx, meta = calls_left[-len(lines_left)]
          matched_slot_name = in_order[0][1]
      if meta is None and unconsumed_candidates:
        step_err_s = str(step.get("error") or "")
        step_status_s = str(step.get("status") or "").upper()
        step_completed_s = (
            step_status_s in ("DONE", "ERROR", "INVALID") or not step_status_s
        )
        scored_meta_cands: list[
            tuple[tuple[int, int, int, int, int, int], int, Mapping[str, Any], str]
        ] = []
        if matched_id_candidates:
          matched_to_score = matched_id_candidates
        else:
          matched_to_score = []
          for cand_idx, cand in unconsumed_candidates:
            if step_call_id and str(cand.get("tool_call_id") or "") == step_call_id:
              continue
            prior_acc_c = _prior_acc(s_key_step, cand_idx, cand)
            c_ok, c_slot = step_matches_tool_meta(
                step,
                cand,
                trace_id=t_id,
                planner_tool_calls=eff_planner_calls,
                emitted_tool_steps=eff_emitted_tools,
                used_planner_slots=eff_used_slots,
                explicit_used_planner_slots=eff_explicit_used_slots,
                has_newer_non_failed_step=(
                    _has_newer_non_failed_if_needed(
                        steps, cur_step_pos, step_idx, cand, prior_acc=prior_acc_c
                    )
                    if has_int_idx
                    else False
                ),
                prior_attempts_accounted=prior_acc_c,
            )
            if c_ok:
              matched_to_score.append((cand_idx, cand, c_slot))
        for cand_idx, cand, c_slot in matched_to_score:
          cand_ended = (
              1
              if (
                  isinstance(cand.get("ended_ms"), int)
                  and not isinstance(cand.get("ended_ms"), bool)
              )
              else 0
          )
          cand_tool_s = (
              str(cand.get("tool_name") or "") or explicit_name or stype.lower()
          )
          step_ec_s = extract_tool_exit_code(step, tool_name=cand_tool_s)
          raw_c_ec = cand.get("exit_code")
          cand_ec_s = (
              raw_c_ec
              if isinstance(raw_c_ec, int) and not isinstance(raw_c_ec, bool)
              else None
          )
          if cand_ec_s is not None and step_ec_s is not None:
            ec_score = 2 if cand_ec_s == step_ec_s else -2
          elif cand.get("failed") is not None:
            step_failed_s = (
                step_status_s in ("ERROR", "INVALID")
                or bool(step_err_s)
                or (step_ec_s is not None and step_ec_s != 0)
            )
            ec_score = 1 if bool(cand.get("failed")) == step_failed_s else -1
          else:
            ec_score = 0
          cand_herr = str(cand.get("hook_error") or "")
          err_score = (
              1
              if (
                  cand_herr
                  and step_err_s
                  and (
                      cand_herr == step_err_s
                      or cand_herr in step_err_s
                      or step_err_s in cand_herr
                  )
              )
              else 0
          )
          no_contradict = 0 if ec_score < 0 else 1
          ended_pref = cand_ended if step_completed_s else 0
          not_prior_stopped = 0 if _is_prior_stopped_only_meta(cand, t_id) else 1
          scored_meta_cands.append((
              (not_prior_stopped, no_contradict, ended_pref, err_score, ec_score, -cand_idx),
              cand_idx,
              cand,
              c_slot,
          ))
        if scored_meta_cands:
          z_override = (
              _match_zero_exit_override_meta(step, unconsumed_candidates, step_index=step_idx, cur_step_pos=cur_step_pos, t_id_val=t_id)
              if has_int_idx and all(_is_prior_stopped_only_meta(c, t_id) for _, _, c, _ in scored_meta_cands)
              else None
          )
          matched_cand_idx, meta, matched_slot_name = (
              z_override if z_override is not None else max(scored_meta_cands, key=lambda x: x[0])[1:]
          )
          if _is_timeout_meta(meta) and not any(
              isinstance(s_n, Mapping)
              and s_n.get("step_index") == step_idx
              and step_is_tool_step(s_n)
              for s_n in steps[cur_step_pos + 1 :]
          ):
            # The last line is that of the retry if it is from after its start.
            floor_l, _ = _created_bounds_ms(step.get("created_at"))
            for _, *retry in scored_meta_cands:
              start_r = _meta_started_ms(retry[1])
              if (
                  retry[0] > matched_cand_idx
                  and start_r is not None
                  and floor_l is not None
                  and floor_l >= start_r
              ):
                matched_cand_idx, meta, matched_slot_name = retry
        elif unconsumed_candidates and has_int_idx:
          z_matched = _match_zero_exit_override_meta(
              step,
              unconsumed_candidates,
              step_index=step_idx,
              cur_step_pos=cur_step_pos,
              t_id_val=t_id,
          )
          if z_matched is not None:
            matched_cand_idx, meta, matched_slot_name = z_matched
      if (
          meta is not None
          and not in_order
          and matched_cand_idx is not None
          and meta.get("failed") is not True
          and has_int_idx
          and step_idx >= 0
      ):
        meta_cid_cur = str(meta.get("tool_call_id") or "")
        early_timeout_match: tuple[int, Mapping[str, Any], str] | None = None
        step_floor_et, _ = _created_bounds_ms(step.get("created_at"))
        for e_idx, e_cand in unconsumed_candidates:
          if e_idx >= matched_cand_idx:
            break
          e_ended = e_cand.get("ended_ms")
          e_ec = e_cand.get("exit_code")
          if not (
              isinstance(e_ended, int)
              and not isinstance(e_ended, bool)
              and e_cand.get("failed") is True
              and not (isinstance(e_ec, int) and not isinstance(e_ec, bool))
          ):
            continue
          if step_floor_et is not None and e_ended > 0 and step_floor_et > e_ended:
            continue
          if (
              step_call_id
              and meta_cid_cur == step_call_id
              and str(e_cand.get("tool_call_id") or "") != step_call_id
          ):
            continue
          e_ok, e_slot = step_matches_tool_meta(
              step,
              e_cand,
              trace_id=t_id,
              planner_tool_calls=eff_planner_calls,
              emitted_tool_steps=eff_emitted_tools,
              used_planner_slots=eff_used_slots,
              explicit_used_planner_slots=eff_explicit_used_slots,
              allow_zero_exit_override=True,
          )
          if e_ok:
            early_timeout_match = (e_idx, e_cand, e_slot)
            break
        if early_timeout_match is not None:
          later_steps_at_idx: list[Mapping[str, Any]] = []
          for nxt_s in steps[cur_step_pos + 1 :]:
            if not isinstance(nxt_s, Mapping):
              continue
            if str(nxt_s.get("type") or "").upper() == "USER_INPUT":
              break
            if nxt_s.get("step_index") == step_idx and step_is_tool_step(nxt_s):
              later_steps_at_idx.append(nxt_s)

          def _cand_fits_step(c_meta: Mapping[str, Any], s_obj: Mapping[str, Any]) -> bool:
            c_ok_f, _ = step_matches_tool_meta(
                s_obj, c_meta, trace_id=t_id, planner_tool_calls=eff_planner_calls,
                emitted_tool_steps=eff_emitted_tools, used_planner_slots=eff_used_slots,
                explicit_used_planner_slots=eff_explicit_used_slots,
                prior_attempts_accounted=True,
            )
            if not c_ok_f:
              return False
            c_exp_name, _ = _step_tool_identity(s_obj)
            c_tool = str(c_meta.get("tool_name") or "") or c_exp_name or str(s_obj.get("type") or "").strip().lower()
            raw_c_ec = c_meta.get("exit_code")
            c_ec = raw_c_ec if isinstance(raw_c_ec, int) and not isinstance(raw_c_ec, bool) else None
            c_failed = c_meta.get("failed") if isinstance(c_meta.get("failed"), bool) else None
            s_ec = extract_tool_exit_code(s_obj, tool_name=c_tool)
            s_failed = (
                str(s_obj.get("status") or "").upper() in ("ERROR", "INVALID")
                or bool(str(s_obj.get("error") or ""))
                or (s_ec is not None and s_ec != 0)
            )
            return not (
                (c_ec is not None and s_ec is not None and s_ec != c_ec)
                or (c_failed is not None and s_failed != c_failed)
            )

          other_nonfailed_cands = [
              (o_idx, o_cand) for o_idx, o_cand in unconsumed_candidates
              if o_idx not in (matched_cand_idx, early_timeout_match[0])
              and o_cand.get("failed") is not True
              and not _is_prior_stopped_only_meta(o_cand, t_id)
          ]
          comp_cands: list[Mapping[str, Any]] = [meta]
          seen_cands: set[int] = {matched_cand_idx}
          for o_idx, o_cand in other_nonfailed_cands:
            if _cand_fits_step(o_cand, step):
              seen_cands.add(o_idx)
              comp_cands.append(o_cand)
          comp_steps: list[int] = []
          seen_steps: set[int] = set()
          q_pos = 0
          while q_pos < len(comp_cands):
            c_cur = comp_cands[q_pos]
            q_pos += 1
            for v_idx, st_v in enumerate(later_steps_at_idx):
              if v_idx not in seen_steps and _cand_fits_step(c_cur, st_v):
                seen_steps.add(v_idx)
                comp_steps.append(v_idx)
                for o_idx, o_cand in other_nonfailed_cands:
                  if o_idx not in seen_cands and _cand_fits_step(o_cand, st_v):
                    seen_cands.add(o_idx)
                    comp_cands.append(o_cand)
          if comp_steps and len(comp_cands) <= len(comp_steps):
            adj = [[v for v in comp_steps if _cand_fits_step(c, later_steps_at_idx[v])] for c in comp_cands]
            match_r: dict[int, int] = {}

            def _kuhn(u_idx: int, visited: set[int]) -> bool:
              for v_idx in adj[u_idx]:
                if v_idx in visited:
                  continue
                visited.add(v_idx)
                if v_idx not in match_r or _kuhn(match_r[v_idx], visited):
                  match_r[v_idx] = u_idx
                  return True
              return False

            if all(_kuhn(u_idx, set()) for u_idx in range(len(comp_cands))):
              matched_cand_idx, meta, matched_slot_name = early_timeout_match
      line_failed = bool(
          str(step.get("status") or "").upper() in ("ERROR", "INVALID")
          or str(step.get("error") or "")
          or extract_tool_exit_code(
              step,
              tool_name=(
                  explicit_name
                  or str((meta or {}).get("tool_name") or "")
                  or stype.lower()
              ),
          )
          not in (None, 0)
      )
      if (
          in_order
          and line_failed
          and isinstance(meta, dict)
          and not _is_timeout_meta(meta)
          and line_may_be_of_skipped_call(
              step, [cand for _, cand in calls_left], len(lines_left)
          )
      ):
        _do(meta.update, {"unsure_failed_line": True})
      takes_own_line = False
      step_calls = _step_meta_candidates(
          step_tool_meta, step_tool_meta_queue, s_key_step
      )
      if step_calls and not line_failed:
        last_call = step_calls[-1]
        if (
            isinstance(last_call, dict)
            and last_call.get("unsure_failed_line") is True
            and _line_id_allows(step, last_call, [meta] if meta is not None else [])
            and (
                _is_timeout_meta(meta)
                if meta is not None
                else step_call_id and last_call.get("tool_call_id") == step_call_id
            )
        ):
          # The retry got the failed line of the timeout, as its hook told
          # nothing. This later line is its own.
          takes_own_line = True
          matched_cand_idx, meta = len(step_calls) - 1, last_call
          for flag in ("unsure_failed_line", "reconciled_failed"):
            _do(last_call.pop, flag, None)
      meta_raw = (
          unconsumed_candidates[-1][1] if unconsumed_candidates else None
      )

      tool_name = stype.lower()
      meta_tool_name = (
          str(meta.get("tool_name") or "") if meta is not None else ""
      )
      meta_call_id = (
          str(meta.get("tool_call_id") or "") if meta is not None else ""
      )
      active_p_key, best_calls, slot_pos = (
          _planner_slot_with_step_key(
              step_idx,
              eff_planner_calls,
              eff_emitted_tools,
              used_planner_slots=eff_used_slots,
              call_id=step_call_id or meta_call_id,
              tool_name=explicit_name or meta_tool_name,
              step_type=stype,
          )
          if has_int_idx and step_idx >= 0
          else ("", None, 0)
      )
      active_slot_name = (
          str(best_calls[slot_pos].get("name") or "")
          if best_calls is not None and slot_pos < len(best_calls)
          else ""
      )

      def _trim_queue(count: int) -> None:
        del planner_tool_queue[:count]

      def _pop_queue_for(chosen: str) -> None:
        if planner_tool_queue and planner_tool_queue[0] in (
            chosen,
            explicit_name,
            matched_slot_name,
            active_slot_name,
        ):
          _do(planner_tool_queue.pop, 0)

      if (
          meta_tool_name
          and meta_tool_name != "unknown"
          and (
              not explicit_name
              or (
                  meta_tool_name.lower() in _COMMAND_TOOL_NAMES
                  and explicit_name.lower() not in _COMMAND_TOOL_NAMES
                  and explicit_name.lower() not in _KNOWN_NON_COMMAND_TOOLS
              )
          )
      ):
        tool_name = meta_tool_name
        _pop_queue_for(tool_name)
      elif explicit_name:
        tool_name = explicit_name
        _pop_queue_for(tool_name)
      elif stype in ("GENERIC", "TOOL"):
        stale_cmd = (
            str(meta_raw.get("tool_name") or "")
            if meta is None and isinstance(meta_raw, Mapping)
            else ""
        )
        floor_c, _ = _created_bounds_ms(created_at)
        stale_trace = (
            str(meta_raw.get("trace_id") or "")
            if isinstance(meta_raw, Mapping)
            else ""
        )
        stale_ended = (
            meta_raw.get("ended_ms") if isinstance(meta_raw, Mapping) else None
        )
        if not (isinstance(stale_ended, int) and not isinstance(stale_ended, bool)):
          stale_ended = (
              meta_raw.get("stopped_ms")
              if isinstance(meta_raw, Mapping)
              else None
          )
        stale_time_ok = (
            (not stale_trace or stale_trace == t_id)
            or (
                isinstance(stale_ended, int)
                and not isinstance(stale_ended, bool)
                and floor_c is not None
                and floor_c <= stale_ended
            )
        )
        if (
            stale_cmd
            and stale_cmd.lower() in _COMMAND_TOOL_NAMES
            and _structured_exit_code(step) is not None
            and stale_time_ok
            and (
                best_calls is None
                or (
                    slot_pos < len(best_calls)
                    and active_slot_name.lower() not in _KNOWN_NON_COMMAND_TOOLS
                )
            )
        ):
          tool_name = stale_cmd
          _pop_queue_for(tool_name)
        elif active_slot_name:
          tool_name = active_slot_name
          if planner_tool_queue:
            if planner_tool_queue[0] == active_slot_name:
              _do(planner_tool_queue.pop, 0)
            elif (
                slot_pos < len(planner_tool_queue)
                and planner_tool_queue[slot_pos] == active_slot_name
            ):
              _do(_trim_queue, slot_pos + 1)
        elif best_calls is None and planner_tool_queue:
          tool_name = planner_tool_queue[0]
          _do(planner_tool_queue.pop, 0)
      else:
        _pop_queue_for(tool_name)

      exit_code = extract_tool_exit_code(step, tool_name=tool_name)
      raw_meta_ec = meta.get("exit_code") if meta is not None else None
      meta_ec = (
          raw_meta_ec
          if isinstance(raw_meta_ec, int) and not isinstance(raw_meta_ec, bool)
          else None
      )
      meta_failed_flag = bool(meta is not None and meta.get("failed") is True)
      if meta_ec is not None and (
          exit_code is None or (exit_code == 0 and meta_ec != 0)
      ):
        exit_code = meta_ec
      err_str = str(step.get("error") or "")
      meta_hook_err = (
          str(meta.get("hook_error") or "") if meta is not None else ""
      )
      if not err_str and meta_hook_err:
        err_str = meta_hook_err
      if exit_code == 0 and (
          bool(err_str)
          or sstatus in ("ERROR", "INVALID")
          or meta_failed_flag
      ):
        exit_code = None
      is_err = (
          sstatus in ("ERROR", "INVALID")
          or bool(err_str)
          or (exit_code is not None and exit_code != 0)
          or meta_failed_flag
      )
      if not err_str and exit_code is not None and exit_code != 0:
        err_str = f"Command exited with code {exit_code}"
      elif not err_str and is_err:
        err_str = "Tool execution failed"
      # Lines come in the order of their calls. Once a retry has its line, a
      # later one without a failure is no proof of an earlier timeout: a row
      # with it would be newer than the retry's. If it has the retry's ID, the
      # retry has the line of an earlier call, and its row is out as well.
      retry_has_line = False
      if not line_failed and not takes_own_line:
        consumed_spans = {*batch_consumed_spans, *(reconciled_tool_spans or ())}
        with_line = [
            str(c.get("span_id") or "") in consumed_spans for c in step_calls
        ]
        if meta is None:
          own = [
              i
              for i, c in enumerate(step_calls)
              if step_call_id and c.get("tool_call_id") == step_call_id
          ]
          retry_has_line = (
              len(own) == 1 and with_line[own[0]] and not all(with_line[: own[0]])
          )
        elif matched_cand_idx is not None and _is_timeout_meta(meta):
          retry_has_line = any(with_line[matched_cand_idx + 1 :])
      raw_result = str(step.get("content") or "")
      row_span_id = span_id
      row_latency_ms: dict[str, int] | None = None
      row_tool_call_id = step_call_id
      if meta:
        if meta.get("span_id"):
          row_span_id = str(meta["span_id"])
        if isinstance(meta.get("latency_ms"), Mapping):
          row_latency_ms = {
              str(k): int(v)
              for k, v in meta["latency_ms"].items()
              if isinstance(v, int) and not isinstance(v, bool)
          } or None
        if meta.get("tool_call_id"):
          row_tool_call_id = str(meta["tool_call_id"])
        if meta.get("span_id"):
          _do(_record_emitted_tool_span, str(meta["span_id"]))
          _do(_record_reconciled_tool_span, str(meta["span_id"]))
        if s_key_step and matched_cand_idx is not None:
          _do(batch_consumed_meta_entries.add, (s_key_step, matched_cand_idx))
        if is_err and isinstance(meta, dict):
          _do(_mark_meta_reconciled_failed, meta)
      explicit_call_id_before_synth = row_tool_call_id
      if (
          not row_tool_call_id
          and best_calls is not None
          and slot_pos < len(best_calls)
          and best_calls[slot_pos].get("id")
          and (
              not active_slot_name
              or _tool_names_compatible(active_slot_name, tool_name)
              or (matched_slot_name and active_slot_name == matched_slot_name)
          )
          and _planner_slot_id_is_unambiguous(
              best_calls,
              slot_pos,
              used_planner_slots=eff_used_slots,
              explicit_used_planner_slots=eff_explicit_used_slots,
              planner_key=active_p_key,
              tool_name=tool_name,
              step_type=stype,
          )
      ):
        row_tool_call_id = str(best_calls[slot_pos]["id"])

      step_sig_val = tool_step_signature(step, privacy_mode=eff_sig_pm)
      meta_reused = bool(meta and meta.get("reused_step") is True)
      if takes_own_line:
        eid_step_key: Any = f"{skey}:{row_span_id}:{step_sig_val}"
      elif meta is None and allow_tool_reuse:
        unhooked_disambig = (
            ":".join(p for p in (inv_id, row_tool_call_id, step_sig_val) if p)
            or step_sig_val
        )
        row_span_id = schema_mod.deterministic_span(
            f"agy:{conversation_id}:step:{skey}:{unhooked_disambig}", chars=16
        )
        eid_step_key = f"{skey}:{unhooked_disambig}"
      elif (meta_reused or allow_tool_reuse) and row_span_id:
        eid_step_key = f"{skey}:{row_span_id}"
      else:
        eid_step_key = skey

      content_obj = {
          "tool": tool_name,
          "result": raw_result,
          "result_bytes": len(raw_result.encode("utf-8", errors="replace")),
      }
      if row_tool_call_id:
        content_obj["tool_call_id"] = row_tool_call_id
      if exit_code is not None:
        content_obj["exit_code"] = exit_code

      attrs = {
          "tool_name": tool_name,
          "step_type": stype,
          "source": step.get("source") or "MODEL",
          **extra_1p,
      }
      if row_tool_call_id:
        attrs["tool_call_id"] = row_tool_call_id
      if has_int_idx:
        attrs["step_index"] = step_idx
      if exit_code is not None:
        attrs["exit_code"] = exit_code
      if step.get("error_code"):
        attrs["error_code"] = step["error_code"]
      if step.get("truncated_fields"):
        attrs["truncated_fields"] = step["truncated_fields"]

      row_turn = (inv_id, t_id, p_span)
      if meta is not None and meta.get("inv_n"):
        # The late step of a call of an earlier turn.
        row_turn = (
            f"{conversation_id}:inv-{meta['inv_n']}",
            str(meta.get("trace_id") or ""),
            str(meta.get("parent_span_id") or ""),
        )
      row = schema_mod.make_row(
          event_type="TOOL_COMPLETED",
          session_id=conversation_id,
          invocation_id=row_turn[0],
          trace_id=row_turn[1],
          span_id=row_span_id,
          parent_span_id=row_turn[2],
          content=content_obj,
          attributes=attrs,
          latency_ms=row_latency_ms,
          status="ERROR" if is_err else "OK",
          error_message=err_str or None,
          event_id=schema_mod.deterministic_event_id(
              conversation_id, "TOOL_COMPLETED", eid_step_key, "tool"
          ),
          timestamp=created_at,
          writer_mode=writer_mode,
          is_truncated=bool(step.get("truncated_fields")),
          cfg=cfg,
      )
      if has_int_idx and emitted_steps is not None:
        _do(emitted_steps.add, step_idx)
      if has_int_idx and step_idx >= 0:
        _do(_record_emitted_tool_sig, step_idx, step_sig_val)
        _do(eff_emitted_tools.add, step_idx)
        if (
            active_p_key
            and best_calls is not None
            and 0 <= slot_pos < len(best_calls)
            and (
                not active_slot_name
                or _tool_names_compatible(active_slot_name, tool_name)
                or (
                    row_tool_call_id
                    and str(best_calls[slot_pos].get("id") or "")
                    == row_tool_call_id
                )
                or (matched_slot_name and active_slot_name == matched_slot_name)
            )
        ):
          _do(_record_used_planner_slot, active_p_key, slot_pos)
          if (
              explicit_call_id_before_synth
              and str(best_calls[slot_pos].get("id") or "")
              == explicit_call_id_before_synth
          ):
            _do(_record_explicit_used_planner_slot, active_p_key, slot_pos)
        if str(step_idx) in eff_planner_calls:
          _do(eff_planner_calls.pop, str(step_idx), None)
          _do(eff_used_slots.pop, str(step_idx), None)
          _do(eff_explicit_used_slots.pop, str(step_idx), None)
        if meta is None and not retry_has_line:
          _do(_record_unhooked_tool_step, step_idx, tool_name)
        else:
          _do(_clear_unhooked_tool_step, step_idx)
      return None if retry_has_line else row

    return None

  acc_bytes = 0
  stop_pos = -1
  messages = {
      o["echo"]: m
      for m, o in overrides.items()
      if isinstance(o, Mapping) and isinstance(o.get("echo"), int)
  }
  awaited: int | None = None  # The message that names the last error row.
  for step_pos, step in enumerate(steps):
    if not isinstance(step, Mapping):
      continue
    may_stop = awaited is None
    if may_stop and (
        (budget and rows and acc_bytes >= budget)
        or (stop_before is not None and stop_before(step_pos))
    ):
      stop_pos = step_pos
      break
    try:
      row = _convert_step(step, step_pos)
    except Exception:
      # Never let one malformed step poison-pill subsequent steps or cursor. Its
      # changes made before the error stand, as they do without a budget.
      _apply_pending()
      awaited = None
      continue
    if row is not None and budget:
      row_bytes = _row_json_bytes(row)
      if may_stop and rows and acc_bytes + row_bytes > budget:
        stop_pos = step_pos
        break
      acc_bytes += row_bytes
    _apply_pending()
    if row is not None:
      rows.append(row)
      index = _call_number(step.get("step_index"))
      awaited = messages.get(index) if index in relabeled else None

  if stop_pos >= 0 and budget_stopped_out is not None:
    budget_stopped_out.update({
        "processed_steps": stop_pos,
        "total_steps": len(steps),
        "emitted_rows": len(rows),
        "emitted_bytes": acc_bytes,
        "budget_bytes": budget,
    })
  return rows


def _row_json_bytes(row: Mapping[str, Any]) -> int:
  """Returns the UTF-8 size of a row as compact JSON, or 0 if it cannot."""
  try:
    text = json.dumps(
        row, ensure_ascii=False, separators=(",", ":"), default=str
    )
  except (TypeError, ValueError, RecursionError):
    return 0
  return len(text.encode("utf-8", errors="replace"))
