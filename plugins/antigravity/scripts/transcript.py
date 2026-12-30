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
from typing import Any, Callable, Collection, Iterator, Mapping, Sequence

_pkg = __package__ or ""
schema_mod = importlib.import_module(f"{_pkg}.schema" if _pkg else "schema")

_MAX_SINGLE_LINE_BYTES = 4 * 1024 * 1024
# How much of each text cut_step keeps.
_CUT_FIELD_CHARS = 2_048
_UTF8_BOM = b"\xef\xbb\xbf"
# int() refuses very long digit strings, and a longer code than this is out of range.
_CMD_EXIT_LINE_RE = re.compile(r"^Command exited with code (\d{1,19})\.\s*$")
_MAX_EXIT_CODE = 2**63 - 1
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
# The tools whose steps have the type RUN_COMMAND.
_SHELL_TOOL_NAMES = _COMMAND_TOOL_NAMES - {"command_status"}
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


def _exit_code_in_range(code: int) -> int | None:
  """Returns the exit code, or None if it is not a signed 64-bit integer."""
  return code if -_MAX_EXIT_CODE - 1 <= code <= _MAX_EXIT_CODE else None


def extract_tool_exit_code(
    step: Mapping[str, Any], *, tool_name: str = ""
) -> int | None:
  """Extracts exit_code from explicit step field or command tool header."""
  stype = str(step.get("type") or "").strip().upper()
  tname = tool_name.strip().lower()
  if stype != "RUN_COMMAND" and tname not in _COMMAND_TOOL_NAMES:
    return None
  raw_code = step.get("exit_code")
  if isinstance(raw_code, int) and not isinstance(raw_code, bool):
    return _exit_code_in_range(raw_code)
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
      return _exit_code_in_range(int(m_first.group(1)))
    return None
  if "Command output:" not in content and len(non_empty) > 1:
    m_last = _CMD_EXIT_LINE_RE.match(non_empty[-1])
    if m_last is not None:
      return _exit_code_in_range(int(m_last.group(1)))
  return None


def _field_exit_code(step: Mapping[str, Any], tool_name: str) -> int | None:
  """The exit code in the field of a step, if this tool is a command.

  Unlike a line in its text, which can be that of a file, it is of a command.
  """
  if step.get("exit_code_from_text"):
    return None
  field = {"type": step.get("type"), "exit_code": step.get("exit_code")}
  return extract_tool_exit_code(field, tool_name=tool_name)


def step_type_fits_tool(step_type: str, tool_name: str) -> bool:
  """Whether a step of this type can be of this tool, as far as the names tell.

  Only commands have types of their own. Other types, such as CODE_ACTION, can be
  of a tool with another name.
  """
  kind, name = step_type.strip().lower(), tool_name.strip().lower()
  if kind in ("", "generic", name) or name in ("", "unknown"):
    return True
  if kind == "run_command":
    return name in _SHELL_TOOL_NAMES
  return not {kind, name} & _COMMAND_TOOL_NAMES


def tool_meta_is_of(
    meta: Mapping[str, Any], tool_name: str, tool_call_id: str
) -> bool:
  """Whether the cached hook metadata of a step can be of this tool call.

  An empty value, or the name "unknown", is not known. Only the ID can tell for
  `stale` metadata: a later call started without its step, which can be this one.
  """
  cached_id = str(meta.get("tool_call_id") or "")
  if cached_id and tool_call_id:
    if cached_id != tool_call_id:
      return False
  elif meta.get("stale"):
    return False
  names = {str(meta.get("tool_name") or ""), tool_name} - {"", "unknown"}
  return len(names) < 2


def _named_call(step: Mapping[str, Any]) -> tuple[str, str]:
  """The tool name and the call ID that a tool step gives itself, or ""."""
  calls = step.get("tool_calls")
  if isinstance(calls, list) and calls and isinstance(calls[0], Mapping):
    return str(calls[0].get("name") or ""), str(calls[0].get("id") or "")
  return "", ""


def step_can_be_of(
    step: Mapping[str, Any], tool_name: str, tool_call_id: str
) -> bool:
  """Whether a tool step can be of this tool call, by its type, name, and ID."""
  name, call_id = _named_call(step)
  if not name and not step_type_fits_tool(str(step.get("type") or ""), tool_name):
    return False
  call = {"tool_name": tool_name, "tool_call_id": tool_call_id}
  return tool_meta_is_of(call, name, call_id)


def step_number(key: Any) -> int | None:
  """The step that a key of `step_tool_meta` is of, or None, as for "planner"."""
  if not isinstance(key, str) or not (key.isascii() and key.isdigit()):
    return None
  return int(key) if len(key) < 20 else None


def planner_call_ids(step: Mapping[str, Any]) -> dict[str, Any] | None:
  """The number of a planner step, and the IDs and names of its calls, if any has an ID."""
  index, calls = step.get("step_index"), step.get("tool_calls")
  if not isinstance(index, int) or isinstance(index, bool) or not isinstance(calls, list):
    return None
  calls = [c if isinstance(c, Mapping) else {} for c in calls]
  ids, names = ([str(c.get(key) or "") for c in calls] for key in ("id", "name"))
  return {"step": index, "ids": ids, "names": names} if any(ids) else None


def planner_names_others(planner: Any, step_index: int, tool_call_id: str) -> bool:
  """Whether a step is of other calls than this one, by the planner step before it.

  `planner` is the `planner_call_ids` of the last planner step, if no prompt came
  after it. `step_tool_meta` keeps them as "planner", as the hook that reads the step
  can be a later one, and the call can start after the planner step was read.
  """
  if not isinstance(planner, Mapping) or not tool_call_id or not all(planner["ids"]):
    return False
  return step_index > planner["step"] and tool_call_id not in planner["ids"]


def planner_tool_name(planner: Any, tool_call_id: str) -> str | None:
  """The name that the last planner step gives the call with this ID, or None.

  It can be another name than the one that the hooks give the same tool, or "", as
  also in the state of an older version, which did not keep the names.
  """
  if not isinstance(planner, Mapping) or tool_call_id not in planner["ids"]:
    return None
  names = dict(zip(planner["ids"], planner.get("names") or ()))
  return names.get(tool_call_id, "") if tool_call_id else None


def _planned_notes(
    step_index: int | None,
    calls: list[tuple[str, str]],
    step_tool_meta: Mapping[str, Any],
    trace_id: str,
) -> Iterator[tuple[dict[str, Any], dict[str, Any] | None]]:
  """The cached calls whose `planned` a planner step changes, each with the new one.

  The steps from here to the next planner step are of the calls of this one, given by
  name and ID. Metadata from before this step was read can be of an earlier call, if
  the transcript started over, so `planned` tells which of these it can be of. A later
  hook drops it, as it knows the call itself. A step that asks for nothing drops it too,
  but not for a call of an earlier turn: what follows is still not known to be its step.
  """
  cached = {
      number: meta
      for key, meta in step_tool_meta.items()
      if isinstance(meta, dict) and (number := step_number(key)) is not None
  }
  own = [n for n in sorted(cached) if cached[n].get("trace_id") in (None, trace_id)]
  can_be: dict[int, list[int]] = {}
  if calls and step_index is not None:
    for number in (n for n in cached if n > step_index):
      known = {**cached[number], "stale": False}
      can_be[number] = [
          n
          for n, (name, call_id) in enumerate(calls)
          if (call_id and call_id == known.get("tool_call_id"))
          or tool_meta_is_of(known, name, call_id)
      ]
  notes = {n: {"step": step_index, "calls": found} for n, found in can_be.items()}
  # The planner can have another name for a tool, and mostly gives no ID. If that leaves
  # one of its calls, and one of the next calls that the hooks of this turn saw, these two
  # are the same if the step also shows the result of that call.
  hooked = [n for n in own if n in can_be][: len(calls)]
  taken = {n for number in hooked for n in can_be[number]}
  unknown = [number for number in hooked if not can_be[number]]
  left = [n for n, (_, call_id) in enumerate(calls) if n not in taken and not call_id]
  if len(unknown) == len(left) == 1:
    notes[unknown[0]].update(calls=left, name=calls[left[0]][0])
  for number, meta in cached.items():
    if number in notes or number in own:
      yield meta, notes.get(number)


def _created_ms(step: Mapping[str, Any]) -> int | None:
  """When a step was created, or None if it does not tell."""
  created = step.get("created_at")
  at = schema_mod.parse_iso_timestamp(created) if isinstance(created, str) else None
  return None if at is None else int(at.timestamp() * 1000)


def _time_shows_call(created_ms: int | None, meta: Mapping[str, Any]) -> bool:
  """Whether a step created at this time can only be of the cached call.

  It was, if that is after an earlier call with its number ended, and before the
  second in which the cached one did. Steps have whole seconds, so in that second it
  can also be of the next call.
  """
  ended_ms = (meta.get("ended_ms") or 0) // 1000 * 1000
  return created_ms is not None and (meta.get("after_ms") or 0) < created_ms < ended_ms


def step_is_of_other_call(
    step: Mapping[str, Any], meta: Mapping[str, Any], trace_id: str
) -> bool:
  """Whether a tool step shows that it is not of the call with this cached metadata.

  A transcript that starts over uses the same step numbers again, and a step can be
  written long after its call ended. So a step with the number of the call can be of
  a later call, or of an earlier one, which ended at `after_ms`, or which no hook saw,
  before the turn of this call began at `turn_ms`. The call ID or else the time in the
  step tells. If neither does, another result than the hook saw does.
  Not so if the step can only be of this call: it is not from before the end of an
  earlier call with the number, and the turn of this one, `trace_id`, is not over.
  """
  call_id = _named_call(step)[1]
  if call_id and call_id == meta.get("tool_call_id"):
    return False
  after_ms, ended_ms = meta.get("after_ms"), meta.get("ended_ms")
  created_ms = _created_ms(step)
  turn_ms = meta.get("turn_ms") or 0
  if created_ms is not None and created_ms // 1000 < turn_ms // 1000:
    return True
  if _time_shows_call(created_ms, meta):
    return False
  if created_ms is None:
    is_newer = after_ms is None
  else:
    is_newer = after_ms is None or created_ms > after_ms
    if ended_ms is not None and created_ms > ended_ms:
      return True
    if not is_newer and created_ms // 1000 < after_ms // 1000:
      return True
  if is_newer and meta.get("trace_id") in (None, trace_id):
    return False
  code = extract_tool_exit_code(step, tool_name=str(meta.get("tool_name") or ""))
  known = meta.get("exit_code")
  if code is None:
    # Such as a timeout. It does not have the code that the hook saw.
    status = str(step.get("status") or "").upper()
    failed = status in ("ERROR", "INVALID") or bool(step.get("error"))
    return failed and known is not None
  if known is None:
    return code == 0 and bool(meta.get("failed"))
  return code != known


def _can_be_planned(
    step: Mapping[str, Any],
    meta: Mapping[str, Any],
    trace_id: str,
    asked_name: str,
    pending_names: list[str],
    tool_steps: Callable[[], set[int]],
) -> bool:
  """Whether the cached call can be the one that the planner step has for this step.

  `planned` tells which of the planner's calls it can be, by name and ID. If it can be
  none, the step is not of it, whenever that was created. If it only is the one that is
  left, `planned` has a `name`, and the step must show the exit code that its hook saw,
  as the planner's call can also be of an unrelated tool. A hook of a command in the
  background sees none. Then the step must have one in its field.
  If its hooks ran in this turn, one that has no step yet is enough; the planner calls
  its tool `asked_name`.
  If not, the step can be of a later call without hooks. Then its time tells, or else
  its place among the tool steps of the transcript after the planner step, as the steps
  of the calls are numbered in their order.
  """
  planned = meta.get("planned")
  if not isinstance(planned, Mapping):
    return True
  if not planned["calls"]:
    return False
  if "name" in planned:
    name, known = str(meta.get("tool_name") or ""), meta.get("exit_code")
    if known is None:
      code = _field_exit_code(step, name)
      if code is None or (code == 0 and meta.get("failed")):
        return False
    elif known != extract_tool_exit_code(step, tool_name=name):
      return False
  if meta.get("trace_id") in (None, trace_id):
    names = ("", "unknown", *pending_names)
    return not pending_names or asked_name in names
  if _time_shows_call(_created_ms(step), meta):
    return True
  before = [n for n in tool_steps() if planned["step"] < n < step["step_index"]]
  return len(before) in planned["calls"]


def cut_step(step: Mapping[str, Any]) -> dict[str, Any]:
  """Returns a planner or tool step cut down to what makes a row quickly.

  Long texts are redacted and cut, tool calls keep only their names, and other
  lists and objects are left out. `truncated_fields` names all of these, so the
  row is marked as truncated. The exit code of a command is kept, and also
  whether only the text had it. Steps of other types stay as they are.
  """
  out = dict(step)
  if str(step.get("type") or "").upper() != "PLANNER_RESPONSE" and (
      not step_is_tool_step(step)
  ):
    return out
  known = step.get("truncated_fields")
  cut = [f for f in known if isinstance(f, str)] if isinstance(known, list) else []
  exit_code = extract_tool_exit_code(step, tool_name="run_command")
  if exit_code is not None:
    out["exit_code_from_text"] = _field_exit_code(step, "run_command") is None
    out["exit_code"] = exit_code
  for key, value in step.items():
    if isinstance(value, str) and len(value) > _CUT_FIELD_CHARS:
      out[key] = schema_mod.sanitize_mod.sanitize_string(
          value, max_chars=_CUT_FIELD_CHARS
      )
    elif key == "tool_calls" and isinstance(value, list) and value:
      out[key] = [
          {"name": str(call["name"])}
          for call in value
          if isinstance(call, Mapping) and call.get("name")
      ]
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
    step_tool_meta: Mapping[str, Mapping[str, Any]] | None = None,
    pending_planner_tool_names: list[str] | None = None,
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

  def _keep_planner_ids(planner: dict[str, Any] | None) -> None:
    if isinstance(step_tool_meta, dict):
      _do(step_tool_meta.pop, "planner", None)
      if planner:
        _do(step_tool_meta.__setitem__, "planner", planner)

  def _tool_steps() -> set[int]:
    """The numbers of the transcript's tool steps, as far as they are known."""
    found = set(emitted_steps or ()) - set(emitted_planner_steps or ())
    for step in steps:
      index = step.get("step_index") if isinstance(step, Mapping) else None
      if isinstance(index, int) and not isinstance(index, bool):
        kind = str(step.get("type") or "").upper()
        denied = kind == "ERROR_MESSAGE" and _is_denied_tool_error(step)
        (found.add if denied or step_is_tool_step(step) else found.discard)(index)
    # The hooks of this turn can know a step before it is written, or read.
    for key, cached in (step_tool_meta or {}).items():
      number = step_number(key)
      if number is not None and isinstance(cached, dict):
        if cached.get("trace_id") == cur_trace_id:
          found.add(number)
    return found

  def _convert_step(step: Mapping[str, Any]) -> dict[str, Any] | None:
    step_idx = step.get("step_index")
    has_int_idx = isinstance(step_idx, int) and not isinstance(step_idx, bool)
    if has_int_idx and emitted_steps is not None and step_idx in emitted_steps:
      return None

    stype = str(step.get("type") or "").upper()
    sstatus = str(step.get("status") or "").upper()
    created_at = step.get("created_at")
    skey = _step_key(step)
    span_id = schema_mod.deterministic_span(
        f"agy:{conversation_id}:step:{skey}", chars=16
    )

    if stype == "USER_INPUT":
      _do(planner_tool_queue.clear)
      t_id, inv_id, p_span = _ensure_turn_ids(bump=True)
      # The planner's calls end here. The next steps are of none of them, so also of
      # no call of a turn that is over.
      for key, cached in (step_tool_meta or {}).items():
        number = step_number(key)
        if not has_int_idx or number is None or not isinstance(cached, dict):
          continue
        if number > step_idx:
          if cached.get("trace_id") in (None, t_id):
            _do(cached.pop, "planned", None)
          else:
            _do(cached.__setitem__, "planned", {"step": step_idx, "calls": []})
      _keep_planner_ids(None)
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
      calls: list[tuple[str, str]] = []
      if planner_tcalls:
        content_obj["tool_calls"] = planner_tcalls
        if isinstance(planner_tcalls, list):
          for tc in planner_tcalls:
            if isinstance(tc, Mapping) and tc.get("name"):
              _do(planner_tool_queue.append, str(tc["name"]))
          calls = [
              (str(tc.get("name") or ""), str(tc.get("id") or ""))
              for tc in planner_tcalls
              if isinstance(tc, Mapping)
          ]
      number = step_idx if has_int_idx else None
      for cached, note in _planned_notes(number, calls, step_tool_meta or {}, t_id):
        if note:
          _do(cached.__setitem__, "planned", note)
        else:
          _do(cached.pop, "planned", None)
      _keep_planner_ids(planner_call_ids(step))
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
      meta_raw = (
          step_tool_meta.get(str(step_idx))
          if has_int_idx and isinstance(step_tool_meta, Mapping)
          else None
      )
      meta = meta_raw if isinstance(meta_raw, Mapping) else None

      tool_name = stype.lower()
      explicit_name, explicit_id = _named_call(step)
      maybe_name = own_name = ""
      asked_name: str | None = None  # The planner's name for the tool, if known.
      if meta:
        cached_name = str(meta.get("tool_name") or "")
        cached_id = str(meta.get("tool_call_id") or "")
        planner = (step_tool_meta or {}).get("planner")
        asked_name = planner_tool_name(planner, cached_id)
        if asked_name is None and isinstance(meta.get("planned"), Mapping):
          asked_name = meta["planned"].get("name")
        may_fit = (
            not step_is_of_other_call(step, meta, t_id)
            and (explicit_id or not planner_names_others(planner, step_idx, cached_id))
            and (explicit_name or step_type_fits_tool(stype, cached_name))
        )
        fits = may_fit and (
            explicit_id
            or _can_be_planned(
                step,
                meta,
                t_id,
                cached_name if asked_name is None else asked_name,
                planner_tool_queue,
                _tool_steps,
            )
        )
        if not fits or not tool_meta_is_of(meta, explicit_name, explicit_id):
          in_turn = meta.get("trace_id") in (None, t_id) or _created_ms(step) is not None
          if may_fit and in_turn and not explicit_id:
            # The hooks saw a command with this step in this turn, or in the one that the
            # step's time fits, and the step has an exit code. So it is a command's, though
            # maybe not that one's.
            if _field_exit_code(step, cached_name) is not None:
              own_name = cached_name
          meta = None  # An earlier call had this step, or can have had it.
          maybe_name = cached_name if fits and not explicit_id else ""
          asked_name = None

      if explicit_name:
        tool_name = explicit_name
      elif stype == "GENERIC":
        if meta and meta.get("tool_name"):
          tool_name = str(meta["tool_name"])
        elif own_name:
          tool_name = own_name
          if planner_tool_queue and own_name not in planner_tool_queue:
            asked_name = planner_tool_queue[0]
        elif planner_tool_queue:
          tool_name = planner_tool_queue[0]
        elif extract_tool_exit_code(step, tool_name=maybe_name) is not None:
          # The step has the exit code of a command, and may be of the cached one.
          tool_name = maybe_name
      asked_name = tool_name if asked_name is None else asked_name
      if planner_tool_queue and planner_tool_queue[0] == asked_name:
        _do(planner_tool_queue.pop, 0)

      exit_code = extract_tool_exit_code(step, tool_name=tool_name)
      if exit_code is None and meta:
        # The step gives no code, but the hook's result of the same call did.
        exit_code = extract_tool_exit_code(
            {"type": stype, "exit_code": meta.get("exit_code")}, tool_name=tool_name
        )
      err_str = str(step.get("error") or "")
      is_err = (
          sstatus in ("ERROR", "INVALID")
          or bool(err_str)
          or (exit_code is not None and exit_code != 0)
      )
      if not err_str and exit_code is not None and exit_code != 0:
        err_str = f"Command exited with code {exit_code}"
      raw_result = str(step.get("content") or "")
      row_span_id = span_id
      row_latency_ms: dict[str, int] | None = None
      row_tool_call_id = ""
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

      row = schema_mod.make_row(
          event_type="TOOL_COMPLETED",
          session_id=conversation_id,
          invocation_id=inv_id,
          trace_id=t_id,
          span_id=row_span_id,
          parent_span_id=p_span,
          content=content_obj,
          attributes=attrs,
          latency_ms=row_latency_ms,
          status="ERROR" if is_err else "OK",
          error_message=err_str or None,
          event_id=schema_mod.deterministic_event_id(
              conversation_id, "TOOL_COMPLETED", skey, "tool"
          ),
          timestamp=created_at,
          writer_mode=writer_mode,
          is_truncated=bool(step.get("truncated_fields")),
          cfg=cfg,
      )
      if has_int_idx and emitted_steps is not None:
        _do(emitted_steps.add, step_idx)
      return row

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
      row = _convert_step(step)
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
