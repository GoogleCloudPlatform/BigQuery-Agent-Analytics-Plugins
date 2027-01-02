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

"""Fail-open hook entrypoint for all six native Antigravity hooks."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import contextlib
import copy
import dataclasses
from datetime import datetime, timezone
import hashlib
import importlib
import itertools
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import socket
import stat
import time
from typing import Any, Callable, Collection, Iterable, Iterator, Mapping, Sequence
import uuid


def _configure_sys_path() -> None:
  """Adds this plugin's scripts directory and drops untrusted CWD entries."""
  scripts_dir = str(Path(__file__).resolve().parent)
  cleaned = [p for p in sys.path if p not in ("", ".", scripts_dir)]
  sys.path[:] = [scripts_dir] + cleaned


class _TranscriptUnreadError(Exception):
  """A read of the transcript failed, so a later hook has to try it again."""


def _load_siblings() -> tuple[Any, Any, Any, Any]:
  """Loads sibling plugin modules lazily so import faults stay inside fail-open."""
  pkg = __package__ or ""
  config_mod = importlib.import_module(f"{pkg}.config" if pkg else "config")
  schema_mod = importlib.import_module(f"{pkg}.schema" if pkg else "schema")
  state_mod = importlib.import_module(f"{pkg}.state" if pkg else "state")
  transcript_mod = importlib.import_module(
      f"{pkg}.transcript" if pkg else "transcript"
  )
  return config_mod, schema_mod, state_mod, transcript_mod


_ERROR_TERMINATION_REASONS = frozenset({
    "ERROR",
    "FAILED",
    "INTERNAL_ERROR",
    "ABORTED",
    "CANCELLED_ERROR",
})

# The settings a config file can hold; kept in sync with config.KNOWN_SETTING_NAMES
# as a standalone fallback when config_mod does not expose redact_config_warning.
_SETTING_NAMES = frozenset({
    "access_token_command",
    "agy_project",
    "allow_workspace_destination_override",
    "auto_create_table",
    "batch_size",
    "dataset",
    "defaults",
    "dry_run",
    "enabled",
    "gcp_project",
    "http_endpoint",
    "http_timeout_s",
    "load_job_interval_s",
    "load_job_max_bytes",
    "load_job_project",
    "location",
    "max_batch_bytes",
    "max_retry_age_s",
    "max_row_bytes",
    "partition_expiration_days",
    "privacy_mode",
    "projects",
    "record_hostname",
    "spool_dir",
    "state_dir",
    "table",
    "tags",
    "transport",
    "user_id",
    "version",
})
_KEY_WARNING_RE = re.compile(
    r"(Ignored (?:\w+ workspace-local key|unknown (?:global config key|key in"
    r" (?:global:(?:defaults|project)|config))): )(.*)",
    re.DOTALL,
)


def _redact_config_warning(
    warning: str, *, config_name: str | None = None, config_mod: Any = None
) -> str:
  """Redacts unknown config key names and custom config file names."""
  helper = (
      getattr(config_mod, "redact_config_warning", None)
      if config_mod is not None
      else None
  )
  if callable(helper):
    return str(helper(warning, config_name=config_name))
  key = _KEY_WARNING_RE.fullmatch(warning)
  if key is not None:
    if key.group(2) not in _SETTING_NAMES:
      return f"{key.group(1)}[REDACTED] (see status)"
    return warning
  if config_name and config_name != "bqaa.json":
    return re.sub(
        rf"(config file:? ){re.escape(config_name)}",
        r"\1(custom path)",
        warning,
    )
  return warning

_STOP_DRAIN_MAX_CHUNKS = 64
_STOP_DRAIN_MAX_SECONDS = 1.5
# How often one event reads a skipped transcript again that another file replaced.
_MAX_REPLACED_REREADS = 3
# A Stop reads about this much new transcript at most, and the rows it writes
# for those steps take at most this much as JSON. The rest waits on disk for the
# next hook.
_STOP_DRAIN_MAX_BYTES = 4 * 1024 * 1024
_STOP_ROWS_MAX_BYTES = 4 * 1024 * 1024
# The same limits for the steps that Stops left on disk, which the next hooks
# write before anything else.
_BACKLOG_DRAIN_MAX_BYTES = 4 * 1024 * 1024
_BACKLOG_ROWS_MAX_BYTES = 4 * 1024 * 1024
# A hook takes about this long to write them at most. Hooks are killed after 5 s
# (hooks.json), and a killed hook saves nothing.
_BACKLOG_MAX_SECONDS = 2.0
# Once hooks kept being killed over those steps, a step whose line is longer
# than this is written cut short, one a hook.
_SLOW_LINE_BYTES = 16 * 1024
# How much a hook reads at the end of a turn's steps only to look at them.
_LAST_STEPS_BYTES = 4 * 1024 * 1024
# State that the plan of a batch of rows changes (llm_links.Plan.commit).
_ROW_PLAN_KEYS = ("error_echoes", "llm_reports")
# State that a read changes where a held turn ran (_drop_steps_before_request).
_HELD_READ_KEYS = (
    "held_until_request",
    "skip_transcript_hashes",
    "skip_transcript_sizes",
    "skip_transcript_requests",
)
# errors.log gets at most one line per this many seconds about skipped
# oversized transcript lines; the rest are counted in the next one.
_OVERSIZED_WARN_COOLDOWN_S = 60.0
_MAX_STDIN_BYTES = 4 * 1024 * 1024
_POST_TOOL_WAIT_OPEN_SPAN_S = 0.05
_POST_TOOL_WAIT_POLL_S = 0.015


def _extract_oversized_hints(prefix: str) -> tuple[list[str] | None, str | None]:
  """Extracts workspacePaths/cwd hints from a bounded JSON stdin prefix."""
  ws_paths: list[str] | None = None
  cwd: str | None = None
  decoder = json.JSONDecoder()
  for key in ("workspacePaths", "cwd"):
    token = f'"{key}"'
    search_from = 0
    while True:
      idx = prefix.find(token, search_from)
      if idx < 0:
        break
      search_from = idx + len(token)
      bs = 0
      back = idx - 1
      while back >= 0 and prefix[back] == "\\":
        bs += 1
        back -= 1
      if bs % 2 == 1:
        continue
      pos = search_from
      n = len(prefix)
      while pos < n and prefix[pos] in " \t\r\n":
        pos += 1
      if pos >= n or prefix[pos] != ":":
        continue
      pos += 1
      while pos < n and prefix[pos] in " \t\r\n":
        pos += 1
      if pos >= n:
        continue
      try:
        val, _ = decoder.raw_decode(prefix, pos)
      except (ValueError, RecursionError):
        continue
      if key == "workspacePaths" and isinstance(val, list):
        ws_paths = [str(p) for p in val if isinstance(p, str)]
        break
      if key == "cwd" and isinstance(val, str):
        cwd = val
        break
  return ws_paths, cwd


def _read_stdin_bounded(
    max_bytes: int = _MAX_STDIN_BYTES,
    *,
    hints_out: dict[str, Any] | None = None,
) -> tuple[str | None, bool]:
  """Reads up to max_bytes from stdin. Returns (text, oversized)."""
  buf = getattr(sys.stdin, "buffer", None)
  if buf is not None:
    limit = max_bytes + 1
    chunks: list[bytes] = []
    total = 0
    while total < limit:
      chunk = buf.read(min(65_536, limit - total))
      if not chunk:
        break
      chunks.append(chunk)
      total += len(chunk)
    if total > max_bytes:
      if hints_out is not None and chunks:
        prefix_parts: list[bytes] = []
        prefix_len = 0
        for c in chunks:
          take = c[: max(0, 65_536 - prefix_len)]
          prefix_parts.append(take)
          prefix_len += len(take)
          if prefix_len >= 65_536:
            break
        ws, cwd = _extract_oversized_hints(
            b"".join(prefix_parts).decode("utf-8", errors="ignore")
        )
        if ws is None or cwd is None:
          full_bytes = b"".join(chunks)
          if (ws is None and b'"workspacePaths"' in full_bytes) or (
              cwd is None and b'"cwd"' in full_bytes
          ):
            rest_ws, rest_cwd = _extract_oversized_hints(
                full_bytes.decode("utf-8", errors="ignore")
            )
            if ws is None:
              ws = rest_ws
            if cwd is None:
              cwd = rest_cwd
        hints_out["workspacePaths"] = ws
        hints_out["cwd"] = cwd
      return None, True
    return b"".join(chunks).decode("utf-8", errors="replace"), False
  raw = sys.stdin.read(max_bytes + 1)
  if len(raw.encode("utf-8", errors="replace")) > max_bytes:
    if hints_out is not None and raw:
      ws, cwd = _extract_oversized_hints(raw[:65_536])
      if (ws is None or cwd is None) and len(raw) > 65_536:
        if (ws is None and '"workspacePaths"' in raw) or (
            cwd is None and '"cwd"' in raw
        ):
          rest_ws, rest_cwd = _extract_oversized_hints(raw)
          if ws is None:
            ws = rest_ws
          if cwd is None:
            cwd = rest_cwd
      hints_out["workspacePaths"] = ws
      hints_out["cwd"] = cwd
    return None, True
  return raw, False


def _is_unemitted_user_input(step: Any, emitted_steps: set[int]) -> bool:
  if not isinstance(step, Mapping):
    return False
  if str(step.get("type") or "").upper() != "USER_INPUT":
    return False
  step_idx = step.get("step_index")
  if (
      isinstance(step_idx, int)
      and not isinstance(step_idx, bool)
      and step_idx in emitted_steps
  ):
    return False
  return True


def _tracked_tool_step_indices(
    step_tool_meta: Mapping[str, Any],
    open_tool_spans: Mapping[str, Any],
) -> set[int]:
  tracked_indices: set[int] = set()
  for raw_key, meta_val in step_tool_meta.items():
    if (
        isinstance(raw_key, str)
        and raw_key.isascii()
        and raw_key.isdigit()
        and len(raw_key) <= 19
        and (
            not isinstance(meta_val, Mapping)
            or meta_val.get("stale") is not True
        )
    ):
      tracked_indices.add(int(raw_key))
  for entry in open_tool_spans.values():
    if isinstance(entry, Mapping):
      s_idx = entry.get("step_idx")
      if isinstance(s_idx, int) and not isinstance(s_idx, bool) and s_idx >= 0:
        tracked_indices.add(s_idx)
  return tracked_indices


def _has_tracked_live_tool_step(
    steps: list[dict[str, Any]],
    step_tool_meta: Mapping[str, Any],
    open_tool_spans: Mapping[str, Any],
    emitted_steps: set[int],
) -> bool:
  tracked_indices = _tracked_tool_step_indices(step_tool_meta, open_tool_spans)
  if not tracked_indices:
    return False
  for step in steps:
    s_idx = step.get("step_index")
    if (
        isinstance(s_idx, int)
        and not isinstance(s_idx, bool)
        and s_idx not in emitted_steps
        and s_idx in tracked_indices
    ):
      return True
  return False


def _is_live_turn_candidate(
    live_steps: list[dict[str, Any]],
    session_last_user_hash: str,
    pending_hook_user_hashes: list[str],
    transcript_mod: Any,
    *,
    step_tool_meta: Mapping[str, Any] | None = None,
    open_tool_spans: Mapping[str, Any] | None = None,
    emitted_steps: set[int] | None = None,
) -> bool:
  if not live_steps:
    return False
  first = live_steps[0]
  if str(first.get("type") or "").upper() != "USER_INPUT":
    return False
  first_text = transcript_mod.extract_user_request_text(
      str(first.get("content") or "")
  )
  first_hash = transcript_mod.user_input_hash(first_text) if first_text else ""
  if first_hash and first_hash in pending_hook_user_hashes:
    return False
  if session_last_user_hash and first_hash != session_last_user_hash:
    return False
  turn_completed = False
  for step in live_steps[1:]:
    stype = str(step.get("type") or "").upper()
    if stype == "PLANNER_RESPONSE":
      turn_completed = not bool(step.get("tool_calls"))
    elif transcript_mod.step_is_tool_step(step):
      turn_completed = False
  if turn_completed:
    if (step_tool_meta or open_tool_spans) and _has_tracked_live_tool_step(
        live_steps[1:],
        step_tool_meta or {},
        open_tool_spans or {},
        emitted_steps if emitted_steps is not None else set(),
    ):
      return True
    return False
  return True


def _fail_open_response(event_name: str) -> dict[str, Any]:
  """PreToolUse MUST ALWAYS allow; empty {} migrates to deny in the runtime."""
  if event_name == "PreToolUse":
    return {"decision": "allow"}
  return {}


def _now_ms() -> int:
  return int(time.time() * 1000)


def _extract_correlation_attrs(payload: Mapping[str, Any]) -> dict[str, Any]:
  out: dict[str, Any] = {}
  for src_key, dst_key in (
      ("agentName", "agent_name"),
      ("parentConversationId", "parent_conversation_id"),
      ("rootConversationId", "root_conversation_id"),
      ("executionId", "execution_id"),
  ):
    val = payload.get(src_key)
    if val is not None and val != "":
      out[dst_key] = val
  return out


def _record_transcript_identity(
    state: dict[str, Any],
    transcript_path: str,
    *,
    state_mod: Any,
) -> None:
  """Records transcript path hash and regular-file inode without advancing offset."""
  if not transcript_path:
    return
  cur_path_hash = state_mod.path_hash(transcript_path)
  prev_path_hash = str(state.get("transcript_path_hash") or "")
  if not prev_path_hash:
    state["transcript_path"] = transcript_path
    state["transcript_path_hash"] = cur_path_hash
  elif prev_path_hash != cur_path_hash:
    return
  if not int(state.get("transcript_inode") or 0):
    try:
      info = os.lstat(transcript_path)
    except OSError:
      return
    if stat.S_ISREG(info.st_mode):
      state["transcript_inode"] = int(info.st_ino)


_PRIOR_OFFSET_DIGEST_WINDOW = 256


def _read_exact_fd(fd: int, size: int) -> bytes | None:
  if size <= 0:
    return b""
  chunks: list[bytes] = []
  remaining = size
  while remaining > 0:
    chunk = os.read(fd, remaining)
    if not chunk:
      return None
    chunks.append(chunk)
    remaining -= len(chunk)
  return b"".join(chunks)


_MAX_FULL_PREFIX_DIGEST_BYTES = 8 * 1024 * 1024
_PREFIX_DIGEST_CHUNK_SIZE = 65536


def _transcript_prefix_digest_fd(fd: int, offset: int) -> str:
  """Computes a 16-hex SHA-256 digest of the transcript prefix [0, offset).

  Streams the full prefix in 64 KiB chunks whenever ``offset <= 8 MiB`` so
  any mid-prefix rewrite (even preserving exact byte length and head/tail
  windows) invalidates the saved cursor. Above 8 MiB, hashes bounded head,
  midpoint, and tail windows plus the byte offset to stay O(1).
  """
  if offset <= 0:
    return ""
  h = hashlib.sha256()
  if offset <= _MAX_FULL_PREFIX_DIGEST_BYTES:
    os.lseek(fd, 0, os.SEEK_SET)
    remaining = offset
    while remaining > 0:
      chunk = os.read(fd, min(_PREFIX_DIGEST_CHUNK_SIZE, remaining))
      if not chunk:
        return ""
      h.update(chunk)
      remaining -= len(chunk)
    return f"v2:{h.hexdigest()[:16]}"
  h.update(f"s:{offset}:".encode("ascii"))
  mid_start = max(0, (offset // 2) - (_PRIOR_OFFSET_DIGEST_WINDOW // 2))
  tail_start = max(0, offset - _PRIOR_OFFSET_DIGEST_WINDOW)
  for pos in (0, mid_start, tail_start):
    os.lseek(fd, pos, os.SEEK_SET)
    win = _read_exact_fd(fd, _PRIOR_OFFSET_DIGEST_WINDOW)
    if win is None:
      return ""
    h.update(win)
    h.update(b"\x00")
  return f"v2s:{h.hexdigest()[:16]}"


def _open_transcript_nofollow(
    path: str | os.PathLike[str],
) -> tuple[int, os.stat_result]:
  """Opens a transcript that is a regular file, never through a link.

  Raises OSError or ValueError otherwise. Where the open itself cannot refuse
  a link (Windows has no O_NOFOLLOW), what is at ``path`` before and after it
  must be the file that was opened. The caller closes the descriptor.
  """
  if os.path.islink(path):
    raise PermissionError("Refusing symlink transcript file")
  fd = os.open(
      path,
      os.O_RDONLY
      | getattr(os, "O_BINARY", 0)
      | getattr(os, "O_NOFOLLOW", 0)
      | getattr(os, "O_CLOEXEC", 0)
      | getattr(os, "O_NONBLOCK", 0),
  )
  try:
    info = os.fstat(fd)
    named = os.lstat(path)
    if (
        not stat.S_ISREG(info.st_mode)
        or not stat.S_ISREG(named.st_mode)
        or (info.st_ino and named.st_ino and info.st_ino != named.st_ino)
    ):
      raise PermissionError("Refusing non-regular transcript file")
  except BaseException:
    os.close(fd)
    raise
  return fd, info


def _compute_transcript_prefix_digest(
    tpath: Path, offset: int, *, expected_inode: int = 0
) -> str:
  """Computes a versioned prefix digest for a regular transcript file.

  Streams the full prefix through 8 MiB (`v2:`) and falls back to O(1) sampled
  head/middle/tail windows (`v2s:`) above 8 MiB.
  """
  if offset <= 0:
    return ""
  try:
    fd, info = _open_transcript_nofollow(tpath)
  except (OSError, ValueError):
    return ""
  try:
    cur_ino = int(info.st_ino)
    if expected_inode > 0 and cur_ino > 0 and cur_ino != expected_inode:
      return ""
    if int(info.st_size) < offset:
      return ""
    return _transcript_prefix_digest_fd(fd, offset)
  except OSError:
    return ""
  finally:
    try:
      os.close(fd)
    except OSError:
      pass


def _validate_saved_transcript_offset(
    tpath: Path,
    saved_offset: int,
    saved_inode: int = 0,
    saved_digest: str = "",
    failed_out: list[str] | None = None,
) -> int | None:
  """Verifies a saved prior transcript offset still aligns to the same file and a valid line boundary.

  `failed_out` gets "failed" when the file could not be read, which says
  nothing about the offset.
  """
  if saved_offset <= 0:
    return None
  try:
    fd, info = _open_transcript_nofollow(tpath)
  except (OSError, ValueError):
    if failed_out is not None:
      failed_out.append("failed")
    return None
  try:
    cur_ino = int(info.st_ino)
    if saved_inode > 0 and cur_ino > 0 and cur_ino != saved_inode:
      return None
    file_size = int(info.st_size)
    if file_size < saved_offset:
      return None
    os.lseek(fd, saved_offset - 1, os.SEEK_SET)
    if os.read(fd, 1) != b"\n":
      return None
    if file_size > saved_offset:
      remaining = min(4096, file_size - saved_offset)
      first_non_ws = b""
      while remaining > 0:
        chunk = os.read(fd, min(1024, remaining))
        if not chunk:
          break
        remaining -= len(chunk)
        stripped = chunk.lstrip(b" \t\r\n")
        if stripped:
          first_non_ws = stripped[:1]
          break
      if first_non_ws and first_non_ws != b"{":
        return None
    if saved_digest and saved_digest.startswith(("v2:", "v2s:")):
      cur_digest = _transcript_prefix_digest_fd(fd, saved_offset)
      if not cur_digest or cur_digest != saved_digest:
        return None
    return cur_ino
  except OSError:
    if failed_out is not None:
      failed_out.append("failed")
    return None
  finally:
    try:
      os.close(fd)
    except OSError:
      pass


def _save_prior_transcript_offset(
    state: dict[str, Any],
    path_hash_val: str,
    offset: int,
    *,
    inode: int = 0,
    digest: str = "",
    state_mod: Any,
) -> None:
  if not path_hash_val or not state_mod._is_hex_hash(path_hash_val) or offset <= 0:
    return
  prior = state.get("prior_transcript_offsets")
  out = dict(prior) if isinstance(prior, dict) else {}
  out.pop(path_hash_val, None)
  valid_digest = (
      digest
      if isinstance(digest, str) and state_mod._is_valid_prefix_digest(digest)
      else ""
  )
  if inode > 0 or valid_digest:
    entry: dict[str, int | str] = {"o": int(offset)}
    if inode > 0:
      entry["i"] = int(inode)
    if valid_digest:
      entry["d"] = valid_digest
    out[path_hash_val] = entry
  else:
    out[path_hash_val] = int(offset)
  max_entries = int(getattr(state_mod, "_MAX_PRIOR_TRANSCRIPT_OFFSETS", 16))
  if len(out) > max_entries:
    keys = list(out.keys())[-max_entries:]
    out = {k: out[k] for k in keys}
  state["prior_transcript_offsets"] = out


def _has_unemitted_planner_step(
    steps: list[dict[str, Any]] | None,
    emitted_planner_steps_set: set[int],
    *,
    state_mod: Any,
) -> bool:
  if not steps:
    return False
  for s in steps:
    if str(s.get("type") or "").upper() != "PLANNER_RESPONSE":
      continue
    s_idx = state_mod._sanitize_step_index(s.get("step_index"))
    if s_idx is None or s_idx not in emitted_planner_steps_set:
      return True
  return False


def _matches_consumed_transcript_step_in_memory(
    transcript_path: str,
    consumed_offset: int,
    target_step_indices: set[int],
    *,
    model_output: str,
    model_thinking: str,
    cur_telemetry: Mapping[str, Any],
    fallback_model: str,
    sanitize_mod: Any,
    transcript_mod: Any,
) -> set[int]:
  """Returns step indices in [0, consumed_offset) matching `(model_output, model_thinking)` in memory.

  Reads only the already-consumed prefix of `transcript_path` (bounded to
  <= 8 MiB) via `iter_transcript_steps` (`O_NOFOLLOW`) and compares full
  content signatures ephemerally in memory without persisting raw text or
  content hashes to disk.
  """
  if (
      not transcript_path
      or consumed_offset <= 0
      or consumed_offset > _MAX_FULL_PREFIX_DIGEST_BYTES
      or not target_step_indices
  ):
    return set()
  tpath = Path(transcript_path)
  if not os.path.lexists(tpath):
    return set()
  prefix_steps: list[dict[str, Any]] = []
  cur_off = 0
  while cur_off < consumed_offset:
    try:
      chunk_steps, new_off, _ = transcript_mod.iter_transcript_steps(
          tpath,
          offset=cur_off,
          max_bytes=min(262_144, consumed_offset - cur_off),
          prev_inode=None,
      )
    except Exception:
      return set()
    if chunk_steps:
      prefix_steps.extend(chunk_steps)
    if new_off <= cur_off:
      break
    cur_off = new_off
  if not prefix_steps:
    return set()
  mem_full, mem_out = _content_sigs(
      model_output,
      model_thinking,
      privacy_mode="full",
      sanitize_mod=sanitize_mod,
  )
  matched: set[int] = set()
  for step in prefix_steps:
    if str(step.get("type") or "").upper() != "PLANNER_RESPONSE":
      continue
    s_idx = step.get("step_index")
    if (
        not isinstance(s_idx, int)
        or isinstance(s_idx, bool)
        or s_idx not in target_step_indices
    ):
      continue
    p_tel = _extract_call_telemetry(step, fallback_model=fallback_model)
    if not _telemetry_compatible(p_tel, cur_telemetry):
      continue
    step_content = str(step.get("content") or "")
    step_thinking = str(step.get("thinking") or "")
    if not model_output and not model_thinking:
      if not step_content and not step_thinking:
        matched.add(s_idx)
      continue
    p_full, p_out = _content_sigs(
        step_content,
        step_thinking,
        privacy_mode="full",
        sanitize_mod=sanitize_mod,
    )
    if p_full == mem_full or (not model_thinking and p_out == mem_out):
      matched.add(s_idx)
  return matched


# Steps that may follow a turn's request before its first model call.
_STEPS_AFTER_REQUEST = frozenset(
    {"SYSTEM_MESSAGE", "CHECKPOINT", "EPHEMERAL_MESSAGE"}
)


def _is_request_step(
    step: Mapping[str, Any], until: str, *, transcript_mod: Any
) -> bool:
  """Whether ``step`` is the request ``until`` is the hash of, or any if empty."""
  return str(step.get("type") or "").upper() == "USER_INPUT" and (
      not until
      or transcript_mod.user_input_hash(str(step.get("content") or "")) == until
  )


def _prefix_ends_with_request(
    fd: int, end: int, until: str, held_size: int, *, transcript_mod: Any
) -> bool:
  """Whether the steps before ``end`` end with the request of the turn starting.

  Only steps no model call writes may follow it (see _STEPS_AFTER_REQUEST),
  and it must be written past ``held_size``, how large the transcript was
  when a held turn last named it: one before that is that turn's own, even
  when both say the same.
  """
  start = max(0, end - int(transcript_mod._MAX_SINGLE_LINE_BYTES))
  os.lseek(fd, start, os.SEEK_SET)
  data = _read_exact_fd(fd, end - start)
  if data is None:
    return False
  line_end = len(data)
  while line_end > 0:
    line_start = data.rfind(b"\n", 0, line_end - 1) + 1
    if start + line_start < held_size or (start and not line_start):
      return False
    line = data[line_start:line_end].strip()
    line_end = line_start
    if not line:
      continue
    try:
      step = json.loads(line.decode("utf-8", errors="replace"))
    except (ValueError, RecursionError):
      return False
    if not isinstance(step, dict):
      return False
    if str(step.get("type") or "").upper() not in _STEPS_AFTER_REQUEST:
      return _is_request_step(step, until, transcript_mod=transcript_mod)
  return False


def _transcript_ends_with_request(
    transcript_path: str,
    request_hash: str,
    *,
    transcript_mod: Any,
    held_size: int = 0,
) -> bool:
  """Whether the request of a turn is the last thing in its transcript yet.

  With ``held_size``, only one written past it (see _prefix_ends_with_request).
  """
  try:
    fd, info = _open_transcript_nofollow(transcript_path)
  except (OSError, ValueError):
    return False
  try:
    return _prefix_ends_with_request(
        fd,
        int(info.st_size),
        request_hash,
        held_size,
        transcript_mod=transcript_mod,
    )
  except OSError:
    return False
  finally:
    try:
      os.close(fd)
    except OSError:
      pass


# The most read of a transcript to tell whether a request a held turn had yet
# to write is written by now (see _request_written_since).
_MAX_REQUEST_SCAN_BYTES = 16 * 1024 * 1024


def _request_written_since(
    transcript_path: str,
    start: int,
    end: int,
    until: str,
    *,
    transcript_mod: Any,
) -> bool:
  """Whether _requests_since finds any."""
  return bool(
      _requests_since(
          transcript_path, start, end, until, transcript_mod=transcript_mod
      )
  )


def _requests_since(
    transcript_path: str,
    start: int,
    end: int,
    until: str,
    *,
    transcript_mod: Any,
    passed: bool = False,
) -> int:
  """How many times a transcript got a request between two sizes it had.

  The request ``until`` is the hash of, or any if empty, in a line that ends
  past ``start`` and by ``end``: one begun before ``start`` was not written
  yet then. What else grew the transcript tells nothing (see
  state.note_held_request). With ``passed``, only those that a step of a model
  call, or another request, follows by then: the last request there may be
  that of a turn that starts. Zero when it cannot be read, is smaller than
  ``end`` now, as then it is another file, or holds more than
  _MAX_REQUEST_SCAN_BYTES between the two, so the request stays noted.
  """
  if end <= start or end - start > _MAX_REQUEST_SCAN_BYTES:
    return 0
  try:
    fd, info = _open_transcript_nofollow(transcript_path)
  except (OSError, ValueError):
    return 0
  try:
    if int(info.st_size) < end:
      return 0
    # Back to the start of the line that ``start`` falls in.
    begin = start
    limit = max(0, start - int(transcript_mod._MAX_SINGLE_LINE_BYTES))
    while begin > limit:
      back = max(limit, begin - _PREFIX_DIGEST_CHUNK_SIZE)
      os.lseek(fd, back, os.SEEK_SET)
      chunk = _read_exact_fd(fd, begin - back)
      if chunk is None:
        return 0
      newline = chunk.rfind(b"\n")
      if newline >= 0:
        begin = back + newline + 1
        break
      begin = back
    else:
      if begin > 0:
        return 0
    os.lseek(fd, begin, os.SEEK_SET)
    data = _read_exact_fd(fd, end - begin)
  except OSError:
    return 0
  finally:
    try:
      os.close(fd)
    except OSError:
      pass
  if data is None:
    return 0
  # Those that count, and the last one while nothing that follows it does.
  found = last = 0
  # Only lines that end by then; the last may still be written.
  for line in data[: data.rfind(b"\n") + 1].split(b"\n"):
    # No step but one that names its type so can be a request.
    if not last and b"user_input" not in line.lower():
      continue
    try:
      step = json.loads(line.decode("utf-8", errors="replace"))
    except (ValueError, RecursionError):
      continue
    if not isinstance(step, dict):
      continue
    if str(step.get("type") or "").upper() not in _STEPS_AFTER_REQUEST:
      found += last
      last = 0
    if _is_request_step(step, until, transcript_mod=transcript_mod):
      last = 1
  return found if passed else found + last


def _held_request_passed(
    transcript_path: str,
    held_size: int,
    size: int,
    request_hash: str,
    held_request: str,
    *,
    state_mod: Any,
    transcript_mod: Any,
) -> bool:
  """Whether a held turn wrote its request, for a turn that may ask the same.

  ``request_hash`` is empty for a request that is not known, and
  ``held_request`` what is noted of that of the held turn (see
  state.held_turns). What else grew the transcript from ``held_size``, how
  large the held turn left it, to ``size`` does not tell, only that request
  does, once for each turn held that may have asked it. Where it is the last
  one there, it may as well be that of the turn that starts, so more has to
  follow it, unless its text tells it is of that turn: no held turn known was
  asked that. Only the last _MAX_REQUEST_SCAN_BYTES are looked in.
  """
  turns = state_mod.held_turns(held_request)

  def _blocks(ask: str, turn: str) -> bool:
    return not state_mod.has_waited(turn) and (
        not request_hash or ask in ("", request_hash)
    )

  known = any(_blocks(*held) for held in turns)
  left = state_mod.turns_left(
      turns if known else [("", "")],
      lambda ask: _requests_since(
          transcript_path,
          max(held_size, size - _MAX_REQUEST_SCAN_BYTES),
          size,
          ask,
          transcript_mod=transcript_mod,
          passed=known or not request_hash,
      ),
  )
  return not any(_blocks(*held) for held in left)


def _hold_until_request(
    state: dict[str, Any],
    path_hash_val: str,
    until: str,
    *,
    state_mod: Any,
    was_empty: bool = False,
    begun_line: int | None = None,
) -> bool:
  """Drops the steps of a transcript up to a request (see _tail_transcript_into_state).

  ``until`` is the hash of that request, or empty for any. A transcript that
  ``was_empty`` when the turn started is read from its start for it, also when
  it is listed to be skipped then. ``begun_line`` is where a line starts that
  a held turn had begun to write, so it is not that request. Past the most
  kept, those whose request was read are forgotten first; returns whether
  one still waited for was.
  """
  raw = state.get("held_until_request")
  waiting = dict(raw) if isinstance(raw, dict) else {}
  waiting.pop(path_hash_val, None)
  keep = int(state_mod._MAX_HELD_TRANSCRIPTS) - 1
  done = [key for key, item in waiting.items() if "e" in item]
  for key in done[: max(0, len(waiting) - keep)]:
    del waiting[key]
  lost = len(waiting) > keep
  for key in list(waiting)[: max(0, len(waiting) - keep)]:
    del waiting[key]
  item: dict[str, Any] = {"h": until}
  if was_empty:
    item["a"] = True
  if begun_line is not None:
    item["p"] = begun_line
  waiting[path_hash_val] = item
  state["held_until_request"] = waiting
  return lost


def _waiting_item(
    state: Mapping[str, Any], path_hash_val: str
) -> Mapping[str, Any]:
  """What a transcript waits for (see _hold_until_request); empty for nothing."""
  waiting = state.get("held_until_request")
  item = waiting.get(path_hash_val) if isinstance(waiting, dict) else None
  return item if isinstance(item, dict) else {}


def _next_line_start(tpath: Path, offset: int) -> int | None:
  """Where the line after the one at ``offset`` starts; None while that is unended."""
  try:
    fd, _info = _open_transcript_nofollow(tpath)
  except (OSError, ValueError):
    return None
  try:
    os.lseek(fd, offset, os.SEEK_SET)
    while True:
      chunk = os.read(fd, _PREFIX_DIGEST_CHUNK_SIZE)
      if not chunk:
        return None
      newline = chunk.find(b"\n")
      if newline >= 0:
        return offset + newline + 1
      offset += len(chunk)
  except OSError:
    return None
  finally:
    try:
      os.close(fd)
    except OSError:
      pass


def _put_back_past_request(
    state: dict[str, Any], path_hash_val: str, offset: int
) -> None:
  """Keeps the steps from ``offset`` on, where a cursor is put back to.

  They come after a step the same read returned, so after the request a
  transcript was held until: none is a held turn's when it is read again (see
  _drop_steps_before_request).
  """
  waiting = state.get("held_until_request")
  item = waiting.get(path_hash_val) if isinstance(waiting, dict) else None
  if isinstance(item, dict) and int(item.get("e") or 0) > offset:
    state["held_until_request"] = {
        **waiting,
        path_hash_val: {**item, "e": offset},
    }


def _skip_unverified_transcript_prefix(
    state: dict[str, Any],
    transcript_path: str,
    *,
    state_mod: Any,
    transcript_mod: Any,
    skip_digest: bool,
    request_hash: str | None = None,
    held_size: int = 0,
    may_be_missing: bool = False,
    held_request: str | None = None,
) -> bool:
  """Moves the transcript cursor past every complete line the file holds now.

  For a conversation that was held while a policy it needed could not be read
  or was off (see state.mark_transcript_held): its steps may have run under
  limits nothing kept, so none of them is read. The held turn may write more
  of them, or end a last line still being written, even once the next turn
  has started. So what is read next is dropped up to the request of the turn
  that starts, unless the lines skipped already end with it. That is the one
  ``request_hash`` is the hash of (see _prefix_ends_with_request for
  ``held_size``). It is any request when that is empty, or None, as for an
  event that starts no turn; no last line may be left to be written then, as
  it may be a request of the held turn. A transcript that is empty when a turn
  starts, or, with ``may_be_missing``, not there yet, is read from its start
  for that request once something is written to it. Returns False, leaving
  ``state`` as it was, when the transcript is not a regular file that can be
  read, or holds data but no complete line yet. So it does when the held turn
  may still write the same request there (see state.may_be_held_request for
  ``held_request``), as its steps would then be read as those of this turn (see
  _held_request_passed).
  """
  fd = -1
  inode = size = end = 0
  try:
    fd, info = _open_transcript_nofollow(transcript_path)
    inode = int(info.st_ino)
    size = int(info.st_size)
  except FileNotFoundError:
    if not may_be_missing or request_hash is None:
      return False
  except (OSError, ValueError):
    return False
  try:
    if state_mod.may_be_held_request(request_hash, held_request) and not (
        _held_request_passed(
            transcript_path,
            held_size,
            size,
            request_hash or "",
            held_request or "",
            state_mod=state_mod,
            transcript_mod=transcript_mod,
        )
    ):
      return False
    pos = size
    while pos > 0:
      start = max(0, pos - _PREFIX_DIGEST_CHUNK_SIZE)
      os.lseek(fd, start, os.SEEK_SET)
      chunk = _read_exact_fd(fd, pos - start)
      if chunk is None:
        return False
      newline = chunk.rfind(b"\n")
      if newline >= 0:
        end = start + newline + 1
        break
      pos = start
    if size > 0 and end == 0:
      return False
    digest = (
        "" if skip_digest or end == 0 else _transcript_prefix_digest_fd(fd, end)
    )
    if end > 0 and not skip_digest and not digest:
      return False
    request_read = bool(
        request_hash is not None
        and end > 0
        and _prefix_ends_with_request(
            fd, end, request_hash, held_size, transcript_mod=transcript_mod
        )
    )
    if not request_read and not request_hash and size > end:
      return False
  except OSError:
    return False
  finally:
    if fd >= 0:
      try:
        os.close(fd)
      except OSError:
        pass
  cur_hash = state_mod.path_hash(transcript_path)
  state["transcript_path"] = transcript_path
  state["transcript_path_hash"] = cur_hash
  state["transcript_offset"] = end
  state["transcript_inode"] = inode
  state["transcript_prefix_digest"] = digest
  waiting = state.get("held_until_request")
  if request_read:
    if isinstance(waiting, dict):
      waiting.pop(cur_hash, None)
  elif _hold_until_request(
      state,
      cur_hash,
      request_hash or "",
      state_mod=state_mod,
      was_empty=size == 0 and request_hash is not None,
      begun_line=end if end < size and end < held_size else None,
  ):
    _skip_held_transcripts(state, (), True, state_mod=state_mod)
  return True


def _drop_steps_before_request(
    state: dict[str, Any],
    path_hash_val: str,
    steps: list[dict[str, Any]],
    read_from: int,
    read_to: int,
    request_hash: str | None,
    *,
    state_mod: Any,
    transcript_mod: Any,
) -> list[dict[str, Any]]:
  """The steps just read that the turn a transcript is held until did write.

  ``steps`` were read from ``read_from`` to ``read_to``. While the transcript
  waits for a request (see _hold_until_request), the steps before it are a
  held turn's and are dropped, and the transcript is from then on read only
  from where it ends whenever it would be read from its start. A turn that
  starts meanwhile, for the request ``request_hash`` is the hash of, waits for
  its own instead, but not for one the held turn may have been asked as well.
  An event that reads ahead may put its cursor back, so where the read that
  found the request ended is kept, for the same steps to be dropped when they
  are read again.
  """
  waiting = state.get("held_until_request")
  item = waiting.get(path_hash_val) if isinstance(waiting, dict) else None
  if not isinstance(item, dict):
    return steps
  if "e" in item and read_from >= int(item["e"]):
    return steps
  wanted = [str(item.get("h") or "")]
  held_requests = state.get("skip_transcript_requests") or {}
  if (
      request_hash is not None
      and "e" not in item
      and wanted[0]
      and not state_mod.may_be_held_request(
          request_hash, held_requests.get(path_hash_val)
      )
  ):
    wanted.append(request_hash)
  found = next(
      (
          idx
          for idx, step in enumerate(steps)
          if any(
              _is_request_step(step, until, transcript_mod=transcript_mod)
              for until in wanted
          )
      ),
      None,
  )
  rest = {key: value for key, value in waiting.items() if key != path_hash_val}
  if found == 0 and "a" not in item and "p" not in item:
    # No step of the held turn is left to read before it.
    state["held_until_request"] = rest
    return steps
  updated = dict(item)
  if found is not None:
    updated["h"] = next(
        until
        for until in wanted
        if _is_request_step(steps[found], until, transcript_mod=transcript_mod)
    )
    updated["e"] = max(read_to, int(item.get("e") or 0))
    # Another file may take its place from now on.
    updated.pop("a", None)
    # What the held turn wrote is passed over.
    state["skip_transcript_requests"] = {
        h: asked for h, asked in held_requests.items() if h != path_hash_val
    }
  else:
    updated["h"] = wanted[-1]
  state["held_until_request"] = {**rest, path_hash_val: updated}
  if steps:
    _skip_held_transcripts(state, (path_hash_val,), False, state_mod=state_mod)
  return steps[found:] if found is not None else []


def _hold_transcript(
    state: dict[str, Any], held_hash: str, *, state_mod: Any
) -> bool:
  """Lists a transcript as holding steps that keep their limits until read.

  Past the most kept, the oldest is dropped and the loss recorded, so the
  conversation stays restricted for good. Returns whether ``state`` changed.
  """
  raw = state.get("held_transcript_hashes")
  held = list(raw) if isinstance(raw, list) else []
  if held_hash in held:
    return False
  held.append(held_hash)
  keep = int(state_mod._MAX_HELD_TRANSCRIPTS)
  if len(held) > keep:
    del held[: len(held) - keep]
    state["held_transcript_hashes_overflowed"] = True
  state["held_transcript_hashes"] = held
  return True


def _saved_prior_offset(entry: Any, *, state_mod: Any) -> tuple[int, int, str]:
  """The offset, inode, and digest a ``prior_transcript_offsets`` entry holds.

  0 or empty for each it does not (see _save_prior_transcript_offset).
  """
  if isinstance(entry, int) and not isinstance(entry, bool):
    return entry, 0, ""
  if not isinstance(entry, dict):
    return 0, 0, ""
  offset, inode, digest = entry.get("o"), entry.get("i", 0), entry.get("d", "")
  return (
      offset if isinstance(offset, int) and not isinstance(offset, bool) else 0,
      inode if isinstance(inode, int) and not isinstance(inode, bool) else 0,
      (
          digest
          if isinstance(digest, str)
          and state_mod._is_valid_prefix_digest(digest)
          else ""
      ),
  )


_MAX_PRIOR_TRANSCRIPT_SCAN = 4096


def _prior_transcripts_read_to_end(
    state: Mapping[str, Any], *, state_mod: Any
) -> set[str]:
  """The transcripts the conversation left that hold no step not read yet.

  A conversation that moved to another transcript keeps where it left each
  one, also when it had read it to its end. One is read to its end while it is
  still the file that was read and ends where it was left. Only the hash of
  its path is kept, so it is looked for in the directory of the transcript
  read last; one not found there, or that cannot be checked, may hold more.
  """
  prior = state.get("prior_transcript_offsets")
  beside = str(state.get("transcript_path") or "")
  done: set[str] = set()
  if not isinstance(prior, dict) or not prior or not beside:
    return done
  # The hash is of the path as an event names it.
  prefix = beside[: len(beside) - len(os.path.basename(beside))]
  try:
    with os.scandir(prefix or os.curdir) as entries:
      for entry in itertools.islice(entries, _MAX_PRIOR_TRANSCRIPT_SCAN):
        path = prefix + entry.name
        path_hash_val = state_mod.path_hash(path)
        if path_hash_val not in prior:
          continue
        offset, inode, digest = _saved_prior_offset(
            prior[path_hash_val], state_mod=state_mod
        )
        info = os.lstat(path)
        if (
            offset > 0
            and inode > 0
            and info.st_size == offset
            and int(info.st_ino) == inode
            and _validate_saved_transcript_offset(
                Path(path), offset, saved_inode=inode, saved_digest=digest
            )
            is not None
        ):
          done.add(path_hash_val)
  except (OSError, ValueError):
    pass
  return done


def _hold_unread_transcripts(
    state: dict[str, Any], transcript_path: str, *, state_mod: Any
) -> bool:
  """Lists each transcript that may hold steps not read yet as held.

  Those are each transcript the conversation left before it was read to its
  end, the one read last, and the one ``transcript_path`` names, so steps
  left in any of them keep their limits until it is read to its end (see
  _held_transcript_drained). One left at its end is listed too, as more may be
  written to it, but not when that would list more than are kept. Returns
  whether ``state`` changed.
  """
  prior = state.get("prior_transcript_offsets")
  unread = list(prior) if isinstance(prior, dict) else []
  unread.append(str(state.get("transcript_path_hash") or ""))
  if transcript_path:
    unread.append(state_mod.path_hash(transcript_path))
  changed = False
  raw = state.get("held_transcript_hashes")
  held = list(raw) if isinstance(raw, list) else []
  if len({*held, *unread}) > int(state_mod._MAX_HELD_TRANSCRIPTS):
    done = _prior_transcripts_read_to_end(state, state_mod=state_mod)
    if done:
      unread = [h for h in unread if h not in done]
      state["held_transcript_hashes"] = [h for h in held if h not in done]
      changed = True
  for held_hash in dict.fromkeys(unread):
    if state_mod._is_hex_hash(held_hash) and _hold_transcript(
        state, held_hash, state_mod=state_mod
    ):
      changed = True
  return changed


def _held_transcript_drained(state: dict[str, Any], *, state_mod: Any) -> bool:
  """Takes the transcript just read to its end off the held list.

  So is each the conversation left once it had read it to its end, unless it
  has grown since or that cannot be told (see _prior_transcripts_read_to_end).
  Returns whether no transcript that holds steps waiting for limits is left,
  and none was lost track of.
  """
  raw = state.get("held_transcript_hashes")
  read = state.get("transcript_path_hash")
  held = [h for h in raw if h != read] if isinstance(raw, list) else []
  if held:
    done = _prior_transcripts_read_to_end(state, state_mod=state_mod)
    held = [h for h in held if h not in done]
  if held:
    state["held_transcript_hashes"] = held
  else:
    state.pop("held_transcript_hashes", None)
  return not held and state.get("held_transcript_hashes_overflowed") is not True


def _skip_held_transcripts(
    state: dict[str, Any],
    hashes: Sequence[str],
    lost: bool,
    *,
    state_mod: Any,
    sizes: Mapping[str, int] | None = None,
    requests: Mapping[str, str] | None = None,
) -> bool:
  """Lists transcripts a held turn ran in, to be read only from where they end.

  Each of ``hashes``, from a held marker (see state.mark_transcript_held), is
  from then on read only from where it ends whenever it would be read from
  its start (see _tail_transcript_into_state). ``sizes`` holds how large each
  was when that turn last named it, where that is known, 0 for an empty one,
  and ``requests`` what that turn was asked (see state.note_held_request).
  When the marker lost track of one, or more are listed than kept, the
  conversation stays dry-run metadata_only for good. Returns whether it does.
  """
  raw = state.get("skip_transcript_hashes")
  skip = list(raw) if isinstance(raw, list) else []
  for held_hash in hashes:
    if held_hash in skip:
      skip.remove(held_hash)
    skip.append(held_hash)
  keep = int(state_mod._MAX_HELD_TRANSCRIPTS)
  lost = bool(lost or len(skip) > keep)
  skip = skip[-keep:]
  if skip:
    state["skip_transcript_hashes"] = skip
  known = state.get("skip_transcript_sizes")
  known = known if isinstance(known, dict) else {}
  if sizes or known:
    # Only of those still listed, as one not kept is known no more. A size
    # told replaces the one known, and none is kept for an empty one, as an
    # older size would count what is written there anew as skipped (see
    # _grown_past_skipped). One told none of, as by a SessionStart, keeps it.
    merged = {**known, **{h: sizes[h] for h in hashes if h in (sizes or {})}}
    state["skip_transcript_sizes"] = {
        h: merged[h] for h in skip if merged.get(h)
    }
  asked = state.get("skip_transcript_requests")
  asked = asked if isinstance(asked, dict) else {}
  if requests or asked:
    asked = state_mod.merge_held_asks(asked, requests or {})
    state["skip_transcript_requests"] = {h: asked[h] for h in skip if h in asked}
  if lost:
    state["held_steps"] = True
    state["held_transcript_hashes_overflowed"] = True
    state["dry_run"] = True
    state["privacy_mode"] = "metadata_only"
  return lost


def _skip_record_tag(record: Any, marker: Any, *, state_mod: Any) -> str:
  """The tag a turn start that skipped a held turn keeps, and the record takes.

  ``record`` and ``marker`` are the skip record and the held marker as read
  (see state.read_skip_record); the record then holds what both list (see
  _remove_skipped_marker). A state that keeps a tag skipped what was written
  with it, and nothing written since, so that of one of them is kept only
  where the other adds nothing: when there is no other, or both were written
  with it. Else the tag is new, and a state that skipped only one of them
  skips again when its next turn starts.
  """
  if marker is None:
    tag = record[2] if record is not None else ""
  elif record is None or record[2] == marker[2]:
    tag = marker[2]
  else:
    tag = ""
  return tag or state_mod.new_held_marker_tag()


def _hash_read_last(state: Mapping[str, Any], *, state_mod: Any) -> str:
  """The hash of the transcript ``state`` read last, empty for none.

  Also of one a state saved before hashes were kept names by its path alone.
  """
  path = str(state.get("transcript_path") or "")
  return str(state.get("transcript_path_hash") or "") or (
      state_mod.path_hash(path) if path else ""
  )


def _grown_past_skipped(
    state: Mapping[str, Any], grown: Mapping[str, int], *, state_mod: Any
) -> bool:
  """Whether a transcript the skip record lists grew past what a state skipped.

  ``grown`` holds the size each grew to while the record kept the tag that
  ``state`` keeps (see state.read_skip_record_with_grown). The state skipped
  each only as far as it was when a turn started there. It may have read on
  since in the one it reads now, but that counts only while it is still the
  file it read. What was written past both may be of the held turn, so the
  state waits for its next turn start, which skips it, as a state that did not
  skip the record does. Where it read other transcripts to is not counted, so
  it waits for those too.
  """
  if not grown:
    return False
  raw = state.get("skip_transcript_sizes")
  skipped = raw if isinstance(raw, Mapping) else {}
  path = str(state.get("transcript_path") or "")
  current = str(state.get("transcript_path_hash") or "") or (
      state_mod.path_hash(path) if path else ""
  )
  for held_hash, size in grown.items():
    known = int(skipped.get(held_hash) or 0)
    if size > known and path and held_hash == current:
      offset = int(state.get("transcript_offset") or 0)
      if size <= offset and (
          _validate_saved_transcript_offset(
              Path(path),
              offset,
              saved_inode=int(state.get("transcript_inode") or 0),
              saved_digest=str(state.get("transcript_prefix_digest") or ""),
          )
          is not None
      ):
        known = offset
    if size > known:
      return True
  return False


def _skip_held_turn(
    state: dict[str, Any],
    transcript_path: str,
    hashes: Sequence[str],
    lost: bool,
    sizes: Mapping[str, int],
    requests: Mapping[str, str],
    request_hash: str,
    *,
    skip_digest: bool,
    state_mod: Any,
    transcript_mod: Any,
) -> bool | None:
  """Skips, as the next turn starts, what a turn that may not be sent left.

  ``hashes`` lists the transcripts that turn named, ``lost`` tells whether one
  was lost track of, ``sizes`` holds how large each was then, and ``requests``
  what that turn was asked (see state.note_held_request). Everything
  the transcript the new turn names holds by then is skipped, and what is
  still written to it before the request ``request_hash`` is the hash of. Each
  listed is from then on read only from where it ends whenever it is read from
  its start, and where one was left is forgotten, and so is the request an
  earlier turn waits for in it: that turn may have found it empty, so it would
  be read from its start, with the steps of the turn skipped here. When no
  transcript is listed, that turn left its steps in the one read last. One
  that is not there yet holds nothing, unless that turn was seen to write to
  it. A new turn that names none starts only when no transcript is known
  either, but the one read last, which an event of that turn that named
  none lists (see state.mark_transcript_held): then that one, and each one
  named after it, are skipped once read from their start, and read only once
  a turn starts there, until a turn that names one skips a held turn
  (``held_unnamed``). It reads nothing, so it waits where a size of that one
  is known, as one that names it reads from there, or the request noted
  there may be the one it asks (see state.may_be_held_request).

  Returns None, leaving ``state`` as it was, when the transcript cannot be
  read yet; else whether the conversation stays restricted for good (see
  _skip_held_transcripts).
  """
  prev_path = str(state.get("transcript_path") or "")
  prev_hash = str(state.get("transcript_path_hash") or "") or (
      state_mod.path_hash(prev_path) if prev_path else ""
  )
  prev_off = int(state.get("transcript_offset") or 0)
  prev_ino = int(state.get("transcript_inode") or 0)
  prev_dig = str(state.get("transcript_prefix_digest") or "")
  listed = list(hashes)
  if transcript_path:
    if not listed and not lost and prev_hash:
      listed = [prev_hash]
    cur_hash = state_mod.path_hash(transcript_path)
    if not _skip_unverified_transcript_prefix(
        state,
        transcript_path,
        state_mod=state_mod,
        transcript_mod=transcript_mod,
        skip_digest=skip_digest,
        request_hash=request_hash,
        held_size=sizes.get(cur_hash, 0),
        may_be_missing=not sizes.get(cur_hash),
        held_request=requests.get(cur_hash),
    ):
      return None
    state.pop("held_unnamed", None)
    if prev_hash and prev_hash != cur_hash and prev_off > 0 and prev_hash not in listed:
      # Where the transcript read last was left is kept, as when the
      # conversation moves to another (see _tail_transcript_into_state).
      if not skip_digest and not prev_dig and prev_path:
        prev_dig = _compute_transcript_prefix_digest(
            Path(prev_path), prev_off, expected_inode=prev_ino
        )
      _save_prior_transcript_offset(
          state,
          prev_hash,
          prev_off,
          inode=prev_ino,
          digest="" if skip_digest else prev_dig,
          state_mod=state_mod,
      )
  else:
    if (
        lost
        or any(held != prev_hash for held in listed)
        or prev_hash in sizes
        or state_mod.may_be_held_request(request_hash, requests.get(prev_hash))
    ):
      return None
    cur_hash = prev_hash
    if prev_hash:
      listed = [prev_hash]
    state["transcript_offset"] = 0
    state["transcript_inode"] = 0
    state["transcript_prefix_digest"] = ""
    state["held_unnamed"] = True
  prior = state.get("prior_transcript_offsets")
  if isinstance(prior, dict):
    for forgotten in (*listed, cur_hash):
      prior.pop(forgotten, None)
  if transcript_path:
    # A late event that names one belongs to a turn that is over, so it must
    # not end the turn that starts now, nor read the steps left there.
    for left in (*listed, prev_hash):
      _record_prior_transcript_path_hash(state, left, cur_hash)
  waiting = state.get("held_until_request")
  if isinstance(waiting, dict):
    # The one the new turn names waits for the request of that turn by now.
    starts_in = cur_hash if transcript_path else ""
    state["held_until_request"] = {
        h: item
        for h, item in waiting.items()
        if h == starts_in or h not in listed
    }
  return _skip_held_transcripts(
      state, listed, lost, state_mod=state_mod, sizes=sizes, requests=requests
  )


def _tail_transcript_into_state(
    state: dict[str, Any],
    transcript_path: str,
    state_dir: str,
    *,
    state_mod: Any,
    transcript_mod: Any,
    drain_all: bool = False,
    privacy_mode: str = "",
    env: Mapping[str, str] | None = None,
    drained_out: list[bool] | None = None,
    request_hash: str | None = None,
    rereads_left: int = _MAX_REPLACED_REREADS,
    deadline: float | None = None,
    max_drain_bytes: int = 0,
    step_end_offsets_out: list[int] | None = None,
    drain_incomplete_out: list[bool] | None = None,
    stop_offset: int = 0,
    gaps_out: list[str] | None = None,
) -> list[dict[str, Any]]:
  """Reads new transcript steps and moves the saved cursor past them.

  `max_drain_bytes` > 0 ends a drain once that many bytes of lines were read,
  after at least one read; skipped oversized lines do not count. A drain also
  ends once the cursor reaches `stop_offset` > 0. Each returned step's line end
  offset goes to `step_end_offsets_out`, which is left shorter than the steps
  when the file changed under the drain. A drain that stops at a limit (reads,
  time or bytes) with data left after the cursor appends True to
  `drain_incomplete_out`. What the reads left out goes to `gaps_out`, and
  "failed" when a read failed, which can be over by the next hook. Lines
  skipped as oversized get one rate-limited errors.log line. While the state
  has `_tx_hold`, steps of stopped turns are still to be written first, and
  nothing is read.

  ``request_hash`` is given by the event that starts a turn: the hash of the
  request the turn is for, or empty when it carries none (see
  _skip_unverified_transcript_prefix and _drop_steps_before_request). When
  another file takes the place of a transcript a held turn ran in while it is
  read, the steps read before are returned and that file is skipped, at most
  ``rereads_left`` times and until ``deadline``; past that it is left for a
  later event to skip.
  """
  state.pop("_active_cursor_reset", None)
  if not transcript_path or state.get("_tx_hold"):
    return []
  tpath = Path(transcript_path)
  if not os.path.lexists(tpath):
    return []
  eff_pm = privacy_mode or str(state.get("privacy_mode") or "")
  skip_digest = eff_pm == "metadata_only"
  prev_path = str(state.get("transcript_path") or "")
  prev_path_hash = str(state.get("transcript_path_hash") or "")
  cur_path_hash = state_mod.path_hash(transcript_path)
  cur_offset = int(state.get("transcript_offset") or 0)
  cur_inode = int(state.get("transcript_inode") or 0)
  cur_digest = "" if skip_digest else str(state.get("transcript_prefix_digest") or "")
  start_offset = cur_offset
  start_inode = cur_inode
  switched_path = (prev_path and prev_path != transcript_path) or (
      not prev_path and prev_path_hash and prev_path_hash != cur_path_hash
  )
  active_reset = False
  if switched_path:
    leave_hash = prev_path_hash or (
        state_mod.path_hash(prev_path) if prev_path else ""
    )
    if leave_hash and leave_hash != cur_path_hash and cur_offset > 0:
      save_digest = ""
      if not skip_digest:
        save_digest = cur_digest
        if not save_digest and prev_path:
          save_digest = _compute_transcript_prefix_digest(
              Path(prev_path), cur_offset, expected_inode=cur_inode
          )
      _save_prior_transcript_offset(
          state,
          leave_hash,
          cur_offset,
          inode=cur_inode,
          digest=save_digest,
          state_mod=state_mod,
      )
    cur_offset = 0
    cur_inode = 0
    cur_digest = ""
    prior_offsets = state.get("prior_transcript_offsets")
    if isinstance(prior_offsets, dict) and cur_path_hash in prior_offsets:
      saved_off, saved_ino, saved_dig = _saved_prior_offset(
          prior_offsets.pop(cur_path_hash, None), state_mod=state_mod
      )
      if skip_digest:
        saved_dig = ""
      if saved_off > 0:
        restored_ino = _validate_saved_transcript_offset(
            tpath,
            saved_off,
            saved_inode=saved_ino,
            saved_digest=saved_dig,
        )
        if restored_ino is not None:
          cur_offset = saved_off
          cur_inode = restored_ino
          cur_digest = saved_dig
  else:
    if (
        cur_path_hash
        and isinstance(state.get("prior_transcript_offsets"), dict)
        and cur_path_hash in state["prior_transcript_offsets"]
    ):
      state["prior_transcript_offsets"].pop(cur_path_hash, None)
    if cur_offset > 0:
      validated_ino = _validate_saved_transcript_offset(
          tpath,
          cur_offset,
          saved_inode=cur_inode,
          saved_digest=cur_digest,
          failed_out=gaps_out,
      )
      if validated_ino is None:
        cur_offset = 0
        cur_inode = 0
        cur_digest = ""
        active_reset = True
      elif cur_inode <= 0 and validated_ino > 0:
        cur_inode = validated_ino

  if cur_offset <= 0 and state.get("held_unnamed") is True:
    # A held turn may have run in this transcript, though it named none.
    _skip_held_transcripts(state, (cur_path_hash,), False, state_mod=state_mod)
  skip_listed = cur_path_hash in (state.get("skip_transcript_hashes") or ())
  if (
      cur_offset <= 0
      and skip_listed
      and request_hash is None
      and not _waiting_item(state, cur_path_hash).get("a")
  ):
    # The held turn may still write its request there, which would read as that
    # of a later one. So it is read again only once a turn starts in it, also
    # where a turn that named none skipped the held turn (``held_unnamed``).
    if switched_path:
      # The conversation has not left the one it is in.
      (state.get("prior_transcript_offsets") or {}).pop(leave_hash, None)
    else:
      state["transcript_offset"] = 0
      state["transcript_inode"] = 0
      state["transcript_prefix_digest"] = ""
    held = state.get("held_transcript_hashes")
    if isinstance(held, list) and cur_path_hash in held:
      state["held_transcript_hashes"] = [h for h in held if h != cur_path_hash]
    if active_reset:
      state["_active_cursor_reset"] = True
    if drained_out is not None:
      drained_out.append(False)
    return []
  if (
      cur_offset <= 0
      and skip_listed
      and not _waiting_item(state, cur_path_hash).get("a")
  ):
    # A held turn ran in this transcript (see _skip_held_transcripts), so
    # whatever it holds when read from its start is skipped. It stays listed,
    # so it is never read from its start, but for the request of a turn that
    # started while it was empty (see _hold_until_request).
    sized = state.get("skip_transcript_sizes")
    sized = sized if isinstance(sized, dict) else {}
    held_size = int(sized.get(cur_path_hash, 0))
    now_size = state_mod.transcript_size(transcript_path)
    held_request = (state.get("skip_transcript_requests") or {}).get(
        cur_path_hash
    )
    untold = (
        cur_path_hash not in sized
        and now_size > 0
        and state_mod.may_be_held_request(request_hash, held_request)
    )
    if untold:
      # How large it was when that turn ran there is not known, so all it
      # holds may be of that turn, which may still write the same request:
      # the turn waits, and that request is looked for only past what it
      # holds now, as where that size was known.
      state["skip_transcript_sizes"] = {**sized, cur_path_hash: now_size}
    if untold or not _skip_unverified_transcript_prefix(
        state,
        transcript_path,
        state_mod=state_mod,
        transcript_mod=transcript_mod,
        skip_digest=True,
        request_hash=request_hash,
        # One that is smaller now is no longer the file that turn wrote to.
        held_size=held_size if held_size <= now_size else 0,
        held_request=held_request,
    ):
      if drained_out is not None:
        drained_out.append(False)
      state["transcript_path"] = transcript_path
      state["transcript_path_hash"] = cur_path_hash
      state["transcript_offset"] = 0
      state["transcript_inode"] = 0
      state["transcript_prefix_digest"] = ""
      if active_reset:
        state["_active_cursor_reset"] = True
      return []
    cur_offset = int(state["transcript_offset"])
    cur_inode = int(state["transcript_inode"])
    cur_digest = ""

  max_iters = _STOP_DRAIN_MAX_CHUNKS if drain_all else 1
  if _waiting_item(state, cur_path_hash).get("p") == cur_offset:
    # The held turn began this line, so it is no request of a later one.
    past_line = _next_line_start(tpath, cur_offset)
    if past_line is None:
      max_iters = 0
    else:
      cur_offset = past_line
  read_from = cur_offset
  collected: list[dict[str, Any]] = []
  if deadline is None:
    deadline = time.monotonic() + _STOP_DRAIN_MAX_SECONDS
  gaps: list[str] = []
  skipped: list[dict[str, int]] = []
  drained_bytes = 0
  drain_cut = False
  ends_ok = step_end_offsets_out is not None
  for _ in range(max_iters):
    gaps = [gap for gap in gaps if gap != "unread"]
    iter_skipped: list[dict[str, int]] = []
    iter_ends: list[int] = []
    try:
      steps, new_offset, new_inode = transcript_mod.iter_transcript_steps(
          tpath,
          offset=cur_offset,
          prev_inode=cur_inode or None,
          gaps=gaps,
          skipped_out=iter_skipped,
          step_end_offsets_out=iter_ends,
      )
    except Exception as exc:
      gaps.extend(("unread", "failed"))
      state_mod.append_error_log(
          state_dir,
          f"Transcript tail skipped ({type(exc).__name__}): {exc}",
          env=env,
      )
      break
    if skip_listed and cur_offset > 0 and cur_inode > 0 and new_inode != cur_inode:
      # Another file took its place since it was checked, and was read from its
      # start, so what a held turn left there is skipped again. What was read
      # of the file before it still counts.
      collected = _drop_steps_before_request(
          state,
          cur_path_hash,
          collected,
          read_from,
          cur_offset,
          request_hash,
          state_mod=state_mod,
          transcript_mod=transcript_mod,
      )
      state["transcript_path"] = transcript_path
      state["transcript_path_hash"] = cur_path_hash
      state["transcript_offset"] = 0
      state["transcript_inode"] = 0
      state["transcript_prefix_digest"] = ""
      if step_end_offsets_out is not None:
        # No offset of the file before means anything for the one read now.
        step_end_offsets_out.clear()
        if collected:
          step_end_offsets_out = None
      if skipped and state_dir:
        _warn_oversized_lines(
            state,
            skipped,
            cur_path_hash,
            state_dir,
            state_mod=state_mod,
            env=env,
        )
      if rereads_left > 0 and time.monotonic() < deadline:
        collected += _tail_transcript_into_state(
            state,
            transcript_path,
            state_dir,
            state_mod=state_mod,
            transcript_mod=transcript_mod,
            drain_all=drain_all,
            privacy_mode=privacy_mode,
            env=env,
            drained_out=drained_out,
            request_hash=request_hash,
            rereads_left=rereads_left - 1,
            deadline=deadline,
            max_drain_bytes=max_drain_bytes,
            step_end_offsets_out=step_end_offsets_out,
            drain_incomplete_out=drain_incomplete_out,
            gaps_out=gaps_out,
        )
      elif drained_out is not None:
        drained_out.append(False)
      if gaps_out is not None:
        gaps_out.extend(gaps)
      if gaps and isinstance(state.get("llm_timing"), dict):
        # As after the loop: a read left out a part of a file.
        state["llm_timing"]["gap"] = True
      state["_active_cursor_reset"] = True
      return collected
    if ends_ok and step_end_offsets_out is not None:
      # Offsets from before a file swap or a restart from 0 mean nothing for
      # the file read now: stop giving any, so a caller cannot rewind to them.
      restarted = (
          new_inode != cur_inode
          or new_offset < cur_offset
          or (bool(iter_ends) and iter_ends[0] <= cur_offset)
      )
      if (collected and restarted) or len(iter_ends) != len(steps):
        ends_ok = False
        step_end_offsets_out.clear()
      else:
        step_end_offsets_out.extend(iter_ends)
    collected.extend(steps)
    skipped.extend(iter_skipped)
    progressed = (new_offset != cur_offset) or (new_inode != cur_inode)
    if not iter_skipped:
      drained_bytes += max(0, new_offset - cur_offset)
    cur_offset = new_offset
    cur_inode = new_inode
    if not drain_all or not progressed:
      break
    if 0 < stop_offset <= cur_offset:
      break
    if time.monotonic() >= deadline or (
        max_drain_bytes > 0 and drained_bytes >= max_drain_bytes
    ):
      drain_cut = "unread" in gaps
      break
  else:
    # Only a drain gets here: it used up its reads.
    drain_cut = "unread" in gaps
  if gaps_out is not None:
    gaps_out.extend(gaps)
  if drain_cut and drain_incomplete_out is not None:
    drain_incomplete_out.append(True)
  if gaps and isinstance(state.get("llm_timing"), dict):
    state["llm_timing"]["gap"] = True
  if skipped and state_dir:
    _warn_oversized_lines(
        state, skipped, cur_path_hash, state_dir, state_mod=state_mod, env=env
    )
  read_steps = len(collected)
  collected = _drop_steps_before_request(
      state,
      cur_path_hash,
      collected,
      read_from,
      cur_offset,
      request_hash,
      state_mod=state_mod,
      transcript_mod=transcript_mod,
  )
  if ends_ok and step_end_offsets_out is not None:
    # The steps dropped are the first ones read.
    del step_end_offsets_out[: read_steps - len(collected)]
  if drained_out is not None:
    # Whether every complete step in the file is read now.
    try:
      tail_st = os.lstat(tpath)
      drained_out.append(
          stat.S_ISREG(tail_st.st_mode)
          and tail_st.st_size <= cur_offset
          and (not cur_inode or tail_st.st_ino == cur_inode)
      )
    except OSError:
      drained_out.append(False)

  if skip_digest or cur_offset <= 0:
    cur_digest = ""
  elif (
      switched_path
      or active_reset
      or cur_offset != start_offset
      or cur_inode != start_inode
      or not cur_digest.startswith(("v2:", "v2s:"))
  ):
    cur_digest = _compute_transcript_prefix_digest(
        tpath, cur_offset, expected_inode=cur_inode
    )

  state["transcript_path"] = transcript_path
  state["transcript_path_hash"] = cur_path_hash
  state["transcript_offset"] = cur_offset
  state["transcript_inode"] = cur_inode
  state["transcript_prefix_digest"] = cur_digest
  if active_reset:
    state["_active_cursor_reset"] = True
  return collected


def _warn_oversized_lines(
    state: dict[str, Any],
    skipped: list[dict[str, int]],
    path_hash_val: str,
    state_dir: str,
    *,
    state_mod: Any,
    env: Mapping[str, str] | None = None,
) -> None:
  """Logs one line for transcript lines skipped as oversized, rate-limited.

  The line holds only counts, offsets, sizes, the inode and a short path hash:
  never line content or a path. Lines already reported (the same inode, at or
  before the last reported offset) are not counted again, and within the
  cooldown new ones are only counted, into the next line's `suppressed`.
  """
  prev = state.get("oversized_line_warn")
  prev = prev if isinstance(prev, dict) else {}
  prev_i = _non_negative_int(prev.get("i"))
  prev_o = _non_negative_int(prev.get("o"))
  prev_n = _non_negative_int(prev.get("n"))
  raw_t = prev.get("t")
  prev_t = (
      float(raw_t)
      if isinstance(raw_t, (int, float)) and not isinstance(raw_t, bool)
      else 0.0
  )
  fresh = [
      s for s in skipped if not (s["inode"] == prev_i and s["offset"] <= prev_o)
  ]
  if not fresh:
    return
  ino = int(fresh[-1]["inode"])
  last_off = int(fresh[-1]["offset"])
  now = time.time()
  if prev_t > 0 and 0 <= now - prev_t < _OVERSIZED_WARN_COOLDOWN_S:
    state["oversized_line_warn"] = {
        "i": ino,
        "o": max(prev_o, last_off) if ino == prev_i else last_off,
        "t": prev_t,
        "n": min(state_mod._MAX_INT64, prev_n + len(fresh)),
    }
    return
  msg = (
      f"Skipped {len(fresh)} oversized transcript line(s) "
      f"(> {int(fresh[0]['limit'])} bytes; tx={path_hash_val[:12]}, "
      f"inode={ino}, first_offset={int(fresh[0]['offset'])}, "
      f"max_line_bytes={max(int(s['bytes']) for s in fresh)}"
      + (f", suppressed={prev_n}" if prev_n > 0 else "")
      + ")"
  )
  state_mod.append_error_log(state_dir, msg, env=env)
  state["oversized_line_warn"] = {"i": ino, "o": last_off, "t": now, "n": 0}


def _non_negative_int(value: Any) -> int:
  if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
    return value
  return 0


def _stop_kept_steps(step_ends: list[int], processed: int) -> int:
  """Returns how many of a Stop's steps to keep so that they end a line.

  Steps parsed from one line (split by a bare carriage return) share its end
  offset, and a cursor cannot stop inside a line: a cut among them moves back
  to before that line, or past its end when it is the first line.
  """
  total = len(step_ends)
  keep = max(0, min(processed, total))
  while 0 < keep < total and step_ends[keep - 1] == step_ends[keep]:
    keep -= 1
  if keep == 0:
    keep = min(1, total)
    while 0 < keep < total and step_ends[keep] == step_ends[keep - 1]:
      keep += 1
  return keep


def _transcript_size(path: str, inode: int) -> int:
  """Returns the size of the regular file at `path`, 0 if it has another inode."""
  if not path or inode <= 0:
    return 0
  try:
    info = os.lstat(path)
  except (OSError, ValueError):
    return 0
  if not stat.S_ISREG(info.st_mode) or int(info.st_ino) != inode:
    return 0
  return int(info.st_size)


def _transcript_cursor_rotated(
    prev_path: str,
    prev_path_hash: str,
    prev_offset: int,
    prev_inode: int,
    st: Mapping[str, Any],
) -> bool:
  if bool(st.get("_active_cursor_reset")):
    return True
  cur_path = str(st.get("transcript_path") or "")
  cur_hash = str(st.get("transcript_path_hash") or "")
  cur_offset = int(st.get("transcript_offset") or 0)
  cur_inode = int(st.get("transcript_inode") or 0)
  if prev_path and cur_path and prev_path != cur_path:
    return True
  if (not prev_path or not cur_path) and prev_path_hash and cur_hash and prev_path_hash != cur_hash:
    return True
  if prev_inode > 0 and cur_inode > 0 and cur_inode != prev_inode:
    return True
  if prev_offset > 0 and cur_offset < prev_offset:
    return True
  return False


def _incoming_transcript_rotated(
    st: Mapping[str, Any],
    transcript_path: str,
    *,
    state_mod: Any,
    privacy_mode: str = "",
) -> bool:
  if not transcript_path:
    return False
  prev_path = str(st.get("transcript_path") or "")
  prev_hash = str(st.get("transcript_path_hash") or "")
  cur_hash = state_mod.path_hash(transcript_path)
  if prev_path and prev_path != transcript_path:
    return True
  if not prev_path and prev_hash and cur_hash and prev_hash != cur_hash:
    return True
  prev_ino = int(st.get("transcript_inode") or 0)
  prev_off = int(st.get("transcript_offset") or 0)
  if prev_ino <= 0 and prev_off <= 0:
    return False
  try:
    info = os.lstat(transcript_path)
  except OSError:
    return False
  if not stat.S_ISREG(info.st_mode):
    return False
  if prev_ino > 0 and int(info.st_ino) > 0 and int(info.st_ino) != prev_ino:
    return True
  if prev_off > 0:
    if int(info.st_size) < prev_off:
      return True
    eff_pm = privacy_mode or str(st.get("privacy_mode") or "")
    saved_dig = (
        ""
        if eff_pm == "metadata_only"
        else str(st.get("transcript_prefix_digest") or "")
    )
    if (
        _validate_saved_transcript_offset(
            Path(transcript_path),
            prev_off,
            saved_inode=prev_ino,
            saved_digest=saved_dig,
        )
        is None
    ):
      return True
  return False


def _record_prior_transcript_path_hash(
    st: dict[str, Any],
    prev_path_hash: str,
    cur_path_hash: str,
) -> None:
  prior = list(st.get("prior_transcript_path_hashes") or [])
  changed = False
  if cur_path_hash and cur_path_hash in prior:
    prior.remove(cur_path_hash)
    changed = True
  if prev_path_hash and cur_path_hash and prev_path_hash != cur_path_hash:
    if prev_path_hash in prior:
      prior.remove(prev_path_hash)
    prior.append(prev_path_hash)
    changed = True
  if changed:
    st["prior_transcript_path_hashes"] = prior[-8:]


def _is_stale_rotated_steps(
    steps: list[dict[str, Any]] | None,
    *,
    emitted_steps: set[int],
    turn_user_hash: str,
    transcript_mod: Any,
) -> bool:
  if not turn_user_hash or not steps:
    return False
  hashes = [
      transcript_mod.user_input_hash(str(s.get("content") or ""))
      for s in steps
      if _is_unemitted_user_input(s, emitted_steps)
      and isinstance(s.get("content"), str)
      and str(s.get("content") or "").strip()
  ]
  return bool(hashes and turn_user_hash not in hashes)


def _pop_pending_hook_turn_ids(
    pending_hook_turns: list[dict[str, Any]],
    uhash: str,
    conversation_id: str,
    fallback_st: Mapping[str, Any],
) -> tuple[str, str, str]:
  for idx, entry in enumerate(pending_hook_turns):
    if entry.get("h") == uhash:
      pending_hook_turns.pop(idx)
      inv_num = entry.get("n")
      t_id = entry.get("t")
      p_span = entry.get("s")
      if (
          isinstance(inv_num, int)
          and not isinstance(inv_num, bool)
          and inv_num > 0
          and isinstance(t_id, str)
          and t_id
          and isinstance(p_span, str)
          and p_span
      ):
        return t_id, f"{conversation_id}:inv-{inv_num}", p_span
      break
  return (
      str(fallback_st["trace_id"]),
      str(fallback_st["invocation_id"]),
      str(fallback_st["invocation_span_id"]),
  )


def _sync_pending_hook_turns(
    pending_hook_turns: list[dict[str, Any]],
    pending_hook_user_hashes: list[str],
) -> None:
  if not pending_hook_turns:
    return
  remaining: dict[str, int] = {}
  for uhash in pending_hook_user_hashes:
    remaining[uhash] = remaining.get(uhash, 0) + 1
  kept_reversed: list[dict[str, Any]] = []
  for entry in reversed(pending_hook_turns):
    ehash = entry.get("h")
    if isinstance(ehash, str) and remaining.get(ehash, 0) > 0:
      remaining[ehash] -= 1
      kept_reversed.append(entry)
  pending_hook_turns[:] = list(reversed(kept_reversed))


def _alloc_invocation_num(state: dict[str, Any]) -> int:
  next_num = max(
      int(state.get("max_invocation_num") or 0),
      int(state.get("invocation_num") or 0),
  ) + 1
  state["max_invocation_num"] = next_num
  return next_num


def _archive_stopped_turn(state: dict[str, Any], max_items: int = 8) -> None:
  prev = state.get("last_stopped_turn")
  if not isinstance(prev, Mapping) or not (prev.get("i") and prev.get("t") and prev.get("s")):
    return
  pst = state.get("prior_stopped_turns")
  if not isinstance(pst, list):
    pst = []
    state["prior_stopped_turns"] = pst
  key = (str(prev.get("t") or ""), str(prev.get("i") or ""))
  pst[:] = [p for p in pst if isinstance(p, Mapping) and (str(p.get("t") or ""), str(p.get("i") or "")) != key]
  pst.append(dict(prev))
  if len(pst) > max_items:
    del pst[:-max_items]


def _ensure_active_turn(
    state: dict[str, Any],
    conversation_id: str,
    now_ms: int,
    *,
    awaiting_user_input: bool = False,
    awaiting_emitted_steps: set[int] | None = None,
    require_active: bool = False,
) -> tuple[str, str, str]:
  trace_id = str(state.get("trace_id") or "")
  inv_id = str(state.get("invocation_id") or "")
  inv_span = str(state.get("invocation_span_id") or "")
  if (
      not trace_id
      or not inv_id
      or not inv_span
      or (
          require_active
          and not state.get("turn_active", True)
          and not state.get("turn_preseeded", False)
      )
  ):
    inv_num = _alloc_invocation_num(state)
    state["invocation_num"] = inv_num
    trace_id = uuid.uuid4().hex
    inv_id = f"{conversation_id}:inv-{inv_num}"
    inv_span = uuid.uuid4().hex[:16]
    state["trace_id"] = trace_id
    state["invocation_id"] = inv_id
    state["invocation_span_id"] = inv_span
    state["invocation_start_ms"] = now_ms
    state["turn_started_ms"] = 0
    state["turn_active"] = True
    state["turn_awaiting_user_input"] = awaiting_user_input
    state["awaiting_emitted_steps"] = []
    if awaiting_emitted_steps is not None:
      awaiting_emitted_steps.clear()
    state["fallback_seq"] = 0
    _archive_stopped_turn(state)
    state["last_stopped_turn"] = {}
    state["turn_completed_tools"] = []
    state["turn_had_post_inv"] = False
    state["turn_had_tx_planner"] = False
    state["turn_emitted_tx_count"] = 0
    state["turn_transcript_rotated"] = False
  return trace_id, inv_id, inv_span


def _deterministic_tool_span(
    schema_mod: Any,
    conversation_id: str,
    tool_call_id: str,
    has_step_idx: bool,
    step_idx: Any,
) -> str:
  if tool_call_id:
    seed = f"agy:{conversation_id}:tool:{tool_call_id}"
  elif has_step_idx:
    seed = f"agy:{conversation_id}:tool:step:{step_idx}"
  else:
    seed = ""
  return (
      schema_mod.deterministic_span(seed, chars=16)
      if seed
      else uuid.uuid4().hex[:16]
  )


def _mint_unique_tool_span(
    schema_mod: Any,
    conversation_id: str,
    inv_id: str,
    tool_call_id: str,
    has_step_idx: bool,
    step_idx: Any,
    now_ms: int,
    *,
    existing_spans: Collection[str],
    emitted_tool_spans: Collection[str],
    reconciled_tool_spans: Collection[str],
) -> str:
  reuse_ord = 0
  while True:
    if tool_call_id:
      base = f"agy:{conversation_id}:tool:{inv_id}:id:{tool_call_id}:{now_ms}"
    elif has_step_idx:
      base = f"agy:{conversation_id}:tool:{inv_id}:step:{step_idx}:{now_ms}"
    else:
      base = f"agy:{conversation_id}:tool:{inv_id}:anon:{now_ms}"
    seed = base if reuse_ord == 0 else f"{base}:{reuse_ord}"
    cand_span = schema_mod.deterministic_span(seed, chars=16)
    if (
        cand_span not in existing_spans
        and cand_span not in emitted_tool_spans
        and cand_span not in reconciled_tool_spans
    ):
      return cand_span
    reuse_ord += 1


def _record_used_planner_slot(
    used_planner_slots: dict[str, list[int]],
    planner_key: str,
    slot_idx: int,
    slot_count: int,
) -> None:
  if not planner_key or not (0 <= slot_idx < slot_count):
    return
  cur = used_planner_slots.setdefault(planner_key, [])
  if slot_idx not in cur:
    cur.append(slot_idx)
    cur.sort()


def _span_entry_matches_step(
    entry: Mapping[str, Any],
    *,
    step_idx: Any,
    tool_name: str = "",
    trace_id: str = "",
    exec_fp: str = "",
    allow_id_entry: bool = True,
    now_ms: int | None = None,
) -> bool:
  if not allow_id_entry and entry.get("tool_call_id"):
    return False
  if now_ms is not None:
    comp_ms = entry.get("completed_ms")
    if (
        isinstance(comp_ms, int)
        and not isinstance(comp_ms, bool)
        and comp_ms > 0
        and now_ms > comp_ms
    ):
      return False
  entry_step = entry.get("step_idx")
  if not (
      isinstance(entry_step, int)
      and not isinstance(entry_step, bool)
      and entry_step == step_idx
  ):
    return False
  entry_name = str(entry.get("name") or "")
  if (
      tool_name
      and tool_name != "unknown"
      and entry_name
      and entry_name != "unknown"
      and entry_name.lower() != tool_name.lower()
  ):
    return False
  entry_trace = str(entry.get("trace_id") or "")
  if trace_id and entry_trace and entry_trace != trace_id:
    return False
  entry_exec_fp = str(entry.get("exec_fp") or "")
  if exec_fp and entry_exec_fp and entry_exec_fp != exec_fp:
    return False
  return True


def _has_tool_span_entry(
    spans: Mapping[str, Any],
    tool_call_id: str,
    has_step_idx: bool,
    step_idx: Any,
    *,
    tool_name: str = "",
    trace_id: str = "",
    exec_fp: str = "",
    allow_id_entry: bool = True,
) -> bool:
  if tool_call_id:
    if tool_call_id in spans:
      entry_id = spans.get(tool_call_id)
      if isinstance(entry_id, Mapping):
        entry_id_exec = str(entry_id.get("exec_fp") or "")
        if not (exec_fp and entry_id_exec and entry_id_exec != exec_fp):
          return True
      else:
        return True
    if has_step_idx and f"step:{step_idx}" in spans:
      entry = spans.get(f"step:{step_idx}")
      return isinstance(entry, Mapping) and _span_entry_matches_step(
          entry,
          step_idx=step_idx,
          tool_name=tool_name,
          trace_id=trace_id,
          exec_fp=exec_fp,
          allow_id_entry=False,
      )
    return False
  if has_step_idx and f"step:{step_idx}" in spans:
    entry = spans.get(f"step:{step_idx}")
    if isinstance(entry, Mapping) and _span_entry_matches_step(
        entry,
        step_idx=step_idx,
        tool_name=tool_name,
        trace_id=trace_id,
        exec_fp=exec_fp,
        allow_id_entry=allow_id_entry,
    ):
      return True
  if not tool_call_id and has_step_idx:
    for entry in spans.values():
      if isinstance(entry, Mapping) and _span_entry_matches_step(
          entry,
          step_idx=step_idx,
          tool_name=tool_name,
          trace_id=trace_id,
          exec_fp=exec_fp,
          allow_id_entry=allow_id_entry,
      ):
        return True
  return False


def _pop_tool_span_entry(
    spans: dict[str, Any],
    tool_call_id: str,
    has_step_idx: bool,
    step_idx: Any,
    *,
    tool_name: str = "",
    trace_id: str = "",
    exec_fp: str = "",
    allow_id_entry: bool = True,
    allow_step_fallback: bool = True,
    now_ms: int | None = None,
    prior_turn_step_ceiling: int = 0,
    allow_unnumbered_prior_close: bool = False,
) -> dict[str, Any] | None:
  if tool_call_id:
    if tool_call_id in spans:
      cand_id = spans.get(tool_call_id)
      cand_id_ok = True
      if isinstance(cand_id, Mapping):
        entry_exec_fp = str(cand_id.get("exec_fp") or "")
        if exec_fp and entry_exec_fp and entry_exec_fp != exec_fp:
          cand_id_ok = False
        entry_step = cand_id.get("step_idx")
        entry_has_step = (
            isinstance(entry_step, int)
            and not isinstance(entry_step, bool)
            and entry_step >= 0
        )
        if cand_id_ok and has_step_idx and entry_has_step and entry_step != step_idx:
          cand_id_ok = False
        entry_trace = str(cand_id.get("trace_id") or "")
        if cand_id_ok and trace_id and entry_trace and entry_trace != trace_id:
          is_late_prior_close = bool(
              (
                  prior_turn_step_ceiling > 0
                  and has_step_idx
                  and entry_has_step
                  and entry_step == step_idx
                  and step_idx < prior_turn_step_ceiling
              )
              or (
                  allow_unnumbered_prior_close
                  and (
                      (
                          not has_step_idx
                          and (
                              not entry_has_step
                              or (
                                  prior_turn_step_ceiling > 0
                                  and entry_step < prior_turn_step_ceiling
                              )
                          )
                      )
                      or (
                          has_step_idx
                          and not entry_has_step
                          and prior_turn_step_ceiling > 0
                          and step_idx < prior_turn_step_ceiling
                      )
                  )
              )
          )
          if not is_late_prior_close:
            cand_id_ok = False
        if cand_id_ok and now_ms is not None:
          comp_ms = cand_id.get("completed_ms")
          if (
              isinstance(comp_ms, int)
              and not isinstance(comp_ms, bool)
              and comp_ms > 0
              and now_ms > comp_ms
          ):
            cand_id_ok = False
      if cand_id_ok:
        entry = spans.pop(tool_call_id)
        return dict(entry) if isinstance(entry, Mapping) else None
    if allow_step_fallback and has_step_idx and f"step:{step_idx}" in spans:
      cand = spans.get(f"step:{step_idx}")
      if isinstance(cand, Mapping) and _span_entry_matches_step(
          cand,
          step_idx=step_idx,
          tool_name=tool_name,
          trace_id=trace_id,
          exec_fp=exec_fp,
          allow_id_entry=False,
          now_ms=now_ms,
      ):
        spans.pop(f"step:{step_idx}", None)
        return dict(cand)
    return None
  if not tool_call_id and has_step_idx:
    matched_open: list[tuple[int, int, int, str, Mapping[str, Any]]] = []
    for order_idx, (key, entry) in enumerate(list(spans.items())):
      if isinstance(entry, Mapping) and _span_entry_matches_step(
          entry,
          step_idx=step_idx,
          tool_name=tool_name,
          trace_id=trace_id,
          exec_fp=exec_fp,
          allow_id_entry=allow_id_entry,
          now_ms=now_ms,
      ):
        raw_started = entry.get("started_ms")
        started_val = (
            raw_started
            if isinstance(raw_started, int) and not isinstance(raw_started, bool)
            else 0
        )
        is_primary_step = 1 if key == f"step:{step_idx}" else 0
        matched_open.append((started_val, is_primary_step, order_idx, key, entry))
    if matched_open:
      matched_open.sort(key=lambda item: (item[0], item[1], item[2]))
      _, _, _, chosen_key, chosen_entry = matched_open[0]
      spans.pop(chosen_key, None)
      return dict(chosen_entry)
  return None


def _mark_unnumbered_bleed(
    step_tool_meta: dict[str, Any],
    tool_call_id: str,
    now_ms: int,
    emitted_tool_spans: Collection[str] | None = None,
    step_tool_meta_queue: dict[str, list[dict[str, Any]]] | None = None,
) -> None:
  span_set = set(emitted_tool_spans) if emitted_tool_spans else ()

  def _mark_entry(entry: Any) -> None:
    if not isinstance(entry, dict):
      return
    if tool_call_id and entry.get("tool_call_id") == tool_call_id:
      return
    span_id = entry.get("span_id")
    if entry.get("ended_ms") is not None or (
        isinstance(span_id, str) and span_id and span_id in span_set
    ):
      entry["unnumbered_bleed"] = True
      if not isinstance(entry.get("stale_ms"), int):
        entry["stale_ms"] = now_ms

  for entry in step_tool_meta.values():
    _mark_entry(entry)
  if isinstance(step_tool_meta_queue, dict):
    for entries in step_tool_meta_queue.values():
      if isinstance(entries, list):
        for entry in entries:
          _mark_entry(entry)


def _meta_entry_matches_call(
    entry: Any,
    *,
    tool_span: str,
    tool_call_id: str,
    allow_span_match: bool,
    trace_id: str = "",
    exec_fp: str = "",
) -> bool:
  if not isinstance(entry, dict):
    return False
  entry_trace = str(entry.get("trace_id") or "")
  if trace_id and entry_trace and entry_trace != trace_id:
    return False
  entry_exec_fp = str(entry.get("exec_fp") or "")
  if exec_fp and entry_exec_fp and entry_exec_fp != exec_fp:
    return False
  entry_span = str(entry.get("span_id") or "")
  if allow_span_match and tool_span and entry_span:
    return entry_span == tool_span
  return bool(tool_call_id) and entry.get("tool_call_id") == tool_call_id


_CMD_TIMESTAMP_HDR_RE = re.compile(
    r"^(?:Created|Completed)\s+At:\s+", re.IGNORECASE
)
_CMD_RESULT_PREFIX_RE = re.compile(
    r"^(?:Command exited with code \d+\.?\s*(?:(?:\r?\n)+(?:Command output:\s*(?:\r?\n)?)?|$)"
    r"|Exit code:\s*\d+\s*(?:\r?\n|$))",
    re.IGNORECASE,
)

_CMD_RESULT_FOOTER_RE = re.compile(
    r"(?:^|\n)[ \t]*Command exited with code \d+\.?\s*$", re.IGNORECASE
)
_TRUNCATED_MARK_RE = re.compile(
    r"\s*(?:\.\.\.)?\s*(?:\[truncated\])?\s*$", re.IGNORECASE
)


def _strip_cmd_result_prefix(text: str) -> str:
  lines = text.splitlines()
  idx = 0
  while idx < len(lines):
    stripped = lines[idx].strip()
    if not stripped or _CMD_TIMESTAMP_HDR_RE.match(stripped):
      idx += 1
      continue
    break
  cleaned = "\n".join(lines[idx:]).lstrip()
  return _CMD_RESULT_PREFIX_RE.sub("", cleaned).strip()


def _plain_output(text: str) -> str:
  """Returns the command output in `text` without headers, marks and spacing."""
  body = _CMD_RESULT_FOOTER_RE.sub("", _strip_cmd_result_prefix(text))
  return " ".join(_TRUNCATED_MARK_RE.sub("", body).split())


def _hook_output_differs(hook_text: str, step_text: str) -> bool:
  """Returns True when a hook's output is not that of a transcript step.

  Either copy may be cut short or have an exit code line added, so they differ
  only if neither starts with the other.
  """
  hook_out, step_out = _plain_output(hook_text), _plain_output(step_text)
  if not hook_out:
    # An exit code alone tells nothing, but a header without output does.
    return bool(step_out) and "command output:" in hook_text.lower()
  return not (hook_out.startswith(step_out) or step_out.startswith(hook_out))


def _same_output(hook_text: str, step: Mapping[str, Any]) -> bool:
  """Returns True when a hook has output and it is that of a transcript step."""
  step_text = str(step.get("content") or "")
  return bool(
      _plain_output(hook_text) and _plain_output(step_text)
  ) and not _hook_output_differs(hook_text, step_text)


def _exit_code_contradicts_step(
    old_ec: int | None,
    cand_ec: int | None,
    cand_failed: bool,
) -> bool:
  if old_ec is None:
    return False
  if cand_ec is not None and old_ec != cand_ec:
    return True
  return (old_ec != 0 and not cand_failed) or (old_ec == 0 and cand_failed)


def _meta_entry_is_unreconciled(
    entry: Any, reconciled_tool_spans: Collection[str]
) -> bool:
  if not isinstance(entry, Mapping):
    return False
  if entry.get("reconciled") is True or entry.get("stale") is True:
    return False
  span_id = str(entry.get("span_id") or "")
  if span_id and span_id in reconciled_tool_spans:
    return False
  return True


def _meta_entry_is_failed(entry: Any) -> bool:
  if not isinstance(entry, Mapping):
    return False
  if entry.get("failed") is True or entry.get("reconciled_failed") is True:
    return True
  ec = entry.get("exit_code")
  if isinstance(ec, int) and not isinstance(ec, bool) and ec != 0:
    return True
  return bool(entry.get("hook_error"))


def _find_existing_step_meta(
    step_tool_meta: dict[str, Any],
    step_tool_meta_queue: dict[str, list[dict[str, Any]]],
    s_key: str,
    *,
    tool_span: str,
    tool_call_id: str,
    allow_span_match: bool,
    trace_id: str = "",
    exec_fp: str = "",
) -> dict[str, Any] | None:
  primary = step_tool_meta.get(s_key)
  queued = step_tool_meta_queue.get(s_key)
  candidates: list[dict[str, Any]] = []
  if isinstance(primary, dict):
    candidates.append(primary)
  if isinstance(queued, list):
    for entry in queued:
      if isinstance(entry, dict):
        candidates.append(entry)
  if allow_span_match and tool_span:
    for entry in candidates:
      entry_trace = str(entry.get("trace_id") or "")
      if trace_id and entry_trace and entry_trace != trace_id:
        continue
      entry_exec_fp = str(entry.get("exec_fp") or "")
      if exec_fp and entry_exec_fp and entry_exec_fp != exec_fp:
        continue
      if entry.get("span_id") == tool_span:
        return entry
  for entry in candidates:
    if _meta_entry_matches_call(
        entry,
        tool_span=tool_span,
        tool_call_id=tool_call_id,
        allow_span_match=allow_span_match,
        trace_id=trace_id,
        exec_fp=exec_fp,
    ):
      return entry
  return None


def _tool_compat_key_for_after_ms(
    tool_name: str, transcript_mod: Any
) -> str:
  return str(transcript_mod.tool_compat_key(str(tool_name or "")))


def _record_prior_ended_entry(
    target: dict[str, int],
    *,
    tool_key: str,
    tool_family: str = "",
    tool_call_id: str,
    ended_ms: int,
) -> None:
  if ended_ms <= 0:
    return
  keys: list[str]
  if not tool_call_id:
    keys = [f"u:{tool_key}", "u:*"]
    if tool_family and tool_family != tool_key:
      keys.append(f"uf:{tool_family}")
  else:
    keys = [
        f"a:{tool_key}",
        "a:*",
        f"i:{tool_call_id}:{tool_key}",
        f"i:{tool_call_id}:*",
    ]
    if tool_family and tool_family != tool_key:
      keys.extend((f"af:{tool_family}", f"if:{tool_call_id}:{tool_family}"))
  for k in keys:
    if ended_ms > target.get(k, 0):
      target[k] = ended_ms


def _inherited_after_ms_with_same_id(
    prev_meta: Any,
    *,
    queued_metas: Sequence[Any] = (),
    trace_id: str,
    tool_name: str,
    tool_call_id: str,
    transcript_mod: Any,
    max_prior_keys: int = 32,
    now_ms: int = 0,
    reconciled_tool_spans: Collection[str] | None = None,
) -> tuple[int, int, dict[str, int]]:
  """Returns `(after_ms, same_id_after_ms, prior_ended_by_tool)` from prior entries.

  `same_id_after_ms` only advances from prior turns or same-turn entries with a
  matching `tool_call_id` (`i:{id}:*` / `if:{id}:*`), so ID-less parallel calls
  never split a proven distinct `tool_call_id` step.
  """
  entries: list[Mapping[str, Any]] = []
  if isinstance(prev_meta, Mapping):
    entries.append(prev_meta)
  if isinstance(queued_metas, Sequence) and not isinstance(
      queued_metas, (str, bytes, bytearray)
  ):
    for q_entry in queued_metas:
      if isinstance(q_entry, Mapping):
        entries.append(q_entry)
  if not entries:
    return 0, 0, {}

  cur_tk = _tool_compat_key_for_after_ms(tool_name, transcript_mod)
  cur_fam = (
      str(transcript_mod.tool_compat_family(str(tool_name or "")))
      if cur_tk
      else ""
  )
  after_ms = 0
  same_id_after_ms = 0
  carried_prior: dict[str, int] = {}

  for entry in entries:
    e_after = int(entry.get("after_ms") or 0)
    e_same_id_after = int(entry.get("same_id_after_ms") or 0)
    e_ended = int(entry.get("ended_ms") or 0)
    e_stopped = int(entry.get("stopped_ms") or 0)
    e_trace = str(entry.get("trace_id") or "")
    e_cid = str(entry.get("tool_call_id") or "")
    if not (trace_id and e_trace == trace_id):
      e_stopped_floor = (e_stopped - (e_stopped % 1000)) if e_stopped > 0 and e_ended <= 0 else e_stopped
      cross_floor = max(e_ended, e_stopped_floor, e_after)
      raw_prior_x = entry.get("prior_ended_by_tool")
      if isinstance(raw_prior_x, Mapping):
        for pv in raw_prior_x.values():
          if isinstance(pv, int) and not isinstance(pv, bool) and pv > cross_floor:
            cross_floor = pv
      if cross_floor > after_ms:
        after_ms = cross_floor
      if tool_call_id and cross_floor > same_id_after_ms:
        same_id_after_ms = cross_floor
      if cross_floor > carried_prior.get("t:", 0):
        carried_prior["t:"] = cross_floor
      continue
    e_tool_raw = str(entry.get("tool_name") or "")
    e_tk = _tool_compat_key_for_after_ms(e_tool_raw, transcript_mod)
    e_fam = (
        str(transcript_mod.tool_compat_family(e_tool_raw)) if e_tk else ""
    )
    is_parallel_sib = (
        bool(tool_call_id and e_cid and tool_call_id != e_cid)
        or bool(
            cur_tk
            and e_tk
            and not transcript_mod._tool_names_compatible(
                str(tool_name or ""), e_tool_raw
            )
        )
    )
    raw_prior = entry.get("prior_ended_by_tool")
    if isinstance(raw_prior, Mapping):
      for pk, pv in raw_prior.items():
        if (
            isinstance(pk, str)
            and pk
            and isinstance(pv, int)
            and not isinstance(pv, bool)
            and pv > 0
            and pv > carried_prior.get(pk, 0)
        ):
          carried_prior[pk] = pv
      if e_after > 0 and not is_parallel_sib:
        after_ms = max(after_ms, e_after)
        if tool_call_id and e_cid == tool_call_id:
          same_id_after_ms = max(same_id_after_ms, e_same_id_after or e_after)
        _record_prior_ended_entry(
            carried_prior,
            tool_key=e_tk,
            tool_family=e_fam,
            tool_call_id=e_cid,
            ended_ms=e_after,
        )
    elif e_after > 0:
      if e_after > after_ms:
        after_ms = e_after
      if e_after > carried_prior.get("t:", 0):
        carried_prior["t:"] = e_after
      if tool_call_id and e_cid == tool_call_id and e_same_id_after > same_id_after_ms:
        same_id_after_ms = e_same_id_after
    if e_ended > 0:
      _record_prior_ended_entry(
          carried_prior,
          tool_key=e_tk,
          tool_family=e_fam,
          tool_call_id=e_cid,
          ended_ms=e_ended,
      )
      if not is_parallel_sib:
        after_ms = max(after_ms, e_ended)
        same_id_match = bool(tool_call_id and e_cid == tool_call_id)
        if same_id_match:
          same_id_after_ms = max(same_id_after_ms, e_ended)
        if (
            now_ms > 0
            and reconciled_tool_spans is not None
            and _meta_entry_is_unreconciled(entry, reconciled_tool_spans)
            and _meta_entry_is_failed(entry)
        ):
          after_ms = max(after_ms, now_ms)
          if same_id_match:
            same_id_after_ms = max(same_id_after_ms, now_ms)
          _record_prior_ended_entry(
              carried_prior,
              tool_key=e_tk,
              tool_family=e_fam,
              tool_call_id=e_cid,
              ended_ms=now_ms,
          )

  if carried_prior:
    if not tool_call_id and not cur_tk:
      lookup_keys: list[str] = ["t:", "u:*", "a:*"]
    elif not tool_call_id and cur_tk:
      lookup_keys = ["t:", f"u:{cur_tk}", "u:", f"a:{cur_tk}", "a:"]
      if cur_tk in ("code_action", "mcp_tool"):
        lookup_keys.extend((f"uf:{cur_tk}", f"af:{cur_tk}"))
      elif cur_fam and cur_fam != cur_tk:
        lookup_keys.extend((f"u:{cur_fam}", f"a:{cur_fam}"))
    elif tool_call_id and not cur_tk:
      lookup_keys = ["t:", "u:*", f"i:{tool_call_id}:*"]
    else:
      lookup_keys = [
          "t:",
          f"u:{cur_tk}",
          "u:",
          f"i:{tool_call_id}:{cur_tk}",
          f"i:{tool_call_id}:",
      ]
      if cur_tk in ("code_action", "mcp_tool"):
        lookup_keys.extend((f"uf:{cur_tk}", f"if:{tool_call_id}:{cur_tk}"))
      elif cur_fam and cur_fam != cur_tk:
        lookup_keys.extend((f"u:{cur_fam}", f"i:{tool_call_id}:{cur_fam}"))
    for lk in lookup_keys:
      lv = carried_prior.get(lk, 0)
      if lv > after_ms:
        after_ms = lv
    if tool_call_id:
      if not cur_tk:
        same_id_keys: list[str] = ["t:", f"i:{tool_call_id}:*"]
      else:
        same_id_keys = [
            "t:",
            f"i:{tool_call_id}:{cur_tk}",
            f"i:{tool_call_id}:",
        ]
        if cur_tk in ("code_action", "mcp_tool"):
          same_id_keys.append(f"if:{tool_call_id}:{cur_tk}")
        elif cur_fam and cur_fam != cur_tk:
          same_id_keys.append(f"i:{tool_call_id}:{cur_fam}")
      for lk in same_id_keys:
        lv = carried_prior.get(lk, 0)
        if lv > same_id_after_ms:
          same_id_after_ms = lv
    if len(carried_prior) > max_prior_keys:
      turn_floor = carried_prior.pop("t:", 0)
      keep_n = max(0, max_prior_keys - (1 if turn_floor > 0 else 0))
      top_items = sorted(
          carried_prior.items(), key=lambda kv: kv[1], reverse=True
      )[:keep_n]
      carried_prior = dict(top_items)
      if turn_floor > 0:
        carried_prior["t:"] = turn_floor

  return after_ms, same_id_after_ms, carried_prior


def _inherited_after_ms(
    prev_meta: Any,
    *,
    queued_metas: Sequence[Any] = (),
    trace_id: str,
    tool_name: str,
    tool_call_id: str,
    transcript_mod: Any,
    max_prior_keys: int = 32,
    now_ms: int = 0,
    reconciled_tool_spans: Collection[str] | None = None,
) -> tuple[int, dict[str, int]]:
  """Returns `(after_ms, prior_ended_by_tool)` inherited from prior step entries."""
  after_ms, _, carried_prior = _inherited_after_ms_with_same_id(
      prev_meta,
      queued_metas=queued_metas,
      trace_id=trace_id,
      tool_name=tool_name,
      tool_call_id=tool_call_id,
      transcript_mod=transcript_mod,
      max_prior_keys=max_prior_keys,
      now_ms=now_ms,
      reconciled_tool_spans=reconciled_tool_spans,
  )
  return after_ms, carried_prior


def _enqueue_displaced_step_meta(
    step_tool_meta_queue: dict[str, list[dict[str, Any]]],
    s_key: str,
    prev_meta: Any,
    reconciled_tool_spans: Collection[str],
    *,
    max_per_step: int,
    max_keys: int,
    completed_tools: list[dict[str, Any]] | None = None,
    privacy_mode: str = "full",
) -> None:
  existing_q = step_tool_meta_queue.get(s_key)
  q: list[dict[str, Any]] = [
      e
      for e in (existing_q if isinstance(existing_q, list) else ())
      if _meta_entry_is_unreconciled(e, reconciled_tool_spans)
  ]
  if not _meta_entry_is_unreconciled(prev_meta, reconciled_tool_spans):
    if (
        isinstance(prev_meta, Mapping)
        and isinstance(completed_tools, list)
        and _meta_entry_is_failed(prev_meta)
    ):
      p_sp = str(prev_meta.get("span_id") or "")[:64]
      p_cid = str(prev_meta.get("tool_call_id") or "")[:128]
      p_name = str(prev_meta.get("tool_name") or "")[:128]
      p_st = (
          int(s_key)
          if isinstance(s_key, str)
          and s_key.isascii()
          and s_key.isdigit()
          and len(s_key) <= 19
          else None
      )
      raw_p_ec = prev_meta.get("exit_code")
      p_ec = (
          raw_p_ec
          if isinstance(raw_p_ec, int)
          and not isinstance(raw_p_ec, bool)
          and raw_p_ec != 0
          else None
      )
      target_tl: dict[str, Any] | None = None
      if p_sp:
        for item_tl in completed_tools:
          if item_tl.get("sp") == p_sp:
            target_tl = item_tl
            break
      if target_tl is None and (p_sp or p_cid or p_st is not None):
        target_tl = {}
        if p_sp:
          target_tl["sp"] = p_sp
        completed_tools.append(target_tl)
        if len(completed_tools) > 64:
          del completed_tools[:-64]
      if target_tl is not None:
        if p_cid and not target_tl.get("id"):
          target_tl["id"] = p_cid
        if p_st is not None and "st" not in target_tl:
          target_tl["st"] = p_st
        if p_name and p_name != "unknown" and (
            not target_tl.get("n") or target_tl.get("n") == "unknown"
        ):
          target_tl["n"] = p_name
        target_tl["f"] = True
        if p_ec is not None:
          target_tl["ec"] = p_ec
        if privacy_mode != "metadata_only":
          for eh_k in ("eh", "eh2"):
            eh_v = prev_meta.get(eh_k)
            if isinstance(eh_v, str) and eh_v:
              _store_error_digest(
                  target_tl, eh_v, is_real=True, privacy_mode=privacy_mode
              )
          raw_p_he = prev_meta.get("hook_error")
          if isinstance(raw_p_he, str) and raw_p_he:
            _store_error_digest(
                target_tl,
                _error_digest(raw_p_he),
                is_real=True,
                privacy_mode=privacy_mode,
            )
    if q:
      step_tool_meta_queue[s_key] = q[-max_per_step:]
    else:
      step_tool_meta_queue.pop(s_key, None)
    return
  prev_copy = dict(prev_meta)
  p_span = str(prev_copy.get("span_id") or "")
  p_cid = str(prev_copy.get("tool_call_id") or "")
  p_trace = str(prev_copy.get("trace_id") or "")
  replaced = False
  for i, item in enumerate(q):
    i_span = str(item.get("span_id") or "")
    i_cid = str(item.get("tool_call_id") or "")
    i_trace = str(item.get("trace_id") or "")
    span_conflict = bool(p_span and i_span and p_span != i_span)
    trace_conflict = bool(p_trace and i_trace and p_trace != i_trace)
    if (p_span and i_span == p_span) or (
        p_cid and i_cid == p_cid and not span_conflict and not trace_conflict
    ):
      q[i] = prev_copy
      replaced = True
      break
  if not replaced:
    q.append(prev_copy)
  step_tool_meta_queue.pop(s_key, None)
  step_tool_meta_queue[s_key] = q[-max_per_step:]
  while len(step_tool_meta_queue) > max_keys:
    step_tool_meta_queue.pop(next(iter(step_tool_meta_queue)), None)


_REDACTED_ERROR_PLACEHOLDER_RE = re.compile(
    r"^(?:(?:error_code|exit_code)=-?[0-9]+\s+)*\[REDACTED: [0-9]+ bytes\]$"
)
_META_MARKER_RE = re.compile(r'"privacy_mode"\s*:\s*"metadata_only"')


def _error_digest(text: str) -> str:
  cleaned = text.strip()
  return (
      hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:16]
      if cleaned
      else ""
  )


def _store_error_digest(
    entry: dict[str, Any],
    err_hash: str,
    *,
    is_real: bool = True,
    privacy_mode: str = "full",
) -> None:
  """Records up to two distinct error digests (`eh`, `eh2`) unless metadata_only."""
  if privacy_mode == "metadata_only":
    entry.pop("eh", None)
    entry.pop("eh2", None)
    return
  if not err_hash:
    return
  existing = entry.get("eh")
  if not existing:
    entry["eh"] = err_hash
  elif existing != err_hash and is_real:
    entry["eh2"] = err_hash


def _hook_error_digests(
    hook_error: str,
    hook_ec: int | None,
    privacy_mode: str,
    *,
    sanitize_mod: Any,
    schema_mod: Any,
) -> tuple[set[str], str]:
  """Returns `(digest_set, primary_digest)` for a failed hook payload."""
  if privacy_mode == "metadata_only":
    return set(), ""
  eh_set: set[str] = set()
  primary = ""
  if hook_error:
    raw_eh = _error_digest(hook_error)
    red_text = sanitize_mod.redact_text(hook_error)
    red_eh = _error_digest(red_text)
    trunc256_eh = _error_digest(red_text[:256])
    _, _, filtered_err = sanitize_mod.apply_privacy_mode(
        None, {}, hook_error, privacy_mode
    )
    row_err_text = (
        sanitize_mod.sanitize_string(
            str(filtered_err),
            max_chars=schema_mod._ERROR_MESSAGE_MAX_CHARS,
        )
        if filtered_err
        else ""
    )
    row_eh = _error_digest(row_err_text)
    for h in (raw_eh, red_eh, trunc256_eh, row_eh):
      if h:
        eh_set.add(h)
    primary = red_eh or raw_eh
  elif hook_ec is not None and hook_ec != 0:
    primary = _error_digest(f"Command exited with code {hook_ec}")
    if primary:
      eh_set.add(primary)
  return eh_set, primary


def _collect_entry_error_digests(
    entry: Mapping[str, Any], *, privacy_mode: str
) -> set[str]:
  if privacy_mode == "metadata_only":
    return set()
  out: set[str] = set()
  for k in ("eh", "eh2"):
    val = entry.get(k)
    if isinstance(val, str) and val:
      out.add(val)
  raw_he = entry.get("hook_error")
  if isinstance(raw_he, str) and raw_he:
    h = _error_digest(raw_he)
    if h:
      out.add(h)
  return out


def _is_exact_failed_replay_match(
    cand_ec: int | None,
    cand_eh_set: set[str],
    *,
    hook_ec: int | None,
    hook_eh_set: set[str],
    hook_has_explicit_error: bool = True,
) -> bool:
  if cand_ec == 0:
    cand_ec = None
  if hook_ec == 0:
    hook_ec = None
  if cand_ec is not None and hook_ec is not None and cand_ec != hook_ec:
    return False
  if (
      not hook_has_explicit_error
      and cand_ec is not None
      and hook_ec is not None
      and cand_ec == hook_ec
  ):
    return True
  if cand_eh_set and hook_eh_set and cand_eh_set.isdisjoint(hook_eh_set):
    return False
  if cand_eh_set and hook_eh_set and not cand_eh_set.isdisjoint(hook_eh_set):
    return True
  if cand_ec is not None and hook_ec is not None and cand_ec == hook_ec:
    return True
  return (
      cand_ec is None
      and hook_ec is None
      and not cand_eh_set
      and not hook_eh_set
  )


def _transcript_is_caught_up(
    st: Mapping[str, Any], transcript_path: str
) -> bool:
  """Returns True when all bytes currently on disk in `transcript_path` are read."""
  if not transcript_path:
    return False
  tx_off = int(st.get("transcript_offset") or 0)
  try:
    st_info = os.lstat(transcript_path)
  except FileNotFoundError:
    return tx_off == 0
  except OSError:
    return False
  return int(st_info.st_size) <= tx_off


def _record_completed_tool_rows(
    target: list[dict[str, Any]],
    emitted_rows: Sequence[Mapping[str, Any]],
    *,
    target_inv: str = "",
    privacy_mode: str = "full",
) -> None:
  for row in emitted_rows:
    if not isinstance(row, Mapping) or row.get("event_type") != "TOOL_COMPLETED":
      continue
    if target_inv and str(row.get("invocation_id") or "") != target_inv:
      continue
    raw_attrs = row.get("attributes")
    if isinstance(raw_attrs, str):
      try:
        attrs = json.loads(raw_attrs)
      except Exception:
        attrs = {}
    elif isinstance(raw_attrs, Mapping):
      attrs = raw_attrs
    else:
      attrs = {}
    raw_content = row.get("content")
    if isinstance(raw_content, str):
      try:
        content = json.loads(raw_content)
      except Exception:
        content = {}
    elif isinstance(raw_content, Mapping):
      content = raw_content
    else:
      content = {}
    sp = str(row.get("span_id") or "")[:64]
    cid = str(attrs.get("tool_call_id") or content.get("tool_call_id") or "")[:128]
    tname = str(attrs.get("tool_name") or content.get("tool") or "")[:128]
    raw_st = attrs.get("step_index")
    st_idx = (
        raw_st
        if isinstance(raw_st, int) and not isinstance(raw_st, bool) and raw_st >= 0
        else None
    )
    raw_ec = attrs.get("exit_code")
    if not (isinstance(raw_ec, int) and not isinstance(raw_ec, bool)):
      raw_ec = content.get("exit_code")
    ec_val = (
        raw_ec
        if isinstance(raw_ec, int) and not isinstance(raw_ec, bool)
        else None
    )
    is_failed = str(row.get("status") or "").upper() == "ERROR"
    raw_err_msg = str(row.get("error_message") or "").strip()
    pm_norm = str(privacy_mode or "").strip().lower()
    row_pm = str(attrs.get("privacy_mode") or "").strip().lower()
    attrs_trunc_meta = bool(
        attrs.get("truncated") is True
        and isinstance(attrs.get("preview"), str)
        and _META_MARKER_RE.search(attrs["preview"])
    )
    row_is_meta = (
        pm_norm == "metadata_only"
        or row_pm == "metadata_only"
        or attrs_trunc_meta
        or (
            not row_pm
            and bool(_REDACTED_ERROR_PLACEHOLDER_RE.fullmatch(raw_err_msg))
        )
    )
    from_hook = not bool(attrs.get("step_type"))
    err_hash_is_real = False
    fallback_err_hash = ""
    if row_is_meta:
      err_hash = ""
    elif raw_err_msg:
      err_hash = _error_digest(raw_err_msg)
      err_hash_is_real = bool(err_hash)
      if not from_hook and is_failed and ec_val is not None and ec_val != 0:
        fallback_err_hash = _error_digest(f"Command exited with code {ec_val}")
    elif is_failed and ec_val is not None and ec_val != 0:
      err_hash = _error_digest(f"Command exited with code {ec_val}")
    else:
      err_hash = ""
    if not sp and not cid and st_idx is None:
      continue
    matched_entry: dict[str, Any] | None = None
    if sp:
      for existing in target:
        if existing.get("sp") == sp:
          matched_entry = existing
          break
    if matched_entry is not None:
      if cid and not matched_entry.get("id"):
        matched_entry["id"] = cid
      if st_idx is not None and "st" not in matched_entry:
        matched_entry["st"] = st_idx
      if tname and tname != "unknown" and (
          not matched_entry.get("n") or matched_entry.get("n") == "unknown"
      ):
        matched_entry["n"] = tname
      if is_failed:
        matched_entry["f"] = True
      if from_hook:
        matched_entry["h"] = True
      if ec_val is not None and (is_failed or "ec" not in matched_entry):
        if is_failed and ec_val == 0:
          matched_entry.pop("ec", None)
        else:
          matched_entry["ec"] = ec_val
      elif is_failed and matched_entry.get("ec") == 0:
        matched_entry.pop("ec", None)
      if row_is_meta:
        matched_entry.pop("eh", None)
        matched_entry.pop("eh2", None)
      else:
        had_hook_err_digest = bool(
            matched_entry.get("h") and matched_entry.get("eh")
        )
        if err_hash:
          _store_error_digest(
              matched_entry,
              err_hash,
              is_real=err_hash_is_real,
              privacy_mode=pm_norm,
          )
        if (
            fallback_err_hash
            and not had_hook_err_digest
            and "eh2" not in matched_entry
            and matched_entry.get("eh") != fallback_err_hash
        ):
          matched_entry["eh2"] = fallback_err_hash
    else:
      entry: dict[str, Any] = {}
      if st_idx is not None:
        entry["st"] = st_idx
      if cid:
        entry["id"] = cid
      if sp:
        entry["sp"] = sp
      if tname:
        entry["n"] = tname
      if is_failed:
        entry["f"] = True
      if from_hook:
        entry["h"] = True
      if ec_val is not None and not (is_failed and ec_val == 0):
        entry["ec"] = ec_val
      if err_hash:
        entry["eh"] = err_hash
      if fallback_err_hash and fallback_err_hash != err_hash:
        entry["eh2"] = fallback_err_hash
      target.append(entry)
  if len(target) > 32:
    del target[:-32]


def _peek_new_unread_tool_step(
    state: Mapping[str, Any],
    transcript_path: str,
    step_idx: int | None,
    emitted_tool_sigs: Mapping[str, str],
    *,
    emitted_steps: Collection[int] = (),
    stopped_tool_steps: Collection[int] = (),
    tool_name: str = "",
    tool_call_id: str = "",
    undrained_user_hash: str = "",
    transcript_mod: Any,
    privacy_mode: str,
) -> bool:
  if not transcript_path or not os.path.lexists(transcript_path):
    return False
  tpath = Path(transcript_path)
  try:
    st_res = tpath.stat()
  except OSError:
    return False
  cur_off = int(state.get("transcript_offset") or 0)
  cur_ino = int(state.get("transcript_inode") or 0)
  prev_path = str(state.get("transcript_path") or "")
  switched = bool(prev_path and prev_path != transcript_path)
  rotated = bool(
      switched
      or (cur_ino > 0 and st_res.st_ino != cur_ino)
      or st_res.st_size < cur_off
  )
  if not rotated and st_res.st_size <= cur_off:
    return False
  read_off = 0 if rotated else cur_off
  try:
    peek_steps, _, _ = transcript_mod.iter_transcript_steps(
        tpath,
        offset=read_off,
        prev_inode=None if read_off == 0 else (cur_ino or None),
    )
  except Exception:
    return False
  has_int_step = isinstance(step_idx, int) and not isinstance(step_idx, bool)
  prev_sig = emitted_tool_sigs.get(str(step_idx)) if has_int_step else None
  stopped_steps_set = {
      s_i
      for s_i in stopped_tool_steps
      if isinstance(s_i, int) and not isinstance(s_i, bool) and s_i >= 0
  }
  turn1_emitted_any_tool = bool(
      stopped_steps_set
      and any(s_i in emitted_steps for s_i in stopped_steps_set)
  )
  min_stopped_step = min(stopped_steps_set) if stopped_steps_set else None
  skipped_own_uh = False
  seen_later_user_input = False
  for s in peek_steps:
    if not isinstance(s, Mapping):
      continue
    if str(s.get("type") or "").upper() == "USER_INPUT":
      s_text = transcript_mod.extract_user_request_text(
          str(s.get("content") or "")
      )
      s_uh = transcript_mod.user_input_hash(s_text) if s_text else ""
      s_u_idx = s.get("step_index")
      s_u_has_int = (
          isinstance(s_u_idx, int)
          and not isinstance(s_u_idx, bool)
          and s_u_idx >= 0
      )
      after_stopped_tool = bool(
          s_u_has_int
          and min_stopped_step is not None
          and s_u_idx >= min_stopped_step
      )
      if (
          undrained_user_hash
          and not skipped_own_uh
          and not rotated
          and not turn1_emitted_any_tool
          and not after_stopped_tool
          and s_uh == undrained_user_hash
      ):
        skipped_own_uh = True
        continue
      if (
          not rotated
          and has_int_step
          and s_u_has_int
          and step_idx < s_u_idx
      ):
        seen_later_user_input = True
        continue
      return True
    if not transcript_mod.step_is_tool_step(s):
      continue
    s_idx = s.get("step_index")
    s_has_int = isinstance(s_idx, int) and not isinstance(s_idx, bool)
    if has_int_step:
      if s_has_int and s_idx == step_idx:
        if rotated or seen_later_user_input:
          return True
        if prev_sig is not None:
          if not transcript_mod._tool_sig_matches(
              s, prev_sig, privacy_mode=privacy_mode
          ):
            return True
        else:
          return True
    else:
      s_name, s_cid = transcript_mod._step_tool_identity(s)
      if tool_call_id and s_cid and s_cid != tool_call_id:
        continue
      if not (tool_call_id and s_cid and s_cid == tool_call_id):
        s_stype = str(s.get("type") or "").upper()
        s_tool = s_name or ("" if s_stype in ("GENERIC", "TOOL") else s_stype.lower())
        if (
            tool_name
            and tool_name != "unknown"
            and s_tool
            and s_tool != "unknown"
            and not (
                transcript_mod._tool_names_compatible(s_tool, tool_name)
                or transcript_mod.unhooked_tool_matches_hook(s_tool, tool_name)
                or transcript_mod.unhooked_tool_matches_hook(tool_name, s_tool)
            )
        ):
          continue
      if rotated:
        return True
      if s_has_int:
        s_prev_sig = emitted_tool_sigs.get(str(s_idx))
        if s_prev_sig is not None:
          if not transcript_mod._tool_sig_matches(
              s, s_prev_sig, privacy_mode=privacy_mode
          ):
            return True
        else:
          return True
  return False


def _unread_steps(
    state: Mapping[str, Any], transcript_path: str, *, transcript_mod: Any
) -> tuple[list[Mapping[str, Any]], bool]:
  """Returns the unread steps and whether the transcript starts over."""
  offset = int(state.get("transcript_offset") or 0)
  inode = int(state.get("transcript_inode") or 0)
  prev_path = str(state.get("transcript_path") or "")
  try:
    st_info = os.stat(transcript_path)
    starts_over = bool(
        (prev_path and prev_path != transcript_path)
        or (inode > 0 and st_info.st_ino != inode)
        or st_info.st_size < offset
    )
    if starts_over:
      offset = 0
    unread, _, _ = transcript_mod.iter_transcript_steps(
        Path(transcript_path),
        offset=offset,
        prev_inode=(inode or None) if offset else None,
    )
  except Exception:
    return [], True
  return [step for step in unread if isinstance(step, Mapping)], starts_over


def _unread_lines_are_of_call(
    state: Mapping[str, Any],
    transcript_path: str,
    step_idx: int | None,
    ended_ms: Any,
    *,
    same_id: bool,
    undrained_user_hash: str,
    transcript_mod: Any,
) -> bool:
  """Returns True if the unread line at `step_idx` is that of a stopped call.

  The ID of the call tells so, or that the line is not from after its end. A line
  that follows the next prompt and is numbered after it is of a new call.
  """
  unread, starts_over = _unread_steps(
      state, transcript_path, transcript_mod=transcript_mod
  )
  found = False
  prompt_idx: Any = None
  for step in unread if step_idx is not None else ():
    if str(step.get("type") or "").upper() == "USER_INPUT":
      text = transcript_mod.extract_user_request_text(
          str(step.get("content") or "")
      )
      if (
          undrained_user_hash
          and text
          and transcript_mod.user_input_hash(text) == undrained_user_hash
      ):
        undrained_user_hash = ""
      elif not starts_over:
        prompt_idx = step.get("step_index")
    elif step.get("step_index") == step_idx and transcript_mod.step_is_tool_step(
        step
    ):
      floor_ms, _ = transcript_mod._created_bounds_ms(step.get("created_at"))
      if (isinstance(prompt_idx, int) and prompt_idx < step_idx) or not (
          same_id
          or (
              floor_ms is not None
              and floor_ms <= transcript_mod._nonneg_int(ended_ms)
          )
      ):
        return False
      found = True
  return found


def _unread_line_of_hook(
    state: Mapping[str, Any],
    transcript_path: str,
    step_idx: int | None,
    tool_call_id: str,
    hook_result: str,
    *,
    repeats_failure: bool,
    transcript_mod: Any,
) -> bool:
  """Returns True if the active turn has an unread line of the hook's call.

  The line then is no older than the turn and has the hook's ID or output, and
  not another one. If the hook `repeats_failure` of an older call, only the same
  output at a time after the turn's start will do.
  """
  found = False
  turn_ms = int(
      state.get("turn_started_ms") or state.get("invocation_start_ms") or 0
  )
  for step in _unread_steps(
      state, transcript_path, transcript_mod=transcript_mod
  )[0]:
    if str(step.get("type") or "").upper() == "USER_INPUT":
      found = False
    if not transcript_mod.step_is_tool_step(step):
      continue
    line_id = transcript_mod._step_tool_identity(step)[1]
    if line_id and tool_call_id and line_id != tool_call_id:
      continue
    if (
        step.get("step_index") != step_idx
        if step_idx is not None
        else not line_id or line_id != tool_call_id
    ):
      continue
    floor_ms, ceil_ms = transcript_mod._created_bounds_ms(step.get("created_at"))
    if ceil_ms is not None and ceil_ms < turn_ms:
      continue
    if _hook_output_differs(hook_result, str(step.get("content") or "")):
      continue
    if _same_output(hook_result, step):
      found = found or not repeats_failure or (
          floor_ms is not None and floor_ms >= turn_ms
      )
    elif line_id and not repeats_failure:
      found = True
  return found


def _unread_before_next_prompt(
    state: Mapping[str, Any],
    transcript_path: str,
    step_idx: int | None,
    *,
    undrained_user_hash: str,
    transcript_mod: Any,
) -> list[Mapping[str, Any]] | None:
  """Returns the unread steps of a stopped turn if the next prompt is there too.

  Returns None without an unread new prompt, for a transcript that starts over,
  and if a tool line follows the prompt at `step_idx`, or anywhere without one.
  """
  unread, starts_over = _unread_steps(
      state, transcript_path, transcript_mod=transcript_mod
  )
  if starts_over:
    return None
  before: list[Mapping[str, Any]] = []
  new_prompt = False
  for step in unread:
    if new_prompt:
      if step_idx in (
          None, step.get("step_index")
      ) and transcript_mod.step_is_tool_step(step):
        return None
      continue
    if str(step.get("type") or "").upper() == "USER_INPUT":
      text = transcript_mod.extract_user_request_text(
          str(step.get("content") or "")
      )
      if (
          before
          or not undrained_user_hash
          or not text
          or transcript_mod.user_input_hash(text) != undrained_user_hash
      ):
        new_prompt = True
        continue
      # The stopped turn's own prompt, which is not read yet either.
      undrained_user_hash = ""
    before.append(step)
  return before if new_prompt else None


def _step_meta_spans(
    step_tool_meta: Mapping[str, Any],
    step_tool_meta_queue: Mapping[str, list[dict[str, Any]]],
    s_key: str,
) -> set[str]:
  spans: set[str] = set()
  primary = step_tool_meta.get(s_key)
  if isinstance(primary, Mapping) and primary.get("span_id"):
    spans.add(str(primary["span_id"]))
  queued = step_tool_meta_queue.get(s_key)
  if isinstance(queued, list):
    for item in queued:
      if isinstance(item, Mapping) and item.get("span_id"):
        spans.add(str(item["span_id"]))
  return spans


def _is_tool_line_at(
    step: Mapping[str, Any], step_idx: int, transcript_mod: Any
) -> bool:
  idx = step.get("step_index")
  return (
      isinstance(idx, int)
      and not isinstance(idx, bool)
      and idx == step_idx
      and transcript_mod.step_is_tool_step(step)
  )


def _split_after_known_line(
    steps: list[dict[str, Any]],
    step_idx: int,
    last_line_sig: str,
    open_calls: int,
    started_ms: int,
    *,
    transcript_mod: Any,
    privacy_mode: str,
    own_call_id: str = "",
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
  """Splits a transcript read again after the last tool line known at a step.

  `last_line_sig` is the signature of that line. If the rewrite changed it, the
  last lines at the step are new, one for each of the `open_calls` without one.
  The newest of these started at `started_ms`, so no older line is its own,
  unless it has `own_call_id`, the ID that no other call at the step has.
  """
  lines = [
      pos
      for pos, step in enumerate(steps)
      if _is_tool_line_at(step, step_idx, transcript_mod)
  ]
  for pos in lines:
    if transcript_mod._tool_sig_matches(
        steps[pos], last_line_sig, privacy_mode=privacy_mode
    ):
      return steps[: pos + 1], steps[pos + 1 :]
  older = 0
  for pos in lines:
    _, ceil_ms = transcript_mod._created_bounds_ms(steps[pos].get("created_at"))
    older += ceil_ms is not None and ceil_ms < started_ms
  known = lines[: max(0, len(lines) - open_calls, older - open_calls + 1)]
  if own_call_id:
    for i, pos in enumerate(known):
      if transcript_mod._step_tool_identity(steps[pos])[1] == own_call_id:
        known = known[:i]
        break
  split = known[-1] + 1 if known else 0
  return steps[:split], steps[split:]


def _extract_bounds_map(
    state: Mapping[str, Any],
) -> dict[int, dict[str, int]]:
  raw = state.get("llm_call_bounds")
  if not isinstance(raw, Mapping):
    return {}
  out: dict[int, dict[str, int]] = {}
  for k, v in raw.items():
    if not isinstance(v, Mapping):
      continue
    try:
      call_i = int(k)
    except (TypeError, ValueError):
      continue
    if call_i < 0:
      continue
    entry: dict[str, int] = {}
    for bkey in ("min", "exact"):
      bval = v.get(bkey)
      if isinstance(bval, int) and not isinstance(bval, bool) and bval >= 0:
        entry[bkey] = bval
    if entry:
      out[call_i] = entry
  return out


def _safe_nonneg_int(raw: Any, default: int = 0) -> int:
  if raw is None or isinstance(raw, (bool, float)):
    return default
  try:
    val = int(raw)
  except (TypeError, ValueError, OverflowError):
    return default
  return val if val >= 0 else default


def _record_llm_call_bound(
    llm_call_bounds: dict[str, dict[str, int]],
    call_idx: int | None,
    *,
    min_step: int | None = None,
    exact_step: int | None = None,
    text_fallback: bool = False,
) -> None:
  if call_idx is None or isinstance(call_idx, bool) or call_idx < 0:
    return
  key = str(call_idx)
  entry = llm_call_bounds.get(key)
  if not isinstance(entry, dict):
    entry = {}
  if (
      isinstance(min_step, int)
      and not isinstance(min_step, bool)
      and min_step >= 0
  ):
    existing_min = entry.get("min")
    if (
        isinstance(existing_min, int)
        and not isinstance(existing_min, bool)
        and existing_min >= 0
    ):
      entry["min"] = max(existing_min, min_step)
    else:
      entry["min"] = min_step
    existing_exact = entry.get("exact")
    if (
        isinstance(existing_exact, int)
        and not isinstance(existing_exact, bool)
        and entry["min"] > existing_exact
    ):
      entry.pop("exact", None)
  if (
      isinstance(exact_step, int)
      and not isinstance(exact_step, bool)
      and exact_step >= 0
  ):
    existing_min = entry.get("min")
    has_existing_min = (
        isinstance(existing_min, int)
        and not isinstance(existing_min, bool)
        and existing_min >= 0
    )
    if not has_existing_min or exact_step >= existing_min:
      entry["exact"] = exact_step
      entry["min"] = exact_step
  if text_fallback:
    entry["text_fallback"] = 1
  if entry:
    llm_call_bounds[key] = entry


def _call_step_interval(
    call_idx: int,
    bounds_map: Mapping[int, Mapping[str, int]],
) -> tuple[int | None, int | None]:
  """Returns [lo, hi) step_index bounds implied for call_idx."""
  lo: int | None = None
  hi: int | None = None
  own = bounds_map.get(call_idx)
  if isinstance(own, Mapping):
    exact = own.get("exact")
    if isinstance(exact, int) and not isinstance(exact, bool) and exact >= 0:
      return exact, exact + 1
    bmin = own.get("min")
    if isinstance(bmin, int) and not isinstance(bmin, bool) and bmin >= 0:
      lo = bmin
  for other_call, other_bounds in bounds_map.items():
    if other_call >= call_idx or not isinstance(other_bounds, Mapping):
      continue
    o_exact = other_bounds.get("exact")
    if isinstance(o_exact, int) and not isinstance(o_exact, bool) and o_exact >= 0:
      lo = (o_exact + 1) if lo is None else max(lo, o_exact + 1)
    o_min = other_bounds.get("min")
    if isinstance(o_min, int) and not isinstance(o_min, bool) and o_min >= 0:
      lo = o_min if lo is None else max(lo, o_min)
  min_upper = lo if lo is not None else 0
  for other_call, other_bounds in bounds_map.items():
    if other_call <= call_idx or not isinstance(other_bounds, Mapping):
      continue
    for bkey in ("min", "exact"):
      bval = other_bounds.get(bkey)
      if (
          isinstance(bval, int)
          and not isinstance(bval, bool)
          and bval > min_upper
      ):
        hi = bval if hi is None else min(hi, bval)
  return lo, hi


def _step_in_interval(
    step_idx: int, interval: tuple[int | None, int | None]
) -> bool:
  lo, hi = interval
  if lo is not None and step_idx < lo:
    return False
  if hi is not None and step_idx >= hi:
    return False
  return True


def _merge_planner_meta_in_transcript_order(
    matched_meta: list[dict[str, int | None]],
    emitted_meta: list[dict[str, int | None]],
) -> list[dict[str, int | None]]:
  if not matched_meta:
    return emitted_meta
  if not emitted_meta:
    return matched_meta
  tagged: list[tuple[int, int, int, dict[str, int | None]]] = []
  for seq, item in enumerate(matched_meta):
    s_idx = item.get("step_index")
    has_idx = isinstance(s_idx, int) and not isinstance(s_idx, bool)
    tagged.append((0 if has_idx else 1, s_idx if has_idx else 0, seq, item))
  base_seq = len(matched_meta)
  for seq, item in enumerate(emitted_meta):
    s_idx = item.get("step_index")
    has_idx = isinstance(s_idx, int) and not isinstance(s_idx, bool)
    tagged.append(
        (0 if has_idx else 1, s_idx if has_idx else 0, base_seq + seq, item)
    )
  tagged.sort(key=lambda t: (t[0], t[1], t[2]))
  return [t[3] for t in tagged]


def _advance_turn_tx_floor(
    cur_floor: int,
    planner_meta: list[dict[str, int | None]],
    *,
    max_call_floor: int | None = None,
    err_call_floor: int | None = None,
) -> int:
  if not planner_meta:
    return max(0, int(cur_floor or 0))
  out = max(0, int(cur_floor or 0))
  has_non_err_or_explicit = False
  unindexed_err = 0
  for meta in planner_meta:
    c_idx = meta.get("call_index")
    if isinstance(c_idx, int) and not isinstance(c_idx, bool) and c_idx >= 0:
      has_non_err_or_explicit = True
      out = max(out, c_idx + 1)
    elif meta.get("is_error"):
      unindexed_err += 1
    else:
      has_non_err_or_explicit = True
      prev_out = out
      out += 1
      if max_call_floor is not None and out > max_call_floor:
        out = max(prev_out, max_call_floor)
  if unindexed_err > 0 and not has_non_err_or_explicit:
    eff_err_cap = err_call_floor if err_call_floor is not None else max_call_floor
    if eff_err_cap is not None:
      out = min(out + unindexed_err, max(out, eff_err_cap))
    else:
      out += unindexed_err
  return out


def _current_call_floor_cap(
    st: Mapping[str, Any], incoming_call_num: int | None = None
) -> int | None:
  if (
      isinstance(incoming_call_num, int)
      and not isinstance(incoming_call_num, bool)
      and incoming_call_num > 0
  ):
    return incoming_call_num
  cur_c = st.get("current_call_index")
  if isinstance(cur_c, int) and not isinstance(cur_c, bool) and cur_c >= 0:
    return cur_c + 1
  return None


def _update_last_stopped_et_ec(
    lst_dict: dict[str, Any],
    planner_meta: list[dict[str, int | None]],
    *,
    rewound: bool = False,
) -> bool:
  eff_meta = (
      [
          m
          for m in planner_meta
          if isinstance(m.get("step_index"), int)
          and not isinstance(m.get("step_index"), bool)
      ]
      if rewound
      else planner_meta
  )
  if not eff_meta:
    return False
  changed = False
  prev_et = int(lst_dict.get("et") or 0)
  new_et = _advance_turn_tx_floor(prev_et, eff_meta)
  if new_et > prev_et:
    lst_dict["et"] = new_et
    changed = True
  ec_set = {
      int(c)
      for c in (lst_dict.get("ec") or ())
      if isinstance(c, int) and not isinstance(c, bool) and c >= 0
  }
  prev_ec_len = len(ec_set)
  for m in eff_meta:
    c_idx = m.get("call_index")
    if isinstance(c_idx, int) and not isinstance(c_idx, bool) and c_idx >= 0:
      ec_set.add(c_idx)
  if len(ec_set) > prev_ec_len:
    lst_dict["ec"] = sorted(ec_set)[-32:]
    changed = True
  return changed


def _record_emitted_planner_calls(
    emitted_rows: list[dict[str, Any]],
    emitted_planner_call_indices: set[int],
    emitted_planner_step_calls: dict[str, int] | None = None,
    *,
    emitted_planner_meta: list[dict[str, int | None]] | None = None,
) -> None:
  if emitted_planner_meta is not None:
    for meta in emitted_planner_meta:
      c_idx = meta.get("call_index")
      if isinstance(c_idx, int) and not isinstance(c_idx, bool) and c_idx >= 0:
        emitted_planner_call_indices.add(c_idx)
        if emitted_planner_step_calls is not None:
          s_idx = meta.get("step_index")
          if isinstance(s_idx, int) and not isinstance(s_idx, bool) and s_idx >= 0:
            emitted_planner_step_calls[str(s_idx)] = c_idx
    return
  for row in emitted_rows:
    if row.get("event_type") not in ("LLM_RESPONSE", "LLM_ERROR"):
      continue
    raw_attrs = row.get("attributes")
    if isinstance(raw_attrs, str):
      try:
        row_attrs = json.loads(raw_attrs)
      except ValueError:
        continue
    elif isinstance(raw_attrs, Mapping):
      row_attrs = raw_attrs
    else:
      continue
    if not isinstance(row_attrs, Mapping):
      continue
    c_idx = row_attrs.get("call_index")
    if isinstance(c_idx, int) and not isinstance(c_idx, bool) and c_idx >= 0:
      emitted_planner_call_indices.add(c_idx)
      if emitted_planner_step_calls is not None:
        s_idx = row_attrs.get("step_index")
        if isinstance(s_idx, int) and not isinstance(s_idx, bool) and s_idx >= 0:
          emitted_planner_step_calls[str(s_idx)] = c_idx


def _planner_call_indices_for_steps(
    state: dict[str, Any],
    steps: list[dict[str, Any]],
    pending_llm_call_indices: list[int],
    explicit_call_num: int | None = None,
    *,
    emitted_steps: set[int] | None = None,
    emitted_planner_call_indices: set[int] | None = None,
    strict_ambiguous: bool = False,
    transcript_mod: Any = None,
    inferred_out: list[bool] | None = None,
    explicit_call_output: str = "",
    explicit_call_thinking: str = "",
    explicit_call_model: str = "",
    min_explicit_step: int | None = None,
    explicit_call_output_truncated: bool = False,
    explicit_call_thinking_truncated: bool = False,
) -> list[int | None]:
  seen_step_indices: set[int] = set()
  explicit_call_indices: list[int] = []
  target_steps: list[int | None] = []
  tx_mod = transcript_mod
  target_step_objs: list[dict[str, Any]] = []
  target_is_tool_only: list[bool] = []
  for s in steps:
    s_idx = s.get("step_index")
    has_int_idx = isinstance(s_idx, int) and not isinstance(s_idx, bool)
    if has_int_idx and emitted_steps is not None and s_idx in emitted_steps:
      continue
    stype_u = str(s.get("type") or "").upper()
    if stype_u == "ERROR_MESSAGE":
      if tx_mod is None:
        pkg = __package__ or ""
        tx_mod = importlib.import_module(
            f"{pkg}.transcript" if pkg else "transcript"
        )
      if tx_mod._is_denied_tool_error(s):
        continue
      raw_err_call = s.get("call_index")
      if (
          isinstance(raw_err_call, int)
          and not isinstance(raw_err_call, bool)
          and raw_err_call >= 0
      ):
        explicit_call_indices.append(raw_err_call)
      continue
    if stype_u != "PLANNER_RESPONSE":
      continue
    if has_int_idx:
      if s_idx in seen_step_indices:
        continue
      seen_step_indices.add(s_idx)
    raw_step_call = s.get("call_index")
    if (
        isinstance(raw_step_call, int)
        and not isinstance(raw_step_call, bool)
        and raw_step_call >= 0
    ):
      explicit_call_indices.append(raw_step_call)
      continue
    target_steps.append(s_idx if has_int_idx else None)
    target_step_objs.append(s)
    has_text = any(
        str(s.get(k) or "").strip()
        for k in ("content", "response", "text", "thinking")
    )
    target_is_tool_only.append(
        bool(s.get("tool_calls"))
        and not has_text
        and not bool(s.get("truncated_fields"))
    )
  for exp_call in explicit_call_indices:
    if exp_call in pending_llm_call_indices:
      pending_llm_call_indices.remove(exp_call)
  if not target_steps:
    if inferred_out is not None:
      inferred_out[:] = []
    return []

  already_emitted_calls: set[int] = (
      set(emitted_planner_call_indices)
      if emitted_planner_call_indices is not None
      else {
          int(x)
          for x in state.get("emitted_planner_call_indices", [])
          if isinstance(x, int) and not isinstance(x, bool) and x >= 0
      }
  )
  candidates: list[int] = []
  for c in pending_llm_call_indices:
    if isinstance(c, int) and not isinstance(c, bool) and c >= 0 and c not in candidates:
      candidates.append(c)
  fill = (
      explicit_call_num
      if explicit_call_num is not None
      else state.get("current_call_index")
  )
  valid_fill = (
      isinstance(fill, int) and not isinstance(fill, bool) and fill >= 0
  )
  if valid_fill and fill not in candidates and fill not in already_emitted_calls:
    candidates.append(fill)
  if not candidates:
    if inferred_out is not None:
      inferred_out[:] = [False] * len(target_steps)
    return [None] * len(target_steps)

  bounds_map = _extract_bounds_map(state)
  raw_bounds = state.get("llm_call_bounds")
  text_fallback_calls: set[int] = set()
  if isinstance(raw_bounds, Mapping):
    for bk, bv in raw_bounds.items():
      if isinstance(bv, Mapping) and bv.get("text_fallback") == 1:
        try:
          bi = int(bk)
        except (TypeError, ValueError):
          continue
        if bi >= 0:
          text_fallback_calls.add(bi)

  def _cand_compatible(pos: int, cand: int) -> bool:
    if target_is_tool_only[pos] and cand in text_fallback_calls:
      return False
    s_idx = target_steps[pos]
    return s_idx is None or _step_in_interval(
        s_idx, _call_step_interval(cand, bounds_map)
    )

  assigned: list[int | None] = [None] * len(target_steps)
  inferred: list[bool] = [False] * len(target_steps)
  used_calls: set[int] = set()

  # Phase 1: resolve planner steps uniquely constrained by recorded call step
  # boundaries (initialNumSteps / stepIdx) without shifting earlier calls onto
  # later call indices. text_fallback_calls acts strictly as a veto against
  # binding a text-fallback call onto a tool-only step, never as a positive
  # heuristic to narrow ambiguous candidates without step bounds.
  if bounds_map:
    while True:
      progress = False
      unassigned = [i for i, a in enumerate(assigned) if a is None]
      avail = [c for c in candidates if c not in used_calls]
      if not unassigned or not avail:
        break
      feasible: dict[int, list[int]] = {}
      for pos in unassigned:
        s_idx = target_steps[pos]
        if s_idx is None:
          feasible[pos] = list(avail)
        else:
          feasible[pos] = [
              c
              for c in avail
              if _step_in_interval(s_idx, _call_step_interval(c, bounds_map))
          ]
      for pos in unassigned:
        s_idx = target_steps[pos]
        if s_idx is None:
          continue
        cands = feasible[pos]
        if len(cands) != 1:
          continue
        cand = cands[0]
        if cand in used_calls:
          continue
        if not _cand_compatible(pos, cand):
          continue
        is_exact = bounds_map.get(cand, {}).get("exact") == s_idx
        shared_with_other = any(
            other_pos != pos and cand in feasible[other_pos]
            for other_pos in unassigned
        )
        if is_exact or not shared_with_other:
          assigned[pos] = cand
          used_calls.add(cand)
          progress = True
      if not progress:
        break

  # Phase 2: resolve remaining unassigned steps against remaining candidates.
  rem_pos = [i for i, a in enumerate(assigned) if a is None]
  rem_cands = [c for c in candidates if c not in used_calls]
  if rem_pos and rem_cands:
    rem_pending = [c for c in rem_cands if c in pending_llm_call_indices]
    if len(rem_pos) == len(rem_cands):
      match_cands = rem_cands
    elif (
        explicit_call_num is None
        and rem_pending
        and len(rem_pos) == len(rem_pending)
    ):
      match_cands = rem_pending
    else:
      match_cands = []
    if match_cands:
      all_compat = all(
          _cand_compatible(pos, cand)
          for pos, cand in zip(rem_pos, match_cands)
      )
      if all_compat:
        # Two branches reach here:
        # 1. Exact cardinality (`match_cands = rem_cands`,
        #    `len(rem_pos) == len(rem_cands)`): pairs all remaining transcript
        #    steps 1-to-1 in chronological order with all remaining calls (e.g.
        #    a 1-call turn or complete multi-call Stop flush) and stays
        #    confirmed (`is_ambig=False`, `inferred=False`).
        # 2. Pending-call subset (`match_cands = rem_pending`, where
        #    `explicit_call_num is None` and `len(rem_pos) == len(rem_pending)`
        #    with extra candidate calls left in `rem_cands`, so
        #    `len(rem_cands) > len(rem_pos)`): pairs against the pending
        #    fallback subset, but marks each match ambiguous (`is_ambig=True`,
        #    `inferred=True`).
        is_ambig = len(rem_cands) > len(rem_pos)
        for pos, cand in zip(rem_pos, match_cands):
          assigned[pos] = cand
          used_calls.add(cand)
          if is_ambig:
            inferred[pos] = True
    elif not strict_ambiguous:
      is_ambig = len(rem_cands) > len(rem_pos)
      for pos, cand in zip(rem_pos, rem_cands):
        if _cand_compatible(pos, cand):
          assigned[pos] = cand
          used_calls.add(cand)
          if is_ambig:
            inferred[pos] = True
    elif explicit_call_num is not None and explicit_call_num in rem_cands:
      exp_out = explicit_call_output.strip()
      exp_think = explicit_call_thinking.strip()
      exp_model = explicit_call_model.strip()

      def _field_is_truncated(raw_trunc: Any, names: tuple[str, ...]) -> bool:
        if not raw_trunc:
          return False
        if isinstance(raw_trunc, (list, tuple, set, frozenset)):
          return any(
              isinstance(item, str) and item.strip().lower() in names
              for item in raw_trunc
          )
        if isinstance(raw_trunc, Mapping):
          return any(
              isinstance(k, str) and k.strip().lower() in names and bool(v)
              for k, v in raw_trunc.items()
          )
        if isinstance(raw_trunc, str):
          return raw_trunc.strip().lower() in names
        return bool(raw_trunc)

      def _step_text_field(step_obj: Mapping[str, Any]) -> str:
        for key in ("content", "response", "text"):
          val = str(step_obj.get(key) or "")
          if val:
            return val
        return ""

      def _strip_trunc_marker(
          text: str, *, field_truncated: bool
      ) -> tuple[str, bool]:
        if text.endswith("...[TRUNCATED]"):
          return text[: -len("...[TRUNCATED]")].rstrip(), True
        if field_truncated:
          if text.endswith("..."):
            return text[:-3].rstrip(), True
          return text, True
        return text, False

      def _text_matches(
          step_text: str,
          exp_text: str,
          *,
          step_truncated: bool,
          exp_truncated: bool = False,
      ) -> bool:
        if step_text == exp_text:
          return True
        if not step_text or not exp_text:
          return False
        step_stem, step_is_trunc = _strip_trunc_marker(
            step_text, field_truncated=step_truncated
        )
        exp_stem, exp_is_trunc = _strip_trunc_marker(
            exp_text, field_truncated=exp_truncated
        )
        if (
            step_is_trunc
            and len(step_stem) >= 16
            and exp_stem.startswith(step_stem)
        ):
          return True
        if (
            exp_is_trunc
            and len(exp_stem) >= 16
            and step_stem.startswith(exp_stem)
        ):
          return True
        return False

      def _matches_explicit(pos: int) -> bool:
        if not _cand_compatible(pos, explicit_call_num):
          return False
        s_idx = target_steps[pos]
        if (
            min_explicit_step is not None
            and s_idx is not None
            and s_idx < min_explicit_step
        ):
          return False
        step_obj = target_step_objs[pos]
        s_model = str(step_obj.get("model") or "").strip()
        if s_model and exp_model and s_model != exp_model:
          return False
        raw_trunc = step_obj.get("truncated_fields")
        content_trunc = _field_is_truncated(
            raw_trunc, ("content", "response", "text")
        )
        thinking_trunc = _field_is_truncated(raw_trunc, ("thinking",))
        s_content = _step_text_field(step_obj)
        s_thinking = str(step_obj.get("thinking") or "")
        if exp_out:
          if not _text_matches(
              s_content.strip(),
              exp_out,
              step_truncated=content_trunc,
              exp_truncated=explicit_call_output_truncated,
          ):
            return False
          if (
              exp_think
              and s_thinking.strip()
              and not _text_matches(
                  s_thinking.strip(),
                  exp_think,
                  step_truncated=thinking_trunc,
                  exp_truncated=explicit_call_thinking_truncated,
              )
          ):
            return False
          return True
        if exp_think:
          return not s_content.strip() and _text_matches(
              s_thinking.strip(),
              exp_think,
              step_truncated=thinking_trunc,
              exp_truncated=explicit_call_thinking_truncated,
          )
        if explicit_call_output:
          return s_content == explicit_call_output
        if explicit_call_thinking:
          return not s_content and s_thinking == explicit_call_thinking
        return False

      def _contradicts_explicit(pos: int) -> bool:
        if not _cand_compatible(pos, explicit_call_num):
          return True
        s_idx = target_steps[pos]
        if (
            min_explicit_step is not None
            and s_idx is not None
            and s_idx < min_explicit_step
        ):
          return True
        step_obj = target_step_objs[pos]
        s_model = str(step_obj.get("model") or "").strip()
        if s_model and exp_model and s_model != exp_model:
          return True
        raw_trunc = step_obj.get("truncated_fields")
        content_trunc = _field_is_truncated(
            raw_trunc, ("content", "response", "text")
        )
        thinking_trunc = _field_is_truncated(raw_trunc, ("thinking",))
        s_content = _step_text_field(step_obj)
        s_thinking = str(step_obj.get("thinking") or "")
        if exp_out:
          if not content_trunc:
            sc = s_content.strip()
            if not _text_matches(
                sc,
                exp_out,
                step_truncated=False,
                exp_truncated=explicit_call_output_truncated,
            ):
              return True
          if (
              not thinking_trunc
              and exp_think
              and s_thinking.strip()
              and not _text_matches(
                  s_thinking.strip(),
                  exp_think,
                  step_truncated=False,
                  exp_truncated=explicit_call_thinking_truncated,
              )
          ):
            return True
          return False
        if exp_think:
          if s_content.strip():
            return True
          if not thinking_trunc:
            st_s = s_thinking.strip()
            if not _text_matches(
                st_s,
                exp_think,
                step_truncated=False,
                exp_truncated=explicit_call_thinking_truncated,
            ):
              return True
          return False
        if explicit_call_output:
          return bool(s_content.strip())
        if explicit_call_thinking:
          return bool(s_content.strip() or s_thinking.strip())
        return False

      matching_pos = [pos for pos in rem_pos if _matches_explicit(pos)]
      if matching_pos:
        match_pos = matching_pos[-1]
        assigned[match_pos] = explicit_call_num
        used_calls.add(explicit_call_num)
        rem_pos_after = [i for i, a in enumerate(assigned) if a is None]
        rem_cands_after = [c for c in candidates if c not in used_calls]
        if (
            rem_pos_after
            and len(rem_pos_after) == len(rem_cands_after)
            and all(
                _cand_compatible(pos, cand)
                for pos, cand in zip(rem_pos_after, rem_cands_after)
            )
        ):
          for pos, cand in zip(rem_pos_after, rem_cands_after):
            assigned[pos] = cand
            used_calls.add(cand)
      elif all(_contradicts_explicit(pos) for pos in rem_pos):
        other_pending = [
            c
            for c in rem_cands
            if c in pending_llm_call_indices and c != explicit_call_num
        ]
        if (
            other_pending
            and len(rem_pos) == len(other_pending)
            and all(
                _cand_compatible(pos, cand)
                for pos, cand in zip(rem_pos, other_pending)
            )
        ):
          for pos, cand in zip(rem_pos, other_pending):
            assigned[pos] = cand
            inferred[pos] = True
            used_calls.add(cand)

  if used_calls and pending_llm_call_indices:
    pending_llm_call_indices[:] = [
        c for c in pending_llm_call_indices if c not in used_calls
    ]
  if inferred_out is not None:
    inferred_out[:] = inferred
  return assigned


def _clear_reply_text(state: dict[str, Any]) -> None:
  state["last_assistant_text"] = ""
  state["last_assistant_text_bytes"] = 0
  state["last_assistant_text_truncated"] = False


def _update_last_assistant_from_steps(
    state: dict[str, Any],
    steps: list[dict[str, Any]],
    *,
    state_mod: Any,
    privacy_mode: str,
) -> None:
  last_text = ""
  for step in steps:
    if str(step.get("type") or "").upper() == "PLANNER_RESPONSE":
      text = str(step.get("content") or "")
      if text:
        last_text = text
      model = str(step.get("model") or "")
      if model:
        state["last_model"] = model
  # Only the newest reply is kept, so redact just that one.
  if last_text:
    state_mod.remember_reply_text(state, last_text, privacy_mode)


def _steps_repeat_prompt_hash(
    steps: list[dict[str, Any]], target_hash: str, transcript_mod: Any
) -> bool:
  if not target_hash:
    return False
  for step in steps:
    if str(step.get("type") or "").upper() != "USER_INPUT":
      continue
    u_text = transcript_mod.extract_user_request_text(
        str(step.get("content") or "")
    )
    if u_text and transcript_mod.user_input_hash(u_text) == target_hash:
      return True
  return False


def _has_unexpanded_tilde(path: str | os.PathLike[str]) -> bool:
  return os.fspath(path).lstrip().startswith("~")


def _dot_tilde_path(raw: str | os.PathLike[str]) -> str | None:
  """``raw`` taken against the current directory if it is ``./~name``, else None.

  pathlib drops a leading ``./`` (``.\\`` on Windows), which would turn
  ``./~name`` into ``~name``, a path in a home directory. The rest is joined to
  ``os.getcwd()`` as given, never normalized, so the system resolves a ``..``
  after a link or a missing directory, as it does in ``./name/../x``. A path
  that cannot be taken against the current directory (it holds a NUL byte, or
  ``os.getcwd()`` gives no full path, as when the current directory is gone) is
  returned in its ``~`` form, which callers refuse as a ``~`` that cannot be
  expanded.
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
) -> str:
  """Expands ``~user``; ``home_path`` is what ``~`` expands to, or None."""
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
    return cleaned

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
      return cleaned
    if not _has_unexpanded_tilde(expanded_user) and expanded_user.is_absolute():
      user_dir = expanded_user

  if user_dir is None:
    return cleaned
  suffix = rest.lstrip("/\\")
  if not suffix:
    return str(user_dir)
  return str(user_dir / f"./{suffix}")


def _expand_workspace_home(
    raw: str,
    env: Mapping[str, str] | None = None,
    *,
    config_mod: Any = None,
) -> str:
  """Expands ``~`` / ``~/`` / ``~\\`` without calling ``realpath``.

  A ``./~name`` path is taken against the current directory (see
  _dot_tilde_path()), with or without config.py.
  """
  cleaned = raw.strip()
  if not cleaned:
    return ""
  anchored = _dot_tilde_path(cleaned)
  if anchored is not None:
    return anchored
  if config_mod is None:
    pkg = __package__ or ""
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
    return str(expand_fn(cleaned, env))
  active_env = os.environ if env is None else env
  if cleaned.startswith("~"):
    home = (active_env.get("HOME") or "").strip() or (
        active_env.get("USERPROFILE") or ""
    ).strip()
    if not home and os.name == "nt":
      homedrive = (active_env.get("HOMEDRIVE") or "").strip()
      homepath = (active_env.get("HOMEPATH") or "").strip()
      if homedrive and homepath and homepath[:1] in ("/", "\\"):
        home = homedrive + homepath
    if (
        not home
        and os.name != "nt"
        and active_env is os.environ
        and "HOME" not in active_env
    ):
      # Only the live environment with HOME unset may use the passwd home.
      try:
        import pwd  # noqa: PLC0415

        home = pwd.getpwuid(os.getuid()).pw_dir or ""
      except (ImportError, KeyError, OSError, AttributeError, TypeError):
        home = ""
    home_path: Path | None = None
    if home and "\x00" not in home:
      candidate_home = Path(home)
      if candidate_home.is_absolute():
        home_path = candidate_home
    if cleaned != "~" and not cleaned.startswith(("~/", "~\\")):
      return _expand_tilde_user_fallback(cleaned, active_env, home_path)
    if home_path is None:
      return cleaned
    if cleaned == "~":
      return str(home_path)
    suffix = cleaned[2:].lstrip("/\\")
    return str(home_path / f"./{suffix}") if suffix else str(home_path)
  return cleaned


def _saved_root_real(
    raw: str,
    saved_hash: str,
    *,
    state_mod: Any,
    env: Mapping[str, str] | None = None,
    config_mod: Any = None,
) -> str:
  """What a saved owner workspace resolves to, taken as the sweep takes it.

  "" when it is empty, its ~ cannot be expanded, it cannot be taken as a
  path, it or what it resolves to is a link, or it resolves elsewhere than
  to the path its saved hash was taken of.
  """
  expanded = _expand_workspace_home(raw, env=env, config_mod=config_mod)
  if not expanded or _has_unexpanded_tilde(expanded):
    return ""
  try:
    raw_abs = os.path.normpath(os.path.abspath(expanded))
    real = os.path.normpath(os.path.realpath(raw_abs))
    if os.path.islink(raw_abs) or os.path.islink(real):
      return ""
  except (OSError, ValueError):
    return ""
  if (
      real != raw_abs
      and saved_hash
      and state_mod.path_hash(real) != saved_hash
  ):
    return ""
  return real


def _canonical_workspace_path(
    raw: str, env: Mapping[str, str] | None = None
) -> str:
  cleaned = raw.strip()
  if not cleaned:
    return ""
  expanded = _expand_workspace_home(cleaned, env=env)
  if not expanded or _has_unexpanded_tilde(expanded):
    return ""
  try:
    return os.path.normpath(os.path.realpath(os.path.abspath(expanded)))
  except OSError:
    return os.path.normpath(os.path.abspath(expanded))


def _find_matching_ancestor(
    canon_path: str,
    target_hash: str,
    hash_fn: Callable[[str], str],
) -> str:
  if not canon_path or not target_hash:
    return ""
  p = Path(canon_path)
  for anc in (p, *p.parents):
    anc_str = str(anc)
    if hash_fn(anc_str) == target_hash:
      return anc_str
  return ""


def _content_sigs(
    output_text: str,
    thinking_text: str,
    *,
    privacy_mode: str,
    sanitize_mod: Any,
) -> tuple[str, str]:
  """Returns (full_sig, output_only_sig) without storing raw text."""
  if privacy_mode == "metadata_only":
    out_b = len(output_text.encode("utf-8", errors="replace"))
    think_b = len(thinking_text.encode("utf-8", errors="replace"))
    return f"bytes:{out_b}:{think_b}", f"bytes:{out_b}:0"
  return _redacted_sigs(
      sanitize_mod.redact_text(output_text), sanitize_mod.redact_text(thinking_text)
  )


def _redacted_sigs(red_out: str, red_think: str) -> tuple[str, str]:
  """Returns (full_sig, output_only_sig) of a reply that is already redacted."""
  full_sig = hashlib.sha256(
      f"{red_out}\0{red_think}".encode("utf-8", errors="replace")
  ).hexdigest()[:16]
  out_sig = hashlib.sha256(
      f"{red_out}\0".encode("utf-8", errors="replace")
  ).hexdigest()[:16]
  return full_sig, out_sig


def _extract_call_telemetry(
    obj: Mapping[str, Any], *, fallback_model: str = ""
) -> dict[str, Any]:
  """Extracts non-text operational telemetry fields permitted under metadata_only."""
  meta: dict[str, Any] = {}
  for raw_m in (obj.get("model"), obj.get("modelName"), fallback_model):
    if isinstance(raw_m, str) and raw_m.strip():
      meta["m"] = raw_m.strip()[:64]
      break
  usage = obj.get("usageMetadata")
  usage_map = usage if isinstance(usage, Mapping) else {}
  for dst_key, candidates in (
      ("out", (obj.get("output_tokens"), obj.get("outputTokens"), usage_map.get("candidatesTokenCount"))),
      ("th", (obj.get("thought_tokens"), obj.get("thoughtTokens"), usage_map.get("thoughtsTokenCount"))),
      ("ca", (obj.get("cache_read_tokens"), obj.get("cachedTokens"), usage_map.get("cachedContentTokenCount"))),
  ):
    for val in candidates:
      if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
        meta[dst_key] = val
        break
  uncached_in: int | None = None
  for val in (obj.get("input_tokens"), obj.get("inputTokens")):
    if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
      uncached_in = val
      break
  if uncached_in is None:
    raw_prompt_toks = usage_map.get("promptTokenCount")
    if (
        isinstance(raw_prompt_toks, int)
        and not isinstance(raw_prompt_toks, bool)
        and raw_prompt_toks >= 0
    ):
      cached_in = meta.get("ca")
      if isinstance(cached_in, int) and raw_prompt_toks >= cached_in:
        uncached_in = raw_prompt_toks - cached_in
      else:
        uncached_in = raw_prompt_toks
  if uncached_in is not None:
    meta["in"] = uncached_in
  for tc_key in ("tool_calls", "toolCalls"):
    if tc_key in obj and isinstance(obj.get(tc_key), list):
      meta["tc"] = len(obj[tc_key])
      break
  return meta


def _telemetry_compatible(
    comp: Mapping[str, Any], cur_meta: Mapping[str, Any]
) -> bool:
  for key in ("m", "in", "out", "th", "ca", "tc"):
    cv = comp.get(key)
    nv = cur_meta.get(key)
    if cv is not None and nv is not None and cv != nv:
      return False
  return True


def _record_completed_turn_calls(
    steps: list[dict[str, Any]],
    planner_meta: list[dict[str, int | None]],
    completed_turn_calls: list[dict[str, Any]],
    *,
    privacy_mode: str,
    sanitize_mod: Any,
    fallback_model: str = "",
    execution_id: str = "",
    execution_fp: str = "",
    invocation_id: str = "",
    user_hash: str = "",
    user_hash_fn: Any = None,
    step_records: dict[str, dict[str, Any]] | None = None,
) -> None:
  if not steps or not planner_meta:
    return
  exec_fp = (
      execution_fp
      if execution_fp
      else (
          hashlib.sha256(
              execution_id.encode("utf-8", errors="replace")
          ).hexdigest()[:12]
          if execution_id
          else ""
      )
  )
  meta_by_step: dict[int, int | None] = {}
  unindexed_calls: list[int | None] = []
  for meta in planner_meta:
    if meta.get("is_error"):
      continue
    s_idx = meta.get("step_index")
    c_idx = meta.get("call_index")
    if isinstance(s_idx, int) and not isinstance(s_idx, bool) and s_idx >= 0:
      meta_by_step[s_idx] = c_idx
    else:
      unindexed_calls.append(c_idx)
  unindexed_pos = 0
  cur_user_hash = user_hash
  for step in steps:
    s_type = str(step.get("type") or "").upper()
    if s_type == "USER_INPUT":
      if user_hash_fn is not None:
        u_content = step.get("content")
        if isinstance(u_content, str) and u_content.strip():
          cur_user_hash = str(user_hash_fn(u_content) or "")
      continue
    if s_type != "PLANNER_RESPONSE":
      continue
    s_idx = step.get("step_index")
    has_int_idx = (
        isinstance(s_idx, int) and not isinstance(s_idx, bool) and s_idx >= 0
    )
    if has_int_idx:
      if s_idx not in meta_by_step:
        continue
      c_idx = meta_by_step[s_idx]
    else:
      if unindexed_pos >= len(unindexed_calls):
        continue
      c_idx = unindexed_calls[unindexed_pos]
      unindexed_pos += 1
    c_val = (
        c_idx
        if isinstance(c_idx, int) and not isinstance(c_idx, bool) and c_idx >= 0
        else -1
    )
    full_sig, out_sig = _content_sigs(
        str(step.get("content") or ""),
        str(step.get("thinking") or ""),
        privacy_mode=privacy_mode,
        sanitize_mod=sanitize_mod,
    )
    entry: dict[str, Any] = {"c": c_val, "f": full_sig, "o": out_sig}
    if has_int_idx:
      entry["p"] = s_idx
    if exec_fp:
      entry["x"] = exec_fp
      if invocation_id:
        entry["i"] = invocation_id[:128]
      if cur_user_hash:
        entry["uh"] = cur_user_hash
    elif not has_int_idx and invocation_id:
      entry["i"] = invocation_id[:128]
    step_tel = _extract_call_telemetry(step, fallback_model=fallback_model)
    entry.update(step_tel)
    if entry not in completed_turn_calls:
      completed_turn_calls.append(entry)
    if has_int_idx and step_records is not None:
      step_rec: dict[str, Any] = {"c": c_val}
      if (
          privacy_mode != "metadata_only"
          and full_sig
          and not full_sig.startswith("bytes:")
      ):
        step_rec["f"] = full_sig
      step_rec.update(step_tel)
      step_records[str(s_idx)] = step_rec


def _has_completed_exec_call(
    completed_exec_calls: list[str],
    conversation_id: str,
    exec_id_str: str,
    eff_call_idx: int | None,
    *,
    allow_any_call_when_none: bool = False,
    allow_wildcard: bool = True,
) -> bool:
  if not exec_id_str:
    return False
  inv_prefix = f"{conversation_id}:inv-"
  if eff_call_idx is None:
    if not allow_any_call_when_none:
      return False

    def _matches_any_exec_tail(tail: str) -> bool:
      parts = tail.rsplit(":", 1)
      return (
          len(parts) == 2
          and parts[0] == exec_id_str
          and (parts[1] == "*" or (parts[1].isascii() and parts[1].isdigit()))
      )

    for key in completed_exec_calls:
      if _matches_any_exec_tail(key):
        return True
      if key.startswith(inv_prefix):
        rest = key[len(inv_prefix) :]
        sep = rest.find("|")
        if (
            sep > 0
            and rest[:sep].isascii()
            and rest[:sep].isdigit()
            and _matches_any_exec_tail(rest[sep + 1 :])
        ):
          return True
    return False
  target = f"{exec_id_str}:{eff_call_idx}"
  wildcard_target = f"{exec_id_str}:*"
  for key in completed_exec_calls:
    if key == target or (allow_wildcard and key == wildcard_target):
      return True
    if key.startswith(inv_prefix):
      rest = key[len(inv_prefix) :]
      sep = rest.find("|")
      if sep > 0 and rest[:sep].isascii() and rest[:sep].isdigit():
        suffix = rest[sep + 1 :]
        if suffix == target or (allow_wildcard and suffix == wildcard_target):
          return True
  return False


def _record_completed_exec_calls(
    completed_exec_calls: list[str],
    inv_id: str | None,
    execution_id: str,
    emitted_meta: list[dict[str, int | None]],
) -> None:
  if not inv_id or not execution_id or not emitted_meta:
    return
  for meta in emitted_meta:
    c_idx = meta.get("call_index")
    if isinstance(c_idx, int) and not isinstance(c_idx, bool) and c_idx >= 0:
      key = f"{inv_id}|{execution_id}:{c_idx}"
    else:
      key = f"{inv_id}|{execution_id}:*"
    if key not in completed_exec_calls:
      completed_exec_calls.append(key)


def _matches_prior_completed_call(
    completed_turn_calls: list[dict[str, Any]],
    *,
    cur_inv_id: str,
    exec_fp: str,
    eff_call_idx: int | None,
    model_output: str,
    model_thinking: str,
    cur_full_sig: str,
    cur_out_sig: str,
    cur_telemetry: Mapping[str, Any],
    privacy_mode: str,
    require_prior_inv: bool = True,
    fb_step_idx: int | None = None,
    ex_init_steps: int | None = None,
    block_rotated_zero_init: bool = False,
    active_user_hash: str = "",
    raw_active_user_hash: str = "",
    fallback_user_hash: str = "",
    allow_empty_wildcard: bool = True,
) -> bool:
  for comp in completed_turn_calls:
    comp_i = str(comp.get("i") or "")
    if require_prior_inv and (not comp_i or comp_i == cur_inv_id):
      continue
    if str(comp.get("x") or "") != exec_fp:
      continue
    comp_uh = str(comp.get("uh") or fallback_user_hash or "")
    if active_user_hash and comp_uh and active_user_hash != comp_uh:
      continue
    comp_c = comp.get("c")
    if eff_call_idx is not None and comp_c not in (None, -1, eff_call_idx):
      continue
    comp_p = comp.get("p")
    has_comp_p = isinstance(comp_p, int) and not isinstance(comp_p, bool)
    if fb_step_idx is not None and has_comp_p and comp_p != fb_step_idx:
      continue
    if ex_init_steps is not None and has_comp_p and ex_init_steps > comp_p:
      continue
    user_matches_comp = bool(
        raw_active_user_hash and comp_uh and raw_active_user_hash == comp_uh
    )
    if (
        block_rotated_zero_init
        and not user_matches_comp
        and ex_init_steps == 0
        and has_comp_p
        and comp_p > 0
    ):
      continue
    if not _telemetry_compatible(comp, cur_telemetry):
      continue
    comp_f = str(comp.get("f") or "")
    is_bytes_only = privacy_mode == "metadata_only" or comp_f.startswith("bytes:")
    if is_bytes_only and (model_output or model_thinking):
      has_usage = any(
          comp.get(uk) is not None
          and cur_telemetry.get(uk) is not None
          and comp.get(uk) == cur_telemetry.get(uk)
          for uk in ("in", "out", "th", "ca")
      )
      if not has_usage:
        continue
    if not model_output and not model_thinking:
      if allow_empty_wildcard or comp_f == cur_full_sig:
        return True
      continue
    if comp_f == cur_full_sig or (not model_thinking and comp.get("o") == cur_out_sig):
      return True
  return False


def _has_unemitted_planner_response_match(
    steps: list[dict[str, Any]] | None,
    *,
    emitted_steps: set[int],
    min_step_idx: int | None,
    model_output: str,
    model_thinking: str,
    cur_full_sig: str,
    cur_out_sig: str,
    cur_telemetry: Mapping[str, Any],
    fallback_model: str,
    privacy_mode: str,
    sanitize_mod: Any,
    has_fb_step_idx: bool = False,
    fb_step_idx: int | None = None,
    allow_empty_wildcard: bool = True,
) -> bool:
  if not steps:
    return False
  for step in steps:
    if str(step.get("type") or "").upper() != "PLANNER_RESPONSE":
      continue
    s_idx = step.get("step_index")
    if isinstance(s_idx, int) and not isinstance(s_idx, bool):
      if s_idx in emitted_steps:
        continue
      if min_step_idx is not None and s_idx < min_step_idx:
        continue
      if has_fb_step_idx and fb_step_idx is not None and s_idx != fb_step_idx:
        continue
    s_content = str(step.get("content") or "")
    s_thinking = str(step.get("thinking") or "")
    s_tel = _extract_call_telemetry(step, fallback_model=fallback_model)
    if not _telemetry_compatible(s_tel, cur_telemetry):
      continue
    if not model_output and not model_thinking:
      if allow_empty_wildcard or (not s_content and not s_thinking):
        return True
      continue
    s_full, s_out = _content_sigs(
        s_content,
        s_thinking,
        privacy_mode=privacy_mode,
        sanitize_mod=sanitize_mod,
    )
    if s_full == cur_full_sig or (not model_thinking and s_out == cur_out_sig):
      return True
  return False


def _matched_project_prefix(source_chain: list[str]) -> str:
  for entry in source_chain:
    if entry.startswith("global:project:"):
      return entry[len("global:project:") :]
  return ""


def _has_more_specific_project_rule(
    child_cfg: Any,
    owner_cfg: Any,
    *,
    env: Mapping[str, str] | None = None,
) -> bool:
  child_pref = _matched_project_prefix(child_cfg.source_chain)
  if not child_pref:
    return False
  owner_pref = _matched_project_prefix(owner_cfg.source_chain)
  if not owner_pref:
    return True
  c_canon = _canonical_workspace_path(child_pref, env=env)
  o_canon = _canonical_workspace_path(owner_pref, env=env)
  if c_canon == o_canon:
    return False
  return (
      len(Path(c_canon).parts) > len(Path(o_canon).parts)
      or len(c_canon) > len(o_canon)
  )


def _merge_child_with_owner_policy(
    child_cfg: Any,
    owner_cfg: Any,
    *,
    has_workspace_policy: bool,
    env: Mapping[str, str] | None = None,
) -> Any:
  if not owner_cfg.enabled:
    return dataclasses.replace(
        owner_cfg,
        enabled=False,
        privacy_mode="metadata_only",
        dry_run=bool(child_cfg.dry_run or owner_cfg.dry_run),
    )
  if has_workspace_policy or _has_more_specific_project_rule(
      child_cfg, owner_cfg, env=env
  ):
    merged = child_cfg
    if (
        owner_cfg.privacy_mode == "metadata_only"
        and merged.privacy_mode != "metadata_only"
    ):
      merged = dataclasses.replace(merged, privacy_mode="metadata_only")
    if owner_cfg.dry_run and not merged.dry_run:
      merged = dataclasses.replace(merged, dry_run=True)
    return merged
  return owner_cfg


def _rotated_steps_match_live_turn(
    steps: list[dict[str, Any]],
    *,
    state: Mapping[str, Any],
    emitted_steps: set[int],
    pending_llm_call_indices: list[int],
    emitted_planner_call_indices: set[int],
    step_tool_meta: Mapping[str, Any],
    open_tool_spans: Mapping[str, Any],
) -> bool:
  bounds_map = _extract_bounds_map(state)
  exact_steps = {
      b["exact"]
      for b in bounds_map.values()
      if isinstance(b.get("exact"), int) and not isinstance(b.get("exact"), bool)
  }
  tracked_tools = _tracked_tool_step_indices(step_tool_meta, open_tool_spans)
  if exact_steps or tracked_tools:
    for step in steps:
      s_idx = step.get("step_index")
      if not isinstance(s_idx, int) or isinstance(s_idx, bool) or s_idx < 0:
        continue
      if s_idx in exact_steps or s_idx in tracked_tools:
        return True
  if steps:
    first_idx = steps[0].get("step_index")
    if (
        isinstance(first_idx, int)
        and not isinstance(first_idx, bool)
        and first_idx >= 0
    ):
      active_calls = set(pending_llm_call_indices)
      cur_call = state.get("current_call_index")
      if (
          isinstance(cur_call, int)
          and not isinstance(cur_call, bool)
          and cur_call >= 0
          and cur_call not in emitted_planner_call_indices
      ):
        active_calls.add(cur_call)
      active_mins = {
          bounds_map[ci]["min"]
          for ci in active_calls
          if ci in bounds_map
          and isinstance(bounds_map[ci].get("min"), int)
          and not isinstance(bounds_map[ci].get("min"), bool)
          and bounds_map[ci]["min"] > 0
      }
      if first_idx in active_mins:
        return True
      pending_exact_steps = {
          b["exact"]
          for ci, b in bounds_map.items()
          if ci in active_calls
          and isinstance(b.get("exact"), int)
          and not isinstance(b.get("exact"), bool)
      }
      if not pending_exact_steps:
        if emitted_steps and first_idx == max(emitted_steps) + 1:
          return True
        baseline = int(state.get("pre_inv_step_baseline") or 0)
        if baseline > 0 and first_idx == baseline:
          return True
  return False


def _log_held_queue(
    cfg: Any,
    reason: str,
    env_map: Mapping[str, str],
    *,
    state_mod: Any,
    drainer_mod: Any,
) -> None:
  """Logs, at most once an hour, that no drainer starts for a queue flush keeps.

  The line names the table and why (see drainer.describe_hold), not a path.
  """
  state_mod.append_error_log(
      cfg.state_dir,
      f"Background upload to {cfg.gcp_project}.{cfg.dataset}.{cfg.table} is "
      f"held: {drainer_mod.describe_hold(reason)} Its rows stay queued (see "
      "status).",
      env=env_map,
      once_per_s=3600.0,
  )


def _spawn_drainer(
    cfg: Any,
    rows: list[dict[str, Any]],
    env_map: Mapping[str, str],
    *,
    state_mod: Any,
    drainer_fn: Callable[[Any], Any] | None = None,
) -> None:
  if not rows:
    return
  if not cfg.dry_run and (not cfg.gcp_project or not cfg.dataset):
    return
  if cfg.dry_run or (env_map.get("BQAA_NO_SPAWN_DRAINER") or "").strip() == "1":
    return

  pkg = __package__ or ""
  if drainer_fn is not None:
    drainer_fn(cfg)
  else:
    try:
      drainer_mod = importlib.import_module(
          f"{pkg}.drainer" if pkg else "drainer"
      )
      drainer_mod.ensure_drainer(
          cfg,
          on_held=lambda reason: _log_held_queue(
              cfg, reason, env_map, state_mod=state_mod, drainer_mod=drainer_mod
          ),
      )
    except Exception as exc:
      state_mod.append_error_log(
          cfg.state_dir,
          f"Drainer spawn error ({type(exc).__name__}): {exc}",
          env=env_map,
      )


def _dispatch_to_spool_and_drainer(
    cfg: Any,
    rows: list[dict[str, Any]],
    env_map: Mapping[str, str],
    *,
    state_mod: Any,
    enqueue_fn: Callable[[Any, list[dict[str, Any]]], Any] | None = None,
    drainer_fn: Callable[[Any], Any] | None = None,
    spawn_drainer: bool = True,
    batch_id: str | None = None,
) -> bool:
  if not rows:
    return True
  if not cfg.dry_run and (not cfg.gcp_project or not cfg.dataset):
    return True

  pkg = __package__ or ""
  if enqueue_fn is not None:
    enqueue_fn(cfg, rows)
  else:
    try:
      spool_mod = importlib.import_module(f"{pkg}.spool" if pkg else "spool")
      spool_mod.enqueue_rows(cfg, rows, batch_id=batch_id)
    except Exception as exc:
      state_mod.append_error_log(
          cfg.state_dir,
          f"Spool enqueue error ({type(exc).__name__}): {exc}",
          env=env_map,
      )
      return False

  if spawn_drainer:
    _spawn_drainer(
        cfg, rows, env_map, state_mod=state_mod, drainer_fn=drainer_fn
    )
  return True


# The conversation state keys that record which workspace policy governs it.
_CONVERSATION_POLICY_KEYS = (
    "workspace_root",
    "workspace_root_hash",
    "effective_workspace_root",
    "effective_workspace_root_hash",
    "child_workspace_roots",
    "config_path",
    "privacy_mode",
    "dry_run",
    "owner_destination_key",
)
_UNSET = object()


def _policy_unreadable(rc: Any) -> bool:
  """Whether a policy is off only because a config it needs cannot be read.

  That is a workspace-local config refused as unreadable or unsafe, or a global
  config that cannot be read, unless a workspace-local opt-out turned tracing
  off. Neither is a policy decision. The resolver turns a policy off while its
  global config cannot be read, but this does not rely on that.
  """
  if getattr(rc, "refused", False):
    return True
  return bool(
      getattr(rc, "global_refused", False)
      and not getattr(rc, "workspace_enabled_false", False)
  )


def _readable_limits_of(rc: Any) -> set[str]:
  """The limits the layers of a policy that could be read set.

  What a config that cannot be read forces (metadata_only and dry-run) is no
  limit: kept, it would hold after the file is fixed. What the layers before
  it set still counts (see config.ResolvedConfig.readable_dry_run). A policy
  whose workspace cannot be found sets none. "opted_out" stands for tracing
  that a policy that could be read turned off.
  """
  chain = rc.source_chain or ()
  if "workspace:unresolved:disabled" in chain:
    return set()
  privacy_mode, dry_run = rc.privacy_mode, rc.dry_run
  if getattr(rc, "refused", False) or getattr(rc, "global_refused", False):
    privacy_mode = getattr(rc, "readable_privacy_mode", privacy_mode)
    dry_run = getattr(rc, "readable_dry_run", dry_run)
  limits: set[str] = set()
  if privacy_mode == "metadata_only":
    limits.add("metadata_only")
  if dry_run:
    limits.add("dry_run")
  if not rc.enabled and not _policy_unreadable(rc):
    limits.add("opted_out")
  return limits


def _workspace_policy_applies(source_chain: Iterable[str]) -> bool:
  """Whether a workspace or project policy, not the kill switch, decided it."""
  chain = list(source_chain or ())
  if "env:kill_switch" in chain:
    return False
  return any(
      (s.startswith("workspace:") and s != "workspace:unresolved:disabled")
      or s.startswith("global:project:")
      for s in chain
  )


def _may_be_traced_elsewhere(
    rc: Any, *, env: Mapping[str, str], config_path: str | None, config_mod: Any
) -> bool:
  """Whether tracing that ``rc`` leaves off may be on for another workspace.

  It may be off as a workspace or project policy opts out, or only as none
  turns it on: a later event in a workspace one does turn it on for would read
  the steps all the same. Not when tracing was never set up: the global config
  is missing or empty, and the workspace config that applies does not turn
  tracing off itself. True as well when that cannot be checked.
  """
  if getattr(rc, "workspace_enabled_false", False):
    return True
  try:
    return bool(config_mod.load_global_config(config_path, env))
  except (OSError, RuntimeError, ValueError):
    return True


def handle_hook(
    event_name: str,
    payload: Mapping[str, Any],
    *,
    env: Mapping[str, str] | None = None,
    config_path: str | None = None,
    enqueue_fn: Callable[[Any, list[dict[str, Any]]], Any] | None = None,
    drainer_fn: Callable[[Any], Any] | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
  """Processes one hook event, returning (stdout_response, emitted_rows)."""
  response = _fail_open_response(event_name)
  env_map = os.environ if env is None else env
  config_mod, schema_mod, state_mod, transcript_mod = _load_siblings()

  raw_ws = payload.get("workspacePaths")
  workspace_paths = (
      [str(p) for p in raw_ws if isinstance(p, str)]
      if isinstance(raw_ws, list)
      else None
  )
  cwd = payload.get("cwd") if isinstance(payload.get("cwd"), str) else None
  explicit_ws_paths = [
      p.strip()
      for p in (workspace_paths or ())
      if isinstance(p, str) and p.strip()
  ]
  cwd_clean = cwd.strip() if isinstance(cwd, str) and cwd.strip() else ""
  has_explicit_ws_paths = bool(explicit_ws_paths)
  conversation_id = str(
      payload.get("conversationId")
      or env_map.get("ANTIGRAVITY_CONVERSATION_ID")
      or "unknown-conversation"
  )

  cfg = config_mod.resolve_config(
      workspace_paths=workspace_paths,
      cwd=cwd,
      env=env_map,
      config_path=config_path,
  )
  own_cfg = cfg
  # The request of the turn this event starts; None when it starts none.
  turn_request_hash: str | None = None
  # Whether its transcript is known to hold that request already.
  start_request_written = False
  # What a PreInvocation that may start a turn was asked, and whether it is
  # not told that it does.
  start_request_hash = ""
  untold_start = False
  raw_start_num = payload.get("invocationNum")
  start_num_known = (
      isinstance(raw_start_num, int)
      and not isinstance(raw_start_num, bool)
      and raw_start_num >= 0
  )
  if event_name == "PreInvocation" and (
      not start_num_known or raw_start_num == 0
  ):
    start_request = transcript_mod.extract_user_request_text(
        str(payload.get("lastUserInput") or "")
    )
    turn_request_hash = (
        transcript_mod.user_input_hash(start_request) if start_request else ""
    )
    start_request_hash = turn_request_hash
    if not start_num_known:
      # One with no invocationNum is taken for a turn start only while its
      # request is the last thing its transcript holds: a late call of a held
      # turn would else pass for one, and send what that turn was asked.
      start_request_written = _transcript_ends_with_request(
          str(payload.get("transcriptPath") or ""),
          turn_request_hash,
          transcript_mod=transcript_mod,
      )
      if not start_request_written:
        untold_start = True
        turn_request_hash = None
  # The execution this event runs in, as kept of one held or blocked (see
  # state.execution_hash).
  event_execution = state_mod.execution_hash(
      str(payload.get("executionId") or "")
  )
  # The one it holds back where its turn is held or blocked. A SessionStart
  # runs none, and may name that of the next turn.
  held_execution = event_execution if event_name != "SessionStart" else ""
  # Its turn, as kept with what that was asked (see state.held_turns): one that
  # starts in no execution is told by an id of its own.
  event_turn = state_mod.turn_id(event_execution) or (
      state_mod.turn_id(state_mod.new_held_marker_tag())
      if turn_request_hash is not None or untold_start
      else ""
  )
  # Whether it only waits for a held turn: no policy holds or blocks it, nor
  # makes it dry-run, as a later turn may go out live.
  turn_waits = False
  # Whether this event tells that its turn ran steps.
  ran_steps = event_name not in ("SessionStart", "Stop")
  # A conversation already traced in an owner workspace can run steps in a
  # child workspace whose own policy is off or cannot be read. Such an event
  # sends nothing, but a later one (Stop in the owner, say) sends the steps it
  # left, so the conversation still records where they ran (see below). That
  # holds as well when the global config cannot be read, as it may hold a
  # project rule that opts the child out. A conversation counts as traced
  # while its state, or the replay checkpoint a sweep left of it, is kept.
  # One with neither gets no state, as its policy may never let it be traced.
  # An event of one that names its transcript, or ran steps though it names
  # none, leaves a marker instead when a policy it needs cannot be read or
  # found, or when tracing is off for it though it was set up, whether its
  # workspace opted out or nothing turns it on there, as tracing may be on, or
  # turned on later, in another workspace a later event of the conversation
  # names. So does one of a traced conversation that keeps nothing in its state
  # while tracing is off for it, but not one that names no workspace while
  # every workspace the conversation ran in is still traced under the limits it
  # keeps. Then no later event sends that turn, and the next turn start skips
  # what the transcripts it ran in hold (see state.mark_transcript_held): a
  # marker that lists none still holds back the execution of its event, and
  # each transcript a later event of the turn names. Other events that send
  # nothing leave no file, and the kill switch stops everything.
  lock_timeout_s = (
      state_mod.PRE_TOOL_LOCK_TIMEOUT_S
      if event_name == "PreToolUse"
      else state_mod.DEFAULT_LOCK_TIMEOUT_S
  )

  # A held turn is kept where the events of the conversation find it, whatever
  # state_dir their own policies name, and even while none can be read: in the
  # state directory of the environment, the usual one. While that cannot be
  # written, in the first of those the global config names that can be, and
  # else where the state is, so that the events of every workspace keep it in
  # one place. Each of them is read, as what one holds is kept there while the
  # first cannot be written (see _share_own_records); once where two name one
  # directory.
  same_dirs: dict[tuple[str, str], bool] = {}

  def _same_dir(first: str, second: str) -> bool:
    if (first, second) not in same_dirs:
      same_dirs[first, second] = first == second or state_mod.same_directory(
          first, second
      )
    return same_dirs[first, second]

  record_dirs: dict[str, list[str]] = {}

  def _record_dirs() -> list[str]:
    # Where held markers and skip records are kept and looked for, the one
    # they are written to first (see above). The global config names none
    # while it cannot be read. By the own directory, as an event that names
    # no workspace takes that of its state.
    own_dir = str(cfg.state_dir)
    if own_dir not in record_dirs:
      base_dir = config_mod.base_state_dir(env_map)
      try:
        named = config_mod.configured_state_dirs(config_path, env_map)
      except (OSError, RuntimeError, ValueError):
        named = []
      # One that is there but is no directory of this user holds no file of
      # this module, so it is not looked in, as the usual one is not: what is
      # read there, as under a file put in its place, would else hold back
      # every workspace.
      named = [
          held_dir
          for held_dir in named
          if state_mod.may_be_private_dir(held_dir, env=env_map)
      ]
      usual = (
          [base_dir]
          if state_mod.may_be_private_dir(base_dir, env=env_map)
          else []
      )
      ordered: list[str] = []
      for held_dir in (*usual, own_dir, *named):
        if not any(_same_dir(held_dir, kept) for kept in ordered):
          ordered.append(held_dir)
      first = next(
          (
              held_dir
              for held_dir in (*usual, *named, own_dir)
              if state_mod.may_be_writable_dir(held_dir, env=env_map)
          ),
          ordered[0],
      )
      record_dirs[own_dir] = [
          first,
          *(kept for kept in ordered if not _same_dir(kept, first)),
      ]
    return record_dirs[own_dir]

  # What _unwritten_request and _asked_by_now found, before this event noted
  # anything.
  unwritten_found: dict[Any, str | None] = {}
  asked_found: dict[Any, tuple[list[tuple[str, str]], bool, int, bool]] = {}

  def _unwritten_request() -> str | None:
    # What the turn this event starts was asked, while its transcript does not
    # hold that yet (see state.note_held_request); None otherwise. For one
    # that starts none, what its turn has yet to write (see
    # _open_turn_request). Empty for one that starts none, or whose request
    # is written, where another execution was noted to have a request yet to
    # write there (see _noted_by_another): what it notes then says the
    # request is not known.
    key = (payload.get("transcriptPath"), turn_request_hash, turn_waits)
    if key not in unwritten_found:
      if turn_request_hash is None or (
          event_execution
          and event_execution == _open_execution(open_state)
          and turn_request_hash == str(open_state.get("turn_user_hash") or "")
      ):
        # The second is a retry of the turn in progress. One that may start a
        # turn has a request of its own to write, whatever another noted.
        found = (
            _open_turn_request()
            if untold_start or not _noted_by_another()
            else ""
        )
      else:
        found = _own_request()
      if found is None and _noted_by_another():
        found = ""
      unwritten_found[key] = found
    return unwritten_found[key]

  def _own_request() -> str | None:
    # What _asked_by_now found, as noted (see state.held_turns). The turn of
    # this event is one no policy held where it only waits for a held turn,
    # but where no turn before was asked the same, it holds back the next one
    # that is, as that may be a retry of it. Where its request may be there, it
    # notes none, as the turn after it would else wait for one more.
    asked, after_another, _size, unsure = _asked_by_now()
    if turn_waits and unsure:
      return None
    return _as_noted(asked, turn_waits and after_another) if asked else None

  def _as_noted(asked: list[tuple[str, str]], waited: bool) -> str:
    # ``asked`` with the last as the turn of this event, which a policy held
    # or blocked, or which only ``waited`` (see state.held_turns).
    *before, (ask, turn) = asked
    noter = turn.removesuffix(state_mod._WAITED)
    return state_mod.noted_turns(
        [*before, (ask, f"{noter}{state_mod._WAITED if waited else ''}")]
    )

  def _turns_noted(
      named: str, now: int | None = None
  ) -> tuple[list[tuple[str, str]], int | None, bool]:
    # The turns that have yet to write their request in the transcript
    # ``named``, or the one read last, and how large that was told to be last:
    # by what is noted of held turns, what the state skipped of them, and what
    # it noted as its turn in progress, or the last one, started. With
    # ``now``, how large it is now, those that did not write it by then. And
    # whether any is noted, also one that is not listed as it is not known.
    tx_hash = state_mod.path_hash(named) if named else read_last
    skipped: dict[str, str] = {}
    skip_requests = state_mod._sanitize_requests(
        open_state.get("skip_transcript_requests"), [tx_hash], skipped, True
    )
    skip_sizes = open_state.get("skip_transcript_sizes") or {}
    state_tag = open_state.get("held_marker_tag")
    told = [
        *(
            # A state that skipped a record keeps what that notes itself. One
            # noted there with no size would never be found written, as no
            # event tells the record one any more, so only its sizes count.
            (*kept[:2], {}, {}, {})
            if state_tag
            and kept[5] == state_tag
            and kept[3].get(tx_hash, 0) > kept[1].get(tx_hash, 0)
            else kept
            for kept in _told_notes()
        ),
        (skip_sizes, {}, skip_requests, {}, skipped),
        *_told_in_state(),
    ]
    sized = [(known[0], known[1]) for known in told]
    size = state_mod.newest_held_sizes(*sized)[0].get(tx_hash)
    if now is not None:
      sized.append(({tx_hash: now}, {tx_hash: state_mod._MAX_STAMP}))
    kept: dict[str, str] = {}
    noted = state_mod.newest_held_requests(
        *told,
        written=lambda _held, ask, start, end: _requests_since(
            named, start, end, ask, transcript_mod=transcript_mod
        ),
        sized=sized,
        asks_out=kept,
    )
    return (
        state_mod.held_turns(
            state_mod.joined_request(
                noted.get(tx_hash, ""), kept.get(tx_hash, "")
            )
        ),
        size,
        tx_hash in noted,
    )

  def _asked_by_now() -> tuple[list[tuple[str, str]], bool, int, bool]:
    # For a PreInvocation that may start a turn, the turns that have yet to
    # write what it asks, or may, with its own last, none once its transcript
    # holds its own; whether one before had yet to write that when last looked
    # for; how large the transcript is; and whether its request is there, but
    # may be the one of a turn before that is not known. A request there is its
    # own only where it was written since the state read there last, or a held
    # turn told how large it was, and no turn before has yet to write the
    # same: that one writes its own first.
    named = str(payload.get("transcriptPath") or "")
    if (named, untold_start) in asked_found:
      return asked_found[named, untold_start]
    ask = start_request_hash
    size = state_mod.transcript_size(named)

    def _alike(turns: list[tuple[str, str]]) -> list[tuple[str, str]]:
      return [
          (other, turn)
          for other, turn in turns
          if (not ask or other in ("", ask))
          and not (event_turn and turn.startswith(event_turn))
      ]

    turns, told, any_noted = _turns_noted(named)
    before = _alike(turns)
    # What is noted with no turn listed is of a held one that is not known.
    ahead = len(before) or int(any_noted and not turns)
    read_to = _read_to(named)
    if open_state.get("turn_preseeded") is True and ask == str(
        open_state.get("turn_user_hash") or ""
    ):
      # It was read ahead of its turn, as by a SessionStart.
      read_to = None
    if (
        read_unknown
        and _requests_since(named, 0, size, "", transcript_mod=transcript_mod)
        > 1
    ):
      # An earlier turn asked something there, so the last may be of one too.
      read_to = size
    known = [at for at in (told, read_to) if at is not None]
    since = max(known, default=size if untold_start else 0)
    if since > size:
      # It is another file.
      since = told = 0

    def _asked_since(start: int) -> int:
      return _requests_since(
          named,
          max(start, size - _MAX_REQUEST_SCAN_BYTES),
          size,
          ask,
          transcript_mod=transcript_mod,
      )

    written = (
        _asked_since(since) > 0
        if untold_start
        else _transcript_ends_with_request(
            named, ask, transcript_mod=transcript_mod, held_size=since
        )
    )
    asked_from = since if told is None else told
    unsure = False
    if written and (not ahead or _asked_since(asked_from) > ahead):
      found: list[tuple[str, str]] = []
    else:
      left, _told, any_left = (
          _turns_noted(named, size) if named else (before, told, any_noted)
      )
      found = [*_alike(left), (ask, event_turn)]
      # With no size told, the line there may be of either of the two.
      unsure = written and not before and any_left
    asked_found[named, untold_start] = found, ahead > 0, size, unsure
    return asked_found[named, untold_start]

  def _read_to(named: str) -> int | None:
    # How far the state open read the transcript ``named``, 0 for one it did
    # not; None where that is not known, as none is open, or a held turn ran
    # there that it has still to skip.
    if not named or not open_state:
      return None
    held = state_mod.path_hash(named)
    if held == read_last:
      offset = int(open_state.get("transcript_offset") or 0)
    else:
      prior = open_state.get("prior_transcript_offsets") or {}
      offset = _saved_prior_offset(prior.get(held), state_mod=state_mod)[0]
    if not offset and held in (open_state.get("skip_transcript_hashes") or ()):
      return None
    return offset

  def _open_turn_request() -> str | None:
    # What the turn the state open has in progress was asked, while its
    # transcript does not hold that yet, as when a policy blocks it only at
    # its Stop, or that of one that waited for a held turn until it is
    # blocked itself. For a PreInvocation that has no invocationNum and is
    # not told to start a turn, what that was asked, unless it is a later
    # call of the turn in progress, in the same execution, or both in none: it
    # may be the start of one that is held.
    current = str(open_state.get("turn_user_hash") or "")
    in_progress = open_state.get("turn_active") is True and (
        not ran_steps
        or not event_execution
        or _open_execution(open_state) in ("", event_execution)
    )
    if untold_start and not (
        in_progress
        and event_execution == _open_execution(open_state)
        and start_request_hash in ("", current)
    ):
      return _own_request()
    if turn_waits:
      return None
    named = str(
        payload.get("transcriptPath") or open_state.get("transcript_path") or ""
    )
    turns, _told, _any_noted = _turns_noted(
        named, state_mod.transcript_size(named) if named else None
    )
    # Those no policy held so far that this event may be of: the one of its
    # execution, or the last where it tells none, and the one in progress.
    waited = [turn for _ask, turn in turns if state_mod.has_waited(turn)]
    mine = state_mod.turn_id(held_execution)
    own = [turn for turn in waited if mine and turn.startswith(mine)]
    if not mine:
      own += waited[-1:]
    waits = open_state.get("turn_request_unwritten")
    if in_progress and isinstance(waits, Mapping):
      own.append(state_mod.held_turns(waits["a"])[-1][1])
    for i, (ask, turn) in reversed(list(enumerate(turns))):
      if turn in own and turn in waited:
        before = [t for t in turns[:i] if not ask or t[0] in ("", ask)]
        return _as_noted([*before, (ask, turn)], False)
    return None

  def _open_execution(state: Mapping[str, Any]) -> str:
    # The execution of the turn ``state`` has in progress (see
    # state.execution_hash); empty for none.
    if state.get("turn_active") is not True:
      return ""
    return state_mod.execution_hash(str(state.get("turn_execution_id") or ""))

  def _blocked_execution(state: Mapping[str, Any] | None) -> str:
    # The execution of the turn this event finds blocked: its own, or, where
    # it tells none, that of the turn in progress.
    return held_execution or _open_execution(state or {})

  # By transcript, what _noted_by_another found.
  noted_elsewhere: dict[str, bool] = {}

  def _told_in_state() -> list[tuple[Any, ...]]:
    # What the state open noted as its turn in progress, or the last one,
    # started, as _told_notes tells it. One that named no transcript, with
    # none read before, ran in the one this event names.
    waits = open_state.get("turn_request_unwritten")
    if not isinstance(waits, Mapping):
      return []
    named = str(payload.get("transcriptPath") or "")
    held = waits["t"] or (state_mod.path_hash(named) if named else read_last)
    request, turns = state_mod._split_request(waits["a"])
    kept = (waits["z"], waits["s"], request, None, turns)
    return [tuple({held: one} if one is not None else {} for one in kept)]

  def _told_notes() -> list[tuple[Any, ...]]:
    # What the limited turn of the state open, and each held marker and skip
    # record of the conversation, wherever kept, hold of what turns were asked
    # (see state.newest_held_requests).
    limits = open_state.get("limited_turn")
    limits = limits if isinstance(limits, dict) else {}
    noters: dict[str, str] = {}
    return [
        (
            limits.get("z") or {},
            state_mod.limited_turn_stamps(limits),
            state_mod.limited_turn_requests(limits, noters, True),
            state_mod.limited_turn_noted(limits),
            noters,
            "",
        ),
        *(
            kept
            for held_dir in _record_dirs()
            for kept in state_mod.read_held_requests_with_stamps(
                held_dir, conversation_id, env=env_map
            )
        ),
    ]

  def _noted_by_another() -> bool:
    # Whether a request is noted, in the transcript this event ran steps in,
    # that an event of another execution than this one noted (see
    # state.noted_by_another and _told_notes). Its steps may then be of
    # another turn, whose request is not known, and where this event writes
    # no such note, that one would count. Found once, before this event noted
    # anything. One that names no transcript ran in the one read last.
    named = str(payload.get("transcriptPath") or "")
    tx_hash = state_mod.path_hash(named) if named else read_last
    if not (ran_steps and event_execution and tx_hash):
      return False
    if tx_hash not in noted_elsewhere:
      noted_elsewhere[tx_hash] = state_mod.noted_by_another(
          _told_notes(),
          tx_hash,
          [event_execution],
          # How large the one it names is now.
          size=state_mod.transcript_size(named) if named else None,
          written=_request_written,
      )
    return noted_elsewhere[tx_hash]

  def _request_written(held: str, noted: str, start: int, end: int) -> int:
    # How many lines hold a request noted as not written yet by now (see
    # state.note_held_request). Only the transcript this event names can be
    # read for it, so the note is kept for another one: what that grew by,
    # as a system message, is not known.
    named = str(payload.get("transcriptPath") or "")
    if not named or held != state_mod.path_hash(named):
      return 0
    return _requests_since(
        named, start, end, noted, transcript_mod=transcript_mod
    )

  def _mark_held() -> bool:
    # It goes to the first of _record_dirs that takes it, as events of every
    # workspace look in each. That none could is told in the first. One that
    # names no transcript marks the one the state read last, as it left its
    # steps there (see ``read_last``).
    unwritten = _unwritten_request()
    for held_dir in _record_dirs():
      if state_mod.mark_transcript_held(
          held_dir,
          conversation_id,
          str(payload.get("transcriptPath") or ""),
          env=env_map,
          lock_timeout_s=lock_timeout_s,
          # The request of the next turn may be written by then.
          note_size=event_name != "SessionStart",
          request_hash=unwritten,
          ran_steps=ran_steps,
          execution=held_execution,
          request_written=_request_written,
          transcript_hash=read_last,
          read_to=_read_to(str(payload.get("transcriptPath") or "")),
      ):
        return True
    state_mod.append_error_log(
        _record_dirs()[0],
        "could not keep a held turn: no state directory could be written",
        env=env_map,
    )
    return False

  def _states_kept() -> list[dict[str, Any]] | None:
    # Each state of the conversation, for an event held before any is open.
    # Each found in a directory the conversation may be kept in is read under
    # its own lock, one at a time. None where one cannot be read, as when its
    # lock is not free, or where none is found while the global config, which
    # may name where it is, cannot be read.
    try:
      named = config_mod.configured_state_dirs(config_path, env_map)
    except (OSError, RuntimeError, ValueError):
      named = []
    found: list[dict[str, Any]] = []
    try:
      for kept_dir in dict.fromkeys(
          (str(cfg.state_dir), config_mod.base_state_dir(env_map), *named)
      ):
        if not (
            state_mod.conversation_state_exists(
                kept_dir, conversation_id, env=env_map
            )
            or state_mod.replay_checkpoint_exists(
                kept_dir, conversation_id, env=env_map
            )
        ):
          continue
        with state_mod.locked_conversation_state(
            kept_dir,
            conversation_id,
            lock_timeout_s=lock_timeout_s,
            privacy_mode=None,
            write_back=False,
            env=env_map,
        ) as kept:
          found.append(dict(kept))
    except (OSError, RuntimeError, ValueError):
      return None
    if not found and getattr(cfg, "global_refused", False):
      return None
    return found

  def _read_held_marker(
      uncovered_only: bool = False,
  ) -> tuple[str, Any, dict[str, int]]:
    # The first held marker the skip record does not hold all of, as one
    # written since the record took it (see state.share_held_records); else,
    # unless ``uncovered_only``, the first there is. With it, when each size
    # it holds was told (see state.newest_held_sizes).
    _record_dir, record, taken, _grown, _stamps = _read_skip_record()
    covered: tuple[str, Any, dict[str, int]] = ("", None, {})
    for held_dir in _record_dirs():
      seen, stamps = state_mod.read_held_marker_with_stamps(
          held_dir, conversation_id, env=env_map
      )
      if seen is None:
        continue
      if not (
          record is not None
          and seen[2]
          and (seen[2] == record[2] or seen[2] in taken)
      ):
        return held_dir, seen, stamps
      if covered[1] is None:
        covered = (held_dir, seen, stamps)
    return ("", None, {}) if uncovered_only else covered

  def _read_skip_record() -> (
      tuple[str, Any, list[str], dict[str, int], dict[str, int]]
  ):
    # The first skip record there is, the tags of the writes it holds all of
    # (see state.read_skip_record_with_absorbed), what the transcripts it
    # lists grew to since it took its tag (see _grown_past_skipped), and when
    # each size it holds was told (see state.newest_held_sizes).
    for held_dir in _record_dirs():
      seen, absorbed, grown, stamps = state_mod.read_skip_record_with_stamps(
          held_dir, conversation_id, env=env_map
      )
      if seen is not None:
        return held_dir, seen, absorbed, grown, stamps
    return "", None, [], {}, {}

  def _share_own_records() -> None:
    # What a held turn left in another of _record_dirs than the first, as
    # that could not be written then, is added to the skip record there,
    # which every state of the conversation reads (see
    # state.share_held_records). A record is removed from the other one only
    # once it is in the usual directory: a state whose global config names
    # other directories, or none, may read no other. Each marker the record
    # then holds all of is noted in shared_markers, and each kind of what
    # could not be added in unshared_records.
    held_dirs = _record_dirs()
    remove = _same_dir(held_dirs[0], config_mod.base_state_dir(env_map))
    shared_markers.clear()
    unshared_records.clear()
    for from_dir in held_dirs[1:]:
      shared = state_mod.share_held_records(
          from_dir,
          held_dirs[0],
          conversation_id,
          env=env_map,
          lock_timeout_s=lock_timeout_s,
          request_written=_request_written,
          remove=remove,
          unshared=unshared_records,
      )
      if shared is not None:
        shared_markers[from_dir] = shared

  def _add_to_skip_record(marker: Any, seen: Any, **noted: Any) -> str:
    # The first of _record_dirs that takes it, as a record is written only
    # while its lock is free (see state.add_to_skip_record); "" when none did.
    for held_dir in _record_dirs():
      if state_mod.add_to_skip_record(
          held_dir,
          conversation_id,
          marker,
          seen,
          env=env_map,
          lock_timeout_s=lock_timeout_s,
          **noted,
      ):
        return held_dir
    return ""

  def _record_blocked_transcript(
      state: dict[str, Any] | None, last_read: str = ""
  ) -> bool:
    # The state read here keeps the limits of the steps a blocked event
    # leaves, but one of the conversation in another directory does not. So
    # that one skips them (see state.read_skip_record), as does this one when
    # ``state`` is None. One that names no transcript left its steps in the
    # one read last, which ``last_read`` is the hash of then; with none known
    # the record still holds back its execution, and every state that did not
    # skip it. Returns whether what the state holds changed.
    if not (transcript_path or ran_steps or event_execution):
      return False
    if _read_held_marker(uncovered_only=True)[0]:
      # A held marker holds back every state already.
      return False
    _skip_dir, seen, _absorbed, grown, _stamps = _read_skip_record()
    tag = state_mod.new_held_marker_tag()
    tx_hash = (
        state_mod.path_hash(transcript_path)
        if transcript_path
        else last_read or str((state or {}).get("transcript_path_hash") or "")
    )
    # A SessionStart tells no size, as the request of the next turn may be
    # written by then. Another event that names one does, also that of an
    # empty one, so one smaller than the record knew is another file there
    # too (see state.add_to_skip_record); the record takes the new tag anyway.
    sizes = (
        {tx_hash: state_mod.transcript_size(transcript_path)}
        if transcript_path and event_name != "SessionStart"
        else {}
    )
    written = _add_to_skip_record(
        ([tx_hash] if tx_hash else [], False, tag, sizes),
        seen,
        request_hash=_unwritten_request(),
        ran_steps=ran_steps,
        executions=[h for h in [_blocked_execution(open_state)] if h],
        request_written=_request_written,
        current_sizes=True,
    )
    if not written:
      # No directory takes the record, so the turn is held instead, which
      # holds back every state; where that cannot be either, ``state`` holds
      # it (see _hold_turn_in).
      if _mark_held():
        return state is None
      if state is None:
        return False
      _hold_turn_in(state)
      return True
    if state is None:
      return True
    if written != _record_dirs()[0] or (
        seen is not None
        and not (
            seen[2]
            and seen[2] == state.get("held_marker_tag")
            and not _grown_past_skipped(state, grown, state_mod=state_mod)
        )
    ):
      # It has still to skip what the record held before, also where a
      # transcript it lists grew past what this one skipped of it, or the
      # record is kept where not every state of the conversation reads it, as
      # the first directory could not be written, so this one waits for it
      # too.
      return False
    state["held_marker_tag"] = tag
    sized = state.get("skip_transcript_sizes")
    if isinstance(sized, dict) and tx_hash in sizes:
      if sizes[tx_hash] < sized.get(tx_hash, 0):
        # The transcript is smaller now than this state skipped of it, so it
        # is another file, which the record knows from here on: what is
        # written there anew was not skipped (see _grown_past_skipped).
        if sizes[tx_hash]:
          sized[tx_hash] = sizes[tx_hash]
        else:
          del sized[tx_hash]
    return True

  def _limit_blocked_turn(
      state: dict[str, Any], dry_run: bool, without_text: bool
  ) -> bool:
    # One that names no transcript left its steps in the one read last. With
    # neither, its limits still hold for the turn, and the next one named.
    tx_hash = (
        state_mod.path_hash(transcript_path)
        if transcript_path
        else str(state.get("transcript_path_hash") or "")
    )
    if not (dry_run or without_text or (tx_hash and state.get("limited_turn"))):
      return False
    state_mod.limit_turn(
        state,
        tx_hash,
        0
        if event_name == "SessionStart"
        else state_mod.transcript_size(transcript_path),
        dry_run=dry_run,
        without_text=without_text,
        request_hash=_unwritten_request(),
        ran_steps=ran_steps,
        execution=_blocked_execution(state),
        request_written=_request_written,
        # How large one it names is now, but for a SessionStart; that of the
        # one read last is not known.
        current_size=bool(transcript_path) and event_name != "SessionStart",
        read_to=_read_to(transcript_path),
    )
    return True

  def _hold_turn_in(state: dict[str, Any]) -> None:
    # No state directory can keep the held turn (see _mark_held), so
    # ``state`` holds it as it holds the steps a blocked event left: dry-run
    # until each transcript they may be left in is read to its end, and no
    # text from then on, as when a held marker lost track of a transcript.
    # The late events of the turn keep both. A state of the conversation in
    # another directory is not told.
    state["privacy_mode"] = "metadata_only"
    state["dry_run"] = True
    state["held_steps"] = True
    _hold_unread_transcripts(state, transcript_path, state_mod=state_mod)
    _limit_blocked_turn(state, True, True)

  def _remove_skipped_marker(tag: str) -> None:
    # What it lists is recorded first, for a state of the conversation kept
    # in another directory (see state.read_skip_record), and so is its tag,
    # as the record then holds all of it even where it cannot be removed.
    # That is only in the first of _record_dirs, which every state reads,
    # and into the record this event read there, with the requests and
    # executions the marker holds back, wherever it is kept. While that
    # cannot be, as when the lock there is not free, or the record read is
    # kept in another directory, the marker is left for a later event of the
    # turn, or the next turn start: a record elsewhere would not hold all it
    # lists for every state, and one written since it was read would take a
    # new tag. The record that was skipped as well holds all a marker shared
    # lists, which would else be shared again. Of each transcript the record
    # keeps the size told last, also a smaller one, as the marker keeps when
    # each of its sizes was told (see state.newest_held_sizes).
    markers = dict(shared_markers)
    if held_marker_seen is not None:
      first = _record_dirs()[0]
      if skip_record is not None and not _same_dir(skip_record_dir, first):
        return
      hashes, lost, seen_tag, sizes = held_marker_seen
      if not state_mod.add_to_skip_record(
          first,
          conversation_id,
          (hashes, lost, tag, sizes),
          skip_record,
          env=env_map,
          lock_timeout_s=lock_timeout_s,
          request_written=_request_written,
          absorbed=[seen_tag] if seen_tag else [],
          held_dir=held_marker_dir,
          stamps=held_marker_stamps,
      ):
        return
      markers[held_marker_dir] = held_marker_seen
    for held_dir, seen in markers.items():
      state_mod.unlink_held_marker(
          held_dir,
          conversation_id,
          env=env_map,
          seen=seen,
          lock_timeout_s=lock_timeout_s,
      )

  def _hold_traced_turn() -> bool:
    # A SessionStart or Stop runs no step, so it holds no turn, only adds the
    # transcript it names to one held already: steps left by events that kept
    # their limits in the state still go out under those. Returns False when
    # the turn is not held as no state directory could keep it.
    if not ran_steps and not _read_held_marker()[0]:
      return True
    return _mark_held()

  @contextlib.contextmanager
  def _held_if_it_fails() -> Iterator[None]:
    # A policy leaves this event off, so when what it has to keep of that in
    # the state cannot be, as when its lock is not free, its turn is held.
    try:
      yield
    except Exception:
      if skip_own_policy:
        _hold_traced_turn()
      raise

  # The held marker this event read, and where. Another directory may hold
  # another, which the skip record then holds as well (see shared_markers).
  held_marker_dir = ""
  held_marker_seen: Any = None
  # When each size that marker holds was told (see state.newest_held_sizes).
  held_marker_stamps: dict[str, int] = {}
  # The skip record it read, and where, and when each size it holds was told.
  skip_record_dir = ""
  skip_record: Any = None
  skip_stamps: dict[str, int] = {}
  # By directory, each marker of another one the skip record holds all of.
  shared_markers: dict[str, Any] = {}
  # The kinds of what another directory holds that could not be added to the
  # skip record (see _share_own_records).
  unshared_records: list[str] = []
  # Where the transcript cursor was before a turn start skipped a held turn
  # (see _skip_held_turn), as that moves it to the transcript of the turn.
  held_skip_cursor: tuple[int, str, int] | None = None
  # The hash of the transcript the state read last: an event that names none
  # left its steps there (see _mark_held). It is read once the state is open,
  # or, for one held before that, in each state found (see _states_kept).
  read_last = ""
  # The state this event opened, once it has, or the one found where it is held
  # before that (see _states_kept).
  open_state: Mapping[str, Any] = {}
  # Whether that is not known, so a state may have read all there is.
  read_unknown = False
  # What a PreInvocation that may start a turn found (see _asked_by_now).
  start_asked: list[tuple[str, str]] = []
  start_size = 0

  skip_own_policy = False
  # Set when only the defaults turn this event off, as it names no workspace,
  # while the conversation is traced where it runs.
  unnamed_ws_event = False
  if not cfg.enabled:
    own_chain = list(cfg.source_chain or ())
    kill_switch = "env:kill_switch" in own_chain
    unresolved = "workspace:unresolved:disabled" in own_chain
    policy_bypassed = kill_switch or unresolved
    global_unreadable = (
        bool(getattr(cfg, "global_refused", False)) and not policy_bypassed
    )
    applies = bool(has_explicit_ws_paths or cwd_clean) and (
        _workspace_policy_applies(own_chain) or global_unreadable
    )
    held_by_refusal = _policy_unreadable(cfg) and not policy_bypassed
    names_no_ws = not (
        kill_switch
        or unresolved
        or held_by_refusal
        or has_explicit_ws_paths
        or cwd_clean
    )
    kept_in = [
        kept_dir
        for kept_dir in dict.fromkeys((
            str(cfg.state_dir),
            # A project rule may keep the conversation in a directory of its
            # own, which an event that names no workspace does not know.
            *(
                config_mod.project_state_dirs(config_path, env_map)
                if names_no_ws
                else ()
            ),
        ))
        if state_mod.conversation_state_exists(
            kept_dir, conversation_id, env=env_map
        )
        or state_mod.replay_checkpoint_exists(
            kept_dir, conversation_id, env=env_map
        )
    ]
    traced = bool(kept_in) and not kill_switch
    unnamed_ws_event = (
        names_no_ws
        # With more than one, no state knows every workspace of the turn.
        and len({os.path.realpath(kept_dir) for kept_dir in kept_in}) == 1
        and ran_steps
    )
    if unnamed_ws_event:
      cfg = dataclasses.replace(cfg, state_dir=kept_in[0])
    elif not (applies and traced):
      if not kill_switch:
        _share_own_records()
        states = _states_kept()
        read = {
            _hash_read_last(kept, state_mod=state_mod) for kept in states or ()
        }
        read_last = read.pop() if len(read) == 1 else ""
        if states and len(states) == 1:
          open_state = states[0]
        read_unknown = states is None or len(states) > 1
      if traced:
        kept_apart = len({os.path.realpath(kept_dir) for kept_dir in kept_in})
        if (
            names_no_ws
            and ran_steps
            and kept_apart > 1
            and not _read_held_marker()[0]
        ):
          # No state knows every workspace of the turn, so it is held even
          # where each is traced. That is told once, as nothing of it is sent.
          state_mod.append_error_log(
              cfg.state_dir,
              "held a turn: an event that names no workspace ran while the"
              f" conversation is kept in {kept_apart} state directories",
              env=env_map,
          )
        _hold_traced_turn()
      elif (
          # One that names no transcript still holds back its execution,
          # and the transcript a later event of its turn names.
          (payload.get("transcriptPath") or ran_steps)
          and not kill_switch
          and (
              global_unreadable
              or held_by_refusal
              or unresolved
              or _may_be_traced_elsewhere(
                  cfg,
                  env=env_map,
                  config_path=config_path,
                  config_mod=config_mod,
              )
          )
      ):
        _mark_held()
        if event_name == "Stop":
          state_mod.cleanup_held_markers(
              config_mod.base_state_dir(env_map), cfg.state_dir, env=env_map
          )
      return response, []
    skip_own_policy = True
  has_workspace_policy = any(
      s.startswith("workspace:") for s in cfg.source_chain
  )
  matched_proj_prefix = _matched_project_prefix(cfg.source_chain)
  has_project_policy = bool(matched_proj_prefix)

  if cfg.warnings and not skip_own_policy:
    raw_cfg_path = getattr(cfg, "config_path", None) or config_path or ""
    cfg_path_text = (
        os.fspath(raw_cfg_path)
        if isinstance(raw_cfg_path, (str, os.PathLike))
        else ""
    )
    cfg_name = (
        os.path.basename(cfg_path_text.replace("\\", "/")) or None
        if cfg_path_text
        else None
    )
    for warn in cfg.warnings:
      safe_warn = _redact_config_warning(
          str(warn), config_name=cfg_name, config_mod=config_mod
      )
      state_mod.append_error_log(
          cfg.state_dir, f"config warning: {safe_warn}", env=env_map
      )

  transcript_path = str(payload.get("transcriptPath") or "")
  extra_1p = _extract_correlation_attrs(payload)
  now_ms = _now_ms()
  rows: list[dict[str, Any]] = []
  stop_reply_backup: tuple[str, int, bool, str] | None = None
  stop_inv_id = ""
  stop_exec_key = ""
  sweeper_workspace_hash = ""
  disabled_by_owner = False
  held_marker_consumed = False
  # The privacy mode of the conversation, while only its turn sends no text.
  conversation_privacy_mode = ""
  owner_dest_verified = False

  if (
      event_name == "PostToolUse"
      and _POST_TOOL_WAIT_OPEN_SPAN_S > 0
      and not skip_own_policy
  ):
    pt_tool_call = payload.get("toolCall")
    pt_tc_map = pt_tool_call if isinstance(pt_tool_call, Mapping) else {}
    pt_tool_call_id = str(pt_tc_map.get("id") or "")
    pt_step_idx = payload.get("stepIdx")
    pt_has_step = isinstance(pt_step_idx, int) and not isinstance(
        pt_step_idx, bool
    )
    pt_wait_exec_raw = str(extra_1p.get("execution_id") or "")
    pt_wait_exec_fp = (
        state_mod.execution_hash(pt_wait_exec_raw) if pt_wait_exec_raw else ""
    )
    if pt_tool_call_id or pt_has_step:
      wait_deadline = time.monotonic() + _POST_TOOL_WAIT_OPEN_SPAN_S
      while True:
        found_open = False
        with state_mod.locked_conversation_state(
            cfg.state_dir,
            conversation_id,
            lock_timeout_s=lock_timeout_s,
            privacy_mode=None,
            write_back=False,
            env=env_map,
        ) as peek_st:
          open_now = peek_st.get("open_tool_spans", {})
          if isinstance(open_now, Mapping) and _has_tool_span_entry(
              open_now,
              pt_tool_call_id,
              pt_has_step,
              pt_step_idx,
              exec_fp=pt_wait_exec_fp,
          ):
            found_open = True
        if found_open or time.monotonic() >= wait_deadline:
          break
        time.sleep(
            min(_POST_TOOL_WAIT_POLL_S, max(0.0, wait_deadline - time.monotonic()))
        )

  needs_enqueue = False
  pre_raw_bytes: bytes | None = None
  committed_bytes: bytes | None = None
  outbox_handle: Any = None
  with _held_if_it_fails(), state_mod.locked_conversation_state(
      cfg.state_dir,
      conversation_id,
      lock_timeout_s=lock_timeout_s,
      privacy_mode=None,
      write_back=False,
      env=env_map,
  ) as st:
    read_last = _hash_read_last(st, state_mod=state_mod)
    open_state = st
    pre_raw_bytes = state_mod.snapshot_raw_state_file(
        cfg.state_dir, conversation_id, env=env_map
    )
    _share_own_records()
    if (
        event_execution
        and event_execution in (st.get("blocked_execution_hashes") or ())
        and event_execution
        != state_mod.execution_hash(str(st.get("turn_execution_id") or ""))
    ):
      # A late event of a turn that ended held or blocked carries what it ran
      # inline, so it sends nothing (see state.execution_hash).
      return response, []
    prev_inv_id_at_start = str(st.get("invocation_id") or "")
    scrubbed_unexpanded_root = bool(
        st.pop("_unexpanded_tilde_root_scrubbed", False)
    )
    # Set when loading under metadata_only dropped the path of a last
    # workspace other than the owner, named by a ~ that cannot be expanded.
    scrubbed_unexpanded_child = bool(
        st.pop("_unexpanded_tilde_child_scrubbed", False)
    )
    legacy_child_roots = bool(st.pop("_legacy_child_roots", False))
    saved_root = str(st.get("workspace_root") or "")
    saved_root_hash = str(st.get("workspace_root_hash") or "")
    saved_eff_root = str(st.get("effective_workspace_root") or "")
    saved_eff_root_hash = str(st.get("effective_workspace_root_hash") or "")
    canon_saved_eff_root = ""
    saved_eff_abs = ""
    if saved_eff_root:
      try:
        expanded_saved_eff = _expand_workspace_home(
            saved_eff_root, env=env_map, config_mod=config_mod
        )
        if expanded_saved_eff and not _has_unexpanded_tilde(expanded_saved_eff):
          raw_eff_abs = os.path.normpath(os.path.abspath(expanded_saved_eff))
          saved_eff_abs = raw_eff_abs
          if not os.path.islink(raw_eff_abs):
            canon_eff = os.path.normpath(os.path.realpath(raw_eff_abs))
            # One saved without the hash of its path is taken only where it
            # resolves to as it lies below the saved owner: a link swapped in
            # on the way down could lead anywhere (see _same_below_owner).
            if (
                canon_eff
                and not os.path.islink(canon_eff)
                and (
                    state_mod.path_hash(canon_eff) == saved_eff_root_hash
                    if saved_eff_root_hash
                    else (
                        canon_eff == raw_eff_abs
                        or state_mod._same_below_owner(
                            _saved_root_real(
                                saved_root,
                                saved_root_hash.strip(),
                                state_mod=state_mod,
                                env=env_map,
                                config_mod=config_mod,
                            ),
                            raw_eff_abs,
                            canon_eff,
                        )
                    )
                )
            ):
              canon_saved_eff_root = canon_eff
      except (OSError, ValueError):
        pass
    resolved_saved_eff_root_hash = (
        saved_eff_root_hash
        or (
            state_mod.path_hash(canon_saved_eff_root)
            if canon_saved_eff_root
            else ""
        )
    )
    match_root_hash = saved_root_hash
    if not match_root_hash and saved_root:
      try:
        expanded_saved_root = _expand_workspace_home(
            saved_root, env=env_map, config_mod=config_mod
        )
        if expanded_saved_root and not _has_unexpanded_tilde(expanded_saved_root):
          raw_saved_abs = os.path.normpath(os.path.abspath(expanded_saved_root))
          if not os.path.islink(raw_saved_abs):
            canon_saved_root = os.path.normpath(os.path.realpath(raw_saved_abs))
            if canon_saved_root and not os.path.islink(canon_saved_root):
              match_root_hash = state_mod.path_hash(canon_saved_root)
      except (OSError, ValueError):
        pass
    saved_cfg_path = str(st.get("config_path") or "")
    stored_pm = state_mod._sanitize_privacy_mode(st.get("privacy_mode"))
    stored_dry_run = bool(st.get("dry_run") is True)
    eff_cfg_path = (
        config_path
        if isinstance(config_path, str) and config_path.strip()
        else (saved_cfg_path or None)
    )
    policy_before = {
        key: st.get(key, _UNSET) for key in _CONVERSATION_POLICY_KEYS
    }
    # For an event that sends nothing (see below): the limits of every policy
    # it read that could be read, and whether the event ran in a child of the
    # saved owner workspace or in that workspace itself.
    readable_limits: set[str] = set()
    child_event = False
    owner_event = False

    def _note_readable_limits(rc: Any) -> None:
      readable_limits.update(_readable_limits_of(rc))

    _note_readable_limits(cfg)

    def _pick_child_effective_root(cand_child: str) -> tuple[str, str]:
      cand_hash = state_mod.path_hash(cand_child)
      if (
          canon_saved_eff_root
          and _find_matching_ancestor(
              canon_saved_eff_root, cand_hash, state_mod.path_hash
          )
          == cand_child
      ):
        return canon_saved_eff_root, state_mod.path_hash(canon_saved_eff_root)
      if (
          not canon_saved_eff_root
          and saved_eff_root_hash
          and saved_eff_root_hash != cand_hash
          and not _find_matching_ancestor(
              cand_child, saved_eff_root_hash, state_mod.path_hash
          )
      ):
        keep_eff_root = (
            saved_eff_root
            if (
                saved_eff_root
                and _has_unexpanded_tilde(
                    _expand_workspace_home(
                        saved_eff_root.strip(),
                        env=env_map,
                        config_mod=config_mod,
                    )
                )
            )
            else ""
        )
        return keep_eff_root, saved_eff_root_hash
      if not canon_saved_eff_root and not saved_eff_root_hash and saved_eff_root:
        return saved_eff_root, ""
      return cand_child, cand_hash

    # Set when a saved owner or child root has a workspace-local config that cannot
    # be read safely, so its resolution failed closed (see below).
    refusal_hits: list[bool] = []
    owner_real_seen: list[str] = []

    def _unhashed_root_ok(rpath: str, abs_r: str, real_r: str) -> bool:
      # A workspace other than the owner saved without the hash of its path is
      # taken only where it resolves to as it lies below the saved owner, as
      # the last one is above (see _same_below_owner).
      if real_r == abs_r or rpath == saved_root:
        return True
      if not owner_real_seen:
        owner_real_seen.append(
            _saved_root_real(
                saved_root,
                saved_root_hash.strip(),
                state_mod=state_mod,
                env=env_map,
                config_mod=config_mod,
            )
        )
      return state_mod._same_below_owner(owner_real_seen[0], abs_r, real_r)

    def _apply_saved_roots_policy(
        cur_cfg: Any,
        *,
        roots_to_check: tuple[str, ...] = (saved_root, saved_eff_root),
        hashes_to_check: tuple[str, ...] = (saved_root_hash, saved_eff_root_hash),
        meta_flag_out: list[bool] | None = None,
        adopt_owner_destination: bool = False,
        owner_verified_out: list[bool] | None = None,
        owner_path_out: list[str] | None = None,
    ) -> Any:
      res = cur_cfg
      candidate_roots: list[str] = []
      root_expected_hashes: dict[str, str] = {}
      covered_hashes: set[str] = set()
      all_roots_verified = True
      verified_count = 0
      def _expand_saved_root(raw_root: str) -> str:
        stripped_root = raw_root.strip()
        if not stripped_root.startswith("~"):
          return raw_root
        return _expand_workspace_home(
            stripped_root, env=env_map, config_mod=config_mod
        )

      def _root_sort_key(raw_root: str) -> tuple[int, int, int, str]:
        exp = _expand_saved_root(raw_root)
        if _has_unexpanded_tilde(exp):
          return (1, len(Path(exp).parts), len(exp), raw_root)
        norm = os.path.normpath(os.path.abspath(exp))
        try:
          canon = os.path.normpath(os.path.realpath(norm))
        except OSError:
          canon = norm
        return (0, len(Path(canon).parts), len(canon), canon)

      for idx, rpath in enumerate(roots_to_check):
        if rpath:
          exp_h = (
              str(hashes_to_check[idx] or "").strip()
              if idx < len(hashes_to_check)
              else ""
          )
          root_expected_hashes.setdefault(rpath, exp_h)
          exp_r = _expand_saved_root(rpath)
          if _has_unexpanded_tilde(exp_r):
            all_roots_verified = False
            if res.enabled:
              res = dataclasses.replace(res, enabled=False)
            continue
          abs_r = os.path.normpath(os.path.abspath(exp_r))
          real_r = os.path.normpath(os.path.realpath(abs_r))
          if not os.path.islink(abs_r) and not os.path.islink(real_r) and (
              real_r == abs_r
              or (
                  state_mod.path_hash(real_r) == exp_h
                  if exp_h
                  else _unhashed_root_ok(rpath, abs_r, real_r)
              )
          ):
            covered_hashes.add(state_mod.path_hash(rpath))
            covered_hashes.add(state_mod.path_hash(abs_r))
            covered_hashes.add(state_mod.path_hash(real_r))
          if rpath not in candidate_roots:
            candidate_roots.append(rpath)
      uncovered_hashes = {
          h for h in hashes_to_check if h and h not in covered_hashes
      }
      if uncovered_hashes:
        resolved_hashed: set[str] = set()
        gpath_unexpanded = False
        projects_has_unexpanded_tilde = False
        try:
          gpath = (
              config_mod._expand_path(eff_cfg_path, env_map)
              if eff_cfg_path is not None
              else config_mod.default_global_config_path(env_map)
          )
          gpath_unexpanded = _has_unexpanded_tilde(gpath)
          global_cfg = None
          if not gpath_unexpanded and os.path.lexists(gpath):
            global_cfg, _ = config_mod._read_json_dict(
                gpath, reject_symlink=False
            )
          projects_has_unexpanded_tilde = (
              state_mod._global_projects_has_unexpanded_tilde(
                  global_cfg, env=env_map, config_mod=config_mod
              )
          )
          hashed_roots, hashed_symlink = state_mod._matching_global_project_roots(
              uncovered_hashes,
              global_cfg=global_cfg,
              env=env_map,
              config_mod=config_mod,
          )
          if hashed_symlink:
            all_roots_verified = False
            if res.privacy_mode != "metadata_only":
              res = dataclasses.replace(res, privacy_mode="metadata_only")
            if meta_flag_out is not None:
              meta_flag_out.append(True)
          for hpath in sorted(hashed_roots, key=_root_sort_key):
            resolved_hashed.add(state_mod.path_hash(hpath))
            root_expected_hashes.setdefault(hpath, state_mod.path_hash(hpath))
            if hpath not in candidate_roots:
              candidate_roots.append(hpath)
        except Exception:
          pass
        if not uncovered_hashes.issubset(resolved_hashed):
          all_roots_verified = False
          if gpath_unexpanded or projects_has_unexpanded_tilde:
            if res.enabled:
              res = dataclasses.replace(res, enabled=False)
      candidate_roots.sort(key=_root_sort_key)
      adopted_owner: Any = None
      for rpath in candidate_roots:
        if not rpath:
          continue
        exp_r = _expand_saved_root(rpath)
        if _has_unexpanded_tilde(exp_r):
          all_roots_verified = False
          if res.enabled:
            res = dataclasses.replace(res, enabled=False)
          continue
        abs_r = os.path.normpath(os.path.abspath(exp_r))
        real_r = os.path.normpath(os.path.realpath(abs_r))
        exp_h = root_expected_hashes.get(rpath, "")
        if (
            os.path.islink(abs_r)
            or os.path.islink(real_r)
            or (
                real_r != abs_r
                and (
                    state_mod.path_hash(real_r) != exp_h
                    if exp_h
                    else not _unhashed_root_ok(rpath, abs_r, real_r)
                )
            )
        ):
          all_roots_verified = False
          if res.privacy_mode != "metadata_only":
            res = dataclasses.replace(res, privacy_mode="metadata_only")
          if meta_flag_out is not None:
            meta_flag_out.append(True)
          continue
        if os.path.isdir(real_r):
          verified_count += 1
          if (
              owner_path_out is not None
              and match_root_hash
              and state_mod.path_hash(real_r) == match_root_hash
          ):
            owner_path_out.append(real_r)
        else:
          all_roots_verified = False
        rcfg = config_mod.resolve_config(
            workspace_paths=[real_r],
            env=env_map,
            config_path=eff_cfg_path,
        )
        _note_readable_limits(rcfg)
        if _policy_unreadable(rcfg):
          refusal_hits.append(True)
        if not rcfg.enabled:
          res = dataclasses.replace(
              rcfg,
              enabled=False,
              privacy_mode="metadata_only",
              dry_run=bool(res.dry_run or rcfg.dry_run),
          )
          if meta_flag_out is not None:
            meta_flag_out.append(True)
        else:
          if rcfg.privacy_mode == "metadata_only":
            if res.privacy_mode != "metadata_only":
              res = dataclasses.replace(res, privacy_mode="metadata_only")
            if meta_flag_out is not None:
              meta_flag_out.append(True)
          if rcfg.dry_run and not res.dry_run:
            res = dataclasses.replace(res, dry_run=True)
        if adopt_owner_destination:
          if adopted_owner is None:
            adopted_owner = rcfg
          else:
            has_child_ws = any(
                s.startswith("workspace:") for s in rcfg.source_chain
            )
            adopted_owner = _merge_child_with_owner_policy(
                rcfg,
                adopted_owner,
                has_workspace_policy=has_child_ws,
                env=env_map,
            )
      if owner_verified_out is not None and all_roots_verified and verified_count > 0:
        owner_verified_out.append(True)
      if adopt_owner_destination and adopted_owner is not None:
        if not res.enabled and adopted_owner.enabled:
          adopted_owner = dataclasses.replace(
              adopted_owner,
              enabled=False,
              privacy_mode=(
                  "metadata_only"
                  if res.privacy_mode == "metadata_only"
                  else adopted_owner.privacy_mode
              ),
          )
        if (
            res.privacy_mode == "metadata_only"
            and adopted_owner.privacy_mode != "metadata_only"
        ):
          adopted_owner = dataclasses.replace(
              adopted_owner, privacy_mode="metadata_only"
          )
        if res.dry_run and not adopted_owner.dry_run:
          adopted_owner = dataclasses.replace(adopted_owner, dry_run=True)
        return adopted_owner
      return res

    # The child workspaces the conversation ran steps in that may not be sent
    # yet, newest last. A blocked event in one child must not drop another, so
    # every event that may send steps checks the policy of each one again.
    # Under metadata_only an entry keeps no path, only the hashes of the
    # directories from the owner workspace down to the child to find it with.
    # An event that sends nothing marks each entry, as steps run in the child
    # may then wait for its policy. An event that cannot look for a child, as
    # it cannot find the owner, waits; one that finds a child replaced by a
    # link, or cannot find it within the limits, sends the steps dry-run and
    # metadata_only, as what its policy is cannot be told.
    child_roots: list[dict[str, Any]] = [
        dict(e)
        for e in state_mod._sanitize_child_roots(
            st.get("child_workspace_roots"), privacy_mode=stored_pm
        )
    ]
    if canon_saved_eff_root:
      saved_eff_hash_now = state_mod.path_hash(canon_saved_eff_root)
      if all(e["h"] != saved_eff_hash_now for e in child_roots):
        # A state saved before the list was kept names only its last child.
        child_roots.insert(0, {
            "h": saved_eff_hash_now,
            "r": canon_saved_eff_root,
            "c": [],
            "o": "",
            "b": False,
            "p": False,
        })
    elif (
        legacy_child_roots
        and not saved_eff_root
        and state_mod._is_hex_hash(saved_eff_root_hash)
        and saved_eff_root_hash != match_root_hash
        and all(e["h"] != saved_eff_root_hash for e in child_roots)
    ):
      # One saved so under metadata_only names that child only by the hash
      # of its path, so it is searched for below the owner.
      child_roots.insert(0, {
          "h": saved_eff_root_hash,
          "r": "",
          "c": [],
          "o": match_root_hash,
          "b": False,
          "p": True,
      })
    elif legacy_child_roots and saved_eff_abs:
      # One whose path is now a link, or is reached through one, is still that
      # child, so it is listed by that path and fails closed, as it cannot be
      # checked (see _locate_child_root).
      legacy_eff_hash = (
          saved_eff_root_hash
          if state_mod._is_hex_hash(saved_eff_root_hash)
          else state_mod.path_hash(saved_eff_abs)
      )
      if (
          legacy_eff_hash != match_root_hash
          and state_mod.path_hash(saved_eff_abs) != match_root_hash
          and all(e["h"] != legacy_eff_hash for e in child_roots)
      ):
        child_roots.insert(0, {
            "h": legacy_eff_hash,
            "r": saved_eff_abs,
            "c": [],
            "o": "",
            "b": False,
            "p": False,
        })
    # A last workspace other than the owner named by a ~ that cannot be
    # expanded, or by what cannot be taken as a path, can neither be listed
    # nor checked, in any conversation; nor can one whose path loading under
    # metadata_only dropped so. Steps run in it may wait to be sent, so the
    # conversation fails closed (see _recheck_child_roots).
    last_eff_unchecked = scrubbed_unexpanded_child or bool(
        saved_eff_root.strip()
        and not saved_eff_abs
        and saved_eff_root.strip() != saved_root.strip()
        and not (
            state_mod._is_hex_hash(saved_eff_root_hash)
            and saved_eff_root_hash == match_root_hash
        )
    )
    # The limits a child that can no longer be checked fails closed to.
    child_fail_closed: set[str] = set()

    def _remember_child(child: str, owner: str, unreadable: bool) -> None:
      child_hash = state_mod.path_hash(child)
      child_roots[:] = [e for e in child_roots if e["h"] != child_hash]
      chain = (
          state_mod._child_dir_hashes(
              owner, child, state_mod.path_hash, state_mod._MAX_CHILD_CHAIN
          )
          if owner
          else []
      )
      child_roots.append({
          "h": child_hash,
          "r": (
              child
              if stored_pm != "metadata_only" and len(child) <= 1024
              else ""
          ),
          "c": chain,
          "o": state_mod.path_hash(owner) if chain else "",
          "b": bool(unreadable),
          "p": False,
      })

    def _locate_child_root(
        entry: Mapping[str, Any], owner_path: str
    ) -> tuple[str, str]:
      root = entry["r"]
      if root:
        # One reached through a link, even one above it that leads where it
        # is not, or one that cannot be looked at, is lost, as is one below
        # anything but a directory. Only one missing below directories that
        # are what they seem is gone.
        try:
          real = os.path.normpath(os.path.realpath(root))
          if real != root:
            return "lost", ""
          try:
            mode = os.lstat(root).st_mode
          except FileNotFoundError:
            if state_mod._missing_below_directories(root):
              return "gone", ""
            return "lost", ""
          if (
              stat.S_ISLNK(mode)
              or config_mod._is_symlink_or_junction(Path(root))[0]
              or state_mod.path_hash(real) != entry["h"]
          ):
            return "lost", ""
          if not stat.S_ISDIR(mode):
            return "gone", ""
        except (OSError, ValueError, UnicodeError):
          return "lost", ""
        return "found", real
      # Only an event that finds the owner can look for one kept by hashes.
      return state_mod._find_listed_child(
          owner_path,
          entry,
          state_mod.path_hash,
          is_link=lambda p: config_mod._is_symlink_or_junction(Path(p))[0],
      )

    # Whether no event has read a transcript of the conversation yet.
    none_read = not (
        st.get("transcript_path")
        or st.get("transcript_path_hash")
        or st.get("prior_transcript_path_hashes")
        or st.get("prior_transcript_offsets")
        or st.get("held_transcript_hashes")
        or st.get("skip_transcript_hashes")
    )
    # A conversation that names and keeps no transcript has no step left in
    # one to wait for the policy of a child.
    no_transcript = none_read and not transcript_path

    def _hold_in_state() -> None:
      # The turn this event holds is held by its state, as no state directory
      # can keep it (see _hold_turn_in); the event returns without writing
      # the state, so it is written here.
      _hold_turn_in(st)
      state_mod.commit_locked_state(
          cfg.state_dir, conversation_id, st, unlink_replay=False, env=env_map
      )

    def _not_skipped(
        record: Any, marker: Any, absorbed: list[str], grown: Mapping[str, int]
    ) -> list[Any]:
      # Those of the skip record and held marker read that this state did not
      # skip (see below): an event waits for the turn start that skips them.
      state_tag = st.get("held_marker_tag")
      record_skipped = bool(
          record is not None and record[2] and record[2] == state_tag
      )
      waiting = [
          seen
          for seen in (record, marker)
          if seen is not None
          and not (
              seen[2]
              and (
                  seen[2] == state_tag
                  or (record_skipped and seen[2] in absorbed)
              )
          )
      ]
      if record_skipped and _grown_past_skipped(st, grown, state_mod=state_mod):
        # It skipped the record, but not all that a transcript it lists grew
        # to since.
        waiting.insert(0, record)
      return waiting

    def _hold_while_waiting(
        waiting: list[Any], marker: Any, record_dir: str, record: Any
    ) -> None:
      # An event that waits for a held turn holds what an event of that turn
      # holds: the transcript it names and how large that is, the request it
      # has yet to write there, and its execution, also when it names no
      # transcript: then the one read last, with no size, as how large that
      # is now is not known. One that only the skip record holds is over
      # elsewhere, so that is added to the record. While that cannot be, as
      # when its lock is not free, the turn is marked held, and else held by
      # this state. A state that skipped the record did not skip a transcript,
      # request or execution this adds, so the record then takes a new tag,
      # and that state waits for its next turn start too. So it does where a
      # transcript the record lists is smaller now, also empty, as that is
      # another file. A larger size keeps the tag, but the record notes it: a
      # state that skipped less of it waits as well, unless it read that far
      # in the one it reads now, while that is still the same file, which
      # only the path and prefix digest it keeps tell, so not under
      # metadata_only (see _grown_past_skipped).
      if not (transcript_path or ran_steps or event_execution):
        return
      tx_hash = (
          state_mod.path_hash(transcript_path)
          if transcript_path
          else read_last
      )
      # A SessionStart tells no size, as the request of the next turn may be
      # written by then. Another event that names one does, also that of an
      # empty one.
      sizes = (
          {tx_hash: state_mod.transcript_size(transcript_path)}
          if transcript_path and event_name != "SessionStart"
          else {}
      )
      if (
          marker not in waiting
          and record is not None
          and state_mod.add_to_skip_record(
              record_dir,
              conversation_id,
              ([tx_hash] if tx_hash else [], False, "", sizes),
              record,
              env=env_map,
              lock_timeout_s=lock_timeout_s,
              request_hash=_unwritten_request(),
              ran_steps=ran_steps,
              executions=[held_execution] if held_execution else [],
              request_written=_request_written,
              renew_tag=True,
          )
      ):
        return
      if not _mark_held():
        _hold_in_state()
      elif (
          sizes
          and record is not None
          and tx_hash
          in state_mod.read_held_requests_with_stamps(
              record_dir, conversation_id, env=env_map
          )[1][3]
      ):
        # A request the skip record noted while no size was told is looked
        # for only from a size told after that (see
        # state.newest_held_requests), so the record is told the one of this
        # event too: the held marker tells it only one size of each.
        state_mod.add_to_skip_record(
            record_dir,
            conversation_id,
            ([tx_hash], False, "", sizes),
            record,
            env=env_map,
            lock_timeout_s=lock_timeout_s,
            request_written=_request_written,
            renew_tag=True,
        )

    def _settle_limited_turn() -> bool:
      # A request the limited turn noted while no size was told is looked for
      # only from a size told after that (see state.limit_turn), so an event
      # that waits for a held turn tells it how large the transcript it names
      # is now, as an event of that turn does. Returns whether it did.
      limits = st.get("limited_turn")
      if (
          not transcript_path
          or event_name == "SessionStart"
          or not isinstance(limits, dict)
      ):
        return False
      tx_hash = state_mod.path_hash(transcript_path)
      if tx_hash not in state_mod.limited_turn_noted(limits):
        return False
      state_mod.limit_turn(
          st,
          tx_hash,
          state_mod.transcript_size(transcript_path),
          request_written=_request_written,
          current_size=True,
          read_to=_read_to(transcript_path),
      )
      return True

    def _join_held_turn() -> bool:
      # A turn held already ran in the transcript this event names as well, so
      # that is marked held too, or held by the state where no directory takes
      # the mark. Returns whether every step the conversation left is then one
      # of a held turn, which is never sent: an opt-out they ran under limits
      # nothing that is sent later.
      if not _read_held_marker()[0]:
        return False
      if not _mark_held():
        _hold_in_state()
        return False
      seen = _read_held_marker()[1]
      return bool(
          none_read
          and transcript_path
          and seen is not None
          and state_mod.path_hash(transcript_path) in seen[0]
      )

    def _keep_policy_while_held(changed: bool = False) -> None:
      # An event that sends nothing until the next turn starts still tells
      # where the conversation runs. Were the owner it names forgotten, a later
      # event in a child would take the child for the owner, and never read the
      # limits of the real one. So the state keeps the workspaces and limits
      # this event found, as if it had sent, but nothing of what is skipped,
      # which only that turn start tells. It is written as well where the
      # event ``changed`` what else it keeps.
      if stored_dry_run and not none_read:
        # Steps left from before the held turn may still be read under it.
        st["dry_run"] = True
      elif ends_dry_run:
        # The dry run ends here. A reply that it kept is no live answer.
        _clear_reply_text(st)
      if (
          changed
          or "dry_run" in child_fail_closed
          or any(
              st.get(key, _UNSET) != value
              for key, value in policy_before.items()
          )
      ):
        state_mod.commit_locked_state(
            cfg.state_dir, conversation_id, st, unlink_replay=False, env=env_map
        )

    def _recheck_child_roots(
        cur_cfg: Any,
        owner_path: str,
        *,
        skip_hash: str = "",
        meta_flag_out: list[bool] | None = None,
    ) -> Any:
      res = cur_cfg

      def _fail_closed(dry_run_too: bool) -> None:
        nonlocal res
        child_fail_closed.add("metadata_only")
        if res.privacy_mode != "metadata_only":
          res = dataclasses.replace(res, privacy_mode="metadata_only")
        if meta_flag_out is not None:
          meta_flag_out.append(True)
        if dry_run_too:
          child_fail_closed.add("dry_run")
          if not res.dry_run:
            res = dataclasses.replace(res, dry_run=True)

      # Past the cap the oldest child is not kept, so the steps left may have
      # run under any policy.
      while len(child_roots) > state_mod._MAX_CHILD_ROOTS:
        del child_roots[0]
        _fail_closed(True)
      if last_eff_unchecked:
        _fail_closed(True)
      kept: list[dict[str, Any]] = []
      for entry in child_roots:
        if entry["h"] == skip_hash:
          kept.append(entry)
          continue
        where, path = _locate_child_root(entry, owner_path)
        if where == "unknown":
          # Its policy may have changed since it was last read, so steps run
          # in it wait for an event that can check it. None is left to wait
          # once a Stop read them all, while no event ran in it since, nor
          # in a conversation with no transcript.
          if not (
              (entry.get("d") or no_transcript)
              and not entry["b"]
              and not entry["p"]
          ):
            refusal_hits.append(True)
            if res.enabled:
              res = dataclasses.replace(res, enabled=False)
          kept.append(entry)
          continue
        if where == "gone":
          # A child removed is forgotten, but one whose own policy could not
          # be read when last checked fails closed.
          if entry["b"]:
            _fail_closed(True)
          continue
        if where == "lost":
          # One replaced by a link, or that cannot be found, is never followed.
          # Steps run in it may wait to be sent, under a policy that cannot be
          # told now, so they go out dry-run and metadata_only.
          _fail_closed(True)
          continue
        rcfg = config_mod.resolve_config(
            workspace_paths=[path], env=env_map, config_path=eff_cfg_path
        )
        _note_readable_limits(rcfg)
        entry["b"] = _policy_unreadable(rcfg)
        entry["p"] = False
        if entry["b"]:
          refusal_hits.append(True)
          if res.enabled:
            res = dataclasses.replace(res, enabled=False)
        elif not rcfg.enabled:
          res = dataclasses.replace(
              res,
              enabled=False,
              privacy_mode="metadata_only",
              dry_run=bool(res.dry_run or rcfg.dry_run),
          )
          if meta_flag_out is not None:
            meta_flag_out.append(True)
        else:
          if rcfg.privacy_mode == "metadata_only":
            if res.privacy_mode != "metadata_only":
              res = dataclasses.replace(res, privacy_mode="metadata_only")
            if meta_flag_out is not None:
              meta_flag_out.append(True)
          if rcfg.dry_run and not res.dry_run:
            res = dataclasses.replace(res, dry_run=True)
        if owner_path and not entry["c"]:
          chain = state_mod._child_dir_hashes(
              owner_path, path, state_mod.path_hash, state_mod._MAX_CHILD_CHAIN
          )
          if chain:
            entry["c"] = chain
            entry["o"] = state_mod.path_hash(owner_path)
        kept.append(entry)
      child_roots[:] = kept
      return res

    if unnamed_ws_event:
      # Its turn runs in a workspace of the conversation this event does not
      # name, and a later event there sends the steps it ran. So each has to
      # be found and still be traced, under no stricter limits than the state
      # keeps already; else what limits these steps ran under would be kept
      # nowhere, and the turn is held.
      owner_found: list[str] = []
      now = _apply_saved_roots_policy(
          dataclasses.replace(
              cfg, enabled=True, privacy_mode="full", dry_run=False
          ),
          owner_path_out=owner_found,
      )
      now = _recheck_child_roots(now, owner_found[0] if owner_found else "")
      if (
          not (owner_found and now.enabled)
          or refusal_hits
          or child_fail_closed
          or (
              now.privacy_mode == "metadata_only"
              and stored_pm != "metadata_only"
          )
          or (now.dry_run and not stored_dry_run)
      ):
        if not _hold_traced_turn():
          _hold_in_state()
        return response, []
      # While what another directory keeps of a held turn cannot be shared, or
      # a held turn this state did not skip waits, its steps may be of that
      # turn, so they are held as those of an event of that turn are (see
      # below).
      _unnamed_dir, unnamed_marker, _unnamed_stamps = _read_held_marker()
      record_dir, record, absorbed, grown, _record_stamps = _read_skip_record()
      waiting = _not_skipped(record, unnamed_marker, absorbed, grown)
      if unshared_records:
        if not _mark_held():
          _hold_in_state()
        return response, []
      if waiting:
        _hold_while_waiting(waiting, unnamed_marker, record_dir, record)
        return response, []
      if now.dry_run:
        # The dry_run the state keeps may be lifted before they are read.
        st["held_steps"] = True
        _hold_unread_transcripts(st, transcript_path, state_mod=state_mod)
        _record_blocked_transcript(st)
      if _limit_blocked_turn(st, now.dry_run, False):
        state_mod.commit_locked_state(
            cfg.state_dir, conversation_id, st, unlink_replay=False, env=env_map
        )
      return response, []

    if has_explicit_ws_paths:
      cand_ws = _canonical_workspace_path(explicit_ws_paths[0], env=env_map)
      cand_ws_hash = state_mod.path_hash(cand_ws)
      matched_anc = (
          _find_matching_ancestor(cand_ws, match_root_hash, state_mod.path_hash)
          if match_root_hash
          else ""
      )
      if matched_anc and matched_anc != cand_ws:
        owner_cfg = config_mod.resolve_config(
            workspace_paths=[matched_anc],
            cwd=cwd,
            env=env_map,
            config_path=eff_cfg_path,
        )
        if _policy_unreadable(owner_cfg):
          refusal_hits.append(True)
        _note_readable_limits(owner_cfg)
        child_event = True
        cfg = _merge_child_with_owner_policy(
            cfg, owner_cfg, has_workspace_policy=has_workspace_policy, env=env_map
        )
        eff_root_cmp = canon_saved_eff_root or saved_eff_root
        child_roots_chk = (
            (saved_eff_root,)
            if (saved_eff_root and eff_root_cmp != cand_ws)
            else ()
        )
        child_hashes_chk = (
            (saved_eff_root_hash,)
            if (saved_eff_root_hash and saved_eff_root_hash != cand_ws_hash)
            else ()
        )
        if child_roots_chk or child_hashes_chk:
          cfg = _apply_saved_roots_policy(
              cfg,
              roots_to_check=child_roots_chk,
              hashes_to_check=child_hashes_chk,
          )
        _remember_child(cand_ws, matched_anc, _policy_unreadable(own_cfg))
        cfg = _recheck_child_roots(cfg, matched_anc, skip_hash=cand_ws_hash)
        auth_root = matched_anc
        auth_root_hash = saved_root_hash or match_root_hash
        eff_root, eff_root_hash = _pick_child_effective_root(cand_ws)
      else:
        auth_root = cand_ws
        auth_root_hash = cand_ws_hash
        if matched_anc:
          owner_event = True
          eff_root = canon_saved_eff_root or saved_eff_root
          eff_root_hash = (
              state_mod.path_hash(canon_saved_eff_root)
              if canon_saved_eff_root
              else resolved_saved_eff_root_hash
          )
          eff_root_cmp = canon_saved_eff_root or saved_eff_root
          child_roots_chk = (
              (saved_eff_root,)
              if (saved_eff_root and eff_root_cmp != cand_ws)
              else ()
          )
          child_hashes_chk = (
              (saved_eff_root_hash,)
              if (saved_eff_root_hash and saved_eff_root_hash != cand_ws_hash)
              else ()
          )
          if child_roots_chk or child_hashes_chk:
            cfg = _apply_saved_roots_policy(
                cfg,
                roots_to_check=child_roots_chk,
                hashes_to_check=child_hashes_chk,
            )
        else:
          eff_root = ""
          eff_root_hash = ""
        cfg = _recheck_child_roots(cfg, cand_ws)
      st["workspace_root"] = auth_root
      st["workspace_root_hash"] = auth_root_hash
      st["effective_workspace_root"] = eff_root
      st["effective_workspace_root_hash"] = eff_root_hash
      if cfg.config_path:
        st["config_path"] = cfg.config_path[:1024]
      st["privacy_mode"] = cfg.privacy_mode
      st["dry_run"] = bool(cfg.dry_run)
      st["owner_destination_key"] = config_mod.destination_key(cfg)
      owner_dest_verified = True
      sweeper_workspace_hash = eff_root_hash or auth_root_hash
    elif cwd_clean:
      cand_cwd = _canonical_workspace_path(cwd_clean, env=env_map)
      cand_cwd_hash = state_mod.path_hash(cand_cwd)
      matched_anc = (
          _find_matching_ancestor(cand_cwd, match_root_hash, state_mod.path_hash)
          if match_root_hash
          else ""
      )
      if matched_anc:
        owner_event = matched_anc == cand_cwd
        eff_root = canon_saved_eff_root or saved_eff_root
        eff_root_hash = (
            state_mod.path_hash(canon_saved_eff_root)
            if canon_saved_eff_root
            else resolved_saved_eff_root_hash
        )
        if matched_anc != cand_cwd:
          owner_cfg = config_mod.resolve_config(
              workspace_paths=[matched_anc],
              cwd=cwd,
              env=env_map,
              config_path=eff_cfg_path,
          )
          if _policy_unreadable(owner_cfg):
            refusal_hits.append(True)
          _note_readable_limits(owner_cfg)
          child_event = True
          cfg = _merge_child_with_owner_policy(
              cfg, owner_cfg, has_workspace_policy=has_workspace_policy, env=env_map
          )
          eff_root, eff_root_hash = _pick_child_effective_root(cand_cwd)
        eff_root_cmp = canon_saved_eff_root or saved_eff_root
        child_roots_chk = (
            (saved_eff_root,)
            if (saved_eff_root and eff_root_cmp != cand_cwd)
            else ()
        )
        child_hashes_chk = (
            (saved_eff_root_hash,)
            if (saved_eff_root_hash and saved_eff_root_hash != cand_cwd_hash)
            else ()
        )
        if child_roots_chk or child_hashes_chk:
          cfg = _apply_saved_roots_policy(
              cfg,
              roots_to_check=child_roots_chk,
              hashes_to_check=child_hashes_chk,
          )
        if child_event:
          _remember_child(cand_cwd, matched_anc, _policy_unreadable(own_cfg))
        cfg = _recheck_child_roots(
            cfg, matched_anc, skip_hash=cand_cwd_hash if child_event else ""
        )
        st["workspace_root"] = matched_anc
        st["workspace_root_hash"] = saved_root_hash or match_root_hash
        st["effective_workspace_root"] = eff_root
        st["effective_workspace_root_hash"] = eff_root_hash
        if cfg.config_path:
          st["config_path"] = cfg.config_path[:1024]
        st["privacy_mode"] = cfg.privacy_mode
        st["dry_run"] = bool(cfg.dry_run)
        st["owner_destination_key"] = config_mod.destination_key(cfg)
        owner_dest_verified = True
        sweeper_workspace_hash = eff_root_hash or saved_root_hash or match_root_hash
      elif not saved_root_hash and not saved_root:
        proj_owner = (
            _canonical_workspace_path(matched_proj_prefix, env=env_map)
            if has_project_policy
            else ""
        )
        if proj_owner:
          auth_root = proj_owner
          auth_root_hash = state_mod.path_hash(proj_owner)
          if cand_cwd != proj_owner:
            eff_root = cand_cwd
            eff_root_hash = cand_cwd_hash
          else:
            eff_root = ""
            eff_root_hash = ""
        else:
          auth_root = cand_cwd
          auth_root_hash = cand_cwd_hash
          eff_root = ""
          eff_root_hash = ""
        if eff_root:
          _remember_child(eff_root, auth_root, _policy_unreadable(own_cfg))
        cfg = _recheck_child_roots(cfg, auth_root, skip_hash=eff_root_hash)
        st["workspace_root"] = auth_root
        st["workspace_root_hash"] = auth_root_hash
        st["effective_workspace_root"] = eff_root
        st["effective_workspace_root_hash"] = eff_root_hash
        if cfg.config_path:
          st["config_path"] = cfg.config_path[:1024]
        st["privacy_mode"] = cfg.privacy_mode
        st["dry_run"] = bool(cfg.dry_run)
        st["owner_destination_key"] = config_mod.destination_key(cfg)
        owner_dest_verified = True
        sweeper_workspace_hash = eff_root_hash or auth_root_hash
      else:
        # Unrelated or unowned bare cwd: never overwrite saved owner root or
        # widen a saved metadata_only / dry_run restriction.
        saved_meta_hit: list[bool] = []
        owner_ver_list: list[bool] = []
        owner_found = []
        cfg = _apply_saved_roots_policy(
            cfg,
            meta_flag_out=saved_meta_hit,
            adopt_owner_destination=True,
            owner_verified_out=owner_ver_list,
            owner_path_out=owner_found,
        )
        cfg = _recheck_child_roots(
            cfg, owner_found[0] if owner_found else "",
            meta_flag_out=saved_meta_hit,
        )
        owner_dest_verified = bool(owner_ver_list)
        if cfg.config_path and not st.get("config_path"):
          st["config_path"] = cfg.config_path[:1024]
        if stored_dry_run and not cfg.dry_run:
          cfg = dataclasses.replace(cfg, dry_run=True)
        if cfg.privacy_mode == "metadata_only" and (
            saved_root or not saved_root_hash or bool(saved_meta_hit)
        ):
          st["privacy_mode"] = "metadata_only"
        if cfg.dry_run:
          st["dry_run"] = True
        sweeper_workspace_hash = (
            resolved_saved_eff_root_hash
            or saved_root_hash
            or match_root_hash
        )
    else:
      # Neither workspacePaths nor cwd: re-check saved owner + child workspace
      # roots (and hashed project identities) on disk so tightened
      # privacy/dry_run/opt-out take effect immediately.
      saved_meta_hit = []
      owner_ver_list = []
      owner_found = []
      cfg = _apply_saved_roots_policy(
          cfg,
          meta_flag_out=saved_meta_hit,
          adopt_owner_destination=True,
          owner_verified_out=owner_ver_list,
          owner_path_out=owner_found,
      )
      cfg = _recheck_child_roots(
          cfg, owner_found[0] if owner_found else "",
          meta_flag_out=saved_meta_hit,
      )
      owner_dest_verified = bool(owner_ver_list)
      if cfg.config_path and not st.get("config_path"):
        st["config_path"] = cfg.config_path[:1024]
      if stored_dry_run and not cfg.dry_run:
        cfg = dataclasses.replace(cfg, dry_run=True)
      if cfg.privacy_mode == "metadata_only" and (
          saved_root or not saved_root_hash or bool(saved_meta_hit)
      ):
        st["privacy_mode"] = "metadata_only"
      if cfg.dry_run:
        st["dry_run"] = True
      sweeper_workspace_hash = (
          resolved_saved_eff_root_hash
          or saved_root_hash
          or match_root_hash
      )
    st["child_workspace_roots"] = [dict(e) for e in child_roots]
    # One-way privacy & active-turn dry_run ratchets: once restricted to
    # metadata_only, never widen back to full; once dry_run is active on a
    # conversation (other than an explicit idle SessionStart transition), never
    # widen back to live uploads mid-conversation.
    if stored_pm == "metadata_only" and cfg.privacy_mode != "metadata_only":
      cfg = dataclasses.replace(cfg, privacy_mode="metadata_only")
      st["privacy_mode"] = "metadata_only"
    # Whether the dry run ends with this event. A reply that it kept is then
    # no live answer, but only where the state is kept so: an event that
    # sends nothing may keep it on (see below and _keep_policy_while_held).
    ends_dry_run = False
    if (
        stored_dry_run
        and not cfg.dry_run
        and (
            event_name != "SessionStart"
            or st.get("held_steps") is True
            or bool(st.get("turn_active", False))
            or bool(st.get("turn_preseeded", False))
            or bool(st.get("stop_retry_replies"))
            or bool(st.get("deferred_turns"))
            or not has_explicit_ws_paths
        )
    ):
      cfg = dataclasses.replace(cfg, dry_run=True)
      st["dry_run"] = True
    elif stored_dry_run and not cfg.dry_run:
      ends_dry_run = True
    if skip_own_policy or (not cfg.enabled and refusal_hits):
      # This event sends nothing: its own policy is off, or a policy that cannot
      # be read, or a child it cannot find to check, blocks it. The steps it ran
      # stay in the transcript for a later event, which must still apply the
      # limits that held here. So only the child workspaces are kept, each
      # marked to wait for a later event to check its policy again, with the
      # restrictions of the policies that could be read, and those of a child
      # that can no longer be checked. So does an event in the owner workspace
      # whose own policy cannot be read: the steps a child it read left wait
      # as well, and its limits may be lifted by then. It keeps the children
      # it found too, as a state saved before they were listed names them
      # nowhere else. What a policy that cannot be read fails closed to is not
      # a policy and is never kept: it would hold after the file is fixed. An
      # opt-out is kept as metadata_only; a global config that cannot be read
      # is not an opt-out. While the conversation is restricted, held_steps
      # keeps dry_run on until a later event has read these steps. An event
      # that opted out anywhere but in a child leaves the state as it was: its
      # turn is held instead, and never sent.
      blocked_eff_root = (
          st.get("effective_workspace_root"),
          st.get("effective_workspace_root_hash"),
      )
      blocked_children = [
          {**e, "p": True} for e in st.get("child_workspace_roots") or []
      ]
      for key, value in policy_before.items():
        if value is _UNSET:
          st.pop(key, None)
        else:
          st[key] = value
      keep_changes = False
      if skip_own_policy and not child_event:
        if not (owner_event and _policy_unreadable(own_cfg)):
          if not _hold_traced_turn():
            _hold_in_state()
          return response, []
      elif child_event and blocked_eff_root != (
          st.get("effective_workspace_root"),
          st.get("effective_workspace_root_hash"),
      ):
        st["effective_workspace_root"] = blocked_eff_root[0]
        st["effective_workspace_root_hash"] = blocked_eff_root[1]
        keep_changes = True
      limits = readable_limits | child_fail_closed
      if _join_held_turn():
        limits.discard("opted_out")
      if blocked_children != (st.get("child_workspace_roots") or []):
        st["child_workspace_roots"] = blocked_children
        keep_changes = True
      if stored_pm != "metadata_only" and (
          "metadata_only" in limits or "opted_out" in limits
      ):
        st["privacy_mode"] = "metadata_only"
        keep_changes = True
      if not stored_dry_run and "dry_run" in limits:
        st["dry_run"] = True
        keep_changes = True
      if st.get("held_steps") is not True and (
          st.get("dry_run") is True or st.get("privacy_mode") == "metadata_only"
      ):
        st["held_steps"] = True
        keep_changes = True
      if st.get("held_steps") is True and _hold_unread_transcripts(
          st, transcript_path, state_mod=state_mod
      ):
        # Each transcript steps may be left in unread keeps the limits until
        # it is read to its end.
        keep_changes = True
      # The steps of this turn keep them for good, also those it writes late
      # and those read again; one a policy that cannot be read blocked sends
      # no text (see state.limit_turn). A Stop runs no step, but what its turn
      # wrote may be unread by then, or written late. So may that of a turn a
      # SessionStart finds still open; with none open, it limits none.
      limit_dry_run = bool(st.get("held_steps") is True and st.get("dry_run") is True)
      limit_text = bool(refusal_hits or _policy_unreadable(own_cfg)) and (
          event_name != "SessionStart" or st.get("turn_active") is True
      )
      if (
          owner_event
          and limit_text
          and getattr(own_cfg, "global_refused", False)
          and not (keep_changes or limit_dry_run or st.get("limited_turn"))
          and st.get("privacy_mode") != "metadata_only"
          and (
              _read_held_marker(uncovered_only=True)[0]
              or _record_blocked_transcript(
                  None, last_read=str(st.get("transcript_path_hash") or "")
              )
          )
      ):
        # An unreadable global config changes no state outside a child, so the
        # turn is dropped instead, as one in any other workspace is.
        return response, []
      if _limit_blocked_turn(st, limit_dry_run, limit_text):
        keep_changes = True
      if unshared_records:
        # What another directory keeps of a held turn cannot be shared (see
        # below), so the turn is held, and the tag this state keeps is left
        # as it is: the record it would write may not be read meanwhile.
        if (transcript_path or ran_steps) and not _mark_held():
          _hold_in_state()
      elif _record_blocked_transcript(st):
        keep_changes = True
      if keep_changes:
        state_mod.commit_locked_state(
            cfg.state_dir, conversation_id, st, unlink_replay=False, env=env_map
        )
      return response, []
    if "dry_run" in child_fail_closed:
      # Steps run in a child that can no longer be checked keep dry_run, as
      # those a blocked event left do, until each transcript they may be left
      # in unread is read.
      st["held_steps"] = True
      _hold_unread_transcripts(st, transcript_path, state_mod=state_mod)
      _limit_blocked_turn(st, True, False)
      if not unshared_records:
        # Else the turn is held below.
        _record_blocked_transcript(st)
    if not cfg.enabled and none_read and _join_held_turn():
      # The conversation opts out where another of its workspaces says so. That
      # is kept as metadata_only only for the steps left to send.
      if "metadata_only" not in readable_limits | child_fail_closed:
        if stored_pm:
          st["privacy_mode"] = stored_pm
        else:
          st.pop("privacy_mode", None)
      for entry in st["child_workspace_roots"]:
        entry["p"] = True
      _keep_policy_while_held()
      return response, []
    state_mod._drop_text_for_privacy_mode(st, cfg.privacy_mode, env=env_map)
    st.pop("_unexpanded_tilde_child_scrubbed", None)
    if st.pop("_unexpanded_tilde_root_scrubbed", False):
      scrubbed_unexpanded_root = True
    if scrubbed_unexpanded_root and cfg.enabled:
      cfg = dataclasses.replace(cfg, enabled=False)
    if not cfg.enabled:
      disabled_by_owner = True
      # Its steps wait for a later event, as those of a blocked one do.
      for entry in st.get("child_workspace_roots") or []:
        entry["p"] = True
      if not unshared_records:
        # Else the turn is held below.
        _record_blocked_transcript(st)
    if unshared_records:
      # What another directory keeps of a held turn could not be added to the
      # skip record every state reads, as when its lock was not free, so this
      # event cannot tell whether it is of that turn, and sends nothing. It
      # waits as an event of that turn does, once its own policy and that of
      # the child it runs in hold: the transcript it names and its execution
      # are held too, and the workspaces and limits it found are kept (see
      # _keep_policy_while_held). A later event adds what is left, and the
      # next turn start skips what is held. Where no directory takes the
      # mark, the state holds the turn instead (see _hold_turn_in).
      if (transcript_path or ran_steps) and not _mark_held():
        _hold_in_state()
      _keep_policy_while_held()
      return response, []
    held_marker_dir, held_marker_seen, held_marker_stamps = _read_held_marker()
    skip_record_dir, skip_record, skip_absorbed, skip_grown, skip_stamps = (
        _read_skip_record()
    )
    if disabled_by_owner:
      if held_marker_seen is not None:
        if not _mark_held():
          _hold_in_state()
        held_marker_seen = None
        held_marker_dir = ""
        held_marker_stamps = {}
    else:
      # The conversation ran steps no policy allowed, and nothing kept their
      # limits (see the start of this function). The events left of that turn
      # may carry its output inline, so none sends anything until the next turn
      # starts; a transcript one names is listed as well, and the workspaces and
      # limits it finds are kept (see _keep_policy_while_held). That start skips
      # what its transcript holds by then, and what is still written to it
      # before the request of its turn; the request it carries still goes out
      # (see _skip_held_turn). One whose transcript cannot be read yet leaves
      # the marker for the next. The start keeps the tag of what it skipped
      # (see _skip_record_tag): that of the marker, where no skip record adds
      # to it, so the events of its own turn send while that marker is kept,
      # as when the lock it is removed under could not be taken. A marker or
      # record written again since, as when a held event marked a transcript
      # meanwhile, or one with no tag, as one that cannot be read, waits for
      # the next turn start, which skips its transcript again. A marker that
      # lost track of a transcript keeps the conversation dry-run metadata_only
      # for good. A state of the conversation in another directory skipped
      # nothing, so the skip record a removed marker leaves holds it back the
      # same way until a turn starts there. A state that skipped the record
      # skipped as well a marker it holds all of, as one that could not be
      # removed (see state.read_skip_record_with_absorbed). A state that keeps
      # the tag of the record skipped what it held then, but not what a
      # transcript it lists grew to since, which holds the state back too,
      # unless it skipped that far, or read that far in the one it reads now
      # while that is still the same file. Only the path and prefix digest it
      # keeps tell that, so not under metadata_only (see _grown_past_skipped).
      waiting_for = _not_skipped(
          skip_record, held_marker_seen, skip_absorbed, skip_grown
      )
      if held_marker_seen is not None and held_marker_seen not in waiting_for:
        # Skipped already, but not removed yet. A skip record that does not
        # keep the tag of this state was written since, also when the marker
        # it took from another directory is gone, so it still holds this
        # state back: what was added may be of a later turn.
        held_marker_consumed = True
      elif skip_record is None and held_marker_seen is None:
        st.pop("held_marker_tag", None)

      def _held_told(
          waiting: list[Any], limits: Mapping[str, Any]
      ) -> list[tuple[Mapping[str, int], Mapping[str, int]]]:
        # The sizes the state, the held marker and the skip record keep of
        # the transcripts the turn held or limited named, each with when it
        # was told (see state.newest_held_sizes).
        return [
            (limits.get("z") or {}, state_mod.limited_turn_stamps(limits)),
            *(
                (
                    seen[3],
                    skip_stamps if seen is skip_record else held_marker_stamps,
                )
                for seen in waiting
            ),
        ]

      def _held_sizes(
          waiting: list[Any], limits: Mapping[str, Any]
      ) -> dict[str, int]:
        # How large each transcript was when the turn held or limited last
        # named it: of the sizes the state, the held marker and the skip
        # record keep, the one told last (see state.newest_held_sizes), as
        # one kept elsewhere, or before the turn held, may be older, and one
        # smaller than told before is another file.
        return state_mod.newest_held_sizes(*_held_told(waiting, limits))[0]

      def _held_requests(
          waiting: list[Any],
          limits: Mapping[str, Any],
          unsized: dict[str, int] | None = None,
      ) -> dict[str, str]:
        # By transcript, the request the turn held or limited was noted to
        # have yet to write (see state.note_held_request). One counts as
        # written only before the size _held_sizes takes, and only by a size
        # it counts told after the note (see state.newest_held_requests): a
        # retry of that turn is told by its request written before that.
        # ``unsized`` takes when one kept was noted by an event that told no
        # size, as it is looked for only from a size told after that.
        # Each is told with the turns that were asked it (see
        # state.held_turns).
        noters: dict[str, str] = {}
        turns: dict[str, str] = {}
        found = state_mod.newest_held_requests(
            (
                limits.get("z") or {},
                state_mod.limited_turn_stamps(limits),
                state_mod.limited_turn_requests(limits, noters, True),
                state_mod.limited_turn_noted(limits),
                noters,
            ),
            *(
                told
                for seen_dir in {held_marker_dir, skip_record_dir}
                if seen_dir and waiting
                for told in state_mod.read_held_requests_with_stamps(
                    seen_dir, conversation_id, env=env_map
                )
            ),
            *_told_in_state(),
            written=_request_written,
            sized=_held_told(waiting, limits),
            noted_out=unsized,
            asks_out=turns,
        )
        return state_mod._encode_requests(found, turns)

      def _end_limited_turn() -> None:
        # The late events of that turn send nothing from then on (see
        # state.execution_hash).
        ended = st.pop("limited_turn", None)
        if isinstance(ended, dict) and ended.get("e"):
          st["blocked_execution_hashes"] = state_mod.merge_execution_hashes(
              st.get("blocked_execution_hashes"), ended["e"]
          )

      def _of_held_turn(waiting: list[Any], limits: Mapping[str, Any]) -> bool:
        # Whether the turn this event would start is the one held or limited:
        # a late call or a retry of it, in an execution it ran in, or, with no
        # invocationNum, one whose request is written by the time that turn
        # last named the transcript, or may be the one it was noted to have
        # yet to write (see state.note_held_request).
        if event_execution and (
            event_execution in (limits.get("e") or ())
            or any(
                event_execution
                in state_mod.read_held_executions(
                    held_dir, conversation_id, env=env_map
                )
                for held_dir in (_record_dirs() if waiting else ())
            )
        ):
          return True
        if start_num_known or not transcript_path:
          return False
        tx_hash = state_mod.path_hash(transcript_path)
        held_size = _held_sizes(waiting, limits).get(tx_hash, 0)
        if held_size > state_mod.transcript_size(transcript_path):
          # One that is smaller now is no longer the file that turn wrote to.
          held_size = 0
        if held_size and not _transcript_ends_with_request(
            transcript_path,
            str(turn_request_hash or ""),
            transcript_mod=transcript_mod,
            held_size=held_size,
        ):
          return True
        return state_mod.may_be_held_request(
            turn_request_hash, _held_requests(waiting, limits).get(tx_hash)
        )

      # The turn before ran steps under limits of its own (see
      # state.limit_turn). They hold until the next turn starts, unless the
      # conversation is under as strict ones itself.
      limited = st.get("limited_turn")
      limited = limited if isinstance(limited, dict) else {}
      limited_before = limited
      if (
          (turn_request_hash is not None or untold_start)
          and not transcript_path
          and (waiting_for or limited)
      ):
        # A turn that names no transcript would wait for good, as it reads
        # none (see _skip_held_turn). It starts in the one read last, for a
        # held turn only where a request was written there since that turn
        # told how large it was, as it may else be a retry of that one. With
        # no invocationNum, only where its own request is the last there.
        kept_path = str(st.get("transcript_path") or "")
        kept_size = _held_sizes(waiting_for, limited).get(read_last)
        if (
            kept_path
            and kept_size is not None
            and (
                not waiting_for
                or _request_written_since(
                    kept_path,
                    kept_size,
                    state_mod.transcript_size(kept_path),
                    "",
                    transcript_mod=transcript_mod,
                )
            )
        ):
          asked_last = _transcript_ends_with_request(
              kept_path, start_request_hash, transcript_mod=transcript_mod
          )
          if turn_request_hash is not None or asked_last:
            transcript_path = kept_path
            payload = {**payload, "transcriptPath": kept_path}
            turn_request_hash = start_request_hash
            start_request_written = asked_last
            untold_start = False
      if (
          turn_request_hash is not None
          and (waiting_for or limited)
          and _of_held_turn(waiting_for, limited)
      ):
        # A late call or a retry of that turn starts none: it would send what
        # the turn was asked, and let the later events of its execution
        # through. It is an event of that turn instead.
        turn_request_hash = None
      # From here on no policy holds or blocks this event, only a turn before.
      turn_waits = not cfg.dry_run
      if turn_request_hash is not None or untold_start:
        # Before what is noted of held turns is skipped (see below).
        start_asked, _after, start_size, _unsure = _asked_by_now()
      if (
          turn_request_hash is not None
          and not limited.get("d")
          and not cfg.dry_run
          and cfg.privacy_mode == "metadata_only"
      ):
        # No text of that turn goes out under metadata_only either.
        _end_limited_turn()
        limited = {}
      ends_limited = bool(
          limited and turn_request_hash is not None and not cfg.dry_run
      )
      restricted: bool | None = False
      if waiting_for or ends_limited:
        restricted = None
        if turn_request_hash is not None:
          known: dict[str, Any] = dict.fromkeys(limited.get("t") or ())
          for seen in waiting_for:
            known.update(dict.fromkeys(seen[0]))
          known_sizes, known_stamps = state_mod.newest_held_sizes(
              *_held_told(waiting_for, limited)
          )
          # When each request asked was noted by an event that told no size.
          unsized: dict[str, int] = {}
          asked = _held_requests(waiting_for, limited, unsized)
          lost = any(seen[1] for seen in waiting_for) or (
              ends_limited and st.get("held_transcript_hashes_overflowed") is True
          )
          held_skip_cursor = (
              int(st.get("transcript_inode") or 0),
              str(st.get("transcript_path_hash") or ""),
              int(st.get("transcript_offset") or 0),
          )
          cur_hash = (
              state_mod.path_hash(transcript_path) if transcript_path else ""
          )
          # Whether the request asked there was noted while no size was told,
          # and none was told since.
          untold = unsized.get(cur_hash, 0) > known_stamps.get(cur_hash, 0)
          if untold and state_mod.may_be_held_request(
              turn_request_hash, asked.get(cur_hash)
          ):
            # It may still be written, whatever the transcript holds by now:
            # the turn waits, as it does where nothing was written since a
            # size told (see _skip_unverified_transcript_prefix).
            restricted = None
          else:
            restricted = _skip_held_turn(
                st,
                transcript_path,
                list(known),
                lost,
                known_sizes,
                asked,
                turn_request_hash,
                # One that lost track of a transcript drops what a digest is
                # kept for.
                skip_digest=(
                    cfg.privacy_mode == "metadata_only"
                    or st.get("privacy_mode") == "metadata_only"
                    or lost
                ),
                state_mod=state_mod,
                transcript_mod=transcript_mod,
            )
      if waiting_for and restricted is None:
        if limited_before:
          st["limited_turn"] = limited_before
        settled = _settle_limited_turn()
        _hold_while_waiting(
            waiting_for, held_marker_seen, skip_record_dir, skip_record
        )
        _keep_policy_while_held(settled)
        return response, []
      if waiting_for:
        # The skip record takes the tag this state keeps.
        held_tag = _skip_record_tag(
            skip_record, held_marker_seen, state_mod=state_mod
        )
        st["held_marker_tag"] = held_tag
        # A marker the record holds all of goes with the one read, as it would
        # tell of the turn again (see _remove_skipped_marker).
        held_marker_consumed = held_marker_seen is not None or bool(
            shared_markers
        )
        # The late events of the turns skipped send nothing from then on.
        st["blocked_execution_hashes"] = state_mod.merge_execution_hashes(
            st.get("blocked_execution_hashes"),
            *(
                state_mod.read_held_executions(
                    held_dir, conversation_id, env=env_map
                )
                for held_dir in _record_dirs()
            ),
        )
      if restricted is not None and (waiting_for or ends_limited):
        _end_limited_turn()
        limited = {}
        if restricted:
          cfg = dataclasses.replace(
              cfg, dry_run=True, privacy_mode="metadata_only"
          )
          state_mod._drop_text_for_privacy_mode(
              st, "metadata_only", env=env_map
          )
      if limited:
        if transcript_path:
          # Also the limits a blocked event that named none kept hold for it.
          state_mod.limit_turn(
              st,
              state_mod.path_hash(transcript_path),
              # The request of the next turn may be written by then.
              0
              if event_name == "SessionStart"
              else state_mod.transcript_size(transcript_path),
              request_hash=_unwritten_request(),
              ran_steps=ran_steps,
              execution=held_execution,
              request_written=_request_written,
              current_size=event_name != "SessionStart",
              read_to=_read_to(transcript_path),
          )
        if limited.get("d"):
          cfg = dataclasses.replace(cfg, dry_run=True)
        elif not cfg.dry_run and cfg.privacy_mode != "metadata_only":
          # Only this turn goes out without its text, so the conversation
          # keeps its own mode (see below).
          conversation_privacy_mode = cfg.privacy_mode
          cfg = dataclasses.replace(cfg, privacy_mode="metadata_only")
          state_mod._drop_reply_text(st)
    if ends_dry_run:
      # The dry run ends here. A reply that it kept is no live answer.
      _clear_reply_text(st)
    emitted_steps: set[int] = {
        int(x) for x in st.get("emitted_steps", []) if isinstance(x, int)
    }
    emitted_planner_steps: set[int] = {
        int(x) for x in st.get("emitted_planner_steps", []) if isinstance(x, int)
    }
    awaiting_emitted_steps: set[int] = {
        int(x)
        for x in st.get("awaiting_emitted_steps", [])
        if isinstance(x, int) and not isinstance(x, bool) and x >= 0
    }
    pending_hook_user_hashes: list[str] = [
        str(x)
        for x in st.get("pending_hook_user_hashes", [])
        if isinstance(x, str) and x
    ]
    pending_hook_turns: list[dict[str, Any]] = [
        dict(x)
        for x in st.get("pending_hook_turns", [])
        if isinstance(x, Mapping) and isinstance(x.get("h"), str)
    ]
    transcript_emitted_user_hashes: list[str] = [
        str(x)
        for x in st.get("transcript_emitted_user_hashes", [])
        if isinstance(x, str)
    ]
    prior_tx_user_hashes: list[str] = [
        str(x)
        for x in st.get("prior_tx_user_hashes", [])
        if state_mod._is_hex_hash(x)
    ]
    prior_tx_exec_fps: list[str] = [
        str(x)
        for x in st.get("prior_tx_exec_fps", [])
        if state_mod._is_hex_hash(x)
    ]

    def _record_prior_turn_identity(
        user_hash: str = "",
        exec_id: str = "",
        *,
        extra_user_hashes: Iterable[str] = (),
        extra_exec_fps: Iterable[str] = (),
    ) -> None:
      for raw_uh in (user_hash, *extra_user_hashes):
        uh = str(raw_uh or "")
        if state_mod._is_hex_hash(uh):
          if uh in prior_tx_user_hashes:
            prior_tx_user_hashes.remove(uh)
          prior_tx_user_hashes.append(uh)
      del prior_tx_user_hashes[:-32]
      fp_candidates: list[str] = list(extra_exec_fps)
      ex = str(exec_id or "")
      if ex:
        fp_candidates.append(hashlib.sha256(ex.encode("utf-8")).hexdigest()[:12])
      for raw_fp in fp_candidates:
        fp_s = str(raw_fp or "")
        if state_mod._is_hex_hash(fp_s):
          if fp_s in prior_tx_exec_fps:
            prior_tx_exec_fps.remove(fp_s)
          prior_tx_exec_fps.append(fp_s)
      del prior_tx_exec_fps[:-32]

    def _snapshot_prior_turn_identity(
        *,
        extra_exec_id: str = "",
        completed_steps: Iterable[Mapping[str, Any]] = (),
    ) -> None:
      prev_lst = st.get("last_stopped_turn")
      prev_lst_uh = (
          str(prev_lst.get("uh") or "")
          if isinstance(prev_lst, Mapping)
          else ""
      )
      prev_lst_x = (
          str(prev_lst.get("x") or "")
          if isinstance(prev_lst, Mapping)
          else ""
      )
      steps_list = list(completed_steps)
      step_uhs: list[str] = []
      if steps_list and any(
          str(s.get("type") or "").upper() == "PLANNER_RESPONSE"
          for s in steps_list
      ):
        for s in steps_list:
          if str(s.get("type") or "").upper() == "USER_INPUT":
            txt = s.get("content")
            if isinstance(txt, str) and txt.strip():
              step_uhs.append(transcript_mod.user_input_hash(txt))
      extra_fps: list[str] = [prev_lst_x]
      for raw_ex in (extra_exec_id, str(st.get("turn_execution_id") or "")):
        if raw_ex:
          extra_fps.append(hashlib.sha256(raw_ex.encode("utf-8")).hexdigest()[:12])
      for m_val in (
          *step_tool_meta.values(),
          *(
              q_m
              for q_list in step_tool_meta_queue.values()
              if isinstance(q_list, list)
              for q_m in q_list
          ),
      ):
        if isinstance(m_val, Mapping):
          m_efp = str(m_val.get("exec_fp") or "")
          if len(m_efp) >= 12:
            extra_fps.append(m_efp[:12])
      for fb_item in recent_fallbacks:
        if isinstance(fb_item, Mapping) and fb_item.get("x"):
          extra_fps.append(str(fb_item.get("x") or ""))
      for c_item in last_turn_completed_calls:
        if isinstance(c_item, Mapping) and c_item.get("x"):
          extra_fps.append(str(c_item.get("x") or ""))
      fb_uhs = [
          str(fb_item.get("uh") or "")
          for fb_item in recent_fallbacks
          if isinstance(fb_item, Mapping) and fb_item.get("uh")
      ]
      call_uhs = [
          str(c_item.get("uh") or "")
          for c_item in last_turn_completed_calls
          if isinstance(c_item, Mapping) and c_item.get("uh")
      ]
      _record_prior_turn_identity(
          str(st.get("turn_user_hash") or ""),
          extra_user_hashes=(
              *transcript_emitted_user_hashes,
              prev_lst_uh,
              *step_uhs,
              *fb_uhs,
              *call_uhs,
          ),
          extra_exec_fps=extra_fps,
      )

    def _err_call_floor_cap(
        cur_inv_id: str, incoming_call_num: int | None = None
    ) -> int | None:
      base_cap = _current_call_floor_cap(st, incoming_call_num)
      fb_pending = {
          int(r["c"])
          for r in recent_fallbacks
          if isinstance(r, Mapping)
          and str(r.get("i") or "") == cur_inv_id
          and isinstance(r.get("c"), int)
          and not isinstance(r.get("c"), bool)
          and r["c"] in pending_llm_call_indices
      }
      if fb_pending:
        min_fb = min(fb_pending)
        return min(base_cap, min_fb) if base_cap is not None else min_fb
      if (
          incoming_call_num is None or incoming_call_num <= 0
      ) and pending_llm_call_indices:
        min_p = min(pending_llm_call_indices)
        return min(base_cap, min_p) if base_cap is not None else min_p
      return base_cap

    def _clear_per_file_step_tracking(cur_inv_id: str) -> None:
      """Clears per-file step tracking on a mid-turn cross-file switch
      (`tx1 -> tx2`) while preserving turn-level call indices and counts."""
      emitted_steps.clear()
      emitted_tool_steps.clear()
      emitted_tool_spans.clear()
      reconciled_tool_spans.clear()
      emitted_tool_sigs.clear()
      unhooked_tool_steps.clear()
      emitted_planner_steps.clear()
      step_tool_meta.clear()
      step_tool_meta_queue.clear()
      planner_tool_calls.clear()
      used_planner_slots.clear()
      explicit_used_planner_slots.clear()
      pending_planner_tool_names.clear()
      emitted_planner_step_calls.clear()
      emitted_planner_step_records.clear()
      for rec in last_turn_completed_calls:
        if isinstance(rec, dict) and (
            not str(rec.get("i") or "")
            or str(rec.get("i") or "") == cur_inv_id
        ):
          rec.pop("p", None)

    def _reconcile_active_cursor_reset_steps(
        steps_list: list[dict[str, Any]],
        cur_inv_id: str,
        *,
        active_call_num: int | None = None,
        active_is_pre_inv: bool = False,
    ) -> list[dict[str, int | None]]:
      """Reconciles previously emitted PLANNER_RESPONSE steps across an
      in-place active cursor reset (`_active_cursor_reset`) so unchanged steps
      under full/redacted modes skip re-emission, while modified, truncated, or
      metadata_only steps (where byte-length + telemetry cannot prove unchanged
      content) reclaim their original call_index without stealing later pending
      call indices.

      Returns the unchanged `matched_meta` list so callers merge it with newly
      emitted planner metadata in transcript step_index order and advance
      `turn_emitted_tx_count` once compositionally.
      """
      tx_pool: list[dict[str, Any]] = []
      seen_pool_ps: set[int] = set()
      for k_p, rec in emitted_planner_step_records.items():
        if isinstance(k_p, bool) or not isinstance(k_p, (int, str)):
          continue
        if not isinstance(rec, Mapping):
          continue
        try:
          rec_p = int(k_p)
        except (TypeError, ValueError):
          continue
        if rec_p < 0 or rec_p in seen_pool_ps:
          continue
        seen_pool_ps.add(rec_p)
        pool_item = dict(rec)
        pool_item["p"] = rec_p
        tx_pool.append(pool_item)
      for rec in last_turn_completed_calls:
        if (
            isinstance(rec, Mapping)
            and (
                not str(rec.get("i") or "")
                or str(rec.get("i") or "") == cur_inv_id
            )
            and isinstance(rec.get("p"), int)
            and not isinstance(rec.get("p"), bool)
            and rec["p"] >= 0
            and rec["p"] not in seen_pool_ps
        ):
          seen_pool_ps.add(rec["p"])
          tx_pool.append(dict(rec))
      if not tx_pool and not emitted_planner_step_calls:
        return []
      matched_meta: list[dict[str, int | None]] = []
      seen_planner_steps: set[int] = set()
      reclaimed_exact_calls: set[int] = set()
      prior_planner_floor = 0
      max_present_step = -1
      raw_eff_active_call = (
          active_call_num
          if active_call_num is not None
          else st.get("current_call_index")
      )
      eff_active_call = (
          raw_eff_active_call
          if (
              isinstance(raw_eff_active_call, int)
              and not isinstance(raw_eff_active_call, bool)
              and raw_eff_active_call >= 0
          )
          else None
      )

      def _bound_later_calls(step_idx: int) -> None:
        calls_to_bound = list(pending_llm_call_indices)
        if (
            eff_active_call is not None
            and eff_active_call not in calls_to_bound
            and eff_active_call not in emitted_planner_call_indices
            and (active_is_pre_inv or eff_active_call >= prior_planner_floor)
        ):
          calls_to_bound.append(eff_active_call)
        for pend_c in calls_to_bound:
          if pend_c not in reclaimed_exact_calls:
            _record_llm_call_bound(
                llm_call_bounds, pend_c, min_step=step_idx + 1
            )

      for s_item in steps_list:
        s_any_idx = state_mod._sanitize_step_index(s_item.get("step_index"))
        if s_any_idx is not None and s_any_idx > max_present_step:
          max_present_step = s_any_idx
        if str(s_item.get("type") or "").upper() != "PLANNER_RESPONSE":
          continue
        if s_any_idx is None:
          continue
        s_idx = s_any_idx
        seen_planner_steps.add(s_idx)
        s_full, _ = _content_sigs(
            str(s_item.get("content") or ""),
            str(s_item.get("thinking") or ""),
            privacy_mode=cfg.privacy_mode,
            sanitize_mod=state_mod.sanitize_mod,
        )
        s_tel = _extract_call_telemetry(s_item, fallback_model=model_name)
        hit_pos: int | None = None
        if cfg.privacy_mode != "metadata_only":
          for pos, rec in enumerate(tx_pool):
            if rec.get("p") != s_idx:
              continue
            rec_f = str(rec.get("f") or "")
            if not rec_f or rec_f.startswith("bytes:") or rec_f != s_full:
              continue
            if not _telemetry_compatible(rec, s_tel):
              continue
            hit_pos = pos
            break
        if hit_pos is not None:
          rec_hit = tx_pool.pop(hit_pos)
          emitted_steps.add(s_idx)
          emitted_planner_steps.add(s_idx)
          rec_c = rec_hit.get("c")
          if isinstance(rec_c, int) and not isinstance(rec_c, bool) and rec_c >= 0:
            emitted_planner_call_indices.add(rec_c)
            emitted_planner_step_calls[str(s_idx)] = rec_c
            prior_planner_floor = max(prior_planner_floor, rec_c + 1)
            matched_meta.append({"step_index": s_idx, "call_index": rec_c, "is_error": False})
          else:
            prior_planner_floor += 1
            matched_meta.append({"step_index": s_idx, "call_index": None, "is_error": False})
          _bound_later_calls(s_idx)
        else:
          old_c = emitted_planner_step_calls.pop(str(s_idx), None)
          had_prior_step_rec = old_c is not None
          if not (
              isinstance(old_c, int)
              and not isinstance(old_c, bool)
              and old_c >= 0
          ):
            for rec in tx_pool:
              if rec.get("p") == s_idx:
                had_prior_step_rec = True
                cand_old_c = rec.get("c")
                if (
                    isinstance(cand_old_c, int)
                    and not isinstance(cand_old_c, bool)
                    and cand_old_c >= 0
                ):
                  old_c = cand_old_c
                  break
          tx_pool[:] = [rec for rec in tx_pool if rec.get("p") != s_idx]
          emitted_planner_step_records.pop(str(s_idx), None)
          last_turn_completed_calls[:] = [
              rec
              for rec in last_turn_completed_calls
              if not (
                  isinstance(rec, Mapping)
                  and (
                      not str(rec.get("i") or "")
                      or str(rec.get("i") or "") == cur_inv_id
                  )
                  and rec.get("p") == s_idx
              )
          ]
          if (
              isinstance(old_c, int)
              and not isinstance(old_c, bool)
              and old_c >= 0
          ):
            prior_planner_floor = max(prior_planner_floor, old_c + 1)
            reclaimed_exact_calls.add(old_c)
            emitted_planner_call_indices.discard(old_c)
            if old_c not in pending_llm_call_indices:
              pending_llm_call_indices.append(old_c)
              pending_llm_call_indices.sort()
            _record_llm_call_bound(llm_call_bounds, old_c, exact_step=s_idx)
          elif had_prior_step_rec:
            prior_planner_floor += 1
            _bound_later_calls(s_idx)
      trunc_ps: set[int] = set()
      trunc_old_cs: set[int] = set()
      for k_step in list(emitted_planner_step_calls.keys()):
        try:
          k_int = int(k_step)
        except ValueError:
          continue
        if k_int not in seen_planner_steps:
          trunc_ps.add(k_int)
          c_val = emitted_planner_step_calls.pop(k_step, None)
          if isinstance(c_val, int) and not isinstance(c_val, bool) and c_val >= 0:
            trunc_old_cs.add(c_val)
      for rec in tx_pool:
        rec_p = rec.get("p")
        if (
            isinstance(rec_p, int)
            and not isinstance(rec_p, bool)
            and rec_p not in seen_planner_steps
        ):
          trunc_ps.add(rec_p)
          rec_c = rec.get("c")
          if isinstance(rec_c, int) and not isinstance(rec_c, bool) and rec_c >= 0:
            trunc_old_cs.add(rec_c)
      if trunc_ps:
        for tp in trunc_ps:
          emitted_planner_step_records.pop(str(tp), None)
        last_turn_completed_calls[:] = [
            rec
            for rec in last_turn_completed_calls
            if not (
                isinstance(rec, Mapping)
                and (
                    not str(rec.get("i") or "")
                    or str(rec.get("i") or "") == cur_inv_id
                )
                and rec.get("p") in trunc_ps
            )
        ]
      if trunc_old_cs:
        next_min_step = max(0, max_present_step + 1)
        for old_c in sorted(trunc_old_cs):
          emitted_planner_call_indices.discard(old_c)
          if old_c not in pending_llm_call_indices:
            pending_llm_call_indices.append(old_c)
          b_entry = llm_call_bounds.get(str(old_c))
          if isinstance(b_entry, dict):
            b_entry.pop("exact", None)
            b_entry.pop("min", None)
        pending_llm_call_indices.sort()
        min_trunc_c = min(trunc_old_cs)
        for earlier_c in pending_llm_call_indices:
          if earlier_c >= min_trunc_c:
            break
          b_prev = llm_call_bounds.get(str(earlier_c))
          prev_min = (
              b_prev.get("min")
              if isinstance(b_prev, Mapping)
              and isinstance(b_prev.get("min"), int)
              and not isinstance(b_prev.get("min"), bool)
              else None
          )
          if prev_min is not None and prev_min >= next_min_step:
            next_min_step = prev_min + 1
        calls_for_trunc_bounds = list(pending_llm_call_indices)
        if (
            eff_active_call is not None
            and eff_active_call not in calls_for_trunc_bounds
            and eff_active_call not in emitted_planner_call_indices
            and (active_is_pre_inv or eff_active_call >= prior_planner_floor)
        ):
          calls_for_trunc_bounds.append(eff_active_call)
          calls_for_trunc_bounds.sort()
        offset_slot = 0
        for pend_c in calls_for_trunc_bounds:
          if pend_c < min_trunc_c:
            continue
          _record_llm_call_bound(
              llm_call_bounds, pend_c, min_step=next_min_step + offset_slot
          )
          offset_slot += 1
      return matched_meta

    def _filter_already_emitted_prior_steps(
        candidate_steps: list[dict[str, Any]],
        p_inv: str,
        prev_stopped: Mapping[str, Any] | None = None,
        *,
        extra_completed_calls: list[dict[str, Any]] | None = None,
    ) -> list[dict[str, Any]]:
      """Deduplicates candidate prior-turn planner steps against unconsumed hook fallbacks for `p_inv`.

      Counts unique already-emitted transcript step indices (`rec_p in
      emitted_planner_steps`) and persisted stopped-turn emitted call indices
      (including `LLM_ERROR` calls) to compute sequential call indices, retires
      both indexed (`c >= 0`) and unindexed (`c < 0`) fallbacks already paired
      with transcript steps, never double-counts across
      `last_turn_completed_calls` and `recent_fallbacks`, and retires Call 0's
      fallback on tool-calling steps while keeping their rows so tool_calls
      metadata is preserved.
      """
      paired_tx_calls: set[int] = set()
      if (
          isinstance(prev_stopped, Mapping)
          and str(prev_stopped.get("i") or "") == p_inv
      ):
        for ec in prev_stopped.get("ec") or ():
          if isinstance(ec, int) and not isinstance(ec, bool) and ec >= 0:
            paired_tx_calls.add(ec)
      if str(st.get("invocation_id") or "") == p_inv:
        paired_tx_calls.update(emitted_planner_call_indices)
      all_completed_calls: list[dict[str, Any]] = list(last_turn_completed_calls)
      if extra_completed_calls:
        for extra_rec in extra_completed_calls:
          if extra_rec not in all_completed_calls:
            all_completed_calls.append(extra_rec)
      paired_tx_steps: set[int] = set()
      paired_unindexed_tx: list[Mapping[str, Any]] = []
      for rec in all_completed_calls:
        if not isinstance(rec, Mapping):
          continue
        rec_p = rec.get("p")
        if not (
            isinstance(rec_p, int)
            and not isinstance(rec_p, bool)
            and rec_p in emitted_planner_steps
        ):
          continue
        rec_i = str(rec.get("i") or "")
        if rec_i and rec_i != p_inv:
          continue
        if rec_p in paired_tx_steps:
          continue
        paired_tx_steps.add(rec_p)
        rec_c = rec.get("c")
        if isinstance(rec_c, int) and not isinstance(rec_c, bool) and rec_c >= 0:
          paired_tx_calls.add(rec_c)
        else:
          paired_unindexed_tx.append(rec)
      prior_emitted_tx_count = len(paired_tx_steps)

      def _pop_matching_unindexed(
          pool_list: list[Mapping[str, Any]], candidate: Mapping[str, Any]
      ) -> bool:
        c_f = str(candidate.get("f") or "")
        c_o = str(candidate.get("o") or "")
        c_p = candidate.get("p")
        has_c_p = isinstance(c_p, int) and not isinstance(c_p, bool)
        for idx_u, u_rec in enumerate(pool_list):
          u_p = u_rec.get("p")
          has_u_p = isinstance(u_p, int) and not isinstance(u_p, bool)
          if has_c_p and has_u_p and c_p != u_p:
            continue
          if not _telemetry_compatible(u_rec, candidate):
            continue
          if (c_f and str(u_rec.get("f") or "") == c_f) or (
              c_o and str(u_rec.get("o") or "") == c_o
          ):
            pool_list.pop(idx_u)
            return True
        return False

      emitted_fb_pool: list[dict[str, Any]] = []
      seen_fb_calls: set[int] = set()
      seen_unindexed_fbs: list[Mapping[str, Any]] = []
      for prior_rec in all_completed_calls:
        if (
            not isinstance(prior_rec, Mapping)
            or str(prior_rec.get("i") or "") != p_inv
        ):
          continue
        rec_p = prior_rec.get("p")
        has_rec_p = isinstance(rec_p, int) and not isinstance(rec_p, bool)
        if has_rec_p and rec_p in emitted_planner_steps:
          continue
        rec_c = prior_rec.get("c")
        has_rec_c = (
            isinstance(rec_c, int)
            and not isinstance(rec_c, bool)
            and rec_c >= 0
        )
        if not has_rec_p:
          if has_rec_c:
            if rec_c in paired_tx_calls:
              continue
          elif _pop_matching_unindexed(paired_unindexed_tx, prior_rec):
            continue
        emitted_fb_pool.append(dict(prior_rec))
        if has_rec_c:
          seen_fb_calls.add(rec_c)
        else:
          seen_unindexed_fbs.append(prior_rec)
      for prior_rec in recent_fallbacks:
        if (
            not isinstance(prior_rec, Mapping)
            or str(prior_rec.get("i") or "") != p_inv
        ):
          continue
        rec_p = prior_rec.get("p")
        has_rec_p = isinstance(rec_p, int) and not isinstance(rec_p, bool)
        if has_rec_p and rec_p in emitted_planner_steps:
          continue
        rec_c = prior_rec.get("c")
        has_rec_c = (
            isinstance(rec_c, int)
            and not isinstance(rec_c, bool)
            and rec_c >= 0
        )
        if has_rec_c:
          if rec_c in paired_tx_calls or rec_c in seen_fb_calls:
            continue
        else:
          if _pop_matching_unindexed(seen_unindexed_fbs, prior_rec):
            continue
          if not has_rec_p and _pop_matching_unindexed(
              paired_unindexed_tx, prior_rec
          ):
            continue
        fb_pool_entry = dict(prior_rec)
        fb_pool_entry["_from_fb"] = True
        emitted_fb_pool.append(fb_pool_entry)
        if has_rec_c:
          seen_fb_calls.add(rec_c)
      steps_for_rows: list[dict[str, Any]] = []
      prev_stopped_et = (
          int(prev_stopped.get("et") or 0)
          if isinstance(prev_stopped, Mapping)
          and str(prev_stopped.get("i") or "") == p_inv
          and isinstance(prev_stopped.get("et"), int)
          and not isinstance(prev_stopped.get("et"), bool)
          and prev_stopped["et"] > 0
          else 0
      )
      next_prior_call_idx = max(
          prior_emitted_tx_count,
          prev_stopped_et,
          (max(paired_tx_calls) + 1) if paired_tx_calls else 0,
      )
      for p_step in candidate_steps:
        p_idx_s = state_mod._sanitize_step_index(p_step.get("step_index"))
        if str(p_step.get("type") or "").upper() == "PLANNER_RESPONSE" and (
            p_idx_s is None or p_idx_s not in emitted_planner_steps
        ):
          step_c = next_prior_call_idx
          next_prior_call_idx += 1
          has_tool_calls = bool(p_step.get("tool_calls"))
          if emitted_fb_pool:
            p_full, p_out = _content_sigs(
                str(p_step.get("content") or ""),
                str(p_step.get("thinking") or ""),
                privacy_mode=cfg.privacy_mode,
                sanitize_mod=state_mod.sanitize_mod,
            )
            p_tel = _extract_call_telemetry(p_step, fallback_model=model_name)
            matched_pool_pos: int | None = None
            for pool_pos, rec in enumerate(emitted_fb_pool):
              rec_p = rec.get("p")
              if (
                  p_idx_s is not None
                  and isinstance(rec_p, int)
                  and not isinstance(rec_p, bool)
                  and rec_p != p_idx_s
              ):
                continue
              rec_c = rec.get("c")
              if (
                  isinstance(rec_c, int)
                  and not isinstance(rec_c, bool)
                  and rec_c >= 0
                  and rec_c != step_c
              ):
                continue
              if not _telemetry_compatible(rec, p_tel):
                continue
              rec_f = str(rec.get("f") or "")
              fb_fp_match = False
              if rec.get("_from_fb") and p_full and not rec.get("x"):
                rec_p_str = (
                    str(rec_p)
                    if isinstance(rec_p, int) and not isinstance(rec_p, bool)
                    else (str(p_idx_s) if p_idx_s is not None else "")
                )
                cand_fps = {
                    hashlib.sha256(
                        f"||{p_full}".encode("utf-8", errors="replace")
                    ).hexdigest()[:12]
                }
                if rec_p_str:
                  cand_fps.add(
                      hashlib.sha256(
                          f"|{rec_p_str}|{p_full}".encode(
                              "utf-8", errors="replace"
                          )
                      ).hexdigest()[:12]
                  )
                fb_fp_match = rec_f in cand_fps
              if (
                  fb_fp_match
                  or (p_full and rec_f == p_full)
                  or (
                      not str(p_step.get("thinking") or "")
                      and p_out
                      and rec.get("o") == p_out
                  )
              ):
                matched_pool_pos = pool_pos
                break
            if matched_pool_pos is not None:
              matched_rec = emitted_fb_pool.pop(matched_pool_pos)
              rec_has_tc = (
                  isinstance(matched_rec.get("tc"), int)
                  and not isinstance(matched_rec.get("tc"), bool)
                  and matched_rec["tc"] > 0
              )
              if not has_tool_calls or (p_idx_s is None and rec_has_tc):
                if p_idx_s is not None:
                  emitted_steps.add(p_idx_s)
                  emitted_planner_steps.add(p_idx_s)
                continue
        steps_for_rows.append(p_step)
      return steps_for_rows

    def _split_and_emit_undrained_prior_steps(
        steps: list[dict[str, Any]],
        prev_stopped: Mapping[str, Any],
        *,
        cur_path_hash: str,
        split_if_no_user: bool = False,
        allow_missing_tx: bool = False,
        emitted_meta_out: list[dict[str, int | None]] | None = None,
        extra_completed_calls: list[dict[str, Any]] | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
      if not steps or not prev_stopped:
        return steps, 0
      prev_tx = str(prev_stopped.get("tx") or "")
      p_inv = str(prev_stopped.get("i") or "")
      p_trace = str(prev_stopped.get("t") or "")
      p_span = str(prev_stopped.get("s") or "")
      if (
          (not prev_tx and not allow_missing_tx)
          or (prev_tx and prev_tx != cur_path_hash)
          or not p_inv
          or not state_mod._is_hex_hash(p_trace)
          or not state_mod._is_hex_hash(p_span)
      ):
        return steps, 0
      first_u_pos = next(
          (
              idx
              for idx, step in enumerate(steps)
              if str(step.get("type") or "").upper() == "USER_INPUT"
          ),
          None,
      )
      if first_u_pos is None:
        if not split_if_no_user:
          return steps, 0
        prior_steps = list(steps)
        remaining_steps: list[dict[str, Any]] = []
      elif first_u_pos == 0:
        leading_uh = ""
        lead_txt = transcript_mod.extract_user_request_text(
            str(steps[0].get("content") or "")
        )
        if lead_txt:
          leading_uh = transcript_mod.user_input_hash(lead_txt)
        prev_uh = str(prev_stopped.get("uh") or "")
        if (
            not bool(prev_stopped.get("du", True))
            and prev_uh
            and leading_uh == prev_uh
        ):
          next_u_pos = next(
              (
                  idx
                  for idx in range(1, len(steps))
                  if str(steps[idx].get("type") or "").upper() == "USER_INPUT"
              ),
              None,
          )
          if next_u_pos is None:
            if not split_if_no_user:
              return steps, 0
            prior_steps = list(steps)
            remaining_steps = []
          else:
            prior_steps = list(steps[:next_u_pos])
            remaining_steps = list(steps[next_u_pos:])
        else:
          return steps, 0
      else:
        prior_steps = list(steps[:first_u_pos])
        remaining_steps = list(steps[first_u_pos:])
      # A Stop that left steps on disk ("df") makes the steps before the next
      # prompt its own, even without a model reply among them.
      if (
          not prev_tx
          and not prev_stopped.get("df")
          and not _has_unemitted_planner_step(
              prior_steps, emitted_planner_steps, state_mod=state_mod
          )
      ):
        return steps, 0
      steps_for_rows = _filter_already_emitted_prior_steps(
          prior_steps,
          p_inv,
          prev_stopped=prev_stopped,
          extra_completed_calls=extra_completed_calls,
      )
      prior_meta: list[dict[str, int | None]] = []
      prior_inferred: list[bool] = []
      prior_call_indices: list[int] = (
          _planner_call_indices_for_steps(
              st,
              steps_for_rows,
              pending_llm_call_indices,
              emitted_steps=emitted_steps,
              emitted_planner_call_indices=emitted_planner_call_indices,
              inferred_out=prior_inferred,
          )
          if (not prev_tx and steps_for_rows)
          else []
      )
      prior_rows = (
          _rows_for(
              steps_for_rows,
              cfg,
              conversation_id,
              invocation_id=p_inv,
              trace_id=p_trace,
              parent_span_id=p_span,
              emitted_steps=emitted_steps,
              emitted_planner_steps=emitted_planner_steps,
              pending_user_input_hashes=pending_hook_user_hashes,
              transcript_emitted_user_hashes=transcript_emitted_user_hashes,
              step_tool_meta=step_tool_meta,
              pending_planner_tool_names=pending_planner_tool_names,
              planner_call_indices=prior_call_indices,
              planner_call_inferred=prior_inferred,
              emitted_planner_meta=prior_meta,
              hook_context=payload,
          )
          if steps_for_rows
          else []
      )
      if not prev_tx and prior_rows:
        _record_emitted_planner_calls(
            prior_rows,
            emitted_planner_call_indices,
            emitted_planner_step_calls,
            emitted_planner_meta=prior_meta,
        )
      prior_exec_fp = (
          str(prev_stopped.get("x") or "")
          if bool(prev_stopped.get("has_x"))
          else ""
      )
      _record_completed_turn_calls(
          prior_steps,
          prior_meta,
          last_turn_completed_calls,
          privacy_mode=cfg.privacy_mode,
          sanitize_mod=state_mod.sanitize_mod,
          fallback_model=model_name,
          execution_id="",
          execution_fp=prior_exec_fp,
          invocation_id=p_inv,
          user_hash=str(prev_stopped.get("uh") or "") if not prev_tx else "",
          user_hash_fn=transcript_mod.user_input_hash,
          step_records=(
              emitted_planner_step_records
              if str(st.get("invocation_id") or "") == p_inv
              else None
          ),
      )
      rows.extend(prior_rows)
      if emitted_meta_out is not None and prior_meta:
        emitted_meta_out.extend(prior_meta)
      max_step = 0
      for s in prior_steps:
        s_idx = state_mod._sanitize_step_index(s.get("step_index"))
        if s_idx is not None:
          max_step = max(max_step, s_idx + 1)
      return remaining_steps, max_step
    step_tool_meta: dict[str, Any] = state_mod._sanitize_step_tool_meta(
        st.get("step_tool_meta"), privacy_mode=cfg.privacy_mode
    )
    st["step_tool_meta"] = step_tool_meta
    step_tool_meta_queue: dict[str, list[dict[str, Any]]] = (
        state_mod._sanitize_step_tool_meta_queue(
            st.get("step_tool_meta_queue"), privacy_mode=cfg.privacy_mode
        )
    )
    st["step_tool_meta_queue"] = step_tool_meta_queue
    planner_tool_calls: dict[str, list[dict[str, str]]] = (
        state_mod._sanitize_planner_tool_calls(st.get("planner_tool_calls"))
    )
    st["planner_tool_calls"] = planner_tool_calls
    used_planner_slots: dict[str, list[int]] = (
        state_mod._sanitize_used_planner_slots(
            st.get("used_planner_slots"),
            planner_tool_calls=planner_tool_calls,
        )
    )
    st["used_planner_slots"] = used_planner_slots
    explicit_used_planner_slots: dict[str, list[int]] = (
        state_mod._sanitize_used_planner_slots(
            st.get("explicit_used_planner_slots"),
            planner_tool_calls=planner_tool_calls,
        )
    )
    st["explicit_used_planner_slots"] = explicit_used_planner_slots
    emitted_tool_steps: set[int] = set(
        state_mod._sanitize_emitted_tool_steps(st.get("emitted_tool_steps"))
    )
    emitted_tool_spans: list[str] = state_mod._sanitize_emitted_tool_spans(
        st.get("emitted_tool_spans")
    )
    reconciled_tool_spans: list[str] = state_mod._sanitize_emitted_tool_spans(
        st.get("reconciled_tool_spans")
    )
    unhooked_tool_steps: dict[str, str] = (
        state_mod._sanitize_unhooked_tool_steps(st.get("unhooked_tool_steps"))
    )
    emitted_tool_sigs: dict[str, str] = (
        state_mod._sanitize_emitted_tool_sigs(
            st.get("emitted_tool_sigs"), privacy_mode=cfg.privacy_mode
        )
    )
    turn_completed_tools: list[dict[str, Any]] = (
        state_mod._sanitize_completed_tool_entries(
            st.get("turn_completed_tools"), privacy_mode=cfg.privacy_mode
        )
    )
    completed_spans: dict[str, Any] = st.setdefault("completed_tool_spans", {})
    pending_planner_tool_names: list[str] = [
        str(x)
        for x in st.get("pending_planner_tool_names", [])
        if isinstance(x, str)
    ]
    pending_llm_call_indices: list[int] = [
        int(x)
        for x in st.get("pending_llm_call_indices", [])
        if isinstance(x, int) and not isinstance(x, bool) and x >= 0
    ]
    llm_call_bounds: dict[str, dict[str, int]] = state_mod._sanitize_llm_call_bounds(
        st.get("llm_call_bounds")
    )
    st["llm_call_bounds"] = llm_call_bounds
    emitted_planner_call_indices: set[int] = {
        int(x)
        for x in st.get("emitted_planner_call_indices", [])
        if isinstance(x, int) and not isinstance(x, bool) and x >= 0
    }
    emitted_planner_step_calls: dict[str, int] = state_mod._sanitize_step_call_map(
        st.get("emitted_planner_step_calls")
    )
    emitted_planner_step_records: dict[str, dict[str, Any]] = (
        state_mod._sanitize_planner_step_records(
            st.get("emitted_planner_step_records"),
            privacy_mode=cfg.privacy_mode,
        )
    )
    recent_fallbacks: list[dict[str, Any]] = state_mod._sanitize_recent_fallbacks(
        st.get("recent_fallbacks")
    )
    completed_exec_calls: list[str] = state_mod._sanitize_completed_exec_calls(
        st.get("completed_exec_calls")
    )
    last_turn_completed_calls: list[dict[str, Any]] = (
        state_mod._sanitize_completed_turn_calls(
            st.get("last_turn_completed_calls")
        )
    )
    stop_retry_replies: dict[str, dict[str, Any]] = (
        state_mod._sanitize_stop_retry_replies(
            st.get("stop_retry_replies"), privacy_mode=cfg.privacy_mode
        )
    )
    stop_retry_destinations: dict[str, str] = (
        state_mod._sanitize_stop_retry_destinations(
            st.get("stop_retry_destinations")
        )
    )
    deferred_turns: list[dict[str, Any]] = state_mod._sanitize_deferred_turns(
        st.get("deferred_turns"), privacy_mode=cfg.privacy_mode
    )
    model_name = str(payload.get("modelName") or st.get("last_model") or "")
    if model_name and not disabled_by_owner:
      st["last_model"] = model_name

    # Times of model calls. They only fill `latency_ms`: which rows are written,
    # and everything else in them, never depends on `llm_timing`.
    saved_timing = None if disabled_by_owner else st.get("llm_timing")
    llm_timing: dict[str, Any] = {}
    st["llm_timing"] = llm_timing

    def _timed(work: Callable[[Any], Any], default: Any = None) -> Any:
      """Returns `work(llm_timing module)`. An error only costs latencies."""
      try:
        return work(
            importlib.import_module(
                f"{__package__}.llm_timing" if __package__ else "llm_timing"
            )
        )
      except Exception as exc:
        state_mod.append_error_log(
            cfg.state_dir, f"LLM timing skipped ({type(exc).__name__})", env=env_map
        )
        # The next hook takes this for a lost state.
        llm_timing.clear()
        return default

    llm_timing.update(_timed(lambda t: t.sanitize(saved_timing, cfg.privacy_mode), {}))
    llm_named = _timed(
        lambda t: t.identity(payload, transcript_mod.extract_user_request_text), {}
    )

    def _reply_hash(output: str, thinking: str) -> str | None:
      """Returns the hash of a reply, None if redaction changes its text.

      Texts that differ only in a secret are the same once redacted. The hash is
      also made under metadata_only, where it must not leave this process.
      """
      redact = state_mod.sanitize_mod.redact_text
      if redact(output) != output or redact(thinking) != thinking:
        return None
      return _redacted_sigs(output, thinking)[0]

    def _follow_steps(
        steps: list[dict[str, Any]],
        *,
        reported: Mapping[str, str] | None = None,
        renumbered: bool = False,
        final: Mapping[str, str] | None = None,
        cut: bool = False,
        error: str = "",
        no_reply_fields: bool = False,
    ) -> dict[int, dict[str, Any]]:
      """Returns the timed calls by the index of their reply's step.

      `error` is the error text of the last call's own report or of its Stop, if
      it was not cut short. The one of a Stop only counts when the state may not
      keep a digest of the report's.
      """

      def says_failure(step: Mapping[str, Any], digest: str | None, is_last: bool) -> bool:
        in_memory = is_last and (
            reported is not None or (not digest and cfg.privacy_mode != "full")
        )
        return _row_mod("llm_errors").says_failure(
            step,
            error if in_memory else "",
            digest,
            denied=transcript_mod._is_denied_tool_error,
            redact=state_mod.sanitize_mod.redact_text,
        )

      return _timed(
          lambda t: t.read_steps(
              llm_timing,
              steps,
              _reply_hash,
              schema_mod.parse_iso_timestamp,
              reported=reported,
              renumbered=renumbered
              or bool(st.get("turn_transcript_rotated"))
              or bool(st.get("_active_cursor_reset")),
              final=final,
              cut=cut,
              says_failure=says_failure,
              no_reply_fields=no_reply_fields,
          ),
          {},
      )

    def _add_latencies(
        new_rows: list[dict[str, Any]], timed_calls: Mapping[int, Mapping[str, Any]]
    ) -> None:
      """Fills `latency_ms` of finished rows whose own labels fit the timed call."""
      for row in new_rows if timed_calls else ():
        if row.get("event_type") not in ("LLM_RESPONSE", "LLM_ERROR"):
          continue
        try:
          attributes = json.loads(row.get("attributes"))
        except (TypeError, ValueError):
          # A row cut down to fit its size limit can have none.
          continue
        latency = isinstance(attributes, dict) and _timed(
            lambda t: t.row_latency(timed_calls, attributes, row["event_type"])
        )
        if latency:
          schema_mod.add_latency(row, latency, cfg.max_row_bytes)

    # Which LLM rows are errors. A report's facts, its error text too, are only
    # held in memory, for this hook.
    hook_report: dict[str, Any] | None = None
    row_plan_faults: list[str] = []
    relabeled_ids: set[str] = set()  # LLM rows that the plan made errors

    def _guarded(work: Callable[[], Any], default: Any = None) -> Any:
      """Returns `work()`. An error only costs the error refinements of LLM rows."""
      try:
        return work()
      except Exception as exc:
        if not row_plan_faults:  # Logged once per hook.
          state_mod.append_error_log(
              cfg.state_dir, f"LLM row plan skipped ({type(exc).__name__})", env=env_map
          )
        row_plan_faults.append(type(exc).__name__)
        return default

    def _row_mod(name: str) -> Any:
      return importlib.import_module(f"{__package__}.{name}" if __package__ else name)

    def _rows_for(
        *args: Any,
        timed: Mapping[int, Any] | None = None,
        ahead: list[dict[str, Any]] | None = None,
        report: Mapping[str, Any] | None = None,
        **kwargs: Any,
    ) -> list[dict[str, Any]]:
      """`steps_to_rows` with the plan of the hook; `timed` replies stay replies.

      The plan also sees the steps `ahead`, which come after these. Like the
      steps that a row budget leaves out, they are planned again once written.
      `report` is the report that the rows are of, if not this hook's.
      """
      ctx = kwargs.get("hook_context")

      def named(steps: Any) -> list[Any]:
        """The steps, with the confirmed call number that each row will get."""
        calls = transcript_mod.planner_calls(
            steps, emitted_steps=kwargs.get("emitted_steps"),
            planner_call_indices=kwargs.get("planner_call_indices"),
            planner_call_inferred=kwargs.get("planner_call_inferred"),
            hook_context=ctx)
        return [s if c is None else {**s, "call_index": c}
                for s, c in zip(steps, calls)]

      plan = _guarded(lambda: _row_mod("llm_links").plan_rows(
          named([*args[0], *(ahead or ())]), st, _row_mod("llm_errors"),
          report=report or hook_report,
          inv=kwargs.get("invocation_id"),
          keep={i for i, call in (timed or {}).items() if not call.get("failed")},
          emitted=kwargs.get("emitted_steps"), privacy_mode=cfg.privacy_mode,
          denied=transcript_mod._is_denied_tool_error,
          redact=state_mod.sanitize_mod.redact_text,
          model=ctx.get("modelName") if isinstance(ctx, Mapping) else None,
          event_id=lambda i: schema_mod.deterministic_event_id(
              args[2], "LLM_RESPONSE", i, "planner")))
      overrides = plan.overrides if plan else {}
      kwargs.setdefault("planner_tool_calls", planner_tool_calls)
      kwargs.setdefault("used_planner_slots", used_planner_slots)
      kwargs.setdefault(
          "explicit_used_planner_slots", explicit_used_planner_slots
      )
      kwargs.setdefault("emitted_tool_steps", emitted_tool_steps)
      kwargs.setdefault("emitted_tool_spans", emitted_tool_spans)
      kwargs.setdefault("step_tool_meta_queue", step_tool_meta_queue)
      kwargs.setdefault("reconciled_tool_spans", reconciled_tool_spans)
      kwargs.setdefault("unhooked_tool_steps", unhooked_tool_steps)
      kwargs.setdefault("emitted_tool_sigs", emitted_tool_sigs)
      rows = transcript_mod.steps_to_rows(*args, step_overrides=overrides, **kwargs)
      done = (kwargs.get("budget_stopped_out") or {}).get("processed_steps", len(args[0]))
      relabeled_ids.update(
          _guarded(lambda: plan.commit(st, rows, done), set()) if plan else ())
      return rows

    def _cursor() -> tuple[str, int, int]:
      return (
          str(st.get("transcript_path_hash") or ""),
          int(st.get("transcript_inode") or 0),
          int(st.get("transcript_offset") or 0),
      )

    # The transcript reads of a PostInvocation hook. Some only peek and are rolled
    # back, but the steps of the others must all be followed.
    tail_reads: list[tuple[Any, Any, list[dict[str, Any]]]] = []
    followed = [_cursor()]

    def _tail(*args: Any, **kwargs: Any) -> list[dict[str, Any]]:
      before = _cursor()
      steps = _tail_transcript_into_state(*args, **kwargs)
      tail_reads.append((before, _cursor(), steps))
      return steps

    def _unfollowed(fallback: list[dict[str, Any]]) -> list[dict[str, Any]]:
      """Returns the steps between the last followed one and the cursor.

      They are those of the reads that lead there, or `fallback` if no reads do.
      """
      end, chain = _cursor(), []
      for before, after, steps in reversed(tail_reads):
        if end == followed[0]:
          break
        if after == end:
          chain[:0], end = steps, before
      found = bool(chain) and end == followed[0]
      followed[0] = _cursor()
      return chain if found else fallback

    def _steps_to_write(
        steps: list[dict[str, Any]], step_ends: list[int], cut: bool
    ) -> int:
      """Returns how many of the steps read can get rows in this hook.

      After a read that was cut short, the next step can be the message with the
      error that the last reply only repeats. Such a reply waits for it, unless
      it is on the first line: then a hook would write nothing.
      """
      last = (
          _guarded(lambda: _row_mod("llm_errors").last_echo(steps))
          if cut and len(step_ends) == len(steps)
          else None
      )
      return len(steps) if last is None else _stop_kept_steps(step_ends, last)

    def _rows_in_budget(
        steps: list[dict[str, Any]],
        step_ends: list[int],
        plan: tuple[list[int | None], list[bool]],
        budget: int,
        convert: Callable[..., list[dict[str, Any]]],
        meta: list[dict[str, int | None]],
        limit: int,
    ) -> tuple[list[dict[str, Any]], int]:
      """Returns the rows of the steps that fit in `budget` bytes, and how many.

      The steps kept end a line, so that a cursor can stop after them.
      `convert(steps, calls, inferred, max_bytes, budget_out, ahead)` makes the
      rows with the model calls in `plan` and fills `meta`; `ahead` has the
      steps read after `steps`. The calls of the steps left out stay in `plan`,
      in their order. Without the line end of each step, all steps are kept.
      Only the first `limit` steps get rows at all.
      """
      steps, waiting = steps[:limit], steps[limit:]
      step_ends = step_ends[:limit]
      if budget <= 0 or len(step_ends) != len(steps):
        return convert(steps, plan[0], plan[1], 0, None, waiting), len(steps)
      saved = (
          set(emitted_steps),
          set(emitted_planner_steps),
          list(pending_hook_user_hashes),
          list(transcript_emitted_user_hashes),
          list(pending_planner_tool_names),
          list(plan[0]),
          list(plan[1]),
          copy.deepcopy(step_tool_meta),
          copy.deepcopy(planner_tool_calls),
          set(emitted_tool_steps),
          list(emitted_tool_spans),
          dict(unhooked_tool_steps),
          dict(emitted_tool_sigs),
          list(reconciled_tool_spans),
          copy.deepcopy(step_tool_meta_queue),
          copy.deepcopy(used_planner_slots),
          copy.deepcopy(explicit_used_planner_slots),
      )
      saved_plan = {k: copy.deepcopy(st[k]) for k in _ROW_PLAN_KEYS if k in st}
      budget_out: dict[str, int] = {}
      out = convert(steps, plan[0], plan[1], budget, budget_out, waiting)
      if not budget_out:
        return out, len(steps)
      done = int(budget_out.get("processed_steps") or 0)
      keep = _stop_kept_steps(step_ends, done)
      if keep > done:
        # The cut fell inside the first line: write the rest of its steps.
        rest = steps[keep:] + waiting
        out += convert(steps[done:keep], plan[0], plan[1], 0, None, rest)
      elif keep < done:
        # The cut fell inside a line: write only the lines before it, from the
        # state before these steps.
        emitted_steps.clear()
        emitted_steps.update(saved[0])
        emitted_planner_steps.clear()
        emitted_planner_steps.update(saved[1])
        pending_hook_user_hashes[:] = saved[2]
        transcript_emitted_user_hashes[:] = saved[3]
        pending_planner_tool_names[:] = saved[4]
        plan[0][:] = saved[5]
        plan[1][:] = saved[6]
        step_tool_meta.clear()
        step_tool_meta.update(copy.deepcopy(saved[7]))
        planner_tool_calls.clear()
        planner_tool_calls.update(copy.deepcopy(saved[8]))
        emitted_tool_steps.clear()
        emitted_tool_steps.update(saved[9])
        emitted_tool_spans[:] = saved[10]
        unhooked_tool_steps.clear()
        unhooked_tool_steps.update(saved[11])
        emitted_tool_sigs.clear()
        emitted_tool_sigs.update(saved[12])
        reconciled_tool_spans[:] = saved[13]
        step_tool_meta_queue.clear()
        step_tool_meta_queue.update(copy.deepcopy(saved[14]))
        used_planner_slots.clear()
        used_planner_slots.update(copy.deepcopy(saved[15]))
        explicit_used_planner_slots.clear()
        explicit_used_planner_slots.update(copy.deepcopy(saved[16]))
        for k in _ROW_PLAN_KEYS:
          st.pop(k, None)
        st.update(saved_plan)
        meta.clear()
        rest = steps[keep:] + waiting
        out = convert(steps[:keep], plan[0], plan[1], 0, None, rest)
      return out, keep

    def _keep_deferred_rest(
        owner: dict[str, Any],
        plan: tuple[list[int | None], list[bool]],
        planned_to: int | None,
    ) -> None:
      """Saves the model calls still to give, and how far steps have theirs.

      Until a newer turn starts, the calls still pending in the state are
      those of the owner's turn. `pp` and `pb` keep them, and their step
      bounds, for the steps after `r` once that turn's state is gone.
      """
      cap = state_mod._MAX_PENDING_LLM_CALLS
      owner["pc"] = plan[0][:cap]
      owner["pi"] = [
          k < len(plan[1]) and plan[1][k] is True
          for k in range(len(owner["pc"]))
      ]
      if planned_to is None or len(plan[0]) > cap:
        owner.pop("r", None)
      else:
        owner["r"] = planned_to
      if "r" not in owner:
        owner.pop("pp", None)
        owner.pop("pb", None)
      elif owner["i"] == str(st.get("invocation_id") or ""):
        owner["pp"] = pending_llm_call_indices[:cap]
        wanted = {str(c) for c in owner["pp"]}
        owner["pb"] = {
            k: dict(v) for k, v in llm_call_bounds.items() if k in wanted
        }

    def _answer_row(
        inv: str,
        trace: str,
        parent_span: str,
        exec_num: int,
        text: str,
        text_bytes: int,
        truncated: bool,
        attributes: Mapping[str, Any],
        timestamp: datetime | None = None,
    ) -> dict[str, Any]:
      """Returns the AGENT_RESPONSE row of a turn's Stop."""
      return schema_mod.make_row(
          event_type="AGENT_RESPONSE",
          session_id=conversation_id,
          invocation_id=inv,
          trace_id=trace,
          span_id=uuid.uuid4().hex[:16],
          parent_span_id=parent_span,
          content={"response": text, "response_bytes": text_bytes},
          attributes={**attributes},
          status="OK",
          event_id=schema_mod.deterministic_event_id(
              conversation_id,
              "AGENT_RESPONSE",
              f"{inv}:exec-{exec_num}",
              "stop",
          ),
          timestamp=timestamp,
          is_truncated=truncated,
          cfg=cfg,
      )

    def _update_deferred_answer(
        owner: dict[str, Any], steps: list[dict[str, Any]]
    ) -> None:
      """Makes the last reply of `steps`, if any, the answer that `owner` waits for."""
      if "ar" not in owner:
        return
      said: dict[str, Any] = {}
      _update_last_assistant_from_steps(
          said, steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
      )
      if said.get("last_assistant_text_bytes"):
        for k in ("text", "bytes", "truncated"):
          owner["ar"][k] = said[
              "last_assistant_text" + ("" if k == "text" else f"_{k}")
          ]

    def _last_steps(start: int, end: int) -> list[dict[str, Any]]:
      """Returns the last steps between two offsets of the transcript.

      This only looks at them: neither the cursor nor any row changes.
      """
      ino = int(st.get("transcript_inode") or 0)
      # A read that starts inside a line leaves the rest of that line out.
      offset = max(start, end - _LAST_STEPS_BYTES)
      steps: list[dict[str, Any]] = []
      ends: list[int] = []
      while offset < end:
        got, next_offset, got_ino = transcript_mod.iter_transcript_steps(
            str(st.get("transcript_path") or transcript_path),
            offset=offset,
            step_end_offsets_out=ends,
        )
        if got_ino != ino or next_offset <= offset:
          break
        steps.extend(got)
        offset = next_offset
      return _drop_steps_before_request(
          dict(st),
          str(st.get("transcript_path_hash") or ""),
          [step for step, step_end in zip(steps, ends) if step_end <= end],
          max(start, end - _LAST_STEPS_BYTES),
          end,
          None,
          state_mod=state_mod,
          transcript_mod=transcript_mod,
      )

    def _deferred_answer(owner: Mapping[str, Any]) -> list[dict[str, Any]]:
      """Returns the AGENT_RESPONSE row that a turn's Stop left to write."""
      answer = owner.get("ar") or {}
      if not answer.get("bytes"):
        return []
      return [
          _answer_row(
              owner["i"],
              owner["t"],
              owner["s"],
              answer["n"],
              answer["text"],
              answer["bytes"],
              answer["truncated"],
              _extract_correlation_attrs(owner.get("ctx") or {}),
              datetime.fromtimestamp(answer["at"] / 1000, tz=timezone.utc),
          )
      ]

    def _drain_deferred_steps(
        gaps: list[str],
        plain: bool = False,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[int], int] | None:
      """Makes the rows of the steps in `deferred_turns`; see the caller.

      Returns the rows, the steps read, their line ends and how many of them
      have rows, or None if the file is not the one that the Stops saw. A
      `plain` drain reads as far as this hook's own read would, and has no
      row budget: it writes all steps read up to the entries' ends. Each hook
      that was killed while it drained cuts the limits of the next to a quarter.
      After `_MAX_DEFERRED_DRAIN_KILLS` of them, what takes too long is a single
      step: the first one then gets a row cut short if its line is long, and
      the drain ends before the next long line.
      """
      deadline = time.monotonic() + _BACKLOG_MAX_SECONDS
      kills = int(deferred_turns[0].get("k") or 0)
      cut_long = kills > state_mod._MAX_DEFERRED_DRAIN_KILLS
      shrink = 2 * min(kills, state_mod._MAX_DEFERRED_DRAIN_KILLS)
      read_start = int(st.get("transcript_offset") or 0)
      ends: list[int] = []
      cut: list[bool] = []
      tx_ino = int(st.get("transcript_inode") or 0)
      steps = _tail_transcript_into_state(
          st,
          transcript_path,
          cfg.state_dir,
          state_mod=state_mod,
          transcript_mod=transcript_mod,
          drain_all=True,
          privacy_mode=cfg.privacy_mode,
          env=env_map,
          max_drain_bytes=max(1, _BACKLOG_DRAIN_MAX_BYTES >> shrink),
          step_end_offsets_out=ends,
          drain_incomplete_out=cut,
          stop_offset=0 if plain else deferred_turns[-1]["e"],
          gaps_out=gaps,
          request_hash=turn_request_hash,
      )
      read_end = int(st.get("transcript_offset") or 0)
      reset = bool(st.pop("_active_cursor_reset", None))
      if "failed" in gaps and (reset or not steps):
        raise _TranscriptUnreadError()
      if (
          reset
          or int(st.get("transcript_inode") or 0) != tx_ino
          or len(ends) != len(steps)
      ):
        return None
      usable = len(steps)
      if cut_long and steps:
        first = _stop_kept_steps(ends, 0)
        if ends[0] - read_start > _SLOW_LINE_BYTES:
          steps[:first] = map(transcript_mod.cut_step, steps[:first])
          state_mod.append_error_log(
              cfg.state_dir,
              f"Deferred transcript step(s) cut short after {kills} killed "
              f"hooks (offset={read_start}, bytes={ends[0] - read_start})",
              env=env_map,
          )
        for i in range(first, len(steps)):
          if ends[i] - ends[i - 1] > _SLOW_LINE_BYTES:
            # Even a look at that step can take too long.
            usable, read_end = i, ends[i - 1]
            cut.append(True)
            break
      drain_rows: list[dict[str, Any]] = []
      # A budget of 0 is none.
      rows_left = 0 if plain else max(1, _BACKLOG_ROWS_MAX_BYTES >> shrink)
      written = 0
      while deferred_turns and (plain or rows_left > 0):
        owner = deferred_turns[0]
        part_end = written
        while part_end < usable and ends[part_end] <= owner["e"]:
          part_end += 1
        part = steps[written:part_end]
        part_ends = ends[written:part_end]
        own_turn = str(st.get("invocation_id") or "") == owner["i"]
        plan = (list(owner["pc"]), list(owner["pi"]))
        planned_to = owner.get("r")
        # The calls still pending: in the state during the owner's turn, and
        # those that its entry kept once a newer turn has its own there.
        turn_pending = pending_llm_call_indices if own_turn else owner.get("pp")
        if planned_to is not None and turn_pending is None:
          planned_to = None
        elif planned_to is not None and part and part_ends[-1] > planned_to:
          # The Stop did not read these steps: their calls are still pending.
          tail_inferred: list[bool] = []
          plan[0].extend(
              _planner_call_indices_for_steps(
                  st if own_turn else {"llm_call_bounds": owner.get("pb") or {}},
                  [s for s, end in zip(part, part_ends) if end > planned_to],
                  turn_pending,
                  emitted_steps=emitted_steps,
                  emitted_planner_call_indices=(
                      emitted_planner_call_indices if own_turn else set()
                  ),
                  strict_ambiguous=True,
                  transcript_mod=transcript_mod,
                  inferred_out=tail_inferred,
              )
          )
          plan[1].extend(tail_inferred)
          planned_to = part_ends[-1]
        ctx = owner.get("ctx") or {}
        meta: list[dict[str, int | None]] = []

        def _owner_rows(
            c_steps: list[dict[str, Any]],
            calls: list[int | None],
            inferred: list[bool],
            max_bytes: int,
            budget_out: dict[str, int] | None,
            ahead: list[dict[str, Any]],
            owner: dict[str, Any] = owner,
            ctx: Mapping[str, Any] = ctx,
            meta: list[dict[str, int | None]] = meta,
            line_ends: list[int] = part_ends,
        ) -> list[dict[str, Any]]:
          def _out_of_time(i: int) -> bool:
            # A cursor can only stop between two lines, after at least one.
            return (
                0 < i < len(line_ends)
                and line_ends[i] != line_ends[i - 1]
                and time.monotonic() >= deadline
            )

          return _rows_for(
              c_steps,
              cfg,
              conversation_id,
              invocation_id=owner["i"],
              trace_id=owner["t"],
              parent_span_id=owner["s"],
              emitted_steps=emitted_steps,
              emitted_planner_steps=emitted_planner_steps,
              pending_user_input_hashes=pending_hook_user_hashes,
              # The turn is over: like its Stop, it leaves none for the next.
              transcript_emitted_user_hashes=[],
              step_tool_meta=step_tool_meta,
              pending_planner_tool_names=pending_planner_tool_names,
              planner_call_indices=calls,
              planner_call_inferred=inferred,
              emitted_planner_meta=meta,
              hook_context=ctx,
              max_total_bytes=max_bytes or None,
              budget_stopped_out=budget_out,
              stop_before=None if budget_out is None else _out_of_time,
              ahead=ahead,
              report=(
                  {
                      "inv": owner["i"],
                      "stop": True,
                      "echo": owner["fe"],
                      "ed": owner.get("ed"),
                  }
                  if "fe" in owner
                  else None
              ),
          )

        # Whether this turn has steps after those read.
        unread = (
            (bool(cut) or "failed" in gaps)
            and read_end < owner["e"]
            and part_end >= usable
        )
        part_rows, keep = (
            _rows_in_budget(
                part,
                part_ends,
                plan,
                rows_left,
                _owner_rows,
                meta,
                _steps_to_write(part, part_ends, unread),
            )
            if part
            else ([], 0)
        )
        drain_rows.extend(part_rows)
        written += keep
        _update_deferred_answer(owner, part[:keep])
        drained_replies = [
            m["step_index"]
            for m in meta
            if isinstance(m.get("step_index"), int)
            and not isinstance(m.get("step_index"), bool)
        ]
        if drained_replies and not own_turn:
          # Replies of an older turn are none of the newer turn's calls.
          st["pre_inv_step_baseline"] = max(
              int(st.get("pre_inv_step_baseline") or 0), max(drained_replies) + 1
          )
        # As at the end of a Stop, the call maps of an ended turn stay only for
        # its pending calls.
        keep_maps = own_turn and (
            bool(pending_llm_call_indices) or bool(st.get("turn_active"))
        )
        if keep_maps:
          _record_emitted_planner_calls(
              part_rows,
              emitted_planner_call_indices,
              emitted_planner_step_calls,
              emitted_planner_meta=meta,
          )
        elif own_turn:
          llm_call_bounds.clear()
          emitted_planner_call_indices.clear()
          emitted_planner_step_calls.clear()
          emitted_planner_step_records.clear()
        owner_exec = str(owner.get("x") or "")
        _record_completed_turn_calls(
            part[:keep],
            meta,
            last_turn_completed_calls,
            privacy_mode=cfg.privacy_mode,
            sanitize_mod=state_mod.sanitize_mod,
            fallback_model=str(ctx.get("modelName") or model_name),
            execution_id=owner_exec,
            execution_fp=str(owner.get("xf") or ""),
            invocation_id=owner["i"],
            user_hash=str(owner.get("uh") or ""),
            user_hash_fn=transcript_mod.user_input_hash,
            step_records=emitted_planner_step_records if keep_maps else None,
        )
        _record_completed_exec_calls(
            completed_exec_calls, owner["i"], owner_exec, meta
        )
        lst = st.get("last_stopped_turn")
        lst_upd = (
            dict(lst)
            if isinstance(lst, Mapping)
            and str(lst.get("i") or "") == owner["i"]
            and not lst.get("tx")
            else None
        )
        if lst_upd is not None and meta:
          if any(not m.get("is_error") for m in meta):
            lst_upd["empty_tx"] = False
          _update_last_stopped_et_ec(lst_upd, meta)
        if keep < len(part) or unread:
          # The budget or the read ended inside this turn's steps.
          _keep_deferred_rest(owner, plan, planned_to)
          if lst_upd is not None:
            st["last_stopped_turn"] = lst_upd
          break
        deferred_turns.pop(0)
        drain_rows.extend(_deferred_answer(owner))
        # As at the end of its Stop.
        pending_planner_tool_names.clear()
        planner_tool_calls.clear()
        used_planner_slots.clear()
        explicit_used_planner_slots.clear()
        emitted_tool_steps.clear()
        unhooked_tool_steps.clear()
        if lst_upd is not None:
          # The steps that its Stop left on disk are all written now.
          lst_upd.pop("df", None)
          lst_upd.pop("du", None)
          st["last_stopped_turn"] = lst_upd
        if not plain and deferred_turns and part_end < len(steps):
          rows_left -= sum(transcript_mod._row_json_bytes(r) for r in part_rows)
          if cut_long or time.monotonic() >= deadline:
            rows_left = 0
      return drain_rows, steps, ends, written

    def _stopped_turn_of(owner: Mapping[str, Any]) -> dict[str, Any]:
      """Returns the `last_stopped_turn` record of a deferred turn's Stop.

      It has the IDs, prompt hash and execution ID fingerprint of the entry,
      and marks the turn's steps as left on disk.
      """
      exec_id = str(owner.get("x") or "")
      exec_fp = str(owner.get("xf") or "") or (
          hashlib.sha256(exec_id.encode("utf-8", errors="replace")).hexdigest()[:12]
          if exec_id
          else ""
      )
      user_hash = str(owner.get("uh") or "")
      return state_mod._sanitize_last_stopped_turn(
          {
              "i": owner["i"],
              "t": owner["t"],
              "s": owner["s"],
              "x": exec_fp,
              "has_x": bool(exec_fp),
              "df": True,
              **({"uh": user_hash} if user_hash else {}),
              # As at a Stop: the turn's prompt step can still be on disk.
              **(
                  {"du": False}
                  if user_hash and user_hash in pending_hook_user_hashes
                  else {}
              ),
          },
          privacy_mode=cfg.privacy_mode,
      )

    def _drain_deferred_turns() -> None:
      """Writes the steps that Stops left on disk, under their own turns.

      Each entry of `deferred_turns` is a stopped turn whose steps up to the
      file size `e` at its Stop are still to be written. They go first, with
      the IDs, model calls and hook fields of their turn, within their own
      read and row budgets. While any are left, `_tx_hold` keeps this hook from
      reading the steps after them. A drain that fails changes nothing, and
      the entries wait for a later hook unless the oldest one already failed
      `_MAX_DEFERRED_DRAIN_FAILS` times. Then this hook reads the steps itself
      and still writes them under their own turns. Only if that fails too, or
      the file is no longer the same, does it take them as steps that the last
      Stop left on disk. A read that fails is none of these: the entries, with
      the answers that they have still to write, wait until one works.
      """
      st.pop("_tx_hold", None)
      if not deferred_turns or not transcript_path:
        return
      tx_hash = str(st.get("transcript_path_hash") or "")
      tx_ino = int(st.get("transcript_inode") or 0)
      if (
          state_mod.path_hash(transcript_path) != tx_hash
          or any(o["tx"] != tx_hash or o["ino"] != tx_ino for o in deferred_turns)
          or _transcript_size(transcript_path, tx_ino) <= 0
      ):
        # This hook reads another file than the one with the steps left.
        for owner in deferred_turns:
          rows.extend(_deferred_answer(owner))
        deferred_turns.clear()
        pending_planner_tool_names.clear()
        planner_tool_calls.clear()
        used_planner_slots.clear()
        explicit_used_planner_slots.clear()
        emitted_tool_steps.clear()
        unhooked_tool_steps.clear()
        return
      kills = int(deferred_turns[0].get("k") or 0)
      if kills <= state_mod._MAX_DEFERRED_DRAIN_KILLS:
        try:
          state_mod.mark_deferred_drain(
              cfg.state_dir, conversation_id, kills + 1, env=env_map
          )
        except (OSError, ValueError):
          pass  # Then only a killed hook is not counted.
      saved_cursor = {
          k: st.get(k)
          for k in (
              "transcript_path",
              "transcript_path_hash",
              "transcript_offset",
              "transcript_inode",
              "transcript_prefix_digest",
          )
      }
      saved_gap = {"gap": llm_timing["gap"]} if "gap" in llm_timing else {}
      # All that writing the steps changes, to undo it if the drain fails.
      live: tuple[Any, ...] = (
          emitted_steps,
          emitted_tool_steps,
          emitted_tool_spans,
          reconciled_tool_spans,
          unhooked_tool_steps,
          emitted_tool_sigs,
          emitted_planner_steps,
          pending_hook_user_hashes,
          pending_planner_tool_names,
          planner_tool_calls,
          used_planner_slots,
          explicit_used_planner_slots,
          step_tool_meta,
          step_tool_meta_queue,
          pending_llm_call_indices,
          llm_call_bounds,
          emitted_planner_call_indices,
          emitted_planner_step_calls,
          emitted_planner_step_records,
          last_turn_completed_calls,
          completed_exec_calls,
          deferred_turns,
      )
      saved = copy.deepcopy(live)
      turn_keys = (
          "last_stopped_turn",
          "pre_inv_step_baseline",
          *_ROW_PLAN_KEYS,
          *_HELD_READ_KEYS,
      )
      saved_turn = {k: copy.deepcopy(st[k]) for k in turn_keys if k in st}

      def _restore_gap() -> None:
        llm_timing.pop("gap", None)
        llm_timing.update(saved_gap)

      def _undo_drain() -> None:
        # Each undo restores fresh copies: a drain after a first undo may
        # change the values in place, and a second undo must still find the
        # saved values as they were.
        st.update(saved_cursor)
        for k in turn_keys:
          if k in saved_turn:
            st[k] = copy.deepcopy(saved_turn[k])
          else:
            st.pop(k, None)
        for now, before in zip(live, saved):
          if isinstance(now, list):
            now[:] = copy.deepcopy(before)
          else:
            now.clear()
            now.update(copy.deepcopy(before))
        _restore_gap()

      def _wait_for_read() -> None:
        _undo_drain()
        st["_tx_hold"] = True

      gaps: list[str] = []
      failed = False
      drained = None
      try:
        drained = _drain_deferred_steps(gaps)
      except _TranscriptUnreadError:
        _wait_for_read()
        return
      except Exception as exc:
        state_mod.append_error_log(
            cfg.state_dir,
            f"Deferred transcript drain skipped ({type(exc).__name__})",
            env=env_map,
        )
        failed = True
      if drained is None:
        _undo_drain()
        fails = int(deferred_turns[0].get("f") or 0)
        if failed and fails < state_mod._MAX_DEFERRED_DRAIN_FAILS:
          # The file is still the one that the Stops saw: a later hook writes
          # the steps, under their own turns, and this one reads none after.
          deferred_turns[0]["f"] = fails + 1
          st["_tx_hold"] = True
          return
        if failed:
          # After the holds, this hook reads the steps itself, with no row
          # budget, and the steps of each entry still go to its own turn: a
          # newer turn gets only the steps after them.
          gaps.clear()
          try:
            drained = _drain_deferred_steps(gaps, plain=True)
          except _TranscriptUnreadError:
            _wait_for_read()
            return
          except Exception as exc:
            state_mod.append_error_log(
                cfg.state_dir,
                f"Deferred transcript steps left to this hook ({type(exc).__name__})",
                env=env_map,
            )
            drained = None
          if drained is None:
            _undo_drain()
            # The answers below come before the rows of their turns' steps, so
            # look for the last replies among those now.
            try:
              start = int(st.get("transcript_offset") or 0)
              for owner in deferred_turns:
                _update_deferred_answer(owner, _last_steps(start, owner["e"]))
                start = owner["e"]
            except Exception:
              _wait_for_read()
              return
      if drained is None:
        # This hook then takes those steps as steps that the last Stop left on
        # disk, so none of them may count as written. A newer turn's start
        # cleared that Stop's record: it comes from the newest entry.
        if not st.get("last_stopped_turn"):
          st["last_stopped_turn"] = _stopped_turn_of(deferred_turns[-1])
        for owner in deferred_turns:
          rows.extend(_deferred_answer(owner))
        deferred_turns.clear()
        return
      drain_rows, steps, ends, written = drained
      if not written and steps:
        st.update(saved_cursor)
      elif written < len(steps):
        # The steps after the last one written are read again later.
        offset = ends[written - 1]
        st["transcript_offset"] = offset
        _put_back_past_request(st, tx_hash, offset)
        st["transcript_prefix_digest"] = (
            ""
            if (cfg.privacy_mode or str(st.get("privacy_mode") or ""))
            == "metadata_only"
            else _compute_transcript_prefix_digest(
                Path(transcript_path), offset, expected_inode=tx_ino
            )
        )
      if "skipped" not in gaps:
        # Data after the steps written is no gap: the next read starts there.
        _restore_gap()
      followed[0] = _cursor()
      if written:
        # These steps end at a Stop's file size or a budget, not where the
        # transcript does.
        _add_latencies(drain_rows, _follow_steps(steps[:written], cut=True))
      rows.extend(drain_rows)
      if deferred_turns:
        st["_tx_hold"] = True
        if kills:
          # A step that was cut short is written now: the next gets its whole row.
          deferred_turns[0]["k"] = min(kills, state_mod._MAX_DEFERRED_DRAIN_KILLS)

    if not disabled_by_owner and event_name != "PreToolUse":
      _drain_deferred_turns()

    def _stopped_tool_compat(cand_name: str, hook_name: str) -> bool:
      if (
          not cand_name
          or cand_name == "unknown"
          or not hook_name
          or hook_name == "unknown"
      ):
        return True
      return bool(
          transcript_mod._tool_names_compatible(cand_name, hook_name)
          or transcript_mod.unhooked_tool_matches_hook(cand_name, hook_name)
          or transcript_mod.unhooked_tool_matches_hook(hook_name, cand_name)
      )

    def _try_handle_earlier_exec_post_tool_use() -> bool:
      pt_exec_early = str(extra_1p.get("execution_id") or "")
      if not pt_exec_early and not st.get("prior_stopped_turns"):
        return False
      pt_efp_early = state_mod.execution_hash(pt_exec_early)
      pt_efp12_early = hashlib.sha256(
          pt_exec_early.encode("utf-8", errors="replace")
      ).hexdigest()[:12]
      tc_e = payload.get("toolCall")
      tc_e_map = tc_e if isinstance(tc_e, Mapping) else {}
      e_tname = str(tc_e_map.get("name") or "unknown")
      e_cid = str(tc_e_map.get("id") or "")
      e_sidx = payload.get("stepIdx")
      e_has_sidx = (
          isinstance(e_sidx, int)
          and not isinstance(e_sidx, bool)
          and e_sidx >= 0
      )
      open_sp_e = st.get("open_tool_spans")
      open_tr_e = str(st.get("trace_id") or "")
      pre_bl_e = int(st.get("pre_inv_step_baseline") or 0)
      if (
          isinstance(open_sp_e, Mapping)
          and open_sp_e
          and _pop_tool_span_entry(
              dict(open_sp_e),
              e_cid,
              e_has_sidx,
              e_sidx,
              tool_name=e_tname,
              trace_id=open_tr_e,
              exec_fp=pt_efp_early,
              allow_id_entry=True,
              prior_turn_step_ceiling=pre_bl_e,
              allow_unnumbered_prior_close=True,
          )
          is not None
      ):
        return False
      cur_tr_active_e = bool(
          st.get("turn_active", False) or st.get("turn_preseeded", False)
      )
      cur_ex_e = str(st.get("turn_execution_id") or "")
      cur_efp_e = state_mod.execution_hash(cur_ex_e) if cur_ex_e else ""
      all_metas_e = (
          *step_tool_meta.values(),
          *(
              q_m
              for q_list in step_tool_meta_queue.values()
              if isinstance(q_list, list)
              for q_m in q_list
          ),
      )
      if not pt_exec_early and (
          not e_cid
          or any(
              isinstance(m, Mapping)
              and m.get("tool_call_id") == e_cid
              and m.get("inv_n") is None
              for m in all_metas_e
          )
      ):
        # Only the ID of a call whose entry a reset dropped tells of its turn. An
        # entry made for it since then has `inv_n`.
        return False
      in_active_exec_e = cur_tr_active_e and bool(
          not pt_exec_early
          or (cur_efp_e and pt_efp_early == cur_efp_e)
          or (
              open_tr_e
              and any(
                  isinstance(m, Mapping)
                  and str(m.get("trace_id") or "") == open_tr_e
                  and str(m.get("exec_fp") or "") == pt_efp_early
                  for m in all_metas_e
              )
          )
      )
      if in_active_exec_e and any(
          str(m.get("trace_id") or "") == open_tr_e
          for m in transcript_mod._step_meta_candidates(
              step_tool_meta, step_tool_meta_queue, str(e_sidx)
          )
      ):
        return False
      def _lst_matches_exec(cand_lst: Any) -> bool:
        if not isinstance(cand_lst, Mapping) or not (cand_lst.get("i") and cand_lst.get("t") and cand_lst.get("s")):
          return False
        if not pt_exec_early:
          return True
        if bool(cand_lst.get("has_x")):
          return bool(cand_lst.get("x") and pt_efp12_early == str(cand_lst.get("x") or ""))
        c_tr = str(cand_lst.get("t") or "")
        return bool(c_tr and pt_efp_early and any(isinstance(m, Mapping) and str(m.get("trace_id") or "") == c_tr and str(m.get("exec_fp") or "") == pt_efp_early for m in all_metas_e))

      lst_e = st.get("last_stopped_turn")
      matches_lst_e = _lst_matches_exec(lst_e)
      prior_stopped_e = st.get("prior_stopped_turns")
      exec_turns_e = [
          t
          for t in (
              lst_e,
              *reversed(prior_stopped_e if isinstance(prior_stopped_e, list) else ()),
          )
          if isinstance(t, dict) and _lst_matches_exec(t)
      ]

      e_error = str(payload.get("error") or "")
      e_result = str(payload.get("result") or "")
      e_ec = transcript_mod.extract_tool_exit_code(
          {"content": e_result}, tool_name=e_tname
      )
      if e_error and e_ec == 0:
        e_ec = None
      e_eh_set, _ = _hook_error_digests(
          e_error,
          e_ec,
          cfg.privacy_mode,
          sanitize_mod=state_mod.sanitize_mod,
          schema_mod=schema_mod,
      )

      def _repeats_failure(entry: Mapping[str, Any]) -> bool | None:
        """Returns whether the hook repeats the failure in `entry`, if known."""
        cand_ec = entry.get("ec") or entry.get("exit_code") or None
        cand_eh_set = _collect_entry_error_digests(
            entry, privacy_mode=cfg.privacy_mode
        )
        if not ((cand_ec and e_ec) or (cand_eh_set and e_eh_set)):
          return None
        return _is_exact_failed_replay_match(
            cand_ec,
            cand_eh_set,
            hook_ec=e_ec,
            hook_eh_set=e_eh_set,
            hook_has_explicit_error=bool(e_error.strip()),
        )

      def _call_repeats_in(turn: Mapping[str, Any]) -> list[bool | None]:
        """Returns `_repeats_failure` of each entry of this call in `turn`."""
        calls: list[tuple[Any, str, str, bool, bool | None]] = [
            (
                e.get("st"),
                str(e.get("id") or ""),
                str(e.get("n") or ""),
                bool(e.get("h")),
                _repeats_failure(e) if e.get("f") else None,
            )
            for e in turn.get("tl") or ()
            if isinstance(e, Mapping)
        ]
        for s_key_e in {*step_tool_meta, *step_tool_meta_queue}:
          calls.extend(
              (
                  int(s_key_e) if s_key_e.isdigit() else None,
                  str(m.get("tool_call_id") or ""),
                  str(m.get("tool_name") or ""),
                  True,
                  _repeats_failure(m) if _meta_entry_is_failed(m) else None,
              )
              for m in transcript_mod._step_meta_candidates(
                  step_tool_meta, step_tool_meta_queue, s_key_e
              )
              if str(m.get("trace_id") or "") == turn.get("t")
          )
        return [
            c_repeats
            for c_step, c_cid, c_name, c_from_hook, c_repeats in calls
            if (
                c_cid == e_cid
                and (
                    c_step == e_sidx
                    or (not in_active_exec_e and None in (c_step, e_sidx))
                )
                if e_cid and (c_cid or c_from_hook)
                else e_has_sidx
                and c_step == e_sidx
                and _stopped_tool_compat(c_name, e_tname)
            )
        ]

      # Turns may share an execution ID. The newest one with this call is meant,
      # unless the hook repeats the failure of an older one.
      owners_e = [
          (t, repeats_e)
          for t in exec_turns_e
          for repeats_e in (_call_repeats_in(t),)
          if repeats_e
      ]
      owners_e.sort(key=lambda owner: True not in owner[1])
      if (in_active_exec_e or not pt_exec_early) and not owners_e:
        return False
      if in_active_exec_e:
        # A call of this turn without a PreToolUse looks the same, but fails in
        # another way or has a line here.
        repeated_e = True in owners_e[0][1]
        fails_anew_e = not repeated_e and False in owners_e[0][1]
        if (pt_exec_early and fails_anew_e) or _unread_line_of_hook(
            st,
            transcript_path,
            e_sidx if e_has_sidx else None,
            e_cid,
            e_result,
            repeats_failure=repeated_e,
            transcript_mod=transcript_mod,
        ):
          return False
      matched_lst: dict[str, Any] | None = (
          owners_e[0][0] if owners_e else next(iter(exec_turns_e), None)
      )
      is_last_e = matches_lst_e and matched_lst is lst_e
      in_prior_e = pt_efp12_early in prior_tx_exec_fps
      has_prior_meta_e = any(
          isinstance(m, Mapping) and str(m.get("exec_fp") or "") == pt_efp_early
          and (not open_tr_e or str(m.get("trace_id") or "") != open_tr_e)
          for m in all_metas_e
      )
      if not ((cur_tr_active_e and (matched_lst is not None or in_prior_e or has_prior_meta_e)) or (not cur_tr_active_e and not is_last_e and (matched_lst is not None or in_prior_e or has_prior_meta_e))):
        return False
      if matched_lst is not None:
        m_trace = str(matched_lst.get("t") or "")
        comp_sp_e = st.get("completed_tool_spans")
        can_startless = bool(
            e_cid
            and not any(isinstance(m, Mapping) and str(m.get("trace_id") or "") == m_trace and m.get("ended_ms") is None and str(m.get("tool_call_id") or "") == e_cid for m in all_metas_e)
            and not any(isinstance(m, Mapping) and str(m.get("tool_call_id") or "") == e_cid and str(m.get("trace_id") or "") not in ("", m_trace) for m in all_metas_e)
            and not (isinstance(comp_sp_e, Mapping) and isinstance(comp_sp_e.get(e_cid), Mapping) and str(comp_sp_e[e_cid].get("trace_id") or "") not in ("", m_trace))
            and not any(isinstance(t_c, Mapping) and str(t_c.get("id") or "") == e_cid for t_c in turn_completed_tools)
            and not any(
                isinstance(o_l, Mapping) and str(o_l.get("t") or "") != m_trace
                and any(isinstance(t_c, Mapping) and str(t_c.get("id") or "") == e_cid for t_c in (o_l.get("tl") or []))
                for o_l in (lst_e, *(prior_stopped_e if isinstance(prior_stopped_e, list) else ()))
            )
        )
        _try_handle_stopped_post_tool_use(
            allow_active_turn=True, target_lst=matched_lst, allow_startless=can_startless
        )
      return True

    # Set when this PostToolUse repeats a call of the stopped turn whose step has
    # shown up since. The step is then read in the stopped turn. `meta` is the
    # call's entry at step `step`, and `repeat` is True when the hook adds no
    # failure to what is known.
    stopped_call: dict[str, Any] = {}

    def _try_handle_stopped_post_tool_use(
        *, allow_active_turn: bool = False, target_lst: dict[str, Any] | None = None, allow_startless: bool = False
    ) -> bool:
      if not allow_active_turn and (
          st.get("turn_active", True) or st.get("turn_preseeded", False)
      ):
        return False
      lst = target_lst if target_lst is not None else st.get("last_stopped_turn")
      if not isinstance(lst, Mapping):
        return False
      lst_inv = str(lst.get("i") or "")
      lst_trace = str(lst.get("t") or "")
      lst_span = str(lst.get("s") or "")
      if not (lst_inv and lst_trace and lst_span):
        return False
      tool_call = payload.get("toolCall")
      tc_map = tool_call if isinstance(tool_call, Mapping) else {}
      tool_name = str(tc_map.get("name") or "unknown")
      tool_call_id = str(tc_map.get("id") or "")
      step_idx = payload.get("stepIdx")
      has_step_idx = (
          isinstance(step_idx, int)
          and not isinstance(step_idx, bool)
          and step_idx >= 0
      )
      if not (tool_call_id or has_step_idx):
        return False
      pt_exec_id = str(extra_1p.get("execution_id") or "")
      pt_exec_fp_open = (
          state_mod.execution_hash(pt_exec_id) if pt_exec_id else ""
      )
      open_spans_cur = st.get("open_tool_spans")
      if target_lst is None and isinstance(open_spans_cur, Mapping) and open_spans_cur:
        open_trace_cur = str(st.get("trace_id") or "")
        peek_open = dict(open_spans_cur)
        if (
            _pop_tool_span_entry(
                peek_open,
                tool_call_id,
                has_step_idx,
                step_idx,
                tool_name=tool_name,
                trace_id=open_trace_cur,
                exec_fp=pt_exec_fp_open,
                allow_id_entry=True,
            )
            is not None
        ):
          return False
      if pt_exec_id and bool(lst.get("has_x")):
        pt_exec_fp = hashlib.sha256(
            pt_exec_id.encode("utf-8", errors="replace")
        ).hexdigest()[:12]
        if pt_exec_fp != str(lst.get("x") or ""):
          return False
      lst_uh_raw = str(lst.get("uh") or "")
      undrained_lst_uh = (
          lst_uh_raw
          if (
              lst_uh_raw
              and (
                  lst.get("du") is False
                  or lst_uh_raw in pending_hook_user_hashes
              )
          )
          else ""
      )
      lst_tl = state_mod._sanitize_completed_tool_entries(
          lst.get("tl"), privacy_mode=cfg.privacy_mode
      )
      if rows:
        _record_completed_tool_rows(
            lst_tl, rows, target_inv=lst_inv, privacy_mode=cfg.privacy_mode
        )
      stopped_tool_steps_cur = {
          entry["st"]
          for entry in lst_tl
          if isinstance(entry.get("st"), int)
          and not isinstance(entry.get("st"), bool)
          and entry["st"] >= 0
      }
      new_step_unread = bool(
          not allow_active_turn
          and transcript_path
          and not bool(lst.get("df"))
          and _peek_new_unread_tool_step(
              st,
              transcript_path,
              step_idx if has_step_idx else None,
              emitted_tool_sigs,
              emitted_steps=emitted_steps,
              stopped_tool_steps=stopped_tool_steps_cur,
              tool_name=tool_name,
              tool_call_id=tool_call_id,
              undrained_user_hash=undrained_lst_uh,
              transcript_mod=transcript_mod,
              privacy_mode=cfg.privacy_mode,
          )
      )

      matching_tl_entries: list[dict[str, Any]] = []
      if tool_call_id:
        for entry in reversed(lst_tl):
          c_cid = str(entry.get("id") or "")
          c_step = entry.get("st")
          if c_cid and c_cid == tool_call_id:
            if has_step_idx and isinstance(c_step, int) and c_step != step_idx:
              continue
            matching_tl_entries.append(entry)
      if not matching_tl_entries and has_step_idx:
        for entry in reversed(lst_tl):
          c_step = entry.get("st")
          if c_step != step_idx:
            continue
          c_cid = str(entry.get("id") or "")
          c_from_hook = bool(entry.get("h"))
          if tool_call_id and c_cid and c_cid != tool_call_id:
            continue
          if tool_call_id and not c_cid and c_from_hook:
            continue
          if not _stopped_tool_compat(str(entry.get("n") or ""), tool_name):
            continue
          matching_tl_entries.append(entry)
      matched_tl: dict[str, Any] | None = (
          matching_tl_entries[0] if matching_tl_entries else None
      )

      matching_tl_spans = {
          str(e.get("sp") or "") for e in matching_tl_entries if e.get("sp")
      }
      meta_candidates: list[tuple[int | None, dict[str, Any]]] = []
      if has_step_idx:
        s_key_st = str(step_idx)
        for m in transcript_mod._step_meta_candidates(
            step_tool_meta, step_tool_meta_queue, s_key_st
        ):
          if isinstance(m, dict):
            meta_candidates.append((step_idx, m))
      elif tool_call_id:
        for mk, mv in step_tool_meta.items():
          m_step = int(mk) if mk.isdigit() else None
          if isinstance(mv, dict):
            meta_candidates.append((m_step, mv))
        for mk, mq in step_tool_meta_queue.items():
          m_step = int(mk) if mk.isdigit() else None
          if isinstance(mq, list):
            for mv in mq:
              if isinstance(mv, dict):
                meta_candidates.append((m_step, mv))

      all_matching_metas: list[tuple[int | None, dict[str, Any]]] = []
      for m_step, m in reversed(meta_candidates):
        if str(m.get("trace_id") or "") != lst_trace:
          continue
        m_span = str(m.get("span_id") or "")
        is_completed_meta = (
            m.get("ended_ms") is not None
            or (bool(m_span) and m_span in emitted_tool_spans)
            or (bool(m_span) and m_span in reconciled_tool_spans)
        )
        if not is_completed_meta:
          continue
        m_cid = str(m.get("tool_call_id") or "")
        if m_span and m_span in matching_tl_spans:
          all_matching_metas.append((m_step, m))
          continue
        if tool_call_id and m_cid:
          if m_cid != tool_call_id:
            continue
        elif tool_call_id and not m_cid:
          continue
        elif has_step_idx and m_step != step_idx:
          continue
        elif not _stopped_tool_compat(str(m.get("tool_name") or ""), tool_name):
          continue
        all_matching_metas.append((m_step, m))

      matched_metas: list[dict[str, Any]] = []
      matched_meta: dict[str, Any] | None = None
      matched_meta_step: int | None = None
      newest_tl_sp = (
          str(matched_tl.get("sp") or "") if matched_tl is not None else ""
      )
      for m_step, m in all_matching_metas:
        m_span = str(m.get("span_id") or "")
        if newest_tl_sp and m_span and m_span != newest_tl_sp:
          continue
        if (
            not newest_tl_sp
            and matched_meta is not None
            and m_span
            and str(matched_meta.get("span_id") or "")
            and m_span != str(matched_meta.get("span_id") or "")
        ):
          continue
        matched_metas.append(m)
        if matched_meta is None:
          matched_meta = m
          matched_meta_step = m_step

      is_startless = matched_tl is None and matched_meta is None
      if is_startless and not (allow_startless and tool_call_id):
        return False
      if new_step_unread and not pt_exec_id:
        call_step = step_idx
        if not has_step_idx:
          call_step = (
              matched_tl.get("st") if matched_meta is None else matched_meta_step
          )
        if (
            str(call_step) in emitted_tool_sigs
            if matched_meta is None
            else not _meta_entry_is_unreconciled(
                matched_meta, reconciled_tool_spans
            )
        ) or not _unread_lines_are_of_call(
            st,
            transcript_path,
            call_step,
            (matched_meta or {}).get("ended_ms"),
            same_id=bool(tool_call_id)
            and tool_call_id
            in (
                (matched_tl or {}).get("id"),
                (matched_meta or {}).get("tool_call_id"),
            ),
            undrained_user_hash=undrained_lst_uh,
            transcript_mod=transcript_mod,
        ):
          # The call has its step already, or the unread one is a new turn's.
          return False

      hook_error = str(payload.get("error") or "")
      hook_result = str(payload.get("result") or "")
      hook_ec = transcript_mod.extract_tool_exit_code(
          {"content": hook_result}, tool_name=tool_name
      )
      if hook_error and hook_ec == 0:
        hook_ec = None
      hook_failed = bool(hook_error) or (hook_ec is not None and hook_ec != 0)
      hook_eh_set, hook_eh = _hook_error_digests(
          hook_error,
          hook_ec,
          cfg.privacy_mode,
          sanitize_mod=state_mod.sanitize_mod,
          schema_mod=schema_mod,
      )

      already_failed = bool(
          (matched_tl is not None and matched_tl.get("f"))
          or any(
              bool(m.get("failed") or m.get("reconciled_failed"))
              for m in matched_metas
          )
      )

      lst_dirty = False
      if new_step_unread:
        if pt_exec_id and (
            str(matched_meta.get("exec_fp") or "") != pt_exec_fp_open
            if matched_meta is not None
            else not lst.get("has_x")
        ):
          return False
        # The hook names the stopped execution or one of its calls, so the call's
        # step is one of the stopped turn, however late the transcript shows it.
        if matched_meta is None or _meta_entry_is_unreconciled(
            matched_meta, reconciled_tool_spans
        ):
          call_step = step_idx if has_step_idx else matched_meta_step
          before_prompt = _unread_before_next_prompt(
              st,
              transcript_path,
              call_step,
              undrained_user_hash=undrained_lst_uh,
              transcript_mod=transcript_mod,
          )
          repeat = already_failed or not hook_failed
          if matched_meta is None and call_step is not None:
            # Only this hook gives the call's step.
            repeat = not hook_failed
            matched_meta = {
                "tool_name": str(matched_tl.get("n") or tool_name),
                "tool_call_id": tool_call_id,
                "span_id": str(matched_tl.get("sp") or ""),
                "trace_id": lst_trace,
                "exec_fp": pt_exec_fp_open,
                "ended_ms": now_ms,
                "failed": already_failed,
                "opened": bool(matched_tl.get("h")),
            }
            if matched_tl.get("ec") is not None:
              matched_meta["exit_code"] = matched_tl["ec"]
            if hook_error and cfg.privacy_mode == "full":
              matched_meta["hook_error"] = state_mod.sanitize_mod.redact_text(
                  hook_error
              )[:256]
            matched_metas.append(matched_meta)
            if str(call_step) in step_tool_meta:
              step_tool_meta_queue.setdefault(str(call_step), []).append(
                  matched_meta
              )
            else:
              step_tool_meta[str(call_step)] = matched_meta
          if before_prompt is None:
            stopped_call.update(
                step=call_step, meta=matched_meta, repeat=repeat
            )
            return False
          if any(map(transcript_mod.step_is_tool_step, before_prompt)):
            # The next turn reads the prompt, and these steps for the stopped one.
            lst = {**lst, "df": True}
            lst_dirty = True

      if matched_tl is not None and tool_call_id and not matched_tl.get("id"):
        matched_tl["id"] = tool_call_id
        lst_dirty = True

      def _save_lst_tl() -> None:
        if target_lst is not None and target_lst is not st.get("last_stopped_turn"):
          target_lst["tl"] = lst_tl[-32:]
        else:
          st["last_stopped_turn"] = {**lst, "tl": lst_tl[-32:]}

      lost_failure = False
      if (
          allow_active_turn
          and matched_tl is not None
          and matched_tl.get("sp")
          and matched_meta is None
          and has_step_idx
          and step_idx not in emitted_steps
          and str(step_idx) not in emitted_tool_sigs
          and str(step_idx) not in step_tool_meta
      ):
        # A reset of the transcript dropped the call's entry. Its late step still
        # belongs on its span in its turn. The override row tells of a failure,
        # also of one that only the dropped entry would have kept.
        lost_failure = (
            already_failed
            and matched_tl["sp"] not in emitted_tool_spans
            and (hook_failed or not hook_result)
        )
        if lost_failure and not hook_failed:
          hook_ec = matched_tl.get("ec")
        step_tool_meta[str(step_idx)] = {
            "tool_name": str(matched_tl.get("n") or tool_name),
            "tool_call_id": tool_call_id,
            "span_id": str(matched_tl["sp"]),
            "trace_id": lst_trace,
            "inv_n": state_mod._split_inv_num(lst_inv),
            "parent_span_id": lst_span,
            "exec_fp": pt_exec_fp_open,
            "ended_ms": now_ms,
        }

      if (
          not is_startless
          and (not hook_failed or already_failed)
          and not lost_failure
      ):
        if lst_dirty:
          _save_lst_tl()
        return True

      metas_by_span: dict[str, list[dict[str, Any]]] = {}
      for _, m in all_matching_metas:
        m_sp = str(m.get("span_id") or "")
        if m_sp:
          metas_by_span.setdefault(m_sp, []).append(m)

      checked_meta_ids: set[int] = {id(m) for m in matched_metas}
      is_earlier_replay = False
      for entry in matching_tl_entries[1:]:
        e_sp = str(entry.get("sp") or "")
        linked_metas = metas_by_span.get(e_sp, []) if e_sp else []
        for lm in linked_metas:
          checked_meta_ids.add(id(lm))
        entry_failed = bool(entry.get("f")) or any(
            bool(lm.get("failed") or lm.get("reconciled_failed"))
            for lm in linked_metas
        )
        if not entry_failed:
          continue
        raw_e_ec = entry.get("ec")
        cand_ec: int | None = (
            raw_e_ec
            if isinstance(raw_e_ec, int)
            and not isinstance(raw_e_ec, bool)
            and raw_e_ec != 0
            else None
        )
        cand_eh_set = _collect_entry_error_digests(
            entry, privacy_mode=cfg.privacy_mode
        )
        for lm in linked_metas:
          if cand_ec is None:
            raw_m_ec = lm.get("exit_code")
            if (
                isinstance(raw_m_ec, int)
                and not isinstance(raw_m_ec, bool)
                and raw_m_ec != 0
            ):
              cand_ec = raw_m_ec
          cand_eh_set.update(
              _collect_entry_error_digests(lm, privacy_mode=cfg.privacy_mode)
          )
        if _is_exact_failed_replay_match(
            cand_ec,
            cand_eh_set,
            hook_ec=hook_ec,
            hook_eh_set=hook_eh_set,
            hook_has_explicit_error=bool(hook_error.strip()),
        ):
          is_earlier_replay = True
          break

      if not is_earlier_replay:
        for _, m in all_matching_metas:
          if id(m) in checked_meta_ids:
            continue
          if not (m.get("failed") or m.get("reconciled_failed")):
            continue
          raw_m_ec = m.get("exit_code")
          cand_ec = (
              raw_m_ec
              if isinstance(raw_m_ec, int) and not isinstance(raw_m_ec, bool)
              else None
          )
          cand_eh_set = _collect_entry_error_digests(
              m, privacy_mode=cfg.privacy_mode
          )
          if _is_exact_failed_replay_match(
              cand_ec,
              cand_eh_set,
              hook_ec=hook_ec,
              hook_eh_set=hook_eh_set,
              hook_has_explicit_error=bool(hook_error.strip()),
          ):
            is_earlier_replay = True
            break

      if is_earlier_replay and not lost_failure:
        if lst_dirty:
          _save_lst_tl()
        return True

      if matched_tl is not None:
        matched_tl["f"] = True
        if hook_ec is not None:
          matched_tl["ec"] = hook_ec
        _store_error_digest(
            matched_tl,
            hook_eh,
            is_real=bool(hook_error),
            privacy_mode=cfg.privacy_mode,
        )
        lst_dirty = True
      for m in matched_metas:
        m["failed"] = True
        m["reconciled_failed"] = True
        if hook_ec is not None:
          m["exit_code"] = hook_ec
        _store_error_digest(
            m,
            hook_eh,
            is_real=bool(hook_error),
            privacy_mode=cfg.privacy_mode,
        )
      if is_startless:
        sl_span = _deterministic_tool_span(schema_mod, conversation_id, tool_call_id, has_step_idx, step_idx)
        sl_entry: dict[str, Any] = {"sp": sl_span, "id": tool_call_id[:128], "n": tool_name[:128], "h": True, **({"st": step_idx} if has_step_idx else {})}
        if hook_failed:
          sl_entry["f"] = True
          if hook_ec is not None:
            sl_entry["ec"] = hook_ec
          _store_error_digest(sl_entry, hook_eh, is_real=bool(hook_error), privacy_mode=cfg.privacy_mode)
        lst_tl.append(sl_entry)
        lst_dirty = True
      if lst_dirty:
        _save_lst_tl()

      orig_span = (
          str(matched_tl.get("sp") or "") if matched_tl is not None else ""
      ) or (
          str(matched_meta.get("span_id") or "") if matched_meta is not None else ""
      )
      eff_step = (
          step_idx
          if has_step_idx
          else (
              matched_tl.get("st")
              if matched_tl is not None and isinstance(matched_tl.get("st"), int)
              else matched_meta_step
          )
      )
      eff_cid = (
          tool_call_id
          or (str(matched_tl.get("id") or "") if matched_tl is not None else "")
          or (
              str(matched_meta.get("tool_call_id") or "")
              if matched_meta is not None
              else ""
          )
      )
      eff_tool_name = (
          tool_name
          if tool_name and tool_name != "unknown"
          else (
              (str(matched_tl.get("n") or "") if matched_tl is not None else "")
              or (
                  str(matched_meta.get("tool_name") or "")
                  if matched_meta is not None
                  else ""
              )
              or "unknown"
          )
      )
      if not orig_span:
        orig_span = _deterministic_tool_span(
            schema_mod,
            conversation_id,
            eff_cid,
            eff_step is not None,
            eff_step,
        )
      eff_error = hook_error
      if not eff_error and hook_ec is not None and hook_ec != 0:
        eff_error = f"Command exited with code {hook_ec}"
      content_obj: dict[str, Any] = {
          "tool": eff_tool_name,
          "tool_call_id": eff_cid,
          "result": hook_result,
          "result_bytes": len(hook_result.encode("utf-8", errors="replace")),
      }
      if hook_ec is not None:
        content_obj["exit_code"] = hook_ec
      attrs: dict[str, Any] = {
          "tool_name": eff_tool_name,
          "tool_call_id": eff_cid,
          **({} if is_startless else {"hook_failure_override": True}),
          **extra_1p,
      }
      if eff_step is not None:
        attrs["step_index"] = eff_step
      if hook_ec is not None:
        attrs["exit_code"] = hook_ec
      if eff_step is not None:
        eid_key: Any = f"{eff_step}:{orig_span}" if orig_span else eff_step
      else:
        eid_key = (
            f"{eff_cid}:{orig_span}"
            if (eff_cid and orig_span)
            else (eff_cid or orig_span or uuid.uuid4().hex)
        )
      event_id = (
          schema_mod.deterministic_event_id(conversation_id, "TOOL_COMPLETED", eid_key)
          if is_startless
          else schema_mod.deterministic_event_id(conversation_id, "TOOL_COMPLETED", eid_key, "hook_failure")
      )
      rows.append(
          schema_mod.make_row(
              event_type="TOOL_COMPLETED",
              session_id=conversation_id,
              invocation_id=lst_inv,
              trace_id=lst_trace,
              span_id=orig_span,
              parent_span_id=lst_span,
              content=content_obj,
              attributes=attrs,
              status="ERROR" if (hook_failed or not is_startless) else "OK",
              error_message=(eff_error or None) if (hook_failed or not is_startless) else None,
              event_id=event_id,
              cfg=cfg,
          )
      )
      if orig_span and orig_span not in emitted_tool_spans:
        emitted_tool_spans.append(orig_span)
        if len(emitted_tool_spans) > state_mod._MAX_EMITTED_TOOL_STEPS:
          del emitted_tool_spans[: -state_mod._MAX_EMITTED_TOOL_STEPS]
      return True

    if disabled_by_owner:
      pass
    elif event_name == "SessionStart":
      prev_tx_inode = int(st.get("transcript_inode") or 0)
      prev_tx_path_hash = str(st.get("transcript_path_hash") or "")
      prev_tx_offset = int(st.get("transcript_offset") or 0)
      ss_drained: list[bool] = []
      new_steps = _tail_transcript_into_state(
          st,
          transcript_path,
          cfg.state_dir,
          state_mod=state_mod,
          transcript_mod=transcript_mod,
          privacy_mode=cfg.privacy_mode,
          env=env_map,
          drained_out=ss_drained,
      )
      if (
          ss_drained
          and ss_drained[0]
          and _held_transcript_drained(st, state_mod=state_mod)
      ):
        # The steps blocked events left are read now, under what they kept.
        st.pop("held_steps", None)
      cur_tx_inode = int(st.get("transcript_inode") or 0)
      cur_tx_path_hash = str(st.get("transcript_path_hash") or "")
      _record_prior_transcript_path_hash(st, prev_tx_path_hash, cur_tx_path_hash)
      transcript_rotated = (
          bool(st.get("_active_cursor_reset"))
          or (prev_tx_inode > 0 and cur_tx_inode > 0 and cur_tx_inode != prev_tx_inode)
          or (
              bool(prev_tx_path_hash)
              and bool(cur_tx_path_hash)
              and cur_tx_path_hash != prev_tx_path_hash
          )
          or (prev_tx_offset > 0 and int(st.get("transcript_offset") or 0) < prev_tx_offset)
      )
      _follow_steps(new_steps, renumbered=transcript_rotated)
      _timed(lambda t: t.session_started(llm_timing, os.path.isfile(transcript_path)))
      has_existing_ids = bool(
          st.get("trace_id")
          and st.get("invocation_id")
          and st.get("invocation_span_id")
      )
      session_last_user = transcript_mod.extract_user_request_text(
          str(payload.get("lastUserInput") or "")
      )
      session_last_user_hash = (
          transcript_mod.user_input_hash(session_last_user)
          if session_last_user
          else ""
      )
      active_hash = str(st.get("turn_user_hash") or "")
      awaiting_user_input = bool(st.get("turn_awaiting_user_input", False))
      preserve_live_turn = False
      if bool(st.get("turn_active", False)) and has_existing_ids:
        if awaiting_user_input:
          if not transcript_rotated:
            preserve_live_turn = True
        elif not active_hash:
          if not session_last_user_hash:
            preserve_live_turn = True
        elif not session_last_user_hash or active_hash == session_last_user_hash:
          preserve_live_turn = True
      if bool(st.get("_active_cursor_reset")) or (
          transcript_rotated and not preserve_live_turn
      ):
        emitted_steps.clear()
        emitted_tool_steps.clear()
        emitted_tool_spans.clear()
        reconciled_tool_spans.clear()
        emitted_tool_sigs.clear()
        unhooked_tool_steps.clear()
        emitted_planner_steps.clear()
        step_tool_meta.clear()
        step_tool_meta_queue.clear()
        planner_tool_calls.clear()
        used_planner_slots.clear()
        explicit_used_planner_slots.clear()
        pending_planner_tool_names.clear()
        st["turn_emitted_tx_count"] = 0
      if transcript_rotated and not new_steps and not preserve_live_turn:
        _snapshot_prior_turn_identity()
        awaiting_emitted_steps.clear()
        st["current_call_index"] = None
        pending_llm_call_indices.clear()
        llm_call_bounds.clear()
        emitted_planner_call_indices.clear()
        emitted_planner_step_calls.clear()
        emitted_planner_step_records.clear()
        recent_fallbacks.clear()
        completed_exec_calls.clear()
        last_turn_completed_calls.clear()
        _archive_stopped_turn(st)
        st["last_stopped_turn"] = {}
        st["turn_had_post_inv"] = False
        st["turn_had_tx_planner"] = False
        st["turn_emitted_tx_count"] = 0
        st["turn_transcript_rotated"] = False
      if new_steps:
        user_indices = [
            idx
            for idx, step in enumerate(new_steps)
            if _is_unemitted_user_input(step, emitted_steps)
        ]

        def _emit_segment(
            seg_steps: list[dict[str, Any]],
            *,
            inv_id: str | None,
            t_id: str | None,
            p_span: str | None,
            record_transcript_hashes: bool,
            planner_call_indices: list[int | None] | None = None,
            planner_call_inferred: list[bool] | None = None,
            track_emitted_calls: bool = False,
            planner_meta_out: list[dict[str, int | None]] | None = None,
        ) -> list[dict[str, Any]]:
          if not seg_steps:
            return []
          seg_planner_meta: list[dict[str, int | None]] = (
              planner_meta_out if planner_meta_out is not None else []
          )
          seg_rows = _rows_for(
              seg_steps,
              cfg,
              conversation_id,
              invocation_id=inv_id,
              trace_id=t_id,
              parent_span_id=p_span,
              emitted_steps=emitted_steps,
              emitted_planner_steps=emitted_planner_steps,
              pending_user_input_hashes=pending_hook_user_hashes,
              transcript_emitted_user_hashes=(
                  transcript_emitted_user_hashes
                  if record_transcript_hashes
                  else None
              ),
              step_tool_meta=step_tool_meta,
              pending_planner_tool_names=pending_planner_tool_names,
              planner_call_indices=planner_call_indices,
              planner_call_inferred=planner_call_inferred,
              emitted_planner_meta=seg_planner_meta,
              hook_context=payload,
          )
          if track_emitted_calls:
            _record_emitted_planner_calls(
                seg_rows,
                emitted_planner_call_indices,
                emitted_planner_step_calls,
                emitted_planner_meta=seg_planner_meta,
            )
            _record_completed_turn_calls(
                seg_steps,
                seg_planner_meta,
                last_turn_completed_calls,
                privacy_mode=cfg.privacy_mode,
                sanitize_mod=state_mod.sanitize_mod,
                fallback_model=model_name,
                execution_id=str(
                    extra_1p.get("execution_id") or st.get("turn_execution_id") or ""
                ),
                invocation_id=str(inv_id or ""),
                user_hash=str(st.get("turn_user_hash") or ""),
                user_hash_fn=transcript_mod.user_input_hash,
                step_records=emitted_planner_step_records,
            )
            _record_completed_exec_calls(
                completed_exec_calls,
                inv_id,
                str(extra_1p.get("execution_id") or st.get("turn_execution_id") or ""),
                seg_planner_meta,
            )
            if any(not m.get("is_error") for m in seg_planner_meta):
              st["turn_had_tx_planner"] = True
            if seg_planner_meta:
              st["turn_emitted_tx_count"] = _advance_turn_tx_floor(
                  int(st.get("turn_emitted_tx_count") or 0),
                  seg_planner_meta,
              )
          return seg_rows

        def _emit_backlog_turn(
            seg_steps: list[dict[str, Any]],
            *,
            preserve_turn_user_hash: str = "",
        ) -> None:
          seg_inv_num = _alloc_invocation_num(st)
          seg_trace = schema_mod.deterministic_span(
              f"agy:trace:{conversation_id}:{seg_inv_num}", chars=32
          )
          seg_inv_id = f"{conversation_id}:inv-{seg_inv_num}"
          seg_span = schema_mod.deterministic_span(
              f"agy:invspan:{conversation_id}:{seg_inv_num}", chars=16
          )
          if not preserve_live_turn:
            _snapshot_prior_turn_identity(
                completed_steps=() if preserve_turn_user_hash else seg_steps
            )
            _clear_reply_text(st)
            _update_last_assistant_from_steps(
                st, seg_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
            )
            st["invocation_num"] = seg_inv_num
            st["trace_id"] = seg_trace
            st["invocation_id"] = seg_inv_id
            st["invocation_span_id"] = seg_span
            st["invocation_start_ms"] = 0
            st["turn_started_ms"] = 0
            st["turn_active"] = False
            st["turn_awaiting_user_input"] = False
            awaiting_emitted_steps.clear()
            st["turn_preseeded"] = False
            st["turn_preseed_textless"] = False
            st["turn_preseed_user_step_index"] = None
            st["backlog_post_inv_seen"] = False
            st["turn_user_hash"] = preserve_turn_user_hash
            st["turn_execution_id"] = ""
            st["fallback_seq"] = 0
            st["current_call_index"] = None
            pending_llm_call_indices.clear()
            llm_call_bounds.clear()
            emitted_planner_call_indices.clear()
            emitted_planner_step_calls.clear()
            emitted_planner_step_records.clear()
            transcript_emitted_user_hashes.clear()
            stop_retry_replies.clear()
            stop_retry_destinations.clear()
            last_turn_completed_calls.clear()
            _archive_stopped_turn(st)
            st["last_stopped_turn"] = {}
            st["turn_had_post_inv"] = False
            st["turn_had_tx_planner"] = False
            st["turn_emitted_tx_count"] = 0
            st["turn_transcript_rotated"] = False
          backlog_meta: list[dict[str, int | None]] = []
          rows.extend(
              _emit_segment(
                  seg_steps,
                  inv_id=seg_inv_id,
                  t_id=seg_trace,
                  p_span=seg_span,
                  record_transcript_hashes=False,
                  planner_call_indices=[],
                  planner_meta_out=backlog_meta,
              )
          )
          if not preserve_live_turn:
            _record_completed_turn_calls(
                seg_steps,
                backlog_meta,
                last_turn_completed_calls,
                privacy_mode=cfg.privacy_mode,
                sanitize_mod=state_mod.sanitize_mod,
                fallback_model=model_name,
                execution_id="",
                invocation_id=seg_inv_id,
                user_hash=preserve_turn_user_hash,
                user_hash_fn=transcript_mod.user_input_hash,
                step_records=emitted_planner_step_records,
            )
            if any(not m.get("is_error") for m in backlog_meta):
              st["turn_had_tx_planner"] = True
            if backlog_meta:
              st["turn_emitted_tx_count"] = _advance_turn_tx_floor(
                  int(st.get("turn_emitted_tx_count") or 0),
                  backlog_meta,
              )

        if not user_indices:
          if transcript_rotated:
            repeats_live_prompt = bool(
                preserve_live_turn
                and active_hash
                and (
                    not session_last_user_hash
                    or session_last_user_hash == active_hash
                )
                and _steps_repeat_prompt_hash(
                    new_steps, active_hash, transcript_mod
                )
            )
            matches_live_rotated_turn = repeats_live_prompt or (
                preserve_live_turn
                and _rotated_steps_match_live_turn(
                    new_steps,
                    state=st,
                    emitted_steps=emitted_steps,
                    pending_llm_call_indices=pending_llm_call_indices,
                    emitted_planner_call_indices=emitted_planner_call_indices,
                    step_tool_meta=step_tool_meta,
                    open_tool_spans=st.get("open_tool_spans", {}),
                )
            )
            if matches_live_rotated_turn:
              _update_last_assistant_from_steps(
                  st, new_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
              )
              seg_call_inferred: list[bool] = []
              seg_call_indices = (
                  _planner_call_indices_for_steps(
                      st,
                      new_steps,
                      pending_llm_call_indices,
                      emitted_steps=emitted_steps,
                      emitted_planner_call_indices=emitted_planner_call_indices,
                      inferred_out=seg_call_inferred,
                  )
                  if has_existing_ids
                  else []
              )
              seg_rows = _emit_segment(
                  new_steps,
                  inv_id=str(st["invocation_id"]) if has_existing_ids else None,
                  t_id=str(st["trace_id"]) if has_existing_ids else None,
                  p_span=str(st["invocation_span_id"]) if has_existing_ids else None,
                  record_transcript_hashes=False,
                  planner_call_indices=seg_call_indices,
                  planner_call_inferred=seg_call_inferred,
                  track_emitted_calls=has_existing_ids,
              )
              rows.extend(seg_rows)
            elif preserve_live_turn:
              awaiting_emitted_steps.clear()
              _emit_backlog_turn(new_steps)
            else:
              _snapshot_prior_turn_identity(completed_steps=new_steps)
              awaiting_emitted_steps.clear()
              st["current_call_index"] = None
              pending_llm_call_indices.clear()
              llm_call_bounds.clear()
              emitted_planner_call_indices.clear()
              emitted_planner_step_calls.clear()
              emitted_planner_step_records.clear()
              recent_fallbacks.clear()
              completed_exec_calls.clear()
              last_turn_completed_calls.clear()
              _archive_stopped_turn(st)
              st["last_stopped_turn"] = {}
              st["turn_had_post_inv"] = False
              st["turn_had_tx_planner"] = False
              st["turn_emitted_tx_count"] = 0
              st["turn_transcript_rotated"] = False
              _update_last_assistant_from_steps(
                  st, new_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
              )
              seg_rows = _emit_segment(
                  new_steps,
                  inv_id=str(st["invocation_id"]) if has_existing_ids else None,
                  t_id=str(st["trace_id"]) if has_existing_ids else None,
                  p_span=str(st["invocation_span_id"]) if has_existing_ids else None,
                  record_transcript_hashes=False,
                  planner_call_indices=[],
                  track_emitted_calls=has_existing_ids,
              )
              if not has_existing_ids and seg_rows:
                st["invocation_num"] = max(int(st.get("invocation_num") or 0), 1)
                st["max_invocation_num"] = max(
                    int(st.get("max_invocation_num") or 0), st["invocation_num"]
                )
              if any(
                  r.get("event_type") in ("LLM_RESPONSE", "USER_MESSAGE_RECEIVED")
                  or r.get("event_id") in relabeled_ids
                  for r in seg_rows
              ):
                _archive_stopped_turn(st)
                st["last_stopped_turn"] = {}
              rows.extend(seg_rows)
          else:
            _update_last_assistant_from_steps(
                st, new_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
            )
            seg_call_inferred = []
            seg_call_indices = (
                _planner_call_indices_for_steps(
                    st,
                    new_steps,
                    pending_llm_call_indices,
                    emitted_steps=emitted_steps,
                    emitted_planner_call_indices=emitted_planner_call_indices,
                    strict_ambiguous=not bool(st.get("turn_active", False)),
                    inferred_out=seg_call_inferred,
                )
                if has_existing_ids
                else []
            )
            prev_emitted_before_seg = set(emitted_steps)
            seg_rows = _emit_segment(
                new_steps,
                inv_id=str(st["invocation_id"]) if has_existing_ids else None,
                t_id=str(st["trace_id"]) if has_existing_ids else None,
                p_span=str(st["invocation_span_id"]) if has_existing_ids else None,
                record_transcript_hashes=False,
                planner_call_indices=seg_call_indices,
                planner_call_inferred=seg_call_inferred,
                track_emitted_calls=has_existing_ids,
            )
            if has_existing_ids and bool(st.get("turn_awaiting_user_input", False)):
              awaiting_emitted_steps.update(
                  x for x in (emitted_steps - prev_emitted_before_seg) if x >= 0
              )
            if not has_existing_ids and seg_rows:
              st["invocation_num"] = max(int(st.get("invocation_num") or 0), 1)
              st["max_invocation_num"] = max(
                  int(st.get("max_invocation_num") or 0), st["invocation_num"]
              )
            if any(
                r.get("event_type") in ("LLM_RESPONSE", "USER_MESSAGE_RECEIVED")
                or r.get("event_id") in relabeled_ids
                for r in seg_rows
            ):
              _archive_stopped_turn(st)
              st["last_stopped_turn"] = {}
            rows.extend(seg_rows)
        else:
          if transcript_rotated and not preserve_live_turn:
            _snapshot_prior_turn_identity()
            st["current_call_index"] = None
            pending_llm_call_indices.clear()
            llm_call_bounds.clear()
            emitted_planner_call_indices.clear()
            emitted_planner_step_calls.clear()
            emitted_planner_step_records.clear()
            recent_fallbacks.clear()
            completed_exec_calls.clear()
            last_turn_completed_calls.clear()
            _archive_stopped_turn(st)
            st["last_stopped_turn"] = {}
            st["turn_had_post_inv"] = False
            st["turn_had_tx_planner"] = False
            st["turn_emitted_tx_count"] = 0
            st["turn_transcript_rotated"] = False
          first_u = user_indices[0]
          last_u = user_indices[-1]
          had_prefix_rows = False
          tracked_tool_steps = _tracked_tool_step_indices(
              step_tool_meta, st.get("open_tool_spans", {})
          )
          # 1. Flush trailing steps before the first USER_INPUT under prior turn
          #    IDs (if any) without forcing them onto the newly pre-seeded turn.
          if first_u > 0:
            prefix_steps = new_steps[:first_u]
            prefix_matches_live_rot = bool(
                transcript_rotated
                and preserve_live_turn
                and _rotated_steps_match_live_turn(
                    prefix_steps,
                    state=st,
                    emitted_steps=emitted_steps,
                    pending_llm_call_indices=pending_llm_call_indices,
                    emitted_planner_call_indices=emitted_planner_call_indices,
                    step_tool_meta=step_tool_meta,
                    open_tool_spans=st.get("open_tool_spans", {}),
                )
            )
            if transcript_rotated and preserve_live_turn and not prefix_matches_live_rot:
              _emit_backlog_turn(prefix_steps)
            else:
              _update_last_assistant_from_steps(
                  st, prefix_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
              )
              prefix_call_inferred: list[bool] = []
              prefix_call_indices = (
                  _planner_call_indices_for_steps(
                      st,
                      prefix_steps,
                      pending_llm_call_indices,
                      emitted_steps=emitted_steps,
                      emitted_planner_call_indices=emitted_planner_call_indices,
                      strict_ambiguous=not bool(st.get("turn_active", False)),
                      inferred_out=prefix_call_inferred,
                  )
                  if has_existing_ids and (not transcript_rotated or prefix_matches_live_rot)
                  else []
              )
              prev_emitted_before_prefix = set(emitted_steps)
              prefix_rows = _emit_segment(
                  prefix_steps,
                  inv_id=str(st["invocation_id"]) if has_existing_ids else None,
                  t_id=str(st["trace_id"]) if has_existing_ids else None,
                  p_span=str(st["invocation_span_id"]) if has_existing_ids else None,
                  record_transcript_hashes=False,
                  planner_call_indices=prefix_call_indices,
                  planner_call_inferred=prefix_call_inferred,
                  track_emitted_calls=has_existing_ids,
              )
              if (
                  has_existing_ids
                  and awaiting_user_input
                  and not transcript_rotated
                  and not tracked_tool_steps
              ):
                awaiting_emitted_steps.update(
                    x
                    for x in (emitted_steps - prev_emitted_before_prefix)
                    if x >= 0
                )
              if not has_existing_ids and prefix_rows:
                st["invocation_num"] = max(int(st.get("invocation_num") or 0), 1)
                st["max_invocation_num"] = max(
                    int(st.get("max_invocation_num") or 0), st["invocation_num"]
                )
              rows.extend(prefix_rows)
              had_prefix_rows = bool(prefix_rows)
              if (
                  not awaiting_user_input
                  and active_hash not in pending_hook_user_hashes
                  and not transcript_rotated
                  and had_prefix_rows
              ):
                preserve_live_turn = False

          # 2. Emit earlier USER_INPUT turns in the backlog batch under their
          #    own deterministic per-turn IDs (or under the matching prior
          #    hook turn's IDs when it is a late flush of a hook-emitted prompt).
          for seg_start, seg_end in zip(user_indices[:-1], user_indices[1:]):
            seg_steps = new_steps[seg_start:seg_end]
            seg_u_text = transcript_mod.extract_user_request_text(
                str(seg_steps[0].get("content") or "")
            )
            seg_u_hash = (
                transcript_mod.user_input_hash(seg_u_text) if seg_u_text else ""
            )
            if (
                has_existing_ids
                and seg_u_hash
                and seg_u_hash in pending_hook_user_hashes
            ):
              seg_t_id, seg_inv_id, seg_span = _pop_pending_hook_turn_ids(
                  pending_hook_turns, seg_u_hash, conversation_id, st
              )
              is_current_inv = seg_inv_id == st.get("invocation_id")
              _update_last_assistant_from_steps(
                  st, seg_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
              )
              seg_call_inferred = []
              seg_call_indices = (
                  _planner_call_indices_for_steps(
                      st,
                      seg_steps,
                      pending_llm_call_indices,
                      emitted_steps=emitted_steps,
                      emitted_planner_call_indices=emitted_planner_call_indices,
                      inferred_out=seg_call_inferred,
                  )
                  if is_current_inv
                  else []
              )
              rows.extend(
                  _emit_segment(
                      seg_steps,
                      inv_id=seg_inv_id,
                      t_id=seg_t_id,
                      p_span=seg_span,
                      record_transcript_hashes=False,
                      planner_call_indices=seg_call_indices,
                      planner_call_inferred=seg_call_inferred,
                      track_emitted_calls=is_current_inv,
                  )
              )
              if is_current_inv:
                preserve_live_turn = False
            elif (
                preserve_live_turn
                and awaiting_user_input
                and has_existing_ids
                and tracked_tool_steps
                and any(
                    transcript_mod.step_is_tool_step(s)
                    and isinstance(s.get("step_index"), int)
                    and not isinstance(s.get("step_index"), bool)
                    and s.get("step_index") in tracked_tool_steps
                    for s in seg_steps[1:]
                )
            ):
              st["turn_user_hash"] = seg_u_hash
              st["turn_awaiting_user_input"] = False
              awaiting_user_input = False
              awaiting_emitted_steps.clear()
              _update_last_assistant_from_steps(
                  st, seg_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
              )
              seg_call_inferred = []
              seg_call_indices = _planner_call_indices_for_steps(
                  st,
                  seg_steps,
                  pending_llm_call_indices,
                  emitted_steps=emitted_steps,
                  emitted_planner_call_indices=emitted_planner_call_indices,
                  inferred_out=seg_call_inferred,
              )
              rows.extend(
                  _emit_segment(
                      seg_steps,
                      inv_id=str(st["invocation_id"]),
                      t_id=str(st["trace_id"]),
                      p_span=str(st["invocation_span_id"]),
                      record_transcript_hashes=False,
                      planner_call_indices=seg_call_indices,
                      planner_call_inferred=seg_call_inferred,
                      track_emitted_calls=True,
                  )
              )
              preserve_live_turn = False
            else:
              _emit_backlog_turn(seg_steps)

          # 3. Inspect the final USER_INPUT slice: only pre-seed if it is the
          #    live turn starting now.
          live_steps = new_steps[last_u:]
          live_step_idx = state_mod._sanitize_step_index(
              live_steps[0].get("step_index")
          )
          final_u_text = transcript_mod.extract_user_request_text(
              str(live_steps[0].get("content") or "")
          )
          final_u_hash = (
              transcript_mod.user_input_hash(final_u_text) if final_u_text else ""
          )
          is_late_prior_hook_flush = (
              bool(final_u_hash)
              and final_u_hash in pending_hook_user_hashes
              and has_existing_ids
          )
          has_live_tool_step = any(
              transcript_mod.step_is_tool_step(s) for s in live_steps[1:]
          )
          if (
              preserve_live_turn
              and awaiting_user_input
              and not is_late_prior_hook_flush
              and (
                  (
                      live_step_idx is not None
                      and bool(tracked_tool_steps)
                      and live_step_idx > max(tracked_tool_steps)
                  )
                  or (
                      live_step_idx is not None
                      and bool(awaiting_emitted_steps)
                      and live_step_idx > max(awaiting_emitted_steps)
                  )
                  or (
                      not tracked_tool_steps
                      and not has_live_tool_step
                      and (len(user_indices) > 1 or had_prefix_rows)
                  )
              )
          ):
            preserve_live_turn = False
            awaiting_user_input = False
          if (
              preserve_live_turn
              and not awaiting_user_input
              and not is_late_prior_hook_flush
              and (
                  not active_hash
                  or active_hash not in pending_hook_user_hashes
              )
              and not transcript_rotated
              and (
                  (
                      live_step_idx is not None
                      and bool(emitted_steps)
                      and live_step_idx > max(emitted_steps)
                  )
                  or (
                      bool(final_u_hash)
                      and final_u_hash != active_hash
                      and _is_live_turn_candidate(
                          live_steps,
                          session_last_user_hash,
                          pending_hook_user_hashes,
                          transcript_mod,
                      )
                  )
              )
          ):
            preserve_live_turn = False
          if is_late_prior_hook_flush:
            late_t_id, late_inv_id, late_span = _pop_pending_hook_turn_ids(
                pending_hook_turns, final_u_hash, conversation_id, st
            )
            is_current_inv = late_inv_id == st.get("invocation_id")
            _update_last_assistant_from_steps(
                st, live_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
            )
            late_call_inferred: list[bool] = []
            late_call_indices = (
                _planner_call_indices_for_steps(
                    st,
                    live_steps,
                    pending_llm_call_indices,
                    emitted_steps=emitted_steps,
                    emitted_planner_call_indices=emitted_planner_call_indices,
                    inferred_out=late_call_inferred,
                )
                if is_current_inv
                else []
            )
            rows.extend(
                _emit_segment(
                    live_steps,
                    inv_id=late_inv_id,
                    t_id=late_t_id,
                    p_span=late_span,
                    record_transcript_hashes=False,
                    planner_call_indices=late_call_indices,
                    planner_call_inferred=late_call_inferred,
                    track_emitted_calls=is_current_inv,
                )
            )
          elif (
              preserve_live_turn
              and awaiting_user_input
              and bool(st.get("turn_active", False))
              and not active_hash
              and has_existing_ids
              and _is_live_turn_candidate(
                  live_steps,
                  session_last_user_hash,
                  pending_hook_user_hashes,
                  transcript_mod,
                  step_tool_meta=step_tool_meta,
                  open_tool_spans=st.get("open_tool_spans", {}),
                  emitted_steps=emitted_steps,
              )
          ):
            st["turn_user_hash"] = final_u_hash
            st["turn_awaiting_user_input"] = False
            awaiting_emitted_steps.clear()
            _update_last_assistant_from_steps(
                st, live_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
            )
            live_call_inferred: list[bool] = []
            live_call_indices = _planner_call_indices_for_steps(
                st,
                live_steps,
                pending_llm_call_indices,
                emitted_steps=emitted_steps,
                emitted_planner_call_indices=emitted_planner_call_indices,
                inferred_out=live_call_inferred,
            )
            rows.extend(
                _emit_segment(
                    live_steps,
                    inv_id=str(st["invocation_id"]),
                    t_id=str(st["trace_id"]),
                    p_span=str(st["invocation_span_id"]),
                    record_transcript_hashes=False,
                    planner_call_indices=live_call_indices,
                    planner_call_inferred=live_call_inferred,
                    track_emitted_calls=True,
                )
            )
          elif (
              transcript_rotated
              and preserve_live_turn
              and active_hash
              and final_u_hash == active_hash
              and (
                  not session_last_user_hash
                  or session_last_user_hash == active_hash
              )
              and has_existing_ids
          ):
            if live_step_idx is not None:
              emitted_steps.add(live_step_idx)
            tail_live_steps = live_steps[1:]
            _update_last_assistant_from_steps(
                st,
                tail_live_steps,
                state_mod=state_mod,
                privacy_mode=cfg.privacy_mode,
            )
            live_call_indices = _planner_call_indices_for_steps(
                st,
                tail_live_steps,
                pending_llm_call_indices,
                emitted_steps=emitted_steps,
                emitted_planner_call_indices=emitted_planner_call_indices,
            )
            rows.extend(
                _emit_segment(
                    tail_live_steps,
                    inv_id=str(st["invocation_id"]),
                    t_id=str(st["trace_id"]),
                    p_span=str(st["invocation_span_id"]),
                    record_transcript_hashes=False,
                    planner_call_indices=live_call_indices,
                    track_emitted_calls=True,
                )
            )
          elif (
              not preserve_live_turn
              and _is_live_turn_candidate(
                  live_steps,
                  session_last_user_hash,
                  pending_hook_user_hashes,
                  transcript_mod,
              )
          ):
            _snapshot_prior_turn_identity()
            _clear_reply_text(st)
            stop_retry_replies.clear()
            stop_retry_destinations.clear()
            last_turn_completed_calls.clear()
            _archive_stopped_turn(st)
            st["last_stopped_turn"] = {}
            st["turn_had_post_inv"] = False
            st["turn_had_tx_planner"] = False
            st["turn_emitted_tx_count"] = 0
            st["turn_transcript_rotated"] = bool(transcript_rotated)
            pre_inv_num = _alloc_invocation_num(st)
            st["invocation_num"] = pre_inv_num
            st["trace_id"] = uuid.uuid4().hex
            st["invocation_id"] = f"{conversation_id}:inv-{pre_inv_num}"
            st["invocation_span_id"] = uuid.uuid4().hex[:16]
            st["invocation_start_ms"] = now_ms
            st["turn_started_ms"] = 0
            st["turn_active"] = False
            st["turn_awaiting_user_input"] = False
            awaiting_emitted_steps.clear()
            st["turn_preseeded"] = True
            st["turn_preseed_user_step_index"] = live_step_idx
            st["turn_preseed_textless"] = bool(
                not final_u_hash
                and (live_steps[0].get("media") or live_step_idx is not None)
            )
            st["backlog_post_inv_seen"] = False
            st["turn_user_hash"] = final_u_hash
            st["turn_execution_id"] = ""
            st["fallback_seq"] = 0
            st["current_call_index"] = None
            st["pre_inv_step_baseline"] = max(
                (max(emitted_planner_steps) + 1) if emitted_planner_steps else 0,
                (live_step_idx + 1) if live_step_idx is not None else 0,
            )
            pending_llm_call_indices.clear()
            llm_call_bounds.clear()
            emitted_planner_call_indices.clear()
            emitted_planner_step_calls.clear()
            emitted_planner_step_records.clear()
            transcript_emitted_user_hashes.clear()
            _update_last_assistant_from_steps(
                st, live_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
            )
            rows.extend(
                _emit_segment(
                    live_steps,
                    inv_id=st["invocation_id"],
                    t_id=st["trace_id"],
                    p_span=st["invocation_span_id"],
                    record_transcript_hashes=True,
                    planner_call_indices=[],
                    track_emitted_calls=True,
                )
            )
          else:
            # Preserve the last segment's prompt hash alongside its turn IDs
            # when it could still be continued (e.g. a force_continue hook
            # after a non-tool PLANNER_RESPONSE), unless SessionStart already
            # saw a different prompt or a pending hook turn owns this hash.
            preserve_hash = (
                final_u_hash
                if (
                    final_u_hash
                    and final_u_hash not in pending_hook_user_hashes
                    and not preserve_live_turn
                    and (
                        not session_last_user_hash
                        or final_u_hash == session_last_user_hash
                    )
                )
                else ""
            )
            _emit_backlog_turn(live_steps, preserve_turn_user_hash=preserve_hash)
      session_meta: dict[str, Any] = {}
      if cwd:
        session_meta["cwd"] = cwd
      if workspace_paths:
        session_meta["workspace_paths"] = workspace_paths
      if model_name:
        session_meta["model_name"] = model_name
      if cfg.record_hostname:
        try:
          session_meta["host_name"] = socket.gethostname()
        except OSError:
          pass
      rows.append(
          schema_mod.make_row(
              event_type="STATE_DELTA",
              session_id=conversation_id,
              span_id=uuid.uuid4().hex[:16],
              content={"session_start": True},
              attributes={"session_metadata": session_meta, **extra_1p},
              status="OK",
              cfg=cfg,
          )
      )
      st["session_started"] = True

    elif event_name == "PreInvocation":
      raw_mc = payload.get("invocationNum")
      model_call_num = (
          raw_mc
          if (
              isinstance(raw_mc, int)
              and not isinstance(raw_mc, bool)
              and raw_mc >= 0
          )
          else None
      )
      last_user = transcript_mod.extract_user_request_text(
          str(payload.get("lastUserInput") or "")
      )
      uhash = transcript_mod.user_input_hash(last_user) if last_user else ""
      raw_init_steps = payload.get("initialNumSteps")
      explicit_initial_num_steps = (
          raw_init_steps
          if isinstance(raw_init_steps, int)
          and not isinstance(raw_init_steps, bool)
          and raw_init_steps >= 0
          else None
      )
      initial_num_steps = explicit_initial_num_steps or 0

      has_active_ids = bool(
          st.get("trace_id")
          and st.get("invocation_id")
          and st.get("invocation_span_id")
      )

      pre_init_path_hash = str(st.get("transcript_path_hash") or "")
      preseed_hash = str(st.get("turn_user_hash") or "")
      if (
          not preseed_hash
          and bool(st.get("turn_preseeded", False))
          and transcript_emitted_user_hashes
      ):
        preseed_hash = str(transcript_emitted_user_hashes[-1] or "")
      prompt_matches_preseed = bool(
          preseed_hash and uhash and uhash == preseed_hash
      )
      pretailed_steps: list[dict[str, Any]] | None = None
      preseed_step_idx = state_mod._sanitize_step_index(
          st.get("turn_preseed_user_step_index")
      )
      is_textless_preseed_adopt = False
      if (
          not prompt_matches_preseed
          and bool(st.get("turn_preseeded", False))
          and has_active_ids
          and not bool(st.get("turn_active", False))
          and not preseed_hash
          and not uhash
          and bool(st.get("turn_preseed_textless", False))
          and (model_call_num is None or model_call_num == 0)
          and (
              preseed_step_idx is None
              or (
                  preseed_step_idx in emitted_steps
                  and (
                      explicit_initial_num_steps is None
                      or explicit_initial_num_steps >= preseed_step_idx + 1
                  )
              )
          )
      ):
        pretailed_steps = _tail_transcript_into_state(
            st,
            transcript_path,
            cfg.state_dir,
            state_mod=state_mod,
            transcript_mod=transcript_mod,
            privacy_mode=cfg.privacy_mode,
            env=env_map,
            request_hash=turn_request_hash,
        )
        eff_preseed_emitted = (
            set() if bool(st.get("_active_cursor_reset")) else emitted_steps
        )
        has_new_user_input = any(
            _is_unemitted_user_input(s, eff_preseed_emitted)
            for s in pretailed_steps
        )
        if not has_new_user_input:
          is_textless_preseed_adopt = True
      is_adopt_preseeded = (
          bool(st.get("turn_preseeded", False))
          and has_active_ids
          and not bool(st.get("turn_active", False))
          and (prompt_matches_preseed or is_textless_preseed_adopt)
      )
      is_continuation = (
          not is_adopt_preseeded
          and bool(st.get("turn_active", False))
          and has_active_ids
          and model_call_num is not None
          and model_call_num > 0
      )
      is_adopt_backlog_continuation = False
      if (
          not is_adopt_preseeded
          and not is_continuation
          and not bool(st.get("turn_active", False))
          and not bool(st.get("turn_preseeded", False))
          and has_active_ids
          and model_call_num is not None
          and model_call_num > 0
          and bool(preseed_hash)
          and prompt_matches_preseed
      ):
        pretailed_steps = _tail_transcript_into_state(
            st,
            transcript_path,
            cfg.state_dir,
            state_mod=state_mod,
            transcript_mod=transcript_mod,
            privacy_mode=cfg.privacy_mode,
            env=env_map,
        )
        eff_backlog_emitted = (
            set() if bool(st.get("_active_cursor_reset")) else emitted_steps
        )
        has_new_user_input = any(
            _is_unemitted_user_input(s, eff_backlog_emitted)
            for s in pretailed_steps
        )
        has_continuation_evidence = (not has_new_user_input) and (
            bool(st.get("backlog_post_inv_seen", False))
            or bool(pretailed_steps)
        )
        if has_continuation_evidence:
          is_adopt_backlog_continuation = True

      if is_continuation:
        trace_id = str(st["trace_id"])
        inv_id = str(st["invocation_id"])
        inv_span = str(st["invocation_span_id"])

        pre_cont_path = str(st.get("transcript_path") or "")
        pre_cont_hash = str(st.get("transcript_path_hash") or "")
        pre_cont_off = int(st.get("transcript_offset") or 0)
        pre_cont_ino = int(st.get("transcript_inode") or 0)
        new_steps = _tail_transcript_into_state(
            st,
            transcript_path,
            cfg.state_dir,
            state_mod=state_mod,
            transcript_mod=transcript_mod,
            privacy_mode=cfg.privacy_mode,
            env=env_map,
        )
        pre_reconciled_meta: list[dict[str, int | None]] = []
        if bool(st.get("_active_cursor_reset")):
          emitted_steps.clear()
          emitted_tool_steps.clear()
          emitted_tool_spans.clear()
          reconciled_tool_spans.clear()
          emitted_tool_sigs.clear()
          unhooked_tool_steps.clear()
          emitted_planner_steps.clear()
          step_tool_meta.clear()
          step_tool_meta_queue.clear()
          planner_tool_calls.clear()
          used_planner_slots.clear()
          explicit_used_planner_slots.clear()
          pending_planner_tool_names.clear()
          st["turn_emitted_tx_count"] = 0
          st["turn_transcript_rotated"] = True
          pre_reconciled_meta = _reconcile_active_cursor_reset_steps(
              new_steps,
              inv_id,
              active_call_num=model_call_num,
              active_is_pre_inv=True,
          )
        elif _transcript_cursor_rotated(
            pre_cont_path, pre_cont_hash, pre_cont_off, pre_cont_ino, st
        ):
          _clear_per_file_step_tracking(inv_id)
          st["pre_inv_step_baseline"] = 0
          st["turn_transcript_rotated"] = True
        _record_prior_transcript_path_hash(
            st, pre_init_path_hash, str(st.get("transcript_path_hash") or "")
        )
        _update_last_assistant_from_steps(
            st, new_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
        )
        pre_planner_meta: list[dict[str, int | None]] = []
        _follow_steps(new_steps)
        if new_steps:
          prev_emitted_before_pre = set(emitted_steps)
          pre_call_inferred: list[bool] = []
          pre_call_indices = _planner_call_indices_for_steps(
              st,
              new_steps,
              pending_llm_call_indices,
              emitted_steps=emitted_steps,
              emitted_planner_call_indices=emitted_planner_call_indices,
              inferred_out=pre_call_inferred,
          )
          emitted_pre_rows = _rows_for(
              new_steps,
              cfg,
              conversation_id,
              invocation_id=inv_id,
              trace_id=trace_id,
              parent_span_id=inv_span,
              emitted_steps=emitted_steps,
              emitted_planner_steps=emitted_planner_steps,
              pending_user_input_hashes=pending_hook_user_hashes,
              transcript_emitted_user_hashes=transcript_emitted_user_hashes,
              step_tool_meta=step_tool_meta,
              pending_planner_tool_names=pending_planner_tool_names,
              planner_call_indices=pre_call_indices,
              planner_call_inferred=pre_call_inferred,
              emitted_planner_meta=pre_planner_meta,
              hook_context=payload,
          )
          _record_emitted_planner_calls(
              emitted_pre_rows,
              emitted_planner_call_indices,
              emitted_planner_step_calls,
              emitted_planner_meta=pre_planner_meta,
          )
          _record_completed_turn_calls(
              new_steps,
              pre_planner_meta,
              last_turn_completed_calls,
              privacy_mode=cfg.privacy_mode,
              sanitize_mod=state_mod.sanitize_mod,
              fallback_model=model_name,
              execution_id=str(
                  extra_1p.get("execution_id") or st.get("turn_execution_id") or ""
              ),
              invocation_id=inv_id,
              user_hash=str(st.get("turn_user_hash") or ""),
              user_hash_fn=transcript_mod.user_input_hash,
              step_records=emitted_planner_step_records,
          )
          _record_completed_exec_calls(
              completed_exec_calls,
              inv_id,
              str(extra_1p.get("execution_id") or st.get("turn_execution_id") or ""),
              pre_planner_meta,
          )
          if any(not m.get("is_error") for m in pre_planner_meta):
            st["turn_had_tx_planner"] = True
          if any(
              r.get("event_type") == "USER_MESSAGE_RECEIVED"
              for r in emitted_pre_rows
          ):
            st["turn_awaiting_user_input"] = False
            awaiting_emitted_steps.clear()
          elif bool(st.get("turn_awaiting_user_input", False)):
            awaiting_emitted_steps.update(
                x for x in (emitted_steps - prev_emitted_before_pre) if x >= 0
            )
          rows.extend(emitted_pre_rows)
        pre_combined_meta = _merge_planner_meta_in_transcript_order(
            pre_reconciled_meta, pre_planner_meta
        )
        if pre_combined_meta:
          st["turn_emitted_tx_count"] = _advance_turn_tx_floor(
              int(st.get("turn_emitted_tx_count") or 0),
              pre_combined_meta,
              max_call_floor=_current_call_floor_cap(st, model_call_num),
              err_call_floor=_err_call_floor_cap(inv_id, model_call_num),
          )
        st["backlog_post_inv_seen"] = False
        if model_call_num is not None:
          st["current_call_index"] = model_call_num
          _record_llm_call_bound(
              llm_call_bounds,
              model_call_num,
              min_step=explicit_initial_num_steps,
          )
      else:
        if is_adopt_preseeded or is_adopt_backlog_continuation:
          prior_completed_for_backlog: list[dict[str, Any]] = []
          inv_num = int(st.get("invocation_num") or 1)
          trace_id = str(st["trace_id"])
          inv_id = str(st["invocation_id"])
          inv_span = str(st["invocation_span_id"])
        else:
          _snapshot_prior_turn_identity()
          if (
              bool(st.get("turn_preseeded", False))
              and preseed_hash
              and preseed_hash in transcript_emitted_user_hashes
          ):
            transcript_emitted_user_hashes.remove(preseed_hash)
          inv_num = _alloc_invocation_num(st)
          trace_id = uuid.uuid4().hex
          inv_id = f"{conversation_id}:inv-{inv_num}"
          inv_span = uuid.uuid4().hex[:16]
          st["fallback_seq"] = 0
          st["current_call_index"] = None
          pending_llm_call_indices.clear()
          llm_call_bounds.clear()
          emitted_planner_call_indices.clear()
          emitted_planner_step_calls.clear()
          emitted_planner_step_records.clear()
          stop_retry_replies.clear()
          stop_retry_destinations.clear()
          unhooked_tool_steps.clear()
          # Retain prior-turn exec-tagged entries for cross-turn retry
          # disambiguation when a new turn's PreInvocation omits executionId,
          # while snapshotting all completed calls for undrained prior-step
          # deduplication during this transition.
          prior_completed_for_backlog = list(last_turn_completed_calls)
          last_turn_completed_calls[:] = [
              c for c in last_turn_completed_calls if c.get("x") and c.get("i")
          ]

        st["invocation_num"] = inv_num
        st["trace_id"] = trace_id
        st["invocation_id"] = inv_id
        st["invocation_span_id"] = inv_span
        st["invocation_start_ms"] = now_ms
        if not (is_adopt_preseeded or is_adopt_backlog_continuation):
          st["turn_started_ms"] = now_ms
        st["turn_active"] = True
        st["turn_awaiting_user_input"] = False
        awaiting_emitted_steps.clear()
        st["turn_preseeded"] = False
        st["turn_preseed_textless"] = False
        st["turn_preseed_user_step_index"] = None
        st["backlog_post_inv_seen"] = False
        st["turn_user_hash"] = (
            (uhash or preseed_hash) if is_adopt_backlog_continuation else uhash
        )
        st["turn_execution_id"] = str(extra_1p.get("execution_id") or "")[:128]
        # What its transcript does not hold yet (see _open_turn_request).
        st.pop("turn_request_unwritten", None)
        if start_asked:
          st["turn_request_unwritten"] = {
              "a": _as_noted(start_asked, True),
              "t": (
                  state_mod.path_hash(transcript_path)
                  if transcript_path
                  else read_last
              ),
              "z": (
                  start_size
                  if transcript_path
                  else int(st.get("transcript_offset") or 0)
              ),
              "s": state_mod._new_stamp(),
          }
        prev_stopped_for_backlog = (
            dict(st.get("last_stopped_turn"))
            if not (is_adopt_preseeded or is_adopt_backlog_continuation)
            and isinstance(st.get("last_stopped_turn"), Mapping)
            else {}
        )
        if not (is_adopt_preseeded or is_adopt_backlog_continuation):
          _archive_stopped_turn(st)
          st["last_stopped_turn"] = {}
          st["turn_had_post_inv"] = False
          st["turn_had_tx_planner"] = False
          st["turn_emitted_tx_count"] = 0
          st["turn_transcript_rotated"] = False
          _clear_reply_text(st)

        # Keep unconsumed pending_hook_user_hashes bounded rather than wiping
        # them so a prior turn's late-read USER_INPUT line is still
        # deduplicated, while consume-once pairing allows repeated identical
        # prompts across turns.
        turn_emitted_user_hashes: set[str] = set()

        if is_adopt_preseeded:
          prior_turn_planner_floor = int(st.get("pre_inv_step_baseline") or 0)
        else:
          prior_turn_planner_floor = (
              (max(emitted_planner_steps) + 1) if emitted_planner_steps else 0
          )
        pre_prev_inode, pre_prev_path_hash, pre_prev_offset = (
            held_skip_cursor
            or (
                int(st.get("transcript_inode") or 0),
                str(st.get("transcript_path_hash") or ""),
                int(st.get("transcript_offset") or 0),
            )
        )
        new_steps = (
            pretailed_steps
            if pretailed_steps is not None
            else _tail_transcript_into_state(
                st,
                transcript_path,
                cfg.state_dir,
                state_mod=state_mod,
                transcript_mod=transcript_mod,
                privacy_mode=cfg.privacy_mode,
                env=env_map,
                request_hash=turn_request_hash,
            )
        )
        pre_cur_inode = int(st.get("transcript_inode") or 0)
        pre_cur_path_hash = str(st.get("transcript_path_hash") or "")
        _record_prior_transcript_path_hash(st, pre_init_path_hash, pre_cur_path_hash)
        _record_prior_transcript_path_hash(st, pre_prev_path_hash, pre_cur_path_hash)
        pre_rotated = (
            bool(st.get("_active_cursor_reset"))
            or (pre_prev_inode > 0 and pre_cur_inode > 0 and pre_cur_inode != pre_prev_inode)
            or (
                bool(pre_prev_path_hash)
                and bool(pre_cur_path_hash)
                and pre_cur_path_hash != pre_prev_path_hash
            )
            or (pre_prev_offset > 0 and int(st.get("transcript_offset") or 0) < pre_prev_offset)
        )
        _follow_steps(new_steps, renumbered=pre_rotated)
        if pre_rotated:
          recent_fallbacks.clear()
          emitted_steps.clear()
          emitted_tool_steps.clear()
          emitted_tool_spans.clear()
          reconciled_tool_spans.clear()
          emitted_tool_sigs.clear()
          unhooked_tool_steps.clear()
          emitted_planner_steps.clear()
          emitted_planner_step_calls.clear()
          emitted_planner_step_records.clear()
          step_tool_meta.clear()
          step_tool_meta_queue.clear()
          planner_tool_calls.clear()
          used_planner_slots.clear()
          explicit_used_planner_slots.clear()
          pending_planner_tool_names.clear()
          prior_turn_planner_floor = 0
          st["turn_emitted_tx_count"] = 0
          st["turn_transcript_rotated"] = True
        elif prev_stopped_for_backlog and new_steps:
          new_steps, drained_floor = _split_and_emit_undrained_prior_steps(
              new_steps,
              prev_stopped_for_backlog,
              cur_path_hash=pre_cur_path_hash,
              split_if_no_user=True,
              allow_missing_tx=True,
              extra_completed_calls=prior_completed_for_backlog,
          )
          prior_turn_planner_floor = max(prior_turn_planner_floor, drained_floor)
        _update_last_assistant_from_steps(
            st, new_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
        )
        if new_steps:
          for s in new_steps:
            if str(s.get("type") or "").upper() == "USER_INPUT":
              s_u_idx = state_mod._sanitize_step_index(s.get("step_index"))
              if s_u_idx is not None:
                prior_turn_planner_floor = max(
                    prior_turn_planner_floor, s_u_idx + 1
                )
              if uhash and not (
                  is_adopt_preseeded or is_adopt_backlog_continuation
              ):
                s_text = transcript_mod.extract_user_request_text(
                    str(s.get("content") or "")
                )
                if s_text and transcript_mod.user_input_hash(s_text) == uhash:
                  u_floor, u_ceil = transcript_mod._created_bounds_ms(
                      s.get("created_at")
                  )
                  if (
                      u_floor is not None
                      and u_ceil is not None
                      and u_ceil < now_ms
                  ):
                    st["turn_started_ms"] = u_floor
          pre_else_planner_meta: list[dict[str, int | None]] = []
          pre_adopt_inferred: list[bool] = []
          pre_adopt_indices = _planner_call_indices_for_steps(
              st,
              new_steps,
              pending_llm_call_indices,
              explicit_call_num=model_call_num
              if model_call_num == 0
              else None,
              emitted_steps=emitted_steps,
              emitted_planner_call_indices=emitted_planner_call_indices,
              inferred_out=pre_adopt_inferred,
          )
          emitted_pre_rows = _rows_for(
              new_steps,
              cfg,
              conversation_id,
              invocation_id=inv_id,
              trace_id=trace_id,
              parent_span_id=inv_span,
              emitted_steps=emitted_steps,
              emitted_planner_steps=emitted_planner_steps,
              pending_user_input_hashes=pending_hook_user_hashes,
              turn_emitted_user_hashes=turn_emitted_user_hashes,
              step_tool_meta=step_tool_meta,
              pending_planner_tool_names=pending_planner_tool_names,
              planner_call_indices=pre_adopt_indices,
              planner_call_inferred=pre_adopt_inferred,
              emitted_planner_meta=pre_else_planner_meta,
              hook_context=payload,
          )
          _record_emitted_planner_calls(
              emitted_pre_rows,
              emitted_planner_call_indices,
              emitted_planner_step_calls,
              emitted_planner_meta=pre_else_planner_meta,
          )
          _record_completed_turn_calls(
              new_steps,
              pre_else_planner_meta,
              last_turn_completed_calls,
              privacy_mode=cfg.privacy_mode,
              sanitize_mod=state_mod.sanitize_mod,
              fallback_model=model_name,
              execution_id=str(
                  extra_1p.get("execution_id") or st.get("turn_execution_id") or ""
              ),
              invocation_id=inv_id,
              user_hash=(
                  str(st.get("turn_user_hash") or "")
                  if (is_adopt_preseeded or is_adopt_backlog_continuation)
                  else ""
              ),
              user_hash_fn=transcript_mod.user_input_hash,
              step_records=emitted_planner_step_records,
          )
          _record_completed_exec_calls(
              completed_exec_calls,
              inv_id,
              str(extra_1p.get("execution_id") or st.get("turn_execution_id") or ""),
              pre_else_planner_meta,
          )
          if any(not m.get("is_error") for m in pre_else_planner_meta):
            st["turn_had_tx_planner"] = True
          if pre_else_planner_meta:
            st["turn_emitted_tx_count"] = _advance_turn_tx_floor(
                int(st.get("turn_emitted_tx_count") or 0),
                pre_else_planner_meta,
                max_call_floor=_current_call_floor_cap(st, model_call_num),
                err_call_floor=_err_call_floor_cap(inv_id, model_call_num),
            )
          rows.extend(emitted_pre_rows)

        st["current_call_index"] = model_call_num
        _record_llm_call_bound(
            llm_call_bounds,
            model_call_num,
            min_step=explicit_initial_num_steps,
        )

        if last_user and not is_adopt_backlog_continuation:
          if uhash in turn_emitted_user_hashes:
            pass
          elif uhash in transcript_emitted_user_hashes:
            transcript_emitted_user_hashes.remove(uhash)
          else:
            pending_hook_user_hashes.append(uhash)
            pending_hook_turns.append({
                "h": uhash,
                "n": inv_num,
                "t": trace_id,
                "s": inv_span,
            })
            rows.append(
                schema_mod.make_row(
                    event_type="USER_MESSAGE_RECEIVED",
                    session_id=conversation_id,
                    invocation_id=inv_id,
                    trace_id=trace_id,
                    span_id=uuid.uuid4().hex[:16],
                    parent_span_id=inv_span,
                    content={"text_summary": last_user},
                    attributes={
                        "source": "hook",
                        "invocation_num": inv_num,
                        **extra_1p,
                    },
                    status="OK",
                    cfg=cfg,
                )
            )

        inv_attrs: dict[str, Any] = {
            "invocation_num": inv_num,
            "initial_num_steps": initial_num_steps,
            **extra_1p,
        }
        if model_name:
          inv_attrs["model"] = model_name
        rows.append(
            schema_mod.make_row(
                event_type="INVOCATION_STARTING",
                session_id=conversation_id,
                invocation_id=inv_id,
                trace_id=trace_id,
                span_id=inv_span,
                content={
                    "invocation_num": inv_num,
                    "initial_num_steps": initial_num_steps,
                },
                attributes=inv_attrs,
                status="OK",
                cfg=cfg,
            )
        )
      prior_open_step_floor = 0
      cur_open_spans_pre = st.get("open_tool_spans")
      if isinstance(cur_open_spans_pre, Mapping):
        for oe_pre in cur_open_spans_pre.values():
          if not isinstance(oe_pre, Mapping):
            continue
          oe_trace_pre = str(oe_pre.get("trace_id") or "")
          if oe_trace_pre and trace_id and oe_trace_pre == trace_id:
            continue
          oe_step_pre = oe_pre.get("step_idx")
          if (
              isinstance(oe_step_pre, int)
              and not isinstance(oe_step_pre, bool)
              and oe_step_pre >= 0
          ):
            prior_open_step_floor = max(prior_open_step_floor, oe_step_pre + 1)
      if not is_continuation and model_call_num in (None, 0):
        st["pre_inv_step_baseline"] = max(
            initial_num_steps, prior_turn_planner_floor, prior_open_step_floor
        )
      else:
        st["pre_inv_step_baseline"] = max(
            initial_num_steps,
            (max(emitted_planner_steps) + 1) if emitted_planner_steps else 0,
            prior_open_step_floor,
        )
      _timed(lambda t: t.call_started(llm_timing, llm_named, now_ms))
      _guarded(lambda: _row_mod("llm_links").call_started(st, inv_id))

    elif event_name == "PreToolUse":
      _timed(lambda t: t.tool_began(llm_timing, llm_named.get("p")))
      _record_transcript_identity(st, transcript_path, state_mod=state_mod)
      tool_call = payload.get("toolCall")
      tc_map = tool_call if isinstance(tool_call, Mapping) else {}
      tool_name = str(tc_map.get("name") or "unknown")
      tool_args = tc_map.get("args")
      tool_call_id = str(tc_map.get("id") or "")
      step_idx = payload.get("stepIdx")
      has_step_idx = (
          isinstance(step_idx, int)
          and not isinstance(step_idx, bool)
          and step_idx >= 0
      )

      tool_span = _deterministic_tool_span(
          schema_mod, conversation_id, tool_call_id, has_step_idx, step_idx
      )
      span_key = tool_call_id or (f"step:{step_idx}" if has_step_idx else tool_span)
      turn_is_active = bool(st.get("turn_active", True)) or bool(
          st.get("turn_preseeded", False)
      )
      cur_trace_for_match = (
          str(st.get("trace_id") or "") if turn_is_active else ""
      )
      completed_entry = (
          _pop_tool_span_entry(
              completed_spans,
              tool_call_id,
              has_step_idx,
              step_idx,
              tool_name=tool_name,
              trace_id=cur_trace_for_match,
              allow_id_entry=bool(tool_call_id),
              allow_step_fallback=False,
              now_ms=now_ms,
          )
          if turn_is_active
          else None
      )
      if completed_entry is not None:
        tool_span = str(completed_entry.get("span_id") or tool_span)
        c_trace = str(completed_entry.get("trace_id") or "")
        c_inv = str(completed_entry.get("invocation_id") or "")
        c_parent = str(completed_entry.get("parent_span_id") or "")
        if c_trace and c_inv and c_parent:
          trace_id, inv_id, inv_span = c_trace, c_inv, c_parent
        else:
          prev_inv_pre = str(st.get("invocation_id") or "")
          trace_id, inv_id, inv_span = _ensure_active_turn(
              st,
              conversation_id,
              now_ms,
              awaiting_user_input=True,
              awaiting_emitted_steps=awaiting_emitted_steps,
              require_active=True,
          )
          if inv_id != prev_inv_pre:
            planner_tool_calls.clear()
            used_planner_slots.clear()
            explicit_used_planner_slots.clear()
            emitted_tool_steps.clear()
            pending_planner_tool_names.clear()
        completed_ms = int(completed_entry.get("completed_ms") or 0)
        if has_step_idx:
          s_key_pre = str(step_idx)
          prev_meta = step_tool_meta.get(s_key_pre)
          existing_meta = _find_existing_step_meta(
              step_tool_meta,
              step_tool_meta_queue,
              s_key_pre,
              tool_span=tool_span,
              tool_call_id=tool_call_id,
              allow_span_match=True,
              trace_id=trace_id,
          )
          if existing_meta is not None:
            meta_entry = existing_meta
          else:
            comp_reused = (
                isinstance(prev_meta, Mapping)
                or bool(step_tool_meta_queue.get(s_key_pre))
                or step_idx in emitted_steps
                or step_idx in emitted_tool_steps
                or s_key_pre in emitted_tool_sigs
                or step_idx < int(st.get("pre_inv_step_baseline") or 0)
            )
            after_ms, same_id_after_ms, prior_ended_by_tool = (
                _inherited_after_ms_with_same_id(
                    prev_meta,
                    queued_metas=step_tool_meta_queue.get(s_key_pre, ()),
                    trace_id=trace_id,
                    tool_name=tool_name,
                    tool_call_id=tool_call_id,
                    transcript_mod=transcript_mod,
                    max_prior_keys=state_mod._MAX_PRIOR_ENDED_BY_TOOL,
                )
            )
            if isinstance(prev_meta, Mapping):
              _enqueue_displaced_step_meta(
                  step_tool_meta_queue,
                  s_key_pre,
                  prev_meta,
                  reconciled_tool_spans,
                  max_per_step=state_mod._MAX_STEP_TOOL_META_QUEUE_PER_STEP,
                  max_keys=state_mod._MAX_STEP_TOOL_META,
                  completed_tools=turn_completed_tools,
                  privacy_mode=cfg.privacy_mode,
              )
            if int(st.get("transcript_offset") or 0) > 0:
              emitted_steps.discard(step_idx)
              emitted_tool_steps.discard(step_idx)
            meta_entry = {}
            if after_ms > 0:
              meta_entry["after_ms"] = after_ms
            if same_id_after_ms > 0:
              meta_entry["same_id_after_ms"] = same_id_after_ms
            if prior_ended_by_tool:
              meta_entry["prior_ended_by_tool"] = prior_ended_by_tool
            if comp_reused:
              meta_entry["reused_step"] = True
            step_tool_meta[s_key_pre] = meta_entry
          if tool_name and tool_name != "unknown":
            meta_entry.setdefault("tool_name", tool_name)
          if tool_call_id:
            meta_entry.setdefault("tool_call_id", tool_call_id)
          meta_entry["span_id"] = tool_span
          meta_entry["trace_id"] = trace_id
          comp_exec_raw = str(
              extra_1p.get("execution_id") or st.get("turn_execution_id") or ""
          )
          if comp_exec_raw:
            meta_entry["exec_fp"] = state_mod.execution_hash(comp_exec_raw)
          c_turn_ms = completed_entry.get("turn_ms")
          if isinstance(c_turn_ms, int) and not isinstance(c_turn_ms, bool) and c_turn_ms > 0:
            meta_entry.setdefault("turn_ms", c_turn_ms)
          if completed_ms > 0:
            meta_entry.setdefault("ended_ms", completed_ms)
            if "latency_ms" not in meta_entry:
              meta_entry["latency_ms"] = {
                  "total_ms": max(0, completed_ms - now_ms)
              }
          c_ec = completed_entry.get("exit_code")
          if isinstance(c_ec, int) and not isinstance(c_ec, bool):
            meta_entry.setdefault("exit_code", c_ec)
          c_failed = completed_entry.get("failed")
          if isinstance(c_failed, bool):
            meta_entry.setdefault("failed", c_failed)
        else:
          _mark_unnumbered_bleed(
              step_tool_meta,
              tool_call_id,
              now_ms,
              emitted_tool_spans,
              step_tool_meta_queue=step_tool_meta_queue,
          )
      else:
        prev_inv_pre = str(st.get("invocation_id") or "")
        trace_id, inv_id, inv_span = _ensure_active_turn(
            st,
            conversation_id,
            now_ms,
            awaiting_user_input=True,
            awaiting_emitted_steps=awaiting_emitted_steps,
            require_active=True,
        )
        if inv_id != prev_inv_pre:
          planner_tool_calls.clear()
          used_planner_slots.clear()
          explicit_used_planner_slots.clear()
          emitted_tool_steps.clear()
          pending_planner_tool_names.clear()
        cur_turn_ms = int(st.get("turn_started_ms") or 0)
        open_spans = st.setdefault("open_tool_spans", {})
        prev_open = (
            open_spans.get(span_key)
            if not tool_call_id and has_step_idx
            else None
        )
        prev_open_span = (
            str(prev_open.get("span_id") or "")
            if isinstance(prev_open, Mapping)
            else ""
        )
        open_entry: dict[str, Any] = {
            "span_id": tool_span,
            "started_ms": now_ms,
            "name": tool_name,
            "step_idx": step_idx if has_step_idx else None,
            "trace_id": trace_id,
            "invocation_id": inv_id,
            "parent_span_id": inv_span,
        }
        if tool_call_id:
          open_entry["tool_call_id"] = tool_call_id
        if cur_turn_ms > 0:
          open_entry["turn_ms"] = cur_turn_ms
        pre_exec_raw = str(
            extra_1p.get("execution_id") or st.get("turn_execution_id") or ""
        )
        if pre_exec_raw:
          open_entry["exec_fp"] = state_mod.execution_hash(pre_exec_raw)
        if has_step_idx:
          s_key_pre = str(step_idx)
          unhooked_tool_steps.pop(s_key_pre, None)
          prev_meta = step_tool_meta.get(s_key_pre)
          existing_pre = (
              _find_existing_step_meta(
                  step_tool_meta,
                  step_tool_meta_queue,
                  s_key_pre,
                  tool_span=tool_span,
                  tool_call_id=tool_call_id,
                  allow_span_match=False,
                  trace_id=trace_id,
              )
              if tool_call_id
              else None
          )
          if existing_pre is not None:
            ex_pre_span = str(existing_pre.get("span_id") or "")
            if (
                existing_pre.get("ended_ms") is not None
                or not _meta_entry_is_unreconciled(
                    existing_pre, reconciled_tool_spans
                )
                or (bool(ex_pre_span) and ex_pre_span in emitted_tool_spans)
            ):
              existing_pre = None
          existing_spans = _step_meta_spans(
              step_tool_meta, step_tool_meta_queue, s_key_pre
          )
          if prev_open_span:
            existing_spans.add(prev_open_span)
          step_reused = (
              isinstance(prev_meta, Mapping)
              or bool(prev_open_span)
              or bool(step_tool_meta_queue.get(s_key_pre))
              or step_idx in emitted_steps
              or step_idx in emitted_tool_steps
              or s_key_pre in emitted_tool_sigs
              or step_idx < int(st.get("pre_inv_step_baseline") or 0)
              or (
                  not tool_call_id
                  and bool(tool_span)
                  and tool_span in emitted_tool_spans
              )
          )
          after_ms, same_id_after_ms, prior_ended_by_tool = (
              _inherited_after_ms_with_same_id(
                  prev_meta,
                  queued_metas=step_tool_meta_queue.get(s_key_pre, ()),
                  trace_id=trace_id,
                  tool_name=tool_name,
                  tool_call_id=tool_call_id,
                  transcript_mod=transcript_mod,
                  max_prior_keys=state_mod._MAX_PRIOR_ENDED_BY_TOOL,
                  now_ms=now_ms,
                  reconciled_tool_spans=reconciled_tool_spans,
              )
              if existing_pre is None
              else (0, 0, {})
          )
          if int(st.get("transcript_offset") or 0) > 0:
            emitted_steps.discard(step_idx)
            emitted_tool_steps.discard(step_idx)
          if existing_pre is not None and existing_pre.get("span_id"):
            tool_span = str(existing_pre["span_id"])
            open_entry["span_id"] = tool_span
          elif (not tool_call_id and step_reused) or (
              bool(tool_call_id)
              and existing_pre is None
              and bool(tool_span)
              and (
                  tool_span in existing_spans
                  or tool_span in emitted_tool_spans
                  or tool_span in reconciled_tool_spans
              )
          ):
            tool_span = _mint_unique_tool_span(
                schema_mod,
                conversation_id,
                inv_id,
                tool_call_id,
                has_step_idx,
                step_idx,
                now_ms,
                existing_spans=existing_spans,
                emitted_tool_spans=emitted_tool_spans,
                reconciled_tool_spans=reconciled_tool_spans,
            )
            open_entry["span_id"] = tool_span
          if (
              not tool_call_id
              and isinstance(prev_open, Mapping)
              and prev_open_span
              and prev_open_span != tool_span
          ):
            open_spans[f"span:{prev_open_span}"] = dict(prev_open)
          open_spans[span_key] = open_entry
          if existing_pre is not None:
            existing_pre["tool_name"] = tool_name
            existing_pre["tool_call_id"] = tool_call_id
            existing_pre["span_id"] = tool_span
            existing_pre["trace_id"] = trace_id
            existing_pre["opened"] = True
            if pre_exec_raw:
              existing_pre["exec_fp"] = state_mod.execution_hash(pre_exec_raw)
            if cur_turn_ms > 0:
              existing_pre["turn_ms"] = cur_turn_ms
          else:
            has_unrec_prior_pre = any(
                _meta_entry_is_unreconciled(e, reconciled_tool_spans)
                for e in transcript_mod._step_meta_candidates(
                    step_tool_meta, step_tool_meta_queue, s_key_pre
                )
            )
            prior_tx_caught_up_pre = (
                not has_unrec_prior_pre
                and _transcript_is_caught_up(st, transcript_path)
            )
            if isinstance(prev_meta, Mapping):
              _enqueue_displaced_step_meta(
                  step_tool_meta_queue,
                  s_key_pre,
                  prev_meta,
                  reconciled_tool_spans,
                  max_per_step=state_mod._MAX_STEP_TOOL_META_QUEUE_PER_STEP,
                  max_keys=state_mod._MAX_STEP_TOOL_META,
                  completed_tools=turn_completed_tools,
                  privacy_mode=cfg.privacy_mode,
              )
            new_meta: dict[str, Any] = {
                "tool_name": tool_name,
                "tool_call_id": tool_call_id,
                "span_id": tool_span,
                "trace_id": trace_id,
                "opened": True,
            }
            if pre_exec_raw:
              new_meta["exec_fp"] = state_mod.execution_hash(pre_exec_raw)
            if cur_turn_ms > 0:
              new_meta["turn_ms"] = cur_turn_ms
            if after_ms > 0:
              new_meta["after_ms"] = after_ms
            if same_id_after_ms > 0:
              new_meta["same_id_after_ms"] = same_id_after_ms
            if prior_ended_by_tool:
              new_meta["prior_ended_by_tool"] = prior_ended_by_tool
            if step_reused:
              new_meta["reused_step"] = True
            if prior_tx_caught_up_pre:
              new_meta["prior_tx_caught_up"] = True
            step_tool_meta[s_key_pre] = new_meta
        else:
          if (
              bool(tool_call_id)
              and bool(tool_span)
              and (
                  tool_span in emitted_tool_spans
                  or tool_span in reconciled_tool_spans
              )
          ):
            tool_span = _mint_unique_tool_span(
                schema_mod,
                conversation_id,
                inv_id,
                tool_call_id,
                False,
                None,
                now_ms,
                existing_spans=(),
                emitted_tool_spans=emitted_tool_spans,
                reconciled_tool_spans=reconciled_tool_spans,
            )
            open_entry["span_id"] = tool_span
          open_spans[span_key] = open_entry
          _mark_unnumbered_bleed(
              step_tool_meta,
              tool_call_id,
              now_ms,
              emitted_tool_spans,
              step_tool_meta_queue=step_tool_meta_queue,
          )

      content_obj: dict[str, Any] = {
          "tool": tool_name,
          "tool_call_id": tool_call_id,
      }
      if tool_args is not None:
        content_obj["args"] = tool_args
      attrs = {"tool_name": tool_name, "tool_call_id": tool_call_id, **extra_1p}
      if has_step_idx:
        attrs["step_index"] = step_idx
      rows.append(
          schema_mod.make_row(
              event_type="TOOL_STARTING",
              session_id=conversation_id,
              invocation_id=inv_id,
              trace_id=trace_id,
              span_id=tool_span,
              parent_span_id=inv_span,
              content=content_obj,
              attributes=attrs,
              status="OK",
              cfg=cfg,
          )
      )

    elif event_name == "PostToolUse" and (
        _try_handle_earlier_exec_post_tool_use()
        or _try_handle_stopped_post_tool_use()
    ):
      pass
    elif event_name == "PostToolUse":
      _timed(lambda t: t.tool_ended(llm_timing, llm_named.get("p")))
      tool_call = payload.get("toolCall")
      tc_map = tool_call if isinstance(tool_call, Mapping) else {}
      tool_name = str(tc_map.get("name") or "unknown")
      tool_call_id = str(tc_map.get("id") or "")
      step_idx = payload.get("stepIdx")
      has_step_idx = (
          isinstance(step_idx, int)
          and not isinstance(step_idx, bool)
          and step_idx >= 0
      )
      if stopped_call:
        step_idx = stopped_call["step"]
        has_step_idx = step_idx is not None
      hook_error = str(payload.get("error") or "")
      hook_result = str(payload.get("result") or "")

      open_spans = st.setdefault("open_tool_spans", {})
      open_trace_match = str(st.get("trace_id") or "")
      pre_baseline_pt = int(st.get("pre_inv_step_baseline") or 0)
      pt_exec_raw = str(extra_1p.get("execution_id") or "")
      pt_exec_fp = (
          state_mod.execution_hash(pt_exec_raw) if pt_exec_raw else ""
      )
      span_entry = _pop_tool_span_entry(
          open_spans,
          tool_call_id,
          has_step_idx,
          step_idx,
          tool_name=tool_name,
          trace_id=open_trace_match,
          exec_fp=pt_exec_fp,
          allow_id_entry=True,
          prior_turn_step_ceiling=pre_baseline_pt,
          allow_unnumbered_prior_close=True,
      )
      prev_inv_pt = str(st.get("invocation_id") or "")
      trace_id, inv_id, inv_span = _ensure_active_turn(
          st,
          conversation_id,
          now_ms,
          awaiting_user_input=True,
          awaiting_emitted_steps=awaiting_emitted_steps,
          require_active=(span_entry is None and not stopped_call),
      )
      if inv_id != prev_inv_pt and span_entry is None:
        planner_tool_calls.clear()
        used_planner_slots.clear()
        explicit_used_planner_slots.clear()
        emitted_tool_steps.clear()
        pending_planner_tool_names.clear()

      se_trace = (
          str(span_entry.get("trace_id") or "")
          if isinstance(span_entry, Mapping)
          else ""
      )
      se_inv = (
          str(span_entry.get("invocation_id") or "")
          if isinstance(span_entry, Mapping)
          else ""
      )
      se_parent = (
          str(span_entry.get("parent_span_id") or "")
          if isinstance(span_entry, Mapping)
          else ""
      )
      late_prior_turn_close = bool(
          isinstance(span_entry, Mapping)
          and se_trace
          and trace_id
          and se_trace != trace_id
      )
      call_trace_id = se_trace if late_prior_turn_close else trace_id
      call_inv_id = (se_inv or inv_id) if late_prior_turn_close else inv_id
      call_parent_span = (
          (se_parent or inv_span) if late_prior_turn_close else inv_span
      )

      comp_key_stored: str | None = None
      if isinstance(span_entry, Mapping):
        tool_span = str(span_entry.get("span_id") or uuid.uuid4().hex[:16])
        started_ms = int(span_entry.get("started_ms") or now_ms)
        latency_ms: dict[str, int] | None = {"total_ms": max(0, now_ms - started_ms)}
        if (
            (not tool_name or tool_name == "unknown")
            and span_entry.get("name")
            and span_entry.get("name") != "unknown"
        ):
          tool_name = str(span_entry["name"])
        if not tool_call_id and span_entry.get("tool_call_id"):
          tool_call_id = str(span_entry["tool_call_id"])
      else:
        tool_span = _deterministic_tool_span(
            schema_mod, conversation_id, tool_call_id, has_step_idx, step_idx
        )
        latency_ms = None
        if tool_call_id or has_step_idx:
          hook_exit_early = transcript_mod.extract_tool_exit_code(
              {"content": hook_result}, tool_name=tool_name
          )
          if hook_error and hook_exit_early == 0:
            hook_exit_early = None
          hook_failed_early = bool(hook_error) or (
              hook_exit_early is not None and hook_exit_early != 0
          )
          comp_key = tool_call_id or f"step:{step_idx}"
          comp_entry: dict[str, Any] = {
              "span_id": tool_span,
              "completed_ms": now_ms,
              "name": tool_name,
              "step_idx": step_idx if has_step_idx else None,
              "trace_id": trace_id,
              "invocation_id": inv_id,
              "parent_span_id": inv_span,
              "failed": hook_failed_early,
          }
          if tool_call_id:
            comp_entry["tool_call_id"] = tool_call_id
          cur_turn_ms = int(st.get("turn_started_ms") or 0)
          if cur_turn_ms > 0:
            comp_entry["turn_ms"] = cur_turn_ms
          if hook_exit_early is not None:
            comp_entry["exit_code"] = hook_exit_early
          completed_spans[comp_key] = comp_entry
          comp_key_stored = comp_key

      pt_prev_path = str(st.get("transcript_path") or "")
      pt_prev_path_hash = str(st.get("transcript_path_hash") or "")
      pt_prev_off = int(st.get("transcript_offset") or 0)
      pt_prev_ino = int(st.get("transcript_inode") or 0)
      new_steps = _tail_transcript_into_state(
          st,
          transcript_path,
          cfg.state_dir,
          state_mod=state_mod,
          transcript_mod=transcript_mod,
          privacy_mode=cfg.privacy_mode,
          env=env_map,
      )
      _record_prior_transcript_path_hash(
          st, pt_prev_path_hash, str(st.get("transcript_path_hash") or "")
      )
      pt_reconciled_meta: list[dict[str, int | None]] = []
      pt_read_steps = new_steps
      pt_known_steps: list[dict[str, Any]] = []
      # A transcript read again from its start drops all step tracking. What is
      # known at the step of an open call stays: it tells that call's line from
      # the lines of earlier attempts, which are read again as well.
      own_step_key = str(step_idx) if has_step_idx else ""
      own_step_meta = stopped_call.get("meta") or _find_existing_step_meta(
          step_tool_meta,
          step_tool_meta_queue,
          own_step_key,
          tool_span=tool_span,
          tool_call_id=tool_call_id,
          allow_span_match=True,
          trace_id=call_trace_id,
          exec_fp=pt_exec_fp,
      )
      # Without an entry, this hook is the first to give the call's step.
      keep_own_step = bool(
          stopped_call.get("meta") or isinstance(span_entry, Mapping)
      ) and (
          own_step_meta is None
          or _meta_entry_is_unreconciled(own_step_meta, reconciled_tool_spans)
      )
      kept_meta = step_tool_meta.get(own_step_key)
      kept_queue = step_tool_meta_queue.get(own_step_key)
      kept_line_sig = emitted_tool_sigs.get(own_step_key, "")
      own_step_spans = _step_meta_spans(
          step_tool_meta, step_tool_meta_queue, own_step_key
      )
      kept_reconciled = [
          span for span in reconciled_tool_spans if span in own_step_spans
      ]
      if bool(st.get("_active_cursor_reset")):
        emitted_steps.clear()
        emitted_tool_steps.clear()
        emitted_tool_spans.clear()
        reconciled_tool_spans.clear()
        emitted_tool_sigs.clear()
        unhooked_tool_steps.clear()
        emitted_planner_steps.clear()
        step_tool_meta.clear()
        step_tool_meta_queue.clear()
        planner_tool_calls.clear()
        used_planner_slots.clear()
        explicit_used_planner_slots.clear()
        pending_planner_tool_names.clear()
        st["pre_inv_step_baseline"] = 0
        st["turn_emitted_tx_count"] = 0
        st["turn_transcript_rotated"] = True
        pt_reconciled_meta = _reconcile_active_cursor_reset_steps(
            new_steps, inv_id
        )
      elif _transcript_cursor_rotated(
          pt_prev_path, pt_prev_path_hash, pt_prev_off, pt_prev_ino, st
      ):
        _clear_per_file_step_tracking(inv_id)
        st["pre_inv_step_baseline"] = 0
        st["turn_transcript_rotated"] = True
      else:
        keep_own_step = False
      if keep_own_step:
        if kept_meta is not None:
          step_tool_meta[own_step_key] = kept_meta
        if kept_queue is not None:
          step_tool_meta_queue[own_step_key] = kept_queue
        reconciled_tool_spans.extend(kept_reconciled)
        if kept_line_sig:
          emitted_tool_sigs[own_step_key] = kept_line_sig
          own_step_calls = transcript_mod._step_meta_candidates(
              step_tool_meta, step_tool_meta_queue, own_step_key
          )
          own_id_reused = bool(
              (own_step_meta or {}).get("same_id_after_ms")
          ) or any(
              call is not own_step_meta
              and str(call.get("tool_call_id") or "") == tool_call_id
              for call in own_step_calls
          )
          pt_known_steps, new_steps = _split_after_known_line(
              new_steps,
              step_idx,
              kept_line_sig,
              (own_step_meta is None)
              + sum(
                  _meta_entry_is_unreconciled(call, reconciled_tool_spans)
                  for call in own_step_calls
              ),
              _safe_nonneg_int((span_entry or {}).get("started_ms")),
              transcript_mod=transcript_mod,
              privacy_mode=cfg.privacy_mode,
              own_call_id="" if own_id_reused else tool_call_id,
          )

      pre_existing_emitted = bool(has_step_idx and step_idx in emitted_steps)
      prev_unhooked_tool = (
          unhooked_tool_steps.pop(str(step_idx), None) if has_step_idx else None
      )
      own_unhooked_emitted = False
      s_key_pt = str(step_idx) if has_step_idx else ""
      prev_meta = step_tool_meta.get(s_key_pt) if has_step_idx else None
      had_prev_meta = isinstance(prev_meta, Mapping) or bool(
          has_step_idx and step_tool_meta_queue.get(s_key_pt)
      )
      existing_pt_meta = (
          _find_existing_step_meta(
              step_tool_meta,
              step_tool_meta_queue,
              s_key_pt,
              tool_span=tool_span,
              tool_call_id=tool_call_id,
              allow_span_match=isinstance(span_entry, Mapping),
              trace_id=call_trace_id,
              exec_fp=pt_exec_fp,
          )
          if has_step_idx
          else None
      )
      if (
          has_step_idx
          and span_entry is None
          and isinstance(existing_pt_meta, Mapping)
          and not _meta_entry_is_unreconciled(
              existing_pt_meta, reconciled_tool_spans
          )
          and new_steps
      ):
        h_ec_fresh = transcript_mod.extract_tool_exit_code(
            {"content": hook_result}, tool_name=tool_name
        )
        if hook_error and h_ec_fresh == 0:
          h_ec_fresh = None
        h_failed_fresh = bool(hook_error) or (
            h_ec_fresh is not None and h_ec_fresh != 0
        )
        has_h_outcome_fresh = (
            bool(hook_error) or bool(hook_result) or h_ec_fresh is not None
        )
        ex_ended_raw = existing_pt_meta.get("ended_ms")
        ex_turn_raw = existing_pt_meta.get("turn_ms")
        ex_ref_ms = max(
            ex_ended_raw
            if isinstance(ex_ended_raw, int)
            and not isinstance(ex_ended_raw, bool)
            else 0,
            ex_turn_raw
            if isinstance(ex_turn_raw, int)
            and not isinstance(ex_turn_raw, bool)
            else 0,
        )
        prev_sig_fresh = emitted_tool_sigs.get(s_key_pt)
        has_fresh_unread_step = False
        for s_cand_f in new_steps:
          if not isinstance(s_cand_f, Mapping):
            continue
          s_idx_f = s_cand_f.get("step_index")
          if (
              not isinstance(s_idx_f, int)
              or isinstance(s_idx_f, bool)
              or s_idx_f != step_idx
              or not transcript_mod.step_is_tool_step(s_cand_f)
          ):
            continue
          if prev_sig_fresh is not None and transcript_mod._tool_sig_matches(
              s_cand_f, prev_sig_fresh, privacy_mode=cfg.privacy_mode
          ):
            continue
          s_name_f, s_cid_f = transcript_mod._step_tool_identity(s_cand_f)
          if tool_call_id and s_cid_f and s_cid_f != tool_call_id:
            continue
          s_stype_f = str(s_cand_f.get("type") or "").upper()
          eff_s_name_f = s_name_f or (
              "" if s_stype_f in ("GENERIC", "TOOL") else s_stype_f.lower()
          )
          if (
              tool_name
              and tool_name != "unknown"
              and eff_s_name_f
              and not transcript_mod._tool_names_compatible(
                  tool_name, eff_s_name_f
              )
          ):
            continue
          _, s_ceil_f = transcript_mod._created_bounds_ms(
              s_cand_f.get("created_at")
          )
          if ex_ref_ms > 0 and s_ceil_f is not None and s_ceil_f < ex_ref_ms:
            continue
          s_ec_f = transcript_mod.extract_tool_exit_code(
              s_cand_f, tool_name=tool_name or eff_s_name_f
          )
          s_status_f = str(s_cand_f.get("status") or "").upper()
          s_failed_f = (
              s_status_f in ("ERROR", "INVALID")
              or bool(str(s_cand_f.get("error") or ""))
              or (s_ec_f is not None and s_ec_f != 0)
          )
          if has_h_outcome_fresh:
            if (
                h_ec_fresh is not None
                and s_ec_f is not None
                and h_ec_fresh != s_ec_f
            ):
              continue
            if s_failed_f != h_failed_fresh:
              continue
          has_fresh_unread_step = True
          break
        if has_fresh_unread_step:
          existing_pt_meta = None
      elif (
          has_step_idx
          and span_entry is None
          and isinstance(existing_pt_meta, Mapping)
          and isinstance(existing_pt_meta.get("ended_ms"), int)
          and not isinstance(existing_pt_meta.get("ended_ms"), bool)
      ):
        h_ec_u = transcript_mod.extract_tool_exit_code(
            {"content": hook_result}, tool_name=tool_name
        )
        if hook_error and h_ec_u == 0:
          h_ec_u = None
        h_failed_u = bool(hook_error) or (h_ec_u is not None and h_ec_u != 0)
        has_h_out_u = bool(hook_error) or bool(hook_result) or h_ec_u is not None
        raw_ex_ec_u = existing_pt_meta.get("exit_code")
        ex_ec_u = (
            raw_ex_ec_u
            if isinstance(raw_ex_ec_u, int) and not isinstance(raw_ex_ec_u, bool)
            else None
        )
        if has_h_out_u and (
            (_meta_entry_is_failed(existing_pt_meta) and not h_failed_u)
            or (
                ex_ec_u is not None
                and ex_ec_u != 0
                and h_ec_u is not None
                and h_ec_u != 0
                and ex_ec_u != h_ec_u
            )
        ):
          existing_pt_meta = None
        elif new_steps:
          compat_unread_cnt = 0
          for s_cand_u in new_steps:
            if not isinstance(s_cand_u, Mapping):
              continue
            s_idx_u = s_cand_u.get("step_index")
            if (
                not isinstance(s_idx_u, int)
                or isinstance(s_idx_u, bool)
                or s_idx_u != step_idx
                or not transcript_mod.step_is_tool_step(s_cand_u)
            ):
              continue
            s_name_u, s_cid_u = transcript_mod._step_tool_identity(s_cand_u)
            if tool_call_id and s_cid_u and s_cid_u != tool_call_id:
              continue
            s_stype_u = str(s_cand_u.get("type") or "").upper()
            eff_s_name_u = s_name_u or (
                "" if s_stype_u in ("GENERIC", "TOOL") else s_stype_u.lower()
            )
            if (
                tool_name
                and tool_name != "unknown"
                and eff_s_name_u
                and not transcript_mod._tool_names_compatible(
                    tool_name, eff_s_name_u
                )
            ):
              continue
            compat_unread_cnt += 1
            if compat_unread_cnt >= 2:
              existing_pt_meta = None
              break
      if (
          has_step_idx
          and not tool_call_id
          and existing_pt_meta is None
          and span_entry is None
      ):
        for cand_idless in transcript_mod._step_meta_candidates(
            step_tool_meta, step_tool_meta_queue, s_key_pt
        ):
          if not isinstance(cand_idless, dict):
            continue
          if not _meta_entry_is_unreconciled(
              cand_idless, reconciled_tool_spans
          ):
            continue
          if str(cand_idless.get("tool_call_id") or ""):
            continue
          if cand_idless.get("ended_ms") is not None:
            continue
          cand_tool = str(cand_idless.get("tool_name") or "")
          if (
              tool_name
              and tool_name != "unknown"
              and cand_tool
              and cand_tool != "unknown"
              and not transcript_mod._tool_names_compatible(
                  tool_name, cand_tool
              )
          ):
            continue
          cand_trace = str(cand_idless.get("trace_id") or "")
          if call_trace_id and cand_trace and cand_trace != call_trace_id:
            continue
          existing_pt_meta = cand_idless
          if cand_idless.get("span_id"):
            tool_span = str(cand_idless["span_id"])
            if comp_key_stored:
              completed_spans.pop(comp_key_stored, None)
              comp_key_stored = None
          break
      if stopped_call.get("meta") is not None:
        existing_pt_meta = stopped_call["meta"]
      same_call = existing_pt_meta is not None
      prev_meta_failed = bool(
          (
              existing_pt_meta.get("failed")
              or existing_pt_meta.get("reconciled_failed")
          )
          if isinstance(existing_pt_meta, Mapping)
          else False
      )
      hook_exit_code: int | None = None
      hook_failed_pt = bool(hook_error)
      # With nothing new from the hook, the step gets what is known of the call.
      active_earlier_failed_replay = bool(stopped_call.get("repeat"))
      if active_earlier_failed_replay:
        if comp_key_stored:
          completed_spans.pop(comp_key_stored, None)
          comp_key_stored = None
      elif (
          has_step_idx
          and span_entry is None
          and same_call
          and isinstance(existing_pt_meta, dict)
          and not prev_meta_failed
          and (
              existing_pt_meta.get("ended_ms") is not None
              or not _meta_entry_is_unreconciled(
                  existing_pt_meta, reconciled_tool_spans
              )
          )
      ):
        chk_ec = transcript_mod.extract_tool_exit_code(
            {"content": hook_result}, tool_name=tool_name
        )
        if hook_error and chk_ec == 0:
          chk_ec = None
        chk_failed = bool(hook_error) or (chk_ec is not None and chk_ec != 0)
        if chk_failed:
          chk_eh_set, _ = _hook_error_digests(
              hook_error,
              chk_ec,
              cfg.privacy_mode,
              sanitize_mod=state_mod.sanitize_mod,
              schema_mod=schema_mod,
          )
          cur_sp_pt = str(existing_pt_meta.get("span_id") or "")

          def _pt_tool_compat(cand_name: str) -> bool:
            if (
                not cand_name
                or cand_name == "unknown"
                or not tool_name
                or tool_name == "unknown"
            ):
              return True
            return bool(
                transcript_mod._tool_names_compatible(cand_name, tool_name)
                or transcript_mod.unhooked_tool_matches_hook(
                    cand_name, tool_name
                )
                or transcript_mod.unhooked_tool_matches_hook(
                    tool_name, cand_name
                )
            )

          queued_pt_metas = [
              qm
              for qm in step_tool_meta_queue.get(s_key_pt, ())
              if isinstance(qm, Mapping)
              and qm is not existing_pt_meta
              and not (cur_sp_pt and str(qm.get("span_id") or "") == cur_sp_pt)
          ]
          q_by_sp: dict[str, list[Mapping[str, Any]]] = {}
          for qm in queued_pt_metas:
            q_sp = str(qm.get("span_id") or "")
            if q_sp:
              q_by_sp.setdefault(q_sp, []).append(qm)
          checked_q_ids: set[int] = set()
          for tl_e in reversed(turn_completed_tools):
            e_sp = str(tl_e.get("sp") or "")
            if cur_sp_pt and e_sp and e_sp == cur_sp_pt:
              continue
            e_cid = str(tl_e.get("id") or "")
            e_st = tl_e.get("st")
            if tool_call_id:
              if not e_cid or e_cid != tool_call_id:
                continue
              if isinstance(e_st, int) and e_st != step_idx:
                continue
            else:
              if not (isinstance(e_st, int) and e_st == step_idx):
                continue
              if not _pt_tool_compat(str(tl_e.get("n") or "")):
                continue
            linked_q = q_by_sp.get(e_sp, []) if e_sp else []
            for lq in linked_q:
              checked_q_ids.add(id(lq))
            e_failed = bool(tl_e.get("f")) or any(
                bool(lq.get("failed") or lq.get("reconciled_failed"))
                for lq in linked_q
            )
            if not e_failed:
              continue
            raw_ec_e = tl_e.get("ec")
            cand_ec_e: int | None = (
                raw_ec_e
                if isinstance(raw_ec_e, int)
                and not isinstance(raw_ec_e, bool)
                and raw_ec_e != 0
                else None
            )
            cand_eh_e = _collect_entry_error_digests(
                tl_e, privacy_mode=cfg.privacy_mode
            )
            for lq in linked_q:
              if cand_ec_e is None:
                raw_q_ec = lq.get("exit_code")
                if (
                    isinstance(raw_q_ec, int)
                    and not isinstance(raw_q_ec, bool)
                    and raw_q_ec != 0
                ):
                  cand_ec_e = raw_q_ec
              cand_eh_e.update(
                  _collect_entry_error_digests(
                      lq, privacy_mode=cfg.privacy_mode
                  )
              )
            if _is_exact_failed_replay_match(
                cand_ec_e,
                cand_eh_e,
                hook_ec=chk_ec,
                hook_eh_set=chk_eh_set,
                hook_has_explicit_error=bool(hook_error.strip()),
            ):
              active_earlier_failed_replay = True
              break
          if not active_earlier_failed_replay:
            for qm in queued_pt_metas:
              if id(qm) in checked_q_ids:
                continue
              q_trace = str(qm.get("trace_id") or "")
              if call_trace_id and q_trace and q_trace != call_trace_id:
                continue
              q_cid = str(qm.get("tool_call_id") or "")
              if tool_call_id:
                if not q_cid or q_cid != tool_call_id:
                  continue
              elif not _pt_tool_compat(str(qm.get("tool_name") or "")):
                continue
              if not (qm.get("failed") or qm.get("reconciled_failed")):
                continue
              raw_q_ec = qm.get("exit_code")
              cand_ec_q = (
                  raw_q_ec
                  if isinstance(raw_q_ec, int)
                  and not isinstance(raw_q_ec, bool)
                  else None
              )
              cand_eh_q = _collect_entry_error_digests(
                  qm, privacy_mode=cfg.privacy_mode
              )
              if _is_exact_failed_replay_match(
                  cand_ec_q,
                  cand_eh_q,
                  hook_ec=chk_ec,
                  hook_eh_set=chk_eh_set,
                  hook_has_explicit_error=bool(hook_error.strip()),
              ):
                active_earlier_failed_replay = True
                break
          if active_earlier_failed_replay and comp_key_stored:
            completed_spans.pop(comp_key_stored, None)
            comp_key_stored = None

      meta_entry: dict[str, Any] | None = None
      sm: dict[str, Any] | None = None
      if has_step_idx and not active_earlier_failed_replay:
        has_new_disk_tool_step = any(
            isinstance(s.get("step_index"), int)
            and not isinstance(s.get("step_index"), bool)
            and s.get("step_index") == step_idx
            and transcript_mod.step_is_tool_step(s)
            for s in new_steps
        )
        if same_call and isinstance(existing_pt_meta, dict):
          meta_entry = existing_pt_meta
          if meta_entry.get("span_id") and span_entry is None:
            tool_span = str(meta_entry["span_id"])
            if comp_key_stored and isinstance(completed_spans.get(comp_key_stored), dict):
              completed_spans[comp_key_stored]["span_id"] = tool_span
          if tool_name and tool_name != "unknown":
            meta_entry["tool_name"] = tool_name
          elif meta_entry.get("tool_name"):
            tool_name = str(meta_entry["tool_name"])
          if tool_call_id:
            meta_entry["tool_call_id"] = tool_call_id
          elif meta_entry.get("tool_call_id"):
            tool_call_id = str(meta_entry["tool_call_id"])
          if (
              pre_existing_emitted
              and has_new_disk_tool_step
              and bool(tool_span)
              and tool_span not in reconciled_tool_spans
          ):
            pre_existing_emitted = False
        else:
          after_ms, same_id_after_ms, prior_ended_by_tool = (
              _inherited_after_ms_with_same_id(
                  prev_meta,
                  queued_metas=step_tool_meta_queue.get(s_key_pt, ()),
                  trace_id=call_trace_id,
                  tool_name=tool_name,
                  tool_call_id=tool_call_id,
                  transcript_mod=transcript_mod,
                  max_prior_keys=state_mod._MAX_PRIOR_ENDED_BY_TOOL,
              )
          )
          if isinstance(prev_meta, Mapping):
            _enqueue_displaced_step_meta(
                step_tool_meta_queue,
                s_key_pt,
                prev_meta,
                reconciled_tool_spans,
                max_per_step=state_mod._MAX_STEP_TOOL_META_QUEUE_PER_STEP,
                max_keys=state_mod._MAX_STEP_TOOL_META,
                completed_tools=turn_completed_tools,
                privacy_mode=cfg.privacy_mode,
            )
          existing_spans_pt = _step_meta_spans(
              step_tool_meta, step_tool_meta_queue, s_key_pt
          )
          prior_turn_reused = (
              not late_prior_turn_close
              and step_idx < int(st.get("pre_inv_step_baseline") or 0)
          )
          own_unhooked_emitted = bool(
              pre_existing_emitted
              and not had_prev_meta
              and span_entry is None
              and not prior_turn_reused
              and not has_new_disk_tool_step
              and isinstance(prev_unhooked_tool, str)
              and transcript_mod.unhooked_tool_matches_hook(
                  prev_unhooked_tool, tool_name
              )
          )
          is_reused_call = (
              had_prev_meta
              or isinstance(span_entry, Mapping)
              or prior_turn_reused
              or has_new_disk_tool_step
              or (pre_existing_emitted and not own_unhooked_emitted)
          )
          had_prior_emitted_pt = bool(
              (pre_existing_emitted and not own_unhooked_emitted)
              or (s_key_pt in emitted_tool_sigs)
              or (step_idx in emitted_tool_steps)
          )
          if is_reused_call and int(st.get("transcript_offset") or 0) > 0:
            emitted_steps.discard(step_idx)
            emitted_tool_steps.discard(step_idx)
            pre_existing_emitted = False
          if span_entry is None and (
              (
                  not tool_call_id
                  and (
                      is_reused_call
                      or (bool(tool_span) and tool_span in emitted_tool_spans)
                  )
              )
              or (
                  bool(tool_call_id)
                  and bool(tool_span)
                  and (
                      tool_span in existing_spans_pt
                      or tool_span in emitted_tool_spans
                      or tool_span in reconciled_tool_spans
                  )
              )
          ):
            tool_span = _mint_unique_tool_span(
                schema_mod,
                conversation_id,
                inv_id,
                tool_call_id,
                has_step_idx,
                step_idx,
                now_ms,
                existing_spans=existing_spans_pt,
                emitted_tool_spans=emitted_tool_spans,
                reconciled_tool_spans=reconciled_tool_spans,
            )
            comp_ref = (
                completed_spans.get(comp_key_stored)
                if comp_key_stored
                else completed_spans.get(f"step:{step_idx}")
            )
            if isinstance(comp_ref, dict):
              comp_ref["span_id"] = tool_span
          eff_turn_ms = (
              int(span_entry["turn_ms"])
              if isinstance(span_entry, Mapping)
              and isinstance(span_entry.get("turn_ms"), int)
              and not isinstance(span_entry.get("turn_ms"), bool)
              else int(st.get("turn_started_ms") or 0)
          )
          step_reused_pt = bool(
              had_prev_meta
              or prior_turn_reused
              or had_prior_emitted_pt
          )
          meta_entry = {}
          if tool_name:
            meta_entry["tool_name"] = tool_name
          if tool_call_id:
            meta_entry["tool_call_id"] = tool_call_id
          if eff_turn_ms > 0:
            meta_entry["turn_ms"] = eff_turn_ms
          if after_ms > 0:
            meta_entry["after_ms"] = after_ms
          if same_id_after_ms > 0:
            meta_entry["same_id_after_ms"] = same_id_after_ms
          if prior_ended_by_tool:
            meta_entry["prior_ended_by_tool"] = prior_ended_by_tool
          if step_reused_pt:
            meta_entry["reused_step"] = True
          if isinstance(span_entry, Mapping):
            meta_entry["opened"] = True
            if not any(
                _meta_entry_is_unreconciled(call, reconciled_tool_spans)
                for call in transcript_mod._step_meta_candidates(
                    step_tool_meta, step_tool_meta_queue, s_key_pt
                )
            ):
              # The earlier attempts have their lines: a new one is this call's.
              meta_entry["prior_tx_caught_up"] = True
          step_tool_meta[s_key_pt] = meta_entry

        if tool_span:
          meta_entry["span_id"] = tool_span
        if call_trace_id:
          meta_entry["trace_id"] = call_trace_id
        eff_pt_efp = pt_exec_fp or (
            str(span_entry.get("exec_fp") or "")
            if isinstance(span_entry, Mapping)
            else ""
        )
        if not eff_pt_efp and not late_prior_turn_close:
          cur_ex_pt = str(st.get("turn_execution_id") or "")
          if cur_ex_pt:
            eff_pt_efp = state_mod.execution_hash(cur_ex_pt)
        if eff_pt_efp:
          meta_entry["exec_fp"] = eff_pt_efp
        meta_entry["ended_ms"] = now_ms
        meta_entry.pop("stopped_ms", None)
        if latency_ms is not None:
          meta_entry["latency_ms"] = latency_ms
        hook_exit_code = transcript_mod.extract_tool_exit_code(
            {"content": hook_result}, tool_name=tool_name
        )
        if hook_error and hook_exit_code == 0:
          hook_exit_code = None
        hook_failed = bool(hook_error) or (
            hook_exit_code is not None and hook_exit_code != 0
        )
        has_hook_outcome = (
            bool(hook_error)
            or bool(hook_result)
            or hook_exit_code is not None
        )
        hook_failed_pt = hook_failed
        if hook_exit_code is not None:
          meta_entry["exit_code"] = hook_exit_code
        else:
          meta_entry.pop("exit_code", None)
        if has_hook_outcome:
          meta_entry["failed"] = hook_failed
        else:
          meta_entry.pop("failed", None)
        if cfg.privacy_mode != "metadata_only":
          if hook_error:
            err_h = _error_digest(
                state_mod.sanitize_mod.redact_text(hook_error)
            )
          elif hook_exit_code is not None and hook_exit_code != 0:
            err_h = _error_digest(f"Command exited with code {hook_exit_code}")
          else:
            err_h = ""
          if err_h:
            _store_error_digest(
                meta_entry,
                err_h,
                is_real=bool(hook_error),
                privacy_mode=cfg.privacy_mode,
            )
          else:
            meta_entry.pop("eh", None)
            meta_entry.pop("eh2", None)
        else:
          meta_entry.pop("eh", None)
          meta_entry.pop("eh2", None)
        if hook_error and cfg.privacy_mode == "full":
          meta_entry["hook_error"] = state_mod.sanitize_mod.redact_text(
              hook_error
          )[:256]
        else:
          meta_entry.pop("hook_error", None)
        meta_entry.pop("stale", None)
        meta_entry.pop("stale_ms", None)
        meta_entry.pop("unnumbered_bleed", None)
      elif not has_step_idx:
        span_sidx = (
            span_entry.get("step_idx")
            if isinstance(span_entry, Mapping)
            else None
        )
        if (
            isinstance(span_sidx, int)
            and not isinstance(span_sidx, bool)
            and span_sidx >= 0
        ):
          sm = _find_existing_step_meta(
              step_tool_meta,
              step_tool_meta_queue,
              str(span_sidx),
              tool_span=tool_span,
              tool_call_id=tool_call_id,
              allow_span_match=bool(tool_span),
              trace_id=call_trace_id,
          )
          if isinstance(sm, dict):
            prev_meta_failed = prev_meta_failed or bool(
                sm.get("failed") or sm.get("reconciled_failed")
            )
            sm["ended_ms"] = now_ms
            sm.pop("stopped_ms", None)
            if call_trace_id:
              sm["trace_id"] = call_trace_id
            eff_sm_efp = pt_exec_fp or (
                str(span_entry.get("exec_fp") or "")
                if isinstance(span_entry, Mapping)
                else ""
            )
            if not eff_sm_efp and not late_prior_turn_close:
              cur_ex_sm = str(st.get("turn_execution_id") or "")
              if cur_ex_sm:
                eff_sm_efp = state_mod.execution_hash(cur_ex_sm)
            if eff_sm_efp:
              sm["exec_fp"] = eff_sm_efp
            if latency_ms is not None:
              sm["latency_ms"] = latency_ms
            hook_exit_code = transcript_mod.extract_tool_exit_code(
                {"content": hook_result}, tool_name=tool_name
            )
            if hook_error and hook_exit_code == 0:
              hook_exit_code = None
            hook_failed = bool(hook_error) or (
                hook_exit_code is not None and hook_exit_code != 0
            )
            has_hook_outcome = (
                bool(hook_error)
                or bool(hook_result)
                or hook_exit_code is not None
            )
            hook_failed_pt = hook_failed
            if hook_exit_code is not None:
              sm["exit_code"] = hook_exit_code
            else:
              sm.pop("exit_code", None)
            if has_hook_outcome:
              sm["failed"] = hook_failed
            else:
              sm.pop("failed", None)
            if cfg.privacy_mode != "metadata_only":
              if hook_error:
                err_h = _error_digest(
                    state_mod.sanitize_mod.redact_text(hook_error)
                )
              elif hook_exit_code is not None and hook_exit_code != 0:
                err_h = _error_digest(
                    f"Command exited with code {hook_exit_code}"
                )
              else:
                err_h = ""
              if err_h:
                _store_error_digest(
                    sm,
                    err_h,
                    is_real=bool(hook_error),
                    privacy_mode=cfg.privacy_mode,
                )
              else:
                sm.pop("eh", None)
                sm.pop("eh2", None)
            else:
              sm.pop("eh", None)
              sm.pop("eh2", None)
            if hook_error and cfg.privacy_mode == "full":
              sm["hook_error"] = state_mod.sanitize_mod.redact_text(
                  hook_error
              )[:256]
            else:
              sm.pop("hook_error", None)
        else:
          if (
              span_entry is None
              and bool(tool_call_id)
              and bool(tool_span)
              and (
                  tool_span in emitted_tool_spans
                  or tool_span in reconciled_tool_spans
              )
          ):
            has_same_turn_meta = False
            for s_k_chk in list(step_tool_meta.keys()) + [
                k for k in step_tool_meta_queue.keys() if k not in step_tool_meta
            ]:
              if _find_existing_step_meta(
                  step_tool_meta,
                  step_tool_meta_queue,
                  s_k_chk,
                  tool_span=tool_span,
                  tool_call_id=tool_call_id,
                  allow_span_match=True,
                  trace_id=trace_id,
              ) is not None:
                has_same_turn_meta = True
                break
            if not has_same_turn_meta:
              tool_span = _mint_unique_tool_span(
                  schema_mod,
                  conversation_id,
                  inv_id,
                  tool_call_id,
                  False,
                  None,
                  now_ms,
                  existing_spans=(),
                  emitted_tool_spans=emitted_tool_spans,
                  reconciled_tool_spans=reconciled_tool_spans,
              )
              if comp_key_stored and isinstance(
                  completed_spans.get(comp_key_stored), dict
              ):
                completed_spans[comp_key_stored]["span_id"] = tool_span
          _mark_unnumbered_bleed(
              step_tool_meta,
              tool_call_id,
              now_ms,
              emitted_tool_spans,
              step_tool_meta_queue=step_tool_meta_queue,
          )
      resolved_meta: dict[str, Any] | None = meta_entry if has_step_idx else sm

      _update_last_assistant_from_steps(
          st, pt_read_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
      )

      # The tool's own step counts too, so this takes all of the new steps.
      _follow_steps(pt_read_steps)
      pt_planner_meta: list[dict[str, int | None]] = []

      def _convert_pt_slice(slice_steps: list[dict[str, Any]]) -> None:
        if not slice_steps:
          return
        prev_emitted_slice = set(emitted_steps)
        slice_planner_meta: list[dict[str, int | None]] = []
        pt_call_inferred: list[bool] = []
        pt_call_indices = _planner_call_indices_for_steps(
            st,
            slice_steps,
            pending_llm_call_indices,
            emitted_steps=emitted_steps,
            emitted_planner_call_indices=emitted_planner_call_indices,
            strict_ambiguous=True,
            inferred_out=pt_call_inferred,
        )
        emitted_other_rows = _rows_for(
            slice_steps,
            cfg,
            conversation_id,
            invocation_id=inv_id,
            trace_id=trace_id,
            parent_span_id=inv_span,
            emitted_steps=emitted_steps,
            emitted_planner_steps=emitted_planner_steps,
            pending_user_input_hashes=pending_hook_user_hashes,
            transcript_emitted_user_hashes=transcript_emitted_user_hashes,
            step_tool_meta=step_tool_meta,
            pending_planner_tool_names=pending_planner_tool_names,
            planner_call_indices=pt_call_indices,
            planner_call_inferred=pt_call_inferred,
            emitted_planner_meta=slice_planner_meta,
            hook_context=payload,
        )
        _record_emitted_planner_calls(
            emitted_other_rows,
            emitted_planner_call_indices,
            emitted_planner_step_calls,
            emitted_planner_meta=slice_planner_meta,
        )
        _record_completed_turn_calls(
            slice_steps,
            slice_planner_meta,
            last_turn_completed_calls,
            privacy_mode=cfg.privacy_mode,
            sanitize_mod=state_mod.sanitize_mod,
            fallback_model=model_name,
            execution_id=str(
                extra_1p.get("execution_id") or st.get("turn_execution_id") or ""
            ),
            invocation_id=inv_id,
            user_hash=str(st.get("turn_user_hash") or ""),
            user_hash_fn=transcript_mod.user_input_hash,
            step_records=emitted_planner_step_records,
        )
        _record_completed_exec_calls(
            completed_exec_calls,
            inv_id,
            str(extra_1p.get("execution_id") or st.get("turn_execution_id") or ""),
            slice_planner_meta,
        )
        if any(not m.get("is_error") for m in slice_planner_meta):
          st["turn_had_tx_planner"] = True
        if any(
            r.get("event_type") == "USER_MESSAGE_RECEIVED"
            for r in emitted_other_rows
        ):
          st["turn_awaiting_user_input"] = False
          awaiting_emitted_steps.clear()
        elif bool(st.get("turn_awaiting_user_input", False)):
          awaiting_emitted_steps.update(
              x for x in (emitted_steps - prev_emitted_slice) if x >= 0
          )
        pt_planner_meta.extend(slice_planner_meta)
        rows.extend(emitted_other_rows)

      def _convert_pt_slice_excluding_own(
          slice_steps: list[dict[str, Any]],
      ) -> None:
        if not slice_steps:
          return
        own_meta = (
            resolved_meta if isinstance(resolved_meta, dict) else meta_entry
        )
        if not isinstance(own_meta, dict):
          _convert_pt_slice(slice_steps)
          return
        had_rec_key = "reconciled" in own_meta
        prev_rec_val = own_meta.get("reconciled")
        own_meta["reconciled"] = True
        try:
          _convert_pt_slice(slice_steps)
        finally:
          if had_rec_key:
            own_meta["reconciled"] = prev_rec_val
          else:
            own_meta.pop("reconciled", None)

      # The steps up to the last line known at this step are written as when
      # they were first read. Its lines have their rows: they only use up their
      # planner slots.
      known_slice: list[dict[str, Any]] = []
      for known in pt_known_steps:
        if not _is_tool_line_at(known, step_idx, transcript_mod):
          known_slice.append(known)
          continue
        _convert_pt_slice_excluding_own(known_slice)
        known_slice = []
        k_name, k_cid = transcript_mod._step_tool_identity(known)
        k_pkey, k_calls, k_slot = transcript_mod._planner_slot_with_step_key(
            step_idx,
            planner_tool_calls,
            emitted_tool_steps,
            used_planner_slots=used_planner_slots,
            call_id=k_cid,
            tool_name=k_name,
            step_type=str(known.get("type") or "").upper(),
        )
        if k_pkey and k_calls is not None and 0 <= k_slot < len(k_calls):
          _record_used_planner_slot(
              used_planner_slots, k_pkey, k_slot, len(k_calls)
          )
          if k_cid and str(k_calls[k_slot].get("id") or "") == k_cid:
            _record_used_planner_slot(
                explicit_used_planner_slots, k_pkey, k_slot, len(k_calls)
            )
        emitted_tool_steps.add(step_idx)

      cand_positions: list[int] = []
      if (
          has_step_idx
          and not pre_existing_emitted
          and not active_earlier_failed_replay
      ):
        for idx_s, s in enumerate(new_steps):
          if (
              late_prior_turn_close
              and str(s.get("type") or "").upper() == "USER_INPUT"
          ):
            break
          s_idx = s.get("step_index")
          if (
              isinstance(s_idx, int)
              and not isinstance(s_idx, bool)
              and s_idx == step_idx
              and transcript_mod.step_is_tool_step(s)
          ):
            cand_positions.append(idx_s)

      matched_step: dict[str, Any] | None = None
      matched_slot_name = ""
      unsure_failed_line = False
      prior_step_emitted_pt = False
      if not cand_positions:
        if late_prior_turn_close:
          _convert_pt_slice_excluding_own(new_steps)
        else:
          _convert_pt_slice(new_steps)
        prior_step_emitted_pt = bool(
            has_step_idx
            and (
                str(step_idx) in emitted_tool_sigs
                or step_idx in emitted_tool_steps
                or step_idx in emitted_steps
            )
        )
      else:
        eff_planner_inc: dict[str, list[dict[str, str]]] = {
            k: list(v) for k, v in planner_tool_calls.items()
        }
        eff_emitted_inc: set[int] = set(emitted_tool_steps)
        eff_used_inc: dict[str, list[int]] = {
            k: list(v) for k, v in used_planner_slots.items()
        }
        eff_explicit_used_inc: dict[str, list[int]] = {
            k: list(v) for k, v in explicit_used_planner_slots.items()
        }
        eff_emitted_steps_inc: set[int] = set(emitted_steps)
        eff_turn_planner_steps_inc: set[int] = {
            int(rk)
            for rk in eff_planner_inc
            if isinstance(rk, str) and rk.isascii() and rk.isdigit() and len(rk) <= 19
        }
        eff_emitted_sigs_inc: dict[str, str] = dict(emitted_tool_sigs)
        eff_consumed_spans_inc: set[str] = set(reconciled_tool_spans)
        eff_consumed_meta_inc: set[tuple[str, int]] = set()
        eff_sig_pm_inc = cfg.privacy_mode
        preview_cursor = 0
        preview_max_step_idx: int | None = None

        def _preview_unconsumed(
            s_key_p: str,
        ) -> list[tuple[int, Mapping[str, Any]]]:
          if not s_key_p:
            return []
          out_p: list[tuple[int, Mapping[str, Any]]] = []
          for c_idx, cand in enumerate(
              transcript_mod._step_meta_candidates(
                  step_tool_meta, step_tool_meta_queue, s_key_p
              )
          ):
            c_span = str(cand.get("span_id") or "")
            if (
                cand is meta_entry
                or cand.get("reconciled") is True
                or (
                    bool(c_span)
                    and (c_span in eff_consumed_spans_inc or c_span == tool_span)
                )
                or (s_key_p, c_idx) in eff_consumed_meta_inc
            ):
              continue
            out_p.append((c_idx, cand))
          return out_p

        def _preview_prior_acc(s_key_a: str, cand_idx_a: int, cand_a: Mapping[str, Any]) -> bool:
          if not s_key_a or cand_idx_a <= 0:
            return False
          return transcript_mod._prior_attempts_accounted_for_cand(
              s_key_a, cand_idx_a, cand_a,
              transcript_mod._step_meta_candidates(step_tool_meta, step_tool_meta_queue, s_key_a),
              consumed_meta_entries=eff_consumed_meta_inc,
              consumed_spans=eff_consumed_spans_inc,
          )

        def _advance_batch_preview_to(upto_pos: int) -> None:
          nonlocal preview_cursor, preview_max_step_idx
          while preview_cursor < upto_pos:
            prev_s = new_steps[preview_cursor]
            prev_pos = preview_cursor
            preview_cursor += 1
            prev_idx = prev_s.get("step_index")
            if not (
                isinstance(prev_idx, int)
                and not isinstance(prev_idx, bool)
                and prev_idx >= 0
            ):
              continue
            prev_max_p = preview_max_step_idx
            if preview_max_step_idx is None or prev_idx > preview_max_step_idx:
              preview_max_step_idx = prev_idx
            prev_type = str(prev_s.get("type") or "").upper()
            prev_is_tool = transcript_mod.step_is_tool_step(prev_s)
            s_key_p = str(prev_idx)
            if prev_type == "PLANNER_RESPONSE":
              if prev_idx in eff_turn_planner_steps_inc:
                slots_chk = transcript_mod._extract_planner_slots(prev_s)
                existing_chk = eff_planner_inc.get(s_key_p)
                slots_changed_p = (
                    existing_chk != slots_chk
                    if isinstance(existing_chk, list)
                    else bool(slots_chk)
                )
                if not slots_changed_p:
                  continue
            elif prev_type == "USER_INPUT":
              if prev_idx in eff_emitted_steps_inc:
                u_text_p = transcript_mod.extract_user_request_text(
                    str(prev_s.get("content") or "")
                )
                u_hash_p = (
                    transcript_mod.user_input_hash(u_text_p) if u_text_p else ""
                )
                rewound_p = bool(
                    prev_max_p is not None and prev_idx <= prev_max_p
                )
                if (
                    not rewound_p
                    and u_hash_p
                    and (
                        u_hash_p in pending_hook_user_hashes
                        or u_hash_p in transcript_emitted_user_hashes
                        or u_hash_p in prior_tx_user_hashes
                    )
                ):
                  continue
            elif prev_idx in eff_emitted_steps_inc or (
                prev_is_tool and s_key_p in eff_emitted_sigs_inc
            ):
              if not prev_is_tool:
                continue
              allow_reuse_p = False
              prev_sig = eff_emitted_sigs_inc.get(s_key_p)
              if prev_sig is not None and not transcript_mod._tool_sig_matches(
                  prev_s, prev_sig, privacy_mode=eff_sig_pm_inc
              ):
                allow_reuse_p = True
              else:
                for c_idx_pr, cand in _preview_unconsumed(s_key_p):
                  prior_acc_pr = _preview_prior_acc(s_key_p, c_idx_pr, cand)
                  c_ok, _ = transcript_mod.step_matches_tool_meta(
                      prev_s,
                      cand,
                      trace_id=trace_id,
                      planner_tool_calls=eff_planner_inc,
                      emitted_tool_steps=eff_emitted_inc,
                      used_planner_slots=eff_used_inc,
                      explicit_used_planner_slots=eff_explicit_used_inc,
                      has_newer_non_failed_step=transcript_mod._has_newer_non_failed_if_needed(
                          new_steps, prev_pos, prev_idx, cand, prior_acc=prior_acc_pr
                      ),
                      prior_attempts_accounted=prior_acc_pr,
                  )
                  if c_ok:
                    allow_reuse_p = True
                    break
              if not allow_reuse_p:
                continue

            if prev_type == "USER_INPUT":
              eff_planner_inc.clear()
              eff_used_inc.clear()
              eff_explicit_used_inc.clear()
              eff_turn_planner_steps_inc.clear()
              for ek in [k for k in eff_emitted_inc if k >= prev_idx]:
                eff_emitted_inc.discard(ek)
              eff_emitted_steps_inc.add(prev_idx)
            elif prev_type == "PLANNER_RESPONSE":
              reused_epoch = prev_idx in eff_emitted_inc
              for rk in list(eff_planner_inc):
                if (
                    isinstance(rk, str)
                    and rk.isascii()
                    and rk.isdigit()
                    and len(rk) <= 19
                    and int(rk) >= prev_idx
                ):
                  eff_planner_inc.pop(rk, None)
                  eff_used_inc.pop(rk, None)
                  eff_explicit_used_inc.pop(rk, None)
                  reused_epoch = True
              if reused_epoch:
                for ek in [k for k in eff_emitted_inc if k >= prev_idx]:
                  eff_emitted_inc.discard(ek)
              slots = transcript_mod._extract_planner_slots(prev_s)
              if not slots:
                eff_planner_inc.clear()
                eff_used_inc.clear()
                eff_explicit_used_inc.clear()
                eff_emitted_inc.clear()
              else:
                eff_planner_inc[s_key_p] = slots
                eff_used_inc.pop(s_key_p, None)
                eff_explicit_used_inc.pop(s_key_p, None)
                if len(eff_planner_inc) > transcript_mod._MAX_PLANNER_CALL_HISTORY:
                  keep_keys = {
                      str(k)
                      for k in sorted(
                          int(rk)
                          for rk in eff_planner_inc
                          if isinstance(rk, str)
                          and rk.isascii()
                          and rk.isdigit()
                          and len(rk) <= 19
                      )[-transcript_mod._MAX_PLANNER_CALL_HISTORY :]
                  }
                  for rk in list(eff_planner_inc):
                    if rk not in keep_keys:
                      eff_planner_inc.pop(rk, None)
                      eff_used_inc.pop(rk, None)
                      eff_explicit_used_inc.pop(rk, None)
              eff_turn_planner_steps_inc.add(prev_idx)
              eff_emitted_steps_inc.add(prev_idx)
            elif prev_type == "ERROR_MESSAGE" and transcript_mod._is_denied_tool_error(
                prev_s
            ):
              d_name, d_cid = transcript_mod._step_tool_identity(prev_s)
              d_pkey, d_calls, d_pos = transcript_mod._planner_slot_with_step_key(
                  prev_idx,
                  eff_planner_inc,
                  eff_emitted_inc,
                  used_planner_slots=eff_used_inc,
                  call_id=d_cid,
                  tool_name=d_name,
              )
              if d_pkey and d_calls is not None and 0 <= d_pos < len(d_calls):
                _record_used_planner_slot(
                    eff_used_inc, d_pkey, d_pos, len(d_calls)
                )
                if d_cid and str(d_calls[d_pos].get("id") or "") == d_cid:
                  _record_used_planner_slot(
                      eff_explicit_used_inc, d_pkey, d_pos, len(d_calls)
                  )
              eff_emitted_inc.add(prev_idx)
              eff_emitted_steps_inc.add(prev_idx)
            elif prev_is_tool:
              prev_name, prev_cid = transcript_mod._step_tool_identity(prev_s)
              unconsumed_p = _preview_unconsumed(s_key_p)
              prev_meta: Mapping[str, Any] | None = None
              prev_matched_slot = ""
              prev_matched_idx: int | None = None
              matched_id_p: list[tuple[int, Mapping[str, Any], str]] = []
              if prev_cid and unconsumed_p:
                for c_idx, cand in unconsumed_p:
                  if str(cand.get("tool_call_id") or "") != prev_cid:
                    continue
                  prior_acc_pid = _preview_prior_acc(s_key_p, c_idx, cand)
                  c_ok, c_slot = transcript_mod.step_matches_tool_meta(
                      prev_s,
                      cand,
                      trace_id=trace_id,
                      planner_tool_calls=eff_planner_inc,
                      emitted_tool_steps=eff_emitted_inc,
                      used_planner_slots=eff_used_inc,
                      explicit_used_planner_slots=eff_explicit_used_inc,
                      has_newer_non_failed_step=transcript_mod._has_newer_non_failed_if_needed(
                          new_steps, prev_pos, prev_idx, cand, prior_acc=prior_acc_pid
                      ),
                      prior_attempts_accounted=prior_acc_pid,
                  )
                  if c_ok:
                    matched_id_p.append((c_idx, cand, c_slot))
              if len(matched_id_p) == 1:
                prev_matched_idx, prev_meta, prev_matched_slot = matched_id_p[0]
              if prev_meta is None and unconsumed_p:
                prev_err_s = str(prev_s.get("error") or "")
                prev_status_s = str(prev_s.get("status") or "").upper()
                prev_completed_s = (
                    prev_status_s in ("DONE", "ERROR", "INVALID")
                    or not prev_status_s
                )
                scored_p: list[
                    tuple[tuple[int, int, int, int, int], int, Mapping[str, Any], str]
                ] = []
                if matched_id_p:
                  matched_p_to_score = matched_id_p
                else:
                  matched_p_to_score = []
                  for c_idx, cand in unconsumed_p:
                    if prev_cid and str(cand.get("tool_call_id") or "") == prev_cid:
                      continue
                    prior_acc_pc = _preview_prior_acc(s_key_p, c_idx, cand)
                    c_ok, c_slot = transcript_mod.step_matches_tool_meta(
                        prev_s,
                        cand,
                        trace_id=trace_id,
                        planner_tool_calls=eff_planner_inc,
                        emitted_tool_steps=eff_emitted_inc,
                        used_planner_slots=eff_used_inc,
                        explicit_used_planner_slots=eff_explicit_used_inc,
                        has_newer_non_failed_step=transcript_mod._has_newer_non_failed_if_needed(
                            new_steps, prev_pos, prev_idx, cand, prior_acc=prior_acc_pc
                        ),
                        prior_attempts_accounted=prior_acc_pc,
                    )
                    if c_ok:
                      matched_p_to_score.append((c_idx, cand, c_slot))
                for c_idx, cand, c_slot in matched_p_to_score:
                  cand_ended = (
                      1
                      if (
                          isinstance(cand.get("ended_ms"), int)
                          and not isinstance(cand.get("ended_ms"), bool)
                      )
                      else 0
                  )
                  cand_tool_s = (
                      str(cand.get("tool_name") or "")
                      or prev_name
                      or prev_type.lower()
                  )
                  step_ec_s = transcript_mod.extract_tool_exit_code(
                      prev_s, tool_name=cand_tool_s
                  )
                  raw_c_ec = cand.get("exit_code")
                  cand_ec_s = (
                      raw_c_ec
                      if isinstance(raw_c_ec, int)
                      and not isinstance(raw_c_ec, bool)
                      else None
                  )
                  if cand_ec_s is not None and step_ec_s is not None:
                    ec_score = 2 if cand_ec_s == step_ec_s else -2
                  elif cand.get("failed") is not None:
                    step_failed_s = (
                        prev_status_s in ("ERROR", "INVALID")
                        or bool(prev_err_s)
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
                          and prev_err_s
                          and (
                              cand_herr == prev_err_s
                              or cand_herr in prev_err_s
                              or prev_err_s in cand_herr
                          )
                      )
                      else 0
                  )
                  no_contradict = 0 if ec_score < 0 else 1
                  ended_pref = cand_ended if prev_completed_s else 0
                  scored_p.append((
                      (no_contradict, ended_pref, err_score, ec_score, -c_idx),
                      c_idx,
                      cand,
                      c_slot,
                  ))
                if scored_p:
                  _, prev_matched_idx, prev_meta, prev_matched_slot = max(
                      scored_p, key=lambda x: x[0]
                  )
              if prev_meta is not None:
                m_span = str(prev_meta.get("span_id") or "")
                if m_span:
                  eff_consumed_spans_inc.add(m_span)
                if prev_matched_idx is not None:
                  eff_consumed_meta_inc.add((s_key_p, prev_matched_idx))

              prev_meta_name = (
                  str(prev_meta.get("tool_name") or "")
                  if prev_meta is not None
                  else ""
              )
              prev_meta_cid = (
                  str(prev_meta.get("tool_call_id") or "")
                  if prev_meta is not None
                  else ""
              )
              p_key, best_c, slot_p = transcript_mod._planner_slot_with_step_key(
                  prev_idx,
                  eff_planner_inc,
                  eff_emitted_inc,
                  used_planner_slots=eff_used_inc,
                  call_id=prev_cid or prev_meta_cid,
                  tool_name=prev_name or prev_meta_name,
                  step_type=prev_type,
              )
              active_slot_name_p = (
                  str(best_c[slot_p].get("name") or "")
                  if best_c is not None and 0 <= slot_p < len(best_c)
                  else ""
              )
              if (
                  prev_meta_name
                  and prev_meta_name != "unknown"
                  and (
                      not prev_name
                      or (
                          prev_meta_name.lower() in transcript_mod._COMMAND_TOOL_NAMES
                          and prev_name.lower() not in transcript_mod._COMMAND_TOOL_NAMES
                          and prev_name.lower() not in transcript_mod._KNOWN_NON_COMMAND_TOOLS
                      )
                  )
              ):
                prev_eff_name = prev_meta_name
              elif prev_name:
                prev_eff_name = prev_name
              elif prev_type in ("GENERIC", "TOOL") and active_slot_name_p:
                prev_eff_name = active_slot_name_p
              else:
                prev_eff_name = prev_type.lower()
              prev_eff_cid = prev_cid or prev_meta_cid
              if (
                  p_key
                  and best_c is not None
                  and 0 <= slot_p < len(best_c)
                  and (
                      not active_slot_name_p
                      or transcript_mod._slot_name_matches_hint(
                          active_slot_name_p,
                          tool_name=prev_eff_name,
                          step_type=prev_type,
                      )
                      or (prev_matched_slot and active_slot_name_p == prev_matched_slot)
                      or (
                          prev_eff_cid
                          and str(best_c[slot_p].get("id") or "") == prev_eff_cid
                      )
                  )
              ):
                _record_used_planner_slot(eff_used_inc, p_key, slot_p, len(best_c))
                if (
                    prev_eff_cid
                    and str(best_c[slot_p].get("id") or "") == prev_eff_cid
                ):
                  _record_used_planner_slot(
                      eff_explicit_used_inc, p_key, slot_p, len(best_c)
                  )
              if s_key_p in eff_planner_inc:
                eff_planner_inc.pop(s_key_p, None)
                eff_used_inc.pop(s_key_p, None)
                eff_explicit_used_inc.pop(s_key_p, None)
              eff_emitted_inc.add(prev_idx)
              eff_emitted_steps_inc.add(prev_idx)
              eff_emitted_sigs_inc[s_key_p] = transcript_mod.tool_step_signature(
                  prev_s, privacy_mode=eff_sig_pm_inc
              )

        cand_batch_states: dict[
            int,
            tuple[
                dict[str, list[dict[str, str]]],
                set[int],
                dict[str, list[int]],
                dict[str, list[int]],
            ],
        ] = {}
        raw_cands_pt = transcript_mod._step_meta_candidates(
            step_tool_meta, step_tool_meta_queue, str(step_idx)
        )
        own_cand_idx_pt = next(
            (i_pt for i_pt, c_pt in enumerate(raw_cands_pt) if c_pt is meta_entry or (tool_span and str(c_pt.get("span_id") or "") == tool_span)),
            -1,
        )
        matching_cands: list[tuple[int, int, str]] = []
        for pos_idx, cand_pos in enumerate(cand_positions):
          _advance_batch_preview_to(cand_pos)
          c_planner = {k: list(v) for k, v in eff_planner_inc.items()}
          c_emitted = set(eff_emitted_inc)
          c_used = {k: list(v) for k, v in eff_used_inc.items()}
          c_explicit_used = {
              k: list(v) for k, v in eff_explicit_used_inc.items()
          }
          cand_batch_states[cand_pos] = (
              c_planner,
              c_emitted,
              c_used,
              c_explicit_used,
          )
          prior_acc_pt = (
              transcript_mod._prior_attempts_accounted_for_cand(
                  str(step_idx), own_cand_idx_pt, meta_entry, raw_cands_pt,
                  consumed_meta_entries=eff_consumed_meta_inc,
                  consumed_spans=eff_consumed_spans_inc,
              )
              if isinstance(meta_entry, Mapping) and own_cand_idx_pt > 0
              else False
          )
          is_match, slot_name_c = transcript_mod.step_matches_tool_meta(
              new_steps[cand_pos],
              meta_entry,
              trace_id=call_trace_id,
              planner_tool_calls=c_planner,
              emitted_tool_steps=c_emitted,
              used_planner_slots=c_used,
              explicit_used_planner_slots=c_explicit_used,
              has_newer_non_failed_step=transcript_mod._has_newer_non_failed_if_needed(
                  new_steps, cand_pos, step_idx, meta_entry, prior_acc=prior_acc_pt
              ),
              prior_attempts_accounted=prior_acc_pt,
          )
          if is_match:
            matching_cands.append((pos_idx, cand_pos, slot_name_c))

        if (
            not matching_cands
            and hook_failed_pt
            and cand_positions
        ):
          zero_exit_cands: list[tuple[int, int, str]] = []
          for pos_idx, cand_pos in enumerate(cand_positions):
            c_planner, c_emitted, c_used, c_explicit_used = cand_batch_states[
                cand_pos
            ]
            # A call with its PreToolUse, or a step with the hook's own output.
            if not (
                isinstance(span_entry, Mapping)
                or _same_output(hook_result, new_steps[cand_pos])
                or transcript_mod.zero_exit_override_allowed(
                    new_steps[cand_pos],
                    meta_entry,
                    trace_id=call_trace_id,
                    planner_tool_calls=c_planner,
                    emitted_tool_steps=c_emitted,
                    used_planner_slots=c_used,
                    explicit_used_planner_slots=c_explicit_used,
                )
            ):
              continue
            z_match, z_slot = transcript_mod.step_matches_tool_meta(
                new_steps[cand_pos],
                meta_entry,
                trace_id=call_trace_id,
                planner_tool_calls=c_planner,
                emitted_tool_steps=c_emitted,
                used_planner_slots=c_used,
                explicit_used_planner_slots=c_explicit_used,
                allow_zero_exit_override=True,
            )
            if z_match:
              zero_exit_cands.append((pos_idx, cand_pos, z_slot))
          if len(zero_exit_cands) == 1:
            _, z_pos, _ = zero_exit_cands[0]
            z_step = new_steps[z_pos]
            z_planner, z_emitted, z_used, z_exp_used = cand_batch_states[z_pos]
            has_competing_pt = False
            for c_other in transcript_mod._step_meta_candidates(
                step_tool_meta, step_tool_meta_queue, s_key_pt
            ):
              if (
                  not _meta_entry_is_unreconciled(c_other, reconciled_tool_spans)
                  or c_other is meta_entry
                  or (tool_span and str(c_other.get("span_id") or "") == tool_span)
                  or transcript_mod._is_prior_stopped_only_meta(c_other, call_trace_id)
              ):
                continue
              other_ok, _ = transcript_mod.step_matches_tool_meta(
                  z_step,
                  c_other,
                  trace_id=call_trace_id,
                  planner_tool_calls=z_planner,
                  emitted_tool_steps=z_emitted,
                  used_planner_slots=z_used,
                  explicit_used_planner_slots=z_exp_used,
                  allow_zero_exit_override=True,
              )
              if other_ok:
                has_competing_pt = True
                break
            if not has_competing_pt:
              for oe in open_spans.values():
                if not isinstance(oe, Mapping) or oe.get("step_idx") != step_idx:
                  continue
                oe_span = str(oe.get("span_id") or "")
                if tool_span and oe_span == tool_span:
                  continue
                oe_meta: dict[str, Any] = {
                    "tool_name": str(oe.get("name") or ""),
                    "tool_call_id": str(oe.get("tool_call_id") or ""),
                    "trace_id": str(oe.get("trace_id") or ""),
                    "opened": True,
                }
                oe_turn_ms = oe.get("turn_ms")
                if isinstance(oe_turn_ms, int) and not isinstance(oe_turn_ms, bool):
                  oe_meta["turn_ms"] = oe_turn_ms
                oe_ok, _ = transcript_mod.step_matches_tool_meta(
                    z_step,
                    oe_meta,
                    trace_id=call_trace_id,
                    planner_tool_calls=z_planner,
                    emitted_tool_steps=z_emitted,
                    used_planner_slots=z_used,
                    explicit_used_planner_slots=z_exp_used,
                    allow_zero_exit_override=True,
                )
                if oe_ok:
                  has_competing_pt = True
                  break
            if not has_competing_pt:
              matching_cands = zero_exit_cands

        chosen_cand: tuple[int, int, str] | None = None
        calls_pt = [
            c
            for c in raw_cands_pt
            if c is meta_entry
            or (
                _meta_entry_is_unreconciled(c, reconciled_tool_spans)
                and not transcript_mod._is_prior_stopped_only_meta(
                    c, call_trace_id
                )
            )
        ]
        in_order_pt: list[tuple[Mapping[str, Any], str]] = []
        if (
            not hook_failed_pt
            and calls_pt
            and calls_pt[-1] is meta_entry
            and any(map(transcript_mod._is_timeout_meta, raw_cands_pt))
        ):
          f_planner, f_emitted, f_used, f_exp_used = cand_batch_states[
              cand_positions[0]
          ]
          in_order_pt = transcript_mod.calls_of_last_lines(
              [new_steps[pos] for pos in cand_positions],
              calls_pt,
              trace_id=call_trace_id,
              planner_tool_calls=f_planner,
              emitted_tool_steps=f_emitted,
              used_planner_slots=f_used,
              explicit_used_planner_slots=f_exp_used,
          )
        if in_order_pt:
          unsure_failed_line = transcript_mod.line_may_be_of_skipped_call(
              new_steps[cand_positions[-1]], calls_pt, len(cand_positions)
          )
          chosen_cand = (
              len(cand_positions) - 1, cand_positions[-1], in_order_pt[-1][1]
          )
        elif matching_cands:
          all_unrec_pt = [
              c
              for c in transcript_mod._step_meta_candidates(
                  step_tool_meta, step_tool_meta_queue, s_key_pt
              )
              if _meta_entry_is_unreconciled(c, reconciled_tool_spans)
              and not transcript_mod._is_prior_stopped_only_meta(c, call_trace_id)
          ]
          older_unrec_pt: list[Mapping[str, Any]] = []
          for c in all_unrec_pt:
            c_span = str(c.get("span_id") or "")
            c_cid = str(c.get("tool_call_id") or "")
            c_trace = str(c.get("trace_id") or "")
            span_conflict = bool(tool_span and c_span and tool_span != c_span)
            trace_conflict = bool(
                call_trace_id and c_trace and call_trace_id != c_trace
            )
            if (
                c is meta_entry
                or (tool_span and c_span == tool_span)
                or (
                    tool_call_id
                    and c_cid == tool_call_id
                    and not span_conflict
                    and not trace_conflict
                )
            ):
              break
            older_unrec_pt.append(c)

          ended_older_pt: list[Mapping[str, Any]] = []
          unended_older_pt: list[Mapping[str, Any]] = []
          for old_c in older_unrec_pt:
            if isinstance(old_c.get("ended_ms"), int) and not isinstance(
                old_c.get("ended_ms"), bool
            ):
              ended_older_pt.append(old_c)
            else:
              unended_older_pt.append(old_c)

          has_hook_signal = (
              bool(hook_result)
              or bool(hook_error)
              or hook_exit_code is not None
          )
          own_started_ms = (
              _safe_nonneg_int(span_entry.get("started_ms"))
              if isinstance(span_entry, Mapping)
              else 0
          )

          def _only_line_of_retry(
              cand_pos: int, old_c: Mapping[str, Any]
          ) -> bool:
            """Returns True for a last line from after `old_c` and this start."""
            floor_ms, _ = transcript_mod._created_bounds_ms(
                new_steps[cand_pos].get("created_at")
            )
            return (
                cand_pos == cand_positions[-1]
                and floor_ms is not None
                and floor_ms >= own_started_ms
                and floor_ms > _safe_nonneg_int(old_c.get("ended_ms"))
            )

          reserved_for_older: set[int] = set()
          soft_reserved_for_unended: set[int] = set()
          # Steps that an attempt which timed out may have written.
          timeout_reserved_steps: set[int] = set()
          claimed_older_ids: set[int] = set()
          for old_ended, group_older in (
              (True, ended_older_pt),
              (False, unended_older_pt),
          ):
            for old_c in group_older:
              old_cid_r = str(old_c.get("tool_call_id") or "")
              raw_old_ec = old_c.get("exit_code")
              old_ec = (
                  raw_old_ec
                  if isinstance(raw_old_ec, int) and not isinstance(raw_old_ec, bool)
                  else None
              )
              raw_old_failed = old_c.get("failed")
              old_failed = (
                  raw_old_failed if isinstance(raw_old_failed, bool) else None
              )
              old_timed_out = old_ended and old_failed is True and old_ec is None
              if old_timed_out and (hook_failed_pt or not has_hook_signal):
                # A failed line may just as well be this call's: Pass 1.5 gives
                # the timeout the first line instead.
                continue
              old_tool_r = str(old_c.get("tool_name") or "") or tool_name
              for cand_pos in cand_positions:
                if (
                    cand_pos in reserved_for_older
                    or cand_pos in soft_reserved_for_unended
                    or (old_timed_out and _only_line_of_retry(cand_pos, old_c))
                ):
                  continue
                cand_step_r = new_steps[cand_pos]
                _, cand_cid_r = transcript_mod._step_tool_identity(cand_step_r)
                if (
                    cand_cid_r
                    and tool_call_id
                    and cand_cid_r == tool_call_id
                    and old_cid_r != tool_call_id
                ):
                  continue
                c_planner_r, c_emitted_r, c_used_r, c_exp_r = cand_batch_states[
                    cand_pos
                ]
                old_ok, _ = transcript_mod.step_matches_tool_meta(
                    cand_step_r,
                    old_c,
                    trace_id=call_trace_id,
                    planner_tool_calls=c_planner_r,
                    emitted_tool_steps=c_emitted_r,
                    used_planner_slots=c_used_r,
                    explicit_used_planner_slots=c_exp_r,
                )
                if old_ok:
                  cand_ec_r = transcript_mod.extract_tool_exit_code(
                      cand_step_r, tool_name=old_tool_r
                  )
                  cand_err_r = str(cand_step_r.get("error") or "")
                  cand_status_r = str(cand_step_r.get("status") or "").upper()
                  cand_failed_r = (
                      cand_status_r in ("ERROR", "INVALID")
                      or bool(cand_err_r)
                      or (cand_ec_r is not None and cand_ec_r != 0)
                  )
                  old_contradicts_outcome = _exit_code_contradicts_step(
                      old_ec, cand_ec_r, cand_failed_r
                  )
                  if not old_contradicts_outcome:
                    if (
                        old_failed is True
                        and not cand_failed_r
                        and (
                            cand_ec_r is not None
                            or old_tool_r.lower()
                            not in transcript_mod._COMMAND_TOOL_NAMES
                        )
                    ):
                      old_contradicts_outcome = True
                    elif (
                        old_failed is False
                        and cand_failed_r
                        and old_tool_r.lower()
                        not in transcript_mod._COMMAND_TOOL_NAMES
                    ):
                      old_contradicts_outcome = True
                  if old_contradicts_outcome:
                    continue
                  if not old_ended and (
                      cand_status_r in ("DONE", "ERROR", "INVALID")
                      or not cand_status_r
                  ):
                    soft_reserved_for_unended.add(cand_pos)
                  else:
                    reserved_for_older.add(cand_pos)
                  claimed_older_ids.add(id(old_c))
                  break

          # Pass 1.5: allow unclaimed command timeouts (failed=True, exit_code=None)
          # to reserve their earliest matching step across all cand_positions
          # before Pass 2 scores matching_cands. A zero-exit step is only
          # soft-reserved.
          for old_c in (*ended_older_pt, *unended_older_pt):
            if id(old_c) in claimed_older_ids:
              continue
            raw_old_ec_s = old_c.get("exit_code")
            old_ec_s = (
                raw_old_ec_s
                if isinstance(raw_old_ec_s, int)
                and not isinstance(raw_old_ec_s, bool)
                else None
            )
            old_tool_s = str(old_c.get("tool_name") or "") or tool_name
            if not (old_c.get("failed") is True and old_ec_s is None):
              continue
            old_cid_s = str(old_c.get("tool_call_id") or "")
            raw_after_s = old_c.get("after_ms")
            raw_same_s = old_c.get("same_id_after_ms")
            old_after_s = max(
                raw_after_s
                if isinstance(raw_after_s, int) and not isinstance(raw_after_s, bool)
                else 0,
                raw_same_s
                if isinstance(raw_same_s, int) and not isinstance(raw_same_s, bool)
                else 0,
            )
            for cand_pos in cand_positions:
              if (
                  cand_pos in reserved_for_older
                  or cand_pos in soft_reserved_for_unended
                  or _only_line_of_retry(cand_pos, old_c)
              ):
                continue
              cand_step_s = new_steps[cand_pos]
              _, cand_cid_s = transcript_mod._step_tool_identity(cand_step_s)
              if (
                  cand_cid_s
                  and tool_call_id
                  and cand_cid_s == tool_call_id
                  and old_cid_s != tool_call_id
              ):
                continue
              cand_ec_s = transcript_mod.extract_tool_exit_code(
                  cand_step_s, tool_name=old_tool_s
              )
              cand_err_s = str(cand_step_s.get("error") or "")
              cand_status_s = str(cand_step_s.get("status") or "").upper()
              cand_failed_s = (
                  cand_status_s in ("ERROR", "INVALID")
                  or bool(cand_err_s)
                  or (cand_ec_s is not None and cand_ec_s != 0)
              )
              c_planner_s, c_emitted_s, c_used_s, c_exp_s = cand_batch_states[
                  cand_pos
              ]
              old_soft_ok, _ = transcript_mod.step_matches_tool_meta(
                  cand_step_s,
                  old_c,
                  trace_id=call_trace_id,
                  planner_tool_calls=c_planner_s,
                  emitted_tool_steps=c_emitted_s,
                  used_planner_slots=c_used_s,
                  explicit_used_planner_slots=c_exp_s,
                  allow_zero_exit_override=True,
              )
              if not old_soft_ok and old_after_s > 0:
                f_s, c_s = transcript_mod._created_bounds_ms(
                    cand_step_s.get("created_at")
                )
                if (
                    f_s is not None
                    and c_s is not None
                    and c_s > f_s
                    and f_s < old_after_s <= c_s
                ):
                  old_no_after = {
                      k: v
                      for k, v in old_c.items()
                      if k not in ("after_ms", "same_id_after_ms")
                  }
                  old_soft_ok, _ = transcript_mod.step_matches_tool_meta(
                      cand_step_s,
                      old_no_after,
                      trace_id=call_trace_id,
                      planner_tool_calls=c_planner_s,
                      emitted_tool_steps=c_emitted_s,
                      used_planner_slots=c_used_s,
                      explicit_used_planner_slots=c_exp_s,
                      allow_zero_exit_override=True,
                  )
              if old_soft_ok:
                if cand_failed_s:
                  reserved_for_older.add(cand_pos)
                else:
                  soft_reserved_for_unended.add(cand_pos)
                old_end_s = old_c.get("ended_ms")
                if isinstance(old_end_s, int) and not isinstance(old_end_s, bool):
                  f_to_s, _ = transcript_mod._created_bounds_ms(cand_step_s.get("created_at"))
                  if f_to_s is not None and f_to_s <= old_end_s:
                    timeout_reserved_steps.add(cand_pos)
                claimed_older_ids.add(id(old_c))
                break

          older_competing_for_cand: set[int] = set()
          if older_unrec_pt:
            for cand_pos in sorted({item[1] for item in matching_cands}):
              cand_step_o = new_steps[cand_pos]
              _, cand_cid_o = transcript_mod._step_tool_identity(cand_step_o)
              c_planner_o, c_emitted_o, c_used_o, c_exp_o = cand_batch_states[
                  cand_pos
              ]
              for old_c in older_unrec_pt:
                old_cid_o = str(old_c.get("tool_call_id") or "")
                if (
                    cand_cid_o
                    and tool_call_id
                    and cand_cid_o == tool_call_id
                    and old_cid_o != tool_call_id
                ):
                  continue
                old_comp_ok, _ = transcript_mod.step_matches_tool_meta(
                    cand_step_o,
                    old_c,
                    trace_id=call_trace_id,
                    planner_tool_calls=c_planner_o,
                    emitted_tool_steps=c_emitted_o,
                    used_planner_slots=c_used_o,
                    explicit_used_planner_slots=c_exp_o,
                    allow_zero_exit_override=True,
                )
                if old_comp_ok:
                  raw_old_ec_o = old_c.get("exit_code")
                  old_ec_o = (
                      raw_old_ec_o
                      if isinstance(raw_old_ec_o, int)
                      and not isinstance(raw_old_ec_o, bool)
                      else None
                  )
                  old_failed_o = old_c.get("failed")
                  old_tool_o = str(old_c.get("tool_name") or "") or tool_name
                  cand_ec_o = transcript_mod.extract_tool_exit_code(
                      cand_step_o, tool_name=old_tool_o
                  )
                  cand_err_o = str(cand_step_o.get("error") or "")
                  cand_status_o = str(cand_step_o.get("status") or "").upper()
                  cand_failed_o = (
                      cand_status_o in ("ERROR", "INVALID")
                      or bool(cand_err_o)
                      or (cand_ec_o is not None and cand_ec_o != 0)
                  )
                  old_contradicts_o = _exit_code_contradicts_step(
                      old_ec_o, cand_ec_o, cand_failed_o
                  )
                  if not old_contradicts_o:
                    if (
                        old_failed_o is True
                        and not cand_failed_o
                        and (
                            cand_ec_o is not None
                            or old_tool_o.lower()
                            not in transcript_mod._COMMAND_TOOL_NAMES
                        )
                    ):
                      old_contradicts_o = True
                      if (
                          old_ec_o is None
                          and cand_ec_o == 0
                          and old_tool_o.lower()
                          in transcript_mod._COMMAND_TOOL_NAMES
                          and id(old_c) not in claimed_older_ids
                          and cand_pos not in reserved_for_older
                          and cand_pos not in soft_reserved_for_unended
                      ):
                        soft_reserved_for_unended.add(cand_pos)
                        old_end_o = old_c.get("ended_ms")
                        if isinstance(old_end_o, int) and not isinstance(old_end_o, bool):
                          f_to_o, _ = transcript_mod._created_bounds_ms(cand_step_o.get("created_at"))
                          if f_to_o is not None and f_to_o <= old_end_o:
                            timeout_reserved_steps.add(cand_pos)
                        claimed_older_ids.add(id(old_c))
                        break
                    elif (
                        old_failed_o is False
                        and cand_failed_o
                        and old_tool_o.lower()
                        not in transcript_mod._COMMAND_TOOL_NAMES
                    ):
                      old_contradicts_o = True
                  if old_contradicts_o:
                    continue
                  older_competing_for_cand.add(cand_pos)
                  break

          older_shares_cid = bool(
              tool_call_id
              and any(
                  str(old_c.get("tool_call_id") or "") == tool_call_id
                  for old_c in older_unrec_pt
              )
          )
          norm_hook_result = _strip_cmd_result_prefix(hook_result)
          # Those of them that are not this call's, unless others are left.
          timed_out_attempt_steps: set[int] = set()
          scored_cands: list[
              tuple[tuple[int, int, int, int, int, int], tuple[int, int, str]]
          ] = []
          for item in matching_cands:
            _, cand_pos, _ = item
            cand_step = new_steps[cand_pos]
            _, cand_cid = transcript_mod._step_tool_identity(cand_step)
            id_score = (
                1
                if (
                    cand_cid
                    and tool_call_id
                    and cand_cid == tool_call_id
                    and not older_shares_cid
                )
                else 0
            )
            cand_content = str(cand_step.get("content") or "")
            norm_cand_content = _strip_cmd_result_prefix(cand_content)
            cand_err = str(cand_step.get("error") or "")
            err_matched = bool(
                hook_error
                and cand_err
                and (
                    hook_error == cand_err
                    or hook_error in cand_err
                    or cand_err in hook_error
                )
            )
            if norm_hook_result and norm_cand_content:
              if norm_hook_result == norm_cand_content or err_matched:
                text_score = 2
              elif norm_cand_content.startswith(
                  norm_hook_result[:128]
              ) or norm_hook_result.startswith(norm_cand_content[:128]):
                text_score = 1
              else:
                text_score = -1
            elif err_matched:
              text_score = 2
            else:
              text_score = 0
            cand_ec = transcript_mod.extract_tool_exit_code(
                cand_step, tool_name=tool_name
            )
            cand_failed = (
                str(cand_step.get("status") or "").upper()
                in ("ERROR", "INVALID")
                or bool(cand_err)
                or (cand_ec is not None and cand_ec != 0)
            )
            if hook_exit_code is not None and cand_ec is not None:
              outcome_score = 2 if hook_exit_code == cand_ec else -2
            elif has_hook_signal:
              outcome_score = 1 if cand_failed == hook_failed_pt else -1
            else:
              outcome_score = 0
            not_reserved = 0 if cand_pos in reserved_for_older else 1
            not_soft_reserved = (
                0 if cand_pos in soft_reserved_for_unended else 1
            )
            _, cand_ceil = transcript_mod._created_bounds_ms(
                cand_step.get("created_at")
            )
            if cand_pos in timeout_reserved_steps and (
                # Written before this call started, whatever it says.
                (cand_ceil is not None and cand_ceil < own_started_ms)
                # The hook tells nothing, and a line follows for this call.
                or (not has_hook_signal and cand_pos != cand_positions[-1])
            ):
              continue
            if cand_pos in timeout_reserved_steps and (
                outcome_score < 0
                or _hook_output_differs(hook_result, cand_content)
            ):
              timed_out_attempt_steps.add(cand_pos)
            scored_cands.append((
                (
                    id_score,
                    text_score,
                    outcome_score,
                    not_reserved,
                    not_soft_reserved,
                    -cand_pos,
                ),
                item,
            ))

          eligible_cands = [
              cand_s
              for cand_s in scored_cands
              if not (
                  (
                      cand_s[0][0] == 0
                      and cand_s[0][3] == 0
                      and (cand_s[0][1] < 2 or cand_s[0][2] < 0)
                  )
                  or (
                      cand_s[1][1] in older_competing_for_cand
                      and cand_s[0][0] == 0
                      and (
                          cand_s[0][1] < 0
                          or (cand_s[0][1] <= 1 and cand_s[0][2] < 0)
                      )
                  )
                  or (
                      # With no step but those of earlier attempts, this
                      # call's own is still to come.
                      cand_s[1][1] in timed_out_attempt_steps
                      and all(
                          other[1][1] in timeout_reserved_steps
                          or other[1][1] in reserved_for_older
                          for other in scored_cands
                      )
                  )
              )
          ]
          if eligible_cands:
            _, chosen_cand = max(eligible_cands, key=lambda x: x[0])

        if chosen_cand is None:
          _convert_pt_slice_excluding_own(new_steps)
          prior_step_emitted_pt = bool(
              has_step_idx
              and (
                  str(step_idx) in emitted_tool_sigs
                  or step_idx in emitted_tool_steps
                  or step_idx in emitted_steps
              )
          )
        else:
          _, chosen_pos, matched_slot_name = chosen_cand
          if chosen_pos > 0:
            _convert_pt_slice_excluding_own(new_steps[:chosen_pos])
          cand_step = new_steps[chosen_pos]
          matched_step = cand_step
          if comp_key_stored == f"step:{step_idx}":
            completed_spans.pop(comp_key_stored, None)
          step_explicit_name, step_cid = transcript_mod._step_tool_identity(
              cand_step
          )
          if not tool_call_id and step_cid:
            tool_call_id = step_cid
          cand_stype = str(cand_step.get("type") or "").upper()
          active_p_key, best_c, slot_p = (
              transcript_mod._planner_slot_with_step_key(
                  step_idx,
                  planner_tool_calls,
                  emitted_tool_steps,
                  used_planner_slots=used_planner_slots,
                  call_id=tool_call_id,
                  tool_name=tool_name,
                  step_type=cand_stype,
              )
          )
          active_slot_name_pt = (
              str(best_c[slot_p].get("name") or "")
              if best_c is not None and 0 <= slot_p < len(best_c)
              else ""
          )
          eff_pt_name = (
              tool_name
              if tool_name and tool_name != "unknown"
              else (
                  step_explicit_name
                  or (
                      active_slot_name_pt
                      if cand_stype in ("GENERIC", "TOOL")
                      else cand_stype.lower()
                  )
              )
          )
          if (
              active_p_key
              and best_c is not None
              and 0 <= slot_p < len(best_c)
              and (
                  not active_slot_name_pt
                  or transcript_mod._slot_name_matches_hint(
                      active_slot_name_pt,
                      tool_name=eff_pt_name,
                      step_type=cand_stype,
                  )
                  or (matched_slot_name and active_slot_name_pt == matched_slot_name)
                  or (
                      tool_call_id
                      and str(best_c[slot_p].get("id") or "") == tool_call_id
                  )
              )
          ):
            explicit_pt_cid = tool_call_id
            can_synth_slot_id = (
                not tool_call_id
                and bool(best_c[slot_p].get("id"))
                and transcript_mod._planner_slot_id_is_unambiguous(
                    best_c,
                    slot_p,
                    used_planner_slots=used_planner_slots,
                    explicit_used_planner_slots=explicit_used_planner_slots,
                    planner_key=active_p_key,
                    tool_name=eff_pt_name,
                    step_type=cand_stype,
                )
            )
            _record_used_planner_slot(
                used_planner_slots, active_p_key, slot_p, len(best_c)
            )
            if (
                explicit_pt_cid
                and str(best_c[slot_p].get("id") or "") == explicit_pt_cid
            ):
              _record_used_planner_slot(
                  explicit_used_planner_slots, active_p_key, slot_p, len(best_c)
              )
            if can_synth_slot_id:
              tool_call_id = str(best_c[slot_p]["id"])
          if tool_call_id and isinstance(meta_entry, dict):
            meta_entry["tool_call_id"] = tool_call_id
          if pending_planner_tool_names and pending_planner_tool_names[0] in (
              tool_name,
              matched_slot_name,
          ):
            pending_planner_tool_names.pop(0)
          prior_step_emitted_pt = bool(
              has_step_idx
              and (
                  str(step_idx) in emitted_tool_sigs
                  or step_idx in emitted_tool_steps
                  or step_idx in emitted_steps
              )
          )
          emitted_steps.add(step_idx)
          emitted_tool_steps.add(step_idx)
          if tool_span and tool_span not in emitted_tool_spans:
            emitted_tool_spans.append(tool_span)
            if len(emitted_tool_spans) > state_mod._MAX_EMITTED_TOOL_STEPS:
              del emitted_tool_spans[: -state_mod._MAX_EMITTED_TOOL_STEPS]
          if tool_span and tool_span not in reconciled_tool_spans:
            reconciled_tool_spans.append(tool_span)
            if len(reconciled_tool_spans) > state_mod._MAX_EMITTED_TOOL_STEPS:
              del reconciled_tool_spans[: -state_mod._MAX_EMITTED_TOOL_STEPS]
          s_key = str(step_idx)
          if s_key in planner_tool_calls:
            planner_tool_calls.pop(s_key, None)
            used_planner_slots.pop(s_key, None)
            explicit_used_planner_slots.pop(s_key, None)
          emitted_tool_sigs.pop(s_key, None)
          emitted_tool_sigs[s_key] = transcript_mod.tool_step_signature(
              cand_step, privacy_mode=cfg.privacy_mode
          )
          while len(emitted_tool_sigs) > state_mod._MAX_EMITTED_TOOL_STEPS:
            emitted_tool_sigs.pop(next(iter(emitted_tool_sigs)), None)
          if bool(st.get("turn_awaiting_user_input", False)) and step_idx >= 0:
            awaiting_emitted_steps.add(step_idx)
          if chosen_pos + 1 < len(new_steps):
            _convert_pt_slice(new_steps[chosen_pos + 1 :])

      pt_combined_meta = _merge_planner_meta_in_transcript_order(
          pt_reconciled_meta, pt_planner_meta
      )
      if pt_combined_meta:
        st["turn_emitted_tx_count"] = _advance_turn_tx_floor(
            int(st.get("turn_emitted_tx_count") or 0),
            pt_combined_meta,
            max_call_floor=_current_call_floor_cap(st),
            err_call_floor=_err_call_floor_cap(inv_id),
        )

      if isinstance(resolved_meta, Mapping) and resolved_meta.get(
          "reconciled_failed"
      ):
        prev_meta_failed = True

      if (
          not has_step_idx
          and resolved_meta is None
          and not prev_meta_failed
          and tool_span
          and tool_span in reconciled_tool_spans
      ):
        for s_k_rec in list(step_tool_meta.keys()) + [
            k for k in step_tool_meta_queue.keys() if k not in step_tool_meta
        ]:
          sm_rec = _find_existing_step_meta(
              step_tool_meta,
              step_tool_meta_queue,
              s_k_rec,
              tool_span=tool_span,
              tool_call_id=tool_call_id,
              allow_span_match=bool(tool_span),
              trace_id=call_trace_id,
          )
          if isinstance(sm_rec, Mapping) and (
              sm_rec.get("failed") or sm_rec.get("reconciled_failed")
          ):
            prev_meta_failed = True
            break

      already_reconciled_own_span = bool(
          matched_step is None
          and tool_span
          and tool_span in reconciled_tool_spans
          and (isinstance(span_entry, Mapping) or same_call or bool(tool_call_id))
      )
      new_hook_only_failure = bool(
          already_reconciled_own_span
          and not prev_meta_failed
          and hook_failed_pt
      )
      already_emitted_own_step = bool(
          active_earlier_failed_replay
          or (
              matched_step is None
              and (
                  (already_reconciled_own_span and not new_hook_only_failure)
                  or (
                      has_step_idx
                      and (
                          (
                              same_call
                              and bool(tool_span)
                              and tool_span in emitted_tool_spans
                              and not new_hook_only_failure
                          )
                          or own_unhooked_emitted
                      )
                  )
              )
          )
      )
      if not already_emitted_own_step:
        step_status = (
            str(matched_step.get("status") or "").upper() if matched_step else ""
        )
        # Without its transcript step, the hook's own result gives the exit code.
        step_exit_code = (
            None
            if matched_step is None
            else transcript_mod.extract_tool_exit_code(
                matched_step, tool_name=tool_name
            )
        )
        if step_exit_code is None:
          hook_ec = transcript_mod.extract_tool_exit_code(
              {"content": hook_result}, tool_name=tool_name
          )
          if not (hook_error and hook_ec == 0):
            step_exit_code = hook_ec
        elif step_exit_code == 0 and (
            hook_error or (hook_exit_code is not None and hook_exit_code != 0)
        ):
          step_exit_code = hook_exit_code
        step_error = str(matched_step.get("error") or "") if matched_step else ""
        step_error_code = (
            matched_step.get("error_code") if matched_step else None
        )
        step_result = (
            str(matched_step.get("content") or "") if matched_step else ""
        )
        step_created = matched_step.get("created_at") if matched_step else None

        eff_result = hook_result or step_result
        eff_error = hook_error or step_error
        is_error = (
            bool(eff_error)
            or step_status in ("ERROR", "INVALID")
            or (step_exit_code is not None and step_exit_code != 0)
        )
        if not eff_error and step_exit_code is not None and step_exit_code != 0:
          eff_error = f"Command exited with code {step_exit_code}"

        content_obj = {
            "tool": tool_name,
            "tool_call_id": tool_call_id,
            "result": eff_result,
            "result_bytes": len(eff_result.encode("utf-8", errors="replace")),
        }
        if step_exit_code is not None:
          content_obj["exit_code"] = step_exit_code

        attrs = {"tool_name": tool_name, "tool_call_id": tool_call_id, **extra_1p}
        if has_step_idx:
          attrs["step_index"] = step_idx
        if step_exit_code is not None:
          attrs["exit_code"] = step_exit_code
        if step_error_code:
          attrs["error_code"] = step_error_code
        if matched_step is None and not new_hook_only_failure:
          attrs["transcript_pending"] = True
        elif new_hook_only_failure:
          attrs["hook_failure_override"] = True
        elif matched_step is not None and matched_step.get("truncated_fields"):
          attrs["truncated_fields"] = matched_step["truncated_fields"]

        # Only mark step_idx emitted when the transcript step was observed.
        # When transcript delivery lags or sits behind a backlog, emit under
        # "hook_fallback" so the later authoritative transcript row is preserved.
        # When a lagging hook reports a failure on an already-reconciled span,
        # emit a non-provisional "hook_failure" override keyed by span_id.
        subkey = (
            "tool"
            if matched_step is not None
            else ("hook_failure" if new_hook_only_failure else "hook_fallback")
        )
        meta_reused = bool(
            isinstance(meta_entry, Mapping)
            and meta_entry.get("reused_step") is True
        )
        if has_step_idx:
          eid_step: Any = (
              f"{step_idx}:{tool_span}"
              if (
                  meta_reused
                  or prior_step_emitted_pt
                  or new_hook_only_failure
              )
              and tool_span
              else step_idx
          )
          event_id = schema_mod.deterministic_event_id(
              conversation_id, "TOOL_COMPLETED", eid_step, subkey
          )
        else:
          default_unnum_span = (
              _deterministic_tool_span(
                  schema_mod, conversation_id, tool_call_id, False, None
              )
              if tool_call_id
              else ""
          )
          if tool_call_id and tool_span and (
              tool_span != default_unnum_span or new_hook_only_failure
          ):
            unnum_key = f"{tool_call_id}:{tool_span}"
          else:
            unnum_key = tool_call_id or tool_span or uuid.uuid4().hex
          event_id = schema_mod.deterministic_event_id(
              conversation_id,
              "TOOL_COMPLETED",
              unnum_key,
              subkey,
          )

        rows.append(
            schema_mod.make_row(
                event_type="TOOL_COMPLETED",
                session_id=conversation_id,
                invocation_id=call_inv_id,
                trace_id=call_trace_id,
                span_id=tool_span,
                parent_span_id=call_parent_span,
                content=content_obj,
                attributes=attrs,
                latency_ms=latency_ms,
                status="ERROR" if is_error else "OK",
                error_message=eff_error or None,
                event_id=event_id,
                timestamp=step_created,
                is_truncated=bool(
                    matched_step and matched_step.get("truncated_fields")
                ),
                cfg=cfg,
            )
        )
        if tool_span and tool_span not in emitted_tool_spans:
          emitted_tool_spans.append(tool_span)
          if len(emitted_tool_spans) > state_mod._MAX_EMITTED_TOOL_STEPS:
            del emitted_tool_spans[: -state_mod._MAX_EMITTED_TOOL_STEPS]
        if unsure_failed_line and is_error and isinstance(meta_entry, dict):
          meta_entry["unsure_failed_line"] = True
        if has_step_idx and matched_step is not None:
          emitted_steps.add(step_idx)
          if (
              not late_prior_turn_close
              and bool(st.get("turn_awaiting_user_input", False))
              and step_idx >= 0
          ):
            awaiting_emitted_steps.add(step_idx)

    elif event_name == "PostInvocation":
      trace_id, inv_id, inv_span = _ensure_active_turn(
          st,
          conversation_id,
          now_ms,
          awaiting_emitted_steps=awaiting_emitted_steps,
      )
      raw_mc = payload.get("invocationNum")
      model_call_num = (
          raw_mc
          if (
              isinstance(raw_mc, int)
              and not isinstance(raw_mc, bool)
              and raw_mc >= 0
          )
          else None
      )
      eff_call_idx_raw = (
          model_call_num
          if model_call_num is not None
          else st.get("current_call_index")
      )
      eff_call_idx = (
          eff_call_idx_raw
          if isinstance(eff_call_idx_raw, int)
          and not isinstance(eff_call_idx_raw, bool)
          and eff_call_idx_raw >= 0
          else None
      )
      model_output = str(payload.get("modelOutput") or "")
      model_thinking = str(payload.get("modelThinking") or "")
      fb_step_idx = payload.get("stepIdx")
      has_fb_step_idx = (
          isinstance(fb_step_idx, int)
          and not isinstance(fb_step_idx, bool)
          and fb_step_idx >= 0
      )
      fb_fp = ""
      fb_out_sig = ""
      exec_id_str = str(extra_1p.get("execution_id") or "")
      exec_fp = (
          hashlib.sha256(exec_id_str.encode("utf-8", errors="replace")).hexdigest()[:12]
          if exec_id_str
          else ""
      )
      raw_hook_trunc = (
          payload.get("truncatedFields")
          if payload.get("truncatedFields") is not None
          else payload.get("truncated_fields")
      )
      hook_trunc_set: set[str] = set()
      if isinstance(raw_hook_trunc, (list, tuple, set, frozenset)):
        hook_trunc_set = {
            item.strip().lower()
            for item in raw_hook_trunc
            if isinstance(item, str)
        }
      elif isinstance(raw_hook_trunc, Mapping):
        hook_trunc_set = {
            k.strip().lower()
            for k, v in raw_hook_trunc.items()
            if isinstance(k, str) and bool(v)
        }
      elif isinstance(raw_hook_trunc, str) and raw_hook_trunc.strip():
        hook_trunc_set = {raw_hook_trunc.strip().lower()}
      model_output_truncated = bool(payload.get("modelOutputTruncated")) or bool(
          hook_trunc_set & {"modeloutput", "model_output", "content", "response", "text"}
      )
      model_thinking_truncated = bool(payload.get("modelThinkingTruncated")) or bool(
          hook_trunc_set & {"modelthinking", "model_thinking", "thinking"}
      )
      raw_post_user = payload.get("lastUserInput")
      raw_post_user_hash = (
          transcript_mod.user_input_hash(raw_post_user)
          if isinstance(raw_post_user, str) and raw_post_user.strip()
          else ""
      )
      # A failed attempt and its retry never share a hook row: an entry whose
      # event id this report would take must have its outcome, and so must a
      # completed call that drops it as a repeat. After Stop, a call of another
      # outcome keeps the report in its turn. Without the module, as before.
      # Where the report joins another turn below, its `inv` is that turn's.
      hook_report = _guarded(
          lambda: _row_mod("llm_errors").report_facts(
              payload, inv=inv_id, cut=model_output_truncated,
              redact=state_mod.sanitize_mod.redact_text,
              ud=raw_post_user_hash, model=model_name,
          )
      )
      report_er = hook_report["er"] if hook_report else None
      hook_kw = (
          hook_report["row"]
          if hook_report
          else {"event_type": "LLM_RESPONSE", "status": "OK"}
      )
      er_kw = {} if report_er is None else {"er": report_er}

      def same_er(entry: Any) -> bool:
        return not hook_report or _row_mod("llm_errors").same_outcome(report_er, entry)

      # A report that comes again from an earlier turn writes no row (llm_links).
      def redelivered() -> bool:
        return bool(_guarded(lambda: _row_mod("llm_links").is_redelivery(
            st, hook_report, privacy_mode=cfg.privacy_mode,
            dry_run=cfg.dry_run), False))

      # The event id of a new hook row of this call. Once the call has another
      # row in the turn, the slot and a failure of the report set it apart.
      def fallback_id() -> str:
        key = f"{inv_id}:call-{model_call_num}"
        if has_same_turn_other_fb:
          slot = f"s-{fb_step_idx}" if has_fb_step_idx else fb_fp
          key += f":x-{exec_fp}" if exec_fp else f":{slot}"
          key += f":er-{report_er}" if report_er else ""
        return schema_mod.deterministic_event_id(
            conversation_id, hook_kw["event_type"], key, "hook_fallback"
        )

      # Keeps a new hook row of this call in the state, where later steps and
      # reports look for it: its entry, given its event id, and the completed
      # call of a report that names an execution.
      def keep_row(eid: str, dr: bool, uh: str) -> None:
        pm = payload.get("modelName")
        tel = _extract_call_telemetry(
            payload, fallback_model=pm if isinstance(pm, str) else model_name
        )
        more: dict[str, Any] = {"dr": True} if dr else {}
        if has_fb_step_idx:
          more["p"] = fb_step_idx
        if uh:
          more["uh"] = uh
        if eid:
          rec = {
              "c": model_call_num, "i": inv_id, "t": trace_id, "s": inv_span,
              "f": fb_fp, "e": eid, **tel, **er_kw, **more,
          }
          if exec_fp:
            rec["x"] = exec_fp
          if fb_out_sig and cfg.privacy_mode != "metadata_only":
            rec["o"] = fb_out_sig
          recent_fallbacks.append(rec)
        if exec_fp:
          full, out = _content_sigs(
              model_output,
              model_thinking,
              privacy_mode=cfg.privacy_mode,
              sanitize_mod=state_mod.sanitize_mod,
          )
          comp = {
              "i": inv_id, "c": -1 if eff_call_idx is None else eff_call_idx,
              "x": exec_fp, "f": full, "o": out, **tel, **er_kw, **more,
          }
          if comp not in last_turn_completed_calls:
            last_turn_completed_calls.append(comp)

      matched_same_turn_fb: dict[str, Any] | None = None
      matched_prior_turn_fb: dict[str, Any] | None = None
      held_prior_fb: dict[str, Any] | None = None
      has_same_turn_other_fb = False
      retried_fb: dict[str, Any] = {}
      has_turn_discriminator = bool(exec_id_str) or has_fb_step_idx
      if (model_output or model_thinking) and model_call_num is not None:
        content_sig, fb_out_sig = _content_sigs(
            model_output,
            model_thinking,
            privacy_mode=cfg.privacy_mode,
            sanitize_mod=state_mod.sanitize_mod,
        )
        fb_fp_parts = (
            exec_id_str,
            str(fb_step_idx) if has_fb_step_idx else "",
            content_sig,
        )
        fb_fp = hashlib.sha256(
            "|".join(fb_fp_parts).encode("utf-8", errors="replace")
        ).hexdigest()[:12]
        for entry in reversed(recent_fallbacks):
          if entry.get("c") != model_call_num:
            continue
          entry_x = str(entry.get("x") or "")
          entry_p = entry.get("p")
          has_entry_p = (
              isinstance(entry_p, int)
              and not isinstance(entry_p, bool)
              and entry_p >= 0
          )
          x_conflict = bool(exec_fp and entry_x and exec_fp != entry_x)
          p_conflict = bool(has_fb_step_idx and has_entry_p and fb_step_idx != entry_p)
          stable_id_match = (not x_conflict and not p_conflict) and (
              (bool(exec_fp) and entry_x == exec_fp)
              or (has_fb_step_idx and has_entry_p and entry_p == fb_step_idx)
          )
          output_only_match = (
              not has_turn_discriminator
              and not entry_x
              and not has_entry_p
              and bool(fb_out_sig)
              and cfg.privacy_mode != "metadata_only"
              and entry.get("o") == fb_out_sig
          )
          if entry.get("i") == inv_id:
            if same_er(entry) and (
                stable_id_match
                or (
                    not x_conflict
                    and not p_conflict
                    and (entry.get("f") == fb_fp or output_only_match)
                )
            ):
              matched_same_turn_fb = entry
              break
            has_same_turn_other_fb = True
            # Another outcome in the same slot: this report can be its retry.
            if not (same_er(entry) or x_conflict or p_conflict):
              retried_fb = retried_fb or entry
          elif (
              has_turn_discriminator
              and not x_conflict
              and not p_conflict
              and not (
                  raw_post_user_hash
                  and entry.get("uh")
                  and raw_post_user_hash != str(entry.get("uh") or "")
              )
              and not (
                  bool(exec_id_str)
                  and exec_id_str == str(st.get("turn_execution_id") or "")
              )
              and (
                  entry.get("f") == fb_fp
                  or (
                      stable_id_match
                      and cfg.privacy_mode != "metadata_only"
                      and bool(fb_out_sig)
                      and entry.get("o") == fb_out_sig
                  )
              )
          ):
            # Of an earlier turn. Only an entry with the report's outcome lends
            # its event id, but the dry run of that turn holds either way.
            if same_er(entry):
              matched_prior_turn_fb = matched_prior_turn_fb or entry
            elif entry.get("dr"):
              held_prior_fb = held_prior_fb or entry

      exec_call_key = (
          f"{inv_id}|{exec_id_str}:{eff_call_idx}"
          if (exec_id_str and eff_call_idx is not None)
          else ""
      )
      if (
          matched_same_turn_fb is None
          and matched_prior_turn_fb is None
          and held_prior_fb
          and not cfg.dry_run
      ):
        # A report of a dry run's turn with another outcome than its entry is
        # still of that turn, so it goes as one with that outcome: no live row.
        matched_prior_turn_fb = held_prior_fb
      is_delayed_prior_retry = (
          matched_same_turn_fb is None and matched_prior_turn_fb is not None
      )
      prev_turn_active = bool(st.get("turn_active", False))
      is_stopped_state = (
          not prev_turn_active
          and not bool(st.get("turn_preseeded", False))
          and not bool(st.get("turn_user_hash"))
      )
      is_stopped_turn_retry = False
      matched_consumed_transcript_retry = False
      matched_stopped_empty_tx = False
      last_stopped = st.get("last_stopped_turn")
      # Whether the dry run of the turn that the report is of holds for it, so
      # that its entry keeps `dr`, also once the dry run ended.
      report_held = False
      pretailed_post_steps: list[dict[str, Any]] | None = None
      pre_peek_saved: tuple[str, str, int, int, str] | None = None
      pre_peek_prior_offsets: dict[str, Any] | None = None
      has_pre_peek_tx_user = False
      pre_peek_rotated = False
      incoming_tx_hash = (
          state_mod.path_hash(transcript_path) if transcript_path else ""
      )
      incoming_tx_differs = _incoming_transcript_rotated(
          st,
          transcript_path,
          state_mod=state_mod,
          privacy_mode=cfg.privacy_mode,
      )
      has_prior_exec_record = bool(
          exec_fp
          and any(
              isinstance(entry, Mapping)
              and str(entry.get("x") or "") == exec_fp
              and str(entry.get("i") or "") != inv_id
              for entry in (*last_turn_completed_calls, *recent_fallbacks)
          )
      )
      is_fresh_active_exec = bool(
          not is_stopped_state
          and not bool(st.get("turn_transcript_rotated", False))
          and exec_id_str
          and exec_id_str == str(st.get("turn_execution_id") or "")
          and not _has_completed_exec_call(
              completed_exec_calls,
              conversation_id,
              exec_id_str,
              None,
              allow_any_call_when_none=True,
          )
          and not has_prior_exec_record
      )
      lst_x = (
          str(last_stopped.get("x") or "")
          if isinstance(last_stopped, Mapping)
          else ""
      )
      lst_uh = (
          str(last_stopped.get("uh") or "")
          if isinstance(last_stopped, Mapping)
          else ""
      )
      turn_exec_cur = str(st.get("turn_execution_id") or "")
      turn_uh_cur = str(st.get("turn_user_hash") or "")
      stale_rot_prompt_mismatch = bool(
          raw_post_user_hash
          and turn_uh_cur
          and raw_post_user_hash != turn_uh_cur
      )
      if (
          not is_stopped_state
          and not is_delayed_prior_retry
          and bool(st.get("turn_transcript_rotated", False))
          and incoming_tx_differs
          and incoming_tx_hash
          and incoming_tx_hash != str(st.get("transcript_path_hash") or "")
          and incoming_tx_hash in (st.get("prior_transcript_path_hashes") or ())
          and bool(exec_id_str)
          and bool(turn_exec_cur)
          and exec_id_str == turn_exec_cur
          and not has_prior_exec_record
          and exec_fp not in prior_tx_exec_fps
          and not (bool(lst_x) and exec_fp == lst_x)
          and bool(turn_uh_cur)
          and not stale_rot_prompt_mismatch
      ):
        # Active rotated turn carrying a fresh declared executionId and
        # non-contradictory prompt, but attached to a stale pre-rotation
        # transcriptPath: never read the stale file for content; redirect to
        # the active turn's current transcript path so modelOutput/current tx emits.
        transcript_path = str(st.get("transcript_path") or "")
        incoming_tx_hash = (
            state_mod.path_hash(transcript_path) if transcript_path else ""
        )
        incoming_tx_differs = _incoming_transcript_rotated(
            st,
            transcript_path,
            state_mod=state_mod,
            privacy_mode=cfg.privacy_mode,
        )
      has_seen_exec = bool(
          exec_id_str
          and (
              has_prior_exec_record
              or (exec_fp in prior_tx_exec_fps)
              or _has_completed_exec_call(
                  completed_exec_calls,
                  conversation_id,
                  exec_id_str,
                  None,
                  allow_any_call_when_none=True,
              )
              or (bool(lst_x) and exec_fp == lst_x)
              or (
                  not is_stopped_state
                  and bool(st.get("turn_execution_id"))
                  and exec_id_str != str(st.get("turn_execution_id") or "")
              )
          )
      )
      known_prior_user_hashes = set(prior_tx_user_hashes)
      if lst_uh:
        known_prior_user_hashes.add(lst_uh)
      if is_stopped_state:
        known_prior_user_hashes.update(
            u for u in transcript_emitted_user_hashes if u
        )
      for prior_entry in (*recent_fallbacks, *last_turn_completed_calls):
        if (
            isinstance(prior_entry, Mapping)
            and prior_entry.get("uh")
            and (is_stopped_state or str(prior_entry.get("i") or "") != inv_id)
        ):
          known_prior_user_hashes.add(str(prior_entry.get("uh") or ""))
      user_seen_in_prior_turn = bool(
          raw_post_user_hash and raw_post_user_hash in known_prior_user_hashes
      )
      turn_uh_cur = str(st.get("turn_user_hash") or "")
      # Without executionId, a repeated prompt on a prior transcript path cannot
      # be distinguished from a delayed earlier retry and stays gated by
      # not user_seen_in_prior_turn.
      has_fresh_tx_evidence = (
          is_fresh_active_exec
          or (
              not is_stopped_state
              and not bool(st.get("turn_transcript_rotated", False))
              and bool(exec_id_str)
              and not has_seen_exec
              and (
                  not turn_uh_cur
                  or (bool(raw_post_user_hash) and raw_post_user_hash == turn_uh_cur)
              )
          )
          or (
              not is_stopped_state
              and not exec_id_str
              and bool(turn_uh_cur)
              and bool(raw_post_user_hash)
              and raw_post_user_hash == turn_uh_cur
              and not user_seen_in_prior_turn
          )
          or (
              is_stopped_state
              and matched_prior_turn_fb is None
              and matched_same_turn_fb is None
              and not has_seen_exec
              and (
                  bool(exec_id_str)
                  or (
                      bool(raw_post_user_hash)
                      and bool(lst_uh)
                      and raw_post_user_hash != lst_uh
                      and not user_seen_in_prior_turn
                  )
              )
          )
      )
      is_stale_prior_tx = bool(
          incoming_tx_differs
          and incoming_tx_hash
          and incoming_tx_hash != str(st.get("transcript_path_hash") or "")
          and incoming_tx_hash in (st.get("prior_transcript_path_hashes") or ())
          and not has_fresh_tx_evidence
      )
      if is_delayed_prior_retry and isinstance(matched_prior_turn_fb, Mapping):
        raw_pm_prior = payload.get("modelName")
        cur_tel_prior = _extract_call_telemetry(
            payload,
            fallback_model=raw_pm_prior
            if isinstance(raw_pm_prior, str)
            else model_name,
        )
        prior_tel_ok = _telemetry_compatible(matched_prior_turn_fb, cur_tel_prior)
        if not prior_tel_ok:
          is_delayed_prior_retry = False
          matched_prior_turn_fb = None
        elif not is_stale_prior_tx:
          p_path_d = str(st.get("transcript_path") or "")
          p_hash_d = str(st.get("transcript_path_hash") or "")
          p_off_d = int(st.get("transcript_offset") or 0)
          p_ino_d = int(st.get("transcript_inode") or 0)
          p_dig_d = str(st.get("transcript_prefix_digest") or "")
          p_poff_d = dict(st.get("prior_transcript_offsets") or {})
          peek_d = _tail(
              st,
              transcript_path,
              cfg.state_dir,
              state_mod=state_mod,
              transcript_mod=transcript_mod,
              privacy_mode=cfg.privacy_mode,
              env=env_map,
          )
          peek_d_rotated = _transcript_cursor_rotated(
              p_path_d, p_hash_d, p_off_d, p_ino_d, st
          )
          eff_emitted_d = set() if peek_d_rotated else emitted_steps
          eff_emitted_planner_d = (
              set() if peek_d_rotated else emitted_planner_steps
          )
          cur_full_d, cur_out_d = _content_sigs(
              model_output,
              model_thinking,
              privacy_mode=cfg.privacy_mode,
              sanitize_mod=state_mod.sanitize_mod,
          )
          peek_d_users = [
              s.get("step_index")
              for s in (peek_d or ())
              if _is_unemitted_user_input(s, eff_emitted_d)
              and isinstance(s.get("step_index"), int)
              and not isinstance(s.get("step_index"), bool)
          ]
          has_peek_d_user = any(
              _is_unemitted_user_input(s, eff_emitted_d) for s in (peek_d or ())
          )
          fb_uh_d = str(matched_prior_turn_fb.get("uh") or "")
          peek_d_user_hashes = {
              transcript_mod.user_input_hash(str(s.get("content") or ""))
              for s in (peek_d or ())
              if _is_unemitted_user_input(s, eff_emitted_d)
              and isinstance(s.get("content"), str)
              and str(s.get("content") or "").strip()
          }
          rot_fb_uh = raw_post_user_hash or str(st.get("turn_user_hash") or "")
          fb_active_exec_mismatch = bool(
              exec_id_str
              and st.get("turn_execution_id")
              and exec_id_str != str(st.get("turn_execution_id") or "")
          )
          fb_prompt_contradicts_rotated = bool(
              not is_stopped_state
              and not fb_active_exec_mismatch
              and peek_d_rotated
              and fb_uh_d
              and (
                  (rot_fb_uh and rot_fb_uh != fb_uh_d)
                  or (
                      not rot_fb_uh
                      and peek_d_user_hashes
                      and fb_uh_d not in peek_d_user_hashes
                  )
              )
          )
          has_cur_tx_match = False
          if is_stopped_state:
            if has_peek_d_user:
              first_du = min(peek_d_users) if peek_d_users else None
              min_du_planner = (
                  first_du + 1 if first_du is not None else None
              )
              cand_d = peek_d
              if first_du is None and peek_d:
                for d_pos, d_step in enumerate(peek_d):
                  if _is_unemitted_user_input(d_step, eff_emitted_d):
                    cand_d = peek_d[d_pos + 1 :]
                    break
              if _has_unemitted_planner_response_match(
                  cand_d,
                  emitted_steps=eff_emitted_d,
                  min_step_idx=min_du_planner,
                  model_output=model_output,
                  model_thinking=model_thinking,
                  cur_full_sig=cur_full_d,
                  cur_out_sig=cur_out_d,
                  cur_telemetry=cur_tel_prior,
                  fallback_model=model_name,
                  privacy_mode=cfg.privacy_mode,
                  sanitize_mod=state_mod.sanitize_mod,
                  has_fb_step_idx=has_fb_step_idx,
                  fb_step_idx=fb_step_idx if has_fb_step_idx else None,
              ):
                has_cur_tx_match = True
          else:
            active_exec_mismatch = (
                bool(exec_id_str)
                and bool(st.get("turn_execution_id"))
                and exec_id_str != str(st.get("turn_execution_id") or "")
            )
            if not active_exec_mismatch:
              cur_base_d = (
                  0
                  if peek_d_rotated
                  else int(st.get("pre_inv_step_baseline") or 0)
              )
              min_active_d = max(
                  cur_base_d,
                  (max(peek_d_users) + 1) if peek_d_users else 0,
              )
              if _has_unemitted_planner_response_match(
                  peek_d,
                  emitted_steps=eff_emitted_d,
                  min_step_idx=min_active_d,
                  model_output=model_output,
                  model_thinking=model_thinking,
                  cur_full_sig=cur_full_d,
                  cur_out_sig=cur_out_d,
                  cur_telemetry=cur_tel_prior,
                  fallback_model=model_name,
                  privacy_mode=cfg.privacy_mode,
                  sanitize_mod=state_mod.sanitize_mod,
                  has_fb_step_idx=has_fb_step_idx,
                  fb_step_idx=fb_step_idx if has_fb_step_idx else None,
              ):
                has_cur_tx_match = True
              elif (
                  not (has_fb_step_idx and cur_base_d > 0 and fb_step_idx < cur_base_d)
                  and (
                      (not peek_d_rotated and bool(st.get("turn_had_tx_planner", False)))
                      or any(idx >= cur_base_d for idx in eff_emitted_planner_d)
                  )
                  and _matches_prior_completed_call(
                      [
                          c
                          for c in last_turn_completed_calls
                          if str(c.get("i") or "") == inv_id
                          and not (
                              has_fb_step_idx
                              and isinstance(c.get("p"), int)
                              and not isinstance(c.get("p"), bool)
                              and c.get("p") != fb_step_idx
                          )
                      ],
                      cur_inv_id=inv_id,
                      exec_fp=exec_fp,
                      eff_call_idx=eff_call_idx,
                      model_output=model_output,
                      model_thinking=model_thinking,
                      cur_full_sig=cur_full_d,
                      cur_out_sig=cur_out_d,
                      cur_telemetry=cur_tel_prior,
                      privacy_mode=cfg.privacy_mode,
                      require_prior_inv=False,
                  )
              ):
                has_cur_tx_match = True
          if has_cur_tx_match or fb_prompt_contradicts_rotated:
            is_delayed_prior_retry = False
            matched_prior_turn_fb = None
            if peek_d or peek_d_rotated:
              pretailed_post_steps = peek_d
              pre_peek_saved = (p_path_d, p_hash_d, p_off_d, p_ino_d, p_dig_d)
              pre_peek_prior_offsets = p_poff_d
              has_pre_peek_tx_user = has_peek_d_user
              pre_peek_rotated = peek_d_rotated
          elif peek_d_rotated or (
              peek_d
              and any(
                  str(s.get("type") or "").upper() != "CHECKPOINT"
                  for s in peek_d
              )
          ):
            st["transcript_path"] = p_path_d
            st["transcript_path_hash"] = p_hash_d
            st["transcript_offset"] = p_off_d
            st["transcript_inode"] = p_ino_d
            st["transcript_prefix_digest"] = p_dig_d
            st["prior_transcript_offsets"] = p_poff_d
            st.pop("_active_cursor_reset", None)
      stop_tx_rotated = False
      has_new_turn_user = False
      if is_stopped_state and is_stale_prior_tx and not is_delayed_prior_retry:
        if pre_peek_saved is not None:
          (
              st["transcript_path"],
              st["transcript_path_hash"],
              st["transcript_offset"],
              st["transcript_inode"],
              st["transcript_prefix_digest"],
          ) = pre_peek_saved
          if pre_peek_prior_offsets is not None:
            st["prior_transcript_offsets"] = dict(pre_peek_prior_offsets)
          st.pop("_active_cursor_reset", None)
        pretailed_post_steps = None
        pre_peek_saved = None
        pre_peek_prior_offsets = None
        pre_peek_rotated = False
        matched_same_turn_fb = None
        matched_consumed_transcript_retry = True
        is_stopped_turn_retry = True
      elif is_stopped_state:
        post_exec_num_stop = _safe_nonneg_int(payload.get("executionNum"), 0)
        lst_en_stop = (
            _safe_nonneg_int(last_stopped.get("en"), 0)
            if isinstance(last_stopped, Mapping)
            else 0
        )
        exec_num_contradicts = bool(
            post_exec_num_stop > 0
            and lst_en_stop > 0
            and post_exec_num_stop != lst_en_stop
        )
        raw_ex_user = payload.get("lastUserInput")
        ex_user_hash = (
            transcript_mod.user_input_hash(raw_ex_user)
            if isinstance(raw_ex_user, str) and raw_ex_user.strip()
            else ""
        )
        lst_uh_ex = (
            str(last_stopped.get("uh") or "")
            if isinstance(last_stopped, Mapping)
            else ""
        )
        prompt_contradicts = bool(
            ex_user_hash and lst_uh_ex and ex_user_hash != lst_uh_ex
        )
        has_unemitted_tx_user = has_pre_peek_tx_user
        stop_tx_rotated = pre_peek_rotated
        if pre_peek_saved is not None:
          (
              pre_tail_path,
              pre_tail_path_hash,
              pre_tail_offset,
              pre_tail_inode,
              pre_tail_digest,
          ) = pre_peek_saved
          pre_tail_prior_offsets = (
              dict(pre_peek_prior_offsets)
              if pre_peek_prior_offsets is not None
              else dict(st.get("prior_transcript_offsets") or {})
          )
        else:
          pre_tail_path = str(st.get("transcript_path") or "")
          pre_tail_path_hash = str(st.get("transcript_path_hash") or "")
          pre_tail_offset = int(st.get("transcript_offset") or 0)
          pre_tail_inode = int(st.get("transcript_inode") or 0)
          pre_tail_digest = str(st.get("transcript_prefix_digest") or "")
          pre_tail_prior_offsets = dict(st.get("prior_transcript_offsets") or {})
        eff_emitted_stop = set() if stop_tx_rotated else emitted_steps
        emitted_pretailed_late = False
        matched_same_turn_fb_content = False
        deferred_same_turn_fb_retry = False

        def _sibling_ps_for_call(
            cand_c: Any,
            *,
            cand_f: str = "",
            cand_o: str = "",
            cand_tel: Mapping[str, Any] | None = None,
        ) -> set[int]:
          has_cand_c = (
              isinstance(cand_c, int)
              and not isinstance(cand_c, bool)
              and cand_c >= 0
          )
          if has_cand_c and cand_c in pending_llm_call_indices:
            return set()
          out_ps: set[int] = set()
          for rec_s in last_turn_completed_calls:
            if not isinstance(rec_s, Mapping):
              continue
            rec_i = str(rec_s.get("i") or "")
            if rec_i and rec_i != inv_id:
              continue
            rec_p = rec_s.get("p")
            if not (
                isinstance(rec_p, int)
                and not isinstance(rec_p, bool)
                and rec_p >= 0
            ):
              continue
            if has_cand_c:
              if rec_s.get("c") == cand_c:
                out_ps.add(rec_p)
            else:
              if cand_tel is not None and not _telemetry_compatible(
                  rec_s, cand_tel
              ):
                continue
              rec_f = str(rec_s.get("f") or "")
              rec_o = str(rec_s.get("o") or "")
              if cand_f or cand_o:
                if (cand_f and rec_f == cand_f) or (cand_o and rec_o == cand_o):
                  out_ps.add(rec_p)
              else:
                out_ps.add(rec_p)
          return out_ps
        if prompt_contradicts:
          matched_same_turn_fb = None
        if (
            matched_same_turn_fb is not None
            and has_turn_discriminator
            and not prompt_contradicts
            and not exec_num_contradicts
        ):
          peek_steps = _tail(
              st,
              transcript_path,
              cfg.state_dir,
              state_mod=state_mod,
              transcript_mod=transcript_mod,
              privacy_mode=cfg.privacy_mode,
              env=env_map,
          )
          if _transcript_cursor_rotated(
              pre_tail_path, pre_tail_path_hash, pre_tail_offset, pre_tail_inode, st
          ):
            stop_tx_rotated = True
            eff_emitted_stop = set()
          if peek_steps and any(
              _is_unemitted_user_input(s, eff_emitted_stop)
              for s in peek_steps
          ):
            has_unemitted_tx_user = True
            pretailed_post_steps = peek_steps
            raw_pm_same = payload.get("modelName")
            cur_fb_tel = _extract_call_telemetry(
                payload,
                fallback_model=raw_pm_same
                if isinstance(raw_pm_same, str)
                else model_name,
            )
            matched_same_turn_fb_content = (
                cfg.privacy_mode != "metadata_only"
                and _telemetry_compatible(matched_same_turn_fb, cur_fb_tel)
                and (
                    matched_same_turn_fb.get("f") == fb_fp
                    or (
                        bool(fb_out_sig)
                        and matched_same_turn_fb.get("o") == fb_out_sig
                    )
                )
            )
            matched_same_turn_fb = None
          elif stop_tx_rotated:
            pretailed_post_steps = peek_steps
            matched_same_turn_fb = None
          elif peek_steps and any(
              str(s.get("type") or "").upper() != "CHECKPOINT"
              for s in peek_steps
          ):
            if (
                isinstance(last_stopped, Mapping)
                and (
                    (
                        bool(str(last_stopped.get("tx") or ""))
                        and str(last_stopped.get("tx") or "")
                        == str(st.get("transcript_path_hash") or "")
                    )
                    or (
                        not str(last_stopped.get("tx") or "")
                        and str(last_stopped.get("i") or "") == inv_id
                        and _has_unemitted_planner_step(
                            peek_steps,
                            emitted_planner_steps,
                            state_mod=state_mod,
                        )
                    )
                )
            ):
              pretailed_post_steps = peek_steps
              deferred_same_turn_fb_retry = True
            else:
              st["transcript_path"] = pre_tail_path
              st["transcript_path_hash"] = pre_tail_path_hash
              st["transcript_offset"] = pre_tail_offset
              st["transcript_inode"] = pre_tail_inode
              st["transcript_prefix_digest"] = pre_tail_digest
              st["prior_transcript_offsets"] = dict(pre_tail_prior_offsets)
              st.pop("_active_cursor_reset", None)
              eff_emitted_stop = emitted_steps
          if (
              matched_same_turn_fb is not None
              and not has_unemitted_tx_user
              and not stop_tx_rotated
          ):
            fb_meta_mismatch = False
            raw_pm_fb_chk = payload.get("modelName")
            fb_tel_chk = _extract_call_telemetry(
                payload,
                fallback_model=raw_pm_fb_chk
                if isinstance(raw_pm_fb_chk, str)
                else "",
            )
            fb_cand_c = (
                matched_same_turn_fb.get("c")
                if isinstance(matched_same_turn_fb, Mapping)
                else eff_call_idx
            )
            fb_sibling_ps = _sibling_ps_for_call(
                fb_cand_c,
                cand_f=content_sig,
                cand_o=fb_out_sig,
                cand_tel=fb_tel_chk,
            )
            fb_entry_has_p = (
                isinstance(matched_same_turn_fb.get("p"), int)
                and not isinstance(matched_same_turn_fb.get("p"), bool)
                and matched_same_turn_fb["p"] >= 0
            )
            fb_fp_no_step = hashlib.sha256(
                f"{exec_id_str}||{content_sig}".encode(
                    "utf-8", errors="replace"
                )
            ).hexdigest()[:12]
            fb_fp_compat = matched_same_turn_fb.get("f") == fb_fp or (
                not fb_entry_has_p
                and matched_same_turn_fb.get("f") == fb_fp_no_step
            )
            same_pre_tail_file = (
                not stop_tx_rotated
                and pre_tail_offset > 0
                and (not pre_tail_path or pre_tail_path == transcript_path)
            )
            if not _telemetry_compatible(matched_same_turn_fb, fb_tel_chk):
              fb_meta_mismatch = True
            elif cfg.privacy_mode == "metadata_only":
              if not fb_fp_compat:
                fb_meta_mismatch = True
              elif (
                  same_pre_tail_file
                  and fb_sibling_ps
                  and (model_output or model_thinking)
                  and not _matches_consumed_transcript_step_in_memory(
                      transcript_path,
                      pre_tail_offset,
                      fb_sibling_ps,
                      model_output=model_output,
                      model_thinking=model_thinking,
                      cur_telemetry=fb_tel_chk,
                      fallback_model=model_name,
                      sanitize_mod=state_mod.sanitize_mod,
                      transcript_mod=transcript_mod,
                  )
              ):
                fb_meta_mismatch = True
            else:
              fb_out_compat = (
                  bool(model_output)
                  and not model_thinking
                  and bool(fb_out_sig)
                  and matched_same_turn_fb.get("o") == fb_out_sig
              )
              if not (fb_fp_compat or fb_out_compat):
                if not (
                    same_pre_tail_file
                    and fb_sibling_ps
                    and (model_output or model_thinking)
                    and _matches_consumed_transcript_step_in_memory(
                        transcript_path,
                        pre_tail_offset,
                        fb_sibling_ps,
                        model_output=model_output,
                        model_thinking=model_thinking,
                        cur_telemetry=fb_tel_chk,
                        fallback_model=model_name,
                        sanitize_mod=state_mod.sanitize_mod,
                        transcript_mod=transcript_mod,
                    )
                ):
                  fb_meta_mismatch = True
            if fb_meta_mismatch:
              matched_same_turn_fb = None
              deferred_same_turn_fb_retry = False
            elif not deferred_same_turn_fb_retry:
              is_stopped_turn_retry = True
              lst_ec_vals = (
                  last_stopped.get("ec")
                  if isinstance(last_stopped, Mapping)
                  and str(last_stopped.get("i") or "") == inv_id
                  else ()
              ) or ()
              if eff_call_idx is not None and (
                  eff_call_idx in emitted_planner_call_indices
                  or eff_call_idx in lst_ec_vals
              ):
                matched_consumed_transcript_retry = True
        if (
            not is_stopped_turn_retry
            and not is_delayed_prior_retry
            and pretailed_post_steps is None
        ):
          pretailed_post_steps = _tail(
              st,
              transcript_path,
              cfg.state_dir,
              state_mod=state_mod,
              transcript_mod=transcript_mod,
              privacy_mode=cfg.privacy_mode,
              env=env_map,
          )
          if _transcript_cursor_rotated(
              pre_tail_path, pre_tail_path_hash, pre_tail_offset, pre_tail_inode, st
          ):
            stop_tx_rotated = True
            eff_emitted_stop = set()
          if pretailed_post_steps and any(
              _is_unemitted_user_input(s, eff_emitted_stop)
              for s in pretailed_post_steps
          ):
            has_unemitted_tx_user = True
        if (
            not is_stopped_turn_retry
            and not stop_tx_rotated
            and not has_unemitted_tx_user
            and has_fb_step_idx
            and (
                fb_step_idx in emitted_planner_steps
                or (
                    eff_call_idx is not None
                    and (
                        emitted_planner_step_calls.get(str(fb_step_idx))
                        == eff_call_idx
                        or llm_call_bounds.get(str(eff_call_idx), {}).get(
                            "exact"
                        )
                        == fb_step_idx
                    )
                )
            )
        ):
          is_stopped_turn_retry = True
        if (
            not is_stopped_turn_retry
            and not is_delayed_prior_retry
        ):
          # Check consumed transcript BEFORE allocating a new invocation so a
          # replayed PostInvocation after Stop without stepIdx/executionId does
          # not inflate model call count or start a phantom turn. Snapshot
          # cursor state so unemitted non-CHECKPOINT steps are never lost if
          # this delivery turns out to be a retry.
          if pretailed_post_steps is None:
            pretailed_post_steps = _tail(
                st,
                transcript_path,
                cfg.state_dir,
                state_mod=state_mod,
                transcript_mod=transcript_mod,
                privacy_mode=cfg.privacy_mode,
                env=env_map,
            )
            if _transcript_cursor_rotated(
                pre_tail_path, pre_tail_path_hash, pre_tail_offset, pre_tail_inode, st
            ):
              stop_tx_rotated = True
              eff_emitted_stop = set()
          cur_full_sig, cur_out_sig = _content_sigs(
              model_output,
              model_thinking,
              privacy_mode=cfg.privacy_mode,
              sanitize_mod=state_mod.sanitize_mod,
          )
          raw_payload_model = payload.get("modelName")
          cur_telemetry = _extract_call_telemetry(
              payload,
              fallback_model=raw_payload_model
              if isinstance(raw_payload_model, str)
              else "",
          )
          has_new_turn_user = False
          has_unemitted_tx_steps = bool(
              pretailed_post_steps
              and any(
                  str(s.get("type") or "").upper() != "CHECKPOINT"
                  for s in pretailed_post_steps
              )
          )
          if pretailed_post_steps:
            # If the transcript holds Turn 1's late-flushed PLANNER_RESPONSE
            # (with no new Turn 2 USER_INPUT) matching a pending/fallback call
            # on the stopped invocation, flush it under inv_id rather than
            # allocating a phantom next invocation.
            cur_stopped_hash = str(st.get("transcript_path_hash") or "")
            undrained_lead_match = False
            if (
                not stop_tx_rotated
                and isinstance(last_stopped, Mapping)
                and not bool(last_stopped.get("du", True))
                and cur_stopped_hash
                and str(last_stopped.get("tx") or "") == cur_stopped_hash
                and str(last_stopped.get("uh") or "")
            ):
              u_positions = [
                  idx
                  for idx, s in enumerate(pretailed_post_steps)
                  if _is_unemitted_user_input(s, eff_emitted_stop)
              ]
              if u_positions == [0]:
                lead_u_txt = transcript_mod.extract_user_request_text(
                    str(pretailed_post_steps[0].get("content") or "")
                )
                if (
                    lead_u_txt
                    and transcript_mod.user_input_hash(lead_u_txt)
                    == str(last_stopped.get("uh") or "")
                ):
                  undrained_lead_match = True
            has_new_turn_user = (
                False
                if undrained_lead_match
                else any(
                    _is_unemitted_user_input(s, eff_emitted_stop)
                    for s in pretailed_post_steps
                )
            )
            has_conflicting_same_call_fb = bool(
                eff_call_idx is not None
                and matched_same_turn_fb is None
                and any(
                    isinstance(r, Mapping)
                    and str(r.get("i") or "") == inv_id
                    and r.get("c") == eff_call_idx
                    for r in recent_fallbacks
                )
            )
            is_pending_or_fb = (
                matched_same_turn_fb is not None
                or (
                    eff_call_idx is not None
                    and eff_call_idx in pending_llm_call_indices
                    and not has_conflicting_same_call_fb
                )
            )
            lst_exec_fp_late = (
                str(last_stopped.get("x") or "")
                if isinstance(last_stopped, Mapping)
                and bool(last_stopped.get("has_x"))
                else ""
            )
            exec_fp_contradicts_late = bool(
                exec_fp and lst_exec_fp_late and exec_fp != lst_exec_fp_late
            )
            if (
                not has_new_turn_user
                and not stop_tx_rotated
                and not prompt_contradicts
                and not exec_num_contradicts
                and not exec_fp_contradicts_late
                and is_pending_or_fb
            ):
              late_planner_match = False
              for p_step in pretailed_post_steps:
                if str(p_step.get("type") or "").upper() != "PLANNER_RESPONSE":
                  continue
                p_step_idx = p_step.get("step_index")
                if (
                    has_fb_step_idx
                    and isinstance(p_step_idx, int)
                    and not isinstance(p_step_idx, bool)
                    and p_step_idx != fb_step_idx
                ):
                  continue
                p_full, p_out = _content_sigs(
                    str(p_step.get("content") or ""),
                    str(p_step.get("thinking") or ""),
                    privacy_mode=cfg.privacy_mode,
                    sanitize_mod=state_mod.sanitize_mod,
                )
                p_meta = _extract_call_telemetry(p_step, fallback_model=model_name)
                if not _telemetry_compatible(p_meta, cur_telemetry):
                  continue
                if (
                    (not model_output and not model_thinking)
                    or p_full == cur_full_sig
                    or (not model_thinking and p_out == cur_out_sig)
                ):
                  late_planner_match = True
                  break
              if late_planner_match:
                late_meta: list[dict[str, int | None]] = []
                late_rows = _rows_for(
                    pretailed_post_steps,
                    cfg,
                    conversation_id,
                    invocation_id=inv_id,
                    trace_id=trace_id,
                    parent_span_id=inv_span,
                    emitted_steps=emitted_steps,
                    emitted_planner_steps=emitted_planner_steps,
                    pending_user_input_hashes=pending_hook_user_hashes,
                    transcript_emitted_user_hashes=transcript_emitted_user_hashes,
                    step_tool_meta=step_tool_meta,
                    pending_planner_tool_names=pending_planner_tool_names,
                    planner_call_indices=_planner_call_indices_for_steps(
                        st,
                        pretailed_post_steps,
                        pending_llm_call_indices,
                        explicit_call_num=eff_call_idx,
                        emitted_steps=emitted_steps,
                        emitted_planner_call_indices=emitted_planner_call_indices,
                    ),
                    emitted_planner_meta=late_meta,
                    hook_context=payload,
                )
                _record_emitted_planner_calls(
                    late_rows,
                    emitted_planner_call_indices,
                    emitted_planner_step_calls,
                    emitted_planner_meta=late_meta,
                )
                _record_completed_turn_calls(
                    pretailed_post_steps,
                    late_meta,
                    last_turn_completed_calls,
                    privacy_mode=cfg.privacy_mode,
                    sanitize_mod=state_mod.sanitize_mod,
                    fallback_model=model_name,
                    execution_id=exec_id_str or str(st.get("turn_execution_id") or ""),
                    invocation_id=inv_id,
                    user_hash=str(
                        (
                            last_stopped.get("uh")
                            if isinstance(last_stopped, Mapping)
                            else ""
                        )
                        or st.get("turn_user_hash")
                        or ""
                    ),
                    user_hash_fn=transcript_mod.user_input_hash,
                    step_records=(
                        emitted_planner_step_records
                        if str(st.get("invocation_id") or "") == inv_id
                        else None
                    ),
                )
                _record_completed_exec_calls(
                    completed_exec_calls,
                    inv_id,
                    exec_id_str or str(st.get("turn_execution_id") or ""),
                    late_meta,
                )
                rows.extend(late_rows)
                if (
                    late_meta
                    and isinstance(last_stopped, Mapping)
                    and str(last_stopped.get("i") or "") == inv_id
                ):
                  lst_late_upd = dict(last_stopped)
                  if _update_last_stopped_et_ec(lst_late_upd, late_meta):
                    st["last_stopped_turn"] = lst_late_upd
                emitted_pretailed_late = True
                is_stopped_turn_retry = True
                matched_consumed_transcript_retry = True
          if deferred_same_turn_fb_retry and not emitted_pretailed_late:
            is_stopped_turn_retry = True
            if (
                eff_call_idx is not None
                and eff_call_idx in emitted_planner_call_indices
            ):
              matched_consumed_transcript_retry = True
          if (
              not is_stopped_turn_retry
              and not has_new_turn_user
              and not has_unemitted_tx_steps
              and isinstance(last_stopped, Mapping)
              and last_stopped.get("empty_tx") is True
              and str(last_stopped.get("i") or "") == inv_id
          ):
            lst_has_x = bool(last_stopped.get("has_x"))
            lst_x = str(last_stopped.get("x") or "")
            lst_rh = str(last_stopped.get("rh") or "")
            lst_rb = int(last_stopped.get("rb") or 0)
            lst_emitted_fb = bool(last_stopped.get("emitted_fb"))
            cur_post_full_sig, cur_post_out_sig = _content_sigs(
                model_output,
                model_thinking,
                privacy_mode=cfg.privacy_mode,
                sanitize_mod=state_mod.sanitize_mod,
            )
            cur_post_out_bytes = (
                len(model_output.encode("utf-8", errors="replace"))
                if model_output
                else 0
            )
            cur_post_total_bytes = cur_post_out_bytes + (
                len(model_thinking.encode("utf-8", errors="replace"))
                if model_thinking
                else 0
            )
            has_sig_or_bytes = bool(lst_rh) or lst_rb > 0
            sig_or_bytes_matches = (
                (
                    bool(lst_rh)
                    and (
                        cur_post_full_sig == lst_rh
                        or (bool(model_output) and cur_post_out_sig == lst_rh)
                    )
                )
                or (
                    (
                        not lst_rh
                        or (
                            cfg.privacy_mode == "metadata_only"
                            and not lst_rh.startswith("bytes:")
                        )
                    )
                    and lst_rb > 0
                    and (
                        cur_post_out_bytes == lst_rb
                        or cur_post_total_bytes == lst_rb
                    )
                )
            )
            raw_lst_user = payload.get("lastUserInput")
            lst_user_hash = (
                transcript_mod.user_input_hash(raw_lst_user)
                if isinstance(raw_lst_user, str) and raw_lst_user.strip()
                else ""
            )
            lst_uh = str(last_stopped.get("uh") or "")
            prompt_conflicts_lst = bool(
                lst_user_hash and lst_uh and lst_user_hash != lst_uh
            )
            if not prompt_conflicts_lst and not exec_num_contradicts and (
                (lst_has_x and bool(exec_id_str) and exec_fp == lst_x)
                or (
                    not exec_id_str
                    and not lst_has_x
                    and not lst_emitted_fb
                    and not has_sig_or_bytes
                )
                or (
                    (not lst_has_x or not exec_id_str)
                    and (bool(model_output) or bool(model_thinking))
                    and sig_or_bytes_matches
                )
            ):
              matched_stopped_empty_tx = True
          raw_ex_init = payload.get("initialNumSteps")
          ex_init_steps = (
              raw_ex_init
              if (
                  isinstance(raw_ex_init, int)
                  and not isinstance(raw_ex_init, bool)
                  and raw_ex_init >= 0
              )
              else None
          )
          stored_exact_ex = (
              llm_call_bounds.get(str(eff_call_idx), {}).get("exact")
              if eff_call_idx is not None
              else None
          )
          has_stored_exact_ex = (
              isinstance(stored_exact_ex, int)
              and not isinstance(stored_exact_ex, bool)
          )
          max_prior_planner = (
              max(emitted_planner_steps)
              if (not stop_tx_rotated and emitted_planner_steps)
              else None
          )
          step_contradicts = bool(
              has_fb_step_idx
              and (
                  (
                      max_prior_planner is not None
                      and fb_step_idx > max_prior_planner
                  )
                  or (has_stored_exact_ex and fb_step_idx != stored_exact_ex)
              )
          )
          lower_bound_contradicts = bool(
              ex_init_steps is not None
              and (
                  (
                      max_prior_planner is not None
                      and ex_init_steps > max_prior_planner
                  )
                  or (has_stored_exact_ex and ex_init_steps > stored_exact_ex)
              )
          )
          if (
              not is_stopped_turn_retry
              and not matched_stopped_empty_tx
              and (
                  (
                      bool(exec_id_str)
                      and exec_id_str != str(st.get("turn_execution_id") or "")
                      and _has_completed_exec_call(
                          completed_exec_calls,
                          conversation_id,
                          exec_id_str,
                          eff_call_idx,
                          allow_any_call_when_none=True,
                      )
                  )
                  or has_unemitted_tx_user
              )
          ):
            exact_exec_match = (
                bool(exec_id_str)
                and eff_call_idx is not None
                and _has_completed_exec_call(
                    completed_exec_calls,
                    conversation_id,
                    exec_id_str,
                    eff_call_idx,
                    allow_wildcard=False,
                )
            )
            if not has_new_turn_user and exact_exec_match:
              matching_comps = [
                  c
                  for c in last_turn_completed_calls
                  if (
                      not str(c.get("i") or "")
                      or str(c.get("i") or "") == inv_id
                  )
                  and str(c.get("x") or "") == exec_fp
                  and c.get("c") in (None, -1, eff_call_idx)
              ]
              if matching_comps:
                comp_evidence_ok = False
                for comp in matching_comps:
                  comp_p = comp.get("p")
                  has_comp_p = (
                      isinstance(comp_p, int)
                      and not isinstance(comp_p, bool)
                  )
                  if has_fb_step_idx and has_comp_p and comp_p != fb_step_idx:
                    continue
                  if (
                      ex_init_steps is not None
                      and has_comp_p
                      and ex_init_steps > comp_p
                  ):
                    continue
                  if not _telemetry_compatible(comp, cur_telemetry):
                    continue
                  if not same_er(comp):  # The loop below keeps the turn.
                    continue
                  comp_f = str(comp.get("f") or "")
                  if cfg.privacy_mode == "metadata_only" and (
                      model_output or model_thinking
                  ):
                    has_usage_eq = any(
                        comp.get(uk) is not None
                        and cur_telemetry.get(uk) is not None
                        and comp.get(uk) == cur_telemetry.get(uk)
                        for uk in ("in", "out", "th", "ca")
                    )
                    exact_step_eq = (
                        has_fb_step_idx
                        and has_comp_p
                        and comp_p == fb_step_idx
                    )
                    comp_check_ps = (
                        {int(comp_p)}
                        if has_comp_p
                        else _sibling_ps_for_call(
                            comp.get("c"),
                            cand_f=comp_f,
                            cand_o=str(comp.get("o") or ""),
                            cand_tel=comp,
                        )
                    )
                    same_pre_tail_file_ex = (
                        not stop_tx_rotated
                        and pre_tail_offset > 0
                        and bool(transcript_path)
                        and (not pre_tail_path or pre_tail_path == transcript_path)
                    )
                    if (
                        same_pre_tail_file_ex
                        and comp_check_ps
                        and not _matches_consumed_transcript_step_in_memory(
                            transcript_path,
                            pre_tail_offset,
                            comp_check_ps,
                            model_output=model_output,
                            model_thinking=model_thinking,
                            cur_telemetry=cur_telemetry,
                            fallback_model=model_name,
                            sanitize_mod=state_mod.sanitize_mod,
                            transcript_mod=transcript_mod,
                        )
                    ):
                      continue
                    same_stopped_exec_no_usage = bool(
                        isinstance(last_stopped, Mapping)
                        and not stop_tx_rotated
                        and str(last_stopped.get("i") or "") == inv_id
                        and not bool(last_stopped.get("empty_tx"))
                        and bool(exec_fp)
                        and bool(last_stopped.get("has_x"))
                        and str(last_stopped.get("x") or "") == exec_fp
                        and str(comp.get("x") or "") == exec_fp
                        and not any(
                            comp.get(uk) is not None
                            for uk in ("in", "out", "th", "ca")
                        )
                        and not any(
                            cur_telemetry.get(uk) is not None
                            for uk in ("in", "out", "th", "ca")
                        )
                    )
                    if not (has_usage_eq or exact_step_eq or same_stopped_exec_no_usage):
                      continue
                  if comp_f == cur_full_sig or (
                      bool(model_output)
                      and not model_thinking
                      and comp.get("o") == cur_out_sig
                  ):
                    comp_evidence_ok = True
                    break
              else:
                comp_evidence_ok = True
              if (
                  not (stop_tx_rotated and has_unemitted_tx_steps)
                  and not prompt_contradicts
                  and not exec_num_contradicts
                  and not step_contradicts
                  and not lower_bound_contradicts
                  and comp_evidence_ok
              ):
                is_stopped_turn_retry = True
                matched_consumed_transcript_retry = True
            else:
              new_user_indices = [
                  s.get("step_index")
                  for s in (pretailed_post_steps or ())
                  if _is_unemitted_user_input(s, eff_emitted_stop)
                  and isinstance(s.get("step_index"), int)
                  and not isinstance(s.get("step_index"), bool)
              ]
              first_new_user_idx = min(new_user_indices) if new_user_indices else None
              min_turn_planner_idx = (
                  first_new_user_idx + 1
                  if first_new_user_idx is not None
                  else None
              )
              turn_candidate_steps = pretailed_post_steps
              # A completed call of another outcome drops only a report of the
              # turn before; the loop below keeps a report of this turn in it.
              kept_comps = [c for c in last_turn_completed_calls
                            if has_new_turn_user or same_er(c)]
              if first_new_user_idx is None and pretailed_post_steps:
                for pos, step_item in enumerate(pretailed_post_steps):
                  if _is_unemitted_user_input(step_item, eff_emitted_stop):
                    turn_candidate_steps = pretailed_post_steps[pos + 1 :]
                    break
              if (
                  has_fb_step_idx
                  and (
                      (
                          not stop_tx_rotated
                          and first_new_user_idx is not None
                          and fb_step_idx < first_new_user_idx
                      )
                      or (
                          not stop_tx_rotated
                          and fb_step_idx in emitted_planner_steps
                      )
                  )
              ):
                is_stopped_turn_retry = True
                matched_consumed_transcript_retry = True
              elif (
                  not prompt_contradicts
                  and not exec_num_contradicts
                  and not step_contradicts
                  and not lower_bound_contradicts
                  and not (
                      not stop_tx_rotated
                      and ex_init_steps is not None
                      and first_new_user_idx is not None
                      and ex_init_steps >= first_new_user_idx
                  )
                  and not (
                      not stop_tx_rotated
                      and has_fb_step_idx
                      and first_new_user_idx is not None
                      and fb_step_idx >= first_new_user_idx
                  )
                  and not _has_unemitted_planner_response_match(
                      turn_candidate_steps,
                      emitted_steps=eff_emitted_stop,
                      min_step_idx=min_turn_planner_idx,
                      model_output=model_output,
                      model_thinking=model_thinking,
                      cur_full_sig=cur_full_sig,
                      cur_out_sig=cur_out_sig,
                      cur_telemetry=cur_telemetry,
                      fallback_model=model_name,
                      privacy_mode=cfg.privacy_mode,
                      sanitize_mod=state_mod.sanitize_mod,
                      has_fb_step_idx=has_fb_step_idx,
                      fb_step_idx=fb_step_idx if has_fb_step_idx else None,
                  )
                  and (
                      matched_same_turn_fb_content
                      or _matches_prior_completed_call(
                          kept_comps,
                          cur_inv_id=inv_id,
                          exec_fp=exec_fp,
                          eff_call_idx=eff_call_idx,
                          model_output=model_output,
                          model_thinking=model_thinking,
                          cur_full_sig=cur_full_sig,
                          cur_out_sig=cur_out_sig,
                          cur_telemetry=cur_telemetry,
                          privacy_mode=cfg.privacy_mode,
                          require_prior_inv=False,
                          fb_step_idx=fb_step_idx if has_fb_step_idx else None,
                          ex_init_steps=ex_init_steps,
                          allow_empty_wildcard=False,
                      )
                      or (
                          cfg.privacy_mode == "metadata_only"
                          and not stop_tx_rotated
                          and isinstance(last_stopped, Mapping)
                          and str(last_stopped.get("i") or "") == inv_id
                          and not bool(last_stopped.get("empty_tx"))
                          and bool(exec_fp)
                          and bool(last_stopped.get("has_x"))
                          and str(last_stopped.get("x") or "") == exec_fp
                          and not any(
                              cur_telemetry.get(uk) is not None
                              for uk in ("in", "out", "th", "ca")
                          )
                          and any(
                              (
                                  not str(comp.get("i") or "")
                                  or str(comp.get("i") or "") == inv_id
                              )
                              and str(comp.get("x") or "") == exec_fp
                              and (
                                  eff_call_idx is None
                                  or comp.get("c") in (None, -1, eff_call_idx)
                              )
                              and not any(
                                  comp.get(uk) is not None
                                  for uk in ("in", "out", "th", "ca")
                              )
                              and _telemetry_compatible(comp, cur_telemetry)
                              and (
                                  str(comp.get("f") or "") == cur_full_sig
                                  or (
                                      not model_thinking
                                      and comp.get("o") == cur_out_sig
                                  )
                              )
                              and (
                                  (
                                      exact_exec_match
                                      and bool(ex_user_hash)
                                      and bool(lst_uh_ex)
                                      and ex_user_hash == lst_uh_ex
                                      and isinstance(comp.get("p"), int)
                                      and not isinstance(comp.get("p"), bool)
                                      and pre_tail_offset > 0
                                      and bool(
                                          _matches_consumed_transcript_step_in_memory(
                                              transcript_path,
                                              pre_tail_offset,
                                              {int(comp["p"])},
                                              model_output=model_output,
                                              model_thinking=model_thinking,
                                              cur_telemetry=cur_telemetry,
                                              fallback_model=model_name,
                                              sanitize_mod=state_mod.sanitize_mod,
                                              transcript_mod=transcript_mod,
                                          )
                                      )
                                  )
                                  or (
                                      bool(pretailed_post_steps)
                                      and _has_unemitted_planner_response_match(
                                          list(
                                              pretailed_post_steps[
                                                  : next(
                                                      (
                                                          idx
                                                          for idx, s in enumerate(
                                                              pretailed_post_steps
                                                          )
                                                          if _is_unemitted_user_input(
                                                              s, eff_emitted_stop
                                                          )
                                                      ),
                                                      0,
                                                  )
                                              ]
                                          ),
                                          emitted_steps=set(),
                                          min_step_idx=None,
                                          model_output=model_output,
                                          model_thinking=model_thinking,
                                          cur_full_sig=_content_sigs(
                                              model_output,
                                              model_thinking,
                                              privacy_mode="full",
                                              sanitize_mod=state_mod.sanitize_mod,
                                          )[0],
                                          cur_out_sig=_content_sigs(
                                              model_output,
                                              model_thinking,
                                              privacy_mode="full",
                                              sanitize_mod=state_mod.sanitize_mod,
                                          )[1],
                                          cur_telemetry=cur_telemetry,
                                          fallback_model=model_name,
                                          privacy_mode="full",
                                          sanitize_mod=state_mod.sanitize_mod,
                                          has_fb_step_idx=has_fb_step_idx,
                                          fb_step_idx=fb_step_idx
                                          if has_fb_step_idx
                                          else None,
                                          allow_empty_wildcard=False,
                                      )
                                      and not _has_unemitted_planner_response_match(
                                          list(
                                              pretailed_post_steps[
                                                  next(
                                                      (
                                                          idx
                                                          for idx, s in enumerate(
                                                              pretailed_post_steps
                                                          )
                                                          if _is_unemitted_user_input(
                                                              s, eff_emitted_stop
                                                          )
                                                      ),
                                                      len(pretailed_post_steps),
                                                  )
                                                  + 1 :
                                              ]
                                          ),
                                          emitted_steps=eff_emitted_stop,
                                          min_step_idx=None,
                                          model_output=model_output,
                                          model_thinking=model_thinking,
                                          cur_full_sig=_content_sigs(
                                              model_output,
                                              model_thinking,
                                              privacy_mode="full",
                                              sanitize_mod=state_mod.sanitize_mod,
                                          )[0],
                                          cur_out_sig=_content_sigs(
                                              model_output,
                                              model_thinking,
                                              privacy_mode="full",
                                              sanitize_mod=state_mod.sanitize_mod,
                                          )[1],
                                          cur_telemetry=cur_telemetry,
                                          fallback_model=model_name,
                                          privacy_mode="full",
                                          sanitize_mod=state_mod.sanitize_mod,
                                          has_fb_step_idx=has_fb_step_idx,
                                          fb_step_idx=fb_step_idx
                                          if has_fb_step_idx
                                          else None,
                                          allow_empty_wildcard=False,
                                      )
                                  )
                              )
                              for comp in kept_comps
                          )
                      )
                  )
              ):
                is_stopped_turn_retry = True
                matched_consumed_transcript_retry = True

          # The turn's last model step bounds neither the start nor the step
          # of a later call that has no step. So a retry of a call that the
          # turn kept a hook row of but read no step of, which names the
          # call's executionId, can still match the call's completed call.
          stopped_step_calls = (
              last_stopped.get("ec")
              if isinstance(last_stopped, Mapping)
              and str(last_stopped.get("i") or "") == inv_id
              else ()
          ) or ()
          retries_kept_call = (
              bool(exec_fp)
              and str(retried_fb.get("x") or "") == exec_fp
              and eff_call_idx is not None
              and eff_call_idx not in emitted_planner_call_indices
              and eff_call_idx not in stopped_step_calls
          )
          if (
              not is_stopped_turn_retry
              and not matched_stopped_empty_tx
              and last_turn_completed_calls
              and not has_new_turn_user
              and not (stop_tx_rotated and has_unemitted_tx_steps)
              and not prompt_contradicts
              and not exec_num_contradicts
              and (
                  retries_kept_call
                  or not (step_contradicts or lower_bound_contradicts)
              )
          ):
            for comp in last_turn_completed_calls:
              comp_i = str(comp.get("i") or "")
              if comp_i and comp_i != inv_id:
                continue
              comp_c = comp.get("c")
              call_matches = (
                  eff_call_idx is None
                  or comp_c is None
                  or comp_c == -1
                  or comp_c == eff_call_idx
              )
              if not call_matches:
                continue
              comp_p = comp.get("p")
              has_comp_p = (
                  isinstance(comp_p, int)
                  and not isinstance(comp_p, bool)
              )
              if has_fb_step_idx and has_comp_p and comp_p != fb_step_idx:
                continue
              if (
                  ex_init_steps is not None
                  and has_comp_p
                  and ex_init_steps > comp_p
              ):
                continue
              comp_x = str(comp.get("x") or "")
              if exec_fp and comp_x and comp_x != exec_fp:
                continue
              if not _telemetry_compatible(comp, cur_telemetry):
                continue
              comp_f = str(comp.get("f") or "")
              is_bytes_only = (
                  cfg.privacy_mode == "metadata_only"
                  or comp_f.startswith("bytes:")
              )
              if is_bytes_only and (model_output or model_thinking):
                # Under metadata_only, never drop a potentially new turn on a
                # bare byte-length collision alone; require matching token
                # usage telemetry on both sides.
                has_matching_usage = any(
                    comp.get(uk) is not None
                    and cur_telemetry.get(uk) is not None
                    and comp.get(uk) == cur_telemetry.get(uk)
                    for uk in ("in", "out", "th", "ca")
                )
                comp_check_ps2 = (
                    {int(comp_p)}
                    if has_comp_p
                    else _sibling_ps_for_call(
                        comp.get("c"),
                        cand_f=comp_f,
                        cand_o=str(comp.get("o") or ""),
                        cand_tel=comp,
                    )
                )
                same_pre_tail_file_c2 = (
                    not stop_tx_rotated
                    and pre_tail_offset > 0
                    and bool(transcript_path)
                    and (not pre_tail_path or pre_tail_path == transcript_path)
                )
                if (
                    same_pre_tail_file_c2
                    and comp_check_ps2
                    and not _matches_consumed_transcript_step_in_memory(
                        transcript_path,
                        pre_tail_offset,
                        comp_check_ps2,
                        model_output=model_output,
                        model_thinking=model_thinking,
                        cur_telemetry=cur_telemetry,
                        fallback_model=model_name,
                        sanitize_mod=state_mod.sanitize_mod,
                        transcript_mod=transcript_mod,
                    )
                ):
                  continue
                same_stopped_exec_no_usage = bool(
                    isinstance(last_stopped, Mapping)
                    and not stop_tx_rotated
                    and str(last_stopped.get("i") or "") == inv_id
                    and not bool(last_stopped.get("empty_tx"))
                    and bool(exec_fp)
                    and bool(last_stopped.get("has_x"))
                    and str(last_stopped.get("x") or "") == exec_fp
                    and comp_x == exec_fp
                    and not any(
                        comp.get(uk) is not None
                        for uk in ("in", "out", "th", "ca")
                    )
                    and not any(
                        cur_telemetry.get(uk) is not None
                        for uk in ("in", "out", "th", "ca")
                    )
                )
                same_stopped_tail_no_exec = bool(
                    isinstance(last_stopped, Mapping)
                    and str(last_stopped.get("i") or "") == inv_id
                    and not bool(last_stopped.get("empty_tx"))
                    and not stop_tx_rotated
                    and not exec_fp
                    and not any(
                        comp.get(uk) is not None
                        for uk in ("in", "out", "th", "ca")
                    )
                    and not any(
                        cur_telemetry.get(uk) is not None
                        for uk in ("in", "out", "th", "ca")
                    )
                    and (
                        _has_unemitted_planner_step(
                            pretailed_post_steps,
                            emitted_planner_steps,
                            state_mod=state_mod,
                        )
                        or (
                            bool(ex_user_hash)
                            and bool(lst_uh_ex)
                            and ex_user_hash == lst_uh_ex
                        )
                    )
                )
                if not (
                    has_matching_usage
                    or same_stopped_exec_no_usage
                    or same_stopped_tail_no_exec
                ):
                  continue
              if comp_f == cur_full_sig or (
                  bool(model_output)
                  and not model_thinking
                  and comp.get("o") == cur_out_sig
              ):
                # A completed call of another outcome keeps the report in this
                # turn, and does not drop it.
                is_stopped_turn_retry = True
                matched_consumed_transcript_retry = same_er(comp)
                if matched_consumed_transcript_retry:
                  break
          if (
              (is_stopped_turn_retry or matched_stopped_empty_tx)
              and not emitted_pretailed_late
              and (
                  stop_tx_rotated
                  or (
                      pretailed_post_steps
                      and any(
                          str(s.get("type") or "").upper() != "CHECKPOINT"
                          for s in pretailed_post_steps
                      )
                  )
              )
          ):
            drained_undrained_stopped = False
            if (
                is_stopped_turn_retry
                and not stop_tx_rotated
                and pretailed_post_steps
                and isinstance(last_stopped, Mapping)
            ):
              lst_tx = str(last_stopped.get("tx") or "")
              cur_tx_hash = str(st.get("transcript_path_hash") or "")
              if lst_tx and lst_tx == cur_tx_hash:
                split_meta: list[dict[str, int | None]] = []
                rem_steps, _ = _split_and_emit_undrained_prior_steps(
                    pretailed_post_steps,
                    last_stopped,
                    cur_path_hash=cur_tx_hash,
                    split_if_no_user=not has_new_turn_user,
                    emitted_meta_out=split_meta,
                )
                if not rem_steps:
                  drained_undrained_stopped = True
                  matched_consumed_transcript_retry = True
                  lst_upd = dict(last_stopped)
                  lst_upd.pop("tx", None)
                  lst_upd["du"] = True
                  lst_upd["empty_tx"] = False
                  if split_meta:
                    _update_last_stopped_et_ec(lst_upd, split_meta)
                  st["last_stopped_turn"] = lst_upd
                elif split_meta:
                  matched_consumed_transcript_retry = True
                  lst_upd = dict(last_stopped)
                  lst_upd["empty_tx"] = False
                  _update_last_stopped_et_ec(lst_upd, split_meta, rewound=True)
                  st["last_stopped_turn"] = lst_upd
              elif (
                  not lst_tx
                  and str(last_stopped.get("i") or "") == inv_id
                  and state_mod._is_hex_hash(str(last_stopped.get("t") or ""))
                  and state_mod._is_hex_hash(str(last_stopped.get("s") or ""))
              ):
                # Flush unemitted non-CHECKPOINT planner steps appended to the
                # current transcript after a normal Stop under the stopped
                # invocation before suppressing the redundant hook retry. When
                # a new turn's USER_INPUT has already flushed after those
                # steps, emit only the leading prior-turn slice and rewind the
                # cursor so the new turn's USER_INPUT stays unread for Turn 2.
                if has_new_turn_user:
                  first_new_u_pos = next(
                      (
                          idx
                          for idx, s in enumerate(pretailed_post_steps)
                          if _is_unemitted_user_input(s, eff_emitted_stop)
                      ),
                      0,
                  )
                  flush_steps = list(pretailed_post_steps[:first_new_u_pos])
                else:
                  flush_steps = list(pretailed_post_steps)
                if _has_unemitted_planner_step(
                    flush_steps,
                    emitted_planner_steps,
                    state_mod=state_mod,
                ):
                  p_inv = str(last_stopped["i"])
                  p_trace = str(last_stopped["t"])
                  p_span = str(last_stopped["s"])
                  flush_steps_to_emit = _filter_already_emitted_prior_steps(
                      flush_steps, p_inv, prev_stopped=last_stopped
                  )
                  late_stop_meta: list[dict[str, int | None]] = []
                  late_stop_inferred: list[bool] = []
                  late_stop_indices = (
                      _planner_call_indices_for_steps(
                          st,
                          flush_steps_to_emit,
                          pending_llm_call_indices,
                          emitted_steps=emitted_steps,
                          emitted_planner_call_indices=emitted_planner_call_indices,
                          inferred_out=late_stop_inferred,
                      )
                      if flush_steps_to_emit
                      else []
                  )
                  late_stop_rows = (
                      _rows_for(
                          flush_steps_to_emit,
                          cfg,
                          conversation_id,
                          invocation_id=p_inv,
                          trace_id=p_trace,
                          parent_span_id=p_span,
                          emitted_steps=emitted_steps,
                          emitted_planner_steps=emitted_planner_steps,
                          pending_user_input_hashes=pending_hook_user_hashes,
                          transcript_emitted_user_hashes=transcript_emitted_user_hashes,
                          step_tool_meta=step_tool_meta,
                          pending_planner_tool_names=pending_planner_tool_names,
                          planner_call_indices=late_stop_indices,
                          planner_call_inferred=late_stop_inferred,
                          emitted_planner_meta=late_stop_meta,
                          hook_context=payload,
                      )
                      if flush_steps_to_emit
                      else []
                  )
                  rewound_late_stop = bool(has_new_turn_user)
                  late_stop_indexed_meta = (
                      [
                          m
                          for m in late_stop_meta
                          if isinstance(m.get("step_index"), int)
                          and not isinstance(m.get("step_index"), bool)
                      ]
                      if rewound_late_stop
                      else late_stop_meta
                  )
                  late_stop_comp_meta = (
                      [
                          (
                              m
                              if isinstance(m.get("step_index"), int)
                              and not isinstance(m.get("step_index"), bool)
                              else {**m, "call_index": None}
                          )
                          for m in late_stop_meta
                      ]
                      if rewound_late_stop
                      else late_stop_meta
                  )
                  if late_stop_rows and late_stop_indexed_meta:
                    _record_emitted_planner_calls(
                        late_stop_rows,
                        emitted_planner_call_indices,
                        emitted_planner_step_calls,
                        emitted_planner_meta=late_stop_indexed_meta,
                    )
                  late_stop_exec_fp = (
                      str(last_stopped.get("x") or "")
                      if bool(last_stopped.get("has_x"))
                      else ""
                  )
                  _record_completed_turn_calls(
                      flush_steps_to_emit,
                      late_stop_comp_meta,
                      last_turn_completed_calls,
                      privacy_mode=cfg.privacy_mode,
                      sanitize_mod=state_mod.sanitize_mod,
                      fallback_model=model_name,
                      execution_id=exec_id_str or str(st.get("turn_execution_id") or ""),
                      execution_fp=late_stop_exec_fp,
                      invocation_id=p_inv,
                      user_hash=str(
                          last_stopped.get("uh")
                          or st.get("turn_user_hash")
                          or ""
                      ),
                      user_hash_fn=transcript_mod.user_input_hash,
                      step_records=(
                          emitted_planner_step_records
                          if str(st.get("invocation_id") or "") == p_inv
                          else None
                      ),
                  )
                  _record_completed_exec_calls(
                      completed_exec_calls,
                      p_inv,
                      exec_id_str or str(st.get("turn_execution_id") or ""),
                      late_stop_indexed_meta,
                  )
                  rows.extend(late_stop_rows)
                  matched_consumed_transcript_retry = True
                  if last_stopped.get("empty_tx") or late_stop_indexed_meta:
                    lst_upd = dict(last_stopped)
                    lst_upd["empty_tx"] = False
                    if late_stop_indexed_meta:
                      _update_last_stopped_et_ec(
                          lst_upd, late_stop_meta, rewound=rewound_late_stop
                      )
                    st["last_stopped_turn"] = lst_upd
                  if not has_new_turn_user:
                    drained_undrained_stopped = True
            if not drained_undrained_stopped:
              st["transcript_path"] = pre_tail_path
              st["transcript_path_hash"] = pre_tail_path_hash
              st["transcript_offset"] = pre_tail_offset
              st["transcript_inode"] = pre_tail_inode
              st["transcript_prefix_digest"] = pre_tail_digest
              st["prior_transcript_offsets"] = dict(pre_tail_prior_offsets)
              st.pop("_active_cursor_reset", None)
          elif (
              not is_stopped_turn_retry
              and not matched_stopped_empty_tx
              and not emitted_pretailed_late
              and not stop_tx_rotated
              and has_new_turn_user
              and pretailed_post_steps
              and isinstance(last_stopped, Mapping)
              and str(last_stopped.get("i") or "") == inv_id
              and state_mod._is_hex_hash(str(last_stopped.get("t") or ""))
              and state_mod._is_hex_hash(str(last_stopped.get("s") or ""))
              and bool(exec_fp)
              and bool(last_stopped.get("has_x"))
              and str(last_stopped.get("x") or "") == exec_fp
              and not prompt_contradicts
              and not exec_num_contradicts
          ):
            # Late same-execution PostInvocation (e.g. invocationNum >= 1)
            # arriving after both Turn N's trailing post-Stop planner step and
            # Turn N+1's USER_INPUT have flushed: if the leading slice before
            # the new USER_INPUT matches this delivery (and no planner step
            # after the new USER_INPUT matches), flush only that leading slice
            # under last_stopped_turn and rewind the cursor so Turn N+1's
            # USER_INPUT stays unread without allocating a phantom invocation.
            first_new_u_pos_sc = next(
                (
                    idx
                    for idx, s in enumerate(pretailed_post_steps)
                    if _is_unemitted_user_input(s, eff_emitted_stop)
                ),
                0,
            )
            leading_sc_steps = list(pretailed_post_steps[:first_new_u_pos_sc])
            trailing_sc_steps = list(pretailed_post_steps[first_new_u_pos_sc + 1 :])
            # Compare actual in-memory content (never persisted to disk) so
            # metadata_only never matches a new turn's response on a bare
            # byte-length collision with a leading post-Stop step.
            sc_full_sig, sc_out_sig = _content_sigs(
                model_output,
                model_thinking,
                privacy_mode="full",
                sanitize_mod=state_mod.sanitize_mod,
            )
            if (
                leading_sc_steps
                and _has_unemitted_planner_response_match(
                    leading_sc_steps,
                    emitted_steps=eff_emitted_stop,
                    min_step_idx=None,
                    model_output=model_output,
                    model_thinking=model_thinking,
                    cur_full_sig=sc_full_sig,
                    cur_out_sig=sc_out_sig,
                    cur_telemetry=cur_telemetry,
                    fallback_model=model_name,
                    privacy_mode="full",
                    sanitize_mod=state_mod.sanitize_mod,
                    has_fb_step_idx=has_fb_step_idx,
                    fb_step_idx=fb_step_idx if has_fb_step_idx else None,
                    allow_empty_wildcard=False,
                )
                and not _has_unemitted_planner_response_match(
                    trailing_sc_steps,
                    emitted_steps=eff_emitted_stop,
                    min_step_idx=None,
                    model_output=model_output,
                    model_thinking=model_thinking,
                    cur_full_sig=sc_full_sig,
                    cur_out_sig=sc_out_sig,
                    cur_telemetry=cur_telemetry,
                    fallback_model=model_name,
                    privacy_mode="full",
                    sanitize_mod=state_mod.sanitize_mod,
                    has_fb_step_idx=has_fb_step_idx,
                    fb_step_idx=fb_step_idx if has_fb_step_idx else None,
                    allow_empty_wildcard=False,
                )
            ):
              p_inv_sc = str(last_stopped["i"])
              p_trace_sc = str(last_stopped["t"])
              p_span_sc = str(last_stopped["s"])
              sc_steps_to_emit = _filter_already_emitted_prior_steps(
                  leading_sc_steps, p_inv_sc, prev_stopped=last_stopped
              )
              sc_meta: list[dict[str, int | None]] = []
              sc_inferred: list[bool] = []
              sc_indices = (
                  _planner_call_indices_for_steps(
                      st,
                      sc_steps_to_emit,
                      pending_llm_call_indices,
                      explicit_call_num=eff_call_idx,
                      emitted_steps=emitted_steps,
                      emitted_planner_call_indices=emitted_planner_call_indices,
                      inferred_out=sc_inferred,
                  )
                  if sc_steps_to_emit
                  else []
              )
              sc_rows = (
                  _rows_for(
                      sc_steps_to_emit,
                      cfg,
                      conversation_id,
                      invocation_id=p_inv_sc,
                      trace_id=p_trace_sc,
                      parent_span_id=p_span_sc,
                      emitted_steps=emitted_steps,
                      emitted_planner_steps=emitted_planner_steps,
                      pending_user_input_hashes=pending_hook_user_hashes,
                      transcript_emitted_user_hashes=transcript_emitted_user_hashes,
                      step_tool_meta=step_tool_meta,
                      pending_planner_tool_names=pending_planner_tool_names,
                      planner_call_indices=sc_indices,
                      planner_call_inferred=sc_inferred,
                      emitted_planner_meta=sc_meta,
                      hook_context=payload,
                  )
                  if sc_steps_to_emit
                  else []
              )
              sc_indexed_meta = [
                  m
                  for m in sc_meta
                  if isinstance(m.get("step_index"), int)
                  and not isinstance(m.get("step_index"), bool)
              ]
              sc_comp_meta = [
                  (
                      m
                      if isinstance(m.get("step_index"), int)
                      and not isinstance(m.get("step_index"), bool)
                      else {**m, "call_index": None}
                  )
                  for m in sc_meta
              ]
              if sc_rows and sc_indexed_meta:
                _record_emitted_planner_calls(
                    sc_rows,
                    emitted_planner_call_indices,
                    emitted_planner_step_calls,
                    emitted_planner_meta=sc_indexed_meta,
                )
              sc_exec_fp = (
                  str(last_stopped.get("x") or "")
                  if bool(last_stopped.get("has_x"))
                  else ""
              )
              _record_completed_turn_calls(
                  sc_steps_to_emit,
                  sc_comp_meta,
                  last_turn_completed_calls,
                  privacy_mode=cfg.privacy_mode,
                  sanitize_mod=state_mod.sanitize_mod,
                  fallback_model=model_name,
                  execution_id=exec_id_str or str(st.get("turn_execution_id") or ""),
                  execution_fp=sc_exec_fp,
                  invocation_id=p_inv_sc,
                  user_hash=str(
                      last_stopped.get("uh") or st.get("turn_user_hash") or ""
                  ),
                  user_hash_fn=transcript_mod.user_input_hash,
                  step_records=(
                      emitted_planner_step_records
                      if str(st.get("invocation_id") or "") == p_inv_sc
                      else None
                  ),
              )
              _record_completed_exec_calls(
                  completed_exec_calls,
                  p_inv_sc,
                  exec_id_str or str(st.get("turn_execution_id") or ""),
                  sc_indexed_meta,
              )
              rows.extend(sc_rows)
              emitted_pretailed_late = True
              is_stopped_turn_retry = True
              matched_consumed_transcript_retry = True
              if last_stopped.get("empty_tx") or sc_indexed_meta:
                lst_upd_sc = dict(last_stopped)
                lst_upd_sc["empty_tx"] = False
                if sc_indexed_meta:
                  _update_last_stopped_et_ec(lst_upd_sc, sc_meta, rewound=True)
                st["last_stopped_turn"] = lst_upd_sc
              st["transcript_path"] = pre_tail_path
              st["transcript_path_hash"] = pre_tail_path_hash
              st["transcript_offset"] = pre_tail_offset
              st["transcript_inode"] = pre_tail_inode
              st["transcript_prefix_digest"] = pre_tail_digest
              st["prior_transcript_offsets"] = dict(pre_tail_prior_offsets)
              st.pop("_active_cursor_reset", None)
          # Once live, the same report again of a dry run's hook row of the
          # stopped turn, with no prompt or call since, is of that turn: the
          # dry run holds, and it keeps no entry.
          if (
              not is_stopped_turn_retry
              and not matched_stopped_empty_tx
              and not has_turn_discriminator
              and not has_unemitted_tx_steps
              and not stop_tx_rotated
              and not exec_num_contradicts
              and not cfg.dry_run
              and isinstance(matched_same_turn_fb, Mapping)
              and matched_same_turn_fb.get("f") == fb_fp
              and _telemetry_compatible(matched_same_turn_fb, cur_telemetry)
              and _guarded(
                  lambda: _row_mod("llm_links").is_replay(
                      st, hook_report, str(matched_same_turn_fb.get("e") or ""),
                      privacy_mode=cfg.privacy_mode,
                  ),
                  False,
              )
          ):
            is_stopped_turn_retry = True
            hook_report = None
      elif not is_delayed_prior_retry:
        turn_exec_id = str(st.get("turn_execution_id") or "")
        cur_baseline = int(st.get("pre_inv_step_baseline") or 0)
        active_tx_rotated = (
            pre_peek_rotated
            if pretailed_post_steps is not None
            else _incoming_transcript_rotated(
                st,
                transcript_path,
                state_mod=state_mod,
                privacy_mode=cfg.privacy_mode,
            )
        )
        raw_active_user = payload.get("lastUserInput")
        raw_active_user_hash = (
            transcript_mod.user_input_hash(raw_active_user)
            if isinstance(raw_active_user, str) and raw_active_user.strip()
            else ""
        )
        turn_user_hash_cur = str(st.get("turn_user_hash") or "")
        stale_rot_prompt = bool(
            active_tx_rotated
            and raw_active_user_hash
            and turn_user_hash_cur
            and raw_active_user_hash != turn_user_hash_cur
        )
        same_active_exec_rotated = (
            active_tx_rotated
            and bool(exec_id_str)
            and bool(turn_exec_id)
            and exec_id_str == turn_exec_id
        )
        if is_stale_prior_tx or stale_rot_prompt:
          if pre_peek_saved is not None:
            (
                st["transcript_path"],
                st["transcript_path_hash"],
                st["transcript_offset"],
                st["transcript_inode"],
                st["transcript_prefix_digest"],
            ) = pre_peek_saved
            if pre_peek_prior_offsets is not None:
              st["prior_transcript_offsets"] = dict(pre_peek_prior_offsets)
            st.pop("_active_cursor_reset", None)
          pretailed_post_steps = None
          pre_peek_saved = None
          pre_peek_prior_offsets = None
          pre_peek_rotated = False
          matched_same_turn_fb = None
          matched_consumed_transcript_retry = True
          is_stopped_turn_retry = True
        elif active_tx_rotated and turn_user_hash_cur:
          if pretailed_post_steps is None:
            pre_tail_path_chk = str(st.get("transcript_path") or "")
            pre_tail_hash_chk = str(st.get("transcript_path_hash") or "")
            pre_tail_off_chk = int(st.get("transcript_offset") or 0)
            pre_tail_ino_chk = int(st.get("transcript_inode") or 0)
            pre_tail_dig_chk = str(st.get("transcript_prefix_digest") or "")
            pre_tail_poff_chk = dict(st.get("prior_transcript_offsets") or {})
            pretailed_post_steps = _tail(
                st,
                transcript_path,
                cfg.state_dir,
                state_mod=state_mod,
                transcript_mod=transcript_mod,
                privacy_mode=cfg.privacy_mode,
                env=env_map,
            )
            b_rot_chk = _transcript_cursor_rotated(
                pre_tail_path_chk,
                pre_tail_hash_chk,
                pre_tail_off_chk,
                pre_tail_ino_chk,
                st,
            )
            pre_peek_saved = (
                pre_tail_path_chk,
                pre_tail_hash_chk,
                pre_tail_off_chk,
                pre_tail_ino_chk,
                pre_tail_dig_chk,
            )
            pre_peek_prior_offsets = pre_tail_poff_chk
            pre_peek_rotated = b_rot_chk
          else:
            b_rot_chk = pre_peek_rotated
          eff_emitted_chk = set() if b_rot_chk else emitted_steps
          stale_prior_off_retry = False
          if (
              b_rot_chk
              and not pretailed_post_steps
              and transcript_path
              and state_mod.path_hash(transcript_path)
              in (pre_peek_prior_offsets or {})
          ):
            rot_full_chk, rot_out_chk = _content_sigs(
                model_output,
                model_thinking,
                privacy_mode=cfg.privacy_mode,
                sanitize_mod=state_mod.sanitize_mod,
            )
            rot_pm_chk = payload.get("modelName")
            rot_tel_chk = _extract_call_telemetry(
                payload,
                fallback_model=rot_pm_chk if isinstance(rot_pm_chk, str) else "",
            )
            stale_prior_off_retry = _matches_prior_completed_call(
                last_turn_completed_calls,
                cur_inv_id=inv_id,
                exec_fp=exec_fp,
                eff_call_idx=eff_call_idx,
                model_output=model_output,
                model_thinking=model_thinking,
                cur_full_sig=rot_full_chk,
                cur_out_sig=rot_out_chk,
                cur_telemetry=rot_tel_chk,
                privacy_mode=cfg.privacy_mode,
                require_prior_inv=True,
                fb_step_idx=fb_step_idx if has_fb_step_idx else None,
                active_user_hash=raw_active_user_hash,
                raw_active_user_hash=raw_active_user_hash,
            )
          if b_rot_chk and (
              stale_prior_off_retry
              or _is_stale_rotated_steps(
                  pretailed_post_steps,
                  emitted_steps=eff_emitted_chk,
                  turn_user_hash=turn_user_hash_cur,
                  transcript_mod=transcript_mod,
              )
          ):
            if pre_peek_saved is not None:
              (
                  st["transcript_path"],
                  st["transcript_path_hash"],
                  st["transcript_offset"],
                  st["transcript_inode"],
                  st["transcript_prefix_digest"],
              ) = pre_peek_saved
              if pre_peek_prior_offsets is not None:
                st["prior_transcript_offsets"] = dict(pre_peek_prior_offsets)
              st.pop("_active_cursor_reset", None)
            pretailed_post_steps = None
            pre_peek_saved = None
            pre_peek_prior_offsets = None
            pre_peek_rotated = False
            matched_same_turn_fb = None
            matched_consumed_transcript_retry = True
            is_stopped_turn_retry = True
        if is_stopped_turn_retry:
          pass
        elif (
            not active_tx_rotated
            and not same_active_exec_rotated
            and has_fb_step_idx
            and fb_step_idx in emitted_planner_steps
            and fb_step_idx < cur_baseline
        ):
          is_stopped_turn_retry = True
        elif (
            not same_active_exec_rotated
            and bool(exec_id_str)
            and (
                _has_completed_exec_call(
                    completed_exec_calls,
                    conversation_id,
                    exec_id_str,
                    eff_call_idx,
                    allow_any_call_when_none=True,
                )
                or has_prior_exec_record
            )
        ):
          if turn_exec_id:
            if exec_id_str != turn_exec_id:
              is_stopped_turn_retry = True
          else:
            # Turn's PreInvocation omitted executionId: only treat as a delayed
            # prior-turn retry when step bounds or prior-turn content+exec
            # signature confirm it is Turn 1's call rather than a fresh Turn 2
            # reusing the same executionId without an unemitted Turn 2
            # PLANNER_RESPONSE in the transcript.
            if (
                not active_tx_rotated
                and has_fb_step_idx
                and cur_baseline > 0
                and fb_step_idx < cur_baseline
            ):
              is_stopped_turn_retry = True
            elif not (
                not active_tx_rotated
                and has_fb_step_idx
                and fb_step_idx >= cur_baseline
            ):
              if pretailed_post_steps is None:
                pre_tail_path_b = str(st.get("transcript_path") or "")
                pre_tail_path_hash_b = str(st.get("transcript_path_hash") or "")
                pre_tail_offset_b = int(st.get("transcript_offset") or 0)
                pre_tail_inode_b = int(st.get("transcript_inode") or 0)
                pre_tail_digest_b = str(st.get("transcript_prefix_digest") or "")
                pre_tail_poff_b = dict(st.get("prior_transcript_offsets") or {})
                pretailed_post_steps = _tail(
                    st,
                    transcript_path,
                    cfg.state_dir,
                    state_mod=state_mod,
                    transcript_mod=transcript_mod,
                    privacy_mode=cfg.privacy_mode,
                    env=env_map,
                )
                b_rotated = _transcript_cursor_rotated(
                    pre_tail_path_b,
                    pre_tail_path_hash_b,
                    pre_tail_offset_b,
                    pre_tail_inode_b,
                    st,
                )
                if b_rotated and pre_peek_saved is None:
                  pre_peek_saved = (
                      pre_tail_path_b,
                      pre_tail_path_hash_b,
                      pre_tail_offset_b,
                      pre_tail_inode_b,
                      pre_tail_digest_b,
                  )
                  pre_peek_prior_offsets = pre_tail_poff_b
              else:
                if pre_peek_saved is not None:
                  (
                      pre_tail_path_b,
                      pre_tail_path_hash_b,
                      pre_tail_offset_b,
                      pre_tail_inode_b,
                      pre_tail_digest_b,
                  ) = pre_peek_saved
                  pre_tail_poff_b = (
                      dict(pre_peek_prior_offsets)
                      if pre_peek_prior_offsets is not None
                      else dict(st.get("prior_transcript_offsets") or {})
                  )
                else:
                  pre_tail_path_b = str(st.get("transcript_path") or "")
                  pre_tail_path_hash_b = str(st.get("transcript_path_hash") or "")
                  pre_tail_offset_b = int(st.get("transcript_offset") or 0)
                  pre_tail_inode_b = int(st.get("transcript_inode") or 0)
                  pre_tail_digest_b = str(st.get("transcript_prefix_digest") or "")
                  pre_tail_poff_b = dict(st.get("prior_transcript_offsets") or {})
                b_rotated = pre_peek_rotated
              eff_emitted_b = set() if b_rotated else emitted_steps
              eff_base_b = 0 if b_rotated else cur_baseline
              cur_full_a, cur_out_a = _content_sigs(
                  model_output,
                  model_thinking,
                  privacy_mode=cfg.privacy_mode,
                  sanitize_mod=state_mod.sanitize_mod,
              )
              raw_pm_a = payload.get("modelName")
              cur_tel_a = _extract_call_telemetry(
                  payload,
                  fallback_model=raw_pm_a if isinstance(raw_pm_a, str) else "",
              )
              active_new_user_indices = [
                  s.get("step_index")
                  for s in (pretailed_post_steps or [])
                  if _is_unemitted_user_input(s, eff_emitted_b)
                  and isinstance(s.get("step_index"), int)
                  and not isinstance(s.get("step_index"), bool)
              ]
              min_active_planner_idx = max(
                  eff_base_b,
                  (max(active_new_user_indices) + 1)
                  if active_new_user_indices
                  else 0,
              )
              has_active_planner_match = _has_unemitted_planner_response_match(
                  pretailed_post_steps,
                  emitted_steps=eff_emitted_b,
                  min_step_idx=min_active_planner_idx,
                  model_output=model_output,
                  model_thinking=model_thinking,
                  cur_full_sig=cur_full_a,
                  cur_out_sig=cur_out_a,
                  cur_telemetry=cur_tel_a,
                  fallback_model=model_name,
                  privacy_mode=cfg.privacy_mode,
                  sanitize_mod=state_mod.sanitize_mod,
                  has_fb_step_idx=has_fb_step_idx,
                  fb_step_idx=fb_step_idx if has_fb_step_idx else None,
              )
              raw_active_init = payload.get("initialNumSteps")
              active_init_steps = (
                  raw_active_init
                  if (
                      isinstance(raw_active_init, int)
                      and not isinstance(raw_active_init, bool)
                      and raw_active_init >= 0
                  )
                  else None
              )
              lst_active = st.get("last_stopped_turn")
              lst_uh_active = (
                  str(lst_active.get("uh") or "")
                  if isinstance(lst_active, Mapping)
                  else ""
              )
              raw_active_user = payload.get("lastUserInput")
              raw_active_user_hash = (
                  transcript_mod.user_input_hash(raw_active_user)
                  if isinstance(raw_active_user, str) and raw_active_user.strip()
                  else ""
              )
              pre_rotated_same_tx = bool(
                  st.get("turn_transcript_rotated")
                  and not active_tx_rotated
                  and not b_rotated
              )
              is_rotated_active = bool(
                  b_rotated or active_tx_rotated or pre_rotated_same_tx
              )
              rotated_tx_uh = ""
              if (
                  is_rotated_active
                  and not raw_active_user_hash
                  and not st.get("turn_user_hash")
              ):
                for u_step in (pretailed_post_steps or ()):
                  if _is_unemitted_user_input(u_step, eff_emitted_b):
                    u_txt = u_step.get("content")
                    if isinstance(u_txt, str) and u_txt.strip():
                      rotated_tx_uh = transcript_mod.user_input_hash(u_txt)
                      break
              active_user_hash = raw_active_user_hash or (
                  str(st.get("turn_user_hash") or "") or rotated_tx_uh
                  if is_rotated_active
                  else ""
              )
              has_rotated_turn2_evidence = bool(
                  st.get("turn_user_hash")
                  or pre_rotated_same_tx
                  or (0 in active_new_user_indices)
              )
              meta_active_retry_match = False
              if (
                  not has_active_planner_match
                  and cfg.privacy_mode == "metadata_only"
                  and not is_rotated_active
                  and bool(exec_fp)
                  and not any(
                      cur_tel_a.get(uk) is not None
                      for uk in ("in", "out", "th", "ca")
                  )
              ):
                active_post_en = _safe_nonneg_int(payload.get("executionNum"), 0)
                lst_en_active = (
                    _safe_nonneg_int(lst_active.get("en"), 0)
                    if isinstance(lst_active, Mapping)
                    else 0
                )
                active_en_contradicts = bool(
                    active_post_en > 0
                    and lst_en_active > 0
                    and active_post_en != lst_en_active
                )
                if not active_en_contradicts:
                  candidate_ps: set[int] = set()
                  for comp in last_turn_completed_calls:
                    comp_i = str(comp.get("i") or "")
                    if not comp_i or comp_i == inv_id:
                      continue
                    if str(comp.get("x") or "") != exec_fp:
                      continue
                    if eff_call_idx is not None and comp.get("c") not in (
                        None,
                        -1,
                        eff_call_idx,
                    ):
                      continue
                    comp_p = comp.get("p")
                    if (
                        not isinstance(comp_p, int)
                        or isinstance(comp_p, bool)
                        or comp_p < 0
                    ):
                      continue
                    if has_fb_step_idx and fb_step_idx != comp_p:
                      continue
                    if active_init_steps is not None and active_init_steps > comp_p:
                      continue
                    if (
                        active_init_steps is not None
                        and eff_base_b > 0
                        and active_init_steps >= eff_base_b
                    ):
                      continue
                    comp_uh = str(comp.get("uh") or lst_uh_active or "")
                    if (
                        raw_active_user_hash
                        and comp_uh
                        and raw_active_user_hash != comp_uh
                    ):
                      continue
                    if any(
                        comp.get(uk) is not None
                        for uk in ("in", "out", "th", "ca")
                    ):
                      continue
                    if not _telemetry_compatible(comp, cur_tel_a):
                      continue
                    if not (
                        str(comp.get("f") or "") == cur_full_a
                        or (not model_thinking and comp.get("o") == cur_out_a)
                    ):
                      continue
                    candidate_ps.add(comp_p)
                  if candidate_ps:
                    matched_ps = _matches_consumed_transcript_step_in_memory(
                        transcript_path,
                        pre_tail_offset_b,
                        candidate_ps,
                        model_output=model_output,
                        model_thinking=model_thinking,
                        cur_telemetry=cur_tel_a,
                        fallback_model=model_name,
                        sanitize_mod=state_mod.sanitize_mod,
                        transcript_mod=transcript_mod,
                    )
                    if matched_ps:
                      meta_active_retry_match = True
              if not has_active_planner_match and (
                  _matches_prior_completed_call(
                      last_turn_completed_calls,
                      cur_inv_id=inv_id,
                      exec_fp=exec_fp,
                      eff_call_idx=eff_call_idx,
                      model_output=model_output,
                      model_thinking=model_thinking,
                      cur_full_sig=cur_full_a,
                      cur_out_sig=cur_out_a,
                      cur_telemetry=cur_tel_a,
                      privacy_mode=cfg.privacy_mode,
                      require_prior_inv=True,
                      fb_step_idx=fb_step_idx if has_fb_step_idx else None,
                      ex_init_steps=active_init_steps,
                      block_rotated_zero_init=bool(
                          is_rotated_active
                          and active_init_steps == 0
                          and has_rotated_turn2_evidence
                      ),
                      active_user_hash=active_user_hash,
                      raw_active_user_hash=raw_active_user_hash,
                      fallback_user_hash=lst_uh_active,
                      allow_empty_wildcard=False,
                  )
                  or meta_active_retry_match
              ):
                is_stopped_turn_retry = True
                if b_rotated or (
                    pretailed_post_steps
                    and any(
                        str(s.get("type") or "").upper() != "CHECKPOINT"
                        for s in pretailed_post_steps
                    )
                ):
                  st["transcript_path"] = pre_tail_path_b
                  st["transcript_path_hash"] = pre_tail_path_hash_b
                  st["transcript_offset"] = pre_tail_offset_b
                  st["transcript_inode"] = pre_tail_inode_b
                  st["transcript_prefix_digest"] = pre_tail_digest_b
                  st["prior_transcript_offsets"] = dict(pre_tail_poff_b)
                  st.pop("_active_cursor_reset", None)
              elif b_rotated:
                pre_peek_rotated = True
        if (
            is_stopped_turn_retry
            and pre_peek_saved is not None
            and (
                pre_peek_rotated
                or (
                    pretailed_post_steps
                    and any(
                        str(s.get("type") or "").upper() != "CHECKPOINT"
                        for s in pretailed_post_steps
                    )
                )
            )
        ):
          (
              st["transcript_path"],
              st["transcript_path_hash"],
              st["transcript_offset"],
              st["transcript_inode"],
              st["transcript_prefix_digest"],
          ) = pre_peek_saved
          if pre_peek_prior_offsets is not None:
            st["prior_transcript_offsets"] = dict(pre_peek_prior_offsets)
          st.pop("_active_cursor_reset", None)

      if is_delayed_prior_retry:
        if not (bool(matched_prior_turn_fb.get("dr")) and not cfg.dry_run) and not redelivered():
          # The report is of that earlier turn, and so is the entry it keeps.
          if hook_report:
            hook_report["inv"] = str(matched_prior_turn_fb["i"])
          content_obj = {
              "content": model_output,
              "content_bytes": len(model_output.encode("utf-8", errors="replace")),
          }
          if model_thinking:
            content_obj["thinking"] = model_thinking
            content_obj["thinking_bytes"] = len(
                model_thinking.encode("utf-8", errors="replace")
            )
          attrs: dict[str, Any] = {
              "source": "hook",
              "transcript_pending": True,
              **extra_1p,
          }
          if model_name:
            attrs["model"] = model_name
          if has_fb_step_idx:
            attrs["step_index"] = fb_step_idx
          if eff_call_idx is not None:
            attrs["call_index"] = eff_call_idx
          rows.append(
              schema_mod.make_row(
                  **hook_kw,
                  session_id=conversation_id,
                  invocation_id=str(matched_prior_turn_fb["i"]),
                  trace_id=str(matched_prior_turn_fb["t"]),
                  span_id=uuid.uuid4().hex[:16],
                  parent_span_id=str(matched_prior_turn_fb["s"]),
                  content=content_obj,
                  attributes=attrs,
                  event_id=str(matched_prior_turn_fb["e"]),
                  cfg=cfg,
              )
          )
        else:
          # A report that came again, or that the dry run holds, keeps no entry.
          hook_report = None
      elif is_stopped_turn_retry:
        # As before, a report that matches a hook row of the turn repeats it.
        # After Stop, a retry of a call with a row of another outcome in the
        # turn is a row of its own there, kept in the state as such rows are.
        # The dry run of its turn holds, also after a SessionStart ends it.
        # A report at a planner step that the hook already wrote is not: that
        # step is the row of its call, which can be of an earlier turn.
        retry_fb = matched_same_turn_fb or {}
        retry_id = str(retry_fb["e"]) if retry_fb else (
            fallback_id()
            if retried_fb
            and is_stopped_state
            and not (has_fb_step_idx and fb_step_idx in emitted_planner_steps)
            else ""
        )
        lst_dr = isinstance(last_stopped, Mapping) and (
            last_stopped.get("i") == inv_id and bool(last_stopped.get("dr")))
        retry_dr = bool(retry_fb.get("dr") or retried_fb.get("dr") or lst_dr)
        report_held = retry_dr
        if (
            not matched_consumed_transcript_retry
            and retry_id
            and eff_call_idx not in emitted_planner_call_indices
            and (model_output or model_thinking)
            and not redelivered()
        ):
          if not retry_fb:
            keep_row(retry_id, retry_dr or cfg.dry_run, str(
                retried_fb.get("uh") or lst_uh or raw_post_user_hash))
          content_obj = {
              "content": model_output,
              "content_bytes": len(model_output.encode("utf-8", errors="replace")),
          }
          if model_thinking:
            content_obj["thinking"] = model_thinking
            content_obj["thinking_bytes"] = len(
                model_thinking.encode("utf-8", errors="replace")
            )
          attrs = {
              "source": "hook",
              "transcript_pending": True,
              **extra_1p,
          }
          if model_name:
            attrs["model"] = model_name
          if has_fb_step_idx:
            attrs["step_index"] = fb_step_idx
          if eff_call_idx is not None:
            attrs["call_index"] = eff_call_idx
          if not (retry_dr and not cfg.dry_run):
            rows.append(
                schema_mod.make_row(
                    **hook_kw,
                    session_id=conversation_id,
                    invocation_id=inv_id,
                    trace_id=trace_id,
                    span_id=uuid.uuid4().hex[:16],
                    parent_span_id=inv_span,
                    content=content_obj,
                    attributes=attrs,
                    event_id=retry_id,
                    cfg=cfg,
                )
            )
        elif not is_stopped_state or (
            exec_fp and exec_fp != lst_x and (lst_x or has_prior_exec_record)
        ):
          # A retry that writes no row while a later turn runs keeps no entry:
          # it would be one of that turn. After Stop, it keeps one, so that the
          # report is known when it comes again. But one that names another
          # execution than the stopped turn, or one of an earlier turn, keeps
          # none: it is not of that turn.
          hook_report = None
      elif matched_stopped_empty_tx and isinstance(last_stopped, Mapping):
        inv_id = str(last_stopped["i"])
        if hook_report:
          hook_report["inv"] = inv_id
        report_held = bool(last_stopped.get("dr"))
        trace_id = str(last_stopped["t"])
        inv_span = str(last_stopped["s"])
        if (model_output or model_thinking) and not redelivered():
          content_obj = {
              "content": model_output,
              "content_bytes": len(model_output.encode("utf-8", errors="replace")),
          }
          if model_thinking:
            content_obj["thinking"] = model_thinking
            content_obj["thinking_bytes"] = len(
                model_thinking.encode("utf-8", errors="replace")
            )
          attrs = {
              "source": "hook",
              "transcript_pending": True,
              **extra_1p,
          }
          if model_name:
            attrs["model"] = model_name
          if has_fb_step_idx:
            attrs["step_index"] = fb_step_idx
          if eff_call_idx is not None:
            attrs["call_index"] = eff_call_idx
          lst_mutable = dict(last_stopped)
          raw_pm_att = payload.get("modelName")
          attach_tel = _extract_call_telemetry(
              payload,
              fallback_model=raw_pm_att if isinstance(raw_pm_att, str) else model_name,
          )
          matched_dry_run_fb = bool(lst_mutable.get("dr"))
          new_eid = ""
          if matched_same_turn_fb is not None:
            attach_event_id = str(matched_same_turn_fb["e"])
            matched_dry_run_fb = bool(
                matched_same_turn_fb.get("dr") or lst_mutable.get("dr")
            )
          elif model_call_num is not None:
            attach_event_id = new_eid = fallback_id()
            matched_dry_run_fb = bool(cfg.dry_run or matched_dry_run_fb)
          else:
            unidx_sig, unidx_out_sig = _content_sigs(
                model_output,
                model_thinking,
                privacy_mode=cfg.privacy_mode,
                sanitize_mod=state_mod.sanitize_mod,
            )
            unidx_bytes = len(model_output.encode("utf-8", errors="replace")) + len(
                model_thinking.encode("utf-8", errors="replace")
            )
            unindexed_fbs = list(lst_mutable.get("unindexed_fbs") or [])
            matched_unidx_eid = ""
            for u_entry in reversed(unindexed_fbs):
              if not isinstance(u_entry, Mapping):
                continue
              u_p = u_entry.get("p")
              has_u_p = (
                  isinstance(u_p, int)
                  and not isinstance(u_p, bool)
                  and u_p >= 0
              )
              if has_fb_step_idx != has_u_p or (
                  has_fb_step_idx and u_p != fb_step_idx
              ):
                continue
              if not (_telemetry_compatible(u_entry, attach_tel) and same_er(u_entry)):
                continue
              u_rh = str(u_entry.get("rh") or "")
              u_rb = int(u_entry.get("rb") or 0)
              u_is_bytes = (
                  cfg.privacy_mode == "metadata_only"
                  or u_rh.startswith("bytes:")
              )
              u_has_usage = any(
                  u_entry.get(uk) is not None
                  and attach_tel.get(uk) is not None
                  and u_entry.get(uk) == attach_tel.get(uk)
                  for uk in ("in", "out", "th", "ca")
              )
              if (
                  not u_is_bytes
                  or u_has_usage
                  or (has_fb_step_idx and has_u_p and u_p == fb_step_idx)
              ) and (
                  (bool(u_rh) and u_rh == unidx_sig)
                  or (
                      (
                          not u_rh
                          or (
                              cfg.privacy_mode == "metadata_only"
                              and not u_rh.startswith("bytes:")
                          )
                      )
                      and u_rb > 0
                      and u_rb == unidx_bytes
                  )
              ):
                matched_unidx_eid = str(u_entry.get("e") or "")
                matched_dry_run_fb = bool(
                    u_entry.get("dr") or lst_mutable.get("dr")
                )
                break
            has_indexed_fb_for_inv = (
                lst_mutable.get("c") is not None
                or any(fb.get("i") == inv_id for fb in recent_fallbacks)
            )
            if not matched_unidx_eid and has_indexed_fb_for_inv:
              for fb in reversed(recent_fallbacks):
                if fb.get("i") != inv_id:
                  continue
                fb_x = str(fb.get("x") or "")
                if exec_fp and fb_x and exec_fp != fb_x:
                  continue
                fb_p = fb.get("p")
                has_fb_p = (
                    isinstance(fb_p, int)
                    and not isinstance(fb_p, bool)
                    and fb_p >= 0
                )
                if has_fb_step_idx and has_fb_p and fb_p != fb_step_idx:
                  continue
                if not (_telemetry_compatible(fb, attach_tel) and same_er(fb)):
                  continue
                if (
                    cfg.privacy_mode != "metadata_only"
                    and not model_thinking
                    and bool(unidx_out_sig)
                    and fb.get("o") == unidx_out_sig
                ):
                  matched_unidx_eid = str(fb.get("e") or "")
                  matched_dry_run_fb = bool(
                      fb.get("dr") or lst_mutable.get("dr")
                  )
                  break
            if (
                not matched_unidx_eid
                and not unindexed_fbs
                and not has_indexed_fb_for_inv
                and lst_mutable.get("emitted_fb")
                and lst_mutable.get("fb_event_id")
            ):
              prior_rh = str(lst_mutable.get("rh") or "")
              prior_rb = int(lst_mutable.get("rb") or 0)
              prior_is_bytes = (
                  cfg.privacy_mode == "metadata_only"
                  or prior_rh.startswith("bytes:")
              )
              prior_usage_ok = (not prior_is_bytes) or any(
                  attach_tel.get(uk) is not None
                  and attach_tel.get(uk) == lst_mutable.get(uk)
                  for uk in ("in", "out", "th", "ca")
              )
              if prior_usage_ok and same_er(lst_mutable) and (
                  (bool(prior_rh) and prior_rh == unidx_sig)
                  or (
                      (
                          not prior_rh
                          or (
                              cfg.privacy_mode == "metadata_only"
                              and not prior_rh.startswith("bytes:")
                          )
                      )
                      and prior_rb > 0
                      and prior_rb == unidx_bytes
                  )
              ):
                matched_unidx_eid = str(lst_mutable["fb_event_id"])
            if matched_unidx_eid:
              attach_event_id = matched_unidx_eid
            else:
              fallback_seq = int(st.get("fallback_seq") or 0) + 1
              st["fallback_seq"] = fallback_seq
              post_stop_step_key = (
                  f"{inv_id}:post-stop:s-{fb_step_idx}:seq-{fallback_seq}"
                  if has_fb_step_idx
                  else f"{inv_id}:post-stop:seq-{fallback_seq}"
              )
              attach_event_id = schema_mod.deterministic_event_id(
                  conversation_id,
                  hook_kw["event_type"],
                  post_stop_step_key,
                  "hook_fallback",
              )
              new_unidx_entry: dict[str, Any] = {
                  "rh": unidx_sig,
                  "rb": unidx_bytes,
                  "e": attach_event_id,
                  **attach_tel,
                  **er_kw,
              }
              if has_fb_step_idx:
                new_unidx_entry["p"] = fb_step_idx
              is_dr_unidx = bool(cfg.dry_run or matched_dry_run_fb)
              if is_dr_unidx:
                new_unidx_entry["dr"] = True
              unindexed_fbs.append(new_unidx_entry)
              lst_mutable["unindexed_fbs"] = unindexed_fbs[-8:]
              matched_dry_run_fb = is_dr_unidx
          lst_mutable["emitted_fb"] = True
          lst_mutable["fb_event_id"] = attach_event_id
          lst_mutable.pop("er", None)
          lst_mutable.update(er_kw)
          if model_output or model_thinking:
            attach_full_sig_rec, _ = _content_sigs(
                model_output,
                model_thinking,
                privacy_mode=cfg.privacy_mode,
                sanitize_mod=state_mod.sanitize_mod,
            )
            attach_bytes_rec = len(model_output.encode("utf-8", errors="replace")) + len(
                model_thinking.encode("utf-8", errors="replace")
            )
            if not lst_mutable.get("rh") and attach_full_sig_rec:
              lst_mutable["rh"] = attach_full_sig_rec
            if not lst_mutable.get("rb") and attach_bytes_rec > 0:
              lst_mutable["rb"] = attach_bytes_rec
          if eff_call_idx is not None:
            if (
                eff_call_idx not in pending_llm_call_indices
                and eff_call_idx not in emitted_planner_call_indices
            ):
              pending_llm_call_indices.append(eff_call_idx)
            raw_att_init = payload.get("initialNumSteps")
            att_init_steps = (
                raw_att_init
                if (
                    isinstance(raw_att_init, int)
                    and not isinstance(raw_att_init, bool)
                    and raw_att_init >= 0
                )
                else None
            )
            if att_init_steps is not None:
              _record_llm_call_bound(
                  llm_call_bounds, eff_call_idx, min_step=att_init_steps
              )
            if has_fb_step_idx:
              _record_llm_call_bound(
                  llm_call_bounds, eff_call_idx, exact_step=fb_step_idx
              )
            if lst_mutable.get("c") is None:
              lst_mutable["c"] = eff_call_idx
          if exec_id_str and not lst_mutable.get("has_x"):
            lst_mutable["x"] = exec_fp
            lst_mutable["has_x"] = True
          st["last_stopped_turn"] = lst_mutable
          if exec_id_str:
            _record_completed_exec_calls(
                completed_exec_calls,
                inv_id,
                exec_id_str,
                [{
                    "call_index": eff_call_idx,
                    "step_index": fb_step_idx if has_fb_step_idx else None,
                }],
            )
          keep_row(new_eid, matched_dry_run_fb, str(
              lst_mutable.get("uh") or raw_post_user_hash))
          report_held = matched_dry_run_fb
          if not (matched_dry_run_fb and not cfg.dry_run):
            rows.append(
                schema_mod.make_row(
                    **hook_kw,
                    session_id=conversation_id,
                    invocation_id=inv_id,
                    trace_id=trace_id,
                    span_id=uuid.uuid4().hex[:16],
                    parent_span_id=inv_span,
                    content=content_obj,
                    attributes=attrs,
                    event_id=attach_event_id,
                    cfg=cfg,
                )
            )
      else:
        prev_current_call_index = st.get("current_call_index")
        attach_stopped_inv_id = (
            str(last_stopped.get("i") or "")
            if isinstance(last_stopped, Mapping)
            else ""
        )
        attach_stopped_exec_key = (
            f"{attach_stopped_inv_id}|{exec_id_str}:{eff_call_idx}"
            if (attach_stopped_inv_id and exec_id_str and eff_call_idx is not None)
            else ""
        )
        attach_stopped_uh = (
            str(last_stopped.get("uh") or "")
            if isinstance(last_stopped, Mapping)
            else ""
        )
        attach_stopped_prompt_ok = not raw_post_user_hash or (
            bool(attach_stopped_uh) and raw_post_user_hash == attach_stopped_uh
        )
        post_exec_num = _safe_nonneg_int(payload.get("executionNum"), 0)
        attach_stopped_en = (
            _safe_nonneg_int(last_stopped.get("en"), 0)
            if isinstance(last_stopped, Mapping)
            else 0
        )
        attach_exec_num_ok = not (
            post_exec_num > 0
            and attach_stopped_en > 0
            and post_exec_num != attach_stopped_en
        )
        # Reused-executionId post-Stop attach rule: when PreInvocation is
        # omitted after Stop, executionId matches last_stopped_turn,
        # lastUserInput is absent or unchanged, executionNum (if present on
        # both sides) matches, the transcript did not rotate, and no new
        # USER_INPUT step appeared in the transcript since Stop, an uncompleted
        # call (including invocationNum >= 1) attaches to last_stopped_turn
        # rather than allocating a phantom next invocation. Any of those
        # discriminators (distinct lastUserInput, distinct executionNum, a new
        # transcript USER_INPUT, or transcript rotation) opens a fresh turn.
        attach_has_conflicting_same_call_fb = bool(
            eff_call_idx is not None
            and matched_same_turn_fb is None
            and bool(attach_stopped_inv_id)
            and any(
                isinstance(r, Mapping)
                and str(r.get("i") or "") == attach_stopped_inv_id
                and r.get("c") == eff_call_idx
                for r in recent_fallbacks
            )
        )
        is_post_stop_attach_stopped_exec = bool(
            is_stopped_state
            and not stop_tx_rotated
            and not has_new_turn_user
            and isinstance(last_stopped, Mapping)
            and bool(attach_stopped_inv_id)
            and state_mod._is_hex_hash(str(last_stopped.get("t") or ""))
            and state_mod._is_hex_hash(str(last_stopped.get("s") or ""))
            and bool(exec_fp)
            and bool(last_stopped.get("has_x"))
            and str(last_stopped.get("x") or "") == exec_fp
            and attach_stopped_prompt_ok
            and attach_exec_num_ok
            and not attach_has_conflicting_same_call_fb
            and not (
                attach_stopped_exec_key
                and attach_stopped_exec_key in completed_exec_calls
            )
        )
        is_post_stop_missing_preinv = (
            is_stopped_state and not is_post_stop_attach_stopped_exec
        )
        if is_post_stop_attach_stopped_exec and isinstance(last_stopped, Mapping):
          inv_id = attach_stopped_inv_id
          if hook_report:
            hook_report["inv"] = inv_id
          trace_id = str(last_stopped["t"])
          inv_span = str(last_stopped["s"])
          exec_call_key = attach_stopped_exec_key
          prev_stopped_post_backlog = {}
          # A late report of a call of a dry run's turn: the dry run holds.
          report_held = bool(last_stopped.get("dr"))
        elif is_post_stop_missing_preinv:
          inv_num = _alloc_invocation_num(st)
          trace_id = uuid.uuid4().hex
          inv_id = f"{conversation_id}:inv-{inv_num}"
          if hook_report:
            hook_report["inv"] = inv_id
          inv_span = uuid.uuid4().hex[:16]
          st["invocation_num"] = inv_num
          st["trace_id"] = trace_id
          st["invocation_id"] = inv_id
          st["invocation_span_id"] = inv_span
          st["invocation_start_ms"] = now_ms
          st["turn_started_ms"] = 0
          st["fallback_seq"] = 0
          st["current_call_index"] = None
          if model_call_num is None:
            eff_call_idx = None
          pending_llm_call_indices.clear()
          llm_call_bounds.clear()
          emitted_planner_call_indices.clear()
          emitted_planner_step_calls.clear()
          emitted_planner_step_records.clear()
          stop_retry_replies.clear()
          stop_retry_destinations.clear()
          unhooked_tool_steps.clear()
          if stop_tx_rotated:
            emitted_steps.clear()
            emitted_tool_steps.clear()
            emitted_tool_spans.clear()
            reconciled_tool_spans.clear()
            emitted_tool_sigs.clear()
            unhooked_tool_steps.clear()
            emitted_planner_steps.clear()
            step_tool_meta.clear()
            step_tool_meta_queue.clear()
            planner_tool_calls.clear()
            used_planner_slots.clear()
            explicit_used_planner_slots.clear()
            pending_planner_tool_names.clear()
            st["pre_inv_step_baseline"] = 0
            _record_prior_transcript_path_hash(
                st, pre_tail_path_hash, str(st.get("transcript_path_hash") or "")
            )
          prior_completed_post_backlog = list(last_turn_completed_calls)
          last_turn_completed_calls[:] = [
              c for c in last_turn_completed_calls if c.get("x") and c.get("i")
          ]
          _snapshot_prior_turn_identity()
          prev_stopped_post_backlog = (
              dict(last_stopped)
              if isinstance(last_stopped, Mapping)
              else {}
          )
          st["turn_active"] = True
          st["turn_execution_id"] = exec_id_str[:128]
          st["turn_user_hash"] = raw_post_user_hash
          _archive_stopped_turn(st)
          st["last_stopped_turn"] = {}
          st["turn_had_post_inv"] = True
          st["turn_had_tx_planner"] = False
          st["turn_emitted_tx_count"] = 0
          st["turn_transcript_rotated"] = bool(stop_tx_rotated)
          matched_same_turn_fb = None
          has_same_turn_other_fb = False
          _clear_reply_text(st)
          exec_call_key = (
              f"{inv_id}|{exec_id_str}:{eff_call_idx}"
              if (exec_id_str and eff_call_idx is not None)
              else ""
          )
        else:
          prev_stopped_post_backlog = {}
          prior_completed_post_backlog = []
          st["turn_had_post_inv"] = True
        if model_call_num is not None and not is_post_stop_attach_stopped_exec:
          st["current_call_index"] = model_call_num
        post_usage = _extract_call_telemetry(payload)
        reported = _timed(
            lambda t: t.text_hashes(
                model_output,
                model_thinking,
                model_output_truncated
                or model_thinking_truncated
                # Output tokens without an output text, or thought tokens without
                # any text: a text was left out.
                or (not model_output.strip() and bool(post_usage.get("out")))
                or (
                    not (model_output.strip() or model_thinking.strip())
                    and bool(post_usage.get("th"))
                ),
                _reply_hash,
            )
        )
        # A tool that the report names can run before the reply's step is written.
        # A list of them that is cut or malformed does not tell how many there are,
        # and neither do two lists of different lengths.
        post_tools = [
            payload[key]
            for key in ("toolCalls", "tool_calls")
            if payload.get(key) is not None
        ]
        post_asks = (
            None
            if hook_trunc_set & {"toolcalls", "tool_calls"}
            or payload.get("toolCallsTruncated")
            or not all(
                isinstance(tools, list)
                and all(isinstance(tool, Mapping) for tool in tools)
                for tools in post_tools
            )
            or len({len(tools) for tools in post_tools}) > 1
            else max((len(tools) for tools in post_tools), default=0)
        )
        post_error = _guarded(
            lambda: _row_mod("llm_errors").whole_error(payload, cut="error" in hook_trunc_set),
            "",
        )
        # A report that comes again from an earlier turn is not the running call's.
        comes_again = redelivered()
        is_own_report = not comes_again and _timed(
            lambda t: t.call_reported(
                llm_timing,
                llm_named,
                now_ms,
                reported,
                # Without its outcome, an error can have come with a reply.
                failed=(report_er or 1) if payload.get("error") else 0,
                asks=post_asks,
                error=hook_report.get("ed") if hook_report and post_error else None,
            ),
            False,
        )
        if model_name and "model" not in llm_named and not comes_again:
          # The hook rows of the call name the model of an earlier one, and the
          # dedup view can give that model to its reply.
          _timed(lambda t: t.turn_ended(llm_timing))
        raw_post_init = payload.get("initialNumSteps")
        post_init_steps = (
            raw_post_init
            if (
                isinstance(raw_post_init, int)
                and not isinstance(raw_post_init, bool)
                and raw_post_init >= 0
            )
            else None
        )
        had_prev_call_bounds = bool(llm_call_bounds)
        if eff_call_idx is not None and post_init_steps is not None:
          _record_llm_call_bound(
              llm_call_bounds, eff_call_idx, min_step=post_init_steps
          )
        if eff_call_idx is not None and has_fb_step_idx:
          _record_llm_call_bound(
              llm_call_bounds, eff_call_idx, exact_step=fb_step_idx
          )
        active_pre_path = str(st.get("transcript_path") or "")
        active_pre_hash = str(st.get("transcript_path_hash") or "")
        active_pre_off = int(st.get("transcript_offset") or 0)
        active_pre_ino = int(st.get("transcript_inode") or 0)
        new_steps = (
            pretailed_post_steps
            if pretailed_post_steps is not None
            else _tail(
                st,
                transcript_path,
                cfg.state_dir,
                state_mod=state_mod,
                transcript_mod=transcript_mod,
                privacy_mode=cfg.privacy_mode,
                env=env_map,
            )
        )
        read_post_steps = new_steps
        post_reconciled_meta: list[dict[str, int | None]] = []
        if (
            (pretailed_post_steps is not None and pre_peek_rotated)
            or (
                pretailed_post_steps is None
                and _transcript_cursor_rotated(
                    active_pre_path,
                    active_pre_hash,
                    active_pre_off,
                    active_pre_ino,
                    st,
                )
            )
        ):
          if bool(st.get("_active_cursor_reset")):
            emitted_steps.clear()
            emitted_tool_steps.clear()
            emitted_tool_spans.clear()
            reconciled_tool_spans.clear()
            emitted_tool_sigs.clear()
            unhooked_tool_steps.clear()
            emitted_planner_steps.clear()
            step_tool_meta.clear()
            step_tool_meta_queue.clear()
            planner_tool_calls.clear()
            used_planner_slots.clear()
            explicit_used_planner_slots.clear()
            pending_planner_tool_names.clear()
            st["pre_inv_step_baseline"] = 0
            st["turn_emitted_tx_count"] = 0
            post_reconciled_meta = _reconcile_active_cursor_reset_steps(
                new_steps, inv_id, active_call_num=eff_call_idx
            )
          else:
            _clear_per_file_step_tracking(inv_id)
            st["pre_inv_step_baseline"] = 0
          _record_prior_transcript_path_hash(
              st,
              pre_peek_saved[1]
              if (pretailed_post_steps is not None and pre_peek_saved is not None)
              else active_pre_hash,
              str(st.get("transcript_path_hash") or ""),
          )
          st["turn_transcript_rotated"] = True
        elif (
            is_stopped_state
            and not stop_tx_rotated
            and prev_stopped_post_backlog
            and new_steps
        ):
          post_cur_sig, post_out_sig_cur = _content_sigs(
              model_output,
              model_thinking,
              privacy_mode=cfg.privacy_mode,
              sanitize_mod=state_mod.sanitize_mod,
          )
          post_tel_cur = _extract_call_telemetry(
              payload,
              fallback_model=str(payload.get("modelName") or model_name or ""),
          )
          split_headless = bool(model_output) and not _has_unemitted_planner_response_match(
              new_steps,
              emitted_steps=emitted_steps,
              min_step_idx=None,
              model_output=model_output,
              model_thinking=model_thinking,
              cur_full_sig=post_cur_sig,
              cur_out_sig=post_out_sig_cur,
              cur_telemetry=post_tel_cur,
              fallback_model=model_name,
              privacy_mode=cfg.privacy_mode,
              sanitize_mod=state_mod.sanitize_mod,
          )
          new_steps, _ = _split_and_emit_undrained_prior_steps(
              new_steps,
              prev_stopped_post_backlog,
              cur_path_hash=str(st.get("transcript_path_hash") or ""),
              split_if_no_user=split_headless,
              allow_missing_tx=True,
              extra_completed_calls=prior_completed_post_backlog,
          )
        prior_emitted_floor = (
            (max(emitted_planner_steps) + 1) if emitted_planner_steps else 0
        )
        # A report that the dry run of its stopped turn holds keeps no reply,
        # so no later Stop answers with it.
        keeps_reply = not report_held
        if keeps_reply:
          _update_last_assistant_from_steps(
              st, new_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
          )

        baseline = max(
            int(st.get("pre_inv_step_baseline") or 0),
            post_init_steps or 0,
            prior_emitted_floor
            if (is_post_stop_missing_preinv or is_post_stop_attach_stopped_exec)
            else 0,
        )
        if is_post_stop_missing_preinv or is_post_stop_attach_stopped_exec:
          st["pre_inv_step_baseline"] = baseline
        prev_emitted_planner_steps = set(emitted_planner_steps)
        prev_emitted_planner_call_indices = set(emitted_planner_call_indices)
        prev_emitted_planner_step_calls = dict(emitted_planner_step_calls)
        emitted_rows: list[dict[str, Any]] = []
        post_planner_meta: list[dict[str, int | None]] = []
        # This takes all steps that were read, also those of an earlier turn.
        post_timed_calls = _follow_steps(
            _unfollowed(read_post_steps),
            reported=reported if is_own_report else {},
            error=post_error if is_own_report else "",
            no_reply_fields=is_own_report
            and payload.get("modelOutput") is None
            and payload.get("modelThinking") is None,
        )
        if new_steps:
          prev_emitted_before_post = set(emitted_steps)
          post_call_inferred: list[bool] = []
          post_call_indices = _planner_call_indices_for_steps(
              st,
              new_steps,
              pending_llm_call_indices,
              explicit_call_num=eff_call_idx,
              emitted_steps=emitted_steps,
              emitted_planner_call_indices=emitted_planner_call_indices,
              strict_ambiguous=True,
              inferred_out=post_call_inferred,
              explicit_call_output=model_output,
              explicit_call_thinking=model_thinking,
              explicit_call_model=model_name,
              min_explicit_step=baseline,
              explicit_call_output_truncated=model_output_truncated,
              explicit_call_thinking_truncated=model_thinking_truncated,
          )
          # The same report again in its turn is of the hook row of its first
          # delivery, which the step of its call names (llm_links).
          if (
              hook_report
              and matched_same_turn_fb is not None
              and matched_same_turn_fb.get("f") == fb_fp
          ):
            hook_report["e"] = str(matched_same_turn_fb.get("e") or "")
          emitted_rows = _rows_for(
              new_steps,
              cfg,
              conversation_id,
              invocation_id=inv_id,
              trace_id=trace_id,
              parent_span_id=inv_span,
              emitted_steps=emitted_steps,
              emitted_planner_steps=emitted_planner_steps,
              pending_user_input_hashes=pending_hook_user_hashes,
              transcript_emitted_user_hashes=transcript_emitted_user_hashes,
              step_tool_meta=step_tool_meta,
              pending_planner_tool_names=pending_planner_tool_names,
              planner_call_indices=post_call_indices,
              planner_call_inferred=post_call_inferred,
              emitted_planner_meta=post_planner_meta,
              hook_context=payload,
              timed=post_timed_calls,
          )
          _add_latencies(emitted_rows, post_timed_calls)
          _record_emitted_planner_calls(
              emitted_rows,
              emitted_planner_call_indices,
              emitted_planner_step_calls,
              emitted_planner_meta=post_planner_meta,
          )
          post_uh_val = str(
              st.get("turn_user_hash")
              or (attach_stopped_uh if is_post_stop_attach_stopped_exec else "")
              or raw_post_user_hash
              or ""
          )
          if (
              not is_post_stop_attach_stopped_exec
              and not st.get("turn_user_hash")
              and any(
                  r.get("event_type") == "USER_MESSAGE_RECEIVED"
                  for r in emitted_rows
              )
          ):
            for u_step in new_steps:
              if _is_unemitted_user_input(u_step, prev_emitted_before_post):
                u_txt = u_step.get("content")
                if isinstance(u_txt, str) and u_txt.strip():
                  post_uh_val = transcript_mod.user_input_hash(u_txt)
            if post_uh_val:
              st["turn_user_hash"] = post_uh_val
          _record_completed_turn_calls(
              new_steps,
              post_planner_meta,
              last_turn_completed_calls,
              privacy_mode=cfg.privacy_mode,
              sanitize_mod=state_mod.sanitize_mod,
              fallback_model=model_name,
              execution_id=exec_id_str or str(st.get("turn_execution_id") or ""),
              invocation_id=inv_id,
              user_hash=post_uh_val,
              user_hash_fn=transcript_mod.user_input_hash,
              step_records=(
                  emitted_planner_step_records
                  if str(st.get("invocation_id") or "") == inv_id
                  else None
              ),
          )
          _record_completed_exec_calls(
              completed_exec_calls,
              inv_id,
              exec_id_str or str(st.get("turn_execution_id") or ""),
              post_planner_meta,
          )
          if (
              not is_post_stop_attach_stopped_exec
              and any(not m.get("is_error") for m in post_planner_meta)
          ):
            st["turn_had_tx_planner"] = True
          if any(
              r.get("event_type") == "USER_MESSAGE_RECEIVED" for r in emitted_rows
          ):
            st["turn_awaiting_user_input"] = False
            awaiting_emitted_steps.clear()
          elif bool(st.get("turn_awaiting_user_input", False)):
            awaiting_emitted_steps.update(
                x for x in (emitted_steps - prev_emitted_before_post) if x >= 0
            )
          rows.extend(emitted_rows)

        post_combined_meta = _merge_planner_meta_in_transcript_order(
            post_reconciled_meta, post_planner_meta
        )
        if not is_post_stop_attach_stopped_exec and post_combined_meta:
          post_tx_cap = (
              (eff_call_idx + 1)
              if eff_call_idx is not None
              else _current_call_floor_cap(st)
          )
          st["turn_emitted_tx_count"] = _advance_turn_tx_floor(
              int(st.get("turn_emitted_tx_count") or 0),
              post_combined_meta,
              max_call_floor=post_tx_cap,
              err_call_floor=_err_call_floor_cap(inv_id),
          )

        saw_current_in_tail = False
        bounds_map_post = _extract_bounds_map(st)
        call_interval_post = (
            _call_step_interval(eff_call_idx, bounds_map_post)
            if (eff_call_idx is not None and bounds_map_post)
            else (None, None)
        )
        for meta in post_planner_meta:
          row_step_idx = meta.get("step_index")
          is_ge_baseline = row_step_idx is None or (
              isinstance(row_step_idx, int)
              and not isinstance(row_step_idx, bool)
              and row_step_idx >= baseline
          )
          if eff_call_idx is not None:
            meta_call_idx = meta.get("call_index")
            if meta_call_idx == eff_call_idx:
              saw_current_in_tail = True
              break
            if (
                meta.get("is_error")
                and meta_call_idx is None
                and is_ge_baseline
                and (
                    row_step_idx is None
                    or _step_in_interval(row_step_idx, call_interval_post)
                )
            ):
              saw_current_in_tail = True
              emitted_planner_call_indices.add(eff_call_idx)
              if (
                  isinstance(row_step_idx, int)
                  and not isinstance(row_step_idx, bool)
                  and row_step_idx >= 0
              ):
                emitted_planner_step_calls[str(row_step_idx)] = eff_call_idx
                rec_retro_err = emitted_planner_step_records.get(str(row_step_idx))
                if isinstance(rec_retro_err, dict):
                  rec_retro_err["c"] = eff_call_idx
              break
          else:
            if is_ge_baseline:
              saw_current_in_tail = True
              break

        if eff_call_idx is not None:
          saw_planner = saw_current_in_tail or (
              eff_call_idx in prev_emitted_planner_call_indices
          )
          is_legacy_untracked_state = (
              not bool(st.get("call_tracking_v2", False))
              and not prev_emitted_planner_call_indices
              and not prev_emitted_planner_step_calls
              and not pending_llm_call_indices
              and not had_prev_call_bounds
          )
          if not saw_planner and (
              not prev_turn_active
              or eff_call_idx == 0
              or is_legacy_untracked_state
          ):
            bounds_map = _extract_bounds_map(st)
            call_interval = (
                _call_step_interval(eff_call_idx, bounds_map)
                if bounds_map
                else (None, None)
            )
            legacy_higher_call = (
                is_legacy_untracked_state
                and prev_turn_active
                and eff_call_idx > 0
            )
            legacy_call_allowed = True
            if legacy_higher_call:
              max_emitted_any = max(emitted_steps) if emitted_steps else -1
              max_tracked_tool = max(
                  _tracked_tool_step_indices(
                      step_tool_meta, st.get("open_tool_spans", {})
                  ),
                  default=-1,
              )
              prev_call_valid = (
                  prev_current_call_index is None
                  or (
                      isinstance(prev_current_call_index, int)
                      and not isinstance(prev_current_call_index, bool)
                      and prev_current_call_index >= eff_call_idx
                  )
              )
              legacy_call_allowed = baseline > 0 and prev_call_valid
              legacy_prior_floor = (
                  baseline
                  if (
                      int(st.get("invocation_num") or 0) > 1
                      or int(st.get("max_invocation_num") or 0) > 1
                  )
                  else 0
              )
            unlabeled_candidates = (
                [
                    idx
                    for idx in sorted(prev_emitted_planner_steps)
                    if idx >= baseline
                    and str(idx) not in prev_emitted_planner_step_calls
                    and _step_in_interval(idx, call_interval)
                    and (
                        not legacy_higher_call
                        or (
                            idx >= max_emitted_any
                            and idx >= max_tracked_tool
                            and sum(
                                1
                                for p in prev_emitted_planner_steps
                                if legacy_prior_floor <= p < idx
                            )
                            >= eff_call_idx
                        )
                    )
                ]
                if legacy_call_allowed
                else []
            )
            if unlabeled_candidates:
              saw_planner = True
              emitted_planner_step_calls[str(unlabeled_candidates[0])] = eff_call_idx
              rec_retro_un = emitted_planner_step_records.get(
                  str(unlabeled_candidates[0])
              )
              if isinstance(rec_retro_un, dict):
                rec_retro_un["c"] = eff_call_idx
              emitted_planner_call_indices.add(eff_call_idx)
        else:
          saw_planner = saw_current_in_tail or any(
              idx >= baseline for idx in prev_emitted_planner_steps
          )

        if exec_call_key and exec_call_key in completed_exec_calls:
          saw_planner = True
        if saw_planner and exec_call_key and exec_call_key not in completed_exec_calls:
          completed_exec_calls.append(exec_call_key)

        # The reply of a report that comes again is not this turn's.
        if model_output and keeps_reply and not redelivered():
          state_mod.remember_reply_text(st, model_output, cfg.privacy_mode)

        if (
            not saw_planner
            and eff_call_idx is not None
            and (
                not pending_llm_call_indices
                or pending_llm_call_indices[-1] != eff_call_idx
            )
        ):
          pending_llm_call_indices.append(eff_call_idx)

        # Emit hook-only fallback ONLY if no transcript PLANNER_RESPONSE for this
        # invocation (>= pre_inv_step_baseline) has been emitted yet.
        if not saw_planner and (model_output or model_thinking):
          if model_output.strip() or model_thinking.strip():
            _record_llm_call_bound(
                llm_call_bounds, eff_call_idx, text_fallback=True
            )
        if not saw_planner and (model_output or model_thinking) and not redelivered():
          content_obj = {
              "content": model_output,
              "content_bytes": len(model_output.encode("utf-8", errors="replace")),
          }
          if model_thinking:
            content_obj["thinking"] = model_thinking
            content_obj["thinking_bytes"] = len(
                model_thinking.encode("utf-8", errors="replace")
            )
          attrs = {
              "source": "hook",
              "transcript_pending": True,
              **extra_1p,
          }
          if model_name:
            attrs["model"] = model_name
          if has_fb_step_idx:
            attrs["step_index"] = fb_step_idx
          if eff_call_idx is not None:
            attrs["call_index"] = eff_call_idx
          raw_pm_fb = payload.get("modelName")
          fb_tel = _extract_call_telemetry(
              payload,
              fallback_model=raw_pm_fb
              if isinstance(raw_pm_fb, str)
              else model_name,
          )
          fb_uh_val = str(
              st.get("turn_user_hash")
              or (attach_stopped_uh if is_post_stop_attach_stopped_exec else "")
              or raw_post_user_hash
              or ""
          )
          if model_call_num is not None:
            if matched_same_turn_fb is not None:
              fallback_event_id = str(matched_same_turn_fb["e"])
            else:
              fallback_event_id = fallback_id()
              fb_rec: dict[str, Any] = {
                  "c": model_call_num,
                  "i": inv_id,
                  "t": trace_id,
                  "s": inv_span,
                  "f": fb_fp,
                  "e": fallback_event_id,
                  **fb_tel,
                  **er_kw,
              }
              if cfg.dry_run or report_held:
                fb_rec["dr"] = True
              if exec_fp:
                fb_rec["x"] = exec_fp
              if has_fb_step_idx:
                fb_rec["p"] = fb_step_idx
              if fb_out_sig and cfg.privacy_mode != "metadata_only":
                fb_rec["o"] = fb_out_sig
              if fb_uh_val:
                fb_rec["uh"] = fb_uh_val
              recent_fallbacks.append(fb_rec)
          else:
            fallback_seq = int(st.get("fallback_seq") or 0) + 1
            st["fallback_seq"] = fallback_seq
            fallback_step_key = f"{inv_id}:baseline-{baseline}:seq-{fallback_seq}"
            fallback_event_id = schema_mod.deterministic_event_id(
                conversation_id, hook_kw["event_type"], fallback_step_key, "hook_fallback"
            )
          if exec_fp:
            fb_full_sig, fb_comp_out_sig = _content_sigs(
                model_output,
                model_thinking,
                privacy_mode=cfg.privacy_mode,
                sanitize_mod=state_mod.sanitize_mod,
            )
            fb_comp: dict[str, Any] = {
                "i": inv_id,
                "c": eff_call_idx if eff_call_idx is not None else -1,
                "x": exec_fp,
                "f": fb_full_sig,
                "o": fb_comp_out_sig,
                **fb_tel,
                **er_kw,
            }
            if has_fb_step_idx:
              fb_comp["p"] = fb_step_idx
            if cfg.dry_run or report_held:
              fb_comp["dr"] = True
            if fb_uh_val:
              fb_comp["uh"] = fb_uh_val
            if fb_comp not in last_turn_completed_calls:
              last_turn_completed_calls.append(fb_comp)
          if not (report_held and not cfg.dry_run):
            rows.append(
                schema_mod.make_row(
                    **hook_kw,
                    session_id=conversation_id,
                    invocation_id=inv_id,
                    trace_id=trace_id,
                    span_id=uuid.uuid4().hex[:16],
                    parent_span_id=inv_span,
                    content=content_obj,
                    attributes=attrs,
                    event_id=fallback_event_id,
                    cfg=cfg,
                )
            )
        if is_post_stop_attach_stopped_exec and isinstance(
            last_stopped, Mapping
        ):
          lst_attach_upd = dict(last_stopped)
          lst_changed = False
          if lst_attach_upd.get("empty_tx") and (
              emitted_rows or (not saw_planner and (model_output or model_thinking))
          ):
            lst_attach_upd["empty_tx"] = False
            lst_changed = True
          cur_att_tx_hash = str(st.get("transcript_path_hash") or "")
          if (
              emitted_rows
              and cur_att_tx_hash
              and str(lst_attach_upd.get("tx") or "") == cur_att_tx_hash
          ):
            lst_attach_upd.pop("tx", None)
            lst_attach_upd["du"] = True
            lst_changed = True
          if post_combined_meta:
            if post_reconciled_meta:
              recomp_et = _advance_turn_tx_floor(0, post_combined_meta)
              if recomp_et > 0:
                if lst_attach_upd.get("et") != recomp_et:
                  lst_attach_upd["et"] = recomp_et
                  lst_changed = True
              elif "et" in lst_attach_upd:
                lst_attach_upd.pop("et", None)
                lst_changed = True
              ec_set_att = {
                  int(c)
                  for c in (lst_attach_upd.get("ec") or ())
                  if isinstance(c, int) and not isinstance(c, bool) and c >= 0
              }
              prev_ec_att_len = len(ec_set_att)
              for m in post_combined_meta:
                c_att = m.get("call_index")
                if isinstance(c_att, int) and not isinstance(c_att, bool) and c_att >= 0:
                  ec_set_att.add(c_att)
              if len(ec_set_att) > prev_ec_att_len:
                lst_attach_upd["ec"] = sorted(ec_set_att)[-32:]
                lst_changed = True
            elif _update_last_stopped_et_ec(lst_attach_upd, post_planner_meta):
              lst_changed = True
          if lst_changed:
            st["last_stopped_turn"] = lst_attach_upd
        if not bool(st.get("turn_active", False)) and bool(st.get("turn_user_hash")):
          st["backlog_post_inv_seen"] = True
      # Steps that this hook read for good without following them, as a retry.
      late_steps = _unfollowed([])
      if late_steps:
        _follow_steps(late_steps)
      # For the steps of later hooks that name this report's hook row. A report
      # that a dry run holds is kept as a dry run's, so that it writes no live
      # row when it comes again. Then only an entry of its outcome tells that
      # it came again, as while the hook runs dry.
      _guarded(lambda: _row_mod("llm_links").remember_report(
          st, hook_report, rows, privacy_mode=cfg.privacy_mode,
          transcript=incoming_tx_hash, dry_run=cfg.dry_run or report_held))

    elif event_name == "Stop":
      trace_id, inv_id, inv_span = _ensure_active_turn(
          st,
          conversation_id,
          now_ms,
          awaiting_emitted_steps=awaiting_emitted_steps,
      )
      stop_exec_num = _safe_nonneg_int(payload.get("executionNum"), 0)
      stop_exec_key = f"{inv_id}:exec-{stop_exec_num}"
      last_stopped_stop = st.get("last_stopped_turn")
      stop_prev_hash_chk = str(st.get("transcript_path_hash") or "")
      stop_in_hash_chk = (
          state_mod.path_hash(transcript_path) if transcript_path else ""
      )
      is_stale_stop_tx = bool(
          stop_in_hash_chk
          and stop_prev_hash_chk
          and stop_in_hash_chk != stop_prev_hash_chk
          and stop_in_hash_chk in (st.get("prior_transcript_path_hashes") or ())
      )
      is_already_stopped_stale_dup = (
          is_stale_stop_tx
          and not bool(st.get("turn_active", False))
          and not bool(st.get("turn_preseeded", False))
          and not bool(st.get("turn_user_hash"))
          and isinstance(last_stopped_stop, Mapping)
          and str(last_stopped_stop.get("i") or "") == inv_id
          and stop_exec_key not in stop_retry_replies
          and stop_exec_key not in stop_retry_destinations
      )
      final_text = (
          ""
          if is_already_stopped_stale_dup
          else str(payload.get("finalModelOutput") or "")
      )
      final_truncated = False
      pending_stop_backup_kept = False
      expected_dest = str(
          stop_retry_destinations.get(stop_exec_key)
          or st.get("owner_destination_key")
          or ""
      )
      cur_dest = config_mod.destination_key(cfg)
      has_saved_owner_identity = bool(
          saved_root or saved_eff_root or saved_root_hash or saved_eff_root_hash
      )
      has_dest_binding = (
          stop_exec_key in stop_retry_replies
          or stop_exec_key in stop_retry_destinations
          or (bool(expected_dest) and not owner_dest_verified)
      )
      dest_unverified = has_dest_binding and (
          (bool(expected_dest) and expected_dest != cur_dest)
          or (
              not expected_dest
              and has_saved_owner_identity
              and not owner_dest_verified
          )
      )
      # Whether this Stop left steps of its turn on disk for a later hook.
      stop_deferred = False
      if is_already_stopped_stale_dup and not dest_unverified:
        final_bytes = 0
        backup_text = ""
        backup_bytes = 0
        backup_truncated = False
        stop_undrained_tx_hash = ""
        new_steps = []
        stop_planner_meta = []
        pending_stop_backup_kept = True
      elif dest_unverified:
        pending_stop_backup_kept = True
        if stop_exec_key not in stop_retry_replies:
          if final_text:
            state_mod.remember_reply_text(st, final_text, cfg.privacy_mode)
          seeded_text = (
              ""
              if cfg.privacy_mode == "metadata_only"
              else str(st.get("last_assistant_text") or "")
          )
          seeded_bytes = int(st.get("last_assistant_text_bytes") or 0)
          if seeded_text and seeded_bytes <= 0:
            seeded_bytes = len(seeded_text.encode("utf-8", errors="replace"))
          seeded_trunc = (
              False
              if cfg.privacy_mode == "metadata_only"
              else bool(st.get("last_assistant_text_truncated"))
          )
          if seeded_text or seeded_bytes > 0:
            seeded_entry: dict[str, Any] = {
                "text": seeded_text,
                "bytes": seeded_bytes,
                "truncated": seeded_trunc,
            }
            if cfg.dry_run:
              seeded_entry["dry_run"] = True
            stop_retry_replies[stop_exec_key] = seeded_entry
        else:
          existing_entry = dict(stop_retry_replies[stop_exec_key])
          if cfg.privacy_mode == "metadata_only":
            existing_entry["text"] = ""
            existing_entry["truncated"] = False
          if cfg.dry_run:
            existing_entry["dry_run"] = True
          stop_retry_replies[stop_exec_key] = existing_entry
        if expected_dest and stop_exec_key not in stop_retry_destinations:
          stop_retry_destinations[stop_exec_key] = expected_dest
        final_text = ""
        final_bytes = 0
        final_truncated = False
        backup_text = ""
        backup_bytes = 0
        backup_truncated = False
        stop_undrained_tx_hash = ""
        new_steps = []
        stop_planner_meta = []
      else:
        stop_prev_path = str(st.get("transcript_path") or "")
        stop_prev_path_hash = str(st.get("transcript_path_hash") or "")
        stop_prev_off = int(st.get("transcript_offset") or 0)
        stop_prev_ino = int(st.get("transcript_inode") or 0)
        stop_in_hash = (
            state_mod.path_hash(transcript_path) if transcript_path else ""
        )
        stop_tx_path = transcript_path
        stop_undrained_tx_hash = ""
        if (
            stop_in_hash
            and stop_prev_path_hash
            and stop_in_hash != stop_prev_path_hash
            and stop_in_hash in (st.get("prior_transcript_path_hashes") or ())
        ):
          stop_tx_path = str(st.get("transcript_path") or "")
          if not stop_tx_path:
            stop_undrained_tx_hash = stop_prev_path_hash
        stop_drained: list[bool] = []
        stop_step_ends: list[int] = []
        stop_drain_cut: list[bool] = []
        stop_gaps: list[str] = []
        stop_gap = {"gap": llm_timing["gap"]} if "gap" in llm_timing else {}

        def _stop_entry_size() -> int:
          """Returns the file size that ends this turn's `deferred_turns` entry.

          It is 0 when the turn can have none: the queue is full, the entries
          before are of another file, or the file holds nothing after them. So
          it is for a turn under limits of its own (see state.limit_turn): the
          hook that writes the entry would not be under them.
          """
          tx_hash = str(st.get("transcript_path_hash") or "")
          tx_ino = int(st.get("transcript_inode") or 0)
          if (
              stop_undrained_tx_hash
              or st.get("limited_turn")
              or not tx_hash
              or len(inv_id) > state_mod._MAX_INV_ID_CHARS
              or len(deferred_turns) >= state_mod._MAX_DEFERRED_TURNS
              or any(
                  (o["tx"], o["ino"]) != (tx_hash, tx_ino)
                  for o in deferred_turns
              )
          ):
            return 0
          size = _transcript_size(
              str(st.get("transcript_path") or stop_tx_path), tx_ino
          )
          done = max(
              [int(st.get("transcript_offset") or 0)]
              + [o["e"] for o in deferred_turns]
          )
          return size if size > done else 0

        new_steps = _tail_transcript_into_state(
            st,
            stop_tx_path,
            cfg.state_dir,
            state_mod=state_mod,
            transcript_mod=transcript_mod,
            drain_all=True,
            privacy_mode=cfg.privacy_mode,
            env=env_map,
            drained_out=stop_drained,
            max_drain_bytes=_STOP_DRAIN_MAX_BYTES,
            step_end_offsets_out=stop_step_ends,
            drain_incomplete_out=stop_drain_cut,
            gaps_out=stop_gaps,
        )
        stop_deferred = bool(stop_drain_cut)
        stop_read_end = int(st.get("transcript_offset") or 0)
        stop_tx_size = _stop_entry_size() if stop_deferred else 0
        if stop_tx_size and "skipped" not in stop_gaps:
          # The data after the read is this turn's, and its entry has it read
          # next, in order: the steps followed have no gap.
          llm_timing.pop("gap", None)
          llm_timing.update(stop_gap)
        _record_prior_transcript_path_hash(
            st, stop_prev_path_hash, str(st.get("transcript_path_hash") or "")
        )
        stop_reconciled_meta: list[dict[str, int | None]] = []
        if bool(st.get("_active_cursor_reset")):
          emitted_steps.clear()
          emitted_tool_steps.clear()
          emitted_tool_spans.clear()
          reconciled_tool_spans.clear()
          emitted_tool_sigs.clear()
          unhooked_tool_steps.clear()
          emitted_planner_steps.clear()
          step_tool_meta.clear()
          step_tool_meta_queue.clear()
          planner_tool_calls.clear()
          used_planner_slots.clear()
          explicit_used_planner_slots.clear()
          pending_planner_tool_names.clear()
          st["turn_emitted_tx_count"] = 0
          stop_reconciled_meta = _reconcile_active_cursor_reset_steps(
              new_steps, inv_id
          )
        elif _transcript_cursor_rotated(
            stop_prev_path, stop_prev_path_hash, stop_prev_off, stop_prev_ino, st
        ):
          _clear_per_file_step_tracking(inv_id)
          st["pre_inv_step_baseline"] = 0
          st["turn_transcript_rotated"] = True
        _update_last_assistant_from_steps(
            st, new_steps, state_mod=state_mod, privacy_mode=cfg.privacy_mode
        )
        stop_planner_meta = []
        stop_reason = str(payload.get("terminationReason") or "").upper()
        # A Stop that cut any of its fields can have cut its final output.
        stop_cut = bool(
            payload.get("finalModelOutputTruncated")
            or payload.get("truncatedFields")
            or payload.get("truncated_fields")
        )
        stop_said = _timed(
            lambda t: t.text_hashes(final_text, "", stop_cut, _reply_hash)
        )
        whole_stop_error = _guarded(
            lambda: _row_mod("llm_errors").whole_error(payload, cut=stop_cut), ""
        )
        if _timed(lambda t: t.is_other_execution(llm_timing, llm_named), True):
          # A late Stop of an earlier turn. The turn of the last call goes on, so
          # the rest of that call's part can still come.
          whole_stop_error = ""
          _timed(lambda t: t.turn_ended(llm_timing))
        elif (
            payload.get("error")
            or stop_reason in _ERROR_TERMINATION_REASONS
            or "CANCEL" in stop_reason
            or stop_said is None
        ):
          # A reply that comes only now can be one that was cut off. Nor can it be
          # told apart from another one by a final output that is cut or redacted.
          # The step of a call that failed before can be neither.
          _timed(lambda t: t.turn_ended(llm_timing, keep_failed=True))
        # Steps that this Stop leaves on disk are followed by the hook that
        # writes them. Then the timing goes back here to follow only the steps
        # that this Stop writes, and their rows keep the times of this follow,
        # which saw every step read. A read cut short ends at its limit.
        stop_timing_snap = copy.deepcopy(llm_timing)
        stop_timed_calls = _follow_steps(
            new_steps, final=stop_said, cut=stop_deferred, error=whole_stop_error
        )
        stop_rest: tuple[list[int | None], list[bool]] = ([], [])
        stop_plan_clean = True
        if not stop_deferred:
          # After a read cut short, the last step read is not the turn's last,
          # which the error of a failed Stop is of.
          hook_report = _guarded(
              lambda: _row_mod("llm_errors").stop_facts(payload, inv=inv_id)
          )
        if new_steps:
          # The rows of one Stop have a byte budget. Steps past it stay on disk:
          # the cursor goes back to the end of the last line written, and the
          # turn's entry in `deferred_turns` has them written later. That needs
          # each step's line end.
          stop_call_inferred: list[bool] = []
          stop_call_indices = _planner_call_indices_for_steps(
              st,
              new_steps,
              pending_llm_call_indices,
              emitted_steps=emitted_steps,
              emitted_planner_call_indices=emitted_planner_call_indices,
              strict_ambiguous=True,
              inferred_out=stop_call_inferred,
          )
          # A reply left without a call can be the one that a pending call
          # belongs to, so no later step may take that call.
          stop_plan_clean = all(
              isinstance(c, int) and not isinstance(c, bool)
              for c in stop_call_indices
          )
          stop_rest = (stop_call_indices, stop_call_inferred)

          def _stop_rows(
              steps: list[dict[str, Any]],
              call_indices: list[int | None],
              call_inferred: list[bool],
              max_bytes: int,
              budget_out: dict[str, int] | None,
              ahead: list[dict[str, Any]],
          ) -> list[dict[str, Any]]:
            return _rows_for(
                steps,
                cfg,
                conversation_id,
                invocation_id=inv_id,
                trace_id=trace_id,
                parent_span_id=inv_span,
                emitted_steps=emitted_steps,
                emitted_planner_steps=emitted_planner_steps,
                pending_user_input_hashes=pending_hook_user_hashes,
                transcript_emitted_user_hashes=transcript_emitted_user_hashes,
                step_tool_meta=step_tool_meta,
                pending_planner_tool_names=pending_planner_tool_names,
                planner_call_indices=call_indices,
                planner_call_inferred=call_inferred,
                emitted_planner_meta=stop_planner_meta,
                hook_context=payload,
                max_total_bytes=max_bytes or None,
                budget_stopped_out=budget_out,
                timed=stop_timed_calls,
                ahead=ahead,
            )

          stop_limit = _steps_to_write(
              new_steps, stop_step_ends, bool(stop_drain_cut)
          )
          stop_tx_rows, stop_keep = _rows_in_budget(
              new_steps,
              stop_step_ends,
              stop_rest,
              _STOP_ROWS_MAX_BYTES,
              _stop_rows,
              stop_planner_meta,
              stop_limit,
          )
          stop_admitted = new_steps[:stop_keep]
          if stop_keep < len(new_steps):
            stop_deferred = True
            stop_off = stop_step_ends[stop_keep - 1]
            st["transcript_offset"] = stop_off
            _put_back_past_request(
                st, str(st.get("transcript_path_hash") or ""), stop_off
            )
            st["transcript_prefix_digest"] = (
                ""
                if (cfg.privacy_mode or str(st.get("privacy_mode") or ""))
                == "metadata_only"
                else _compute_transcript_prefix_digest(
                    Path(str(st.get("transcript_path") or stop_tx_path)),
                    stop_off,
                    expected_inode=int(st.get("transcript_inode") or 0),
                )
            )
            llm_timing.clear()
            llm_timing.update(stop_timing_snap)
            _follow_steps(stop_admitted, final=stop_said, cut=True, error=whole_stop_error)
          if stop_keep < stop_limit:
            stop_row_bytes = sum(
                transcript_mod._row_json_bytes(r) for r in stop_tx_rows
            )
            state_mod.append_error_log(
                cfg.state_dir,
                f"Stop hook deferred {len(new_steps) - stop_keep} transcript "
                f"step(s) at {_STOP_ROWS_MAX_BYTES}-byte budget "
                f"(emitted_rows={len(stop_tx_rows)}, "
                f"bytes={stop_row_bytes}, offset={stop_off})",
                env=env_map,
            )
          _add_latencies(stop_tx_rows, stop_timed_calls)
          _record_emitted_planner_calls(
              stop_tx_rows,
              emitted_planner_call_indices,
              emitted_planner_step_calls,
              emitted_planner_meta=stop_planner_meta,
          )
          _record_completed_turn_calls(
              stop_admitted,
              stop_planner_meta,
              last_turn_completed_calls,
              privacy_mode=cfg.privacy_mode,
              sanitize_mod=state_mod.sanitize_mod,
              fallback_model=model_name,
              execution_id=str(
                  extra_1p.get("execution_id") or st.get("turn_execution_id") or ""
              ),
              invocation_id=inv_id,
              user_hash=str(st.get("turn_user_hash") or ""),
              user_hash_fn=transcript_mod.user_input_hash,
              step_records=emitted_planner_step_records,
          )
          _record_completed_exec_calls(
              completed_exec_calls,
              inv_id,
              str(extra_1p.get("execution_id") or st.get("turn_execution_id") or ""),
              stop_planner_meta,
          )
          rows.extend(stop_tx_rows)
        if st.get("_tx_hold"):
          # Older turns still have steps on disk, so this Stop read none.
          stop_deferred = True
        held_done = False
        if (
            stop_drained
            and stop_drained[0]
            and not stop_undrained_tx_hash
            and not stop_deferred
        ):
          # No step a blocked event left is held any more once each
          # transcript it was left in is read to its end.
          held_done = _held_transcript_drained(st, state_mod=state_mod)
          if held_done:
            st.pop("held_steps", None)
        if held_done and set(
            st.get("prior_transcript_offsets") or ()
        ) <= _prior_transcripts_read_to_end(st, state_mod=state_mod):
          # Every step the conversation left is read now, under the limits of
          # each child it ran in, so only the child it is in stays listed,
          # marked as having no step left to wait for its policy.
          st["child_workspace_roots"] = [
              {**e, "d": True}
              for e in (st.get("child_workspace_roots") or [])
              if isinstance(e, Mapping)
              and e.get("h") == st.get("effective_workspace_root_hash")
          ]
        if stop_deferred and not stop_tx_size:
          stop_tx_size = _stop_entry_size()
        if stop_tx_size:
          # All that the file holds now came before this Stop: the steps up to
          # its end are this turn's, and get written under its IDs.
          stop_owner: dict[str, Any] = {
              "i": inv_id,
              "t": trace_id,
              "s": inv_span,
              "tx": str(st.get("transcript_path_hash") or ""),
              "ino": int(st.get("transcript_inode") or 0),
              "e": stop_tx_size,
          }
          _keep_deferred_rest(
              stop_owner,
              stop_rest,
              0
              if st.get("_tx_hold")
              else (stop_read_end if stop_drain_cut and stop_plan_clean else None),
          )
          stop_error = str(payload.get("error") or "")

          def _failed_reply() -> dict[str, Any]:
            """Returns which step left only repeats the error of this Stop.

            The hook that writes that step no longer has the error.
            """
            errors = _row_mod("llm_errors")
            start = max(
                [int(st.get("transcript_offset") or 0)]
                + [o["e"] for o in deferred_turns]
            )
            echo = errors.stop_echo(_last_steps(start, stop_tx_size), stop_error)
            if echo is None:
              return {}
            if cfg.privacy_mode != "full":
              return {"fe": echo}
            redact = state_mod.sanitize_mod.redact_text
            return {"fe": echo, "ed": errors.error_digest(stop_error, redact)}

          if stop_error.strip():
            stop_owner.update(_guarded(_failed_reply, {}))
          stop_owner_uh = str(st.get("turn_user_hash") or "")
          if state_mod._is_hex_hash(stop_owner_uh):
            stop_owner["uh"] = stop_owner_uh
          state_mod._set_deferred_hook_fields(
              stop_owner,
              str(
                  extra_1p.get("execution_id")
                  or st.get("turn_execution_id")
                  or ""
              ),
              payload,
              cfg.privacy_mode,
          )
          deferred_turns.append(stop_owner)
        elif stop_deferred and stop_plan_clean:
          # No entry has the steps left on disk written under this turn: a
          # later hook reads them, and their calls stay pending until then.
          pending_llm_call_indices[:0] = [
              c
              for c in stop_rest[0]
              if isinstance(c, int)
              and not isinstance(c, bool)
              and c >= 0
              and c not in pending_llm_call_indices
          ]
        stop_combined_meta = _merge_planner_meta_in_transcript_order(
            stop_reconciled_meta, stop_planner_meta
        )
        if stop_combined_meta:
          st["turn_emitted_tx_count"] = _advance_turn_tx_floor(
              int(st.get("turn_emitted_tx_count") or 0),
              stop_combined_meta,
              max_call_floor=_current_call_floor_cap(st),
              err_call_floor=_err_call_floor_cap(inv_id),
          )

        # Whether this turn's last reply can be among the steps that this Stop
        # left unread. Then the hook that reads the last one writes the answer.
        stop_reply_unread = (
            not final_text
            and bool(stop_tx_size)
            and (bool(stop_drain_cut) or bool(st.get("_tx_hold")))
        )
        if final_text:
          final_bytes = len(final_text.encode("utf-8", errors="replace"))
          state_mod.remember_reply_text(st, final_text, cfg.privacy_mode)
          backup_text = str(st.get("last_assistant_text") or "")
          backup_bytes = int(st.get("last_assistant_text_bytes") or 0)
          backup_truncated = bool(st.get("last_assistant_text_truncated"))
        elif (
            st.get("last_assistant_text")
            or int(st.get("last_assistant_text_bytes") or 0) > 0
        ):
          # Fall back to the reply kept in state: redacted and capped text, or
          # just its byte count under metadata_only.
          final_text = str(st.get("last_assistant_text") or "")
          final_bytes = int(st.get("last_assistant_text_bytes") or 0)
          if final_text and final_bytes <= 0:
            final_bytes = len(final_text.encode("utf-8", errors="replace"))
          final_truncated = bool(st.get("last_assistant_text_truncated"))
          backup_text = final_text
          backup_bytes = final_bytes
          backup_truncated = final_truncated
        elif stop_exec_key in stop_retry_replies:
          retry_entry = stop_retry_replies[stop_exec_key]
          if retry_entry.get("dry_run") is True and not cfg.dry_run:
            cfg = dataclasses.replace(cfg, dry_run=True)
            st["dry_run"] = True
          final_text = str(retry_entry.get("text") or "")
          final_bytes = int(retry_entry.get("bytes") or 0)
          if final_text and final_bytes <= 0:
            final_bytes = len(final_text.encode("utf-8", errors="replace"))
          final_truncated = bool(retry_entry.get("truncated"))
          backup_text = final_text
          backup_bytes = final_bytes
          backup_truncated = final_truncated
        else:
          final_bytes = 0
          backup_text = ""
          backup_bytes = 0
          backup_truncated = False
        if stop_reply_unread:
          stop_owner["ar"] = {
              "n": stop_exec_num,
              "at": now_ms,
              "text": final_text,
              "bytes": final_bytes,
              "truncated": final_truncated,
          }
          final_text, final_bytes, final_truncated = "", 0, False
      if final_text or final_bytes > 0:
        rows.append(
            _answer_row(
                inv_id,
                trace_id,
                inv_span,
                stop_exec_num,
                final_text,
                final_bytes,
                final_truncated,
                extra_1p,
            )
        )

      term_reason = str(payload.get("terminationReason") or "")
      stop_err = str(payload.get("error") or "")
      is_err = (
          bool(stop_err) or term_reason.upper() in _ERROR_TERMINATION_REASONS
      )
      inv_start_ms = int(st.get("invocation_start_ms") or 0)
      lat_ms = (
          {"total_ms": max(0, now_ms - inv_start_ms)} if inv_start_ms > 0 else None
      )
      stop_content = {
          "execution_num": stop_exec_num,
          "termination_reason": term_reason,
          "fully_idle": bool(payload.get("fullyIdle", False)),
          "continuation_active": bool(payload.get("continuationActive", False)),
      }
      stop_attrs = {
          "execution_num": stop_content["execution_num"],
          "termination_reason": term_reason,
          "fully_idle": stop_content["fully_idle"],
          "continuation_active": stop_content["continuation_active"],
          **extra_1p,
      }
      if model_name:
        stop_attrs["model"] = model_name
      if not pending_stop_backup_kept:
        rows.append(
            schema_mod.make_row(
                event_type="INVOCATION_COMPLETED",
                session_id=conversation_id,
                invocation_id=inv_id,
                trace_id=trace_id,
                span_id=inv_span,
                content=stop_content,
                attributes=stop_attrs,
                latency_ms=lat_ms,
                status="ERROR" if is_err else "OK",
                error_message=stop_err or None,
                event_id=schema_mod.deterministic_event_id(
                    conversation_id,
                    "INVOCATION_COMPLETED",
                    f"{inv_id}:exec-{stop_content['execution_num']}",
                    "stop",
                ),
                cfg=cfg,
            )
        )
      if not is_already_stopped_stale_dup:
        stop_inv_id = inv_id
        if backup_text or backup_bytes > 0:
          stop_reply_backup = (
              backup_text,
              backup_bytes,
              backup_truncated,
              config_mod.destination_key(cfg),
          )
      if not pending_stop_backup_kept:
        stop_retry_replies.pop(stop_exec_key, None)
        stop_retry_destinations.pop(stop_exec_key, None)
      stop_exec_id = str(
          extra_1p.get("execution_id") or st.get("turn_execution_id") or ""
      )
      stop_exec_fp = (
          hashlib.sha256(stop_exec_id.encode("utf-8", errors="replace")).hexdigest()[:12]
          if stop_exec_id
          else ""
      )
      stop_call_idx = st.get("current_call_index")
      stop_had_tx_planner = (
          bool(st.get("turn_had_tx_planner", False))
          or bool(emitted_planner_call_indices)
          or bool(
              new_steps and any(not m.get("is_error") for m in stop_planner_meta)
          )
      )
      stop_had_post_inv = bool(st.get("turn_had_post_inv", False))
      _, stop_out_sig = _content_sigs(
          final_text,
          "",
          privacy_mode=cfg.privacy_mode,
          sanitize_mod=state_mod.sanitize_mod,
      )
      if not pending_stop_backup_kept:
        stop_uh_val = str(st.get("turn_user_hash") or "")
        # Whether the turn's prompt step was read, unless it is still on disk.
        stop_du = not (
            (bool(stop_undrained_tx_hash) or stop_deferred)
            and bool(stop_uh_val)
            and stop_uh_val in pending_hook_user_hashes
        )
        stop_turn_tx_steps = int(st.get("turn_emitted_tx_count") or 0)
        _record_completed_tool_rows(
            turn_completed_tools,
            rows,
            target_inv=inv_id,
            privacy_mode=cfg.privacy_mode,
        )
        stop_tl_snapshot = list(turn_completed_tools[-32:])
        _archive_stopped_turn(st)
        st["last_stopped_turn"] = {
            "i": inv_id,
            "t": trace_id,
            "s": inv_span,
            "x": stop_exec_fp,
            "has_x": bool(stop_exec_id),
            "c": (
                stop_call_idx
                if isinstance(stop_call_idx, int)
                and not isinstance(stop_call_idx, bool)
                and stop_call_idx >= 0
                else None
            ),
            "empty_tx": (not stop_had_tx_planner) and (not stop_had_post_inv),
            "rb": int(final_bytes or 0),
            "rh": stop_out_sig if (final_text or int(final_bytes or 0) > 0) else "",
            "emitted_fb": False,
            "fb_event_id": "",
            **({"uh": stop_uh_val} if stop_uh_val else {}),
            **({"dr": True} if cfg.dry_run else {}),
            **({"tx": stop_undrained_tx_hash} if stop_undrained_tx_hash else {}),
            **({"df": True} if stop_deferred else {}),
            **({"du": False} if not stop_du else {}),
            **({"en": stop_exec_num} if stop_exec_num > 0 else {}),
            **(
                {"ec": sorted(emitted_planner_call_indices)[-32:]}
                if emitted_planner_call_indices
                else {}
            ),
            **({"et": stop_turn_tx_steps} if stop_turn_tx_steps > 0 else {}),
            **({"tl": stop_tl_snapshot} if stop_tl_snapshot else {}),
        }
        turn_completed_tools.clear()
        for m_stop in (
            *step_tool_meta.values(),
            *(
                q_m
                for q_list in step_tool_meta_queue.values()
                if isinstance(q_list, list)
                for q_m in q_list
            ),
        ):
          if (
              isinstance(m_stop, dict)
              and str(m_stop.get("trace_id") or "") == trace_id
              and m_stop.get("ended_ms") is None
              and m_stop.get("stopped_ms") is None
              and _meta_entry_is_unreconciled(m_stop, reconciled_tool_spans)
          ):
            m_stop["stopped_ms"] = now_ms
        _snapshot_prior_turn_identity(extra_exec_id=stop_exec_id)
        st["turn_had_post_inv"] = False
        st["turn_had_tx_planner"] = False
        st["turn_emitted_tx_count"] = 0
        st["turn_transcript_rotated"] = False
        st["turn_active"] = False
        st["turn_awaiting_user_input"] = False
        awaiting_emitted_steps.clear()
        st["turn_preseeded"] = False
        st["turn_preseed_textless"] = False
        st["turn_preseed_user_step_index"] = None
        st["backlog_post_inv_seen"] = False
        st["turn_user_hash"] = ""
        st["turn_execution_id"] = ""
        st["invocation_start_ms"] = 0
        st["turn_started_ms"] = 0
        st["fallback_seq"] = 0
        st["current_call_index"] = None
        _clear_reply_text(st)
        # Keep unresolved pending call indices and bounds across Stop ONLY when
        # pending calls remain; clear all call maps immediately when none remain.
        if not pending_llm_call_indices:
          llm_call_bounds.clear()
          emitted_planner_call_indices.clear()
          emitted_planner_step_calls.clear()
          emitted_planner_step_records.clear()
        if not stop_deferred:
          # A step left on disk can be a tool that a written reply asked for.
          pending_planner_tool_names.clear()
          planner_tool_calls.clear()
          used_planner_slots.clear()
          explicit_used_planner_slots.clear()
          emitted_tool_steps.clear()
          unhooked_tool_steps.clear()
          completed_spans.clear()
        transcript_emitted_user_hashes.clear()
      _timed(lambda t: t.turn_ended(llm_timing))

    _sync_pending_hook_turns(pending_hook_turns, pending_hook_user_hashes)
    if not disabled_by_owner and (
        event_name != "SessionStart"
        or bool(st.get("call_tracking_v2", False))
        or str(st.get("invocation_id") or "") != prev_inv_id_at_start
        or bool(pending_llm_call_indices)
        or bool(llm_call_bounds)
        or bool(emitted_planner_call_indices)
        or bool(emitted_planner_step_calls)
        or bool(emitted_planner_step_records)
    ):
      st["call_tracking_v2"] = True
    st["emitted_steps"] = sorted(emitted_steps)
    st["emitted_tool_steps"] = sorted(
        x for x in emitted_tool_steps if isinstance(x, int) and x >= 0
    )[-state_mod._MAX_EMITTED_TOOL_STEPS :]
    st["emitted_tool_spans"] = state_mod._sanitize_emitted_tool_spans(
        emitted_tool_spans
    )
    st["reconciled_tool_spans"] = state_mod._sanitize_emitted_tool_spans(
        reconciled_tool_spans
    )
    st["unhooked_tool_steps"] = state_mod._sanitize_unhooked_tool_steps(
        unhooked_tool_steps
    )
    st["emitted_tool_sigs"] = state_mod._sanitize_emitted_tool_sigs(
        emitted_tool_sigs, privacy_mode=cfg.privacy_mode
    )
    if event_name != "Stop":
      cur_inv_end = str(st.get("invocation_id") or "")
      if cur_inv_end != prev_inv_id_at_start:
        turn_completed_tools.clear()
      if st.get("turn_active", True) or st.get("turn_preseeded", False):
        _record_completed_tool_rows(
            turn_completed_tools,
            rows,
            target_inv=cur_inv_end,
            privacy_mode=cfg.privacy_mode,
        )
      else:
        lst_end = st.get("last_stopped_turn")
        if isinstance(lst_end, Mapping) and str(lst_end.get("i") or ""):
          lst_end_tl = state_mod._sanitize_completed_tool_entries(
              lst_end.get("tl"), privacy_mode=cfg.privacy_mode
          )
          before_tl = [dict(x) for x in lst_end_tl]
          _record_completed_tool_rows(
              lst_end_tl,
              rows,
              target_inv=str(lst_end["i"]),
              privacy_mode=cfg.privacy_mode,
          )
          if lst_end_tl != before_tl:
            lst_end_upd = dict(lst_end)
            lst_end_upd["tl"] = lst_end_tl
            st["last_stopped_turn"] = lst_end_upd
    st["turn_completed_tools"] = state_mod._sanitize_completed_tool_entries(
        turn_completed_tools, privacy_mode=cfg.privacy_mode
    )
    st["emitted_planner_steps"] = sorted(emitted_planner_steps)[-64:]
    st["awaiting_emitted_steps"] = sorted(awaiting_emitted_steps)[-64:]
    st["pending_hook_user_hashes"] = pending_hook_user_hashes[-32:]
    st["pending_hook_turns"] = pending_hook_turns[-32:]
    st["transcript_emitted_user_hashes"] = transcript_emitted_user_hashes[-32:]
    st["prior_tx_user_hashes"] = prior_tx_user_hashes[-32:]
    st["prior_tx_exec_fps"] = prior_tx_exec_fps[-32:]
    st["step_tool_meta"] = state_mod._sanitize_step_tool_meta(
        step_tool_meta, privacy_mode=cfg.privacy_mode
    )
    st["step_tool_meta_queue"] = state_mod._sanitize_step_tool_meta_queue(
        step_tool_meta_queue, privacy_mode=cfg.privacy_mode
    )
    st["planner_tool_calls"] = state_mod._sanitize_planner_tool_calls(
        planner_tool_calls
    )
    st["used_planner_slots"] = state_mod._sanitize_used_planner_slots(
        used_planner_slots,
        planner_tool_calls=st["planner_tool_calls"],
    )
    st["explicit_used_planner_slots"] = state_mod._sanitize_used_planner_slots(
        explicit_used_planner_slots,
        planner_tool_calls=st["planner_tool_calls"],
    )
    st["pending_planner_tool_names"] = pending_planner_tool_names[-64:]
    st["pending_llm_call_indices"] = pending_llm_call_indices[-64:]
    st["llm_call_bounds"] = llm_call_bounds
    st["emitted_planner_call_indices"] = sorted(emitted_planner_call_indices)[-64:]
    st["emitted_planner_step_calls"] = state_mod._sanitize_step_call_map(
        emitted_planner_step_calls
    )
    st["emitted_planner_step_records"] = (
        state_mod._sanitize_planner_step_records(
            emitted_planner_step_records,
            privacy_mode=cfg.privacy_mode,
        )
    )
    st["recent_fallbacks"] = recent_fallbacks[-16:]
    st["completed_exec_calls"] = completed_exec_calls[-32:]
    if len(last_turn_completed_calls) > 16 and pending_llm_call_indices:
      pending_set_save = set(pending_llm_call_indices)
      cur_inv_save = str(st.get("invocation_id") or "")
      pending_fbs_save = [
          rec
          for rec in last_turn_completed_calls
          if isinstance(rec, Mapping)
          and (
              not str(rec.get("i") or "")
              or str(rec.get("i") or "") == cur_inv_save
          )
          and not (
              isinstance(rec.get("p"), int)
              and not isinstance(rec.get("p"), bool)
          )
          and isinstance(rec.get("c"), int)
          and not isinstance(rec.get("c"), bool)
          and rec["c"] in pending_set_save
      ]
      other_comps_save = [
          rec for rec in last_turn_completed_calls if rec not in pending_fbs_save
      ]
      keep_other_save = max(0, 16 - len(pending_fbs_save))
      st["last_turn_completed_calls"] = (
          other_comps_save[-keep_other_save:] if keep_other_save > 0 else []
      ) + pending_fbs_save[-16:]
    else:
      st["last_turn_completed_calls"] = last_turn_completed_calls[-16:]
    st["stop_retry_replies"] = stop_retry_replies
    st["stop_retry_destinations"] = stop_retry_destinations
    st["deferred_turns"] = deferred_turns

    if conversation_privacy_mode:
      # The rows hold no text by now; what is saved and where they go follow
      # the conversation.
      cfg = dataclasses.replace(cfg, privacy_mode=conversation_privacy_mode)
    if not disabled_by_owner:
      needs_enqueue = bool(rows) and (
          bool(cfg.dry_run) or bool(cfg.gcp_project and cfg.dataset)
      )
      # Stage a durable 0o600 in-flight outbox batch and commit state atomically
      # inside the short conversation lock BEFORE spool enqueue so:
      # (1) slow spool fsync never holds conv_lock and blocks parallel PreToolUse,
      # (2) overlapping hooks (including on Windows where fcntl is unavailable)
      #     immediately observe updated reply/cursor/turn/span state without
      #     stale post-enqueue overwrites,
      # (3) a failed state write discards the staged outbox and aborts BEFORE
      #     any rows are published to spool, and
      # (4) if spool enqueue fails after another hook already advanced state (so
      #     CAS rollback cannot revert), the staged outbox is promoted for
      #     idempotent recovery by the next hook or bqaa_agy flush/backfill.
      if needs_enqueue:
        outbox_handle = state_mod.stage_inflight_outbox(
            cfg.state_dir, conversation_id, rows, cfg=cfg, env=env_map
        )
    try:
      committed_bytes = state_mod.commit_locked_state(
          cfg.state_dir,
          conversation_id,
          st,
          privacy_mode=cfg.privacy_mode,
          unlink_replay=not needs_enqueue,
          env=env_map,
      )
    except BaseException:
      if outbox_handle is not None:
        state_mod.discard_inflight_outbox(outbox_handle)
        outbox_handle = None
      raise
    # With rows to send, the state may still be rolled back (see below), and
    # the skip must then hold for the next event.
    skipped_tag = str(st.get("held_marker_tag") or "")
    if held_marker_consumed and not needs_enqueue:
      _remove_skipped_marker(skipped_tag)

  if disabled_by_owner:
    return response, []

  def _apply_stop_backup_to_state(st_restore: dict[str, Any]) -> None:
    if stop_reply_backup is None:
      return
    stored_pm = state_mod._sanitize_privacy_mode(
        st_restore.get("privacy_mode")
    )
    effective_pm = (
        "metadata_only"
        if (stored_pm == "metadata_only" or cfg.privacy_mode == "metadata_only")
        else (stored_pm or cfg.privacy_mode)
    )
    if effective_pm == "metadata_only":
      st_restore["privacy_mode"] = "metadata_only"
      restored_entry = {
          "text": "",
          "bytes": stop_reply_backup[1],
          "truncated": False,
      }
    else:
      restored_entry = {
          "text": stop_reply_backup[0],
          "bytes": stop_reply_backup[1],
          "truncated": stop_reply_backup[2],
      }
    if cfg.dry_run:
      st_restore["dry_run"] = True
      restored_entry["dry_run"] = True
    existing_dests = state_mod._sanitize_stop_retry_destinations(
        st_restore.get("stop_retry_destinations")
    )
    if stop_reply_backup[3]:
      existing_dests[stop_exec_key] = stop_reply_backup[3]
      if not st_restore.get("owner_destination_key"):
        st_restore["owner_destination_key"] = stop_reply_backup[3]
    st_restore["stop_retry_destinations"] = existing_dests
    existing_retries = state_mod._sanitize_stop_retry_replies(
        st_restore.get("stop_retry_replies"),
        privacy_mode=effective_pm,
    )
    existing_retries[stop_exec_key] = restored_entry
    st_restore["stop_retry_replies"] = existing_retries

  def _restore_stop_reply() -> bool:
    if (
        event_name != "Stop"
        or stop_reply_backup is None
        or not stop_inv_id
        or not stop_exec_key
    ):
      return False
    try:
      with state_mod.locked_conversation_state(
          cfg.state_dir,
          conversation_id,
          lock_timeout_s=lock_timeout_s,
          privacy_mode=None,
          env=env_map,
      ) as st_restore:
        if (
            not bool(st_restore.get("turn_active", False))
            and not bool(st_restore.get("turn_preseeded", False))
            and str(st_restore.get("invocation_id") or "") == stop_inv_id
        ):
          _apply_stop_backup_to_state(st_restore)
          return True
    except Exception:
      pass
    return False

  # Run prior-outbox recovery, spool enqueue, and drainer spawn strictly
  # outside the conversation lock.
  enqueued = False
  try:
    recovered_rows = 0
    can_enqueue = bool(cfg.dry_run) or bool(cfg.gcp_project and cfg.dataset)
    if can_enqueue:
      try:
        outbox_res = state_mod.drain_pending_outbox(
            cfg.state_dir,
            cfg,
            conversation_id=conversation_id,
            enqueue_fn=enqueue_fn,
            exclude_paths=(
                outbox_handle.all_paths() if outbox_handle is not None else None
            ),
            env=env_map,
        )
        recovered_rows = int(outbox_res.get("recovered_rows") or 0)
      except Exception as exc:
        state_mod.append_error_log(
            cfg.state_dir,
            f"Outbox drain error ({type(exc).__name__}): {exc}",
            env=env_map,
        )

    enqueued = (
        _dispatch_to_spool_and_drainer(
            cfg,
            rows,
            env_map,
            state_mod=state_mod,
            enqueue_fn=enqueue_fn,
            drainer_fn=drainer_fn,
            batch_id=(
                outbox_handle.batch_id if outbox_handle is not None else None
            ),
        )
        is not False
    )
    if recovered_rows > 0 and (not rows or not enqueued):
      _spawn_drainer(
          cfg, [{}], env_map, state_mod=state_mod, drainer_fn=drainer_fn
      )
    if needs_enqueue:
      if enqueued:
        if outbox_handle is not None:
          state_mod.discard_inflight_outbox(outbox_handle)
          outbox_handle = None
        state_mod.unlink_replay_if_present(
            cfg.state_dir, conversation_id, env=env_map
        )
        if held_marker_consumed:
          _remove_skipped_marker(skipped_tag)
      else:
        rolled_back = False
        if committed_bytes is not None:
          # Spool enqueue failed before publishing any batches (two-phase
          # staging); roll back conv-<digest>.json if no concurrent hook has
          # advanced it, sanitizing restored bytes under the active privacy_mode.
          try:
            with state_mod.locked_conversation_state(
                cfg.state_dir,
                conversation_id,
                lock_timeout_s=lock_timeout_s,
                privacy_mode=cfg.privacy_mode,
                write_back=False,
                env=env_map,
            ) as st_rb:
              rolled_back = state_mod.rollback_locked_state(
                  cfg.state_dir,
                  conversation_id,
                  expected_bytes=committed_bytes,
                  previous_raw_bytes=pre_raw_bytes,
                  privacy_mode=cfg.privacy_mode,
                  env=env_map,
              )
              if (
                  rolled_back
                  and event_name == "Stop"
                  and stop_reply_backup is not None
                  and stop_inv_id
                  and stop_exec_key
              ):
                st_rb_path = (
                    state_mod.ensure_private_dir(cfg.state_dir, env=env_map)
                    / f"conv-{state_mod._conv_digest(conversation_id or 'default')}.json"
                )
                st_rb_doc = state_mod._read_state_file(
                    st_rb_path, conversation_id, privacy_mode=None, env=env_map
                )
                if (
                    pre_raw_bytes is None
                    or str(st_rb_doc.get("invocation_id") or "") == stop_inv_id
                ):
                  if pre_raw_bytes is None and not st_rb_doc.get("invocation_id"):
                    st_rb_doc["invocation_id"] = stop_inv_id
                  st_rb_doc["turn_active"] = False
                  st_rb_doc["turn_preseeded"] = False
                  _clear_reply_text(st_rb_doc)
                  _apply_stop_backup_to_state(st_rb_doc)
                  state_mod.commit_locked_state(
                      cfg.state_dir,
                      conversation_id,
                      st_rb_doc,
                      privacy_mode=cfg.privacy_mode,
                      unlink_replay=True,
                      env=env_map,
                  )
          except Exception as exc:
            state_mod.append_error_log(
                cfg.state_dir,
                f"State rollback error ({type(exc).__name__}): {exc}",
                env=env_map,
            )
        if outbox_handle is not None:
          if rolled_back:
            state_mod.discard_inflight_outbox(outbox_handle)
          else:
            state_mod.promote_inflight_outbox_to_pending(outbox_handle)
          outbox_handle = None
  except BaseException:
    if enqueue_fn is not None:
      _restore_stop_reply()
      if outbox_handle is not None:
        state_mod.discard_inflight_outbox(outbox_handle)
        outbox_handle = None
    raise
  finally:
    if outbox_handle is not None:
      state_mod.promote_inflight_outbox_to_pending(outbox_handle)
      outbox_handle = None

  if (
      enqueued
      and event_name == "Stop"
      and cfg.state_dir
      and os.path.lexists(cfg.state_dir)
      and not os.path.islink(cfg.state_dir)
  ):
    try:
      sweep_cfg_path = (
          config_path
          or (env_map.get("BQAA_CONFIG_PATH") or "").strip()
          or None
      )
      state_mod.cleanup_stale_states(
          cfg.state_dir,
          privacy_mode=cfg.privacy_mode,
          owner_workspace_hash=sweeper_workspace_hash or None,
          env=env_map,
          config_path=sweep_cfg_path,
      )
      if config_mod.base_state_dir(env_map) != str(cfg.state_dir):
        state_mod.cleanup_held_markers(
            config_mod.base_state_dir(env_map), cfg.state_dir, env=env_map
        )
    except Exception:
      pass
  return response, rows if enqueued else []


def _write_stdout_fail_open(payload_str: str) -> None:
  """Writes a JSON hook response to stdout, neutralizing EPIPE on exit."""
  try:
    sys.stdout.write(payload_str)
    sys.stdout.flush()
  except BrokenPipeError:
    # Redirect an underlying OS stdout fd to os.devnull so CPython's
    # Py_FinalizeEx flush succeeds silently instead of exiting 120.
    try:
      fd = sys.stdout.fileno()
    except BaseException:
      fd = None
    if isinstance(fd, int) and fd >= 0:
      devnull_fd: int | None = None
      try:
        devnull_fd = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull_fd, fd)
      except OSError:
        pass
      finally:
        if devnull_fd is not None and devnull_fd != fd:
          try:
            os.close(devnull_fd)
          except OSError:
            pass
  except BaseException:
    pass


def main(argv: list[str] | None = None) -> int:
  """Fail-open CLI entrypoint for all 6 hooks."""
  args = sys.argv if argv is None else argv
  event_name = args[1] if len(args) > 1 else ""
  response = _fail_open_response(event_name)
  emitted = False
  parsed_ws: list[str] | None = None
  parsed_cwd: str | None = None
  stdin_hints: dict[str, Any] = {}
  if event_name == "PreToolUse":
    _write_stdout_fail_open(json.dumps(response, separators=(",", ":")) + "\n")
    emitted = True
  try:
    _configure_sys_path()
    raw_stdin, oversized = _read_stdin_bounded(hints_out=stdin_hints)
    if oversized:
      try:
        parsed_ws = stdin_hints.get("workspacePaths")
        parsed_cwd = stdin_hints.get("cwd")
        if parsed_ws or parsed_cwd:
          config_mod, _, state_mod, _ = _load_siblings()
          cfg = config_mod.resolve_config(
              workspace_paths=parsed_ws, cwd=parsed_cwd
          )
          if cfg.enabled:
            state_mod.append_error_log(
                cfg.state_dir,
                f"Hook {event_name} skipped oversized stdin (> {_MAX_STDIN_BYTES} bytes)",
            )
      except BaseException:
        pass
    elif raw_stdin and raw_stdin.strip():
      parsed = json.loads(raw_stdin)
      if isinstance(parsed, dict):
        raw_ws = parsed.get("workspacePaths")
        if isinstance(raw_ws, list):
          parsed_ws = [str(p) for p in raw_ws if isinstance(p, str)]
        if isinstance(parsed.get("cwd"), str):
          parsed_cwd = parsed["cwd"]
        if not event_name:
          event_name = str(parsed.get("hookEventName") or "")
          response = _fail_open_response(event_name)
        response, _ = handle_hook(event_name, parsed)
  except BaseException as exc:
    try:
      config_mod, _, state_mod, _ = _load_siblings()
      cfg = config_mod.resolve_config(
          workspace_paths=parsed_ws or stdin_hints.get("workspacePaths"),
          cwd=parsed_cwd or stdin_hints.get("cwd") or os.getcwd(),
      )
      if cfg.enabled:
        state_mod.append_error_log(
            cfg.state_dir,
            f"Hook {event_name} fail-open ({type(exc).__name__}): {exc}",
        )
    except BaseException:
      pass
    response = _fail_open_response(event_name)
  finally:
    if not emitted:
      _write_stdout_fail_open(
          json.dumps(response, separators=(",", ":")) + "\n"
      )
  return 0


if __name__ == "__main__":
  raise SystemExit(main())
