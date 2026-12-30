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

"""Tests for the read-only `bqaa_agy.py inspect` and `bqaa_agy.py tail` commands."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import contextlib
import functools
import hashlib
import http.client
import importlib
import io
import itertools
import json
import ntpath
import os
import random
import shutil
import socket
import stat
import subprocess
import tempfile
import time
import types
import unittest
import urllib.request
from collections.abc import Callable, Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest import mock

_TESTS_DIR = Path(__file__).resolve().parent
_PLUGIN_ROOT = _TESTS_DIR.parent
_SCRIPTS_DIR = _PLUGIN_ROOT / "scripts"
_CLI_PATH = _SCRIPTS_DIR / "bqaa_agy.py"
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import bqaa_agy  # noqa: E402
import drainer  # noqa: E402
import hook_entrypoint  # noqa: E402
import sanitize  # noqa: E402
import schema  # noqa: E402
import spool  # noqa: E402
import state  # noqa: E402
import transcript  # noqa: E402

_TRACE = "0123456789abcdef0123456789abcdef"
_OLD_TRACE = "fedcba9876543210fedcba9876543210"
_GH_TOKEN = "ghp_" + "A1b2C3d4E5f6" * 3
_EVENT_KEYS = frozenset({
    "index",
    "timestamp",
    "event_type",
    "event_id",
    "session_id",
    "invocation_id",
    "trace_id",
    "span_id",
    "parent_span_id",
    "agent",
    "status",
    "privacy_mode",
    "model",
    "tool",
    "exit_code",
    "tokens",
    "latency_ms",
    "error_message",
    "redactions",
    "is_truncated",
    "provisional",
    "content_keys",
    "preview",
})
_INSPECT_KEYS = frozenset({
    "action",
    "ok",
    "source",
    "session_id",
    "privacy_mode",
    "config_privacy_mode",
    "total_events",
    "matched_events",
    "event_count",
    "provisional_hidden",
    "limit",
    "events",
    "warnings",
})
_BIDI_CODEPOINTS = frozenset(
    list(range(0x202A, 0x202F)) + list(range(0x2066, 0x206A)) + [0x200E, 0x200F, 0x061C]
)


def _trace_inspector() -> Any:
    """Imports the inspector module, failing (never skipping) when it is missing."""
    try:
        return importlib.import_module("trace_inspector")
    except ImportError as exc:  # pragma: no cover - only hit before the module exists
        raise AssertionError(f"trace_inspector module is not importable: {exc}") from exc


def _unsafe_terminal_chars(text: str) -> list[str]:
    """Returns code points that must never reach a terminal (newline allowed)."""
    bad: list[str] = []
    for ch in text:
        cp = ord(ch)
        if ch == "\n":
            continue
        if (
            cp < 0x20
            or 0x7F <= cp <= 0x9F
            or cp in _BIDI_CODEPOINTS
            or cp in (0x2028, 0x2029, 0xFEFF)
            or 0xD800 <= cp <= 0xDFFF
        ):
            bad.append(f"U+{cp:04X}")
    return bad


def _epoch(iso: str) -> float:
    parsed = schema.parse_iso_timestamp(iso)
    assert parsed is not None, iso
    return parsed.timestamp()


class _FixtureCfg:
    """Minimal config object for building spool envelopes with the real writer."""

    def __init__(self, spool_dir: Path, *, dry_run: bool) -> None:
        self.agy_project = "demo-app"
        self.user_id = "dev-user"
        self.privacy_mode = "full"
        self.max_row_bytes = 512 * 1024
        self.tags: dict[str, str] = {}
        self.spool_dir = str(spool_dir)
        self.dry_run = dry_run
        self.gcp_project = "demo-gcp"
        self.dataset = "agent_analytics"
        self.table = "agent_events"
        self.location = "US"
        self.auto_create_table = True
        self.batch_size = 200
        self.max_batch_bytes = 3 * 1024 * 1024


def _session_rows(
    session_id: str,
    *,
    day: str = "2026-12-01",
    trace_id: str = _TRACE,
    privacy_mode: str = "full",
) -> list[dict[str, Any]]:
    """Three hook-style rows (user prompt, model reply, failed tool call)."""
    inv = f"{session_id}:inv-1"
    common = {
        "session_id": session_id,
        "invocation_id": inv,
        "trace_id": trace_id,
        "parent_span_id": "aaaaaaaaaaaaaaaa",
        "privacy_mode": privacy_mode,
        "agent": "demo-app",
    }
    return [
        schema.make_row(
            event_type="USER_MESSAGE_RECEIVED",
            span_id="1111111111111111",
            content={"text_summary": f"Deploy the build with token {_GH_TOKEN} please"},
            event_id=f"{session_id}-e1",
            timestamp=f"{day}T08:00:01Z",
            **common,
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            span_id="2222222222222222",
            content={"content": "I will run the unit tests now.", "content_bytes": 30},
            attributes={
                "model": "model-x",
                "usage_metadata": {
                    "prompt_token_count": 2000,
                    "uncached_input_token_count": 1200,
                    "cached_content_token_count": 800,
                    "candidates_token_count": 150,
                    "total_token_count": 2150,
                },
            },
            latency_ms={"total_ms": 900},
            event_id=f"{session_id}-e2",
            timestamp=f"{day}T08:00:02Z",
            **common,
        ),
        schema.make_row(
            event_type="TOOL_COMPLETED",
            span_id="3333333333333333",
            content={
                "tool": "run_command",
                "result": "1 failed, 9 passed in /home/dev/project",
                "result_bytes": 39,
                "exit_code": 2,
            },
            attributes={"tool_name": "run_command", "exit_code": 2},
            latency_ms={"total_ms": 1520},
            status="ERROR",
            error_message="Command exited with code 2",
            event_id=f"{session_id}-e3",
            timestamp=f"{day}T08:00:03Z",
            **common,
        ),
    ]


def _transcript_steps() -> list[dict[str, Any]]:
    return [
        {
            "step_index": 0,
            "type": "USER_INPUT",
            "created_at": "2026-12-02T09:00:01.000000Z",
            "content": f"Fix the flaky test using key {_GH_TOKEN} in /home/dev/project",
        },
        {
            "step_index": 1,
            "type": "PLANNER_RESPONSE",
            "created_at": "2026-12-02T09:00:02.000000Z",
            "model": "model-x",
            "input_tokens": 1200,
            "cache_read_tokens": 800,
            "output_tokens": 150,
            "content": "Running the test suite.",
        },
        {
            "step_index": 2,
            "type": "RUN_COMMAND",
            "created_at": "2026-12-02T09:00:03.000000Z",
            "command": "pytest",
            "exit_code": 2,
            "status": "ERROR",
            "content": "1 failed in /home/dev/project/app_test.py",
        },
    ]


def _raw_row(event_id: str, second: int, **fields: Any) -> dict[str, Any]:
    """One stored spool row for a tool call; keyword arguments replace its fields."""
    row: dict[str, Any] = {
        "timestamp": f"2026-12-05T00:00:{second:02d}.000000Z",
        "event_id": event_id,
        "event_type": "TOOL_COMPLETED",
        "session_id": "sess-raw",
        "trace_id": _TRACE,
        "content": json.dumps({"result": "ok"}),
        "attributes": json.dumps({"tool_name": "run_command", "privacy_mode": "full"}),
        "status": "OK",
    }
    row.update(fields)
    return row


def _live_row(
    event_id: str, event_type: str, at: str, *, inv: str | None = "inv-1", **attrs: Any
) -> dict[str, Any]:
    """One row of a live session; `at` is its time on 2026-12-29 (whole seconds: a transcript row)."""
    code = attrs.get("exit_code")
    return schema.make_row(
        event_type=event_type,
        session_id="sess-live",
        invocation_id=inv,
        trace_id=_TRACE,
        content={"text": event_id},
        attributes=attrs,
        status="ERROR" if code else "OK",
        error_message=f"Command exited with code {code}" if code else None,
        event_id=event_id,
        timestamp=f"2026-12-29T{at}Z",
    )


def _live_tool_turn() -> list[list[dict[str, Any]]]:
    """The rows of each hook of one live turn that ran two tools at once.

    The transcript rows have the time their step was created, in whole seconds:
    before the hook rows of the same call, which have the time of the hook.
    """
    read = {"tool_name": "read_file", "step_index": 2}
    run = {"tool_name": "run_command", "step_index": 3, "exit_code": 2}
    return [
        [_live_row("session", "STATE_DELTA", "18:58:52.181480", inv=None)],
        [
            _live_row("user", "USER_MESSAGE_RECEIVED", "18:58:51", step_index=0),
            _live_row("begin", "INVOCATION_STARTING", "18:58:52.588261", initial_num_steps=1),
        ],
        [_live_row("run-start", "TOOL_STARTING", "18:58:56.828810", step_index=3)],
        [_live_row("read-start", "TOOL_STARTING", "18:58:56.841892", step_index=2)],
        [
            _live_row("ask", "LLM_RESPONSE", "18:58:52", step_index=1),
            _live_row(
                "read-hook", "TOOL_COMPLETED", "18:58:57.275873", transcript_pending=True, **read
            ),
        ],
        [
            _live_row("read-end", "TOOL_COMPLETED", "18:58:55", **read),
            _live_row(
                "run-hook", "TOOL_COMPLETED", "18:59:00.365301", transcript_pending=True, **run
            ),
        ],
        [
            _live_row("run-end", "TOOL_COMPLETED", "18:58:55", **run),
            _live_row("reply", "LLM_RESPONSE", "18:59:00", step_index=4),
            _live_row("answer", "AGENT_RESPONSE", "18:59:02.100000"),
            _live_row("end", "INVOCATION_COMPLETED", "18:59:02.100200"),
        ],
    ]


_LIVE_TOOL_TURN_ORDER = [
    "user",
    "session",
    "begin",
    "ask",
    "run-start",
    "read-start",
    "read-end",
    "run-end",
    "reply",
    "answer",
    "end",
]


def _simulated_session(
    rng: random.Random,
) -> tuple[list[list[dict[str, Any]]], list[tuple[str, str]], set[str]]:
    """A random session as its hooks write it, and what is true of it.

    Returns the rows of each hook, the pairs (first, then) of event ids that
    must be listed in that order, and the ids of the replaced provisional rows.
    Hooks run at random times and read the transcript with a random delay.
    """
    now = 1_000.0
    step = 0
    hooks: list[list[dict[str, Any]]] = []
    unread: list[tuple[str, str, float, int]] = []
    pairs: list[tuple[str, str]] = []
    pending: set[str] = set()
    written: set[str] = set()
    hook_rows: list[str] = []

    def at(seconds: float) -> str:
        return f"{int(seconds) // 3600:02d}:{int(seconds) // 60 % 60:02d}:{seconds % 60:09.6f}"

    def write(inv: str, own: tuple[str, str, dict[str, Any]] | None, reads: bool) -> None:
        rows = []
        while reads and unread and rng.random() < 0.8:
            name, kind, created, index = unread.pop(0)
            rows.append(_live_row(name, kind, at(int(created)), inv=inv, step_index=index))
            written.add(name)
            # A step that is read in a later turn does not name its own turn.
            if name.split("-")[1] == inv.split("-")[1]:
                pairs.append((f"begin-{inv.split('-')[1]}-hook", name))
        # PostToolUse writes the step of its own tool after the others.
        rows.sort(key=lambda row: own is not None and f"{row['event_id']}-hook" == own[0])
        if own is not None and own[0][: -len("-hook")] not in written:
            rows.append(_live_row(own[0], own[1], at(now), inv=inv, **own[2]))
            hook_rows.append(own[0])
        hooks.append(rows)

    before: list[str] = []
    for turn in range(3):
        inv, begin = f"inv-{turn}", f"begin-{turn}"
        step += 1  # The step of the prompt.
        now += rng.uniform(0.1, 1.5)
        asked = now
        now += rng.uniform(0.0, 0.9)
        write(inv, (f"{begin}-hook", "INVOCATION_STARTING", {"initial_num_steps": step}), True)
        pairs += [(name, f"{begin}-hook") for name in before]
        before = []
        for call in range(rng.randint(1, 3)):
            # The step of the first call can be older than the row of the turn's start.
            created = asked if call == 0 else now
            reply = f"reply-{turn}-{call}"
            kind = rng.choice(["LLM_RESPONSE", "LLM_ERROR"])
            unread.append((reply, kind, created, step))
            pairs += [(name, reply) for name in before]
            now += rng.uniform(0.05, 1.2)
            extra = {"source": "hook", "transcript_pending": True, "step_index": step}
            write(inv, (f"{reply}-hook", kind, extra), rng.random() < 0.5)
            before.append(reply)
            step += 1
            tools = []
            for number in range(rng.choice([0, 1, 1, 2, 3])):
                tool = f"tool-{turn}-{call}-{number}"
                unread.append((tool, "TOOL_COMPLETED", now, step))
                tools.append((tool, step))
                step += 1
            for tool, index in tools:
                now += rng.uniform(0.0, 0.7)
                write(inv, (f"{tool}-start-hook", "TOOL_STARTING", {"step_index": index}), False)
                pairs += [(reply, tool), (f"{tool}-start-hook", tool)]
            for tool, index in rng.sample(tools, len(tools)):
                now += rng.uniform(0.0, 0.7)
                extra = {"transcript_pending": True, "step_index": index}
                write(inv, (f"{tool}-hook", "TOOL_COMPLETED", extra), True)
                if tool not in written:
                    pending.add(f"{tool}-hook")
                before += [tool, f"{tool}-hook"]
        now += rng.uniform(0.1, 1.0)
        write(inv, (f"end-{turn}-hook", "INVOCATION_COMPLETED", {}), True)
        now += 1.0
    pairs += zip(hook_rows, hook_rows[1:])
    return hooks, pairs, {name for name in pending if name[: -len("-hook")] in written}


def _step(index: int, kind: str | None, **fields: Any) -> dict[str, Any]:
    """One transcript step; its created_at follows from the index."""
    step: dict[str, Any] = {
        "step_index": index,
        "created_at": f"2026-12-02T10:{index // 60 % 60:02d}:{index % 60:02d}.000000Z",
    }
    if kind is not None:
        step["type"] = kind
    step.update(fields)
    return step


def _jsonl(steps: list[dict[str, Any]]) -> bytes:
    return b"".join(json.dumps(step).encode("utf-8") + b"\n" for step in steps)


def _col(row: dict[str, Any], name: str) -> Any:
    """A row's JSON column (content, attributes, ...) as an object."""
    value = row.get(name)
    return json.loads(value) if isinstance(value, str) else value


def _random_steps(rng: random.Random, count: int, *, broken: bool) -> list[dict[str, Any]]:
    """Transcript steps of every kind; with `broken`, some of them fail to convert."""
    kinds = (
        "USER_INPUT",
        "user_input",
        "PLANNER_RESPONSE",
        "planner_response",
        "ERROR_MESSAGE",
        "RUN_COMMAND",
        "GENERIC",
        "generic",
        "VIEW_FILE",
        "SYSTEM_MESSAGE",
        "CHECKPOINT",
        "EPHEMERAL_MESSAGE",
        "",
        None,
    )
    names = ("run_command", "view_file", "grep_search")
    steps: list[dict[str, Any]] = []
    for index in range(count):
        kind = rng.choice(kinds)
        upper = str(kind or "").upper()
        step = _step(index, kind, content=f"step {index}")
        if upper == "PLANNER_RESPONSE":
            step["input_tokens"] = rng.randint(0, 50)
            if rng.random() < 0.7:
                step["tool_calls"] = [{"name": rng.choice(names)} for _ in range(rng.randint(1, 3))]
        elif upper in ("RUN_COMMAND", "ERROR_MESSAGE", "VIEW_FILE") and rng.random() < 0.5:
            # An explicit tool name; it also turns an error step into a denied tool call.
            step["tool_calls"] = [{"name": rng.choice(names)}]
        if rng.random() < 0.2:
            del step["step_index"]  # Keyed by a hash of the step instead.
        if broken and rng.random() < 0.25:
            if upper == "PLANNER_RESPONSE":
                step["input_tokens"] = "abc"  # Fails after the step opened its turn.
            else:
                step.pop("step_index", None)
                step["blob"] = object()  # Cannot be keyed: fails before opening a turn.
        steps.append(step)
    return steps


def _echo_steps(rng: random.Random, count: int) -> list[dict[str, Any]]:
    """Transcript steps with echoes: planner steps that only say an error.

    An echo is mostly followed by an ERROR_MESSAGE step, of its error or of
    another one, at times with steps that never become rows in between.
    """
    errors = ("stream reset", "quota exceeded")
    quiet = ("SYSTEM_MESSAGE", "CHECKPOINT", "EPHEMERAL_MESSAGE", "", None)
    steps: list[dict[str, Any]] = []
    while len(steps) < count:
        if rng.random() < 0.4:
            echo = _step(len(steps), "PLANNER_RESPONSE", content=f"API Error: {rng.choice(errors)}")
            if rng.random() < 0.1:
                echo["tool_calls"] = [{"name": "run_command"}]  # Then it is no echo.
            steps.append(echo)
            for _ in range(rng.choice((0, 0, 1, 2))):
                steps.append(_step(len(steps), rng.choice(quiet), content="quiet"))
            if rng.random() < 0.8:
                steps.append(_step(len(steps), "ERROR_MESSAGE", error=rng.choice(errors)))
            continue
        kind = rng.choice(("USER_INPUT", "PLANNER_RESPONSE", "ERROR_MESSAGE", "RUN_COMMAND", *quiet))
        fields = {"error": rng.choice(errors)} if kind == "ERROR_MESSAGE" else {"content": "Done."}
        step = _step(len(steps), kind, **fields)
        if rng.random() < 0.1:
            del step["step_index"]  # Keyed by a hash of the step instead.
        steps.append(step)
    return steps


# Runs `bqaa_agy.py` commands in a fresh interpreter, which has not called
# tempfile.gettempdir() yet. Arguments: the scripts dir, a dir for the control
# probe, and a dir to use in place of the default data dir, so that no real
# data is read; stdin: a JSON list of {"argv": [...], "env": {...}}. Every
# write is refused and recorded. Prints tempfile's temp dir at the start and,
# per command, its exit code, output, refused writes, the default data dirs it
# derived, and tempfile's temp dir after it.
_CLEAN_PROCESS_RUNNER = r"""
import builtins
import contextlib
import io
import json
import os
import sys
import tempfile
from pathlib import Path

before = tempfile.tempdir
scripts, control, elsewhere = sys.argv[1], sys.argv[2], sys.argv[3]
jobs = json.loads(sys.stdin.read())
writes = []
refuse = [True]
WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND


def watch(name, real, is_write):
    def wrapper(*args, **kwargs):
        if is_write(args, kwargs):
            target = str(args[0] if args else kwargs)
            writes.append(name + ":" + target)
            if refuse[0]:
                raise PermissionError(13, "write refused by the test", target)
        return real(*args, **kwargs)

    return wrapper


def open_flags(args, kwargs):
    return bool((args[1] if len(args) > 1 else kwargs["flags"]) & WRITE_FLAGS)


def open_mode(args, kwargs):
    mode = args[1] if len(args) > 1 else kwargs.get("mode", "r")
    return isinstance(mode, str) and any(ch in mode for ch in "wax+")


def always(args, kwargs):
    return True


os.open = watch("os.open", os.open, open_flags)
builtins.open = io.open = watch("open", io.open, open_mode)
for name in ("mkdir", "makedirs", "rename", "replace", "remove", "unlink",
             "rmdir", "chmod", "utime", "symlink", "link", "truncate"):
    if hasattr(os, name):
        setattr(os, name, watch("os." + name, getattr(os, name), always))

sys.path.insert(0, scripts)
import bqaa_agy
import config

derived = []
real_default = config._default_base_data_dir


def counting_default(*args, **kwargs):
    derived.append(str(real_default(*args, **kwargs)))
    return Path(elsewhere)


config._default_base_data_dir = counting_default
results = []
for job in jobs:
    os.environ.clear()
    os.environ.update(job["env"])
    del writes[:], derived[:]
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = bqaa_agy.main(job["argv"])
        except SystemExit as exc:
            rc = exc.code if isinstance(exc.code, int) else 2
        except Exception as exc:
            rc = repr(exc)
    results.append({
        "rc": rc,
        "out": out.getvalue(),
        "err": err.getvalue(),
        "writes": list(writes),
        "derived": list(derived),
        "tempdir": tempfile.tempdir,
    })
# Control: let a first gettempdir() call write its probe file into `control`.
os.environ["TMPDIR"] = control
del writes[:]
refuse[0] = False
tempfile.gettempdir()
print(json.dumps({"before": before, "results": results, "control": writes}))
"""


class InspectAndTailTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.tmpdir = self.root / "tmp"
        self.tmpdir.mkdir()
        self.workspace = self.root / "work" / "demo-app"
        self.workspace.mkdir(parents=True)
        self.config_path = self.home / "missing-bqaa.json"
        self.spool_dir = self.root / "spool"
        self.state_dir = self.root / "state"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    # -- helpers -----------------------------------------------------------

    def _env(self, *, unset: tuple[str, ...] = (), **extra: str) -> dict[str, str]:
        env = {
            "HOME": str(self.home),
            "TMPDIR": str(self.tmpdir),
            "PATH": os.environ.get("PATH", ""),
            "PYTHONDONTWRITEBYTECODE": "1",
            "BQAA_SPOOL_DIR": str(self.spool_dir),
            "BQAA_STATE_DIR": str(self.state_dir),
            "BQAA_CONFIG_PATH": str(self.config_path),
            "BQAA_DISABLE_PLUGIN_DATA_DISCOVERY": "1",
        }
        if os.name == "nt":
            env["USERPROFILE"] = str(self.home)
            env["TEMP"] = str(self.tmpdir)
            env["TMP"] = str(self.tmpdir)
            env["PYTHONUTF8"] = "1"
            # Windows environment names are case-insensitive: copy each one once.
            _want_upper = {"SYSTEMROOT", "SYSTEMDRIVE", "COMSPEC", "PATHEXT", "WINDIR"}
            _seen_upper = {k.upper() for k in env}
            for _k, _v in os.environ.items():
                _ku = _k.upper()
                if _ku in _want_upper and _ku not in _seen_upper:
                    env[_k] = _v
                    _seen_upper.add(_ku)
        env.update(extra)
        for key in unset:
            env.pop(key, None)
        return env

    def _common(self) -> list[str]:
        return ["--workspace", str(self.workspace), "--config", str(self.config_path)]

    def _main(
        self, argv: list[str], *, unset: tuple[str, ...] = (), **env_extra: str
    ) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, self._env(unset=unset, **env_extra), clear=True):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    rc = bqaa_agy.main([*argv, *self._common()])
                except SystemExit as exc:  # argparse usage errors
                    rc = exc.code if isinstance(exc.code, int) else 2
        return rc, out.getvalue(), err.getvalue()

    def _main_json(self, argv: list[str], **env_extra: str) -> dict[str, Any]:
        rc, out, err = self._main([*argv, "--json"], **env_extra)
        self.assertEqual(rc, 0, err or out)
        return json.loads(out)

    def _enqueue(self, rows: list[dict[str, Any]], *, dry_run: bool = True) -> list[Path]:
        return spool.enqueue_rows(_FixtureCfg(self.spool_dir, dry_run=dry_run), rows)

    def _write_transcript(self, conv: str, steps: list[dict[str, Any]]) -> Path:
        logs = self.root / "brain" / conv / ".system_generated" / "logs"
        logs.mkdir(parents=True, exist_ok=True)
        path = logs / "transcript_full.jsonl"
        path.write_bytes(
            b"".join(json.dumps(step).encode("utf-8") + b"\n" for step in steps)
        )
        return path

    def _write_state(
        self,
        conversation_id: str,
        transcript_path: str,
        *,
        updated_at: float,
        **extra: Any,
    ) -> Path:
        self.state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        path = self.state_dir / f"conv-{state._conv_digest(conversation_id)}.json"
        data: dict[str, Any] = {
            "version": 1,
            "conversation_id": conversation_id,
            "transcript_path": transcript_path,
            "updated_at": updated_at,
            "privacy_mode": "full",
            "trace_id": "",
        }
        data.update(extra)
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def _seed_dry_run_sessions(self) -> None:
        self._enqueue(_session_rows("sess-alpha", day="2026-11-30", trace_id=_OLD_TRACE))
        self._enqueue(_session_rows("sess-beta"))

    def _tail_lines(self, out: str) -> list[dict[str, Any]]:
        return [json.loads(line) for line in out.splitlines() if line.strip()]

    def _tree_snapshot(self) -> dict[str, tuple[int, int, int, int]]:
        snap: dict[str, tuple[int, int, int, int]] = {}
        for dirpath, dirnames, filenames in os.walk(self.root, followlinks=False):
            for name in [*dirnames, *filenames]:
                full = os.path.join(dirpath, name)
                st = os.lstat(full)
                snap[os.path.relpath(full, self.root)] = (
                    stat.S_IFMT(st.st_mode),
                    stat.S_IMODE(st.st_mode),
                    st.st_size,
                    st.st_mtime_ns,
                )
        return snap

    def _symlink_or_skip(self, target: Path, link: Path, *, is_dir: bool = False) -> None:
        try:
            os.symlink(str(target), str(link), target_is_directory=is_dir)
        except NotImplementedError as exc:
            self.skipTest(f"symlinks unavailable: {exc}")
        except OSError as exc:
            # ERROR_PRIVILEGE_NOT_HELD: Windows without Developer Mode or admin rights.
            if os.name == "nt" and getattr(exc, "winerror", None) == 1314:
                self.skipTest(f"symlinks need extra privileges on Windows: {exc}")
            raise

    def _write_dry_envelope(self, rows: list[dict[str, Any]], name: str) -> Path:
        """Writes raw rows as one dry-run spool envelope file and returns its path."""
        dest = self.spool_dir / "dry-run" / "dest-0000000000000000"
        dest.mkdir(mode=0o700, parents=True, exist_ok=True)
        (self.spool_dir / "dry-run").chmod(0o700)
        self.spool_dir.chmod(0o700)
        envelope = {"version": 1, "destination": {}, "enqueued_at": 1.0, "rows": rows}
        path = dest / name
        path.write_text(json.dumps(envelope), encoding="utf-8")
        return path

    def _follow(
        self, argv: list[str], on_first_sleep: Callable[[], None]
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        """Runs `tail --json`, calling `on_first_sleep` once before the second poll."""
        return self._follow_all(argv, [on_first_sleep])

    def _follow_all(
        self, argv: list[str], actions: list[Callable[[], None]]
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        """Runs `tail --json`, calling actions[i] before poll i + 2; more polls fail."""
        ti = _trace_inspector()
        calls: list[float] = []

        def fake_sleep(seconds: float) -> None:
            calls.append(seconds)
            if len(calls) > len(actions):
                raise AssertionError("tail kept polling after the expected events")
            actions[len(calls) - 1]()

        with mock.patch.object(ti, "_sleep", side_effect=fake_sleep):
            rc, out, err = self._main(["tail", "--json", "--interval", "0.01", *argv])
        self.assertEqual(rc, 0, err)
        lines = self._tail_lines(out)
        self.assertEqual(lines[-1]["kind"], "summary")
        return [line for line in lines if line["kind"] == "event"], lines[-1]

    def _follow_clock(
        self, actions: list[Callable[[], None]], max_wait: int
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        """Runs `tail --json --max-wait` on a fake clock; actions[i] runs at sleep i + 1."""
        ti = _trace_inspector()
        now = [100.0]
        sleeps: list[float] = []

        def fake_sleep(seconds: float) -> None:
            sleeps.append(seconds)
            if len(sleeps) <= len(actions):
                actions[len(sleeps) - 1]()
            now[0] += seconds

        with mock.patch.object(ti, "_sleep", side_effect=fake_sleep), mock.patch.object(
            ti, "_monotonic", side_effect=lambda: now[0]
        ):
            rc, out, err = self._main(
                ["tail", "--json", "--interval", "1", "--max-wait", str(max_wait)]
            )
        self.assertEqual(rc, 0, err)
        lines = self._tail_lines(out)
        self.assertEqual((lines[-1]["kind"], lines[-1]["stop_reason"]), ("summary", "max_wait"))
        self.assertEqual(len(sleeps), max_wait)
        return [line for line in lines if line["kind"] == "event"], lines[-1]

    def _live_rows(self, session_id: str) -> list[dict[str, Any]]:
        """_session_rows() two days later, with event ids of their own."""
        rows = _session_rows(session_id, day="2026-12-03")
        for number, row in enumerate(rows, 1):
            row["event_id"] = f"{session_id}-live{number}"
        return rows

    def _went_live_without_transcript(self, session_id: str) -> list[Path]:
        """Dry-run rows, newer live rows, and a live metadata_only hook state.

        Returns the live spool files. metadata_only state keeps only a hash of
        the transcript path, so the transcript cannot be found from it.
        """
        self._enqueue(_session_rows(session_id))
        live = self._enqueue(self._live_rows(session_id), dry_run=False)
        self._write_state(
            session_id,
            "",
            updated_at=_epoch("2026-12-03T09:00:00Z"),
            dry_run=False,
            privacy_mode="metadata_only",
            transcript_path_hash="ab" * 32,
        )
        return live

    # -- inspect: spool sources -------------------------------------------

    def test_inspect_dry_run_spool_text_timeline(self) -> None:
        self._seed_dry_run_sessions()
        rc, out, err = self._main(["inspect"])
        self.assertEqual(rc, 0, err)
        self.assertIn("Session: sess-beta", out)
        self.assertIn("Source: dry_run_spool", out)
        types = ("USER_MESSAGE_RECEIVED", "LLM_RESPONSE", "TOOL_COMPLETED")
        positions = [out.index(t) for t in types]
        self.assertEqual(positions, sorted(positions))
        self.assertIn(f"trace_id={_TRACE}", out)
        for needle in (
            "model=model-x",
            "prompt=2000",
            "uncached=1200",
            "cached=800",
            "output=150",
            "total=2150",
            "tool=run_command",
            "exit_code=2",
            "total=900ms",
            "total=1520ms",
            "status=ERROR",
            "error: Command exited with code 2",
            "preview: I will run the unit tests now.",
            "[REDACTED:github-token]",
        ):
            self.assertIn(needle, out)
        self.assertNotIn(_GH_TOKEN, out)
        self.assertNotIn("sess-alpha", out)
        self.assertNotIn(_OLD_TRACE, out)
        self.assertEqual(_unsafe_terminal_chars(out), [])

    def test_inspect_json_schema_and_counts(self) -> None:
        self._seed_dry_run_sessions()
        payload = self._main_json(["inspect"])
        self.assertEqual(set(payload), _INSPECT_KEYS)
        self.assertEqual(payload["action"], "inspect")
        self.assertIs(payload["ok"], True)
        self.assertEqual(payload["source"]["kind"], "dry_run_spool")
        self.assertTrue(payload["source"]["paths"])
        self.assertTrue(all(isinstance(p, str) for p in payload["source"]["paths"]))
        self.assertEqual(payload["session_id"], "sess-beta")
        self.assertEqual(payload["privacy_mode"], "full")
        self.assertEqual(payload["config_privacy_mode"], "full")
        self.assertEqual(
            (payload["total_events"], payload["matched_events"], payload["event_count"]),
            (3, 3, 3),
        )
        self.assertEqual(payload["limit"], 100)
        self.assertEqual(payload["warnings"], [])
        events = payload["events"]
        for event in events:
            self.assertEqual(set(event), _EVENT_KEYS)
            self.assertEqual(event["privacy_mode"], "full")
            self.assertEqual(event["session_id"], "sess-beta")
            self.assertEqual(event["trace_id"], _TRACE)
        self.assertEqual([e["index"] for e in events], [1, 2, 3])
        self.assertEqual(
            [e["event_type"] for e in events],
            ["USER_MESSAGE_RECEIVED", "LLM_RESPONSE", "TOOL_COMPLETED"],
        )
        user, reply, tool = events
        self.assertNotIn(_GH_TOKEN, user["preview"])
        self.assertIn("[REDACTED:github-token]", user["preview"])
        self.assertGreaterEqual(user["redactions"], 1)
        self.assertEqual(user["content_keys"], ["text_summary"])
        self.assertEqual(reply["model"], "model-x")
        self.assertEqual(
            reply["tokens"],
            {"prompt": 2000, "uncached_input": 1200, "cached": 800, "output": 150, "total": 2150},
        )
        self.assertEqual(reply["latency_ms"], {"total_ms": 900})
        self.assertEqual(reply["preview"], "I will run the unit tests now.")
        self.assertEqual(tool["tool"], "run_command")
        self.assertEqual(tool["exit_code"], 2)
        self.assertEqual(tool["status"], "ERROR")
        self.assertEqual(tool["latency_ms"], {"total_ms": 1520})
        self.assertEqual(tool["tokens"], {})
        self.assertEqual(tool["error_message"], "Command exited with code 2")
        self.assertEqual(tool["event_id"], "sess-beta-e3")
        self.assertEqual(tool["span_id"], "3333333333333333")
        self.assertIs(tool["is_truncated"], False)

    def test_live_tool_turn_is_in_order_without_the_replaced_provisional_rows(self) -> None:
        for rows in _live_tool_turn():
            self._enqueue(rows)
        for mode in ("full", "metadata_only"):
            with self.subTest(mode=mode):
                payload = self._main_json(["inspect", "--privacy-mode", mode])
                events = payload["events"]
                self.assertEqual([e["event_id"] for e in events], _LIVE_TOOL_TURN_ORDER)
                self.assertEqual((payload["total_events"], payload["provisional_hidden"]), (11, 2))
                self.assertFalse(any(e["provisional"] for e in events))
                run = events[_LIVE_TOOL_TURN_ORDER.index("run-end")]
                self.assertEqual((run["status"], run["exit_code"]), ("ERROR", 2))
                # A row moves, but keeps the time it was written with.
                self.assertEqual(run["timestamp"], "2026-12-29T18:58:55.000000Z")
        # A filter does not bring a replaced row back.
        tools = self._main_json(["inspect", "--event-type", "TOOL_COMPLETED"])
        self.assertEqual([e["event_id"] for e in tools["events"]], ["read-end", "run-end"])
        rc, out, err = self._main(["inspect"])
        self.assertEqual(rc, 0, err)
        self.assertEqual(out.count("TOOL_COMPLETED"), 2)
        self.assertIn("2 provisional rows hidden", out)
        self.assertNotIn("provisional=yes", out)

    def test_provisional_tool_row_without_its_transcript_row_is_labeled(self) -> None:
        # All but the last hook: the transcript row of the command is not here yet.
        for rows in _live_tool_turn()[:-1]:
            self._enqueue(rows)
        payload = self._main_json(["inspect"])
        events = payload["events"]
        self.assertEqual([e["event_id"] for e in events], [*_LIVE_TOOL_TURN_ORDER[:7], "run-hook"])
        self.assertEqual([e["event_id"] for e in events if e["provisional"]], ["run-hook"])
        self.assertEqual(payload["provisional_hidden"], 1)
        rc, out, err = self._main(["inspect"])
        self.assertEqual(rc, 0, err)
        self.assertEqual(out.count("provisional=yes"), 1)
        self.assertIn("1 provisional row hidden", out)
        # The hook row of a model call is labeled too, and never hidden: not for the
        # transcript row of a tool call either, here with the same step.
        self._enqueue([
            _live_row(
                "hook-reply", "LLM_RESPONSE", "18:59:01.5", step_index=3, transcript_pending=True
            )
        ])
        self._enqueue(_live_tool_turn()[-1])
        payload = self._main_json(["inspect"])
        labeled = [e["event_id"] for e in payload["events"] if e["provisional"]]
        self.assertEqual(labeled, ["hook-reply"])
        self.assertEqual(payload["provisional_hidden"], 2)

    def test_order_moves_no_row_to_another_turn(self) -> None:
        turn = [row for rows in _live_tool_turn() for row in rows]
        # The next turn writes a step that the first one left behind, and its
        # transcript started over, so it has a step 3 of its own.
        nxt = {"inv": "inv-2"}
        turn += [
            _live_row("late", "LLM_RESPONSE", "18:59:01", step_index=5, **nxt),
            _live_row("begin2", "INVOCATION_STARTING", "18:59:30.5", initial_num_steps=6, **nxt),
            _live_row("ask2", "LLM_RESPONSE", "18:59:30", step_index=7, **nxt),
            _live_row("run2-start", "TOOL_STARTING", "18:59:33.5", step_index=3, **nxt),
            _live_row("run2-end", "TOOL_COMPLETED", "18:59:32", step_index=3, **nxt),
        ]
        self._write_dry_envelope(turn, "outbox-1-turns.json")
        payload = self._main_json(["inspect"])
        self.assertEqual(
            [e["event_id"] for e in payload["events"]],
            [
                *_LIVE_TOOL_TURN_ORDER[:9],
                "late",
                *_LIVE_TOOL_TURN_ORDER[9:],
                "begin2",
                "ask2",
                "run2-start",
                "run2-end",
            ],
        )

    def test_steps_of_one_second_are_in_the_order_of_their_steps(self) -> None:
        # PostToolUse writes the other steps that it read before the step of its tool.
        self._enqueue([_live_row("start", "TOOL_STARTING", "18:59:00.4", step_index=2)])
        self._enqueue([
            _live_row("reply", "LLM_RESPONSE", "18:59:00", step_index=3),
            _live_row("tool", "TOOL_COMPLETED", "18:59:00", step_index=2),
        ])
        events = self._main_json(["inspect"])["events"]
        self.assertEqual([e["event_id"] for e in events], ["start", "tool", "reply"])

    def _listed(self, *files: list[dict[str, Any]]) -> list[str]:
        """The event ids that `inspect` lists for rows written one file after the other."""
        shutil.rmtree(self.spool_dir, ignore_errors=True)
        for rows in files:
            self._enqueue(rows)
        return [e["event_id"] for e in self._main_json(["inspect"])["events"]]

    def test_hook_row_of_a_reply_stays_before_the_tools_that_the_reply_asked_for(self) -> None:
        for kind in ("LLM_RESPONSE", "LLM_ERROR"):
            for mark in ({"source": "hook", "transcript_pending": True}, {"source": "hook"}):
                with self.subTest(kind=kind, mark=mark):
                    listed = self._listed(
                        [_live_row("begin", "INVOCATION_STARTING", "21:39:10.5", initial_num_steps=1)],
                        [_live_row("reply", kind, "21:39:14.031797", step_index=1, **mark)],
                        [_live_row("start", "TOOL_STARTING", "21:39:14.250668", step_index=2)],
                        [
                            _live_row("tool", "TOOL_COMPLETED", "21:39:11", step_index=2),
                            _live_row("end", "INVOCATION_COMPLETED", "21:39:16.5"),
                        ],
                    )
                    self.assertEqual(listed, ["begin", "reply", "start", "tool", "end"])

    def test_reply_comes_after_every_tool_before_it_that_ended_in_its_second(self) -> None:
        # Step 3 is over before step 2, and no transcript row of either is here.
        ended = {"transcript_pending": True}
        for kind in ("LLM_RESPONSE", "LLM_ERROR"):
            with self.subTest(kind=kind):
                listed = self._listed(
                    [_live_row("short", "TOOL_COMPLETED", "21:39:14.3", step_index=3, **ended)],
                    [_live_row("long", "TOOL_COMPLETED", "21:39:14.6", step_index=2, **ended)],
                    [_live_row("reply", kind, "21:39:14", step_index=4)],
                    [_live_row("end", "INVOCATION_COMPLETED", "21:39:14.9")],
                )
                self.assertEqual(listed, ["short", "long", "reply", "end"])

    def test_hook_rows_keep_the_order_of_their_times(self) -> None:
        # A call that ends late moves the transcript reply after it, and no hook row.
        for mark in ({"source": "hook", "transcript_pending": True}, {"source": "hook"},
                     {"transcript_pending": True}):
            with self.subTest(mark=mark):
                listed = self._listed(
                    [_live_row("begin", "INVOCATION_STARTING", "21:39:10.5", initial_num_steps=1)],
                    [_live_row("start", "TOOL_STARTING", "21:39:12.5", step_index=2)],
                    [
                        _live_row("reply", "LLM_RESPONSE", "21:39:14", step_index=3),
                        _live_row("short", "TOOL_COMPLETED", "21:39:16.2", step_index=4,
                                  transcript_pending=True),
                    ],
                    [_live_row("hook-reply", "LLM_RESPONSE", "21:39:16.6", step_index=5, **mark)],
                    [_live_row("long", "TOOL_COMPLETED", "21:39:20.4", step_index=2,
                               transcript_pending=True)],
                    [_live_row("tool", "TOOL_COMPLETED", "21:39:11", step_index=2)],
                    [_live_row("end", "INVOCATION_COMPLETED", "21:39:21.5")],
                )
                listed.remove("reply")
                self.assertEqual(listed, ["begin", "start", "short", "hook-reply", "tool", "end"])

    def test_reply_is_not_moved_after_the_tools_that_it_asked_for(self) -> None:
        # The step of the first reply has no time, so its row has the time it was written.
        listed = self._listed(
            [_live_row("begin", "INVOCATION_STARTING", "21:39:10.5", initial_num_steps=1)],
            [_live_row("start", "TOOL_STARTING", "21:39:14.2", step_index=2)],
            [
                _live_row("reply", "LLM_RESPONSE", "21:39:14.5", step_index=1),
                _live_row("hook", "TOOL_COMPLETED", "21:39:14.6", step_index=2,
                          transcript_pending=True),
            ],
            [
                _live_row("tool", "TOOL_COMPLETED", "21:39:11", step_index=2),
                _live_row("next", "LLM_RESPONSE", "21:39:14", step_index=3),
                _live_row("end", "INVOCATION_COMPLETED", "21:39:15.5"),
            ],
        )
        self.assertEqual(listed, ["begin", "start", "reply", "tool", "next", "end"])

    def test_second_copy_of_a_reply_stays_with_the_first(self) -> None:
        # `import` writes a reply again that the hooks have written.
        copy = _live_row("reply", "LLM_RESPONSE", "21:39:14", step_index=3, inv="imported")
        listed = self._listed(
            [_live_row("start", "TOOL_STARTING", "21:39:14.2", step_index=2)],
            [_live_row("tool", "TOOL_COMPLETED", "21:39:11", step_index=2)],
            [_live_row("reply", "LLM_RESPONSE", "21:39:14", step_index=3)],
            [_live_row("end", "INVOCATION_COMPLETED", "21:39:15.5"), copy],
        )
        self.assertEqual(listed, ["start", "tool", "reply", "reply", "end"])

    def test_steps_of_one_second_in_one_file_follow_the_reply_that_asked(self) -> None:
        # PostToolUse for step 2 also read steps 3 and 4, and writes its own step last.
        listed = self._listed(
            [_live_row("start", "TOOL_STARTING", "21:39:13.9", step_index=2)],
            [
                _live_row("reply", "LLM_RESPONSE", "21:39:14", step_index=3),
                _live_row("denied", "TOOL_COMPLETED", "21:39:14", step_index=4),
                _live_row("tool", "TOOL_COMPLETED", "21:39:14", step_index=2),
            ],
        )
        self.assertEqual(listed, ["start", "tool", "reply", "denied"])

    def test_transcript_row_written_in_a_later_turn_or_by_import_stays_with_its_call(self) -> None:
        first = [
            [_live_row("begin", "INVOCATION_STARTING", "21:39:10.5", initial_num_steps=1)],
            [_live_row("start", "TOOL_STARTING", "21:39:12.5", step_index=2)],
            [
                _live_row(
                    "hook", "TOOL_COMPLETED", "21:39:12.9", step_index=2, transcript_pending=True
                )
            ],
            [_live_row("end", "INVOCATION_COMPLETED", "21:39:13.5")],
        ]
        # The next turn can count its steps from 0 again. Then only the time tells.
        for inv, first_step in (("inv-2", 4), ("inv-2", 1), ("inv-2", 0), ("imported", 4)):
            with self.subTest(inv=inv, first_step=first_step):
                shutil.rmtree(self.spool_dir, ignore_errors=True)
                # The names that hooks give their files are after those of other writers.
                for number, rows in enumerate(first):
                    spool.enqueue_rows(
                        _FixtureCfg(self.spool_dir, dry_run=True),
                        rows,
                        batch_id=f"176704435{number:04d}-abcdef01",
                    )
                self._enqueue([
                    _live_row("ask", "LLM_RESPONSE", "21:39:11", step_index=1, inv=inv),
                    _live_row("tool", "TOOL_COMPLETED", "21:39:11", step_index=2, inv=inv),
                    _live_row("begin2", "INVOCATION_STARTING", "21:39:20.5", inv="inv-2",
                              initial_num_steps=first_step),
                ])
                payload = self._main_json(["inspect"])
                self.assertEqual(
                    [e["event_id"] for e in payload["events"]],
                    ["begin", "ask", "start", "tool", "end", "begin2"],
                )
                self.assertEqual(payload["provisional_hidden"], 1)

    def test_transcript_that_started_over_hides_no_tool_row_of_the_new_turn(self) -> None:
        nxt = {"inv": "inv-2"}
        turns = [
            *_live_tool_turn(),
            [_live_row("begin2", "INVOCATION_STARTING", "18:59:30.5", initial_num_steps=6, **nxt)],
            [_live_row("start2", "TOOL_STARTING", "18:59:31.2", step_index=2, **nxt)],
            [
                # Its steps count from 0 again, so they are below initial_num_steps.
                _live_row("ask2", "LLM_RESPONSE", "18:59:30", step_index=1, **nxt),
                _live_row(
                    "hook2", "TOOL_COMPLETED", "18:59:31.5", step_index=2, exit_code=2,
                    transcript_pending=True, tool_call_id="tc-2", **nxt,
                ),
            ],
        ]
        ids = self._listed(*turns)
        self.assertEqual(ids, [*_LIVE_TOOL_TURN_ORDER, "begin2", "ask2", "start2", "hook2"])
        payload = self._main_json(["inspect"])
        self.assertEqual(payload["provisional_hidden"], 2)
        self.assertEqual(
            [(e["event_id"], e["status"]) for e in payload["events"] if e["provisional"]],
            [("hook2", "ERROR")],
        )
        nxt |= {"step_index": 2, "exit_code": 2, "tool_call_id": "tc-2"}
        tool2 = _live_row("tool2", "TOOL_COMPLETED", "18:59:30", **nxt)
        self._enqueue([tool2])
        payload = self._main_json(["inspect"])
        self.assertEqual(
            [e["event_id"] for e in payload["events"]],
            [*_LIVE_TOOL_TURN_ORDER, "begin2", "ask2", "start2", "tool2"],
        )
        self.assertEqual(payload["provisional_hidden"], 3)

    _DRY_RUN = {"BQAA_TRACE_ENABLED": "1", "BQAA_DRY_RUN": "1", "BQAA_PROJECT_ID": "demo"}

    def _import(self, transcript_path: Path) -> None:
        """Imports a transcript of the session that _run_hook writes."""
        argv = ["import", str(transcript_path), "--conversation-id", "conv-hooks"]
        rc, out, err = self._main(argv, **self._DRY_RUN)
        self.assertEqual(rc, 0, err or out)

    def _start_hooks(self, privacy_mode: str) -> None:
        """Forgets the hooks that ran before, and sets the privacy mode of the next ones."""
        shutil.rmtree(self.spool_dir, ignore_errors=True)
        shutil.rmtree(self.state_dir, ignore_errors=True)
        self.config_path.write_text(json.dumps({"privacy_mode": privacy_mode}), encoding="utf-8")

    def _run_hook(self, event: str, transcript_path: Path, **payload: Any) -> None:
        """Runs one hook of a dry-run session, which writes its rows to the spool."""
        env = self._env(**self._DRY_RUN, BQAA_NO_SPAWN_DRAINER="1")
        hook_entrypoint.handle_hook(
            event,
            {
                "conversationId": "conv-hooks",
                "workspacePaths": [str(self.workspace)],
                "transcriptPath": str(transcript_path),
                **payload,
            },
            env=env,
        )

    def _now(self) -> str:
        """The time, after that of all rows so far, also if the clock is coarse."""
        time.sleep(0.02)
        return schema.iso_timestamp()

    @contextlib.contextmanager
    def _hooks_at_set_times(
        self, log: Path, mode: str = "full"
    ) -> Iterator[tuple[Callable[..., None], Any]]:
        """Gives a function that runs a hook at a second of a day, and one for that time.

        The hooks are those of a new session, whose transcript is empty.
        """
        self._start_hooks(mode)
        log.write_bytes(b"")
        begin, clock = datetime(2026, 12, 29, tzinfo=timezone.utc), [0.0]
        iso_timestamp = schema.iso_timestamp

        def at(second: float) -> str:
            return iso_timestamp(begin + timedelta(seconds=second))

        def hook(second: float, event: str, **payload: Any) -> None:
            clock[0] = second
            self._run_hook(event, log, **payload)

        def now_ms() -> int:
            return round((begin.timestamp() + clock[0]) * 1000)

        def stamp(value: Any = None) -> str:
            return iso_timestamp(value) if value else at(clock[0])

        with mock.patch.object(hook_entrypoint, "_now_ms", now_ms):
            with mock.patch.object(schema, "iso_timestamp", stamp):
                yield hook, at

    def _tool_ends(self) -> tuple[list[tuple[Any, ...]], int]:
        """What `inspect` shows of each tool end, the same in `tail`, and its hidden count."""
        shown = ("tool", "status", "exit_code", "provisional")
        payload = self._main_json(["inspect"])
        rc, out, err = self._main(["tail", "--once", "--json"])
        self.assertEqual(rc, 0, err)
        listed, tailed = (
            [tuple(e[k] for k in shown) for e in events if e["event_type"] == "TOOL_COMPLETED"]
            for events in (payload["events"], [e for e in self._tail_lines(out) if "tool" in e])
        )
        self.assertEqual(listed, tailed)
        return listed, payload["provisional_hidden"]

    def test_failed_command_stays_when_a_new_transcript_reuses_its_step(self) -> None:
        old, new = self.root / "old.jsonl", self.root / "new.jsonl"
        run = {"stepIdx": 2, "toolCall": {"name": "run_command", "id": "tc-1"}}
        read = {"stepIdx": 2, "toolCall": {"name": "read_file", "id": "tc-2"}}
        for mode in ("full", "metadata_only"):
            with self.subTest(mode=mode):
                self._start_hooks(mode)
                old.write_bytes(b"")
                self._run_hook("PreToolUse", old, **run)
                self._run_hook(
                    "PostToolUse", old, **run, error="", result="Command exited with code 2."
                )
                new.write_bytes(_jsonl([_step(2, "GENERIC", content="text of the file")]))
                self._run_hook("PreToolUse", new, **read)
                self._run_hook("PostToolUse", new, **read, error="", result="text of the file")
                self.assertEqual(
                    self._tool_ends(),
                    ([("run_command", "ERROR", 2, True), ("read_file", "OK", None, False)], 0),
                )

    def test_late_transcript_step_without_an_exit_code_keeps_the_known_one(self) -> None:
        run = {"stepIdx": 3, "toolCall": {"name": "run_command", "id": "tc-1"}}
        failed = "Command exited with code 2.\n\nCommand output:\nboom"
        # (content of the step that comes late) -> (status, exit code)
        cases = {
            "": ("ERROR", 2),
            "boom": ("ERROR", 2),
            # The step's own exit code wins.
            "Command exited with code 0.\n\nCommand output:\nok": ("OK", 0),
            "Command exited with code 7.\n\nCommand output:\nboom": ("ERROR", 7),
        }
        for mode in ("full", "metadata_only"):
            for content, (status, code) in cases.items():
                with self.subTest(mode=mode, content=content):
                    self._start_hooks(mode)
                    log = self.root / "late.jsonl"
                    log.write_bytes(b"")
                    self._run_hook("PreToolUse", log, **run)
                    self._run_hook("PostToolUse", log, **run, error="", result=failed)
                    self.assertEqual(self._tool_ends(), ([("run_command", "ERROR", 2, True)], 0))
                    log.write_bytes(_jsonl([_step(3, "GENERIC", content=content)]))
                    self._run_hook("Stop", log, terminationReason="COMPLETED", fullyIdle=True)
                    self.assertEqual(
                        self._tool_ends(), ([("run_command", status, code, False)], 1)
                    )

    def test_import_of_an_older_step_again_hides_no_failure_of_a_newer_call(self) -> None:
        passed = "Command exited with code 0.\n\nCommand output:\nok"
        failed = "Command exited with code 2.\n\nCommand output:\nboom"
        old, new = self.root / "old.jsonl", self.root / "new.jsonl"
        call = {"stepIdx": 3, "error": ""}
        one = {**call, "toolCall": {"name": "run_command", "id": "tc-old"}}
        two = {**call, "toolCall": {"name": "run_command", "id": "tc-new"}}
        ok, left = ("run_command", "OK", 0, False), ("run_command", "ERROR", 2, True)
        # A step without a time gets the time at which its row is written.
        for created in ({}, {"created_at": None}):
            with self.subTest(created=created):
                self._start_hooks("full")
                first = _step(3, "RUN_COMMAND", content=passed, **created)
                old.write_bytes(_jsonl([first]))
                self._run_hook("PreToolUse", old, **one)
                self._run_hook("PostToolUse", old, **one, result=passed)
                new.write_bytes(b"")
                self._run_hook("PreToolUse", new, **two)
                self._run_hook("PostToolUse", new, **two, result=failed)
                self.assertEqual(self._tool_ends(), ([ok, left], 0))
                self._import(old)
                listed, hidden = self._tool_ends()
                self.assertCountEqual(listed, [ok, ok, left])
                self.assertEqual(hidden, 0)
        # The step of the newer call has the same event ID, and was created in its turn.
        self._start_hooks("full")
        old.write_bytes(_jsonl([_step(3, "RUN_COMMAND", content=passed)]))
        self._run_hook("PostToolUse", old, **one, result=passed)
        self._run_hook("PreInvocation", new, invocationNum=0, initialNumSteps=1)
        created = self._now()
        self._run_hook("PreToolUse", new, **two)
        self._run_hook("PostToolUse", new, **two, result=failed)
        self._import(old)
        later = _step(3, "RUN_COMMAND", content=failed, created_at=created)
        new.write_bytes(_jsonl([later]))
        self._import(new)
        listed, hidden = self._tool_ends()
        self.assertCountEqual(listed, [ok, ok, ("run_command", "ERROR", 2, False)])
        self.assertEqual(hidden, 1)

    def test_import_of_a_step_hides_only_a_failure_that_is_known_to_be_the_same(self) -> None:
        result = "Command exited with code {}.\n\nCommand output:\ntext"
        run = {"stepIdx": 3, "error": "", "toolCall": {"name": "run_command", "id": "tc-new"}}
        log = self.root / "log.jsonl"
        # The spool has no row of an older call with this step. The hooks of the turn and of
        # the tool run at 2.5, 4.2 and 6.2 s.
        # (when the step was created, its exit code, whether the turn's start is known) -> hidden
        cases = (
            (1, 0, True, 0),
            (1, 2, True, 0),
            (4, 0, True, 0),
            (4, 7, True, 0),
            (4, 2, True, 1),
            (4, 2, False, 0),
            (7, 2, True, 0),
            (None, 2, True, 0),
            # A timeout has no code, so it is not known to be the failure that the hook saw.
            (4, None, True, 0),
            (6, None, True, 0),
        )
        for number, (created, code, known, hidden) in enumerate(cases):
            mode = ("full", "metadata_only")[number % 2]
            case = {"mode": mode, "created": created, "code": code, "known": known}
            with self.subTest(**case), self._hooks_at_set_times(log, mode) as (hook, at):
                if known:
                    hook(2.5, "PreInvocation", invocationNum=0, initialNumSteps=1)
                hook(4.2, "PreToolUse", **run)
                hook(6.2, "PostToolUse", **run, result=result.format(2))
                hook(7.5, "PostInvocation", invocationNum=0)
                told = {"status": "ERROR", "error": "Command timed out", "content": ""}
                told = told if code is None else {"content": result.format(code)}
                created_at = at(created) if created else None
                log.write_bytes(_jsonl([_step(3, "RUN_COMMAND", **told, created_at=created_at)]))
                self._import(log)
                status = "OK" if code == 0 else "ERROR"
                left = ("run_command", "ERROR", 2, True)
                found = [("run_command", status, code, False), left][: 2 - hidden]
                listed, count = self._tool_ends()
                self.assertCountEqual(listed, found)
                self.assertEqual(count, hidden)

    def test_start_without_a_step_keeps_the_failure_of_an_earlier_call(self) -> None:
        log = self.root / "log.jsonl"
        passed = "Command exited with code 0.\n\nCommand output:\nok"
        ids = [(a, b) for a in ({}, {"id": "tc-a"}) for b in ({"id": "tc-b"}, {})]
        # The first call ends at 5.2 s, maybe in the second in which the next step is created.
        # The start of the second call has no step, or is missing.
        times = [(created, start) for created in (6, 5) for start in (True, False)]
        for (created, start), (first_id, second_id) in itertools.product(times, ids):
            case = {"created": created, "start": start, "first": first_id, "second": second_id}
            with self.subTest(**case), self._hooks_at_set_times(log) as (hook, at):
                one = {"stepIdx": 3, "toolCall": {"name": "run_command", **first_id}}
                two = {"toolCall": {"name": "run_command", **second_id}}
                hook(4.2, "PreToolUse", **one)
                hook(5.2, "PostToolUse", **one, error="", result="Command exited with code 2.")
                step = _step(3, "RUN_COMMAND", content=passed, created_at=at(created))
                log.write_bytes(_jsonl([step]))
                if start:
                    hook(6.3, "PreToolUse", **two)
                hook(6.8, "PostToolUse", **two, stepIdx=3, error="", result=passed)
                shown = [("run_command", "ERROR", 2, True), ("run_command", "OK", 0, False)]
                self.assertEqual(self._tool_ends(), (shown, 0))

    def _fail_step_3(self, log: Path, *hooks: tuple[str, dict[str, Any]]) -> None:
        """Runs a turn whose command failed at step 3, which the transcript never got."""
        run = {"stepIdx": 3, "toolCall": {"name": "run_command", "id": "tc-a"}}
        failed = {"error": "", "result": "Command exited with code 2."}
        self._run_hooks(log, *hooks, ("PreToolUse", run), ("PostToolUse", {**run, **failed}))
        self._stop(log)
        self._run_hook("PreInvocation", log, invocationNum=0, initialNumSteps=1)

    def _spool_rows(self) -> list[dict[str, Any]]:
        files = sorted(self.spool_dir.rglob("*.json"))
        return [row for path in files for row in json.loads(path.read_text("utf-8"))["rows"]]

    def _transcript_tool_rows(self) -> list[dict[str, Any]]:
        """The attributes of the tool rows from the transcript, as they are in the spool."""
        ends = [row for row in self._spool_rows() if row["event_type"] == "TOOL_COMPLETED"]
        found = [{**_col(row, "attributes"), "latency": row["latency_ms"]} for row in ends]
        return [attrs for attrs in found if not attrs.get("transcript_pending")]

    def test_end_takes_nothing_from_an_earlier_call_with_its_step(self) -> None:
        log = self.root / "log.jsonl"
        passed = "Command exited with code 0."
        # The names differ or not, and the start of the second call has no step or is missing.
        calls = ({}, {"name": True}, {"name": True, "id": "tc-b"})
        cases = itertools.product(calls, (True, False), (True, False))
        for number, (sent, started, late) in enumerate(cases):
            name = ("bash", "run_command")[(number + number // 2) % 2]
            with self.subTest(name=name, sent=sent, started=started, late=late):
                self._fail_step_3(log)
                if started:
                    self._run_hook("PreToolUse", log, toolCall={"name": name, "id": "tc-b"})
                created = schema.iso_timestamp()[: len("2026-12-29T21:39:10")] + "Z"
                step = _step(3, "GENERIC", status="DONE", content=passed, created_at=created)
                log.write_bytes(b"" if late else _jsonl([step]))
                call = {"toolCall": {**sent, "name": name}} if sent else {}
                self._run_hook("PostToolUse", log, stepIdx=3, **call, error="", result=passed)
                if late:
                    log.write_bytes(_jsonl([step]))
                    self._run_hook("Stop", log, terminationReason="COMPLETED", fullyIdle=True)
                (row,) = self._transcript_tool_rows()
                self.assertEqual(row.get("tool_call_id") or "", sent.get("id", ""))
                # Only the ID leads to the start of this call.
                self.assertEqual(row["latency"] is not None, started and "id" in sent)
                listed, hidden = self._tool_ends()
                self.assertEqual(listed[0], ("run_command", "ERROR", 2, True))
                # Only the output of a tool known to run commands gives an exit code.
                code = 0 if sent else None
                self.assertEqual({row[1:3] for row in listed[1:]}, {("OK", code)})
                self.assertEqual(len(listed) + hidden, 3 if late else 2)
                if "id" in sent:  # Its own provisional row. Without IDs, the time decides.
                    self.assertEqual(hidden, int(late))

    def test_step_of_another_call_takes_neither_its_code_nor_its_id(self) -> None:
        log = self.root / "log.jsonl"
        second = {"toolCall": {"name": "bash", "id": "tc-b"}}
        kept = ("run_command", "ERROR", 2, True)
        # (what the step tells of its call, whether that is the failed one)
        cases: tuple[tuple[dict[str, Any], bool], ...] = (
            ({"tool_calls": [{"name": "bash", "id": "tc-b"}]}, False),
            ({"tool_calls": [{"name": "run_command", "id": "tc-b"}]}, False),
            ({"tool_calls": [{"name": "bash", "id": "tc-a"}]}, False),
            ({"tool_calls": [{"name": "bash"}]}, False),
            # It can be the failed one, or the second one.
            ({"tool_calls": [{"name": "run_command"}]}, False),
            ({}, False),
            ({"tool_calls": [{"name": "run_command", "id": "tc-a"}]}, True),
        )
        for hooks in (("PreToolUse", "PostToolUse"), ("PreToolUse",), ("PostToolUse",)):
            for told, same in cases:
                with self.subTest(hooks=hooks, told=told):
                    self._fail_step_3(log)
                    for event in hooks:
                        end = {"error": "", "result": "Command exited with code 0."}
                        self._run_hook(event, log, **second, **(end if "Post" in event else {}))
                    step = {"step_index": 3, "type": "GENERIC", "status": "DONE", "content": "ok"}
                    log.write_bytes(_jsonl([{**step, **told}]))
                    self._run_hook("Stop", log, terminationReason="COMPLETED", fullyIdle=True)
                    (row,) = self._transcript_tool_rows()
                    found = (row.get("tool_call_id"), row.get("exit_code"))
                    self.assertEqual(found, ("tc-a", 2) if same else (None, None))
                    listed, hidden = self._tool_ends()
                    self.assertEqual(kept in listed, not same)
                    self.assertEqual(hidden, int(same))

    def test_call_keeps_its_step_next_to_a_start_without_a_step(self) -> None:
        log = self.root / "log.jsonl"
        call = {"name": "run_command", "id": "tc-a"}
        other = ("PreToolUse", {"toolCall": {"name": "bash", "id": "tc-b"}})
        start = ("PreToolUse", {"stepIdx": 3, "toolCall": call})
        end = {"stepIdx": 3, "error": "", "result": "Command exited with code 2."}
        named = ("PostToolUse", {**end, "toolCall": call})
        cases = (
            # The other call starts while the first runs, or between two reports of its end.
            ((start, other, ("PostToolUse", end)), 2),
            ((named, other, named), 2),
            # The last report counts, also if it gives no code.
            ((start, named, ("PostToolUse", {**end, "toolCall": call, "result": "ok"})), None),
            # The end has no step, but the start had.
            ((start, ("PostToolUse", {"toolCall": call, "error": "", "result": "ok"})), None),
        )
        for hooks, code in cases:
            with self.subTest(hooks=hooks):
                self._start_hooks("full")
                log.write_bytes(b"")
                self._run_hook("PreInvocation", log, invocationNum=0, initialNumSteps=1)
                for event, payload in hooks:
                    self._run_hook(event, log, **payload)
                step = {"step_index": 3, "type": "GENERIC", "status": "DONE", "content": "ok"}
                log.write_bytes(_jsonl([step]))
                self._run_hook("Stop", log, terminationReason="COMPLETED", fullyIdle=True)
                (row,) = self._transcript_tool_rows()
                self.assertEqual((row.get("tool_call_id"), row.get("exit_code")), ("tc-a", code))

    def _run_hooks(self, log: Path, *hooks: tuple[str, dict[str, Any]]) -> None:
        """Runs the hooks of a new session, whose transcript is empty."""
        self._start_hooks("full")
        log.write_bytes(b"")
        self._run_hook("PreInvocation", log, invocationNum=0, initialNumSteps=1)
        for event, payload in hooks:
            self._run_hook(event, log, **payload)

    def _stop(self, log: Path, *steps: dict[str, Any]) -> None:
        """Writes the steps to the transcript, and ends the turn."""
        log.write_bytes(_jsonl(list(steps)))
        self._run_hook("Stop", log, terminationReason="COMPLETED", fullyIdle=True)

    def test_end_without_a_start_or_an_id_is_of_no_known_call(self) -> None:
        log = self.root / "log.jsonl"
        run = {"stepIdx": 3, "error": ""}
        failed, passed = "Command exited with code 2.", "Command exited with code 0."
        named = {"name": "run_command", "id": "tc-a"}
        for late in (False, True):
            with self.subTest(late=late):
                # The first start has no ID either, so the span of the call is that of its step.
                self._run_hooks(
                    log,
                    ("PreToolUse", {**run, "toolCall": {"name": "run_command"}}),
                    ("PostToolUse", {**run, "toolCall": named, "result": failed}),
                )
                self._stop(log)
                self._run_hook("PreInvocation", log, invocationNum=0, initialNumSteps=1)
                step = {"step_index": 3, "type": "GENERIC", "content": passed}
                log.write_bytes(b"" if late else _jsonl([step]))
                second = {**run, "toolCall": {"name": "run_command"}, "result": passed}
                self._run_hook("PostToolUse", log, **second)
                self._stop(log, step)
                (row,) = self._transcript_tool_rows()
                self.assertEqual((row.get("tool_call_id") or "", row["latency"]), ("", None))
                listed, _ = self._tool_ends()
                self.assertEqual(listed[0], ("run_command", "ERROR", 2, True))
                self.assertIn(("run_command", "OK", 0, False), listed)
        # Two calls started with the step, and the end can be of either.
        starts = [("PreToolUse", {**run, "toolCall": {**named, "id": i}}) for i in ("a", "b")]
        self._run_hooks(log, *starts, ("PostToolUse", {**run, "result": failed}))
        self._stop(log, {"step_index": 3, "type": "GENERIC", "content": "ok"})
        (row,) = self._transcript_tool_rows()
        self.assertEqual(row.get("tool_call_id"), None)

    def test_end_without_a_step_can_be_of_any_step(self) -> None:
        log = self.root / "log.jsonl"
        one = {"stepIdx": 3, "toolCall": {"name": "run_command", "id": "tc-a"}}
        two = {"toolCall": {"name": "bash", "id": "tc-b"}}
        self._run_hooks(
            log,
            ("PreToolUse", one),
            ("PreToolUse", two),
            ("PostToolUse", {**one, "error": "", "result": "Command exited with code 2."}),
            ("PostToolUse", {**two, "error": "", "result": "Command exited with code 0."}),
        )
        self._stop(log, {"step_index": 3, "type": "GENERIC", "content": "ok"})
        (row,) = self._transcript_tool_rows()
        self.assertEqual((row.get("tool_call_id"), row.get("exit_code")), (None, None))
        listed, hidden = self._tool_ends()
        self.assertEqual(listed[:2], [("run_command", "ERROR", 2, True), ("bash", "OK", 0, True)])
        self.assertEqual((len(listed), hidden), (3, 0))

    def test_exit_code_in_a_step_shows_also_after_a_start_without_a_step(self) -> None:
        log = self.root / "log.jsonl"
        run = {"stepIdx": 3, "toolCall": {"name": "run_command", "id": "tc-a"}}
        read = {"toolCall": {"name": "read_file", "id": "tc-b"}}
        end = ("PostToolUse", {**read, "error": "", "result": "text"})
        numbered = (end[0], {**end[1], "stepIdx": 4})
        failed = {"content": "Command exited with code 2."}
        # The planner named the tool of the step, or not.
        file = {"step_index": 2, "type": "PLANNER_RESPONSE", "tool_calls": [{"name": "read_file"}]}
        cases = (
            ((numbered,), [], {**failed, "exit_code": 2}, ("run_command", "ERROR", 2, False)),
            ((end,), [], failed, ("run_command", "ERROR", 2, False)),
            ((), [], failed, ("run_command", "ERROR", 2, False)),
            ((), [], {"content": "text"}, ("generic", "OK", None, False)),
            ((), [], {**failed, "tool_calls": [{"id": "tc-b"}]}, ("generic", "OK", None, False)),
            ((), [file], failed, ("read_file", "OK", None, False)),
        )
        for ends, before, told, shown in cases:
            with self.subTest(ends=ends, before=before, told=told):
                result = {"error": "", "result": "Started in the background."}
                self._run_hooks(
                    log,
                    ("PreToolUse", run),
                    ("PostToolUse", {**run, **result}),
                    ("PreToolUse", read),
                    *ends,
                )
                steps = [{"step_index": 3, **told}, {"step_index": 4, "content": "text"}]
                self._stop(log, *before, *({"type": "GENERIC", **step} for step in steps))
                self.assertIn(shown, self._tool_ends()[0])
                row = self._transcript_tool_rows()[0]
                # It can be of the later call, so it does not take the ID.
                found = (row["step_index"], row["tool_name"], row.get("tool_call_id"))
                self.assertEqual(found, (3, shown[0], None))
        # The planner named the command, but Stop forgot the names.
        plan = {**file, "tool_calls": [{"name": "run_command"}]}
        hooks = (("PreToolUse", run), ("PostToolUse", {**run, **result}), ("PreToolUse", read))
        self._run_hooks(log, *hooks)
        self._stop(log, plan)
        self._stop(log, plan, {"step_index": 3, "type": "GENERIC", **failed})
        self.assertIn(("run_command", "ERROR", 2, False), self._tool_ends()[0])

    def test_step_of_another_tool_or_planned_call_takes_no_exit_code(self) -> None:
        log = self.root / "log.jsonl"
        failed = {"error": "", "result": "Command exited with code 2."}
        # (tool of the first call, call that the planner names, type of its step) -> its tool
        cases = (
            ("command_status", {"name": "run_command", "id": "b"}, "RUN_COMMAND", "run_command"),
            ("command_status", {"name": "run_command"}, "GENERIC", "run_command"),
            ("run_command", {"name": "run_command", "id": "b"}, "GENERIC", "run_command"),
            ("command_status", None, "RUN_COMMAND", "run_command"),
            ("run_command", None, "VIEW_FILE", "view_file"),
            ("run_command", {"name": "run_command", "id": "a"}, "RUN_COMMAND", None),
            ("run_command", {"name": "run_command"}, "GENERIC", None),
            ("bash", None, "RUN_COMMAND", None),
        )
        # The hook that reads the planner step can run before the next step is written.
        for (first, call, kind, tool), apart in itertools.product(cases, (False, True)):
            with self.subTest(first=first, call=call, kind=kind, apart=apart):
                run = {"stepIdx": 3, "toolCall": {"name": first, "id": "a"}}
                self._run_hooks(log, ("PreToolUse", run), ("PostToolUse", {**run, **failed}))
                self._stop(log)
                self._run_hook("PreInvocation", log, invocationNum=0, initialNumSteps=1)
                plan = {"step_index": 2, "type": "PLANNER_RESPONSE"}
                before = [{**plan, "tool_calls": [call]}] if call else []
                if apart:
                    log.write_bytes(_jsonl(before))
                    self._run_hook("PostInvocation", log, invocationNum=0)
                self._stop(log, *before, {"step_index": 3, "type": kind, "content": "done"})
                (row,) = self._transcript_tool_rows()
                found = (row.get("tool_call_id"), row.get("exit_code"))
                listed, hidden = self._tool_ends()
                if tool is None:  # It is the step of the first call.
                    self.assertEqual((found, len(listed), hidden), (("a", 2), 1, 1))
                    continue
                self.assertEqual(found, (None, None))
                left = [(first, "ERROR", 2, True), (tool, "OK", None, False)]
                self.assertEqual((listed, hidden), (left, 0))

    def test_step_that_the_pending_calls_do_not_name_takes_nothing(self) -> None:
        log = self.root / "log.jsonl"
        plan = {"step_index": 1, "type": "PLANNER_RESPONSE"}
        read, run = {"name": "read_file"}, {"name": "run_command"}
        checkpoint = {"step_index": 2, "type": "CHECKPOINT"}
        done = {"step_index": 2, "type": "GENERIC", "content": "done"}
        third = {**done, "step_index": 3}
        file = {**third, "content": "Command exited with code 2."}
        left = ("run_command", "ERROR", 2, True)
        other = [left, ("read_file", "OK", None, False)]
        same = [("run_command", "ERROR", 2, False)]
        named = {**third, "tool_calls": [{**run, "id": "tc-a"}]}
        # (calls of the planner, the two steps after it) -> rows, hidden
        cases = (
            ([{**read, "id": "tc-b"}], checkpoint, third, other, 0),
            ([read], checkpoint, third, other, 0),
            ([read], checkpoint, file, other, 0),
            ([{**run, "id": "tc-b"}], checkpoint, third, [left, ("run_command", *other[1][1:])], 0),
            # Planner calls mostly have no ID. This can be the step of the first call.
            ([run], checkpoint, third, same, 1),
            ([{**run, "id": "tc-a"}], checkpoint, third, same, 1),
            ([read], checkpoint, named, same, 1),
            # Of the two calls, only the second one is left for step 3.
            ([run, read], done, third, [left, ("run_command", *other[1][1:]), other[1]], 0),
        )
        # How many of the steps an earlier hook reads, and whether a Stop does.
        reads = ((0, False), (2, False), (1, True))
        for (calls, second, last, shown, count), (early, stop) in itertools.product(cases, reads):
            if stop:  # That forgets the names of the calls that are pending.
                if second is done:
                    continue
                shown = [shown[0], *(("generic", *row[1:]) for row in shown[1:])]
            with self.subTest(calls=calls, last=last, early=early, stop=stop):
                self._fail_step_3(log)
                steps = [{**plan, "tool_calls": calls}, second, last]
                if stop:
                    self._stop(log, *steps[:early])
                elif early:
                    log.write_bytes(_jsonl(steps[:early]))
                    self._run_hook("PostInvocation", log, invocationNum=0)
                self._stop(log, *steps)
                self.assertEqual(self._tool_ends(), (shown, count))

    def test_steps_of_later_planner_calls_keep_their_calls(self) -> None:
        # The hooks of all tools run before the transcript is written. Planner calls have no ID.
        log = self.root / "log.jsonl"
        tools = {2: "read_file", 3: "run_command", 6: "run_command", 8: "write_file"}
        tools |= {10: "grep", 12: "unknown"}
        planned = {1: [2, 3], 5: [6], 7: [8], 9: [], 11: [6]}
        ends = [
            (event, {"stepIdx": index, "toolCall": {"name": name, "id": f"tc-{index}"}, **end})
            for index, name in tools.items()
            for event, end in (
                ("PreToolUse", {}),
                ("PostToolUse", {"error": "", "result": "Command exited with code 2."}),
            )
        ]
        steps: list[dict[str, Any]] = [{"step_index": 4, "type": "CHECKPOINT"}]
        for index, calls in planned.items():
            names = [{"name": tools[call], "args": {}} for call in calls]
            steps.append({"step_index": index, "type": "PLANNER_RESPONSE", "tool_calls": names})
        # A file tool can have a type with another name.
        types = {8: "CODE_ACTION"}
        steps += [{"step_index": i, "type": types.get(i, "GENERIC"), "content": "x"} for i in tools]
        steps.sort(key=lambda step: step["step_index"])
        # The step of a slow tool can be written after the next planner step.
        slow = sorted(steps, key=lambda s: 5.5 if s["step_index"] == 2 else s["step_index"])
        for early in range(len(steps)):  # The two orders take turns.
            steps, slow = slow, steps
            with self.subTest(steps=[step["step_index"] for step in steps], early=early):
                self._run_hooks(log, *ends)
                log.write_bytes(_jsonl(steps[:early]))
                self._run_hook("PostInvocation", log, invocationNum=0)
                self._stop(log, *steps)
                rows = self._transcript_tool_rows()
                found = {r["step_index"]: (r.get("tool_call_id"), r.get("exit_code")) for r in rows}
                codes = {3: 2, 6: 2}
                self.assertEqual(found, {i: (f"tc-{i}", codes.get(i)) for i in tools})

    def test_hook_after_the_planner_step_knows_its_call(self) -> None:
        # The planner has another name for the tool than the hooks.
        log = self.root / "log.jsonl"
        plan = {"step_index": 1, "type": "PLANNER_RESPONSE", "tool_calls": [{"name": "server_run"}]}
        run = {"stepIdx": 2, "toolCall": {"name": "run_command", "id": "tc-a"}}
        start = ("PreToolUse", run)
        end = ("PostToolUse", {**run, "error": "", "result": "Command exited with code 2."})
        for before in ((), (start,)):
            with self.subTest(before=before):
                self._run_hooks(log, *before)
                log.write_bytes(_jsonl([plan]))
                self._run_hook("PostInvocation", log, invocationNum=0)
                for event, payload in ((start, end), (end,))[len(before)]:
                    self._run_hook(event, log, **payload)
                self._stop(log, plan, {"step_index": 2, "type": "GENERIC", "content": "done"})
                self.assertEqual(self._tool_ends(), ([("run_command", "ERROR", 2, False)], 1))

    def test_end_without_a_name_takes_that_of_its_start(self) -> None:
        log = self.root / "log.jsonl"
        end = {"error": "", "result": "Command exited with code 2."}
        # (tool, ID and step of the start, ID and step of the end) -> its row
        cases = (
            ("run_command", ("cmd", None), ("cmd", 3), ("run_command", "ERROR", 2, True)),
            ("run_command", ("cmd", None), ("cmd", None), ("run_command", "ERROR", 2, True)),
            ("run_command", ("cmd", 3), ("cmd", None), ("run_command", "ERROR", 2, True)),
            # The text of a file is no exit code.
            ("read_file", ("cmd", None), ("cmd", 3), ("read_file", "OK", None, True)),
            # Not known to be the end of that call.
            ("run_command", ("cmd", None), ("other", 3), ("unknown", "OK", None, True)),
            ("run_command", ("cmd", None), (None, 3), ("unknown", "OK", None, True)),
        )
        # Two calls started with the step of the end, which can be of the one that reads a file.
        starts = [
            ("PreToolUse", {"stepIdx": 3, "toolCall": {"name": name, "id": name}})
            for name in ("run_command", "read_file")
        ]
        self._run_hooks(log, *starts, ("PostToolUse", {"stepIdx": 3, **end}))
        self.assertEqual(self._tool_ends(), ([("unknown", "OK", None, True)], 0))
        # The name in the end itself counts.
        call = {"name": "run_command", "id": "cmd"}
        named = {"toolCall": {**call, "name": "read_file"}, **end}
        self._run_hooks(log, ("PreToolUse", {"toolCall": call}), ("PostToolUse", named))
        self.assertEqual(self._tool_ends(), ([("read_file", "OK", None, True)], 0))
        for name, start, stop, shown in cases:
            with self.subTest(name=name, start=start, stop=stop):
                ids = [{"id": i} if i else {} for i, _ in (start, stop)]
                at = [{} if step is None else {"stepIdx": step} for _, step in (start, stop)]
                self._run_hooks(
                    log,
                    ("PreToolUse", {**at[0], "toolCall": {"name": name, **ids[0]}}),
                    ("PostToolUse", {**at[1], "toolCall": ids[1], **end}),
                )
                self.assertEqual(self._tool_ends(), ([shown], 0))

    def test_start_takes_nothing_from_an_earlier_call_that_ended_without_one(self) -> None:
        log = self.root / "log.jsonl"
        end = {"stepIdx": 3, "error": "", "result": "Command exited with code 2."}
        left = ("run_command", "ERROR", 2, True)
        run, read = {"name": "run_command"}, {"name": "read_file"}
        # The first call, whose start was not seen, and the second one.
        cases = (
            ({**run, "id": "tc-a"}, read),
            ({**run, "id": "tc-a"}, {**read, "id": "tc-b"}),
            ({**run, "id": "tc-a"}, {**read, "id": "tc-a"}),
            ({**run, "id": "tc-a"}, run),
            (run, {**read, "id": "tc-b"}),
            (run, {**run, "id": "tc-b"}),
            (run, read),
            (run, run),
        )
        for (first, second), new_turn in itertools.product(cases, (True, False)):
            if not new_turn and "id" not in second and (first is run) == (second is run):
                continue  # That can be the start of the first call.
            with self.subTest(first=first, second=second, new_turn=new_turn):
                self._run_hooks(log, ("PostToolUse", {**end, "toolCall": first}))
                if new_turn:
                    self._stop(log)
                    self._run_hook("PreInvocation", log, invocationNum=0, initialNumSteps=1)
                self._run_hook("PreToolUse", log, stepIdx=3, toolCall=second)
                self._stop(log, {"step_index": 3, "type": "GENERIC", "content": "done"})
                shown = [left, (second["name"], "OK", None, False)]
                self.assertEqual(self._tool_ends(), (shown, 0))
                rows = self._spool_rows()
                old, start, step = [r for r in rows if r["event_type"].startswith("TOOL_")]
                for name in ("trace_id", "invocation_id"):
                    self.assertEqual(start[name], step[name])
                    self.assertEqual(start[name] == old[name], not new_turn)
                self.assertEqual(start["span_id"], step["span_id"])
                (row,) = self._transcript_tool_rows()
                self.assertEqual(row.get("tool_call_id"), second.get("id"))

    def test_start_after_its_own_end_keeps_what_the_end_gave(self) -> None:
        log = self.root / "log.jsonl"
        run = {"stepIdx": 3, "toolCall": {"name": "run_command", "id": "tc-a"}}
        read = {"stepIdx": 3, "toolCall": {"name": "read_file", "id": "tc-b"}}
        failed = {"error": "", "result": "Command exited with code 2."}
        end, step = ("PostToolUse", {**run, **failed}), {"step_index": 3, "type": "GENERIC"}
        # Also if its turn is over: the ID tells that it is the same call.
        for new_turn in (False, True):
            with self.subTest(new_turn=new_turn):
                self._run_hooks(log, end)
                if new_turn:
                    self._stop(log)
                    self._run_hook("PreInvocation", log, invocationNum=0, initialNumSteps=1)
                self._run_hook("PreToolUse", log, **run)
                ended, start = [r for r in self._spool_rows() if r["event_type"][:5] == "TOOL_"]
                for name in ("trace_id", "invocation_id", "span_id"):
                    self.assertEqual(start[name], ended[name])
                self._stop(log, {**step, "content": "done"})
                self.assertEqual(self._tool_ends(), ([("run_command", "ERROR", 2, False)], 1))
        # The step is that of the call which ended last, whenever the start of the first comes.
        self._run_hooks(log, end, ("PostToolUse", {**read, **failed}), ("PreToolUse", run))
        self._stop(log, {**step, "content": "done"})
        (row,) = self._transcript_tool_rows()
        self.assertEqual((row["tool_name"], row["tool_call_id"]), ("read_file", "tc-b"))
        # An end without the step leaves the data of an earlier call there.
        late = ("PostToolUse", {"toolCall": read["toolCall"], "error": "", "result": "text"})
        self._run_hooks(log, ("PreToolUse", run), end, late, ("PreToolUse", read))
        self._stop(log, {**step, "content": "done"})
        (row,) = self._transcript_tool_rows()
        self.assertEqual((row["tool_name"], row["tool_call_id"]), ("read_file", "tc-b"))
        self.assertNotIn("exit_code", row)

    def test_step_after_a_gap_takes_nothing_from_an_earlier_call(self) -> None:
        log = self.root / "log.jsonl"
        failed = {"error": "", "result": "Command exited with code 2."}
        planner = {"step_index": 2, "type": "PLANNER_RESPONSE"}
        gap = [{"step_index": i, "type": "CHECKPOINT"} for i in (3, 4)]
        # (tool of the earlier call, call that the planner names, type of its step)
        cases = (
            ("command_status", {"name": "run_command", "args": {}}, "RUN_COMMAND"),
            ("run_command", {"name": "read_file", "args": {}}, "GENERIC"),
            ("run_command", {"name": "run_command", "id": "tc-b"}, "RUN_COMMAND"),
        )
        for (first, call, kind), index in itertools.product(cases, (4, 5)):
            run = {"stepIdx": index, "toolCall": {"name": first, "id": "tc-a"}}
            last = {"step_index": index, "type": kind, "content": "done"}
            steps = [{**planner, "tool_calls": [call]}, *gap[: index - 3], last]
            # How many of the steps an earlier hook reads.
            for early in range(len(steps)):
                with self.subTest(first=first, call=call, index=index, early=early):
                    self._run_hooks(log, ("PreToolUse", run), ("PostToolUse", {**run, **failed}))
                    self._stop(log)
                    self._run_hook("PreInvocation", log, invocationNum=0, initialNumSteps=1)
                    log.write_bytes(_jsonl(steps[:early]))
                    self._run_hook("PostInvocation", log, invocationNum=0)
                    self._stop(log, *steps)
                    shown = [(first, "ERROR", 2, True), (call["name"], "OK", None, False)]
                    self.assertEqual(self._tool_ends(), (shown, 0))

    def test_end_takes_no_step_of_another_call(self) -> None:
        log = self.root / "log.jsonl"
        read = {"stepIdx": 3, "toolCall": {"name": "read_file", "id": "tc-b"}}
        late = {"step_index": 3, "type": "GENERIC", "content": "Command exited with code 2."}
        run, own = {"name": "run_command"}, {"name": "read_file"}
        failed = ("run_command", "ERROR", 2, False)
        # The step that the end finds -> the row of that step, or None if it is its own.
        cases = (
            ({**late, "type": "RUN_COMMAND"}, failed),
            ({**late, "tool_calls": [run]}, failed),
            ({**late, "tool_calls": [{**run, "id": "tc-b"}]}, failed),
            ({**late, "tool_calls": [{**own, "id": "tc-a"}]}, ("read_file", "OK", None, False)),
            (late, None),
            ({**late, "tool_calls": [own]}, None),
            ({**late, "tool_calls": [{**own, "id": "tc-b"}]}, None),
            # The name in the step counts, not its type.
            ({**late, "type": "RUN_COMMAND", "content": "text", "tool_calls": [own]}, None),
        )
        for number, ((step, other), start) in enumerate(itertools.product(cases, (True, False))):
            error = ("", "gone")[(number + number // 2) % 2]
            with self.subTest(step=step, start=start, error=error):
                self._fail_step_3(log)
                if start:
                    self._run_hook("PreToolUse", log, **read)
                log.write_bytes(_jsonl([step]))
                self._run_hook("PostToolUse", log, **read, error=error, result="text")
                self._stop(log, step)
                ended = ("read_file", "ERROR" if error else "OK", None, other is not None)
                rows = [("run_command", "ERROR", 2, True), *([other] if other else []), ended]
                listed, hidden = self._tool_ends()
                self.assertCountEqual(listed, rows)
                self.assertEqual(hidden, 0)
        # With both steps there, the end takes its own, and each row has an ID of its own.
        self._fail_step_3(log)
        steps = [cases[0][0], {**late, "error": "gone", "tool_calls": [own]}]
        log.write_bytes(_jsonl(steps))
        self._run_hook("PostToolUse", log, **read, error="", result="")
        self._stop(log, *steps)
        listed, _ = self._tool_ends()
        self.assertCountEqual(listed[1:], [failed, ("read_file", "ERROR", None, False)])
        rows = [r for r in self._spool_rows() if r["event_type"] == "TOOL_COMPLETED"][1:]
        self.assertEqual(len({row["event_id"] for row in rows}), 2)

    def test_step_from_after_the_end_or_denied_hides_no_provisional_row(self) -> None:
        log = self.root / "log.jsonl"
        denied = {"type": "ERROR_MESSAGE", "error": "Tool execution denied by permission policy"}
        denied["tool_calls"] = [{"name": "run_command"}]
        # The call ends at 5.2 s.
        cases = itertools.product(
            ({"id": "tc-a"}, {}), (0, 2), ("its own", "later", "denied", "denied later")
        )
        for number, (call_id, code, what) in enumerate(cases):
            run = {"stepIdx": 3, "toolCall": {"name": "run_command", **call_id}}
            text = f"Command exited with code {code}."
            mine = ("run_command", "ERROR" if code else "OK", code)
            case = {"call_id": call_id, "code": code, "what": what}
            case["mode"] = mode = ("full", "metadata_only")[number // 4 % 2]
            with self.subTest(**case), self._hooks_at_set_times(log, mode) as (hook, at):
                hook(0.5, "PreInvocation", invocationNum=0, initialNumSteps=1)
                hook(3.2, "PreToolUse", **run)
                hook(5.2, "PostToolUse", **run, error="", result=text)
                hook(7.5, "PostInvocation", invocationNum=0)
                created = at(6 if "later" in what else 4)
                step = _step(3, "RUN_COMMAND", content=text, created_at=created)
                log.write_bytes(_jsonl([{**step, **denied} if "denied" in what else step]))
                self._import(log)
                listed, hidden = self._tool_ends()
                if what == "its own":
                    self.assertEqual((listed, hidden), ([(*mine, False)], 1))
                    continue
                other = (None, "ERROR", None) if "denied" in what else mine
                self.assertCountEqual(listed, [(*mine, True), (*other, False)])
                self.assertEqual(hidden, 0)

    def test_step_created_after_the_end_of_an_earlier_call_is_not_its_step(self) -> None:
        log = self.root / "log.jsonl"
        run, failed = {"name": "run_command"}, "Command exited with code 2."
        turn = {"invocationNum": 0, "initialNumSteps": 1}
        stop = {"terminationReason": "COMPLETED", "fullyIdle": True}
        by_code, by_error = {"error": "", "result": failed}, {"error": "gone", "result": ""}
        passed, done = {"content": "Command exited with code 0."}, {"content": "done"}
        timeout = {"status": "ERROR", "error": "Command timed out", "content": ""}
        # (what the hook gave, what the step tells, the exit code that it gives itself, whether
        # it can be of the call if it was created in the second in which that ended)
        cases = (
            (by_code, passed, 0, False),
            (by_code, timeout, None, False),
            (by_code, done, None, True),
            (by_code, {"content": failed}, 2, True),
            (by_error, passed, 0, False),
            (by_error, timeout, None, True),
            (by_error, {"content": failed}, 2, True),
        )
        # The first call ends at 5.2 s. A step can be written late, but is not created then.
        for number, ((given, told, code, same), created) in enumerate(
            itertools.product(cases, (30, 6, 5, 3))
        ):
            call = {**run, "id": "tc-a"} if number // 4 % 2 == 0 else run
            kind = ("RUN_COMMAND", "GENERIC")[(number + number // 4) % 2]
            case = {"given": given, "told": told, "created": created, "call": call, "kind": kind}
            with self.subTest(**case), self._hooks_at_set_times(log) as (hook, at):
                hook(0.5, "PreInvocation", **turn)
                hook(3.2, "PreToolUse", stepIdx=3, toolCall=call)
                hook(5.2, "PostToolUse", stepIdx=3, toolCall=call, **given)
                hook(6.5, "Stop", **stop)
                # The next turn has no tool hooks, and its planner call has no ID.
                hook(25.5, "PreInvocation", **turn)
                plan = {"step_index": 2, "type": "PLANNER_RESPONSE", "tool_calls": [run]}
                step = {"step_index": 3, "type": kind, "status": "DONE", **told}
                steps = [{**plan, "created_at": at(2)}, {**step, "created_at": at(created)}]
                log.write_bytes(_jsonl(steps))
                hook(40, "Stop", **stop)
                (row,) = self._transcript_tool_rows()
                found = (row.get("tool_call_id"), row.get("exit_code"), row["latency"] is None)
                is_error = bool(code) or told is timeout
                first = ("run_command", "ERROR", 2 if given is by_code else None, True)
                if created > 5.2 or (created == 5 and not same):
                    self.assertEqual(found, (None, code, True))
                    second = ("run_command", "ERROR" if is_error else "OK", code, False)
                    listed, hidden = self._tool_ends()
                    self.assertCountEqual(listed, [first, second])
                    self.assertEqual(hidden, 0)
                    continue
                # It is the late step of the first call.
                known = first[2] if code is None else code
                self.assertEqual(found, (call.get("id"), known, False))
                shown = ("run_command", "ERROR" if is_error or known else "OK", known, False)
                self.assertEqual(self._tool_ends(), ([shown], 1))

    def test_time_of_an_end_stays_with_its_call(self) -> None:
        log = self.root / "log.jsonl"
        run, one = {"name": "run_command"}, {"name": "run_command", "id": "tc-a"}
        failed = {"error": "", "result": "Command exited with code 2."}
        start, end = ("PreToolUse", {"stepIdx": 3}), ("PostToolUse", {"stepIdx": 3, **failed})
        no_step = ("PostToolUse", failed)
        other = {"tool_calls": [{**run, "id": "tc-b"}]}
        # (call, its hooks, what the later step names) -> the call ID of the row of that step
        cases = (
            (one, (end,), {}, None),
            (one, (end, start), {}, None),
            (run, (end, start), {}, None),
            (one, (start, no_step), {}, None),
            (one, (no_step, start), {}, None),
            (one, (start, end), {"tool_calls": [run]}, None),
            (run, (start, end), other, None),
            (one, (start, end), other, None),
            # The ID in the step tells more than its time.
            (one, (start, end), {"tool_calls": [one]}, "tc-a"),
        )
        for number, (call, hooks, named, call_id) in enumerate(cases):
            for early in (number % 3, (number + 1) % 3):  # How many steps an earlier hook reads.
                case = {"call": call, "hooks": hooks, "named": named, "early": early}
                with self.subTest(**case), self._hooks_at_set_times(log) as (hook, at):
                    hook(0.5, "PreInvocation", invocationNum=0, initialNumSteps=1)
                    for second, (event, payload) in enumerate(hooks, 4):
                        hook(second, event, toolCall=call, **payload)
                    hook(25.5, "PreInvocation", invocationNum=1, initialNumSteps=1)
                    plan = {"step_index": 1, "type": "PLANNER_RESPONSE", "tool_calls": [run]}
                    step = {"step_index": 3, "type": "GENERIC", "content": "done", **named}
                    steps = [plan, {"step_index": 2, "type": "CHECKPOINT"}, step]
                    steps = [{**step, "created_at": at(30)} for step in steps]
                    log.write_bytes(_jsonl(steps[:early]))
                    hook(35, "PostInvocation", invocationNum=1)
                    log.write_bytes(_jsonl(steps))
                    hook(40, "Stop", terminationReason="COMPLETED", fullyIdle=True)
                    (row,) = self._transcript_tool_rows()
                    given = (row["tool_name"], row.get("tool_call_id"), row.get("exit_code"))
                    self.assertEqual(given, ("run_command", call_id, 2 if call_id else None))

    def test_step_of_a_planner_call_counts_as_the_one_in_its_place(self) -> None:
        log = self.root / "log.jsonl"
        plan = {"step_index": 1, "type": "PLANNER_RESPONSE"}
        run, read = {"name": "run_command"}, {"name": "read_file"}
        done = {"type": "GENERIC", "status": "DONE", "content": "done"}
        failed = "Command exited with code 2."
        denied = {"type": "ERROR_MESSAGE", "error": "Tool execution denied by permission policy"}
        first, denied, checkpoint, prompt, error = (
            {**step, "step_index": 2}
            for step in (
                done,
                denied,
                {"type": "CHECKPOINT"},
                {"type": "USER_INPUT", "content": "more"},
                {"type": "ERROR_MESSAGE", "error": "backend quota"},
            )
        )
        # (calls of the planner, the step after it) -> whether step 3 can be of the first call,
        # an earlier run_command with this step, whose turn is over
        cases = (
            ([run, read], first, False),
            ([run, {**run, "id": "tc-b"}], first, False),
            ([run, read, run], first, False),
            ([run, read], denied, False),
            ([read, run], first, True),
            ([read, {**run, "id": "tc-a"}], first, True),
            # These steps are of no call of the planner.
            ([read, run], checkpoint, False),
            ([run, read], checkpoint, True),
            ([read, run], error, False),
            ([run, read], error, True),
            # And after a prompt, none is.
            ([read, run], prompt, False),
            ([run, read], prompt, False),
        )
        # The turn of the first call can have had a step 2 too, which is of no call now.
        old = {"stepIdx": 2, "toolCall": {"name": "read_file", "id": "tc-0"}}
        earlier = (("PreToolUse", old), ("PostToolUse", {**old, "error": "", "result": "text"}))
        # How many steps an earlier Stop reads, which forgets the names of the pending calls.
        for (calls, second, same), early in itertools.product(cases, (0, 1, 2)):
            for hooks in ((), earlier) if early == 0 else (earlier,):
                case = {"calls": calls, "second": second, "early": early, "hooks": len(hooks)}
                with self.subTest(**case):
                    self._fail_step_3(log, *hooks)
                    third = {**done, "step_index": 3, "content": failed if early == 2 else "done"}
                    steps = [{**plan, "tool_calls": calls}, second, third]
                    if early:
                        self._stop(log, *steps[:early])
                    self._stop(log, *steps)
                    row = self._transcript_tool_rows()[-1]
                    self.assertEqual(row.get("tool_call_id"), "tc-a" if same else None)
                    listed, _ = self._tool_ends()
                    left = ("run_command", "ERROR", 2, True)
                    self.assertEqual(left in listed, not same)
                    self.assertEqual(("run_command", "ERROR", 2, False) in listed, same)
        # The end of the call before it reads the step, before its own hooks run.
        call = {"stepIdx": 2, "toolCall": {**run, "id": "tc-b"}}
        self._fail_step_3(log)
        self._run_hook("PreToolUse", log, **call)
        steps = [{**plan, "tool_calls": [run, read]}, first, {**done, "step_index": 3}]
        log.write_bytes(_jsonl(steps))
        self._run_hook("PostToolUse", log, **call, error="", result="done")
        ids = {row["step_index"]: row.get("tool_call_id") for row in self._transcript_tool_rows()}
        self.assertEqual(ids, {2: "tc-b", 3: None})

    def test_late_steps_of_two_calls_keep_them_in_any_order(self) -> None:
        # Their turn is over, and the step of a slow call can be written last.
        log = self.root / "log.jsonl"
        names = {2: "read_file", 3: "run_command"}
        plan = {"step_index": 1, "type": "PLANNER_RESPONSE"}
        plan["tool_calls"] = [{"name": name} for name in names.values()]
        steps = [{"step_index": index, "type": "GENERIC", "content": "x"} for index in names]
        for written in (steps, steps[::-1]):
            with self.subTest(written=written):
                hooks = []
                for index, name in names.items():
                    call = {"stepIdx": index, "toolCall": {"name": name, "id": f"tc-{index}"}}
                    hooks += [("PreToolUse", call), ("PostToolUse", {**call, "result": "x"})]
                self._run_hooks(log, *hooks)
                self._stop(log)
                self._run_hook("PreInvocation", log, invocationNum=0, initialNumSteps=1)
                self._stop(log, plan, *written)
                rows = self._transcript_tool_rows()
                found = {row["step_index"]: row.get("tool_call_id") for row in rows}
                self.assertEqual(found, {2: "tc-2", 3: "tc-3"})
        # If two hooks read them, only their time tells that they are of these calls.
        for created, last in ((3, "tc-3"), (5, None)):
            with self.subTest(created=created), self._hooks_at_set_times(log) as (hook, at):
                for number, (event, call) in enumerate(hooks):
                    hook((3.2, 5.2)[number % 2], event, **call)
                hook(6.5, "Stop", terminationReason="COMPLETED", fullyIdle=True)
                hook(25.5, "PreInvocation", invocationNum=0, initialNumSteps=1)
                written = [{**step, "created_at": at(created)} for step in (plan, *steps[::-1])]
                for number in (2, 3):
                    log.write_bytes(_jsonl(written[:number]))
                    hook(38 + number, "Stop", terminationReason="COMPLETED", fullyIdle=True)
                rows = self._transcript_tool_rows()
                found = {row["step_index"]: row.get("tool_call_id") for row in rows}
                self.assertEqual(found, {2: "tc-2", 3: last})

    def test_steps_of_one_turn_keep_their_calls_in_any_order(self) -> None:
        # The steps can have other numbers than the planner's order gives them.
        log = self.root / "log.jsonl"
        hooks, steps = [], []
        for index, name in ((2, "run_command"), (3, "read_file"), (4, "run_command")):
            call = {"stepIdx": index, "toolCall": {"name": name, "id": f"tc-{index}"}}
            hooks += [("PreToolUse", call), ("PostToolUse", {**call, "error": "", "result": "x"})]
            steps.append({"step_index": index, "type": "GENERIC", "content": "x"})
        names = [{"name": name} for name in ("read_file", "run_command", "run_command")]
        steps.insert(0, {"step_index": 1, "type": "PLANNER_RESPONSE", "tool_calls": names})
        for early in range(4):
            with self.subTest(early=early):
                self._run_hooks(log, *hooks)
                log.write_bytes(_jsonl(steps[:early]))
                self._run_hook("PostInvocation", log, invocationNum=0)
                self._stop(log, *steps)
                rows = self._transcript_tool_rows()
                self.assertEqual([r.get("tool_call_id") for r in rows], ["tc-2", "tc-3", "tc-4"])
        run = {"stepIdx": 3, "toolCall": {"name": "run_command", "id": "tc-a"}}
        end = {**run, "error": "", "result": "Command exited with code 2."}
        # The number is of one call only, so the step can have another exit code.
        self._run_hooks(log, ("PreToolUse", run), ("PostToolUse", end))
        self._stop(log, {**steps[2], "content": "Command exited with code 0."})
        self.assertEqual(self._tool_ends(), ([("run_command", "OK", 0, False)], 1))
        # Also if the call started in the turn before, or if a prompt comes before the step.
        prompt = {"step_index": 2, "type": "USER_INPUT", "content": "more"}
        no_step = {name: value for name, value in end.items() if name != "stepIdx"}
        for ended, before in ((end, []), (no_step, []), (end, [steps[0], prompt])):
            with self.subTest(ended=ended, before=before):
                self._run_hooks(log, ("PreToolUse", run))
                self._stop(log)
                self._run_hook("PreInvocation", log, invocationNum=0, initialNumSteps=1)
                self._run_hook("PostToolUse", log, **ended)
                self._stop(log, *before, {**steps[2], "content": "Command exited with code 7."})
                (row,) = self._transcript_tool_rows()
                self.assertEqual((row.get("tool_call_id"), row.get("exit_code")), ("tc-a", 7))
        # If the transcript starts over within the turn, a step is not of a call whose tool
        # no pending call names.
        self._run_hooks(log, ("PreToolUse", run), ("PostToolUse", end))
        names = [{"name": "run_command"}, {"name": "read_file"}]
        self._stop(log, {**steps[0], "tool_calls": names}, *steps[1:3])
        shown = [("run_command", "ERROR", 2, True)]
        shown += [(call["name"], "OK", None, False) for call in names]
        self.assertEqual(self._tool_ends(), (shown, 0))

    def test_late_step_of_an_earlier_call_hides_no_failure_of_a_newer_one(self) -> None:
        log = self.root / "log.jsonl"
        run, passed = {"name": "run_command"}, "Command exited with code 0."
        turn = {"invocationNum": 0, "initialNumSteps": 1}
        stop = {"terminationReason": "COMPLETED", "fullyIdle": True}
        old, new = ({"stepIdx": 3, "toolCall": {**run, "id": i}} for i in ("tc-a", "tc-b"))
        failures = ({"error": "", "result": "Command exited with code 2."}, {"error": "gone"})
        # When the step was created, and its text. The first call ends at 5.2 s, the second
        # one at 30.2 s.
        steps = ((3, passed), (3, "done"), (5, passed), (None, passed))
        # The hook that reads it: the end of the newer call, or one after it.
        reads = ("PostToolUse", "PostInvocation", "Stop")
        # The start of the newer call: maybe after that of a call that never ends, or missing,
        # or before or after its end, which has no step then.
        starts = ("before", "after another", "none", "end without a step", "after its end")
        for number, (start, (created, text)) in enumerate(itertools.product(starts, steps)):
            read, failure = reads[number % 3], failures[(number + number // 4) % 2]
            case = {"failure": failure, "created": created, "text": text, "read": read}
            case["start"] = start
            with self.subTest(**case), self._hooks_at_set_times(log) as (hook, at):
                hook(0.5, "PreInvocation", **turn)
                hook(3.2, "PreToolUse", **old)
                hook(5.2, "PostToolUse", **old, error="", result=passed)
                hook(6.5, "Stop", **stop)
                hook(25.5, "PreInvocation", **turn)
                if start == "after another":
                    hook(27, "PreToolUse", **{**new, "toolCall": {**run, "id": "tc-c"}})
                if start not in ("none", "after its end"):
                    hook(28.2, "PreToolUse", **new)
                step = {"step_index": 3, "type": "RUN_COMMAND", "content": text}
                step = {**step, "created_at": at(created)} if created else step
                end = {**new, "result": "", **failure}
                if start in ("end without a step", "after its end"):
                    del end["stepIdx"]
                for second, event, payload in (
                    (30.2, "PostToolUse", end),
                    *([(30.4, "PreToolUse", new)] if start == "after its end" else []),
                    (31, "PostInvocation", {"invocationNum": 0}),
                    (40, "Stop", stop),
                ):
                    if event == read:
                        log.write_bytes(_jsonl([step]))
                    hook(second, event, **payload)
                code = None if failure["error"] else 2
                listed, hidden = self._tool_ends()
                self.assertIn(("run_command", "ERROR", code, True), listed)
                code = 0 if text == passed else None
                self.assertIn(("run_command", "OK", code, False), listed)
                # The step can replace the row of its own call only.
                self.assertEqual(len(listed) + hidden, 3)
                (row,) = self._transcript_tool_rows()
                self.assertEqual(row.get("tool_call_id"), None)

    def test_late_step_of_a_call_without_known_id_takes_no_newer_call(self) -> None:
        log = self.root / "log.jsonl"
        run, passed = {"name": "run_command"}, "Command exited with code 0."
        turn = {"invocationNum": 0, "initialNumSteps": 1}
        stop = {"terminationReason": "COMPLETED", "fullyIdle": True}
        old, new = ({"stepIdx": 3, "toolCall": {**run, **i}} for i in ({}, {"id": "tc-b"}))
        plan = {"step_index": 2, "type": "PLANNER_RESPONSE", "tool_calls": [{**run, "id": "tc-a"}]}
        ended = [(3.2, "PreToolUse", old), (5.2, "PostToolUse", {**old, "result": passed})]
        # (hooks of the older call, which has no ID, the planner step that names its ID)
        cases: tuple[tuple[list[Any], list[Any]], ...] = ((ended, []), ([], [plan]))
        # The hook that reads its step: the end of the newer call, or a later one, maybe in
        # the turn after that.
        reads = (30.2, 31, 40, 60)
        for (hooks, before), read, mode in itertools.product(
            cases, reads, ("full", "metadata_only")
        ):
            case = {"hooks": len(hooks), "before": before, "read": read, "mode": mode}
            with self.subTest(**case), self._hooks_at_set_times(log, mode) as (hook, at):
                step = {"step_index": 3, "type": "RUN_COMMAND", "content": passed}
                steps = [{**step, "created_at": at(3)} for step in (*before, step)]
                for second, event, payload in (
                    (0.5, "PreInvocation", turn),
                    *hooks,
                    (6.5, "Stop", stop),
                    (25.5, "PreInvocation", turn),
                    (30.2, "PostToolUse", {**new, "result": "Command exited with code 2."}),
                    (31, "PostInvocation", {"invocationNum": 0}),
                    (40, "Stop", stop),
                    (50, "PreInvocation", turn),
                    (60, "Stop", stop),
                ):
                    if second == read:
                        log.write_bytes(_jsonl(steps))
                    hook(second, event, **payload)
                listed, _ = self._tool_ends()
                self.assertIn(("run_command", "ERROR", 2, True), listed)
                self.assertIn(("run_command", "OK", 0, False), listed)
                (row,) = self._transcript_tool_rows()
                self.assertEqual(row.get("tool_call_id"), None)

    def test_step_from_before_the_turn_of_a_call_is_not_its_step(self) -> None:
        # No hook saw the call of the first turn. That turn's planner step is read before it
        # ends, and the step of the call only in the next one or later.
        log = self.root / "log.jsonl"
        run, failed = {"name": "run_command"}, "Command exited with code 2."
        turn = {"invocationNum": 0, "initialNumSteps": 1}
        stop = {"terminationReason": "COMPLETED", "fullyIdle": True}
        call = {"toolCall": {**run, "id": "tc-b"}}
        new = {**call, "stepIdx": 3}
        start = (28.2, "PreToolUse", new)
        end = (30.2, "PostToolUse", {**new, "result": failed})
        # The start of the newer call can be missing, or come after an end without a step.
        hooks = {
            "both": [start, end],
            "end": [end],
            "late start": [
                (30.2, "PostToolUse", {**call, "result": failed}),
                (30.4, "PreToolUse", new),
            ],
        }
        # Planner calls mostly have no ID.
        named, unnamed = [{**run, "id": "tc-a"}], [run]
        reads = (30.2, 31, 40, 60)  # The end of the newer call, or a later hook.
        cases = [("full", named, "both", read) for read in reads]
        cases += [("metadata_only", named, "both", 40), ("full", unnamed, "both", 40)]
        cases += [("full", unnamed, "end", read) for read in (30.2, 40)]
        cases += [("full", unnamed, "late start", 40)]
        for mode, calls, seen, read in cases:
            case = {"mode": mode, "calls": calls, "seen": seen, "read": read}
            with self.subTest(**case), self._hooks_at_set_times(log, mode) as (hook, at):
                plan = {"step_index": 2, "type": "PLANNER_RESPONSE", "tool_calls": calls}
                plan["created_at"] = at(2)
                step = {"step_index": 3, "type": "RUN_COMMAND", "created_at": at(3)}
                step["content"] = "Command exited with code 0."
                for second, event, payload in (
                    (0.5, "PreInvocation", turn),
                    (6.5, "Stop", stop),
                    (25.5, "PreInvocation", turn),
                    *hooks[seen],
                    (31, "PostInvocation", {"invocationNum": 0}),
                    (40, "Stop", stop),
                    (50, "PreInvocation", turn),
                    (60, "Stop", stop),
                ):
                    if second in (6.5, read):
                        log.write_bytes(_jsonl([plan] if second == 6.5 else [plan, step]))
                    hook(second, event, **payload)
                listed, _ = self._tool_ends()
                self.assertIn(("run_command", "ERROR", 2, True), listed)
                self.assertIn(("run_command", "OK", 0, False), listed)
                (row,) = self._transcript_tool_rows()
                self.assertEqual(row.get("tool_call_id"), None)

    def test_planner_step_of_another_call_counts_whichever_hook_read_it(self) -> None:
        # An earlier hook than the one that reads the step of the call reads the planner step.
        log = self.root / "log.jsonl"
        run = {"name": "run_command"}
        turn, post = {"invocationNum": 0, "initialNumSteps": 1}, {"invocationNum": 0}
        stop = {"terminationReason": "COMPLETED", "fullyIdle": True}
        new = {"stepIdx": 3, "toolCall": {**run, "id": "tc-b"}}
        start = (4.2, "PreToolUse", new)
        end = (6.2, "PostToolUse", {**new, "result": "Command exited with code 2."})
        other, own = {**run, "id": "tc-a"}, {**run, "id": "tc-b"}
        late = {"step_index": 4, "type": "PLANNER_RESPONSE", "tool_calls": [other]}
        prompt = {"step_index": 2, "type": "USER_INPUT", "content": "more"}
        # (mode, calls of the planner step, the steps after it, hooks of the call, when the
        # planner step and the step of the call are read) -> whether that step is of the call
        cases: list[tuple[str, list[Any], list[Any], list[Any], float, float, bool]] = [
            (mode, [other], [], [start, end], 4.9, 8.5, False)
            for mode in ("full", "metadata_only")
        ]
        # The planner step is read before or after the start, which can be missing, and the
        # step by the end or a later hook.
        for hooks, planned in (([start, end], 3.9), ([start, end], 4.9), ([end], 4.9)):
            for read in (6.2, 7, 8.5):
                cases.append(("full", [other], [], hooks, planned, read, False))
                for calls in ([own], [other, own], [run], [other, run]):
                    cases.append(("full", calls, [], hooks, planned, read, True))
                # A prompt ends the calls, and a later planner step has none before it.
                cases.append(("full", [other], [prompt], hooks, planned, read, True))
                cases.append(("full", [own], [late], hooks, planned, read, True))
        # The hooks can give no ID.
        unnamed = [(second, event, {**call, "toolCall": run}) for second, event, call in (start, end)]
        cases += [("full", [other], [], unnamed, planned, 8.5, True) for planned in (3.9, 4.9)]
        for mode, calls, after, hooks, planned, read, same in cases:
            case = {"mode": mode, "calls": calls, "after": after, "hooks": len(hooks)}
            case.update(planned=planned, read=read)
            with self.subTest(**case), self._hooks_at_set_times(log, mode) as (hook, at):
                plan = {"step_index": 1, "type": "PLANNER_RESPONSE", "tool_calls": calls}
                step = {"step_index": 3, "type": "RUN_COMMAND"}
                step["content"] = "Command exited with code 0."
                before = [{**s, "created_at": at(1)} for s in (plan, *after)]
                for second, event, payload in sorted(
                    [
                        (0.5, "PreInvocation", turn),
                        (planned, "PostInvocation", post),
                        *hooks,
                        (7, "PostInvocation", post),
                        (8.5, "Stop", stop),
                    ],
                    key=lambda item: item[0],
                ):
                    if second == planned:
                        log.write_bytes(_jsonl(before))
                    if second == read:
                        log.write_bytes(_jsonl([*before, {**step, "created_at": at(2)}]))
                    hook(second, event, **payload)
                (row,) = self._transcript_tool_rows()
                call_id = hooks[-1][2]["toolCall"].get("id")
                self.assertEqual(row.get("tool_call_id"), call_id if same else None)
                listed, _ = self._tool_ends()
                self.assertIn(("run_command", "OK", 0, False), listed)
                self.assertEqual(("run_command", "ERROR", 2, True) in listed, not same)

    def test_planner_step_with_the_id_of_a_call_can_name_its_tool_otherwise(self) -> None:
        # The planner has another name for the tool than the hooks, but the same ID.
        log = self.root / "log.jsonl"
        turn, post = {"invocationNum": 0, "initialNumSteps": 1}, {"invocationNum": 0}
        stop = {"terminationReason": "COMPLETED", "fullyIdle": True}
        call = {"stepIdx": 2, "toolCall": {"name": "run_command", "id": "b"}}
        named, unnamed = {"name": "server_run", "id": "b"}, {"name": "run_command"}
        # When the planner step and the step of the call are read: by the end of the call, or
        # a later hook, maybe in the next turn.
        reads = [(7.2, 7.2), (2.9, 7.2), (2.9, 5.2), (5.2, 5.2), (5.2, 6), (6, 7.2), (7.2, 40)]
        cases = [("metadata_only", [named], "GENERIC", 7.2, 7.2)]
        cases += [("full", [named], "GENERIC", *read) for read in (*reads, (40, 40))]
        # No hook sees the second call. It has the next name of the planner, not the same one.
        cases += [
            ("full", [named, second], kind, *read)
            for second in ({**unnamed, "id": "c"}, unnamed)
            for kind in ("GENERIC", "RUN_COMMAND")
            for read in reads[:-1]
        ]
        for mode, calls, kind, planned, read in cases:
            case = {"mode": mode, "calls": calls, "kind": kind, "planned": planned, "read": read}
            with self.subTest(**case), self._hooks_at_set_times(log, mode) as (hook, at):
                plan = {"step_index": 1, "type": "PLANNER_RESPONSE", "tool_calls": calls}
                steps = [{**plan, "created_at": at(1)}]
                for index, code in ((2, 2), (3, 7))[: len(calls)]:
                    step = {"step_index": index, "type": kind if index == 2 else "GENERIC"}
                    step.update(created_at=at(3), status="DONE", exit_code=code)
                    steps.append({**step, "content": f"Command exited with code {code}."})
                for second, event, payload in (
                    (0.5, "PreInvocation", turn),
                    (2.9, "PostInvocation", post),
                    (3.2, "PreToolUse", call),
                    (5.2, "PostToolUse", {**call, "error": ""}),
                    (6, "PostInvocation", post),
                    (7.2, "Stop", stop),
                    (25, "PreInvocation", turn),
                    (40, "Stop", stop),
                ):
                    # The step of the second call is there at the first Stop.
                    count = {planned: 1, read: 2, **({7.2: 3} if calls[1:] else {})}.get(second)
                    if count:
                        log.write_bytes(_jsonl(steps[:count]))
                    hook(second, event, **payload)
                listed, _ = self._tool_ends()
                shown = [("run_command", "ERROR", code, False) for code in (2, 7)[: len(calls)]]
                self.assertCountEqual(listed, shown)
                rows = self._transcript_tool_rows()
                ids = {row["step_index"]: row.get("tool_call_id") for row in rows}
                # The end of the call writes the row itself if it reads the step.
                self.assertEqual((ids.get(2, "b"), ids.get(3)), ("b", None))
        # Without an ID, the type of the step tells which name of the planner it has.
        call = {"stepIdx": 2, "toolCall": {"name": "bash", "id": "b"}}
        plan = {"step_index": 1, "type": "PLANNER_RESPONSE"}
        plan["tool_calls"] = [unnamed, {"name": "read_file"}]
        self._run_hooks(log)
        log.write_bytes(_jsonl([plan]))
        self._run_hook("PostInvocation", log, **post)
        self._run_hook("PreToolUse", log, **call)
        self._run_hook("PostToolUse", log, **call, error="")
        kinds = ((2, "RUN_COMMAND"), (3, "GENERIC"))
        self._stop(log, plan, *({"step_index": i, "type": kind} for i, kind in kinds))
        names = [row["tool_name"] for row in self._transcript_tool_rows()]
        self.assertEqual(names, ["run_command", "read_file"])

    def test_late_planner_step_keeps_the_only_call_that_fits(self) -> None:
        # The planner can have another name for the tool, or none, and mostly gives no ID.
        log = self.root / "log.jsonl"
        turn, post = {"invocationNum": 0, "initialNumSteps": 1}, {"invocationNum": 0}
        stop = {"terminationReason": "COMPLETED", "fullyIdle": True}
        failed, passed = "Command exited with code 2.", "Command exited with code 0."
        run = {"stepIdx": 2, "toolCall": {"name": "run_command", "id": "b"}}
        read = {"stepIdx": 3, "toolCall": {"name": "read_file", "id": "c"}}
        server, file = {"name": "server_run"}, {"name": "read_file"}
        other_run = {"name": "other_run"}
        command = {"step_index": 2, "type": "GENERIC", "status": "DONE"}
        text = {"step_index": 3, "type": "GENERIC", "status": "DONE", "content": "text"}
        failure = {**command, "content": failed, "exit_code": 2}
        success = {**command, "content": passed, "exit_code": 0}
        own = ("run_command", "ERROR", 2, False)
        left = ("run_command", "ERROR", 2, True)
        other = ("read_file", "OK", None, False)
        both = [own, other]
        unnamed = [("server_run", "OK", None, False), ("read_file", "OK", None, True)]
        next_plan = {"step_index": 3, "type": "PLANNER_RESPONSE", "tool_calls": [file]}
        # (calls of the planner step, the steps after it) -> the tool rows
        plans: list[tuple[list[Any], list[Any], list[Any]]] = [
            ([server], [failure], [own]),
            ([{"id": "b"}, {**file, "id": "c"}], [failure, text], both),
            ([server, file], [failure, text], both),
            ([file, server], [failure, text], both),
            ([{**other_run, "id": "z"}, server], [failure], [own]),
            ([server], [failure, next_plan, {**text, "step_index": 4}], both),
            # Another result, or none: not known to be its step, but its own code tells that
            # it is a command's.
            ([server], [success], [left, ("run_command", "OK", 0, False)]),
            ([file], [{**command, "content": "text"}], [left, ("read_file", "OK", None, False)]),
            # Two calls that can be the one. The step takes the place of the first of them.
            ([server, other_run], [failure], [own]),
            ([{**other_run, "id": "z"}, server], [failure, text], [own, *unnamed]),
        ]
        # When the planner step and the steps after it are read: the calls end at 5.2 s.
        reads = ((7.2, 7.2), (6, 7.2), (5.3, 6))
        cases = [("full", *plan, *read) for plan in plans for read in reads]
        cases.append(("metadata_only", *plans[0], 7.2, 7.2))
        for mode, calls, steps, shown, planned, last in cases:
            case = {"mode": mode, "calls": calls, "planned": planned, "last": last}
            hooks = self._hooks_at_set_times(log, mode)
            with self.subTest(**case, steps=steps), hooks as (hook, at):
                plan = {"step_index": 1, "type": "PLANNER_RESPONSE", "tool_calls": calls}
                plan["created_at"] = at(1)
                written = [plan, *({**step, "created_at": at(3)} for step in steps)]
                numbers = [s["step_index"] for s in steps if s["type"] == "GENERIC"]
                hooked = [{**call, "stepIdx": n} for call, n in zip((run, read), numbers)]
                ends = ({"error": "", "result": failed}, {"error": "", "result": "text"})
                for second, event, payload in (
                    (0.5, "PreInvocation", turn),
                    *((3.2, "PreToolUse", call) for call in hooked),
                    *((5.2, "PostToolUse", {**c, **end}) for c, end in zip(hooked, ends)),
                    (5.3, "PostInvocation", post),
                    (6, "PostInvocation", {"invocationNum": 1}),
                    (7.2, "Stop", stop),
                ):
                    if second in (planned, last):
                        log.write_bytes(_jsonl(written if second == last else [plan]))
                    hook(second, event, **payload)
                listed, _ = self._tool_ends()
                self.assertCountEqual(listed, shown)
        # The step of a call that the planner did not name takes no name of the next one.
        with self._hooks_at_set_times(log) as (hook, at):
            calls = [{"id": "b"}, {"id": "c", "name": "run_command"}]
            plan = {"step_index": 1, "type": "PLANNER_RESPONSE", "tool_calls": calls}
            later = {**failure, "step_index": 3, "content": "Command exited with code 7."}
            hook(0.5, "PreInvocation", **turn)
            hook(3.2, "PreToolUse", **run)
            steps = [{**plan, "created_at": at(1)}, {**failure, "created_at": at(3)}]
            log.write_bytes(_jsonl(steps))
            hook(5.2, "PostToolUse", **run, error="", result=failed)
            log.write_bytes(_jsonl([*steps, {**later, "exit_code": 7}]))
            hook(7.2, "Stop", **stop)
            self.assertEqual(self._tool_ends()[0], [own, ("run_command", "ERROR", 7, False)])

    def test_background_command_keeps_the_failure_of_its_step(self) -> None:
        # The hook ends before the command, so only the step tells how that ended.
        log = self.root / "log.jsonl"
        turn, post = {"invocationNum": 0, "initialNumSteps": 1}, {"invocationNum": 0}
        run = {"stepIdx": 2, "toolCall": {"name": "run_command", "id": "b"}}
        stop = {"terminationReason": "COMPLETED", "fullyIdle": True}
        begun, failed = "Started in the background.", "Command exited with code 2."
        passed = "Command exited with code 0."
        server, other_run, file = ({"name": n} for n in ("server_run", "other_run", "read_file"))
        code, text = {"exit_code": 2, "content": failed}, {"content": failed}
        own, hook_row = ("run_command", "ERROR", 2, False), ("run_command", "OK", None, True)
        timeout = ("run_command", "ERROR", None, True)
        zero, succeeded = {**code, "exit_code": 0}, ("run_command", "OK", 0, False)
        unnamed, read = ("server_run", "OK", None, False), ("read_file", "OK", None, False)
        # (calls of the planner step, the hook's result and error, the step) -> the tool rows
        # in their order, and the ID of the step's row, if the planner step is read late
        cases: list[tuple[Any, ...]] = [
            ([server], begun, "", code, [own], "b"),
            ([server], begun, "", {**code, "content": "boom"}, [own], "b"),
            ([{**other_run, "id": "z"}, server], begun, "", code, [own], "b"),
            # Not known to be the step of this call, but its own code shows a command's.
            ([server, other_run], begun, "", code, [own], None),
            ([server], passed, "", code, [own], None),
            ([server], "", "timeout", zero, [succeeded, timeout], None),
            # A text alone can be that of a file.
            ([server], begun, "", text, [unnamed, hook_row], None),
            ([file], begun, "", text, [read, hook_row], None),
            # The planner, or the step, gives the ID of another call.
            ([{**server, "id": "z"}], begun, "", code, [unnamed, hook_row], None),
            ([server], begun, "", {**code, "tool_calls": [{"id": "z"}]}, [unnamed, hook_row], None),
        ]
        # When the planner step and the step of the call are read.
        reads = [(planned, 7.2, "full") for planned in (4.4, 5, 7.2)]
        reads += [(7.2, 7.2, "metadata_only")]
        checks = [(*case, *read) for case in cases for read in reads]
        # The command, or the turn, can be over before the step is written.
        two = ([server, other_run], begun, "", code)
        undated = {**code, "created_at": None}
        for planned in (4.4, 5, 7.2):
            checks.append((*cases[0], planned, 40, "full"))
            checks.append((*two, [own], None, planned, 40, "full"))
            generic = [("generic", "OK", None, False)]
            checks.append(([file], begun, "", text, generic, None, planned, 40, "full"))
            # Without a time, it can also be the step of a call of the next turn.
            checks.append((*two[:3], undated, [hook_row, *generic], None, planned, 40, "full"))
        checks.append(([server], begun, "", code, [own], None, 40, 40, "full"))
        for calls, result, error, fields, shown, call_id, planned, read, mode in checks:
            case = {"calls": calls, "result": result, "fields": fields, "planned": planned}
            hooks = self._hooks_at_set_times(log, mode)
            with self.subTest(**case, read=read, mode=mode), hooks as (hook, at):
                plan = {"step_index": 1, "type": "PLANNER_RESPONSE", "tool_calls": calls}
                step = {"step_index": 2, "type": "GENERIC", "status": "DONE", "created_at": at(3)}
                steps = [{**plan, "created_at": at(1)}, {**step, **fields}]
                for second, event, payload in (
                    (0.5, "PreInvocation", turn),
                    (3.2, "PreToolUse", run),
                    (4.4, "PostToolUse", {**run, "error": error, "result": result}),
                    (5, "PostInvocation", post),
                    (7.2, "Stop", stop),
                    (20.5, "PreInvocation", {**turn, "initialNumSteps": 3}),
                    (40, "Stop", stop),
                ):
                    if second in (planned, read):
                        log.write_bytes(_jsonl(steps if second == read else steps[:1]))
                    hook(second, event, **payload)
                self.assertEqual(self._tool_ends()[0], shown)
                (row,) = self._transcript_tool_rows()
                self.assertEqual(row.get("tool_call_id"), call_id)
                # The step has whole seconds, but its row still comes after the start.
                events = self._main_json(["inspect"])["events"]
                kinds = [e["event_type"] for e in events if e["event_type"].startswith("TOOL_")]
                self.assertEqual(kinds, ["TOOL_STARTING", *["TOOL_COMPLETED"] * len(shown)])
        cfg = _FixtureCfg(self.spool_dir, dry_run=True)
        ids = {"invocation_id": "conv:inv-1", "trace_id": "t", "parent_span_id": "s"}
        # A later call started without a step. The step leaves the planner's first name.
        meta = {"2": {"tool_name": "run_command", "stale": True, "trace_id": "t"}}
        plan = {"step_index": 1, "type": "PLANNER_RESPONSE", "tool_calls": [file, run["toolCall"]]}
        steps = [plan, *({"step_index": n, "type": "GENERIC", **code} for n in (2, 3))]
        rows = transcript.steps_to_rows(steps, cfg, "conv", step_tool_meta=meta, **ids)
        names = [json.loads(row["attributes"])["tool_name"] for row in rows[1:]]
        self.assertEqual(names, ["run_command", "read_file"])
        # A step that was cut keeps the code of its text, which can still be that of a file.
        for fields, shown in (
            ({"exit_code": 2}, ("run_command", "ERROR", "b")),
            ({}, ("read_file", "OK", None)),
        ):
            with self.subTest(cut=fields):
                meta = {"2": {"tool_name": "run_command", "tool_call_id": "b", "trace_id": "t"}}
                plan = {"step_index": 1, "type": "PLANNER_RESPONSE", "tool_calls": [file]}
                step = {"step_index": 2, "type": "GENERIC", "content": "x\n" * 2000 + failed}
                steps = [plan, transcript.cut_step({**step, **fields})]
                row = transcript.steps_to_rows(steps, cfg, "conv", step_tool_meta=meta, **ids)[-1]
                attrs = json.loads(row["attributes"])
                found = (attrs["tool_name"], row["status"], attrs.get("tool_call_id"))
                self.assertEqual(found, shown)

    def test_imported_step_is_listed_with_its_own_call(self) -> None:
        log, old = self.root / "log.jsonl", self.root / "old.jsonl"
        turn = {"invocationNum": 0, "initialNumSteps": 1}
        text = "Command exited with code {}."
        # (start, end, exit code) of each call of step 3, the turns, (second, exit code) of
        # the imported step -> the starts, the hooks' exit codes, and the step, as listed
        first, second = (2.2, 3.4, 2), (22.2, 23.4, 2)
        for calls, turns, created, code, order in (
            # The step of the first call. It replaces the row of that call, but not once
            # another call has had its number.
            ([first], (0.5,), 2, 2, ["start", "step"]),
            ([(2.2, 3.4, 0), second], (0.5, 20.5), 2, 0, ["start", 0, "step", "start", 2]),
            ([first, second], (0.5, 20.5), 2, 2, ["start", 2, "step", "start", 2]),
            # Another result than the hook saw, so that row stays, and stays the last one.
            ([(2.2, 5.4, 2)], (0.5,), 2, 0, ["start", "step", 2]),
            ([first, second], (0.5,), 2, 0, ["start", "step", 2, "start", 2]),
            # The transcript can have an older time than the turn, if it is the first one.
            ([first], (0.5,), -5, 0, ["start", "step", 2]),
            # A call of an earlier turn, which no hook saw.
            ([second], (0.5, 20.5), 2, 0, ["step", "start", 2]),
            # The step of the second call, whose end no hook saw.
            ([(2.2, 3.4, 0), (13.2, None, 0)], (0.5,), 13, 0, ["start", 0, "start", "step"]),
        ):
            case = {"calls": calls, "turns": turns, "created": created, "code": code}
            with self.subTest(**case), self._hooks_at_set_times(log) as (hook, at):
                hooks: list[tuple[float, str, dict[str, Any]]] = []
                hooks += [(begin, "PreInvocation", turn) for begin in turns]
                hooks += [(20, "Stop", {"terminationReason": "COMPLETED", "fullyIdle": True})]
                for call_id, (start, end, result) in zip("ab", calls):
                    run = {"stepIdx": 3, "toolCall": {"name": "run_command", "id": call_id}}
                    hooks.append((start, "PreToolUse", run))
                    if end is not None:
                        done = {**run, "error": "", "result": text.format(result)}
                        hooks.append((end, "PostToolUse", done))
                for when, event, payload in sorted(hooks, key=lambda entry: entry[0]):
                    hook(when, event, **payload)
                step = {"step_index": 3, "type": "RUN_COMMAND", "content": text.format(code)}
                old.write_bytes(_jsonl([{**step, "created_at": at(created)}]))
                self._import(old)
                events = self._main_json(["inspect", "--limit", "0"])["events"]
                listed = [
                    "start"
                    if event["event_type"] == "TOOL_STARTING"
                    else event["exit_code"] if event["provisional"] else "step"
                    for event in events
                    if event["event_type"] in ("TOOL_STARTING", "TOOL_COMPLETED")
                ]
                self.assertEqual(listed, order)

    def test_import_of_an_older_step_is_not_the_latest_result(self) -> None:
        log, old = self.root / "log.jsonl", self.root / "old.jsonl"
        turn = {"invocationNum": 0, "initialNumSteps": 1}
        stop = {"terminationReason": "COMPLETED", "fullyIdle": True}
        last_end = ["inspect", "--event-type", "TOOL_COMPLETED", "--limit", "1"]
        one, two = (
            {"stepIdx": 3, "toolCall": {"name": "run_command", "id": i}} for i in ("a", "b")
        )
        # The end of the first call is known from its hook, from its step, or not at all.
        for seen, created, started in itertools.product(
            ("hook", "end", "stop", "none"), (2, 3), (True, False)
        ):
            with (
                self.subTest(seen=seen, created=created, started=started),
                self._hooks_at_set_times(log) as (hook, at),
            ):
                text = "Command exited with code {}."
                step = {"step_index": 3, "type": "RUN_COMMAND", "created_at": at(created)}
                old.write_bytes(_jsonl([{**step, "content": text.format(0)}]))
                hook(0.5, "PreInvocation", **turn)
                if seen != "none":
                    hook(2.2, "PreToolUse", **one)
                    log.write_bytes(old.read_bytes() if seen == "end" else b"")
                    hook(3.4, "PostToolUse", **one, error="", result=text.format(0))
                    log.write_bytes(old.read_bytes() if seen in ("end", "stop") else b"")
                hook(6.5, "Stop", **stop)
                log.write_bytes(b"")
                hook(20.5, "PreInvocation", **turn)
                if started:
                    hook(22.2, "PreToolUse", **two)
                hook(23.4, "PostToolUse", **two, error="", result=text.format(2))
                hook(26, "Stop", **stop)
                (before,) = self._main_json(last_end)["events"]
                self.assertEqual((before["status"], before["exit_code"]), ("ERROR", 2))
                self._import(old)
                (after,) = self._main_json(last_end)["events"]
                for name in ("status", "exit_code", "timestamp", "invocation_id"):
                    self.assertEqual(after[name], before[name])
                # The step of the second call itself still comes after its start.
                (self.root / "new.jsonl").write_bytes(
                    _jsonl([{**step, "content": text.format(2), "created_at": at(22)}])
                )
                self._import(self.root / "new.jsonl")
                (after,) = self._main_json(last_end)["events"]
                self.assertEqual((after["exit_code"], after["provisional"]), (2, False))
        # Both calls end in the second in which the first step was created.
        with self._hooks_at_set_times(log) as (hook, at):
            hook(0.5, "PreInvocation", **turn)
            for call, second, code in ((one, 3.2, 0), (two, 3.6, 2)):
                hook(second, "PreToolUse", **call)
                hook(second + 0.2, "PostToolUse", **call, error="", result=text.format(code))
            old.write_bytes(_jsonl([{**step, "content": text.format(0), "created_at": at(3)}]))
            self._import(old)
            (after,) = self._main_json(last_end)["events"]
            self.assertEqual((after["status"], after["exit_code"]), ("ERROR", 2))

    def test_steps_that_a_budget_puts_back_change_no_planner_guard(self) -> None:
        # Two steps share a line, and the rows of a Stop end within it, so both are put back.
        # The step before them is then converted again, as if they had not been read.
        log = self.root / "log.jsonl"
        turn, post = {"invocationNum": 0, "initialNumSteps": 1}, {"invocationNum": 0}
        run = {"name": "run_command"}
        call = {"stepIdx": 3, "toolCall": {**run, "id": "b"}}
        long = {"step_index": 5, "type": "PLANNER_RESPONSE", "content": "x" * 9000}
        lines = (
            {"type": "PLANNER_RESPONSE", "tool_calls": [{**run, "id": "d"}]},
            {"type": "PLANNER_RESPONSE", "content": "done"},
            {"type": "USER_INPUT", "content": "more"},
        )
        # Without IDs, only the metadata of a call that is over tells that it is none of these.
        plans = (([{**run, "id": "a"}], 6.2), ([{"name": "x"}, {"name": "y"}], 4.6))
        for line, (calls, end) in itertools.product(lines, plans):
            case = {"line": line, "calls": calls}
            with self.subTest(**case), self._hooks_at_set_times(log) as (hook, at):
                # The planner step names other calls, and the step of one is written late.
                plan = {"step_index": 2, "type": "PLANNER_RESPONSE", "created_at": at(1)}
                plan = _jsonl([{**plan, "tool_calls": calls}])
                step = {"step_index": 3, "type": "RUN_COMMAND", "created_at": at(2)}
                step = _jsonl([{**step, "content": "Command exited with code 0."}])
                shared = _jsonl([{**line, "step_index": 4}])[:-1] + b"\r" + _jsonl([long])
                hook(0.5, "PreInvocation", **turn)
                done = {**call, "error": "", "result": "Command exited with code 2."}
                hook(4.2, "PreToolUse", **call)
                if end < 4.9:
                    hook(end, "PostToolUse", **done)
                log.write_bytes(plan)
                hook(4.9, "PostInvocation", **post)
                if end > 4.9:
                    hook(end, "PostToolUse", **done)
                log.write_bytes(plan + step + shared)
                with mock.patch.object(hook_entrypoint, "_STOP_ROWS_MAX_BYTES", 6000):
                    hook(8.5, "Stop", terminationReason="COMPLETED", fullyIdle=True)
                (row,) = self._transcript_tool_rows()
                self.assertEqual(row.get("tool_call_id"), None)
                rows = [json.loads(r["attributes"]) for r in self._spool_rows()]
                self.assertEqual({r.get("step_index") for r in rows} & {4, 5}, set())
                self.assertIn(("run_command", "ERROR", 2, True), self._tool_ends()[0])

    def test_planner_step_without_calls_keeps_the_guard_of_an_earlier_turn(self) -> None:
        # A prompt comes before the next command, which no hook saw. So it is of no call of
        # the turn before, also if a reply without calls, or one with a later number, follows.
        log = self.root / "log.jsonl"
        prompt = {"step_index": 1, "type": "USER_INPUT", "content": "more"}
        reply = {"type": "PLANNER_RESPONSE", "content": "text"}
        run = {**reply, "tool_calls": [{"name": "run_command"}]}
        step = {"step_index": 3, "type": "RUN_COMMAND", "content": "done"}
        for replies in (
            [{**reply, "step_index": 2}],
            [{**reply, "step_index": 2, "tool_calls": []}],
            [{**run, "step_index": 4}],
        ):
            for early in (0, 1, 2):
                with self.subTest(replies=replies, early=early):
                    self._fail_step_3(log)
                    steps = [prompt, *replies, step]
                    log.write_bytes(_jsonl(steps[:early]))
                    self._run_hook("PostInvocation", log, invocationNum=0)
                    self._stop(log, *steps)
                    (row,) = self._transcript_tool_rows()
                    self.assertEqual((row.get("tool_call_id"), row.get("exit_code")), (None, None))
                    self.assertIn(("run_command", "ERROR", 2, True), self._tool_ends()[0])

    def test_call_keeps_its_step_if_no_hook_saw_its_turn_begin(self) -> None:
        log = self.root / "log.jsonl"
        turn, post = {"invocationNum": 0, "initialNumSteps": 1}, {"invocationNum": 0}
        stop = {"terminationReason": "COMPLETED", "fullyIdle": True}
        run = {"stepIdx": 3, "toolCall": {"name": "run_command", "id": "tc-b"}}
        user = {"type": "USER_INPUT"}
        cases = itertools.product(("PostInvocation", "SessionStart"), (True, False), (30.2, 40))
        for first, started, read in cases:
            case = {"first": first, "started": started, "read": read}
            with self.subTest(**case), self._hooks_at_set_times(log) as (hook, at):
                steps = [
                    {**user, "step_index": 0, "content": "one", "created_at": at(0)},
                    {**user, "step_index": 1, "content": "two", "created_at": at(26)},
                    # Created before the first hook of the second turn, which comes late.
                    {"step_index": 3, "type": "RUN_COMMAND", "content": "x", "created_at": at(27)},
                ]
                for second, event, payload in (
                    (0.5, "PreInvocation", turn),
                    (5, "PostInvocation", post),
                    (6.5, "Stop", stop),
                    (28.2, first, post if first == "PostInvocation" else {}),
                    *([(28.4, "PreToolUse", run)] if started else []),
                    (30.2, "PostToolUse", {**run, "result": "Command exited with code 2."}),
                    (40, "Stop", stop),
                ):
                    count = {5: 1, 28.2: 2, read: 3}.get(second)
                    if count:
                        log.write_bytes(_jsonl(steps[:count]))
                    hook(second, event, **payload)
                self.assertEqual(self._tool_ends()[0], [("run_command", "ERROR", 2, False)])
                ends = [r for r in self._spool_rows() if r["event_type"] == "TOOL_COMPLETED"]
                ends = [json.loads(r["attributes"]) for r in ends]
                self.assertEqual({r["tool_call_id"] for r in ends}, {"tc-b"})

    def test_step_metadata_with_odd_keys_or_numbers_drops_no_rows(self) -> None:
        cfg = _FixtureCfg(self.spool_dir, dry_run=True)
        run = {"tool_name": "run_command", "tool_call_id": "b", "trace_id": "t"}
        steps = [
            {"step_index": 0, "type": "USER_INPUT", "content": "go"},
            {"step_index": 1, "type": "PLANNER_RESPONSE", "tool_calls": [{"name": "run_command"}]},
            {"step_index": 2, "type": "RUN_COMMAND", "content": "Command exited with code 2."},
        ]

        def convert(meta: dict[str, Any], *read: dict[str, Any]) -> list[dict[str, Any]]:
            ids = {"invocation_id": "conv:inv-1", "trace_id": "t", "parent_span_id": "s"}
            rows = transcript.steps_to_rows(list(read), cfg, "conv", step_tool_meta=meta, **ids)
            return [json.loads(row["attributes"]) for row in rows]

        # Characters that are digits, but no ASCII ones, and too many of them.
        for key in ("\u00b2", "\u0663", "-1", "", "9" * 5000):
            for trace in ("t", "earlier"):
                with self.subTest(key=key[:5], trace=trace):
                    meta = {key: {**run, "trace_id": trace}, "2": dict(run)}
                    rows = convert(meta, *steps)
                    self.assertEqual([row["step_index"] for row in rows], [0, 1, 2])
                    self.assertEqual(rows[2]["tool_call_id"], "b")
                    self.assertNotIn("planned", meta[key])
                    self.assertEqual(hook_entrypoint._tracked_tool_step_indices(meta, {}), {2})
                    self.assertEqual(set(state._sanitize_step_tool_meta(meta)), {"2"})
        # True is no step number, though it is 1 in Python.
        named = {**steps[1], "tool_calls": [{"name": "run_command", "id": "a"}]}
        self.assertIsNone(transcript.planner_call_ids({**named, "step_index": True}))
        odd = {"planner": {"step": True, "ids": ["a"], "names": [""]}}
        self.assertEqual(state._sanitize_step_tool_meta(odd), {})
        odd = {"2": {**run, "planned": {"step": True, "calls": [0]}}}
        self.assertEqual(state._sanitize_step_tool_meta(odd), {"2": run})
        odd = {"2": {**run, "planned": {"step": 1, "calls": [0, True]}}}
        kept = state._sanitize_step_tool_meta(odd)["2"]["planned"]
        self.assertEqual(kept, {"step": 1, "calls": [0]})
        planned = {"trace_id": "earlier", "planned": {"step": 0, "calls": [0]}}
        for index, call_id in ((1, None), (True, "b")):
            with self.subTest(index=index):
                other = {**steps[2], "step_index": index}
                row = convert({"2": {**run, **planned}}, other, steps[2])[-1]
                self.assertEqual((row["step_index"], row.get("tool_call_id")), (2, call_id))
        odd = {"planner": {"step": 1, "ids": ["a", "b"], "names": [None, "x"]}}
        self.assertEqual(state._sanitize_step_tool_meta(odd)["planner"]["names"], ["", "x"])
        # An older version kept the IDs without the names.
        for ids, call_id in ((["a"], None), (["b"], "b"), (["a", "b"], "b")):
            with self.subTest(ids=ids):
                older = {"planner": {"step": 1, "ids": ids}, "2": dict(run)}
                for meta in (state._sanitize_step_tool_meta(older), older):
                    self.assertEqual(meta["planner"]["ids"], ids)
                    (row,) = convert(meta, steps[2])
                    self.assertEqual((row.get("tool_call_id"), row["exit_code"]), (call_id, 2))

    def test_step_of_a_call_is_its_step_whenever_its_start_is_seen(self) -> None:
        log = self.root / "log.jsonl"
        turn = {"invocationNum": 0, "initialNumSteps": 1}
        stop = {"terminationReason": "COMPLETED", "fullyIdle": True}
        run = {"name": "run_command", "id": "tc-b"}
        start, end = {"stepIdx": 3, "toolCall": run}, {"toolCall": run, "result": "ok"}
        # The second turn begins at 25.5 s, and the step is created in that second.
        cases = (
            ((25.8, "PreToolUse", start), (31.2, "PostToolUse", {**end, "stepIdx": 3})),
            # The start is seen in the turn after that, and the end has no step.
            (
                (30.2, "PostToolUse", end),
                (31, "Stop", stop),
                (32, "PreInvocation", turn),
                (32.2, "PreToolUse", start),
            ),
        )
        for hooks in cases:
            with self.subTest(hooks=hooks), self._hooks_at_set_times(log) as (hook, at):
                for second, event, payload in (
                    (0.5, "PreInvocation", turn),
                    (6.5, "Stop", stop),
                    (25.5, "PreInvocation", turn),
                    *hooks,
                ):
                    hook(second, event, **payload)
                step = {"step_index": 3, "type": "RUN_COMMAND", "content": "ok"}
                log.write_bytes(_jsonl([{**step, "created_at": at(25)}]))
                hook(40, "Stop", **stop)
                (row,) = self._transcript_tool_rows()
                self.assertEqual(row.get("tool_call_id"), "tc-b")

    def test_end_takes_its_step_unless_the_planner_names_the_ids_of_others(self) -> None:
        log = self.root / "log.jsonl"
        run = {"name": "run_command"}
        call = {"stepIdx": 3, "toolCall": {**run, "id": "tc-b"}}
        end = {**call, "error": "", "result": "Command exited with code 2."}
        other, own = {**run, "id": "tc-a"}, {**run, "id": "tc-b"}
        prompt = {"step_index": 2, "type": "USER_INPUT", "content": "more"}
        # (calls of the planner step, the step after it) -> whether step 3 is of the call
        cases = (
            ([other], [], False),
            ([other, own], [], True),
            ([other, run], [], True),
            ([{"name": "server_run"}], [], True),
            ([other], [prompt], True),
        )
        for calls, after, same in cases:
            with self.subTest(calls=calls, after=after):
                self._run_hooks(log, ("PreToolUse", call))
                plan = {"step_index": 1, "type": "PLANNER_RESPONSE", "tool_calls": calls}
                step = {"step_index": 3, "type": "RUN_COMMAND", "content": "done"}
                log.write_bytes(_jsonl([plan, *after, step]))
                self._run_hook("PostToolUse", log, **end)
                ids = [row.get("tool_call_id") for row in self._transcript_tool_rows()]
                self.assertEqual(ids, ["tc-b"] if same else [None])
                # The end writes a row of its own only if it did not find its step.
                ends = [r for r in self._spool_rows() if r["event_type"] == "TOOL_COMPLETED"]
                self.assertEqual(len(ends), 1 if same else 2)

    def test_call_that_ended_without_a_step_or_never_is_of_its_turn(self) -> None:
        log = self.root / "log.jsonl"
        run = {"name": "run_command", "id": "tc-a"}
        failed, passed = "Command exited with code 2.", "Command exited with code 0."
        start = ("PreToolUse", {"stepIdx": 3, "toolCall": run})
        end = ("PostToolUse", {"toolCall": run, "error": "", "result": failed})
        error = ("PostToolUse", {**end[1], "error": "gone", "result": ""})
        plan = {"step_index": 1, "type": "PLANNER_RESPONSE", "tool_calls": [{"name": "read_file"}]}
        plan["tool_calls"].append({"name": "run_command"})
        planned = [plan, {"step_index": 2, "type": "CHECKPOINT"}]
        # (hooks of the call, the steps of the next turn before step 3, its text) -> its row
        cases = (
            ((start,), planned, "done", ("read_file", None, None)),
            ((start, end), planned, "done", ("read_file", None, None)),
            ((end, start), planned, "done", ("read_file", None, None)),
            ((start, end), [], passed, ("run_command", None, 0)),
            ((end, start), [], passed, ("run_command", None, 0)),
            ((start, error), [], passed, ("run_command", None, 0)),
            ((error, start), [], passed, ("run_command", None, 0)),
            # The late step of the call itself.
            ((start, end), [], "done", ("run_command", "tc-a", 2)),
            ((end, start), [], "done", ("run_command", "tc-a", 2)),
        )
        for hooks, before, text, shown in cases:
            with self.subTest(hooks=hooks, before=before, text=text):
                self._run_hooks(log, *hooks)
                self._stop(log)
                self._run_hook("PreInvocation", log, invocationNum=0, initialNumSteps=1)
                kind = "GENERIC" if before else "RUN_COMMAND"
                self._stop(log, *before, {"step_index": 3, "type": kind, "content": text})
                (row,) = self._transcript_tool_rows()
                found = (row["tool_name"], row.get("tool_call_id"), row.get("exit_code"))
                self.assertEqual(found, shown)

    def test_step_of_a_newer_call_is_known_by_its_time_or_result(self) -> None:
        log = self.root / "log.jsonl"
        run, failed = {"name": "run_command"}, "Command exited with code 2."
        turn = {"invocationNum": 0, "initialNumSteps": 1}
        stop = {"terminationReason": "COMPLETED", "fullyIdle": True}
        old, new = ({"stepIdx": 3, "toolCall": {**run, "id": i}} for i in ("tc-a", "tc-b"))
        passed = "Command exited with code 0."
        by_code, by_error, no_code = ({"result": failed}, {"error": "gone"}, {"result": "text"})
        # (what the hook gives, when the step was created, its text) -> its exit code. The
        # step can have another code, if the time tells that it is of this call.
        cases = (
            (by_code, 28, passed, 0),
            (by_code, 28, "done", 2),
            (by_code, None, failed, 2),
            (by_code, None, "done", 2),
            (by_error, None, failed, 2),
            (no_code, None, failed, 2),
            (no_code, None, passed, 0),
        )
        for (given, created, text, code), read in itertools.product(
            cases, ("PostToolUse", "Stop")
        ):
            case = {"given": given, "created": created, "text": text, "read": read}
            with self.subTest(**case), self._hooks_at_set_times(log) as (hook, at):
                hook(0.5, "PreInvocation", **turn)
                hook(5.2, "PostToolUse", **old, error="", result=passed)
                hook(6.5, "Stop", **stop)
                hook(25.5, "PreInvocation", **turn)
                hook(28.2, "PreToolUse", **new)
                step = {"step_index": 3, "type": "RUN_COMMAND", "content": text}
                step = {**step, "created_at": at(created)} if created else step
                log.write_bytes(_jsonl([step]) if read == "PostToolUse" else b"")
                hook(30.2, "PostToolUse", **{**new, "error": "", "result": "", **given})
                if read == "Stop":  # The hooks of a call can run twice.
                    hook(31, "PreToolUse", **new)
                    hook(31.2, "PostToolUse", **{**new, "error": "", "result": "", **given})
                log.write_bytes(_jsonl([step]))
                hook(40, "Stop", **stop)
                (row,) = self._transcript_tool_rows()
                self.assertEqual((row["tool_call_id"], row["exit_code"]), ("tc-b", code))

    def test_tail_reports_a_later_call_with_the_step_of_an_earlier_one(self) -> None:
        old, new = self.root / "old.jsonl", self.root / "new.jsonl"

        def turn(
            hook: Callable[..., None], begin: float, created: str,
            log: Path, call: dict[str, Any], code: int, late: bool,
        ) -> None:
            """Runs one command, whose step comes after its end if `late`."""
            text = f"Command exited with code {code}."
            path = {"transcriptPath": str(log)}
            run = {**path, "stepIdx": 3, "toolCall": {"name": "run_command", **call}}
            steps = _jsonl([_step(3, "RUN_COMMAND", content=text, created_at=created)])
            log.write_bytes(b"")
            hook(begin, "PreInvocation", **path, invocationNum=0, initialNumSteps=1)
            hook(begin + 0.2, "PreToolUse", **run)
            log.write_bytes(b"" if late else steps)
            hook(begin + 0.3, "PostToolUse", **run, error="", result=text)
            log.write_bytes(steps)
            hook(begin + 0.35, "Stop", **path, terminationReason="COMPLETED", fullyIdle=True)

        ids = (({"id": "a"}, {"id": "b"}), ({}, {}))
        for (first, second), code, late in itertools.product(ids, (0, 2), (True, False)):
            # Both turns are in one second. With IDs, both steps can have one time: it is
            # not from before the second in which the second turn began.
            for same in (False, True) if first else (False,):
                case = {"first": first, "code": code, "late": late, "same": same}
                with self.subTest(**case), self._hooks_at_set_times(old) as (hook, at):
                    turn(hook, 10.1, at(10.2), old, first, code, True)

                    def again() -> None:
                        turn(hook, 10.5, at(10.2 if same else 10.6), new, second, 2, late)

                    def replay() -> None:
                        # `import` writes both steps again, without an ID, and a file is copied.
                        self._import(old)
                        self._import(new)
                        path = sorted(self.spool_dir.rglob("*.json"))[-1]
                        shutil.copyfile(path, path.with_name(f"9{path.name}"))

                    events, summary = self._follow_clock([again, replay], 4)
                    ends = [e for e in events if e["event_type"] == "TOOL_COMPLETED"]
                    found = [(e["status"], e["exit_code"], e["provisional"]) for e in ends]
                    before = ("ERROR" if code else "OK", code, False)
                    self.assertEqual(found, [before, ("ERROR", 2, False)])
                    self.assertGreater(summary["new_events"], 0)

    def test_seen_rows_compare_the_calls_of_tool_rows_only(self) -> None:
        ti = _trace_inspector()
        row = _live_row("e1", "TOOL_COMPLETED", "21:39:11", tool_call_id="a")
        self.assertEqual(ti._row_call(row), ("a", row["timestamp"]))
        self.assertIsNone(ti._row_call({**row, "event_type": "LLM_RESPONSE"}))
        seen = ti._SeenRows()
        seen.add("known by its key", None)
        seen.add("known by its key", ("a", "1"))
        self.assertTrue(seen.has("known by its key", ("b", "2")))
        self.assertFalse(seen.has("not known", None))

    def test_tail_reports_a_row_that_is_built_from_the_transcript_once(self) -> None:
        # The step has no time and the call no ID, so the rows have two times and no ID.
        log = self.root / "log.jsonl"
        run = {"stepIdx": 3, "toolCall": {"name": "run_command"}}
        self._run_hooks(log, ("PreToolUse", run), ("PostToolUse", {**run, "result": "ok"}))
        self._stop(log, {"step_index": 3, "type": "RUN_COMMAND", "content": "ok"})
        files = {path: path.read_bytes() for path in self.spool_dir.rglob("*.json")}

        def drain() -> None:
            for path in files:
                path.unlink(missing_ok=True)

        def restore() -> None:
            for path, data in files.items():
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                path.write_bytes(data)

        for actions in ([drain], [restore, drain], [drain, restore]):
            with self.subTest(actions=[action.__name__ for action in actions]):
                (restore if actions[0] is drain else drain)()
                events, summary = self._follow_clock(actions, 3)
                ends = [e for e in events if e["event_type"] == "TOOL_COMPLETED"]
                # The time cannot tell that the row of the hook is of the same call.
                ends = [e for e in ends if not e["provisional"]]
                self.assertEqual(len(ends), 1, summary)
                kind = "state" if actions[-1] is drain else "dry_run_spool"
                self.assertEqual(summary["source"]["kind"], kind)

    def test_import_of_a_step_of_another_tool_hides_no_failure(self) -> None:
        log = self.root / "log.jsonl"
        code = "Command exited with code 2."
        # (tool, its result, its error, type of the imported step) -> whether it is replaced
        cases = (
            ("run_command", code, "", "READ_FILE", False),
            ("command_status", code, "", "RUN_COMMAND", False),
            ("read_file", "", "no such file", "RUN_COMMAND", False),
            # The type does not tell the tool, which is not enough to hide a failure.
            ("read_file", "", "no such file", "VIEW_FILE", False),
            ("read_file", "text", "", "VIEW_FILE", True),
            ("run_command", code, "", "RUN_COMMAND", True),
            ("bash", code, "", "RUN_COMMAND", True),
            # The step names its tool, or neither its name nor its type tells it.
            ("read_file", "text", "", "GENERIC grep", False),
            ("read_file", "", "no such file", "GENERIC", True),
            ("unknown", "", "no such file", "VIEW_FILE", True),
        )
        for tool, result, error, step, replaced in cases:
            with self.subTest(tool=tool, error=error, step=step):
                kind, _, named = step.partition(" ")
                run = {"stepIdx": 3, "toolCall": {"name": tool, "id": "tc-a"}}
                self._run_hooks(log, ("PreToolUse", run))
                created = self._now()
                self._run_hook("PostToolUse", log, **run, error=error, result=result)
                failed = bool(error) or result == code
                told = {"status": "ERROR", "error": "failed"} if failed else {"status": "DONE"}
                told |= {"content": result}
                told |= {"tool_calls": [{"name": named}]} if named else {}
                log.write_bytes(_jsonl([_step(3, kind, **told, created_at=created)]))
                self._import(log)
                status = "ERROR" if failed else "OK"
                left = (tool, status, 2 if result == code else None, True)
                listed, hidden = self._tool_ends()
                its = named or kind.lower()
                its_code = left[2] if step == "RUN_COMMAND" else None
                found = [(its, status, its_code, False), left][: 1 if replaced else 2]
                self.assertCountEqual(listed, found)
                self.assertEqual(hidden, int(replaced))

    def test_step_of_a_file_tool_replaces_the_row_of_its_own_call(self) -> None:
        # Without an ID, the rows share the span of the call. Its step has another name.
        log = self.root / "log.jsonl"
        read = {"stepIdx": 3, "toolCall": {"name": "read_file"}}
        failed = {"error": "no such file", "result": ""}
        self._run_hooks(log, ("PreToolUse", read))
        created = self._now()
        self._run_hook("PostToolUse", log, **read, **failed)
        self._stop(log, _step(3, "VIEW_FILE", error="no such file", created_at=created))
        self.assertEqual(self._tool_ends(), ([("view_file", "ERROR", None, False)], 1))

    def test_equal_ids_with_two_spans_are_two_calls(self) -> None:
        # Rows that a hook wrote with the ID of an earlier call have a span of their own.
        call = {"step_index": 3, "tool_call_id": "tc-a"}
        end = _live_row("hook", "TOOL_COMPLETED", "21:39:11.5", exit_code=2, transcript_pending=True, **call)
        step = _live_row("step", "TOOL_COMPLETED", "21:39:11", exit_code=0, **call)
        for first, second, left in (("a", "b", ["hook"]), ("a", "a", []), ("a", None, [])):
            with self.subTest(first=first, second=second):
                rows = [{**end, "span_id": first}], [{**step, "span_id": second}]
                self.assertCountEqual(self._listed(*rows), ["step", *left])
        # Only its time tells the place of a step with the ID of another call.
        start = _live_row("start", "TOOL_STARTING", "21:39:11.5", step_index=3, tool_call_id="b")
        step = _live_row("step", "TOOL_COMPLETED", "21:39:11", step_index=3, tool_call_id="a")
        self.assertEqual(self._listed([start], [step]), ["step", "start"])

    def test_start_without_a_step_is_matched_by_its_call(self) -> None:
        run = {"tool_name": "run_command"}
        ends = {"step_index": 3, "transcript_pending": True}
        for name in ("tool_call_id", "span"):
            for known in ({}, {"exit_code": 2}):
                with self.subTest(name=name, known=known):
                    def row(event_id: str, kind: str, at: str, call: str, **attrs: Any) -> Any:
                        if name == "tool_call_id" and call:
                            attrs[name] = call
                        made = _live_row(event_id, kind, at, **run, **attrs)
                        span = call or "of-the-step" if name == "span" else None
                        return {**made, "span_id": span}

                    listed = self._listed(
                        [row("start1", "TOOL_STARTING", "21:39:10.5", "", step_index=3)],
                        [row("hook1", "TOOL_COMPLETED", "21:39:11.5", "", **ends, **known)],
                        [row("start2", "TOOL_STARTING", "21:39:13.5", "b")],
                        # In the second in which the first call ended.
                        [row("step2", "TOOL_COMPLETED", "21:39:11", "b", step_index=3, exit_code=2)],
                    )
                    # The step comes after the start of its own call.
                    self.assertEqual(listed, ["start1", "hook1", "start2", "step2"])
                    # The row of the first call, written late, does not.
                    listed = self._listed(
                        [row("start1", "TOOL_STARTING", "21:39:10.5", "a", step_index=3)],
                        [row("hook1", "TOOL_COMPLETED", "21:39:11.5", "a", **ends, exit_code=2)],
                        [row("start2", "TOOL_STARTING", "21:39:13.5", "b", step_index=3)],
                        [row("step1", "TOOL_COMPLETED", "21:39:10", "a", step_index=3, exit_code=2)],
                    )
                    left = [] if name == "tool_call_id" else ["hook1"]
                    self.assertEqual(listed, ["start1", *left, "step1", "start2"])

    def test_imported_step_replaces_the_row_of_one_call_only(self) -> None:
        one = {"toolCall": {"name": "run_command", "id": "tc-a"}}
        two = {"toolCall": {"name": "run_command", "id": "tc-b"}}
        end = {"stepIdx": 3, "error": ""}
        log = self.root / "log.jsonl"
        # A start can come without the index of its step. The second call has the same one.
        for index in ({"stepIdx": 3}, {}):
            with self.subTest(index=index):
                self._start_hooks("full")
                log.write_bytes(b"")
                self._run_hook("PreToolUse", log, **one, stepIdx=3)
                self._run_hook("PostToolUse", log, **one, **end, result="Command exited with code 2.")
                self._run_hook("PreToolUse", log, **two, **index)
                created = self._now()
                self._run_hook("PostToolUse", log, **two, **end, result="Command exited with code 0.")
                passed = "Command exited with code 0."
                log.write_bytes(_jsonl([_step(3, "RUN_COMMAND", content=passed, created_at=created)]))
                self._import(log)
                listed, hidden = self._tool_ends()
                self.assertCountEqual(
                    listed, [("run_command", "ERROR", 2, True), ("run_command", "OK", 0, False)]
                )
                self.assertEqual(hidden, 1)

    def test_hook_error_without_an_exit_code_stays_until_a_code_comes(self) -> None:
        run = {"stepIdx": 3, "toolCall": {"name": "run_command", "id": "tc-1"}}
        silent = {"content": ""}
        code = "Command exited with code {}.\n\nCommand output:\ntext"
        # (error and result of the hook, the step that comes late) -> (code, transcript row, kept)
        cases: tuple[tuple[str, str, dict[str, Any], int | None, tuple[Any, ...], bool], ...] = (
            ("exit status 2", "", silent, None, ("OK", None), True),
            ("Command timed out", "", silent, None, ("OK", None), True),
            ("Command timed out", "", {"content": "text"}, None, ("OK", None), True),
            # Not the word of the step, so it does not take the error back.
            ("Command timed out", code.format(0), silent, 0, ("OK", None), True),
            ("Command timed out", code.format(2), silent, 2, ("ERROR", 2), False),
            # A code in the step wins, and so does its own error.
            ("exit status 2", "", {"content": code.format(0)}, None, ("OK", 0), False),
            ("exit status 2", "", {"content": code.format(2)}, None, ("ERROR", 2), False),
            ("exit status 2", "", {"content": "", "status": "ERROR"}, None, ("ERROR", None), False),
        )
        for mode in ("full", "metadata_only"):
            for error, result, late, known, (status, found), kept in cases:
                with self.subTest(mode=mode, error=error, result=result, late=late):
                    self._start_hooks(mode)
                    log = self.root / "late.jsonl"
                    log.write_bytes(b"")
                    self._run_hook("PreToolUse", log, **run)
                    self._run_hook("PostToolUse", log, **run, error=error, result=result)
                    hook = ("run_command", "ERROR", known, True)
                    self.assertEqual(self._tool_ends(), ([hook], 0))
                    log.write_bytes(_jsonl([_step(3, "GENERIC", **{"status": "DONE", **late})]))
                    self._run_hook("Stop", log, terminationReason="COMPLETED", fullyIdle=True)
                    step = ("run_command", status, found, False)
                    self.assertEqual(
                        self._tool_ends(), ([hook, step], 0) if kept else ([step], 1)
                    )

    def _provisional_left(self, *rows: tuple[str, str, dict[str, Any]]) -> list[str]:
        """The provisional rows listed for (event id, kind, attributes) rows of step 2.

        A row is written each second from 10.5 on, and has that time, or that of `at`.
        They are all of one turn, which started before.
        """
        kinds = {"start": "TOOL_STARTING", "hook": "TOOL_COMPLETED", "step": "TOOL_COMPLETED"}
        files = [[_live_row("begin", "INVOCATION_STARTING", "21:39:09.5")]]
        for second, (event_id, kind, attrs) in enumerate(rows, 10):
            attrs = {"step_index": 2, **attrs}
            at = attrs.pop("at", second + 0.5)
            if kind == "hook":
                attrs["transcript_pending"] = True
            files.append([_live_row(event_id, kinds[kind], f"21:39:{at:04.1f}", **attrs)])
        listed = self._listed(*files)
        hooks = [event_id for event_id, kind, _ in rows if kind == "hook"]
        # Nothing else is hidden.
        others = ["begin", *(event_id for event_id, kind, _ in rows if kind != "hook")]
        self.assertCountEqual([e for e in listed if e not in hooks], others)
        return [e for e in listed if e in hooks]

    def test_transcript_row_hides_no_provisional_row_of_another_call(self) -> None:
        one, two, none = {"tool_call_id": "tc-1"}, {"tool_call_id": "tc-2"}, {"tool_call_id": ""}
        failed = {"exit_code": 2}  # The same everywhere, so only the call decides.
        first = [("start1", "start", one), ("hook1", "hook", one | failed)]
        second = [("start2", "start", two), ("hook2", "hook", two)]
        unnumbered = [("start2", "start", two | {"step_index": None}), second[1]]
        three = {"tool_call_id": "tc-3"}
        third = [("start3", "start", three), ("hook3", "hook", three | failed)]
        older = [("start1", "start", one), ("step1", "step", one | {"at": 10})]
        cases: dict[str, tuple[list[tuple[str, str, dict[str, Any]]], list[str]]] = {
            "its own ID": ([*first, second[0], ("step", "step", two | failed)], ["hook1"]),
            "no ID": ([*first, second[0], ("step", "step", failed)], ["hook1"]),
            "both provisional": ([*first, *second, ("step", "step", two | failed)], ["hook1"]),
            "both provisional, no ID": (
                [*first, *second, ("step", "step", failed | {"at": 13})],
                ["hook1"],
            ),
            "no second start": ([*first, ("step", "step", two | failed)], ["hook1"]),
            "no IDs at all": (
                [
                    ("start1", "start", none),
                    ("hook1", "hook", none | failed),
                    ("start2", "start", none),
                    ("step", "step", failed),
                ],
                ["hook1"],
            ),
            # Of the same call: hidden, also when its start or its step is written late.
            "same call": ([*first, ("step", "step", one | failed)], []),
            "start again": (
                [*first, ("again", "start", one), ("step", "step", failed | {"at": 10})],
                [],
            ),
            "late step": ([*first, *second, ("step", "step", one | failed)], ["hook2"]),
            "late start": ([first[1], first[0], ("step", "step", failed | {"at": 10})], []),
            "late start, no IDs": (
                [
                    ("hook", "hook", failed),
                    ("start", "start", {}),
                    ("step", "step", failed | {"at": 10}),
                ],
                [],
            ),
            # Without an ID, the time when the step was created tells which call it is of.
            "copy of an older step": (
                [*older, *second, ("copy", "step", failed | {"at": 10})],
                ["hook2"],
            ),
            "copy of an older step, no IDs at all": (
                [
                    ("start1", "start", none),
                    ("step1", "step", none | {"at": 10}),
                    ("start2", "start", none),
                    ("hook2", "hook", none | failed),
                    ("copy", "step", failed | {"at": 10}),
                ],
                ["hook2"],
            ),
            "copy, then the newer step": (
                [
                    *older,
                    *second,
                    ("copy", "step", failed | {"at": 10}),
                    ("step2", "step", failed | {"at": 13}),
                ],
                [],
            ),
            "older step comes late, then the newer step": (
                [
                    *first,
                    *second,
                    ("step1", "step", one | failed | {"at": 10}),
                    ("step2", "step", failed | {"at": 13}),
                ],
                [],
            ),
            "older step comes late": (
                [*first, *second, ("step", "step", failed | {"at": 10})],
                ["hook1", "hook2"],
            ),
            "both steps in one second": (
                [*older, *second, ("step2", "step", failed | {"at": 10})],
                ["hook2"],
            ),
            "copy without a time": ([*older, *second, ("copy", "step", failed)], ["hook2"]),
            "copy of a step that hid nothing": (
                [
                    *first,
                    ("step2", "step", two | failed | {"at": 11}),
                    ("copy", "step", failed | {"at": 11}),
                ],
                ["hook1"],
            ),
            "copies of two older steps": (
                [
                    ("step1", "step", one | {"at": 10}),
                    ("step2", "step", two | {"at": 11}),
                    ("copy1", "step", failed | {"at": 10}),
                    *third,
                    ("copy2", "step", failed | {"at": 11}),
                ],
                ["hook3"],
            ),
            "copy of a step after a call without one": (
                [
                    *first,
                    ("step2", "step", two | failed | {"at": 12}),
                    *third,
                    ("copy", "step", failed | {"at": 12}),
                ],
                ["hook1", "hook3"],
            ),
            "newer step in the second in which the older call ended": (
                [
                    *first,
                    ("step1", "step", one | failed | {"at": 10}),
                    *second,
                    ("step2", "step", failed | {"at": 11}),
                ],
                [],
            ),
            # The second start has no index, so only the ends tell that there are two calls.
            "no second index": (
                [*first, *unnumbered, ("step", "step", failed | {"at": 13})],
                ["hook1"],
            ),
            "no second index, older step": (
                [*first, *unnumbered, ("step", "step", failed | {"at": 10})],
                ["hook1", "hook2"],
            ),
            "no second index, step without a time": (
                [*first, *unnumbered, ("step", "step", failed)],
                ["hook1", "hook2"],
            ),
            "no second index, and no second end": (
                [*first, unnumbered[0], ("step", "step", failed | {"at": 12})],
                ["hook1"],
            ),
            "no second index, and a step of the second in which the first call ended": (
                [*first, unnumbered[0], ("step", "step", failed | {"at": 11})],
                ["hook1"],
            ),
            "no second index, no IDs at all": (
                [
                    ("start1", "start", none),
                    ("hook1", "hook", none | failed),
                    ("start2", "start", none | {"step_index": None}),
                    ("hook2", "hook", none),
                    ("step", "step", failed | {"at": 13}),
                ],
                ["hook1"],
            ),
            "one call that ended twice": (
                [*first, ("again", "hook", one | failed), ("step", "step", failed | {"at": 10})],
                [],
            ),
            # A row that was kept can still be replaced.
            "both steps": (
                [*first, *second, ("step2", "step", two | failed), ("step1", "step", one | failed)],
                [],
            ),
        }
        for tag, (rows, left) in cases.items():
            with self.subTest(tag):
                self.assertEqual(self._provisional_left(*rows), left)

    def test_known_failure_is_hidden_only_for_what_is_known_to_be_its_step(self) -> None:
        call, none = {"tool_call_id": "tc-1"}, {}
        # (exit code of the hook, that of the step) -> hidden with the ID, and without one
        cases = (
            (2, None, False, False),
            (2, 0, True, False),
            (2, 7, True, False),
            (2, 2, True, True),
            (0, None, True, True),
            (0, 2, True, True),
            (None, None, True, True),
            (None, 0, True, True),
        )
        for known, found, with_id, without in cases:
            for of, hidden in ((call, with_id), (none, without)):
                with self.subTest(known=known, found=found, of=of):
                    hook, step = ({} if c is None else {"exit_code": c} for c in (known, found))
                    rows = [
                        ("start", "start", call),
                        ("hook", "hook", call | hook),
                        ("step", "step", of | step | {"at": 10}),
                    ]
                    self.assertEqual(self._provisional_left(*rows), [] if hidden else ["hook"])
        # An error for which the hook gave no code can be one with a code. Not the reverse:
        # the step shows another failure than the hook, such as a timeout.
        for hook_code, step_code in ((2, None), (None, 2), (None, None)):
            with self.subTest(hook=hook_code, step=step_code):
                hook = {"step_index": 2, "exit_code": hook_code, "transcript_pending": True}
                rows = [
                    _live_row("begin", "INVOCATION_STARTING", "21:39:09.5"),
                    _live_row("hook", "TOOL_COMPLETED", "21:39:11.5", **hook),
                    _live_row("step", "TOOL_COMPLETED", "21:39:11", step_index=2, exit_code=step_code),
                ]
                rows[1]["status"] = rows[2]["status"] = "ERROR"
                listed = self._listed(*([row] for row in rows))
                left = ["hook"] if hook_code else []
                self.assertCountEqual(listed, ["begin", *left, "step"])
        # A success is not, and neither is a step from before the last start of the turn's
        # number, which counts from 1 again when the hooks lose their state.
        for code, status, begins in ((0, "OK", ["09.5"]), (2, "ERROR", ["01.5", "10.5"])):
            with self.subTest(status=status):
                rows = [_live_row("begin", "INVOCATION_STARTING", f"21:39:{at}") for at in begins]
                hook = {"step_index": 2, "transcript_pending": True}
                rows += [
                    {**_live_row("hook", "TOOL_COMPLETED", "21:39:11.5", **hook), "status": "ERROR"},
                    _live_row("step", "TOOL_COMPLETED", "21:39:10", step_index=2, exit_code=code),
                ]
                self.assertEqual(rows[-1]["status"], status)
                self.assertIn("hook", self._listed(*([row] for row in rows)))

    def test_calls_without_ids_are_matched_by_their_span(self) -> None:
        def row(event_id: str, kind: str, at: str, **attrs: Any) -> dict[str, Any]:
            return {**_live_row(event_id, kind, at, step_index=2, **attrs), "span_id": "of-step-2"}

        # No start of a turn is needed, and a code of the step wins, also 0.
        call = [
            [row("start", "TOOL_STARTING", "21:39:10.5")],
            [row("hook", "TOOL_COMPLETED", "21:39:11.5", exit_code=2, transcript_pending=True)],
        ]
        # But not in the second in which the call ended: a later call can have a step then.
        cases = [(0, 10, []), (2, 10, []), (None, 10, ["hook"]), (0, 11, ["hook"]), (0, 12, ["hook"])]
        for code, at, left in cases:
            with self.subTest(code=code, at=at):
                step = row("step", "TOOL_COMPLETED", f"21:39:{at}", exit_code=code)
                self.assertCountEqual(self._listed(*call, [step]), ["start", "step", *left])
                # The same if the hook of the start writes last.
                self.assertCountEqual(self._listed(*call[::-1], [step]), ["start", "step", *left])
        # In that second, the same failure in the same turn is still taken as the same call.
        begin = [_live_row("begin", "INVOCATION_STARTING", "21:39:09.5")]
        step = [row("step", "TOOL_COMPLETED", "21:39:11", exit_code=2)]
        self.assertEqual(self._listed(begin, *call, step), ["begin", "start", "step"])
        # A start without a step can be of a later call with this step, which has the same
        # span. The row of the step is known to be of the first call only if it came before.
        other = [_live_row("other", "TOOL_STARTING", "21:39:11.8")]
        step = [row("step", "TOOL_COMPLETED", "21:39:10", exit_code=0)]
        self.assertEqual(self._listed(*call, step, other), ["start", "step", "other"])
        self.assertCountEqual(self._listed(*call, other, step), ["start", "hook", "other", "step"])
        # The start of the first call itself can lack the step too.
        own = [_live_row("own", "TOOL_STARTING", "21:39:10.5")]
        self.assertEqual(self._listed(own, call[1], step), ["own", "step"])

    def test_simulated_sessions_are_listed_in_their_true_order(self) -> None:
        ti = _trace_inspector()
        for seed in range(200):
            hooks, pairs, replaced = _simulated_session(random.Random(seed))
            groups: dict[str, Any] = {}
            for number, rows in enumerate(hooks):
                ti._group_rows(groups, rows, 5_000.0 + number, f"{number:04d}.json", "spool")
            listed = [row["event_id"] for row in groups["sess-live"].rows()]
            everything = {row["event_id"] for rows in hooks for row in rows}
            self.assertEqual(set(listed), everything - replaced, f"seed {seed}")
            place = {name: index for index, name in enumerate(listed)}
            wrong = [
                (first, then)
                for first, then in pairs
                if first in place and then in place and place[first] > place[then]
            ]
            self.assertEqual(wrong, [], f"seed {seed}: {listed}")

    def test_rows_without_steps_keep_their_time_order(self) -> None:
        rows = [
            _raw_row("b", 2, timestamp="2026-12-05T00:00:02.250000Z"),
            _raw_row("a", 2, timestamp="2026-12-05T00:00:02Z"),
            _raw_row("d", 3, timestamp="2026-12-05T01:00:03+01:00"),
            _raw_row("c", 2, timestamp="2026-12-05T00:00:02.9Z"),
            # Attributes that cannot be read place no row.
            _raw_row("e", 4, attributes="{broken", invocation_id=["x"]),
            _raw_row("f", 5, attributes=json.dumps({"step_index": True})),
            _raw_row("g", 6, attributes=json.dumps({"step_index": -1})),
        ]
        self._write_dry_envelope(rows, "outbox-1-times.json")
        payload = self._main_json(["inspect"])
        self.assertEqual([e["event_id"] for e in payload["events"]], list("abcdefg"))
        self.assertEqual(payload["provisional_hidden"], 0)

    def test_metadata_only_flag_omits_payloads_from_full_spool_rows(self) -> None:
        self._seed_dry_run_sessions()
        payload = self._main_json(["inspect", "--privacy-mode", "metadata_only"])
        self.assertEqual(payload["privacy_mode"], "metadata_only")
        self.assertEqual(payload["config_privacy_mode"], "full")
        dumped = json.dumps(payload, ensure_ascii=False)
        for secret_text in (
            "Deploy the build",
            "I will run the unit tests",
            "1 failed, 9 passed",
            "/home/dev/project",
            "Command exited with code 2",
            _GH_TOKEN,
        ):
            self.assertNotIn(secret_text, dumped)
        user, reply, tool = payload["events"]
        for event in payload["events"]:
            self.assertEqual(event["privacy_mode"], "metadata_only")
        self.assertEqual(user["content_keys"], ["text_summary_bytes"])
        self.assertIn("content_bytes", reply["content_keys"])
        self.assertNotIn("content", reply["content_keys"])
        self.assertEqual(reply["tokens"]["total"], 2150)
        self.assertEqual(reply["model"], "model-x")
        self.assertIn("result_bytes", tool["content_keys"])
        self.assertNotIn("result", tool["content_keys"])
        self.assertEqual(tool["tool"], "run_command")
        self.assertEqual(tool["latency_ms"], {"total_ms": 1520})
        self.assertEqual(tool["error_message"], "exit_code=2 [REDACTED: 26 bytes]")

        rc, out, err = self._main(["inspect", "--privacy-mode", "metadata_only"])
        self.assertEqual(rc, 0, err)
        self.assertIn("privacy_mode=metadata_only", out)
        self.assertIn("text_summary_bytes", out)
        self.assertNotIn("Deploy the build", out)
        self.assertNotIn("I will run the unit tests", out)

    def test_full_request_cannot_restore_metadata_only_spool_rows(self) -> None:
        self._enqueue(_session_rows("sess-meta", privacy_mode="metadata_only"))
        payload = self._main_json(["inspect", "--privacy-mode", "full"])
        self.assertEqual(payload["privacy_mode"], "full")
        self.assertEqual(len(payload["events"]), 3)
        for event in payload["events"]:
            self.assertEqual(event["privacy_mode"], "metadata_only")
        self.assertTrue(any("metadata_only" in w for w in payload["warnings"]))
        dumped = json.dumps(payload, ensure_ascii=False)
        self.assertNotIn("Deploy the build", dumped)
        self.assertNotIn("I will run the unit tests", dumped)
        tool = payload["events"][2]
        # Already-filtered error text is shown as stored, not re-measured.
        self.assertEqual(tool["error_message"], "exit_code=2 [REDACTED: 26 bytes]")
        again = self._main_json(["inspect", "--privacy-mode", "metadata_only"])
        self.assertEqual(again["events"][2]["error_message"], "exit_code=2 [REDACTED: 26 bytes]")
        self.assertEqual(again["warnings"], [])

    def test_detects_metadata_only_rows_shrunk_by_fit_row_bytes(self) -> None:
        # fit_row_bytes() replaces oversized attributes with a truncated preview (or
        # "{}"), which drops the privacy_mode key the stored mode is read from.
        def shrunk(attributes_prefix: str) -> str:
            wrapper = {"truncated": True, "original_chars": 9000, "preview": attributes_prefix}
            return json.dumps(wrapper, separators=(",", ":"))

        filtered = "exit_code=2 [REDACTED: 26 bytes]"
        rows = [
            _raw_row(
                "shrunk-1",
                1,
                attributes=shrunk('{"tool_name":"run_command","privacy_mode":"metadata_only","us'),
            ),
            _raw_row("shrunk-2", 2, attributes="{}", status="ERROR", error_message=filtered),
            _raw_row(
                "shrunk-3",
                3,
                attributes=shrunk('{"tool_name":"run_command","privacy_mode":"full","u'),
            ),
            _raw_row(
                "shrunk-4",
                4,
                attributes=json.dumps({"privacy_mode": "full"}),
                status="ERROR",
                error_message=filtered,
            ),
        ]
        self._write_dry_envelope(rows, "00000000000000000011-1-abcdef05.json")
        payload = self._main_json(["inspect"])
        self.assertEqual(
            [e["privacy_mode"] for e in payload["events"]],
            ["metadata_only", "metadata_only", "full", "full"],
        )
        self.assertTrue(
            any("cannot restore" in w for w in payload["warnings"]), payload["warnings"]
        )

    def test_live_spool_source_ignores_dry_run_rows(self) -> None:
        self._enqueue(_session_rows("sess-beta"))
        self._enqueue(_session_rows("sess-live", day="2026-11-29"), dry_run=False)
        payload = self._main_json(["inspect", "--source", "spool"])
        self.assertEqual(payload["source"]["kind"], "spool")
        self.assertEqual(payload["session_id"], "sess-live")
        self.assertEqual(len(payload["events"]), 3)
        dry = self._main_json(["inspect", "--source", "dry-run"])
        self.assertEqual(dry["source"]["kind"], "dry_run_spool")
        self.assertEqual(dry["session_id"], "sess-beta")

    def test_corrupt_envelope_is_reported_and_left_in_place(self) -> None:
        written = self._enqueue(_session_rows("sess-beta"))
        corrupt = written[0].parent / "00000000000000000001-1-deadbeef.json"
        corrupt.write_text("{not json", encoding="utf-8")
        before = corrupt.read_bytes()
        payload = self._main_json(["inspect"])
        self.assertEqual(len(payload["events"]), 3)
        self.assertTrue(any(corrupt.name in w for w in payload["warnings"]), payload["warnings"])
        self.assertTrue(corrupt.exists())
        self.assertEqual(corrupt.read_bytes(), before)

    def test_reads_spool_envelope_and_state_files_with_utf8_bom(self) -> None:
        for path in self._enqueue(_session_rows("sess-beta")):
            path.write_bytes(b"\xef\xbb\xbf" + path.read_bytes())
        spooled = self._main_json(["inspect", "--source", "dry-run"])
        self.assertEqual((spooled["session_id"], len(spooled["events"])), ("sess-beta", 3))
        self.assertEqual(spooled["warnings"], [])

        transcript = self._write_transcript("conv-bom-state", _transcript_steps())
        state_file = self._write_state(
            "sess-bom", str(transcript), updated_at=_epoch("2026-12-02T10:00:00Z")
        )
        state_file.write_bytes(b"\xef\xbb\xbf" + state_file.read_bytes())
        stated = self._main_json(["inspect", "--source", "state"])
        self.assertEqual((stated["session_id"], len(stated["events"])), ("sess-bom", 3))
        self.assertEqual(stated["warnings"], [])

    # -- inspect: transcript and state sources ------------------------------

    def test_metadata_only_from_config_for_transcript_and_full_flag_warns(self) -> None:
        path = self._write_transcript("conv-meta-1", _transcript_steps())
        payload = self._main_json(
            ["inspect", "--transcript", str(path)], BQAA_PRIVACY_MODE="metadata_only"
        )
        self.assertEqual(payload["source"]["kind"], "transcript")
        self.assertEqual(payload["session_id"], "conv-meta-1")
        self.assertEqual(payload["privacy_mode"], "metadata_only")
        self.assertEqual(payload["config_privacy_mode"], "metadata_only")
        self.assertEqual(
            [e["event_type"] for e in payload["events"]],
            ["USER_MESSAGE_RECEIVED", "LLM_RESPONSE", "TOOL_COMPLETED"],
        )
        dumped = json.dumps(payload, ensure_ascii=False)
        hidden = (
            "Fix the flaky test", "Running the test suite", "1 failed", "/home/dev", _GH_TOKEN
        )
        for text in hidden:
            self.assertNotIn(text, dumped)
        self.assertEqual(payload["events"][1]["tokens"]["cached"], 800)

        full = self._main_json(
            ["inspect", "--transcript", str(path), "--privacy-mode", "full"],
            BQAA_PRIVACY_MODE="metadata_only",
        )
        self.assertEqual(full["privacy_mode"], "full")
        self.assertEqual(full["events"][1]["preview"], "Running the test suite.")
        self.assertIn("[REDACTED:github-token]", full["events"][0]["preview"])
        self.assertNotIn(_GH_TOKEN, json.dumps(full, ensure_ascii=False))
        self.assertTrue(any("metadata_only" in w for w in full["warnings"]), full["warnings"])

    def test_transcript_bom_crlf_and_unterminated_final_line(self) -> None:
        logs = self.root / "brain" / "conv-bom" / ".system_generated" / "logs"
        logs.mkdir(parents=True)
        path = logs / "transcript_full.jsonl"
        lines = [json.dumps(step).encode("utf-8") for step in _transcript_steps()]
        path.write_bytes(b"\xef\xbb\xbf" + lines[0] + b"\r\n" + lines[1] + b"\r\n" + lines[2])
        payload = self._main_json(["inspect", "--transcript", str(path)])
        self.assertEqual(
            [e["event_type"] for e in payload["events"]],
            ["USER_MESSAGE_RECEIVED", "LLM_RESPONSE", "TOOL_COMPLETED"],
        )
        self.assertEqual(payload["events"][2]["exit_code"], 2)
        self.assertEqual(payload["session_id"], "conv-bom")

    def test_transcript_event_ids_match_import_dry_run(self) -> None:
        path = self._write_transcript("conv-parity", _transcript_steps())
        rc, out, err = self._main(["import", str(path), "--dry-run", "--json"])
        self.assertEqual(rc, 0, err)
        import_ids = json.loads(out)["event_ids"]
        payload = self._main_json(["inspect", "--transcript", str(path)])
        self.assertEqual([e["event_id"] for e in payload["events"]], import_ids)

    def test_rebuilt_rows_take_only_the_latency_their_steps_give(self) -> None:
        """As the rows of `import` do."""
        steps = _transcript_steps()
        steps[1]["latency_ms"] = {"total_ms": 880, "ttft_ms": 200}
        want = [{}, {"total_ms": 880, "time_to_first_token_ms": 200}, {}]
        path = self._write_transcript("conv-timed", steps)
        payload = self._main_json(["inspect", "--transcript", str(path)])
        self.assertEqual([e["latency_ms"] for e in payload["events"]], want)
        cfg = _trace_inspector()._PrivacyOverride(_FixtureCfg(self.spool_dir, dry_run=True), "full")
        rows = bqaa_agy._steps_to_rows(importlib.import_module("transcript"), steps, cfg, "conv-timed")
        self.assertEqual([json.loads(r["latency_ms"]) if r["latency_ms"] else {} for r in rows], want)
        plain = self._write_transcript("conv-plain", _transcript_steps())
        payload = self._main_json(["inspect", "--transcript", str(plain)])
        self.assertEqual([e["latency_ms"] for e in payload["events"]], [{}, {}, {}])

    def test_infer_conversation_id_matches_import(self) -> None:
        ti = _trace_inspector()
        candidates = [
            self.root / "brain" / "conv-1" / ".system_generated" / "logs" / "transcript_full.jsonl",
            self.root / "exports" / "session-7" / "transcript_full.jsonl",
            self.root / "logs" / "transcript_full.jsonl",
        ]
        for path in candidates:
            with self.subTest(path=str(path)):
                self.assertEqual(
                    ti.infer_conversation_id(path),
                    bqaa_agy._infer_conversation_id(path, None),
                )

    def test_envelope_file_via_transcript_flag(self) -> None:
        written = self._enqueue(_session_rows("sess-beta"))
        payload = self._main_json(["inspect", "--transcript", str(written[0])])
        self.assertEqual(payload["source"]["kind"], "envelope")
        self.assertEqual(payload["session_id"], "sess-beta")
        self.assertEqual(len(payload["events"]), 3)

    def test_state_source_reads_session_transcript(self) -> None:
        path = self._write_transcript("conv-gamma", _transcript_steps())
        self._write_state("sess-gamma", str(path), updated_at=_epoch("2026-12-02T10:00:00Z"))
        payload = self._main_json(["inspect", "--source", "state"])
        self.assertEqual(payload["source"]["kind"], "state")
        self.assertIn(str(path), payload["source"]["paths"])
        self.assertEqual(payload["session_id"], "sess-gamma")
        self.assertEqual(len(payload["events"]), 3)
        self.assertTrue(all(e["session_id"] == "sess-gamma" for e in payload["events"]))

    def test_state_without_transcript_path_warns(self) -> None:
        self._write_state(
            "sess-hashed",
            "",
            updated_at=_epoch("2026-12-02T10:00:00Z"),
            privacy_mode="metadata_only",
            transcript_path_hash="abc123",
        )
        payload = self._main_json(["inspect", "--source", "state"])
        self.assertEqual(payload["events"], [])
        self.assertEqual(payload["session_id"], "sess-hashed")
        self.assertTrue(any("--transcript" in w for w in payload["warnings"]), payload["warnings"])

    def test_auto_picks_latest_session_across_sources(self) -> None:
        self._seed_dry_run_sessions()
        path = self._write_transcript("conv-gamma", _transcript_steps())
        self._write_state("sess-gamma", str(path), updated_at=_epoch("2026-12-02T10:00:00Z"))
        latest = self._main_json(["inspect"])
        self.assertEqual(latest["session_id"], "sess-gamma")
        self.assertEqual(latest["source"]["kind"], "state")

        chosen = self._main_json(["inspect", "--session", "sess-beta"])
        self.assertEqual(chosen["session_id"], "sess-beta")
        self.assertEqual(chosen["source"]["kind"], "dry_run_spool")

        self._enqueue(_session_rows("sess-delta", day="2026-12-03"), dry_run=False)
        newest = self._main_json(["inspect"])
        self.assertEqual(newest["session_id"], "sess-delta")
        self.assertEqual(newest["source"]["kind"], "spool")

    def test_auto_prefers_newer_live_rows_over_stale_dry_run_rows(self) -> None:
        # The hook saves state after every turn, so a dry-run session's state is
        # always newer than its dry-run rows; only a live turn makes them stale.
        self._enqueue(_session_rows("sess-flip"))
        transcript = self._write_transcript("conv-flip", _transcript_steps())
        updated = _epoch("2026-12-02T10:00:00Z")
        self._write_state("sess-flip", str(transcript), updated_at=updated, dry_run=True)
        dry = self._main_json(["inspect"])
        self.assertEqual((dry["session_id"], dry["source"]["kind"]), ("sess-flip", "dry_run_spool"))

        self._write_state("sess-flip", str(transcript), updated_at=updated, dry_run=False)
        flipped = self._main_json(["inspect"])
        self.assertEqual((flipped["session_id"], flipped["source"]["kind"]), ("sess-flip", "state"))
        self.assertEqual(len(flipped["events"]), 3)

        self._enqueue(_session_rows("sess-flop"))
        self._enqueue(_session_rows("sess-flop", day="2026-12-03"), dry_run=False)
        flop = self._main_json(["inspect", "--session", "sess-flop"])
        self.assertEqual(flop["source"]["kind"], "spool")
        self.assertEqual(len(flop["events"]), 3)
        self.assertTrue(
            all(e["timestamp"].startswith("2026-12-03") for e in flop["events"]), flop["events"]
        )

    def test_inspect_hides_stale_dry_run_rows_after_switch_to_live(self) -> None:
        # Dry-run first, then live inserts in metadata_only mode, whose hook state
        # keeps no transcript path; then the live rows are flushed.
        for path in self._went_live_without_transcript("sess-golive"):
            path.unlink()
        env = {"BQAA_PRIVACY_MODE": "metadata_only"}
        payload = self._main_json(["inspect"], **env)
        self.assertEqual(
            (payload["session_id"], payload["source"]["kind"]), ("sess-golive", "state")
        )
        self.assertEqual(payload["events"], [])
        warnings = payload["warnings"]
        self.assertTrue(any("dry-run rows" in w and "live" in w for w in warnings), warnings)
        self.assertTrue(any("--transcript" in w for w in warnings), warnings)
        rc, out, err = self._main(["inspect"], **env)
        self.assertEqual(rc, 0, err)
        self.assertNotIn("USER_MESSAGE_RECEIVED", out)
        self.assertIn("dry-run rows", out)
        dry = self._main_json(["inspect", "--source", "dry-run"], **env)
        self.assertEqual((dry["source"]["kind"], len(dry["events"])), ("dry_run_spool", 3))

    def test_rows_rebuilt_for_a_live_session_warn_that_ids_can_differ(self) -> None:
        path = self._write_transcript("conv-ids", _transcript_steps())
        updated = _epoch("2026-12-02T10:00:00Z")
        self._write_state("sess-ids", str(path), updated_at=updated, dry_run=False)
        live = self._main_json(["inspect"])
        self.assertEqual((live["source"]["kind"], len(live["events"])), ("state", 3))
        self.assertTrue(
            any(
                "rebuilt from its transcript" in w and "trace" in w and "latency_ms" in w
                for w in live["warnings"]
            ),
            live["warnings"],
        )
        self._write_state("sess-ids", str(path), updated_at=updated, dry_run=True)
        dry = self._main_json(["inspect"])
        self.assertEqual((dry["source"]["kind"], len(dry["events"])), ("state", 3))
        self.assertFalse(any("rebuilt" in w for w in dry["warnings"]), dry["warnings"])
        # The hook state does not say, but rows are queued for BigQuery: it is live.
        self._write_state("sess-ids", str(path), updated_at=updated)
        self._enqueue(_session_rows("sess-ids"), dry_run=False)
        queued = self._main_json(["inspect"])
        self.assertEqual((queued["source"]["kind"], len(queued["events"])), ("state", 3))
        self.assertTrue(
            any("rebuilt from its transcript" in w for w in queued["warnings"]),
            queued["warnings"],
        )

    def test_previews_mask_values_of_credential_keys(self) -> None:
        # Values that no secret pattern matches: only their key names give them away.
        secrets = ("pw-1111", "key-2222", "client-3333", "tok-4444", "pw-5555")
        first = {
            "password": secrets[0],
            "api_key": secrets[1],
            "details": {"client_secret": secrets[2], "items": [{"token": secrets[3]}]},
        }
        second = {"result": {"password": secrets[4]}}
        rows = [
            _raw_row("keys-1", 1, session_id="sess-keys", content=json.dumps(first)),
            _raw_row("keys-2", 2, session_id="sess-keys", content=json.dumps(second)),
        ]
        folder = self.root / "handmade"
        folder.mkdir()
        path = folder / "envelope.json"
        path.write_text(json.dumps({"version": 1, "rows": rows}), encoding="utf-8")
        for extra in ([], ["--privacy-mode", "metadata_only"]):
            argv = ["inspect", "--transcript", str(path), *extra]
            with self.subTest(argv=argv):
                payload = self._main_json(argv)
                self.assertEqual(len(payload["events"]), 2)
                self.assertIn("[REDACTED]", payload["events"][0]["preview"])
                rc, out, err = self._main(argv)
                self.assertEqual(rc, 0, err)
                dumped = json.dumps(payload, ensure_ascii=False)
                for secret in secrets:
                    self.assertNotIn(secret, dumped)
                    self.assertNotIn(secret, out)

    def test_json_source_paths_keep_their_spacing(self) -> None:
        folder = self.root / "my  logs"
        folder.mkdir()
        path = folder / "transcript_full.jsonl"
        path.write_bytes(_jsonl(_transcript_steps()))
        payload = self._main_json(["inspect", "--transcript", str(path)])
        self.assertEqual(payload["source"]["paths"], [str(path)])
        rc, out, err = self._main(["tail", "--once", "--json", "--transcript", str(path)])
        self.assertEqual(rc, 0, err)
        self.assertEqual(self._tail_lines(out)[-1]["source"]["paths"], [str(path)])

    def test_inspect_and_tail_show_config_warnings(self) -> None:
        self.config_path.write_text("{broken", encoding="utf-8")
        self._enqueue(_session_rows("sess-beta"))
        payload = self._main_json(["inspect"])
        self.assertEqual(len(payload["events"]), 3)
        self.assertTrue(
            any("invalid JSON in config file" in w for w in payload["warnings"]),
            payload["warnings"],
        )
        rc, out, err = self._main(["inspect"])
        self.assertEqual(rc, 0, err)
        self.assertIn("warning: Ignoring invalid JSON in config file", out)
        rc, out, err = self._main(["tail", "--once", "--json"])
        self.assertEqual(rc, 0, err)
        summary = self._tail_lines(out)[-1]
        self.assertTrue(
            any("invalid JSON in config file" in w for w in summary["warnings"]), summary
        )
        rc, out, err = self._main(["tail", "--once"])
        self.assertEqual(rc, 0, err)
        self.assertIn("warning: Ignoring invalid JSON in config file", err)

    def test_empty_inspect_reports_no_events(self) -> None:
        rc, out, err = self._main(["inspect"])
        self.assertEqual(rc, 0, err)
        self.assertIn("No local trace events found.", out)
        payload = self._main_json(["inspect"])
        self.assertEqual(payload["events"], [])
        self.assertEqual(payload["source"]["kind"], "none")
        self.assertIsNone(payload["session_id"])

    # -- inspect: filters and argument validation ---------------------------

    def test_filters_session_event_type_and_limit(self) -> None:
        self._seed_dry_run_sessions()
        alpha = self._main_json(["inspect", "--session", "sess-alpha"])
        self.assertEqual(alpha["session_id"], "sess-alpha")
        self.assertEqual(len(alpha["events"]), 3)
        self.assertTrue(all(e["trace_id"] == _OLD_TRACE for e in alpha["events"]))

        typed = self._main_json(["inspect", "--event-type", "tool_completed, llm_response"])
        self.assertEqual(
            [e["event_type"] for e in typed["events"]], ["LLM_RESPONSE", "TOOL_COMPLETED"]
        )
        self.assertEqual((typed["total_events"], typed["matched_events"]), (3, 2))

        repeated = self._main_json(
            ["inspect", "--event-type", "TOOL_COMPLETED", "--event-type", "user_message_received"]
        )
        self.assertEqual(
            [e["event_type"] for e in repeated["events"]],
            ["USER_MESSAGE_RECEIVED", "TOOL_COMPLETED"],
        )

        limited = self._main_json(["inspect", "--limit", "1"])
        self.assertEqual((limited["matched_events"], limited["event_count"]), (3, 1))
        self.assertEqual(limited["events"][0]["event_type"], "TOOL_COMPLETED")
        self.assertEqual(limited["events"][0]["index"], 3)
        self.assertEqual(limited["limit"], 1)

        unlimited = self._main_json(["inspect", "--limit", "0"])
        self.assertEqual(len(unlimited["events"]), 3)

        missing = self._main_json(["inspect", "--session", "sess-missing"])
        self.assertEqual(missing["events"], [])

    def test_invalid_inspect_arguments(self) -> None:
        path = self._write_transcript("conv-x", _transcript_steps())
        cases = [
            ["inspect", "--limit=-1"],
            ["inspect", "--event-type", "bad type!"],
            ["inspect", "--event-type", " , "],
            ["inspect", "--session", "   "],
            ["inspect", "--transcript", str(path.parent)],
            ["inspect", "--transcript", str(path.parent / "missing.jsonl")],
            ["inspect", "--transcript", str(path), "--source", "dry-run"],
        ]
        for argv in cases:
            with self.subTest(argv=argv):
                rc, out, err = self._main(argv)
                self.assertEqual(rc, 1, out)
                self.assertIn("error:", err)
                self.assertNotIn("USER_MESSAGE_RECEIVED", out)
        rc, out, _ = self._main(["inspect", "--json", "--limit=-1"])
        self.assertEqual(rc, 1)
        self.assertIs(json.loads(out)["ok"], False)

    # -- sanitization --------------------------------------------------------

    def test_terminal_sanitization_text_and_json(self) -> None:
        evil = (
            "A\x1b[31mRED\x1b[0m B\x1b]8;;http://evil.test/x\x07link\x1b]8;;\x07 "
            "C\x1b]0;title-bar\x1b\\ D\x1bP1$r0m\x1b\\ E\x9b31m F\x9d0;hidden-osc\x9c "
            "G\r\n\x85H\x07\x08\x7f I\u202eJ\u2066K\u2069\u200f L\ufeff M\ud800 N\u2028O"
        )
        row = {
            "timestamp": "2026-12-05T00:00:00.000000Z\x1b[2J",
            "event_id": "evil-1",
            "event_type": "LLM_RESPONSE\x1b[2J",
            "agent": "demo\x9b2J",
            "session_id": "sess-\x1b[31mevil\u202e",
            "invocation_id": "inv\x07",
            "user_id": "dev",
            "trace_id": "\x1b]0;x\x07" + "f" * 32,
            "span_id": "4444444444444444",
            "parent_span_id": None,
            "content": json.dumps({"content": evil}),
            "content_parts": [],
            "attributes": json.dumps({
                "model": "model\x9b2J-x\u202e",
                "tool_name": "tool\x1b[K",
                "privacy_mode": "full",
            }),
            "latency_ms": json.dumps({"total_ms": 5}),
            "status": "OK\x07",
            "error_message": "boom " + evil,
            "is_truncated": False,
        }
        self._write_dry_envelope([row], "00000000000000000005-1-abcdef01.json")
        outputs = []
        runs = (
            ["inspect"], ["inspect", "--json"], ["tail", "--once"], ["tail", "--once", "--json"]
        )
        for argv in runs:
            rc, out, err = self._main(argv)
            self.assertEqual(rc, 0, err)
            self.assertEqual(_unsafe_terminal_chars(out), [], argv)
            self.assertEqual(_unsafe_terminal_chars(err), [], argv)
            outputs.append(out)
        text_out, json_out = outputs[0], outputs[1]
        for visible in ("RED", "link", "LLM_RESPONSE", "evil", "model", "tool"):
            self.assertIn(visible, text_out)
        for hidden in ("http://evil.test", "title-bar", "hidden-osc", "[31m", "[2J"):
            self.assertNotIn(hidden, text_out)
            self.assertNotIn(hidden, json_out)
        payload = json.loads(json_out)
        first = payload["events"][0]
        self.assertIn("\ufffd", first["preview"] + first["error_message"])
        for line in outputs[3].splitlines():
            json.loads(line)

    def test_sanitize_terminal_unit_and_linear_time(self) -> None:
        ti = _trace_inspector()
        self.assertEqual(ti.sanitize_terminal("\x1b[31mred\x1b[0m"), "red")
        self.assertEqual(ti.sanitize_terminal("a\u202eb\u2066c"), "abc")
        self.assertEqual(ti.sanitize_terminal("x\r\ny\tz\x85w"), "x y z w")
        self.assertEqual(ti.sanitize_terminal("\x1b]8;;http://e.test\x07t\x1b]8;;\x1b\\"), "t")
        self.assertEqual(ti.sanitize_terminal("\ud800ok"), "\ufffdok")
        # Zero-width, word joiner, soft hyphen, Mongolian vowel separator, tag characters.
        self.assertEqual(
            ti.sanitize_terminal("a\u200bb\u2060c\xadd\u180ee\U000e0041f\U000e007fg"), "abcdefg"
        )
        self.assertEqual(ti.sanitize_terminal(None), "")
        self.assertEqual(ti.sanitize_terminal(42), "42")
        payloads = [
            "\x9d" * 200_000,
            "\x1b]" * 100_000,
            "\x1b[" + "0" * 200_000,
            ("\x1bP" + "a" * 50) * 4_000,
            ("\x9b" + "1;" * 20) * 5_000,
        ]
        for payload in payloads:
            started = time.monotonic()
            cleaned = ti.sanitize_terminal(payload)
            elapsed = time.monotonic() - started
            self.assertLess(elapsed, 10.0)
            self.assertEqual(_unsafe_terminal_chars(cleaned), [])
        tree = ti.sanitize_tree({"k\x1b[1m": ["v\u202e", {"n": 1, "b": None}]})
        self.assertEqual(tree, {"k": ["v", {"n": 1, "b": None}]})

    def test_preview_redacts_secrets_split_by_deleted_characters(self) -> None:
        # Characters the display drops must be dropped before secret redaction runs,
        # or dropping them afterwards would rejoin a token the redactor never saw.
        splitters = ["\x00", "\x07", "\x1b[0m", "\x9b0m", "\u200b", "\u202e", "\xad", "\U000e0041"]
        rows = []
        for idx, splitter in enumerate(splitters):
            secret = _GH_TOKEN[:12] + splitter + _GH_TOKEN[12:]
            rows.append({
                "timestamp": f"2026-12-05T00:00:{idx:02d}.000000Z",
                "event_id": f"split-{idx}",
                "event_type": "TOOL_COMPLETED",
                "session_id": "sess-split",
                "trace_id": _TRACE,
                "content": json.dumps({"result": f"token {secret} done"}),
                "attributes": json.dumps({"tool_name": "run_command", "privacy_mode": "full"}),
                "status": "ERROR",
                "error_message": f"failed with {secret}",
            })
        self._write_dry_envelope(rows, "00000000000000000007-1-abcdef02.json")
        payload = self._main_json(["inspect"])
        self.assertEqual(len(payload["events"]), len(splitters))
        for splitter, event in zip(splitters, payload["events"]):
            with self.subTest(splitter=repr(splitter)):
                for field in ("preview", "error_message"):
                    self.assertNotIn(_GH_TOKEN, event[field])
                    self.assertIn("[REDACTED:github-token]", event[field])
        rc, out, err = self._main(["inspect"])
        self.assertEqual(rc, 0, err)
        self.assertNotIn(_GH_TOKEN, out)
        self.assertEqual(out.count("[REDACTED:github-token]"), 2 * len(splitters))

    def test_preview_redacts_secrets_padded_past_the_scan_window(self) -> None:
        # Escape sequences and invisible characters are dropped from the display, so
        # they must not push a secret out of the text that is redacted first.
        ti = _trace_inspector()
        self.assertGreater(ti._REDACT_SCAN_CHARS, sanitize._REDACT_MARGIN)

        def padded(unit: str, limit: int) -> str:
            # The padding ends 20 characters before limit + _REDACT_SCAN_CHARS.
            count = -(-(limit + ti._REDACT_SCAN_CHARS - 20) // len(unit))
            return unit * count + _GH_TOKEN + " trailing"

        rows = [
            _raw_row(
                f"pad-{idx}",
                idx,
                content=json.dumps({"result": padded(unit, ti._MAX_PREVIEW_CHARS)}),
                status="ERROR",
                error_message=padded(unit, ti._MAX_ERROR_CHARS),
            )
            for idx, unit in enumerate(("\x1b[0m", "\u200b"))
        ]
        self._write_dry_envelope(rows, "00000000000000000009-1-abcdef03.json")
        payload = self._main_json(["inspect"])
        self.assertEqual(len(payload["events"]), 2)
        for event in payload["events"]:
            for field in ("preview", "error_message"):
                with self.subTest(event=event["event_id"], field=field):
                    self.assertIn("[REDACTED:github-token]", event[field])
                    self.assertNotIn("ghp_A1b2", event[field])
                    self.assertNotIn("A1b2C3d4E5f6", event[field])
        rc, out, err = self._main(["inspect"])
        self.assertEqual(rc, 0, err)
        self.assertNotIn("A1b2C3d4E5f6", out)
        self.assertEqual(out.count("[REDACTED:github-token]"), 4)

    def test_preview_redacts_secret_split_by_escape_across_strip_chunks(self) -> None:
        # The escape sequence splitting the token straddles the end of the second
        # strip chunk; it must be removed whole so the token halves join again.
        ti = _trace_inspector()
        chunk = getattr(ti, "_STRIP_CHUNK_CHARS", 65_536)
        osc = "\x1b]0;t\x07"
        pad = "\x1b[0m" * ((2 * chunk - 24) // 4)
        text = pad + _GH_TOKEN[:20] + osc + _GH_TOKEN[20:] + " tail"
        osc_start = len(pad) + 20
        self.assertLess(osc_start, 2 * chunk)
        self.assertGreater(osc_start + len(osc), 2 * chunk)
        row = _raw_row(
            "split-osc",
            1,
            content=json.dumps({"result": text}),
            status="ERROR",
            error_message=text,
        )
        self._write_dry_envelope([row], "00000000000000000010-1-abcdef04.json")
        (event,) = self._main_json(["inspect"])["events"]
        for field in ("preview", "error_message"):
            with self.subTest(field=field):
                self.assertIn("[REDACTED:github-token]", event[field] or "")
                self.assertNotIn("A1b2C3d4E5f6", event[field] or "")
                self.assertNotIn("0;t", event[field] or "")

    def test_chunked_strip_matches_whole_string_strip(self) -> None:
        ti = _trace_inspector()
        rng = random.Random(7120)
        alphabet = [
            "\x1b", "[", "]", "\\", "\x07", "\x9c", "\x9b", "\x90", "\x9d",
            "0", ";", "m", "P", "A", "\u200b", "\ud800", " ", "\n",
        ]
        samples = [
            "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 40)))
            for _ in range(3000)
        ]

        def whole(text: str) -> str:
            cleaned = ti._DELETED_RE.sub("", ti._ESCAPE_SEQ_RE.sub("", text))
            return ti._SURROGATE_RE.sub("\ufffd", cleaned)

        for chunk in range(1, 10):
            with self.subTest(chunk=chunk), mock.patch.object(ti, "_STRIP_CHUNK_CHARS", chunk):
                with mock.patch.object(ti, "_REDACT_SCAN_CHARS", 10**9):
                    for text in samples:
                        self.assertEqual(ti._strip_for_redaction(text, 2), whole(text), repr(text))
                # Stops once limit + _REDACT_SCAN_CHARS characters are kept.
                with mock.patch.object(ti, "_REDACT_SCAN_CHARS", 3):
                    for text in samples:
                        expected, got = whole(text), ti._strip_for_redaction(text, 2)
                        self.assertTrue(expected.startswith(got), repr(text))
                        self.assertTrue(got == expected or len(got) >= 5, repr(text))

    # -- link refusal ----------------------------------------------------------

    def test_refuses_symlinked_transcript_spool_dir_and_state_file(self) -> None:
        path = self._write_transcript("conv-real", _transcript_steps())
        link = self.root / "linked_transcript.jsonl"
        self._symlink_or_skip(path, link)
        rc, out, err = self._main(["inspect", "--transcript", str(link)])
        self.assertEqual(rc, 1)
        self.assertIn("symlink", err.lower())
        self.assertNotIn("USER_MESSAGE_RECEIVED", out)

        other_root = self.root / "other_spool"
        written = spool.enqueue_rows(
            _FixtureCfg(other_root, dry_run=True), _session_rows("sess-hidden")
        )
        dry_root = self.spool_dir / "dry-run"
        dry_root.mkdir(mode=0o700, parents=True)
        self.spool_dir.chmod(0o700)
        self._symlink_or_skip(written[0].parent, dry_root / "dest-linked", is_dir=True)

        real_state = self.root / "elsewhere-state.json"
        real_state.write_text(
            json.dumps(
                {"conversation_id": "sess-linked", "transcript_path": str(path), "updated_at": 5.0}
            ),
            encoding="utf-8",
        )
        self.state_dir.mkdir(mode=0o700)
        self._symlink_or_skip(
            real_state, self.state_dir / f"conv-{state._conv_digest('sess-linked')}.json"
        )

        payload = self._main_json(["inspect"])
        self.assertEqual(payload["events"], [])
        dumped = json.dumps(payload)
        self.assertNotIn("sess-hidden", dumped)
        self.assertNotIn("sess-linked", dumped)
        warnings = payload["warnings"]
        self.assertTrue(any("symlink" in w.lower() for w in warnings), warnings)

    def test_refuses_simulated_windows_junction(self) -> None:
        path = self._write_transcript("conv-junction", _transcript_steps())
        real_lstat = os.lstat
        target = os.path.normcase(os.path.abspath(str(path)))

        class _ReparseStat:
            def __init__(self, real: os.stat_result) -> None:
                self._real = real
                self.st_reparse_tag = 0xA0000003

            def __getattr__(self, name: str) -> Any:
                return getattr(self._real, name)

        def fake_lstat(p: Any, *args: Any, **kwargs: Any) -> Any:
            result = real_lstat(p, *args, **kwargs)
            if os.path.normcase(os.path.abspath(os.fspath(p))) == target:
                return _ReparseStat(result)
            return result

        with mock.patch("os.lstat", side_effect=fake_lstat):
            rc, out, err = self._main(["inspect", "--transcript", str(path)])
        self.assertEqual(rc, 1)
        self.assertIn("junction", err.lower())
        self.assertNotIn("USER_MESSAGE_RECEIVED", out)

    def test_refuses_transcript_swapped_for_link_while_opening(self) -> None:
        path = self._write_transcript("conv-swap", _transcript_steps())
        secret = self.root / "secret.jsonl"
        secret.write_text(
            json.dumps({"type": "USER_INPUT", "content": "SECRET-PAYLOAD"}) + "\n", encoding="utf-8"
        )
        staged = self.root / "staged-link"
        self._symlink_or_skip(secret, staged)
        real_open = os.open
        target = os.path.normcase(os.path.abspath(str(path)))
        swapped: list[bool] = []

        def racing_open(p: Any, flags: int, *args: Any, **kwargs: Any) -> int:
            if not swapped and os.path.normcase(os.path.abspath(os.fspath(p))) == target:
                swapped.append(True)
                # Windows has no O_NOFOLLOW, so os.open follows a link that replaced
                # the file after the link checks ran.
                os.replace(str(staged), str(path))
                flags &= ~getattr(os, "O_NOFOLLOW", 0)
            return real_open(p, flags, *args, **kwargs)

        with mock.patch("os.open", side_effect=racing_open):
            rc, out, err = self._main(["inspect", "--transcript", str(path)])
        self.assertEqual(swapped, [True])
        self.assertEqual(rc, 1, out)
        self.assertIn("replaced", err)
        self.assertNotIn("SECRET-PAYLOAD", out + err)

    def test_skips_spool_and_state_files_owned_by_another_user(self) -> None:
        ti = _trace_inspector()
        self._enqueue(_session_rows("sess-beta"))
        transcript = self._write_transcript("conv-owned", _transcript_steps())
        self._write_state(
            "conv-owned", str(transcript), updated_at=_epoch("2026-12-02T09:00:03Z")
        )
        # The directories belong to the user; only the files report another owner.
        owner = os.lstat(self.root).st_uid
        real_fstat = os.fstat

        class _OtherOwner:
            def __init__(self, real: os.stat_result) -> None:
                self._real = real
                self.st_uid = owner + 1

            def __getattr__(self, name: str) -> Any:
                return getattr(self._real, name)

        def fake_fstat(fd: int) -> Any:
            st = real_fstat(fd)
            return _OtherOwner(st) if stat.S_ISREG(st.st_mode) else st

        with mock.patch.object(ti, "_euid", return_value=owner), mock.patch(
            "os.fstat", side_effect=fake_fstat
        ):
            payload = self._main_json(["inspect"])
        self.assertIsNone(payload["session_id"])
        self.assertEqual(payload["source"]["kind"], "none")
        self.assertEqual(payload["events"], [])
        joined = " ".join(payload["warnings"])
        self.assertIn("Skipped unreadable spool file", joined)
        self.assertIn("Skipped unreadable state file", joined)
        self.assertIn(f"owned by uid {owner + 1}", joined)
        self.assertNotIn(_GH_TOKEN, json.dumps(payload))

    def test_skips_spool_and_state_dirs_owned_by_another_user(self) -> None:
        ti = _trace_inspector()
        self._enqueue(_session_rows("sess-beta"))
        transcript = self._write_transcript("conv-owned", _transcript_steps())
        self._write_state(
            "conv-owned", str(transcript), updated_at=_epoch("2026-12-02T09:00:03Z")
        )
        owner = os.lstat(self.root).st_uid
        with mock.patch.object(ti, "_euid", return_value=owner + 1):
            payload = self._main_json(["inspect"])
        self.assertIsNone(payload["session_id"])
        self.assertEqual(payload["events"], [])
        warnings = payload["warnings"]
        for label in ("spool", "state"):
            with self.subTest(label=label):
                self.assertTrue(
                    any(
                        w.startswith(f"Skipped {label} directory") and f"owned by uid {owner}" in w
                        for w in warnings
                    ),
                    warnings,
                )
        self.assertNotIn(_GH_TOKEN, json.dumps(payload))

    def test_refuses_transcript_under_symlinked_parent_dir(self) -> None:
        self._write_transcript("conv-real", _transcript_steps())
        linked = self.root / "brain-link"
        self._symlink_or_skip(self.root / "brain", linked, is_dir=True)
        rel = Path("conv-real") / ".system_generated" / "logs" / "transcript_full.jsonl"
        # open() follows the link before it applies "..", so the link still counts.
        via_dotdot = linked / ".." / "brain" / rel
        cases = (
            ("inspect", ["inspect", "--transcript", str(linked / rel)]),
            ("tail", ["tail", "--once", "--transcript", str(linked / rel)]),
            ("dotdot", ["inspect", "--transcript", str(via_dotdot)]),
        )
        for name, argv in cases:
            with self.subTest(case=name):
                rc, out, err = self._main(argv)
                self.assertEqual(rc, 1, out)
                self.assertIn("symlink or junction in path", err)
                self.assertNotIn("USER_MESSAGE_RECEIVED", out)

    def test_skips_state_transcript_under_symlinked_parent_dir(self) -> None:
        self._write_transcript("conv-real", _transcript_steps())
        linked = self.root / "brain-link"
        self._symlink_or_skip(self.root / "brain", linked, is_dir=True)
        via_link = linked / "conv-real" / ".system_generated" / "logs" / "transcript_full.jsonl"
        self._write_state("sess-linked", str(via_link), updated_at=_epoch("2026-12-02T10:00:00Z"))
        payload = self._main_json(["inspect", "--source", "state"])
        self.assertEqual(payload["events"], [])
        joined = " ".join(payload["warnings"])
        self.assertIn("symlink or junction in path", joined)

    def test_skips_spool_and_state_dirs_under_symlinked_shared_temp_base(self) -> None:
        # A link planted as <temp>/bqaa-antigravity-<uid> must not redirect discovery.
        elsewhere = self.root / "elsewhere"
        spool.enqueue_rows(
            _FixtureCfg(elsewhere / "spool", dry_run=True), _session_rows("sess-hidden")
        )
        transcript = self._write_transcript("conv-hidden", _transcript_steps())
        hidden_state = elsewhere / "state"
        hidden_state.mkdir(mode=0o700)
        (hidden_state / f"conv-{state._conv_digest('sess-hidden-state')}.json").write_text(
            json.dumps(
                {
                    "conversation_id": "sess-hidden-state",
                    "transcript_path": str(transcript),
                    "updated_at": _epoch("2026-12-02T10:00:00Z"),
                }
            ),
            encoding="utf-8",
        )
        uid = os.geteuid() if hasattr(os, "geteuid") else 0
        base = self.tmpdir / f"bqaa-antigravity-{uid}"
        self._symlink_or_skip(elsewhere, base, is_dir=True)
        payload = self._main_json(
            ["inspect"], BQAA_SPOOL_DIR=str(base / "spool"), BQAA_STATE_DIR=str(base / "state")
        )
        self.assertEqual(payload["events"], [])
        self.assertNotIn("sess-hidden", json.dumps(payload))
        for label in ("spool", "state"):
            with self.subTest(label=label):
                self.assertTrue(
                    any(
                        w.startswith(f"Skipped {label} directory") and "symlink or junction" in w
                        for w in payload["warnings"]
                    ),
                    payload["warnings"],
                )

    def test_follows_links_above_home_and_root_owned_links(self) -> None:
        # Like /var -> /private/var on macOS: a link that holds the home or temp
        # directory, or (on POSIX) one owned by root, belongs to the system.
        ti = _trace_inspector()
        rel = Path("brain") / "conv-home" / ".system_generated" / "logs"
        logs = self.root / "realhome" / "user" / rel
        logs.mkdir(parents=True)
        lines = [json.dumps(step) for step in _transcript_steps()]
        (logs / "transcript_full.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
        home_link = self.root / "home-link"
        self._symlink_or_skip(self.root / "realhome", home_link, is_dir=True)
        via_home = home_link / "user" / rel / "transcript_full.jsonl"
        payload = self._main_json(
            ["inspect", "--transcript", str(via_home)],
            HOME=str(home_link / "user"),
            USERPROFILE=str(home_link / "user"),
        )
        self.assertEqual((payload["session_id"], len(payload["events"])), ("conv-home", 3))
        if os.name != "posix":
            return

        self._write_transcript("conv-real", _transcript_steps())
        sys_link = self.root / "sys-link"
        self._symlink_or_skip(self.root / "brain", sys_link, is_dir=True)
        argv = [
            "inspect",
            "--transcript",
            str(sys_link / "conv-real" / ".system_generated" / "logs" / "transcript_full.jsonl"),
        ]
        key = os.path.normcase(os.path.abspath(str(sys_link)))
        real_lstat = os.lstat

        class _RootOwned:
            def __init__(self, real: os.stat_result) -> None:
                self._real = real
                self.st_uid = 0

            def __getattr__(self, name: str) -> Any:
                return getattr(self._real, name)

        def fake_lstat(p: Any, *args: Any, **kwargs: Any) -> Any:
            result = real_lstat(p, *args, **kwargs)
            if os.path.normcase(os.path.abspath(os.fspath(p))) == key:
                return _RootOwned(result)
            return result

        for euid, allowed in ((4242, True), (0, False)):
            with self.subTest(euid=euid), mock.patch("os.lstat", side_effect=fake_lstat):
                with mock.patch.object(ti, "_euid", return_value=euid):
                    rc, out, err = self._main(argv)
                if allowed:
                    self.assertEqual(rc, 0, err)
                    self.assertIn("USER_MESSAGE_RECEIVED", out)
                else:
                    # Running as root, a root-owned link is no evidence of safety.
                    self.assertEqual(rc, 1, out)
                    self.assertIn("symlink or junction in path", err)

    def test_refuses_link_seen_after_open_on_inode_less_filesystems(self) -> None:
        # Some Windows file systems report 0 for st_ino and st_dev, so samestat()
        # alone cannot tell that a link replaced the file while it was opened.
        path = self._write_transcript("conv-late-link", _transcript_steps())
        target = os.path.normcase(os.path.abspath(str(path)))
        real_open, real_lstat = os.open, os.lstat
        opened: list[bool] = []

        class _LinkStat:
            def __init__(self, real: os.stat_result) -> None:
                self._real = real
                self.st_reparse_tag = 0xA000000C

            def __getattr__(self, name: str) -> Any:
                return getattr(self._real, name)

        def spy_open(p: Any, flags: int, *args: Any, **kwargs: Any) -> int:
            if os.path.normcase(os.path.abspath(os.fspath(p))) == target:
                opened.append(True)
            return real_open(p, flags, *args, **kwargs)

        def late_lstat(p: Any, *args: Any, **kwargs: Any) -> Any:
            result = real_lstat(p, *args, **kwargs)
            if opened and os.path.normcase(os.path.abspath(os.fspath(p))) == target:
                return _LinkStat(result)
            return result

        with mock.patch("os.open", side_effect=spy_open), mock.patch(
            "os.lstat", side_effect=late_lstat
        ):
            rc, out, err = self._main(["inspect", "--transcript", str(path)])
        self.assertEqual(opened, [True])
        self.assertEqual(rc, 1, out)
        self.assertIn("symlink or junction", err)
        self.assertNotIn("USER_MESSAGE_RECEIVED", out)

    def test_refuses_parent_dir_swapped_for_link_while_opening(self) -> None:
        # The parent directories are walked again once the file is open, so one
        # swapped for a link or junction while the file was opened is refused.
        path = self._write_transcript("conv-parent-swap", _transcript_steps())
        target = os.path.normcase(os.path.abspath(str(path)))
        parent = os.path.normcase(os.path.abspath(str(self.root / "brain")))
        real_open, real_lstat = os.open, os.lstat
        opened: list[bool] = []

        class _JunctionStat:
            def __init__(self, real: os.stat_result) -> None:
                self._real = real
                self.st_reparse_tag = 0xA0000003

            def __getattr__(self, name: str) -> Any:
                return getattr(self._real, name)

        def spy_open(p: Any, flags: int, *args: Any, **kwargs: Any) -> int:
            if os.path.normcase(os.path.abspath(os.fspath(p))) == target:
                opened.append(True)
            return real_open(p, flags, *args, **kwargs)

        def late_lstat(p: Any, *args: Any, **kwargs: Any) -> Any:
            result = real_lstat(p, *args, **kwargs)
            if opened and os.path.normcase(os.path.abspath(os.fspath(p))) == parent:
                return _JunctionStat(result)
            return result

        with mock.patch("os.open", side_effect=spy_open), mock.patch(
            "os.lstat", side_effect=late_lstat
        ):
            rc, out, err = self._main(["inspect", "--transcript", str(path)])
        self.assertEqual(opened, [True])
        self.assertEqual(rc, 1, out)
        self.assertIn("symlink or junction in path", err)
        self.assertNotIn("USER_MESSAGE_RECEIVED", out)

    def test_refuses_transcript_replaced_by_another_file_while_opening(self) -> None:
        path = self._write_transcript("conv-replaced", _transcript_steps())
        target = os.path.normcase(os.path.abspath(str(path)))
        real_open, real_lstat = os.open, os.lstat
        opened: list[bool] = []

        class _OtherFile:
            def __init__(self, real: os.stat_result) -> None:
                self._real = real
                self.st_ino = real.st_ino + 1

            def __getattr__(self, name: str) -> Any:
                return getattr(self._real, name)

        def spy_open(p: Any, flags: int, *args: Any, **kwargs: Any) -> int:
            if os.path.normcase(os.path.abspath(os.fspath(p))) == target:
                opened.append(True)
            return real_open(p, flags, *args, **kwargs)

        def late_lstat(p: Any, *args: Any, **kwargs: Any) -> Any:
            result = real_lstat(p, *args, **kwargs)
            if opened and os.path.normcase(os.path.abspath(os.fspath(p))) == target:
                return _OtherFile(result)
            return result

        with mock.patch("os.open", side_effect=spy_open), mock.patch(
            "os.lstat", side_effect=late_lstat
        ):
            rc, out, err = self._main(["inspect", "--transcript", str(path)])
        self.assertEqual(opened, [True])
        self.assertEqual(rc, 1, out)
        self.assertIn("replaced while opening:", err)
        self.assertNotIn("now a symlink", err)
        self.assertNotIn("USER_MESSAGE_RECEIVED", out)

    def test_warns_on_simulated_junction_dest_dir(self) -> None:
        # Windows reports a junction as neither a symlink nor a directory entry.
        ti = _trace_inspector()
        self._enqueue(_session_rows("sess-beta"))
        fake = self.spool_dir / "dry-run" / "dest-junction"
        fake.write_text("", encoding="utf-8")
        key = os.path.normcase(os.path.abspath(str(fake)))
        real_check = ti._is_link_or_junction

        def fake_check(path: Any) -> bool:
            if os.path.normcase(os.path.abspath(os.fspath(path))) == key:
                return True
            return real_check(path)

        with mock.patch.object(ti, "_is_link_or_junction", side_effect=fake_check):
            payload = self._main_json(["inspect"])
        self.assertEqual(len(payload["events"]), 3)
        self.assertTrue(
            any(
                "Skipped symlink or junction" in w and "dest-junction" in w
                for w in payload["warnings"]
            ),
            payload["warnings"],
        )

    def test_transcript_tilde_uses_userprofile_when_home_is_unset(self) -> None:
        profile = self.root / "profile"
        profile.mkdir()
        lines = [json.dumps(step) for step in _transcript_steps()]
        (profile / "t.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
        rc, out, err = self._main(
            ["inspect", "--json", "--transcript", "~/t.jsonl"],
            unset=("HOME",),
            USERPROFILE=str(profile),
        )
        self.assertEqual(rc, 0, err or out)
        payload = json.loads(out)
        self.assertEqual((payload["session_id"], len(payload["events"])), ("profile", 3))

    def test_unexpandable_state_dir_warns_instead_of_crashing(self) -> None:
        ti = _trace_inspector()
        args = types.SimpleNamespace(source="state")
        env = self._env(unset=("HOME", "USERPROFILE"))
        cases = [("~/state", True)]
        if os.name == "posix":
            cases.append(("~bqaa_no_such_user_x/state", False))

        def no_home() -> Path:
            raise RuntimeError("Could not determine home directory.")

        def no_passwd_entry(uid: int) -> Any:
            raise KeyError(f"getpwuid(): uid not found: {uid}")

        for raw, without_home in cases:
            with self.subTest(state_dir=raw), contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.dict(os.environ, env, clear=True))
                if without_home:
                    stack.enter_context(mock.patch.object(Path, "home", side_effect=no_home))
                    if os.name == "posix":
                        # With HOME unset, config.py takes the home from the
                        # passwd database, so take that away as well.
                        import pwd  # noqa: PLC0415  (POSIX only)

                        stack.enter_context(
                            mock.patch.object(pwd, "getpwuid", side_effect=no_passwd_entry)
                        )
                cfg = types.SimpleNamespace(state_dir=raw, privacy_mode="full")
                selection = ti._SourceReader(cfg, ti._view_options(args, cfg, 100)).collect()
                self.assertIsNone(selection.session_id)
                self.assertEqual(selection.rows, [])
                self.assertTrue(
                    any("state directory" in w and "~" in w for w in selection.warnings),
                    selection.warnings,
                )

    def test_expand_user_refuses_a_tilde_it_cannot_expand(self) -> None:
        # Without a home directory, or for an account that does not exist,
        # config.py leaves ~ unexpanded, and such a path must never be read
        # relative to the current directory instead.
        ti = _trace_inspector()
        cases = [("blank HOME", "~/x", self._env(unset=("USERPROFILE",), HOME=""))]
        if os.name == "posix":
            # With a valid HOME, so that only the unknown account refuses it.
            cases.append(("unknown user", "~bqaa_no_such_user_x/x", self._env()))
            with mock.patch.dict(os.environ, self._env(), clear=True):
                self.assertEqual(ti._expand_user("~/x"), self.home / "x")
        for name, raw, env in cases:
            with self.subTest(case=name), mock.patch.dict(os.environ, env, clear=True):
                with self.assertRaisesRegex(ValueError, "Cannot expand ~"):
                    ti._expand_user(raw)
        # Without config.py, ~ is never expanded some other way.
        real_import = ti._import_sibling

        def without_config(name: str) -> Any:
            return None if name == "config" else real_import(name)

        plain = str(self.root / "plain")
        with mock.patch.dict(os.environ, self._env(), clear=True), mock.patch.object(
            ti, "_import_sibling", side_effect=without_config
        ):
            with self.assertRaisesRegex(ValueError, "config.py is missing"):
                ti._expand_user("~/x")
            self.assertEqual(ti._expand_user(plain), Path(plain))

    def test_expand_user_takes_a_dot_slash_tilde_name_in_the_current_dir(self) -> None:
        # ./~name names ~name in the current directory, not a home directory,
        # so it is taken against the current directory (pathlib alone would
        # drop the ./ and leave ~name), with or without config.py or a home.
        ti = _trace_inspector()
        real_import = ti._import_sibling

        def without_config(name: str) -> Any:
            return None if name == "config" else real_import(name)

        homes = (
            ("valid HOME", self._env()),
            ("blank HOME", self._env(unset=("USERPROFILE",), HOME="")),
        )
        raws = ("./~foo", os.path.join(".", "~foo", "t.jsonl"), "./~", ".//~foo")
        cwd = self.root / "dot_tilde_cwd"
        (cwd / "~foo").mkdir(parents=True)
        lines = [json.dumps(step) for step in _transcript_steps()]
        (cwd / "~foo" / "t.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
        old_cwd = os.getcwd()
        os.chdir(cwd)
        try:
            for label, hide_config in (("config", False), ("no config", True)):
                for home, env in homes:
                    with contextlib.ExitStack() as stack:
                        stack.enter_context(self.subTest(config=label, home=home))
                        stack.enter_context(mock.patch.dict(os.environ, env, clear=True))
                        if hide_config:
                            stack.enter_context(
                                mock.patch.object(
                                    ti, "_import_sibling", side_effect=without_config
                                )
                            )
                        for raw in raws:
                            self.assertEqual(ti._expand_user(raw), Path(os.path.abspath(raw)))
                        # A ".." is kept for the system to resolve.
                        self.assertEqual(
                            ti._expand_user("./~foo/../x"), Path(os.getcwd(), "~foo", "..", "x")
                        )
                        # One that cannot be taken against it is refused.
                        with self.assertRaisesRegex(ValueError, "current directory"):
                            ti._expand_user("./~fo\x00o")
                        if os.name != "posix":
                            continue
                        # Only POSIX lets a process remove its current directory.
                        no_cwd = FileNotFoundError("current directory removed")
                        with mock.patch.object(os, "getcwd", side_effect=no_cwd):
                            with self.assertRaisesRegex(ValueError, "current directory"):
                                ti._expand_user("./~foo")
            # Whatever config.py gives back, a path that still starts with ~ is
            # refused, never read from the current directory.
            tilde_config = types.SimpleNamespace(expand_home_path=lambda raw, env: Path("~foo"))
            with mock.patch.object(ti, "_import_sibling", return_value=tilde_config):
                with self.assertRaisesRegex(ValueError, "home directory not found"):
                    ti._expand_user("foo")
            # So --transcript reads ./~foo/t.jsonl from the current directory.
            rc, out, err = self._main(["inspect", "--json", "--transcript", "./~foo/t.jsonl"])
            if os.name == "posix":
                # ~missing does not exist, so this names no file, though
                # t.jsonl is here. (Windows drops name\.. before a lookup.)
                (cwd / "t.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
                rc_up, out_up, err_up = self._main(
                    ["inspect", "--json", "--transcript", "./~missing/../t.jsonl"]
                )
                self.assertEqual(rc_up, 1, err_up or out_up)
                self.assertNotIn("USER_MESSAGE_RECEIVED", out_up)
        finally:
            os.chdir(old_cwd)
        self.assertEqual(rc, 0, err or out)
        self.assertEqual(len(json.loads(out)["events"]), 3)

    def test_transcript_with_a_tilde_that_cannot_be_expanded_is_refused(self) -> None:
        # With HOME set but blank there is no home directory: ~/t.jsonl must
        # fail instead of reading ./~/t.jsonl from the current directory.
        cwd = self.root / "cwd"
        planted = cwd / "~" / "t.jsonl"
        planted.parent.mkdir(parents=True)
        lines = [json.dumps(step) for step in _transcript_steps()]
        planted.write_text("\n".join(lines) + "\n", encoding="utf-8")
        old_cwd = os.getcwd()
        os.chdir(cwd)
        try:
            rc, out, err = self._main(
                ["inspect", "--transcript", "~/t.jsonl"], unset=("USERPROFILE",), HOME=""
            )
        finally:
            os.chdir(old_cwd)
        self.assertEqual(rc, 1, out)
        self.assertIn("error:", err)
        self.assertIn("Cannot expand ~", err)
        self.assertNotIn("USER_MESSAGE_RECEIVED", out)

    def test_anchor_dirs_leave_out_a_tilde_that_cannot_be_expanded(self) -> None:
        # A home or temp variable whose ~ cannot be expanded must not make the
        # current directory, or a dir under it, an anchor. The dirs such values
        # name there exist, and each temp variable is set alone, so that
        # tempfile.gettempdir() would pick it.
        ti = _trace_inspector()
        cwd = self.root / "cwd"
        values = ("~/temp", "~bqaa_no_such_user_x/tmp")
        for value in values:
            (cwd / value).mkdir(parents=True)
        heres = {ti._norm(cwd), os.path.normcase(os.path.realpath(cwd))}
        temp_vars = ("TMPDIR", "TEMP", "TMP")
        old_cwd = os.getcwd()
        os.chdir(cwd)
        try:
            for name in temp_vars:
                others = tuple(v for v in temp_vars if v != name)
                for value in values:
                    bad = self._env(unset=("USERPROFILE", *others), HOME="", **{name: value})
                    with self.subTest(name=name, value=value), mock.patch.dict(
                        os.environ, bad, clear=True
                    ), mock.patch.object(tempfile, "tempdir", None):
                        anchors = ti._anchor_dirs()
                        under_cwd = sorted(
                            a for a in anchors for h in heres if a == h or a.startswith(h + os.sep)
                        )
                        self.assertEqual(under_cwd, [])
        finally:
            os.chdir(old_cwd)
        # A ~ that can be expanded is anchored where config.py puts it.
        good = self._env(unset=("TEMP", "TMP"), TMPDIR="~/tmp")
        with mock.patch.dict(os.environ, good, clear=True), mock.patch.object(
            tempfile, "tempdir", None
        ):
            anchors = ti._anchor_dirs()
        for path in (self.home, self.home / "tmp"):
            self.assertIn(ti._norm(path), anchors)
        if os.name == "posix":
            # With HOME unset, the home config.py takes from the passwd
            # database is an anchor as well.
            config = ti._require("config")
            pw_home = self.root / "pw-home"
            with mock.patch.dict(
                os.environ, self._env(unset=("HOME",)), clear=True
            ), mock.patch.object(
                config, "_passwd_home", return_value=str(pw_home)
            ), mock.patch.object(tempfile, "tempdir", None):
                anchors = ti._anchor_dirs()
            self.assertIn(ti._norm(pw_home), anchors)

    def _relative_anchor_cases(self, value: str) -> list[tuple[str, str, str | None]]:
        """(name, value, tempfile.tempdir) rows that name `value`, or a dir under
        it, by a relative path in one home or temp variable or in tempfile."""
        cases: list[tuple[str, str, str | None]] = [
            (name, rel, None)
            for name in ("HOME", "USERPROFILE", "TMPDIR", "TEMP", "TMP")
            for rel in (value, os.path.join(value, "sub"))
        ]
        cases.append(("tempfile.tempdir", value, value))
        return cases

    def test_anchor_dirs_leave_out_relative_home_and_temp_dirs(self) -> None:
        # A relative home or temp dir would be taken against the current
        # directory, so it must not make that directory, or a dir under it,
        # an anchor.
        ti = _trace_inspector()
        cwd = self.root / "rel_cwd"
        # The dirs the relative values name exist, so that
        # tempfile.gettempdir() would pick one. ./~ is relative as well.
        (cwd / "rel_dir" / "sub").mkdir(parents=True)
        (cwd / "~" / "sub").mkdir(parents=True)
        rows = [*self._relative_anchor_cases("rel_dir"), *self._relative_anchor_cases("./~")]
        heres = {ti._norm(cwd), os.path.normcase(os.path.realpath(cwd))}
        temp_vars = ("TMPDIR", "TEMP", "TMP")
        old_cwd = os.getcwd()
        os.chdir(cwd)
        try:
            for name, value, tempdir in rows:
                if tempdir:
                    env = self._env()
                elif name in temp_vars:
                    # Each temp variable is set alone, as gettempdir() reads
                    # the first one set.
                    others = tuple(v for v in temp_vars if v != name)
                    env = self._env(unset=others, **{name: value})
                else:
                    env = self._env(**{name: value})
                with self.subTest(name=name, value=value), mock.patch.dict(
                    os.environ, env, clear=True
                ), mock.patch.object(tempfile, "tempdir", tempdir):
                    anchors = ti._anchor_dirs()
                    under_cwd = sorted(
                        a for a in anchors for h in heres if a == h or a.startswith(h + os.sep)
                    )
                    self.assertEqual(under_cwd, [])
                    # The absolute home and temp dirs are still anchors.
                    kept = self.home if name in temp_vars else self.tmpdir
                    self.assertIn(ti._norm(kept), anchors)
        finally:
            os.chdir(old_cwd)
        # On Windows a rooted path without a drive is relative to the current
        # drive, so it is left out too; a full path is kept.
        nt_env = {"HOME": r"\rooted\home", "USERPROFILE": r"rel\profile", "TMP": r"D:\Full"}

        def expand_as_on_windows(raw: str) -> str:
            # Before Python 3.12, pathlib cannot make a Windows path on another
            # system, so do what _expand_user() does on Windows for these
            # values: a value without ~ comes back as given, and ~ cannot be
            # expanded, since no home variable holds a full path.
            if raw.lstrip().startswith("~"):
                raise ValueError(f"Cannot expand ~ in {raw}")
            return raw

        with mock.patch.dict(os.environ, nt_env, clear=True), mock.patch.object(
            ti.os, "name", "nt"
        ), mock.patch.object(ti.os, "path", ntpath), mock.patch.object(
            tempfile, "tempdir", None
        ), mock.patch.object(ti, "_expand_user", side_effect=expand_as_on_windows):
            anchors = ti._anchor_dirs()
        self.assertIn(ntpath.normcase(r"D:\Full"), anchors)
        for tail in (r"\rooted\home", r"\rel\profile"):
            with self.subTest(windows_value=tail):
                self.assertEqual(
                    [a for a in anchors if a.endswith(ntpath.normcase(tail))], []
                )

    def test_relative_home_or_temp_dir_never_lets_a_link_through(self) -> None:
        # A link in the current directory to a dir elsewhere, named by a
        # relative home or temp dir, is still refused on the way to a
        # transcript or a spool or state dir.
        ti = _trace_inspector()
        cwd = self.root / "link_cwd"
        cwd.mkdir()
        outside = self.root / "link_outside"
        (outside / "spool").mkdir(mode=0o700, parents=True)
        logs = outside / "logs"
        logs.mkdir()
        lines = [json.dumps(step) for step in _transcript_steps()]
        (logs / "transcript_full.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
        link = cwd / "rel_link"
        self._symlink_or_skip(outside, link, is_dir=True)
        outs = {ti._norm(outside), os.path.normcase(os.path.realpath(outside))}
        link_refusal = f"symlink or junction in path: {ti._disp(str(link))}"
        old_cwd = os.getcwd()
        os.chdir(cwd)
        try:
            rows = [("absolute dirs only", "", None)]
            rows.extend(self._relative_anchor_cases("rel_link"))
            for name, value, tempdir in rows:
                env = self._env() if tempdir or not value else self._env(**{name: value})
                with self.subTest(name=name, value=value), mock.patch.dict(
                    os.environ, env, clear=True
                ), mock.patch.object(tempfile, "tempdir", tempdir):
                    anchors = ti._anchor_dirs()
                    reached = sorted(
                        a for a in anchors for o in outs if a == o or a.startswith(o + os.sep)
                    )
                    self.assertEqual(reached, [])
                    self.assertEqual(
                        ti._path_link_problem(link / "logs" / "transcript_full.jsonl"),
                        f"Refusing {link_refusal}",
                    )
                    self.assertEqual(ti._dir_problem(link / "spool"), link_refusal)
            for name, value in (("TMPDIR", "rel_link"), ("HOME", os.path.join("rel_link", "sub"))):
                with self.subTest(command="inspect --transcript", name=name, value=value):
                    rc, out, err = self._main(
                        ["inspect", "--transcript", str(link / "logs" / "transcript_full.jsonl")],
                        **{name: value},
                    )
                    self.assertEqual(rc, 1, out)
                    self.assertIn("Refusing symlink or junction in path", err)
                    self.assertNotIn("USER_MESSAGE_RECEIVED", out)
        finally:
            os.chdir(old_cwd)

    def test_reader_skips_spool_and_state_dirs_with_a_tilde_it_cannot_expand(self) -> None:
        # With HOME set but blank, a configured or default spool dir and a
        # state dir under ~ are skipped with a warning, before anything under
        # the current directory is looked at.
        ti = _trace_inspector()
        spool_mod = ti._require("spool")
        env = self._env(unset=("USERPROFILE",), HOME="")
        spool_args = types.SimpleNamespace(source="spool")
        cases = [
            ("configured spool dir", "~/spool", {}),
            ("default spool dir", "", {"PLUGIN_DATA": "~/plugin-data"}),
        ]
        for name, spool_dir, extra in cases:
            cfg = types.SimpleNamespace(spool_dir=spool_dir, state_dir="", privacy_mode="full")
            with self.subTest(case=name), mock.patch.dict(
                os.environ, {**env, **extra}, clear=True
            ):
                reader = ti._SourceReader(cfg, ti._view_options(spool_args, cfg, 10))
                warnings: list[str] = []
                self.assertIsNone(reader._spool_root(spool_mod, warnings))
                self.assertTrue(
                    any(
                        w.startswith("Skipped spool directory: Cannot expand ~")
                        for w in warnings
                    ),
                    warnings,
                )
        state_args = types.SimpleNamespace(source="state")
        cfg = types.SimpleNamespace(spool_dir="", state_dir="~/state", privacy_mode="full")
        with self.subTest(case="state dir"), mock.patch.dict(os.environ, env, clear=True):
            reader = ti._SourceReader(cfg, ti._view_options(state_args, cfg, 10))
            warnings = []
            self.assertEqual(reader._scan_states(warnings, set()), {})
            self.assertTrue(
                any(w.startswith("Skipped state directory: Cannot expand ~") for w in warnings),
                warnings,
            )

    # -- tail --------------------------------------------------------------------

    def test_tail_once_prints_backlog_and_summary(self) -> None:
        self._enqueue(_session_rows("sess-beta"))
        rc, out, err = self._main(["tail", "--once", "--json"])
        self.assertEqual(rc, 0, err)
        lines = self._tail_lines(out)
        self.assertEqual([line["kind"] for line in lines], ["event", "event", "event", "summary"])
        self.assertEqual(lines[0]["event_type"], "USER_MESSAGE_RECEIVED")
        summary = lines[-1]
        self.assertEqual(summary["action"], "tail")
        self.assertIs(summary["ok"], True)
        self.assertEqual(summary["stop_reason"], "once")
        self.assertEqual(
            (summary["backlog_events"], summary["new_events"], summary["events_emitted"]),
            (3, 0, 3),
        )
        self.assertEqual(summary["session_id"], "sess-beta")

        rc, out, _ = self._main(["tail", "--once", "--json", "--limit", "2"])
        lines = self._tail_lines(out)
        self.assertEqual(
            [line.get("event_type") for line in lines[:-1]], ["LLM_RESPONSE", "TOOL_COMPLETED"]
        )

        rc, out, err = self._main(["tail", "--once"])
        self.assertEqual(rc, 0, err)
        self.assertIn("TOOL_COMPLETED", out)
        self.assertIn("sess-beta", err)

    def test_tail_follow_spool_emits_new_events_until_count(self) -> None:
        ti = _trace_inspector()
        self._enqueue(_session_rows("sess-beta"))
        calls: list[float] = []

        def fake_sleep(seconds: float) -> None:
            calls.append(seconds)
            if len(calls) == 1:
                self._enqueue([
                    schema.make_row(
                        event_type="AGENT_RESPONSE",
                        session_id="sess-beta",
                        trace_id=_TRACE,
                        content={"text": "All tests pass now."},
                        event_id="sess-beta-e4",
                        timestamp="2026-12-01T08:00:04Z",
                    )
                ])
            elif len(calls) > 5:
                raise AssertionError("tail kept polling after --count was reached")

        with mock.patch.object(ti, "_sleep", side_effect=fake_sleep):
            rc, out, err = self._main(["tail", "--json", "--count", "1", "--interval", "0.01"])
        self.assertEqual(rc, 0, err)
        lines = self._tail_lines(out)
        events = [line for line in lines if line["kind"] == "event"]
        self.assertEqual(len(events), 4)
        self.assertEqual(events[-1]["event_type"], "AGENT_RESPONSE")
        self.assertEqual(events[-1]["preview"], "All tests pass now.")
        summary = lines[-1]
        self.assertEqual(summary["stop_reason"], "count")
        self.assertEqual((summary["backlog_events"], summary["new_events"]), (3, 1))
        self.assertEqual(len(calls), 1)

    def test_tail_reports_a_provisional_row_and_then_its_transcript_row(self) -> None:
        hooks = _live_tool_turn()
        for rows in hooks[:-1]:
            self._enqueue(rows)
        events, summary = self._follow(
            ["--count", "4"], lambda: self._enqueue(hooks[-1]) and None
        )
        shown = [(e["event_id"], e["provisional"]) for e in events]
        self.assertEqual(shown[7], ("run-hook", True))
        self.assertEqual(
            shown[8:], [("run-end", False), ("reply", False), ("answer", False), ("end", False)]
        )
        self.assertEqual((summary["backlog_events"], summary["new_events"]), (8, 4))

    def test_tail_follow_transcript_handles_partial_line(self) -> None:
        ti = _trace_inspector()
        steps = _transcript_steps()
        path = self._write_transcript("conv-tail", steps[:1])
        second = json.dumps(steps[1]).encode("utf-8")
        calls: list[float] = []

        def fake_sleep(seconds: float) -> None:
            calls.append(seconds)
            with open(path, "ab") as fh:
                if len(calls) == 1:
                    fh.write(second[:20])
                elif len(calls) == 2:
                    fh.write(second[20:] + b"\n")
                else:
                    raise AssertionError("tail kept polling after --count was reached")

        with mock.patch.object(ti, "_sleep", side_effect=fake_sleep):
            rc, out, err = self._main(
                ["tail", "--transcript", str(path), "--json", "--count", "1", "--interval", "0.01"]
            )
        self.assertEqual(rc, 0, err)
        lines = self._tail_lines(out)
        events = [line for line in lines if line["kind"] == "event"]
        self.assertEqual(
            [e["event_type"] for e in events], ["USER_MESSAGE_RECEIVED", "LLM_RESPONSE"]
        )
        self.assertEqual(lines[-1]["stop_reason"], "count")
        self.assertEqual(len(calls), 2)

    def test_tail_new_session_after_start_is_new_with_limit_zero(self) -> None:
        self._enqueue(_session_rows("sess-old", day="2026-11-30"))
        events, summary = self._follow(
            ["--limit", "0", "--count", "1"], lambda: self._enqueue(_session_rows("sess-new"))
        )
        self.assertEqual([e["event_id"] for e in events], ["sess-new-e1"])
        self.assertEqual((summary["backlog_events"], summary["new_events"]), (0, 1))
        self.assertEqual(summary["stop_reason"], "count")
        self.assertEqual(summary["session_id"], "sess-new")

    def test_tail_new_session_after_start_counts_after_backlog(self) -> None:
        self._enqueue(_session_rows("sess-old", day="2026-11-30"))
        events, summary = self._follow(
            ["--limit", "10", "--count", "1"], lambda: self._enqueue(_session_rows("sess-new"))
        )
        self.assertEqual(
            [e["event_id"] for e in events],
            ["sess-old-e1", "sess-old-e2", "sess-old-e3", "sess-new-e1"],
        )
        self.assertEqual((summary["backlog_events"], summary["new_events"]), (3, 1))
        self.assertEqual(summary["stop_reason"], "count")

    def test_tail_switch_to_preexisting_spool_session_splits_old_and_new(self) -> None:
        self._seed_dry_run_sessions()

        def resume_alpha() -> None:
            self._enqueue([
                schema.make_row(
                    event_type="AGENT_RESPONSE",
                    session_id="sess-alpha",
                    trace_id=_OLD_TRACE,
                    content={"text": "Picked the older session back up."},
                    event_id="sess-alpha-e4",
                    timestamp="2026-12-02T08:00:04Z",
                )
            ])

        events, summary = self._follow(["--limit", "2", "--count", "1"], resume_alpha)
        self.assertEqual(
            [e["event_id"] for e in events],
            ["sess-beta-e2", "sess-beta-e3", "sess-alpha-e2", "sess-alpha-e3", "sess-alpha-e4"],
        )
        self.assertEqual((summary["backlog_events"], summary["new_events"]), (4, 1))
        self.assertEqual(summary["session_id"], "sess-alpha")

    def test_tail_switch_to_preexisting_state_session_splits_old_and_new(self) -> None:
        x_path = self._write_transcript("conv-x", _transcript_steps())
        y_path = self._write_transcript("conv-y", _transcript_steps())
        self._write_state("sess-x", str(x_path), updated_at=_epoch("2026-12-02T10:00:00Z"))
        self._write_state("sess-y", str(y_path), updated_at=_epoch("2026-12-02T09:00:00Z"))

        def resume_y() -> None:
            step = {
                "step_index": 3,
                "type": "PLANNER_RESPONSE",
                "created_at": "2026-12-02T09:00:04.000000Z",
                "model": "model-x",
                "content": "Applied the fix.",
            }
            with open(y_path, "ab") as fh:
                fh.write(json.dumps(step).encode("utf-8") + b"\n")
            self._write_state(
                "sess-y", str(y_path), updated_at=_epoch("2026-12-02T11:00:02Z"), note="resumed"
            )

        events, summary = self._follow(["--limit", "1", "--count", "1"], resume_y)
        self.assertEqual(
            [(e["session_id"], e["event_type"]) for e in events],
            [
                ("sess-x", "TOOL_COMPLETED"),
                ("sess-y", "TOOL_COMPLETED"),
                ("sess-y", "LLM_RESPONSE"),
            ],
        )
        self.assertEqual(events[-1]["preview"], "Applied the fix.")
        self.assertEqual((summary["backlog_events"], summary["new_events"]), (2, 1))
        self.assertEqual((summary["session_id"], summary["source"]["kind"]), ("sess-y", "state"))

    def test_tail_transcript_rotated_to_a_longer_file_starts_over(self) -> None:
        path = self._write_transcript("conv-rotate", _transcript_steps())
        old_size = path.stat().st_size

        def rotate() -> None:
            staged = path.with_name("rotated.jsonl")
            staged.write_bytes(
                _jsonl([
                    _step(0, "USER_INPUT", content="Start over."),
                    _step(1, "PLANNER_RESPONSE", content="Rotated reply one."),
                    _step(2, "RUN_COMMAND", content="output line\n" * 40),
                    _step(3, "PLANNER_RESPONSE", content="Rotated reply two."),
                    _step(4, "RUN_COMMAND", content="ok"),
                ])
            )
            # Longer than before, so its size does not show that it was replaced.
            self.assertGreater(staged.stat().st_size, old_size)
            os.replace(staged, path)

        events, summary = self._follow(["--transcript", str(path), "--count", "5"], rotate)
        self.assertEqual((summary["backlog_events"], summary["new_events"]), (3, 5))
        self.assertEqual(
            [e["event_type"] for e in events[3:]],
            [
                "USER_MESSAGE_RECEIVED",
                "LLM_RESPONSE",
                "TOOL_COMPLETED",
                "LLM_RESPONSE",
                "TOOL_COMPLETED",
            ],
        )
        self.assertEqual(events[4]["preview"], "Rotated reply one.")
        # Its steps are numbered from 0 again, so its first rows reuse the old ids.
        self.assertEqual(
            [e["event_id"] for e in events[3:6]], [e["event_id"] for e in events[:3]]
        )

    def test_tail_transcript_truncated_in_place_starts_over(self) -> None:
        path = self._write_transcript("conv-truncate", _transcript_steps())
        old = path.stat()

        def truncate() -> None:
            with open(path, "r+b") as fh:
                fh.truncate(0)
                fh.write(_jsonl([_step(0, "USER_INPUT", content="After truncation.")]))
            now = path.stat()
            self.assertEqual(now.st_ino, old.st_ino)
            self.assertLess(now.st_size, old.st_size)

        events, summary = self._follow(["--transcript", str(path), "--count", "1"], truncate)
        self.assertEqual((summary["backlog_events"], summary["new_events"]), (3, 1))
        self.assertEqual(
            (events[-1]["event_type"], events[-1]["preview"]),
            ("USER_MESSAGE_RECEIVED", "After truncation."),
        )
        self.assertEqual(events[-1]["event_id"], events[0]["event_id"])

    def test_tail_reports_rows_of_a_rotated_state_transcript_as_new(self) -> None:
        x_path = self._write_transcript("conv-x", _transcript_steps())
        y_path = self._write_transcript("conv-y", _transcript_steps())
        self._write_state("sess-x", str(x_path), updated_at=_epoch("2026-12-02T10:00:00Z"))
        self._write_state("sess-y", str(y_path), updated_at=_epoch("2026-12-02T09:00:00Z"))

        def resume_y() -> None:
            self._write_state(
                "sess-y", str(y_path), updated_at=_epoch("2026-12-02T11:00:00Z"), note="resumed"
            )

        def rotate_y() -> None:
            staged = y_path.with_name("rotated.jsonl")
            staged.write_bytes(
                _jsonl([
                    _step(0, "USER_INPUT", content="Start over."),
                    _step(1, "PLANNER_RESPONSE", content="Started over."),
                    _step(2, "RUN_COMMAND", content="ok"),
                ])
            )
            os.replace(staged, y_path)

        events, summary = self._follow_all(
            ["--limit", "1", "--count", "3"], [resume_y, rotate_y]
        )
        self.assertEqual(
            [(e["session_id"], e["event_type"]) for e in events],
            [
                ("sess-x", "TOOL_COMPLETED"),
                ("sess-y", "TOOL_COMPLETED"),
                ("sess-y", "USER_MESSAGE_RECEIVED"),
                ("sess-y", "LLM_RESPONSE"),
                ("sess-y", "TOOL_COMPLETED"),
            ],
        )
        self.assertEqual(events[3]["preview"], "Started over.")
        self.assertEqual(events[4]["event_id"], events[1]["event_id"])
        self.assertEqual((summary["backlog_events"], summary["new_events"]), (2, 3))

    def test_tail_keeps_restart_epochs_across_session_switches(self) -> None:
        # Every rotation numbers the steps from 0 again. Following another session
        # in between must not make tail forget that x has already started over once.
        x_path = self._write_transcript("conv-x", _transcript_steps())
        y_path = self._write_transcript("conv-y", _transcript_steps())
        self._write_state("sess-x", str(x_path), updated_at=_epoch("2026-12-02T10:00:00Z"))
        self._write_state("sess-y", str(y_path), updated_at=_epoch("2026-12-02T09:00:00Z"))

        def rotate_x(name: str, at: str) -> Callable[[], None]:
            def action() -> None:
                staged = x_path.with_name("rotated.jsonl")
                staged.write_bytes(
                    _jsonl([
                        _step(0, "USER_INPUT", content=f"{name} request."),
                        _step(1, "PLANNER_RESPONSE", content=f"{name} reply."),
                        _step(2, "RUN_COMMAND", content="ok"),
                    ])
                )
                os.replace(staged, x_path)
                self._write_state("sess-x", str(x_path), updated_at=_epoch(at), note=name)

            return action

        def resume_y() -> None:
            self._write_state(
                "sess-y", str(y_path), updated_at=_epoch("2026-12-02T12:00:00Z"), note="resumed"
            )

        actions = [
            rotate_x("First", "2026-12-02T11:00:00Z"),
            resume_y,
            rotate_x("Second", "2026-12-02T13:00:00Z"),
        ]
        events, summary = self._follow_all(["--limit", "1", "--count", "6"], actions)
        restarted = [
            ("sess-x", "USER_MESSAGE_RECEIVED"),
            ("sess-x", "LLM_RESPONSE"),
            ("sess-x", "TOOL_COMPLETED"),
        ]
        self.assertEqual(
            [(e["session_id"], e["event_type"]) for e in events],
            [("sess-x", "TOOL_COMPLETED"), *restarted, ("sess-y", "TOOL_COMPLETED"), *restarted],
        )
        self.assertEqual(
            [events[2]["preview"], events[6]["preview"]], ["First reply.", "Second reply."]
        )
        self.assertEqual(
            [e["event_id"] for e in events[5:]], [e["event_id"] for e in events[1:4]]
        )
        self.assertEqual((summary["backlog_events"], summary["new_events"]), (2, 6))

    def test_tail_returning_to_a_followed_transcript_reports_only_new_steps(self) -> None:
        x_path = self._write_transcript("conv-x", _transcript_steps())
        y_path = self._write_transcript("conv-y", _transcript_steps())
        self._write_state("sess-x", str(x_path), updated_at=_epoch("2026-12-02T10:00:00Z"))
        self._write_state("sess-y", str(y_path), updated_at=_epoch("2026-12-02T09:00:00Z"))

        def resume_y() -> None:
            self._write_state(
                "sess-y", str(y_path), updated_at=_epoch("2026-12-02T11:00:00Z"), note="resumed"
            )

        def resume_x() -> None:
            with open(x_path, "ab") as fh:
                fh.write(
                    _jsonl([
                        _step(3, "USER_INPUT", content="Back on x."),
                        _step(4, "PLANNER_RESPONSE", content="Picked x up again."),
                    ])
                )
            self._write_state(
                "sess-x", str(x_path), updated_at=_epoch("2026-12-02T12:00:00Z"), note="resumed"
            )

        events, summary = self._follow_all(
            ["--limit", "1", "--count", "2"], [resume_y, resume_x]
        )
        self.assertEqual(
            [(e["session_id"], e["event_type"]) for e in events],
            [
                ("sess-x", "TOOL_COMPLETED"),
                ("sess-y", "TOOL_COMPLETED"),
                ("sess-x", "USER_MESSAGE_RECEIVED"),
                ("sess-x", "LLM_RESPONSE"),
            ],
        )
        self.assertEqual(events[-1]["preview"], "Picked x up again.")
        # Built on the steps read before the switch, so they open the second turn.
        self.assertEqual([e["invocation_id"] for e in events[2:]], ["sess-x:inv-2"] * 2)
        self.assertEqual((summary["backlog_events"], summary["new_events"]), (2, 2))

    def test_tail_transcript_rewritten_in_place_starts_over(self) -> None:
        # Truncated and written again between two polls: the same inode and never
        # shorter than before, so only its bytes show that it changed.
        same = _transcript_steps()
        same[1]["content"] = "Rewrote the test suite."
        self.assertEqual(len(_jsonl(same)), len(_jsonl(_transcript_steps())))
        longer = [*same, _step(3, "PLANNER_RESPONSE", content="Rewrote the plan.")]
        for name, steps in (("same-length", same), ("longer", longer)):
            with self.subTest(change=name):
                path = self._write_transcript(f"conv-rewrite-{name}", _transcript_steps())
                old = path.stat()

                def rewrite() -> None:
                    path.write_bytes(_jsonl(steps))
                    now = path.stat()
                    self.assertEqual(now.st_ino, old.st_ino)
                    self.assertGreaterEqual(now.st_size, old.st_size)

                argv = ["--transcript", str(path), "--count", str(len(steps))]
                events, summary = self._follow(argv, rewrite)
                self.assertEqual(
                    (summary["backlog_events"], summary["new_events"]), (3, len(steps))
                )
                self.assertEqual(events[4]["preview"], "Rewrote the test suite.")
                self.assertEqual(
                    [e["event_id"] for e in events[3:6]], [e["event_id"] for e in events[:3]]
                )

    def test_tail_transcript_replaced_on_a_file_system_without_inodes(self) -> None:
        # Some Windows file systems report 0 for every st_ino, so a rotated file
        # keeps the same "inode": only its bytes show that it was replaced.
        path = self._write_transcript("conv-no-inode", _transcript_steps())
        first = path.stat()
        inode_less = {(first.st_dev, first.st_ino)}
        hidden: list[int] = []
        real_fstat, real_lstat = os.fstat, os.lstat

        class _NoInode:
            def __init__(self, real: os.stat_result) -> None:
                self._real = real
                self.st_ino = 0

            def __getattr__(self, name: str) -> Any:
                return getattr(self._real, name)

        def hide(result: os.stat_result) -> Any:
            if (result.st_dev, result.st_ino) in inode_less:
                hidden.append(result.st_ino)
                return _NoInode(result)
            return result

        def rotate() -> None:
            staged = path.with_name("rotated.jsonl")
            staged.write_bytes(
                _jsonl([
                    _step(0, "USER_INPUT", content="Start over."),
                    _step(1, "PLANNER_RESPONSE", content="Rotated reply."),
                    _step(2, "RUN_COMMAND", content="output line\n" * 40),
                ])
            )
            info = staged.stat()
            self.assertGreater(info.st_size, first.st_size)
            inode_less.add((info.st_dev, info.st_ino))
            os.replace(staged, path)

        with mock.patch("os.fstat", side_effect=lambda fd: hide(real_fstat(fd))), mock.patch(
            "os.lstat", side_effect=lambda p, *a, **k: hide(real_lstat(p, *a, **k))
        ):
            events, summary = self._follow(["--transcript", str(path), "--count", "3"], rotate)
        self.assertTrue(hidden)
        self.assertEqual((summary["backlog_events"], summary["new_events"]), (3, 3))
        self.assertEqual(events[4]["preview"], "Rotated reply.")
        self.assertEqual([e["event_id"] for e in events[3:]], [e["event_id"] for e in events[:3]])

    def test_tail_transcript_emptied_then_rewritten_keeps_reading(self) -> None:
        # Emptied, then written again with its old size and modification time:
        # tail keeps reading a file it has already read steps from.
        path = self._write_transcript("conv-emptied", _transcript_steps())
        old = path.stat()
        steps = _transcript_steps()
        steps[1]["content"] = "Rewrote the test suite."
        data = _jsonl(steps)
        self.assertEqual(len(data), old.st_size)

        def empty() -> None:
            path.write_bytes(b"")

        def rewrite() -> None:
            path.write_bytes(data)
            os.utime(path, ns=(old.st_atime_ns, old.st_mtime_ns))
            now = path.stat()
            self.assertEqual(
                (now.st_ino, now.st_size, now.st_mtime_ns),
                (old.st_ino, old.st_size, old.st_mtime_ns),
            )

        events, summary = self._follow_all(
            ["--transcript", str(path), "--count", "3"], [empty, rewrite]
        )
        self.assertEqual((summary["backlog_events"], summary["new_events"]), (3, 3))
        self.assertEqual(events[4]["preview"], "Rewrote the test suite.")
        self.assertEqual([e["event_id"] for e in events[3:]], [e["event_id"] for e in events[:3]])

    def test_tail_reports_a_transcript_rewritten_before_tail_switches_to_it(self) -> None:
        # Rewritten in place after tail started but before tail first read it: none
        # of its rows were there at the start, so all of them are new.
        x_path = self._write_transcript("conv-x", _transcript_steps())
        y_path = self._write_transcript("conv-y", _transcript_steps())
        self._write_state("sess-x", str(x_path), updated_at=_epoch("2026-12-02T10:00:00Z"))
        self._write_state("sess-y", str(y_path), updated_at=_epoch("2026-12-02T09:00:00Z"))
        steps = _transcript_steps()
        steps[0]["content"] = steps[0]["content"].replace("Fix", "Fit")
        steps[1]["content"] = "Rewrote the test suite."
        old = y_path.stat()
        self.assertEqual(len(_jsonl(steps)), old.st_size)

        def rewrite_y() -> None:
            y_path.write_bytes(_jsonl(steps))
            self.assertEqual(y_path.stat().st_ino, old.st_ino)
            self._write_state(
                "sess-y", str(y_path), updated_at=_epoch("2026-12-02T11:00:00Z"), note="resumed"
            )

        events, summary = self._follow(["--limit", "1", "--count", "3"], rewrite_y)
        self.assertEqual(
            [(e["session_id"], e["event_type"]) for e in events],
            [
                ("sess-x", "TOOL_COMPLETED"),
                ("sess-y", "USER_MESSAGE_RECEIVED"),
                ("sess-y", "LLM_RESPONSE"),
                ("sess-y", "TOOL_COMPLETED"),
            ],
        )
        self.assertEqual(events[2]["preview"], "Rewrote the test suite.")
        self.assertEqual((summary["backlog_events"], summary["new_events"]), (1, 3))

    def test_tail_does_not_report_stale_dry_run_rows_after_live_rows_flush(self) -> None:
        live = self._went_live_without_transcript("sess-golive")

        def flush() -> None:
            for path in live:
                path.unlink()

        events, summary = self._follow_clock([flush], 3)
        self.assertEqual(
            [e["event_id"] for e in events], [f"sess-golive-live{n}" for n in (1, 2, 3)]
        )
        self.assertEqual((summary["backlog_events"], summary["new_events"]), (3, 0))
        self.assertEqual(summary["source"]["kind"], "state")
        self.assertTrue(
            any("dry-run rows" in w for w in summary["warnings"]), summary["warnings"]
        )

    def test_tail_never_reports_rows_from_before_start_as_new(self) -> None:
        # Without hook state the older dry-run rows are shown again once the live
        # rows are flushed, but they were there when tail started.
        self._enqueue(_session_rows("sess-flop"))
        live = self._enqueue(self._live_rows("sess-flop"), dry_run=False)

        def flush() -> None:
            for path in live:
                path.unlink()

        events, summary = self._follow_clock([flush], 3)
        self.assertEqual(
            [e["event_id"] for e in events], [f"sess-flop-live{n}" for n in (1, 2, 3)]
        )
        self.assertEqual((summary["backlog_events"], summary["new_events"]), (3, 0))
        self.assertEqual(summary["source"]["kind"], "dry_run_spool")

    def test_tail_keeps_the_last_complete_envelope_while_it_is_rewritten(self) -> None:
        folder = self.root / "handmade"
        folder.mkdir()
        path = folder / "envelope.json"
        first = _raw_row("env-1", 1, session_id="sess-env")
        second = _raw_row("env-2", 2, session_id="sess-env")
        path.write_text(json.dumps({"version": 1, "rows": [first]}), encoding="utf-8")

        def start_rewrite() -> None:
            path.write_text('{"version": 1, "rows": [', encoding="utf-8")

        def finish_rewrite() -> None:
            doc = {"version": 1, "rows": [first, second]}
            path.write_text(json.dumps(doc), encoding="utf-8")

        events, summary = self._follow_all(
            ["--transcript", str(path), "--count", "1"], [start_rewrite, finish_rewrite]
        )
        self.assertEqual([e["event_id"] for e in events], ["env-1", "env-2"])
        self.assertEqual((summary["backlog_events"], summary["new_events"]), (1, 1))
        self.assertEqual(
            (summary["session_id"], summary["source"]["kind"]), ("sess-env", "envelope")
        )
        self.assertTrue(any("incomplete" in w for w in summary["warnings"]), summary["warnings"])

    def test_tail_reads_an_envelope_that_was_incomplete_at_start(self) -> None:
        # Until the file holds a step or a complete envelope, tail does not know
        # its session: it neither takes one from the folder name nor warns that
        # the file belongs to another session than --session.
        ti = _trace_inspector()
        rows = [_raw_row(f"env-{n}", n, session_id="sess-env") for n in (1, 2)]
        doc = json.dumps({"version": 1, "rows": rows}, indent=2)
        runs = 0
        for start in ("", '{"version": 1, "rows": ['):
            for session in ([], ["--session", "sess-env"]):
                with self.subTest(start=start, session=session):
                    runs += 1
                    path = self.root / f"handmade-{runs}" / "envelope.json"
                    path.parent.mkdir()
                    path.write_text(start, encoding="utf-8")
                    argv = ["--transcript", str(path), "--count", "2", *session]
                    events, summary = self._follow(
                        argv, lambda: path.write_text(doc, encoding="utf-8")
                    )
                    self.assertEqual([e["event_id"] for e in events], ["env-1", "env-2"])
                    self.assertEqual(
                        (summary["backlog_events"], summary["new_events"]), (0, 2)
                    )
                    self.assertEqual(
                        (summary["session_id"], summary["source"]["kind"]),
                        ("sess-env", "envelope"),
                    )
                    self.assertFalse(
                        [w for w in summary["warnings"] if "belongs to session" in w]
                    )
                    path.write_text(start, encoding="utf-8")
                    sleeps: list[float] = []

                    def finish_once(seconds: float) -> None:
                        sleeps.append(seconds)
                        if len(sleeps) > 1:
                            raise AssertionError("tail kept polling after --count was reached")
                        path.write_text(doc, encoding="utf-8")

                    with mock.patch.object(ti, "_sleep", side_effect=finish_once):
                        rc, _, err = self._main(["tail", "--interval", "0.01", *argv])
                    self.assertEqual(rc, 0, err)
                    self.assertIn("No local trace events found yet", err)
                    self.assertIn("Following session sess-env (source: envelope,", err)
                    self.assertNotIn("Switched to session", err)
                    self.assertNotIn("session handmade", err)
                    self.assertNotIn("belongs to session", err)
                    self.assertIn("(0 backlog, 2 new)", err)

    def test_tail_text_announces_session_found_after_empty_start(self) -> None:
        ti = _trace_inspector()
        calls: list[float] = []

        def fake_sleep(seconds: float) -> None:
            calls.append(seconds)
            if len(calls) > 1:
                raise AssertionError("tail kept polling after --count was reached")
            self._enqueue(_session_rows("sess-late"))

        with mock.patch.object(ti, "_sleep", side_effect=fake_sleep):
            rc, out, err = self._main(["tail", "--count", "1", "--interval", "0.01"])
        self.assertEqual(rc, 0, err)
        self.assertIn("No local trace events found yet", err)
        self.assertIn("Following session sess-late", err)
        self.assertIn("(0 backlog, 1 new)", err)
        self.assertIn("USER_MESSAGE_RECEIVED", out)

    def test_tail_max_wait_is_bounded_with_fake_clock(self) -> None:
        ti = _trace_inspector()
        self._enqueue(_session_rows("sess-beta"))
        for max_wait, expected in (("3", [1.0, 1.0, 1.0]), ("2.5", [1.0, 1.0, 0.5])):
            with self.subTest(max_wait=max_wait):
                now = [100.0]
                sleeps: list[float] = []

                def fake_sleep(seconds: float) -> None:
                    sleeps.append(seconds)
                    now[0] += seconds

                with mock.patch.object(ti, "_sleep", side_effect=fake_sleep), mock.patch.object(
                    ti, "_monotonic", side_effect=lambda: now[0]
                ):
                    rc, out, err = self._main(
                        ["tail", "--json", "--max-wait", max_wait, "--interval", "1"]
                    )
                self.assertEqual(rc, 0, err)
                summary = self._tail_lines(out)[-1]
                self.assertEqual(summary["stop_reason"], "max_wait")
                self.assertEqual(sleeps, expected)
                self.assertEqual(summary["polls"], len(expected) + 1)

    def test_tail_keyboard_interrupt_exits_130(self) -> None:
        ti = _trace_inspector()
        self._enqueue(_session_rows("sess-beta"))
        with mock.patch.object(ti, "_sleep", side_effect=KeyboardInterrupt):
            rc, out, err = self._main(["tail", "--json"])
        self.assertEqual(rc, 130, err)
        summary = self._tail_lines(out)[-1]
        self.assertEqual(summary["kind"], "summary")
        self.assertEqual(summary["stop_reason"], "interrupted")

    def test_tail_broken_pipe_exits_cleanly(self) -> None:
        self._enqueue(_session_rows("sess-beta"))

        class _ClosedPipe(io.StringIO):
            def write(self, text: str) -> int:
                raise BrokenPipeError("closed")

            def fileno(self) -> int:
                raise OSError("no fd")

        err = io.StringIO()
        with mock.patch.dict(os.environ, self._env(), clear=True):
            with contextlib.redirect_stdout(_ClosedPipe()), contextlib.redirect_stderr(err):
                rc = bqaa_agy.main(["tail", "--once", "--json", *self._common()])
        self.assertEqual(rc, 0, err.getvalue())

    def test_tail_invalid_arguments(self) -> None:
        ti = _trace_inspector()
        cases = [
            ["--interval", "nan"],
            ["--interval", "inf"],
            ["--interval", "0"],
            ["--interval=-1"],
            ["--interval", "3601"],
            ["--max-wait", "nan"],
            ["--max-wait", "inf"],
            ["--max-wait=-1"],
            ["--count", "0"],
            ["--count=-2"],
            ["--limit=-1"],
            ["--once", "--count", "1"],
            ["--once", "--max-wait", "1"],
        ]
        # An argument that slipped through validation would start following;
        # fail fast instead of sleeping forever.
        never_sleep = AssertionError("tail started following despite invalid arguments")
        with mock.patch.object(ti, "_sleep", side_effect=never_sleep):
            for extra in cases:
                with self.subTest(extra=extra):
                    rc, out, err = self._main(["tail", *extra])
                    self.assertEqual(rc, 1, out + err)
                    self.assertIn("error:", err)
            rc, _, _ = self._main(["tail", "--once", "--follow"])
        self.assertEqual(rc, 2)

    # -- incremental rows ----------------------------------------------------------

    def test_row_builder_matches_a_full_rebuild(self) -> None:
        ti = _trace_inspector()
        cfg = ti._PrivacyOverride(_FixtureCfg(self.spool_dir, dry_run=True), "full")
        rng = random.Random(71)
        for trial in range(24):
            broken = trial % 3 == 2
            steps = _random_steps(rng, rng.randint(1, 40), broken=broken)
            conv = f"conv-random-{trial}"
            builder = ti._RowBuilder(cfg, conv)
            end = 0
            with self.subTest(trial=trial, broken=broken):
                while end < len(steps):
                    end = min(len(steps), end + rng.randint(1, 8))
                    expected = ti._steps_to_rows(steps[:end], cfg, conv)
                    self.assertEqual(builder.extend(steps, end), expected)
                if not broken:
                    self.assertTrue(builder._incremental)

    def test_row_builder_carries_turns_and_planner_tool_names_across_calls(self) -> None:
        ti = _trace_inspector()
        cfg = ti._PrivacyOverride(_FixtureCfg(self.spool_dir, dry_run=True), "full")
        steps = [
            _step(0, "SYSTEM_MESSAGE", content="Setup."),
            _step(1, "PLANNER_RESPONSE", content="Looking first."),
            _step(2, "RUN_COMMAND", content="ok"),
            _step(3, "USER_INPUT", content="Now fix it."),
            _step(
                4,
                "PLANNER_RESPONSE",
                content="Two tools.",
                tool_calls=[{"name": "view_file"}, {"name": "grep_search"}],
            ),
            _step(5, "GENERIC", content="file body"),
            _step(6, "GENERIC", content="matches"),
            _step(7, "USER_INPUT", content="Thanks."),
            _step(8, "GENERIC", content="other"),
        ]
        builder = ti._RowBuilder(cfg, "conv-turns")
        rows: list[dict[str, Any]] = []
        for end in (2, 6, 9):
            rows = builder.extend(steps, end)
            self.assertEqual(rows, ti._steps_to_rows(steps[:end], cfg, "conv-turns"))
        self.assertTrue(builder._incremental)
        self.assertEqual(
            [
                (
                    _col(row, "attributes")["step_index"],
                    row["invocation_id"],
                    _col(row, "attributes").get("tool_name"),
                )
                for row in rows
            ],
            [
                (1, "conv-turns:inv-1", None),
                (2, "conv-turns:inv-1", "run_command"),
                (3, "conv-turns:inv-2", None),
                (4, "conv-turns:inv-2", None),
                (5, "conv-turns:inv-2", "view_file"),
                (6, "conv-turns:inv-2", "grep_search"),
                (7, "conv-turns:inv-3", None),
                (8, "conv-turns:inv-3", "generic"),
            ],
        )

    def test_row_builder_rebuilds_after_a_step_fails_to_convert(self) -> None:
        ti = _trace_inspector()
        cfg = ti._PrivacyOverride(_FixtureCfg(self.spool_dir, dry_run=True), "full")
        unkeyable = _step(2, "USER_INPUT", content="Lost.", blob=object())
        del unkeyable["step_index"]  # Keyed by a hash of the step, which fails.
        steps = [
            _step(0, "USER_INPUT", content="Hi."),
            _step(1, "PLANNER_RESPONSE", content="Hello."),
            unkeyable,
            _step(3, "PLANNER_RESPONSE", content="Still turn one."),
            _step(4, "PLANNER_RESPONSE", content="Bad count.", input_tokens="abc"),
            _step(5, "USER_INPUT", content="Next."),
        ]
        builder = ti._RowBuilder(cfg, "conv-broken")
        rows: list[dict[str, Any]] = []
        for end in (2, 4, 6):
            rows = builder.extend(steps, end)
            self.assertEqual(rows, ti._steps_to_rows(steps[:end], cfg, "conv-broken"))
        self.assertFalse(builder._incremental)
        self.assertEqual(
            [row["invocation_id"] for row in rows],
            ["conv-broken:inv-1"] * 3 + ["conv-broken:inv-2"],
        )

    def test_row_builder_rebuilds_with_a_converter_that_cannot_carry_turns(self) -> None:
        ti = _trace_inspector()
        cfg = ti._PrivacyOverride(_FixtureCfg(self.spool_dir, dry_run=True), "full")
        steps = [
            *_transcript_steps(),
            _step(3, "USER_INPUT", content="Again."),
            _step(4, "PLANNER_RESPONSE", content="Sure."),
        ]
        real = transcript.steps_to_rows
        expected = [ti._steps_to_rows(steps[:end], cfg, "conv-legacy") for end in (2, 5)]

        def without_turn_ids(
            batch: list[dict[str, Any]], cfg: Any, conversation_id: str, writer_mode: str = ""
        ) -> list[dict[str, Any]]:
            return real(batch, cfg, conversation_id, writer_mode=writer_mode)

        def ignoring_turn_ids(
            batch: list[dict[str, Any]], cfg: Any, conversation_id: str, **kwargs: Any
        ) -> list[dict[str, Any]]:
            # Takes any keyword but uses none, so every call starts again at turn 1.
            return real(batch, cfg, conversation_id, writer_mode="import")

        def failing_on_turn_ids(
            batch: list[dict[str, Any]],
            cfg: Any,
            conversation_id: str,
            *,
            trace_id: str | None = None,
            invocation_id: str | None = None,
            parent_span_id: str | None = None,
            pending_planner_tool_names: list[str] | None = None,
            writer_mode: str = "",
        ) -> list[dict[str, Any]]:
            if trace_id is not None:
                raise RuntimeError("cannot carry a turn")
            return real(batch, cfg, conversation_id, writer_mode=writer_mode)

        for converter in (without_turn_ids, ignoring_turn_ids, failing_on_turn_ids):
            with self.subTest(converter=converter.__name__):
                with mock.patch.object(transcript, "steps_to_rows", converter):
                    builder = ti._RowBuilder(cfg, "conv-legacy")
                    got = [builder.extend(steps, end) for end in (2, 5)]
                self.assertFalse(builder._incremental)
                self.assertEqual(got, expected)

    def test_row_builder_matches_a_full_rebuild_around_echoes(self) -> None:
        """Also where a planner step only says the error of the ERROR_MESSAGE step after it."""
        ti = _trace_inspector()
        cfg = ti._PrivacyOverride(_FixtureCfg(self.spool_dir, dry_run=True), "full")
        rng = random.Random(253)
        echoes = pairs = rebuilt = 0
        for trial in range(40):
            steps = _echo_steps(rng, rng.randint(2, 30))
            conv = f"conv-echo-{trial}"
            builder = ti._RowBuilder(cfg, conv)
            end = 0
            rows: list[dict[str, Any]] = []
            with self.subTest(trial=trial):
                while end < len(steps):
                    end = min(len(steps), end + rng.randint(1, 6))
                    rows = builder.extend(steps, end)
                    self.assertEqual(rows, ti._steps_to_rows(steps[:end], cfg, conv))
            for row in rows:
                attrs = _col(row, "attributes")
                echoes += row["event_type"] == "LLM_ERROR" and attrs.get("source") == "MODEL"
                pairs += "error_of" in attrs
            rebuilt += not builder._incremental
        # The steps have echoes, and splits part some of them from their messages.
        self.assertGreater(echoes, 20)
        self.assertGreater(pairs, 20)
        self.assertGreater(rebuilt, 3)

    def test_row_builder_rebuilds_when_a_split_parts_an_echo_and_its_message(self) -> None:
        """steps_to_rows() makes the echo an error only when it converts both."""
        ti = _trace_inspector()
        cfg = ti._PrivacyOverride(_FixtureCfg(self.spool_dir, dry_run=True), "full")
        steps = [
            _step(0, "USER_INPUT", content="Hi."),
            _step(1, "PLANNER_RESPONSE", content="API Error: stream reset"),
            _step(2, "CHECKPOINT"),
            _step(3, "ERROR_MESSAGE", error="stream reset"),
            _step(4, "USER_INPUT", content="Again."),
            _step(5, "PLANNER_RESPONSE", content="Sure."),
        ]
        for missing in (False, True):
            with self.subTest(missing=missing):
                patch = mock.patch.dict(sys.modules, {"llm_errors": None}) if missing else contextlib.nullcontext()
                rows: list[dict[str, Any]] = []
                with patch:
                    builder = ti._RowBuilder(cfg, "conv-echo")
                    for end in (3, 6):
                        rows = builder.extend(steps, end)
                        self.assertEqual(rows, ti._steps_to_rows(steps[:end], cfg, "conv-echo"))
                # Without the module no step is an error, so nothing is converted again.
                self.assertEqual(builder._incremental, missing)
                by_step = {_col(row, "attributes")["step_index"]: row for row in rows}
                echo, message = by_step[1], by_step[3]
                self.assertEqual(echo["event_type"], "LLM_RESPONSE" if missing else "LLM_ERROR")
                self.assertEqual(_col(message, "attributes").get("error_of"), None if missing else echo["event_id"])

    def test_tail_converts_each_transcript_step_once(self) -> None:
        steps: list[dict[str, Any]] = []
        for turn in range(10):
            first = 4 * turn
            steps += [
                _step(first, "USER_INPUT", content=f"Request {turn}."),
                _step(
                    first + 1,
                    "PLANNER_RESPONSE",
                    content="Running it.",
                    tool_calls=[{"name": "run_command"}],
                ),
                _step(first + 2, "RUN_COMMAND", content="ok"),
                _step(first + 3, "PLANNER_RESPONSE", content=f"Done {turn}."),
            ]
        path = self._write_transcript("conv-once", steps)
        real = transcript.steps_to_rows
        converted: list[int] = []
        mark: list[int] = []

        @functools.wraps(real)
        def counting(batch: list[dict[str, Any]], *args: Any, **kwargs: Any) -> Any:
            converted.append(len(batch))
            return real(batch, *args, **kwargs)

        def append_step() -> None:
            mark.append(len(converted))
            with open(path, "ab") as fh:
                fh.write(_jsonl([_step(40, "PLANNER_RESPONSE", content="One more reply.")]))

        with mock.patch.object(transcript, "steps_to_rows", counting):
            events, summary = self._follow(
                ["--transcript", str(path), "--count", "1"], append_step
            )
        self.assertEqual((summary["backlog_events"], summary["new_events"]), (10, 1))
        self.assertEqual(events[-1]["preview"], "One more reply.")
        self.assertEqual(sum(converted[: mark[0]]), 40)
        self.assertEqual(sum(converted[mark[0]:]), 1)

    def test_reader_resets_the_baseline_when_a_transcript_is_replaced(self) -> None:
        ti = _trace_inspector()
        cfg = _FixtureCfg(self.spool_dir, dry_run=False)
        cfg.state_dir = str(self.state_dir)
        args = types.SimpleNamespace(source="state")
        for change, day in (("rotate", "2026-12-02"), ("truncate", "2026-12-04")):
            with self.subTest(change=change), mock.patch.dict(os.environ, self._env(), clear=True):
                x, y = f"sess-{change}-x", f"sess-{change}-y"
                x_path = self._write_transcript(f"conv-{change}-x", _transcript_steps())
                y_path = self._write_transcript(f"conv-{change}-y", _transcript_steps())
                self._write_state(x, str(x_path), updated_at=_epoch(f"{day}T10:00:00Z"))
                self._write_state(y, str(y_path), updated_at=_epoch(f"{day}T09:00:00Z"))
                opts = ti._view_options(args, cfg, 10)
                reader = ti._SourceReader(cfg, opts, track_baseline=True)
                self.assertEqual(reader.collect().session_id, x)
                self._write_state(y, str(y_path), updated_at=_epoch(f"{day}T11:00:00Z"))
                switched = reader.collect(preferred=x)
                self.assertEqual(switched.session_id, y)
                self.assertEqual(
                    switched.baseline, frozenset(row["event_id"] for row in switched.rows)
                )
                self.assertEqual(switched.epoch, 0)
                # Only the cursor of the session shown keeps its steps in memory.
                kept = sorted(len(cursor.steps) for cursor in reader._cursors.values())
                self.assertEqual(kept, [0, 3])
                new = _jsonl([_step(0, "USER_INPUT", content="Fresh start.")])
                if change == "rotate":
                    staged = y_path.with_name("rotated.jsonl")
                    staged.write_bytes(new)
                    os.replace(staged, y_path)
                else:
                    self.assertLess(len(new), y_path.stat().st_size)
                    y_path.write_bytes(new)  # The same file, now shorter.
                changed = reader.collect(preferred=y)
                self.assertEqual((changed.session_id, len(changed.rows)), (y, 1))
                self.assertEqual((changed.baseline, changed.epoch), (frozenset(), 1))
                # Numbered from 0 again: only the epoch tells this row from the old one.
                self.assertIn(changed.rows[0]["event_id"], switched.baseline)
                # Read again from its new start, so the next poll finds it unchanged.
                again = reader.collect(preferred=y)
                self.assertEqual((len(again.rows), again.epoch), (1, 1))

    def test_reader_counts_a_change_before_the_first_read_as_a_restart(self) -> None:
        # Changed after tail started but before tail first read it: none of its
        # rows is known to have been there, so they start a new epoch.
        ti = _trace_inspector()
        cfg = _FixtureCfg(self.spool_dir, dry_run=False)
        cfg.state_dir = str(self.state_dir)
        args = types.SimpleNamespace(source="state")
        rewritten = _transcript_steps()
        rewritten[0]["content"] = rewritten[0]["content"].replace("Fix", "Fit")
        for change, day in (("rotate", "2026-12-06"), ("rewrite", "2026-12-08")):
            with self.subTest(change=change), mock.patch.dict(os.environ, self._env(), clear=True):
                x, y = f"sess-early-{change}-x", f"sess-early-{change}-y"
                x_path = self._write_transcript(f"conv-early-{change}-x", _transcript_steps())
                y_path = self._write_transcript(f"conv-early-{change}-y", _transcript_steps())
                self._write_state(x, str(x_path), updated_at=_epoch(f"{day}T10:00:00Z"))
                self._write_state(y, str(y_path), updated_at=_epoch(f"{day}T09:00:00Z"))
                opts = ti._view_options(args, cfg, 10)
                reader = ti._SourceReader(cfg, opts, track_baseline=True)
                self.assertEqual(reader.collect().session_id, x)
                if change == "rotate":
                    staged = y_path.with_name("rotated.jsonl")
                    staged.write_bytes(_jsonl([_step(0, "USER_INPUT", content="Fresh start.")]))
                    os.replace(staged, y_path)
                else:
                    data = _jsonl(rewritten)
                    self.assertEqual(len(data), y_path.stat().st_size)
                    y_path.write_bytes(data)  # The same file and size, other bytes.
                self._write_state(
                    y, str(y_path), updated_at=_epoch(f"{day}T11:00:00Z"), note="resumed"
                )
                switched = reader.collect(preferred=x)
                self.assertEqual(switched.session_id, y)
                self.assertEqual(len(switched.rows), 1 if change == "rotate" else 3)
                self.assertEqual((switched.baseline, switched.epoch), (frozenset(), 1))

    def test_cursor_checks_large_transcripts_by_sampled_windows(self) -> None:
        ti = _trace_inspector()
        filler = "x" * (1024 * 1024)
        steps = [_step(i, "SYSTEM_MESSAGE", content=f"{i}:{filler}") for i in range(9)]
        path = self._write_transcript("conv-large", steps)
        self.assertGreater(path.stat().st_size, ti._MAX_FULL_DIGEST_BYTES)
        with mock.patch.dict(os.environ, self._env(), clear=True):
            cursor = ti._TranscriptCursor(path)
            cursor.poll()
            self.assertEqual((len(cursor.steps), cursor.epoch), (9, 0))
            with open(path, "ab") as fh:
                fh.write(_jsonl([_step(9, "SYSTEM_MESSAGE", content="small")]))
            for _ in range(2):  # Grown, then unchanged: the same file both times.
                cursor.poll()
                self.assertEqual((len(cursor.steps), cursor.epoch), (10, 0))
            # A --transcript file is read whole once, then polled.
            seeded = ti._TranscriptCursor(path)
            seeded.seed(path.read_bytes(), os.stat(path))
            seeded.poll()
            self.assertEqual((len(seeded.steps), seeded.epoch), (10, 0))
            data = bytearray(path.read_bytes())
            # Same size and inode; one byte changed near the start, then one in the middle.
            for epoch, pos in enumerate((200, len(data) // 2), 1):
                self.assertEqual(data[pos:pos + 1], b"x")
                data[pos:pos + 1] = b"y"
                path.write_bytes(bytes(data))
                for polled in (cursor, seeded):
                    polled.poll()
                    self.assertEqual((len(polled.steps), polled.epoch), (10, epoch))

    def test_reader_keeps_the_envelope_when_it_cannot_be_checked(self) -> None:
        ti = _trace_inspector()
        folder = self.root / "handmade"
        folder.mkdir()
        path = folder / "envelope.json"
        row = _raw_row("env-1", 1, session_id="sess-env")
        path.write_text(json.dumps({"version": 1, "rows": [row]}), encoding="utf-8")
        cfg = types.SimpleNamespace(privacy_mode="full")
        args = types.SimpleNamespace(transcript=str(path))
        target = os.path.normcase(os.path.abspath(str(path)))
        real_lstat = os.lstat

        def vanished(p: Any, *args: Any, **kwargs: Any) -> Any:
            if os.path.normcase(os.path.abspath(os.fspath(p))) == target:
                raise FileNotFoundError(2, "No such file or directory", str(p))
            return real_lstat(p, *args, **kwargs)

        with mock.patch.dict(os.environ, self._env(), clear=True):
            reader = ti._SourceReader(cfg, ti._view_options(args, cfg, 10), track_baseline=True)
            first = reader.collect()
            with mock.patch("os.lstat", side_effect=vanished):
                again = reader.collect(preferred=first.session_id)
        self.assertEqual([r["event_id"] for r in again.rows], ["env-1"])
        self.assertTrue(any("Could not check" in w for w in again.warnings), again.warnings)

    def test_reader_keeps_the_last_copy_when_a_reload_fails(self) -> None:
        # The file turns into a directory for one poll, so it cannot be read,
        # then comes back with more data.
        ti = _trace_inspector()
        cfg = _FixtureCfg(self.spool_dir, dry_run=False)
        data = _jsonl(_transcript_steps())
        two_steps = data.index(b"\n", data.index(b"\n") + 1) + 1
        rows = [_raw_row("env-1", 1), _raw_row("env-2", 2)]
        one_row = json.dumps({"version": 1, "rows": rows[:1]}).encode()
        two_rows = json.dumps({"version": 1, "rows": rows}).encode()
        cases = [
            ("envelope.json", one_row, two_rows, "wb", (1, 2)),
            ("cut.jsonl", data[:two_steps], data[two_steps:], "ab", (2, 3)),
            ("partial.jsonl", data[:20], data[20:], "ab", (0, 3)),
        ]
        for index, (name, start, later, mode, counts) in enumerate(cases):
            folder = self.root / f"reload-{index}"
            folder.mkdir()
            path = folder / name
            path.write_bytes(start)
            args = types.SimpleNamespace(transcript=str(path))
            with self.subTest(name=name), mock.patch.dict(
                os.environ, self._env(), clear=True
            ):
                opts = ti._view_options(args, cfg, 10)
                reader = ti._SourceReader(cfg, opts, track_baseline=True)
                first = reader.collect()
                os.replace(path, folder / "aside")
                path.mkdir()
                failed = reader.collect(preferred=first.session_id)
                os.replace(path, folder / "was-a-directory")
                os.replace(folder / "aside", path)
                with open(path, mode) as fh:
                    fh.write(later)
                back = reader.collect(preferred=first.session_id)
                self.assertEqual(len(first.rows), counts[0])
                self.assertEqual(
                    (failed.session_id, failed.rows),
                    (first.session_id, first.rows),
                )
                self.assertTrue(
                    any(
                        w.startswith("Could not read")
                        and w.endswith("showing what was read before.")
                        for w in failed.warnings
                    ),
                    failed.warnings,
                )
                self.assertEqual((len(back.rows), back.epoch), (counts[1], 0))
                self.assertFalse(
                    any(w.startswith("Could not") for w in back.warnings),
                    back.warnings,
                )

    def test_reader_keeps_the_envelope_when_it_vanishes_before_the_read(
        self,
    ) -> None:
        ti = _trace_inspector()
        folder = self.root / "vanishing"
        folder.mkdir()
        path = folder / "envelope.json"
        rows = [_raw_row("env-1", 1), _raw_row("env-2", 2)]
        path.write_text(
            json.dumps({"version": 1, "rows": rows[:1]}), encoding="utf-8"
        )
        cfg = types.SimpleNamespace(privacy_mode="full")
        args = types.SimpleNamespace(transcript=str(path))
        gone = FileNotFoundError(2, "No such file or directory", str(path))
        with mock.patch.dict(os.environ, self._env(), clear=True):
            opts = ti._view_options(args, cfg, 10)
            reader = ti._SourceReader(cfg, opts, track_baseline=True)
            first = reader.collect()
            path.write_text(
                json.dumps({"version": 1, "rows": rows}), encoding="utf-8"
            )
            # Changed, then gone between the check and the read.
            with mock.patch.object(
                ti, "_read_whole", side_effect=gone
            ) as read:
                failed = reader.collect(preferred=first.session_id)
            read.assert_called_once()
            back = reader.collect(preferred=first.session_id)
        self.assertEqual([r["event_id"] for r in first.rows], ["env-1"])
        self.assertEqual([r["event_id"] for r in failed.rows], ["env-1"])
        self.assertTrue(
            any(w.startswith("Could not read") for w in failed.warnings),
            failed.warnings,
        )
        self.assertEqual(
            [r["event_id"] for r in back.rows], ["env-1", "env-2"]
        )

    def test_tail_keeps_following_when_a_reload_fails(self) -> None:
        folder = self.root / "following"
        folder.mkdir()
        path = folder / "envelope.json"
        rows = [
            _raw_row("env-1", 1, session_id="sess-env"),
            _raw_row("env-2", 2, session_id="sess-env"),
        ]

        def write(count: int) -> None:
            doc = {"version": 1, "rows": rows[:count]}
            path.write_text(json.dumps(doc), encoding="utf-8")

        def swap_for_a_directory() -> None:
            os.replace(path, folder / "aside")
            path.mkdir()

        def put_back_with_a_new_row() -> None:
            os.replace(path, folder / "was-a-directory")
            os.replace(folder / "aside", path)
            write(2)

        write(1)
        events, summary = self._follow_all(
            ["--transcript", str(path), "--count", "1"],
            [swap_for_a_directory, put_back_with_a_new_row],
        )
        self.assertEqual([e["event_id"] for e in events], ["env-1", "env-2"])
        self.assertEqual(
            (summary["backlog_events"], summary["new_events"]), (1, 1)
        )
        warnings = summary["warnings"]
        self.assertTrue(
            any(w.startswith("Could not read") for w in warnings), warnings
        )
        self.assertFalse(
            any(w.startswith("Poll failed") for w in warnings), warnings
        )

    def test_reader_keeps_the_epoch_when_a_transcript_cannot_be_read(
        self,
    ) -> None:
        ti = _trace_inspector()
        cfg = _FixtureCfg(self.spool_dir, dry_run=False)
        cfg.state_dir = str(self.state_dir)
        args = types.SimpleNamespace(source="state")
        path = self._write_transcript("conv-blip", _transcript_steps())
        self._write_state(
            "sess-blip", str(path), updated_at=_epoch("2026-12-10T10:00:00Z")
        )
        staged = path.with_name("rotated.jsonl")
        aside = path.with_name("aside.jsonl")
        with mock.patch.dict(os.environ, self._env(), clear=True):
            opts = ti._view_options(args, cfg, 10)
            reader = ti._SourceReader(cfg, opts, track_baseline=True)
            self.assertEqual(reader.collect().epoch, 0)
            staged.write_bytes(_jsonl([_step(0, "USER_INPUT", content="Hi.")]))
            os.replace(staged, path)
            rotated = reader.collect(preferred="sess-blip")
            os.replace(path, aside)
            path.mkdir()
            failed = reader.collect(preferred="sess-blip")
            os.replace(path, path.with_name("was-a-directory"))
            os.replace(aside, path)
            back = reader.collect(preferred="sess-blip")
        self.assertEqual((len(rotated.rows), rotated.epoch), (1, 1))
        self.assertEqual(
            (failed.session_id, failed.kind, failed.rows, failed.epoch),
            ("sess-blip", "state", [], 1),
        )
        self.assertTrue(
            any(
                w.startswith("Could not read the transcript")
                for w in failed.warnings
            ),
            failed.warnings,
        )
        self.assertEqual((len(back.rows), back.epoch), (1, 1))

    def test_reader_releases_the_transcript_when_live_rows_are_shown(
        self,
    ) -> None:
        ti = _trace_inspector()
        cfg = _FixtureCfg(self.spool_dir, dry_run=False)
        cfg.state_dir = str(self.state_dir)
        args = types.SimpleNamespace(source="auto")
        path = self._write_transcript("conv-mixed", _transcript_steps())
        self._write_state(
            "sess-mixed", str(path), updated_at=_epoch("2026-12-01T09:00:00Z")
        )
        self._enqueue(_session_rows("sess-mixed"), dry_run=False)
        aside = path.with_name("aside.jsonl")
        with mock.patch.dict(os.environ, self._env(), clear=True):
            opts = ti._view_options(args, cfg, 10)
            reader = ti._SourceReader(cfg, opts, track_baseline=True)
            first = reader.collect()
            self.assertEqual(len(reader._cursors), 1)
            cursor = next(iter(reader._cursors.values()))
            held = len(cursor.steps)
            os.replace(path, aside)
            path.mkdir()
            live = reader.collect(preferred="sess-mixed")
            released = (reader._active, len(cursor.steps), cursor._released)
            os.replace(path, path.with_name("was-a-directory"))
            os.replace(aside, path)
            back = reader.collect(preferred="sess-mixed")
        self.assertEqual((first.kind, len(first.rows), held), ("state", 3, 3))
        self.assertEqual(
            (live.session_id, live.kind, len(live.rows)),
            ("sess-mixed", "spool", 3),
        )
        self.assertEqual(released, (None, 0, True))
        self.assertEqual(
            (back.kind, len(back.rows), back.epoch), ("state", 3, 0)
        )

    def test_cursor_rows_built_before_the_first_poll_keep_the_baseline(
        self,
    ) -> None:
        ti = _trace_inspector()
        cfg = _FixtureCfg(self.spool_dir, dry_run=False)
        conv = "conv-early-rows"
        path = self._write_transcript(conv, _transcript_steps())
        later = _step(3, "PLANNER_RESPONSE", content="Added later.")
        with mock.patch.dict(os.environ, self._env(), clear=True):
            baseline = ti._baseline_size(path)
            with open(path, "ab") as fh:
                fh.write(_jsonl([later]))
            cursor = ti._TranscriptCursor(path, baseline=baseline)
            self.assertEqual(cursor.rows_for(conv, cfg), [])
            self.assertIsNone(cursor.baseline_keys(conv, cfg))
            cursor.poll()
            rows = cursor.rows_for(conv, cfg)
            keys = cursor.baseline_keys(conv, cfg)
        self.assertEqual((len(rows), cursor.epoch), (4, 0))
        self.assertEqual(keys, frozenset(ti._row_key(row) for row in rows[:3]))

    def test_cursor_seeded_after_a_release_reads_only_new_bytes(self) -> None:
        ti = _trace_inspector()
        path = self._write_transcript("conv-reseed", _transcript_steps())
        with mock.patch.dict(os.environ, self._env(), clear=True):
            cursor = ti._TranscriptCursor(path)
            cursor.poll()
            cursor.release()
            cursor.seed(path.read_bytes(), os.stat(path))
            self.assertFalse(cursor._released)
            with mock.patch.object(
                cursor, "_restart", wraps=cursor._restart
            ) as restart:
                cursor.poll()
            restart.assert_not_called()
        self.assertEqual((len(cursor.steps), cursor.epoch), (3, 0))

    def test_prefix_digest_rejects_a_negative_length(self) -> None:
        ti = _trace_inspector()
        path = self.root / "digest.bin"
        path.write_bytes(b"abc")
        with self.assertRaises(ValueError):
            ti._prefix_digest(b"abc", -1)
        fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_BINARY", 0))
        try:
            with self.assertRaises(ValueError):
                ti._prefix_digest(fd, -1)
        finally:
            os.close(fd)
        self.assertEqual(
            ti._prefix_digest(b"abc", 0), hashlib.sha256(b"").hexdigest()
        )

    # -- read-only guarantee and CLI wiring ---------------------------------------

    def test_inspect_and_tail_never_write_or_touch_network(self) -> None:
        ti = _trace_inspector()
        self._seed_dry_run_sessions()
        written = self._enqueue(_session_rows("sess-live", day="2026-11-28"), dry_run=False)
        (written[0].parent / "00000000000000000001-1-deadbeef.json").write_text(
            "{broken", encoding="utf-8"
        )
        path = self._write_transcript("conv-gamma", _transcript_steps())
        self._write_state("sess-gamma", str(path), updated_at=_epoch("2026-12-02T10:00:00Z"))
        before = self._tree_snapshot()

        calls: list[str] = []

        def spy(name: str) -> Callable[..., Any]:
            def _raise(*_args: Any, **_kwargs: Any) -> Any:
                calls.append(name)
                raise AssertionError(f"{name} must not be called by inspect/tail")

            return _raise

        targets = [
            (spool, "ensure_secure_dir"),
            (spool, "enqueue_rows"),
            (spool, "write_envelope_atomic"),
            (spool, "write_drain_status"),
            (spool, "quarantine_corrupt_file"),
            (drainer, "acquire_dest_lock"),
            (drainer, "drain_destination"),
            (state, "ensure_private_dir"),
            (state, "locked_conversation_state"),
            (socket.socket, "connect"),
            (socket, "create_connection"),
            (urllib.request, "urlopen"),
            (http.client.HTTPConnection, "request"),
        ]
        now = [0.0]

        def fake_sleep(seconds: float) -> None:
            now[0] += seconds

        runs = [
            ["inspect"],
            ["inspect", "--json"],
            ["inspect", "--source", "state", "--json"],
            ["inspect", "--source", "spool", "--privacy-mode", "metadata_only"],
            ["inspect", "--source", "dry-run", "--json"],
            ["inspect", "--transcript", str(path), "--json"],
            ["tail", "--once"],
            ["tail", "--json", "--max-wait", "2", "--interval", "1"],
            ["tail", "--transcript", str(path), "--max-wait", "1", "--interval", "1"],
        ]
        with contextlib.ExitStack() as stack:
            for owner, attr in targets:
                label = f"{getattr(owner, '__name__', owner)}.{attr}"
                stack.enter_context(mock.patch.object(owner, attr, side_effect=spy(label)))
            stack.enter_context(mock.patch.object(ti, "_sleep", side_effect=fake_sleep))
            stack.enter_context(mock.patch.object(ti, "_monotonic", side_effect=lambda: now[0]))
            for argv in runs:
                with self.subTest(argv=argv):
                    rc, out, err = self._main(argv)
                    self.assertEqual(rc, 0, err)
        self.assertEqual(calls, [])
        self.assertEqual(self._tree_snapshot(), before)
        for rel in before:
            name = os.path.basename(rel)
            self.assertNotIn(name, (".drainer.lock", ".drain_status.json"))
            self.assertFalse(name.startswith("conv-") and name.endswith(".lock"), rel)

    def test_reader_without_spool_dir_never_probes_the_temp_dir(self) -> None:
        # With no spool dir configured, the reader looks where resolve_config
        # puts it by default, without calling tempfile.gettempdir().
        ti = _trace_inspector()
        plugin_data = self.root / "plugin-data"
        writer = _FixtureCfg(plugin_data / "spool", dry_run=False)
        spool.enqueue_rows(writer, _session_rows("sess-default"))
        cfg = _FixtureCfg(self.spool_dir, dry_run=False)
        cfg.spool_dir = ""
        cfg.state_dir = str(self.state_dir)
        args = types.SimpleNamespace(source="spool")
        env = self._env(
            unset=("TMPDIR", "TEMP", "TMP"), PLUGIN_DATA=str(plugin_data)
        )
        probe = AssertionError("tempfile.gettempdir() must not be called")
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(
            tempfile, "tempdir", None
        ), mock.patch.object(tempfile, "gettempdir", side_effect=probe) as gt:
            reader = ti._SourceReader(cfg, ti._view_options(args, cfg, 10))
            selection = reader.collect()
        gt.assert_not_called()
        self.assertEqual(
            (selection.session_id, selection.kind, len(selection.rows)),
            ("sess-default", "spool", 3),
        )

    def test_anchor_dirs_hold_the_windows_temp_dirs(self) -> None:
        # With TMPDIR, TEMP, and TMP unset, the default data dir on Windows
        # may sit in the local app data dir, outside the profile, or in a
        # system Temp folder. Each must be an anchor, so _dir_problem() has
        # a boundary below which every directory is checked.
        ti = _trace_inspector()
        config = ti._require("config")
        user = r"C:\Users\tester"
        local = [r"D:\Local", r"D:\Local\Temp", r"C:\Windows\Temp"]
        cases = [
            (
                "local app data outside the profile",
                {"USERPROFILE": user, "LOCALAPPDATA": r"D:\Local"},
                local,
            ),
            ("local app data alone", {"LOCALAPPDATA": r"D:\Local"}, local),
            (
                "local app data under ~",
                {"USERPROFILE": user, "LOCALAPPDATA": r"~\Local"},
                [r"C:\Users\tester\Local\Temp"],
            ),
            (
                "home drive and path",
                {"HOMEDRIVE": "D:", "HOMEPATH": r"\Profiles\tester"},
                [r"D:\Profiles\tester\AppData\Local\Temp"],
            ),
            (
                "system root",
                {"SystemRoot": r"E:\Win"},
                [r"E:\Win\Temp", r"C:\Windows\Temp"],
            ),
            ("windir", {"WINDIR": r"E:\WinDir"}, [r"E:\WinDir\Temp"]),
            ("empty env", {}, [r"C:\Windows\Temp"]),
        ]
        got = {}
        # Windows is simulated only while the anchors are collected.
        for name, env, _ in cases:
            with mock.patch.dict(
                os.environ, env, clear=True
            ), mock.patch.object(ti.os, "name", "nt"), mock.patch.object(
                ti.os, "path", ntpath
            ), mock.patch.object(tempfile, "tempdir", None):
                picked = config._system_temp_dir(os.environ)
                got[name] = (ti._anchor_dirs(), picked)
        for name, _, expected in cases:
            anchors, picked = got[name]
            with self.subTest(case=name):
                # Every dir config.py may pick is one of them, too.
                for path in [*expected, picked]:
                    self.assertIn(ntpath.normcase(path), anchors)

    def test_inspect_and_tail_never_probe_the_temp_dir_in_a_clean_process(
        self,
    ) -> None:
        # The first tempfile.gettempdir() call in a process creates and deletes
        # a file. With TMPDIR, TEMP, and TMP unset, the default data dir must
        # be found without that call: in the platform's usual temp dir.
        path = self._write_transcript("conv-clean", _transcript_steps())
        self._write_state(
            "sess-clean", str(path), updated_at=_epoch("2026-12-02T10:00:00Z")
        )
        self._enqueue(_session_rows("sess-live"), dry_run=False)
        self._enqueue(_session_rows("sess-dry"))
        control = self.root / "control"
        control.mkdir()
        elsewhere = self.root / "default-data"
        if os.name == "nt":
            system_temp = self.home / "AppData" / "Local" / "Temp"
        else:
            system_temp = Path("/tmp")
        temp = ("TMPDIR", "TEMP", "TMP")
        neither = self._env(unset=(*temp, "BQAA_SPOOL_DIR", "BQAA_STATE_DIR"))
        only_state = self._env(unset=(*temp, "BQAA_SPOOL_DIR"))
        only_spool = self._env(unset=(*temp, "BQAA_STATE_DIR"))
        transcript = ["--transcript", str(path)]
        from_state = ["--source", "state"]
        from_spool = ["--source", "spool"]
        from_dry = ["--source", "dry-run"]
        inspect = ["inspect", "--json"]
        tail = ["tail", "--once", "--json"]
        runs = [
            ([*inspect, *transcript], neither, "conv-clean"),
            (["inspect", *transcript], neither, "conv-clean"),
            ([*tail, *transcript], neither, "conv-clean"),
            ([*inspect, *from_state], only_state, "sess-clean"),
            ([*tail, *from_state], only_state, "sess-clean"),
            ([*inspect, *from_spool], only_spool, "sess-live"),
            ([*inspect, *from_dry], only_spool, "sess-dry"),
            ([*tail, *from_spool], only_spool, "sess-live"),
        ]
        jobs = [
            {"argv": [*argv, *self._common()], "env": env}
            for argv, env, _ in runs
        ]
        before = self._tree_snapshot()
        proc = subprocess.run(
            [
                sys.executable, "-B", "-E", "-S", "-c", _CLEAN_PROCESS_RUNNER,
                str(_SCRIPTS_DIR), str(control), str(elsewhere),
            ],
            input=json.dumps(jobs),
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=neither,
            cwd=str(self.workspace),
            timeout=300,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        # A fresh process: tempfile has not picked its temp dir yet.
        self.assertIsNone(report["before"])
        self.assertEqual(len(report["results"]), len(runs))
        for (argv, _, session), got in zip(runs, report["results"]):
            with self.subTest(argv=argv):
                self.assertEqual(got["writes"], [])
                self.assertEqual(got["rc"], 0, got["err"] or got["out"])
                self.assertIsNone(got["tempdir"])
                # The default data dir was derived, where the probe used to be.
                self.assertTrue(got["derived"])
                for base in got["derived"]:
                    self.assertEqual(Path(base).parent, system_temp)
                if "--json" not in argv:
                    self.assertIn(f"Session: {session}", got["out"])
                elif argv[0] == "inspect":
                    payload = json.loads(got["out"])
                    self.assertEqual(
                        (payload["session_id"], len(payload["events"])),
                        (session, 3),
                    )
                else:
                    summary = self._tail_lines(got["out"])[-1]
                    self.assertEqual(
                        (summary["session_id"], summary["backlog_events"]),
                        (session, 3),
                    )
        # The same watch sees the probe file of a first gettempdir() call.
        self.assertTrue(
            any(entry.startswith("os.open:") for entry in report["control"]),
            report["control"],
        )

        def outside_control(snap: dict[str, Any]) -> dict[str, Any]:
            return {
                key: value
                for key, value in snap.items()
                if key != "control" and not key.startswith("control" + os.sep)
            }

        self.assertEqual(
            outside_control(self._tree_snapshot()), outside_control(before)
        )

    def test_subprocess_cli_inspect_tail_and_help(self) -> None:
        self._enqueue(_session_rows("sess-beta"))
        env = self._env()
        had_pycache = (_SCRIPTS_DIR / "__pycache__").exists()

        def run(*args: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [sys.executable, "-B", str(_CLI_PATH), *args],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=env,
                cwd=str(self.workspace),
                check=False,
            )

        proc = run("inspect", "--json", *self._common())
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(len(json.loads(proc.stdout)["events"]), 3)

        proc = run("tail", "--once", "--json", *self._common())
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(self._tail_lines(proc.stdout)[-1]["stop_reason"], "once")

        help_inspect = run("inspect", "--help")
        self.assertEqual(help_inspect.returncode, 0, help_inspect.stderr)
        flags = (
            "--source", "--transcript", "--session", "--event-type", "--limit", "--privacy-mode"
        )
        for flag in flags:
            self.assertIn(flag, help_inspect.stdout)
        help_tail = run("tail", "--help")
        self.assertEqual(help_tail.returncode, 0, help_tail.stderr)
        for flag in ("--follow", "--once", "--interval", "--max-wait", "--count", "--privacy-mode"):
            self.assertIn(flag, help_tail.stdout)
        if not had_pycache:
            self.assertFalse((_SCRIPTS_DIR / "__pycache__").exists())


if __name__ == "__main__":
    unittest.main()
