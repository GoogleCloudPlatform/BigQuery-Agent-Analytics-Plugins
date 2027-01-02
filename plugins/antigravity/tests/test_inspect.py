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
import json
import ntpath
import os
import random
import socket
import stat
import subprocess
import tempfile
import time
import types
import unittest
import urllib.request
from collections.abc import Callable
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
        # The hook row of a model call is labeled too, and never hidden.
        self._enqueue([
            _live_row("hook-reply", "LLM_RESPONSE", "18:59:01.5", transcript_pending=True)
        ])
        payload = self._main_json(["inspect"])
        labeled = [e["event_id"] for e in payload["events"] if e["provisional"]]
        self.assertEqual(labeled, ["run-hook", "hook-reply"])
        self.assertEqual(payload["provisional_hidden"], 1)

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

    def test_rows_without_steps_keep_their_time_order(self) -> None:
        rows = [
            _raw_row("b", 2, timestamp="2026-12-05T00:00:02.250000Z"),
            _raw_row("a", 2, timestamp="2026-12-05T00:00:02Z"),
            _raw_row("d", 3, timestamp="2026-12-05T01:00:03+01:00"),
            _raw_row("c", 2, timestamp="2026-12-05T00:00:02.9Z"),
            # Attributes that cannot be read place no row.
            _raw_row("e", 4, attributes="{broken", invocation_id=["x"]),
            _raw_row("f", 5, attributes=json.dumps({"step_index": True})),
        ]
        self._write_dry_envelope(rows, "outbox-1-times.json")
        payload = self._main_json(["inspect"])
        self.assertEqual([e["event_id"] for e in payload["events"]], list("abcdef"))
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

    def test_inspect_reads_only_the_outer_privacy_mode_from_a_preview(self) -> None:
        previews = [
            '{"tools":[{"privacy_mode":"metadata_only"}],"privacy_mode":"full","us',
            '{"tool":{"privacy_mode":"metadata_only"},"us',
            '{"tool":{"privacy_mode":"full"},"privacy_mode":"metadata\\u005fonly","us',
        ]
        rows = [
            _raw_row(
                f"preview-{i}",
                i,
                attributes=json.dumps({"truncated": True, "preview": preview}),
            )
            for i, preview in enumerate(previews, 1)
        ]
        self._write_dry_envelope(rows, "00000000000000000011-1-abcdef05.json")
        payload = self._main_json(["inspect"])
        self.assertEqual(
            [e["privacy_mode"] for e in payload["events"]],
            ["full", "full", "metadata_only"],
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
                    switched.baseline,
                    frozenset(ti._SeenRows.tx_baseline_key(row) for row in switched.rows),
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
                self.assertIn(
                    ti._SeenRows.tx_baseline_key(changed.rows[0]),
                    switched.baseline,
                )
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
        self.assertEqual(
            keys, frozenset(ti._SeenRows.tx_baseline_key(row) for row in rows[:3])
        )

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

    def test_inspect_and_tail_redact_unknown_config_keys_both_loaders(self) -> None:
        """inspect and tail redact unknown config keys and custom config filenames under both loaders."""
        self._enqueue(_session_rows("sess-beta"))
        ws_cfg_dir = self.workspace / ".agents"
        ws_cfg_dir.mkdir(parents=True, exist_ok=True)
        ws_cfg_dir.joinpath("bqaa.json").write_text(
            json.dumps({
                "spool_dir": "/ignored/spool",
                "ws_private_secret_key": "1",
            }),
            encoding="utf-8",
        )
        self.config_path.write_text(
            json.dumps({
                "version": 1,
                "gcp_project": "misplaced-top-level",
                "secret_top_cred_xyz": "val",
                "defaults": {
                    "enabled": True,
                    "gcp_project": "demo-gcp",
                    "dataset": "agent_analytics",
                    "/Users/alice/private/prod_creds.json": "path-as-key",
                },
                "projects": {
                    str(self.workspace): {
                        "pasted_cred\nline_two_secret": "multiline-key",
                    }
                },
            }),
            encoding="utf-8",
        )
        ti = _trace_inspector()
        real_bqaa_import = bqaa_agy._import_sibling
        real_ti_import = ti._import_sibling

        for fallback in (False, True):
            with self.subTest(fallback=fallback):
                with contextlib.ExitStack() as stack:
                    if fallback:
                        stack.enter_context(
                            mock.patch.object(
                                bqaa_agy,
                                "_import_sibling",
                                side_effect=lambda name: None
                                if name == "config"
                                else real_bqaa_import(name),
                            )
                        )
                        stack.enter_context(
                            mock.patch.object(
                                ti,
                                "_import_sibling",
                                side_effect=lambda name: None
                                if name == "config"
                                else real_ti_import(name),
                            )
                        )
                    rc_ij, out_ij, err_ij = self._main(["inspect", "--json"])
                    self.assertEqual(rc_ij, 0, err_ij or out_ij)
                    rc_it, out_it, err_it = self._main(["inspect"])
                    self.assertEqual(rc_it, 0, err_it or out_it)
                    rc_tj, out_tj, err_tj = self._main(["tail", "--once", "--json"])
                    self.assertEqual(rc_tj, 0, err_tj or out_tj)
                    rc_tt, out_tt, err_tt = self._main(["tail", "--once"])
                    self.assertEqual(rc_tt, 0, err_tt or out_tt)

                inspect_warnings = json.loads(out_ij)["warnings"]
                tail_warnings = self._tail_lines(out_tj)[-1]["warnings"]
                ws_word = "forbidden" if fallback else "disallowed"
                expected_warnings = [
                    "Ignored unknown global config key: gcp_project",
                    "Ignored unknown global config key: [REDACTED] (see status)",
                    "Ignored unknown key in global:defaults: [REDACTED] (see status)",
                    "Ignored unknown key in global:project: [REDACTED] (see status)",
                    f"Ignored {ws_word} workspace-local key: spool_dir",
                    f"Ignored {ws_word} workspace-local key: [REDACTED] (see status)",
                ]
                for label, warnings in (("inspect", inspect_warnings), ("tail", tail_warnings)):
                    for expected in expected_warnings:
                        self.assertIn(expected, warnings, f"{label}: {warnings}")

                combined = "\n".join((out_ij, err_ij, out_it, err_it, out_tj, err_tj, out_tt, err_tt))
                for leaked in (
                    "secret_top_cred_xyz",
                    "prod_creds.json",
                    "pasted_cred",
                    "line_two_secret",
                    "ws_private_secret_key",
                ):
                    self.assertNotIn(leaked, combined)
                self.assertIn(
                    "warning: Ignored unknown global config key: [REDACTED] (see status)",
                    out_it,
                )
                self.assertIn(
                    "warning: Ignored unknown global config key: [REDACTED] (see status)",
                    err_tt,
                )

        # Custom config filenames in file-read warnings are also redacted under both loaders.
        secret_cfg = self.home / "pw=swordfish-custom.json"
        secret_cfg.write_text("[]", encoding="utf-8")
        self.config_path = secret_cfg
        for fallback in (False, True):
            with self.subTest(custom_file_fallback=fallback):
                with contextlib.ExitStack() as stack:
                    if fallback:
                        stack.enter_context(
                            mock.patch.object(
                                bqaa_agy,
                                "_import_sibling",
                                side_effect=lambda name: None
                                if name == "config"
                                else real_bqaa_import(name),
                            )
                        )
                        stack.enter_context(
                            mock.patch.object(
                                ti,
                                "_import_sibling",
                                side_effect=lambda name: None
                                if name == "config"
                                else real_ti_import(name),
                            )
                        )
                    rc_ij, out_ij, err_ij = self._main(["inspect", "--json"])
                    self.assertEqual(rc_ij, 0, err_ij or out_ij)
                    rc_it, out_it, err_it = self._main(["inspect"])
                    self.assertEqual(rc_it, 0, err_it or out_it)
                    rc_tj, out_tj, err_tj = self._main(["tail", "--once", "--json"])
                    self.assertEqual(rc_tj, 0, err_tj or out_tj)
                    rc_tt, out_tt, err_tt = self._main(["tail", "--once"])
                    self.assertEqual(rc_tt, 0, err_tt or out_tt)

                if not fallback:
                    for warnings in (
                        json.loads(out_ij)["warnings"],
                        self._tail_lines(out_tj)[-1]["warnings"],
                    ):
                        self.assertTrue(
                            any("config file: (custom path)" in w for w in warnings),
                            warnings,
                        )
                combined = "\n".join((out_ij, err_ij, out_it, err_it, out_tj, err_tj, out_tt, err_tt))
                self.assertNotIn("swordfish", combined.lower())

        # Standalone trace_inspector._config_warnings also redacts custom config
        # file names when config.py is unavailable.
        with mock.patch.object(
            ti,
            "_import_sibling",
            side_effect=lambda name: None if name == "config" else real_ti_import(name),
        ):
            synthetic_cfg = types.SimpleNamespace(
                config_path=str(secret_cfg),
                warnings=[f"Ignoring invalid JSON in config file: {secret_cfg.name}"],
            )
            self.assertEqual(
                ti._config_warnings(synthetic_cfg),
                ["Ignoring invalid JSON in config file: (custom path)"],
            )


class TestInspectProvisionalLeftovers(unittest.TestCase):
    """Regression tests for inspect/tail provisional replacement and reused step ordering."""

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

    def _env(self) -> dict[str, str]:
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
        return env

    def _main(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        common = ["--workspace", str(self.workspace), "--config", str(self.config_path)]
        with mock.patch.dict(os.environ, self._env(), clear=True):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = bqaa_agy.main([*argv, *common])
        return rc, out.getvalue(), err.getvalue()

    def _main_json(self, argv: list[str]) -> dict[str, Any]:
        rc, out, err = self._main([*argv, "--json"])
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

    def _write_dry_envelope(self, rows: list[dict[str, Any]], name: str) -> Path:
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
        ti = _trace_inspector()
        calls: list[float] = []

        def fake_sleep(seconds: float) -> None:
            calls.append(seconds)
            if len(calls) > 1:
                raise AssertionError("tail kept polling after the expected events")
            on_first_sleep()

        with mock.patch.object(ti, "_sleep", side_effect=fake_sleep):
            rc, out, err = self._main(["tail", "--json", "--interval", "0.01", *argv])
        self.assertEqual(rc, 0, err)
        lines = [json.loads(line) for line in out.splitlines() if line.strip()]
        self.assertEqual(lines[-1]["kind"], "summary")
        return [line for line in lines if line["kind"] == "event"], lines[-1]

    def test_hook_fallback_llm_response_stays_before_subsequent_tool_steps(self) -> None:
        rows_hooked = [
            _live_row("begin", "INVOCATION_STARTING", "21:39:10.500000", initial_num_steps=1),
            _live_row(
                "hook-llm",
                "LLM_RESPONSE",
                "21:39:14.031797",
                step_index=1,
                source="hook",
                transcript_pending=True,
            ),
            _live_row(
                "tool-start",
                "TOOL_STARTING",
                "21:39:14.250668",
                step_index=2,
                tool_name="run_command",
                tool_call_id="tc-1",
            ),
            _live_row(
                "tool-end",
                "TOOL_COMPLETED",
                "21:39:11",
                step_index=2,
                tool_name="run_command",
                tool_call_id="tc-1",
                exit_code=2,
            ),
        ]
        self._write_dry_envelope(rows_hooked, "outbox-1-hook-llm.json")
        payload = self._main_json(["inspect"])
        self.assertEqual(
            [e["event_id"] for e in payload["events"]],
            ["begin", "hook-llm", "tool-start", "tool-end"],
        )
        self.assertEqual(payload["provisional_hidden"], 0)

        rows_unhooked = [
            _live_row("begin", "INVOCATION_STARTING", "21:39:10.500000", initial_num_steps=1),
            _live_row(
                "hook-llm",
                "LLM_RESPONSE",
                "21:39:14.031797",
                step_index=1,
                source="hook",
                transcript_pending=True,
            ),
            _live_row(
                "unhooked-end",
                "TOOL_COMPLETED",
                "21:39:11",
                step_index=2,
                tool_name="run_command",
                exit_code=2,
            ),
            _live_row(
                "denied-end",
                "TOOL_COMPLETED",
                "21:39:14",
                step_index=3,
                denied=True,
                exit_code=1,
            ),
        ]
        self._write_dry_envelope(rows_unhooked, "outbox-1-hook-llm.json")
        payload_unhooked = self._main_json(["inspect"])
        self.assertEqual(
            [e["event_id"] for e in payload_unhooked["events"]],
            ["begin", "hook-llm", "unhooked-end", "denied-end"],
        )
        self.assertEqual(payload_unhooked["provisional_hidden"], 0)

    def test_reused_step_across_turns_keeps_unreplaced_provisional_error_visible(
        self,
    ) -> None:
        rows = [
            _live_row("begin1", "INVOCATION_STARTING", "18:58:52.100000", inv="inv-1", initial_num_steps=1),
            _live_row("start1", "TOOL_STARTING", "18:58:53.200000", inv="inv-1", step_index=2, tool_name="run_command", tool_call_id="tc-1"),
            _live_row("prov1", "TOOL_COMPLETED", "18:58:53.800000", inv="inv-1", step_index=2, tool_name="run_command", tool_call_id="tc-1", transcript_pending=True),
            _live_row("end1-tx", "TOOL_COMPLETED", "18:58:53", inv="inv-1", step_index=2, tool_name="run_command", tool_call_id="tc-1", exit_code=0),
            _live_row("done1", "INVOCATION_COMPLETED", "18:58:55.000000", inv="inv-1"),
            # Late Turn 1 step flushed alongside restarted Turn 2 (initial_num_steps=0).
            _live_row("late1-llm", "LLM_RESPONSE", "18:58:54", inv="inv-1", step_index=3),
            _live_row("begin2", "INVOCATION_STARTING", "18:59:10.100000", inv="inv-2", initial_num_steps=0),
            _live_row("start2", "TOOL_STARTING", "18:59:10.500000", inv="inv-2", step_index=2, tool_name="run_command", tool_call_id="tc-2"),
            _live_row("prov2-err", "TOOL_COMPLETED", "18:59:11.200000", inv="inv-2", step_index=2, tool_name="run_command", tool_call_id="tc-2", exit_code=2, transcript_pending=True),
            _live_row("done2", "INVOCATION_COMPLETED", "18:59:12.000000", inv="inv-2"),
        ]
        self._write_dry_envelope(rows, "outbox-1-reused-step.json")
        payload = self._main_json(["inspect"])
        self.assertEqual(
            [e["event_id"] for e in payload["events"]],
            ["begin1", "start1", "end1-tx", "late1-llm", "done1", "begin2", "start2", "prov2-err", "done2"],
        )
        self.assertEqual(payload["provisional_hidden"], 1)
        prov2 = next(e for e in payload["events"] if e["event_id"] == "prov2-err")
        self.assertEqual((prov2["status"], prov2["exit_code"], prov2["provisional"]), ("ERROR", 2, True))

    def test_imported_older_step_and_drained_prior_turn_never_hide_or_reorder_provisional(
        self,
    ) -> None:
        # (a) Drained Turn 1 + older imported row must neither hide Turn 2's
        # provisional row (ERROR or OK) nor move inside Turn 2.
        for prov_code in (2, None):
            with self.subTest(prov_code=prov_code):
                extra = {"exit_code": prov_code} if prov_code is not None else {}
                rows = [
                    _live_row("begin2", "INVOCATION_STARTING", "11:00:00.100000", inv="inv-2", initial_num_steps=1),
                    _live_row("start2", "TOOL_STARTING", "11:00:00.500000", inv="inv-2", step_index=2, tool_name="run_command", tool_call_id="tc-2"),
                    _live_row("prov2", "TOOL_COMPLETED", "11:00:01.200000", inv="inv-2", step_index=2, tool_name="run_command", tool_call_id="tc-2", transcript_pending=True, **extra),
                    _live_row("end2", "INVOCATION_COMPLETED", "11:00:02.000000", inv="inv-2"),
                    _live_row("old-import", "TOOL_COMPLETED", "10:00:00", inv="inv-import-1", step_index=2, tool_name="run_command", exit_code=0),
                ]
                self._write_dry_envelope(rows, "outbox-1-drained.json")
                payload = self._main_json(["inspect"])
                self.assertEqual(
                    [e["event_id"] for e in payload["events"]],
                    ["old-import", "begin2", "start2", "prov2", "end2"],
                )
                self.assertEqual(payload["provisional_hidden"], 0)

        # (b) Interrupted Turn 1 (only INVOCATION_STARTING) still advances last_hook_at
        # so Turn 1's older step does not move into Turn 2; and a same-second older OK
        # imported step stays before a fast-failing provisional ERROR.
        rows_b = [
            _live_row("begin1", "INVOCATION_STARTING", "00:00:00.500000", inv="inv-1", initial_num_steps=0),
            _live_row("t1-tool", "TOOL_COMPLETED", "00:00:02", inv="inv-import-1", step_index=3, tool_name="run_command", exit_code=0),
            _live_row("begin2", "INVOCATION_STARTING", "00:00:20.100000", inv="inv-2", initial_num_steps=0),
            _live_row("samesec-ok-import", "TOOL_COMPLETED", "00:00:22", inv="inv-import-2", step_index=3, tool_name="run_command", exit_code=0),
            _live_row("start2", "TOOL_STARTING", "00:00:22.200000", inv="inv-2", step_index=3, tool_name="run_command", tool_call_id="tc-fail"),
            _live_row("prov2-fail", "TOOL_COMPLETED", "00:00:22.800000", inv="inv-2", step_index=3, tool_name="run_command", tool_call_id="tc-fail", exit_code=2, transcript_pending=True),
        ]
        self._write_dry_envelope(rows_b, "outbox-1-drained.json")
        payload_b = self._main_json(["inspect"])
        self.assertEqual(
            [e["event_id"] for e in payload_b["events"]],
            ["begin1", "t1-tool", "begin2", "samesec-ok-import", "start2", "prov2-fail"],
        )
        latest_tool = self._main_json(["inspect", "--event-type", "TOOL_COMPLETED", "--limit", "1"])["events"]
        self.assertEqual(len(latest_tool), 1)
        self.assertEqual((latest_tool[0]["event_id"], latest_tool[0]["status"]), ("prov2-fail", "ERROR"))

    def test_denied_step_and_out_of_order_tool_starting_preserve_provisional_matching(
        self,
    ) -> None:
        rows = [
            _live_row("begin1", "INVOCATION_STARTING", "00:00:09.100000", inv="inv-1", initial_num_steps=1),
            # Out-of-order provisional completion arriving before its TOOL_STARTING.
            _live_row("prov1", "TOOL_COMPLETED", "00:00:10.400000", inv="inv-1", step_index=2, tool_name="run_command", exit_code=2, transcript_pending=True),
            _live_row("start1-late", "TOOL_STARTING", "00:00:10.100000", inv="inv-1", step_index=2, tool_name="run_command"),
            _live_row("end1", "INVOCATION_COMPLETED", "00:00:10.500000", inv="inv-1"),
            _live_row("begin2", "INVOCATION_STARTING", "00:00:10.600000", inv="inv-2", initial_num_steps=1),
            # Denied step at step_index=2 must never hide Turn 1's provisional row.
            _live_row("denied2", "TOOL_COMPLETED", "00:00:10", inv="inv-2", step_index=2, denied=True, exit_code=1),
            # Second call at step_index=2 in Turn 2 remains distinct after start1-late closed Call 1.
            _live_row("start2", "TOOL_STARTING", "00:00:11.100000", inv="inv-2", step_index=2, tool_name="run_command", tool_call_id="tc-2"),
            _live_row("prov2", "TOOL_COMPLETED", "00:00:11.400000", inv="inv-2", step_index=2, tool_name="run_command", tool_call_id="tc-2", transcript_pending=True),
        ]
        self._write_dry_envelope(rows, "outbox-1-denied-ooo.json")
        payload = self._main_json(["inspect"])
        self.assertEqual(
            [e["event_id"] for e in payload["events"]],
            ["begin1", "start1-late", "prov1", "end1", "begin2", "denied2", "start2", "prov2"],
        )
        self.assertEqual(payload["provisional_hidden"], 0)

        # Once Call 1's authoritative transcript row arrives, ONLY prov1 is hidden.
        rows.append(
            _live_row("tx1", "TOOL_COMPLETED", "00:00:10", inv="inv-1", step_index=2, tool_name="run_command", exit_code=2)
        )
        self._write_dry_envelope(rows, "outbox-1-denied-ooo.json")
        payload_after = self._main_json(["inspect"])
        self.assertEqual(
            [e["event_id"] for e in payload_after["events"]],
            ["begin1", "start1-late", "tx1", "end1", "begin2", "denied2", "start2", "prov2"],
        )
        self.assertEqual(payload_after["provisional_hidden"], 1)

        # Once Call 2's ID-less transcript row also arrives in the same second, it
        # matches Call 2 (not already-matched Call 1), hiding prov2 as well.
        rows_both = [
            _live_row("begin1", "INVOCATION_STARTING", "00:00:10.050000", inv="inv-1", initial_num_steps=1),
            _live_row("start1", "TOOL_STARTING", "00:00:10.150000", inv="inv-1", step_index=2, tool_name="run_command"),
            _live_row("prov1-ok", "TOOL_COMPLETED", "00:00:10.300000", inv="inv-1", step_index=2, tool_name="run_command", exit_code=0, transcript_pending=True),
            _live_row("tx1-ok", "TOOL_COMPLETED", "00:00:10", inv="", step_index=2, tool_name="run_command", exit_code=0),
            _live_row("begin2", "INVOCATION_STARTING", "00:00:10.500000", inv="inv-2", initial_num_steps=1),
            _live_row("start2", "TOOL_STARTING", "00:00:10.650000", inv="inv-2", step_index=2, tool_name="run_command"),
            _live_row("prov2-ok", "TOOL_COMPLETED", "00:00:10.800000", inv="inv-2", step_index=2, tool_name="run_command", exit_code=0, transcript_pending=True),
            _live_row("tx2-ok", "TOOL_COMPLETED", "00:00:10", inv="", step_index=2, tool_name="run_command", exit_code=0),
        ]
        self._write_dry_envelope(rows_both, "outbox-1-denied-ooo.json")
        payload_both = self._main_json(["inspect"])
        self.assertEqual(
            [e["event_id"] for e in payload_both["events"]],
            ["begin1", "start1", "tx1-ok", "begin2", "start2", "tx2-ok"],
        )
        self.assertEqual(payload_both["provisional_hidden"], 2)

    def test_tail_reports_reused_step_failure_across_state_spool_and_envelope(
        self,
    ) -> None:
        # (a) state -> spool live transition: Turn 1's step 2 (seen in state backlog)
        # is not re-emitted when spooled, while Turn 2's reused step 2 ERROR (sharing
        # the deterministic event_id for step 2 on a newer invocation) IS emitted.
        conv = "sess-tail-reused"
        tx = self._write_transcript(
            conv,
            [
                {"step_index": 0, "type": "USER_INPUT", "created_at": "2026-12-29T18:00:00Z", "content": "hi"},
                {"step_index": 2, "type": "RUN_COMMAND", "created_at": "2026-12-29T18:00:01Z", "exit_code": 0, "status": "DONE", "content": "ok"},
            ],
        )
        self._write_state(conv, str(tx), updated_at=_epoch("2026-12-29T18:00:02Z"))
        reused_tx_id = schema.deterministic_event_id(conv, "TOOL_COMPLETED", 2, "tool")
        reused_prov_id = schema.deterministic_event_id(conv, "TOOL_COMPLETED", 2, "hook_fallback")

        def go_live_to_spool() -> None:
            self._write_state(
                conv,
                "",
                updated_at=_epoch("2026-12-29T18:01:02Z"),
                dry_run=False,
                privacy_mode="metadata_only",
                transcript_path_hash="ab" * 32,
            )
            self._enqueue(
                [
                    schema.make_row(
                        event_type="TOOL_COMPLETED",
                        session_id=conv,
                        invocation_id=f"{conv}:inv-1",
                        trace_id=_TRACE,
                        span_id="1111111111111111",
                        content={"tool": "run_command", "result": "ok", "exit_code": 0},
                        attributes={"tool_name": "run_command", "step_index": 2, "exit_code": 0},
                        status="OK",
                        event_id=reused_tx_id,
                        timestamp="2026-12-29T18:00:01.000000Z",
                    ),
                    schema.make_row(
                        event_type="TOOL_COMPLETED",
                        session_id=conv,
                        invocation_id=f"{conv}:inv-2",
                        trace_id=_OLD_TRACE,
                        span_id="2222222222222222",
                        content={"tool": "run_command", "result": "fail", "exit_code": 2},
                        attributes={
                            "tool_name": "run_command",
                            "step_index": 2,
                            "exit_code": 2,
                        },
                        status="ERROR",
                        error_message="Command exited with code 2",
                        event_id=reused_tx_id,
                        timestamp="2026-12-29T18:01:01.500000Z",
                    ),
                ],
                dry_run=False,
            )

        events, summary = self._follow(["--count", "1", "--limit", "0"], go_live_to_spool)
        self.assertEqual(summary["new_events"], 1)
        self.assertEqual(len(events), 1)
        self.assertEqual(
            (events[0]["event_id"], events[0]["invocation_id"], events[0]["status"], events[0]["exit_code"]),
            (reused_tx_id, f"{conv}:inv-2", "ERROR", 2),
        )

        # (b) Direct --transcript <envelope.json> also keys seen-row tokens by
        # invocation_id when step_index=2 reuses the same deterministic event_id.
        env_file = self._write_dry_envelope(
            [_live_row(reused_prov_id, "TOOL_COMPLETED", "18:00:01.200000", inv="inv-1", step_index=2, tool_name="run_command", exit_code=0, transcript_pending=True)],
            "outbox-1-env-tail.json",
        )

        def append_turn2_to_envelope() -> None:
            doc = json.loads(env_file.read_text(encoding="utf-8"))
            doc["rows"].append(
                _live_row(
                    reused_prov_id,
                    "TOOL_COMPLETED",
                    "18:01:02.400000",
                    inv="inv-2",
                    step_index=2,
                    tool_name="run_command",
                    exit_code=2,
                    transcript_pending=True,
                )
            )
            env_file.write_text(json.dumps(doc), encoding="utf-8")

        env_events, env_summary = self._follow(
            ["--transcript", str(env_file), "--count", "1", "--limit", "0"],
            append_turn2_to_envelope,
        )
        self.assertEqual(env_summary["new_events"], 1)
        self.assertEqual(
            (env_events[0]["event_id"], env_events[0]["invocation_id"], env_events[0]["status"], env_events[0]["exit_code"]),
            (reused_prov_id, "inv-2", "ERROR", 2),
        )

        # (c) Even if Turn 1's spooled row already drained before tail switched
        # from state to spool, Turn 2's reused-step ERROR is still emitted.
        conv_drained = "sess-tail-drained"
        tx_d = self._write_transcript(
            conv_drained,
            [
                {"step_index": 0, "type": "USER_INPUT", "created_at": "2026-12-29T18:05:00Z", "content": "hi"},
                {"step_index": 2, "type": "RUN_COMMAND", "created_at": "2026-12-29T18:05:01Z", "exit_code": 0, "status": "DONE", "content": "ok"},
            ],
        )
        self._write_state(conv_drained, str(tx_d), updated_at=_epoch("2026-12-29T18:05:02Z"))
        drained_tx_id = schema.deterministic_event_id(conv_drained, "TOOL_COMPLETED", 2, "tool")

        def go_live_only_turn2_remaining() -> None:
            self._write_state(
                conv_drained,
                "",
                updated_at=_epoch("2026-12-29T18:06:02Z"),
                dry_run=False,
                privacy_mode="metadata_only",
                transcript_path_hash="cd" * 32,
            )
            self._enqueue(
                [
                    schema.make_row(
                        event_type="TOOL_COMPLETED",
                        session_id=conv_drained,
                        invocation_id=f"{conv_drained}:inv-2",
                        trace_id=_OLD_TRACE,
                        span_id="3333333333333333",
                        content={"tool": "run_command", "result": "fail", "exit_code": 2},
                        attributes={"tool_name": "run_command", "step_index": 2, "exit_code": 2},
                        status="ERROR",
                        error_message="Command exited with code 2",
                        event_id=drained_tx_id,
                        timestamp="2026-12-29T18:06:01.500000Z",
                    ),
                ],
                dry_run=False,
            )

        d_events, d_summary = self._follow(
            ["--session", conv_drained, "--count", "1", "--limit", "0"],
            go_live_only_turn2_remaining,
        )
        self.assertEqual(d_summary["new_events"], 1)
        self.assertEqual(
            (d_events[0]["event_id"], d_events[0]["status"], d_events[0]["exit_code"]),
            (drained_tx_id, "ERROR", 2),
        )

        # (d) Multi-session spool switch: background session already known at Poll 1
        # keeps Turn 1's spooled row in baseline while emitting Turn 2's reused-step ERROR.
        front_sid = "sess-tail-front"
        bg_sid = "sess-tail-bg"
        bg_reused_id = schema.deterministic_event_id(bg_sid, "TOOL_COMPLETED", 2, "hook_fallback")
        front_env = self._write_dry_envelope(
            [{**_live_row("front-1", "TOOL_COMPLETED", "18:10:05.000000", inv="inv-1", step_index=1, tool_name="run_command", exit_code=0), "session_id": front_sid}],
            "outbox-2-front.json",
        )
        bg_env = self._write_dry_envelope(
            [{**_live_row(bg_reused_id, "TOOL_COMPLETED", "18:10:01.000000", inv="inv-1", step_index=2, tool_name="run_command", exit_code=0, transcript_pending=True), "session_id": bg_sid}],
            "outbox-3-bg.json",
        )

        def switch_to_bg_turn2() -> None:
            doc = json.loads(bg_env.read_text(encoding="utf-8"))
            doc["rows"].append(
                {
                    **_live_row(
                        bg_reused_id,
                        "TOOL_COMPLETED",
                        "18:11:02.000000",
                        inv="inv-2",
                        step_index=2,
                        tool_name="run_command",
                        exit_code=2,
                        transcript_pending=True,
                    ),
                    "session_id": bg_sid,
                }
            )
            bg_env.write_text(json.dumps(doc), encoding="utf-8")

        _ = front_env
        sw_events, sw_summary = self._follow(
            ["--source", "dry-run", "--count", "1", "--limit", "0"],
            switch_to_bg_turn2,
        )
        self.assertEqual(sw_summary["new_events"], 1)
        self.assertEqual(
            (sw_events[0]["session_id"], sw_events[0]["event_id"], sw_events[0]["status"], sw_events[0]["exit_code"]),
            (bg_sid, bg_reused_id, "ERROR", 2),
        )

    def test_deterministic_span_collision_never_hides_cross_turn_provisional_or_inverts_order(
        self,
    ) -> None:
        shared_span = schema.deterministic_span("agy:sess-live:tool:step:2", chars=16)
        for case, t1_ts, t1_inv, t1_tool, t1_extra, t2_extra in (
            ("cross_tool_collision", "22:13:30", "inv-1", "read_file", {}, {}),
            ("same_error_collision", "22:13:30", "inv-1", "run_command", {"exit_code": 2}, {"exit_code": 2}),
            ("same_second_cross_turn_collision", "22:13:40", "inv-1", "run_command", {"exit_code": 2}, {"exit_code": 2}),
            ("same_second_unattributed_tool_mismatch", "22:13:40", "", "read_file", {}, {}),
        ):
            with self.subTest(case=case):
                rows = [
                    {
                        **_live_row(
                            "t1-end",
                            "TOOL_COMPLETED",
                            t1_ts,
                            inv=t1_inv,
                            step_index=2,
                            tool_name=t1_tool,
                            **t1_extra,
                        ),
                        "span_id": shared_span,
                    },
                    _live_row(
                        "begin2",
                        "INVOCATION_STARTING",
                        "22:13:40.200000",
                        inv="inv-2",
                        initial_num_steps=1,
                    ),
                    {
                        **_live_row(
                            "start2",
                            "TOOL_STARTING",
                            "22:13:40.400000",
                            inv="inv-2",
                            step_index=2,
                            tool_name="run_command",
                        ),
                        "span_id": shared_span,
                    },
                    {
                        **_live_row(
                            "prov2",
                            "TOOL_COMPLETED",
                            "22:13:40.500000",
                            inv="inv-2",
                            step_index=2,
                            tool_name="run_command",
                            transcript_pending=True,
                            **t2_extra,
                        ),
                        "span_id": shared_span,
                    },
                ]
                self._write_dry_envelope(rows, "outbox-1-span-collide.json")
                payload = self._main_json(["inspect"])
                self.assertEqual(payload["provisional_hidden"], 0)
                self.assertEqual(
                    [e["event_id"] for e in payload["events"]],
                    ["t1-end", "begin2", "start2", "prov2"],
                )

    def test_older_imported_same_inv_and_out_of_order_tools_preserve_causal_timeline(
        self,
    ) -> None:
        # (a) An older imported step sharing inv="inv-2" must not be dragged
        # after live Turn 2 INVOCATION_STARTING.
        with self.subTest(case="older_imported_same_inv"):
            rows_p4 = [
                _live_row("begin1", "INVOCATION_STARTING", "22:13:20.100000", inv="inv-1", initial_num_steps=0),
                _live_row("done1", "INVOCATION_COMPLETED", "22:13:25.000000", inv="inv-1"),
                _live_row("old-imp", "TOOL_COMPLETED", "22:13:29", inv="inv-2", step_index=2, tool_name="read_file"),
                _live_row("begin2", "INVOCATION_STARTING", "22:13:40.500000", inv="inv-2", initial_num_steps=1),
                _live_row("hook-llm2", "LLM_RESPONSE", "22:13:41.200000", inv="inv-2", step_index=1, source="hook", transcript_pending=True),
            ]
            self._write_dry_envelope(rows_p4, "outbox-1-order.json")
            payload_p4 = self._main_json(["inspect"])
            self.assertEqual(
                [e["event_id"] for e in payload_p4["events"]],
                ["begin1", "done1", "old-imp", "begin2", "hook-llm2"],
            )

        # (b) An out-of-order higher-step tool (step=5) must not erase
        # earlier tool (step=2) floor for LLM_RESPONSE(step=3).
        with self.subTest(case="out_of_order_higher_step_tool"):
            rows_p7 = [
                _live_row("begin", "INVOCATION_STARTING", "00:00:10.100000", inv="inv-1", initial_num_steps=1),
                _live_row("start2", "TOOL_STARTING", "00:00:12.000000", inv="inv-1", step_index=2, tool_name="run_command", tool_call_id="tc-2"),
                _live_row("prov2", "TOOL_COMPLETED", "00:00:12.500000", inv="inv-1", step_index=2, tool_name="run_command", tool_call_id="tc-2", transcript_pending=True),
                _live_row("tx2", "TOOL_COMPLETED", "00:00:10", inv="inv-1", step_index=2, tool_name="run_command", tool_call_id="tc-2", exit_code=0),
                _live_row("start5", "TOOL_STARTING", "00:00:12.100000", inv="inv-1", step_index=5, tool_name="run_command", tool_call_id="tc-5"),
                _live_row("prov5", "TOOL_COMPLETED", "00:00:12.600000", inv="inv-1", step_index=5, tool_name="run_command", tool_call_id="tc-5", transcript_pending=True),
                _live_row("tx5", "TOOL_COMPLETED", "00:00:10", inv="inv-1", step_index=5, tool_name="run_command", tool_call_id="tc-5", exit_code=0),
                _live_row("llm3", "LLM_RESPONSE", "00:00:11", inv="inv-1", step_index=3),
            ]
            self._write_dry_envelope(rows_p7, "outbox-1-order.json")
            payload_p7 = self._main_json(["inspect"])
            ids_p7 = [e["event_id"] for e in payload_p7["events"]]
            self.assertLess(ids_p7.index("tx2"), ids_p7.index("llm3"))

        # (c) An unreplaced provisional tool constrains subsequent
        # same-invocation LLM_RESPONSE under whole-second created_at skew.
        with self.subTest(case="unreplaced_provisional_whole_second_skew"):
            rows_pc = [
                _live_row("begin", "INVOCATION_STARTING", "21:39:10.100000", inv="inv-2", initial_num_steps=1),
                _live_row("start", "TOOL_STARTING", "21:39:15.200000", inv="inv-2", step_index=2, tool_name="run_command", tool_call_id="tc-c"),
                _live_row("prov", "TOOL_COMPLETED", "21:39:15.800000", inv="inv-2", step_index=2, tool_name="run_command", tool_call_id="tc-c", exit_code=2, transcript_pending=True),
                _live_row("llm3", "LLM_RESPONSE", "21:39:14", inv="inv-2", step_index=3),
            ]
            self._write_dry_envelope(rows_pc, "outbox-1-order.json")
            payload_pc = self._main_json(["inspect"])
            self.assertEqual(
                [e["event_id"] for e in payload_pc["events"]],
                ["begin", "start", "prov", "llm3"],
            )

    def test_seen_rows_epoch_zero_spool_to_state_does_not_suppress_new_turn_reused_step(
        self,
    ) -> None:
        ti = _trace_inspector()
        seen = ti._SeenRows()
        rk = schema.deterministic_event_id("sess-p12", "TOOL_COMPLETED", 2, "tool")
        seen.mark(
            "sess-p12",
            spooled=True,
            epoch=0,
            sig=("sess-p12:inv-1", "span-1", "tc-1", "OK", None),
            rk=rk,
        )
        # Same turn / non-conflicting state-or-transcript fallback stays suppressed.
        self.assertTrue(
            seen.check_or_mark(
                "sess-p12",
                spooled=False,
                epoch=0,
                sig=("sess-p12:inv-1", "", "", "OK", None),
                rk=rk,
            )
        )
        # New Turn 2 reused step at epoch 0 must NOT be suppressed.
        seen2 = ti._SeenRows()
        seen2.mark(
            "sess-p12",
            spooled=True,
            epoch=0,
            sig=("sess-p12:inv-1", "span-1", "tc-1", "OK", None),
            rk=rk,
        )
        self.assertFalse(
            seen2.check_or_mark(
                "sess-p12",
                spooled=False,
                epoch=0,
                sig=("sess-p12:inv-2", "span-2", "tc-2", "OK", None),
                rk=rk,
            )
        )

    def test_timeline_scales_sublinearly_per_row_on_two_thousand_reused_steps(self) -> None:
        ti = _trace_inspector()

        def build_reused(turns: int) -> list[tuple[tuple[float, str, int], dict[str, Any]]]:
            out: list[tuple[tuple[float, str, int], dict[str, Any]]] = []
            seq = 0
            for turn in range(turns):
                inv = f"inv-{turn}"
                base = 1_700_000_000.0 + turn * 10.0
                turn_specs = [
                    (0.1, f"b-{turn}", "INVOCATION_STARTING", {"initial_num_steps": 0}),
                    (1.2, f"s-{turn}", "TOOL_STARTING", {"step_index": 2, "tool_name": "run_command", "tool_call_id": f"tc-{turn}"}),
                    (1.8, f"p-{turn}", "TOOL_COMPLETED", {"step_index": 2, "tool_name": "run_command", "tool_call_id": f"tc-{turn}", "exit_code": 2, "transcript_pending": True}),
                ]
                if turn < turns - 1:
                    turn_specs.append(
                        (1.0, f"t-{turn}", "TOOL_COMPLETED", {"step_index": 2, "tool_name": "run_command", "tool_call_id": f"tc-{turn}", "exit_code": 2})
                    )
                for offset, eid, etype, extra in turn_specs:
                    row = schema.make_row(
                        event_type=etype,
                        session_id="sess-scale",
                        invocation_id=inv,
                        trace_id=_TRACE,
                        span_id=f"{turn:016x}",
                        content={"tool": "run_command"},
                        attributes=extra,
                        status="ERROR" if extra.get("exit_code") else "OK",
                        event_id=eid,
                        timestamp="2026-12-29T00:00:00Z",
                    )
                    out.append(((base + offset, "env.json", seq), row))
                    seq += 1
            return out

        items_2000 = build_reused(2000)
        t0 = time.perf_counter()
        ordered = ti._timeline(items_2000)
        elapsed_2000 = time.perf_counter() - t0
        self.assertEqual(len(ordered), 2000 * 3)
        self.assertEqual(ordered[-1]["event_id"], "p-1999")
        self.assertLess(
            elapsed_2000,
            3.0,
            f"_timeline({len(items_2000)} reused-step rows) took {elapsed_2000:.3f}s",
        )
        self.assertEqual(
            [r["event_id"] for r in ordered[:6]],
            ["b-0", "s-0", "t-0", "b-1", "s-1", "t-1"],
        )

        # Also exercise same-invocation 2,000-step hook_llm + unreplaced provisional
        # causal floor scaling under whole-second created_at skew.
        same_inv_items: list[tuple[tuple[float, str, int], dict[str, Any]]] = []
        base_inv = 1_700_100_000.0
        same_inv_items.append((
            (base_inv + 0.05, "env.json", 0),
            schema.make_row(
                event_type="INVOCATION_STARTING",
                session_id="sess-same-inv",
                invocation_id="inv-big",
                trace_id=_TRACE,
                span_id=f"{1:016x}",
                content={},
                attributes={"initial_num_steps": 1},
                status="OK",
                event_id="b-big",
                timestamp="2026-12-29T00:00:00Z",
            ),
        ))
        for k in range(1, 501):
            s_llm = k * 4 - 3
            s_unrep = k * 4 - 2
            s_tx_llm = k * 4 - 1
            s_tx_tool = k * 4
            t_wall = base_inv + k * 2.0
            same_inv_items.extend([
                (
                    (t_wall + 0.1, "env.json", s_llm),
                    schema.make_row(
                        event_type="LLM_RESPONSE",
                        session_id="sess-same-inv",
                        invocation_id="inv-big",
                        trace_id=_TRACE,
                        span_id=f"{s_llm + 10:016x}",
                        content={},
                        attributes={"step_index": s_llm, "source": "hook", "transcript_pending": True},
                        status="OK",
                        event_id=f"hl-{k}",
                        timestamp="2026-12-29T00:00:00Z",
                    ),
                ),
                (
                    (t_wall + 0.5, "env.json", s_unrep),
                    schema.make_row(
                        event_type="TOOL_COMPLETED",
                        session_id="sess-same-inv",
                        invocation_id="inv-big",
                        trace_id=_TRACE,
                        span_id=f"{s_unrep + 10:016x}",
                        content={"tool": "run_command"},
                        attributes={"step_index": s_unrep, "tool_name": "run_command", "transcript_pending": True},
                        status="OK",
                        event_id=f"up-{k}",
                        timestamp="2026-12-29T00:00:00Z",
                    ),
                ),
                (
                    (float(int(t_wall) - 1), "env.json", s_tx_llm),
                    schema.make_row(
                        event_type="LLM_RESPONSE",
                        session_id="sess-same-inv",
                        invocation_id="inv-big",
                        trace_id=_TRACE,
                        span_id=f"{s_tx_llm + 10:016x}",
                        content={},
                        attributes={"step_index": s_tx_llm},
                        status="OK",
                        event_id=f"tl-{k}",
                        timestamp="2026-12-29T00:00:00Z",
                    ),
                ),
                (
                    (float(int(t_wall) - 1), "env.json", s_tx_tool),
                    schema.make_row(
                        event_type="TOOL_COMPLETED",
                        session_id="sess-same-inv",
                        invocation_id="inv-big",
                        trace_id=_TRACE,
                        span_id=f"{s_tx_tool + 10:016x}",
                        content={"tool": "run_command"},
                        attributes={"step_index": s_tx_tool, "tool_name": "run_command"},
                        status="OK",
                        event_id=f"tt-{k}",
                        timestamp="2026-12-29T00:00:00Z",
                    ),
                ),
            ])
        t1 = time.perf_counter()
        ordered_same = ti._timeline(same_inv_items)
        elapsed_same = time.perf_counter() - t1
        self.assertEqual(len(ordered_same), 2001)
        self.assertEqual(
            [r["event_id"] for r in ordered_same[:5]],
            ["b-big", "hl-1", "up-1", "tl-1", "tt-1"],
        )
        self.assertEqual(ordered_same[-1]["event_id"], "tt-500")
        self.assertLess(
            elapsed_same,
            1.5,
            f"_timeline({len(same_inv_items)} same-inv rows) took {elapsed_same:.3f}s",
        )

    def test_turn_start_negative_second_skew_stays_anchored_to_invocation(
        self,
    ) -> None:
        with self.subTest(case="llm_1s_negative_skew"):
            rows_llm = [
                _live_row(
                    "begin",
                    "INVOCATION_STARTING",
                    "21:39:11.050000",
                    inv="inv-2",
                    initial_num_steps=1,
                ),
                _live_row(
                    "hook-llm",
                    "LLM_RESPONSE",
                    "21:39:11.200000",
                    inv="inv-2",
                    step_index=1,
                    source="hook",
                    transcript_pending=True,
                ),
                _live_row(
                    "start",
                    "TOOL_STARTING",
                    "21:39:11.500000",
                    inv="inv-2",
                    step_index=2,
                    tool_name="run_command",
                    tool_call_id="tc-skew-1",
                ),
                _live_row(
                    "prov",
                    "TOOL_COMPLETED",
                    "21:39:11.800000",
                    inv="inv-2",
                    step_index=2,
                    tool_name="run_command",
                    tool_call_id="tc-skew-1",
                    exit_code=2,
                    transcript_pending=True,
                ),
                _live_row(
                    "llm3",
                    "LLM_RESPONSE",
                    "21:39:10",
                    inv="inv-2",
                    step_index=3,
                ),
            ]
            self._write_dry_envelope(rows_llm, "outbox-1-skew.json")
            payload_llm = self._main_json(["inspect"])
            self.assertEqual(
                [e["event_id"] for e in payload_llm["events"]],
                ["begin", "hook-llm", "start", "prov", "llm3"],
            )

        with self.subTest(case="unhooked_tool_1s_negative_skew"):
            rows_tool = [
                _live_row(
                    "begin",
                    "INVOCATION_STARTING",
                    "21:39:11.050000",
                    inv="inv-2",
                    initial_num_steps=1,
                ),
                _live_row(
                    "hook-llm",
                    "LLM_RESPONSE",
                    "21:39:11.200000",
                    inv="inv-2",
                    step_index=1,
                    source="hook",
                    transcript_pending=True,
                ),
                _live_row(
                    "tx2",
                    "TOOL_COMPLETED",
                    "21:39:10",
                    inv="inv-2",
                    step_index=2,
                    tool_name="run_command",
                ),
            ]
            self._write_dry_envelope(rows_tool, "outbox-1-skew.json")
            payload_tool = self._main_json(["inspect"])
            self.assertEqual(
                [e["event_id"] for e in payload_tool["events"]],
                ["begin", "hook-llm", "tx2"],
            )

        with self.subTest(case="prior_turn_boundary_preserved"):
            rows_boundary = [
                _live_row(
                    "begin1",
                    "INVOCATION_STARTING",
                    "21:39:05.100000",
                    inv="inv-1",
                    initial_num_steps=0,
                ),
                _live_row(
                    "done1",
                    "INVOCATION_COMPLETED",
                    "21:39:08.500000",
                    inv="inv-1",
                ),
                _live_row(
                    "old-pre",
                    "TOOL_COMPLETED",
                    "21:39:08",
                    inv="inv-2",
                    step_index=2,
                    tool_name="read_file",
                ),
                _live_row(
                    "begin2",
                    "INVOCATION_STARTING",
                    "21:39:11.050000",
                    inv="inv-2",
                    initial_num_steps=1,
                ),
                _live_row(
                    "hook-llm2",
                    "LLM_RESPONSE",
                    "21:39:11.200000",
                    inv="inv-2",
                    step_index=1,
                    source="hook",
                    transcript_pending=True,
                ),
                _live_row(
                    "tx2-live",
                    "TOOL_COMPLETED",
                    "21:39:10",
                    inv="inv-2",
                    step_index=2,
                    tool_name="run_command",
                ),
            ]
            self._write_dry_envelope(rows_boundary, "outbox-1-skew.json")
            payload_boundary = self._main_json(["inspect"])
            self.assertEqual(
                [e["event_id"] for e in payload_boundary["events"]],
                ["begin1", "old-pre", "done1", "begin2", "hook-llm2", "tx2-live"],
            )

    def test_hook_pairing_rejects_cross_turn_and_distinct_span_collisions(
        self,
    ) -> None:
        s1 = "aaaa1111bbbb2222"
        s2 = "cccc3333dddd4444"

        with self.subTest(case="cross_turn_colliding_span_unreplaced"):
            rows_a1 = [
                _live_row(
                    "b-1",
                    "INVOCATION_STARTING",
                    "00:00:10.050000",
                    inv="inv-1",
                    initial_num_steps=1,
                ),
                {
                    **_live_row(
                        "start-1",
                        "TOOL_STARTING",
                        "00:00:10.200000",
                        inv="inv-1",
                        step_index=2,
                        tool_name="run_command",
                    ),
                    "span_id": s1,
                },
                {
                    **_live_row(
                        "tx-1",
                        "TOOL_COMPLETED",
                        "00:00:10",
                        inv="inv-1",
                        step_index=2,
                        tool_name="run_command",
                        exit_code=0,
                    ),
                    "span_id": s1,
                },
                _live_row(
                    "b-2",
                    "INVOCATION_STARTING",
                    "00:00:20.050000",
                    inv="inv-2",
                    initial_num_steps=1,
                ),
                {
                    **_live_row(
                        "prov-2",
                        "TOOL_COMPLETED",
                        "00:00:20.300000",
                        inv="inv-2",
                        step_index=2,
                        tool_name="run_command",
                        exit_code=0,
                        transcript_pending=True,
                    ),
                    "span_id": s1,
                },
            ]
            self._write_dry_envelope(rows_a1, "outbox-1-pair.json")
            payload_a1 = self._main_json(["inspect"])
            self.assertEqual(payload_a1["provisional_hidden"], 0)
            self.assertEqual(
                [e["event_id"] for e in payload_a1["events"]],
                ["b-1", "start-1", "tx-1", "b-2", "prov-2"],
            )

        with self.subTest(case="cross_turn_colliding_span_distinct_id_replaced"):
            rows_a2 = [
                _live_row(
                    "b-1",
                    "INVOCATION_STARTING",
                    "00:00:10.050000",
                    inv="inv-1",
                    initial_num_steps=1,
                ),
                {
                    **_live_row(
                        "start-1",
                        "TOOL_STARTING",
                        "00:00:10.200000",
                        inv="inv-1",
                        step_index=2,
                        tool_name="run_command",
                        tool_call_id="tc-1",
                    ),
                    "span_id": s1,
                },
                {
                    **_live_row(
                        "tx-1",
                        "TOOL_COMPLETED",
                        "00:00:10",
                        inv="inv-1",
                        step_index=2,
                        tool_name="run_command",
                        tool_call_id="tc-1",
                        exit_code=0,
                    ),
                    "span_id": s1,
                },
                _live_row(
                    "b-2",
                    "INVOCATION_STARTING",
                    "00:00:20.050000",
                    inv="inv-2",
                    initial_num_steps=1,
                ),
                {
                    **_live_row(
                        "prov-2",
                        "TOOL_COMPLETED",
                        "00:00:20.300000",
                        inv="inv-2",
                        step_index=2,
                        tool_name="read_file",
                        tool_call_id="tc-2",
                        transcript_pending=True,
                    ),
                    "span_id": s1,
                },
                {
                    **_live_row(
                        "tx-2",
                        "TOOL_COMPLETED",
                        "00:00:20",
                        inv="inv-2",
                        step_index=2,
                        tool_name="read_file",
                        tool_call_id="tc-2",
                    ),
                    "span_id": s1,
                },
            ]
            self._write_dry_envelope(rows_a2, "outbox-1-pair.json")
            payload_a2 = self._main_json(["inspect"])
            self.assertEqual(payload_a2["provisional_hidden"], 1)
            self.assertEqual(
                [e["event_id"] for e in payload_a2["events"]],
                ["b-1", "start-1", "tx-1", "b-2", "tx-2"],
            )

        with self.subTest(case="same_turn_distinct_span_unreplaced"):
            rows_b = [
                _live_row(
                    "b-1",
                    "INVOCATION_STARTING",
                    "00:00:10.050000",
                    inv="inv-1",
                    initial_num_steps=1,
                ),
                {
                    **_live_row(
                        "start-1",
                        "TOOL_STARTING",
                        "00:00:10.200000",
                        inv="inv-1",
                        step_index=2,
                        tool_name="run_command",
                    ),
                    "span_id": s1,
                },
                {
                    **_live_row(
                        "tx-1",
                        "TOOL_COMPLETED",
                        "00:00:10",
                        inv="inv-1",
                        step_index=2,
                        tool_name="run_command",
                        exit_code=0,
                    ),
                    "span_id": s1,
                },
                {
                    **_live_row(
                        "prov-2",
                        "TOOL_COMPLETED",
                        "00:00:12.400000",
                        inv="inv-1",
                        step_index=2,
                        tool_name="run_command",
                        exit_code=2,
                        transcript_pending=True,
                    ),
                    "span_id": s2,
                },
            ]
            self._write_dry_envelope(rows_b, "outbox-1-pair.json")
            payload_b = self._main_json(["inspect"])
            self.assertEqual(payload_b["provisional_hidden"], 0)
            self.assertEqual(
                [e["event_id"] for e in payload_b["events"]],
                ["b-1", "start-1", "tx-1", "prov-2"],
            )

        with self.subTest(case="same_turn_colliding_span_distinct_id_unmerged"):
            rows_b2 = [
                _live_row(
                    "b-1",
                    "INVOCATION_STARTING",
                    "00:00:10.050000",
                    inv="inv-1",
                    initial_num_steps=1,
                ),
                {
                    **_live_row(
                        "start-1",
                        "TOOL_STARTING",
                        "00:00:10.200000",
                        inv="inv-1",
                        step_index=2,
                        tool_name="run_command",
                        tool_call_id="tc-1",
                    ),
                    "span_id": s1,
                },
                {
                    **_live_row(
                        "prov-2",
                        "TOOL_COMPLETED",
                        "00:00:12.400000",
                        inv="inv-1",
                        step_index=2,
                        tool_name="run_command",
                        tool_call_id="tc-2",
                        exit_code=2,
                        transcript_pending=True,
                    ),
                    "span_id": s1,
                },
                {
                    **_live_row(
                        "tx-1",
                        "TOOL_COMPLETED",
                        "00:00:10",
                        inv="inv-1",
                        step_index=2,
                        tool_name="run_command",
                        tool_call_id="tc-1",
                        exit_code=0,
                    ),
                    "span_id": s1,
                },
            ]
            self._write_dry_envelope(rows_b2, "outbox-1-pair.json")
            payload_b2 = self._main_json(["inspect"])
            self.assertEqual(payload_b2["provisional_hidden"], 0)
            self.assertEqual(
                [e["event_id"] for e in payload_b2["events"]],
                ["b-1", "start-1", "tx-1", "prov-2"],
            )

        with self.subTest(case="same_turn_colliding_span_incompatible_tool_and_ooo_start"):
            # Same-turn colliding span with incompatible tools must not merge;
            # out-of-order TOOL_STARTING across invocations/distinct spans must not hijack prov-1.
            rows_c = [
                _live_row(
                    "b-1",
                    "INVOCATION_STARTING",
                    "00:00:10.050000",
                    inv="inv-1",
                    initial_num_steps=1,
                ),
                {
                    **_live_row(
                        "prov-1",
                        "TOOL_COMPLETED",
                        "00:00:10.200000",
                        inv="inv-1",
                        step_index=2,
                        tool_name="run_command",
                        exit_code=0,
                        transcript_pending=True,
                    ),
                    "span_id": s1,
                },
                _live_row(
                    "b-2",
                    "INVOCATION_STARTING",
                    "00:00:20.050000",
                    inv="inv-2",
                    initial_num_steps=1,
                ),
                {
                    **_live_row(
                        "start-2",
                        "TOOL_STARTING",
                        "00:00:20.200000",
                        inv="inv-2",
                        step_index=2,
                        tool_name="run_command",
                    ),
                    "span_id": s1,
                },
                {
                    **_live_row(
                        "prov-2-diff-tool",
                        "TOOL_COMPLETED",
                        "00:00:20.400000",
                        inv="inv-2",
                        step_index=2,
                        tool_name="read_file",
                        transcript_pending=True,
                    ),
                    "span_id": s1,
                },
                {
                    **_live_row(
                        "tx-2-run",
                        "TOOL_COMPLETED",
                        "00:00:20",
                        inv="inv-2",
                        step_index=2,
                        tool_name="run_command",
                        exit_code=0,
                    ),
                    "span_id": s1,
                },
            ]
            self._write_dry_envelope(rows_c, "outbox-1-pair.json")
            payload_c = self._main_json(["inspect"])
            self.assertEqual(payload_c["provisional_hidden"], 0)
            self.assertEqual(
                [e["event_id"] for e in payload_c["events"]],
                ["b-1", "prov-1", "b-2", "start-2", "tx-2-run", "prov-2-diff-tool"],
            )

    def test_negative_clock_skew_replaces_provisional_and_preserves_resumed_and_reused_order(
        self,
    ) -> None:
        with self.subTest(case="negative_skew_tool_replaces_provisional"):
            rows_skew = [
                _live_row(
                    "begin",
                    "INVOCATION_STARTING",
                    "10:00:10.200000",
                    inv="inv-1",
                    initial_num_steps=1,
                ),
                _live_row(
                    "start",
                    "TOOL_STARTING",
                    "10:00:10.300000",
                    inv="inv-1",
                    step_index=2,
                    tool_name="run_command",
                    tool_call_id="c1",
                ),
                _live_row(
                    "prov",
                    "TOOL_COMPLETED",
                    "10:00:10.500000",
                    inv="inv-1",
                    step_index=2,
                    tool_name="run_command",
                    tool_call_id="c1",
                    transcript_pending=True,
                ),
                _live_row(
                    "auth",
                    "TOOL_COMPLETED",
                    "10:00:09",
                    inv="inv-1",
                    step_index=2,
                    tool_name="run_command",
                    tool_call_id="c1",
                    exit_code=0,
                ),
            ]
            self._write_dry_envelope(rows_skew, "outbox-1-skew.json")
            payload = self._main_json(["inspect"])
            self.assertEqual(payload["provisional_hidden"], 1)
            self.assertEqual(
                [e["event_id"] for e in payload["events"]],
                ["begin", "start", "auth"],
            )

        with self.subTest(case="negative_skew_does_not_cross_prior_turn_boundary"):
            rows_cross = [
                _live_row(
                    "begin1",
                    "INVOCATION_STARTING",
                    "10:00:05.100000",
                    inv="inv-1",
                    initial_num_steps=0,
                ),
                _live_row(
                    "done1",
                    "INVOCATION_COMPLETED",
                    "10:00:09.000000",
                    inv="inv-1",
                ),
                _live_row(
                    "t1-auth",
                    "TOOL_COMPLETED",
                    "10:00:08",
                    inv="inv-1",
                    step_index=2,
                    tool_name="run_command",
                    exit_code=0,
                ),
                _live_row(
                    "begin2",
                    "INVOCATION_STARTING",
                    "10:00:10.200000",
                    inv="inv-2",
                    initial_num_steps=1,
                ),
                _live_row(
                    "start2",
                    "TOOL_STARTING",
                    "10:00:10.300000",
                    inv="inv-2",
                    step_index=2,
                    tool_name="run_command",
                ),
                _live_row(
                    "prov2",
                    "TOOL_COMPLETED",
                    "10:00:10.500000",
                    inv="inv-2",
                    step_index=2,
                    tool_name="run_command",
                    transcript_pending=True,
                ),
            ]
            self._write_dry_envelope(rows_cross, "outbox-1-skew.json")
            payload_cross = self._main_json(["inspect"])
            self.assertEqual(payload_cross["provisional_hidden"], 0)
            self.assertEqual(
                [e["event_id"] for e in payload_cross["events"]],
                ["begin1", "t1-auth", "done1", "begin2", "start2", "prov2"],
            )

        with self.subTest(case="resumed_first_turn_reused_step_stays_after_begin"):
            rows_resumed = [
                _live_row(
                    "begin",
                    "INVOCATION_STARTING",
                    "10:00:30.500000",
                    inv="inv-1",
                    initial_num_steps=10,
                ),
                _live_row(
                    "llm2",
                    "LLM_RESPONSE",
                    "10:00:30",
                    inv="inv-1",
                    step_index=2,
                ),
            ]
            self._write_dry_envelope(rows_resumed, "outbox-1-skew.json")
            payload_resumed = self._main_json(["inspect"])
            self.assertEqual(
                [e["event_id"] for e in payload_resumed["events"]],
                ["begin", "llm2"],
            )

        with self.subTest(case="same_turn_reused_provisional_after_higher_step_llm"):
            rows_reused = [
                _live_row(
                    "begin",
                    "INVOCATION_STARTING",
                    "10:00:10.000000",
                    inv="inv-1",
                    initial_num_steps=0,
                ),
                _live_row(
                    "llm5",
                    "LLM_RESPONSE",
                    "10:00:10",
                    inv="inv-1",
                    step_index=5,
                ),
                _live_row(
                    "prov2",
                    "TOOL_COMPLETED",
                    "10:00:20.000000",
                    inv="inv-1",
                    step_index=2,
                    tool_name="run_command",
                    transcript_pending=True,
                ),
            ]
            self._write_dry_envelope(rows_reused, "outbox-1-skew.json")
            payload_reused = self._main_json(["inspect"])
            self.assertEqual(
                [e["event_id"] for e in payload_reused["events"]],
                ["begin", "llm5", "prov2"],
            )

    def test_seen_rows_keeps_distinct_same_epoch_non_spooled_reused_steps(
        self,
    ) -> None:
        ti = _trace_inspector()
        seen = ti._SeenRows()
        rk = schema.deterministic_event_id("sess-nonspooled", "TOOL_COMPLETED", 2, "tool")
        self.assertFalse(
            seen.check_or_mark(
                "sess-nonspooled",
                spooled=False,
                epoch=0,
                sig=("sess-nonspooled:inv-1", "span-1", "tc-1", "OK", 0),
                rk=rk,
            )
        )
        # Re-polling the identical non-spooled row stays deduplicated.
        self.assertTrue(
            seen.check_or_mark(
                "sess-nonspooled",
                spooled=False,
                epoch=0,
                sig=("sess-nonspooled:inv-1", "span-1", "tc-1", "OK", 0),
                rk=rk,
            )
        )
        # A distinct reused-step non-spooled row at the same (sid, epoch, rk)
        # must NOT be dropped.
        self.assertFalse(
            seen.check_or_mark(
                "sess-nonspooled",
                spooled=False,
                epoch=0,
                sig=("sess-nonspooled:inv-2", "span-2", "tc-2", "ERROR", 2),
                rk=rk,
            )
        )

    def test_hook_failure_override_merges_into_reconciled_tool_span_without_duplicates(
        self,
    ) -> None:
        # (a) When a lagging hook reports a failure override for an already
        # reconciled OK transcript span, inspect merges it into a single ERROR
        # TOOL_COMPLETED row (no duplicate, no stranded provisional row).
        span_id = "ad1e1f1cea302211"
        tx_row = {
            **_live_row(
                "tx-ok",
                "TOOL_COMPLETED",
                "18:00:01",
                inv="inv-1",
                step_index=5,
                tool_name="run_command",
                tool_call_id="cid-1",
            ),
            "span_id": span_id,
            "content": json.dumps(
                {"tool": "run_command", "tool_call_id": "cid-1", "result": "partial output"}
            ),
        }
        override_row = {
            **_live_row(
                "hook-fail-ov",
                "TOOL_COMPLETED",
                "18:00:01.400000",
                inv="inv-1",
                step_index=5,
                tool_name="run_command",
                tool_call_id="cid-1",
                exit_code=2,
            ),
            "span_id": span_id,
            "status": "ERROR",
            "error_message": "Command exited with code 2",
            "attributes": json.dumps({
                "tool_name": "run_command",
                "tool_call_id": "cid-1",
                "step_index": 5,
                "exit_code": 2,
                "hook_failure_override": True,
            }),
        }
        self._write_dry_envelope(
            [
                _live_row(
                    "begin",
                    "INVOCATION_STARTING",
                    "18:00:00.500000",
                    inv="inv-1",
                    initial_num_steps=0,
                ),
                {
                    **_live_row(
                        "start-1",
                        "TOOL_STARTING",
                        "18:00:00.800000",
                        inv="inv-1",
                        step_index=5,
                        tool_name="run_command",
                        tool_call_id="cid-1",
                    ),
                    "span_id": span_id,
                },
                tx_row,
                override_row,
            ],
            "outbox-1-override-merge.json",
        )
        payload = self._main_json(["inspect"])
        self.assertEqual(payload["provisional_hidden"], 1)
        self.assertEqual(payload["total_events"], 3)
        tcs = [
            e
            for e in payload["events"]
            if e["event_type"] == "TOOL_COMPLETED" and e["span_id"] == span_id
        ]
        self.assertEqual(len(tcs), 1)
        self.assertEqual(tcs[0]["status"], "ERROR")
        self.assertFalse(tcs[0].get("provisional", False))
        self.assertEqual(tcs[0]["error_message"], "Command exited with code 2")
        self.assertEqual(tcs[0]["exit_code"], 2)

        # (b) When the earlier OK transcript row was already drained from spool,
        # the standalone hook_failure_override row is still surfaced.
        self._write_dry_envelope([override_row], "outbox-1-override-merge.json")
        payload_solo = self._main_json(["inspect"])
        self.assertEqual(payload_solo["provisional_hidden"], 0)
        tcs_solo = [
            e
            for e in payload_solo["events"]
            if e["event_type"] == "TOOL_COMPLETED" and e["span_id"] == span_id
        ]
        self.assertEqual(len(tcs_solo), 1)
        self.assertEqual(tcs_solo[0]["status"], "ERROR")
        self.assertFalse(tcs_solo[0].get("provisional", False))

    def test_override_merge_overwrites_zero_exit_code_with_nonzero(self) -> None:
        """Non-zero hook_failure_override exit_code replaces stale exit_code=0."""
        span_id = "dddd4444eeee5555"
        tx_row = {
            "event_id": "tx-zero",
            "event_type": "TOOL_COMPLETED",
            "span_id": span_id,
            "status": "OK",
            "error_message": None,
            "attributes": json.dumps({
                "tool_name": "run_command",
                "tool_call_id": "cid-z",
                "step_index": 5,
                "exit_code": 0,
            }),
            "content": json.dumps({
                "tool": "run_command",
                "tool_call_id": "cid-z",
                "exit_code": 0,
                "result": "out",
            }),
        }
        ov_nonzero = {
            "event_id": "ov-2",
            "event_type": "TOOL_COMPLETED",
            "span_id": span_id,
            "status": "ERROR",
            "error_message": "Command exited with code 2",
            "attributes": json.dumps({
                "tool_name": "run_command",
                "tool_call_id": "cid-z",
                "step_index": 5,
                "exit_code": 2,
                "hook_failure_override": True,
            }),
            "content": json.dumps({
                "tool": "run_command",
                "tool_call_id": "cid-z",
                "exit_code": 2,
                "result": "err",
            }),
        }
        ti = _trace_inspector()
        merged = ti._merge_hook_failure_override(tx_row, ov_nonzero)
        self.assertEqual(merged["status"], "ERROR")
        self.assertEqual(json.loads(merged["attributes"])["exit_code"], 2)
        self.assertEqual(json.loads(merged["content"])["exit_code"], 2)

        # A zero override exit_code must never overwrite an existing non-zero exit_code.
        ov_zero = dict(
            ov_nonzero,
            attributes=json.dumps({
                "tool_name": "run_command",
                "exit_code": 0,
                "hook_failure_override": True,
            }),
            content=json.dumps({"tool": "run_command", "exit_code": 0}),
        )
        kept = ti._merge_hook_failure_override(merged, ov_zero)
        self.assertEqual(json.loads(kept["attributes"])["exit_code"], 2)
        self.assertEqual(json.loads(kept["content"])["exit_code"], 2)

    def test_overlapping_reused_step_provisional_rows_and_out_of_order_closed_calls(
        self,
    ) -> None:
        """Overlapping reused-step calls pair with their provisional rows and sort closed ends."""
        items = [
            (
                (10.0, 0),
                _live_row(
                    "b-1",
                    "INVOCATION_STARTING",
                    "00:00:10.000000",
                    inv="inv-1",
                    initial_num_steps=0,
                ),
            ),
            (
                (10.1, 1),
                {
                    **_live_row(
                        "s-1",
                        "TOOL_STARTING",
                        "00:00:10.100000",
                        inv="inv-1",
                        step_index=5,
                        tool_name="run_command",
                        tool_call_id="c1",
                    ),
                    "span_id": "aaaa1111aaaa1111",
                },
            ),
            (
                (10.2, 2),
                {
                    **_live_row(
                        "s-2",
                        "TOOL_STARTING",
                        "00:00:10.200000",
                        inv="inv-1",
                        step_index=5,
                        tool_name="run_command",
                        tool_call_id="c2",
                    ),
                    "span_id": "bbbb2222bbbb2222",
                },
            ),
            # c2 finishes BEFORE c1 (out-of-order closed end times).
            (
                (10.3, 3),
                {
                    **_live_row(
                        "p-2",
                        "TOOL_COMPLETED",
                        "00:00:10.300000",
                        inv="inv-1",
                        step_index=5,
                        tool_name="run_command",
                        tool_call_id="c2",
                        transcript_pending=True,
                    ),
                    "span_id": "bbbb2222bbbb2222",
                },
            ),
            (
                (10.9, 4),
                {
                    **_live_row(
                        "p-1",
                        "TOOL_COMPLETED",
                        "00:00:10.900000",
                        inv="inv-1",
                        step_index=5,
                        tool_name="run_command",
                        tool_call_id="c1",
                        transcript_pending=True,
                    ),
                    "span_id": "aaaa1111aaaa1111",
                },
            ),
            (
                (10.0, 5),
                {
                    **_live_row(
                        "tx-2",
                        "TOOL_COMPLETED",
                        "00:00:10",
                        inv="inv-1",
                        step_index=5,
                        tool_name="run_command",
                        tool_call_id="c2",
                    ),
                    "span_id": "bbbb2222bbbb2222",
                },
            ),
            (
                (10.0, 6),
                {
                    **_live_row(
                        "tx-1",
                        "TOOL_COMPLETED",
                        "00:00:10",
                        inv="inv-1",
                        step_index=5,
                        tool_name="run_command",
                        tool_call_id="c1",
                    ),
                    "span_id": "aaaa1111aaaa1111",
                },
            ),
        ]
        ti = _trace_inspector()
        tl = ti._timeline(items)
        tcs = [r for r in tl if r["event_type"] == "TOOL_COMPLETED"]
        self.assertEqual([r["event_id"] for r in tcs], ["tx-2", "tx-1"])
        self.assertTrue(
            all(
                not json.loads(str(r["attributes"])).get("transcript_pending")
                for r in tcs
            )
        )

        # Direct _StepCallIndex test: C0 ends at 10.9 while C1 ends at 10.3;
        # closed_end_ats is sorted ascending and matches C0 at step_at=10.5.
        c0 = ti._HookCall(
            inv="inv-a",
            step=5,
            span_id="sp0",
            tool_name="read_file",
            tool_call_id="",
            turn_start_at=10.0,
            first_step=0,
            prev_turn_at=0.0,
            earlier_end_at=0.0,
            started=True,
            start_key=(10.1, 0),
            end_key=(10.9, 2),
        )
        c1 = ti._HookCall(
            inv="inv-b",
            step=5,
            span_id="sp1",
            tool_name="read_file",
            tool_call_id="",
            turn_start_at=10.0,
            first_step=0,
            prev_turn_at=0.0,
            earlier_end_at=10.1,
            started=True,
            start_key=(10.2, 1),
            end_key=(10.3, 3),
        )
        idx = ti._StepCallIndex([c0, c1])
        self.assertEqual(idx.closed_indices, [0, 1])
        matched = idx.match(
            step_at=10.5,
            s_inv="",
            s_span="",
            s_tool="read_file",
            s_id="",
            s_code=None,
            s_failed=False,
        )
        self.assertIs(matched, c0)

    def test_non_spooled_tail_baseline_composite_key_and_hook_llm_skew_cap(
        self,
    ) -> None:
        """Non-spooled tail uses composite baseline keys and respects hook_llm skew cap."""
        # (a) Non-spooled _TranscriptCursor.baseline_keys stores composite
        # ((inv, cid, status, ec), rk) keys so Turn-2 reused-step rows are not dropped.
        tx_path = self.root / "tail_composite.jsonl"
        tx_path.write_text(
            json.dumps({
                "step_index": 0,
                "source": "USER",
                "type": "USER_INPUT",
                "content": "turn 1",
                "created_at": "2026-04-01T10:00:00Z",
            })
            + "\n"
            + json.dumps({
                "step_index": 5,
                "source": "MODEL",
                "type": "RUN_COMMAND",
                "status": "DONE",
                "tool_call_id": "c1",
                "content": "ok",
                "created_at": "2026-04-01T10:00:01Z",
            })
            + "\n",
            encoding="utf-8",
        )
        ti = _trace_inspector()
        b_size = ti._baseline_size(tx_path)
        cursor = ti._TranscriptCursor(tx_path, baseline=b_size)
        with tx_path.open("a", encoding="utf-8") as fh:
            fh.write(
                json.dumps({
                    "step_index": 1,
                    "source": "USER",
                    "type": "USER_INPUT",
                    "content": "turn 2",
                    "created_at": "2026-04-01T10:01:00Z",
                })
                + "\n"
                + json.dumps({
                    "step_index": 5,
                    "source": "MODEL",
                    "type": "RUN_COMMAND",
                    "status": "DONE",
                    "tool_call_id": "c2",
                    "content": "ok",
                    "created_at": "2026-04-01T10:01:01Z",
                })
                + "\n"
            )
        cursor.poll()
        cfg = importlib.import_module("config").resolve_config(env=self._env())
        bkeys = cursor.baseline_keys("conv-tail-comp", cfg)
        self.assertIsNotNone(bkeys)
        assert bkeys is not None
        self.assertTrue(all(isinstance(k, tuple) and len(k) == 2 for k in bkeys))

        t_rows = [
            _live_row("ev-u1", "USER_MESSAGE_RECEIVED", "10:00:00", inv="conv:inv-1"),
            _live_row(
                "ev-s5",
                "TOOL_COMPLETED",
                "10:00:01",
                inv="conv:inv-1",
                step_index=5,
                tool_name="run_command",
                tool_call_id="c1",
            ),
            _live_row("ev-u2", "USER_MESSAGE_RECEIVED", "10:01:00", inv="conv:inv-2"),
            _live_row(
                "ev-s5",
                "TOOL_COMPLETED",
                "10:01:01",
                inv="conv:inv-2",
                step_index=5,
                tool_name="run_command",
                tool_call_id="c2",
            ),
        ]
        base_set = frozenset(
            ti._SeenRows.tx_baseline_key(r) for r in t_rows[:2]
        )
        opts = ti._ViewOptions(
            source="auto",
            transcript=None,
            session=None,
            event_types=None,
            limit=0,
            mode="full",
            config_mode="full",
            mode_flag="full",
        )
        tr = ti._TailRun(opts, as_json=True, once=False)
        tr._started = True
        tr._known_at_start = frozenset({"conv-tail-comp"})
        sel = ti._Selection(
            "conv-tail-comp",
            "state",
            [],
            t_rows,
            [],
            known=frozenset({"conv-tail-comp"}),
            baseline=base_set,
            epoch=0,
        )
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            tr.observe(sel, None)
        self.assertEqual(tr.new_events, 2)

        # (b) hook_llm_live_cursor skew cap: a hook LLM_RESPONSE within
        # _TURN_START_SKEW_SEC advances a live-turn tool row, while one beyond
        # the skew cap does not pull the earlier tool row after it.
        within_skew = [
            _live_row(
                "beg",
                "INVOCATION_STARTING",
                "10:00:10.000000",
                inv="inv-skew",
                initial_num_steps=0,
            ),
            _live_row(
                "hook-llm-near",
                "LLM_RESPONSE",
                "10:00:12.000000",
                inv="inv-skew",
                step_index=1,
                source="hook",
            ),
            _live_row(
                "tx-tool",
                "TOOL_COMPLETED",
                "10:00:10",
                inv="inv-skew",
                step_index=2,
                tool_name="read_file",
            ),
        ]
        self._write_dry_envelope(within_skew, "outbox-1-skew-near.json")
        p_near = self._main_json(["inspect"])
        self.assertEqual(
            [e["event_id"] for e in p_near["events"]],
            ["beg", "hook-llm-near", "tx-tool"],
        )

        beyond_skew = [
            _live_row(
                "beg",
                "INVOCATION_STARTING",
                "10:00:10.000000",
                inv="inv-skew",
                initial_num_steps=0,
            ),
            _live_row(
                "hook-llm-far",
                "LLM_RESPONSE",
                "10:00:25.000000",
                inv="inv-skew",
                step_index=1,
                source="hook",
            ),
            _live_row(
                "tx-tool",
                "TOOL_COMPLETED",
                "10:00:10",
                inv="inv-skew",
                step_index=2,
                tool_name="read_file",
            ),
        ]
        self._write_dry_envelope(beyond_skew, "outbox-1-skew-near.json")
        p_far = self._main_json(["inspect"])
        self.assertEqual(
            [e["event_id"] for e in p_far["events"]],
            ["beg", "tx-tool", "hook-llm-far"],
        )

    def test_overlapping_same_step_calls_hide_both_provisional_rows(
        self,
    ) -> None:
        """Overlapping same-step calls in one turn hide both provisional rows."""
        import trace_inspector as ti

        def _mk(
            ts: float,
            et: str,
            inv: str,
            span: str,
            step: int | None,
            tool: str,
            cid: str,
            *,
            prov: bool = False,
        ) -> tuple[tuple[object, ...], dict[str, object]]:
            attrs: dict[str, object] = {}
            if step is not None:
                attrs["step_index"] = step
            if tool:
                attrs["tool_name"] = tool
            if cid:
                attrs["tool_call_id"] = cid
            if prov:
                attrs["transcript_pending"] = True
            return (
                (ts, "f", int(ts * 1000)),
                {
                    "event_type": et,
                    "invocation_id": inv,
                    "span_id": span,
                    "status": "OK",
                    "attributes": json.dumps(attrs),
                    "content": json.dumps({"tool": tool, "tool_call_id": cid}),
                },
            )

        for tx_ts in (10.0, 10.15):
            with self.subTest(tx_ts=tx_ts):
                items = [
                    _mk(10.0, "INVOCATION_STARTING", "inv-1", "inv1", None, "", ""),
                    _mk(10.2, "TOOL_STARTING", "inv-1", "s-cmd", 5, "run_command", "c1"),
                    _mk(10.3, "TOOL_STARTING", "inv-1", "s-rf", 5, "read_file", "c2"),
                    _mk(10.5, "TOOL_COMPLETED", "inv-1", "s-rf", 5, "read_file", "c2", prov=True),
                    _mk(10.8, "TOOL_COMPLETED", "inv-1", "s-cmd", 5, "run_command", "c1", prov=True),
                    _mk(tx_ts, "TOOL_COMPLETED", "inv-1", "tx-s1", 5, "run_command", ""),
                    _mk(tx_ts, "TOOL_COMPLETED", "inv-1", "tx-s2", 5, "read_file", ""),
                ]
                out = ti._timeline(items)
                comps = [r for r in out if r["event_type"] == "TOOL_COMPLETED"]
                self.assertEqual(len(comps), 2)
                self.assertTrue(
                    all(
                        not json.loads(str(r["attributes"])).get("transcript_pending")
                        for r in comps
                    )
                )

    def test_failure_override_is_invocation_scoped_when_call_id_and_span_repeat(
        self,
    ) -> None:
        """Turn-2 hook_failure_override never leaks onto Turn-1 rows sharing span or call ID."""
        import trace_inspector as ti

        items = [
            (
                (10.0, "f", 1),
                {
                    "event_type": "INVOCATION_STARTING",
                    "invocation_id": "inv-1",
                    "span_id": "i1",
                    "attributes": "{}",
                    "content": "{}",
                },
            ),
            (
                (10.5, "f", 2),
                {
                    "event_type": "TOOL_COMPLETED",
                    "invocation_id": "inv-1",
                    "span_id": "span-call0",
                    "status": "OK",
                    "attributes": json.dumps(
                        {"step_index": 2, "tool_name": "run_command", "tool_call_id": "call_0", "exit_code": 0}
                    ),
                    "content": json.dumps(
                        {"tool": "run_command", "tool_call_id": "call_0", "exit_code": 0}
                    ),
                },
            ),
            (
                (20.0, "f", 3),
                {
                    "event_type": "INVOCATION_STARTING",
                    "invocation_id": "inv-2",
                    "span_id": "i2",
                    "attributes": "{}",
                    "content": "{}",
                },
            ),
            (
                (20.5, "f", 4),
                {
                    "event_type": "TOOL_COMPLETED",
                    "invocation_id": "inv-2",
                    "span_id": "span-call0",
                    "status": "OK",
                    "attributes": json.dumps(
                        {"step_index": 2, "tool_name": "run_command", "tool_call_id": "call_0", "exit_code": 0}
                    ),
                    "content": json.dumps(
                        {"tool": "run_command", "tool_call_id": "call_0", "exit_code": 0}
                    ),
                },
            ),
            (
                (20.8, "f", 5),
                {
                    "event_type": "TOOL_COMPLETED",
                    "invocation_id": "inv-2",
                    "span_id": "span-call0",
                    "status": "ERROR",
                    "error_message": "turn2 boom",
                    "attributes": json.dumps(
                        {
                            "step_index": 2,
                            "tool_name": "run_command",
                            "tool_call_id": "call_0",
                            "exit_code": 2,
                            "hook_failure_override": True,
                        }
                    ),
                    "content": json.dumps(
                        {"tool": "run_command", "tool_call_id": "call_0", "exit_code": 2}
                    ),
                },
            ),
        ]
        out = ti._timeline(items)
        comps = [r for r in out if r["event_type"] == "TOOL_COMPLETED"]
        self.assertEqual(len(comps), 2)
        by_inv = {r["invocation_id"]: r for r in comps}
        self.assertEqual(by_inv["inv-1"]["status"], "OK")
        self.assertEqual(by_inv["inv-2"]["status"], "ERROR")
        self.assertEqual(
            json.loads(str(by_inv["inv-2"]["attributes"])).get("exit_code"), 2
        )

    def test_exact_id_and_span_match_survive_subsec_and_cross_second_sibling(
        self,
    ) -> None:
        """Exact ID/span matches survive subsecond timestamps and later-second sibling ends."""
        import trace_inspector as ti

        def _mk(
            ts: float,
            et: str,
            inv: str,
            span: str,
            step: int | None,
            tool: str,
            cid: str,
            *,
            prov: bool = False,
        ) -> tuple[tuple[object, ...], dict[str, object]]:
            attrs: dict[str, object] = {}
            if step is not None:
                attrs["step_index"] = step
            if tool:
                attrs["tool_name"] = tool
            if cid:
                attrs["tool_call_id"] = cid
            if prov:
                attrs["transcript_pending"] = True
            return (
                (ts, "f", int(ts * 1000)),
                {
                    "event_type": et,
                    "invocation_id": inv,
                    "span_id": span,
                    "status": "OK",
                    "attributes": json.dumps(attrs),
                    "content": json.dumps({"tool": tool, "tool_call_id": cid}),
                },
            )

        for cid_pair in (("c1", "c2"), ("", "")):
            with self.subTest(cid_pair=cid_pair):
                items = [
                    _mk(10.0, "INVOCATION_STARTING", "inv-1", "i1", None, "", ""),
                    _mk(10.05, "TOOL_STARTING", "inv-1", "s1", 5, "run_command", cid_pair[0]),
                    _mk(11.5, "TOOL_COMPLETED", "inv-1", "s1", 5, "run_command", cid_pair[0], prov=True),
                    _mk(11.6, "TOOL_STARTING", "inv-1", "s2", 5, "run_command", cid_pair[1]),
                    _mk(11.8, "TOOL_COMPLETED", "inv-1", "s2", 5, "run_command", cid_pair[1], prov=True),
                    _mk(10.1, "TOOL_COMPLETED", "inv-1", "s1", 5, "run_command", cid_pair[0]),
                    _mk(10.1, "TOOL_COMPLETED", "inv-1", "s2", 5, "run_command", cid_pair[1]),
                ]
                out = ti._timeline(items)
                comps = [r for r in out if r["event_type"] == "TOOL_COMPLETED"]
                self.assertEqual(len(comps), 2)
                self.assertTrue(
                    all(
                        not json.loads(str(r["attributes"])).get("transcript_pending")
                        for r in comps
                    )
                )

    def test_step_call_index_nested_lifo_closed_calls_match_in_order(
        self,
    ) -> None:
        """Segment-tree closed call matcher handles deeply nested LIFO intervals cleanly."""
        import trace_inspector as ti

        n = 500
        items: list[tuple[tuple[object, ...], dict[str, object]]] = []
        seq = 0
        for i in range(n):
            inv = f"inv-{i}"
            t_start = 1000.0 + i * 0.001
            t_end = 10000.0 - i * 0.001
            seq += 1
            items.append((
                (t_start, "f", seq),
                {
                    "event_type": "TOOL_STARTING",
                    "invocation_id": inv,
                    "span_id": f"s-{i}",
                    "status": "OK",
                    "attributes": json.dumps({"step_index": 5, "tool_name": "run_command"}),
                    "content": json.dumps({"tool": "run_command"}),
                },
            ))
            seq += 1
            items.append((
                (t_end, "f", seq),
                {
                    "event_type": "TOOL_COMPLETED",
                    "invocation_id": inv,
                    "span_id": f"s-{i}",
                    "status": "OK",
                    "attributes": json.dumps(
                        {"step_index": 5, "tool_name": "run_command", "transcript_pending": True}
                    ),
                    "content": json.dumps({"tool": "run_command"}),
                },
            ))
            seq += 1
            items.append((
                (t_start + 0.0005, "f", seq),
                {
                    "event_type": "TOOL_COMPLETED",
                    "invocation_id": "",
                    "span_id": f"tx-{i}",
                    "status": "OK",
                    "attributes": json.dumps({"step_index": 5, "tool_name": "run_command"}),
                    "content": json.dumps({"tool": "run_command"}),
                },
            ))
        out = ti._timeline(items)
        comps = [r for r in out if r["event_type"] == "TOOL_COMPLETED"]
        self.assertEqual(len(comps), n)

    def test_sequential_same_turn_parallel_siblings_with_starts_reconcile_in_timeline(
        self,
    ) -> None:
        """Sequential started parallel siblings sharing a coarse step timestamp reconcile cleanly."""
        import trace_inspector as ti

        def _mk(
            ts: float,
            et: str,
            inv: str,
            span: str,
            step: int | None,
            tool: str,
            cid: str,
            *,
            prov: bool = False,
        ) -> tuple[tuple[object, ...], dict[str, object]]:
            attrs: dict[str, object] = {}
            if step is not None:
                attrs["step_index"] = step
            if tool:
                attrs["tool_name"] = tool
            if cid:
                attrs["tool_call_id"] = cid
            if prov:
                attrs["transcript_pending"] = True
            return (
                (ts, "f", int(ts * 1000)),
                {
                    "event_type": et,
                    "invocation_id": inv,
                    "span_id": span,
                    "status": "OK",
                    "attributes": json.dumps(attrs),
                    "content": json.dumps({"tool": tool, "tool_call_id": cid}),
                },
            )

        cases = (
            ("distinct_ids_diff_tools", "run_command", "c1", "view_file", "c2"),
            ("distinct_ids_same_tool", "run_command", "c1", "run_command", "c2"),
            ("idless_incompatible_tools", "run_command", "", "view_file", ""),
        )
        for label, t1, id1, t2, id2 in cases:
            with self.subTest(case=label):
                items = [
                    _mk(9.0, "INVOCATION_STARTING", "inv-1", "i1", None, "", ""),
                    _mk(10.1, "TOOL_STARTING", "inv-1", "sp-1", 5, t1, id1),
                    _mk(11.2, "TOOL_COMPLETED", "inv-1", "sp-1", 5, t1, id1, prov=True),
                    _mk(11.3, "TOOL_STARTING", "inv-1", "sp-2", 5, t2, id2),
                    _mk(11.4, "TOOL_COMPLETED", "inv-1", "sp-2", 5, t2, id2, prov=True),
                    _mk(10.0, "TOOL_COMPLETED", "inv-1", "tx-1", 5, t1, ""),
                    _mk(10.0, "TOOL_COMPLETED", "inv-1", "tx-2", 5, t2, ""),
                ]
                out = ti._timeline(items)
                comps = [r for r in out if r["event_type"] == "TOOL_COMPLETED"]
                self.assertEqual(len(comps), 2)
                self.assertTrue(
                    all(
                        not json.loads(str(r["attributes"])).get("transcript_pending")
                        for r in comps
                    )
                )

        # Negative control: same-tool ID-less sequential retry still keeps earlier_end_at.
        retry_items = [
            _mk(9.0, "INVOCATION_STARTING", "inv-1", "i1", None, "", ""),
            _mk(10.1, "TOOL_STARTING", "inv-1", "sp-1", 5, "run_command", ""),
            _mk(11.2, "TOOL_COMPLETED", "inv-1", "sp-1", 5, "run_command", "", prov=True),
            _mk(11.3, "TOOL_STARTING", "inv-1", "sp-2", 5, "run_command", ""),
            _mk(11.4, "TOOL_COMPLETED", "inv-1", "sp-2", 5, "run_command", "", prov=True),
            _mk(10.0, "TOOL_COMPLETED", "inv-1", "tx-1", 5, "run_command", ""),
        ]
        retry_out = ti._timeline(retry_items)
        retry_comps = [r for r in retry_out if r["event_type"] == "TOOL_COMPLETED"]
        self.assertEqual(len(retry_comps), 2)
        retry_prov = [
            r
            for r in retry_comps
            if json.loads(str(r["attributes"])).get("transcript_pending")
        ]
        self.assertEqual(len(retry_prov), 1)
        self.assertEqual(retry_prov[0]["span_id"], "sp-2")

    def test_step_call_index_handles_non_monotonic_late_tool_starting_skew(
        self,
    ) -> None:
        """Non-monotonic start timestamps from skewed TOOL_STARTING do not skip earlier next_ats."""
        import trace_inspector as ti

        c0 = ti._HookCall(
            inv="inv-1",
            step=5,
            span_id="s0",
            tool_name="run_command",
            tool_call_id="",
            turn_start_at=9.0,
            first_step=1,
            prev_turn_at=0.0,
            earlier_end_at=0.0,
            started=True,
            start_key=(10.0, "f", 1),
            end_key=(10.5, "f", 2),
        )
        c1 = ti._HookCall(
            inv="inv-1",
            step=5,
            span_id="s1",
            tool_name="run_command",
            tool_call_id="",
            turn_start_at=9.0,
            first_step=1,
            prev_turn_at=0.0,
            earlier_end_at=0.0,
            started=True,
            start_key=(15.0, "f", 5),
            end_key=(11.0, "f", 3),
        )
        c2 = ti._HookCall(
            inv="inv-1",
            step=5,
            span_id="s2",
            tool_name="view_file",
            tool_call_id="",
            turn_start_at=9.0,
            first_step=1,
            prev_turn_at=0.0,
            earlier_end_at=0.0,
            started=True,
            start_key=(10.2, "f", 4),
            end_key=(11.2, "f", 6),
        )
        c3 = ti._HookCall(
            inv="inv-1",
            step=5,
            span_id="s3",
            tool_name="run_command",
            tool_call_id="",
            turn_start_at=9.0,
            first_step=1,
            prev_turn_at=0.0,
            earlier_end_at=0.0,
            started=True,
            start_key=(11.4, "f", 7),
            end_key=(11.5, "f", 8),
        )
        idx = ti._StepCallIndex([c0, c1, c2, c3])
        self.assertEqual(idx.next_ats[0], c1.max_at)
        self.assertEqual(idx.next_ats[1], c3.max_at)

    def test_promoted_unattributed_tool_starting_migrates_unpassed_invocation(
        self,
    ) -> None:
        """Promoting an unattributed TOOL_STARTING onto an invocation migrates unpassed tracking."""
        import trace_inspector as ti

        def _mk(
            ts: float,
            seq: int,
            et: str,
            inv: str,
            span: str,
            step: int | None,
            tool: str,
            cid: str = "",
            *,
            prov: bool = False,
        ) -> tuple[tuple[object, ...], dict[str, object]]:
            attrs: dict[str, object] = {}
            if step is not None:
                attrs["step_index"] = step
            if tool:
                attrs["tool_name"] = tool
            if cid:
                attrs["tool_call_id"] = cid
            if prov:
                attrs["transcript_pending"] = True
            return (
                (ts, "f", seq),
                {
                    "event_type": et,
                    "invocation_id": inv,
                    "span_id": span,
                    "status": "OK",
                    "attributes": json.dumps(attrs),
                    "content": json.dumps({"tool": tool, "tool_call_id": cid}),
                },
            )

        items = [
            _mk(9.0, 0, "INVOCATION_STARTING", "inv-1", "i1", None, ""),
            _mk(10.0, 1, "TOOL_STARTING", "", "sp-1", 5, "run_command", "c1"),
            _mk(10.5, 2, "TOOL_COMPLETED", "inv-1", "sp-1", 5, "run_command", "c1", prov=True),
            _mk(10.8, 3, "TOOL_STARTING", "inv-1", "sp-2", 5, "view_file", "c2"),
            _mk(11.0, 4, "TOOL_COMPLETED", "inv-1", "sp-2", 5, "view_file", "c2", prov=True),
            _mk(10.0, 5, "TOOL_COMPLETED", "inv-1", "tx-1", 5, "run_command", ""),
            _mk(10.0, 6, "TOOL_COMPLETED", "inv-1", "tx-2", 5, "view_file", ""),
        ]
        out = ti._timeline(items)
        comps = [r for r in out if r["event_type"] == "TOOL_COMPLETED"]
        self.assertEqual(len(comps), 2)
        self.assertTrue(
            all(
                not json.loads(str(r["attributes"])).get("transcript_pending")
                for r in comps
            )
        )


        # Also verify a delayed transcript flush attributed to a later turn
        # still reconciles sp-1 (proving sp-1 was not falsely marked passed by
        # its same-invocation parallel sibling sp-2 after inv promotion).
        delayed_items = [
            _mk(9.0, 0, "INVOCATION_STARTING", "inv-1", "i1", None, ""),
            _mk(10.0, 1, "TOOL_STARTING", "", "sp-1", 5, "run_command", "c1"),
            _mk(10.5, 2, "TOOL_COMPLETED", "inv-1", "sp-1", 5, "run_command", "c1", prov=True),
            _mk(10.8, 3, "TOOL_STARTING", "inv-1", "sp-2", 5, "view_file", "c2"),
            _mk(11.0, 4, "TOOL_COMPLETED", "inv-1", "sp-2", 5, "view_file", "c2", prov=True),
            _mk(10.0, 5, "TOOL_COMPLETED", "inv-2", "tx-1", 5, "run_command", ""),
            _mk(10.0, 6, "TOOL_COMPLETED", "inv-1", "tx-2", 5, "view_file", ""),
        ]
        delayed_out = ti._timeline(delayed_items)
        delayed_comps = [r for r in delayed_out if r["event_type"] == "TOOL_COMPLETED"]
        self.assertEqual(len(delayed_comps), 2)
        self.assertTrue(
            all(
                not json.loads(str(r["attributes"])).get("transcript_pending")
                for r in delayed_comps
            )
        )

    def test_promoted_unattributed_and_wildcard_hooks_do_not_poison_earlier_end(
        self,
    ) -> None:
        """Promoting inv or wildcard tool identity clears stale earlier_end_at trackers (>1s offset)."""
        import trace_inspector as ti

        def _mk(
            ts: float,
            seq: int,
            et: str,
            inv: str,
            span: str,
            step: int | None,
            tool: str,
            cid: str = "",
            prov: bool = False,
        ) -> tuple[tuple[float, str, int], dict[str, Any]]:
            attrs: dict[str, Any] = {}
            if step is not None:
                attrs["step_index"] = step
            if tool:
                attrs["tool_name"] = tool
            if cid:
                attrs["tool_call_id"] = cid
            if prov:
                attrs["transcript_pending"] = True
            return (
                (ts, "f", seq),
                {
                    "event_type": et,
                    "invocation_id": inv,
                    "span_id": span,
                    "status": "OK",
                    "attributes": json.dumps(attrs),
                    "content": json.dumps({"tool": tool, "tool_call_id": cid}),
                },
            )

        # Case A: unattributed TOOL_STARTING promoted by attributed provisional.
        items_a = [
            _mk(9.0, 0, "INVOCATION_STARTING", "inv-1", "i1", None, ""),
            _mk(11.2, 1, "TOOL_STARTING", "", "sp-1", 5, "run_command", "c1"),
            _mk(11.5, 2, "TOOL_COMPLETED", "inv-1", "sp-1", 5, "run_command", "c1", prov=True),
            _mk(11.8, 3, "TOOL_STARTING", "inv-1", "sp-2", 5, "view_file", "c2"),
            _mk(11.9, 4, "TOOL_COMPLETED", "inv-1", "sp-2", 5, "view_file", "c2", prov=True),
            _mk(10.0, 5, "TOOL_COMPLETED", "inv-1", "tx-1", 5, "run_command", ""),
            _mk(10.0, 6, "TOOL_COMPLETED", "inv-1", "tx-2", 5, "view_file", ""),
        ]
        # Case B: unattributed provisional promoted by attributed late TOOL_STARTING.
        items_b = [
            _mk(9.0, 0, "INVOCATION_STARTING", "inv-1", "i1", None, ""),
            _mk(11.2, 1, "TOOL_COMPLETED", "", "sp-1", 5, "run_command", "c1", prov=True),
            _mk(11.5, 2, "TOOL_STARTING", "inv-1", "sp-1", 5, "run_command", "c1"),
            _mk(11.8, 3, "TOOL_STARTING", "inv-1", "sp-2", 5, "view_file", "c2"),
            _mk(11.9, 4, "TOOL_COMPLETED", "inv-1", "sp-2", 5, "view_file", "c2", prov=True),
            _mk(10.0, 5, "TOOL_COMPLETED", "inv-1", "tx-1", 5, "run_command", ""),
            _mk(10.0, 6, "TOOL_COMPLETED", "inv-1", "tx-2", 5, "view_file", ""),
        ]
        # Case C: attributed wildcard provisional upgraded by late TOOL_STARTING.
        items_c = [
            _mk(9.0, 0, "INVOCATION_STARTING", "inv-1", "i1", None, ""),
            _mk(11.2, 1, "TOOL_COMPLETED", "inv-1", "sp-1", 5, "", "", prov=True),
            _mk(11.5, 2, "TOOL_STARTING", "inv-1", "sp-1", 5, "run_command", "c1"),
            _mk(11.8, 3, "TOOL_STARTING", "inv-1", "sp-2", 5, "view_file", "c2"),
            _mk(11.9, 4, "TOOL_COMPLETED", "inv-1", "sp-2", 5, "view_file", "c2", prov=True),
            _mk(10.0, 5, "TOOL_COMPLETED", "inv-1", "tx-1", 5, "run_command", ""),
            _mk(10.0, 6, "TOOL_COMPLETED", "inv-1", "tx-2", 5, "view_file", ""),
        ]
        for label, items in (("start_to_prov", items_a), ("prov_to_start", items_b), ("wildcard_upgrade", items_c)):
            with self.subTest(case=label):
                out = ti._timeline(items)
                comps = [r for r in out if r["event_type"] == "TOOL_COMPLETED"]
                self.assertEqual(len(comps), 2)
                self.assertTrue(
                    all(
                        not json.loads(str(r["attributes"])).get("transcript_pending")
                        for r in comps
                    )
                )

        # Negative control: when an actual unattributed call stays unpromoted on
        # step 5 at 11.2s, a later inv-1 sibling at 11.8s must still reject an
        # older 10.0s transcript row from before that unattributed call.
        items_unpromoted = [
            _mk(9.0, 0, "INVOCATION_STARTING", "inv-1", "i1", None, ""),
            _mk(11.2, 1, "TOOL_STARTING", "", "sp-unattr", 5, "run_command", "c0"),
            _mk(11.8, 2, "TOOL_STARTING", "inv-1", "sp-2", 5, "view_file", "c2"),
            _mk(11.9, 3, "TOOL_COMPLETED", "inv-1", "sp-2", 5, "view_file", "c2", prov=True),
            _mk(10.0, 4, "TOOL_COMPLETED", "inv-1", "tx-2", 5, "view_file", ""),
        ]
        out_unpromoted = ti._timeline(items_unpromoted)
        leftovers = [
            r
            for r in out_unpromoted
            if r["event_type"] == "TOOL_COMPLETED"
            and json.loads(str(r["attributes"])).get("transcript_pending") is True
        ]
        self.assertEqual([r["span_id"] for r in leftovers], ["sp-2"])

    def test_failure_override_1to1_matching_and_zero_exit_clearing(self) -> None:
        """Overrides match 1-to-1 by span/step/tool, consume duplicates, and clear exit_code=0."""
        import trace_inspector as ti

        def _row(
            ts: float,
            seq: int,
            inv: str,
            span: str,
            step: int,
            tool: str,
            cid: str,
            *,
            status: str = "OK",
            exit_code: int | None = None,
            override: bool = False,
            error_msg: str | None = None,
        ) -> tuple[tuple[float, str, int], dict[str, Any]]:
            attrs: dict[str, Any] = {
                "step_index": step,
                "tool_name": tool,
                "tool_call_id": cid,
            }
            content: dict[str, Any] = {"tool": tool, "tool_call_id": cid}
            if exit_code is not None:
                attrs["exit_code"] = exit_code
                content["exit_code"] = exit_code
            if override:
                attrs["hook_failure_override"] = True
            return (
                (ts, "f", seq),
                {
                    "event_type": "TOOL_COMPLETED",
                    "invocation_id": inv,
                    "span_id": span,
                    "status": status,
                    "error_message": error_msg,
                    "attributes": json.dumps(attrs),
                    "content": json.dumps(content),
                },
            )

        items = [
            _row(10.0, 1, "inv-1", "sp-1", 5, "run_command", "cid-dup", exit_code=0),
            _row(10.5, 2, "inv-1", "sp-2", 6, "run_command", "cid-dup", exit_code=0),
            _row(
                10.6,
                3,
                "inv-1",
                "sp-2",
                6,
                "run_command",
                "cid-dup",
                status="ERROR",
                override=True,
                error_msg="Command timed out",
            ),
            # Duplicate override for sp-2 must be consumed with zero ghost rows.
            _row(
                10.7,
                4,
                "inv-1",
                "sp-2",
                6,
                "run_command",
                "cid-dup",
                status="ERROR",
                override=True,
                error_msg="Command timed out",
            ),
        ]
        out = ti._timeline(items)
        comps = [r for r in out if r["event_type"] == "TOOL_COMPLETED"]
        self.assertEqual(len(comps), 2)
        by_span = {r["span_id"]: r for r in comps}
        self.assertEqual(by_span["sp-1"]["status"], "OK")
        self.assertEqual(
            json.loads(str(by_span["sp-1"]["attributes"])).get("exit_code"), 0
        )
        self.assertEqual(by_span["sp-2"]["status"], "ERROR")
        self.assertIn("timed out", str(by_span["sp-2"].get("error_message") or ""))
        self.assertNotIn("exit_code", json.loads(str(by_span["sp-2"]["attributes"])))
        self.assertNotIn("exit_code", json.loads(str(by_span["sp-2"]["content"])))

        # Same-step (step=5) conflicting spans sharing tool_call_id must NOT merge.
        same_step_items = [
            _row(10.0, 1, "inv-1", "sp-2", 5, "run_command", "cid-dup", exit_code=0),
            _row(
                10.5,
                2,
                "inv-1",
                "sp-1",
                5,
                "run_command",
                "cid-dup",
                status="ERROR",
                override=True,
                error_msg="attempt 1 failed",
            ),
        ]
        same_step_out = ti._timeline(same_step_items)
        same_step_by_span = {
            r["span_id"]: r
            for r in same_step_out
            if r["event_type"] == "TOOL_COMPLETED"
        }
        self.assertEqual(len(same_step_by_span), 2)
        self.assertEqual(same_step_by_span["sp-2"]["status"], "OK")
        self.assertEqual(
            json.loads(str(same_step_by_span["sp-2"]["attributes"])).get("exit_code"), 0
        )
        self.assertEqual(same_step_by_span["sp-1"]["status"], "ERROR")

        # Unattributed legacy row (inv == "", span == "") cannot steal a later
        # invocation-scoped override via call_id-only fallback.
        unattr_items = [
            _row(10.0, 1, "", "", 5, "run_command", "cid-dup", exit_code=0),
            _row(
                20.0,
                2,
                "inv-2",
                "sp-inv2",
                5,
                "run_command",
                "cid-dup",
                status="ERROR",
                override=True,
                error_msg="turn 2 fail",
            ),
        ]
        unattr_out = ti._timeline(unattr_items)
        unattr_comps = [r for r in unattr_out if r["event_type"] == "TOOL_COMPLETED"]
        self.assertEqual(len(unattr_comps), 2)
        self.assertEqual(unattr_comps[0]["status"], "OK")
        self.assertEqual(unattr_comps[1]["status"], "ERROR")
        self.assertEqual(unattr_comps[1]["span_id"], "sp-inv2")

    def test_same_invocation_reconciled_provisional_hidden_despite_outcome_mismatch(
        self,
    ) -> None:
        """Provisional row reconciled under same invocation+span/id is hidden even if outcome differs."""
        import trace_inspector as ti

        items = [
            (
                (10.0, "f", 1),
                {
                    "event_type": "INVOCATION_STARTING",
                    "invocation_id": "inv-1",
                    "span_id": "i1",
                    "attributes": "{}",
                    "content": "{}",
                },
            ),
            (
                (10.2, "f", 2),
                {
                    "event_type": "TOOL_COMPLETED",
                    "invocation_id": "inv-1",
                    "span_id": "sp-same",
                    "status": "OK",
                    "attributes": json.dumps(
                        {
                            "step_index": 5,
                            "tool_name": "run_command",
                            "tool_call_id": "c-1",
                            "exit_code": 0,
                            "transcript_pending": True,
                        }
                    ),
                    "content": json.dumps(
                        {"tool": "run_command", "tool_call_id": "c-1", "exit_code": 0}
                    ),
                },
            ),
            (
                (10.4, "f", 3),
                {
                    "event_type": "TOOL_COMPLETED",
                    "invocation_id": "inv-1",
                    "span_id": "sp-same",
                    "status": "ERROR",
                    "error_message": "Command exited with code 1",
                    "attributes": json.dumps(
                        {
                            "step_index": 5,
                            "tool_name": "command_status",
                            "tool_call_id": "c-1",
                            "exit_code": 1,
                        }
                    ),
                    "content": json.dumps(
                        {"tool": "command_status", "tool_call_id": "c-1", "exit_code": 1}
                    ),
                },
            ),
        ]
        out = ti._timeline(items)
        comps = [r for r in out if r["event_type"] == "TOOL_COMPLETED"]
        self.assertEqual(len(comps), 1)
        self.assertEqual(comps[0]["status"], "ERROR")
        self.assertNotIn("transcript_pending", json.loads(str(comps[0]["attributes"])))

        # Non-command tool (read_file): OK provisional reconciled with ERROR transcript row.
        rf_items = [
            items[0],
            (
                (10.2, "f", 2),
                {
                    "event_type": "TOOL_COMPLETED",
                    "invocation_id": "inv-1",
                    "span_id": "sp-rf",
                    "status": "OK",
                    "attributes": json.dumps(
                        {
                            "step_index": 6,
                            "tool_name": "read_file",
                            "tool_call_id": "rf-1",
                            "transcript_pending": True,
                        }
                    ),
                    "content": json.dumps({"tool": "read_file", "tool_call_id": "rf-1"}),
                },
            ),
            (
                (10.4, "f", 3),
                {
                    "event_type": "TOOL_COMPLETED",
                    "invocation_id": "inv-1",
                    "span_id": "sp-rf",
                    "status": "ERROR",
                    "error_message": "file not found",
                    "attributes": json.dumps(
                        {
                            "step_index": 6,
                            "tool_name": "read_file",
                            "tool_call_id": "rf-1",
                        }
                    ),
                    "content": json.dumps({"tool": "read_file", "tool_call_id": "rf-1"}),
                },
            ),
        ]
        rf_out = ti._timeline(rf_items)
        rf_comps = [r for r in rf_out if r["event_type"] == "TOOL_COMPLETED"]
        self.assertEqual(len(rf_comps), 1)
        self.assertEqual(rf_comps[0]["status"], "ERROR")
        self.assertNotIn("transcript_pending", json.loads(str(rf_comps[0]["attributes"])))

    def test_same_turn_retry_with_distinct_spans_kept_and_ordered(self) -> None:
        """Same-turn retry sharing tool_call_id with distinct spans keeps both calls visible and ordered."""
        import trace_inspector as ti

        def _ev(
            ts: float,
            seq: int,
            et: str,
            span: str,
            *,
            status: str = "OK",
            pending: bool = False,
            exit_code: int | None = None,
            tag: str = "",
        ) -> tuple[tuple[float, str, int], dict[str, Any]]:
            attrs: dict[str, Any] = {
                "step_index": 5,
                "tool_name": "run_command",
                "tool_call_id": "cid-retry",
            }
            if pending:
                attrs["transcript_pending"] = True
            if exit_code is not None:
                attrs["exit_code"] = exit_code
            content: dict[str, Any] = {
                "tool": "run_command",
                "tool_call_id": "cid-retry",
            }
            if tag:
                content["result"] = tag
            return (
                (ts, "f", seq),
                {
                    "event_type": et,
                    "invocation_id": "inv-1",
                    "span_id": span,
                    "status": status,
                    "attributes": json.dumps(attrs),
                    "content": json.dumps(content),
                },
            )

        begin = (
            (10.0, "f", 1),
            {
                "event_type": "INVOCATION_STARTING",
                "invocation_id": "inv-1",
                "span_id": "i1",
                "attributes": "{}",
                "content": "{}",
            },
        )

        # (a) Attempt 1 reconciled OK + Attempt 2 provisional ERROR -> prov-2 stays visible.
        out_a = ti._timeline(
            [
                begin,
                _ev(10.1, 2, "TOOL_STARTING", "sp-1"),
                _ev(10.2, 3, "TOOL_COMPLETED", "sp-1", status="OK", exit_code=0, tag="tx-1"),
                _ev(10.3, 4, "TOOL_STARTING", "sp-2"),
                _ev(10.4, 5, "TOOL_COMPLETED", "sp-2", status="ERROR", pending=True, exit_code=2, tag="prov-2"),
            ]
        )
        comps_a = [r for r in out_a if r["event_type"] == "TOOL_COMPLETED"]
        self.assertEqual([(r["span_id"], r["status"]) for r in comps_a], [("sp-1", "OK"), ("sp-2", "ERROR")])

        # (b) Both provisional, only tx-2 present -> prov-1 stays visible, prov-2 hidden.
        out_b = ti._timeline(
            [
                begin,
                _ev(10.1, 2, "TOOL_STARTING", "sp-1"),
                _ev(10.2, 3, "TOOL_COMPLETED", "sp-1", status="ERROR", pending=True, exit_code=2, tag="prov-1"),
                _ev(10.3, 4, "TOOL_STARTING", "sp-2"),
                _ev(10.4, 5, "TOOL_COMPLETED", "sp-2", status="OK", pending=True, exit_code=0, tag="prov-2"),
                _ev(10.5, 6, "TOOL_COMPLETED", "sp-2", status="OK", exit_code=0, tag="tx-2"),
            ]
        )
        comps_b = [r for r in out_b if r["event_type"] == "TOOL_COMPLETED"]
        self.assertEqual(
            [
                (r["span_id"], json.loads(str(r["content"])).get("result"))
                for r in comps_b
            ],
            [("sp-1", "prov-1"), ("sp-2", "tx-2")],
        )

        # (c) Both transcript rows present -> tx-1 ordered before tx-2.
        out_c = ti._timeline(
            [
                begin,
                _ev(10.1, 2, "TOOL_STARTING", "sp-1"),
                _ev(10.2, 3, "TOOL_COMPLETED", "sp-1", status="ERROR", pending=True, exit_code=2, tag="prov-1"),
                _ev(10.3, 4, "TOOL_STARTING", "sp-2"),
                _ev(10.4, 5, "TOOL_COMPLETED", "sp-2", status="OK", pending=True, exit_code=0, tag="prov-2"),
                _ev(10.5, 6, "TOOL_COMPLETED", "sp-1", status="ERROR", exit_code=2, tag="tx-1"),
                _ev(10.6, 7, "TOOL_COMPLETED", "sp-2", status="OK", exit_code=0, tag="tx-2"),
            ]
        )
        comps_c = [r for r in out_c if r["event_type"] == "TOOL_COMPLETED"]
        self.assertEqual(
            [
                (r["span_id"], json.loads(str(r["content"])).get("result"))
                for r in comps_c
            ],
            [("sp-1", "tx-1"), ("sp-2", "tx-2")],
        )

    def test_step_type_family_compatibility_deduplicates_provisional_rows(
        self,
    ) -> None:
        """Known step-type families and unknown step types deduplicate without hiding conflicts."""
        ti = _trace_inspector()
        begin = (
            (10.0, "f", 1),
            {
                "event_type": "INVOCATION_STARTING",
                "invocation_id": "inv-1",
                "span_id": "i1",
                "attributes": "{}",
                "content": "{}",
            },
        )

        def _pair(
            hook_tool: str,
            tx_step_type: str,
            tx_tool: str,
        ) -> list[dict[str, Any]]:
            prov = (
                (10.2, "f", 2),
                {
                    "event_type": "TOOL_COMPLETED",
                    "invocation_id": "inv-1",
                    "span_id": f"sp-{hook_tool}",
                    "status": "OK",
                    "attributes": json.dumps({
                        "tool_name": hook_tool,
                        "step_index": 2,
                        "transcript_pending": True,
                        "source": "hook",
                    }),
                    "content": json.dumps({"tool": hook_tool}),
                },
            )
            tx = (
                (10.1, "f", 3),
                {
                    "event_type": "TOOL_COMPLETED",
                    "invocation_id": "inv-1",
                    "span_id": f"tx-{tx_tool}",
                    "status": "OK",
                    "attributes": json.dumps({
                        "tool_name": tx_tool,
                        "step_type": tx_step_type,
                        "step_index": 2,
                        "source": "transcript",
                    }),
                    "content": json.dumps({"tool": tx_tool, "result": "ok"}),
                },
            )
            out = ti._timeline([begin, prov, tx])
            return [r for r in out if r["event_type"] == "TOOL_COMPLETED"]

        for hook_tool, tx_step_type, tx_tool in (
            ("list_dir", "LIST_DIRECTORY", "list_directory"),
            ("write_to_file", "CODE_ACTION", "code_action"),
            ("edit_file", "CODE_ACTION", "code_action"),
            ("call_mcp_tool", "MCP_TOOL", "mcp_tool"),
            ("custom_mcp_query", "MCP_TOOL", "mcp_tool"),
            ("my_widget", "CUSTOM_WIDGET", "custom_widget"),
        ):
            with self.subTest(compat=(hook_tool, tx_step_type, tx_tool)):
                comps = _pair(hook_tool, tx_step_type, tx_tool)
                self.assertEqual(len(comps), 1)
                self.assertEqual(comps[0]["span_id"], f"tx-{tx_tool}")

        for hook_tool, tx_step_type, tx_tool in (
            ("write_to_file", "RUN_COMMAND", "run_command"),
            ("read_file", "MCP_TOOL", "mcp_tool"),
            ("run_command", "MCP_TOOL", "mcp_tool"),
            ("edit_file", "CODE_ACTION", "write_file"),
        ):
            with self.subTest(conflict=(hook_tool, tx_step_type, tx_tool)):
                comps = _pair(hook_tool, tx_step_type, tx_tool)
                self.assertEqual(len(comps), 2)

    def test_tool_compat_aliases_and_step_call_index_family_bucketing(
        self,
    ) -> None:
        """Tool alias pairs deduplicate and family bucketing separates consecutive calls."""
        ti = _trace_inspector()
        begin = (
            (10.0, "f", 1),
            {
                "event_type": "INVOCATION_STARTING",
                "invocation_id": "inv-1",
                "span_id": "i1",
                "attributes": "{}",
                "content": "{}",
            },
        )

        def _pair(
            hook_tool: str,
            tx_step_type: str,
            tx_tool: str,
        ) -> list[dict[str, Any]]:
            prov = (
                (10.2, "f", 2),
                {
                    "event_type": "TOOL_COMPLETED",
                    "invocation_id": "inv-1",
                    "span_id": f"sp-{hook_tool}",
                    "status": "OK",
                    "attributes": json.dumps({
                        "tool_name": hook_tool,
                        "step_index": 2,
                        "transcript_pending": True,
                        "source": "hook",
                    }),
                    "content": json.dumps({"tool": hook_tool}),
                },
            )
            tx = (
                (10.1, "f", 3),
                {
                    "event_type": "TOOL_COMPLETED",
                    "invocation_id": "inv-1",
                    "span_id": f"tx-{tx_tool}",
                    "status": "OK",
                    "attributes": json.dumps({
                        "tool_name": tx_tool,
                        "step_type": tx_step_type,
                        "step_index": 2,
                        "source": "transcript",
                    }),
                    "content": json.dumps({"tool": tx_tool, "result": "ok"}),
                },
            )
            out = ti._timeline([begin, prov, tx])
            return [r for r in out if r["event_type"] == "TOOL_COMPLETED"]

        for hook_tool, tx_step_type, tx_tool in (
            ("grep_search", "CODE_SEARCH", "code_search"),
            ("code_search", "GREP_SEARCH", "grep_search"),
            ("mcp_query", "CALL_MCP_TOOL", "call_mcp_tool"),
            ("write_file", "WRITE_TO_FILE", "write_to_file"),
        ):
            with self.subTest(alias=(hook_tool, tx_step_type, tx_tool)):
                comps = _pair(hook_tool, tx_step_type, tx_tool)
                self.assertEqual(len(comps), 1)
                self.assertEqual(comps[0]["span_id"], f"tx-{tx_tool}")

        def _hc(
            span_id: str,
            tool_name: str,
            start_at: float,
            end_at: float,
            seq: int,
            earlier_end_at: float = 0.0,
        ) -> Any:
            return ti._HookCall(
                inv="inv-1",
                step=2,
                span_id=span_id,
                tool_name=tool_name,
                tool_call_id="",
                turn_start_at=100.0,
                first_step=1,
                prev_turn_at=0.0,
                earlier_end_at=earlier_end_at,
                started=True,
                start_key=(start_at, seq),
                end_key=(end_at, seq + 1),
            )

        idx_ca = ti._StepCallIndex([
            _hc("sp1", "write_to_file", 101.0, 102.0, 0),
            _hc("sp2", "code_action", 105.0, 106.0, 2, earlier_end_at=102.0),
        ])
        self.assertEqual(idx_ca.next_ats, [106.0, None])

        idx_mcp = ti._StepCallIndex([
            _hc("sp1", "custom_mcp", 101.0, 102.0, 0),
            _hc("sp2", "mcp_tool", 105.0, 106.0, 2, earlier_end_at=102.0),
        ])
        self.assertEqual(idx_mcp.next_ats, [106.0, None])

        idx_distinct_mcp = ti._StepCallIndex([
            _hc("sp1", "mcp_alpha", 101.0, 102.0, 0),
            _hc("sp2", "mcp_beta", 105.0, 106.0, 2),
        ])
        self.assertEqual(idx_distinct_mcp.next_ats, [None, None])

        idx_distinct_ca = ti._StepCallIndex([
            _hc("sp1", "write_file", 101.0, 102.0, 0),
            _hc("sp2", "edit_file", 105.0, 106.0, 2),
        ])
        self.assertEqual(idx_distinct_ca.next_ats, [None, None])

        # Full _timeline: consecutive write_to_file -> code_action at step 2;
        # an unattributed ID-less CODE_ACTION transcript row after Call 2 matches
        # Call 2 (preserving Call 1's provisional row) rather than stealing Call 1.
        out = ti._timeline([
            (
                (100.0, "f", 1),
                {
                    "event_type": "INVOCATION_STARTING",
                    "invocation_id": "inv-1",
                    "span_id": "i1",
                    "attributes": "{}",
                    "content": "{}",
                },
            ),
            (
                (101.0, "f", 2),
                {
                    "event_type": "TOOL_STARTING",
                    "invocation_id": "inv-1",
                    "span_id": "sp-1",
                    "attributes": json.dumps(
                        {"tool_name": "write_to_file", "step_index": 2, "source": "hook"}
                    ),
                    "content": json.dumps({"tool": "write_to_file"}),
                },
            ),
            (
                (102.0, "f", 3),
                {
                    "event_type": "TOOL_COMPLETED",
                    "invocation_id": "inv-1",
                    "span_id": "sp-1",
                    "status": "OK",
                    "attributes": json.dumps({
                        "tool_name": "write_to_file",
                        "step_index": 2,
                        "transcript_pending": True,
                        "source": "hook",
                    }),
                    "content": json.dumps({"tool": "write_to_file", "result": "prov-1"}),
                },
            ),
            (
                (105.0, "f", 4),
                {
                    "event_type": "TOOL_STARTING",
                    "invocation_id": "inv-1",
                    "span_id": "sp-2",
                    "attributes": json.dumps(
                        {"tool_name": "code_action", "step_index": 2, "source": "hook"}
                    ),
                    "content": json.dumps({"tool": "code_action"}),
                },
            ),
            (
                (106.0, "f", 5),
                {
                    "event_type": "TOOL_COMPLETED",
                    "invocation_id": "inv-1",
                    "span_id": "sp-2",
                    "status": "OK",
                    "attributes": json.dumps({
                        "tool_name": "code_action",
                        "step_index": 2,
                        "transcript_pending": True,
                        "source": "hook",
                    }),
                    "content": json.dumps({"tool": "code_action", "result": "prov-2"}),
                },
            ),
            (
                (106.0, "f", 6),
                {
                    "event_type": "TOOL_COMPLETED",
                    "invocation_id": "",
                    "span_id": "tx-2",
                    "status": "OK",
                    "attributes": json.dumps({
                        "tool_name": "code_action",
                        "step_type": "CODE_ACTION",
                        "step_index": 2,
                        "source": "transcript",
                    }),
                    "content": json.dumps({"tool": "code_action", "result": "tx-2"}),
                },
            ),
        ])
        comps = [r for r in out if r["event_type"] == "TOOL_COMPLETED"]
        self.assertEqual(
            [
                (
                    r["span_id"],
                    bool(json.loads(str(r["attributes"])).get("transcript_pending")),
                    json.loads(str(r["content"])).get("result"),
                )
                for r in comps
            ],
            [("sp-1", True, "prov-1"), ("tx-2", False, "tx-2")],
        )

    def test_post_stop_step_picked_up_in_next_turn_dedups_by_exact_span_and_call_id(
        self,
    ) -> None:
        shared_span = "aaaa1111bbbb2222"
        rows = [
            _live_row(
                "begin1",
                "INVOCATION_STARTING",
                "22:13:20.100000",
                inv="inv-1",
                initial_num_steps=0,
            ),
            {
                **_live_row(
                    "start1",
                    "TOOL_STARTING",
                    "22:13:21.100000",
                    inv="inv-1",
                    step_index=2,
                    tool_name="run_command",
                    tool_call_id="cid-late-stop",
                ),
                "span_id": shared_span,
            },
            {
                **_live_row(
                    "prov1",
                    "TOOL_COMPLETED",
                    "22:13:21.500000",
                    inv="inv-1",
                    step_index=2,
                    tool_name="run_command",
                    tool_call_id="cid-late-stop",
                    transcript_pending=True,
                ),
                "span_id": shared_span,
            },
            _live_row("done1", "INVOCATION_COMPLETED", "22:13:22.000000", inv="inv-1"),
            _live_row(
                "begin2",
                "INVOCATION_STARTING",
                "22:13:30.100000",
                inv="inv-2",
                initial_num_steps=2,
            ),
            {
                **_live_row(
                    "tx1-late",
                    "TOOL_COMPLETED",
                    "22:13:21",
                    inv="inv-2",
                    step_index=2,
                    tool_name="run_command",
                    tool_call_id="cid-late-stop",
                ),
                "span_id": shared_span,
            },
        ]
        self._write_dry_envelope(rows, "outbox-1-post-stop-next-turn.json")
        payload = self._main_json(["inspect"])
        self.assertEqual(payload["provisional_hidden"], 1)
        tool_comps = [
            e["event_id"]
            for e in payload["events"]
            if e["event_type"] == "TOOL_COMPLETED"
        ]
        self.assertEqual(tool_comps, ["tx1-late"])

    def test_cross_turn_exact_span_id_prefers_same_inv_and_merges_late_override(
        self,
    ) -> None:
        """Cross-turn exact (span_id, tool_call_id) preserves Turn-1 errors and merges late overrides."""
        import trace_inspector as ti

        shared = "aaaa1111bbbb2222"

        def _mk(
            ts: float,
            eid: str,
            et: str,
            inv: str,
            *,
            span: str | None = None,
            step: int | None = None,
            tool: str | None = None,
            cid: str | None = None,
            status: str = "OK",
            error_msg: str | None = None,
            prov: bool = False,
            override: bool = False,
            init_steps: int | None = None,
            exit_code: int | None = None,
        ) -> tuple[tuple[float, str, float], dict[str, object]]:
            attrs: dict[str, object] = {}
            if step is not None:
                attrs["step_index"] = step
            if tool is not None:
                attrs["tool_name"] = tool
            if cid is not None:
                attrs["tool_call_id"] = cid
            if prov:
                attrs["transcript_pending"] = True
            if override:
                attrs["hook_failure_override"] = True
            if init_steps is not None:
                attrs["initial_num_steps"] = init_steps
            if exit_code is not None:
                attrs["exit_code"] = exit_code
            row: dict[str, object] = {
                "event_id": eid,
                "event_type": et,
                "invocation_id": inv,
                "span_id": span or eid,
                "status": status,
                "attributes": json.dumps(attrs),
                "content": json.dumps(
                    {
                        **({"tool": tool} if tool else {}),
                        **({"tool_call_id": cid} if cid else {}),
                        **({"exit_code": exit_code} if exit_code is not None else {}),
                    }
                ),
            }
            if error_msg is not None:
                row["error_message"] = error_msg
            return ((ts, "f", ts), row)

        with self.subTest(case="colliding_span_id_keeps_turn1_error_and_turn2_order"):
            items_collide = [
                _mk(10.0, "b1", "INVOCATION_STARTING", "inv-1", init_steps=0),
                _mk(11.0, "s1", "TOOL_STARTING", "inv-1", span=shared, step=2, tool="run_command", cid="c1"),
                _mk(11.5, "p1", "TOOL_COMPLETED", "inv-1", span=shared, step=2, tool="run_command", cid="c1", status="ERROR", prov=True),
                _mk(12.0, "d1", "INVOCATION_COMPLETED", "inv-1"),
                _mk(20.0, "b2", "INVOCATION_STARTING", "inv-2", init_steps=2),
                _mk(21.0, "s2", "TOOL_STARTING", "inv-2", span=shared, step=2, tool="run_command", cid="c1"),
                _mk(21.5, "p2", "TOOL_COMPLETED", "inv-2", span=shared, step=2, tool="run_command", cid="c1", status="OK", prov=True),
                _mk(21.0, "tx2", "TOOL_COMPLETED", "inv-2", span=shared, step=2, tool="run_command", cid="c1", status="OK", prov=False),
            ]
            out_collide = [
                (r["event_id"], r["invocation_id"], r["status"])
                for r in ti._timeline(items_collide)
            ]
            self.assertEqual(
                out_collide,
                [
                    ("b1", "inv-1", "OK"),
                    ("s1", "inv-1", "OK"),
                    ("p1", "inv-1", "ERROR"),
                    ("d1", "inv-1", "OK"),
                    ("b2", "inv-2", "OK"),
                    ("s2", "inv-2", "OK"),
                    ("tx2", "inv-2", "OK"),
                ],
            )

        with self.subTest(case="cross_turn_exact_span_id_does_not_hijack_other_invocation_override"):
            items_no_hijack = [
                _mk(10.0, "b1", "INVOCATION_STARTING", "inv-1", init_steps=0),
                _mk(11.0, "s1", "TOOL_STARTING", "inv-1", span=shared, step=2, tool="run_command", cid="c1"),
                _mk(11.5, "p1", "TOOL_COMPLETED", "inv-1", span=shared, step=2, tool="run_command", cid="c1", status="OK", prov=True),
                _mk(12.0, "d1", "INVOCATION_COMPLETED", "inv-1"),
                _mk(12.5, "ov1", "TOOL_COMPLETED", "inv-1", span=shared, step=2, tool="run_command", cid="c1", status="ERROR", error_msg="turn1 boom", override=True),
                _mk(20.0, "b2", "INVOCATION_STARTING", "inv-2", init_steps=0),
                _mk(21.0, "s2", "TOOL_STARTING", "inv-2", span=shared, step=2, tool="run_command", cid="c1"),
                _mk(21.5, "p2", "TOOL_COMPLETED", "inv-2", span=shared, step=2, tool="run_command", cid="c1", status="OK", prov=True),
                _mk(21.0, "tx2", "TOOL_COMPLETED", "inv-2", span=shared, step=2, tool="run_command", cid="c1", status="OK", prov=False),
            ]
            out_no_hijack = [
                (r["event_id"], r["invocation_id"], r["status"], r.get("error_message"))
                for r in ti._timeline(items_no_hijack)
                if r["event_type"] == "TOOL_COMPLETED"
            ]
            self.assertEqual(
                out_no_hijack,
                [
                    ("p1", "inv-1", "OK", None),
                    ("ov1", "inv-1", "ERROR", "turn1 boom"),
                    ("tx2", "inv-2", "OK", None),
                ],
            )

        with self.subTest(case="cross_turn_exact_span_id_provisional_ok_reconciles_late_error"):
            items_err = [
                _mk(10.0, "b1", "INVOCATION_STARTING", "inv-1", init_steps=0),
                _mk(11.0, "s1", "TOOL_STARTING", "inv-1", span=shared, step=2, tool="view_file", cid="cid-vf"),
                _mk(11.5, "p1", "TOOL_COMPLETED", "inv-1", span=shared, step=2, tool="view_file", cid="cid-vf", status="OK", prov=True),
                _mk(12.0, "d1", "INVOCATION_COMPLETED", "inv-1"),
                _mk(20.0, "b2", "INVOCATION_STARTING", "inv-2", init_steps=2),
                _mk(11.0, "tx1-err", "TOOL_COMPLETED", "inv-2", span=shared, step=2, tool="view_file", cid="cid-vf", status="ERROR", error_msg="not found", prov=False),
            ]
            out_err = [
                (r["event_id"], r["status"])
                for r in ti._timeline(items_err)
                if r["event_type"] == "TOOL_COMPLETED"
            ]
            self.assertEqual(out_err, [("tx1-err", "ERROR")])

    def test_seen_rows_cross_source_synthetic_turn_inv_deduplicates_without_conflating_turns(
        self,
    ) -> None:
        """Cross-source spool<->state dedup matches hook UUID to synthetic turn ID only."""
        ti = _trace_inspector()
        sid = "conv-xsrc"
        rk_user = schema.deterministic_event_id(sid, "USER_MESSAGE_RECEIVED", 0, "user")
        rk_tool = schema.deterministic_event_id(sid, "TOOL_COMPLETED", 2, "tool")

        def _make_rows(inv: str, *, spooled: bool) -> list[dict[str, Any]]:
            return [
                {
                    "event_id": rk_user,
                    "event_type": "USER_MESSAGE_RECEIVED",
                    "timestamp": "2026-12-02T09:00:01Z",
                    "session_id": sid,
                    "invocation_id": inv,
                    "span_id": "sp-u1" if spooled else "tx-u1",
                    "status": "OK",
                    "attributes": json.dumps({"step_index": 0}),
                    "content": json.dumps({"text": "hello"}),
                },
                {
                    "event_id": rk_tool,
                    "event_type": "TOOL_COMPLETED",
                    "timestamp": "2026-12-02T09:00:02Z",
                    "session_id": sid,
                    "invocation_id": inv,
                    "span_id": "sp-t1" if spooled else "tx-t1",
                    "status": "OK",
                    "attributes": json.dumps({
                        "step_index": 2,
                        "tool_name": "run_command",
                        "exit_code": 0,
                    }),
                    "content": json.dumps({"tool": "run_command", "exit_code": 0}),
                },
            ]

        def _make_opts() -> Any:
            return ti._ViewOptions(
                source="auto",
                transcript=None,
                session=sid,
                event_types=None,
                limit=20,
                mode="full",
                config_mode="full",
                mode_flag=None,
            )

        with self.subTest(case="spool_then_state_appears"):
            tr = ti._TailRun(_make_opts(), as_json=True, once=False)
            sel1 = ti._Selection(
                session_id=sid,
                kind="spool",
                paths=["spool.json"],
                rows=_make_rows("inv-hook-uuid-1", spooled=True),
                warnings=[],
                known=frozenset({sid}),
                epoch=0,
            )
            sel2 = ti._Selection(
                session_id=sid,
                kind="state",
                paths=["transcript.jsonl", "state.json"],
                rows=_make_rows(f"{sid}:inv-1", spooled=False),
                warnings=[],
                known=frozenset({sid}),
                epoch=0,
            )
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                tr.observe(sel1, 10)
                after_poll1 = (tr.backlog_events, tr.new_events)
                tr.observe(sel2, 10)
            self.assertEqual(after_poll1, (2, 0))
            self.assertEqual(tr.new_events, 0)

        with self.subTest(case="state_then_dry_run_spool_arrives"):
            tr = ti._TailRun(_make_opts(), as_json=True, once=False)
            sel1 = ti._Selection(
                session_id=sid,
                kind="state",
                paths=["transcript.jsonl", "state.json"],
                rows=_make_rows(f"{sid}:inv-1", spooled=False),
                warnings=[],
                known=frozenset({sid}),
                epoch=0,
            )
            sel2 = ti._Selection(
                session_id=sid,
                kind="dry_run_spool",
                paths=["dry-run.json"],
                rows=_make_rows("inv-hook-uuid-1", spooled=True),
                warnings=[],
                known=frozenset({sid}),
                epoch=0,
            )
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                tr.observe(sel1, 10)
                after_poll1 = (tr.backlog_events, tr.new_events)
                tr.observe(sel2, 10)
            self.assertEqual(after_poll1, (2, 0))
            self.assertEqual(tr.new_events, 0)

        with self.subTest(case="distinct_real_uuids_still_rejected"):
            seen = ti._SeenRows()
            seen.mark(sid, spooled=True, epoch=0, sig=("inv-uuid-1", "sp1", "", "OK", 0), rk=rk_tool)
            self.assertFalse(
                seen.check_or_mark(
                    sid, spooled=False, epoch=0, sig=("inv-uuid-2", "", "", "OK", 0), rk=rk_tool
                )
            )

        with self.subTest(case="distinct_synthetic_turns_still_rejected"):
            seen = ti._SeenRows()
            seen.mark(sid, spooled=True, epoch=0, sig=(f"{sid}:inv-1", "sp1", "", "OK", 0), rk=rk_tool)
            self.assertFalse(
                seen.check_or_mark(
                    sid, spooled=False, epoch=0, sig=(f"{sid}:inv-2", "", "", "OK", 0), rk=rk_tool
                )
            )

        with self.subTest(case="mismatched_outcome_or_cid_not_suppressed"):
            seen = ti._SeenRows()
            seen.mark(sid, spooled=True, epoch=0, sig=("inv-uuid-1", "sp1", "c1", "OK", 0), rk=rk_tool)
            self.assertFalse(
                seen.check_or_mark(
                    sid, spooled=False, epoch=0, sig=(f"{sid}:inv-1", "", "c2", "OK", 0), rk=rk_tool
                )
            )
            self.assertFalse(
                seen.check_or_mark(
                    sid, spooled=False, epoch=0, sig=(f"{sid}:inv-1", "", "c1", "ERROR", 1), rk=rk_tool
                )
            )

        with self.subTest(case="unicode_digit_and_wrong_prefix_not_synthetic"):
            seen = ti._SeenRows()
            seen.mark(sid, spooled=True, epoch=0, sig=("inv-uuid-1", "sp1", "", "OK", 0), rk=rk_tool)
            self.assertFalse(
                seen.check_or_mark(
                    sid, spooled=False, epoch=0, sig=(f"{sid}:inv-\u00b2", "", "", "OK", 0), rk=rk_tool
                )
            )
            self.assertFalse(
                seen.check_or_mark(
                    sid, spooled=False, epoch=0, sig=(f"{sid}:inv-", "", "", "OK", 0), rk=rk_tool
                )
            )
            self.assertFalse(
                seen.check_or_mark(
                    sid, spooled=False, epoch=0, sig=("other-sess:inv-1", "", "", "OK", 0), rk=rk_tool
                )
            )
            self.assertTrue(
                seen.check_or_mark(
                    sid, spooled=False, epoch=0, sig=(f"{sid}:inv-12", "", "", "OK", 0), rk=rk_tool
                )
            )

    def test_step_call_index_incompatible_calls_scale_sublinearly_and_match_families(
        self,
    ) -> None:
        """_StepCallIndex buckets Rank 1 & Rank 2 by tool family and outcome without losing matches."""
        ti = _trace_inspector()
        n = 500

        def _make_call(
            i: int,
            *,
            inv: str,
            tool: str,
            end_at: float | None,
            exit_code: int | None = 0,
            failed: bool = False,
            span_id: str | None = None,
            cid: str | None = None,
        ) -> Any:
            return ti._HookCall(
                inv=inv,
                step=1,
                span_id=f"sp-{i}" if span_id is None else span_id,
                tool_name=tool,
                tool_call_id=f"c-{i}" if cid is None else cid,
                turn_start_at=1000.0,
                first_step=1,
                prev_turn_at=0.0,
                earlier_end_at=0.0,
                started=True,
                start_key=(1001.0 + i * 0.001, i * 2),
                end_key=(end_at, i * 2 + 1) if end_at is not None else None,
                exit_code=exit_code if end_at is not None else None,
                failed=failed if end_at is not None else False,
            )

        t0 = time.monotonic()
        # (a) Rank 1 same-inv incompatible closed calls
        idx_r1 = ti._StepCallIndex(
            [_make_call(i, inv="inv-1", tool="write_file", end_at=2000.0 + i * 0.001) for i in range(n)]
        )
        for i in range(n):
            self.assertIsNone(
                idx_r1.match(
                    step_at=1500.0 + i * 0.001,
                    s_inv="inv-1",
                    s_span=f"tx-{i}",
                    s_tool="run_command",
                    s_id="",
                    s_code=0,
                    s_failed=False,
                )
            )
        # (b) Rank 2 cross-inv incompatible closed calls
        idx_r2c = ti._StepCallIndex(
            [_make_call(i, inv=f"inv-{i}", tool="write_file", end_at=2000.0 + i * 0.001) for i in range(n)]
        )
        for i in range(n):
            self.assertIsNone(
                idx_r2c.match(
                    step_at=1500.0 + i * 0.001,
                    s_inv="inv-tx",
                    s_span=f"tx-{i}",
                    s_tool="run_command",
                    s_id="",
                    s_code=0,
                    s_failed=False,
                )
            )
        # (c) Rank 2 cross-inv incompatible open calls
        idx_r2o = ti._StepCallIndex(
            [_make_call(i, inv=f"inv-{i}", tool="write_file", end_at=None) for i in range(n)]
        )
        for i in range(n):
            self.assertIsNone(
                idx_r2o.match(
                    step_at=1500.0 + i * 0.001,
                    s_inv="inv-tx",
                    s_span=f"tx-{i}",
                    s_tool="run_command",
                    s_id="",
                    s_code=0,
                    s_failed=False,
                )
            )
        # (d) Rank 2 same-tool outcome mismatch (ok vs fail)
        idx_out = ti._StepCallIndex(
            [_make_call(i, inv=f"inv-{i}", tool="run_command", end_at=2000.0 + i * 0.001, exit_code=0) for i in range(n)]
        )
        for i in range(n):
            self.assertIsNone(
                idx_out.match(
                    step_at=1500.0 + i * 0.001,
                    s_inv="inv-tx",
                    s_span=f"tx-{i}",
                    s_tool="run_command",
                    s_id="",
                    s_code=1,
                    s_failed=True,
                )
            )
        elapsed = time.monotonic() - t0
        self.assertLess(
            elapsed,
            1.0,
            f"Incompatible _StepCallIndex.match() across 4x{n} calls took {elapsed:.3f}s",
        )

        # (e) Mixed-family, wildcard, and minimum-index tie-breaking equivalence
        mix_calls = [
            _make_call(0, inv="inv-a", tool="write_to_file", end_at=1010.0, span_id="s0", cid=""),
            _make_call(1, inv="inv-a", tool="code_action", end_at=1011.0, span_id="s1", cid=""),
            _make_call(2, inv="inv-b", tool="custom_mcp_query", end_at=1012.0, span_id="s2", cid=""),
            _make_call(3, inv="inv-c", tool="view_file", end_at=None, span_id="s3", cid=""),
            _make_call(4, inv="inv-d", tool="", end_at=1014.0, span_id="s4", cid=""),
            _make_call(5, inv="inv-e", tool="mcp_alpha", end_at=1015.0, span_id="s5", cid=""),
        ]
        idx_mix = ti._StepCallIndex(mix_calls)
        # Umbrella `code_action` matches earliest index 0 (`write_to_file`) ahead of exact `code_action` at index 1.
        m0 = idx_mix.match(step_at=1005.0, s_inv="inv-a", s_span="", s_tool="code_action", s_id="", s_code=0, s_failed=False)
        self.assertIs(m0, mix_calls[0])
        # Specific `edit_file` matches umbrella `code_action` at index 1.
        m1 = idx_mix.match(step_at=1005.0, s_inv="inv-a", s_span="", s_tool="edit_file", s_id="", s_code=0, s_failed=False)
        self.assertIs(m1, mix_calls[1])
        # Umbrella `call_mcp_tool` matches `custom_mcp_query` at index 2.
        m2 = idx_mix.match(step_at=1005.0, s_inv="", s_span="", s_tool="call_mcp_tool", s_id="", s_code=0, s_failed=False)
        self.assertIs(m2, mix_calls[2])
        # Alias `read_file` matches open `view_file` at index 3.
        m3 = idx_mix.match(step_at=1005.0, s_inv="", s_span="", s_tool="read_file", s_id="", s_code=None, s_failed=True)
        self.assertIs(m3, mix_calls[3])
        # Distinct `mcp_beta` matches wildcard call at index 4 (NOT `mcp_alpha` at index 5).
        m4 = idx_mix.match(step_at=1005.0, s_inv="", s_span="", s_tool="mcp_beta", s_id="", s_code=0, s_failed=False)
        self.assertIs(m4, mix_calls[4])
        # Remaining `mcp_alpha` is NOT matched by `mcp_beta`, but IS matched by wildcard `generic`.
        self.assertIsNone(
            idx_mix.match(step_at=1005.0, s_inv="", s_span="", s_tool="mcp_beta", s_id="", s_code=0, s_failed=False)
        )
        m5 = idx_mix.match(step_at=1005.0, s_inv="", s_span="", s_tool="generic", s_id="", s_code=0, s_failed=False)
        self.assertIs(m5, mix_calls[5])


if __name__ == "__main__":
    unittest.main()
