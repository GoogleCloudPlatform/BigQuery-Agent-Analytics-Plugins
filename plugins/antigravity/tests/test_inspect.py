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
import http.client
import importlib
import io
import json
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
        lines = self._tail_lines(out)
        self.assertEqual(lines[-1]["kind"], "summary")
        return [line for line in lines if line["kind"] == "event"], lines[-1]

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

        for raw, without_home in cases:
            with self.subTest(state_dir=raw), contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.dict(os.environ, env, clear=True))
                if without_home:
                    stack.enter_context(mock.patch.object(Path, "home", side_effect=no_home))
                cfg = types.SimpleNamespace(state_dir=raw, privacy_mode="full")
                selection = ti._SourceReader(cfg, ti._view_options(args, cfg, 100)).collect()
                self.assertIsNone(selection.session_id)
                self.assertEqual(selection.rows, [])
                self.assertTrue(
                    any("state directory" in w and "~" in w for w in selection.warnings),
                    selection.warnings,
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
