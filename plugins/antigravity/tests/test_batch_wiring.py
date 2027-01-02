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

"""Tests for wiring the opt-in load-job transport into config, drainer and CLI.

``test_batch_exporter`` tests the exporter itself. These tests check what the
other modules do with it: the four settings and where they may be set, the
drain loop that hands a queue to the exporter, the detached drainer and the
one it starts next, what ``status``, ``doctor``, ``flush`` and ``drain`` say,
and that the hooks never load the exporter. The end-to-end drains use the
loopback stand-in for BigQuery of ``test_batch_exporter``.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import ast
import contextlib
import errno
import inspect
import io
import json
import math
import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import threading
import time
import types
from typing import Any, Callable
import unittest
from unittest import mock

_TESTS_DIR = Path(__file__).resolve().parent
_PLUGIN_DIR = _TESTS_DIR.parent
_SCRIPTS_DIR = _PLUGIN_DIR / "scripts"
for _path in (_SCRIPTS_DIR, _TESTS_DIR):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import batch_exporter  # noqa: E402
import bigquery_rest  # noqa: E402
import bqaa_agy  # noqa: E402
import config  # noqa: E402
import drainer  # noqa: E402
import spool  # noqa: E402
import test_batch_exporter as exporter_tests  # noqa: E402

BatchPass = batch_exporter.BatchPass

_TOKEN = exporter_tests._FAKE_OAUTH_TOKEN
_HOSTILE = "evil\x1b[31m\x9bproj"
_KEYS = ("transport", "load_job_interval_s", "load_job_max_bytes", "load_job_project")
_MANIFEST = drainer._LOAD_MANIFEST_FILENAME
_MARKER = batch_exporter.FLUSH_MARKER_FILENAME
_JOB_ID = "bqaa_agy_" + "0" * 32 + "_a1"
_NO_LOCK = "it needs fcntl (POSIX); using insert_all"
_UNUSED_API_BASE = "http://127.0.0.1:9/bigquery/v2"
_EXPORTER_KWARGS = frozenset({
    "enabled",
    "extract_destination",
    "deadline",
    "max_retry_age_s",
    "stats",
    "force",
    "ignore_backoff",
    "now",
    "monotonic",
    "sleep",
})


def _lock(value: bool) -> Any:
    """Patches whether config.py has a drainer lock that keeps other drainers out."""
    return mock.patch.object(config, "_HAS_EXCLUSIVE_LOCK", value)


def _write_private(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
    return path


def _manifest(**overrides: Any) -> dict[str, Any]:
    """The keys that load_job_in_flight reads from the manifest of a submitted batch.

    The exporter would move this manifest aside as invalid: it lists no files.
    """
    manifest: dict[str, Any] = {
        "version": batch_exporter.MANIFEST_VERSION,
        "state": "submitted",
        "job_id": _JOB_ID,
        "attempt": 1,
        "row_count": 5,
        "payload_bytes": 1234,
        "retry_age_s": 12.5,
    }
    manifest.update(overrides)
    return manifest


_BATCH_LINE = f"submitted, job {_JOB_ID}, attempt 1, 5 row(s), 1234 bytes, retry age 12.5 s"
_REFUSED = "unreadable (load_job_manifest_refused: not a regular file)"


def _base_environ(root: Path) -> dict[str, str]:
    environ = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(root / "home"),
        "TMPDIR": str(root / "tmp"),
    }
    # Windows needs these even in a stripped environment.
    for key in ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT"):
        if key in os.environ:
            environ[key] = os.environ[key]
    return environ


def _call_name(func: ast.expr) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


def _exporter_loaders(path: Path) -> set[str]:
    """The top-level functions of ``path`` that load batch_exporter ("import" for a statement)."""
    found: set[str] = set()
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in tree.body:
        for sub in ast.walk(node):
            if isinstance(sub, ast.Import) and any(
                alias.name == "batch_exporter" for alias in sub.names
            ):
                found.add("import")
            elif isinstance(sub, ast.ImportFrom) and sub.module == "batch_exporter":
                found.add("import")
            elif (
                isinstance(sub, ast.Call)
                and _call_name(sub.func) in ("_import_sibling", "import_module")
                and sub.args
                and isinstance(sub.args[0], ast.Constant)
                and sub.args[0].value == "batch_exporter"
            ):
                found.add(getattr(node, "name", "<module>"))
    return found


def _exporter_counters() -> set[str]:
    """The counters batch_exporter adds to a drain result: the keys of its ``_count`` calls.

    A key is a string, or an f-string of strings and names, where a name
    stands for each string the module assigns to it. Any other key raises
    ``ValueError``, so that a new form of key cannot hide a counter.
    """
    tree = ast.parse((_SCRIPTS_DIR / "batch_exporter.py").read_text(encoding="utf-8"))
    strings: dict[str, set[str]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    strings.setdefault(target.id, set()).update(
                        sub.value
                        for sub in ast.walk(node.value)
                        if isinstance(sub, ast.Constant) and isinstance(sub.value, str)
                    )
    found: set[str] = set()
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and _call_name(node.func) == "_count"):
            continue
        key = node.args[0] if node.args else node
        if isinstance(key, ast.Constant) and isinstance(key.value, str):
            found.add(key.value)
            continue
        if not isinstance(key, ast.JoinedStr):
            raise ValueError(f"a _count key this test cannot read: {ast.dump(key)}")
        keys = {""}
        for part in key.values:
            if isinstance(part, ast.Constant) and isinstance(part.value, str):
                keys = {start + part.value for start in keys}
            elif (
                isinstance(part, ast.FormattedValue)
                and isinstance(part.value, ast.Name)
                and strings.get(part.value.id)
            ):
                keys = {start + value for start in keys for value in strings[part.value.id]}
            else:
                raise ValueError(f"a _count key this test cannot read: {ast.dump(key)}")
        found |= keys
    return found


def _readme_words() -> str:
    """The README with every run of whitespace as one space: line breaks are not text."""
    return " ".join((_PLUGIN_DIR / "README.md").read_text(encoding="utf-8").split())


def _symlink_or_skip(test: unittest.TestCase, target: Path, link: Path) -> None:
    try:
        os.symlink(target, link, target_is_directory=target.is_dir())
    except (NotImplementedError, OSError) as exc:
        # Only Windows may lack symlinks; elsewhere a failure is a bug.
        if os.name != "nt":
            raise
        test.skipTest(f"symlinks unavailable: {exc}")


def _set_aside(dest: Path, name: str, rows: int) -> Path:
    """Writes a file of ``rows`` rows where the exporter sets aside rows a job may have loaded."""
    folder = batch_exporter.uncertain_dir(dest)
    spool.ensure_secure_dir(folder, root_boundary=dest)
    envelope = {
        "version": spool.SPOOL_VERSION,
        "rows": [{"event_id": f"{name}-{index}"} for index in range(rows)],
        "reason": "load_job_outcome_unknown",
        "job_id": _JOB_ID,
    }
    return spool.write_envelope_atomic(folder, envelope, filename=name)


def _aside_line(rows: int, files: int) -> str:
    in_files = f" in {files} file(s)" if files else ""
    return (
        f"Set aside in load-uncertain/: {rows} row(s){in_files} that a load job "
        f"may have loaded; {drainer.UNCERTAIN_HINT}"
    )


def _handled_line(rows: int, files: int) -> str:
    return (
        f"Took {rows} row(s) out of the pending files because they were already loaded "
        f"or set aside, and removed {files} file(s) that held only such rows"
    )


def _loaded_line(rows: int) -> str:
    return (
        f"Skipped {rows} row(s) already recorded as loaded in "
        f"{drainer._LOAD_COMPLETED_FILENAME}; delete {drainer._LOAD_COMPLETED_FILENAME} "
        "while status shows no load job in flight to force an identical re-import"
    )


def _file_or_link(path: Path) -> Any:
    """What ``path`` holds: the target of a symlink, else the bytes of the file."""
    return os.readlink(path) if path.is_symlink() else path.read_bytes()


class WiringConstantsTest(unittest.TestCase):
    """The copies of the exporter's names agree with it, and few paths load it."""

    def test_the_copies_of_the_exporter_bounds_agree_with_it(self) -> None:
        intervals = (3600, 300, 21_600)
        sizes = (4 * 1024 * 1024, 64 * 1024, 5 * 1024 * 1024 - 64 * 1024)
        self.assertEqual(
            (
                batch_exporter.DEFAULT_INTERVAL_S,
                batch_exporter.MIN_INTERVAL_S,
                batch_exporter.MAX_INTERVAL_S,
            ),
            intervals,
        )
        self.assertEqual(
            (
                batch_exporter.DEFAULT_MAX_BYTES,
                batch_exporter.MIN_MAX_BYTES,
                batch_exporter.HARD_MAX_BYTES,
            ),
            sizes,
        )
        self.assertEqual(
            (
                config.DEFAULT_LOAD_JOB_INTERVAL_S,
                config.MIN_LOAD_JOB_INTERVAL_S,
                config.MAX_LOAD_JOB_INTERVAL_S,
            ),
            intervals,
        )
        self.assertEqual(
            (
                config.DEFAULT_LOAD_JOB_MAX_BYTES,
                config.MIN_LOAD_JOB_MAX_BYTES,
                config.HARD_LOAD_JOB_MAX_BYTES,
            ),
            sizes,
        )
        self.assertEqual(
            (
                drainer._DEFAULT_LOAD_JOB_INTERVAL_S,
                drainer._MIN_LOAD_JOB_INTERVAL_S,
                drainer._MAX_LOAD_JOB_INTERVAL_S,
            ),
            intervals,
        )
        self.assertEqual(
            (
                drainer._DEFAULT_LOAD_JOB_MAX_BYTES,
                drainer._MIN_LOAD_JOB_MAX_BYTES,
                drainer._HARD_LOAD_JOB_MAX_BYTES,
            ),
            sizes,
        )
        self.assertEqual(drainer._LOAD_MANIFEST_FILENAME, batch_exporter.MANIFEST_FILENAME)
        self.assertEqual(drainer._LOAD_MANIFEST_VERSION, batch_exporter.MANIFEST_VERSION)
        self.assertEqual(drainer._LOAD_COMPLETED_FILENAME, batch_exporter.COMPLETED_FILENAME)
        self.assertEqual(drainer._LOAD_CLAIM_PREFIX, batch_exporter.CLAIM_PREFIX)
        self.assertEqual(
            (drainer._SPOOLED_NAME_RE.pattern, drainer._SPOOLED_NAME_RE.flags),
            (batch_exporter._SPOOLED_NAME_RE.pattern, batch_exporter._SPOOLED_NAME_RE.flags),
        )
        self.assertEqual(
            (
                drainer._SPOOLED_RECOVERED_SUFFIX_RE.pattern,
                drainer._SPOOLED_RECOVERED_SUFFIX_RE.flags,
            ),
            (
                batch_exporter._SPOOLED_RECOVERED_SUFFIX_RE.pattern,
                batch_exporter._SPOOLED_RECOVERED_SUFFIX_RE.flags,
            ),
        )
        self.assertEqual(config.TRANSPORTS, ("insert_all", "load_job"))
        self.assertEqual(config.DEFAULT_TRANSPORT, "insert_all")
        self.assertEqual(config.ResolvedConfig().transport, "insert_all")

    def test_every_state_the_exporter_writes_is_one_status_names(self) -> None:
        self.assertLessEqual(set(batch_exporter._STATES), set(drainer._LOAD_JOB_STATES))
        for state in ("delegated", "completing", "uncertain"):
            self.assertIn(state, drainer._LOAD_JOB_STATES)

    def test_every_file_the_exporter_keeps_in_a_queue_hands_the_queue_to_it(self) -> None:
        kept = {
            value
            for name, value in vars(batch_exporter).items()
            if name.endswith("_FILENAME") and isinstance(value, str)
        }
        # A flush marker alone asks nothing of an insert_all drain.
        kept.discard(batch_exporter.FLUSH_MARKER_FILENAME)
        self.assertIn(batch_exporter.MANIFEST_FILENAME, kept)
        self.assertLessEqual(kept, set(drainer._LOAD_STATE_FILENAMES))
        self.assertIn(drainer._LOAD_MANIFEST_FILENAME, drainer._LOAD_STATE_FILENAMES)
        for name in drainer._LOAD_STATE_FILENAMES:
            with self.subTest(name=name):
                # Dot files are never listed as pending envelopes.
                self.assertTrue(name.startswith("."))

    def test_the_wiring_names_no_job_attempt_cap(self) -> None:
        for name in ("config.py", "drainer.py", "bqaa_agy.py"):
            with self.subTest(name=name):
                text = (_SCRIPTS_DIR / name).read_text(encoding="utf-8")
                self.assertNotIn("MAX_JOB_ATTEMPTS", text)

    def test_only_a_drain_a_flush_and_a_backfill_load_the_exporter(self) -> None:
        self.assertEqual(
            _exporter_loaders(_SCRIPTS_DIR / "drainer.py"),
            {"drain_destination", "finish_local_batch"},
        )
        self.assertEqual(
            _exporter_loaders(_SCRIPTS_DIR / "bqaa_agy.py"), {"_request_load_job_flushes"}
        )
        for name in ("hook_entrypoint.py", "config.py"):
            with self.subTest(name=name):
                self.assertEqual(_exporter_loaders(_SCRIPTS_DIR / name), set())

    def test_the_four_settings_are_global_only(self) -> None:
        for key in _KEYS:
            with self.subTest(key=key):
                self.assertIn(key, config.WORKSPACE_FORBIDDEN_KEYS)
                self.assertNotIn(key, config.WORKSPACE_ALLOWED_KEYS)
                self.assertIn(key, bqaa_agy._SETTING_NAMES)

    def test_drain_documents_the_deferred_outcome(self) -> None:
        self.assertIn("``deferred``", bqaa_agy._cmd_drain.__doc__ or "")

    def test_the_docs_say_to_check_ok_not_the_outcome_and_that_backfill_locks(self) -> None:
        readme = _readme_words()
        self.assertIn("should check `ok`, not `outcome`", readme)
        self.assertNotIn("should check `ok` or `outcome`", readme)
        self.assertIn("`bqaa_agy.py backfill` takes the same lock", readme)
        doc = " ".join((bqaa_agy._cmd_drain.__doc__ or "").split())
        self.assertIn("should check ``ok``, not ``outcome``", doc)
        self.assertNotIn("inspect ``ok`` / ``outcome``", doc)

    def test_the_docs_name_the_permission_and_the_example(self) -> None:
        readme = (_PLUGIN_DIR / "README.md").read_text(encoding="utf-8")
        self.assertIn("### Load-Job Transport (Experimental, Opt-In)", readme)
        self.assertIn("| `bigquery.jobs.create` (granted by `roles/bigquery.jobUser`) |", readme)
        examples = (_PLUGIN_DIR / "examples" / "README.md").read_text(encoding="utf-8")
        self.assertIn("[`bqaa.global.load-job.example.json`](bqaa.global.load-job.example.json)", examples)
        self.assertIn("`bigquery.jobs.create`", examples)

    def test_the_docs_name_the_files_that_hold_a_queue_and_the_deferred_outcome(self) -> None:
        readme = _readme_words()
        for name in drainer._LOAD_STATE_FILENAMES:
            with self.subTest(name=name):
                self.assertIn(f"(`{name}`)", readme)
        self.assertIn(
            "`deferred`, where rows wait for a load-job batch to come due or its job to end",
            readme,
        )

    def test_the_docs_say_how_to_load_listed_rows_again(self) -> None:
        readme = _readme_words()
        self.assertIn(
            "To load listed rows again on purpose, for example into a table that was emptied, "
            f"delete `{drainer._LOAD_COMPLETED_FILENAME}` while `status` shows no load job in "
            "flight, then run the `import` or `backfill` again. `doctor` says so while the "
            "file is there.",
            readme,
        )

    def test_the_docs_name_the_folder_of_rows_a_job_may_have_loaded(self) -> None:
        readme = _readme_words()
        folder = batch_exporter.UNCERTAIN_DIRNAME
        self.assertIn(f"they go to `{folder}/` instead, next to `dead-letter/`", readme)
        self.assertIn(f"Both count the files in `{folder}/`", readme)
        for key in drainer._LOAD_JOB_COUNTERS:
            with self.subTest(key=key):
                self.assertIn(f"`{key}`", readme)

    def test_the_docs_say_a_copy_may_hold_some_rows_and_take_late_ones(self) -> None:
        readme = _readme_words()
        folder = batch_exporter.UNCERTAIN_DIRNAME
        for text in (
            "It holds the rows of that file that could be found: all of them, or, when the hooks "
            "took the file away while the job ran, the ones found in other files.",
            "A row of the batch that the hooks write again later is not sent: it joins its file "
            f"in `{folder}/`, and a file that was moved away is made again there.",
            "Run `backfill` before you move a file of the same name again: the move would "
            "replace the first one.",
            "a pending file that cannot be read for a reason that may pass (no file descriptor "
            "left, say) waits, as it may hold one of their rows: it is read again after a "
            "back-off that grows to 300 s, and with `insert_all` the other files are sent in "
            "the meantime.",
        ):
            with self.subTest(text=text[:40]):
                self.assertIn(text, readme)

    def test_the_copies_of_the_uncertain_folder_and_counters_agree_with_the_exporter(self) -> None:
        self.assertEqual(drainer._LOAD_UNCERTAIN_DIRNAME, batch_exporter.UNCERTAIN_DIRNAME)
        dest = Path("queue")
        self.assertEqual(batch_exporter.uncertain_dir(dest), dest / drainer._LOAD_UNCERTAIN_DIRNAME)
        counted = _exporter_counters()
        # Each counter of the exporter is a key of every drain result, or one of these.
        self.assertEqual(
            counted - set(drainer._new_drain_stats(dest)), set(drainer._LOAD_JOB_COUNTERS)
        )
        self.assertEqual(len(set(drainer._LOAD_JOB_COUNTERS)), len(drainer._LOAD_JOB_COUNTERS))
        doc = " ".join((batch_exporter.process_pending.__doc__ or "").split())
        for key in drainer._LOAD_JOB_COUNTERS:
            with self.subTest(key=key):
                self.assertIn(f"``{key}``", doc)
        self.assertIn(f"{spool.DEAD_LETTER_DIRNAME}/", drainer.UNCERTAIN_HINT)

    def test_only_a_load_job_drain_starts_with_the_counters(self) -> None:
        plain = drainer._new_drain_stats(Path("queue"))
        self.assertEqual(set(plain) & set(drainer._LOAD_JOB_COUNTERS), set())
        loaded = drainer._new_drain_stats(Path("queue"), load_job=True)
        self.assertEqual(set(loaded) - set(plain), set(drainer._LOAD_JOB_COUNTERS))
        self.assertEqual([loaded[key] for key in drainer._LOAD_JOB_COUNTERS], [0, 0, 0, 0, 0])
        self.assertEqual({key: loaded[key] for key in plain}, plain)


class WiringConfigTest(unittest.TestCase):
    """The four settings in config.py: values, layers, and the POSIX-only rule."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(os.path.realpath(tmp.name))
        self.home = self.root / "home"
        self.home.mkdir()
        self.ws = self.root / "work" / "app"
        self.ws.mkdir(parents=True)
        self.path = self.root / "bqaa.json"
        lock = _lock(True)
        lock.start()
        self.addCleanup(lock.stop)

    def _env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        env = {"HOME": str(self.home), "TMPDIR": str(self.root), "USER": "tester"}
        env.update(extra or {})
        return env

    def _resolve(
        self,
        doc: dict[str, Any] | None = None,
        *,
        env: dict[str, str] | None = None,
        ws: Path | None = None,
    ) -> Any:
        return config.resolve_config(
            workspace_paths=[str(ws)] if ws is not None else None,
            env=self._env(env),
            config_path=str(self.path),
            global_config=doc,
        )

    @staticmethod
    def _settings(cfg: Any) -> tuple[Any, ...]:
        return (
            cfg.transport,
            cfg.load_job_interval_s,
            cfg.load_job_max_bytes,
            cfg.load_job_project,
        )

    def test_defaults(self) -> None:
        cfg = self._resolve()
        self.assertEqual(self._settings(cfg), ("insert_all", 3600, 4194304, ""))
        self.assertEqual(cfg.warnings, [])

    def test_numbers_are_moved_into_range_or_ignored(self) -> None:
        cases = [
            ("load_job_interval_s", 10, 300),
            ("load_job_interval_s", 10**9, 21_600),
            ("load_job_interval_s", "1800", 1800),
            ("load_job_interval_s", 1800.9, 1800),
            ("load_job_interval_s", float("nan"), 3600),
            ("load_job_interval_s", float("inf"), 3600),
            ("load_job_interval_s", True, 3600),
            ("load_job_interval_s", "abc", 3600),
            ("load_job_interval_s", None, 3600),
            ("load_job_max_bytes", 1, 65_536),
            ("load_job_max_bytes", 10**12, 5_177_344),
            ("load_job_max_bytes", 5_177_344, 5_177_344),
            ("load_job_max_bytes", False, 4_194_304),
        ]
        for key, value, want in cases:
            with self.subTest(key=key, value=value):
                cfg = self._resolve({"defaults": {key: value}})
                self.assertEqual(getattr(cfg, key), want)

    def test_the_drainer_reads_a_number_as_config_does(self) -> None:
        values = (
            10, 10**9, "1800", " 1800 ", 1800.9, float("nan"), float("inf"), True, False,
            "abc", None, [], "1e3", -5, 10**400, "  ",
        )
        for value in values:
            with self.subTest(value=value):
                self.assertEqual(
                    drainer._bounded_int(value, 300, 21_600),
                    config._parse_int(value, minimum=300, maximum=21_600),
                )

    def test_transport_values(self) -> None:
        self.assertEqual(self._resolve({"defaults": {"transport": " Load_Job "}}).transport, "load_job")
        warning = "Ignored transport in global:defaults: expected insert_all or load_job"
        for bad in ("bulk", None, 1, ["load_job"], ""):
            with self.subTest(bad=bad):
                cfg = self._resolve({"defaults": {"transport": bad}})
                self.assertEqual(cfg.transport, "insert_all")
                self.assertIn(warning, cfg.warnings)
        doc = {
            "defaults": {"transport": "load_job"},
            "projects": {str(self.ws): {"transport": "bulk"}},
        }
        cfg = self._resolve(doc, ws=self.ws)
        self.assertEqual(cfg.transport, "load_job")
        self.assertIn(
            "Ignored transport in global:project: expected insert_all or load_job", cfg.warnings
        )

    def test_a_rule_beats_the_environment_which_beats_defaults(self) -> None:
        doc = {
            "defaults": {
                "transport": "load_job",
                "load_job_interval_s": 600,
                "load_job_max_bytes": 100_000,
                "load_job_project": "p1",
            },
            "projects": {
                str(self.ws): {
                    "transport": "load_job",
                    "load_job_interval_s": 1200,
                    "load_job_max_bytes": 300_000,
                    "load_job_project": "p3",
                },
            },
        }
        env = {
            "BQAA_TRANSPORT": "insert_all",
            "BQAA_LOAD_JOB_INTERVAL_S": "900",
            "BQAA_LOAD_JOB_MAX_BYTES": "200000",
            "BQAA_LOAD_JOB_PROJECT": "p2",
        }
        self.assertEqual(self._settings(self._resolve(doc)), ("load_job", 600, 100_000, "p1"))
        self.assertEqual(
            self._settings(self._resolve(doc, env=env)), ("insert_all", 900, 200_000, "p2")
        )
        self.assertEqual(
            self._settings(self._resolve(doc, env=env, ws=self.ws)),
            ("load_job", 1200, 300_000, "p3"),
        )
        doc["projects"][str(self.ws)]["transport"] = "insert_all"
        cfg = self._resolve(doc, env={"BQAA_TRANSPORT": "load_job"}, ws=self.ws)
        self.assertEqual(cfg.transport, "insert_all")

    def test_environment_values(self) -> None:
        doc = {"defaults": {"transport": "load_job", "load_job_project": "p1"}}
        blank = self._resolve(doc, env={"BQAA_TRANSPORT": "  "})
        self.assertEqual(blank.transport, "load_job")
        self.assertEqual(blank.warnings, [])
        self.assertNotIn("env", blank.source_chain)
        bad = self._resolve(doc, env={"BQAA_TRANSPORT": "bulk"})
        self.assertEqual(bad.transport, "load_job")
        self.assertEqual(bad.warnings, ["Ignored BQAA_TRANSPORT: expected insert_all or load_job"])
        self.assertNotIn("env", bad.source_chain)
        upper = self._resolve(env={"BQAA_TRANSPORT": " LOAD_JOB "})
        self.assertEqual(upper.transport, "load_job")
        self.assertIn("env", upper.source_chain)
        empty = self._resolve(doc, env={"BQAA_LOAD_JOB_PROJECT": ""})
        self.assertEqual(empty.load_job_project, "")
        self.assertIn("env", empty.source_chain)
        self.assertEqual(self._resolve(doc, env={"BQAA_LOAD_JOB_PROJECT": " p2 "}).load_job_project, "p2")
        clamped = self._resolve(
            env={"BQAA_LOAD_JOB_INTERVAL_S": "5", "BQAA_LOAD_JOB_MAX_BYTES": "999999999999"}
        )
        self.assertEqual((clamped.load_job_interval_s, clamped.load_job_max_bytes), (300, 5_177_344))
        ignored = self._resolve(env={"BQAA_LOAD_JOB_INTERVAL_S": "soon"})
        self.assertEqual(ignored.load_job_interval_s, 3600)
        self.assertNotIn("env", ignored.source_chain)

    def test_routing_configs_give_each_rule_its_settings(self) -> None:
        first, second = self.root / "a", self.root / "b"
        first.mkdir()
        second.mkdir()
        doc = {
            "defaults": {"transport": "load_job", "load_job_interval_s": 900},
            "projects": {
                str(first): {"transport": "insert_all"},
                str(second): {"load_job_interval_s": 1800, "load_job_project": "jobs-p"},
            },
        }
        cfgs = config.routing_configs(doc, env=self._env(), config_path=str(self.path))
        self.assertEqual(
            [(c.transport, c.load_job_interval_s, c.load_job_project) for c in cfgs],
            [("load_job", 900, ""), ("insert_all", 900, ""), ("load_job", 1800, "jobs-p")],
        )

    def test_a_workspace_local_file_cannot_set_them(self) -> None:
        doc = {"projects": {str(self.ws): {"enabled": True, "gcp_project": "p", "dataset": "d"}}}
        local = {
            "transport": "load_job",
            "load_job_interval_s": 300,
            "load_job_max_bytes": 65_536,
            "load_job_project": "x",
            "mystery_key": 1,
        }
        _write_private(self.ws / ".agents" / "bqaa.json", json.dumps(local))
        cfg = self._resolve(doc, ws=self.ws)
        self.assertEqual(self._settings(cfg), ("insert_all", 3600, 4194304, ""))
        listed = bqaa_agy._config_warnings(cfg, config_name="bqaa.json")
        for key in _KEYS:
            with self.subTest(key=key):
                line = f"Ignored disallowed workspace-local key: {key}"
                self.assertIn(line, cfg.warnings)
                self.assertIn(line, listed)
        self.assertIn("Ignored disallowed workspace-local key: [REDACTED] (see status)", listed)

    def test_without_fcntl_load_job_falls_back_to_insert_all(self) -> None:
        with _lock(False):
            cfg = self._resolve({"defaults": {"transport": "load_job"}})
            self.assertEqual(cfg.transport, "insert_all")
            self.assertEqual(cfg.warnings, [f"Ignored transport load_job in global:defaults: {_NO_LOCK}"])
            rule = {"projects": {str(self.ws): {"transport": "load_job"}}}
            cfg = self._resolve(rule, ws=self.ws)
            self.assertEqual(cfg.transport, "insert_all")
            self.assertEqual(cfg.warnings, [f"Ignored transport load_job in global:project: {_NO_LOCK}"])
            cfg = self._resolve(env={"BQAA_TRANSPORT": "load_job"})
            self.assertEqual(cfg.transport, "insert_all")
            self.assertEqual(cfg.warnings, [f"Ignored BQAA_TRANSPORT=load_job: {_NO_LOCK}"])
            self.assertIn("env", cfg.source_chain)
            cfgs = config.routing_configs(
                {"defaults": {"transport": "load_job"}, **rule},
                env=self._env(),
                config_path=str(self.path),
            )
            self.assertEqual([c.transport for c in cfgs], ["insert_all", "insert_all"])
            self.assertIn(f"Ignored transport load_job in global:project: {_NO_LOCK}", cfgs[1].warnings)
            plain = self._resolve({"defaults": {"transport": "insert_all"}})
            self.assertEqual((plain.transport, plain.warnings), ("insert_all", []))

    def test_the_example_config_resolves_without_a_warning(self) -> None:
        path = _PLUGIN_DIR / "examples" / "bqaa.global.load-job.example.json"
        doc = json.loads(path.read_text(encoding="utf-8"))
        cfgs = config.routing_configs(doc, env=self._env(), config_path=str(path))
        self.assertEqual([c.transport for c in cfgs], ["load_job", "load_job", "insert_all"])
        self.assertEqual([c.enabled for c in cfgs], [False, True, True])
        self.assertNotEqual(cfgs[1].table, cfgs[2].table)
        self.assertNotEqual(spool.destination_dir(cfgs[1]), spool.destination_dir(cfgs[2]))
        for cfg in cfgs:
            self.assertEqual(cfg.warnings, [])
            self.assertEqual(cfg.load_job_interval_s, 3600)
            self.assertEqual(cfg.load_job_max_bytes, 4194304)
            self.assertEqual(cfg.load_job_project, "")


def _sends_all(pending: list[Path], kwargs: dict[str, Any]) -> Any:
    return BatchPass(tuple(pending), frozenset(), None, False, False)


def _holds_all(pending: list[Path], kwargs: dict[str, Any]) -> Any:
    return BatchPass((), frozenset(p.name for p in pending), None, False, False)


def _waits(pending: list[Path], kwargs: dict[str, Any]) -> Any:
    return BatchPass((), frozenset(p.name for p in pending), None, True, False)


def _waits_a_moment(pending: list[Path], kwargs: dict[str, Any]) -> Any:
    held = frozenset(p.name for p in pending)
    return BatchPass((), held, time.monotonic() + 0.05, True, False)


class WiringDrainTest(exporter_tests._ExporterTestBase):
    """drain_destination hands its queue to the exporter, and reports what it did."""

    def setUp(self) -> None:
        super().setUp()
        self.sent: list[str] = []

        def insert_rows(
            project: str,
            dataset: str,
            table: str,
            rows: list[dict[str, Any]],
            *,
            auto_create_table: bool = True,
            partition_expiration_days: Any = None,
        ) -> Any:
            self.sent.extend(row["event_id"] for row in rows)
            return bigquery_rest.InsertOutcome(kind="ok")

        patcher = mock.patch.object(self.client, "insert_rows", insert_rows)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _drain_cfg(self, transport: str = "load_job", **extra: Any) -> Any:
        values: dict[str, Any] = {
            "transport": transport,
            "load_job_interval_s": 300,
            "load_job_max_bytes": batch_exporter.DEFAULT_MAX_BYTES,
            "load_job_project": "",
            "max_retry_age_s": 86_400,
            "batch_size": 500,
            "max_batch_bytes": spool.DEFAULT_MAX_BATCH_BYTES,
            "gcp_project": exporter_tests._PROJECT,
            "dataset": exporter_tests._DATASET,
            "table": exporter_tests._TABLE,
            "auto_create_table": True,
            "partition_expiration_days": None,
        }
        values.update(extra)
        return types.SimpleNamespace(**values)

    def _drain(self, cfg: Any, **kwargs: Any) -> dict[str, Any]:
        kwargs.setdefault("once", True)
        kwargs.setdefault("deadline_s", 30.0)
        return drainer.drain_destination(self.dest, cfg, client=self.client, **kwargs)

    def _fake_exporter(
        self,
        *passes: Callable[..., Any],
        error: BaseException | None = None,
        screen: Callable[..., Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Gives the drainer an exporter whose calls return ``passes`` in turn, the last repeating."""
        calls: list[dict[str, Any]] = []

        def process_pending(
            pending: Any, dest_dir: Any, cfg: Any, client: Any, **kwargs: Any
        ) -> Any:
            calls.append({
                "pending": [Path(p).name for p in pending],
                "dest_dir": dest_dir,
                "cfg": cfg,
                "client": client,
                **kwargs,
            })
            if error is not None:
                raise error
            return passes[min(len(calls), len(passes)) - 1](list(pending), kwargs)

        fake = types.SimpleNamespace(
            process_pending=process_pending,
            screen_envelope_for_streaming=(
                screen or batch_exporter.screen_envelope_for_streaming
            ),
        )
        real = drainer._import_sibling
        patcher = mock.patch.object(
            drainer,
            "_import_sibling",
            side_effect=lambda name: fake if name == "batch_exporter" else real(name),
        )
        patcher.start()
        self.addCleanup(patcher.stop)
        return calls

    def _two_files(self) -> None:
        self._envelope("a.json", exporter_tests._rows("a", 2))
        self._envelope("b.json", exporter_tests._rows("b", 1))

    def test_insert_all_without_a_manifest_never_loads_the_exporter(self) -> None:
        self._two_files()
        loaded: list[str] = []
        real = drainer._import_sibling

        def watch(name: str) -> Any:
            loaded.append(name)
            return real(name)

        for cfg in (self._drain_cfg("insert_all"), types.SimpleNamespace(max_retry_age_s=86_400)):
            with self.subTest(cfg=cfg):
                self._two_files()
                with mock.patch.object(drainer, "_import_sibling", side_effect=watch):
                    res = self._drain(cfg)
                self.assertNotIn("batch_exporter", loaded)
                self.assertEqual(res["outcome"], "ok")
                self.assertNotIn("transport", res)
                self.assertNotIn("load_job", res)
                self.assertEqual(self._pending_names(), [])
        self.assertEqual(sorted(self.sent), ["a-0", "a-0", "a-1", "a-1", "b-0", "b-0"])

    def test_a_load_job_drain_passes_its_settings_to_the_exporter(self) -> None:
        self._two_files()
        calls = self._fake_exporter(_sends_all)
        cfg = self._drain_cfg("load_job", max_retry_age_s=7200)
        before = time.monotonic()
        res = self._drain(cfg, once=True, deadline_s=30.0, ignore_backoff=True)
        after = time.monotonic()
        self.assertEqual(len(calls), 1)
        call = calls[0]
        self.assertEqual(set(call), {"pending", "dest_dir", "cfg", "client"} | _EXPORTER_KWARGS)
        accepted = set(inspect.signature(batch_exporter.process_pending).parameters)
        self.assertLessEqual(_EXPORTER_KWARGS, accepted)
        self.assertEqual(call["pending"], ["a.json", "b.json"])
        self.assertEqual(Path(call["dest_dir"]), self.dest)
        self.assertIs(call["cfg"], cfg)
        self.assertIs(call["client"], self.client)
        self.assertIs(call["enabled"], True)
        self.assertIs(call["force"], True)
        self.assertIs(call["ignore_backoff"], True)
        self.assertIs(call["extract_destination"], drainer._extract_destination)
        self.assertEqual(call["max_retry_age_s"], 7200)
        self.assertIs(call["stats"], res)
        self.assertIs(call["now"], time.time)
        self.assertIs(call["monotonic"], time.monotonic)
        self.assertIs(call["sleep"], time.sleep)
        self.assertLessEqual(before + 30.0, call["deadline"])
        self.assertLessEqual(call["deadline"], after + 30.0)
        self.assertEqual(res["transport"], "load_job")
        self.assertEqual(res["outcome"], "ok")
        self.assertEqual(sorted(self.sent), ["a-0", "a-1", "b-0"])

        self._two_files()
        res = self._drain(cfg, once=False, deadline_s=10.0, idle_exit_s=0.0)
        self.assertIs(calls[-1]["force"], False)
        self.assertIs(calls[-1]["ignore_backoff"], False)
        self.assertEqual(res["outcome"], "ok")

    def test_a_file_of_the_exporter_under_insert_all_goes_to_it_turned_off(self) -> None:
        calls = self._fake_exporter(_sends_all)
        for name in (".load_batch.json", ".load_completed.json"):
            with self.subTest(name=name):
                self._fresh()
                self.sent.clear()
                calls.clear()
                self._two_files()
                (self.dest / name).write_text("{}", encoding="utf-8")
                res = self._drain(self._drain_cfg("insert_all"))
                self.assertEqual(len(calls), 1)
                self.assertIs(calls[0]["enabled"], False)
                self.assertEqual(res["transport"], "insert_all")
                self.assertEqual(sorted(self.sent), ["a-0", "a-1", "b-0"])

    def test_the_record_alone_does_not_load_the_exporter_for_an_empty_queue(self) -> None:
        # Nothing is pending, so the record of ended batches has nothing to screen.
        (self.dest / ".load_completed.json").write_text("{}", encoding="utf-8")
        loaded: list[str] = []
        real = drainer._import_sibling

        def watch(name: str) -> Any:
            loaded.append(name)
            return real(name)

        for once in (True, False):
            with self.subTest(once=once):
                with mock.patch.object(drainer, "_import_sibling", side_effect=watch):
                    res = self._drain(self._drain_cfg("insert_all"), once=once, idle_exit_s=0.0)
                self.assertEqual(res["outcome"], "idle")
                self.assertNotIn("batch_exporter", loaded)

    def test_a_dangling_manifest_link_still_goes_to_the_exporter(self) -> None:
        self._two_files()
        _symlink_or_skip(self, self.dest / "nowhere", self.dest / _MANIFEST)
        calls = self._fake_exporter(_holds_all)
        res = self._drain(self._drain_cfg("insert_all"))
        self.assertEqual(len(calls), 1)
        self.assertIs(calls[0]["enabled"], False)
        self.assertEqual(self.sent, [])
        self.assertEqual(res["pending_remaining"], 2)

    def test_rows_that_wait_for_a_batch_end_deferred(self) -> None:
        self._two_files()
        self._fake_exporter(_waits)
        res = self._drain(self._drain_cfg(), once=True)
        self.assertEqual(res["outcome"], "deferred")
        self.assertIsNone(res["last_error"])
        self.assertEqual(res["pending_remaining"], 2)
        self.assertEqual(self.sent, [])

    def test_deferred_wins_over_the_deadline(self) -> None:
        self._two_files()
        calls = self._fake_exporter(_waits_a_moment)
        res = self._drain(self._drain_cfg(), once=False, deadline_s=0.4)
        self.assertGreater(len(calls), 1)
        self.assertEqual(res["outcome"], "deferred")
        self.assertIsNone(res["last_error"])
        self.assertEqual(self.sent, [])

    def test_a_wait_of_an_earlier_pass_does_not_last(self) -> None:
        self._two_files()
        calls = self._fake_exporter(_waits_a_moment, _holds_all)
        res = self._drain(self._drain_cfg(), once=False, deadline_s=0.4)
        self.assertGreaterEqual(len(calls), 2)
        self.assertEqual(res["outcome"], "timeout")
        self.assertEqual(res["last_error"], "drain_timeout")
        self.assertEqual(self.sent, [])

    def test_files_the_exporter_holds_are_never_sent(self) -> None:
        self._two_files()

        def gate(pending: list[Path], kwargs: dict[str, Any]) -> Any:
            kwargs["stats"]["last_error"] = "load_job_io_error: the batch file cannot be read"
            return BatchPass((), frozenset(p.name for p in pending), None, False, False)

        self._fake_exporter(gate)
        res = self._drain(self._drain_cfg())
        self.assertEqual(self.sent, [])
        self.assertEqual(self._pending_names(), ["a.json", "b.json"])
        self.assertEqual(res["last_error"], "load_job_io_error: the batch file cannot be read")

        def both(pending: list[Path], kwargs: dict[str, Any]) -> Any:
            return BatchPass(tuple(pending), frozenset({"a.json"}), None, False, False)

        self._fake_exporter(both)
        self._drain(self._drain_cfg())
        self.assertEqual(self.sent, ["b-0"])
        self.assertEqual(self._pending_names(), ["a.json"])

    def test_an_exporter_os_error_ends_the_drain_redacted(self) -> None:
        self._two_files()
        self._fake_exporter(error=OSError(f"disk full {_TOKEN}"))
        res = self._drain(self._drain_cfg())
        self.assertEqual(res["outcome"], "error")
        self.assertTrue(res["last_error"].startswith("load_job_error: disk full"), res["last_error"])
        self.assertNotIn(_TOKEN, json.dumps(res))
        self.assertNotIn(_TOKEN, json.dumps(spool.read_drain_status(self.dest)))
        self.assertEqual(self.sent, [])

    def test_an_exporter_that_cannot_be_loaded_holds_the_queue(self) -> None:
        real = drainer._import_sibling
        for transport, manifest in (("load_job", False), ("insert_all", True)):
            with self.subTest(transport=transport):
                self._fresh()
                self._two_files()
                if manifest:
                    (self.dest / _MANIFEST).write_text("{}", encoding="utf-8")
                with mock.patch.object(
                    drainer,
                    "_import_sibling",
                    side_effect=lambda name: None if name == "batch_exporter" else real(name),
                ):
                    res = self._drain(self._drain_cfg(transport))
                self.assertEqual(res["outcome"], "error")
                self.assertEqual(
                    res["last_error"],
                    "load_job_unavailable: batch_exporter.py could not be imported",
                )
                self.assertEqual(self._pending_names(), ["a.json", "b.json"])
        self.assertEqual(self.sent, [])

    def test_the_status_record_keeps_the_transport_and_the_batch(self) -> None:
        self._two_files()
        job = {"job_id": _JOB_ID, "state": "submitted", "attempt": 1, "rows": 3, "bytes": 99}

        def waiting(pending: list[Path], kwargs: dict[str, Any]) -> Any:
            kwargs["stats"]["load_job"] = dict(job)
            return _waits(pending, kwargs)

        self._fake_exporter(waiting)
        self._drain(self._drain_cfg())
        record = spool.read_drain_status(self.dest)
        self.assertEqual(record["outcome"], "deferred")
        self.assertEqual(record["transport"], "load_job")
        self.assertEqual(record["load_job"], job)

        self._fresh()
        self._two_files()
        self._drain(self._drain_cfg("insert_all"))
        record = spool.read_drain_status(self.dest)
        self.assertEqual(record["outcome"], "ok")
        self.assertNotIn("transport", record)
        self.assertNotIn("load_job", record)

    def test_a_load_job_flush_loads_every_row_once(self) -> None:
        self._envelope("a.json", exporter_tests._rows("a", 3))
        self._envelope("b.json", exporter_tests._rows("b", 2))
        self.server.reply_done = True
        self.server.running_gets = 0
        res = self._drain(self._drain_cfg("load_job"), once=True, deadline_s=60.0)
        self.assertEqual(res["outcome"], "ok", res)
        self._assert_loaded_once(["a-0", "a-1", "a-2", "b-0", "b-1"])
        self.assertEqual(len(self._upload_ids()), 1)
        self.assertEqual(self.sent, [])
        self.assertEqual(self._pending_names(), [])
        self.assertIsNone(self._manifest())
        self.assertEqual(res["transport"], "load_job")
        self.assertIsNone(res["load_job"])
        self.assertEqual(res["rows_sent"], 5)

    def test_going_back_to_insert_all_finishes_the_batch_in_flight_first(self) -> None:
        self._envelope("a.json", exporter_tests._rows("a", 2))
        self.server.running_gets = 12
        self._run(deadline_in=40)
        self.assertEqual(self._manifest()["state"], "submitted")
        self._envelope("c.json", exporter_tests._rows("c", 2))
        batch_exporter._MEMORY_BACKOFF.clear()
        self.server.running_gets = 0
        res = self._drain(self._drain_cfg("insert_all"), once=True, ignore_backoff=True)
        self.assertEqual(res["transport"], "insert_all")
        self.assertEqual(res["outcome"], "ok", res)
        self._assert_loaded_once(["a-0", "a-1"])
        self.assertEqual(self._upload_ids(), [exporter_tests._JOB0])
        self.assertEqual(sorted(self.sent), ["c-0", "c-1"])
        self.assertIsNone(self._manifest())
        self.assertEqual(self._pending_names(), [])

    def test_a_pending_file_with_a_row_of_the_batch_in_flight_waits_for_its_end(self) -> None:
        self._envelope("a.json", exporter_tests._rows("a", 2))
        self.server.running_gets = 100
        self._run(deadline_in=40)
        self.assertEqual(self._manifest()["state"], "submitted")
        # The transport is switched back, and the hooks write a-1 again while
        # the job runs: b.json is not in the batch, and holds a row of it.
        self._envelope("b.json", [exporter_tests._row("a-1"), exporter_tests._row("b-0")])
        self._envelope("c.json", exporter_tests._rows("c", 1))
        batch_exporter._MEMORY_BACKOFF.clear()
        # Deterministic virtual clock: enough budget for one jobs.get poll, not a second.
        orig_mono = time.monotonic
        advance = [0.0]

        def fake_mono() -> float:
            return orig_mono() + advance[0]

        def fake_sleep(seconds: float) -> None:
            advance[0] += max(0.0, float(seconds))

        fake_time = types.SimpleNamespace(
            time=time.time, monotonic=fake_mono, sleep=fake_sleep
        )
        with mock.patch.object(drainer, "time", fake_time):
            res = self._drain(self._drain_cfg("insert_all"), deadline_s=2.9, ignore_backoff=True)
        # insertAll would send a-1 while the job may load it: b.json waits.
        self.assertEqual(self.sent, ["c-0"])
        self.assertEqual(self._pending_names(), ["a.json", "b.json"])
        self.assertEqual(self._rows_of("b.json"), ["a-1", "b-0"])
        self.assertEqual(self._manifest()["state"], "submitted")
        self.assertEqual((res["outcome"], res["pending_remaining"]), ("deferred", 2), res)
        self.assertEqual((res["rows_already_handled"], res["files_already_handled"]), (0, 0))
        # The job ends: b.json is sent without the row it loaded.
        self.server.running_gets = 0
        batch_exporter._MEMORY_BACKOFF.clear()
        res = self._drain(self._drain_cfg("insert_all"), ignore_backoff=True)
        self.assertEqual(res["outcome"], "ok", res)
        self._assert_loaded_once(["a-0", "a-1"])
        self.assertEqual(self.sent, ["c-0", "b-0"])
        self.assertEqual((res["rows_already_handled"], res["files_already_handled"]), (1, 0))
        self.assertEqual(self._pending_names(), [])
        self.assertIsNone(self._manifest())

    def test_every_load_job_drain_result_has_the_counters(self) -> None:
        zero = dict.fromkeys(drainer._LOAD_JOB_COUNTERS, 0)

        def counters(res: dict[str, Any]) -> dict[str, Any]:
            return {key: res[key] for key in drainer._LOAD_JOB_COUNTERS}

        missing = self.dest / "missing"
        res = drainer.drain_destination(missing, self._drain_cfg(), once=True)
        self.assertEqual((res["outcome"], counters(res)), ("idle", zero))
        res = drainer.drain_destination(missing, self._drain_cfg("insert_all"), once=True)
        self.assertEqual(set(res) & set(zero), set())

        self._fake_exporter(_sends_all)
        self._two_files()
        res = self._drain(self._drain_cfg())
        self.assertEqual((res["outcome"], counters(res)), ("ok", zero))

        self._two_files()
        res = self._drain(self._drain_cfg("insert_all"))
        self.assertEqual(res["outcome"], "ok")
        self.assertEqual(set(res) & set(zero), set())
        # A file of the exporter hands the queue to it, and it may count.
        (self.dest / ".load_completed.json").write_text("{}", encoding="utf-8")
        self._two_files()
        res = self._drain(self._drain_cfg("insert_all"))
        self.assertEqual((res["transport"], counters(res)), ("insert_all", zero))

    def test_a_locked_load_job_drain_has_the_counters(self) -> None:
        if drainer.fcntl is None:
            self.skipTest("holding .drainer.lock needs fcntl.flock")
        self._two_files()
        with drainer.acquire_dest_lock(self.dest) as holder:
            self.assertTrue(holder)
            res = self._drain(self._drain_cfg(), deadline_s=0.05)
        self.assertEqual((res["outcome"], res["pending_remaining"]), ("locked", 2))
        self.assertEqual(
            {key: res[key] for key in drainer._LOAD_JOB_COUNTERS},
            dict.fromkeys(drainer._LOAD_JOB_COUNTERS, 0),
        )

    def test_rows_a_job_may_have_loaded_are_set_aside_and_counted(self) -> None:
        self._envelope("a.json", exporter_tests._rows("a", 3))
        self.server.reply_done = True
        self.server.running_gets = 0
        # The job ends without an error but reports other rows than were sent.
        self.server.output_rows = "999"
        res = self._drain(self._drain_cfg(), once=True, deadline_s=60.0)
        names = ("rows_sent", "rows_dead_lettered", *drainer._LOAD_JOB_COUNTERS)
        self.assertEqual(
            {key: res[key] for key in names},
            {
                "rows_sent": 0,
                "rows_dead_lettered": 0,
                "rows_uncertain": 3,
                "files_uncertain": 1,
                "rows_already_handled": 0,
                "files_already_handled": 0,
                "rows_already_loaded": 0,
            },
            res,
        )
        # Nothing was sent, retried or dead-lettered, so the outcome alone does
        # not tell: the commands look at the counters.
        self.assertEqual(res["outcome"], "idle")
        self.assertTrue(res["last_error"].startswith("load_job_row_count_mismatch: "), res)
        self.assertEqual(self._pending_names(), [])
        self.assertEqual(self.sent, [])
        self.assertEqual(drainer.load_job_uncertain(self.dest), {"files": 1, "rows": 3, "error": ""})

        # The same rows written again (an outbox replay) are removed, not sent.
        self._envelope("a.json", exporter_tests._rows("a", 3))
        res = self._drain(self._drain_cfg(), once=True, deadline_s=60.0)
        self.assertEqual(
            {key: res[key] for key in drainer._LOAD_JOB_COUNTERS},
            {
                "rows_uncertain": 0,
                "files_uncertain": 0,
                "rows_already_handled": 3,
                "files_already_handled": 1,
                "rows_already_loaded": 0,
            },
            res,
        )
        self.assertEqual(self._pending_names(), [])
        self.assertEqual(self.sent, [])
        self.assertEqual(len(self._upload_ids()), 1)
        self.assertEqual(drainer.load_job_uncertain(self.dest), {"files": 1, "rows": 3, "error": ""})

    def _record_lists_a_loaded_row(self) -> None:
        """A load job loads l-0: the record of ended batches lists it as loaded."""
        self._envelope("l.json", [exporter_tests._row("l-0")])
        self.server.reply_done = True
        self.server.running_gets = 0
        self._run()
        self.server.reply_done = False
        self.assertEqual(self._record_jobs(), [(exporter_tests._JOB0, "loaded", ["l.json"])])

    def test_insert_all_takes_listed_rows_out_and_a_late_row_joins_its_copy(self) -> None:
        row = exporter_tests._row

        def copies() -> list[list[str]]:
            return [[r["event_id"] for r in entry["rows"]] for entry in self._uncertain()]

        self._record_lists_a_loaded_row()
        # The job of a second batch, a-0 and a-1, cannot be followed to its end.
        # While it ran, the hook took a.json away and wrote a-1 into x.json: the
        # copy of a.json in load-uncertain/ holds a-1 alone.
        source = self._envelope("a.json", exporter_tests._rows("a", 2))
        denied = ("status", 403, exporter_tests._error(403, "Access Denied: Job", "accessDenied"))
        self.server.faults["job"].extend([denied] * 20)
        self._run(max_retry_age_s=1500)
        for _ in range(2):
            self.clock.advance(700)
            self._run(max_retry_age_s=1500)
        self.clock.advance(700)
        source.unlink()
        self._envelope("x.json", [row("a-1")])
        self._run(max_retry_age_s=1500)
        self.assertEqual(
            [(outcome, names) for _, outcome, names in self._record_jobs()],
            [("loaded", ["l.json"]), ("uncertain", ["a.json"])],
        )
        self.assertEqual(copies(), [["a-1"]])
        # The transport is switched back. The hook writes a-0 (in no copy yet),
        # l-0 and a new row again: only the new row is sent.
        self._envelope("y.json", [row("a-0"), row("l-0"), row("n-0")])
        res = self._drain(self._drain_cfg("insert_all"))
        self.assertEqual(self.sent, ["n-0"])
        self.assertEqual((res["transport"], res["outcome"]), ("insert_all", "ok"), res)
        # a-1 and l-0 are taken out, and x.json, left empty, is removed; a-0
        # joins the copy of a.json.
        self.assertEqual(
            {key: res[key] for key in drainer._LOAD_JOB_COUNTERS},
            {
                "rows_uncertain": 1,
                "files_uncertain": 0,
                "rows_already_handled": 2,
                "files_already_handled": 1,
                "rows_already_loaded": 1,
            },
            res,
        )
        # The commands say so without a file count: a-0 joined a file.
        self.assertEqual(
            drainer.load_job_lines(drainer.load_job_totals([res])),
            [_aside_line(1, 0), _handled_line(2, 1), _loaded_line(1)],
        )
        self.assertEqual(self._pending_names(), [])
        self.assertEqual(copies(), [["a-0", "a-1"]])
        self.assertEqual(
            drainer.load_job_uncertain(self.dest), {"files": 1, "rows": 2, "error": ""}
        )
        # Each row of the two jobs reached BigQuery once, and the record is kept.
        self._assert_loaded_once(["l-0", "a-0", "a-1"])
        self.assertEqual(len(self._record_jobs()), 2)
        self.assertEqual(self._dead_letters(prefix=""), [])

    def test_a_file_that_cannot_be_read_waits_while_insert_all_sends_the_others(self) -> None:
        row = exporter_tests._row
        self._record_lists_a_loaded_row()
        # x.json cannot be read for a while (no file descriptor left). It may
        # hold a row the record lists, so it waits, and is read again after a
        # back-off; y.json is sent in the meantime.
        switch = self._unreadable("x.json")
        real = batch_exporter.process_pending
        cfg = self._drain_cfg("insert_all")
        for once in (True, False):
            with self.subTest(once=once):
                batch_exporter._MEMORY_BACKOFF.clear()
                self.sent.clear()
                held = self._envelope("x.json", [row("l-0"), row("n-0")])
                before = held.read_bytes()
                self._envelope("y.json", [row("m-0")])
                switch["on"] = True
                try:
                    with mock.patch.object(batch_exporter, "process_pending", wraps=real) as spy:
                        res = self._drain(cfg, once=once, deadline_s=3.0)
                finally:
                    switch["on"] = False
                self.assertEqual(self.sent, ["m-0"])
                self.assertEqual(self._pending_names(), ["x.json"])
                self.assertEqual(held.read_bytes(), before)
                self.assertEqual(self._dead_letters(prefix=""), [])
                if once:
                    self.assertEqual(spy.call_count, 1)
                    self.assertEqual((res["outcome"], res["files_retried"]), ("partial", 1), res)
                    self.assertTrue(res["last_error"].startswith("load_job_read_error: "), res)
                else:
                    # The back-off grows while the file cannot be read: no busy loop.
                    self.assertLessEqual(spy.call_count, 8)
                    self.assertEqual(
                        (res["outcome"], res["last_error"]), ("timeout", "drain_timeout"), res
                    )

    def test_a_batch_handed_over_to_insert_all_ends_in_the_same_drain(self) -> None:
        # The first upload is refused, or the endpoint does not take it (a 404
        # page that is not a BigQuery error): the batch goes to insertAll.
        faults = (("denied", exporter_tests._NO_JOBS), ("no_upload", exporter_tests._PAGE_404))
        cases = [(kind, fault, once) for kind, fault in faults for once in (True, False)]
        for kind, fault, once in cases:
            with self.subTest(kind=kind, once=once):
                self._fresh()
                self.sent.clear()
                # Due by the real clock, which a drain uses, also without --once.
                self.clock.wall = time.time()
                self._envelope("a.json", exporter_tests._rows("a", 1))
                self.server.faults["upload"].append(fault)
                res = self._drain(self._drain_cfg(), once=once, idle_exit_s=0.2)
                self.assertEqual(self.sent, ["a-0"])
                self.assertEqual((res["outcome"], res["pending_remaining"]), ("ok", 0), res)
                self.assertIsNone(res.get("load_job", "missing"), res)
                self.assertIsNone(self._manifest())
                self.assertIsNone(drainer.load_job_in_flight(self.dest))
                record = spool.read_drain_status(self.dest)
                self.assertIsNone(record.get("load_job", "missing"), record)
                self.assertEqual(self._table_ids(), [])

    def test_a_batch_file_without_pending_files_goes_to_the_exporter_once(self) -> None:
        def handed_over() -> None:
            self._envelope("a.json", exporter_tests._rows("a", 1))
            self.server.faults["upload"].append(exporter_tests._NO_JOBS)
            self._run()
            self.assertEqual(self._manifest()["state"], "delegated")

        def half_removed() -> None:
            self._envelope("a.json", exporter_tests._rows("a", 1))
            self.server.reply_done = True
            self.server.running_gets = 0
            with self._failing_io("_unlink", 1):
                exporter_tests._run_without_oserror(self)
            # _run_without_oserror records backoff on self.clock.mono (1000.0);
            # clear it before _drain below checks real time.monotonic().
            batch_exporter._MEMORY_BACKOFF.clear()
            self.assertEqual(self._manifest()["state"], "completing")

        def newer() -> None:
            _write_private(self.dest / _MANIFEST, json.dumps({"version": 99}))

        def dangling() -> None:
            _symlink_or_skip(self, self.dest / "nowhere", self.dest / _MANIFEST)

        cases = (
            (handed_over, True, None),
            (half_removed, True, None),
            (newer, False, "idle"),
            (dangling, False, "error"),
        )
        for setup, dropped, expected_outcome in cases:
            with self.subTest(setup=setup.__name__):
                self._fresh()
                self.sent.clear()
                setup()
                for path in self._pending():
                    path.unlink()
                manifest = self.dest / _MANIFEST
                before = _file_or_link(manifest)
                real = batch_exporter.process_pending
                with mock.patch.object(batch_exporter, "process_pending", wraps=real) as spy:
                    started = time.monotonic()
                    res = self._drain(
                        self._drain_cfg(), once=False, deadline_s=10.0, idle_exit_s=0.3
                    )
                    elapsed = time.monotonic() - started
                # A pass that changes nothing is not repeated: newer idles out,
                # dangling symlink manifest fails fast as an error.
                self.assertEqual(spy.call_count, 1)
                self.assertLess(elapsed, 5.0)
                self.assertEqual(self.sent, [])
                if dropped:
                    self.assertIsNone(self._manifest())
                    self.assertIsNone(res.get("load_job", "missing"), res)
                else:
                    self.assertEqual(_file_or_link(manifest), before)
                    self.assertEqual(res["outcome"], expected_outcome, res)

    def _insert_all_fails_for(self, prefix: str) -> Any:
        """Patches insertAll: a retry for a batch with a row of ``prefix``; the others are sent."""

        def insert_rows(
            project: str, dataset: str, table: str, rows: list[dict[str, Any]], **kwargs: Any
        ) -> Any:
            if any(row["event_id"].startswith(prefix) for row in rows):
                return bigquery_rest.InsertOutcome(kind="retry", message="insert_all_test_error")
            self.sent.extend(row["event_id"] for row in rows)
            return bigquery_rest.InsertOutcome(kind="ok")

        return mock.patch.object(self.client, "insert_rows", insert_rows)

    def test_the_insert_all_error_stays_while_a_handed_over_batch_waits_for_it(self) -> None:
        self._envelope("a.json", exporter_tests._rows("a", 1))
        self._envelope("b.json", exporter_tests._rows("b", 1))
        self.server.faults["upload"].append(exporter_tests._NO_JOBS)
        with self._insert_all_fails_for("b-"):
            res = self._drain(self._drain_cfg())
        self.assertEqual(self.sent, ["a-0"])
        self.assertEqual(self._pending_names(), ["b.json"])
        self.assertEqual(self._manifest()["state"], "delegated")
        self.assertEqual((res.get("load_job") or {}).get("state"), "delegated", res)
        self.assertEqual(
            (res["outcome"], res["last_error"]), ("partial", "insert_all_test_error"), res
        )

    def test_an_error_in_the_pass_that_drops_a_handed_over_batch_ends_the_drain(self) -> None:
        self._envelope("a.json", exporter_tests._rows("a", 1))
        self.server.faults["upload"].append(exporter_tests._NO_JOBS)
        real = batch_exporter.process_pending
        calls: list[int] = []

        def process_pending(pending: Any, *args: Any, **kwargs: Any) -> Any:
            calls.append(len(pending))
            if len(calls) == 2:
                raise OSError(f"disk full {_TOKEN}")
            return real(pending, *args, **kwargs)

        with mock.patch.object(batch_exporter, "process_pending", process_pending):
            res = self._drain(self._drain_cfg())
        # The pass after insertAll took the last file of the batch raised.
        self.assertEqual(calls, [1, 0])
        self.assertEqual(self.sent, ["a-0"])
        self.assertEqual(res["outcome"], "error", res)
        self.assertTrue(res["last_error"].startswith("load_job_error: disk full"), res)
        self.assertNotIn(_TOKEN, json.dumps(res))
        self.assertNotIn(_TOKEN, json.dumps(spool.read_drain_status(self.dest)))
        # The next drain drops the batch.
        self.assertEqual(self._manifest()["state"], "delegated")
        res = self._drain(self._drain_cfg())
        self.assertIsNone(self._manifest())
        self.assertIsNone(res.get("load_job", "missing"), res)
        self.assertEqual(self.sent, ["a-0"])

    def test_the_pass_that_drops_a_handed_over_batch_needs_rows_sent_and_no_stop(self) -> None:
        real = batch_exporter.process_pending

        def retry(*args: Any, **kwargs: Any) -> Any:
            return bigquery_rest.InsertOutcome(kind="retry", message="insert_all_test_error")

        # insertAll sends nothing: the batch is as it was, and is not asked again.
        self._envelope("a.json", exporter_tests._rows("a", 1))
        self.server.faults["upload"].append(exporter_tests._NO_JOBS)
        with mock.patch.object(self.client, "insert_rows", retry):
            self._drain(self._drain_cfg())
            self.assertEqual(self._manifest()["state"], "delegated")
            with mock.patch.object(batch_exporter, "process_pending", wraps=real) as spy:
                res = self._drain(self._drain_cfg(), ignore_backoff=True)
        self.assertEqual(spy.call_count, 1)
        self.assertEqual(self._manifest()["state"], "delegated")
        self.assertEqual(res["last_error"], "insert_all_test_error", res)

        def stop_at_b(error: BaseException) -> Callable[..., Any]:
            process = drainer._process_envelope_file

            def fake(path: Path, *args: Any, **kwargs: Any) -> Any:
                if path.name == "b.json":
                    raise error
                return process(path, *args, **kwargs)

            return fake

        # A dry-run envelope or a queue error stops the drain: nothing is asked after it.
        stops = (
            (drainer._DryRunEnvelopeError(), "dry_run"),
            (drainer._SpoolRewriteError("rewrite failed"), "error"),
        )
        for error, outcome in stops:
            with self.subTest(outcome=outcome):
                self._fresh()
                self.sent.clear()
                self._two_files()
                self.server.faults["upload"].append(exporter_tests._NO_JOBS)
                with mock.patch.object(drainer, "_process_envelope_file", stop_at_b(error)):
                    with mock.patch.object(batch_exporter, "process_pending", wraps=real) as spy:
                        res = self._drain(self._drain_cfg())
                self.assertEqual(spy.call_count, 1)
                self.assertEqual(self.sent, ["a-0", "a-1"])
                self.assertEqual(self._pending_names(), ["b.json"])
                self.assertEqual(self._manifest()["state"], "delegated")
                self.assertEqual(res["outcome"], outcome, res)

    def test_a_flush_request_stays_while_a_file_is_left_after_a_handed_over_batch(self) -> None:
        # insertAll sends a.json, the last file of a batch handed over to it, and
        # leaves b.json (deferred by next_attempt_at with attempts=0, so it is
        # still eligible to be sealed into a load job), which a flush request
        # asked for as well.
        real = batch_exporter.process_pending
        for once in (False, True):
            with self.subTest(once=once):
                self._fresh()
                self.sent.clear()
                # Due by the real clock, which a drain uses, also without --once.
                self.clock.wall = time.time()
                self._envelope("a.json", exporter_tests._rows("a", 1))
                self.server.faults["upload"].append(exporter_tests._NO_JOBS)
                self._run()
                self.assertEqual(self._manifest()["state"], "delegated")
                self._envelope(
                    "b.json",
                    exporter_tests._rows("b", 1),
                    age=0,
                    next_attempt_at=time.time() + 60.0,
                )
                batch_exporter.request_flush(self.dest)
                batch_exporter._MEMORY_BACKOFF.clear()
                self.server.reply_done = True
                self.server.running_gets = 0
                with mock.patch.object(batch_exporter, "process_pending", wraps=real) as spy:
                    res = self._drain(self._drain_cfg(), once=once, idle_exit_s=0.2)
                # The pass that drops the batch gets the files still pending, as
                # the next pass would; with --once, none.
                passes = [[Path(p).name for p in call.args[0]] for call in spy.call_args_list]
                self.assertEqual(passes[:2], [["a.json", "b.json"], [] if once else ["b.json"]])
                self.assertEqual(self.sent, ["a-0"])
                self.assertIsNone(self._manifest())
                if once:
                    # A --once drain does not seal the file insertAll deferred.
                    self.assertEqual(self._table_ids(), [])
                    self.assertEqual(self._pending_names(), ["b.json"])
                    self.assertEqual((res["outcome"], res["rows_sent"]), ("ok", 1), res)
                else:
                    # The request stays while b.json is left: the drain seals it at
                    # once, and its load job loads it.
                    self.assertEqual(self._table_ids(), ["b-0"])
                    self.assertEqual(self._pending_names(), [])
                    self.assertFalse(os.path.lexists(self.dest / _MARKER))
                    self.assertEqual((res["outcome"], res["rows_sent"]), ("ok", 2), res)

    def test_a_flush_request_stays_for_a_held_file_after_a_handed_over_batch(self) -> None:
        # The record of ended batches lists a row, and c.json cannot be read: it
        # waits, insertAll does not get it, and the flush request stays for it.
        self.clock.wall = time.time()
        self._record_lists_a_loaded_row()
        self._envelope("a.json", exporter_tests._rows("a", 1))
        self.server.faults["upload"].append(exporter_tests._NO_JOBS)
        self._run()
        self.assertEqual(self._manifest()["state"], "delegated")
        self._envelope("c.json", exporter_tests._rows("c", 1), age=0)
        batch_exporter.request_flush(self.dest)
        batch_exporter._MEMORY_BACKOFF.clear()
        switch = self._unreadable("c.json")
        switch["on"] = True
        try:
            res = self._drain(self._drain_cfg(), once=False, deadline_s=3.0, idle_exit_s=0.2)
        finally:
            switch["on"] = False
        self.assertEqual(self.sent, ["a-0"])
        self.assertIsNone(self._manifest())
        self.assertEqual(self._pending_names(), ["c.json"])
        self.assertTrue(os.path.lexists(self.dest / _MARKER))
        self.assertEqual((res["outcome"], res["last_error"]), ("timeout", "drain_timeout"), res)

    def _handed_over_and_b_left(
        self, *, flush: bool, b_next_attempt_at: float | None = None
    ) -> None:
        """a.json is the file of a batch handed over to insertAll; b.json is new, not due yet."""
        # Due by the real clock, which a drain uses.
        self.clock.wall = time.time()
        self._envelope("a.json", exporter_tests._rows("a", 1))
        self.server.faults["upload"].append(exporter_tests._NO_JOBS)
        self._run()
        self.assertEqual(self._manifest()["state"], "delegated")
        extra: dict[str, Any] = {}
        if b_next_attempt_at is not None:
            extra["next_attempt_at"] = b_next_attempt_at
        self._envelope("b.json", exporter_tests._rows("b", 1), age=0, **extra)
        if flush:
            batch_exporter.request_flush(self.dest)
        batch_exporter._MEMORY_BACKOFF.clear()

    def _drop_pass_at_the_deadline(
        self, head_start_s: float = 0.0
    ) -> tuple[Any, list[list[str]]]:
        """A patch of the exporter, and the names of the files each call gets.

        Its second call, the pass that drops a batch handed over to insertAll,
        advances a virtual clock past the drain's deadline before returning,
        without sleeping in real time. With ``head_start_s`` that call's clock
        runs that many seconds behind, and its sleeps only move that clock: it
        has the time to send a batch and to poll its job.
        """
        real = batch_exporter.process_pending
        calls: list[list[str]] = []
        orig_mono = time.monotonic
        advance = [0.0]

        def fake_mono() -> float:
            return orig_mono() + advance[0]

        def fake_sleep(seconds: float) -> None:
            advance[0] += max(0.0, float(seconds))

        fake_time = types.SimpleNamespace(
            time=time.time, monotonic=fake_mono, sleep=fake_sleep
        )

        def process_pending(pending: Any, *args: Any, **kwargs: Any) -> Any:
            calls.append([Path(p).name for p in pending])
            if len(calls) != 2:
                return real(pending, *args, **kwargs)
            if head_start_s:
                behind = [head_start_s]

                def monotonic() -> float:
                    return fake_mono() - behind[0]

                def sleep(seconds: float) -> None:
                    behind[0] -= seconds

                kwargs.update(monotonic=monotonic, sleep=sleep)
            result = real(pending, *args, **kwargs)
            remaining = kwargs["deadline"] - fake_mono()
            if remaining >= 0:
                advance[0] += remaining + 0.05
            return result

        @contextlib.contextmanager
        def _patched() -> Any:
            with (
                mock.patch.object(drainer, "time", fake_time),
                mock.patch.object(batch_exporter, "process_pending", process_pending),
            ):
                yield

        return _patched(), calls

    def test_a_batch_sent_after_a_handed_over_batch_is_deferred_at_the_deadline(self) -> None:
        # insertAll sends a.json, the last file of a batch handed over to it, and
        # leaves b.json (deferred by next_attempt_at with attempts=0), which a
        # flush request asked for. The pass that drops the batch seals b.json
        # and sends it, and the time of the drain runs out while its job runs:
        # rows wait for that job, so the drain ends deferred, and a detached
        # drainer starts the next (see main).
        self._handed_over_and_b_left(flush=True, b_next_attempt_at=time.time() + 60.0)
        self.server.running_gets = 100
        patch, calls = self._drop_pass_at_the_deadline(head_start_s=60.0)
        with patch:
            res = self._drain(self._drain_cfg(), once=False, deadline_s=2.0)
        self.assertEqual(calls, [["a.json", "b.json"], ["b.json"]])
        self.assertEqual(self.sent, ["a-0"])
        self.assertEqual(self._table_ids(), ["b-0"])
        manifest = self._manifest()
        self.assertEqual(
            (manifest["state"], [entry["name"] for entry in manifest["files"]]),
            ("submitted", ["b.json"]),
        )
        self.assertEqual((res.get("load_job") or {}).get("state"), "submitted", res)
        self.assertEqual((res["outcome"], res["pending_remaining"]), ("deferred", 1), res)
        self.assertNotEqual(res["last_error"], "drain_timeout", res)

    def test_files_not_due_after_a_handed_over_batch_are_deferred_at_the_deadline(self) -> None:
        # As above without the flush request: the pass that drops the batch
        # finds b.json not due yet, and the time of the drain runs out as it
        # returns. b.json waits for its batch to come due: deferred.
        self._handed_over_and_b_left(flush=False)
        patch, calls = self._drop_pass_at_the_deadline()
        with self._insert_all_fails_for("b-"), patch:
            res = self._drain(self._drain_cfg(), once=False, deadline_s=2.0)
        self.assertEqual(calls, [["a.json", "b.json"], ["b.json"]])
        self.assertEqual(self.sent, ["a-0"])
        self.assertEqual(self._table_ids(), [])
        self.assertIsNone(self._manifest())
        self.assertIsNone(res.get("load_job", "missing"), res)
        self.assertEqual(self._pending_names(), ["b.json"])
        self.assertEqual((res["outcome"], res["pending_remaining"]), ("deferred", 1), res)
        self.assertNotEqual(res["last_error"], "drain_timeout", res)

    def test_a_wait_the_first_pass_found_stands_after_a_handed_over_batch(self) -> None:
        # The first pass hands a.json to insertAll and holds b.json, which
        # changed while it was read: it is to be read again at once. With
        # --once the pass that drops the batch gets no file, so it does not
        # end that wait.
        self._two_files()
        in_flight = {
            "job_id": _JOB_ID,
            "state": "delegated",
            "attempt": 0,
            "rows": 2,
            "bytes": 100,
            "retry_age_s": 0,
        }

        def hands_over(pending: list[Path], kwargs: dict[str, Any]) -> Any:
            kwargs["stats"]["load_job"] = dict(in_flight)
            held = frozenset({"b.json"})
            return BatchPass(tuple(pending[:1]), held, time.monotonic(), True, False)

        def drops(pending: list[Path], kwargs: dict[str, Any]) -> Any:
            kwargs["stats"]["load_job"] = None
            return BatchPass((), frozenset(), None, False, True)

        calls = self._fake_exporter(hands_over, drops)
        res = self._drain(self._drain_cfg())
        self.assertEqual([call["pending"] for call in calls], [["a.json", "b.json"], []])
        self.assertEqual(self.sent, ["a-0", "a-1"])
        self.assertEqual(self._pending_names(), ["b.json"])
        self.assertEqual((res["outcome"], res["pending_remaining"]), ("deferred", 1), res)

    def test_a_queue_reached_after_the_wait_budget_has_the_load_job_keys(self) -> None:
        self._envelope("a.json", exporter_tests._rows("a", 1))
        self.server.running_gets = 12
        self._run(deadline_in=40)
        self.assertEqual(self._manifest()["state"], "submitted")
        zero = dict.fromkeys(drainer._LOAD_JOB_COUNTERS, 0)
        load_job = self._drain_cfg()
        for kwargs in ({"cfg": load_job}, {"cfg": None, "cfg_by_dest": {self.dest: load_job}}):
            with self.subTest(kwargs=sorted(kwargs)):
                (res,) = drainer.drain_destinations_with_wait([self.dest], timeout_s=0.0, **kwargs)
                self.assertEqual((res["outcome"], res["pending_remaining"]), ("timeout", 1))
                self.assertEqual(res.get("transport"), "load_job")
                self.assertEqual({key: res.get(key) for key in zero}, zero)
                self.assertEqual(res.get("load_job"), drainer.load_job_in_flight(self.dest))
                self.assertEqual(res["load_job"]["state"], "submitted")
        (res,) = drainer.drain_destinations_with_wait(
            [self.dest], self._drain_cfg("insert_all"), timeout_s=0.0
        )
        self.assertEqual(res["outcome"], "timeout")
        self.assertEqual(set(res) & {"transport", "load_job", *zero}, set())

    def test_leftover_load_claim_recovers_without_pending_files(self) -> None:
        # Contract 1: leftover .load_claim-* files trigger batch_exporter even
        # when list_pending_files returns empty, under both transports and for
        # cleanup claims whose rows are already recorded as loaded.
        for mode in ("insert_all", "load_job", "cleanup_loaded"):
            with self.subTest(mode=mode):
                self._fresh()
                self.sent.clear()
                self.server.reply_done = True
                self.server.running_gets = 0
                if mode == "cleanup_loaded":
                    self._record_lists_a_loaded_row()
                    src = self._envelope("l.json", [exporter_tests._row("l-0")])
                    tag = batch_exporter._cleanup_tag(exporter_tests._JOB0, "l.json")
                    claim = self.dest / f"{batch_exporter.CLAIM_PREFIX}c-{tag}-deadbeef0001-l.json"
                    os.rename(src, claim)
                    transport = "insert_all"
                else:
                    src = self._envelope("a.json", exporter_tests._rows("a", 1))
                    claim = self.dest / f"{batch_exporter.CLAIM_PREFIX}deadbeef0001-a.json"
                    os.rename(src, claim)
                    transport = mode
                self.assertEqual(self._pending_names(), [])
                res = self._drain(self._drain_cfg(transport), once=True, deadline_s=30.0)
                leftover = [
                    p.name
                    for p in self.dest.iterdir()
                    if p.name.startswith(batch_exporter.CLAIM_PREFIX)
                ]
                self.assertEqual(leftover, [])
                self.assertEqual(self._pending_names(), [])
                if mode == "insert_all":
                    self.assertEqual(self.sent, ["a-0"])
                    self.assertEqual((res["outcome"], res["rows_sent"]), ("ok", 1), res)
                elif mode == "load_job":
                    self.assertEqual(self.sent, [])
                    self.assertEqual(self._table_ids(), ["a-0"])
                    self.assertEqual((res["outcome"], res["rows_sent"]), ("ok", 1), res)
                else:
                    self.assertEqual(self.sent, [])
                    self.assertEqual(res["rows_already_loaded"], 1, res)
                    self.assertEqual(res["rows_already_handled"], 1, res)
                    self.assertEqual(res["files_already_handled"], 1, res)

    def test_symlink_load_claim_without_pending_files_does_not_busy_loop(self) -> None:
        # A poisoned/symlink .load_claim-* file is attempted once and fails
        # cleanly as an error instead of spinning or reporting false-green idle.
        bad_claim = self.dest / f"{batch_exporter.CLAIM_PREFIX}deadbeef0002-a.json"
        _symlink_or_skip(self, self.dest / "nowhere", bad_claim)
        self.assertEqual(self._pending_names(), [])
        real = batch_exporter.process_pending
        with mock.patch.object(batch_exporter, "process_pending", wraps=real) as spy:
            started = time.monotonic()
            res = self._drain(
                self._drain_cfg("insert_all"), once=False, deadline_s=10.0, idle_exit_s=0.15
            )
            elapsed = time.monotonic() - started
        self.assertEqual(spy.call_count, 1)
        self.assertLess(elapsed, 4.0)
        self.assertEqual(res["outcome"], "error", res)
        self.assertTrue(str(res.get("last_error") or "").startswith("load_job_io_error: "), res)

    def test_idle_exit_wakeup_recovers_late_load_claim(self) -> None:
        if drainer.fcntl is None:
            self.skipTest("idle-exit wake-up window requires fcntl")
        planted = [False]
        real_acquire = drainer.acquire_dest_lock

        @drainer.contextlib.contextmanager
        def acquire_and_plant(dest_dir: Path, *args: Any, **kwargs: Any) -> Any:
            with real_acquire(dest_dir, *args, **kwargs) as acquired:
                yield acquired
            if not planted[0]:
                planted[0] = True
                src = self._envelope("w.json", exporter_tests._rows("w", 1))
                os.rename(src, self.dest / f"{batch_exporter.CLAIM_PREFIX}wake00000001-w.json")

        with mock.patch.object(drainer, "acquire_dest_lock", acquire_and_plant):
            res = self._drain(
                self._drain_cfg("insert_all"), once=False, deadline_s=10.0, idle_exit_s=0.05
            )
        self.assertTrue(planted[0])
        self.assertEqual(self.sent, ["w-0"])
        self.assertEqual((res["outcome"], res["rows_sent"]), ("ok", 1), res)
        self.assertEqual(self._pending_names(), [])

    def test_insert_all_empty_queue_without_claims_never_imports_batch_exporter(self) -> None:
        loaded: list[str] = []
        real = drainer._import_sibling

        def watch(name: str) -> Any:
            loaded.append(name)
            return real(name)

        with mock.patch.object(drainer, "_import_sibling", side_effect=watch):
            res = self._drain(self._drain_cfg("insert_all"), once=True, deadline_s=10.0)
        self.assertEqual(res["outcome"], "idle", res)
        self.assertNotIn("batch_exporter", loaded)

    def test_streaming_handoff_rescreens_rewritten_delegated_file_and_skips_loaded_rows(
        self,
    ) -> None:
        # Contract 2 ("skip"): a delegated file rewritten between process_pending
        # and insertAll to hold already-loaded rows is rescreened and never sent.
        self._record_lists_a_loaded_row()
        target = self._envelope("a.json", [exporter_tests._row("n-0")])
        real = batch_exporter.process_pending

        def process_and_overwrite(*args: Any, **kwargs: Any) -> Any:
            out = real(*args, **kwargs)
            # Simulate concurrent outbox republication replacing a.json with l-0.
            env = json.loads(target.read_text(encoding="utf-8"))
            env["rows"] = [exporter_tests._row("l-0")]
            _write_private(target, json.dumps(env))
            return out

        with mock.patch.object(batch_exporter, "process_pending", side_effect=process_and_overwrite):
            res = self._drain(self._drain_cfg("insert_all"), once=True, deadline_s=30.0)
        self.assertEqual(self.sent, [])
        self.assertEqual(self._pending_names(), [])
        self.assertEqual((res["outcome"], res["files_retried"], res["last_error"]), ("idle", 0, None), res)
        self.assertEqual(res["rows_already_loaded"], 1, res)
        self.assertEqual(res["rows_already_handled"], 1, res)
        self.assertEqual(res["files_already_handled"], 1, res)

    def test_streaming_handoff_uses_screened_snapshot_and_relocated_path(self) -> None:
        # Contract 2 ("send"): streams snap.envelope (not stale disk bytes) and
        # unlinks snap.path when screening relocated the file.
        orig = self._envelope("a.json", [exporter_tests._row("stale-0")])
        relocated = self.dest / "relocated-a.json"
        screened_env = {
            "version": spool.SPOOL_VERSION,
            "destination": dict(exporter_tests._DESTINATION),
            "rows": [exporter_tests._row("r-0")],
            "attempts": 0,
            "enqueued_at": time.time(),
        }

        def delegate_a(pending: list[Path], kwargs: dict[str, Any]) -> Any:
            return BatchPass((orig,), frozenset(), None, False, False)

        def fake_screen(path: Path, *args: Any, **kwargs: Any) -> Any:
            self.assertEqual(path, orig)
            os.rename(orig, relocated)
            return batch_exporter.StreamingSnapshot(
                "send",
                envelope=screened_env,
                did_work=True,
                path=relocated,
                raw=relocated.read_bytes(),
            )

        self._fake_exporter(delegate_a, screen=fake_screen)
        res = self._drain(self._drain_cfg("load_job"), once=True, deadline_s=30.0)
        self.assertEqual(self.sent, ["r-0"])
        self.assertEqual(self._pending_names(), [])
        self.assertFalse(relocated.exists())
        self.assertEqual((res["outcome"], res["rows_sent"], res["files_drained"]), ("ok", 1, 1), res)

    def test_streaming_handoff_flushes_empty_rows_envelope_with_pending_dead_letters(
        self,
    ) -> None:
        # Contract 2 ("send" with rows: [] + pending_dead_letters): quarantines
        # pending_dead_letters cleanly without calling insertAll.
        orig = self._envelope("a.json", [exporter_tests._row("l-0")])
        mixed_env = {
            "version": spool.SPOOL_VERSION,
            "destination": dict(exporter_tests._DESTINATION),
            "rows": [],
            "pending_dead_letters": [
                {
                    "reason": "prior_bad_row",
                    "row_errors": {"0": "invalid"},
                    "rows": [exporter_tests._row("d-0")],
                }
            ],
            "attempts": 1,
            "enqueued_at": time.time(),
        }

        def delegate_a(pending: list[Path], kwargs: dict[str, Any]) -> Any:
            return BatchPass((orig,), frozenset(), None, False, False)

        def fake_screen(path: Path, *args: Any, **kwargs: Any) -> Any:
            return batch_exporter.StreamingSnapshot(
                "send",
                envelope=mixed_env,
                did_work=True,
                path=orig,
                raw=orig.read_bytes(),
            )

        self._fake_exporter(delegate_a, screen=fake_screen)
        res = self._drain(self._drain_cfg("load_job"), once=True, deadline_s=30.0)
        self.assertEqual(self.sent, [])
        self.assertEqual(self._pending_names(), [])
        self.assertEqual(
            (res["rows_dead_lettered"], res["files_dead_lettered"], res["files_drained"]),
            (1, 1, 1),
            res,
        )
        self.assertEqual(len(self._dead_letters(prefix="")), 1)

    def test_streaming_handoff_hold_defers_file_and_propagates_wake_at(self) -> None:
        # Contract 2 ("hold"): real rescreen holds a delegated file rewritten
        # to contain an in-flight batch row, and wake_at bounds the retry sleep.
        self._envelope("s.json", [exporter_tests._row("s-0")])
        self.server.running_gets = 100
        self._run(deadline_in=40)
        self.assertEqual(self._manifest()["state"], "submitted")
        target = self._envelope("a.json", [exporter_tests._row("n-0")])
        real = batch_exporter.process_pending

        def process_and_overwrite(*args: Any, **kwargs: Any) -> Any:
            out = real(*args, **kwargs)
            if target in out.delegate:
                env = json.loads(target.read_text(encoding="utf-8"))
                env["rows"] = [exporter_tests._row("s-0")]
                _write_private(target, json.dumps(env))
            return out

        orig_mono = time.monotonic
        advance = [0.0]

        def fake_mono() -> float:
            return orig_mono() + advance[0]

        def fake_sleep(seconds: float) -> None:
            advance[0] += max(0.0, float(seconds))

        fake_time = types.SimpleNamespace(
            time=lambda: time.time() + advance[0], monotonic=fake_mono, sleep=fake_sleep
        )
        with (
            mock.patch.object(drainer, "time", fake_time),
            mock.patch.object(batch_exporter, "process_pending", side_effect=process_and_overwrite),
        ):
            res = self._drain(self._drain_cfg("insert_all"), once=True, deadline_s=30.0)
        self.assertEqual(self.sent, [])
        self.assertIn("a.json", self._pending_names())
        self.assertEqual(res["outcome"], "deferred", res)

        # Verify snap.wake_at propagates into earliest_next sleep duration.
        self._fresh()
        self.sent.clear()
        orig = self._envelope("a.json", [exporter_tests._row("n-0")])
        screen_calls = [0]

        def delegate_a(pending: list[Path], kwargs: dict[str, Any]) -> Any:
            return BatchPass((orig,) if orig.exists() else (), frozenset(), None, False, False)

        def hold_then_skip(path: Path, *args: Any, **kwargs: Any) -> Any:
            screen_calls[0] += 1
            if screen_calls[0] == 1:
                return batch_exporter.StreamingSnapshot(
                    "hold", wake_at=fake_mono() + 0.12, path=orig
                )
            orig.unlink()
            return batch_exporter.StreamingSnapshot("skip", did_work=True)

        self._fake_exporter(delegate_a, screen=hold_then_skip)
        sleeps: list[float] = []

        def record_sleep(seconds: float) -> None:
            sleeps.append(seconds)
            advance[0] += max(0.0, float(seconds))

        fake_time_2 = types.SimpleNamespace(
            time=lambda: time.time() + advance[0], monotonic=fake_mono, sleep=record_sleep
        )
        with mock.patch.object(drainer, "time", fake_time_2):
            res = self._drain(
                self._drain_cfg("load_job"), once=False, deadline_s=5.0, idle_exit_s=0.02
            )
        self.assertEqual(screen_calls[0], 2)
        self.assertEqual(self.sent, [])
        self.assertTrue(sleeps, "expected a bounded sleep after hold")
        self.assertLess(sleeps[0], 0.5)

    def test_streaming_handoff_corrupt_delegated_file_quarantined_safely(self) -> None:
        bad = _write_private(self.dest / "bad.json", "{not-valid-json")
        res = self._drain(self._drain_cfg("load_job"), once=True, deadline_s=30.0)
        self.assertFalse(bad.exists())
        self.assertEqual(self.sent, [])
        self.assertEqual(res["files_dead_lettered"], 1, res)
        self.assertTrue(str(res.get("last_error") or "").startswith("corrupt_envelope:"), res)

    def test_attempts_gt_zero_envelope_stays_on_insert_all_under_load_job(self) -> None:
        # Contract 4: envelopes with attempts > 0 stay delegated to insertAll
        # rather than being sealed into a load job.
        self._envelope("a.json", exporter_tests._rows("a", 1), attempts=1)
        self.server.reply_done = True
        self.server.running_gets = 0
        res = self._drain(self._drain_cfg("load_job"), once=True, deadline_s=30.0)
        self.assertEqual(self.sent, ["a-0"])
        self.assertEqual(self._table_ids(), [])
        self.assertEqual(self._upload_ids(), [])
        self.assertEqual((res["outcome"], res["rows_sent"]), ("ok", 1), res)

    def test_unreadable_delegated_file_under_load_job_backs_off_and_times_out_without_successor(
        self,
    ) -> None:
        if os.name != "posix" or getattr(os, "geteuid", lambda: 0)() == 0:
            self.skipTest("needs POSIX permission bits that bind this user")
        unreadable = self._envelope("a.json", exporter_tests._rows("a", 1))
        old = time.time() - 7200
        os.utime(unreadable, (old, old))
        os.chmod(unreadable, 0o000)
        self.addCleanup(lambda p=unreadable: p.exists() and os.chmod(p, 0o600))

        # once=True must report retry (not deferred) with files_retried=1.
        res_once = self._drain(self._drain_cfg("load_job"), once=True, deadline_s=30.0)
        self.assertEqual(
            (res_once["outcome"], res_once["files_retried"]), ("retry", 1), res_once
        )
        self.assertTrue(
            str(res_once.get("last_error") or "").startswith("load_job_read_error:"),
            res_once,
        )

        # once=False at deadline must time out (not deferred) and spawn no successor.
        res_daemon = self._drain(
            self._drain_cfg("load_job"), once=False, deadline_s=0.25, idle_exit_s=0.05
        )
        self.assertEqual(
            (res_daemon["outcome"], res_daemon["last_error"]),
            ("timeout", "drain_timeout"),
            res_daemon,
        )
        with mock.patch.object(
            drainer, "_load_drainer_config", return_value=self._drain_cfg("load_job")
        ), mock.patch.object(
            drainer._bq_rest.BigQueryRestClient, "from_config", return_value=self.client
        ), mock.patch.object(drainer, "_start_successor") as start_next:
            rc = drainer.main([
                "--dest-dir",
                str(self.dest),
                "--routed",
                "--deadline",
                "0.25",
                "--idle-exit",
                "0.05",
            ])
        self.assertEqual(rc, 1)
        start_next.assert_not_called()

        # unreadable_backoff must suppress repeat screening before backoff expires.
        self._envelope("b.json", exporter_tests._rows("b", 1), attempts=1)
        real_screen = batch_exporter.screen_envelope_for_streaming
        screened_names: list[str] = []

        def spy_screen(path: Path, *args: Any, **kwargs: Any) -> Any:
            screened_names.append(Path(path).name)
            return real_screen(path, *args, **kwargs)

        with mock.patch.object(
            batch_exporter, "screen_envelope_for_streaming", side_effect=spy_screen
        ):
            res_bo = self._drain(
                self._drain_cfg("load_job"), once=False, deadline_s=0.4, idle_exit_s=0.05
            )
        self.assertEqual(self.sent, ["b-0"])
        self.assertEqual(screened_names.count("a.json"), 1, screened_names)
        self.assertEqual(res_bo["outcome"], "timeout", res_bo)

    def test_unreadable_delegated_file_under_insert_all_empty_completed_and_claim_returns_retry(
        self,
    ) -> None:
        if os.name != "posix" or getattr(os, "geteuid", lambda: 0)() == 0:
            self.skipTest("needs POSIX permission bits that bind this user")
        for mode in ("empty_completed", "unreadable_claim"):
            with self.subTest(mode=mode):
                self._fresh()
                self.sent.clear()
                if mode == "empty_completed":
                    _write_private(
                        self.dest / batch_exporter.COMPLETED_FILENAME,
                        json.dumps({"version": batch_exporter.COMPLETED_VERSION, "batches": []}),
                    )
                    target = self._envelope("a.json", exporter_tests._rows("a", 1))
                    os.chmod(target, 0o000)
                    self.addCleanup(lambda p=target: p.exists() and os.chmod(p, 0o600))
                else:
                    src = self._envelope("a.json", exporter_tests._rows("a", 1))
                    claim = self.dest / f"{batch_exporter.CLAIM_PREFIX}deadbeef0009-a.json"
                    os.rename(src, claim)
                    os.chmod(claim, 0o000)
                    restored = self.dest / "a.json"
                    self.addCleanup(lambda p=claim: p.exists() and os.chmod(p, 0o600))
                    self.addCleanup(lambda p=restored: p.exists() and os.chmod(p, 0o600))
                res = self._drain(self._drain_cfg("insert_all"), once=True, deadline_s=30.0)
                self.assertEqual((res["outcome"], res["files_retried"]), ("retry", 1), res)
                self.assertTrue(
                    str(res.get("last_error") or "").startswith("load_job_read_error:"), res
                )

    def test_toctou_unusable_completed_record_hold_times_out_not_deferred(self) -> None:
        # When .load_completed.json becomes version 99 between process_pending
        # and screen_envelope_for_streaming, the hold must NOT set batch_waiting
        # or return "deferred" at deadline.
        for once in (True, False):
            with self.subTest(once=once):
                self._fresh()
                self.sent.clear()
                completed = self.dest / batch_exporter.COMPLETED_FILENAME
                _write_private(
                    completed,
                    json.dumps({"version": batch_exporter.COMPLETED_VERSION, "batches": []}),
                )
                target = self._envelope("a.json", exporter_tests._rows("a", 1))
                real = batch_exporter.process_pending
                mutated = [False]

                def process_and_corrupt_record(*args: Any, **kwargs: Any) -> Any:
                    out = real(*args, **kwargs)
                    if not mutated[0] and target in out.delegate:
                        mutated[0] = True
                        _write_private(completed, json.dumps({"version": 99}))
                        env = json.loads(target.read_text(encoding="utf-8"))
                        env["rows"] = exporter_tests._rows("b", 1)
                        _write_private(target, json.dumps(env))
                    return out

                with mock.patch.object(
                    batch_exporter, "process_pending", side_effect=process_and_corrupt_record
                ):
                    res = self._drain(
                        self._drain_cfg("insert_all"),
                        once=once,
                        deadline_s=0.25 if not once else 30.0,
                        idle_exit_s=0.05,
                    )
                self.assertEqual(self.sent, [])
                if once:
                    self.assertEqual(res["outcome"], "retry", res)
                    self.assertGreaterEqual(res["files_retried"], 1, res)
                else:
                    self.assertEqual(
                        (res["outcome"], res["last_error"]), ("timeout", "drain_timeout"), res
                    )

    def test_unreadable_hold_never_falls_through_to_unscreened_streaming(self) -> None:
        # Even if a pending file becomes readable right after screening returned
        # a path=None hold, drainer must never fall through to unscreened
        # _process_envelope_file and stream an already-loaded row.
        self._record_lists_a_loaded_row()
        target = self._envelope("a.json", [exporter_tests._row("l-0")])

        def delegate_a(pending: list[Path], kwargs: dict[str, Any]) -> Any:
            return BatchPass((target,), frozenset(), None, False, False)

        def hold_no_path(path: Path, *args: Any, **kwargs: Any) -> Any:
            kwargs["stats"]["last_error"] = "load_job_read_error: simulated EACCES"
            return batch_exporter.StreamingSnapshot("hold", wake_at=time.monotonic() + 1.0)

        self._fake_exporter(delegate_a, screen=hold_no_path)
        res = self._drain(self._drain_cfg("insert_all"), once=True, deadline_s=30.0)
        self.assertEqual(self.sent, [])
        self.assertEqual((res["outcome"], res["files_retried"]), ("retry", 1), res)
        self.assertEqual(self._pending_names(), ["a.json"])

    def test_corrupt_screened_snapshot_replaced_atomically_never_streams_loaded_rows(
        self,
    ) -> None:
        # F2-PR2-R5: when screen_envelope_for_streaming returns "send" with
        # envelope=None for corrupt bytes and the file is atomically replaced
        # with a valid envelope holding an already-loaded row before quarantine,
        # drainer must neither quarantine the new file nor stream it unscreened.
        for once in (False, True):
            with self.subTest(once=once):
                self._fresh()
                self.sent.clear()
                self._record_lists_a_loaded_row()
                target = _write_private(self.dest / "a.json", "{corrupt-json")
                real_screen = batch_exporter.screen_envelope_for_streaming
                replaced = [False]

                def screen_then_replace(path: Path, *args: Any, **kwargs: Any) -> Any:
                    snap = real_screen(path, *args, **kwargs)
                    if not replaced[0] and Path(path).name == "a.json" and snap.envelope is None:
                        replaced[0] = True
                        spool.write_envelope_atomic(
                            self.dest,
                            {
                                "version": spool.SPOOL_VERSION,
                                "destination": dict(exporter_tests._DESTINATION),
                                "rows": [exporter_tests._row("l-0")],
                                "attempts": 0,
                                "enqueued_at": time.time(),
                            },
                            filename="a.json",
                        )
                    return snap

                with mock.patch.object(
                    batch_exporter, "screen_envelope_for_streaming", side_effect=screen_then_replace
                ):
                    res = self._drain(
                        self._drain_cfg("insert_all"),
                        once=once,
                        deadline_s=10.0,
                        idle_exit_s=0.05,
                    )
                self.assertTrue(replaced[0])
                self.assertEqual(self.sent, [])
                self.assertEqual(res["files_dead_lettered"], 0, res)
                if not once:
                    self.assertEqual(self._pending_names(), [])
                    self.assertEqual(res["rows_already_loaded"], 1, res)
                    self.assertEqual(res["outcome"], "idle", res)
                else:
                    self.assertEqual(self._pending_names(), ["a.json"])
                    self.assertEqual((res["outcome"], res["files_retried"]), ("retry", 1), res)
                    # Next pass screens the replaced file and skips l-0 cleanly.
                    res2 = self._drain(self._drain_cfg("insert_all"), once=True, deadline_s=10.0)
                    self.assertEqual(self.sent, [])
                    self.assertEqual(self._pending_names(), [])
                    self.assertEqual(res2["rows_already_loaded"], 1, res2)

    def test_corrupt_screened_snapshot_non_object_and_vanished_and_unreadable(self) -> None:
        # Non-object JSON array is still quarantined cleanly with corrupt_envelope.
        arr = _write_private(self.dest / "arr.json", "[1, 2, 3]")
        res = self._drain(self._drain_cfg("load_job"), once=True, deadline_s=30.0)
        self.assertFalse(arr.exists())
        self.assertEqual(self.sent, [])
        self.assertEqual(res["files_dead_lettered"], 1, res)
        self.assertTrue(str(res.get("last_error") or "").startswith("corrupt_envelope:"), res)

        # File unlinked right after screening returns envelope=None does not error.
        self._fresh()
        self.sent.clear()
        vanishing = _write_private(self.dest / "gone.json", "{corrupt-json")
        real_screen = batch_exporter.screen_envelope_for_streaming

        def screen_then_unlink(path: Path, *args: Any, **kwargs: Any) -> Any:
            snap = real_screen(path, *args, **kwargs)
            if Path(path).name == "gone.json" and snap.envelope is None and vanishing.exists():
                vanishing.unlink()
            return snap

        with mock.patch.object(
            batch_exporter, "screen_envelope_for_streaming", side_effect=screen_then_unlink
        ):
            res_gone = self._drain(self._drain_cfg("load_job"), once=True, deadline_s=30.0)
        self.assertEqual(
            (res_gone["files_dead_lettered"], res_gone["files_retried"], res_gone["outcome"]),
            (0, 0, "idle"),
            res_gone,
        )

        # File becoming unreadable right after screening returns envelope=None
        # defers safely via unreadable_backoff without quarantining unread data.
        self._fresh()
        self.sent.clear()
        locked = _write_private(self.dest / "locked.json", "{corrupt-json")
        real_read = spool._open_regular_nofollow_read
        fail_next = [False]

        def screen_then_arm(path: Path, *args: Any, **kwargs: Any) -> Any:
            snap = real_screen(path, *args, **kwargs)
            if Path(path).name == "locked.json" and snap.envelope is None:
                fail_next[0] = True
            return snap

        def flaky_read(path: Path, *args: Any, **kwargs: Any) -> bytes:
            if fail_next[0] and Path(path).name == "locked.json":
                fail_next[0] = False
                raise spool.SpoolSecurityError(f"Cannot safely open {path}: EACCES")
            return real_read(path, *args, **kwargs)

        with mock.patch.object(
            batch_exporter, "screen_envelope_for_streaming", side_effect=screen_then_arm
        ), mock.patch.object(spool, "_open_regular_nofollow_read", side_effect=flaky_read):
            res_unr = self._drain(self._drain_cfg("load_job"), once=True, deadline_s=30.0)
        self.assertTrue(locked.exists())
        self.assertEqual(
            (res_unr["outcome"], res_unr["files_retried"], res_unr["files_dead_lettered"]),
            ("retry", 1, 0),
            res_unr,
        )
        self.assertTrue(
            str(res_unr.get("last_error") or "").startswith("unreadable_envelope:"), res_unr
        )

    def test_hold_sets_batch_waiting_only_for_active_non_delegated_load_job(self) -> None:
        # A path-bearing hold transitions batch_waiting to True (deferred, 0 retries)
        # when an active non-delegated manifest is on disk, but NOT when the manifest
        # is in "delegated" state (retry, files_retried=1).
        for state, expected_outcome, expected_retried in (
            ("submitted", "deferred", 0),
            ("delegated", "retry", 1),
        ):
            with self.subTest(state=state):
                self._fresh()
                self.sent.clear()
                target = self._envelope("a.json", [exporter_tests._row("n-0")])
                _write_private(
                    self.dest / batch_exporter.MANIFEST_FILENAME,
                    json.dumps({
                        "version": batch_exporter.MANIFEST_VERSION,
                        "state": state,
                        "job_id": f"bqaa_job_{state}",
                        "attempt": 1,
                        "row_count": 1,
                        "bytes": 64,
                        "retry_age_s": 0.0,
                        "files": [],
                    }),
                )

                def delegate_a(pending: list[Path], kwargs: dict[str, Any]) -> Any:
                    return BatchPass((target,), frozenset(), None, False, False)

                def hold_with_path(path: Path, *args: Any, **kwargs: Any) -> Any:
                    return batch_exporter.StreamingSnapshot(
                        "hold", wake_at=time.monotonic() + 1.0, path=target
                    )

                self._fake_exporter(delegate_a, screen=hold_with_path)
                res = self._drain(self._drain_cfg("insert_all"), once=True, deadline_s=30.0)
                self.assertEqual(
                    (res["outcome"], res["files_retried"]),
                    (expected_outcome, expected_retried),
                    res,
                )

    def test_unlink_envelope_preserves_file_replaced_during_streaming_send(self) -> None:
        # Both direct insert_all (no batch_exporter) and screened streaming
        # (with batch_exporter active) must preserve a replacement file written
        # to env_path between read/screen and post-send unlink.
        for mode in ("direct_insert_all", "screened_during_send", "screened_after_screen"):
            with self.subTest(mode=mode):
                self._fresh()
                self.sent.clear()
                row_v1 = exporter_tests._rows("v1", 1)
                row_v2 = exporter_tests._rows("v2", 1)
                if mode != "direct_insert_all":
                    self._record_lists_a_loaded_row()
                target = self._envelope("a.json", row_v1)

                def _replace_with_v2() -> None:
                    replacement = {
                        "version": 1,
                        "enqueued_at": time.time(),
                        "destination": {
                            "project": "test-gcp-proj",
                            "dataset": "agent_analytics",
                            "table": "agent_events",
                            "auto_create_table": True,
                        },
                        "rows": row_v2,
                    }
                    spool.write_envelope_atomic(self.dest, replacement, filename=target.name)

                replaced = [False]
                orig_insert = self.client.insert_rows

                def insert_then_replace(*args: Any, **kwargs: Any) -> Any:
                    outcome = orig_insert(*args, **kwargs)
                    if mode != "screened_after_screen" and not replaced[0]:
                        replaced[0] = True
                        _replace_with_v2()
                    return outcome

                real_screen = batch_exporter.screen_envelope_for_streaming

                def screen_then_replace(path: Path, *args: Any, **kwargs: Any) -> Any:
                    snap = real_screen(path, *args, **kwargs)
                    if mode == "screened_after_screen" and not replaced[0]:
                        replaced[0] = True
                        _replace_with_v2()
                    return snap

                with (
                    mock.patch.object(self.client, "insert_rows", side_effect=insert_then_replace),
                    mock.patch.object(
                        batch_exporter,
                        "screen_envelope_for_streaming",
                        side_effect=screen_then_replace,
                    ),
                ):
                    res = self._drain(self._drain_cfg("insert_all"), once=True, deadline_s=30.0)

                self.assertTrue(replaced[0])
                self.assertTrue(target.exists(), f"Replacement file was unlinked in {mode}")
                on_disk = spool.read_envelope(target)
                self.assertEqual(
                    [r["event_id"] for r in on_disk["rows"]],
                    [row_v2[0]["event_id"]],
                )
                self.assertEqual(res["files_drained"], 0, res)
                self.assertEqual(res["pending_remaining"], 1, res)
                # Next drain cleanly delivers the preserved replacement rows.
                res2 = self._drain(self._drain_cfg("insert_all"), once=True, deadline_s=30.0)
                self.assertFalse(target.exists())
                self.assertEqual(res2["files_drained"], 1, res2)
                self.assertEqual(
                    self.sent,
                    [row_v1[0]["event_id"], row_v2[0]["event_id"]],
                )

    def test_unlink_envelope_preserves_symlink_and_empty_replacement_and_ignores_enoent(
        self,
    ) -> None:
        # 1. Symlink swapped in before unlink is never unlinked (and target stays intact).
        self._fresh()
        self.sent.clear()
        target = self._envelope("sym.json", exporter_tests._rows("s1", 1))
        outside = _write_private(self.root / "outside.txt", "keep-me")
        swapped = [False]
        orig_insert = self.client.insert_rows

        def insert_then_symlink(*args: Any, **kwargs: Any) -> Any:
            outcome = orig_insert(*args, **kwargs)
            if not swapped[0]:
                swapped[0] = True
                target.unlink()
                _symlink_or_skip(self, outside, target)
            return outcome

        with mock.patch.object(self.client, "insert_rows", side_effect=insert_then_symlink):
            res = self._drain(self._drain_cfg("insert_all"), once=True, deadline_s=30.0)
        self.assertTrue(os.path.islink(target), "Symlink replacement must not be unlinked")
        self.assertEqual(outside.read_text(encoding="utf-8"), "keep-me")
        self.assertEqual(res["files_drained"], 0, res)
        # Direct call on symlink without expected_identity still refuses unlink.
        direct_stats = drainer._new_drain_stats(self.dest)
        self.assertFalse(drainer._unlink_envelope_or_raise(target, direct_stats))
        self.assertTrue(os.path.islink(target))

        # 2. Empty envelope replaced with non-empty envelope before unlink is preserved.
        self._fresh()
        self.sent.clear()
        empty_path = self._envelope("empty.json", [])
        fresh_rows = exporter_tests._rows("fresh", 1)
        real_read = spool.read_envelope

        def read_then_replace(path: Path) -> dict[str, Any]:
            env = real_read(path)
            if path == empty_path:
                spool.write_envelope_atomic(
                    self.dest,
                    {
                        "version": 1,
                        "enqueued_at": time.time(),
                        "destination": env["destination"],
                        "rows": fresh_rows,
                    },
                    filename=empty_path.name,
                )
            return env

        with mock.patch.object(spool, "read_envelope", side_effect=read_then_replace):
            res_empty = self._drain(self._drain_cfg("insert_all"), once=True, deadline_s=30.0)
        self.assertTrue(empty_path.exists(), "Replacement of empty envelope was unlinked")
        self.assertEqual(
            [r["event_id"] for r in spool.read_envelope(empty_path)["rows"]],
            [fresh_rows[0]["event_id"]],
        )
        self.assertEqual(res_empty["files_drained"], 0, res_empty)

        # 3. Same-length content replacement (matching stat identity and byte
        #    length, differing bytes) still refuses unlink via expected_raw.
        direct_stats = drainer._new_drain_stats(self.dest)
        same_len_path = _write_private(self.dest / "same_len.json", '{"rows":[1]}')
        same_len_id = drainer._envelope_identity(same_len_path)
        self.assertIsNotNone(same_len_id)
        self.assertFalse(
            drainer._unlink_envelope_or_raise(
                same_len_path,
                direct_stats,
                expected_identity=same_len_id,
                expected_raw=b'{"rows":[2]}',
            )
        )
        self.assertTrue(same_len_path.exists())
        self.assertEqual(same_len_path.read_bytes(), b'{"rows":[1]}')

        # 4. Already-vanished (ENOENT) file succeeds cleanly without error.
        stats = drainer._new_drain_stats(self.dest)
        self.assertTrue(
            drainer._unlink_envelope_or_raise(
                self.dest / "already-gone.json",
                stats,
                expected_identity=(1, 2, 3, 4),
                expected_raw=b"{}",
            )
        )
        self.assertIsNone(stats["last_error"])


class WiringSpawnTest(unittest.TestCase):
    """ensure_drainer gives a load-job drainer its settings and a longer run."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(os.path.realpath(tmp.name))
        (self.root / "home").mkdir()
        (self.root / "tmp").mkdir()
        self.path = self.root / "bqaa.json"
        self.environ = {**_base_environ(self.root), "BQAA_BIGQUERY_API_BASE": _UNUSED_API_BASE}
        lock = _lock(True)
        lock.start()
        self.addCleanup(lock.stop)

    def _cfg(self, **settings: Any) -> Any:
        doc = {"defaults": {"enabled": True, "gcp_project": "test-gcp-proj", "dataset": "agent_analytics", **settings}}
        _write_private(self.path, json.dumps(doc))
        env = {**self.environ, "BQAA_SPOOL_DIR": str(self.root / "spool")}
        return config.resolve_config(env=env, config_path=str(self.path))

    def _spawned(self, cfg: Any, extra: dict[str, str] | None = None) -> tuple[list[str], dict[str, str]]:
        captured: list[tuple[list[str], dict[str, str]]] = []
        environ = {**self.environ, **(extra or {})}
        with mock.patch.dict(os.environ, environ, clear=True), mock.patch.object(
            drainer,
            "_spawn_detached",
            side_effect=lambda cmd, env: captured.append((list(cmd), dict(env))),
        ):
            self.assertTrue(drainer.ensure_drainer(cfg))
        self.assertEqual(len(captured), 1)
        return captured[0]

    def test_a_load_job_drainer_gets_its_settings_a_stamp_and_a_longer_run(self) -> None:
        cfg = self._cfg(transport="load_job", load_job_interval_s=1800, load_job_max_bytes=1_048_576)
        cmd, env = self._spawned(cfg)
        self.assertEqual(cmd[-2:], ["--deadline", "2100.0"])
        self.assertEqual(cmd.count("--deadline"), 1)
        self.assertEqual(cmd[cmd.index("--config") + 1], str(self.path))
        self.assertEqual(env["BQAA_TRANSPORT"], "load_job")
        self.assertEqual(env["BQAA_LOAD_JOB_INTERVAL_S"], "1800")
        self.assertEqual(env["BQAA_LOAD_JOB_MAX_BYTES"], "1048576")
        self.assertEqual(env["BQAA_LOAD_JOB_PROJECT"], "")
        st = os.stat(self.path)
        self.assertEqual(
            env["BQAA_DRAINER_CONFIG_STAMP"], f"{st.st_mtime_ns}:{st.st_size}:{st.st_ino}"
        )
        self.assertEqual(env["PYTHONDONTWRITEBYTECODE"], "1")

        cfg = self._cfg(transport="load_job", load_job_interval_s=300, load_job_project=" jobs-p ")
        cmd, env = self._spawned(cfg)
        self.assertEqual(cmd[-2:], ["--deadline", "600.0"])
        self.assertEqual(env["BQAA_LOAD_JOB_PROJECT"], "jobs-p")

    def test_a_load_job_drainer_runs_long_enough_to_start_the_next(self) -> None:
        # Even with a shorter interval, so that _start_successor accepts its run.
        cfg = self._cfg(transport="load_job")
        with mock.patch.object(drainer, "_load_job_interval_s", return_value=100):
            cmd, env = self._spawned(cfg)
        self.assertEqual(cmd[-2:], ["--deadline", "600.0"])
        self.assertEqual(env["BQAA_LOAD_JOB_INTERVAL_S"], "100")
        self.assertEqual(float(cmd[-1]), drainer._LOAD_JOB_MIN_DEADLINE_S)

    def test_an_insert_all_drainer_drops_inherited_load_job_variables(self) -> None:
        stale = {
            "BQAA_TRANSPORT": "load_job",
            "BQAA_LOAD_JOB_INTERVAL_S": "300",
            "BQAA_LOAD_JOB_MAX_BYTES": "65536",
            "BQAA_LOAD_JOB_PROJECT": "x",
            "BQAA_DRAINER_CONFIG_STAMP": "1:2:3",
        }
        cmd, env = self._spawned(self._cfg(), stale)
        self.assertEqual(env["BQAA_TRANSPORT"], "insert_all")
        for key in stale:
            if key != "BQAA_TRANSPORT":
                self.assertNotIn(key, env)
        self.assertNotIn("--deadline", cmd)

    def test_without_a_config_file_no_stamp_goes_along(self) -> None:
        cfg = self._cfg(transport="load_job")
        cfg.config_path = ""
        cmd, env = self._spawned(cfg, {"BQAA_DRAINER_CONFIG_STAMP": "1:2:3"})
        self.assertNotIn("BQAA_DRAINER_CONFIG_STAMP", env)
        self.assertNotIn("--config", cmd)
        self.assertEqual(env["BQAA_TRANSPORT"], "load_job")
        self.assertEqual(cmd[-2:], ["--deadline", "3900.0"])

    def test_spawn_detached_starts_a_new_session_or_process_group(self) -> None:
        common = {
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.DEVNULL,
            "stderr": subprocess.DEVNULL,
            "close_fds": True,
            "env": {"A": "1"},
        }
        flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(
            subprocess, "CREATE_NO_WINDOW", 0
        )
        for windows, extra in ((False, {"start_new_session": True}), (True, {"creationflags": flags})):
            with self.subTest(windows=windows):
                popen = mock.MagicMock()
                with mock.patch.object(drainer, "_is_windows", return_value=windows), mock.patch.object(
                    drainer.subprocess, "Popen", popen
                ):
                    drainer._spawn_detached(["prog", "--x"], {"A": "1"})
                self.assertEqual(popen.call_count, 1)
                self.assertEqual(popen.call_args.args, (["prog", "--x"],))
                self.assertEqual(popen.call_args.kwargs, {**common, **extra})

    def test_the_config_stamp(self) -> None:
        with mock.patch.dict(os.environ, self.environ, clear=True):
            for blank in ("", "   ", None, "~bqaa-no-such-user-xyz/bqaa.json"):
                with self.subTest(raw=blank):
                    self.assertEqual(drainer._config_stamp(blank), "")
            self.assertEqual(drainer._config_stamp(str(self.root / "missing.json")), "missing")
            self.assertEqual(drainer._config_stamp("bad\x00path"), "missing")
            _write_private(self.path, "{}")
            st = os.stat(self.path)
            first = drainer._config_stamp(str(self.path))
            self.assertEqual(first, f"{st.st_mtime_ns}:{st.st_size}:{st.st_ino}")
            _write_private(self.path, '{"defaults": {}}')
            self.assertNotEqual(drainer._config_stamp(str(self.path)), first)
            home_file = _write_private(self.root / "home" / "bqaa.json", "{}")
            st = os.stat(home_file)
            self.assertEqual(
                drainer._config_stamp("~/bqaa.json"), f"{st.st_mtime_ns}:{st.st_size}:{st.st_ino}"
            )


class WiringSuccessorTest(unittest.TestCase):
    """A load-job drainer that ends with rows waiting starts the next, while the config stays."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(os.path.realpath(tmp.name))
        self.path = _write_private(self.root / "bqaa.json", "{}")
        self.dest = self.root / "dest"

    def _main(
        self,
        argv: list[str],
        *,
        stamp: str | None,
        outcome: str = "deferred",
        spawn_error: BaseException | None = None,
    ) -> tuple[int, list[tuple[list[str], dict[str, str]]], dict[str, str]]:
        spawned: list[tuple[list[str], dict[str, str]]] = []

        def spawn(cmd: list[str], env: dict[str, str]) -> None:
            if spawn_error is not None:
                raise spawn_error
            spawned.append((list(cmd), dict(env)))

        environ = _base_environ(self.root)
        if stamp is not None:
            environ["BQAA_DRAINER_CONFIG_STAMP"] = stamp
        with mock.patch.dict(os.environ, environ, clear=True), mock.patch.object(
            drainer, "_load_drainer_config", return_value=types.SimpleNamespace()
        ), mock.patch.object(
            drainer, "drain_destination", return_value={"outcome": outcome}
        ), mock.patch.object(drainer, "_spawn_detached", side_effect=spawn):
            rc = drainer.main(list(argv))
        return rc, spawned, environ

    def _argv(self, *extra: str, config_path: Path | None = None) -> list[str]:
        argv = ["--dest-dir", str(self.dest), "--routed"]
        argv += ["--config", str(config_path or self.path)]
        return argv + list(extra)

    def test_a_deferred_drainer_starts_the_next_with_its_own_arguments(self) -> None:
        argv = self._argv("--deadline", "2100.0")
        rc, spawned, environ = self._main(argv, stamp=drainer._config_stamp(str(self.path)))
        self.assertEqual(rc, 0)
        self.assertEqual(len(spawned), 1)
        cmd, env = spawned[0]
        self.assertEqual(cmd, [sys.executable, str(Path(drainer.__file__).resolve()), *argv])
        self.assertEqual(env, {**environ, "PYTHONDONTWRITEBYTECODE": "1"})
        rc, spawned, _ = self._main(
            self._argv("--deadline", "600"), stamp=drainer._config_stamp(str(self.path))
        )
        self.assertEqual((rc, len(spawned)), (0, 1))
        missing = self.root / "missing.json"
        rc, spawned, _ = self._main(
            self._argv("--deadline", "2100", config_path=missing), stamp="missing"
        )
        self.assertEqual((rc, len(spawned)), (0, 1))

    def test_no_next_drainer_otherwise(self) -> None:
        stamp = drainer._config_stamp(str(self.path))
        no_config = ["--dest-dir", str(self.dest), "--routed", "--deadline", "2100"]
        cases = {
            "once": (self._argv("--once", "--deadline", "2100"), stamp, "deferred", 0),
            "short run": (self._argv("--deadline", "599.9"), stamp, "deferred", 0),
            "nan run": (self._argv("--deadline", "nan"), stamp, "deferred", 0),
            "no stamp": (self._argv("--deadline", "2100"), None, "deferred", 0),
            "blank stamp": (self._argv("--deadline", "2100"), "  ", "deferred", 0),
            "other stamp": (self._argv("--deadline", "2100"), "1:2:3", "deferred", 0),
            "no config": (no_config, stamp, "deferred", 0),
            "ok": (self._argv("--deadline", "2100"), stamp, "ok", 0),
            "timeout": (self._argv("--deadline", "2100"), stamp, "timeout", 1),
        }
        for name, (argv, case_stamp, outcome, want_rc) in cases.items():
            with self.subTest(case=name):
                rc, spawned, _ = self._main(argv, stamp=case_stamp, outcome=outcome)
                self.assertEqual((rc, spawned), (want_rc, []))

    def test_a_changed_config_file_ends_the_chain(self) -> None:
        stamp = drainer._config_stamp(str(self.path))
        _write_private(self.path, '{"defaults": {"transport": "insert_all"}}')
        rc, spawned, _ = self._main(self._argv("--deadline", "2100"), stamp=stamp)
        self.assertEqual((rc, spawned), (0, []))

    def test_a_failed_start_is_not_an_error(self) -> None:
        stamp = drainer._config_stamp(str(self.path))
        rc, spawned, _ = self._main(
            self._argv("--deadline", "2100"), stamp=stamp, spawn_error=OSError("no fork")
        )
        self.assertEqual((rc, spawned), (0, []))
        args = argparse.Namespace(config=str(self.path), deadline=2100.0)
        with mock.patch.dict(os.environ, {"BQAA_DRAINER_CONFIG_STAMP": stamp}), mock.patch.object(
            drainer, "_spawn_detached", side_effect=OSError("no fork")
        ):
            self.assertFalse(drainer._start_successor(args, []))
        with mock.patch.dict(os.environ, {"BQAA_DRAINER_CONFIG_STAMP": stamp}), mock.patch.object(
            drainer, "_spawn_detached"
        ) as spawn:
            self.assertTrue(drainer._start_successor(args, ["--x"]))
        self.assertEqual(spawn.call_args.args[0][-1], "--x")


class WiringFallbackConfigTest(unittest.TestCase):
    """Without config.py the drainer reads the four settings from "defaults" and the environment."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(os.path.realpath(tmp.name))
        (self.root / "home").mkdir()
        self.path = self.root / "bqaa.json"

    def _load(
        self, text: str, environ: dict[str, str] | None = None, *, has_fcntl: bool = True
    ) -> Any:
        _write_private(self.path, text)
        real = drainer._import_sibling
        env = {**_base_environ(self.root), **(environ or {})}
        lock = types.ModuleType("fcntl") if has_fcntl else None
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(
            drainer,
            "_import_sibling",
            side_effect=lambda name: None if name == "config" else real(name),
        ), mock.patch.object(drainer, "fcntl", lock):
            return drainer._load_drainer_config(
                config_path=str(self.path),
                http_timeout=None,
                max_retry_age=None,
                batch_size=None,
                max_batch_bytes=None,
            )

    @staticmethod
    def _settings(cfg: Any) -> tuple[Any, ...]:
        return (cfg.transport, cfg.load_job_interval_s, cfg.load_job_max_bytes, cfg.load_job_project)

    def test_defaults_and_bounds(self) -> None:
        self.assertEqual(self._settings(self._load("{}")), ("insert_all", 3600, 4194304, ""))
        doc = {
            "defaults": {
                "transport": " Load_Job ",
                "load_job_interval_s": 10,
                "load_job_max_bytes": 10**12,
                "load_job_project": " p1 ",
            }
        }
        self.assertEqual(self._settings(self._load(json.dumps(doc))), ("load_job", 300, 5_177_344, "p1"))
        odd = '{"defaults": {"transport": "bulk", "load_job_interval_s": NaN, "load_job_max_bytes": true}}'
        self.assertEqual(self._settings(self._load(odd)), ("insert_all", 3600, 4194304, ""))

    def test_the_environment_beats_defaults(self) -> None:
        doc = json.dumps({"defaults": {"transport": "load_job", "load_job_project": "p1"}})
        cases = [
            ({"BQAA_TRANSPORT": "insert_all"}, ("insert_all", 3600, 4194304, "p1")),
            ({"BQAA_TRANSPORT": "bulk"}, ("load_job", 3600, 4194304, "p1")),
            ({"BQAA_LOAD_JOB_INTERVAL_S": "900"}, ("load_job", 900, 4194304, "p1")),
            ({"BQAA_LOAD_JOB_INTERVAL_S": "soon"}, ("load_job", 3600, 4194304, "p1")),
            ({"BQAA_LOAD_JOB_MAX_BYTES": "1"}, ("load_job", 3600, 65_536, "p1")),
            ({"BQAA_LOAD_JOB_PROJECT": ""}, ("load_job", 3600, 4194304, "")),
            ({"BQAA_LOAD_JOB_PROJECT": " p2 "}, ("load_job", 3600, 4194304, "p2")),
        ]
        for environ, want in cases:
            with self.subTest(environ=environ):
                self.assertEqual(self._settings(self._load(doc, environ)), want)
        self.assertEqual(
            self._load(json.dumps({"defaults": {}}), {"BQAA_TRANSPORT": " LOAD_JOB "}).transport,
            "load_job",
        )

    def test_without_fcntl_load_job_falls_back(self) -> None:
        doc = json.dumps({"defaults": {"transport": "load_job"}})
        self.assertEqual(self._load(doc, has_fcntl=False).transport, "insert_all")
        self.assertEqual(
            self._load("{}", {"BQAA_TRANSPORT": "load_job"}, has_fcntl=False).transport,
            "insert_all",
        )

    def test_it_agrees_with_config_py(self) -> None:
        docs = [
            {},
            {"defaults": {"transport": "load_job", "load_job_interval_s": 1800}},
            {"defaults": {"transport": "LOAD_JOB", "load_job_max_bytes": "70000", "load_job_project": " q "}},
            {"defaults": {"transport": "nope", "load_job_interval_s": 22_000, "load_job_max_bytes": 1.5}},
        ]
        environs = [{}, {"BQAA_TRANSPORT": "insert_all", "BQAA_LOAD_JOB_INTERVAL_S": "301"}]
        for doc in docs:
            for environ in environs:
                with self.subTest(doc=doc, environ=environ):
                    fallback = self._load(json.dumps(doc), environ)
                    with _lock(True):
                        resolved = config.resolve_config(
                            env={**_base_environ(self.root), **environ}, config_path=str(self.path)
                        )
                    self.assertEqual(self._settings(fallback), self._settings(resolved))


class WiringManifestTest(unittest.TestCase):
    """load_job_in_flight reads a manifest for status and doctor, and trusts none of it."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dest = Path(os.path.realpath(tmp.name)) / "dest"
        self.dest.mkdir(mode=0o700)
        self.path = self.dest / _MANIFEST

    def _read(self, data: Any) -> Any:
        raw = data if isinstance(data, bytes) else json.dumps(data).encode("utf-8")
        self.path.write_bytes(raw)
        return drainer.load_job_in_flight(self.dest)

    def _unreadable(self, error: str) -> dict[str, Any]:
        return {
            "state": "unreadable",
            "job_id": "",
            "attempt": 0,
            "rows": 0,
            "bytes": 0,
            "retry_age_s": 0.0,
            "error": error,
        }

    def test_no_manifest(self) -> None:
        self.assertIsNone(drainer.load_job_in_flight(self.dest))
        self.assertIsNone(drainer.load_job_in_flight(self.dest / "missing"))
        self.assertIsNone(drainer.load_job_in_flight(Path("~bqaa-no-such-user-xyz") / "q"))

    def test_a_valid_manifest(self) -> None:
        self.assertEqual(
            self._read(_manifest()),
            {
                "state": "submitted",
                "job_id": _JOB_ID,
                "attempt": 1,
                "rows": 5,
                "bytes": 1234,
                "retry_age_s": 12.5,
                "error": "",
            },
        )

    def test_states(self) -> None:
        for state in drainer._LOAD_JOB_STATES:
            with self.subTest(state=state):
                self.assertEqual(self._read(_manifest(state=state))["state"], state)
        for state in ("bogus", 7, None, "unreadable"):
            with self.subTest(state=state):
                self.assertEqual(self._read(_manifest(state=state))["state"], "unknown")

    def test_job_ids_that_are_not_ids_are_dropped(self) -> None:
        # Digits and letters that are not ASCII are not job id characters either.
        bad = ("bad id", "x" * 1025, "../x", "a\x1bb", 5, "", None, "\u0663", "bqaa_agy_\u00e9")
        for job_id in bad:
            with self.subTest(job_id=job_id):
                self.assertEqual(self._read(_manifest(job_id=job_id))["job_id"], "")
        self.assertEqual(self._read(_manifest(job_id="x" * 1024))["job_id"], "x" * 1024)

    def test_retry_ages_that_are_not_finite_seconds_read_as_zero(self) -> None:
        base = json.dumps(_manifest(retry_age_s="@AGE@")).replace('"@AGE@"', "@AGE@")

        def with_age(text: str) -> bytes:
            return base.replace("@AGE@", text).encode("utf-8")

        for text in ("NaN", "Infinity", "-Infinity", "1e400", "-5", "true", '"12"', "1" + "0" * 400):
            with self.subTest(age=text):
                self.assertEqual(self._read(with_age(text))["retry_age_s"], 0.0)
        age = self._read(with_age("-0.0"))["retry_age_s"]
        self.assertEqual(math.copysign(1.0, age), 1.0)
        self.assertEqual(self._read(_manifest(retry_age_s=7))["retry_age_s"], 7.0)

    def test_counts_that_are_not_counts_read_as_zero(self) -> None:
        for value, want in ((-1, 0), (True, 0), (2**53, 2**53), (2**53 + 1, 0), (1.5, 0), ("3", 0)):
            with self.subTest(value=value):
                got = self._read(_manifest(attempt=value, row_count=value, payload_bytes=value))
                self.assertEqual((got["attempt"], got["rows"], got["bytes"]), (want, want, want))

    def test_versions(self) -> None:
        self.assertEqual(self._read(_manifest(version=2))["state"], "submitted")
        self.assertEqual(
            self._read(_manifest(version=3)),
            self._unreadable(
                "load_job_manifest_version: version 3 is newer than this plugin;"
                " nothing is sent for this destination"
            ),
        )
        missing = _manifest()
        del missing["version"]
        # A manifest of version 1 lists no row ids: the exporter moves it aside.
        invalid = (
            _manifest(version=1),
            _manifest(version="2"),
            _manifest(version=True),
            _manifest(version=2.0),
            _manifest(version=0),
            _manifest(version=-1),
            _manifest(version=None),
            missing,
        )
        for manifest in invalid:
            with self.subTest(manifest=manifest):
                self.assertEqual(
                    self._read(manifest), self._unreadable("load_job_manifest_invalid: version")
                )

    def test_files_that_are_not_json_objects(self) -> None:
        for raw in (b"[]", b'"x"', b"{", b"\xff", b"[" * 100_000):
            with self.subTest(raw=raw[:8]):
                self.assertEqual(
                    self._read(raw), self._unreadable("load_job_manifest_invalid: not a JSON object")
                )

    def test_a_manifest_that_is_not_a_regular_file(self) -> None:
        self.path.mkdir()
        self.assertEqual(
            drainer.load_job_in_flight(self.dest),
            self._unreadable("load_job_manifest_refused: not a regular file"),
        )
        self.path.rmdir()
        target = self.dest / "real.json"
        target.write_text(json.dumps(_manifest()), encoding="utf-8")
        _symlink_or_skip(self, target, self.path)
        self.assertEqual(
            drainer.load_job_in_flight(self.dest),
            self._unreadable("load_job_manifest_refused: not a regular file"),
        )

    def test_read_errors_are_redacted_and_a_vanished_file_is_none(self) -> None:
        self.path.write_text(json.dumps(_manifest()), encoding="utf-8")
        real_lstat = os.lstat

        def lstat(path: Any, *args: Any, **kwargs: Any) -> Any:
            if isinstance(path, (str, os.PathLike)) and Path(path).name == _MANIFEST:
                raise PermissionError(13, f"denied {_TOKEN}")
            return real_lstat(path, *args, **kwargs)

        with mock.patch.object(drainer.os, "lstat", side_effect=lstat):
            got = drainer.load_job_in_flight(self.dest)
        self.assertEqual(got["state"], "unreadable")
        self.assertTrue(got["error"].startswith("load_job_manifest_unreadable: "), got["error"])
        self.assertNotIn(_TOKEN, got["error"])
        # A queue directory that cannot be inspected is refused, also redacted.
        with mock.patch.object(drainer.os, "lstat", side_effect=PermissionError(13, f"denied {_TOKEN}")):
            got = drainer.load_job_in_flight(self.dest)
        self.assertEqual(got["state"], "unreadable")
        self.assertTrue(got["error"].startswith("queue_dir_refused: "), got["error"])
        self.assertNotIn(_TOKEN, got["error"])
        reader = "_open_regular_nofollow_read"
        with mock.patch.object(drainer._spool, reader, side_effect=OSError(f"denied {_TOKEN}")):
            got = drainer.load_job_in_flight(self.dest)
        self.assertEqual(got["state"], "unreadable")
        self.assertTrue(got["error"].startswith("load_job_manifest_unreadable: denied"), got["error"])
        self.assertNotIn(_TOKEN, got["error"])
        wrapped = OSError("refused")
        wrapped.__cause__ = FileNotFoundError("gone")
        for error in (FileNotFoundError("gone"), wrapped):
            with self.subTest(error=error):
                with mock.patch.object(drainer._spool, reader, side_effect=error):
                    self.assertIsNone(drainer.load_job_in_flight(self.dest))
        got = drainer.load_job_in_flight(Path("bad\x00dir"))
        self.assertEqual(got["state"], "unreadable")
        self.assertTrue(got["error"].startswith("queue_dir_refused: "), got["error"])

    def test_nothing_is_read_through_a_queue_directory_that_is_refused(self) -> None:
        elsewhere = self.dest.parent / "elsewhere"
        elsewhere.mkdir(mode=0o700)
        (elsewhere / _MANIFEST).write_text(json.dumps(_manifest()), encoding="utf-8")
        link = self.dest.parent / "link"
        _symlink_or_skip(self, elsewhere, link)
        afile = self.dest.parent / "afile"
        afile.write_text("{}", encoding="utf-8")
        for dest, why in ((link, "Refusing symlink directory"), (afile, "Expected directory")):
            with self.subTest(why=why):
                got = drainer.load_job_in_flight(dest)
                self.assertEqual(got, self._unreadable(got["error"]))
                self.assertTrue(got["error"].startswith(f"queue_dir_refused: {why}"), got)
        self.assertEqual(drainer.load_job_in_flight(elsewhere)["job_id"], _JOB_ID)


class WiringUncertainTest(unittest.TestCase):
    """load_job_uncertain counts load-uncertain/ for status and doctor; the counters add up."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dest = Path(os.path.realpath(tmp.name)) / "dest"
        self.dest.mkdir(mode=0o700)
        self.folder = batch_exporter.uncertain_dir(self.dest)

    def test_no_folder_no_files(self) -> None:
        none = {"files": 0, "rows": 0, "error": ""}
        self.assertEqual(drainer.load_job_uncertain(self.dest), none)
        self.assertEqual(drainer.load_job_uncertain(self.dest / "missing"), none)
        self.assertEqual(drainer.load_job_uncertain(Path("~bqaa-no-such-user-xyz") / "q"), none)
        self.folder.mkdir(mode=0o700)
        self.assertEqual(drainer.load_job_uncertain(self.dest), none)

    def test_it_counts_the_files_and_their_rows(self) -> None:
        _set_aside(self.dest, "lu-a.json", 2)
        _set_aside(self.dest, "lu-b.json", 3)
        self.assertEqual(drainer.load_job_uncertain(self.dest), {"files": 2, "rows": 5, "error": ""})
        # Not files the exporter leaves there: a write in progress, other
        # names, a folder, and a link.
        (self.folder / ".lu-c.json").write_text("{}", encoding="utf-8")
        (self.folder / "lu-d.json.tmp").write_text("{}", encoding="utf-8")
        (self.folder / "notes.txt").write_text("{}", encoding="utf-8")
        (self.folder / "sub.json").mkdir()
        _symlink_or_skip(self, self.folder / "lu-a.json", self.folder / "link.json")
        self.assertEqual(drainer.load_job_uncertain(self.dest), {"files": 2, "rows": 5, "error": ""})
        (self.folder / "lu-bad.json").write_bytes(b"{")
        self.assertEqual(drainer.load_job_uncertain(self.dest), {"files": 3, "rows": 5, "error": ""})

    def test_a_folder_that_is_not_a_real_directory_is_an_error(self) -> None:
        self.folder.write_text("{}", encoding="utf-8")
        got = drainer.load_job_uncertain(self.dest)
        self.assertEqual((got["files"], got["rows"]), (0, 0))
        self.assertTrue(
            got["error"].startswith("load_uncertain_unreadable: Expected directory"), got
        )
        self.folder.unlink()
        elsewhere = self.dest.parent / "elsewhere"
        elsewhere.mkdir(mode=0o700)
        _set_aside(elsewhere, "lu-a.json", 2)
        _symlink_or_skip(self, batch_exporter.uncertain_dir(elsewhere), self.folder)
        got = drainer.load_job_uncertain(self.dest)
        self.assertEqual((got["files"], got["rows"]), (0, 0))
        self.assertTrue(
            got["error"].startswith("load_uncertain_unreadable: Refusing symlink directory"), got
        )

    def test_errors_are_redacted_and_bounded(self) -> None:
        lister = "open_dir_entries"
        with mock.patch.object(drainer._spool, lister, side_effect=OSError(f"denied {_TOKEN}")):
            got = drainer.load_job_uncertain(self.dest)
        self.assertEqual((got["files"], got["rows"]), (0, 0))
        self.assertTrue(got["error"].startswith("load_uncertain_unreadable: denied"), got)
        self.assertNotIn(_TOKEN, got["error"])
        with mock.patch.object(drainer._spool, lister, side_effect=OSError("x" * 2000)):
            got = drainer.load_job_uncertain(self.dest)
        self.assertTrue(got["error"].startswith("load_uncertain_unreadable: xxx"), got)
        self.assertLessEqual(len(got["error"]), 300)
        null = ValueError("embedded null byte")
        with mock.patch.object(drainer._spool, lister, side_effect=null):
            got = drainer.load_job_uncertain(self.dest)
        self.assertEqual(
            got, {"files": 0, "rows": 0, "error": f"load_uncertain_unreadable: {null}"}
        )
        # A queue directory that cannot be inspected is refused, also redacted and bounded.
        for error, why in (
            (PermissionError(13, f"denied {_TOKEN}"), "queue_dir_refused: [Errno 13] denied"),
            (OSError("x" * 2000), "queue_dir_refused: xxx"),
        ):
            with self.subTest(why=why):
                with mock.patch.object(drainer.os, "lstat", side_effect=error):
                    got = drainer.load_job_uncertain(self.dest)
                self.assertEqual((got["files"], got["rows"]), (0, 0))
                self.assertTrue(got["error"].startswith(why), got)
                self.assertNotIn(_TOKEN, got["error"])
                self.assertLessEqual(len(got["error"]), 300)
        got = drainer.load_job_uncertain(Path("bad\x00dir"))
        self.assertEqual((got["files"], got["rows"]), (0, 0))
        self.assertTrue(got["error"].startswith("queue_dir_refused: "), got)

    def test_nothing_is_counted_through_a_queue_directory_that_is_refused(self) -> None:
        elsewhere = self.dest.parent / "elsewhere"
        elsewhere.mkdir(mode=0o700)
        _set_aside(elsewhere, "lu-a.json", 2)
        link = self.dest.parent / "link"
        _symlink_or_skip(self, elsewhere, link)
        afile = self.dest.parent / "afile"
        afile.write_text("{}", encoding="utf-8")
        for dest, why in ((link, "Refusing symlink directory"), (afile, "Expected directory")):
            with self.subTest(why=why):
                got = drainer.load_job_uncertain(dest)
                self.assertEqual((got["files"], got["rows"]), (0, 0))
                self.assertTrue(got["error"].startswith(f"queue_dir_refused: {why}"), got)
        self.assertEqual(
            drainer.load_job_uncertain(elsewhere), {"files": 1, "rows": 2, "error": ""}
        )

    def test_the_drain_counters_add_up(self) -> None:
        totals = drainer.load_job_totals([
            {
                "rows_uncertain": 2,
                "files_uncertain": 1,
                "rows_already_handled": 6,
                "rows_already_loaded": 4,
            },
            {
                "rows_uncertain": 3,
                "files_uncertain": 1,
                "files_already_handled": 4,
                "rows_already_loaded": 2,
            },
            {"rows_already_handled": 1},
            # Not counts: each adds 0.
            {
                "rows_uncertain": True,
                "files_uncertain": -1,
                "files_already_handled": "5",
                "rows_already_loaded": True,
            },
            {
                "rows_uncertain": 2**53 + 1,
                "files_already_handled": 1.0,
                "rows_already_loaded": -1,
            },
            {"rows_already_handled": -2, "rows_already_loaded": "3"},
            {"rows_already_handled": False, "rows_already_loaded": 2**53 + 1},
            {"rows_already_loaded": 1.0},
            {},
        ])
        self.assertEqual(
            totals,
            {
                "rows_uncertain": 5,
                "files_uncertain": 2,
                "rows_already_handled": 7,
                "files_already_handled": 4,
                "rows_already_loaded": 6,
            },
        )
        self.assertEqual(drainer.load_job_totals([]), dict.fromkeys(drainer._LOAD_JOB_COUNTERS, 0))

    def test_the_lines_for_the_counters(self) -> None:
        lines = drainer.load_job_lines
        zero = dict.fromkeys(drainer._LOAD_JOB_COUNTERS, 0)
        self.assertEqual(lines(zero), [])
        self.assertEqual(lines({**zero, "rows_uncertain": 3, "files_uncertain": 1}), [_aside_line(3, 1)])
        self.assertEqual(lines({**zero, "files_uncertain": 1}), [_aside_line(0, 1)])
        # Rows that joined files already there (rows of an ended batch written
        # again) come without a file count.
        self.assertEqual(lines({**zero, "rows_uncertain": 2}), [_aside_line(2, 0)])
        self.assertEqual(
            _aside_line(2, 0),
            "Set aside in load-uncertain/: 2 row(s) that a load job may have loaded; "
            + drainer.UNCERTAIN_HINT,
        )
        handled = {"rows_already_handled": 5, "files_already_handled": 2}
        self.assertEqual(lines({**zero, **handled}), [_handled_line(5, 2)])
        self.assertEqual(lines({**zero, "rows_already_handled": 1}), [_handled_line(1, 0)])
        self.assertEqual(lines({**zero, "files_already_handled": 2}), [_handled_line(0, 2)])
        self.assertEqual(lines({**zero, "rows_already_loaded": 3}), [_loaded_line(3)])
        self.assertEqual(
            lines({"rows_uncertain": 3, "files_uncertain": 1, **handled}),
            [_aside_line(3, 1), _handled_line(5, 2)],
        )
        self.assertEqual(
            lines({"rows_uncertain": 3, "files_uncertain": 1, **handled, "rows_already_loaded": 3}),
            [_aside_line(3, 1), _handled_line(5, 2), _loaded_line(3)],
        )
        self.assertEqual(
            _handled_line(5, 2),
            "Took 5 row(s) out of the pending files because they were already loaded or set "
            "aside, and removed 2 file(s) that held only such rows",
        )
        self.assertEqual(
            _aside_line(3, 1),
            "Set aside in load-uncertain/: 3 row(s) in 1 file(s) that a load job may have "
            "loaded; check the job named in each file, and move a file to dead-letter/ only "
            "once that job is known to have loaded nothing; backfill then sends its rows",
        )


_PROBE = textwrap.dedent(
    """
    import json
    import os
    import sys

    sys.dont_write_bytecode = True
    sys.path.insert(0, sys.argv[1])
    root = sys.argv[2]
    import config
    import drainer
    import hook_entrypoint
    import bqaa_agy
    after_import = "batch_exporter" in sys.modules
    config._HAS_EXCLUSIVE_LOCK = True
    env = {
        "HOME": root,
        "TMPDIR": root,
        "BQAA_TRACE_ENABLED": "true",
        "BQAA_PROJECT_ID": "test-gcp-proj",
        "BQAA_DATASET": "agent_analytics",
        "BQAA_SPOOL_DIR": os.path.join(root, "spool"),
        "BQAA_TRANSPORT": "load_job",
    }
    cfg = config.resolve_config(env=env, config_path=os.path.join(root, "bqaa.json"))
    os.environ["BQAA_BIGQUERY_API_BASE"] = "http://127.0.0.1:9/bigquery/v2"
    spawned = []
    drainer._spawn_detached = lambda cmd, child_env: spawned.append(cmd)
    started = drainer.ensure_drainer(cfg)
    print(json.dumps({
        "transport": cfg.transport,
        "started": started,
        "spawned": len(spawned),
        "after_import": after_import,
        "after_start": "batch_exporter" in sys.modules,
    }))
    """
)

# status and doctor of a load-job queue with a file in load-uncertain/.
_STATUS_PROBE = textwrap.dedent(
    """
    import contextlib
    import io
    import json
    import os
    from pathlib import Path
    import sys

    sys.dont_write_bytecode = True
    sys.path.insert(0, sys.argv[1])
    root = Path(sys.argv[2])
    import bqaa_agy
    import config
    import spool
    config._HAS_EXCLUSIVE_LOCK = True
    ws = root / "ws"
    ws.mkdir()
    cfg_path = root / "bqaa.json"
    doc = {
        "defaults": {
            "gcp_project": "test-gcp-proj",
            "dataset": "agent_analytics",
            "transport": "load_job",
        },
        "projects": {str(ws): {"enabled": True}},
    }
    fd = os.open(str(cfg_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(doc, handle)
    os.environ.update({
        "BQAA_SPOOL_DIR": str(root / "spool"),
        "BQAA_ACCESS_TOKEN": "test-loopback-token",
        "BQAA_BIGQUERY_API_BASE": "http://127.0.0.1:9/bigquery/v2",
    })
    cfg = config.resolve_config(workspace_paths=[str(ws)], config_path=str(cfg_path))
    dest = spool.destination_dir(cfg)
    folder = dest / sys.argv[3]
    spool.ensure_secure_dir(folder, root_boundary=root / "spool")
    rows = [{"event_id": "u-0"}, {"event_id": "u-1"}]
    envelope = {"version": spool.SPOOL_VERSION, "rows": rows}
    spool.write_envelope_atomic(folder, envelope, filename="lu-" + "a" * 32 + ".json")
    seen = {}
    for command in ("status", "doctor"):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            bqaa_agy.main([command, "--json", "--workspace", str(ws), "--config", str(cfg_path)])
        seen[command] = json.loads(out.getvalue())
    print(json.dumps({
        "uncertain": seen["status"]["load_job_uncertain"],
        "checks": [
            [check["ok"], check["advisory"]]
            for check in seen["doctor"]["checks"]
            if check["name"] == "load_uncertain"
        ],
        "loaded": "batch_exporter" in sys.modules,
    }))
    """
)


class WiringImportTest(unittest.TestCase):
    """The hooks, status and doctor load drainer.py and config.py, never the exporter."""

    def test_starting_a_load_job_drainer_never_loads_the_exporter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = {**_base_environ(Path(tmp)), "PYTHONDONTWRITEBYTECODE": "1"}
            proc = subprocess.run(
                [sys.executable, "-B", "-c", _PROBE, str(_SCRIPTS_DIR), tmp],
                capture_output=True,
                text=True,
                env=env,
                timeout=60,
                check=False,
            )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(
            json.loads(proc.stdout.strip().splitlines()[-1]),
            {
                "transport": "load_job",
                "started": True,
                "spawned": 1,
                "after_import": False,
                "after_start": False,
            },
        )

    def test_status_and_doctor_count_load_uncertain_without_the_exporter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(os.path.realpath(tmp))
            (root / "home").mkdir()
            (root / "tmp").mkdir()
            env = {**_base_environ(root), "PYTHONDONTWRITEBYTECODE": "1"}
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-c",
                    _STATUS_PROBE,
                    str(_SCRIPTS_DIR),
                    str(root),
                    batch_exporter.UNCERTAIN_DIRNAME,
                ],
                capture_output=True,
                text=True,
                env=env,
                timeout=60,
                check=False,
            )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(
            json.loads(proc.stdout.strip().splitlines()[-1]),
            {
                "uncertain": {"files": 1, "rows": 2, "error": ""},
                "checks": [[False, True]],
                "loaded": False,
            },
        )


class WiringCliTest(unittest.TestCase):
    """What status, doctor, flush and drain say about the load-job transport."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(os.path.realpath(tmp.name))
        (self.root / "home").mkdir()
        (self.root / "tmp").mkdir()
        self.ws = self.root / "work" / "app"
        self.ws.mkdir(parents=True)
        self.spool_root = self.root / "spool"
        self.path = self.root / "bqaa.json"
        self.environ = {
            **_base_environ(self.root),
            "BQAA_SPOOL_DIR": str(self.spool_root),
            "BQAA_ACCESS_TOKEN": "test-loopback-token",
            "BQAA_BIGQUERY_API_BASE": _UNUSED_API_BASE,
        }
        lock = _lock(True)
        lock.start()
        self.addCleanup(lock.stop)
        self.assertIs(bqaa_agy._drainer, drainer)

    def _config(self, *, enabled: bool = True, **settings: Any) -> None:
        defaults = {"gcp_project": "test-gcp-proj", "dataset": "agent_analytics", **settings}
        doc: dict[str, Any] = {"defaults": defaults}
        if enabled:
            doc["projects"] = {str(self.ws): {"enabled": True}}
        _write_private(self.path, json.dumps(doc))

    def _main(self, *argv: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        full = [*argv, "--workspace", str(self.ws), "--config", str(self.path)]
        with mock.patch.dict(os.environ, self.environ, clear=True):
            with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
                rc = bqaa_agy.main(full)
        return rc, out.getvalue(), err.getvalue()

    def _dest(self, create: bool = True) -> Path:
        with mock.patch.dict(os.environ, self.environ, clear=True):
            cfg = config.resolve_config(workspace_paths=[str(self.ws)], config_path=str(self.path))
        dest = spool.destination_dir(cfg)
        if create:
            spool.ensure_secure_dir(dest, root_boundary=self.spool_root)
        return dest

    def _write_manifest(self, manifest: dict[str, Any] | None = None) -> Path:
        dest = self._dest()
        (dest / _MANIFEST).write_text(json.dumps(manifest or _manifest()), encoding="utf-8")
        return dest

    def _transport_checks(self) -> list[dict[str, Any]]:
        rc, out, err = self._main("doctor", "--json")
        return [c for c in json.loads(out)["checks"] if c["name"] == "transport"]

    @staticmethod
    def _fake_drain(
        outcome: str, remaining: int = 0, seen: dict[str, Any] | None = None, **extra: Any
    ) -> Any:
        def drain(dest: Any, cfg: Any, **kwargs: Any) -> dict[str, Any]:
            if seen is not None:
                seen["marker"] = (Path(dest) / _MARKER).exists()
                seen["calls"] = seen.get("calls", 0) + 1
            res = drainer._new_drain_stats(Path(dest))
            res.update(outcome=outcome, pending_remaining=remaining, **extra)
            return res

        return drain

    def _uncertain_checks(self) -> tuple[int, list[dict[str, Any]], str]:
        """The exit code and load_uncertain checks of doctor --json, and the doctor text."""
        rc, out, err = self._main("doctor", "--json")
        checks = [c for c in json.loads(out)["checks"] if c["name"] == "load_uncertain"]
        rc_text, out_text, err_text = self._main("doctor")
        self.assertEqual(rc_text, rc, out_text + err_text)
        return rc, checks, out_text

    def _transcript(self) -> Path:
        logs = self.root / "brain" / "conv-1" / ".system_generated" / "logs"
        logs.mkdir(parents=True, exist_ok=True)
        step = {
            "step_index": 0,
            "type": "USER_INPUT",
            "created_at": "2026-12-01T08:00:01.000000Z",
            "content": "List failing tests",
        }
        return _write_private(logs / "transcript_full.jsonl", json.dumps(step) + "\n")

    def test_status_shows_the_transport_and_the_batch_in_flight(self) -> None:
        self._config()
        rc, out, err = self._main("status", "--json")
        self.assertEqual(rc, 0, out + err)
        payload = json.loads(out)
        self.assertEqual(payload["transport"], "insert_all")
        self.assertEqual(
            (payload["load_job_interval_s"], payload["load_job_max_bytes"], payload["load_job_project"]),
            (3600, 4194304, ""),
        )
        self.assertIsNone(payload["load_job_batch"])
        rc, out, err = self._main("status")
        self.assertIn("\n  transport     : insert_all\n", out)
        self.assertNotIn("load job      :", out)

        self._config(transport="load_job", load_job_interval_s=1800, load_job_project=_HOSTILE)
        self._write_manifest()
        rc, out, err = self._main("status", "--json")
        self.assertEqual(rc, 0, out + err)
        payload = json.loads(out)
        clean = bqaa_agy._sanitize_terminal_text(_HOSTILE)
        self.assertEqual(clean, "evil proj")
        self.assertEqual(payload["transport"], "load_job")
        self.assertEqual(payload["load_job_interval_s"], 1800)
        self.assertEqual(payload["load_job_project"], clean)
        self.assertEqual(payload["load_job_batch"]["state"], "submitted")
        self.assertEqual(payload["load_job_batch"]["job_id"], _JOB_ID)
        rc, out, err = self._main("status")
        self.assertIn(
            f"\n  transport     : load_job (every 1800 s or 4194304 bytes; job project: {clean})\n", out
        )
        self.assertIn(f"\n  load job      : {_BATCH_LINE}\n", out)
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\x9b", out)

    def test_status_cleans_the_text_of_the_batch(self) -> None:
        self._config(transport="load_job")
        self._dest()
        batch = {
            "state": "unreadable",
            "job_id": "",
            "attempt": 0,
            "rows": 0,
            "bytes": 0,
            "retry_age_s": 0.0,
            "error": f"load_job_manifest_unreadable: {_HOSTILE}",
        }
        clean = "load_job_manifest_unreadable: evil proj"
        with mock.patch.object(drainer, "load_job_in_flight", return_value=dict(batch)):
            rc, out, err = self._main("status", "--json")
            rc_text, out_text, err_text = self._main("status")
        self.assertEqual((rc, rc_text), (0, 0), out + err + out_text + err_text)
        self.assertEqual(json.loads(out)["load_job_batch"], {**batch, "error": clean})
        self.assertIn(f"\n  load job      : unreadable ({clean})\n", out_text)
        for text in (out, out_text):
            self.assertNotIn("\x1b", text)
            self.assertNotIn("\x9b", text)
            self.assertNotIn("\\u001b", text)
            self.assertNotIn("\\u009b", text)

    def test_status_reports_a_batch_file_it_cannot_read(self) -> None:
        self._config(transport="load_job")
        (self._dest() / _MANIFEST).mkdir()
        rc, out, err = self._main("status", "--json")
        self.assertEqual(rc, 0, out + err)
        batch = json.loads(out)["load_job_batch"]
        self.assertEqual(batch["state"], "unreadable")
        self.assertEqual(batch["error"], "load_job_manifest_refused: not a regular file")
        rc, out, err = self._main("status")
        self.assertIn(f"\n  load job      : {_REFUSED}\n", out)

    def test_doctor_names_the_job_project_and_the_permission(self) -> None:
        self._config()
        self.assertEqual(self._transport_checks(), [])
        self._config(transport="load_job", load_job_interval_s=1800)
        self.assertEqual(
            self._transport_checks(),
            [{
                "name": "transport",
                "ok": True,
                "advisory": False,
                "detail": (
                    "load_job: one load job every 1800 s or 4194304 bytes; needs "
                    "bigquery.jobs.create (roles/bigquery.jobUser) on the destination project"
                ),
            }],
        )
        self._config(transport="load_job", load_job_project="jobs-proj")
        (check,) = self._transport_checks()
        self.assertTrue(check["ok"])
        self.assertTrue(check["detail"].endswith("(roles/bigquery.jobUser) on jobs-proj"), check)
        self._config(transport="load_job", load_job_project=_HOSTILE)
        (check,) = self._transport_checks()
        self.assertFalse(check["ok"])
        self.assertTrue(check["detail"].startswith("load_job: Invalid load_job_project"), check)
        self.assertNotIn("\x1b", check["detail"])
        self.assertNotIn("\x9b", check["detail"])
        self._config(enabled=False, transport="load_job")
        (check,) = self._transport_checks()
        self.assertTrue(check["advisory"])

    def test_doctor_reports_the_batch_in_flight(self) -> None:
        self._config()
        self._write_manifest()
        (check,) = self._transport_checks()
        self.assertEqual(
            (check["ok"], check["detail"]),
            (
                True,
                "insert_all: the drainer finishes the load-job batch in flight first; "
                f"batch in flight: {_BATCH_LINE}",
            ),
        )
        (self._dest() / _MANIFEST).unlink()
        (self._dest() / _MANIFEST).mkdir()
        self._config(transport="load_job")
        (check,) = self._transport_checks()
        self.assertFalse(check["ok"])
        self.assertTrue(check["detail"].endswith(f"; batch in flight: {_REFUSED}"), check)

    def test_flush_asks_a_running_load_job_drainer_to_send(self) -> None:
        self._config(transport="load_job")
        dest = self._dest()
        seen: dict[str, Any] = {}
        with mock.patch.object(drainer, "drain_destination", side_effect=self._fake_drain("locked", 2, seen)):
            rc, out, err = self._main("flush", "--json")
        self.assertEqual(rc, 1, out + err)
        self.assertTrue(seen["marker"])
        self.assertTrue((dest / _MARKER).exists())
        payload = json.loads(out)
        self.assertEqual(payload["flush_requested"], 1)
        self.assertNotIn("flush_request_errors", payload)
        with mock.patch.object(drainer, "drain_destination", side_effect=self._fake_drain("locked", 2)):
            rc, out, err = self._main("flush")
        self.assertIn(
            "\nAsked the running drainer to send now: 1 destination(s); run flush --wait to wait for it\n",
            out,
        )
        with mock.patch.object(drainer, "drain_destination", side_effect=self._fake_drain("ok")):
            rc, out, err = self._main("flush")
        self.assertEqual(rc, 0, out + err)
        self.assertNotIn("Asked the running drainer", out)

    def test_flush_says_when_a_job_still_runs(self) -> None:
        self._config(transport="load_job")
        self._dest()
        with mock.patch.object(drainer, "drain_destination", side_effect=self._fake_drain("deferred", 3)):
            rc, out, err = self._main("flush")
        self.assertEqual(rc, 1, out + err)
        self.assertIn(
            "\nLoad job batch still in progress for 1 destination(s); run flush again later to finish\n",
            out,
        )
        self.assertNotIn("Asked the running drainer", out)

    def test_flush_asks_only_for_a_real_load_job_queue(self) -> None:
        self._config()
        dest = self._dest()
        seen: dict[str, Any] = {}
        with mock.patch.object(drainer, "drain_destination", side_effect=self._fake_drain("locked", 1, seen)):
            rc, out, err = self._main("flush", "--json")
        self.assertFalse(seen["marker"])
        self.assertNotIn("flush_requested", json.loads(out))
        dest.rmdir()

        self._config(transport="load_job")
        seen.clear()
        with mock.patch.object(drainer, "drain_destination", side_effect=self._fake_drain("idle", 0, seen)):
            rc, out, err = self._main("flush", "--json")
        self.assertEqual(seen["calls"], 1)
        self.assertFalse(seen["marker"])
        self.assertFalse(os.path.lexists(dest))
        self.assertNotIn("flush_requested", json.loads(out))

        target = self.root / "elsewhere"
        target.mkdir(mode=0o700)
        _symlink_or_skip(self, target, dest)
        with mock.patch.object(drainer, "drain_destination", side_effect=self._fake_drain("idle")):
            rc, out, err = self._main("flush", "--json")
        self.assertFalse((target / _MARKER).exists())
        self.assertNotIn("flush_requested", json.loads(out))

    def test_flush_requests_skip_a_queue_that_is_not_a_real_directory(self) -> None:
        load_job = types.SimpleNamespace(transport="load_job")
        target = self.root / "elsewhere"
        target.mkdir(mode=0o700)
        link = self.root / "link"
        _symlink_or_skip(self, target, link)
        afile = self.root / "afile"
        afile.write_text("x", encoding="utf-8")
        real = self.root / "real"
        real.mkdir(mode=0o700)
        dests = [link, self.root / "missing", afile, real]
        asked, errors = bqaa_agy._request_load_job_flushes(dests, {d: load_job for d in dests})
        self.assertEqual((asked, errors), ([real], []))
        self.assertFalse((target / _MARKER).exists())
        self.assertTrue((real / _MARKER).exists())
        skipped = {real: types.SimpleNamespace(transport="insert_all")}
        self.assertEqual(bqaa_agy._request_load_job_flushes([real], skipped), ([], []))

    def test_flush_request_errors_are_redacted_and_the_drain_still_runs(self) -> None:
        self._config(transport="load_job")
        self._dest()
        seen: dict[str, Any] = {}
        with mock.patch.object(
            batch_exporter, "request_flush", side_effect=OSError(f"denied {_TOKEN}")
        ), mock.patch.object(drainer, "drain_destination", side_effect=self._fake_drain("ok", 0, seen)):
            rc, out, err = self._main("flush", "--json")
            rc_text, out_text, err_text = self._main("flush")
        self.assertEqual(seen["calls"], 2)
        payload = json.loads(out)
        self.assertNotIn("flush_requested", payload)
        (error,) = payload["flush_request_errors"]
        self.assertTrue(error.startswith("load_job_flush_request_error: denied"), error)
        self.assertNotIn(_TOKEN, out + out_text)
        self.assertIn(f"\nFlush request error: {error}\n", out_text)

        real = bqaa_agy._import_sibling
        with mock.patch.object(
            bqaa_agy,
            "_import_sibling",
            side_effect=lambda name: None if name == "batch_exporter" else real(name),
        ), mock.patch.object(drainer, "drain_destination", side_effect=self._fake_drain("ok", 0, seen)):
            rc, out, err = self._main("flush", "--json")
        self.assertEqual(seen["calls"], 3)
        self.assertEqual(
            json.loads(out)["flush_request_errors"],
            ["load_job_flush_request_error: batch_exporter.py could not be imported"],
        )

    def test_flush_wait_asks_too_but_does_not_say_so(self) -> None:
        self._config(transport="load_job")
        dest = self._dest()

        def drain_all(dests: Any, cfg: Any, **kwargs: Any) -> list[dict[str, Any]]:
            res = drainer._new_drain_stats(Path(list(dests)[0]))
            res.update(
                outcome="locked",
                last_error="lock_wait_timeout",
                pending_remaining=1,
                lock_wait_s=5.0,
                lock_wait_timed_out=True,
            )
            return [res]

        with mock.patch.object(drainer, "drain_destinations_with_wait", side_effect=drain_all):
            rc, out, err = self._main("flush", "--wait", "--timeout", "5")
        self.assertEqual(rc, 1, out + err)
        self.assertTrue((dest / _MARKER).exists())
        self.assertIn("Still locked by another drainer after the wait", out)
        self.assertNotIn("Asked the running drainer", out)

    def test_a_deferred_drain_exits_zero_but_is_not_ok(self) -> None:
        self._config(transport="load_job")
        self._dest()
        with mock.patch.object(drainer, "drain_destination", side_effect=self._fake_drain("deferred", 2)):
            rc, out, err = self._main("drain", "--json")
        payload = json.loads(out)
        self.assertEqual((rc, payload["outcome"], payload["ok"]), (0, "deferred", False))

    def test_status_counts_the_rows_a_job_may_have_loaded(self) -> None:
        self._config()
        dest = self._dest()
        rc, out, err = self._main("status", "--json")
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(json.loads(out)["load_job_uncertain"], {"files": 0, "rows": 0, "error": ""})
        rc, out, err = self._main("status")
        self.assertNotIn("load-uncertain", out)
        self._config(transport="load_job")
        rc, out, err = self._main("status")
        self.assertIn(
            "\n  dead-letter   : 0 file(s), 0 row(s)\n  load-uncertain: 0 file(s), 0 row(s)\n", out
        )
        self.assertNotIn(drainer.UNCERTAIN_HINT, out)

        _set_aside(dest, "lu-a.json", 2)
        _set_aside(dest, "lu-b.json", 3)
        warning = (
            "2 file(s) in load-uncertain/ hold rows that a load job may have loaded: "
            f"{drainer.UNCERTAIN_HINT}."
        )
        for transport in ("load_job", "insert_all"):
            with self.subTest(transport=transport):
                self._config(transport=transport)
                rc, out, err = self._main("status", "--json")
                self.assertEqual(rc, 0, out + err)
                payload = json.loads(out)
                self.assertIs(payload["ok"], True)
                self.assertEqual(
                    payload["load_job_uncertain"], {"files": 2, "rows": 5, "error": ""}
                )
                self.assertIn(warning, payload["warnings"])
                rc, out, err = self._main("status")
                self.assertEqual(rc, 0, out + err)
                self.assertIn("\n  load-uncertain: 2 file(s), 5 row(s)\n", out)
                self.assertIn(f"\n  warning       : {warning}\n", out)

    def test_status_reports_a_load_uncertain_folder_it_cannot_read_cleaned(self) -> None:
        self._config()
        batch_exporter.uncertain_dir(self._dest()).write_text("{}", encoding="utf-8")
        rc, out, err = self._main("status", "--json")
        self.assertEqual(rc, 0, out + err)
        got = json.loads(out)["load_job_uncertain"]
        self.assertEqual((got["files"], got["rows"]), (0, 0))
        self.assertTrue(
            got["error"].startswith("load_uncertain_unreadable: Expected directory"), got
        )
        rc, out, err = self._main("status")
        self.assertEqual(rc, 0, out + err)
        self.assertIn(f"\n  load-uncertain: unreadable ({got['error']})\n", out)
        self.assertNotIn(drainer.UNCERTAIN_HINT, out)

        found = {"files": 0, "rows": 0, "error": f"load_uncertain_unreadable: {_HOSTILE}"}
        clean = "load_uncertain_unreadable: evil proj"
        with mock.patch.object(drainer, "load_job_uncertain", side_effect=lambda dest: dict(found)):
            rc, out, err = self._main("status", "--json")
            rc_text, out_text, err_text = self._main("status")
        self.assertEqual(json.loads(out)["load_job_uncertain"], {**found, "error": clean})
        self.assertIn(f"\n  load-uncertain: unreadable ({clean})\n", out_text)
        for text in (out, out_text):
            self.assertNotIn("\x1b", text)
            self.assertNotIn("\x9b", text)
            self.assertNotIn("\\u001b", text)
            self.assertNotIn("\\u009b", text)

    def test_doctor_warns_while_load_uncertain_holds_files(self) -> None:
        self._config()
        dest = self._dest()
        folder = batch_exporter.uncertain_dir(dest)
        self.assertEqual(self._uncertain_checks()[:2], (0, []))
        self._config(transport="load_job")
        rc, checks, text = self._uncertain_checks()
        self.assertEqual(rc, 0, text)
        detail = f"no files in {folder}"
        self.assertEqual(
            checks, [{"name": "load_uncertain", "ok": True, "advisory": False, "detail": detail}]
        )
        self.assertIn(f"\n  [PASS] load_uncertain: {detail}\n", text)

        _set_aside(dest, "lu-a.json", 2)
        _set_aside(dest, "lu-b.json", 3)
        detail = (
            f"2 file(s), 5 row(s) in {folder} that a load job may have loaded: "
            f"{drainer.UNCERTAIN_HINT}"
        )
        for transport in ("load_job", "insert_all"):
            with self.subTest(transport=transport):
                self._config(transport=transport)
                rc, checks, text = self._uncertain_checks()
                # A warning: rows to check by hand, not a broken setup.
                self.assertEqual(rc, 0, text)
                self.assertEqual(
                    checks,
                    [{"name": "load_uncertain", "ok": False, "advisory": True, "detail": detail}],
                )
                self.assertIn(f"\n  [WARN] load_uncertain: {detail}\n", text)

    def test_doctor_fails_on_a_load_uncertain_folder_it_cannot_read(self) -> None:
        for enabled, transport, rc_want in (
            (True, "load_job", 1),
            (True, "insert_all", 1),
            (False, "load_job", 0),
        ):
            with self.subTest(enabled=enabled, transport=transport):
                self._config(enabled=enabled, transport=transport)
                folder = batch_exporter.uncertain_dir(self._dest())
                if not os.path.lexists(folder):
                    folder.write_text("{}", encoding="utf-8")
                rc, checks, text = self._uncertain_checks()
                self.assertEqual(rc, rc_want, text)
                (check,) = checks
                self.assertEqual((check["ok"], check["advisory"]), (False, not enabled))
                self.assertTrue(
                    check["detail"].startswith("load_uncertain_unreadable: Expected directory"),
                    check,
                )
                marker = "WARN" if not enabled else "FAIL"
                self.assertIn(f"\n  [{marker}] load_uncertain: {check['detail']}\n", text)

    def test_doctor_cleans_the_text_of_load_uncertain(self) -> None:
        self._config(transport="load_job")
        self._dest()
        hostile = "load\x1b[31m\x9b-uncertain"
        cases = (
            ({"files": 1, "rows": 2, "error": ""}, "1 file(s), 2 row(s) in "),
            ({"files": 0, "rows": 0, "error": ""}, "no files in "),
            (
                {"files": 0, "rows": 0, "error": f"load_uncertain_unreadable: {_HOSTILE}"},
                "load_uncertain_unreadable: evil proj",
            ),
        )
        for found, start in cases:
            with self.subTest(found=found):
                with mock.patch.object(drainer, "_LOAD_UNCERTAIN_DIRNAME", hostile), mock.patch.object(
                    drainer, "load_job_uncertain", side_effect=lambda dest, found=found: dict(found)
                ):
                    rc, out, err = self._main("doctor", "--json")
                    rc_text, out_text, err_text = self._main("doctor")
                (check,) = [c for c in json.loads(out)["checks"] if c["name"] == "load_uncertain"]
                self.assertTrue(check["detail"].startswith(start), check)
                for text in (out, out_text):
                    self.assertNotIn("\x1b", text)
                    self.assertNotIn("\x9b", text)
                    self.assertNotIn("\\u001b", text)
                    self.assertNotIn("\\u009b", text)

    def test_flush_adds_up_the_counters_and_fails_on_rows_set_aside(self) -> None:
        self._config(transport="load_job")
        self._dest()
        handled = {"rows_already_handled": 4, "files_already_handled": 2}
        cases = (
            (
                {"rows_uncertain": 3, "files_uncertain": 1, **handled},
                1,
                [_aside_line(3, 1), _handled_line(4, 2)],
            ),
            ({"files_uncertain": 1}, 1, [_aside_line(0, 1)]),
            ({"rows_uncertain": 3}, 1, [_aside_line(3, 0)]),
            # Rows that were already loaded or set aside are not a failure.
            (handled, 0, [_handled_line(4, 2)]),
            (
                {**handled, "rows_already_loaded": 2},
                0,
                [_handled_line(4, 2), _loaded_line(2)],
            ),
            ({"rows_already_handled": 1}, 0, [_handled_line(1, 0)]),
            ({}, 0, []),
        )
        for counters, rc_want, lines in cases:
            with self.subTest(counters=counters):
                fake = self._fake_drain("idle", **counters)
                with mock.patch.object(drainer, "drain_destination", side_effect=fake):
                    rc, out, err = self._main("flush", "--json")
                    rc_text, out_text, err_text = self._main("flush")
                payload = json.loads(out)
                self.assertEqual(
                    {key: payload[key] for key in drainer._LOAD_JOB_COUNTERS},
                    {**dict.fromkeys(drainer._LOAD_JOB_COUNTERS, 0), **counters},
                )
                self.assertEqual((rc, rc_text, payload["ok"]), (rc_want, rc_want, rc_want == 0))
                first_line = out_text.splitlines()[0]
                loaded = counters.get("rows_already_loaded", 0)
                if loaded:
                    self.assertIn(f" already_loaded={loaded}", first_line)
                else:
                    self.assertNotIn("already_loaded=", first_line)
                self.assertEqual(out_text.splitlines()[1:], lines)

    def test_a_drain_that_sets_rows_aside_exits_zero_but_is_not_ok(self) -> None:
        self._config(transport="load_job")
        self._dest()
        cases = (
            ({"rows_uncertain": 3, "files_uncertain": 1}, False, [_aside_line(3, 1)]),
            ({"rows_already_handled": 2, "files_already_handled": 1}, True, [_handled_line(2, 1)]),
            ({"rows_already_handled": 1}, True, [_handled_line(1, 0)]),
        )
        for counters, ok, lines in cases:
            with self.subTest(counters=counters):
                fake = self._fake_drain("idle", **counters)
                with mock.patch.object(drainer, "drain_destination", side_effect=fake):
                    rc, out, err = self._main("drain", "--json")
                    rc_text, out_text, err_text = self._main("drain")
                payload = json.loads(out)
                self.assertEqual(
                    (rc, rc_text, payload["outcome"], payload["ok"]), (0, 0, "idle", ok)
                )
                self.assertEqual(out_text.splitlines()[1:], lines)

    def test_a_dry_run_drain_is_ok_only_when_it_set_nothing_aside(self) -> None:
        self._config(transport="load_job")
        self._dest()
        cases = (
            ({"rows_uncertain": 2, "files_uncertain": 1}, False, [_aside_line(2, 1)]),
            ({"rows_dead_lettered": 1}, False, []),
            ({"files_retried": 1}, False, []),
            ({}, True, []),
        )
        for counters, ok, lines in cases:
            with self.subTest(counters=counters):
                # Rows were sent before the dry-run envelope stopped the drain.
                fake = self._fake_drain("dry_run", 1, dry_run=True, rows_sent=1, **counters)
                with mock.patch.object(drainer, "drain_destination", side_effect=fake):
                    rc, out, err = self._main("drain", "--json")
                    rc_text, out_text, err_text = self._main("drain")
                payload = json.loads(out)
                self.assertEqual((rc, rc_text, payload["ok"]), (0, 0, ok), out + err)
                self.assertTrue(out_text.startswith("dry_run: stopped drain of "), out_text)
                self.assertEqual(out_text.splitlines()[1:], lines)

    def test_status_and_doctor_read_nothing_through_a_queue_directory_link(self) -> None:
        self._config(transport="load_job")
        dest = self._dest()
        dest.rmdir()
        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir(mode=0o700)
        (elsewhere / _MANIFEST).write_text(json.dumps(_manifest()), encoding="utf-8")
        _write_private(elsewhere / batch_exporter.COMPLETED_FILENAME, "{}")
        _set_aside(elsewhere, "lu-a.json", 2)
        _symlink_or_skip(self, elsewhere, dest)
        rc, out, err = self._main("status", "--json")
        self.assertEqual(rc, 1, out + err)
        payload = json.loads(out)
        self.assertIsNone(payload["load_job_batch"])
        self.assertEqual(payload["load_job_uncertain"], {"files": 0, "rows": 0, "error": ""})
        rc_text, out_text, err_text = self._main("status")
        self.assertEqual(rc_text, 1, out_text + err_text)
        self.assertIn("\n  spool error   : ", out_text)
        self.assertNotIn("load job      :", out_text)
        self.assertNotIn("load-uncertain:", out_text)
        rc_doctor, out_doctor, err_doctor = self._main("doctor", "--json")
        self.assertEqual(rc_doctor, 1, out_doctor + err_doctor)
        checks = json.loads(out_doctor)["checks"]
        names = [check["name"] for check in checks]
        self.assertNotIn("load_uncertain", names)
        self.assertNotIn("load_completed", names)
        (spool_check,) = [c for c in checks if c["name"] == "spool_permissions"]
        self.assertFalse(spool_check["ok"])
        (transport,) = [c for c in checks if c["name"] == "transport"]
        self.assertNotIn("batch in flight", transport["detail"])
        rc_doctor_text, out_doctor_text, err_doctor_text = self._main("doctor")
        self.assertEqual(rc_doctor_text, 1, out_doctor_text + err_doctor_text)
        self.assertNotIn("load_uncertain", out_doctor_text)
        self.assertNotIn("load_completed", out_doctor_text)
        self.assertNotIn("batch in flight", out_doctor_text)
        for text in (out, out_text, out_doctor, out_doctor_text):
            self.assertNotIn(_JOB_ID, text)
            self.assertNotIn("lu-a", text)

    def test_doctor_reads_nothing_through_a_queue_directory_spool_permissions_refuses(self) -> None:
        if os.name != "posix":
            self.skipTest("needs POSIX permission bits")
        self._config(transport="load_job")
        dest = self._write_manifest()
        _write_private(dest / batch_exporter.COMPLETED_FILENAME, "{}")
        _set_aside(dest, "lu-a.json", 2)
        # Other users may read the queue directory: spool_permissions refuses it.
        os.chmod(dest, 0o750)
        rc, out, err = self._main("doctor", "--json")
        self.assertEqual(rc, 1, out + err)
        checks = json.loads(out)["checks"]
        (spool_check,) = [c for c in checks if c["name"] == "spool_permissions"]
        self.assertFalse(spool_check["ok"])
        self.assertIn("too permissive", spool_check["detail"])
        names = [check["name"] for check in checks]
        self.assertNotIn("load_uncertain", names)
        self.assertNotIn("load_completed", names)
        (transport,) = [c for c in checks if c["name"] == "transport"]
        self.assertNotIn("batch in flight", transport["detail"])
        rc_text, out_text, err_text = self._main("doctor")
        self.assertEqual(rc_text, 1, out_text + err_text)
        self.assertNotIn("load_uncertain", out_text)
        self.assertNotIn("load_completed", out_text)
        self.assertNotIn("batch in flight", out_text)
        for text in (out, out_text):
            self.assertNotIn(_JOB_ID, text)
            self.assertNotIn("lu-a", text)

    def test_doctor_reads_nothing_under_a_spool_directory_spool_permissions_refuses(self) -> None:
        self._config(transport="load_job")
        dest = self._write_manifest()
        _write_private(dest / batch_exporter.COMPLETED_FILENAME, "{}")
        _set_aside(dest, "lu-a.json", 2)

        def assert_reads_nothing(refusal: str) -> None:
            rc, out, err = self._main("doctor", "--json")
            self.assertEqual(rc, 1, out + err)
            checks = json.loads(out)["checks"]
            (spool_check,) = [c for c in checks if c["name"] == "spool_permissions"]
            self.assertFalse(spool_check["ok"])
            self.assertIn(refusal, spool_check["detail"])
            names = [check["name"] for check in checks]
            self.assertNotIn("load_uncertain", names)
            self.assertNotIn("load_completed", names)
            (transport,) = [c for c in checks if c["name"] == "transport"]
            self.assertNotIn("batch in flight", transport["detail"])
            self.assertNotIn(_JOB_ID, out)
            self.assertNotIn("lu-a", out)

        # The queue directory stays a private directory of this user: only the
        # spool directory above it is refused.
        if os.name == "posix":
            os.chmod(self.spool_root, 0o750)
            assert_reads_nothing("too permissive")
            os.chmod(self.spool_root, 0o700)
        real = self.root / "real-spool"
        os.rename(self.spool_root, real)
        _symlink_or_skip(self, real, self.spool_root)
        assert_reads_nothing("symlink")

    def test_doctor_reads_nothing_through_a_queue_directory_it_cannot_inspect(self) -> None:
        if os.name != "posix" or getattr(os, "geteuid", lambda: 0)() == 0:
            self.skipTest("needs POSIX permission bits that bind this user")
        self._config(transport="load_job")
        dest = self._write_manifest()
        _write_private(dest / batch_exporter.COMPLETED_FILENAME, "{}")
        _set_aside(dest, "lu-a.json", 2)
        # The queue directory cannot be inspected while its parent cannot be
        # searched. spool_permissions passes over a path it cannot see, so only
        # the drainer's own check refuses the queue directory.
        os.chmod(self.spool_root, 0o600)
        self.addCleanup(os.chmod, self.spool_root, 0o700)
        rc, out, err = self._main("doctor", "--json")
        checks = json.loads(out)["checks"]
        names = [check["name"] for check in checks]
        self.assertNotIn("load_uncertain", names)
        self.assertNotIn("load_completed", names)
        (transport,) = [c for c in checks if c["name"] == "transport"]
        self.assertNotIn("batch in flight", transport["detail"])
        rc_text, out_text, err_text = self._main("doctor")
        self.assertEqual(rc_text, rc, out_text + err_text)
        self.assertNotIn("load_uncertain", out_text)
        self.assertNotIn("batch in flight", out_text)
        for text in (out, out_text):
            self.assertNotIn(_JOB_ID, text)
            self.assertNotIn("lu-a", text)

    def test_doctor_says_how_to_load_listed_rows_again(self) -> None:
        self._config()
        dest = self._dest()

        def checks() -> tuple[int, list[dict[str, Any]], str]:
            rc, out, err = self._main("doctor", "--json")
            rc_text, out_text, err_text = self._main("doctor")
            self.assertEqual(rc_text, rc, out_text + err_text)
            found = [c for c in json.loads(out)["checks"] if c["name"] == "load_completed"]
            return rc, found, out_text

        self.assertEqual(checks()[:2], (0, []))
        record = dest / batch_exporter.COMPLETED_FILENAME
        detail = (
            f"{record}: rows it lists as loaded are not sent again, also by import or "
            "backfill; to load them again on purpose (into a table that was emptied, say), "
            "delete this file while status shows no load job in flight"
        )
        want = [{"name": "load_completed", "ok": True, "advisory": False, "detail": detail}]
        # The file is not read: what it holds, or whether it can be read, does not matter.
        for setup in ("file", "dangling link"):
            with self.subTest(setup=setup):
                if setup == "file":
                    _write_private(record, "{}")
                else:
                    record.unlink()
                    _symlink_or_skip(self, dest / "nowhere", record)
                rc, found, text = checks()
                self.assertEqual((rc, found), (0, want), text)
                self.assertIn(f"\n  [PASS] load_completed: {detail}\n", text)
        if not os.path.lexists(record):
            _write_private(record, "{}")
        self._config(transport="load_job")
        self.assertEqual(checks()[:2], (0, want))
        # The text is cleaned of terminal control characters. Mock lexists rather
        # than creating the path on disk so NTFS control-character restrictions
        # do not block this check on Windows.
        hostile = "load\x1b[31m\x9b-completed"
        hostile_path = dest / hostile
        hostile_str = str(hostile_path)
        real_lexists = os.path.lexists

        def fake_lexists(path: Any) -> bool:
            if path == hostile_path or path == hostile_str:
                return True
            return real_lexists(path)

        with (
            mock.patch.object(drainer, "_LOAD_COMPLETED_FILENAME", hostile),
            mock.patch.object(os.path, "lexists", side_effect=fake_lexists),
        ):
            rc, found, text = checks()
            out = self._main("doctor", "--json")[1]
        (check,) = found
        self.assertTrue(check["detail"].startswith(f"{dest}{os.sep}load"), check)
        for shown in (out, text):
            self.assertNotIn("\x1b", shown)
            self.assertNotIn("\x9b", shown)
            self.assertNotIn("\\u001b", shown)
            self.assertNotIn("\\u009b", shown)

    def test_doctor_and_status_take_a_record_that_lists_a_copy_of_some_rows(self) -> None:
        self._config(transport="load_job")
        dest = self._dest()
        sealed = exporter_tests._rows("a", 2)
        found = sealed[1:]

        def listed(name: str, rows: list[dict[str, Any]]) -> dict[str, Any]:
            return {
                "name": name,
                "rows_sha256": exporter_tests._rows_sha256(rows),
                "rows": len(rows),
                "row_ids": exporter_tests._row_ids(rows),
            }

        # A loaded batch, and one whose job may have loaded a-0 and a-1: the hook
        # took a.json away while the job ran, and only a-1 was found again.
        job = {"job_id": _JOB_ID, "job_project": "test-gcp-proj", "location": "EU"}
        partly = {**listed("a.json", sealed), "copied": exporter_tests._row_ids(found)}
        record = {
            "version": batch_exporter.COMPLETED_VERSION,
            "batches": [
                {
                    "job_id": "bqaa_agy_" + "1" * 32 + "_a0",
                    "outcome": "loaded",
                    "completed_at": 1.8e9,
                    "files": [listed("l.json", exporter_tests._rows("l", 1))],
                },
                {**job, "outcome": "uncertain", "completed_at": 1.8e9, "files": [partly]},
            ],
        }
        self.assertEqual(batch_exporter._completed_problem(record), "")
        path = _write_private(dest / batch_exporter.COMPLETED_FILENAME, json.dumps(record))
        written = path.read_bytes()
        # The copy of a.json in load-uncertain/, as the exporter writes it: a-1 alone.
        envelope = {"version": spool.SPOOL_VERSION, "attempts": 0, "rows": sealed}
        part = {"name": "a.json", "rows_sha256": exporter_tests._rows_sha256(found)}
        copy = batch_exporter._uncertain_envelope(
            envelope, found, "load_job_outcome_unknown: test", 1.8e9, job, part
        )
        folder = batch_exporter.uncertain_dir(dest)
        spool.ensure_secure_dir(folder, root_boundary=dest)
        name = batch_exporter._uncertain_name(listed("a.json", sealed), _JOB_ID)
        spool.write_envelope_atomic(folder, copy, filename=name)

        rc, out, err = self._main("status", "--json")
        self.assertEqual(rc, 0, out + err)
        payload = json.loads(out)
        self.assertIsNone(payload["load_job_batch"])
        self.assertEqual(payload["load_job_uncertain"], {"files": 1, "rows": 1, "error": ""})
        rc, out, err = self._main("status")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("\n  load-uncertain: 1 file(s), 1 row(s)\n", out)
        rc, checks, text = self._uncertain_checks()
        self.assertEqual(rc, 0, text)
        detail = (
            f"1 file(s), 1 row(s) in {folder} that a load job may have loaded: "
            f"{drainer.UNCERTAIN_HINT}"
        )
        self.assertEqual(
            checks, [{"name": "load_uncertain", "ok": False, "advisory": True, "detail": detail}]
        )
        rc, out, err = self._main("doctor", "--json")
        (completed,) = [c for c in json.loads(out)["checks"] if c["name"] == "load_completed"]
        self.assertTrue(completed["ok"], completed)
        # Neither command reads the record, or changes it.
        self.assertEqual(path.read_bytes(), written)

    def test_backfill_and_import_fail_when_their_drain_sets_rows_aside(self) -> None:
        self._config(transport="load_job")
        self._dest()
        transcript = self._transcript()
        replayed = {"replayed_files": 1, "replayed_rows": 2, "skipped_files": 0, "failed_files": 0}
        cases = (
            ({"rows_uncertain": 2, "files_uncertain": 1}, 1, _aside_line(2, 1)),
            ({"rows_already_handled": 3, "files_already_handled": 1}, 0, _handled_line(3, 1)),
            (
                {"rows_already_handled": 3, "files_already_handled": 1, "rows_already_loaded": 2},
                0,
                _loaded_line(2),
            ),
        )
        for counters, rc_want, line in cases:
            with self.subTest(counters=counters):
                fake = self._fake_drain("ok", **counters)
                with mock.patch.object(
                    bqaa_agy._spool, "replay_dead_letters", side_effect=lambda dest: dict(replayed)
                ), mock.patch.object(drainer, "drain_destination", side_effect=fake):
                    runs = {
                        "backfill": (self._main("backfill", "--json"), self._main("backfill")),
                        "import": (
                            self._main("import", str(transcript), "--flush", "--json"),
                            self._main("import", str(transcript), "--flush"),
                        ),
                    }
                for command, ((rc, out, err), (rc_text, out_text, err_text)) in runs.items():
                    payload = json.loads(out)
                    self.assertEqual(
                        (command, rc, rc_text, payload["ok"]),
                        (command, rc_want, rc_want, rc_want == 0),
                        out + err,
                    )
                    self.assertEqual(payload["drain"]["outcome"], "ok")
                    self.assertIn(f"\n{line}\n", out_text)
                    loaded = counters.get("rows_already_loaded", 0)
                    if command == "import":
                        self.assertEqual(payload["rows_already_loaded"], loaded)
                        if loaded:
                            self.assertIn(f" already_loaded={loaded}", out_text)
                        else:
                            self.assertNotIn("already_loaded=", out_text)
                    other = _handled_line(3, 1) if rc_want else _aside_line(2, 1)
                    self.assertNotIn(other, out_text)

    def test_describe_load_job_batch(self) -> None:
        describe = bqaa_agy._describe_load_job_batch
        batch = {"state": "submitted", "job_id": _JOB_ID, "attempt": 1, "rows": 5, "bytes": 1234}
        self.assertEqual(describe({**batch, "retry_age_s": 12.5}), _BATCH_LINE)
        plain = f"submitted, job {_JOB_ID}, attempt 1, 5 row(s), 1234 bytes"
        for age in (0, 0.0, -1, float("nan"), float("inf"), True, "12", None):
            with self.subTest(age=age):
                self.assertEqual(describe({**batch, "retry_age_s": age}), plain)
        self.assertEqual(
            describe({**batch, "job_id": ""}),
            "submitted, job (none), attempt 1, 5 row(s), 1234 bytes",
        )
        self.assertEqual(describe({"state": "unreadable", "error": "why"}), "unreadable (why)")
        self.assertEqual(describe({"state": "unreadable", "error": ""}), "unreadable (no detail)")
        self.assertEqual(
            describe({"state": "unreadable", "error": "bad\x1b[31m\x9bthing"}),
            f"unreadable ({bqaa_agy._sanitize_terminal_text('bad' + chr(27) + '[31m' + chr(155) + 'thing')})",
        )


class WiringBackfillTest(exporter_tests._ExporterTestBase):
    """backfill finishes the load-job batch in flight under the queue's lock, then replays."""

    def setUp(self) -> None:
        super().setUp()
        base = Path(os.path.realpath(self.root)) / "cli"
        (base / "home").mkdir(parents=True)
        (base / "tmp").mkdir()
        self.ws = base / "work" / "app"
        self.ws.mkdir(parents=True)
        spool_root = base / "spool"
        self.path = base / "bqaa.json"
        api_base = self.server.origin + "/bigquery/v2"
        defaults = {
            "gcp_project": exporter_tests._PROJECT,
            "dataset": exporter_tests._DATASET,
            "table": exporter_tests._TABLE,
            "transport": "load_job",
            "load_job_interval_s": 300,
            "http_endpoint": api_base,
        }
        doc = {"defaults": defaults, "projects": {str(self.ws): {"enabled": True}}}
        _write_private(self.path, json.dumps(doc))
        self.environ = {
            **_base_environ(base),
            "BQAA_SPOOL_DIR": str(spool_root),
            "BQAA_ACCESS_TOKEN": "test-loopback-token",
            "BQAA_BIGQUERY_API_BASE": api_base,
        }
        lock = _lock(True)
        lock.start()
        self.addCleanup(lock.stop)
        with mock.patch.dict(os.environ, self.environ, clear=True):
            cfg = config.resolve_config(workspace_paths=[str(self.ws)], config_path=str(self.path))
        self.dest = spool.destination_dir(cfg)
        spool.ensure_secure_dir(self.dest, root_boundary=spool_root)
        self.stats = drainer._new_drain_stats(self.dest)
        # A job ends with its first reply, its rows loaded, unless a test says otherwise.
        self.server.reply_done = True
        self.server.running_gets = 0
        self.sent: list[str] = []

        def insert_rows(
            project: str,
            dataset: str,
            table: str,
            rows: list[dict[str, Any]],
            *,
            auto_create_table: bool = True,
            partition_expiration_days: Any = None,
        ) -> Any:
            self.sent.extend(row["event_id"] for row in rows)
            return bigquery_rest.InsertOutcome(kind="ok")

        patcher = mock.patch.object(self.client, "insert_rows", insert_rows)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _main(self, *argv: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        full = [*argv, "--workspace", str(self.ws), "--config", str(self.path)]
        with mock.patch.dict(os.environ, self.environ, clear=True), mock.patch.object(
            drainer._bq_rest.BigQueryRestClient, "from_config", return_value=self.client
        ):
            with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
                rc = bqaa_agy.main(full)
        return rc, out.getvalue(), err.getvalue()

    def _backfill(self, *argv: str) -> tuple[int, dict[str, Any]]:
        rc, out, err = self._main("backfill", "--json", *argv)
        return rc, json.loads(out)

    def _dead_letter_names(self) -> list[str]:
        folder = self.dest / spool.DEAD_LETTER_DIRNAME
        return sorted(path.name for path in folder.iterdir()) if folder.is_dir() else []

    def _plant_dead_letter(self) -> list[str]:
        """A dead-letter file of one row, as insertAll leaves one; the names in dead-letter/."""
        envelope = {
            "version": spool.SPOOL_VERSION,
            "destination": dict(exporter_tests._DESTINATION),
        }
        spool.quarantine_rows(self.dest, envelope, exporter_tests._rows("p", 1), "test")
        return self._dead_letter_names()

    def _failed_batch(self, *, copied: bool = False) -> None:
        """A flush whose job fails, stopped before the rows of its batch are set aside.

        Without ``copied`` the dead-letter copy cannot be written. With it the
        copy is written and the pending file cannot be removed, as after a
        crash between the two.
        """
        self._envelope("a.json", exporter_tests._rows("a", 1))
        self.server.next_job_errors = [exporter_tests._ACCESS_DENIED]
        if copied:
            real = batch_exporter._move_aside

            def move_aside(dest_dir: Any, filename: str, *args: Any, **kwargs: Any) -> Any:
                if filename == "a.json":
                    raise OSError("No space left on device")
                return real(dest_dir, filename, *args, **kwargs)

            fault = mock.patch.object(batch_exporter, "_move_aside", move_aside)
        else:
            fault = mock.patch.object(
                batch_exporter, "_write_dead_letter", side_effect=OSError("No space left on device")
            )
        with fault:
            self._main("flush", "--json")
        self.assertEqual(self._manifest()["state"], "failed")
        self.assertEqual(len(self._dead_letter_names()), 1 if copied else 0)
        self.assertEqual(self._pending_names(), ["a.json"])

    def test_a_failed_batch_is_finished_first_and_its_rows_are_loaded_once(self) -> None:
        self._failed_batch()
        rc, payload = self._backfill()
        # This backfill loads the rows of the batch, once, and leaves no batch behind.
        self._assert_loaded_once(["a-0"])
        self.assertIsNone(self._manifest())
        self.assertEqual((rc, payload["ok"]), (0, True), payload)
        batch = payload.get("batch") or {}
        self.assertEqual(
            {key: batch.get(key) for key in ("state_before", "outcome", "load_job")},
            {"state_before": "failed", "outcome": "ok", "load_job": None},
            payload,
        )
        self.assertEqual((batch["rows_dead_lettered"], batch["files_dead_lettered"]), (1, 1))
        self.assertEqual(payload["replayed"]["replayed_files"], 1)
        self.assertEqual(payload["drain"]["outcome"], "ok")
        self.assertEqual(self.sent, [])
        self.assertEqual(self._dead_letter_names(), [])
        self.assertEqual(self._pending_names(), [])
        # Nothing is left to finish or to replay.
        rc, payload = self._backfill()
        self.assertEqual(
            (rc, payload.get("batch"), payload["replayed"]["replayed_files"]), (0, None, 0)
        )
        self._assert_loaded_once(["a-0"])

    def test_rows_copied_to_dead_letter_before_a_crash_are_loaded_once(self) -> None:
        self._failed_batch(copied=True)
        rc, payload = self._backfill()
        left = (self._manifest(), self._dead_letter_names(), self._pending_names())
        again, payload_again = self._backfill()
        flushed, out, err = self._main("flush", "--json")
        # However often backfill and flush run after the crash, the row is loaded once.
        self._assert_loaded_once(["a-0"])
        self.assertEqual(self.sent, [])
        self.assertEqual((rc, payload["ok"]), (0, True), payload)
        self.assertEqual((payload.get("batch") or {}).get("state_before"), "failed")
        self.assertEqual(left, (None, [], []))
        self.assertEqual((again, flushed), (0, 0), (payload_again, out, err))
        self.assertEqual((self._pending_names(), self._dead_letter_names()), ([], []))

    def test_nothing_is_replayed_while_a_drainer_holds_the_queue(self) -> None:
        if drainer.fcntl is None:
            self.skipTest("holding .drainer.lock needs fcntl.flock")
        planted = self._plant_dead_letter()
        with drainer.acquire_dest_lock(self.dest) as holder:
            self.assertTrue(holder)
            rc, payload = self._backfill("--timeout", "0.2")
            rc_text, out_text, err_text = self._main("backfill", "--timeout", "0.2")
        self.assertEqual((rc, rc_text, payload["ok"]), (1, 1, False), payload)
        error = payload.get("error", "")
        self.assertTrue(error.startswith("replay_locked: a drainer holds this queue"), payload)
        self.assertEqual(set(payload["replayed"].values()), {0})
        self.assertEqual((payload["drain"], payload.get("batch", "missing")), (None, None))
        self.assertEqual(out_text.splitlines(), [f"Backfill failed: {error}"])
        self.assertEqual(self._dead_letter_names(), planted)
        self.assertEqual(self._pending_names(), [])

    def test_backfill_waits_for_the_lock_at_most_two_seconds(self) -> None:
        waits: list[Any] = []
        real = drainer.acquire_dest_lock

        def acquire(dest: Any, **kwargs: Any) -> Any:
            waits.append(kwargs.get("wait_s"))
            return real(dest, **kwargs)

        with mock.patch.object(drainer, "acquire_dest_lock", side_effect=acquire):
            for argv in (("--timeout", "0.2"), ("--timeout", "0"), ()):
                rc, payload = self._backfill("--no-flush", *argv)
                self.assertEqual(rc, 0, payload)
        self.assertEqual(waits, [0.2, 0.0, 2.0])

    def test_nothing_is_replayed_while_a_failed_batch_cannot_be_finished(self) -> None:
        self._failed_batch()
        planted = self._plant_dead_letter()
        with mock.patch.object(
            batch_exporter, "_write_dead_letter", side_effect=OSError("No space left on device")
        ):
            rc, payload = self._backfill()
            rc_text, out_text, err_text = self._main("backfill")
        self.assertEqual((rc, rc_text, payload["ok"]), (1, 1, False), payload)
        error = payload.get("error", "")
        self.assertTrue(
            error.startswith(
                "replay_blocked: the load-job batch in flight is failed and could not be "
                "finished (load_job_dead_letter_error: "
            ),
            error,
        )
        self.assertIn("so nothing was replayed and no row is sent twice", error)
        batch = payload.get("batch") or {}
        self.assertEqual(
            (batch.get("outcome"), (batch.get("load_job") or {}).get("state")), ("error", "failed")
        )
        self.assertEqual(set(payload["replayed"].values()), {0})
        self.assertIsNone(payload["drain"])
        self.assertEqual(out_text.splitlines(), [f"Backfill failed: {error}"])
        self.assertEqual(self._dead_letter_names(), planted)
        self.assertEqual(self._pending_names(), ["a.json"])
        self.assertEqual((self._table_ids(), self.sent), ([], []))
        # Once the copy can be written, one backfill loads every row once.
        rc, payload = self._backfill()
        self.assertEqual((rc, payload["ok"]), (0, True), payload)
        self._assert_loaded_once(["a-0", "p-0"])
        self.assertEqual(self._dead_letter_names(), [])
        self.assertIsNone(self._manifest())

    def test_nothing_is_replayed_when_the_exporter_fails_or_is_missing(self) -> None:
        _write_private(self.dest / _MANIFEST, json.dumps(_manifest(state="failed")))
        planted = self._plant_dead_letter()
        real = drainer._import_sibling
        cases = (
            (
                mock.patch.object(
                    batch_exporter, "process_pending", side_effect=OSError(f"disk {_TOKEN}")
                ),
                "load_job_error: disk ",
            ),
            (
                mock.patch.object(
                    drainer,
                    "_import_sibling",
                    side_effect=lambda name: None if name == "batch_exporter" else real(name),
                ),
                "load_job_unavailable: batch_exporter.py could not be imported)",
            ),
        )
        for fault, why in cases:
            with self.subTest(why=why):
                with fault:
                    rc, payload = self._backfill()
                self.assertEqual((rc, payload["ok"]), (1, False), payload)
                error = payload.get("error", "")
                self.assertTrue(
                    error.startswith(
                        "replay_blocked: the load-job batch in flight is failed and could not "
                        f"be finished ({why}"
                    ),
                    error,
                )
                self.assertNotIn(_TOKEN, json.dumps(payload))
                self.assertEqual(self._dead_letter_names(), planted)

    def test_a_held_queue_keeps_the_replay_out_unless_no_dead_letter_can_follow(self) -> None:
        held = drainer.ENDPOINT_CONFLICT

        def hold() -> Any:
            return mock.patch.object(
                bqaa_agy,
                "_drain_configs",
                side_effect=lambda cfg, cfg_path, targets: {t: held for t in targets},
            )

        planted = self._plant_dead_letter()
        path = _write_private(self.dest / _MANIFEST, json.dumps(_manifest(state="failed")))
        before = path.read_bytes()
        with hold():
            rc, payload = self._backfill()
        self.assertEqual((rc, payload["ok"]), (1, False), payload)
        error = payload.get("error", "")
        self.assertTrue(
            error.startswith(
                "replay_blocked: the load-job batch in flight is failed, and flush leaves "
                "this queue unsent, so nothing was replayed: "
            ),
            error,
        )
        self.assertTrue(error.endswith(drainer.describe_hold(held)), error)
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(self._dead_letter_names(), planted)
        self.assertEqual(self._pending_names(), [])
        # A batch handed over to insertAll, or one whose next step is a request,
        # never sets rows aside in dead-letter/: the replay runs.
        for state in ("delegated", "submitted"):
            with self.subTest(state=state):
                path.write_text(json.dumps(_manifest(state=state)), encoding="utf-8")
                before = path.read_bytes()
                with hold():
                    rc, payload = self._backfill("--no-flush")
                self.assertEqual((rc, payload.get("batch", "missing")), (0, None), payload)
                self.assertEqual(payload["replayed"]["replayed_files"], 1)
                self.assertEqual(path.read_bytes(), before)
                self._plant_dead_letter()

    def test_the_rows_of_an_uncertain_batch_are_set_aside_first_and_fail_it(self) -> None:
        self._envelope("a.json", exporter_tests._rows("a", 1))
        # The job reports other rows than were sent: it may have loaded them.
        self.server.output_rows = "999"
        with mock.patch.object(
            batch_exporter, "_write_uncertain", side_effect=OSError("No space left on device")
        ):
            self._main("flush", "--json")
        self.assertEqual(self._manifest()["state"], "uncertain")
        self.server.output_rows = None
        requests = len(self.server.requests)
        rc, out, err = self._main("backfill", "--no-flush")
        self.assertEqual(rc, 1, out + err)
        self.assertEqual(
            out.splitlines(),
            [
                "Finished the load-job batch in flight before the replay (it was uncertain)",
                f"Replayed 0 dead-letter file(s) (0 row(s)) in {self.dest}",
                _aside_line(1, 1),
            ],
        )
        self.assertIsNone(self._manifest())
        self.assertEqual(len(self._uncertain_files()), 1)
        self.assertEqual((self._pending_names(), self._dead_letter_names()), ([], []))
        self.assertEqual(len(self.server.requests), requests)

    def test_a_half_removed_batch_is_finished_without_a_request(self) -> None:
        self._envelope("a.json", exporter_tests._rows("a", 1))
        with self._failing_io("_unlink", 1):
            self._main("flush", "--json")
        self.assertEqual(self._manifest()["state"], "completing")
        self._assert_loaded_once(["a-0"])
        requests = len(self.server.requests)
        rc, payload = self._backfill("--no-flush")
        self.assertEqual((rc, payload["ok"]), (0, True), payload)
        batch = payload.get("batch") or {}
        self.assertEqual((batch.get("state_before"), batch.get("outcome")), ("completing", "ok"))
        self.assertEqual(len(self.server.requests), requests)
        self.assertIsNone(self._manifest())
        self.assertEqual(self._pending_names(), [])
        self._assert_loaded_once(["a-0"])

    def test_a_handed_over_batch_whose_files_are_gone_is_dropped(self) -> None:
        self._envelope("a.json", exporter_tests._rows("a", 1))
        self.server.faults["upload"].append(exporter_tests._NO_JOBS)
        self._run()
        self.assertEqual(self._manifest()["state"], "delegated")
        requests = len(self.server.requests)
        # While its file waits for insertAll, the batch is left as it is.
        rc, out, err = self._main("backfill", "--no-flush")
        self.assertEqual(rc, 0, out + err)
        self.assertTrue(
            out.splitlines()[0].startswith("Load-job batch in flight: delegated, job "), out
        )
        self.assertEqual(self._manifest()["state"], "delegated")
        self.assertEqual(self._pending_names(), ["a.json"])
        (self.dest / "a.json").unlink()
        rc, out, err = self._main("backfill", "--no-flush")
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(
            out.splitlines()[0],
            "Finished the load-job batch in flight before the replay (it was delegated)",
        )
        self.assertIsNone(self._manifest())
        self.assertEqual(len(self.server.requests), requests)

    def test_a_handed_over_batch_and_the_replayed_rows_go_through_insert_all(self) -> None:
        self._envelope("a.json", exporter_tests._rows("a", 1))
        self.server.faults["upload"].append(exporter_tests._NO_JOBS)
        self._run()
        self.assertEqual(self._manifest()["state"], "delegated")
        self._plant_dead_letter()
        rc, payload = self._backfill()
        self.assertEqual((rc, payload["ok"]), (0, True), payload)
        batch = payload.get("batch") or {}
        self.assertEqual(
            (batch.get("state_before"), (batch.get("load_job") or {}).get("state")),
            ("delegated", "delegated"),
        )
        self.assertEqual(sorted(self.sent), ["a-0", "p-0"])
        self.assertIsNone(payload["drain"].get("load_job", "missing"), payload)
        self.assertIsNone(self._manifest())
        self.assertEqual(self._table_ids(), [])
        self.assertEqual((self._pending_names(), self._dead_letter_names()), ([], []))

    def test_a_batch_whose_next_step_is_a_request_is_left_alone(self) -> None:
        self._envelope("a.json", exporter_tests._rows("a", 1))
        self.server.reply_done = False
        self.server.running_gets = 12
        self._run(deadline_in=40)
        self.assertEqual(self._manifest()["state"], "submitted")
        path = self.dest / _MANIFEST
        for state in ("submitted", "sealed"):
            with self.subTest(state=state):
                if state == "sealed":
                    path.write_text(json.dumps(_manifest(state="sealed")), encoding="utf-8")
                before = path.read_bytes()
                self._plant_dead_letter()
                requests = len(self.server.requests)
                rc, payload = self._backfill("--no-flush")
                self.assertEqual((rc, payload.get("batch", "missing")), (0, None), payload)
                self.assertEqual(payload["replayed"]["replayed_files"], 1)
                self.assertIsNone(drainer.finish_local_batch(self.dest, self.cfg))
                self.assertEqual(path.read_bytes(), before)
                self.assertEqual(len(self.server.requests), requests)

    def test_a_batch_file_that_cannot_be_read_is_left_to_the_drainer(self) -> None:
        self._envelope("a.json", exporter_tests._rows("a", 1))
        self.server.reply_done = False
        self.server.running_gets = 100
        self._run(deadline_in=40)
        self.assertEqual(self._manifest()["state"], "submitted")
        path = self.dest / _MANIFEST
        before = path.read_bytes()
        requests = len(self.server.requests)
        real = spool._open_regular_nofollow_read
        reads: list[str] = []

        def deny(times: int) -> Any:
            """Makes the first ``times`` reads of the batch file fail."""
            reads.clear()

            def read(target: Any, *args: Any, **kwargs: Any) -> bytes:
                if Path(target).name == _MANIFEST:
                    reads.append(str(target))
                    if len(reads) <= times:
                        raise PermissionError(13, f"denied {_TOKEN}")
                return real(target, *args, **kwargs)

            return mock.patch.object(spool, "_open_regular_nofollow_read", read)

        # The batch file cannot be read, then could be: the exporter, which
        # gets no client here, would find a batch whose next step is a request.
        with deny(1):
            try:
                res = drainer.finish_local_batch(self.dest, self.cfg)
            except AttributeError as exc:
                self.fail(f"the exporter ran without a client: {exc}")
        self.assertEqual(len(reads), 1)
        self.assertEqual((res["outcome"], res["state_before"]), ("error", "unreadable"), res)
        self.assertTrue(res["last_error"].startswith("load_job_manifest_unreadable: "), res)
        self.assertEqual(res["load_job"]["state"], "unreadable")
        self.assertNotIn(_TOKEN, json.dumps(res))
        self.assertEqual(path.read_bytes(), before)
        # backfill replays nothing while it cannot read the batch file.
        planted = self._plant_dead_letter()
        with deny(2):
            rc, payload = self._backfill()
        self.assertEqual((rc, payload["ok"]), (1, False), payload)
        self.assertTrue(
            payload.get("error", "").startswith(
                "replay_blocked: the load-job batch in flight is unreadable and could not be "
                "finished (load_job_manifest_unreadable: "
            ),
            payload,
        )
        self.assertNotIn(_TOKEN, json.dumps(payload))
        self.assertEqual(self._dead_letter_names(), planted)
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(len(self.server.requests), requests)
        # A batch file of a newer plugin is left alone as well.
        newer = json.dumps({**json.loads(before), "version": batch_exporter.MANIFEST_VERSION + 1})
        _write_private(path, newer)
        with mock.patch.object(batch_exporter, "process_pending") as spy:
            res = drainer.finish_local_batch(self.dest, self.cfg)
        spy.assert_not_called()
        self.assertEqual(
            (res["outcome"], res["last_error"]),
            (
                "error",
                f"load_job_manifest_version: version {batch_exporter.MANIFEST_VERSION + 1} is "
                "newer than this plugin; nothing is sent for this destination",
            ),
        )
        self.assertEqual(path.read_text(encoding="utf-8"), newer)
        # One of an older version is invalid: the exporter moves it to dead-letter/.
        _write_private(path, json.dumps({**json.loads(before), "version": 1}))
        res = drainer.finish_local_batch(self.dest, self.cfg)
        self.assertEqual(
            (res["outcome"], res["state_before"], res["load_job"]), ("ok", "unreadable", None), res
        )
        self.assertFalse(os.path.lexists(path))
        self.assertEqual(len(self._dead_letter_names()), len(planted) + 1)
        self.assertEqual(len(self.server.requests), requests)

    def test_import_and_flush_surface_rows_already_loaded_and_deleting_completed_forces_reimport(
        self,
    ) -> None:
        # Contract 3: identical re-import surfaces rows_already_loaded in both
        # JSON and text output for import --flush and flush; deleting
        # .load_completed.json while no job is in flight forces a reload.
        transcript = self.ws / "conv.jsonl"
        step = {
            "step_index": 0,
            "type": "USER_INPUT",
            "created_at": "2026-12-01T08:00:01.000000Z",
            "content": "List failing tests",
        }
        transcript.write_text(json.dumps(step) + "\n", encoding="utf-8")

        rc1, out1, err1 = self._main("import", str(transcript), "--flush", "--json")
        p1 = json.loads(out1)
        self.assertEqual((rc1, p1["ok"]), (0, True), out1 + err1)
        loaded_count = p1["drain"]["rows_sent"]
        self.assertGreater(loaded_count, 0)
        self.assertEqual(p1["rows_already_loaded"], 0)
        self.assertEqual(p1["drain"]["rows_already_loaded"], 0)

        # Identical re-import: skipped via .load_completed.json and surfaced clearly.
        rc2, out2, err2 = self._main("import", str(transcript), "--flush", "--json")
        p2 = json.loads(out2)
        self.assertEqual((rc2, p2["ok"]), (0, True), out2 + err2)
        self.assertEqual(p2["drain"]["rows_sent"], 0)
        self.assertEqual(p2["rows_already_loaded"], loaded_count)
        self.assertEqual(p2["drain"]["rows_already_loaded"], loaded_count)

        rc2t, out2t, err2t = self._main("import", str(transcript), "--flush")
        self.assertEqual(rc2t, 0, out2t + err2t)
        self.assertIn(f"already_loaded={loaded_count}", out2t)
        self.assertIn(_loaded_line(loaded_count), out2t)

        # Separate import (no flush) followed by flush --json and flush text.
        rc_enq, out_enq, err_enq = self._main("import", str(transcript), "--json")
        self.assertEqual(rc_enq, 0, out_enq + err_enq)
        rc3, out3, err3 = self._main("flush", "--json")
        p3 = json.loads(out3)
        self.assertEqual((rc3, p3["ok"]), (0, True), out3 + err3)
        self.assertEqual(p3["rows_sent"], 0)
        self.assertEqual(p3["rows_already_loaded"], loaded_count)

        rc_enq2, _, _ = self._main("import", str(transcript), "--json")
        self.assertEqual(rc_enq2, 0)
        rc3t, out3t, err3t = self._main("flush")
        self.assertEqual(rc3t, 0, out3t + err3t)
        self.assertIn(f"already_loaded={loaded_count}", out3t.splitlines()[0])
        self.assertIn(_loaded_line(loaded_count), out3t)

        # Deleting .load_completed.json while no job is in flight allows reload.
        completed = self.dest / batch_exporter.COMPLETED_FILENAME
        self.assertTrue(completed.is_file())
        completed.unlink()
        rc4, out4, err4 = self._main("import", str(transcript), "--flush", "--json")
        p4 = json.loads(out4)
        self.assertEqual((rc4, p4["ok"]), (0, True), out4 + err4)
        self.assertEqual(p4["drain"]["rows_sent"], loaded_count)
        self.assertEqual(p4["rows_already_loaded"], 0)


class TestUnlinkGuardAndFallbackConfig(unittest.TestCase):
    """Regression tests for unlink guard failure modes and fallback config parity."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.dest = self.root / "dest"
        self.dest.mkdir(mode=0o700)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _stats(self) -> dict[str, Any]:
        return {
            "files_drained": 0,
            "files_retried": 0,
            "files_dead_lettered": 0,
            "rows_sent": 0,
            "rows_dead_lettered": 0,
            "last_error": None,
        }

    def _write_env(self, name: str, rows: list[dict[str, Any]]) -> Path:
        path = self.dest / name
        payload = {
            "version": spool.SPOOL_VERSION,
            "destination": dict(exporter_tests._DESTINATION),
            "rows": rows,
            "attempts": 0,
            "enqueued_at": time.time(),
        }
        _write_private(path, json.dumps(payload))
        return path

    def test_unlink_envelope_or_raise_enoent_wrapped_in_spool_security_error_returns_true(
        self,
    ) -> None:
        path = self._write_env("a.json", [exporter_tests._row("r-1")])
        raw = path.read_bytes()
        stats = self._stats()

        def vanish(_path: Path) -> bytes:
            cause = FileNotFoundError(errno.ENOENT, "vanished", str(path))
            raise spool.SpoolSecurityError("cannot open envelope") from cause

        with mock.patch.object(spool, "_open_regular_nofollow_read", side_effect=vanish):
            removed = drainer._unlink_envelope_or_raise(path, stats, expected_raw=raw)
        self.assertTrue(removed)
        self.assertIsNone(stats["last_error"])

    def test_unlink_envelope_or_raise_transient_io_errors_fail_closed(self) -> None:
        cases = (
            ("wrapped_emfile", spool.SpoolSecurityError("open failed"), OSError(errno.EMFILE, "too many open files")),
            ("wrapped_eacces", spool.SpoolSecurityError("open failed"), PermissionError(errno.EACCES, "permission denied")),
            ("wrapped_eio", spool.SpoolSecurityError("open failed"), OSError(errno.EIO, "io error")),
            ("raw_eio", None, OSError(errno.EIO, "raw io error")),
        )
        for idx, (label, wrapper, cause) in enumerate(cases):
            with self.subTest(label=label):
                path = self._write_env(f"io_{idx}.json", [exporter_tests._row(f"r-{idx}")])
                raw = path.read_bytes()
                stats = self._stats()

                def fail(_path: Path, w: Exception | None = wrapper, c: Exception = cause) -> bytes:
                    if w is not None:
                        raise type(w)(str(w)) from c
                    raise c

                with mock.patch.object(spool, "_open_regular_nofollow_read", side_effect=fail):
                    with self.assertRaises(drainer._SpoolRewriteError):
                        drainer._unlink_envelope_or_raise(path, stats, expected_raw=raw)
                self.assertTrue(path.exists())
                self.assertIsNotNone(stats["last_error"])
                self.assertTrue(stats["last_error"].startswith("spool_unlink_error:"))

    def test_unlink_envelope_or_raise_genuine_replacement_errors_preserve_file(self) -> None:
        cases = (
            ("non_regular_no_cause", spool.SpoolSecurityError("not a regular file"), None),
            ("wrapped_eloop", spool.SpoolSecurityError("symlink"), OSError(errno.ELOOP, "too many symlinks")),
            ("wrapped_eisdir", spool.SpoolSecurityError("directory"), IsADirectoryError(errno.EISDIR, "is a directory")),
        )
        for idx, (label, wrapper, cause) in enumerate(cases):
            with self.subTest(label=label):
                path = self._write_env(f"rep_{idx}.json", [exporter_tests._row(f"r-{idx}")])
                raw = path.read_bytes()
                stats = self._stats()

                def replaced(
                    _path: Path,
                    w: spool.SpoolSecurityError = wrapper,
                    c: Exception | None = cause,
                ) -> bytes:
                    if c is not None:
                        raise spool.SpoolSecurityError(str(w)) from c
                    raise spool.SpoolSecurityError(str(w))

                with mock.patch.object(spool, "_open_regular_nofollow_read", side_effect=replaced):
                    removed = drainer._unlink_envelope_or_raise(path, stats, expected_raw=raw)
                self.assertFalse(removed)
                self.assertIsNone(stats["last_error"])
                self.assertTrue(path.exists())

    def _drain_cfg(self, transport: str = "insert_all", **extra: Any) -> Any:
        values: dict[str, Any] = {
            "transport": transport,
            "load_job_interval_s": 300,
            "load_job_max_bytes": batch_exporter.DEFAULT_MAX_BYTES,
            "load_job_project": "",
            "max_retry_age_s": 86_400,
            "batch_size": 500,
            "max_batch_bytes": spool.DEFAULT_MAX_BATCH_BYTES,
            "gcp_project": exporter_tests._PROJECT,
            "dataset": exporter_tests._DATASET,
            "table": exporter_tests._TABLE,
            "auto_create_table": True,
            "partition_expiration_days": None,
        }
        values.update(extra)
        return types.SimpleNamespace(**values)

    def test_insert_all_preserves_same_stat_in_place_replacement_during_send(self) -> None:
        path = self._write_env("same_stat.json", [exporter_tests._row("old-1")])
        orig_raw = path.read_bytes()
        new_raw = orig_raw.replace(b'"old-1"', b'"new-1"')
        self.assertEqual(len(orig_raw), len(new_raw))
        orig_stat = os.lstat(path)
        sent: list[str] = []

        class _MutatingClient:
            def insert_rows(
                self,
                project: str,
                dataset: str,
                table: str,
                rows: list[dict[str, Any]],
                *,
                location: str = "US",
                auto_create_table: bool = True,
                partition_expiration_days: Any = None,
            ) -> Any:
                for row in rows:
                    sent.append(str(row.get("event_id")))
                # Overwrite the same inode with equal-length different bytes and
                # identical (st_atime_ns, st_mtime_ns) to simulate coarse mtime.
                with open(path, "r+b") as fh:
                    fh.seek(0)
                    fh.write(new_raw)
                    fh.truncate(len(new_raw))
                    fh.flush()
                os.utime(path, ns=(orig_stat.st_atime_ns, orig_stat.st_mtime_ns))
                after_stat = os.lstat(path)
                if (
                    after_stat.st_dev,
                    after_stat.st_ino,
                    after_stat.st_size,
                    after_stat.st_mtime_ns,
                ) != (
                    orig_stat.st_dev,
                    orig_stat.st_ino,
                    orig_stat.st_size,
                    orig_stat.st_mtime_ns,
                ):
                    raise AssertionError("Test failed to keep stat identity identical")
                return bigquery_rest.InsertOutcome(kind="ok")

        res = drainer.drain_destination(
            self.dest,
            self._drain_cfg("insert_all"),
            client=_MutatingClient(),
            once=True,
            deadline_s=10.0,
        )
        self.assertEqual(sent, ["old-1"])
        self.assertTrue(path.exists(), "In-place same-stat replacement was wrongly unlinked")
        self.assertEqual(path.read_bytes(), new_raw)
        self.assertEqual(res["files_drained"], 0, res)

    def test_process_envelope_file_both_stat_identities_none_refuses_unlink(self) -> None:
        path = self._write_env("none_stat.json", [])
        cfg = self._drain_cfg("insert_all")
        stats = self._stats()
        seen_identities: list[Any] = []
        real_unlink = drainer._unlink_envelope_or_raise

        def spy_unlink(
            env_path: Path,
            st: dict[str, Any],
            *,
            expected_identity: Any = None,
            expected_raw: Any = None,
        ) -> bool:
            seen_identities.append(expected_identity)
            return real_unlink(
                env_path,
                st,
                expected_identity=expected_identity,
                expected_raw=expected_raw,
            )

        with (
            mock.patch.object(drainer, "_envelope_identity", return_value=None),
            mock.patch.object(drainer, "_unlink_envelope_or_raise", side_effect=spy_unlink),
        ):
            deferred = drainer._process_envelope_file(
                path,
                self.dest,
                cfg,
                client=None,
                ignore_backoff=False,
                max_retry_age_s=3600,
                batch_size=10,
                max_batch_bytes=1024 * 1024,
                stats=stats,
            )
        self.assertEqual(seen_identities, [drainer._CHANGED_ENVELOPE_IDENTITY])
        self.assertIsNotNone(deferred)
        self.assertTrue(path.exists())
        self.assertEqual(stats["files_drained"], 0)

    def test_streaming_handoff_empty_raw_bytes_still_checks_expected_raw(self) -> None:
        path = self._write_env("empty_raw.json", [exporter_tests._row("r-1")])
        screened_env = json.loads(path.read_text(encoding="utf-8"))
        sent: list[str] = []

        class _OkClient:
            def insert_rows(
                self,
                project: str,
                dataset: str,
                table: str,
                rows: list[dict[str, Any]],
                *,
                location: str = "US",
                auto_create_table: bool = True,
                partition_expiration_days: Any = None,
            ) -> Any:
                for row in rows:
                    sent.append(str(row.get("event_id")))
                return bigquery_rest.InsertOutcome(kind="ok")

        def fake_process_pending(
            pending: list[Path],
            dest_dir: Path,
            cfg: Any,
            client: Any,
            **kwargs: Any,
        ) -> Any:
            return BatchPass((path,), frozenset(), None, False, False)

        def fake_screen(env_path: Path, *args: Any, **kwargs: Any) -> Any:
            return batch_exporter.StreamingSnapshot(
                "send",
                envelope=screened_env,
                did_work=True,
                path=env_path,
                raw=b"",
            )

        fake_mod = types.SimpleNamespace(
            process_pending=fake_process_pending,
            screen_envelope_for_streaming=fake_screen,
        )
        real_import = drainer._import_sibling
        with mock.patch.object(
            drainer,
            "_import_sibling",
            side_effect=lambda name: fake_mod if name == "batch_exporter" else real_import(name),
        ):
            res = drainer.drain_destination(
                self.dest,
                self._drain_cfg("load_job"),
                client=_OkClient(),
                once=True,
                deadline_s=10.0,
            )
        self.assertEqual(sent, ["r-1"])
        self.assertTrue(path.exists(), "Non-empty file must not be unlinked when snap.raw == b''")
        self.assertEqual(res["files_drained"], 0, res)

    def test_bqaa_agy_fallback_resolver_load_job_settings_parity(self) -> None:
        ws = self.root / "ws"
        ws.mkdir()
        cfg_path = self.root / "global.json"
        real_import = bqaa_agy._import_sibling

        def no_config_sibling(name: str) -> Any:
            if name == "config":
                return None
            return real_import(name)

        base_env = {
            "HOME": str(self.root),
            "USER": "tester",
            "BQAA_SPOOL_DIR": str(self.root / "spool"),
            "BQAA_STATE_DIR": str(self.root / "state"),
        }

        def resolve_both(
            global_cfg: dict[str, Any],
            env: dict[str, str],
            *,
            has_lock: bool | None = None,
        ) -> tuple[Any, Any]:
            _write_private(cfg_path, json.dumps(global_cfg))
            if has_lock is not None:
                with (
                    mock.patch.object(config, "_HAS_EXCLUSIVE_LOCK", has_lock),
                    mock.patch.object(bqaa_agy, "_HAS_EXCLUSIVE_LOCK", has_lock),
                ):
                    ref = config.resolve_config(
                        workspace_paths=[str(ws)],
                        cwd=str(ws),
                        env=env,
                        config_path=str(cfg_path),
                    )
                    with mock.patch.object(
                        bqaa_agy, "_import_sibling", side_effect=no_config_sibling
                    ):
                        fb = bqaa_agy._resolve_config(ws, config_path=cfg_path, env=env)
            else:
                ref = config.resolve_config(
                    workspace_paths=[str(ws)],
                    cwd=str(ws),
                    env=env,
                    config_path=str(cfg_path),
                )
                with mock.patch.object(bqaa_agy, "_import_sibling", side_effect=no_config_sibling):
                    fb = bqaa_agy._resolve_config(ws, config_path=cfg_path, env=env)
            return ref, fb

        # 1. Defaults parity
        ref, fb = resolve_both({"version": 1, "defaults": {}, "projects": {}}, base_env)
        for key in _KEYS:
            self.assertEqual(getattr(fb, key), getattr(ref, key), key)

        # 2. Global defaults clamping (min interval + max bytes) before project override
        defaults_only_cfg = {
            "version": 1,
            "defaults": {
                "gcp_project": "p-default",
                "transport": "load_job",
                "load_job_interval_s": 10,
                "load_job_max_bytes": 99_999_999,
                "load_job_project": "  billing-default  ",
            },
            "projects": {},
        }
        ref, fb = resolve_both(defaults_only_cfg, base_env, has_lock=True)
        self.assertEqual(fb.transport, "load_job")
        self.assertEqual(fb.load_job_interval_s, config.MIN_LOAD_JOB_INTERVAL_S)
        self.assertEqual(fb.load_job_max_bytes, config.HARD_LOAD_JOB_MAX_BYTES)
        self.assertEqual(fb.load_job_project, "billing-default")
        for key in _KEYS:
            self.assertEqual(getattr(fb, key), getattr(ref, key), key)

        # 2b. Global project override clamping (max interval + min bytes)
        global_cfg = {
            "version": 1,
            "defaults": dict(defaults_only_cfg["defaults"]),
            "projects": {
                str(ws): {
                    "load_job_interval_s": 99_999,
                    "load_job_max_bytes": 1,
                    "load_job_project": "  billing-proj  ",
                }
            },
        }
        ref, fb = resolve_both(global_cfg, base_env, has_lock=True)
        self.assertEqual(fb.transport, "load_job")
        self.assertEqual(fb.load_job_interval_s, config.MAX_LOAD_JOB_INTERVAL_S)
        self.assertEqual(fb.load_job_max_bytes, config.MIN_LOAD_JOB_MAX_BYTES)
        self.assertEqual(fb.load_job_project, "billing-proj")
        for key in _KEYS:
            self.assertEqual(getattr(fb, key), getattr(ref, key), key)

        # 3. Env vars including clearing load_job_project with empty string
        env_override = dict(
            base_env,
            BQAA_TRANSPORT="LOAD_JOB",
            BQAA_LOAD_JOB_INTERVAL_S="900",
            BQAA_LOAD_JOB_MAX_BYTES="131072",
            BQAA_LOAD_JOB_PROJECT="",
        )
        ref, fb = resolve_both(
            {
                "version": 1,
                "defaults": {"gcp_project": "p-default", "load_job_project": "billing-default"},
                "projects": {},
            },
            env_override,
            has_lock=True,
        )
        self.assertEqual(fb.transport, "load_job")
        self.assertEqual(fb.load_job_interval_s, 900)
        self.assertEqual(fb.load_job_max_bytes, 131072)
        self.assertEqual(fb.load_job_project, "")
        for key in _KEYS:
            self.assertEqual(getattr(fb, key), getattr(ref, key), key)

        # 4. Invalid transport + missing exclusive lock warnings (global & env)
        ref, fb = resolve_both(
            {"version": 1, "defaults": {"transport": "bogus"}, "projects": {}},
            dict(base_env, BQAA_TRANSPORT="also_bogus"),
        )
        self.assertEqual(fb.transport, "insert_all")
        self.assertEqual(fb.warnings, ref.warnings)

        ref, fb = resolve_both(
            {"version": 1, "defaults": {"transport": "load_job"}, "projects": {}},
            dict(base_env, BQAA_TRANSPORT="load_job"),
            has_lock=False,
        )
        self.assertEqual(fb.transport, "insert_all")
        self.assertEqual(fb.warnings, ref.warnings)

        # 5. Workspace-local rejects all 4 load-job keys as forbidden
        _write_private(
            ws / ".bqaa.json",
            json.dumps({
                "transport": "load_job",
                "load_job_interval_s": 600,
                "load_job_max_bytes": 131072,
                "load_job_project": "evil-billing",
            }),
        )
        ref, fb = resolve_both({"version": 1, "defaults": {}, "projects": {}}, base_env)
        for key in _KEYS:
            self.assertEqual(getattr(fb, key), getattr(ref, key), key)
            self.assertIn(f"Ignored forbidden workspace-local key: {key}", fb.warnings)


class ReviewR4RegressionTest(exporter_tests._ExporterTestBase):
    """Regression tests for batch-wiring review findings (routing, wait status, markers, edge cases)."""

    def setUp(self) -> None:
        super().setUp()
        self.sent: list[str] = []

        def insert_rows(
            project: str,
            dataset: str,
            table: str,
            rows: list[dict[str, Any]],
            *,
            auto_create_table: bool = True,
            partition_expiration_days: Any = None,
        ) -> Any:
            self.sent.extend(row["event_id"] for row in rows)
            return bigquery_rest.InsertOutcome(kind="ok")

        patcher = mock.patch.object(self.client, "insert_rows", insert_rows)
        patcher.start()
        self.addCleanup(patcher.stop)
        lock = _lock(True)
        lock.start()
        self.addCleanup(lock.stop)

    def _drain_cfg(self, transport: str = "load_job", **overrides: Any) -> Any:
        values: dict[str, Any] = {
            "gcp_project": exporter_tests._PROJECT,
            "dataset": exporter_tests._DATASET,
            "table": exporter_tests._TABLE,
            "location": "US",
            "transport": transport,
            "load_job_interval_s": 3600,
            "load_job_max_bytes": 4 * 1024 * 1024,
            "load_job_project": "",
            "http_timeout_s": 10.0,
            "max_retry_age_s": 86400,
            "batch_size": 500,
            "max_batch_bytes": 4 * 1024 * 1024,
            "auto_create_table": True,
            "partition_expiration_days": None,
            "http_endpoint": self.server.origin + "/bigquery/v2",
        }
        values.update(overrides)
        return types.SimpleNamespace(**values)

    def _drain(self, cfg: Any, **kwargs: Any) -> dict[str, Any]:
        kwargs.setdefault("client", self.client)
        kwargs.setdefault("once", True)
        kwargs.setdefault("deadline_s", 30.0)
        return drainer.drain_destination(self.dest, cfg, **kwargs)

    def _cli_env(self, base: Path, cfg_path: Path, spool_root: Path, **extra: str) -> dict[str, str]:
        return {
            **_base_environ(base),
            "BQAA_CONFIG_PATH": str(cfg_path),
            "BQAA_SPOOL_DIR": str(spool_root),
            "BQAA_ACCESS_TOKEN": "tok-r4-test",
            **extra,
        }

    def _run_cli(
        self,
        env: dict[str, str],
        ws: Path,
        cfg_path: Path,
        *args: str,
    ) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with (
            mock.patch.dict(os.environ, env, clear=True),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            rc = bqaa_agy.main([*args, "--config", str(cfg_path), "--workspace", str(ws)])
        return rc, out.getvalue(), err.getvalue()

    def test_flush_all_uses_each_queues_transport_and_billing_project_on_same_endpoint(self) -> None:
        base = Path(os.path.realpath(self.root)) / "route_same_ep"
        for sub in ("home", "tmp", "spool", "ws_a", "ws_b"):
            (base / sub).mkdir(parents=True)
        ws_a = base / "ws_a"
        ws_b = base / "ws_b"
        cfg_path = base / "bqaa.json"
        spool_root = base / "spool"
        api_base = self.server.origin + "/bigquery/v2"
        doc = {
            "version": 1,
            "defaults": {
                "enabled": False,
                "gcp_project": "proj-default",
                "dataset": "ds_default",
                "table": "tbl_default",
                "location": "US",
                "http_endpoint": api_base,
                "transport": "insert_all",
                "load_job_project": "billing-default",
                "access_token_command": ["echo", "tok-default"],
            },
            "projects": {
                str(ws_a): {
                    "enabled": True,
                    "gcp_project": "proj-a",
                    "dataset": "ds_a",
                    "table": "tbl_a",
                    "transport": "insert_all",
                    "load_job_project": "billing-a",
                    "access_token_command": ["echo", "tok-a"],
                },
                str(ws_b): {
                    "enabled": True,
                    "gcp_project": "proj-b",
                    "dataset": "ds_b",
                    "table": "tbl_b",
                    "transport": "load_job",
                    "load_job_interval_s": 900,
                    "load_job_max_bytes": 131072,
                    "load_job_project": "billing-b",
                    "access_token_command": ["echo", "tok-b"],
                },
            },
        }
        _write_private(cfg_path, json.dumps(doc))
        for api_env in ({}, {"BQAA_BIGQUERY_API_BASE": api_base}):
            with self.subTest(api_env=api_env):
                env = self._cli_env(base, cfg_path, spool_root, **api_env)
                with mock.patch.dict(os.environ, env, clear=True):
                    cfg_a = config.resolve_config(
                        workspace_paths=[str(ws_a)], cwd=str(ws_a), env=env, config_path=str(cfg_path)
                    )
                    cfg_b = config.resolve_config(
                        workspace_paths=[str(ws_b)], cwd=str(ws_b), env=env, config_path=str(cfg_path)
                    )
                    dest_a = spool.destination_dir(cfg_a)
                    dest_b = spool.destination_dir(cfg_b)
                    dest_orphan = spool_root / "dest-1234567890abcdef"
                    plan = drainer.route_queues(
                        cfg_a,
                        [dest_a, dest_b, dest_orphan],
                        config_path=cfg_path,
                        config_mod=config,
                    )
                self.assertIs(plan[dest_a], cfg_a)
                self.assertEqual(plan[dest_b].transport, "load_job")
                self.assertEqual(plan[dest_b].load_job_project, "billing-b")
                self.assertEqual(plan[dest_b].load_job_interval_s, 900)
                self.assertEqual(plan[dest_b].load_job_max_bytes, 131072)
                # Same endpoint preserves caller's access_token_command.
                self.assertEqual(plan[dest_b].access_token_command, ["echo", "tok-a"])
                # Unmatched queue inherits global defaults, not ws_a's project rule.
                self.assertEqual(plan[dest_orphan].transport, "insert_all")
                self.assertEqual(plan[dest_orphan].load_job_project, "billing-default")

    def test_flush_wait_reports_peer_dead_letter_and_uncertain_dispositions(self) -> None:
        if drainer.fcntl is None:
            self.skipTest("needs fcntl.flock for peer lock coordination")
        for mode in ("dead_letter", "uncertain", "peer_finishes_during_flush_signal"):
            with self.subTest(mode=mode):
                self._fresh()
                base = Path(os.path.realpath(self.root)) / f"wait_peer_{mode}"
                for sub in ("home", "tmp", "spool", "ws"):
                    (base / sub).mkdir(parents=True)
                ws = base / "ws"
                cfg_path = base / "bqaa.json"
                spool_root = base / "spool"
                api_base = self.server.origin + "/bigquery/v2"
                doc = {
                    "version": 1,
                    "defaults": {
                        "enabled": True,
                        "gcp_project": exporter_tests._PROJECT,
                        "dataset": exporter_tests._DATASET,
                        "table": exporter_tests._TABLE,
                        "location": "US",
                        "http_endpoint": api_base,
                        "transport": "load_job",
                        "load_job_interval_s": 3600,
                    },
                    "projects": {},
                }
                _write_private(cfg_path, json.dumps(doc))
                env = self._cli_env(base, cfg_path, spool_root)
                with mock.patch.dict(os.environ, env, clear=True):
                    cfg = config.resolve_config(
                        workspace_paths=[str(ws)], cwd=str(ws), env=env, config_path=str(cfg_path)
                    )
                dest = spool.destination_dir(cfg)
                dest.mkdir(parents=True, mode=0o700)
                env_payload = {
                    "version": spool.SPOOL_VERSION,
                    "created_at": time.time(),
                    "attempts": 0,
                    "next_attempt_at": 0.0,
                    "gcp_project": exporter_tests._PROJECT,
                    "dataset": exporter_tests._DATASET,
                    "table": exporter_tests._TABLE,
                    "location": "US",
                    "rows": exporter_tests._rows(mode, 2),
                }
                spool.write_envelope_atomic(dest, env_payload, filename="peer.json")

                peer_locked = threading.Event()
                release_peer = threading.Event()
                peer_result: dict[str, Any] = {}

                def run_peer() -> None:
                    with drainer.acquire_dest_lock(dest) as lease:
                        self.assertTrue(lease)
                        peer_locked.set()
                        release_peer.wait(timeout=10.0)
                        peer_stats = drainer._new_drain_stats(dest, load_job=True)
                        if mode in ("dead_letter", "peer_finishes_during_flush_signal"):
                            spool.quarantine_rows(dest, env_payload, env_payload["rows"], "bad_schema")
                            (dest / "peer.json").unlink()
                            peer_stats["rows_dead_lettered"] = 2
                            peer_stats["files_dead_lettered"] = 1
                            peer_stats["outcome"] = "rejected"
                            peer_stats["last_error"] = "bad_schema"
                        else:
                            folder = batch_exporter.uncertain_dir(dest)
                            spool.ensure_secure_dir(folder, root_boundary=dest)
                            spool.write_envelope_atomic(folder, env_payload, filename="lu-peer.json")
                            (dest / "peer.json").unlink()
                            peer_stats["rows_uncertain"] = 2
                            peer_stats["files_uncertain"] = 1
                            peer_stats["outcome"] = "idle"
                            peer_stats["last_error"] = "load_job_outcome_unknown: peer"
                        drainer._persist_drain_status(
                            dest,
                            peer_stats,
                            dest_lock_release=lease.release,
                            lease_id=lease.holder_lease_id,
                        )
                        peer_result.update(peer_stats)

                worker = threading.Thread(target=run_peer, daemon=True)
                worker.start()
                self.assertTrue(peer_locked.wait(timeout=5.0))
                if mode == "peer_finishes_during_flush_signal":
                    real_req = bqaa_agy._request_load_job_flushes

                    def req_and_finish_peer(*args: Any, **kwargs: Any) -> Any:
                        out_req = real_req(*args, **kwargs)
                        release_peer.set()
                        worker.join(timeout=5.0)
                        return out_req

                    try:
                        with mock.patch.object(
                            bqaa_agy, "_request_load_job_flushes", side_effect=req_and_finish_peer
                        ):
                            rc, out, err = self._run_cli(
                                env, ws, cfg_path, "flush", "--wait", "--timeout", "5", "--json"
                            )
                    finally:
                        release_peer.set()
                        worker.join(timeout=5.0)
                else:
                    real_acquire = drainer.acquire_dest_lock
                    released = threading.Event()
                    timers: list[threading.Timer] = []

                    @contextlib.contextmanager
                    def release_once_waiting(
                        dest_dir: Path, *args: Any, **kwargs: Any
                    ) -> Any:
                        if (
                            dest_dir == dest
                            and float(kwargs.get("wait_s", 0.0) or 0.0) > 0.0
                            and not released.is_set()
                        ):
                            released.set()
                            timer = threading.Timer(0.05, release_peer.set)
                            timers.append(timer)
                            timer.start()
                        with real_acquire(dest_dir, *args, **kwargs) as acquired:
                            yield acquired

                    try:
                        with mock.patch.object(
                            drainer, "acquire_dest_lock", release_once_waiting
                        ):
                            rc, out, err = self._run_cli(
                                env, ws, cfg_path, "flush", "--wait", "--timeout", "5", "--json"
                            )
                    finally:
                        release_peer.set()
                        for timer in timers:
                            timer.cancel()
                        worker.join(timeout=5.0)
                payload = json.loads(out)
                self.assertEqual(rc, 1, out + err)
                self.assertFalse(payload["ok"], payload)
                if mode in ("dead_letter", "peer_finishes_during_flush_signal"):
                    self.assertEqual(payload["rows_dead_lettered"], 2, payload)
                else:
                    self.assertEqual(payload["rows_uncertain"], 2, payload)
                    self.assertEqual(payload["files_uncertain"], 1, payload)
                    self.assertEqual(
                        payload["destinations"][0]["last_error"],
                        "load_job_outcome_unknown: peer",
                        payload,
                    )

                # A subsequent flush --wait with no concurrent peer must NOT inherit stale failure.
                rc2, out2, err2 = self._run_cli(
                    env, ws, cfg_path, "flush", "--wait", "--timeout", "5", "--json"
                )
                payload2 = json.loads(out2)
                self.assertEqual(rc2, 0, out2 + err2)
                self.assertTrue(payload2["ok"], payload2)
                self.assertEqual(payload2["rows_dead_lettered"], 0, payload2)
                self.assertEqual(payload2.get("rows_uncertain", 0), 0, payload2)

    def test_flush_wait_reports_peer_error_and_survives_intervening_idle_peer(self) -> None:
        if drainer.fcntl is None:
            self.skipTest("needs fcntl.flock")
        for mode in ("peer_error", "intervening_idle_peer"):
            with self.subTest(mode=mode):
                base = Path(os.path.realpath(self.root)) / f"wait_extra_{mode}"
                for sub in ("home", "tmp", "spool", "ws"):
                    (base / sub).mkdir(parents=True)
                ws = base / "ws"
                cfg_path = base / "bqaa.json"
                spool_root = base / "spool"
                if os.name == "posix":
                    os.chmod(spool_root, 0o700)
                doc = {
                    "version": 1,
                    "defaults": {
                        "enabled": True,
                        "gcp_project": exporter_tests._PROJECT,
                        "dataset": exporter_tests._DATASET,
                        "table": exporter_tests._TABLE,
                        "location": "US",
                        "transport": "load_job",
                        "load_job_interval_s": 3600,
                    },
                    "projects": {},
                }
                _write_private(cfg_path, json.dumps(doc))
                env = self._cli_env(base, cfg_path, spool_root)
                with mock.patch.dict(os.environ, env, clear=True):
                    cfg = config.resolve_config(
                        workspace_paths=[str(ws)], cwd=str(ws), env=env, config_path=str(cfg_path)
                    )
                dest = spool.destination_dir(cfg)
                dest.mkdir(parents=True, mode=0o700)
                env_payload = {
                    "version": spool.SPOOL_VERSION,
                    "created_at": time.time(),
                    "attempts": 0,
                    "next_attempt_at": 0.0,
                    "gcp_project": exporter_tests._PROJECT,
                    "dataset": exporter_tests._DATASET,
                    "table": exporter_tests._TABLE,
                    "location": "US",
                    "rows": exporter_tests._rows(mode, 2),
                }
                if mode == "intervening_idle_peer":
                    spool.write_envelope_atomic(dest, env_payload, filename="peer.json")

                peer_locked = threading.Event()
                release_peer = threading.Event()

                def run_peer() -> None:
                    with drainer.acquire_dest_lock(dest) as lease:
                        self.assertTrue(lease)
                        peer_locked.set()
                        release_peer.wait(timeout=10.0)
                        peer_stats = drainer._new_drain_stats(dest, load_job=True)
                        if mode == "peer_error":
                            peer_stats["outcome"] = "error"
                            peer_stats["last_error"] = "load_job_unavailable: simulated_peer_err"
                        else:
                            spool.quarantine_rows(dest, env_payload, env_payload["rows"], "bad_schema")
                            (dest / "peer.json").unlink()
                            peer_stats["rows_dead_lettered"] = 2
                            peer_stats["files_dead_lettered"] = 1
                            peer_stats["outcome"] = "rejected"
                            peer_stats["last_error"] = "bad_schema"
                        drainer._persist_drain_status(
                            dest,
                            peer_stats,
                            dest_lock_release=lease.release,
                            lease_id=lease.holder_lease_id,
                        )
                    if mode == "intervening_idle_peer":
                        # An idle peer runs right after Peer 1 before flush --wait wakes up.
                        with drainer.acquire_dest_lock(dest) as idle_lease:
                            self.assertTrue(idle_lease)
                            idle_stats = drainer._new_drain_stats(dest, load_job=True)
                            idle_stats["outcome"] = "idle"
                            drainer._persist_drain_status(
                                dest,
                                idle_stats,
                                dest_lock_release=idle_lease.release,
                                lease_id=idle_lease.holder_lease_id,
                            )

                worker = threading.Thread(target=run_peer, daemon=True)
                worker.start()
                self.assertTrue(peer_locked.wait(timeout=5.0))
                real_req = bqaa_agy._request_load_job_flushes

                def finish_before_lock(*args: Any, **kwargs: Any) -> Any:
                    out_req = real_req(*args, **kwargs)
                    release_peer.set()
                    worker.join(timeout=5.0)
                    return out_req

                try:
                    with mock.patch.object(
                        bqaa_agy, "_request_load_job_flushes", side_effect=finish_before_lock
                    ):
                        rc, out, err = self._run_cli(
                            env, ws, cfg_path, "flush", "--wait", "--timeout", "5", "--json"
                        )
                finally:
                    release_peer.set()
                    worker.join(timeout=5.0)
                payload = json.loads(out)
                self.assertEqual(rc, 1, out + err)
                self.assertFalse(payload["ok"], payload)
                if mode == "peer_error":
                    self.assertEqual(payload["destinations"][0]["outcome"], "error", payload)
                    self.assertEqual(
                        payload["destinations"][0]["last_error"],
                        "load_job_unavailable: simulated_peer_err",
                        payload,
                    )
                else:
                    self.assertEqual(payload["rows_dead_lettered"], 2, payload)
                    self.assertEqual(payload["destinations"][0]["outcome"], "rejected", payload)

                # Subsequent empty flush --wait ignores the old failure.
                rc2, out2, err2 = self._run_cli(
                    env, ws, cfg_path, "flush", "--wait", "--timeout", "5", "--json"
                )
                payload2 = json.loads(out2)
                self.assertEqual(rc2, 0, out2 + err2)
                self.assertTrue(payload2["ok"], payload2)
                self.assertEqual(payload2["destinations"][0]["outcome"], "idle", payload2)
                self.assertEqual(payload2["rows_dead_lettered"], 0, payload2)

    def test_flush_signals_running_load_job_drainer_after_switching_back_to_insert_all(self) -> None:
        if drainer.fcntl is None:
            self.skipTest("needs fcntl.flock")
        dest = self.dest
        plan_insert = {dest: self._drain_cfg("insert_all")}

        # 1. Pure insert_all drainer holding lock must NOT receive a load-job flush marker.
        with drainer.acquire_dest_lock(dest) as lease:
            self.assertTrue(lease)
            asked, errors = bqaa_agy._request_load_job_flushes([dest], plan_insert)
        self.assertEqual((asked, errors), ([], []))
        self.assertFalse((dest / _MARKER).exists())

        # 2. Running load_job drainer waiting on batch interval DOES receive .load_flush
        #    even after config switched back to insert_all.
        spool.write_envelope_atomic(
            dest,
            {
                "version": spool.SPOOL_VERSION,
                "created_at": time.time(),
                "enqueued_at": time.time(),
                "attempts": 0,
                "next_attempt_at": 0.0,
                "destination": dict(exporter_tests._DESTINATION),
                "rows": exporter_tests._rows("wait", 1),
            },
            filename="waiting.json",
        )
        self.server.reply_done = True
        self.server.running_gets = 0
        drainer_locked = threading.Event()
        drainer_done = threading.Event()
        drainer_res: dict[str, Any] = {}
        drainer_err: list[BaseException] = []
        real_acquire = drainer.acquire_dest_lock

        @contextlib.contextmanager
        def signal_when_load_job_locked(
            dest_dir: Path, *args: Any, **kwargs: Any
        ) -> Any:
            with real_acquire(dest_dir, *args, **kwargs) as acquired:
                if (
                    dest_dir == dest
                    and acquired
                    and acquired.holder_lease_id.startswith("load_job:")
                ):
                    drainer_locked.set()
                yield acquired

        def run_load_job_drainer() -> None:
            try:
                drainer_res.update(
                    self._drain(
                        self._drain_cfg("load_job", load_job_interval_s=3600),
                        once=False,
                        deadline_s=30.0,
                        idle_exit_s=0.05,
                    )
                )
            except BaseException as exc:
                drainer_err.append(exc)
            finally:
                drainer_done.set()
                drainer_locked.set()

        asked: list[Path] = []
        errors: list[str] = []
        with mock.patch.object(drainer, "acquire_dest_lock", signal_when_load_job_locked):
            bg = threading.Thread(target=run_load_job_drainer, daemon=True)
            bg.start()
            try:
                self.assertTrue(drainer_locked.wait(timeout=15.0))
                self.assertEqual(drainer_err, [])
                self.assertFalse(drainer_done.is_set(), drainer_res)
                self.assertTrue(drainer.is_load_job_drainer_locked(dest), drainer_res)
                asked, errors = bqaa_agy._request_load_job_flushes([dest], plan_insert)
                if not asked:
                    # Ensure background drainer exits promptly even on fail-first before fix.
                    batch_exporter.request_flush(dest)
                self.assertTrue(drainer_done.wait(timeout=10.0))
            finally:
                if not drainer_done.is_set():
                    batch_exporter.request_flush(dest)
                bg.join(timeout=5.0)
        self.assertEqual(drainer_err, [])
        self.assertEqual((asked, errors), ([dest], []))
        self.assertEqual(drainer_res.get("outcome"), "ok", drainer_res)
        if (dest / _MARKER).exists():
            (dest / _MARKER).unlink()

        # 3. Manifest on disk also triggers flush signal under insert_all.
        _write_private(
            dest / _MANIFEST,
            json.dumps({"version": drainer._LOAD_MANIFEST_VERSION, "state": "submitted"}),
        )
        asked, errors = bqaa_agy._request_load_job_flushes([dest], plan_insert)
        self.assertEqual((asked, errors), ([dest], []))
        self.assertTrue((dest / _MARKER).exists())
        (dest / _MARKER).unlink()
        (dest / _MANIFEST).unlink()

        # 4. Leftover load claim file also triggers flush signal under insert_all.
        _write_private(dest / f"{drainer._LOAD_CLAIM_PREFIX}abc", "{}")
        asked, errors = bqaa_agy._request_load_job_flushes([dest], plan_insert)
        self.assertEqual((asked, errors), ([dest], []))
        self.assertTrue((dest / _MARKER).exists())

    def test_empty_queue_clears_stale_load_flush_marker_without_dropping_newer_one(self) -> None:
        batch_exporter.request_flush(self.dest)
        self.assertTrue((self.dest / _MARKER).exists())
        res = self._drain(self._drain_cfg("load_job"), once=True)
        self.assertEqual(res["outcome"], "idle", res)
        self.assertFalse((self.dest / _MARKER).exists())

        # once=False also clears stale marker and exits idle promptly without waiting idle_exit_s.
        batch_exporter.request_flush(self.dest)
        started = time.monotonic()
        res2 = self._drain(self._drain_cfg("load_job"), once=False, deadline_s=10.0, idle_exit_s=5.0)
        elapsed = time.monotonic() - started
        self.assertEqual(res2["outcome"], "idle", res2)
        self.assertFalse((self.dest / _MARKER).exists())
        self.assertLess(elapsed, 2.0)

        # If a new .load_flush replaces the old one after listing, do not unlink the replacement.
        batch_exporter.request_flush(self.dest)
        real_scan = drainer._scan_pending_for_dry_run
        recreated = False

        def scan_and_recreate(dest_dir: Path, **kwargs: Any) -> Any:
            nonlocal recreated
            res_scan = real_scan(dest_dir, **kwargs)
            if not recreated:
                recreated = True
                marker = dest_dir / _MARKER
                marker.unlink()
                _write_private(marker, "fresh-request\n")
            return res_scan

        with mock.patch.object(drainer, "_scan_pending_for_dry_run", side_effect=scan_and_recreate):
            self._drain(self._drain_cfg("load_job"), once=True)
        self.assertTrue((self.dest / _MARKER).exists())
        self.assertEqual((self.dest / _MARKER).read_text(encoding="utf-8"), "fresh-request\n")

    def test_drainer_main_starts_successor_for_rate_limited_load_job_retry_at_deadline(self) -> None:
        cfg_path = self.root / "bqaa_429.json"
        _write_private(cfg_path, json.dumps({"version": 1, "defaults": {"transport": "load_job"}}))
        stamp = drainer._config_stamp(str(cfg_path))
        manifest = {
            "version": drainer._LOAD_MANIFEST_VERSION,
            "state": "sealed",
            "job_id": _JOB_ID,
            "attempt": 1,
            "row_count": 2,
            "payload_bytes": 100,
            "retry_age_s": 5.0,
            "next_attempt_at": time.time() + 900.0,
        }
        _write_private(self.dest / _MANIFEST, json.dumps(manifest))

        fake_res = {
            **drainer._new_drain_stats(self.dest, load_job=True),
            "outcome": "timeout",
            "pending_remaining": 1,
            "last_error": "drain_timeout",
            "load_job": {"state": "sealed", "job_id": _JOB_ID, "attempt": 1, "rows": 2, "bytes": 100, "retry_age_s": 5.0, "error": ""},
        }
        with (
            mock.patch.dict(os.environ, {drainer._CONFIG_STAMP_ENV: stamp}),
            mock.patch.object(drainer, "drain_destination", return_value=fake_res),
            mock.patch.object(drainer, "_spawn_detached") as spawn_mock,
        ):
            rc = drainer.main([
                "--dest-dir", str(self.dest),
                "--config", str(cfg_path),
                "--routed",
                "--deadline", "600",
            ])
        self.assertEqual(rc, 1)
        self.assertEqual(spawn_mock.call_count, 1)

        # Without next_attempt_at > 0, a plain timeout must NOT spawn a successor.
        manifest["next_attempt_at"] = 0.0
        _write_private(self.dest / _MANIFEST, json.dumps(manifest))
        with (
            mock.patch.dict(os.environ, {drainer._CONFIG_STAMP_ENV: stamp}),
            mock.patch.object(drainer, "drain_destination", return_value=fake_res),
            mock.patch.object(drainer, "_spawn_detached") as spawn_mock,
        ):
            drainer.main([
                "--dest-dir", str(self.dest),
                "--config", str(cfg_path),
                "--routed",
                "--deadline", "600",
            ])
        self.assertEqual(spawn_mock.call_count, 0)

    def test_blocked_newer_manifest_with_pending_files_errors_and_keeps_root_cause(self) -> None:
        self._envelope("a.json", exporter_tests._rows("a", 1))
        _write_private(self.dest / _MANIFEST, json.dumps({"version": 99}))

        # once=True must report outcome="error" (not "idle") with the manifest version reason.
        res_once = self._drain(self._drain_cfg("load_job"), once=True)
        self.assertEqual(res_once["outcome"], "error", res_once)
        self.assertEqual(res_once["pending_remaining"], 1, res_once)
        self.assertIn("load_job_manifest_version:", str(res_once["last_error"] or ""))

        # Even if claim recovery set did_work=True in the same pass, blocked manifest still errors.
        claimed = self._envelope("b.json", exporter_tests._rows("b", 1))
        os.rename(claimed, self.dest / f"{batch_exporter.CLAIM_PREFIX}deadbeef0099-b.json")
        res_after_recover = self._drain(self._drain_cfg("load_job"), once=True)
        self.assertEqual(res_after_recover["outcome"], "error", res_after_recover)
        self.assertIn("load_job_manifest_version:", str(res_after_recover["last_error"] or ""))

        # once=False hitting deadline (virtual clock) preserves load_job_manifest_version:.
        vclock = [50.0]

        def fake_mono() -> float:
            return vclock[0]

        def fake_wall() -> float:
            return 1_700_000_000.0 + (vclock[0] - 50.0)

        def fake_sleep(seconds: float) -> None:
            vclock[0] += max(0.0, float(seconds))

        fake_time = types.SimpleNamespace(
            time=fake_wall, monotonic=fake_mono, sleep=fake_sleep
        )
        with (
            mock.patch.object(drainer, "time", fake_time),
            mock.patch.object(batch_exporter, "time", fake_time),
        ):
            res_timeout = self._drain(self._drain_cfg("load_job"), once=False, deadline_s=0.15)
        self.assertEqual(res_timeout["outcome"], "timeout", res_timeout)
        self.assertIn("load_job_manifest_version:", str(res_timeout["last_error"] or ""))

    def test_delegated_cleanup_relists_live_pending_and_finish_local_batch_preserves_flush_marker(
        self,
    ) -> None:
        # Part 1: New envelope arriving during insertAll drain of a delegated batch is passed to cleanup.
        self._envelope("a.json", exporter_tests._rows("a", 1))
        self.server.faults["upload"].append(exporter_tests._NO_JOBS)
        batch_exporter.request_flush(self.dest)
        real_insert = self.client.insert_rows
        real_process = batch_exporter.process_pending
        cleanup_pending: list[list[str]] = []

        def insert_and_enqueue(
            project: str, dataset: str, table: str, rows: list[dict[str, Any]], **kwargs: Any
        ) -> Any:
            if not (self.dest / "late.json").exists():
                self._envelope("late.json", exporter_tests._rows("late", 1), age=0)
            return real_insert(project, dataset, table, rows, **kwargs)

        def spy_process(pending: list[Path], *args: Any, **kwargs: Any) -> Any:
            cleanup_pending.append([p.name for p in pending])
            return real_process(pending, *args, **kwargs)

        with (
            mock.patch.object(self.client, "insert_rows", side_effect=insert_and_enqueue),
            mock.patch.object(batch_exporter, "process_pending", side_effect=spy_process),
        ):
            res = self._drain(self._drain_cfg("load_job"), once=False, deadline_s=30.0, idle_exit_s=0.05)
        self.assertEqual(res["outcome"], "ok", res)
        self.assertGreaterEqual(len(cleanup_pending), 2)
        self.assertIn("late.json", cleanup_pending[1])

        # Part 2: finish_local_batch preserves a live .load_flush marker while other pending rows exist.
        self._fresh()
        self._envelope("a.json", exporter_tests._rows("a", 1))
        self.server.faults["upload"].append(
            ("status", 400, exporter_tests._error(400, "invalid", "bad schema"))
        )
        with mock.patch.object(
            batch_exporter, "_write_dead_letter", side_effect=OSError("disk full")
        ):
            self._run()
        self.assertEqual(self._manifest()["state"], "failed")
        self._envelope("other.json", exporter_tests._rows("other", 1), age=0)
        batch_exporter.request_flush(self.dest)
        finished = drainer.finish_local_batch(self.dest, self._drain_cfg("load_job"))
        self.assertIsNotNone(finished)
        self.assertEqual(finished["outcome"], "ok", finished)
        self.assertTrue((self.dest / _MARKER).exists())

    def test_screened_retry_rewrite_does_not_overwrite_concurrently_replaced_envelope(self) -> None:
        env_path = self._envelope("a.json", exporter_tests._rows("a", 1))
        replacement = {
            "version": spool.SPOOL_VERSION,
            "created_at": time.time(),
            "attempts": 0,
            "next_attempt_at": 0.0,
            "gcp_project": exporter_tests._PROJECT,
            "dataset": exporter_tests._DATASET,
            "table": exporter_tests._TABLE,
            "location": "US",
            "rows": exporter_tests._rows("fresh", 1),
        }
        self.server.faults["upload"].append(exporter_tests._NO_JOBS)

        def fail_after_concurrent_replace(
            project: str, dataset: str, table: str, rows: list[dict[str, Any]], **kwargs: Any
        ) -> Any:
            spool.write_envelope_atomic(self.dest, replacement, filename=env_path.name)
            return bigquery_rest.InsertOutcome(kind="retry", message="transient_503")

        with mock.patch.object(self.client, "insert_rows", side_effect=fail_after_concurrent_replace):
            res = self._drain(self._drain_cfg("load_job"), once=True)
        self.assertGreaterEqual(res["files_retried"], 1, res)
        pending_files = spool.list_pending_files(self.dest)
        all_event_ids = {
            row["event_id"]
            for p in pending_files
            for row in (spool.read_envelope(p).get("rows") or [])
        }
        self.assertEqual(all_event_ids, {"a-0", "fresh-0"})

    def test_submitted_manifest_without_pending_files_stays_deferred_or_timeout(self) -> None:
        self._envelope("a.json", exporter_tests._rows("a", 1))
        self.server.running_gets = 100
        self._run(deadline_in=40)
        self.assertEqual(self._manifest()["state"], "submitted")
        (self.dest / "a.json").unlink()
        batch_exporter._MEMORY_BACKOFF.clear()

        vclock = [1000.0]

        def fake_mono() -> float:
            return vclock[0]

        def fake_wall() -> float:
            return 1_700_000_000.0 + (vclock[0] - 1000.0)

        def fake_sleep(seconds: float) -> None:
            vclock[0] += max(0.0, float(seconds))

        fake_time = types.SimpleNamespace(
            time=fake_wall, monotonic=fake_mono, sleep=fake_sleep
        )
        # Running job with 0 pending files on once=True must be "deferred" (not "idle").
        with mock.patch.object(drainer, "time", fake_time):
            res_once = self._drain(self._drain_cfg("load_job"), once=True, deadline_s=5.0)
        self.assertEqual(res_once["outcome"], "deferred", res_once)

        # Transient jobs.get backoff hitting deadline with 0 pending files must be "timeout"
        # even when the last backoff wakes inside the < MIN_REQUEST_BUDGET_S tail window.
        self.server.running_gets = 0
        for label, jitter_factor in (("normal_backoff", 0.5), ("tail_budget_window", 0.2)):
            with self.subTest(case=label):
                vclock[0] = 1000.0
                self.server.faults["job"].clear()
                self.server.faults["job"].extend(
                    [("status", 500, exporter_tests._error(500, "backendError", "temporary"))] * 200
                )
                # Reset manifest retry clock for each deterministic subtest.
                manifest = self._manifest()
                manifest["retries"] = 0
                manifest["next_attempt_at"] = 0.0
                _write_private(self.dest / _MANIFEST, json.dumps(manifest))
                batch_exporter._MEMORY_BACKOFF.clear()
                with (
                    mock.patch.object(drainer, "time", fake_time),
                    mock.patch.object(
                        batch_exporter.random,
                        "uniform",
                        side_effect=lambda lo, hi, f=jitter_factor: lo + (hi - lo) * f,
                    ),
                ):
                    res_timeout = self._drain(
                        self._drain_cfg("load_job"),
                        once=False,
                        deadline_s=10.0,
                        idle_exit_s=0.05,
                    )
                self.assertEqual(res_timeout["outcome"], "timeout", res_timeout)

    def test_insert_all_drain_omits_transport_kwarg_on_acquire_dest_lock(self) -> None:
        self._envelope("a.json", exporter_tests._rows("a", 1))
        seen_kwargs: list[dict[str, Any]] = []

        @contextlib.contextmanager
        def legacy_lock(dest_dir: Path, wait_s: float = 0.0) -> Any:
            seen_kwargs.append({"dest_dir": dest_dir, "wait_s": wait_s})
            yield True

        with mock.patch.object(drainer, "acquire_dest_lock", side_effect=legacy_lock):
            res = self._drain(self._drain_cfg("insert_all"), once=True)
        self.assertEqual(res["outcome"], "ok", res)
        self.assertEqual(len(seen_kwargs), 1)
        self.assertEqual(self.sent, ["a-0"])

    def test_mid_screen_concurrent_change_recovers_cleanly_without_partial_outcome(self) -> None:
        env_path = self._envelope("a.json", exporter_tests._rows("a", 1))
        screened_env = spool.read_envelope(env_path)
        raw_bytes = env_path.read_bytes()
        calls = {"n": 0}

        def fake_process_pending(pending: list[Path], *args: Any, **kwargs: Any) -> Any:
            return BatchPass(tuple(pending), frozenset(), None, False, False)

        def fake_screen(path: Path, *args: Any, **kwargs: Any) -> Any:
            calls["n"] += 1
            if calls["n"] == 1:
                return batch_exporter.StreamingSnapshot("hold", path=path, wake_at=time.monotonic())
            return batch_exporter.StreamingSnapshot(
                "send", envelope=screened_env, did_work=True, path=path, raw=raw_bytes
            )

        fake_mod = types.SimpleNamespace(
            process_pending=fake_process_pending,
            screen_envelope_for_streaming=fake_screen,
        )
        real_import = drainer._import_sibling
        with mock.patch.object(
            drainer,
            "_import_sibling",
            side_effect=lambda name: fake_mod if name == "batch_exporter" else real_import(name),
        ):
            res = self._drain(self._drain_cfg("load_job"), once=False, deadline_s=5.0, idle_exit_s=0.05)
        self.assertEqual(res["outcome"], "ok", res)
        self.assertEqual(res["files_retried"], 0, res)
        self.assertEqual(self.sent, ["a-0"])

    def test_import_flush_requests_load_job_flush_marker_before_draining(self) -> None:
        base = Path(os.path.realpath(self.root)) / "import_flush"
        for sub in ("home", "tmp", "spool", "ws"):
            (base / sub).mkdir(parents=True)
        ws = base / "ws"
        cfg_path = base / "bqaa.json"
        spool_root = base / "spool"
        if os.name == "posix":
            os.chmod(spool_root, 0o700)
        doc = {
            "version": 1,
            "defaults": {
                "enabled": True,
                "gcp_project": exporter_tests._PROJECT,
                "dataset": exporter_tests._DATASET,
                "table": exporter_tests._TABLE,
                "location": "US",
                "transport": "load_job",
            },
            "projects": {},
        }
        _write_private(cfg_path, json.dumps(doc))
        transcript = base / "transcript.jsonl"
        transcript.write_text(
            json.dumps({
                "step_index": 0,
                "type": "USER_INPUT",
                "created_at": "2026-12-01T08:00:01.000000Z",
                "content": "hello",
            })
            + "\n",
            encoding="utf-8",
        )
        env = self._cli_env(base, cfg_path, spool_root)
        marker_seen: list[bool] = []

        def fake_drain(dest: Path, cfg: Any, **kwargs: Any) -> dict[str, Any]:
            marker_seen.append((dest / _MARKER).exists())
            return {**drainer._new_drain_stats(dest, load_job=True), "outcome": "ok", "rows_sent": 1}

        with mock.patch.object(drainer, "drain_destination", side_effect=fake_drain):
            rc, out, err = self._run_cli(
                env, ws, cfg_path, "import", str(transcript), "--flush", "--json"
            )
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(marker_seen, [True])

    def test_doctor_live_load_job_notes_separate_jobs_create_permission(self) -> None:
        base = Path(os.path.realpath(self.root)) / "doctor_live"
        for sub in ("home", "tmp", "spool", "ws"):
            (base / sub).mkdir(parents=True)
        ws = base / "ws"
        cfg_path = base / "bqaa.json"
        spool_root = base / "spool"
        if os.name == "posix":
            os.chmod(spool_root, 0o700)
        doc = {
            "version": 1,
            "defaults": {
                "enabled": True,
                "gcp_project": exporter_tests._PROJECT,
                "dataset": exporter_tests._DATASET,
                "table": exporter_tests._TABLE,
                "location": "US",
                "transport": "load_job",
                "load_job_project": "billing-jobs-proj",
            },
            "projects": {},
        }
        _write_private(cfg_path, json.dumps(doc))
        env = self._cli_env(base, cfg_path, spool_root)
        fake_access = {"token_ok": True, "dataset_exists": True, "table_exists": True, "error": ""}
        with mock.patch.object(
            bigquery_rest.BigQueryRestClient, "check_access", return_value=fake_access
        ):
            rc, out, err = self._run_cli(env, ws, cfg_path, "doctor", "--live", "--json")
        self.assertEqual(rc, 0, out + err)
        checks = json.loads(out)["checks"]
        (live_check,) = [c for c in checks if c["name"] == "live_bigquery"]
        self.assertTrue(live_check["ok"], live_check)
        self.assertIn("bigquery.jobs.create", live_check["detail"])
        self.assertIn("billing-jobs-proj", live_check["detail"])

    def test_unmocked_dry_run_envelope_aborts_load_job_drain_without_uploading(self) -> None:
        self._envelope("dry.json", exporter_tests._rows("dry", 2), dry_run=True)
        res = self._drain(self._drain_cfg("load_job"), once=True)
        self.assertEqual(res["outcome"], "dry_run", res)
        self.assertTrue(res.get("dry_run"), res)
        self.assertEqual(res["pending_remaining"], 1, res)
        self.assertEqual(self._upload_ids(), [])
        self.assertEqual(self.sent, [])
        self.assertEqual(self._pending_names(), ["dry.json"])

    def test_end_to_end_load_uncertain_moved_to_dead_letter_then_backfilled(self) -> None:
        base = Path(os.path.realpath(self.root)) / "e2e_uncertain_backfill"
        for sub in ("home", "tmp", "spool", "ws"):
            (base / sub).mkdir(parents=True)
        ws = base / "ws"
        cfg_path = base / "bqaa.json"
        spool_root = base / "spool"
        if os.name == "posix":
            os.chmod(spool_root, 0o700)
        api_base = self.server.origin + "/bigquery/v2"
        doc = {
            "version": 1,
            "defaults": {
                "enabled": True,
                "gcp_project": exporter_tests._PROJECT,
                "dataset": exporter_tests._DATASET,
                "table": exporter_tests._TABLE,
                "location": "US",
                "http_endpoint": api_base,
                "transport": "load_job",
                "load_job_interval_s": 3600,
            },
            "projects": {},
        }
        _write_private(cfg_path, json.dumps(doc))
        env = self._cli_env(base, cfg_path, spool_root)
        with mock.patch.dict(os.environ, env, clear=True):
            cfg = config.resolve_config(
                workspace_paths=[str(ws)], cwd=str(ws), env=env, config_path=str(cfg_path)
            )
        dest = spool.destination_dir(cfg)
        dest.mkdir(parents=True, mode=0o700)
        # First produce a real load-uncertain/ file AND .load_completed.json entry
        # by having the server report a mismatched outputRows count on the first job.
        rows = exporter_tests._rows("uncertain-e2e", 2)
        spool.write_envelope_atomic(
            dest,
            {
                "version": spool.SPOOL_VERSION,
                "created_at": time.time(),
                "attempts": 0,
                "next_attempt_at": 0.0,
                "gcp_project": exporter_tests._PROJECT,
                "dataset": exporter_tests._DATASET,
                "table": exporter_tests._TABLE,
                "location": "US",
                "rows": rows,
            },
            filename="uncertain-src.json",
        )
        self.server.reply_done = True
        self.server.running_gets = 0
        self.server.output_rows = "1"
        rc_unc, out_unc, err_unc = self._run_cli(env, ws, cfg_path, "flush", "--json")
        self.server.output_rows = None
        payload_unc = json.loads(out_unc)
        self.assertEqual(rc_unc, 1, out_unc + err_unc)
        self.assertFalse(payload_unc["ok"], payload_unc)
        self.assertEqual(payload_unc["rows_uncertain"], 2, payload_unc)
        uncertain_folder = batch_exporter.uncertain_dir(dest)
        uncertain_files = sorted(p for p in uncertain_folder.iterdir() if p.suffix == ".json")
        self.assertEqual(len(uncertain_files), 1, uncertain_files)
        uncertain_file = uncertain_files[0]
        completed_path = dest / batch_exporter.COMPLETED_FILENAME
        self.assertTrue(completed_path.exists())
        completed_doc = json.loads(completed_path.read_text(encoding="utf-8"))
        self.assertTrue(
            any(
                entry.get("outcome") == "uncertain" and entry.get("job_id")
                for entry in completed_doc.get("batches", [])
            ),
            completed_doc,
        )
        # Clear table rows in fake server (operator confirmed the uncertain job did not load them).
        with self.server.lock:
            self.server.table.clear()
        # Operator moves the confirmed-unloaded file into dead-letter/ and runs backfill.
        dl_dir = spool.dead_letter_dir(dest)
        spool.ensure_secure_dir(dl_dir, root_boundary=dest)
        moved = dl_dir / uncertain_file.name
        uncertain_file.rename(moved)
        rc, out, err = self._run_cli(env, ws, cfg_path, "backfill", "--json")
        payload = json.loads(out)
        self.assertEqual(rc, 0, out + err)
        self.assertTrue(payload["ok"], payload)
        self.assertEqual(payload["replayed"]["replayed_rows"], 2, payload)
        self._assert_loaded_once(["uncertain-e2e-0", "uncertain-e2e-1"])

    def test_poisoned_symlink_claim_with_empty_pending_fails_cli_flush_and_drain(self) -> None:
        base = Path(os.path.realpath(self.root)) / "poison_claim"
        for sub in ("home", "tmp", "spool", "ws"):
            (base / sub).mkdir(parents=True)
        ws = base / "ws"
        cfg_path = base / "bqaa.json"
        spool_root = base / "spool"
        if os.name == "posix":
            os.chmod(spool_root, 0o700)
        doc = {
            "version": 1,
            "defaults": {
                "enabled": True,
                "gcp_project": exporter_tests._PROJECT,
                "dataset": exporter_tests._DATASET,
                "table": exporter_tests._TABLE,
                "location": "US",
                "transport": "load_job",
            },
            "projects": {},
        }
        _write_private(cfg_path, json.dumps(doc))
        env = self._cli_env(base, cfg_path, spool_root)
        with mock.patch.dict(os.environ, env, clear=True):
            cfg = config.resolve_config(
                workspace_paths=[str(ws)], cwd=str(ws), env=env, config_path=str(cfg_path)
            )
        dest = spool.destination_dir(cfg)
        dest.mkdir(parents=True, mode=0o700)
        bad_claim = dest / f"{batch_exporter.CLAIM_PREFIX}deadbeef0099-a.json"
        _symlink_or_skip(self, dest / "nowhere", bad_claim)

        rc_f, out_f, err_f = self._run_cli(env, ws, cfg_path, "flush", "--json")
        payload_f = json.loads(out_f)
        self.assertEqual(rc_f, 1, out_f + err_f)
        self.assertFalse(payload_f["ok"], payload_f)
        self.assertEqual(payload_f["destinations"][0]["outcome"], "error", payload_f)

        rc_d, out_d, err_d = self._run_cli(env, ws, cfg_path, "drain", "--once", "--json")
        payload_d = json.loads(out_d)
        self.assertEqual(rc_d, 1, out_d + err_d)
        self.assertFalse(payload_d["ok"], payload_d)
        self.assertEqual(payload_d["outcome"], "error", payload_d)

    def test_deferred_outcome_is_not_ok_in_flush_backfill_import_and_deadline_spent_counts_active_batch(
        self,
    ) -> None:
        base = Path(os.path.realpath(self.root)) / "deferred_not_ok"
        for sub in ("home", "tmp", "spool", "ws"):
            (base / sub).mkdir(parents=True)
        ws = base / "ws"
        cfg_path = base / "bqaa.json"
        spool_root = base / "spool"
        if os.name == "posix":
            os.chmod(spool_root, 0o700)
        doc = {
            "version": 1,
            "defaults": {
                "enabled": True,
                "gcp_project": exporter_tests._PROJECT,
                "dataset": exporter_tests._DATASET,
                "table": exporter_tests._TABLE,
                "location": "US",
                "transport": "load_job",
            },
            "projects": {},
        }
        _write_private(cfg_path, json.dumps(doc))
        transcript = base / "transcript.jsonl"
        transcript.write_text(
            json.dumps({
                "step_index": 0,
                "type": "USER_INPUT",
                "created_at": "2026-12-01T08:00:01.000000Z",
                "content": "hello",
            })
            + "\n",
            encoding="utf-8",
        )
        env = self._cli_env(base, cfg_path, spool_root)

        def fake_deferred(dest: Path, cfg: Any, **kwargs: Any) -> dict[str, Any]:
            return {
                **drainer._new_drain_stats(dest, load_job=True),
                "outcome": "deferred",
                "pending_remaining": 0,
            }

        replayed = {"replayed_files": 1, "replayed_rows": 1, "skipped_files": 0, "failed_files": 0}
        with (
            mock.patch.object(drainer, "drain_destination", side_effect=fake_deferred),
            mock.patch.object(bqaa_agy._spool, "replay_dead_letters", return_value=replayed),
        ):
            rc_f, out_f, err_f = self._run_cli(env, ws, cfg_path, "flush", "--json")
            rc_b, out_b, err_b = self._run_cli(env, ws, cfg_path, "backfill", "--json")
            rc_i, out_i, err_i = self._run_cli(
                env, ws, cfg_path, "import", str(transcript), "--flush", "--json"
            )
        self.assertEqual((rc_f, json.loads(out_f)["ok"]), (1, False), out_f + err_f)
        self.assertEqual((rc_b, json.loads(out_b)["ok"]), (1, False), out_b + err_b)
        self.assertEqual((rc_i, json.loads(out_i)["ok"]), (1, False), out_i + err_i)

        # _deadline_spent_result reports timeout even when pending_remaining == 0 if active manifest/claim exists.
        self._fresh()
        _write_private(
            self.dest / _MANIFEST,
            json.dumps({
                "version": drainer._LOAD_MANIFEST_VERSION,
                "state": "submitted",
                "job_id": _JOB_ID,
                "attempt": 1,
                "row_count": 1,
                "payload_bytes": 100,
                "retry_age_s": 0.0,
            }),
        )
        spent = drainer._deadline_spent_result(self.dest, load_job=True)
        self.assertEqual((spent["outcome"], spent["last_error"]), ("timeout", "drain_timeout"), spent)
        (self.dest / _MANIFEST).unlink()
        _write_private(self.dest / f"{batch_exporter.CLAIM_PREFIX}deadbeef0005-a.json", "{}")
        spent_claim = drainer._deadline_spent_result(self.dest, load_job=True)
        self.assertEqual(
            (spent_claim["outcome"], spent_claim["last_error"]),
            ("timeout", "drain_timeout"),
            spent_claim,
        )

    def test_screened_corrupt_file_replaced_before_quarantine_is_not_destroyed(self) -> None:
        live = _write_private(self.dest / "race.json", "{not-valid-json")
        replacement = {
            "version": spool.SPOOL_VERSION,
            "created_at": time.time(),
            "attempts": 0,
            "next_attempt_at": 0.0,
            "gcp_project": exporter_tests._PROJECT,
            "dataset": exporter_tests._DATASET,
            "table": exporter_tests._TABLE,
            "location": "US",
            "rows": exporter_tests._rows("good", 1),
        }
        real_parse = drainer._parse_corrupt_envelope_error
        swapped = False

        def parse_and_swap(env_path: Path, raw: bytes) -> str | None:
            nonlocal swapped
            err = real_parse(env_path, raw)
            if not swapped and err is not None:
                swapped = True
                spool.write_envelope_atomic(self.dest, replacement, filename=live.name)
            return err

        stats = drainer._new_drain_stats(self.dest, load_job=True)
        with mock.patch.object(drainer, "_parse_corrupt_envelope_error", side_effect=parse_and_swap):
            deferred = drainer._handle_screened_corrupt_file(
                live, self.dest, once=True, stats=stats, unreadable_backoff={}
            )
        self.assertIsNotNone(deferred)
        self.assertEqual(stats["files_dead_lettered"], 0, stats)
        self.assertEqual(self._dead_letters(prefix=""), [])
        pending_files = spool.list_pending_files(self.dest)
        all_ids = {
            row["event_id"]
            for p in pending_files
            for row in (spool.read_envelope(p).get("rows") or [])
        }
        self.assertEqual(all_ids, {"good-0"})

    def test_load_job_project_is_redacted_in_status_and_projects_output(self) -> None:
        base = Path(os.path.realpath(self.root)) / "redact_ljp"
        for sub in ("home", "tmp", "spool", "ws"):
            (base / sub).mkdir(parents=True)
        ws = base / "ws"
        cfg_path = base / "bqaa.json"
        spool_root = base / "spool"
        if os.name == "posix":
            os.chmod(spool_root, 0o700)
        secret = "ya29.a0AfH6SMB_secret_pasted_token_1234567890"
        doc = {
            "version": 1,
            "defaults": {
                "enabled": True,
                "gcp_project": exporter_tests._PROJECT,
                "dataset": exporter_tests._DATASET,
                "table": exporter_tests._TABLE,
                "location": "US",
                "transport": "load_job",
                "load_job_project": secret,
            },
            "projects": {},
        }
        _write_private(cfg_path, json.dumps(doc))
        env = self._cli_env(base, cfg_path, spool_root)
        _, out_sj, _ = self._run_cli(env, ws, cfg_path, "status", "--json")
        _, out_st, _ = self._run_cli(env, ws, cfg_path, "status")
        _, out_pj, _ = self._run_cli(env, ws, cfg_path, "projects", "--json")
        for output in (out_sj, out_st, out_pj):
            self.assertNotIn(secret, output)
            self.assertIn("[REDACTED", output)

    def test_flush_returns_not_ok_when_flush_request_errors_occur_on_empty_queue(self) -> None:
        base = Path(os.path.realpath(self.root)) / "flush_req_err"
        for sub in ("home", "tmp", "spool", "ws"):
            (base / sub).mkdir(parents=True)
        ws = base / "ws"
        cfg_path = base / "bqaa.json"
        spool_root = base / "spool"
        if os.name == "posix":
            os.chmod(spool_root, 0o700)
        doc = {
            "version": 1,
            "defaults": {
                "enabled": True,
                "gcp_project": exporter_tests._PROJECT,
                "dataset": exporter_tests._DATASET,
                "table": exporter_tests._TABLE,
                "location": "US",
                "transport": "load_job",
            },
            "projects": {},
        }
        _write_private(cfg_path, json.dumps(doc))
        env = self._cli_env(base, cfg_path, spool_root)
        with mock.patch.dict(os.environ, env, clear=True):
            cfg = config.resolve_config(
                workspace_paths=[str(ws)], cwd=str(ws), env=env, config_path=str(cfg_path)
            )
        spool.destination_dir(cfg).mkdir(parents=True, mode=0o700)
        with mock.patch.object(
            batch_exporter, "request_flush", side_effect=OSError("permission denied")
        ):
            rc, out, err = self._run_cli(env, ws, cfg_path, "flush", "--json")
        payload = json.loads(out)
        self.assertEqual(rc, 1, out + err)
        self.assertFalse(payload["ok"], payload)
        self.assertTrue(payload.get("flush_request_errors"), payload)

    def test_is_load_job_drainer_locked_short_circuits_insert_all_and_once_false_retries_probe(
        self,
    ) -> None:
        if drainer.fcntl is None:
            self.skipTest("needs fcntl.flock")
        dest = self.dest
        # 1. Existing .drainer.lock with non-load_job lease must short-circuit without taking flock.
        with drainer.acquire_dest_lock(dest) as lease:
            self.assertTrue(lease)
        with mock.patch.object(
            drainer, "acquire_dest_lock", side_effect=AssertionError("must not acquire lock")
        ):
            self.assertFalse(drainer.is_load_job_drainer_locked(dest))

        # 2. Starting detached drainer (once=False) retries past a momentary BlockingIOError probe.
        self._envelope("probe.json", exporter_tests._rows("probe", 1))
        real_flock = drainer.fcntl.flock
        probe_injected = [False]

        def flock_with_one_transient_busy(fd: int, op: int) -> None:
            if not probe_injected[0] and (op & drainer.fcntl.LOCK_EX):
                probe_injected[0] = True
                raise BlockingIOError(errno.EAGAIN, "momentary probe")
            return real_flock(fd, op)

        with mock.patch.object(drainer.fcntl, "flock", side_effect=flock_with_one_transient_busy):
            res = self._drain(
                self._drain_cfg("insert_all"),
                once=False,
                deadline_s=5.0,
                idle_exit_s=0.02,
            )
        self.assertTrue(probe_injected[0])
        self.assertEqual(res["outcome"], "ok", res)
        self.assertEqual(self.sent, ["probe-0"])

    def test_lockless_concurrent_retry_does_not_multiply_envelopes(self) -> None:
        env_path = self._envelope("win.json", exporter_tests._rows("win", 2))
        retry_outcome = bigquery_rest.InsertOutcome(kind="retry", message="transient_503")

        def race_on_503(*args: Any, **kwargs: Any) -> Any:
            # Simulate a second concurrent drainer rewriting the same envelope during the 503.
            current = spool.read_envelope(env_path)
            current["attempts"] = int(current.get("attempts") or 0) + 1
            spool.write_envelope_atomic(self.dest, current, filename=env_path.name)
            return retry_outcome

        with (
            mock.patch.object(drainer, "fcntl", None),
            mock.patch.object(self.client, "insert_rows", side_effect=race_on_503),
        ):
            for _ in range(5):
                res = self._drain(self._drain_cfg("insert_all"), once=True, ignore_backoff=True)
                self.assertEqual(res["files_retried"], 1, res)
        pending = spool.list_pending_files(self.dest)
        self.assertEqual([p.name for p in pending], ["win.json"])
        on_disk = spool.read_envelope(pending[0])
        self.assertEqual([r["event_id"] for r in on_disk["rows"]], ["win-0", "win-1"])

        # Sub-case: simulate partial sub-batch progress by the concurrent drainer
        # (dropping win-0 from disk) so a claim-rewrite path would fail to shed win-0
        # and multiply envelopes into a second restored-*.json file.
        def race_partial_progress_on_503(*args: Any, **kwargs: Any) -> Any:
            current = spool.read_envelope(env_path)
            current["attempts"] = int(current.get("attempts") or 0) + 1
            current["rows"] = current["rows"][1:]
            spool.write_envelope_atomic(self.dest, current, filename=env_path.name)
            return retry_outcome

        with (
            mock.patch.object(drainer, "fcntl", None),
            mock.patch.object(self.client, "insert_rows", side_effect=race_partial_progress_on_503),
        ):
            res_partial = self._drain(
                self._drain_cfg("insert_all"), once=True, ignore_backoff=True
            )
            self.assertEqual(res_partial["files_retried"], 1, res_partial)
        pending_partial = spool.list_pending_files(self.dest)
        self.assertEqual([p.name for p in pending_partial], ["win.json"])

    def test_corrupt_claim_original_name_long_filename_recovery_symlink_and_eperm(self) -> None:
        # 1. Quarantine preserves original_name (kills display_name = corrupt_path.name mutant).
        live = _write_private(self.dest / "broken-orig.json", "{not-json")
        stats = drainer._new_drain_stats(self.dest, load_job=True)
        res_wait = drainer._handle_screened_corrupt_file(
            live, self.dest, once=True, stats=stats, unreadable_backoff={}
        )
        self.assertIsNone(res_wait)
        self.assertEqual(stats["files_dead_lettered"], 1, stats)
        dl_files = self._dead_letters(prefix="corrupt-")
        self.assertEqual(len(dl_files), 1, dl_files)
        self.assertEqual(dl_files[0]["original_file"], "broken-orig.json")
        for p in spool.dead_letter_dir(self.dest).glob("*.json"):
            p.unlink()

        # 2. 240-byte filename never hits ENAMETOOLONG during corrupt claim/quarantine.
        long_name = ("a" * 235) + ".json"
        self.assertEqual(len(long_name.encode("utf-8")), 240)
        long_live = _write_private(self.dest / long_name, "{broken-long")
        stats_long = drainer._new_drain_stats(self.dest, load_job=True)
        self.assertIsNone(
            drainer._handle_screened_corrupt_file(
                long_live, self.dest, once=True, stats=stats_long, unreadable_backoff={}
            )
        )
        self.assertEqual(stats_long["files_dead_lettered"], 1, stats_long)
        dl_long = self._dead_letters(prefix="corrupt-")
        self.assertEqual(len(dl_long), 1, dl_long)
        self.assertEqual(dl_long[0]["original_file"], long_name)
        for p in spool.dead_letter_dir(self.dest).glob("*.json"):
            p.unlink()

        # 3. Crash recovery restores orphaned .corrupt_claim-* (valid rows sent, corrupt quarantined).
        valid_env = {
            "version": spool.SPOOL_VERSION,
            "created_at": time.time(),
            "attempts": 0,
            "next_attempt_at": 0.0,
            "gcp_project": exporter_tests._PROJECT,
            "dataset": exporter_tests._DATASET,
            "table": exporter_tests._TABLE,
            "location": "US",
            "rows": exporter_tests._rows("recovered-corrupt", 1),
        }
        _write_private(
            self.dest / f"{drainer._CORRUPT_CLAIM_PREFIX}deadbeef00112233-orphan_ok.json",
            json.dumps(valid_env),
        )
        _write_private(
            self.dest / f"{drainer._CORRUPT_CLAIM_PREFIX}deadbeef00112244-orphan_bad.json",
            "{still-corrupt",
        )
        res_rec = self._drain(self._drain_cfg("insert_all"), once=True)
        self.assertEqual(res_rec["rows_sent"], 1, res_rec)
        self.assertEqual(res_rec["files_dead_lettered"], 1, res_rec)
        self.assertEqual(self.sent, ["recovered-corrupt-0"])
        self.assertFalse(drainer._has_drainer_claims(self.dest))
        for dlp in spool.dead_letter_dir(self.dest).glob("*.json"):
            dlp.unlink()

        # 4. Unscreened _process_envelope_file concurrent valid replacement is not destroyed.
        self.sent.clear()
        unscreened = _write_private(self.dest / "unscreened.json", "{bad-at-read")
        good_unscreened = dict(valid_env, rows=exporter_tests._rows("unscreened-good", 1))
        real_claim = drainer._claim_pending_file
        swapped_unscreened = [False]

        def swap_before_claim(dest_dir: Path, filename: str, *, prefix: str) -> Path | None:
            if filename == "unscreened.json" and not swapped_unscreened[0]:
                swapped_unscreened[0] = True
                spool.write_envelope_atomic(dest_dir, good_unscreened, filename=filename)
            return real_claim(dest_dir, filename, prefix=prefix)

        with mock.patch.object(drainer, "_claim_pending_file", side_effect=swap_before_claim):
            res_u1 = self._drain(self._drain_cfg("insert_all"), once=True)
        self.assertTrue(swapped_unscreened[0])
        self.assertEqual(res_u1["files_dead_lettered"], 0, res_u1)
        self.assertEqual(self._dead_letters(prefix=""), [])
        res_u2 = self._drain(self._drain_cfg("insert_all"), once=True)
        self.assertEqual(res_u2["rows_sent"], 1, res_u2)
        self.assertEqual(self.sent, ["unscreened-good-0"])

        # 5. Pre-rename symlink swap is refused without renaming the symlink.
        sym_live = _write_private(self.dest / "symrace.json", "{corrupt-before-swap")
        outside = _write_private(self.root / "outside_corrupt_target.txt", "untouched")
        real_parse = drainer._parse_corrupt_envelope_error
        swapped_sym = [False]

        def parse_then_symlink(env_path: Path, raw: bytes) -> str | None:
            err = real_parse(env_path, raw)
            if env_path.name == "symrace.json" and not swapped_sym[0]:
                swapped_sym[0] = True
                sym_live.unlink()
                _symlink_or_skip(self, outside, sym_live)
            return err

        stats_sym = drainer._new_drain_stats(self.dest, load_job=True)
        with mock.patch.object(drainer, "_parse_corrupt_envelope_error", side_effect=parse_then_symlink):
            deferred_sym = drainer._handle_screened_corrupt_file(
                sym_live, self.dest, once=True, stats=stats_sym, unreadable_backoff={}
            )
        self.assertIsNotNone(deferred_sym)
        self.assertTrue(os.path.islink(sym_live))
        self.assertEqual(outside.read_text(encoding="utf-8"), "untouched")
        self.assertFalse(drainer._has_drainer_claims(self.dest))
        sym_live.unlink()

        # 6. POSIX os.link EPERM restores to fresh filename without clobbering orig_path.
        if os.name == "posix":
            orig = _write_private(self.dest / "keep-orig.json", '{"keep":true}')
            claim = _write_private(
                self.dest / f"{drainer._CORRUPT_CLAIM_PREFIX}deadbeef00556677-keep-orig.json",
                '{"restored":true}',
            )
            with mock.patch.object(
                drainer,
                "_link_nofollow",
                side_effect=PermissionError(errno.EPERM, "hard links disabled"),
            ):
                restored_path = drainer._restore_claimed_envelope(claim, orig)
            self.assertNotEqual(restored_path, orig)
            self.assertTrue(restored_path.name.startswith("restored-"))
            self.assertEqual(orig.read_text(encoding="utf-8"), '{"keep":true}')
            self.assertEqual(restored_path.read_text(encoding="utf-8"), '{"restored":true}')
            # Even when orig_path does not exist, POSIX EPERM uses fresh name (no lexists->rename TOCTOU).
            absent_orig = self.dest / "absent-orig.json"
            claim2 = _write_private(
                self.dest / f"{drainer._CORRUPT_CLAIM_PREFIX}deadbeef00556688-absent-orig.json",
                '{"restored":2}',
            )
            with mock.patch.object(
                drainer,
                "_link_nofollow",
                side_effect=PermissionError(errno.EPERM, "hard links disabled"),
            ):
                restored2 = drainer._restore_claimed_envelope(claim2, absent_orig)
            self.assertFalse(absent_orig.exists())
            self.assertTrue(restored2.name.startswith("restored-"))
            orig.unlink()
            restored_path.unlink()
            restored2.unlink()

        # 7. Poisoned symlink .corrupt_claim-* fails closed on drain recovery.
        bad_corrupt_claim = self.dest / f"{drainer._CORRUPT_CLAIM_PREFIX}deadbeef00999999-x.json"
        _symlink_or_skip(self, outside, bad_corrupt_claim)
        res_bad_claim = self._drain(self._drain_cfg("insert_all"), once=True)
        self.assertEqual(res_bad_claim["outcome"], "error", res_bad_claim)
        bad_corrupt_claim.unlink()

    def test_retry_rewrite_single_visible_copy_sheds_outbox_republish_and_survives_unlink_fail(
        self,
    ) -> None:
        # 1. Outbox recovery republishing [r1, r2, r3] during a 429 on [r2] (after r1 sent)
        #    must NOT leave a duplicate retry file on either unscreened insert_all or screened handoff.
        for mode in ("insert_all", "screened_handoff"):
            with self.subTest(mode=mode):
                self._fresh()
                self.sent.clear()
                rows_all = exporter_tests._rows(f"ob-{mode}", 3)
                env_path = self._envelope("outbox.json", rows_all[:2])
                republished = {
                    "version": spool.SPOOL_VERSION,
                    "created_at": time.time(),
                    "attempts": 0,
                    "next_attempt_at": 0.0,
                    "destination": dict(exporter_tests._DESTINATION),
                    "rows": rows_all,
                }
                if mode == "screened_handoff":
                    self.server.faults["upload"].append(exporter_tests._NO_JOBS)

                def partial_429_with_outbox_republish(
                    project: str, dataset: str, table: str, rows: list[dict[str, Any]], **kwargs: Any
                ) -> Any:
                    # Simulate outbox recovery republishing [r1, r2, r3] during 429 on r2.
                    spool.write_envelope_atomic(self.dest, republished, filename=env_path.name)
                    return bigquery_rest.InsertOutcome(
                        kind="partial",
                        retry_rows={1: "rateLimitExceeded"},
                        message="429 rateLimitExceeded",
                    )

                with mock.patch.object(
                    self.client, "insert_rows", side_effect=partial_429_with_outbox_republish
                ):
                    cfg_mode = "load_job" if mode == "screened_handoff" else "insert_all"
                    res = self._drain(self._drain_cfg(cfg_mode), once=True)
                self.assertEqual(res["rows_sent"], 1, res)
                self.assertEqual(res["files_retried"], 1, res)
                pending = spool.list_pending_files(self.dest)
                # Exactly one visible pending file; r2 is not duplicated in a second retry file.
                self.assertEqual([p.name for p in pending], ["outbox.json"])
                ids_on_disk = [r["event_id"] for r in spool.read_envelope(pending[0])["rows"]]
                if mode == "insert_all" and drainer.fcntl is None:
                    self.assertEqual(ids_on_disk, [rows_all[1]["event_id"]])
                else:
                    self.assertEqual(ids_on_disk, [r["event_id"] for r in rows_all])

        # 2. Transient os.unlink failure on the dot-prefixed claim after os.link succeeds
        #    never leaves two visible .json files and sends the row exactly once on retry.
        self._fresh()
        self.sent.clear()
        self._envelope("single.json", exporter_tests._rows("one", 1))
        self.server.faults["upload"].append(exporter_tests._NO_JOBS)
        real_unlink = os.unlink
        blocked_once = [False]

        def fail_claim_unlink(path: Any, *args: Any, **kwargs: Any) -> None:
            name = os.path.basename(os.fspath(path))
            if name.startswith(drainer._RETRY_CLAIM_PREFIX) and not blocked_once[0]:
                blocked_once[0] = True
                raise PermissionError(errno.EACCES, "simulated unlink failure")
            return real_unlink(path, *args, **kwargs)

        with (
            mock.patch.object(
                self.client,
                "insert_rows",
                return_value=bigquery_rest.InsertOutcome(kind="retry", message="transient_503"),
            ),
            mock.patch.object(drainer.os, "unlink", side_effect=fail_claim_unlink),
        ):
            res1 = self._drain(self._drain_cfg("load_job"), once=True)
        self.assertEqual(res1["files_retried"], 1, res1)
        self.assertTrue(blocked_once[0])
        self.assertTrue(drainer._has_drainer_claims(self.dest))
        # Only one visible pending file exists even if the hidden claim remained.
        self.assertEqual([p.name for p in spool.list_pending_files(self.dest)], ["single.json"])
        # Next drain recovers same-inode hidden claim and sends the single row once (not twice).
        res2 = self._drain(self._drain_cfg("insert_all"), once=True, ignore_backoff=True)
        self.assertEqual(res2["rows_sent"], 1, res2)
        self.assertEqual(self.sent, ["one-0"])
        self.assertFalse(drainer._has_drainer_claims(self.dest))

    def test_plain_flush_and_import_flush_report_peer_failure_and_next_empty_flush_is_ok(
        self,
    ) -> None:
        if drainer.fcntl is None:
            self.skipTest("needs fcntl.flock")
        base = Path(os.path.realpath(self.root)) / "plain_flush_peer"
        for sub in ("home", "tmp", "spool", "ws", "transcripts"):
            (base / sub).mkdir(parents=True)
        ws = base / "ws"
        cfg_path = base / "bqaa.json"
        spool_root = base / "spool"
        if os.name == "posix":
            os.chmod(spool_root, 0o700)
        doc = {
            "version": 1,
            "defaults": {
                "enabled": True,
                "gcp_project": exporter_tests._PROJECT,
                "dataset": exporter_tests._DATASET,
                "table": exporter_tests._TABLE,
                "location": "US",
                "transport": "load_job",
                "load_job_interval_s": 3600,
            },
            "projects": {},
        }
        _write_private(cfg_path, json.dumps(doc))
        env = self._cli_env(base, cfg_path, spool_root)
        with mock.patch.dict(os.environ, env, clear=True):
            cfg = config.resolve_config(
                workspace_paths=[str(ws)], cwd=str(ws), env=env, config_path=str(cfg_path)
            )
        dest = spool.destination_dir(cfg)
        dest.mkdir(parents=True, mode=0o700)
        env_payload = {
            "version": spool.SPOOL_VERSION,
            "created_at": time.time(),
            "attempts": 0,
            "next_attempt_at": 0.0,
            "gcp_project": exporter_tests._PROJECT,
            "dataset": exporter_tests._DATASET,
            "table": exporter_tests._TABLE,
            "location": "US",
            "rows": exporter_tests._rows("plain-dl", 2),
        }
        spool.write_envelope_atomic(dest, env_payload, filename="peer-plain.json")

        # 1. Plain `flush` (no --wait) reports peer 400 -> dead-letter/ finishing within the 2s wait.
        peer_locked = threading.Event()
        release_peer = threading.Event()

        def run_fast_fail_peer() -> None:
            with drainer.acquire_dest_lock(dest) as lease:
                self.assertTrue(lease)
                peer_locked.set()
                release_peer.wait(timeout=10.0)
                spool.quarantine_rows(dest, env_payload, env_payload["rows"], "bad_schema_400")
                if (dest / "peer-plain.json").exists():
                    (dest / "peer-plain.json").unlink()
                pstats = drainer._new_drain_stats(dest, load_job=True)
                pstats["rows_dead_lettered"] = 2
                pstats["files_dead_lettered"] = 1
                pstats["outcome"] = "rejected"
                pstats["last_error"] = "bad_schema_400"
                drainer._persist_drain_status(
                    dest, pstats, dest_lock_release=lease.release, lease_id=lease.holder_lease_id
                )

        t1 = threading.Thread(target=run_fast_fail_peer, daemon=True)
        t1.start()
        self.assertTrue(peer_locked.wait(timeout=5.0))
        real_req = bqaa_agy._request_load_job_flushes

        def signal_and_release(*args: Any, **kwargs: Any) -> Any:
            out = real_req(*args, **kwargs)
            release_peer.set()
            t1.join(timeout=5.0)
            return out

        try:
            with mock.patch.object(
                bqaa_agy, "_request_load_job_flushes", side_effect=signal_and_release
            ):
                rc, out, err = self._run_cli(env, ws, cfg_path, "flush", "--json")
        finally:
            release_peer.set()
            t1.join(timeout=5.0)
        payload = json.loads(out)
        self.assertEqual(rc, 1, out + err)
        self.assertFalse(payload["ok"], payload)
        self.assertEqual(payload["rows_dead_lettered"], 2, payload)

        # Subsequent empty plain `flush` must ignore the old failure and report idle/ok.
        rc_next, out_next, err_next = self._run_cli(env, ws, cfg_path, "flush", "--json")
        payload_next = json.loads(out_next)
        self.assertEqual(rc_next, 0, out_next + err_next)
        self.assertTrue(payload_next["ok"], payload_next)
        self.assertEqual(payload_next["destinations"][0]["outcome"], "idle", payload_next)
        self.assertEqual(payload_next["rows_dead_lettered"], 0, payload_next)

        # 2. `import --flush` propagates flush_request_errors and exits non-zero.
        transcript = base / "transcripts" / "session.jsonl"
        _write_private(
            transcript,
            json.dumps(
                {
                    "type": "user",
                    "sessionId": "sess-imp",
                    "timestamp": "2026-01-01T00:00:00Z",
                    "message": {"role": "user", "content": "hello"},
                }
            )
            + "\n",
        )
        with (
            mock.patch.object(
                batch_exporter, "request_flush", side_effect=OSError("flush marker denied")
            ),
            mock.patch.object(
                drainer,
                "drain_destination",
                return_value={
                    **drainer._new_drain_stats(dest, load_job=True),
                    "outcome": "ok",
                    "rows_sent": 1,
                    "files_drained": 1,
                },
            ),
        ):
            rc_imp_err, out_imp_err, err_imp_err = self._run_cli(
                env, ws, cfg_path, "import", str(transcript), "--flush", "--json"
            )
        payload_imp_err = json.loads(out_imp_err)
        self.assertEqual(rc_imp_err, 1, out_imp_err + err_imp_err)
        self.assertFalse(payload_imp_err["ok"], payload_imp_err)
        self.assertTrue(payload_imp_err.get("flush_request_errors"), payload_imp_err)
        for p in spool.list_pending_files(dest):
            p.unlink()

        # 3. `import --flush` reports peer dead-letter finishing right after enqueue.
        peer_locked2 = threading.Event()
        release_peer2 = threading.Event()

        def run_import_peer() -> None:
            with drainer.acquire_dest_lock(dest) as lease:
                self.assertTrue(lease)
                peer_locked2.set()
                release_peer2.wait(timeout=10.0)
                for p in spool.list_pending_files(dest):
                    p.unlink()
                pstats = drainer._new_drain_stats(dest, load_job=True)
                pstats["rows_dead_lettered"] = 1
                pstats["files_dead_lettered"] = 1
                pstats["outcome"] = "rejected"
                pstats["last_error"] = "import_peer_400"
                drainer._persist_drain_status(
                    dest, pstats, dest_lock_release=lease.release, lease_id=lease.holder_lease_id
                )

        t2 = threading.Thread(target=run_import_peer, daemon=True)
        t2.start()
        self.assertTrue(peer_locked2.wait(timeout=5.0))

        def signal_and_release2(*args: Any, **kwargs: Any) -> Any:
            out = real_req(*args, **kwargs)
            release_peer2.set()
            t2.join(timeout=5.0)
            return out

        try:
            with mock.patch.object(
                bqaa_agy, "_request_load_job_flushes", side_effect=signal_and_release2
            ):
                rc_imp, out_imp, err_imp = self._run_cli(
                    env, ws, cfg_path, "import", str(transcript), "--flush", "--json"
                )
        finally:
            release_peer2.set()
            t2.join(timeout=5.0)
        payload_imp = json.loads(out_imp)
        self.assertEqual(rc_imp, 1, out_imp + err_imp)
        self.assertFalse(payload_imp["ok"], payload_imp)
        self.assertEqual(payload_imp["drain"]["rows_dead_lettered"], 1, payload_imp)

    def test_flush_wait_early_preflight_exit_and_deadline_spent_second_dest_preserve_peer_failure(
        self,
    ) -> None:
        if drainer.fcntl is None:
            self.skipTest("needs fcntl.flock")
        # 1. Early preflight exit (dry_run) still merges waited peer dead-letter disposition.
        dest = self.dest
        pre_snap = drainer._read_status_snapshot(dest)
        with drainer.acquire_dest_lock(dest) as lease:
            pstats = drainer._new_drain_stats(dest, load_job=True)
            pstats["rows_dead_lettered"] = 2
            pstats["files_dead_lettered"] = 1
            pstats["outcome"] = "rejected"
            pstats["last_error"] = "peer_rejected"
            drainer._persist_drain_status(
                dest, pstats, dest_lock_release=lease.release, lease_id=lease.holder_lease_id
            )
        self._envelope("dry.json", exporter_tests._rows("dry", 1), dry_run=True)
        res_early = drainer.drain_destination(
            dest,
            self._drain_cfg("load_job"),
            once=True,
            wait_for_lock=True,
            deadline_s=5.0,
            pre_status=pre_snap,
            client=self.client,
        )
        self.assertEqual(res_early["outcome"], "dry_run", res_early)
        self.assertEqual(res_early["rows_dead_lettered"], 2, res_early)

        # 2. Second destination reached after shared --wait budget expires still reports peer failure.
        dest_a = Path(os.path.realpath(self.root)) / "dest_budget_a"
        dest_b = Path(os.path.realpath(self.root)) / "dest_budget_b"
        for d in (dest_a, dest_b):
            d.mkdir(parents=True, mode=0o700)
        pre_by_dest = {
            dest_a: drainer._read_status_snapshot(dest_a),
            dest_b: drainer._read_status_snapshot(dest_b),
        }
        # Peer on dest_b dead-letters 2 rows and empties dest_b before budget ends on dest_a.
        with drainer.acquire_dest_lock(dest_b) as lease_b:
            bstats = drainer._new_drain_stats(dest_b, load_job=True)
            bstats["rows_dead_lettered"] = 2
            bstats["files_dead_lettered"] = 1
            bstats["outcome"] = "rejected"
            bstats["last_error"] = "dest_b_peer_400"
            drainer._persist_drain_status(
                dest_b, bstats, dest_lock_release=lease_b.release, lease_id=lease_b.holder_lease_id
            )
        # Hold lock on dest_a so the 0.05s shared budget expires before dest_b is visited.
        with drainer.acquire_dest_lock(dest_a) as hold_a:
            self.assertTrue(hold_a)
            results = drainer.drain_destinations_with_wait(
                [dest_a, dest_b],
                self._drain_cfg("load_job"),
                timeout_s=0.05,
                client=self.client,
                pre_status_by_dest=pre_by_dest,
            )
        self.assertEqual(len(results), 2)
        self.assertEqual(results[0]["outcome"], "locked", results[0])
        self.assertEqual(results[1]["outcome"], "rejected", results[1])
        self.assertEqual(results[1]["rows_dead_lettered"], 2, results[1])
        self.assertEqual(results[1]["last_error"], "dest_b_peer_400", results[1])

    def test_poisoned_symlink_load_claim_with_pending_and_skipped_dest_with_manifest(self) -> None:
        # 1. Poisoned symlink .load_claim-* with non-empty pending fails fast on once=True and once=False.
        self._envelope("a.json", exporter_tests._rows("a", 1))
        bad_claim = self.dest / f"{batch_exporter.CLAIM_PREFIX}deadbeef0077-a.json"
        _symlink_or_skip(self, self.dest / "nowhere", bad_claim)
        res_once = self._drain(self._drain_cfg("load_job"), once=True)
        self.assertEqual(res_once["outcome"], "error", res_once)
        self.assertIn("Refusing non-regular claim file", str(res_once["last_error"] or ""))

        real_proc = batch_exporter.process_pending
        with mock.patch.object(batch_exporter, "process_pending", wraps=real_proc) as spy:
            started = time.monotonic()
            res_bg = self._drain(
                self._drain_cfg("load_job"), once=False, deadline_s=10.0, idle_exit_s=0.05
            )
            elapsed = time.monotonic() - started
        self.assertEqual(spy.call_count, 1)
        self.assertLess(elapsed, 4.0)
        self.assertEqual(res_bg["outcome"], "error", res_bg)
        self.assertIn("Refusing non-regular claim file", str(res_bg["last_error"] or ""))
        bad_claim.unlink()
        (self.dest / "a.json").unlink()

        # 2. skipped_destination_result reports error when active manifest or claims exist (0 pending).
        _write_private(
            self.dest / _MANIFEST,
            json.dumps(
                {
                    "version": drainer._LOAD_MANIFEST_VERSION,
                    "state": "submitted",
                    "job_id": _JOB_ID,
                }
            ),
        )
        skipped_m = drainer.skipped_destination_result(self.dest, "endpoint_conflict")
        self.assertEqual((skipped_m["outcome"], skipped_m["last_error"]), ("error", "endpoint_conflict"))
        (self.dest / _MANIFEST).unlink()

        _write_private(self.dest / f"{drainer._LOAD_CLAIM_PREFIX}abc", "{}")
        skipped_c = drainer.skipped_destination_result(self.dest, "endpoint_conflict")
        self.assertEqual((skipped_c["outcome"], skipped_c["last_error"]), ("error", "endpoint_conflict"))

    def test_route_queues_prefers_enabled_rule_over_disabled_caller_rule(self) -> None:
        base = Path(os.path.realpath(self.root)) / "route_disabled_caller"
        ws_a = base / "ws_a"
        ws_b = base / "ws_b"
        spool_root = base / "spool"
        for d in (ws_a, ws_b, spool_root):
            d.mkdir(parents=True)
        cfg_path = base / "bqaa.json"
        doc = {
            "version": 1,
            "defaults": {
                "enabled": False,
                "gcp_project": exporter_tests._PROJECT,
                "dataset": exporter_tests._DATASET,
                "table": exporter_tests._TABLE,
                "location": "US",
                "spool_dir": str(spool_root),
            },
            "projects": {
                str(ws_a): {
                    "enabled": False,
                    "transport": "insert_all",
                },
                str(ws_b): {
                    "enabled": True,
                    "transport": "load_job",
                    "load_job_project": "billing-b",
                },
            },
        }
        _write_private(cfg_path, json.dumps(doc))
        env = self._cli_env(base, cfg_path, spool_root)
        with mock.patch.dict(os.environ, env, clear=True):
            cfg_a = config.resolve_config(
                workspace_paths=[str(ws_a)], cwd=str(ws_a), env=env, config_path=str(cfg_path)
            )
        dest = spool.destination_dir(cfg_a)
        plan = drainer.route_queues(cfg_a, [dest], config_mod=config, config_path=cfg_path)
        chosen = plan[dest]
        self.assertFalse(isinstance(chosen, str), chosen)
        self.assertEqual(chosen.transport, "load_job")
        self.assertEqual(chosen.load_job_project, "billing-b")

    def test_once_delegated_cleanup_preserves_load_flush_when_new_pending_arrives(self) -> None:
        self._envelope("a.json", exporter_tests._rows("a", 1))
        self.server.faults["upload"].append(exporter_tests._NO_JOBS)
        batch_exporter.request_flush(self.dest)
        real_insert = self.client.insert_rows
        added = [False]

        def insert_and_enqueue_b(*args: Any, **kwargs: Any) -> Any:
            out = real_insert(*args, **kwargs)
            if not added[0]:
                added[0] = True
                self._envelope("b.json", exporter_tests._rows("b", 1))
            return out

        with mock.patch.object(self.client, "insert_rows", side_effect=insert_and_enqueue_b):
            res = self._drain(self._drain_cfg("load_job"), once=True)
        self.assertTrue(added[0])
        self.assertEqual(res["rows_sent"], 1, res)
        self.assertIsNone(res.get("load_job"), res)
        # .load_flush must survive so the next drain flushes b.json immediately.
        self.assertTrue((self.dest / _MARKER).exists())
        self.assertEqual(self._pending_names(), ["b.json"])

    def test_rewrite_screened_envelope_promotes_unshed_retry_rows_before_restore_and_enospc(
        self,
    ) -> None:
        # 1. Pre-claim concurrent replacement + OSError on final restore leaves trimmed
        #    unshed retry rows in a recoverable .retry_claim-* (never deleted by finally).
        self._fresh()
        rows_all = exporter_tests._rows("pre-restore", 3)
        orig_path = self._envelope("orig.json", rows_all[:2])
        expected_id = drainer._envelope_identity(orig_path)
        expected_raw = orig_path.read_bytes()
        # Concurrently replace orig.json with [r0, r2].
        replacement = {
            "version": spool.SPOOL_VERSION,
            "created_at": time.time(),
            "attempts": 0,
            "next_attempt_at": 0.0,
            "destination": dict(exporter_tests._DESTINATION),
            "rows": [rows_all[0], rows_all[2]],
        }
        spool.write_envelope_atomic(self.dest, replacement, filename=orig_path.name)
        updated = {
            "version": spool.SPOOL_VERSION,
            "created_at": time.time(),
            "attempts": 1,
            "next_attempt_at": 0.0,
            "destination": dict(exporter_tests._DESTINATION),
            "rows": rows_all[:2],
        }
        real_restore = drainer._restore_claimed_envelope
        restore_calls = [0]

        def fail_second_restore(src_claim: Path, orig: Path | None) -> Path:
            restore_calls[0] += 1
            if restore_calls[0] == 2:
                raise OSError(errno.ENOSPC, "simulated restore failure")
            return real_restore(src_claim, orig)

        with mock.patch.object(
            drainer, "_restore_claimed_envelope", side_effect=fail_second_restore
        ):
            with self.assertRaises(OSError):
                drainer._rewrite_screened_envelope(
                    self.dest,
                    orig_path,
                    updated,
                    expected_identity=expected_id,
                    expected_raw=expected_raw,
                )
        self.assertEqual(restore_calls[0], 2)
        stage_left = [p.name for p in self.dest.iterdir() if p.name.startswith(".retry_stage-")]
        claim_left = [
            p for p in self.dest.iterdir() if p.name.startswith(drainer._RETRY_CLAIM_PREFIX)
        ]
        self.assertEqual(stage_left, [])
        self.assertEqual(len(claim_left), 1, [p.name for p in self.dest.iterdir()])
        self.assertEqual(
            [r["event_id"] for r in json.loads(claim_left[0].read_text("utf-8"))["rows"]],
            [rows_all[1]["event_id"]],
        )
        self.assertEqual(drainer._recover_drainer_claims(self.dest), 1)
        recovered_ids = sorted(
            r["event_id"]
            for p in spool.list_pending_files(self.dest)
            for r in spool.read_envelope(p)["rows"]
        )
        self.assertEqual(recovered_ids, sorted(r["event_id"] for r in rows_all))

        # 2. Pre-claim concurrent replacement + ENOSPC during trim write preserves
        #    unshed retry rows in a recoverable .retry_claim-* and restores their file.
        self._fresh()
        rows_enospc = exporter_tests._rows("pre-enospc", 3)
        orig2 = self._envelope("orig2.json", rows_enospc[:2])
        expected_id2 = drainer._envelope_identity(orig2)
        expected_raw2 = orig2.read_bytes()
        spool.write_envelope_atomic(
            self.dest,
            {
                "version": spool.SPOOL_VERSION,
                "created_at": time.time(),
                "attempts": 0,
                "next_attempt_at": 0.0,
                "destination": dict(exporter_tests._DESTINATION),
                "rows": [rows_enospc[0], rows_enospc[2]],
            },
            filename=orig2.name,
        )
        updated2 = {
            "version": spool.SPOOL_VERSION,
            "created_at": time.time(),
            "attempts": 1,
            "next_attempt_at": 0.0,
            "destination": dict(exporter_tests._DESTINATION),
            "rows": rows_enospc[:2],
        }
        real_write_atomic = spool._write_bytes_atomic
        write_calls = [0]

        def fail_trim_write(dest_dir: Path, name: str, data: bytes) -> Path:
            write_calls[0] += 1
            if write_calls[0] == 2:
                raise OSError(errno.ENOSPC, "simulated trim enospc")
            return real_write_atomic(dest_dir, name, data)

        with mock.patch.object(spool, "_write_bytes_atomic", side_effect=fail_trim_write):
            with self.assertRaises(OSError):
                drainer._rewrite_screened_envelope(
                    self.dest,
                    orig2,
                    updated2,
                    expected_identity=expected_id2,
                    expected_raw=expected_raw2,
                )
        self.assertEqual(write_calls[0], 2)
        self.assertTrue(orig2.exists())
        self.assertEqual(
            [p.name for p in self.dest.iterdir() if p.name.startswith(".retry_stage-")], []
        )
        claim_left2 = [
            p for p in self.dest.iterdir() if p.name.startswith(drainer._RETRY_CLAIM_PREFIX)
        ]
        self.assertEqual(len(claim_left2), 1, [p.name for p in self.dest.iterdir()])
        self.assertEqual(drainer._recover_drainer_claims(self.dest), 1)
        all_ids_after_enospc = {
            r["event_id"]
            for p in spool.list_pending_files(self.dest)
            for r in spool.read_envelope(p)["rows"]
        }
        self.assertEqual(all_ids_after_enospc, {r["event_id"] for r in rows_enospc})

        # 3. Pre-claim concurrent replacement where all retry rows are already covered
        #    creates no .retry_claim-* and leaves only the replacement pending.
        self._fresh()
        rows_cov = exporter_tests._rows("pre-covered", 3)
        orig3 = self._envelope("orig3.json", rows_cov[:2])
        expected_id3 = drainer._envelope_identity(orig3)
        expected_raw3 = orig3.read_bytes()
        spool.write_envelope_atomic(
            self.dest,
            {
                "version": spool.SPOOL_VERSION,
                "created_at": time.time(),
                "attempts": 0,
                "next_attempt_at": 0.0,
                "destination": dict(exporter_tests._DESTINATION),
                "rows": rows_cov,
            },
            filename=orig3.name,
        )
        res_cov = drainer._rewrite_screened_envelope(
            self.dest,
            orig3,
            {
                "version": spool.SPOOL_VERSION,
                "created_at": time.time(),
                "attempts": 1,
                "next_attempt_at": 0.0,
                "destination": dict(exporter_tests._DESTINATION),
                "rows": rows_cov[:2],
            },
            expected_identity=expected_id3,
            expected_raw=expected_raw3,
        )
        self.assertFalse(res_cov)
        self.assertEqual([p.name for p in spool.list_pending_files(self.dest)], ["orig3.json"])
        self.assertFalse(drainer._has_drainer_claims(self.dest))

        # 4. SpoolSecurityError fallback promotes staged bytes to .retry_claim-* before
        #    restore so an OSError on restore preserves retry rows for recovery.
        self._fresh()
        rows_sec = exporter_tests._rows("sec-fallback", 2)
        orig4 = self._envelope("orig4.json", rows_sec)
        updated4 = {
            "version": spool.SPOOL_VERSION,
            "created_at": time.time(),
            "attempts": 1,
            "next_attempt_at": 0.0,
            "destination": dict(exporter_tests._DESTINATION),
            "rows": rows_sec,
        }
        with (
            mock.patch.object(
                drainer,
                "_claim_pending_file",
                side_effect=spool.SpoolSecurityError("simulated symlink"),
            ),
            mock.patch.object(
                drainer,
                "_restore_claimed_envelope",
                side_effect=OSError(errno.EACCES, "restore denied"),
            ),
        ):
            with self.assertRaises(OSError):
                drainer._rewrite_screened_envelope(
                    self.dest,
                    orig4,
                    updated4,
                    expected_identity=None,
                    expected_raw=None,
                )
        self.assertEqual(
            [p.name for p in self.dest.iterdir() if p.name.startswith(".retry_stage-")], []
        )
        claim_sec = [
            p for p in self.dest.iterdir() if p.name.startswith(drainer._RETRY_CLAIM_PREFIX)
        ]
        self.assertEqual(len(claim_sec), 1, [p.name for p in self.dest.iterdir()])
        self.assertEqual(drainer._recover_drainer_claims(self.dest), 1)
        recovered_sec = [
            p for p in spool.list_pending_files(self.dest) if p.name != "orig4.json"
        ]
        self.assertEqual(len(recovered_sec), 1)
        self.assertEqual(
            [r["event_id"] for r in spool.read_envelope(recovered_sec[0])["rows"]],
            [r["event_id"] for r in rows_sec],
        )

    def test_envelope_dest_key_respects_nested_project_and_matches_flat_gcp_project(
        self,
    ) -> None:
        rows = exporter_tests._rows("dest-key", 1)
        nested_a = {
            "destination": {
                "project": "proj-a",
                "dataset": "ds",
                "table": "tbl",
                "location": "US",
            },
            "rows": rows,
        }
        nested_b = {
            "destination": {
                "project": "proj-b",
                "dataset": "ds",
                "table": "tbl",
                "location": "US",
            },
            "rows": rows,
        }
        flat_gcp_a = {
            "gcp_project": "proj-a",
            "dataset": "ds",
            "table": "tbl",
            "location": "US",
            "rows": rows,
        }
        flat_proj_a = {
            "project": "proj-a",
            "dataset": "ds",
            "table": "tbl",
            "location": "US",
            "rows": rows,
        }
        nested_gcp_a = {
            "destination": {
                "gcp_project": "proj-a",
                "dataset": "ds",
                "table": "tbl",
                "location": "US",
            },
            "rows": rows,
        }
        expected_a = ("proj-a", "ds", "tbl", "US")
        self.assertEqual(drainer._envelope_dest_key(nested_a), expected_a)
        self.assertEqual(drainer._envelope_dest_key(flat_gcp_a), expected_a)
        self.assertEqual(drainer._envelope_dest_key(flat_proj_a), expected_a)
        self.assertEqual(drainer._envelope_dest_key(nested_gcp_a), expected_a)
        self.assertEqual(drainer._envelope_dest_key(nested_b), ("proj-b", "ds", "tbl", "US"))

        # Cross-project mismatch must refuse shedding and keep retry rows.
        kept = drainer._shed_already_published_rows(
            nested_a, json.dumps(nested_b).encode("utf-8")
        )
        self.assertIsNotNone(kept)
        assert kept is not None
        self.assertEqual([r["event_id"] for r in kept["rows"]], [rows[0]["event_id"]])

        # Nested destination.project matches flat gcp_project and sheds identically.
        self.assertIsNone(
            drainer._shed_already_published_rows(
                nested_a, json.dumps(flat_gcp_a).encode("utf-8")
            )
        )
        self.assertIsNone(
            drainer._shed_already_published_rows(
                flat_gcp_a, json.dumps(nested_a).encode("utf-8")
            )
        )

        # End-to-end _rewrite_screened_envelope preserves proj-a retry rows when
        # concurrently replaced by a proj-b envelope with identical dataset/table/location.
        self._fresh()
        orig = self._envelope("crossproj.json", rows)
        expected_id = drainer._envelope_identity(orig)
        expected_raw = orig.read_bytes()
        spool.write_envelope_atomic(
            self.dest,
            {
                "version": spool.SPOOL_VERSION,
                "created_at": time.time(),
                "attempts": 0,
                "next_attempt_at": 0.0,
                "destination": {
                    "project": "proj-b",
                    "dataset": exporter_tests._DATASET,
                    "table": exporter_tests._TABLE,
                    "location": "US",
                },
                "rows": rows,
            },
            filename=orig.name,
        )
        updated = {
            "version": spool.SPOOL_VERSION,
            "created_at": time.time(),
            "attempts": 1,
            "next_attempt_at": 0.0,
            "destination": {
                "project": "proj-a",
                "dataset": exporter_tests._DATASET,
                "table": exporter_tests._TABLE,
                "location": "US",
            },
            "rows": rows,
        }
        rewrote = drainer._rewrite_screened_envelope(
            self.dest,
            orig,
            updated,
            expected_identity=expected_id,
            expected_raw=expected_raw,
        )
        self.assertFalse(rewrote)
        pending = spool.list_pending_files(self.dest)
        self.assertEqual(len(pending), 2, [p.name for p in pending])
        projects = sorted(
            spool.read_envelope(p)["destination"]["project"] for p in pending
        )
        self.assertEqual(projects, ["proj-a", "proj-b"])

    def test_retry_shed_preserves_replay_and_uncertain_authorization_keys(self) -> None:
        rows = exporter_tests._rows("auth-shed", 1)
        base_env = {
            "version": spool.SPOOL_VERSION,
            "created_at": time.time(),
            "attempts": 1,
            "next_attempt_at": 0.0,
            "destination": dict(exporter_tests._DESTINATION),
            "rows": rows,
        }
        unauth_raw = json.dumps(base_env).encode("utf-8")

        # 0. _RETRY_SHED_AUTH_KEYS must stay in parity with batch_exporter._SENT_ALIKE_KEYS
        #    (minus "destination", which is compared via _envelope_dest_key).
        with self.subTest(auth_key="parity_with_sent_alike_keys"):
            self.assertEqual(
                set(drainer._RETRY_SHED_AUTH_KEYS),
                set(batch_exporter._SENT_ALIKE_KEYS) - {"destination"},
            )

        # 1. Every replay/quarantine/import authorization key (including quarantined_at=None vs
        #    absent) must prevent _shed_already_published_rows from dropping the authorized envelope.
        auth_cases = (
            ("replayed_from", {"replayed_from": "dl-deadbeef.json"}),
            ("replayed_origins", {"replayed_origins": ["dl-deadbeef.json"]}),
            ("replayed_job_ids", {"replayed_job_ids": ["bqaa_agy_job1"]}),
            ("quarantined_at_ts", {"quarantined_at": 1000.0}),
            ("quarantined_at_none", {"quarantined_at": None}),
            ("job_id", {"job_id": "bqaa_agy_job1"}),
            ("transcript_import", {"transcript_import": True}),
            ("superseded_event_ids", {"superseded_event_ids": [rows[0]["event_id"]]}),
        )
        for label, extra in auth_cases:
            with self.subTest(auth_key=label):
                auth_env = dict(base_env, **extra)
                kept = drainer._shed_already_published_rows(auth_env, unauth_raw)
                self.assertIsNotNone(kept)
                assert kept is not None
                self.assertEqual([r["event_id"] for r in kept["rows"]], [rows[0]["event_id"]])
                # Matching identical authorization keys still allows shedding.
                self.assertIsNone(
                    drainer._shed_already_published_rows(
                        auth_env, json.dumps(auth_env).encode("utf-8")
                    )
                )

        # Same provenance key present in both envelopes with different values must NOT shed,
        # and an un-superseded transcript_import revert must NOT shed into a superseded copy.
        for label, ours_extra, theirs_extra in (
            ("job_id_diff", {"job_id": "bqaa_agy_job1"}, {"job_id": "bqaa_agy_job2"}),
            (
                "replayed_from_diff",
                {"replayed_from": "dl-deadbeef.json"},
                {"replayed_from": "dl-cafebabe.json"},
            ),
            (
                "revert_vs_superseded_import",
                {"transcript_import": True},
                {"transcript_import": True, "superseded_event_ids": [rows[0]["event_id"]]},
            ),
            (
                "non_import_vs_superseded_import",
                {},
                {"transcript_import": True, "superseded_event_ids": [rows[0]["event_id"]]},
            ),
            (
                "superseded_event_ids_diff",
                {"transcript_import": True, "superseded_event_ids": [rows[0]["event_id"]]},
                {"transcript_import": True, "superseded_event_ids": ["other-ev"]},
            ),
        ):
            with self.subTest(diff_value=label):
                ours_env = dict(base_env, **ours_extra)
                theirs_raw = json.dumps(dict(base_env, **theirs_extra)).encode("utf-8")
                kept_diff = drainer._shed_already_published_rows(ours_env, theirs_raw)
                self.assertIsNotNone(kept_diff)
                assert kept_diff is not None
                self.assertEqual([r["event_id"] for r in kept_diff["rows"]], [rows[0]["event_id"]])

        # 2. Hand-restored dead-letter (dl-*) and load-uncertain (lu-*) copies racing with an
        #    unauthorized outbox republication under pre-claim and post-claim replacement must
        #    keep the authorized copy and deliver it on the next healthy load_job drain.
        for copy_kind in ("dead_letter", "load_uncertain"):
            for race_phase in ("pre_claim", "post_claim"):
                with self.subTest(copy_kind=copy_kind, race_phase=race_phase):
                    self._fresh()
                    self.sent.clear()
                    row_batch = exporter_tests._rows(f"auth-{copy_kind}-{race_phase}", 1)
                    if copy_kind == "dead_letter":
                        self._envelope("seed.json", row_batch)
                        self.server.reply_done = True
                        self.server.next_job_errors = [exporter_tests._ACCESS_DENIED]
                        res_seed = self._drain(self._drain_cfg("load_job"), once=True)
                        self.assertEqual(res_seed["files_dead_lettered"], 1, res_seed)
                        copy_dir = spool.dead_letter_dir(self.dest)
                        copy_file = next(p for p in copy_dir.iterdir() if p.name.startswith("dl-"))
                    else:
                        self._envelope("seed_u.json", row_batch)
                        self.server.reply_done = True
                        self.server.running_gets = 0
                        self.server.output_rows = "999"
                        res_seed = self._drain(self._drain_cfg("load_job"), once=True)
                        self.assertEqual(res_seed["files_uncertain"], 1, res_seed)
                        self.server.output_rows = None
                        copy_dir = batch_exporter.uncertain_dir(self.dest)
                        copy_file = next(p for p in copy_dir.iterdir() if p.name.startswith("lu-"))

                    # Hand-restore copy into dest_dir/ so it carries quarantined_at (+ job_id for lu-*).
                    restored_path = self.dest / copy_file.name
                    os.replace(copy_file, restored_path)
                    expected_id = drainer._envelope_identity(restored_path)
                    expected_raw = restored_path.read_bytes()
                    auth_updated = dict(
                        json.loads(expected_raw.decode("utf-8")),
                        attempts=1,
                        next_attempt_at=0.0,
                    )
                    unauth_outbox = {
                        "version": spool.SPOOL_VERSION,
                        "created_at": time.time(),
                        "attempts": 0,
                        "next_attempt_at": 0.0,
                        "destination": dict(exporter_tests._DESTINATION),
                        "rows": row_batch,
                    }
                    if race_phase == "pre_claim":
                        spool.write_envelope_atomic(
                            self.dest, unauth_outbox, filename=restored_path.name
                        )
                        rewrote = drainer._rewrite_screened_envelope(
                            self.dest,
                            restored_path,
                            auth_updated,
                            expected_identity=expected_id,
                            expected_raw=expected_raw,
                        )
                    else:
                        real_link = drainer._link_nofollow
                        injected = [False]

                        def link_after_concurrent_outbox(src: Path, dst: Path) -> None:
                            if not injected[0] and dst == restored_path:
                                injected[0] = True
                                spool.write_envelope_atomic(
                                    self.dest, unauth_outbox, filename=restored_path.name
                                )
                            return real_link(src, dst)

                        with mock.patch.object(
                            drainer, "_link_nofollow", side_effect=link_after_concurrent_outbox
                        ):
                            rewrote = drainer._rewrite_screened_envelope(
                                self.dest,
                                restored_path,
                                auth_updated,
                                expected_identity=expected_id,
                                expected_raw=expected_raw,
                            )
                        self.assertTrue(injected[0])
                    self.assertFalse(rewrote)
                    pending_after = spool.list_pending_files(self.dest)
                    self.assertEqual(len(pending_after), 2, [p.name for p in pending_after])
                    # Next healthy load_job drain skips the unauthorized outbox copy as
                    # already-handled and delivers the preserved authorized copy!
                    self.server.reply_done = True
                    self.server.next_job_errors = []
                    res_ok = self._drain(
                        self._drain_cfg("load_job"), once=True, ignore_backoff=True
                    )
                    self.assertEqual(res_ok["outcome"], "ok", res_ok)
                    self.assertEqual(res_ok["rows_sent"], 1, res_ok)
                    self.assertEqual(res_ok["files_drained"], 1, res_ok)
                    self.assertEqual(res_ok["rows_already_handled"], 1, res_ok)
                    self.assertEqual(res_ok["files_already_handled"], 1, res_ok)
                    self.assertEqual(self.sent, [row_batch[0]["event_id"]])

    def test_intervening_locked_status_preserves_cumulative_peer_failure_and_error(self) -> None:
        if drainer.fcntl is None:
            self.skipTest("needs fcntl.flock")
        base = Path(os.path.realpath(self.root)) / "locked_peer_merge"
        for sub in ("home", "tmp", "spool", "ws", "transcripts"):
            (base / sub).mkdir(parents=True)
        ws = base / "ws"
        cfg_path = base / "bqaa.json"
        spool_root = base / "spool"
        if os.name == "posix":
            os.chmod(spool_root, 0o700)
        doc = {
            "version": 1,
            "defaults": {
                "enabled": True,
                "gcp_project": exporter_tests._PROJECT,
                "dataset": exporter_tests._DATASET,
                "table": exporter_tests._TABLE,
                "location": "US",
                "transport": "load_job",
                "load_job_interval_s": 3600,
            },
            "projects": {},
        }
        _write_private(cfg_path, json.dumps(doc))
        env = self._cli_env(base, cfg_path, spool_root)
        with mock.patch.dict(os.environ, env, clear=True):
            cfg = config.resolve_config(
                workspace_paths=[str(ws)], cwd=str(ws), env=env, config_path=str(cfg_path)
            )
        dest = spool.destination_dir(cfg)
        dest.mkdir(parents=True, mode=0o700)

        def write_locked_record(
            target_dest: Path, *, lock_err: str, lease_id: str = "peer3-holder-lease"
        ) -> None:
            lstats = drainer._new_drain_stats(target_dest, load_job=True)
            lstats["outcome"] = "locked"
            lstats["last_error"] = lock_err
            drainer._persist_drain_status(target_dest, lstats, lease_id=lease_id)

        # 1. Plain `flush --json` reports Peer 1 dead-letter + real last_error even after
        #    Peer 3 overwrote .drain_status.json with outcome="locked", last_error="drainer_lock_held".
        env_payload = {
            "version": spool.SPOOL_VERSION,
            "created_at": time.time(),
            "attempts": 0,
            "next_attempt_at": 0.0,
            "gcp_project": exporter_tests._PROJECT,
            "dataset": exporter_tests._DATASET,
            "table": exporter_tests._TABLE,
            "location": "US",
            "rows": exporter_tests._rows("locked-flush", 2),
        }
        spool.write_envelope_atomic(dest, env_payload, filename="locked-flush.json")
        peer_locked = threading.Event()
        release_peer = threading.Event()

        def run_peer1_then_peer3_locked() -> None:
            with drainer.acquire_dest_lock(dest) as lease:
                self.assertTrue(lease)
                peer_locked.set()
                release_peer.wait(timeout=10.0)
                spool.quarantine_rows(dest, env_payload, env_payload["rows"], "bad_schema_400")
                if (dest / "locked-flush.json").exists():
                    (dest / "locked-flush.json").unlink()
                pstats = drainer._new_drain_stats(dest, load_job=True)
                pstats["rows_dead_lettered"] = 2
                pstats["files_dead_lettered"] = 1
                pstats["outcome"] = "rejected"
                pstats["last_error"] = "bad_schema_400"
                drainer._persist_drain_status(
                    dest, pstats, dest_lock_release=lease.release, lease_id=lease.holder_lease_id
                )
            # Peer 3 loses lock right after Peer 1 and writes outcome="locked".
            write_locked_record(dest, lock_err="drainer_lock_held")

        t1 = threading.Thread(target=run_peer1_then_peer3_locked, daemon=True)
        t1.start()
        self.assertTrue(peer_locked.wait(timeout=5.0))
        real_req = bqaa_agy._request_load_job_flushes

        def signal_and_release(*args: Any, **kwargs: Any) -> Any:
            out = real_req(*args, **kwargs)
            release_peer.set()
            t1.join(timeout=5.0)
            return out

        try:
            with mock.patch.object(
                bqaa_agy, "_request_load_job_flushes", side_effect=signal_and_release
            ):
                rc, out, err = self._run_cli(env, ws, cfg_path, "flush", "--json")
        finally:
            release_peer.set()
            t1.join(timeout=5.0)
        payload = json.loads(out)
        self.assertEqual(rc, 1, out + err)
        self.assertFalse(payload["ok"], payload)
        self.assertEqual(payload["rows_dead_lettered"], 2, payload)
        self.assertEqual(payload["destinations"][0]["last_error"], "bad_schema_400", payload)

        # Subsequent empty `flush` (even if another "locked" record arrives with 0 new delta)
        # must report idle/ok with zero stale failure replay.
        write_locked_record(dest, lock_err="drainer_lock_held", lease_id="peer4-lease")
        rc_idle, out_idle, err_idle = self._run_cli(env, ws, cfg_path, "flush", "--json")
        payload_idle = json.loads(out_idle)
        self.assertEqual(rc_idle, 0, out_idle + err_idle)
        self.assertTrue(payload_idle["ok"], payload_idle)
        self.assertEqual(payload_idle["destinations"][0]["outcome"], "idle", payload_idle)
        self.assertIsNone(payload_idle["destinations"][0]["last_error"], payload_idle)
        self.assertEqual(payload_idle["rows_dead_lettered"], 0, payload_idle)

        # 2. `import --flush` reports Peer 1 dead-letter + real last_error across intervening
        #    outcome="locked", last_error="lock_wait_timeout".
        transcript = base / "transcripts" / "session_locked.jsonl"
        _write_private(
            transcript,
            json.dumps(
                {
                    "type": "user",
                    "sessionId": "sess-imp-locked",
                    "timestamp": "2026-01-01T00:00:00Z",
                    "message": {"role": "user", "content": "hello"},
                }
            )
            + "\n",
        )
        peer_locked2 = threading.Event()
        release_peer2 = threading.Event()

        def run_import_peer_then_locked() -> None:
            with drainer.acquire_dest_lock(dest) as lease:
                self.assertTrue(lease)
                peer_locked2.set()
                release_peer2.wait(timeout=10.0)
                for p in spool.list_pending_files(dest):
                    p.unlink()
                pstats = drainer._new_drain_stats(dest, load_job=True)
                pstats["rows_dead_lettered"] = 1
                pstats["files_dead_lettered"] = 1
                pstats["outcome"] = "rejected"
                pstats["last_error"] = "import_peer_400"
                drainer._persist_drain_status(
                    dest, pstats, dest_lock_release=lease.release, lease_id=lease.holder_lease_id
                )
            write_locked_record(dest, lock_err=drainer._LOCK_WAIT_TIMEOUT)

        t2 = threading.Thread(target=run_import_peer_then_locked, daemon=True)
        t2.start()
        self.assertTrue(peer_locked2.wait(timeout=5.0))

        def signal_and_release2(*args: Any, **kwargs: Any) -> Any:
            out = real_req(*args, **kwargs)
            release_peer2.set()
            t2.join(timeout=5.0)
            return out

        try:
            with mock.patch.object(
                bqaa_agy, "_request_load_job_flushes", side_effect=signal_and_release2
            ):
                rc_imp, out_imp, err_imp = self._run_cli(
                    env, ws, cfg_path, "import", str(transcript), "--flush", "--json"
                )
        finally:
            release_peer2.set()
            t2.join(timeout=5.0)
        payload_imp = json.loads(out_imp)
        self.assertEqual(rc_imp, 1, out_imp + err_imp)
        self.assertFalse(payload_imp["ok"], payload_imp)
        self.assertEqual(payload_imp["drain"]["rows_dead_lettered"], 1, payload_imp)
        self.assertEqual(
            payload_imp["drain"]["last_error"], "import_peer_400", payload_imp
        )

        # 3. `flush --wait` (drain_destination with wait_for_lock=True) AND `_deadline_spent_result`
        #    (drain_destinations_with_wait) both merge cumulative failure across intervening "locked".
        dest_a = base / "dest_locked_a"
        dest_b = base / "dest_locked_b"
        for d in (dest_a, dest_b):
            d.mkdir(parents=True, mode=0o700)
        pre_a = drainer._read_status_snapshot(dest_a)
        pre_b = drainer._read_status_snapshot(dest_b)
        with drainer.acquire_dest_lock(dest_b) as lease_b:
            bstats = drainer._new_drain_stats(dest_b, load_job=True)
            bstats["rows_dead_lettered"] = 2
            bstats["files_dead_lettered"] = 1
            bstats["outcome"] = "rejected"
            bstats["last_error"] = "dest_b_peer_400"
            drainer._persist_drain_status(
                dest_b, bstats, dest_lock_release=lease_b.release, lease_id=lease_b.holder_lease_id
            )
        write_locked_record(dest_b, lock_err="drainer_lock_held")

        # 3a. Direct drain_destination(wait_for_lock=True) sees Peer 1's rejected + dest_b_peer_400.
        res_wait = drainer.drain_destination(
            dest_b,
            self._drain_cfg("load_job"),
            once=True,
            wait_for_lock=True,
            deadline_s=5.0,
            pre_status=pre_b,
            client=self.client,
        )
        self.assertEqual(res_wait["outcome"], "rejected", res_wait)
        self.assertEqual(res_wait["rows_dead_lettered"], 2, res_wait)
        self.assertEqual(res_wait["last_error"], "dest_b_peer_400", res_wait)

        # 3b. _deadline_spent_result (budget spent on dest_a before visiting dest_c) also merges it
        #     across an intervening outcome="locked" record.
        dest_c = base / "dest_locked_c"
        dest_c.mkdir(parents=True, mode=0o700)
        pre_c = drainer._read_status_snapshot(dest_c)
        with drainer.acquire_dest_lock(dest_c) as lease_c:
            cstats = drainer._new_drain_stats(dest_c, load_job=True)
            cstats["rows_dead_lettered"] = 2
            cstats["files_dead_lettered"] = 1
            cstats["outcome"] = "rejected"
            cstats["last_error"] = "dest_c_peer_400"
            drainer._persist_drain_status(
                dest_c, cstats, dest_lock_release=lease_c.release, lease_id=lease_c.holder_lease_id
            )
        write_locked_record(dest_c, lock_err="drainer_lock_held")
        with drainer.acquire_dest_lock(dest_a) as hold_a:
            self.assertTrue(hold_a)
            results = drainer.drain_destinations_with_wait(
                [dest_a, dest_c],
                self._drain_cfg("load_job"),
                timeout_s=0.05,
                client=self.client,
                pre_status_by_dest={dest_a: pre_a, dest_c: pre_c},
            )
        self.assertEqual(results[0]["outcome"], "locked", results[0])
        self.assertEqual(results[1]["outcome"], "rejected", results[1])
        self.assertEqual(results[1]["rows_dead_lettered"], 2, results[1])
        self.assertEqual(results[1]["last_error"], "dest_c_peer_400", results[1])

        # 3c. Peer 3 losing the lock to our own holder_lease_id right after we acquire .drainer.lock
        #     still carries Peer 1's cumulative failure and must not be filtered as "self".
        dest_d = base / "dest_locked_d"
        dest_d.mkdir(parents=True, mode=0o700)
        pre_d = drainer._read_status_snapshot(dest_d)
        with drainer.acquire_dest_lock(dest_d) as lease_d:
            dstats = drainer._new_drain_stats(dest_d, load_job=True)
            dstats["rows_dead_lettered"] = 2
            dstats["files_dead_lettered"] = 1
            dstats["outcome"] = "rejected"
            dstats["last_error"] = "dest_d_peer_400"
            drainer._persist_drain_status(
                dest_d, dstats, dest_lock_release=lease_d.release, lease_id=lease_d.holder_lease_id
            )
        real_read_status = spool.read_drain_status
        injected_self_lease_locked = [False]

        def read_after_peer3_writes_our_lease(target: Path, *args: Any, **kwargs: Any) -> Any:
            if target == dest_d and not injected_self_lease_locked[0]:
                cur_lease = drainer._read_lock_lease_id(dest_d)
                if cur_lease:
                    injected_self_lease_locked[0] = True
                    write_locked_record(dest_d, lock_err="drainer_lock_held", lease_id=cur_lease)
            return real_read_status(target, *args, **kwargs)

        with mock.patch.object(
            spool, "read_drain_status", side_effect=read_after_peer3_writes_our_lease
        ):
            res_same_lease = drainer.drain_destination(
                dest_d,
                self._drain_cfg("load_job"),
                once=True,
                wait_for_lock=True,
                deadline_s=5.0,
                pre_status=pre_d,
                client=self.client,
            )
        self.assertTrue(injected_self_lease_locked[0])
        self.assertEqual(res_same_lease["outcome"], "rejected", res_same_lease)
        self.assertEqual(res_same_lease["rows_dead_lettered"], 2, res_same_lease)
        self.assertEqual(res_same_lease["last_error"], "dest_d_peer_400", res_same_lease)

    def test_recover_drainer_claims_unlinks_hardlinked_long_filename_claim(self) -> None:
        self._fresh()
        self.sent.clear()
        long_name = ("x" * 200) + ".json"
        self.assertGreater(len(long_name.encode("utf-8")), 180)
        long_path = self._envelope(long_name, exporter_tests._rows("long-hl", 1))
        self.server.faults["upload"].append(exporter_tests._NO_JOBS)

        # Simulate a crash/error right between _link_nofollow(claim, long_path) and os.unlink(claim).
        real_unlink = os.unlink
        blocked_once = [False]

        def fail_long_claim_unlink(path: Any, *args: Any, **kwargs: Any) -> None:
            name = os.path.basename(os.fspath(path))
            if name.startswith(drainer._RETRY_CLAIM_PREFIX) and not blocked_once[0]:
                blocked_once[0] = True
                raise PermissionError(errno.EACCES, "simulated crash before claim unlink")
            return real_unlink(path, *args, **kwargs)

        with (
            mock.patch.object(
                self.client,
                "insert_rows",
                return_value=bigquery_rest.InsertOutcome(kind="retry", message="transient_503"),
            ),
            mock.patch.object(drainer.os, "unlink", side_effect=fail_long_claim_unlink),
        ):
            res1 = self._drain(self._drain_cfg("load_job"), once=True)
        self.assertEqual(res1["files_retried"], 1, res1)
        self.assertTrue(blocked_once[0])
        claims_before = [
            p for p in self.dest.iterdir() if p.name.startswith(drainer._RETRY_CLAIM_PREFIX)
        ]
        self.assertEqual(len(claims_before), 1, [p.name for p in self.dest.iterdir()])
        self.assertIn("-long-", claims_before[0].name)

        # Recovery must unlink the duplicate hardlinked claim rather than publishing a second
        # long-<16hex>.json file alongside the >180-byte pending file.
        recovered = drainer._recover_drainer_claims(self.dest)
        self.assertEqual(recovered, 1)
        self.assertFalse(drainer._has_drainer_claims(self.dest))
        self.assertEqual([p.name for p in spool.list_pending_files(self.dest)], [long_name])

        # Subsequent drain sends the row exactly once (not twice).
        res2 = self._drain(self._drain_cfg("insert_all"), once=True, ignore_backoff=True)
        self.assertEqual(res2["rows_sent"], 1, res2)
        self.assertEqual(self.sent, ["long-hl-0"])

        # Security guard: a symlink at evil.json pointing to an unlinked claim must NOT cause
        # _recover_drainer_claims to unlink the claim as a hardlink duplicate.
        claim_only = self.dest / drainer._bounded_claim_name(
            drainer._RETRY_CLAIM_PREFIX, "standalone.json"
        )
        _write_private(
            claim_only,
            json.dumps(
                {
                    "version": spool.SPOOL_VERSION,
                    "created_at": time.time(),
                    "attempts": 0,
                    "next_attempt_at": 0.0,
                    "destination": dict(exporter_tests._DESTINATION),
                    "rows": exporter_tests._rows("sym-safe", 1),
                }
            ),
        )
        evil_link = self.dest / "evil.json"
        _symlink_or_skip(self, claim_only, evil_link)
        self.assertEqual(drainer._recover_drainer_claims(self.dest), 1)
        self.assertTrue((self.dest / "standalone.json").exists())
        evil_link.unlink()

    def test_flush_all_respects_workspace_destination_override_rule_transport_and_detects_conflicts(
        self,
    ) -> None:
        if drainer.fcntl is None:
            self.skipTest("needs fcntl.flock for load_job transport")
        base = Path(os.path.realpath(self.root)) / "override_routing"
        parent = base / "parent"
        ws = parent / "team_ws"
        ws2 = parent / "other_ws"
        for sub in (
            base / "home",
            base / "tmp",
            base / "spool",
            base / "transcripts",
            ws,
            ws2,
        ):
            sub.mkdir(parents=True)
        spool_root = base / "spool"
        if os.name == "posix":
            os.chmod(spool_root, 0o700)
        cfg_path = base / "bqaa.json"
        api_base = self.server.origin + "/bigquery/v2"
        env = {
            **self._cli_env(base, cfg_path, spool_root),
            "BQAA_ACCESS_TOKEN": _TOKEN,
        }
        # Workspace only overrides `table`; transport and load_job_project come from the project rule.
        _write_private(ws / ".bqaa.json", json.dumps({"table": "team_custom_events"}))

        def write_transcript(name: str, session_id: str) -> Path:
            path = base / "transcripts" / name
            _write_private(
                path,
                json.dumps(
                    {
                        "type": "user",
                        "sessionId": session_id,
                        "timestamp": "2026-01-01T00:00:00Z",
                        "message": {"role": "user", "content": f"hello {session_id}"},
                    }
                )
                + "\n",
            )
            return path

        def upload_job_projects(since_idx: int) -> list[str]:
            out: list[str] = []
            with self.server.lock:
                for rec in self.server.requests[since_idx:]:
                    if rec["route"] == "upload":
                        # /upload/bigquery/v2/projects/<job_project>/jobs
                        out.append(rec["path"].split("/projects/", 1)[1].split("/", 1)[0])
            return out

        # 1. Single project rule allows workspace destination override with job project `jobs-team`,
        #    while defaults uses `jobs-central`. Flushing the same queue from inside `ws` and from
        #    outside (`parent`) must BOTH submit load jobs to `jobs-team`.
        doc_team = {
            "version": 1,
            "defaults": {
                "enabled": True,
                "gcp_project": exporter_tests._PROJECT,
                "dataset": exporter_tests._DATASET,
                "table": exporter_tests._TABLE,
                "location": "EU",
                "http_endpoint": api_base,
                "transport": "load_job",
                "load_job_interval_s": 3600,
                "load_job_project": "jobs-central",
            },
            "projects": {
                str(ws): {
                    "enabled": True,
                    "allow_workspace_destination_override": True,
                    "transport": "load_job",
                    "load_job_interval_s": 3600,
                    "load_job_project": "jobs-team",
                },
            },
        }
        _write_private(cfg_path, json.dumps(doc_team))
        self.server.reply_done = True
        self.server.running_gets = 0
        self.server.next_job_errors = []

        t1 = write_transcript("s1.jsonl", "sess-override-1")
        t2 = write_transcript("s2.jsonl", "sess-override-2")

        rc_i1, out_i1, err_i1 = self._run_cli(env, ws, cfg_path, "import", str(t1), "--json")
        self.assertEqual(rc_i1, 0, out_i1 + err_i1)
        idx_before_inside = len(self.server.requests)
        rc_in, out_in, err_in = self._run_cli(env, ws, cfg_path, "flush", "--all", "--json")
        self.assertEqual(rc_in, 0, out_in + err_in)
        self.assertTrue(json.loads(out_in)["ok"], out_in)
        self.assertEqual(upload_job_projects(idx_before_inside), ["jobs-team"])

        rc_i2, out_i2, err_i2 = self._run_cli(env, ws, cfg_path, "import", str(t2), "--json")
        self.assertEqual(rc_i2, 0, out_i2 + err_i2)
        idx_before_outside = len(self.server.requests)
        rc_out, out_out, err_out = self._run_cli(
            env, parent, cfg_path, "flush", "--all", "--json"
        )
        self.assertEqual(rc_out, 0, out_out + err_out)
        self.assertTrue(json.loads(out_out)["ok"], out_out)
        self.assertEqual(upload_job_projects(idx_before_outside), ["jobs-team"])

        # 2. With the project rule set to `insert_all` (while defaults is `load_job`), flushing
        #    from the parent directory must use `insert_all` and submit NO load job.
        doc_insert_all = json.loads(json.dumps(doc_team))
        doc_insert_all["projects"][str(ws)]["transport"] = "insert_all"
        _write_private(cfg_path, json.dumps(doc_insert_all))
        t3 = write_transcript("s3.jsonl", "sess-override-3")
        rc_i3, out_i3, err_i3 = self._run_cli(env, ws, cfg_path, "import", str(t3), "--json")
        self.assertEqual(rc_i3, 0, out_i3 + err_i3)
        insert_all_sent: list[str] = []

        def fake_insert_rows(
            _self: Any,
            project: str,
            dataset: str,
            table: str,
            rows: list[dict[str, Any]],
            **kwargs: Any,
        ) -> Any:
            insert_all_sent.extend(r["event_id"] for r in rows)
            return bigquery_rest.InsertOutcome(kind="ok")

        idx_before_ia = len(self.server.requests)
        with mock.patch.object(bigquery_rest.BigQueryRestClient, "insert_rows", fake_insert_rows):
            rc_ia, out_ia, err_ia = self._run_cli(
                env, parent, cfg_path, "flush", "--all", "--json"
            )
        self.assertEqual(rc_ia, 0, out_ia + err_ia)
        self.assertTrue(json.loads(out_ia)["ok"], out_ia)
        self.assertEqual(upload_job_projects(idx_before_ia), [])
        self.assertEqual(len(insert_all_sent), 1, insert_all_sent)

        # 3. Multiple applicable override rules that DISAGREE on transport or load_job_project
        #    must report an error and leave rows queued when flushing from outside, while flushing
        #    from inside the workspace still matches its exact queue and succeeds.
        for label, ws2_override in (
            (
                "different_job_project",
                {
                    "enabled": True,
                    "allow_workspace_destination_override": True,
                    "transport": "load_job",
                    "load_job_interval_s": 3600,
                    "load_job_project": "jobs-other",
                },
            ),
            (
                "different_transport",
                {
                    "enabled": True,
                    "allow_workspace_destination_override": True,
                    "transport": "insert_all",
                },
            ),
        ):
            with self.subTest(conflict=label):
                doc_conflict = json.loads(json.dumps(doc_team))
                doc_conflict["projects"][str(ws2)] = ws2_override
                _write_private(cfg_path, json.dumps(doc_conflict))
                t_c = write_transcript(f"conflict-{label}.jsonl", f"sess-conflict-{label}")
                rc_ic, out_ic, err_ic = self._run_cli(
                    env, ws, cfg_path, "import", str(t_c), "--json"
                )
                self.assertEqual(rc_ic, 0, out_ic + err_ic)
                idx_before_conflict = len(self.server.requests)
                rc_cf, out_cf, err_cf = self._run_cli(
                    env, parent, cfg_path, "flush", "--all", "--json"
                )
                payload_cf = json.loads(out_cf)
                self.assertEqual(rc_cf, 1, out_cf + err_cf)
                self.assertFalse(payload_cf["ok"], payload_cf)
                self.assertEqual(upload_job_projects(idx_before_conflict), [])
                errored = [
                    d for d in payload_cf["destinations"] if d.get("outcome") == "error"
                ]
                self.assertEqual(len(errored), 1, payload_cf)
                self.assertEqual(
                    errored[0]["last_error"],
                    drainer.TRANSPORT_CONFLICT_ANY_TABLE,
                    payload_cf,
                )
                self.assertGreaterEqual(errored[0]["pending_remaining"], 1, payload_cf)

                # Text output explains the held queue cleanly.
                rc_txt, out_txt, err_txt = self._run_cli(env, parent, cfg_path, "flush", "--all")
                self.assertEqual(rc_txt, 1, out_txt + err_txt)
                self.assertIn("Left queued: 1", out_txt)

                # Flushing from inside `ws` matches the exact destination and succeeds on `jobs-team`.
                idx_before_ws = len(self.server.requests)
                rc_ws, out_ws, err_ws = self._run_cli(
                    env, ws, cfg_path, "flush", "--json"
                )
                self.assertEqual(rc_ws, 0, out_ws + err_ws)
                self.assertTrue(json.loads(out_ws)["ok"], out_ws)
                self.assertEqual(upload_job_projects(idx_before_ws), ["jobs-team"])

        # 4. Multiple applicable override rules that AGREE on transport settings succeed cleanly,
        #    and an exact table match takes precedence over an unrelated override-capable rule;
        #    dataset/gcp_project overrides also resolve to the single override-capable rule.
        doc_agree = json.loads(json.dumps(doc_team))
        doc_agree["projects"][str(ws2)] = {
            "enabled": True,
            "allow_workspace_destination_override": True,
            "transport": "load_job",
            "load_job_interval_s": 3600,
            "load_job_project": "jobs-team",
        }
        _write_private(cfg_path, json.dumps(doc_agree))
        with mock.patch.dict(os.environ, env, clear=True):
            parent_cfg = config.resolve_config(
                workspace_paths=[str(parent)], cwd=str(parent), env=env, config_path=str(cfg_path)
            )
        ds_proj_override_dest = spool.destination_dir(
            types.SimpleNamespace(
                spool_dir=str(spool_root),
                gcp_project="override-proj",
                dataset="override_ds",
                table="override_tbl",
            )
        )
        with mock.patch.dict(os.environ, env, clear=True):
            plan_agree = drainer.route_queues(
                parent_cfg,
                [ds_proj_override_dest],
                config_mod=config,
                config_path=cfg_path,
            )
        self.assertNotIsInstance(plan_agree[ds_proj_override_dest], str)
        self.assertEqual(plan_agree[ds_proj_override_dest].transport, "load_job")
        self.assertEqual(plan_agree[ds_proj_override_dest].load_job_project, "jobs-team")

        # Exact table match takes precedence over a disagreeing override rule.
        doc_exact = json.loads(json.dumps(doc_team))
        doc_exact["projects"][str(ws2)] = {
            "enabled": True,
            "gcp_project": exporter_tests._PROJECT,
            "dataset": exporter_tests._DATASET,
            "table": "exact_match_tbl",
            "transport": "load_job",
            "load_job_interval_s": 3600,
            "load_job_project": "jobs-exact",
        }
        _write_private(cfg_path, json.dumps(doc_exact))
        exact_dest = spool.destination_dir(
            types.SimpleNamespace(
                spool_dir=str(spool_root),
                gcp_project=exporter_tests._PROJECT,
                dataset=exporter_tests._DATASET,
                table="exact_match_tbl",
            )
        )
        with mock.patch.dict(os.environ, env, clear=True):
            plan_exact = drainer.route_queues(
                parent_cfg,
                [exact_dest, ds_proj_override_dest],
                config_mod=config,
                config_path=cfg_path,
            )
        self.assertNotIsInstance(plan_exact[exact_dest], str)
        self.assertEqual(plan_exact[exact_dest].load_job_project, "jobs-exact")
        self.assertNotIsInstance(plan_exact[ds_proj_override_dest], str)
        self.assertEqual(plan_exact[ds_proj_override_dest].load_job_project, "jobs-team")

    def test_drain_once_while_load_job_backing_off_after_429_reports_retry_not_idle(
        self,
    ) -> None:
        self._fresh()
        self.sent.clear()
        self._envelope("a.json", exporter_tests._rows("backoff-429", 1))
        self.server.faults["upload"].append(
            (
                "status",
                429,
                {
                    "error": {
                        "code": 429,
                        "message": "Rate limit exceeded",
                        "errors": [{"reason": "rateLimitExceeded"}],
                    }
                },
            )
        )
        # First --once drain seals the batch, hits HTTP 429, and schedules manifest backoff.
        res1 = self._drain(self._drain_cfg("load_job"), once=True, ignore_backoff=False)
        self.assertEqual(res1["outcome"], "retry", res1)
        self.assertIsNotNone(res1.get("load_job"), res1)
        self.assertTrue(drainer._has_scheduled_load_job_retry(self.dest, res1))

        # Second --once drain while still inside the 429 backoff window must report "retry"
        # (never "idle"), because the sealed load job is actively waiting to retry.
        res2 = self._drain(self._drain_cfg("load_job"), once=True, ignore_backoff=False)
        self.assertEqual(res2["outcome"], "retry", res2)
        self.assertIsNotNone(res2.get("load_job"), res2)
        status_after = spool.read_drain_status(self.dest)
        self.assertIsNotNone(status_after)
        assert status_after is not None
        self.assertEqual(status_after["outcome"], "retry", status_after)

    def test_restore_claimed_envelope_propagates_persistent_unlink_error_without_looping(
        self,
    ) -> None:
        self._fresh()
        self.sent.clear()
        claim = self.dest / drainer._bounded_claim_name(
            drainer._RETRY_CLAIM_PREFIX, "stuck.json"
        )
        _write_private(
            claim,
            json.dumps(
                {
                    "version": spool.SPOOL_VERSION,
                    "created_at": time.time(),
                    "attempts": 0,
                    "next_attempt_at": 0.0,
                    "destination": dict(exporter_tests._DESTINATION),
                    "rows": exporter_tests._rows("stuck", 1),
                }
            ),
        )
        real_unlink = os.unlink
        unlink_attempts = [0]

        def deny_claim_unlink(path: Any, *args: Any, **kwargs: Any) -> None:
            if os.path.basename(os.fspath(path)).startswith(drainer._RETRY_CLAIM_PREFIX):
                unlink_attempts[0] += 1
                raise PermissionError(errno.EACCES, "cannot unlink claim")
            return real_unlink(path, *args, **kwargs)

        # 1. Direct _restore_claimed_envelope raises PermissionError both on initial link
        #    and on same-inode retry (never silently swallows non-ENOENT OSError).
        with mock.patch.object(drainer.os, "unlink", side_effect=deny_claim_unlink):
            with self.assertRaises(PermissionError):
                drainer._restore_claimed_envelope(claim, self.dest / "stuck.json")
            # Target already exists with the same inode now; second call hits the same-inode path.
            self.assertTrue((self.dest / "stuck.json").exists())
            with self.assertRaises(PermissionError):
                drainer._restore_claimed_envelope(claim, self.dest / "stuck.json")
        self.assertEqual(unlink_attempts[0], 2)

        # 2. Full drain_destination(once=False) stops cleanly with outcome="error" and sends
        #    ZERO duplicate rows instead of looping indefinitely.
        with mock.patch.object(drainer.os, "unlink", side_effect=deny_claim_unlink):
            res = self._drain(
                self._drain_cfg("insert_all"), once=False, deadline_s=0.3, idle_exit_s=0.05
            )
        self.assertEqual(res["outcome"], "error", res)
        self.assertIn("queue_dir_unreadable:", str(res.get("last_error") or ""), res)
        self.assertEqual(self.sent, [])

    def test_multipass_idle_wakeup_does_not_double_count_cumulative_status(self) -> None:
        if drainer.fcntl is None:
            self.skipTest("needs fcntl.flock for idle-exit wake-up pass")
        self._fresh()
        self.sent.clear()
        self._envelope("bad.json", exporter_tests._rows("dl-mp", 2))
        enqueued_pass1 = [False]
        real_list = spool.list_pending_files

        def insert_rows_reject_then_ok(
            project: str, dataset: str, table: str, rows: list[dict[str, Any]], **kwargs: Any
        ) -> Any:
            if any(r["event_id"].startswith("dl-mp") for r in rows):
                return bigquery_rest.InsertOutcome(
                    kind="rejected", message="bad_row_400"
                )
            self.sent.extend(r["event_id"] for r in rows)
            return bigquery_rest.InsertOutcome(kind="ok")

        real_persist = drainer._persist_drain_status

        def enqueue_after_pass0_persist(dest_dir: Path, *args: Any, **kwargs: Any) -> bool:
            ok = real_persist(dest_dir, *args, **kwargs)
            if not enqueued_pass1[0]:
                enqueued_pass1[0] = True
                # Producer enqueues a healthy envelope right after Pass 0 unlocks, triggering pass_num=1.
                self._envelope("good.json", exporter_tests._rows("ok-mp", 1))
            return ok

        with (
            mock.patch.object(self.client, "insert_rows", side_effect=insert_rows_reject_then_ok),
            mock.patch.object(drainer, "_persist_drain_status", side_effect=enqueue_after_pass0_persist),
        ):
            res = self._drain(
                self._drain_cfg("insert_all"), once=False, deadline_s=5.0, idle_exit_s=0.05
            )
        self.assertTrue(enqueued_pass1[0])
        self.assertEqual(self.sent, ["ok-mp-0"])
        self.assertEqual(res["rows_dead_lettered"], 2, res)
        self.assertEqual(res["rows_sent"], 1, res)
        status = spool.read_drain_status(self.dest)
        self.assertIsNotNone(status)
        assert status is not None
        cum = status["cumulative"]
        # Pass 0 dead-lettered 2 rows (1 file), Pass 1 sent 1 row (1 file) ->
        # cumulative must NOT double-count Pass 0's counts (4 dead-lettered / 3 drained).
        self.assertEqual(cum["rows_dead_lettered"], 2, status)
        self.assertEqual(cum["files_dead_lettered"], 1, status)
        self.assertEqual(cum["rows_sent"], 1, status)
        self.assertEqual(cum["files_drained"], 2, status)

    def test_persist_drain_status_records_own_error_even_when_waited_peer_errored(
        self,
    ) -> None:
        if drainer.fcntl is None:
            self.skipTest("needs fcntl.flock")
        self._fresh()
        pre_snap = drainer._read_status_snapshot(self.dest)
        # Peer 1 records an error outcome (error_outcomes -> 1).
        with drainer.acquire_dest_lock(self.dest) as lease1:
            pstats = drainer._new_drain_stats(self.dest, load_job=False)
            pstats["outcome"] = "error"
            pstats["last_error"] = "peer_queue_error"
            drainer._persist_drain_status(
                self.dest, pstats, dest_lock_release=lease1.release, lease_id=lease1.holder_lease_id
            )
        status1 = spool.read_drain_status(self.dest)
        self.assertIsNotNone(status1)
        assert status1 is not None
        self.assertEqual(status1["cumulative"]["error_outcomes"], 1, status1)

        # Peer 2 waits on Peer 1 AND encounters its own error in preflight.
        with mock.patch.object(
            drainer,
            "_scan_pending_for_dry_run",
            side_effect=spool.SpoolSecurityError("own_security_failure"),
        ):
            res2 = drainer.drain_destination(
                self.dest,
                self._drain_cfg("insert_all"),
                once=True,
                wait_for_lock=True,
                deadline_s=5.0,
                pre_status=pre_snap,
                client=self.client,
            )
        self.assertEqual(res2["outcome"], "error", res2)
        self.assertIn("own_security_failure", str(res2.get("last_error") or ""), res2)
        status2 = spool.read_drain_status(self.dest)
        self.assertIsNotNone(status2)
        assert status2 is not None
        self.assertEqual(status2["cumulative"]["error_outcomes"], 2, status2)
        self.assertIn("own_security_failure", str(status2["cumulative"].get("last_error") or ""), status2)

    def test_load_job_claim_security_prefixes_and_delegated_cleanup_queue_error(
        self,
    ) -> None:
        for msg in (
            "load_job_io_error: Spool directory /tmp/x is owned by another uid",
            "load_job_io_error: Directory /tmp/x is world-writable",
            "load_job_io_error: Expected directory at /tmp/x",
            "load_job_io_error: Refusing spool directory /tmp/x",
            "load_job_io_error: Refusing non-regular file: /tmp/x/a.json",
            "load_job_io_error: Refusing symlink file: /tmp/x/a.json",
            "load_job_io_error: File /tmp/x/a.json owned by another uid",
        ):
            with self.subTest(prefix=msg[:42]):
                self.assertTrue(drainer._is_claim_security_refusal_error(msg), msg)
                self.assertTrue(drainer._is_blocked_load_job_error(msg), msg)

        # Delegated cleanup pass returning a claim-security refusal must set outcome="error".
        self._fresh()
        self.sent.clear()
        env_path = self._envelope("d.json", exporter_tests._rows("del-sec", 1))
        call_num = [0]

        def fake_export_pass(
            batch_mod: Any,
            pending: Any,
            dest_dir: Path,
            cfg: Any,
            client: Any,
            stats: dict[str, Any],
            **kwargs: Any,
        ) -> Any:
            call_num[0] += 1
            if call_num[0] == 1:
                stats["load_job"] = {"state": "delegated", "job_id": "job-1"}
                return batch_exporter.BatchPass(
                    delegate=(env_path,),
                    held=frozenset(),
                    wake_at=None,
                    waiting=False,
                    did_work=False,
                )
            stats["load_job"] = None
            stats["last_error"] = "load_job_io_error: Refusing non-regular file: /tmp/evil"
            return batch_exporter.BatchPass(
                delegate=(),
                held=frozenset({"d.json"}),
                wake_at=time.monotonic() + 5.0,
                waiting=False,
                did_work=True,
            )

        with (
            mock.patch.object(drainer, "_export_pass", side_effect=fake_export_pass),
            mock.patch.object(
                batch_exporter,
                "screen_envelope_for_streaming",
                return_value=batch_exporter.StreamingSnapshot(
                    action="send",
                    path=env_path,
                    envelope=spool.read_envelope(env_path),
                    raw=env_path.read_bytes(),
                ),
            ),
        ):
            res = self._drain(self._drain_cfg("load_job"), once=True)
        self.assertEqual(call_num[0], 2)
        self.assertEqual(res["outcome"], "error", res)
        self.assertIn("Refusing non-regular file:", str(res.get("last_error") or ""), res)

    def test_persist_drain_status_preserves_monotonic_seq_and_cumulative_on_read_error(
        self,
    ) -> None:
        self._fresh()
        seed = {
            "last_run_at": time.time(),
            "status_seq": 5,
            "outcome": "ok",
            "rows_sent": 10,
            "rows_dead_lettered": 0,
            "files_drained": 2,
            "files_retried": 0,
            "files_dead_lettered": 0,
            "pending_remaining": 0,
            "last_error": None,
            "cumulative": {
                "rows_sent": 10,
                "files_drained": 2,
                "rows_dead_lettered": 0,
                "files_dead_lettered": 0,
                "rows_uncertain": 0,
                "files_uncertain": 0,
                "rows_already_handled": 0,
                "files_already_handled": 0,
                "rows_already_loaded": 0,
                "error_outcomes": 0,
            },
        }
        spool.write_drain_status(self.dest, seed)
        new_stats = drainer._new_drain_stats(self.dest, load_job=False)
        new_stats["outcome"] = "ok"
        new_stats["rows_sent"] = 1
        new_stats["files_drained"] = 1

        with mock.patch.object(
            spool,
            "read_drain_status",
            side_effect=PermissionError(errno.EACCES, "persistent read error"),
        ):
            wrote = drainer._persist_drain_status(self.dest, new_stats)
        self.assertFalse(wrote)
        after = spool.read_drain_status(self.dest)
        self.assertIsNotNone(after)
        assert after is not None
        self.assertEqual(after["status_seq"], 5, after)
        self.assertEqual(after["cumulative"]["rows_sent"], 10, after)

        # One-shot transient OSError retries once and advances seq/cumulative monotonically.
        real_read = spool.read_drain_status
        transient_seen = [False]

        def fail_once_then_read(dest_dir: Path, **kwargs: Any) -> Any:
            if not transient_seen[0]:
                transient_seen[0] = True
                raise OSError(errno.EIO, "transient read error")
            return real_read(dest_dir, **kwargs)

        with mock.patch.object(spool, "read_drain_status", side_effect=fail_once_then_read):
            wrote2 = drainer._persist_drain_status(self.dest, new_stats)
        self.assertTrue(transient_seen[0])
        self.assertTrue(wrote2)
        after2 = spool.read_drain_status(self.dest)
        self.assertIsNotNone(after2)
        assert after2 is not None
        self.assertEqual(after2["status_seq"], 6, after2)
        self.assertEqual(after2["cumulative"]["rows_sent"], 11, after2)

    def test_backfill_reports_peer_failure_occurring_after_replay_lock_release(self) -> None:
        if drainer.fcntl is None:
            self.skipTest("needs fcntl.flock")
        base = Path(os.path.realpath(self.root)) / "backfill_peer_fail"
        for sub in ("home", "tmp", "spool", "ws"):
            (base / sub).mkdir(parents=True)
        ws = base / "ws"
        cfg_path = base / "bqaa.json"
        spool_root = base / "spool"
        if os.name == "posix":
            os.chmod(spool_root, 0o700)
        doc = {
            "version": 1,
            "defaults": {
                "enabled": True,
                "gcp_project": exporter_tests._PROJECT,
                "dataset": exporter_tests._DATASET,
                "table": exporter_tests._TABLE,
                "location": "EU",
                "transport": "load_job",
                "load_job_interval_s": 3600,
            },
            "projects": {},
        }
        _write_private(cfg_path, json.dumps(doc))
        env = self._cli_env(base, cfg_path, spool_root)
        with mock.patch.dict(os.environ, env, clear=True):
            cfg = config.resolve_config(
                workspace_paths=[str(ws)], cwd=str(ws), env=env, config_path=str(cfg_path)
            )
        dest = spool.destination_dir(cfg)
        dest.mkdir(parents=True, mode=0o700)
        dl_env = {
            "version": spool.SPOOL_VERSION,
            "created_at": time.time(),
            "attempts": 0,
            "next_attempt_at": 0.0,
            "gcp_project": exporter_tests._PROJECT,
            "dataset": exporter_tests._DATASET,
            "table": exporter_tests._TABLE,
            "location": "EU",
            "rows": exporter_tests._rows("bf-peer", 1),
        }
        spool.quarantine_rows(dest, dl_env, dl_env["rows"], "initial_400")

        # Intercept right before _drain_routed runs (after backfill released .drainer.lock) and
        # simulate a background drainer grabbing the lock and dead-lettering the replayed file.
        real_drain_routed = bqaa_agy._drain_routed

        def peer_dead_letters_before_backfill_drain(
            c: Any, cp: Path, d: Path, **kwargs: Any
        ) -> dict[str, Any]:
            with drainer.acquire_dest_lock(d) as lease:
                self.assertTrue(lease)
                for p in spool.list_pending_files(d):
                    p.unlink()
                pstats = drainer._new_drain_stats(d, load_job=True)
                pstats["rows_dead_lettered"] = 1
                pstats["files_dead_lettered"] = 1
                pstats["outcome"] = "rejected"
                pstats["last_error"] = "peer_redeadletter_400"
                drainer._persist_drain_status(
                    d, pstats, dest_lock_release=lease.release, lease_id=lease.holder_lease_id
                )
            return real_drain_routed(c, cp, d, **kwargs)

        with mock.patch.object(
            bqaa_agy, "_drain_routed", side_effect=peer_dead_letters_before_backfill_drain
        ):
            rc, out, err = self._run_cli(env, ws, cfg_path, "backfill", "--json")
        payload = json.loads(out)
        self.assertEqual(rc, 1, out + err)
        self.assertFalse(payload["ok"], payload)
        self.assertEqual(payload["drain"]["rows_dead_lettered"], 1, payload)
        self.assertEqual(payload["drain"]["last_error"], "peer_redeadletter_400", payload)

    def test_merge_peer_status_cumulative_does_not_cascade_stale_error_or_partial(
        self,
    ) -> None:
        if drainer.fcntl is None:
            self.skipTest("needs fcntl.flock")

        # (a) 3-peer overlapping waiter cascade: Peer A records an own error (seq=1),
        #     Peer B (started before A) merges seq=1 and persists seq=2 with outcome="error"
        #     and own_error=False (error_outcomes stays 1), then Peer C (started after A,
        #     pre_status=seq1) drains an empty queue. Peer C must NOT fail or inherit "E1".
        with self.subTest("overlapping_waiter_error_cascade"):
            self._fresh()
            with drainer.acquire_dest_lock(self.dest) as lease_a:
                stats_a = drainer._new_drain_stats(self.dest, load_job=False)
                stats_a["outcome"] = "error"
                stats_a["last_error"] = "E1"
                drainer._persist_drain_status(
                    self.dest,
                    stats_a,
                    dest_lock_release=lease_a.release,
                    lease_id=lease_a.holder_lease_id,
                    own_error=True,
                )
            seq1 = drainer._read_status_snapshot(self.dest)
            self.assertIsNotNone(seq1)
            assert seq1 is not None
            self.assertEqual(seq1["status_seq"], 1, seq1)
            self.assertEqual(seq1["cumulative"]["error_outcomes"], 1, seq1)

            # Peer B started before A (pre_status={}), merges seq=1, has no own error -> seq=2.
            res_b = self._drain(
                self._drain_cfg("insert_all"), once=True, pre_status={}
            )
            self.assertEqual(res_b["outcome"], "error", res_b)
            self.assertEqual(res_b["last_error"], "E1", res_b)
            seq2 = drainer._read_status_snapshot(self.dest)
            self.assertIsNotNone(seq2)
            assert seq2 is not None
            self.assertEqual(seq2["status_seq"], 2, seq2)
            self.assertEqual(seq2["outcome"], "error", seq2)
            self.assertEqual(seq2["cumulative"]["error_outcomes"], 1, seq2)

            # Peer C started after A (pre_status=seq1): error_delta is 1-1=0 -> must stay idle.
            res_c = self._drain(
                self._drain_cfg("insert_all"), once=True, pre_status=seq1
            )
            self.assertEqual(res_c["outcome"], "idle", res_c)
            self.assertIsNone(res_c["last_error"], res_c)
            seq3 = drainer._read_status_snapshot(self.dest)
            self.assertIsNotNone(seq3)
            assert seq3 is not None
            self.assertEqual(seq3["cumulative"]["error_outcomes"], 1, seq3)

        # (b) Multi-pass partial leak: Pass 0 dead-letters (seq=1), Pass 1 drains a clean row
        #     (seq=2 with outcome="partial" and stale last_error="bad_row_pass0"). A waiter
        #     whose baseline is seq=1 sees peer_dead=0, peer_sent=1, and must NOT attach
        #     the stale Pass 0 last_error.
        with self.subTest("multipass_partial_stale_last_error"):
            self._fresh()
            with drainer.acquire_dest_lock(self.dest) as lease0:
                p0 = drainer._new_drain_stats(self.dest, load_job=False)
                p0["outcome"] = "rejected"
                p0["rows_dead_lettered"] = 1
                p0["files_dead_lettered"] = 1
                p0["files_drained"] = 1
                p0["last_error"] = "bad_row_pass0"
                drainer._persist_drain_status(
                    self.dest,
                    p0,
                    dest_lock_release=lease0.release,
                    lease_id=lease0.holder_lease_id,
                    own_error=False,
                )
            seq1 = drainer._read_status_snapshot(self.dest)
            self.assertIsNotNone(seq1)
            assert seq1 is not None
            self.assertEqual(seq1["status_seq"], 1, seq1)
            self.assertEqual(seq1["cumulative"]["rows_dead_lettered"], 1, seq1)

            persisted_p0 = {
                "rows_dead_lettered": 1,
                "files_dead_lettered": 1,
                "files_drained": 1,
            }
            with drainer.acquire_dest_lock(self.dest) as lease1:
                p1 = drainer._new_drain_stats(self.dest, load_job=False)
                p1["outcome"] = "partial"
                p1["rows_sent"] = 1
                p1["rows_dead_lettered"] = 1
                p1["files_dead_lettered"] = 1
                p1["files_drained"] = 2
                p1["last_error"] = "bad_row_pass0"
                drainer._persist_drain_status(
                    self.dest,
                    p1,
                    dest_lock_release=lease1.release,
                    lease_id=lease1.holder_lease_id,
                    own_error=False,
                    already_persisted_counts=persisted_p0,
                )
            seq2 = drainer._read_status_snapshot(self.dest)
            self.assertIsNotNone(seq2)
            assert seq2 is not None
            self.assertEqual(seq2["status_seq"], 2, seq2)
            self.assertEqual(seq2["outcome"], "partial", seq2)
            self.assertEqual(seq2["cumulative"]["rows_sent"], 1, seq2)
            self.assertEqual(seq2["cumulative"]["rows_dead_lettered"], 1, seq2)

            res_w = self._drain(
                self._drain_cfg("insert_all"), once=True, pre_status=seq1
            )
            self.assertEqual(res_w["outcome"], "ok", res_w)
            self.assertEqual(res_w["rows_sent"], 1, res_w)
            self.assertEqual(res_w["rows_dead_lettered"], 0, res_w)
            self.assertIsNone(res_w["last_error"], res_w)

    def test_main_loop_oserror_backoff_exceeding_budget_reports_error_not_timeout(
        self,
    ) -> None:
        self._fresh()
        self.sent.clear()
        self._envelope("first.json", exporter_tests._rows("ml-ok", 1))
        injected_second = [False]
        recover_calls = [0]

        def insert_then_enqueue(
            project: str, dataset: str, table: str, rows: list[dict[str, Any]], **kwargs: Any
        ) -> Any:
            self.sent.extend(r["event_id"] for r in rows)
            if not injected_second[0]:
                injected_second[0] = True
                # Leave a second pending file so main-loop timeout would report "timeout".
                self._envelope("second.json", exporter_tests._rows("ml-pending", 1))
            return bigquery_rest.InsertOutcome(kind="ok")

        def fail_main_loop_recover(dest_dir: Path, **kwargs: Any) -> int:
            recover_calls[0] += 1
            raise PermissionError(errno.EACCES, "cannot unlink main-loop claim")

        with (
            mock.patch.object(self.client, "insert_rows", side_effect=insert_then_enqueue),
            mock.patch.object(drainer, "_recover_drainer_claims", side_effect=fail_main_loop_recover),
        ):
            res = self._drain(
                self._drain_cfg("insert_all"),
                once=False,
                deadline_s=0.3,
                idle_exit_s=0.05,
            )
        self.assertTrue(injected_second[0])
        self.assertEqual(recover_calls[0], 1)
        self.assertEqual(res["outcome"], "error", res)
        self.assertIn("queue_dir_unreadable:", str(res.get("last_error") or ""), res)
        status = spool.read_drain_status(self.dest)
        self.assertIsNotNone(status)
        assert status is not None
        self.assertEqual(status["cumulative"]["error_outcomes"], 1, status)

    def test_rewrite_screened_envelope_post_claim_shed_propagates_unlink_error(
        self,
    ) -> None:
        self._fresh()
        rows = exporter_tests._rows("shed-unlink", 1)
        env_path = self._envelope("e.json", rows)
        expected_id = drainer._envelope_identity(env_path)
        expected_raw = env_path.read_bytes()
        updated = dict(spool.read_envelope(env_path))
        updated["attempts"] = 1
        updated["next_attempt_at"] = time.time() + 30.0
        updated["last_error"] = "HTTP 503"

        real_link = drainer._link_nofollow
        real_unlink = drainer.os.unlink

        def race_concurrent_file(src: Path, dst: Path) -> None:
            # Another writer puts a different-inode file covering all rows at dst
            # right before _link_nofollow runs, hitting the post-claim shed branch.
            if dst == env_path and not dst.exists():
                dst.write_bytes(expected_raw)
            return real_link(src, dst)

        unlink_blocked = [0]

        def deny_claim_unlink(path: Any, *args: Any, **kwargs: Any) -> None:
            if os.path.basename(os.fspath(path)).startswith(drainer._RETRY_CLAIM_PREFIX):
                unlink_blocked[0] += 1
                raise PermissionError(errno.EACCES, "cannot unlink shed claim")
            return real_unlink(path, *args, **kwargs)

        with (
            mock.patch.object(drainer, "_link_nofollow", side_effect=race_concurrent_file),
            mock.patch.object(drainer.os, "unlink", side_effect=deny_claim_unlink),
        ):
            with self.assertRaises(PermissionError):
                drainer._rewrite_screened_envelope(
                    self.dest,
                    env_path,
                    updated,
                    expected_identity=expected_id,
                    expected_raw=expected_raw,
                )
        self.assertEqual(unlink_blocked[0], 1)

        # FileNotFoundError on claim unlink in the same branch still returns False cleanly.
        self._fresh()
        env_path2 = self._envelope("e2.json", rows)
        expected_id2 = drainer._envelope_identity(env_path2)
        expected_raw2 = env_path2.read_bytes()
        enoent_seen = [0]

        def race_concurrent_file2(src: Path, dst: Path) -> None:
            if dst == env_path2 and not dst.exists():
                dst.write_bytes(expected_raw2)
            return real_link(src, dst)

        def missing_claim_unlink(path: Any, *args: Any, **kwargs: Any) -> None:
            if os.path.basename(os.fspath(path)).startswith(drainer._RETRY_CLAIM_PREFIX):
                enoent_seen[0] += 1
                real_unlink(path, *args, **kwargs)
                raise FileNotFoundError(errno.ENOENT, "already unlinked")
            return real_unlink(path, *args, **kwargs)

        with (
            mock.patch.object(drainer, "_link_nofollow", side_effect=race_concurrent_file2),
            mock.patch.object(drainer.os, "unlink", side_effect=missing_claim_unlink),
        ):
            rewrote = drainer._rewrite_screened_envelope(
                self.dest,
                env_path2,
                updated,
                expected_identity=expected_id2,
                expected_raw=expected_raw2,
            )
        self.assertFalse(rewrote)
        self.assertEqual(enoent_seen[0], 1)

    def test_fresh_restored_name_preserves_spooled_ordering_and_non_spooled_fallback(self) -> None:
        """Restored spooled filenames keep numeric order, replace .r-* tags, and bound length."""
        stamp = "01800000000000000000-123-"
        parent = f"{stamp}ffffffff.json"
        child = f"{stamp}ffffffff.s-0001-0123456789abcdef.json"
        next_child = f"{stamp}ffffffff.s-0002-0000000000000000.json"
        later = "01800000000000000001-123-00000000.json"

        with mock.patch.object(drainer.secrets, "token_hex", return_value="0000000000000001"):
            p_r1 = drainer._fresh_restored_name(parent)
            c_r1 = drainer._fresh_restored_name(child)
        with mock.patch.object(drainer.secrets, "token_hex", return_value="ffffffffffffffff"):
            p_r2 = drainer._fresh_restored_name(p_r1)
            c_r2 = drainer._fresh_restored_name(c_r1)

        self.assertEqual(p_r1, f"{parent[:-5]}.r-0000000000000001.json")
        self.assertEqual(p_r2, f"{parent[:-5]}.r-ffffffffffffffff.json")
        self.assertEqual(c_r1, f"{child[:-5]}.r-0000000000000001.json")
        self.assertEqual(c_r2, f"{child[:-5]}.r-ffffffffffffffff.json")
        self.assertEqual(len(p_r2), len(p_r1))
        self.assertEqual(len(c_r2), len(c_r1))
        self.assertIsNotNone(batch_exporter._SPOOLED_NAME_RE.match(p_r1))
        self.assertIsNotNone(batch_exporter._SPOOLED_NAME_RE.match(c_r1))
        self.assertLess(parent, p_r1)
        self.assertLess(p_r1, p_r2)
        self.assertLess(p_r2, child)
        self.assertLess(child, c_r1)
        self.assertLess(c_r1, c_r2)
        self.assertLess(c_r2, next_child)
        self.assertLess(next_child, later)

        with mock.patch.object(drainer.secrets, "token_hex", return_value="abcd"):
            self.assertEqual(
                drainer._fresh_restored_name(parent, compact=1),
                f"{parent[:-5]}.r-abcd.json",
            )
            self.assertEqual(drainer._fresh_restored_name(parent, compact=2), "r-abcd.json")
            self.assertEqual(drainer._fresh_restored_name("keep-orig.json", compact=1), "r-abcd.json")

        non_spooled = drainer._fresh_restored_name("keep-orig.json")
        self.assertTrue(non_spooled.startswith("restored-"), non_spooled)
        self.assertTrue(non_spooled.endswith("-keep-orig.json"), non_spooled)
        overlong = drainer._fresh_restored_name("x" * 190 + ".json")
        self.assertTrue(overlong.startswith("restored-"), overlong)
        self.assertEqual(len(overlong), len("restored-") + 16 + len(".json"))

    def test_restore_spooled_retry_no_overwrite_preserves_order_across_conflict_paths(self) -> None:
        """All no-overwrite restore paths preserve numeric spooled stem without clobbering."""
        base_name = "17000000000000000001-123-00000001.json"
        later_name = "17000000000000000002-123-00000002.json"

        # 1. Direct _restore_claimed_envelope(claim, None) recovers spooled stem from claim name
        #    and leaves any existing file at orig_path untouched.
        with self.subTest(case="direct_none_orig_no_overwrite"):
            self._fresh()
            existing = self._envelope(base_name, exporter_tests._rows("existing", 1))
            claim = self.dest / drainer._bounded_claim_name(
                drainer._RETRY_CLAIM_PREFIX, base_name
            )
            spool.write_envelope_atomic(
                self.dest,
                {
                    "version": spool.SPOOL_VERSION,
                    "created_at": time.time(),
                    "attempts": 1,
                    "next_attempt_at": 0.0,
                    "destination": dict(exporter_tests._DESTINATION),
                    "rows": exporter_tests._rows("retry", 1),
                },
                filename=claim.name,
            )
            restored = drainer._restore_claimed_envelope(claim, None)
            self.assertTrue(restored.name.startswith(f"{base_name[:-5]}.r-"), restored.name)
            self.assertLess(base_name, restored.name)
            self.assertLess(restored.name, later_name)
            self.assertEqual(
                [r["event_id"] for r in spool.read_envelope(existing)["rows"]],
                ["existing-0"],
            )
            self.assertEqual(
                [r["event_id"] for r in spool.read_envelope(restored)["rows"]],
                ["retry-0"],
            )

        # 2. Post-claim concurrent_exists via FileExistsError and via POSIX EPERM + existing file
        #    both leave the concurrent file untouched and restore retry rows as <stem>.r-<hex>.json.
        for mode in ("eexist", "eperm_existing"):
            with self.subTest(case=f"post_claim_{mode}"):
                self._fresh()
                orig_rows = exporter_tests._rows(f"orig-{mode}", 2)
                env_path = self._envelope(base_name, orig_rows)
                expected_id = drainer._envelope_identity(env_path)
                expected_raw = env_path.read_bytes()
                conc_env = {
                    "version": spool.SPOOL_VERSION,
                    "created_at": time.time(),
                    "attempts": 0,
                    "next_attempt_at": 0.0,
                    "destination": dict(exporter_tests._DESTINATION),
                    "rows": exporter_tests._rows(f"conc-{mode}", 1),
                }
                updated = {
                    "version": spool.SPOOL_VERSION,
                    "created_at": time.time(),
                    "attempts": 1,
                    "next_attempt_at": 0.0,
                    "destination": dict(exporter_tests._DESTINATION),
                    "rows": [orig_rows[0]],
                }
                real_link = drainer._link_nofollow
                injected = [False]

                def race_link(src: Path, dst: Path) -> None:
                    if not injected[0] and dst == env_path:
                        injected[0] = True
                        spool.write_envelope_atomic(self.dest, conc_env, filename=base_name)
                    if mode == "eperm_existing":
                        raise PermissionError(errno.EPERM, "hard links unsupported")
                    return real_link(src, dst)

                with (
                    mock.patch.object(drainer.os, "name", "posix"),
                    mock.patch.object(drainer, "_link_nofollow", side_effect=race_link),
                ):
                    rewrote = drainer._rewrite_screened_envelope(
                        self.dest,
                        env_path,
                        updated,
                        expected_identity=expected_id,
                        expected_raw=expected_raw,
                    )
                self.assertFalse(rewrote)
                self.assertTrue(injected[0])
                pending = spool.list_pending_files(self.dest)
                self.assertEqual(len(pending), 2, [p.name for p in pending])
                self.assertEqual(pending[0].name, base_name)
                self.assertTrue(
                    pending[1].name.startswith(f"{base_name[:-5]}.r-"), pending[1].name
                )
                self.assertLess(pending[1].name, later_name)
                self.assertEqual(
                    [r["event_id"] for r in spool.read_envelope(pending[0])["rows"]],
                    [f"conc-{mode}-0"],
                )
                self.assertEqual(
                    [r["event_id"] for r in spool.read_envelope(pending[1])["rows"]],
                    [orig_rows[0]["event_id"]],
                )

        # 3. Pre-claim concurrent replacement and SpoolSecurityError on a spooled file both keep
        #    <stem>.r-<hex>.json ordering (including after crash recovery via _recover_drainer_claims).
        for mode in ("pre_claim", "security_error"):
            with self.subTest(case=mode):
                self._fresh()
                orig_rows = exporter_tests._rows(f"orig-{mode}", 2)
                env_path = self._envelope(base_name, orig_rows)
                expected_id = drainer._envelope_identity(env_path)
                expected_raw = env_path.read_bytes()
                conc_env = {
                    "version": spool.SPOOL_VERSION,
                    "created_at": time.time(),
                    "attempts": 0,
                    "next_attempt_at": 0.0,
                    "destination": dict(exporter_tests._DESTINATION),
                    "rows": exporter_tests._rows(f"conc-{mode}", 1),
                }
                updated = {
                    "version": spool.SPOOL_VERSION,
                    "created_at": time.time(),
                    "attempts": 1,
                    "next_attempt_at": 0.0,
                    "destination": dict(exporter_tests._DESTINATION),
                    "rows": [orig_rows[0]],
                }
                if mode == "pre_claim":
                    spool.write_envelope_atomic(self.dest, conc_env, filename=base_name)
                    rewrote = drainer._rewrite_screened_envelope(
                        self.dest,
                        env_path,
                        updated,
                        expected_identity=expected_id,
                        expected_raw=expected_raw,
                    )
                else:
                    with mock.patch.object(
                        drainer,
                        "_claim_pending_file",
                        side_effect=spool.SpoolSecurityError("simulated symlink"),
                    ):
                        rewrote = drainer._rewrite_screened_envelope(
                            self.dest,
                            env_path,
                            updated,
                            expected_identity=expected_id,
                            expected_raw=expected_raw,
                        )
                self.assertFalse(rewrote)
                pending = spool.list_pending_files(self.dest)
                self.assertEqual(len(pending), 2, [p.name for p in pending])
                self.assertEqual(pending[0].name, base_name)
                self.assertTrue(
                    pending[1].name.startswith(f"{base_name[:-5]}.r-"), pending[1].name
                )
                self.assertLess(pending[1].name, later_name)
                self.assertEqual(
                    [r["event_id"] for r in spool.read_envelope(pending[1])["rows"]],
                    [orig_rows[0]["event_id"]],
                )

        # 4. ENAMETOOLONG on os.rename escalates compact 0 -> 1 -> 2 without losing the claim.
        with self.subTest(case="enametoolong_compact_fallback"):
            self._fresh()
            claim = self.dest / drainer._bounded_claim_name(
                drainer._RETRY_CLAIM_PREFIX, base_name
            )
            spool.write_envelope_atomic(
                self.dest,
                {
                    "version": spool.SPOOL_VERSION,
                    "created_at": time.time(),
                    "attempts": 1,
                    "next_attempt_at": 0.0,
                    "destination": dict(exporter_tests._DESTINATION),
                    "rows": exporter_tests._rows("long", 1),
                },
                filename=claim.name,
            )
            real_rename = os.rename
            seen_names: list[str] = []

            def tight_path_rename(src: str, dst: str) -> None:
                name = os.path.basename(dst)
                seen_names.append(name)
                if len(name) > 20:
                    raise OSError(errno.ENAMETOOLONG, "simulated tight MAX_PATH")
                return real_rename(src, dst)

            with mock.patch.object(drainer.os, "rename", side_effect=tight_path_rename):
                restored = drainer._restore_claimed_envelope(claim, None)
            self.assertEqual(len(seen_names), 3, seen_names)
            self.assertTrue(seen_names[0].startswith(f"{base_name[:-5]}.r-"))
            self.assertTrue(seen_names[1].startswith(f"{base_name[:-5]}.r-"))
            self.assertLess(len(seen_names[1]), len(seen_names[0]))
            self.assertTrue(restored.name.startswith("r-"), restored.name)
            self.assertLessEqual(len(restored.name), 20)

    def test_posix_eperm_spooled_import_partial_retry_never_overtakes_later_import_and_allows_revert(
        self,
    ) -> None:
        """On POSIX without hard links, partial import retry keeps numeric order ahead of later imports.

        Import 1 ([A, other]) partially fails A and restores under <stem>.r-<hex>.json.
        Import 2 ([A, B]) arrives with a later numeric name: old A must never be sent after B,
        while a genuinely later Import 3 reverting to [A] still uploads.
        """
        self._fresh()
        self.sent.clear()
        self.server.reply_done = True

        row_a = exporter_tests._row("evt-a", content='{"rev":"A"}')
        row_other = exporter_tests._row("evt-other", content='{"rev":"other"}')
        row_b = exporter_tests._row("evt-a", content='{"rev":"B"}')

        import1_name = "17000000000000000001-123-00000001.json"
        import2_name = "17000000000000000002-123-00000002.json"
        import3_name = "17000000000000000003-123-00000003.json"

        self._envelope(import1_name, [row_a, row_other], transcript_import=True)

        delivered: list[tuple[str, str, str]] = []
        fail_first_a = [True]

        def _rev(row: Mapping[str, Any]) -> str:
            raw = row.get("content")
            parsed = json.loads(raw) if isinstance(raw, str) else raw
            return str(parsed["rev"])

        def insert_rows_partial_once(
            project: str,
            dataset: str,
            table: str,
            rows: list[dict[str, Any]],
            *,
            auto_create_table: bool = True,
            partition_expiration_days: Any = None,
        ) -> Any:
            if fail_first_a[0] and len(rows) == 2 and rows[0]["event_id"] == "evt-a":
                fail_first_a[0] = False
                delivered.append(("stream", rows[1]["event_id"], _rev(rows[1])))
                return bigquery_rest.InsertOutcome(
                    kind="partial",
                    message="transient backend error on A",
                    retry_rows={0},
                )
            for r in rows:
                delivered.append(("stream", r["event_id"], _rev(r)))
            return bigquery_rest.InsertOutcome(kind="ok")

        real_upload = self.server._upload

        def record_upload(parsed: dict[str, Any]) -> tuple[int, Any]:
            status, body = real_upload(parsed)
            if status == 200 and not self.server.next_job_errors:
                for r in parsed.get("rows", ()):
                    delivered.append(("load", r["event_id"], _rev(r)))
            return status, body

        def eperm_link(*args: Any, **kwargs: Any) -> None:
            raise PermissionError(errno.EPERM, "Operation not permitted")

        with (
            mock.patch.object(drainer.os, "name", "posix"),
            mock.patch.object(batch_exporter.os, "name", "posix"),
            mock.patch.object(drainer, "_link_nofollow", side_effect=eperm_link),
            mock.patch.object(batch_exporter.os, "link", side_effect=eperm_link),
            mock.patch.object(self.client, "insert_rows", side_effect=insert_rows_partial_once),
            mock.patch.object(self.server, "_upload", side_effect=record_upload),
        ):
            # Step 1: Streaming drain partially fails A (other succeeds) on POSIX EPERM.
            res1 = self._drain(self._drain_cfg("insert_all"), once=True)
            self.assertEqual(res1["files_retried"], 1, res1)
            pending1 = spool.list_pending_files(self.dest)
            self.assertEqual(len(pending1), 1, [p.name for p in pending1])
            retry_file = pending1[0]
            self.assertTrue(
                retry_file.name.startswith(f"{import1_name[:-5]}.r-"),
                f"Expected numeric recovery suffix, got {retry_file.name}",
            )
            self.assertFalse(retry_file.name.startswith("restored-"), retry_file.name)
            self.assertIsNotNone(batch_exporter._SPOOLED_NAME_RE.match(retry_file.name))
            self.assertLess(retry_file.name, import2_name)
            retry_env = spool.read_envelope(retry_file)
            self.assertEqual([r["event_id"] for r in retry_env["rows"]], ["evt-a"])
            self.assertEqual(retry_env["rows"][0]["content"], '{"rev":"A"}')
            self.assertTrue(retry_env.get("transcript_import"))
            self.assertEqual(retry_env.get("attempts"), 1)

            # Step 2: Later numeric import [A, B] arrives. While Import 1's retry is still in
            # backoff, load_job drain must NOT let Import 2 overtake the older retry.
            self._envelope(import2_name, [row_a, row_b], transcript_import=True)
            pending2 = spool.list_pending_files(self.dest)
            self.assertEqual([p.name for p in pending2], [retry_file.name, import2_name])

            res2_backoff = self._drain(self._drain_cfg("load_job"), once=True)
            self.assertEqual(self.server.table, [], res2_backoff)

            # Step 3: Drain once backoff expires so old retry A and Import 2 [A, B] both complete.
            for _ in range(4):
                if not spool.list_pending_files(self.dest):
                    break
                self._drain(self._drain_cfg("load_job"), once=True, ignore_backoff=True)
            self.assertEqual(spool.list_pending_files(self.dest), [])

            evt_a_after_import2 = [entry for entry in delivered if entry[1] == "evt-a"]
            self.assertEqual(
                evt_a_after_import2,
                [
                    ("stream", "evt-a", "A"),
                    ("load", "evt-a", "B"),
                ],
                f"Old A must not be sent after B; full timeline={delivered}",
            )

            # Step 4: A genuinely later numeric import reverting back to A must still upload.
            self._envelope(import3_name, [row_a], transcript_import=True)
            res3 = self._drain(self._drain_cfg("load_job"), once=True, ignore_backoff=True)
            self.assertEqual(res3["outcome"], "ok", res3)
            self.assertEqual(spool.list_pending_files(self.dest), [])

            evt_a_final = [entry for entry in delivered if entry[1] == "evt-a"]
            self.assertEqual(
                evt_a_final,
                [
                    ("stream", "evt-a", "A"),
                    ("load", "evt-a", "B"),
                    ("load", "evt-a", "A"),
                ],
                f"Later revert to A must still upload; full timeline={delivered}",
            )


if __name__ == "__main__":
    unittest.main()
