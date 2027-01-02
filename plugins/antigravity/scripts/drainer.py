#!/usr/bin/env python3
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

"""Detached single-instance background spool drainer for BigQuery REST v2."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import collections
import contextlib
import copy
import errno
import hashlib
import importlib
import inspect
import json
import math
import os
import random
import re
import secrets
import shlex
import stat
import subprocess
import time
import uuid
import weakref
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Callable, Iterable, Iterator, Mapping, NamedTuple

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))


def _import_sibling(module_name: str) -> Any | None:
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


_bq_rest = _import_sibling("bigquery_rest")
_spool = _import_sibling("spool")
_DEFAULT_READ_ENVELOPE = getattr(_spool, "read_envelope", None)
_UNLINK_REPLACED_ERRNOS = frozenset(
    code
    for code in (
        getattr(errno, name, None)
        for name in ("ELOOP", "EISDIR", "ENOTDIR", "EMLINK", "ENXIO")
    )
    if code is not None
)

DEFAULT_MAX_RETRY_AGE_S = 24 * 60 * 60
DEFAULT_IDLE_EXIT_S = 5.0
MAX_BACKOFF_S = 300.0

# Names and bounds of batch_exporter.py, copied here (a test holds them equal):
# the hooks load this module, and only a load-job drain, or one that finds a
# file of the exporter in its queue directory, loads batch_exporter.
_LOAD_MANIFEST_FILENAME = ".load_batch.json"
_LOAD_FLUSH_FILENAME = ".load_flush"
# The version of the manifest that this plugin writes and reads: one of a
# newer version is left alone, and one of any other version is invalid.
_LOAD_MANIFEST_VERSION = 2
# The files the exporter keeps in a queue directory: the manifest of the batch
# in flight, and the record of batches that are over (a pending file it lists
# is removed, not sent again). While one is there, a drain hands the queue to
# the exporter first, whatever the transport. A test holds every such file of
# the exporter within these.
_LOAD_COMPLETED_FILENAME = ".load_completed.json"
_LOAD_STATE_FILENAMES = (_LOAD_MANIFEST_FILENAME, _LOAD_COMPLETED_FILENAME)
# Prefix of temporary claim files created by batch_exporter.py during
# claim-by-rename cleanup/screening (a test holds it equal to
# batch_exporter.CLAIM_PREFIX). While any leftover claim exists in a queue
# directory, a drain invokes the exporter even when no pending .json files are
# listed so crash-leftover claims recover immediately.
_LOAD_CLAIM_PREFIX = ".load_claim-"
_CORRUPT_CLAIM_PREFIX = ".corrupt_claim-"
_RETRY_CLAIM_PREFIX = ".retry_claim-"
_DRAINER_CLAIM_PREFIXES = (_CORRUPT_CLAIM_PREFIX, _RETRY_CLAIM_PREFIX)
# Spooled numeric envelope name patterns, copied from batch_exporter.py (a test
# holds them equal) so non-clobber retry restoration keeps numeric spool order.
_SPOOLED_NAME_RE = re.compile(
    r"^([0-9]{20}-[0-9]+-[0-9a-f]{8}"
    r"(?:\.s-z?[0-9]{4,}-[0-9a-f]{4,16}|\.r-[0-9a-f]{4,16})*)\.json\Z",
    re.ASCII,
)
_SPOOLED_RECOVERED_SUFFIX_RE = re.compile(r"(?:\.r-[0-9a-f]{4,16})+\Z", re.ASCII)
_LINK_UNSUPPORTED_ERRNOS = frozenset(
    code
    for code in (
        getattr(errno, name, None)
        for name in (
            "EPERM",
            "EXDEV",
            "ENOSYS",
            "ENOTSUP",
            "EOPNOTSUPP",
            "EACCES",
            "EMLINK",
        )
    )
    if code is not None
)
# The folder where the exporter sets aside rows that a load job may have loaded
# (batch_exporter.uncertain_dir). Nothing sends them again, so status and
# doctor count its files.
_LOAD_UNCERTAIN_DIRNAME = "load-uncertain"
_DEFAULT_LOAD_JOB_INTERVAL_S = 3600
_MIN_LOAD_JOB_INTERVAL_S = 300
_MAX_LOAD_JOB_INTERVAL_S = 21_600
_DEFAULT_LOAD_JOB_MAX_BYTES = 4 * 1024 * 1024
_MIN_LOAD_JOB_MAX_BYTES = 64 * 1024
_HARD_LOAD_JOB_MAX_BYTES = 5 * 1024 * 1024 - 64 * 1024
# Every state a manifest may hold (a test holds the exporter's within these):
# "completing" is for a batch whose job ended while some of its files are left
# to remove, and "uncertain" for one whose rows are being set aside because its
# job may have loaded them.
_LOAD_JOB_STATES = (
    "sealed",
    "submitted",
    "completing",
    "failed",
    "uncertain",
    "delegated",
)
# The states whose next step is a request to BigQuery. A batch in any other
# state is finished on local disk alone (see finish_local_batch).
_LOAD_JOB_REMOTE_STATES = ("sealed", "submitted")
# The counters the exporter adds to a drain result (see process_pending): the
# rows and files it set aside in load-uncertain/, the rows it took out of
# pending files and the pending files it removed because the record of ended
# batches lists them, and the subset of those rows skipped specifically because
# .load_completed.json recorded a loaded batch for them.
_LOAD_JOB_COUNTERS = (
    "rows_uncertain",
    "files_uncertain",
    "rows_already_handled",
    "files_already_handled",
    "rows_already_loaded",
)
_LOAD_JOB_CONFIG_ATTRS = (
    "transport",
    "load_job_interval_s",
    "load_job_max_bytes",
    "load_job_project",
)
_LOAD_JOB_CLAIM_SECURITY_PREFIXES = (
    "load_job_io_error: Refusing non-regular claim file:",
    "load_job_io_error: Claim file ",
    "load_job_io_error: Refusing symlink directory:",
    "load_job_io_error: Refusing world-writable directory:",
    "load_job_io_error: Refusing unsafe directory:",
    "load_job_io_error: Spool directory ",
    "load_job_io_error: Directory ",
    "load_job_io_error: Expected directory at ",
    "load_job_io_error: Refusing spool directory ",
    "load_job_io_error: Refusing non-regular file:",
    "load_job_io_error: Refusing symlink file:",
    "load_job_io_error: File ",
)
_LOAD_JOB_BLOCKED_PREFIXES = (
    "load_job_manifest_version:",
    "load_job_manifest_unreadable:",
    "load_job_manifest_refused:",
    "load_job_manifest_quarantine_error:",
    "load_job_completed_version:",
    "load_job_completed_unreadable:",
    "load_job_completed_refused:",
    "load_job_completed_quarantine_error:",
    *_LOAD_JOB_CLAIM_SECURITY_PREFIXES,
)
_LOAD_JOB_REFUSAL_PREFIXES = (
    "load_job_io_error:",
    "load_job_manifest_unreadable:",
    "load_job_manifest_refused:",
    "load_job_manifest_quarantine_error:",
    "load_job_completed_unreadable:",
    "load_job_completed_refused:",
    "load_job_completed_quarantine_error:",
)
_CUMULATIVE_DISPOSITION_KEYS = (
    "rows_sent",
    "files_drained",
    "rows_dead_lettered",
    "files_dead_lettered",
    *_LOAD_JOB_COUNTERS,
)


def _is_blocked_load_job_error(err: Any) -> bool:
    """Return True when ``err`` is a non-recoverable exporter block (_LEFT_ALONE)."""
    return isinstance(err, str) and err.startswith(_LOAD_JOB_BLOCKED_PREFIXES)


def _is_claim_security_refusal_error(err: Any) -> bool:
    """Return True when ``err`` is a non-retryable claim/directory security refusal."""
    return isinstance(err, str) and err.startswith(_LOAD_JOB_CLAIM_SECURITY_PREFIXES)


def _is_load_job_refusal_error(err: Any) -> bool:
    """Return True when ``err`` is an exporter I/O or refusal error."""
    return isinstance(err, str) and err.startswith(_LOAD_JOB_REFUSAL_PREFIXES)


def _with_load_job_settings(base_cfg: Any, source_cfg: Any) -> Any:
    """Return ``base_cfg`` with load-job transport/billing fields from ``source_cfg``."""
    if base_cfg is source_cfg:
        return base_cfg
    differs = any(
        getattr(base_cfg, attr, None) != getattr(source_cfg, attr, None)
        for attr in _LOAD_JOB_CONFIG_ATTRS
    )
    if not differs:
        return base_cfg
    merged = copy.copy(base_cfg)
    for attr in _LOAD_JOB_CONFIG_ATTRS:
        if hasattr(source_cfg, attr):
            setattr(merged, attr, getattr(source_cfg, attr))
    return merged


def _transport_settings_key(cfg: Any) -> tuple[Any, ...]:
    """Comparable key for transport and load-job billing/batching settings."""
    transport = _parse_transport(getattr(cfg, "transport", None)) or "insert_all"
    if transport != "load_job":
        return ("insert_all",)
    return (
        "load_job",
        str(getattr(cfg, "load_job_project", "") or "").strip(),
        getattr(cfg, "load_job_interval_s", _DEFAULT_LOAD_JOB_INTERVAL_S),
        getattr(cfg, "load_job_max_bytes", _DEFAULT_LOAD_JOB_MAX_BYTES),
    )


def _flush_marker_id(dest_dir: Path) -> tuple[int, int, int, int, int] | None:
    """Return stat identity for a regular ``.load_flush`` file, else ``None``."""
    try:
        st = os.lstat(dest_dir / _LOAD_FLUSH_FILENAME)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    return (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size)


def _clear_flush_marker_if_unchanged(
    dest_dir: Path, marker_id: tuple[int, int, int, int, int] | None
) -> bool:
    """Unlink ``.load_flush`` only if it is still the same regular file as ``marker_id``."""
    if marker_id is None:
        return False
    if _flush_marker_id(dest_dir) != marker_id:
        return False
    try:
        os.unlink(dest_dir / _LOAD_FLUSH_FILENAME)
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return False


def _safe_nonneg_int(val: Any) -> int:
    """Return ``val`` when it is a non-bool non-negative int, else ``0``."""
    if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
        return val
    return 0


def _read_status_snapshot(dest_dir: Path) -> dict[str, Any] | None:
    """Return the current ``.drain_status.json`` mapping, ``{}`` if absent, or ``None`` if unreadable."""
    try:
        rec = _spool.read_drain_status(dest_dir, raise_on_read_error=True)
    except OSError:
        return None
    if rec is None:
        return {}
    return dict(rec) if isinstance(rec, dict) else None


def _status_seq_from_record(rec: Mapping[str, Any] | None) -> int:
    if not isinstance(rec, Mapping):
        return 0
    return _safe_nonneg_int(rec.get("status_seq"))


def _read_status_seq(dest_dir: Path) -> int:
    """Return the current ``status_seq`` recorded in ``.drain_status.json``, or ``0``."""
    return _status_seq_from_record(_read_status_snapshot(dest_dir))


# The last_error of a `flush --wait` that gave up on .drainer.lock. It says
# nothing about delivery, so it never replaces a recorded failure or outlives
# the "locked" record it is written in.
_LOCK_WAIT_TIMEOUT = "lock_wait_timeout"
_NON_DELIVERY_PEER_ERRORS: frozenset[str] = frozenset(
    {"drainer_lock_held", _LOCK_WAIT_TIMEOUT}
)


def _peer_status_mergeable(
    peer: Mapping[str, Any], *, pre_status: Mapping[str, Any] | None
) -> bool:
    """Return True when ``peer`` can contribute delivery dispositions since ``pre_status``.

    A ``"locked"`` record has no delivery counters of its own, but carries the
    monotonic ``cumulative`` counters inherited from earlier peers; accept it
    only when cumulative deltas can be computed cleanly.
    """
    if peer.get("outcome") != "locked":
        return True
    return isinstance(peer.get("cumulative"), Mapping) and (
        pre_status is not None or _status_seq_from_record(peer) == 1
    )


def _merge_peer_status(
    stats: dict[str, Any],
    peer: Mapping[str, Any],
    *,
    pre_status: Mapping[str, Any] | None = None,
    merged_out: dict[str, int] | None = None,
) -> bool:
    """Merge irreversible dispositions from peer drain(s) that finished while waiting.

    When ``peer`` carries monotonic ``cumulative`` disposition counters and
    ``pre_status`` is provided, computes deltas across all intervening peers so
    an idle peer finishing after a failing peer never erases the failure. Falls
    back to single-run counters for legacy ``.drain_status.json`` records.
    Returns True when any peer during the wait recorded an ``error`` outcome.
    """
    peer_cum = peer.get("cumulative")
    use_cumulative = isinstance(peer_cum, Mapping) and (
        pre_status is not None or _status_seq_from_record(peer) == 1
    )
    pre_cum = (
        pre_status.get("cumulative")
        if isinstance(pre_status, Mapping)
        and isinstance(pre_status.get("cumulative"), Mapping)
        else {}
    )
    peer_uncertain = 0
    peer_dead = 0
    for key in ("rows_sent", "files_drained", "rows_dead_lettered", "files_dead_lettered"):
        if use_cumulative:
            val = max(0, _safe_nonneg_int(peer_cum.get(key)) - _safe_nonneg_int(pre_cum.get(key)))
        else:
            val = _safe_nonneg_int(peer.get(key))
        if val > 0:
            stats[key] = int(stats.get(key, 0)) + val
            if merged_out is not None:
                merged_out[key] = merged_out.get(key, 0) + val
            if key in ("rows_dead_lettered", "files_dead_lettered"):
                peer_dead += val
    for key in _LOAD_JOB_COUNTERS:
        if use_cumulative:
            val = max(0, _safe_nonneg_int(peer_cum.get(key)) - _safe_nonneg_int(pre_cum.get(key)))
        else:
            val = _safe_nonneg_int(peer.get(key))
        if val > 0:
            for counter_key in _LOAD_JOB_COUNTERS:
                stats.setdefault(counter_key, 0)
            stats[key] = int(stats.get(key, 0)) + val
            if merged_out is not None:
                merged_out[key] = merged_out.get(key, 0) + val
            if key in ("rows_uncertain", "files_uncertain"):
                peer_uncertain += val
    peer_outcome = peer.get("outcome")
    error_delta = (
        max(
            0,
            _safe_nonneg_int(peer_cum.get("error_outcomes"))
            - _safe_nonneg_int(pre_cum.get("error_outcomes")),
        )
        if use_cumulative
        else 0
    )
    peer_had_error = error_delta > 0 if use_cumulative else peer_outcome == "error"
    has_peer_failure = (
        peer_dead > 0
        or peer_uncertain > 0
        or peer_had_error
        or (not use_cumulative and peer_outcome in ("rejected", "partial", "error"))
    )
    raw_peer_err = peer.get("last_error")
    if raw_peer_err in _NON_DELIVERY_PEER_ERRORS:
        raw_peer_err = None
    cum_err = peer_cum.get("last_error") if use_cumulative else None
    if cum_err in _NON_DELIVERY_PEER_ERRORS:
        cum_err = None
    peer_err = raw_peer_err or cum_err
    if stats.get("last_error") is None and peer_err and has_peer_failure:
        stats["last_error"] = peer_err
    return peer_had_error


def _has_scheduled_load_job_retry(dest_dir: Path, res: Mapping[str, Any]) -> bool:
    """Return True when ``dest_dir`` has a remote load-job manifest with a scheduled retry."""
    batch_info = res.get("load_job")
    if not isinstance(batch_info, dict) or batch_info.get("state") not in _LOAD_JOB_REMOTE_STATES:
        return False
    path = Path(dest_dir) / _LOAD_MANIFEST_FILENAME
    if _has_unexpanded_tilde(path) or _queue_dir_refused(Path(dest_dir)):
        return False
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode):
            return False
        raw = _spool._open_regular_nofollow_read(path)
        manifest = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, RecursionError):
        return False
    if not isinstance(manifest, dict):
        return False
    version = manifest.get("version")
    if not (isinstance(version, int) and not isinstance(version, bool) and version == _LOAD_MANIFEST_VERSION):
        return False
    if manifest.get("state") not in _LOAD_JOB_REMOTE_STATES:
        return False
    raw_next = manifest.get("next_attempt_at")
    if not isinstance(raw_next, (int, float)) or isinstance(raw_next, bool):
        return False
    try:
        next_at = float(raw_next)
    except OverflowError:
        return False
    return math.isfinite(next_at) and next_at > 0.0
# What to do about the files in load-uncertain/. status, doctor and the
# commands that drain say it.
UNCERTAIN_HINT = (
    "check the job named in each file, and move a file to dead-letter/ only "
    "once that job is known to have loaded nothing; backfill then sends its rows"
)
# A load-job drainer runs this long at least, and one interval plus 300 s, so
# the batch of the oldest row comes due while it runs. One that ends with rows
# still waiting starts the next (see _start_successor).
_LOAD_JOB_MIN_DEADLINE_S = 600.0
# Tells a load-job drainer chain which version of its config file it began with.
_CONFIG_STAMP_ENV = "BQAA_DRAINER_CONFIG_STAMP"
_JOB_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,1024}")


class _DryRunEnvelopeError(Exception):
    """Internal signal raised when a pending envelope carries the dry_run marker."""


class _SpoolRewriteError(OSError):
    """Raised when the drainer cannot persist a shrunk envelope or unlink a drained file."""


class _DryRunScanResult(NamedTuple):
    has_dry_run: bool
    timed_out: bool
    pending_files: list[Path]
    pending_count: int
    drainer_claim_names: tuple[str, ...] = ()


def _scan_pending_for_dry_run(
    dest_dir: Path,
    *,
    deadline: float | None = None,
    count_remaining: bool = True,
) -> _DryRunScanResult:
    """Scan pending envelopes in ``dest_dir`` for ``dry_run: true`` within ``deadline``.

    Streams ``os.scandir`` entries incrementally, checking ``deadline`` before
    consuming each directory entry, before each per-file metadata check, and
    before opening each envelope. Only verified regular non-symlink ``.json``
    envelopes are counted in ``pending_count`` (unexamined entries,
    subdirectories, and symlinks are never counted).
    """
    pending_files: list[Path] = []
    drainer_claim_names: list[str] = []
    has_dry_run = False
    timed_out = False

    with _spool.open_dir_entries(dest_dir) as entries:
        while True:
            if deadline is not None and time.monotonic() >= deadline:
                timed_out = True
                break
            try:
                entry = next(entries)
            except StopIteration:
                break
            if entry.name.startswith(_DRAINER_CLAIM_PREFIXES):
                drainer_claim_names.append(entry.name)
                continue
            if not _spool._is_pending_filename(entry.name):
                continue
            if deadline is not None and time.monotonic() >= deadline:
                timed_out = True
                break
            if not _spool._is_regular_non_symlink(entry):
                continue
            env_path = Path(entry.path)
            pending_files.append(env_path)
            if not has_dry_run:
                if deadline is not None and time.monotonic() >= deadline:
                    timed_out = True
                    break
                try:
                    if bool(_spool.read_envelope(env_path).get("dry_run")):
                        has_dry_run = True
                        if not count_remaining:
                            break
                except Exception:  # noqa: BLE001
                    # Unreadable or malformed envelopes (including deeply nested JSON
                    # that raises RecursionError) are skipped here and handled safely
                    # during locked envelope processing.
                    continue

    pending_files.sort(key=lambda p: p.name)
    drainer_claim_names.sort()
    return _DryRunScanResult(
        has_dry_run=has_dry_run,
        timed_out=timed_out,
        pending_files=pending_files,
        pending_count=len(pending_files),
        drainer_claim_names=tuple(drainer_claim_names),
    )


def _open_status_lock_fd(dest_dir: Path) -> int:
    _spool.ensure_secure_dir(dest_dir, root_boundary=dest_dir)
    lpath = _spool.status_lock_file(dest_dir)
    flags = (
        os.O_CREAT
        | os.O_RDWR
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    return os.open(str(lpath), flags, 0o600)


@contextlib.contextmanager
def _acquire_status_lock(dest_dir: Path, *, wait_s: float = 0.5) -> Iterator[bool]:
    """Acquire a short-lived exclusive lock on ``dest_dir/.drain_status.lock``."""
    fd = _open_status_lock_fd(dest_dir)
    locked = False
    try:
        if fcntl is None:
            locked = True
            yield True
            return
        deadline = time.monotonic() + max(0.0, float(wait_s))
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    yield False
                    return
                time.sleep(0.005)
        yield True
    finally:
        if locked and fcntl is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        try:
            os.close(fd)
        except OSError:
            pass


_HOLDER_STATUS_LOCK_WAIT_S = 5.0
_LOCKED_STATUS_LOCK_WAIT_S = 0.25


def _read_lock_lease_id(dest_dir: Path) -> str:
    """Best-effort read of the active holder lease token from ``.drainer.lock``."""
    try:
        lpath = _spool.lock_file(dest_dir)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(lpath), flags)
        try:
            raw = os.read(fd, 64)
        finally:
            os.close(fd)
        return raw.decode("ascii", errors="ignore").strip()
    except OSError:
        return ""


def _write_lock_lease_id(fd: int, lease_id: str) -> None:
    """Writes the active holder's unique lease token into the locked ``.drainer.lock``."""
    try:
        os.ftruncate(fd, 0)
        os.lseek(fd, 0, os.SEEK_SET)
        os.write(fd, lease_id.encode("ascii"))
    except OSError:
        pass


def _read_fd_lease_id(fd: int) -> str:
    """Reads the active holder's lease token from an open ``.drainer.lock`` fd."""
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        raw = os.read(fd, 64)
        return raw.decode("ascii", errors="ignore").strip()
    except OSError:
        return ""


def _persist_drain_status(
    dest_dir: Path,
    stats: Mapping[str, Any],
    *,
    require_dest_lock_held: bool = False,
    dest_lock_release: Callable[[], None] | None = None,
    lease_id: str | None = None,
    expected_lease_id: str | None = None,
    deadline: float | None = None,
    peer_merged_counts: Mapping[str, int] | None = None,
    peer_had_error: bool = False,
    own_error: bool | None = None,
    already_persisted_counts: Mapping[str, int] | None = None,
    persisted_counts_out: dict[str, int] | None = None,
) -> bool:
    """Persist the latest drain summary to ``dest_dir/.drain_status.json``.

    Serializes writes with a short-lived ``.drain_status.lock`` and stamps each
    record with ``status_seq`` (monotonic while serialized under
    ``.drain_status.lock``; best-effort if the unlocked fallback runs) plus the
    active holder's ``lease_id`` (written into ``.drainer.lock`` upon lock
    acquisition). A drain without an error of its own keeps the recorded
    ``last_error`` unless it delivered a row, and leaves a record it cannot
    read as it is.

    When ``require_dest_lock_held`` is True (used by a lock-loser recording
    ``outcome="locked"``), acquires ``.drain_status.lock`` first, probes
    ``.drainer.lock`` non-blockingly without stamping it, and verifies both
    that the live lease in ``.drainer.lock`` still matches ``expected_lease_id``
    (distinguishing the holder it lost to from a newer drainer) and that
    ``.drain_status.json`` does not already hold a non-locked terminal record
    for ``expected_lease_id``.

    When ``dest_lock_release`` is supplied by the lock-holder on terminal exit,
    performs hand-over-hand unlocking: writes ``.drain_status.json`` while
    holding both locks, releases ``.drainer.lock`` first via
    ``dest_lock_release()``, and releases ``.drain_status.lock`` second. Wait
    time on ``.drain_status.lock`` is capped by the remaining ``deadline``
    budget with a floor of ``2 * _LOCKED_STATUS_LOCK_WAIT_S`` (0.5 s) for the
    holder so a brief lock-loser cannot outlast an exhausted timeout; if
    ``.drain_status.lock`` still cannot be acquired within that bounded wait
    (or hits a transient OS error), the holder falls back to a best-effort
    unlocked atomic write before releasing ``.drainer.lock`` and then performs
    a bounded follow-up lock/re-read check (with a floor of
    ``4 * _LOCKED_STATUS_LOCK_WAIT_S`` = 1.0 s, for a worst-case combined wait
    of ~1.5 s past an already-exhausted ``deadline`` under contention) to
    repair any delayed ``locked`` overwrite for the same lease with a strictly
    higher ``status_seq`` without overwriting any newer holder's lease observed
    on disk or in ``.drainer.lock``.
    """
    base_wait_s = (
        _LOCKED_STATUS_LOCK_WAIT_S
        if require_dest_lock_held
        else _HOLDER_STATUS_LOCK_WAIT_S
    )
    if deadline is not None:
        remaining = max(0.0, float(deadline) - time.monotonic())
        if require_dest_lock_held:
            wait_s = min(base_wait_s, remaining)
        else:
            wait_s = min(
                base_wait_s,
                max(remaining, 2.0 * _LOCKED_STATUS_LOCK_WAIT_S),
            )
    else:
        wait_s = base_wait_s

    holder_lease = str(lease_id or "").strip()
    expected_lease = str(expected_lease_id or "").strip()

    def _should_repair_status(cur: Any, written_seq: int) -> tuple[bool, int]:
        if not isinstance(cur, dict):
            return True, 0
        cur_seq = 0
        raw_cur_seq = cur.get("status_seq")
        if (
            isinstance(raw_cur_seq, int)
            and not isinstance(raw_cur_seq, bool)
            and raw_cur_seq >= 0
        ):
            cur_seq = raw_cur_seq
        cur_lease = str(cur.get("lease_id") or "").strip()
        cur_outcome = cur.get("outcome")
        if holder_lease:
            if cur_lease == holder_lease:
                if cur_outcome == "locked" or (
                    cur_outcome != stats["outcome"] and cur_seq <= written_seq
                ):
                    return True, cur_seq
            elif (
                not cur_lease
                and cur_outcome == "locked"
                and cur_seq <= written_seq
            ):
                return True, cur_seq
        elif (
            not cur_lease
            and cur_outcome == "locked"
            and cur_seq <= written_seq
        ):
            return True, cur_seq
        return False, cur_seq

    pending_own_deltas: dict[str, int] = {}

    def _record_persisted_counts() -> None:
        if persisted_counts_out is None:
            return
        for key, val in pending_own_deltas.items():
            if val > 0:
                persisted_counts_out[key] = persisted_counts_out.get(key, 0) + val

    def _build_record(
        effective_lease: str,
        *,
        min_seq: int = 0,
        repair_written_seq: int | None = None,
        repair_last_error: str | None = None,
        repair_cumulative: Mapping[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        prev_seq = max(0, int(min_seq))
        merged_counts = peer_merged_counts or {}
        already_persisted = already_persisted_counts or {}
        own_rows_sent = max(
            0,
            _safe_nonneg_int(stats.get("rows_sent"))
            - _safe_nonneg_int(merged_counts.get("rows_sent"))
            - _safe_nonneg_int(already_persisted.get("rows_sent")),
        )
        # Nothing was delivered and nothing failed, so the last failure stands.
        keeps_last_error = (
            stats["last_error"] in (None, _LOCK_WAIT_TIMEOUT) and not own_rows_sent
        )
        existing: Any = None
        read_error = False
        allow_retry_read = (
            repair_written_seq is None
            and not require_dest_lock_held
            and not keeps_last_error
        )
        for _ in range(2 if allow_retry_read else 1):
            try:
                existing = _spool.read_drain_status(
                    dest_dir, raise_on_read_error=True
                )
                read_error = False
                break
            except FileNotFoundError:
                existing = None
                read_error = False
                break
            except _spool.SpoolSecurityError:
                existing = None
                read_error = True
                break
            except OSError:
                # Non-ENOENT stat/open/read errors fail closed so a permission
                # or I/O error cannot overwrite a newer lease or terminal
                # status, erase last_error, or reset status_seq/cumulative to
                # 0; writes that replace last_error retry once on a transient
                # read error before failing closed. Missing and corrupt JSON
                # files still return None.
                existing = None
                read_error = True
        if read_error:
            return None
        if repair_written_seq is not None:
            needs_repair, cur_seq = _should_repair_status(
                existing, repair_written_seq
            )
            if not needs_repair:
                return None
            prev_seq = max(prev_seq, cur_seq)
        if require_dest_lock_held:
            if isinstance(existing, dict):
                ex_lease = str(existing.get("lease_id") or "").strip()
                if (
                    ex_lease
                    and ex_lease in (expected_lease, effective_lease)
                    and existing.get("outcome") != "locked"
                ):
                    return None
        if isinstance(existing, dict):
            raw_seq = existing.get("status_seq")
            if (
                isinstance(raw_seq, int)
                and not isinstance(raw_seq, bool)
                and raw_seq > prev_seq
            ):
                prev_seq = raw_seq
        last_error = stats["last_error"]
        if repair_written_seq is not None:
            # The record put back, not the one that overwrote it, has the error.
            last_error = repair_last_error
        elif keeps_last_error and isinstance(existing, dict):
            recorded = existing.get("last_error")
            if recorded and recorded != _LOCK_WAIT_TIMEOUT:
                last_error = recorded
        raw_existing_cum = existing.get("cumulative") if isinstance(existing, dict) else None
        prev_cum: dict[str, Any] = {
            k: _safe_nonneg_int(raw_existing_cum.get(k))
            if isinstance(raw_existing_cum, dict)
            else 0
            for k in (*_CUMULATIVE_DISPOSITION_KEYS, "error_outcomes")
        }
        if (
            isinstance(raw_existing_cum, dict)
            and isinstance(raw_existing_cum.get("last_error"), str)
            and raw_existing_cum["last_error"]
        ):
            prev_cum["last_error"] = raw_existing_cum["last_error"]
        if repair_written_seq is not None and isinstance(repair_cumulative, Mapping):
            cumulative: dict[str, Any] = dict(repair_cumulative)
        elif require_dest_lock_held or stats.get("outcome") == "locked":
            pending_own_deltas.clear()
            cumulative = dict(prev_cum)
        else:
            pending_own_deltas.clear()
            cumulative = dict(prev_cum)
            own_dead = 0
            own_uncertain = 0
            for key in _CUMULATIVE_DISPOSITION_KEYS:
                own_val = max(
                    0,
                    _safe_nonneg_int(stats.get(key))
                    - _safe_nonneg_int(merged_counts.get(key))
                    - _safe_nonneg_int(already_persisted.get(key)),
                )
                pending_own_deltas[key] = own_val
                cumulative[key] = prev_cum[key] + own_val
                if key in ("rows_dead_lettered", "files_dead_lettered"):
                    own_dead += own_val
                elif key in ("rows_uncertain", "files_uncertain"):
                    own_uncertain += own_val
            effective_own_error = (
                bool(own_error)
                if own_error is not None
                else (stats.get("outcome") == "error" and not peer_had_error)
            )
            if effective_own_error:
                cumulative["error_outcomes"] = prev_cum["error_outcomes"] + 1
            if (
                own_dead > 0 or own_uncertain > 0 or effective_own_error
            ) and stats.get("last_error"):
                cumulative["last_error"] = stats["last_error"]
        rec: dict[str, Any] = {
            "last_run_at": time.time(),
            "status_seq": prev_seq + 1,
            "outcome": stats["outcome"],
            "rows_sent": stats["rows_sent"],
            "rows_dead_lettered": stats["rows_dead_lettered"],
            "files_drained": stats["files_drained"],
            "files_retried": stats["files_retried"],
            "files_dead_lettered": stats.get("files_dead_lettered", 0),
            "pending_remaining": stats["pending_remaining"],
            "pending_count_complete": bool(stats.get("pending_count_complete", True)),
            "scan_timed_out": bool(stats.get("scan_timed_out", False)),
            "last_error": last_error,
            "cumulative": cumulative,
        }
        for key in _LOAD_JOB_COUNTERS:
            if key in stats:
                rec[key] = stats[key]
        if "transport" in stats:
            rec["transport"] = stats["transport"]
        if "load_job" in stats:
            rec["load_job"] = stats["load_job"]
        if effective_lease:
            rec["lease_id"] = effective_lease
        return rec

    def _followup_repair_unlocked_write(written_rec: Mapping[str, Any]) -> None:
        """Bounded post-fallback check so a stalled loser cannot clobber terminal status."""
        written_seq = int(written_rec.get("status_seq") or 0)
        followup_remaining = (
            max(0.0, float(deadline) - time.monotonic())
            if deadline is not None
            else base_wait_s
        )
        followup_wait_s = min(
            base_wait_s,
            max(followup_remaining, 4.0 * _LOCKED_STATUS_LOCK_WAIT_S),
        )
        try:
            with _acquire_status_lock(
                dest_dir, wait_s=followup_wait_s
            ) as got_followup:
                if not got_followup:
                    return
                # Best-effort advisory check of .drainer.lock's stamped lease.
                live_lock_lease = _read_lock_lease_id(dest_dir)
                if live_lock_lease and (
                    not holder_lease or live_lock_lease != holder_lease
                ):
                    return
                repaired = _build_record(
                    holder_lease,
                    min_seq=written_seq,
                    repair_written_seq=written_seq,
                    repair_last_error=written_rec.get("last_error"),
                    repair_cumulative=written_rec.get("cumulative"),
                )
                if repaired is not None:
                    _spool.write_drain_status(dest_dir, repaired)
        except (_spool.SpoolSecurityError, OSError):
            pass

    wrote_attempted = False
    unlocked_fallback_rec: dict[str, Any] | None = None
    try:
        try:
            with _acquire_status_lock(dest_dir, wait_s=wait_s) as status_locked:
                if not status_locked:
                    if require_dest_lock_held:
                        return False
                    # Best-effort fallback when .drain_status.lock cannot be
                    # acquired within the bounded wait: write atomically before
                    # releasing .drainer.lock, then run a bounded follow-up
                    # lock/re-read check to repair any delayed loser overwrite.
                    wrote_attempted = True
                    written_rec = _build_record(holder_lease)
                    try:
                        if written_rec is not None:
                            _spool.write_drain_status(dest_dir, written_rec)
                            _record_persisted_counts()
                            unlocked_fallback_rec = written_rec
                    finally:
                        if dest_lock_release is not None:
                            dest_lock_release()
                else:
                    effective_lease = holder_lease
                    if require_dest_lock_held:
                        if fcntl is None:
                            return False
                        with acquire_dest_lock(
                            dest_dir, wait_s=0.0, stamp_lease=False
                        ) as dest_free:
                            if dest_free:
                                return False
                            live_lease = getattr(dest_free, "holder_lease_id", "") or _read_lock_lease_id(dest_dir)
                        if expected_lease and live_lease and live_lease != expected_lease:
                            return False
                        try:
                            existing = _spool.read_drain_status(
                                dest_dir, raise_on_read_error=True
                            )
                        except FileNotFoundError:
                            existing = None
                        except OSError:
                            # Fail closed on non-ENOENT read errors so a lock
                            # loser cannot overwrite the holder's terminal
                            # status with "locked".
                            return False
                        if (
                            isinstance(existing, dict)
                            and expected_lease
                            and existing.get("lease_id") == expected_lease
                            and existing.get("outcome") != "locked"
                        ):
                            return False
                        effective_lease = expected_lease or live_lease
                    rec_to_write = _build_record(effective_lease)
                    if rec_to_write is None:
                        if dest_lock_release is not None:
                            dest_lock_release()
                        return False
                    wrote_attempted = True
                    try:
                        _spool.write_drain_status(dest_dir, rec_to_write)
                        _record_persisted_counts()
                    finally:
                        if dest_lock_release is not None:
                            dest_lock_release()
                    return True
            if unlocked_fallback_rec is not None:
                _followup_repair_unlocked_write(unlocked_fallback_rec)
                return True
            return False
        except _spool.SpoolSecurityError:
            return False
        except OSError:
            if require_dest_lock_held or wrote_attempted:
                return False
            # Best-effort fallback when .drain_status.lock hits a transient OS
            # error: write atomically for the holder before releasing the lock,
            # then run the bounded follow-up repair pass (which safely ignores
            # any persistent OSError on .drain_status.lock).
            fallback_rec = _build_record(holder_lease)
            try:
                if fallback_rec is not None:
                    _spool.write_drain_status(dest_dir, fallback_rec)
                    _record_persisted_counts()
            finally:
                if dest_lock_release is not None:
                    dest_lock_release()
            if fallback_rec is None:
                return False
            _followup_repair_unlocked_write(fallback_rec)
            return True
    except OSError:
        return False


def _scan_dir_for_dry_run_envelopes(
    dest_dir: Path,
    *,
    deadline: float | None = None,
) -> tuple[bool, bool]:
    """Scans pending envelopes in ``dest_dir`` for ``dry_run: true``.

    Returns ``(found_dry_run, timed_out)``. Respects ``deadline`` (monotonic
    seconds) when supplied so bounded drains honor ``--timeout``.
    """
    scan = _scan_pending_for_dry_run(
        dest_dir, deadline=deadline, count_remaining=False
    )
    return scan.has_dry_run, scan.timed_out


def compute_backoff_s(attempts: int) -> float:
    """Compute jittered exponential backoff in seconds (capped at 300 s)."""
    exp = min(max(0, attempts - 1), 9)
    base = min(MAX_BACKOFF_S, 1.0 * (2**exp))
    return random.uniform(0.5 * base, base)


def _open_lock_fd(dest_dir: Path) -> int:
    _spool.ensure_secure_dir(dest_dir, root_boundary=dest_dir)
    lpath = _spool.lock_file(dest_dir)
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    return os.open(str(lpath), flags, 0o600)


class _DestLockLease:
    """Bool-compatible lock result with an idempotent early-release handle."""

    __slots__ = ("acquired", "_release_fn", "_released", "holder_lease_id")

    def __init__(
        self,
        acquired: bool,
        release_fn: Callable[[], None] | None = None,
        *,
        holder_lease_id: str = "",
    ) -> None:
        self.acquired = bool(acquired)
        self._release_fn = release_fn
        self._released = False
        self.holder_lease_id = str(holder_lease_id or "")

    @property
    def released(self) -> bool:
        return self._released

    def release(self) -> None:
        if self._released:
            return
        self._released = True
        fn = self._release_fn
        self._release_fn = None
        if fn is not None:
            fn()

    def __bool__(self) -> bool:
        return self.acquired

    def __eq__(self, other: object) -> bool:
        if isinstance(other, bool):
            return self.acquired is other
        if isinstance(other, _DestLockLease):
            return self.acquired is other.acquired
        return NotImplemented

    def __hash__(self) -> int:
        return hash(self.acquired)

    def __repr__(self) -> str:
        return (
            f"_DestLockLease(acquired={self.acquired!r}, released={self._released!r})"
        )


@contextlib.contextmanager
def acquire_dest_lock(
    dest_dir: Path, *, wait_s: float = 0.0, stamp_lease: bool = True, transport: str = ""
) -> Iterator[_DestLockLease]:
    """Acquire an exclusive lock on ``dest_dir/.drainer.lock``.

    Yields a truthy :class:`_DestLockLease` when acquired (exposing an
    idempotent ``.release()`` method for hand-over-hand unlock before releasing
    ``.drain_status.lock``) and a falsy :class:`_DestLockLease` otherwise.
    When ``stamp_lease`` is False (for read-only probes such as
    :func:`is_drainer_locked`), never writes to or modifies ``.drainer.lock``.
    """
    if not stamp_lease and not os.path.lexists(_spool.lock_file(dest_dir)):
        yield _DestLockLease(True)
        return
    if stamp_lease:
        fd: int | None = _open_lock_fd(dest_dir)
    else:
        _spool.ensure_secure_dir(dest_dir, root_boundary=dest_dir)
        lpath = _spool.lock_file(dest_dir)
        ro_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(str(lpath), ro_flags)
        except FileNotFoundError:
            yield _DestLockLease(True)
            return
    locked = False

    def _release() -> None:
        nonlocal fd, locked
        cur_fd = fd
        was_locked = locked
        fd = None
        locked = False
        if cur_fd is None:
            return
        if was_locked and fcntl is not None:
            try:
                fcntl.flock(cur_fd, fcntl.LOCK_UN)
            except OSError:
                pass
        try:
            os.close(cur_fd)
        except OSError:
            pass

    def _new_lease_id() -> str:
        token = uuid.uuid4().hex
        return f"load_job:{token}" if transport == "load_job" else token

    try:
        if fcntl is None:
            locked = True
            lease_id = ""
            if stamp_lease:
                lease_id = _new_lease_id()
                _write_lock_lease_id(fd, lease_id)
            yield _DestLockLease(True, _release, holder_lease_id=lease_id)
            return
        deadline = time.monotonic() + max(0.0, float(wait_s))
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                break
            except BlockingIOError:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    observed_lease = _read_fd_lease_id(fd)
                    yield _DestLockLease(False, holder_lease_id=observed_lease)
                    return
                time.sleep(min(0.05, remaining))
        lease_id = ""
        if stamp_lease:
            lease_id = _new_lease_id()
            _write_lock_lease_id(fd, lease_id)
        yield _DestLockLease(True, _release, holder_lease_id=lease_id)
    finally:
        _release()


def is_drainer_locked(dest_dir: Path) -> bool:
    """Return True if another drainer process currently holds ``.drainer.lock``."""
    if fcntl is None or not dest_dir.is_dir():
        return False
    try:
        with acquire_dest_lock(dest_dir, wait_s=0.0, stamp_lease=False) as acquired:
            return not acquired
    except OSError:
        return False


def is_load_job_drainer_locked(dest_dir: Path) -> bool:
    """Return True if a running load-job drainer currently holds ``.drainer.lock``."""
    if fcntl is None or not dest_dir.is_dir():
        return False
    if not _read_lock_lease_id(dest_dir).startswith("load_job:"):
        return False
    try:
        with acquire_dest_lock(dest_dir, wait_s=0.0, stamp_lease=False) as acquired:
            return (not acquired) and acquired.holder_lease_id.startswith("load_job:")
    except OSError:
        return False


def _is_windows() -> bool:
    return os.name == "nt"


_ASCII_WHITESPACE = " \t\r\n\f\v"


def _escape_unquoted_windows_paths(cmd: str) -> str:
    """Preserves unquoted Windows drive/UNC backslashes before POSIX shlex."""
    out: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(cmd)
    run_end = -1
    run_last_quote = -1
    run_last_bs = -1
    run_last_dbl_bs = -1
    while i < n:
        ch = cmd[i]
        if in_single:
            out.append(ch)
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            out.append(ch)
            if ch == "\\" and i + 1 < n and cmd[i + 1] in ('"', "\\"):
                out.append(cmd[i + 1])
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        at_token_boundary = (
            i == 0 or cmd[i - 1] in _ASCII_WHITESPACE or cmd[i - 1] == "="
        )
        is_drive = (
            at_token_boundary
            and i + 3 < n
            and (("A" <= cmd[i] <= "Z") or ("a" <= cmd[i] <= "z"))
            and cmd[i + 1] == ":"
            and cmd[i + 2] == "\\"
            and cmd[i + 3] != "\\"
            and cmd[i + 3] not in _ASCII_WHITESPACE
        )
        is_unc = (
            at_token_boundary
            and i + 3 < n
            and cmd[i : i + 2] == "\\\\"
            and cmd[i + 2] not in ("\\", "'", '"')
            and cmd[i + 2] not in _ASCII_WHITESPACE
        )
        if is_drive or is_unc:
            if i >= run_end:
                run_end = i
                run_last_quote = -1
                run_last_bs = -1
                run_last_dbl_bs = -1
                while run_end < n and cmd[run_end] not in _ASCII_WHITESPACE:
                    rc = cmd[run_end]
                    if rc == "'" or rc == '"':
                        run_last_quote = run_end
                    elif rc == "\\":
                        if run_end > i and cmd[run_end - 1] == "\\":
                            run_last_dbl_bs = run_end - 1
                        run_last_bs = run_end
                    run_end += 1
            if run_last_quote < i and run_last_bs != run_end - 1:
                has_single_sep = is_drive or (
                    run_last_bs >= i + 2 and run_last_dbl_bs < i + 2
                )
                if has_single_sep:
                    out.append(cmd[i:run_end].replace("\\", "\\\\"))
                    i = run_end
                    continue
        if ch == "\\":
            out.append(ch)
            if i + 1 < n:
                out.append(cmd[i + 1])
                i += 2
            else:
                i += 1
            continue
        if ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        out.append(ch)
        i += 1
    return "".join(out)


def _normalize_drainer_command(value: Any) -> tuple[list[str] | None, bool]:
    """Normalize an access_token_command value identically to config.py."""
    if value is None:
        return None, False
    if isinstance(value, (list, tuple)):
        if not value:
            return None, False
        if not all(isinstance(item, str) for item in value):
            return None, True
        if not value[0].strip():
            return None, True
        return list(value), False
    if isinstance(value, str):
        if not value.strip():
            return None, False
        try:
            parts = shlex.split(_escape_unquoted_windows_paths(value))
        except ValueError:
            return None, True
        if not parts or not parts[0].strip():
            return None, True
        return parts, False
    return None, True


def _bounded_int(value: Any, low: int, high: int) -> int | None:
    """``value`` read as config.py reads an int setting, clamped to low..high."""
    if isinstance(value, bool):
        return None
    if isinstance(value, float) and not math.isfinite(value):
        return None
    try:
        parsed = int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return max(low, min(high, parsed))


def _load_job_interval_s(cfg: Any) -> int:
    """How long rows may wait for a load job under ``cfg``, in seconds."""
    value = _bounded_int(
        getattr(cfg, "load_job_interval_s", None),
        _MIN_LOAD_JOB_INTERVAL_S,
        _MAX_LOAD_JOB_INTERVAL_S,
    )
    return _DEFAULT_LOAD_JOB_INTERVAL_S if value is None else value


def _load_job_max_bytes(cfg: Any) -> int:
    """How many bytes of rows make a load-job batch due under ``cfg``."""
    value = _bounded_int(
        getattr(cfg, "load_job_max_bytes", None),
        _MIN_LOAD_JOB_MAX_BYTES,
        _HARD_LOAD_JOB_MAX_BYTES,
    )
    return _DEFAULT_LOAD_JOB_MAX_BYTES if value is None else value


def _parse_transport(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    low = value.strip().lower()
    return low if low in ("insert_all", "load_job") else None


def _config_stamp(raw: Any) -> str:
    """What tells one version of the config file at ``raw`` from the next.

    "" when ``raw`` names no file (it is blank, or its ``~`` cannot be
    expanded), "missing" when the file cannot be looked at, else its mtime,
    size and inode.
    """
    text = str(raw or "").strip()
    if not text:
        return ""
    try:
        path = _expand_path_with_env(
            text, os.environ, config_mod=_import_sibling("config")
        )
    except (OSError, RuntimeError, ValueError):
        return "missing"
    if _has_unexpanded_tilde(path):
        return ""
    try:
        st = os.stat(path)
    except (OSError, ValueError):
        return "missing"
    return f"{st.st_mtime_ns}:{st.st_size}:{st.st_ino}"


def _spawn_detached(cmd: list[str], env: Mapping[str, str]) -> None:
    """Start ``cmd`` as a detached drainer process with environment ``env``."""
    popen_kwargs: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "close_fds": True,
        "env": env,
    }
    if _is_windows():
        # Use CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW (without
        # DETACHED_PROCESS, which causes Win32 CreateProcessW to ignore
        # CREATE_NO_WINDOW for console grandchild processes).
        popen_kwargs["creationflags"] = (
            getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            | getattr(subprocess, "CREATE_NO_WINDOW", 0)
        )
    else:
        popen_kwargs["start_new_session"] = True

    subprocess.Popen(cmd, **popen_kwargs)


def ensure_drainer(cfg: Any, *, on_held: Callable[[str], Any] | None = None) -> bool:
    """Spawn a detached single-instance drainer for ``cfg`` if not already running.

    Returns False when ``cfg.dry_run`` is True, logging is disabled, a drainer
    is already holding ``.drainer.lock``, or `flush` would leave the queue
    unsent (see route_queues): its rows then wait for a `flush` that can send
    them, and `on_held`, when given, gets the reason (see describe_hold).
    While the global config cannot be read, it starts none, and `on_held` gets
    ROUTING_UNAVAILABLE for a destination whose queue is not a dry run there
    (see queue_config), as `flush` keeps it.
    """
    if getattr(cfg, "global_refused", False) is True:
        if (
            on_held is not None
            and not bool(getattr(queue_config(cfg), "dry_run", False))
            and getattr(cfg, "gcp_project", "")
            and getattr(cfg, "dataset", "")
        ):
            on_held(ROUTING_UNAVAILABLE)
        return False
    if bool(getattr(cfg, "dry_run", False)):
        return False
    if not bool(getattr(cfg, "enabled", True)):
        return False
    if not (getattr(cfg, "gcp_project", "") and getattr(cfg, "dataset", "")):
        return False
    has_env_token = bool((os.environ.get("BQAA_ACCESS_TOKEN") or "").strip())
    token_cmd = getattr(cfg, "access_token_command", None)
    cmd_malformed = bool(getattr(cfg, "access_token_command_malformed", False))
    cleaned_cmd: list[str] = []
    if token_cmd is not None:
        if isinstance(token_cmd, (list, tuple)):
            norm_cmd, norm_malformed = _normalize_drainer_command(token_cmd)
            if norm_malformed:
                cmd_malformed = True
            elif norm_cmd:
                cleaned_cmd = norm_cmd
        elif not (isinstance(token_cmd, str) and not token_cmd.strip()):
            cmd_malformed = True
    if cmd_malformed and not has_env_token:
        return False

    dest_dir = _spool.destination_dir(cfg)
    _spool.ensure_secure_dir(dest_dir, root_boundary=_spool._spool_root(cfg))

    with acquire_dest_lock(dest_dir, wait_s=0.0) as acquired:
        if not acquired:
            return False
    # Checked here, with this caller's environment: the drainer gets this
    # caller's endpoint and destination as variables, which would hide a conflict.
    plan = route_queues(cfg, [dest_dir], config_mod=_import_sibling("config"))[dest_dir]
    if plan is not cfg:
        if isinstance(plan, str) and on_held is not None:
            on_held(plan)
        return False

    cmd = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--dest-dir",
        str(dest_dir),
        "--routed",
        "--http-timeout",
        str(float(getattr(cfg, "http_timeout_s", 15.0) or 15.0)),
        "--max-retry-age",
        str(int(getattr(cfg, "max_retry_age_s", DEFAULT_MAX_RETRY_AGE_S) or DEFAULT_MAX_RETRY_AGE_S)),
        "--batch-size",
        str(int(getattr(cfg, "batch_size", _spool.DEFAULT_BATCH_SIZE) or _spool.DEFAULT_BATCH_SIZE)),
        "--max-batch-bytes",
        str(
            int(
                getattr(cfg, "max_batch_bytes", _spool.DEFAULT_MAX_BATCH_BYTES)
                or _spool.DEFAULT_MAX_BATCH_BYTES
            )
        ),
    ]
    cfg_path = str(getattr(cfg, "config_path", "") or "").strip()
    if cfg_path:
        cmd.extend(["--config", cfg_path])

    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if cmd_malformed:
        env.pop("BQAA_ACCESS_TOKEN_COMMAND", None)
    elif cleaned_cmd:
        env["BQAA_ACCESS_TOKEN_COMMAND"] = shlex.join(cleaned_cmd)
    # The detached drainer resolves config without a workspace, so it gets this
    # caller's endpoint, which a project rule may set, only as BQAA_HTTP_ENDPOINT
    # (which the config reads above "defaults"). BQAA_BIGQUERY_API_BASE is left
    # as it is: the drainer's client puts it above that endpoint, as this
    # caller's does (see bigquery_rest.resolve_api_base).
    cfg_ep = getattr(cfg, "http_endpoint", None)
    cleaned_ep = cfg_ep.strip().rstrip("/") if isinstance(cfg_ep, str) else ""
    if cleaned_ep:
        env["BQAA_HTTP_ENDPOINT"] = cleaned_ep

    cfg_exp = getattr(cfg, "partition_expiration_days", None)
    valid_exp: int | None = None
    if (
        isinstance(cfg_exp, int)
        and not isinstance(cfg_exp, bool)
        and 1 <= cfg_exp <= 36_500
    ):
        valid_exp = cfg_exp
        env["BQAA_PARTITION_EXPIRATION_DAYS"] = str(cfg_exp)
    else:
        env.pop("BQAA_PARTITION_EXPIRATION_DAYS", None)

    # The detached drainer resolves config without a workspace, so ``projects``
    # rules cannot apply there. Forward this caller's effective destination,
    # auto-create setting, and retention explicitly. Envelopes that record their
    # own destination metadata still take precedence over these values.
    for env_key, attr in (
        ("BQAA_PROJECT_ID", "gcp_project"),
        ("BQAA_DATASET", "dataset"),
        ("BQAA_TABLE", "table"),
    ):
        value = str(getattr(cfg, attr, "") or "").strip()
        if value:
            env[env_key] = value
    if hasattr(cfg, "auto_create_table"):
        env["BQAA_AUTO_CREATE_TABLE"] = (
            "true" if bool(getattr(cfg, "auto_create_table")) else "false"
        )
    if hasattr(cfg, "partition_expiration_days"):
        cmd.extend(
            [
                "--partition-expiration-days",
                str(valid_exp) if valid_exp is not None else "none",
            ]
        )

    # The transport too, which a project rule may set: the drainer reads these
    # variables above "defaults". A load-job drainer runs until the batch of the
    # oldest row is due, and one that ends with rows still waiting starts the
    # next while the config file stays as it was (see _start_successor).
    if str(getattr(cfg, "transport", "") or "") == "load_job":
        interval = _load_job_interval_s(cfg)
        env["BQAA_TRANSPORT"] = "load_job"
        env["BQAA_LOAD_JOB_INTERVAL_S"] = str(interval)
        env["BQAA_LOAD_JOB_MAX_BYTES"] = str(_load_job_max_bytes(cfg))
        env["BQAA_LOAD_JOB_PROJECT"] = str(
            getattr(cfg, "load_job_project", "") or ""
        ).strip()
        stamp = _config_stamp(cfg_path)
        if stamp:
            env[_CONFIG_STAMP_ENV] = stamp
        else:
            env.pop(_CONFIG_STAMP_ENV, None)
        cmd.extend(
            ["--deadline", str(float(max(_LOAD_JOB_MIN_DEADLINE_S, interval + 300)))]
        )
    else:
        env["BQAA_TRANSPORT"] = "insert_all"
        for env_key in (
            "BQAA_LOAD_JOB_INTERVAL_S",
            "BQAA_LOAD_JOB_MAX_BYTES",
            "BQAA_LOAD_JOB_PROJECT",
            _CONFIG_STAMP_ENV,
        ):
            env.pop(env_key, None)

    _spawn_detached(cmd, env)
    return True


def _parse_optional_retention_days(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value if 1 <= value <= 36_500 else None
    if isinstance(value, str):
        s = value.strip()
        if s and len(s) <= 10 and s.isascii() and s.isdigit():
            n = int(s)
            return n if 1 <= n <= 36_500 else None
    return None


def _parse_retention_flag(value: str) -> int | None:
    """``argparse`` type for ``--partition-expiration-days``; ``none``/``off`` clear it."""
    stripped = str(value).strip()
    if stripped.lower() in ("", "none", "off"):
        return None
    parsed = _parse_optional_retention_days(stripped)
    if parsed is None:
        raise argparse.ArgumentTypeError(
            "expected an integer in 1..36500, or 'none' to clear"
        )
    return parsed


def _code_names_parameter(fn: Any, name: str) -> bool:
    """Return True if ``fn``'s code object declares ``name`` as a named parameter."""
    try:
        target = inspect.unwrap(getattr(fn, "__func__", fn))
        code = getattr(target, "__code__", None)
        if code is None:
            return False
        start = int(getattr(code, "co_posonlyargcount", 0))
        stop = int(code.co_argcount) + int(code.co_kwonlyargcount)
        return name in tuple(code.co_varnames[start:stop])
    except Exception:
        return False


# Answers of ``_client_accepts_partition_expiration`` keyed by the underlying
# ``insert_rows`` function. Weak keys let short-lived clients and their classes
# be garbage-collected.
_ACCEPTS_RETENTION_CACHE: weakref.WeakKeyDictionary[Any, bool] = weakref.WeakKeyDictionary()


def _client_accepts_partition_expiration(client: Any) -> bool:
    """Return True if ``client.insert_rows`` names a ``partition_expiration_days`` parameter.

    Only a named (positional-or-keyword or keyword-only) parameter counts. A bare
    ``**kwargs`` does not: a pass-through wrapper around an older client would
    forward the keyword and fail with ``TypeError``. When the signature cannot be
    built (for example, an annotation that cannot be evaluated), fall back to the
    function's code object. The answer is cached per underlying function; a
    callable that cannot be weakly referenced or hashed is inspected every time.
    """
    fn = getattr(client, "insert_rows", None)
    if fn is None:
        return False
    key = getattr(fn, "__func__", fn)
    try:
        return _ACCEPTS_RETENTION_CACHE[key]
    except (KeyError, TypeError):
        pass
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError, NameError, AttributeError):
        accepts = _code_names_parameter(fn, "partition_expiration_days")
    else:
        param = sig.parameters.get("partition_expiration_days")
        accepts = param is not None and param.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        )
    try:
        _ACCEPTS_RETENTION_CACHE[key] = accepts
    except TypeError:
        pass
    return accepts


def _cfg_destination(cfg: Any) -> tuple[str, str, str]:
    """Return ``cfg``'s ``(project, dataset, table)``, defaulting the table name."""
    return (
        str(getattr(cfg, "gcp_project", "") or "").strip(),
        str(getattr(cfg, "dataset", "") or "").strip(),
        str(getattr(cfg, "table", "") or "").strip() or "agent_events",
    )


def _extract_destination(
    envelope: dict[str, Any], cfg: Any
) -> tuple[str, str, str, bool, int | None]:
    """Return ``(project, dataset, table, auto_create, partition_expiration_days)``.

    Envelope destination metadata wins. An envelope written before retention was
    recorded has no ``partition_expiration_days`` key: it inherits the drainer's
    retention only when it targets the drainer's own destination, so a
    ``flush --all`` never applies one destination's retention to another table.
    """
    dest_meta = envelope.get("destination")
    if not isinstance(dest_meta, dict):
        dest_meta = {}
    project = str(dest_meta.get("project") or getattr(cfg, "gcp_project", "") or "").strip()
    dataset = str(dest_meta.get("dataset") or getattr(cfg, "dataset", "") or "").strip()
    table = str(dest_meta.get("table") or getattr(cfg, "table", "agent_events") or "agent_events").strip()
    if "auto_create_table" in dest_meta:
        auto_create = bool(dest_meta["auto_create_table"])
    else:
        auto_create = bool(getattr(cfg, "auto_create_table", True))
    if "partition_expiration_days" in dest_meta:
        partition_exp = _parse_optional_retention_days(
            dest_meta.get("partition_expiration_days")
        )
    elif (project, dataset, table or "agent_events") == _cfg_destination(cfg):
        partition_exp = _parse_optional_retention_days(
            getattr(cfg, "partition_expiration_days", None)
        )
    else:
        partition_exp = None
    return project, dataset, table, auto_create, partition_exp


_CHANGED_ENVELOPE_IDENTITY: tuple[int, int, int, int] = (-1, -1, -1, -1)


def _envelope_identity(path: Path) -> tuple[int, int, int, int] | None:
    """Return a regular-file identity ``(st_dev, st_ino, st_size, st_mtime_ns)`` via lstat."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)


def _unlink_envelope_or_raise(
    env_path: Path,
    stats: dict[str, Any],
    *,
    expected_identity: tuple[int, int, int, int] | None = None,
    expected_raw: bytes | None = None,
) -> bool:
    """Remove a drained or empty envelope only if it still matches what was read.

    Returns ``True`` when the envelope was unlinked or had already vanished
    (ENOENT), and ``False`` when ``env_path`` was replaced (non-regular/symlink,
    changed stat identity, or changed bytes) and must be preserved for a later
    pass. Non-ENOENT ``OSError``s fail closed via ``_SpoolRewriteError``.
    """
    try:
        st = os.lstat(env_path)
    except FileNotFoundError:
        return True
    except OSError as exc:
        stats["last_error"] = _bq_rest.redact_diagnostic(
            f"spool_unlink_error: {exc}", 1000
        )
        raise _SpoolRewriteError(f"spool_unlink_error: {exc}") from exc

    if not stat.S_ISREG(st.st_mode):
        return False

    if expected_identity is not None:
        current_identity = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
        if current_identity != expected_identity:
            return False

    if expected_raw is not None:
        if st.st_size != len(expected_raw):
            return False
        try:
            current_raw = _spool._open_regular_nofollow_read(env_path)
        except OSError as exc:
            if isinstance(exc, FileNotFoundError) or isinstance(
                exc.__cause__, FileNotFoundError
            ):
                return True
            cause_errno = (
                exc.__cause__.errno if isinstance(exc.__cause__, OSError) else exc.errno
            )
            if (
                isinstance(exc, _spool.SpoolSecurityError) and exc.__cause__ is None
            ) or cause_errno in _UNLINK_REPLACED_ERRNOS:
                return False
            stats["last_error"] = _bq_rest.redact_diagnostic(
                f"spool_unlink_error: {exc}", 1000
            )
            raise _SpoolRewriteError(f"spool_unlink_error: {exc}") from exc
        if current_raw != expected_raw:
            return False

    try:
        env_path.unlink()
    except FileNotFoundError:
        return True
    except OSError as exc:
        stats["last_error"] = _bq_rest.redact_diagnostic(
            f"spool_unlink_error: {exc}", 1000
        )
        raise _SpoolRewriteError(f"spool_unlink_error: {exc}") from exc
    return True


def _has_load_claims(dest_dir: Path) -> bool:
    """Return True if ``dest_dir`` holds any ``.load_claim-*`` file left by a crash."""
    try:
        with _spool.open_dir_entries(dest_dir) as entries:
            return any(entry.name.startswith(_LOAD_CLAIM_PREFIX) for entry in entries)
    except OSError:
        return False


def _has_drainer_claims(dest_dir: Path) -> bool:
    """Return True if ``dest_dir`` holds any leftover ``.corrupt_claim-*`` or ``.retry_claim-*``."""
    try:
        with _spool.open_dir_entries(dest_dir) as entries:
            return any(
                entry.name.startswith(_DRAINER_CLAIM_PREFIXES) for entry in entries
            )
    except OSError:
        return False


def _is_safe_pending_name(name: str) -> bool:
    """Return True when ``name`` is a valid single-segment pending envelope filename."""
    if (
        not name
        or name in (".", "..")
        or name.startswith(".")
        or "/" in name
        or "\\" in name
        or "\x00" in name
        or not name.endswith(".json")
    ):
        return False
    return len(name.encode("utf-8", "surrogatepass")) <= 255


def _bounded_claim_name(prefix: str, filename: str) -> str:
    """Build a dot-prefixed claim filename well under the 255-byte NAME_MAX limit."""
    token = secrets.token_hex(8)
    raw = filename.encode("utf-8", "surrogatepass")
    if len(raw) <= 180 and _is_safe_pending_name(filename):
        short = filename
    else:
        digest = hashlib.sha256(raw).hexdigest()[:16]
        short = f"long-{digest}.json"
    return f"{prefix}{token}-{short}"


def _fresh_restored_name(target_name: str, *, compact: int | bool = False) -> str:
    """Build a unique pending filename under 255 bytes for non-clobber restoration.

    Files of ``spool.enqueue_rows`` (including ``.s-*`` split children and prior
    ``.r-*`` recoveries) keep their numeric stem as ``<stem>.r-<token>.json`` so
    they stay ordered ahead of later imports and before their split children.
    """
    level = int(compact)
    token = secrets.token_hex(2 if level else 8)
    if level < 2:
        spooled = _SPOOLED_NAME_RE.match(target_name)
        if spooled is not None:
            base = _SPOOLED_RECOVERED_SUFFIX_RE.sub("", spooled.group(1))
            if len(base.encode("utf-8")) <= 192:
                return f"{base}.r-{token}.json"
    if level:
        return f"r-{token}.json"
    raw = target_name.encode("utf-8", "surrogatepass")
    if len(raw) <= 180 and _is_safe_pending_name(target_name):
        return f"restored-{token}-{target_name}"
    return f"restored-{token}.json"


def _retry_claim_target_name(target_name: str) -> str:
    """Build a non-colliding retry-claim target preserving numeric spool order."""
    if _SPOOLED_NAME_RE.match(target_name) is not None:
        for compact in (0, 1):
            candidate = _fresh_restored_name(target_name, compact=compact)
            if len(candidate.encode("utf-8")) <= 180:
                return candidate
    return f"retry-{secrets.token_hex(8)}.json"


def _parse_drainer_claim_name(claim_name: str) -> str:
    """Recover the original safe pending filename from a drainer claim name, or ``""``."""
    for prefix in _DRAINER_CLAIM_PREFIXES:
        if claim_name.startswith(prefix):
            rest = claim_name[len(prefix) :]
            token, sep, tail = rest.partition("-")
            if (
                sep
                and 16 <= len(token) <= 32
                and all(ch in "0123456789abcdef" for ch in token.lower())
                and _is_safe_pending_name(tail)
            ):
                return tail
            return ""
    return ""


def _same_inode(a: Path, b: Path) -> bool:
    try:
        sa, sb = os.lstat(a), os.lstat(b)
    except OSError:
        return False
    return sa.st_ino == sb.st_ino and sa.st_dev == sb.st_dev and sa.st_ino != 0


def _link_nofollow(src: Path, dst: Path) -> None:
    if os.link in getattr(os, "supports_follow_symlinks", ()):
        os.link(str(src), str(dst), follow_symlinks=False)
    else:
        os.link(str(src), str(dst))


def _claim_pending_file(
    dest_dir: Path, filename: str, *, prefix: str
) -> Path | None:
    """Atomically rename a regular owned pending file to a bounded dot-prefixed claim."""
    src = dest_dir / filename
    try:
        st = os.lstat(src)
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise _spool.SpoolSecurityError(f"Refusing non-regular file: {src}")
    euid = _spool._euid()
    if euid is not None and st.st_uid != euid:
        raise _spool.SpoolSecurityError(f"File {src} owned by another uid")
    dst = dest_dir / _bounded_claim_name(prefix, filename)
    try:
        os.replace(str(src), str(dst))
    except FileNotFoundError:
        return None
    return dst


def _restore_claimed_envelope(src_claim: Path, orig_path: Path | None) -> Path:
    """Restore a claimed envelope to pending without ever overwriting ``orig_path``.

    Refuses symlinks, non-regular files, and foreign-owned claim files. Uses
    ``os.link(..., follow_symlinks=False)`` where supported; on POSIX
    filesystems without hard-link support, falls back directly to a fresh unique
    pending filename rather than a TOCTOU ``lexists -> rename``.
    """
    st = os.lstat(src_claim)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise _spool.SpoolSecurityError(f"Refusing non-regular claim file: {src_claim}")
    euid = _spool._euid()
    if euid is not None and st.st_uid != euid:
        raise _spool.SpoolSecurityError(f"Claim file {src_claim} owned by another uid")
    dest = src_claim.parent
    target_name = (
        orig_path.name
        if orig_path is not None
        else _parse_drainer_claim_name(src_claim.name)
    )
    preferred = (
        dest / target_name
        if orig_path is not None and _is_safe_pending_name(target_name)
        else None
    )
    if preferred is not None:
        try:
            _link_nofollow(src_claim, preferred)
        except FileExistsError:
            if _same_inode(src_claim, preferred):
                try:
                    os.unlink(str(src_claim))
                except FileNotFoundError:
                    pass
                _spool._fsync_dir(dest)
                return preferred
        except OSError as exc:
            if (
                exc.errno not in _LINK_UNSUPPORTED_ERRNOS
                and exc.errno != errno.ENAMETOOLONG
                and os.name != "nt"
            ):
                raise
            if os.name == "nt":
                try:
                    os.rename(str(src_claim), str(preferred))
                except FileExistsError:
                    pass
                except OSError as exc2:
                    if isinstance(exc2, FileNotFoundError):
                        if not os.path.lexists(src_claim):
                            raise
                    elif exc2.errno != errno.ENAMETOOLONG:
                        raise
                else:
                    _spool._fsync_dir(dest)
                    return preferred
        else:
            try:
                os.unlink(str(src_claim))
            except FileNotFoundError:
                pass
            _spool._fsync_dir(dest)
            return preferred
    compact = 0
    for _ in range(12):
        fresh = dest / _fresh_restored_name(target_name, compact=compact)
        if os.path.lexists(fresh):
            continue
        try:
            os.rename(str(src_claim), str(fresh))
        except FileExistsError:
            continue
        except OSError as exc:
            if (
                isinstance(exc, FileNotFoundError) or exc.errno == errno.ENAMETOOLONG
            ) and os.path.lexists(src_claim) and compact < 2:
                compact += 1
                continue
            raise
        _spool._fsync_dir(dest)
        return fresh
    raise OSError(errno.EEXIST, f"Could not restore claimed file: {src_claim}")


def _try_restore_claimed_envelope(src_claim: Path, orig_path: Path | None) -> Path | None:
    """Best-effort claim restoration used while already handling an error."""
    try:
        return _restore_claimed_envelope(src_claim, orig_path)
    except OSError:
        return None


def _pending_file_inodes(dest_dir: Path) -> set[tuple[int, int]]:
    """Return ``(st_dev, st_ino)`` pairs for visible regular ``.json`` pending files."""
    inodes: set[tuple[int, int]] = set()
    with _spool.open_dir_entries(dest_dir) as entries:
        for entry in entries:
            name = entry.name
            if name.startswith(".") or not name.endswith(".json"):
                continue
            try:
                st = os.lstat(dest_dir / name)
            except OSError:
                continue
            if not stat.S_ISLNK(st.st_mode) and stat.S_ISREG(st.st_mode) and st.st_ino != 0:
                inodes.add((st.st_dev, st.st_ino))
    return inodes


def _recover_drainer_claims(
    dest_dir: Path, *, claim_names: Sequence[str] | None = None
) -> int:
    """Restore any leftover ``.corrupt_claim-*`` or ``.retry_claim-*`` files to pending."""
    if claim_names is None:
        with _spool.open_dir_entries(dest_dir) as entries:
            names = sorted(
                entry.name
                for entry in entries
                if entry.name.startswith(_DRAINER_CLAIM_PREFIXES)
            )
    else:
        names = sorted(
            name for name in claim_names if name.startswith(_DRAINER_CLAIM_PREFIXES)
        )
    if not names:
        return 0
    pending_inodes = _pending_file_inodes(dest_dir)
    euid = _spool._euid()
    recovered = 0
    for name in names:
        claim_path = dest_dir / name
        try:
            st = os.lstat(claim_path)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise _spool.SpoolSecurityError(
                f"Refusing non-regular claim file: {claim_path}"
            )
        if euid is not None and st.st_uid != euid:
            raise _spool.SpoolSecurityError(
                f"Claim file {claim_path} owned by another uid"
            )
        if st.st_ino != 0 and (st.st_dev, st.st_ino) in pending_inodes:
            try:
                os.unlink(claim_path)
            except FileNotFoundError:
                pass
            _spool._fsync_dir(dest_dir)
            recovered += 1
            continue
        target_name = _parse_drainer_claim_name(name)
        orig_path = dest_dir / target_name if target_name else None
        _restore_claimed_envelope(claim_path, orig_path)
        recovered += 1
    return recovered


def _envelope_dest_key(env: Mapping[str, Any]) -> tuple[Any, ...]:
    dest = env.get("destination")
    if isinstance(dest, Mapping):
        project = (
            dest.get("project")
            if dest.get("project") is not None
            else dest.get("gcp_project")
        )
        return (
            project,
            dest.get("dataset"),
            dest.get("table"),
            dest.get("location"),
        )
    project = (
        env.get("project")
        if env.get("project") is not None
        else env.get("gcp_project")
    )
    return (
        project,
        env.get("dataset"),
        env.get("table"),
        env.get("location"),
    )


# Replay/quarantine authorization fields that control whether batch_exporter
# treats an envelope as explicitly authorized to bypass already-handled dedup
# (matches batch_exporter._SENT_ALIKE_KEYS aside from "destination").
_RETRY_SHED_AUTH_KEYS: tuple[str, ...] = (
    "replayed_from",
    "replayed_origins",
    "replayed_job_ids",
    "quarantined_at",
    "job_id",
    "transcript_import",
    "superseded_event_ids",
)


def _shed_already_published_rows(
    updated: Mapping[str, Any], concurrent_raw: bytes | None
) -> dict[str, Any] | None:
    """Remove retry rows already present in a concurrently republished envelope.

    Uses multiplicity-preserving counts and returns ``None`` when every retry
    row (and any pending dead-letters) is already covered by ``concurrent_raw``,
    or the (possibly trimmed) envelope dict to publish under a fresh pending
    filename.
    """
    if concurrent_raw is None:
        return dict(updated)
    try:
        theirs = json.loads(concurrent_raw.decode("utf-8"))
    except Exception:
        return dict(updated)
    if (
        not isinstance(theirs, dict)
        or updated.get("dry_run")
        or theirs.get("dry_run")
        or _envelope_dest_key(updated) != _envelope_dest_key(theirs)
    ):
        return dict(updated)
    if any(
        (key in updated) != (key in theirs) or updated.get(key) != theirs.get(key)
        for key in _RETRY_SHED_AUTH_KEYS
    ):
        return dict(updated)
    mine_rows = updated.get("rows")
    their_rows = theirs.get("rows")
    if not isinstance(mine_rows, list) or not isinstance(their_rows, list):
        return dict(updated)
    there: collections.Counter[str] = collections.Counter(
        json.dumps(r, sort_keys=True) for r in their_rows
    )
    left_rows = []
    for r in mine_rows:
        key = json.dumps(r, sort_keys=True)
        if there[key] > 0:
            there[key] -= 1
        else:
            left_rows.append(r)
    mine_dl = updated.get("pending_dead_letters")
    their_dl = theirs.get("pending_dead_letters")
    if isinstance(mine_dl, list) and isinstance(their_dl, list):
        there_dl: collections.Counter[str] = collections.Counter(
            json.dumps(entry, sort_keys=True) for entry in their_dl
        )
        left_dl = []
        for entry in mine_dl:
            key = json.dumps(entry, sort_keys=True)
            if there_dl[key] > 0:
                there_dl[key] -= 1
            else:
                left_dl.append(entry)
    else:
        left_dl = list(mine_dl) if isinstance(mine_dl, list) else []
    if not left_rows and not left_dl:
        return None
    trimmed = dict(updated)
    trimmed["rows"] = left_rows
    if left_dl:
        trimmed["pending_dead_letters"] = left_dl
    else:
        trimmed.pop("pending_dead_letters", None)
    return trimmed


def _rewrite_screened_envelope(
    dest_dir: Path,
    env_path: Path,
    updated: Mapping[str, Any],
    *,
    expected_identity: tuple[int, int, int, int] | None,
    expected_raw: bytes | None,
) -> bool:
    """Single-visible-copy claim/replace/give-back rewrite for retry envelopes.

    Stages ``updated`` in a dot-prefixed temp file first, claims ``env_path``
    by rename into a dot-prefixed claim file, verifies identity and bytes, and
    only replaces the claim on an exact match so at most one visible ``.json``
    copy exists at any instant. On concurrent replacement (for example, outbox
    recovery before or after claim), sheds any rows already present in the
    replacement before publishing only unshed rows under a fresh pending
    filename.
    Returns ``True`` when ``env_path`` was unchanged and rewritten in place,
    ``False`` when ``env_path`` was concurrently replaced or removed.
    """
    _spool.ensure_secure_dir(dest_dir, root_boundary=dest_dir)
    content = json.dumps(updated, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    stem = hashlib.sha256(env_path.name.encode("utf-8", "surrogatepass")).hexdigest()[:16]
    staged_name = f".retry_stage-{stem}-{secrets.token_hex(4)}.tmp"
    staged: Path | None = _spool._write_bytes_atomic(dest_dir, staged_name, content)
    try:
        try:
            claim = _claim_pending_file(
                dest_dir, env_path.name, prefix=_RETRY_CLAIM_PREFIX
            )
        except _spool.SpoolSecurityError:
            # env_path became a symlink / non-regular / foreign file: leave it
            # untouched and promote retry rows to a recoverable .retry_claim-*
            # before restoring so a crash or OSError cannot lose them.
            assert staged is not None
            own_claim = dest_dir / _bounded_claim_name(
                _RETRY_CLAIM_PREFIX, _retry_claim_target_name(env_path.name)
            )
            os.replace(str(staged), str(own_claim))
            staged = None
            _spool._fsync_dir(dest_dir)
            _restore_claimed_envelope(own_claim, None)
            return False
        if claim is None:
            return False
        claim_id = _envelope_identity(claim)
        id_matches = expected_identity is None or (
            claim_id is not None and claim_id == expected_identity
        )
        try:
            claimed_raw = _spool._open_regular_nofollow_read(claim)
        except OSError:
            _try_restore_claimed_envelope(claim, env_path)
            raise
        bytes_match = expected_raw is None or claimed_raw == expected_raw
        if id_matches and bytes_match:
            assert staged is not None
            try:
                os.replace(str(staged), str(claim))
            except OSError:
                _try_restore_claimed_envelope(claim, env_path)
                raise
            staged = None
            concurrent_exists = False
            try:
                _link_nofollow(claim, env_path)
            except FileExistsError:
                concurrent_exists = True
            except OSError as exc:
                if exc.errno not in _LINK_UNSUPPORTED_ERRNOS and os.name != "nt":
                    _try_restore_claimed_envelope(claim, env_path)
                    raise
                if os.name == "nt":
                    try:
                        os.rename(str(claim), str(env_path))
                    except FileExistsError:
                        concurrent_exists = True
                    else:
                        _spool._fsync_dir(dest_dir)
                        return True
                elif os.path.lexists(env_path):
                    concurrent_exists = True
                else:
                    _restore_claimed_envelope(claim, None)
                    return True
            else:
                try:
                    os.unlink(str(claim))
                except OSError:
                    pass
                _spool._fsync_dir(dest_dir)
                return True

            # Another writer placed a file at env_path while we held claim.
            assert concurrent_exists
            try:
                concurrent_raw: bytes | None = _spool._open_regular_nofollow_read(env_path)
            except OSError:
                concurrent_raw = None
            to_publish = _shed_already_published_rows(updated, concurrent_raw)
            if to_publish is None:
                try:
                    os.unlink(str(claim))
                except FileNotFoundError:
                    pass
                _spool._fsync_dir(dest_dir)
                return False
            new_content = json.dumps(
                to_publish, separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8")
            if new_content != content:
                trimmed_name = f".retry_stage-{stem}-{secrets.token_hex(4)}.tmp"
                trimmed_staged = _spool._write_bytes_atomic(dest_dir, trimmed_name, new_content)
                try:
                    os.replace(str(trimmed_staged), str(claim))
                except BaseException:
                    try:
                        os.unlink(str(trimmed_staged))
                    except OSError:
                        pass
                    raise
            _restore_claimed_envelope(claim, None)
            return False

        # Concurrent replacement happened before claim: shed already-covered
        # rows in memory first, then promote unshed retry rows into a
        # recoverable .retry_claim-* before trimming and restoring their file
        # so neither a crash nor a subsequent OSError (including ENOSPC during
        # trim) can lose retry rows.
        to_publish = _shed_already_published_rows(updated, claimed_raw)
        if to_publish is None:
            _restore_claimed_envelope(claim, env_path)
            return False
        assert staged is not None
        own_claim = dest_dir / _bounded_claim_name(
            _RETRY_CLAIM_PREFIX, _retry_claim_target_name(env_path.name)
        )
        try:
            os.replace(str(staged), str(own_claim))
            staged = None
            _spool._fsync_dir(dest_dir)
        except BaseException:
            _try_restore_claimed_envelope(claim, env_path)
            raise
        new_content = json.dumps(
            to_publish, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        if new_content != content:
            trimmed_name = f".retry_stage-{stem}-{secrets.token_hex(4)}.tmp"
            try:
                trimmed_staged = _spool._write_bytes_atomic(
                    dest_dir, trimmed_name, new_content
                )
            except BaseException:
                _try_restore_claimed_envelope(claim, env_path)
                raise
            try:
                os.replace(str(trimmed_staged), str(own_claim))
                _spool._fsync_dir(dest_dir)
            except BaseException:
                try:
                    os.unlink(str(trimmed_staged))
                except OSError:
                    pass
                _try_restore_claimed_envelope(claim, env_path)
                raise
        _restore_claimed_envelope(claim, env_path)
        _restore_claimed_envelope(own_claim, None)
        return False
    finally:
        if staged is not None:
            try:
                os.unlink(str(staged))
            except OSError:
                pass


def _has_active_load_job(dest_dir: Path) -> bool:
    """Return True when ``dest_dir`` has a readable, active (non-delegated) load-job manifest."""
    in_flight = load_job_in_flight(dest_dir)
    return (
        in_flight is not None
        and in_flight["state"] in _LOAD_JOB_STATES
        and in_flight["state"] != "delegated"
    )


def _step_unreadable_backoff(
    env_path: Path,
    unreadable_backoff: dict[Path, tuple[int, float]] | None,
) -> float:
    """Advance per-file exponential backoff for an unreadable envelope and return its wake time."""
    prev_attempts = (
        unreadable_backoff[env_path][0]
        if unreadable_backoff is not None and env_path in unreadable_backoff
        else 0
    )
    new_attempts = prev_attempts + 1
    retry_at_mono = time.monotonic() + compute_backoff_s(new_attempts)
    if unreadable_backoff is not None:
        unreadable_backoff[env_path] = (new_attempts, retry_at_mono)
    return retry_at_mono


def _parse_corrupt_envelope_error(env_path: Path, raw: bytes) -> str | None:
    """Return a corrupt-envelope error message if ``raw`` is not a JSON object, else ``None``."""
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        return str(exc)
    if not isinstance(parsed, dict):
        return f"Envelope {env_path.name} is not a JSON object"
    return None


def _quarantine_corrupt_envelope_by_claim(
    live_path: Path,
    dest_dir: Path,
    *,
    once: bool,
    stats: dict[str, Any],
    unreadable_backoff: dict[Path, tuple[int, float]] | None,
    mark_screened_change: bool,
) -> float | None:
    """Claim ``live_path`` by rename, re-verify corruption, and quarantine or restore.

    Uses ``lstat``-guarded bounded claim names so symlinks are never renamed,
    long filenames never hit ``ENAMETOOLONG``, and a valid replacement published
    concurrently is restored rather than destroyed.
    """
    try:
        claim_path = _claim_pending_file(
            dest_dir, live_path.name, prefix=_CORRUPT_CLAIM_PREFIX
        )
    except OSError as exc:
        retry_at_mono = _step_unreadable_backoff(live_path, unreadable_backoff)
        stats["files_retried"] += 1
        stats["last_error"] = _bq_rest.redact_diagnostic(
            f"unreadable_envelope: {exc}", 1000
        )
        return retry_at_mono
    if claim_path is None:
        if unreadable_backoff is not None:
            unreadable_backoff.pop(live_path, None)
        return None

    try:
        claim_raw = _spool._open_regular_nofollow_read(claim_path)
    except OSError as exc:
        _try_restore_claimed_envelope(claim_path, live_path)
        retry_at_mono = _step_unreadable_backoff(live_path, unreadable_backoff)
        stats["files_retried"] += 1
        stats["last_error"] = _bq_rest.redact_diagnostic(
            f"unreadable_envelope: {exc}", 1000
        )
        return retry_at_mono

    claim_error = _parse_corrupt_envelope_error(live_path, claim_raw)
    if claim_error is None:
        try:
            _restore_claimed_envelope(claim_path, live_path)
        except OSError as rexc:
            stats["last_error"] = _bq_rest.redact_diagnostic(
                f"spool_quarantine_error: {rexc}", 1000
            )
            raise _SpoolRewriteError(f"spool_quarantine_error: {rexc}") from rexc
        if unreadable_backoff is not None:
            unreadable_backoff.pop(live_path, None)
        if mark_screened_change and once:
            stats["files_retried"] += 1
            stats["last_error"] = "envelope_changed_during_screening"
        return time.monotonic()

    try:
        _spool.quarantine_corrupt_file(
            dest_dir,
            claim_path,
            claim_error,
            original_name=live_path.name,
        )
    except OSError as qexc:
        _try_restore_claimed_envelope(claim_path, live_path)
        stats["last_error"] = _bq_rest.redact_diagnostic(
            f"spool_quarantine_error: {qexc}", 1000
        )
        raise _SpoolRewriteError(f"spool_quarantine_error: {qexc}") from qexc
    if unreadable_backoff is not None:
        unreadable_backoff.pop(live_path, None)
    stats["files_dead_lettered"] += 1
    stats["last_error"] = _bq_rest.redact_diagnostic(
        f"corrupt_envelope: {claim_error}", 1000
    )
    return None


def _handle_screened_corrupt_file(
    live_path: Path,
    dest_dir: Path,
    *,
    once: bool,
    stats: dict[str, Any],
    unreadable_backoff: dict[Path, tuple[int, float]],
) -> float | None:
    """Quarantine a screened corrupt envelope without ever streaming an unscreened replacement.

    ``screen_envelope_for_streaming`` returns ``action="send"`` with ``envelope=None``
    when the bytes it read were not a JSON object. Claims the file by rename and
    verifies both identity and bytes before quarantining so a concurrent atomic
    replacement with a valid envelope is restored for rescreening rather than
    destroyed.
    """
    try:
        current_raw = _spool._open_regular_nofollow_read(live_path)
    except OSError as exc:
        if isinstance(exc, FileNotFoundError) or isinstance(
            exc.__cause__, FileNotFoundError
        ):
            unreadable_backoff.pop(live_path, None)
            return None
        retry_at_mono = _step_unreadable_backoff(live_path, unreadable_backoff)
        stats["files_retried"] += 1
        stats["last_error"] = _bq_rest.redact_diagnostic(
            f"unreadable_envelope: {exc}", 1000
        )
        return retry_at_mono

    corrupt_error = _parse_corrupt_envelope_error(live_path, current_raw)
    if corrupt_error is None:
        # Atomically replaced by a valid JSON object after screening: leave on disk
        # for full rescreening instead of streaming unscreened or quarantining it.
        unreadable_backoff.pop(live_path, None)
        if once:
            stats["files_retried"] += 1
            stats["last_error"] = "envelope_changed_during_screening"
        return time.monotonic()

    return _quarantine_corrupt_envelope_by_claim(
        live_path,
        dest_dir,
        once=once,
        stats=stats,
        unreadable_backoff=unreadable_backoff,
        mark_screened_change=True,
    )


def _record_streamed_revisions(
    dest_dir: Path,
    batch_mod: Any,
    envelope: Mapping[str, Any],
    destination: tuple[str, str, str, bool, int | None],
    rows: Sequence[Mapping[str, Any]],
) -> None:
    """Record accepted insertAll rows in ``.load_completed.json`` if it already exists."""
    if (
        not rows
        or batch_mod is None
        or bool(envelope.get("dry_run"))
        or not os.path.lexists(dest_dir / _LOAD_COMPLETED_FILENAME)
    ):
        return
    recorder = getattr(batch_mod, "record_streamed_revisions", None)
    if not callable(recorder):
        return
    try:
        recorder(dest_dir, destination, rows, now=time.time)
    except OSError:
        pass


def _process_envelope_file(
    env_path: Path,
    dest_dir: Path,
    cfg: Any,
    client: Any,
    *,
    ignore_backoff: bool,
    max_retry_age_s: int,
    batch_size: int,
    max_batch_bytes: int,
    stats: dict[str, Any],
    unreadable_backoff: dict[Path, tuple[int, float]] | None = None,
    envelope: dict[str, Any] | None = None,
    expected_identity: tuple[int, int, int, int] | None = None,
    expected_raw: bytes | None = None,
    batch_mod: Any = None,
) -> float | None:
    """Process one spool envelope file.

    Returns ``None`` if processed/removed, or a future monotonic timestamp
    (from ``time.monotonic()``) if the file remains deferred for retry.
    When ``envelope`` is supplied (for example, the verified snapshot returned
    by ``batch_exporter.screen_envelope_for_streaming``), processes those exact
    rows without re-reading ``env_path`` from disk.
    """
    screened_handoff = (
        envelope is not None
        or expected_identity is not None
        or expected_raw is not None
    )
    if envelope is None:
        if unreadable_backoff is not None and not ignore_backoff:
            prev_entry = unreadable_backoff.get(env_path)
            if prev_entry is not None and prev_entry[1] > time.monotonic():
                return prev_entry[1]

        def _defer_unreadable(exc: OSError) -> float:
            prev_attempts = (
                unreadable_backoff[env_path][0]
                if unreadable_backoff is not None and env_path in unreadable_backoff
                else 0
            )
            new_attempts = prev_attempts + 1
            retry_at_mono = time.monotonic() + compute_backoff_s(new_attempts)
            if unreadable_backoff is not None:
                unreadable_backoff[env_path] = (new_attempts, retry_at_mono)
            stats["files_retried"] += 1
            stats["last_error"] = _bq_rest.redact_diagnostic(
                f"unreadable_envelope: {exc}", 1000
            )
            return retry_at_mono

        before_id = _envelope_identity(env_path)
        read_raw: bytes | None = None
        try:
            if _spool.read_envelope is _DEFAULT_READ_ENVELOPE:
                read_raw = _spool._open_regular_nofollow_read(env_path)
                parsed = json.loads(read_raw.decode("utf-8"))
                if not isinstance(parsed, dict):
                    raise ValueError(f"Envelope {env_path.name} is not a JSON object")
                envelope = parsed
            else:
                envelope = _spool.read_envelope(env_path)
        except OSError as exc:
            # Leave unreadable files untouched rather than quarantining an empty
            # stub and unlinking unread data.
            return _defer_unreadable(exc)
        except Exception:
            return _quarantine_corrupt_envelope_by_claim(
                env_path,
                dest_dir,
                once=False,
                stats=stats,
                unreadable_backoff=unreadable_backoff,
                mark_screened_change=False,
            )
        after_id = _envelope_identity(env_path)
        if before_id is not None and before_id == after_id:
            expected_identity = before_id
            if read_raw is not None:
                expected_raw = read_raw
        else:
            expected_identity = _CHANGED_ENVELOPE_IDENTITY

    if unreadable_backoff is not None:
        unreadable_backoff.pop(env_path, None)

    if bool(envelope.get("dry_run")):
        raise _DryRunEnvelopeError(f"Dry-run envelope detected: {env_path.name}")

    now_wall = time.time()
    next_attempt_at = float(envelope.get("next_attempt_at") or 0.0)
    if not ignore_backoff and next_attempt_at > now_wall:
        return time.monotonic() + (next_attempt_at - now_wall)

    raw_rows = envelope.get("rows")
    rows: list[dict[str, Any]] = list(raw_rows) if isinstance(raw_rows, list) else []
    pending_dl_entries: list[dict[str, Any]] = []
    raw_pending_dl = envelope.get("pending_dead_letters")
    if isinstance(raw_pending_dl, list):
        for dl_entry in raw_pending_dl:
            if (
                isinstance(dl_entry, dict)
                and isinstance(dl_entry.get("rows"), list)
                and dl_entry["rows"]
            ):
                pending_dl_entries.append(dict(dl_entry))
    if not rows and not pending_dl_entries:
        if _unlink_envelope_or_raise(
            env_path,
            stats,
            expected_identity=expected_identity,
            expected_raw=expected_raw,
        ):
            stats["files_drained"] += 1
            return None
        return time.monotonic()

    enqueued_at = float(envelope.get("enqueued_at") or now_wall)
    attempts = int(envelope.get("attempts") or 0)
    remaining_for_retry: list[dict[str, Any]] = []
    remaining_dead_letters: list[dict[str, Any]] = []
    batch_error: str | None = None

    # Flush any previously rejected rows whose dead-letter write failed before
    # touching BigQuery, so already-accepted rows are never resent.
    for dl_idx, dl_entry in enumerate(pending_dl_entries):
        dl_rows = dl_entry["rows"]
        dl_reason = str(dl_entry.get("reason") or "rejected")
        raw_errs = dl_entry.get("row_errors")
        dl_row_errors: dict[int, str] | None = None
        if isinstance(raw_errs, Mapping):
            dl_row_errors = {}
            for k, v in raw_errs.items():
                try:
                    dl_row_errors[int(k)] = str(v)
                except (TypeError, ValueError):
                    continue
        try:
            _spool.quarantine_rows(
                dest_dir,
                envelope,
                dl_rows,
                dl_reason,
                row_errors=dl_row_errors,
            )
        except OSError as exc:
            remaining_dead_letters.extend(pending_dl_entries[dl_idx:])
            remaining_for_retry.extend(rows)
            batch_error = f"dead_letter_write_error: {exc}"
            rows = []
            break
        stats["rows_dead_lettered"] += len(dl_rows)
        stats["files_dead_lettered"] += 1
        dl_detail = (
            next((v for v in dl_row_errors.values() if v), dl_reason)
            if dl_row_errors
            else dl_reason
        )
        batch_error = batch_error or dl_detail

    if rows and attempts > 0 and max_retry_age_s > 0 and (now_wall - enqueued_at) > max_retry_age_s:
        age_reason = f"max_retry_age_exceeded ({int(now_wall - enqueued_at)}s > {max_retry_age_s}s)"
        try:
            _spool.quarantine_rows(dest_dir, envelope, rows, age_reason)
        except OSError as exc:
            remaining_dead_letters.append({"reason": age_reason, "row_errors": {}, "rows": rows})
            batch_error = f"dead_letter_write_error: {exc}"
        else:
            stats["rows_dead_lettered"] += len(rows)
            stats["files_dead_lettered"] += 1
            batch_error = "max_retry_age_exceeded"
        rows = []

    partition_exp: int | None = None
    if rows:
        project, dataset, table, auto_create, partition_exp = _extract_destination(
            envelope, cfg
        )
        if not project or not dataset or not table:
            dest_reason = "missing_destination (project, dataset, or table is empty)"
            try:
                _spool.quarantine_rows(dest_dir, envelope, rows, dest_reason)
            except OSError as exc:
                remaining_dead_letters.append({"reason": dest_reason, "row_errors": {}, "rows": rows})
                batch_error = f"dead_letter_write_error: {exc}"
            else:
                stats["rows_dead_lettered"] += len(rows)
                stats["files_dead_lettered"] += 1
                batch_error = "missing_destination"
            rows = []

    sub_batches = (
        _spool.split_rows_into_batches(
            rows, batch_size=batch_size, max_batch_bytes=max_batch_bytes
        )
        if rows
        else []
    )
    last_accepted_pos: dict[str, int] = {}
    retry_entries: list[tuple[int, dict[str, Any]]] = []
    had_partial_retry = False
    row_offset = 0

    def _append_retry_tail(
        start_offset: int, batches: Sequence[Sequence[dict[str, Any]]]
    ) -> None:
        pos = start_offset
        for tail_batch in batches:
            for tail_row in tail_batch:
                retry_entries.append((pos, tail_row))
                pos += 1

    for batch_idx, sub_rows in enumerate(sub_batches):
        batch_offset = row_offset
        row_offset += len(sub_rows)
        insert_kwargs: dict[str, Any] = {"auto_create_table": auto_create}
        if _client_accepts_partition_expiration(client):
            insert_kwargs["partition_expiration_days"] = partition_exp
        outcome = client.insert_rows(
            project,
            dataset,
            table,
            sub_rows,
            **insert_kwargs,
        )

        if outcome.kind == "ok":
            stats["rows_sent"] += len(sub_rows)
            for idx, row in enumerate(sub_rows):
                event_id = row.get("event_id") if isinstance(row, Mapping) else None
                if isinstance(event_id, str) and event_id:
                    last_accepted_pos[event_id] = batch_offset + idx
            _record_streamed_revisions(
                dest_dir,
                batch_mod,
                envelope,
                (project, dataset, table, auto_create, partition_exp),
                sub_rows,
            )
            continue

        if outcome.kind == "partial":
            rejected_list: list[dict[str, Any]] = []
            rejected_errs: dict[int, str] = {}
            accepted_rows: list[dict[str, Any]] = []
            for idx, row in enumerate(sub_rows):
                event_id = row.get("event_id") if isinstance(row, Mapping) else None
                valid_id = event_id if isinstance(event_id, str) and event_id else None
                if idx in outcome.rejected_rows:
                    rejected_errs[len(rejected_list)] = outcome.rejected_rows[idx]
                    rejected_list.append(row)
                elif idx in outcome.retry_rows:
                    retry_entries.append((batch_offset + idx, row))
                else:
                    stats["rows_sent"] += 1
                    accepted_rows.append(row)
                    if valid_id is not None:
                        last_accepted_pos[valid_id] = batch_offset + idx
            if accepted_rows:
                _record_streamed_revisions(
                    dest_dir,
                    batch_mod,
                    envelope,
                    (project, dataset, table, auto_create, partition_exp),
                    accepted_rows,
                )
            if rejected_list:
                try:
                    _spool.quarantine_rows(
                        dest_dir,
                        envelope,
                        rejected_list,
                        "partial_insert_errors",
                        row_errors=rejected_errs,
                    )
                except OSError as exc:
                    remaining_dead_letters.append({
                        "reason": "partial_insert_errors",
                        "row_errors": {str(k): v for k, v in rejected_errs.items()},
                        "rows": rejected_list,
                    })
                    _append_retry_tail(row_offset, sub_batches[batch_idx + 1 :])
                    batch_error = f"dead_letter_write_error: {exc}"
                    break
                stats["rows_dead_lettered"] += len(rejected_list)
                stats["files_dead_lettered"] += 1
                batch_error = next(iter(rejected_errs.values()), "partial_insert_errors")
            if outcome.retry_rows:
                had_partial_retry = True
            continue

        if outcome.kind == "rejected":
            rej_reason = outcome.message or "rejected"
            try:
                _spool.quarantine_rows(dest_dir, envelope, sub_rows, rej_reason)
            except OSError as exc:
                remaining_dead_letters.append({
                    "reason": rej_reason,
                    "row_errors": {},
                    "rows": list(sub_rows),
                })
                _append_retry_tail(row_offset, sub_batches[batch_idx + 1 :])
                batch_error = f"dead_letter_write_error: {exc}"
                break
            stats["rows_dead_lettered"] += len(sub_rows)
            stats["files_dead_lettered"] += 1
            batch_error = rej_reason
            continue

        # Retryable failure (network, timeout, 408, 429, 5xx, 403 rateLimit,
        # 2xx malformed/HTML, or second 401): keep this sub-batch and any
        # subsequent sub-batches in spool for backoff retry.
        _append_retry_tail(batch_offset, sub_batches[batch_idx:])
        batch_error = outcome.message or "retryable_error"
        break

    if retry_entries:
        if envelope.get("transcript_import") is True and last_accepted_pos:
            for pos, retry_row in retry_entries:
                event_id = retry_row.get("event_id") if isinstance(retry_row, Mapping) else None
                if (
                    isinstance(event_id, str)
                    and event_id
                    and last_accepted_pos.get(event_id, -1) > pos
                ):
                    continue
                remaining_for_retry.append(retry_row)
        else:
            remaining_for_retry.extend(retry_row for _, retry_row in retry_entries)
    if had_partial_retry and remaining_for_retry:
        batch_error = batch_error or "partial_retryable_insert_errors"

    if batch_error:
        stats["last_error"] = _bq_rest.redact_diagnostic(batch_error, 1000)

    if remaining_for_retry or remaining_dead_letters:
        new_attempts = attempts + 1
        backoff_s = compute_backoff_s(new_attempts)
        retry_at_wall = time.time() + backoff_s
        retry_at_mono = time.monotonic() + backoff_s
        updated = dict(envelope)
        updated["attempts"] = new_attempts
        updated["next_attempt_at"] = retry_at_wall
        updated["last_error"] = _bq_rest.redact_diagnostic(batch_error or "retry", 1000)
        updated["rows"] = remaining_for_retry
        if remaining_dead_letters:
            updated["pending_dead_letters"] = remaining_dead_letters
        else:
            updated.pop("pending_dead_letters", None)
        use_claim_rewrite = screened_handoff or (
            fcntl is not None
            and (expected_identity is not None or expected_raw is not None)
        )
        if use_claim_rewrite:
            try:
                rewritten_in_place = _rewrite_screened_envelope(
                    dest_dir,
                    env_path,
                    updated,
                    expected_identity=expected_identity,
                    expected_raw=expected_raw,
                )
            except OSError as exc:
                stats["files_retried"] += 1
                stats["last_error"] = _bq_rest.redact_diagnostic(
                    f"spool_rewrite_error: {exc}", 1000
                )
                raise _SpoolRewriteError(f"spool_rewrite_error: {exc}") from exc
            stats["files_retried"] += 1
            return retry_at_mono if rewritten_in_place else time.monotonic()
        try:
            _spool.write_envelope_atomic(dest_dir, updated, filename=env_path.name)
        except OSError as exc:
            stats["files_retried"] += 1
            stats["last_error"] = _bq_rest.redact_diagnostic(
                f"spool_rewrite_error: {exc}", 1000
            )
            raise _SpoolRewriteError(f"spool_rewrite_error: {exc}") from exc
        stats["files_retried"] += 1
        return retry_at_mono

    if _unlink_envelope_or_raise(
        env_path,
        stats,
        expected_identity=expected_identity,
        expected_raw=expected_raw,
    ):
        stats["files_drained"] += 1
        return None
    return time.monotonic()


def _new_drain_stats(dest_dir: Path, *, load_job: bool = False) -> dict[str, Any]:
    """Return the per-destination result skeleton shared by every drain path.

    With ``load_job``, it also holds the counters of the batch exporter
    (_LOAD_JOB_COUNTERS) at 0.
    """
    stats: dict[str, Any] = {
        "outcome": "idle",
        "dest_dir": str(dest_dir),
        "rows_sent": 0,
        "rows_dead_lettered": 0,
        "files_drained": 0,
        "files_retried": 0,
        "files_dead_lettered": 0,
        "pending_remaining": 0,
        "pending_count_complete": True,
        "scan_timed_out": False,
        "last_error": None,
    }
    if load_job:
        stats.update(dict.fromkeys(_LOAD_JOB_COUNTERS, 0))
    return stats


def validate_wait_timeout_s(value: Any) -> float:
    """Return ``value`` as a lock-wait budget in seconds, or raise ``ValueError``.

    Accepts only finite, non-negative ints and floats (never ``bool``): an
    infinite budget would wait forever, and a NaN deadline never expires.
    """
    seconds: float | None = None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            seconds = float(value)
        except OverflowError:
            seconds = None
    if seconds is None or not math.isfinite(seconds) or seconds < 0:
        shown = repr(value)
        if len(shown) > 40:
            shown = shown[:37] + "..."
        raise ValueError(f"timeout must be a finite number of seconds >= 0, got {shown}")
    # abs() folds -0.0 into 0.0.
    return abs(seconds)


def _export_pass(
    batch_mod: Any,
    pending: list[Path],
    dest_dir: Path,
    cfg: Any,
    client: Any,
    stats: dict[str, Any],
    *,
    load_job: bool,
    deadline: float,
    max_retry_age_s: int,
    force: bool,
    ignore_backoff: bool,
) -> Any:
    """One call of batch_exporter.process_pending; the caller holds the lock of ``dest_dir``."""
    return batch_mod.process_pending(
        pending,
        dest_dir,
        cfg,
        client,
        enabled=load_job,
        extract_destination=_extract_destination,
        deadline=deadline,
        max_retry_age_s=max_retry_age_s,
        stats=stats,
        force=force,
        ignore_backoff=ignore_backoff,
        now=time.time,
        monotonic=time.monotonic,
        sleep=time.sleep,
    )


def drain_destination(
    dest_dir: Path,
    cfg: Any = None,
    *,
    once: bool = False,
    deadline_s: float = 30.0,
    ignore_backoff: bool = False,
    idle_exit_s: float = DEFAULT_IDLE_EXIT_S,
    client: Any | None = None,
    api_base: str | None = None,
    wait_for_lock: bool = False,
    pre_status_seq: int | None = None,
    pre_status: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Drain spooled envelopes for one destination directory.

    Used both by the detached background worker (``once=False``) and by
    ``bqaa_agy.py flush`` / ``backfill`` (``once=True``).

    With ``wait_for_lock=True`` (``flush --wait``), ``deadline_s`` is one budget
    covering both the wait for a ``.drainer.lock`` that another drainer holds
    and the drain that follows. It must be a finite number of seconds >= 0
    (``ValueError`` otherwise). The result then also carries ``lock_wait_s`` and
    ``lock_wait_timed_out``, and a lock still held at the deadline reports
    ``outcome="locked"`` with ``last_error="lock_wait_timeout"``.

    With transport load_job, or a file of the batch exporter in ``dest_dir``
    (see _LOAD_STATE_FILENAMES), the exporter takes the queue first (see
    batch_exporter.process_pending), and the result also carries
    ``transport``, ``load_job`` and the counters in _LOAD_JOB_COUNTERS. Every
    result of a drain with transport load_job carries those counters. ``once``
    then sends a batch whether it is due or not, and ``outcome="deferred"``
    means rows wait for a batch to come due or its job to end. A manifest
    goes to the exporter even when no file is pending, so that a batch whose
    files are gone is finished; after a pass that leaves it as it was, the
    drain idles instead of asking again. When insertAll takes the last files
    of a batch handed over to it, the exporter drops its manifest in the
    same pass; without ``once``, a flush request stays while other files
    are left, and rows that pass leaves waiting (a batch it sends, or files
    not due yet) make the result ``deferred`` as those of any other pass do.
    """
    dest_dir = Path(dest_dir)
    if _has_unexpanded_tilde(dest_dir):
        raise _spool.SpoolSecurityError(
            f"Refusing spool directory {dest_dir}: unable to resolve home directory"
        )
    wait_budget_s = validate_wait_timeout_s(deadline_s) if wait_for_lock else 0.0
    wait_fields: dict[str, Any] = (
        {"lock_wait_s": 0.0, "lock_wait_timed_out": False} if wait_for_lock else {}
    )
    load_job = str(getattr(cfg, "transport", "") or "") == "load_job"
    try:
        os.lstat(dest_dir)
    except FileNotFoundError:
        return {**_new_drain_stats(dest_dir, load_job=load_job), **wait_fields}

    _spool.ensure_secure_dir(dest_dir, root_boundary=dest_dir)
    if wait_for_lock:
        overall_deadline = time.monotonic() + wait_budget_s
        lock_wait = wait_budget_s
    else:
        overall_deadline = time.monotonic() + max(0.01, float(deadline_s))
        lock_wait = (
            min(2.0, max(0.0, float(deadline_s)))
            if once
            else min(0.15, max(0.0, float(deadline_s)))
        )

    stats: dict[str, Any] = {**_new_drain_stats(dest_dir, load_job=load_job), **wait_fields}

    active_client: Any | None = None
    max_retry_age_s = int(
        getattr(cfg, "max_retry_age_s", DEFAULT_MAX_RETRY_AGE_S)
        or DEFAULT_MAX_RETRY_AGE_S
    )
    batch_size = int(
        getattr(cfg, "batch_size", _spool.DEFAULT_BATCH_SIZE)
        or _spool.DEFAULT_BATCH_SIZE
    )
    max_batch_bytes = int(
        getattr(cfg, "max_batch_bytes", _spool.DEFAULT_MAX_BATCH_BYTES)
        or _spool.DEFAULT_MAX_BATCH_BYTES
    )

    unreadable_backoff: dict[Path, tuple[int, float]] = {}
    persisted_own_counts: dict[str, int] = {}
    peer_merged_counts: dict[str, int] = {}
    preflight_done = False
    pass_num = 0
    while True:
        exited_idle = False
        dry_run_aborted = False
        queue_error = False
        deadline_exceeded = False
        batch_waiting = False
        batch_blocked = False
        saw_flush_request = False
        waited_peer_status: dict[str, Any] | None = None
        observed_pre_status: Mapping[str, Any] | None = None
        peer_had_error = False
        peer_status_applied = False
        waiting = wait_for_lock and pass_num == 0
        observe_peer = (
            wait_for_lock or pre_status is not None or pre_status_seq is not None
        ) and pass_num == 0
        wait_started = 0.0
        observed_pre_seq = 0
        if observe_peer:
            if pre_status is not None:
                observed_pre_status = pre_status
                observed_pre_seq = (
                    _status_seq_from_record(pre_status)
                    if pre_status_seq is None
                    else pre_status_seq
                )
            elif pre_status_seq is not None:
                observed_pre_seq = pre_status_seq
                observed_pre_status = {} if pre_status_seq == 0 else None
            else:
                snap = _read_status_snapshot(dest_dir)
                if snap is None:
                    # Unreadable status before wait: cannot establish a safe baseline.
                    observe_peer = False
                else:
                    observed_pre_status = snap
                    observed_pre_seq = _status_seq_from_record(snap)
        if waiting:
            # Wait for the lock only as long as the shared budget allows.
            wait_started = time.monotonic()
            lock_wait = max(0.0, overall_deadline - wait_started)
        lock_kwargs: dict[str, Any] = {"transport": "load_job"} if load_job else {}
        with acquire_dest_lock(
            dest_dir,
            wait_s=lock_wait if pass_num == 0 else 0.0,
            **lock_kwargs,
        ) as acquired:
            if waiting:
                stats["lock_wait_s"] = round(max(0.0, time.monotonic() - wait_started), 3)
                stats["lock_wait_timed_out"] = not acquired
            if not acquired:
                if pass_num == 0:
                    stats["outcome"] = "locked"
                    if waiting:
                        stats["last_error"] = _LOCK_WAIT_TIMEOUT
                try:
                    stats["pending_remaining"] = len(_spool.list_pending_files(dest_dir))
                except OSError as exc:
                    stats["pending_count_complete"] = False
                    stats["last_error"] = _bq_rest.redact_diagnostic(
                        f"queue_dir_unreadable: {exc}", 1000
                    )
                if pass_num == 0:
                    _persist_drain_status(
                        dest_dir,
                        stats,
                        require_dest_lock_held=True,
                        expected_lease_id=getattr(acquired, "holder_lease_id", ""),
                        deadline=overall_deadline,
                    )
                return stats

            release_dest_lock = getattr(acquired, "release", None)
            holder_lease_id = getattr(acquired, "holder_lease_id", "")
            if observe_peer:
                try:
                    peer_status = _spool.read_drain_status(dest_dir)
                except OSError:
                    peer_status = None
                if isinstance(peer_status, dict):
                    peer_seq = _status_seq_from_record(peer_status)
                    peer_lease = str(peer_status.get("lease_id") or "").strip()
                    if (
                        peer_seq > observed_pre_seq
                        and _peer_status_mergeable(peer_status, pre_status=observed_pre_status)
                        and (
                            peer_status.get("outcome") == "locked"
                            or not holder_lease_id
                            or peer_lease != holder_lease_id
                        )
                    ):
                        waited_peer_status = peer_status

            def _apply_waited_peer_status() -> bool:
                nonlocal peer_had_error, peer_status_applied
                if peer_status_applied or waited_peer_status is None:
                    return peer_had_error
                peer_status_applied = True
                if _merge_peer_status(
                    stats,
                    waited_peer_status,
                    pre_status=observed_pre_status,
                    merged_out=peer_merged_counts,
                ):
                    peer_had_error = True
                return peer_had_error

            initial_pending: list[Path] | None = None
            preflight_flush_marker_id: tuple[int, int, int, int, int] | None = None
            preflight_attempt = 0
            if waiting and time.monotonic() >= overall_deadline:
                # The lock came free just as the budget ran out. Send nothing
                # and let the accounting below count the queue, instead of a
                # preflight scan that would time out and leave it uncounted.
                preflight_done = True
            while not preflight_done:
                preflight_flush_marker_id = _flush_marker_id(dest_dir)
                try:
                    scan = _scan_pending_for_dry_run(dest_dir, deadline=overall_deadline)
                    if scan.drainer_claim_names and not scan.timed_out:
                        recovered = _recover_drainer_claims(
                            dest_dir, claim_names=scan.drainer_claim_names
                        )
                        if recovered > 0:
                            scan = _scan_pending_for_dry_run(
                                dest_dir, deadline=overall_deadline
                            )
                except _spool.SpoolSecurityError as exc:
                    stats["last_error"] = _bq_rest.redact_diagnostic(
                        f"queue_dir_unreadable: {exc}", 1000
                    )
                    stats["pending_count_complete"] = False
                    stats["outcome"] = "error"
                    _apply_waited_peer_status()
                    _persist_drain_status(
                        dest_dir,
                        stats,
                        dest_lock_release=release_dest_lock,
                        lease_id=holder_lease_id,
                        deadline=overall_deadline,
                        peer_merged_counts=peer_merged_counts,
                        peer_had_error=peer_had_error,
                        own_error=True,
                        already_persisted_counts=persisted_own_counts,
                        persisted_counts_out=persisted_own_counts,
                    )
                    return stats
                except OSError as exc:
                    stats["last_error"] = _bq_rest.redact_diagnostic(
                        f"queue_dir_unreadable: {exc}", 1000
                    )
                    remaining_budget = overall_deadline - time.monotonic()
                    preflight_attempt += 1
                    sleep_for = max(0.05, min(compute_backoff_s(preflight_attempt), 2.0))
                    if once or remaining_budget <= 0 or sleep_for >= remaining_budget:
                        stats["pending_count_complete"] = False
                        stats["outcome"] = "error"
                        _apply_waited_peer_status()
                        _persist_drain_status(
                            dest_dir,
                            stats,
                            dest_lock_release=release_dest_lock,
                            lease_id=holder_lease_id,
                            deadline=overall_deadline,
                            peer_merged_counts=peer_merged_counts,
                            peer_had_error=peer_had_error,
                            own_error=True,
                            already_persisted_counts=persisted_own_counts,
                            persisted_counts_out=persisted_own_counts,
                        )
                        return stats
                    time.sleep(sleep_for)
                    continue

                if scan.timed_out:
                    if scan.has_dry_run:
                        stats["dry_run"] = True
                        stats["pending_files"] = scan.pending_count
                    stats["outcome"] = "timeout"
                    stats["last_error"] = "dry_run_scan_timeout"
                    stats["pending_remaining"] = scan.pending_count
                    stats["pending_count_complete"] = False
                    stats["scan_timed_out"] = True
                    _apply_waited_peer_status()
                    _persist_drain_status(
                        dest_dir,
                        stats,
                        dest_lock_release=release_dest_lock,
                        lease_id=holder_lease_id,
                        deadline=overall_deadline,
                        peer_merged_counts=peer_merged_counts,
                        peer_had_error=peer_had_error,
                        own_error=False,
                        already_persisted_counts=persisted_own_counts,
                        persisted_counts_out=persisted_own_counts,
                    )
                    return stats
                if scan.has_dry_run:
                    stats["dry_run"] = True
                    stats["outcome"] = "dry_run"
                    stats["last_error"] = "dry_run_envelope_detected"
                    stats["pending_remaining"] = scan.pending_count
                    stats["pending_files"] = scan.pending_count
                    stats["pending_count_complete"] = True
                    stats["scan_timed_out"] = False
                    _apply_waited_peer_status()
                    _persist_drain_status(
                        dest_dir,
                        stats,
                        dest_lock_release=release_dest_lock,
                        lease_id=holder_lease_id,
                        deadline=overall_deadline,
                        peer_merged_counts=peer_merged_counts,
                        peer_had_error=peer_had_error,
                        own_error=False,
                        already_persisted_counts=persisted_own_counts,
                        persisted_counts_out=persisted_own_counts,
                    )
                    return stats
                initial_pending = scan.pending_files
                preflight_done = True

            if active_client is None:
                active_client = client or _bq_rest.BigQueryRestClient.from_config(
                    cfg, api_base=api_base
                )

            idle_since: float | None = None
            list_error_attempts = 0
            # True after a pass that found no pending file and changed nothing:
            # a manifest left as it was then waits while the drain idles.
            manifest_idle = False

            while True:
                now_mono = time.monotonic()
                if now_mono >= overall_deadline:
                    deadline_exceeded = True
                    break

                if initial_pending is not None:
                    pending = initial_pending
                    initial_pending = None
                    flush_marker_id = preflight_flush_marker_id
                    preflight_flush_marker_id = None
                else:
                    flush_marker_id = _flush_marker_id(dest_dir)
                    try:
                        _recover_drainer_claims(dest_dir)
                        pending = _spool.list_pending_files(dest_dir)
                    except _spool.SpoolSecurityError as exc:
                        stats["last_error"] = _bq_rest.redact_diagnostic(
                            f"queue_dir_unreadable: {exc}", 1000
                        )
                        queue_error = True
                        break
                    except OSError as exc:
                        stats["last_error"] = _bq_rest.redact_diagnostic(
                            f"queue_dir_unreadable: {exc}", 1000
                        )
                        remaining_budget = overall_deadline - time.monotonic()
                        list_error_attempts += 1
                        sleep_for = max(
                            0.05, min(compute_backoff_s(list_error_attempts), 2.0)
                        )
                        if once or remaining_budget <= 0 or sleep_for >= remaining_budget:
                            queue_error = True
                            break
                        time.sleep(sleep_for)
                        continue
                list_error_attempts = 0
                batch_waiting = False
                batch_blocked = False
                had_pending = bool(pending)
                has_claims = _has_load_claims(dest_dir)
                has_manifest = os.path.lexists(dest_dir / _LOAD_MANIFEST_FILENAME)
                if not had_pending and (
                    manifest_idle or (not has_claims and not has_manifest)
                ):
                    if not has_claims and not has_manifest and flush_marker_id is not None:
                        if _clear_flush_marker_if_unchanged(dest_dir, flush_marker_id):
                            saw_flush_request = True
                    if once:
                        break
                    if (
                        saw_flush_request
                        and not has_claims
                        and not has_manifest
                        and _flush_marker_id(dest_dir) is None
                    ):
                        exited_idle = True
                        break
                    if idle_since is None:
                        idle_since = now_mono
                    if (now_mono - idle_since) >= max(0.0, float(idle_exit_s)):
                        exited_idle = True
                        break
                    time.sleep(min(0.25, max(0.01, overall_deadline - time.monotonic())))
                    continue

                idle_since = None
                if unreadable_backoff:
                    pending_set = set(pending)
                    for stale_path in list(unreadable_backoff):
                        if stale_path not in pending_set:
                            unreadable_backoff.pop(stale_path, None)
                earliest_next: float | None = None
                did_work = False
                batch_mod: Any = None
                delegated_digests: Mapping[str, str] = {}
                queued: list[Path] = pending

                if (
                    load_job
                    or has_claims
                    or any(
                        os.path.lexists(dest_dir / name) for name in _LOAD_STATE_FILENAMES
                    )
                ):
                    # The batch exporter goes first: it recovers leftover claim
                    # files, finishes the batch in flight whatever the
                    # transport, and with load_job seals and sends due ones. The
                    # files it leaves to insertAll go through the loop below
                    # after TOCTOU rescreening; the files of an unfinished batch
                    # are never touched here.
                    stats["transport"] = "load_job" if load_job else "insert_all"
                    for key in _LOAD_JOB_COUNTERS:
                        stats.setdefault(key, 0)
                    batch_mod = _import_sibling("batch_exporter")
                    if batch_mod is None:
                        stats["last_error"] = (
                            "load_job_unavailable: batch_exporter.py could not be imported"
                        )
                        queue_error = True
                        break
                    if flush_marker_id is not None or _flush_marker_id(dest_dir) is not None:
                        saw_flush_request = True
                    try:
                        batch = _export_pass(
                            batch_mod,
                            pending,
                            dest_dir,
                            cfg,
                            active_client,
                            stats,
                            load_job=load_job,
                            deadline=overall_deadline,
                            max_retry_age_s=max_retry_age_s,
                            force=once,
                            ignore_backoff=ignore_backoff,
                        )
                    except OSError as exc:
                        stats["last_error"] = _bq_rest.redact_diagnostic(
                            f"load_job_error: {exc}", 1000
                        )
                        queue_error = True
                        break
                    queued = list(dict.fromkeys([*pending, *batch.delegate]))
                    pending = [p for p in batch.delegate if p.name not in batch.held]
                    delegated_digests = getattr(batch, "delegated_digests", None) or {}
                    batch_waiting = bool(batch.waiting)
                    did_work = bool(batch.did_work)
                    batch_blocked = bool(
                        batch.held
                        and not batch.waiting
                        and stats.get("load_job") is None
                        and _is_blocked_load_job_error(stats.get("last_error"))
                    )
                    if (
                        not batch.waiting
                        and stats.get("load_job") is None
                        and (
                            (
                                not had_pending
                                and not batch.did_work
                                and _is_load_job_refusal_error(stats.get("last_error"))
                            )
                            or _is_claim_security_refusal_error(stats.get("last_error"))
                        )
                    ):
                        queue_error = True
                    if batch.wake_at is not None:
                        earliest_next = batch.wake_at

                for env_path in pending:
                    if time.monotonic() >= overall_deadline:
                        deadline_exceeded = True
                        break
                    live_path = env_path
                    screened_envelope: dict[str, Any] | None = None
                    if batch_mod is not None:
                        if not ignore_backoff:
                            prev_entry = unreadable_backoff.get(env_path)
                            if prev_entry is not None and prev_entry[1] > time.monotonic():
                                if earliest_next is None or prev_entry[1] < earliest_next:
                                    earliest_next = prev_entry[1]
                                continue
                        expected_digest = delegated_digests.get(env_path.name)
                        snap = batch_mod.screen_envelope_for_streaming(
                            env_path,
                            dest_dir,
                            cfg,
                            extract_destination=_extract_destination,
                            stats=stats,
                            expected_digest=expected_digest,
                            now=time.time,
                            monotonic=time.monotonic,
                        )
                        if snap.did_work or expected_digest is None:
                            delegated_digests = {}
                        if snap.did_work:
                            did_work = True
                        if snap.action == "skip":
                            did_work = True
                            unreadable_backoff.pop(env_path, None)
                            continue
                        if snap.action == "hold":
                            if snap.path is not None:
                                if snap.path != env_path and snap.path not in queued:
                                    queued.append(snap.path)
                                unreadable_backoff.pop(env_path, None)
                            if snap.path is not None and _has_active_load_job(dest_dir):
                                batch_waiting = True
                                hold_until = snap.wake_at
                            elif snap.path is None:
                                stats["files_retried"] += 1
                                retry_at_mono = _step_unreadable_backoff(
                                    env_path, unreadable_backoff
                                )
                                hold_until = (
                                    max(retry_at_mono, snap.wake_at)
                                    if snap.wake_at is not None
                                    else retry_at_mono
                                )
                            else:
                                if once:
                                    stats["files_retried"] += 1
                                    if stats["last_error"] is None:
                                        stats["last_error"] = "envelope_changed_during_screening"
                                hold_until = snap.wake_at
                            if hold_until is not None and (
                                earliest_next is None or hold_until < earliest_next
                            ):
                                earliest_next = hold_until
                            continue
                        live_path = snap.path or env_path
                        if live_path != env_path:
                            if live_path not in queued:
                                queued.append(live_path)
                            unreadable_backoff.pop(env_path, None)
                        screened_envelope = snap.envelope
                        if screened_envelope is None:
                            try:
                                deferred_until = _handle_screened_corrupt_file(
                                    live_path,
                                    dest_dir,
                                    once=once,
                                    stats=stats,
                                    unreadable_backoff=unreadable_backoff,
                                )
                            except _SpoolRewriteError:
                                queue_error = True
                                break
                            if deferred_until is None:
                                did_work = True
                            elif earliest_next is None or deferred_until < earliest_next:
                                earliest_next = deferred_until
                            continue
                    process_kwargs: dict[str, Any] = {
                        "ignore_backoff": ignore_backoff,
                        "max_retry_age_s": max_retry_age_s,
                        "batch_size": batch_size,
                        "max_batch_bytes": max_batch_bytes,
                        "stats": stats,
                        "unreadable_backoff": unreadable_backoff,
                    }
                    if screened_envelope is not None:
                        process_kwargs["envelope"] = screened_envelope
                        screened_identity = _envelope_identity(live_path)
                        process_kwargs["expected_identity"] = (
                            screened_identity
                            if screened_identity is not None
                            else _CHANGED_ENVELOPE_IDENTITY
                        )
                        if snap.raw is not None:
                            process_kwargs["expected_raw"] = snap.raw
                    if batch_mod is not None:
                        process_kwargs["batch_mod"] = batch_mod
                    try:
                        deferred_until = _process_envelope_file(
                            live_path,
                            dest_dir,
                            cfg,
                            active_client,
                            **process_kwargs,
                        )
                    except _DryRunEnvelopeError:
                        stats["dry_run"] = True
                        stats["last_error"] = "dry_run_envelope_detected"
                        dry_run_aborted = True
                        break
                    except _SpoolRewriteError:
                        queue_error = True
                        break
                    if deferred_until is None:
                        did_work = True
                    else:
                        if earliest_next is None or deferred_until < earliest_next:
                            earliest_next = deferred_until

                if (
                    batch_mod is not None
                    and did_work
                    and not (dry_run_aborted or queue_error)
                    and isinstance(stats.get("load_job"), dict)
                    and stats["load_job"].get("state") == "delegated"
                ):
                    # insertAll may have taken the last files of the batch handed
                    # over to it: the exporter then drops the manifest now, so that
                    # this result and the status show no batch in flight. While a
                    # file of that batch is left, the call changes nothing, and the
                    # error of this pass stays. Without ``once`` the call gets the
                    # files still pending, as the next pass would: a flush request
                    # stays while one is left. With ``once`` it gets none, so that
                    # a file insertAll could not send now is not sealed in the same
                    # drain; that drain sealed what it could before.
                    last_error = stats["last_error"]
                    cleanup_pending: list[Path] | None = []
                    if not once:
                        try:
                            cleanup_pending = _spool.list_pending_files(dest_dir)
                        except _spool.SpoolSecurityError as exc:
                            stats["last_error"] = _bq_rest.redact_diagnostic(
                                f"queue_dir_unreadable: {exc}", 1000
                            )
                            queue_error = True
                            cleanup_pending = None
                        except OSError:
                            cleanup_pending = [p for p in queued if os.path.lexists(p)]
                    if cleanup_pending is not None:
                        pre_cleanup_marker_id = _flush_marker_id(dest_dir) if once else None
                        preserve_once_marker = False
                        if once and pre_cleanup_marker_id is not None:
                            if pre_cleanup_marker_id != flush_marker_id:
                                preserve_once_marker = True
                            else:
                                try:
                                    preserve_once_marker = bool(
                                        _spool.list_pending_files(dest_dir)
                                    )
                                except OSError:
                                    preserve_once_marker = True
                        try:
                            cleanup = _export_pass(
                                batch_mod,
                                cleanup_pending,
                                dest_dir,
                                cfg,
                                active_client,
                                stats,
                                load_job=load_job,
                                deadline=overall_deadline,
                                max_retry_age_s=max_retry_age_s,
                                force=once,
                                ignore_backoff=ignore_backoff,
                            )
                        except OSError as exc:
                            stats["last_error"] = _bq_rest.redact_diagnostic(
                                f"load_job_error: {exc}", 1000
                            )
                            queue_error = True
                        else:
                            if (
                                preserve_once_marker
                                and _flush_marker_id(dest_dir) is None
                                and hasattr(batch_mod, "request_flush")
                            ):
                                try:
                                    batch_mod.request_flush(dest_dir)
                                except OSError:
                                    pass
                            # The call may leave rows waiting: a batch it sealed and
                            # sent, or files not due yet. The drain may reach its
                            # deadline right after it, and then still reports them
                            # (``deferred``), so that a detached drainer starts the
                            # next. A wait the first pass found stands. Its wake_at
                            # is not needed: after a pass that did work the drain
                            # does not sleep, and the next pass asks again.
                            batch_waiting = batch_waiting or bool(cleanup.waiting)
                            left = stats.get("load_job")
                            if isinstance(left, dict) and left.get("state") == "delegated":
                                stats["last_error"] = last_error
                            else:
                                if (
                                    cleanup.held
                                    and not cleanup.waiting
                                    and left is None
                                    and _is_blocked_load_job_error(stats.get("last_error"))
                                ):
                                    batch_blocked = True
                                if (
                                    not cleanup.waiting
                                    and left is None
                                    and (
                                        (
                                            not cleanup_pending
                                            and not cleanup.did_work
                                            and _is_load_job_refusal_error(
                                                stats.get("last_error")
                                            )
                                        )
                                        or _is_claim_security_refusal_error(
                                            stats.get("last_error")
                                        )
                                    )
                                ):
                                    queue_error = True

                if once or dry_run_aborted or queue_error:
                    break

                active_remote_batch = (
                    isinstance(stats.get("load_job"), dict)
                    and stats["load_job"].get("state") in _LOAD_JOB_REMOTE_STATES
                )
                has_active_or_claims = (
                    active_remote_batch
                    or _has_active_load_job(dest_dir)
                    or _has_load_claims(dest_dir)
                    or _has_drainer_claims(dest_dir)
                )
                manifest_idle = (
                    not had_pending
                    and not did_work
                    and not batch_waiting
                    and not has_active_or_claims
                )
                if manifest_idle:
                    continue

                if not did_work:
                    remaining_budget = overall_deadline - time.monotonic()
                    if remaining_budget <= 0:
                        deadline_exceeded = True
                        break
                    wait_for = 1.0
                    if earliest_next is not None:
                        wait_for = max(0.05, earliest_next - time.monotonic())
                    time.sleep(min(wait_for, remaining_budget, 2.0))

            if initial_pending is not None:
                stats["pending_remaining"] = len(initial_pending)
            else:
                try:
                    stats["pending_remaining"] = len(_spool.list_pending_files(dest_dir))
                except OSError as exc:
                    queue_error = True
                    stats["pending_count_complete"] = False
                    stats["last_error"] = _bq_rest.redact_diagnostic(
                        f"queue_dir_unreadable: {exc}", 1000
                    )
            own_had_error = bool(
                not dry_run_aborted
                and (
                    queue_error
                    or (
                        batch_blocked
                        and stats["pending_remaining"] > 0
                        and not deadline_exceeded
                    )
                )
            )
            if _apply_waited_peer_status():
                queue_error = True
            has_active_batch = (
                _has_active_load_job(dest_dir)
                or _has_load_claims(dest_dir)
                or _has_drainer_claims(dest_dir)
            )
            has_scheduled_retry = _has_scheduled_load_job_retry(dest_dir, stats)
            if dry_run_aborted:
                stats["outcome"] = "dry_run"
                stats["pending_files"] = stats["pending_remaining"]
            elif queue_error or (
                batch_blocked and stats["pending_remaining"] > 0 and not deadline_exceeded
            ):
                stats["outcome"] = "error"
            elif (
                batch_waiting
                and (stats["pending_remaining"] > 0 or has_active_batch)
                and not (deadline_exceeded and has_scheduled_retry)
            ):
                # Rows wait for a load-job batch to come due or its job to end.
                stats["outcome"] = "deferred"
            elif deadline_exceeded and (stats["pending_remaining"] > 0 or has_active_batch):
                stats["outcome"] = "timeout"
                if not (batch_blocked and stats["last_error"]):
                    stats["last_error"] = "drain_timeout"
            elif (
                (stats["files_retried"] > 0 or has_scheduled_retry)
                and stats["rows_sent"] == 0
                and stats["rows_dead_lettered"] == 0
            ):
                stats["outcome"] = "retry"
            elif (
                stats["rows_dead_lettered"] > 0
                and stats["rows_sent"] == 0
                and stats["files_retried"] == 0
                and not has_scheduled_retry
            ):
                stats["outcome"] = "rejected"
            elif (
                stats["files_retried"] > 0
                or stats["rows_dead_lettered"] > 0
                or has_scheduled_retry
            ):
                stats["outcome"] = "partial"
            elif stats["rows_sent"] > 0 or stats["files_drained"] > 0:
                stats["outcome"] = "ok"
            else:
                stats["outcome"] = "idle"

            _persist_drain_status(
                dest_dir,
                stats,
                dest_lock_release=release_dest_lock,
                lease_id=holder_lease_id,
                deadline=overall_deadline,
                peer_merged_counts=peer_merged_counts,
                peer_had_error=peer_had_error,
                own_error=own_had_error,
                already_persisted_counts=persisted_own_counts,
                persisted_counts_out=persisted_own_counts,
            )

        # Close the idle-exit wake-up window: after releasing .drainer.lock,
        # check once whether a producer enqueued a new envelope while we still
        # held the lock (causing ensure_drainer to skip spawning). If so, try a
        # non-blocking re-acquire; if another drainer already owns the lock, exit.
        # Skip when fcntl is unavailable (no exclusive lock to coordinate peers).
        if (
            fcntl is None
            or once
            or dry_run_aborted
            or queue_error
            or not exited_idle
            or time.monotonic() >= overall_deadline
        ):
            break
        try:
            has_more = (
                bool(_spool.list_pending_files(dest_dir))
                or _has_drainer_claims(dest_dir)
                or (
                    not manifest_idle
                    and (_has_load_claims(dest_dir) or _has_active_load_job(dest_dir))
                )
            )
        except OSError:
            break
        if not has_more:
            break
        pass_num += 1

    return stats


def _deadline_spent_result(
    dest_dir: Path,
    *,
    load_job: bool = False,
    pre_status_seq: int | None = None,
    pre_status: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Report a destination reached after the shared ``--wait`` budget ran out.

    Counts the queue without taking ``.drainer.lock``, sending, or writing
    ``.drain_status.json``: nothing was attempted, so the last status stays.
    When ``pre_status`` or ``pre_status_seq`` is supplied, also reconciles any
    newer peer dispositions recorded in ``.drain_status.json`` since that
    baseline without locking or writing.
    With ``load_job`` (a queue drained with transport load_job) it also
    carries what such a drain reports: ``transport``, the counters in
    _LOAD_JOB_COUNTERS at 0, and ``load_job``, the batch in flight as
    load_job_in_flight reads it.
    """
    stats = {
        **_new_drain_stats(dest_dir, load_job=load_job),
        "lock_wait_s": 0.0,
        "lock_wait_timed_out": False,
    }
    if load_job:
        stats["transport"] = "load_job"
        stats["load_job"] = load_job_in_flight(dest_dir)
    peer_had_error = False
    if pre_status is not None or pre_status_seq is not None:
        observed_pre_seq = (
            _status_seq_from_record(pre_status)
            if pre_status_seq is None
            else pre_status_seq
        )
        observed_pre_status = (
            pre_status
            if pre_status is not None
            else ({} if observed_pre_seq == 0 else None)
        )
        try:
            peer_status = _spool.read_drain_status(dest_dir)
        except OSError:
            peer_status = None
        if isinstance(peer_status, dict):
            peer_seq = _status_seq_from_record(peer_status)
            if peer_seq > observed_pre_seq and _peer_status_mergeable(
                peer_status, pre_status=observed_pre_status
            ):
                peer_had_error = _merge_peer_status(
                    stats, peer_status, pre_status=observed_pre_status
                )
    try:
        stats["pending_remaining"] = len(_spool.list_pending_files(dest_dir))
    except OSError as exc:
        stats["outcome"] = "error"
        stats["pending_count_complete"] = False
        stats["last_error"] = _bq_rest.redact_diagnostic(
            f"queue_dir_unreadable: {exc}", 1000
        )
        return stats
    if (
        stats["pending_remaining"] > 0
        or _has_active_load_job(dest_dir)
        or _has_load_claims(dest_dir)
        or _has_drainer_claims(dest_dir)
    ):
        stats["outcome"] = "timeout"
        if not stats["last_error"]:
            stats["last_error"] = "drain_timeout"
    elif peer_had_error:
        stats["outcome"] = "error"
    elif stats["rows_dead_lettered"] > 0 and stats["rows_sent"] == 0:
        stats["outcome"] = "rejected"
    elif stats["rows_dead_lettered"] > 0:
        stats["outcome"] = "partial"
    elif stats["rows_sent"] > 0 or stats["files_drained"] > 0:
        stats["outcome"] = "ok"
    return stats


def skipped_destination_result(
    dest_dir: Path, reason: str, *, wait_for_lock: bool = False
) -> dict[str, Any]:
    """Report a destination that ``flush`` or ``drain`` leaves queued for ``reason``.

    Counts the queue without taking ``.drainer.lock``, sending, or writing
    ``.drain_status.json``. Queued rows, an active load-job manifest, or
    unrecovered claim files give ``outcome="error"`` with ``last_error=reason``;
    an empty or missing queue is ``idle``. With ``wait_for_lock`` the result
    also carries the ``flush --wait`` fields.
    """
    dest_dir = Path(dest_dir)
    stats = _new_drain_stats(dest_dir)
    if wait_for_lock:
        stats.update(lock_wait_s=0.0, lock_wait_timed_out=False)
    try:
        stats["pending_remaining"] = len(_spool.list_pending_files(dest_dir))
    except OSError as exc:
        stats["outcome"] = "error"
        stats["pending_count_complete"] = False
        stats["last_error"] = _bq_rest.redact_diagnostic(
            f"{reason}; queue_dir_unreadable: {exc}", 1000
        )
        return stats
    if (
        stats["pending_remaining"] > 0
        or _has_active_load_job(dest_dir)
        or _has_load_claims(dest_dir)
        or _has_drainer_claims(dest_dir)
    ):
        stats["outcome"] = "error"
        stats["last_error"] = reason
    return stats


def _unreadable_batch(error: str) -> dict[str, Any]:
    return {
        "state": "unreadable",
        "job_id": "",
        "attempt": 0,
        "rows": 0,
        "bytes": 0,
        "retry_age_s": 0.0,
        "error": _bq_rest.redact_diagnostic(error, 300),
    }


def _manifest_count(value: Any) -> int:
    """``value`` if it is an int from 0 to 2**53 (never ``bool``), else 0."""
    if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 2**53:
        return value
    return 0


def _queue_dir_refused(dest_dir: Path) -> str:
    """Why nothing is read through the queue directory ``dest_dir``, or "".

    "" when it is a directory of this user, or does not exist. Otherwise it
    is a symlink, not a directory, or another user's, or it cannot be
    inspected: what is behind it is not this queue's to show.
    """
    try:
        _spool._validate_dir_no_symlink(Path(dest_dir))
    except FileNotFoundError:
        return ""
    except (OSError, ValueError) as exc:
        return _bq_rest.redact_diagnostic(f"queue_dir_refused: {exc}", 300)
    return ""


def load_job_in_flight(dest_dir: Path) -> dict[str, Any] | None:
    """The load-job batch in flight in ``dest_dir``, as its manifest records it.

    For status and doctor: takes no lock and loads no batch exporter, so what
    it reads may be a step behind the drainer. None when there is no manifest.
    Otherwise ``state`` (one of _LOAD_JOB_STATES, "unknown", or "unreadable"
    with ``error`` saying why), ``job_id``, ``attempt``, ``rows``, ``bytes``
    and ``retry_age_s``. A drain leaves a manifest alone, holding every pending
    file of the destination, while it cannot be read, is not a regular file,
    or was written by a newer plugin; it moves an invalid one aside, such as
    one of an older version. Nothing is read through a ``dest_dir`` that
    _queue_dir_refused refuses: the batch is then "unreadable", and ``error``
    says why.
    """
    path = Path(dest_dir) / _LOAD_MANIFEST_FILENAME
    if _has_unexpanded_tilde(path):
        return None
    refused = _queue_dir_refused(Path(dest_dir))
    if refused:
        return _unreadable_batch(refused)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        return _unreadable_batch(f"load_job_manifest_unreadable: {exc}")
    if not stat.S_ISREG(st.st_mode):
        return _unreadable_batch("load_job_manifest_refused: not a regular file")
    try:
        raw = _spool._open_regular_nofollow_read(path)
    except OSError as exc:
        if isinstance(exc, FileNotFoundError) or isinstance(
            exc.__cause__, FileNotFoundError
        ):
            return None
        return _unreadable_batch(f"load_job_manifest_unreadable: {exc}")
    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        manifest = None
    if not isinstance(manifest, dict):
        return _unreadable_batch("load_job_manifest_invalid: not a JSON object")
    version = manifest.get("version")
    plain_int = isinstance(version, int) and not isinstance(version, bool)
    if plain_int and version > _LOAD_MANIFEST_VERSION:
        return _unreadable_batch(
            f"load_job_manifest_version: version {version} is newer than this"
            " plugin; nothing is sent for this destination"
        )
    if not (plain_int and version == _LOAD_MANIFEST_VERSION):
        return _unreadable_batch("load_job_manifest_invalid: version")
    state = manifest.get("state")
    job_id = manifest.get("job_id")
    raw_age = manifest.get("retry_age_s")
    age = 0.0
    if isinstance(raw_age, (int, float)) and not isinstance(raw_age, bool):
        try:
            age = float(raw_age)
        except OverflowError:
            age = 0.0
        if not (math.isfinite(age) and age >= 0):
            age = 0.0
    return {
        "state": state if isinstance(state, str) and state in _LOAD_JOB_STATES else "unknown",
        "job_id": job_id if isinstance(job_id, str) and _JOB_ID_RE.fullmatch(job_id) else "",
        "attempt": _manifest_count(manifest.get("attempt")),
        "rows": _manifest_count(manifest.get("row_count")),
        "bytes": _manifest_count(manifest.get("payload_bytes")),
        # abs() folds -0.0 into 0.0.
        "retry_age_s": abs(age),
        "error": "",
    }


def load_job_uncertain(dest_dir: Path) -> dict[str, Any]:
    """The files in the load-uncertain/ folder of ``dest_dir``.

    For status and doctor: takes no lock and loads no batch exporter. The
    exporter moves there the rows of a batch whose load job may have loaded
    them, and nothing sends them again (see UNCERTAIN_HINT). ``files`` and
    ``rows`` count the ``.json`` files in it that are regular files, and
    their rows. ``error`` says why the folder could not be listed; it is ""
    when the folder was listed or does not exist. Nothing is listed through
    a ``dest_dir`` that _queue_dir_refused refuses.
    """
    found: dict[str, Any] = {"files": 0, "rows": 0, "error": ""}
    folder = Path(dest_dir) / _LOAD_UNCERTAIN_DIRNAME
    if _has_unexpanded_tilde(folder):
        return found
    refused = _queue_dir_refused(Path(dest_dir))
    if refused:
        found["error"] = refused
        return found
    try:
        with _spool.open_dir_entries(folder) as entries:
            files = [
                Path(entry.path)
                for entry in entries
                if _spool._is_pending_filename(entry.name)
                and _spool._is_regular_non_symlink(entry)
            ]
    except (OSError, ValueError) as exc:
        found["error"] = _bq_rest.redact_diagnostic(f"load_uncertain_unreadable: {exc}", 300)
        return found
    found["files"], found["rows"], _ = _spool._count_files_rows_bytes(files)
    return found


def finish_local_batch(dest_dir: Path, cfg: Any = None) -> dict[str, Any] | None:
    """Finish the load-job batch in flight in ``dest_dir`` when that needs no request.

    For backfill, which holds the drainer lock of ``dest_dir``: a ``failed``
    or ``uncertain`` batch has its rows set aside (those of a failed one in
    dead-letter/, so that a replay after this sends them once), a
    ``completing`` one has its files removed, and a ``delegated`` one whose
    files are gone has its manifest dropped; an invalid manifest is moved
    aside. No request is made and nothing is sent. None when there is no
    manifest, or when its batch is ``sealed`` or ``submitted``, whose next
    step is a request. A manifest that cannot be read, is not a regular file
    or was written by a newer plugin is left as it is, and the exporter does
    not run: it gets no client here, and a read of its own that worked could
    find a batch whose next step is a request. Otherwise a drain result with
    transport load_job and ``state_before``, the state the batch had:
    ``outcome`` is "error" when a batch other than a ``delegated`` one is left
    (``load_job`` reads it) or an error stopped the exporter, and
    ``last_error`` says why; else "ok".
    """
    dest_dir = Path(dest_dir)
    before = load_job_in_flight(dest_dir)
    if before is None or before["state"] in _LOAD_JOB_REMOTE_STATES:
        return None
    stats: dict[str, Any] = {
        **_new_drain_stats(dest_dir, load_job=True),
        "transport": "load_job",
        "state_before": before["state"],
    }
    error = ""
    left: dict[str, Any] | None = before
    if before["state"] == "unreadable" and not before["error"].startswith(
        "load_job_manifest_invalid:"
    ):
        error = before["error"]
    else:
        batch_mod = _import_sibling("batch_exporter")
        if batch_mod is None:
            error = "load_job_unavailable: batch_exporter.py could not be imported"
        else:
            had_flush_marker = _flush_marker_id(dest_dir) is not None
            try:
                _export_pass(
                    batch_mod,
                    [],
                    dest_dir,
                    cfg,
                    None,
                    stats,
                    load_job=False,
                    deadline=time.monotonic() + 30.0,
                    max_retry_age_s=int(
                        getattr(cfg, "max_retry_age_s", DEFAULT_MAX_RETRY_AGE_S)
                        or DEFAULT_MAX_RETRY_AGE_S
                    ),
                    force=False,
                    ignore_backoff=True,
                )
            except OSError as exc:
                error = _bq_rest.redact_diagnostic(f"load_job_error: {exc}", 1000)
            if had_flush_marker and _flush_marker_id(dest_dir) is None:
                try:
                    has_pending = bool(_spool.list_pending_files(dest_dir))
                except OSError:
                    has_pending = True
                if has_pending:
                    try:
                        batch_mod.request_flush(dest_dir)
                    except OSError:
                        pass
        left = load_job_in_flight(dest_dir)
    stats["load_job"] = left
    if not error and left is not None and left["state"] != "delegated":
        error = stats["last_error"] or (
            f"load_job_batch_left: the batch in flight is {left['state']}"
        )
    if error:
        stats["outcome"] = "error"
        stats["last_error"] = error
    else:
        stats["outcome"] = "ok"
    return stats


# Why a queue is left unsent (see route_queues): the last_error of its result,
# what the text output says after the number of such queues, and what to do.
DRAIN_HOLDS: tuple[tuple[str, str, str], ...] = (
    (
        "endpoint_conflict: configs with different http_endpoint values write to "
        "this table",
        "that configs with different http_endpoint values write to.",
        "Give them one http_endpoint, or separate tables, then try again.",
    ),
    (
        "endpoint_conflict: a project rule that is off names this table with "
        "another http_endpoint",
        "whose table a project rule that is off names with another http_endpoint, "
        "as it may have queued rows there before.",
        "Give the configs one http_endpoint, or remove the rule that is off (rows it "
        "queued then go to the other endpoint), then try again.",
    ),
    (
        "endpoint_conflict: a config with another http_endpoint lets workspaces "
        "choose any table in this spool directory",
        "in a spool directory where a config with another http_endpoint lets "
        "workspaces choose their table (allow_workspace_destination_override).",
        "Give the configs one http_endpoint, give that config a spool_dir of its "
        "own, or turn allow_workspace_destination_override off in it, then try again.",
    ),
    (
        "endpoint_unknown: no config names this table in this spool directory, and "
        "the configs use more than one http_endpoint",
        "whose table no config names in their spool directory, while the configs use "
        "more than one http_endpoint.",
        "Flush from the workspace that queued them (flush --workspace DIR).",
    ),
    (
        "transport_conflict: configs with different transport or load-job settings "
        "let workspaces choose any table in this spool directory",
        "in a spool directory where configs with different transport or load-job "
        "settings let workspaces choose their table "
        "(allow_workspace_destination_override).",
        "Give those configs the same transport and load-job settings, give them "
        "separate spool_dir values, or flush from the workspace that queued them "
        "(flush --workspace DIR).",
    ),
    (
        "routing_unavailable: the http_endpoint for this table cannot be found, as "
        "the global config cannot be read or config.py is missing",
        "whose http_endpoint cannot be found, as the global config cannot be read "
        "or config.py is missing.",
        "Fix that (see status), then try again.",
    ),
)
(
    ENDPOINT_CONFLICT,
    ENDPOINT_CONFLICT_OFF_RULE,
    ENDPOINT_CONFLICT_ANY_TABLE,
    ENDPOINT_UNKNOWN,
    TRANSPORT_CONFLICT_ANY_TABLE,
    ROUTING_UNAVAILABLE,
) = (reason for reason, _, _ in DRAIN_HOLDS)
# BQAA_TRACE_ENABLED values that turn tracing on, as config.py reads them. Any
# other value that is not blank turns it off.
_TRACE_ON = frozenset({"true", "1", "yes", "on"})
_MAX_GLOBAL_CONFIG_BYTES = 1024 * 1024


def held_queue_lines(results: Iterable[Mapping[str, Any]]) -> list[str]:
    """The text lines counting the queues that route_queues left unsent, by reason."""
    results = list(results)
    lines: list[str] = []
    for reason, held, remedy in DRAIN_HOLDS:
        count = sum(
            1
            for r in results
            if r.get("outcome") == "error" and str(r.get("last_error") or "").startswith(reason)
        )
        if count:
            lines.append(f"Left queued: {count} destination(s) {held} {remedy}")
    return lines


def load_job_totals(results: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    """The counters of the batch exporter (_LOAD_JOB_COUNTERS) summed over drain results.

    A result without one, or with one that is not a count, adds 0.
    """
    totals = dict.fromkeys(_LOAD_JOB_COUNTERS, 0)
    for result in results:
        for key in _LOAD_JOB_COUNTERS:
            totals[key] += _manifest_count(result.get(key))
    return totals


def load_job_lines(totals: Mapping[str, int]) -> list[str]:
    """The text lines for the totals of load_job_totals that are not 0."""
    lines: list[str] = []
    if totals["rows_uncertain"] or totals["files_uncertain"]:
        # A row that joins a file already in load-uncertain/ adds no file.
        files = f" in {totals['files_uncertain']} file(s)" if totals["files_uncertain"] else ""
        lines.append(
            f"Set aside in {_LOAD_UNCERTAIN_DIRNAME}/: {totals['rows_uncertain']} row(s){files} "
            "that a load job may have loaded; " + UNCERTAIN_HINT
        )
    if totals["rows_already_handled"] or totals["files_already_handled"]:
        lines.append(
            f"Took {totals['rows_already_handled']} row(s) out of the pending files "
            "because they were already loaded or set aside, and removed "
            f"{totals['files_already_handled']} file(s) that held only such rows"
        )
    if totals.get("rows_already_loaded"):
        lines.append(
            f"Skipped {totals['rows_already_loaded']} row(s) already recorded as loaded in "
            f"{_LOAD_COMPLETED_FILENAME}; delete {_LOAD_COMPLETED_FILENAME} while status "
            "shows no load job in flight to force an identical re-import"
        )
    return lines


def describe_hold(reason: str) -> str:
    """`reason`, why route_queues leaves a queue unsent, and what to do about it."""
    for known, _, remedy in DRAIN_HOLDS:
        if reason.startswith(known):
            return f"{reason}. {remedy}"
    return reason


def _read_global_config(path: Path, config_mod: Any) -> tuple[Any, str | None]:
    """Reads the global config at `path` as config.py does: (content, warning).

    A missing file gives (None, None). One that cannot be read, or is missing
    because it or a folder above it is a link to nothing, gives a warning.
    """
    read = getattr(config_mod, "_read_json_dict", None) if config_mod is not None else None
    if callable(read):
        return read(path)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        for cur in (path, *path.parents):
            if os.path.lexists(cur):
                if os.path.exists(cur):
                    return None, None
                return None, f"Unable to read config file {path}: a link to nothing"
        return None, None
    except OSError as exc:
        return None, f"Unable to read config file {path}: {exc}"
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None, f"Refusing non-regular config file {path}"
        raw = b""
        while len(raw) <= _MAX_GLOBAL_CONFIG_BYTES:
            chunk = os.read(fd, _MAX_GLOBAL_CONFIG_BYTES + 1 - len(raw))
            if not chunk:
                break
            raw += chunk
    except OSError as exc:
        return None, f"Unable to read config file {path}: {exc}"
    finally:
        os.close(fd)
    if len(raw) > _MAX_GLOBAL_CONFIG_BYTES:
        return None, f"Ignoring oversized config file {path}"
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        return None, f"Ignoring invalid JSON in config file {path}"
    if not isinstance(data, dict):
        return None, f"Ignoring non-object JSON in config file {path}"
    return data, None


def _spool_dir_key(path: str | os.PathLike[str]) -> str:
    """`path` with links resolved (and case folded on Windows), to compare spool dirs."""
    return os.path.normcase(os.path.realpath(os.fspath(path)))


def _spool_dir_is_set(cfg: Any) -> bool:
    """True when BQAA_SPOOL_DIR or a config's spool_dir set cfg.spool_dir.

    Otherwise config.py puts the spool in PLUGIN_DATA, or in the temp directory.
    """
    return str(getattr(cfg, "spool_dir_source", "") or "") in (
        "env", "global:defaults", "global:project",
    )


def _default_spool_keys(env: Mapping[str, str], config_mod: Any) -> frozenset[str]:
    """The spool dirs of hooks for a config whose spool_dir is not set, as keys.

    A host gives its hooks PLUGIN_DATA, its plugin data directory, so these are
    the `spool` folder of every one that bqaa_agy.py would discover, and the spool
    in the temp directory, which is used without PLUGIN_DATA.
    """
    roots: list[Path] = []
    base_data_dir = getattr(config_mod, "_default_base_data_dir", None)
    if callable(base_data_dir):
        no_plugin_data = {k: v for k, v in env.items() if k != "PLUGIN_DATA"}
        roots.append(Path(base_data_dir(no_plugin_data)) / "spool")
    home = _expand_path_with_env("~", env, config_mod=config_mod)
    if not _has_unexpanded_tilde(home):
        roots.extend(path / "spool" for path in _spool.host_plugin_data_dirs(home))
    return frozenset(_spool_dir_key(root) for root in roots if not _has_unexpanded_tilde(root))


def _queue_dir_parts(dest: Path) -> tuple[str, str]:
    """The spool dir of the queue `dest`, as a key, and the name of the queue.

    A path that ends in "." or ".." names its queue only once links are resolved,
    as the system resolves them when the queue is drained: os.path.realpath takes
    a ".." after a link from where the link leads on POSIX, and drops the link
    with it on Windows, as Windows does before it opens a path.
    """
    path = Path(dest)
    if path.name in ("", os.pardir):
        path = Path(os.path.realpath(path))
    return _spool_dir_key(path.parent), path.name


def queue_config(cfg: Any) -> Any:
    """`cfg` as the commands that send queued rows take it.

    While the global config cannot be read, the resolver turns tracing off and
    forces metadata_only and dry_run, so the hooks queue nothing meanwhile. Rows
    queued before are in the queue that the layers that can be read give, so a
    copy of `cfg` with their dry_run (readable_dry_run) is returned: a dry_run
    they set still holds, and so does the one that a workspace-local config
    that cannot be read forces. route_queues keeps every queue then. Otherwise
    `cfg` itself is returned.
    """
    if getattr(cfg, "global_refused", False) is not True:
        return cfg
    readable = getattr(cfg, "readable_dry_run", None)
    if not isinstance(readable, bool):
        return cfg
    dry_run = readable or getattr(cfg, "refused", False) is True
    if dry_run == getattr(cfg, "dry_run", None):
        return cfg
    taken = copy.copy(cfg)
    taken.dry_run = dry_run
    return taken


def route_queues(
    cfg: Any,
    dest_dirs: Iterable[Path],
    *,
    config_mod: Any,
    config_path: str | os.PathLike[str] | None = None,
    read_config: Callable[[Path], tuple[Any, str | None]] | None = None,
) -> dict[Path, Any]:
    """The config to send each queue in `dest_dirs` with, or why it stays queued (a str).

    Every way of sending queued rows asks this first: `flush`, `drain`, `import
    --flush`, `backfill` (for `cfg`, the config of the workspace that runs them,
    as queue_config takes it), and ensure_drainer, which starts no drainer for a
    queue that stays.

    A queue is named by its table alone, but the http_endpoint its rows are for
    depends on the workspace that queued them: a project rule can set one, and
    other workspaces use the defaults section or BQAA_HTTP_ENDPOINT. So every
    config a workspace can resolve to (config.routing_configs, and `cfg`) is
    matched to the queues by table, among the configs that queue rows in the
    queue's spool directory: a config whose spool_dir is another directory never
    wrote there. A config whose spool_dir is not set (by BQAA_SPOOL_DIR or a
    spool_dir of its own) may have queued rows in the spool of any host's plugin
    data directory, as the hooks get PLUGIN_DATA from the host that runs them, or
    in the one in the temp directory. The hooks may also run without the
    BQAA_SPOOL_DIR of this shell, so the configs are taken without it too. A
    path in `dest_dirs` that ends in "." or ".." is taken once links are
    resolved. Only a project rule (one that is off now may have queued rows
    before) or a config with tracing on writes to the table it names; when none
    of them names a queue's table, its rows are from before, and every config
    naming it counts. BQAA_TRACE_ENABLED=false stops new rows, not the ones
    queued before, so the configs are taken as they are without it. A config
    that turns allow_workspace_destination_override on lets a workspace-local
    config choose the table, so it counts for every table in its spool directory
    when it is a project rule or has tracing on, or while BQAA_TRACE_ENABLED=true
    is set (a workspace-local config cannot turn tracing on, but that can).

    A queue whose configs agree on one endpoint is sent with one of them, `cfg`
    when it is for that endpoint, so the token command and limits for it go
    along. It stays queued when configs with different endpoints write to its
    table, or may, when no config names its table in its spool directory while
    there is more than one endpoint, or when the global config could not be read,
    here or when `cfg` was resolved, so the rules that set one are unknown. For
    the first, the reason says whether configs that are on disagree, a project
    rule that is off has another endpoint (and holds the queue, as rows do not
    record theirs), or a config that lets workspaces choose their table does.
    `cfg` counts as on while its project rule is on, as BQAA_TRACE_ENABLED=false
    or a workspace-local config that turns it off stops new rows only. With
    BQAA_BIGQUERY_API_BASE set, or one endpoint for all, `cfg` sends each queue
    (inheriting load-job transport/billing settings from an enabled rule sharing
    the table when `cfg` is disabled or for another table), unless the global
    config could not be read when `cfg` was resolved: that file may also turn
    tracing off or set dry_run, so every queue stays then. When `cfg` is for
    another endpoint, a config that is on now goes first, as the token command
    of a rule that is off may be out of use.

    `config_path` is the global config file (by default the one `cfg` was
    resolved from), and `read_config` reads it as (content, warning).
    """
    targets = list(dest_dirs)
    same = dict.fromkeys(targets, cfg)
    unavailable = dict.fromkeys(targets, ROUTING_UNAVAILABLE)
    if getattr(cfg, "global_refused", False) is True:
        return unavailable
    if _bq_rest is None:
        return same
    api_base_override = bool((os.environ.get("BQAA_BIGQUERY_API_BASE") or "").strip().rstrip("/"))
    fallback_on_error = same if api_base_override else unavailable
    raw_path = str(getattr(cfg, "config_path", "") or "").strip()
    default_path = getattr(config_mod, "default_global_config_path", None)
    if config_path is not None:
        path = Path(config_path)
    elif raw_path:
        path = _expand_path_with_env(raw_path, os.environ, config_mod=config_mod)
    elif callable(default_path):
        path = Path(default_path(os.environ))
    else:
        path = _expand_path_with_env(
            (os.environ.get("BQAA_CONFIG_PATH") or "").strip() or "~/.gemini/config/bqaa.json",
            os.environ,
            config_mod=config_mod,
        )
    if _has_unexpanded_tilde(path):
        return fallback_on_error
    data, warning = (read_config or (lambda p: _read_global_config(p, config_mod)))(path)
    if warning:
        return fallback_on_error
    data = data or {}
    routing = getattr(config_mod, "routing_configs", None)
    if not callable(routing):
        if api_base_override:
            return same
        # Without config.py only a project rule can set another endpoint.
        projects = data.get("projects")
        if isinstance(projects, Mapping) and any(
            isinstance(rule, dict)
            and isinstance(rule.get("http_endpoint"), str)
            and rule["http_endpoint"].strip().rstrip("/")
            for rule in projects.values()
        ):
            return unavailable
        return same
    trace = (os.environ.get("BQAA_TRACE_ENABLED") or "").strip().lower()
    env: Mapping[str, str] = os.environ
    if trace and trace not in _TRACE_ON:
        env = {k: v for k, v in os.environ.items() if k != "BQAA_TRACE_ENABLED"}
    # (spool directory, or None for any; queue name; endpoint; can queue rows;
    # can write to any table; config)
    rows: list[tuple[str | None, str, str, bool, bool, Any]] = []
    try:
        scopes = [cfg, *routing(data, env=env, config_path=str(path))]
        if (env.get("BQAA_SPOOL_DIR") or "").strip():
            scopes += routing(
                data,
                env={k: v for k, v in env.items() if k != "BQAA_SPOOL_DIR"},
                config_path=str(path),
            )
        for scope in scopes:
            root = _spool._spool_root(scope)
            live = getattr(scope, "enabled", False) is True or any(
                str(source).startswith("global:project:")
                for source in getattr(scope, "source_chain", None) or ()
            )
            anywhere = getattr(scope, "allow_workspace_destination_override", False) is True
            rows.append((
                None if _has_unexpanded_tilde(root) else _spool_dir_key(root),
                _spool._destination_key(scope),
                _bq_rest.resolve_api_base(scope),
                live,
                anywhere and (live or trace in _TRACE_ON),
                scope,
            ))
        parts = {dest: _queue_dir_parts(dest) for dest in targets}
        single_endpoint = api_base_override or len({row[2] for row in rows}) == 1
        shared = _default_spool_keys(env, config_mod)
    except (OSError, RuntimeError, ValueError):
        return fallback_on_error
    # The project rules that are on, taken without BQAA_TRACE_ENABLED=false.
    rules_on = {
        str(source)
        for scope in scopes[1:]
        if getattr(scope, "enabled", False) is True
        for source in getattr(scope, "source_chain", None) or ()
        if str(source).startswith("global:project:")
    }
    cfg_has_project_rule = any(
        str(source).startswith("global:project:")
        for source in getattr(cfg, "source_chain", None) or ()
    )
    cfg_rule_on = any(
        str(source) in rules_on for source in getattr(cfg, "source_chain", None) or ()
    )
    defaults_scope = scopes[1] if len(scopes) > 1 else cfg
    plan: dict[Path, Any] = {}
    for dest in targets:
        root, name = parts[dest]
        local = [
            row
            for row in rows
            if row[0] is None
            or row[0] == root
            or (root in shared and not _spool_dir_is_set(row[5]))
        ]
        named = [row for row in local if row[1] == name]
        writers = [row for row in named if row[3]] or named
        on = [row for row in writers if getattr(row[5], "enabled", False) is True]
        ends = {row[2] for row in writers}
        endpoints = ends | {row[2] for row in local if row[4]}
        override_writers = [row for row in local if row[4]]
        if not writers:
            if not single_endpoint:
                plan[dest] = ENDPOINT_UNKNOWN
            elif override_writers:
                override_keys = {
                    _transport_settings_key(row[5]) for row in override_writers
                }
                if len(override_keys) > 1:
                    plan[dest] = TRANSPORT_CONFLICT_ANY_TABLE
                else:
                    override_on = [
                        row
                        for row in override_writers
                        if getattr(row[5], "enabled", False) is True
                    ]
                    chosen = (override_on or override_writers)[0][5]
                    plan[dest] = _with_load_job_settings(cfg, chosen)
            else:
                plan[dest] = (
                    _with_load_job_settings(cfg, defaults_scope)
                    if cfg_has_project_rule
                    else cfg
                )
        elif not single_endpoint and len(ends) > 1:
            # The configs that are on agree, so a project rule that is off does not.
            agree = {row[2] for row in on}
            if cfg_rule_on:
                agree |= {row[2] for row in writers if row[5] is cfg}
            off_rule = len(agree) == 1
            plan[dest] = ENDPOINT_CONFLICT_OFF_RULE if off_rule else ENDPOINT_CONFLICT
        elif not single_endpoint and len(endpoints) > 1:
            plan[dest] = ENDPOINT_CONFLICT_ANY_TABLE
        else:
            chosen = (on or writers)[0][5]
            if any(row[5] is cfg for row in (on or writers)):
                plan[dest] = cfg
            elif single_endpoint or rows[0][2] in endpoints:
                plan[dest] = _with_load_job_settings(cfg, chosen)
            else:
                plan[dest] = chosen
    return plan


def drain_destinations_with_wait(
    dest_dirs: Iterable[Path],
    cfg: Any = None,
    *,
    timeout_s: float,
    ignore_backoff: bool = True,
    client: Any | None = None,
    api_base: str | None = None,
    cfg_by_dest: Mapping[Path, Any] | None = None,
    pre_status_seq_by_dest: Mapping[Path, int] | None = None,
    pre_status_by_dest: Mapping[Path, Mapping[str, Any] | None] | None = None,
) -> list[dict[str, Any]]:
    """Drain ``dest_dirs`` in order under one shared ``timeout_s`` budget.

    Backs ``bqaa_agy.py flush --wait [--all]``. Each destination waits for a
    ``.drainer.lock`` held by another drainer, then drains what is left, using
    whatever remains of the single wall-clock budget. A destination reached
    after the budget is spent is only counted (``outcome="timeout"`` with
    ``last_error="drain_timeout"`` when rows are queued): no wait, lock, or send.
    Its result carries the load-job keys of a drain when its config has
    transport load_job (see _deadline_spent_result).
    A destination in ``cfg_by_dest`` is drained with the config given for it
    (``flush`` gives each queue the config for its endpoint), others with ``cfg``.

    Lock polling has 50 ms granularity, and the deadline is checked between
    envelopes, so an insert already in flight (and its status write) can end
    shortly after it. Raises ``ValueError`` before touching any lock unless
    ``timeout_s`` is a finite number of seconds >= 0.
    """
    budget_s = validate_wait_timeout_s(timeout_s)
    deadline = time.monotonic() + budget_s
    results: list[dict[str, Any]] = []
    for dest in dest_dirs:
        dest_cfg = cfg_by_dest.get(dest, cfg) if cfg_by_dest is not None else cfg
        dest_pre_seq = (
            pre_status_seq_by_dest.get(dest)
            if pre_status_seq_by_dest is not None
            else None
        )
        dest_pre_status = (
            pre_status_by_dest.get(dest)
            if pre_status_by_dest is not None
            else None
        )
        remaining_s = deadline - time.monotonic()
        if remaining_s <= 0:
            results.append(
                _deadline_spent_result(
                    Path(dest),
                    load_job=str(getattr(dest_cfg, "transport", "") or "") == "load_job",
                    pre_status_seq=dest_pre_seq,
                    pre_status=dest_pre_status,
                )
            )
            continue
        results.append(
            drain_destination(
                dest,
                dest_cfg,
                once=True,
                deadline_s=remaining_s,
                ignore_backoff=ignore_backoff,
                client=client,
                api_base=api_base,
                wait_for_lock=True,
                pre_status_seq=dest_pre_seq,
                pre_status=dest_pre_status,
            )
        )
    return results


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
    cleaned: str, env: Mapping[str, str], home_dir: Path | None
) -> Path:
    """Expands `~user`; `home_dir` is what `~` expands to, or None."""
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
            user_dir = home_dir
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
    if not suffix:
        return user_dir
    return user_dir / f"./{suffix}"


def _expand_path_with_env(
    raw: str,
    env: Mapping[str, str] | None = None,
    *,
    config_mod: Any = None,
) -> Path:
    """Expands `~` as config.expand_home_path() does, with or without config.py.

    A ./~name path is taken against the current directory (_dot_tilde_path()).
    """
    anchored = _dot_tilde_path(raw)
    if anchored is not None:
        return Path(anchored)
    env_map = os.environ if env is None else env
    expand_fn = (
        (
            getattr(config_mod, "expand_home_path", None)
            or getattr(config_mod, "_expand_path", None)
        )
        if config_mod is not None
        else None
    )
    if callable(expand_fn):
        return Path(expand_fn(raw, env_map))
    cleaned = raw.strip()
    if cleaned.startswith("~"):
        home_raw = (env_map.get("HOME") or "").strip() or (
            env_map.get("USERPROFILE") or ""
        ).strip()
        if not home_raw and os.name == "nt":
            homedrive = (env_map.get("HOMEDRIVE") or "").strip()
            homepath = (env_map.get("HOMEPATH") or "").strip()
            if homedrive and homepath and homepath[:1] in ("/", "\\"):
                home_raw = homedrive + homepath
        if (
            not home_raw
            and os.name != "nt"
            and env_map is os.environ
            and "HOME" not in env_map
        ):
            # Only the live environment with HOME unset may use the passwd home.
            try:
                import pwd  # noqa: PLC0415

                home_raw = pwd.getpwuid(os.getuid()).pw_dir or ""
            except (ImportError, KeyError, OSError, AttributeError, TypeError):
                home_raw = ""
        home_dir: Path | None = None
        if home_raw and "\x00" not in home_raw:
            cand_home = Path(home_raw)
            if cand_home.is_absolute():
                home_dir = cand_home
        if cleaned != "~" and not cleaned.startswith(("~/", "~\\")):
            return _expand_tilde_user_fallback(cleaned, env_map, home_dir)
        if home_dir is None:
            return Path(cleaned)
        if cleaned == "~":
            return home_dir
        suffix = cleaned[2:].lstrip("/\\")
        if not suffix:
            return home_dir
        return home_dir / f"./{suffix}"
    return Path(raw)


_RETENTION_NOT_FORWARDED: Any = object()


def _load_drainer_config(
    *,
    config_path: str | None,
    http_timeout: float | None,
    max_retry_age: int | None,
    batch_size: int | None,
    max_batch_bytes: int | None,
    partition_expiration_days: Any = _RETENTION_NOT_FORWARDED,
) -> Any:
    """Resolve the drainer's config, then apply explicitly forwarded flags.

    The drainer has no workspace, so ``projects`` rules in ``config_path`` do not
    apply here. ``ensure_drainer`` forwards the caller's effective destination
    (as environment variables) and retention (``partition_expiration_days``:
    an int, or None to clear). Envelope destination metadata still wins over
    both; see ``_extract_destination``.
    """
    # Detached drainer resolves global/env defaults without a workspace path;
    # workspace-local policies are enforced at hook and CLI enqueue time.
    cfg: Any = None
    config_mod = _import_sibling("config")
    if config_mod is not None and callable(getattr(config_mod, "resolve_config", None)):
        try:
            cfg = config_mod.resolve_config(config_path=config_path)
        except Exception:
            cfg = None

    if cfg is None:
        class _FallbackConfig:
            pass

        cfg = _FallbackConfig()
        cfg.http_timeout_s = 15.0
        cfg.max_retry_age_s = DEFAULT_MAX_RETRY_AGE_S
        cfg.batch_size = _spool.DEFAULT_BATCH_SIZE
        cfg.max_batch_bytes = _spool.DEFAULT_MAX_BATCH_BYTES
        cfg.access_token_command = []
        cfg.access_token_command_malformed = False
        cfg.http_endpoint = ""
        cfg.auto_create_table = True
        cfg.partition_expiration_days = None
        cfg.transport = "insert_all"
        cfg.load_job_interval_s = _DEFAULT_LOAD_JOB_INTERVAL_S
        cfg.load_job_max_bytes = _DEFAULT_LOAD_JOB_MAX_BYTES
        cfg.load_job_project = ""
        if config_path:
            try:
                cfg_file = _expand_path_with_env(
                    config_path, os.environ, config_mod=config_mod
                )
                raw = (
                    None
                    if _has_unexpanded_tilde(cfg_file)
                    else json.loads(cfg_file.read_text(encoding="utf-8"))
                )
                defaults = raw.get("defaults") if isinstance(raw, dict) else None
                if isinstance(defaults, dict):
                    if "access_token_command" in defaults:
                        norm_cmd, norm_malformed = _normalize_drainer_command(
                            defaults.get("access_token_command")
                        )
                        if norm_malformed:
                            cfg.access_token_command = []
                            cfg.access_token_command_malformed = True
                        elif norm_cmd is not None:
                            cfg.access_token_command = norm_cmd
                            cfg.access_token_command_malformed = False
                    if isinstance(defaults.get("http_endpoint"), str):
                        cleaned_ep = defaults["http_endpoint"].strip().rstrip("/")
                        if cleaned_ep:
                            cfg.http_endpoint = cleaned_ep
                    raw_timeout = defaults.get("http_timeout_s")
                    if isinstance(raw_timeout, (int, float)) and not isinstance(raw_timeout, bool):
                        try:
                            parsed_timeout = float(raw_timeout)
                        except (TypeError, ValueError, OverflowError):
                            parsed_timeout = float("nan")
                        if math.isfinite(parsed_timeout):
                            cfg.http_timeout_s = max(0.1, min(300.0, parsed_timeout))
                    raw_retry = defaults.get("max_retry_age_s")
                    if isinstance(raw_retry, int) and not isinstance(raw_retry, bool):
                        cfg.max_retry_age_s = max(60, min(7 * 86_400, int(raw_retry)))
                    raw_batch = defaults.get("batch_size")
                    if isinstance(raw_batch, int) and not isinstance(raw_batch, bool):
                        cfg.batch_size = max(1, min(5000, int(raw_batch)))
                    raw_bytes = defaults.get("max_batch_bytes")
                    if isinstance(raw_bytes, int) and not isinstance(raw_bytes, bool):
                        cfg.max_batch_bytes = max(4096, min(10 * 1024 * 1024, int(raw_bytes)))
                    if "partition_expiration_days" in defaults:
                        cfg.partition_expiration_days = _parse_optional_retention_days(
                            defaults.get("partition_expiration_days")
                        )
                    transport = _parse_transport(defaults.get("transport"))
                    if transport is not None:
                        cfg.transport = transport
                    interval = _bounded_int(
                        defaults.get("load_job_interval_s"),
                        _MIN_LOAD_JOB_INTERVAL_S,
                        _MAX_LOAD_JOB_INTERVAL_S,
                    )
                    if interval is not None:
                        cfg.load_job_interval_s = interval
                    max_bytes = _bounded_int(
                        defaults.get("load_job_max_bytes"),
                        _MIN_LOAD_JOB_MAX_BYTES,
                        _HARD_LOAD_JOB_MAX_BYTES,
                    )
                    if max_bytes is not None:
                        cfg.load_job_max_bytes = max_bytes
                    if isinstance(defaults.get("load_job_project"), str):
                        cfg.load_job_project = defaults["load_job_project"].strip()
            except (OSError, ValueError, OverflowError, RecursionError):
                pass
        exp_env = os.environ.get("BQAA_PARTITION_EXPIRATION_DAYS", "").strip()
        if exp_env:
            parsed_env_exp = _parse_optional_retention_days(exp_env)
            if parsed_env_exp is not None:
                cfg.partition_expiration_days = parsed_env_exp
        cmd_env = os.environ.get("BQAA_ACCESS_TOKEN_COMMAND", "").strip()
        if cmd_env:
            norm_cmd, norm_malformed = _normalize_drainer_command(cmd_env)
            if norm_malformed:
                cfg.access_token_command = []
                cfg.access_token_command_malformed = True
            elif norm_cmd is not None:
                cfg.access_token_command = norm_cmd
                cfg.access_token_command_malformed = False
        # As in config.py, only BQAA_HTTP_ENDPOINT sets the endpoint; the client
        # applies BQAA_BIGQUERY_API_BASE above it.
        ep_env = os.environ.get("BQAA_HTTP_ENDPOINT", "").strip().rstrip("/")
        if ep_env:
            cfg.http_endpoint = ep_env
        transport_env = _parse_transport(os.environ.get("BQAA_TRANSPORT"))
        if transport_env is not None:
            cfg.transport = transport_env
        for env_key, attr, low, high in (
            (
                "BQAA_LOAD_JOB_INTERVAL_S",
                "load_job_interval_s",
                _MIN_LOAD_JOB_INTERVAL_S,
                _MAX_LOAD_JOB_INTERVAL_S,
            ),
            (
                "BQAA_LOAD_JOB_MAX_BYTES",
                "load_job_max_bytes",
                _MIN_LOAD_JOB_MAX_BYTES,
                _HARD_LOAD_JOB_MAX_BYTES,
            ),
        ):
            if env_key in os.environ:
                value = _bounded_int(os.environ[env_key], low, high)
                if value is not None:
                    setattr(cfg, attr, value)
        if "BQAA_LOAD_JOB_PROJECT" in os.environ:
            cfg.load_job_project = os.environ["BQAA_LOAD_JOB_PROJECT"].strip()
        # As in config.py: load jobs need a drainer lock that excludes others.
        if fcntl is None and cfg.transport == "load_job":
            cfg.transport = "insert_all"

    # CLI flags explicitly forwarded by ensure_drainer or operators always
    # override resolved defaults.
    if config_path:
        cfg.config_path = config_path
    return _apply_drainer_flags(
        cfg,
        http_timeout=http_timeout,
        max_retry_age=max_retry_age,
        batch_size=batch_size,
        max_batch_bytes=max_batch_bytes,
        partition_expiration_days=partition_expiration_days,
    )


def _apply_drainer_flags(
    cfg: Any,
    *,
    http_timeout: float | None,
    max_retry_age: int | None,
    batch_size: int | None,
    max_batch_bytes: int | None,
    partition_expiration_days: Any = _RETENTION_NOT_FORWARDED,
) -> Any:
    """Sets on `cfg` the settings that drainer flags give, and returns it."""
    if http_timeout is not None:
        cfg.http_timeout_s = float(http_timeout)
    if max_retry_age is not None:
        cfg.max_retry_age_s = int(max_retry_age)
    if batch_size is not None:
        cfg.batch_size = int(batch_size)
    if max_batch_bytes is not None:
        cfg.max_batch_bytes = int(max_batch_bytes)
    if partition_expiration_days is not _RETENTION_NOT_FORWARDED:
        cfg.partition_expiration_days = _parse_optional_retention_days(
            partition_expiration_days
        )
    return cfg


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Detached BigQuery Agent Analytics spool drainer."
    )
    parser.add_argument("--dest-dir", required=True, help="Destination spool directory")
    parser.add_argument("--config", default=None, help="Optional global bqaa.json path")
    parser.add_argument("--once", action="store_true", help="Run a single drain pass and exit")
    parser.add_argument("--ignore-backoff", action="store_true", help="Ignore retry backoff timers")
    parser.add_argument("--deadline", type=float, default=600.0, help="Overall drainer wall-clock limit (s)")
    parser.add_argument("--idle-exit", type=float, default=DEFAULT_IDLE_EXIT_S, help="Idle exit timeout (s)")
    parser.add_argument("--http-timeout", type=float, default=None, help="Per-request HTTP deadline (s)")
    parser.add_argument("--max-retry-age", type=int, default=None, help="Max envelope age before dead-letter (s)")
    parser.add_argument("--batch-size", type=int, default=None)
    parser.add_argument("--max-batch-bytes", type=int, default=None)
    parser.add_argument(
        "--routed",
        action="store_true",
        help="Skip the http_endpoint check that ensure_drainer has made for this queue",
    )
    parser.add_argument(
        "--partition-expiration-days",
        type=_parse_retention_flag,
        default=_RETENTION_NOT_FORWARDED,
        help=(
            "Retention for tables auto-created from queued rows that do not record"
            " their own (1..36500, or 'none'). Envelope metadata takes precedence."
        ),
    )
    argv_list = list(sys.argv[1:] if argv is None else argv)
    args = parser.parse_args(argv_list)

    flags = {
        "http_timeout": args.http_timeout,
        "max_retry_age": args.max_retry_age,
        "batch_size": args.batch_size,
        "max_batch_bytes": args.max_batch_bytes,
        "partition_expiration_days": args.partition_expiration_days,
    }
    cfg = _load_drainer_config(config_path=args.config, **flags)
    config_mod = _import_sibling("config")
    dest_dir = _expand_path_with_env(
        args.dest_dir, os.environ, config_mod=config_mod
    )
    try:
        drain_cfg = cfg
        if not args.routed and not _has_unexpanded_tilde(dest_dir):
            # As `drain` does: the queue goes to the endpoint of the configs that
            # write to it, or stays. (A ~ that cannot be expanded fails below.)
            drain_cfg = route_queues(cfg, [dest_dir], config_mod=config_mod)[dest_dir]
            if drain_cfg is not cfg and not isinstance(drain_cfg, str):
                # The flags given apply to the config the queue goes out with.
                drain_cfg = _apply_drainer_flags(copy.copy(drain_cfg), **flags)
        if isinstance(drain_cfg, str):
            res = skipped_destination_result(dest_dir, drain_cfg)
            for line in held_queue_lines([res]):
                print(line, file=sys.stderr)
        else:
            res = drain_destination(
                dest_dir,
                drain_cfg,
                once=args.once,
                deadline_s=args.deadline,
                ignore_backoff=args.ignore_backoff,
                idle_exit_s=args.idle_exit,
            )
    except OSError as exc:
        err = (
            _bq_rest.redact_diagnostic(str(exc), 1000)
            if _bq_rest is not None
            else str(exc)
        )
        print(f"error: {err}", file=sys.stderr)
        return 1
    if not args.once and (
        res.get("outcome") == "deferred"
        or (
            res.get("outcome") in ("timeout", "retry")
            and _has_scheduled_load_job_retry(dest_dir, res)
        )
    ):
        _start_successor(args, argv_list)
    return 1 if res.get("outcome") in ("error", "timeout", "locked") else 0


def _start_successor(args: argparse.Namespace, argv: list[str]) -> bool:
    """Start the next drainer of a load-job chain; True when one was started.

    Only for a drainer that ensure_drainer started in load-job mode (it sets
    _CONFIG_STAMP_ENV), after a drain that ended with rows waiting for a batch
    to come due or a job to end. A config file changed since then ends the
    chain: the next hook starts a drainer with the new settings. A deadline
    under _LOAD_JOB_MIN_DEADLINE_S starts none, so no short run respawns fast.
    """
    stamp = (os.environ.get(_CONFIG_STAMP_ENV) or "").strip()
    if not stamp or not args.config:
        return False
    # Written so that a NaN deadline starts none.
    if not args.deadline >= _LOAD_JOB_MIN_DEADLINE_S:
        return False
    if _config_stamp(args.config) != stamp:
        return False
    try:
        _spawn_detached(
            [sys.executable, str(Path(__file__).resolve()), *argv],
            {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
    except OSError:
        return False
    return True


if __name__ == "__main__":
    raise SystemExit(main())
