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

"""Opt-in load-job transport: send spooled rows to BigQuery as batch load jobs.

The default transport streams rows with ``tabledata.insertAll``. In load-job
mode the drainer hands its pending envelopes to :func:`process_pending`, which
groups them into one batch per destination table, sends the batch as a single
multipart ``jobs.insert`` upload of newline-delimited JSON, and follows the job
with ``jobs.get`` until it is done.

A batch is recorded in a manifest (``.load_batch.json``) in the destination
directory before anything is sent, and the manifest says ``submitted`` before
each upload leaves. That gives two guarantees:

* a job id is used for one payload only, and a new id is minted only after the
  old one was seen to fail, so a crash, a lost reply or a ``jobs.get`` 404
  never loads a sealed batch twice. A refused upload goes back to ``sealed``
  only when no earlier upload of its id can have made the job: one sent again
  after a ``jobs.get`` 404 stays ``submitted``. The one exception: when
  ``jobs.get`` keeps answering 404 for a job that no 409 reply has shown to
  exist, and a listed file has changed or gone, the manifest is dropped after
  ``GET_MISS_LIMIT`` misses over ``GET_MISS_GRACE_S`` seconds, and the rows of
  the other files may load twice;
* an envelope is removed only when its rows, read again at that moment, give
  the newline-delimited JSON the batch was sealed from, and only after the
  record of ended batches (below) lists the batch: the job ended without an
  error, or the envelope's rows are in a copy. The other fields of the
  envelope are not compared: the hook writes an envelope again under the same
  name, with a new ``enqueued_at``, when it could not clear its outbox, and
  that file still holds the sealed rows. A listed file that cannot be read for
  a reason that may pass (no file descriptor left, no permission) keeps the
  batch as it is until a later call reads it.

A 404 says "no such job" or "no such table" only when it is a BigQuery error
with the reason ``notFound``. Any other 404 (the page of a proxy, a route the
endpoint does not serve) proves nothing about a job: after such a reply to
``jobs.get`` the batch stays ``submitted``, and no upload is sent again.

The hook can also write its rows again after their batch is over, when the
manifest is gone: the same file once more, or, when it recovers a large
outbox, the same rows split into other files. So the batches this module
ended are listed in a second file, ``.load_completed.json``: the name of each
file, the digest of its rows, an id for each row, and what became of them
(``loaded``, ``dead_letter`` or ``uncertain``). The id of a row is a digest of
its destination table and its ``event_id`` (of its whole line when it has
none): the same event has the same id in any file, also when a privacy
setting has changed its content in the meantime. A batch is listed before the
first of its files is removed.

Before a pending file is sealed, or left to ``insertAll``, the rows the
record lists are taken out of it: the file is written again without them, or
removed when no row is left. Before it is sealed, a row whose id an earlier
row of the same file has is taken out in the same way: the hook can put one
event into a file twice (an import of two snapshots of one conversation), and
one job would load both. Two kinds of file are sent again on purpose,
and only the rows the record lists as ``loaded`` are taken out of those: a
replay of dead-letter files (it has a ``replayed_from`` key) and a
dead-letter file put back by hand (``quarantined_at``), also under the name
its rows had before. A file marked ``dry_run`` is never changed. Two pending
files with the same row never go into one batch: the second waits until the
record says what became of the row. A pending file that cannot be read, for
a reason that may pass, is not left to ``insertAll`` while the record lists
rows or a batch is unfinished: it may hold one of those rows, and it waits
until a later call reads it. To send listed rows again on purpose, for
example into a table that was emptied, remove ``.load_completed.json``.

A batch leaves the list when a later batch is listed and it is older than
``COMPLETED_KEEP_S`` seconds, or the list holds more than
``COMPLETED_MAX_FILES`` files or ``COMPLETED_MAX_ROWS`` rows. Both limits are
soft: the newest batch is always listed whole, also when it alone is over a
limit. Rows written again after their batch left the list are sent as new
ones. Rows the caller sent through ``insertAll`` are never in the list.

A failure that may pass is tried again for as long as ``max_retry_age_s``
allows. The retry age of a batch is the time it has spent failing: a gap
between two failures counts for at most an hour, so a closed laptop does not
use it up, and the time the rows waited to be sent does not count at all. A
batch past that age goes to dead-letter when no job can have loaded its rows.
When a job may have loaded them (the job could not be followed to its end, or
it ended with another row count than the batch has), the rows go to
``load-uncertain/`` instead, each file with the id, the project and the
location of that job. No replay reads that directory: the rows are sent again
only after someone has checked the job and moved the file to ``dead-letter/``.
When the hook wrote rows of such a batch again in other files while the job
was on its way, they are found there by their ids and go to
``load-uncertain/`` as well: the copy then holds the rows that were found,
and its ``rows_sha256`` is the digest of those. The record lists every row of
such a batch all the same, and which of them a copy holds. A row of it that
turns up in a pending file later is not sent under a new job: it joins the
copy of the file it was sealed in.

The rows of a batch are set aside in this order: the copies are written, the
record of ended batches lists the batch, the pending files are removed. A
call that was stopped in between goes on where it stopped, and it writes no
copy a second time: not when the copy is there, and not when a replay has
taken the copy back to the pending files in the meantime. A pending file is
removed only when the record lists it with the rows it holds.

A job that ends with the reason ``invalid`` (a row the table does not take)
is not sent again, and its batch is not dead-lettered: the manifest turns
``delegated``, and the caller's ``insertAll`` path takes the files and
rejects only the bad rows. The same is done when the first upload of a batch
is refused with a 403 that names no quota (the caller may not make load jobs,
and ``insertAll`` does not need that permission) or answered with a 404 that
is not a BigQuery error (the endpoint serves no upload route, and
``insertAll`` does not use one).

The location of a job is the location of its dataset, read with
``datasets.get``. It is never guessed: the files of a dataset that cannot be
located go through ``insertAll``.

The caller holds the drainer lock, which must exclude other drainers
(``fcntl``). This module never imports ``drainer``, ``schema``, ``sanitize``
or ``config`` itself; ``bigquery_rest.redact_diagnostic`` loads ``sanitize``
the first time it redacts a message.
"""

from __future__ import annotations

import collections
import dataclasses
import errno
import hashlib
import importlib
import json
import math
import os
import random
import re
import secrets
import stat
import time
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import quote, urlencode

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX
    fcntl = None


def _import_sibling(module_name: str) -> Any:
    pkg = __package__
    if pkg:
        try:
            return importlib.import_module(f"{pkg}.{module_name}")
        except ImportError:
            pass
    return importlib.import_module(module_name)


_bq_rest = _import_sibling("bigquery_rest")
_spool = _import_sibling("spool")

MANIFEST_FILENAME = ".load_batch.json"  # dot-prefixed: never listed as a pending envelope
FLUSH_MARKER_FILENAME = ".load_flush"
MANIFEST_VERSION = 2  # 2: each listed file has the ids of its rows
DEFAULT_INTERVAL_S, MIN_INTERVAL_S, MAX_INTERVAL_S = 3600, 300, 21_600
DEFAULT_MAX_BYTES = 4 * 1024 * 1024
MIN_MAX_BYTES = 64 * 1024
# Under the official client's 5 MiB limit for a multipart upload.
HARD_MAX_BYTES = 5 * 1024 * 1024 - 64 * 1024
JSON_COLUMNS = ("content", "attributes", "latency_ms")
# Reasons of a failed job that may pass: the ones insertAll tries again, and the
# ones BigQuery gives only to a job.
JOB_RETRYABLE_REASONS = frozenset(_bq_rest.RETRYABLE_REASONS) | frozenset(
    {"jobBackendError", "jobInternalError", "jobRateLimitExceeded", "badGateway"}
)
QUOTA_REASONS = frozenset(
    {"quotaExceeded", "rateLimitExceeded", "userRateLimitExceeded", "jobRateLimitExceeded"}
)

# The batches this module ended, so that rows the hook writes again after their
# batch is over are not sent a second time. The hook keeps an unfinished outbox
# entry with no time limit, so no window covers every case: this one is the 90
# days for which the plugin remembers a replayed file, and the two size caps
# keep the record small enough to read on every call (ROW_ID_HEX bytes for each
# row: about one megabyte at both caps). The caps are soft bounds: a batch
# leaves the record only when a later one is listed, so the newest batch is
# always there whole, also when it alone has more files or rows than a cap.
COMPLETED_FILENAME = ".load_completed.json"  # dot-prefixed, as the manifest
COMPLETED_VERSION = 2  # 2: each listed file has the ids of its rows (and may have ``copied``)
COMPLETED_KEEP_S = 90 * 86400.0
COMPLETED_MAX_FILES = 2_000
COMPLETED_MAX_ROWS = 20_000
# The id of a row is this many hex digits of a SHA-256 digest (96 bits).
ROW_ID_HEX = 24
# Rows whose job may have loaded them: a sibling of dead-letter that no replay reads.
UNCERTAIN_DIRNAME = "load-uncertain"

MAX_BACKOFF_S = 300.0
QUOTA_BACKOFF_S = 600.0
MAX_QUOTA_BACKOFF_S = 3600.0
NEXT_BATCH_MIN_LEFT_S = 30.0
# An upload is sent only with this much time left before the deadline (the default
# timeout of one request, bigquery_rest.DEFAULT_HTTP_TIMEOUT_S); its timeout is cut to
# the time left.
MIN_UPLOAD_BUDGET_S = 15.0
# Any other request, a poll sleep or a table create starts only with this much
# time left; the timeout of a GET or of a table create is cut to the time left.
MIN_REQUEST_BUDGET_S = 2.0
GET_MISS_LIMIT = 3
GET_MISS_GRACE_S = 600.0
# A table this module created can stay invisible to load jobs for a while: for
# this long a "not found" is tried again, first after TABLE_CREATE_RETRY_S.
TABLE_CREATE_GRACE_S = 600.0
TABLE_CREATE_RETRY_S = 30.0
_POLL_STEPS_S = (1.0, 2.0, 3.0, 5.0)  # the last step repeats
_SEAL_MINT_TRIES = 8

_STATES = ("sealed", "submitted", "completing", "failed", "uncertain", "delegated")
_OUTCOMES = ("loaded", "dead_letter", "uncertain")  # of a batch in the record
_JOB_STATES = frozenset({"PENDING", "RUNNING", "DONE"})
_LOCATION_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,63}\Z", re.ASCII)
_SEAL_RE = re.compile(r"^[0-9a-f]{32}\Z", re.ASCII)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z", re.ASCII)
_HEX_RE = re.compile(r"^[0-9a-f]*\Z", re.ASCII)
_COUNT_RE = re.compile(r"^[0-9]{1,19}\Z", re.ASCII)
_LABEL_BAD_CHAR_RE = re.compile(r"[^a-z0-9_-]", re.ASCII)

# Load-job mode needs a drainer lock that excludes other drainers. Without
# fcntl that lock excludes nobody, and two drainers could seal the same files.
_EXCLUSIVE_LOCK = fcntl is not None

# Back-off for failures that leave no manifest to record it in (no token, no
# location, a local read, write or unlink error), per destination directory:
# (failures in a row, time.monotonic() value of the next try).
_MEMORY_BACKOFF: dict[str, tuple[int, float]] = {}

_LEFT_ALONE = object()
_UNREADABLE = object()  # a listed file could not be read, for a reason that may pass
_DELEGATED = object()  # a batch was not sealed: its files were left to insertAll

# ``spool.replay_dead_letters`` names the pending file of a replay like this.
_REPLAY_PREFIX = "replay-"

# Errors of opening a listed file that show another kind of file took its name:
# a symlink (ELOOP; EMLINK on FreeBSD), or a socket or a device node (ENXIO).
_REPLACED_ERRNOS = frozenset(
    code
    for code in (getattr(errno, name, None) for name in ("ELOOP", "EMLINK", "ENXIO"))
    if code is not None
)


@dataclasses.dataclass(frozen=True)
class BatchPass:
    """What one :func:`process_pending` call leaves to its caller."""

    delegate: tuple[Path, ...]  # envelopes the caller sends through its insertAll path
    held: frozenset[str]  # file names the caller must not touch: see process_pending
    wake_at: float | None  # time.monotonic() value at which to call again; None: nothing waits
    waiting: bool  # rows remain and only time is needed: batch not due yet, or its job still runs
    did_work: bool


@dataclasses.dataclass(frozen=True)
class JobOutcome:
    """A classified ``jobs.insert`` or ``jobs.get`` reply.

    ``classify_insert`` kinds: accepted, conflict, auth, quota, denied,
    not_found, no_upload, rejected, unknown. ``classify_job`` kinds: missing,
    running, done, failed, unknown.
    """

    kind: str
    message: str = ""
    dataset_missing: bool = False
    reason: str = ""
    output_rows: int | None = None  # done: None when absent, -1 when not a count


@dataclasses.dataclass(frozen=True)
class _Item:
    path: Path
    destination: tuple[str, str, str, bool, int | None]
    digest: str  # of ``part``
    rows: int
    part: bytes
    row_ids: str  # the id of each row, one after the other


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_count(value: Any) -> bool:
    return _is_int(value) and 0 <= value < 2**31


def _is_finite(value: Any) -> bool:
    if _is_int(value):
        return abs(value) <= 2**53
    return isinstance(value, float) and math.isfinite(value)


def _redact(text: Any) -> str:
    """The one place where error text is made safe to store or print."""
    return str(_bq_rest.redact_diagnostic(str(text), 1000))


def _new_seal_id() -> str:
    return secrets.token_hex(16)


def _job_id(seal_id: str, attempt: int) -> str:
    return f"bqaa_agy_{seal_id}_a{attempt}"


def _boundary(seal_id: str) -> str:
    return f"bqaa_{seal_id}"


def _label_version() -> str:
    version = str(_bq_rest.CLIENT_ATTRIBUTION).rpartition("/")[2].lower()
    return _LABEL_BAD_CHAR_RE.sub("-", version)[:63]


def _backoff_s(attempts: int, cap: float = MAX_BACKOFF_S) -> float:
    """Jittered exponential back-off up to ``cap`` (300 s as ``drainer.compute_backoff_s``)."""
    exp = min(max(0, attempts - 1), 12)
    base = min(cap, 1.0 * (2**exp))
    return random.uniform(0.5 * base, base)


def _quota_backoff_s(attempts: int) -> float:
    """600 s, doubling up to 3,600 s: load jobs use a daily per-table quota."""
    return min(MAX_QUOTA_BACKOFF_S, QUOTA_BACKOFF_S * (2 ** min(max(0, attempts - 1), 8)))


def _cfg_int(cfg: Any, name: str, default: int, low: int, high: int) -> int:
    value = getattr(cfg, name, None)
    if not _is_int(value):
        return default
    return min(high, max(low, value))


def _safe_name(name: Any) -> bool:
    """A plain pending-envelope file name: no directory part, no dot prefix."""
    return (
        isinstance(name, str)
        and 0 < len(name) <= 255
        and _spool._is_pending_filename(name)
        and not any(ch in name for ch in "/\\\x00")
        and Path(name).name == name
    )


def _vanished(exc: BaseException) -> bool:
    return isinstance(exc, FileNotFoundError) or isinstance(exc.__cause__, FileNotFoundError)


def _swap(obj: Any, name: str, value: Any) -> Callable[[], None]:
    """Set ``obj.name`` on the instance; the returned call puts back what was there."""
    own = name in vars(obj)
    old = vars(obj).get(name)
    setattr(obj, name, value)

    def restore() -> None:
        if own:
            setattr(obj, name, old)
        else:
            delattr(obj, name)

    return restore


def _read_failure(exc: OSError) -> str:
    """Why a listed file could not be read: "gone", "changed" or "unreadable".

    "changed": another kind of file holds the name and spool refuses it (a
    symlink, a FIFO, a directory, a file of another user), so it is not the
    sealed file. "unreadable": any other error (no file descriptor left,
    EACCES, EIO), which may pass; nothing is decided from it.
    """
    if _vanished(exc):
        return "gone"
    cause = exc.__cause__
    if isinstance(exc, _spool.SpoolSecurityError) and cause is None:
        return "changed"
    code = cause.errno if isinstance(cause, OSError) else exc.errno
    return "changed" if code in _REPLACED_ERRNOS else "unreadable"


def _parse_object(raw: bytes) -> dict[str, Any] | None:
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _checked_destination(value: Any) -> tuple[str, str, str, bool, int | None] | None:
    """``value`` if it is a valid (project, dataset, table, auto_create, retention)."""
    if not isinstance(value, (tuple, list)) or len(value) != 5:
        return None
    project, dataset, table, auto_create, partition_exp = value
    try:
        _bq_rest.validate_gcp_project(project, label="project")
        _bq_rest.validate_dataset_id(dataset)
        _bq_rest.validate_table_id(table)
    except ValueError:
        return None
    if not isinstance(auto_create, bool):
        return None
    if partition_exp is not None and not (
        _is_int(partition_exp)
        and 1 <= partition_exp <= _bq_rest.MAX_PARTITION_EXPIRATION_DAYS
    ):
        return None
    return project, dataset, table, auto_create, partition_exp


def _dead_letter_envelope(
    envelope: Mapping[str, Any], rows: Sequence[Any], reason: str, now: float
) -> dict[str, Any]:
    """The dead-letter file of one sealed envelope, in the form of ``spool.quarantine_rows``."""
    destination = envelope.get("destination")
    attempts = envelope.get("attempts")
    enqueued_at = envelope.get("enqueued_at")
    out: dict[str, Any] = {
        "version": _spool.SPOOL_VERSION,
        "destination": dict(destination) if isinstance(destination, dict) else {},
        "enqueued_at": float(enqueued_at if _is_finite(enqueued_at) and enqueued_at else now),
        "quarantined_at": float(now),
        "attempts": attempts if _is_count(attempts) else 0,
        "reason": _redact(reason) or "rejected",
        "row_errors": {},
        "rows": [dict(row) for row in rows],
    }
    if envelope.get("dry_run"):
        out["dry_run"] = True
    return out


def _dead_letter_name(entry: Mapping[str, Any]) -> str:
    """The dead-letter file name of a sealed file: the same on every try."""
    identity = entry["name"].encode("utf-8", "surrogatepass") + b"\0"
    identity += entry["rows_sha256"].encode("ascii")
    return f"dl-{hashlib.sha256(identity).hexdigest()[:32]}.json"


def uncertain_dir(dest_dir: Path) -> Path:
    """Where rows wait whose load job may have loaded them.

    A sibling of the dead-letter directory. ``spool.replay_dead_letters`` and
    the pending listing do not read it, so nothing sends these rows again by
    itself. Each file is a dead-letter envelope with six more keys:
    ``job_id``, ``job_project`` and ``location`` (the job to check),
    ``source_file`` (the sealed file its rows are of), ``rows_sha256`` (the
    digest of the rows in this file: all rows of the sealed file, or the
    ones that were found in other files) and ``created_at``. A file with
    some rows of its sealed file is written again, with one row more, when
    another of them turns up in a pending file. Once the job is known to
    have loaded nothing, the file can be moved to ``dead-letter/`` and
    replayed from there.
    """
    return Path(dest_dir) / UNCERTAIN_DIRNAME


def _uncertain_name(entry: Mapping[str, Any], job_id: str) -> str:
    """The file name of a sealed file in ``load-uncertain/``: the same on every try.

    The job id is part of it: the same rows under another job are another case to check.
    """
    identity = entry["name"].encode("utf-8", "surrogatepass") + b"\0"
    identity += entry["rows_sha256"].encode("ascii") + b"\0" + job_id.encode("ascii")
    return f"lu-{hashlib.sha256(identity).hexdigest()[:32]}.json"


def _uncertain_envelope(
    envelope: Mapping[str, Any],
    rows: Sequence[Any],
    reason: str,
    now: float,
    m: Mapping[str, Any],
    part: Mapping[str, Any],
) -> dict[str, Any]:
    """The ``load-uncertain/`` file of one sealed envelope: see :func:`uncertain_dir`.

    ``part`` is what the record lists for ``rows``: the listed file itself,
    or the rows of it that were found in other files.
    """
    out = _dead_letter_envelope(envelope, rows, reason, now)
    out.update(
        job_id=m["job_id"],
        job_project=m["job_project"],
        location=m["location"],
        source_file=part["name"],
        rows_sha256=part["rows_sha256"],
        created_at=float(now),
    )
    return out


def _rows_part(raw: bytes) -> tuple[dict[str, Any], bytes] | None:
    """The envelope in ``raw`` and the NDJSON lines of its rows, if a load job can carry them."""
    envelope = _parse_object(raw)
    rows = envelope.get("rows") if envelope is not None else None
    if envelope is None or not isinstance(rows, list):
        return None
    try:
        return envelope, b"".join(ndjson_line(row) for row in rows)
    except ValueError:
        return None


def _lines(rows: Sequence[Any]) -> list[bytes | None]:
    """The NDJSON line of each row; None for a row a load job should not carry."""
    lines: list[bytes | None] = []
    for row in rows:
        try:
            lines.append(ndjson_line(row))
        except ValueError:
            lines.append(None)
    return lines


def _row_ids(
    destination: Sequence[Any], rows: Sequence[Any], lines: Sequence[bytes | None]
) -> list[str]:
    """The id of each row: the same for the same event, in whichever file it is.

    A digest of the destination table and of the row's ``event_id``, the id
    the hook gives an event before it is spooled (``insertAll`` sends it as
    the ``insertId``). A row without one is known by its NDJSON line. A row
    with neither gets "", and is never taken for another row.
    """
    table = "\0".join(str(part) for part in destination[:3])
    base = hashlib.sha256(table.encode("utf-8", "surrogatepass") + b"\0")
    ids = []
    for row, line in zip(rows, lines):
        event_id = row.get("event_id") if isinstance(row, dict) else None
        if isinstance(event_id, str) and event_id:
            mark = b"e\0" + event_id.encode("utf-8", "surrogatepass")
        elif line is not None:
            mark = b"r\0" + line
        else:
            ids.append("")
            continue
        digest = base.copy()
        digest.update(mark)
        ids.append(digest.hexdigest()[:ROW_ID_HEX])
    return ids


def _split_ids(joined: str) -> list[str]:
    """The row ids of a listed file, as a manifest and the record keep them."""
    return [joined[at : at + ROW_ID_HEX] for at in range(0, len(joined), ROW_ID_HEX)]


def _envelope_bytes(envelope: Mapping[str, Any]) -> bytes:
    """An envelope as ``spool.write_envelope_atomic`` writes it."""
    try:
        return json.dumps(envelope, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    except UnicodeEncodeError:
        # A lone surrogate in a row: only its escape can be written.
        return json.dumps(envelope, separators=(",", ":")).encode("ascii")


def _unchanged(path: Path, seen: bytes) -> bool:
    """Whether ``path`` holds the bytes ``seen`` now; raises ``OSError`` if it cannot tell."""
    try:
        return bool(_spool._open_regular_nofollow_read(path) == seen)
    except OSError as exc:
        if _read_failure(exc) == "unreadable":
            raise
        return False


def _sealed_part(raw: bytes, entry: Mapping[str, Any]) -> tuple[dict[str, Any], bytes] | None:
    """The envelope in ``raw`` and its NDJSON lines, if they are the sealed ones.

    The digest of a listed file covers the lines a load job carries and no
    other field of the envelope: a file written again with a new
    ``enqueued_at`` is still the sealed file, and one whose rows changed is not.
    """
    found = _rows_part(raw)
    if found is None or len(found[0]["rows"]) != entry["rows"]:
        return None
    if hashlib.sha256(found[1]).hexdigest() != entry["rows_sha256"]:
        return None
    return found


def _holds(whole: Mapping[str, Any], part: Mapping[str, Any]) -> bool:
    """Whether the rows listed for ``whole`` have each row of ``part``, as often as it has it."""
    have = collections.Counter(_split_ids(whole["row_ids"]))
    return not collections.Counter(_split_ids(part["row_ids"])) - have


def _listed_part(
    raw: bytes, entry: Mapping[str, Any], destination: Mapping[str, Any]
) -> dict[str, Any] | None:
    """The count and the ids of the rows in ``raw``, if each is a row of a listed file.

    The copy of an uncertain batch can hold some rows of the sealed file
    only (see ``_Run._adrift``), and it has their digest, not the sealed
    one. So the rows are known by their ids: ``raw`` must hold a row, each
    of its rows must be one a load job carries, and ``entry`` must have
    each of them, as often as ``raw`` has it. ``destination`` is the table
    of the batch. None for anything else.
    """
    envelope = _parse_object(raw)
    rows = envelope.get("rows") if envelope is not None else None
    if envelope is None or not isinstance(rows, list) or not rows:
        return None
    lines = [line for line in _lines(rows) if line is not None]
    if len(lines) != len(rows):
        return None
    table = (destination["project"], destination["dataset"], destination["table"])
    part = {"rows": len(rows), "row_ids": "".join(_row_ids(table, rows, lines))}
    return part if _holds(entry, part) else None


def ndjson_line(row: Any) -> bytes:
    """Return one newline-delimited JSON line for a spooled row.

    The spool holds the JSON columns as JSON text (the ``insertAll`` form); a
    load job takes the JSON value itself, so their text is decoded. Keys whose
    value is ``None`` are dropped. Raises ``ValueError`` for a row that one
    load job should not carry, since one bad row fails the whole job: not an
    object, no ``timestamp`` string, a non-empty ``content_parts``, a JSON
    column that is not text, does not parse or holds a bare string, or a row
    that cannot be encoded.
    """
    if not isinstance(row, dict):
        raise ValueError("row is not an object")
    timestamp = row.get("timestamp")
    if not isinstance(timestamp, str) or not timestamp:
        raise ValueError("row has no timestamp")
    parts = row.get("content_parts")
    if parts is not None and parts != []:
        raise ValueError("row has content_parts")
    out: dict[str, Any] = {}
    for key, value in row.items():
        if not isinstance(key, str):
            raise ValueError("row key is not a string")
        if value is None:
            continue
        if key in JSON_COLUMNS:
            if not isinstance(value, str):
                raise ValueError(f"{key} is not JSON text")
            try:
                value = json.loads(value)
            except (ValueError, RecursionError) as exc:
                raise ValueError(f"{key} is not valid JSON") from exc
            if value is None:
                continue
            if isinstance(value, str):
                raise ValueError(f"{key} holds a bare JSON string")
        out[key] = value
    try:
        text = json.dumps(out, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
        return text.encode("utf-8") + b"\n"
    except (ValueError, TypeError, RecursionError) as exc:
        raise ValueError("row cannot be encoded") from exc


def job_resource(
    *,
    job_id: str,
    job_project: str,
    location: str,
    project: str,
    dataset: str,
    table: str,
) -> dict[str, Any]:
    """The ``jobs.insert`` resource of one load job (the table's own schema is used)."""
    return {
        "jobReference": {"projectId": job_project, "jobId": job_id, "location": location},
        "configuration": {
            "labels": {"bqaa_plugin": "antigravity", "bqaa_plugin_version": _label_version()},
            "load": {
                "destinationTable": {
                    "projectId": project,
                    "datasetId": dataset,
                    "tableId": table,
                },
                "sourceFormat": "NEWLINE_DELIMITED_JSON",
                "writeDisposition": "WRITE_APPEND",
                "createDisposition": "CREATE_NEVER",
                "ignoreUnknownValues": True,
                "maxBadRecords": 0,
                "autodetect": False,
            },
        },
    }


def multipart_body(job: Mapping[str, Any], payload: bytes, boundary: str) -> bytes:
    """The ``multipart/related`` body: the job resource, then the rows."""
    delimiter = f"--{boundary}\r\n".encode("ascii")
    return b"".join((
        delimiter,
        b"content-type: application/json; charset=UTF-8\r\n\r\n",
        json.dumps(job, sort_keys=True, separators=(",", ":")).encode("utf-8"),
        b"\r\n",
        delimiter,
        b"content-type: application/octet-stream\r\n\r\n",
        payload,
        b"\r\n",
        f"--{boundary}--".encode("ascii"),
    ))


def _api_root(api_base: Any) -> str:
    """``api_base`` without a trailing slash, or raise ``TransportError``.

    HTTPS, or HTTP on loopback only; no userinfo, query or fragment; and it
    must end with ``/bigquery/v2``, so the upload URL keeps its origin.
    """
    if not isinstance(api_base, str):
        raise _bq_rest.TransportError("BigQuery API base URL is not a string")
    _bq_rest._validate_view_api_base(api_base)
    root = api_base.rstrip("/")
    if not root.endswith("/bigquery/v2"):
        raise _bq_rest.TransportError("BigQuery API base URL must end with /bigquery/v2")
    return root


def upload_url(api_base: str, job_project: str) -> str:
    """The multipart ``jobs.insert`` URL on the origin of ``api_base``."""
    root = _api_root(api_base)
    return (
        f"{root[: -len('/bigquery/v2')]}/upload/bigquery/v2/projects/"
        f"{quote(job_project, safe='')}/jobs?uploadType=multipart"
    )


def job_url(api_base: str, job_project: str, job_id: str, location: str) -> str:
    """The ``jobs.get`` URL; the location is needed outside the US and EU."""
    root = _api_root(api_base)
    return (
        f"{root}/projects/{quote(job_project, safe='')}/jobs/{quote(job_id, safe='')}"
        f"?{urlencode({'location': location})}"
    )


def _upload_headers(token: str, boundary: str) -> dict[str, str]:
    """The headers ``_authed_request`` sets, with the multipart content type.

    ``_authed_request`` always sends ``application/json`` with a body, so the
    upload builds its own; a test holds the two sets equal.
    """
    safe_token = _bq_rest._validate_bearer_token(token, exc_cls=_bq_rest.TransportError)
    return {
        "Authorization": f"Bearer {safe_token}",
        "Accept": "application/json",
        "User-Agent": _bq_rest.CLIENT_ATTRIBUTION,
        "X-Goog-Api-Client": _bq_rest.CLIENT_ATTRIBUTION,
        "Content-Type": f'multipart/related; boundary="{boundary}"',
    }


def _error_parts(text: str) -> tuple[str, list[dict[str, Any]]]:
    body = _bq_rest._parse_json_object(text)
    error = body.get("error") if body is not None else None
    if not isinstance(error, dict):
        return "", []
    message = error.get("message")
    entries = error.get("errors")
    return (
        message if isinstance(message, str) else "",
        [e for e in entries if isinstance(e, dict)] if isinstance(entries, list) else [],
    )


def _accepted_job(text: str, job_id: str) -> bool:
    body = _bq_rest._parse_json_object(text)
    if body is None or "error" in body:
        return False
    reference = body.get("jobReference")
    status = body.get("status")
    return (
        isinstance(reference, dict)
        and reference.get("jobId") == job_id
        and isinstance(status, dict)
        and isinstance(status.get("state"), str)
        and status["state"] in _JOB_STATES
    )


def _retryable_403(text: str) -> bool:
    """Whether a 403 is to be tried again.

    It is when an entry or the message names a rate limit, a quota or a
    transient failure (the rule of insertAll), or when an entry has a reason
    that BigQuery gives only to a job (``jobRateLimitExceeded``).
    """
    error_message, entries = _error_parts(text)
    if any(_bq_rest._is_retryable_error_entry(e) for e in entries):
        return True
    reasons = (e.get("reason") for e in entries)
    if any(isinstance(r, str) and r in JOB_RETRYABLE_REASONS for r in reasons):
        return True
    return bool(_bq_rest._has_retryable_marker(error_message or text))


def _names_not_found(text: str) -> bool:
    """Whether a reply is a BigQuery error with the reason ``notFound``.

    Only such a 404 tells that a job or a table does not exist. A 404 without
    it (the page of a proxy, a route the endpoint does not serve) says
    nothing about either.
    """
    return any(entry.get("reason") == "notFound" for entry in _error_parts(text)[1])


def classify_insert(resp: Any, job_id: str) -> JobOutcome:
    """Classify a ``jobs.insert`` reply by what it proves about the job.

    As ``bigquery_rest.classify_insert_response`` does for ``insertAll``:
    after the statuses with a kind of their own (401, 403, 404, 409, 429),
    only a 400 refuses the request for good. Any other status, also a 4xx
    that a proxy can answer (407, 421, 425, 499), proves nothing about the job.
    A 403 is ``quota`` when it names a rate limit, a quota or a transient
    failure, and ``denied`` otherwise: the caller may not make this job. A 404
    is ``not_found`` when BigQuery says so with the reason ``notFound``, and
    ``no_upload`` otherwise: the request did not reach a ``jobs.insert`` that
    takes uploads.
    """
    status = resp.status
    if 200 <= status < 300:
        if _accepted_job(resp.text, job_id):
            return JobOutcome("accepted")
        return JobOutcome("unknown", f"HTTP {status} with an invalid jobs.insert reply")
    message = _bq_rest.format_api_error(status, resp.text)
    if status == 409:
        return JobOutcome("conflict", message)
    if status == 401:
        return JobOutcome("auth", message)
    if status == 429:
        return JobOutcome("quota", message)
    if status == 403:
        return JobOutcome("quota" if _retryable_403(resp.text) else "denied", message)
    if status == 404:
        if not _names_not_found(resp.text):
            return JobOutcome("no_upload", message)
        error_message, entries = _error_parts(resp.text)
        missing = _bq_rest.is_dataset_missing(error_message or resp.text, entries)
        return JobOutcome("not_found", message, dataset_missing=missing)
    if status == 400:
        return JobOutcome("rejected", message)
    return JobOutcome("unknown", message)


def classify_job(status: int, text: str, job_id: str) -> JobOutcome:
    """Classify a ``jobs.get`` reply (or the job resource a ``jobs.insert`` returns).

    ``missing`` only for a 404 with the BigQuery reason ``notFound``: any
    other 404 is ``unknown``, as it does not tell whether the job exists.
    """
    if status == 404 and _names_not_found(text):
        return JobOutcome("missing", _bq_rest.format_api_error(status, text))
    if not 200 <= status < 300:
        return JobOutcome("unknown", _bq_rest.format_api_error(status, text))
    unknown = JobOutcome("unknown", f"HTTP {status} with an invalid job resource")
    body = _bq_rest._parse_json_object(text)
    if body is None or "error" in body:
        return unknown
    reference = body.get("jobReference")
    job_status = body.get("status")
    if not isinstance(reference, dict) or reference.get("jobId") != job_id:
        return unknown
    if not isinstance(job_status, dict):
        return unknown
    state = job_status.get("state")
    if not isinstance(state, str) or state not in _JOB_STATES:
        return unknown
    if state != "DONE":
        return JobOutcome("running")
    if "errorResult" in job_status:
        error = job_status["errorResult"]
        if not isinstance(error, dict):
            return unknown
        reason = error.get("reason") if isinstance(error.get("reason"), str) else ""
        detail = error.get("message") if isinstance(error.get("message"), str) else ""
        entries = job_status.get("errors")
        entries = [e for e in entries if isinstance(e, dict)] if isinstance(entries, list) else []
        return JobOutcome(
            "failed",
            _redact(f"{reason or 'error'}: {detail}"),
            dataset_missing=_bq_rest.is_dataset_missing(detail, entries),
            reason=reason,
        )
    statistics = body.get("statistics")
    load = statistics.get("load") if isinstance(statistics, dict) else None
    count = load.get("outputRows") if isinstance(load, dict) else None
    if count is None:
        output_rows = None
    elif isinstance(count, str) and _COUNT_RE.match(count):
        output_rows = int(count)
    elif _is_int(count) and count >= 0:
        output_rows = count
    else:
        output_rows = -1
    return JobOutcome("done", output_rows=output_rows)


def _rows_listed(entry: Mapping[str, Any]) -> bool:
    """Whether a listed file has a digest, a row count and one id for each row."""
    digest = entry.get("rows_sha256")
    rows = entry.get("rows")
    ids = entry.get("row_ids")
    return (
        isinstance(digest, str)
        and _SHA256_RE.match(digest) is not None
        and _is_count(rows)
        and rows >= 1
        and isinstance(ids, str)
        and len(ids) == rows * ROW_ID_HEX
        and _HEX_RE.match(ids) is not None
    )


def _manifest_problem(m: Any) -> str:
    """Why ``m`` is not a valid manifest, or "" when it is."""
    if not isinstance(m, dict):
        return "not a JSON object"
    if not (_is_int(m.get("version")) and m["version"] == MANIFEST_VERSION):
        return "version"
    if not (isinstance(m.get("state"), str) and m["state"] in _STATES):
        return "state"
    seal_id = m.get("seal_id")
    if not (isinstance(seal_id, str) and _SEAL_RE.match(seal_id)):
        return "seal_id"
    attempt = m.get("attempt")
    if not _is_count(attempt):
        return "attempt"
    if m.get("job_id") != _job_id(seal_id, attempt):
        return "job_id"
    if not (isinstance(m.get("location"), str) and _LOCATION_RE.match(m["location"])):
        return "location"
    destination = m.get("destination")
    if not isinstance(destination, dict) or _checked_destination((
        destination.get("project"),
        destination.get("dataset"),
        destination.get("table"),
        m.get("auto_create_table"),
        m.get("partition_expiration_days"),
    )) is None:
        return "destination"
    try:
        _bq_rest.validate_gcp_project(m.get("job_project"), label="job_project")
    except ValueError:
        return "job_project"
    if not isinstance(m.get("job_seen"), bool):
        return "job_seen"
    files = m.get("files")
    if not isinstance(files, list) or not files:
        return "files"
    names: set[str] = set()
    rows = 0
    for entry in files:
        if not isinstance(entry, dict):
            return "files"
        name = entry.get("name")
        if not _safe_name(name) or name in names or not _rows_listed(entry):
            return "files"
        names.add(name)
        rows += entry["rows"]
    if not (isinstance(m.get("payload_sha256"), str) and _SHA256_RE.match(m["payload_sha256"])):
        return "payload_sha256"
    if not (_is_int(m.get("payload_bytes")) and 0 < m["payload_bytes"] <= HARD_MAX_BYTES):
        return "payload_bytes"
    if not _is_int(m.get("row_count")) or m["row_count"] != rows:
        return "row_count"
    for key in ("attempts_total", "retries", "get_misses"):
        if not _is_count(m.get(key)):
            return key
    for key in (
        "table_ensured_at",
        "retry_age_s",
        "last_failure_at",
        "next_attempt_at",
        "first_miss_at",
    ):
        if not _is_finite(m.get(key)):
            return key
    for key in ("failure_reason", "last_error"):
        if not isinstance(m.get(key), str):
            return key
    return ""


def _completed_problem(record: Any) -> str:
    """Why ``record`` is not a valid record of ended batches, or "" when it is.

    A file name here is only ever compared with the name of a pending file,
    and never opened, so any text is accepted for it.
    """
    if not isinstance(record, dict):
        return "not a JSON object"
    if not (_is_int(record.get("version")) and record["version"] == COMPLETED_VERSION):
        return "version"
    batches = record.get("batches")
    if not isinstance(batches, list):
        return "batches"
    for batch in batches:
        if not isinstance(batch, dict):
            return "batches"
        job_id = batch.get("job_id")
        # ASCII: the name of an uncertain copy is made from it (see _uncertain_name).
        if not (isinstance(job_id, str) and job_id and job_id.isascii()):
            return "job_id"
        if not (isinstance(batch.get("outcome"), str) and batch["outcome"] in _OUTCOMES):
            return "outcome"
        if not _is_finite(batch.get("completed_at")):
            return "completed_at"
        files = batch.get("files")
        if not isinstance(files, list) or not files:
            return "files"
        for entry in files:
            if not isinstance(entry, dict):
                return "files"
            if not (isinstance(entry.get("name"), str) and entry["name"]):
                return "files"
            if not _rows_listed(entry):
                return "files"
            if "copied" in entry and not _copied_listed(batch, entry):
                return "copied"
    return ""


def _copied_listed(batch: Mapping[str, Any], entry: Mapping[str, Any]) -> bool:
    """Whether the ``copied`` key of a listed file is valid: see ``_Run._record``.

    It has ids of rows of the file, none more often than the file has it,
    and only a file of an uncertain batch has it. Such a batch also names
    its job: rows that turn up later go to a copy that says which job to
    check.
    """
    copied = entry["copied"]
    if not isinstance(copied, str) or not _holds(entry, {"row_ids": copied}):
        return False
    if batch["outcome"] != "uncertain":
        return False
    location = batch.get("location")
    if not (isinstance(location, str) and _LOCATION_RE.match(location)):
        return False
    try:
        _bq_rest.validate_gcp_project(batch.get("job_project"), label="job_project")
    except ValueError:
        return False
    return True


# The eight functions below do all writes and uploads; tests replace them.


def _http_post(
    url: str, *, headers: Mapping[str, str], body: bytes, timeout_s: float, client: Any
) -> Any:
    # One budget for the whole upload, also for each socket operation: the
    # default per-operation cap (10 s) can be too short to send 5 MiB.
    return _bq_rest.http_request(
        "POST",
        url,
        headers=headers,
        body=body,
        timeout_s=timeout_s,
        per_op_timeout_s=timeout_s,
        ssl_context=getattr(client, "ssl_context", None),
    )


def _save_manifest(dest_dir: Path, manifest: Mapping[str, Any]) -> None:
    _spool.write_envelope_atomic(dest_dir, manifest, filename=MANIFEST_FILENAME)


def _drop_manifest(dest_dir: Path) -> None:
    try:
        os.unlink(dest_dir / MANIFEST_FILENAME)
    except FileNotFoundError:
        pass
    _spool._fsync_dir(dest_dir)


def _unlink(path: Path) -> None:
    os.unlink(path)


def _write_dead_letter(dl_dir: Path, filename: str, envelope: Mapping[str, Any]) -> None:
    _spool.write_envelope_atomic(dl_dir, envelope, filename=filename)


def _write_uncertain(folder: Path, filename: str, envelope: Mapping[str, Any]) -> None:
    _spool.write_envelope_atomic(folder, envelope, filename=filename)


def _save_completed(dest_dir: Path, record: Mapping[str, Any]) -> None:
    _spool.write_envelope_atomic(dest_dir, record, filename=COMPLETED_FILENAME)


def _rewrite_pending(
    dest_dir: Path, filename: str, envelope: Mapping[str, Any], seen: bytes
) -> bool:
    """Write a pending file again under its name, if it still holds the bytes ``seen``.

    The new file is whole on disk (mode 0600) before the old one is read
    again and replaced, so that the hook has as little time as can be to
    write the file once more in between. False when the file has changed or
    is gone: nothing is written then.
    """
    final = dest_dir / filename
    staged = _spool._stage_bytes_temp(dest_dir, filename, _envelope_bytes(envelope))
    replaced = False
    try:
        if _unchanged(final, seen):
            os.replace(str(staged), str(final))
            replaced = True
    finally:
        if not replaced:
            try:
                os.unlink(str(staged))
            except OSError:
                pass
    if replaced:
        _spool._fsync_dir(dest_dir)
    return replaced


def request_flush(dest_dir: Path) -> None:
    """Ask the next drain to send what is pending now, due or not."""
    # Only the presence of the marker is read: its version is its own.
    _spool.write_envelope_atomic(Path(dest_dir), {"version": 1}, filename=FLUSH_MARKER_FILENAME)


def process_pending(
    pending: Sequence[Path],
    dest_dir: Path,
    cfg: Any,
    client: Any,
    *,
    enabled: bool,
    extract_destination: Callable[[dict[str, Any], Any], Any],
    deadline: float,
    max_retry_age_s: float,
    stats: dict[str, Any],
    force: bool = False,
    ignore_backoff: bool = False,
    now: Callable[[], float] = time.time,
    monotonic: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    new_seal_id: Callable[[], str] = _new_seal_id,
) -> BatchPass:
    """Finish the destination's unfinished batch, then seal and send due ones.

    The caller holds the drainer lock of ``dest_dir``. ``pending`` are its
    pending envelopes; ``deadline`` is a ``time.monotonic()`` value, and no
    request, poll sleep or table create starts with less than
    ``MIN_REQUEST_BUDGET_S`` left before it. ``extract_destination(envelope,
    cfg)`` returns ``(project, dataset, table, auto_create,
    partition_expiration_days)``. ``max_retry_age_s`` is how long one batch
    may keep failing before it is set aside (in dead-letter, or in
    :func:`uncertain_dir` when its job may have loaded the rows); 0 sets no
    limit. ``stats`` takes the counters of the envelope path (``rows_sent``,
    ``files_drained``, ``rows_dead_lettered``, ``files_dead_lettered``,
    ``files_retried``, ``last_error``), four of this module
    (``rows_uncertain``, ``files_uncertain``, and ``rows_already_handled``
    and ``files_already_handled``: the rows taken out of pending files, and
    the pending files removed, because the record of ended batches lists
    them) and ``load_job``, the batch in flight (``job_id``, ``state``,
    ``attempt``, ``rows``, ``bytes``, ``retry_age_s``) or None. A row taken
    out because its file held it twice counts in ``rows_already_handled``,
    and a row that joins a copy in :func:`uncertain_dir` after its batch
    ended counts in ``rows_uncertain``.

    An unfinished manifest is handled first in every call, whether
    ``enabled`` or not, and so are pending files of batches that are over.
    With ``enabled`` false, every other pending file comes back in
    ``delegate``; with it true, ``delegate`` holds only the envelopes a load
    job should not carry: the ones it cannot encode, the ones whose dataset
    cannot be located, and, while a manifest is ``delegated``, every pending
    file. In both cases the rows the record lists are taken out of a file
    before it is sealed or comes back in ``delegate``. Files in ``held``
    belong to the unfinished batch, or hold a row of it and wait for its
    end, or could not be read while the record lists rows or a batch is
    unfinished (``last_error`` then starts with ``load_job_read_error``, and
    ``wake_at`` says when to call again): the caller must leave them alone.

    A token fetch this module starts has the request timeout of the token
    provider cut to the time left before ``deadline``. A provider that
    tries more than one source applies that timeout to each of them, and a
    ``token_fetcher`` callable is not bounded here.

    A failing local write or unlink does not raise ``OSError``: the call
    then holds every pending file, and a later call goes on from the
    manifest on disk. Every pending file is held as well while the manifest
    or the record of ended batches cannot be read.
    """
    return _Run(
        pending,
        dest_dir,
        cfg,
        client,
        enabled=enabled,
        extract_destination=extract_destination,
        deadline=deadline,
        max_retry_age_s=max_retry_age_s,
        stats=stats,
        force=force,
        ignore_backoff=ignore_backoff,
        now=now,
        monotonic=monotonic,
        sleep=sleep,
        new_seal_id=new_seal_id,
    ).run()


class _Run:
    """One :func:`process_pending` call.

    Step methods return "again" (take the next step now), "wait" (stop; the
    manifest is on disk) or "done" (the batch is over: no manifest).

    The states of a manifest: ``sealed`` (no upload of its job id has left),
    ``submitted`` (one may have), ``completing`` (the job loaded the rows, and
    the files are being removed), ``failed`` and ``uncertain`` (the rows are
    being set aside: in dead-letter, or in :func:`uncertain_dir`) and
    ``delegated`` (the files are left to insertAll).
    """

    def __init__(
        self,
        pending: Sequence[Path],
        dest_dir: Path,
        cfg: Any,
        client: Any,
        *,
        enabled: bool,
        extract_destination: Callable[[dict[str, Any], Any], Any],
        deadline: float,
        max_retry_age_s: float,
        stats: dict[str, Any],
        force: bool,
        ignore_backoff: bool,
        now: Callable[[], float],
        monotonic: Callable[[], float],
        sleep: Callable[[float], None],
        new_seal_id: Callable[[], str],
    ) -> None:
        self.dest = Path(dest_dir)
        self.key = str(self.dest)
        self.pending = sorted((Path(p) for p in pending), key=lambda p: p.name)
        self.cfg = cfg
        self.client = client
        self.enabled = bool(enabled)
        self.extract_destination = extract_destination
        self.deadline = float(deadline)
        try:
            self.max_age = float(max_retry_age_s or 0)
        except (TypeError, ValueError):
            self.max_age = 0.0
        self.stats = stats
        self.force = bool(force)
        self.ignore_backoff = bool(ignore_backoff)
        self.now = now
        self.monotonic = monotonic
        self.sleep = sleep
        self.new_seal_id = new_seal_id
        self.interval = _cfg_int(
            cfg, "load_job_interval_s", DEFAULT_INTERVAL_S, MIN_INTERVAL_S, MAX_INTERVAL_S
        )
        self.max_bytes = _cfg_int(
            cfg, "load_job_max_bytes", DEFAULT_MAX_BYTES, MIN_MAX_BYTES, HARD_MAX_BYTES
        )
        self.delegated: dict[str, Path] = {}
        self.gone: set[str] = set()
        # The record of ended batches, oldest first, and what it is searched by.
        self.ended: list[dict[str, Any]] = []
        # File name: the digest of its rows, and their ids (see _drop_ended).
        self.ended_files: dict[str, dict[str, str]] = {}
        self.ended_jobs: dict[str, str] = {}  # job id: outcome
        # The ids of the listed rows (loaded, in a copy, in no copy yet): see _listed_rows.
        self.ended_rows: tuple[set[str], set[str], dict[str, tuple[Any, Any]]] | None = None
        # ``replayed_from``: the bytes of the pending replay files; see _replayed.
        self.replays: dict[str, list[bytes]] | None = None
        # Row id: (row, NDJSON line, envelope) of each such row in the pending files.
        self.afloat: dict[str, list[tuple[Any, bytes, dict[str, Any]]]] | None = None
        self.unlocated: set[tuple[str, str]] = set()  # (project, dataset) left to insertAll
        self.marker: tuple[int, int, int] | None = None  # the flush marker this call began with
        self.wake_at: float | None = None
        self.waiting = False
        self.did_work = False
        self.stop_sealing = False
        self.dropped = False  # a manifest was dropped: its files are sealed again
        self.unread = False  # a pending file could not be read: see _may_send
        self.polls = 0
        self.reposted = False

    # -- the call ----------------------------------------------------------

    def run(self) -> BatchPass:
        try:
            return self._drain()
        except OSError as exc:
            # A local write or unlink failed (disk full, read-only spool). The
            # manifest on disk is as the last finished step left it, and a later
            # call goes on from there. Every file is held, so that the caller
            # sends none of them another way.
            self._set_gate(f"load_job_io_error: {exc}", len(self.pending))
            return self._hold_all()

    def _hold_all(self) -> BatchPass:
        """Give every pending file back as held: the caller sends none of them another way."""
        self.stats["load_job"] = None
        held = frozenset(path.name for path in self.pending)
        return BatchPass((), held, self.wake_at, False, self.did_work)

    def _drain(self) -> BatchPass:
        if self.enabled and not _EXCLUSIVE_LOCK:
            self.enabled = False
            self._note(
                "load_job transport needs a drainer lock that excludes other drainers "
                "(fcntl); pending rows go through insertAll"
            )
        manifest = self._read_manifest()
        if manifest is _LEFT_ALONE:
            return self._hold_all()
        if manifest is not None or self.pending:
            record = self._read_state(
                COMPLETED_FILENAME, "completed", COMPLETED_VERSION, _completed_problem
            )
            if record is _LEFT_ALONE:
                # Without the record a file of a batch that is over could be sent again.
                return self._hold_all()
            if record is not None:
                self._index(record["batches"])
            self._drop_ended(manifest)
        self.marker = self._marker_id()
        handed_over = manifest is not None and manifest["state"] == "delegated"
        # With the transport off and no batch, every file goes to insertAll
        # whatever back-off runs: see _finish.
        idle = manifest is None and not self.enabled
        if not idle and not handed_over and self._gated():
            return self._finish(manifest)
        after_batch = False
        while True:
            if manifest is None:
                if not self.enabled or self.stop_sealing:
                    break
                manifest = self._seal(after_batch)
                if manifest is None:
                    break
            was_handed_over = manifest["state"] == "delegated"
            if self._advance(manifest) == "wait":
                break
            manifest = None
            after_batch = after_batch or not was_handed_over
            self._ungate()
        return self._finish(manifest)

    def _finish(self, manifest: dict[str, Any] | None) -> BatchPass:
        handed_over = manifest is not None and manifest["state"] == "delegated"
        if manifest is None or handed_over:
            held: frozenset[str] = frozenset()
        else:
            held = frozenset(e["name"] for e in manifest["files"])
        everything = handed_over or not self.enabled
        if everything:
            # Handed over: every pending file goes through insertAll, the listed
            # ones and the ones that would otherwise wait behind them.
            leaving = self.pending
        else:
            leaving = [self.delegated[name] for name in sorted(self.delegated)]
        # A batch may have ended, or be on its way, since a file was set apart
        # for insertAll: it is compared with the record, and the batch, as they are now.
        delegate, waits = self._for_insert_all(manifest, held, leaving)
        if manifest is None and not self.enabled and not self.unread:
            # Nothing here is this module's to try again, and every file could
            # be read: the back-off of an earlier failure is over. While a file
            # cannot be read the back-off stays, and grows: see _may_send.
            self._ungate()
        held = held | waits
        if everything:
            left = bool(waits)
        else:
            sent = {path.name for path in delegate}
            left = any(
                path.name not in self.gone and path.name not in sent for path in self.pending
            )
            if left and self.dropped:
                # The files of the dropped batch are pending again: the next call
                # seals them, and it is due now.
                self._wait(self.monotonic(), waiting=True)
        if manifest is None and not left:
            self._clear_marker()
        self.stats["load_job"] = None if manifest is None else {
            "job_id": manifest["job_id"],
            "state": manifest["state"],
            "attempt": manifest["attempt"],
            "rows": manifest["row_count"],
            "bytes": manifest["payload_bytes"],
            "retry_age_s": manifest["retry_age_s"],
        }
        return BatchPass(delegate, held, self.wake_at, self.waiting, self.did_work)

    # -- small helpers -------------------------------------------------------

    def _note(self, message: str) -> None:
        self.stats["last_error"] = _redact(message)

    def _count(self, key: str, n: int) -> None:
        if n:
            self.stats[key] = int(self.stats.get(key) or 0) + n

    def _wait(self, at: float, *, waiting: bool) -> None:
        if self.wake_at is None or at < self.wake_at:
            self.wake_at = at
        if waiting:
            self.waiting = True

    def _gated(self) -> bool:
        entry = _MEMORY_BACKOFF.get(self.key)
        if self.ignore_backoff or entry is None or self.monotonic() >= entry[1]:
            return False
        self._wait(entry[1], waiting=False)
        return True

    def _set_gate(self, message: str, files: int) -> None:
        failures = _MEMORY_BACKOFF.get(self.key, (0, 0.0))[0] + 1
        retry_at = self.monotonic() + _backoff_s(failures)
        _MEMORY_BACKOFF[self.key] = (failures, retry_at)
        self._count("files_retried", files)
        self._note(message)
        self._wait(retry_at, waiting=False)

    def _ungate(self) -> None:
        """The destination moves again: the back-off of an earlier local failure is over."""
        _MEMORY_BACKOFF.pop(self.key, None)

    def _get_token(self, fetch: Callable[..., Any] | None = None, **kwargs: Any) -> Any:
        """One token fetch of the client's provider, inside the deadline.

        The provider gives each refresh request and each credential command
        the timeout ``_http_timeout_s``: for the time of the fetch it is cut
        to the time left. A provider that does not keep that attribute, and
        a ``token_fetcher`` callable, are not bounded here.
        """
        provider = self.client.token_provider
        fetch = provider.get_token if fetch is None else fetch
        full = getattr(provider, "__dict__", {}).get("_http_timeout_s")
        if not (_is_finite(full) and full > 0):
            return fetch(**kwargs)
        restore = _swap(
            provider, "_http_timeout_s", min(float(full), max(0.05, self._time_left()))
        )
        try:
            return fetch(**kwargs)
        finally:
            restore()

    def _fetch_token(self) -> str:
        """A bearer token of the client; raises ``TokenError``."""
        token = self._get_token()
        return _bq_rest._validate_bearer_token(token, exc_cls=_bq_rest.TokenError)

    def _token(self, files: int) -> str | None:
        """A token for files that no manifest lists yet: a failure backs off in memory."""
        try:
            return self._fetch_token()
        except _bq_rest.TokenError as exc:
            self._set_gate(f"load_job_token_error: {exc}", files)
            return None

    def _origin_ok(self, files: int) -> bool:
        try:
            _api_root(getattr(self.client, "api_base", None))
        except _bq_rest.TransportError as exc:
            self._set_gate(f"load_job_refused: {exc}", files)
            return False
        return True

    def _time_left(self) -> float:
        return self.deadline - self.monotonic()

    def _upload_timeout(self, m: Mapping[str, Any]) -> float:
        """By the payload's size, cut to the time left before the deadline."""
        http_timeout = float(getattr(self.client, "http_timeout_s", 0.0) or 0.0)
        by_size = min(300.0, max(http_timeout, 30.0 + m["payload_bytes"] / 65536.0))
        return min(by_size, self._time_left())

    def _short_of_time(self) -> bool:
        """Whether too little time is left to upload; if so, wait for the next call."""
        if self._time_left() >= MIN_UPLOAD_BUDGET_S:
            return False
        self._wait(self.deadline, waiting=True)
        return True

    def _out_of_time(self) -> bool:
        """Whether too little time is left for one more request; the next call goes on."""
        if self._time_left() >= MIN_REQUEST_BUDGET_S:
            return False
        self._wait(self.deadline, waiting=True)
        return True

    def _within_deadline(self, call: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        """Run one request of the client with its timeout cut to the time left."""
        full = getattr(self.client, "http_timeout_s", None)
        if not (_is_finite(full) and full > 0):
            return call(*args, **kwargs)
        self.client.http_timeout_s = min(float(full), max(0.05, self._time_left()))
        try:
            return call(*args, **kwargs)
        finally:
            self.client.http_timeout_s = full

    def _get(self, url: str, token: str) -> tuple[Any, str]:
        """One GET, sent once more after a 401 with a new token, inside the deadline.

        As the client's ``_authed_request_with_refresh``, except that the second
        request does not start with too little time left: the 401 is then the
        reply. Raises ``TokenError`` or ``TransportError``.
        """
        resp = self._within_deadline(self.client._authed_request, "GET", url, token=token)
        if resp.status != 401:
            return resp, token
        self.client.token_provider.invalidate()
        if self._time_left() < MIN_REQUEST_BUDGET_S:
            return resp, token
        token = self._get_token(force_refresh=True)
        if self._time_left() < MIN_REQUEST_BUDGET_S:
            return resp, token
        return self._within_deadline(self.client._authed_request, "GET", url, token=token), token

    def _read_listed(self, m: Mapping[str, Any], name: str) -> Any:
        """The bytes of a file the manifest lists.

        None when it is gone (it joins ``gone``) or another file took its name;
        ``_UNREADABLE`` when reading failed in a way that may pass: the batch then
        waits, and the destination backs off as after other local errors.
        """
        try:
            return _spool._open_regular_nofollow_read(self.dest / name)
        except OSError as exc:
            failure = _read_failure(exc)
            if failure == "unreadable":
                self._set_gate(f"load_job_read_error: {exc}", len(m["files"]))
                return _UNREADABLE
            if failure == "gone":
                self.gone.add(name)
            return None

    def _marker_id(self) -> tuple[int, int, int] | None:
        """What tells one flush marker from the next, or None when there is no request."""
        try:
            st = os.lstat(self.dest / FLUSH_MARKER_FILENAME)
        except OSError:
            return None
        if not stat.S_ISREG(st.st_mode):  # a symlink in its place is not a request
            return None
        return st.st_dev, st.st_ino, st.st_mtime_ns

    def _clear_marker(self) -> None:
        """Remove the flush marker this call began with; one written since then stays."""
        if self.marker is None or self._marker_id() != self.marker:
            return
        try:
            _unlink(self.dest / FLUSH_MARKER_FILENAME)
        except FileNotFoundError:
            pass
        except OSError as exc:
            self._note(f"load_job_flush_marker_error: {exc}")

    # -- manifest and record on disk -------------------------------------------

    def _left_alone(self, message: str) -> object:
        self._note(message)
        return _LEFT_ALONE

    def _read_manifest(self) -> Any:
        return self._read_state(
            MANIFEST_FILENAME, "manifest", MANIFEST_VERSION, _manifest_problem
        )

    def _read_state(
        self, filename: str, what: str, newest: int, problem_of: Callable[[Any], str]
    ) -> Any:
        """The manifest, or the record of ended batches, as it is on disk.

        None when there is no such file, or when it was invalid and went to
        dead-letter as a corrupt file. ``_LEFT_ALONE`` when it cannot be read,
        is not a regular file or is of a newer version: the call then holds
        every pending file.
        """
        path = self.dest / filename
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            return None
        except OSError as exc:
            return self._left_alone(f"load_job_{what}_unreadable: {exc}")
        if not stat.S_ISREG(st.st_mode):
            return self._left_alone(f"load_job_{what}_refused: not a regular file")
        try:
            raw = _spool._open_regular_nofollow_read(path)
        except OSError as exc:
            if _vanished(exc):
                return None
            return self._left_alone(f"load_job_{what}_unreadable: {exc}")
        found = _parse_object(raw)
        version = found.get("version") if found is not None else None
        if _is_int(version) and version > newest:
            return self._left_alone(
                f"load_job_{what}_version: version {version} is newer than this plugin; "
                "nothing is sent for this destination"
            )
        problem = problem_of(found)
        if not problem:
            return found
        reason = f"load_job_{what}_invalid: {problem}"
        try:
            _spool.quarantine_corrupt_file(self.dest, path, reason)
        except OSError as exc:
            return self._left_alone(f"load_job_{what}_quarantine_error: {exc}")
        self.did_work = True
        self._note(reason)
        return None

    def _index(self, batches: list[dict[str, Any]]) -> None:
        self.ended = batches
        self.ended_files = {}
        self.ended_jobs = {}
        self.ended_rows = None
        for batch in batches:
            self.ended_jobs[batch["job_id"]] = batch["outcome"]
            for entry in batch["files"]:
                if "copied" not in entry:  # a file with this key had no copy of all its rows
                    digests = self.ended_files.setdefault(entry["name"], {})
                    digests[entry["rows_sha256"]] = entry["row_ids"]

    def _listed_rows(self) -> tuple[set[str], set[str], dict[str, tuple[Any, Any]]]:
        """The ids of the rows the record lists: loaded, in a copy, and in no copy yet.

        The last are rows of an uncertain batch that were in no file when
        the batch was listed (see ``_record``): each id with its batch and
        its listed file, so that the row can follow the others when it
        turns up (see ``_follow``).

        A row that was set aside can be sent again (a replay, a file put
        back by hand), and its new batch can end without a load as well. The
        last batch that lists it then says where it is: an id is in a copy,
        or in no copy yet, and never both. An id that a file has more often
        than its copy is in no copy yet.
        """
        if self.ended_rows is None:
            loaded: set[str] = set()
            aside: set[str] = set()
            late: dict[str, tuple[Any, Any]] = {}
            for batch in self.ended:  # oldest first
                for entry in batch["files"]:
                    need = collections.Counter(_split_ids(entry["row_ids"]))
                    if batch["outcome"] == "loaded":
                        loaded.update(need)
                        continue
                    have = need
                    if "copied" in entry:
                        have = collections.Counter(_split_ids(entry["copied"]))
                    for row_id, count in need.items():
                        if have[row_id] < count:
                            aside.discard(row_id)
                            late[row_id] = (batch, entry)
                        else:
                            aside.add(row_id)
                            late.pop(row_id, None)
            self.ended_rows = (loaded, aside, late)
        return self.ended_rows

    def _ended_parts(self, job_id: str) -> set[tuple[str, str]]:
        """The files the record lists for one job with all their rows in a copy, or loaded.

        As (file name, digest of its rows).
        """
        return {
            (e["name"], e["rows_sha256"])
            for b in self.ended
            if b["job_id"] == job_id
            for e in b["files"]
            if "copied" not in e
        }

    def _drop_ended(self, manifest: Mapping[str, Any] | None) -> None:
        """Remove the pending files that hold the rows of a batch that is over.

        The hook writes such a file when it could not clear its outbox: the
        same name and the same rows as before. The rows were loaded, or they
        wait in the copy that was made of them, so the file is removed and
        nothing is sent. A file the manifest lists is left to its batch.
        A file that is sent again on purpose (a replay, or a dead-letter
        file put back by hand under the name its rows had) is not removed
        here: the screening takes its loaded rows out, and the others are
        sent. Nor is a file marked ``dry_run``: the caller decides on it.
        Nor is a file with a row that the record lists in no copy since
        then (the row was sent again, and that batch ended uncertain
        without it): the screening puts the row into the copy of that batch.
        Raises ``OSError`` when such a file cannot be read or removed now:
        the call then holds every file.
        """
        if not self.ended_files:
            return
        late = self._listed_rows()[2]
        listed = {e["name"] for e in manifest["files"]} if manifest is not None else set()
        dropped = rows = 0
        try:
            for path in self.pending:
                digests = self.ended_files.get(path.name)
                if digests is None or path.name in listed:
                    continue
                try:
                    raw = _spool._open_regular_nofollow_read(path)
                except OSError as exc:
                    failure = _read_failure(exc)
                    if failure == "unreadable":
                        raise  # it may hold rows that are loaded: nothing is sent yet
                    if failure == "gone":
                        self.gone.add(path.name)
                    continue  # another kind of file took the name
                found = _rows_part(raw)
                if found is None or found[0].get("pending_dead_letters"):
                    continue  # not a file a batch seals
                if "replayed_from" in found[0] or "quarantined_at" in found[0]:
                    continue  # sent again on purpose: see _screen
                if found[0].get("dry_run"):
                    continue  # the caller's dry-run guard decides on it
                row_ids = digests.get(hashlib.sha256(found[1]).hexdigest())
                if row_ids is None:
                    continue  # other rows under the name of an ended file: a new file
                if any(row_id in late for row_id in _split_ids(row_ids)):
                    continue  # a row of it is in no copy yet: see _screen
                try:
                    _unlink(path)
                except FileNotFoundError:
                    pass
                self.gone.add(path.name)
                dropped += 1
                rows += len(found[0]["rows"])
        finally:
            if dropped:
                _spool._fsync_dir(self.dest)
                self._count("files_already_handled", dropped)
                self._count("rows_already_handled", rows)
                self.did_work = True

    def _screen(
        self,
        path: Path,
        raw: bytes,
        envelope: dict[str, Any],
        destination: Sequence[Any],
        sealing: bool = False,
    ) -> tuple[list[Any], list[bytes | None], list[str]] | None:
        """Take the rows the record of ended batches lists out of one pending file.

        ``raw`` are the bytes of the file and ``envelope`` what they hold.
        Returns the rows that are left, the NDJSON line of each (None for a
        row a load job should not carry) and their ids. None when the file is
        not to be sent now: no row was left and it was removed (it is in
        ``gone``), or it changed while this call worked on it, and the next
        call reads it again.

        A row the record lists as ``loaded`` is taken out of any file. A row
        it lists as set aside waits in its copy, and is taken out as well,
        unless the file is one that sends such rows again on purpose: a
        replay of dead-letter files, or a dead-letter file put back by hand.
        A row of an uncertain batch that no copy holds yet is put into its
        copy first (see ``_follow``); one a load job should not carry stays.

        ``sealing``: the file is read for a batch. A row whose id an earlier
        row of the file has is then taken out too: one job must not load an
        event twice, and the file on disk must hold what the batch is sealed
        from. A file that insertAll takes is not changed for that.

        Raises ``OSError`` when the file cannot be read again, written or
        removed, or a copy cannot be read or written: the call then holds
        every file.
        """
        rows = envelope["rows"]
        lines = _lines(rows)
        ids = _row_ids(destination, rows, lines)
        if not self.ended and not sealing:
            return rows, lines, ids
        loaded, aside, late = self._listed_rows()
        on_purpose = "replayed_from" in envelope or "quarantined_at" in envelope
        keep: list[int] = []
        seen: set[str] = set()  # the ids of the rows kept so far
        follow: list[tuple[str, Any, bytes]] = []  # rows for the copy of their batch
        for at, (row_id, line) in enumerate(zip(ids, lines)):
            if row_id in loaded or (row_id in aside and not on_purpose):
                continue
            if row_id in late and line is not None and not on_purpose:
                follow.append((row_id, rows[at], line))
                continue
            if sealing and row_id:
                if row_id in seen:
                    continue
                seen.add(row_id)
            keep.append(at)
        if len(keep) == len(rows):
            return rows, lines, ids
        followed = self._follow(envelope, destination, follow, late) if follow else 0
        if keep:
            left = dict(envelope, rows=[rows[at] for at in keep])
            if not _rewrite_pending(self.dest, path.name, left, raw):
                return self._changed()
        else:
            if not _unchanged(path, raw):
                return self._changed()
            try:
                _unlink(path)
            except FileNotFoundError:
                pass
            _spool._fsync_dir(self.dest)
            self.gone.add(path.name)
            self._count("files_already_handled", 1)
        self._count("rows_already_handled", len(rows) - len(keep) - followed)
        self.did_work = True
        if not keep:
            return None
        return left["rows"], [lines[at] for at in keep], [ids[at] for at in keep]

    def _follow(
        self,
        envelope: Mapping[str, Any],
        destination: Sequence[Any],
        rows: Sequence[tuple[str, Any, bytes]],
        late: Mapping[str, tuple[Any, Any]],
    ) -> int:
        """Put rows of an uncertain batch that turn up after it was listed into its copies.

        The record lists every row of such a batch, also the ones that were
        in no file when it ended: the hook had not written them again yet.
        Its job may have loaded them, so they must not go into a new job;
        and it may not have, so they must not be lost. Each one joins the
        copy of the file it was sealed in (see ``_join``), with the job the
        record names. ``rows`` are (row id, row, NDJSON line) of the pending
        file ``envelope``, and ``late`` has the batch and the listed file of
        each id.

        Returns how many rows a copy got now: a row its copy holds already
        (a call was stopped before the pending file was written again) is
        not written a second time. Raises ``OSError`` when a copy cannot be
        read or written.
        """
        groups: dict[int, tuple[Any, Any, dict[str, list[Any]]]] = {}  # one for a listed file
        for row_id, row, line in rows:
            batch, entry = late[row_id]
            group = groups.setdefault(id(entry), (batch, entry, {}))
            group[2].setdefault(row_id, []).append((row, line, envelope))
        written = 0
        for batch, entry, more in groups.values():
            m = {
                "state": "uncertain",
                "job_id": batch["job_id"],
                "job_project": batch["job_project"],
                "location": batch["location"],
                "destination": dict(zip(("project", "dataset", "table"), destination)),
            }
            held = self._held(m, entry)
            reason = held[1].get("reason") if held is not None else None
            if not (isinstance(reason, str) and reason):
                reason = (
                    f"load_job_outcome_unknown: job {batch['job_id']} may have loaded these "
                    "rows; check the job before a replay"
                )
            written += self._join(m, entry, reason, held, more)[1]
        if written:
            self._count("rows_uncertain", written)
            self.did_work = True
        return written

    def _changed(self) -> None:
        """A pending file changed while this call worked on it: the next call reads it again."""
        self._wait(self.monotonic(), waiting=True)

    def _for_insert_all(
        self, manifest: Mapping[str, Any] | None, held: frozenset[str], paths: Sequence[Path]
    ) -> tuple[tuple[Path, ...], frozenset[str]]:
        """Of ``paths``: the files the caller sends through insertAll, and the ones that wait.

        The rows the record of ended batches lists are taken out first, as
        before a batch is sealed: insertAll must not send them again either.
        While a batch is unfinished, a file that holds one of its rows waits
        (the caller must leave it alone) until the record says what became
        of that row. So does a file that cannot be read now, for a reason
        that may pass, while the record lists rows or a batch is
        unfinished: it may hold such a row. Raises ``OSError`` as
        ``_screen`` does.
        """
        in_flight: set[str] = set()
        if manifest is not None and manifest["state"] != "delegated":
            for entry in manifest["files"]:
                in_flight.update(_split_ids(entry["row_ids"]))
        delegate: list[Path] = []
        waits: set[str] = set()
        for path in paths:
            name = path.name
            if name in held or name in self.gone:
                continue
            if (self.ended or in_flight) and not self._may_send(path, in_flight):
                if name not in self.gone:
                    waits.add(name)
                continue
            delegate.append(path)
        return tuple(delegate), frozenset(waits)

    def _may_send(self, path: Path, in_flight: set[str]) -> bool:
        """Screen one file insertAll is to take; False when it was removed or has to wait.

        A file that is not an envelope with rows for a valid destination is
        not screened: the caller's own path decides on it. Nor is a name
        that another kind of file took (a symlink, a file of another user):
        that path refuses it. A file that cannot be read for a reason that
        may pass (no file descriptor left, EIO) has to wait: it may hold a
        row the record lists or one of the unfinished batch. The call is
        then made again after a back-off, a longer one each time while the
        file cannot be read, also with the transport off (see ``_finish``);
        a back-off that already runs is not made longer, so that the
        unfinished batch is not kept waiting.
        """
        if not _safe_name(path.name):
            return True
        try:
            raw = _spool._open_regular_nofollow_read(path)
        except OSError as exc:
            failure = _read_failure(exc)
            if failure == "gone":
                self.gone.add(path.name)
                return False
            if failure == "changed":
                return True
            message = f"load_job_read_error: {exc}"
            self.unread = True
            if self._gated():
                self._note(message)
            else:
                self._set_gate(message, 1)
            return False
        envelope = _parse_object(raw)
        rows = envelope.get("rows") if envelope is not None else None
        if envelope is None or not isinstance(rows, list) or not rows:
            return True
        if envelope.get("dry_run") or envelope.get("pending_dead_letters"):
            return True
        destination = self._destination(envelope)
        if destination is None:
            return True
        kept = self._screen(path, raw, envelope, destination)
        if kept is None:
            return False
        return not any(row_id in in_flight for row_id in kept[2])

    def _destination(self, envelope: dict[str, Any]) -> Any:
        """The checked destination of an envelope, or None when it has no valid one."""
        try:
            return _checked_destination(self.extract_destination(envelope, self.cfg))
        except Exception:  # a broken envelope must not stop the drain
            return None

    def _record(
        self, m: Mapping[str, Any], outcome: str, files: Sequence[Mapping[str, Any]]
    ) -> None:
        """List the batch of ``m`` in the record of ended batches; raises ``OSError``.

        Batches older than ``COMPLETED_KEEP_S`` leave the record, and then the
        oldest ones until it holds at most ``COMPLETED_MAX_FILES`` files and
        ``COMPLETED_MAX_ROWS`` rows. The batch of ``m`` itself always stays,
        whole: the two limits are soft.

        An uncertain batch is listed with every file it sealed and every row
        of it, whatever was left of them: its job may have loaded them all.
        A file whose copy did not hold all its rows has ``copied``, the ids
        of the rows the copy held (none: ""). The others turn up when the
        hook writes them again, and go to the copy then (see ``_follow``):
        for that the batch has the project and the location of its job.
        """
        now = float(self.now())
        kept = [b for b in self.ended if now - b["completed_at"] < COMPLETED_KEEP_S]
        batch: dict[str, Any] = {"job_id": m["job_id"], "outcome": outcome, "completed_at": now}
        if outcome == "uncertain":
            batch.update(job_project=m["job_project"], location=m["location"])
        batch["files"] = []
        for e in files:
            listed = {key: e[key] for key in ("name", "rows_sha256", "rows", "row_ids")}
            if "copied" in e:
                listed["copied"] = e["copied"]
            batch["files"].append(listed)
        kept.append(batch)
        n_files = sum(len(b["files"]) for b in kept)
        n_rows = sum(e["rows"] for b in kept for e in b["files"])
        while len(kept) > 1 and (n_files > COMPLETED_MAX_FILES or n_rows > COMPLETED_MAX_ROWS):
            oldest = kept.pop(0)["files"]
            n_files -= len(oldest)
            n_rows -= sum(e["rows"] for e in oldest)
        _save_completed(self.dest, {"version": COMPLETED_VERSION, "batches": kept})
        self._index(kept)

    # -- sealing a batch ---------------------------------------------------

    def _candidates(self) -> list[Path]:
        return [
            path
            for path in self.pending
            if path.name not in self.gone and path.name not in self.delegated
        ]

    def _seal(self, after_batch: bool) -> dict[str, Any] | None:
        todo = self._candidates()
        if not todo:
            return None
        if after_batch and self._time_left() < NEXT_BATCH_MIN_LEFT_S:
            self._wait(self.deadline, waiting=True)  # the next call takes them
            return None
        seen: dict[str, tuple[int, float]] = {}  # name: (size, mtime)
        for path in todo:
            try:
                st = os.lstat(path)
            except FileNotFoundError:
                self.gone.add(path.name)
            except OSError:
                seen[path.name] = (0, -math.inf)  # age unknown: reading it decides
            else:
                seen[path.name] = (st.st_size, st.st_mtime)
        todo = [path for path in todo if path.name in seen]
        if not todo:
            return None
        asked = self.force or self.marker is not None
        if not asked and not self._due(list(seen.values()), after_batch):
            return None
        if not self._preflight(len(todo)):
            return None
        while todo:
            batch, full, todo = self._collect(todo)
            if not batch:
                break
            if not (asked or full):
                # The pending files as a whole are due, but some of them are left
                # to insertAll: what counts is the files that make this batch.
                if not self._due([seen[item.path.name] for item in batch], after_batch):
                    continue
            sealed = self._write_seal(batch)
            if sealed is not _DELEGATED:
                return sealed
        return None

    def _due(self, files: Sequence[tuple[int, float]], after_batch: bool) -> bool:
        """Whether files of these sizes and ages make a batch due; if not, when to look again."""
        if sum(size for size, _ in files) >= self.max_bytes:
            return True
        oldest = min((mtime for _, mtime in files), default=math.inf)
        wait = oldest + self.interval - self.now()
        if wait > 0:
            self._wait(self.monotonic() + min(float(self.interval), wait), waiting=True)
            return False
        if after_batch:
            # Due by age after a batch: one such batch per call, the next one now.
            self._wait(self.monotonic(), waiting=True)
            return False
        return True

    def _preflight(self, files: int) -> bool:
        """Refuse an unsafe origin or job project before anything is read or sent."""
        try:
            _api_root(getattr(self.client, "api_base", None))
            job_project = getattr(self.cfg, "load_job_project", None)
            if job_project not in (None, ""):
                _bq_rest.validate_gcp_project(job_project, label="load_job_project")
        except (_bq_rest.TransportError, ValueError) as exc:
            self._set_gate(f"load_job_refused: {exc}", files)
            return False
        return True

    def _collect(self, todo: list[Path]) -> tuple[list[_Item], bool, list[Path]]:
        """The next batch in name order: the files of one destination that fit.

        Returns the batch, whether a file of its destination no longer fitted,
        and the paths left for a later batch (other destinations, what did
        not fit, and a file that holds a row the batch already has).
        """
        batch: list[_Item] = []
        rest: list[Path] = []
        size = 0
        taken: set[str] = set()  # the ids of the rows in ``batch``
        for index, path in enumerate(todo):
            item = self._inspect(path)
            if self.stop_sealing:
                return [], False, []
            if item is None:
                continue
            if batch and item.destination != batch[0].destination:
                rest.append(path)
                continue
            ids = _split_ids(item.row_ids)
            if any(row_id in taken for row_id in ids):
                # The same row in a second file (the hook was stopped while it wrote
                # its files again): one job must not load it twice. The file waits
                # until the record lists this batch, and the row is then taken out.
                rest.append(path)
                continue
            if batch and size + len(item.part) > self.max_bytes:
                return batch, True, rest + todo[index:]
            batch.append(item)
            size += len(item.part)
            taken.update(ids)
        return batch, False, rest

    def _delegate(self, path: Path) -> None:
        self.delegated[path.name] = path

    def _inspect(self, path: Path) -> _Item | None:
        """Read one candidate; delegate it if a load job should not carry it.

        The rows the record of ended batches lists are taken out of it first,
        and the rows it holds a second time (see ``_screen``), also when the
        file is then delegated.
        """
        if not _safe_name(path.name):
            self._delegate(path)
            return None
        try:
            raw = _spool._open_regular_nofollow_read(path)
        except OSError as exc:
            if _vanished(exc):
                self.gone.add(path.name)
            else:
                # Not sealed. Before insertAll gets it, _may_send reads it again,
                # and holds it when it still cannot be read and may hold a listed row.
                self._delegate(path)
            return None
        envelope = _parse_object(raw)
        if envelope is None:
            self._delegate(path)
            return None
        if envelope.get("dry_run"):
            # The caller's dry-run guard ends the drain: seal nothing now.
            self._delegate(path)
            self.stop_sealing = True
            return None
        rows = envelope.get("rows")
        if envelope.get("pending_dead_letters") or not isinstance(rows, list) or not rows:
            self._delegate(path)
            return None
        destination = self._destination(envelope)
        if destination is None:
            self._delegate(path)
            return None
        kept = self._screen(path, raw, envelope, destination, sealing=True)
        if kept is None:
            return None  # no row is left to send, or the next call reads the file again
        rows, lines, ids = kept
        if any(line is None for line in lines):
            self._delegate(path)
            return None
        part = b"".join(lines)
        if len(part) > HARD_MAX_BYTES:
            self._delegate(path)
            return None
        digest = hashlib.sha256(part).hexdigest()
        return _Item(path, destination, digest, len(rows), part, "".join(ids))

    def _write_seal(self, batch: list[_Item]) -> Any:
        """Write the manifest of ``batch`` and return it.

        ``_DELEGATED`` when the dataset cannot be located and the files were
        left to insertAll; None when nothing can be sealed now.
        """
        project, dataset, table, auto_create, partition_exp = batch[0].destination
        if (project, dataset) in self.unlocated:
            return self._unlocated(batch, "")
        configured = getattr(self.cfg, "load_job_project", None)
        job_project = configured if configured not in (None, "") else project
        if self._out_of_time():
            return None  # no token is fetched for a request that cannot start
        token = self._token(len(batch))
        if token is None or self._out_of_time():
            return None
        location = self._location(batch, token)
        if location is None or location is _DELEGATED:
            return location
        payload = b"".join(item.part for item in batch)
        destination = {"project": project, "dataset": dataset, "table": table}
        seal_id = self._mint_seal(payload, job_project, location, destination, len(batch))
        if seal_id is None:
            return None
        manifest: dict[str, Any] = {
            "version": MANIFEST_VERSION,
            "state": "sealed",
            "seal_id": seal_id,
            "job_id": _job_id(seal_id, 0),
            "attempt": 0,
            "job_project": job_project,
            "location": location,
            "destination": destination,
            "auto_create_table": auto_create,
            "partition_expiration_days": partition_exp,
            "table_ensured_at": 0.0,
            "files": [
                {
                    "name": item.path.name,
                    "rows_sha256": item.digest,
                    "rows": item.rows,
                    "row_ids": item.row_ids,
                }
                for item in batch
            ],
            "payload_sha256": hashlib.sha256(payload).hexdigest(),
            "payload_bytes": len(payload),
            "row_count": sum(item.rows for item in batch),
            "attempts_total": 0,
            "retries": 0,
            "retry_age_s": 0.0,
            "last_failure_at": 0.0,
            "next_attempt_at": 0.0,
            "get_misses": 0,
            "first_miss_at": 0.0,
            "job_seen": False,
            "failure_reason": "",
            "last_error": "",
        }
        _save_manifest(self.dest, manifest)
        self._ungate()
        self.did_work = True
        return manifest

    def _location(self, batch: list[_Item], token: str) -> Any:
        """The dataset's location, from ``datasets.get`` and from nowhere else.

        A job in another location than its dataset fails for good, so the
        location is never guessed. Returns the location; ``_DELEGATED`` when
        BigQuery answered and the location still cannot be known (no such
        dataset, no permission to read it, a reply that names none): the files
        go through insertAll, which needs no location; None when the request
        is to be tried again later.
        """
        project, dataset = batch[0].destination[0], batch[0].destination[1]
        files = len(batch)
        url = _bq_rest.dataset_url(
            project, dataset, api_base=_api_root(self.client.api_base), dataset_view="METADATA"
        )
        try:
            resp, _ = self._get(url, token)
        except _bq_rest.TokenError as exc:
            self._set_gate(f"load_job_token_error: {exc}", files)
            return None
        except _bq_rest.TransportError as exc:
            self._set_gate(f"load_job_location_unknown: {exc}", files)
            return None
        if 200 <= resp.status < 300:
            body = _bq_rest._parse_json_object(resp.text)
            if body is not None and "error" not in body:
                location = body.get("location")
                if isinstance(location, str) and _LOCATION_RE.match(location):
                    return location
                return self._unlocated(
                    batch,
                    "load_job_location_unknown: datasets.get names no valid location; "
                    "these rows go through insertAll",
                )
            message = f"HTTP {resp.status} with an invalid datasets.get reply"
        elif resp.status == 404:
            # The insertAll path reports a missing dataset as it always has.
            return self._unlocated(batch, "")
        else:
            message = _bq_rest.format_api_error(resp.status, resp.text)
            if resp.status == 403 and not _retryable_403(resp.text):
                return self._unlocated(
                    batch,
                    f"load_job_location_denied: {message}; these rows go through insertAll",
                )
        self._set_gate(f"load_job_location_unknown: {message}", files)
        return None

    def _unlocated(self, batch: list[_Item], note: str) -> object:
        """Leave the files of a dataset that cannot be located to insertAll."""
        self.unlocated.add((batch[0].destination[0], batch[0].destination[1]))
        if note:
            self._note(note)
        for item in batch:
            self._delegate(item.path)
        return _DELEGATED

    def _mint_seal(
        self,
        payload: bytes,
        job_project: str,
        location: str,
        destination: Mapping[str, str],
        files: int,
    ) -> str | None:
        for _ in range(_SEAL_MINT_TRIES):
            seal_id = self.new_seal_id()
            if not isinstance(seal_id, str) or not _SEAL_RE.match(seal_id):
                continue
            job = job_resource(
                job_id=_job_id(seal_id, 0),
                job_project=job_project,
                location=location,
                project=destination["project"],
                dataset=destination["dataset"],
                table=destination["table"],
            )
            boundary = _boundary(seal_id).encode("ascii")
            if boundary in payload or boundary in json.dumps(job).encode("utf-8"):
                continue
            return seal_id
        self._set_gate("load_job_seal_error: no usable seal id", files)
        return None

    # -- the state machine of a sealed batch ----------------------------------

    def _advance(self, m: dict[str, Any]) -> str:
        self.polls = 0
        self.reposted = False
        while True:
            if m["state"] in ("failed", "uncertain"):
                result = self._set_aside(m)
            elif m["state"] == "sealed":
                result = self._step_sealed(m)
            elif m["state"] == "delegated":
                result = self._step_delegated(m)
            elif m["state"] == "completing":
                result = self._complete(m)
            else:
                result = self._step_submitted(m)
            if result != "again":
                return result

    def _backing_off(self, m: Mapping[str, Any]) -> bool:
        if self.ignore_backoff:
            return False
        delay = m["next_attempt_at"] - self.now()
        if delay <= 0:
            return False
        self._wait(self.monotonic() + delay, waiting=False)
        return True

    def _rebuild(self, m: Mapping[str, Any]) -> Any:
        """The payload again, if every listed file still holds its sealed rows.

        None when one does not; ``_UNREADABLE`` when one could not be read.
        """
        parts = []
        for entry in m["files"]:
            raw = self._read_listed(m, entry["name"])
            if raw is None or raw is _UNREADABLE:
                return raw
            sealed = _sealed_part(raw, entry)
            if sealed is None:
                return None
            parts.append(sealed[1])
        payload = b"".join(parts)
        if len(payload) != m["payload_bytes"]:
            return None
        if hashlib.sha256(payload).hexdigest() != m["payload_sha256"]:
            return None
        return payload

    def _step_sealed(self, m: dict[str, Any]) -> str:
        payload = self._rebuild(m)
        if payload is _UNREADABLE:
            return "wait"
        if payload is None:
            return self._drop(m)  # sealed: no job exists under this id
        if self._backing_off(m):
            return "wait"
        if not self._origin_ok(len(m["files"])) or self._short_of_time():
            return "wait"
        try:
            token = self._fetch_token()
        except _bq_rest.TokenError as exc:
            # In the manifest, so that it counts towards the retry age.
            return self._backoff(m, f"load_job_token_error: {exc}")
        if self._short_of_time():
            return "wait"  # the token took too long: the next call uploads
        m["state"] = "submitted"  # write-ahead: on disk before the request leaves
        m["attempts_total"] += 1
        m["next_attempt_at"] = 0.0  # also when an ignore_backoff call sends it early
        _save_manifest(self.dest, m)
        self._ungate()
        self.did_work = True
        return self._post(m, payload, token)

    def _post(
        self, m: dict[str, Any], payload: bytes, token: str, *, repost: bool = False
    ) -> str:
        """Upload the batch under its job id.

        ``repost``: an earlier upload of this id may have made the job, so a
        refusal leaves the batch ``submitted``.
        """
        destination = m["destination"]
        job = job_resource(
            job_id=m["job_id"],
            job_project=m["job_project"],
            location=m["location"],
            project=destination["project"],
            dataset=destination["dataset"],
            table=destination["table"],
        )
        boundary = _boundary(m["seal_id"])
        url = upload_url(self.client.api_base, m["job_project"])
        body = multipart_body(job, payload, boundary)
        self.polls = 0
        for auth_try in range(2):
            if auth_try and self._time_left() < MIN_UPLOAD_BUDGET_S:
                return self._refused(
                    m,
                    "load_job_upload_deferred: too little time left after a token refresh",
                    quota=False,
                    repost=repost,
                )
            try:
                resp = _http_post(
                    url,
                    headers=_upload_headers(token, boundary),
                    body=body,
                    timeout_s=self._upload_timeout(m),
                    client=self.client,
                )
            except _bq_rest.TransportError as exc:
                return self._backoff(m, f"load_job_upload_unknown: {exc}")
            outcome = classify_insert(resp, m["job_id"])
            if outcome.kind != "auth" or auth_try:
                break
            self.client.token_provider.invalidate()
            if self._time_left() < MIN_UPLOAD_BUDGET_S:
                break  # no time for a second upload: no token is fetched, the 401 stands
            try:
                token = self._get_token(force_refresh=True)
            except _bq_rest.TokenError as exc:
                return self._refused(
                    m, f"load_job_token_error: {exc}", quota=False, repost=repost
                )
        if outcome.kind == "accepted":
            return self._on_job(m, classify_job(resp.status, resp.text, m["job_id"]))
        if outcome.kind == "conflict":
            # The job exists: follow it, and send no upload of this id again.
            if not m["job_seen"]:
                m["job_seen"] = True
                _save_manifest(self.dest, m)
            return "again"
        if outcome.kind in ("auth", "quota"):
            quota = outcome.kind == "quota"
            return self._refused(m, outcome.message, quota=quota, repost=repost)
        if outcome.kind == "not_found" and self._may_create_table(m, outcome):
            if not m["table_ensured_at"]:
                return self._ensure_table(m, after_job=False, repost=repost)
            if self._table_is_new(m):
                # Created a moment ago, and jobs.insert does not see it yet.
                return self._refused(m, outcome.message, quota=False, repost=repost)
        if outcome.kind in ("denied", "no_upload") and not repost and not m["job_seen"]:
            # The first upload of this id, so no job exists: insertAll may be allowed,
            # and it needs no upload route.
            return self._hand_over(m, outcome.message)
        if outcome.kind in ("rejected", "denied", "not_found"):
            return self._give_up(m, outcome.message, repost)
        # Also a 404 that is no BigQuery error, after an earlier upload of this id:
        # it does not tell whether that upload made the job.
        return self._backoff(m, f"load_job_upload_unknown: {outcome.message}")

    def _step_submitted(self, m: dict[str, Any]) -> str:
        if self.ended_jobs.get(m["job_id"]) == "loaded":
            # A call ended between the record and the manifest: the job is done.
            return self._complete(m)
        if self._backing_off(m):
            return "wait"
        if not self._origin_ok(len(m["files"])) or self._out_of_time():
            return "wait"
        try:
            token = self._fetch_token()
        except _bq_rest.TokenError as exc:
            # In the manifest, so that it counts towards the retry age.
            return self._backoff(m, f"load_job_token_error: {exc}")
        if self._out_of_time():
            return "wait"  # the token took too long: the next call asks for the job
        url = job_url(self.client.api_base, m["job_project"], m["job_id"], m["location"])
        try:
            resp, token = self._get(url, token)
        except (_bq_rest.TokenError, _bq_rest.TransportError) as exc:
            return self._backoff(m, f"load_job_status_unknown: {exc}")
        outcome = classify_job(resp.status, resp.text, m["job_id"])
        if outcome.kind == "missing":
            return self._on_missing(m, token)
        return self._on_job(m, outcome)

    def _on_job(self, m: dict[str, Any], outcome: JobOutcome) -> str:
        if outcome.kind in ("running", "done"):
            self._progress(m)
        if outcome.kind == "running":
            self._ungate()
            return self._poll()
        if outcome.kind == "done":
            rows = outcome.output_rows
            if rows is not None and rows != m["row_count"]:
                reported = str(rows) if rows >= 0 else "a value that is not a count"
                # The job ended without an error: it may have loaded rows.
                return self._uncertain(
                    m,
                    f"load_job_row_count_mismatch: {m['row_count']} rows sealed, "
                    f"the job reports {reported}",
                )
            return self._complete(m)
        if outcome.kind == "failed":
            return self._on_failed_job(m, outcome)
        return self._backoff(m, f"load_job_status_unknown: {outcome.message}")

    def _on_failed_job(self, m: dict[str, Any], outcome: JobOutcome) -> str:
        """DONE with errorResult: the job loaded nothing, so a new job id is safe."""
        self._ungate()  # the job was followed to its end: an earlier local failure is over
        if outcome.reason in JOB_RETRYABLE_REASONS:
            # Tried again under a new id for as long as the retry age allows.
            self._next_attempt(m)
            quota = outcome.reason in QUOTA_REASONS
            return self._backoff(
                m, outcome.message, quota=quota, per_job=True, nothing_loaded=True
            )
        if outcome.reason == "notFound" and self._may_create_table(m, outcome):
            if not m["table_ensured_at"]:
                return self._ensure_table(m, after_job=True)
            if self._table_is_new(m):
                # Created a moment ago, and load jobs do not see it yet: a new
                # job a little later, each time after about twice as long.
                since = self.now() - m["table_ensured_at"]
                self._next_attempt(m)
                return self._backoff(
                    m,
                    outcome.message,
                    wait=max(TABLE_CREATE_RETRY_S, since),
                    nothing_loaded=True,
                )
        if outcome.reason == "invalid":
            return self._hand_over(m, outcome.message)
        return self._fail(m, outcome.message)

    def _hand_over(self, m: dict[str, Any], message: str) -> str:
        """Leave the files of the batch to insertAll.

        When a job refused a row: a load job takes all rows or none, so one
        bad row would send every file of the batch to dead-letter, and
        insertAll rejects only the bad rows. When the first upload of a job
        id was refused with a 403 that names no quota: no job exists, the
        caller may not make one, and insertAll does not need that permission.
        When it was answered with a 404 that is no BigQuery error: no job
        exists, the endpoint serves no upload route, and insertAll uses none.
        The manifest stays as ``delegated`` until the files are gone, so that
        no call seals the same rows into a load job again.
        """
        m["state"] = "delegated"
        m["failure_reason"] = _redact(message) or "load_job_refused"
        _save_manifest(self.dest, m)
        self.did_work = True
        return "again"

    def _step_delegated(self, m: Mapping[str, Any]) -> str:
        """Handed over: wait until the caller's insertAll path has taken the files."""
        for entry in m["files"]:
            try:
                os.lstat(self.dest / entry["name"])
            except FileNotFoundError:
                continue
            except OSError:
                pass  # cannot tell: it counts as still there
            self._note(
                f"load_job_handed_over: {m['failure_reason']}; the pending rows of this "
                "destination go through insertAll"
            )
            return "wait"
        _drop_manifest(self.dest)
        self.did_work = True
        return "done"

    def _progress(self, m: dict[str, Any]) -> None:
        """The job was seen: no back-off is left, and no upload of its id is sent again."""
        if m["job_seen"] and not m["next_attempt_at"] and not m["retries"]:
            return
        m["job_seen"] = True
        m["next_attempt_at"] = 0.0
        m["retries"] = 0
        _save_manifest(self.dest, m)

    def _poll(self) -> str:
        step = _POLL_STEPS_S[min(self.polls, len(_POLL_STEPS_S) - 1)]
        self.polls += 1
        wake = self.monotonic() + step
        if wake + MIN_REQUEST_BUDGET_S > self.deadline:
            # No time for one more jobs.get after the sleep: the next call polls.
            self._wait(wake, waiting=True)
            return "wait"
        self.sleep(step)
        return "again"

    def _on_missing(self, m: dict[str, Any], token: str) -> str:
        """BigQuery knows no such job: the upload never arrived, or it is not visible now."""
        if m["job_seen"]:
            # The job exists (a 409 or jobs.get itself showed it): send nothing
            # again, and wait until jobs.get sees it.
            return self._backoff(m, "load_job_status_unknown: jobs.get answered 404")
        payload = self._rebuild(m)
        if payload is _UNREADABLE:
            return "wait"
        if payload is not None and not self.reposted and self._short_of_time():
            return "wait"
        now = self.now()
        if m["get_misses"] == 0:
            m["first_miss_at"] = now
        m["get_misses"] += 1
        if payload is not None:
            if self.reposted:
                return self._backoff(m, "load_job_status_unknown: jobs.get answered 404")
            self.reposted = True  # same id, same bytes: a second upload is a 409
            m["attempts_total"] += 1
            m["next_attempt_at"] = 0.0
            _save_manifest(self.dest, m)
            self.did_work = True
            return self._post(m, payload, token, repost=True)
        if self._missed_for_long(m, now):
            return self._drop(
                m,
                "load_job_manifest_dropped: the job was never found and a listed file "
                "changed; the rows of the other files may load twice",
            )
        return self._backoff(
            m, "load_job_status_unknown: jobs.get answered 404 and a listed file changed"
        )

    @staticmethod
    def _missed_for_long(m: Mapping[str, Any], now: float) -> bool:
        """``jobs.get`` missed the job ``GET_MISS_LIMIT`` times over ``GET_MISS_GRACE_S``."""
        return m["get_misses"] >= GET_MISS_LIMIT and now - m["first_miss_at"] >= GET_MISS_GRACE_S

    @staticmethod
    def _may_create_table(m: Mapping[str, Any], outcome: JobOutcome) -> bool:
        """Whether a "not found" may be about a table this module creates."""
        return bool(m["auto_create_table"] and not outcome.dataset_missing)

    def _table_is_new(self, m: Mapping[str, Any]) -> bool:
        """Whether this batch created its table less than ``TABLE_CREATE_GRACE_S`` ago."""
        since = self.now() - m["table_ensured_at"]
        return bool(m["table_ensured_at"]) and 0 <= since < TABLE_CREATE_GRACE_S

    def _ensure_table(self, m: dict[str, Any], *, after_job: bool, repost: bool = False) -> str:
        # A refused first upload made no job; after a repost, the first may have.
        back_to_sealed = not after_job and not repost
        deferred = "load_job_table_create_deferred: too little time left before the deadline"
        try:
            # With too little time left, the client reports ``deferred`` and sends nothing.
            outcome = self._create_table(m, deferred)
        except ValueError as exc:
            return self._give_up(m, f"load_job_table_create_failed: {exc}", repost)
        kind = getattr(outcome, "kind", "")
        message = str(getattr(outcome, "message", "") or "")
        if kind == "ok":
            m["table_ensured_at"] = float(self.now())
            if after_job:
                self._next_attempt(m)
            elif back_to_sealed:
                m["state"] = "sealed"
            m["next_attempt_at"] = 0.0
            _save_manifest(self.dest, m)
            self.did_work = True
            return "again"
        if kind == "retry":
            if back_to_sealed:
                m["state"] = "sealed"
            return self._backoff(
                m, message or "load_job_table_create_retry", nothing_loaded=after_job
            )
        return self._give_up(m, message or "load_job_table_create_failed", repost)

    def _create_table(self, m: Mapping[str, Any], deferred: str) -> Any:
        """``client.ensure_table``, with each of its steps inside the deadline.

        The client sends ``tables.insert`` once more after a 401, with a new
        token. For the time of the call, each request of the client gets a
        timeout cut to the time left at that moment, and so does each token
        fetch (see ``_get_token``). Neither a request nor a token fetch starts
        with less than ``MIN_REQUEST_BUDGET_S`` left: the client then reports
        ``deferred`` as a failure to try again.
        """
        client = self.client
        provider = client.token_provider
        send, fetch = client._authed_request, provider.get_token

        def request(*args: Any, **kwargs: Any) -> Any:
            if self._time_left() < MIN_REQUEST_BUDGET_S:
                raise _bq_rest.TransportError(deferred)
            return self._within_deadline(send, *args, **kwargs)

        def get_token(**kwargs: Any) -> Any:
            if self._time_left() < MIN_REQUEST_BUDGET_S:
                raise _bq_rest.TokenError(deferred)
            return self._get_token(fetch, **kwargs)

        destination = m["destination"]
        restore = [_swap(client, "_authed_request", request)]
        try:
            restore.append(_swap(provider, "get_token", get_token))
            return client.ensure_table(
                destination["project"],
                destination["dataset"],
                destination["table"],
                partition_expiration_days=m["partition_expiration_days"],
            )
        finally:
            for put_back in reversed(restore):
                put_back()

    def _next_attempt(self, m: dict[str, Any]) -> None:
        m["attempt"] += 1
        m["job_id"] = _job_id(m["seal_id"], m["attempt"])
        m["state"] = "sealed"
        m["get_misses"] = 0
        m["first_miss_at"] = 0.0
        m["job_seen"] = False
        self.reposted = False

    def _refused(self, m: dict[str, Any], message: str, *, quota: bool, repost: bool) -> str:
        if not repost:
            m["state"] = "sealed"  # a refused first upload made no job: same id next time
        return self._backoff(m, message, quota=quota)

    def _give_up(self, m: dict[str, Any], message: str, repost: bool) -> str:
        """Fail the batch for good, unless an earlier upload of its id may have made the job.

        After a repost the batch fails only once ``jobs.get`` has missed the job
        for long: until then the first upload may still load the rows.
        """
        if repost and not self._missed_for_long(m, self.now()):
            return self._backoff(m, message)
        return self._fail(m, message)

    def _backoff(
        self,
        m: dict[str, Any],
        message: str,
        *,
        quota: bool = False,
        per_job: bool = False,
        wait: float | None = None,
        nothing_loaded: bool = False,
    ) -> str:
        """Record a failure and when to try again, or end a batch that failed for too long.

        ``per_job``: a job failed, so the delay grows with the job attempts,
        which a later job seen running does not reset. ``wait``: a fixed delay.
        ``nothing_loaded``: the failure shows that no job loaded the rows.
        """
        now = float(self.now())
        if m["last_failure_at"]:
            # The retry age is time spent failing. A gap between two failures
            # counts for at most an hour, so the days a laptop was closed do
            # not use it up; nor does the time the rows waited to be sent.
            gap = max(0.0, now - m["last_failure_at"])
            m["retry_age_s"] += min(gap, MAX_QUOTA_BACKOFF_S)
        m["last_failure_at"] = now
        m["last_error"] = _redact(message)
        if 0 < self.max_age < m["retry_age_s"]:
            return self._expire(m, nothing_loaded)
        if wait is not None:
            delay = float(wait)
        elif per_job:
            delay = (
                _quota_backoff_s(m["attempt"])
                if quota
                else _backoff_s(m["attempt"], MAX_QUOTA_BACKOFF_S)
            )
        else:
            m["retries"] += 1
            delay = _quota_backoff_s(m["retries"]) if quota else _backoff_s(m["retries"])
        m["next_attempt_at"] = now + delay
        _save_manifest(self.dest, m)
        self._count("files_retried", len(m["files"]))
        self.stats["last_error"] = m["last_error"]
        self._wait(self.monotonic() + delay, waiting=False)
        return "wait"

    def _expire(self, m: dict[str, Any], nothing_loaded: bool) -> str:
        """The batch failed for longer than ``max_retry_age_s``: its rows are set aside."""
        if nothing_loaded or m["state"] == "sealed":
            return self._fail(m, f"max_retry_age_exceeded: {m['last_error']}")
        # Submitted and never followed to its end: the job may have loaded the rows.
        return self._uncertain(
            m,
            f"load_job_outcome_unknown: job {m['job_id']} could not be followed for "
            f"{int(m['retry_age_s'])} s and may have loaded these rows; check the job "
            f"before a replay: {m['last_error']}",
        )

    def _fail(self, m: dict[str, Any], reason: str) -> str:
        """End a batch no job loaded: its rows go to dead-letter, and a replay sends them."""
        m["state"] = "failed"
        m["failure_reason"] = _redact(reason) or "load_job_failed"
        _save_manifest(self.dest, m)
        self.did_work = True
        return "again"

    def _uncertain(self, m: dict[str, Any], reason: str) -> str:
        """End a batch whose job may have loaded the rows: no replay may send them."""
        m["state"] = "uncertain"
        m["failure_reason"] = _redact(reason) or "load_job_outcome_unknown"
        _save_manifest(self.dest, m)
        self.did_work = True
        return "again"

    def _drop(self, m: Mapping[str, Any], message: str = "") -> str:
        _drop_manifest(self.dest)
        self.did_work = True
        self.stop_sealing = True  # its files are sealed again on the next call
        self.dropped = True  # and that call is due now: see _finish
        if message:
            self._note(message)
        return "done"

    def _copy_path(self, m: Mapping[str, Any], entry: Mapping[str, Any]) -> Path:
        """Where the rows of one listed file are set aside: the same path on every try."""
        if m["state"] == "uncertain":
            return uncertain_dir(self.dest) / _uncertain_name(entry, m["job_id"])
        return _spool.dead_letter_dir(self.dest) / _dead_letter_name(entry)

    def _copy_part(
        self, m: Mapping[str, Any], entry: Mapping[str, Any], raw: bytes
    ) -> Mapping[str, Any] | None:
        """The rows in ``raw``, if the copy of ``entry`` can hold them.

        ``entry`` itself when they are the sealed rows: a copy is made of
        those. The copy of an uncertain batch can also hold some of them
        only, the ones that were found in other files (see ``_adrift``):
        then the count and the ids of these (see ``_listed_part``). None
        when ``raw`` holds anything else.
        """
        if _sealed_part(raw, entry) is not None:
            return entry
        return _listed_part(raw, entry, m["destination"])

    def _park(
        self,
        m: Mapping[str, Any],
        entry: Mapping[str, Any],
        envelope: Mapping[str, Any],
        reason: str,
        part: Mapping[str, Any],
    ) -> None:
        """Set rows of one sealed file aside, once: the rows of ``envelope``.

        ``part`` is what the record lists for them: ``entry`` when they are
        the sealed rows, or what ``_join`` lists for some of them.

        The file name is derived from the sealed file (and from the job, for
        an uncertain batch), so a call that starts again after the copy was
        written and before the source was removed finds that copy and writes
        no second one. Nor does it when a replay took the copy back to the
        pending files in the meantime (see ``_replayed``). A file of that
        name with other rows, or with another job, is written over.
        Raises ``OSError`` when the name is held by something that is not a
        regular file of this user: nothing is written through it, and the
        source stays.
        """
        path = self._copy_path(m, entry)
        uncertain = m["state"] == "uncertain"
        rows = envelope["rows"]
        _spool.ensure_secure_dir(path.parent, root_boundary=self.dest)
        try:
            existing = _parse_object(_spool._open_regular_nofollow_read(path))
        except OSError as exc:
            if not _vanished(exc):
                raise
            existing = None
        if existing is not None and existing.get("rows") == rows:
            if not uncertain or existing.get("job_id") == m["job_id"]:
                return
        if self._replayed(path.name, m, entry, part):
            return
        now = self.now()
        if uncertain:
            _write_uncertain(
                path.parent, path.name, _uncertain_envelope(envelope, rows, reason, now, m, part)
            )
        else:
            _write_dead_letter(
                path.parent, path.name, _dead_letter_envelope(envelope, rows, reason, now)
            )

    def _replayed(
        self,
        copy_name: str,
        m: Mapping[str, Any],
        entry: Mapping[str, Any],
        part: Mapping[str, Any],
    ) -> bool:
        """Whether a replay took the copy of the rows of ``part`` back to pending.

        ``spool.replay_dead_letters`` writes the rows of a dead-letter file to
        a pending file that names it (``replayed_from``), and removes it. When
        that happened after an earlier call wrote the copy and before this
        one removed the source, the rows are on their way again, and a second
        copy would send them twice. The same holds for a copy that someone
        moved from ``load-uncertain/`` to dead-letter in that time.

        A pending file that names the copy stands for it only when it holds
        rows the copy can hold (see ``_copy_part``) and each row of ``part``
        is among them. A file with other rows does not, and neither does one
        with fewer rows: the rows it lacks would be in no copy. The replay
        file itself is left as it is. Raises ``OSError`` when a replay file
        cannot be read now.
        """
        if self.replays is None:
            self.replays = {}
            for name in sorted(os.listdir(self.dest)):
                if not name.startswith(_REPLAY_PREFIX) or not _spool._is_pending_filename(name):
                    continue
                try:
                    raw = _spool._open_regular_nofollow_read(self.dest / name)
                except OSError as exc:
                    if _read_failure(exc) == "unreadable":
                        raise
                    continue  # gone, or not a file a replay wrote
                envelope = _parse_object(raw)
                source = envelope.get("replayed_from") if envelope is not None else None
                if isinstance(source, str):
                    self.replays.setdefault(source, []).append(raw)
        for raw in self.replays.get(copy_name, ()):
            held = self._copy_part(m, entry, raw)
            if held is not None and _holds(held, part):
                return True
        return False

    def _afloat(self) -> dict[str, list[tuple[Any, bytes, dict[str, Any]]]]:
        """The rows in the pending files, by row id: (row, NDJSON line, envelope) of each.

        Read once in a call. An id has every row that has it, in the order
        of the file names and then of the rows: two rows of one event, in
        one file or in two, are both there. Without the rows of a file that
        sends rows again on purpose (a replay, a dead-letter file put back
        by hand), and without rows a load job should not carry. Raises
        ``OSError`` when a file cannot be read now.
        """
        if self.afloat is not None:
            return self.afloat
        afloat: dict[str, list[tuple[Any, bytes, dict[str, Any]]]] = {}
        for name in sorted(os.listdir(self.dest)):
            if not _safe_name(name):
                continue
            try:
                raw = _spool._open_regular_nofollow_read(self.dest / name)
            except OSError as exc:
                if _read_failure(exc) == "unreadable":
                    raise
                continue  # gone, or not a file the hook wrote
            envelope = _parse_object(raw)
            rows = envelope.get("rows") if envelope is not None else None
            if envelope is None or not isinstance(rows, list):
                continue
            if envelope.get("dry_run") or envelope.get("pending_dead_letters"):
                continue
            if "replayed_from" in envelope or "quarantined_at" in envelope:
                continue
            destination = self._destination(envelope)
            if destination is None:
                continue
            lines = _lines(rows)
            for row, line, row_id in zip(rows, lines, _row_ids(destination, rows, lines)):
                if line is not None and row_id:
                    afloat.setdefault(row_id, []).append((row, line, envelope))
        self.afloat = afloat
        return afloat

    def _adrift(
        self,
        m: Mapping[str, Any],
        entry: Mapping[str, Any],
        reason: str,
        held: tuple[Mapping[str, Any], Mapping[str, Any]] | None,
    ) -> Mapping[str, Any] | None:
        """Set aside the rows of a listed file that are in other pending files now.

        For an uncertain batch. The hook wrote the rows of a listed file
        again while the job was on its way (it recovered an outbox, and split
        the rows into other files), so the sealed file is not there to copy,
        and the job may have loaded its rows all the same. The rows are
        looked up by their ids, and the ones found go to the copy of the
        listed file (see ``_join``). ``held`` is the copy an earlier call
        made of some of the rows, as ``_held`` gives it, or None.

        Returns the rows in the copy as ``_join`` does, so that they are
        taken out of the pending files; None when there is no copy and no
        row was found. Raises ``OSError`` as ``_afloat`` and ``_park`` do.
        """
        return self._join(m, entry, reason, held, self._afloat())[0]

    def _join(
        self,
        m: Mapping[str, Any],
        entry: Mapping[str, Any],
        reason: str,
        held: tuple[Mapping[str, Any], Mapping[str, Any]] | None,
        more: Mapping[str, Sequence[tuple[Any, bytes, Mapping[str, Any]]]],
    ) -> tuple[Mapping[str, Any] | None, int]:
        """Add rows of a listed file to its copy: the ones in ``more`` that the copy lacks.

        For an uncertain batch. ``held`` is the copy as ``_held`` gives it,
        or None; ``more`` has the rows at hand by row id, each as (row,
        NDJSON line, envelope). The copy gets its rows in the order of the
        sealed file, and each sealed row once: the row the copy holds
        already, or else the first row of ``more`` with that id that is not
        in the copy. So a row the copy holds stays in it, also when it is in
        no pending file any more. A row that comes a second time (still in
        the file it was copied from, or written again by the hook) takes no
        second place, and two different rows of one event take two.

        Returns the rows in the copy, by their count and ids at least (what
        ``held`` has when no row was added; None when there is no copy and
        no row was at hand), and how many rows were added. Raises
        ``OSError`` as ``_park`` does.
        """
        kept, base = held if held is not None else (None, None)
        mine: dict[str, list[tuple[Any, bytes]]] = {}  # the rows of the copy, by row id
        inside: set[bytes] = set()  # the NDJSON lines of the rows in the copy
        if base is not None:
            destination = m["destination"]
            table = (destination["project"], destination["dataset"], destination["table"])
            # Each row of a copy that _held gives is one a load job carries.
            lines = [ndjson_line(row) for row in base["rows"]]
            for row, line, row_id in zip(base["rows"], lines, _row_ids(table, base["rows"], lines)):
                mine.setdefault(row_id, []).append((row, line))
                inside.add(line)
        found: list[tuple[str, Any, bytes]] = []
        added = 0
        for row_id in _split_ids(entry["row_ids"]):
            if mine.get(row_id):
                found.append((row_id, *mine[row_id].pop(0)))
                continue
            for row, line, source in more.get(row_id, ()):
                if line in inside:
                    continue  # this very row is in the copy: it takes no second place
                found.append((row_id, row, line))
                inside.add(line)
                added += 1
                if base is None:
                    base = source  # no copy yet: the envelope of the first row found
                break
        if not added or base is None:
            return kept, 0
        moved = {
            "name": entry["name"],
            "rows_sha256": hashlib.sha256(b"".join(line for _, _, line in found)).hexdigest(),
            "rows": len(found),
            "row_ids": "".join(row_id for row_id, _, _ in found),
        }
        self._park(m, entry, dict(base, rows=[row for _, row, _ in found]), reason, moved)
        return moved, added

    def _held(
        self, m: Mapping[str, Any], entry: Mapping[str, Any]
    ) -> tuple[Mapping[str, Any], Mapping[str, Any]] | None:
        """The copy of a listed file: its rows as ``_copy_part`` gives them, and its envelope.

        The first is ``entry`` when the copy holds the sealed rows, and the
        count and the ids of its rows when it holds some of them only, as
        the copy of an uncertain batch can. None when there is no such
        copy, or the file there names another job. Raises ``OSError`` when
        the copy cannot be read now, for a reason that may pass.
        """
        try:
            raw = _spool._open_regular_nofollow_read(self._copy_path(m, entry))
        except OSError as exc:
            if _read_failure(exc) != "unreadable":
                return None
            raise
        part = self._copy_part(m, entry, raw)
        envelope = _parse_object(raw)
        if part is None or envelope is None:
            return None
        if m["state"] == "uncertain" and envelope.get("job_id") != m["job_id"]:
            return None  # the copy of another job under this name: _park writes over it
        return part, envelope

    def _copied(self, m: Mapping[str, Any], entry: Mapping[str, Any]) -> Any:
        """The copy of a file the manifest lists, as ``_held`` gives it.

        ``_UNREADABLE`` when the copy could not be read, for a reason that
        may pass: the batch then waits, and the destination backs off.
        """
        try:
            return self._held(m, entry)
        except OSError as exc:
            self._set_gate(f"load_job_read_error: {exc}", len(m["files"]))
            return _UNREADABLE

    def _set_aside(self, m: dict[str, Any]) -> str:
        """Move the rows of a batch that ended without a load out of the pending files.

        ``failed``: to dead-letter, from where a replay sends them again.
        ``uncertain``: to :func:`uncertain_dir`, which no replay reads.

        In three steps, and a call that was stopped goes on at the step it
        had reached. The copies are written. Then the files whose rows are
        in a copy are listed in the record of ended batches: from here on the
        same rows, written again by the hook, make no second copy and no
        second job. Only then are those files removed, each one if it still
        holds its sealed rows. Once the record lists the batch, no copy is
        written any more: a replay may have taken the copies back to the
        pending files, and they are not made a second time.

        A listed file that is gone, or holds other rows than the sealed ones,
        has no copy. Its rows are not listed after a ``failed`` batch: no job
        loaded them, and where the hook wrote them again they are sent as new
        rows. After an ``uncertain`` batch they are looked for in the other
        pending files (see ``_adrift``), and the ones found join the copy an
        earlier call may have made. The record then gets every file of the
        batch with all its rows, found or not, and the rows that are in a
        copy (see ``_record``): the job may have loaded each of them, so the
        ones the hook writes later go to the copy too, and into no new job.
        """
        uncertain = m["state"] == "uncertain"
        outcome = "uncertain" if uncertain else "dead_letter"
        counted = "uncertain" if uncertain else "dead_lettered"
        reason = m["failure_reason"] or "load_job_failed"
        files = len(m["files"])
        if m["job_id"] not in self.ended_jobs:
            listed: list[Mapping[str, Any]] = []  # what the record gets
            found: list[Mapping[str, Any]] = []  # what _adrift put into a copy
            for entry in m["files"]:
                raw = self._read_listed(m, entry["name"])
                if raw is _UNREADABLE:
                    return "wait"  # the state stays: the file is read again on a later call
                sealed = _sealed_part(raw, entry) if raw is not None else None
                held: Any = None
                if sealed is None:
                    # Gone, or rewritten since sealing: its new rows were never sent.
                    # A copy of the sealed rows may be there all the same.
                    held = self._copied(m, entry)
                    if held is _UNREADABLE:
                        return "wait"
                    whole = held is not None and held[0] is entry
                    if whole or not uncertain:
                        # A failed batch has whole copies only: nothing else is listed for it.
                        if whole:
                            listed.append(entry)
                        continue
                    # Uncertain, and no copy has all the sealed rows.
                try:
                    if sealed is None:
                        moved = self._adrift(m, entry, reason, held)
                    else:
                        self._park(m, entry, sealed[0], reason, entry)
                        moved = entry
                except OSError as exc:
                    self._set_gate(f"load_job_{outcome}_error: {exc}", files)
                    return "wait"
                if moved is None:
                    # Its rows are nowhere now. The job may have loaded them all the
                    # same: they are listed, and go to a copy when they turn up.
                    listed.append(dict(entry, copied=""))
                    continue
                if _holds(moved, entry):
                    listed.append(entry)
                else:
                    listed.append(dict(entry, copied=moved["row_ids"]))
                if sealed is None:
                    found.append(moved)
                self.did_work = True
            if listed:
                try:
                    self._record(m, outcome, listed)
                except OSError as exc:
                    # The copies are written; the next call lists them and goes on.
                    self._set_gate(f"load_job_completed_record_error: {exc}", files)
                    return "wait"
            for entry in found:
                # In a copy now; the screening takes them out of the pending files.
                self._count(f"rows_{counted}", entry["rows"])
                self._count(f"files_{counted}", 1)
        listed = self._ended_parts(m["job_id"])
        for entry in m["files"]:
            name = entry["name"]
            if (name, entry["rows_sha256"]) not in listed:
                continue  # no copy holds its sealed rows: what it holds now stays pending
            raw = self._read_listed(m, name)
            if raw is _UNREADABLE:
                return "wait"
            if raw is None or _sealed_part(raw, entry) is None:
                continue  # gone, or rewritten since it was copied: its new rows stay
            try:
                _unlink(self.dest / name)
            except FileNotFoundError:
                pass
            except OSError as exc:
                # The batch is listed; the next call removes the source.
                self._set_gate(f"load_job_unlink_error: {exc}", files)
                return "wait"
            self.gone.add(name)
            self.did_work = True
            self._count(f"rows_{counted}", entry["rows"])
            self._count(f"files_{counted}", 1)
        _drop_manifest(self.dest)
        self.did_work = True
        self._note(reason)
        return "done"

    def _complete(self, m: dict[str, Any]) -> str:
        """The job loaded the rows: record the batch, then remove its files and its manifest.

        The record comes first. From the moment a file is removed the hook
        may write it again, and only the record then tells that its rows are
        loaded. When the record cannot be written, or a file cannot be read
        or removed, the manifest says ``completing``: a later call goes on
        from here and does not ask for the job again.
        """
        if self.ended_jobs.get(m["job_id"]) != "loaded":
            try:
                self._record(m, "loaded", m["files"])
            except OSError as exc:
                self._set_gate(f"load_job_completed_record_error: {exc}", len(m["files"]))
                return self._completing(m)
        unlinked = 0
        stuck = False
        for entry in m["files"]:
            name = entry["name"]
            raw = self._read_listed(m, name)
            if raw is _UNREADABLE:
                stuck = True
                break
            if raw is None or _sealed_part(raw, entry) is None:
                continue  # gone, or rewritten since sealing: its new rows stay pending
            try:
                _unlink(self.dest / name)
            except FileNotFoundError:
                self.gone.add(name)
                continue
            except OSError as exc:
                self._set_gate(f"load_job_unlink_error: {exc}", len(m["files"]))
                stuck = True
                break
            self.gone.add(name)
            unlinked += 1
        _spool._fsync_dir(self.dest)
        self._count("files_drained", unlinked)
        if stuck:
            # The job is done; the manifest stays until every file is read and removed.
            self.did_work = self.did_work or unlinked > 0
            return self._completing(m)
        _drop_manifest(self.dest)
        self._count("rows_sent", m["row_count"])
        self.did_work = True
        return "done"

    def _completing(self, m: dict[str, Any]) -> str:
        """The job is done and the local work is not: the manifest says so, once."""
        if m["state"] != "completing":
            m["state"] = "completing"
            _save_manifest(self.dest, m)
        return "wait"
