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
  batch as it is until a later call reads it. A file with the sealed rows is
  not taken for the sealed file when it is marked ``dry_run`` (no batch seals
  such a file) or names another table (the id of a row covers its table).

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
removed when no row is left. Before it is sealed, exact-digest duplicate rows
in the same file are dropped, while distinct-digest rows sharing an ``event_id``
(for example, two snapshots or a status correction for one event) are split
into an ordered overflow sibling file so one job never loads the same event
twice and later versions load in order. That splitting is done only in a file a
load job carries. A file that goes to ``insertAll`` (a row of it cannot be
encoded, or its rows are too many for one upload) keeps each row: a row that is
refused there must not have taken the place of a good one. Two kinds of file
are sent again on purpose: a replay of dead-letter files (it has a
``replayed_from`` key) and a dead-letter file put back by hand
(``quarantined_at``), also under the name its rows had before. From those,
already-loaded rows are taken out (or, when a full-mode structural correction
arrives after a ``metadata_only`` load, projected into a privacy-safe
``metadata_only`` row); rows listed as ``uncertain`` go through only when the
file authorizes that batch (it is that batch's copy or a replay of it), and are
otherwise taken out while a copy still holds them or returned to a copy in
``load-uncertain/`` when none does. Co-pending replays are ordered
chronologically and downgrade-safe so newer ``metadata_only`` replays precede
older non-``metadata_only`` replays for the same event. A file marked
``dry_run`` is never changed. A file in which the caller keeps rows it has yet
to write to dead-letter (``pending_dead_letters``) is never sealed and never
removed: its other rows are screened as those of any file, and it goes to
``insertAll`` with what is left. Two pending files with the same row never go
into one batch: the second waits until the record says what became of the row.
A pending file that cannot be read, for a reason that may pass, is not left to
``insertAll`` while the record lists rows or a batch is unfinished: it may hold
one of those rows, and it waits until a later call reads it, with a back-off of
its own that keeps no other file waiting. To send listed rows again on purpose,
for example into a table that was emptied, remove ``.load_completed.json``.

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
turns up in a pending file later is not sent under a new job, and not
through ``insertAll`` either, in whatever form the hook wrote it this time
(also one no load job carries): it joins the copy of the file it was sealed
in, and the record then lists it as copied. From then on the same row,
written once more, is taken out of its file and makes no copy again, also
when the copy was moved, replayed or removed in the meantime. Another
version of the event (its content differs, and it is not of the same outbox
batch) was not in that job, and its file may be the only place it is in. It
is never taken for the sealed row: while a copy holds the event it waits in
a timestamped file of its own in ``load-uncertain/`` (``lu-<ts_ns>-<32hex>.json``),
with the id of the same job, and once none does it is sent as a new row. A copy that
was moved to ``dead-letter/`` and waits there for a replay is not written
over when it is moved a second time: while ``dead-letter/`` has a file of
its name, rows that turn up go to a copy with ``-1`` (``-2``, ...) before
the ``.json`` of that name.

The rows of a batch are set aside in this order: the copies are written, the
record of ended batches lists the batch, the pending files are removed. A
call that was stopped in between goes on where it stopped, and it writes no
copy a second time: not when the copy is there, and not when a replay has
taken the copy back to the pending files in the meantime. A pending file is
removed only when the record lists it with the rows it holds. One that is
sent again on purpose is removed only while its rows are in the copy too, or
in a pending replay of the copy: a call can be stopped after it removed the
sealed file and before it dropped the manifest, and a copy that someone put
back under the old name in that time is the only place its rows are in.

Every cleanup removal or rewrite of a pending file uses claim-by-rename: the
file is atomically renamed to a dot-prefixed ``.load_claim-<token>-<short>``
file (always well under 255 bytes), its claimed bytes are verified against
what was read or sealed, and only on a match is it unlinked or replaced
without overwriting any concurrent publication. On a mismatch (for example,
outbox recovery republished combined rows under the same name), the claimed
file is returned to pending without overwriting any existing pending file.
Leftover ``.load_claim-*`` files from an earlier crash are recovered at the
start of :func:`process_pending`; callers integrating this module should also
invoke :func:`process_pending` whenever any file starting with
``CLAIM_PREFIX`` exists in ``dest_dir`` even if no pending ``.json`` files
are listed.

The claim of a file that is removed because its batch is over (loaded, or
set aside) also has a tag of that job and of the listed file:
``.load_claim-c-<tag>-<token>-<name>``. When such a claim was not finished
and the file cannot go back under its old name (the name is taken again, the
file system has no hard links, or the name was too long for the claim to
keep), it comes back as ``cleanup-<tag>-<token>.json``. The cleanup of that
batch and file finds it in the directory, whichever pending files the caller
lists, and removes it while it still holds the sealed rows. No other pending
file is removed in its place, even one with the same rows (a replay, a file
another call restored). Nor is a file with ``pending_dead_letters`` taken
for the sealed file, under whatever name: no batch seals one, and the caller
still has rows of it to write to dead-letter.

Envelopes with ``attempts > 0`` (or a corrupt/non-integer ``attempts`` value)
are never sealed into a load job because an earlier ``insertAll`` request may
have stored their rows with a lost reply; they are screened against the
completed record, uncertain copies, and any in-flight batch and then left to
``insertAll``.

Each listed file in the manifest and in ``.load_completed.json`` also carries
optional ``row_digests`` (``ROW_DIGEST_HEX`` hex digits of SHA-256 per NDJSON
line), ``row_meta_digests`` (compact structural metadata digests over
``event_type``, ``status``, error presence, and ``latency_ms``),
``metadata_only_ids``, and ``origin_at`` fields (staying within version 2 with
backward-compatible fallbacks for older entries lacking them). A row is skipped
as already loaded when its id and content digest match; same-outbox-batch
recoveries and cross-privacy duplicates follow privacy-downgrade rules so
``metadata_only`` recovery stays exactly-once without leaking downgraded full
payloads while changed-content re-imports from other origins still load. When a
structural correction (changed ``row_meta_digests``) arrives after a
``metadata_only`` load in a full-mode outbox batch or replay, it is projected
into a privacy-safe ``metadata_only`` row (stripping full content,
``content_parts``, raw ``error_message``, and sensitive attributes) and loaded
or streamed instead of being dropped; a ``metadata_only`` structural correction
after a full-mode load is kept as-is. Overflow split siblings preserve chunk
and multi-split ordering via sequential ``.s-<seq>-<hex>.json`` suffixes (and
compact outbox/replay/path-limit fallbacks) so split rows from chunk ``b000``
load before chunk ``b001`` while retaining their outbox batch prefix or
``replay-`` prefix. A row listed as ``dead_letter`` or ``uncertain`` is told
from another version of its event in the same way, and a batch that loaded one
version ends the wait of that version only. An already-pending replay or
hand-restored file bypasses a later ``uncertain`` batch only when it explicitly
authorizes that uncertain job (its ``replayed_from`` names that batch's copy or
its ``-N`` sibling, or it carries ``quarantined_at`` with that batch's
``job_id``).

:class:`BatchPass` exposes ``rows_already_loaded`` and ``delegated_digests``
(mapping each screened delegated file name to the SHA-256 of its screened
bytes). Consumers that stream delegated files through ``insertAll`` can pass
each file through :func:`screen_envelope_for_streaming` to verify the exact
snapshot they open against ``delegated_digests`` and rescreen it if outbox
recovery rewrote the file in between.

Whenever :class:`BatchPass` holds any file (non-empty ``held``) or sets
``waiting=True``, ``wake_at`` is guaranteed to be a finite monotonic
timestamp (never ``None``). The in-memory back-off for unreadable pending
files is cleared only when no remaining non-manifest pending file was left
unvisited by that call.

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

Nothing is read, written or removed in a destination directory that is a
symbolic link, belongs to another user or is writable for everyone, and no
copy is read through such a directory: the call then holds every pending
file.

The caller holds the drainer lock, which must exclude other drainers
(``fcntl``). This module never imports ``drainer``, ``schema``, ``sanitize``
or ``config`` at module import time; ``bigquery_rest.redact_diagnostic`` loads
``sanitize`` on first diagnostic redaction, and cross-privacy structural
corrections load ``sanitize`` lazily on first ``metadata_only`` projection.
"""

from __future__ import annotations

import bisect
import collections
import dataclasses
import errno
import hashlib
import heapq
import importlib
import json
import math
import os
import random
import re
import secrets
import stat
import threading
import time
import types
from pathlib import Path
from typing import Any, Callable, Collection, Iterable, Mapping, Sequence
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
# The content digest of a row is this many hex digits of SHA-256 of its NDJSON line (64 bits).
ROW_DIGEST_HEX = 16
# The structural metadata digest of a row (event_type, status, has_error, latency_ms, model, usage; 32 bits).
ROW_META_DIGEST_HEX = 8
# Dot-prefixed claim file used to close cleanup/rewrite races against outbox recovery.
CLAIM_PREFIX = ".load_claim-"
# Bounded wake delay when files are held without an explicit back-off or due time.
HELD_RETRY_WAIT_S = 60.0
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
_CLAIM_RE = re.compile(r"^\.load_claim-[0-9a-f]{4,16}-(.+)\Z", re.DOTALL)
_OUTBOX_CLAIM_RE = re.compile(r"^\.load_claim-b-([0-9a-f]{4,16})-(.+)\Z", re.DOTALL)
_CLEANUP_PREFIX = "cleanup-"
_CLEANUP_CLAIM_RE = re.compile(
    r"^\.load_claim-c-([0-9a-f]{16})-[0-9a-f]{4,16}-(.*)\Z", re.DOTALL
)
_CLEANUP_FILE_RE = re.compile(r"^cleanup-([0-9a-f]{16})-[0-9a-f]{4,16}\.json\Z", re.ASCII)
# A file of ``spool.enqueue_rows`` without a batch id, or one split or recovered
# from it: the time it was written, the process, and a random part no other file has.
_SPOOLED_NAME_RE = re.compile(
    r"^([0-9]{20}-[0-9]+-[0-9a-f]{8}"
    r"(?:\.s-z?[0-9]{4,}-[0-9a-f]{4,16}|\.r-[0-9a-f]{4,16})*)\.json\Z",
    re.ASCII,
)
_SPOOLED_RECOVERED_SUFFIX_RE = re.compile(r"(?:\.r-[0-9a-f]{4,16})+\Z", re.ASCII)
_OUTBOX_BATCH_SUFFIX_RE = re.compile(r"^(.*)-b[0-9]+-[0-9a-f]{16}\.json\Z", re.DOTALL)
_OUTBOX_RECOVERED_SUFFIX_RE = re.compile(r"^(.*)-r[0-9a-f]{4,16}\.json\Z", re.DOTALL)
_OUTBOX_SPLIT_SUFFIX_RE = re.compile(
    r"^(.*)(?:-s[0-9a-f]{4,16}|-b[0-9]+-s(?:z?[0-9]{4,})-[0-9a-f]{4,16}"
    r"|(?:(?:-b[0-9]+-[0-9a-f]{16}|-r[0-9a-f]{4,16}|-s[0-9a-f]{4,16})\.s-(?:z?[0-9]{4,})-[0-9a-f]{4,16}))\.json\Z",
    re.DOTALL,
)
_SPLIT_SEQ_SUFFIX_RE = re.compile(r"^(.*)\.s-(z?[0-9]{4,})-[0-9a-f]{4,16}\Z", re.DOTALL)
_REPLAY_COMPACT_SPLIT_RE = re.compile(r"^replay-s-(z?[0-9]{4,})-[0-9a-f]{4,16}\Z", re.ASCII)
_OUTBOX_BATCH_ANCHOR_RE = re.compile(
    r"^(.+-b[0-9]+)(?:-[0-9a-f]{16}|-s(z?[0-9]{4,})-[0-9a-f]{4,16})\Z", re.DOTALL
)
# ``spool.quarantine_rows`` and parked ``load-uncertain/`` filenames embed
# nanosecond timestamps as 20 decimal digits.
_SPOOL_DL_NS_RE = re.compile(r"^dl-([0-9]{20})-[0-9]+-[0-9a-f]{8}\.json\Z", re.ASCII)
_PARKED_LU_NS_RE = re.compile(
    r"^lu-([0-9]{20})(?:-p([0-9]{6,}))?-[0-9a-f]{32}\.json\Z", re.ASCII
)
_NUMBERED_COPY_BASE_RE = re.compile(
    r"^((?:dl|lu)-[0-9a-f]{32})(?:-[0-9]*[1-9][0-9]*)?\.json\Z", re.ASCII
)
# Error text that metadata_only already reduced to codes and a byte count.
_FILTERED_ERROR_RE = re.compile(
    r"(?:(?:error_code|exit_code)=-?[0-9]+ )*\[REDACTED: [0-9]+ bytes\]"
)
# JSON whitespace and number grammar for linear-time truncated preview scans.
_JSON_WS = " \t\r\n"
_JSON_NUMBER_RE = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
_JSON_NUMBER_PREFIX_RE = re.compile(
    r"-?(?:(?:0|[1-9][0-9]*)(?:\.[0-9]*)?(?:[eE][+-]?[0-9]*)?)?\Z"
)
_LINK_UNSUPPORTED_ERRNOS = frozenset(
    code
    for code in (
        getattr(errno, name, None)
        for name in ("EPERM", "ENOTSUP", "EOPNOTSUPP", "EXDEV", "ENOSYS")
    )
    if code is not None
)
# What two pending files must have in common for a row of one to stand for the
# same row of the other: where it goes, and whether it is sent on purpose.
_SENT_ALIKE_KEYS = (
    "destination", "replayed_from", "replayed_origins", "replayed_job_ids",
    "quarantined_at", "job_id", "transcript_import", "superseded_event_ids",
)
_EMPTY_MAPPING: Mapping[str, str] = types.MappingProxyType({})


def _empty_mapping() -> Mapping[str, str]:
    """Return the shared immutable empty mapping (Python 3.11 dataclass default_factory)."""
    return _EMPTY_MAPPING

# Load-job mode needs a drainer lock that excludes other drainers. Without
# fcntl that lock excludes nobody, and two drainers could seal the same files.
_EXCLUSIVE_LOCK = fcntl is not None

# Back-off for failures that leave no manifest to record it in (no token, no
# location, a local read, write or unlink error), per destination directory:
# (failures in a row, time.monotonic() value of the next try). The pending
# files that cannot be read have an entry of their own, under the directory
# and _UNREAD_KEY: it says when to read them again, and keeps nothing else
# waiting (see _Run._cannot_read).
_MEMORY_BACKOFF: dict[str, tuple[int, float]] = {}
_UNREAD_KEY = "\0unread"  # no path has a NUL in it

_LEFT_ALONE = object()
_UNREADABLE = object()  # a listed file could not be read, for a reason that may pass
_DELEGATED = object()  # a batch was not sealed: its files were left to insertAll
_DEFERRED = object()  # a file belongs to another destination or shares an id: wait for its batch
_BATCH_FULL = object()  # a file exceeds max_bytes for the current batch: close batch and wait
_REWRITE_RESTORED = threading.local()


def _record_rewrite_restored(path: Path | None) -> None:
    if path is None:
        return
    sink = getattr(_REWRITE_RESTORED, "paths", None)
    if sink is not None:
        sink.append(path)

# ``spool.replay_dead_letters`` names the pending file of a replay like this.
_REPLAY_PREFIX = "replay-"

# Errors of opening a listed file that show another kind of file took its name:
# a symlink (ELOOP; EMLINK on FreeBSD), or a socket or a device node (ENXIO).
_REPLACED_ERRNOS = frozenset(
    code
    for code in (getattr(errno, name, None) for name in ("ELOOP", "EMLINK", "ENXIO"))
    if code is not None
)

# Whether a copy can be opened by its name inside a directory that is open
# already (see _read_copy): on POSIX systems. Elsewhere the directory is
# checked, and the copy is then opened by its path.
_DIR_OPEN_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_DIRECTORY", 0)
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
_DIR_FD_READS = (
    os.name == "posix"
    and bool(getattr(os, "O_DIRECTORY", 0))
    and bool(getattr(os, "O_NOFOLLOW", 0))
    and os.open in os.supports_dir_fd
)


@dataclasses.dataclass(frozen=True)
class BatchPass:
    """What one :func:`process_pending` call leaves to its caller.

    The first five fields define pass equality. ``rows_already_loaded`` and
    ``delegated_digests`` carry per-pass diagnostics and SHA-256 fingerprints
    of screened delegated files for callers (``compare=False``).
    """

    delegate: tuple[Path, ...]  # envelopes the caller sends through its insertAll path
    held: frozenset[str]  # file names the caller must not touch: see process_pending
    wake_at: float | None  # monotonic() value to call again; non-None whenever held or waiting
    waiting: bool  # rows remain and only time is needed: batch not due yet, or its job still runs
    did_work: bool
    rows_already_loaded: int = dataclasses.field(default=0, compare=False)
    delegated_digests: Mapping[str, str] = dataclasses.field(
        default_factory=_empty_mapping, compare=False
    )


@dataclasses.dataclass(frozen=True)
class StreamingSnapshot:
    """Verified or rescreened snapshot of one delegated file for ``insertAll``.

    ``action`` is ``"send"`` (stream ``envelope``), ``"skip"`` (all rows were
    already handled or the file vanished), or ``"hold"`` (leave the file on
    disk until ``wake_at``).
    """

    action: str
    raw: bytes = b""
    envelope: dict[str, Any] | None = None
    wake_at: float | None = None
    did_work: bool = False
    rows_already_loaded: int = 0
    path: Path | None = None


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
    row_digests: str  # the content digest of each row, one after the other
    metadata_only_ids: str = ""  # row ids sealed with attributes.privacy_mode == "metadata_only"
    origin_at: float | None = None  # earliest quarantine/failure wall time for on_purpose replays
    row_meta_digests: str = ""  # privacy-safe structural metadata digest per row
    uncertain_privacy_ids: str = ""  # truncated row ids whose privacy_mode could not be recovered


@dataclasses.dataclass(frozen=True)
class _PendingDelegate:
    """Non-loadable file overlapping the current batch; delegated only if the batch seals."""

    path: Path
    row_ids: tuple[str, ...]


@dataclasses.dataclass(frozen=True)
class _DeferredPath:
    """Deferred file whose on-disk path changed during screening."""

    path: Path


@dataclasses.dataclass(frozen=True)
class _BatchFullPath:
    """Batch-full file whose on-disk content or path changed during screening."""

    path: Path


@dataclasses.dataclass(frozen=True)
class _ChangedDeferred:
    """File changed or relocated during screening: stop this batch before later files."""

    paths: tuple[Path, ...]


@dataclasses.dataclass(frozen=True)
class _Aside:
    """One row id of a listed file whose batch ended without a load."""

    batch: dict[str, Any]
    entry: dict[str, Any]
    late: bool  # an uncertain batch, and no copy holds the row yet
    digests: frozenset[str] | None  # of its content; None: an entry without row_digests
    prefix: str | None  # the outbox batch of the file
    metadata_only: bool = False  # whether row_id was sealed with privacy_mode == "metadata_only"
    batch_seq: int = -1  # chronological index in ``self.ended`` (oldest first)
    privacy_known: bool = True  # False for pre-upgrade v2 entries lacking metadata_only_ids
    origin_seq: int = -1  # earliest batch_seq of this row across re-quarantines
    meta_digests: frozenset[str] | None = None  # structural digests when row_meta_digests exists

    def lists(
        self,
        line: bytes | None,
        pending_prefix: str | None,
        *,
        row: Any = None,
        row_metadata_only: bool | None = None,
        source_line: bytes | None = None,
    ) -> bool:
        """Whether a pending row with this id is the one the file was sealed with.

        It is when its content digest matches, or when it comes from the same
        outbox batch across a privacy-mode switch (``metadata_only`` vs non-``metadata_only``)
        or without an NDJSON digest to compare (``line is None``) while sharing a
        sealed structural digest when ``row_meta_digests`` was recorded. Same-privacy
        distinct-digest siblings from the same outbox batch are NOT matched so
        split or multi-chunk siblings are never dropped when an earlier version
        fails or ends uncertain. An entry without digests knows ids alone for
        non-outbox files; a legacy outbox entry requires matching the same
        outbox batch prefix so unrelated files cannot claim its slot.
        """
        if self.digests is None:
            if self.shares_batch(pending_prefix):
                return True
            return self.prefix is None
        if line is not None and _row_digest(line) in self.digests:
            return True
        if source_line is not None and _row_digest(source_line) in self.digests:
            return True
        if self.shares_batch(pending_prefix):
            incoming_meta = (
                (_row_privacy_mode(row) == "metadata_only")
                if row_metadata_only is None
                else row_metadata_only
            )
            if line is None or not self.privacy_known or self.metadata_only != incoming_meta:
                if (
                    self.meta_digests is not None
                    and isinstance(row, Mapping)
                    and not _meta_digest_matches(_row_meta_digest(row), self.meta_digests)
                ):
                    return False
                return True
            return False
        return False

    def has_place_for(
        self,
        line: bytes | None,
        pending_prefix: str | None,
        *,
        row: Any = None,
        row_metadata_only: bool | None = None,
        source_line: bytes | None = None,
    ) -> bool:
        """Whether a pending row with this id may take the place of the sealed one in its copy.

        It may when it is that row (see ``lists``). A row no load job carries
        has no digest to compare, and can be the sealed one in another form:
        it may as well, unless either the sealed file or the pending file has
        an outbox batch prefix. The hook writes the rows of an outbox batch
        again in files of the same batch, and an outbox row must not steal a
        non-outbox sealed slot (nor vice versa).
        """
        return self.lists(
            line,
            pending_prefix,
            row=row,
            row_metadata_only=row_metadata_only,
            source_line=source_line,
        ) or (line is None and self.prefix is None and pending_prefix is None)

    def shares_batch(self, pending_prefix: str | None) -> bool:
        """Whether a pending file of this outbox batch prefix is of the same outbox batch."""
        return pending_prefix is not None and pending_prefix == self.prefix


@dataclasses.dataclass(frozen=True)
class _Turned:
    """A pending row that goes to a copy of an uncertain batch: see ``_Run._follow``."""

    row_id: str
    row: Any
    line: bytes | None
    found: _Aside
    joins: bool = True  # may take the place of its id in the copy of the sealed file
    again: bool = False  # the record lists it as copied, and that copy is gone

    @property
    def text(self) -> bytes:
        return _row_text(self.row, self.line)


@dataclasses.dataclass(frozen=True)
class _ListedRows:
    """Indexed row state derived from ``.load_completed.json``."""

    loaded_any: set[str]  # legacy entries without row_digests (id-only fallback)
    loaded_digests: dict[str, set[str]]  # row_id -> set of 16-hex NDJSON digests
    loaded_prefixes: dict[str, set[str]]  # row_id -> set of outbox batch prefixes
    aside: dict[str, list[_Aside]]  # row_id -> where it was set aside, oldest first
    loaded_metadata_only: set[str] = dataclasses.field(default_factory=set)
    loaded_metadata_only_outbox_ids: set[str] = dataclasses.field(default_factory=set)
    blocked_prefixes: dict[str, set[str]] = dataclasses.field(default_factory=dict)
    loaded_metadata_only_at: dict[str, float] = dataclasses.field(default_factory=dict)
    loaded_non_metadata_only_at: dict[str, float] = dataclasses.field(default_factory=dict)
    loaded_metadata_only_seq: dict[str, int] = dataclasses.field(default_factory=dict)
    loaded_non_metadata_only_seq: dict[str, int] = dataclasses.field(default_factory=dict)
    ended_uncertain_pos: dict[str, dict[str, tuple[float, int, bool, int]]] = dataclasses.field(
        default_factory=dict
    )
    ended_copy_origins: dict[str, tuple[float, int]] = dataclasses.field(default_factory=dict)
    ended_copy_upper_seq: dict[str, int] = dataclasses.field(default_factory=dict)
    loaded_legacy_prefixes: dict[str, set[str]] = dataclasses.field(default_factory=dict)
    loaded_meta_struct_digests: dict[str, set[str]] = dataclasses.field(default_factory=dict)
    loaded_meta_without_struct: set[str] = dataclasses.field(default_factory=set)
    loaded_non_meta_struct_digests: dict[str, set[str]] = dataclasses.field(default_factory=dict)
    loaded_non_meta_without_struct: set[str] = dataclasses.field(default_factory=set)
    loaded_metadata_only_from_replay: set[str] = dataclasses.field(default_factory=set)
    loaded_meta_prefixes: dict[str, set[str]] = dataclasses.field(default_factory=dict)
    loaded_non_meta_prefixes: dict[str, set[str]] = dataclasses.field(default_factory=dict)
    loaded_meta_exec_pos: dict[str, tuple[float, int]] = dataclasses.field(default_factory=dict)
    loaded_non_meta_exec_pos: dict[str, tuple[float, int]] = dataclasses.field(default_factory=dict)
    loaded_uncertain_privacy_prefixes: dict[str, set[str]] = dataclasses.field(
        default_factory=dict
    )
    loaded_uncertain_privacy_struct_digests: dict[str, set[str]] = dataclasses.field(
        default_factory=dict
    )
    loaded_uncertain_privacy_without_struct: set[str] = dataclasses.field(default_factory=set)
    loaded_uncertain_privacy_exec_pos: dict[str, tuple[float, int]] = dataclasses.field(
        default_factory=dict
    )
    loaded_latest_digests: dict[str, set[str]] = dataclasses.field(default_factory=dict)
    loaded_latest_pos: dict[str, tuple[float, int]] = dataclasses.field(default_factory=dict)
    loaded_prefix_digests: dict[tuple[str, str], set[str]] = dataclasses.field(
        default_factory=dict
    )
    loaded_meta_prefix_struct_digests: dict[tuple[str, str], set[str]] = dataclasses.field(
        default_factory=dict
    )
    loaded_meta_all_struct_digests: dict[str, set[str]] = dataclasses.field(default_factory=dict)
    loaded_meta_prefix_without_struct: set[tuple[str, str]] = dataclasses.field(default_factory=set)
    loaded_non_meta_prefix_struct_digests: dict[tuple[str, str], set[str]] = dataclasses.field(
        default_factory=dict
    )
    loaded_non_meta_all_struct_digests: dict[str, set[str]] = dataclasses.field(
        default_factory=dict
    )
    loaded_non_meta_prefix_without_struct: set[tuple[str, str]] = dataclasses.field(
        default_factory=set
    )
    loaded_meta_struct_exec_pos: dict[str, dict[str, tuple[float, int]]] = dataclasses.field(
        default_factory=dict
    )
    loaded_non_meta_struct_exec_pos: dict[str, dict[str, tuple[float, int]]] = dataclasses.field(
        default_factory=dict
    )
    recorded_meta_prefixes: dict[tuple[str, str], frozenset[str]] = dataclasses.field(
        default_factory=dict
    )
    loaded_any_max_seq: dict[str, int] = dataclasses.field(default_factory=dict)
    loaded_any_exec_pos: dict[str, tuple[float, int]] = dataclasses.field(default_factory=dict)
    loaded_digest_max_seq: dict[tuple[str, str], int] = dataclasses.field(default_factory=dict)
    loaded_digest_exec_pos: dict[tuple[str, str], tuple[float, int]] = dataclasses.field(
        default_factory=dict
    )
    loaded_prefix_digest_max_seq: dict[tuple[str, str, str], int] = dataclasses.field(
        default_factory=dict
    )
    ended_job_seq: dict[str, int] = dataclasses.field(default_factory=dict)
    loaded_uncertain_privacy_prefix_struct_digests: dict[tuple[str, str], set[str]] = (
        dataclasses.field(default_factory=dict)
    )
    loaded_uncertain_privacy_prefix_without_struct: set[tuple[str, str]] = dataclasses.field(
        default_factory=set
    )
    loaded_uncertain_privacy_struct_exec_pos: dict[str, dict[str, tuple[float, int]]] = (
        dataclasses.field(default_factory=dict)
    )
    uncertain_copy_enqueued_at: dict[tuple[str, str, str], float] = dataclasses.field(
        default_factory=dict
    )
    streamed_after_seq: dict[str, int] = dataclasses.field(default_factory=dict)
    loaded_legacy_prefix_max_seq: dict[tuple[str, str], int] = dataclasses.field(
        default_factory=dict
    )


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_count(value: Any) -> bool:
    return _is_int(value) and 0 <= value < 2**31


def _is_finite(value: Any) -> bool:
    if _is_int(value):
        return abs(value) <= 2**53
    return isinstance(value, float) and math.isfinite(value)


def _redact(text: Any) -> str:
    """The one place where error text is made safe to store or print.

    A lone surrogate (in the name of a file the system could not decode, or
    in an escape of a reply) cannot be written as UTF-8: it becomes "?".
    """
    safe = str(_bq_rest.redact_diagnostic(str(text), 1000))
    return safe.encode("utf-8", "replace").decode("utf-8")


def _encodes(text: str) -> bool:
    """Whether ``text`` can be written as UTF-8: it has no lone surrogate."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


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
    """A plain pending-envelope file name: no directory part, no dot prefix.

    And one that UTF-8 can write: a manifest and the record keep the name.
    A file whose name the system could not decode is left to the caller.
    """
    return (
        isinstance(name, str)
        and 0 < len(name) <= 255
        and _spool._is_pending_filename(name)
        and not any(ch in name for ch in "/\\\x00")
        and Path(name).name == name
        and _encodes(name)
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
    envelope: Mapping[str, Any],
    rows: Sequence[Any],
    reason: str,
    now: float,
    *,
    source_name: str | None = None,
    origin_at: float | None = None,
) -> dict[str, Any]:
    """The dead-letter file of one sealed envelope, in the form of ``spool.quarantine_rows``."""
    destination = envelope.get("destination")
    attempts = envelope.get("attempts")
    enqueued_at = envelope.get("enqueued_at")
    q_times = [float(now)]
    env_q = _envelope_quarantined_at(envelope, filename=source_name)
    if env_q is not None:
        q_times.append(env_q)
    if _is_finite(origin_at):
        q_times.append(float(origin_at))
    out: dict[str, Any] = {
        "version": _spool.SPOOL_VERSION,
        "destination": dict(destination) if isinstance(destination, dict) else {},
        "enqueued_at": float(enqueued_at if _is_finite(enqueued_at) and enqueued_at else now),
        "quarantined_at": min(q_times),
        "attempts": attempts if _is_count(attempts) else 0,
        "reason": _redact(reason) or "rejected",
        "row_errors": {},
        "rows": [dict(row) for row in rows],
    }
    if envelope.get("dry_run"):
        out["dry_run"] = True
    origins = _spool._replay_origins(envelope)
    if (
        isinstance(source_name, str)
        and source_name
        and _needs_filename_origin(envelope, source_name)
        and source_name not in origins
    ):
        origins = [*origins, source_name]
    if origins:
        out["replayed_origins"] = origins
    job_ids = _spool._replayed_job_ids(envelope)
    if job_ids:
        out["replayed_job_ids"] = job_ids
    _spool._copy_projected_co_pending(envelope, out)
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
    another of them turns up in a pending file. Such a row is kept in the
    form the hook wrote it then, which can be one no load job carries (it
    has ``content_parts``): a replay sends it through ``insertAll``. Once
    the job is known to have loaded nothing, the file can be moved to
    ``dead-letter/`` and replayed from there. While it waits there, rows
    that turn up go to a second file here, named with ``-1`` (``-2``, ...)
    before the ``.json``: so one sealed file can have more than one file
    here, and each of them is to be checked and moved. A row that is another
    version of a sealed one is in a file of its own too, and its ``reason``
    says so: the job did not carry it, whatever became of the job.
    """
    return Path(dest_dir) / UNCERTAIN_DIRNAME


def _uncertain_name(entry: Mapping[str, Any], job_id: str) -> str:
    """The file name of a sealed file in ``load-uncertain/``: the same on every try.

    The job id is part of it: the same rows under another job are another case to check.
    """
    identity = entry["name"].encode("utf-8", "surrogatepass") + b"\0"
    identity += entry["rows_sha256"].encode("ascii") + b"\0" + job_id.encode("ascii")
    return f"lu-{hashlib.sha256(identity).hexdigest()[:32]}.json"


def _parked_uncertain_name(
    entry: Mapping[str, Any], job_id: str, parked_at: float, *, order: int = 0
) -> str:
    """The file name of an alternate-version copy parked behind an uncertain job.

    Embeds ``parked_at`` as 20-digit nanoseconds so a later replay preserves
    when the alternate version was parked even after ``spool.replay_dead_letters``
    strips ``quarantined_at``. When ``order > 0``, also embeds a monotonic
    per-layer ordinal (``-p<06d>``) that sorts after hex digests and breaks
    same-tick replay ties in write order. Uses a NUL-separated ``"\\0other"``
    identity so it never collides with ``_uncertain_name`` primary copies.
    """
    identity = (entry["name"] + "\0other").encode("utf-8", "surrogatepass") + b"\0"
    identity += entry["rows_sha256"].encode("ascii") + b"\0" + job_id.encode("ascii")
    ts_ns = int(round(max(0.0, float(parked_at)) * 1_000_000_000))
    hex32 = hashlib.sha256(identity).hexdigest()[:32]
    if order > 0:
        return f"lu-{ts_ns:020d}-p{order:06d}-{hex32}.json"
    return f"lu-{ts_ns:020d}-{hex32}.json"


def _uncertain_envelope(
    envelope: Mapping[str, Any],
    rows: Sequence[Any],
    reason: str,
    now: float,
    m: Mapping[str, Any],
    part: Mapping[str, Any],
    *,
    source_name: str | None = None,
    origin_at: float | None = None,
) -> dict[str, Any]:
    """The ``load-uncertain/`` file of one sealed envelope: see :func:`uncertain_dir`.

    ``part`` is what the record lists for ``rows``: the listed file itself,
    or the rows of it that were found in other files.
    """
    out = _dead_letter_envelope(
        envelope, rows, reason, now, source_name=source_name, origin_at=origin_at
    )
    if "replayed_job_ids" in out:
        prior_jobs = [job_id for job_id in out["replayed_job_ids"] if job_id != m["job_id"]]
        if prior_jobs:
            out["replayed_job_ids"] = prior_jobs
        else:
            out.pop("replayed_job_ids", None)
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


def _try_ndjson_line(row: Any) -> bytes | None:
    """Return the NDJSON line for ``row``, or None when a load job should not carry it."""
    try:
        return ndjson_line(row)
    except ValueError:
        return None


def _lines(rows: Sequence[Any]) -> list[bytes | None]:
    """The NDJSON line of each row; None for a row a load job should not carry."""
    return [_try_ndjson_line(row) for row in rows]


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


def _row_digest(line: bytes) -> str:
    """The 16-hex SHA-256 content digest of one NDJSON row line."""
    return hashlib.sha256(line).hexdigest()[:ROW_DIGEST_HEX]


def _split_digests(joined: str) -> list[str]:
    """The per-row content digests of a listed file."""
    return [joined[at : at + ROW_DIGEST_HEX] for at in range(0, len(joined), ROW_DIGEST_HEX)]


def _norm_latency_meta(value: Any) -> Any:
    """Canonical privacy-safe representation of a row's ``latency_ms`` column."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (ValueError, RecursionError):
            return value
    if isinstance(value, Mapping):
        return {k: value[k] for k in sorted(k for k in value if isinstance(k, str))}
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


# Safe numeric token-usage keys preserved verbatim under metadata_only mode.
_META_USAGE_KEYS: frozenset[str] = frozenset(
    {
        "input_tokens",
        "output_tokens",
        "cache_read_tokens",
        "cache_write_tokens",
        "thinking_tokens",
        "thoughts_token_count",
        "reasoning_tokens",
        "prompt_tokens",
        "completion_tokens",
        "total_tokens",
        "max_tokens",
        "prompt_token_count",
        "uncached_input_token_count",
        "cached_content_token_count",
        "total_token_count",
        "cache_read_input_tokens",
        "cache_creation_input_tokens",
        "cache_creation_input_token_count",
        "candidates_token_count",
        "token_count",
        "tokens",
    }
)


def _norm_usage_map(value: Any) -> dict[str, int | float] | None:
    """Canonical finite numeric usage counters extracted from a mapping."""
    if not isinstance(value, Mapping):
        return None
    out: dict[str, int | float] = {}
    for k in sorted(k for k in value if isinstance(k, str) and k in _META_USAGE_KEYS):
        v = value[k]
        if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v):
            out[k] = v
    return out or None


def _norm_attrs_meta(value: Any) -> tuple[str | None, dict[str, int | float] | None]:
    """Canonical privacy-safe ``(model, usage_counters)`` extracted from ``attributes``."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (ValueError, RecursionError):
            return None, None
    if not isinstance(value, Mapping):
        return None, None
    raw_model = value.get("model")
    model: str | None = None
    if isinstance(raw_model, str) and raw_model:
        try:
            sanitize_mod = _import_sibling("sanitize")
            cleaned = sanitize_mod.strip_absolute_paths(raw_model)
            cleaned = sanitize_mod.sanitize_value(cleaned, max_depth=12)
            model = cleaned if isinstance(cleaned, str) and cleaned else None
        except Exception:
            model = raw_model
    usage = _norm_usage_map(value.get("usage_metadata"))
    if usage is None:
        usage = _norm_usage_map(value.get("usage"))
    top_usage = _norm_usage_map(value)
    if top_usage is not None:
        merged = dict(top_usage)
        if usage is not None:
            merged.update(usage)
        usage = merged
    return model, usage


_ROW_META_BASE_HEX = ROW_META_DIGEST_HEX // 2
_ROW_META_ATTRS_HEX = ROW_META_DIGEST_HEX - _ROW_META_BASE_HEX
_ROW_META_ATTRS_UNKNOWN = "0" * _ROW_META_ATTRS_HEX


def _row_attrs_truncated(row: Mapping[str, Any]) -> bool:
    """Whether ``row['attributes']`` lost structural keys due to byte-cap truncation."""
    raw_attrs = row.get("attributes")
    if isinstance(raw_attrs, str):
        try:
            parsed = json.loads(raw_attrs)
        except (ValueError, RecursionError):
            parsed = None
    elif isinstance(raw_attrs, Mapping):
        parsed = raw_attrs
    else:
        parsed = None
    if isinstance(parsed, Mapping) and parsed.get("truncated") is True:
        return True
    return row.get("is_truncated") is True and (not isinstance(parsed, Mapping) or not parsed)


def _pos_cmp(a: tuple[float, int], b: tuple[float, int]) -> int:
    """Compare ``(timestamp, seq)`` provenance/execution positions.

    When both sequence numbers are known (``>= 0``), the monotonic sequence is
    authoritative (tie-breaking on timestamp only for equal sequences). When
    either sequence is unknown (``< 0``), compare timestamps only so same-tick
    ties return ``0``.
    """
    a_at, a_seq = a
    b_at, b_seq = b
    if a_seq >= 0 and b_seq >= 0:
        if a_seq != b_seq:
            return 1 if a_seq > b_seq else -1
        if a_at != b_at:
            return 1 if a_at > b_at else -1
        return 0
    if a_at != b_at:
        return 1 if a_at > b_at else -1
    return 0


def _pos_gt_prefer_seq(cand: tuple[float, int], prev: tuple[float, int]) -> bool:
    """Whether ``cand`` is newer than ``prev``, preferring a known seq on ties."""
    cmp_val = _pos_cmp(cand, prev)
    return cmp_val > 0 or (cmp_val == 0 and cand[1] > prev[1])


def _pos_lt_prefer_seq(cand: tuple[float, int], prev: tuple[float, int]) -> bool:
    """Whether ``cand`` is older than ``prev``, preferring a known seq on ties."""
    cmp_val = _pos_cmp(cand, prev)
    return cmp_val < 0 or (
        cmp_val == 0 and cand[1] >= 0 and (prev[1] < 0 or cand[1] < prev[1])
    )


def _exec_pos_gt(cand: tuple[float, int], prev: tuple[float, int]) -> bool:
    """Order BigQuery load execution positions by monotonic ``batch_seq`` when available."""
    return _pos_gt_prefer_seq(cand, prev)


def _matching_struct_exec_pos(
    struct_digest: str | None,
    by_struct: Mapping[str, tuple[float, int]] | None,
    fallback: tuple[float, int] | None,
) -> tuple[float, int] | None:
    """Return the latest execution position bound to a structural digest matching ``struct_digest``."""
    if not by_struct or struct_digest is None:
        return fallback
    best: tuple[float, int] | None = None
    for known_digest, pos in by_struct.items():
        if _meta_digest_matches(struct_digest, (known_digest,)):
            if best is None or _exec_pos_gt(pos, best):
                best = pos
    return best


def _meta_digest_matches(digest: str, known: Collection[str]) -> bool:
    """Whether split ``BBBBAAAA`` structural digest ``digest`` matches any entry in ``known``.

    ``BBBB`` hashes top-level structural columns (``event_type``, ``status``,
    ``has_error``, ``latency_ms``) and ``AAAA`` hashes privacy-safe ``attributes``
    metadata (``model``, numeric usage counters) or equals ``0000`` when
    ``attributes`` was truncated. A truncated-attributes digest matches any
    known digest with the same ``BBBB`` prefix while preserving detection of
    top-level structural changes.
    """
    if digest in known:
        return True
    base = digest[:_ROW_META_BASE_HEX]
    if digest[_ROW_META_BASE_HEX:] == _ROW_META_ATTRS_UNKNOWN:
        return any(cand[:_ROW_META_BASE_HEX] == base for cand in known)
    return f"{base}{_ROW_META_ATTRS_UNKNOWN}" in known


def _row_meta_digest(row: Any) -> str:
    """Compact privacy-safe split ``BBBBAAAA`` structural digest invariant under ``metadata_only``."""
    attrs_truncated = False
    if not isinstance(row, Mapping):
        base_payload: list[Any] = [None, None, False, None]
        attrs_payload: list[Any] = [None, None]
    else:
        event_type = row.get("event_type")
        status = row.get("status")
        err = row.get("error_message")
        base_payload = [
            event_type if isinstance(event_type, str) else None,
            status if isinstance(status, str) else None,
            isinstance(err, str) and bool(err),
            _norm_latency_meta(row.get("latency_ms")),
        ]
        attrs_truncated = _row_attrs_truncated(row)
        if attrs_truncated:
            attrs_payload = [None, None]
        else:
            model, usage = _norm_attrs_meta(row.get("attributes"))
            attrs_payload = [model, usage]
    try:
        base_encoded = json.dumps(
            base_payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True
        ).encode("utf-8", "surrogatepass")
    except (RecursionError, TypeError, ValueError):
        base_encoded = json.dumps(
            [base_payload[0], base_payload[1], base_payload[2], None],
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8", "surrogatepass")
    base_hex = hashlib.sha256(base_encoded).hexdigest()[:_ROW_META_BASE_HEX]
    if attrs_truncated:
        attrs_hex = _ROW_META_ATTRS_UNKNOWN
    else:
        try:
            attrs_encoded = json.dumps(
                attrs_payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True
            ).encode("utf-8", "surrogatepass")
        except (RecursionError, TypeError, ValueError):
            attrs_encoded = json.dumps(
                [attrs_payload[0], None],
                ensure_ascii=False,
                separators=(",", ":"),
                sort_keys=True,
            ).encode("utf-8", "surrogatepass")
        attrs_hex = hashlib.sha256(attrs_encoded).hexdigest()[:_ROW_META_ATTRS_HEX]
        if attrs_hex == _ROW_META_ATTRS_UNKNOWN:
            attrs_hex = "0" * (_ROW_META_ATTRS_HEX - 1) + "1"
    return f"{base_hex}{attrs_hex}"


def _split_meta_digests(joined: str) -> list[str]:
    """The per-row structural metadata digests of a listed file."""
    return [
        joined[at : at + ROW_META_DIGEST_HEX]
        for at in range(0, len(joined), ROW_META_DIGEST_HEX)
    ]


def _is_eof_string_truncation(exc: json.JSONDecodeError, text_len: int) -> bool:
    """Whether ``scanstring`` failed only because ``preview`` was cut at EOF."""
    if exc.msg.startswith("Unterminated string"):
        return True
    return exc.msg.startswith("Invalid \\uXXXX") and exc.pos + 6 > text_len


def _preview_top_level_privacy_mode(preview: str) -> str | None:
    """Extract top-level ``privacy_mode`` from a truncated JSON object preview.

    Only depth-1 object keys are inspected; nested objects/arrays and escaped
    string contents are skipped iteratively in linear time. Malformed syntax,
    truncated ``privacy_mode`` values, or conflicting duplicate top-level
    ``privacy_mode`` keys return ``None`` so callers fail closed.
    """
    n = len(preview)
    i = 0
    while i < n and preview[i] in _JSON_WS:
        i += 1
    if i >= n or preview[i] != "{":
        return None
    i += 1
    seen_pm = False
    found_mode: str | None = None
    expect_first = True

    def _skip_ws(pos: int) -> int:
        while pos < n and preview[pos] in _JSON_WS:
            pos += 1
        return pos

    def _skip_value(pos: int) -> tuple[int, bool]:
        pos = _skip_ws(pos)
        if pos >= n:
            return n, True
        ch = preview[pos]
        if ch == '"':
            try:
                _, end = json.decoder.scanstring(preview, pos + 1, True)
                return end, False
            except json.JSONDecodeError as exc:
                if _is_eof_string_truncation(exc, n):
                    return n, True
                return -1, False
        if ch in "{[":
            stack = [ch]
            pos += 1
            while pos < n and stack:
                c = preview[pos]
                if c == '"':
                    try:
                        _, pos = json.decoder.scanstring(preview, pos + 1, True)
                    except json.JSONDecodeError as exc:
                        if _is_eof_string_truncation(exc, n):
                            return n, True
                        return -1, False
                elif c in "{[":
                    stack.append(c)
                    pos += 1
                elif c == "}":
                    if stack[-1] != "{":
                        return -1, False
                    stack.pop()
                    pos += 1
                elif c == "]":
                    if stack[-1] != "[":
                        return -1, False
                    stack.pop()
                    pos += 1
                else:
                    pos += 1
            return (n, True) if stack else (pos, False)
        for lit in ("true", "false", "null"):
            if preview.startswith(lit, pos):
                return pos + len(lit), False
            if n - pos < len(lit) and lit.startswith(preview[pos:]):
                return n, True
        if ch == "-" or ("0" <= ch <= "9"):
            if _JSON_NUMBER_PREFIX_RE.match(preview, pos) is not None:
                return n, True
            m = _JSON_NUMBER_RE.match(preview, pos)
            if m is not None:
                return m.end(), False
            return -1, False
        return -1, False

    while True:
        i = _skip_ws(i)
        if i >= n:
            return found_mode
        ch = preview[i]
        if ch == "}":
            i = _skip_ws(i + 1)
            return found_mode if i == n else None
        if not expect_first:
            if ch != ",":
                return None
            i = _skip_ws(i + 1)
            if i >= n:
                return found_mode
            ch = preview[i]
        expect_first = False
        if ch != '"':
            return None
        try:
            key, i = json.decoder.scanstring(preview, i + 1, True)
        except json.JSONDecodeError as exc:
            return found_mode if _is_eof_string_truncation(exc, n) else None
        i = _skip_ws(i)
        if i >= n:
            return None if key == "privacy_mode" else found_mode
        if preview[i] != ":":
            return None
        i = _skip_ws(i + 1)
        if i >= n:
            return None if key == "privacy_mode" else found_mode
        if key == "privacy_mode":
            if preview[i] == '"':
                try:
                    val, i = json.decoder.scanstring(preview, i + 1, True)
                except json.JSONDecodeError:
                    return None
                val_mode: str | None = val if val else None
            else:
                i, truncated = _skip_value(i)
                if i < 0 or truncated:
                    return None
                val_mode = None
            if seen_pm and val_mode != found_mode:
                return None
            seen_pm = True
            found_mode = val_mode
        else:
            i, truncated = _skip_value(i)
            if i < 0:
                return None
            if truncated:
                return found_mode


def _row_privacy_mode(row: Any) -> str | None:
    """Return ``attributes.privacy_mode`` for a spooled row when present, else None.

    Mirrors ``trace_inspector._stored_metadata_only`` so ``metadata_only`` rows
    whose ``attributes`` were shrunk by ``sanitize.fit_row_bytes()`` (keeping the
    marker only inside ``preview`` or leaving ``"{}"`` with a redacted
    ``error_message``) are still recognized as ``"metadata_only"``.
    """
    if not isinstance(row, dict):
        return None
    attrs = row.get("attributes")
    if isinstance(attrs, str):
        try:
            attrs = json.loads(attrs)
        except (ValueError, RecursionError):
            attrs = None
    if isinstance(attrs, dict) and "privacy_mode" in attrs:
        mode = attrs.get("privacy_mode")
        return mode if isinstance(mode, str) and mode else None
    error = row.get("error_message")
    if isinstance(error, str) and error and _FILTERED_ERROR_RE.fullmatch(error):
        return "metadata_only"
    if isinstance(attrs, dict):
        preview = attrs.get("preview")
        if attrs.get("truncated") is True and isinstance(preview, str):
            return _preview_top_level_privacy_mode(preview)
    return None


def _row_privacy_uncertain(row: Any) -> bool:
    """Whether byte-cap truncation erased ``privacy_mode`` so mode is unknown."""
    return isinstance(row, Mapping) and _row_privacy_mode(row) is None and _row_attrs_truncated(row)


def _asides(
    batch: dict[str, Any],
    entry: dict[str, Any],
    *,
    batch_seq: int = -1,
    origin_seqs: Mapping[str, int] | None = None,
    default_origin_seq: int | None = None,
) -> dict[str, _Aside]:
    """What a file of a batch that loaded nothing, or may have, lists: by row id."""
    need = collections.Counter(_split_ids(entry["row_ids"]))
    have = collections.Counter(_split_ids(entry["copied"])) if "copied" in entry else need
    digests: dict[str, set[str]] = {}
    if "row_digests" in entry:
        for row_id, digest in zip(
            _split_ids(entry["row_ids"]), _split_digests(entry["row_digests"])
        ):
            digests.setdefault(row_id, set()).add(digest)
    meta_digests: dict[str, set[str]] = {}
    if "row_meta_digests" in entry:
        for row_id, meta_digest in zip(
            _split_ids(entry["row_ids"]), _split_meta_digests(entry["row_meta_digests"])
        ):
            meta_digests.setdefault(row_id, set()).add(meta_digest)
    privacy_known = "metadata_only_ids" in entry
    meta_ids = set(_split_ids(entry["metadata_only_ids"])) if privacy_known else set()
    uncertain_privacy_ids = (
        set(_split_ids(entry["uncertain_privacy_ids"]))
        if "uncertain_privacy_ids" in entry
        else set()
    )
    prefix = _outbox_batch_prefix(entry["name"])
    fallback_origin_seq = batch_seq if default_origin_seq is None else default_origin_seq
    return {
        row_id: _Aside(
            batch,
            entry,
            have[row_id] < count,
            frozenset(digests[row_id]) if row_id in digests else None,
            prefix,
            metadata_only=row_id in meta_ids,
            batch_seq=batch_seq,
            privacy_known=privacy_known and row_id not in uncertain_privacy_ids,
            origin_seq=(
                origin_seqs.get(row_id, fallback_origin_seq)
                if origin_seqs is not None
                else fallback_origin_seq
            ),
            meta_digests=(
                frozenset(meta_digests[row_id]) if row_id in meta_digests else None
            ),
        )
        for row_id, count in need.items()
    }


def _project_metadata_only_row(row: Any, *, max_row_bytes: int = 512 * 1024) -> Any:
    """Return a privacy-safe ``metadata_only`` copy of ``row``.

    Loads ``sanitize`` lazily on first call so module import stays lightweight.
    Fails closed (stripping ``content``, ``content_parts``, ``attributes``, and
    raw ``error_message``) if ``sanitize`` is unavailable or raises. Preserves
    ``event_id`` and the structural metadata hashed by :func:`_row_meta_digest`.
    """
    if not isinstance(row, Mapping):
        return row
    attrs_was_truncated = _row_attrs_truncated(row)
    projected = dict(row)
    if "content_parts" in projected:
        projected["content_parts"] = []
    raw_err = projected.get("error_message")
    err_str = raw_err if isinstance(raw_err, str) and raw_err else None
    try:
        sanitize_mod = _import_sibling("sanitize")
        raw_content = projected.get("content")
        content_obj: Any = None
        if isinstance(raw_content, str) and raw_content:
            try:
                parsed_content = json.loads(raw_content)
            except (ValueError, RecursionError):
                content_obj = {"text": raw_content}
            else:
                if isinstance(parsed_content, Mapping):
                    content_obj = parsed_content
                elif isinstance(parsed_content, str):
                    content_obj = {"text": parsed_content}
                elif parsed_content is not None:
                    content_obj = {"content": parsed_content}
        elif isinstance(raw_content, Mapping):
            content_obj = raw_content
        elif raw_content is not None:
            content_obj = {"content": raw_content}

        raw_attrs = projected.get("attributes")
        attrs_obj: dict[str, Any] = {}
        if isinstance(raw_attrs, str) and raw_attrs:
            try:
                parsed_attrs = json.loads(raw_attrs)
            except (ValueError, RecursionError):
                parsed_attrs = None
            if isinstance(parsed_attrs, Mapping):
                attrs_obj = dict(parsed_attrs)
        elif isinstance(raw_attrs, Mapping):
            attrs_obj = dict(raw_attrs)
        attrs_obj["privacy_mode"] = "metadata_only"

        filtered_content, filtered_attrs, filtered_err = sanitize_mod.apply_privacy_mode(
            content_obj, attrs_obj, err_str, "metadata_only"
        )
        clean_content = (
            None
            if filtered_content is None
            else sanitize_mod.sanitize_value(filtered_content, max_depth=12)
        )
        clean_attrs = sanitize_mod.sanitize_value(filtered_attrs, max_depth=12)
        if not isinstance(clean_attrs, dict):
            clean_attrs = {}
        clean_attrs["privacy_mode"] = "metadata_only"
        if attrs_was_truncated:
            clean_attrs["truncated"] = True
        projected["content"] = (
            None
            if clean_content is None
            else json.dumps(clean_content, ensure_ascii=False, separators=(",", ":"))
        )
        projected["attributes"] = json.dumps(
            clean_attrs, ensure_ascii=False, separators=(",", ":")
        )
        projected["error_message"] = filtered_err
        cap = max_row_bytes if _is_int(max_row_bytes) and max_row_bytes > 0 else 512 * 1024
        fitted = sanitize_mod.fit_row_bytes(projected, cap)
        if err_str is not None and not fitted.get("error_message"):
            fitted["error_message"] = (
                f"[REDACTED: {len(err_str.encode('utf-8', 'replace'))} bytes]"
            )
        if _row_privacy_mode(fitted) != "metadata_only":
            fallback_attrs: dict[str, Any] = {"privacy_mode": "metadata_only"}
            if attrs_was_truncated or _row_attrs_truncated(fitted):
                fallback_attrs["truncated"] = True
            fitted["attributes"] = json.dumps(fallback_attrs, separators=(",", ":"))
        return fitted
    except Exception:
        projected["content"] = None
        projected["attributes"] = json.dumps(
            {"privacy_mode": "metadata_only", "truncated": True}, separators=(",", ":")
        )
        projected["error_message"] = (
            f"[REDACTED: {len(err_str.encode('utf-8', 'replace'))} bytes]"
            if err_str is not None
            else None
        )
        return projected


def _split_stem_and_seq(name: str) -> tuple[str, int, str | None, bool]:
    """Extract ``(base_stem, next_seq, outbox_chunk_anchor, is_compact_outbox)`` for a split."""
    stem = name[:-5] if name.endswith(".json") else name
    if _SPOOLED_NAME_RE.match(name) is not None:
        stem = _SPOOLED_RECOVERED_SUFFIX_RE.sub("", stem)
    replay_compact = _REPLAY_COMPACT_SPLIT_RE.match(stem)
    if replay_compact is not None:
        return (
            f"{_REPLAY_PREFIX}s",
            int(replay_compact.group(1).lstrip("z")) + 1,
            None,
            False,
        )
    match = _SPLIT_SEQ_SUFFIX_RE.match(stem)
    if match is not None:
        base = match.group(1)
        next_seq = int(match.group(2).lstrip("z")) + 1
    else:
        base = stem
        next_seq = 1
    anchor_match = _OUTBOX_BATCH_ANCHOR_RE.match(base)
    if anchor_match is not None:
        chunk_anchor = anchor_match.group(1)
        compact_seq = anchor_match.group(2)
        if compact_seq is not None:
            return base, int(compact_seq.lstrip("z")) + 1, chunk_anchor, True
        return base, next_seq, chunk_anchor, False
    return base, next_seq, None, False


def _outbox_batch_prefix(name: str) -> str | None:
    """The outbox batch prefix of a deterministic spool filename, or None.

    Matches ``spool.enqueue_rows`` filenames ``<clean_bid>-b<idx>-<16hex>.json``,
    collision-recovered ``<clean_bid>-r<hex>.json`` copies, and split overflow
    siblings (ordered ``<clean_bid>-b<idx>-<16hex>.s-<seq>-<hex>.json``,
    ``<clean_bid>-b<idx>-s<seq>-<hex>.json``, ``<clean_bid>-r<hex>.s-<seq>-<hex>.json``,
    ``<clean_bid>-s<hex>.s-<seq>-<hex>.json``, or compact ``<clean_bid>-s<hex>.json``),
    accepting the same Unicode alphanumeric / ``-`` / ``_`` alphabet up to 48 characters.
    A cleanup claim that came back (``cleanup-<tag>-<token>.json``) is the file
    of no outbox batch, also when its tag reads as ``b<idx>``.
    """
    if _CLEANUP_FILE_RE.match(name) is not None:
        return None
    match = _OUTBOX_BATCH_SUFFIX_RE.match(name)
    if match is None:
        match = _OUTBOX_RECOVERED_SUFFIX_RE.match(name)
    if match is None:
        match = _OUTBOX_SPLIT_SUFFIX_RE.match(name)
    if match is None:
        return None
    prefix = match.group(1)
    if not (1 <= len(prefix) <= 48):
        return None
    if not all(ch.isalnum() or ch in ("-", "_") for ch in prefix):
        return None
    return prefix


def _cleanup_tag(job_id: str, entry_name: str) -> str:
    """Deterministic 16-hex tag scoping cleanup claims to one ``(job_id, entry)``."""
    raw = f"{job_id}\0{entry_name}".encode("utf-8", "surrogatepass")
    return hashlib.sha256(raw).hexdigest()[:16]


def _has_streaming_attempts(envelope: Mapping[str, Any]) -> bool:
    """Whether ``envelope`` may already have been tried through ``insertAll``.

    Only envelopes with ``attempts`` absent, ``None``, or integer ``0`` may be
    sealed into a load job. Positive counts mean an earlier streaming insert
    may have stored the rows with a lost reply; bools, negatives, floats,
    strings, or containers are also left to ``insertAll``.
    """
    if "attempts" not in envelope or envelope["attempts"] is None:
        return False
    attempts = envelope["attempts"]
    return not (_is_int(attempts) and attempts == 0)


def _is_numbered_copy_name(candidate: Any, base: str) -> bool:
    """Whether ``candidate`` is ``base`` or a ``-1`` (``-2``, ...) numbered sibling."""
    if not isinstance(candidate, str):
        return False
    if candidate == base:
        return True
    stem = base[: -len(".json")]
    if candidate.startswith(stem + "-") and candidate.endswith(".json"):
        suffix = candidate[len(stem) + 1 : -len(".json")]
        # Read from a file: int() refuses a number of thousands of digits, and no
        # file name is that long.
        return (
            len(candidate) <= 255
            and suffix.isascii()
            and suffix.isdigit()
            and suffix.strip("0") != ""
        )
    return False


def _copy_base_name(candidate: Any) -> str | None:
    """Normalize a ``dl-/lu-<32hex>[-<posint>].json`` copy name to its base name."""
    if not isinstance(candidate, str) or len(candidate) > 255:
        return None
    match = _NUMBERED_COPY_BASE_RE.match(candidate)
    return f"{match.group(1)}.json" if match is not None else None


def _is_uncertain_copy_name(replayed_from: Any, entry: Mapping[str, Any], job_id: str) -> bool:
    """Whether ``replayed_from`` names an uncertain copy of ``(entry, job_id)``."""
    return _is_numbered_copy_name(replayed_from, _uncertain_name(entry, job_id))


def _is_dead_letter_copy_name(replayed_from: Any, entry: Mapping[str, Any]) -> bool:
    """Whether ``replayed_from`` names a dead-letter copy of ``entry``."""
    return _is_numbered_copy_name(replayed_from, _dead_letter_name(entry))


def _is_copy_name(replayed_from: Any, m: Mapping[str, Any], entry: Mapping[str, Any]) -> bool:
    """Whether ``replayed_from`` names a copy of ``entry`` for batch ``m``."""
    if m["state"] == "uncertain":
        return _is_uncertain_copy_name(replayed_from, entry, m["job_id"])
    return _is_dead_letter_copy_name(replayed_from, entry)


def _envelope_replay_sources(
    envelope: Mapping[str, Any], *, filename: str | None = None
) -> tuple[Any, ...]:
    """Direct ``replayed_from``, prior ``replayed_origins``, plus ``filename`` for replays."""
    sources: list[Any] = []
    if "replayed_from" in envelope:
        sources.append(envelope.get("replayed_from"))
    origins = envelope.get("replayed_origins")
    if isinstance(origins, list):
        sources.extend(origins)
    if (
        isinstance(filename, str)
        and filename
        and ("replayed_from" in envelope or "quarantined_at" in envelope)
    ):
        sources.append(filename)
    return tuple(sources)


def _needs_filename_origin(envelope: Mapping[str, Any], filename: str) -> bool:
    """Whether ``filename`` carries dl-/lu- provenance not yet recorded in ``envelope``."""
    if not ("replayed_from" in envelope or "quarantined_at" in envelope):
        return False
    if not (
        _copy_base_name(filename) is not None
        or _SPOOL_DL_NS_RE.match(filename) is not None
        or _PARKED_LU_NS_RE.match(filename) is not None
    ):
        return False
    if filename == envelope.get("replayed_from"):
        return False
    prior_origins = envelope.get("replayed_origins")
    return not (isinstance(prior_origins, list) and filename in prior_origins)


def _superseded_rows(
    envelope: Mapping[str, Any],
    destination: Sequence[Any],
    ids: Sequence[str],
) -> list[bool]:
    """Whether each row in ``envelope`` is superseded by a later row or later import file."""
    last_index_by_id: dict[str, int] = {}
    for at, row_id in enumerate(ids):
        if row_id:
            last_index_by_id[row_id] = at
    later_ids = envelope.get("superseded_event_ids")
    later_events = (
        [{"event_id": event_id} for event_id in later_ids]
        if isinstance(later_ids, list)
        else []
    )
    in_later_file = set(_row_ids(destination, later_events, [None] * len(later_events)))
    return [
        bool(row_id and (at < last_index_by_id.get(row_id, -1) or row_id in in_later_file))
        for at, row_id in enumerate(ids)
    ]


def _with_filename_origin(
    envelope: Mapping[str, Any],
    filename: str,
    rows: list[Any],
    *,
    strip_pending_dead_letters: bool = False,
) -> dict[str, Any]:
    """Build a rewritten envelope carrying ``rows`` while preserving filename provenance."""
    out = (
        {k: v for k, v in envelope.items() if k != "pending_dead_letters"}
        if strip_pending_dead_letters
        else dict(envelope)
    )
    out["rows"] = rows
    if _needs_filename_origin(envelope, filename):
        prior_origins = out.get("replayed_origins")
        origins_list = list(prior_origins) if isinstance(prior_origins, list) else []
        origins_list.append(filename)
        out["replayed_origins"] = origins_list
    return out


def _held_matches_provenance(
    held_texts: Mapping[bytes, float | None],
    row_text: bytes,
    min_origin_at: float | None,
) -> bool:
    """Whether a held copy of ``row_text`` has provenance >= ``min_origin_at``."""
    if row_text not in held_texts:
        return False
    if min_origin_at is None:
        return True
    best_origin = held_texts[row_text]
    return best_origin is not None and best_origin >= min_origin_at


def _envelope_quarantined_at(
    envelope: Mapping[str, Any] | None, *, filename: str | None = None
) -> float | None:
    """Return earliest ``quarantined_at`` from ``envelope``, ``filename``, or dl-/lu- sources."""
    if envelope is None:
        return None
    parsed: list[float] = []
    raw_at = envelope.get("quarantined_at")
    if _is_finite(raw_at):
        parsed.append(float(raw_at))
    sources: list[Any] = list(_envelope_replay_sources(envelope))
    if isinstance(filename, str) and filename:
        sources.append(filename)
    for source in sources:
        if isinstance(source, str):
            match = _SPOOL_DL_NS_RE.match(source)
            if match is None:
                match = _PARKED_LU_NS_RE.match(source)
            if match is not None:
                parsed.append(int(match.group(1)) / 1_000_000_000.0)
    return min(parsed) if parsed else None


def _envelope_parked_order(
    envelope: Mapping[str, Any] | None, *, filename: str | None = None
) -> int:
    """Return the per-layer parked ordinal for the earliest ``lu-<ts>`` source, else 0."""
    if envelope is None:
        return 0
    sources: list[Any] = list(_envelope_replay_sources(envelope))
    if isinstance(filename, str) and filename:
        sources.append(filename)
    earliest_ts: int | None = None
    best_order = 0
    for source in sources:
        if not isinstance(source, str):
            continue
        match = _PARKED_LU_NS_RE.match(source)
        if match is None:
            continue
        ts_ns = int(match.group(1))
        order = int(match.group(2)) if match.group(2) is not None else 0
        if earliest_ts is None or ts_ns < earliest_ts:
            earliest_ts = ts_ns
            best_order = order
        elif ts_ns == earliest_ts and order > best_order:
            best_order = order
    return best_order


def _authorizes_uncertain(
    envelope: Mapping[str, Any], batch: Mapping[str, Any], entry: Mapping[str, Any]
) -> bool:
    """Whether ``envelope`` explicitly authorizes resending ``(batch, entry)``."""
    job_id = batch["job_id"]
    if any(
        _is_uncertain_copy_name(source, entry, job_id)
        for source in _envelope_replay_sources(envelope)
    ):
        return True
    if "quarantined_at" in envelope and envelope.get("job_id") == job_id:
        return True
    replayed_jobs = envelope.get("replayed_job_ids")
    if (
        isinstance(replayed_jobs, list)
        and ("replayed_from" in envelope or "quarantined_at" in envelope)
        and job_id in replayed_jobs
    ):
        return True
    return False


def _claim_name(filename: str, *, cleanup_tag: str | None = None) -> str:
    """Dot-prefixed claim filename for ``filename``, always well under 255 bytes."""
    token = secrets.token_hex(8)
    raw = filename.encode("utf-8", "surrogatepass")
    if cleanup_tag is not None:
        if len(raw) <= 160 and _safe_name(filename):
            return f"{CLAIM_PREFIX}c-{cleanup_tag}-{token}-{filename}"
        return f"{CLAIM_PREFIX}c-{cleanup_tag}-{token}-"
    if len(raw) <= 180 and _safe_name(filename):
        short = filename
    else:
        prefix = _outbox_batch_prefix(filename)
        digest = hashlib.sha256(raw).hexdigest()[:16]
        if prefix is not None and _encodes(prefix) and len(prefix.encode("utf-8")) <= 192:
            short = f"{prefix}-r{digest}.json"
        elif filename.startswith(_REPLAY_PREFIX):
            short = f"{_REPLAY_PREFIX}long-{digest}.json"
        else:
            short = f"long-{digest}.json"
    return f"{CLAIM_PREFIX}{token}-{short}"


def _fresh_recovered_name(
    target_name: str,
    *,
    cleanup_tag: str | None = None,
    compact: int | bool = False,
) -> str:
    """A unique safe pending filename preserving replay or outbox origin where possible.

    A file of ``spool.enqueue_rows`` keeps its stem (including any ``.s-*`` split
    suffix, replacing a trailing ``.r-<hex>`` recovery suffix) as
    ``<stem>.r-<token>.json``, so it sorts after ``target_name`` and before its
    split children and later files.

    With ``cleanup_tag``, the name of a cleanup claim that came back: it has that
    tag, and nothing of ``target_name`` (see ``_Run._cleanup_files``). Pass
    ``compact=1`` (or ``True``) when retrying under a tight ``MAX_PATH`` limit so
    recovered names stay shorter (``cleanup-<tag>-<4hex>.json`` = 34 chars;
    ``<prefix>-r<4hex>.json``, ``<stem>.r-<4hex>.json``, ``replay-r-<4hex>.json``,
    or ``r-<4hex>.json`` = 11 chars), and ``compact=2`` (untagged only) to drop
    even a long prefix down to ``r-<4hex>.json``.
    """
    level = int(compact)
    if cleanup_tag is not None:
        token = secrets.token_hex(2 if level else 8)
        return f"{_CLEANUP_PREFIX}{cleanup_tag}-{token}.json"
    token = secrets.token_hex(2 if level else 8)
    if level < 2:
        prefix = _outbox_batch_prefix(target_name)
        if prefix is not None and _encodes(prefix) and len(prefix.encode("utf-8")) <= 192:
            return f"{prefix}-r{token}.json"
        if target_name.startswith(_REPLAY_PREFIX):
            return f"{_REPLAY_PREFIX}r-{token}.json"
        spooled = _SPOOLED_NAME_RE.match(target_name)
        if spooled is not None:
            base = _SPOOLED_RECOVERED_SUFFIX_RE.sub("", spooled.group(1))
            if len(base.encode("utf-8")) <= 192:
                return f"{base}.r-{token}.json"  # files load in name order
    return f"r-{token}.json" if level else f"recovered-{token}.json"


def _parse_claim_name(claim_name: str) -> tuple[str, str | None]:
    """Recover ``(target_name, cleanup_tag)`` from a leftover ``.load_claim-*`` file."""
    match = _CLEANUP_CLAIM_RE.match(claim_name)
    if match is not None:
        tag, rest = match.group(1), match.group(2)
        return (rest if rest and _safe_name(rest) else ""), tag
    match = _OUTBOX_CLAIM_RE.match(claim_name)
    if match is not None:
        token, prefix = match.group(1), match.group(2)
        candidate = f"{prefix}-r{token}.json"
        if _outbox_batch_prefix(candidate) == prefix and _safe_name(candidate):
            return candidate, None
    match = _CLAIM_RE.match(claim_name)
    if match is not None and _safe_name(match.group(1)):
        return match.group(1), None
    return "", None


def _same_inode(a: Path, b: Path) -> bool:
    try:
        sa, sb = os.lstat(a), os.lstat(b)
    except OSError:
        return False
    return sa.st_ino != 0 and (sa.st_dev, sa.st_ino) == (sb.st_dev, sb.st_ino)


def _envelope_bytes(envelope: Mapping[str, Any]) -> bytes:
    """An envelope as ``spool.write_envelope_atomic`` writes it."""
    try:
        return json.dumps(envelope, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    except UnicodeEncodeError:
        # A lone surrogate in a row: only its escape can be written.
        return json.dumps(envelope, separators=(",", ":")).encode("ascii")


def _loadable(lines: Sequence[bytes | None]) -> bool:
    """Whether one load job carries rows with these NDJSON lines: each row, in one upload."""
    size = 0
    for line in lines:
        if line is None:
            return False
        size += len(line)
    return size <= HARD_MAX_BYTES


def _row_text(row: Any, line: bytes | None) -> bytes:
    """What tells one row of a copy from another, and what its digest covers.

    The NDJSON line of the row. A copy can also hold a row that has none
    (see ``_Run._follow``): for that one, its JSON text with sorted keys,
    after a NUL, which no NDJSON line begins with.
    """
    if line is not None:
        return line
    return b"\0" + json.dumps(row, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"


def _check_copy_dir(folder: Path) -> os.stat_result:
    """Verify that ``folder`` is a private, user-owned non-symlink directory."""
    checked = _spool._validate_dir_no_symlink(folder)
    if os.name == "posix" and stat.S_IMODE(checked.st_mode) & stat.S_IWOTH:
        raise _spool.SpoolSecurityError(f"Refusing world-writable directory: {folder}")
    return checked


def _read_copy(path: Path) -> bytes:
    """The bytes of a copy in dead-letter or in :func:`uncertain_dir`.

    ``spool._open_regular_nofollow_read`` refuses a symbolic link in the
    place of the file, and follows one in the place of its directory. What
    is read through such a link says nothing about the rows this module set
    aside. So the directory is checked first, as ``spool.ensure_secure_dir``
    checks it before a copy is written, but it is neither made nor changed:
    it must be a directory of this user, no link, and not writable for
    everyone. Where the system can do it, the file is then opened by its
    name inside the directory that was checked, and inside no other that
    took its place since.

    Raises ``OSError``: a ``FileNotFoundError``, or an error caused by one,
    when there is no such directory or no such file (see ``_vanished``).
    """
    folder = path.parent
    checked = _check_copy_dir(folder)
    if not _DIR_FD_READS:
        return bytes(_spool._open_regular_nofollow_read(path))
    try:
        dir_fd = os.open(folder, _DIR_OPEN_FLAGS)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise _spool.SpoolSecurityError(f"Refusing unsafe directory: {folder}") from exc
        raise
    try:
        opened = os.fstat(dir_fd)
        if (opened.st_dev, opened.st_ino) != (checked.st_dev, checked.st_ino):
            raise _spool.SpoolSecurityError(f"Directory {folder} changed while it was read")
        return bytes(_spool._open_regular_nofollow_read(path, dir_fd=dir_fd))
    finally:
        os.close(dir_fd)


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
    one. It can also hold a row in another form than the sealed one, also
    one that no load job carries (see ``_Run._follow``). So the rows are
    known by their ids: ``raw`` must hold a row, each of its rows must have
    an id, and ``entry`` must have each of them, as often as ``raw`` has
    it. ``destination`` is the table of the batch. None for anything else.
    """
    envelope = _parse_object(raw)
    rows = envelope.get("rows") if envelope is not None else None
    if envelope is None or not isinstance(rows, list) or not rows:
        return None
    table = (destination["project"], destination["dataset"], destination["table"])
    ids = _row_ids(table, rows, _lines(rows))
    if not all(ids):
        return None  # a row with no id is the row of no listed file
    part = {"rows": len(rows), "row_ids": "".join(ids)}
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
    """Whether a listed file has a digest, a row count, row ids, and valid optional digests."""
    digest = entry.get("rows_sha256")
    rows = entry.get("rows")
    ids = entry.get("row_ids")
    if not (
        isinstance(digest, str)
        and _SHA256_RE.match(digest) is not None
        and _is_count(rows)
        and rows >= 1
        and isinstance(ids, str)
        and len(ids) == rows * ROW_ID_HEX
        and _HEX_RE.match(ids) is not None
    ):
        return False
    if "row_digests" in entry:
        row_digests = entry["row_digests"]
        if not (
            isinstance(row_digests, str)
            and len(row_digests) == rows * ROW_DIGEST_HEX
            and _HEX_RE.match(row_digests) is not None
        ):
            return False
    if "row_meta_digests" in entry:
        row_meta_digests = entry["row_meta_digests"]
        if not (
            isinstance(row_meta_digests, str)
            and len(row_meta_digests) == rows * ROW_META_DIGEST_HEX
            and _HEX_RE.match(row_meta_digests) is not None
        ):
            return False
    for ids_key in ("metadata_only_ids", "uncertain_privacy_ids"):
        if ids_key in entry:
            listed_ids = entry[ids_key]
            if not (
                isinstance(listed_ids, str)
                and (
                    listed_ids == ""
                    or (
                        len(listed_ids) % ROW_ID_HEX == 0
                        and _HEX_RE.match(listed_ids) is not None
                        and _holds(entry, {"row_ids": listed_ids})
                    )
                )
            ):
                return False
    if "origin_at" in entry and not _is_finite(entry["origin_at"]):
        return False
    return True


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
    and never opened, so any text that UTF-8 can write is accepted for it:
    the record is written again with the names it has.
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
            name = entry.get("name")
            if not (isinstance(name, str) and name and _encodes(name)):
                return "files"
            if not _rows_listed(entry):
                return "files"
            if "copied" in entry and not _copied_listed(batch, entry):
                return "copied"
    privacy_prefixes = record.get("metadata_only_prefixes")
    if privacy_prefixes is not None:
        if not isinstance(privacy_prefixes, dict):
            return "metadata_only_prefixes"
        for row_id, by_prefix in privacy_prefixes.items():
            if not (
                isinstance(row_id, str)
                and len(row_id) == ROW_ID_HEX
                and _HEX_RE.match(row_id) is not None
                and isinstance(by_prefix, dict)
                and by_prefix
            ):
                return "metadata_only_prefixes"
            for prefix, entry in by_prefix.items():
                if not (
                    isinstance(prefix, str)
                    and prefix
                    and _encodes(prefix)
                    and isinstance(entry, dict)
                    and _is_finite(entry.get("at"))
                ):
                    return "metadata_only_prefixes"
                consumed = entry.get("consumed_structs")
                if consumed is not None:
                    if not isinstance(consumed, list):
                        return "metadata_only_prefixes"
                    for item in consumed:
                        if not (
                            isinstance(item, str)
                            and (
                                item == "*"
                                or (
                                    len(item) == ROW_META_DIGEST_HEX
                                    and _HEX_RE.match(item) is not None
                                )
                            )
                        ):
                            return "metadata_only_prefixes"
    streamed_after = record.get("streamed_after")
    if streamed_after is not None:
        if not isinstance(streamed_after, dict):
            return "streamed_after"
        for row_id, entry in streamed_after.items():
            if not (
                isinstance(row_id, str)
                and len(row_id) == ROW_ID_HEX
                and _HEX_RE.match(row_id) is not None
                and isinstance(entry, dict)
                and _is_finite(entry.get("at"))
            ):
                return "streamed_after"
            after_jid = entry.get("after_job_id", "")
            digest = entry.get("digest")
            if not (isinstance(after_jid, str) and after_jid.isascii()) or (
                digest is not None
                and not (
                    isinstance(digest, str)
                    and len(digest) == ROW_DIGEST_HEX
                    and _HEX_RE.match(digest) is not None
                )
            ):
                return "streamed_after"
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


def _write_json(folder: Path, filename: str, content: Mapping[str, Any]) -> None:
    """Write one JSON file of this module, whole or not at all (mode 0600).

    As ``spool.write_envelope_atomic``, except that text with a lone
    surrogate is written with its escape (see ``_envelope_bytes``): what a
    file of this module took over from a file on disk must not stop it from
    being written.
    """
    _spool._write_bytes_atomic(folder, filename, _envelope_bytes(content))


# The ten functions below do all writes, renames, restores and uploads; tests replace them.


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
    _write_json(dest_dir, MANIFEST_FILENAME, manifest)


def _drop_manifest(dest_dir: Path) -> None:
    try:
        os.unlink(dest_dir / MANIFEST_FILENAME)
    except FileNotFoundError:
        pass
    _spool._fsync_dir(dest_dir)


def _unlink(path: Path) -> None:
    os.unlink(path)


def _write_dead_letter(dl_dir: Path, filename: str, envelope: Mapping[str, Any]) -> None:
    _write_json(dl_dir, filename, envelope)


def _write_uncertain(folder: Path, filename: str, envelope: Mapping[str, Any]) -> None:
    _write_json(folder, filename, envelope)


def _save_completed(dest_dir: Path, record: Mapping[str, Any]) -> None:
    _write_json(dest_dir, COMPLETED_FILENAME, record)


def _move_aside(
    dest_dir: Path, filename: str, *, cleanup_tag: str | None = None
) -> Path | None:
    """Atomically rename ``dest_dir / filename`` to a private dot-prefixed claim file.

    Returns the claimed ``Path``, or ``None`` if the file already vanished.
    Refuses symlinks, non-regular files, and files owned by another user with
    ``spool.SpoolSecurityError`` without renaming them.
    """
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
    dst = dest_dir / _claim_name(filename, cleanup_tag=cleanup_tag)
    try:
        os.replace(str(src), str(dst))
    except OSError as exc:
        if not (isinstance(exc, FileNotFoundError) or exc.errno == errno.ENAMETOOLONG):
            raise
        if isinstance(exc, FileNotFoundError) and not os.path.lexists(src):
            return None
        if cleanup_tag is not None:
            fallback_names: list[str] = [
                f"{CLAIM_PREFIX}c-{cleanup_tag}-{secrets.token_hex(8)}-",
                f"{CLAIM_PREFIX}c-{cleanup_tag}-{secrets.token_hex(2)}-",
            ]
        else:
            fallback_names = []
            if _safe_name(filename) and len(filename.encode("utf-8", "surrogatepass")) <= 180:
                fallback_names.append(f"{CLAIM_PREFIX}{secrets.token_hex(2)}-{filename}")
            prefix = _outbox_batch_prefix(filename)
            if prefix is not None and _encodes(prefix):
                fallback_names.append(f"{CLAIM_PREFIX}b-{secrets.token_hex(2)}-{prefix}")
            elif filename.startswith(_REPLAY_PREFIX):
                fallback_names.append(
                    f"{CLAIM_PREFIX}{secrets.token_hex(2)}-"
                    f"{_REPLAY_PREFIX}r-{secrets.token_hex(2)}.json"
                )
            fallback_names.append(f"{CLAIM_PREFIX}{secrets.token_hex(4)}")
        dst_len = len(dst.name.encode("utf-8", "surrogatepass"))
        for fallback_name in fallback_names:
            if len(fallback_name.encode("utf-8", "surrogatepass")) >= dst_len:
                continue
            fallback_dst = dest_dir / fallback_name
            try:
                os.replace(str(src), str(fallback_dst))
            except OSError as exc2:
                if not (isinstance(exc2, FileNotFoundError) or exc2.errno == errno.ENAMETOOLONG):
                    raise
                if isinstance(exc2, FileNotFoundError) and not os.path.lexists(src):
                    return None
                continue
            return fallback_dst
        raise
    return dst


def _shed_published(claim: Path, published: Path) -> bool:
    """Take the rows the pending file ``published`` holds as well out of ``claim``.

    The hook wrote the file again while its former content was claimed: both
    would be sent. Only a row with the very same content is taken out (counting
    duplicates as a multiset), and only when both files are sent the same way:
    for one destination, neither a dry run, and both or neither on purpose, for
    the same job. Rows that wait for dead-letter stay in the claim. Returns
    whether nothing was left in the claim, which is then removed.
    """
    try:
        mine = _parse_object(_spool._open_regular_nofollow_read(claim))
        theirs = _parse_object(_spool._open_regular_nofollow_read(published))
    except OSError:
        return False
    if mine is None or theirs is None or mine.get("dry_run") or theirs.get("dry_run"):
        return False
    if any(mine.get(key) != theirs.get(key) for key in _SENT_ALIKE_KEYS):
        return False
    rows, live = mine.get("rows"), theirs.get("rows")
    if not isinstance(rows, list) or not isinstance(live, list):
        return False
    there = collections.Counter(json.dumps(row, sort_keys=True) for row in live)
    left = []
    for row in rows:
        key = json.dumps(row, sort_keys=True)
        if there[key] > 0:
            there[key] -= 1
        else:
            left.append(row)
    if len(left) == len(rows):
        return False
    if not left and not mine.get("pending_dead_letters"):
        os.unlink(str(claim))
        return True
    payload = _envelope_bytes(dict(mine, rows=left))
    stem = hashlib.sha256(claim.name.encode("utf-8", "surrogatepass")).hexdigest()[:16]
    staged: Path | None = _spool._stage_bytes_temp(claim.parent, stem, payload)
    try:
        os.replace(str(staged), str(claim))
        staged = None
        _spool._fsync_dir(claim.parent)
    finally:
        if staged is not None:
            try:
                os.unlink(str(staged))
            except OSError:
                pass
    return False


def _shed_outbox_siblings(claim: Path, dest: Path, target_name: str) -> Path | None:
    """Shed rows already present in same-outbox-batch pending sibling files."""
    prefix = _outbox_batch_prefix(target_name)
    if prefix is None:
        return None
    for sibling_name in sorted(os.listdir(dest)):
        if (
            _spool._is_pending_filename(sibling_name)
            and sibling_name != target_name
            and _outbox_batch_prefix(sibling_name) == prefix
        ):
            sibling = dest / sibling_name
            if _shed_published(claim, sibling):
                _spool._fsync_dir(dest)
                return sibling
    return None


def _give_back(claim: Path, target_name: str, *, cleanup_tag: str | None = None) -> Path:
    """Return a claimed file to pending without ever overwriting an existing file.

    Prefers ``os.link`` (atomic, refuses overwrite with ``FileExistsError``)
    followed by unlinking ``claim``. When ``target_name`` is occupied by a
    different file or hard links are unsupported, publishes under a fresh
    unique pending filename instead of clobbering ``target_name``, without
    the rows the file of that name (or same-batch split siblings) holds
    already (see ``_shed_published``): when they hold them all, that file is
    the one returned.
    """
    dest = claim.parent
    if cleanup_tag is None and _OUTBOX_RECOVERED_SUFFIX_RE.match(target_name) is not None:
        shed_sibling = _shed_outbox_siblings(claim, dest, target_name)
        if shed_sibling is not None:
            return shed_sibling
    preferred = dest / target_name if _safe_name(target_name) else None
    if preferred is not None:
        try:
            os.link(str(claim), str(preferred))
        except FileExistsError:
            if _same_inode(claim, preferred):
                try:
                    os.unlink(str(claim))
                except FileNotFoundError:
                    pass
                _spool._fsync_dir(dest)
                return preferred
        except FileNotFoundError:
            if not os.path.lexists(claim):
                raise
        except OSError as exc:
            if (
                exc.errno not in _LINK_UNSUPPORTED_ERRNOS
                and exc.errno != errno.ENAMETOOLONG
                and os.name != "nt"
            ):
                raise
            if os.name == "nt":
                try:
                    os.rename(str(claim), str(preferred))
                except FileExistsError:
                    pass
                except OSError as exc2:
                    if isinstance(exc2, FileNotFoundError):
                        if not os.path.lexists(claim):
                            raise
                    elif exc2.errno != errno.ENAMETOOLONG:
                        raise
                else:
                    _spool._fsync_dir(dest)
                    return preferred
        else:
            try:
                os.unlink(str(claim))
            except FileNotFoundError:
                pass
            _spool._fsync_dir(dest)
            return preferred
        if cleanup_tag is None and os.path.lexists(preferred) and _shed_published(claim, preferred):
            _spool._fsync_dir(dest)
            return preferred
        if cleanup_tag is None:
            shed_sibling = _shed_outbox_siblings(claim, dest, target_name)
            if shed_sibling is not None:
                return shed_sibling
    compact = 0
    for _ in range(12):
        # In one step: a call stopped between a link and an unlink would leave the
        # claim and a file that nothing shows to be the same one.
        fresh = dest / _fresh_recovered_name(
            target_name, cleanup_tag=cleanup_tag, compact=compact
        )
        if os.path.lexists(fresh):
            continue
        try:
            os.rename(str(claim), str(fresh))
        except FileExistsError:
            continue
        except OSError as exc:
            if isinstance(exc, FileNotFoundError) or exc.errno == errno.ENAMETOOLONG:
                if os.path.lexists(claim):
                    if cleanup_tag is not None and compact == 0:
                        compact = 1
                        continue
                    if cleanup_tag is None and compact < 2:
                        compact += 1
                        continue
            raise
        _spool._fsync_dir(dest)
        return fresh
    raise OSError(errno.EEXIST, f"Could not restore claimed file: {claim}")


def _try_give_back(
    claim: Path, target_name: str, *, cleanup_tag: str | None = None
) -> Path | None:
    """Best-effort ``_give_back`` used while already handling an error."""
    try:
        return _give_back(claim, target_name, cleanup_tag=cleanup_tag)
    except OSError:
        return None


def _taken_again(claim: Path, final: Path) -> bool:
    """Whether another file took the name ``final`` of a claimed one.

    False on a file system without hard links: there a claim comes back under
    a fresh name in any case, so its rewrite does not have to start again.
    """
    if not os.path.lexists(final):
        return False
    try:
        os.link(str(claim), str(final))
    except FileExistsError:
        return True
    except OSError:
        return False
    return True  # gone once more: both are the claimed file now, as _give_back finds out


def _parent_name_before_split(
    parent_name: str, split_name: str, content: bytes, dest_dir: Path
) -> str:
    """Pick a parent pending filename guaranteed to sort strictly before ``split_name``.

    When ``ENAMETOOLONG`` causes :meth:`_Run._write_split_pending` to clip a
    long parent stem to 160 UTF-8 bytes (or a compact fallback), ``split_name``
    can sort before ``parent_name`` because ``'.'`` precedes alphanumeric and
    non-ASCII characters. Returning ``<split_base>.json`` (or an earlier
    sequence sibling when that slot is occupied) keeps ``parent < split`` on
    disk across crashes and restarts.
    """
    if parent_name < split_name:
        return parent_name
    digest = hashlib.sha256(content).hexdigest()
    split_stem = split_name[:-5] if split_name.endswith(".json") else split_name
    candidates: list[str] = []
    match = _SPLIT_SEQ_SUFFIX_RE.match(split_stem)
    if match is not None:
        split_base = match.group(1)
        seq = int(match.group(2).lstrip("z"))
        if seq <= 1:
            candidates.append(f"{split_base}.json")
        prev_seq = max(0, seq - 1)
        prev_tag = f"{prev_seq:04d}" if prev_seq < 10000 else f"z{prev_seq:08d}"
        candidates.extend(
            (
                f"{split_base}.s-{prev_tag}-{digest[:8]}.json",
                f"{split_base}.s-{prev_tag}-{digest[:4]}.json",
            )
        )
    else:
        replay_compact = _REPLAY_COMPACT_SPLIT_RE.match(split_stem)
        if replay_compact is not None:
            seq = int(replay_compact.group(1).lstrip("z"))
            prev_seq = max(0, seq - 1)
            prev_tag = f"{prev_seq:04d}" if prev_seq < 10000 else f"z{prev_seq:08d}"
            candidates.extend(
                (
                    f"{_REPLAY_PREFIX}s-{prev_tag}-{digest[:8]}.json",
                    f"{_REPLAY_PREFIX}s-{prev_tag}-{digest[:4]}.json",
                )
            )
        elif split_name.startswith(_REPLAY_PREFIX):
            candidates.extend(
                (
                    f"{_REPLAY_PREFIX}s-0000-{digest[:8]}.json",
                    f"{_REPLAY_PREFIX}s-0000-{digest[:4]}.json",
                )
            )
        else:
            candidates.extend(
                (
                    f"s-0000-{digest[:8]}.json",
                    f"s-0000-{digest[:4]}.json",
                )
            )
    ordered = [cand for cand in candidates if cand < split_name and _safe_name(cand)]
    for cand in ordered:
        if not os.path.lexists(dest_dir / cand):
            return cand
    return ordered[0] if ordered else parent_name


def _rewrite_pending(
    dest_dir: Path,
    filename: str,
    envelope: Mapping[str, Any],
    seen: bytes,
    *,
    before_replace: Callable[[], tuple[Path, bool]] | None = None,
) -> Path | None:
    """Write a pending file again under its name, if it still holds the bytes ``seen``.

    Uses claim-by-rename so a concurrent outbox republication under ``filename``
    is never overwritten: the staged replacement is written (mode 0600), the
    existing file is moved aside with :func:`_move_aside`, its claimed bytes
    are compared with ``seen``, and only on an exact match does the staged
    file take the place of the claim, which :func:`_give_back` then publishes
    at ``filename`` (or a companion name before a clipped split sibling, or a
    fresh pending name when that one is taken again, or on POSIX filesystems
    without hard links). So the remaining rows are in one file at any moment,
    and a call that is stopped leaves no second one.
    Returns the published ``Path``, or ``None`` when the file changed or is
    gone, or when a file that took its name holds some of the rows as well:
    then the next call reads what is there.
    Raises ``OSError``, and writes nothing, when ``dest_dir`` is unsafe.
    """
    _spool.ensure_secure_dir(dest_dir, root_boundary=dest_dir)
    final = dest_dir / filename
    stem = hashlib.sha256(filename.encode("utf-8", "surrogatepass")).hexdigest()[:16]
    content = _envelope_bytes(envelope)
    staged: Path | None = _spool._stage_bytes_temp(dest_dir, stem, content)
    publish_name = filename
    try:
        try:
            claim = _move_aside(dest_dir, filename)
        except OSError as exc:
            if _read_failure(exc) == "changed":
                return None
            raise
        if claim is None:
            return None
        try:
            claimed_raw = _spool._open_regular_nofollow_read(claim)
        except OSError as exc:
            _record_rewrite_restored(_try_give_back(claim, filename))
            if _read_failure(exc) == "unreadable":
                raise
            return None
        if claimed_raw != seen or _taken_again(claim, final):
            _record_rewrite_restored(_give_back(claim, filename))
            return None
        split_created: Path | None = None
        if before_replace is not None:
            try:
                split_path, created = before_replace()
                if created:
                    split_created = split_path
                if split_path.name < filename:
                    publish_name = _parent_name_before_split(
                        filename, split_path.name, content, dest_dir
                    )
            except BaseException:
                _record_rewrite_restored(_try_give_back(claim, filename))
                raise
        assert staged is not None
        try:
            os.replace(str(staged), str(claim))
        except OSError:
            if split_created is not None:
                try:
                    _unlink(split_created)
                except OSError:
                    pass
            _record_rewrite_restored(_try_give_back(claim, filename))
            raise
        staged = None
    finally:
        if staged is not None:
            try:
                os.unlink(str(staged))
            except OSError:
                pass
    published = _give_back(claim, publish_name)
    try:
        if _spool._open_regular_nofollow_read(published) != content:
            _record_rewrite_restored(published)
            return None
    except OSError as exc:
        _record_rewrite_restored(published)
        if _read_failure(exc) == "unreadable":
            raise
        return None
    return published


def request_flush(dest_dir: Path) -> None:
    """Ask the next drain to send what is pending now, due or not."""
    # Only the presence of the marker is read: its version is its own.
    _spool.write_envelope_atomic(Path(dest_dir), {"version": 1}, filename=FLUSH_MARKER_FILENAME)


def screen_envelope_for_streaming(
    path: Path,
    dest_dir: Path,
    cfg: Any,
    *,
    extract_destination: Callable[[dict[str, Any], Any], Any],
    stats: dict[str, Any],
    raw: bytes | None = None,
    expected_digest: str | None = None,
    now: Callable[[], float] = time.time,
    monotonic: Callable[[], float] = time.monotonic,
) -> StreamingSnapshot:
    """Verify or rescreen a delegated pending file right before streaming it.

    Closes the TOCTOU window between :func:`process_pending` returning a
    delegated path and the streaming consumer opening it:

    * If ``raw`` is supplied, it is used directly without reopening ``path``;
      otherwise ``path`` is read once without following symlinks.
    * When ``expected_digest`` is provided and equals ``sha256(raw)``, the
      exact bytes match what :func:`process_pending` already screened and
      :class:`StreamingSnapshot` ``("send", ...)`` is returned immediately,
      unless ``.load_completed.json`` may say that a full row of the file was
      already handled as ``metadata_only``: then it is rescreened as below.
    * When the file changed in between (for example, outbox recovery rewrote
      it with rows a load job already accepted) or ``expected_digest`` is
      omitted, those exact bytes are rescreened against ``.load_completed.json``,
      ``load-uncertain/``, and ``.load_batch.json`` using claim-by-rename.
    """
    runner = _Run(
        [Path(path)],
        dest_dir,
        cfg,
        None,
        enabled=False,
        extract_destination=extract_destination,
        deadline=float(monotonic()) + HELD_RETRY_WAIT_S,
        max_retry_age_s=0.0,
        stats=stats,
        force=False,
        ignore_backoff=False,
        now=now,
        monotonic=monotonic,
        sleep=time.sleep,
        new_seal_id=_new_seal_id,
    )
    return runner.screen_for_streaming(
        Path(path), raw=raw, expected_digest=expected_digest
    )


def _prune_streamed_after(
    src: Mapping[str, Mapping[str, Any]],
    *,
    prune_at: float | None = None,
    keep_ids: Collection[str] = (),
) -> dict[str, dict[str, Any]]:
    """Normalize, expire, and cap ``streamed_after`` entries for ``.load_completed.json``."""
    keep_set = set(keep_ids)
    items: list[tuple[float, bool, str, dict[str, Any]]] = []
    for row_id, entry in src.items():
        if not isinstance(entry, Mapping) or not _is_finite(entry.get("at")):
            continue
        at = float(entry["at"])
        pin = row_id in keep_set
        if prune_at is not None and not pin and prune_at - at >= COMPLETED_KEEP_S:
            continue
        rec: dict[str, Any] = {"at": at}
        after_jid = entry.get("after_job_id")
        if isinstance(after_jid, str) and after_jid and after_jid.isascii():
            rec["after_job_id"] = after_jid
        digest = entry.get("digest")
        if isinstance(digest, str) and len(digest) == ROW_DIGEST_HEX and _HEX_RE.match(digest):
            rec["digest"] = digest
        items.append((at, pin, row_id, rec))
    if len(items) > COMPLETED_MAX_ROWS:
        pinned = [it for it in items if it[1]]
        unpinned = sorted((it for it in items if not it[1]), key=lambda it: it[0])
        budget = max(0, COMPLETED_MAX_ROWS - len(pinned))
        items = pinned + (unpinned[-budget:] if budget else [])
    return {row_id: rec for _, _, row_id, rec in items}


def record_streamed_revisions(
    dest_dir: Path,
    destination: Any,
    rows: Sequence[Mapping[str, Any]],
    *,
    now: Callable[[], float] = time.time,
) -> bool:
    """Record accepted insertAll revisions in an existing ``.load_completed.json``."""
    comp_path = dest_dir / COMPLETED_FILENAME
    checked_dest = _checked_destination(destination) if rows else None
    if checked_dest is None or not os.path.lexists(comp_path):
        return False
    try:
        record = _parse_object(_spool._open_regular_nofollow_read(comp_path))
    except OSError:
        return False
    if record is None or _completed_problem(record):
        return False
    batches = record["batches"]
    loaded_latest_digests: dict[str, set[str]] = {}
    loaded_latest_seq: dict[str, int] = {}
    loaded_any: set[str] = set()
    for batch_seq, batch in enumerate(batches):
        if batch["outcome"] != "loaded":
            continue
        for entry in batch["files"]:
            e_ids = _split_ids(entry["row_ids"])
            e_digests = _split_digests(entry["row_digests"]) if "row_digests" in entry else None
            for idx, rid in enumerate(e_ids):
                if e_digests is None:
                    loaded_any.add(rid)
                else:
                    prev = loaded_latest_seq.get(rid, -1)
                    if batch_seq > prev:
                        loaded_latest_seq[rid] = batch_seq
                        loaded_latest_digests[rid] = {e_digests[idx]}
                    elif batch_seq == prev:
                        loaded_latest_digests.setdefault(rid, set()).add(e_digests[idx])
    privacy_prefixes = record.get("metadata_only_prefixes") or {}
    if not loaded_latest_digests and not loaded_any and not privacy_prefixes:
        return False
    lines = _lines(rows)
    ids = _row_ids(checked_dest, rows, lines)
    latest_jid = batches[-1]["job_id"] if batches else ""
    now_f = float(now())
    updated = {k: dict(v) for k, v in (record.get("streamed_after") or {}).items()}
    keep_ids: list[str] = []
    changed = False
    for line, rid in zip(lines, ids):
        if not rid or (
            rid not in loaded_latest_digests
            and rid not in loaded_any
            and rid not in privacy_prefixes
        ):
            continue
        r_digest = _row_digest(line) if line is not None else None
        if (
            r_digest is not None
            and rid not in updated
            and rid not in loaded_any
            and loaded_latest_digests.get(rid) == {r_digest}
        ):
            continue
        entry: dict[str, Any] = {"at": now_f, "after_job_id": latest_jid}
        if r_digest is not None:
            entry["digest"] = r_digest
        updated[rid] = entry
        keep_ids.append(rid)
        changed = True
    if not changed:
        return False
    payload = dict(record)
    cleaned = _prune_streamed_after(updated, prune_at=now_f, keep_ids=keep_ids)
    if cleaned:
        payload["streamed_after"] = cleaned
    else:
        payload.pop("streamed_after", None)
    _save_completed(dest_dir, payload)
    return True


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
    ``files_retried``, ``last_error``), five of this module
    (``rows_uncertain``, ``files_uncertain``, ``rows_already_handled``,
    ``files_already_handled``, and ``rows_already_loaded``: the subset of
    already-handled rows skipped specifically because an earlier load job
    accepted them, also returned on :attr:`BatchPass.rows_already_loaded`)
    and ``load_job``, the batch in flight (``job_id``, ``state``,
    ``attempt``, ``rows``, ``bytes``, ``retry_age_s``) or None. A row taken
    out because its file held it twice counts in ``rows_already_handled``.
    The rows and files a batch set aside are counted once, by the call that
    lists the batch in the record of ended batches: the rows that are in a
    copy then, and the files with such a row. A row that joins a copy in
    :func:`uncertain_dir` after its batch ended counts in
    ``rows_uncertain`` in the call that lists it in the record as copied.

    Leftover ``.load_claim-*`` (:data:`CLAIM_PREFIX`) files from an earlier
    crash are recovered back into pending files at the start of every call;
    callers should invoke :func:`process_pending` whenever any
    :data:`CLAIM_PREFIX` file exists in ``dest_dir``, even when ``pending``
    is empty. An unfinished manifest is handled first in every call, whether
    ``enabled`` or not, and so are pending files of batches that are over.
    With ``enabled`` false, every other pending file comes back in
    ``delegate``; with it true, ``delegate`` holds only the envelopes a load
    job should not carry: the ones it cannot encode, the ones with
    ``attempts > 0`` (or invalid ``attempts``) that may already have been
    tried via ``insertAll``, the ones with ``pending_dead_letters``, the
    ones whose dataset cannot be located, and, while a manifest is
    ``delegated``, every pending file. In both cases the rows the record
    lists are taken out of a file before it is sealed or comes back in
    ``delegate``. Callers that later open paths from ``delegate`` for
    ``insertAll`` should pass each file through
    :func:`screen_envelope_for_streaming` with
    :attr:`BatchPass.delegated_digests` so concurrent outbox republication
    cannot re-stream rows a load job already accepted. Files in ``held``
    belong to the unfinished batch, or hold a row of it and wait for its
    end, or could not be read while the record lists rows or a batch is
    unfinished (``last_error`` then starts with ``load_job_read_error``, and
    ``wake_at`` says when to call again; ``wake_at`` is always non-``None``
    whenever ``held`` is non-empty or ``waiting`` is true): the caller must
    leave them alone.
    A file that cannot be read keeps no other file waiting, and it counts in
    ``files_retried`` unless the call came before that time.

    A token fetch this module starts has the request timeout of the token
    provider cut to the time left before ``deadline``. A provider that
    tries more than one source applies that timeout to each of them, and a
    ``token_fetcher`` callable is not bounded here.

    A failing local write or unlink does not raise ``OSError``: the call
    then holds every pending file, and a later call goes on from the
    manifest on disk. Every pending file is held as well while the manifest
    or the record of ended batches cannot be read, and when ``dest_dir`` or
    a directory of copies in it is a symbolic link, belongs to another user
    or is writable for everyone (``last_error`` then starts with
    ``load_job_io_error``): nothing in it is read, written or removed.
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
        self.delegated_row_ids: set[str] = set()
        self.delegated_row_texts: dict[tuple[tuple[str, str, str], str], bytes] = {}
        self.delegated_row_keys: set[tuple[tuple[str, str, str], str]] = set()
        self.gone: set[str] = set()
        # The record of ended batches, oldest first, and what it is searched by.
        self.ended: list[dict[str, Any]] = []
        self.privacy_prefixes: dict[str, dict[str, dict[str, Any]]] = {}
        # (row id, outbox batch prefix) of metadata_only rows that count as listed
        # in privacy_prefixes but are not saved yet: see screen_for_streaming.
        self._unsaved_prefixes: frozenset[tuple[str, str]] = frozenset()
        self.streamed_after: dict[str, dict[str, Any]] = {}
        self._unscreened_outbox_prefixes: set[str] = set()
        self._dry_run_pending: bool | None = None
        self._last_screened_env: dict[str, Any] | None = None
        self._last_changed_paths: tuple[Path, ...] = ()
        # File name: the digest of its rows, and {row_ids: is_loaded} (see _drop_ended).
        # One digest can have the ids of more than one table.
        self.ended_files: dict[str, dict[str, dict[str, bool]]] = {}
        self.ended_jobs: dict[str, str] = {}  # job id: outcome
        # Indexed row state from the completed record: see _listed_rows.
        self.ended_rows: _ListedRows | None = None
        # ``replayed_from``: (name, bytes) of pending replay files; see _replays.
        self.replays: dict[str, list[tuple[str, bytes]]] | None = None
        # The (name, bytes) of pending files sent again on purpose; see _resent.
        self.resent: list[tuple[str, bytes]] | None = None
        # Row id: (row, NDJSON line, envelope) of each such row in the pending
        # files, for the rows of the unfinished batch; see _afloat.
        self.afloat: dict[str, list[tuple[Any, bytes | None, dict[str, Any]]]] | None = None
        self.unlocated: set[tuple[str, str]] = set()  # (project, dataset) left to insertAll
        self.marker: tuple[int, int, int] | None = None  # the flush marker this call began with
        self.wake_at: float | None = None
        self.waiting = False
        self.did_work = False
        self.rows_already_loaded = 0
        self.delegated_digests: dict[str, str] = {}
        self.staged_delegates: list[_PendingDelegate] = []
        self.visited: set[str] = set()
        self.relocated_from: dict[str, str] = {}
        self.stop_sealing = False
        self.saw_dry_run = False
        self.dropped = False  # a manifest was dropped: its files are sealed again
        self.unread = False  # a pending file could not be read: see _cannot_read
        self.stepped = False  # and this call made the back-off of such files longer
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
        if held and self.wake_at is None:
            self._wait(self.monotonic() + HELD_RETRY_WAIT_S, waiting=False)
        return BatchPass(
            (),
            held,
            self.wake_at,
            False,
            self.did_work,
            rows_already_loaded=self.rows_already_loaded,
        )

    def _note_restored(self, path: Path) -> None:
        """Make a restored pending file visible to this call."""
        if path.name not in {p.name for p in self.pending}:
            self.pending.append(path)
            self.pending.sort(key=lambda p: p.name)
        self.gone.discard(path.name)

    def _note_restore_spill(self, cand: str, name: str) -> None:
        """Reconcile ``self.pending``/``self.gone`` when ``_give_back`` spills to a fresh name."""
        if os.path.lexists(self.dest / cand):
            self._note_restored(self.dest / cand)
        else:
            self.gone.add(cand)
        if cand != name and os.path.lexists(self.dest / name):
            self._note_restored(self.dest / name)
        self.did_work = True

    def _recover_claims(self) -> None:
        """Restore any leftover ``.load_claim-*`` files from an earlier crash back to pending."""
        names = [name for name in sorted(os.listdir(self.dest)) if name.startswith(CLAIM_PREFIX)]
        if not names:
            return
        euid = _spool._euid()
        for name in names:
            claim_path = self.dest / name
            try:
                st = os.lstat(claim_path)
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise _spool.SpoolSecurityError(f"Refusing non-regular claim file: {claim_path}")
            if euid is not None and st.st_uid != euid:
                raise _spool.SpoolSecurityError(f"Claim file {claim_path} owned by another uid")
            target, cleanup_tag = _parse_claim_name(name)
            restored = _give_back(claim_path, target, cleanup_tag=cleanup_tag)
            self._note_restored(restored)
            self.did_work = True

    def _drain(self) -> BatchPass:
        if os.path.lexists(self.dest):
            # Before anything in it is read, written or removed: a directory that
            # is a symbolic link, of another user or writable for everyone raises
            # here, and run() holds every file. One that is not there is not made.
            _spool.ensure_secure_dir(self.dest, root_boundary=self.dest)
            self._recover_claims()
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
                self._index(
                    record["batches"],
                    record.get("metadata_only_prefixes"),
                    record.get("streamed_after"),
                )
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
            adv = self._advance(manifest)
            if self.staged_delegates:
                if not self.dropped:
                    for dep in self.staged_delegates:
                        self._delegate(dep.path, dep.row_ids)
                self.staged_delegates.clear()
            if adv == "wait":
                break
            manifest = None
            self._forget()
            if self.delegated:
                self._refresh_delegated_row_texts()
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
            leaving = self._order_replays(
                [p for p in self.pending if p.name not in held and p.name not in self.gone],
                downgrade_only=True,
            )
        else:
            leaving = self._order_replays(
                [
                    self.delegated[name]
                    for name in sorted(self.delegated)
                    if name not in held and name not in self.gone
                ],
                downgrade_only=True,
            )
        # A batch may have ended, or be on its way, since a file was set apart
        # for insertAll: it is compared with the record, and the batch, as they are now.
        delegate, waits = self._for_insert_all(manifest, held, leaving)
        if self.saw_dry_run or self._dry_run_pending:
            self.delegated_digests.clear()
        if (self.enabled or handed_over) and delegate:
            delegate, waits = self._shed_delegated_duplicates(
                delegate, held, waits, everything=everything
            )
        if manifest is None and not self.enabled:
            # Nothing here is this module's to try again: the back-off of an
            # earlier failure is over.
            self._ungate()
        if not self.unread:
            # Clear the unread-file back-off only when no live pending file was
            # left unvisited by this call (not when nothing was due, gated by
            # another back-off, only polling an in-flight batch, or cut short
            # before reading every candidate).
            live = [p.name for p in self.pending if p.name not in self.gone]
            remaining = [name for name in live if name not in held]
            if not live or (
                (
                    not self.ended
                    and not self.privacy_prefixes
                    and manifest is None
                    and not self.enabled
                )
                or (bool(self.visited) and all(name in self.visited for name in remaining))
            ):
                _MEMORY_BACKOFF.pop(self.key + _UNREAD_KEY, None)
        held = held | waits
        sent = {path.name for path in delegate}
        unhandled = any(
            path.name not in self.gone and path.name not in sent for path in self.pending
        )
        unheld_left = any(
            path.name not in self.gone and path.name not in sent and path.name not in held
            for path in self.pending
        )
        if everything:
            left = bool(waits) or unhandled
        else:
            left = unhandled
            if unheld_left and (
                self.dropped
                or (manifest is None and not self.stop_sealing and self.wake_at is None)
            ):
                delegate_wait = (
                    self._delegate_backoff_wait(delegate)
                    if delegate and not self.dropped and not self.ignore_backoff
                    else None
                )
                if delegate_wait is not None:
                    self._wait(self.monotonic() + delegate_wait, waiting=False)
                else:
                    # Remaining loadable files (dropped, deferred behind a ready delegated
                    # file, or split during screening) are pending: the next call seals them now.
                    self._wait(self.monotonic(), waiting=True)
        if manifest is None and not left:
            self._clear_marker()
        if (held or self.waiting) and self.wake_at is None:
            self._wait(self.monotonic() + HELD_RETRY_WAIT_S, waiting=self.waiting)
        self.stats["load_job"] = None if manifest is None else {
            "job_id": manifest["job_id"],
            "state": manifest["state"],
            "attempt": manifest["attempt"],
            "rows": manifest["row_count"],
            "bytes": manifest["payload_bytes"],
            "retry_age_s": manifest["retry_age_s"],
        }
        digests = (
            types.MappingProxyType(dict(self.delegated_digests))
            if self.delegated_digests and not self.saw_dry_run and not self._dry_run_pending
            else _EMPTY_MAPPING
        )
        return BatchPass(
            delegate,
            held,
            self.wake_at,
            self.waiting,
            self.did_work,
            rows_already_loaded=self.rows_already_loaded,
            delegated_digests=digests,
        )

    def screen_for_streaming(
        self, path: Path, *, raw: bytes | None, expected_digest: str | None
    ) -> StreamingSnapshot:
        """Verify or rescreen one delegated file's exact snapshot for ``insertAll``.

        The ``metadata_only`` rows of an outbox file go into the record before
        they are sent, so that no full row of the same batch is sent after
        them. The record is saved only while the file still holds the bytes
        that were screened: a decision about bytes that are gone would take
        the content out of the file that replaced them.
        """

        def _unkept_snapshot(target: Path) -> StreamingSnapshot:
            if not self._last_changed_paths and target.name in self.gone:
                return StreamingSnapshot(
                    "skip",
                    did_work=self.did_work,
                    rows_already_loaded=self.rows_already_loaded,
                )
            held_path = self._last_changed_paths[0] if self._last_changed_paths else target
            return StreamingSnapshot(
                "hold",
                wake_at=self.wake_at if self.wake_at is not None else self.monotonic(),
                did_work=self.did_work,
                rows_already_loaded=self.rows_already_loaded,
                path=held_path,
            )

        try:
            if os.path.lexists(self.dest):
                _spool.ensure_secure_dir(self.dest, root_boundary=self.dest)
            recovered_claims = False
            if raw is None:
                try:
                    raw = _spool._open_regular_nofollow_read(path)
                except OSError as exc:
                    if _read_failure(exc) == "gone":
                        if os.path.lexists(self.dest):
                            self._recover_claims()
                            recovered_claims = True
                            try:
                                raw = _spool._open_regular_nofollow_read(path)
                            except OSError as exc2:
                                if _read_failure(exc2) == "gone":
                                    return StreamingSnapshot("skip", did_work=self.did_work)
                                self._note(f"load_job_read_error: {exc2}")
                                return StreamingSnapshot(
                                    "hold",
                                    wake_at=self.monotonic() + HELD_RETRY_WAIT_S,
                                    did_work=self.did_work,
                                )
                        else:
                            return StreamingSnapshot("skip")
                    else:
                        self._note(f"load_job_read_error: {exc}")
                        return StreamingSnapshot("hold", wake_at=self.monotonic() + HELD_RETRY_WAIT_S)
            actual_digest = hashlib.sha256(raw).hexdigest()
            if expected_digest is not None and actual_digest == expected_digest:
                env = _parse_object(raw)
                pending_prefix = _outbox_batch_prefix(path.name)
                fast_ok = True
                if (
                    env is not None
                    and not env.get("dry_run")
                    and isinstance(env.get("rows"), list)
                    and any(_row_privacy_mode(r) != "metadata_only" for r in env["rows"])
                    and os.path.lexists(self.dest / COMPLETED_FILENAME)
                ):
                    fast_ok = self._fast_path_privacy_safe(env, pending_prefix)
                if fast_ok:
                    if (
                        env is not None
                        and isinstance(env.get("rows"), list)
                        and _needs_filename_origin(env, path.name)
                    ):
                        env = _with_filename_origin(env, path.name, env["rows"])
                    return StreamingSnapshot(
                        "send", raw=raw, envelope=env, did_work=self.did_work, path=path
                    )
            if not recovered_claims and os.path.lexists(self.dest):
                self._recover_claims()
                self.replays = None
                self.resent = None
            manifest = self._read_manifest()
            if manifest is _LEFT_ALONE:
                return StreamingSnapshot(
                    "hold",
                    wake_at=(
                        self.wake_at
                        if self.wake_at is not None
                        else self.monotonic() + HELD_RETRY_WAIT_S
                    ),
                    did_work=self.did_work,
                )
            record = self._read_state(
                COMPLETED_FILENAME, "completed", COMPLETED_VERSION, _completed_problem
            )
            if record is _LEFT_ALONE:
                return StreamingSnapshot(
                    "hold",
                    wake_at=(
                        self.wake_at
                        if self.wake_at is not None
                        else self.monotonic() + HELD_RETRY_WAIT_S
                    ),
                    did_work=self.did_work,
                )
            if record is not None:
                self._index(
                    record["batches"],
                    record.get("metadata_only_prefixes"),
                    record.get("streamed_after"),
                )
            in_flight: set[str] = set()
            if manifest is not None and manifest["state"] != "delegated":
                for entry in manifest["files"]:
                    in_flight.update(_split_ids(entry["row_ids"]))
            if not self.ended and not self.privacy_prefixes and not in_flight:
                env = _parse_object(raw)
                new_prefixes: list[tuple[str, str, str | None, bool]] = []
                mixed = False
                if (
                    env is not None
                    and isinstance(env.get("rows"), list)
                    and env["rows"]
                    and not env.get("dry_run")
                    and _safe_name(path.name)
                    and _outbox_batch_prefix(path.name) is not None
                ):
                    self.saw_dry_run = False
                    self._dry_run_pending = False
                    destination = self._destination(env)
                    if destination is not None:
                        rows = env["rows"]
                        new_prefixes = self._new_metadata_only_prefixes(
                            path, env, rows, _row_ids(destination, rows, _lines(rows))
                        )
                        mixed = any(_row_privacy_mode(r) != "metadata_only" for r in rows)
                if new_prefixes and mixed:
                    self._set_unsaved_prefixes(new_prefixes)
                else:
                    if new_prefixes:
                        if not self._still_holds(path, raw):
                            self._changed()
                            return _unkept_snapshot(path)
                        self._record_metadata_only_prefixes(new_prefixes)
                    if (
                        env is not None
                        and isinstance(env.get("rows"), list)
                        and _needs_filename_origin(env, path.name)
                    ):
                        env = _with_filename_origin(env, path.name, env["rows"])
                    return StreamingSnapshot(
                        "send", raw=raw, envelope=env, did_work=self.did_work, path=path
                    )
            envelope = _parse_object(raw)
            rows = envelope.get("rows") if envelope is not None else None
            if (
                not _safe_name(path.name)
                or envelope is None
                or not isinstance(rows, list)
                or not rows
                or envelope.get("dry_run")
            ):
                return StreamingSnapshot(
                    "send", raw=raw, envelope=envelope, did_work=self.did_work, path=path
                )
            self.saw_dry_run = False
            self._dry_run_pending = False
            destination = self._destination(envelope)
            if destination is None:
                return StreamingSnapshot(
                    "send", raw=raw, envelope=envelope, did_work=self.did_work, path=path
                )
            co_pending: set[str] = set(in_flight)
            if (
                self.ended or self.privacy_prefixes or self._unsaved_prefixes
            ) and os.path.lexists(self.dest):
                co_pending.update(self._earlier_pending_row_ids(path, destination))
            before_privacy = self.privacy_prefixes
            kept = self._screen(path, raw, envelope, destination, taken=co_pending or None)
            if kept is None:
                return _unkept_snapshot(path)
            actual_path, kept_rows, kept_lines, kept_ids = kept
            screened_env = self._last_screened_env
            if any(row_id in in_flight for row_id in kept_ids):
                return StreamingSnapshot(
                    "hold",
                    wake_at=self.monotonic() + HELD_RETRY_WAIT_S,
                    did_work=self.did_work,
                    rows_already_loaded=self.rows_already_loaded,
                    path=actual_path,
                )
            on_disk = _envelope_bytes(screened_env) if screened_env is not None else raw
            new_prefixes = self._new_metadata_only_prefixes(path, envelope, kept_rows, kept_ids)
            self._set_unsaved_prefixes(new_prefixes)
            known_prefixes = self._known_privacy_prefixes()
            actual_prefix = _outbox_batch_prefix(actual_path.name)
            if (
                (new_prefixes or self.privacy_prefixes is not before_privacy)
                and actual_prefix is not None
                and any(
                    rid
                    and actual_prefix in known_prefixes.get(rid, ())
                    and _row_privacy_mode(r) != "metadata_only"
                    for r, rid in zip(kept_rows, kept_ids)
                )
            ):
                rescreen_env = screened_env if screened_env is not None else envelope
                kept = self._screen(
                    actual_path, on_disk, rescreen_env, destination, taken=co_pending or None
                )
                if kept is None:
                    return _unkept_snapshot(actual_path)
                actual_path, kept_rows, kept_lines, kept_ids = kept
                screened_env = self._last_screened_env
                if screened_env is not None:
                    on_disk = _envelope_bytes(screened_env)
            if new_prefixes:
                if not self._still_holds(actual_path, on_disk):
                    self._changed()
                    return _unkept_snapshot(actual_path)
                self._record_metadata_only_prefixes(new_prefixes)
            if screened_env is not None:
                return StreamingSnapshot(
                    "send",
                    raw=_envelope_bytes(screened_env),
                    envelope=screened_env,
                    did_work=self.did_work,
                    rows_already_loaded=self.rows_already_loaded,
                    path=actual_path,
                )
            if kept_rows != rows or _needs_filename_origin(envelope, path.name):
                updated_env = _with_filename_origin(envelope, path.name, kept_rows)
                return StreamingSnapshot(
                    "send",
                    raw=_envelope_bytes(updated_env),
                    envelope=updated_env,
                    did_work=self.did_work,
                    rows_already_loaded=self.rows_already_loaded,
                    path=actual_path,
                )
            return StreamingSnapshot(
                "send",
                raw=raw,
                envelope=envelope,
                did_work=self.did_work,
                rows_already_loaded=self.rows_already_loaded,
                path=actual_path,
            )
        except OSError as exc:
            self._note(f"load_job_io_error: {exc}")
            return StreamingSnapshot(
                "hold",
                wake_at=self.monotonic() + HELD_RETRY_WAIT_S,
                did_work=self.did_work,
                rows_already_loaded=self.rows_already_loaded,
            )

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

    def _cannot_read(self, message: str) -> None:
        """A pending file cannot be read now, for a reason that may pass: when to look again.

        Such files have a back-off of their own, apart from the one of the
        other local failures (see ``_set_gate``): that one stops a call
        before it seals a batch, and a file that cannot be read must not
        keep the files that can be read waiting. It grows by one step in a
        call, however many files cannot be read, and only in a call made at
        or after the time the last step set (or with ``ignore_backoff``): an
        earlier call reports the file and the time to call again, and
        changes nothing. A file counts in ``files_retried`` in a call that
        takes a step. The back-off is over after a call that finds no file
        unreadable (see ``_finish``).
        """
        key = self.key + _UNREAD_KEY
        if not self.unread:
            self.unread = True
            failures, retry_at = _MEMORY_BACKOFF.get(key, (0, 0.0))
            self.stepped = self.ignore_backoff or self.monotonic() >= retry_at
            if self.stepped:
                failures += 1
                retry_at = self.monotonic() + _backoff_s(failures)
                _MEMORY_BACKOFF[key] = (failures, retry_at)
            self._wait(retry_at, waiting=False)
        if self.stepped:
            self._count("files_retried", 1)
        self._note(message)

    def _forget(self) -> None:
        """Read the pending files again when they are needed next: they may have changed.

        A batch was sent or ended since they were read: the hook, or someone
        who runs a replay, can have written files in that time.
        """
        self.afloat = None
        self.replays = None
        self.resent = None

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

    def _fast_path_privacy_safe(
        self, env: Mapping[str, Any], pending_prefix: str | None
    ) -> bool:
        """Whether an envelope with full rows can safely take the streaming fast path.

        An entry of an older version does not say which of its rows were
        ``metadata_only``. Without ``row_digests`` it covers its rows in any
        file; with them, in any outbox file, since the record may know its
        outbox batch from another entry (see ``_listed_rows``).
        """
        try:
            comp_raw = _spool._open_regular_nofollow_read(self.dest / COMPLETED_FILENAME)
        except FileNotFoundError:
            return True
        except OSError:
            return False
        record = _parse_object(comp_raw)
        if record is None or _completed_problem(record):
            return False
        destination = self._destination(dict(env))
        if destination is None:
            return True
        rows = env["rows"]
        non_meta_ids = {
            rid
            for r, rid in zip(rows, _row_ids(destination, rows, _lines(rows)))
            if rid and _row_privacy_mode(r) != "metadata_only"
        }
        if pending_prefix is not None:
            privacy_prefixes = record.get("metadata_only_prefixes") or {}
            if any(pending_prefix in privacy_prefixes.get(rid, ()) for rid in non_meta_ids):
                return False
        for batch in record["batches"]:
            is_uncertain = batch["outcome"] == "uncertain"
            if batch["outcome"] != "loaded" and not is_uncertain:
                continue
            for entry in batch["files"]:
                if (
                    ("metadata_only_ids" in entry and non_meta_ids & set(_split_ids(entry["metadata_only_ids"])))
                    or ("uncertain_privacy_ids" in entry and non_meta_ids & set(_split_ids(entry["uncertain_privacy_ids"])))
                    or (
                        (
                            is_uncertain
                            or "row_digests" not in entry
                            or (pending_prefix is not None and "metadata_only_ids" not in entry)
                        )
                        and non_meta_ids & set(_split_ids(entry["row_ids"]))
                    )
                ):
                    return False
        return True

    def _index(
        self,
        batches: list[dict[str, Any]],
        privacy_prefixes: Mapping[str, Any] | None = None,
        streamed_after: Mapping[str, Any] | None = None,
    ) -> None:
        self.ended = batches
        if privacy_prefixes is not None:
            copied: dict[str, dict[str, dict[str, Any]]] = {}
            for row_id, by_prefix in privacy_prefixes.items():
                if not isinstance(by_prefix, Mapping):
                    continue
                inner: dict[str, dict[str, Any]] = {}
                for prefix, entry in by_prefix.items():
                    if not isinstance(entry, Mapping):
                        continue
                    rec: dict[str, Any] = {"at": float(entry["at"])}
                    consumed = entry.get("consumed_structs")
                    if isinstance(consumed, list) and consumed:
                        rec["consumed_structs"] = sorted(set(consumed))
                    inner[prefix] = rec
                if inner:
                    copied[row_id] = inner
            self.privacy_prefixes = copied
        elif not hasattr(self, "privacy_prefixes"):
            self.privacy_prefixes = {}
        if streamed_after is not None:
            self.streamed_after = _prune_streamed_after(streamed_after)
        elif not hasattr(self, "streamed_after"):
            self.streamed_after = {}
        self.ended_files = {}
        self.ended_jobs = {}
        self.ended_rows = None
        for batch in batches:
            self.ended_jobs[batch["job_id"]] = batch["outcome"]
            is_loaded = batch["outcome"] == "loaded"
            for entry in batch["files"]:
                if "copied" not in entry:  # a file with this key had no copy of all its rows
                    digests = self.ended_files.setdefault(entry["name"], {})
                    by_ids = digests.setdefault(entry["rows_sha256"], {})
                    by_ids[entry["row_ids"]] = by_ids.get(entry["row_ids"], False) or is_loaded

    def _listed_rows(self) -> _ListedRows:
        """Index rows from the completed record: loaded (digests/prefixes), aside, and late.

        Legacy v2 entries without ``row_digests`` fall back to id-only matching
        (``loaded_any``). Entries with ``row_digests`` record per-row NDJSON
        digests and outbox batch prefixes so changed-content re-imports from
        other origins load while same-digest repeats and same-outbox-batch
        ``metadata_only`` recoveries are skipped.

        For ``dead_letter`` and ``uncertain`` batches, ``aside`` has each file
        that lists a row id, until the content it lists is loaded: a batch
        with another version of the row says nothing about this one. An
        uncertain entry without digests is ended by no loaded content, since
        it does not say which one it had.
        """
        if self.ended_rows is None:
            loaded_any: set[str] = set()
            loaded_digests: dict[str, set[str]] = {}
            loaded_prefixes: dict[str, set[str]] = {}
            loaded_legacy_prefixes: dict[str, set[str]] = {}
            loaded_meta_prefixes: dict[str, set[str]] = {}
            loaded_non_meta_prefixes: dict[str, set[str]] = {}
            loaded_meta_struct_digests: dict[str, set[str]] = {}
            loaded_meta_without_struct: set[str] = set()
            loaded_non_meta_struct_digests: dict[str, set[str]] = {}
            loaded_non_meta_without_struct: set[str] = set()
            loaded_metadata_only: set[str] = set()
            loaded_metadata_only_pos: dict[str, tuple[float, int]] = {}
            loaded_metadata_only_from_replay: set[str] = set()
            loaded_non_metadata_only_pos: dict[str, tuple[float, int]] = {}
            loaded_meta_exec_pos: dict[str, tuple[float, int]] = {}
            loaded_non_meta_exec_pos: dict[str, tuple[float, int]] = {}
            loaded_uncertain_privacy_prefixes: dict[str, set[str]] = {}
            loaded_uncertain_privacy_struct_digests: dict[str, set[str]] = {}
            loaded_uncertain_privacy_without_struct: set[str] = set()
            loaded_uncertain_privacy_exec_pos: dict[str, tuple[float, int]] = {}
            loaded_latest_seq: dict[str, int] = {}
            loaded_latest_digests: dict[str, set[str]] = {}
            loaded_latest_pos: dict[str, tuple[float, int]] = {}
            loaded_prefix_digests: dict[tuple[str, str], set[str]] = {}
            loaded_any_max_seq: dict[str, int] = {}
            loaded_any_exec_pos: dict[str, tuple[float, int]] = {}
            loaded_digest_max_seq: dict[tuple[str, str], int] = {}
            loaded_digest_exec_pos: dict[tuple[str, str], tuple[float, int]] = {}
            loaded_prefix_digest_max_seq: dict[tuple[str, str, str], int] = {}
            ended_job_seq: dict[str, int] = {}
            raw_dest = getattr(self, "dest", None)
            unc_dir = uncertain_dir(raw_dest) if raw_dest is not None else None
            unc_dir_ok: bool | None = False if unc_dir is None else None
            uncertain_copy_enqueued_at: dict[tuple[str, str, str], float] = {}
            loaded_meta_latest_seq: dict[str, int] = {}
            loaded_non_meta_latest_seq: dict[str, int] = {}
            loaded_unc_latest_seq: dict[str, int] = {}
            loaded_legacy_prefix_max_seq: dict[tuple[str, str], int] = {}
            loaded_meta_prefix_struct_digests: dict[tuple[str, str], set[str]] = {}
            loaded_meta_all_struct_digests: dict[str, set[str]] = {}
            loaded_meta_prefix_without_struct: set[tuple[str, str]] = set()
            loaded_non_meta_prefix_struct_digests: dict[tuple[str, str], set[str]] = {}
            loaded_non_meta_all_struct_digests: dict[str, set[str]] = {}
            loaded_non_meta_prefix_without_struct: set[tuple[str, str]] = set()
            loaded_meta_struct_exec_pos: dict[str, dict[str, tuple[float, int]]] = {}
            loaded_non_meta_struct_exec_pos: dict[str, dict[str, tuple[float, int]]] = {}
            loaded_uncertain_privacy_prefix_struct_digests: dict[tuple[str, str], set[str]] = {}
            loaded_uncertain_privacy_prefix_without_struct: set[tuple[str, str]] = set()
            loaded_uncertain_privacy_struct_exec_pos: dict[str, dict[str, tuple[float, int]]] = {}
            aside_origin_seq: dict[tuple[str, str, float], int] = {}
            aside_legacy_origin_seq: dict[tuple[str, float], int] = {}
            ended_uncertain_pos: dict[str, dict[str, tuple[float, int, bool, int]]] = {}
            ended_copy_origins: dict[str, tuple[float, int]] = {}
            ended_copy_upper_seq: dict[str, int] = {}
            loaded_file_hashes: set[tuple[str, str]] = set()
            seen_digest_prefixes: dict[tuple[str, str], set[str]] = {}
            seen_legacy_file_prefixes: dict[tuple[str, str], set[str]] = {}
            aside: dict[str, list[_Aside]] = {}

            def _lookup_aside_seq(
                row_id: str, digest: str | None, at_keys: tuple[float, ...]
            ) -> int:
                found_seqs: list[int] = []
                for at_key in at_keys:
                    seq_val = (
                        aside_origin_seq.get((row_id, digest, at_key))
                        if digest is not None
                        else aside_legacy_origin_seq.get((row_id, at_key))
                    )
                    if seq_val is not None and seq_val >= 0:
                        found_seqs.append(seq_val)
                return min(found_seqs) if found_seqs else -1

            def _record_aside_seq(
                row_id: str, digest: str | None, at_keys: tuple[float, ...], seq_val: int
            ) -> None:
                if seq_val < 0:
                    return
                for at_key in at_keys:
                    if digest is not None:
                        key = (row_id, digest, at_key)
                        prev_s = aside_origin_seq.get(key)
                        if prev_s is None or seq_val < prev_s:
                            aside_origin_seq[key] = seq_val
                    else:
                        lkey = (row_id, at_key)
                        prev_s = aside_legacy_origin_seq.get(lkey)
                        if prev_s is None or seq_val < prev_s:
                            aside_legacy_origin_seq[lkey] = seq_val

            for batch_seq, batch in enumerate(self.ended):  # oldest first
                ended_job_seq[batch["job_id"]] = batch_seq
                completed_at = float(batch["completed_at"])
                for entry in batch["files"]:
                    ids = _split_ids(entry["row_ids"])
                    entry_digests = (
                        _split_digests(entry["row_digests"]) if "row_digests" in entry else None
                    )
                    entry_meta_digests = (
                        _split_meta_digests(entry["row_meta_digests"])
                        if "row_meta_digests" in entry
                        else None
                    )
                    entry_prefix = _outbox_batch_prefix(entry["name"])
                    file_key = (entry["rows_sha256"], entry["row_ids"])
                    entry_origin = entry.get("origin_at")
                    has_entry_origin = _is_finite(entry_origin)
                    has_origin = batch["outcome"] == "loaded" and has_entry_origin
                    entry_origin_f = float(entry_origin) if has_entry_origin else completed_at
                    effective_at = (
                        min(completed_at, entry_origin_f)
                        if has_entry_origin
                        else completed_at
                    )
                    origin_at_keys = (
                        (entry_origin_f, effective_at)
                        if has_entry_origin and entry_origin_f != effective_at
                        else (effective_at,)
                    )
                    if entry_prefix is not None:
                        if entry_digests is None:
                            if batch["outcome"] != "uncertain":
                                seen_legacy_file_prefixes.setdefault(file_key, set()).add(
                                    entry_prefix
                                )
                        else:
                            for row_id, digest in zip(ids, entry_digests):
                                seen_digest_prefixes.setdefault((row_id, digest), set()).add(
                                    entry_prefix
                                )
                    if batch["outcome"] == "loaded":
                        loaded_file_hashes.add(file_key)
                        legacy_prefixes = seen_legacy_file_prefixes.get(file_key)
                        exec_pos = (completed_at, batch_seq) if _is_finite(completed_at) else None
                        has_privacy = "metadata_only_ids" in entry
                        entry_meta_ids = (
                            set(_split_ids(entry["metadata_only_ids"]))
                            if has_privacy
                            else set()
                        )
                        entry_uncertain_privacy_ids = (
                            set(_split_ids(entry["uncertain_privacy_ids"]))
                            if "uncertain_privacy_ids" in entry
                            else set()
                        )
                        if entry_meta_ids:
                            loaded_metadata_only.update(entry_meta_ids)
                            if entry_digests is None:
                                if entry_meta_digests is None:
                                    loaded_meta_without_struct.update(entry_meta_ids)
                                for mid in entry_meta_ids:
                                    eff_mid_seq = (
                                        _lookup_aside_seq(mid, None, origin_at_keys)
                                        if has_origin
                                        else batch_seq
                                    )
                                    pos = (effective_at, eff_mid_seq)
                                    prev_pos = loaded_metadata_only_pos.get(mid)
                                    if prev_pos is None or _pos_gt_prefer_seq(pos, prev_pos):
                                        loaded_metadata_only_pos[mid] = pos
                                        if has_origin:
                                            loaded_metadata_only_from_replay.add(mid)
                                        else:
                                            loaded_metadata_only_from_replay.discard(mid)
                                    if exec_pos is not None:
                                        prev_exec = loaded_meta_exec_pos.get(mid)
                                        if prev_exec is None or _exec_pos_gt(exec_pos, prev_exec):
                                            loaded_meta_exec_pos[mid] = exec_pos
                        for idx, row_id in enumerate(ids):
                            if entry_digests is None:
                                loaded_any.add(row_id)
                                loaded_any_max_seq[row_id] = max(
                                    loaded_any_max_seq.get(row_id, -1), batch_seq
                                )
                                if exec_pos is not None:
                                    prev_aexec = loaded_any_exec_pos.get(row_id)
                                    if prev_aexec is None or _exec_pos_gt(exec_pos, prev_aexec):
                                        loaded_any_exec_pos[row_id] = exec_pos
                            else:
                                digest = entry_digests[idx]
                                loaded_digests.setdefault(row_id, set()).add(digest)
                                loaded_digest_max_seq[(row_id, digest)] = max(
                                    loaded_digest_max_seq.get((row_id, digest), -1), batch_seq
                                )
                                if exec_pos is not None:
                                    prev_dexec = loaded_digest_exec_pos.get((row_id, digest))
                                    if prev_dexec is None or _exec_pos_gt(exec_pos, prev_dexec):
                                        loaded_digest_exec_pos[(row_id, digest)] = exec_pos
                                effective_seq = (
                                    _lookup_aside_seq(row_id, digest, origin_at_keys)
                                    if has_origin
                                    else batch_seq
                                )
                                pos = (effective_at, effective_seq)
                                prev_lseq = loaded_latest_seq.get(row_id, -1)
                                if batch_seq > prev_lseq:
                                    loaded_latest_seq[row_id] = batch_seq
                                    loaded_latest_digests[row_id] = {digest}
                                    loaded_latest_pos[row_id] = pos
                                elif batch_seq == prev_lseq:
                                    loaded_latest_digests.setdefault(row_id, set()).add(digest)
                                    prev_lpos = loaded_latest_pos.get(row_id)
                                    if prev_lpos is None or _pos_gt_prefer_seq(pos, prev_lpos):
                                        loaded_latest_pos[row_id] = pos
                                entry_row_prefixes: set[str] = set()
                                if entry_prefix is not None:
                                    entry_row_prefixes.add(entry_prefix)
                                prior = seen_digest_prefixes.get((row_id, digest))
                                if prior:
                                    entry_row_prefixes.update(prior)
                                if legacy_prefixes:
                                    entry_row_prefixes.update(legacy_prefixes)
                                row_prefixes = loaded_prefixes.setdefault(row_id, set())
                                if entry_row_prefixes:
                                    row_prefixes.update(entry_row_prefixes)
                                    for pfx in entry_row_prefixes:
                                        loaded_prefix_digests.setdefault((row_id, pfx), set()).add(
                                            digest
                                        )
                                    seq_prefixes = (
                                        (entry_prefix,)
                                        if entry_prefix is not None
                                        else entry_row_prefixes
                                    )
                                    for pfx in seq_prefixes:
                                        loaded_prefix_digest_max_seq[(row_id, pfx, digest)] = max(
                                            loaded_prefix_digest_max_seq.get(
                                                (row_id, pfx, digest), -1
                                            ),
                                            batch_seq,
                                        )
                                if row_id in entry_meta_ids:
                                    prev_pos = loaded_metadata_only_pos.get(row_id)
                                    if prev_pos is None or _pos_gt_prefer_seq(pos, prev_pos):
                                        loaded_metadata_only_pos[row_id] = pos
                                        if has_origin:
                                            loaded_metadata_only_from_replay.add(row_id)
                                        else:
                                            loaded_metadata_only_from_replay.discard(row_id)
                                    if exec_pos is not None:
                                        prev_exec = loaded_meta_exec_pos.get(row_id)
                                        if prev_exec is None or _exec_pos_gt(exec_pos, prev_exec):
                                            loaded_meta_exec_pos[row_id] = exec_pos
                                    prev_mseq = loaded_meta_latest_seq.get(row_id, -1)
                                    if batch_seq > prev_mseq:
                                        loaded_meta_latest_seq[row_id] = batch_seq
                                        if entry_meta_digests is not None:
                                            loaded_meta_struct_digests[row_id] = {
                                                entry_meta_digests[idx]
                                            }
                                        else:
                                            loaded_meta_struct_digests.pop(row_id, None)
                                            loaded_meta_without_struct.add(row_id)
                                    elif batch_seq == prev_mseq:
                                        if entry_meta_digests is not None:
                                            loaded_meta_struct_digests.setdefault(
                                                row_id, set()
                                            ).add(entry_meta_digests[idx])
                                        else:
                                            loaded_meta_without_struct.add(row_id)
                                    if entry_meta_digests is not None:
                                        m_dig = entry_meta_digests[idx]
                                        loaded_meta_all_struct_digests.setdefault(
                                            row_id, set()
                                        ).add(m_dig)
                                        if exec_pos is not None:
                                            by_dig = loaded_meta_struct_exec_pos.setdefault(
                                                row_id, {}
                                            )
                                            prev_d = by_dig.get(m_dig)
                                            if prev_d is None or _exec_pos_gt(exec_pos, prev_d):
                                                by_dig[m_dig] = exec_pos
                                        for pfx in entry_row_prefixes:
                                            loaded_meta_prefix_struct_digests.setdefault(
                                                (row_id, pfx), set()
                                            ).add(m_dig)
                                    else:
                                        for pfx in entry_row_prefixes:
                                            loaded_meta_prefix_without_struct.add((row_id, pfx))
                                    meta_prefixes = loaded_meta_prefixes.setdefault(row_id, set())
                                    if entry_row_prefixes:
                                        meta_prefixes.update(entry_row_prefixes)
                                elif row_id in entry_uncertain_privacy_ids:
                                    if exec_pos is not None:
                                        prev_exec = loaded_uncertain_privacy_exec_pos.get(row_id)
                                        if prev_exec is None or _exec_pos_gt(exec_pos, prev_exec):
                                            loaded_uncertain_privacy_exec_pos[row_id] = exec_pos
                                    prev_useq = loaded_unc_latest_seq.get(row_id, -1)
                                    if batch_seq > prev_useq:
                                        loaded_unc_latest_seq[row_id] = batch_seq
                                        if entry_meta_digests is not None:
                                            loaded_uncertain_privacy_struct_digests[row_id] = {
                                                entry_meta_digests[idx]
                                            }
                                        else:
                                            loaded_uncertain_privacy_struct_digests.pop(
                                                row_id, None
                                            )
                                            loaded_uncertain_privacy_without_struct.add(row_id)
                                    elif batch_seq == prev_useq:
                                        if entry_meta_digests is not None:
                                            loaded_uncertain_privacy_struct_digests.setdefault(
                                                row_id, set()
                                            ).add(entry_meta_digests[idx])
                                        else:
                                            loaded_uncertain_privacy_without_struct.add(row_id)
                                    if entry_meta_digests is not None:
                                        m_dig = entry_meta_digests[idx]
                                        if exec_pos is not None:
                                            by_dig = (
                                                loaded_uncertain_privacy_struct_exec_pos.setdefault(
                                                    row_id, {}
                                                )
                                            )
                                            prev_d = by_dig.get(m_dig)
                                            if prev_d is None or _exec_pos_gt(exec_pos, prev_d):
                                                by_dig[m_dig] = exec_pos
                                        for pfx in entry_row_prefixes:
                                            loaded_uncertain_privacy_prefix_struct_digests.setdefault(
                                                (row_id, pfx), set()
                                            ).add(m_dig)
                                    else:
                                        for pfx in entry_row_prefixes:
                                            loaded_uncertain_privacy_prefix_without_struct.add(
                                                (row_id, pfx)
                                            )
                                    unc_prefixes = loaded_uncertain_privacy_prefixes.setdefault(
                                        row_id, set()
                                    )
                                    if entry_row_prefixes:
                                        unc_prefixes.update(entry_row_prefixes)
                                elif has_privacy:
                                    prev_pos = loaded_non_metadata_only_pos.get(row_id)
                                    if prev_pos is None or _pos_gt_prefer_seq(pos, prev_pos):
                                        loaded_non_metadata_only_pos[row_id] = pos
                                    if exec_pos is not None:
                                        prev_exec = loaded_non_meta_exec_pos.get(row_id)
                                        if prev_exec is None or _exec_pos_gt(exec_pos, prev_exec):
                                            loaded_non_meta_exec_pos[row_id] = exec_pos
                                    prev_nseq = loaded_non_meta_latest_seq.get(row_id, -1)
                                    if batch_seq > prev_nseq:
                                        loaded_non_meta_latest_seq[row_id] = batch_seq
                                        if entry_meta_digests is not None:
                                            loaded_non_meta_struct_digests[row_id] = {
                                                entry_meta_digests[idx]
                                            }
                                        else:
                                            loaded_non_meta_struct_digests.pop(row_id, None)
                                            loaded_non_meta_without_struct.add(row_id)
                                    elif batch_seq == prev_nseq:
                                        if entry_meta_digests is not None:
                                            loaded_non_meta_struct_digests.setdefault(
                                                row_id, set()
                                            ).add(entry_meta_digests[idx])
                                        else:
                                            loaded_non_meta_without_struct.add(row_id)
                                    if entry_meta_digests is not None:
                                        m_dig = entry_meta_digests[idx]
                                        loaded_non_meta_all_struct_digests.setdefault(
                                            row_id, set()
                                        ).add(m_dig)
                                        if exec_pos is not None:
                                            by_dig = loaded_non_meta_struct_exec_pos.setdefault(
                                                row_id, {}
                                            )
                                            prev_d = by_dig.get(m_dig)
                                            if prev_d is None or _exec_pos_gt(exec_pos, prev_d):
                                                by_dig[m_dig] = exec_pos
                                        for pfx in entry_row_prefixes:
                                            loaded_non_meta_prefix_struct_digests.setdefault(
                                                (row_id, pfx), set()
                                            ).add(m_dig)
                                    else:
                                        for pfx in entry_row_prefixes:
                                            loaded_non_meta_prefix_without_struct.add(
                                                (row_id, pfx)
                                            )
                                    non_meta_prefixes = loaded_non_meta_prefixes.setdefault(
                                        row_id, set()
                                    )
                                    if entry_row_prefixes:
                                        non_meta_prefixes.update(entry_row_prefixes)
                                else:
                                    legacy_row_prefixes = loaded_legacy_prefixes.setdefault(
                                        row_id, set()
                                    )
                                    if entry_row_prefixes:
                                        legacy_row_prefixes.update(entry_row_prefixes)
                                        for pfx in entry_row_prefixes:
                                            loaded_legacy_prefix_max_seq[(row_id, pfx)] = max(
                                                loaded_legacy_prefix_max_seq.get((row_id, pfx), -1),
                                                batch_seq,
                                            )
                        continue
                    row_origin_seqs: dict[str, int] = {}
                    if entry_digests is not None:
                        for row_id, digest in zip(ids, entry_digests):
                            orig_s = (
                                _lookup_aside_seq(row_id, digest, origin_at_keys)
                                if has_entry_origin
                                else batch_seq
                            )
                            _record_aside_seq(row_id, digest, origin_at_keys, orig_s)
                            prev_rs = row_origin_seqs.get(row_id)
                            if prev_rs is None or (
                                orig_s >= 0 and (prev_rs < 0 or orig_s < prev_rs)
                            ):
                                row_origin_seqs[row_id] = orig_s
                    else:
                        for row_id in ids:
                            orig_s = (
                                _lookup_aside_seq(row_id, None, origin_at_keys)
                                if has_entry_origin
                                else batch_seq
                            )
                            _record_aside_seq(row_id, None, origin_at_keys, orig_s)
                            prev_rs = row_origin_seqs.get(row_id)
                            if prev_rs is None or (
                                orig_s >= 0 and (prev_rs < 0 or orig_s < prev_rs)
                            ):
                                row_origin_seqs[row_id] = orig_s
                    known_entry_seqs = [s for s in row_origin_seqs.values() if s >= 0]
                    min_entry_seq = (
                        min(known_entry_seqs)
                        if known_entry_seqs
                        else (-1 if has_entry_origin else batch_seq)
                    )
                    copy_base = (
                        _uncertain_name(entry, batch["job_id"])
                        if batch["outcome"] == "uncertain"
                        else _dead_letter_name(entry)
                    )
                    if batch["outcome"] == "uncertain" and unc_dir is not None:
                        if unc_dir_ok is None:
                            try:
                                _check_copy_dir(unc_dir)
                                unc_dir_ok = True
                            except OSError:
                                unc_dir_ok = False
                        if unc_dir_ok:
                            try:
                                raw_copy = _read_copy(unc_dir / copy_base)
                            except OSError:
                                raw_copy = None
                            if raw_copy is not None:
                                copy_env = _parse_object(raw_copy)
                                raw_copy_enq = (
                                    copy_env.get("enqueued_at")
                                    if isinstance(copy_env, Mapping)
                                    else None
                                )
                                if _is_finite(raw_copy_enq):
                                    uncertain_copy_enqueued_at[
                                        (batch["job_id"], entry["name"], entry["rows_sha256"])
                                    ] = float(raw_copy_enq)
                    ended_copy_upper_seq.setdefault(copy_base, batch_seq)
                    cand_origin = (effective_at, min_entry_seq)
                    prev_origin = ended_copy_origins.get(copy_base)
                    if prev_origin is None or (
                        not (prev_origin[1] >= 0 and cand_origin[1] < 0)
                        and (
                            (prev_origin[1] < 0 and cand_origin[1] >= 0)
                            or _pos_lt_prefer_seq(cand_origin, prev_origin)
                        )
                    ):
                        ended_copy_origins[copy_base] = cand_origin
                    for row_id, found in _asides(
                        batch,
                        entry,
                        batch_seq=batch_seq,
                        origin_seqs=row_origin_seqs,
                        default_origin_seq=-1 if has_entry_origin else batch_seq,
                    ).items():
                        aside.setdefault(row_id, []).append(found)
                        if batch["outcome"] == "uncertain":
                            by_job = ended_uncertain_pos.setdefault(row_id, {})
                            prev_u = by_job.get(batch["job_id"])
                            if prev_u is None:
                                by_job[batch["job_id"]] = (
                                    effective_at,
                                    found.origin_seq,
                                    found.metadata_only,
                                    batch_seq,
                                )
                            else:
                                cand_u = (effective_at, found.origin_seq)
                                prev_u_pos = (prev_u[0], prev_u[1])
                                best_at, best_seq = (
                                    cand_u
                                    if (
                                        not (prev_u_pos[1] >= 0 and cand_u[1] < 0)
                                        and (
                                            (prev_u_pos[1] < 0 and cand_u[1] >= 0)
                                            or _pos_lt_prefer_seq(cand_u, prev_u_pos)
                                        )
                                    )
                                    else prev_u_pos
                                )
                                by_job[batch["job_id"]] = (
                                    best_at,
                                    best_seq,
                                    prev_u[2] and found.metadata_only,
                                    min(prev_u[3], batch_seq),
                                )

            def _uncertain_loaded_after(
                row_id: str, found: _Aside, *, allow_uncopied_older: bool = False
            ) -> bool:
                if loaded_any_max_seq.get(row_id, -1) > found.batch_seq:
                    return True
                if found.digests and all(
                    loaded_digest_max_seq.get((row_id, d), -1) > found.batch_seq
                    for d in found.digests
                ):
                    return True
                if not allow_uncopied_older:
                    return False
                copied_raw = found.entry.get("copied")
                if copied_raw is None or row_id in _split_ids(copied_raw):
                    return False
                if row_id in loaded_any:
                    return True
                if found.digests is None:
                    return False
                return found.digests <= loaded_latest_digests.get(row_id, set())

            def is_over(row_id: str, found: _Aside) -> bool:
                if found.batch["outcome"] == "uncertain":
                    return _uncertain_loaded_after(row_id, found, allow_uncopied_older=True)
                if row_id in loaded_any:
                    return True
                if found.digests is None:
                    return row_id in loaded_digests
                return found.digests <= loaded_digests.get(row_id, set())

            blocked_prefixes: dict[str, set[str]] = {}
            for row_id, founds in aside.items():
                for found in founds:
                    if found.prefix is None:
                        continue
                    is_blocked = False
                    if found.batch["outcome"] == "uncertain":
                        is_blocked = not _uncertain_loaded_after(row_id, found)
                    elif row_id in loaded_any:
                        continue
                    elif found.digests is None:
                        file_key = (found.entry["rows_sha256"], found.entry["row_ids"])
                        if file_key not in loaded_file_hashes:
                            is_blocked = True
                    elif not (found.digests <= loaded_digests.get(row_id, set())):
                        is_blocked = True
                    if is_blocked:
                        blocked_prefixes.setdefault(row_id, set()).add(found.prefix)
            all_loaded_meta_prefixes: dict[str, set[str]] = {
                row_id: set(prefixes)
                for row_id, prefixes in loaded_meta_prefixes.items()
                if prefixes
            }
            all_loaded_non_meta_prefixes: dict[str, set[str]] = {
                row_id: set(prefixes)
                for row_id, prefixes in loaded_non_meta_prefixes.items()
                if prefixes
            }
            loaded_metadata_only_outbox_ids = set(all_loaded_meta_prefixes)
            for row_id, blocked in blocked_prefixes.items():
                prefixes = loaded_prefixes.get(row_id)
                if prefixes:
                    prefixes.difference_update(blocked)
            loaded_metadata_only_at = {
                row_id: pos[0] for row_id, pos in loaded_metadata_only_pos.items()
            }
            loaded_metadata_only_seq = {
                row_id: pos[1] for row_id, pos in loaded_metadata_only_pos.items()
            }
            loaded_non_metadata_only_at = {
                row_id: pos[0] for row_id, pos in loaded_non_metadata_only_pos.items()
            }
            loaded_non_metadata_only_seq = {
                row_id: pos[1] for row_id, pos in loaded_non_metadata_only_pos.items()
            }
            for row_id, founds in list(aside.items()):
                aside[row_id] = [found for found in founds if not is_over(row_id, found)]
            privacy_prefixes = self._known_privacy_prefixes()
            streamed_after_seq: dict[str, int] = {}
            stale_latest_ids: set[str] = set()
            stale_meta_ids: set[str] = set()
            stale_non_meta_ids: set[str] = set()
            stale_unc_ids: set[str] = set()
            for row_id, sa_entry in (getattr(self, "streamed_after", None) or {}).items():
                # -1: the batch has left the record, or none was listed. A loaded
                # batch that still lists the row is then newer than the streamed
                # revision, and stands; a recorded prefix without one does not.
                after_jid = sa_entry.get("after_job_id", "")
                after_seq = ended_job_seq.get(after_jid, -1) if after_jid else -1
                max_loaded_seq = max(
                    loaded_latest_seq.get(row_id, -1), loaded_any_max_seq.get(row_id, -1)
                )
                if (
                    max_loaded_seq < 0 and row_id not in privacy_prefixes
                ) or after_seq < max_loaded_seq:
                    continue
                if row_id in loaded_latest_seq:
                    loaded_latest_digests[row_id] = set()
                    stale_latest_ids.add(row_id)
                if row_id in loaded_any:
                    loaded_any.discard(row_id)
                if loaded_meta_latest_seq.get(row_id, -1) <= after_seq:
                    if row_id in loaded_meta_struct_digests or row_id in loaded_meta_without_struct:
                        loaded_meta_struct_digests[row_id] = set()
                        loaded_meta_without_struct.discard(row_id)
                    if row_id in loaded_meta_all_struct_digests:
                        loaded_meta_all_struct_digests[row_id] = set()
                    stale_meta_ids.add(row_id)
                if loaded_non_meta_latest_seq.get(row_id, -1) <= after_seq:
                    if (
                        row_id in loaded_non_meta_struct_digests
                        or row_id in loaded_non_meta_without_struct
                    ):
                        loaded_non_meta_struct_digests[row_id] = set()
                        loaded_non_meta_without_struct.discard(row_id)
                    if row_id in loaded_non_meta_all_struct_digests:
                        loaded_non_meta_all_struct_digests[row_id] = set()
                    stale_non_meta_ids.add(row_id)
                if loaded_unc_latest_seq.get(row_id, -1) <= after_seq:
                    if (
                        row_id in loaded_uncertain_privacy_struct_digests
                        or row_id in loaded_uncertain_privacy_without_struct
                    ):
                        loaded_uncertain_privacy_struct_digests[row_id] = set()
                        loaded_uncertain_privacy_without_struct.discard(row_id)
                    stale_unc_ids.add(row_id)
                streamed_after_seq[row_id] = after_seq
            if stale_latest_ids:
                for key in loaded_prefix_digests:
                    if key[0] in stale_latest_ids:
                        loaded_prefix_digests[key] = set()
            for stale_ids, prefix_map, prefix_without in (
                (stale_meta_ids, loaded_meta_prefix_struct_digests, loaded_meta_prefix_without_struct),
                (stale_non_meta_ids, loaded_non_meta_prefix_struct_digests, loaded_non_meta_prefix_without_struct),
                (stale_unc_ids, loaded_uncertain_privacy_prefix_struct_digests, loaded_uncertain_privacy_prefix_without_struct),
            ):
                if not stale_ids:
                    continue
                for key in prefix_map:
                    if key[0] in stale_ids:
                        prefix_map[key] = set()
                for key in list(prefix_without):
                    if key[0] in stale_ids:
                        prefix_without.discard(key)
                        prefix_map[key] = set()
            recorded_meta_prefixes: dict[tuple[str, str], frozenset[str]] = {}
            for row_id, by_prefix in privacy_prefixes.items():
                for prefix, entry in by_prefix.items():
                    if row_id in streamed_after_seq:
                        recorded_meta_prefixes[(row_id, prefix)] = frozenset()
                    else:
                        consumed = entry.get("consumed_structs")
                        recorded_meta_prefixes[(row_id, prefix)] = (
                            frozenset(consumed) if isinstance(consumed, list) else frozenset()
                        )
            self.ended_rows = _ListedRows(
                loaded_any,
                loaded_digests,
                loaded_prefixes,
                aside,
                loaded_metadata_only=loaded_metadata_only,
                loaded_metadata_only_outbox_ids=loaded_metadata_only_outbox_ids,
                blocked_prefixes=blocked_prefixes,
                loaded_metadata_only_at=loaded_metadata_only_at,
                loaded_non_metadata_only_at=loaded_non_metadata_only_at,
                loaded_metadata_only_seq=loaded_metadata_only_seq,
                loaded_non_metadata_only_seq=loaded_non_metadata_only_seq,
                ended_uncertain_pos=ended_uncertain_pos,
                ended_copy_origins=ended_copy_origins,
                ended_copy_upper_seq=ended_copy_upper_seq,
                loaded_legacy_prefixes=loaded_legacy_prefixes,
                loaded_meta_struct_digests=loaded_meta_struct_digests,
                loaded_meta_without_struct=loaded_meta_without_struct,
                loaded_non_meta_struct_digests=loaded_non_meta_struct_digests,
                loaded_non_meta_without_struct=loaded_non_meta_without_struct,
                loaded_metadata_only_from_replay=loaded_metadata_only_from_replay,
                loaded_meta_prefixes=all_loaded_meta_prefixes,
                loaded_non_meta_prefixes=all_loaded_non_meta_prefixes,
                loaded_meta_exec_pos=loaded_meta_exec_pos,
                loaded_non_meta_exec_pos=loaded_non_meta_exec_pos,
                loaded_uncertain_privacy_prefixes=loaded_uncertain_privacy_prefixes,
                loaded_uncertain_privacy_struct_digests=loaded_uncertain_privacy_struct_digests,
                loaded_uncertain_privacy_without_struct=loaded_uncertain_privacy_without_struct,
                loaded_uncertain_privacy_exec_pos=loaded_uncertain_privacy_exec_pos,
                loaded_latest_digests=loaded_latest_digests,
                loaded_latest_pos=loaded_latest_pos,
                loaded_prefix_digests=loaded_prefix_digests,
                loaded_meta_prefix_struct_digests=loaded_meta_prefix_struct_digests,
                loaded_meta_all_struct_digests=loaded_meta_all_struct_digests,
                loaded_meta_prefix_without_struct=loaded_meta_prefix_without_struct,
                loaded_non_meta_prefix_struct_digests=loaded_non_meta_prefix_struct_digests,
                loaded_non_meta_all_struct_digests=loaded_non_meta_all_struct_digests,
                loaded_non_meta_prefix_without_struct=loaded_non_meta_prefix_without_struct,
                loaded_meta_struct_exec_pos=loaded_meta_struct_exec_pos,
                loaded_non_meta_struct_exec_pos=loaded_non_meta_struct_exec_pos,
                loaded_uncertain_privacy_prefix_struct_digests=(
                    loaded_uncertain_privacy_prefix_struct_digests
                ),
                loaded_uncertain_privacy_prefix_without_struct=(
                    loaded_uncertain_privacy_prefix_without_struct
                ),
                loaded_uncertain_privacy_struct_exec_pos=loaded_uncertain_privacy_struct_exec_pos,
                recorded_meta_prefixes=recorded_meta_prefixes,
                loaded_any_max_seq=loaded_any_max_seq,
                loaded_any_exec_pos=loaded_any_exec_pos,
                loaded_digest_max_seq=loaded_digest_max_seq,
                loaded_digest_exec_pos=loaded_digest_exec_pos,
                loaded_prefix_digest_max_seq=loaded_prefix_digest_max_seq,
                ended_job_seq=ended_job_seq,
                uncertain_copy_enqueued_at=uncertain_copy_enqueued_at,
                streamed_after_seq=streamed_after_seq,
                loaded_legacy_prefix_max_seq=loaded_legacy_prefix_max_seq,
            )
        return self.ended_rows

    def _envelope_origin(
        self, envelope: Mapping[str, Any] | None, *, filename: str | None = None
    ) -> tuple[float | None, int]:
        """Resolve ``(origin_at, origin_seq)`` for an ``on_purpose`` replay envelope.

        Combines explicit ``quarantined_at``, timestamped ``dl-*`` / ``lu-*``
        filenames in ``filename`` / ``replayed_from`` / ``replayed_origins``,
        and any matched ``dead_letter`` or primary ``uncertain`` batch in
        ``self.ended``, taking the earliest known origin timestamp and batch
        sequence.
        """
        if envelope is None:
            return None, -1
        q_at = _envelope_quarantined_at(envelope, filename=filename)
        best_seq_copy: tuple[float, int] | None = None
        best_unseq_copy: tuple[float, int] | None = None
        sources = _envelope_replay_sources(envelope, filename=filename)
        if sources and self.ended:
            copy_origins = self._listed_rows().ended_copy_origins
            for source in sources:
                base = _copy_base_name(source)
                if base is not None:
                    origin = copy_origins.get(base)
                    if origin is None:
                        continue
                    if origin[1] >= 0:
                        if best_seq_copy is None or _pos_lt_prefer_seq(origin, best_seq_copy):
                            best_seq_copy = origin
                    elif best_unseq_copy is None or origin[0] < best_unseq_copy[0]:
                        best_unseq_copy = origin
        if best_seq_copy is not None:
            return best_seq_copy
        if best_unseq_copy is None:
            return q_at, -1
        if q_at is not None and q_at < best_unseq_copy[0]:
            return q_at, -1
        return best_unseq_copy

    @staticmethod
    def _envelope_copy_upper_seq(
        envelope: Mapping[str, Any] | None,
        listed: _ListedRows,
        *,
        filename: str | None = None,
    ) -> int:
        """Earliest recorded aside ``batch_seq`` for any primary copy referenced by ``envelope``."""
        if envelope is None or not listed.ended_copy_upper_seq:
            return -1
        upper_seq = -1
        for source in _envelope_replay_sources(envelope, filename=filename):
            base = _copy_base_name(source)
            if base is None:
                continue
            cand_seq = listed.ended_copy_upper_seq.get(base)
            if cand_seq is not None and cand_seq >= 0 and (upper_seq < 0 or cand_seq < upper_seq):
                upper_seq = cand_seq
        return upper_seq

    @staticmethod
    def _matches_cross_privacy_aside(
        row_id: str,
        line: bytes | None,
        pending_prefix: str | None,
        envelope: Mapping[str, Any] | None,
        listed: _ListedRows,
        *,
        cross_mode_at: float | None = None,
        cross_mode_seq: int | None,
        quarantined_at: float | None = None,
        quarantined_seq: int = -1,
        row: Any = None,
        filename: str | None = None,
    ) -> tuple[bool, bool]:
        """Return ``(exempt, matched_pre_switch_dead_letter)`` for cross-privacy dedup.

        Active unresolved primary ``uncertain`` copies are always exempt so
        operator-released copies can resolve them. ``dead_letter`` entries and
        resolved (post-``is_over``) ``uncertain`` jobs referenced via ``job_id``
        or ``replayed_job_ids`` are exempt only when they postdate the loaded
        cross-mode watermark (preserving legacy un-timestamped ``lu-<32hex>``
        parked siblings while suppressing pre-downgrade timestamped parked rows).
        """
        row_is_meta = _row_privacy_mode(row) == "metadata_only"
        digest = _row_digest(line) if line is not None else None
        sources = (
            _envelope_replay_sources(envelope, filename=filename)
            if envelope is not None
            else ()
        )
        cross_pos = (
            (cross_mode_at, -1 if cross_mode_seq is None else cross_mode_seq)
            if cross_mode_at is not None
            else None
        )
        q_pos = (quarantined_at, quarantined_seq) if quarantined_at is not None else None
        env_upper_seq = _Run._envelope_copy_upper_seq(envelope, listed, filename=filename)
        env_bounded_before_cross = (
            cross_pos is not None and cross_pos[1] >= 0 and 0 <= env_upper_seq < cross_pos[1]
        )

        def _strictly_before_cross_by_batch(aside_batch_seq: int) -> bool:
            return (
                cross_pos is not None
                and cross_pos[1] >= 0
                and 0 <= aside_batch_seq < cross_pos[1]
            )

        def _postdates_cross(
            cand_pos: tuple[float, int],
            *,
            allow_equal: bool = False,
            cand_batch_seq: int = -1,
        ) -> bool:
            if cross_pos is None:
                return True
            if env_bounded_before_cross or _strictly_before_cross_by_batch(cand_batch_seq):
                return False
            cmp_val = _pos_cmp(cand_pos, cross_pos)
            return cmp_val >= 0 if allow_equal else cmp_val > 0

        def _q_postdates_cross(
            cand_pos: tuple[float, int], *, cand_batch_seq: int = -1
        ) -> bool:
            if cross_pos is None:
                return True
            if env_bounded_before_cross:
                return False
            cand_before_cross = _strictly_before_cross_by_batch(cand_batch_seq)
            if q_pos is None:
                return not cand_before_cross and _pos_cmp(cand_pos, cross_pos) > 0
            q_cmp = _pos_cmp(q_pos, cross_pos)
            if q_cmp > 0:
                return True
            return (
                q_cmp == 0
                and not cand_before_cross
                and _pos_cmp(cand_pos, cross_pos) > 0
            )

        matched_pre_switch_dl = False
        for found in listed.aside.get(row_id, ()):
            is_uncertain = found.batch["outcome"] == "uncertain"
            if is_uncertain and not row_is_meta and found.metadata_only:
                continue
            primary_match = (
                digest is not None and found.digests is not None and digest in found.digests
            ) or (found.digests is None and found.lists(line, pending_prefix, row=row))
            if not primary_match and envelope is not None:
                if is_uncertain:
                    found_job_id = found.batch["job_id"]
                    primary_match = any(
                        _is_uncertain_copy_name(source, found.entry, found_job_id)
                        for source in sources
                    ) or (
                        "quarantined_at" in envelope
                        and envelope.get("job_id") == found_job_id
                        and envelope.get("rows_sha256") == found.entry["rows_sha256"]
                    )
                    if not primary_match and _authorizes_uncertain(
                        envelope, found.batch, found.entry
                    ):
                        found_completed_at = float(found.batch["completed_at"])
                        found_origin = found.entry.get("origin_at")
                        found_at = (
                            min(found_completed_at, float(found_origin))
                            if _is_finite(found_origin)
                            else found_completed_at
                        )
                        if _q_postdates_cross(
                            (found_at, found.origin_seq), cand_batch_seq=found.batch_seq
                        ):
                            return True, False
                        matched_pre_switch_dl = True
                        continue
                else:
                    primary_match = any(
                        _is_dead_letter_copy_name(source, found.entry) for source in sources
                    )
            if not primary_match:
                continue
            if is_uncertain:
                return True, False
            found_completed_at = float(found.batch["completed_at"])
            found_origin = found.entry.get("origin_at")
            found_has_origin = _is_finite(found_origin)
            found_at = (
                min(found_completed_at, float(found_origin))
                if found_has_origin
                else found_completed_at
            )
            if _postdates_cross((found_at, found.origin_seq), cand_batch_seq=found.batch_seq):
                return True, False
            matched_pre_switch_dl = True
        uncertain_pos = listed.ended_uncertain_pos.get(row_id)
        if uncertain_pos and envelope is not None:
            if "quarantined_at" in envelope:
                job_id = envelope.get("job_id")
                if isinstance(job_id, str) and job_id:
                    pos = uncertain_pos.get(job_id)
                    if pos is not None:
                        u_pos = (pos[0], pos[1])
                        if not row_is_meta and pos[2]:
                            if cross_pos is not None and (
                                _strictly_before_cross_by_batch(pos[3])
                                or _pos_cmp(u_pos, cross_pos) <= 0
                            ):
                                matched_pre_switch_dl = True
                        elif _q_postdates_cross(u_pos, cand_batch_seq=pos[3]):
                            return True, False
                        else:
                            matched_pre_switch_dl = True
            replayed_jobs = envelope.get("replayed_job_ids")
            if isinstance(replayed_jobs, list) and (
                "replayed_from" in envelope or "quarantined_at" in envelope
            ):
                is_legacy_parked_lu = quarantined_at is None and any(
                    isinstance(source, str)
                    and source.startswith("lu-")
                    and (base := _copy_base_name(source)) is not None
                    and base not in listed.ended_copy_origins
                    for source in sources
                )
                for job_id in replayed_jobs:
                    if not isinstance(job_id, str) or not job_id:
                        continue
                    pos = uncertain_pos.get(job_id)
                    if pos is None:
                        continue
                    u_pos = (pos[0], pos[1])
                    if not row_is_meta and pos[2] and not is_legacy_parked_lu:
                        if cross_pos is not None and (
                            _strictly_before_cross_by_batch(pos[3])
                            or _pos_cmp(u_pos, cross_pos) <= 0
                        ):
                            matched_pre_switch_dl = True
                        continue
                    if quarantined_at is None:
                        if _postdates_cross(u_pos, allow_equal=True, cand_batch_seq=pos[3]):
                            return True, False
                        matched_pre_switch_dl = True
                    elif _q_postdates_cross(u_pos, cand_batch_seq=pos[3]):
                        return True, False
                    else:
                        matched_pre_switch_dl = True
        if not matched_pre_switch_dl and cross_pos is not None and sources:
            if env_bounded_before_cross:
                matched_pre_switch_dl = True
            else:
                for source in sources:
                    base = _copy_base_name(source)
                    origin = listed.ended_copy_origins.get(base) if base is not None else None
                    if origin is not None and _pos_cmp(origin, cross_pos) <= 0:
                        matched_pre_switch_dl = True
                        break
        return False, matched_pre_switch_dl

    @staticmethod
    def _aside_postdates_load(found: _Aside, load_exec_pos: tuple[float, int] | None) -> bool:
        """Whether ``found`` completed after the BigQuery load at ``load_exec_pos``."""
        if load_exec_pos is None:
            return False
        load_exec_at, load_exec_seq = load_exec_pos
        if found.batch_seq >= 0 and load_exec_seq >= 0:
            return found.batch_seq > load_exec_seq
        raw_completed = found.batch.get("completed_at")
        if not _is_finite(raw_completed) or not _is_finite(load_exec_at):
            return True
        found_completed_at = float(raw_completed)
        return found_completed_at > load_exec_at or (
            found_completed_at == load_exec_at and found.batch_seq > load_exec_seq
        )

    @staticmethod
    def _has_blocking_uncertain_aside(
        row_id: str,
        pending_prefix: str | None,
        listed: _ListedRows,
        load_exec_pos: tuple[float, int] | None,
    ) -> bool:
        return any(
            f.batch["outcome"] == "uncertain"
            and (
                f.shares_batch(pending_prefix)
                or _Run._aside_postdates_load(f, load_exec_pos)
            )
            for f in listed.aside.get(row_id, ())
        )

    @staticmethod
    def _has_blocking_aside(
        row_id: str,
        pending_prefix: str | None,
        listed: _ListedRows,
        load_exec_pos: tuple[float, int] | None,
        *,
        envelope: Mapping[str, Any] | None = None,
        projected_co_pending: bool = False,
        on_purpose: bool = False,
    ) -> bool:
        raw_enq = envelope.get("enqueued_at") if isinstance(envelope, Mapping) else None
        env_enqueued_at = float(raw_enq) if _is_finite(raw_enq) else None
        for f in listed.aside.get(row_id, ()):
            if f.batch["outcome"] == "uncertain" and f.shares_batch(pending_prefix):
                return True
            if not _Run._aside_postdates_load(f, load_exec_pos):
                continue
            ref_at: float | None = None
            raw_origin = f.entry.get("origin_at")
            if _is_finite(raw_origin):
                ref_at = float(raw_origin)
            copy_enq = listed.uncertain_copy_enqueued_at.get(
                (f.batch["job_id"], f.entry["name"], f.entry["rows_sha256"])
            )
            if copy_enq is not None:
                ref_at = min(ref_at, copy_enq) if ref_at is not None else copy_enq
            if (
                not projected_co_pending
                and not on_purpose
                and pending_prefix is None
                and f.prefix is None
                and f.batch["outcome"] == "uncertain"
                and env_enqueued_at is not None
                and ref_at is not None
                and env_enqueued_at < ref_at
            ):
                continue
            return True
        return False

    @staticmethod
    def _should_skip_projected_row(
        row_id: str,
        eff_row: Any,
        eff_line: bytes | None,
        pending_prefix: str | None,
        listed: _ListedRows,
        *,
        on_purpose: bool = False,
    ) -> bool:
        """Whether a projected row converges to an already-loaded metadata_only row."""
        eff_struct = _row_meta_digest(eff_row) if isinstance(eff_row, Mapping) else None
        same_meta_prefix = (
            not on_purpose
            and pending_prefix is not None
            and pending_prefix in listed.loaded_meta_prefixes.get(row_id, ())
        )
        same_unc_prefix = (
            not on_purpose
            and pending_prefix is not None
            and pending_prefix in listed.loaded_uncertain_privacy_prefixes.get(row_id, ())
        )
        rec_structs = (
            listed.recorded_meta_prefixes.get((row_id, pending_prefix))
            if (not on_purpose and pending_prefix is not None)
            else None
        )
        same_recorded_prefix = rec_structs is not None and (
            "*" in rec_structs
            or (eff_struct is not None and _meta_digest_matches(eff_struct, rec_structs))
        )
        same_legacy_prefix = (
            not on_purpose
            and pending_prefix is not None
            and pending_prefix in listed.loaded_legacy_prefixes.get(row_id, ())
        )
        if not on_purpose and not (
            same_meta_prefix
            or same_unc_prefix
            or same_recorded_prefix
            or same_legacy_prefix
        ):
            return False
        if eff_line is not None:
            eff_digest = _row_digest(eff_line)
            has_scoped = row_id in listed.loaded_latest_digests or (
                pending_prefix is not None
                and (row_id, pending_prefix) in listed.loaded_prefix_digests
            )
            if has_scoped:
                matched_latest = eff_digest in listed.loaded_latest_digests.get(row_id, ())
                matched_prefix = (
                    (same_meta_prefix or same_unc_prefix)
                    and pending_prefix is not None
                    and eff_digest in listed.loaded_prefix_digests.get((row_id, pending_prefix), ())
                )
                if matched_latest or matched_prefix:
                    exec_pos = _matching_struct_exec_pos(
                        eff_struct,
                        listed.loaded_meta_struct_exec_pos.get(row_id),
                        listed.loaded_meta_exec_pos.get(row_id),
                    )
                    if exec_pos is None and same_unc_prefix:
                        exec_pos = _matching_struct_exec_pos(
                            eff_struct,
                            listed.loaded_uncertain_privacy_struct_exec_pos.get(row_id),
                            listed.loaded_uncertain_privacy_exec_pos.get(row_id),
                        )
                    if on_purpose or not _Run._has_blocking_uncertain_aside(
                        row_id, pending_prefix, listed, exec_pos
                    ):
                        return True
            elif eff_digest in listed.loaded_digests.get(row_id, ()):
                return True
        if eff_struct is None:
            return False
        use_same_meta = (
            same_meta_prefix
            and pending_prefix is not None
            and (
                (row_id, pending_prefix) in listed.loaded_meta_prefix_struct_digests
                or (row_id, pending_prefix) in listed.loaded_meta_prefix_without_struct
            )
        )
        without_meta = (
            (row_id, pending_prefix) in listed.loaded_meta_prefix_without_struct
            if use_same_meta
            else row_id in listed.loaded_meta_without_struct
        )
        if not without_meta:
            meta_at = listed.loaded_metadata_only_at.get(row_id)
            meta_seq = listed.loaded_metadata_only_seq.get(row_id, -1)
            non_meta_at = listed.loaded_non_metadata_only_at.get(row_id)
            non_meta_seq = listed.loaded_non_metadata_only_seq.get(row_id, -1)
            latest_is_meta = meta_at is not None and (
                non_meta_at is None
                or _pos_cmp((meta_at, meta_seq), (non_meta_at, non_meta_seq)) >= 0
            )
            known_meta_struct = (
                listed.loaded_meta_prefix_struct_digests.get((row_id, pending_prefix))
                if use_same_meta
                else (
                    listed.loaded_meta_struct_digests.get(row_id)
                    if (latest_is_meta or on_purpose)
                    else None
                )
            )
            meta_exec_pos = _matching_struct_exec_pos(
                eff_struct,
                listed.loaded_meta_struct_exec_pos.get(row_id),
                listed.loaded_meta_exec_pos.get(row_id),
            )
            if (
                known_meta_struct
                and not (
                    not on_purpose
                    and _Run._has_blocking_uncertain_aside(
                        row_id, pending_prefix, listed, meta_exec_pos
                    )
                )
                and _meta_digest_matches(eff_struct, known_meta_struct)
            ):
                return True
        if same_unc_prefix and pending_prefix is not None:
            use_same_unc = (
                (row_id, pending_prefix) in listed.loaded_uncertain_privacy_prefix_struct_digests
                or (row_id, pending_prefix) in listed.loaded_uncertain_privacy_prefix_without_struct
            )
            without_unc = (
                (row_id, pending_prefix) in listed.loaded_uncertain_privacy_prefix_without_struct
                if use_same_unc
                else row_id in listed.loaded_uncertain_privacy_without_struct
            )
            if not without_unc:
                known_unc_struct = (
                    listed.loaded_uncertain_privacy_prefix_struct_digests.get(
                        (row_id, pending_prefix)
                    )
                    if use_same_unc
                    else listed.loaded_uncertain_privacy_struct_digests.get(row_id)
                )
                unc_exec_pos = _matching_struct_exec_pos(
                    eff_struct,
                    listed.loaded_uncertain_privacy_struct_exec_pos.get(row_id),
                    listed.loaded_uncertain_privacy_exec_pos.get(row_id),
                )
                if (
                    known_unc_struct
                    and not _Run._has_blocking_uncertain_aside(
                        row_id, pending_prefix, listed, unc_exec_pos
                    )
                    and _meta_digest_matches(eff_struct, known_unc_struct)
                ):
                    return True
        return False

    def _project_metadata_only_row(self, row: Any) -> Any:
        raw_cap = getattr(self.cfg, "max_row_bytes", 512 * 1024)
        cap = raw_cap if _is_int(raw_cap) and raw_cap > 0 else 512 * 1024
        return _project_metadata_only_row(row, max_row_bytes=cap)

    @staticmethod
    def _loaded_disposition(
        row_id: str,
        line: bytes | None,
        pending_prefix: str | None,
        listed: _ListedRows,
        *,
        row: Any = None,
        on_purpose: bool = False,
        envelope: Mapping[str, Any] | None = None,
        origin_at: float | None = None,
        origin_seq: int = -1,
        filename: str | None = None,
        co_pending: bool = False,
        superseded_in_envelope: bool = False,
    ) -> str:
        """Return ``"loaded"``, ``"project_metadata_only"``, or ``"keep"`` for ``row_id``."""
        if not row_id:
            return "keep"
        pm = _row_privacy_mode(row)
        projected_co_pending = (
            isinstance(envelope, Mapping)
            and isinstance(envelope.get("projected_co_pending_ids"), list)
            and row_id in envelope["projected_co_pending_ids"]
        )
        quarantined_at = (
            origin_at
            if origin_at is not None
            else _envelope_quarantined_at(envelope, filename=filename)
        )
        quarantined_seq = origin_seq if origin_at is not None else -1
        row_digest = _row_digest(line) if line is not None else None
        digest_ref_pos = (
            listed.loaded_digest_exec_pos.get((row_id, row_digest))
            if row_digest is not None
            else None
        )

        def _predates_ref(ref: tuple[float, int] | None) -> bool:
            if ref is None or quarantined_at is None:
                return False
            cmp = _pos_cmp((quarantined_at, quarantined_seq), ref)
            return cmp <= 0 if quarantined_seq < 0 else cmp < 0

        if (
            on_purpose
            and not projected_co_pending
            and quarantined_at is not None
            and (
                (
                    row_digest is not None
                    and row_digest in listed.loaded_digests.get(row_id, ())
                    and (
                        _predates_ref(digest_ref_pos)
                        or _predates_ref(listed.loaded_latest_pos.get(row_id))
                    )
                )
                or (
                    row_id in listed.loaded_any
                    and _predates_ref(listed.loaded_any_exec_pos.get(row_id))
                )
            )
        ):
            return "loaded"
        if not co_pending and not projected_co_pending and row_id in listed.loaded_any:
            any_seq = listed.loaded_any_max_seq.get(row_id, -1)
            any_exec_pos = listed.loaded_any_exec_pos.get(row_id) or (
                (0.0, any_seq) if any_seq >= 0 else None
            )
            if superseded_in_envelope or not _Run._has_blocking_aside(
                row_id,
                pending_prefix,
                listed,
                any_exec_pos,
                envelope=envelope,
                projected_co_pending=projected_co_pending,
                on_purpose=on_purpose,
            ):
                return "loaded"
        if not co_pending and row_digest is not None:
            has_scoped = row_id in listed.loaded_latest_digests or (
                pending_prefix is not None
                and (row_id, pending_prefix) in listed.loaded_prefix_digests
            )
            latest_pos = listed.loaded_latest_pos.get(row_id)
            stale_on_purpose = (
                on_purpose
                and not projected_co_pending
                and quarantined_at is not None
                and (_predates_ref(latest_pos) or _predates_ref(digest_ref_pos))
            )
            is_transcript_import = (
                not on_purpose
                and pending_prefix is None
                and isinstance(envelope, Mapping)
                and envelope.get("transcript_import") is True
            )
            if has_scoped and not stale_on_purpose:
                d_seq = listed.loaded_digest_max_seq.get((row_id, row_digest), -1)
                digest_exec_pos = digest_ref_pos or ((0.0, d_seq) if d_seq >= 0 else None)
                if projected_co_pending:
                    after_job = (
                        envelope.get("projected_after_job_id")
                        if isinstance(envelope, Mapping)
                        else None
                    )
                    if after_job == "":
                        has_cut = True
                        proj_cut = -1
                    elif isinstance(after_job, str) and after_job in listed.ended_job_seq:
                        has_cut = True
                        proj_cut = listed.ended_job_seq[after_job]
                    else:
                        has_cut = False
                        proj_cut = -1
                    loaded_after_proj = (
                        has_cut
                        and row_digest in listed.loaded_latest_digests.get(row_id, ())
                        and (
                            listed.loaded_prefix_digest_max_seq.get(
                                (row_id, pending_prefix, row_digest), -1
                            )
                            > proj_cut
                            if pending_prefix is not None
                            else d_seq > proj_cut
                        )
                    )
                    if loaded_after_proj and not _Run._has_blocking_aside(
                        row_id,
                        pending_prefix,
                        listed,
                        digest_exec_pos,
                        envelope=envelope,
                        projected_co_pending=True,
                        on_purpose=on_purpose,
                    ):
                        return "loaded"
                elif (
                    row_digest in listed.loaded_latest_digests.get(row_id, ())
                    or (
                        pending_prefix is not None
                        and row_digest
                        in listed.loaded_prefix_digests.get((row_id, pending_prefix), ())
                    )
                    or (
                        is_transcript_import
                        and superseded_in_envelope
                        and row_digest in listed.loaded_digests.get(row_id, ())
                    )
                ) and (
                    superseded_in_envelope
                    or not _Run._has_blocking_aside(
                        row_id,
                        pending_prefix,
                        listed,
                        digest_exec_pos,
                        envelope=envelope,
                        projected_co_pending=projected_co_pending,
                        on_purpose=on_purpose,
                    )
                ):
                    return "loaded"
            elif (
                not projected_co_pending
                and row_digest in listed.loaded_digests.get(row_id, ())
            ):
                d_seq = listed.loaded_digest_max_seq.get((row_id, row_digest), -1)
                digest_exec_pos = digest_ref_pos or ((0.0, d_seq) if d_seq >= 0 else None)
                if superseded_in_envelope or not _Run._has_blocking_aside(
                    row_id,
                    pending_prefix,
                    listed,
                    digest_exec_pos,
                    envelope=envelope,
                    projected_co_pending=projected_co_pending,
                    on_purpose=on_purpose,
                ):
                    return "loaded"
        outbox_allowed = (
            pending_prefix is not None
            and pending_prefix not in listed.blocked_prefixes.get(row_id, ())
        )
        same_prefix_meta = (
            not on_purpose
            and pending_prefix is not None
            and pending_prefix in listed.loaded_meta_prefixes.get(row_id, ())
        )
        same_prefix_non_meta = (
            not on_purpose
            and pending_prefix is not None
            and pending_prefix in listed.loaded_non_meta_prefixes.get(row_id, ())
        )
        if (
            not co_pending
            and not projected_co_pending
            and line is None
            and pending_prefix is not None
            and pending_prefix in listed.loaded_prefixes.get(row_id, ())
        ):
            cross_prefix_loaded = (
                pm != "metadata_only"
                and (
                    pending_prefix in listed.loaded_meta_prefixes.get(row_id, ())
                    or pending_prefix in listed.loaded_uncertain_privacy_prefixes.get(row_id, ())
                    or (row_id, pending_prefix) in listed.recorded_meta_prefixes
                )
            ) or (
                pm == "metadata_only"
                and (
                    pending_prefix in listed.loaded_non_meta_prefixes.get(row_id, ())
                    or pending_prefix in listed.loaded_uncertain_privacy_prefixes.get(row_id, ())
                )
            )
            if not cross_prefix_loaded:
                known_same_struct = (
                    listed.loaded_meta_struct_digests.get(row_id)
                    if pm == "metadata_only"
                    else listed.loaded_non_meta_struct_digests.get(row_id)
                )
                without_same_struct = (
                    row_id in listed.loaded_meta_without_struct
                    if pm == "metadata_only"
                    else row_id in listed.loaded_non_meta_without_struct
                )
                if not (
                    isinstance(row, Mapping)
                    and not without_same_struct
                    and known_same_struct is not None
                    and (
                        not known_same_struct
                        or not _meta_digest_matches(_row_meta_digest(row), known_same_struct)
                    )
                ):
                    return "loaded"
        legacy_prefix_loaded = (
            not on_purpose
            and pending_prefix is not None
            and pending_prefix in listed.loaded_legacy_prefixes.get(row_id, ())
        )
        if legacy_prefix_loaded:
            legacy_after_stream = (
                row_id not in listed.streamed_after_seq
                or listed.loaded_legacy_prefix_max_seq.get((row_id, pending_prefix), -1)
                > listed.streamed_after_seq[row_id]
            )
            if outbox_allowed and legacy_after_stream and not co_pending and not projected_co_pending:
                return "loaded"
            if pm != "metadata_only":
                if row_digest is not None and any(
                    found.batch["outcome"] == "uncertain"
                    and not found.metadata_only
                    and found.digests is not None
                    and row_digest in found.digests
                    for found in listed.aside.get(row_id, ())
                ):
                    return "keep"
                return "project_metadata_only"
        env_upper_seq = _Run._envelope_copy_upper_seq(envelope, listed, filename=filename)
        meta_at = listed.loaded_metadata_only_at.get(row_id)
        meta_seq = listed.loaded_metadata_only_seq.get(row_id, -1)
        non_meta_at = listed.loaded_non_metadata_only_at.get(row_id)
        non_meta_seq = listed.loaded_non_metadata_only_seq.get(row_id, -1)
        latest_is_meta = meta_at is not None and (
            non_meta_at is None
            or _pos_cmp((meta_at, meta_seq), (non_meta_at, non_meta_seq)) >= 0
        )
        latest_is_non_meta = non_meta_at is not None and (
            meta_at is None
            or _pos_cmp((non_meta_at, non_meta_seq), (meta_at, meta_seq)) > 0
        )
        if (
            row_id in listed.loaded_metadata_only
            and pm != "metadata_only"
            and meta_at is not None
            and (latest_is_meta or on_purpose or same_prefix_meta)
        ):
            exempt, matched_pre_switch_dl = _Run._matches_cross_privacy_aside(
                row_id,
                line,
                pending_prefix,
                envelope,
                listed,
                cross_mode_at=meta_at,
                cross_mode_seq=meta_seq,
                quarantined_at=quarantined_at,
                quarantined_seq=quarantined_seq,
                row=row,
                filename=filename,
            )
            if exempt:
                return "keep"
            env_bounded_before_meta = meta_seq >= 0 and 0 <= env_upper_seq < meta_seq
            post_load_quarantined = (
                not env_bounded_before_meta
                and quarantined_at is not None
                and (
                    _pos_cmp((quarantined_at, quarantined_seq), (meta_at, meta_seq)) > 0
                    if (matched_pre_switch_dl or row_id in listed.loaded_metadata_only_from_replay)
                    else _pos_cmp((quarantined_at, quarantined_seq), (meta_at, meta_seq)) >= 0
                )
            )
            on_purpose_allowed = (
                on_purpose
                and not post_load_quarantined
                and (latest_is_meta or quarantined_at is not None or matched_pre_switch_dl)
            )
            outbox_meta_applies = (
                not on_purpose
                and pending_prefix is not None
                and (
                    same_prefix_meta
                    or (latest_is_meta and row_id in listed.loaded_metadata_only_outbox_ids)
                )
            )
            if on_purpose_allowed or outbox_meta_applies:
                if outbox_meta_applies and not same_prefix_meta:
                    return "project_metadata_only"
                use_same_meta = (
                    same_prefix_meta
                    and pending_prefix is not None
                    and (
                        (row_id, pending_prefix) in listed.loaded_meta_prefix_struct_digests
                        or (row_id, pending_prefix) in listed.loaded_meta_prefix_without_struct
                    )
                )
                known_meta_struct = (
                    listed.loaded_meta_prefix_struct_digests.get((row_id, pending_prefix))
                    if use_same_meta
                    else (
                        (
                            listed.loaded_meta_all_struct_digests[row_id]
                            if row_id in listed.loaded_meta_all_struct_digests
                            else listed.loaded_meta_struct_digests.get(row_id)
                        )
                        if on_purpose
                        else listed.loaded_meta_struct_digests.get(row_id)
                    )
                )
                without_meta_struct = (
                    (row_id, pending_prefix) in listed.loaded_meta_prefix_without_struct
                    if use_same_meta
                    else row_id in listed.loaded_meta_without_struct
                )
                row_struct = _row_meta_digest(row) if isinstance(row, Mapping) else None
                if (
                    row_struct is not None
                    and not without_meta_struct
                    and known_meta_struct is not None
                    and (
                        not known_meta_struct
                        or not _meta_digest_matches(row_struct, known_meta_struct)
                    )
                ):
                    return "project_metadata_only"
                meta_exec_pos = _matching_struct_exec_pos(
                    row_struct,
                    listed.loaded_meta_struct_exec_pos.get(row_id),
                    listed.loaded_meta_exec_pos.get(row_id),
                )
                if outbox_meta_applies and _Run._has_blocking_uncertain_aside(
                    row_id, pending_prefix, listed, meta_exec_pos
                ):
                    return "project_metadata_only"
                if co_pending:
                    return "project_metadata_only"
                return "loaded"
        recorded_meta = (
            listed.recorded_meta_prefixes.get((row_id, pending_prefix))
            if (not on_purpose and pending_prefix is not None and pm != "metadata_only")
            else None
        )
        if recorded_meta is not None:
            row_struct = _row_meta_digest(row) if isinstance(row, Mapping) else None
            struct_consumed = "*" in recorded_meta or (
                row_struct is not None and _meta_digest_matches(row_struct, recorded_meta)
            )
            if not struct_consumed or co_pending:
                return "project_metadata_only"
            rec_exec_pos = _matching_struct_exec_pos(
                row_struct,
                listed.loaded_non_meta_struct_exec_pos.get(row_id),
                listed.loaded_non_meta_exec_pos.get(row_id),
            )
            if rec_exec_pos is None:
                rec_exec_pos = _matching_struct_exec_pos(
                    row_struct,
                    listed.loaded_meta_struct_exec_pos.get(row_id),
                    listed.loaded_meta_exec_pos.get(row_id),
                )
            if _Run._has_blocking_uncertain_aside(row_id, pending_prefix, listed, rec_exec_pos):
                return "project_metadata_only"
            return "loaded"
        if (
            not projected_co_pending
            and pm == "metadata_only"
            and non_meta_at is not None
            and (on_purpose or same_prefix_non_meta)
        ):
            use_same_non_meta = (
                same_prefix_non_meta
                and pending_prefix is not None
                and (
                    (row_id, pending_prefix) in listed.loaded_non_meta_prefix_struct_digests
                    or (row_id, pending_prefix) in listed.loaded_non_meta_prefix_without_struct
                )
            )
            known_struct = (
                listed.loaded_non_meta_prefix_struct_digests.get((row_id, pending_prefix))
                if use_same_non_meta
                else (
                    (
                        listed.loaded_non_meta_all_struct_digests[row_id]
                        if row_id in listed.loaded_non_meta_all_struct_digests
                        else listed.loaded_non_meta_struct_digests.get(row_id)
                    )
                    if on_purpose
                    else listed.loaded_non_meta_struct_digests.get(row_id)
                )
            )
            without_non_meta_struct = (
                (row_id, pending_prefix) in listed.loaded_non_meta_prefix_without_struct
                if use_same_non_meta
                else row_id in listed.loaded_non_meta_without_struct
            )
            row_struct = _row_meta_digest(row) if isinstance(row, Mapping) else None
            if (
                row_struct is not None
                and not without_non_meta_struct
                and known_struct is not None
                and (not known_struct or not _meta_digest_matches(row_struct, known_struct))
            ):
                return "keep"
            exempt, matched_pre_switch_dl = _Run._matches_cross_privacy_aside(
                row_id,
                line,
                pending_prefix,
                envelope,
                listed,
                cross_mode_at=non_meta_at,
                cross_mode_seq=non_meta_seq,
                quarantined_at=quarantined_at,
                quarantined_seq=quarantined_seq,
                row=row,
                filename=filename,
            )
            if exempt:
                return "keep"
            env_bounded_before_non_meta = (
                non_meta_seq >= 0 and 0 <= env_upper_seq < non_meta_seq
            )
            post_load_quarantined = (
                not env_bounded_before_non_meta
                and quarantined_at is not None
                and (
                    _pos_cmp((quarantined_at, quarantined_seq), (non_meta_at, non_meta_seq)) > 0
                    if matched_pre_switch_dl
                    else _pos_cmp((quarantined_at, quarantined_seq), (non_meta_at, non_meta_seq))
                    >= 0
                )
            )
            on_purpose_allowed = (
                on_purpose
                and not post_load_quarantined
                and (latest_is_non_meta or quarantined_at is not None or matched_pre_switch_dl)
            )
            outbox_non_meta_applies = same_prefix_non_meta
            if on_purpose_allowed or outbox_non_meta_applies:
                non_meta_exec_pos = _matching_struct_exec_pos(
                    row_struct,
                    listed.loaded_non_meta_struct_exec_pos.get(row_id),
                    listed.loaded_non_meta_exec_pos.get(row_id),
                )
                if outbox_non_meta_applies and _Run._has_blocking_uncertain_aside(
                    row_id, pending_prefix, listed, non_meta_exec_pos
                ):
                    return "keep"
                if co_pending:
                    return "keep"
                return "loaded"
        if (
            not on_purpose
            and pending_prefix is not None
            and pending_prefix in listed.loaded_uncertain_privacy_prefixes.get(row_id, ())
        ):
            use_same_unc = (
                (row_id, pending_prefix) in listed.loaded_uncertain_privacy_prefix_struct_digests
                or (row_id, pending_prefix) in listed.loaded_uncertain_privacy_prefix_without_struct
            )
            known_unc_struct = (
                listed.loaded_uncertain_privacy_prefix_struct_digests.get((row_id, pending_prefix))
                if use_same_unc
                else listed.loaded_uncertain_privacy_struct_digests.get(row_id)
            )
            without_unc_struct = (
                (row_id, pending_prefix) in listed.loaded_uncertain_privacy_prefix_without_struct
                if use_same_unc
                else row_id in listed.loaded_uncertain_privacy_without_struct
            )
            row_struct = _row_meta_digest(row) if isinstance(row, Mapping) else None
            struct_changed = (
                row_struct is not None
                and not without_unc_struct
                and known_unc_struct is not None
                and (
                    not known_unc_struct
                    or not _meta_digest_matches(row_struct, known_unc_struct)
                )
            )
            unc_exec_pos = _matching_struct_exec_pos(
                row_struct,
                listed.loaded_uncertain_privacy_struct_exec_pos.get(row_id),
                listed.loaded_uncertain_privacy_exec_pos.get(row_id),
            )
            blocked_uncertain = _Run._has_blocking_uncertain_aside(
                row_id,
                pending_prefix,
                listed,
                unc_exec_pos,
            )
            if struct_changed or blocked_uncertain or co_pending:
                return "keep" if pm == "metadata_only" else "project_metadata_only"
            return "loaded"
        return "keep"

    @staticmethod
    def _is_loaded(
        row_id: str,
        line: bytes | None,
        pending_prefix: str | None,
        listed: _ListedRows,
        *,
        row: Any = None,
        on_purpose: bool = False,
        envelope: Mapping[str, Any] | None = None,
        origin_at: float | None = None,
        origin_seq: int = -1,
        filename: str | None = None,
        co_pending: bool = False,
    ) -> bool:
        """Whether ``row_id`` from a pending file is already loaded under B-stem rules."""
        return (
            _Run._loaded_disposition(
                row_id,
                line,
                pending_prefix,
                listed,
                row=row,
                on_purpose=on_purpose,
                envelope=envelope,
                origin_at=origin_at,
                origin_seq=origin_seq,
                filename=filename,
                co_pending=co_pending,
            )
            == "loaded"
        )

    def _set_aside_by(
        self,
        row_id: str,
        line: bytes | None,
        pending_prefix: str | None,
        *,
        row: Any = None,
        row_metadata_only: bool | None = None,
        source_line: bytes | None = None,
    ) -> tuple[_Aside, bool] | None:
        """The listed file that has a pending row, and whether it lists this very content.

        The last batch that lists the content says where the row is. When
        none does, the pending row is another version of the event: the last
        uncertain batch with the event is returned then, if there is one.
        """
        other: _Aside | None = None
        for found in reversed(self._listed_rows().aside.get(row_id, ())):
            if found.lists(
                line,
                pending_prefix,
                row=row,
                row_metadata_only=row_metadata_only,
                source_line=source_line,
            ):
                return found, True
            if other is None and found.batch["outcome"] == "uncertain":
                other = found
        return (other, False) if other is not None else None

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
        same name and the same rows as before, for the same table. The rows
        were loaded, or they wait in the copy that was made of them, so the
        file is removed and nothing is sent. A file the manifest lists is
        left to its batch. A file with those rows for another table is a new
        file: the ids of its rows, which cover the table, are not the listed
        ones.
        A file that is sent again on purpose (a replay, or a dead-letter
        file put back by hand under the name its rows had) is not removed
        here: the screening takes its loaded rows out, and the others are
        sent. Nor is a file marked ``dry_run``: the caller decides on it.
        Nor is a file with ``pending_dead_letters``: the screening takes the
        listed rows out of it, and the caller still has rows of it to write
        to dead-letter. Nor is a file with a row that the record lists in no
        copy since then (the row was sent again, and that batch ended
        uncertain without it), nor any other file with a row of an uncertain
        batch: the screening finds out whether a copy holds what the row
        says now. Raises ``OSError`` when such a file cannot be read or
        removed now: the call then holds every file.
        """
        if not self.ended_files:
            return
        listed = {e["name"] for e in manifest["files"]} if manifest is not None else set()
        dropped = rows = loaded_rows = 0

        def match_ended(
            name: str, raw_bytes: bytes, digests: Mapping[str, Mapping[str, bool]]
        ) -> tuple[int, bool] | None:
            found = _rows_part(raw_bytes)
            if found is None or found[0].get("pending_dead_letters"):
                return None
            if "replayed_from" in found[0] or "quarantined_at" in found[0]:
                return None
            if found[0].get("dry_run"):
                return None
            row_ids = self._ids_of(found[0])
            known = digests.get(hashlib.sha256(found[1]).hexdigest())
            if row_ids is None or known is None or row_ids not in known:
                return None
            lines = _lines(found[0]["rows"])
            for row_id, line, row in zip(_split_ids(row_ids), lines, found[0]["rows"]):
                by = self._set_aside_by(row_id, line, _outbox_batch_prefix(name), row=row)
                if by is not None and by[0].batch["outcome"] == "uncertain":
                    return None
            return len(found[0]["rows"]), known[row_ids]

        try:
            for path in list(self.pending):
                digests = self.ended_files.get(path.name)
                if digests is None or path.name in listed or not _safe_name(path.name):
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
                matched = match_ended(path.name, raw, digests)
                if matched is None:
                    continue
                try:
                    claim = _move_aside(self.dest, path.name)
                except OSError as exc:
                    if _read_failure(exc) == "changed":
                        continue
                    raise
                if claim is None:
                    self.gone.add(path.name)
                    continue
                try:
                    claimed_raw = _spool._open_regular_nofollow_read(claim)
                except OSError as exc:
                    _try_give_back(claim, path.name)
                    if _read_failure(exc) == "unreadable":
                        raise
                    continue
                final_match = (
                    matched
                    if claimed_raw == raw
                    else match_ended(path.name, claimed_raw, digests)
                )
                if final_match is None:
                    restored = _give_back(claim, path.name)
                    self._note_restored(restored)
                    continue
                try:
                    _unlink(claim)
                except FileNotFoundError:
                    pass
                except OSError:
                    _try_give_back(claim, path.name)
                    raise
                self.gone.add(path.name)
                dropped += 1
                rows += final_match[0]
                if final_match[1]:
                    loaded_rows += final_match[0]
        finally:
            if dropped:
                _spool._fsync_dir(self.dest)
                self._count("files_already_handled", dropped)
                self._count("rows_already_handled", rows)
                if loaded_rows:
                    self._count("rows_already_loaded", loaded_rows)
                    self.rows_already_loaded += loaded_rows
                self.replays = None
                self.resent = None
                self.did_work = True

    def _screen(
        self,
        path: Path,
        raw: bytes,
        envelope: dict[str, Any],
        destination: Sequence[Any],
        sealing: bool = False,
        *,
        taken: set[str] | None = None,
        blocked_ids: set[str] | None = None,
        deferred_ids: set[str] | None = None,
        deferred_after_batch_ids: set[str] | None = None,
        remaining_bytes: int | None = None,
        delegated_texts: Mapping[tuple[tuple[str, str, str], str], bytes] | None = None,
        passed_over: bool = False,
    ) -> Any:
        """Take the rows the record of ended batches lists out of one pending file.

        ``raw`` are the bytes of the file and ``envelope`` what they hold.
        Returns the rows that are left, the NDJSON line of each (None for a
        row a load job should not carry) and their ids. None when the file is
        not to be sent now: no row was left and it was removed (it is in
        ``gone``), or it changed while this call worked on it, and the next
        call reads it again. A file with ``pending_dead_letters`` is never
        removed: the caller has rows of it to write to dead-letter. When no
        row is left it is written again with no rows, and three empty lists
        come back.

        A row the record lists as ``loaded`` is taken out of any file. A row
        it lists as set aside waits in its copy, and is taken out as well,
        unless the file is one that sends such rows again on purpose: a
        replay of dead-letter files, or a dead-letter file put back by hand.
        Such a file sends a row of an uncertain batch only when it is the
        copy of that batch, or a replay of it (see ``_authorizes_uncertain``):
        the job may have loaded the row, and only that copy says that
        someone has checked. From another file of that kind the row is taken
        out while a copy still holds it (see ``_places``). When none does,
        the file is the only place the row is in (the copy was replayed, and
        the rows came back in a dead-letter file of another name), and the
        row goes back to a copy (see ``_follow``).
        A row of an uncertain batch that no copy holds yet is put into its
        copy first (see ``_follow``), also one that a load job should not
        carry: insertAll must not send it either.

        All of this is about a row with the content the record lists, or of
        the same outbox batch (see ``_Aside.lists``). Another version of a
        row that failed is a new row and stays in the file. Another version
        of a row of an uncertain batch is taken out only when its own
        content is in a copy: ``_follow`` sees to that while a copy holds
        the event, and later it is a new row as well.

        ``sealing``: the file is read for a batch. When one load job carries
        the rows that are left (see ``_loadable``), duplicate same-id rows with
        identical content digests are dropped, while distinct-digest versions of
        the same ``event_id`` overflow into a deterministic sibling pending file
        (see ``_write_split_pending``) so one job never loads an event twice and
        later batches still carry each version in order. A file that insertAll
        takes keeps such a row: there a row that is refused must not have taken
        the place of a good one. When a non-``metadata_only`` structural
        correction arrives for an event already loaded in ``metadata_only``
        mode, it is projected to privacy-safe ``metadata_only`` form before
        loading, parking, or deferring (rewriting the pending file on disk even
        when deferred or batch-full so withheld payload text is never left
        behind).

        ``passed_over``: the file waits for a job of its own. Only the rows that
        are loaded are taken out. The ones that are left are not marked as
        pending next to an earlier file (``projected_co_pending_ids``), since a
        marked row is not compared with what is loaded by the time it is sent.
        A row for a copy stays in the file until it has its job.

        Raises ``OSError`` when the file cannot be read again, written or
        removed, or a copy or the record cannot be read or written: the call
        then holds every file.
        """
        rows = envelope["rows"]
        lines = _lines(rows)
        self._last_screened_env = None
        self._last_changed_paths = ()
        ids = _row_ids(destination, rows, lines)
        needs_origin = not sealing and _needs_filename_origin(envelope, path.name)
        if (
            not self.ended
            and not self.privacy_prefixes
            and not self._unsaved_prefixes
            and not sealing
            and not needs_origin
            and not delegated_texts
        ):
            return path, rows, lines, ids
        listed = self._listed_rows()
        on_purpose = "replayed_from" in envelope or "quarantined_at" in envelope
        origin_at, origin_seq = (
            self._envelope_origin(envelope, filename=path.name) if on_purpose else (None, -1)
        )
        incoming_at = origin_at if on_purpose else float(self.now())
        pending_prefix = _outbox_batch_prefix(path.name)
        dest_table = (str(destination[0]), str(destination[1]), str(destination[2]))
        keep: list[int] = []
        follow: list[_Turned] = []  # rows for a copy of their batch
        follow_indices: set[int] = set()
        places: dict[tuple[int, bool, bool], dict[str, dict[bytes, float | None]]] = {}  # see _places
        skipped_loaded = 0
        skipped_indices: set[int] = set()
        record_meta_consumed: list[tuple[str, str, str | None, bool]] = []
        shed_delegated = False
        deferred_in_loop = False
        eff_rows = list(rows)
        eff_lines = list(lines)
        projected_any = False
        prior_projected = envelope.get("projected_co_pending_ids")
        co_pending_projected_ids: set[str] = (
            {rid for rid in prior_projected if isinstance(rid, str) and rid}
            if isinstance(prior_projected, list)
            else set()
        )
        prior_proj_set = set(co_pending_projected_ids)
        active_delegated: dict[tuple[tuple[str, str, str], str], bytes] = (
            dict(delegated_texts) if delegated_texts else {}
        )
        seen_co_pending: set[str] = set()

        def _note_shed_meta(rid: str, row_obj: Any) -> None:
            if (
                not on_purpose
                and pending_prefix is not None
                and rid
                and _row_privacy_mode(row_obj) == "metadata_only"
                and rid not in listed.loaded_any
                and pending_prefix not in listed.loaded_meta_prefixes.get(rid, ())
                and pending_prefix not in listed.loaded_legacy_prefixes.get(rid, ())
            ):
                record_meta_consumed.append((rid, pending_prefix, None, False))

        superseded = _superseded_rows(envelope, destination, ids)
        for at, row_id in enumerate(ids):
            orig_row = rows[at]
            orig_line = lines[at]
            row_co_pending = bool(
                row_id and ((taken and row_id in taken) or row_id in seen_co_pending)
            )
            disp = self._loaded_disposition(
                row_id,
                orig_line,
                pending_prefix,
                listed,
                row=orig_row,
                on_purpose=on_purpose,
                envelope=envelope,
                origin_at=origin_at,
                origin_seq=origin_seq,
                filename=path.name,
                co_pending=row_co_pending,
                superseded_in_envelope=superseded[at],
            )
            if disp == "loaded":
                if (
                    not on_purpose
                    and pending_prefix is not None
                    and row_id
                    and _row_privacy_mode(orig_row) == "metadata_only"
                    and row_id not in listed.loaded_any
                    and pending_prefix not in listed.loaded_meta_prefixes.get(row_id, ())
                    and pending_prefix not in listed.loaded_legacy_prefixes.get(row_id, ())
                ):
                    record_meta_consumed.append(
                        (
                            row_id,
                            pending_prefix,
                            _row_meta_digest(orig_row) if isinstance(orig_row, Mapping) else None,
                            True,
                        )
                    )
                skipped_loaded += 1
                skipped_indices.add(at)
                continue
            projected_this = False
            if disp == "project_metadata_only":
                eff_row = self._project_metadata_only_row(orig_row)
                eff_line = _try_ndjson_line(eff_row)
                if not row_co_pending and self._should_skip_projected_row(
                    row_id, eff_row, eff_line, pending_prefix, listed, on_purpose=on_purpose
                ):
                    skipped_loaded += 1
                    skipped_indices.add(at)
                    continue
                eff_rows[at] = eff_row
                eff_lines[at] = eff_line
                projected_any = True
                projected_this = True
                if row_co_pending and row_id:
                    co_pending_projected_ids.add(row_id)
            elif (
                row_co_pending
                and row_id
                and (
                    row_id in listed.loaded_any
                    or (
                        orig_line is not None
                        and _row_digest(orig_line) in listed.loaded_digests.get(row_id, ())
                    )
                    or (
                        pending_prefix is not None
                        and pending_prefix in listed.loaded_legacy_prefixes.get(row_id, ())
                    )
                )
            ):
                co_pending_projected_ids.add(row_id)
            if deferred_in_loop:
                if row_id:
                    seen_co_pending.add(row_id)
                    active_delegated.pop((dest_table, row_id), None)
                continue
            row = eff_rows[at]
            line = eff_lines[at]
            orig_meta_flag = (
                (_row_privacy_mode(orig_row) == "metadata_only") if projected_this else None
            )
            orig_src_line = orig_line if projected_this else None
            by = self._set_aside_by(
                row_id,
                line,
                pending_prefix,
                row=row,
                row_metadata_only=orig_meta_flag,
                source_line=orig_src_line,
            )
            if by is None:
                if (
                    active_delegated
                    and row_id
                    and active_delegated.get((dest_table, row_id)) == _row_text(row, line)
                ):
                    shed_delegated = True
                    _note_shed_meta(row_id, orig_row)
                    seen_co_pending.add(row_id)
                    continue
                keep.append(at)  # in no batch, or another version of a row that failed
                if row_id:
                    seen_co_pending.add(row_id)
                    active_delegated.pop((dest_table, row_id), None)
                continue
            found, same = by
            row_is_meta = _row_privacy_mode(row) == "metadata_only"

            def _authorizes_aside(cand: _Aside) -> bool:
                if not row_is_meta and cand.metadata_only:
                    return False
                return _authorizes_uncertain(envelope, cand.batch, cand.entry)

            def _unauthorized_uncertain_blocker(
                row_text: bytes,
            ) -> tuple[bool, _Aside | None]:
                blocking_cand: _Aside | None = None
                for cand in reversed(listed.aside.get(row_id, ())):
                    if cand.batch["outcome"] != "uncertain":
                        continue
                    if _authorizes_aside(cand):
                        continue
                    check_pending = not row_is_meta and cand.metadata_only
                    where_cand = (id(cand.entry), check_pending, False)
                    if where_cand not in places:
                        places[where_cand] = self._places(
                            cand.batch,
                            cand.entry,
                            destination,
                            pending=check_pending,
                            exclude_name=path.name if check_pending else None,
                        )
                    held_cand = places[where_cand].get(row_id, {})
                    min_origin = self._min_held_origin(
                        cand.batch, cand.entry, row_id, row, incoming_at=incoming_at
                    )
                    if _held_matches_provenance(held_cand, row_text, min_origin):
                        return True, None
                    if blocking_cand is None:
                        if check_pending and _authorizes_uncertain(
                            envelope, cand.batch, cand.entry
                        ):
                            where_meta = (id(cand.entry), True, True)
                            if where_meta not in places:
                                places[where_meta] = self._places(
                                    cand.batch,
                                    cand.entry,
                                    destination,
                                    pending=True,
                                    exclude_name=path.name,
                                    metadata_only_rows=True,
                                )
                            has_blocker = bool(
                                places[where_meta].get(row_id, set()) or cand.late
                            )
                        else:
                            has_blocker = bool(held_cand or cand.late)
                        if has_blocker:
                            blocking_cand = cand
                return False, blocking_cand

            def _defer_instead_of_park(cand: _Aside) -> bool:
                return bool(
                    not row_is_meta
                    and cand.metadata_only
                    and sealing
                    and taken
                    and row_id in taken
                    and (not blocked_ids or row_id not in blocked_ids)
                )

            if found.batch["outcome"] != "uncertain":
                if on_purpose:
                    already_held, blocking = _unauthorized_uncertain_blocker(
                        _row_text(row, line)
                    )
                    if already_held:
                        continue
                    if blocking is not None:
                        if _defer_instead_of_park(blocking):
                            taken.update(r_id for r_id in ids if r_id)
                            deferred_in_loop = True
                            if row_id:
                                seen_co_pending.add(row_id)
                                active_delegated.pop((dest_table, row_id), None)
                            continue
                        follow.append(_Turned(row_id, row, line, blocking, joins=False))
                        follow_indices.add(at)
                        if row_id:
                            seen_co_pending.add(row_id)
                            active_delegated.pop((dest_table, row_id), None)
                        continue
                    if (
                        active_delegated
                        and row_id
                        and active_delegated.get((dest_table, row_id)) == _row_text(row, line)
                    ):
                        shed_delegated = True
                        _note_shed_meta(row_id, orig_row)
                        seen_co_pending.add(row_id)
                        continue
                    keep.append(at)
                    if row_id:
                        seen_co_pending.add(row_id)
                        active_delegated.pop((dest_table, row_id), None)
                continue
            if any(
                _authorizes_aside(each)
                for each in ([found] if same else listed.aside[row_id])
                if each.batch["outcome"] == "uncertain"
            ):
                already_held, blocking = _unauthorized_uncertain_blocker(
                    _row_text(row, line)
                )
                if already_held:
                    continue
                if blocking is not None:
                    if _defer_instead_of_park(blocking):
                        taken.update(r_id for r_id in ids if r_id)
                        deferred_in_loop = True
                        if row_id:
                            seen_co_pending.add(row_id)
                            active_delegated.pop((dest_table, row_id), None)
                        continue
                    follow.append(_Turned(row_id, row, line, blocking, joins=False))
                    follow_indices.add(at)
                    if row_id:
                        seen_co_pending.add(row_id)
                        active_delegated.pop((dest_table, row_id), None)
                    continue
                if (
                    active_delegated
                    and row_id
                    and active_delegated.get((dest_table, row_id)) == _row_text(row, line)
                ):
                    shed_delegated = True
                    _note_shed_meta(row_id, orig_row)
                    seen_co_pending.add(row_id)
                    continue
                keep.append(at)
                if row_id:
                    seen_co_pending.add(row_id)
                    active_delegated.pop((dest_table, row_id), None)
                continue
            turned = _Turned(row_id, row, line, found)
            if found.late and found.has_place_for(
                line,
                pending_prefix,
                row=row,
                row_metadata_only=orig_meta_flag,
                source_line=orig_src_line,
            ):
                follow.append(turned)
                follow_indices.add(at)
                if row_id:
                    seen_co_pending.add(row_id)
                    active_delegated.pop((dest_table, row_id), None)
                continue
            # A row the hook wrote again is not looked for in the pending files.
            where = (id(found.entry), on_purpose or not same, False)
            if where not in places:
                places[where] = self._places(
                    found.batch,
                    found.entry,
                    destination,
                    pending=where[1],
                    exclude_name=path.name if where[1] else None,
                )
            held = places[where].get(row_id, {})
            same_min_origin = self._min_held_origin(
                found.batch, found.entry, row_id, row, incoming_at=incoming_at
            )
            if _held_matches_provenance(held, turned.text, same_min_origin):
                continue
            if same:
                # In no copy as it is. The hook makes no copy again of a row whose copy was
                # dealt with, but one that another version has the place of is kept.
                if on_purpose or (held and not found.shares_batch(pending_prefix)):
                    follow.append(dataclasses.replace(turned, again=not held, joins=not held))
                    follow_indices.add(at)
                    if row_id:
                        seen_co_pending.add(row_id)
                        active_delegated.pop((dest_table, row_id), None)
            else:
                blocking_cand: _Aside | None = None
                already_held = False
                for cand in reversed(listed.aside.get(row_id, ())):
                    if cand.batch["outcome"] != "uncertain":
                        continue
                    where_cand = (id(cand.entry), True, False)
                    if where_cand not in places:
                        places[where_cand] = self._places(
                            cand.batch,
                            cand.entry,
                            destination,
                            pending=True,
                            exclude_name=path.name,
                        )
                    held_cand = places[where_cand].get(row_id, {})
                    cand_min_origin = self._min_held_origin(
                        cand.batch, cand.entry, row_id, row, incoming_at=incoming_at
                    )
                    if _held_matches_provenance(held_cand, turned.text, cand_min_origin):
                        already_held = True
                        break
                    if blocking_cand is None:
                        if (
                            not row_is_meta
                            and cand.metadata_only
                            and _authorizes_uncertain(envelope, cand.batch, cand.entry)
                        ):
                            where_meta = (id(cand.entry), True, True)
                            if where_meta not in places:
                                places[where_meta] = self._places(
                                    cand.batch,
                                    cand.entry,
                                    destination,
                                    pending=True,
                                    exclude_name=path.name,
                                    metadata_only_rows=True,
                                )
                            has_blocker = bool(
                                places[where_meta].get(row_id, set()) or cand.late
                            )
                        else:
                            has_blocker = bool(held_cand or cand.late or line is None)
                        if has_blocker:
                            blocking_cand = cand
                if already_held:
                    continue
                if blocking_cand is not None:
                    if _defer_instead_of_park(blocking_cand):
                        taken.update(r_id for r_id in ids if r_id)
                        deferred_in_loop = True
                        if row_id:
                            seen_co_pending.add(row_id)
                            active_delegated.pop((dest_table, row_id), None)
                        continue
                    follow.append(dataclasses.replace(turned, found=blocking_cand, joins=False))
                    follow_indices.add(at)
                    if row_id:
                        seen_co_pending.add(row_id)
                        active_delegated.pop((dest_table, row_id), None)
                else:
                    if (
                        active_delegated
                        and row_id
                        and active_delegated.get((dest_table, row_id)) == _row_text(row, line)
                    ):
                        shed_delegated = True
                        _note_shed_meta(row_id, orig_row)
                        seen_co_pending.add(row_id)
                        continue
                    keep.append(at)  # every uncertain row was dealt with: this version is a new row
                    if row_id:
                        seen_co_pending.add(row_id)
                        active_delegated.pop((dest_table, row_id), None)
        if passed_over:
            co_pending_projected_ids = set(prior_proj_set)
            if follow:
                keep = sorted(set(keep) | follow_indices)
                follow = []
        if deferred_in_loop:
            deferred_keep = [at for at in range(len(rows)) if at not in skipped_indices]
            new_co_pending_marked = bool(
                {
                    ids[at]
                    for at in deferred_keep
                    if ids[at] and ids[at] in co_pending_projected_ids
                }
                - prior_proj_set
            )
            deferred_watermark_advanced = (
                bool(co_pending_projected_ids)
                and bool(self.ended)
                and envelope.get("projected_after_job_id") != self.ended[-1]["job_id"]
            )
            if (
                not projected_any
                and not skipped_indices
                and not new_co_pending_marked
                and not deferred_watermark_advanced
            ):
                return _DEFERRED
            follow = []
            keep = deferred_keep
            overflow: list[int] = []
            defer_after_rewrite: Any = _DEFERRED
        else:
            overflow = []
            if sealing and _loadable([eff_lines[at] for at in keep]):
                seen_ids: set[str] = set()  # the ids of the rows kept so far
                last_digest_by_id: dict[str, str] = {}
                once: list[int] = []
                for at in keep:
                    row_id = ids[at]
                    line = eff_lines[at]
                    assert line is not None
                    if not row_id:
                        once.append(at)
                        continue
                    digest = _row_digest(line)
                    if last_digest_by_id.get(row_id) == digest:
                        continue
                    last_digest_by_id[row_id] = digest
                    if row_id not in seen_ids:
                        seen_ids.add(row_id)
                        once.append(at)
                    else:
                        overflow.append(at)
                keep = once
            new_co_pending_marked = bool(
                {
                    ids[at]
                    for at in keep
                    if ids[at] and ids[at] in co_pending_projected_ids
                }
                - prior_proj_set
            ) or bool(
                {
                    ids[at]
                    for at in overflow
                    if ids[at] and ids[at] in co_pending_projected_ids
                }
                - prior_proj_set
            )
            defer_after_rewrite = None
            if sealing and keep and _loadable([eff_lines[at] for at in keep]):
                if taken and any(ids[at] and ids[at] in taken for at in keep):
                    taken.update(ids[at] for at in keep if ids[at])
                    taken_watermark_advanced = (
                        bool(co_pending_projected_ids)
                        and bool(self.ended)
                        and envelope.get("projected_after_job_id") != self.ended[-1]["job_id"]
                    )
                    if (
                        not shed_delegated
                        and not skipped_indices
                        and not projected_any
                        and not new_co_pending_marked
                        and not taken_watermark_advanced
                    ):
                        return _DEFERRED
                    defer_after_rewrite = _DEFERRED
                elif remaining_bytes is not None:
                    part_bytes = sum(
                        len(eff_lines[at]) for at in keep if eff_lines[at] is not None
                    )
                    if part_bytes > remaining_bytes:
                        batch_full_watermark_advanced = (
                            bool(co_pending_projected_ids)
                            and bool(self.ended)
                            and envelope.get("projected_after_job_id") != self.ended[-1]["job_id"]
                        )
                        if (
                            not shed_delegated
                            and not skipped_indices
                            and not projected_any
                            and not new_co_pending_marked
                            and not batch_full_watermark_advanced
                        ):
                            return _BATCH_FULL
                        defer_after_rewrite = _BATCH_FULL
            if defer_after_rewrite is not None and overflow:
                keep = sorted(keep + overflow)
                overflow = []
        prior_after_job = envelope.get("projected_after_job_id")
        latest_ended_job = self.ended[-1]["job_id"] if self.ended else ""
        watermark_advanced = (
            bool(co_pending_projected_ids)
            and bool(latest_ended_job)
            and prior_after_job != latest_ended_job
            and (
                deferred_in_loop
                or defer_after_rewrite is not None
                or new_co_pending_marked
            )
        )
        if (
            len(keep) == len(rows)
            and not needs_origin
            and not projected_any
            and not new_co_pending_marked
            and not watermark_advanced
        ):
            return path, rows, lines, ids
        if new_co_pending_marked or watermark_advanced or not isinstance(prior_after_job, str):
            proj_after_job_id = latest_ended_job
        else:
            proj_after_job_id = prior_after_job
        if record_meta_consumed:
            if not self._still_holds(path, raw):
                return self._changed_paths(path)
            self._record_metadata_only_prefixes(record_meta_consumed)
        followed = 0
        if follow:
            followed = self._follow(envelope, destination, follow, exclude_name=path.name)
        split_written: list[Path] = []
        create_split: Callable[[], tuple[Path, bool]] | None = None
        if overflow:
            try:
                src_st = os.lstat(path)
            except FileNotFoundError:
                return self._changed_paths(path)
            except OSError:
                src_st = None
            overflow_rows = [eff_rows[at] for at in overflow]
            split_proj_ids = {
                ids[at] for at in overflow if ids[at] and ids[at] in co_pending_projected_ids
            }

            def _create_split() -> tuple[Path, bool]:
                split_path, created = self._write_split_pending(
                    path,
                    envelope,
                    overflow_rows,
                    src_st,
                    projected_co_pending_ids=split_proj_ids,
                    projected_after_job_id=proj_after_job_id if split_proj_ids else None,
                )
                split_written.append(split_path)
                return split_path, created

            create_split = _create_split
        stays = bool(envelope.get("pending_dead_letters"))
        left = [eff_rows[at] for at in keep]
        published_path = path
        if keep or stays:
            rewritten_env = _with_filename_origin(envelope, path.name, left)
            if overflow and envelope.get("transcript_import") is True:
                existing_sup = envelope.get("superseded_event_ids")
                superseded_ids = {
                    ev
                    for ev in (existing_sup if isinstance(existing_sup, list) else ())
                    if isinstance(ev, str) and ev
                }
                for at in overflow:
                    row = eff_rows[at]
                    ev = row.get("event_id") if isinstance(row, Mapping) else None
                    if isinstance(ev, str) and ev:
                        superseded_ids.add(ev)
                if superseded_ids:
                    rewritten_env["superseded_event_ids"] = sorted(superseded_ids)
            kept_proj_ids = {
                ids[at] for at in keep if ids[at] and ids[at] in co_pending_projected_ids
            }
            if kept_proj_ids:
                rewritten_env["projected_co_pending_ids"] = sorted(kept_proj_ids)
                rewritten_env["projected_after_job_id"] = proj_after_job_id
            else:
                rewritten_env.pop("projected_co_pending_ids", None)
                rewritten_env.pop("projected_after_job_id", None)
            restored_paths: list[Path] = []
            prev_sink = getattr(_REWRITE_RESTORED, "paths", None)
            _REWRITE_RESTORED.paths = restored_paths
            try:
                if create_split is not None:
                    published = _rewrite_pending(
                        self.dest,
                        path.name,
                        rewritten_env,
                        raw,
                        before_replace=create_split,
                    )
                else:
                    published = _rewrite_pending(self.dest, path.name, rewritten_env, raw)
            except OSError:
                for restored in restored_paths:
                    if os.path.lexists(restored):
                        self._note_restored(restored)
                raise
            finally:
                _REWRITE_RESTORED.paths = prev_sink
            if split_written:
                self._note_restored(split_written[0])
                if deferred_ids is not None:
                    deferred_ids.update(ids[at] for at in overflow if ids[at])
                if deferred_after_batch_ids is not None:
                    deferred_after_batch_ids.update(ids[at] for at in overflow if ids[at])
            if published is None:
                return self._changed_paths(path, (*restored_paths, *split_written))
            self._last_screened_env = rewritten_env
            published_path = published
            if published_path != path:
                if os.path.lexists(path):
                    self._note_restored(path)
                    self.visited.discard(path.name)
                    self._changed()
                else:
                    self.gone.add(path.name)
                self._note_restored(published_path)
                self.visited.add(published_path.name)
                self.relocated_from[published_path.name] = self.relocated_from.get(
                    path.name, path.name
                )
        else:
            try:
                claim = _move_aside(self.dest, path.name)
            except OSError as exc:
                if _read_failure(exc) == "changed":
                    return self._changed_paths(path)
                raise
            if claim is None:
                return self._changed_paths(path)
            try:
                claimed_raw = _spool._open_regular_nofollow_read(claim)
            except OSError as exc:
                restored = _try_give_back(claim, path.name)
                if _read_failure(exc) == "unreadable":
                    if restored is not None and os.path.lexists(restored):
                        self._note_restored(restored)
                    raise
                return self._changed_paths(path, (restored,) if restored is not None else ())
            if claimed_raw != raw:
                restored = _give_back(claim, path.name)
                return self._changed_paths(path, (restored,))
            try:
                _unlink(claim)
            except FileNotFoundError:
                pass
            except OSError:
                restored = _try_give_back(claim, path.name)
                if restored is not None and os.path.lexists(restored):
                    self._note_restored(restored)
                raise
            _spool._fsync_dir(self.dest)
            self.gone.add(path.name)
            self._count("files_already_handled", 1)
        # ``followed`` can be more than the rows of this file: see _follow.
        self._count(
            "rows_already_handled", max(0, len(rows) - len(keep) - followed - len(overflow))
        )
        if skipped_loaded:
            self._count("rows_already_loaded", skipped_loaded)
            self.rows_already_loaded += skipped_loaded
        self.replays = None
        self.resent = None
        self.did_work = True
        if not keep and not stays:
            return None
        if defer_after_rewrite is _DEFERRED:
            return _DeferredPath(published_path)
        if defer_after_rewrite is _BATCH_FULL:
            return _BatchFullPath(published_path)
        return published_path, left, [eff_lines[at] for at in keep], [ids[at] for at in keep]

    def _write_split_pending(
        self,
        path: Path,
        envelope: Mapping[str, Any],
        overflow_rows: list[Any],
        st: os.stat_result | None,
        *,
        projected_co_pending_ids: Collection[str] | None = None,
        projected_after_job_id: str | None = None,
    ) -> tuple[Path, bool]:
        """Write distinct-digest overflow rows into a deterministic pending sibling file.

        Returns ``(split_path, created)`` where ``created`` is ``False`` if an
        identical file already existed at ``split_path``.
        """
        _spool.ensure_secure_dir(self.dest, root_boundary=self.dest)
        split_env = _with_filename_origin(
            envelope, path.name, overflow_rows, strip_pending_dead_letters=True
        )
        if projected_co_pending_ids:
            split_env["projected_co_pending_ids"] = sorted(projected_co_pending_ids)
            if projected_after_job_id is not None:
                split_env["projected_after_job_id"] = projected_after_job_id
        else:
            split_env.pop("projected_co_pending_ids", None)
            split_env.pop("projected_after_job_id", None)
        payload = _envelope_bytes(split_env)
        digest = hashlib.sha256(payload).hexdigest()
        outbox_prefix = _outbox_batch_prefix(path.name)
        is_replay = outbox_prefix is None and path.name.startswith(_REPLAY_PREFIX)
        base, next_seq, chunk_anchor, is_compact_outbox = _split_stem_and_seq(path.name)
        seq_tag = f"{next_seq:04d}" if next_seq < 10000 else f"z{next_seq:08d}"
        base_stem = (
            base.encode("utf-8", "surrogatepass")[:160].decode("utf-8", "ignore") or "s"
        )
        if is_replay:
            candidates = []
            replay_bases: list[str] = []
            raw_stem = path.name[:-5] if path.name.endswith(".json") else path.name
            if _REPLAY_COMPACT_SPLIT_RE.match(raw_stem) is None:
                if base.startswith(_REPLAY_PREFIX):
                    replay_bases.append(base)
                clipped = base.encode("utf-8", "surrogatepass")[:160].decode("utf-8", "ignore")
                if clipped.startswith(_REPLAY_PREFIX) and clipped not in replay_bases:
                    replay_bases.append(clipped)
            for replay_base in replay_bases:
                for cand in (
                    f"{replay_base}.s-{seq_tag}-{digest[:16]}.json",
                    f"{replay_base}.s-{seq_tag}-{digest[:8]}.json",
                    f"{replay_base}.s-{seq_tag}-{digest[:4]}.json",
                ):
                    if _outbox_batch_prefix(cand) is None:
                        candidates.append(cand)
            candidates.extend(
                (
                    f"{_REPLAY_PREFIX}s-{seq_tag}-{digest[:16]}.json",
                    f"{_REPLAY_PREFIX}s-{seq_tag}-{digest[:8]}.json",
                    f"{_REPLAY_PREFIX}s-{seq_tag}-{digest[:4]}.json",
                    f"{_REPLAY_PREFIX}s-{digest[:16]}.json",
                    f"{_REPLAY_PREFIX}s-{digest[:8]}.json",
                    f"{_REPLAY_PREFIX}s-{digest[:4]}.json",
                )
            )
        elif outbox_prefix is not None:
            candidates = []
            if not is_compact_outbox:
                candidates.extend(
                    (
                        f"{base}.s-{seq_tag}-{digest[:16]}.json",
                        f"{base}.s-{seq_tag}-{digest[:8]}.json",
                        f"{base}.s-{seq_tag}-{digest[:4]}.json",
                    )
                )
            if chunk_anchor is not None:
                if is_compact_outbox:
                    candidates.append(f"{chunk_anchor}-s{seq_tag}-{digest[:16]}.json")
                candidates.extend(
                    (
                        f"{chunk_anchor}-s{seq_tag}-{digest[:8]}.json",
                        f"{chunk_anchor}-s{seq_tag}-{digest[:4]}.json",
                    )
                )
            candidates.extend(
                (
                    f"{outbox_prefix}-s{digest[:16]}.json",
                    f"{outbox_prefix}-s{digest[:8]}.json",
                    f"{outbox_prefix}-s{digest[:4]}.json",
                    f"s-{digest[:8]}.json",
                    f"s-{digest[:4]}.json",
                )
            )
        else:
            non_outbox_bases = [base] if base else []
            if base_stem not in non_outbox_bases:
                non_outbox_bases.append(base_stem)
            candidates = []
            for stem_cand in non_outbox_bases:
                candidates.extend(
                    (
                        f"{stem_cand}.s-{seq_tag}-{digest[:16]}.json",
                        f"{stem_cand}.s-{seq_tag}-{digest[:8]}.json",
                        f"{stem_cand}.s-{seq_tag}-{digest[:4]}.json",
                    )
                )
            candidates.extend(
                (
                    f"s-{digest[:8]}.json",
                    f"s-{digest[:4]}.json",
                )
            )
        for name in candidates:
            target = self.dest / name
            if os.path.lexists(target):
                try:
                    if _spool._open_regular_nofollow_read(target) == payload:
                        return target, False
                except OSError:
                    pass
                continue
            try:
                _spool._write_bytes_atomic(self.dest, name, payload)
            except OSError as exc:
                if (
                    isinstance(exc, FileNotFoundError) or exc.errno == errno.ENAMETOOLONG
                ) and os.path.lexists(self.dest):
                    continue
                raise
            if st is not None:
                try:
                    os.utime(target, ns=(st.st_atime_ns, st.st_mtime_ns))
                except OSError:
                    pass
            return target, True
        for _ in range(8):
            if is_replay:
                rand_list: list[str] = []
                for replay_base in replay_bases:
                    cand = f"{replay_base}.s-{seq_tag}-{secrets.token_hex(4)}.json"
                    if _outbox_batch_prefix(cand) is None:
                        rand_list.append(cand)
                rand_list.extend(
                    (
                        f"{_REPLAY_PREFIX}s-{seq_tag}-{secrets.token_hex(4)}.json",
                        f"{_REPLAY_PREFIX}s-{secrets.token_hex(4)}.json",
                        f"{_REPLAY_PREFIX}s-{secrets.token_hex(2)}.json",
                    )
                )
                random_names: tuple[str, ...] = tuple(rand_list)
            elif outbox_prefix is not None:
                rand_list = []
                if not is_compact_outbox:
                    rand_list.append(f"{base}.s-{seq_tag}-{secrets.token_hex(4)}.json")
                if chunk_anchor is not None:
                    rand_list.append(f"{chunk_anchor}-s{seq_tag}-{secrets.token_hex(4)}.json")
                rand_list.extend(
                    (
                        f"{outbox_prefix}-s{secrets.token_hex(4)}.json",
                        f"s-{secrets.token_hex(4)}.json",
                        f"s-{secrets.token_hex(2)}.json",
                    )
                )
                random_names = tuple(rand_list)
            else:
                rand_list = [
                    f"{stem_cand}.s-{seq_tag}-{secrets.token_hex(4)}.json"
                    for stem_cand in non_outbox_bases
                ]
                rand_list.extend(
                    (
                        f"s-{secrets.token_hex(4)}.json",
                        f"s-{secrets.token_hex(2)}.json",
                    )
                )
                random_names = tuple(rand_list)
            for name in random_names:
                target = self.dest / name
                if os.path.lexists(target):
                    continue
                try:
                    _spool._write_bytes_atomic(self.dest, name, payload)
                except OSError as exc:
                    if (
                        isinstance(exc, FileNotFoundError) or exc.errno == errno.ENAMETOOLONG
                    ) and os.path.lexists(self.dest):
                        continue
                    raise
                if st is not None:
                    try:
                        os.utime(target, ns=(st.st_atime_ns, st.st_mtime_ns))
                    except OSError:
                        pass
                return target, True
        raise OSError(errno.EEXIST, f"Could not write split pending file for {path}")

    def _follow(
        self,
        envelope: Mapping[str, Any],
        destination: Sequence[Any],
        rows: Sequence[_Turned],
        *,
        exclude_name: str | None = None,
    ) -> int:
        """Put rows of an uncertain batch that turn up after it was listed into its copies.

        The record lists every row of such a batch, also the ones that were
        in no file when it ended: the hook had not written them again yet.
        Its job may have loaded them, so they must not go into a new job,
        and not through insertAll either; and it may not have, so they must
        not be lost. Each one joins the copy of the file it was sealed in
        (see ``_join``), with the job the record names, in the form it has
        now: also a row that no load job carries (it has ``content_parts``).
        ``rows`` are the ones of the pending file ``envelope``, each with the
        batch and the listed file it belongs to.

        The record then lists the rows as copied (see ``_list_copied``): the
        same row, written once more, is taken out of its file from then on
        and makes no copy again, whatever became of this copy in the
        meantime. The order is the one of ``_set_aside``: the copy, the
        record, and then the caller writes the pending file again.

        A row can come here a second time: the record lists it as copied,
        its copy was replayed, and it is back in a file that is sent again
        on purpose and is not that copy, with no copy left that holds it
        (see ``_screen``). It gets a place in a copy again, the record
        stays as it is, and the row counts as one a copy got now.

        The caller removes each of ``rows`` from its file. So one whose
        content got no place there (it is another version of the event, or
        another version has the place) goes to a copy of its own: see
        ``_park_other``.

        Returns how many rows the record lists as copied now and did not
        before, and how many came a second time; they count in
        ``rows_uncertain``. The first is each row a copy
        got now, and each row an earlier call put into a copy without
        coming as far as the record, also one that was in no pending file
        this time. Raises ``OSError`` when a copy or the record cannot be
        read or written.
        """
        groups: dict[int, list[_Turned]] = {}  # one for a listed file
        for turned in rows:
            groups.setdefault(id(turned.found.entry), []).append(turned)
        grown = 0
        for group in groups.values():
            batch, entry = group[0].found.batch, group[0].found.entry
            m = {
                "state": "uncertain",
                "job_id": batch["job_id"],
                "job_project": batch.get("job_project", ""),
                "location": batch.get("location", ""),
                "destination": dict(zip(("project", "dataset", "table"), destination)),
            }
            more: dict[str, list[tuple[Any, bytes | None, Mapping[str, Any]]]] = {}
            for turned in group:
                if turned.joins:
                    more.setdefault(turned.row_id, []).append((turned.row, turned.line, envelope))
            if more:
                held = self._held(m, entry)
                reason = held[1].get("reason") if held is not None else None
                if not (isinstance(reason, str) and reason):
                    reason = (
                        f"load_job_outcome_unknown: job {batch['job_id']} may have loaded these "
                        "rows; check the job before a replay"
                    )
                added_ids: list[str] = []
                copied, wrote = self._join(m, entry, reason, held, more, added_out=added_ids)
                self.did_work = self.did_work or wrote
                if "copied" in entry:
                    grown += self._list_copied(entry, copied)
                # Rows already listed as copied that came a second time and got a copy again.
                again = {turned.row_id for turned in group if turned.again}
                grown += sum(1 for row_id in added_ids if row_id in again)
            grown += self._park_other(
                m, batch, entry, envelope, destination, group, exclude_name=exclude_name
            )
        self._count("rows_uncertain", grown)
        return grown

    def _park_other(
        self,
        m: Mapping[str, Any],
        batch: Mapping[str, Any],
        entry: Mapping[str, Any],
        envelope: Mapping[str, Any],
        destination: Sequence[Any],
        rows: Sequence[_Turned],
        *,
        exclude_name: str | None = None,
    ) -> int:
        """Write the rows whose content is in no copy yet into a file of their own.

        The job may have loaded one version of an event, and a row of
        ``rows`` is another one: it was not in that job, and it is the only
        one of its content. It waits in :func:`uncertain_dir` as well, until
        someone has checked the job. The file names the job, so a replay of
        it is sent, and it has the name of no copy of ``entry``: it takes no
        place there. The name comes from the rows, so that a call made again
        writes no second file. Returns how many rows it wrote. Raises
        ``OSError`` as ``_places`` does, or when the file cannot be written.
        """
        now = float(self.now())
        on_purpose = "replayed_from" in envelope or "quarantined_at" in envelope
        env_origin = (
            self._envelope_origin(envelope, filename=exclude_name)[0] if on_purpose else None
        )
        parked_at = min(now, env_origin) if env_origin is not None else now
        held = self._places(batch, entry, destination, exclude_name=exclude_name)
        layers: list[list[tuple[str, bytes, Any]]] = []
        layer_ids: list[set[str]] = []
        seen_texts: set[bytes] = set()
        for turned in rows:
            text = turned.text
            min_origin = self._min_held_origin(
                batch, entry, turned.row_id, turned.row, incoming_at=parked_at
            )
            if (
                _held_matches_provenance(held.get(turned.row_id, {}), text, min_origin)
                or text in seen_texts
            ):
                continue
            seen_texts.add(text)
            placed = False
            for idx, used_ids in enumerate(layer_ids):
                if not turned.row_id or turned.row_id not in used_ids:
                    layers[idx].append((turned.row_id, text, turned.row))
                    if turned.row_id:
                        used_ids.add(turned.row_id)
                    placed = True
                    break
            if not placed:
                layers.append([(turned.row_id, text, turned.row)])
                layer_ids.append({turned.row_id} if turned.row_id else set())
        if not layers:
            return 0
        reason = (
            f"load_job_outcome_unknown: job {m['job_id']} may have loaded another version of "
            "these rows; check the job before a replay"
        )
        folder = uncertain_dir(self.dest)
        _spool.ensure_secure_dir(folder, root_boundary=self.dest)
        ts_ns = int(round(max(0.0, float(parked_at)) * 1_000_000_000))
        ts_prefix = f"lu-{ts_ns:020d}-"
        next_order = 0
        try:
            for existing_name in os.listdir(folder):
                if not existing_name.startswith(ts_prefix):
                    continue
                match = _PARKED_LU_NS_RE.match(existing_name)
                if match is not None:
                    existing_order = int(match.group(2)) if match.group(2) is not None else 0
                    if existing_order >= next_order:
                        next_order = existing_order + 1
        except OSError:
            pass
        for layer_idx, layer in enumerate(layers):
            part = {
                "name": entry["name"],
                "rows_sha256": hashlib.sha256(b"".join(text for _, text, _ in layer)).hexdigest(),
            }
            _write_uncertain(
                folder,
                _parked_uncertain_name(
                    part, m["job_id"], parked_at, order=next_order + layer_idx
                ),
                _uncertain_envelope(
                    envelope,
                    [row for _, _, row in layer],
                    reason,
                    parked_at,
                    m,
                    part,
                    source_name=exclude_name,
                    origin_at=env_origin,
                ),
            )
        self.did_work = True
        return len(seen_texts)

    def _list_copied(self, entry: Mapping[str, Any], copied: str) -> int:
        """List rows of a file of an ended uncertain batch as copied; returns how many more.

        ``entry`` is the listed file (it has ``copied``), and ``copied`` the
        ids of its rows that have a place now (see ``_join``). The record
        keeps what it listed before: a row that was in a copy once is not
        waited for again when that copy was moved or removed. So the file
        then lists each id as often as it did, or as ``copied`` has it if
        that is more; a file with every row copied has the key no longer.
        Nothing is written when no row is new. Raises ``OSError`` when the
        record cannot be written.
        """
        was = collections.Counter(_split_ids(entry["copied"]))
        now = was | collections.Counter(_split_ids(copied))
        grown = sum(now.values()) - sum(was.values())
        if not grown:
            return 0
        ids = []
        for row_id in _split_ids(entry["row_ids"]):  # in the order of the sealed file
            if now[row_id] > 0:
                now[row_id] -= 1
                ids.append(row_id)
        listed = {key: value for key, value in entry.items() if key != "copied"}
        if len(ids) < entry["rows"]:
            listed["copied"] = "".join(ids)
        batches = [
            dict(batch, files=[listed if e is entry else e for e in batch["files"]])
            for batch in self.ended
        ]
        payload = self._completed_payload(batches)
        _save_completed(self.dest, payload)
        self._index(
            batches,
            payload.get("metadata_only_prefixes") or {},
            payload.get("streamed_after") or {},
        )
        self.did_work = True
        return grown

    def _min_held_origin(
        self,
        batch: Mapping[str, Any],
        entry: Mapping[str, Any],
        row_id: str,
        row: Any,
        *,
        incoming_at: float | None,
    ) -> float | None:
        """Earliest origin timestamp a held copy must have to stand in for ``row``."""
        row_is_meta = _row_privacy_mode(row) == "metadata_only"
        listed = self._listed_rows()
        cross_loaded_at = (
            listed.loaded_non_metadata_only_at.get(row_id)
            if row_is_meta
            else listed.loaded_metadata_only_at.get(row_id)
        )
        cand_completed_at = float(batch["completed_at"])
        cand_origin = entry.get("origin_at")
        cand_at = (
            min(cand_completed_at, float(cand_origin))
            if _is_finite(cand_origin)
            else cand_completed_at
        )
        thresholds: list[float] = []
        cand_privacy_known = "metadata_only_ids" in entry
        cand_is_meta = cand_privacy_known and row_id in set(
            _split_ids(entry["metadata_only_ids"])
        )
        if cand_privacy_known and cand_is_meta != row_is_meta:
            if incoming_at is None or incoming_at >= cand_at:
                thresholds.append(cand_at)
        if cross_loaded_at is not None and (incoming_at is None or incoming_at >= cross_loaded_at):
            thresholds.append(cross_loaded_at)
        return max(thresholds) if thresholds else None

    def _places(
        self,
        batch: Mapping[str, Any],
        entry: Mapping[str, Any],
        destination: Sequence[Any],
        *,
        pending: bool = True,
        exclude_name: str | None = None,
        metadata_only_rows: bool = False,
    ) -> dict[str, dict[bytes, float | None]]:
        """The rows of an uncertain batch that a copy holds now: content -> newest origin, by id.

        ``entry`` is the listed file, and the content is given as
        ``_row_text`` gives it: another version of a row is another row. A
        copy names the job (it has its ``job_id``, or came from a file that
        had it: see ``_authorizes_uncertain``), under whatever name. It can
        be in :func:`uncertain_dir`; in dead-letter, where it waits for a
        replay once it was moved, or where its rows went when insertAll
        refused them; or in the pending files again: a replay of it, or the
        copy itself, put back by hand. Each of them sends its rows again, or
        waits for someone to say so. A row in none of them has no copy any
        more: the copy was replayed or removed, and what became of the rows
        then is not known here. With ``pending`` false the pending files are
        not looked at. Raises ``OSError`` when a copy or a pending file
        cannot be read now: nothing is decided from what is there then.
        """
        job_id = batch["job_id"]
        dest_key = tuple(destination[:3])
        held: list[tuple[str, dict[str, Any]]] = []
        for folder in (uncertain_dir(self.dest), _spool.dead_letter_dir(self.dest)):
            try:
                _check_copy_dir(folder)
                names = sorted(os.listdir(folder))
            except OSError as exc:
                if _vanished(exc):
                    continue
                raise
            for name in names:
                if not _spool._is_pending_filename(name):
                    continue
                try:
                    raw = _read_copy(folder / name)
                except OSError as exc:
                    if _vanished(exc) or (
                        # A link, or a file of another user: no replay reads it either.
                        _read_failure(exc) == "changed"
                        and not _is_uncertain_copy_name(name, entry, job_id)
                    ):
                        continue
                    raise
                envelope = _parse_object(raw)
                if (
                    envelope is not None
                    and not envelope.get("dry_run")
                    and (
                        envelope.get("job_id") == job_id
                        or _authorizes_uncertain(envelope, batch, entry)
                    )
                ):
                    env_dest = self._destination(envelope)
                    if env_dest is not None and tuple(env_dest[:3]) == dest_key:
                        held.append((name, envelope))
        for name, raw in self._resent() if pending else ():
            if name in self.gone or (exclude_name is not None and name == exclude_name):
                continue
            envelope = _parse_object(raw)
            if envelope is None or not _authorizes_uncertain(envelope, batch, entry):
                continue
            env_dest = self._destination(envelope)
            if env_dest is None or tuple(env_dest[:3]) != dest_key:
                continue
            held.append((name, envelope))
        places: dict[str, dict[bytes, float | None]] = {}
        for name, envelope in held:
            copy_origin = self._envelope_origin(envelope, filename=name)[0]
            groups = [envelope]
            waiting = envelope.get("pending_dead_letters")
            if isinstance(waiting, list):
                groups.extend(group for group in waiting if isinstance(group, dict))
            for group in groups:
                rows = group.get("rows")
                if not isinstance(rows, list):
                    continue
                lines = _lines(rows)
                for row, line, row_id in zip(rows, lines, _row_ids(destination, rows, lines)):
                    if not row_id:
                        continue
                    if metadata_only_rows and _row_privacy_mode(row) != "metadata_only":
                        continue
                    text = _row_text(row, line)
                    by_text = places.setdefault(row_id, {})
                    if text not in by_text:
                        by_text[text] = copy_origin
                    elif copy_origin is not None:
                        prev = by_text[text]
                        by_text[text] = copy_origin if prev is None else max(prev, copy_origin)
        return places

    def _changed(self) -> None:
        """A pending file changed while this call worked on it: the next call reads it again."""
        self.replays = None
        self.resent = None
        self._wait(self.monotonic(), waiting=True)

    def _changed_paths(self, path: Path, restored: Sequence[Path] = ()) -> None:
        """Record concurrent change or relocation of ``path`` so callers keep replacements ahead."""
        self._changed()
        origin = self.relocated_from.get(path.name, path.name)
        kept: list[Path] = []
        seen_names: set[str] = set()
        path_exists = os.path.lexists(path)
        if path_exists:
            self._note_restored(path)
            self.visited.discard(path.name)
            kept.append(path)
            seen_names.add(path.name)
        for cand in restored:
            if cand.name in seen_names:
                continue
            if os.path.lexists(cand):
                self._note_restored(cand)
                self.visited.discard(cand.name)
                if cand != path:
                    self.relocated_from[cand.name] = origin
                kept.append(cand)
                seen_names.add(cand.name)
        if not path_exists and kept:
            self.gone.add(path.name)
        kept.sort(key=lambda p: p.name)
        self._last_changed_paths = tuple(kept)
        return None

    def _still_holds(self, path: Path, raw: bytes) -> bool:
        """Whether the pending file is there with the bytes ``raw``; raises ``OSError``
        when that cannot be read now."""
        try:
            return _spool._open_regular_nofollow_read(path) == raw
        except OSError as exc:
            if _read_failure(exc) == "unreadable":
                raise
            return False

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
        co_pending: set[str] = set(in_flight)
        delegate: list[Path] = []
        seen_delegate: set[str] = set()
        waits: set[str] = set()
        for path in paths:
            name = path.name
            if name in held or name in self.gone or name in seen_delegate:
                continue
            if (
                self.ended
                or self.privacy_prefixes
                or in_flight
                or _outbox_batch_prefix(name) is not None
            ):
                ready, wait_name = self._may_send(path, in_flight, co_pending=co_pending)
                if ready is None:
                    if wait_name is not None and wait_name not in self.gone:
                        waits.add(wait_name)
                    continue
                if ready.name not in seen_delegate:
                    seen_delegate.add(ready.name)
                    delegate.append(ready)
            else:
                seen_delegate.add(name)
                delegate.append(path)
        return tuple(delegate), frozenset(waits)

    def _mark_unscreened_outbox(self, name: str) -> None:
        pfx = _outbox_batch_prefix(name)
        if pfx is None:
            return
        self._unscreened_outbox_prefixes.add(pfx)
        for cached_name in [k for k in self.delegated_digests if _outbox_batch_prefix(k) == pfx]:
            self.delegated_digests.pop(cached_name, None)

    def _may_send(
        self,
        path: Path,
        in_flight: set[str],
        *,
        co_pending: set[str] | None = None,
    ) -> tuple[Path | None, str | None]:
        """Screen one file insertAll is to take.

        Returns ``(ready_path, None)`` when ready to send, ``(None, None)``
        when removed or vanished, or ``(None, wait_name)`` when ``wait_name``
        must stay held.

        A file that is not an envelope with rows for a valid destination is
        not screened: the caller's own path decides on it. Nor is a name
        that another kind of file took (a symlink, a file of another user):
        that path refuses it. A file that cannot be read for a reason that
        may pass (no file descriptor left, EIO) has to wait: it may hold a
        row the record lists or one of the unfinished batch. The call is
        then made again after the back-off of such files, a longer one each
        time while one cannot be read, also with the transport off (see
        ``_cannot_read``). A file with ``pending_dead_letters`` is screened
        as any other: the caller sends its rows too.
        """
        if not _safe_name(path.name):
            self.visited.add(path.name)
            self._mark_unscreened_outbox(path.name)
            return path, None
        try:
            raw = _spool._open_regular_nofollow_read(path)
        except OSError as exc:
            failure = _read_failure(exc)
            if failure == "gone":
                self.gone.add(path.name)
                return None, None
            if failure == "changed":
                self.visited.add(path.name)
                self._mark_unscreened_outbox(path.name)
                return path, None
            self._cannot_read(f"load_job_read_error: {exc}")
            self._mark_unscreened_outbox(path.name)
            return None, path.name
        self.visited.add(path.name)
        envelope = _parse_object(raw)
        rows = envelope.get("rows") if envelope is not None else None
        if envelope is None or not isinstance(rows, list) or not rows:
            if _outbox_batch_prefix(path.name) is not None:
                self._mark_unscreened_outbox(path.name)
            else:
                self.delegated_digests[path.name] = hashlib.sha256(raw).hexdigest()
            return path, None
        if envelope.get("dry_run"):
            self.saw_dry_run = True
            self.delegated_digests.clear()
            return path, None
        destination = self._destination(envelope)
        if destination is None:
            if _outbox_batch_prefix(path.name) is not None:
                self._mark_unscreened_outbox(path.name)
            else:
                self.delegated_digests[path.name] = hashlib.sha256(raw).hexdigest()
            return path, None
        kept = self._screen(
            path,
            raw,
            envelope,
            destination,
            taken=co_pending if co_pending else None,
        )
        if kept is None:
            if not self._last_changed_paths and path.name in self.gone:
                return None, None
            unloaded = self._unloaded_row_ids(
                path, envelope, destination, taken=co_pending if co_pending else None
            )
            in_flight.update(unloaded)
            if co_pending is not None:
                co_pending.update(unloaded)
            wait_name = (
                self._last_changed_paths[0].name if self._last_changed_paths else path.name
            )
            return None, wait_name
        actual_path, kept_rows, kept_lines, kept_ids = kept
        screened_env = self._last_screened_env
        non_empty_kept = [row_id for row_id in kept_ids if row_id]
        if co_pending is not None:
            co_pending.update(non_empty_kept)
        if any(row_id in in_flight for row_id in kept_ids):
            in_flight.update(non_empty_kept)
            return None, actual_path.name
        actual_pfx = _outbox_batch_prefix(actual_path.name)
        if (
            self._record_streamed_metadata_only(path, envelope, kept_rows, kept_ids)
            and not self.saw_dry_run
            and not self._dry_run_pending
            and (actual_pfx is None or actual_pfx not in self._unscreened_outbox_prefixes)
        ):
            final_raw = (
                _envelope_bytes(screened_env)
                if screened_env is not None
                else (
                    _envelope_bytes(_with_filename_origin(envelope, path.name, kept_rows))
                    if (kept_rows != rows or _needs_filename_origin(envelope, path.name))
                    else raw
                )
            )
            self.delegated_digests[actual_path.name] = hashlib.sha256(final_raw).hexdigest()
        elif self.saw_dry_run or self._dry_run_pending:
            self.delegated_digests.clear()
        return actual_path, None

    def _destination(self, envelope: dict[str, Any]) -> Any:
        """The checked destination of an envelope, or None when it has no valid one."""
        try:
            return _checked_destination(self.extract_destination(envelope, self.cfg))
        except Exception:  # a broken envelope must not stop the drain
            return None

    def _same_table(self, envelope: dict[str, Any], destination: Mapping[str, Any]) -> bool:
        """Whether ``envelope`` names the same destination table as ``destination``."""
        env_dest = self._destination(envelope)
        if env_dest is None:
            return False
        table = (destination["project"], destination["dataset"], destination["table"])
        return tuple(env_dest[:3]) == table

    def _ids_of(self, envelope: dict[str, Any]) -> str | None:
        """The ids of the rows of ``envelope``, one after the other, for the table it names.

        None when it names no valid table: its rows are the ones of no batch.
        """
        destination = self._destination(envelope)
        if destination is None:
            return None
        rows = envelope["rows"]
        return "".join(_row_ids(destination, rows, _lines(rows)))

    def _sealed(
        self, raw: bytes, entry: Mapping[str, Any]
    ) -> tuple[dict[str, Any], bytes] | None:
        """As ``_sealed_part``, for the file that has the name of a listed one now.

        The sealed digest covers the rows, and not what the envelope says
        about them. A file marked ``dry_run`` or carrying
        ``pending_dead_letters`` is not the sealed file: no batch seals one,
        so it was written since, and the caller decides on it. Nor is a file
        with the same rows for another table: the ids of its rows, which
        cover the table, are not the listed ones. Both stay where they are.
        """
        found = _sealed_part(raw, entry)
        if found is None or found[0].get("dry_run") or found[0].get("pending_dead_letters"):
            return None
        return found if self._ids_of(found[0]) == entry["row_ids"] else None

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
            if "row_digests" in e:
                listed["row_digests"] = e["row_digests"]
            if "row_meta_digests" in e:
                listed["row_meta_digests"] = e["row_meta_digests"]
            if "metadata_only_ids" in e:
                listed["metadata_only_ids"] = e["metadata_only_ids"]
            if "uncertain_privacy_ids" in e:
                listed["uncertain_privacy_ids"] = e["uncertain_privacy_ids"]
            if "origin_at" in e:
                listed["origin_at"] = e["origin_at"]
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
        if outcome == "loaded" and getattr(self, "streamed_after", None):
            loaded_ids = {rid for e in files for rid in _split_ids(e["row_ids"])}
            if loaded_ids:
                self.streamed_after = {
                    k: v for k, v in self.streamed_after.items() if k not in loaded_ids
                }
        payload = self._completed_payload(kept, prune_at=now)
        _save_completed(self.dest, payload)
        self._index(
            kept,
            payload.get("metadata_only_prefixes") or {},
            payload.get("streamed_after") or {},
        )

    def _completed_payload(
        self,
        batches: list[dict[str, Any]],
        *,
        privacy_prefixes: Mapping[str, Mapping[str, Mapping[str, Any]]] | None = None,
        prune_at: float | None = None,
        keep_keys: Collection[tuple[str, str]] = (),
    ) -> dict[str, Any]:
        """Build the serialized ``.load_completed.json`` payload, preserving privacy records."""
        src = self.privacy_prefixes if privacy_prefixes is None else privacy_prefixes
        items: list[tuple[float, bool, str, str, dict[str, Any]]] = []
        keep_set = set(keep_keys)
        for row_id, by_prefix in src.items():
            for prefix, entry in by_prefix.items():
                at = float(entry["at"])
                pin = (row_id, prefix) in keep_set
                if prune_at is not None and not pin and prune_at - at >= COMPLETED_KEEP_S:
                    continue
                rec: dict[str, Any] = {"at": at}
                consumed = entry.get("consumed_structs")
                if isinstance(consumed, list) and consumed:
                    rec["consumed_structs"] = sorted(set(consumed))
                items.append((at, pin, row_id, prefix, rec))
        if len(items) > COMPLETED_MAX_ROWS:
            pinned = [it for it in items if it[1]]
            unpinned = sorted((it for it in items if not it[1]), key=lambda it: it[0])
            budget = max(0, COMPLETED_MAX_ROWS - len(pinned))
            items = pinned + (unpinned[-budget:] if budget else [])
        cleaned: dict[str, dict[str, dict[str, Any]]] = {}
        for _, _, row_id, prefix, rec in items:
            cleaned.setdefault(row_id, {})[prefix] = rec
        payload: dict[str, Any] = {"version": COMPLETED_VERSION, "batches": batches}
        if cleaned:
            payload["metadata_only_prefixes"] = cleaned
        sa_src = getattr(self, "streamed_after", None) or {}
        if sa_src:
            cleaned_sa = _prune_streamed_after(sa_src, prune_at=prune_at)
            if cleaned_sa:
                payload["streamed_after"] = cleaned_sa
        return payload

    def _record_metadata_only_prefixes(
        self, entries: Sequence[tuple[str, str, str | None, bool]]
    ) -> None:
        """Persist ``(row_id, pending_prefix)`` ``metadata_only`` decisions before consuming/sending."""
        if not entries:
            return
        now = float(self.now())
        updated: dict[str, dict[str, dict[str, Any]]] = {
            row_id: {
                pfx: (
                    {"at": float(rec["at"]), "consumed_structs": list(rec["consumed_structs"])}
                    if rec.get("consumed_structs")
                    else {"at": float(rec["at"])}
                )
                for pfx, rec in by_pfx.items()
            }
            for row_id, by_pfx in self.privacy_prefixes.items()
        }
        changed = False
        keep_keys: list[tuple[str, str]] = []
        for row_id, prefix, row_struct, consumed in entries:
            if not (row_id and prefix):
                continue
            keep_keys.append((row_id, prefix))
            by_pfx = updated.setdefault(row_id, {})
            existing = by_pfx.get(prefix)
            if existing is None:
                rec: dict[str, Any] = {"at": now}
                if consumed:
                    rec["consumed_structs"] = ["*" if row_struct is None else row_struct]
                by_pfx[prefix] = rec
                changed = True
            elif consumed:
                token = "*" if row_struct is None else row_struct
                cur = list(existing.get("consumed_structs") or ())
                if token not in cur:
                    cur.append(token)
                    existing["consumed_structs"] = sorted(set(cur))
                    existing["at"] = now
                    changed = True
        if not changed:
            return
        payload = self._completed_payload(
            self.ended,
            privacy_prefixes=updated,
            prune_at=now,
            keep_keys=keep_keys,
        )
        _save_completed(self.dest, payload)
        self._index(
            self.ended,
            payload.get("metadata_only_prefixes") or {},
            payload.get("streamed_after") or {},
        )
        self.did_work = True

    def _has_dry_run_pending(self) -> bool:
        """Whether any pending file in this pass is marked ``dry_run``."""
        if self._dry_run_pending is None:
            found = False
            for cand in self.pending:
                if cand.name in self.gone or not _safe_name(cand.name):
                    continue
                try:
                    raw = _spool._open_regular_nofollow_read(cand)
                except OSError:
                    continue
                env = _parse_object(raw)
                if env is not None and env.get("dry_run"):
                    found = True
                    break
            self._dry_run_pending = found
        return self._dry_run_pending

    def _set_unsaved_prefixes(
        self, entries: Sequence[tuple[str, str, str | None, bool]]
    ) -> None:
        """Screen with ``entries`` as if the record listed them, without saving them."""
        unsaved = frozenset((row_id, prefix) for row_id, prefix, _, _ in entries)
        if unsaved != self._unsaved_prefixes:
            self._unsaved_prefixes = unsaved
            self.ended_rows = None

    def _known_privacy_prefixes(self) -> Mapping[str, Mapping[str, Mapping[str, Any]]]:
        """``privacy_prefixes`` with the entries that are not saved yet."""
        saved: Mapping[str, Mapping[str, Mapping[str, Any]]] = getattr(
            self, "privacy_prefixes", {}
        )
        unsaved = getattr(self, "_unsaved_prefixes", None)
        if not unsaved:
            return saved
        known: dict[str, dict[str, Mapping[str, Any]]] = {
            row_id: dict(by_prefix) for row_id, by_prefix in saved.items()
        }
        for row_id, prefix in unsaved:
            known.setdefault(row_id, {}).setdefault(prefix, {})
        return known

    def _new_metadata_only_prefixes(
        self,
        path: Path,
        envelope: Mapping[str, Any],
        rows: Sequence[Any],
        ids: Sequence[str],
    ) -> list[tuple[str, str, str | None, bool]]:
        """The ``metadata_only`` outbox prefixes of ``rows`` to record before streaming them."""
        if "replayed_from" in envelope or "quarantined_at" in envelope:
            return []
        pending_prefix = _outbox_batch_prefix(path.name)
        if pending_prefix is None:
            return []
        listed = self._listed_rows() if (self.ended or self.privacy_prefixes) else None
        to_record: list[tuple[str, str, str | None, bool]] = []
        for row, row_id in zip(rows, ids):
            if (
                row_id
                and _row_privacy_mode(row) == "metadata_only"
                and (
                    listed is None
                    or (
                        row_id not in listed.loaded_any
                        and pending_prefix not in listed.loaded_meta_prefixes.get(row_id, ())
                        and pending_prefix not in listed.loaded_legacy_prefixes.get(row_id, ())
                    )
                )
            ):
                to_record.append((row_id, pending_prefix, None, False))
        return to_record

    def _record_streamed_metadata_only(
        self,
        path: Path,
        envelope: Mapping[str, Any],
        rows: Sequence[Any],
        ids: Sequence[str],
    ) -> bool:
        """Record ``metadata_only`` outbox prefixes before delegating them to streaming.

        Returns ``False`` when persistence is deferred because a ``dry_run``
        envelope is pending in this pass, else ``True``.
        """
        to_record = self._new_metadata_only_prefixes(path, envelope, rows, ids)
        if not to_record:
            return True
        if self.saw_dry_run or self._has_dry_run_pending():
            return False
        self._record_metadata_only_prefixes(to_record)
        return True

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
        self.relocated_from.clear()
        todo = [path for path in todo if path.name in seen]
        if not todo:
            return None
        asked = self.force or self.marker is not None
        if not asked and not self._due(list(seen.values()), after_batch):
            return None
        if not self._preflight(len(todo)):
            return None
        todo = self._order_replays(todo)
        delegated_blocked_ids: set[str] = set(self.delegated_row_ids)
        deferred_load_ids: set[str] = set()
        while todo:
            batch, full, todo, pending_delegates = self._collect(
                todo,
                blocked_ids=delegated_blocked_ids,
                deferred_ids=deferred_load_ids,
            )
            if not batch:
                break
            if not (asked or full):
                # The pending files as a whole are due, but some of them are left
                # to insertAll: what counts is the files that make this batch.
                batch_seen = [
                    seen[item.path.name]
                    if item.path.name in seen
                    else seen[self.relocated_from[item.path.name]]
                    for item in batch
                ]
                if not self._due(batch_seen, after_batch):
                    for item in batch:
                        deferred_load_ids.update(_split_ids(item.row_ids))
                    for dep in pending_delegates:
                        deferred_load_ids.update(dep.row_ids)
                    continue
            sealed = self._write_seal(batch)
            if sealed is _DELEGATED:
                for item in batch:
                    delegated_blocked_ids.update(_split_ids(item.row_ids))
                for dep in pending_delegates:
                    delegated_blocked_ids.update(dep.row_ids)
                    self._delegate(
                        dep.path, dep.row_ids, self._live_delegated_texts_from_path(dep.path)
                    )
            elif sealed is not None:
                self.staged_delegates = list(pending_delegates)
                return sealed
            else:
                return None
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

    def _order_replays(self, todo: list[Path], *, downgrade_only: bool = False) -> list[Path]:
        """Order co-pending ``on_purpose`` replays chronologically and downgrade-safe.

        Leaves non-``on_purpose`` files in their exact slots. Among co-pending
        ``on_purpose`` files, orders topologically via Kahn's algorithm with a
        linear suffix-chain DAG over ``(destination, row_id)`` downgrade edges
        (every newer co-pending ``metadata_only`` replay precedes any older
        non-``metadata_only`` replay for the same row that is not a primary
        copy of an active unresolved non-``metadata_only`` ``uncertain`` batch),
        using a min-heap keyed by ``(origin_at, origin_seq, parked_order, slot_idx)`` for
        ready nodes so multi-step cross-row downgrade chains never upload stale
        pre-downgrade payloads ahead of their blocking ``metadata_only`` rows.
        """
        if len(todo) < 2:
            return todo
        listed = self._listed_rows()
        entries: list[
            tuple[
                int,
                Path,
                float | None,
                int,
                int,
                list[tuple[tuple[str, str, str], str, bool, bool]],
                set[tuple[tuple[str, str, str], str]],
            ]
        ] = []
        # Split co-pending metadata_only replays into sequenced (``origin_seq >= 0``,
        # compared sequence-first against sequenced consumers and timestamp-first against
        # unsequenced consumers) and unsequenced (``origin_seq < 0``, compared by
        # timestamp with same-tick ties failing closed toward privacy).
        co_seq_meta_by_row: dict[
            tuple[tuple[str, str, str], str], list[tuple[int, float, int]]
        ] = {}
        co_unseq_meta_by_row: dict[
            tuple[tuple[str, str, str], str], list[tuple[float, int]]
        ] = {}
        entry_job_ids: list[frozenset[str]] = []
        for slot_idx, path in enumerate(todo):
            if not _safe_name(path.name):
                continue
            try:
                raw = _spool._open_regular_nofollow_read(path)
            except OSError:
                continue
            envelope = _parse_object(raw)
            if envelope is None or envelope.get("dry_run"):
                continue
            if not ("replayed_from" in envelope or "quarantined_at" in envelope):
                continue
            rows = envelope.get("rows")
            if not isinstance(rows, list) or not rows:
                continue
            destination = self._destination(envelope)
            if destination is None:
                continue
            dest_table = (destination[0], destination[1], destination[2])
            lines = _lines(rows)
            ids = _row_ids(destination, rows, lines)
            origin_at, origin_seq = self._envelope_origin(envelope, filename=path.name)
            parked_order = _envelope_parked_order(envelope, filename=path.name)
            sources = _envelope_replay_sources(envelope, filename=path.name)
            env_has_q = "quarantined_at" in envelope
            env_job_id = envelope.get("job_id") if env_has_q else None
            env_rows_sha = envelope.get("rows_sha256") if env_has_q else None
            entry_idx = len(entries)
            seen_meta_rows: set[tuple[tuple[str, str, str], str]] = set()
            row_infos: list[tuple[tuple[str, str, str], str, bool, bool]] = []
            for row, line, row_id in zip(rows, lines, ids):
                if not row_id:
                    continue
                is_meta = _row_privacy_mode(row) == "metadata_only"
                row_key = (dest_table, row_id)
                if is_meta and origin_at is not None and row_key not in seen_meta_rows:
                    seen_meta_rows.add(row_key)
                    if origin_seq >= 0:
                        co_seq_meta_by_row.setdefault(row_key, []).append(
                            (origin_seq, origin_at, entry_idx)
                        )
                    else:
                        co_unseq_meta_by_row.setdefault(row_key, []).append(
                            (origin_at, entry_idx)
                        )
                authorizes_active_uncertain = False
                if not is_meta:
                    digest = _row_digest(line) if line is not None else None
                    for found in listed.aside.get(row_id, ()):
                        if found.batch["outcome"] != "uncertain" or found.metadata_only:
                            continue
                        found_job_id = found.batch["job_id"]
                        if (
                            (
                                digest is not None
                                and found.digests is not None
                                and digest in found.digests
                            )
                            or any(
                                _is_uncertain_copy_name(source, found.entry, found_job_id)
                                for source in sources
                            )
                            or (
                                env_job_id == found_job_id
                                and env_rows_sha == found.entry["rows_sha256"]
                            )
                        ):
                            authorizes_active_uncertain = True
                            break
                row_infos.append((dest_table, row_id, is_meta, authorizes_active_uncertain))
            entries.append(
                (slot_idx, path, origin_at, origin_seq, parked_order, row_infos, seen_meta_rows)
            )
            jids: set[str] = set()
            raw_jids = envelope.get("replayed_job_ids")
            if isinstance(raw_jids, list):
                jids.update(j for j in raw_jids if isinstance(j, str) and j)
            raw_jid = envelope.get("job_id")
            if isinstance(raw_jid, str) and raw_jid:
                jids.add(raw_jid)
            entry_job_ids.append(frozenset(jids))
        n = len(entries)
        if n < 2:
            return todo

        # Monotonize sequenced timestamps by prefix max over sorted origin_seq so
        # sequenced pairs always order sequence-first even under backward clock steps,
        # while forward-clock mixed sequenced/unsequenced pairs stay chronological.
        mono_at_by_seq: dict[int, float] = {}
        max_at_by_seq: dict[int, float] = {}
        for _slot, _path, o_at, o_seq, _pk, _ri, _om in entries:
            if o_at is not None and o_seq >= 0:
                prev_at = max_at_by_seq.get(o_seq)
                if prev_at is None or o_at > prev_at:
                    max_at_by_seq[o_seq] = o_at
        running_max = -math.inf
        for seq_val in sorted(max_at_by_seq):
            if max_at_by_seq[seq_val] > running_max:
                running_max = max_at_by_seq[seq_val]
            mono_at_by_seq[seq_val] = running_max

        def _priority(idx: int) -> tuple[int, float, int, int, float, int, int]:
            (
                slot_idx,
                _path,
                origin_at,
                origin_seq,
                parked_order,
                _row_infos,
                _own_meta,
            ) = entries[idx]
            if downgrade_only:
                return (0, 0.0, 0, 0, 0.0, 0, slot_idx)
            if origin_at is None:
                return (1, 0.0, 1, -1, 0.0, 0, slot_idx)
            eff_mono_at = mono_at_by_seq[origin_seq] if origin_seq >= 0 else origin_at
            return (
                0,
                eff_mono_at,
                1 if origin_seq < 0 else 0,
                origin_seq,
                origin_at,
                parked_order,
                slot_idx,
            )

        # Group non-meta consumers by (dest_table, row_id) so we only allocate
        # suffix-chain virtual nodes for rows with at least one downgrade edge.
        consumers_by_row: dict[
            tuple[tuple[str, str, str], str], list[tuple[float | None, int, bool, int]]
        ] = {}
        for idx, (
            _slot,
            _path,
            origin_at,
            origin_seq,
            _parked_order,
            row_infos,
            own_meta_rows,
        ) in enumerate(entries):
            seen_consumer_rows: set[tuple[tuple[str, str, str], str]] = set()
            for dest_table, row_id, is_meta, authorizes_active_uncertain in row_infos:
                if is_meta or authorizes_active_uncertain:
                    continue
                row_key = (dest_table, row_id)
                if (
                    (row_key in co_seq_meta_by_row or row_key in co_unseq_meta_by_row)
                    and row_key not in seen_consumer_rows
                ):
                    seen_consumer_rows.add(row_key)
                    consumers_by_row.setdefault(row_key, []).append(
                        (origin_at, origin_seq, row_key in own_meta_rows, idx)
                    )

        adj: list[list[int]] = [[] for _ in range(n)]
        in_deg: list[int] = [0] * n

        def _add_suffix_chain(
            node_indices: Sequence[int], consumer_links: Sequence[tuple[int, int]]
        ) -> None:
            if not node_indices or not consumer_links:
                return
            m = len(node_indices)
            base_vid = len(adj)
            adj.extend([] for _ in range(m))
            in_deg.extend(0 for _ in range(m))
            for i, u_idx in enumerate(node_indices):
                vid = base_vid + i
                adj[u_idx].append(vid)
                in_deg[vid] += 1
                if i + 1 < m:
                    adj[vid + 1].append(vid)
                    in_deg[vid] += 1
            for pos, v_idx in consumer_links:
                vid = base_vid + pos
                adj[vid].append(v_idx)
                in_deg[v_idx] += 1

        for row_key, consumers in consumers_by_row.items():
            seq_metas = sorted(co_seq_meta_by_row.get(row_key, ()))
            unseq_metas = sorted(co_unseq_meta_by_row.get(row_key, ()))
            seq_keys = [(m_seq, m_at) for m_seq, m_at, _ in seq_metas]
            unseq_ats = [m_at for m_at, _ in unseq_metas]
            seq_by_at: list[tuple[float, int]] | None = None
            seq_by_at_ats: list[float] | None = None

            seq_links: list[tuple[int, int]] = []
            unseq_links: list[tuple[int, int]] = []
            seq_at_links: list[tuple[int, int]] = []

            for v_at, v_seq, is_own_meta, v_idx in consumers:
                if v_at is None:
                    if seq_metas:
                        seq_links.append((0, v_idx))
                    if unseq_metas:
                        unseq_links.append((0, v_idx))
                    continue
                if v_seq >= 0:
                    if seq_metas:
                        pos = (
                            bisect.bisect_right(seq_keys, (v_seq, v_at))
                            if is_own_meta
                            else bisect.bisect_left(seq_keys, (v_seq, v_at))
                        )
                        if pos < len(seq_metas):
                            seq_links.append((pos, v_idx))
                    if unseq_metas:
                        pos = bisect.bisect_left(unseq_ats, v_at)
                        if pos < len(unseq_metas):
                            unseq_links.append((pos, v_idx))
                else:
                    if seq_metas:
                        if seq_by_at is None:
                            seq_by_at = sorted(
                                (m_at, u_idx) for _m_seq, m_at, u_idx in seq_metas
                            )
                            seq_by_at_ats = [m_at for m_at, _ in seq_by_at]
                        assert seq_by_at_ats is not None
                        pos = bisect.bisect_left(seq_by_at_ats, v_at)
                        if pos < len(seq_by_at):
                            seq_at_links.append((pos, v_idx))
                    if unseq_metas:
                        pos = (
                            bisect.bisect_right(unseq_ats, v_at)
                            if is_own_meta
                            else bisect.bisect_left(unseq_ats, v_at)
                        )
                        if pos < len(unseq_metas):
                            unseq_links.append((pos, v_idx))

            _add_suffix_chain([u_idx for _, _, u_idx in seq_metas], seq_links)
            _add_suffix_chain([u_idx for _, u_idx in unseq_metas], unseq_links)
            if seq_by_at is not None and seq_at_links:
                _add_suffix_chain([u_idx for _, u_idx in seq_by_at], seq_at_links)

        added_same_job_edge = False
        if downgrade_only:
            same_job_groups: dict[
                tuple[tuple[str, str, str], str, str],
                list[tuple[tuple[float, int, int, float, int], int, int]],
            ] = {}
            for idx, (slot_idx, _p, o_at, o_seq, pk_ord, r_infos, _om) in enumerate(entries):
                jids = entry_job_ids[idx]
                if o_at is None or not jids:
                    continue
                eff_mono_at = mono_at_by_seq[o_seq] if o_seq >= 0 else o_at
                order_key = (eff_mono_at, 1 if o_seq < 0 else 0, o_seq, o_at, pk_ord)
                for dest_table, row_id in {(dt, rid) for dt, rid, _, _ in r_infos}:
                    for jid in jids:
                        same_job_groups.setdefault((dest_table, row_id, jid), []).append(
                            (order_key, slot_idx, idx)
                        )

            multi_groups = [g for g in same_job_groups.values() if len(g) >= 2]
            if multi_groups:
                rev_adj: list[list[int]] = [[] for _ in range(len(adj))]
                for src, nbrs in enumerate(adj):
                    for dst in nbrs:
                        rev_adj[dst].append(src)

                def _reach_set(
                    graph: Sequence[Sequence[int]],
                    start: int,
                    seen: set[int] | None = None,
                ) -> set[int]:
                    visited = set() if seen is None else seen
                    if start in visited:
                        return visited
                    visited.add(start)
                    stack = [start]
                    while stack:
                        cur = stack.pop()
                        for nxt in graph[cur]:
                            if nxt not in visited:
                                visited.add(nxt)
                                stack.append(nxt)
                    return visited

                for group in multi_groups:
                    group.sort()
                    for i in range(len(group) - 2, -1, -1):
                        k_u, _su, u_idx = group[i]
                        desc_u = _reach_set(adj, u_idx)
                        anc_u = _reach_set(rev_adj, u_idx)
                        for j in range(i + 1, len(group)):
                            k_v, _sv, v_idx = group[j]
                            if (
                                k_u == k_v
                                or u_idx == v_idx
                                or v_idx in desc_u
                                or v_idx in anc_u
                            ):
                                continue
                            adj[u_idx].append(v_idx)
                            rev_adj[v_idx].append(u_idx)
                            in_deg[v_idx] += 1
                            added_same_job_edge = True
                            _reach_set(adj, v_idx, desc_u)

        if downgrade_only and len(adj) == n and not added_same_job_edge:
            return todo

        priorities = [_priority(idx) for idx in range(n)]
        heap: list[tuple[tuple[int, float, int, int, float, int, int], int]] = [
            (priorities[idx], idx) for idx in range(n) if in_deg[idx] == 0
        ]
        heapq.heapify(heap)
        emitted = [False] * n
        ordered_indices: list[int] = []

        def _release(start_node: int) -> None:
            stack = [start_node]
            while stack:
                node = stack.pop()
                for nxt in adj[node]:
                    in_deg[nxt] -= 1
                    if in_deg[nxt] == 0:
                        if nxt >= n:
                            stack.append(nxt)
                        elif not emitted[nxt]:
                            heapq.heappush(heap, (priorities[nxt], nxt))

        def _pick_source_scc_node() -> int:
            """Pick the highest-priority real node in a source SCC of the remaining graph."""
            active: set[int] = {idx for idx in range(n) if not emitted[idx]}
            active.update(vid for vid in range(n, len(adj)) if in_deg[vid] > 0)
            index_of: dict[int, int] = {}
            lowlink: dict[int, int] = {}
            on_stack: set[int] = set()
            tarjan_stack: list[int] = []
            comp_of: dict[int, int] = {}
            next_index = 0
            num_comps = 0

            for start in sorted(active):
                if start in index_of:
                    continue
                index_of[start] = lowlink[start] = next_index
                next_index += 1
                tarjan_stack.append(start)
                on_stack.add(start)
                call_stack: list[tuple[int, int]] = [(start, 0)]
                while call_stack:
                    u, edge_i = call_stack[-1]
                    neighbors = adj[u]
                    if edge_i < len(neighbors):
                        call_stack[-1] = (u, edge_i + 1)
                        w = neighbors[edge_i]
                        if w not in active:
                            continue
                        if w not in index_of:
                            index_of[w] = lowlink[w] = next_index
                            next_index += 1
                            tarjan_stack.append(w)
                            on_stack.add(w)
                            call_stack.append((w, 0))
                        elif w in on_stack and index_of[w] < lowlink[u]:
                            lowlink[u] = index_of[w]
                    else:
                        call_stack.pop()
                        if call_stack:
                            parent = call_stack[-1][0]
                            if lowlink[u] < lowlink[parent]:
                                lowlink[parent] = lowlink[u]
                        if lowlink[u] == index_of[u]:
                            while True:
                                member = tarjan_stack.pop()
                                on_stack.remove(member)
                                comp_of[member] = num_comps
                                if member == u:
                                    break
                            num_comps += 1

            has_incoming = [False] * num_comps
            for u in active:
                cu = comp_of[u]
                for w in adj[u]:
                    if w in active:
                        cw = comp_of[w]
                        if cw != cu:
                            has_incoming[cw] = True

            source_real = [
                idx
                for idx in range(n)
                if not emitted[idx] and not has_incoming[comp_of[idx]]
            ]
            candidates = (
                source_real if source_real else [idx for idx in range(n) if not emitted[idx]]
            )
            return min(candidates, key=lambda idx: priorities[idx])

        while len(ordered_indices) < n:
            if not heap:
                # Defensive cycle breaker: pick the earliest real node inside a source SCC
                # so downstream pre-downgrade leaves never jump ahead of an upstream cycle.
                remaining = _pick_source_scc_node()
                heapq.heappush(heap, (priorities[remaining], remaining))
            _prio, idx = heapq.heappop(heap)
            if emitted[idx]:
                continue
            emitted[idx] = True
            ordered_indices.append(idx)
            _release(idx)

        result = list(todo)
        for (slot_idx, *_), ordered_idx in zip(entries, ordered_indices):
            result[slot_idx] = entries[ordered_idx][1]
        return result

    def _collect(
        self,
        todo: list[Path],
        *,
        blocked_ids: set[str] | None = None,
        deferred_ids: set[str] | None = None,
    ) -> tuple[list[_Item], bool, list[Path], list[_PendingDelegate]]:
        """The next batch in name order: the files of one destination that fit.

        Returns the batch, whether a file of its destination no longer fitted,
        the paths left for a later batch (other destinations, what did not fit,
        and a file that holds a row the batch already has), and non-loadable
        files overlapping the batch whose delegation is held until the batch
        seals.
        """
        batch: list[_Item] = []
        rest: list[Path] = []
        pending_delegates: list[_PendingDelegate] = []
        size = 0
        batch_ids: set[str] = set()
        deferred_after_batch_ids: set[str] = set()
        blocked: set[str] = blocked_ids if blocked_ids is not None else set()
        deferred: set[str] = deferred_ids if deferred_ids is not None else set()
        taken: set[str] = set(blocked) | set(deferred)  # row ids in ``batch`` or skipped earlier
        for index, path in enumerate(todo):
            expected_destination = batch[0].destination if batch else None
            remaining_bytes = (self.max_bytes - size) if batch else None
            item = self._inspect(
                path,
                expected_destination=expected_destination,
                taken=taken,
                blocked_ids=blocked,
                deferred_ids=deferred,
                batch_ids=batch_ids,
                deferred_after_batch_ids=deferred_after_batch_ids,
                remaining_bytes=remaining_bytes,
            )
            if self.stop_sealing:
                return [], False, [], []
            if item is _DEFERRED:
                rest.append(path)
                continue
            if isinstance(item, _ChangedDeferred):
                return (
                    batch,
                    False,
                    rest + list(item.paths) + todo[index + 1 :],
                    pending_delegates,
                )
            if isinstance(item, _DeferredPath):
                rest.append(item.path)
                continue
            if isinstance(item, _PendingDelegate):
                pending_delegates.append(item)
                continue
            if item is _BATCH_FULL:
                return batch, True, rest + [path] + todo[index + 1 :], pending_delegates
            if isinstance(item, _BatchFullPath):
                return batch, True, rest + [item.path] + todo[index + 1 :], pending_delegates
            if item is None:
                continue
            ids = _split_ids(item.row_ids)
            if any(row_id in taken for row_id in ids):
                # The same row in a second file (the hook was stopped while it wrote
                # its files again): one job must not load it twice. The file waits
                # until the record lists this batch, and the row is then taken out.
                taken.update(ids)
                deferred_after_batch_ids.update(row_id for row_id in ids if row_id)
                rest.append(item.path)
                continue
            if batch and size + len(item.part) > self.max_bytes:
                return batch, True, rest + [item.path] + todo[index + 1 :], pending_delegates
            batch.append(item)
            size += len(item.part)
            batch_ids.update(ids)
            taken.update(ids)
        return batch, False, rest, pending_delegates

    def _delegate(
        self,
        path: Path,
        row_ids: Sequence[str] = (),
        row_texts: Iterable[tuple[tuple[str, str, str], str, bytes]] = (),
    ) -> None:
        self.delegated[path.name] = path
        self.delegated_row_ids.update(row_id for row_id in row_ids if row_id)
        for dest_table, row_id, row_bytes in row_texts:
            self.delegated_row_texts[(dest_table, row_id)] = row_bytes
            self.delegated_row_keys.add((dest_table, row_id))

    def _live_delegated_texts(
        self,
        path: Path,
        envelope: Mapping[str, Any],
        destination: Sequence[Any],
        *,
        rows: Sequence[Any] | None = None,
        lines: Sequence[bytes | None] | None = None,
        ids: Sequence[str] | None = None,
    ) -> tuple[tuple[tuple[str, str, str], str, bytes], ...]:
        """Ordered exact row fingerprints that ``_may_send`` is guaranteed to stream for ``envelope``."""
        if envelope.get("dry_run"):
            return ()
        env_rows = envelope.get("rows") if rows is None else rows
        if not isinstance(env_rows, Sequence) or not env_rows:
            return ()
        row_lines = _lines(env_rows) if lines is None else lines
        row_ids = _row_ids(destination, env_rows, row_lines) if ids is None else ids
        listed = self._listed_rows()
        pending_prefix = _outbox_batch_prefix(path.name)
        on_purpose = "replayed_from" in envelope or "quarantined_at" in envelope
        origin_at, origin_seq = (
            self._envelope_origin(envelope, filename=path.name)
            if on_purpose
            else (None, -1)
        )
        dest_table = (str(destination[0]), str(destination[1]), str(destination[2]))
        live: list[tuple[tuple[str, str, str], str, bytes]] = []
        superseded = _superseded_rows(envelope, destination, row_ids)
        seen_co_pending: set[str] = set()
        for row, line, row_id, older in zip(env_rows, row_lines, row_ids, superseded):
            if not row_id:
                continue
            row_co_pending = row_id in seen_co_pending
            disp = self._loaded_disposition(
                row_id,
                line,
                pending_prefix,
                listed,
                row=row,
                on_purpose=on_purpose,
                envelope=envelope,
                origin_at=origin_at,
                origin_seq=origin_seq,
                filename=path.name,
                co_pending=row_co_pending,
                superseded_in_envelope=older,
            )
            if disp == "loaded":
                continue
            if disp == "project_metadata_only":
                row = self._project_metadata_only_row(row)
                line = _try_ndjson_line(row)
                if not row_co_pending and self._should_skip_projected_row(
                    row_id, row, line, pending_prefix, listed, on_purpose=on_purpose
                ):
                    continue
            by = self._set_aside_by(row_id, line, pending_prefix, row=row)
            if by is not None:
                found, _same = by
                if (
                    not on_purpose
                    or found.batch["outcome"] == "uncertain"
                    or any(
                        cand.batch["outcome"] == "uncertain"
                        for cand in listed.aside.get(row_id, ())
                    )
                ):
                    continue
            seen_co_pending.add(row_id)
            live.append((dest_table, row_id, _row_text(row, line)))
        return tuple(live)

    def _live_delegated_texts_from_path(
        self, path: Path
    ) -> tuple[tuple[tuple[str, str, str], str, bytes], ...]:
        """Read ``path`` and return its ordered live delegated exact-row fingerprints, or empty."""
        if not _safe_name(path.name):
            return ()
        try:
            raw = _spool._open_regular_nofollow_read(path)
        except OSError:
            return ()
        envelope = _parse_object(raw)
        if envelope is None or envelope.get("dry_run"):
            return ()
        rows = envelope.get("rows")
        if not isinstance(rows, list) or not rows:
            return ()
        destination = self._destination(envelope)
        if destination is None:
            return ()
        return self._live_delegated_texts(path, envelope, destination, rows=rows)

    def _refresh_delegated_row_texts(self) -> None:
        """Recompute latest live delegated row fingerprints after a batch ends."""
        refreshed: dict[tuple[tuple[str, str, str], str], bytes] = {}
        for name in sorted(self.delegated):
            if name not in self.gone:
                for dest_table, row_id, row_bytes in self._live_delegated_texts_from_path(
                    self.delegated[name]
                ):
                    refreshed[(dest_table, row_id)] = row_bytes
        self.delegated_row_texts = refreshed
        self.delegated_row_keys = set(refreshed)

    def _matches_delegated_texts(
        self,
        path: Path,
        envelope: Mapping[str, Any],
        destination: Sequence[Any],
        rows: Sequence[Any],
        lines: Sequence[bytes | None],
        ids: Sequence[str],
        target_texts: Mapping[tuple[tuple[str, str, str], str], bytes],
        *,
        target_keys: Collection[tuple[tuple[str, str, str], str]] | None = None,
    ) -> bool:
        """Whether any consecutive row in ``rows`` matches ``target_texts`` directly or after projection."""
        if not target_texts:
            return False
        dest_table = (str(destination[0]), str(destination[1]), str(destination[2]))
        active = dict(target_texts)
        listed: _ListedRows | None = None
        on_purpose = False
        origin_at: float | None = None
        origin_seq = -1
        pending_prefix: str | None = None
        superseded: list[bool] | None = None
        seen_co_pending: set[str] = set()
        for at, (row, line, row_id) in enumerate(zip(rows, lines, ids)):
            if not row_id:
                continue
            key = (dest_table, row_id)
            expected = active.get(key)
            if expected is None:
                seen_co_pending.add(row_id)
                continue
            if _row_text(row, line) == expected:
                return True
            if not self.ended and not self.privacy_prefixes:
                active.pop(key, None)
                seen_co_pending.add(row_id)
                continue
            if listed is None:
                listed = self._listed_rows()
                on_purpose = "replayed_from" in envelope or "quarantined_at" in envelope
                origin_at, origin_seq = (
                    self._envelope_origin(envelope, filename=path.name)
                    if on_purpose
                    else (None, -1)
                )
                pending_prefix = _outbox_batch_prefix(path.name)
                superseded = _superseded_rows(envelope, destination, ids)
            row_co_pending = row_id in seen_co_pending
            disp = self._loaded_disposition(
                row_id,
                line,
                pending_prefix,
                listed,
                row=row,
                on_purpose=on_purpose,
                envelope=envelope,
                origin_at=origin_at,
                origin_seq=origin_seq,
                filename=path.name,
                co_pending=row_co_pending,
                superseded_in_envelope=superseded[at] if superseded is not None else False,
            )
            if disp == "loaded":
                continue
            if disp == "project_metadata_only":
                eff_row = self._project_metadata_only_row(row)
                eff_line = _try_ndjson_line(eff_row)
                if not row_co_pending and self._should_skip_projected_row(
                    row_id, eff_row, eff_line, pending_prefix, listed, on_purpose=on_purpose
                ):
                    continue
                if _row_text(eff_row, eff_line) == expected:
                    return True
            active.pop(key, None)
            seen_co_pending.add(row_id)
        return False

    def _shed_delegated_duplicates(
        self,
        delegate: Sequence[Path],
        manifest_held: frozenset[str],
        waits: frozenset[str],
        *,
        everything: bool = False,
    ) -> tuple[tuple[Path, ...], frozenset[str]]:
        """Collapse consecutive duplicate rows across delegated files and strip them from remaining pending files."""
        released: dict[tuple[tuple[str, str, str], str], bytes] = {}

        def _record_released(
            items: Iterable[tuple[tuple[str, str, str], str, bytes]],
        ) -> None:
            for dest_table, row_id, row_bytes in items:
                released[(dest_table, row_id)] = row_bytes

        def _discard_released(
            dest_table: tuple[str, str, str], row_ids: Iterable[str]
        ) -> None:
            for row_id in row_ids:
                if row_id:
                    released.pop((dest_table, row_id), None)

        kept_delegate: list[Path] = []
        seen_delegate: set[str] = set()
        updated_waits = set(waits)
        for path in delegate:
            name = path.name
            if name in self.gone:
                self.delegated_digests.pop(name, None)
                continue
            if not _safe_name(name):
                released.clear()
                if name not in seen_delegate:
                    seen_delegate.add(name)
                    kept_delegate.append(path)
                continue
            try:
                raw = _spool._open_regular_nofollow_read(path)
            except OSError as exc:
                if _vanished(exc):
                    self.gone.add(name)
                    self.delegated_digests.pop(name, None)
                    continue
                released.clear()
                if name not in seen_delegate:
                    seen_delegate.add(name)
                    kept_delegate.append(path)
                continue
            envelope = _parse_object(raw)
            if envelope is None:
                released.clear()
                if name not in seen_delegate:
                    seen_delegate.add(name)
                    kept_delegate.append(path)
                continue
            if envelope.get("dry_run"):
                dry_dest = self._destination(envelope)
                dry_rows = envelope.get("rows")
                if dry_dest is None or not isinstance(dry_rows, list):
                    released.clear()
                elif dry_rows:
                    dry_table = (str(dry_dest[0]), str(dry_dest[1]), str(dry_dest[2]))
                    dry_lines = _lines(dry_rows)
                    _discard_released(dry_table, _row_ids(dry_dest, dry_rows, dry_lines))
                if name not in seen_delegate:
                    seen_delegate.add(name)
                    kept_delegate.append(path)
                continue
            rows = envelope.get("rows")
            if not isinstance(rows, list) or not rows:
                if name not in seen_delegate:
                    seen_delegate.add(name)
                    kept_delegate.append(path)
                continue
            destination = self._destination(envelope)
            if destination is None:
                released.clear()
                if name not in seen_delegate:
                    seen_delegate.add(name)
                    kept_delegate.append(path)
                continue
            lines = _lines(rows)
            ids = _row_ids(destination, rows, lines)
            dest_table = (str(destination[0]), str(destination[1]), str(destination[2]))
            expected_digest = self.delegated_digests.get(name)
            digest_matched = (
                expected_digest is not None
                and hashlib.sha256(raw).hexdigest() == expected_digest
            )
            if released and self._matches_delegated_texts(
                path, envelope, destination, rows, lines, ids, released
            ):
                released_ids = {rid for _, rid in released}
                kept = self._screen(
                    path,
                    raw,
                    envelope,
                    destination,
                    sealing=False,
                    taken=released_ids or None,
                    delegated_texts=released,
                )
                if kept is None:
                    self.delegated_digests.pop(name, None)
                    if self._last_changed_paths:
                        updated_waits.update(p.name for p in self._last_changed_paths)
                        _discard_released(dest_table, ids)
                    elif name not in self.gone:
                        updated_waits.add(name)
                        _discard_released(dest_table, ids)
                    continue
                actual_path, kept_rows, kept_lines, kept_ids = kept
                screened_env = self._last_screened_env
                if actual_path.name != name or not digest_matched:
                    self.delegated_digests.pop(name, None)
                shed_pfx = _outbox_batch_prefix(actual_path.name)
                if (
                    digest_matched
                    and not self.saw_dry_run
                    and not self._dry_run_pending
                    and (shed_pfx is None or shed_pfx not in self._unscreened_outbox_prefixes)
                ):
                    final_raw = (
                        _envelope_bytes(screened_env)
                        if screened_env is not None
                        else (
                            _envelope_bytes(_with_filename_origin(envelope, path.name, kept_rows))
                            if (kept_rows != rows or _needs_filename_origin(envelope, path.name))
                            else raw
                        )
                    )
                    self.delegated_digests[actual_path.name] = hashlib.sha256(
                        final_raw
                    ).hexdigest()
                if kept_rows and (
                    digest_matched or (expected_digest is None and not manifest_held)
                ):
                    _record_released(
                        (dest_table, row_id, _row_text(row, line))
                        for row, line, row_id in zip(kept_rows, kept_lines, kept_ids)
                        if row_id
                    )
                elif kept_rows:
                    _discard_released(dest_table, kept_ids)
                if actual_path.name not in seen_delegate:
                    seen_delegate.add(actual_path.name)
                    kept_delegate.append(actual_path)
                continue
            if not digest_matched:
                self.delegated_digests.pop(name, None)
            if digest_matched or (
                expected_digest is None
                and not self.ended
                and not self.privacy_prefixes
                and not manifest_held
            ):
                _record_released(
                    (dest_table, row_id, _row_text(row, line))
                    for row, line, row_id in zip(rows, lines, ids)
                    if row_id
                )
            elif expected_digest is None and not manifest_held:
                live = self._live_delegated_texts(
                    path, envelope, destination, rows=rows, lines=lines, ids=ids
                )
                live_ids = {rid for _, rid, _ in live}
                _discard_released(dest_table, (rid for rid in ids if rid and rid not in live_ids))
                _record_released(live)
            else:
                _discard_released(dest_table, ids)
            if name not in seen_delegate:
                seen_delegate.add(name)
                kept_delegate.append(path)
        if everything or not released:
            return tuple(kept_delegate), frozenset(updated_waits)
        sent = seen_delegate
        for path in self.pending:
            if not released:
                break
            name = path.name
            if name in self.gone or name in sent or name in manifest_held:
                continue
            if not _safe_name(name):
                released.clear()
                break
            try:
                raw = _spool._open_regular_nofollow_read(path)
            except OSError as exc:
                if _vanished(exc):
                    self.gone.add(name)
                    updated_waits.discard(name)
                else:
                    released.clear()
                continue
            envelope = _parse_object(raw)
            if envelope is None or envelope.get("dry_run"):
                released.clear()
                continue
            rows = envelope.get("rows")
            if not isinstance(rows, list) or not rows:
                continue
            destination = self._destination(envelope)
            if destination is None:
                released.clear()
                continue
            lines = _lines(rows)
            ids = _row_ids(destination, rows, lines)
            dest_table = (str(destination[0]), str(destination[1]), str(destination[2]))
            if not self._matches_delegated_texts(
                path, envelope, destination, rows, lines, ids, released
            ):
                _discard_released(dest_table, ids)
                continue
            released_ids = {rid for _, rid in released}
            kept = self._screen(
                path,
                raw,
                envelope,
                destination,
                sealing=False,
                taken=released_ids or None,
                delegated_texts=released,
            )
            if kept is not None:
                _discard_released(dest_table, kept[3])
            elif self._last_changed_paths or name not in self.gone:
                _discard_released(dest_table, ids)
            if name in updated_waits:
                if kept is None and self._last_changed_paths:
                    if name in self.gone:
                        updated_waits.discard(name)
                    updated_waits.update(p.name for p in self._last_changed_paths)
                elif kept is None and name in self.gone:
                    updated_waits.discard(name)
                elif kept is not None and kept[0].name != name:
                    updated_waits.discard(name)
                    updated_waits.add(kept[0].name)
        return tuple(kept_delegate), frozenset(updated_waits)

    def _delegate_backoff_wait(self, delegate: Sequence[Path]) -> float | None:
        """Earliest positive ``next_attempt_at`` delay across ``delegate``, or None if any is due."""
        min_wait: float | None = None
        now = float(self.now())
        for path in delegate:
            if not _safe_name(path.name):
                return None
            try:
                raw = _spool._open_regular_nofollow_read(path)
            except OSError:
                return None
            env = _parse_object(raw)
            if env is None:
                return None
            next_at = env.get("next_attempt_at")
            if not _is_finite(next_at):
                return None
            wait = float(next_at) - now
            if wait <= 0.0:
                return None
            min_wait = wait if min_wait is None else min(min_wait, wait)
        return min_wait

    def _unloaded_row_ids(
        self,
        path: Path,
        envelope: Mapping[str, Any],
        destination: Sequence[Any],
        *,
        taken: Collection[str] | None = None,
    ) -> tuple[str, ...]:
        """Non-empty row ids of ``envelope`` that are not already loaded."""
        rows = envelope["rows"]
        listed = self._listed_rows()
        lines = _lines(rows)
        row_ids = _row_ids(destination, rows, lines)
        pending_prefix = _outbox_batch_prefix(path.name)
        on_purpose = "replayed_from" in envelope or "quarantined_at" in envelope
        origin_at, origin_seq = (
            self._envelope_origin(envelope, filename=path.name)
            if on_purpose
            else (None, -1)
        )
        superseded = _superseded_rows(envelope, destination, row_ids)
        unloaded: list[str] = []
        seen_co_pending: set[str] = set()
        for row, line, row_id, older in zip(rows, lines, row_ids, superseded):
            if not row_id:
                continue
            row_co_pending = bool((taken and row_id in taken) or row_id in seen_co_pending)
            disp = self._loaded_disposition(
                row_id,
                line,
                pending_prefix,
                listed,
                row=row,
                on_purpose=on_purpose,
                envelope=envelope,
                origin_at=origin_at,
                origin_seq=origin_seq,
                filename=path.name,
                co_pending=row_co_pending,
                superseded_in_envelope=older,
            )
            if disp == "loaded":
                continue
            if disp == "project_metadata_only" and not row_co_pending:
                eff_row = self._project_metadata_only_row(row)
                eff_line = _try_ndjson_line(eff_row)
                if self._should_skip_projected_row(
                    row_id, eff_row, eff_line, pending_prefix, listed, on_purpose=on_purpose
                ):
                    continue
            seen_co_pending.add(row_id)
            unloaded.append(row_id)
        return tuple(unloaded)

    def _earlier_pending_row_ids(
        self, path: Path, destination: Sequence[Any]
    ) -> set[str]:
        """Unloaded row ids held by pending files ordered ahead of ``path``."""
        try:
            names = [
                name
                for name in sorted(os.listdir(self.dest))
                if _spool._is_pending_filename(name) and _safe_name(name)
            ]
        except OSError:
            return set()
        if path.name not in names:
            names.append(path.name)
            names.sort()
        ordered = self._order_replays([self.dest / name for name in names], downgrade_only=True)
        dest_key = tuple(destination[:3])
        earlier: set[str] = set()
        for cand in ordered:
            if cand.name == path.name:
                break
            try:
                cand_raw = _spool._open_regular_nofollow_read(cand)
            except OSError:
                continue
            cand_env = _parse_object(cand_raw)
            if cand_env is None or cand_env.get("dry_run"):
                continue
            cand_rows = cand_env.get("rows")
            if not isinstance(cand_rows, list) or not cand_rows:
                continue
            cand_dest = self._destination(cand_env)
            if cand_dest is None or tuple(cand_dest[:3]) != dest_key:
                continue
            earlier.update(
                self._unloaded_row_ids(cand, cand_env, cand_dest, taken=earlier or None)
            )
        return earlier

    def _inspect(
        self,
        path: Path,
        *,
        expected_destination: tuple[str, str, str, bool, int | None] | None = None,
        taken: set[str] | None = None,
        blocked_ids: set[str] | None = None,
        deferred_ids: set[str] | None = None,
        batch_ids: set[str] | None = None,
        deferred_after_batch_ids: set[str] | None = None,
        remaining_bytes: int | None = None,
    ) -> Any:
        """Read one candidate; delegate it if a load job should not carry it.

        The rows the record of ended batches lists are taken out of it first,
        also when the file is then delegated, and the rows it holds a second
        time when a load job carries it (see ``_screen``). A file with
        ``pending_dead_letters`` is always delegated, as it is: the caller
        has rows of it to write to dead-letter, and its other rows are
        screened before the caller gets it (see ``_may_send``).
        """
        if not _safe_name(path.name):
            self.visited.add(path.name)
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
        self.visited.add(path.name)
        envelope = _parse_object(raw)
        if envelope is None:
            self._delegate(path)
            return None
        if envelope.get("dry_run"):
            # The caller's dry-run guard ends the drain: seal nothing now.
            self._delegate(path)
            self.stop_sealing = True
            self.saw_dry_run = True
            return None
        rows = envelope.get("rows")
        if not isinstance(rows, list) or not rows:
            self._delegate(path)
            return None
        destination = self._destination(envelope)
        if destination is None:
            self._delegate(path)
            return None
        active_delegated = (
            {
                k: v
                for k, v in self.delegated_row_texts.items()
                if (not batch_ids or k[1] not in batch_ids)
                and (not deferred_ids or k[1] not in deferred_ids)
            }
            if self.delegated_row_texts
            else {}
        )
        if envelope.get("pending_dead_letters") or _has_streaming_attempts(envelope):
            if active_delegated:
                cand_lines = _lines(rows)
                cand_ids = _row_ids(destination, rows, cand_lines)
                if self._matches_delegated_texts(
                    path,
                    envelope,
                    destination,
                    rows,
                    cand_lines,
                    cand_ids,
                    active_delegated,
                ):
                    kept = self._screen(
                        path,
                        raw,
                        envelope,
                        destination,
                        sealing=False,
                        taken=taken,
                        delegated_texts=active_delegated,
                    )
                    if kept is None:
                        if self._last_changed_paths:
                            return _ChangedDeferred(self._last_changed_paths)
                        if path.name not in self.gone:
                            return _ChangedDeferred((path,))
                        return None
                    orig_name = path.name
                    path, rows, _kept_lines, _kept_ids = kept
                    envelope = (
                        self._last_screened_env
                        if self._last_screened_env is not None
                        else _with_filename_origin(envelope, orig_name, rows)
                    )
                    if not rows:
                        self._delegate(path)
                        return None
            non_empty_ids = self._unloaded_row_ids(path, envelope, destination, taken=taken)
            all_non_empty_ids = tuple(
                row_id for row_id in _row_ids(destination, rows, _lines(rows)) if row_id
            )
            if len(non_empty_ids) < len(all_non_empty_ids):
                if not envelope.get("pending_dead_letters"):
                    kept = self._screen(
                        path, raw, envelope, destination, sealing=False, taken=taken
                    )
                    if kept is None:
                        if self._last_changed_paths:
                            return _ChangedDeferred(self._last_changed_paths)
                        if path.name not in self.gone:
                            return _ChangedDeferred((path,))
                        return None
                    orig_name = path.name
                    path, rows, _kept_lines, kept_ids = kept
                    envelope = (
                        self._last_screened_env
                        if self._last_screened_env is not None
                        else _with_filename_origin(envelope, orig_name, rows)
                    )
                    non_empty_ids = tuple(row_id for row_id in kept_ids if row_id)
                    if not rows:
                        self._delegate(path)
                        return None
                else:
                    non_empty_ids = all_non_empty_ids
            if blocked_ids and any(row_id in blocked_ids for row_id in non_empty_ids):
                blocked_ids.update(non_empty_ids)
                if taken is not None:
                    taken.update(non_empty_ids)
                if deferred_after_batch_ids is not None:
                    deferred_after_batch_ids.update(non_empty_ids)
                if deferred_ids is not None:
                    deferred_ids.update(
                        row_id
                        for row_id in non_empty_ids
                        if not batch_ids or row_id not in batch_ids
                    )
                return _DeferredPath(path)
            if deferred_after_batch_ids and any(
                row_id in deferred_after_batch_ids for row_id in non_empty_ids
            ):
                deferred_after_batch_ids.update(non_empty_ids)
                if taken is not None:
                    taken.update(non_empty_ids)
                if deferred_ids is not None:
                    deferred_ids.update(
                        row_id
                        for row_id in non_empty_ids
                        if not batch_ids or row_id not in batch_ids
                    )
                return _DeferredPath(path)
            if taken and any(
                row_id in taken and (not batch_ids or row_id not in batch_ids)
                for row_id in non_empty_ids
            ):
                taken.update(non_empty_ids)
                if deferred_after_batch_ids is not None:
                    deferred_after_batch_ids.update(non_empty_ids)
                if deferred_ids is not None:
                    deferred_ids.update(non_empty_ids)
                return _DeferredPath(path)
            if batch_ids and any(row_id in batch_ids for row_id in non_empty_ids):
                if taken is not None:
                    taken.update(non_empty_ids)
                return _PendingDelegate(path, non_empty_ids)
            if taken is not None:
                taken.update(non_empty_ids)
            if blocked_ids is not None:
                blocked_ids.update(non_empty_ids)
            live_texts = self._live_delegated_texts(path, envelope, destination)
            self._delegate(path, non_empty_ids, live_texts)
            return None
        if expected_destination is not None and destination != expected_destination:
            if envelope.get("transcript_import") is True:
                # What it has loaded already leaves the file now. A later file may
                # load a newer version before this one has its job, and the older
                # one would then look like a return to it.
                kept = self._screen(
                    path, raw, envelope, destination, taken=taken, passed_over=True
                )
                if kept is not None:
                    if taken is not None:
                        taken.update(row_id for row_id in kept[3] if row_id)
                    return _DeferredPath(kept[0])
                if self._last_changed_paths:
                    return _ChangedDeferred(self._last_changed_paths)
                if path.name in self.gone:
                    return None  # no row is left
                return _ChangedDeferred((path,))
            if taken is not None:
                taken.update(self._unloaded_row_ids(path, envelope, destination, taken=taken))
            return _DEFERRED
        kept = self._screen(
            path,
            raw,
            envelope,
            destination,
            sealing=True,
            taken=taken,
            blocked_ids=blocked_ids,
            deferred_ids=deferred_ids,
            deferred_after_batch_ids=deferred_after_batch_ids,
            remaining_bytes=remaining_bytes,
            delegated_texts=active_delegated,
        )
        if kept is _DEFERRED or kept is _BATCH_FULL or isinstance(
            kept, (_DeferredPath, _BatchFullPath)
        ):
            if (deferred_ids is not None or deferred_after_batch_ids is not None) and (
                kept is _DEFERRED or isinstance(kept, _DeferredPath)
            ):
                def_rows = (
                    self._last_screened_env.get("rows")
                    if isinstance(kept, _DeferredPath)
                    and isinstance(self._last_screened_env, Mapping)
                    else rows
                )
                if isinstance(def_rows, list) and def_rows:
                    def_lines = _lines(def_rows)
                    def_ids = _row_ids(destination, def_rows, def_lines)
                    if deferred_after_batch_ids is not None:
                        deferred_after_batch_ids.update(row_id for row_id in def_ids if row_id)
                    if deferred_ids is not None:
                        deferred_ids.update(
                            row_id
                            for row_id in def_ids
                            if row_id and (not batch_ids or row_id not in batch_ids)
                        )
            return kept
        if kept is None:
            if self._last_changed_paths:
                return _ChangedDeferred(self._last_changed_paths)
            if path.name not in self.gone:
                return _ChangedDeferred((path,))
            return None  # no row is left to send, or the next call reads the file again
        actual_path, rows, lines, ids = kept
        if not _loadable(lines):
            non_empty_ids = tuple(row_id for row_id in ids if row_id)
            if blocked_ids and any(row_id in blocked_ids for row_id in non_empty_ids):
                blocked_ids.update(non_empty_ids)
                if taken is not None:
                    taken.update(non_empty_ids)
                if deferred_after_batch_ids is not None:
                    deferred_after_batch_ids.update(non_empty_ids)
                if deferred_ids is not None:
                    deferred_ids.update(
                        row_id
                        for row_id in non_empty_ids
                        if not batch_ids or row_id not in batch_ids
                    )
                return _DeferredPath(actual_path)
            if deferred_after_batch_ids and any(
                row_id in deferred_after_batch_ids for row_id in non_empty_ids
            ):
                deferred_after_batch_ids.update(non_empty_ids)
                if taken is not None:
                    taken.update(non_empty_ids)
                if deferred_ids is not None:
                    deferred_ids.update(
                        row_id
                        for row_id in non_empty_ids
                        if not batch_ids or row_id not in batch_ids
                    )
                return _DeferredPath(actual_path)
            if taken and any(
                row_id in taken and (not batch_ids or row_id not in batch_ids)
                for row_id in non_empty_ids
            ):
                taken.update(non_empty_ids)
                if deferred_after_batch_ids is not None:
                    deferred_after_batch_ids.update(non_empty_ids)
                if deferred_ids is not None:
                    deferred_ids.update(non_empty_ids)
                return _DeferredPath(actual_path)
            if batch_ids and any(row_id in batch_ids for row_id in non_empty_ids):
                if taken is not None:
                    taken.update(non_empty_ids)
                return _PendingDelegate(actual_path, non_empty_ids)
            if taken is not None:
                taken.update(non_empty_ids)
            if blocked_ids is not None:
                blocked_ids.update(non_empty_ids)
            live_texts = self._live_delegated_texts(
                actual_path,
                _with_filename_origin(envelope, path.name, rows),
                destination,
                rows=rows,
                lines=lines,
                ids=ids,
            )
            self._delegate(actual_path, non_empty_ids, live_texts)
            return None
        part = b"".join(lines)
        digest = hashlib.sha256(part).hexdigest()
        row_digests = "".join(_row_digest(line) for line in lines if line is not None)
        row_meta_digests = "".join(
            _row_meta_digest(row) for row, line in zip(rows, lines) if line is not None
        )
        meta_ids = "".join(
            row_id
            for row, row_id in zip(rows, ids)
            if row_id and _row_privacy_mode(row) == "metadata_only"
        )
        uncertain_privacy_ids = "".join(
            row_id
            for row, row_id in zip(rows, ids)
            if row_id and _row_privacy_uncertain(row)
        )
        on_purpose = "replayed_from" in envelope or "quarantined_at" in envelope
        origin_at = self._envelope_origin(envelope, filename=path.name)[0] if on_purpose else None
        return _Item(
            actual_path,
            destination,
            digest,
            len(rows),
            part,
            "".join(ids),
            row_digests,
            meta_ids,
            origin_at,
            row_meta_digests,
            uncertain_privacy_ids,
        )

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
                    "row_digests": item.row_digests,
                    "row_meta_digests": item.row_meta_digests,
                    "metadata_only_ids": item.metadata_only_ids,
                    **(
                        {"uncertain_privacy_ids": item.uncertain_privacy_ids}
                        if item.uncertain_privacy_ids
                        else {}
                    ),
                    **({"origin_at": item.origin_at} if item.origin_at is not None else {}),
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
            dest_table = (str(item.destination[0]), str(item.destination[1]), str(item.destination[2]))
            item_ids = _split_ids(item.row_ids)
            item_lines = item.part.splitlines(keepends=True)
            live_texts = (
                tuple(
                    (dest_table, row_id, line)
                    for row_id, line in zip(item_ids, item_lines)
                    if row_id
                )
                if len(item_lines) == len(item_ids)
                else ()
            )
            self._delegate(item.path, item_ids, live_texts)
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
        self._forget()  # what was read while a batch was sealed is old after its upload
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
        """Where the rows of one listed file are set aside: the same path on every try.

        For a failed batch, if the base dead-letter name is held by a live copy
        of another table or a ``dry_run`` file, a numbered sibling ``-1``
        (``-2``, ...) is used instead so neither copy is overwritten; any
        existing numbered sibling for this table is reused on retry.

        For an uncertain batch, its copy is moved to dead-letter by hand once
        the job was checked, and waits there for a replay under the name it
        has. While a file of that name is there, the rows of the listed file
        go to a copy of another name, with ``-1`` (``-2``, ...) before the
        ``.json``: moved in its turn, that one is not written over the first.
        """
        if m["state"] != "uncertain":
            folder = _spool.dead_letter_dir(self.dest)
            base = _dead_letter_name(entry)
            try:
                _check_copy_dir(folder)
                names = sorted(os.listdir(folder))
            except OSError as exc:
                if _vanished(exc):
                    return folder / base
                raise
            siblings = [name for name in names if _is_dead_letter_copy_name(name, entry)]
            if not siblings:
                return folder / base
            occupied: set[str] = set()
            fallback_same_table: Path | None = None
            for name in siblings:
                cand = folder / name
                try:
                    raw = _read_copy(cand)
                except OSError as exc:
                    if _vanished(exc):
                        continue
                    raise
                existing = _parse_object(raw)
                if existing is None:
                    continue
                if existing.get("dry_run"):
                    occupied.add(name)
                    continue
                if self._destination(existing) is None:
                    continue
                if self._same_table(existing, m["destination"]):
                    if self._copy_part(m, entry, raw) is not None:
                        return cand
                    if fallback_same_table is None:
                        fallback_same_table = cand
                else:
                    occupied.add(name)
            if fallback_same_table is not None:
                return fallback_same_table
            stem = base[: -len(".json")]
            name = base
            taken = 0
            while name in occupied:
                taken += 1
                name = f"{stem}-{taken}.json"
            return folder / name
        folder = uncertain_dir(self.dest)
        name = _uncertain_name(entry, m["job_id"])
        stem = name[: -len(".json")]
        waiting = _spool.dead_letter_dir(self.dest)
        try:
            _check_copy_dir(folder)
            names = sorted(os.listdir(folder))
        except OSError as exc:
            if not _vanished(exc):
                raise
            names = []
        try:
            _check_copy_dir(waiting)
            waiting_names = set(os.listdir(waiting))
        except OSError as exc:
            if not _vanished(exc):
                raise
            waiting_names = set()
        for cand_name in names:
            if not _is_uncertain_copy_name(cand_name, entry, m["job_id"]):
                continue
            if cand_name in waiting_names:
                continue
            cand = folder / cand_name
            try:
                raw = _read_copy(cand)
            except OSError as exc:
                if _vanished(exc):
                    continue
                raise
            envelope = _parse_object(raw)
            if (
                envelope is not None
                and envelope.get("job_id") == m["job_id"]
                and self._copy_part(m, entry, raw) is not None
            ):
                return cand
        taken = 0
        while name in waiting_names:
            taken += 1
            name = f"{stem}-{taken}.json"
        return folder / name

    def _copy_part(
        self, m: Mapping[str, Any], entry: Mapping[str, Any], raw: bytes
    ) -> Mapping[str, Any] | None:
        """The rows in ``raw``, if the copy of ``entry`` can hold them.

        ``entry`` itself when they are the sealed rows: a copy is made of
        those. The copy of an uncertain batch can also hold some of them
        only, the ones that were found in other files (see ``_adrift``),
        or a row in another form than the sealed one (see ``_follow``):
        then the count and the ids of these (see ``_listed_part``). None
        when ``raw`` is ``dry_run``, targets another table, or holds anything
        else.
        """
        envelope = _parse_object(raw)
        if envelope is None or envelope.get("dry_run"):
            return None
        if not self._same_table(envelope, m["destination"]):
            return None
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
    ) -> bool:
        """Set rows of one sealed file aside, once: the rows of ``envelope``.

        ``part`` is what the record lists for them: ``entry`` when they are
        the sealed rows, or what ``_join`` lists for some of them.

        The file name is derived from the sealed file (and from the job, for
        an uncertain batch), so a call that starts again after the copy was
        written and before the source was removed finds that copy and writes
        no second one. Nor does it when a replay took the copy back to the
        pending files in the meantime (see ``_replayed``). A file of that
        name with other rows, or with another job, is written over.
        Returns whether a copy was written now. Raises ``OSError`` when the
        name is held by something that is not a regular file of this user,
        or its directory is not one to write in: nothing is written through
        them, and the source stays.
        """
        path = self._copy_path(m, entry)
        uncertain = m["state"] == "uncertain"
        rows = envelope["rows"]
        _spool.ensure_secure_dir(path.parent, root_boundary=self.dest)
        try:
            existing = _parse_object(_read_copy(path))
        except OSError as exc:
            if not _vanished(exc):
                raise
            existing = None
        if (
            existing is not None
            and not existing.get("dry_run")
            and self._same_table(existing, m["destination"])
            and existing.get("rows") == rows
        ):
            if not uncertain or existing.get("job_id") == m["job_id"]:
                return False
        if self._replayed(m, entry, part):
            return False
        now = self.now()
        source_name = entry.get("name")
        origin_at = entry.get("origin_at")
        if uncertain:
            _write_uncertain(
                path.parent,
                path.name,
                _uncertain_envelope(
                    envelope,
                    rows,
                    reason,
                    now,
                    m,
                    part,
                    source_name=source_name,
                    origin_at=origin_at,
                ),
            )
        else:
            _write_dead_letter(
                path.parent,
                path.name,
                _dead_letter_envelope(
                    envelope,
                    rows,
                    reason,
                    now,
                    source_name=source_name,
                    origin_at=origin_at,
                ),
            )
        return True

    def _replays(self) -> dict[str, list[tuple[str, bytes]]]:
        """The pending files of replays: ``(name, bytes)`` of each, by the dead-letter file it names.

        Excludes ``dry_run`` files. Read once for a batch (see ``_forget``),
        and kept only when each of them was read: after an error, the next
        look reads them again, and does not go on as if the ones not read
        were not there. Raises ``OSError`` when a replay file cannot be read now.
        """
        if self.replays is None:
            replays: dict[str, list[tuple[str, bytes]]] = {}
            for name, raw in self._resent():
                envelope = _parse_object(raw)
                if envelope is None:
                    continue
                seen_sources: set[str] = set()
                for source in _envelope_replay_sources(envelope, filename=name):
                    if isinstance(source, str) and source not in seen_sources:
                        seen_sources.add(source)
                        replays.setdefault(source, []).append((name, raw))
            self.replays = replays
        return self.replays

    def _resent(self) -> list[tuple[str, bytes]]:
        """The pending files that are sent again on purpose: ``(name, bytes)`` of each.

        The ones with ``replayed_from`` or ``quarantined_at`` (excluding
        ``dry_run`` files), under whatever name. Read once for a batch, and
        kept only when each pending file was read, as ``_replays`` is. Raises
        ``OSError`` when a pending file cannot be read now.
        """
        if self.resent is None:
            resent: list[tuple[str, bytes]] = []
            for name in sorted(os.listdir(self.dest)):
                if not _safe_name(name):
                    continue
                try:
                    raw = _spool._open_regular_nofollow_read(self.dest / name)
                except OSError as exc:
                    if _read_failure(exc) == "unreadable":
                        raise
                    continue  # gone, or not a file the hook or a replay wrote
                envelope = _parse_object(raw)
                if (
                    envelope is not None
                    and not envelope.get("dry_run")
                    and ("replayed_from" in envelope or "quarantined_at" in envelope)
                ):
                    resent.append((name, raw))
            self.resent = resent
        return self.resent

    def _matching_replays(
        self, m: Mapping[str, Any], entry: Mapping[str, Any]
    ) -> list[tuple[Mapping[str, Any], dict[str, Any]]]:
        """The live pending replays of a copy of ``(m, entry)``: ``(part, envelope)`` of each.

        Matches the copy's base name and any ``-1`` (``-2``, ...) numbered
        siblings, skips files already marked gone in this pass, excludes
        ``dry_run`` replays, and requires each replay's rows and destination
        table to match ``(m, entry)`` (see ``_copy_part``).
        """
        matched: list[tuple[Mapping[str, Any], dict[str, Any]]] = []
        seen_names: set[str] = set()
        for source, files in self._replays().items():
            if not _is_copy_name(source, m, entry):
                continue
            for name, raw in files:
                if name in self.gone or name in seen_names:
                    continue
                part = self._copy_part(m, entry, raw)
                if part is None:
                    continue
                envelope = _parse_object(raw)
                if envelope is not None:
                    seen_names.add(name)
                    matched.append((part, envelope))
        return matched

    def _replayed(
        self,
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

        A pending file that names the copy (or a numbered sibling of it) stands
        for it only when it holds rows the copy can hold (see ``_copy_part``)
        and each row of ``part`` is among them. A file with other rows does
        not, and neither does one with fewer rows: the rows it lacks would be
        in no copy. The replay file itself is left as it is. Raises ``OSError``
        when a replay file cannot be read now.
        """
        return any(_holds(held, part) for held, _ in self._matching_replays(m, entry))

    def _away(self, m: Mapping[str, Any], entry: Mapping[str, Any]) -> dict[str, list[bytes]]:
        """The rows of the copy of ``entry`` that a replay took back to the pending files.

        By row id, each as ``_row_text`` gives it: the rows of the pending
        files that name the copy or a numbered sibling (``replayed_from``) and
        hold rows it can hold (see ``_copy_part``). They are on their way
        again: ``_join`` gives each of them its place, and writes it into no
        copy a second time. Raises ``OSError`` as ``_replays`` does.
        """
        destination = m["destination"]
        table = (destination["project"], destination["dataset"], destination["table"])
        away: dict[str, list[bytes]] = {}
        for _, envelope in self._matching_replays(m, entry):
            rows = envelope["rows"]
            lines = _lines(rows)
            for row, line, row_id in zip(rows, lines, _row_ids(table, rows, lines)):
                away.setdefault(row_id, []).append(_row_text(row, line))
        return away

    def _afloat(
        self, m: Mapping[str, Any]
    ) -> dict[str, list[tuple[Any, bytes | None, dict[str, Any]]]]:
        """The rows of the batch ``m`` that are in the pending files now, by row id.

        Each as (row, NDJSON line or None, envelope without its rows). Only
        the rows with an id that a file of ``m`` lists are kept, so that a
        large backlog of other rows is read and let go. Read once for a
        batch (see ``_forget``). An id has every row that has it, in the
        order of the file names and then of the rows: two rows of one
        event, in one file or in two, are both there, also a row no load
        job carries. Without the rows of a file that sends rows again on
        purpose (a replay, a dead-letter file put back by hand), of one
        marked ``dry_run`` and of one with ``pending_dead_letters``: the
        screening deals with those. Raises ``OSError`` when a file cannot
        be read now.
        """
        if self.afloat is not None:
            return self.afloat
        wanted: dict[str, list[_Aside]] = {}
        for entry in m["files"]:
            for row_id, found in _asides(m, entry).items():
                wanted.setdefault(row_id, []).append(found)
        listed = self._listed_rows()
        afloat: dict[str, list[tuple[Any, bytes | None, dict[str, Any]]]] = {}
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
            row_ids = _row_ids(destination, rows, lines)
            superseded = _superseded_rows(envelope, destination, row_ids)
            pending_prefix = _outbox_batch_prefix(name)
            source: dict[str, Any] | None = None
            for row, line, row_id, older in zip(rows, lines, row_ids, superseded):
                if row_id not in wanted:
                    continue
                disp = self._loaded_disposition(
                    row_id,
                    line,
                    pending_prefix,
                    listed,
                    row=row,
                    envelope=envelope,
                    filename=name,
                    superseded_in_envelope=older,
                )
                if disp == "loaded":
                    continue
                if disp == "project_metadata_only":
                    row = self._project_metadata_only_row(row)
                    line = _try_ndjson_line(row)
                    if self._should_skip_projected_row(
                        row_id, row, line, pending_prefix, listed, on_purpose=False
                    ):
                        continue
                if not any(
                    found.has_place_for(line, pending_prefix, row=row)
                    for found in wanted[row_id]
                ):
                    continue  # another version: not the row this batch was sealed with
                if source is None:
                    source = {key: value for key, value in envelope.items() if key != "rows"}
                afloat.setdefault(row_id, []).append((row, line, source))
        self.afloat = afloat
        return afloat

    def _adrift(
        self,
        m: Mapping[str, Any],
        entry: Mapping[str, Any],
        reason: str,
        held: tuple[Mapping[str, Any], Mapping[str, Any]] | None,
    ) -> tuple[str, bool]:
        """Set aside the rows of a listed file that are in other pending files now.

        For an uncertain batch. The hook wrote the rows of a listed file
        again while the job was on its way (it recovered an outbox, and split
        the rows into other files), so the sealed file is not there to copy,
        and the job may have loaded its rows all the same. The rows are
        looked up by their ids, and the ones found go to the copy of the
        listed file (see ``_join``). ``held`` is the copy an earlier call
        made of some of the rows, as ``_held`` gives it, or None.

        Returns what ``_join`` returns: the ids of the rows that have a
        place now ("" when there is no copy and no row was found), which
        the screening takes out of the pending files, and whether a copy
        was written. Raises ``OSError`` as ``_afloat`` and ``_join`` do.
        """
        return self._join(m, entry, reason, held, self._afloat(m))

    def _join(
        self,
        m: Mapping[str, Any],
        entry: Mapping[str, Any],
        reason: str,
        held: tuple[Mapping[str, Any], Mapping[str, Any]] | None,
        more: Mapping[str, Sequence[tuple[Any, bytes | None, Mapping[str, Any]]]],
        *,
        added_out: list[str] | None = None,
    ) -> tuple[str, bool]:
        """Add rows of a listed file to its copy: the ones in ``more`` that have no place yet.

        For an uncertain batch. ``held`` is the copy as ``_held`` gives it,
        or None; ``more`` has the rows at hand by row id, each as (row,
        NDJSON line or None, envelope). One row is told from another by its
        text (see ``_row_text``). Each row of the sealed file has one place,
        in the order of that file. It is taken by the row the copy holds
        already; or by one that a replay of the copy took back to the
        pending files (see ``_away``), which is written into no copy again;
        or else by the first row of ``more`` with that id whose text has no
        place yet. So a row the copy holds stays in it, also when it is in
        no pending file any more. A row that comes a second time (still in
        the file it was copied from, or written again by the hook) takes no
        second place, and two different rows of one event take two when the
        sealed file had two.

        Returns the ids of the rows that have a place, one after the other
        ("" for none), and whether a copy was written now: it is when a row
        of ``more`` got a place, unless ``_park`` finds its rows in a
        replay. Raises ``OSError`` as ``_park`` and ``_replays`` do.
        """
        base = held[1] if held is not None else None
        destination = m["destination"]
        table = (destination["project"], destination["dataset"], destination["table"])
        mine: dict[str, list[tuple[Any, bytes]]] = {}  # the rows of the copy, by row id
        inside: set[bytes] = set()  # the text of each row that has a place
        if base is not None:
            lines = _lines(base["rows"])
            for row, line, row_id in zip(base["rows"], lines, _row_ids(table, base["rows"], lines)):
                text = _row_text(row, line)
                mine.setdefault(row_id, []).append((row, text))
                inside.add(text)
        away = self._away(m, entry)
        for texts in away.values():
            inside.update(texts)
        found: list[tuple[str, Any, bytes]] = []  # what the copy holds after this
        placed: list[str] = []
        added_ids: list[str] = []
        ended_job_seq = {b["job_id"]: seq for seq, b in enumerate(self.ended)}

        def _after_seq(job_id: str) -> int | None:
            if job_id == "":
                return -1
            return ended_job_seq.get(job_id)

        merged_proj_ids: set[str] = set()
        merged_proj_after: str | None = None
        proj_after_conflict = False
        if base is not None:
            raw_bp = base.get("projected_co_pending_ids")
            if isinstance(raw_bp, list):
                base_proj = [x for x in raw_bp if isinstance(x, str) and x]
                if base_proj:
                    merged_proj_ids.update(base_proj)
                    raw_ba = base.get("projected_after_job_id")
                    if isinstance(raw_ba, str):
                        merged_proj_after = raw_ba
                    else:
                        proj_after_conflict = True
        for row_id in _split_ids(entry["row_ids"]):
            if mine.get(row_id):
                found.append((row_id, *mine[row_id].pop(0)))
                placed.append(row_id)
                continue
            if away.get(row_id):
                away[row_id].pop(0)
                placed.append(row_id)
                continue
            for row, line, source in more.get(row_id, ()):
                text = _row_text(row, line)
                if text in inside:
                    continue  # this very row has a place: it takes no second one
                found.append((row_id, row, text))
                placed.append(row_id)
                inside.add(text)
                added_ids.append(row_id)
                if base is None:
                    base = source  # no copy yet: the envelope of the first row found
                raw_sp = source.get("projected_co_pending_ids")
                if isinstance(raw_sp, list) and row_id in raw_sp:
                    merged_proj_ids.add(row_id)
                    raw_sa = source.get("projected_after_job_id")
                    if not isinstance(raw_sa, str):
                        proj_after_conflict = True
                        merged_proj_after = None
                    elif not proj_after_conflict:
                        if merged_proj_after is None:
                            merged_proj_after = raw_sa
                        elif raw_sa != merged_proj_after:
                            seq_a = _after_seq(merged_proj_after)
                            seq_b = _after_seq(raw_sa)
                            if seq_a is not None and seq_b is not None:
                                if seq_b > seq_a:
                                    merged_proj_after = raw_sa
                            else:
                                proj_after_conflict = True
                                merged_proj_after = None
                break
        if not added_ids or base is None:
            return "".join(placed), False
        moved = {
            "name": entry["name"],
            "rows_sha256": hashlib.sha256(b"".join(text for _, _, text in found)).hexdigest(),
            "rows": len(found),
            "row_ids": "".join(row_id for row_id, _, _ in found),
        }
        parked_env = dict(base, rows=[row for _, row, _ in found])
        if merged_proj_ids:
            parked_env["projected_co_pending_ids"] = sorted(merged_proj_ids)
            if merged_proj_after is not None and not proj_after_conflict:
                parked_env["projected_after_job_id"] = merged_proj_after
            else:
                parked_env.pop("projected_after_job_id", None)
        else:
            parked_env.pop("projected_co_pending_ids", None)
            parked_env.pop("projected_after_job_id", None)
        wrote = self._park(m, entry, parked_env, reason, moved)
        if wrote and added_out is not None:
            added_out.extend(added_ids)
        return "".join(placed), wrote

    def _held(
        self, m: Mapping[str, Any], entry: Mapping[str, Any]
    ) -> tuple[Mapping[str, Any], Mapping[str, Any]] | None:
        """The copy of a listed file: its rows as ``_copy_part`` gives them, and its envelope.

        The first is ``entry`` when the copy holds the sealed rows, and the
        count and the ids of its rows when it holds some of them only, as
        the copy of an uncertain batch can. None when there is no such
        copy, or the file there holds other rows or names another job.
        Raises ``OSError`` when the copy cannot be read now, or is not to
        be read (see ``_read_copy``): a symbolic link or another kind of
        file has its name, or its directory is a link, belongs to another
        user or is writable for everyone. Nothing is decided from what is
        there then, and no pending row is removed for it.
        """
        try:
            raw = _read_copy(self._copy_path(m, entry))
        except OSError as exc:
            if _vanished(exc):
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

        ``_UNREADABLE`` when ``_held`` raises: the copy could not be read,
        or is not to be read. The batch then waits, and the destination
        backs off.
        """
        try:
            return self._held(m, entry)
        except OSError as exc:
            self._set_gate(f"load_job_read_error: {exc}", len(m["files"]))
            return _UNREADABLE

    def _put_back(
        self, m: Mapping[str, Any], entry: Mapping[str, Any], envelope: Mapping[str, Any]
    ) -> bool:
        """Whether the file under a listed name is the copy of its rows, put back there.

        ``envelope`` is that file. It holds the sealed rows, and the record
        lists the batch: the copy was made, so the sealed file can go. But a
        call can be stopped after it removed that file and before it dropped
        the manifest, and by the next call the copy can be back under the
        old name, put there by hand or by a replay. Such a file is one that
        is sent again on purpose (``quarantined_at``, ``replayed_from``). A
        sealed file can have those keys as well (a replay that was sealed,
        and whose batch failed in its turn), so they alone do not decide.
        The file stays when it is the replay of the copy, and when its rows
        are neither in the copy nor in a pending replay of it (see
        ``_replayed``): it is then the only place they are in. A file
        without those keys is the sealed file, written again by the hook.
        Raises ``OSError`` when the copy or a replay file cannot be read
        now.
        """
        if "replayed_from" not in envelope and "quarantined_at" not in envelope:
            return False
        held = self._held(m, entry)
        if held is not None and _holds(held[0], entry):
            return False
        return (
            any(_is_copy_name(source, m, entry) for source in _envelope_replay_sources(envelope))
            or not self._replayed(m, entry, entry)
        )

    def _cleanup_files(self) -> dict[str, list[str]]:
        """The cleanup claims that came back as pending files: their names, by cleanup tag.

        ``_set_aside`` and ``_complete`` claim a file before they remove it.
        A claim that was not finished (the call was stopped, or the claimed
        file could not be read or removed) goes back under its old name or,
        when it cannot, as ``cleanup-<tag>-<token>.json`` (see
        ``_fresh_recovered_name``). The cleanup of a listed file looks at
        the file under the listed name, and at the ones here that have the
        tag of its job and name (see ``_cleanup_tag``): at no other file.
        One of these that holds other rows than the sealed ones (the hook
        wrote the listed file again right before it was claimed) is given
        the listed name again, or one that keeps its outbox batch or its
        ``replay-``: under its ``cleanup-`` name it would be the file of no
        outbox batch.
        They are read from the directory, once for a batch, and not from the
        files the caller listed: a call can come with only some of them.
        Raises ``OSError`` when the directory cannot be listed now: the call
        then holds every file.
        """
        found: dict[str, list[str]] = {}
        for cand in sorted(os.listdir(self.dest)):
            match = _CLEANUP_FILE_RE.match(cand)
            if match is not None:
                found.setdefault(match.group(1), []).append(cand)
        return found

    def _set_aside(self, m: dict[str, Any]) -> str:
        """Move the rows of a batch that ended without a load out of the pending files.

        ``failed``: to dead-letter, from where a replay sends them again.
        ``uncertain``: to :func:`uncertain_dir`, which no replay reads.

        In three steps, and a call that was stopped goes on at the step it
        had reached. The copies are written. Then the files whose rows are
        in a copy are listed in the record of ended batches: from here on the
        same rows, written again by the hook, make no second copy and no
        second job. The rows and the files that were set aside are counted
        at this point, once. Only then are those files removed, each one if
        it still holds its sealed rows (see ``_sealed``) and is not the copy
        itself, put back (see ``_put_back``). Once the record lists the
        batch, no copy is written any more: a replay may have taken the
        copies back to the pending files, and they are not made a second
        time.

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
            for entry in m["files"]:
                raw = self._read_listed(m, entry["name"])
                if raw is _UNREADABLE:
                    return "wait"  # the state stays: the file is read again on a later call
                sealed = self._sealed(raw, entry) if raw is not None else None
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
                        copied, wrote = self._adrift(m, entry, reason, held)
                    else:
                        wrote = self._park(m, entry, sealed[0], reason, entry)
                        copied = entry["row_ids"]
                except OSError as exc:
                    self._set_gate(f"load_job_{outcome}_error: {exc}", files)
                    return "wait"
                self.did_work = self.did_work or wrote
                # The rows with no place now are nowhere. The job may have loaded
                # them all the same: they are listed, and go to a copy when they turn up.
                if _holds({"row_ids": copied}, entry):
                    listed.append(entry)
                else:
                    listed.append(dict(entry, copied=copied))
            if listed:
                try:
                    self._record(m, outcome, listed)
                except OSError as exc:
                    # The copies are written; the next call lists them and goes on.
                    self._set_gate(f"load_job_completed_record_error: {exc}", files)
                    return "wait"
                self.did_work = True
                # Counted here and nowhere else: a call that comes back to this batch
                # finds it listed, and counts nothing a second time.
                copies = [len(e.get("copied", e["row_ids"])) // ROW_ID_HEX for e in listed]
                self._count(f"rows_{counted}", sum(copies))
                self._count(f"files_{counted}", sum(1 for rows in copies if rows))
        parts = self._ended_parts(m["job_id"])
        leftovers = self._cleanup_files()
        for entry in m["files"]:
            name = entry["name"]
            if (name, entry["rows_sha256"]) not in parts:
                continue  # no copy holds its sealed rows: what it holds now stays pending
            tag = _cleanup_tag(m["job_id"], name)
            # The listed file, then what came back of an earlier claim on it.
            for cand in [name, *leftovers.get(tag, ())]:
                raw = self._read_listed(m, cand)
                if raw is _UNREADABLE:
                    return "wait"
                found = self._sealed(raw, entry) if raw is not None else None
                if found is None and (raw is None or cand == name):
                    continue  # gone, or rewritten since it was copied: its new rows stay
                # A claim that came back with other rows goes on, and gets its name again.
                try:
                    if cand == name and found is not None and self._put_back(m, entry, found[0]):
                        continue  # the copy itself, back under this name: it is sent again
                except OSError as exc:
                    self._set_gate(f"load_job_read_error: {exc}", files)
                    return "wait"
                try:
                    claim = _move_aside(self.dest, cand, cleanup_tag=tag)
                except OSError as exc:
                    if _read_failure(exc) == "changed":
                        continue
                    self._set_gate(f"load_job_unlink_error: {exc}", files)
                    return "wait"
                if claim is None:
                    self.gone.add(cand)
                    continue
                try:
                    claimed_raw = _spool._open_regular_nofollow_read(claim)
                except OSError as exc:
                    _try_give_back(claim, cand, cleanup_tag=tag)
                    if _read_failure(exc) == "unreadable":
                        self._set_gate(f"load_job_read_error: {exc}", files)
                        return "wait"
                    continue
                claimed_found = self._sealed(claimed_raw, entry)
                if claimed_found is None:
                    try:
                        restored = _give_back(claim, name)
                    except OSError as exc:
                        self._set_gate(f"load_job_unlink_error: {exc}", files)
                        return "wait"
                    if restored.name != cand:
                        self._note_restore_spill(cand, name)
                    self._note_restored(restored)
                    continue
                try:
                    if self._put_back(m, entry, claimed_found[0]):
                        restored = _give_back(claim, name)
                        if restored.name != cand:
                            self._note_restore_spill(cand, name)
                        self._note_restored(restored)
                        continue
                except OSError as exc:
                    _try_give_back(claim, cand, cleanup_tag=tag)
                    self._set_gate(f"load_job_read_error: {exc}", files)
                    return "wait"
                try:
                    _unlink(claim)
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    # The batch is listed; put the claim back and retry on the next call.
                    _try_give_back(claim, cand, cleanup_tag=tag)
                    self._set_gate(f"load_job_unlink_error: {exc}", files)
                    return "wait"
                self.gone.add(cand)
                self.did_work = True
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
        from here and does not ask for the job again. Each listed file is
        claimed via :func:`_move_aside`, verified to still hold its sealed
        rows (see ``_sealed``), and only then unlinked; a replacement is
        returned via :func:`_give_back`.
        """
        if self.ended_jobs.get(m["job_id"]) != "loaded":
            try:
                self._record(m, "loaded", m["files"])
            except OSError as exc:
                self._set_gate(f"load_job_completed_record_error: {exc}", len(m["files"]))
                return self._completing(m)
        unlinked = 0
        stuck = False
        leftovers = self._cleanup_files()
        for entry in m["files"]:
            name = entry["name"]
            tag = _cleanup_tag(m["job_id"], name)
            # The listed file, then what came back of an earlier claim on it.
            for cand in [name, *leftovers.get(tag, ())]:
                raw = self._read_listed(m, cand)
                if raw is _UNREADABLE:
                    stuck = True
                    break
                if raw is None or (cand == name and self._sealed(raw, entry) is None):
                    continue  # gone, or rewritten since sealing: its new rows stay pending
                # A claim that came back with other rows goes on, and gets its name again.
                try:
                    claim = _move_aside(self.dest, cand, cleanup_tag=tag)
                except OSError as exc:
                    if _read_failure(exc) == "changed":
                        continue
                    self._set_gate(f"load_job_unlink_error: {exc}", len(m["files"]))
                    stuck = True
                    break
                if claim is None:
                    self.gone.add(cand)
                    continue
                try:
                    claimed_raw = _spool._open_regular_nofollow_read(claim)
                except OSError as exc:
                    _try_give_back(claim, cand, cleanup_tag=tag)
                    if _read_failure(exc) == "unreadable":
                        self._set_gate(f"load_job_read_error: {exc}", len(m["files"]))
                        stuck = True
                        break
                    continue
                if self._sealed(claimed_raw, entry) is None:
                    try:
                        restored = _give_back(claim, name)
                    except OSError as exc:
                        self._set_gate(f"load_job_unlink_error: {exc}", len(m["files"]))
                        stuck = True
                        break
                    if restored.name != cand:
                        self._note_restore_spill(cand, name)
                    self._note_restored(restored)
                    continue
                try:
                    _unlink(claim)
                except FileNotFoundError:
                    self.gone.add(cand)
                    continue
                except OSError as exc:
                    _try_give_back(claim, cand, cleanup_tag=tag)
                    self._set_gate(f"load_job_unlink_error: {exc}", len(m["files"]))
                    stuck = True
                    break
                self.gone.add(cand)
                unlinked += 1
            if stuck:
                break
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
