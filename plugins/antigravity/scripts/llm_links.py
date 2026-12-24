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

"""Plans the LLM rows that a hook builds from a batch of transcript steps.

A hook reads the transcript in batches. `plan_rows` gives `steps_to_rows` the
complete plan of a batch: which planner steps are echoes of failed calls and
which `ERROR_MESSAGE` steps repeat them (see `llm_errors`). `Plan.commit` runs
after the rows are built. It returns the event ids of the rows that became
errors, and keeps what a later batch needs to pair a message with its echo:
under `full` only, as digests, and only within one transcript.

This module is pure and uses only the standard library. It never imports
`llm_errors`, which the hook passes in, so a broken module only costs the plan.
"""

from __future__ import annotations

from typing import (
    Any,
    Callable,
    Collection,
    Mapping,
    MutableMapping,
    NamedTuple,
    Sequence,
)


class Plan(NamedTuple):
  """The plan of a batch: `steps_to_rows` overrides, and what to save after."""

  overrides: dict[int, dict[str, Any]]
  commit: Callable[
      [MutableMapping[str, Any], Sequence[Mapping[str, Any]]], set[str]
  ]


def plan_rows(
    steps: Sequence[Any],
    st: Mapping[str, Any],
    errors: Any,
    *,
    report: Mapping[str, Any] | None,
    own: bool,
    keep: Collection[int],
    emitted: Collection[int] | None,
    privacy_mode: str,
    denied: Callable[[Mapping[str, Any]], bool],
    redact: Callable[[str], str],
    event_id: Callable[[int], str],
) -> Plan:
  """Returns the plan of the rows of `steps`.

  Args:
    steps: The batch, as `steps_to_rows` gets it.
    st: The hook's state.
    errors: The `llm_errors` module.
    report: `report_facts` or `stop_facts` of this hook, or None.
    own: Whether these rows are of the report's own turn. The report of an
      error only makes a step of its own turn an error, but the step at which
      its call starts is known in any batch.
    keep: The indexes of the steps that the hook may time. They stay replies.
    emitted: The indexes of the steps written before this batch.
    privacy_mode: `full` or `metadata_only`.
    denied: Whether an `ERROR_MESSAGE` step is a denied tool call.
    redact: The redaction of row text.
    event_id: The event id of the planner row of a step index.
  """
  steps = list(steps)
  emitted = set(emitted or ())
  # Step indexes of earlier hooks may no longer hold in this hook.
  renumbered = bool(
      st.get("turn_transcript_rotated") or st.get("_active_cursor_reset")
  )
  n = report.get("n") if report and not report.get("stop") else None
  # Known call starts: the report's, and that of the hook's latest call.
  starts = {
      v
      for v in (n, st.get("pre_inv_step_baseline"))
      if isinstance(v, int) and not isinstance(v, bool) and v >= 0
  }
  overrides = errors.plan_errors(
      steps,
      emitted,
      denied=denied,
      report=report if own else None,
      starts=starts,
      keep=keep,
      renumbered=renumbered,
  )
  # Under `metadata_only` nothing of an error is kept, so a message of a later
  # batch is never paired with its echo; nor across a replaced transcript.
  tx = str(st.get("transcript_path_hash") or "")[:16]
  cross = privacy_mode == "full" and not renumbered and bool(tx)
  if cross:
    saved = st.get("error_echoes")
    links = errors.plan_error_of(
        saved if isinstance(saved, list) else [],
        steps,
        emitted,
        tx=tx,
        denied=denied,
        redact=redact,
        starts=starts,
    )
    for m, link in links.items():
      overrides.setdefault(m, link)

  def commit(
      state: MutableMapping[str, Any], rows: Sequence[Mapping[str, Any]]
  ) -> set[str]:
    """Saves the echoes for later batches; returns the ids of new error rows."""
    written = {
        str(r.get("event_id") or "") for r in rows if isinstance(r, Mapping)
    }
    saved = state.get("error_echoes")
    kept = (
        errors.remember_echoes(
            saved if isinstance(saved, list) else [],
            steps,
            overrides,
            written,
            tx=tx,
            event_id=event_id,
            redact=redact,
        )
        if cross
        else []
    )
    if kept:
      state["error_echoes"] = kept
    else:
      state.pop("error_echoes", None)
    return {event_id(i) for i, o in overrides.items() if "error" in o} & written

  return Plan(overrides, commit)
