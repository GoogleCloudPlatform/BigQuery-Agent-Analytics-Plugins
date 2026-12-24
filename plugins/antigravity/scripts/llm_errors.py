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

"""Says which LLM rows of failed model calls are errors.

A PostInvocation hook reports one model call. The report of a failed call gives
its `error`, and it can still give a reply in `modelOutput`. The report gives the
error alone when its reply is blank, is only its error, or is its error after a
one-line label, like "Request failed: <error>". Thinking is never a reply, and a
reply that was cut short is never taken for the error alone.

`outcome` sorts a report into one of three:

  NO_ERROR          its `error` is blank.
  ERROR_WITH_REPLY  a real or partial reply with an error. Its hook row stays an
                    `LLM_RESPONSE` with status OK.
  ERROR_ALONE       its hook row is an `LLM_ERROR` with status ERROR, and its
                    error is the row's `error_message`.

The state entries that a hook row leaves keep its report's outcome as `er`. A
failed attempt and its retry can share a call number, an execution and a step
index, so an entry is only taken for the attempt of a report when their outcomes
agree.

This module is pure and uses only the standard library. The text of an error is
only held in memory: nothing here keeps it or logs it.
"""

from __future__ import annotations

import re
from typing import Any, Mapping

NO_ERROR = 0
ERROR_WITH_REPLY = 1
ERROR_ALONE = 2

# What can wrap an error or its label, as in "[Error] boom." or "`boom`".
_WRAP = " \t\r\n[](){}<>`'\"*."
# A lead that names a text an error, like "Error:", "API error (503):" or
# "error]". It is only ever used with `match`, so it is anchored at the start.
_ERROR_LEAD_RE = re.compile(r"(?:api\s+)?error\b(?:\s*\(?\d{3}\)?)?[\s\])}>`'\"*]*:?")


def _norm(text: str) -> str:
  return text.casefold().strip(_WRAP)


def _after_lead(text: str) -> str:
  """Returns a normalized `text` without its error lead, if it has one."""
  lead = _ERROR_LEAD_RE.match(text)
  return text[lead.end() :].strip(_WRAP) if lead else text


def gives_error_alone(reply: str, error: str) -> bool:
  """Returns whether `reply` says nothing but `error`.

  That is when the reply is blank, equals the error, or is the error after a
  one-line label that ends in ":", like "Request failed: <error>". Case and the
  characters that wrap a text are ignored. A blank error is never given.

  Args:
    reply: The reply of a report, or the text of a step.
    error: The error that the reply is compared with.
  """
  error = _norm(error)
  if not error:
    return False
  reply = _norm(reply)
  rest = _after_lead(reply)
  if not rest or rest in (error, _after_lead(error)):
    return True
  if not reply.endswith(error):
    return False
  label = reply[: -len(error)].strip(_WRAP)
  return label.endswith(":") and "\n" not in label and "\r" not in label


def outcome(reply: str, error: str, *, cut: bool = False) -> int:
  """Returns NO_ERROR, ERROR_WITH_REPLY or ERROR_ALONE for a report.

  Args:
    reply: The report's `modelOutput`. Its thinking does not count.
    error: The report's `error`.
    cut: Whether the reply was cut short. Its missing part can be a real reply.
  """
  if not error.strip():
    return NO_ERROR
  if not cut and gives_error_alone(reply, error):
    return ERROR_ALONE
  return ERROR_WITH_REPLY


def hook_row_kwargs(er: int | None, error: str) -> dict[str, Any]:
  """Returns the `make_row` keywords that a report's outcome sets on a hook row."""
  if er == ERROR_ALONE:
    return {"event_type": "LLM_ERROR", "status": "ERROR", "error_message": error}
  return {"event_type": "LLM_RESPONSE", "status": "OK"}


def report_facts(
    payload: Mapping[str, Any], *, inv: str, cut: bool = False
) -> dict[str, Any]:
  """Returns what a hook needs of a PostInvocation report, for this hook only.

  Args:
    payload: The PostInvocation payload.
    inv: The hook's invocation id. Only rows of this invocation are the report's.
    cut: Whether the report's reply was cut short.

  Returns:
    `inv`; `err`, the error text, which is never saved; `er`, the outcome; and
    `row`, the `make_row` keywords of the report's hook row.
  """
  err = str(payload.get("error") or "")
  er = outcome(str(payload.get("modelOutput") or ""), err, cut=cut)
  return {"inv": inv, "err": err, "er": er, "row": hook_row_kwargs(er, err)}


def same_outcome(er: int | None, entry: Any) -> bool:
  """Returns whether a saved entry can be the attempt of a report with outcome `er`.

  An entry saved without an outcome, by an older version, and a report whose
  outcome is not known match any. Otherwise the two outcomes must be equal.
  """
  saved = entry.get("er") if isinstance(entry, Mapping) else None
  return er is None or saved is None or saved == er
