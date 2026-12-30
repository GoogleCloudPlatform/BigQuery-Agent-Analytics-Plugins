#!/usr/bin/env bash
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

# Offline test of setup.sh: a stand-in `bq` on PATH logs every call (and the
# SQL each query reads), so nothing reaches Google Cloud. Run from anywhere:
#   bash tests/setup.test.sh
set -euo pipefail

plugin="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin"
cat >"$work/bin/bq" <<'BQ'
#!/usr/bin/env bash
# Logs its arguments, and for a query the SQL it reads; `show` finds a
# dataset only if it is listed in $BQ_EXISTING, and the command named in
# $BQ_FAIL fails, with the error in $BQ_ERROR. Like the real bq, it writes API
# errors to stdout and exits 2. A command that succeeds writes to both streams.
succeed() {
  echo 'stand-in bq output'
  echo 'stand-in bq output' >&2
  exit 0
}
printf 'bq %s\n' "$*" >>"$BQ_LOG"
for arg in "$@"; do
  if [[ "$arg" == query ]]; then { echo '--- sql'; cat; echo '--- end'; } >>"$BQ_LOG"; fi
  if [[ "$arg" == "${BQ_FAIL:-}" ]]; then
    echo "BigQuery error in $arg operation: ${BQ_ERROR:-Not found: Project my-gcp-project}"
    exit 2
  fi
done
if [[ " $* " == *" show "* ]]; then
  for name in ${BQ_EXISTING:-}; do [[ " $* " == *":$name "* || "$*" == *":$name" ]] && succeed; done
  echo "BigQuery error in show operation: Not found: Dataset ${!#}"
  exit 2
fi
succeed
BQ
chmod +x "$work/bin/bq"

passed=0
failed=0
check() { # description, then a command that must succeed
  local what="$1"
  shift
  if "$@"; then passed=$((passed + 1)); echo "ok - $what"; else failed=$((failed + 1)); echo "not ok - $what"; fi
}
has() { grep -qF -- "$1" "$2"; }
lacks() { ! grep -qF -- "$1" "$2"; }
exits() { # exit status, then a command that must exit with it
  local want="$1" got=0
  shift
  "$@" || got=$?
  ((got == want))
}
quiet() { ! grep -qF 'stand-in bq output' "$1.out" "$1.err"; } # log file

run_setup() { # log file, then environment assignments, then setup.sh arguments
  local log="$1"
  shift
  : >"$log"
  # shellcheck disable=SC2086
  env -i PATH="$work/bin:/usr/bin:/bin" BQ_LOG="$log" "$@" bash "$plugin/setup.sh" ${SETUP_ARGS:-} >"$log.out" 2>"$log.err"
}

# 1. A first run creates both datasets, the table and the two views.
log="$work/first.log"
check 'a first run succeeds' run_setup "$log" BQAA_PROJECT_ID=my-gcp-project BQAA_DATASET=agent_analytics
check '  what bq prints when it succeeds is not shown' quiet "$log"
check 'it creates the events dataset in US' has 'bq --quiet --project_id=my-gcp-project --location=US mk --dataset' "$log"
check 'it creates the views dataset' has 'my-gcp-project:agent_analytics_reporting' "$log"
check 'the table DDL names the table' has 'CREATE TABLE IF NOT EXISTS `my-gcp-project.agent_analytics.agent_events`' "$log"
check 'the table gets its event_id column' has 'ADD COLUMN IF NOT EXISTS event_id STRING' "$log"
check 'the model view is made in the views dataset' has 'CREATE OR REPLACE VIEW `my-gcp-project.agent_analytics_reporting.daily_usage_by_model`' "$log"
check 'the user view is made in the views dataset' has 'CREATE OR REPLACE VIEW `my-gcp-project.agent_analytics_reporting.daily_usage_by_user`' "$log"
check 'the views read the events table' has 'FROM `my-gcp-project.agent_analytics.agent_events`' "$log"
check "the views keep to this mod's rows" test "$(grep -cF "AND JSON_VALUE(attributes, '\$.writer.plugin') = 'bigquery-agent-analytics-mod'" "$log")" -eq 2
check 'no placeholder is left' lacks '{' "$log"
check 'queries are standard SQL in the location' has 'bq --quiet --project_id=my-gcp-project query --use_legacy_sql=false --location=US' "$log"
check 'three queries in all: the table, then the two views' test "$(grep -c -- '--- sql' "$log")" -eq 3
check 'at the end it says that it is done and where the mod writes' has 'Done. The mod writes to my-gcp-project.agent_analytics.agent_events' "$log.out"
check 'default solo output points to setup.sh --team and docs/service-account-auth.md' has 'setup.sh --team' "$log.out"
check 'default solo output omits the full team bootstrap command' lacks 'setup_gcp_prereqs.py' "$log.out"

team_log="$work/team.log"
check 'a --team run succeeds' env SETUP_ARGS=--team bash -c "$(declare -f run_setup); work='$work'; plugin='$plugin'; run_setup '$team_log' BQAA_PROJECT_ID=my-gcp-project BQAA_DATASET=agent_analytics"
check 'with --team, zero bq calls are made (print-only)' test ! -s "$team_log"
check 'with --team, output notes it does not run bq or create BigQuery resources' has 'does not run bq' "$team_log.out"
check 'with --team, the next step names the project and dataset, and no table, views dataset or location (the defaults)' bash -c "grep -qF -- '--project my-gcp-project --dataset agent_analytics --no-create-dataset --no-create-table' '$team_log.out'"
printf -v bootstrap '%q' "$plugin/scripts/setup_gcp_prereqs.py"
check "with --team, the next step runs the bootstrap that sits beside setup.sh, by its full path" has "python3 $bootstrap" "$team_log.out"
check 'with --team, the next step notes that --execute needs a virtual environment with google-cloud-bigquery' has 'google-cloud-bigquery' "$team_log.out"
# shellcheck disable=SC2088
check 'with --team, the next step puts the virtual environment in ~/.bqaa-mod/venv, outside the plugin folder' has '~/.bqaa-mod/venv' "$team_log.out"
check 'with --team, the next step never creates .venv inside the plugin folder' lacks '.venv' "$team_log.out"
check 'the next step sends nobody to a checkout of another repository' bash -c "! grep -qE 'github\.com|git clone' '$team_log.out'"

# 2. Run again with both datasets there: nothing is made but the views.
log="$work/again.log"
check 'a second run succeeds' run_setup "$log" BQAA_PROJECT_ID=my-gcp-project BQAA_DATASET=agent_analytics BQ_EXISTING='agent_analytics agent_analytics_reporting'
check '  what bq prints when it succeeds is not shown, for datasets that are there' quiet "$log"
check 'no dataset is created again' lacks 'mk --dataset' "$log"
check 'the table DDL runs again (CREATE ... IF NOT EXISTS)' has 'CREATE TABLE IF NOT EXISTS' "$log"

# 3. Other names, and the fallbacks the mod reads.
log="$work/names.log"
check 'fallback variables and a views dataset of its own (without --team)' run_setup "$log" GOOGLE_CLOUD_PROJECT=other-project BQ_DATASET=events BQ_TABLE=coding_events BQAA_LOCATION=EU BQAA_VIEWS_DATASET=reports
check 'the table comes from BQ_TABLE' has '`other-project.events.coding_events`' "$log"
check 'the views go to BQAA_VIEWS_DATASET' has '`other-project.reports.daily_usage_by_model`' "$log"
check 'the location is EU' has '--location=EU mk --dataset' "$log"
check 'the table option is printed when not the default' has '  table: coding_events' "$log.out"

team_names_log="$work/team-names.log"
check 'fallback variables with --team succeed without calling bq' env SETUP_ARGS=--team bash -c "$(declare -f run_setup); work='$work'; plugin='$plugin'; run_setup '$team_names_log' GOOGLE_CLOUD_PROJECT=other-project BQ_DATASET=events BQ_TABLE=coding_events BQAA_LOCATION=EU BQAA_VIEWS_DATASET=reports"
check 'with custom vars and --team, zero bq calls are made' test ! -s "$team_names_log"
check 'the next step carries the table, the views dataset and the location' has '--project other-project --dataset events --table coding_events --views-dataset reports --location EU --no-create-dataset --no-create-table' "$team_names_log.out"

# 4. A dry run calls bq for nothing and prints the SQL; --dry-run --team prints only the team command.
log="$work/dry.log"
check 'a dry run succeeds' env SETUP_ARGS=--dry-run bash -c "$(declare -f run_setup); work='$work'; plugin='$plugin'; run_setup '$log' BQAA_PROJECT_ID=my-gcp-project BQAA_DATASET=agent_analytics"
check 'a dry run makes no bq call' test ! -s "$log"
check 'a dry run prints the view SQL' has 'CREATE OR REPLACE VIEW `my-gcp-project.agent_analytics_reporting.daily_usage_by_model`' "$log.out"
check 'a dry run does not say that it is done' lacks 'Done.' "$log.out"
check 'a dry run does not say that the mod writes to the table' lacks 'The mod writes to' "$log.out"
check 'a dry run says at the end that it made no changes' has 'Dry run complete: no changes were made.' "$log.out"

dry_team_log="$work/dry-team.log"
check 'a --dry-run --team run succeeds' env SETUP_ARGS='--dry-run --team' bash -c "$(declare -f run_setup); work='$work'; plugin='$plugin'; run_setup '$dry_team_log' BQAA_PROJECT_ID=my-gcp-project BQAA_DATASET=agent_analytics"
check 'a --dry-run --team run makes no bq call' test ! -s "$dry_team_log"
check 'a --dry-run --team run prints the setup_gcp_prereqs.py command' has '--project my-gcp-project --dataset agent_analytics --no-create-dataset --no-create-table' "$dry_team_log.out"

# 5. Names that are not plain names, and missing settings, stop it before any call.
for bad in 'BQAA_DATASET=x;DROP' 'BQAA_DATASET=a.b' 'BQAA_TABLE=t`s' 'BQAA_VIEWS_DATASET=v-w' 'BQAA_PROJECT_ID=My_Project' 'BQAA_LOCATION=us east'; do
  log="$work/bad.log"
  check "refused: $bad" bash -c "$(declare -f run_setup); work='$work'; plugin='$plugin'; ! run_setup '$log' BQAA_PROJECT_ID=my-gcp-project BQAA_DATASET=agent_analytics '$bad'"
  check "no bq call for: $bad" test ! -s "$log"
done
log="$work/none.log"
check 'no project: refused' bash -c "$(declare -f run_setup); work='$work'; plugin='$plugin'; ! run_setup '$log' BQAA_DATASET=agent_analytics"
check 'no project: says which variable' has 'set BQAA_PROJECT_ID' "$log.err"
check 'an unknown argument is refused' bash -c "! bash '$plugin/setup.sh' --force 2>/dev/null"

help_log="$work/help.log"
: >"$help_log"
check '--help succeeds without project or dataset' bash -c "env -i PATH='$work/bin:/usr/bin:/bin' BQ_LOG='$help_log' bash '$plugin/setup.sh' --help >'$help_log.out' 2>'$help_log.err'"
check '--help makes no bq call' test ! -s "$help_log"
check '--help prints Usage:' has 'Usage:' "$help_log.out"
check '--help lists BQAA_PROJECT_ID' has 'BQAA_PROJECT_ID' "$help_log.out"
check '--help omits the Apache license header' lacks 'Licensed under the Apache License' "$help_log.out"
short_log="$work/short-help.log"
: >"$short_log"
check '-h matches --help' bash -c "env -i PATH='$work/bin:/usr/bin:/bin' BQ_LOG='$short_log' bash '$plugin/setup.sh' -h >'$short_log.out' 2>'$short_log.err' && cmp -s '$help_log.out' '$short_log.out' && test ! -s '$short_log'"

# 6. The command the mod prints when BigQuery cannot find the dataset (the
# shape tests/destination.test.ts holds it to) sets every name setup.sh
# reads: a views dataset, project, dataset or table already set in the shell
# that runs it, valid or not, changes nothing.
printed="BQAA_PROJECT_ID=my-gcp-project BQAA_DATASET=agent_analytics BQAA_TABLE=agent_events BQAA_VIEWS_DATASET=agent_analytics_reporting BQAA_LOCATION=US bash '$plugin/setup.sh'"
for inherited in ambient_reports v-w; do
  log="$work/printed-$inherited.log"
  : >"$log"
  check "the printed command runs with BQAA_VIEWS_DATASET=$inherited in the shell" env -i PATH="$work/bin:/usr/bin:/bin" BQ_LOG="$log" BQAA_VIEWS_DATASET="$inherited" GCP_PROJECT_ID=other-project BQ_DATASET=other_dataset BQ_TABLE=other_table bash -c "$printed >'$log.out' 2>'$log.err'"
  check "  its views go to agent_analytics_reporting" has 'CREATE OR REPLACE VIEW `my-gcp-project.agent_analytics_reporting.daily_usage_by_user`' "$log"
  check "  nothing goes to $inherited" lacks "$inherited" "$log"
  check "  nothing goes to the shell's project, dataset or table" bash -c "! grep -qE 'other-project|other_dataset|other_table' '$log'"
done

# 7. When a bq command fails, setup.sh prints the error, which bq writes to
# stdout, on stderr and stops there. Only a `show` that says the dataset was
# not found means that it is missing.
calls=0
for failing in show mk query; do # the first three calls of a first run, in order
  calls=$((calls + 1))
  log="$work/fail-$failing.log"
  check "a bq $failing that fails makes the run exit 1" exits 1 run_setup "$log" BQAA_PROJECT_ID=my-gcp-project BQAA_DATASET=agent_analytics BQ_FAIL="$failing"
  check "  the error of bq $failing is on stderr" has "BigQuery error in $failing operation: Not found: Project my-gcp-project" "$log.err"
  check "  no bq command runs after the bq $failing (calls: $calls)" test "$(grep -c '^bq ' "$log")" -eq "$calls"
done
check 'a project that was not found does not report the dataset as missing' lacks 'is missing: making it' "$work/fail-show.log.out"
log="$work/denied.log"
denied='Access Denied: Dataset my-gcp-project:agent_analytics: Permission bigquery.datasets.get denied on dataset my-gcp-project:agent_analytics (or it may not exist).'
check 'a dataset that may not be read makes the run exit 1' exits 1 run_setup "$log" BQAA_PROJECT_ID=my-gcp-project BQAA_DATASET=agent_analytics BQ_FAIL=show BQ_ERROR="$denied"
check '  the error is on stderr' has "$denied" "$log.err"
check '  no bq command runs after the bq show' test "$(grep -c '^bq ' "$log")" -eq 1
check '  the dataset is not reported as missing' lacks 'is missing: making it' "$log.out"
check 'a dataset that was not found is reported as missing, without the bq error' bash -c "grep -qF 'is missing: making it' '$work/first.log.out' && test ! -s '$work/first.log.err'"
check 'an error is printed as it is, also where echo reads backslashes' bash -c "BQAA_PROJECT_ID='a\\tb' BQAA_DATASET=x bash -O xpg_echo '$plugin/setup.sh' 2>&1 | grep -qF 'a\\tb'"

echo "$passed passed, $failed failed"
((failed == 0))
