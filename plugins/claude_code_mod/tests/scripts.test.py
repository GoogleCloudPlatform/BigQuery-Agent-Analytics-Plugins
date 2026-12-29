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

"""Offline test of scripts/run_bq.py and scripts/setup_gcp_prereqs.py.

Nothing reaches Google Cloud and nothing needs the Python BigQuery client:
the client is a stand-in module, gcloud and bq are a stand-in for
subprocess.run, and the plans and messages are the ones the scripts print.
  - run_bq.py: the names that go into the SQL (a plain name is filled in, any
    other is refused before a client is made), the timestamps, the billing
    limit, the dry run, the errors, the variables it reads and its exit status;
  - setup_gcp_prereqs.py: a dry run (the default) calls no program, the
    arguments it refuses, the plan it prints for the documented command, what
    it checks before it grants anything, the dataset access it rewrites, and an
    --execute run that stops before any change or applies only the narrow
    grants;
  - the repository: the docs, the SQL headers and setup.sh name scripts that
    exist, the commands they show parse, and build_dist.sh ships the folder;
    the docs' lookup of the installed copy picks the highest version under
    CLAUDE_CONFIG_DIR (else ~/.claude), and no doc makes a virtual
    environment in a shared /tmp path.
Needs only the standard library (and bash, for the setup.sh check, and sh,
for the lookup). Run from anywhere:
  python3 plugins/claude_code_mod/tests/scripts.test.py
Exit 0: every check passed; 1: a check failed
"""

import argparse
import builtins
import contextlib
import dataclasses
import datetime
import importlib.util
import io
import json
import os
import pathlib
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import traceback
import types

sys.dont_write_bytecode = True

PLUGIN = pathlib.Path(__file__).resolve().parent.parent
SCRIPTS = PLUGIN / 'scripts'
UTC = datetime.timezone.utc

passed = 0
failed = 0


def check(what, ok, detail=''):
    global passed, failed
    if ok:
        passed += 1
        print(f'ok - {what}')
    else:
        failed += 1
        print(f'not ok - {what}' + (f': {detail}' if detail else ''))


def refused(what, function, *params, error=Exception):
    """A check that function(*params) raises `error`."""
    try:
        function(*params)
    except error:
        check(what, True)
    else:
        check(what, False, 'it was accepted')


def load(name, alias=None):
    """A script, imported from its file (it is not a package), under the name `alias` when one is given."""
    spec = importlib.util.spec_from_file_location(alias or f'bqaa_{name}', SCRIPTS / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # a dataclass finds its module here
    spec.loader.exec_module(module)
    return module


@contextlib.contextmanager
def environment(**values):
    """The process environment without any variable the scripts read, then with these."""
    saved = dict(os.environ)
    for key in list(os.environ):
        if key.startswith(('BQAA_', 'BQ_', 'GCP_', 'GOOGLE_CLOUD_', 'GOOGLE_APPLICATION')):
            del os.environ[key]
    os.environ.update(values)
    try:
        yield
    finally:
        os.environ.clear()
        os.environ.update(saved)


@contextlib.contextmanager
def patched(target, **attributes):
    """Attributes of an object replaced for a while."""
    saved = {name: getattr(target, name) for name in attributes}
    for name, value in attributes.items():
        setattr(target, name, value)
    try:
        yield
    finally:
        for name, value in saved.items():
            setattr(target, name, value)


@contextlib.contextmanager
def modules(replacements):
    """sys.modules with these entries replaced (None makes an import fail), put back after."""
    missing = object()
    saved = {name: sys.modules.get(name, missing) for name in replacements}
    sys.modules.update(replacements)
    try:
        yield
    finally:
        for name, module in saved.items():
            if module is missing:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = module


NO_CLIENT = {'google': None, 'google.cloud': None, 'google.cloud.bigquery': None, 'google.cloud.exceptions': None}


def call(function, *argv):
    """(status, stdout, stderr) of function(argv). A SystemExit is its code, or, with a message, 1."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            status = function(list(argv))
        except SystemExit as exit_:
            status = exit_.code
            if isinstance(status, str):
                print(status, file=err)
                status = 1
            elif status is None:
                status = 0
    return status, out.getvalue(), err.getvalue()


def clean_environment():
    """A copy of the environment for a child process, without the variables the scripts read."""
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(('BQAA_', 'BQ_', 'GCP_', 'GOOGLE_CLOUD_', 'GOOGLE_APPLICATION'))}
    env['PYTHONDONTWRITEBYTECODE'] = '1'
    return env


# ---------------------------------------------------------------------------
# run_bq.py
# ---------------------------------------------------------------------------

run_bq = load('run_bq')


class FakeBigQuery:
    """Stands in for the google.cloud.bigquery module, and keeps what run_bq asks of it."""

    def __init__(self, rows=(), scanned=0, error=None, on_query=None):
        self.clients, self.queries, self.fetched = [], [], 0
        outer = self

        class Job:
            total_bytes_processed = scanned

            def result(self):
                outer.fetched += 1
                return iter(list(rows))

        class Client:
            def __init__(self, project=None, credentials=None, client_options=None):
                self.project = project
                self.credentials = credentials
                self.client_options = client_options
                outer.clients.append(self)

            def query(self, sql, job_config=None):
                outer.queries.append((sql, job_config))
                if on_query is not None:
                    on_query(self, sql, job_config)
                if error:
                    raise RuntimeError(error)
                return Job()

        class QueryJobConfig:
            def __init__(self, **options):
                self.__dict__.update(options)

        class ScalarQueryParameter:
            def __init__(self, name, type_, value):
                self.name, self.type_, self.value = name, type_, value

        self.Client = Client
        self.QueryJobConfig = QueryJobConfig
        self.ScalarQueryParameter = ScalarQueryParameter


def run_bq_with(fake, *argv, **env):
    """(status, stdout, stderr) of run_bq.main(argv) with this stand-in client and environment."""
    with environment(**env), patched(run_bq, load_bigquery=lambda: fake):
        return call(run_bq.main, *argv)


def parameters(config):
    return {p.name: (p.type_, p.value) for p in config.query_parameters}


def dt(*parts):
    return datetime.datetime(*parts, tzinfo=UTC)


def run_bq_checks():
    sql = 'SELECT * FROM `{PROJECT}.{DATASET}.{TABLE}` WHERE timestamp BETWEEN @start AND @end'
    base = ['--project', 'my-gcp-project', '--dataset', 'agent_analytics']

    # The names go into the SQL text: a plain name is filled in, anything else is refused.
    twice = 'SELECT 1 FROM `{PROJECT}.{DATASET}.{TABLE}` UNION ALL SELECT 2 FROM `{PROJECT}.{DATASET}.{TABLE}`'
    filled = run_bq.inject_placeholders(twice, 'my-gcp-project', 'agent_analytics', 'agent_events')
    check('every placeholder is filled in', filled == twice.replace('{PROJECT}', 'my-gcp-project')
          .replace('{DATASET}', 'agent_analytics').replace('{TABLE}', 'agent_events'), filled)
    check('a domain-scoped project id is taken',
          run_bq.inject_placeholders('{PROJECT}', 'example.com:my-project', 'agent_analytics', 'agent_events')
          == 'example.com:my-project')
    check('a name of 1024 characters is taken',
          run_bq.inject_placeholders('{DATASET}', 'my-gcp-project', 'a' * 1024, 'agent_events') == 'a' * 1024)
    good = ('my-gcp-project', 'agent_analytics', 'agent_events')
    for what, names in {
        'a dataset with a semicolon': (good[0], 'x;DROP', good[2]),
        'a dataset with a dot': (good[0], 'a.b', good[2]),
        'a table with a backtick': (good[0], good[1], 't`s'),
        'a dataset that ends in a newline': (good[0], 'agent_analytics\n', good[2]),
        'a table that ends in a newline': (good[0], good[1], 'agent_events\n'),
        'a project that ends in a newline': ('my-gcp-project\n', good[1], good[2]),
        'an uppercase project': ('My_Project', good[1], good[2]),
        'a project that is too short': ('abc', good[1], good[2]),
        'a project with a space': ('my gcp project', good[1], good[2]),
        'a dataset over 1024 characters': (good[0], 'a' * 1025, good[2]),
        'no project': ('', good[1], good[2]),
        'no dataset': (good[0], '', good[2]),
        'an empty table': (good[0], good[1], ''),
    }.items():
        refused(f'refused: {what}', run_bq.inject_placeholders, sql, *names, error=ValueError)
    for dataset in ('x;DROP', 'a.b', 'agent_analytics\n'):
        fake = FakeBigQuery()
        status, out, err = run_bq_with(fake, '--project', 'my-gcp-project', '--dataset', dataset, 'SELECT 1')
        check(f'a dataset of {dataset!r}: exit 1 before any client is made',
              status == 1 and fake.clients == [] and fake.queries == [], f'{status} {err!r}')

    # Timestamps.
    check('a bare start is the first instant of the day', run_bq.parse_ts('2026-10-01') == dt(2026, 10, 1))
    check('a bare end is the last microsecond of the day',
          run_bq.parse_ts('2026-10-01', is_end=True) == dt(2026, 10, 1, 23, 59, 59, 999999))
    check('--end takes a bare date as the end of that day',
          run_bq.parse_end_ts('2026-10-01') == dt(2026, 10, 1, 23, 59, 59, 999999))
    check('a timestamp ending in Z keeps its time', run_bq.parse_ts('2026-10-01T12:30:00Z') == dt(2026, 10, 1, 12, 30))
    check('a timestamp with no offset is UTC', run_bq.parse_ts('2026-10-01T12:30:00') == dt(2026, 10, 1, 12, 30))
    check('a timestamp with an offset keeps it', run_bq.parse_ts('2026-10-01T12:30:00+02:00') == dt(2026, 10, 1, 10, 30))
    check('an end timestamp keeps its time too',
          run_bq.parse_end_ts('2026-10-01T12:30:00Z') == dt(2026, 10, 1, 12, 30))
    for text in ('yesterday', '2026-13-01', '2026-02-30', ''):
        refused(f'a timestamp of {text!r} is refused', run_bq.parse_ts, text, error=argparse.ArgumentTypeError)
    check('--max-gb takes a positive number', run_bq.positive_float('0.5') == 0.5)
    for text in ('0', '-1', 'abc', 'nan', 'inf', ''):
        refused(f'--max-gb {text!r} is refused', run_bq.positive_float, text, error=argparse.ArgumentTypeError)
    check('bytes are written for a person',
          [run_bq.format_bytes(n) for n in (0, 1536, 2 ** 30)] == ['0.00 B', '1.50 KB', '1.00 GB'])

    # A run: the names filled in, the parameters bound, the bytes limited, one JSON object per row.
    fake = FakeBigQuery(rows=[{'day': datetime.date(2026, 10, 1), 'n': 3, 'tool': None},
                              {'day': datetime.date(2026, 10, 2), 'n': 4, 'tool': 'Bash'}])
    status, out, err = run_bq_with(fake, *base, '--start', '2026-10-01', '--end', '2026-10-31', '--max-gb', '2', sql)
    check('a run succeeds, and writes nothing to stderr', status == 0 and err == '', f'{status} {err!r}')
    check('it prints one JSON object per row, a line each',
          [json.loads(line) for line in out.splitlines()]
          == [{'day': '2026-10-01', 'n': 3, 'tool': None}, {'day': '2026-10-02', 'n': 4, 'tool': 'Bash'}], out)
    query, config = fake.queries[0] if fake.queries else ('', None)
    check('one client, for the project', len(fake.clients) == 1 and fake.clients[0].project == 'my-gcp-project')
    check('the names are filled into the SQL',
          'FROM `my-gcp-project.agent_analytics.agent_events`' in query and '{' not in query, query)
    check('the bytes billed are limited to --max-gb', config.maximum_bytes_billed == 2 * 2 ** 30)
    check('the query is standard SQL, and not a dry run',
          config.use_legacy_sql is False and not getattr(config, 'dry_run', False))
    check('@start and @end are bound as TIMESTAMPs, a bare end at the end of its day',
          parameters(config) == {'start': ('TIMESTAMP', dt(2026, 10, 1)),
                                 'end': ('TIMESTAMP', dt(2026, 10, 31, 23, 59, 59, 999999))}, parameters(config))
    fake = FakeBigQuery()
    run_bq_with(fake, *base, '--trace-id', 'trace-1', '--start', '2026-10-01T00:00:00Z', 'SELECT 1')
    check('@trace_id is bound as a STRING, and only the flags given are bound',
          parameters(fake.queries[0][1]) == {'start': ('TIMESTAMP', dt(2026, 10, 1)), 'trace_id': ('STRING', 'trace-1')})
    fake = FakeBigQuery()
    run_bq_with(fake, *base, 'SELECT 1')
    check('with no flags, nothing is bound, and 1 GB is the limit',
          parameters(fake.queries[0][1]) == {} and fake.queries[0][1].maximum_bytes_billed == 2 ** 30)
    fake = FakeBigQuery(rows=[{'x': 1}])
    status, out, err = run_bq_with(fake, *base, '-- 1. Event counts\nSELECT 1')
    check('a query that begins with a SQL comment is a query, not an option',
          status == 0 and fake.queries and fake.queries[0][0] == '-- 1. Event counts\nSELECT 1', f'{status} {err!r}')
    status, out, err = run_bq_with(FakeBigQuery(), *base, '--start', '2026-10-01', '--end', '2026-10-01', 'SELECT 1')
    check('a start and an end on one day are a whole day', status == 0, err)

    # A dry run: BigQuery's estimate, nothing fetched, nothing billed.
    fake = FakeBigQuery(scanned=1536)
    status, out, err = run_bq_with(fake, *base, '--dry-run', sql)
    check('a dry run succeeds', status == 0 and err == '', f'{status} {err!r}')
    check('it prints the estimate as one JSON object',
          out.strip() and json.loads(out) == {'dry_run': True, 'total_bytes_processed': 1536,
                                             'human_readable': '1.50 KB', 'exceeds_limit': False, 'limit_gb': 1}, out)
    config = fake.queries[0][1] if fake.queries else None
    check('it asks BigQuery for an estimate that skips the cache',
          config is not None and config.dry_run is True and config.use_query_cache is False)
    check('it fetches no rows, and sets no billing limit',
          fake.fetched == 0 and not hasattr(config, 'maximum_bytes_billed'))
    check('a dry run over the limit says so',
          json.loads(run_bq_with(FakeBigQuery(scanned=2 ** 30 + 1), *base, '--dry-run', 'SELECT 1')[1])['exceeds_limit'] is True)
    check('a dry run at the limit does not',
          json.loads(run_bq_with(FakeBigQuery(scanned=2 ** 30), *base, '--dry-run', 'SELECT 1')[1])['exceeds_limit'] is False)
    check('a fractional limit is reported as given',
          json.loads(run_bq_with(FakeBigQuery(scanned=1), *base, '--dry-run', '--max-gb', '0.5', 'SELECT 1')[1])['limit_gb'] == 0.5)

    # Errors: an ERROR line on stderr, exit 1; a bad argument, exit 2.
    fake = FakeBigQuery(error='Query exceeded limit for bytes billed: 1073741824. 2147483648 or higher are needed.')
    status, out, err = run_bq_with(fake, *base, sql)
    check('a client error is an ERROR line and exit 1',
          status == 1 and out == '' and err.startswith('ERROR: Query exceeded limit for bytes billed'), f'{status} {err!r}')
    status, out, err = run_bq_with(fake, *base, '--dry-run', sql)
    check('a dry run says so in its ERROR line', status == 1 and err.startswith('ERROR (dry-run): '), f'{status} {err!r}')
    fake = FakeBigQuery()
    status, out, err = run_bq_with(fake, '--dataset', 'agent_analytics', 'SELECT 1')
    check('no project: exit 1, naming the variable, with no client made',
          status == 1 and 'BQAA_PROJECT_ID' in err and fake.clients == [], f'{status} {err!r}')
    status, out, err = run_bq_with(fake, '--project', 'my-gcp-project', 'SELECT 1')
    check('no dataset: exit 1, naming the variable, with no client made',
          status == 1 and 'BQAA_DATASET' in err and fake.clients == [], f'{status} {err!r}')
    for what, argv in (('a start after the end', ['--start', '2026-10-31', '--end', '2026-10-01', 'SELECT 1']),
                       ('a limit of 0', ['--max-gb', '0', 'SELECT 1']),
                       ('a start that is no date', ['--start', 'yesterday', 'SELECT 1']),
                       ('no query', []),
                       ('both positional query and --query', ['--query', '1', 'SELECT 1']),
                       ('an unknown --query ID', ['--query', 'V99'])):
        fake = FakeBigQuery()
        status, out, err = run_bq_with(fake, *base, *argv)
        check(f'{what}: exit 2 with the usage', status == 2 and 'usage:' in err and fake.clients == [], f'{status} {err!r}')
    # Named queries via --query / -q (1..8 and V1..V7, case-insensitive) and ADC quota-project warning filter.
    named_map = run_bq.load_named_queries()
    check('load_named_queries loads 1..8 and V1..V7',
          list(named_map) == ['1', '2', '3', '4', '5', '6', '7', '8', 'V1', 'V2', 'V3', 'V4', 'V5', 'V6', 'V7'],
          list(named_map))
    for flag, qid, expected_id in (('--query', '4', '4'), ('-q', 'V5', 'V5'), ('--query', 'v1', 'V1')):
        fake = FakeBigQuery(rows=[{'ok': 1}])
        status, out, err = run_bq_with(fake, *base, flag, qid)
        expected_sql = run_bq.inject_placeholders(named_map[expected_id], 'my-gcp-project', 'agent_analytics', 'agent_events')
        check(f'{flag} {qid} resolves to query {expected_id} and runs it',
              status == 0 and len(fake.queries) == 1 and fake.queries[0][0] == expected_sql, f'{status} {err!r}')

    # @trace_id pre-client validation and @start/@end 7-day UTC defaults when referenced.
    check('referenced_params ignores comments, strings, backticks and mid-word @, while matching real @params',
          run_bq.referenced_params(
              "-- @trace_id @start\n# @end\n/* @trace_id */\n"
              "SELECT '@start', \"a\\\" @trace_id b\", '''@end''', \"\"\"@start\"\"\", `@trace_id`, 'foo@end.com', "
              "'trailing\\\\' WHERE timestamp BETWEEN @START AND @end"
          ) == {'start', 'end'})
    check('referenced_params detects @trace_id outside literals',
          run_bq.referenced_params('SELECT * FROM t WHERE trace_id = @trace_id') == {'trace_id'})
    check('referenced_params ignores GoogleSQL @@ system variables while matching single-@ parameters',
          run_bq.referenced_params('SELECT @@start, @@error.message, @@time_zone') == set()
          and run_bq.referenced_params('SELECT @@trace_id, @start FROM t WHERE timestamp <= @end') == {'start', 'end'})
    fake = FakeBigQuery(rows=[{'ok': 1}])
    status, out, err = run_bq_with(fake, *base, 'SELECT @@trace_id, @@start, @@end')
    check('SQL with @@ system variables needs no --trace-id and binds no @start/@end parameters',
          status == 0 and parameters(fake.queries[0][1]) == {}, f'{status} {err!r}')
    fake = FakeBigQuery()
    status, out, err = run_bq_with(fake, *base, '--query', '6')
    check('--query 6 without --trace-id: exit 2 naming query 6, with no BigQuery client made',
          status == 2 and 'usage:' in err and 'query 6 needs --trace-id' in err and fake.clients == [],
          f'{status} {err!r}')
    fake = FakeBigQuery()
    status, out, err = run_bq_with(fake, *base, 'SELECT * FROM `{PROJECT}.{DATASET}.{TABLE}` WHERE trace_id = @trace_id')
    check('custom SQL with @trace_id and no --trace-id: exit 2 before creating a BigQuery client',
          status == 2 and 'usage:' in err and 'query needs --trace-id' in err and fake.clients == [],
          f'{status} {err!r}')
    fake = FakeBigQuery(rows=[{'ok': 1}])
    status, out, err = run_bq_with(fake, *base, "SELECT '-- @trace_id', '@trace_id' -- @trace_id")
    check('SQL mentioning @trace_id only in strings or comments needs no --trace-id and binds nothing',
          status == 0 and parameters(fake.queries[0][1]) == {}, f'{status} {err!r}')
    fixed_now = dt(2026, 11, 6, 12, 30)
    with patched(run_bq, _utc_now=lambda: fixed_now):
        fake = FakeBigQuery(rows=[{'ok': 1}])
        status, out, err = run_bq_with(fake, *base, '--query', '4')
        check('--query 4 with no --start/--end defaults @end to UTC now and @start to 7 days earlier',
              status == 0 and parameters(fake.queries[0][1]) == {
                  'start': ('TIMESTAMP', dt(2026, 10, 30, 12, 30)),
                  'end': ('TIMESTAMP', fixed_now),
              }, f'{status} {err!r} {fake.queries and parameters(fake.queries[0][1])}')
        fake = FakeBigQuery(rows=[{'ok': 1}])
        status, out, err = run_bq_with(fake, *base, '--query', '4', '--start', '2026-11-01')
        check('--query 4 with --start only defaults @end to UTC now',
              status == 0 and parameters(fake.queries[0][1]) == {
                  'start': ('TIMESTAMP', dt(2026, 11, 1)),
                  'end': ('TIMESTAMP', fixed_now),
              }, f'{status} {err!r}')
        fake = FakeBigQuery(rows=[{'ok': 1}])
        status, out, err = run_bq_with(fake, *base, '--query', '4', '--end', '2026-11-06')
        check('--query 4 with --end only defaults @start to 7 days before @end',
              status == 0 and parameters(fake.queries[0][1]) == {
                  'start': ('TIMESTAMP', dt(2026, 10, 30, 23, 59, 59, 999999)),
                  'end': ('TIMESTAMP', dt(2026, 11, 6, 23, 59, 59, 999999)),
              }, f'{status} {err!r}')
        fake = FakeBigQuery()
        status, out, err = run_bq_with(fake, *base, '--query', '4', '--start', '2026-11-10')
        check('future --start without --end fails with exit 2 after @end defaults to UTC now',
              status == 2 and 'is after --end' in err and fake.clients == [], f'{status} {err!r}')
        fake = FakeBigQuery(rows=[{'span_id': 's1'}])
        status, out, err = run_bq_with(fake, *base, '--query', '6', '--trace-id', 'trace-1')
        check('--query 6 with --trace-id binds trace_id alongside defaulted @start and @end',
              status == 0 and parameters(fake.queries[0][1]) == {
                  'start': ('TIMESTAMP', dt(2026, 10, 30, 12, 30)),
                  'end': ('TIMESTAMP', fixed_now),
                  'trace_id': ('STRING', 'trace-1'),
              }, f'{status} {err!r}')

    class QuotaWarningBigQuery(FakeBigQuery):
        def __init__(self):
            super().__init__(rows=[{'ok': 1}])
            orig_client = self.Client

            class WarnClient(orig_client):
                def __init__(self, project=None, credentials=None, client_options=None):
                    import warnings as _w
                    _w.warn(
                        'Your application has authenticated using end user credentials from Google Cloud SDK '
                        'without a quota project. You might receive a "quota exceeded" or "API not enabled" error.',
                        UserWarning,
                        stacklevel=2,
                    )
                    super().__init__(project=project, credentials=credentials, client_options=client_options)

            self.Client = WarnClient

    status, out, err = run_bq_with(QuotaWarningBigQuery(), *base, '--query', '1')
    check('run_bq suppresses the Google Cloud SDK ADC quota-project UserWarning on stderr',
          status == 0 and 'without a quota project' not in err and err == '', f'{status} {err!r}')

    # --quota-project, GOOGLE_CLOUD_QUOTA_PROJECT, and 403 ADC quota-project fallback.
    class FakeCreds:
        def __init__(self, quota_project_id):
            self.quota_project_id = quota_project_id

        def with_quota_project(self, quota_project_id):
            return FakeCreds(quota_project_id)

    def make_fake_google_auth(adc_quota_project):
        calls = []
        auth_mod = types.ModuleType('google.auth')

        def default(scopes=None):
            calls.append(scopes)
            return FakeCreds(adc_quota_project), 'adc-default-proj'

        auth_mod.default = default
        google_pkg = types.ModuleType('google')
        google_pkg.auth = auth_mod
        return {'google': google_pkg, 'google.auth': auth_mod}, calls

    # Default run never forces client_options.quota_project_id=args.project.
    fake = FakeBigQuery(rows=[{'ok': 1}])
    status, out, err = run_bq_with(fake, *base, 'SELECT 1')
    check('default run leaves client_options and credentials unset (never forces --project as quota project)',
          status == 0 and len(fake.clients) == 1
          and fake.clients[0].client_options is None and fake.clients[0].credentials is None,
          f'{status} {err!r}')

    # Empty GOOGLE_CLOUD_QUOTA_PROJECT is treated as unset.
    fake = FakeBigQuery(rows=[{'ok': 1}])
    status, out, err = run_bq_with(fake, *base, 'SELECT 1', GOOGLE_CLOUD_QUOTA_PROJECT='')
    check('empty GOOGLE_CLOUD_QUOTA_PROJECT is treated as unset',
          status == 0 and fake.clients[0].client_options is None, f'{status} {err!r}')

    # Non-empty GOOGLE_CLOUD_QUOTA_PROJECT sets client_options, and --quota-project overrides it.
    fake = FakeBigQuery(rows=[{'ok': 1}])
    status, out, err = run_bq_with(fake, *base, 'SELECT 1', GOOGLE_CLOUD_QUOTA_PROJECT='env-quota-proj')
    check('GOOGLE_CLOUD_QUOTA_PROJECT sets client_options.quota_project_id',
          status == 0 and fake.clients[0].client_options == {'quota_project_id': 'env-quota-proj'},
          f'{status} {fake.clients[0].client_options!r} {err!r}')
    fake = FakeBigQuery(rows=[{'ok': 1}])
    status, out, err = run_bq_with(fake, *base, '--quota-project', 'flag-quota-proj', 'SELECT 1',
                                   GOOGLE_CLOUD_QUOTA_PROJECT='env-quota-proj')
    check('--quota-project overrides GOOGLE_CLOUD_QUOTA_PROJECT',
          status == 0 and fake.clients[0].client_options == {'quota_project_id': 'flag-quota-proj'},
          f'{status} {fake.clients[0].client_options!r} {err!r}')

    # Invalid --quota-project / GOOGLE_CLOUD_QUOTA_PROJECT fails with exit 1 before creating a client.
    for what, argv, env_vars in (
        ('bad --quota-project', ['--quota-project', 'Bad_Quota', 'SELECT 1'], {}),
        ('empty --quota-project', ['--quota-project', '', 'SELECT 1'], {}),
        ('bad GOOGLE_CLOUD_QUOTA_PROJECT', ['SELECT 1'], {'GOOGLE_CLOUD_QUOTA_PROJECT': 'not valid'}),
    ):
        fake = FakeBigQuery()
        status, out, err = run_bq_with(fake, *base, *argv, **env_vars)
        check(f'{what}: exit 1 before any client is made',
              status == 1 and 'not a project id' in err and fake.clients == [], f'{status} {err!r}')

    # 403 USER_PROJECT_DENIED triggers single retry with credentials.with_quota_project(None).
    def deny_adc_quota(client, sql, job_config):
        if client.credentials is None:
            raise RuntimeError(
                '403 POST https://bigquery.googleapis.com/bigquery/v2/projects/my-gcp-project/jobs: '
                'Caller does not have required permission to use project vertex-proj (USER_PROJECT_DENIED)'
            )

    fake = FakeBigQuery(rows=[{'n': 7}], on_query=deny_adc_quota)
    fake_auth_mods, auth_calls = make_fake_google_auth('vertex-proj')
    with modules(fake_auth_mods):
        status, out, err = run_bq_with(fake, *base, 'SELECT 1')
    check('403 USER_PROJECT_DENIED with ADC quota project retries once with with_quota_project(None) and succeeds',
          status == 0 and len(fake.clients) == 2
          and fake.clients[0].credentials is None
          and fake.clients[1].credentials is not None
          and fake.clients[1].credentials.quota_project_id is None
          and len(auth_calls) == 1
          and json.loads(out) == {'n': 7} and err == '',
          f'{status} clients={len(fake.clients)} out={out!r} err={err!r}')

    # Same 403 retry also succeeds under --dry-run.
    fake = FakeBigQuery(scanned=2048, on_query=deny_adc_quota)
    fake_auth_mods, _ = make_fake_google_auth('vertex-proj')
    with modules(fake_auth_mods):
        status, out, err = run_bq_with(fake, *base, '--dry-run', 'SELECT 1')
    check('403 USER_PROJECT_DENIED retry also succeeds under --dry-run',
          status == 0 and len(fake.clients) == 2 and json.loads(out)['total_bytes_processed'] == 2048 and err == '',
          f'{status} {out!r} {err!r}')

    # Explicit --quota-project or GOOGLE_CLOUD_QUOTA_PROJECT bypasses ADC fallback on 403.
    fake = FakeBigQuery(
        error='403 Caller does not have required permission to use project bad-qp (serviceusage.services.use)'
    )
    fake_auth_mods, auth_calls = make_fake_google_auth('vertex-proj')
    with modules(fake_auth_mods):
        status, out, err = run_bq_with(fake, *base, '--quota-project', 'bad-qp', 'SELECT 1')
    check('explicit --quota-project does not strip on 403 and hints serviceusage.services.use',
          status == 1 and len(fake.clients) == 1 and auth_calls == []
          and 'ERROR:' in err and 'serviceusage.services.use' in err,
          f'{status} clients={len(fake.clients)} {err!r}')

    # ADC without quota_project_id makes no duplicate retry on 403.
    fake = FakeBigQuery(error='403 USER_PROJECT_DENIED: permission to use project missing')
    fake_auth_mods, auth_calls = make_fake_google_auth(None)
    with modules(fake_auth_mods):
        status, out, err = run_bq_with(fake, *base, 'SELECT 1')
    check('403 when ADC has no quota_project_id makes no retry and hints --quota-project',
          status == 1 and len(fake.clients) == 1 and len(auth_calls) == 1
          and '--quota-project my-gcp-project' in err,
          f'{status} clients={len(fake.clients)} {err!r}')

    # Stripped retry also failing with 403 surfaces hint without retrying a second time.
    fake = FakeBigQuery(error='403 USER_PROJECT_DENIED: caller lacks serviceusage.services.use')
    fake_auth_mods, auth_calls = make_fake_google_auth('vertex-proj')
    with modules(fake_auth_mods):
        status, out, err = run_bq_with(fake, *base, 'SELECT 1')
    check('403 on stripped retry stops after 1 retry and names GOOGLE_CLOUD_QUOTA_PROJECT',
          status == 1 and len(fake.clients) == 2 and len(auth_calls) == 1
          and 'GOOGLE_CLOUD_QUOTA_PROJECT=my-gcp-project' in err,
          f'{status} clients={len(fake.clients)} {err!r}')

    # Stripped retry failing with a non-403 error (e.g. 400 USER_PROJECT_MISSING) still surfaces --quota-project hint.
    def deny_then_missing_user_project(client, sql, job_config):
        if client.credentials is None:
            raise RuntimeError(
                '403 POST https://bigquery.googleapis.com/bigquery/v2/projects/my-gcp-project/jobs: '
                'Caller does not have required permission to use project vertex-proj (USER_PROJECT_DENIED)'
            )
        raise RuntimeError(
            '400 POST https://bigquery.googleapis.com/bigquery/v2/projects/my-gcp-project/jobs: '
            'User project is missing for this credential (USER_PROJECT_MISSING)'
        )

    fake = FakeBigQuery(on_query=deny_then_missing_user_project)
    fake_auth_mods, auth_calls = make_fake_google_auth('vertex-proj')
    with modules(fake_auth_mods):
        status, out, err = run_bq_with(fake, *base, 'SELECT 1')
    check('non-403 failure on stripped retry (400 USER_PROJECT_MISSING) still prints --quota-project and GOOGLE_CLOUD_QUOTA_PROJECT hint',
          status == 1 and len(fake.clients) == 2 and len(auth_calls) == 1
          and 'USER_PROJECT_MISSING' in err
          and '--quota-project my-gcp-project' in err
          and 'GOOGLE_CLOUD_QUOTA_PROJECT=my-gcp-project' in err,
          f'{status} clients={len(fake.clients)} {err!r}')

    # Foreign 403 SERVICE_DISABLED naming ADC quota_project_id (!= --project) retries once without ADC quota project.
    def disable_foreign_adc_quota(client, sql, job_config):
        if client.credentials is None:
            raise RuntimeError(
                '403 POST https://bigquery.googleapis.com/bigquery/v2/projects/my-gcp-project/jobs: '
                'BigQuery API has not been used in project vertex-proj before or it is disabled. '
                'Enable it by visiting https://console.developers.google.com/apis/api/bigquery.googleapis.com/overview?project=vertex-proj '
                '(SERVICE_DISABLED)'
            )

    fake = FakeBigQuery(rows=[{'n': 11}], on_query=disable_foreign_adc_quota)
    fake_auth_mods, auth_calls = make_fake_google_auth('vertex-proj')
    with modules(fake_auth_mods):
        status, out, err = run_bq_with(fake, *base, 'SELECT 1')
    check('foreign 403 SERVICE_DISABLED naming ADC quota project retries once with with_quota_project(None) and succeeds',
          status == 0 and len(fake.clients) == 2 and len(auth_calls) == 1
          and fake.clients[1].credentials is not None
          and fake.clients[1].credentials.quota_project_id is None
          and json.loads(out) == {'n': 11} and err == '',
          f'{status} clients={len(fake.clients)} out={out!r} err={err!r}')

    # Foreign 403 SERVICE_DISABLED citing numeric project number (e.g. 725213578853) when had_adc_quota="vertex-proj" also retries.
    def disable_foreign_adc_quota_by_number(client, sql, job_config):
        if client.credentials is None:
            raise RuntimeError(
                '403 POST https://bigquery.googleapis.com/bigquery/v2/projects/my-gcp-project/jobs: '
                'BigQuery API has not been used in project 725213578853 before or it is disabled. '
                'Enable it by visiting https://console.developers.google.com/apis/api/bigquery.googleapis.com/overview?project=725213578853 '
                '(SERVICE_DISABLED)'
            )

    fake = FakeBigQuery(rows=[{'n': 12}], on_query=disable_foreign_adc_quota_by_number)
    fake_auth_mods, auth_calls = make_fake_google_auth('vertex-proj')
    with modules(fake_auth_mods):
        status, out, err = run_bq_with(fake, *base, 'SELECT 1')
    check('foreign 403 SERVICE_DISABLED naming numeric quota project number retries once with with_quota_project(None) and succeeds',
          status == 0 and len(fake.clients) == 2 and len(auth_calls) == 1
          and fake.clients[1].credentials is not None
          and fake.clients[1].credentials.quota_project_id is None
          and json.loads(out) == {'n': 12} and err == '',
          f'{status} clients={len(fake.clients)} out={out!r} err={err!r}')

    # Target-project 403 SERVICE_DISABLED naming --project does NOT retry and does NOT emit a quota-project hint.
    target_disabled_err = (
        '403 POST https://bigquery.googleapis.com/bigquery/v2/projects/my-gcp-project/jobs: '
        'BigQuery API has not been used in project my-gcp-project before or it is disabled (SERVICE_DISABLED)'
    )
    fake = FakeBigQuery(error=target_disabled_err)
    fake_auth_mods, auth_calls = make_fake_google_auth('vertex-proj')
    with modules(fake_auth_mods):
        status, out, err = run_bq_with(fake, *base, 'SELECT 1')
    check('target-project 403 SERVICE_DISABLED makes 1 call, 0 retries, and emits no quota-project hint',
          status == 1 and len(fake.clients) == 1 and len(auth_calls) == 1
          and 'SERVICE_DISABLED' in err and 'HINT:' not in err and '--quota-project' not in err,
          f'{status} clients={len(fake.clients)} {err!r}')

    # Same-project 403 SERVICE_DISABLED when ADC quota_project_id == --project does NOT retry.
    fake = FakeBigQuery(error=target_disabled_err)
    fake_auth_mods, auth_calls = make_fake_google_auth('my-gcp-project')
    with modules(fake_auth_mods):
        status, out, err = run_bq_with(fake, *base, 'SELECT 1')
    check('403 SERVICE_DISABLED when ADC quota_project_id equals --project makes 1 call and 0 retries',
          status == 1 and len(fake.clients) == 1 and len(auth_calls) == 1
          and 'SERVICE_DISABLED' in err and 'HINT:' not in err,
          f'{status} clients={len(fake.clients)} {err!r}')

    # Non-quota errors fail immediately without calling google.auth or retrying.
    fake = FakeBigQuery(error='404 Not found: Table my-gcp-project:agent_analytics.agent_events')
    fake_auth_mods, auth_calls = make_fake_google_auth('vertex-proj')
    with modules(fake_auth_mods):
        status, out, err = run_bq_with(fake, *base, 'SELECT 1')
    check('non-quota 404 error fails immediately without google.auth lookup or retry',
          status == 1 and len(fake.clients) == 1 and auth_calls == [] and 'ERROR: 404 Not found' in err,
          f'{status} clients={len(fake.clients)} {err!r}')

    with environment(), modules(NO_CLIENT):
        status, out, err = call(run_bq.main, '--help')
    check('--help needs no BigQuery client, documents --query and --quota-project, and never suggests global set-quota-project',
          status == 0 and '--max-gb' in out and '--query' in out
          and '--quota-project' in out and 'GOOGLE_CLOUD_QUOTA_PROJECT' in out
          and 'set-quota-project' not in out.replace('-\n', '-'),
          f'{status} {out!r} {err!r}')
    check('run_bq.py module docstring does not recommend global gcloud auth application-default set-quota-project',
          'set-quota-project' not in (run_bq.__doc__ or ''),
          run_bq.__doc__ or '')
    with environment(), modules(NO_CLIENT):
        status, out, err = call(run_bq.main, *base, 'SELECT 1')
    check('without the BigQuery client: exit 1, and how to install it',
          status == 1 and err.startswith('ERROR:') and 'pip install google-cloud-bigquery' in err, f'{status} {err!r}')

    # The variables it reads, first one set wins.
    with environment(BQAA_PROJECT_ID='bqaa-one-aaa', GCP_PROJECT_ID='gcp-two-aaaa', GOOGLE_CLOUD_PROJECT='gcp-three-aa',
                     BQAA_DATASET='bqaa_dataset', BQ_DATASET='bq_dataset', BQAA_TABLE='bqaa_table', BQ_TABLE='bq_table'):
        args = run_bq.parse_args(['SELECT 1'])
    check('the BQAA_ variables come first',
          (args.project, args.dataset, args.table) == ('bqaa-one-aaa', 'bqaa_dataset', 'bqaa_table'))
    with environment(GCP_PROJECT_ID='gcp-two-aaaa', GOOGLE_CLOUD_PROJECT='gcp-three-aa', BQ_DATASET='bq_dataset',
                     BQ_TABLE='bq_table'):
        args = run_bq.parse_args(['SELECT 1'])
    check('GCP_PROJECT_ID, BQ_DATASET and BQ_TABLE come next',
          (args.project, args.dataset, args.table) == ('gcp-two-aaaa', 'bq_dataset', 'bq_table'))
    with environment(GOOGLE_CLOUD_PROJECT='gcp-three-aa'):
        args = run_bq.parse_args(['SELECT 1'])
    check('GOOGLE_CLOUD_PROJECT is the last project, and the table defaults to agent_events',
          (args.project, args.dataset, args.table) == ('gcp-three-aa', '', 'agent_events'))
    with environment(BQAA_PROJECT_ID='bqaa-one-aaa'):
        args = run_bq.parse_args(['--project', 'flag-project-a', 'SELECT 1'])
    check('a flag comes before any variable', args.project == 'flag-project-a')

    # As a program.
    for argv, status_wanted, text in (([], 2, 'usage:'), (['--help'], 0, '--max-gb')):
        result = subprocess.run([sys.executable, str(SCRIPTS / 'run_bq.py'), *argv], capture_output=True, text=True,
                                env=clean_environment())
        check(f'run_bq.py {" ".join(argv) or "with no query"}: exit {status_wanted}',
              result.returncode == status_wanted and text in result.stdout + result.stderr,
              f'{result.returncode} {result.stderr!r}')


# ---------------------------------------------------------------------------
# setup_gcp_prereqs.py
# ---------------------------------------------------------------------------

setup = load('setup_gcp_prereqs')

PROJECT = 'my-gcp-project'
DATASET = 'agent_analytics'
VIEWS = 'agent_analytics_reporting'
TABLE = 'agent_events'
WRITER_EMAIL = f'bqaa-row-writer@{PROJECT}.iam.gserviceaccount.com'
WRITER = f'serviceAccount:{WRITER_EMAIL}'
ROLE = f'projects/{PROJECT}/roles/bqaaRowWriter'
TOKEN_CREATORS = 'group:bqaa-writers@example.com'
READERS = 'group:bqaa-readers@example.com'
BASE = ['--project', PROJECT, '--dataset', DATASET]
# The command the docs show (docs/service-account-auth.md, "Set it up").
DOCUMENTED = [*BASE, '--no-create-dataset', '--no-create-table', '--service-account', 'bqaa-row-writer',
              '--writer-role', 'row-writer', '--token-creator', TOKEN_CREATORS, '--reader', READERS]
# What a team adds to the project and dataset, as the bootstrap's hint, setup.sh --team and /bqaa-mod-setup show it.
TEAM_FLAGS = ('--service-account bqaa-row-writer --writer-role row-writer '
              '--token-creator group:WRITERS --reader group:READERS')


class Called(Exception):
    """A program was started by a run that must start none."""


@contextlib.contextmanager
def no_programs():
    """subprocess raises Called instead of starting anything."""
    def refuse(*args, **kwargs):
        raise Called(f'a program was started: {args[0] if args else kwargs}')
    with patched(subprocess, run=refuse, call=refuse, check_call=refuse, check_output=refuse, Popen=refuse):
        yield


def attempt(*argv, **env):
    """(status, stdout, stderr) of setup.main(argv) with no program and no BigQuery client to use."""
    with environment(**env), no_programs(), modules(NO_CLIENT):
        try:
            return call(setup.main, *argv)
        except Called as error:
            return 'called', '', str(error)


def steps_of(out):
    """[(label, what it runs)] from a printed plan, whose steps read `N. label` and an indented line."""
    steps = []
    for line in out.splitlines():
        numbered = re.fullmatch(r'(\d+)\. (.+)', line)
        if numbered and int(numbered.group(1)) == len(steps) + 1:
            steps.append([numbered.group(2), ''])
        elif line.startswith('   ') and steps and not steps[-1][1]:
            steps[-1][1] = line.strip()
    return [tuple(step) for step in steps]


def plan(*argv, **env):
    """The steps of the plan for argv, or None when the script did not print one."""
    status, out, err = attempt(*argv, **env)
    return steps_of(out) if status == 0 else None


def parsed(*argv, **env):
    """The arguments setup.main settles on for argv (a service account's principal filled in), or None.

    No program may start. A run that tries to (an --execute nobody asked for would check the credentials)
    raises Called, which fails the group, instead of calling the gcloud on this machine.
    """
    seen = []
    with environment(**env), no_programs(), patched(setup, _build_steps=lambda args: seen.append(args) or []):
        call(setup.main, *argv)
    return seen[0] if seen else None


def commands_of(steps):
    """The command lines of a plan: the steps that run gcloud or bq themselves, not a Python action."""
    return [command for _, command in steps if not command.startswith('python action:')]


def setup_dry_run_checks():
    status, out, err = attempt(*DOCUMENTED)
    check('the documented command is a dry run: exit 0, no program started, no BigQuery client needed',
          status == 0 and 'DRY RUN' in out and err == '', f'{status} {out!r} {err!r}')
    check('it says that nothing was changed or called, and how to apply the plan',
          'No changes made, and nothing called' in out and '--execute' in out, out)
    check('it prints the project, dataset, table and the writer',
          all(text in out for text in (f'project:  {PROJECT}', f'dataset:  {DATASET}', f'table:    {TABLE}',
                                       f'principal: {WRITER}')), out)
    status, out, err = attempt(*DOCUMENTED, '--dry-run')
    check('--dry-run is the same dry run', status == 0 and 'DRY RUN' in out, f'{status} {err!r}')
    status, out, err = attempt(*DOCUMENTED, '--dry-run', '--execute')
    check('--dry-run with --execute: exit 2', status == 2 and 'not allowed with argument' in err, f'{status} {err!r}')
    status, out, err = attempt('--help')
    check('--help: exit 0, needs no program and no client, and describes --project, --dataset, --table, --location and --quota-project defaults',
          status == 0 and '--writer-role' in out and 'BQAA_PROJECT_ID' in out and 'BQAA_DATASET' in out
          and 'BQAA_TABLE' in out and 'BQAA_LOCATION' in out and '--quota-project' in out
          and 'GOOGLE_CLOUD_QUOTA_PROJECT' in out and 'set-quota-project' not in out.replace('-\n', '-'),
          f'{status} {out!r} {err!r}')
    check('--help shows the flags for a team table on one line, ready to copy',
          any(line.strip() == TEAM_FLAGS for line in out.splitlines()), out)
    status, out, err = attempt(*BASE, '--no-create-dataset', '--no-create-table')
    check('--no-create-dataset and --no-create-table are accepted, and change nothing',
          status == 0 and plan(*BASE) == steps_of(out), f'{status} {err!r}')
    check('the plan is the same with or without --no-create-dataset and --no-create-table',
          plan(*DOCUMENTED) is not None
          and plan(*DOCUMENTED) == plan(*[a for a in DOCUMENTED if a not in ('--no-create-dataset', '--no-create-table')]))

    # The defaults come from the same variables as setup.sh, first one set wins; a flag beats them all.
    args = parsed(BQAA_PROJECT_ID='bqaa-one-aaa', GCP_PROJECT_ID='gcp-two-aaaa', GOOGLE_CLOUD_PROJECT='gcp-three-aa',
                  BQAA_DATASET='bqaa_dataset', BQ_DATASET='bq_dataset', BQAA_TABLE='bqaa_table', BQ_TABLE='bq_table',
                  BQAA_LOCATION='EU', BQAA_VIEWS_DATASET='reports')
    check('the BQAA_ variables come first',
          args is not None and (args.project, args.dataset, args.table, args.location, args.views_dataset)
          == ('bqaa-one-aaa', 'bqaa_dataset', 'bqaa_table', 'EU', 'reports'))
    args = parsed(GCP_PROJECT_ID='gcp-two-aaaa', GOOGLE_CLOUD_PROJECT='gcp-three-aa', BQ_DATASET='bq_dataset',
                  BQ_TABLE='bq_table')
    check('GCP_PROJECT_ID, BQ_DATASET and BQ_TABLE come next',
          args is not None and (args.project, args.dataset, args.table) == ('gcp-two-aaaa', 'bq_dataset', 'bq_table'))
    args = parsed(GOOGLE_CLOUD_PROJECT='gcp-three-aa')
    check('GOOGLE_CLOUD_PROJECT is the last project; the dataset, table and location have defaults',
          args is not None and (args.project, args.dataset, args.table, args.location, args.views_dataset, args.quota_project)
          == ('gcp-three-aa', 'agent_analytics', 'agent_events', 'US', '', None))
    args = parsed('--project', 'flag-project-a', BQAA_PROJECT_ID='bqaa-one-aaa')
    check('a flag comes before any variable', args is not None and args.project == 'flag-project-a')
    args = parsed(*BASE, GOOGLE_CLOUD_QUOTA_PROJECT='')
    check('empty GOOGLE_CLOUD_QUOTA_PROJECT in setup_gcp_prereqs is treated as unset',
          args is not None and args.quota_project is None)
    args = parsed(*BASE, GOOGLE_CLOUD_QUOTA_PROJECT='env-quota-proj')
    check('GOOGLE_CLOUD_QUOTA_PROJECT sets setup_gcp_prereqs quota_project',
          args is not None and args.quota_project == 'env-quota-proj')
    args = parsed(*BASE, '--quota-project', 'flag-quota-proj', GOOGLE_CLOUD_QUOTA_PROJECT='env-quota-proj')
    check('--quota-project overrides GOOGLE_CLOUD_QUOTA_PROJECT in setup_gcp_prereqs',
          args is not None and args.quota_project == 'flag-quota-proj')


def setup_refusal_checks():
    cases = (
        ('no project', [], '--project is required'),
        ('an empty dataset', ['--project', PROJECT, '--dataset', ''], '--dataset is required'),
        ('a token creator with no service account', [*BASE, '--token-creator', TOKEN_CREATORS],
         '--token-creator goes with --service-account'),
        ('a token creator with the data-editor role',
         [*BASE, '--service-account', 'w', '--token-creator', TOKEN_CREATORS],
         '--token-creator goes with --writer-role row-writer'),
        ('a principal that is not the service account',
         [*BASE, '--service-account', 'w', '--principal', 'serviceAccount:other@x.iam.gserviceaccount.com'],
         'is not --service-account'),
        ('a reader when the views dataset is the events dataset',
         [*BASE, '--views-dataset', DATASET, '--reader', READERS], 'the views dataset is the events dataset'),
        ('a domain as a reader', [*BASE, '--reader', 'domain:example.com'],
         'take user:, group: or serviceAccount: members'),
        ('a domain as a token creator',
         [*BASE, '--service-account', 'w', '--writer-role', 'row-writer', '--token-creator', 'domain:example.com'],
         'take user:, group: or serviceAccount: members'),
        ('a member that is everyone', [*BASE, '--reader', 'allUsers'],
         'take user:, group: or serviceAccount: members'),
        ('a principal with no prefix', [*BASE, '--principal', 'someone@example.com'],
         '--principal must start with one of'),
        ('a principal with no --writer-role', [*BASE, '--principal', 'user:alice@example.com'],
         '--writer-role is required to give user:alice@example.com access'),
        ('a service account with no --writer-role', [*BASE, '--service-account', 'bqaa-writer'],
         f'--writer-role is required to give serviceAccount:bqaa-writer@{PROJECT}.iam.gserviceaccount.com access'),
        ('a principal with no --writer-role, which is told the flags for a team table',
         [*BASE, '--principal', 'user:alice@example.com'], TEAM_FLAGS),
        ('a project that is no project id', ['--project', 'My Project', '--dataset', DATASET],
         'is not a project id'),
        ('a project that ends in a newline', ['--project', PROJECT + '\n', '--dataset', DATASET],
         'is not a project id'),
        ('a dataset with SQL in it', ['--project', PROJECT, '--dataset', 'x;DROP'],
         'is not a plain dataset or table name'),
        ('a dataset that ends in a newline', ['--project', PROJECT, '--dataset', DATASET + '\n'],
         'is not a plain dataset or table name'),
        ('a table with a backtick', [*BASE, '--table', 't`s'], 'is not a plain dataset or table name'),
        ('a views dataset with a hyphen', [*BASE, '--views-dataset', 'v-w'],
         'is not a plain dataset or table name'),
        ('a location with a space', [*BASE, '--location', 'us east'], 'is not a location'),
        ('a quota project that is no project id', [*BASE, '--quota-project', 'Bad_Quota'],
         'is not a project id'),
        ('an empty --quota-project flag', [*BASE, '--quota-project', ''],
         'is not a project id'),
    )
    for what, argv, fragment in cases:
        for mode in ([], ['--execute']):
            status, out, err = attempt(*argv, *mode)
            check(f'refused, before any program or plan{" (even with --execute)" if mode else ""}: {what}',
                  status == 1 and fragment in err and out == '', f'{status} {out!r} {err!r}')
    status, out, err = attempt(*BASE, '--service-account', 'bqaa-row-writer', '--writer-role', 'row-writer',
                               '--principal', f'serviceAccount:{WRITER_EMAIL.upper()}')
    check('a principal that is the service account in other letters is not refused', status == 0, f'{status} {err!r}')
    check('a domain-scoped project is taken',
          attempt('--project', 'example.com:my-project', '--dataset', DATASET)[0] == 0)


def setup_plan_checks():
    steps = plan(*DOCUMENTED) or []
    labels = [label for label, _ in steps]
    order = ('Check that the events dataset and table are there', 'Enable Google Cloud APIs',
             f'Ensure service account {WRITER_EMAIL}', f'Check that {WRITER} holds nothing beyond the row-writer role',
             'Check who reads every row, and that no reader or token creator does', f'Ensure role {ROLE} (',
             'Grant the row-writer role to runtime principal, on the table alone',
             "Take the project's Viewer and Editor groups off ", f'Grant token creation on {WRITER_EMAIL} to {TOKEN_CREATORS}',
             f'Grant views dataset dataViewer to reader {READERS}', f'Grant project jobUser to reader {READERS}, to run queries',
             f'Authorize {", ".join(setup.VIEW_NAMES)} of {PROJECT}.{VIEWS} on {PROJECT}.{DATASET}')
    check('the documented command plans twelve steps: check, APIs, account, two checks, role, table grant, '
          'dataset access, token creator, reader grants, views',
          len(labels) == len(order) and all(label.startswith(start) for label, start in zip(labels, order)),
          '\n'.join(labels))
    checks = [i for i, label in enumerate(labels) if label.startswith(('Check that ' + WRITER, 'Check who reads'))]
    check('both checks come before the first grant',
          len(checks) == 2 and len(labels) == len(order) and max(checks) < labels.index(
              'Grant the row-writer role to runtime principal, on the table alone'), checks)
    commands = commands_of(steps)
    lines = [command for _, command in steps]
    check('it enables the APIs impersonation needs',
          any(c.startswith('gcloud services enable') and 'iam.googleapis.com' in c and 'iamcredentials.googleapis.com' in c
              and f'--project {PROJECT}' in c for c in commands), commands)
    check('the writer gets one binding: the row-writer role, on the table alone',
          [c for c in commands if WRITER in c]
          == [f'bq add-iam-policy-binding --member {WRITER} --role {ROLE} {PROJECT}:{DATASET}.{TABLE}'],
          [c for c in commands if WRITER in c])
    check('no command grants dataEditor', not any('dataEditor' in c for c in commands), commands)
    jobs = [c for c in commands if 'roles/bigquery.jobUser' in c]
    check('one command grants jobUser, to the reader and not to the writer',
          len(jobs) == 1 and READERS in jobs[0] and WRITER not in jobs[0], jobs)
    check('no command makes a dataset or a table',
          not any(re.search(r'\bmk\b|CREATE', c) for c in commands), commands)
    check('the reader gets dataViewer on the views dataset, and nothing is granted on the events dataset',
          any('roles/bigquery.dataViewer' in c and f'ON SCHEMA `{PROJECT}.{VIEWS}`' in c and READERS in c for c in commands)
          and not any('GRANT' in c and f'`{PROJECT}.{DATASET}`' in c for c in commands), commands)
    tokens = [line for line in lines if 'roles/iam.serviceAccountTokenCreator' in line]
    check('one step lets the group impersonate the writer',
          len(tokens) == 1 and f'--member {TOKEN_CREATORS}' in tokens[0] and WRITER_EMAIL in tokens[0], tokens)
    check('nothing runs --quiet unless it is asked to', not any('--quiet' in line for line in lines))

    # Other options change the plan the way their names say.
    quiet = plan(*DOCUMENTED, '--non-interactive') or []
    asked = commands_of(quiet) + [c for _, c in quiet if 'service-accounts add-iam-policy-binding' in c]
    check('--non-interactive makes every gcloud and bq command --quiet',
          len(asked) >= 5 and all(re.match(r'(python action: )?(gcloud|bq) --quiet ', c) for c in asked), asked)
    kept = plan(*DOCUMENTED, '--keep-project-groups') or []
    check('--keep-project-groups drops the step that takes the project groups off the datasets',
          len(kept) == len(order) - 1 and not any(label.startswith("Take the project's") for label, _ in kept))
    named = plan(*DOCUMENTED, '--views-dataset', 'reports') or []
    check('--views-dataset moves the reader grant, the views and the dataset access',
          any(f'ON SCHEMA `{PROJECT}.reports`' in c for c in commands_of(named))
          and any(f'of {PROJECT}.reports on {PROJECT}.{DATASET}' in label for label, _ in named)
          and any(label.endswith(f'Editors off {PROJECT}.reports') for label, _ in named), named)
    eu = plan(*DOCUMENTED, '--location', 'EU') or []
    check('--location goes to the GRANT statements',
          any('--location=EU' in c and 'GRANT' in c for c in commands_of(eu)) and not any('--location=US' in c for c in commands_of(eu)))
    skipped = plan(*DOCUMENTED, '--no-enable-apis') or []
    check('--no-enable-apis enables nothing, and checks the API impersonation needs',
          not any(label.startswith('Enable Google Cloud APIs') for label, _ in skipped)
          and any(label == 'Check that iamcredentials.googleapis.com is enabled' for label, _ in skipped))
    granting = plan(*DOCUMENTED, '--no-grant-iam') or []
    glabels = [label for label, _ in granting]
    check('--no-grant-iam grants nothing to the writer, and checks the role it would hold',
          not any(label.startswith(('Ensure role', 'Grant the row-writer role')) for label in glabels)
          and any(label.startswith(f'Check that role {ROLE}') for label in glabels)
          and any(label.startswith('Check that ' + WRITER) for label in glabels)
          and not any('bq add-iam-policy-binding' in c for c in commands_of(granting)), glabels)
    check('--no-grant-iam keeps what is for the readers and the token creator',
          any(label.startswith('Grant token creation') for label in glabels)
          and any(label.startswith('Grant views dataset dataViewer') for label in glabels))

    # The role that also reads and deletes is given only when it is named, with a warning; it takes none of the reader steps.
    status, out, err = attempt(*BASE, '--service-account', 'bqaa-writer', '--writer-role', 'data-editor')
    editor = steps_of(out) if status == 0 else []
    elabels = [label for label, _ in editor]
    check('with --writer-role data-editor, the writer gets dataEditor and jobUser on the project',
          elabels[:3] == ['Check that the events dataset is there', 'Enable Google Cloud APIs',
                          f'Ensure service account bqaa-writer@{PROJECT}.iam.gserviceaccount.com']
          and elabels[3:] == ['Grant dataset dataEditor to runtime principal',
                              'Grant project jobUser for verification queries'],
          elabels)
    check('the dataEditor grant is on the events dataset, to the writer',
          any('roles/bigquery.dataEditor' in c and f'ON SCHEMA `{PROJECT}.{DATASET}`' in c
              and f'serviceAccount:bqaa-writer@{PROJECT}.iam.gserviceaccount.com' in c for c in commands_of(editor)), editor)
    warning = (f'WARNING: --writer-role data-editor lets serviceAccount:bqaa-writer@{PROJECT}.iam.gserviceaccount.com '
               f'read, change and delete every row in {PROJECT}.{DATASET}')
    check('a data-editor plan warns, above its steps, that the writer can read, change and delete every row',
          0 <= out.find(warning) < out.find('1. Check that the events dataset is there'), out)
    check('the documented command prints no such warning', 'WARNING' not in attempt(*DOCUMENTED)[1])
    status, out, err = attempt(*BASE, '--service-account', 'bqaa-writer', '--no-grant-iam')
    check('--no-grant-iam needs no --writer-role: the plan grants nothing, and warns of nothing',
          status == 0 and [label for label, _ in steps_of(out)]
          == ['Enable Google Cloud APIs', f'Ensure service account bqaa-writer@{PROJECT}.iam.gserviceaccount.com']
          and 'WARNING' not in out, f'{status} {out!r} {err!r}')

    status, out, err = attempt(*BASE)
    check('without a principal, no IAM grant is planned and the plan says so',
          [label for label, _ in steps_of(out)] == ['Enable Google Cloud APIs']
          and 'No writer access is set up: neither --service-account nor --principal was given.' in out, out)
    hinted = [line.strip() for line in out.splitlines() if line.strip().startswith('--')]
    check('the hint shows one set of flags to add, the ones for a team table', hinted == [TEAM_FLAGS], out)
    followed = plan(*BASE, *shlex.split(hinted[0] if hinted else '--principal user:alice@example.com')) or []
    check('adding them plans the same twelve steps as the documented command, and grants no dataEditor',
          [label for label, _ in followed]
          == [label.replace(TOKEN_CREATORS, 'group:WRITERS').replace(READERS, 'group:READERS') for label in labels]
          and not any('dataEditor' in line for _, line in followed if not line.startswith('python action:')), followed)
    only_readers = plan(*BASE, '--reader', READERS) or []
    rlabels = [label for label, _ in only_readers]
    check('readers alone: the events dataset is checked first, then who reads every row, and no writer is touched',
          rlabels[:1] == ['Check that the events dataset is there'] and rlabels[1] == 'Enable Google Cloud APIs'
          and rlabels[2].startswith('Check who reads every row')
          and not any('service account' in label or 'row-writer' in label for label in rlabels), rlabels)
    check('the project jobUser grant for a reader comes after the checks',
          rlabels.index(f'Grant project jobUser to reader {READERS}, to run queries') > 2)


def reach_checks():
    user, other = 'user:ann@example.com', 'user:bob@example.com'
    group, other_group = 'group:team@example.com', 'group:ops@example.com'
    for what, named, member, wanted in (
        ('allUsers reaches everyone', 'allUsers', user, 'yes'),
        ('allAuthenticatedUsers reaches everyone', 'allAuthenticatedUsers', WRITER, 'yes'),
        ('a special group of that name reaches everyone', 'specialGroup:allAuthenticatedUsers', user, 'yes'),
        ('a person reaches the person', user, user, 'yes'),
        ('the letters of an address do not matter', 'user:ANN@Example.com', user, 'yes'),
        ('a service account reaches itself', WRITER, WRITER, 'yes'),
        ('a dataset writes a service account as a user', f'user:{WRITER_EMAIL}', WRITER, 'yes'),
        ('a group reaches itself', group, group, 'yes'),
        ('a domain reaches its people', 'domain:example.com', user, 'yes'),
        ('a person is not reached by another person', other, user, 'no'),
        ('a person is not reached by a special group of the project', 'specialGroup:projectOwners', user, 'no'),
        ('another domain may reach a person, under another name', 'domain:other.com', user, 'maybe'),
        ('a service account belongs to no domain but its own', 'domain:other.com', WRITER, 'no'),
        ('a domain may hold any group member', 'domain:example.com', group, 'maybe'),
        ('a group may hold a person', group, user, 'maybe'),
        ('a person may be in a group', user, group, 'maybe'),
        ('a group may hold another group', other_group, group, 'maybe'),
        ('an identity pool may hold a person', 'principalSet://iam.googleapis.com/pool/x', user, 'maybe'),
        ('a single pool identity belongs to no domain', 'domain:example.com', 'principal://iam.googleapis.com/pool/x', 'no'),
    ):
        got = setup._reach(named, member)
        check(f'_reach: {what}', got == wanted, f'{named} -> {member}: {got!r}, not {wanted!r}')


# What a stand-in project answers with: the datasets' default access, and two roles gcloud iam roles describe finds.
DEFAULT_ACCESS = ({'role': 'OWNER', 'specialGroup': 'projectOwners'}, {'role': 'WRITER', 'specialGroup': 'projectWriters'},
                  {'role': 'READER', 'specialGroup': 'projectReaders'})
JOB_USER = {'includedPermissions': ['bigquery.jobs.create']}
ROW_WRITER = {'includedPermissions': list(setup.ROW_WRITER_PERMISSIONS), 'stage': 'GA'}


class FakeCloud:
    """Stands in for subprocess.run: answers gcloud and bq from a small model of a project, and logs what it is asked.

    `calls` holds every command and `mutations` the ones that change something. The model starts as a project with
    the events dataset and table and the views dataset (the default access each has), no writer, and no grant.
    """

    READS = (('show',), ('get-iam-policy',), ('iam', 'service-accounts', 'describe'), ('iam', 'roles', 'describe'),
             ('projects', 'get-iam-policy'), ('identity', 'groups', 'memberships'), ('services', 'list'))

    def __init__(self):
        self.calls, self.mutations = [], []
        self.datasets = {name: [dict(entry) for entry in DEFAULT_ACCESS] for name in (DATASET, VIEWS)}
        self.tables = {f'{DATASET}.{TABLE}'}
        self.project_bindings, self.table_bindings = [], []
        self.service_account = False
        self.roles = {'roles/bigquery.jobUser': JOB_USER}
        self.unreadable = set()  # roles that gcloud iam roles describe is denied
        self.membership = {}  # (group, member) -> True or False; a pair left out is one Cloud Identity cannot answer
        self.enabled = set()  # what gcloud services list shows
        self.failing = set()  # kinds of command that fail, like `gcloud services enable`

    def __call__(self, command, **options):
        command = list(command)
        self.calls.append(command)
        words = [word for word in command if word != '--quiet']
        plain = tuple(word for word in words[1:] if not word.startswith('-'))
        if any(plain[:len(prefix)] == prefix for prefix in self.READS):
            stdout, returncode, stderr = self.read(words, plain)
        elif kind(command) in self.failing:
            self.mutations.append(command)
            stdout, returncode, stderr = '', 1, 'ERROR: this command was made to fail'
        else:
            self.mutations.append(command)
            stdout, returncode, stderr = self.change(words, plain)
        if returncode and options.get('check'):
            raise subprocess.CalledProcessError(returncode, command, stdout, stderr)
        return subprocess.CompletedProcess(command, returncode, stdout, stderr)

    def read(self, words, plain):
        if words[0] == 'bq' and plain[0] == 'show':
            name = plain[1]
            dataset, _, table = name.partition(':')[2].partition('.')
            if (f'{dataset}.{table}' in self.tables) if table else (dataset in self.datasets):
                return json.dumps({'id': name, 'access': self.datasets.get(dataset, [])}), 0, ''
            return '', 1, f'BigQuery error in show operation: Not found: {"Table" if table else "Dataset"} {name}'
        if words[0] == 'bq':
            return json.dumps({'bindings': self.table_bindings}), 0, ''
        if plain[:2] == ('projects', 'get-iam-policy'):
            return json.dumps({'bindings': self.project_bindings}), 0, ''
        if plain[:3] == ('iam', 'service-accounts', 'describe'):
            return ('{}', 0, '') if self.service_account else ('', 1, 'ERROR: NOT_FOUND: Unknown service account')
        if plain[:3] == ('iam', 'roles', 'describe'):
            return self.describe(words, plain[3])
        if plain[:3] == ('identity', 'groups', 'memberships'):
            flags = dict(word.split('=', 1) for word in words if word.startswith(('--group-email=', '--member-email=')))
            answer = self.membership.get((flags['--group-email'].lower(), flags['--member-email'].lower()))
            if answer is None:
                return '', 1, 'ERROR: PERMISSION_DENIED (403): the caller cannot check this membership'
            return (json.dumps({'hasMembership': True}) if answer else '{}'), 0, ''  # a false answer is left out
        if plain[:2] == ('services', 'list'):
            service = next(word.rpartition('=')[2] for word in words if word.startswith('--filter=config.name='))
            return (service + '\n' if service in self.enabled else ''), 0, ''
        raise AssertionError(f'a command this stand-in does not answer: {words}')

    def describe(self, words, name):
        if '--project' in words:
            key = f'projects/{words[words.index("--project") + 1]}/roles/{name}'
        elif '--organization' in words:
            key = f'organizations/{words[words.index("--organization") + 1]}/roles/{name}'
        else:
            key = name
        if key in self.unreadable:
            return '', 1, 'ERROR: PERMISSION_DENIED: iam.roles.get denied'
        if key not in self.roles:
            return '', 1, 'ERROR: (gcloud.iam.roles.describe) NOT_FOUND: The role was not found.'
        return json.dumps(self.roles[key]), 0, ''

    def change(self, words, plain):
        project = words[words.index('--project') + 1] if '--project' in words else PROJECT
        if plain[:3] == ('iam', 'service-accounts', 'create'):
            self.service_account = True
        elif plain[:3] == ('iam', 'roles', 'create'):
            permissions = words[words.index('--permissions') + 1].split(',')
            self.roles[f'projects/{project}/roles/{plain[3]}'] = {'includedPermissions': permissions, 'stage': 'GA'}
        elif plain[:3] == ('iam', 'roles', 'update'):
            key = f'projects/{project}/roles/{plain[3]}'  # a new dict: the one given to the stand-in may be shared
            added = words[words.index('--add-permissions') + 1].split(',')
            self.roles[key] = {**self.roles[key], 'includedPermissions': [*self.roles[key]['includedPermissions'], *added]}
        elif plain[:2] == ('services', 'enable'):
            self.enabled.update(word for word in plain[2:] if word.endswith('.googleapis.com'))
        return '', 0, ''


def kind(command):
    """What a command is: `gcloud iam roles create`, `bq GRANT`, `bq add-iam-policy-binding`, ..."""
    plain = [word for word in command[1:] if not word.startswith('-')]
    if command[0] == 'bq':
        return 'bq GRANT' if plain[0] == 'query' and plain[1].startswith('GRANT') else f'bq {plain[0]}'
    return 'gcloud ' + ' '.join(plain[:3] if plain[0] == 'iam' else plain[:2])


class NotFound(Exception):
    """Stands in for google.cloud.exceptions.NotFound."""


class AccessEntry:
    """Stands in for bigquery.AccessEntry."""

    def __init__(self, role, entity_type, entity_id):
        self.role, self.entity_type, self.entity_id = role, entity_type, entity_id


class Table:
    def __init__(self, project, dataset_id, table_id, table_type):
        self.project, self.dataset_id, self.table_id, self.table_type = project, dataset_id, table_id, table_type


class Dataset:
    def __init__(self, entries):
        self.access_entries = list(entries)


class FakeClient:
    """Stands in for bigquery.Client over a few datasets and tables; `updates` keeps each update_dataset."""

    def __init__(self, datasets, tables):
        self.datasets, self.tables, self.updates = datasets, tables, []

    def list_datasets(self, project=None, max_results=None):
        return iter(list(self.datasets.values())[:max_results])

    def get_dataset(self, reference):
        try:
            return self.datasets[reference.split('.')[1]]
        except KeyError:
            raise NotFound(reference) from None

    def get_table(self, reference):
        if reference not in self.tables:
            raise NotFound(reference)
        project, dataset_id, table_id = reference.split('.')
        return Table(project, dataset_id, table_id, self.tables[reference])

    def update_dataset(self, dataset, fields):
        self.updates.append((dataset, list(fields), list(dataset.access_entries)))


DEFAULT_ENTRIES = (('OWNER', 'specialGroup', 'projectOwners'), ('WRITER', 'specialGroup', 'projectWriters'),
                   ('READER', 'specialGroup', 'projectReaders'))


def fake_client(events=DEFAULT_ENTRIES, views=DEFAULT_ENTRIES, tables=None):
    """A stand-in client over the events dataset and the views dataset, with the mod's two views in the latter."""
    if tables is None:
        tables = {f'{PROJECT}.{VIEWS}.{name}': 'VIEW' for name in setup.VIEW_NAMES}
    return FakeClient({DATASET: Dataset([AccessEntry(*entry) for entry in events]),
                       VIEWS: Dataset([AccessEntry(*entry) for entry in views])}, tables)


def google_modules(client, adc_quota_project=None, on_client=None):
    """The sys.modules entries that make `from google.cloud import bigquery` give this client."""
    class SetupFakeCreds:
        def __init__(self, qp):
            self.quota_project_id = qp

        def with_quota_project(self, qp):
            return SetupFakeCreds(qp)

    def make_client(project=None, credentials=None, client_options=None):
        if on_client is not None:
            on_client(project=project, credentials=credentials, client_options=client_options)
        return client

    bigquery = types.ModuleType('google.cloud.bigquery')
    bigquery.Client = make_client
    bigquery.AccessEntry = AccessEntry
    exceptions = types.ModuleType('google.cloud.exceptions')
    exceptions.NotFound = NotFound
    cloud = types.ModuleType('google.cloud')
    cloud.bigquery, cloud.exceptions = bigquery, exceptions
    auth = types.ModuleType('google.auth')
    auth.default = lambda scopes=None: (SetupFakeCreds(adc_quota_project), 'adc-default-proj')
    google = types.ModuleType('google')
    google.cloud = cloud
    google.auth = auth
    return {'google': google, 'google.cloud': cloud, 'google.cloud.bigquery': bigquery,
            'google.cloud.exceptions': exceptions, 'google.auth': auth}


def held(dataset):
    """What a stand-in dataset's access names, one string an entry."""
    return [f'view:{e.entity_id["datasetId"]}.{e.entity_id["tableId"]}' if isinstance(e.entity_id, dict)
            else f'{e.role} {e.entity_type}:{e.entity_id}' for e in dataset.access_entries]


def outcome(function, *params, cloud=None, **named):
    """(value, stop, printed) of function(*params): what it returns, the message of its SystemExit, what it prints.

    Programs go to `cloud` (none may start without one), and sleeping does not wait.
    """
    out = io.StringIO()
    with contextlib.ExitStack() as stack:
        stack.enter_context(patched(subprocess, run=cloud) if cloud is not None else no_programs())
        stack.enter_context(patched(time, sleep=lambda seconds: None))
        stack.enter_context(contextlib.redirect_stdout(out))
        try:
            return function(*params, **named), None, out.getvalue()
        except SystemExit as stop:
            return None, str(stop), out.getvalue()


def writer_grants_checks():
    def writer_check(cloud, *flags):
        return outcome(setup._check_writer_grants, parsed(*DOCUMENTED, *flags), cloud=cloud)

    def binding(role, *members):
        return {'role': role, 'members': list(members)}

    cloud = FakeCloud()
    cloud.project_bindings = [binding('roles/owner', 'user:ann@example.com')]
    cloud.table_bindings = [binding(ROLE, WRITER, 'user:bob@example.com')]
    _, stop, out = writer_check(cloud)
    check('a writer that holds only its row-writer binding on the table: OK',
          stop is None and out.startswith(f'OK {WRITER} holds nothing'), f'{stop!r} {out!r}')
    check('the check reads the project, the events and views datasets and the table, and changes nothing',
          cloud.mutations == [] and [c[-1] for c in cloud.calls if 'show' in c] == [f'{PROJECT}:{DATASET}', f'{PROJECT}:{VIEWS}']
          and any(c[:3] == ['gcloud', 'projects', 'get-iam-policy'] for c in cloud.calls)
          and any(c[1:3] == ['--format=json', 'get-iam-policy'] for c in cloud.calls), cloud.calls)

    for what, setup_state, fragment in (
        ('dataEditor on the project',
         lambda c: c.project_bindings.append(binding('roles/bigquery.dataEditor', WRITER)),
         f'roles/bigquery.dataEditor on the project {PROJECT} (granted to {WRITER})'),
        ('a role of no consequence on the project (any grant counts)',
         lambda c: c.project_bindings.append(binding('roles/viewer', WRITER)), f'roles/viewer on the project {PROJECT}'),
        ('a grant to everyone',
         lambda c: c.project_bindings.append(binding('roles/bigquery.dataViewer', 'allAuthenticatedUsers')),
         '(granted to allAuthenticatedUsers)'),
        ('an entry of the events dataset',
         lambda c: c.datasets[DATASET].append({'role': 'WRITER', 'userByEmail': WRITER_EMAIL}),
         f'WRITER on the dataset {PROJECT}.{DATASET}'),
        ('an entry of the views dataset',
         lambda c: c.datasets[VIEWS].append({'role': 'READER', 'userByEmail': WRITER_EMAIL}),
         f'READER on the dataset {PROJECT}.{VIEWS}'),
        ('another role on the table',
         lambda c: c.table_bindings.append(binding('roles/bigquery.dataViewer', WRITER)),
         f'roles/bigquery.dataViewer on the table {PROJECT}.{DATASET}.{TABLE}'),
        ('the row-writer role granted to everyone',
         lambda c: c.table_bindings.append(binding(ROLE, 'allUsers')), '(granted to allUsers)'),
    ):
        cloud = FakeCloud()
        setup_state(cloud)
        _, stop, out = writer_check(cloud)
        check(f'refused, naming the grant: {what}',
              stop is not None and f'{WRITER} already holds more than the row-writer role' in stop and fragment in stop
              and '--allow-existing-grants keeps them' in stop, stop)
        _, stop, out = writer_check(cloud, '--allow-existing-grants')
        check(f'--allow-existing-grants keeps it, and says so: {what}',
              stop is None and 'KEPT (--allow-existing-grants)' in out, f'{stop!r} {out!r}')

    cloud = FakeCloud()
    cloud.project_bindings = [binding('roles/viewer', 'group:eng@example.com')]
    _, stop, out = writer_check(cloud)
    check('a group Cloud Identity cannot answer for is refused as not ruled out',
          stop is not None and 'could not rule out that these reach further' in stop and 'group:eng@example.com' in stop, stop)
    _, stop, out = writer_check(cloud, '--allow-existing-grants')
    check('--allow-existing-grants does not accept what is not ruled out', stop is not None and 'could not rule out' in stop, stop)
    _, stop, out = writer_check(cloud, '--accept-unverified')
    check('--accept-unverified accepts it, and says so',
          stop is None and 'ACCEPTED (--accept-unverified), not ruled out' in out, f'{stop!r} {out!r}')
    cloud.membership[('eng@example.com', WRITER_EMAIL)] = False
    _, stop, out = writer_check(cloud)
    check('a group the writer is not in, as Cloud Identity answers, is let through', stop is None and out.startswith('OK '), f'{stop!r} {out!r}')
    cloud.membership[('eng@example.com', WRITER_EMAIL)] = True
    _, stop, out = writer_check(cloud)
    check('a group the writer is in, as Cloud Identity answers, is refused',
          stop is not None and '(the writer is a member, as Cloud Identity answers)' in stop, stop)
    cloud = FakeCloud()
    cloud.project_bindings = [binding('roles/viewer', 'domain:other.com'), binding('roles/viewer', 'user:bob@example.com')]
    _, stop, out = writer_check(cloud)
    check("another domain's grant, and another person's, do not reach a service account", stop is None and out.startswith('OK '), f'{stop!r} {out!r}')


def row_writer_role_checks():
    args = parsed(*DOCUMENTED)

    def cloud_with(role=None, unreadable=False):
        cloud = FakeCloud()
        if role is not None:
            cloud.roles[ROLE] = role
        if unreadable:
            cloud.unreadable = {ROLE}
        return cloud

    both, get = list(setup.ROW_WRITER_PERMISSIONS), ['bigquery.tables.get']
    for what, cloud, wanted in (
        ('no role yet', cloud_with(), None),
        ('a role with the two permissions', cloud_with(ROW_WRITER), []),
        ('a role missing one', cloud_with({'includedPermissions': get}), ['bigquery.tables.updateData']),
    ):
        value, stop, out = outcome(setup._row_writer_role, args, cloud=cloud)
        check(f'_row_writer_role: {what}', stop is None and value == wanted, f'{value!r} {stop!r}')
        check(f'_row_writer_role: {what}: it read the role of the project, and changed nothing',
              cloud.mutations == [] and any('describe' in c and 'bqaaRowWriter' in c and PROJECT in c for c in cloud.calls), cloud.calls)
    for what, cloud, fragment in (
        ('a permission more', cloud_with({'includedPermissions': [*both, 'bigquery.tables.getData']}),
         'also holds bigquery.tables.getData'),
        ('a role that is deleted', cloud_with({'includedPermissions': both, 'deleted': True}), 'is deleted'),
        ('a role that is disabled', cloud_with({'includedPermissions': both, 'stage': 'DISABLED'}), 'is disabled'),
        ('a role it may not read', cloud_with(ROW_WRITER, unreadable=True), 'Could not read'),
    ):
        value, stop, out = outcome(setup._row_writer_role, args, cloud=cloud)
        check(f'_row_writer_role stops: {what}', stop is not None and fragment in stop, f'{value!r} {stop!r}')

    # The role the plan makes: only what inserting rows takes.
    cloud = cloud_with()
    value, stop, out = outcome(setup._ensure_row_writer_role, args, cloud=cloud)
    create = cloud.mutations[0] if cloud.mutations else []
    check('a missing role is made with the two permissions and no other',
          stop is None and len(cloud.mutations) == 1 and kind(create) == 'gcloud iam roles create'
          and create[create.index('--permissions') + 1] == 'bigquery.tables.get,bigquery.tables.updateData'
          and 'CREATED role' in out, f'{cloud.mutations} {stop!r}')
    cloud = cloud_with(ROW_WRITER)
    value, stop, out = outcome(setup._ensure_row_writer_role, args, cloud=cloud)
    check('a role that is right is left alone', stop is None and cloud.mutations == [] and 'OK role exists' in out, f'{cloud.mutations} {out!r}')
    cloud = cloud_with({'includedPermissions': get})
    value, stop, out = outcome(setup._ensure_row_writer_role, args, cloud=cloud)
    update = cloud.mutations[0] if cloud.mutations else []
    check('a role that lacks one permission gets that one',
          stop is None and len(cloud.mutations) == 1 and kind(update) == 'gcloud iam roles update'
          and update[update.index('--add-permissions') + 1] == 'bigquery.tables.updateData' and 'UPDATED role' in out, f'{cloud.mutations} {stop!r}')
    cloud = cloud_with({'includedPermissions': [*both, 'bigquery.tables.delete']})
    value, stop, out = outcome(setup._ensure_row_writer_role, args, cloud=cloud)
    check('a role that holds more is not touched', stop is not None and 'bigquery.tables.delete' in stop and cloud.mutations == [], f'{stop!r}')

    # --no-grant-iam: the role is only looked at.
    nogrant = parsed(*DOCUMENTED, '--no-grant-iam')
    cloud = cloud_with()
    value, stop, out = outcome(setup._check_row_writer_role, nogrant, cloud=cloud)
    check('--no-grant-iam, no role: OK, and nothing is made', stop is None and out.startswith(f'OK no role {ROLE}') and cloud.mutations == [], f'{stop!r} {out!r}')
    cloud = cloud_with()
    cloud.table_bindings = [{'role': ROLE, 'members': [WRITER]}]
    value, stop, out = outcome(setup._check_row_writer_role, nogrant, cloud=cloud)
    check('--no-grant-iam, no role but the writer bound to it: stops', stop is not None and 'the role cannot be found' in stop, f'{stop!r}')
    cloud = cloud_with({'includedPermissions': get})
    value, stop, out = outcome(setup._check_row_writer_role, nogrant, cloud=cloud)
    check('--no-grant-iam, a role that lacks one: says so, and adds nothing',
          stop is None and 'MISSING' in out and 'bigquery.tables.updateData' in out and cloud.mutations == [], f'{stop!r} {out!r}')
    cloud = cloud_with(ROW_WRITER)
    value, stop, out = outcome(setup._check_row_writer_role, nogrant, cloud=cloud)
    check('--no-grant-iam, a role that is right: OK', stop is None and out.startswith(f'OK role {ROLE} holds'), f'{stop!r} {out!r}')
    cloud = cloud_with({'includedPermissions': [*both, 'bigquery.tables.getData']})
    value, stop, out = outcome(setup._check_row_writer_role, nogrant, cloud=cloud)
    check('--no-grant-iam, a role that holds more: stops', stop is not None and 'bigquery.tables.getData' in stop, f'{stop!r}')


def resources_checks():
    args = parsed(*DOCUMENTED)
    cloud = FakeCloud()
    value, stop, out = outcome(setup._check_resources_exist, args, True, cloud=cloud)
    check('the events dataset and table are there: OK', stop is None and out == f'OK {PROJECT}.{DATASET}.{TABLE} is there\n', f'{stop!r} {out!r}')
    cloud = FakeCloud()
    cloud.datasets, cloud.tables = {}, set()
    value, stop, out = outcome(setup._check_resources_exist, args, True, cloud=cloud)
    check('no dataset: stops, says to run setup.sh, and nothing was changed',
          stop is not None and f'The events dataset {PROJECT}:{DATASET} is not there' in stop and "mod's setup.sh" in stop
          and 'Nothing was changed' in stop and cloud.mutations == [], stop)
    cloud = FakeCloud()
    cloud.tables = set()
    value, stop, out = outcome(setup._check_resources_exist, args, True, cloud=cloud)
    check('no table, when the plan grants on it: stops', stop is not None and f'The events table {PROJECT}:{DATASET}.{TABLE} is not there' in stop, stop)
    value, stop, out = outcome(setup._check_resources_exist, args, False, cloud=cloud)
    check('no table, when the plan does not grant on it: OK', stop is None and out == f'OK {PROJECT}.{DATASET} is there\n', f'{stop!r} {out!r}')


def readers_checks():
    def readers_check(cloud, *flags):
        return outcome(setup._check_project_readers, parsed(*DOCUMENTED, *flags), cloud=cloud)

    def binding(role, *members):
        return {'role': role, 'members': list(members)}

    cloud = FakeCloud()
    cloud.project_bindings = [binding('roles/bigquery.jobUser', 'user:ann@example.com')]
    _, stop, out = readers_check(cloud)
    check('nobody reads beyond the views: OK',
          stop is None and out.splitlines()[-1].startswith('OK no grant to everyone'), f'{stop!r} {out!r}')
    check('the check changes nothing', cloud.mutations == [])

    for what, setup_state, fragment in (
        ('a group that is a reader, with READER on the events dataset',
         lambda c: c.datasets[DATASET].append({'role': 'READER', 'groupByEmail': 'bqaa-readers@example.com'}),
         'a reader or token creator can read every row, views or not'),
        ('a group that is a reader, with dataViewer on the table',
         lambda c: c.table_bindings.append(binding('roles/bigquery.dataViewer', READERS)),
         'a reader or token creator can read every row, views or not'),
        ('everyone, on the table',
         lambda c: c.table_bindings.append(binding('roles/bigquery.dataViewer', 'allUsers')),
         'everyone can read the table'),
        ('everyone, with dataViewer on the project',
         lambda c: c.project_bindings.append(binding('roles/bigquery.dataViewer', 'allAuthenticatedUsers')),
         'everyone can read the table'),
        ('a token creator who may edit the custom roles',
         lambda c: (c.project_bindings.append(binding('roles/iam.roleAdmin', TOKEN_CREATORS)),
                    c.roles.update({'roles/iam.roleAdmin': {'includedPermissions': ['iam.roles.update', 'iam.roles.get']}})),
         "a token creator may edit the project's custom roles"),
    ):
        cloud = FakeCloud()
        setup_state(cloud)
        _, stop, out = readers_check(cloud)
        check(f'refused: {what}', stop is not None and 'the table can be read beyond the views' in stop and fragment in stop, stop)

    cloud = FakeCloud()
    cloud.project_bindings = [binding('roles/owner', 'user:ann@example.com')]
    _, stop, out = readers_check(cloud)
    check('an owner who may be in a reader group, with Cloud Identity silent: not ruled out',
          stop is not None and 'could not rule out' in stop and 'user:ann@example.com' in stop, stop)
    _, stop, out = readers_check(cloud, '--accept-unverified')
    check('--accept-unverified accepts that', stop is None and 'ACCEPTED (--accept-unverified)' in out, f'{stop!r} {out!r}')
    cloud.membership.update({(group, 'ann@example.com'): False for group in ('bqaa-readers@example.com', 'bqaa-writers@example.com')})
    _, stop, out = readers_check(cloud)
    check('an owner who is in neither group, as Cloud Identity answers: OK, and the note says so',
          stop is None and 'not a member, as Cloud Identity answers' in out.splitlines()[-1], f'{stop!r} {out!r}')
    cloud.membership[('bqaa-readers@example.com', 'ann@example.com')] = True
    _, stop, out = readers_check(cloud)
    check('an owner who is in the reader group: refused', stop is not None and '(a member, as Cloud Identity answers)' in stop, stop)
    _, stop, out = readers_check(cloud, '--allow-existing-grants')
    check('--allow-existing-grants keeps that, and says so', stop is None and 'KEPT (--allow-existing-grants)' in out, f'{stop!r} {out!r}')

    cloud = FakeCloud()
    cloud.project_bindings = [binding('roles/viewer', 'user:dev@example.com')]
    cloud.membership[('bqaa-readers@example.com', 'dev@example.com')] = True
    cloud.membership[('bqaa-writers@example.com', 'dev@example.com')] = True
    _, stop, out = readers_check(cloud)
    check('a project Viewer in a reader group is let through: the setup takes the Viewer group off the dataset',
          stop is None and out.splitlines()[-1].startswith('OK '), f'{stop!r} {out!r}')
    _, stop, out = readers_check(cloud, '--keep-project-groups')
    check('with --keep-project-groups it is refused: Viewers read every row',
          stop is not None and 'roles/viewer on the project' in stop, stop)
    cloud = FakeCloud()
    cloud.project_bindings = [binding('roles/custom.readsAll', TOKEN_CREATORS)]
    cloud.unreadable = {'roles/custom.readsAll'}
    _, stop, out = readers_check(cloud)
    check('a role whose permissions cannot be read is not ruled out',
          stop is not None and 'a role whose permissions could not be read' in stop, stop)
    cloud = FakeCloud()
    cloud.project_bindings = [binding(f'projects/{PROJECT}/roles/custom.readsAll', TOKEN_CREATORS)]
    cloud.roles[f'projects/{PROJECT}/roles/custom.readsAll'] = {'includedPermissions': ['bigquery.tables.getData']}
    _, stop, out = readers_check(cloud)
    check('a custom role that reads table data counts as reading, by its permissions',
          stop is not None and 'a reader or token creator can read every row' in stop, stop)


def api_checks():
    args = parsed(*DOCUMENTED, '--no-enable-apis')
    cloud = FakeCloud()
    value, stop, out = outcome(setup._check_api_enabled, args, 'iamcredentials.googleapis.com', cloud=cloud)
    check('an API that is not enabled stops the run, with the command that enables it',
          stop is not None and 'gcloud services enable iamcredentials.googleapis.com' in stop and cloud.mutations == [], stop)
    cloud.enabled.add('iamcredentials.googleapis.com')
    value, stop, out = outcome(setup._check_api_enabled, args, 'iamcredentials.googleapis.com', cloud=cloud)
    check('an API that is enabled: OK', stop is None and out == 'OK iamcredentials.googleapis.com is enabled\n', f'{stop!r} {out!r}')


def with_client(function, client, *params):
    """outcome() of function(*params, client=client), with stand-ins for the modules it imports."""
    with modules(google_modules(client)):
        return outcome(function, *params, client=client)


def dataset_access_checks():
    owner = ('OWNER', 'userByEmail', 'owner@example.com')
    reader = ('READER', 'groupByEmail', 'bqaa-readers@example.com')
    person = ('READER', 'iamMember', 'user:ann@example.com')
    first, second = [(None, 'view', {'projectId': PROJECT, 'datasetId': VIEWS, 'tableId': name}) for name in setup.VIEW_NAMES]
    on_events, on_views = f'{PROJECT}.{DATASET}', f'{PROJECT}.{VIEWS}'
    by_user, by_model = [f'view:{VIEWS}.{name}' for name in setup.VIEW_NAMES]

    # The project's Viewers and Editors, and everyone, come off the events dataset; its Editors and everyone, off the
    # views dataset (its Viewers stay: they read aggregates).
    events = (owner, *DEFAULT_ENTRIES, ('READER', 'specialGroup', 'allAuthenticatedUsers'),
              ('READER', 'iamMember', 'allAuthenticatedUsers'), reader, person, first)
    reporting = (*DEFAULT_ENTRIES, ('READER', 'iamMember', 'allUsers'))
    client = fake_client(events, reporting)
    value, stop, out = with_client(setup._restrict_dataset_access, client, PROJECT, DATASET, VIEWS)
    check('the events dataset loses the project Viewers and Editors and everyone; the owners, the named readers '
          'and the authorized view stay',
          held(client.datasets[DATASET]) == ['OWNER userByEmail:owner@example.com', 'OWNER specialGroup:projectOwners',
                                            'READER groupByEmail:bqaa-readers@example.com',
                                            'READER iamMember:user:ann@example.com', by_user],
          held(client.datasets[DATASET]))
    check('the views dataset loses its Editors and everyone, and keeps its Viewers',
          held(client.datasets[VIEWS]) == ['OWNER specialGroup:projectOwners', 'READER specialGroup:projectReaders'],
          held(client.datasets[VIEWS]))
    check('it names what it took off, a line for each dataset',
          out == f'REMOVED from {on_events}: WRITER projectWriters, READER projectReaders, READER allAuthenticatedUsers, '
                 f'READER allAuthenticatedUsers\nREMOVED from {on_views}: WRITER projectWriters, READER allUsers\n', out)
    check('each dataset is updated once, its access entries alone',
          [(dataset, fields) for dataset, fields, _ in client.updates]
          == [(client.datasets[DATASET], ['access_entries']), (client.datasets[VIEWS], ['access_entries'])])
    value, stop, out = with_client(setup._restrict_dataset_access, client, PROJECT, DATASET, VIEWS)
    check('run again, it finds nothing to take off, and updates nothing',
          out == f'OK {on_events} gives project Viewers and Editors nothing\n'
                 f'OK {on_views} gives project Viewers and Editors nothing\n' and len(client.updates) == 2, out)
    client = fake_client()
    del client.datasets[VIEWS]
    value, stop, out = with_client(setup._restrict_dataset_access, client, PROJECT, DATASET, VIEWS)
    check('a dataset that is not there is skipped, and the other is still done',
          out == f'REMOVED from {on_events}: WRITER projectWriters, READER projectReaders\n'
                 f'SKIPPED: no dataset {on_views}\n' and len(client.updates) == 1, out)

    # The mod's two views are authorized on the events dataset, and no other.
    client = fake_client(events=(owner,))
    client.tables[f'{PROJECT}.{VIEWS}.raw_dump'] = 'VIEW'
    value, stop, out = with_client(setup._authorize_views, client, PROJECT, DATASET, VIEWS)
    check('the two views are authorized on the events dataset, and the owner stays; another view is not',
          held(client.datasets[DATASET]) == ['OWNER userByEmail:owner@example.com', by_user, by_model],
          held(client.datasets[DATASET]))
    check('it says which, and updates the access entries once',
          out == f'AUTHORIZED on {on_events}: {", ".join(setup.VIEW_NAMES)}\n'
          and [fields for _, fields, _ in client.updates] == [['access_entries']], out)
    value, stop, out = with_client(setup._authorize_views, client, PROJECT, DATASET, VIEWS)
    check('run again, it finds them authorized, and updates nothing',
          out == f'OK views already authorized on {on_events}\n' and len(client.updates) == 1, out)
    client = fake_client(events=(owner, first))
    value, stop, out = with_client(setup._authorize_views, client, PROJECT, DATASET, VIEWS)
    check('with one authorized already, it adds the other',
          out == f'AUTHORIZED on {on_events}: {setup.VIEW_NAMES[1]}\n'
          and held(client.datasets[DATASET]) == ['OWNER userByEmail:owner@example.com', by_user, by_model],
          f'{out!r} {held(client.datasets[DATASET])}')
    skipped = f"SKIPPED: no view {{}} in {on_views} (the mod's setup.sh makes them)\n"
    client = fake_client(events=(owner,), tables={f'{PROJECT}.{VIEWS}.{setup.VIEW_NAMES[0]}': 'VIEW',
                                                  f'{PROJECT}.{VIEWS}.{setup.VIEW_NAMES[1]}': 'TABLE'})
    value, stop, out = with_client(setup._authorize_views, client, PROJECT, DATASET, VIEWS)
    check('a table with a view\'s name is no view: it is skipped, and not authorized',
          out == skipped.format(setup.VIEW_NAMES[1]) + f'AUTHORIZED on {on_events}: {setup.VIEW_NAMES[0]}\n'
          and held(client.datasets[DATASET]) == ['OWNER userByEmail:owner@example.com', by_user], f'{out!r}')
    client = fake_client(events=(owner,), tables={})
    value, stop, out = with_client(setup._authorize_views, client, PROJECT, DATASET, VIEWS)
    check('no view at all: they are skipped, and the events dataset is not touched',
          out == skipped.format(', '.join(setup.VIEW_NAMES)) and client.updates == [], out)


# The preflight of a project where gcloud, Application Default Credentials and a gcloud account are all in order.
READY = setup._PreflightResult(adc_ok=True, adc_message='ok', cli_auth_ok=True, cli_auth_account='admin@example.com',
                               cli_auth_message='ok', gcloud_project=PROJECT, gcloud_available=True)


def execute(cloud, *argv, client=None, libraries=None, preflight=READY):
    """(status, stdout, stderr) of setup.main(argv + --execute) against this stand-in project and BigQuery client.

    A command that fails raises subprocess.CalledProcessError, as it does for a person.
    """
    client = fake_client() if client is None else client
    with contextlib.ExitStack() as stack:
        stack.enter_context(environment())
        stack.enter_context(patched(subprocess, run=cloud))
        stack.enter_context(patched(time, sleep=lambda seconds: None))
        stack.enter_context(patched(setup, _run_preflight=lambda: preflight))
        stack.enter_context(modules(google_modules(client) if libraries is None else libraries))
        return call(setup.main, *argv, '--execute')


def kinds(commands):
    return [kind(command) for command in commands]


def calls_before(cloud, wanted):
    """The commands run before the first one of this kind (all of them when there is none)."""
    for index, command in enumerate(cloud.calls):
        if kind(command) == wanted:
            return cloud.calls[:index]
    return list(cloud.calls)


def failure_of(cloud, *argv, **named):
    """The CalledProcessError that an --execute run ends with, or None."""
    try:
        execute(cloud, *argv, **named)
    except subprocess.CalledProcessError as error:
        return error
    return None


def execute_stop_checks():
    # A run that cannot go on stops, and says nothing was changed, when what it acts on is not there.
    cloud, client = FakeCloud(), fake_client()
    cloud.datasets, cloud.tables = {}, set()
    status, out, err = execute(cloud, *DOCUMENTED, client=client)
    check('--execute, no events dataset: it stops at the first step, with nothing changed',
          status == 1 and f'The events dataset {PROJECT}:{DATASET} is not there' in err and 'Nothing was changed' in err
          and cloud.mutations == [] and client.updates == [] and out.count('==> ') == 1, f'{status} {err!r}')
    check('the one command it ran was bq show of the dataset',
          cloud.calls == [['bq', '--format=json', 'show', f'{PROJECT}:{DATASET}']], cloud.calls)
    cloud = FakeCloud()
    cloud.tables = set()
    status, out, err = execute(cloud, *DOCUMENTED)
    check('--execute, no events table: it stops at the first step too',
          status == 1 and f'The events table {PROJECT}:{DATASET}.{TABLE} is not there' in err and cloud.mutations == [],
          f'{status} {err!r}')

    # It stops before it calls anything when the credentials or the client it needs are missing.
    cloud = FakeCloud()
    status, out, err = execute(cloud, *DOCUMENTED, libraries=NO_CLIENT)
    check('--execute, no BigQuery client to import: it stops before it calls anything, names ~/.bqaa-mod/venv (not .venv), and says nothing was changed',
          status == 1 and 'cannot import' in err and '~/.bqaa-mod/venv' in err and '.venv' not in err
          and 'Nothing was changed' in err and cloud.calls == [], f'{status} {err!r}')
    for what, preflight, fragment in (
        ('no gcloud', dataclasses.replace(READY, gcloud_available=False), 'gcloud is required for --execute'),
        ('no Application Default Credentials', dataclasses.replace(READY, adc_ok=False),
         'Application Default Credentials are not configured'),
        ('no gcloud account', dataclasses.replace(READY, cli_auth_ok=False), 'gcloud CLI auth is not configured'),
    ):
        cloud = FakeCloud()
        status, out, err = execute(cloud, *DOCUMENTED, preflight=preflight)
        check(f'--execute, {what}: it stops before it calls anything',
              status == 1 and fragment in err and cloud.calls == [], f'{status} {err!r}')

    # Pre-mutation ADC BigQuery check: if ADC BigQuery access fails (including stripped-quota retry),
    # --execute stops BEFORE running any gcloud or bq IAM mutation steps.
    client_calls = []

    class QuotaFailingClient:
        def __init__(self, mode):
            self.mode = mode

        def list_datasets(self, project=None, max_results=None):
            if self.mode == 'first_403_then_400':
                if len(client_calls) == 1:
                    raise RuntimeError(
                        '403 Caller does not have required permission to use project vertex-proj (USER_PROJECT_DENIED)'
                    )
                raise RuntimeError('400 User project is missing for this credential (USER_PROJECT_MISSING)')
            raise RuntimeError(
                '403 BigQuery API has not been used in project my-gcp-project before or it is disabled (SERVICE_DISABLED)'
            )

        def get_dataset(self, reference):
            return self.list_datasets()

    def record_failing_client(**kwargs):
        client_calls.append(kwargs)

    cloud = FakeCloud()
    fail_client = QuotaFailingClient('first_403_then_400')
    status, out, err = execute(
        cloud, *DOCUMENTED,
        libraries=google_modules(fail_client, adc_quota_project='vertex-proj', on_client=record_failing_client),
    )
    check('--execute, ADC quota project 403 + stripped retry failure: stops in preflight before any gcloud/bq call and prints --quota-project hint',
          status == 1 and len(client_calls) == 2
          and client_calls[0]['credentials'] is None
          and client_calls[1]['credentials'] is not None and client_calls[1]['credentials'].quota_project_id is None
          and 'Nothing was changed' in err and '--quota-project my-gcp-project' in err
          and 'GOOGLE_CLOUD_QUOTA_PROJECT=my-gcp-project' in err
          and cloud.calls == [] and cloud.mutations == [],
          f'{status} calls={len(client_calls)} cloud={cloud.calls} {err!r}')

    client_calls.clear()
    cloud = FakeCloud()
    target_disabled_client = QuotaFailingClient('target_service_disabled')
    status, out, err = execute(
        cloud, *DOCUMENTED,
        libraries=google_modules(target_disabled_client, adc_quota_project='vertex-proj', on_client=record_failing_client),
    )
    check('--execute, target-project SERVICE_DISABLED in ADC preflight: stops with 1 call, 0 retries, no quota hint, and no gcloud/bq calls',
          status == 1 and len(client_calls) == 1
          and 'SERVICE_DISABLED' in err and '--quota-project' not in err
          and cloud.calls == [] and cloud.mutations == [],
          f'{status} calls={len(client_calls)} cloud={cloud.calls} {err!r}')

    # Foreign 403 SERVICE_DISABLED (including numeric project number in preflight) retries once without ADC quota project and succeeds.
    retry_calls = []
    good_client = fake_client()
    real_list_datasets = good_client.list_datasets
    real_get_dataset = good_client.get_dataset

    def list_datasets_with_foreign_number_disabled(project=None, max_results=None):
        if retry_calls and retry_calls[-1]['credentials'] is None:
            raise RuntimeError(
                '403 BigQuery API has not been used in project 725213578853 before or it is disabled (SERVICE_DISABLED)'
            )
        return real_list_datasets(project=project, max_results=max_results)

    def get_dataset_with_foreign_disabled(reference):
        if retry_calls and retry_calls[-1]['credentials'] is None:
            raise RuntimeError(
                '403 BigQuery API has not been used in project vertex-proj before or it is disabled (SERVICE_DISABLED)'
            )
        return real_get_dataset(reference)

    good_client.list_datasets = list_datasets_with_foreign_number_disabled
    good_client.get_dataset = get_dataset_with_foreign_disabled
    cloud = FakeCloud()
    status, out, err = execute(
        cloud, *DOCUMENTED,
        libraries=google_modules(good_client, adc_quota_project='vertex-proj', on_client=lambda **kw: retry_calls.append(kw)),
    )
    check('--execute, foreign SERVICE_DISABLED on ADC quota project: retries with with_quota_project(None) and completes all 12 steps',
          status == 0 and err == '' and out.rstrip().endswith('Access setup completed.')
          and len(retry_calls) == 6
          and all(retry_calls[i]['credentials'] is None and retry_calls[i + 1]['credentials'].quota_project_id is None
                  for i in range(0, 6, 2)),
          f'{status} retries={len(retry_calls)} {err!r}')

    # A writer that already holds more is refused before any grant (the APIs are the one thing enabled before the check).
    cloud, client = FakeCloud(), fake_client()
    cloud.service_account = True
    cloud.project_bindings = [{'role': 'roles/bigquery.dataEditor', 'members': [WRITER]}]
    status, out, err = execute(cloud, *DOCUMENTED, client=client)
    check('--execute, a writer that holds dataEditor already: it stops before any role, grant or dataset change',
          status == 1 and f'{WRITER} already holds more than the row-writer role' in err
          and kinds(cloud.mutations) == ['gcloud services enable'] and client.updates == [], f'{status} {err!r}')

    # A command that fails stops the run there.
    cloud, client = FakeCloud(), fake_client()
    cloud.failing = {'gcloud services enable'}
    error = failure_of(cloud, *DOCUMENTED, client=client)
    check('--execute, a command that fails: the run stops there, and nothing after it is done',
          error is not None and error.returncode == 1 and kinds(cloud.mutations) == ['gcloud services enable']
          and client.updates == [], f'{error!r} {kinds(cloud.mutations)}')
    cloud = FakeCloud()
    cloud.failing = {'gcloud iam service-accounts create'}
    error = failure_of(cloud, *DOCUMENTED)
    check('--execute, an account that cannot be made: it is tried three times, then the run stops',
          error is not None and kinds(cloud.mutations) == ['gcloud services enable'] + ['gcloud iam service-accounts create'] * 3,
          f'{error!r} {kinds(cloud.mutations)}')
    binding = 'gcloud iam service-accounts add-iam-policy-binding'
    cloud, client = FakeCloud(), fake_client()
    cloud.failing = {binding}
    error = failure_of(cloud, *DOCUMENTED, client=client)
    check('--execute, a token-creator binding that IAM does not take: tried seven times, then the run stops, and no reader is granted',
          error is not None and kinds(cloud.mutations).count(binding) == 7 and kinds(cloud.mutations)[-1] == binding
          and 'bq GRANT' not in kinds(cloud.mutations) and len(client.updates) == 2, f'{error!r} {kinds(cloud.mutations)}')


def execute_apply_checks():
    cloud, client = FakeCloud(), fake_client()
    status, out, err = execute(cloud, *DOCUMENTED, client=client)
    labels = [label for label, _ in steps_of(out)]
    check('the documented command, applied: exit 0, a last line that says so, and nothing on stderr',
          status == 0 and out.rstrip().endswith('Access setup completed.') and err == '', f'{status} {err!r} {out[-200:]!r}')
    check('every step of the printed plan runs, in the order printed',
          len(labels) == 12 and [line[4:] for line in out.splitlines() if line.startswith('==> ')] == labels, labels)
    check('it changes seven things: the APIs, the account, the role, the grant on the table, the token creator, '
          "the readers' views dataset, the readers' job rights",
          kinds(cloud.mutations) == ['gcloud services enable', 'gcloud iam service-accounts create', 'gcloud iam roles create',
                                     'bq add-iam-policy-binding', 'gcloud iam service-accounts add-iam-policy-binding',
                                     'bq GRANT', 'gcloud projects add-iam-policy-binding'], kinds(cloud.mutations))
    before = kinds(calls_before(cloud, 'gcloud iam roles create'))
    check("both checks read the project's policy, and the table's, before the role is made",
          before.count('gcloud projects get-iam-policy') == 2 and before.count('bq get-iam-policy') == 2, before)
    check('the writer gets the row-writer role on the table, and nothing else; no command grants dataEditor',
          [' '.join(c) for c in cloud.mutations if WRITER in c]
          == [f'bq add-iam-policy-binding --member {WRITER} --role {ROLE} {PROJECT}:{DATASET}.{TABLE}']
          and not any('dataEditor' in ' '.join(c) for c in cloud.mutations), [' '.join(c) for c in cloud.mutations])
    check('the role it made holds the two permissions and no other',
          cloud.roles[ROLE]['includedPermissions'] == ['bigquery.tables.get', 'bigquery.tables.updateData'], cloud.roles.get(ROLE))
    jobs = [c for c in cloud.mutations if 'roles/bigquery.jobUser' in c]
    check('one command grants jobUser, to the reader', len(jobs) == 1 and READERS in jobs[0] and WRITER not in jobs[0], jobs)
    check('the events dataset ends with its owners and the two views, the views dataset with its owners and Viewers',
          held(client.datasets[DATASET]) == ['OWNER specialGroup:projectOwners', f'view:{VIEWS}.{setup.VIEW_NAMES[0]}',
                                            f'view:{VIEWS}.{setup.VIEW_NAMES[1]}']
          and held(client.datasets[VIEWS]) == ['OWNER specialGroup:projectOwners', 'READER specialGroup:projectReaders'],
          f'{held(client.datasets[DATASET])} {held(client.datasets[VIEWS])}')
    check('through three updates of the access entries: the events dataset, the views dataset, the events dataset again',
          [dataset for dataset, _, _ in client.updates]
          == [client.datasets[DATASET], client.datasets[VIEWS], client.datasets[DATASET]]
          and all(fields == ['access_entries'] for _, fields, _ in client.updates))

    # The data-editor plan makes no BigQuery client call, so it asks for no client and no Application Default Credentials.
    cloud = FakeCloud()
    status, out, err = execute(cloud, *BASE, '--service-account', 'bqaa-writer', '--writer-role', 'data-editor', libraries=NO_CLIENT,
                               preflight=dataclasses.replace(READY, adc_ok=False))
    check('a data-editor plan needs no BigQuery client and no Application Default Credentials',
          status == 0 and kinds(cloud.mutations) == ['gcloud services enable', 'gcloud iam service-accounts create',
                                                     'bq GRANT', 'gcloud projects add-iam-policy-binding'],
          f'{status} {err!r} {kinds(cloud.mutations)}')

    # Run again on what the first run left.
    def after_first_run():
        cloud = FakeCloud()
        cloud.service_account = True
        cloud.roles[ROLE] = ROW_WRITER
        cloud.table_bindings = [{'role': ROLE, 'members': [WRITER]}]
        cloud.project_bindings = [{'role': 'roles/bigquery.jobUser', 'members': [READERS]}]
        cloud.datasets = {DATASET: [dict(DEFAULT_ACCESS[0])],
                          VIEWS: [dict(DEFAULT_ACCESS[0]), dict(DEFAULT_ACCESS[2]),
                                  {'role': 'READER', 'groupByEmail': 'bqaa-readers@example.com'}]}
        first, second = [(None, 'view', {'projectId': PROJECT, 'datasetId': VIEWS, 'tableId': name}) for name in setup.VIEW_NAMES]
        return cloud, fake_client(events=(DEFAULT_ENTRIES[0], first, second), views=(DEFAULT_ENTRIES[0], DEFAULT_ENTRIES[2]))

    cloud, client = after_first_run()
    status, out, err = execute(cloud, *DOCUMENTED, client=client)
    check('run again, the readers group holds a grant on the views dataset that may reach the writer: it stops, not ruled out',
          status == 1 and 'could not rule out' in err and 'READER on the dataset' in err and 'bqaa-readers@example.com' in err
          and 'Nothing' not in err, f'{status} {err!r}')
    cloud, client = after_first_run()
    cloud.membership[('bqaa-readers@example.com', WRITER_EMAIL)] = False
    status, out, err = execute(cloud, *DOCUMENTED, client=client)
    check('run again, with Cloud Identity saying the writer is not in the readers group: exit 0',
          status == 0 and out.rstrip().endswith('Access setup completed.'), f'{status} {err!r}')
    check('it makes no account and no role, and grants the same things again (idempotent)',
          kinds(cloud.mutations) == ['gcloud services enable', 'bq add-iam-policy-binding',
                                     'gcloud iam service-accounts add-iam-policy-binding', 'bq GRANT',
                                     'gcloud projects add-iam-policy-binding'], kinds(cloud.mutations))
    check('it finds the dataset access done, the views authorized, and updates nothing',
          client.updates == [] and out.count('gives project Viewers and Editors nothing') == 2
          and 'OK views already authorized' in out and 'OK service account exists' in out and 'OK role exists' in out, out)
    cloud, client = after_first_run()
    status, out, err = execute(cloud, *DOCUMENTED, '--accept-unverified', client=client)
    check('run again, with --accept-unverified: exit 0, and it says what it accepted',
          status == 0 and 'ACCEPTED (--accept-unverified), not ruled out' in out, f'{status} {err!r}')


# ---------------------------------------------------------------------------
# The repository: what names the scripts, and what shows how to run them
# ---------------------------------------------------------------------------

THIS = pathlib.Path(__file__).resolve()
# Where a script may be named or a command shown: the docs, the SQL, the shell scripts and the tests of the mod.
PATTERNS = ('*.md', '*.sh', 'docs/*.md', 'sql/*.sql', 'sql/views/*.sql', 'tests/*.py', 'tests/*.sh')
SCRIPT_NAME = re.compile(r'\bscripts/([A-Za-z0-9_]+\.py)\b')
COMMAND = re.compile(r'(?:\S*/)?python3?\s+(?:\S*/)?scripts/(run_bq|setup_gcp_prereqs)\.py(?:\s+(.*))?')
PLACEHOLDERS = {'YOUR_PROJECT': PROJECT}  # what the quickstart asks a person to replace


def plugin_files():
    """The files that may name a script or show a command (this one is left out). No glob goes into a folder
    a person may add, like a .venv."""
    return sorted({path for pattern in PATTERNS for path in PLUGIN.glob(pattern) if path.resolve() != THIS})


def documented_commands():
    """[(file, script, arguments)] for each `python3 scripts/<script>.py ...` the docs and the SQL headers show.

    A command may run over lines that end in a backslash; in a .sql file every line of it begins with `-- `.
    """
    found = []
    for path in plugin_files():
        lines = path.read_text(encoding='utf-8').splitlines()
        if path.suffix == '.sql':
            lines = [re.sub(r'^--\s?', '', line) for line in lines if line.startswith('--')]
        logical, pending = [], ''
        for line in lines:
            line = line.strip()
            if line.endswith('\\'):
                pending += line[:-1].rstrip() + ' '
            else:
                logical.append(pending + line)
                pending = ''
        for line in logical:
            match = COMMAND.fullmatch(line)
            if match:
                words = [PLACEHOLDERS.get(word, word) for word in shlex.split(match.group(2) or '')]
                found.append((path.relative_to(PLUGIN).as_posix(), match.group(1), words))
    return found


def repo_checks():
    named = sorted({(path.relative_to(PLUGIN).as_posix(), name) for path in plugin_files()
                    for name in SCRIPT_NAME.findall(path.read_text(encoding='utf-8'))})
    missing = [f'{where}: {name}' for where, name in named if not (SCRIPTS / name).is_file()]
    check('the docs, the SQL headers, setup.sh and the tests name only scripts that are there',
          len(named) >= 8 and not missing, f'{len(named)} names; missing {missing}')
    check('setup.sh points at the bootstrap in the scripts folder',
          'scripts/setup_gcp_prereqs.py' in (PLUGIN / 'setup.sh').read_text(encoding='utf-8'))
    shipped = re.search(r'^FILES=\((.*?)\)', (PLUGIN / 'build_dist.sh').read_text(encoding='utf-8'), re.M | re.S)
    check('build_dist.sh ships the scripts folder', shipped is not None and 'scripts' in shipped.group(1).split(),
          shipped and shipped.group(1))

    scripts = sorted(path.name for path in SCRIPTS.iterdir() if path.is_file() and path.suffix == '.py')
    check('the scripts folder holds the runner, the bootstrap, and the dead-letter cleaner', scripts == ['clean_dead_letter.py', 'run_bq.py', 'setup_gcp_prereqs.py'], scripts)
    for name in scripts:
        text = (SCRIPTS / name).read_text(encoding='utf-8')
        check(f'{name}: a python3 shebang, then the Apache license and the copyright of Google LLC, before the docstring',
              text.startswith('#!/usr/bin/env python3\n# Copyright 2026 Google LLC\n')
              and 'Apache License, Version 2.0' in text.split('"""', 1)[0], text[:80])
        if os.name == 'posix':
            check(f'{name} is executable', bool((SCRIPTS / name).stat().st_mode & stat.S_IXUSR))
        alias = f'bqaa_without_client_{name[:-3]}'
        try:
            with modules(NO_CLIENT):
                load(name[:-3], alias=alias)
        except Exception as error:  # an import of the client at the top of the file
            check(f'{name} imports with no BigQuery client installed', False, repr(error))
        else:
            check(f'{name} imports with no BigQuery client installed', True)
        finally:
            sys.modules.pop(alias, None)

    made = re.search(r'^for view in (.*); do$', (PLUGIN / 'setup.sh').read_text(encoding='utf-8'), re.M)
    files = sorted(path.stem for path in (PLUGIN / 'sql' / 'views').glob('*.sql'))
    check('the views setup.sh makes, the files of sql/views and the views the bootstrap authorizes are the same',
          made is not None and sorted(made.group(1).split()) == files == sorted(setup.VIEW_NAMES) and len(files) == 2,
          f'{made and made.group(1)} {files} {setup.VIEW_NAMES}')

    markdown_files = sorted({*PLUGIN.glob('*.md'), *PLUGIN.glob('docs/*.md'), PLUGIN.parent.parent / 'README.md'})
    non_portable_sort = [p.relative_to(PLUGIN.parent.parent).as_posix() for p in markdown_files
                         if p.is_file() and 'sort -V' in p.read_text(encoding='utf-8')]
    check('no Markdown file in the repository uses GNU-only sort -V',
          non_portable_sort == [], str(non_portable_sort))

    manifest = json.loads((PLUGIN / '.claude-plugin' / 'plugin.json').read_text(encoding='utf-8'))
    user_cfg = manifest.get('userConfig') or {}
    number_opts = {k: v for k, v in user_cfg.items() if isinstance(v, dict) and v.get('type') == 'number'}
    bounded_opts = [k for k, v in number_opts.items() if 'min' in v or 'max' in v]
    check('plugin.json numeric userConfig options (maxPayloadChars, flushIntervalMs) carry no min/max so runtime clamping handles out-of-range numbers',
          {'maxPayloadChars', 'flushIntervalMs'} <= set(number_opts) and bounded_opts == [],
          f'number_opts={list(number_opts)} bounded={bounded_opts}')

    # Every command the docs and the SQL headers show is one the scripts take.
    commands = documented_commands()
    check('the docs and the SQL headers show at least five commands, for both scripts',
          len(commands) >= 5 and {script for _, script, _ in commands} == {'run_bq', 'setup_gcp_prereqs'},
          [(where, script) for where, script, _ in commands])
    for where, script, argv in commands:
        if script == 'setup_gcp_prereqs':
            status, out, err = attempt(*argv)
            check(f'{where}: the bootstrap command it shows is a dry run, and exits 0', status == 0 and 'DRY RUN' in out,
                  f'{status} {err!r}')
        else:
            fake = FakeBigQuery()
            status, out, err = run_bq_with(fake, *argv, BQAA_PROJECT_ID=PROJECT, BQAA_DATASET=DATASET)
            with environment(BQAA_PROJECT_ID=PROJECT, BQAA_DATASET=DATASET):
                parsed_args = run_bq.parse_args(argv) if status == 0 else None
            expected = (run_bq.inject_placeholders(parsed_args.query, parsed_args.project, parsed_args.dataset, parsed_args.table)
                        if parsed_args is not None else None)
            check(f'{where}: the runner command it shows runs, with its last word or --query as the query',
                  status == 0 and fake.queries and fake.queries[-1][0] in (argv[-1], expected), f'{status} {err!r}')


def setup_sh_checks():
    bash = shutil.which('bash')
    if bash is None:
        check('setup.sh prints a bootstrap command that the bootstrap takes (skipped: no bash)', True)
        return
    solo = subprocess.run([bash, str(PLUGIN / 'setup.sh'), '--dry-run'], capture_output=True, text=True,
                          env={**clean_environment(), 'BQAA_PROJECT_ID': PROJECT, 'BQAA_DATASET': DATASET},
                          cwd=tempfile.gettempdir())
    check('setup.sh --dry-run (solo default) points to setup.sh --team and docs/service-account-auth.md without the full bootstrap command',
          solo.returncode == 0 and 'setup.sh --team' in solo.stdout and 'docs/service-account-auth.md' in solo.stdout
          and 'scripts/setup_gcp_prereqs.py' not in solo.stdout,
          f'{solo.returncode} {solo.stdout!r} {solo.stderr!r}')
    for flags in (['--dry-run', '--team'], ['--team']):
        for what, env, wanted in (
            ('with the variables the docs name', {'BQAA_PROJECT_ID': PROJECT, 'BQAA_DATASET': DATASET},
             (PROJECT, DATASET, TABLE, '', 'US')),
            ('with the other variables, and a table, a views dataset and a location of its own',
             {'GOOGLE_CLOUD_PROJECT': 'other-project', 'BQ_DATASET': 'events', 'BQ_TABLE': 'coding_events',
              'BQAA_LOCATION': 'EU', 'BQAA_VIEWS_DATASET': 'reports'},
             ('other-project', 'events', 'coding_events', 'reports', 'EU')),
        ):
            with tempfile.TemporaryDirectory() as fake_bin:
                # Place a failing bq stub on PATH (or rely on clean_environment having no bq) to prove --team never invokes bq.
                bq_stub = pathlib.Path(fake_bin) / 'bq'
                bq_stub.write_text('#!/bin/sh\necho "unexpected bq call" >&2\nexit 99\n', encoding='utf-8')
                bq_stub.chmod(0o755)
                test_env = {**clean_environment(), **env, 'PATH': f'{fake_bin}:{clean_environment()["PATH"]}'}
                result = subprocess.run([bash, str(PLUGIN / 'setup.sh'), *flags], capture_output=True, text=True,
                                        env=test_env, cwd=tempfile.gettempdir())
            flag_str = ' '.join(flags)
            line = next((line for line in result.stdout.replace('\\\n', ' ').splitlines()
                         if 'scripts/setup_gcp_prereqs.py' in line), '')
            words = shlex.split(line)
            check(f'setup.sh {flag_str}, {what}: prints setup_gcp_prereqs.py without invoking bq',
                  result.returncode == 0 and 'unexpected bq call' not in result.stderr
                  and len(words) > 2 and words[0] == 'python3'
                  and pathlib.Path(words[1]).resolve() == (SCRIPTS / 'setup_gcp_prereqs.py').resolve()
                  and 'google-cloud-bigquery' in result.stdout and '~/.bqaa-mod/venv' in result.stdout
                  and '.venv' not in result.stdout,
                  f'{result.returncode} {line!r} {result.stderr!r}')
            args = parsed(*words[2:])
            check('  ... naming the project, dataset, table, views dataset and location it was given',
                  args is not None and (args.project, args.dataset, args.table, args.views_dataset, args.location) == wanted,
                  args and (args.project, args.dataset, args.table, args.views_dataset, args.location))
            status, out, err = attempt(*words[2:])
            check('  ... which the bootstrap takes: a dry run, exit 0', status == 0 and 'DRY RUN' in out, f'{status} {err!r}')
            check('  ... with the flags for a team table that the hint of the bootstrap shows',
                  ' '.join(words).endswith(f' {TEAM_FLAGS}'), line)


# ---------------------------------------------------------------------------
# The docs' lookup of the installed copy, and where they make a virtualenv
# ---------------------------------------------------------------------------

# `PLUGIN_DIR="$(printf '%s\n' .../*/ | awk ...)"`, a line of a shell block in the docs.
LOOKUP = re.compile(r'^[ \t]*(PLUGIN_DIR="\$\((?:printf|ls -d) .*\)")[ \t]*$', re.M)
CACHE = '"${CLAUDE_CONFIG_DIR:-$HOME/.claude}"/plugins/cache/bqaa-tracing/bigquery-agent-analytics-mod/*/'
MOD_CACHE = pathlib.PurePosixPath('plugins/cache/bqaa-tracing/bigquery-agent-analytics-mod')


def markdown_files():
    return sorted(path for path in {*PLUGIN.glob('*.md'), *PLUGIN.glob('docs/*.md'), PLUGIN.parent.parent / 'README.md'}
                  if path.is_file())


def cache_lookup_checks():
    lookups = [(path.relative_to(PLUGIN.parent.parent).as_posix(), line)
               for path in markdown_files() for line in LOOKUP.findall(path.read_text(encoding='utf-8'))]
    check('the docs show the lookup of the installed copy at least six times (including docs/service-account-auth.md)',
          len(lookups) >= 6 and 'plugins/claude_code_mod/docs/service-account-auth.md' in {where for where, _ in lookups},
          [where for where, _ in lookups])
    stale = [where for where, line in lookups if CACHE not in line]
    check('every lookup reads the cache under CLAUDE_CONFIG_DIR when it is set, else under ~/.claude', stale == [], stale)
    check('all six documented PLUGIN_DIR lookup lines are identical',
          len({line for _, line in lookups}) == 1, [where for where, _ in lookups])
    shared = [path.name for path in markdown_files() if re.search(r'/tmp/\S*venv', path.read_text(encoding='utf-8'))]
    check('no doc makes a virtual environment in a shared /tmp path another user could make first', shared == [], shared)
    sa_doc = (PLUGIN / 'docs' / 'service-account-auth.md').read_text(encoding='utf-8')
    check('docs/service-account-auth.md puts the virtual environment in ~/.bqaa-mod/venv, not .venv in the plugin cache',
          '~/.bqaa-mod/venv' in sa_doc and '.venv' not in sa_doc, sa_doc)
    sh = shutil.which('sh')
    if sh is None:
        check('each lookup picks the highest version installed (skipped: no sh)', True)
        return
    for line in sorted({line for _, line in lookups}):
        # As a person runs it: then the guard every snippet uses before the path.
        script = line + '\nprintf "%s" "${PLUGIN_DIR:?mod cache directory not found}"\n'
        with tempfile.TemporaryDirectory() as tmp:
            config = pathlib.Path(tmp) / 'claude config'  # a space, as in a macOS home
            home = pathlib.Path(tmp) / 'home'
            for root, versions in ((config, ('0.1.2', '0.1.10', '0.1.9')), (home / '.claude', ('0.1.3', '0.1.1'))):
                for version in versions:
                    (root / MOD_CACHE / version).mkdir(parents=True)
            space_cfg = pathlib.Path(tmp) / 'cfg with spaces'
            for version in ('0.2.0-rc1', '0.2.0', '0.2.0-alpha.1'):
                (space_cfg / MOD_CACHE / version).mkdir(parents=True)
            (pathlib.Path(tmp) / 'empty').mkdir()

            def lookup(**env):
                return subprocess.run([sh, '-c', script], capture_output=True, text=True, cwd=tmp,
                                      env={'PATH': os.environ.get('PATH', ''), 'LC_ALL': 'C', 'HOME': str(home), **env})

            found = lookup(CLAUDE_CONFIG_DIR=str(config))
            check('a lookup with CLAUDE_CONFIG_DIR set picks the highest version under it (0.1.10 over 0.1.9 and 0.1.2)',
                  found.returncode == 0 and found.stdout == f'{config / MOD_CACHE / "0.1.10"}/',
                  f'{found.returncode} {found.stdout!r} {found.stderr!r}')
            found = lookup(CLAUDE_CONFIG_DIR=str(space_cfg))
            check('a lookup picks stable 0.2.0 over 0.2.0-rc1 even with spaces in CLAUDE_CONFIG_DIR',
                  found.returncode == 0 and found.stdout == f'{space_cfg / MOD_CACHE / "0.2.0"}/',
                  f'{found.returncode} {found.stdout!r} {found.stderr!r}')
            for what, env in (('unset', {}), ('empty', {'CLAUDE_CONFIG_DIR': ''})):
                found = lookup(**env)
                check(f'a lookup with CLAUDE_CONFIG_DIR {what} picks the highest version under ~/.claude',
                      found.returncode == 0 and found.stdout == f'{home / ".claude" / MOD_CACHE / "0.1.3"}/',
                      f'{found.returncode} {found.stdout!r} {found.stderr!r}')
            found = lookup(CLAUDE_CONFIG_DIR=str(pathlib.Path(tmp) / 'empty'))
            check('a lookup that finds no installed copy stops at the guard, with nothing printed',
                  found.returncode != 0 and found.stdout == '' and 'mod cache directory not found' in found.stderr,
                  f'{found.returncode} {found.stdout!r} {found.stderr!r}')

            # SemVer 2.0.0 §11.4 pre-release ordering, +build metadata stripping, and non-SemVer noise filtering.
            semver_cases = (
                ('multi-digit numeric pre-release (0.2.0-alpha.10 > 0.2.0-alpha.2)',
                 ('0.2.0-alpha.2', '0.2.0-alpha.10', '0.2.0-alpha.9'), '0.2.0-alpha.10'),
                ('multi-digit rc pre-release (0.2.0-rc.10 > 0.2.0-rc.2)',
                 ('0.2.0-rc.2', '0.2.0-rc.10', '0.2.0-beta.11'), '0.2.0-rc.10'),
                ('numeric pre-release has lower precedence than non-numeric (0.2.0-alpha > 0.2.0-10 > 0.2.0-2)',
                 ('0.2.0-2', '0.2.0-10', '0.2.0-alpha'), '0.2.0-alpha'),
                ('build metadata stripped before pre-release split (0.2.0-rc.10+build.20261108 > 0.2.0-rc.9)',
                 ('0.2.0-rc.9', '0.2.0-rc.10+build.20261108'), '0.2.0-rc.10+build.20261108'),
                ('release outranks pre-release with build metadata (0.2.0 > 0.2.0-rc.10+build.20261108)',
                 ('0.2.0-rc.10+build.20261108', '0.2.0'), '0.2.0'),
                ('non-SemVer noise dirs are ignored so valid 0.0.0-alpha.1 wins',
                 ('0.0.0-alpha.1', 'dev', 'latest', 'deadbeef', 'v9.9.9', '.DS_Store'), '0.0.0-alpha.1'),
            )
            awk_bins = [cmd for cmd in ('awk', 'gawk --posix', 'mawk', 'nawk')
                        if shutil.which(cmd.split()[0]) is not None]
            for label, dirs, expected_winner in semver_cases:
                for awk_cmd in awk_bins:
                    case_cfg = pathlib.Path(tmp) / f'semver-{awk_cmd.replace(" ", "_")}-{expected_winner}'
                    for dname in dirs:
                        (case_cfg / MOD_CACHE / dname).mkdir(parents=True, exist_ok=True)
                    awk_script = script.replace('| awk ', f'| {awk_cmd} ', 1)
                    res = subprocess.run(
                        [sh, '-c', awk_script], capture_output=True, text=True, cwd=tmp,
                        env={'PATH': os.environ.get('PATH', ''), 'LC_ALL': 'C', 'HOME': str(home),
                             'CLAUDE_CONFIG_DIR': str(case_cfg)},
                    )
                    check(f'SemVer 2.0.0 lookup ({awk_cmd}): {label}',
                          res.returncode == 0 and res.stdout == f'{case_cfg / MOD_CACHE / expected_winner}/',
                          f'{res.returncode} {res.stdout!r} {res.stderr!r}')


# ---------------------------------------------------------------------------
# clean_dead_letter.py
# ---------------------------------------------------------------------------

def clean_dead_letter_checks():
    """The offline helper removes a (source, outcome-*) group only when the
    source is empty and no non-empty leftover file names it as parent."""
    clean = load('clean_dead_letter')

    def make_dir(tmp: pathlib.Path) -> pathlib.Path:
        d = tmp / 'dead-letter' / 'proj.ds.tbl'
        d.mkdir(parents=True)
        return d

    def seal(text: str, parent: str | None = None) -> str:
        """A dead-letter file: its content lines, then a real FNV-1a completion record."""
        record = {"v": 1, "complete": True, "lines": text.count("\n"), "fnv1a": clean._fnv1a_utf16(text)}
        if parent is not None:
            record["parent"] = parent
        return text + json.dumps(record) + "\n"

    # 1. Empty source + outcome variants (outcome-, outcome-b-, outcome-done-<writer>-, legacy outcome-sending-<writer>-):
    #    all removed under --execute; dry-run/ subdirectory is always ignored.
    with tempfile.TemporaryDirectory() as tmp:
        d = make_dir(pathlib.Path(tmp))
        source = d / 'spill-001.jsonl'
        source.write_bytes(b'')
        outcome = d / 'outcome-spill-001.jsonl'
        outcome.write_text(seal('{"journal":true}\n'), encoding='utf-8')
        outcome_done = d / 'outcome-done-w1a2b3-spill-001.jsonl'
        outcome_done.write_text(seal('{"journal":true,"retired":true}\n'), encoding='utf-8')
        outcome_sending = d / 'outcome-sending-w0legacy-spill-001.jsonl'
        outcome_sending.write_text(seal('{"sending":true}\n'), encoding='utf-8')
        orphan_outcome = d / 'outcome-done-w1a2b3-missing.jsonl'
        orphan_outcome.write_text(seal('{"journal":true}\n'), encoding='utf-8')
        dry_run_dir = pathlib.Path(tmp) / 'dead-letter' / 'dry-run'
        dry_run_dir.mkdir(parents=True)
        dry_run_file = dry_run_dir / 'dry-run-001.jsonl'
        dry_run_file.write_text('{"row":1}\n', encoding='utf-8')
        dry_run_empty = dry_run_dir / 'spill-ignored.jsonl'
        dry_run_empty.write_bytes(b'')
        to_delete = clean.plan_deletions(pathlib.Path(tmp) / 'dead-letter')
        check('empty source and its outcome/outcome-done/legacy outcome-sending files in partition subdir are deletable (orphan outcome and dry-run/ kept)',
              set(p.name for p in to_delete) == {
                  'spill-001.jsonl', 'outcome-spill-001.jsonl',
                  'outcome-done-w1a2b3-spill-001.jsonl', 'outcome-sending-w0legacy-spill-001.jsonl',
              },
              str(sorted(p.name for p in to_delete)))
        status, out, err = call(clean.main, '--dir', str(pathlib.Path(tmp) / 'dead-letter'), '--execute')
        check('under --execute: empty source and its outcome files are deleted while orphan outcome and dry-run/ stay, exit 0',
              status == 0 and not source.exists() and not outcome.exists() and not outcome_done.exists()
              and not outcome_sending.exists() and orphan_outcome.exists()
              and dry_run_file.exists() and dry_run_empty.exists(),
              f'{status} {out!r}')

    # 2. Non-empty source + outcome: both kept.
    with tempfile.TemporaryDirectory() as tmp:
        d = make_dir(pathlib.Path(tmp))
        source = d / 'retry-002.jsonl'
        source.write_text(seal('{"row":1}\n'), encoding='utf-8')
        outcome = d / 'outcome-retry-002.jsonl'
        outcome.write_text(seal('{"journal":true}\n'), encoding='utf-8')
        to_delete = clean.plan_deletions(d)
        check('non-empty source: nothing is deletable', to_delete == [], str(sorted(p.name for p in to_delete)))
        call(clean.main, '--dir', str(d), '--execute')
        check('non-empty source and its outcome are kept', source.exists() and outcome.exists(),
              f'{source.exists()} {outcome.exists()}')

    # 3. Empty source referenced as parent by a non-empty leftover: kept
    #    until the leftover is empty too.
    with tempfile.TemporaryDirectory() as tmp:
        d = make_dir(pathlib.Path(tmp))
        source = d / 'rejected-003.jsonl'
        source.write_bytes(b'')
        leftover = d / 'rejected-003-leftover.jsonl'
        leftover.write_text(seal('{"row":1}\n', parent='rejected-003.jsonl'), encoding='utf-8')
        to_delete = clean.plan_deletions(d)
        check('empty source with a non-empty leftover: nothing is deletable', to_delete == [], str(sorted(p.name for p in to_delete)))
        call(clean.main, '--dir', str(d), '--execute')
        check('empty source and its non-empty leftover are kept', source.exists() and leftover.exists(),
              f'{source.exists()} {leftover.exists()}')
        # Now empty the leftover: the source becomes deletable.
        leftover.write_bytes(b'')
        to_delete = clean.plan_deletions(d)
        check('once the leftover is empty too: the source is deletable', any(p.name == 'rejected-003.jsonl' for p in to_delete),
              str(sorted(p.name for p in to_delete)))
        # Remove unrelated non-leftover prefix behavior: rejected-003-leftover.jsonl only matches SOURCE_RE
        # Note: rejected-003-leftover.jsonl DOES match SOURCE_RE (`^(spill|retry|rejected)-[A-Za-z0-9._-]+\.jsonl$`).
        call(clean.main, '--dir', str(d), '--execute')
        check('empty source is deleted', not source.exists(), f'{source.exists()}')

    # 4. Dry-run default: nothing is deleted.
    with tempfile.TemporaryDirectory() as tmp:
        d = make_dir(pathlib.Path(tmp))
        source = d / 'spill-004.jsonl'
        source.write_bytes(b'')
        outcome = d / 'outcome-spill-004.jsonl'
        outcome.write_text(seal('{"journal":true}\n'), encoding='utf-8')
        status, out, err = call(clean.main, '--dir', str(d))
        check('dry-run: exit 0 and says "would delete"', status == 0 and 'would delete' in out, f'{status} {out!r} {err!r}')
        check('dry-run: nothing is actually deleted', source.exists() and outcome.exists(),
              f'{source.exists()} {outcome.exists()}')

    # 5. Symlinked files and symlinked subdirectories are ignored/refused and kept.
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = pathlib.Path(tmp)
        base = tmp_path / 'dead-letter'
        d = make_dir(tmp_path)
        ext_dir = tmp_path / 'external'
        ext_dir.mkdir()
        ext_file = ext_dir / 'spill-ext.jsonl'
        ext_file.write_bytes(b'')
        symlink_file = d / 'spill-link.jsonl'
        symlink_file.symlink_to(ext_file)
        symlink_dir = base / 'linked.ds.tbl'
        symlink_dir.symlink_to(ext_dir, target_is_directory=True)
        to_delete = clean.plan_deletions(base)
        check('symlinked files and symlinked subdirectories are ignored by plan_deletions',
              to_delete == [], str(to_delete))
        status_sym, _out_sym, err_sym = call(clean.main, '--dir', str(base), '--execute')
        check('symlinked files, symlinked dirs, and their targets survive --execute and exit 1 loudly on stderr',
              status_sym == 1 and 'symlink' in err_sym
              and symlink_file.is_symlink() and symlink_dir.is_symlink() and ext_file.exists(),
              f'{status_sym} {err_sym!r} {symlink_file.is_symlink()} {symlink_dir.is_symlink()} {ext_file.exists()}')

    # 6. Outcomes are removed BEFORE source; if an outcome unlink() fails, its
    #    source stays (preventing new orphans) while healthy groups after it
    #    still delete, errors go to stderr, and exit status is 1.
    with tempfile.TemporaryDirectory() as tmp:
        d = make_dir(pathlib.Path(tmp))
        source = d / 'spill-006.jsonl'
        source.write_bytes(b'')
        outcome = d / 'outcome-spill-006.jsonl'
        outcome.write_text(seal('{"journal":true}\n'), encoding='utf-8')
        healthy = d / 'spill-006z.jsonl'
        healthy.write_bytes(b'')
        status, out, err = call(clean.main, '--dir', str(d))
        check('dry-run: each planned file (outcome before source), then the count, exit 0',
              status == 0 and err == '' and out.splitlines() == [
                  'would delete: outcome-spill-006.jsonl',
                  'would delete: spill-006.jsonl',
                  'would delete: spill-006z.jsonl',
                  '3 file(s) would delete'],
              f'{status} {out!r} {err!r}')
        real_unlink = pathlib.Path.unlink

        def unlink(path, *args, **kwargs):
            if path.name == outcome.name:
                raise PermissionError(13, 'Permission denied', str(path))
            return real_unlink(path, *args, **kwargs)

        with patched(pathlib.Path, unlink=unlink):
            status, out, err = call(clean.main, '--dir', str(d), '--execute')
        check('under --execute: outcome unlink failure reports ERROR on stderr, keeps source, still deletes healthy groups, exits 1',
              status == 1 and 'ERROR: outcome-spill-006.jsonl: ' in err and 'deleted: outcome-spill-006.jsonl' not in out
              and out.splitlines() == ['deleted: spill-006z.jsonl', '1 file(s) deleted'],
              f'{status} {out!r} {err!r}')
        check('under --execute: failed outcome and its 0-byte source both stay on disk; healthy group is deleted',
              outcome.exists() and source.exists() and not healthy.exists(), f'{outcome.exists()} {source.exists()} {healthy.exists()}')

    # 6b-6d. Interrupted --execute recovery, 24h stale orphan cleanup, and upfront
    #        source lstat() race guards before removing any outcome-*.
    with tempfile.TemporaryDirectory() as tmp:
        d = make_dir(pathlib.Path(tmp))
        for i in (1, 2, 3):
            (d / f'spill-006b-{i}.jsonl').write_bytes(b'')
            (d / f'outcome-done-bbbbb-spill-006b-{i}.jsonl').write_text(seal('{"retired":true}\n'), encoding='utf-8')

        calls = [0]
        real_unlink = pathlib.Path.unlink

        def interrupt_on_second(path, *args, **kwargs):
            calls[0] += 1
            if calls[0] == 2:
                raise KeyboardInterrupt
            return real_unlink(path, *args, **kwargs)

        interrupted = False
        try:
            with patched(pathlib.Path, unlink=interrupt_on_second):
                clean.main(['--dir', str(d), '--execute'])
        except KeyboardInterrupt:
            interrupted = True
        check('6b-1. KeyboardInterrupt simulated mid-group deletes outcome before source',
              interrupted and not (d / 'outcome-done-bbbbb-spill-006b-1.jsonl').exists()
              and (d / 'spill-006b-1.jsonl').exists(),
              str(sorted(p.name for p in d.iterdir())))

        status, out, err = call(clean.main, '--dir', str(d), '--execute')
        check('6b-2. next --execute immediately finishes cleaning remaining sources and outcomes with 0 orphans left',
              status == 0 and err == '' and list(d.iterdir()) == [],
              f'{status} {out!r} {err!r} {sorted(p.name for p in d.iterdir())}')

        # Settled orphaned outcome-* older than 24h is cleaned; fresh (<24h) orphan stays.
        old_orphan = d / 'outcome-done-bbbbb-spill-stale-old.jsonl'
        old_orphan.write_text(seal('{"retired":true}\n'), encoding='utf-8')
        stale_ts = time.time() - (25 * 60 * 60)
        os.utime(old_orphan, (stale_ts, stale_ts))
        fresh_orphan = d / 'outcome-done-bbbbb-spill-fresh.jsonl'
        fresh_orphan.write_text(seal('{"retired":true}\n'), encoding='utf-8')
        status, out, err = call(clean.main, '--dir', str(d), '--execute')
        check('6b-3. >24h orphaned outcome-* is cleaned while <24h orphan is preserved',
              status == 0 and err == '' and not old_orphan.exists() and fresh_orphan.exists()
              and out.splitlines() == ['deleted: outcome-done-bbbbb-spill-stale-old.jsonl', '1 file(s) deleted'],
              f'{status} {out!r} {err!r}')
        fresh_orphan.unlink()

    with tempfile.TemporaryDirectory() as tmp:
        d = make_dir(pathlib.Path(tmp))
        source = d / 'spill-006b.jsonl'
        source.write_bytes(b'')
        outcome1 = d / 'outcome-spill-006b.jsonl'
        outcome1.write_text(seal('{"journal":true}\n'), encoding='utf-8')
        outcome2 = d / 'outcome-done-w1-spill-006b.jsonl'
        outcome2.write_text(seal('{"journal":true,"done":true}\n'), encoding='utf-8')

        # Mutate source to non-empty between plan_deletion_groups() and main()'s upfront lstat() check.
        real_plan_groups = clean.plan_deletion_groups

        def plan_then_grow(directory):
            groups = real_plan_groups(directory)
            source.write_text(seal('{"row":1}\n'), encoding='utf-8')
            return groups

        with patched(clean, plan_deletion_groups=plan_then_grow):
            status, out, err = call(clean.main, '--dir', str(d), '--execute')
        check('6c. when source becomes non-empty before unlink, lstat() guard aborts group and keeps source + outcome-* files',
              status == 1 and 'no longer an empty regular file' in err
              and out.splitlines() == ['0 file(s) deleted']
              and source.exists() and outcome1.exists() and outcome2.exists(),
              f'{status} {out!r} {err!r}')

        # Replace source with a symlink to a 0-byte file between plan_deletion_groups() and main()'s upfront lstat() check.
        source.write_bytes(b'')
        outside_empty = pathlib.Path(tmp) / 'outside-empty.jsonl'
        outside_empty.write_bytes(b'')

        def plan_then_symlink(directory):
            groups = real_plan_groups(directory)
            source.unlink()
            source.symlink_to(outside_empty)
            return groups

        with patched(clean, plan_deletion_groups=plan_then_symlink):
            status, out, err = call(clean.main, '--dir', str(d), '--execute')
        check('6d. when source is replaced by a symlink before unlink, lstat() guard aborts group and keeps outcome-* files',
              status == 1 and 'no longer an empty regular file' in err
              and out.splitlines() == ['0 file(s) deleted']
              and source.is_symlink() and outside_empty.exists() and outcome1.exists() and outcome2.exists(),
              f'{status} {out!r} {err!r}')

    # 7-9. A non-empty source file whose completion record cannot be read may
    #    name any source as parent: nothing in its partition directory is
    #    deletable, the blocking file is named loudly on stderr (exit 1), and
    #    healthy sibling partitions are still cleaned.
    def unreadable_leftover(leftover: pathlib.Path):
        leftover.write_text(seal('{"row":1}\n', parent='spill-parent.jsonl'), encoding='utf-8')
        real_open = builtins.open

        def guarded(file, *args, **kwargs):
            if isinstance(file, (str, os.PathLike)) and pathlib.Path(file).name == leftover.name:
                raise PermissionError(13, 'Permission denied', str(file))
            return real_open(file, *args, **kwargs)

        return patched(builtins, open=guarded)

    def unsealed_leftover(leftover: pathlib.Path):
        leftover.write_text('{"row":1}\n{"row":2', encoding='utf-8')
        return contextlib.nullcontext()

    def undecodable_leftover(leftover: pathlib.Path):
        sealed = seal('{"row":1}\n', parent='spill-parent.jsonl').encode('utf-8')
        leftover.write_bytes(sealed.replace(b'spill-parent.jsonl"', b'spill-parent.jsonl\xff"'))
        return contextlib.nullcontext()

    for case, what, prepare in (
        (7, 'an unreadable non-empty leftover', unreadable_leftover),
        (8, 'an unsealed non-empty leftover (no completion record)', unsealed_leftover),
        (9, 'a non-empty leftover whose completion record is not valid UTF-8', undecodable_leftover),
    ):
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp) / 'dead-letter'
            d = make_dir(pathlib.Path(tmp))
            parent = d / 'spill-parent.jsonl'
            parent.write_bytes(b'')
            outcome = d / 'outcome-spill-parent.jsonl'
            outcome.write_text(seal('{"journal":true}\n'), encoding='utf-8')
            leftover = d / 'retry-leftover.jsonl'
            sibling = base / 'proj.ds.healthy'
            sibling.mkdir()
            sibling_empty = sibling / 'spill-sibling.jsonl'
            sibling_empty.write_bytes(b'')
            with prepare(leftover):
                to_delete = clean.plan_deletions(base)
                status, out, err = call(clean.main, '--dir', str(base), '--execute')
            check(f'{case}. {what}: nothing in its partition directory is deletable while healthy siblings still plan',
                  [p.name for p in to_delete] == ['spill-sibling.jsonl'], str(sorted(p.name for p in to_delete)))
            check(f'{case}. {what}: under --execute blocked dir stays, filename reported on stderr, healthy sibling deleted, exit 1',
                  status == 1 and 'retry-leftover.jsonl' in err and 'incomplete' in err
                  and not sibling_empty.exists() and parent.exists() and outcome.exists() and leftover.exists(),
                  f'{status} {out!r} {err!r}')

    # 10. A partition directory that cannot be listed plans nothing; the other
    #     partitions are planned as ever.
    with tempfile.TemporaryDirectory() as tmp:
        base = pathlib.Path(tmp) / 'dead-letter'
        d = make_dir(pathlib.Path(tmp))
        (d / 'spill-010.jsonl').write_bytes(b'')
        other = base / 'proj.ds.other'
        other.mkdir()
        (other / 'spill-011.jsonl').write_bytes(b'')
        real_iterdir = pathlib.Path.iterdir

        def iterdir(path):
            if path == d:
                raise PermissionError(13, 'Permission denied', str(path))
            return real_iterdir(path)

        with patched(pathlib.Path, iterdir=iterdir):
            to_delete = clean.plan_deletions(base)
        check('10. a partition directory that cannot be listed plans nothing, and the others are planned',
              [p.relative_to(base).as_posix() for p in to_delete] == ['proj.ds.other/spill-011.jsonl'],
              str(to_delete))

    # 11. Positional path, DEFAULT_DIR fallback, mutual exclusion with --dir, and symlinked root rejection.
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = pathlib.Path(tmp)
        d = make_dir(tmp_path)
        source = d / 'spill-012.jsonl'
        source.write_bytes(b'')
        outcome = d / 'outcome-spill-012.jsonl'
        outcome.write_text(seal('{"journal":true}\n'), encoding='utf-8')
        status, out, err = call(clean.main, str(d))
        check('11a. positional path dry-run lists deletable files without deleting, exit 0',
              status == 0 and '2 file(s) would delete' in out and source.exists() and outcome.exists(),
              f'{status} {out!r} {err!r}')
        status, out, err = call(clean.main, str(d), '--dir', str(d))
        check('11b. passing both positional path and --dir exits 2 with usage error',
              status == 2 and 'pass either positional path or --dir, not both' in err and source.exists(),
              f'{status} {out!r} {err!r}')
        status, out, err = call(clean.main, str(d), '--execute')
        check('11c. positional path with --execute deletes empty source and outcome, exit 0',
              status == 0 and not source.exists() and not outcome.exists(),
              f'{status} {out!r} {err!r}')

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = pathlib.Path(tmp)
        d = make_dir(tmp_path)
        source = d / 'spill-013.jsonl'
        source.write_bytes(b'')
        with patched(clean, DEFAULT_DIR=tmp_path / 'dead-letter'):
            status, out, err = call(clean.main, '--execute')
        check('11d. omitting both positional path and --dir uses DEFAULT_DIR',
              status == 0 and not source.exists() and '1 file(s) deleted' in out,
              f'{status} {out!r} {err!r}')

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = pathlib.Path(tmp)
        real_base = tmp_path / 'dead-letter'
        d = make_dir(tmp_path)
        source = d / 'spill-014.jsonl'
        source.write_bytes(b'')
        outcome = d / 'outcome-spill-014.jsonl'
        outcome.write_text(seal('{"journal":true}\n'), encoding='utf-8')
        sym_root = tmp_path / 'symlink-dead-letter'
        sym_root.symlink_to(real_base, target_is_directory=True)
        check('11e. plan_deletions refuses a symlinked root directory',
              clean.plan_deletions(sym_root) == [], str(clean.plan_deletions(sym_root)))
        status_pos, out_pos, err_pos = call(clean.main, str(sym_root), '--execute')
        status_flag, out_flag, err_flag = call(clean.main, '--dir', str(sym_root), '--execute')
        check('11f. main refuses a symlinked root directory (positional and --dir) with exit 1 and keeps target files',
              status_pos == 1 and status_flag == 1
              and 'refusing symlinked dead-letter directory' in err_pos
              and 'refusing symlinked dead-letter directory' in err_flag
              and out_pos == '' and out_flag == ''
              and source.exists() and outcome.exists(),
              f'{status_pos} {err_pos!r} / {status_flag} {err_flag!r}')
        sym_parent = tmp_path / 'symlink-parent'
        sym_parent.symlink_to(tmp_path, target_is_directory=True)
        via_sym_ancestor = sym_parent / 'dead-letter'
        check('11g. plan_deletions refuses a dead-letter directory reached through a symlinked ancestor',
              clean.plan_deletions(via_sym_ancestor) == [], str(clean.plan_deletions(via_sym_ancestor)))
        status_anc, out_anc, err_anc = call(clean.main, '--dir', str(via_sym_ancestor), '--execute')
        check('11h. main refuses a dead-letter directory reached through a symlinked ancestor with exit 1 and keeps target files',
              status_anc == 1 and 'refusing symlinked dead-letter directory' in err_anc and out_anc == ''
              and source.exists() and outcome.exists(),
              f'{status_anc} {out_anc!r} {err_anc!r}')

    # 12. An unreadable root dead-letter directory returns [] in plan_deletions and exits 1 with stderr error in main.
    with tempfile.TemporaryDirectory() as tmp:
        base = pathlib.Path(tmp) / 'dead-letter'
        d = make_dir(pathlib.Path(tmp))
        source = d / 'spill-015.jsonl'
        source.write_bytes(b'')
        real_iterdir = pathlib.Path.iterdir

        def fail_root_iterdir(path):
            if path == base:
                raise PermissionError(13, 'Permission denied', str(path))
            return real_iterdir(path)

        with patched(pathlib.Path, iterdir=fail_root_iterdir):
            planned = clean.plan_deletions(base)
            status_dry, out_dry, err_dry = call(clean.main, '--dir', str(base))
            status_exec, out_exec, err_exec = call(clean.main, str(base), '--execute')
        check('12a. plan_deletions returns [] when root directory iterdir() raises OSError',
              planned == [], str(planned))
        check('12b. main exits 1 on stderr when root directory cannot be listed (dry-run and --execute)',
              status_dry == 1 and status_exec == 1
              and 'cannot read dead-letter directory' in err_dry
              and 'cannot read dead-letter directory' in err_exec
              and out_dry == '' and out_exec == '' and source.exists(),
              f'{status_dry} {err_dry!r} / {status_exec} {err_exec!r}')

    # 13. Strict mod filename pattern matching, empty/whitespace DIR rejection,
    #     hardlink & 0o777 safety checks, and BrokenPipeError handling.
    with tempfile.TemporaryDirectory() as tmp:
        shared = pathlib.Path(tmp) / 'shared'
        (shared / 'sub').mkdir(parents=True)
        for p in (
            shared / 'spill-notes.txt',
            shared / 'retry-later',
            shared / 'sub' / 'rejected-ideas.md',
        ):
            p.write_bytes(b'')
        (shared / 'outcome-retry-later').write_text('my own notes\n', encoding='utf-8')
        (shared / 'other.txt').write_text('keep\n', encoding='utf-8')
        status, out, err = call(clean.main, str(shared), '--execute')
        check('13a. non-mod files (spill-notes.txt, retry-later, outcome-retry-later, rejected-ideas.md) stay untouched',
              status == 0 and err == '' and out.splitlines() == ['nothing to clean']
              and (shared / 'spill-notes.txt').exists()
              and (shared / 'retry-later').exists()
              and (shared / 'outcome-retry-later').exists()
              and (shared / 'sub' / 'rejected-ideas.md').exists()
              and (shared / 'other.txt').exists(),
              f'{status} {out!r} {err!r}')

        for empty_arg in ('', '   ', '\x00'):
            status_e, out_e, err_e = call(clean.main, empty_arg, '--execute')
            check(f'13b. empty/invalid DIR argument {empty_arg!r} exits 2 usage error',
                  status_e == 2 and 'cannot be empty' in err_e and out_e == '',
                  f'{status_e} {out_e!r} {err_e!r}')
        status_ef, out_ef, err_ef = call(clean.main, '--dir', '', '--execute')
        check('13c. --dir "" exits 2 usage error',
              status_ef == 2 and 'cannot be empty' in err_ef and out_ef == '',
              f'{status_ef} {out_ef!r} {err_ef!r}')

    with tempfile.TemporaryDirectory() as tmp:
        d = make_dir(pathlib.Path(tmp))
        hard = d / 'spill-hard.jsonl'
        hard.write_bytes(b'')
        alias = d / 'hardlink-alias.txt'
        os.link(hard, alias)
        check('13d. hardlinked source file is skipped by plan_deletions', clean.plan_deletions(d) == [], '')
        status_h, _out_h, err_h = call(clean.main, '--dir', str(d), '--execute')
        check('13e. hardlinked source file aborts partition with stderr error and exit 1',
              status_h == 1 and 'hardlinked' in err_h and hard.exists() and alias.exists(),
              f'{status_h} {err_h!r}')

    with tempfile.TemporaryDirectory() as tmp:
        for perm, label in ((0o777, 'world-writable 0o777'), (0o775, 'group-writable 0o775')):
            dir_perm = pathlib.Path(tmp) / f'perm-{perm:o}'
            dir_perm.mkdir()
            (dir_perm / 'spill-perm.jsonl').write_bytes(b'')
            os.chmod(dir_perm, perm)
            try:
                check(f'13f. {label} directory refused by plan_deletions', clean.plan_deletions(dir_perm) == [], '')
                status_w, _out_w, err_w = call(clean.main, '--dir', str(dir_perm), '--execute')
                check(f'13g. {label} directory fails loudly on stderr with exit 1 and keeps files',
                      status_w == 1 and 'writable' in err_w and (dir_perm / 'spill-perm.jsonl').exists(),
                      f'{status_w} {err_w!r}')
            finally:
                os.chmod(dir_perm, 0o755)

    with tempfile.TemporaryDirectory() as tmp:
        d = make_dir(pathlib.Path(tmp))
        parent_src = d / 'spill-legacy-parent.jsonl'
        parent_src.write_bytes(b'')
        outcome_legacy = d / 'outcome-spill-legacy-parent.jsonl'
        outcome_legacy.write_text(seal('{"journal":true}\n'), encoding='utf-8')
        leftover_legacy = d / 'retry-legacy-child.jsonl'
        leftover_legacy.write_text(seal('{"row":1}\n', parent=str(parent_src)), encoding='utf-8')
        check('13j. legacy full-path parent reference protects 0-byte parent and its outcome-* files',
              clean.plan_deletions(d) == [], str(clean.plan_deletions(d)))
        status_leg, out_leg, err_leg = call(clean.main, '--dir', str(d), '--execute')
        check('13k. legacy full-path parent reference leaves parent and outcome-* untouched under --execute',
              status_leg == 0 and err_leg == '' and out_leg.splitlines() == ['nothing to clean']
              and parent_src.exists() and outcome_legacy.exists(),
              f'{status_leg} {out_leg!r} {err_leg!r}')

    with tempfile.TemporaryDirectory() as tmp:
        d = make_dir(pathlib.Path(tmp))
        for i in range(1, 5):
            (d / f'spill-pipe-{i}.jsonl').write_bytes(b'')
            (d / f'outcome-done-ppppp-spill-pipe-{i}.jsonl').write_text(seal('{"retired":true}\n'), encoding='utf-8')
        broken_clean = pathlib.Path(clean.__file__)
        proc = subprocess.run(
            f"{shlex.quote(sys.executable)} -B {shlex.quote(str(broken_clean))} {shlex.quote(str(d))} --execute | head -n 2",
            shell=True,
            capture_output=True,
            text=True,
        )
        check('13h. piping --execute output to head handles BrokenPipeError cleanly without traceback and next --execute cleans remaining files',
              'Traceback' not in proc.stderr and len(proc.stdout.splitlines()) <= 2,
              f'rc={proc.returncode} out={proc.stdout!r} err={proc.stderr!r}')
        status_after, out_after, err_after = call(clean.main, str(d), '--execute')
        check('13i. follow-up --execute after BrokenPipeError leaves directory empty with exit 0',
              status_after == 0 and err_after == '' and list(d.iterdir()) == [],
              f'{status_after} {out_after!r} {err_after!r} {sorted(p.name for p in d.iterdir())}')

    with tempfile.TemporaryDirectory() as tmp:
        d = make_dir(pathlib.Path(tmp))
        base = pathlib.Path(tmp) / 'dead-letter'
        source = d / 'spill-p2b.jsonl'
        source.write_bytes(b'')
        scan_calls = []
        real_scan_single = clean._scan_single_dir

        def counting_scan(directory, *args, **kwargs):
            scan_calls.append(directory)
            return real_scan_single(directory, *args, **kwargs)

        with patched(clean, _scan_single_dir=counting_scan):
            status_p2b, _out_p2b, err_p2b = call(clean.main, '--dir', str(base), '--execute')
        check('13l. main() scans each directory (root + partition) once without double-scanning partitions',
              status_p2b == 0 and err_p2b == '' and not source.exists()
              and scan_calls == [base, d],
              f'{status_p2b} {scan_calls!r} {err_p2b!r}')

        (d / 'spill-listdir.jsonl').write_bytes(b'')
        listdir_fds = []
        real_listdir = os.listdir

        def spy_listdir(arg='.'):
            listdir_fds.append(arg)
            return real_listdir(arg)

        with patched(os, listdir=spy_listdir):
            status_ld, _out_ld, err_ld = call(clean.main, '--dir', str(base), '--execute')
        check('13m. main() lists pinned directory descriptors via os.listdir(dfd) once per directory',
              status_ld == 0 and err_ld == '' and not (d / 'spill-listdir.jsonl').exists()
              and len(listdir_fds) == 2 and all(isinstance(fd, int) for fd in listdir_fds),
              f'{status_ld} listdir_fds={listdir_fds!r} {err_ld!r}')

        v2_empty = d / 'spill-v2-done.jsonl'
        v2_empty.write_bytes(b'')
        v2_out_a = d / 'outcome2-spill-v2-done.jsonl'
        v2_out_b = d / 'outcome2-b-spill-v2-done.jsonl'
        v2_out_a.write_text(seal('{"journal":2}\n'), encoding='utf-8')
        v2_out_b.write_text(seal('{"journal":2}\n'), encoding='utf-8')
        v2_live = d / 'spill-v2-live.jsonl'
        v2_live.write_text(seal('{"row":1}\n'), encoding='utf-8')
        v2_live_out = d / 'outcome2-spill-v2-live.jsonl'
        v2_live_out.write_text(seal('{"journal":2}\n'), encoding='utf-8')
        check('13n. record_of recognizes outcome2- and outcome2-b- versioned split journals',
              clean.record_of('outcome2-spill-v2-done.jsonl') == 'spill-v2-done.jsonl'
              and clean.record_of('outcome2-b-spill-v2-done.jsonl') == 'spill-v2-done.jsonl'
              and clean.plan_deletions(d) == [v2_out_b, v2_out_a, v2_empty],
              f'{clean.plan_deletions(d)!r}')
        status_v2, _out_v2, err_v2 = call(clean.main, '--dir', str(base), '--execute')
        check('13o. --execute removes outcome2-* beside 0-byte source while keeping outcome2-* beside live source',
              status_v2 == 0 and err_v2 == ''
              and not v2_empty.exists() and not v2_out_a.exists() and not v2_out_b.exists()
              and v2_live.exists() and v2_live_out.exists(),
              f'{status_v2} {err_v2!r}')

        # 13p & 13q: a live standalone replacement (parent: null) with a non-empty stagedFor sending mark
        # must protect the referenced retired parent's outcome group (0-byte parent, outcome2-*, outcome-done-*,
        # and >24h orphans), fail closed on corrupt marks beside live files, and allow cleanup once emptied.
        sf_dir = base / 'my-proj.ds.staged_for_tbl'
        sf_dir.mkdir(mode=0o700)
        sf_parent = sf_dir / 'spill-sf-parent.jsonl'
        sf_parent.write_bytes(b'')
        sf_parent_done = sf_dir / 'outcome-done-w1-spill-sf-parent.jsonl'
        sf_parent_done.write_text(seal('{"retired":true,"files":["retry-sf-repl.jsonl"]}\n'), encoding='utf-8')
        sf_parent_v2 = sf_dir / 'outcome2-spill-sf-parent.jsonl'
        sf_parent_v2.write_text(seal('{"journal":2}\n'), encoding='utf-8')
        sf_orphan_old = sf_dir / 'outcome-done-w0-spill-sf-orphan.jsonl'
        sf_orphan_old.write_text(seal('{"retired":true,"files":["retry-sf-repl2.jsonl"]}\n'), encoding='utf-8')
        old_ts = time.time() - 48 * 3600
        os.utime(sf_orphan_old, (old_ts, old_ts))
        sf_replaced = sf_dir / 'retry-sf-replaced.jsonl'
        sf_replaced.write_bytes(b'')
        sf_replaced_done = sf_dir / 'outcome-done-w0-retry-sf-replaced.jsonl'
        sf_replaced_done.write_text(seal('{"retired":true,"files":[]}\n'), encoding='utf-8')
        sf_repl = sf_dir / 'retry-sf-repl.jsonl'
        sf_repl.write_text(seal('{"row":1}\n'), encoding='utf-8')
        sf_repl_mark = sf_dir / 'outcome-done-w1-retry-sf-repl.jsonl'
        sf_repl_mark.write_text(
            seal(json.dumps({
                'size': sf_repl.stat().st_size,
                'sending': True,
                'by': 'w1',
                'stagedFor': 'spill-sf-parent.jsonl',
                'replaces': 'retry-sf-replaced.jsonl',
            }) + '\n'),
            encoding='utf-8',
        )
        sf_repl2 = sf_dir / 'retry-sf-repl2.jsonl'
        sf_repl2.write_text(seal('{"row":2}\n'), encoding='utf-8')
        sf_repl2_mark = sf_dir / 'outcome-done-w1g-retry-sf-repl2.jsonl'
        sf_repl2_mark.write_text(
            seal(json.dumps({'size': sf_repl2.stat().st_size, 'sending': True, 'by': 'w1g', 'stagedFor': 'spill-sf-orphan.jsonl', 'childGuard': True}) + '\n'),
            encoding='utf-8',
        )
        status_sf, _out_sf, err_sf = call(clean.main, '--dir', str(sf_dir.parent), '--execute')
        check('13p. --execute protects retired parent, replaced sibling child, and >24h orphan while live standalone replacement has stagedFor/replaces mark',
              status_sf == 0 and err_sf == ''
              and sf_parent.exists() and sf_parent_done.exists() and sf_parent_v2.exists()
              and sf_replaced.exists() and sf_replaced_done.exists()
              and sf_orphan_old.exists() and sf_repl.exists() and sf_repl2.exists(),
              f'{status_sf} {err_sf!r}')

        # Corrupt mark beside a live file must fail closed (skip directory, delete nothing).
        sf_repl2_mark.write_text('{corrupt\n', encoding='utf-8')
        sf_parent_unrelated = sf_dir / 'spill-sf-unrelated.jsonl'
        sf_parent_unrelated.write_bytes(b'')
        status_sf_bad, _out_sf_bad, err_sf_bad = call(clean.main, '--dir', str(sf_dir.parent), '--execute')
        check('13p2. corrupt mark beside live file fails closed and skips directory',
              status_sf_bad == 1 and 'skipping' in err_sf_bad and sf_parent_unrelated.exists(),
              f'{status_sf_bad} {err_sf_bad!r}')

        # Unsealed mark (valid JSON line 1 without completion seal line 2) must also fail closed.
        sf_repl2_mark.write_text('{"sending":true}\n', encoding='utf-8')
        status_sf_unsealed, _out_sf_unsealed, err_sf_unsealed = call(clean.main, '--dir', str(sf_dir.parent), '--execute')
        check('13p3. unsealed mark beside live file fails closed and skips directory',
              status_sf_unsealed == 1 and 'skipping' in err_sf_unsealed and sf_parent_unrelated.exists(),
              f'{status_sf_unsealed} {err_sf_unsealed!r}')

        # Bad FNV-1a checksum in a mark seal must fail closed.
        sf_mark_body = json.dumps({'size': sf_repl2.stat().st_size, 'sending': True, 'by': 'w1g', 'stagedFor': 'spill-sf-orphan.jsonl', 'childGuard': True}) + '\n'
        sf_repl2_mark.write_text(
            sf_mark_body + json.dumps({'v': 1, 'complete': True, 'lines': 1, 'fnv1a': '00000000'}) + '\n',
            encoding='utf-8',
        )
        status_sf_badsum, _out_sf_badsum, err_sf_badsum = call(clean.main, '--dir', str(sf_dir.parent), '--execute')
        check('13p4. mark beside live file with wrong fnv1a checksum fails closed and skips directory',
              status_sf_badsum == 1 and 'skipping' in err_sf_badsum and sf_parent_unrelated.exists(),
              f'{status_sf_badsum} {err_sf_badsum!r}')

        # Wrong line count in a mark seal must fail closed.
        sf_repl2_mark.write_text(
            sf_mark_body + json.dumps({'v': 1, 'complete': True, 'lines': 2, 'fnv1a': clean._fnv1a_utf16(sf_mark_body)}) + '\n',
            encoding='utf-8',
        )
        status_sf_badlines, _out_sf_badlines, err_sf_badlines = call(clean.main, '--dir', str(sf_dir.parent), '--execute')
        check('13p5. mark beside live file with wrong seal line count fails closed and skips directory',
              status_sf_badlines == 1 and 'skipping' in err_sf_badlines and sf_parent_unrelated.exists(),
              f'{status_sf_badlines} {err_sf_badlines!r}')

        # Missing trailing newline on a mark seal must fail closed.
        sf_repl2_mark.write_text(seal(sf_mark_body).rstrip('\n'), encoding='utf-8')
        status_sf_nonl, _out_sf_nonl, err_sf_nonl = call(clean.main, '--dir', str(sf_dir.parent), '--execute')
        check('13p6. mark beside live file missing trailing newline fails closed and skips directory',
              status_sf_nonl == 1 and 'skipping' in err_sf_nonl and sf_parent_unrelated.exists(),
              f'{status_sf_nonl} {err_sf_nonl!r}')

        # Verify UTF-16 FNV-1a matches JS charCodeAt (including astral surrogate pair U+1F600).
        ascii_fnv1a = clean._fnv1a_utf16('{"row":1}\n')
        astral_fnv1a = clean._fnv1a_utf16('😀\n')
        check('13p7. _fnv1a_utf16 matches deadletter.ts fnv1a on ASCII and astral Unicode',
              ascii_fnv1a == '49fc8000' and astral_fnv1a == '9158a436',
              f'{ascii_fnv1a} {astral_fnv1a}')

        # Restore valid mark, then test >4096-byte live dead-letter file seal verification.
        sf_repl2_mark.write_text(seal(sf_mark_body), encoding='utf-8')
        big_body = ('{"row":"' + 'x' * 600 + '"}\n') * 8  # >4800 bytes (>4096 tail window)
        sf_big = sf_dir / 'retry-sf-big.jsonl'
        sf_big.write_text(
            big_body + json.dumps({'v': 1, 'complete': True, 'lines': 8, 'fnv1a': '00000000', 'parent': 'spill-sf-parent.jsonl'}) + '\n',
            encoding='utf-8',
        )
        status_big_bad, _out_big_bad, err_big_bad = call(clean.main, '--dir', str(sf_dir.parent), '--execute')
        check('13p8. >4096-byte live dead-letter file with bad fnv1a seal fails closed and skips directory',
              status_big_bad == 1 and 'skipping' in err_big_bad and sf_parent_unrelated.exists(),
              f'{status_big_bad} {err_big_bad!r}')
        sf_big.write_text(seal(big_body, parent='spill-sf-parent.jsonl'), encoding='utf-8')
        status_big_ok, _out_big_ok, err_big_ok = call(clean.main, '--dir', str(sf_dir.parent), '--execute')
        check('13p9. >4096-byte properly sealed live dead-letter file protects its parent while cleaning unrelated groups',
              status_big_ok == 0 and err_big_ok == '' and sf_parent.exists() and not sf_parent_unrelated.exists(),
              f'{status_big_ok} {err_big_ok!r}')
        sf_big.write_bytes(b'')
        sf_parent_unrelated.write_bytes(b'')

        # Once both standalone replacements are emptied (0 bytes), all protected groups are cleaned up.
        sf_repl.write_bytes(b'')
        sf_repl2.write_bytes(b'')
        status_sf_done, _out_sf_done, err_sf_done = call(clean.main, '--dir', str(sf_dir.parent), '--execute')
        check('13q. once standalone replacements are emptied, --execute removes the parent outcome group, replaced child, and old orphan cleanly',
              status_sf_done == 0 and err_sf_done == ''
              and not sf_parent.exists() and not sf_parent_done.exists() and not sf_parent_v2.exists()
              and not sf_replaced.exists() and not sf_replaced_done.exists()
              and not sf_orphan_old.exists() and not sf_repl.exists() and not sf_repl2.exists()
              and not sf_parent_unrelated.exists(),
              f'{status_sf_done} {err_sf_done!r}')

        # 13r: non-empty v1skip-* stash protects its parent's and deliverName's outcome groups and itself; 0-byte v1skip-* cleans up cleanly.
        sk_parent = sf_dir / 'spill-sk-parent.jsonl'
        sk_parent.write_bytes(b'')
        sk_parent_done = sf_dir / 'outcome-done-w1-spill-sk-parent.jsonl'
        sk_parent_done.write_text(seal('{"retired":true,"files":[]}\n'), encoding='utf-8')
        sk_deliver = sf_dir / 'spill-sk-deliv.jsonl'
        sk_deliver.write_bytes(b'')
        sk_deliver_done = sf_dir / 'outcome-done-w2-spill-sk-deliv.jsonl'
        sk_deliver_done.write_text(seal('{"retired":true,"files":[]}\n'), encoding='utf-8')
        sk_stash = sf_dir / 'v1skip-abc1-spill-sk-parent.jsonl'
        sk_stash.write_text(
            seal('{"v1SkippedStash":true,"parent":"spill-sk-parent.jsonl","deliverName":"spill-sk-deliv.jsonl"}\n{"row":1}\n'),
            encoding='utf-8',
        )
        status_sk_live, _out_sk_live, err_sk_live = call(clean.main, '--dir', str(sf_dir.parent), '--execute')
        check('13r1. non-empty v1skip-* stash protects itself, its 0-byte parent, and its 0-byte deliverName outcome group',
              status_sk_live == 0 and err_sk_live == ''
              and sk_parent.exists() and sk_parent_done.exists()
              and sk_deliver.exists() and sk_deliver_done.exists() and sk_stash.exists(),
              f'{status_sk_live} {err_sk_live!r}')
        sk_stash.write_text(seal('{"v1SkippedStash":true}\n{"row":1}\n'), encoding='utf-8')
        status_sk_badhdr, _out_sk_badhdr, err_sk_badhdr = call(clean.main, '--dir', str(sf_dir.parent), '--execute')
        check('13r2a. sealed v1skip-* stash missing deliverName fails closed and skips directory',
              status_sk_badhdr == 1 and 'skipping' in err_sk_badhdr and sk_parent.exists() and sk_deliver.exists(),
              f'{status_sk_badhdr} {err_sk_badhdr!r}')
        sk_stash.write_text('{corrupt\n', encoding='utf-8')
        status_sk_bad, _out_sk_bad, err_sk_bad = call(clean.main, '--dir', str(sf_dir.parent), '--execute')
        check('13r2b. corrupt v1skip-* stash fails closed and skips directory',
              status_sk_bad == 1 and 'skipping' in err_sk_bad and sk_parent.exists() and sk_deliver.exists(),
              f'{status_sk_bad} {err_sk_bad!r}')
        sk_stash.write_bytes(b'')
        status_sk_done, _out_sk_done, err_sk_done = call(clean.main, '--dir', str(sf_dir.parent), '--execute')
        check('13r3. 0-byte v1skip-* stash is removed alongside its 0-byte parent and deliverName outcome groups',
              status_sk_done == 0 and err_sk_done == ''
              and not sk_parent.exists() and not sk_parent_done.exists()
              and not sk_deliver.exists() and not sk_deliver_done.exists() and not sk_stash.exists(),
              f'{status_sk_done} {err_sk_done!r}')

        # 13r4: -r1 fallback deliverName candidate is also protected by a live v1skip-* stash and cleaned once 0-byte.
        sk_p2 = sf_dir / 'spill-sk-p2.jsonl'
        sk_p2.write_bytes(b'')
        sk_d2_r1 = sf_dir / 'spill-sk-d2-r1.jsonl'
        sk_d2_r1.write_bytes(b'')
        sk_d2_r1_done = sf_dir / 'outcome-done-r1-spill-sk-d2-r1.jsonl'
        sk_d2_r1_done.write_text(seal('{"retired":true,"files":[]}\n'), encoding='utf-8')
        sk_stash2 = sf_dir / 'v1skip-abc2-spill-sk-p2.jsonl'
        sk_stash2.write_text(
            seal('{"v1SkippedStash":true,"parent":"spill-sk-p2.jsonl","deliverName":"spill-sk-d2.jsonl"}\n{"row":1}\n'),
            encoding='utf-8',
        )
        status_r1_live, _out_r1_live, err_r1_live = call(clean.main, '--dir', str(sf_dir.parent), '--execute')
        check('13r4a. non-empty v1skip-* stash protects -r1 fallback deliverName outcome group',
              status_r1_live == 0 and err_r1_live == ''
              and sk_p2.exists() and sk_d2_r1.exists() and sk_d2_r1_done.exists() and sk_stash2.exists(),
              f'{status_r1_live} {err_r1_live!r}')
        sk_stash2.write_bytes(b'')
        status_r1_done, _out_r1_done, err_r1_done = call(clean.main, '--dir', str(sf_dir.parent), '--execute')
        check('13r4b. 0-byte v1skip-* stash releases -r1 fallback deliverName outcome group for cleanup',
              status_r1_done == 0 and err_r1_done == ''
              and not sk_p2.exists() and not sk_d2_r1.exists() and not sk_d2_r1_done.exists() and not sk_stash2.exists(),
              f'{status_r1_done} {err_r1_done!r}')

        # 13r5: orphaned aged >24h v1skip-* stashes: 0-byte is cleaned, non-empty is never unlinked.
        old_ts = time.time() - 48 * 3600
        sk_orph_live = sf_dir / 'v1skip-orph1-spill-sk-gone.jsonl'
        sk_orph_live.write_text(
            seal('{"v1SkippedStash":true,"parent":"spill-sk-gone.jsonl","deliverName":"spill-sk-gone-d.jsonl"}\n{"row":1}\n'),
            encoding='utf-8',
        )
        os.utime(sk_orph_live, (old_ts, old_ts))
        sk_orph_empty = sf_dir / 'v1skip-orph2-spill-sk-gone2.jsonl'
        sk_orph_empty.write_bytes(b'')
        os.utime(sk_orph_empty, (old_ts, old_ts))
        status_orph, _out_orph, err_orph = call(clean.main, '--dir', str(sf_dir.parent), '--execute')
        check('13r5. aged orphaned 0-byte v1skip-* is removed while aged orphaned non-empty v1skip-* is kept',
              status_orph == 0 and err_orph == '' and sk_orph_live.exists() and not sk_orph_empty.exists(),
              f'{status_orph} {err_orph!r}')
        sk_orph_live.unlink()

        # 13r6: hardlinked v1skip-* stash fails closed and skips directory.
        sk_hl_src = sf_dir / 'v1skip-hl1-spill-sk-hl.jsonl'
        sk_hl_src.write_bytes(b'')
        sk_hl_alias = sf_dir.parent / 'hl-alias-v1skip'
        os.link(sk_hl_src, sk_hl_alias)
        try:
            status_hl, _out_hl, err_hl = call(clean.main, '--dir', str(sf_dir.parent), '--execute')
            check('13r6. hardlinked v1skip-* stash fails closed and skips directory',
                  status_hl == 1 and 'skipping' in err_hl and sk_hl_src.exists(),
                  f'{status_hl} {err_hl!r}')
        finally:
            sk_hl_alias.unlink(missing_ok=True)
            sk_hl_src.unlink(missing_ok=True)

        # 13r7: v1skip-* stash promotedName outside -r1..-r7 is protected while non-empty
        # (including basename normalization), invalid promotedName/promotedAt fail closed,
        # and 0-byte stash releases promotedName for cleanup.
        sk_p7 = sf_dir / 'spill-sk-p7.jsonl'
        sk_d7 = sf_dir / 'spill-sk-d7.jsonl'
        sk_prom7 = sf_dir / 'spill-sk-prom7-custom.jsonl'
        sk_prom7_done = sf_dir / 'outcome-done-a-spill-sk-prom7-custom.jsonl'
        sk_stash7 = sf_dir / 'v1skip-p7-spill-sk-p7.jsonl'
        sk_p7.write_bytes(b'')
        sk_d7.write_bytes(b'')
        sk_prom7.write_bytes(b'')
        sk_prom7_done.write_text(
            seal('{"size":10,"fates":"L","reasons":[],"refusals":[],"waits":false,"seq":1,"files":[],"written":[],"retired":true}\n'),
            encoding='utf-8',
        )
        sk_stash7.write_text(
            seal(
                '{"v1SkippedStash":true,"parent":"spill-sk-p7.jsonl","deliverName":"spill-sk-d7.jsonl",'
                '"promotedName":"sub/spill-sk-prom7-custom.jsonl","promotedAt":1700000000000}\n{"row":1}\n'
            ),
            encoding='utf-8',
        )
        status_p7_live, _out_p7_live, err_p7_live = call(clean.main, '--dir', str(sf_dir.parent), '--execute')
        check('13r7a. non-empty v1skip-* stash protects custom promotedName outcome group with basename normalization',
              status_p7_live == 0 and err_p7_live == ''
              and sk_p7.exists() and sk_prom7.exists() and sk_prom7_done.exists() and sk_stash7.exists(),
              f'{status_p7_live} {err_p7_live!r}')
        bad_prom_cases = [
            ('pattern', '"promotedName":"not-a-deadletter.txt"', 'invalid promotedName'),
            ('newline', '"promotedName":"spill-sk-prom7-custom.jsonl\\n"', 'invalid promotedName'),
            ('null', '"promotedName":null', 'invalid promotedName'),
            ('int', '"promotedName":123', 'invalid promotedName'),
            ('empty', '"promotedName":""', 'invalid promotedName'),
            ('same-parent', '"promotedName":"spill-sk-p7.jsonl"', 'invalid promotedName'),
            ('wrong-kind', '"promotedName":"retry-wrong-kind.jsonl"', 'invalid promotedName'),
            ('bad-partKind', '"partKind":"retry"', 'invalid partKind'),
            ('bad-promotedAt-str', '"promotedName":"spill-sk-prom7-custom.jsonl","promotedAt":"bad"', 'invalid promotedAt'),
            ('bad-promotedAt-bool', '"promotedName":"spill-sk-prom7-custom.jsonl","promotedAt":true', 'invalid promotedAt'),
            ('bad-promotedAt-huge400', '"promotedName":"spill-sk-prom7-custom.jsonl","promotedAt":1' + '0' * 400, 'invalid promotedAt'),
            ('bad-promotedAt-huge5000', '"promotedName":"spill-sk-prom7-custom.jsonl","promotedAt":1' + '0' * 5000, ('invalid stash header JSON', 'invalid promotedAt')),
            ('bad-stagedAt-nan', '"stagedAt":NaN', 'invalid stash header JSON'),
            ('bad-stagedAt-inf', '"stagedAt":Infinity', 'invalid stash header JSON'),
        ]
        bad_prom_ok = True
        bad_prom_detail = ''
        for label, extra_json, expected_msg in bad_prom_cases:
            sk_stash7.write_text(
                seal(
                    '{"v1SkippedStash":true,"parent":"spill-sk-p7.jsonl","deliverName":"spill-sk-d7.jsonl",'
                    + extra_json + '}\n{"row":1}\n'
                ),
                encoding='utf-8',
            )
            st_bad, _out_bad, err_bad = call(clean.main, '--dir', str(sf_dir.parent), '--execute')
            expected_msgs = (expected_msg,) if isinstance(expected_msg, str) else expected_msg
            if not (st_bad == 1 and any(m in err_bad for m in expected_msgs) and sk_prom7_done.exists()):
                bad_prom_ok = False
                bad_prom_detail = f'{label}: status={st_bad} err={err_bad!r}'
                break
        if bad_prom_ok and hasattr(sys, 'set_int_max_str_digits') and hasattr(sys, 'get_int_max_str_digits'):
            # On capped interpreters (e.g. stock CPython with the default 4300-digit cap),
            # also exercise the 5001-digit promotedAt case with the digit cap lifted so both
            # the JSON-parse error and OverflowError rejection paths stay pinned.
            prev_limit = sys.get_int_max_str_digits()
            try:
                sys.set_int_max_str_digits(0)
                sk_stash7.write_text(
                    seal(
                        '{"v1SkippedStash":true,"parent":"spill-sk-p7.jsonl","deliverName":"spill-sk-d7.jsonl",'
                        '"promotedName":"spill-sk-prom7-custom.jsonl","promotedAt":1' + '0' * 5000 + '}\n{"row":1}\n'
                    ),
                    encoding='utf-8',
                )
                st_unl, _out_unl, err_unl = call(clean.main, '--dir', str(sf_dir.parent), '--execute')
                if not (st_unl == 1 and 'invalid promotedAt' in err_unl and sk_prom7_done.exists()):
                    bad_prom_ok = False
                    bad_prom_detail = f'bad-promotedAt-huge5000-unbounded: status={st_unl} err={err_unl!r}'
            finally:
                sys.set_int_max_str_digits(prev_limit)
        if bad_prom_ok:
            for label, body_text, expected_msg in [
                (
                    'bad-parent-nl',
                    '{"v1SkippedStash":true,"parent":"spill-sk-p7.jsonl\\n","deliverName":"spill-sk-d7.jsonl"}\n{"row":1}\n',
                    'invalid parent',
                ),
                (
                    'missing-parent',
                    '{"v1SkippedStash":true,"deliverName":"spill-sk-d7.jsonl"}\n{"row":1}\n',
                    'invalid parent',
                ),
                (
                    'empty-payload',
                    '{"v1SkippedStash":true,"parent":"spill-sk-p7.jsonl","deliverName":"spill-sk-d7.jsonl"}\n',
                    'empty stash payload',
                ),
            ]:
                sk_stash7.write_text(seal(body_text), encoding='utf-8')
                st_badp, _out_badp, err_badp = call(clean.main, '--dir', str(sf_dir.parent), '--execute')
                if not (st_badp == 1 and expected_msg in err_badp and sk_prom7_done.exists()):
                    bad_prom_ok = False
                    bad_prom_detail = f'{label}: status={st_badp} err={err_badp!r}'
                    break
        check('13r7b. invalid promotedName and promotedAt shapes in v1skip-* stash fail closed and skip directory',
              bad_prom_ok,
              bad_prom_detail)
        sk_stash7.write_bytes(b'')
        status_p7_done, _out_p7_done, err_p7_done = call(clean.main, '--dir', str(sf_dir.parent), '--execute')
        check('13r7c. 0-byte v1skip-* stash releases custom promotedName outcome group for cleanup',
              status_p7_done == 0 and err_p7_done == ''
              and not sk_p7.exists() and not sk_d7.exists() and not sk_prom7.exists()
              and not sk_prom7_done.exists() and not sk_stash7.exists(),
              f'{status_p7_done} {err_p7_done!r}')


GROUPS = (run_bq_checks, setup_dry_run_checks, setup_refusal_checks, setup_plan_checks, reach_checks,
          writer_grants_checks, row_writer_role_checks, resources_checks, readers_checks, api_checks,
          dataset_access_checks, execute_stop_checks, execute_apply_checks, repo_checks, setup_sh_checks,
          cache_lookup_checks, clean_dead_letter_checks)


def main():
    for group in GROUPS:
        try:
            group()
        except Exception as error:  # a group that did not run to the end is a failure, never a pass
            traceback.print_exc()
            check(f'{group.__name__} ran to the end', False, f'{type(error).__name__}: {error}')
    print(f'{passed} passed, {failed} failed')
    return 0 if failed == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
