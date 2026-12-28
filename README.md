# BigQuery Agent Analytics Plugins

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Repo CI](https://github.com/GoogleCloudPlatform/BigQuery-Agent-Analytics-Plugins/actions/workflows/repo-ci.yml/badge.svg)](https://github.com/GoogleCloudPlatform/BigQuery-Agent-Analytics-Plugins/actions/workflows/repo-ci.yml)
[![Mod CI](https://github.com/GoogleCloudPlatform/BigQuery-Agent-Analytics-Plugins/actions/workflows/mod-ci.yml/badge.svg)](https://github.com/GoogleCloudPlatform/BigQuery-Agent-Analytics-Plugins/actions/workflows/mod-ci.yml)
[![Tracing CI](https://github.com/GoogleCloudPlatform/BigQuery-Agent-Analytics-Plugins/actions/workflows/tracing-ci.yml/badge.svg)](https://github.com/GoogleCloudPlatform/BigQuery-Agent-Analytics-Plugins/actions/workflows/tracing-ci.yml)
[![Antigravity CI](https://github.com/GoogleCloudPlatform/BigQuery-Agent-Analytics-Plugins/actions/workflows/antigravity-ci.yml/badge.svg)](https://github.com/GoogleCloudPlatform/BigQuery-Agent-Analytics-Plugins/actions/workflows/antigravity-ci.yml)

Plugins for Claude Code and Antigravity that stream coding-agent sessions to BigQuery in the
[BigQuery Agent Analytics](https://adk.dev/integrations/bigquery-agent-analytics/)
`agent_events` schema, so you can analyze coding-agent activity alongside your
ADK agents.

This repository hosts the Claude Code plugin marketplace (`bqaa-tracing`) for the Claude Code plugins, alongside the standalone Antigravity plugin:
their sources, their tests, and the built copies the marketplace serves.

## Plugins

| Plugin | What it is | Docs |
| --- | --- | --- |
| `bigquery-agent-analytics-mod` | Early access. An in-process [mod](https://code.claude.com/docs/en/plugins/mods/overview), written in TypeScript, for Claude Code CLI v2.1.296 or newer. It records sessions, turns, model requests and tool calls inside the CLI and writes them to BigQuery from the background, so no hook waits on BigQuery. | [`plugins/claude_code_mod`](plugins/claude_code_mod/): [README](plugins/claude_code_mod/README.md), [Quickstart](plugins/claude_code_mod/QUICKSTART.md) |
| `bigquery-agent-analytics-tracing` | Claude Code hook traces. Hook scripts (bash) call a vendored copy of the SDK's Python tracing package, which spools each event and writes it to BigQuery. | [`plugins/claude_code`](plugins/claude_code/): [README](plugins/claude_code/README.md) |
| `bigquery-agent-analytics-antigravity` | Antigravity plugin (IDE, CLI, and Hub). Zero-dependency Python 3.9+ native hooks paired with incremental `transcript_full.jsonl` tailing, per-project routing, linear-time secret redaction, and a `0700` spool + detached BigQuery REST drainer. | [`plugins/antigravity`](plugins/antigravity/): [README](plugins/antigravity/README.md), [Testing](plugins/antigravity/TESTING.md) |

For Claude Code, run only one tracer per table: `bigquery-agent-analytics-mod`
and `bigquery-agent-analytics-tracing` write the same Claude Code events, so
with both on, every Claude Code event is written twice.
`bigquery-agent-analytics-antigravity` traces Antigravity sessions separately
and writes the 17-column `agent_events` v2 schema (with `event_id`). Keep
Antigravity on a separate BigQuery table from `bigquery-agent-analytics-tracing`
(whose 16-column v1 schema lacks `event_id`—with `ignoreUnknownValues`, sharing
an un-migrated 16-column table silently drops `event_id`); it may share a
17-column `agent_events` v2 table with `bigquery-agent-analytics-mod` or ADK
after ensuring `event_id` exists (see
[`plugins/antigravity/sql/agent_events_ddl.sql`](plugins/antigravity/sql/agent_events_ddl.sql)).

## Install

Add the marketplace, then install a plugin from it. For the mod:

```bash
claude plugin marketplace add GoogleCloudPlatform/BigQuery-Agent-Analytics-Plugins
claude plugin install bigquery-agent-analytics-mod@bqaa-tracing \
  --config project=my-gcp-project --config dataset=agent_analytics
```

Inside an open `claude` session, run `/reload-plugins` (or start a new session)
after installing. The BigQuery dataset has to exist before the mod can write;
[`setup.sh`](plugins/claude_code_mod/setup.sh) creates it, and the
[Quickstart](plugins/claude_code_mod/QUICKSTART.md) walks through the whole
setup.

For the tracing plugin instead, run
`claude plugin install bigquery-agent-analytics-tracing@bqaa-tracing`, then
follow its [README](plugins/claude_code/README.md#installing-the-plugin) to set
the BigQuery destination and runtime dependencies.

Notes:

- **Served marketplace copy vs. `main` docs**: Marketplace installs (`bqaa-tracing`) serve the committed release snapshot in [`.claude-plugin/marketplace.json`](.claude-plugin/marketplace.json) and [`plugins/claude_code_dist/bigquery-agent-analytics-mod/README.md`](plugins/claude_code_dist/bigquery-agent-analytics-mod/README.md), whereas `plugins/claude_code_mod/` on `main` holds development HEAD and can be ahead of the marketplace between releases. In particular, `0.1.1` exposes `/bqaa-setup` and `clean_dead_letter.py --dir DIR`; `0.1.2+` adds `/bqaa-mod-setup` (keeping `/bqaa-setup` as an alias in `0.1.x`), `/bqaa-status check`, `/bqaa-backfill wait`, and positional `clean_dead_letter.py [DIR]`; and `0.1.3+` adds a decoupled token timeout on `/bqaa-status check` (clamped within the `8 s` command wait budget), `-p` exit table auto-create, `--quota-project` and automatic ADC quota-project `403` retry in `run_bq.py` and `setup_gcp_prereqs.py`, `dry-run/` inside `deadLetterDir`, and outcome-before-source `clean_dead_letter.py` deletion.
- **Verify commands before `claude -p`**: Passing an unknown slash command to `claude -p "/..."` does **not** fail fast—Claude Code treats it as a normal billed model prompt. Verify your installed version first with `claude plugin list`.
- Add the marketplace with the `<owner>/<repo>` form, not with a URL to
  `marketplace.json`: the catalog's plugin `source` paths are relative, so they
  resolve only in a Git checkout.
- To fetch only the catalog and the built plugin copies, add
  `--sparse .claude-plugin plugins/claude_code_dist` to the
  `claude plugin marketplace add` command.
- Organization-wide deployment of the mod is covered in
  [`docs/managed-settings.md`](plugins/claude_code_mod/docs/managed-settings.md).

### Antigravity plugin

`bigquery-agent-analytics-antigravity` is installed via `agy plugin install` from
a local checkout (not through the Claude Code `bqaa-tracing` marketplace):

```bash
agy plugin validate ./plugins/antigravity --strict --json
agy plugin install ./plugins/antigravity
agy plugin enable bigquery-agent-analytics-antigravity
python3 -B plugins/antigravity/scripts/bqaa_agy.py enable \
  --workspace . --gcp-project my-gcp-project --dataset agent_analytics
```

It stays off by default until enabled in global configuration
(`~/.gemini/config/bqaa.json` via `bqaa_agy.py enable`) or via
`BQAA_TRACE_ENABLED=true`. Workspace-local `.agents/bqaa.json` (`--local`) is
tighten-only (`agy_project`, `tags`, `privacy_mode: "metadata_only"`,
`dry_run: true`, or `enabled: false` opt-out) and cannot enable tracing by
itself. See [`plugins/antigravity/README.md`](plugins/antigravity/README.md) for
per-project routing, privacy modes, and IAM setup.

### Switching Google Cloud projects

- **`bigquery-agent-analytics-mod`**: Passing `--config project=...` (or setting
  `project` in `/config`) saves `"project"` in `~/.claude/settings.json`
  (`pluginConfigs`), which takes precedence over `BQAA_PROJECT_ID` and
  `gcloud config set project`. To switch to `NEW_PROJECT`, provision the new
  project with `/bqaa-mod-setup` (or run `setup.sh` from your installed mod
  cache or `./plugins/claude_code_mod/setup.sh` in a checkout), update
  `project` via `/config` or
  `claude plugin install bigquery-agent-analytics-mod@bqaa-tracing --config project=NEW_PROJECT --config dataset=agent_analytics`
  (or set `"project": ""` in `~/.claude/settings.json` to fall back to
  `BQAA_PROJECT_ID`), and run `/reload-plugins` (see
  [Changing the GCP project or dataset](plugins/claude_code_mod/README.md#changing-the-gcp-project-or-dataset)).
- **`bigquery-agent-analytics-tracing`**: Provision the dataset and
  `agent_events` table in the new project, update `BQAA_PROJECT_ID` in
  `~/.claude/settings.json` (`"env"`), `.claude/settings.local.json`, or your
  shell profile (`~/.zshrc` / `~/.bashrc`), start a new session, and verify with
  `/bqaa-setup` (see
  [Switching Google Cloud projects](plugins/claude_code/README.md#switching-google-cloud-projects)).

## Repository layout

```text
.claude-plugin/marketplace.json  the bqaa-tracing catalog (Claude Code plugins)
plugins/antigravity/             Antigravity plugin source, tests, SQL, CLI and docs
plugins/claude_code_mod/         mod source, tests, SQL, scripts and docs
plugins/claude_code/             tracing plugin source: manifest, hooks, command, docs
plugins/claude_code_dist/        built copies the catalog serves
  bigquery-agent-analytics-mod/       built from plugins/claude_code_mod
  bigquery-agent-analytics-tracing/   built from the SDK repository, per release
scripts/                         checks that span the whole repository
.github/                         workflows (Repo CI, Mod CI, Tracing CI, Antigravity CI,
                                 the mod release), issue and pull request templates
```

[`plugins/claude_code_dist/README.md`](plugins/claude_code_dist/README.md)
explains how each built copy is produced and kept in step with its source.

## Relationship to the BigQuery Agent Analytics SDK

The [BigQuery Agent Analytics SDK](https://github.com/GoogleCloudPlatform/BigQuery-Agent-Analytics-SDK)
is the consumption layer for the same `agent_events` tables: trace
reconstruction, evaluation and observability dashboards. These plugins are the
producing side for Claude Code.

The SDK repository also holds the Python package behind the tracing plugin
(`producers/`). The tracing plugin's built copy in `plugins/claude_code_dist/`
comes from that package's `tracing-vX.Y.Z` releases there. The mod is
developed and released here (`mod-vX.Y.Z`).

## Development and testing

The mod's offline checks are the ones Mod CI runs. They need a full clone with
tags (`git fetch --unshallow --tags` on a shallow one), Node 24 or newer,
Python 3.11 or newer for DuckDB SQL validation, and Python 3.10 or newer for
helper-script checks:

```bash
cd plugins/claude_code_mod
bash build_dist.sh --check
bash tests/build_dist.test.sh
bash tests/setup.test.sh
bash tests/version.test.sh
node tests/reload.test.mjs
npm ci --ignore-scripts --prefix tests
./tests/node_modules/.bin/tsc -p tsconfig.ci.json --noEmit
node --import ./tests/shim/register.mjs --test --test-concurrency=1 tests/*.test.ts tests/state-contract/state.contract.ts
python3 -m venv .venv && .venv/bin/pip install duckdb==2.0.0   # requires Python 3.11+
.venv/bin/python tests/views.test.py
.venv/bin/python tests/queries.test.py
python3 tests/scripts.test.py
```

Repository-wide checks need only Python 3.9 or newer, and ShellCheck for the
last command: repository hygiene (the marketplace catalog against each plugin
manifest, links and anchors in the Markdown, stale references, shell syntax,
working notes and license headers), the tests for the mod's `scripts/`, and
ShellCheck over every shell script. Run them from the repository root:

```bash
python3 scripts/check_repo_hygiene.py
python3 scripts/check_repo_hygiene.test.py
python3 plugins/claude_code_mod/tests/scripts.test.py
git ls-files -z '*.sh' | xargs -0 shellcheck -S warning
```

[Repo CI](.github/workflows/repo-ci.yml) runs them on every pull request and
every push to `main`. The tracing plugin's offline parity, hook and drainer
tests run on Python 3.10 through 3.15 in
[Tracing CI](.github/workflows/tracing-ci.yml):

```bash
python3 plugins/claude_code/tests/tracing_plugin.test.py
```

The Antigravity plugin's offline unit, redaction, scrubbed-hook parity,
loopback BigQuery, and CLI tests run on Python 3.9, 3.11, 3.13, and 3.15 in
[Antigravity CI](.github/workflows/antigravity-ci.yml):

```bash
python3 -B -m unittest discover -s plugins/antigravity/tests -p 'test_*.py' -v
```

See [`plugins/antigravity/TESTING.md`](plugins/antigravity/TESTING.md) for the
full Antigravity offline and live BigQuery verification guide.

The served copy in `plugins/claude_code_dist/bigquery-agent-analytics-mod` is
updated by [`plugins/claude_code_mod/sync_dist.sh`](plugins/claude_code_mod/sync_dist.sh)
on each tagged `mod-vX.Y.Z` release (see
[Where a change goes](CONTRIBUTING.md#where-a-change-goes)). The mod's
[README](plugins/claude_code_mod/README.md#testing) lists the remaining checks,
which need the host CLI or a Google Cloud project. The tracing plugin's Python
package lives in the SDK repository; offline parity and hook tests run here in
[Tracing CI](.github/workflows/tracing-ci.yml).

## Releases

- **Mod**: push a `mod-vX.Y.Z` tag whose version is the one in
  `plugins/claude_code_mod/.claude-plugin/plugin.json`. The
  [`release-mod.yml`](.github/workflows/release-mod.yml) workflow verifies it
  and hands the staged archive (`bigquery-agent-analytics-mod-X.Y.Z.tar.gz`)
  and `SHA256SUMS` off to OSS Exit Gate to create an asynchronous draft
  pre-release on GitHub. Run the
  [post-tag checks](#post-tag-checks-for-a-mod-release) before publishing the
  draft, and once published (for example `mod-v0.1.0`, published as Latest),
  sync the served copy from that archive with
  `plugins/claude_code_mod/sync_dist.sh` and tag the merge commit
  `mod-dist-vX.Y.Z`, the ref for organizations that register this repository as
  their marketplace.
- **Tracing plugin**: released from the SDK repository as `tracing-vX.Y.Z`; its
  built copy is committed here after each release.

### Post-tag checks for a mod release

[`scripts/check_mod_release_sync.test.py`](scripts/check_mod_release_sync.test.py)
runs the workflow's handoff step offline against a stand-in `gcloud`, but only
a real tag reaches OSS Exit Gate. After each `mod-vX.Y.Z` tag, and before
publishing the draft, confirm that:

1. The `Draft the release` job passed and its job summary names the staged
   version and the manifest URI. That means the release manifest was uploaded;
   the upload is create-only, so it fails rather than overwrite a manifest.
2. The draft pre-release that OSS Exit Gate then creates has exactly two
   uploaded assets, `bigquery-agent-analytics-mod-X.Y.Z.tar.gz` and
   `SHA256SUMS` (the source archives GitHub lists itself do not count).
3. The staged `EXIT_GATE_CHANGELOG` text is the draft's release notes, and
   `EXIT_GATE_CHANGELOG` is not attached as a third asset.

If a check fails, leave the release as a draft and open an issue.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for the
Contributor License Agreement and the review process, and
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) for how we work together. To report a
security issue, see [SECURITY.md](SECURITY.md).

## License

Apache License 2.0; see [LICENSE](LICENSE).

## Terms of Service

These plugins write data to Google BigQuery. Use of Google Cloud services,
including BigQuery, is subject to the
[Google Cloud Terms of Service](https://cloud.google.com/terms). See also the
[Google Privacy Policy](https://policies.google.com/privacy).

## Disclaimer

This is not an officially supported Google product. This project is not
eligible for the [Google Open Source Software Vulnerability Rewards
Program](https://bughunters.google.com/open-source-security).
