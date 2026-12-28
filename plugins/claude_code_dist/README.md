# Claude Code plugin distribution

This directory holds the **built** plugin artifacts that the Claude Code
marketplace catalog at [`/.claude-plugin/marketplace.json`](../../.claude-plugin/marketplace.json)
serves to users.

The catalog uses a **relative** plugin `source` pointing into this
directory. That means users must add the marketplace via the Git
source form (`/plugin marketplace add <owner>/<repo>`), **not** by
passing a direct URL to `marketplace.json` — Claude Code can only
resolve `./plugins/claude_code_dist/...` when the surrounding repo
checkout is available locally.

## Why this exists

The source of truth for the plugin lives at
[`plugins/claude_code/`](../claude_code/). That directory uses
`0.0.0+local` as a manifest placeholder and gitignores `vendor/` so the
canonical package source under `producers/src/` (in the
[SDK repository](https://github.com/GoogleCloudPlatform/BigQuery-Agent-Analytics-SDK))
and the plugin tree cannot drift.

The marketplace can't install from that form. It needs:

- A `plugin.json` stamped with a real version (not the placeholder).
- A populated `vendor/` directory.
- A `vendor/<pkg>-<version>.dist-info/METADATA` so
  `importlib.metadata.version()` resolves at runtime.

Those are exactly what
[`producers/scripts/build_claude_plugin.py`](https://github.com/GoogleCloudPlatform/BigQuery-Agent-Analytics-SDK/blob/main/producers/scripts/build_claude_plugin.py)
in the SDK repository produces, and what the SDK repository's
`tracing-vX.Y.Z` release tag attaches to its GitHub release as
`bigquery-agent-analytics-tracing-claude-code-X.Y.Z.tar.gz`.

This directory is **the expanded tarball, committed**, so the marketplace
catalog's relative-path `source` can serve it.

## Release routine for this directory

After each `tracing-vX.Y.Z` cut:

```bash
VERSION=X.Y.Z
WORK=$(mktemp -d)
curl -sSL \
  "https://github.com/GoogleCloudPlatform/BigQuery-Agent-Analytics-SDK/releases/download/tracing-v${VERSION}/bigquery-agent-analytics-tracing-claude-code-${VERSION}.tar.gz" \
  -o "$WORK/plugin.tar.gz"
tar -xzf "$WORK/plugin.tar.gz" -C "$WORK"

rm -rf plugins/claude_code_dist/bigquery-agent-analytics-tracing
cp -R "$WORK/bigquery-agent-analytics-tracing-claude-code-${VERSION}" \
      plugins/claude_code_dist/bigquery-agent-analytics-tracing
```

Then bump `.claude-plugin/marketplace.json`'s `version` field and PR.

Manual for v0.1.0; automate in a follow-up PR (cross-repo workflow
trigger on `tracing-v*` tags from the SDK repository's
`release-tracing.yml`).

## Do not edit the contents directly

`plugins/claude_code_dist/bigquery-agent-analytics-tracing/` is a verbatim
copy of the released tarball, apart from:

- The Apache license header that the eleven per-event hook wrappers
  (`hooks/<event>.sh`) carry here and in
  [`plugins/claude_code/hooks/`](../claude_code/hooks/); keep it when you sync
  a release.
- The launcher hardening from SDK pull request
  [#557](https://github.com/GoogleCloudPlatform/BigQuery-Agent-Analytics-SDK/pull/557),
  which keeps the working directory off `sys.path`, the `BQAA_TRACE_ENABLED`
  case-glob shell guard in `hooks/common.sh` (only the word `true` in any
  letter case enables tracing; an unset variable defaults to on; every other
  set value, including an empty string, disables it), and the `0.1.1`
  fixes in `hooks/common.sh`, `scripts/run_setup_check.sh`,
  `commands/bqaa-setup.md`, `README.md`, and the vendored `_utils.py`,
  `config.py`, `logger.py`, `setup_check.py`, `claude_code.py`, and
  `drain.py`. Run
  `bash plugins/claude_code/build_dist.sh plugins/claude_code_dist/bigquery-agent-analytics-tracing`
  to rebuild the served copy from [`plugins/claude_code/`](../claude_code/)
  (and `bash plugins/claude_code/build_dist.sh --check` to verify it stays in
  sync).

Other edits there get overwritten on the next release sync. Send patches to:

- [`producers/src/bigquery_agent_analytics_tracing/`](https://github.com/GoogleCloudPlatform/BigQuery-Agent-Analytics-SDK/tree/main/producers/src/bigquery_agent_analytics_tracing/) in the SDK repository — for the vendored Python.
- [`plugins/claude_code/`](../claude_code/) — for the plugin manifest, hooks, slash commands, scripts, and docs.

## The coding-agent mod

`bigquery-agent-analytics-mod/` is what
[`plugins/claude_code_mod/build_dist.sh`](../claude_code_mod/build_dist.sh)
builds from [`plugins/claude_code_mod/`](../claude_code_mod/): the mod's
released files, without its tests. Mod CI (`build_dist.sh --check`)
verifies that:

- the catalog entry's version is this copy's;
- the source's version is not lower than this copy's;
- this copy is exactly what the source built at this copy's release tag,
  `mod-v<version>`, whatever the source holds now: the same files, contents
  and executable bits. Only before the first `mod-v` tag is it checked
  against what the source builds now, at the same version; once a release
  is tagged, a copy whose own tag is missing fails, and so does a shallow
  checkout.

So while the source moves ahead between releases, the copy users install
is still checked against its own release.

Publish a `mod-vX.Y.Z` draft only after the
[post-tag checks](../../README.md#post-tag-checks-for-a-mod-release) in the
root README pass.

After each `mod-vX.Y.Z` release is published, sync this copy from its
archive, then bump the mod's `version` in `.claude-plugin/marketplace.json`
and PR:

```bash
bash plugins/claude_code_mod/sync_dist.sh X.Y.Z
```

The script replaces this copy only after the download, the `SHA256SUMS`
check, the extraction and a check of the version inside all succeed; any
failure leaves the copy as it was
(`plugins/claude_code_mod/tests/build_dist.test.sh` checks both).

Once that PR merges, tag its merge commit and push the tag:

```bash
git tag -a mod-dist-vX.Y.Z -m "mod X.Y.Z, served copy" <merge commit>
git push origin mod-dist-vX.Y.Z
```

Organizations that register this repository as their marketplace pin `ref`
to it (the mod's MIGRATION.md): the `mod-vX.Y.Z` release tag still holds the
previous copy. [`.github/workflows/mod-release-sync.yml`](../../.github/workflows/mod-release-sync.yml)
runs on `mod-dist-v*` tags (as well as release events and a daily schedule), and
both `build_dist.sh --check` and
[`scripts/check_mod_release_sync.py`](../../scripts/check_mod_release_sync.py)
enforce tag integrity:

- `build_dist.sh --check` fails unconditionally on shallow checkouts, fails a
  `mod-dist-v*` tag whose copy or catalog entry is at another version, and
  (once any `mod-v*` tag exists) fails if any prior served version in
  first-parent history is missing its `mod-dist-v*` tag.
- `scripts/check_mod_release_sync.py` (run in Mod CI, Release Mod, and
  [`.github/workflows/mod-release-sync.yml`](../../.github/workflows/mod-release-sync.yml))
  additionally checks that the committed copy and catalog entry match the
  latest published `mod-vX.Y.Z` GitHub release (ignoring drafts, counting
  prereleases) and that `mod-dist-v<version>` exists on `main`.

For the first release, the copy is already at 0.1.0 at `mod-v0.1.0`: tag that
commit `mod-dist-v0.1.0` too. As with the tracing plugin, send patches to
[`plugins/claude_code_mod/`](../claude_code_mod/), not to this copy.
