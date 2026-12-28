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

"""Unit and local-HTTP tests for scripts/check_mod_release_sync.py.

Uses only the Python standard library so it runs hermetically without pip
installs or network access outside loopback. The release-workflow tests also
run the workflow's handoff step in bash against a stand-in gcloud. They need
jq, which the CI runner image carries; outside CI they are skipped without it.
"""

from __future__ import annotations

import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SCRIPT_PATH = _REPO_ROOT / "scripts" / "check_mod_release_sync.py"
_MOD_DIST_MANIFEST = (
    "plugins/claude_code_dist/bigquery-agent-analytics-mod/.claude-plugin/plugin.json"
)
_CATALOG_PATH = ".claude-plugin/marketplace.json"


def _isolated_git_env(home_dir: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["HOME"] = str(home_dir)
    env["XDG_CONFIG_HOME"] = str(home_dir / ".config")
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _git(repo: Path, env: dict[str, str], *args: str) -> str:
    hooks_dir = repo.parent / "empty-hooks"
    hooks_dir.mkdir(exist_ok=True)
    res = subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            f"core.hooksPath={hooks_dir}",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgSign=false",
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            *args,
        ],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    return res.stdout.strip()


def _write_dist_and_catalog(
    repo: Path,
    dist_version: str,
    catalog_version: str | None = None,
) -> None:
    if catalog_version is None:
        catalog_version = dist_version
    manifest_file = repo / _MOD_DIST_MANIFEST
    manifest_file.parent.mkdir(parents=True, exist_ok=True)
    manifest_file.write_text(
        json.dumps(
            {
                "name": "bigquery-agent-analytics-mod",
                "version": dist_version,
                "license": "Apache-2.0",
                "homepage": "https://example.com/mod",
                "repository": "https://example.com/repo",
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    catalog_file = repo / _CATALOG_PATH
    catalog_file.parent.mkdir(parents=True, exist_ok=True)
    catalog_file.write_text(
        json.dumps(
            {
                "name": "bqaa-tracing",
                "plugins": [
                    {
                        "name": "bigquery-agent-analytics-mod",
                        "version": catalog_version,
                        "source": "./plugins/claude_code_dist/bigquery-agent-analytics-mod",
                        "license": "Apache-2.0",
                        "homepage": "https://example.com/mod",
                        "repository": "https://example.com/repo",
                    }
                ],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )


def _commit_versions(
    repo: Path,
    env: dict[str, str],
    dist_version: str,
    catalog_version: str | None = None,
    message: str | None = None,
) -> str:
    _write_dist_and_catalog(repo, dist_version, catalog_version)
    _git(repo, env, "add", "-A")
    _git(repo, env, "commit", "--no-verify", "-qm", message or f"sync {dist_version}")
    return _git(repo, env, "rev-parse", "HEAD")


class _StubServer:
    """Thread-backed local HTTP server returning scripted responses."""

    def __init__(self, handler_fn):
        outer = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                outer._requests.append(
                    {
                        "path": self.path,
                        "headers": {k.lower(): v for k, v in self.headers.items()},
                    }
                )
                status, headers, body = handler_fn(self.path, self.headers)
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.end_headers()
                if isinstance(body, str):
                    body = body.encode("utf-8")
                self.wfile.write(body)

            def log_message(self, format, *args):
                pass

        self._requests: list[dict] = []
        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def base_url(self) -> str:
        host, port = self._server.server_address
        return f"http://{host}:{port}"

    @property
    def requests(self) -> list[dict]:
        return self._requests

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)


class TestCheckModReleaseSync(unittest.TestCase):
    """Tests for scripts/check_mod_release_sync.py."""

    def _make_repo(self, versions: list[str] = ("0.1.0", "0.1.1")) -> tuple[Path, Path, dict[str, str], dict[str, str]]:
        work = Path(tempfile.mkdtemp(prefix="mod_sync_test_"))
        self.addCleanup(shutil.rmtree, work, True)
        home = work / "home"
        (home / ".config").mkdir(parents=True)
        env = _isolated_git_env(home)
        repo = work / "repo"
        repo.mkdir()
        _git(repo, env, "-c", "init.defaultBranch=main", "init", "-q")
        commits: dict[str, str] = {}
        for ver in versions:
            commits[ver] = _commit_versions(repo, env, ver)
        return work, repo, env, commits

    def _run_checker(
        self,
        repo: Path,
        env: dict[str, str],
        args: list[str] | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> tuple[int, str]:
        run_env = env.copy()
        # Ensure caller CI/BQAA_OFFLINE don't leak into tests unexpectedly.
        run_env.pop("CI", None)
        run_env.pop("BQAA_OFFLINE", None)
        run_env.pop("BQAA_MOD_RELEASES_API_URL", None)
        run_env.pop("BQAA_MOD_GITHUB_REPO", None)
        run_env.pop("GITHUB_REPOSITORY", None)
        run_env.pop("BQAA_MOD_NOW_EPOCH", None)
        run_env.pop("GH_TOKEN", None)
        run_env.pop("GITHUB_TOKEN", None)
        run_env["BQAA_MOD_HTTP_RETRY_DELAY_SECONDS"] = "0"
        if extra_env:
            run_env.update(extra_env)
        cmd = [sys.executable, "-B", str(_SCRIPT_PATH), *(args or []), str(repo)]
        res = subprocess.run(cmd, capture_output=True, text=True, env=run_env)
        return res.returncode, res.stdout + res.stderr

    def _start_server(self, handler_fn) -> _StubServer:
        srv = _StubServer(handler_fn)
        self.addCleanup(srv.close)
        return srv

    def test_synced_repo_passes(self):
        _, repo, env, commits = self._make_repo(["0.1.0", "0.1.1"])
        _git(repo, env, "tag", "mod-dist-v0.1.0", commits["0.1.0"])
        _git(repo, env, "tag", "mod-dist-v0.1.1", commits["0.1.1"])
        srv = self._start_server(
            lambda path, hdrs: (
                200,
                {"Content-Type": "application/json"},
                json.dumps(
                    [
                        {"tag_name": "mod-v0.1.0", "draft": False, "prerelease": True},
                        {"tag_name": "mod-v0.1.1", "draft": False, "prerelease": True},
                    ]
                ),
            )
        )
        rc, out = self._run_checker(
            repo,
            env,
            extra_env={"BQAA_MOD_RELEASES_API_URL": f"{srv.base_url}/releases"},
        )
        self.assertEqual(rc, 0, out)

    def test_paginated_api_over_30_releases(self):
        _, repo, env, commits = self._make_repo(["0.1.0", "0.1.35"])
        _git(repo, env, "tag", "mod-dist-v0.1.0", commits["0.1.0"])
        _git(repo, env, "tag", "mod-dist-v0.1.35", commits["0.1.35"])

        page1 = [
            {"tag_name": f"tracing-v0.1.{i}", "draft": False, "prerelease": False}
            for i in range(32)
        ]
        page2 = [
            {"tag_name": "mod-v0.1.0", "draft": False, "prerelease": True},
            {"tag_name": "mod-v0.1.35", "draft": False, "prerelease": False},
        ]

        srv_holder: list[_StubServer] = []

        def handler(path, _hdrs):
            base = srv_holder[0].base_url
            if path.startswith("/releases?page=2"):
                return 200, {"Content-Type": "application/json"}, json.dumps(page2)
            return (
                200,
                {
                    "Content-Type": "application/json",
                    "Link": f'<{base}/releases?page=2>; rel="next"',
                },
                json.dumps(page1),
            )

        srv = self._start_server(handler)
        srv_holder.append(srv)

        rc, out = self._run_checker(
            repo,
            env,
            extra_env={"BQAA_MOD_RELEASES_API_URL": f"{srv.base_url}/releases?page=1"},
        )
        self.assertEqual(rc, 0, out)
        self.assertEqual(len(srv.requests), 2)

        # Also prove page 2 stale release fails (not truncated at page 1).
        page2.append({"tag_name": "mod-v0.1.36", "draft": False, "prerelease": False})
        rc2, out2 = self._run_checker(
            repo,
            env,
            extra_env={"BQAA_MOD_RELEASES_API_URL": f"{srv.base_url}/releases?page=1"},
        )
        self.assertNotEqual(rc2, 0, out2)
        self.assertIn("0.1.36", out2)

    def test_draft_ignored_and_prerelease_counted(self):
        _, repo, env, commits = self._make_repo(["0.1.0", "0.1.1"])
        _git(repo, env, "tag", "mod-dist-v0.1.0", commits["0.1.0"])
        _git(repo, env, "tag", "mod-dist-v0.1.1", commits["0.1.1"])
        payload = [
            {"tag_name": "mod-v0.1.0", "draft": False, "prerelease": False},
            {"tag_name": "mod-v0.1.1", "draft": False, "prerelease": True},
            {"tag_name": "mod-v0.1.2", "draft": True, "prerelease": True},
        ]
        srv = self._start_server(
            lambda _p, _h: (200, {"Content-Type": "application/json"}, json.dumps(payload))
        )
        rc, out = self._run_checker(
            repo,
            env,
            extra_env={"BQAA_MOD_RELEASES_API_URL": f"{srv.base_url}/releases"},
        )
        self.assertEqual(rc, 0, out)

        # Flipping 0.1.2 from draft to published prerelease must now fail stale dist.
        payload[2]["draft"] = False
        rc2, out2 = self._run_checker(
            repo,
            env,
            extra_env={"BQAA_MOD_RELEASES_API_URL": f"{srv.base_url}/releases"},
        )
        self.assertNotEqual(rc2, 0, out2)
        self.assertIn("sync_dist.sh 0.1.2", out2)

    def test_stale_dist_fails_with_sync_hint(self):
        _, repo, env, commits = self._make_repo(["0.1.0", "0.1.2"])
        _git(repo, env, "tag", "mod-dist-v0.1.0", commits["0.1.0"])
        _git(repo, env, "tag", "mod-dist-v0.1.2", commits["0.1.2"])
        srv = self._start_server(
            lambda _p, _h: (
                200,
                {"Content-Type": "application/json"},
                json.dumps([{"tag_name": "mod-v0.1.3", "draft": False, "prerelease": True}]),
            )
        )
        rc, out = self._run_checker(
            repo,
            env,
            extra_env={"BQAA_MOD_RELEASES_API_URL": f"{srv.base_url}/releases"},
        )
        self.assertNotEqual(rc, 0, out)
        self.assertIn("sync_dist.sh 0.1.3", out)

    def test_ahead_of_published_dist_fails(self):
        _, repo, env, commits = self._make_repo(["0.1.0", "0.1.3"])
        _git(repo, env, "tag", "mod-dist-v0.1.0", commits["0.1.0"])
        _git(repo, env, "tag", "mod-dist-v0.1.3", commits["0.1.3"])
        srv = self._start_server(
            lambda _p, _h: (
                200,
                {"Content-Type": "application/json"},
                json.dumps([{"tag_name": "mod-v0.1.2", "draft": False, "prerelease": False}]),
            )
        )
        rc, out = self._run_checker(
            repo,
            env,
            extra_env={"BQAA_MOD_RELEASES_API_URL": f"{srv.base_url}/releases"},
        )
        self.assertNotEqual(rc, 0, out)
        self.assertIn("0.1.3", out)
        self.assertIn("0.1.2", out)

    def test_catalog_mismatch_fails(self):
        _, repo, env, commits = self._make_repo(["0.1.0"])
        _git(repo, env, "tag", "mod-dist-v0.1.0", commits["0.1.0"])
        _commit_versions(repo, env, "0.1.1", catalog_version="0.1.0", message="mismatch")
        srv = self._start_server(
            lambda _p, _h: (
                200,
                {"Content-Type": "application/json"},
                json.dumps([{"tag_name": "mod-v0.1.1", "draft": False, "prerelease": False}]),
            )
        )
        rc, out = self._run_checker(
            repo,
            env,
            extra_env={"BQAA_MOD_RELEASES_API_URL": f"{srv.base_url}/releases"},
        )
        self.assertNotEqual(rc, 0, out)
        self.assertIn("catalog", out.lower())

    def test_missing_prior_mod_dist_tag_fails_with_sha_and_hint(self):
        _, repo, env, commits = self._make_repo(["0.1.0", "0.1.1", "0.1.2"])
        _git(repo, env, "tag", "mod-dist-v0.1.0", commits["0.1.0"])
        # Deliberately omit mod-dist-v0.1.1!
        _git(repo, env, "tag", "mod-dist-v0.1.2", commits["0.1.2"])
        srv = self._start_server(
            lambda _p, _h: (
                200,
                {"Content-Type": "application/json"},
                json.dumps([{"tag_name": "mod-v0.1.2", "draft": False, "prerelease": False}]),
            )
        )
        rc, out = self._run_checker(
            repo,
            env,
            extra_env={"BQAA_MOD_RELEASES_API_URL": f"{srv.base_url}/releases"},
        )
        self.assertNotEqual(rc, 0, out)
        self.assertIn("mod-dist-v0.1.1", out)
        self.assertIn(commits["0.1.1"], out)
        self.assertIn("git tag -a", out)

    def test_wrong_target_mod_dist_tag_fails(self):
        _, repo, env, commits = self._make_repo(["0.1.0", "0.1.1"])
        # Point mod-dist-v0.1.0 at the 0.1.1 commit!
        _git(repo, env, "tag", "mod-dist-v0.1.0", commits["0.1.1"])
        _git(repo, env, "tag", "mod-dist-v0.1.1", commits["0.1.1"])
        srv = self._start_server(
            lambda _p, _h: (
                200,
                {"Content-Type": "application/json"},
                json.dumps([{"tag_name": "mod-v0.1.1", "draft": False, "prerelease": False}]),
            )
        )
        rc, out = self._run_checker(
            repo,
            env,
            extra_env={"BQAA_MOD_RELEASES_API_URL": f"{srv.base_url}/releases"},
        )
        self.assertNotEqual(rc, 0, out)
        self.assertIn("mod-dist-v0.1.0", out)

    def test_non_ancestor_mod_dist_tag_fails(self):
        _, repo, env, commits = self._make_repo(["0.1.0", "0.1.1"])
        # Create an orphan commit holding 0.1.0 dist+catalog not on HEAD's ancestry.
        _git(repo, env, "checkout", "--orphan", "other-branch")
        orphan_sha = _commit_versions(repo, env, "0.1.0", message="orphan 0.1.0")
        _git(repo, env, "checkout", "main")
        _git(repo, env, "tag", "mod-dist-v0.1.0", orphan_sha)
        _git(repo, env, "tag", "mod-dist-v0.1.1", commits["0.1.1"])
        srv = self._start_server(
            lambda _p, _h: (
                200,
                {"Content-Type": "application/json"},
                json.dumps([{"tag_name": "mod-v0.1.1", "draft": False, "prerelease": False}]),
            )
        )
        rc, out = self._run_checker(
            repo,
            env,
            extra_env={"BQAA_MOD_RELEASES_API_URL": f"{srv.base_url}/releases"},
        )
        self.assertNotEqual(rc, 0, out)
        self.assertIn("ancestor", out.lower())

    def test_non_semver_mod_dist_git_tag_fails_closed(self):
        _, repo, env, commits = self._make_repo(["0.1.0"])
        _git(repo, env, "tag", "mod-dist-v0.1.0", commits["0.1.0"])
        _git(repo, env, "tag", "mod-dist-v0.1.0-rc1", commits["0.1.0"])
        srv = self._start_server(
            lambda _p, _h: (
                200,
                {"Content-Type": "application/json"},
                json.dumps([{"tag_name": "mod-v0.1.0", "draft": False, "prerelease": False}]),
            )
        )
        rc, out = self._run_checker(
            repo,
            env,
            extra_env={"BQAA_MOD_RELEASES_API_URL": f"{srv.base_url}/releases"},
        )
        self.assertNotEqual(rc, 0, out)
        self.assertIn("mod-dist-v0.1.0-rc1", out)

    def test_non_semver_published_mod_release_fails_closed(self):
        _, repo, env, commits = self._make_repo(["0.1.0"])
        _git(repo, env, "tag", "mod-dist-v0.1.0", commits["0.1.0"])
        srv = self._start_server(
            lambda _p, _h: (
                200,
                {"Content-Type": "application/json"},
                json.dumps(
                    [
                        {"tag_name": "mod-v0.1.0", "draft": False, "prerelease": False},
                        {"tag_name": "mod-v0.1.1-rc1", "draft": False, "prerelease": True},
                    ]
                ),
            )
        )
        rc, out = self._run_checker(
            repo,
            env,
            extra_env={"BQAA_MOD_RELEASES_API_URL": f"{srv.base_url}/releases"},
        )
        self.assertNotEqual(rc, 0, out)
        self.assertIn("mod-v0.1.1-rc1", out)

    def test_missing_current_mod_dist_tag_with_and_without_base_ref(self):
        _, repo, env, commits = self._make_repo(["0.1.0", "0.1.1"])
        _git(repo, env, "tag", "mod-dist-v0.1.0", commits["0.1.0"])
        # Multi-commit sync PR: base is 0.1.1 (with mod-dist-v0.1.1), PR adds two commits.
        _git(repo, env, "tag", "mod-dist-v0.1.1", commits["0.1.1"])
        _git(repo, env, "checkout", "-b", "sync-0.1.2")
        _commit_versions(repo, env, "0.1.2", message="sync dist 0.1.2")
        (repo / "README.md").write_text("# Docs update\n", encoding="utf-8")
        _git(repo, env, "add", "-A")
        _git(repo, env, "commit", "--no-verify", "-qm", "docs follow-up in sync PR")

        srv = self._start_server(
            lambda _p, _h: (
                200,
                {"Content-Type": "application/json"},
                json.dumps([{"tag_name": "mod-v0.1.2", "draft": False, "prerelease": True}]),
            )
        )
        api_env = {"BQAA_MOD_RELEASES_API_URL": f"{srv.base_url}/releases"}

        # Strict mode (no --base-ref) must fail on missing mod-dist-v0.1.2.
        rc_strict, out_strict = self._run_checker(repo, env, extra_env=api_env)
        self.assertNotEqual(rc_strict, 0, out_strict)
        self.assertIn("mod-dist-v0.1.2", out_strict)

        # With --base-ref pointing to base (dist=0.1.1 < 0.1.2), multi-commit PR passes.
        rc_pr, out_pr = self._run_checker(
            repo, env, args=["--base-ref", commits["0.1.1"]], extra_env=api_env
        )
        self.assertEqual(rc_pr, 0, out_pr)

        # With --base-ref having equal dist (0.1.2 == 0.1.2), must fail!
        rc_eq, out_eq = self._run_checker(
            repo, env, args=["--base-ref", "HEAD~1"], extra_env=api_env
        )
        self.assertNotEqual(rc_eq, 0, out_eq)

    def test_rejects_leading_dash_or_unknown_base_ref(self):
        _, repo, env, commits = self._make_repo(["0.1.0"])
        _git(repo, env, "tag", "mod-dist-v0.1.0", commits["0.1.0"])
        srv = self._start_server(
            lambda _p, _h: (
                200,
                {"Content-Type": "application/json"},
                json.dumps([{"tag_name": "mod-v0.1.0", "draft": False, "prerelease": False}]),
            )
        )
        api_env = {"BQAA_MOD_RELEASES_API_URL": f"{srv.base_url}/releases"}

        rc_dash, out_dash = self._run_checker(
            repo, env, args=["--base-ref=-n"], extra_env=api_env
        )
        self.assertNotEqual(rc_dash, 0, out_dash)
        self.assertIn("base-ref", out_dash.lower())

        rc_unk, out_unk = self._run_checker(
            repo, env, args=["--base-ref", "refs/heads/nonexistent"], extra_env=api_env
        )
        self.assertNotEqual(rc_unk, 0, out_unk)
        self.assertIn("base-ref", out_unk.lower())

    def test_offline_ci_vs_local(self):
        _, repo, env, commits = self._make_repo(["0.1.0", "0.1.1"])
        _git(repo, env, "tag", "mod-dist-v0.1.0", commits["0.1.0"])
        _git(repo, env, "tag", "mod-dist-v0.1.1", commits["0.1.1"])

        # CI=true + BQAA_OFFLINE=1 must fail.
        rc_ci, out_ci = self._run_checker(
            repo, env, extra_env={"CI": "true", "BQAA_OFFLINE": "1"}
        )
        self.assertNotEqual(rc_ci, 0, out_ci)

        # CI=true + --offline must fail.
        rc_ci2, out_ci2 = self._run_checker(
            repo, env, args=["--offline"], extra_env={"CI": "true"}
        )
        self.assertNotEqual(rc_ci2, 0, out_ci2)

        # Local (CI!=true) + BQAA_OFFLINE=1 skips network and passes when offline checks pass.
        rc_local, out_local = self._run_checker(
            repo, env, extra_env={"BQAA_OFFLINE": "1"}
        )
        self.assertEqual(rc_local, 0, out_local)

        # Local --offline still catches missing prior mod-dist-v*!
        _git(repo, env, "tag", "-d", "mod-dist-v0.1.0")
        rc_local_bad, out_local_bad = self._run_checker(
            repo, env, args=["--offline"]
        )
        self.assertNotEqual(rc_local_bad, 0, out_local_bad)
        self.assertIn("mod-dist-v0.1.0", out_local_bad)

    def test_shallow_repo_fails(self):
        work, repo, env, commits = self._make_repo(["0.1.0", "0.1.1"])
        _git(repo, env, "tag", "mod-dist-v0.1.0", commits["0.1.0"])
        _git(repo, env, "tag", "mod-dist-v0.1.1", commits["0.1.1"])
        shallow = work / "shallow"
        subprocess.run(
            ["git", "clone", "-q", "--depth", "1", f"file://{repo}", str(shallow)],
            check=True,
            env=env,
        )
        srv = self._start_server(
            lambda _p, _h: (
                200,
                {"Content-Type": "application/json"},
                json.dumps([{"tag_name": "mod-v0.1.1", "draft": False, "prerelease": False}]),
            )
        )
        rc, out = self._run_checker(
            shallow,
            env,
            extra_env={"BQAA_MOD_RELEASES_API_URL": f"{srv.base_url}/releases"},
        )
        self.assertNotEqual(rc, 0, out)
        self.assertIn("shallow", out.lower())

    def test_http_and_payload_failures_fail_closed(self):
        _, repo, env, commits = self._make_repo(["0.1.0"])
        _git(repo, env, "tag", "mod-dist-v0.1.0", commits["0.1.0"])

        # 1. HTTP 500
        srv500 = self._start_server(lambda _p, _h: (500, {}, "internal error"))
        rc, _ = self._run_checker(
            repo, env, extra_env={"BQAA_MOD_RELEASES_API_URL": f"{srv500.base_url}/releases"}
        )
        self.assertNotEqual(rc, 0)

        # 2. Non-JSON
        srv_bad_json = self._start_server(
            lambda _p, _h: (200, {"Content-Type": "application/json"}, "{not json")
        )
        rc, _ = self._run_checker(
            repo, env, extra_env={"BQAA_MOD_RELEASES_API_URL": f"{srv_bad_json.base_url}/releases"}
        )
        self.assertNotEqual(rc, 0)

        # 3. Non-list JSON
        srv_obj = self._start_server(
            lambda _p, _h: (200, {"Content-Type": "application/json"}, '{"error": "bad"}')
        )
        rc, _ = self._run_checker(
            repo, env, extra_env={"BQAA_MOD_RELEASES_API_URL": f"{srv_obj.base_url}/releases"}
        )
        self.assertNotEqual(rc, 0)

        # 4. Missing bool `draft`
        srv_no_draft = self._start_server(
            lambda _p, _h: (
                200,
                {"Content-Type": "application/json"},
                json.dumps([{"tag_name": "mod-v0.1.0", "draft": "false"}]),
            )
        )
        rc, _ = self._run_checker(
            repo, env, extra_env={"BQAA_MOD_RELEASES_API_URL": f"{srv_no_draft.base_url}/releases"}
        )
        self.assertNotEqual(rc, 0)

        # 5. Cross-origin Link: rel="next" fails closed
        srv_xorigin_link = self._start_server(
            lambda _p, _h: (
                200,
                {
                    "Content-Type": "application/json",
                    "Link": '<https://evil.example.com/releases?page=2>; rel="next"',
                },
                json.dumps([{"tag_name": "mod-v0.1.0", "draft": False}]),
            )
        )
        rc, out = self._run_checker(
            repo,
            env,
            extra_env={"BQAA_MOD_RELEASES_API_URL": f"{srv_xorigin_link.base_url}/releases"},
        )
        self.assertNotEqual(rc, 0, out)

        # 6. >MAX_PAGES (51 pages) fails closed
        srv_holder: list[_StubServer] = []

        def many_pages(path, _h):
            base = srv_holder[0].base_url
            page = int(path.split("page=")[-1]) if "page=" in path else 1
            return (
                200,
                {
                    "Content-Type": "application/json",
                    "Link": f'<{base}/releases?page={page + 1}>; rel="next"',
                },
                json.dumps([{"tag_name": "mod-v0.1.0", "draft": False}]),
            )

        srv_many = self._start_server(many_pages)
        srv_holder.append(srv_many)
        rc, out = self._run_checker(
            repo,
            env,
            extra_env={"BQAA_MOD_RELEASES_API_URL": f"{srv_many.base_url}/releases?page=1"},
        )
        self.assertNotEqual(rc, 0, out)
        self.assertEqual(len(srv_many.requests), 50)

    def test_cross_origin_redirect_strips_authorization(self):
        _, repo, env, commits = self._make_repo(["0.1.0"])
        _git(repo, env, "tag", "mod-dist-v0.1.0", commits["0.1.0"])

        # Use 127.0.0.1 for server1 and localhost (different netloc) for server2.
        srv2 = self._start_server(
            lambda _p, _h: (
                200,
                {"Content-Type": "application/json"},
                json.dumps([{"tag_name": "mod-v0.1.0", "draft": False, "prerelease": False}]),
            )
        )
        port2 = int(srv2.base_url.rsplit(":", 1)[1])
        srv1 = self._start_server(
            lambda _p, _h: (
                302,
                {"Location": f"http://localhost:{port2}/releases"},
                "",
            )
        )
        rc, out = self._run_checker(
            repo,
            env,
            extra_env={
                "BQAA_MOD_RELEASES_API_URL": f"{srv1.base_url}/releases",
                "GH_TOKEN": "secret-token-value",
            },
        )
        self.assertEqual(rc, 0, out)
        self.assertEqual(srv1.requests[0]["headers"].get("authorization"), "Bearer secret-token-value")
        self.assertNotIn("authorization", srv2.requests[0]["headers"])

    def test_zero_published_bootstrap_passes(self):
        _, repo, env, commits = self._make_repo(["0.1.0"])
        srv = self._start_server(
            lambda _p, _h: (
                200,
                {"Content-Type": "application/json"},
                json.dumps([{"tag_name": "tracing-v0.1.0", "draft": False, "prerelease": False}]),
            )
        )
        rc, out = self._run_checker(
            repo,
            env,
            extra_env={"BQAA_MOD_RELEASES_API_URL": f"{srv.base_url}/releases"},
        )
        self.assertEqual(rc, 0, out)

    def test_releases_json_and_invalid_repo_or_url_scheme(self):
        work, repo, env, commits = self._make_repo(["0.1.0"])
        _git(repo, env, "tag", "mod-dist-v0.1.0", commits["0.1.0"])
        json_path = work / "releases.json"
        json_path.write_text(
            json.dumps([{"tag_name": "mod-v0.1.0", "draft": False, "prerelease": False}]),
            encoding="utf-8",
        )
        rc, out = self._run_checker(
            repo, env, args=["--releases-json", str(json_path)]
        )
        self.assertEqual(rc, 0, out)

        rc_bad_repo, out_bad_repo = self._run_checker(
            repo,
            env,
            args=["--repo", "bad/repo/name", "--releases-json", str(json_path)],
        )
        self.assertNotEqual(rc_bad_repo, 0, out_bad_repo)

        rc_bad_url, out_bad_url = self._run_checker(
            repo,
            env,
            extra_env={"BQAA_MOD_RELEASES_API_URL": "file:///etc/passwd"},
        )
        self.assertNotEqual(rc_bad_url, 0, out_bad_url)

    def test_numeric_semver_ordering_0_1_9_vs_0_1_10(self):
        _, repo, env, commits = self._make_repo(["0.1.0", "0.1.9"])
        _git(repo, env, "tag", "mod-dist-v0.1.0", commits["0.1.0"])
        _git(repo, env, "tag", "mod-dist-v0.1.9", commits["0.1.9"])
        srv = self._start_server(
            lambda _p, _h: (
                200,
                {"Content-Type": "application/json"},
                json.dumps(
                    [
                        {"tag_name": "mod-v0.1.9", "draft": False, "prerelease": False},
                        {"tag_name": "mod-v0.1.10", "draft": False, "prerelease": False},
                    ]
                ),
            )
        )
        api_env = {"BQAA_MOD_RELEASES_API_URL": f"{srv.base_url}/releases"}
        rc_stale, out_stale = self._run_checker(repo, env, extra_env=api_env)
        self.assertNotEqual(rc_stale, 0, out_stale)
        self.assertIn("sync_dist.sh 0.1.10", out_stale)

        _commit_versions(repo, env, "0.1.10", message="sync 0.1.10")
        rc_ok, out_ok = self._run_checker(
            repo, env, args=["--base-ref", commits["0.1.9"]], extra_env=api_env
        )
        self.assertEqual(rc_ok, 0, out_ok)

    def test_empty_releases_fails_closed_on_default_repo_but_passes_on_tagless_fork(self):
        _, repo, env, _ = self._make_repo(["0.1.0", "0.1.1", "0.1.2"])
        srv = self._start_server(
            lambda _p, _h: (200, {"Content-Type": "application/json"}, json.dumps([]))
        )
        api_env = {"BQAA_MOD_RELEASES_API_URL": f"{srv.base_url}/releases"}

        rc_default, out_default = self._run_checker(repo, env, extra_env=api_env)
        self.assertNotEqual(rc_default, 0, out_default)
        self.assertIn("no published mod-v* releases", out_default)

        rc_fork, out_fork = self._run_checker(
            repo, env, args=["--repo", "alice/fork"], extra_env=api_env
        )
        self.assertEqual(rc_fork, 0, out_fork)

    def test_dirty_working_tree_fails_closed(self):
        _, repo, env, commits = self._make_repo(["0.1.0", "0.1.1"])
        _git(repo, env, "tag", "mod-dist-v0.1.0", commits["0.1.0"])
        _git(repo, env, "tag", "mod-dist-v0.1.1", commits["0.1.1"])
        srv = self._start_server(
            lambda _p, _h: (
                200,
                {"Content-Type": "application/json"},
                json.dumps([{"tag_name": "mod-v0.1.1", "draft": False, "prerelease": False}]),
            )
        )
        api_env = {"BQAA_MOD_RELEASES_API_URL": f"{srv.base_url}/releases"}

        # Dirty dist manifest without committing.
        _write_dist_and_catalog(repo, "0.1.2", catalog_version="0.1.1")
        rc_dist, out_dist = self._run_checker(repo, env, extra_env=api_env)
        self.assertNotEqual(rc_dist, 0, out_dist)
        self.assertIn("uncommitted changes", out_dist.lower())

        _git(repo, env, "checkout", "--", _MOD_DIST_MANIFEST, _CATALOG_PATH)

        # Dirty catalog without committing.
        _write_dist_and_catalog(repo, "0.1.1", catalog_version="0.1.2")
        rc_cat, out_cat = self._run_checker(repo, env, extra_env=api_env)
        self.assertNotEqual(rc_cat, 0, out_cat)
        self.assertIn("uncommitted changes", out_cat.lower())

    def test_missing_current_tag_hint_names_dist_introducing_commit_not_head(self):
        _, repo, env, commits = self._make_repo(["0.1.0"])
        _git(repo, env, "tag", "mod-dist-v0.1.0", commits["0.1.0"])
        sync_sha = _commit_versions(repo, env, "0.1.1", message="sync 0.1.1")
        # An unrelated commit touching another plugin in marketplace.json (like PR #50)
        # and an unrelated README edit must NOT hijack the mod 0.1.1 hint SHA.
        catalog_file = repo / _CATALOG_PATH
        cat_data = json.loads(catalog_file.read_text(encoding="utf-8"))
        cat_data["plugins"].append({"name": "bigquery-agent-analytics-tracing", "version": "0.1.1"})
        catalog_file.write_text(json.dumps(cat_data, indent=2) + "\n", encoding="utf-8")
        _git(repo, env, "add", "-A")
        _git(repo, env, "commit", "--no-verify", "-qm", "unrelated tracing catalog bump")
        tracing_bump_sha = _git(repo, env, "rev-parse", "HEAD")
        (repo / "README.md").write_text("# Unrelated follow-up\n", encoding="utf-8")
        _git(repo, env, "add", "-A")
        _git(repo, env, "commit", "--no-verify", "-qm", "unrelated follow-up")
        head_sha = _git(repo, env, "rev-parse", "HEAD")
        self.assertNotEqual(sync_sha, tracing_bump_sha)
        self.assertNotEqual(sync_sha, head_sha)

        srv = self._start_server(
            lambda _p, _h: (
                200,
                {"Content-Type": "application/json"},
                json.dumps([{"tag_name": "mod-v0.1.1", "draft": False, "prerelease": False}]),
            )
        )
        rc, out = self._run_checker(
            repo, env, extra_env={"BQAA_MOD_RELEASES_API_URL": f"{srv.base_url}/releases"}
        )
        self.assertNotEqual(rc, 0, out)
        self.assertIn(sync_sha, out)
        self.assertNotIn(tracing_bump_sha, out)
        self.assertNotIn(head_sha, out)

    def test_grace_minutes_window_passes_within_and_fails_after(self):
        _, repo, env, commits = self._make_repo(["0.1.0", "0.1.1"])
        _git(repo, env, "tag", "mod-dist-v0.1.0", commits["0.1.0"])
        _git(repo, env, "tag", "mod-dist-v0.1.1", commits["0.1.1"])
        intro_ts = int(_git(repo, env, "show", "-s", "--format=%ct", commits["0.1.1"]))

        # 1. Stale release within 60m grace vs past 60m grace.
        pub_iso = "2026-11-16T10:00:00Z"
        pub_epoch = 1794823200  # 2026-11-16T10:00:00Z
        srv_stale = self._start_server(
            lambda _p, _h: (
                200,
                {"Content-Type": "application/json"},
                json.dumps(
                    [
                        {
                            "tag_name": "mod-v0.1.2",
                            "draft": False,
                            "prerelease": False,
                            "published_at": pub_iso,
                        }
                    ]
                ),
            )
        )
        api_env = {"BQAA_MOD_RELEASES_API_URL": f"{srv_stale.base_url}/releases"}

        rc_within, out_within = self._run_checker(
            repo,
            env,
            args=["--grace-minutes", "60"],
            extra_env={**api_env, "BQAA_MOD_NOW_EPOCH": str(pub_epoch + 1800)},
        )
        self.assertEqual(rc_within, 0, out_within)
        self.assertIn("grace", out_within.lower())

        rc_expired, out_expired = self._run_checker(
            repo,
            env,
            args=["--grace-minutes", "60"],
            extra_env={**api_env, "BQAA_MOD_NOW_EPOCH": str(pub_epoch + 3600)},
        )
        self.assertNotEqual(rc_expired, 0, out_expired)
        self.assertIn("sync_dist.sh 0.1.2", out_expired)

        # Ahead-of-published NEVER gets grace.
        _commit_versions(repo, env, "0.1.3", message="ahead 0.1.3")
        _git(repo, env, "tag", "mod-dist-v0.1.3", _git(repo, env, "rev-parse", "HEAD"))
        rc_ahead, out_ahead = self._run_checker(
            repo,
            env,
            args=["--grace-minutes", "60"],
            extra_env={**api_env, "BQAA_MOD_NOW_EPOCH": str(pub_epoch + 60)},
        )
        self.assertNotEqual(rc_ahead, 0, out_ahead)

        # Reset back to 0.1.1 and drop mod-dist-v0.1.1 to test post-merge grace.
        _git(repo, env, "tag", "-d", "mod-dist-v0.1.3")
        _git(repo, env, "reset", "--hard", commits["0.1.1"])
        _git(repo, env, "tag", "-d", "mod-dist-v0.1.1")
        srv_cur = self._start_server(
            lambda _p, _h: (
                200,
                {"Content-Type": "application/json"},
                json.dumps([{"tag_name": "mod-v0.1.1", "draft": False, "prerelease": False}]),
            )
        )
        cur_env = {"BQAA_MOD_RELEASES_API_URL": f"{srv_cur.base_url}/releases"}

        rc_cur_in, out_cur_in = self._run_checker(
            repo,
            env,
            args=["--grace-minutes", "60"],
            extra_env={**cur_env, "BQAA_MOD_NOW_EPOCH": str(intro_ts + 300)},
        )
        self.assertEqual(rc_cur_in, 0, out_cur_in)
        self.assertIn("grace", out_cur_in.lower())

        rc_cur_out, out_cur_out = self._run_checker(
            repo,
            env,
            args=["--grace-minutes", "60"],
            extra_env={**cur_env, "BQAA_MOD_NOW_EPOCH": str(intro_ts + 3600)},
        )
        self.assertNotEqual(rc_cur_out, 0, out_cur_out)
        self.assertIn(commits["0.1.1"], out_cur_out)

        # Missing PRIOR mod-dist-v0.1.0 NEVER gets grace.
        _git(repo, env, "tag", "-d", "mod-dist-v0.1.0")
        rc_prior, out_prior = self._run_checker(
            repo,
            env,
            args=["--grace-minutes", "60"],
            extra_env={**cur_env, "BQAA_MOD_NOW_EPOCH": str(intro_ts + 60)},
        )
        self.assertNotEqual(rc_prior, 0, out_prior)
        self.assertIn("mod-dist-v0.1.0", out_prior)

        # Negative --grace-minutes rejected.
        rc_neg, _ = self._run_checker(
            repo, env, args=["--grace-minutes", "-1"], extra_env=cur_env
        )
        self.assertEqual(rc_neg, 2)

    def test_transient_http_503_retries_and_succeeds(self):
        _, repo, env, commits = self._make_repo(["0.1.0"])
        _git(repo, env, "tag", "mod-dist-v0.1.0", commits["0.1.0"])
        calls = {"n": 0}

        def flaky_handler(_p, _h):
            calls["n"] += 1
            if calls["n"] < 3:
                return 503, {}, "service unavailable"
            return (
                200,
                {"Content-Type": "application/json"},
                json.dumps([{"tag_name": "mod-v0.1.0", "draft": False, "prerelease": False}]),
            )

        srv = self._start_server(flaky_handler)
        rc, out = self._run_checker(
            repo, env, extra_env={"BQAA_MOD_RELEASES_API_URL": f"{srv.base_url}/releases"}
        )
        self.assertEqual(rc, 0, out)
        self.assertEqual(len(srv.requests), 3)

    def test_rfc8288_link_quoted_comma_and_case_insensitive_rel(self):
        _, repo, env, commits = self._make_repo(["0.1.0", "0.1.1"])
        _git(repo, env, "tag", "mod-dist-v0.1.0", commits["0.1.0"])
        _git(repo, env, "tag", "mod-dist-v0.1.1", commits["0.1.1"])
        srv_holder: list[_StubServer] = []

        def handler(path, _h):
            base = srv_holder[0].base_url
            if path.startswith("/releases?page=2"):
                return (
                    200,
                    {"Content-Type": "application/json"},
                    json.dumps([{"tag_name": "mod-v0.1.1", "draft": False, "prerelease": False}]),
                )
            return (
                200,
                {
                    "Content-Type": "application/json",
                    "Link": f'<{base}/releases?page=2>; title="a, b"; REL="PREV NEXT"',
                },
                json.dumps([{"tag_name": "mod-v0.1.0", "draft": False, "prerelease": False}]),
            )

        srv = self._start_server(handler)
        srv_holder.append(srv)
        rc, out = self._run_checker(
            repo, env, extra_env={"BQAA_MOD_RELEASES_API_URL": f"{srv.base_url}/releases?page=1"}
        )
        self.assertEqual(rc, 0, out)
        self.assertEqual(len(srv.requests), 2)

    def test_dot_segment_repo_rejected(self):
        _, repo, env, _ = self._make_repo(["0.1.0"])
        for bad_repo in ("foo/..", "./bar", "../baz", "foo/."):
            rc, out = self._run_checker(
                repo, env, args=["--repo", bad_repo, "--offline"]
            )
            self.assertEqual(rc, 2, f"expected rc=2 for {bad_repo}: {out}")


class TestReleaseModWorkflow(unittest.TestCase):
    """Validates .github/workflows/release-mod.yml Exit Gate release invariants."""

    _WORKFLOW_PATH = _REPO_ROOT / ".github" / "workflows" / "release-mod.yml"
    _AR_GENERIC_VER_RE = re.compile(
        r"\A[a-z0-9](?:[a-z0-9.+~:-]{0,126}[a-z0-9])?\Z",
        re.ASCII,
    )
    _SDK_VERSION_RE = re.compile(r"\A\d+\.\d+\.\d+\Z", re.ASCII)
    _FULL_SHA_RE = re.compile(r"\A[0-9a-fA-F]{40}\Z", re.ASCII)
    _BLOCK_SCALAR_RE = re.compile(
        r"^([|>])(?:([+-])([1-9])?|([1-9])([+-])?)?(?:\s+#.*)?$"
    )
    _DOUBLE_QUOTE_ESCAPES = {
        "0": "\0",
        "a": "\a",
        "b": "\b",
        "t": "\t",
        "\t": "\t",
        "n": "\n",
        "v": "\v",
        "f": "\f",
        "r": "\r",
        "e": "\x1b",
        " ": " ",
        '"': '"',
        "/": "/",
        "\\": "\\",
        "N": "\x85",
        "_": "\xa0",
        "L": "\u2028",
        "P": "\u2029",
    }
    _HEX_ESCAPE_WIDTHS = {"x": 2, "u": 4, "U": 8}
    _RELEASE_REPOSITORY = "GoogleCloudPlatform/BigQuery-Agent-Analytics-Plugins"
    # What a push of the tag mod-v0.2.0 gives the workflow's expressions, on
    # the second attempt of run 123456. github.ref is here so that a tag taken
    # from it shows up as a wrong tag.
    _TAG_PUSH_CONTEXT = {
        "github.ref": "refs/tags/mod-v0.2.0",
        "github.ref_name": "mod-v0.2.0",
        "github.run_attempt": "2",
        "github.run_id": "123456",
        "needs.verify.outputs.version": "0.2.0",
    }
    # What the build job leaves in out/ for that version.
    _BUILT = {
        "bigquery-agent-analytics-mod-0.2.0.tar.gz": b"sample archive\n",
        "SHA256SUMS": b"0" * 64 + b"  bigquery-agent-analytics-mod-0.2.0.tar.gz\n",
    }
    # External commands the handoff step runs. The tests put only these on
    # PATH, so a command the workflow starts to use fails there instead of
    # running for real.
    _HANDOFF_TOOLS = ("cp", "jq", "mktemp", "rm", "sed", "tr")
    # In the job summary before the handoff step runs: it shows whether the
    # step added to the summary, replaced it or left it alone.
    _EARLIER_SUMMARY = "existing summary line\n"
    # Stands in for gcloud: records each call's arguments and the
    # CLOUDSDK_CORE_PROJECT it sees (nothing when the variable is unset, and
    # `set:` before its value otherwise, so that an empty value shows), and
    # copies every file or directory an argument names, instead of calling
    # Google Cloud. The call numbered GCLOUD_FAILING_CALL, from 0, fails.
    _GCLOUD_STAND_IN = r"""
gcloud() {
  local call arg path i=0 n=0
  while [[ -e "${GCLOUD_CALLS_DIR}/${n}.argv" ]]; do n=$((n + 1)); done
  call="${GCLOUD_CALLS_DIR}/${n}"
  printf '%s\0' "$@" > "${call}.argv"
  printf '%s' "${CLOUDSDK_CORE_PROJECT+set:${CLOUDSDK_CORE_PROJECT}}" > "${call}.project"
  for arg in "$@"; do
    path="${arg#--*=}"
    if [[ -d "${path}" || -f "${path}" ]]; then
      cp -R "${path}" "${call}.arg${i}"
    fi
    i=$((i + 1))
  done
  [[ "${n}" != "${GCLOUD_FAILING_CALL-}" ]]
}
"""

    @classmethod
    def _parse_yaml_scalar_checked(cls, raw: str) -> tuple[str, bool]:
        """Parses a single-line YAML scalar, returning `(value, is_valid)`."""
        s = raw.strip()
        if not s:
            return "", True
        if s[0] == "'":
            buf: list[str] = []
            i = 1
            n = len(s)
            while i < n:
                if s[i] == "'":
                    if i + 1 < n and s[i + 1] == "'":
                        buf.append("'")
                        i += 2
                        continue
                    rest = s[i + 1 :]
                    if rest == "" or (
                        rest[0].isspace() and rest.lstrip().startswith("#")
                    ):
                        return "".join(buf), True
                    return s, False
                buf.append(s[i])
                i += 1
            return s, False
        if s[0] == '"':
            buf = []
            i = 1
            n = len(s)
            while i < n:
                ch = s[i]
                if ch == "\\" and i + 1 < n:
                    nxt = s[i + 1]
                    if nxt in cls._DOUBLE_QUOTE_ESCAPES:
                        buf.append(cls._DOUBLE_QUOTE_ESCAPES[nxt])
                        i += 2
                        continue
                    hex_width = cls._HEX_ESCAPE_WIDTHS.get(nxt)
                    if hex_width is not None and i + 2 + hex_width <= n:
                        hex_digits = s[i + 2 : i + 2 + hex_width]
                        if re.fullmatch(r"[0-9a-fA-F]+", hex_digits):
                            codepoint = int(hex_digits, 16)
                            if 0 <= codepoint <= 0x10FFFF:
                                buf.append(chr(codepoint))
                                i += 2 + hex_width
                                continue
                    buf.append("\\")
                    buf.append(nxt)
                    i += 2
                    continue
                if ch == '"':
                    rest = s[i + 1 :]
                    if rest == "" or (
                        rest[0].isspace() and rest.lstrip().startswith("#")
                    ):
                        return "".join(buf), True
                    return s, False
                buf.append(ch)
                i += 1
            return s, False
        if s.startswith("#"):
            return "", True
        return re.sub(r"\s+#.*$", "", s).strip(), True

    @classmethod
    def _parse_yaml_scalar(cls, raw: str) -> str:
        """Parses a single-line YAML scalar (single/double quoted or unquoted)."""
        val, _ = cls._parse_yaml_scalar_checked(raw)
        return val

    @classmethod
    def _parse_closed_yaml_scalar(cls, raw: str, field_name: str) -> str:
        """Parses a single-line YAML scalar and fails closed on malformed quotes."""
        val, ok = cls._parse_yaml_scalar_checked(raw)
        if not ok:
            raise AssertionError(
                f"malformed or unclosed quoted {field_name}: {raw!r}"
            )
        return val

    @staticmethod
    def _assert_no_unsupported_yaml_syntax(val: str, context: str) -> None:
        s = val.lstrip(" \t")
        if s and s[0] in ("{", "[", "&", "*", "!"):
            raise AssertionError(
                f"unsupported flow/anchor/tag/alias YAML syntax in {context}: {s!r}"
            )

    @staticmethod
    def _assert_no_tab_indent(
        raw_after_spaces: str, line: str, context: str
    ) -> None:
        if raw_after_spaces.startswith("\t"):
            raise AssertionError(
                f"unsupported tab indentation in {context}: {line!r}"
            )

    @classmethod
    def _assert_no_unsupported_step_line(cls, stripped: str, context: str) -> None:
        cls._assert_no_unsupported_yaml_syntax(stripped, context)
        if cls._match_mapping_key(stripped, "<<") is not None:
            raise AssertionError(
                f"unsupported YAML merge key '<<:' in {context}: {stripped!r}"
            )
        if re.match(r"\?(?:[ \t]|$)", stripped):
            raise AssertionError(
                f"unsupported YAML explicit key '?' in {context}: {stripped!r}"
            )

    @classmethod
    def _match_mapping_key(
        cls, stripped: str, key: str, any_case: bool = False
    ) -> str | None:
        """Matches an unquoted or single/double-quoted YAML mapping key.

        Returns the text after the `:` separator (or `None` when not matched).
        With `any_case`, the key matches whatever its case.
        """
        if not stripped:
            return None
        if stripped[0] in ("'", '"'):
            q = stripped[0]
            i = 1
            n = len(stripped)
            close_idx = -1
            while i < n:
                if q == "'":
                    if stripped[i] == "'":
                        if i + 1 < n and stripped[i + 1] == "'":
                            i += 2
                            continue
                        close_idx = i
                        break
                else:
                    if stripped[i] == "\\" and i + 1 < n:
                        i += 2
                        continue
                    if stripped[i] == '"':
                        close_idx = i
                        break
                i += 1
            if close_idx == -1:
                return None
            after_q = stripped[close_idx + 1 :]
            after_ws = after_q.lstrip(" \t")
            if not after_ws.startswith(":"):
                return None
            rest = after_ws[1:]
            if rest and rest[0] not in (" ", "\t"):
                return None
            parsed_key, ok = cls._parse_yaml_scalar_checked(
                stripped[: close_idx + 1]
            )
            if any_case:
                parsed_key, key = parsed_key.lower(), key.lower()
            if not ok or parsed_key != key:
                return None
            return rest
        m_key = re.match(
            rf"^{re.escape(key)}[ \t]*:(.*)$",
            stripped,
            re.IGNORECASE if any_case else 0,
        )
        if m_key is not None:
            rest = m_key.group(1)
            if not rest or rest[0] in (" ", "\t"):
                return rest
        return None

    @staticmethod
    def _fold_block_lines(lines_buf: list[str]) -> str:
        """Applies YAML 1.2 folded block scalar (>) line folding on trimmed content."""
        if not lines_buf:
            return ""
        out: list[str] = []
        i = 0
        n = len(lines_buf)
        # Preserve any leading empty lines verbatim.
        while i < n and lines_buf[i] == "":
            out.append("\n")
            i += 1
        prev_more_indented: bool | None = None
        while i < n:
            ln = lines_buf[i]
            if ln == "":
                blanks = 0
                while i < n and lines_buf[i] == "":
                    blanks += 1
                    i += 1
                if i >= n:
                    break
                next_more_indented = lines_buf[i][0] in (" ", "\t")
                if prev_more_indented or next_more_indented:
                    out.append("\n" * (blanks + 1))
                else:
                    out.append("\n" * blanks)
                prev_more_indented = None
                continue
            curr_more_indented = ln[0] in (" ", "\t")
            if prev_more_indented is not None:
                if prev_more_indented or curr_more_indented:
                    out.append("\n")
                else:
                    out.append(" ")
            out.append(ln)
            prev_more_indented = curr_more_indented
            i += 1
        return "".join(out)

    @classmethod
    def _finalize_block_scalar(
        cls, lines_buf: list[str], style: str, chomp: str
    ) -> str:
        buf = list(lines_buf)
        trailing_blanks = 0
        while buf and buf[-1] == "":
            buf.pop()
            trailing_blanks += 1
        if not buf:
            return ("\n" * trailing_blanks) if chomp == "+" else ""
        body = cls._fold_block_lines(buf) if style == ">" else "\n".join(buf)
        if chomp == "-":
            return body
        if chomp == "+":
            return body + ("\n" * (1 + trailing_blanks))
        return body + "\n"

    @staticmethod
    def _split_action_uses(uses: str) -> tuple[str, str]:
        """Splits a `uses:` value into `(lowercased_action, ref)` without stripping."""
        action, sep, ref = uses.partition("@")
        return action.lower(), (ref if sep else "")

    @classmethod
    def _release_job_lines(cls, text: str | None = None) -> list[str]:
        raw_text = (
            cls._WORKFLOW_PATH.read_text(encoding="utf-8")
            if text is None
            else text
        )
        lines = raw_text.splitlines()
        root_indent: int | None = None
        jobs_idx: int | None = None
        jobs_indent = 0
        for idx, line in enumerate(lines):
            raw_after_spaces = line.lstrip(" ")
            stripped = raw_after_spaces.lstrip(" \t")
            if (
                not stripped
                or stripped.startswith("#")
                or re.match(r"^(?:---|\.\.\.)(?:\s+#.*|\s*)$", line)
            ):
                continue
            indent = len(line) - len(raw_after_spaces)
            if root_indent is None:
                cls._assert_no_tab_indent(raw_after_spaces, line, "root")
                root_indent = indent
            elif indent <= root_indent:
                cls._assert_no_tab_indent(raw_after_spaces, line, "root")
            if (
                indent > 0
                and indent <= root_indent
                and re.match(r"^(?:---|\.\.\.)(?:\s+#.*|\s*)$", stripped)
            ):
                raise AssertionError(
                    f"unsupported indented YAML document marker at root: {line!r}"
                )
            if indent == root_indent:
                jobs_rest = cls._match_mapping_key(stripped, "jobs")
                if jobs_rest is not None:
                    jobs_rest_s = jobs_rest.strip()
                    if not jobs_rest_s or jobs_rest_s.startswith("#"):
                        jobs_idx = idx
                        jobs_indent = indent
                        break
        if jobs_idx is None:
            raise AssertionError("jobs: block not found in release-mod.yml")

        job_child_indent: int | None = None
        start: int | None = None
        release_indent = 0
        for idx in range(jobs_idx + 1, len(lines)):
            line = lines[idx]
            raw_after_spaces = line.lstrip(" ")
            stripped = raw_after_spaces.lstrip(" \t")
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(line) - len(raw_after_spaces)
            if indent <= jobs_indent:
                cls._assert_no_tab_indent(raw_after_spaces, line, "jobs")
                break
            if job_child_indent is None:
                cls._assert_no_tab_indent(raw_after_spaces, line, "jobs")
                job_child_indent = indent
            elif indent <= job_child_indent:
                cls._assert_no_tab_indent(raw_after_spaces, line, "jobs")
            if indent == job_child_indent:
                cls._assert_no_unsupported_step_line(stripped, "jobs")
                rel_rest = cls._match_mapping_key(stripped, "release")
                if rel_rest is not None:
                    rel_rest_s = rel_rest.strip()
                    if not rel_rest_s or rel_rest_s.startswith("#"):
                        start = idx + 1
                        release_indent = indent
                        break
        if start is None:
            raise AssertionError("release job not found in release-mod.yml")

        end = len(lines)
        for idx in range(start, len(lines)):
            line = lines[idx]
            raw_after_spaces = line.lstrip(" ")
            stripped = raw_after_spaces.lstrip(" \t")
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(line) - len(raw_after_spaces)
            if indent <= release_indent:
                cls._assert_no_tab_indent(
                    raw_after_spaces, line, "release job"
                )
                end = idx
                break
        assert job_child_indent is not None
        for idx in range(end, len(lines)):
            line = lines[idx]
            raw_after_spaces = line.lstrip(" ")
            stripped = raw_after_spaces.lstrip(" \t")
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(line) - len(raw_after_spaces)
            if indent <= jobs_indent:
                cls._assert_no_tab_indent(raw_after_spaces, line, "jobs")
                break
            if indent <= job_child_indent:
                cls._assert_no_tab_indent(raw_after_spaces, line, "jobs")
            if indent == job_child_indent:
                cls._assert_no_unsupported_step_line(stripped, "jobs")
        return lines[start:end]

    @classmethod
    def _parse_release_steps(cls, text: str | None = None) -> list[dict[str, str]]:
        job_lines = cls._release_job_lines(text)
        job_child_indent: int | None = None
        steps_start: int | None = None
        steps_indent = 0
        for idx, line in enumerate(job_lines):
            raw_after_spaces = line.lstrip(" ")
            stripped = raw_after_spaces.lstrip(" \t")
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(line) - len(raw_after_spaces)
            if job_child_indent is None:
                cls._assert_no_tab_indent(
                    raw_after_spaces, line, "release job"
                )
                job_child_indent = indent
            elif indent <= job_child_indent:
                cls._assert_no_tab_indent(
                    raw_after_spaces, line, "release job"
                )
            if indent == job_child_indent:
                cls._assert_no_unsupported_step_line(stripped, "release job")
                steps_rest_raw = cls._match_mapping_key(stripped, "steps")
                if steps_rest_raw is not None:
                    steps_rest = steps_rest_raw.strip()
                    if steps_rest and not steps_rest.startswith("#"):
                        cls._assert_no_unsupported_yaml_syntax(
                            steps_rest, "release steps"
                        )
                    steps_start = idx + 1
                    steps_indent = indent
                    break
        if steps_start is None:
            raise AssertionError("steps: block not found in release job")

        item_indent: int | None = None
        raw_steps: list[list[str]] = []
        current: list[str] = []
        steps_end = len(job_lines)
        for offset, line in enumerate(job_lines[steps_start:]):
            raw_after_spaces = line.lstrip(" ")
            stripped = raw_after_spaces.lstrip(" \t")
            if not stripped or stripped.startswith("#"):
                if current:
                    current.append(line)
                continue
            indent = len(line) - len(raw_after_spaces)
            is_seq_item = re.match(r"^-(?:[ \t]|$)", stripped) is not None
            if item_indent is None:
                cls._assert_no_tab_indent(
                    raw_after_spaces, line, "release steps"
                )
                if indent < steps_indent:
                    steps_end = steps_start + offset
                    break
                cls._assert_no_unsupported_step_line(stripped, "release steps")
                if not is_seq_item:
                    steps_end = steps_start + offset
                    break
                item_indent = indent
                current = [line]
                continue
            if indent <= item_indent:
                cls._assert_no_tab_indent(
                    raw_after_spaces, line, "release steps"
                )
            if indent < item_indent:
                steps_end = steps_start + offset
                break
            if indent == item_indent:
                if is_seq_item:
                    if current:
                        raw_steps.append(current)
                    current = [line]
                    continue
                cls._assert_no_unsupported_step_line(stripped, "release steps")
                steps_end = steps_start + offset
                break
            if current:
                current.append(line)
        if current:
            raw_steps.append(current)
        assert job_child_indent is not None
        for line in job_lines[steps_end:]:
            raw_after_spaces = line.lstrip(" ")
            stripped = raw_after_spaces.lstrip(" \t")
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(line) - len(raw_after_spaces)
            if indent <= job_child_indent:
                cls._assert_no_tab_indent(
                    raw_after_spaces, line, "release job"
                )
            if indent == job_child_indent:
                cls._assert_no_unsupported_step_line(stripped, "release job")

        assert item_indent is not None or not raw_steps
        parsed: list[dict[str, str]] = []
        for block in raw_steps:
            assert item_indent is not None
            entry: dict[str, str] = {"uses": "", "version": "", "run": ""}
            step_lines: list[str] = []
            key_indent: int | None = None
            after_dash = block[0][item_indent + 1 :]
            after_dash_stripped = after_dash.lstrip(" \t")
            if after_dash_stripped and not after_dash_stripped.startswith("#"):
                cls._assert_no_unsupported_step_line(
                    after_dash_stripped, "release steps"
                )
                pad = len(after_dash) - len(after_dash_stripped)
                key_indent = item_indent + 1 + pad
                step_lines.append((" " * key_indent) + after_dash_stripped)
            step_lines.extend(block[1:])
            # The step as a mapping of its own, for _release_handoff_step.
            entry["text"] = "\n".join(step_lines)

            in_with = False
            with_indent = -1
            with_child_indent: int | None = None
            in_block_field: str | None = None
            block_style = "|"
            block_chomp = ""
            block_indent: int | None = None
            block_pending_blanks: list[str] = []
            block_lines: list[str] = []
            in_plain_uses = False
            plain_uses_parts: list[str] = []

            def _flush_block() -> None:
                nonlocal in_block_field, block_style, block_chomp, block_indent
                assert in_block_field is not None
                field = in_block_field
                # Note: block `uses:` with `|`/`>` (clip) or `|+`/`>+` (keep)
                # retains a trailing newline so `_FULL_SHA_RE` intentionally
                # rejects unstripped block refs.
                if block_indent is None:
                    val = cls._finalize_block_scalar(
                        ["" for _ in block_pending_blanks],
                        block_style,
                        block_chomp,
                    )
                else:
                    val = cls._finalize_block_scalar(
                        block_lines, block_style, block_chomp
                    )
                if field == "uses" and not val.strip():
                    raise AssertionError("empty uses: in release step")
                entry[field] = val
                in_block_field = None
                block_style = "|"
                block_chomp = ""
                block_indent = None
                block_pending_blanks.clear()
                block_lines.clear()

            def _flush_plain_uses() -> None:
                nonlocal in_plain_uses
                val = " ".join(p for p in plain_uses_parts if p).strip()
                if not val:
                    raise AssertionError("empty uses: in release step")
                entry["uses"] = val
                in_plain_uses = False
                plain_uses_parts.clear()

            i = 0
            while i < len(step_lines):
                raw = step_lines[i]
                if in_block_field is not None:
                    if raw.strip() == "":
                        if block_indent is None:
                            block_pending_blanks.append(raw)
                        else:
                            block_lines.append(
                                raw[block_indent:]
                                if len(raw) > block_indent
                                else ""
                            )
                        i += 1
                        continue
                    ln_indent = len(raw) - len(raw.lstrip(" "))
                    if block_indent is None:
                        assert key_indent is not None
                        if ln_indent <= key_indent:
                            _flush_block()
                            continue
                        block_indent = ln_indent
                        for blank in block_pending_blanks:
                            block_lines.append(
                                blank[block_indent:]
                                if len(blank) > block_indent
                                else ""
                            )
                        block_pending_blanks.clear()
                        block_lines.append(raw[block_indent:])
                        i += 1
                        continue
                    if ln_indent >= block_indent:
                        block_lines.append(raw[block_indent:])
                        i += 1
                        continue
                    _flush_block()
                    continue

                if in_plain_uses:
                    raw_after_spaces = raw.lstrip(" ")
                    ln_indent_u = len(raw) - len(raw_after_spaces)
                    stripped_u = raw_after_spaces.lstrip(" \t")
                    if not stripped_u or stripped_u.startswith("#"):
                        if plain_uses_parts:
                            _flush_plain_uses()
                        i += 1
                        continue
                    assert key_indent is not None
                    if ln_indent_u <= key_indent:
                        cls._assert_no_tab_indent(
                            raw_after_spaces, raw, "uses"
                        )
                        _flush_plain_uses()
                        continue
                    if not plain_uses_parts:
                        cls._assert_no_unsupported_yaml_syntax(
                            stripped_u, "uses"
                        )
                        if stripped_u[0] in ("'", '"'):
                            val_u = cls._parse_closed_yaml_scalar(
                                stripped_u, "uses"
                            )
                            if not val_u.strip():
                                raise AssertionError(
                                    "empty uses: in release step"
                                )
                            entry["uses"] = val_u
                            in_plain_uses = False
                            i += 1
                            continue
                    part_u = re.sub(r"\s+#.*$", "", stripped_u).strip()
                    if part_u:
                        plain_uses_parts.append(part_u)
                    i += 1
                    continue

                raw_after_spaces = raw.lstrip(" ")
                stripped = raw_after_spaces.lstrip(" \t")
                if not stripped or stripped.startswith("#"):
                    i += 1
                    continue
                ln_indent = len(raw) - len(raw_after_spaces)
                if key_indent is None:
                    cls._assert_no_tab_indent(
                        raw_after_spaces, raw, "release step"
                    )
                    key_indent = ln_indent
                elif in_with:
                    if ln_indent <= with_indent:
                        cls._assert_no_tab_indent(
                            raw_after_spaces, raw, "with"
                        )
                        in_with = False
                        with_child_indent = None
                    else:
                        if with_child_indent is None:
                            cls._assert_no_tab_indent(
                                raw_after_spaces, raw, "with"
                            )
                            with_child_indent = ln_indent
                        elif ln_indent <= with_child_indent:
                            cls._assert_no_tab_indent(
                                raw_after_spaces, raw, "with"
                            )
                        if ln_indent == with_child_indent:
                            cls._assert_no_unsupported_step_line(
                                stripped, "with"
                            )
                            ver_rest = cls._match_mapping_key(
                                stripped, "version"
                            )
                            if ver_rest is not None:
                                ver_raw = ver_rest.strip()
                                cls._assert_no_unsupported_yaml_syntax(
                                    ver_raw, "with.version"
                                )
                                entry["version"] = (
                                    cls._parse_closed_yaml_scalar(
                                        ver_raw, "with.version"
                                    )
                                )
                        i += 1
                        continue
                elif ln_indent <= key_indent:
                    cls._assert_no_tab_indent(
                        raw_after_spaces, raw, "release step"
                    )
                if ln_indent == key_indent:
                    cls._assert_no_unsupported_step_line(
                        stripped, "release steps"
                    )
                    uses_rest = cls._match_mapping_key(stripped, "uses")
                    if uses_rest is not None:
                        uses_raw = uses_rest.strip()
                        m_ublk = cls._BLOCK_SCALAR_RE.match(uses_raw)
                        if m_ublk is not None:
                            block_style = m_ublk.group(1)
                            block_chomp = m_ublk.group(2) or m_ublk.group(5) or ""
                            ind_str = m_ublk.group(3) or m_ublk.group(4) or ""
                            block_indent = (
                                (key_indent + int(ind_str)) if ind_str else None
                            )
                            in_block_field = "uses"
                            block_pending_blanks.clear()
                            block_lines.clear()
                        elif not uses_raw or uses_raw.startswith("#"):
                            in_plain_uses = True
                            plain_uses_parts.clear()
                        else:
                            cls._assert_no_unsupported_yaml_syntax(
                                uses_raw, "uses"
                            )
                            if uses_raw[0] in ("'", '"'):
                                val_u = cls._parse_closed_yaml_scalar(
                                    uses_raw, "uses"
                                )
                                if not val_u.strip():
                                    raise AssertionError(
                                        "empty uses: in release step"
                                    )
                                entry["uses"] = val_u
                            else:
                                in_plain_uses = True
                                plain_uses_parts = [
                                    cls._parse_yaml_scalar(uses_raw)
                                ]
                        i += 1
                        continue
                    with_rest = cls._match_mapping_key(stripped, "with")
                    if with_rest is not None:
                        with_rest_s = with_rest.strip()
                        if with_rest_s and not with_rest_s.startswith("#"):
                            cls._assert_no_unsupported_yaml_syntax(
                                with_rest_s, "with"
                            )
                        in_with = True
                        with_indent = key_indent
                        with_child_indent = None
                        i += 1
                        continue
                    run_rest = cls._match_mapping_key(stripped, "run")
                    if run_rest is not None:
                        run_val = run_rest.strip()
                        m_blk = cls._BLOCK_SCALAR_RE.match(run_val)
                        if m_blk is not None:
                            block_style = m_blk.group(1)
                            block_chomp = m_blk.group(2) or m_blk.group(5) or ""
                            ind_str = m_blk.group(3) or m_blk.group(4) or ""
                            block_indent = (
                                (key_indent + int(ind_str)) if ind_str else None
                            )
                            in_block_field = "run"
                            block_pending_blanks.clear()
                            block_lines.clear()
                        else:
                            entry["run"] = cls._parse_yaml_scalar(run_val)
                        i += 1
                        continue
                i += 1

            if in_block_field is not None:
                _flush_block()
            if in_plain_uses:
                _flush_plain_uses()
            parsed.append(entry)
        return parsed

    def _assert_setup_gcloud_pinned_precedes_auth(
        self, steps: list[dict[str, str]]
    ) -> None:
        target_actions = {
            "google-github-actions/setup-gcloud",
            "google-github-actions/auth",
        }
        for s in steps:
            raw_action, _ = self._split_action_uses(s["uses"])
            if raw_action != raw_action.strip() and raw_action.strip() in target_actions:
                raise AssertionError(
                    f"unexpected surrounding whitespace in action name: {s['uses']!r}"
                )
        sdk_indices = [
            i for i, s in enumerate(steps)
            if self._split_action_uses(s["uses"])[0]
            == "google-github-actions/setup-gcloud"
        ]
        auth_indices = [
            i for i, s in enumerate(steps)
            if self._split_action_uses(s["uses"])[0]
            == "google-github-actions/auth"
        ]
        self.assertEqual(len(sdk_indices), 1, f"expected 1 setup-gcloud step: {steps}")
        self.assertEqual(len(auth_indices), 1, f"expected 1 auth step: {steps}")
        sdk_idx = sdk_indices[0]
        auth_idx = auth_indices[0]
        self.assertLess(
            sdk_idx,
            auth_idx,
            "setup-gcloud must run before google-github-actions/auth so the SDK "
            "is installed before WIF credentials exist on disk",
        )
        _, sdk_ref = self._split_action_uses(steps[sdk_idx]["uses"])
        self.assertRegex(
            sdk_ref,
            self._FULL_SHA_RE,
            f"setup-gcloud must be pinned to a full 40-hex commit SHA, got {sdk_ref!r}",
        )
        _, auth_ref = self._split_action_uses(steps[auth_idx]["uses"])
        self.assertRegex(
            auth_ref,
            self._FULL_SHA_RE,
            f"google-github-actions/auth must be pinned to a full 40-hex commit SHA, got {auth_ref!r}",
        )
        sdk_version = steps[sdk_idx]["version"]
        self.assertNotEqual(sdk_version.lower(), "latest")
        self.assertRegex(
            sdk_version,
            self._SDK_VERSION_RE,
            f"setup-gcloud version must be pinned to an explicit release, got {sdk_version!r}",
        )

    @classmethod
    def _mapping_entries(
        cls, lines: list[str], key: str
    ) -> list[tuple[str, list[tuple[int, str]]]]:
        """Returns every `key` that the mapping in `lines` itself sets.

        Each entry is the text after `key:` on its line, then the lines nested
        under it, each with its indentation. All of it is as written, comments
        included; only blank lines and comment lines are left out. The key may
        be quoted. In another case it fails, rather than be read as `key` or
        as some other key.
        """
        entries: list[tuple[str, list[tuple[int, str]]]] = []
        key_indent: int | None = None
        nested: list[tuple[int, str]] | None = None
        for line in lines:
            raw_after_spaces = line.lstrip(" ")
            stripped = raw_after_spaces.lstrip(" \t")
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(line) - len(raw_after_spaces)
            if key_indent is None:
                key_indent = indent
            if indent > key_indent:
                if nested is not None:
                    nested.append((indent, line))
                continue
            context = f"a mapping that may set {key}"
            cls._assert_no_tab_indent(raw_after_spaces, line, context)
            cls._assert_no_unsupported_step_line(stripped, context)
            nested = None
            rest = cls._match_mapping_key(stripped, key, any_case=True)
            if rest is not None:
                if cls._match_mapping_key(stripped, key) is None:
                    raise AssertionError(
                        f"unsupported case of the key {key} in a mapping: "
                        f"{stripped!r}"
                    )
                nested = []
                entries.append((rest, nested))
        return entries

    @classmethod
    def _mapping_entry_texts(cls, lines: list[str], key: str) -> list[list[str]]:
        """Returns `_mapping_entries` as text, less comments and indentation."""

        def text(written: str) -> str:
            return re.sub(r"\s+#.*$", "", written).strip()

        return [
            [text(rest), *(text(line) for _, line in nested)]
            for rest, nested in cls._mapping_entries(lines, key)
        ]

    def _assert_release_job_repository_and_permissions(
        self, text: str | None = None
    ) -> None:
        job_lines = self._release_job_lines(text)
        self.assertEqual(
            self._mapping_entry_texts(job_lines, "if"),
            [[f"github.repository == '{self._RELEASE_REPOSITORY}'"]],
            "the release job must run only in the repository that OSS Exit "
            "Gate is set up for",
        )
        self.assertEqual(
            self._mapping_entry_texts(job_lines, "permissions"),
            [["", "id-token: write"]],
            "the release job needs id-token: write to authenticate to Google "
            "Cloud and no other permission: OSS Exit Gate creates the release, "
            "not this job's token",
        )

    @classmethod
    def _env_block(cls, lines: list[str]) -> dict[str, str]:
        """Returns what the mapping in `lines` sets under `env:`, as written.

        Reads a block of `NAME: value` lines, all at one indentation, each
        value a scalar on that line. Anything else fails, rather than be read
        as something other than what GitHub makes of it.
        """
        env: dict[str, str] = {}
        for rest, nested in cls._mapping_entries(lines, "env"):
            on_env_line = rest.strip()
            if on_env_line and not on_env_line.startswith("#"):
                cls._assert_no_unsupported_yaml_syntax(on_env_line, "env")
                raise AssertionError(
                    f"unsupported text on an env: line: {on_env_line!r}"
                )
            for indent, line in nested:
                cls._assert_no_tab_indent(line.lstrip(" "), line, "env")
                if indent != nested[0][0]:
                    raise AssertionError(
                        f"unsupported indentation in an env block: {line!r}"
                    )
                stripped = line.strip()
                cls._assert_no_unsupported_step_line(stripped, "env")
                match = re.fullmatch(r"(\w+):(?:\s+(.*))?", stripped)
                if match is None:
                    raise AssertionError(
                        f"unsupported line in an env block: {stripped!r}"
                    )
                # The value keeps its comment: the scalar parser knows a `#`
                # inside quotes from one that starts a comment.
                value = match.group(2) or ""
                cls._assert_no_unsupported_yaml_syntax(value, "env value")
                if value.startswith(("|", ">")):
                    raise AssertionError(
                        f"unsupported block scalar in an env block: {stripped!r}"
                    )
                env[match.group(1)] = cls._parse_closed_yaml_scalar(
                    value, "env value"
                )
        return env

    @classmethod
    def _release_handoff_step(
        cls, text: str | None = None
    ) -> tuple[str, dict[str, str]]:
        """Returns the script and environment of the job's only `run:` step.

        The environment is the job's `env:` with the step's own over it, each
        value as the workflow writes it. The step may not have an `if:`.
        """
        steps = [
            step for step in cls._parse_release_steps(text) if step["run"].strip()
        ]
        if len(steps) != 1:
            raise AssertionError(
                "expected the release job to have exactly one run: step, the "
                f"OSS Exit Gate handoff, found {len(steps)}"
            )
        step_lines = steps[0]["text"].split("\n")
        if cls._mapping_entries(step_lines, "if"):
            raise AssertionError(
                "the handoff step must not have an if: of its own: GitHub "
                "could then skip it, or run it after a step that failed"
            )
        env = cls._env_block(cls._release_job_lines(text))
        env.update(cls._env_block(step_lines))
        return steps[0]["run"], env

    @classmethod
    def _evaluate_expressions(cls, value: str) -> str:
        """Returns `value` with each `${{ }}` replaced from _TAG_PUSH_CONTEXT."""

        def evaluate(match: re.Match) -> str:
            if match.group(1) not in cls._TAG_PUSH_CONTEXT:
                raise AssertionError(
                    f"the test has no value for the expression {match.group(0)!r}"
                )
            return cls._TAG_PUSH_CONTEXT[match.group(1)]

        return re.sub(r"\$\{\{\s*(.*?)\s*\}\}", evaluate, value)

    def _require_handoff_tools(self) -> dict[str, str]:
        """Returns the paths of bash and of the handoff step's tools.

        Without one of them the test is skipped, except in CI, where it fails:
        the runner image carries every tool the release itself uses.
        """
        found = {
            name: shutil.which(name) for name in ("bash", *self._HANDOFF_TOOLS)
        }
        missing = sorted(name for name, path in found.items() if path is None)
        if missing:
            message = (
                "running the release handoff step needs "
                f"{', '.join(missing)} on PATH"
            )
            if os.environ.get("CI", "").lower() == "true":
                self.fail(message)
            self.skipTest(message)
        return {name: os.path.abspath(path) for name, path in found.items() if path}

    def _run_handoff(
        self,
        tools: dict[str, str],
        text: str | None = None,
        failing_call: int | None = None,
    ) -> tuple[list[list[str]], Path]:
        """Runs the handoff step offline, as a push of the tag mod-v0.2.0 would.

        The step gets the environment the workflow gives it. It must succeed,
        or, when the stand-in fails the gcloud call numbered `failing_call`
        from 0, stop there, fail and leave the job summary as it was. Either
        way, it must remove its temporary files. Returns each gcloud call's
        arguments and the directory the step ran in.
        """
        run_script, step_env = self._release_handoff_step(text)
        work = Path(tempfile.mkdtemp(prefix="mod_handoff_test_"))
        self.addCleanup(shutil.rmtree, work, True)
        for name in ("bin", "gcloud-calls", "out", "runner-temp"):
            (work / name).mkdir()
        for name in self._HANDOFF_TOOLS:
            os.symlink(tools[name], work / "bin" / name)
        # Another version's archive in out/ must not be staged.
        stale = {"bigquery-agent-analytics-mod-0.1.0.tar.gz": b"old\n"}
        for name, data in {**self._BUILT, **stale}.items():
            (work / "out" / name).write_bytes(data)
        # GitHub creates the summary file before the step runs.
        (work / "summary.md").write_text(self._EARLIER_SUMMARY, encoding="utf-8")
        env = {
            name: self._evaluate_expressions(value)
            for name, value in step_env.items()
        }
        env.update(
            PATH=str(work / "bin"),
            GCLOUD_CALLS_DIR=str(work / "gcloud-calls"),
            GCLOUD_FAILING_CALL="" if failing_call is None else str(failing_call),
            RUNNER_TEMP=str(work / "runner-temp"),
            GITHUB_STEP_SUMMARY=str(work / "summary.md"),
            # As if an earlier step had exported a project.
            CLOUDSDK_CORE_PROJECT="exported-project",
        )
        # GitHub runs a step that sets no shell with `bash -e`.
        proc = subprocess.run(
            [tools["bash"], "-e", "-c", self._GCLOUD_STAND_IN + run_script],
            cwd=work,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
        )
        calls: list[list[str]] = []
        while (work / "gcloud-calls" / f"{len(calls)}.argv").is_file():
            raw = (work / "gcloud-calls" / f"{len(calls)}.argv").read_bytes()
            calls.append(raw.decode("utf-8").split("\0")[:-1])
        output = f"{proc.stdout}{proc.stderr}"
        # bash's exit status does not show this everywhere: when `set -u` stops
        # a script that has an EXIT trap, bash 3.2, which macOS ships, ends
        # with the trap's status, 0 for this step.
        self.assertNotIn(
            "unbound variable",
            proc.stderr,
            "the workflow must set every variable that the handoff step "
            f"reads:\n{output}",
        )
        if failing_call is None:
            self.assertEqual(
                proc.returncode,
                0,
                "the handoff step failed with only _HANDOFF_TOOLS and a stand-in "
                f"gcloud on PATH:\n{output}",
            )
        else:
            self.assertEqual(
                {"failed": proc.returncode != 0, "gcloud calls": len(calls)},
                {"failed": True, "gcloud calls": failing_call + 1},
                "the handoff step must stop and fail when gcloud call "
                f"{failing_call + 1} fails:\n{output}",
            )
            self.assertEqual(
                (work / "summary.md").read_text(encoding="utf-8"),
                self._EARLIER_SUMMARY,
                f"a handoff step that fails at gcloud call {failing_call + 1} "
                "must leave the job summary as it was: the summary reports a "
                "handoff that happened",
            )
        self.assertEqual(
            sorted(path.name for path in (work / "runner-temp").iterdir()),
            [],
            "the handoff step must remove its temporary files, however it ends",
        )
        return calls, work

    def _assert_exit_gate_handoff(
        self, tools: dict[str, str], text: str | None = None
    ) -> None:
        """Checks what the handoff step hands to Exit Gate, and then reports."""
        calls, work = self._run_handoff(tools, text)
        self.assertEqual(
            [argv[:2] for argv in calls],
            [["artifacts", "generic"], ["storage", "cp"]],
            "the step must call gcloud twice: stage the release files in "
            "Artifact Registry, then upload the manifest that starts the release",
        )
        upload, trigger = calls
        staged_version = "0.2.0-r123456-2"
        manifest_uri = (
            "gs://oss-exit-gate-prod-projects-bucket/bq-agent-analytics-plugins"
            "/githubreleases/manifests/manifest-123456-2.json"
        )
        # The staging directory has a random name: keep only its flag.
        self.assertEqual(
            upload[:-1] + [upload[-1].partition("=")[0]],
            [
                "artifacts",
                "generic",
                "upload",
                "--project=oss-exit-gate-prod",
                "--location=us",
                "--repository=bq-agent-analytics-plugins--githubreleases",
                "--package=bq-agent-analytics-plugins",
                f"--version={staged_version}",
                "--source-directory",
            ],
            "the Artifact Registry upload must stage one directory as this "
            "repository's OSS Exit Gate package, at the run-scoped staging "
            "version",
        )
        staged_dir = work / "gcloud-calls" / f"0.arg{len(upload) - 1}"
        staged = {
            path.relative_to(staged_dir).as_posix(): (
                path.read_bytes() if path.is_file() else None
            )
            for path in staged_dir.rglob("*")
        }
        # OSS Exit Gate publishes every staged file as a release asset, except
        # EXIT_GATE_CHANGELOG, which it reads as the release notes. Only a real
        # release can show that; README.md lists it among the post-tag checks.
        notes = staged.pop("EXIT_GATE_CHANGELOG", None)
        self.assertEqual(
            staged,
            self._BUILT,
            "the release assets must be the versioned archive and SHA256SUMS, "
            "as built, and nothing else",
        )
        self.assertTrue(
            notes and notes.strip(),
            "EXIT_GATE_CHANGELOG must be staged with the release notes",
        )

        # Everything but the local manifest file, which is read below.
        self.assertEqual(
            trigger[:-2] + trigger[-1:],
            ["storage", "cp", "--if-generation-match=0", manifest_uri],
            "the manifest upload must be create-only (--if-generation-match=0), "
            "to a run-scoped object in this repository's OSS Exit Gate manifest "
            "folder, so it never overwrites an earlier manifest",
        )
        manifest_copy = work / "gcloud-calls" / f"1.arg{len(trigger) - 2}"
        expected_manifest = {
            "publish_all": False,
            "publishing_groups": [
                {
                    "packages": [
                        {
                            "name": "bq-agent-analytics-plugins",
                            "version": staged_version,
                        }
                    ]
                }
            ],
            "registry_config": {
                "github_releases": {
                    "name": "Coding-agent mod 0.2.0",
                    "tag": "mod-v0.2.0",
                    "is_draft": True,
                    "is_prerelease": True,
                    "is_latest": False,
                }
            },
        }
        # Compared as JSON text, because in Python 1 == True.
        self.assertEqual(
            json.dumps(
                json.loads(manifest_copy.read_text(encoding="utf-8")),
                indent=2,
                sort_keys=True,
            ),
            json.dumps(expected_manifest, indent=2, sort_keys=True),
            "the release manifest must ask OSS Exit Gate for a draft "
            "pre-release of exactly the staged package version",
        )
        self.assertEqual(
            (work / "gcloud-calls" / "1.project").read_text(encoding="utf-8"),
            "",
            "the step must unset CLOUDSDK_CORE_PROJECT before it uploads the "
            "manifest: an empty value is still a value",
        )
        summary = (work / "summary.md").read_text(encoding="utf-8")
        self.assertEqual(
            summary[: len(self._EARLIER_SUMMARY)],
            self._EARLIER_SUMMARY,
            "the step must add to the job summary, not replace it",
        )
        for named in ("mod-v0.2.0", staged_version, manifest_uri):
            self.assertIn(
                named,
                summary,
                "the job summary must name the tag, the staged version and the "
                "manifest URI",
            )

    def _assert_failed_upload_fails_the_run(
        self, tools: dict[str, str], text: str | None = None
    ) -> None:
        """Checks that a failed gcloud call fails the step, the job and the run."""
        # The job's own keys, then those of each of its steps.
        mappings = [self._release_job_lines(text)]
        for step in self._parse_release_steps(text):
            mappings.append(step["text"].split("\n"))
        self.assertEqual(
            [
                entry
                for lines in mappings
                for entry in self._mapping_entries(lines, "continue-on-error")
            ],
            [],
            "nothing in the release job may use continue-on-error: a failed "
            "handoff must fail the workflow run",
        )
        # The Artifact Registry upload, then the manifest upload.
        for failing_call in range(2):
            self._run_handoff(tools, text, failing_call)

    def test_setup_gcloud_pinned_precedes_auth(self):
        self._assert_setup_gcloud_pinned_precedes_auth(self._parse_release_steps())

    def test_live_base_ver_sanitizer_replaces_underscores_and_is_ar_valid(self):
        steps = self._parse_release_steps()
        run_scripts = [s["run"] for s in steps if "base_ver=" in s["run"]]
        self.assertEqual(len(run_scripts), 1, "expected 1 release run script with base_ver")
        run_script = run_scripts[0]
        match = re.search(
            r"^(base_ver=\".*\"\nbase_ver=\"\$\{base_ver:-0\.0\.0\}\"\nstaging_version=.*)$",
            run_script,
            re.MULTILINE,
        )
        self.assertIsNotNone(match, f"base_ver snippet not found in:\n{run_script}")
        snippet = match.group(1)
        cases = (
            ("0.2.0", "0.2.0"),
            ("0.2.0-rc.1", "0.2.0-rc.1"),
            ("0.2.0_beta+meta", "0.2.0-beta-meta"),
            ("___1.0_rc1___", "1.0-rc1"),
            ("V1.2.3/Foo_Bar+Baz", "v1.2.3-foo-bar-baz"),
            ("___", "0.0.0"),
            ("0.2.0__rc_1", "0.2.0--rc-1"),
        )
        for raw_ver, expected_base in cases:
            with self.subTest(version=raw_ver):
                env = os.environ.copy()
                env.update(
                    {
                        "VERSION": raw_ver,
                        "RUN_ID": "123456",
                        "RUN_ATTEMPT": "1",
                    }
                )
                proc = subprocess.run(
                    [
                        "bash",
                        "-euo",
                        "pipefail",
                        "-c",
                        snippet + '\nprintf "%s\\n%s" "$base_ver" "$staging_version"',
                    ],
                    env=env,
                    check=True,
                    capture_output=True,
                    text=True,
                )
                out_base, out_staging = proc.stdout.split("\n", 1)
                self.assertEqual(out_base, expected_base)
                self.assertNotIn("_", out_base)
                self.assertRegex(out_base, self._AR_GENERIC_VER_RE)
                self.assertEqual(out_staging, f"{expected_base}-r123456-1")
                self.assertNotIn("_", out_staging)
                self.assertRegex(out_staging, self._AR_GENERIC_VER_RE)

    def test_release_job_runs_only_in_this_repository_with_id_token_only(self):
        self._assert_release_job_repository_and_permissions()

    def test_release_job_repository_and_permission_checks_catch_contract_breaks(self):
        guard = f"    if: github.repository == '{self._RELEASE_REPOSITORY}'"
        permissions = ("    permissions:", "      id-token: write")

        def workflow(*release_job_lines: str) -> str:
            # Another job and a step also carry the guard and the permission:
            # only what the release job itself sets may count.
            return "\n".join(
                [
                    "jobs:",
                    "  verify:",
                    guard,
                    *permissions,
                    "    steps:",
                    "      - run: echo verify",
                    "  release:",
                    *release_job_lines,
                    "    steps:",
                    f"      - {guard.strip()}",
                    "        run: echo release",
                ]
            )

        self._assert_release_job_repository_and_permissions(
            workflow(guard, *permissions)
        )
        self._assert_release_job_repository_and_permissions(
            workflow(
                f"{guard}  # forks must not hand off",
                "    env:",
                "      if: always()",
                "      permissions: write-all",
                "    permissions:  # least privilege",
                "",
                "      # OIDC token for Workload Identity Federation",
                "      id-token: write  # and nothing else",
            )
        )

        only_here = "must run only in the repository"
        least_privilege = "and no other permission"
        for label, job_lines, expected_err_re in (
            ("no_if", permissions, only_here),
            (
                "other_repository",
                ("    if: github.repository == 'fork/repository'", *permissions),
                only_here,
            ),
            ("widened", (f"{guard} || always()", *permissions), only_here),
            ("second_if", (guard, '    "if": always()', *permissions), only_here),
            ("no_permissions", (guard,), least_privilege),
            ("write_all", (guard, "    permissions: write-all"), least_privilege),
            (
                "extra_write_scope",
                (guard, *permissions, "      contents: write"),
                least_privilege,
            ),
            (
                "id_token_not_write",
                (guard, "    permissions:", "      id-token: read"),
                least_privilege,
            ),
            (
                "second_permissions",
                (guard, *permissions, "    'permissions': write-all"),
                least_privilege,
            ),
        ):
            with self.subTest(rejected=label):
                with self.assertRaisesRegex(AssertionError, expected_err_re):
                    self._assert_release_job_repository_and_permissions(
                        workflow(*job_lines)
                    )

    def test_handoff_step_environment_is_the_jobs_with_the_steps_own_over_it(self):
        version = "${{ needs.verify.outputs.version }}"

        def workflow(*handoff_step_lines: str) -> str:
            return "\n".join(
                [
                    "jobs:",
                    "  release:",
                    "    env:  # for every step of the job",
                    f"      VERSION: {version}",
                    "      AR_LOCATION: eu",
                    "    steps:",
                    "      - uses: actions/checkout@" + "a" * 40,
                    "        env:",
                    "          TAG_NAME: another-step",
                    "      - run: echo handoff",
                    *handoff_step_lines,
                ]
            )

        self.assertEqual(
            self._release_handoff_step(workflow()),
            ("echo handoff", {"VERSION": version, "AR_LOCATION": "eu"}),
        )
        self.assertEqual(
            self._release_handoff_step(
                workflow(
                    "        env:",
                    "",
                    "          # the step's own value wins",
                    "          AR_LOCATION: us  # multi-region",
                    '          TAG_NAME: "${{ github.ref_name }}"',
                    "          EMPTY:",
                    "          EMPTY_TOO:  # nothing but a comment",
                    # A # starts a comment after a space, outside quotes.
                    '          NOTE: "stage #1"  # the first',
                    "          OWNER: 'it''s # ours'",
                    "          ISSUE: release#200",
                )
            ),
            (
                "echo handoff",
                {
                    "VERSION": version,
                    "AR_LOCATION": "us",
                    "TAG_NAME": "${{ github.ref_name }}",
                    "EMPTY": "",
                    "EMPTY_TOO": "",
                    "NOTE": "stage #1",
                    "OWNER": "it's # ours",
                    "ISSUE": "release#200",
                },
            ),
        )

        env = "        env:"
        tag = "          TAG_NAME: mod-v0.2.0"
        syntax = "unsupported flow/anchor/tag/alias YAML syntax in env"
        on_env_line = "unsupported text on an env: line"
        block_scalar = "unsupported block scalar in an env block"
        indentation = "unsupported indentation in an env block"
        line = "unsupported line in an env block"
        # Read one variable to a line, each of these would say something other
        # than what it means to GitHub.
        for label, env_lines, expected_err_re in (
            ("flow_mapping", [f"{env} {{TAG_NAME: mod-v0.2.0}}"], f"{syntax}: "),
            ("anchor_on_the_env_line", [f"{env} &shared", tag], f"{syntax}: "),
            ("alias_on_the_env_line", [f"{env} *shared"], f"{syntax}: "),
            ("block_scalar_on_the_env_line", [f"{env} |", tag], on_env_line),
            ("text_on_the_env_line", [f"{env} TAG_NAME", tag], on_env_line),
            (
                "literal_block_scalar",
                [env, "          NOTE: |", f"  {tag}"],
                block_scalar,
            ),
            (
                "folded_block_scalar",
                [env, "          NOTE: >-  # folded", f"  {tag}"],
                block_scalar,
            ),
            (
                "value_continued_on_the_next_line",
                [env, tag, "            and more"],
                indentation,
            ),
            (
                "continuation_that_reads_as_a_variable",
                [env, tag, "            AR_LOCATION: eu"],
                indentation,
            ),
            (
                "variable_indented_less_than_the_first",
                [env, f"  {tag}", "          AR_LOCATION: eu"],
                indentation,
            ),
            (
                "tab_in_the_indentation",
                [env, "          \tTAG_NAME: mod-v0.2.0"],
                "unsupported tab indentation in env: ",
            ),
            (
                "merge_key",
                [env, "          <<: *shared"],
                "unsupported YAML merge key '<<:' in env: ",
            ),
            (
                "explicit_key",
                [env, "          ? TAG_NAME", "          : mod-v0.2.0"],
                r"unsupported YAML explicit key '\?' in env: ",
            ),
            (
                "anchored_value",
                [env, "          TAG_NAME: &tag mod-v0.2.0"],
                f"{syntax} value: ",
            ),
            ("aliased_value", [env, "          TAG_NAME: *tag"], f"{syntax} value: "),
            (
                "tagged_value",
                [env, "          TAG_NAME: !!str mod-v0.2.0"],
                f"{syntax} value: ",
            ),
            (
                "unclosed_quote",
                [env, '          NOTE: "stage #1'],
                "malformed or unclosed quoted env value",
            ),
            ("quoted_name", [env, '          "TAG_NAME": mod-v0.2.0'], line),
            ("no_space_after_the_colon", [env, "          TAG_NAME:mod-v0.2.0"], line),
        ):
            with self.subTest(rejected=label):
                with self.assertRaisesRegex(AssertionError, expected_err_re):
                    self._release_handoff_step(workflow(*env_lines))

    def test_mapping_entries_are_as_written_for_a_key_quoted_or_not(self):
        self.assertEqual(
            self._mapping_entries(
                [
                    "  env:  # on the key's line",
                    "    A: 1  # as written",
                    "",
                    "      # a comment line",
                    "      deeper",
                    "  other:",
                    "    env: another mapping's",
                    '  "e\\x6ev": quoted',
                ],
                "env",
            ),
            [
                (
                    "  # on the key's line",
                    [(4, "    A: 1  # as written"), (6, "      deeper")],
                ),
                (" quoted", []),
            ],
        )
        self.assertEqual(
            self._mapping_entry_texts(
                ["if: always()  # even then", "  # and", "  more  # so"], "if"
            ),
            [["always()", "more"]],
        )
        # A line that may set the key in a way that is not read fails.
        for label, key_line, expected_err_re in (
            ("tab", "  \tenv:", "unsupported tab indentation in a mapping"),
            ("merge_key", "  <<: *shared", "unsupported YAML merge key"),
            ("explicit_key", "  ? env", "unsupported YAML explicit key"),
            ("alias", "  *shared", "unsupported flow/anchor/tag/alias YAML syntax"),
            ("another_case", "  Env:", "unsupported case of the key env"),
            ("another_case_quoted", '  "ENV":', "unsupported case of the key env"),
        ):
            with self.subTest(rejected=label):
                with self.assertRaisesRegex(AssertionError, expected_err_re):
                    self._mapping_entries(["  name: handoff", key_line], "env")

    def test_exit_gate_handoff_stages_release_files_then_create_only_manifest(self):
        self._assert_exit_gate_handoff(self._require_handoff_tools())

    def test_exit_gate_handoff_fails_the_run_when_an_upload_fails(self):
        self._assert_failed_upload_fails_the_run(self._require_handoff_tools())

    def test_exit_gate_handoff_checks_catch_contract_breaks(self):
        checkout = "      - uses: actions/checkout@" + "a" * 40
        one_run_step = "exactly one run: step"
        no_if = "must not have an if: of its own"

        def release_job(*steps: str) -> str:
            return "\n".join(["jobs:", "  release:", "    steps:", *steps])

        # Only the handoff step's own if: counts.
        self.assertEqual(
            self._release_handoff_step(
                release_job(
                    checkout,
                    "        if: always()",
                    "      - run: echo one",
                    "        env:",
                    "          if: false",
                )
            ),
            ("echo one", {"if": "false"}),
        )
        for label, steps, expected_err_re in (
            ("no_run_step", [checkout], one_run_step),
            (
                "second_run_step",
                ["      - run: echo one", "      - run: echo two"],
                one_run_step,
            ),
            ("step_skipped", ["      - run: echo one", "        if: false"], no_if),
            (
                "step_run_after_a_failure",
                ["      - if: always()", "        run: echo one"],
                no_if,
            ),
            (
                "if_quoted_in_capitals",
                ["      - run: echo one", '        "IF": false'],
                "unsupported case of the key if",
            ),
        ):
            with self.subTest(rejected=label):
                with self.assertRaisesRegex(AssertionError, expected_err_re):
                    self._release_handoff_step(release_job(*steps))

        tools = self._require_handoff_tools()
        workflow = self._WORKFLOW_PATH.read_text(encoding="utf-8")
        # The release job's env: block, as distinct from the build job's.
        job_env = "id-token: write\n    env:\n      "
        handoff_run = "        run: |\n          set -euo pipefail\n"
        notes_file = '> "${stage_dir}/EXIT_GATE_CHANGELOG"'
        staging = "at the run-scoped staging version"
        assets = "as built, and nothing else"
        create_only = "must be create-only"
        manifest = "draft pre-release of exactly the staged package version"
        temporary_files = "must remove its temporary files"
        continue_on_error = "may use continue-on-error"
        unset_project = "must unset CLOUDSDK_CORE_PROJECT"
        # The end of the step: it uploads the manifest, then reports.
        upload_from = "          unset CLOUDSDK_CORE_PROJECT\n"
        report_from = '          echo "Staged version: '
        for start in (upload_from, report_from):
            self.assertEqual(
                workflow.count(start),
                1,
                f"{start!r} must occur once in the workflow",
            )
        upload_at, report_at = workflow.index(upload_from), workflow.index(report_from)
        manifest_upload = workflow[upload_at:report_at]
        report = workflow[report_at:]
        to_summary = '>> "${GITHUB_STEP_SUMMARY}"'
        # Each edit changes one place in the workflow. One of the two checks
        # must then fail, with the message given.
        for label, old, new, expected_err_re in (
            (
                "unlisted_command_blocked",
                "umask 077\n",
                "umask 077; ls\n",
                "ls: command not found",
            ),
            (
                "run_attempt_not_passed_to_the_step",
                "RUN_ATTEMPT: ",
                "ATTEMPT: ",
                "RUN_ATTEMPT: unbound variable",
            ),
            (
                "version_not_passed_by_the_job",
                job_env + "VERSION: ",
                job_env + "MOD_VERSION: ",
                "VERSION: unbound variable",
            ),
            (
                "run_id_from_an_expression_without_a_test_value",
                "github.run_id",
                "github.run_number",
                "the test has no value for the expression",
            ),
            (
                "nothing_staged",
                "gcloud artifacts generic upload \\\n",
                "true \\\n",
                "must call gcloud twice",
            ),
            (
                "staged_version_not_run_scoped",
                '--version="${staging_version}"',
                '--version="${base_ver}"',
                staging,
            ),
            ("staged_elsewhere", "AR_LOCATION: us", "AR_LOCATION: eu", staging),
            (
                "every_built_archive_staged",
                '"out/bigquery-agent-analytics-mod-${VERSION}.tar.gz"',
                "out/*.tar.gz",
                assets,
            ),
            (
                "checksums_altered_while_staging",
                'base_ver="$(',
                'printf x >> "${stage_dir}/SHA256SUMS"; base_ver="$(',
                assets,
            ),
            (
                "notes_staged_as_an_asset",
                notes_file,
                '> "${stage_dir}/CHANGELOG.md"',
                assets,
            ),
            (
                "notes_blank",
                notes_file,
                f"> /dev/null; echo {notes_file}",
                "must be staged with the release notes",
            ),
            ("manifest_may_overwrite", "--if-generation-match=0 ", "", create_only),
            (
                "manifest_object_not_run_scoped",
                '"${MANIFEST_BUCKET}/manifest-${RUN_ID}-${RUN_ATTEMPT}.json"',
                '"${MANIFEST_BUCKET}/manifest.json"',
                create_only,
            ),
            (
                "manifest_folder_ends_in_a_slash",
                "/githubreleases/manifests",
                "/githubreleases/manifests/",
                create_only,
            ),
            ("publish_all_true", "publish_all: false", "publish_all: true", manifest),
            ("draft_flag_not_boolean", "is_draft: true", "is_draft: 1", manifest),
            ("tag_is_the_full_ref", "github.ref_name", "github.ref", manifest),
            (
                "project_kept_for_the_manifest_upload",
                "unset CLOUDSDK_CORE_PROJECT\n",
                "",
                unset_project,
            ),
            (
                "project_emptied_for_the_manifest_upload",
                "unset CLOUDSDK_CORE_PROJECT\n",
                'export CLOUDSDK_CORE_PROJECT=""\n',
                unset_project,
            ),
            (
                "summary_replaced",
                f"}} {to_summary}",
                f"}} {to_summary[1:]}",
                "must add to the job summary, not replace it",
            ),
            (
                "reported_before_staging",
                "gcloud artifacts generic upload \\\n",
                f'echo "- Staging" {to_summary}\n'
                "          gcloud artifacts generic upload \\\n",
                "fails at gcloud call 1 must leave the job summary as it was",
            ),
            (
                "reported_before_the_manifest_upload",
                manifest_upload + report,
                report + manifest_upload,
                "fails at gcloud call 2 must leave the job summary as it was",
            ),
            (
                "summary_without_the_manifest_uri",
                'echo "- Manifest uploaded: \\`${manifest_uri}\\`"\n',
                "",
                "job summary must name",
            ),
            ("temporary_files_kept", "trap 'rm -rf", "trap 'true", temporary_files),
            (
                "staging_failure_ignored",
                '--source-directory="${stage_dir}"\n',
                '--source-directory="${stage_dir}" || true\n',
                "when gcloud call 1 fails",
            ),
            (
                "manifest_upload_failure_ignored",
                '"${manifest_uri}"\n',
                '"${manifest_uri}" || true\n',
                "when gcloud call 2 fails",
            ),
            (
                "temporary_files_kept_after_a_failure",
                "trap 'rm -rf",
                "trap '[[ $? != 0 ]] || rm -rf",
                temporary_files,
            ),
            (
                "step_continues_on_error",
                handoff_run,
                "        continue-on-error: true\n" + handoff_run,
                continue_on_error,
            ),
            (
                "job_continues_on_error",
                "    needs: [verify, build]\n",
                "    needs: [verify, build]\n    continue-on-error: true\n",
                continue_on_error,
            ),
            (
                "job_continues_on_error_in_capitals",
                "    needs: [verify, build]\n",
                "    needs: [verify, build]\n    Continue-On-Error: true\n",
                "unsupported case of the key continue-on-error",
            ),
            (
                "job_continues_on_error_under_an_explicit_key",
                "    needs: [verify, build]\n",
                "    needs: [verify, build]\n    ? continue-on-error\n    : true\n",
                "unsupported YAML explicit key",
            ),
            (
                "step_continues_on_error_under_an_escaped_key",
                handoff_run,
                '        "continue\\x2don-error": true\n' + handoff_run,
                continue_on_error,
            ),
            (
                "another_step_continues_on_error",
                "        uses: google-github-actions/auth@",
                "        continue-on-error: true\n"
                "        uses: google-github-actions/auth@",
                continue_on_error,
            ),
            (
                "step_skipped",
                handoff_run,
                "        if: false\n" + handoff_run,
                "must not have an if: of its own",
            ),
        ):
            with self.subTest(rejected=label):
                self.assertEqual(
                    workflow.count(old), 1, f"{old!r} must occur once in the workflow"
                )
                broken = workflow.replace(old, new)
                with self.assertRaisesRegex(AssertionError, expected_err_re):
                    self._assert_exit_gate_handoff(tools, broken)
                    self._assert_failed_upload_fails_the_run(tools, broken)

        # These edits change nothing that GitHub acts on: both checks pass.
        for label, old, new in (
            (
                "continue_on_error_named_in_a_comment",
                "    needs: [verify, build]\n",
                "    needs: [verify, build]  # never set continue-on-error\n",
            ),
            (
                "number_sign_in_a_quoted_value",
                "          AR_LOCATION: us\n",
                '          AR_LOCATION: us\n          NOTE: "stage #1"\n',
            ),
        ):
            with self.subTest(accepted=label):
                self.assertEqual(
                    workflow.count(old), 1, f"{old!r} must occur once in the workflow"
                )
                edited = workflow.replace(old, new)
                self._assert_exit_gate_handoff(tools, edited)
                self._assert_failed_upload_fails_the_run(tools, edited)

    def test_unset_handoff_variable_is_caught_even_when_bash_exits_zero(self):
        tools = self._require_handoff_tools()
        workflow = self._WORKFLOW_PATH.read_text(encoding="utf-8")
        # The release job's env: block, as distinct from the build job's.
        job_env = "id-token: write\n    env:\n      "
        version, renamed = job_env + "VERSION: ", job_env + "MOD_VERSION: "
        self.assertEqual(
            workflow.count(version), 1, f"{version!r} must occur once in the workflow"
        )
        without_version = workflow.replace(version, renamed)
        run = subprocess.run

        def run_then_exit_zero(*args, **kwargs):
            proc = run(*args, **kwargs)
            proc.returncode = 0
            return proc

        # bash 3.2, which macOS ships, ends a script that `set -u` stops with
        # the status of its EXIT trap: 0 for the handoff step.
        with mock.patch.object(subprocess, "run", run_then_exit_zero):
            self._run_handoff(tools, workflow)
            with self.assertRaisesRegex(AssertionError, "VERSION: unbound variable"):
                self._run_handoff(tools, without_version)

    def test_missing_handoff_tool_fails_in_ci_and_skips_elsewhere(self):
        def which(name: str) -> str | None:
            return None if name == "jq" else f"/bin/{name}"

        needs_jq = "running the release handoff step needs jq on PATH"
        failure, skip = self.failureException, unittest.SkipTest
        with mock.patch.object(shutil, "which", which):
            for ci, expected in (
                ("true", failure),
                ("TRUE", failure),
                ("false", skip),
                ("", skip),
                (None, skip),
            ):
                with self.subTest(CI=ci), mock.patch.dict(os.environ):
                    os.environ.pop("CI", None)
                    if ci is not None:
                        os.environ["CI"] = ci
                    # Catch both, then check which. A skip is not a failure:
                    # one that is not caught here ends this test as skipped,
                    # so the test could never fail.
                    with self.assertRaisesRegex((failure, skip), needs_jq) as raised:
                        self._require_handoff_tools()
                    self.assertIsInstance(raised.exception, expected)

    def test_parser_yaml_scalars_and_quoted_uses(self):
        sha_a = "a" * 40
        sha_b = "b" * 40
        sha_c = "c" * 40
        self.assertEqual(
            self._parse_yaml_scalar(f"'google-github-actions/setup-gcloud@{sha_a}'  # v3.0.1"),
            f"google-github-actions/setup-gcloud@{sha_a}",
        )
        self.assertEqual(
            self._parse_yaml_scalar(f'"google-github-actions/auth@{sha_b}" # v3.0.0'),
            f"google-github-actions/auth@{sha_b}",
        )
        self.assertEqual(
            self._parse_yaml_scalar("'val # not a comment''s' # trailing"),
            "val # not a comment's",
        )
        self.assertEqual(
            self._parse_yaml_scalar('"a \\"b\\" # keep" # drop'),
            'a "b" # keep',
        )
        # YAML 1.2 hex/Unicode and named double-quote escapes.
        self.assertEqual(
            self._parse_yaml_scalar(r'"\x41\u0042\U00000043\a\v\e\N\_\L\P"'),
            "ABC\a\v\x1b\x85\xa0\u2028\u2029",
        )
        # Invalid/unknown escapes preserve backslash rather than dropping it.
        self.assertEqual(self._parse_yaml_scalar(r'"\xZZ"'), r"\xZZ")
        self.assertEqual(self._parse_yaml_scalar(r'"\U99999999"'), r"\U99999999")
        self.assertEqual(self._parse_yaml_scalar(r'"\q"'), r"\q")
        self.assertEqual(
            self._parse_yaml_scalar("593.0.0  # pinned"),
            "593.0.0",
        )
        self.assertEqual(self._parse_yaml_scalar("# comment only"), "")
        # Malformed quotes are preserved rather than silently truncated.
        self.assertEqual(self._parse_yaml_scalar("'unterminated"), "'unterminated")
        self.assertEqual(self._parse_yaml_scalar('"unterminated'), '"unterminated')
        self.assertEqual(self._parse_yaml_scalar("'a'junk"), "'a'junk")

        synthetic_ok = "\n".join(
            [
                "jobs:",
                "  release:",
                "    steps:",
                f"      - uses: 'google-github-actions/setup-gcloud@{sha_a}'  # v3.0.1",
                "        with:",
                '          version: "593.0.0"  # pinned',
                "      - name: Auth",
                f'        uses: "google-github-actions/auth@{sha_b}"  # v3.0.0',
            ]
        )
        steps_ok = self._parse_release_steps(synthetic_ok)
        self._assert_setup_gcloud_pinned_precedes_auth(steps_ok)
        self.assertEqual(steps_ok[0]["uses"], f"google-github-actions/setup-gcloud@{sha_a}")
        self.assertEqual(steps_ok[0]["version"], "593.0.0")
        self.assertEqual(steps_ok[1]["uses"], f"google-github-actions/auth@{sha_b}")

        synthetic_dup = synthetic_ok + "\n" + "\n".join(
            [
                "      - name: Duplicate quoted setup-gcloud",
                f'        uses: "google-github-actions/setup-gcloud@{sha_c}"',
            ]
        )
        steps_dup = self._parse_release_steps(synthetic_dup)
        with self.assertRaises(AssertionError):
            self._assert_setup_gcloud_pinned_precedes_auth(steps_dup)

    def test_parser_run_block_scalars_chomping_and_variable_indentation(self):
        sha_a = "1" * 40
        synthetic = "\n".join(
            [
                "jobs: # top-level jobs",
                "    release: # target job",
                "        steps: # 4-space job indentation",
                "          - name: Strip chomp with keys after run",
                "            run: |- # strip trailing blank lines",
                "                # bash comment inside run",
                "                echo first",
                "",
                "                echo second",
                "",
                "            env:",
                "                FOO: bar",
                f"            uses: 'org/after-run@{sha_a}'",
                "          - name: Keep chomp and explicit indent indicator",
                "            run: |+2",
                "              echo keep",
                "                indented_line",
                "",
                "          - name: Explicit indent before chomp and 12-space body",
                "            run: |2-  # comment",
                "              echo strip2",
                "                nested",
                "",
                "          - name: Default clip chomp",
                "            run: | # comment",
                "                echo clip",
                "",
                "",
                "          -",
                "            name: Bare dash single-line run",
                '            run: "echo hello # not a comment" # trailing',
                "        outputs:",
                "            ignored: true",
                "    after_release:",
                "        steps:",
                f"          - uses: google-github-actions/setup-gcloud@{sha_a}",
            ]
        )
        steps = self._parse_release_steps(synthetic)
        self.assertEqual(len(steps), 5, steps)
        self.assertEqual(
            steps[0]["run"],
            "# bash comment inside run\necho first\n\necho second",
        )
        self.assertEqual(steps[0]["uses"], f"org/after-run@{sha_a}")
        self.assertEqual(steps[1]["run"], "echo keep\n  indented_line\n\n")
        self.assertEqual(steps[2]["run"], "echo strip2\n  nested")
        self.assertEqual(steps[3]["run"], "echo clip\n")
        self.assertEqual(steps[4]["run"], "echo hello # not a comment")

    def test_parser_with_scoping_comments_blanks_and_same_indent_steps(self):
        sha_a = "a" * 40
        sha_b = "b" * 40
        sha_c = "c" * 40
        synthetic = "\n".join(
            [
                "jobs:",
                "  verify:",
                "    steps:",
                "      - run: echo ignored",
                "  release:",
                "    steps:",
                "    - name: Same-indent step with nested uses inside with",
                f"      uses: 'google-github-actions/setup-gcloud@{sha_a}'",
                "      with:",
                "",
                "          # comment inside with block must not terminate with:",
                "          uses: should-not-overwrite-step-uses",
                "          nested:",
                "            version: 0.0.0",
                "          version: '593.0.0'  # pinned",
                "      env:",
                "          version: 9.9.9",
                "    - name: Auth after same-indent step",
                f"      uses: google-github-actions/auth@{sha_b}",
                "    outputs:",
                "      ver: 1",
                "  publish:",
                "    steps:",
                f"      - uses: google-github-actions/setup-gcloud@{sha_c}",
            ]
        )
        steps = self._parse_release_steps(synthetic)
        self.assertEqual(len(steps), 2, steps)
        self._assert_setup_gcloud_pinned_precedes_auth(steps)
        self.assertEqual(steps[0]["uses"], f"google-github-actions/setup-gcloud@{sha_a}")
        self.assertEqual(steps[0]["version"], "593.0.0")
        self.assertEqual(steps[1]["uses"], f"google-github-actions/auth@{sha_b}")

    def test_parser_hardening_root_jobs_block_uses_flow_fail_closed_and_sha_pins(self):
        sha_a = "a" * 40
        sha_b = "b" * 40
        sha_c = "c" * 40

        # 1. Earlier top-level env: block scalar containing indented `jobs:` is ignored.
        earlier_jobs_yaml = "\n".join(
            [
                "---",
                "name: Release mod",
                "env:",
                "  NOTE: |",
                "    jobs:",
                "      release:",
                "        steps:",
                f"          - uses: google-github-actions/auth@{sha_b}",
                "jobs:",
                "  release:",
                "    steps:",
                f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                "        with:",
                "          version: '593.0.0'",
                f"      - uses: google-github-actions/auth@{sha_b}",
            ]
        )
        steps_root = self._parse_release_steps(earlier_jobs_yaml)
        self._assert_setup_gcloud_pinned_precedes_auth(steps_root)

        # 2. Trailing newline in quoted version (`version: "593.0.0\n"`) is rejected.
        trailing_nl_ver = "\n".join(
            [
                "jobs:",
                "  release:",
                "    steps:",
                f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                "        with:",
                r'          version: "593.0.0\n"',
                f"      - uses: google-github-actions/auth@{sha_b}",
            ]
        )
        with self.assertRaises(AssertionError):
            self._assert_setup_gcloud_pinned_precedes_auth(
                self._parse_release_steps(trailing_nl_ver)
            )

        # 3. Block scalar `uses: >-` / `uses: |-` and multi-line plain `uses:` parse cleanly
        #    and catch duplicates.
        block_uses_yaml = "\n".join(
            [
                "jobs:",
                "  release:",
                "    steps:",
                "      - uses: |-",
                f"          google-github-actions/setup-gcloud@{sha_a}",
                "        with:",
                "          version: '593.0.0'",
                "      - uses:",
                f"          google-github-actions/auth@{sha_b}",
            ]
        )
        steps_blk = self._parse_release_steps(block_uses_yaml)
        self._assert_setup_gcloud_pinned_precedes_auth(steps_blk)

        folded_dup_yaml = block_uses_yaml + "\n" + "\n".join(
            [
                "      - name: Folded duplicate setup-gcloud",
                "        uses: >-",
                f"          google-github-actions/setup-gcloud@{sha_c}",
            ]
        )
        with self.assertRaises(AssertionError):
            self._assert_setup_gcloud_pinned_precedes_auth(
                self._parse_release_steps(folded_dup_yaml)
            )

        # 4. Empty `uses:` and flow collections in `steps:` fail closed.
        for label, bad_yaml in (
            (
                "empty_uses",
                "jobs:\n  release:\n    steps:\n      - uses:\n      - name: next\n",
            ),
            (
                "empty_uses_block",
                "jobs:\n  release:\n    steps:\n      - uses: |-\n      - name: next\n",
            ),
            (
                "flow_steps_list",
                f"jobs:\n  release:\n    steps: [{{uses: google-github-actions/setup-gcloud@{sha_a}}}]\n",
            ),
            (
                "flow_step_item",
                f"jobs:\n  release:\n    steps:\n      - {{uses: google-github-actions/setup-gcloud@{sha_a}}}\n",
            ),
        ):
            with self.subTest(fail_closed=label):
                with self.assertRaises(AssertionError):
                    self._parse_release_steps(bad_yaml)

        # 5. Case-insensitive action matching + exact 40-hex SHA pin enforcement.
        mixed_case_ok = "\n".join(
            [
                "jobs:",
                "  release:",
                "    steps:",
                f"      - uses: Google-GitHub-Actions/Setup-GCloud@{sha_a.upper()}",
                "        with:",
                "          version: '593.0.0'",
                f"      - uses: GOOGLE-GITHUB-ACTIONS/AUTH@{sha_b}",
            ]
        )
        self._assert_setup_gcloud_pinned_precedes_auth(
            self._parse_release_steps(mixed_case_ok)
        )

        for label, bad_ref_yaml in (
            (
                "tag_ref_v3",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        "      - uses: google-github-actions/setup-gcloud@v3",
                        "        with:",
                        "          version: '593.0.0'",
                        f"      - uses: google-github-actions/auth@{sha_b}",
                    ]
                ),
            ),
            (
                "short_sha",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        "      - uses: google-github-actions/setup-gcloud@aa5489c",
                        "        with:",
                        "          version: '593.0.0'",
                        f"      - uses: google-github-actions/auth@{sha_b}",
                    ]
                ),
            ),
            (
                "auth_tag_ref",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                        "        with:",
                        "          version: '593.0.0'",
                        "      - uses: google-github-actions/auth@v3.0.0",
                    ]
                ),
            ),
            (
                "mixed_case_duplicate",
                mixed_case_ok
                + "\n      - uses: google-github-actions/setup-gcloud@v3",
            ),
            (
                "trailing_newline_in_sha_ref",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        f'      - uses: "google-github-actions/setup-gcloud@{sha_a}\\n"',
                        "        with:",
                        "          version: '593.0.0'",
                        f"      - uses: google-github-actions/auth@{sha_b}",
                    ]
                ),
            ),
        ):
            with self.subTest(bad_ref=label):
                with self.assertRaises(AssertionError):
                    self._assert_setup_gcloud_pinned_precedes_auth(
                        self._parse_release_steps(bad_ref_yaml)
                    )

    def test_parser_edge_cases_folded_blocks_tabs_quoted_keys_anchors_and_whitespace(self):
        sha_a = "a" * 40
        sha_b = "b" * 40
        sha_c = "c" * 40

        # 1. Next-line quoted `uses:` preserves trailing `\n` (rejected by SHA check).
        next_line_quoted_nl = "\n".join(
            [
                "jobs:",
                "  release:",
                "    steps:",
                "      - uses:",
                f'          "google-github-actions/setup-gcloud@{sha_a}\\n"',
                "        with:",
                "          version: '593.0.0'",
                f"      - uses: google-github-actions/auth@{sha_b}",
            ]
        )
        steps_nl = self._parse_release_steps(next_line_quoted_nl)
        self.assertTrue(steps_nl[0]["uses"].endswith("\n"))
        with self.assertRaises(AssertionError):
            self._assert_setup_gcloud_pinned_precedes_auth(steps_nl)

        # 2. Action names with surrounding whitespace are rejected (both primary and duplicate).
        for label, ws_yaml in (
            (
                "leading_newline_primary",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        f'      - uses: "\\ngoogle-github-actions/setup-gcloud@{sha_a}"',
                        "        with:",
                        "          version: '593.0.0'",
                        f"      - uses: google-github-actions/auth@{sha_b}",
                    ]
                ),
            ),
            (
                "trailing_space_before_at_primary",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        f'      - uses: "google-github-actions/setup-gcloud @{sha_a}"',
                        "        with:",
                        "          version: '593.0.0'",
                        f"      - uses: google-github-actions/auth@{sha_b}",
                    ]
                ),
            ),
            (
                "trailing_space_before_at_duplicate",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                        "        with:",
                        "          version: '593.0.0'",
                        f"      - uses: google-github-actions/auth@{sha_b}",
                        f'      - uses: "google-github-actions/setup-gcloud @{sha_c}"',
                    ]
                ),
            ),
        ):
            with self.subTest(whitespace_action=label):
                with self.assertRaises(AssertionError):
                    self._assert_setup_gcloud_pinned_precedes_auth(
                        self._parse_release_steps(ws_yaml)
                    )

        # 3. Tab after `-`: `-\t`, `-\t# comment`, `-\tuses: ...` work; `-\t{...}` fails closed.
        tab_ok_yaml = "\n".join(
            [
                "jobs:",
                "  release:",
                "    steps:",
                "      -\t",
                f"        uses: google-github-actions/setup-gcloud@{sha_a}",
                "        with:",
                "          version: '593.0.0'",
                "      -\t# comment after tab",
                f"        uses: google-github-actions/auth@{sha_b}",
                f"      -\tuses: org/other@{sha_c}",
            ]
        )
        tab_steps = self._parse_release_steps(tab_ok_yaml)
        self.assertEqual(len(tab_steps), 3)
        self._assert_setup_gcloud_pinned_precedes_auth(tab_steps)
        self.assertEqual(tab_steps[2]["uses"], f"org/other@{sha_c}")

        tab_flow_yaml = (
            f"jobs:\n  release:\n    steps:\n      -\t{{uses: google-github-actions/setup-gcloud@{sha_a}}}\n"
        )
        with self.assertRaises(AssertionError):
            self._parse_release_steps(tab_flow_yaml)

        # 4. Multi-line YAML 1.2 folded block scalar rules (>, >-, >+).
        fold_cases = (
            ("2lines", ["line1", "line2"], ">", "line1 line2\n"),
            ("2lines_strip", ["line1", "line2"], ">-", "line1 line2"),
            ("1blank", ["para1", "", "para2"], ">-", "para1\npara2"),
            ("2blanks", ["para1", "", "", "para2"], ">-", "para1\n\npara2"),
            ("more_indented", ["  ind1", "  ind2"], ">-", "  ind1\n  ind2"),
            ("para_ind_para", ["para1", "  ind1", "para2"], ">-", "para1\n  ind1\npara2"),
            ("ind_blank_para", ["  ind1", "", "para2"], ">-", "  ind1\n\npara2"),
            ("para_blank_ind", ["para1", "", "  ind1"], ">-", "para1\n\n  ind1"),
            ("ind_blank_ind", ["  ind1", "", "  ind2"], ">-", "  ind1\n\n  ind2"),
            ("lead_blank", ["", "para1"], ">-", "\npara1"),
            ("2lead_blanks", ["", "", "para1"], ">", "\n\npara1\n"),
            ("only_blank_clip", [""], ">", ""),
            ("only_blank_strip", [""], ">-", ""),
            ("only_blank_keep", [""], ">+", "\n"),
            ("2only_blanks_keep", ["", ""], ">+", "\n\n"),
            ("trail_blank_keep", ["para1", ""], ">+", "para1\n\n"),
            (
                "complex",
                [
                    "",
                    "para1",
                    "para2",
                    "",
                    "para3",
                    "",
                    "",
                    "  ind1",
                    "  ind2",
                    "",
                    "para4",
                    "  ind3",
                    "para5",
                    "",
                ],
                ">",
                "\npara1 para2\npara3\n\n\n  ind1\n  ind2\n\npara4\n  ind3\npara5\n",
            ),
        )
        for label, body, hdr, expected in fold_cases:
            with self.subTest(fold=label):
                style = hdr[0]
                chomp = hdr[1:] if len(hdr) > 1 else ""
                self.assertEqual(
                    self._finalize_block_scalar(body, style, chomp),
                    expected,
                )

        # 5. Backslash-continued / unclosed quoted uses:, quoted keys, and anchors/tags/aliases.
        for label, bad_yaml in (
            (
                "backslash_continued_double_quote",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        '      - uses: "google-github-actions/\\',
                        f'          setup-gcloud@{sha_a}"',
                    ]
                ),
            ),
            (
                "unclosed_single_quote_uses",
                "jobs:\n  release:\n    steps:\n      - uses: 'google-github-actions/setup-gcloud\n",
            ),
            (
                "anchored_flow_step",
                f"jobs:\n  release:\n    steps:\n      - &x {{uses: google-github-actions/setup-gcloud@{sha_a}}}\n",
            ),
            (
                "tagged_flow_step",
                f"jobs:\n  release:\n    steps:\n      - !step {{uses: google-github-actions/setup-gcloud@{sha_a}}}\n",
            ),
            (
                "alias_step",
                "jobs:\n  release:\n    steps:\n      - *anchor_step\n",
            ),
            (
                "anchored_flow_steps_list",
                f"jobs:\n  release:\n    steps: &y [{{uses: google-github-actions/setup-gcloud@{sha_a}}}]\n",
            ),
            (
                "alias_uses_value",
                "jobs:\n  release:\n    steps:\n      - uses: *sdk_action\n",
            ),
        ):
            with self.subTest(fail_closed_yaml=label):
                with self.assertRaises(AssertionError):
                    self._parse_release_steps(bad_yaml)

        quoted_keys_yaml = "\n".join(
            [
                "'jobs':",
                '  "release":',
                "    'steps':",
                f"      - 'uses': 'google-github-actions/setup-gcloud@{sha_a}'",
                '        "with":',
                "          'version': '593.0.0'",
                f'      - "uses": "google-github-actions/auth@{sha_b}"',
                "      - 'run': |-",
                "          echo quoted_run_key",
            ]
        )
        qk_steps = self._parse_release_steps(quoted_keys_yaml)
        self._assert_setup_gcloud_pinned_precedes_auth(qk_steps)
        self.assertEqual(qk_steps[2]["run"], "echo quoted_run_key")
        # Duplicate under quoted `'uses':` is caught.
        with self.assertRaises(AssertionError):
            self._assert_setup_gcloud_pinned_precedes_auth(
                self._parse_release_steps(
                    quoted_keys_yaml
                    + f"\n      - 'uses': google-github-actions/setup-gcloud@{sha_c}"
                )
            )

        # 6. Unicode digits in version, 41-char hex SHA, clip `uses: >`, and `_AR_GENERIC_VER_RE` `\A...\Z`.
        self.assertIsNone(self._AR_GENERIC_VER_RE.search("0.2.0\n"))
        self.assertIsNotNone(self._AR_GENERIC_VER_RE.search("0.2.0"))
        for label, bad_pin_yaml in (
            (
                "unicode_digits_version",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                        "        with:",
                        "          version: '\u0665\u0669\u0663.0.0'",
                        f"      - uses: google-github-actions/auth@{sha_b}",
                    ]
                ),
            ),
            (
                "sha_41_hex_chars",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}a",
                        "        with:",
                        "          version: '593.0.0'",
                        f"      - uses: google-github-actions/auth@{sha_b}",
                    ]
                ),
            ),
            (
                "folded_clip_uses_trailing_nl",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        "      - uses: >",
                        f"          google-github-actions/setup-gcloud@{sha_a}",
                        "        with:",
                        "          version: '593.0.0'",
                        f"      - uses: google-github-actions/auth@{sha_b}",
                    ]
                ),
            ),
        ):
            with self.subTest(strict_pin=label):
                with self.assertRaises(AssertionError):
                    self._assert_setup_gcloud_pinned_precedes_auth(
                        self._parse_release_steps(bad_pin_yaml)
                    )

    def test_parser_tab_prefixed_next_line_uses_and_later_key_unsupported_yaml(self):
        sha_a = "a" * 40
        sha_b = "b" * 40

        # 1. Next-line quoted `uses:` with space indentation + tab separation parses cleanly,
        #    while `needs: [...]`, `${{ ... }}`, tab-prefixed comments, and tabbed `run: |` lines work.
        tab_next_line_ok = "\n".join(
            [
                "jobs:",
                "  release:",
                "    needs: [verify, build]",
                "    if: ${{ always() }}",
                "\t# tab-prefixed comment must not truncate release job",
                "    steps:",
                "      - uses:",
                f'          \t"google-github-actions/setup-gcloud@{sha_a}"  # pinned',
                "        with:",
                "          version: '593.0.0'",
                "      - uses:",
                f"          \t'google-github-actions/auth@{sha_b}'",
                "      - name: Tabbed run block",
                "        run: |-",
                "          \techo ok",
            ]
        )
        steps_ok = self._parse_release_steps(tab_next_line_ok)
        self.assertEqual(
            steps_ok[0]["uses"], f"google-github-actions/setup-gcloud@{sha_a}"
        )
        self.assertEqual(
            steps_ok[1]["uses"], f"google-github-actions/auth@{sha_b}"
        )
        self.assertEqual(steps_ok[2]["run"], "\techo ok")
        self._assert_setup_gcloud_pinned_precedes_auth(steps_ok)

        # Next-line quoted `uses:` with space+tab prefix still preserves `\n` escape (rejected by SHA check).
        tab_next_line_nl = "\n".join(
            [
                "jobs:",
                "  release:",
                "    steps:",
                "      - uses:",
                f'          \t"google-github-actions/setup-gcloud@{sha_a}\\n"',
                "        with:",
                "          version: '593.0.0'",
                f"      - uses: google-github-actions/auth@{sha_b}",
            ]
        )
        steps_tab_nl = self._parse_release_steps(tab_next_line_nl)
        self.assertEqual(
            steps_tab_nl[0]["uses"],
            f"google-github-actions/setup-gcloud@{sha_a}\n",
        )
        with self.assertRaises(AssertionError):
            self._assert_setup_gcloud_pinned_precedes_auth(steps_tab_nl)

        # Unclosed quote, alias/anchor after space+tab, and illegal tab indentation fail closed.
        for label, bad_tab_yaml in (
            (
                "tab_prefixed_unclosed_quote",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        "      - uses:",
                        f'          \t"google-github-actions/setup-gcloud@{sha_a}',
                    ]
                ),
            ),
            (
                "tab_prefixed_alias_uses",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        "      - uses:",
                        "          \t*sdk_action",
                    ]
                ),
            ),
            (
                "tab_indent_col0_next_line_uses",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        "      - uses:",
                        f'\t"google-github-actions/setup-gcloud@{sha_a}"',
                    ]
                ),
            ),
            (
                "tab_indent_at_key_indent_next_line_uses",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        "      - uses:",
                        f'        \t"google-github-actions/setup-gcloud@{sha_a}"',
                    ]
                ),
            ),
            (
                "tab_indent_step_key_col0",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        "      - name: step1",
                        f"\tuses: google-github-actions/setup-gcloud@{sha_a}",
                    ]
                ),
            ),
        ):
            with self.subTest(tab_uses=label):
                with self.assertRaises(AssertionError):
                    self._parse_release_steps(bad_tab_yaml)

        # 2. Unsupported YAML syntax (`{`, `[`, `&`, `*`, `!`) and merge keys (`<<:`)
        #    on later keys of a step, inside `with:`, or on `jobs:` / `release:` fail closed.
        for label, bad_later_yaml in (
            (
                "later_key_anchor_flow_map",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        "      - name: step1",
                        f"        &dup {{ uses: 'google-github-actions/setup-gcloud@{sha_a}' }}",
                    ]
                ),
            ),
            (
                "later_key_merge",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        "      - name: step1",
                        "        <<: *anchored_step",
                    ]
                ),
            ),
            (
                "later_key_quoted_merge",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        "      - name: step1",
                        "        '<<': *anchored_step",
                    ]
                ),
            ),
            (
                "later_key_tag",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        "      - name: step1",
                        f"        !tag uses: 'google-github-actions/setup-gcloud@{sha_a}'",
                    ]
                ),
            ),
            (
                "later_key_alias",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        "      - name: step1",
                        "        *step_alias",
                    ]
                ),
            ),
            (
                "later_key_flow_map",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        "      - name: step1",
                        f"        {{ uses: 'google-github-actions/setup-gcloud@{sha_a}' }}",
                    ]
                ),
            ),
            (
                "with_later_key_merge",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                        "        with:",
                        "          project_id: demo",
                        "          <<: *with_anchor",
                    ]
                ),
            ),
            (
                "with_later_key_anchor",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                        "        with:",
                        "          project_id: demo",
                        "          &bad version: '593.0.0'",
                    ]
                ),
            ),
            (
                "release_job_merge_before_steps",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    <<: *release_template",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                    ]
                ),
            ),
            (
                "release_job_merge_after_steps",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                        "    <<: *release_template",
                    ]
                ),
            ),
            (
                "jobs_level_merge_before_release",
                "\n".join(
                    [
                        "jobs:",
                        "  <<: *jobs_template",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                    ]
                ),
            ),
            (
                "jobs_level_merge_after_release",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                        "  <<: *jobs_template",
                    ]
                ),
            ),
        ):
            with self.subTest(later_key_yaml=label):
                with self.assertRaises(AssertionError):
                    self._parse_release_steps(bad_later_yaml)

    def test_parser_jobs_tokens_root_and_mid_indent_tabs_and_spaced_keys(self):
        sha_a = "a" * 40
        sha_b = "b" * 40

        # 1. Positive: root tab-prefixed comment, tabbed env block scalar with indented
        #    `---`/`...` lines, sibling jobs with `{ ... }`, `---`/`...`, and tabs inside
        #    `run: |`, and spaced unquoted keys (`key :`) all parse cleanly without false positives.
        valid_yaml = "\n".join(
            [
                "\t# root comment after tab",
                "env:",
                "  SCRIPT: |",
                "    ---",
                "    ...",
                "    \techo root_env_tab",
                "jobs :",
                "  verify:",
                "    steps:",
                "      - run: |",
                "          ---",
                "          ...",
                "          { echo pre_release_brace; }",
                "          \techo pre_release_tab",
                "  release :",
                "    steps :",
                f"      - uses : google-github-actions/setup-gcloud@{sha_a}",
                "        with :",
                "          version : '593.0.0'",
                f"      - uses\t: google-github-actions/auth@{sha_b}",
                "      - run : |-",
                "          ---",
                "          ...",
                "          \techo spaced_run_key",
                "  publish:",
                "    steps:",
                "      - run: |",
                "          ---",
                "          ...",
                "          { echo post_release_brace; }",
                "          \techo post_release_tab",
            ]
        )
        valid_steps = self._parse_release_steps(valid_yaml)
        self._assert_setup_gcloud_pinned_precedes_auth(valid_steps)
        self.assertEqual(valid_steps[2]["run"], "---\n...\n\techo spaced_run_key")
        # Ensure spaced key matching does not false-match keys that only share a prefix.
        self.assertIsNone(self._match_mapping_key("uses_extra : foo", "uses"))
        self.assertIsNone(self._match_mapping_key("<<:nospace", "<<"))

        # 2. Negative: jobs-level unsupported tokens (before & after release),
        #    post-release tabs, root tabs, indented & tab-prefixed doc markers,
        #    mid-indent tabs across all blocks, and spaced merge keys (`<< :`, `<<\t:`)
        #    all fail closed with the specific expected error (valid trailing blocks
        #    ensure no pre-header case can pass via a missing-block error).
        for label, bad_yaml, expected_err_re in (
            (
                "jobs_pre_release_anchor",
                "\n".join(
                    [
                        "jobs:",
                        "  &dup verify:",
                        "    steps:",
                        "      - run: echo ok",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                    ]
                ),
                r"unsupported flow/anchor/tag/alias YAML syntax in jobs: '&dup verify:'",
            ),
            (
                "jobs_pre_release_tag",
                "\n".join(
                    [
                        "jobs:",
                        "  !!str verify:",
                        "    steps:",
                        "      - run: echo ok",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                    ]
                ),
                r"unsupported flow/anchor/tag/alias YAML syntax in jobs: '!!str verify:'",
            ),
            (
                "jobs_pre_release_alias",
                "\n".join(
                    [
                        "jobs:",
                        "  *shared_job",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                    ]
                ),
                r"unsupported flow/anchor/tag/alias YAML syntax in jobs: '\*shared_job'",
            ),
            (
                "jobs_pre_release_flow_map",
                "\n".join(
                    [
                        "jobs:",
                        "  { verify: {} }",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                    ]
                ),
                r"unsupported flow/anchor/tag/alias YAML syntax in jobs: '\{ verify: \{\} \}'",
            ),
            (
                "jobs_pre_release_mid_indent_tab",
                "\n".join(
                    [
                        "jobs:",
                        "    verify:",
                        "      steps:",
                        "        - run: echo ok",
                        "   \tbad_job:",
                        "    release:",
                        "      steps:",
                        f"        - uses: google-github-actions/setup-gcloud@{sha_a}",
                    ]
                ),
                r"unsupported tab indentation in jobs: '   \\tbad_job:'",
            ),
            (
                "jobs_post_release_anchor",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                        "  &dup publish:",
                        "    steps:",
                        "      - run: echo ok",
                    ]
                ),
                r"unsupported flow/anchor/tag/alias YAML syntax in jobs: '&dup publish:'",
            ),
            (
                "jobs_post_release_alias",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                        "  *post_job_alias",
                    ]
                ),
                r"unsupported flow/anchor/tag/alias YAML syntax in jobs: '\*post_job_alias'",
            ),
            (
                "jobs_post_release_mid_indent_tab",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                        "  publish:",
                        "    steps:",
                        "      - run: echo ok",
                        " \tbad_job:",
                    ]
                ),
                r"unsupported tab indentation in jobs: ' \\tbad_job:'",
            ),
            (
                "jobs_post_release_col0_tab",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                        "  publish:",
                        "    steps:",
                        "      - run: echo ok",
                        "\tbad_root:",
                    ]
                ),
                r"unsupported tab indentation in jobs: '\\tbad_root:'",
            ),
            (
                "jobs_post_release_sibling_indent_tab",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                        "  publish:",
                        "    steps:",
                        "      - run: echo ok",
                        "  \tbad_sibling:",
                    ]
                ),
                r"unsupported tab indentation in jobs: '  \\tbad_sibling:'",
            ),
            (
                "root_tab_before_jobs_first_line",
                "\n".join(
                    [
                        "\tjobs:",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                    ]
                ),
                r"unsupported tab indentation in root: '\\tjobs:'",
            ),
            (
                "root_tab_before_jobs_after_name",
                "\n".join(
                    [
                        "name: Release",
                        "\tjobs:",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                    ]
                ),
                r"unsupported tab indentation in root: '\\tjobs:'",
            ),
            (
                "root_tab_prefixed_doc_start_marker",
                "\n".join(
                    [
                        "\t---",
                        "jobs:",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                    ]
                ),
                r"unsupported tab indentation in root: '\\t---'",
            ),
            (
                "root_tab_prefixed_doc_end_marker",
                "\n".join(
                    [
                        "\t...",
                        "jobs:",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                    ]
                ),
                r"unsupported tab indentation in root: '\\t\.\.\.'",
            ),
            (
                "indented_root_mid_indent_tab",
                "\n".join(
                    [
                        "  name: Release",
                        " \tbad_root: 1",
                        "  jobs:",
                        "    release:",
                        "      steps:",
                        f"        - uses: google-github-actions/setup-gcloud@{sha_a}",
                    ]
                ),
                r"unsupported tab indentation in root: ' \\tbad_root: 1'",
            ),
            (
                "mid_indent_tab_in_release_job_before_steps",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    needs: [verify, build]",
                        "   \tneeds_extra: true",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                    ]
                ),
                r"unsupported tab indentation in release job: '   \\tneeds_extra: true'",
            ),
            (
                "mid_indent_tab_first_line_under_steps",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        f"   \t- uses: google-github-actions/setup-gcloud@{sha_a}",
                        f"      - uses: google-github-actions/auth@{sha_b}",
                    ]
                ),
                r"unsupported tab indentation in release steps: '   \\t- uses:",
            ),
            (
                "mid_indent_tab_between_steps",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                        f"     \t- uses: google-github-actions/auth@{sha_b}",
                    ]
                ),
                r"unsupported tab indentation in release steps: '     \\t- uses:",
            ),
            (
                "mid_indent_tab_after_steps_in_release_job",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                        "    outputs:",
                        "      ver: 1",
                        "   \textra: 1",
                    ]
                ),
                r"unsupported tab indentation in release job: '   \\textra: 1'",
            ),
            (
                "mid_indent_tab_in_with_block",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                        "        with:",
                        "          project_id: demo",
                        "         \tversion: '593.0.0'",
                    ]
                ),
                r'unsupported tab indentation in with: "         \\tversion:',
            ),
            (
                "spaced_merge_key_in_step",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        "      - name: step1",
                        "        << : *anchored_step",
                    ]
                ),
                r"unsupported YAML merge key '<<:' in release steps: '<< : \*anchored_step'",
            ),
            (
                "tab_spaced_merge_key_in_with",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                        "        with:",
                        "          <<\t: *with_anchor",
                    ]
                ),
                r"unsupported YAML merge key '<<:' in with: '<<\\t: \*with_anchor'",
            ),
            (
                "spaced_merge_key_in_jobs",
                "\n".join(
                    [
                        "jobs:",
                        "  << : *jobs_template",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                    ]
                ),
                r"unsupported YAML merge key '<<:' in jobs: '<< : \*jobs_template'",
            ),
            (
                "spaced_merge_key_in_release_job",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    << : *release_template",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                    ]
                ),
                r"unsupported YAML merge key '<<:' in release job: '<< : \*release_template'",
            ),
            (
                "space_indented_doc_start_before_col0_jobs",
                "\n".join(
                    [
                        "  ---",
                        "jobs:",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                    ]
                ),
                r"unsupported indented YAML document marker at root: '  ---'",
            ),
            (
                "space_indented_doc_end_before_col0_jobs",
                "\n".join(
                    [
                        "  ...",
                        "jobs:",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                    ]
                ),
                r"unsupported indented YAML document marker at root: '  \.\.\.'",
            ),
            (
                "space_indented_doc_start_before_indented_jobs",
                "\n".join(
                    [
                        "  ---",
                        "  jobs:",
                        "    release:",
                        "      steps:",
                        f"        - uses: google-github-actions/setup-gcloud@{sha_a}",
                    ]
                ),
                r"unsupported indented YAML document marker at root: '  ---'",
            ),
            (
                "space_indented_doc_end_before_indented_jobs",
                "\n".join(
                    [
                        "  ...",
                        "  jobs:",
                        "    release:",
                        "      steps:",
                        f"        - uses: google-github-actions/setup-gcloud@{sha_a}",
                    ]
                ),
                r"unsupported indented YAML document marker at root: '  \.\.\.'",
            ),
            (
                "space_indented_doc_start_less_than_root_indent",
                "\n".join(
                    [
                        "  name: Release",
                        " ---",
                        "  jobs:",
                        "    release:",
                        "      steps:",
                        f"        - uses: google-github-actions/setup-gcloud@{sha_a}",
                    ]
                ),
                r"unsupported indented YAML document marker at root: ' ---'",
            ),
            (
                "space_indented_doc_start_comment_less_than_root_indent",
                "\n".join(
                    [
                        "  name: Release",
                        " --- # comment",
                        "  jobs:",
                        "    release:",
                        "      steps:",
                        f"        - uses: google-github-actions/setup-gcloud@{sha_a}",
                    ]
                ),
                r"unsupported indented YAML document marker at root: ' --- # comment'",
            ),
            (
                "space_indented_doc_end_less_than_root_indent",
                "\n".join(
                    [
                        "  name: Release",
                        " ...",
                        "  jobs:",
                        "    release:",
                        "      steps:",
                        f"        - uses: google-github-actions/setup-gcloud@{sha_a}",
                    ]
                ),
                r"unsupported indented YAML document marker at root: ' \.\.\.'",
            ),
            (
                "jobs_pre_release_col0_tab",
                "\n".join(
                    [
                        "jobs:",
                        "  verify:",
                        "    steps:",
                        "      - run: echo ok",
                        "\tbad_root:",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                    ]
                ),
                r"unsupported tab indentation in jobs: '\\tbad_root:'",
            ),
            (
                "jobs_first_child_tab",
                "\n".join(
                    [
                        "jobs:",
                        "  \tverify:",
                        "    steps:",
                        "      - run: echo ok",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                    ]
                ),
                r"unsupported tab indentation in jobs: '  \\tverify:'",
            ),
            (
                "release_job_end_scan_tab",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                        "  \tbad_in_release:",
                    ]
                ),
                r"unsupported tab indentation in release job: '  \\tbad_in_release:'",
            ),
            (
                "release_job_first_child_tab",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    \tneeds: [verify]",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                    ]
                ),
                r"unsupported tab indentation in release job: '    \\tneeds: \[verify\]'",
            ),
            (
                "plain_uses_tab_after_value",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                        "        \tname: after_uses",
                    ]
                ),
                r"unsupported tab indentation in uses: '        \\tname: after_uses'",
            ),
            (
                "bare_step_first_key_tab",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        "      -",
                        f"        \tuses: google-github-actions/setup-gcloud@{sha_a}",
                    ]
                ),
                r"unsupported tab indentation in release step: '        \\tuses:",
            ),
            (
                "leaving_with_tab",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                        "        with:",
                        "          version: '593.0.0'",
                        "       \tname: after_with",
                    ]
                ),
                r"unsupported tab indentation in with: '       \\tname: after_with'",
            ),
            (
                "with_first_child_tab",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        f"      - uses: google-github-actions/setup-gcloud@{sha_a}",
                        "        with:",
                        "          \tversion: '593.0.0'",
                    ]
                ),
                r'unsupported tab indentation in with: "          \\tversion:',
            ),
            (
                "later_step_key_mid_indent_tab",
                "\n".join(
                    [
                        "jobs:",
                        "  release:",
                        "    steps:",
                        "      - name: step1",
                        f"       \tuses: google-github-actions/setup-gcloud@{sha_a}",
                    ]
                ),
                r"unsupported tab indentation in release step: '       \\tuses:",
            ),
        ):
            with self.subTest(case=label):
                with self.assertRaisesRegex(AssertionError, expected_err_re):
                    self._parse_release_steps(bad_yaml)


if __name__ == "__main__":
    unittest.main()
