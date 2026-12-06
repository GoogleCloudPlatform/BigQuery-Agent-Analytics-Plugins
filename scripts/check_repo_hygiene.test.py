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

"""Unit tests for scripts/check_repo_hygiene.py.

Uses only the Python standard library (unittest, tempfile, subprocess,
json, pathlib) so the test runs on any Python 3.9+ without pip installs.

Each test builds a minimal throwaway git repository, runs the check against
it, and asserts on the exit code and output. Both the clean case and every
deliberate failure mode are covered.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import math
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

# Load the module by path so the test file does not need a package context.
_MOD_PATH = Path(__file__).resolve().parent.parent / "scripts" / "check_repo_hygiene.py"
_spec = importlib.util.spec_from_file_location("check_repo_hygiene", _MOD_PATH)
check_repo_hygiene = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check_repo_hygiene)


_APACHE_HEADER = """\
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
"""


def _git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(root), *args],
        capture_output=True, text=True, check=True,
    ).stdout


def _make_repo(files: dict[str, str]) -> Path:
    """Create a throwaway git repo with the given {relpath: content} files."""
    root = Path(tempfile.mkdtemp(prefix="hygiene_test_"))
    _git(root, "init", "--quiet")
    _git(root, "config", "user.email", "test@example.com")
    _git(root, "config", "user.name", "Test")
    for relpath, content in files.items():
        path = root / relpath
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        if relpath.endswith(".sh"):
            os.chmod(path, 0o755)
    _git(root, "add", "-A")
    _git(root, "commit", "--quiet", "-m", "init")
    return root


def _run_check(root: Path) -> tuple[int, str]:
    """Run the hygiene check against *root* and return (exit_code, output)."""
    result = subprocess.run(
        [sys.executable, str(_MOD_PATH), str(root)],
        capture_output=True, text=True,
    )
    return result.returncode, (result.stdout + result.stderr)


# Minimal valid catalog + plugin that passes the catalog check.
_VALID_CATALOG = {
    "name": "test-marketplace",
    "owner": {"name": "Test"},
    "plugins": [
        {
            "name": "test-plugin",
            "description": "A test plugin.",
            "version": "0.1.0",
            "source": "./plugins/test_plugin",
            "homepage": "https://example.com",
            "repository": "https://example.com",
            "license": "Apache-2.0",
        }
    ],
}

_VALID_MANIFEST = {
    "name": "test-plugin",
    "version": "0.1.0",
    "homepage": "https://example.com",
    "repository": "https://example.com",
    "license": "Apache-2.0",
}

_VALID_README = """\
# Test Plugin

A test plugin. See [details](plugins/test_plugin/SUBREADME.md) for more.
"""

_VALID_SUBREADME = "# Details\n\nMore info.\n"


def _clean_repo() -> dict[str, str]:
    """Files for a repo that passes every check."""
    return {
        ".claude-plugin/marketplace.json": json.dumps(_VALID_CATALOG, indent=2),
        "plugins/test_plugin/.claude-plugin/plugin.json": json.dumps(
            _VALID_MANIFEST, indent=2
        ),
        "README.md": _VALID_README,
        "plugins/test_plugin/SUBREADME.md": _VALID_SUBREADME,
        "scripts/check.py": _APACHE_HEADER + '"""doc"""\nprint("ok")\n',
        "hooks/hook.sh": _APACHE_HEADER + "echo ok\n",
    }


class TestCleanRepo(unittest.TestCase):
    """A clean repo passes with exit 0."""

    def test_clean(self):
        root = _make_repo(_clean_repo())
        code, output = _run_check(root)
        self.assertEqual(code, 0, output)
        self.assertIn("ok -", output)


class TestCatalogMismatch(unittest.TestCase):
    """Deliberate failure: catalog entry and manifest disagree on version."""

    def test_version_mismatch(self):
        files = _clean_repo()
        manifest = json.loads(files["plugins/test_plugin/.claude-plugin/plugin.json"])
        manifest["version"] = "0.2.0"
        files["plugins/test_plugin/.claude-plugin/plugin.json"] = json.dumps(
            manifest, indent=2
        )
        root = _make_repo(files)
        code, output = _run_check(root)
        self.assertEqual(code, 1, output)
        self.assertIn("version", output.lower())


class TestInvalidJSON(unittest.TestCase):
    """Deliberate failure: a tracked .json file does not parse."""

    def test_invalid_json(self):
        files = _clean_repo()
        files["broken.json"] = "{not valid json"
        root = _make_repo(files)
        code, output = _run_check(root)
        self.assertEqual(code, 1, output)
        self.assertIn("invalid json", output.lower())


class TestBrokenMarkdownLink(unittest.TestCase):
    """Deliberate failure: a relative Markdown link points at a missing file."""

    def test_broken_link(self):
        files = _clean_repo()
        files["README.md"] = "# Test\n\nSee [missing](does-not-exist.md).\n"
        root = _make_repo(files)
        code, output = _run_check(root)
        self.assertEqual(code, 1, output)
        self.assertIn("broken link", output.lower())

    def test_broken_anchor(self):
        files = _clean_repo()
        files["README.md"] = (
            "# Test\n\nSee [details]"
            "(plugins/test_plugin/SUBREADME.md#no-such-anchor).\n"
        )
        root = _make_repo(files)
        code, output = _run_check(root)
        self.assertEqual(code, 1, output)
        self.assertIn("no heading", output.lower())


class TestStaleReference(unittest.TestCase):
    """Deliberate failure: a file refers to the old personal repository."""

    # The stale reference is assembled at runtime so the check does not
    # flag this test file itself.
    _STALE_NEEDLE = "haiyuan" + "-eng-google"
    _STALE_NEEDLE_2 = "bigquery" + "_agent_analytics_skill"

    def test_stale_ref(self):
        files = _clean_repo()
        files["scripts/check.py"] = (
            _APACHE_HEADER
            + '"""doc"""\n# See ' + self._STALE_NEEDLE
            + "/" + self._STALE_NEEDLE_2 + '\nprint("ok")\n'
        )
        root = _make_repo(files)
        code, output = _run_check(root)
        self.assertEqual(code, 1, output)
        self.assertIn(self._STALE_NEEDLE, output)


class TestShellSyntax(unittest.TestCase):
    """Deliberate failure: a shell script fails bash -n."""

    def test_bad_shell(self):
        files = _clean_repo()
        files["hooks/bad.sh"] = _APACHE_HEADER + "if [ -f ]; then\n  echo broken\n"
        root = _make_repo(files)
        code, output = _run_check(root)
        self.assertEqual(code, 1, output)
        self.assertIn("bash -n failed", output)


class TestWorkingNotes(unittest.TestCase):
    """Deliberate failure: intent.md, plan.md, or spec.md committed."""

    def test_intent_md(self):
        files = _clean_repo()
        files["intent.md"] = "# Intent\n\nWorking note.\n"
        root = _make_repo(files)
        code, output = _run_check(root)
        self.assertEqual(code, 1, output)
        self.assertIn("working note", output.lower())

    def test_plan_md(self):
        files = _clean_repo()
        files["plan.md"] = "# Plan\n\nWorking note.\n"
        root = _make_repo(files)
        code, output = _run_check(root)
        self.assertEqual(code, 1, output)
        self.assertIn("working note", output.lower())

    def test_spec_md(self):
        files = _clean_repo()
        files["spec.md"] = "# Spec\n\nWorking note.\n"
        root = _make_repo(files)
        code, output = _run_check(root)
        self.assertEqual(code, 1, output)
        self.assertIn("working note", output.lower())

    def test_case_insensitive(self):
        files = _clean_repo()
        files["INTENT.md"] = "# Intent\n\nWorking note.\n"
        root = _make_repo(files)
        code, output = _run_check(root)
        self.assertEqual(code, 1, output)
        self.assertIn("working note", output.lower())


class TestMissingLicenseHeader(unittest.TestCase):
    """Deliberate failure: a source/script/workflow file lacks the Apache header."""

    def test_missing_py_header(self):
        files = _clean_repo()
        files["scripts/no_header.py"] = 'print("no header")\n'
        root = _make_repo(files)
        code, output = _run_check(root)
        self.assertEqual(code, 1, output)
        self.assertIn("license header", output.lower())

    def test_missing_sh_header(self):
        files = _clean_repo()
        files["hooks/no_header.sh"] = "echo no header\n"
        root = _make_repo(files)
        code, output = _run_check(root)
        self.assertEqual(code, 1, output)
        self.assertIn("license header", output.lower())

    def test_missing_workflow_header(self):
        files = _clean_repo()
        files[".github/workflows/ci.yml"] = (
            "name: CI\non:\n  push:\n    branches: [main]\n"
        )
        root = _make_repo(files)
        code, output = _run_check(root)
        self.assertEqual(code, 1, output)
        self.assertIn("license header", output.lower())

    def test_missing_ts_header(self):
        files = _clean_repo()
        files["src/index.ts"] = 'export const x = 1;\n'
        root = _make_repo(files)
        code, output = _run_check(root)
        self.assertEqual(code, 1, output)
        self.assertIn("license header", output.lower())


class TestHasLicenseHeader(unittest.TestCase):
    """A file with the Apache header passes the check."""

    def test_python_with_header(self):
        files = _clean_repo()
        files["scripts/with_header.py"] = _APACHE_HEADER + 'print("ok")\n'
        root = _make_repo(files)
        code, output = _run_check(root)
        self.assertEqual(code, 0, output)

    def test_workflow_with_header(self):
        files = _clean_repo()
        files[".github/workflows/ci.yml"] = _APACHE_HEADER + "name: CI\n"
        root = _make_repo(files)
        code, output = _run_check(root)
        self.assertEqual(code, 0, output)


class TestRenovateRuntimePins(unittest.TestCase):
    """Verify renovate.json disables python, node, and ubuntu runtime pins
    under the github-actions manager without relying on allowedVersions.

    Renovate's python-version and node-version datasources do not support
    range-based allowedVersions, so allowedVersions like "<3.15" or "<24"
    are silently ignored and updates queue in the Dependency Dashboard.
    The only reliable suppression is enabled:false under matchManagers
    github-actions.  See:
    https://github.com/GoogleCloudPlatform/BigQuery-Agent-Analytics-Plugins/issues/5
    """

    _RENOVATE_PATH = (
        Path(__file__).resolve().parent.parent / "renovate.json"
    )

    _WORKFLOWS_DIR = (
        Path(__file__).resolve().parent.parent / ".github" / "workflows"
    )

    def _assert_helpers_pinGitHubActionDigests_active(self, data: dict) -> None:
        """Assert helpers:pinGitHubActionDigests is active and not stripped by ignorePresets."""
        self.assertIn("extends", data, "renovate.json must have an extends array")
        self.assertIsInstance(
            data["extends"], list, "renovate.json extends must be a list"
        )
        self.assertIn(
            "helpers:pinGitHubActionDigests",
            data["extends"],
            "helpers:pinGitHubActionDigests must be in extends",
        )
        self._assert_top_level_presets_safe(data)

    def test_helpers_pinGitHubActionDigests_in_extends(self):
        """helpers:pinGitHubActionDigests must remain in extends so
        GitHub Actions (actions/*) are still SHA-pinned."""
        data = json.loads(self._RENOVATE_PATH.read_text(encoding="utf-8"))
        self._assert_helpers_pinGitHubActionDigests_active(data)

    def test_dependencyDashboardAutoclose_is_true(self):
        """dependencyDashboardAutoclose must be True so Renovate
        automatically closes the Dependency Dashboard (Issue #5) when
        there are zero pending or blocked updates."""
        data = json.loads(self._RENOVATE_PATH.read_text(encoding="utf-8"))
        self.assertTrue(
            data.get("dependencyDashboardAutoclose") is True,
            "dependencyDashboardAutoclose must be True in renovate.json so "
            "the Dependency Dashboard auto-closes when no updates are pending",
        )

    # Renovate records workflow runtime pins as (depName, packageName, datasources).
    # Evaluating dep matchers against depName and package matchers against
    # packageName ensures combined rules such as
    # {matchDepNames: ["python"], matchPackageNames: ["actions/*"]} are caught.
    _PINNED_RUNTIME_RECORDS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
        ("python", "python", ("python-version",)),
        (
            "python",
            "actions/python-versions",
            ("github-releases", "github-tags", "python-version"),
        ),
        (
            "actions/python-versions",
            "actions/python-versions",
            ("github-releases", "github-tags"),
        ),
        ("node", "node", ("node-version",)),
        (
            "node",
            "actions/node-versions",
            ("github-releases", "github-tags", "node-version"),
        ),
        (
            "actions/node-versions",
            "actions/node-versions",
            ("github-releases", "github-tags"),
        ),
        ("ubuntu", "ubuntu", ("github-runners", "docker")),
    )

    _GITHUB_ACTIONS_DATASOURCES: tuple[str, ...] = (
        "github-tags",
        "github-releases",
        "git-refs",
        "docker",
        "github-runners",
        "python-version",
        "node-version",
        "pypi",
        "github-digest",
    )

    _GITHUB_ACTIONS_DEP_TYPES: tuple[str, ...] = (
        "action",
        "action-input",
        "uses-with",
        "github-runner",
    )

    _ALLOWED_TOP_LEVEL_EXTENDS = frozenset({
        "config:recommended",
        "helpers:pinGitHubActionDigests",
        ":semanticCommits",
    })

    _UPDATE_TYPE_BLOCKS: tuple[str, ...] = (
        "major",
        "minor",
        "patch",
        "digest",
        "pin",
        "pinDigest",
        "lockFileMaintenance",
        "replacement",
        "rollback",
    )

    _VULNERABILITY_ALERT_BLOCKS: tuple[str, ...] = (
        "vulnerabilityAlerts",
        "osvVulnerabilityAlerts",
    )

    _PACKAGE_OR_DEP_SELECTORS = frozenset({
        "matchPackageNames",
        "matchPackagePatterns",
        "matchDepNames",
        "matchDepPatterns",
    })

    _ALLOWED_SUPPRESSION_MATCHERS = frozenset({
        "matchManagers",
        "matchPackageNames",
        "matchPackagePatterns",
        "matchDepNames",
        "matchDepPatterns",
    })

    _EVALUATED_ACTION_MATCHERS = frozenset({
        "matchManagers",
        "excludeManagers",
        "matchDatasources",
        "excludeDatasources",
        "matchDepTypes",
        "excludeDepTypes",
        "matchFileNames",
        "excludeFileNames",
        "matchPackageNames",
        "excludePackageNames",
        "matchDepNames",
        "excludeDepNames",
        "matchPackagePatterns",
        "excludePackagePatterns",
        "matchDepPatterns",
        "excludeDepPatterns",
    })

    _LEGACY_MATCHER_KEYS = frozenset({
        "managers",
        "datasources",
        "packageNames",
        "packagePatterns",
        "depNames",
        "depPatterns",
        "depTypeList",
        "updateTypes",
        "paths",
        "fileNames",
        "sourceUrlPrefixes",
        "languages",
    })

    _DURATION_UNIT_HOURS: dict[str, float] = {
        "s": 1.0 / 3600.0,
        "sec": 1.0 / 3600.0,
        "secs": 1.0 / 3600.0,
        "second": 1.0 / 3600.0,
        "seconds": 1.0 / 3600.0,
        "m": 1.0 / 60.0,
        "min": 1.0 / 60.0,
        "mins": 1.0 / 60.0,
        "minute": 1.0 / 60.0,
        "minutes": 1.0 / 60.0,
        "h": 1.0,
        "hr": 1.0,
        "hrs": 1.0,
        "hour": 1.0,
        "hours": 1.0,
        "d": 24.0,
        "day": 24.0,
        "days": 24.0,
        "w": 7.0 * 24.0,
        "wk": 7.0 * 24.0,
        "wks": 7.0 * 24.0,
        "week": 7.0 * 24.0,
        "weeks": 7.0 * 24.0,
        "mo": 30.0 * 24.0,
        "month": 30.0 * 24.0,
        "months": 30.0 * 24.0,
        "y": 365.0 * 24.0,
        "yr": 365.0 * 24.0,
        "yrs": 365.0 * 24.0,
        "year": 365.0 * 24.0,
        "years": 365.0 * 24.0,
    }
    _DURATION_TOKEN_RE = re.compile(r"(\d+(?:\.\d+)?)\s*([a-z]+)")
    _DURATION_SEP_RE = re.compile(r"\s+")
    _EXTGLOB_RE = re.compile(r"[!@+*?]\(")

    @classmethod
    def _parse_release_age_hours(cls, age: object) -> float | None:
        """Parse a Renovate minimumReleaseAge duration string into hours.

        Supports standard (``'3 days'``), compact (``'72h'``, ``'3d'``), and
        space-separated composite durations (``'3 days 1 hour'``, ``'2d 24h'``),
        matching Renovate's parser (rejecting commas and ``and``).
        """
        if not isinstance(age, str):
            return None
        text = age.strip().lower()
        if not text:
            return None
        total = 0.0
        pos = 0
        length = len(text)
        while pos < length:
            match = cls._DURATION_TOKEN_RE.match(text, pos)
            if not match:
                return None
            unit_hours = cls._DURATION_UNIT_HOURS.get(match.group(2))
            if unit_hours is None:
                return None
            value = float(match.group(1))
            if not math.isfinite(value):
                return None
            total += value * unit_hours
            pos = match.end()
            if pos < length:
                sep = cls._DURATION_SEP_RE.match(text, pos)
                if sep is None:
                    return None
                pos = sep.end()
                if pos >= length:
                    return None
        return total

    @staticmethod
    def _parse_stability_days_hours(days: object) -> float | None:
        """Parse Renovate's migrated ``stabilityDays`` numeric option into hours."""
        if isinstance(days, bool) or not isinstance(days, (int, float)):
            return None
        if not math.isfinite(days) or days < 0:
            return None
        return float(days) * 24.0

    @classmethod
    def _extract_rule_release_age_hours(cls, rule: dict) -> float | None:
        """Return effective release age in hours for a rule's age keys, or None if invalid/absent."""
        has_min = "minimumReleaseAge" in rule
        has_stab = "stabilityDays" in rule
        if not has_min and not has_stab:
            return None
        ages: list[float] = []
        if has_min:
            min_age = cls._parse_release_age_hours(rule["minimumReleaseAge"])
            if min_age is None:
                return None
            ages.append(min_age)
        if has_stab:
            stab_age = cls._parse_stability_days_hours(rule["stabilityDays"])
            if stab_age is None:
                return None
            ages.append(stab_age)
        return min(ages)

    @classmethod
    def _expand_braces(
        cls, pattern: str, *, _max_expansions: int = 256
    ) -> list[str] | None:
        """Expand Renovate/micromatch ``{a,b}`` brace groups, or return None on
        unbalanced braces, brace ranges, or excessive expansion (fail closed)."""
        if "{" not in pattern and "}" not in pattern:
            return [pattern]

        open_idx = -1
        close_idx = -1
        depth = 0
        comma_indices: list[int] = []
        escaped = False
        for i, ch in enumerate(pattern):
            if escaped:
                escaped = False
                continue
            if ch == "\\":
                escaped = True
                continue
            if ch == "{":
                if depth == 0 and open_idx == -1:
                    open_idx = i
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth < 0:
                    return None
                if depth == 0 and open_idx != -1 and close_idx == -1:
                    close_idx = i
                    break
            elif ch == "," and depth == 1 and open_idx != -1 and close_idx == -1:
                comma_indices.append(i)

        if depth != 0:
            return None
        if open_idx == -1:
            return [pattern]

        prefix = pattern[:open_idx]
        body = pattern[open_idx + 1 : close_idx]
        suffix = pattern[close_idx + 1 :]

        if not comma_indices:
            if ".." in body:
                return None
            body_expansions = cls._expand_braces(
                body, _max_expansions=_max_expansions
            )
            if body_expansions is None:
                return None
            rest = cls._expand_braces(suffix, _max_expansions=_max_expansions)
            if rest is None:
                return None
            combined: list[str] = []
            for expanded_body in body_expansions:
                for tail in rest:
                    combined.append(f"{prefix}{{{expanded_body}}}{tail}")
                    if len(combined) > _max_expansions:
                        return None
            return combined

        alts: list[str] = []
        start = open_idx + 1
        for c_idx in comma_indices:
            alts.append(pattern[start:c_idx])
            start = c_idx + 1
        alts.append(pattern[start:close_idx])

        suffix_expansions = cls._expand_braces(
            suffix, _max_expansions=_max_expansions
        )
        if suffix_expansions is None:
            return None

        results: list[str] = []
        for alt in alts:
            alt_expansions = cls._expand_braces(
                alt, _max_expansions=_max_expansions
            )
            if alt_expansions is None:
                return None
            for expanded_alt in alt_expansions:
                for expanded_suffix in suffix_expansions:
                    results.append(f"{prefix}{expanded_alt}{expanded_suffix}")
                    if len(results) > _max_expansions:
                        return None
        return results

    @staticmethod
    def _compile_regex_literal(entry: str) -> tuple[bool, re.Pattern[str] | None]:
        """Parse a Renovate ``/pattern/`` or ``/pattern/i`` literal.

        Renovate only treats ``/.../`` and ``/.../i`` as regexes; other flags
        (e.g. ``/gi``) are not regexes in Renovate and fail closed here.
        """
        if not entry.startswith("/"):
            return False, None
        match = re.fullmatch(r"/(.+)/(i?)", entry, re.DOTALL)
        if not match:
            return True, None
        flags = re.IGNORECASE if match.group(2) == "i" else 0
        try:
            return True, re.compile(match.group(1), flags)
        except re.error:
            return True, None

    @classmethod
    def _has_unsafe_glob_syntax(cls, pattern: str) -> bool:
        """Return True for glob constructs where fnmatch diverges from Renovate/micromatch."""
        if "\\" in pattern or "[^" in pattern or cls._EXTGLOB_RE.search(pattern):
            return True
        idx = 0
        length = len(pattern)
        while idx < length:
            if pattern[idx] == "[":
                j = idx + 1
                if j < length and pattern[j] == "!":
                    j += 1
                if j < length and pattern[j] == "]":
                    j += 1
                close = pattern.find("]", j)
                if close == -1:
                    return True
                inner = pattern[idx + 1 : close]
                if "[" in inner:
                    return True
                idx = close + 1
            elif pattern[idx : idx + 2] == "**":
                at_seg_start = idx == 0 or pattern[idx - 1] == "/"
                at_seg_end = idx + 2 == length or pattern[idx + 2] == "/"
                if not (at_seg_start and at_seg_end):
                    return True
                idx += 2
            else:
                idx += 1
        return False

    @staticmethod
    def _glob_to_regex(
        glob: str, *, path_mode: bool = False, reject_root: bool = False
    ) -> re.Pattern[str] | None:
        """Convert a brace-expanded glob into a regex (single ``*`` stays within one segment)."""
        trailing_slash = False
        prefix_only = False
        if path_mode:
            while glob.startswith("./") or glob.startswith("/"):
                glob = glob[2:] if glob.startswith("./") else glob[1:]
            had_trailing_slash = glob.endswith("/")
            glob = glob.rstrip("/")
            if glob in ("", "."):
                if reject_root:
                    return None
                return re.compile(r"\A.*\Z", re.DOTALL | re.IGNORECASE)
            if had_trailing_slash and glob != "**" and not glob.endswith("/**"):
                trailing_slash = True
            elif not had_trailing_slash and not any(ch in glob for ch in "*?["):
                prefix_only = True
        elif reject_root and not glob:
            return None
        out: list[str] = [r"\A"]
        idx = 0
        length = len(glob)
        while idx < length:
            ch = glob[idx]
            if ch == "*":
                is_double = idx + 1 < length and glob[idx + 1] == "*"
                at_seg_start = idx == 0 or glob[idx - 1] == "/"
                if (
                    is_double
                    and at_seg_start
                    and idx + 2 < length
                    and glob[idx + 2] == "/"
                ):
                    out.append("(?:.*/)?")
                    idx += 3
                    continue
                if (
                    is_double and at_seg_start and idx + 2 == length
                ) or (not is_double and glob == "*"):
                    out.append(".*")
                    idx += 2 if is_double else 1
                    continue
                out.append("[^/]*")
                idx += 1
                continue
            if ch == "?":
                out.append("[^/]")
                idx += 1
                continue
            if ch == "[":
                scan = idx + 1
                if scan < length and glob[scan] == "!":
                    scan += 1
                if scan < length and glob[scan] == "]":
                    scan += 1
                end = glob.find("]", scan)
                if end == -1:
                    return None
                body = glob[idx + 1 : end]
                if body.startswith("!"):
                    body = "^" + body[1:]
                out.append("(?!/)" + "[" + body + "]")
                idx = end + 1
                continue
            out.append(re.escape(ch))
            idx += 1
        if trailing_slash:
            out.append("/.*")
        elif prefix_only:
            out.append("(?:/.*)?")
        out.append(r"\Z")
        try:
            return re.compile("".join(out), re.DOTALL | re.IGNORECASE)
        except re.error:
            return None

    @classmethod
    def _name_entry_matches(
        cls,
        entry: object,
        target: str,
        *,
        path_mode: bool = False,
        reject_root: bool = False,
    ) -> bool | None:
        """Match one Renovate matcher entry (glob/brace or /regex/[i]).

        Returns None when the pattern cannot be parsed safely (fail closed).
        """
        if not isinstance(entry, str):
            return None
        if path_mode and entry.startswith("/"):
            regex_match = re.fullmatch(r"/(.*)/(i?)", entry, re.DOTALL)
            if regex_match:
                body, flag = regex_match.groups()
                if not body:
                    return None
                is_regex, regex = cls._compile_regex_literal(entry)
                if is_regex and regex is not None:
                    return regex.search(target) is not None
                if flag or "**" not in body:
                    return None
        else:
            is_regex, regex = cls._compile_regex_literal(entry)
            if is_regex:
                if regex is None:
                    return None
                return regex.search(target) is not None
        expanded_list = cls._expand_braces(entry)
        if expanded_list is None:
            return None
        matched = False
        for expanded in expanded_list:
            if cls._has_unsafe_glob_syntax(expanded):
                return None
            glob_re = cls._glob_to_regex(
                expanded, path_mode=path_mode, reject_root=reject_root
            )
            if glob_re is None:
                return None
            if glob_re.match(target) is not None:
                matched = True
        return matched

    @classmethod
    def _name_list_matches(
        cls,
        entries: object,
        target: str,
        *,
        default_on_unknown: bool,
        path_mode: bool = False,
    ) -> bool:
        """Evaluate a Renovate matcher list with ``!`` negation, globs, braces, and regex."""
        if not isinstance(entries, list) or not entries:
            return default_on_unknown
        has_positive = any(
            not (isinstance(entry, str) and entry.startswith("!") and not entry.startswith("!("))
            for entry in entries
        )
        saw_pos_match = False
        saw_unknown = False
        saw_neg_match = False
        for entry in entries:
            if (
                isinstance(entry, str)
                and entry.startswith("!")
                and not entry.startswith("!(")
            ):
                neg_body = entry[1:]
                norm_body = neg_body
                if path_mode:
                    while norm_body.startswith("./") or norm_body.startswith("/"):
                        norm_body = (
                            norm_body[2:]
                            if norm_body.startswith("./")
                            else norm_body[1:]
                        )
                    norm_body = norm_body.rstrip("/")
                if (
                    not neg_body
                    or entry.startswith("!!")
                    or (path_mode and norm_body in ("", "."))
                ):
                    neg_match = None
                else:
                    neg_match = cls._name_entry_matches(
                        neg_body,
                        target,
                        path_mode=path_mode,
                        reject_root=True,
                    )
                if neg_match is True:
                    saw_neg_match = True
                elif neg_match is None:
                    saw_unknown = True
            else:
                pos_match = cls._name_entry_matches(
                    entry, target, path_mode=path_mode
                )
                if pos_match is True:
                    saw_pos_match = True
                elif pos_match is None:
                    saw_unknown = True
        if saw_unknown:
            return default_on_unknown
        if saw_neg_match:
            return False
        return True if not has_positive else saw_pos_match

    @classmethod
    def _pattern_list_matches(
        cls, patterns: object, target: str, *, default_on_unknown: bool
    ) -> bool:
        """Evaluate a Renovate regex pattern list against *target*."""
        if not isinstance(patterns, list) or not patterns:
            return default_on_unknown
        matched = False
        saw_unknown = False
        for pat in patterns:
            if not isinstance(pat, str) or pat.startswith("!"):
                saw_unknown = True
                continue
            is_regex, regex = cls._compile_regex_literal(pat)
            if is_regex:
                if regex is None:
                    saw_unknown = True
                elif regex.search(target) is not None:
                    matched = True
            else:
                try:
                    if re.search(pat, target) is not None:
                        matched = True
                except re.error:
                    saw_unknown = True
        return default_on_unknown if saw_unknown else matched

    @classmethod
    def _rule_matches_github_actions(
        cls, rule: dict, *, fail_closed_match: bool = True
    ) -> bool:
        """Return True when *rule* applies to the github-actions manager."""
        excluded = rule.get("excludeManagers")
        if excluded is not None and cls._name_list_matches(
            excluded, "github-actions", default_on_unknown=not fail_closed_match
        ):
            return False
        if "matchManagers" not in rule or rule["matchManagers"] is None:
            return True
        return cls._name_list_matches(
            rule["matchManagers"],
            "github-actions",
            default_on_unknown=fail_closed_match,
        )

    @classmethod
    def _rule_matches_datasources(
        cls,
        rule: dict,
        datasources: tuple[str, ...],
        *,
        fail_closed_match: bool = True,
    ) -> bool:
        """Return True when *rule* applies to at least one datasource in *datasources*."""
        excluded = rule.get("excludeDatasources")
        matched = rule.get("matchDatasources")
        for ds in datasources:
            if excluded is not None and cls._name_list_matches(
                excluded, ds, default_on_unknown=not fail_closed_match
            ):
                continue
            if matched is None or cls._name_list_matches(
                matched, ds, default_on_unknown=fail_closed_match
            ):
                return True
        return False

    @classmethod
    def _workflow_paths(cls) -> tuple[str, ...]:
        """Return repo-relative workflow paths under ``.github/workflows``."""
        paths = tuple(
            f".github/workflows/{p.name}"
            for p in sorted(cls._WORKFLOWS_DIR.iterdir())
            if p.is_file() and p.suffix in (".yml", ".yaml")
        )
        return paths or (".github/workflows/ci.yml",)

    @classmethod
    def _rule_matches_files(
        cls,
        rule: dict,
        file_paths: tuple[str, ...],
        *,
        fail_closed_match: bool = True,
    ) -> bool:
        """Return True when *rule* applies to at least one path in *file_paths*."""
        excluded = rule.get("excludeFileNames")
        matched = rule.get("matchFileNames")
        for fp in file_paths:
            if excluded is not None and cls._name_list_matches(
                excluded,
                fp,
                default_on_unknown=not fail_closed_match,
                path_mode=True,
            ):
                continue
            if matched is None or cls._name_list_matches(
                matched,
                fp,
                default_on_unknown=fail_closed_match,
                path_mode=True,
            ):
                return True
        return False

    @classmethod
    def _rule_matches_dep_types(
        cls,
        rule: dict,
        dep_types: tuple[str, ...],
        *,
        fail_closed_match: bool = True,
    ) -> bool:
        """Return True when *rule* applies to at least one depType in *dep_types*."""
        excluded = rule.get("excludeDepTypes")
        matched = rule.get("matchDepTypes")
        for dt in dep_types:
            if excluded is not None and cls._name_list_matches(
                excluded, dt, default_on_unknown=not fail_closed_match
            ):
                continue
            if matched is None or cls._name_list_matches(
                matched, dt, default_on_unknown=fail_closed_match
            ):
                return True
        return False

    @classmethod
    def _rule_matches_record(
        cls,
        rule: dict,
        dep_name: str,
        pkg_name: str,
        datasources: tuple[str, ...],
        *,
        dep_types: tuple[str, ...] | None = None,
        file_paths: tuple[str, ...] | None = None,
        fail_closed_match: bool = True,
    ) -> bool:
        """Return True when *rule* covers ``(dep_name, pkg_name, datasources, dep_types, file_paths)``."""
        if not cls._rule_matches_datasources(
            rule, datasources, fail_closed_match=fail_closed_match
        ):
            return False
        if dep_types is not None and not cls._rule_matches_dep_types(
            rule, dep_types, fail_closed_match=fail_closed_match
        ):
            return False
        if file_paths is not None and not cls._rule_matches_files(
            rule, file_paths, fail_closed_match=fail_closed_match
        ):
            return False
        excl_dep_names = rule.get("excludeDepNames")
        if excl_dep_names is not None and cls._name_list_matches(
            excl_dep_names, dep_name, default_on_unknown=not fail_closed_match
        ):
            return False
        excl_pkg_names = rule.get("excludePackageNames")
        if excl_pkg_names is not None and cls._name_list_matches(
            excl_pkg_names, pkg_name, default_on_unknown=not fail_closed_match
        ):
            return False
        excl_dep_patterns = rule.get("excludeDepPatterns")
        if excl_dep_patterns is not None and cls._pattern_list_matches(
            excl_dep_patterns, dep_name, default_on_unknown=not fail_closed_match
        ):
            return False
        excl_pkg_patterns = rule.get("excludePackagePatterns")
        if excl_pkg_patterns is not None and cls._pattern_list_matches(
            excl_pkg_patterns, pkg_name, default_on_unknown=not fail_closed_match
        ):
            return False

        match_dep_names = rule.get("matchDepNames")
        if match_dep_names is not None and not cls._name_list_matches(
            match_dep_names, dep_name, default_on_unknown=fail_closed_match
        ):
            return False
        match_pkg_names = rule.get("matchPackageNames")
        if match_pkg_names is not None and not cls._name_list_matches(
            match_pkg_names, pkg_name, default_on_unknown=fail_closed_match
        ):
            return False
        match_dep_patterns = rule.get("matchDepPatterns")
        if match_dep_patterns is not None and not cls._pattern_list_matches(
            match_dep_patterns, dep_name, default_on_unknown=fail_closed_match
        ):
            return False
        match_pkg_patterns = rule.get("matchPackagePatterns")
        if match_pkg_patterns is not None and not cls._pattern_list_matches(
            match_pkg_patterns, pkg_name, default_on_unknown=fail_closed_match
        ):
            return False
        return True

    @staticmethod
    def _has_rule_extends(rule: dict) -> bool:
        """Return True when *rule* carries a non-empty or malformed ``extends`` key."""
        if "extends" not in rule:
            return False
        ext = rule["extends"]
        if ext is None or ext == []:
            return False
        return True

    @classmethod
    def _is_unrestricted_suppression_rule(cls, rule: dict) -> bool:
        """Return True when an enabled:false rule has a package/dep selector and no extra narrowing."""
        if (
            "isVulnerabilityAlert" in rule
            or cls._has_rule_extends(rule)
            or any(key in cls._LEGACY_MATCHER_KEYS for key in rule)
        ):
            return False
        matcher_keys = {
            key for key in rule if key.startswith(("match", "exclude"))
        }
        if not matcher_keys.issubset(cls._ALLOWED_SUPPRESSION_MATCHERS):
            return False
        if not (matcher_keys & cls._PACKAGE_OR_DEP_SELECTORS):
            return False
        for key in matcher_keys:
            val = rule.get(key)
            if not isinstance(val, list) or len(val) == 0:
                return False
        return True

    @classmethod
    def _is_general_github_actions_rule(cls, rule: dict) -> bool:
        """Return True when *rule* targets all github-actions updates without narrowing."""
        if (
            "isVulnerabilityAlert" in rule
            or cls._has_rule_extends(rule)
            or any(key in cls._LEGACY_MATCHER_KEYS for key in rule)
        ):
            return False
        matcher_keys = {
            key for key in rule if key.startswith(("match", "exclude"))
        }
        if matcher_keys != {"matchManagers"}:
            return False
        return cls._rule_matches_github_actions(rule, fail_closed_match=False)

    @staticmethod
    def _has_non_empty_list_or_invalid(obj: dict, key: str) -> bool:
        """Return True when *key* is present in *obj* with a non-empty or non-list value."""
        if key not in obj:
            return False
        val = obj[key]
        return val is not None and val != []

    def _assert_soak_overrides_not_weakened(
        self, obj: dict, *, context: str
    ) -> None:
        """Fail closed if *obj* weakens minimumReleaseAge, stabilityDays, filter, or behaviour."""
        if "minimumReleaseAge" in obj:
            age = self._parse_release_age_hours(obj["minimumReleaseAge"])
            if age is None or age < 72.0:
                self.fail(
                    f"{context} must not weaken minimumReleaseAge below 3 days "
                    f"({obj['minimumReleaseAge']!r})"
                )
        if "stabilityDays" in obj:
            stab = self._parse_stability_days_hours(obj["stabilityDays"])
            if stab is None or stab < 72.0:
                self.fail(
                    f"{context} must not weaken stabilityDays below 3 days "
                    f"({obj['stabilityDays']!r})"
                )
        if (
            "internalChecksFilter" in obj
            and obj["internalChecksFilter"] != "strict"
        ):
            self.fail(
                f"{context} must not clear or weaken internalChecksFilter "
                f"({obj['internalChecksFilter']!r})"
            )
        if (
            "minimumReleaseAgeBehaviour" in obj
            and obj["minimumReleaseAgeBehaviour"] != "timestamp-required"
        ):
            self.fail(
                f"{context} must not weaken minimumReleaseAgeBehaviour "
                f"({obj['minimumReleaseAgeBehaviour']!r})"
            )

    def _assert_update_type_blocks_safe(
        self, container: dict, *, context: str
    ) -> None:
        """Audit update-type blocks (major/minor/patch/digest/pin/etc.) on *container*."""
        for block_name in self._UPDATE_TYPE_BLOCKS:
            if block_name not in container:
                continue
            block = container[block_name]
            block_ctx = f"{context}.{block_name}"
            self.assertIsInstance(
                block, dict, f"{block_ctx} must be a JSON object"
            )
            if self._has_rule_extends(block):
                self.fail(
                    f"{block_ctx} must not use extends ({block.get('extends')!r})"
                )
            if self._has_non_empty_list_or_invalid(block, "ignorePresets"):
                self.fail(
                    f"{block_ctx} must not set ignorePresets "
                    f"({block.get('ignorePresets')!r})"
                )
            if self._has_non_empty_list_or_invalid(block, "packageRules"):
                self.fail(
                    f"{block_ctx} must not define nested packageRules"
                )
            if "enabled" in block:
                self.fail(
                    f"{block_ctx} must not toggle enabled={block['enabled']!r} "
                    "(could re-enable pinned runtimes or suppress action updates)"
                )
            self._assert_soak_overrides_not_weakened(block, context=block_ctx)
            for nested_key in (
                *self._UPDATE_TYPE_BLOCKS,
                *self._VULNERABILITY_ALERT_BLOCKS,
                "force",
                "github-actions",
            ):
                if nested_key in block:
                    self.fail(
                        f"{block_ctx} must not nest {nested_key!r} overrides"
                    )

    def _assert_enabled_managers_safe(
        self, container: dict, *, context: str
    ) -> None:
        """Fail closed if *container* sets ``enabledManagers`` omitting ``github-actions``."""
        if "enabledManagers" not in container:
            return
        em = container["enabledManagers"]
        if not isinstance(em, list) or "github-actions" not in em:
            self.fail(
                f"{context}.enabledManagers must include 'github-actions' "
                f"when specified, got {em!r}"
            )

    def _assert_force_block_safe(
        self, container: dict, *, context: str
    ) -> None:
        """Audit Renovate ``force`` override blocks on *container*."""
        if "force" not in container:
            return
        force_block = container["force"]
        force_ctx = f"{context}.force"
        self.assertIsInstance(
            force_block, dict, f"{force_ctx} must be a JSON object"
        )
        if self._has_rule_extends(force_block):
            self.fail(
                f"{force_ctx} must not use extends ({force_block.get('extends')!r})"
            )
        if self._has_non_empty_list_or_invalid(force_block, "ignorePresets"):
            self.fail(
                f"{force_ctx} must not set ignorePresets "
                f"({force_block.get('ignorePresets')!r})"
            )
        if self._has_non_empty_list_or_invalid(force_block, "packageRules"):
            self.fail(f"{force_ctx} must not define nested packageRules")
        if "allowedVersions" in force_block:
            self.fail(f"{force_ctx} must not set allowedVersions")
        self._assert_enabled_managers_safe(force_block, context=force_ctx)
        if "enabled" in force_block:
            enabled = force_block["enabled"]
            if context != "packageRule" or enabled is True or not isinstance(enabled, bool):
                self.fail(
                    f"{force_ctx} must not set enabled={enabled!r}"
                )
        self._assert_soak_overrides_not_weakened(force_block, context=force_ctx)
        for nested_key in (
            *self._UPDATE_TYPE_BLOCKS,
            *self._VULNERABILITY_ALERT_BLOCKS,
            "force",
            "github-actions",
        ):
            if nested_key in force_block:
                self.fail(
                    f"{force_ctx} must not nest {nested_key!r} overrides"
                )

    def _assert_vulnerability_alert_blocks_safe(
        self, container: dict, *, context: str
    ) -> None:
        """Validate vulnerabilityAlerts (object) and osvVulnerabilityAlerts (boolean)."""
        if "osvVulnerabilityAlerts" in container:
            osv_val = container["osvVulnerabilityAlerts"]
            if not isinstance(osv_val, bool):
                self.fail(
                    f"{context}.osvVulnerabilityAlerts must be a boolean, "
                    f"got {type(osv_val).__name__}"
                )
        if "vulnerabilityAlerts" not in container:
            return
        block = container["vulnerabilityAlerts"]
        block_ctx = f"{context}.vulnerabilityAlerts"
        self.assertIsInstance(
            block, dict, f"{block_ctx} must be a JSON object"
        )
        if self._has_rule_extends(block):
            self.fail(
                f"{block_ctx} must not use extends ({block.get('extends')!r})"
            )
        if self._has_non_empty_list_or_invalid(block, "ignorePresets"):
            self.fail(
                f"{block_ctx} must not set ignorePresets "
                f"({block.get('ignorePresets')!r})"
            )
        if self._has_non_empty_list_or_invalid(block, "packageRules"):
            self.fail(
                f"{block_ctx} must not define nested packageRules"
            )
        for nested_key in (
            *self._UPDATE_TYPE_BLOCKS,
            *self._VULNERABILITY_ALERT_BLOCKS,
            "force",
            "github-actions",
        ):
            if nested_key in block:
                self.fail(
                    f"{block_ctx} must not nest {nested_key!r} overrides"
                )

    def _assert_github_actions_manager_block_safe(self, data: dict) -> None:
        """Audit top-level ``github-actions`` manager block overrides."""
        if "github-actions" not in data:
            return
        ga_block = data["github-actions"]
        self.assertIsInstance(
            ga_block,
            dict,
            "renovate.json top-level github-actions block must be a JSON object",
        )
        if self._has_rule_extends(ga_block):
            self.fail(
                "renovate.json github-actions block must not use extends "
                f"({ga_block.get('extends')!r})"
            )
        if self._has_non_empty_list_or_invalid(ga_block, "ignorePresets"):
            self.fail(
                "renovate.json github-actions block must not set ignorePresets "
                f"({ga_block.get('ignorePresets')!r})"
            )
        if "enabled" in ga_block:
            self.fail(
                "renovate.json github-actions block must not toggle enabled "
                f"({ga_block['enabled']!r})"
            )
        if "allowedVersions" in ga_block:
            self.fail(
                "renovate.json github-actions block must not set allowedVersions"
            )
        if self._has_non_empty_list_or_invalid(ga_block, "packageRules"):
            self.fail(
                "renovate.json github-actions block must not define nested "
                "packageRules (keep github-actions rules in top-level packageRules)"
            )
        self._assert_soak_overrides_not_weakened(
            ga_block, context="renovate.json['github-actions']"
        )
        self._assert_update_type_blocks_safe(
            ga_block, context="renovate.json['github-actions']"
        )
        self._assert_vulnerability_alert_blocks_safe(
            ga_block, context="renovate.json['github-actions']"
        )
        self._assert_force_block_safe(
            ga_block, context="renovate.json['github-actions']"
        )

    def _assert_top_level_presets_safe(self, data: dict) -> None:
        """Fail closed if top-level presets, ignorePresets, manager blocks, or
        update-type / vulnerabilityAlerts blocks weaken policy."""
        self.assertNotEqual(
            data.get("enabled"),
            False,
            "renovate.json must not disable Renovate at top level",
        )
        self._assert_enabled_managers_safe(data, context="renovate.json")
        if self._has_non_empty_list_or_invalid(data, "ignorePresets"):
            self.fail(
                "renovate.json must not set non-empty ignorePresets "
                f"({data.get('ignorePresets')!r}), which could strip "
                "helpers:pinGitHubActionDigests or other baseline presets"
            )
        if "extends" in data:
            extends = data["extends"]
            self.assertIsInstance(
                extends, list, "renovate.json top-level extends must be a list"
            )
            unexpected = [
                entry
                for entry in extends
                if not isinstance(entry, str)
                or entry not in self._ALLOWED_TOP_LEVEL_EXTENDS
            ]
            self.assertEqual(
                unexpected,
                [],
                "Unexpected top-level Renovate extends preset(s) could override "
                f"soak or runtime-pin policy: {unexpected}",
            )
        self._assert_github_actions_manager_block_safe(data)
        self._assert_update_type_blocks_safe(data, context="renovate.json")
        self._assert_vulnerability_alert_blocks_safe(
            data, context="renovate.json"
        )
        self._assert_force_block_safe(data, context="renovate.json")

    def _find_soak_rule(self, data: dict) -> dict:
        """Locate the general github-actions soak rule dynamically."""
        for rule in data.get("packageRules", []):
            if (
                isinstance(rule, dict)
                and self._is_general_github_actions_rule(rule)
                and self._extract_rule_release_age_hours(rule) is not None
            ):
                return rule
        self.fail("Could not find general github-actions soak rule in packageRules")

    def _find_runtime_pin_rule(self, data: dict) -> dict:
        """Locate the unrestricted github-actions runtime-pin suppression rule dynamically."""
        for rule in data.get("packageRules", []):
            if (
                isinstance(rule, dict)
                and rule.get("enabled") is False
                and self._is_unrestricted_suppression_rule(rule)
                and self._rule_matches_github_actions(rule, fail_closed_match=False)
                and all(
                    self._rule_matches_record(
                        rule, dep, pkg, dss, fail_closed_match=False
                    )
                    for dep, pkg, dss in self._PINNED_RUNTIME_RECORDS
                )
            ):
                return rule
        self.fail("Could not find unrestricted runtime-pin suppression rule in packageRules")

    @staticmethod
    def _effective_rule_enabled(rule: dict) -> bool | None:
        """Return effective boolean ``enabled`` on *rule* (``force.enabled`` wins)."""
        force_block = rule.get("force")
        if isinstance(force_block, dict) and "enabled" in force_block:
            forced = force_block["enabled"]
            return forced if isinstance(forced, bool) else None
        enabled = rule.get("enabled")
        return enabled if isinstance(enabled, bool) else None

    def _assert_runtime_pins_disabled(self, data: dict) -> None:
        """Assert every pinned (depName, packageName) runtime stays effectively enabled:false
        while ordinary workflow actions remain enabled:true."""
        self._assert_top_level_presets_safe(data)
        rules = data.get("packageRules", [])
        self.assertIsInstance(rules, list, "packageRules must be a list")
        self.assertTrue(rules, "renovate.json must define packageRules")
        workflow_paths = self._workflow_paths()

        found_rule = False
        for rule in rules:
            self.assertIsInstance(rule, dict, "Each packageRule must be an object")
            if (
                rule.get("enabled") is False
                and self._is_unrestricted_suppression_rule(rule)
                and self._rule_matches_github_actions(rule, fail_closed_match=False)
                and all(
                    self._rule_matches_record(
                        rule,
                        dep,
                        pkg,
                        dss,
                        dep_types=self._GITHUB_ACTIONS_DEP_TYPES,
                        file_paths=workflow_paths,
                        fail_closed_match=False,
                    )
                    for dep, pkg, dss in self._PINNED_RUNTIME_RECORDS
                )
            ):
                found_rule = True
                # The rule must NOT rely on allowedVersions for python/node,
                # since those datasources ignore ranges.
                self.assertNotIn(
                    "allowedVersions",
                    rule,
                    "Runtime pin rule must use enabled:false, not "
                    "allowedVersions (ignored by python/node datasources)",
                )
                break
        self.assertTrue(
            found_rule,
            "No unrestricted rule found that disables python, node, and ubuntu "
            "under github-actions with enabled:false",
        )

        # Evaluate Renovate's last-matching-rule enabled state per (depName,
        # packageName) record, failing closed on rule-local extends or
        # unparseable patterns. Narrowed enabled:false rules may not count as
        # suppression, while any enabled:true rule (even narrowed) can still
        # re-enable updates.
        effective_enabled = {
            (dep, pkg): True for dep, pkg, _ in self._PINNED_RUNTIME_RECORDS
        }
        for rule in rules:
            if not (
                self._rule_matches_github_actions(rule, fail_closed_match=True)
                and self._rule_matches_files(
                    rule, workflow_paths, fail_closed_match=True
                )
                and self._rule_matches_dep_types(
                    rule, self._GITHUB_ACTIONS_DEP_TYPES, fail_closed_match=True
                )
            ):
                continue
            if self._rule_matches_datasources(
                rule, self._GITHUB_ACTIONS_DATASOURCES, fail_closed_match=True
            ):
                self._assert_update_type_blocks_safe(
                    rule, context="packageRule"
                )
                self._assert_vulnerability_alert_blocks_safe(
                    rule, context="packageRule"
                )
                self._assert_force_block_safe(
                    rule, context="packageRule"
                )
            if self._has_rule_extends(rule):
                affected = [
                    (dep, pkg)
                    for dep, pkg, dss in self._PINNED_RUNTIME_RECORDS
                    if self._rule_matches_record(
                        rule,
                        dep,
                        pkg,
                        dss,
                        dep_types=self._GITHUB_ACTIONS_DEP_TYPES,
                        file_paths=workflow_paths,
                        fail_closed_match=True,
                    )
                ]
                if affected:
                    self.fail(
                        "Rule matching pinned github-actions runtimes must not "
                        f"use rule-local extends ({rule.get('extends')!r}); "
                        f"affected records: {affected}"
                    )
            enabled = self._effective_rule_enabled(rule)
            if not isinstance(enabled, bool):
                continue
            if enabled is False:
                if not (
                    self._is_unrestricted_suppression_rule(rule)
                    and self._rule_matches_github_actions(
                        rule, fail_closed_match=False
                    )
                ):
                    continue
                for dep, pkg, dss in self._PINNED_RUNTIME_RECORDS:
                    if self._rule_matches_record(
                        rule,
                        dep,
                        pkg,
                        dss,
                        dep_types=self._GITHUB_ACTIONS_DEP_TYPES,
                        file_paths=workflow_paths,
                        fail_closed_match=False,
                    ):
                        effective_enabled[(dep, pkg)] = False
            else:
                for dep, pkg, dss in self._PINNED_RUNTIME_RECORDS:
                    if self._rule_matches_record(
                        rule,
                        dep,
                        pkg,
                        dss,
                        dep_types=self._GITHUB_ACTIONS_DEP_TYPES,
                        file_paths=workflow_paths,
                        fail_closed_match=True,
                    ):
                        effective_enabled[(dep, pkg)] = True

        still_enabled = sorted(
            f"{dep} ({pkg})" if dep != pkg else pkg
            for (dep, pkg), enabled in effective_enabled.items()
            if enabled is not False
        )
        self.assertEqual(
            still_enabled,
            [],
            "Pinned runtime/package records under github-actions must remain "
            f"effectively enabled:false, but these stayed enabled: {still_enabled}",
        )

        # Also verify ordinary workflow GitHub Actions remain enabled:true so
        # the suppression rule cannot be widened to disable action updates.
        pinned_actions = TestWorkflowRunners._collect_workflow_pinned_actions(
            self._WORKFLOWS_DIR
        )
        self.assertTrue(
            pinned_actions,
            f"Expected pinned GitHub Actions under {self._WORKFLOWS_DIR}",
        )
        action_enabled = {
            (action_pkg, ds): True
            for action_pkg in pinned_actions
            for ds in ("github-releases", "github-tags")
        }
        action_force_disabled = {
            (action_pkg, ds): False
            for action_pkg in pinned_actions
            for ds in ("github-releases", "github-tags")
        }
        for rule in rules:
            enabled = self._effective_rule_enabled(rule)
            if not isinstance(enabled, bool):
                continue
            if enabled is False:
                if not (
                    self._rule_matches_github_actions(
                        rule, fail_closed_match=True
                    )
                    and self._rule_matches_files(
                        rule, workflow_paths, fail_closed_match=True
                    )
                    and self._rule_matches_dep_types(
                        rule,
                        self._GITHUB_ACTIONS_DEP_TYPES,
                        fail_closed_match=True,
                    )
                ):
                    continue
                force_block = rule.get("force")
                is_force_disabled = (
                    isinstance(force_block, dict)
                    and force_block.get("enabled") is False
                )
                for action_pkg in pinned_actions:
                    for ds in ("github-releases", "github-tags"):
                        if self._rule_matches_record(
                            rule,
                            action_pkg,
                            action_pkg,
                            (ds,),
                            dep_types=self._GITHUB_ACTIONS_DEP_TYPES,
                            file_paths=workflow_paths,
                            fail_closed_match=True,
                        ):
                            action_enabled[(action_pkg, ds)] = False
                            if is_force_disabled:
                                action_force_disabled[(action_pkg, ds)] = True
            else:
                matcher_keys = {
                    key for key in rule if key.startswith(("match", "exclude"))
                }
                if (
                    "isVulnerabilityAlert" in rule
                    or self._has_rule_extends(rule)
                    or any(key in self._LEGACY_MATCHER_KEYS for key in rule)
                    or not matcher_keys.issubset(self._EVALUATED_ACTION_MATCHERS)
                    or not (
                        self._rule_matches_github_actions(
                            rule, fail_closed_match=False
                        )
                        and self._rule_matches_dep_types(
                            rule, ("action",), fail_closed_match=False
                        )
                        and all(
                            self._rule_matches_files(
                                rule, (wf_path,), fail_closed_match=False
                            )
                            for wf_path in workflow_paths
                        )
                    )
                ):
                    continue
                for action_pkg in pinned_actions:
                    for ds in ("github-releases", "github-tags"):
                        if (
                            not action_force_disabled[(action_pkg, ds)]
                            and self._rule_matches_record(
                                rule,
                                action_pkg,
                                action_pkg,
                                (ds,),
                                dep_types=("action",),
                                file_paths=workflow_paths,
                                fail_closed_match=False,
                            )
                        ):
                            action_enabled[(action_pkg, ds)] = True
        disabled_actions = sorted(
            f"{pkg} [{ds}]"
            for (pkg, ds), enabled in action_enabled.items()
            if enabled is not True
        )
        self.assertEqual(
            disabled_actions,
            [],
            "Ordinary workflow GitHub Actions must stay enabled:true after all "
            f"packageRules apply, but these were disabled: {disabled_actions}",
        )

    def _assert_github_actions_soak_and_order(self, data: dict) -> None:
        """Assert the general 3-day soak rule, rule order, and no soak bypasses."""
        self._assert_top_level_presets_safe(data)
        rules = data.get("packageRules", [])
        self.assertIsInstance(rules, list, "packageRules must be a list")
        self.assertTrue(rules, "renovate.json must define packageRules")

        # Check top-level release-age behaviour and soak keys.
        top_behaviour = data.get("minimumReleaseAgeBehaviour", "timestamp-required")
        top_age = self._extract_rule_release_age_hours(data)
        if "minimumReleaseAge" in data or "stabilityDays" in data:
            if top_age is None:
                self.fail(
                    "Top-level minimumReleaseAge/stabilityDays is invalid"
                )
        top_filter = data.get("internalChecksFilter")

        soak_index = None
        runtime_pin_index = None
        effective_behaviour_at_soak = top_behaviour
        workflow_paths = self._workflow_paths()

        # Fail closed on any github-actions rule using rule-local extends or
        # weakening nested update-type blocks.
        for rule in rules:
            self.assertIsInstance(rule, dict, "Each packageRule must be an object")
            if (
                self._rule_matches_github_actions(rule, fail_closed_match=True)
                and self._rule_matches_files(
                    rule, workflow_paths, fail_closed_match=True
                )
                and self._rule_matches_dep_types(
                    rule, self._GITHUB_ACTIONS_DEP_TYPES, fail_closed_match=True
                )
                and self._rule_matches_datasources(
                    rule,
                    self._GITHUB_ACTIONS_DATASOURCES,
                    fail_closed_match=True,
                )
            ):
                if self._has_rule_extends(rule):
                    self.fail(
                        "No packageRule matching github-actions may use rule-local "
                        f"extends ({rule.get('extends')!r})"
                    )
                self._assert_update_type_blocks_safe(
                    rule, context="packageRule"
                )
                self._assert_vulnerability_alert_blocks_safe(
                    rule, context="packageRule"
                )
                self._assert_force_block_safe(
                    rule, context="packageRule"
                )

        # Track whether any earlier rule weakened release-age, filter, or
        # behaviour settings without the general soak rule explicitly
        # restoring them.
        age_weakened_before_soak = False
        filter_weakened_before_soak = False
        behaviour_weakened_before_soak = top_behaviour != "timestamp-required"

        for idx, rule in enumerate(rules):
            rule_matches_ga_broad = (
                self._rule_matches_github_actions(rule, fail_closed_match=True)
                and self._rule_matches_files(
                    rule, workflow_paths, fail_closed_match=True
                )
                and self._rule_matches_dep_types(
                    rule, self._GITHUB_ACTIONS_DEP_TYPES, fail_closed_match=True
                )
                and self._rule_matches_datasources(
                    rule,
                    self._GITHUB_ACTIONS_DATASOURCES,
                    fail_closed_match=True,
                )
            )
            if (
                soak_index is None
                and self._is_general_github_actions_rule(rule)
                and self._effective_rule_enabled(rule) is not False
            ):
                if "minimumReleaseAge" in rule or "stabilityDays" in rule:
                    age_hours = self._extract_rule_release_age_hours(rule)
                    age_weakened_before_soak = (
                        age_hours is None or age_hours < 72.0
                    )
                else:
                    age_hours = None if age_weakened_before_soak else top_age
                if "internalChecksFilter" in rule:
                    eff_filter = rule["internalChecksFilter"]
                    filter_weakened_before_soak = eff_filter != "strict"
                else:
                    eff_filter = (
                        None if filter_weakened_before_soak else top_filter
                    )
                if "minimumReleaseAgeBehaviour" in rule:
                    effective_behaviour_at_soak = rule[
                        "minimumReleaseAgeBehaviour"
                    ]
                    behaviour_weakened_before_soak = (
                        effective_behaviour_at_soak != "timestamp-required"
                    )
                if (
                    age_hours is not None
                    and age_hours >= 72.0
                    and eff_filter == "strict"
                    and not behaviour_weakened_before_soak
                ):
                    soak_index = idx
            elif soak_index is None and rule_matches_ga_broad:
                if "minimumReleaseAge" in rule or "stabilityDays" in rule:
                    early_age = self._extract_rule_release_age_hours(rule)
                    if early_age is None or early_age < 72.0:
                        age_weakened_before_soak = True
                if (
                    "internalChecksFilter" in rule
                    and rule["internalChecksFilter"] != "strict"
                ):
                    filter_weakened_before_soak = True
                if (
                    "minimumReleaseAgeBehaviour" in rule
                    and rule["minimumReleaseAgeBehaviour"]
                    != "timestamp-required"
                ):
                    behaviour_weakened_before_soak = True

            if (
                rule.get("enabled") is False
                and self._is_unrestricted_suppression_rule(rule)
                and self._rule_matches_github_actions(rule, fail_closed_match=False)
                and all(
                    self._rule_matches_record(
                        rule,
                        dep,
                        pkg,
                        dss,
                        dep_types=self._GITHUB_ACTIONS_DEP_TYPES,
                        file_paths=workflow_paths,
                        fail_closed_match=False,
                    )
                    for dep, pkg, dss in self._PINNED_RUNTIME_RECORDS
                )
            ):
                runtime_pin_index = idx

        self.assertIsNotNone(
            soak_index,
            "renovate.json must include a general github-actions packageRule "
            "with matchManagers: ['github-actions'] as its only matcher, "
            "minimumReleaseAge >= 3 days, internalChecksFilter: 'strict', "
            "and minimumReleaseAgeBehaviour: 'timestamp-required' (default)",
        )
        self.assertIsNotNone(
            runtime_pin_index,
            "No rule found that disables python, node, and ubuntu under "
            "github-actions with enabled:false",
        )
        self.assertLess(
            soak_index,
            runtime_pin_index,
            "The general github-actions minimumReleaseAge rule must appear "
            "before the runtime-pin enabled:false rule so Renovate's later-rule "
            "precedence keeps runtime pins disabled",
        )

        pinned_actions = TestWorkflowRunners._collect_workflow_pinned_actions(
            self._WORKFLOWS_DIR
        )
        self.assertTrue(
            pinned_actions,
            f"Expected pinned GitHub Actions under {self._WORKFLOWS_DIR}",
        )
        workflow_records = [
            (action_pkg, action_pkg)
            for action_pkg in sorted(pinned_actions)
        ] + [(dep, pkg) for dep, pkg, _ in self._PINNED_RUNTIME_RECORDS]

        for later_rule in rules[soak_index + 1 :]:
            if not self._rule_matches_github_actions(
                later_rule, fail_closed_match=True
            ):
                continue
            if not any(
                self._rule_matches_record(
                    later_rule,
                    dep,
                    pkg,
                    self._GITHUB_ACTIONS_DATASOURCES,
                    dep_types=self._GITHUB_ACTIONS_DEP_TYPES,
                    file_paths=workflow_paths,
                    fail_closed_match=True,
                )
                for dep, pkg in workflow_records
            ):
                continue
            # Do NOT exempt isVulnerabilityAlert inside packageRules: it is not
            # a valid Renovate packageRule matcher and would drop the soak for
            # routine updates; security alerts are scoped via top-level
            # vulnerabilityAlerts instead.
            if "minimumReleaseAge" in later_rule:
                later_age = self._parse_release_age_hours(
                    later_rule["minimumReleaseAge"]
                )
                if later_age is None or later_age < 72.0:
                    self.fail(
                        "No later rule matching github-actions (or omitting "
                        "matchManagers) may override minimumReleaseAge to < 3 days"
                    )
            if "stabilityDays" in later_rule:
                later_stab_age = self._parse_stability_days_hours(
                    later_rule["stabilityDays"]
                )
                if later_stab_age is None or later_stab_age < 72.0:
                    self.fail(
                        "No later rule matching github-actions (or omitting "
                        "matchManagers) may override stabilityDays to < 3 days"
                    )
            if (
                "internalChecksFilter" in later_rule
                and later_rule["internalChecksFilter"] != "strict"
            ):
                self.fail(
                    "No later rule matching github-actions (or omitting "
                    "matchManagers) may clear or weaken internalChecksFilter"
                )
            if (
                "minimumReleaseAgeBehaviour" in later_rule
                and later_rule["minimumReleaseAgeBehaviour"] != "timestamp-required"
            ):
                self.fail(
                    "No later rule matching github-actions (or omitting "
                    "matchManagers) may weaken minimumReleaseAgeBehaviour"
                )

        # Also verify every workflow-pinned GitHub Action stays soaked across
        # both github-tags and github-releases in rule order.
        for action_pkg in sorted(pinned_actions):
            for ds in ("github-tags", "github-releases"):
                eff_age = top_age
                eff_filter = top_filter
                eff_behaviour = top_behaviour
                for rule in rules:
                    if not (
                        self._rule_matches_github_actions(
                            rule, fail_closed_match=True
                        )
                        and self._rule_matches_record(
                            rule,
                            action_pkg,
                            action_pkg,
                            (ds,),
                            dep_types=self._GITHUB_ACTIONS_DEP_TYPES,
                            file_paths=workflow_paths,
                            fail_closed_match=True,
                        )
                    ):
                        continue
                    if "minimumReleaseAge" in rule or "stabilityDays" in rule:
                        eff_age = self._extract_rule_release_age_hours(rule)
                    if "internalChecksFilter" in rule:
                        eff_filter = rule["internalChecksFilter"]
                    if "minimumReleaseAgeBehaviour" in rule:
                        eff_behaviour = rule["minimumReleaseAgeBehaviour"]
                if eff_age is None or eff_age < 72.0:
                    self.fail(
                        f"Effective minimumReleaseAge for {action_pkg!r} on {ds} "
                        f"must be >= 3 days, got {eff_age!r}"
                    )
                if eff_filter != "strict":
                    self.fail(
                        f"Effective internalChecksFilter for {action_pkg!r} on {ds} "
                        f"must be 'strict', got {eff_filter!r}"
                    )
                if eff_behaviour != "timestamp-required":
                    self.fail(
                        f"Effective minimumReleaseAgeBehaviour for {action_pkg!r} "
                        f"on {ds} must be 'timestamp-required', got {eff_behaviour!r}"
                    )

        self._assert_runtime_pins_disabled(data)

    def test_runtime_pins_disabled(self):
        """python, node, and ubuntu must be disabled under github-actions
        via enabled:false — NOT via allowedVersions, which the
        python-version / node-version datasources ignore."""
        data = json.loads(self._RENOVATE_PATH.read_text(encoding="utf-8"))
        self._assert_runtime_pins_disabled(data)

    def test_github_actions_minimum_release_age_and_rule_order(self):
        """github-actions updates must soak via minimumReleaseAge >= 3 days
        with internalChecksFilter: strict, ordered before the runtime-pin
        enabled:false rule so the later suppression rule still overrides."""
        data = json.loads(self._RENOVATE_PATH.read_text(encoding="utf-8"))
        self._assert_github_actions_soak_and_order(data)

    def test_release_age_duration_parser_supports_composite_and_compact_units(self):
        """Composite and compact Renovate durations parse accurately into hours."""
        self.assertEqual(self._parse_release_age_hours("3 days"), 72.0)
        self.assertEqual(self._parse_release_age_hours("3d"), 72.0)
        self.assertEqual(self._parse_release_age_hours("72h"), 72.0)
        self.assertEqual(self._parse_release_age_hours("3 days 1 hour"), 73.0)
        self.assertEqual(self._parse_release_age_hours("2d 24h"), 72.0)
        self.assertEqual(self._parse_release_age_hours("1 week"), 168.0)
        self.assertEqual(self._parse_release_age_hours("0 days"), 0.0)
        for bad in (
            "",
            "invalid",
            "3 days foo",
            "3 days and",
            "2 days, 24 hours",
            "2 days and 24 hours",
            "2 days and 23 hours",
            "-3 days",
            None,
            72,
        ):
            with self.subTest(bad=bad):
                self.assertIsNone(self._parse_release_age_hours(bad))

    def test_soak_guard_rejects_matchDatasources_bypass(self):
        """Adding matchDatasources to the general soak rule narrows it off
        github-tags and must fail the soak guard."""
        data = json.loads(self._RENOVATE_PATH.read_text(encoding="utf-8"))
        mutated = copy.deepcopy(data)
        self._find_soak_rule(mutated)["matchDatasources"] = ["github-releases"]
        with self.assertRaises(AssertionError):
            self._assert_github_actions_soak_and_order(mutated)

    def test_soak_guard_rejects_shortened_minimumReleaseAge(self):
        """Shortening minimumReleaseAge below 3 days (including composite/compact
        forms and migrated stabilityDays) must fail, while >= 3 days passes."""
        data = json.loads(self._RENOVATE_PATH.read_text(encoding="utf-8"))
        for bad_age in (
            "1 hour",
            "71h",
            "2d",
            "2 days 23 hours",
            "2 days, 24 hours",
            "2 days and 24 hours",
            "0 days",
        ):
            with self.subTest(bad_age=bad_age):
                mutated = copy.deepcopy(data)
                self._find_soak_rule(mutated)["minimumReleaseAge"] = bad_age
                with self.assertRaises(AssertionError):
                    self._assert_github_actions_soak_and_order(mutated)

        for ok_age in ("3 days 1 hour", "72h", "3d", "2d 24h"):
            with self.subTest(ok_age=ok_age):
                mutated = copy.deepcopy(data)
                self._find_soak_rule(mutated)["minimumReleaseAge"] = ok_age
                self._assert_github_actions_soak_and_order(mutated)

        # Migrated stabilityDays on the soak rule or top level is enforced identically.
        for bad_stab in (0, 1, 2.5, -1, True):
            with self.subTest(bad_stab=bad_stab):
                mutated = copy.deepcopy(data)
                soak_rule = self._find_soak_rule(mutated)
                del soak_rule["minimumReleaseAge"]
                soak_rule["stabilityDays"] = bad_stab
                with self.assertRaises(AssertionError):
                    self._assert_github_actions_soak_and_order(mutated)

        ok_stab = copy.deepcopy(data)
        soak_rule = self._find_soak_rule(ok_stab)
        del soak_rule["minimumReleaseAge"]
        soak_rule["stabilityDays"] = 3
        self._assert_github_actions_soak_and_order(ok_stab)

        top_stab_bad = copy.deepcopy(data)
        del self._find_soak_rule(top_stab_bad)["minimumReleaseAge"]
        top_stab_bad["stabilityDays"] = 1
        with self.assertRaises(AssertionError):
            self._assert_github_actions_soak_and_order(top_stab_bad)

    def test_soak_guard_rejects_later_overrides_negated_managers_stabilityDays_extends_and_behaviour(self):
        """Later overrides (incl. negated/glob managers, stabilityDays < 3,
        rule-local extends, invalid isVulnerabilityAlert in packageRules, and
        weakened minimumReleaseAgeBehaviour) must fail; top-level
        vulnerabilityAlerts and unrelated managers/datasources remain allowed."""
        data = json.loads(self._RENOVATE_PATH.read_text(encoding="utf-8"))

        for extra_rule in (
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": ["actions/checkout"],
                "minimumReleaseAge": "0 days",
            },
            {
                "matchPackageNames": ["actions/checkout"],
                "minimumReleaseAge": "0 days",
            },
            {
                "matchPackageNames": ["actions/checkout"],
                "internalChecksFilter": None,
            },
            {
                "matchManagers": ["!npm"],
                "minimumReleaseAge": "1 day",
            },
            {
                "excludeManagers": ["npm"],
                "minimumReleaseAge": "1 day",
            },
            {
                "excludeManagers": ["!github-actions"],
                "minimumReleaseAge": "1 day",
            },
            {
                "matchManagers": ["GITHUB-*"],
                "minimumReleaseAge": "1 day",
            },
            {
                "matchManagers": ["{npm,github-actions}"],
                "minimumReleaseAge": "1 day",
            },
            {
                "matchDatasources": ["!npm"],
                "minimumReleaseAge": "1 day",
            },
            {
                "matchDatasources": None,
                "minimumReleaseAge": "1 day",
            },
            {
                "excludeDatasources": ["npm"],
                "minimumReleaseAge": "1 day",
            },
            {
                "matchManagers": ["github-actions"],
                "isVulnerabilityAlert": True,
                "minimumReleaseAge": None,
            },
            {
                "matchManagers": ["github-actions"],
                "stabilityDays": 1,
            },
            {
                "matchManagers": ["github-actions"],
                "extends": [":enableRenovate"],
            },
            {
                "matchManagers": ["github-actions"],
                "minimumReleaseAgeBehaviour": "timestamp-optional",
            },
            {
                "excludeManagers": ["!(github-actions)"],
                "minimumReleaseAge": "0 days",
            },
            {
                "excludeDatasources": ["!(github-tags)"],
                "minimumReleaseAge": "0 days",
            },
            {
                "matchManagers": ["npm", "!(npm)"],
                "minimumReleaseAge": "0 days",
            },
            {
                "matchManagers": ["npm", "!!github-actions"],
                "minimumReleaseAge": "0 days",
            },
            {
                "matchManagers": [],
                "minimumReleaseAge": "0 days",
            },
            {
                "excludeManagers": ["g**/ithub-actions"],
                "minimumReleaseAge": "0 days",
            },
            {
                "matchManagers": ["github-actions"],
                "matchDatasources": [],
                "minimumReleaseAge": "0 days",
            },
            {
                "matchManagers": ["**/github-actions"],
                "minimumReleaseAge": "0 days",
            },
            {
                "matchFileNames": ["*"],
                "minimumReleaseAge": "1 day",
            },
            {
                "matchFileNames": ["./.github/workflows/**"],
                "minimumReleaseAge": "0 days",
            },
            {
                "matchFileNames": ["/./.github/workflows/**"],
                "minimumReleaseAge": "0 days",
            },
            {
                "matchFileNames": ["/.github/workflows/**"],
                "minimumReleaseAge": "0 days",
            },
            {
                "matchFileNames": [".github/workflows/**/"],
                "minimumReleaseAge": "0 days",
            },
            {
                "matchFileNames": [".GITHUB/workflows/**"],
                "minimumReleaseAge": "0 days",
            },
            {
                "matchFileNames": ["//"],
                "minimumReleaseAge": "0 days",
            },
            {
                "matchFileNames": [".github/workflows"],
                "minimumReleaseAge": "0 days",
            },
            {
                "matchFileNames": [".github/workflows/", "!."],
                "minimumReleaseAge": "0 days",
            },
            {
                "matchFileNames": [".github/workflows/**", "!"],
                "minimumReleaseAge": "0 days",
            },
            {
                "matchFileNames": [".github/workflows/**", "!."],
                "minimumReleaseAge": "0 days",
            },
            {
                "matchFileNames": [".github/workflows/**", "!/"],
                "minimumReleaseAge": "0 days",
            },
            {
                "matchFileNames": [".github/workflows/**", "!./"],
                "minimumReleaseAge": "0 days",
            },
            {
                "matchFileNames": [".github/workflows/**", "!{.,foo}"],
                "minimumReleaseAge": "0 days",
            },
            {
                "matchFileNames": [".github/workflows/**", "!{,foo}"],
                "minimumReleaseAge": "0 days",
            },
            {
                "matchFileNames": [".github/workflows/**", "!{/,foo}"],
                "minimumReleaseAge": "0 days",
            },
            {
                "matchFileNames": [".github/workflows/**", "!{./,foo}"],
                "minimumReleaseAge": "0 days",
            },
            {
                "matchFileNames": [".github/workflows/**", "!{.github/workflows/**,./}"],
                "minimumReleaseAge": "0 days",
            },
            {
                "excludePackageNames": ["!{,foo}"],
                "minimumReleaseAge": "0 days",
            },
            {
                "matchDepTypes": ["uses-with"],
                "minimumReleaseAge": "0 days",
            },
            {
                "matchManagers": ["github-actions"],
                "force": {"minimumReleaseAge": "0 days"},
            },
            {
                "matchManagers": ["github-actions"],
                "force": {"enabledManagers": ["npm"]},
            },
            {
                "matchManagers": ["github-actions"],
                "vulnerabilityAlerts": {"extends": [":enableRenovate"]},
            },
            {
                "matchDatasources": ["pypi"],
                "minimumReleaseAge": "1 day",
            },
            {
                "matchDatasources": ["github-digest"],
                "minimumReleaseAge": "1 day",
            },
            {
                "matchDepTypes": ["action"],
                "minimumReleaseAge": "0 days",
            },
            {
                "matchFileNames": [".github/workflows/**"],
                "minimumReleaseAge": "0 days",
            },
        ):
            with self.subTest(extra_rule=extra_rule):
                mutated = copy.deepcopy(data)
                mutated["packageRules"].append(extra_rule)
                with self.assertRaises(AssertionError):
                    self._assert_github_actions_soak_and_order(mutated)

        # Top-level and github-actions manager-level force blocks must fail.
        for force_block in (
            {"minimumReleaseAge": "0 days"},
            {"enabled": True},
            {"enabled": False},
            {"enabledManagers": ["npm"]},
            {"enabledManagers": []},
            {"enabledManagers": None},
            {"extends": [":enableRenovate"]},
            {"github-actions": {"minimumReleaseAge": "0 days"}},
            {"github-actions": {"enabled": True}},
        ):
            with self.subTest(top_force=force_block):
                mutated = copy.deepcopy(data)
                mutated["force"] = force_block
                with self.assertRaises(AssertionError):
                    self._assert_github_actions_soak_and_order(mutated)
                with self.assertRaises(AssertionError):
                    self._assert_runtime_pins_disabled(mutated)

            with self.subTest(ga_force=force_block):
                mutated = copy.deepcopy(data)
                mutated["github-actions"] = {"force": force_block}
                with self.assertRaises(AssertionError):
                    self._assert_github_actions_soak_and_order(mutated)
                with self.assertRaises(AssertionError):
                    self._assert_runtime_pins_disabled(mutated)

        # Top-level, soak-rule, and pre-soak minimumReleaseAgeBehaviour: timestamp-optional must fail.
        opt_mutated = copy.deepcopy(data)
        opt_mutated["minimumReleaseAgeBehaviour"] = "timestamp-optional"
        with self.assertRaises(AssertionError):
            self._assert_github_actions_soak_and_order(opt_mutated)

        soak_opt = copy.deepcopy(data)
        self._find_soak_rule(soak_opt)["minimumReleaseAgeBehaviour"] = (
            "timestamp-optional"
        )
        with self.assertRaises(AssertionError):
            self._assert_github_actions_soak_and_order(soak_opt)

        pre_soak_opt = copy.deepcopy(data)
        pre_soak_opt["packageRules"].insert(
            0,
            {
                "matchManagers": ["github-actions"],
                "minimumReleaseAgeBehaviour": "timestamp-optional",
            },
        )
        with self.assertRaises(AssertionError):
            self._assert_github_actions_soak_and_order(pre_soak_opt)

        # Unknown top-level extends preset must fail closed, while :semanticCommits stays allowed.
        ext_mutated = copy.deepcopy(data)
        ext_mutated["extends"].append(":disableMinimumReleaseAge")
        with self.assertRaises(AssertionError):
            self._assert_github_actions_soak_and_order(ext_mutated)

        sem_ok = copy.deepcopy(data)
        sem_ok["extends"].append(":semanticCommits")
        self._assert_github_actions_soak_and_order(sem_ok)
        self._assert_runtime_pins_disabled(sem_ok)

        # enabledManagers omitting github-actions fails, while including it passes.
        for bad_em in (["npm"], [], None):
            with self.subTest(enabledManagers=bad_em):
                mutated = copy.deepcopy(data)
                mutated["enabledManagers"] = bad_em
                with self.assertRaises(AssertionError):
                    self._assert_github_actions_soak_and_order(mutated)
                with self.assertRaises(AssertionError):
                    self._assert_runtime_pins_disabled(mutated)
        ok_em = copy.deepcopy(data)
        ok_em["enabledManagers"] = ["github-actions", "npm"]
        self._assert_github_actions_soak_and_order(ok_em)
        self._assert_runtime_pins_disabled(ok_em)

        # Top-level vulnerabilityAlerts block is Renovate's real security-alert
        # mechanism and must remain allowed when free of extends/packageRules.
        for ok_vuln in (
            {"minimumReleaseAge": None},
            {"enabled": True},
            {"minimumReleaseAge": None, "enabled": True},
        ):
            with self.subTest(ok_vuln=ok_vuln):
                vuln_top = copy.deepcopy(data)
                vuln_top["vulnerabilityAlerts"] = ok_vuln
                self._assert_github_actions_soak_and_order(vuln_top)
                self._assert_runtime_pins_disabled(vuln_top)

        # Unrelated manager, datasource, package, path, devDependencies, or exclude-wins rules pass.
        for unrelated_rule in (
            {"matchManagers": ["npm"], "minimumReleaseAge": "1 day"},
            {"matchManagers": ["!github-actions"], "minimumReleaseAge": "1 day"},
            {"matchManagers": ["*", "!github-actions", "github-actions"], "minimumReleaseAge": "0 days"},
            {"excludeManagers": ["github-actions"], "minimumReleaseAge": "1 day"},
            {"matchDatasources": ["npm"], "minimumReleaseAge": "1 day"},
            {"matchPackageNames": ["typescript"], "minimumReleaseAge": "1 day"},
            {"matchFileNames": ["/packages/foo/**"], "minimumReleaseAge": "0 days"},
            {"matchManagers": ["pip_requirements"], "matchDatasources": ["pypi"], "minimumReleaseAge": "1 day"},
            {"excludeDatasources": ["!npm"], "minimumReleaseAge": "1 day"},
            {"matchDepTypes": ["devDependencies"], "minimumReleaseAge": "0 days", "enabled": True},
            {"matchFileNames": ["**/package.json"], "minimumReleaseAge": "0 days", "enabled": True},
            {
                "matchDepTypes": ["devDependencies"],
                "matchFileNames": ["**/package.json"],
                "extends": [":enableRenovate"],
                "stabilityDays": 1,
            },
        ):
            with self.subTest(unrelated_rule=unrelated_rule):
                ok_mutated = copy.deepcopy(data)
                ok_mutated["packageRules"].append(unrelated_rule)
                self._assert_github_actions_soak_and_order(ok_mutated)
                self._assert_runtime_pins_disabled(ok_mutated)

    def test_runner_reenable_guard_rejects_package_dep_glob_brace_case_and_extends_rules(self):
        """Later package/dep/glob/brace/case-insensitive/negation/extends enable
        rules and split (depName, packageName) pairs must fail the suppression
        guard, while unrelated matchDepNames does not falsely fail."""
        data = json.loads(self._RENOVATE_PATH.read_text(encoding="utf-8"))
        for extra_rule in (
            {"matchPackageNames": ["ubuntu"], "enabled": True},
            {"matchPackageNames": ["ubun*"], "enabled": True},
            {"matchPackageNames": ["UBUN*"], "enabled": True},
            {"matchPackageNames": ["{python,node,ubuntu}"], "enabled": True},
            {"matchPackageNames": ["{ubuntu,{python,node}}"], "enabled": True},
            {"matchPackageNames": ["actions/{python,node}-versions"], "enabled": True},
            {"matchPackageNames": ["!actions/checkout"], "enabled": True},
            {"excludePackageNames": ["!ubuntu"], "enabled": True},
            {"matchPackageNames": ["/ubuntu/i"], "enabled": True},
            {
                "matchDepNames": ["python"],
                "matchPackageNames": ["actions/*"],
                "enabled": True,
            },
            {
                "matchDepNames": ["node"],
                "matchPackageNames": ["actions/node-*"],
                "enabled": True,
            },
            {
                "matchManagers": ["!npm"],
                "matchPackageNames": ["ubuntu"],
                "enabled": True,
            },
            {
                "matchDatasources": ["python-version"],
                "enabled": True,
            },
            {
                "matchManagers": ["github-actions"],
                "extends": [":enableRenovate"],
            },
            # Complex/unparseable patterns, extglobs, empty matchers, segment
            # boundaries, and *Patterns !negations must fail closed.
            {"matchPackageNames": ["@(python|node)"], "enabled": True},
            {"excludePackageNames": ["!(ubuntu)"], "enabled": True},
            {"excludePackageNames": ["*-versions"], "matchPackageNames": ["actions/python-versions"], "enabled": True},
            {"excludePackageNames": ["*[!x]*"], "matchPackageNames": ["actions/python-versions"], "enabled": True},
            {"matchManagers": ["github-actions"], "excludePackagePatterns": [".*", "!ubuntu"], "enabled": True},
            {"matchManagers": ["github-actions"], "excludePackageNames": ["python", "node", "u**/buntu", "a**"], "enabled": True},
            {"matchManagers": ["github-actions"], "excludePackageNames": ["*", "!ubuntu", "ubuntu"], "enabled": True},
            {"matchManagers": ["github-actions"], "matchPackageNames": ["ubuntu", "!"], "enabled": True},
            {"matchFileNames": [".github/workflows/**", "!."], "enabled": True},
            {"matchFileNames": [".github/workflows/**", "!{.,foo}"], "enabled": True},
            {"matchFileNames": [".github/workflows/**", "!{,foo}"], "enabled": True},
            {"matchFileNames": [".github/workflows/**", "!{./,foo}"], "enabled": True},
            {"excludePackageNames": ["!{,foo}"], "enabled": True},
            {"matchDepTypes": ["uses-with"], "enabled": True},
            {"matchPackageNames": ["**/ubuntu"], "enabled": True},
            {"matchManagers": ["github-actions"], "matchPackageNames": ["[[:alpha:]]*"], "enabled": True},
            {"matchManagers": ["github-actions"], "matchPackageNames": [], "enabled": True},
            {"matchManagers": ["github-actions"], "matchPackagePatterns": ["!npm"], "enabled": True},
            {"matchManagers": ["github-actions"], "matchPackagePatterns": [], "enabled": True},
            {"matchPackageNames": ["{a..z}"], "enabled": True},
            {"matchPackageNames": ["[^x]*"], "enabled": True},
            {"matchPackageNames": ["{unbalanced"], "enabled": True},
            {"matchPackageNames": ["[unclosed"], "enabled": True},
            {"matchPackagePatterns": ["[unclosed"], "enabled": True},
        ):
            with self.subTest(extra_rule=extra_rule):
                mutated = copy.deepcopy(data)
                mutated["packageRules"].append(extra_rule)
                with self.assertRaises(AssertionError):
                    self._assert_runtime_pins_disabled(mutated)
                with self.assertRaises(AssertionError):
                    self._assert_github_actions_soak_and_order(mutated)

        # Empty/null matchers on enabled:false, mixed !negation+positive,
        # missing package/dep selector, /gi regex flags, and widening to
        # ordinary workflow actions must fail validation.
        no_selector_mutated = copy.deepcopy(data)
        del self._find_runtime_pin_rule(no_selector_mutated)["matchPackageNames"]
        with self.assertRaises(AssertionError):
            self._assert_runtime_pins_disabled(no_selector_mutated)
        with self.assertRaises(AssertionError):
            self._assert_github_actions_soak_and_order(no_selector_mutated)

        for action_disable_rule in (
            {"matchManagers": ["github-actions"], "matchPackageNames": ["actions/checkout"], "enabled": False},
            {"matchManagers": ["github-actions"], "matchPackageNames": ["actions/checkout"], "force": {"enabled": False}},
            {"matchManagers": ["github-actions"], "matchPackageNames": ["actions/*"], "enabled": False},
        ):
            with self.subTest(action_disable_rule=action_disable_rule):
                mutated = copy.deepcopy(data)
                mutated["packageRules"].append(action_disable_rule)
                with self.assertRaises(AssertionError):
                    self._assert_runtime_pins_disabled(mutated)
                with self.assertRaises(AssertionError):
                    self._assert_github_actions_soak_and_order(mutated)

        for narrowed_reenable in (
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": ["actions/checkout"],
                "matchDatasources": ["github-tags"],
                "enabled": True,
            },
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": ["actions/checkout"],
                "matchDepTypes": ["action-input"],
                "enabled": True,
            },
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": ["actions/checkout"],
                "matchDepTypes": ["uses-with"],
                "enabled": True,
            },
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": ["actions/checkout"],
                "matchUpdateTypes": ["patch"],
                "enabled": True,
            },
        ):
            with self.subTest(narrowed_reenable=narrowed_reenable):
                mutated = copy.deepcopy(data)
                mutated["packageRules"].append(
                    {
                        "matchManagers": ["github-actions"],
                        "matchPackageNames": ["actions/checkout"],
                        "enabled": False,
                    }
                )
                mutated["packageRules"].append(narrowed_reenable)
                with self.assertRaises(AssertionError):
                    self._assert_runtime_pins_disabled(mutated)
                with self.assertRaises(AssertionError):
                    self._assert_github_actions_soak_and_order(mutated)

        for bad_suppression_rule in (
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": [
                    "python",
                    "node",
                    "ubuntu",
                    r"/^actions\/(python|node)-versions$/gi",
                ],
                "enabled": False,
            },
            {
                "matchManagers": ["!github-actions", "github-actions"],
                "matchPackageNames": [
                    "python",
                    "node",
                    "ubuntu",
                    "actions/python-versions",
                    "actions/node-versions",
                ],
                "enabled": False,
            },
            {
                "matchManagers": ["*", "!github-actions", "github-actions"],
                "matchPackageNames": [
                    "python",
                    "node",
                    "ubuntu",
                    "actions/python-versions",
                    "actions/node-versions",
                ],
                "enabled": False,
            },
            {
                "matchManagers": ["*", "github-actions", "!github-actions"],
                "matchPackageNames": [
                    "python",
                    "node",
                    "ubuntu",
                    "actions/python-versions",
                    "actions/node-versions",
                ],
                "enabled": False,
            },
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": ["!ubuntu", "*"],
                "enabled": False,
            },
        ):
            with self.subTest(bad_suppression_rule=bad_suppression_rule):
                mutated = copy.deepcopy(data)
                pin_rule = self._find_runtime_pin_rule(mutated)
                pin_rule.clear()
                pin_rule.update(bad_suppression_rule)
                with self.assertRaises(AssertionError):
                    self._assert_runtime_pins_disabled(mutated)
                with self.assertRaises(AssertionError):
                    self._assert_github_actions_soak_and_order(mutated)

        for trailing_disable in (
            {"matchPackageNames": [], "enabled": False},
            {"matchManagers": [], "enabled": False},
            {"matchPackageNames": None, "enabled": False},
            {"matchManagers": ["github-actions"], "matchPackagePatterns": [".*", "!ubuntu"], "enabled": False},
        ):
            with self.subTest(trailing_disable=trailing_disable):
                mutated = copy.deepcopy(data)
                mutated["packageRules"].append(
                    {"matchPackageNames": ["ubuntu"], "enabled": True}
                )
                mutated["packageRules"].append(trailing_disable)
                with self.assertRaises(AssertionError):
                    self._assert_runtime_pins_disabled(mutated)
                with self.assertRaises(AssertionError):
                    self._assert_github_actions_soak_and_order(mutated)

        unrelated_dep = copy.deepcopy(data)
        unrelated_dep["packageRules"].append(
            {"matchDepNames": ["actions/checkout"], "enabled": True}
        )
        self._assert_runtime_pins_disabled(unrelated_dep)
        self._assert_github_actions_soak_and_order(unrelated_dep)

    def test_top_level_github_actions_update_type_vulnerability_and_ignorePresets_guards(self):
        """Top-level github-actions manager blocks, update-type blocks
        (major/minor/patch/digest/pin/pinDigest/lockFileMaintenance/replacement/
        rollback), unsafe vulnerabilityAlerts blocks, and non-empty
        ignorePresets must fail closed in both guards."""
        data = json.loads(self._RENOVATE_PATH.read_text(encoding="utf-8"))

        # 1. Top-level "github-actions" manager block overrides.
        for bad_ga_block in (
            {"minimumReleaseAgeBehaviour": "timestamp-optional"},
            {"minimumReleaseAge": "0 days"},
            {"minimumReleaseAge": None},
            {"stabilityDays": 1},
            {"internalChecksFilter": "none"},
            {"enabled": True},
            {"enabled": False},
            {"extends": [":enableRenovate"]},
            {"ignorePresets": ["helpers:pinGitHubActionDigests"]},
            {"packageRules": [{"matchPackageNames": ["ubuntu"], "enabled": True}]},
            {"major": {"minimumReleaseAge": "0 days"}},
            "invalid",
        ):
            with self.subTest(github_actions_block=bad_ga_block):
                mutated = copy.deepcopy(data)
                mutated["github-actions"] = bad_ga_block
                with self.assertRaises(AssertionError):
                    self._assert_github_actions_soak_and_order(mutated)
                with self.assertRaises(AssertionError):
                    self._assert_runtime_pins_disabled(mutated)

        # 2. Top-level (and rule-nested) update-type blocks.
        for block_name in self._UPDATE_TYPE_BLOCKS:
            for bad_block in (
                {"minimumReleaseAge": "0 days"},
                {"stabilityDays": 1},
                {"internalChecksFilter": None},
                {"minimumReleaseAgeBehaviour": "timestamp-optional"},
                {"enabled": True},
                {"enabled": False},
                {"extends": [":enableRenovate"]},
                {"packageRules": [{"matchPackageNames": ["ubuntu"], "enabled": True}]},
                {"github-actions": {"minimumReleaseAge": "0 days"}},
            ):
                with self.subTest(update_type=block_name, bad_block=bad_block):
                    mutated = copy.deepcopy(data)
                    mutated[block_name] = bad_block
                    with self.assertRaises(AssertionError):
                        self._assert_github_actions_soak_and_order(mutated)
                    with self.assertRaises(AssertionError):
                        self._assert_runtime_pins_disabled(mutated)

        # Rule-nested update-type block inside packageRules must also fail.
        for bad_nested in (
            {"matchManagers": ["github-actions"], "minor": {"minimumReleaseAge": "0 days"}},
            {"matchManagers": ["github-actions"], "pinDigest": {"enabled": False}},
        ):
            with self.subTest(bad_nested=bad_nested):
                nested_ut = copy.deepcopy(data)
                nested_ut["packageRules"].append(bad_nested)
                with self.assertRaises(AssertionError):
                    self._assert_github_actions_soak_and_order(nested_ut)
                with self.assertRaises(AssertionError):
                    self._assert_runtime_pins_disabled(nested_ut)

        # Benign update-type config that does not weaken soak or set enabled (True or False) passes.
        ok_ut = copy.deepcopy(data)
        ok_ut["major"] = {"automerge": False}
        self._assert_github_actions_soak_and_order(ok_ut)
        self._assert_runtime_pins_disabled(ok_ut)

        # 3. vulnerabilityAlerts (object) & osvVulnerabilityAlerts (boolean) validation.
        for bad_va in (
            {"packageRules": [{"matchPackageNames": ["ubuntu"], "enabled": True}]},
            {"extends": [":enableRenovate"]},
            {"ignorePresets": ["helpers:pinGitHubActionDigests"]},
            {"force": {"minimumReleaseAge": "0 days"}},
            {"major": {"extends": [":enableRenovate"]}},
            {"major": {"minimumReleaseAge": "0 days"}},
            {"vulnerabilityAlerts": {"minimumReleaseAge": "0 days"}},
            {"github-actions": {"minimumReleaseAge": "0 days"}},
            None,
            ["invalid"],
            True,
        ):
            with self.subTest(vulnerabilityAlerts=bad_va):
                mutated = copy.deepcopy(data)
                mutated["vulnerabilityAlerts"] = bad_va
                with self.assertRaises(AssertionError):
                    self._assert_github_actions_soak_and_order(mutated)
                with self.assertRaises(AssertionError):
                    self._assert_runtime_pins_disabled(mutated)

        for ok_osv in (True, False):
            with self.subTest(osvVulnerabilityAlerts=ok_osv):
                mutated = copy.deepcopy(data)
                mutated["osvVulnerabilityAlerts"] = ok_osv
                self._assert_github_actions_soak_and_order(mutated)
                self._assert_runtime_pins_disabled(mutated)

        for bad_osv in (None, ["invalid"], {"enabled": True}, "true", 1):
            with self.subTest(bad_osvVulnerabilityAlerts=bad_osv):
                mutated = copy.deepcopy(data)
                mutated["osvVulnerabilityAlerts"] = bad_osv
                with self.assertRaises(AssertionError):
                    self._assert_github_actions_soak_and_order(mutated)
                with self.assertRaises(AssertionError):
                    self._assert_runtime_pins_disabled(mutated)

        # 4. Non-empty ignorePresets must fail closed across all guards.
        for bad_ignore in (
            ["helpers:pinGitHubActionDigests"],
            ["config:recommended"],
            "helpers:pinGitHubActionDigests",
        ):
            with self.subTest(ignorePresets=bad_ignore):
                mutated = copy.deepcopy(data)
                mutated["ignorePresets"] = bad_ignore
                with self.assertRaises(AssertionError):
                    self._assert_helpers_pinGitHubActionDigests_active(mutated)
                with self.assertRaises(AssertionError):
                    self._assert_github_actions_soak_and_order(mutated)
                with self.assertRaises(AssertionError):
                    self._assert_runtime_pins_disabled(mutated)

        ok_empty_ignore = copy.deepcopy(data)
        ok_empty_ignore["ignorePresets"] = []
        self._assert_helpers_pinGitHubActionDigests_active(ok_empty_ignore)
        self._assert_github_actions_soak_and_order(ok_empty_ignore)
        self._assert_runtime_pins_disabled(ok_empty_ignore)

    def test_suppression_guard_rejects_narrowing_matchers(self):
        """Adding narrowing matchers (e.g. matchDatasources or matchUpdateTypes)
        to the enabled:false suppression rule must fail the guard."""
        data = json.loads(self._RENOVATE_PATH.read_text(encoding="utf-8"))
        for key, value in (
            ("matchDatasources", ["github-releases"]),
            ("matchUpdateTypes", ["major"]),
        ):
            with self.subTest(matcher=key):
                mutated = copy.deepcopy(data)
                self._find_runtime_pin_rule(mutated)[key] = value
                with self.assertRaises(AssertionError):
                    self._assert_runtime_pins_disabled(mutated)
                with self.assertRaises(AssertionError):
                    self._assert_github_actions_soak_and_order(mutated)

    def _assert_no_allowedVersions_for_python_or_node(self, data: dict) -> None:
        """Assert no packageRule uses allowedVersions for python or node."""
        rules = data.get("packageRules", [])
        py_node_records = [
            rec for rec in self._PINNED_RUNTIME_RECORDS if rec[0] != "ubuntu"
        ]
        for rule in rules:
            if (
                isinstance(rule, dict)
                and "allowedVersions" in rule
                and self._rule_matches_github_actions(
                    rule, fail_closed_match=True
                )
            ):
                bad = [
                    (dep, pkg)
                    for dep, pkg, dss in py_node_records
                    if self._rule_matches_record(
                        rule, dep, pkg, dss, fail_closed_match=True
                    )
                ]
                self.assertFalse(
                    bad,
                    f"Rule for {bad} uses allowedVersions, which is ignored "
                    "by python/node datasources — use enabled:false instead",
                )

    def test_no_allowedVersions_for_python_or_node(self):
        """No packageRule may use allowedVersions for python or node.
        The python-version and node-version datasources do not support
        range expressions, so allowedVersions is silently ignored and
        updates still queue."""
        data = json.loads(self._RENOVATE_PATH.read_text(encoding="utf-8"))
        self._assert_no_allowedVersions_for_python_or_node(data)

        for bad_rule in (
            {
                "matchDepNames": ["python"],
                "matchPackageNames": ["actions/*"],
                "allowedVersions": "<3.15",
            },
            {
                "matchPackageNames": ["{python,node}"],
                "allowedVersions": "<24",
            },
        ):
            with self.subTest(bad_rule=bad_rule):
                mutated = copy.deepcopy(data)
                mutated["packageRules"].append(bad_rule)
                with self.assertRaises(AssertionError):
                    self._assert_no_allowedVersions_for_python_or_node(mutated)


class TestWorkflowRunners(unittest.TestCase):
    """Verify GitHub Actions workflows do not use deprecated runner images."""

    _WORKFLOWS_DIR = (
        Path(__file__).resolve().parent.parent / ".github" / "workflows"
    )
    _YAML_SIMPLE_ESCAPES = {
        "\\": "\\",
        '"': '"',
        "/": "/",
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
        "N": "\x85",
        "_": "\xa0",
        "L": "\u2028",
        "P": "\u2029",
    }

    @classmethod
    def _decode_yaml_double_quoted_escapes(cls, raw: str) -> str:
        """Decode YAML double-quoted escape sequences and line-folding continuations."""
        out: list[str] = []
        idx = 0
        length = len(raw)
        while idx < length:
            ch = raw[idx]
            if ch == "\\" and idx + 1 < length:
                nxt = raw[idx + 1]
                if nxt in ("\n", "\r"):
                    idx += 2
                    if nxt == "\r" and idx < length and raw[idx] == "\n":
                        idx += 1
                    while idx < length and raw[idx] in (" ", "\t"):
                        idx += 1
                    continue
                if nxt == "x" and idx + 3 < length:
                    hex_part = raw[idx + 2 : idx + 4]
                    if all(c in "0123456789abcdefABCDEF" for c in hex_part):
                        out.append(chr(int(hex_part, 16)))
                        idx += 4
                        continue
                if nxt == "u" and idx + 5 < length:
                    hex_part = raw[idx + 2 : idx + 6]
                    if all(c in "0123456789abcdefABCDEF" for c in hex_part):
                        out.append(chr(int(hex_part, 16)))
                        idx += 6
                        continue
                if nxt == "U" and idx + 9 < length:
                    hex_part = raw[idx + 2 : idx + 10]
                    if all(c in "0123456789abcdefABCDEF" for c in hex_part):
                        code = int(hex_part, 16)
                        if code <= 0x10FFFF:
                            out.append(chr(code))
                            idx += 10
                            continue
                if nxt in cls._YAML_SIMPLE_ESCAPES:
                    out.append(cls._YAML_SIMPLE_ESCAPES[nxt])
                    idx += 2
                    continue
                out.append(ch)
                idx += 1
            elif ch == "\n":
                idx += 1
                while idx < length and raw[idx] in (" ", "\t"):
                    idx += 1
                out.append(" ")
            else:
                out.append(ch)
                idx += 1
        return "".join(out)

    @staticmethod
    def _parse_block_scalar_header(rest_of_line: str) -> tuple[bool, int | None]:
        """Parse a YAML ``|``/``>`` block-scalar header, returning ``(is_header, explicit_indent)``."""
        stripped = rest_of_line.lstrip(" \t")
        if not stripped or stripped[0] not in ("|", ">"):
            return False, None
        match = re.fullmatch(
            r"(?:[+-]([1-9])?|([1-9])[+-]?)?(?:[ \t]+(?:#.*)?)?",
            stripped[1:],
        )
        if not match:
            return False, None
        digit = match.group(1) or match.group(2)
        return True, (int(digit) if digit else None)

    @staticmethod
    def _decode_yaml_single_quoted(raw: str) -> str:
        """Decode YAML single-quoted escapes (``''`` -> ``'``) and line folding."""
        out: list[str] = []
        idx = 0
        length = len(raw)
        while idx < length:
            ch = raw[idx]
            if ch == "'" and idx + 1 < length and raw[idx + 1] == "'":
                out.append("'")
                idx += 2
            elif ch == "\n":
                idx += 1
                while idx < length and raw[idx] in (" ", "\t"):
                    idx += 1
                out.append(" ")
            elif ch == "\r":
                idx += 1
            else:
                out.append(ch)
                idx += 1
        return "".join(out)

    @classmethod
    def _emit_quoted_yaml_token(cls, quote: str, raw: str) -> str:
        """Decode and re-escape a YAML quoted scalar into a single-line literal."""
        if quote == '"':
            decoded = cls._decode_yaml_double_quoted_escapes(raw)
            safe = (
                decoded.replace("\\", "\\\\")
                .replace('"', '\\"')
                .replace("\n", "\\n")
                .replace("\r", "\\r")
            )
            return f'"{safe}"'
        decoded = cls._decode_yaml_single_quoted(raw)
        safe = decoded.replace("'", "''").replace("\n", " ").replace("\r", " ")
        return f"'{safe}'"

    @classmethod
    def _scan_yaml_lines(cls, text: str) -> list[tuple[int, str, bool]]:
        """Return ``(lineno, code_without_comments_and_decoded, in_block_scalar)`` per line.

        Tracks quote and flow-collection depth across lines so multiline quoted
        scalars/keys, multiline flow mappings, JSON-style mappings without
        spaces after ``:``, plain-scalar apostrophes (``Build '90s app``),
        block scalars, and hex/unicode escapes are handled.
        """
        results: list[tuple[int, str, bool]] = []
        quote: str | None = None
        quote_buf: list[str] = []
        quote_start_line = 1
        quote_result_idx = 0
        quote_node_indent = 0
        block_parent_indent: int | None = None
        block_indent: int | None = None
        flow_depth = 0

        lines = text.splitlines()
        for lineno, line in enumerate(lines, 1):
            stripped_leading = line.lstrip(" ")
            indent = len(line) - len(stripped_leading)

            if quote is None:
                if block_parent_indent is not None:
                    if not line.strip():
                        results.append((lineno, "", True))
                        continue
                    if block_indent is None:
                        if indent > block_parent_indent:
                            block_indent = indent
                            results.append((lineno, line, True))
                            continue
                        block_parent_indent = None
                    elif indent >= block_indent:
                        results.append((lineno, line, True))
                        continue
                    else:
                        block_parent_indent = None
                        block_indent = None

            out_chars: list[str] = []
            idx = 0
            length = len(line)
            at_node_start = True
            node_indent = indent
            active_splice_idx: int | None = None

            while idx < length:
                ch = line[idx]
                if quote == '"':
                    if ch == "\\" and idx + 1 < length:
                        quote_buf.append(ch)
                        quote_buf.append(line[idx + 1])
                        idx += 2
                        continue
                    if ch == '"':
                        token = cls._emit_quoted_yaml_token('"', "".join(quote_buf))
                        out_chars.append(token)
                        if lineno > quote_start_line:
                            if active_splice_idx is None:
                                active_splice_idx = quote_result_idx
                            node_indent = quote_node_indent
                        quote_buf.clear()
                        quote = None
                        at_node_start = False
                        idx += 1
                        continue
                    quote_buf.append(ch)
                    idx += 1
                elif quote == "'":
                    if ch == "'":
                        if idx + 1 < length and line[idx + 1] == "'":
                            quote_buf.append("''")
                            idx += 2
                            continue
                        token = cls._emit_quoted_yaml_token("'", "".join(quote_buf))
                        out_chars.append(token)
                        if lineno > quote_start_line:
                            if active_splice_idx is None:
                                active_splice_idx = quote_result_idx
                            node_indent = quote_node_indent
                        quote_buf.clear()
                        quote = None
                        at_node_start = False
                        idx += 1
                        continue
                    quote_buf.append(ch)
                    idx += 1
                else:
                    if ch in (" ", "\t"):
                        out_chars.append(ch)
                        idx += 1
                        continue
                    if ch == "#" and (idx == 0 or line[idx - 1] in (" ", "\t")):
                        break
                    if ch in ('"', "'") and at_node_start:
                        quote = ch
                        quote_buf.clear()
                        quote_start_line = lineno
                        quote_result_idx = (
                            active_splice_idx
                            if active_splice_idx is not None
                            else len(results)
                        )
                        quote_node_indent = node_indent
                        idx += 1
                        continue
                    out_chars.append(ch)
                    next_is_ws_or_eol = idx + 1 == length or line[idx + 1] in (
                        " ",
                        "\t",
                    )
                    if ch in ("[", "{"):
                        if at_node_start or flow_depth > 0:
                            flow_depth += 1
                            at_node_start = True
                        else:
                            at_node_start = False
                    elif ch in ("]", "}"):
                        if flow_depth > 0:
                            flow_depth -= 1
                        at_node_start = False
                    elif ch == ",":
                        at_node_start = flow_depth > 0
                    elif (
                        (ch == ":" and (next_is_ws_or_eol or flow_depth > 0))
                        or (ch in ("-", "?") and at_node_start and next_is_ws_or_eol)
                    ):
                        if next_is_ws_or_eol:
                            is_block, explicit_indent = cls._parse_block_scalar_header(
                                line[idx + 1 :]
                            )
                            if is_block:
                                parent_col = node_indent
                                block_parent_indent = parent_col
                                block_indent = (
                                    parent_col + explicit_indent
                                    if explicit_indent is not None
                                    else None
                                )
                                break
                        if ch in ("-", "?") and flow_depth == 0:
                            scan_col = idx + 1
                            while scan_col < length and line[scan_col] in (" ", "\t"):
                                scan_col += 1
                            node_indent = scan_col
                        at_node_start = True
                    else:
                        at_node_start = False
                    idx += 1

            if quote is not None:
                quote_buf.append("\n")

            if active_splice_idx is not None:
                start_ln, start_text, start_blk = results[active_splice_idx]
                results[active_splice_idx] = (
                    start_ln,
                    f"{start_text}{''.join(out_chars)}",
                    start_blk,
                )
                results.append((lineno, "", False))
            else:
                results.append((lineno, "".join(out_chars), False))

        if quote is not None and quote_buf:
            token = cls._emit_quoted_yaml_token(quote, "".join(quote_buf))
            start_ln, start_text, start_blk = results[quote_result_idx]
            results[quote_result_idx] = (
                start_ln,
                f"{start_text}{token}",
                start_blk,
            )
        return results

    @classmethod
    def _strip_yaml_comment(cls, line: str) -> str:
        """Strip a trailing YAML ``# ...`` comment outside quoted strings."""
        scanned = cls._scan_yaml_lines(line)
        return scanned[0][1] if scanned else line

    @classmethod
    def _extract_action_repo_from_value(cls, raw_val: str) -> str | None:
        """Extract ``owner/repo`` from a YAML ``uses:`` scalar value, or None."""
        text = raw_val.strip()
        if not text:
            return None
        if text[0] == '"' and len(text) >= 2 and text.endswith('"'):
            text = cls._decode_yaml_double_quoted_escapes(text[1:-1]).strip()
        elif text[0] == "'" and len(text) >= 2 and text.endswith("'"):
            text = cls._decode_yaml_single_quoted(text[1:-1]).strip()
        if not text:
            return None
        token = text.split()[0]
        if token.startswith("./") or token.startswith("docker://"):
            return None
        repo = token.split("@", 1)[0]
        parts = repo.split("/")
        if len(parts) >= 2 and parts[0] and parts[1]:
            return f"{parts[0]}/{parts[1]}"
        return None

    @classmethod
    def _collect_workflow_pinned_actions(cls, workflows_dir: Path) -> set[str]:
        """Extract owner/repo GitHub Actions referenced via ``uses:`` outside comments/block scalars."""
        actions: set[str] = set()
        for wf in sorted(workflows_dir.iterdir()):
            if not (wf.is_file() and wf.suffix in (".yml", ".yaml")):
                continue
            text = wf.read_text(encoding="utf-8")
            flow_stack: list[str] = []
            uses_indent: int | None = None
            for _lineno, code_part, in_block in cls._scan_yaml_lines(text):
                if in_block:
                    if uses_indent is not None and code_part.strip():
                        b_indent = len(code_part) - len(code_part.lstrip(" "))
                        if b_indent > uses_indent:
                            repo = cls._extract_action_repo_from_value(code_part)
                            if repo:
                                actions.add(repo)
                            uses_indent = None
                    continue
                stripped = code_part.lstrip(" ")
                indent = len(code_part) - len(stripped)
                if not stripped:
                    continue
                prev_stack = flow_stack
                flow_stack = cls._update_yaml_flow_stack(code_part, prev_stack)
                tail_scan_part = code_part
                tail_scan_stack = prev_stack
                if uses_indent is not None:
                    if indent > uses_indent or prev_stack:
                        if prev_stack:
                            val_start = indent
                            val_part = cls._slice_yaml_flow_value_tail(
                                code_part, val_start
                            )
                            repo = cls._extract_action_repo_from_value(val_part)
                            if repo:
                                actions.add(repo)
                            uses_indent = None
                            val_end = val_start + len(val_part)
                            tail_scan_part = code_part[val_end:]
                            tail_scan_stack = cls._update_yaml_flow_stack(
                                code_part[:val_end], prev_stack
                            )
                        else:
                            repo = cls._extract_action_repo_from_value(stripped)
                            if repo:
                                actions.add(repo)
                            uses_indent = None
                            continue
                    else:
                        uses_indent = None
                for _key, raw_tail in cls._extract_yaml_mapping_tails(
                    tail_scan_part,
                    frozenset({"uses"}),
                    flow_stack=tail_scan_stack,
                ):
                    tail = raw_tail.strip()
                    if not tail or cls._parse_block_scalar_header(tail)[0]:
                        uses_indent = indent
                    else:
                        repo = cls._extract_action_repo_from_value(tail)
                        if repo:
                            actions.add(repo)
        return actions

    @staticmethod
    def _yaml_flow_delta(code_part: str, *, initial_depth: int = 0) -> int:
        """Return net ``[``/``{`` minus ``]``/``}`` flow depth outside quotes/plain scalars."""
        depth = initial_depth
        quote: str | None = None
        at_node_start = True
        idx = 0
        length = len(code_part)
        while idx < length:
            ch = code_part[idx]
            if quote == '"':
                if ch == "\\" and idx + 1 < length:
                    idx += 2
                    continue
                if ch == '"':
                    quote = None
                    at_node_start = False
                idx += 1
            elif quote == "'":
                if ch == "'":
                    if idx + 1 < length and code_part[idx + 1] == "'":
                        idx += 2
                        continue
                    quote = None
                    at_node_start = False
                idx += 1
            else:
                if ch in (" ", "\t"):
                    idx += 1
                    continue
                if ch in ('"', "'") and at_node_start:
                    quote = ch
                elif ch in ("[", "{"):
                    if at_node_start or depth > 0:
                        depth += 1
                        at_node_start = True
                    else:
                        at_node_start = False
                elif ch in ("]", "}"):
                    if depth > 0:
                        depth -= 1
                    at_node_start = False
                elif ch == ",":
                    at_node_start = depth > 0
                elif (
                    ch == ":"
                    and (
                        idx + 1 == length
                        or code_part[idx + 1] in (" ", "\t")
                        or depth > 0
                    )
                ) or (
                    ch in ("-", "?")
                    and at_node_start
                    and (idx + 1 == length or code_part[idx + 1] in (" ", "\t"))
                ):
                    at_node_start = True
                else:
                    at_node_start = False
                idx += 1
        return depth - initial_depth

    @classmethod
    def _split_yaml_job_scopes(
        cls, scanned: list[tuple[int, str, bool]]
    ) -> list[list[tuple[int, str, bool]]]:
        """Partition scanned YAML lines into per-job buckets under top-level ``jobs:``."""
        jobs_header_re = re.compile(r'^["\']?jobs["\']?\s*:\s*$')
        scopes: list[list[tuple[int, str, bool]]] = [[]]
        jobs_indent: int | None = None
        job_key_indent: int | None = None
        flow_depth = 0
        for lineno, code_part, in_block in scanned:
            if in_block or not code_part.strip():
                scopes[-1].append((lineno, code_part, in_block))
                continue
            prev_flow = flow_depth
            flow_depth = max(
                0,
                flow_depth + cls._yaml_flow_delta(code_part, initial_depth=flow_depth),
            )
            if prev_flow > 0:
                scopes[-1].append((lineno, code_part, in_block))
                continue
            stripped = code_part.lstrip(" ")
            indent = len(code_part) - len(stripped)
            if jobs_indent is not None:
                is_seq_item = stripped == "-" or stripped.startswith("- ")
                if indent <= jobs_indent and not is_seq_item:
                    jobs_indent = None
                    job_key_indent = None
                    if scopes[-1]:
                        scopes.append([])
                elif job_key_indent is None:
                    job_key_indent = indent
                    if scopes[-1]:
                        scopes.append([])
                elif indent == job_key_indent and not is_seq_item:
                    if scopes[-1]:
                        scopes.append([])
            scopes[-1].append((lineno, code_part, in_block))
            if jobs_indent is None and jobs_header_re.match(stripped):
                jobs_indent = indent
                job_key_indent = None
        return scopes

    @classmethod
    def _update_yaml_flow_stack(
        cls, code_part: str, flow_stack: list[str]
    ) -> list[str]:
        """Return updated ``[`` / ``{`` stack after scanning *code_part* outside quotes/plain scalars."""
        stack = list(flow_stack)
        quote: str | None = None
        at_node_start = True
        idx = 0
        length = len(code_part)
        while idx < length:
            ch = code_part[idx]
            if quote == '"':
                if ch == "\\" and idx + 1 < length:
                    idx += 2
                    continue
                if ch == '"':
                    quote = None
                    at_node_start = False
                idx += 1
            elif quote == "'":
                if ch == "'":
                    if idx + 1 < length and code_part[idx + 1] == "'":
                        idx += 2
                        continue
                    quote = None
                    at_node_start = False
                idx += 1
            else:
                if ch in (" ", "\t"):
                    idx += 1
                    continue
                if ch in ('"', "'") and at_node_start:
                    quote = ch
                elif ch in ("[", "{"):
                    if at_node_start or stack:
                        stack.append(ch)
                        at_node_start = True
                    else:
                        at_node_start = False
                elif ch in ("]", "}"):
                    if stack:
                        stack.pop()
                    at_node_start = False
                elif ch == ",":
                    at_node_start = bool(stack)
                elif (
                    ch == ":"
                    and (
                        idx + 1 == length
                        or code_part[idx + 1] in (" ", "\t")
                        or bool(stack)
                    )
                ) or (
                    ch in ("-", "?")
                    and at_node_start
                    and (idx + 1 == length or code_part[idx + 1] in (" ", "\t"))
                ):
                    at_node_start = True
                else:
                    at_node_start = False
                idx += 1
        return stack

    @staticmethod
    def _slice_yaml_flow_value_tail(code_part: str, start_idx: int) -> str:
        """Slice one flow-mapping value from *start_idx* up to depth-0 ``,`` or ``}``."""
        rel_depth = 0
        quote: str | None = None
        at_node_start = True
        idx = start_idx
        length = len(code_part)
        while idx < length:
            ch = code_part[idx]
            if quote == '"':
                if ch == "\\" and idx + 1 < length:
                    idx += 2
                    continue
                if ch == '"':
                    quote = None
                    at_node_start = False
                idx += 1
            elif quote == "'":
                if ch == "'":
                    if idx + 1 < length and code_part[idx + 1] == "'":
                        idx += 2
                        continue
                    quote = None
                    at_node_start = False
                idx += 1
            else:
                if ch in (" ", "\t"):
                    idx += 1
                    continue
                if ch in ('"', "'") and at_node_start:
                    quote = ch
                elif ch in ("[", "{"):
                    if at_node_start or rel_depth > 0:
                        rel_depth += 1
                        at_node_start = True
                    else:
                        at_node_start = False
                elif ch in ("]", "}"):
                    if rel_depth == 0:
                        if ch == "}":
                            return code_part[start_idx:idx]
                        at_node_start = False
                    else:
                        rel_depth -= 1
                        at_node_start = False
                elif ch == ",":
                    if rel_depth == 0:
                        return code_part[start_idx:idx]
                    at_node_start = True
                elif ch == ":":
                    at_node_start = True
                else:
                    at_node_start = False
                idx += 1
        return code_part[start_idx:]

    @classmethod
    def _extract_yaml_mapping_tails(
        cls,
        code_part: str,
        key_names: frozenset[str],
        *,
        flow_stack: list[str] | None = None,
    ) -> list[tuple[str, str]]:
        """Extract ``(key_lower, tail_after_colon)`` for real YAML mapping keys in *code_part*."""
        stack = list(flow_stack) if flow_stack else []
        found: list[tuple[str, str]] = []
        idx = 0
        length = len(code_part)
        at_node_start = True
        can_read_key = not stack or stack[-1] == "{"
        while idx < length:
            ch = code_part[idx]
            if ch in (" ", "\t"):
                idx += 1
                continue
            if can_read_key and at_node_start:
                if not stack and ch in ("-", "?") and (
                    idx + 1 == length or code_part[idx + 1] in (" ", "\t")
                ):
                    idx += 1
                    continue
                if ch in ('"', "'"):
                    q = ch
                    start = idx + 1
                    scan = start
                    key_chars: list[str] = []
                    closed = False
                    while scan < length:
                        c = code_part[scan]
                        if q == '"':
                            if c == "\\" and scan + 1 < length:
                                nxt = code_part[scan + 1]
                                key_chars.append(nxt)
                                scan += 2
                                continue
                            if c == '"':
                                closed = True
                                scan += 1
                                break
                            key_chars.append(c)
                            scan += 1
                        else:
                            if c == "'":
                                if scan + 1 < length and code_part[scan + 1] == "'":
                                    key_chars.append("'")
                                    scan += 2
                                    continue
                                closed = True
                                scan += 1
                                break
                            key_chars.append(c)
                            scan += 1
                    if closed:
                        after = scan
                        while after < length and code_part[after] in (" ", "\t"):
                            after += 1
                        if after < length and code_part[after] == ":":
                            key_lower = "".join(key_chars).lower()
                            if key_lower in key_names:
                                tail = (
                                    cls._slice_yaml_flow_value_tail(
                                        code_part, after + 1
                                    )
                                    if stack
                                    else code_part[after + 1 :]
                                )
                                found.append((key_lower, tail))
                            idx = after + 1
                            at_node_start = True
                            can_read_key = False
                            continue
                        idx = scan
                        at_node_start = False
                        can_read_key = False
                        continue
                elif ch not in ("[", "]", "{", "}", ","):
                    scan = idx
                    while scan < length:
                        c = code_part[scan]
                        if c in ("[", "]", "{", "}", ","):
                            break
                        if c == ":" and (
                            scan + 1 == length
                            or code_part[scan + 1] in (" ", "\t")
                            or bool(stack)
                        ):
                            key_lower = code_part[idx:scan].strip().lower()
                            if key_lower in key_names:
                                tail = (
                                    cls._slice_yaml_flow_value_tail(
                                        code_part, scan + 1
                                    )
                                    if stack
                                    else code_part[scan + 1 :]
                                )
                                found.append((key_lower, tail))
                            idx = scan + 1
                            at_node_start = True
                            can_read_key = False
                            break
                        scan += 1
                    else:
                        break
                    if code_part[idx - 1 : idx] == ":" and scan < length and code_part[scan] == ":":
                        continue
            if ch == '"' and at_node_start:
                idx += 1
                while idx < length:
                    if code_part[idx] == "\\" and idx + 1 < length:
                        idx += 2
                        continue
                    if code_part[idx] == '"':
                        idx += 1
                        break
                    idx += 1
                at_node_start = False
                can_read_key = False
                continue
            if ch == "'" and at_node_start:
                idx += 1
                while idx < length:
                    if code_part[idx] == "'":
                        if idx + 1 < length and code_part[idx + 1] == "'":
                            idx += 2
                            continue
                        idx += 1
                        break
                    idx += 1
                at_node_start = False
                can_read_key = False
                continue
            if ch in ("[", "{"):
                if at_node_start or stack:
                    stack.append(ch)
                    at_node_start = True
                    can_read_key = ch == "{"
                else:
                    at_node_start = False
                    can_read_key = False
            elif ch in ("]", "}"):
                if stack:
                    stack.pop()
                at_node_start = False
                can_read_key = False
            elif ch == ",":
                at_node_start = bool(stack)
                can_read_key = bool(stack) and stack[-1] == "{"
            else:
                at_node_start = False
            idx += 1
        return found

    def _assert_no_deprecated_ubuntu_22_04(self, workflows_dir: Path) -> None:
        workflow_files = sorted(
            p
            for p in workflows_dir.iterdir()
            if p.is_file() and p.suffix in (".yml", ".yaml")
        )
        self.assertTrue(
            workflow_files,
            f"Expected workflow files under {workflows_dir}",
        )
        matrix_ref_re = re.compile(
            r"\bmatrix(?:\.([A-Za-z0-9_-]+)|\[\s*(''|\\\"|['\"])([A-Za-z0-9_-]+)\2\s*\])",
            re.IGNORECASE,
        )
        offenders: list[str] = []
        for wf in workflow_files:
            text = wf.read_text(encoding="utf-8")
            raw_lines = text.splitlines()
            scanned = self._scan_yaml_lines(text)
            flagged_lines: set[int] = set()

            for scope in self._split_yaml_job_scopes(scanned):
                runs_on_texts: list[tuple[int, str]] = []
                runs_on_indent: int | None = None
                runs_on_flow = 0
                scope_flow_stack: list[str] = []
                for lineno, code_part, in_block in scope:
                    if in_block:
                        if runs_on_indent is not None:
                            if not code_part.strip():
                                continue
                            b_indent = len(code_part) - len(code_part.lstrip(" "))
                            if b_indent > runs_on_indent:
                                runs_on_texts.append((lineno, code_part))
                        continue
                    prev_stack = scope_flow_stack
                    scope_flow_stack = self._update_yaml_flow_stack(
                        code_part, prev_stack
                    )
                    stripped = code_part.lstrip(" ")
                    indent = len(code_part) - len(stripped)
                    is_seq_item = stripped == "-" or stripped.startswith("- ")
                    if runs_on_indent is not None or runs_on_flow > 0:
                        if not stripped:
                            continue
                        if runs_on_flow > 0:
                            runs_on_texts.append((lineno, code_part))
                            runs_on_flow = max(
                                0,
                                runs_on_flow
                                + self._yaml_flow_delta(
                                    code_part, initial_depth=runs_on_flow
                                ),
                            )
                            if runs_on_flow == 0:
                                runs_on_indent = None
                            continue
                        if indent > runs_on_indent or (
                            indent == runs_on_indent and is_seq_item
                        ):
                            runs_on_texts.append((lineno, code_part))
                            runs_on_flow = max(
                                0, self._yaml_flow_delta(code_part)
                            )
                            continue
                        runs_on_indent = None
                        runs_on_flow = 0
                    for _key, raw_tail in self._extract_yaml_mapping_tails(
                        code_part,
                        frozenset({"runs-on"}),
                        flow_stack=prev_stack,
                    ):
                        tail = raw_tail.strip()
                        if (
                            not tail
                            or self._parse_block_scalar_header(tail)[0]
                        ):
                            runs_on_indent = indent
                            runs_on_flow = 0
                        else:
                            runs_on_texts.append((lineno, tail))
                            tail_flow = max(0, self._yaml_flow_delta(tail))
                            if tail_flow > 0:
                                runs_on_indent = indent
                                runs_on_flow = tail_flow

                referenced_matrix_keys: set[str] = set()
                for lineno, val in runs_on_texts:
                    lower_val = val.lower()
                    if "ubuntu-22.04" in lower_val or "ubuntu-${{" in lower_val:
                        flagged_lines.add(lineno)
                    for dot_key, _q, bracket_key in matrix_ref_re.findall(val):
                        referenced_matrix_keys.add(
                            (dot_key or bracket_key).lower()
                        )

                if not referenced_matrix_keys:
                    continue

                matrix_indent: int | None = None
                matrix_flow = 0
                matrix_key_indent: int | None = None
                matrix_key_flow = 0
                matrix_flow_stack: list[str] = []
                for lineno, code_part, in_block in scope:
                    if in_block:
                        if matrix_key_indent is not None:
                            if not code_part.strip():
                                continue
                            b_indent = len(code_part) - len(code_part.lstrip(" "))
                            if b_indent > matrix_key_indent:
                                lower_line = code_part.lower()
                                if (
                                    "ubuntu-22.04" in lower_line
                                    or "ubuntu-${{" in lower_line
                                ):
                                    flagged_lines.add(lineno)
                        continue
                    prev_stack = matrix_flow_stack
                    matrix_flow_stack = self._update_yaml_flow_stack(
                        code_part, prev_stack
                    )
                    stripped = code_part.lstrip(" ")
                    indent = len(code_part) - len(stripped)
                    is_seq_item = stripped == "-" or stripped.startswith("- ")
                    if matrix_indent is not None or matrix_flow > 0:
                        if not stripped:
                            continue
                        prev_matrix_flow = matrix_flow
                        if prev_matrix_flow > 0:
                            matrix_flow = max(
                                0,
                                prev_matrix_flow
                                + self._yaml_flow_delta(
                                    code_part, initial_depth=prev_matrix_flow
                                ),
                            )
                        elif indent <= matrix_indent:
                            matrix_indent = None
                            matrix_key_indent = None
                            matrix_key_flow = 0
                        if matrix_indent is not None or prev_matrix_flow > 0:
                            if (
                                matrix_key_indent is not None
                                or matrix_key_flow > 0
                            ):
                                if matrix_key_flow > 0:
                                    lower_line = code_part.lower()
                                    if (
                                        "ubuntu-22.04" in lower_line
                                        or "ubuntu-${{" in lower_line
                                    ):
                                        flagged_lines.add(lineno)
                                    matrix_key_flow = max(
                                        0,
                                        matrix_key_flow
                                        + self._yaml_flow_delta(
                                            code_part,
                                            initial_depth=matrix_key_flow,
                                        ),
                                    )
                                    if matrix_key_flow == 0:
                                        matrix_key_indent = None
                                    if prev_matrix_flow > 0 and matrix_flow == 0:
                                        matrix_indent = None
                                        matrix_key_indent = None
                                        matrix_key_flow = 0
                                    continue
                                if indent > matrix_key_indent or (
                                    indent == matrix_key_indent and is_seq_item
                                ):
                                    lower_line = code_part.lower()
                                    if (
                                        "ubuntu-22.04" in lower_line
                                        or "ubuntu-${{" in lower_line
                                    ):
                                        flagged_lines.add(lineno)
                                    kf = max(0, self._yaml_flow_delta(code_part))
                                    if kf > 0:
                                        matrix_key_flow = kf
                                    if prev_matrix_flow > 0 and matrix_flow == 0:
                                        matrix_indent = None
                                        matrix_key_indent = None
                                        matrix_key_flow = 0
                                    continue
                                matrix_key_indent = None
                            key_matches = self._extract_yaml_mapping_tails(
                                code_part,
                                frozenset(referenced_matrix_keys),
                                flow_stack=prev_stack,
                            )
                            for _matched_key, raw_key_tail in key_matches:
                                key_tail = raw_key_tail.strip()
                                if (
                                    not key_tail
                                    or self._parse_block_scalar_header(
                                        key_tail
                                    )[0]
                                ):
                                    if matrix_key_flow == 0:
                                        matrix_key_indent = indent
                                        matrix_key_flow = 0
                                else:
                                    lower_kt = key_tail.lower()
                                    if (
                                        "ubuntu-22.04" in lower_kt
                                        or "ubuntu-${{" in lower_kt
                                    ):
                                        flagged_lines.add(lineno)
                                    kf = max(0, self._yaml_flow_delta(key_tail))
                                    if kf > matrix_key_flow:
                                        matrix_key_indent = indent
                                        matrix_key_flow = kf
                            if prev_matrix_flow > 0 and matrix_flow == 0:
                                matrix_indent = None
                                matrix_key_indent = None
                                matrix_key_flow = 0
                            continue
                    m_matches = self._extract_yaml_mapping_tails(
                        code_part,
                        frozenset({"matrix"}),
                        flow_stack=prev_stack,
                    )
                    for _m_key, raw_m_tail in m_matches:
                        m_tail = raw_m_tail.strip()
                        if m_tail:
                            mf = max(0, self._yaml_flow_delta(m_tail))
                            if mf > matrix_flow:
                                matrix_indent = indent
                                matrix_flow = mf
                            inner_matches = self._extract_yaml_mapping_tails(
                                m_tail,
                                frozenset(referenced_matrix_keys),
                                flow_stack=[],
                            )
                            for _inner_key, raw_inner_tail in inner_matches:
                                key_tail = raw_inner_tail.strip()
                                lower_kt = key_tail.lower()
                                if key_tail and (
                                    "ubuntu-22.04" in lower_kt
                                    or "ubuntu-${{" in lower_kt
                                ):
                                    flagged_lines.add(lineno)
                                if mf > 0:
                                    kf = max(
                                        0, self._yaml_flow_delta(key_tail)
                                    )
                                    if key_tail and kf > matrix_key_flow:
                                        matrix_key_indent = indent
                                        matrix_key_flow = kf
                                    elif not key_tail and matrix_key_flow == 0:
                                        matrix_key_indent = indent
                                        matrix_key_flow = 0
                        elif matrix_flow == 0:
                            matrix_indent = indent
                            matrix_flow = 0

            for lineno in sorted(flagged_lines):
                raw_line = (
                    raw_lines[lineno - 1].strip()
                    if 1 <= lineno <= len(raw_lines)
                    else ""
                )
                offenders.append(f"{wf.name}:{lineno}: {raw_line}")
        self.assertEqual(
            offenders,
            [],
            "Deprecated ubuntu-22.04 (or dynamic ubuntu-${{ ... }}) found in "
            "GitHub Actions workflows (migrate to ubuntu-24.04):\n"
            + "\n".join(offenders),
        )

    def test_no_deprecated_ubuntu_22_04(self):
        """No workflow under .github/workflows/ may reference deprecated
        ubuntu-22.04 runners."""
        self._assert_no_deprecated_ubuntu_22_04(self._WORKFLOWS_DIR)

    def test_yaml_comments_referencing_ubuntu_22_04_are_ignored(self):
        """Comments mentioning ubuntu-22.04 outside quotes (including plain-scalar
        apostrophes after spaces) must be accepted."""
        self.assertEqual(
            self._strip_yaml_comment("name: Build '90s app  # migrated from ubuntu-22.04"),
            "name: Build '90s app  ",
        )
        self.assertEqual(
            self._decode_yaml_double_quoted_escapes("\\U00110000"),
            "\\U00110000",
        )
        with tempfile.TemporaryDirectory(prefix="wf_runner_ok_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(
                "name: Build '90s app  # migrated from ubuntu-22.04\n"
                "jobs:\n"
                "  test:\n"
                "    # runs-on: ubuntu-22.04\n"
                "    runs-on: ubuntu-24.04  # migrated from ubuntu-22.04\n"
                "    env:\n"
                "      A: Bob's build  # old: ubuntu-22.04\n"
                "      B: Fix foo, '90s build  # old: ubuntu-22.04\n"
                "      C: CI - '90s mode  # old: ubuntu-22.04\n"
                "      D: Build [1\n"
                "      E: https://x:'90s  # old: ubuntu-22.04\n"
                "      F: 'it''s ok'  # migrated from ubuntu-22.04\n"
                '      G: "escaped \\" # quote"  # old: ubuntu-22.04\n'
                '      H: {"a":"val #1", "runs-on":"ubuntu-24.04"}  # old: ubuntu-22.04\n'
                '      NOTE: "runs-on: ubuntu-22.04"\n'
                "      SQ_RUNS_ON: 'line 1\n"
                "        runs-on: ubuntu-22.04'\n"
                "      SQ_BRACKET: 'line 1\n"
                "        [literal text'\n"
                "    steps:\n"
                "      - name: Script\n"
                "        run: |\n"
                "          echo \"don't break\n"
                "          echo runs-on: ubuntu-22.04\n"
                "          still bash\"\n"
                '      - run: "echo runs-on: ubuntu-22.04"\n'
                "      - run: echo runs-on: ubuntu-22.04\n"
                "      - run: echo ok  # old: ubuntu-22.04\n"
                "      - uses: actions/cache@ccc\n"
                "        with:\n"
                "          key: ubuntu-${{ hashFiles('**/package-lock.json') }}\n"
                "  job_a:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        os: [ubuntu-24.04]\n"
                "    runs-on: ${{ matrix.os }}\n"
                "  job_b:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        os: [ubuntu-${{ inputs.ver }}]\n"
                "    runs-on: ubuntu-24.04\n"
                "  self_hosted:\n"
                '    runs-on: ["self-hosted\\\\"]\n'
                "    steps:\n"
                "      - uses: actions/cache@ccc\n"
                "        with:\n"
                "          key: ubuntu-${{ hashFiles('**/package-lock.json') }}\n"
                "  flow_safe:\n"
                '    {runs-on: ubuntu-24.04, env: {NOTE: "ubuntu-22.04"}}\n'
                "    strategy:\n"
                '      matrix: {os: [ubuntu-24.04], legacy_note: ["ubuntu-22.04"]}\n'
                "    steps:\n"
                "      - run: echo ok\n"
                "  flow_matrix_safe:\n"
                "    runs-on: ${{ matrix.os }}\n"
                "    strategy:\n"
                '      matrix: {os: [ubuntu-24.04], include: [{os: ubuntu-24.04}], legacy_note: ["ubuntu-22.04"]}\n',
                encoding="utf-8",
            )
            self._assert_no_deprecated_ubuntu_22_04(wf_dir)

    def test_collect_workflow_pinned_actions_ignores_block_scalars_and_parses_flow_mappings(self):
        """Action extraction ignores uses: inside name/run blocks (incl. |2) and
        parses single-line, multi-action flow, JSON-quoted, and multiline uses:."""
        with tempfile.TemporaryDirectory(prefix="wf_actions_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(
                "jobs:\n"
                "  test:\n"
                "    runs-on: ubuntu-24.04\n"
                "    steps:\n"
                "      - name: Check uses: fake/ignored\n"
                '      - name: "Describe { uses: fake/action@v1 }"\n'
                "      - name: 'Check { uses: fake/sq@v1 }'\n"
                "        run: |2\n"
                "            echo deeper first line\n"
                "          uses: fake/block-scalar@v1\n"
                "      - name: |2\n"
                "          echo hi\n"
                "        uses: actions/cache@ccc\n"
                "      - {uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1}\n"
                '      - {"uses":"actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0"}\n'
                "      - steps: [{uses: actions/upload-artifact@aaa}, {uses: actions/download-artifact@bbb}]\n"
                '      - uses: "actions/\\\n'
                '          setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce"\n'
                "      - uses:\n"
                "          actions/labeler@v5\n"
                "      - uses: >-\n"
                "          actions/github-script@v7\n"
                '      - "us\\\n'
                '          es": "actions/\\\n'
                '          configure-pages@v5"\n'
                "      - { uses:\n"
                "            actions/attest-build-provenance@v1 }\n"
                "      - uses: actions/create-release@v1\n"
                "      - steps: [{ uses:\n"
                "            actions/stale@v9 }, { uses: actions/first-interaction@v1 }]\n"
                "      - uses: ./local/action\n",
                encoding="utf-8",
            )
            self.assertEqual(
                self._collect_workflow_pinned_actions(wf_dir),
                {
                    "actions/cache",
                    "actions/checkout",
                    "actions/setup-python",
                    "actions/upload-artifact",
                    "actions/download-artifact",
                    "actions/setup-node",
                    "actions/labeler",
                    "actions/github-script",
                    "actions/configure-pages",
                    "actions/attest-build-provenance",
                    "actions/create-release",
                    "actions/stale",
                    "actions/first-interaction",
                },
            )

    def test_actual_ubuntu_22_04_fails_with_escapes_continuations_and_expressions(self):
        """Actual ubuntu-22.04 runners (literal, quoted, multiline continuation,
        hex/unicode escapes, multiline flow mapping, or ubuntu-${{ ... }}) must fail."""
        for runner_snippet in (
            "    runs-on: ubuntu-22.04\n",
            '    runs-on: "ubuntu-22.04"  # legacy\n',
            "    runs-on: 'ubuntu-22.04'\n",
            '    runs-on: "ubuntu-22.04 # inside quotes"\n',
            "    runs-on: 'it''s # ubuntu-22.04'\n",
            '    runs-on: "ubuntu-\\\n      22.04"\n',
            '    "runs-\\\n      on": ubuntu-22.04\n',
            '    "runs-\\\n      on": "ubuntu-\\\n      22.04"\n',
            '    { "a\n      b": "c\n      d", "runs-\\\n      on": "ubuntu-\\\n      22.04" }\n',
            '    "runs-\\\n      on": "ubuntu-\\\n      22.04',
            "    env:\n      NOTE: 'line 1\n        [literal text'\n    runs-on: ubuntu-22.04\n",
            "    runs-on: >-\n      ubuntu-22.04\n",
            "    runs-on: |-\n      ubuntu-${{ matrix.ver }}\n",
            '    runs-on: "\\x75buntu-\\u00322.04"\n',
            "    runs-on: ubuntu-${{ matrix.ver }}\n",
            '    runs-on: "ubuntu-\\\n      ${{ matrix.ver }}"\n',
            "    runs-on:\n      - ubuntu-${{ matrix.ver }}\n",
            "    runs-on:\n    - ubuntu-${{ matrix.ver }}\n",
            "    runs-on: [\n      ubuntu-24.04,\n      ubuntu-${{ matrix.ver }}\n    ]\n",
            '    runs-on: ["a\\nb", "ubuntu-${{ matrix.ver }}"]\n',
            '    runs-on: [\n      "label \\" ]",\n      "ubuntu-${{ matrix.ver }}"\n    ]\n',
            "    strategy:\n      matrix:\n        runner: [ubuntu-${{ inputs.ver }}]\n    runs-on: ${{ matrix.runner }}\n",
            '    strategy:\n      matrix:\n        os: ["a\\nb", "ubuntu-${{ inputs.ver }}"]\n    runs-on: ${{ matrix.os }}\n',
            "    strategy:\n      matrix:\n        os:\n          - >-\n            ubuntu-${{ inputs.ver }}\n    runs-on: ${{ matrix.os }}\n",
            "    strategy:\n      matrix:\n        os:\n          - ubuntu-${{ inputs.ver }}\n    runs-on: ${{ matrix['os'] }}\n",
            "    strategy:\n      matrix:\n        os:\n          - ubuntu-${{ inputs.ver }}\n    runs-on: '${{ matrix[''os''] }}'\n",
            "    strategy:\n      matrix:\n        OS:\n          - ubuntu-${{ inputs.ver }}\n    runs-on: ${{ MATRIX.OS }}\n",
            "    strategy:\n      matrix:\n        os:\n        - ubuntu-${{ inputs.ver }}\n    runs-on: ${{ matrix.os }}\n",
            "    strategy:\n      matrix: {\n        os: [\n          ubuntu-${{ inputs.ver }}\n        ]\n      }\n    runs-on: ${{ matrix.os }}\n",
            '    env: {"a": "line 1\n      # still inside quote", "runs-on": "ubuntu-22.04"}\n',
            '    env: {"a":"val #1", "runs-on":"ubuntu-22.04"}\n',
            "    env: {'a':'val #1', 'runs-on':'ubuntu-22.04'}\n",
            "    steps:\n      - {name: Bob's build, runs-on: ubuntu-22.04}\n",
            "    strategy:\n      matrix: {note: Bob's matrix, os: [ubuntu-22.04]}\n    runs-on: ${{ matrix.os }}\n",
            '    runs-on: ubuntu-24.04\n    steps:\n      - env: {runs-on: ubuntu-22.04, note: "ok"}\n',
            '    strategy:\n      matrix: {os: [ubuntu-22.04], note: "ok"}\n    runs-on: ${{ matrix.os }}\n',
            "    strategy:\n      matrix: {os: [ubuntu-24.04], include: [{os: ubuntu-22.04}]}\n    runs-on: ${{ matrix.os }}\n",
            "    strategy:\n      matrix: {os: [ubuntu-24.04], fallback: [ubuntu-22.04]}\n    runs-on: ${{ matrix.os || matrix.fallback }}\n",
            "    strategy:\n      matrix: {os: [ubuntu-24.04], fallback: [\n        ubuntu-22.04\n      ]}\n    runs-on: ${{ matrix.os || matrix.fallback }}\n",
            "    strategy:\n      matrix:\n        os: [ubuntu-24.04]\n        include: [{os: ubuntu-24.04}, {os: ubuntu-22.04}]\n    runs-on: ${{ matrix.os }}\n",
            "    strategy:\n      matrix: {\n        os: [ubuntu-24.04], include: [{os: ubuntu-22.04}]\n      }\n    runs-on: ${{ matrix.os }}\n",
            "    {strategy: {matrix: {os: [ubuntu-24.04]}}, override: {matrix: {os: [ubuntu-22.04]}}}\n    runs-on: ${{ matrix.os }}\n",
            '    name: Fix a, \'90s build\n    runs-on: "\\x75buntu-22.04"\n',
            '    name: CI - \'90s mode\n    runs-on: "\\x75buntu-22.04"\n',
        ):
            with self.subTest(runner_snippet=runner_snippet.strip()):
                with tempfile.TemporaryDirectory(prefix="wf_runner_bad_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(
                        "jobs:\n  test:\n" + runner_snippet,
                        encoding="utf-8",
                    )
                    with self.assertRaises(AssertionError):
                        self._assert_no_deprecated_ubuntu_22_04(wf_dir)


class TestDirectFunctions(unittest.TestCase):
    """Direct unit tests for the new check functions."""

    def test_check_working_notes_clean(self):
        root = _make_repo(_clean_repo())
        files = check_repo_hygiene.list_files(root)
        problems: list = []
        count = check_repo_hygiene.check_working_notes(root, files, problems)
        self.assertEqual(problems, [])

    def test_check_license_headers_clean(self):
        root = _make_repo(_clean_repo())
        files = check_repo_hygiene.list_files(root)
        problems: list = []
        count = check_repo_hygiene.check_license_headers(root, files, problems)
        self.assertEqual(problems, [])


if __name__ == "__main__":
    unittest.main()
