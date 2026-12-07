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

import contextvars
import copy
import importlib.util
import json
import math
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
from collections.abc import Callable
from pathlib import Path
from typing import Optional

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
        "workflow",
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
        "y": 365.0 * 24.0,
        "yr": 365.0 * 24.0,
        "yrs": 365.0 * 24.0,
        "year": 365.0 * 24.0,
        "years": 365.0 * 24.0,
    }
    _DURATION_TOKEN_RE = re.compile(r"(\d+(?:\.\d+)?)\s*([A-Za-z]+)")
    _DURATION_MONTH_RE = re.compile(r"(\d+)\s*(?:M|months?)")
    _DURATION_SEP_RE = re.compile(r"\s+")
    _EXTGLOB_RE = re.compile(r"[!@+*?]\(")

    @classmethod
    def _parse_release_age_hours(cls, age: object) -> float | None:
        """Parse a Renovate minimumReleaseAge duration string into hours.

        Supports whole-number months (``'1M'``, ``'1 month'``), standard and
        compact durations (``'3 days'``, ``'72h'``, ``'72H'``, ``'3d'``), and
        space-separated non-month composite durations (``'3 days 1 hour'``),
        matching Renovate's case-sensitive ``M`` (month) vs ``m`` (minute) units.
        """
        if not isinstance(age, str):
            return None
        text = age.strip()
        if not text:
            return None
        month_match = cls._DURATION_MONTH_RE.fullmatch(text)
        if month_match:
            return float(int(month_match.group(1)) * 30 * 24)
        total = 0.0
        pos = 0
        length = len(text)
        while pos < length:
            match = cls._DURATION_TOKEN_RE.match(text, pos)
            if not match:
                return None
            raw_unit = match.group(2)
            unit_key = raw_unit if raw_unit in ("m", "M") else raw_unit.lower()
            unit_hours = cls._DURATION_UNIT_HOURS.get(unit_key)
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
    def _is_re2_compatible_regex(pattern: str) -> bool:
        """Return False for non-RE2 constructs (lookarounds, backreferences, atomic/possessive)."""
        idx = 0
        length = len(pattern)
        in_class = False
        prev_quantified = False
        while idx < length:
            ch = pattern[idx]
            if in_class:
                if ch == "\\":
                    if idx + 1 < length:
                        nxt = pattern[idx + 1]
                        if nxt == "0":
                            oct_match = re.match(
                                r"0[0-7]{0,2}", pattern[idx + 1 :]
                            )
                            idx += 1 + (oct_match.end() if oct_match else 1)
                        elif nxt in "1234567":
                            oct_match = re.match(
                                r"[1-7][0-7]{1,2}", pattern[idx + 1 :]
                            )
                            if oct_match is not None:
                                idx += 1 + oct_match.end()
                            else:
                                return False
                        elif nxt in "89gk":
                            return False
                        else:
                            idx += 2
                    else:
                        idx += 1
                    continue
                if ch == "]":
                    in_class = False
                idx += 1
                continue
            if ch == "\\":
                if idx + 1 < length:
                    nxt = pattern[idx + 1]
                    if nxt == "0":
                        oct_match = re.match(r"0[0-7]{0,2}", pattern[idx + 1 :])
                        idx += 1 + (oct_match.end() if oct_match else 1)
                    elif nxt in "1234567":
                        oct_match = re.match(
                            r"[1-7][0-7]{1,2}", pattern[idx + 1 :]
                        )
                        if oct_match is not None:
                            idx += 1 + oct_match.end()
                        else:
                            return False
                    elif nxt in "89gk":
                        return False
                    else:
                        idx += 2
                else:
                    idx += 1
                prev_quantified = False
                continue
            if ch == "[":
                in_class = True
                prev_quantified = False
                idx += 1
                if idx < length and pattern[idx] == "^":
                    idx += 1
                if idx < length and pattern[idx] == "]":
                    idx += 1
                continue
            if ch == "(":
                if idx + 1 < length and pattern[idx + 1] == "?":
                    rest = pattern[idx + 2 :]
                    if rest.startswith(":"):
                        pass
                    elif rest.startswith("P<"):
                        name_end = rest.find(">", 2)
                        if name_end == -1 or not re.fullmatch(
                            r"[A-Za-z0-9_]+", rest[2:name_end]
                        ):
                            return False
                    else:
                        flag_m = re.match(r"([imsU]*(?:-[imsU]+)?)([:)])", rest)
                        if flag_m is None or not flag_m.group(1):
                            return False
                prev_quantified = False
                idx += 1
                continue
            if ch in ("*", "+", "?"):
                if prev_quantified:
                    if ch == "+":
                        return False
                    prev_quantified = False
                else:
                    prev_quantified = True
                idx += 1
                continue
            if ch == "{":
                close = pattern.find("}", idx + 1)
                if close != -1 and re.fullmatch(
                    r"\d+(?:,\d*)?", pattern[idx + 1 : close]
                ):
                    prev_quantified = True
                    idx = close + 1
                    continue
            prev_quantified = False
            idx += 1
        return True

    @staticmethod
    def _translate_re2_octal_escapes(pattern: str) -> str:
        """Translate RE2 octal escapes (``\\0..``, ``\\12``, ``\\400``) to ``\\xNN``/``\\uNNNN``."""
        out: list[str] = []
        idx = 0
        n = len(pattern)
        while idx < n:
            ch = pattern[idx]
            if ch == "\\" and idx + 1 < n:
                nxt = pattern[idx + 1]
                if nxt == "0":
                    m = re.match(r"0[0-7]{0,2}", pattern[idx + 1 :])
                    digits = m.group(0) if m else "0"
                    val = int(digits, 8)
                    out.append(f"\\x{val:02x}")
                    idx += 1 + len(digits)
                    continue
                if nxt in "1234567":
                    m = re.match(r"[1-7][0-7]{1,2}", pattern[idx + 1 :])
                    if m is not None:
                        digits = m.group(0)
                        val = int(digits, 8)
                        out.append(
                            f"\\x{val:02x}" if val <= 0xFF else f"\\u{val:04x}"
                        )
                        idx += 1 + len(digits)
                        continue
                out.append(pattern[idx : idx + 2])
                idx += 2
                continue
            out.append(ch)
            idx += 1
        return "".join(out)

    @classmethod
    def _compile_regex_literal(
        cls, entry: str
    ) -> tuple[bool, re.Pattern[str] | None]:
        """Parse a Renovate ``/pattern/`` or ``/pattern/i`` literal.

        Renovate only treats ``/.../`` and ``/.../i`` as regexes; other flags
        (e.g. ``/gi``) and non-RE2 constructs fail closed here.
        """
        if not entry.startswith("/"):
            return False, None
        match = re.fullmatch(r"/(.+)/(i?)", entry, re.DOTALL)
        if not match:
            return True, None
        body = match.group(1)
        if not cls._is_re2_compatible_regex(body):
            return True, None
        flags = re.IGNORECASE if match.group(2) == "i" else 0
        norm_body = re.sub(r"^(\^+)(\(\?[ims]+\))", r"\2\1", body)
        norm_body = cls._translate_re2_octal_escapes(norm_body)
        try:
            return True, re.compile(norm_body, flags)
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
        glob: str,
        *,
        path_mode: bool = False,
        reject_root: bool = False,
        allow_dir_prefix: bool = True,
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
            if allow_dir_prefix:
                if had_trailing_slash and glob != "**" and not glob.endswith("/**"):
                    trailing_slash = True
                elif not had_trailing_slash and not any(ch in glob for ch in "*?["):
                    prefix_only = True
            elif had_trailing_slash and glob != "**" and not glob.endswith("/**"):
                glob = glob + "/"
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
        allow_dir_prefix: bool = True,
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
                if flag or "**" not in body or not cls._is_re2_compatible_regex(body):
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
                expanded,
                path_mode=path_mode,
                reject_root=reject_root,
                allow_dir_prefix=allow_dir_prefix,
            )
            if glob_re is None:
                return None
            if glob_re.match(target) is not None:
                matched = True
        return matched

    @classmethod
    def _eval_name_list_matches(
        cls,
        entries: object,
        target: str,
        *,
        default_on_unknown: bool,
        path_mode: bool = False,
        has_external_positive: bool = False,
    ) -> tuple[bool, bool]:
        """Evaluate a Renovate matcher list, returning ``(matched, saw_neg_match)``."""
        if not isinstance(entries, list) or not entries:
            return default_on_unknown, False
        has_positive = has_external_positive or any(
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
                        allow_dir_prefix=False,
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
            return default_on_unknown, saw_neg_match
        if saw_neg_match:
            return False, True
        return (True if not has_positive else saw_pos_match), False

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
        matched, _ = cls._eval_name_list_matches(
            entries,
            target,
            default_on_unknown=default_on_unknown,
            path_mode=path_mode,
        )
        return matched

    @classmethod
    def _names_and_patterns_match(
        cls,
        names_entries: object,
        patterns_entries: object,
        target: str,
        *,
        default_on_unknown: bool,
    ) -> bool:
        """Evaluate combined ``match*Names`` + ``match*Patterns`` respecting ``!`` negation."""
        if names_entries is not None and not isinstance(names_entries, list):
            return default_on_unknown
        if patterns_entries is not None and not isinstance(patterns_entries, list):
            return default_on_unknown
        has_names = isinstance(names_entries, list) and len(names_entries) > 0
        has_patterns = isinstance(patterns_entries, list) and len(patterns_entries) > 0
        if not has_names and not has_patterns:
            return default_on_unknown
        names_matched = False
        if has_names:
            names_matched, saw_neg_match = cls._eval_name_list_matches(
                names_entries,
                target,
                default_on_unknown=default_on_unknown,
                has_external_positive=has_patterns,
            )
            if saw_neg_match and (not default_on_unknown or not names_matched):
                return False
        patterns_matched = (
            has_patterns
            and cls._pattern_list_matches(
                patterns_entries, target, default_on_unknown=default_on_unknown
            )
        )
        return names_matched or patterns_matched

    @classmethod
    def _pattern_list_matches(
        cls, patterns: object, target: str, *, default_on_unknown: bool
    ) -> bool:
        """Evaluate a Renovate legacy regex pattern list against *target*."""
        if not isinstance(patterns, list):
            return default_on_unknown
        if not patterns:
            return False
        matched = False
        saw_unknown = False
        for pat in patterns:
            if not isinstance(pat, str) or pat.startswith("!"):
                saw_unknown = True
                continue
            if not cls._is_re2_compatible_regex(pat):
                saw_unknown = True
                continue
            try:
                norm_pat = re.sub(r"^(\^+)(\(\?[ims]+\))", r"\2\1", pat)
                norm_pat = cls._translate_re2_octal_escapes(norm_pat)
                if re.search(norm_pat, target) is not None:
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
    def _workflow_paths(cls, workflows_dir: Path | None = None) -> tuple[str, ...]:
        """Return repo-relative workflow paths under *workflows_dir*."""
        target_dir = workflows_dir or cls._WORKFLOWS_DIR
        paths = tuple(
            f".github/workflows/{p.name}"
            for p in sorted(target_dir.iterdir())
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
        match_dep_patterns = rule.get("matchDepPatterns")
        if match_dep_names is not None or match_dep_patterns is not None:
            if not cls._names_and_patterns_match(
                match_dep_names,
                match_dep_patterns,
                dep_name,
                default_on_unknown=fail_closed_match,
            ):
                return False

        match_pkg_names = rule.get("matchPackageNames")
        match_pkg_patterns = rule.get("matchPackagePatterns")
        if match_pkg_names is not None or match_pkg_patterns is not None:
            if not cls._names_and_patterns_match(
                match_pkg_names,
                match_pkg_patterns,
                pkg_name,
                default_on_unknown=fail_closed_match,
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
        if rule.get("matchManagers") != ["github-actions"]:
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
        return rule.get("matchManagers") == ["github-actions"]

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
        if "enabled" in data and self._coerce_bool(data["enabled"]) is not True:
            self.fail(
                "renovate.json top-level enabled must be true when specified "
                f"(got {data['enabled']!r})"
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
                and self._coerce_bool(rule.get("enabled")) is False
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
    def _coerce_bool(val: object) -> bool | None:
        """Coerce Renovate booleans including exact ``'true'``/``'false'`` strings."""
        if isinstance(val, bool):
            return val
        if val == "true":
            return True
        if val == "false":
            return False
        return None

    @classmethod
    def _effective_rule_enabled(cls, rule: dict) -> bool | None:
        """Return effective boolean ``enabled`` on *rule* (``force.enabled`` wins)."""
        force_block = rule.get("force")
        if isinstance(force_block, dict) and "enabled" in force_block:
            return cls._coerce_bool(force_block["enabled"])
        return cls._coerce_bool(rule.get("enabled"))

    _SYNTHETIC_GITHUB_ACTIONS_PROBES: tuple[
        tuple[str, str, tuple[str, ...], tuple[str, ...]], ...
    ] = (
        ("python", "python", ("python-version",), ("uses-with", "action-input")),
        (
            "python",
            "actions/python-versions",
            ("github-releases", "github-tags", "python-version"),
            ("uses-with", "action-input"),
        ),
        (
            "actions/python-versions",
            "actions/python-versions",
            ("github-releases", "github-tags"),
            ("uses-with", "action-input"),
        ),
        ("node", "node", ("node-version",), ("uses-with", "action-input")),
        (
            "node",
            "actions/node-versions",
            ("github-releases", "github-tags", "node-version"),
            ("uses-with", "action-input"),
        ),
        (
            "actions/node-versions",
            "actions/node-versions",
            ("github-releases", "github-tags"),
            ("uses-with", "action-input"),
        ),
        ("ubuntu", "ubuntu", ("github-runners", "docker"), ("github-runner",)),
        (
            "ubuntu-20.04",
            "ubuntu-20.04",
            ("github-runners", "docker"),
            ("github-runner",),
        ),
        (
            "ubuntu-22.04",
            "ubuntu-22.04",
            ("github-runners", "docker"),
            ("github-runner",),
        ),
        (
            "ubuntu-24.04",
            "ubuntu-24.04",
            ("github-runners", "docker"),
            ("github-runner",),
        ),
        (
            "ubuntu-latest",
            "ubuntu-latest",
            ("github-runners", "docker"),
            ("github-runner",),
        ),
        (
            "ubuntu-slim",
            "ubuntu-slim",
            ("github-runners", "docker"),
            ("github-runner",),
        ),
        (
            "ubuntu-24.04-arm",
            "ubuntu-24.04-arm",
            ("github-runners", "docker"),
            ("github-runner",),
        ),
        ("macos", "macos", ("github-runners",), ("github-runner",)),
        ("macos-14", "macos-14", ("github-runners",), ("github-runner",)),
        ("macos-15", "macos-15", ("github-runners",), ("github-runner",)),
        (
            "macos-15-intel",
            "macos-15-intel",
            ("github-runners",),
            ("github-runner",),
        ),
        (
            "macos-latest",
            "macos-latest",
            ("github-runners",),
            ("github-runner",),
        ),
        ("windows", "windows", ("github-runners",), ("github-runner",)),
        (
            "windows-11-arm",
            "windows-11-arm",
            ("github-runners",),
            ("github-runner",),
        ),
        (
            "windows-2022",
            "windows-2022",
            ("github-runners",),
            ("github-runner",),
        ),
        (
            "windows-2025",
            "windows-2025",
            ("github-runners",),
            ("github-runner",),
        ),
        (
            "windows-latest",
            "windows-latest",
            ("github-runners",),
            ("github-runner",),
        ),
        (
            "actions/checkout",
            "actions/checkout",
            ("github-releases", "github-tags"),
            ("action",),
        ),
        (
            "github/codeql-action",
            "github/codeql-action",
            ("github-releases", "github-tags"),
            ("action",),
        ),
        (
            "nonexistent/action",
            "nonexistent/action",
            ("github-releases", "github-tags"),
            ("action",),
        ),
        (
            "org/repo",
            "org/repo",
            ("github-releases", "github-tags", "github-digest"),
            ("action",),
        ),
        (
            "ghcr.io/org/image",
            "ghcr.io/org/image",
            ("docker",),
            ("action",),
        ),
        (
            "org/repo/.github/workflows/ci.yml",
            "org/repo/.github/workflows/ci.yml",
            ("github-releases", "github-tags", "git-refs", "github-digest"),
            ("workflow",),
        ),
    )

    _HOSTED_RUNNER_PREFIXES = (
        "ubuntu",
        "macos",
        "windows",
    )
    _HOSTED_RUNNER_LITERAL_RE = re.compile(
        r"^(?:"
        r"ubuntu(?:-(?:latest|slim|\d+(?:\.\d+)*)(?:-[a-z0-9._-]+)?)?"
        r"|macos(?:-(?:latest|\d+(?:\.\d+)*)(?:-[a-z0-9._-]+)?)?"
        r"|windows(?:-(?:latest|\d+(?:\.\d+)*)(?:-[a-z0-9._-]+)?)?"
        r")$",
        re.IGNORECASE,
    )
    _BARE_RUNTIME_NAMES = (
        "python",
        "node",
    )

    @classmethod
    def _is_hosted_runner_literal(cls, name: str) -> bool:
        """Return True if literal *name* matches a GitHub-hosted runner label."""
        return cls._HOSTED_RUNNER_LITERAL_RE.match(name.strip()) is not None

    @classmethod
    def _is_hosted_runner_glob(cls, pattern: str) -> bool:
        """Return True if literal or glob *pattern* can match a GitHub-hosted runner label."""
        lower = pattern.strip().lower()
        if not lower:
            return False
        if not any(c in lower for c in "*?["):
            return cls._is_hosted_runner_literal(lower)
        lit_prefix = re.split(r"[*?\[]", lower, maxsplit=1)[0]
        if not lit_prefix:
            return False
        for fam in cls._HOSTED_RUNNER_PREFIXES:
            if lit_prefix == fam:
                return True
            if lit_prefix.startswith(f"{fam}-"):
                suffix = lit_prefix[len(fam) + 1 :]
                if not suffix:
                    return True
                keywords = ("latest", "slim") if fam == "ubuntu" else ("latest",)
                if any(
                    kw.startswith(suffix)
                    or suffix == kw
                    or suffix.startswith(f"{kw}-")
                    for kw in keywords
                ):
                    return True
                if re.fullmatch(
                    r"(?:\d+(?:\.\d+)*(?:-[a-z0-9._-]*)?|\d+(?:\.\d+)*\.)",
                    suffix,
                ):
                    return True
                return False
        return False

    @staticmethod
    def _expand_regex_start_branches(
        pattern: str,
        leading_prefix_re: re.Pattern[str],
    ) -> tuple[list[str], bool]:
        """Expand leading alternation and group wrappers in *pattern* up to a bounded cap."""
        opt_quant_re = re.compile(r"^(?:[?*]|{0+(?:,\d*)?})[?+]?")
        group_prefix_re = re.compile(r"^(?:\?[imsxU-]*:|\?P?<[A-Za-z_]\w*>)")
        truncated = [False]

        def _strip_leading_flags_and_anchor(expr: str) -> str:
            return leading_prefix_re.sub("", expr)

        def _split_top_or(expr: str) -> list[str]:
            parts: list[str] = []
            start = 0
            depth = 0
            in_cls = False
            idx = 0
            n = len(expr)
            while idx < n:
                ch = expr[idx]
                if ch == "\\" and idx + 1 < n:
                    idx += 2
                    continue
                if in_cls:
                    if ch == "]":
                        in_cls = False
                    idx += 1
                    continue
                if ch == "[":
                    in_cls = True
                    idx += 1
                    if idx < n and expr[idx] == "^":
                        idx += 1
                    if idx < n and expr[idx] == "]":
                        idx += 1
                    continue
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    if depth > 0:
                        depth -= 1
                elif ch == "|" and depth == 0:
                    parts.append(expr[start:idx])
                    start = idx + 1
                idx += 1
            parts.append(expr[start:])
            return parts

        def _branches_at_start(expr: str, depth_cap: int = 8) -> list[str]:
            cur = _strip_leading_flags_and_anchor(expr)
            if not cur.startswith("("):
                return [cur]
            if depth_cap <= 0:
                truncated[0] = True
                return [cur]
            depth = 0
            in_cls = False
            idx = 0
            n = len(cur)
            close_idx = -1
            while idx < n:
                ch = cur[idx]
                if ch == "\\" and idx + 1 < n:
                    idx += 2
                    continue
                if in_cls:
                    if ch == "]":
                        in_cls = False
                    idx += 1
                    continue
                if ch == "[":
                    in_cls = True
                    idx += 1
                    if idx < n and cur[idx] == "^":
                        idx += 1
                    if idx < n and cur[idx] == "]":
                        idx += 1
                    continue
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        close_idx = idx
                        break
                idx += 1
            if close_idx == -1:
                return [cur]
            inner = cur[1:close_idx]
            if inner.startswith("?"):
                group_prefix = group_prefix_re.match(inner)
                if not group_prefix:
                    return [cur]
                inner = inner[group_prefix.end() :]
            suffix = cur[close_idx + 1 :]
            opt_match = opt_quant_re.match(suffix)
            eff_suffix = suffix[opt_match.end() :] if opt_match else suffix
            sub_branches: list[str] = []
            saw_empty_alt = False
            for alt in _split_top_or(inner):
                for resolved_alt in _branches_at_start(alt, depth_cap - 1):
                    if not resolved_alt and eff_suffix:
                        saw_empty_alt = True
                        for tail_branch in _branches_at_start(
                            eff_suffix, depth_cap - 1
                        ):
                            if len(sub_branches) >= 64:
                                truncated[0] = True
                                return sub_branches
                            sub_branches.append(tail_branch)
                        continue
                    if len(sub_branches) >= 64:
                        truncated[0] = True
                        return sub_branches
                    sub_branches.append(resolved_alt + eff_suffix)
            if opt_match and not saw_empty_alt:
                skip_branches = (
                    _branches_at_start(eff_suffix, depth_cap - 1)
                    if eff_suffix
                    else [""]
                )
                for skip_branch in skip_branches:
                    if len(sub_branches) >= 64:
                        truncated[0] = True
                        return sub_branches
                    sub_branches.append(skip_branch)
            return sub_branches

        branches: list[str] = []
        for top_alt in _split_top_or(pattern):
            for branch in _branches_at_start(top_alt):
                if truncated[0]:
                    return branches, True
                branches.append(_strip_leading_flags_and_anchor(branch))
        return branches, truncated[0]

    @classmethod
    def _regex_has_unscoped_slash(cls, pattern: str) -> bool:
        """Return True if any ``|``-alternation branch contains ``/`` without required ``@``."""
        norm = pattern.replace(r"\/", "/")
        if "/" not in norm:
            return False
        leading_prefix_re = re.compile(r"^(?:\^|\(\?[imsxU-]+\))+")
        opt_at_re = re.compile(r"^@(?:[?*]|{0+(?:,\d*)?})")
        branches, truncated = cls._expand_regex_start_branches(norm, leading_prefix_re)
        if truncated:
            return True
        for cleaned in branches:
            if "/" in cleaned and (
                not cleaned.startswith("@")
                or opt_at_re.match(cleaned) is not None
            ):
                return True
        return False

    @classmethod
    def _regex_branch_targets_hosted_runner_suffix(
        cls,
        fam: str,
        rest: str,
        leading_prefix_re: re.Pattern[str],
        _depth: int = 0,
    ) -> bool:
        """Return True when regex tail *rest* after *fam* can match a hosted runner label."""
        if not rest:
            return True
        ch0 = rest[0]
        if ch0 in ("$", "|", ")", ".", "[", "*", "+", "?", "{"):
            return True
        if ch0 == "(":
            if _depth >= 8:
                return True
            group_branches, group_truncated = cls._expand_regex_start_branches(
                rest, leading_prefix_re
            )
            if group_truncated:
                return True
            for gb in group_branches:
                if gb == rest:
                    return True
                if cls._regex_branch_targets_hosted_runner_suffix(
                    fam, gb, leading_prefix_re, _depth + 1
                ):
                    return True
            return False
        if ch0 == "\\":
            if rest.startswith(r"\-"):
                after_dash = rest[2:]
            else:
                return True
        elif ch0 == "-":
            after_dash = rest[1:]
        else:
            return False

        sub_branches, truncated = cls._expand_regex_start_branches(
            after_dash, leading_prefix_re
        )
        if truncated:
            return True
        keywords = ("latest", "slim") if fam == "ubuntu" else ("latest",)
        opt_quant_re = re.compile(r"^(?:[?*]|{0+(?:,\d*)?})")
        for sb in sub_branches:
            if not sb:
                return True
            if sb[0] in ("$", "|", ")", ".", "[", "*", "+", "?", "{", "("):
                return True
            if sb[0] == "\\":
                if len(sb) >= 2 and (
                    sb[1]
                    in ("d", "w", "S", "b", "B", "A", "Z", "z", "x", "u", "U", "p", "P")
                    or sb[1].isdigit()
                ):
                    return True
                continue
            m_num = re.match(r"^(\d+)(.*)", sb, re.DOTALL)
            if m_num is not None:
                after_num = m_num.group(2)
                if not after_num or after_num[0] in (
                    "-",
                    ".",
                    "$",
                    "|",
                    ")",
                    "(",
                    "[",
                    "*",
                    "+",
                    "?",
                    "{",
                    "\\",
                ):
                    return True
                continue
            m_word = re.match(r"^([a-z]+)(.*)", sb, re.IGNORECASE | re.DOTALL)
            if m_word is not None:
                word = m_word.group(1).lower()
                after_word = m_word.group(2)
                if len(word) == 1 and opt_quant_re.match(after_word):
                    return True
                for kw in keywords:
                    if word == kw:
                        if not after_word or after_word[0] in (
                            "-",
                            "$",
                            "|",
                            ")",
                            "(",
                            "[",
                            ".",
                            "*",
                            "+",
                            "?",
                            "{",
                            "\\",
                        ):
                            return True
                    elif kw.startswith(word):
                        if not after_word or after_word[0] in (
                            "(",
                            "[",
                            ".",
                            "*",
                            "+",
                            "?",
                            "{",
                            "\\",
                        ):
                            return True
        return False

    @classmethod
    def _regex_targets_hosted_runner(cls, pattern: str) -> bool:
        """Return True if *pattern* targets a hosted GitHub runner label."""
        leading_prefix_re = re.compile(r"^(?:\^|\\A|\\b|\(\?[imsxU-]+\))+")
        branches, truncated = cls._expand_regex_start_branches(
            pattern, leading_prefix_re
        )
        if truncated:
            return True
        fam_re = re.compile(r"^(ubuntu|macos|windows)(.*)", re.IGNORECASE | re.DOTALL)
        for branch in branches:
            m_fam = fam_re.match(branch)
            if m_fam is not None and cls._regex_branch_targets_hosted_runner_suffix(
                m_fam.group(1).lower(), m_fam.group(2), leading_prefix_re
            ):
                return True
        return False

    @classmethod
    def _is_potential_ga_owner_repo_string(cls, entry: str) -> bool:
        """Return True when literal/glob/regex *entry* resembles a GH Actions owner/repo or runner."""
        clean = entry.strip()
        if not clean or clean.startswith("!"):
            return False
        if clean.startswith("/"):
            m_re = re.fullmatch(r"/(.+)/i?", clean, re.DOTALL)
            inner = m_re.group(1) if m_re else clean[1:].rsplit("/", 1)[0]
            return cls._regex_has_unscoped_slash(
                inner
            ) or cls._regex_targets_hosted_runner(inner)
        if "{" in clean and "}" in clean:
            expanded = cls._expand_braces(clean)
            if expanded is None:
                return "/" in clean
            return any(
                cls._is_potential_ga_owner_repo_string(exp)
                for exp in expanded
                if "{" not in exp
            )
        if clean.startswith("@"):
            return False
        lower = clean.lower()
        if "/" in clean:
            return True
        if any(
            lower == rt or lower.startswith(f"{rt}*")
            for rt in cls._BARE_RUNTIME_NAMES
        ):
            return True
        return cls._is_hosted_runner_glob(lower)

    def _rule_can_target_github_actions(
        self,
        rule: dict,
        workflow_paths: tuple[str, ...],
        occ_specs: list[
            tuple[str, str, str, tuple[str, ...], tuple[str, ...]]
        ]
        | None = None,
    ) -> bool:
        """Return True unless *rule* is provably scoped outside GitHub Actions."""
        extra_wf_targets: list[str] = []
        raw_mfn = rule.get("matchFileNames")
        if isinstance(raw_mfn, list):
            for entry in raw_mfn:
                if not isinstance(entry, str):
                    continue
                norm = entry.strip()
                if (
                    not norm
                    or norm.startswith("!")
                    or (norm.startswith("/") and norm.endswith("/") and len(norm) >= 2)
                ):
                    continue
                norm = norm.lstrip("/")
                while norm.startswith("./"):
                    norm = norm[2:]
                lower_norm = norm.lower()
                if (
                    lower_norm.startswith(".github/workflows/")
                    and lower_norm.endswith((".yml", ".yaml"))
                    and not any(c in norm for c in "*?[{")
                ):
                    extra_wf_targets.append(norm)
        wf_targets = (
            workflow_paths
            + (".github/workflows/__workflow__.yml",)
            + tuple(dict.fromkeys(extra_wf_targets))
        )
        if not (
            self._rule_matches_github_actions(rule, fail_closed_match=True)
            and self._rule_matches_dep_types(
                rule, self._GITHUB_ACTIONS_DEP_TYPES, fail_closed_match=True
            )
            and self._rule_matches_datasources(
                rule, self._GITHUB_ACTIONS_DATASOURCES, fail_closed_match=True
            )
            and self._rule_matches_files(
                rule, wf_targets, fail_closed_match=True
            )
        ):
            return False

        for key in (
            "matchDepTypes",
            "matchDatasources",
            "matchFileNames",
        ) + tuple(self._PACKAGE_OR_DEP_SELECTORS):
            if key in rule and rule[key] is not None and not isinstance(rule[key], list):
                return True

        has_pkg_selector = any(
            key in rule and rule[key] is not None
            for key in self._PACKAGE_OR_DEP_SELECTORS
        )
        if not has_pkg_selector:
            return True

        if occ_specs and any(
            self._rule_matches_record(
                rule,
                dep,
                pkg,
                dss,
                dep_types=dts,
                file_paths=(wf_path,),
                fail_closed_match=True,
            )
            for wf_path, dep, pkg, dss, dts in occ_specs
        ):
            return True

        probes: list[
            tuple[str, str, tuple[str, ...], tuple[str, ...]]
        ] = list(self._SYNTHETIC_GITHUB_ACTIONS_PROBES)

        def _has_positive_entry(val: object) -> bool:
            return isinstance(val, list) and any(
                isinstance(e, str)
                and bool(e.strip())
                and not e.strip().startswith("!")
                for e in val
            )

        can_match_docker_action = self._rule_matches_datasources(
            rule, ("docker",), fail_closed_match=True
        ) and self._rule_matches_dep_types(
            rule, ("action",), fail_closed_match=True
        )
        has_positive_actions_scope = can_match_docker_action and (
            _has_positive_entry(rule.get("matchManagers"))
            or _has_positive_entry(rule.get("matchDepTypes"))
            or _has_positive_entry(rule.get("matchFileNames"))
            or _has_positive_entry(rule.get("matchDatasources"))
        )
        for name_key in ("matchPackageNames", "matchDepNames"):
            entries = rule.get(name_key)
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if not isinstance(entry, str):
                    return True
                clean = entry.strip()
                if self._is_potential_ga_owner_repo_string(entry):
                    if clean.startswith("/") or any(c in clean for c in "*?[{"):
                        return True
                    if "/" in clean:
                        probes.append(
                            (
                                entry,
                                entry,
                                (
                                    "github-releases",
                                    "github-tags",
                                    "github-digest",
                                    "docker",
                                ),
                                ("action", "workflow"),
                            )
                        )
                    elif self._is_hosted_runner_literal(clean):
                        runner_dss = (
                            ("github-runners", "docker")
                            if clean.lower().startswith("ubuntu")
                            else ("github-runners",)
                        )
                        probes.append(
                            (
                                entry,
                                entry,
                                runner_dss,
                                ("github-runner",),
                            )
                        )
                if has_positive_actions_scope and clean and not clean.startswith("!"):
                    if clean.startswith("/") or any(c in clean for c in "*?[{"):
                        return True
                    if "/" not in clean:
                        probes.append(
                            (
                                entry,
                                entry,
                                ("docker",),
                                ("action",),
                            )
                        )
        for pat_key in ("matchPackagePatterns", "matchDepPatterns"):
            patterns = rule.get(pat_key)
            if not isinstance(patterns, list):
                continue
            for pat in patterns:
                if not isinstance(pat, str) or pat.startswith("!"):
                    return True
                if (
                    has_positive_actions_scope
                    or self._regex_has_unscoped_slash(pat)
                    or self._regex_targets_hosted_runner(pat)
                ):
                    return True

        return any(
            self._rule_matches_record(
                rule,
                dep,
                pkg,
                dss,
                dep_types=dts,
                file_paths=wf_targets,
                fail_closed_match=True,
            )
            for dep, pkg, dss, dts in probes
        )

    def _assert_package_rule_safe(
        self,
        rule: dict,
        workflow_paths: tuple[str, ...],
        *,
        occ_specs: list[
            tuple[str, str, str, tuple[str, ...], tuple[str, ...]]
        ]
        | None = None,
    ) -> None:
        """Validate packageRule schema/blocks independent of active workflow matches."""
        self.assertIsInstance(rule, dict, "Each packageRule must be an object")
        if "enabled" in rule and self._coerce_bool(rule["enabled"]) is None:
            self.fail(
                f"Invalid non-boolean enabled={rule['enabled']!r} on packageRule"
            )
        in_ga_scope = self._rule_can_target_github_actions(
            rule, workflow_paths, occ_specs
        )
        if in_ga_scope:
            if "isVulnerabilityAlert" in rule:
                self.fail(
                    "No packageRule matching github-actions may set "
                    f"isVulnerabilityAlert ({rule.get('isVulnerabilityAlert')!r}); "
                    "use top-level vulnerabilityAlerts instead"
                )
            if self._has_rule_extends(rule):
                self.fail(
                    "No packageRule matching github-actions may use rule-local "
                    f"extends ({rule.get('extends')!r})"
                )
            self._assert_update_type_blocks_safe(rule, context="packageRule")
            self._assert_vulnerability_alert_blocks_safe(
                rule, context="packageRule"
            )
            self._assert_force_block_safe(rule, context="packageRule")

    def _assert_runtime_pins_disabled(
        self, data: dict, workflows_dir: Path | None = None
    ) -> None:
        """Assert every pinned (depName, packageName) runtime stays effectively enabled:false
        while ordinary workflow actions/runners remain enabled:true."""
        self._assert_top_level_presets_safe(data)
        rules = data.get("packageRules", [])
        self.assertIsInstance(rules, list, "packageRules must be a list")
        self.assertTrue(rules, "renovate.json must define packageRules")
        target_workflows_dir = workflows_dir or self._WORKFLOWS_DIR
        workflow_paths = self._workflow_paths(target_workflows_dir)
        action_occurrences, runtime_occurrences = (
            TestWorkflowRunners._collect_workflow_dep_occurrences(
                target_workflows_dir
            )
        )
        all_occ_specs = [
            (occ[0], occ[1], occ[1], (occ[3],), (occ[2],))
            for occ in action_occurrences
        ] + [
            (occ[0], occ[1], occ[2], occ[3], occ[4])
            for occ in runtime_occurrences
        ]

        for rule in rules:
            self._assert_package_rule_safe(
                rule, workflow_paths, occ_specs=all_occ_specs
            )

        found_rule = False
        for rule in rules:
            if (
                self._coerce_bool(rule.get("enabled")) is False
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

        action_occurrences, runtime_occurrences = (
            TestWorkflowRunners._collect_workflow_dep_occurrences(
                target_workflows_dir
            )
        )
        self.assertTrue(
            action_occurrences,
            f"Expected pinned GitHub Actions under {target_workflows_dir}",
        )
        self.assertTrue(
            runtime_occurrences,
            f"Expected runtime occurrences under {target_workflows_dir}",
        )

        # Evaluate Renovate's last-matching-rule enabled state per real
        # workflow runtime occurrence, failing closed on rule-local extends,
        # unrecognized non-bool enabled, or unparseable patterns.
        runtime_enabled = {occ: True for occ in runtime_occurrences}
        for rule in rules:
            if not self._rule_matches_github_actions(rule, fail_closed_match=True):
                continue
            matching_runtimes = [
                occ
                for occ in runtime_occurrences
                if self._rule_matches_record(
                    rule,
                    occ[1],
                    occ[2],
                    occ[3],
                    dep_types=occ[4],
                    file_paths=(occ[0],),
                    fail_closed_match=True,
                )
            ]
            if matching_runtimes:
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
                    affected = sorted({(occ[1], occ[2]) for occ in matching_runtimes})
                    self.fail(
                        "Rule matching pinned github-actions runtimes must not "
                        f"use rule-local extends ({rule.get('extends')!r}); "
                        f"affected records: {affected}"
                    )
                if "enabled" in rule and self._coerce_bool(rule["enabled"]) is None:
                    self.fail(
                        f"Invalid non-boolean enabled={rule['enabled']!r} on "
                        "rule matching pinned github-actions runtimes"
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
                for occ in runtime_occurrences:
                    if self._rule_matches_record(
                        rule,
                        occ[1],
                        occ[2],
                        occ[3],
                        dep_types=occ[4],
                        file_paths=(occ[0],),
                        fail_closed_match=False,
                    ):
                        runtime_enabled[occ] = False
            else:
                for occ in matching_runtimes:
                    runtime_enabled[occ] = True

        still_enabled = sorted({
            f"{occ[1]} ({occ[2]}) [{occ[0]}]"
            if occ[1] != occ[2]
            else f"{occ[2]} [{occ[0]}]"
            for occ, enabled in runtime_enabled.items()
            if enabled is not False
        })
        self.assertEqual(
            still_enabled,
            [],
            "Pinned runtime/package records under github-actions must remain "
            f"effectively enabled:false, but these stayed enabled: {still_enabled}",
        )

        # Also verify ordinary workflow GitHub Actions/workflows remain
        # enabled:true per real occurrence.
        action_enabled = {occ: True for occ in action_occurrences}
        action_force_disabled = {occ: False for occ in action_occurrences}
        for rule in rules:
            matches_actions = self._rule_matches_github_actions(
                rule, fail_closed_match=True
            ) and any(
                self._rule_matches_record(
                    rule,
                    occ[1],
                    occ[1],
                    (occ[3],),
                    dep_types=(occ[2],),
                    file_paths=(occ[0],),
                    fail_closed_match=True,
                )
                for occ in action_occurrences
            )
            if matches_actions:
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
                    self.fail(
                        "Rule matching workflow GitHub Actions must not use "
                        f"rule-local extends ({rule.get('extends')!r})"
                    )
                if "enabled" in rule and self._coerce_bool(rule["enabled"]) is None:
                    self.fail(
                        f"Invalid non-boolean enabled={rule['enabled']!r} on "
                        "rule matching workflow GitHub Actions"
                    )
            enabled = self._effective_rule_enabled(rule)
            if not isinstance(enabled, bool):
                continue
            if enabled is False:
                if not self._rule_matches_github_actions(
                    rule, fail_closed_match=True
                ):
                    continue
                force_block = rule.get("force")
                is_force_disabled = (
                    isinstance(force_block, dict)
                    and self._coerce_bool(force_block.get("enabled")) is False
                )
                for occ in action_occurrences:
                    wf_path, pkg, dep_type, ds = occ
                    if self._rule_matches_record(
                        rule,
                        pkg,
                        pkg,
                        (ds,),
                        dep_types=(dep_type,),
                        file_paths=(wf_path,),
                        fail_closed_match=True,
                    ):
                        action_enabled[occ] = False
                        if is_force_disabled:
                            action_force_disabled[occ] = True
            else:
                matcher_keys = {
                    key for key in rule if key.startswith(("match", "exclude"))
                }
                if (
                    "isVulnerabilityAlert" in rule
                    or self._has_rule_extends(rule)
                    or any(key in self._LEGACY_MATCHER_KEYS for key in rule)
                    or not matcher_keys.issubset(self._EVALUATED_ACTION_MATCHERS)
                    or not self._rule_matches_github_actions(
                        rule, fail_closed_match=False
                    )
                ):
                    continue
                for occ in action_occurrences:
                    wf_path, pkg, dep_type, ds = occ
                    if (
                        not action_force_disabled[occ]
                        and self._rule_matches_record(
                            rule,
                            pkg,
                            pkg,
                            (ds,),
                            dep_types=(dep_type,),
                            file_paths=(wf_path,),
                            fail_closed_match=False,
                        )
                    ):
                        action_enabled[occ] = True
        disabled_actions = sorted(
            f"{occ[1]} [{occ[2]}:{occ[3]}] ({occ[0]})"
            for occ, enabled in action_enabled.items()
            if enabled is not True
        )
        self.assertEqual(
            disabled_actions,
            [],
            "Ordinary workflow GitHub Actions must stay enabled:true after all "
            f"packageRules apply, but these were disabled: {disabled_actions}",
        )

    def _assert_github_actions_soak_and_order(
        self, data: dict, workflows_dir: Path | None = None
    ) -> None:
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
        target_workflows_dir = workflows_dir or self._WORKFLOWS_DIR
        workflow_paths = self._workflow_paths(target_workflows_dir)

        action_occurrences, runtime_occurrences = (
            TestWorkflowRunners._collect_workflow_dep_occurrences(
                target_workflows_dir
            )
        )
        self.assertTrue(
            action_occurrences,
            f"Expected pinned GitHub Actions under {target_workflows_dir}",
        )
        self.assertTrue(
            runtime_occurrences,
            f"Expected runtime occurrences under {target_workflows_dir}",
        )
        all_occ_specs = [
            (occ[0], occ[1], occ[1], (occ[3],), (occ[2],))
            for occ in action_occurrences
        ] + [
            (occ[0], occ[1], occ[2], occ[3], occ[4])
            for occ in runtime_occurrences
        ]

        def _rule_hits_workflow_scope(rule_obj: dict) -> bool:
            if not self._rule_matches_github_actions(
                rule_obj, fail_closed_match=True
            ):
                return False
            return any(
                self._rule_matches_record(
                    rule_obj,
                    dep,
                    pkg,
                    dss,
                    dep_types=dts,
                    file_paths=(wf_path,),
                    fail_closed_match=True,
                )
                for wf_path, dep, pkg, dss, dts in all_occ_specs
            )

        # Fail closed unconditionally on any github-actions rule using rule-local
        # extends, invalid isVulnerabilityAlert, invalid enabled, or weakening blocks.
        for rule in rules:
            self._assert_package_rule_safe(
                rule, workflow_paths, occ_specs=all_occ_specs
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
                self._coerce_bool(rule.get("enabled")) is False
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

        for later_rule in rules[soak_index + 1 :]:
            if not _rule_hits_workflow_scope(later_rule):
                continue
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

        # Also verify every workflow-pinned GitHub Action/workflow occurrence
        # stays soaked across its datasources in rule order.
        for wf_path, action_pkg, dep_type, ds in action_occurrences:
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
                        dep_types=(dep_type,),
                        file_paths=(wf_path,),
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
                    f"Effective minimumReleaseAge for {action_pkg!r} [{dep_type}:{ds}] "
                    f"in {wf_path} must be >= 3 days, got {eff_age!r}"
                )
            if eff_filter != "strict":
                self.fail(
                    f"Effective internalChecksFilter for {action_pkg!r} [{dep_type}:{ds}] "
                    f"in {wf_path} must be 'strict', got {eff_filter!r}"
                )
            if eff_behaviour != "timestamp-required":
                self.fail(
                    f"Effective minimumReleaseAgeBehaviour for {action_pkg!r} [{dep_type}:{ds}] "
                    f"in {wf_path} must be 'timestamp-required', got {eff_behaviour!r}"
                )

        self._assert_runtime_pins_disabled(data, workflows_dir=workflows_dir)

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
        self.assertEqual(self._parse_release_age_hours("72H"), 72.0)
        self.assertEqual(self._parse_release_age_hours("1M"), 720.0)
        self.assertEqual(self._parse_release_age_hours("2M"), 1440.0)
        self.assertEqual(self._parse_release_age_hours("1 month"), 720.0)
        self.assertAlmostEqual(
            self._parse_release_age_hours("1m"), 1.0 / 60.0, places=6
        )
        self.assertEqual(self._parse_release_age_hours("0 days"), 0.0)
        for bad in (
            "",
            "invalid",
            "3 days foo",
            "3 days and",
            "2 days, 24 hours",
            "2 days and 24 hours",
            "2 days and 23 hours",
            "0.5M",
            "1M 1m",
            "1 month 1 day",
            "1mo",
            "1MO",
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
            "1m",
            "0.5M",
            "1M 1m",
            "1mo",
            "71 hours 59 minutes",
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

        for ok_age in ("3 days 1 hour", "72h", "72H", "3d", "2d 24h", "1M", "2d 1440m"):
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
                "matchDatasources": ["github-tags"],
                "minimumReleaseAge": "1 day",
            },
            {
                "matchDatasources": ["github-runners"],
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
            {
                "matchFileNames": [".github/workflows/**", "!.github/workflows"],
                "minimumReleaseAge": "1 day",
            },
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": ["nonexistent-pkg"],
                "matchPackagePatterns": ["^ubuntu$"],
                "minimumReleaseAge": "1 day",
            },
            {
                "matchManagers": ["github-actions"],
                "isVulnerabilityAlert": True,
                "automerge": True,
            },
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": ["macos"],
                "major": {"minimumReleaseAge": "0 days"},
            },
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": ["macos"],
                "isVulnerabilityAlert": True,
                "automerge": True,
            },
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": ["macos"],
                "minimumReleaseAge": "1 day",
            },
        ):
            with self.subTest(extra_rule=extra_rule):
                mutated = copy.deepcopy(data)
                mutated["packageRules"].append(extra_rule)
                with self.assertRaises(AssertionError):
                    self._assert_github_actions_soak_and_order(mutated)

        # Baseline soak rule must require exact matchManagers == ["github-actions"].
        for bad_soak_managers in (None, ["*"], ["github-actions", "npm"], ["!npm"]):
            with self.subTest(bad_soak_managers=bad_soak_managers):
                mutated = copy.deepcopy(data)
                soak_rule = self._find_soak_rule(mutated)
                if bad_soak_managers is None:
                    del soak_rule["matchManagers"]
                else:
                    soak_rule["matchManagers"] = bad_soak_managers
                with self.assertRaises(AssertionError):
                    self._assert_github_actions_soak_and_order(mutated)

        # Soak rule disabled via string "enabled": "false" must fail.
        str_disabled_soak = copy.deepcopy(data)
        self._find_soak_rule(str_disabled_soak)["enabled"] = "false"
        with self.assertRaises(AssertionError):
            self._assert_github_actions_soak_and_order(str_disabled_soak)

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

        pre_soak_wf = copy.deepcopy(data)
        pre_soak_wf["packageRules"].insert(
            0,
            {
                "matchManagers": ["github-actions"],
                "matchDepTypes": ["workflow"],
                "minimumReleaseAgeBehaviour": "timestamp-optional",
            },
        )
        with self.assertRaises(AssertionError):
            self._assert_github_actions_soak_and_order(pre_soak_wf)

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
            {
                "matchManagers": ["github-actions"],
                "matchDepTypes": ["workflow"],
                "matchFileNames": [".github/workflows/repo-ci.yml"],
                "minimumReleaseAge": "1 day",
            },
            {
                "matchFileNames": [".github/workflows/**", "!.github/workflows/**"],
                "minimumReleaseAge": "1 day",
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
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": ["actions/checkout"],
                "matchPackagePatterns": ["actions/(python|node)-versions"],
                "enabled": True,
            },
            {
                "matchDepNames": ["nonexistent-dep"],
                "matchDepPatterns": ["^python$"],
                "enabled": True,
            },
            {
                "matchFileNames": [".github/workflows/**", "!.github/workflows"],
                "enabled": True,
            },
            {
                "matchFileNames": ["!.github/workflows"],
                "enabled": True,
            },
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": ["ubuntu"],
                "enabled": "true",
            },
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": ["ubuntu"],
                "enabled": "yes",
            },
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": ["ubuntu"],
                "enabled": "False",
            },
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": ["ubuntu"],
                "enabled": "TRUE",
            },
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": ["actions/checkout"],
                "enabled": "false",
            },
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
            {
                "matchManagers": ["*"],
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
                "matchManagers": ["github-actions", "npm"],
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
                "matchPackageNames": [
                    "!ubuntu",
                    "python",
                    "node",
                    "actions/python-versions",
                    "actions/node-versions",
                ],
                "matchPackagePatterns": ["^ubuntu$"],
                "enabled": False,
            },
            {
                "matchManagers": ["github-actions"],
                "matchDepNames": [
                    "!ubuntu",
                    "python",
                    "node",
                    "actions/python-versions",
                    "actions/node-versions",
                ],
                "matchDepPatterns": ["^ubuntu$"],
                "enabled": False,
            },
            {
                "matchManagers": ["github-actions"],
                "matchDepNames": ["!*/*"],
                "matchDepPatterns": ["^nonexistent$"],
                "enabled": False,
            },
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": ["!*/*"],
                "matchPackagePatterns": ["^nonexistent$"],
                "enabled": False,
            },
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": [
                    "python",
                    "node",
                    "actions/python-versions",
                    "actions/node-versions",
                ],
                "matchPackagePatterns": ["/^ubuntu$/"],
                "enabled": False,
            },
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": [
                    "python",
                    "node",
                    "actions/python-versions",
                    "actions/node-versions",
                    "!ubuntu",
                ],
                "matchPackagePatterns": ["^ubuntu$"],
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

        self.assertFalse(
            self._pattern_list_matches(
                ["/^ubuntu$/"], "ubuntu", default_on_unknown=False
            )
        )
        for fail_closed in (False, True):
            self.assertFalse(
                self._names_and_patterns_match(
                    ["!ubuntu"],
                    ["^ubuntu$"],
                    "ubuntu",
                    default_on_unknown=fail_closed,
                )
            )
            self.assertTrue(
                self._names_and_patterns_match(
                    ["!ubuntu"],
                    ["^python$"],
                    "python",
                    default_on_unknown=fail_closed,
                )
            )
            self.assertFalse(
                self._names_and_patterns_match(
                    ["!ubuntu"],
                    ["^python$"],
                    "node",
                    default_on_unknown=fail_closed,
                )
            )
            self.assertFalse(
                self._names_and_patterns_match(
                    ["!ubuntu"],
                    ["^python$"],
                    "ubuntu",
                    default_on_unknown=fail_closed,
                )
            )

        for trailing_disable in (
            {"matchPackageNames": [], "enabled": False},
            {"matchManagers": [], "enabled": False},
            {"matchPackageNames": None, "enabled": False},
            {"matchManagers": ["github-actions"], "matchPackagePatterns": [".*", "!ubuntu"], "enabled": False},
            {"matchManagers": ["github-actions"], "matchPackageNames": ["!ubuntu"], "matchPackagePatterns": ["^ubuntu$"], "enabled": False},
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

        # Top-level enabled must fail closed on false, "false", or unrecognized values.
        for bad_top_enabled in (False, "false", "False", "TRUE", "yes", 0, None):
            with self.subTest(bad_top_enabled=bad_top_enabled):
                top_bad = copy.deepcopy(data)
                top_bad["enabled"] = bad_top_enabled
                with self.assertRaises(AssertionError):
                    self._assert_runtime_pins_disabled(top_bad)
                with self.assertRaises(AssertionError):
                    self._assert_github_actions_soak_and_order(top_bad)
        top_str_true = copy.deepcopy(data)
        top_str_true["enabled"] = "true"
        self._assert_runtime_pins_disabled(top_str_true)
        self._assert_github_actions_soak_and_order(top_str_true)

        # Occurrence-accurate positive rules: action-only enable, negated
        # directory glob exclusion, and exact "false" on an already-disabled
        # runtime pin must not fail.
        for ok_extra in (
            {"matchManagers": ["github-actions"], "matchDepTypes": ["action"], "enabled": True},
            {
                "matchManagers": ["github-actions"],
                "matchFileNames": [".github/workflows/**", "!.github/workflows/**"],
                "enabled": True,
            },
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": ["ubuntu"],
                "enabled": "false",
            },
        ):
            with self.subTest(ok_extra=ok_extra):
                ok_mutated = copy.deepcopy(data)
                ok_mutated["packageRules"].append(ok_extra)
                self._assert_runtime_pins_disabled(ok_mutated)
                self._assert_github_actions_soak_and_order(ok_mutated)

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

        # Rule-nested update-type, vulnerabilityAlerts, force, and extends on
        # github-actions and action-scoped rules must fail in both guards.
        for bad_nested in (
            {"matchManagers": ["github-actions"], "minor": {"minimumReleaseAge": "0 days"}},
            {"matchManagers": ["github-actions"], "pinDigest": {"enabled": False}},
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": ["actions/checkout"],
                "major": {"enabled": False},
            },
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": ["actions/checkout"],
                "vulnerabilityAlerts": {"extends": [":enableRenovate"]},
            },
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": ["actions/checkout"],
                "force": {"minimumReleaseAge": "0 days"},
            },
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": ["actions/checkout"],
                "extends": [":disableRenovate"],
            },
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": ["macos"],
                "major": {"enabled": False},
            },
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

    def test_occurrence_scoping_and_hosted_runner_families_with_fixtures(self):
        """Reusable workflow occurrences, step-action-only files, Node-absent
        vs Node-present fixtures, and GitHub-hosted runner families (ubuntu,
        macos, windows) are scoped and guarded strictly from extracted workflow
        occurrences."""
        data = json.loads(self._RENOVATE_PATH.read_text(encoding="utf-8"))

        # 1. Fixture A: reusable workflow call vs step-action-only file.
        with tempfile.TemporaryDirectory(prefix="wf_reusable_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "call.yml").write_text(
                "jobs:\n"
                "  call:\n"
                "    uses: org/repo/.github/workflows/ci.yml@0123456789abcdef0123456789abcdef01234567\n",
                encoding="utf-8",
            )
            (wf_dir / "base.yml").write_text(
                "jobs:\n"
                "  build:\n"
                "    runs-on: ubuntu-24.04\n"
                "    steps:\n"
                "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
                "      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0\n"
                "        with:\n"
                "          python-version: '3.13'\n",
                encoding="utf-8",
            )
            for bad_wf_rule in (
                {"matchDepTypes": ["workflow"], "minimumReleaseAge": "1 day"},
                {
                    "matchManagers": ["github-actions"],
                    "matchDepTypes": ["workflow"],
                    "matchFileNames": [".github/workflows/call.yml"],
                    "minimumReleaseAge": "1 day",
                },
                {
                    "matchManagers": ["github-actions"],
                    "matchDepTypes": ["workflow"],
                    "major": {"enabled": False},
                },
            ):
                with self.subTest(bad_wf_rule=bad_wf_rule):
                    mutated = copy.deepcopy(data)
                    mutated["packageRules"].append(bad_wf_rule)
                    if "major" in bad_wf_rule:
                        with self.assertRaises(AssertionError):
                            self._assert_runtime_pins_disabled(mutated, wf_dir)
                    with self.assertRaises(AssertionError):
                        self._assert_github_actions_soak_and_order(mutated, wf_dir)

            # call.yml has ONLY a reusable workflow (depType=workflow), not step actions;
            # base.yml has ONLY step actions, not reusable workflows.
            for ok_wf_rule in (
                {
                    "matchManagers": ["github-actions"],
                    "matchDepTypes": ["action"],
                    "matchFileNames": [".github/workflows/call.yml"],
                    "minimumReleaseAge": "1 day",
                },
                {
                    "matchManagers": ["github-actions"],
                    "matchDepTypes": ["workflow"],
                    "matchFileNames": [".github/workflows/base.yml"],
                    "minimumReleaseAge": "1 day",
                },
            ):
                with self.subTest(ok_wf_rule=ok_wf_rule):
                    ok_mutated = copy.deepcopy(data)
                    ok_mutated["packageRules"].append(ok_wf_rule)
                    self._assert_github_actions_soak_and_order(ok_mutated, wf_dir)
                    self._assert_runtime_pins_disabled(ok_mutated, wf_dir)

        # 2. Fixture B: Node-absent vs Node-present workflows + windows runner.
        with tempfile.TemporaryDirectory(prefix="wf_node_win_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "py-only.yml").write_text(
                "jobs:\n"
                "  test:\n"
                "    runs-on: ubuntu-24.04\n"
                "    steps:\n"
                "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
                "      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0\n"
                "        with:\n"
                "          python-version: '3.13'\n",
                encoding="utf-8",
            )
            (wf_dir / "node-win.yml").write_text(
                "jobs:\n"
                "  test:\n"
                "    runs-on: windows-2025\n"
                "    steps:\n"
                "      - uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce\n"
                "        with:\n"
                "          node-version: '24'\n",
                encoding="utf-8",
            )
            for ok_py_only in (
                {
                    "matchManagers": ["github-actions"],
                    "matchFileNames": [".github/workflows/py-only.yml"],
                    "matchPackageNames": ["actions/setup-node"],
                    "minimumReleaseAge": "1 day",
                },
                {
                    "matchManagers": ["github-actions"],
                    "matchFileNames": [".github/workflows/py-only.yml"],
                    "matchPackageNames": ["node"],
                    "enabled": True,
                },
                {
                    "matchManagers": ["github-actions"],
                    "matchFileNames": [".github/workflows/py-only.yml"],
                    "matchPackageNames": ["actions/setup-node"],
                    "enabled": False,
                },
            ):
                with self.subTest(ok_py_only=ok_py_only):
                    ok_mutated = copy.deepcopy(data)
                    ok_mutated["packageRules"].append(ok_py_only)
                    self._assert_github_actions_soak_and_order(ok_mutated, wf_dir)
                    self._assert_runtime_pins_disabled(ok_mutated, wf_dir)

            for bad_node_win in (
                {
                    "matchManagers": ["github-actions"],
                    "matchFileNames": [".github/workflows/node-win.yml"],
                    "matchPackageNames": ["actions/setup-node"],
                    "minimumReleaseAge": "1 day",
                },
                {
                    "matchManagers": ["github-actions"],
                    "matchPackageNames": ["windows"],
                    "major": {"minimumReleaseAge": "0 days"},
                },
                {
                    "matchManagers": ["github-actions"],
                    "matchPackageNames": ["windows"],
                    "isVulnerabilityAlert": True,
                    "automerge": True,
                },
                {
                    "matchManagers": ["github-actions"],
                    "matchPackageNames": ["windows"],
                    "enabled": False,
                },
            ):
                with self.subTest(bad_node_win=bad_node_win):
                    mutated = copy.deepcopy(data)
                    mutated["packageRules"].append(bad_node_win)
                    with self.assertRaises(AssertionError):
                        self._assert_github_actions_soak_and_order(mutated, wf_dir)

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

    def test_reusable_workflow_ref_datasources_and_branch_tracking(self):
        """Reusable workflow refs map branch-tracking (@main or @<sha> # main)
        to github-digest and tag refs (@v1 or @<sha> # v1) to
        github-releases/github-tags."""
        data = json.loads(self._RENOVATE_PATH.read_text(encoding="utf-8"))

        # Branch-tracking SHA comment (@<sha> # main) and branch ref (@main).
        for branch_uses in (
            "org/repo/.github/workflows/ci.yml@0123456789abcdef0123456789abcdef01234567 # main",
            "org/repo/.github/workflows/ci.yml@main",
            "x-wf: &wf org/repo/.github/workflows/ci.yml@0123456789abcdef0123456789abcdef01234567 # main\n",
        ):
            with self.subTest(branch_uses=branch_uses.strip()):
                with tempfile.TemporaryDirectory(prefix="wf_branch_track_") as tmp:
                    wf_dir = Path(tmp)
                    if branch_uses.startswith("x-wf:"):
                        wf_text = (
                            branch_uses
                            + "jobs:\n"
                            + "  call:\n"
                            + "    uses: *wf\n"
                        )
                    else:
                        wf_text = (
                            "jobs:\n"
                            "  call:\n"
                            f"    uses: {branch_uses}\n"
                        )
                    (wf_dir / "call.yml").write_text(wf_text, encoding="utf-8")
                    (wf_dir / "base.yml").write_text(
                        "jobs:\n"
                        "  build:\n"
                        "    runs-on: ubuntu-24.04\n"
                        "    steps:\n"
                        "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n"
                        "      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0\n"
                        "        with:\n"
                        "          python-version: '3.13'\n",
                        encoding="utf-8",
                    )

                    # Disabling the workflow then re-enabling everything except
                    # github-digest leaves github-digest disabled and must fail.
                    mutated_reenable = copy.deepcopy(data)
                    mutated_reenable["packageRules"].extend([
                        {
                            "matchManagers": ["github-actions"],
                            "matchDepTypes": ["workflow"],
                            "enabled": False,
                        },
                        {
                            "matchManagers": ["github-actions"],
                            "matchDepTypes": ["workflow"],
                            "excludeDatasources": ["github-digest"],
                            "enabled": True,
                        },
                    ])
                    with self.assertRaises(AssertionError):
                        self._assert_runtime_pins_disabled(mutated_reenable, wf_dir)
                    with self.assertRaises(AssertionError):
                        self._assert_github_actions_soak_and_order(
                            mutated_reenable, wf_dir
                        )

                    # Weakening github-digest soak must fail on branch-tracking workflow.
                    mutated_soak = copy.deepcopy(data)
                    mutated_soak["packageRules"].append({
                        "matchManagers": ["github-actions"],
                        "matchDatasources": ["github-digest"],
                        "minimumReleaseAge": "1 day",
                    })
                    with self.assertRaises(AssertionError):
                        self._assert_github_actions_soak_and_order(mutated_soak, wf_dir)

                    # Weakening github-releases/github-tags on call.yml does not hit github-digest.
                    ok_tags = copy.deepcopy(data)
                    ok_tags["packageRules"].append({
                        "matchManagers": ["github-actions"],
                        "matchFileNames": [".github/workflows/call.yml"],
                        "matchDatasources": ["github-releases", "github-tags"],
                        "minimumReleaseAge": "1 day",
                    })
                    self._assert_github_actions_soak_and_order(ok_tags, wf_dir)

        # Tag-pinned reusable workflow (@<sha> # v1 and @v1) routes to github-releases/github-tags.
        for tag_uses in (
            "org/repo/.github/workflows/ci.yml@0123456789abcdef0123456789abcdef01234567 # v1",
            "org/repo/.github/workflows/ci.yml@v1.2.3",
        ):
            with self.subTest(tag_uses=tag_uses):
                with tempfile.TemporaryDirectory(prefix="wf_tag_track_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "call.yml").write_text(
                        "jobs:\n"
                        "  call:\n"
                        f"    uses: {tag_uses}\n",
                        encoding="utf-8",
                    )
                    (wf_dir / "base.yml").write_text(
                        "jobs:\n"
                        "  build:\n"
                        "    runs-on: ubuntu-24.04\n"
                        "    steps:\n"
                        "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n"
                        "      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0\n"
                        "        with:\n"
                        "          python-version: '3.13'\n",
                        encoding="utf-8",
                    )
                    ok_tag_reenable = copy.deepcopy(data)
                    ok_tag_reenable["packageRules"].extend([
                        {
                            "matchManagers": ["github-actions"],
                            "matchDepTypes": ["workflow"],
                            "enabled": False,
                        },
                        {
                            "matchManagers": ["github-actions"],
                            "matchDepTypes": ["workflow"],
                            "excludeDatasources": ["github-digest"],
                            "enabled": True,
                        },
                    ])
                    self._assert_runtime_pins_disabled(ok_tag_reenable, wf_dir)
                    self._assert_github_actions_soak_and_order(
                        ok_tag_reenable, wf_dir
                    )

                    ok_digest_soak = copy.deepcopy(data)
                    ok_digest_soak["packageRules"].append({
                        "matchManagers": ["github-actions"],
                        "matchDatasources": ["github-digest"],
                        "minimumReleaseAge": "1 day",
                    })
                    self._assert_github_actions_soak_and_order(ok_digest_soak, wf_dir)

        self.assertEqual(
            TestWorkflowRunners._extract_action_ref_from_value(
                "org/repo/.github/workflows/ci.yml@0123456789abcdef0123456789abcdef01234567",
                trailing_comment="main",
            ),
            (
                "org/repo",
                "workflow",
                "0123456789abcdef0123456789abcdef01234567",
                "main",
                ("github-digest",),
            ),
        )
        self.assertEqual(
            TestWorkflowRunners._extract_action_ref_from_value(
                "org/repo/.github/workflows/ci.yml@0123456789abcdef0123456789abcdef01234567",
                trailing_comment="v1",
            ),
            (
                "org/repo",
                "workflow",
                "0123456789abcdef0123456789abcdef01234567",
                "v1",
                ("github-releases", "github-tags"),
            ),
        )
        self.assertEqual(
            TestWorkflowRunners._extract_action_ref_from_value(
                "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
                trailing_comment="pinned for security",
            ),
            (
                "actions/checkout",
                "action",
                "3d3c42e5aac5ba805825da76410c181273ba90b1",
                "pinned for security",
                ("github-releases", "github-tags"),
            ),
        )
        self.assertEqual(
            TestWorkflowRunners._extract_action_ref_from_value(
                "org/repo/.github/workflows/ci.yml@0123456789abcdef0123456789abcdef01234567",
                trailing_comment="pin to v4",
            ),
            (
                "org/repo",
                "workflow",
                "0123456789abcdef0123456789abcdef01234567",
                "pin to v4",
                ("github-releases", "github-tags", "git-refs"),
            ),
        )
        self.assertEqual(
            TestWorkflowRunners._extract_action_ref_from_value(
                "org/repo/.github/workflows/ci.yml@0123456789abcdef0123456789abcdef01234567",
                trailing_comment="refs/heads/main (branch)",
            ),
            (
                "org/repo",
                "workflow",
                "0123456789abcdef0123456789abcdef01234567",
                "refs/heads/main (branch)",
                ("github-digest",),
            ),
        )
        # Degenerate tag and key-prefix tokens on reusable workflows fall
        # through to the tuple that includes git-refs rather than matching a
        # tag-only tuple or a branch digest.
        wf_sha = "0123456789abcdef0123456789abcdef01234567"
        for deg_ref in ("refs/tags/", "refs/tags/-"):
            with self.subTest(wf_degenerate_ref=deg_ref):
                self.assertEqual(
                    TestWorkflowRunners._extract_action_ref_from_value(
                        f"org/repo/.github/workflows/ci.yml@{deg_ref}"
                    ),
                    (
                        "org/repo",
                        "workflow",
                        deg_ref,
                        "",
                        ("github-releases", "github-tags", "git-refs"),
                    ),
                )
        for deg_comment in (
            "refs/tags/",
            "refs/tags/-",
            "tag=",
            "tag:-",
            "tag:",
            "tag:.",
            "(tag:)",
            "TAG:",
            "tag: branch",
            "branch:",
            "branch:.",
            "(branch:)",
            "BRANCH:",
        ):
            with self.subTest(wf_degenerate_comment=deg_comment):
                self.assertEqual(
                    TestWorkflowRunners._extract_action_ref_from_value(
                        f"org/repo/.github/workflows/ci.yml@{wf_sha}",
                        trailing_comment=deg_comment,
                    ),
                    (
                        "org/repo",
                        "workflow",
                        wf_sha,
                        deg_comment,
                        ("github-releases", "github-tags", "git-refs"),
                    ),
                )
        # Controls: well-formed explicit tags omit git-refs, while a bare
        # branch literally named `tag` still maps to github-digest.
        for ctrl_ref in ("refs/tags/v4.2.0", "tag=v4.2.0"):
            with self.subTest(wf_tag_control_ref=ctrl_ref):
                self.assertEqual(
                    TestWorkflowRunners._extract_action_ref_from_value(
                        f"org/repo/.github/workflows/ci.yml@{ctrl_ref}"
                    ),
                    (
                        "org/repo",
                        "workflow",
                        ctrl_ref,
                        "",
                        ("github-releases", "github-tags"),
                    ),
                )
        for ctrl_comment in ("refs/tags/v4.2.0", "tag=v4.2.0", "tag:v4.2.0"):
            with self.subTest(wf_tag_control_comment=ctrl_comment):
                self.assertEqual(
                    TestWorkflowRunners._extract_action_ref_from_value(
                        f"org/repo/.github/workflows/ci.yml@{wf_sha}",
                        trailing_comment=ctrl_comment,
                    ),
                    (
                        "org/repo",
                        "workflow",
                        wf_sha,
                        ctrl_comment,
                        ("github-releases", "github-tags"),
                    ),
                )
        for ctrl_branch_comment in ("tag", "tag branch", "branch:main"):
            with self.subTest(wf_branch_control_comment=ctrl_branch_comment):
                self.assertEqual(
                    TestWorkflowRunners._extract_action_ref_from_value(
                        f"org/repo/.github/workflows/ci.yml@{wf_sha}",
                        trailing_comment=ctrl_branch_comment,
                    ),
                    (
                        "org/repo",
                        "workflow",
                        wf_sha,
                        ctrl_branch_comment,
                        ("github-digest",),
                    ),
                )

        # Hyphenated and other version tags (v3, v3-node20, v4.2.0, v1_rc1,
        # 1.2.3, 2025-01-01, 3-node20) map to github-releases/github-tags,
        # whereas branch names remain github-digest.
        for tag_ref in (
            "v3",
            "v3-node20",
            "v4.2.0",
            "v1_rc1",
            "1.2.3",
            "2025-01-01",
            "3-node20",
        ):
            with self.subTest(tag_ref=tag_ref):
                self.assertEqual(
                    TestWorkflowRunners._extract_action_ref_from_value(
                        f"actions/upload-artifact@{tag_ref}"
                    ),
                    (
                        "actions/upload-artifact",
                        "action",
                        tag_ref,
                        "",
                        ("github-releases", "github-tags"),
                    ),
                )
        for branch_ref in (
            "main",
            "master",
            "develop",
            "release/v1",
            "v-next",
        ):
            with self.subTest(branch_ref=branch_ref):
                self.assertEqual(
                    TestWorkflowRunners._extract_action_ref_from_value(
                        f"actions/upload-artifact@{branch_ref}"
                    ),
                    (
                        "actions/upload-artifact",
                        "action",
                        branch_ref,
                        "",
                        ("github-digest",),
                    ),
                )

        # Bare @v3-node20 and SHA-pinned @<sha> # v3-node20 both reject a
        # 1-day github-tags soak override in full workflow soak evaluation.
        for upload_uses in (
            "actions/upload-artifact@v3-node20",
            "actions/upload-artifact@0123456789abcdef0123456789abcdef01234567 # v3-node20",
        ):
            with self.subTest(upload_uses=upload_uses):
                with tempfile.TemporaryDirectory(prefix="wf_hyphen_tag_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(
                        "jobs:\n"
                        "  build:\n"
                        "    runs-on: ubuntu-24.04\n"
                        "    steps:\n"
                        f"      - uses: {upload_uses}\n"
                        "      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0\n"
                        "        with:\n"
                        "          python-version: '3.13'\n",
                        encoding="utf-8",
                    )
                    bad_tag_soak = copy.deepcopy(data)
                    bad_tag_soak["packageRules"].append({
                        "matchManagers": ["github-actions"],
                        "matchPackageNames": ["actions/upload-artifact"],
                        "matchDatasources": ["github-tags"],
                        "minimumReleaseAge": "1 day",
                    })
                    with self.assertRaises(AssertionError):
                        self._assert_github_actions_soak_and_order(
                            bad_tag_soak, wf_dir
                        )

    def test_unmatched_github_actions_rules_validate_schema_and_blocks(self):
        """Malformed enabled, isVulnerabilityAlert, rule-local extends, and nested
        update/force blocks must fail even when no active workflow occurrence matches."""
        data = json.loads(self._RENOVATE_PATH.read_text(encoding="utf-8"))
        for bad_rule in (
            {
                "matchManagers": ["github-actions"],
                "matchDepTypes": ["workflow"],
                "enabled": "yes",
            },
            {
                "matchDepTypes": ["workflow"],
                "enabled": "yes",
            },
            {
                "matchManagers": ["github-actions"],
                "matchDepTypes": ["workflow"],
                "isVulnerabilityAlert": True,
            },
            {
                "matchManagers": ["github-actions"],
                "matchDepTypes": ["workflow"],
                "major": {"enabled": False},
            },
            {
                "matchManagers": ["github-actions"],
                "matchDepTypes": ["workflow"],
                "minor": {"minimumReleaseAge": "0 days"},
            },
            {
                "matchManagers": ["github-actions"],
                "matchDepTypes": ["workflow"],
                "extends": [":enableRenovate"],
            },
            {
                "matchManagers": ["github-actions"],
                "matchDepTypes": ["workflow"],
                "force": {"minimumReleaseAge": "0 days"},
            },
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": ["nonexistent/action"],
                "enabled": "yes",
            },
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": ["nonexistent/action"],
                "isVulnerabilityAlert": True,
            },
            {
                "matchDepTypes": ["workflow"],
                "isVulnerabilityAlert": True,
            },
            {
                "matchDepTypes": ["workflow"],
                "major": {"enabled": True},
            },
            {
                "matchPackageNames": ["actions/checkout"],
                "extends": ["schedule:weekly"],
            },
            {
                "isVulnerabilityAlert": True,
            },
            {
                "extends": ["schedule:weekly"],
            },
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": ["nonexistent/action"],
                "pinDigest": {"enabled": False},
            },
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": [r"/^my-org\/my-action$/"],
                "isVulnerabilityAlert": True,
            },
            {
                "matchPackageNames": [r"/^docker\/setup-buildx-action$/"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackageNames": ["{docker,slsa-framework}/setup-*"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackagePatterns": [r"^@types/node|my-org/my-action"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackageNames": [r"/^(@types\/node|my-org\/my-action)$/"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackageNames": [r"/^ubuntu-22\./"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackagePatterns": [r"^ubuntu-22\."],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackagePatterns": [r"^@?my-org/my-action$"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackagePatterns": [r"^@*my-org/my-action$"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackagePatterns": [r"^@{0,1}my-org/my-action$"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackagePatterns": [r"^(?:@types/)?my-org/my-action$"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackagePatterns": [r"^(?:@types/node)?my-org/my-action$"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackageNames": [r"/^@?my-org\/my-action$/"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackageNames": [r"/(?i)^@?my-org\/my-action$/"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackagePatterns": [r"^((@a)?)custom-org/custom-action$"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackagePatterns": [r"^((?:@a)?(?:@b)?)foo/bar$"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackageNames": [r"/^((@a)?)custom-org\/custom-action$/"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackagePatterns": [
                    "^(" + "|".join(f"@p{i}" for i in range(64)) + "|custom-org/custom-action)$"
                ],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackagePatterns": [
                    "^(" + "|".join(f"@p{i}" for i in range(64)) + ")?custom-org/custom-action$"
                ],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackagePatterns": [r"^@{00,1}custom-org/custom-action$"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackagePatterns": [r"^(@types/){00,1}custom-org/custom-action$"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackagePatterns": ["^macos-14$"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackagePatterns": ["^macos-13$"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchDepPatterns": [r"^ubuntu-20\.04$"],
                "isVulnerabilityAlert": True,
            },
            {
                "matchPackageNames": ["/^macos-14$/"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackagePatterns": ["^(?:ubuntu|macos|windows)-[0-9]+$"],
                "extends": ["schedule:weekly"],
            },
        ):
            with self.subTest(bad_rule=bad_rule):
                mutated = copy.deepcopy(data)
                mutated["packageRules"].append(bad_rule)
                with self.assertRaises(AssertionError):
                    self._assert_github_actions_soak_and_order(mutated)
                with self.assertRaises(AssertionError):
                    self._assert_runtime_pins_disabled(mutated)

        # Rules provably scoped to non-Actions packages (e.g. npm deps not in
        # workflows) may use rule-local extends even when matchManagers is omitted.
        for ok_non_actions_rule in (
            {
                "matchPackageNames": ["typescript"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackageNames": ["node-fetch"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchDepNames": ["node-fetch"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackagePatterns": ["^node-fetch$"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackageNames": ["python-dateutil"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchDepNames": ["python-dateutil"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackagePatterns": ["^python-dateutil$"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchManagers": ["github-actions"],
                "matchDatasources": ["github-releases", "github-tags"],
                "matchPackageNames": ["typescript"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackageNames": ["@types/node"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackagePatterns": ["^@types/"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackageNames": [r"/^@types\/node$/"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchManagers": ["npm"],
                "matchPackageNames": [r"/^my-org\/my-action$/"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackageNames": [r"/(?i)^@types\/node$/"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackagePatterns": [r"^(?i)@types/node$"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackagePatterns": [
                    "^(" + "|".join(f"@p{i}" for i in range(64)) + ")/pkg$"
                ],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackagePatterns": [r"^((?:@a)?@b)/foo$"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackagePatterns": ["^typescript$"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackagePatterns": [r"^@types/ubuntu$"],
                "extends": ["schedule:weekly"],
            },
        ):
            with self.subTest(ok_non_actions_rule=ok_non_actions_rule):
                ok_mutated = copy.deepcopy(data)
                ok_mutated["packageRules"].append(ok_non_actions_rule)
                self._assert_github_actions_soak_and_order(ok_mutated)
                self._assert_runtime_pins_disabled(ok_mutated)

    def test_hosted_runner_regex_alternations_flags_and_scoped_npm_exclusions(self):
        """Grouped, alternated, character-class, and inline-flag runner regexes
        are caught while scoped npm / non-runner patterns are not false-flagged."""
        data = json.loads(self._RENOVATE_PATH.read_text(encoding="utf-8"))

        true_runner_patterns = (
            "^(?:ubuntu|macos|windows)-[0-9]+$",
            "^(?:ubuntu|macos)-13$",
            "^(?:ubuntu|macos)-(?:13|16)$",
            "^(?:macos|windows)-13$",
            "(?:macos|windows)-13",
            "^(macos)-13$",
            r"^(?i)(ubuntu)-22\.04$",
            "^macos[.-]13$",
            "(?i:ubuntu-13)",
            r"\bubuntu-13\b",
            "^(?:@types/foo|macos-13)$",
            r"^(?P<os>ubuntu|macos)-13$",
            r"^(?:foo-)?(?:ubuntu|macos)-13$",
        )
        for pat in true_runner_patterns:
            with self.subTest(true_runner_pattern=pat):
                self.assertTrue(self._regex_targets_hosted_runner(pat))
                self.assertTrue(
                    self._is_potential_ga_owner_repo_string(f"/{pat}/")
                )

        # Excessive branching fails closed on hosted-runner detection too.
        many_branches = "^(" + "|".join(f"@p{i}" for i in range(65)) + ")$"
        self.assertTrue(self._regex_targets_hosted_runner(many_branches))

        false_non_runner_patterns = (
            "^typescript$",
            "^@types/ubuntu$",
            "^@types/(?:ubuntu-foo)$",
            "^@types/(ubuntu-22)$",
            "^@scope/(?:macos-helper|foo)$",
            "^my-ubuntu-tool$",
        )
        for pat in false_non_runner_patterns:
            with self.subTest(false_non_runner_pattern=pat):
                self.assertFalse(self._regex_targets_hosted_runner(pat))
                self.assertFalse(
                    self._is_potential_ga_owner_repo_string(f"/{pat}/")
                )

        # Lookarounds / atomic groups must not be credited by _regex_targets_hosted_runner.
        for non_re2_head in (
            "^(?=ubuntu)ubuntu$",
            "^(?!macos)ubuntu$",
            "(?>ubuntu)",
        ):
            with self.subTest(non_re2_head=non_re2_head):
                self.assertFalse(self._regex_targets_hosted_runner(non_re2_head))

        for bad_runner_rule in (
            {
                "matchPackagePatterns": ["^(?:ubuntu|macos)-13$"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackageNames": ["/^(?:ubuntu|macos)-(?:13|16)$/"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackagePatterns": ["^(?:macos|windows)-13$"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackageNames": ["/(?:macos|windows)-13/"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackagePatterns": ["^(macos)-13$"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackagePatterns": [r"^(?i)(ubuntu)-22\.04$"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackagePatterns": ["^macos[.-]13$"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackagePatterns": ["(?i:ubuntu-13)"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchDepPatterns": [r"\bubuntu-13\b"],
                "isVulnerabilityAlert": True,
            },
            {
                "matchPackagePatterns": ["^(?:@types/foo|macos-13)$"],
                "extends": ["schedule:weekly"],
            },
        ):
            with self.subTest(bad_runner_rule=bad_runner_rule):
                mutated = copy.deepcopy(data)
                mutated["packageRules"].append(bad_runner_rule)
                with self.assertRaises(AssertionError):
                    self._assert_github_actions_soak_and_order(mutated)
                with self.assertRaises(AssertionError):
                    self._assert_runtime_pins_disabled(mutated)

        for ok_scoped_or_non_runner_rule in (
            {
                "matchPackagePatterns": ["^@types/(?:ubuntu-foo)$"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackagePatterns": ["^@types/(ubuntu-22)$"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackagePatterns": ["^@scope/(?:macos-helper|foo)$"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackagePatterns": ["^my-ubuntu-tool$"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackageNames": ["/^@types/(?:ubuntu-foo)$/"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchPackageNames": ["/^@scope/(?:macos-helper|foo)$/"],
                "extends": ["schedule:weekly"],
            },
        ):
            with self.subTest(ok_scoped_or_non_runner_rule=ok_scoped_or_non_runner_rule):
                ok_mutated = copy.deepcopy(data)
                ok_mutated["packageRules"].append(ok_scoped_or_non_runner_rule)
                self._assert_github_actions_soak_and_order(ok_mutated)
                self._assert_runtime_pins_disabled(ok_mutated)

    def test_hosted_runner_label_matching_vs_non_runner_packages(self):
        """Package names sharing runner prefixes (e.g. macos-release, windows-release)
        pass soak and pin checks while genuine hosted-runner labels remain enforced."""
        data = json.loads(self._RENOVATE_PATH.read_text(encoding="utf-8"))

        for non_runner in (
            "macos-release",
            "windows-release",
            "ubuntu-archive-keyring",
            "windows-build-tools",
            "macos-version",
            "ubuntu-mono",
        ):
            self.assertFalse(self._is_hosted_runner_literal(non_runner))
            self.assertFalse(self._is_hosted_runner_glob(non_runner))
            self.assertFalse(self._is_hosted_runner_glob(f"{non_runner}*"))
            self.assertFalse(self._regex_targets_hosted_runner(f"^{non_runner}$"))

        for real_runner in (
            "ubuntu",
            "ubuntu-24.04",
            "ubuntu-latest",
            "ubuntu-slim",
            "ubuntu-24.04-arm",
            "macos",
            "macos-14",
            "macos-15-intel",
            "macos-latest",
            "macos-latest-xl",
            "windows",
            "windows-2025",
            "windows-11-arm",
            "windows-latest",
            "windows-latest-8-cores",
        ):
            self.assertTrue(self._is_hosted_runner_literal(real_runner))
            self.assertTrue(self._is_hosted_runner_glob(real_runner))

        for runner_glob in ("macos-*", "windows-*", "ubuntu-*", "macos-1*", "ubuntu-2*", "windows-2*"):
            self.assertTrue(self._is_hosted_runner_glob(runner_glob))

        ok_non_runner_rules = (
            {"matchPackageNames": ["macos-release"], "extends": ["schedule:weekly"]},
            {"matchDepNames": ["macos-release"], "extends": ["schedule:weekly"]},
            {"matchPackageNames": ["windows-release"], "extends": ["schedule:weekly"]},
            {"matchDepNames": ["windows-release"], "extends": ["schedule:weekly"]},
            {"matchPackageNames": ["ubuntu-archive-keyring"], "extends": ["schedule:weekly"]},
            {"matchPackageNames": ["windows-build-tools"], "extends": ["schedule:weekly"]},
            {"matchPackageNames": ["macos-release*"], "extends": ["schedule:weekly"]},
            {"matchPackageNames": ["windows-release*"], "extends": ["schedule:weekly"]},
            {"matchPackageNames": ["macos-{release,version}"], "extends": ["schedule:weekly"]},
            {"matchPackageNames": ["/^macos-release$/"], "extends": ["schedule:weekly"]},
            {"matchPackageNames": ["/^windows-release$/"], "extends": ["schedule:weekly"]},
            {"matchPackagePatterns": ["^macos-release$"], "extends": ["schedule:weekly"]},
            {"matchPackagePatterns": ["^windows-release$"], "extends": ["schedule:weekly"]},
            {"matchPackagePatterns": ["^ubuntu-archive-keyring$"], "extends": ["schedule:weekly"]},
            {"matchPackagePatterns": ["^windows-build-tools$"], "extends": ["schedule:weekly"]},
            {"matchPackagePatterns": ["^(?:macos|windows)-release$"], "extends": ["schedule:weekly"]},
            {"matchPackagePatterns": ["^macos-(?:release|version)$"], "extends": ["schedule:weekly"]},
        )
        for ok_rule in ok_non_runner_rules:
            with self.subTest(ok_non_runner_rule=ok_rule):
                ok_mutated = copy.deepcopy(data)
                ok_mutated["packageRules"].append(ok_rule)
                self._assert_github_actions_soak_and_order(ok_mutated)
                self._assert_runtime_pins_disabled(ok_mutated)

        bad_runner_rules = (
            {"matchPackageNames": ["ubuntu-24.04"], "extends": ["schedule:weekly"]},
            {"matchPackageNames": ["ubuntu-latest"], "extends": ["schedule:weekly"]},
            {"matchPackageNames": ["ubuntu-slim"], "extends": ["schedule:weekly"]},
            {"matchPackageNames": ["macos-14"], "extends": ["schedule:weekly"]},
            {"matchPackageNames": ["macos-15-intel"], "extends": ["schedule:weekly"]},
            {"matchPackageNames": ["macos-latest"], "extends": ["schedule:weekly"]},
            {"matchPackageNames": ["windows-2025"], "extends": ["schedule:weekly"]},
            {"matchPackageNames": ["windows-11-arm"], "extends": ["schedule:weekly"]},
            {"matchPackageNames": ["macos-*"], "extends": ["schedule:weekly"]},
            {"matchPackageNames": ["windows-*"], "extends": ["schedule:weekly"]},
            {"matchPackageNames": ["macos-{14,15}"], "extends": ["schedule:weekly"]},
            {"matchPackageNames": ["macos"], "extends": ["schedule:weekly"]},
            {"matchPackageNames": ["windows"], "extends": ["schedule:weekly"]},
            {"matchPackageNames": ["ubuntu"], "extends": ["schedule:weekly"]},
            {"matchPackageNames": ["/^macos-14$/"], "extends": ["schedule:weekly"]},
            {"matchPackageNames": [r"/^windows-20\d\d$/"], "extends": ["schedule:weekly"]},
            {"matchPackagePatterns": ["^macos-(?:release|14)$"], "extends": ["schedule:weekly"]},
            {"matchPackagePatterns": ["^ubuntu-slim$"], "extends": ["schedule:weekly"]},
            {"matchPackagePatterns": ["^macos-latest$"], "extends": ["schedule:weekly"]},
        )
        for bad_rule in bad_runner_rules:
            with self.subTest(bad_runner_rule=bad_rule):
                mutated = copy.deepcopy(data)
                mutated["packageRules"].append(bad_rule)
                with self.assertRaises(AssertionError):
                    self._assert_github_actions_soak_and_order(mutated)
                with self.assertRaises(AssertionError):
                    self._assert_runtime_pins_disabled(mutated)

    def test_empty_pattern_lists_do_not_broaden_unrelated_rules(self):
        """Empty matchPackagePatterns: [] or matchPackageNames: [] alongside a
        non-empty sibling selector must not broaden an unrelated rule to match-all."""
        data = json.loads(self._RENOVATE_PATH.read_text(encoding="utf-8"))

        self.assertFalse(
            self._pattern_list_matches([], "ubuntu", default_on_unknown=True)
        )
        self.assertFalse(
            self._names_and_patterns_match(
                ["typescript"],
                [],
                "actions/checkout",
                default_on_unknown=True,
            )
        )
        self.assertFalse(
            self._names_and_patterns_match(
                [],
                ["^typescript$"],
                "actions/checkout",
                default_on_unknown=True,
            )
        )

        for unrelated_rule in (
            {
                "matchPackageNames": ["typescript"],
                "matchPackagePatterns": [],
                "minimumReleaseAge": "1 day",
            },
            {
                "matchPackageNames": [],
                "matchPackagePatterns": ["^typescript$"],
                "minimumReleaseAge": "1 day",
            },
            {
                "matchDepNames": ["typescript"],
                "matchDepPatterns": [],
                "minimumReleaseAge": "1 day",
            },
        ):
            with self.subTest(unrelated_rule=unrelated_rule):
                ok_mutated = copy.deepcopy(data)
                ok_mutated["packageRules"].append(unrelated_rule)
                self._assert_github_actions_soak_and_order(ok_mutated)
                self._assert_runtime_pins_disabled(ok_mutated)

    def test_non_re2_regex_constructs_fail_closed(self):
        """Lookarounds and backreferences rejected by Renovate's RE2 engine must
        fail closed in pattern and /regex/ matchers."""
        data = json.loads(self._RENOVATE_PATH.read_text(encoding="utf-8"))

        for valid_octal in (
            r"\171",
            r"^foo\171bar$",
            r"\0",
            r"\07",
            r"\12",
            r"\377",
            r"\400",
            r"\777",
            r"[\0]",
            r"[\07]",
            r"[\12]",
            r"[\400]",
            r"[\\1]",
        ):
            with self.subTest(valid_octal=valid_octal):
                self.assertTrue(self._is_re2_compatible_regex(valid_octal))

        is_re_lf, pat_lf = self._compile_regex_literal(r"/\12/")
        self.assertTrue(is_re_lf and pat_lf is not None)
        self.assertIsNotNone(pat_lf.search("\n"))
        is_re_400, pat_400 = self._compile_regex_literal(r"/\400/")
        self.assertTrue(is_re_400 and pat_400 is not None)
        self.assertIsNotNone(pat_400.search("\u0100"))
        is_re_cls_lf, pat_cls_lf = self._compile_regex_literal(r"/[\12]/")
        self.assertTrue(is_re_cls_lf and pat_cls_lf is not None)
        self.assertIsNotNone(pat_cls_lf.search("\n"))
        is_re_cls_400, pat_cls_400 = self._compile_regex_literal(r"/[\400]/")
        self.assertTrue(is_re_cls_400 and pat_cls_400 is not None)
        self.assertIsNotNone(pat_cls_400.search("\u0100"))
        self.assertTrue(
            self._pattern_list_matches([r"\12"], "\n", default_on_unknown=False)
        )

        for bad_backref in (
            r"\1",
            r"\2",
            r"\18",
            r"\8",
            r"\9",
            r"[\1]",
            r"[\7]",
            r"[\8]",
            r"[\9]",
            r"[\78]",
            r"[\g]",
            r"[\k]",
            r"(?<name>ubuntu)",
        ):
            with self.subTest(bad_backref=bad_backref):
                self.assertFalse(self._is_re2_compatible_regex(bad_backref))

        self.assertTrue(self._is_re2_compatible_regex(r"(?P<name>ubuntu)"))

        for non_re2 in (
            "^(?=ubuntu)ubuntu$",
            "^(?!macos)ubuntu$",
            "^(?<=ubu)ntu$",
            "^(?<!mac)ubuntu$",
            r"^([a-z]+)/\1$",
            "(?>ubuntu)",
            r"(?P<name>ubuntu)(?P=name)",
            "(?x)ubuntu",
            "(?x:ubuntu)",
            "(?-x)ubuntu",
            "(?ix)ubuntu",
            "(?a)ubuntu",
            "(?u)ubuntu",
            "(?L)ubuntu",
        ):
            with self.subTest(non_re2=non_re2):
                self.assertFalse(
                    self._pattern_list_matches(
                        [non_re2], "ubuntu", default_on_unknown=False
                    )
                )
                self.assertTrue(
                    self._pattern_list_matches(
                        [non_re2], "ubuntu", default_on_unknown=True
                    )
                )

        # Lookahead cannot be credited to satisfy runtime pin suppression.
        for bad_pin_rule in (
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": [
                    "python",
                    "node",
                    "actions/python-versions",
                    "actions/node-versions",
                ],
                "matchPackagePatterns": ["^(?=ubuntu)ubuntu$"],
                "enabled": False,
            },
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": [
                    "/(?=ubuntu)ubuntu/",
                    "python",
                    "node",
                    "actions/python-versions",
                    "actions/node-versions",
                ],
                "enabled": False,
            },
        ):
            with self.subTest(bad_pin_rule=bad_pin_rule):
                mutated = copy.deepcopy(data)
                pin_rule = self._find_runtime_pin_rule(mutated)
                pin_rule.clear()
                pin_rule.update(bad_pin_rule)
                with self.assertRaises(AssertionError):
                    self._assert_runtime_pins_disabled(mutated)
                with self.assertRaises(AssertionError):
                    self._assert_github_actions_soak_and_order(mutated)

        # Non-RE2 lookahead/backreference in soak-weakening rule must fail closed.
        for bad_soak in (
            {
                "matchManagers": ["github-actions"],
                "matchPackagePatterns": ["^(?!ubuntu).*"],
                "minimumReleaseAge": "1 day",
            },
            {
                "matchManagers": ["github-actions"],
                "matchPackagePatterns": [r"^([a-z]+)/\1$"],
                "minimumReleaseAge": "1 day",
            },
        ):
            with self.subTest(bad_soak=bad_soak):
                mutated = copy.deepcopy(data)
                mutated["packageRules"].append(bad_soak)
                with self.assertRaises(AssertionError):
                    self._assert_github_actions_soak_and_order(mutated)

    def test_soak_guard_uses_occurrence_specific_datasources(self):
        """Soak scope must check each occurrence against its own datasources rather
        than the global _GITHUB_ACTIONS_DATASOURCES tuple."""
        data = json.loads(self._RENOVATE_PATH.read_text(encoding="utf-8"))

        for ok_non_matching_ds in (
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": ["actions/checkout"],
                "matchDatasources": ["github-digest"],
                "minimumReleaseAge": "1 day",
            },
            {
                "matchManagers": ["github-actions"],
                "matchDatasources": ["pypi"],
                "minimumReleaseAge": "1 day",
            },
        ):
            with self.subTest(ok_non_matching_ds=ok_non_matching_ds):
                ok_mutated = copy.deepcopy(data)
                ok_mutated["packageRules"].append(ok_non_matching_ds)
                self._assert_github_actions_soak_and_order(ok_mutated)

        bad_matching_ds = copy.deepcopy(data)
        bad_matching_ds["packageRules"].append({
            "matchManagers": ["github-actions"],
            "matchPackageNames": ["actions/checkout"],
            "matchDatasources": ["github-tags"],
            "minimumReleaseAge": "1 day",
        })
        with self.assertRaises(AssertionError):
            self._assert_github_actions_soak_and_order(bad_matching_ds)

    def test_runtime_pin_rule_accepts_exact_lowercase_false_string(self):
        """Baseline runtime-pin rule recognizes exact lowercase enabled: 'false'
        (matching _coerce_bool) while rejecting mixed-case or unrecognized strings."""
        data = json.loads(self._RENOVATE_PATH.read_text(encoding="utf-8"))
        ok_mutated = copy.deepcopy(data)
        self._find_runtime_pin_rule(ok_mutated)["enabled"] = "false"
        self._assert_runtime_pins_disabled(ok_mutated)
        self._assert_github_actions_soak_and_order(ok_mutated)

        for bad_enabled in ("False", "FALSE", "no", 0, None):
            with self.subTest(bad_enabled=bad_enabled):
                mutated = copy.deepcopy(data)
                self._find_runtime_pin_rule(mutated)["enabled"] = bad_enabled
                with self.assertRaises(AssertionError):
                    self._assert_runtime_pins_disabled(mutated)
                with self.assertRaises(AssertionError):
                    self._assert_github_actions_soak_and_order(mutated)

    def test_hosted_runner_regex_paren_groups_and_optional_suffixes(self):
        """Parenthesized/optional regex suffixes after runner family names
        detect hosted runners while keeping non-runner suffix groups clean."""
        for runner_pat in (
            r"^ubuntu(?:-24\.04|-latest)$",
            r"^ubuntu(?:-24\.04)?$",
            r"^macos(-14|-15)$",
            r"^windows(?:-2022|-2025)$",
            r"^ubuntu(-latest)?$",
            r"^ubuntu(?:-docs)?$",
            r"^ubuntu(?:-docs)*$",
            r"^ubuntu(?:-docs){0,2}$",
            r"^ubuntu(?:-(?:24\.04|latest))$",
            "^ubuntu" + "(?:" * 20 + "-docs" + ")" * 20 + "$",
        ):
            with self.subTest(runner_pat=runner_pat):
                self.assertTrue(self._regex_targets_hosted_runner(runner_pat))

        for non_runner_pat in (
            r"^macos(?:-release)$",
            r"^ubuntu(?:-docs|-tools)$",
            r"^windows(?:-sdk)$",
            r"^ubuntu(?:-(?:docs|tools))$",
        ):
            with self.subTest(non_runner_pat=non_runner_pat):
                self.assertFalse(self._regex_targets_hosted_runner(non_runner_pat))

        data = json.loads(self._RENOVATE_PATH.read_text(encoding="utf-8"))
        for bad_pkg in (
            r"/^ubuntu(?:-24\.04|-latest)$/",
            r"/^ubuntu(?:-24\.04)?$/",
            r"/^macos(-14|-15)$/",
            r"/^windows(?:-2022|-2025)$/",
            r"/^ubuntu(-latest)?$/",
            r"/^ubuntu(?:-docs)?$/",
        ):
            with self.subTest(bad_pkg=bad_pkg):
                bad_rule = {
                    "matchManagers": ["github-actions"],
                    "matchPackageNames": [bad_pkg],
                    "minor": {"minimumReleaseAge": "0 days"},
                }
                bad_cfg = copy.deepcopy(data)
                bad_cfg["packageRules"].append(bad_rule)
                with self.assertRaises(AssertionError):
                    self._assert_github_actions_soak_and_order(bad_cfg)
                with self.assertRaises(AssertionError):
                    self._assert_runtime_pins_disabled(bad_cfg)

        for ok_rule in (
            {
                "matchManagers": ["github-actions"],
                "matchDatasources": ["github-runners"],
                "matchPackageNames": [r"/^ubuntu(?:-docs|-tools)$/"],
                "minor": {"minimumReleaseAge": "0 days"},
            },
            {
                "matchPackageNames": [r"/^ubuntu(?:-docs|-tools)$/"],
                "minor": {"minimumReleaseAge": "0 days"},
            },
        ):
            with self.subTest(ok_rule=ok_rule):
                ok_non_runner = copy.deepcopy(data)
                ok_non_runner["packageRules"].append(ok_rule)
                self._assert_github_actions_soak_and_order(ok_non_runner)
                self._assert_runtime_pins_disabled(ok_non_runner)

    def test_docker_uses_step_enforces_three_day_soak(self):
        """Workflow steps with uses: docker://... emit docker occurrences so
        file-scoped Renovate rules cannot lower docker soak below 3 days."""
        self.assertEqual(
            TestWorkflowRunners._extract_action_ref_from_value("docker://alpine:3.21"),
            ("alpine", "action", "3.21", "", ("docker",)),
        )
        self.assertEqual(
            TestWorkflowRunners._extract_action_ref_from_value(
                "docker://localhost:5000/org/img:1.2@sha256:deadbeef"
            ),
            ("localhost:5000/org/img", "action", "1.2@sha256:deadbeef", "", ("docker",)),
        )
        self.assertEqual(
            TestWorkflowRunners._extract_action_ref_from_value("docker://alpine"),
            ("alpine", "action", "", "", ("docker",)),
        )
        self.assertEqual(
            TestWorkflowRunners._extract_action_ref_from_value(
                "docker://alpine:3.21 trailing-arg"
            ),
            ("alpine", "action", "3.21", "", ("docker",)),
        )

        data = json.loads(self._RENOVATE_PATH.read_text(encoding="utf-8"))
        wf_with_docker = (
            "jobs:\n"
            "  lint:\n"
            "    runs-on: macos-15\n"
            "    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "      - uses: docker://alpine:3.21\n"
        )
        with tempfile.TemporaryDirectory(prefix="wf_docker_soak_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(wf_with_docker, encoding="utf-8")
            (wf_dir / "other.yml").write_text(
                "jobs:\n  t:\n    runs-on: macos-15\n    steps:\n"
                "      - uses: actions/checkout@v4\n"
                "      - uses: actions/setup-python@v5\n"
                "        with:\n"
                "          python-version: '3.13'\n",
                encoding="utf-8",
            )
            bad_docker_soak = copy.deepcopy(data)
            bad_docker_soak["packageRules"].append({
                "matchFileNames": [".github/workflows/ci.yml"],
                "matchDatasources": ["docker"],
                "minimumReleaseAge": "1 day",
            })
            with self.assertRaises(AssertionError):
                self._assert_github_actions_soak_and_order(bad_docker_soak, wf_dir)

            ok_other_file = copy.deepcopy(data)
            ok_other_file["packageRules"].append({
                "matchFileNames": [".github/workflows/other.yml"],
                "matchDatasources": ["docker"],
                "minimumReleaseAge": "1 day",
            })
            self._assert_github_actions_soak_and_order(ok_other_file, wf_dir)

    def test_package_rule_with_file_exclusion_checks_package_jointly(self):
        """A packageRule combining matchFileNames exclusion (!examples/**) with
        a non-Actions package (typescript) must pass both Renovate checks,
        while Actions/runner packages under the same file exclusion still fail."""
        data = json.loads(self._RENOVATE_PATH.read_text(encoding="utf-8"))
        for ok_rule in (
            {
                "matchFileNames": ["!examples/**"],
                "matchPackageNames": ["typescript"],
                "schedule": ["before 6am on monday"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchFileNames": ["!examples/**"],
                "matchPackageNames": ["typescript"],
                "minimumReleaseAge": "1 day",
                "minor": {"minimumReleaseAge": "0 days"},
            },
        ):
            with self.subTest(ok_rule=ok_rule):
                ok_cfg = copy.deepcopy(data)
                ok_cfg["packageRules"].append(ok_rule)
                self._assert_github_actions_soak_and_order(ok_cfg)
                self._assert_runtime_pins_disabled(ok_cfg)

        for bad_rule in (
            {
                "matchFileNames": ["!examples/**"],
                "matchPackageNames": ["actions/checkout"],
                "minimumReleaseAge": "1 day",
            },
            {
                "matchFileNames": ["!examples/**"],
                "matchPackageNames": ["/^ubuntu/"],
                "minor": {"minimumReleaseAge": "0 days"},
            },
        ):
            with self.subTest(bad_rule=bad_rule):
                bad_cfg = copy.deepcopy(data)
                bad_cfg["packageRules"].append(bad_rule)
                with self.assertRaises(AssertionError):
                    self._assert_github_actions_soak_and_order(bad_cfg)

    def test_docker_datasource_package_rule_subblocks_rejected(self):
        """GitHub Actions packageRules targeting docker datasource images
        (registry paths or bare Docker Hub names) cannot bypass sub-block
        soak checks even when no workflow currently pins that image, while
        non-Actions dockerfile and npm rules still pass."""
        data = json.loads(self._RENOVATE_PATH.read_text(encoding="utf-8"))
        for bad_rule in (
            {
                "matchManagers": ["github-actions"],
                "matchDatasources": ["docker"],
                "matchPackageNames": ["ghcr.io/org/tool"],
                "minor": {"minimumReleaseAge": "0 days"},
            },
            {
                "matchManagers": ["github-actions"],
                "matchDatasources": ["docker"],
                "matchPackageNames": ["alpine"],
                "minor": {"minimumReleaseAge": "0 days"},
            },
            {
                "matchManagers": ["github-actions"],
                "matchDatasources": ["docker"],
                "matchPackageNames": ["/^alpine$/"],
                "minor": {"minimumReleaseAge": "0 days"},
            },
            {
                "matchManagers": ["github-actions"],
                "matchDatasources": ["docker"],
                "matchPackageNames": ["node"],
                "minor": {"minimumReleaseAge": "0 days"},
            },
            {
                "matchManagers": ["github-actions"],
                "matchDatasources": ["docker"],
                "matchPackageNames": ["python"],
                "minor": {"minimumReleaseAge": "0 days"},
            },
            {
                "matchDepTypes": ["action"],
                "matchPackageNames": ["node"],
                "minor": {"minimumReleaseAge": "0 days"},
            },
            {
                "matchDepTypes": ["action"],
                "matchPackageNames": ["python"],
                "minor": {"minimumReleaseAge": "0 days"},
            },
            {
                "matchDepTypes": ["action"],
                "matchPackageNames": ["ubuntu"],
                "minor": {"minimumReleaseAge": "0 days"},
            },
            {
                "matchDepTypes": ["action"],
                "matchPackageNames": ["node"],
                "isVulnerabilityAlert": True,
            },
            {
                "matchDepTypes": ["action"],
                "matchPackageNames": ["python"],
                "isVulnerabilityAlert": True,
            },
            {
                "matchDepTypes": ["action"],
                "matchPackageNames": ["ubuntu"],
                "isVulnerabilityAlert": True,
            },
            {
                "matchManagers": ["github-actions"],
                "matchPackageNames": ["alpine"],
                "minor": {"minimumReleaseAge": "0 days"},
            },
            {
                "matchFileNames": [".github/workflows/ci.yml"],
                "matchPackageNames": ["alpine"],
                "minor": {"minimumReleaseAge": "0 days"},
            },
            {
                "matchDepTypes": ["action"],
                "matchPackageNames": ["alpine"],
                "minor": {"minimumReleaseAge": "0 days"},
            },
            {
                "matchManagers": ["github-actions"],
                "matchDatasources": ["!npm"],
                "matchPackageNames": ["alpine"],
                "minor": {"minimumReleaseAge": "0 days"},
            },
            {
                "matchManagers": ["github-actions"],
                "matchDatasources": ["docker"],
                "matchPackagePatterns": ["^alpine$"],
                "minor": {"minimumReleaseAge": "0 days"},
            },
            {
                "matchManagers": ["github-actions"],
                "matchDatasources": ["docker"],
                "matchDepTypes": ["action"],
                "matchPackageNames": ["!alpine"],
                "minor": {"minimumReleaseAge": "0 days"},
            },
        ):
            with self.subTest(bad_rule=bad_rule):
                bad_cfg = copy.deepcopy(data)
                bad_cfg["packageRules"].append(bad_rule)
                with self.assertRaises(AssertionError):
                    self._assert_github_actions_soak_and_order(bad_cfg)
                with self.assertRaises(AssertionError):
                    self._assert_runtime_pins_disabled(bad_cfg)

        for ok_rule in (
            {
                "matchManagers": ["dockerfile"],
                "matchDatasources": ["docker"],
                "matchPackageNames": ["alpine"],
                "minor": {"minimumReleaseAge": "0 days"},
            },
            {
                "matchManagers": ["github-actions"],
                "matchDatasources": ["npm"],
                "matchPackageNames": ["alpine"],
                "minor": {"minimumReleaseAge": "0 days"},
            },
            {
                "matchPackageNames": ["typescript"],
                "extends": ["schedule:weekly"],
            },
            {
                "matchFileNames": ["!examples/**"],
                "matchPackageNames": ["typescript"],
                "schedule": ["before 6am on monday"],
                "extends": ["schedule:weekly"],
            },
        ):
            with self.subTest(ok_rule=ok_rule):
                ok_cfg = copy.deepcopy(data)
                ok_cfg["packageRules"].append(ok_rule)
                self._assert_github_actions_soak_and_order(ok_cfg)
                self._assert_runtime_pins_disabled(ok_cfg)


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
    def _strip_yaml_node_properties(
        text: str, *, in_flow: bool = False
    ) -> tuple[list[str], str]:
        """Strip leading YAML anchors (``&name``) and tags (``!...``), returning ``(anchors, rest)``."""
        anchors: list[str] = []
        rest = text.lstrip(" \t\r\n" if in_flow else " \t")
        boundary = r"(?=[ \t\r\n,\[\]{}]|$)" if in_flow else r"(?=[ \t]|$)"
        while rest:
            if rest.startswith("&"):
                match = re.match(rf"^&([^\s#,\[\]{{}}]+){boundary}", rest)
                if not match:
                    break
                anchors.append(match.group(1))
                rest = rest[match.end() :].lstrip(" \t\r\n" if in_flow else " \t")
            elif rest.startswith("!"):
                tag_pat = (
                    r"^!(?:<[^>]+>|[^ \t\r\n#,\[\]{}]+)"
                    if in_flow
                    else r"^!(?:<[^>]+>|[^ \t#]+)"
                )
                match = re.match(rf"{tag_pat}{boundary}", rest)
                if not match:
                    break
                rest = rest[match.end() :].lstrip(" \t\r\n" if in_flow else " \t")
            else:
                break
        return anchors, rest

    @classmethod
    def _parse_block_scalar_header(cls, rest_of_line: str) -> tuple[bool, int | None]:
        """Parse a YAML ``|``/``>`` block-scalar header, returning ``(is_header, explicit_indent)``."""
        _, stripped = cls._strip_yaml_node_properties(rest_of_line.lstrip(" \t"))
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
        flow_in_expr = False
        flow_expr_quote: str | None = None

        lines = text.splitlines()
        for lineno, line in enumerate(lines, 1):
            stripped_leading = line.lstrip(" ")
            indent = len(line) - len(stripped_leading)

            if quote is None and not flow_in_expr:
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
            just_closed_quote = False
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
                        just_closed_quote = True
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
                        just_closed_quote = True
                        idx += 1
                        continue
                    quote_buf.append(ch)
                    idx += 1
                elif flow_in_expr:
                    out_chars.append(ch)
                    if flow_expr_quote is not None:
                        if (
                            flow_expr_quote == '"'
                            and ch == "\\"
                            and idx + 1 < length
                        ):
                            out_chars.append(line[idx + 1])
                            idx += 2
                            continue
                        if ch == flow_expr_quote:
                            if (
                                flow_expr_quote == "'"
                                and idx + 1 < length
                                and line[idx + 1] == "'"
                            ):
                                out_chars.append("'")
                                idx += 2
                                continue
                            flow_expr_quote = None
                        idx += 1
                    else:
                        if ch in ("'", '"'):
                            flow_expr_quote = ch
                            idx += 1
                        elif line[idx : idx + 2] == "}}":
                            out_chars.append("}")
                            idx += 2
                            flow_in_expr = False
                            at_node_start = False
                            just_closed_quote = False
                        else:
                            idx += 1
                else:
                    if ch in (" ", "\t"):
                        out_chars.append(ch)
                        idx += 1
                        continue
                    if ch == "#" and (idx == 0 or line[idx - 1] in (" ", "\t")):
                        break
                    if line[idx : idx + 3] == "${{":
                        out_chars.append("${{")
                        idx += 3
                        flow_in_expr = True
                        flow_expr_quote = None
                        just_closed_quote = False
                        continue
                    if ch in ("&", "!") and at_node_start:
                        prop_match = (
                            re.match(
                                r"^&[^\s#,\[\]{}]+(?=[ \t,\[\]{}]|$)",
                                line[idx:],
                            )
                            if ch == "&"
                            else re.match(
                                r"^!(?:<[^>]+>|[^\s#,\[\]{}]*)(?=[ \t,\[\]{}]|$)",
                                line[idx:],
                            )
                        )
                        if prop_match:
                            out_chars.append(prop_match.group(0))
                            idx += prop_match.end()
                            just_closed_quote = False
                            continue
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
                        just_closed_quote = False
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
                        just_closed_quote = False
                    elif ch in ("]", "}"):
                        if flow_depth > 0:
                            flow_depth -= 1
                        at_node_start = False
                        just_closed_quote = False
                    elif ch == ",":
                        at_node_start = flow_depth > 0
                        just_closed_quote = False
                    elif (
                        (
                            ch == ":"
                            and (
                                next_is_ws_or_eol
                                or flow_depth > 0
                                or just_closed_quote
                            )
                        )
                        or (ch in ("-", "?") and at_node_start and next_is_ws_or_eol)
                    ):
                        if next_is_ws_or_eol:
                            is_block, explicit_indent = cls._parse_block_scalar_header(
                                line[idx + 1 :]
                            )
                            if is_block:
                                prop_anchors, _ = cls._strip_yaml_node_properties(
                                    line[idx + 1 :]
                                )
                                if prop_anchors:
                                    out_chars.append(
                                        " "
                                        + " ".join(
                                            f"&{name}" for name in prop_anchors
                                        )
                                    )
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
                        just_closed_quote = False
                    else:
                        at_node_start = False
                        just_closed_quote = False
                    idx += 1

            if flow_depth == 0:
                flow_in_expr = False
                flow_expr_quote = None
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
    def _decode_yaml_scalar_token(cls, raw: str) -> str:
        """Decode a single YAML scalar token (double-quoted, single-quoted, or plain)."""
        text = raw.strip()
        if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
            return cls._decode_yaml_double_quoted_escapes(text[1:-1])
        if len(text) >= 2 and text[0] == "'" and text[-1] == "'":
            return cls._decode_yaml_single_quoted(text[1:-1])
        return text

    @classmethod
    def _split_first_yaml_mapping_kv(cls, stripped: str) -> tuple[str, str] | None:
        """Split a block-level ``key: tail`` line outside quotes/flow collections."""
        if (
            not stripped
            or stripped[0] in ("[", "{")
            or stripped == "-"
            or stripped.startswith("- ")
            or stripped == "?"
            or stripped.startswith("? ")
        ):
            return None
        _, after_props = cls._strip_yaml_node_properties(stripped)
        key_start_idx = len(stripped) - len(after_props)
        quote: str | None = None
        ended_with_quote = False
        idx = key_start_idx
        length = len(stripped)
        while idx < length:
            ch = stripped[idx]
            if quote == '"':
                if ch == "\\" and idx + 1 < length:
                    idx += 2
                    continue
                if ch == '"':
                    quote = None
                    ended_with_quote = True
                idx += 1
            elif quote == "'":
                if ch == "'":
                    if idx + 1 < length and stripped[idx + 1] == "'":
                        idx += 2
                        continue
                    quote = None
                    ended_with_quote = True
                idx += 1
            else:
                if ch in ('"', "'") and idx == key_start_idx:
                    quote = ch
                    ended_with_quote = False
                    idx += 1
                    continue
                if ch == ":" and (
                    ended_with_quote
                    or idx + 1 == length
                    or stripped[idx + 1] in (" ", "\t")
                ):
                    raw_key = stripped[:idx].rstrip(" \t")
                    if not raw_key:
                        return None
                    return raw_key, stripped[idx + 1 :]
                if ch not in (" ", "\t"):
                    ended_with_quote = False
                idx += 1
        return None

    @classmethod
    def _parse_yaml_flow_node(
        cls,
        text: str,
        idx: int,
        lineno: int,
        anchors: dict[str, tuple],
        *,
        stop_on_colon: bool = False,
    ) -> tuple[tuple, int]:
        """Parse one YAML flow value/node from *text* starting at *idx*."""
        length = len(text)
        while idx < length and text[idx] in (" ", "\t", "\r", "\n"):
            idx += 1

        prop_anchors, rem = cls._strip_yaml_node_properties(
            text[idx:], in_flow=True
        )
        if prop_anchors or len(rem) != len(text[idx:]):
            idx = length - len(rem)
            while idx < length and text[idx] in (" ", "\t", "\r", "\n"):
                idx += 1

        if idx >= length or text[idx] in (",", "]", "}"):
            node: tuple = ("scalar", lineno, "")
        elif text[idx] == "[":
            idx += 1
            items: list[tuple] = []
            while idx < length:
                while idx < length and text[idx] in (" ", "\t", "\r", "\n"):
                    idx += 1
                if idx >= length:
                    break
                if text[idx] == "]":
                    idx += 1
                    break
                if text[idx] == ",":
                    idx += 1
                    continue
                loop_start = idx
                item_node, idx = cls._parse_yaml_flow_node(
                    text, idx, lineno, anchors
                )
                items.append(item_node)
                if idx <= loop_start:
                    idx = loop_start + 1
                while idx < length and text[idx] in (" ", "\t", "\r", "\n"):
                    idx += 1
                if idx < length and text[idx] == ",":
                    idx += 1
            node = ("seq", lineno, items)
        elif text[idx] == "{":
            idx += 1
            pairs: list[tuple[str, int, tuple]] = []
            while idx < length:
                while idx < length and text[idx] in (" ", "\t", "\r", "\n"):
                    idx += 1
                if idx >= length:
                    break
                if text[idx] == "}":
                    idx += 1
                    break
                if text[idx] == ",":
                    idx += 1
                    continue
                loop_start = idx
                key_node, idx = cls._parse_yaml_flow_node(
                    text, idx, lineno, anchors, stop_on_colon=True
                )
                while idx < length and text[idx] in (" ", "\t", "\r", "\n"):
                    idx += 1
                if idx < length and text[idx] == ":":
                    idx += 1
                    val_node, idx = cls._parse_yaml_flow_node(
                        text, idx, lineno, anchors
                    )
                else:
                    val_node = ("scalar", lineno, "")
                if idx <= loop_start:
                    idx = loop_start + 1
                key_text = (
                    key_node[2]
                    if key_node[0] == "scalar"
                    else str(key_node[2])
                )
                pairs.append((key_text.lower(), lineno, val_node))
                while idx < length and text[idx] in (" ", "\t", "\r", "\n"):
                    idx += 1
                if idx < length and text[idx] == ",":
                    idx += 1
            node = ("map", lineno, pairs)
        elif text[idx] == '"':
            start = idx + 1
            idx += 1
            while idx < length:
                ch = text[idx]
                if ch == "\\" and idx + 1 < length:
                    idx += 2
                    continue
                if ch == '"':
                    decoded = cls._decode_yaml_double_quoted_escapes(
                        text[start:idx]
                    )
                    idx += 1
                    break
                idx += 1
            else:
                decoded = cls._decode_yaml_double_quoted_escapes(text[start:idx])
            node = ("scalar", lineno, decoded, "quoted")
        elif text[idx] == "'":
            start = idx + 1
            idx += 1
            while idx < length:
                ch = text[idx]
                if ch == "'":
                    if idx + 1 < length and text[idx + 1] == "'":
                        idx += 2
                        continue
                    decoded = cls._decode_yaml_single_quoted(text[start:idx])
                    idx += 1
                    break
                idx += 1
            else:
                decoded = cls._decode_yaml_single_quoted(text[start:idx])
            node = ("scalar", lineno, decoded, "quoted")
        else:
            start = idx
            while idx < length:
                if text[idx : idx + 3] == "${{":
                    idx += 3
                    expr_quote: str | None = None
                    while idx < length:
                        ech = text[idx]
                        if expr_quote is not None:
                            if (
                                expr_quote == '"'
                                and ech == "\\"
                                and idx + 1 < length
                            ):
                                idx += 2
                                continue
                            if ech == expr_quote:
                                if (
                                    expr_quote == "'"
                                    and idx + 1 < length
                                    and text[idx + 1] == "'"
                                ):
                                    idx += 2
                                    continue
                                expr_quote = None
                            idx += 1
                        else:
                            if ech == "'":
                                expr_quote = "'"
                            elif ech == '"':
                                expr_quote = '"'
                            elif text[idx : idx + 2] == "}}":
                                idx += 2
                                break
                            idx += 1
                    continue
                ch = text[idx]
                if ch in (",", "]", "}"):
                    break
                if (
                    stop_on_colon
                    and ch == ":"
                    and (
                        idx + 1 == length
                        or text[idx + 1] in (" ", "\t", "\r", "\n", ",", "]", "}")
                    )
                ):
                    break
                idx += 1
            plain = " ".join(text[start:idx].split())
            alias_match = re.fullmatch(r"\*([^\s#,\[\]{}]+)", plain)
            if alias_match and not stop_on_colon:
                node = ("alias", lineno, alias_match.group(1))
            else:
                node = ("scalar", lineno, plain, "plain")

        for anchor_name in prop_anchors:
            anchors[anchor_name] = node
        return node, idx

    @classmethod
    def _consume_yaml_block_scalar(
        cls,
        scanned: list[tuple[int, str, bool]],
        pos: int,
        fallback_lineno: int,
    ) -> tuple[tuple, int]:
        """Consume contiguous ``in_block=True`` lines into one scalar node."""
        block_lines: list[tuple[int, str]] = []
        while pos < len(scanned) and scanned[pos][2]:
            block_lines.append((scanned[pos][0], scanned[pos][1]))
            pos += 1
        non_empty_indents = [
            len(line) - len(line.lstrip(" "))
            for _ln, line in block_lines
            if line.strip()
        ]
        strip_indent = min(non_empty_indents) if non_empty_indents else 0
        first_ln = next(
            (ln for ln, line in block_lines if line.strip()),
            fallback_lineno,
        )
        content = "\n".join(
            line[strip_indent:] if len(line) >= strip_indent else line.lstrip(" ")
            for _ln, line in block_lines
        )
        return ("scalar", first_ln, content, "quoted"), pos

    @classmethod
    def _skip_yaml_blanks(
        cls, scanned: list[tuple[int, str, bool]], pos: int
    ) -> int:
        """Advance *pos* past non-block empty lines."""
        while pos < len(scanned):
            _ln, cp, ib = scanned[pos]
            if ib or cp.strip():
                break
            pos += 1
        return pos

    @classmethod
    def _parse_yaml_scalar_or_flow_tail(
        cls,
        rem: str,
        raw_tail: str,
        lineno: int,
        scanned: list[tuple[int, str, bool]],
        pos: int,
        anchors: dict[str, tuple],
        *,
        parent_indent: int | None = None,
    ) -> tuple[tuple, int]:
        """Parse a non-empty inline tail (block scalar, multiline flow, alias, or scalar)."""
        if cls._parse_block_scalar_header(raw_tail)[0]:
            return cls._consume_yaml_block_scalar(scanned, pos + 1, lineno)
        if rem.startswith("[") or rem.startswith("{"):
            flow_parts = [rem]
            depth, in_expr, expr_quote = cls._step_yaml_flow_delta(rem)
            depth = max(0, depth)
            cur = pos + 1
            while (depth > 0 or in_expr) and cur < len(scanned):
                _ln2, cp2, ib2 = scanned[cur]
                cur += 1
                if ib2 or not cp2.strip():
                    continue
                flow_parts.append(cp2.strip())
                depth, in_expr, expr_quote = cls._step_yaml_flow_delta(
                    cp2,
                    initial_depth=depth,
                    in_expr=in_expr,
                    expr_quote=expr_quote,
                )
                depth = max(0, depth)
            node, _ = cls._parse_yaml_flow_node(
                " ".join(flow_parts), 0, lineno, anchors
            )
            return node, cur
        alias_match = re.fullmatch(r"\*([^\s#,\[\]{}]+)", rem)
        if alias_match:
            return ("alias", lineno, alias_match.group(1)), pos + 1
        rem_stripped = rem.strip()
        is_quoted = (
            len(rem_stripped) >= 2
            and (
                (rem_stripped[0] == '"' and rem_stripped[-1] == '"')
                or (rem_stripped[0] == "'" and rem_stripped[-1] == "'")
            )
        )
        if is_quoted or parent_indent is None:
            return (
                "scalar",
                lineno,
                cls._decode_yaml_scalar_token(rem_stripped),
                "quoted" if is_quoted else "plain",
            ), pos + 1

        plain_parts = [rem]
        cur = pos + 1
        while cur < len(scanned):
            next_cur = cls._skip_yaml_blanks(scanned, cur)
            if next_cur >= len(scanned):
                break
            _ln2, cp2, ib2 = scanned[next_cur]
            if ib2:
                break
            s2 = cp2.lstrip(" ")
            ind2 = len(cp2) - len(s2)
            if ind2 > parent_indent:
                plain_parts.append(s2)
                cur = next_cur + 1
                continue
            folded_so_far = " ".join(plain_parts)
            has_open_expr = folded_so_far.count("${{") > folded_so_far.count("}}")
            if (
                ind2 == parent_indent
                and has_open_expr
                and not (s2 == "-" or s2.startswith("- "))
                and cls._split_first_yaml_mapping_kv(s2) is None
            ):
                plain_parts.append(s2)
                cur = next_cur + 1
                updated = " ".join(plain_parts)
                if updated.count("${{") <= updated.count("}}"):
                    break
                continue
            break
        return ("scalar", lineno, " ".join(plain_parts), "plain"), cur

    @classmethod
    def _parse_yaml_block_seq(
        cls,
        scanned: list[tuple[int, str, bool]],
        pos: int,
        seq_indent: int,
        anchors: dict[str, tuple],
    ) -> tuple[tuple, int]:
        """Parse a YAML block sequence starting at *pos* with indent *seq_indent*."""
        items: list[tuple] = []
        seq_lineno = scanned[pos][0]
        while True:
            pos = cls._skip_yaml_blanks(scanned, pos)
            if pos >= len(scanned):
                break
            lineno, code_part, in_block = scanned[pos]
            if in_block:
                break
            stripped = code_part.lstrip(" ")
            indent = len(code_part) - len(stripped)
            if indent != seq_indent or not (
                stripped == "-" or stripped.startswith("- ")
            ):
                break
            after_dash = stripped[1:]
            after_stripped = after_dash.lstrip(" \t")
            item_col = seq_indent + 1 + (len(after_dash) - len(after_stripped))
            if not after_stripped:
                pos += 1
                if pos < len(scanned) and scanned[pos][2]:
                    item_node, pos = cls._consume_yaml_block_scalar(
                        scanned, pos, lineno
                    )
                else:
                    next_pos = cls._skip_yaml_blanks(scanned, pos)
                    if next_pos < len(scanned) and not scanned[next_pos][2]:
                        next_cp = scanned[next_pos][1]
                        next_indent = len(next_cp) - len(next_cp.lstrip(" "))
                        if next_indent > seq_indent:
                            children, pos = cls._parse_yaml_block_children(
                                scanned, next_pos, seq_indent + 1, anchors
                            )
                            item_node = (
                                children[0]
                                if len(children) == 1
                                else ("group", lineno, children)
                            )
                        else:
                            item_node = ("scalar", lineno, "")
                    else:
                        item_node = ("scalar", lineno, "")
                items.append(item_node)
                continue

            prop_anchors, rem = cls._strip_yaml_node_properties(after_stripped)
            if not rem and not cls._parse_block_scalar_header(after_stripped)[0]:
                pos += 1
                if pos < len(scanned) and scanned[pos][2]:
                    item_node, pos = cls._consume_yaml_block_scalar(
                        scanned, pos, lineno
                    )
                else:
                    next_pos = cls._skip_yaml_blanks(scanned, pos)
                    if next_pos < len(scanned) and not scanned[next_pos][2]:
                        next_cp = scanned[next_pos][1]
                        next_indent = len(next_cp) - len(next_cp.lstrip(" "))
                        if next_indent > seq_indent:
                            children, pos = cls._parse_yaml_block_children(
                                scanned, next_pos, seq_indent + 1, anchors
                            )
                            item_node = (
                                children[0]
                                if len(children) == 1
                                else ("group", lineno, children)
                            )
                        else:
                            item_node = ("scalar", lineno, "")
                    else:
                        item_node = ("scalar", lineno, "")
            elif cls._split_first_yaml_mapping_kv(rem) is not None:
                before_map_pos = pos
                item_node, pos = cls._parse_yaml_block_map(
                    scanned,
                    pos,
                    item_col,
                    anchors,
                    first_line_override=(lineno, " " * item_col + rem, False),
                )
                if pos <= before_map_pos:
                    pos = before_map_pos + 1
            else:
                item_node, pos = cls._parse_yaml_scalar_or_flow_tail(
                    rem,
                    after_stripped,
                    lineno,
                    scanned,
                    pos,
                    anchors,
                    parent_indent=seq_indent,
                )
            for anchor_name in prop_anchors:
                anchors[anchor_name] = item_node
            items.append(item_node)
        return ("seq", seq_lineno, items), pos

    @classmethod
    def _parse_yaml_block_map(
        cls,
        scanned: list[tuple[int, str, bool]],
        pos: int,
        map_indent: int,
        anchors: dict[str, tuple],
        *,
        first_line_override: tuple[int, str, bool] | None = None,
    ) -> tuple[tuple, int]:
        """Parse a YAML block mapping at *map_indent* starting from *pos*."""
        pairs: list[tuple[str, int, tuple]] = []
        map_lineno = (
            first_line_override[0] if first_line_override else scanned[pos][0]
        )
        first_iter = True
        while True:
            if first_iter and first_line_override is not None:
                lineno, code_part, in_block = first_line_override
                first_iter = False
            else:
                pos = cls._skip_yaml_blanks(scanned, pos)
                if pos >= len(scanned):
                    break
                lineno, code_part, in_block = scanned[pos]
                first_iter = False
            if in_block:
                break
            stripped = code_part.lstrip(" ")
            indent = len(code_part) - len(stripped)
            if indent != map_indent:
                break
            kv = cls._split_first_yaml_mapping_kv(stripped)
            if kv is None:
                break
            raw_key, raw_tail = kv
            _, clean_raw_key = cls._strip_yaml_node_properties(raw_key)
            key_text = cls._decode_yaml_scalar_token(clean_raw_key).lower()
            tail = raw_tail.strip()
            prop_anchors, rem = cls._strip_yaml_node_properties(tail)
            if cls._parse_block_scalar_header(tail)[0]:
                val_node, pos = cls._consume_yaml_block_scalar(
                    scanned, pos + 1, lineno
                )
            elif not rem:
                pos += 1
                if pos < len(scanned) and scanned[pos][2]:
                    val_node, pos = cls._consume_yaml_block_scalar(
                        scanned, pos, lineno
                    )
                else:
                    next_pos = cls._skip_yaml_blanks(scanned, pos)
                    if next_pos < len(scanned) and not scanned[next_pos][2]:
                        next_cp = scanned[next_pos][1]
                        next_stripped = next_cp.lstrip(" ")
                        next_indent = len(next_cp) - len(next_stripped)
                        is_same_seq = next_indent == map_indent and (
                            next_stripped == "-" or next_stripped.startswith("- ")
                        )
                        if is_same_seq:
                            val_node, pos = cls._parse_yaml_block_seq(
                                scanned, next_pos, map_indent, anchors
                            )
                        elif next_indent > map_indent:
                            children, pos = cls._parse_yaml_block_children(
                                scanned, next_pos, map_indent + 1, anchors
                            )
                            val_node = (
                                children[0]
                                if len(children) == 1
                                else ("group", lineno, children)
                            )
                        else:
                            val_node = ("scalar", lineno, "")
                    else:
                        val_node = ("scalar", lineno, "")
            else:
                val_node, pos = cls._parse_yaml_scalar_or_flow_tail(
                    rem,
                    tail,
                    lineno,
                    scanned,
                    pos,
                    anchors,
                    parent_indent=map_indent,
                )
            for anchor_name in prop_anchors:
                anchors[anchor_name] = val_node
            pairs.append((key_text, lineno, val_node))
        return ("map", map_lineno, pairs), pos

    @classmethod
    def _parse_yaml_block_children(
        cls,
        scanned: list[tuple[int, str, bool]],
        pos: int,
        min_indent: int,
        anchors: dict[str, tuple],
    ) -> tuple[list[tuple], int]:
        """Parse contiguous YAML block/flow nodes with indent >= *min_indent*."""
        nodes: list[tuple] = []
        while True:
            pos = cls._skip_yaml_blanks(scanned, pos)
            if pos >= len(scanned):
                break
            lineno, code_part, in_block = scanned[pos]
            if in_block:
                pos += 1
                continue
            stripped = code_part.lstrip(" ")
            indent = len(code_part) - len(stripped)
            if indent < min_indent:
                break
            if stripped == "-" or stripped.startswith("- "):
                seq_node, pos = cls._parse_yaml_block_seq(
                    scanned, pos, indent, anchors
                )
                nodes.append(seq_node)
            elif cls._split_first_yaml_mapping_kv(stripped) is not None:
                map_node, pos = cls._parse_yaml_block_map(
                    scanned, pos, indent, anchors
                )
                nodes.append(map_node)
            else:
                prop_anchors, rem = cls._strip_yaml_node_properties(stripped)
                if not rem and not cls._parse_block_scalar_header(stripped)[0]:
                    val_node: tuple = ("scalar", lineno, "")
                    pos += 1
                else:
                    val_node, pos = cls._parse_yaml_scalar_or_flow_tail(
                        rem,
                        stripped,
                        lineno,
                        scanned,
                        pos,
                        anchors,
                        parent_indent=indent,
                    )
                for anchor_name in prop_anchors:
                    anchors[anchor_name] = val_node
                nodes.append(val_node)
        return nodes, pos

    @classmethod
    def _parse_yaml_document(
        cls, text: str
    ) -> tuple[tuple, dict[str, tuple]]:
        """Parse *text* into a lightweight YAML AST + anchor registry."""
        scanned = cls._scan_yaml_lines(text)
        anchors: dict[str, tuple] = {}
        nodes, _ = cls._parse_yaml_block_children(scanned, 0, 0, anchors)
        root: tuple = nodes[0] if len(nodes) == 1 else ("group", 1, nodes)
        return root, anchors

    @classmethod
    def _resolve_yaml_alias_with_seen(
        cls,
        node: tuple,
        anchors: dict[str, tuple],
        seen: frozenset[str] = frozenset(),
    ) -> tuple[tuple | None, frozenset[str]]:
        """Resolve a YAML ``*alias`` chain and return ``(resolved_node, visited_anchors)``."""
        cur: tuple | None = node
        visited = set(seen)
        while cur is not None and cur[0] == "alias":
            name = cur[2]
            if name in visited or name not in anchors:
                return None, frozenset(visited)
            visited.add(name)
            cur = anchors[name]
        return cur, frozenset(visited)

    @classmethod
    def _resolve_yaml_alias(
        cls,
        node: tuple,
        anchors: dict[str, tuple],
        seen: frozenset[str] = frozenset(),
    ) -> tuple | None:
        """Resolve a YAML ``*alias`` chain safely without infinite loops."""
        resolved, _ = cls._resolve_yaml_alias_with_seen(node, anchors, seen)
        return resolved

    @classmethod
    def _iter_yaml_map_entries(
        cls,
        map_node: tuple,
        anchors: dict[str, tuple],
        seen: frozenset[str] = frozenset(),
        active_maps: frozenset[int] = frozenset(),
    ) -> list[tuple[str, int, tuple]]:
        """Yield ``(key_lower, lineno, val_node)`` entries respecting ``<<`` merge precedence."""
        node_id = id(map_node)
        if node_id in active_maps:
            return []
        next_maps = active_maps | {node_id}
        explicit_entries: list[tuple[str, int, tuple]] = []
        explicit_keys: set[str] = set()
        merge_nodes: list[tuple] = []
        for k, ln, v in map_node[2]:
            if k == "<<":
                merge_nodes.append(v)
            else:
                explicit_entries.append((k, ln, v))
                explicit_keys.add(k)

        merged_entries: list[tuple[str, int, tuple]] = []
        seen_keys = set(explicit_keys)
        for v in merge_nodes:
            target, seen_after = cls._resolve_yaml_alias_with_seen(
                v, anchors, seen
            )
            if (
                target is not None
                and target[0] == "map"
                and id(target) not in next_maps
            ):
                for mk, mln, mv in cls._iter_yaml_map_entries(
                    target, anchors, seen_after, next_maps
                ):
                    if mk not in seen_keys:
                        seen_keys.add(mk)
                        merged_entries.append((mk, mln, mv))
            elif target is not None and target[0] == "seq":
                for item in target[2]:
                    sub, sub_seen = cls._resolve_yaml_alias_with_seen(
                        item, anchors, seen_after
                    )
                    if (
                        sub is not None
                        and sub[0] == "map"
                        and id(sub) not in next_maps
                    ):
                        for mk, mln, mv in cls._iter_yaml_map_entries(
                            sub, anchors, sub_seen, next_maps
                        ):
                            if mk not in seen_keys:
                                seen_keys.add(mk)
                                merged_entries.append((mk, mln, mv))
        return explicit_entries + merged_entries

    _STRIPPED_CANDIDATE_CAP_LEAF = object()

    @classmethod
    def _json_value_to_yaml_ast(cls, val: object, lineno: int) -> tuple:
        """Convert a parsed JSON value into our lightweight YAML AST."""
        if val is cls._STRIPPED_CANDIDATE_CAP_LEAF:
            return ("group", lineno, [])
        if isinstance(val, dict):
            return (
                "map",
                lineno,
                [
                    (
                        str(k).lower(),
                        lineno,
                        cls._json_value_to_yaml_ast(v, lineno),
                    )
                    for k, v in val.items()
                ],
            )
        if isinstance(val, list):
            return (
                "seq",
                lineno,
                [cls._json_value_to_yaml_ast(item, lineno) for item in val],
            )
        if isinstance(val, bool):
            return ("scalar", lineno, "true" if val else "false", "bool")
        if val is None:
            return ("scalar", lineno, "", "null")
        if isinstance(val, (int, float)):
            return ("scalar", lineno, str(val), "num")
        return ("scalar", lineno, str(val), "quoted")

    @staticmethod
    def _scan_gh_expr_fromjson_calls(
        expr_text: str,
    ) -> list[tuple[int, int, str, list[tuple[int, int, str]], str]]:
        """Return ``(call_start, call_end, arg_text, lit_spans, outside_strings_text)`` per ``fromJSON(...)`` call."""
        calls: list[tuple[int, int, str, list[tuple[int, int, str]], str]] = []
        lower = expr_text.lower()
        search_pos = 0
        length = len(expr_text)
        outer_quote: str | None = None
        while search_pos < length:
            qch = expr_text[search_pos]
            if outer_quote is not None:
                if outer_quote == '"' and qch == "\\" and search_pos + 1 < length:
                    search_pos += 2
                    continue
                if qch == outer_quote:
                    if (
                        outer_quote == "'"
                        and search_pos + 1 < length
                        and expr_text[search_pos + 1] == "'"
                    ):
                        search_pos += 2
                        continue
                    outer_quote = None
                search_pos += 1
                continue
            if qch in ("'", '"'):
                outer_quote = qch
                search_pos += 1
                continue
            if not (
                lower.startswith("fromjson", search_pos)
                and (
                    search_pos == 0
                    or not (
                        expr_text[search_pos - 1].isalnum()
                        or expr_text[search_pos - 1] == "_"
                    )
                )
            ):
                search_pos += 1
                continue
            hit = search_pos
            scan = hit + 8
            while scan < length and expr_text[scan] in (" ", "\t", "\r", "\n"):
                scan += 1
            if scan >= length or expr_text[scan] != "(":
                search_pos = hit + 8
                continue
            arg_start = scan + 1
            depth = 1
            pos = arg_start
            quote: str | None = None
            str_start = 0
            lits: list[tuple[int, int, str]] = []
            outside_parts: list[str] = []
            outside_seg_start = arg_start
            while pos < length and depth > 0:
                ch = expr_text[pos]
                if quote is not None:
                    if quote == '"' and ch == "\\" and pos + 1 < length:
                        pos += 2
                        continue
                    if ch == quote:
                        if (
                            quote == "'"
                            and pos + 1 < length
                            and expr_text[pos + 1] == "'"
                        ):
                            pos += 2
                            continue
                        raw_lit = expr_text[str_start:pos]
                        decoded_lit = (
                            raw_lit.replace("''", "'")
                            if quote == "'"
                            else raw_lit.replace('\\"', '"').replace("\\\\", "\\")
                        )
                        lits.append(
                            (
                                str_start - 1 - arg_start,
                                pos + 1 - arg_start,
                                decoded_lit,
                            )
                        )
                        quote = None
                        outside_seg_start = pos + 1
                    pos += 1
                else:
                    if ch in ("'", '"'):
                        prev_scan = pos - 1
                        while prev_scan >= arg_start and expr_text[prev_scan] in (
                            " ",
                            "\t",
                            "\r",
                            "\n",
                        ):
                            prev_scan -= 1
                        if prev_scan >= arg_start and expr_text[prev_scan] == "[":
                            q_end = pos + 1
                            while q_end < length:
                                qch = expr_text[q_end]
                                if ch == '"' and qch == "\\" and q_end + 1 < length:
                                    q_end += 2
                                    continue
                                if qch == ch:
                                    if (
                                        ch == "'"
                                        and q_end + 1 < length
                                        and expr_text[q_end + 1] == "'"
                                    ):
                                        q_end += 2
                                        continue
                                    break
                                q_end += 1
                            after_q = q_end + 1
                            while after_q < length and expr_text[after_q] in (
                                " ",
                                "\t",
                                "\r",
                                "\n",
                            ):
                                after_q += 1
                            if (
                                q_end < length
                                and after_q < length
                                and expr_text[after_q] == "]"
                            ):
                                pos = after_q + 1
                                continue
                        outside_parts.append(expr_text[outside_seg_start:pos])
                        quote = ch
                        str_start = pos + 1
                        pos += 1
                    elif ch == "(":
                        depth += 1
                        pos += 1
                    elif ch == ")":
                        depth -= 1
                        if depth == 0:
                            outside_parts.append(expr_text[outside_seg_start:pos])
                            calls.append(
                                (
                                    hit,
                                    pos + 1,
                                    expr_text[arg_start:pos],
                                    lits,
                                    "".join(outside_parts),
                                )
                            )
                            pos += 1
                            break
                        pos += 1
                    else:
                        pos += 1
            search_pos = pos
        return calls

    @classmethod
    def _split_gh_expr_segments(
        cls, val_text: str
    ) -> list[tuple[bool, str]]:
        """Split *val_text* into ``(is_expr, segment_text)`` parts respecting quotes inside ``${{ ... }}``."""
        segments: list[tuple[bool, str]] = []
        idx = 0
        length = len(val_text)
        while idx < length:
            expr_start = val_text.find("${{", idx)
            if expr_start == -1:
                if idx < length:
                    segments.append((False, val_text[idx:]))
                break
            if expr_start > idx:
                segments.append((False, val_text[idx:expr_start]))
            pos = expr_start + 3
            quote: str | None = None
            while pos < length:
                ch = val_text[pos]
                if quote is not None:
                    if quote == '"' and ch == "\\" and pos + 1 < length:
                        pos += 2
                        continue
                    if ch == quote:
                        if (
                            quote == "'"
                            and pos + 1 < length
                            and val_text[pos + 1] == "'"
                        ):
                            pos += 2
                            continue
                        quote = None
                    pos += 1
                else:
                    if ch in ("'", '"'):
                        quote = ch
                        pos += 1
                    elif val_text[pos : pos + 2] == "}}":
                        break
                    else:
                        pos += 1
            if pos >= length:
                segments.append((False, val_text[expr_start:]))
                break
            segments.append((True, val_text[expr_start + 3 : pos]))
            idx = pos + 2
        return segments

    _FORMAT_MAX_DEPTH = 16
    _FORMAT_MAX_RESULT_LEN = 16384
    _WORK_STATS: contextvars.ContextVar[Optional[dict[str, int]]] = (
        contextvars.ContextVar("wf_work_stats", default=None)
    )
    _MATRIX_REF_RE = re.compile(
        r"\bmatrix((?:\.[A-Za-z0-9_-]+|\[\s*(?:'(?:[^']|'')*'|\"(?:\\.|[^\"\\])*\")\s*\])+)",
        re.IGNORECASE,
    )
    _MATRIX_SEG_RE = re.compile(
        r"\.([A-Za-z0-9_-]+)|\[\s*('(?:[^']|'')*'|\"(?:\\.|[^\"\\])*\")\s*\]"
    )

    @classmethod
    def _parse_gh_expr_matrix_path(cls, suffix: str) -> tuple[str, ...]:
        """Parse a ``matrix`` property/bracket suffix into lowercase path segments."""
        segs: list[str] = []
        for dot_s, br_raw in cls._MATRIX_SEG_RE.findall(suffix):
            if dot_s:
                segs.append(dot_s.lower())
            elif br_raw:
                dec = cls._decode_gh_expr_str_lit(br_raw)
                if dec is not None:
                    segs.append(dec.lower())
        return tuple(segs)

    @staticmethod
    def _decode_gh_expr_str_lit(raw_token: str) -> str | None:
        """Decode one GitHub Actions string literal, or None if compound/invalid."""
        s = raw_token.strip()
        if len(s) < 2 or s[0] not in ("'", '"'):
            return None
        q = s[0]
        pos = 1
        slen = len(s)
        chars: list[str] = []
        while pos < slen:
            c = s[pos]
            if q == '"' and c == "\\" and pos + 1 < slen:
                nxt = s[pos + 1]
                if nxt in ('"', "\\"):
                    chars.append(nxt)
                else:
                    chars.append(c)
                    chars.append(nxt)
                pos += 2
                continue
            if c == q:
                if q == "'" and pos + 1 < slen and s[pos + 1] == "'":
                    chars.append("'")
                    pos += 2
                    continue
                if pos == slen - 1:
                    return "".join(chars)
                return None
            chars.append(c)
            pos += 1
        return None

    @classmethod
    def _expand_gh_expr_format_calls(
        cls,
        arg_text: str,
        workflow_inputs: dict[str, list[tuple[str, tuple]]] | None = None,
        anchors: dict[str, tuple] | None = None,
        *,
        matrix_resolver: Callable[[tuple[str, ...]], list[str]] | None = None,
        _depth: int = 0,
        _depth_truncated: list[bool] | None = None,
        _in_template: bool = False,
    ) -> tuple[list[str], list[tuple[int, int]]]:
        """Expand ``format('...', arg0, ...)`` calls using literals, inputs, or matrix values."""
        work_stats = cls._WORK_STATS.get()
        if _depth >= cls._FORMAT_MAX_DEPTH:
            if _depth_truncated is not None or work_stats is not None:
                l_txt = arg_text.lower()
                p = 0
                n = len(arg_text)
                q: str | None = None
                while p < n:
                    c = arg_text[p]
                    if q is not None:
                        if q == '"' and c == "\\" and p + 1 < n:
                            p += 2
                            continue
                        if c == q:
                            if q == "'" and p + 1 < n and arg_text[p + 1] == "'":
                                p += 2
                                continue
                            q = None
                        p += 1
                    elif c in ("'", '"'):
                        q = c
                        p += 1
                    elif l_txt.startswith("format", p) and (
                        p == 0
                        or not (arg_text[p - 1].isalnum() or arg_text[p - 1] == "_")
                    ):
                        s = p + 6
                        while s < n and arg_text[s] in (" ", "\t", "\r", "\n"):
                            s += 1
                        if s < n and arg_text[s] == "(":
                            if _depth_truncated is not None:
                                _depth_truncated[0] = True
                            if work_stats is not None:
                                work_stats["format_depth_truncated"] = (
                                    work_stats.get("format_depth_truncated", 0) + 1
                                )
                            break
                        p += 6
                    else:
                        p += 1
            return [], []

        cap_tok = "ubuntu-${{ format_depth_cap }}"
        trunc_tok = "${{ candidate_cap }}"
        fmt_tok_re = re.compile(r"\{\{|\}\}|\{(\d+)\}")

        def _is_risky_runner_cand(val: str) -> bool:
            lv = val.lower()
            return (
                "ubuntu" in lv
                or "22.04" in lv
                or "${{" in lv.replace("${{ candidate_cap }}", "")
            )

        def _is_pure_cand_cap(val: str) -> bool:
            return (
                "${{ candidate_cap }}" in val
                and "${{" not in val.replace("${{ candidate_cap }}", "")
            )

        def _collect_format_witnesses(
            templates: list[str], arg_lists: list[list[str]]
        ) -> list[str]:
            witnesses: list[str] = []
            seen_w: set[str] = set()
            work_budget = [cls._FORMAT_WITNESS_WORK_BUDGET]
            for cand_fmt in templates:
                seg_specs: list[tuple[int | None, list[str]]] = []
                last = 0
                for m in fmt_tok_re.finditer(cand_fmt):
                    if m.start() > last:
                        seg_specs.append((None, [cand_fmt[last : m.start()]]))
                    tok = m.group(0)
                    if tok == "{{":
                        seg_specs.append((None, ["{"]))
                    elif tok == "}}":
                        seg_specs.append((None, ["}"]))
                    else:
                        idx = int(m.group(1))
                        if 0 <= idx < len(arg_lists) and arg_lists[idx]:
                            seg_specs.append((idx, arg_lists[idx]))
                        else:
                            seg_specs.append((None, [tok]))
                    last = m.end()
                if last < len(cand_fmt):
                    seg_specs.append((None, [cand_fmt[last:]]))
                has_quote = any(
                    '"' in v for _k, opts in seg_specs for v in opts
                )
                has_json_delim = has_quote or any(
                    ("[" in v or "{" in v)
                    for _k, opts in seg_specs
                    for v in opts
                )
                has_gh_expr = any(
                    "${{" in v.replace("${{ candidate_cap }}", "")
                    for _k, opts in seg_specs
                    for v in opts
                )
                checks = cls._UBUNTU_22_04_BOUNDARY_CHECKS
                if has_quote:
                    checks = checks + cls._UBUNTU_22_04_JSON_QUOTED_CHECKS
                if has_json_delim:
                    checks = checks + cls._UBUNTU_22_04_JSON_NUMERIC_CHECKS
                if has_gh_expr:
                    checks = checks + cls._UBUNTU_DYNAMIC_EXPR_CHECKS
                for mode, tgt in checks:
                    w = cls._find_correlated_boundary_witness(
                        seg_specs, tgt, mode=mode, work_budget=work_budget
                    )
                    if work_budget[0] < 0:
                        if work_stats is not None:
                            work_stats["witness_budget_exhausted"] = (
                                work_stats.get("witness_budget_exhausted", 0) + 1
                            )
                            work_stats["witness_work_used"] = (
                                work_stats.get("witness_work_used", 0)
                                + (cls._FORMAT_WITNESS_WORK_BUDGET - work_budget[0])
                            )
                        if _in_template:
                            if _depth_truncated is not None:
                                _depth_truncated[0] = True
                        elif cap_tok not in seen_w:
                            witnesses.append(cap_tok)
                            seen_w.add(cap_tok)
                        return witnesses
                    if w is None:
                        continue
                    if len(w) > cls._FORMAT_MAX_RESULT_LEN:
                        if work_stats is not None:
                            work_stats["format_result_len_capped"] = (
                                work_stats.get("format_result_len_capped", 0) + 1
                            )
                        if _in_template:
                            if _depth_truncated is not None:
                                _depth_truncated[0] = True
                        elif cap_tok not in seen_w:
                            witnesses.append(cap_tok)
                            seen_w.add(cap_tok)
                    elif w not in seen_w:
                        witnesses.append(w)
                        seen_w.add(w)
            if work_stats is not None:
                work_stats["witness_work_used"] = (
                    work_stats.get("witness_work_used", 0)
                    + (cls._FORMAT_WITNESS_WORK_BUDGET - work_budget[0])
                )
            return witnesses

        def _cap_arg_candidates(
            cands: list[str], limit: int = 16, *, is_template: bool = False
        ) -> list[str]:
            uniq = list(dict.fromkeys(cands))
            if len(uniq) <= limit:
                return uniq
            risky = [v for v in uniq if _is_risky_runner_cand(v)]
            safe = [v for v in uniq if not _is_risky_runner_cand(v)]
            if is_template or _in_template:
                if _depth_truncated is not None:
                    _depth_truncated[0] = True
                if len(risky) >= limit:
                    kept = risky[: limit - 1]
                    if cap_tok not in kept:
                        kept.append(cap_tok)
                    else:
                        kept = risky[:limit]
                    return kept
                kept = (risky + safe)[: limit - 1]
                if cap_tok not in kept:
                    kept.append(cap_tok)
                return kept
            if len(risky) >= limit or len(uniq) > 4096:
                kept = risky[: limit - 1]
                if cap_tok not in kept:
                    kept.append(cap_tok)
                else:
                    kept = risky[:limit]
                return kept
            kept = (risky + safe)[: limit - 1]
            if trunc_tok not in kept:
                kept.append(trunc_tok)
            return kept

        input_ref_re = re.compile(
            r"\b(?:github\.event\.)?inputs(?:\.([A-Za-z0-9_-]+)|\[\s*(['\"])([A-Za-z0-9_-]+)\2\s*\])",
            re.IGNORECASE,
        )
        def _resolve_format_arg_candidates(
            raw_arg: str, *, is_template: bool
        ) -> tuple[list[str], list[str], bool]:
            stripped = raw_arg.strip()
            lit_val = cls._decode_gh_expr_str_lit(stripped)
            if lit_val is not None:
                return [lit_val], [lit_val], False
            m_inp = input_ref_re.fullmatch(stripped)
            if m_inp and workflow_inputs is not None:
                inp_name = (m_inp.group(1) or m_inp.group(3) or "").lower()
                vals = [
                    s_txt
                    for _sk, inp_node in workflow_inputs.get(inp_name, ())
                    for _ln, s_txt in cls._iter_resolved_yaml_scalars(
                        inp_node, anchors or {}
                    )
                ]
                uniq = list(dict.fromkeys(vals))
                if uniq:
                    real_uniq = [v for v in uniq if not _is_pure_cand_cap(v)] or uniq
                    if not is_template:
                        dyn_fb = "${{ " + stripped + " }}"
                        if dyn_fb not in real_uniq:
                            real_uniq = real_uniq[:4095] + [dyn_fb]
                    return (
                        _cap_arg_candidates(real_uniq, 16, is_template=is_template),
                        real_uniq[:4096],
                        False,
                    )
            m_mat = cls._MATRIX_REF_RE.fullmatch(stripped)
            if m_mat and matrix_resolver is not None:
                m_segs = cls._parse_gh_expr_matrix_path(m_mat.group(1))
                if m_segs:
                    mat_vals = matrix_resolver(m_segs)
                    if mat_vals:
                        uniq_m = list(dict.fromkeys(mat_vals))
                        real_m = [
                            v for v in uniq_m if not _is_pure_cand_cap(v)
                        ] or uniq_m
                        return (
                            _cap_arg_candidates(
                                real_m, 16, is_template=is_template
                            ),
                            real_m[:4096],
                            False,
                        )
            expr_cleaned = cls._strip_expr_comparison_operands(
                "${{ " + stripped + " }}"
            )
            if expr_cleaned.startswith("${{") and expr_cleaned.endswith("}}"):
                stripped = expr_cleaned[3:-2].strip()
            if not stripped:
                return [], [], False
            arg_truncated = [False]
            in_tpl_subtree = _in_template or is_template
            nested_vals, nested_spans = cls._expand_gh_expr_format_calls(
                stripped,
                workflow_inputs,
                anchors,
                matrix_resolver=matrix_resolver,
                _depth=_depth + 1,
                _depth_truncated=arg_truncated,
                _in_template=in_tpl_subtree,
            )

            def _apply_truncation(cands: list[str]) -> list[str]:
                if not arg_truncated[0]:
                    return cands
                if in_tpl_subtree:
                    if _depth_truncated is not None:
                        _depth_truncated[0] = True
                    return cands
                if cap_tok not in cands:
                    return cands + [cap_tok]
                return cands

            if nested_spans == [(0, len(stripped))]:
                candidates = _apply_truncation(list(nested_vals))
                uniq_n = list(dict.fromkeys(candidates))
                real_n = [
                    v for v in uniq_n if not _is_pure_cand_cap(v)
                ] or uniq_n
                return (
                    _cap_arg_candidates(uniq_n, 16, is_template=is_template),
                    real_n[:4096],
                    arg_truncated[0],
                )

            candidates = _cap_arg_candidates(list(nested_vals), 16, is_template=is_template)
            uncapped_candidates: list[str] = []
            uncapped_seen: set[str] = set()
            uncapped_overflow = False

            def _add_uncapped_arg(val: str) -> None:
                nonlocal uncapped_overflow
                if _is_pure_cand_cap(val) or val in uncapped_seen:
                    return
                if len(uncapped_candidates) >= 4096:
                    uncapped_overflow = True
                    return
                uncapped_candidates.append(val)
                uncapped_seen.add(val)

            for nv in nested_vals:
                _add_uncapped_arg(nv)
            outside_rem_parts: list[str] = []
            idx = 0
            slen = len(stripped)
            paren_is_call: list[bool] = []
            call_depth = 0
            while idx < slen:
                in_nested = False
                for ns, ne in nested_spans:
                    if ns <= idx < ne:
                        idx = ne
                        in_nested = True
                        break
                if in_nested:
                    continue
                c = stripped[idx]
                if c == "(":
                    prev_s = idx - 1
                    while prev_s >= 0 and stripped[prev_s] in (" ", "\t", "\r", "\n"):
                        prev_s -= 1
                    is_call = prev_s >= 0 and (
                        stripped[prev_s].isalnum() or stripped[prev_s] in ("_", "]")
                    )
                    paren_is_call.append(is_call)
                    if is_call:
                        call_depth += 1
                    outside_rem_parts.append(c)
                    idx += 1
                    continue
                if c == ")":
                    if paren_is_call:
                        if paren_is_call.pop() and call_depth > 0:
                            call_depth -= 1
                    outside_rem_parts.append(c)
                    idx += 1
                    continue
                if c in ("'", '"'):
                    prev_s = idx - 1
                    while prev_s >= 0 and stripped[prev_s] in (" ", "\t", "\r", "\n"):
                        prev_s -= 1
                    is_br = prev_s >= 0 and stripped[prev_s] == "["
                    q_end = idx + 1
                    while q_end < slen:
                        qc = stripped[q_end]
                        if c == '"' and qc == "\\" and q_end + 1 < slen:
                            q_end += 2
                            continue
                        if qc == c:
                            if c == "'" and q_end + 1 < slen and stripped[q_end + 1] == "'":
                                q_end += 2
                                continue
                            break
                        q_end += 1
                    after_s = q_end + 1
                    while after_s < slen and stripped[after_s] in (" ", "\t", "\r", "\n"):
                        after_s += 1
                    if is_br and q_end < slen and after_s < slen and stripped[after_s] == "]":
                        outside_rem_parts.append(stripped[idx : after_s + 1])
                        idx = after_s + 1
                        continue
                    if q_end < slen:
                        if call_depth == 0:
                            dec = cls._decode_gh_expr_str_lit(
                                stripped[idx : q_end + 1]
                            )
                            if dec is not None and dec not in candidates:
                                candidates.append(dec)
                            if dec is not None:
                                _add_uncapped_arg(dec)
                        idx = q_end + 1
                        continue
                outside_rem_parts.append(c)
                idx += 1

            outside_rem = "".join(outside_rem_parts)
            resolved_inps: set[str] = set()
            if workflow_inputs is not None:
                for dot_in, _q, br_in in input_ref_re.findall(outside_rem):
                    inp_name = (dot_in or br_in).lower()
                    vals = [
                        s_txt
                        for _sk, inp_node in workflow_inputs.get(inp_name, ())
                        for _ln, s_txt in cls._iter_resolved_yaml_scalars(
                            inp_node, anchors or {}
                        )
                    ]
                    if vals:
                        resolved_inps.add(inp_name)
                        for v in vals:
                            _add_uncapped_arg(v)
                        for v in _cap_arg_candidates(vals, 16, is_template=is_template):
                            if v not in candidates:
                                candidates.append(v)

            resolved_mats: set[tuple[str, ...]] = set()
            if matrix_resolver is not None:
                for m_suffix in cls._MATRIX_REF_RE.findall(outside_rem):
                    m_segs = cls._parse_gh_expr_matrix_path(m_suffix)
                    if not m_segs:
                        continue
                    mat_vals = matrix_resolver(m_segs)
                    if mat_vals:
                        resolved_mats.add(m_segs)
                        for v in mat_vals:
                            _add_uncapped_arg(v)
                        for v in _cap_arg_candidates(mat_vals, 16, is_template=is_template):
                            if v not in candidates:
                                candidates.append(v)

            if uncapped_overflow:
                if is_template or _in_template:
                    arg_truncated[0] = True
                    if _depth_truncated is not None:
                        _depth_truncated[0] = True
                if cap_tok not in candidates:
                    candidates.append(cap_tok)
            candidates = _apply_truncation(candidates)
            uncapped_candidates = _apply_truncation(uncapped_candidates)
            uncapped_seen = set(uncapped_candidates)

            def _drop_resolved(m: re.Match[str]) -> str:
                nm = (m.group(1) or m.group(3) or "").lower()
                return "" if nm in resolved_inps else m.group(0)

            def _drop_resolved_mat(m: re.Match[str]) -> str:
                segs = cls._parse_gh_expr_matrix_path(m.group(1))
                return "" if segs in resolved_mats else m.group(0)

            leftover = (
                input_ref_re.sub(_drop_resolved, outside_rem)
                if is_template
                else outside_rem
            )
            leftover = cls._MATRIX_REF_RE.sub(_drop_resolved_mat, leftover)
            if re.search(r"[A-Za-z0-9_]", leftover):
                if is_template:
                    return (
                        _cap_arg_candidates(candidates, 16, is_template=True),
                        uncapped_candidates[:4096],
                        arg_truncated[0],
                    )
                fb = "${{ " + stripped + " }}"
                if fb not in candidates:
                    candidates.append(fb)
                _add_uncapped_arg(fb)
            if uncapped_overflow and cap_tok not in candidates:
                candidates.append(cap_tok)
            return (
                _cap_arg_candidates(candidates, 16, is_template=is_template),
                uncapped_candidates[:4096] or candidates[:4096],
                arg_truncated[0],
            )

        lower = arg_text.lower()
        length = len(arg_text)
        scan_pos = 0
        formatted_out: list[str] = []
        expanded_spans: list[tuple[int, int]] = []
        outer_quote: str | None = None
        while scan_pos < length:
            qch = arg_text[scan_pos]
            if outer_quote is not None:
                if outer_quote == '"' and qch == "\\" and scan_pos + 1 < length:
                    scan_pos += 2
                    continue
                if qch == outer_quote:
                    if (
                        outer_quote == "'"
                        and scan_pos + 1 < length
                        and arg_text[scan_pos + 1] == "'"
                    ):
                        scan_pos += 2
                        continue
                    outer_quote = None
                scan_pos += 1
                continue
            if qch in ("'", '"'):
                outer_quote = qch
                scan_pos += 1
                continue
            if not (
                lower.startswith("format", scan_pos)
                and (
                    scan_pos == 0
                    or not (
                        arg_text[scan_pos - 1].isalnum()
                        or arg_text[scan_pos - 1] == "_"
                    )
                )
            ):
                scan_pos += 1
                continue
            hit = scan_pos
            scan = hit + 6
            while scan < length and arg_text[scan] in (" ", "\t", "\r", "\n"):
                scan += 1
            if scan >= length or arg_text[scan] != "(":
                scan_pos = hit + 6
                continue
            args: list[str] = []
            cur_start = scan + 1
            pos = cur_start
            pdepth = 1
            bdepth = 0
            quote: str | None = None
            while pos < length and pdepth > 0:
                ch = arg_text[pos]
                if quote is not None:
                    if quote == '"' and ch == "\\" and pos + 1 < length:
                        pos += 2
                        continue
                    if ch == quote:
                        if (
                            quote == "'"
                            and pos + 1 < length
                            and arg_text[pos + 1] == "'"
                        ):
                            pos += 2
                            continue
                        quote = None
                    pos += 1
                else:
                    if ch in ("'", '"'):
                        quote = ch
                    elif ch == "(":
                        pdepth += 1
                    elif ch == ")":
                        pdepth -= 1
                        if pdepth == 0:
                            args.append(arg_text[cur_start:pos].strip())
                            pos += 1
                            break
                    elif ch == "[":
                        bdepth += 1
                    elif ch == "]":
                        if bdepth > 0:
                            bdepth -= 1
                    elif ch == "," and pdepth == 1 and bdepth == 0:
                        args.append(arg_text[cur_start:pos].strip())
                        cur_start = pos + 1
                    pos += 1
            if pdepth != 0 or not args:
                scan_pos = hit + 6
                continue
            fmt_candidates, fmt_uncapped, tpl_truncated = (
                _resolve_format_arg_candidates(args[0], is_template=True)
            )
            if not fmt_candidates:
                scan_pos = pos if tpl_truncated else scan + 1
                continue
            scan_pos = pos
            arg_val_lists: list[list[str]] = []
            arg_uncapped_lists: list[list[str]] = []
            for raw_arg in args[1:]:
                arg_cands, arg_uncapped, _ = _resolve_format_arg_candidates(
                    raw_arg, is_template=False
                )
                arg_val_lists.append(arg_cands)
                arg_uncapped_lists.append(arg_uncapped)

            combos: list[tuple[str, ...]] = [()]
            combos_overflow = False
            for vals in arg_val_lists:
                next_combos: list[tuple[str, ...]] = []
                step_overflow = False
                for prefix in combos:
                    for v in vals:
                        if len(next_combos) >= 64:
                            step_overflow = True
                            break
                        next_combos.append(prefix + (v,))
                    if step_overflow:
                        break
                combos = next_combos
                combos_overflow = combos_overflow or step_overflow

            if combos_overflow and _in_template and _depth_truncated is not None:
                _depth_truncated[0] = True

            if combos_overflow and (
                any(_is_risky_runner_cand(t) for t in fmt_candidates)
                or any(
                    any(_is_risky_runner_cand(v) for v in vals)
                    for vals in arg_val_lists
                )
            ):
                prioritized_lists = [
                    [v for v in vals if _is_risky_runner_cand(v)] or vals
                    for vals in arg_val_lists
                ]
                p_combos: list[tuple[str, ...]] = [()]
                p_overflow = False
                for vals in prioritized_lists:
                    next_p: list[tuple[str, ...]] = []
                    p_step_overflow = False
                    for prefix in p_combos:
                        for v in vals:
                            if len(next_p) >= 64:
                                p_step_overflow = True
                                break
                            next_p.append(prefix + (v,))
                        if p_step_overflow:
                            break
                    p_combos = next_p
                    p_overflow = p_overflow or p_step_overflow
                seen_combos = set(combos)
                for pc in p_combos:
                    if pc not in seen_combos:
                        combos.append(pc)
                        seen_combos.add(pc)
                if not _in_template and p_overflow:
                    cap_tuple = tuple(cap_tok for _ in arg_val_lists)
                    if cap_tuple not in seen_combos:
                        combos.append(cap_tuple)

            if combos and fmt_candidates:
                expanded_spans.append((hit, pos))
            needs_witness = (
                combos_overflow
                or len(fmt_uncapped) > len(fmt_candidates)
                or any(
                    len(u) > len(c) or any("${{ candidate_cap }}" in x for x in c)
                    for u, c in zip(arg_uncapped_lists, arg_val_lists)
                )
            )
            if needs_witness:
                for witness_str in _collect_format_witnesses(
                    fmt_uncapped[:64], arg_uncapped_lists
                ):
                    if witness_str not in formatted_out:
                        formatted_out.append(witness_str)
            for cand_fmt in fmt_candidates:
                for cvals in combos:
                    proj_len = len(cand_fmt)
                    oversized = proj_len > cls._FORMAT_MAX_RESULT_LEN
                    if not oversized:
                        for m in fmt_tok_re.finditer(cand_fmt):
                            tok = m.group(0)
                            if tok in ("{{", "}}"):
                                proj_len -= 1
                            else:
                                idx = int(m.group(1))
                                if 0 <= idx < len(cvals):
                                    proj_len += len(cvals[idx]) - len(tok)
                                    if proj_len > cls._FORMAT_MAX_RESULT_LEN:
                                        oversized = True
                                        break
                    if oversized:
                        if work_stats is not None:
                            work_stats["format_result_len_capped"] = (
                                work_stats.get("format_result_len_capped", 0) + 1
                            )
                        if _in_template:
                            if _depth_truncated is not None:
                                _depth_truncated[0] = True
                        elif cap_tok not in formatted_out:
                            formatted_out.append(cap_tok)
                        continue

                    def _sub_fmt(
                        m: re.Match[str], _vals: tuple[str, ...] = cvals
                    ) -> str:
                        tok = m.group(0)
                        if tok == "{{":
                            return "{"
                        if tok == "}}":
                            return "}"
                        idx = int(m.group(1))
                        return _vals[idx] if 0 <= idx < len(_vals) else tok

                    formatted_out.append(fmt_tok_re.sub(_sub_fmt, cand_fmt))
        if work_stats is not None:
            work_stats["format_calls"] = work_stats.get("format_calls", 0) + 1
            work_stats["format_max_cands"] = max(
                work_stats.get("format_max_cands", 0), len(formatted_out)
            )
            max_len = max((len(v) for v in formatted_out), default=0)
            work_stats["format_max_result_len"] = max(
                work_stats.get("format_max_result_len", 0), max_len
            )
        return formatted_out, expanded_spans

    @classmethod
    def _eval_fromjson_expr_segment(
        cls,
        lineno: int,
        expr_body: str,
        workflow_inputs: dict[str, list[tuple[str, tuple]]] | None = None,
        anchors: dict[str, tuple] | None = None,
        *,
        for_path_traversal: bool = False,
        matrix_resolver: Callable[[tuple[str, ...]], list[str]] | None = None,
        _delim_walk_steps: Optional[list[int]] = None,
    ) -> tuple[list[tuple], list[str]]:
        """Evaluate one ``${{ ... }}`` expression containing ``fromJSON(...)``."""
        calls = cls._scan_gh_expr_fromjson_calls(expr_body)
        if not calls:
            return [], ["${{" + expr_body + "}}"]
        parsed_nodes: list[tuple] = []
        residuals: list[str] = []
        input_ref_re = re.compile(
            r"\b(?:github\.event\.)?inputs(?:\.([A-Za-z0-9_-]+)|\[\s*(['\"])([A-Za-z0-9_-]+)\2\s*\])",
            re.IGNORECASE,
        )
        def _apply_fromjson_index(
            nodes: list[tuple], raw_idx: str
        ) -> list[tuple]:
            indexed: list[tuple] = []
            lit_int = re.fullmatch(r"\d+", raw_idx)
            decoded_key = cls._decode_gh_expr_str_lit(raw_idx)
            lit_key: str | None = (
                decoded_key.lower() if decoded_key is not None else None
            )
            for node in nodes:
                if node[0] == "seq":
                    elems = node[2]
                    if lit_int is not None:
                        pos_i = int(raw_idx)
                        if 0 <= pos_i < len(elems):
                            indexed.append(elems[pos_i])
                    else:
                        indexed.extend(elems)
                elif node[0] == "map":
                    if lit_key is not None:
                        for k, _ln, val in cls._iter_yaml_map_entries(
                            node, anchors or {}
                        ):
                            if k == lit_key:
                                indexed.append(val)
                    else:
                        for _k, _ln, val in cls._iter_yaml_map_entries(
                            node, anchors or {}
                        ):
                            indexed.append(val)
                else:
                    indexed.append(node)
            return indexed

        eb_len = len(expr_body)
        prop_re = re.compile(r"\.([A-Za-z0-9_-]+)")

        def _consume_index_chain(
            nodes: list[tuple], start_pos: int
        ) -> tuple[list[tuple], int]:
            idx_pos = start_pos
            cur_nodes = nodes
            while idx_pos < eb_len:
                ws_end = idx_pos
                while ws_end < eb_len and expr_body[ws_end] in (" ", "\t", "\r", "\n"):
                    ws_end += 1
                if ws_end >= eb_len:
                    break
                if expr_body[ws_end] == ".":
                    m_prop = prop_re.match(expr_body, ws_end)
                    if m_prop is None:
                        break
                    cur_nodes = _apply_fromjson_index(
                        cur_nodes, f"'{m_prop.group(1)}'"
                    )
                    idx_pos = m_prop.end()
                    continue
                if expr_body[ws_end] != "[":
                    break
                b_scan = ws_end + 1
                b_depth = 1
                b_quote: str | None = None
                while b_scan < eb_len and b_depth > 0:
                    bch = expr_body[b_scan]
                    if b_quote is not None:
                        if b_quote == '"' and bch == "\\" and b_scan + 1 < eb_len:
                            b_scan += 2
                            continue
                        if bch == b_quote:
                            if (
                                b_quote == "'"
                                and b_scan + 1 < eb_len
                                and expr_body[b_scan + 1] == "'"
                            ):
                                b_scan += 2
                                continue
                            b_quote = None
                        b_scan += 1
                    else:
                        if bch in ("'", '"'):
                            b_quote = bch
                        elif bch == "[":
                            b_depth += 1
                        elif bch == "]":
                            b_depth -= 1
                        b_scan += 1
                if b_depth != 0:
                    break
                raw_idx = expr_body[ws_end + 1 : b_scan - 1].strip()
                cur_nodes = _apply_fromjson_index(cur_nodes, raw_idx)
                idx_pos = b_scan
            return cur_nodes, idx_pos

        # Precompute enclosing `(` / `[` delimiter tree in one O(n) quote-aware
        # pass so grouped fallback expressions like `(override || fromJSON(...))[1]`
        # propagate trailing `[...]` / `.prop` accessors across grouping parens
        # without crossing enclosing function calls or brackets.
        delim_open: list[int] = []
        delim_close: list[int] = []
        delim_is_group: list[bool] = []
        delim_parent: list[int] = []
        delim_stack: list[int] = []
        call_enclosing: list[int] = [-1] * len(calls)
        call_ptr = 0
        n_calls = len(calls)
        scan_i = 0
        scan_q: str | None = None
        while scan_i < eb_len:
            while call_ptr < n_calls and calls[call_ptr][0] <= scan_i:
                call_enclosing[call_ptr] = delim_stack[-1] if delim_stack else -1
                call_ptr += 1
            ch = expr_body[scan_i]
            if scan_q is not None:
                if scan_q == '"' and ch == "\\" and scan_i + 1 < eb_len:
                    scan_i += 2
                    continue
                if ch == scan_q:
                    if (
                        scan_q == "'"
                        and scan_i + 1 < eb_len
                        and expr_body[scan_i + 1] == "'"
                    ):
                        scan_i += 2
                        continue
                    scan_q = None
                scan_i += 1
                continue
            if ch in ("'", '"'):
                scan_q = ch
                scan_i += 1
                continue
            if ch in ("(", "["):
                if ch == "(":
                    prev_i = scan_i - 1
                    while prev_i >= 0 and expr_body[prev_i] in (" ", "\t", "\r", "\n"):
                        prev_i -= 1
                    is_grp = prev_i < 0 or not (
                        expr_body[prev_i].isalnum()
                        or expr_body[prev_i] in ("_", "]", ")")
                    )
                else:
                    is_grp = False
                parent_id = delim_stack[-1] if delim_stack else -1
                nid = len(delim_open)
                delim_open.append(scan_i)
                delim_close.append(-1)
                delim_is_group.append(is_grp)
                delim_parent.append(parent_id)
                delim_stack.append(nid)
            elif ch in (")", "]"):
                expected_open = "(" if ch == ")" else "["
                if delim_stack and expr_body[delim_open[delim_stack[-1]]] == expected_open:
                    closed_id = delim_stack.pop()
                    delim_close[closed_id] = scan_i
            scan_i += 1

        # Path-compress suffixless closed grouping parens so walking enclosing
        # delimiters stays strictly O(n) even on deeply nested `((...))`.
        eff_target: list[int] = [-1] * len(delim_open)
        for nid in range(len(delim_open)):
            c_pos = delim_close[nid]
            is_grp = delim_is_group[nid]
            p_id = delim_parent[nid]
            has_sfx = False
            if is_grp and c_pos >= 0:
                nxt_ws = c_pos + 1
                while nxt_ws < eb_len and expr_body[nxt_ws] in (" ", "\t", "\r", "\n"):
                    nxt_ws += 1
                if nxt_ws < eb_len and expr_body[nxt_ws] in (".", "["):
                    has_sfx = True
            if is_grp and c_pos >= 0 and not has_sfx:
                eff_target[nid] = eff_target[p_id] if p_id >= 0 else -1
            else:
                eff_target[nid] = nid

        excluded_spans: list[tuple[int, int]] = []
        for call_idx, (call_start, call_end, arg_text, lits, outside_text) in enumerate(
            calls
        ):
            parsed_any_for_call = False
            call_nodes: list[tuple] = []
            depth_truncated = [False]
            formatted_lits, format_spans = cls._expand_gh_expr_format_calls(
                arg_text,
                workflow_inputs,
                anchors,
                matrix_resolver=matrix_resolver,
                _depth_truncated=depth_truncated,
            )
            extra_lits = [
                lit_val
                for lit_start, lit_end, lit_val in lits
                if not any(
                    fs <= lit_start and lit_end <= fe
                    for fs, fe in format_spans
                )
            ]
            def _strip_candidate_cap_leaves(
                obj: object,
            ) -> tuple[object, bool]:
                if isinstance(obj, str):
                    if (
                        "${{ candidate_cap }}" in obj
                        and "${{" not in obj.replace("${{ candidate_cap }}", "")
                    ):
                        return None, False
                    return obj, True
                if isinstance(obj, list):
                    kept_list: list[object] = []
                    any_kept = False
                    for item in obj:
                        cleaned_item, keep_item = _strip_candidate_cap_leaves(
                            item
                        )
                        if keep_item:
                            kept_list.append(cleaned_item)
                            any_kept = True
                        else:
                            kept_list.append(cls._STRIPPED_CANDIDATE_CAP_LEAF)
                    return (kept_list, True) if any_kept else ([], False)
                if isinstance(obj, dict):
                    kept_dict: dict[object, object] = {}
                    for k, v in obj.items():
                        if (
                            isinstance(k, str)
                            and "${{ candidate_cap }}" in k
                            and "${{" not in k.replace("${{ candidate_cap }}", "")
                        ):
                            continue
                        cleaned_v, keep_v = _strip_candidate_cap_leaves(v)
                        if keep_v:
                            kept_dict[k] = cleaned_v
                    return kept_dict, bool(kept_dict)
                return obj, True

            formatted_all_parsed = bool(formatted_lits)
            for lit in formatted_lits:
                lit_without_cand_cap = lit.replace("${{ candidate_cap }}", "")
                if "${{" in lit_without_cand_cap:
                    formatted_all_parsed = False
                try:
                    parsed_obj = json.loads(lit)
                except ValueError:
                    formatted_all_parsed = False
                    if "ubuntu-${{ format_depth_cap }}" in lit:
                        depth_truncated[0] = True
                    continue
                if "${{ candidate_cap }}" in lit:
                    parsed_obj, keep_obj = _strip_candidate_cap_leaves(
                        parsed_obj
                    )
                    parsed_any_for_call = True
                    if not keep_obj:
                        continue
                call_nodes.append(
                    cls._json_value_to_yaml_ast(parsed_obj, lineno)
                )
                parsed_any_for_call = True
            for lit in extra_lits:
                try:
                    parsed_obj = json.loads(lit)
                except ValueError:
                    if "ubuntu-${{ format_depth_cap }}" in lit:
                        depth_truncated[0] = True
                    continue
                call_nodes.append(
                    cls._json_value_to_yaml_ast(parsed_obj, lineno)
                )
                parsed_any_for_call = True
            if depth_truncated[0]:
                residuals.append("ubuntu-${{ format_depth_cap }}")
            parsed_input_names: set[str] = set()
            if workflow_inputs is not None:
                for dot_in, _q, br_in in input_ref_re.findall(outside_text):
                    inp_name = (dot_in or br_in).lower()
                    entries = workflow_inputs.get(inp_name, ())
                    if not entries:
                        continue
                    all_entries_parsed = True
                    inp_parsed: list[tuple] = []
                    for _sk, inp_node in entries:
                        scalars = cls._iter_resolved_yaml_scalars(
                            inp_node, anchors or {}
                        )
                        if not scalars:
                            all_entries_parsed = False
                            continue
                        for s_ln, s_txt in scalars:
                            try:
                                parsed_obj = json.loads(s_txt)
                            except ValueError:
                                all_entries_parsed = False
                                continue
                            inp_parsed.append(
                                cls._json_value_to_yaml_ast(parsed_obj, s_ln)
                            )
                            parsed_any_for_call = True
                    call_nodes.extend(inp_parsed)
                    if (
                        for_path_traversal
                        and all_entries_parsed
                        and inp_parsed
                        and all(n[0] in ("map", "seq") for n in inp_parsed)
                    ):
                        parsed_input_names.add(inp_name)

            # Attach any trailing `[...]` index or `.prop` property operations
            # (e.g. `[1]`, `[inputs.idx]`, `.r[1]`, `.a.b`, and grouped
            # fallbacks like `(override || fromJSON(...))[1]`) directly to this
            # call's decoded array/object so indexing into
            # `["self-hosted", "windows-2025"]` preserves the hosted element
            # instead of detaching the suffix.
            direct_end = call_end
            if call_nodes:
                call_nodes, direct_end = _consume_index_chain(call_nodes, call_end)
            excluded_spans.append((call_start, direct_end))

            if call_nodes:
                work_stats = cls._WORK_STATS.get()
                cur_end = direct_end
                raw_enc = call_enclosing[call_idx]
                node_id = eff_target[raw_enc] if raw_enc >= 0 else -1
                while node_id >= 0:
                    if _delim_walk_steps is not None:
                        _delim_walk_steps[0] += 1
                    if work_stats is not None:
                        work_stats["delim_walk_steps"] = (
                            work_stats.get("delim_walk_steps", 0) + 1
                        )
                    if not delim_is_group[node_id]:
                        break
                    c_pos = delim_close[node_id]
                    if c_pos < cur_end:
                        break
                    call_nodes, suffix_end = _consume_index_chain(
                        call_nodes, c_pos + 1
                    )
                    if suffix_end > c_pos + 1:
                        excluded_spans.append((c_pos + 1, suffix_end))
                        cur_end = suffix_end
                    else:
                        cur_end = c_pos + 1
                    p_id = delim_parent[node_id]
                    node_id = eff_target[p_id] if p_id >= 0 else -1

            parsed_nodes.extend(call_nodes)
            if parsed_any_for_call:
                def _strip_parsed_input(m: re.Match[str]) -> str:
                    name = (m.group(1) or m.group(3) or "").lower()
                    return "" if name in parsed_input_names else m.group(0)

                resolved_fmt_spans = (
                    [
                        (fs, fe)
                        for fs, fe in format_spans
                        if input_ref_re.search(arg_text[fs:fe]) is None
                    ]
                    if formatted_all_parsed and not depth_truncated[0]
                    else []
                )
                if resolved_fmt_spans:
                    drop_spans = sorted(
                        [(ls, le) for ls, le, _lv in lits] + resolved_fmt_spans
                    )
                    kept_parts: list[str] = []
                    cur_i = 0
                    for ds, de in drop_spans:
                        if ds > cur_i:
                            kept_parts.append(arg_text[cur_i:ds])
                        if de > cur_i:
                            cur_i = de
                    kept_parts.append(arg_text[cur_i:])
                    eff_outside = "".join(kept_parts)
                else:
                    eff_outside = outside_text
                residual_outside = input_ref_re.sub(
                    _strip_parsed_input, eff_outside
                )
                if re.search(r"[A-Za-z0-9_'\"]", residual_outside):
                    residuals.append("${{ " + residual_outside.strip() + " }}")
                elif parsed_input_names:
                    residuals.append("${{ dynamic_input }}")
            elif re.search(r"[A-Za-z0-9_'\"]", arg_text):
                residuals.append("${{ " + arg_text.strip() + " }}")

        excluded_spans.sort()
        rem_parts: list[str] = []
        rem_cursor = 0
        for sp_start, sp_end in excluded_spans:
            if sp_start > rem_cursor:
                rem_parts.append(expr_body[rem_cursor:sp_start])
            if sp_end > rem_cursor:
                rem_cursor = sp_end
        rem_parts.append(expr_body[rem_cursor:])
        outer_rem = "".join(rem_parts).strip()
        if re.search(r"[A-Za-z0-9_'\"]", outer_rem):
            residuals.append("${{ " + outer_rem + " }}")
        return parsed_nodes, residuals

    @classmethod
    def _expand_fromjson_scalar_to_nodes(
        cls,
        lineno: int,
        val_text: str,
        workflow_inputs: dict[str, list[tuple[str, tuple]]] | None = None,
        anchors: dict[str, tuple] | None = None,
        *,
        for_path_traversal: bool = False,
        matrix_resolver: Callable[[tuple[str, ...]], list[str]] | None = None,
    ) -> tuple[list[tuple], list[tuple[int, str]]]:
        """Parse ``fromJSON(...)`` payloads into AST nodes plus fallback scalars."""
        val_text = cls._strip_expr_comparison_operands(val_text)
        if "fromjson" not in val_text.lower():
            return [], []
        segments = cls._split_gh_expr_segments(val_text)
        if len(segments) == 1 and segments[0][0]:
            parsed_nodes, residuals = cls._eval_fromjson_expr_segment(
                lineno,
                segments[0][1],
                workflow_inputs,
                anchors,
                for_path_traversal=for_path_traversal,
                matrix_resolver=matrix_resolver,
            )
            return parsed_nodes, [(lineno, res) for res in residuals]

        max_combinations = 64
        seg_options: list[list[str]] = []
        seg_unique_vals: list[list[str]] = []
        truncated_segs: set[int] = set()
        fallback_scalars: list[tuple[int, str]] = []
        seen_fallbacks: set[str] = set()

        def _emit_fallback(txt: str) -> None:
            if txt not in seen_fallbacks:
                seen_fallbacks.add(txt)
                fallback_scalars.append((lineno, txt))

        for seg_idx, (is_expr, seg_text) in enumerate(segments):
            if not is_expr:
                seg_options.append([seg_text])
                seg_unique_vals.append([seg_text])
            elif "fromjson" not in seg_text.lower():
                expr_lit = "${{" + seg_text + "}}"
                seg_options.append([expr_lit])
                seg_unique_vals.append([expr_lit])
                _emit_fallback(expr_lit)
            else:
                seg_nodes, seg_residuals = cls._eval_fromjson_expr_segment(
                    lineno,
                    seg_text,
                    workflow_inputs,
                    anchors,
                    for_path_traversal=for_path_traversal,
                    matrix_resolver=matrix_resolver,
                )
                scalar_vals = [
                    s_txt
                    for n in seg_nodes
                    for _ln, s_txt in cls._iter_resolved_yaml_scalars(
                        n, anchors or {}
                    )
                ]
                unique_vals = list(dict.fromkeys(scalar_vals))
                if len(unique_vals) > max_combinations:
                    truncated_segs.add(seg_idx)
                    for v in unique_vals:
                        _emit_fallback(v)
                opts: list[str] = list(unique_vals[:max_combinations])
                for res in seg_residuals:
                    if res not in opts:
                        opts.append(res)
                if not opts:
                    opts = ["${{" + seg_text + "}}"]
                seg_options.append(opts)
                seg_unique_vals.append(unique_vals)
                for res in seg_residuals:
                    _emit_fallback(res)

        prod_count = 1
        for opts in seg_options:
            prod_count *= len(opts)
            if prod_count > max_combinations:
                break
        if prod_count <= max_combinations and not truncated_segs:
            combos = [""]
            for opts in seg_options:
                combos = [c + o for c in combos for o in opts]
            for combo in combos:
                _emit_fallback(combo)
        else:
            stub_pieces = [
                opts[0]
                if len(opts) == 1 and seg_idx not in truncated_segs
                else "${{ ... }}"
                for seg_idx, opts in enumerate(seg_options)
            ]
            empty_collapsed_pieces = [
                ""
                if (len(opts) > 1 or seg_idx in truncated_segs)
                and "" in seg_unique_vals[seg_idx]
                else stub_pieces[seg_idx]
                for seg_idx, opts in enumerate(seg_options)
            ]
            _emit_fallback("".join(stub_pieces))
            if len(seg_options) > 1:
                for p_idx, opts in enumerate(seg_options):
                    has_later_seg = p_idx + 1 < len(seg_options)
                    if (
                        len(opts) > 1 and has_later_seg
                    ) or p_idx in truncated_segs:
                        stub_opts = list(opts)
                        for extra_v in seg_unique_vals[p_idx][max_combinations:]:
                            if "ubuntu" in extra_v.lower() and extra_v not in stub_opts:
                                stub_opts.append(extra_v)
                        for opt in stub_opts:
                            _emit_fallback(
                                "".join(
                                    opt if k == p_idx else stub_pieces[k]
                                    for k in range(len(seg_options))
                                )
                            )
                            if empty_collapsed_pieces != stub_pieces:
                                _emit_fallback(
                                    "".join(
                                        opt
                                        if k == p_idx
                                        else empty_collapsed_pieces[k]
                                        for k in range(len(seg_options))
                                    )
                                )
                for p_idx in range(len(seg_options)):
                    ubuntu_opts = [
                        v
                        for v in seg_unique_vals[p_idx]
                        if "ubuntu" in v.lower()
                    ][:16]
                    if not ubuntu_opts:
                        continue
                    before_p = "".join(stub_pieces[:p_idx])
                    for q_idx in range(p_idx + 1, len(seg_options)):
                        mid_seps: list[str] = [""]
                        reachable = True
                        for m_idx in range(p_idx + 1, q_idx):
                            m_opts = seg_options[m_idx]
                            if (
                                len(m_opts) == 1
                                and m_idx not in truncated_segs
                            ):
                                mid_seps = [s + m_opts[0] for s in mid_seps]
                            else:
                                join_toks = [
                                    t
                                    for t in ("", "-")
                                    if t in seg_unique_vals[m_idx]
                                ]
                                if not join_toks:
                                    reachable = False
                                    break
                                mid_seps = [
                                    s + t for s in mid_seps for t in join_toks
                                ][:4]
                        if not reachable:
                            continue
                        ver_opts = [
                            v
                            for v in seg_unique_vals[q_idx]
                            if "22.04" in v or "${{" in v
                        ][:16]
                        if not ver_opts:
                            continue
                        after_q = "".join(stub_pieces[q_idx + 1 :])
                        for opt_p in ubuntu_opts:
                            for sep in mid_seps:
                                for opt_q in ver_opts:
                                    _emit_fallback(
                                        before_p
                                        + opt_p
                                        + sep
                                        + opt_q
                                        + after_q
                                    )
            for opts in seg_options:
                if len(opts) > 1:
                    for o in opts:
                        _emit_fallback(o)
        return [], fallback_scalars

    @classmethod
    def _is_self_hosted_runner_seq(
        cls,
        node: tuple,
        anchors: dict[str, tuple],
        seen: frozenset[str] = frozenset(),
    ) -> bool:
        """Return True when *node* is a runner-label sequence containing literal ``self-hosted``."""
        resolved = cls._resolve_yaml_alias(node, anchors, seen)
        if resolved is None or resolved[0] != "seq":
            return False
        for child in resolved[2]:
            c_res = cls._resolve_yaml_alias(child, anchors, seen)
            if c_res is not None and c_res[0] == "scalar":
                if c_res[2].strip().lower() == "self-hosted":
                    return True
        return False

    @classmethod
    def _iter_resolved_yaml_scalars(
        cls,
        node: tuple,
        anchors: dict[str, tuple],
        seen: frozenset[str] = frozenset(),
        *,
        skip_self_hosted_arrays: bool = False,
        skip_top_self_hosted_seq: bool = True,
        workflow_inputs: dict[str, list[tuple[str, tuple]]] | None = None,
        matrix_resolver: Callable[[tuple[str, ...]], list[str]] | None = None,
    ) -> list[tuple[int, str]]:
        """Recursively collect ``(lineno, text)`` scalars under *node*, resolving aliases."""
        if node[0] == "alias":
            name = node[2]
            if name in seen or name not in anchors:
                return []
            return cls._iter_resolved_yaml_scalars(
                anchors[name],
                anchors,
                seen | {name},
                skip_self_hosted_arrays=skip_self_hosted_arrays,
                skip_top_self_hosted_seq=skip_top_self_hosted_seq,
                workflow_inputs=workflow_inputs,
                matrix_resolver=matrix_resolver,
            )
        if node[0] == "scalar":
            fj_nodes, fj_fallbacks = cls._expand_fromjson_scalar_to_nodes(
                node[1],
                node[2],
                workflow_inputs,
                anchors,
                matrix_resolver=matrix_resolver,
            )
            if fj_nodes or fj_fallbacks:
                out_fj: list[tuple[int, str]] = list(fj_fallbacks)
                for fj_node in fj_nodes:
                    out_fj.extend(
                        cls._iter_resolved_yaml_scalars(
                            fj_node,
                            anchors,
                            seen,
                            skip_self_hosted_arrays=skip_self_hosted_arrays,
                            skip_top_self_hosted_seq=skip_top_self_hosted_seq,
                            workflow_inputs=workflow_inputs,
                            matrix_resolver=matrix_resolver,
                        )
                    )
                return out_fj
            return [(node[1], node[2])]
        if (
            skip_self_hosted_arrays
            and skip_top_self_hosted_seq
            and cls._is_self_hosted_runner_seq(node, anchors, seen)
        ):
            return []
        out: list[tuple[int, str]] = []
        if node[0] in ("seq", "group"):
            child_skip_top = (
                True if node[0] == "seq" else skip_top_self_hosted_seq
            )
            for child in node[2]:
                out.extend(
                    cls._iter_resolved_yaml_scalars(
                        child,
                        anchors,
                        seen,
                        skip_self_hosted_arrays=skip_self_hosted_arrays,
                        skip_top_self_hosted_seq=child_skip_top,
                        workflow_inputs=workflow_inputs,
                        matrix_resolver=matrix_resolver,
                    )
                )
        elif node[0] == "map":
            for _k, _ln, val in cls._iter_yaml_map_entries(node, anchors, seen):
                out.extend(
                    cls._iter_resolved_yaml_scalars(
                        val,
                        anchors,
                        seen,
                        skip_self_hosted_arrays=skip_self_hosted_arrays,
                        skip_top_self_hosted_seq=True,
                        workflow_inputs=workflow_inputs,
                        matrix_resolver=matrix_resolver,
                    )
                )
        return out

    @classmethod
    def _find_yaml_mapping_key_nodes(
        cls,
        node: tuple,
        target_key_lower: str,
        anchors: dict[str, tuple],
        seen: frozenset[str] = frozenset(),
    ) -> list[tuple]:
        """Collect all value nodes mapped under *target_key_lower* inside *node*."""
        if node[0] == "alias":
            name = node[2]
            if name in seen or name not in anchors:
                return []
            return cls._find_yaml_mapping_key_nodes(
                anchors[name], target_key_lower, anchors, seen | {name}
            )
        found: list[tuple] = []
        if node[0] in ("seq", "group"):
            for child in node[2]:
                found.extend(
                    cls._find_yaml_mapping_key_nodes(
                        child, target_key_lower, anchors, seen
                    )
                )
        elif node[0] == "map":
            for k, _ln, val in cls._iter_yaml_map_entries(node, anchors, seen):
                if k == target_key_lower:
                    found.append(val)
                found.extend(
                    cls._find_yaml_mapping_key_nodes(
                        val, target_key_lower, anchors, seen
                    )
                )
        return found

    @classmethod
    def _collect_workflow_input_values(
        cls, root: tuple, anchors: dict[str, tuple]
    ) -> dict[str, list[tuple[str, tuple]]]:
        """Extract ``{input_name_lower: [(key_kind, node)]}`` from ``on.workflow_dispatch/call.inputs``."""
        inputs_map: dict[str, list[tuple[str, tuple]]] = {}
        on_nodes = cls._find_yaml_mapping_key_nodes(root, "on", anchors)
        for on_node in on_nodes:
            resolved_on = cls._resolve_yaml_alias(on_node, anchors)
            if resolved_on is None or resolved_on[0] != "map":
                continue
            for ev_key, _ln, ev_val in cls._iter_yaml_map_entries(
                resolved_on, anchors
            ):
                if ev_key not in ("workflow_dispatch", "workflow_call"):
                    continue
                resolved_ev = cls._resolve_yaml_alias(ev_val, anchors)
                if resolved_ev is None or resolved_ev[0] != "map":
                    continue
                for k2, _ln2, inp_container in cls._iter_yaml_map_entries(
                    resolved_ev, anchors
                ):
                    if k2 != "inputs":
                        continue
                    resolved_inps = cls._resolve_yaml_alias(
                        inp_container, anchors
                    )
                    if resolved_inps is None or resolved_inps[0] != "map":
                        continue
                    for inp_name, _ln3, inp_spec in cls._iter_yaml_map_entries(
                        resolved_inps, anchors
                    ):
                        resolved_spec = cls._resolve_yaml_alias(
                            inp_spec, anchors
                        )
                        if resolved_spec is None or resolved_spec[0] != "map":
                            continue
                        bucket = inputs_map.setdefault(inp_name, [])
                        for sk, _ln4, sv in cls._iter_yaml_map_entries(
                            resolved_spec, anchors
                        ):
                            if sk in ("default", "options"):
                                bucket.append((sk, sv))
        return inputs_map

    _UBUNTU_22_04_BOUNDARY_CHECKS: tuple[tuple[str, str], ...] = (
        (("contains", "ubuntu-22.04"),)
        + tuple(
            ("endswith", "ubuntu-22.04"[:k])
            for k in range(len("ubuntu-22.04") - 1, 0, -1)
        )
        + tuple(
            ("startswith", "ubuntu-22.04"[k:])
            for k in range(1, len("ubuntu-22.04"))
        )
        + tuple(
            ("exact", "ubuntu-22.04"[i:j])
            for i in range(1, len("ubuntu-22.04") - 1)
            for j in range(i + 1, len("ubuntu-22.04"))
        )
        + (("exact", ""),)
    )
    _UBUNTU_22_04_JSON_QUOTED_CHECKS: tuple[tuple[str, str], ...] = (
        tuple(
            ("contains", "ubuntu-22.04"[:k] + '"')
            for k in range(len("ubuntu-22.04") - 1, 0, -1)
        )
        + tuple(
            ("contains", '"' + "ubuntu-22.04"[k:])
            for k in range(1, len("ubuntu-22.04"))
        )
        + tuple(
            ("contains", '"' + "ubuntu-22.04"[i:j] + '"')
            for i in range(1, len("ubuntu-22.04") - 1)
            for j in range(i + 1, len("ubuntu-22.04"))
        )
        + (("contains", '""'),)
    )
    _UBUNTU_22_04_JSON_NUMERIC_CHECKS: tuple[tuple[str, str], ...] = (
        (("contains", "22.04"),)
        + tuple(
            ("contains", d1 + num + d2)
            for num in ("22.04", "22.0", "22")
            for d1 in ("[", ",", ":", " ", "\t", "\n", "\r")
            for d2 in ("]", ",", "}", " ", "\t", "\n", "\r")
        )
    )
    _UBUNTU_DYNAMIC_EXPR_CHECKS: tuple[tuple[str, str], ...] = (
        ("contains", "ubuntu-${{"),
        ("contains", "ubuntu-2${{"),
        ("contains", "ubuntu-22${{"),
        ("contains", "ubuntu-22.${{"),
        ("contains", "ubuntu-22.0${{"),
    )

    _FORMAT_WITNESS_WORK_BUDGET = 250_000

    @staticmethod
    def _find_boundary_witness(
        seg_opts: list[list[str]],
        target: str = "ubuntu-22.04",
        *,
        mode: str = "contains",
        work_budget: list[int] | None = None,
    ) -> str | None:
        """Return a concrete concatenation across *seg_opts* matching *target* under *mode*."""
        target = target.lower()
        if not seg_opts:
            return None
        rem_budget = work_budget[0] if work_budget is not None else -1
        try:
            if work_budget is not None and rem_budget < 0:
                return None
            if not target:
                if work_budget is not None:
                    rem_budget -= len(seg_opts)
                    if rem_budget < 0:
                        return None
                return (
                    ""
                    if mode == "exact" and all("" in opts for opts in seg_opts)
                    else None
                )
            tlen = len(target)
            states: dict[int, str] = {0: ""}
            if mode == "exact":
                for opts in seg_opts:
                    if not opts:
                        return None
                    next_states: dict[int, str] = {}
                    for opt in opts:
                        if work_budget is not None:
                            rem_budget -= 1
                            if rem_budget < 0:
                                return None
                        lo = opt.lower()
                        olen = len(lo)
                        for pos, pref in states.items():
                            nxt = pos + olen
                            if (
                                nxt <= tlen
                                and nxt not in next_states
                                and target[pos:nxt] == lo
                            ):
                                next_states[nxt] = pref + opt
                    if not next_states:
                        return None
                    states = next_states
                return states.get(tlen)
            if mode == "startswith":
                for opts in seg_opts:
                    if not opts:
                        return None
                    next_states = {}
                    for opt in opts:
                        if work_budget is not None:
                            rem_budget -= 1
                            if rem_budget < 0:
                                return None
                        lo = opt.lower()
                        olen = len(lo)
                        if tlen in states:
                            cand_done = states[tlen] + opt
                            if tlen not in next_states or len(cand_done) < len(
                                next_states[tlen]
                            ):
                                next_states[tlen] = cand_done
                        for pos, pref in states.items():
                            if pos == tlen:
                                continue
                            rem = target[pos:]
                            if lo.startswith(rem):
                                cand_s = pref + opt
                                if tlen not in next_states or len(cand_s) < len(
                                    next_states[tlen]
                                ):
                                    next_states[tlen] = cand_s
                            elif rem.startswith(lo):
                                nxt = pos + olen
                                cand_s = pref + opt
                                if nxt not in next_states or len(cand_s) < len(
                                    next_states[nxt]
                                ):
                                    next_states[nxt] = cand_s
                    if not next_states:
                        return None
                    states = next_states
                return states.get(tlen)
            if mode == "endswith":
                for opts in seg_opts:
                    if not opts:
                        return None
                    next_states = {}
                    for opt in opts:
                        if work_budget is not None:
                            rem_budget -= 1
                            if rem_budget < 0:
                                return None
                        lo = opt.lower()
                        olen = len(lo)
                        for pos, pref in states.items():
                            rem = target[pos:]
                            if olen <= len(rem) and rem.startswith(lo):
                                nxt = pos + olen
                                cand_s = pref + opt
                                if nxt not in next_states or len(cand_s) < len(
                                    next_states[nxt]
                                ):
                                    next_states[nxt] = cand_s
                        if 0 in states:
                            base_pref = states[0]
                            cand_base = base_pref + opt
                            if 0 not in next_states or len(cand_base) < len(
                                next_states[0]
                            ):
                                next_states[0] = cand_base
                            max_k = min(olen, tlen)
                            for k in range(1, max_k + 1):
                                if target[:k] == lo[olen - k :] and (
                                    k not in next_states
                                    or len(cand_base) < len(next_states[k])
                                ):
                                    next_states[k] = cand_base
                    states = next_states
                return states.get(tlen)
            for opts in seg_opts:
                if not opts:
                    return None
                next_states = {}
                for opt in opts:
                    if work_budget is not None:
                        rem_budget -= 1
                        if rem_budget < 0:
                            return None
                    lo = opt.lower()
                    olen = len(lo)
                    if tlen in states:
                        cand_done = states[tlen] + opt
                        if tlen not in next_states or len(cand_done) < len(
                            next_states[tlen]
                        ):
                            next_states[tlen] = cand_done
                    if not lo:
                        for pos, pref in states.items():
                            cand_s = pref + opt
                            if pos not in next_states or len(cand_s) < len(
                                next_states[pos]
                            ):
                                next_states[pos] = cand_s
                        continue
                    if target in lo:
                        base_pref = (
                            states[0]
                            if 0 in states
                            else min(states.values(), key=len)
                        )
                        cand_hit = base_pref + opt
                        if tlen not in next_states or len(cand_hit) < len(
                            next_states[tlen]
                        ):
                            next_states[tlen] = cand_hit
                    else:
                        for pos, pref in states.items():
                            if pos == tlen:
                                continue
                            rem = target[pos:]
                            if lo.startswith(rem):
                                cand_s = pref + opt
                                if tlen not in next_states or len(cand_s) < len(
                                    next_states[tlen]
                                ):
                                    next_states[tlen] = cand_s
                            elif rem.startswith(lo):
                                nxt = pos + olen
                                cand_s = pref + opt
                                if nxt not in next_states or len(cand_s) < len(
                                    next_states[nxt]
                                ):
                                    next_states[nxt] = cand_s
                    if 0 in states:
                        base_pref = states[0]
                        cand_base = base_pref + opt
                        if 0 not in next_states or len(cand_base) < len(
                            next_states[0]
                        ):
                            next_states[0] = cand_base
                        max_k = min(olen, tlen - 1)
                        for k in range(1, max_k + 1):
                            if target[:k] == lo[olen - k :] and (
                                k not in next_states
                                or len(cand_base) < len(next_states[k])
                            ):
                                next_states[k] = cand_base
                states = next_states
            return states.get(tlen)
        finally:
            if work_budget is not None:
                work_budget[0] = rem_budget

    @classmethod
    def _find_substring_witness(
        cls, seg_opts: list[list[str]], target: str = "ubuntu-22.04"
    ) -> str | None:
        """Return a concrete concatenation across *seg_opts* containing *target*, or None."""
        return cls._find_boundary_witness(seg_opts, target, mode="contains")

    @classmethod
    def _find_correlated_boundary_witness(
        cls,
        seg_specs: list[tuple[object, list[str]]],
        target: str = "ubuntu-22.04",
        *,
        mode: str = "contains",
        work_budget: list[int] | None = None,
    ) -> str | None:
        """Return a concrete witness matching *target* under *mode*, binding repeated keys consistently."""
        if not seg_specs:
            return None
        if work_budget is not None and work_budget[0] < 0:
            return None
        key_counts: dict[object, int] = {}
        key_opts: dict[object, list[str]] = {}
        for key, opts in seg_specs:
            if not opts:
                return None
            if key is not None:
                key_counts[key] = key_counts.get(key, 0) + 1
                if key not in key_opts:
                    key_opts[key] = opts
        repeated_keys = [k for k, cnt in key_counts.items() if cnt > 1]
        if not repeated_keys:
            return cls._find_boundary_witness(
                [opts for _k, opts in seg_specs],
                target,
                mode=mode,
                work_budget=work_budget,
            )

        uncorr_w = cls._find_boundary_witness(
            [opts for _k, opts in seg_specs],
            target,
            mode=mode,
            work_budget=work_budget,
        )
        if work_budget is not None and work_budget[0] < 0:
            return None
        if uncorr_w is None:
            return None

        tgt_l = target.lower()
        tgt_chars = set(tgt_l)
        tgt_bigrams = (
            {tgt_l[i : i + 2] for i in range(len(tgt_l) - 1)}
            if len(tgt_l) >= 2
            else tgt_chars
        )

        def _prio_vals(vals: list[str], limit: int) -> tuple[list[str], bool]:
            exact_sub: list[str] = []
            rel: list[str] = []
            char_hit: list[str] = []
            disjoint_rep: str | None = None
            for v in vals:
                lv = v.lower()
                if not lv or lv in tgt_l:
                    exact_sub.append(v)
                elif any(bg in lv for bg in tgt_bigrams):
                    rel.append(v)
                elif any(ch in tgt_chars for ch in lv):
                    char_hit.append(v)
                elif disjoint_rep is None or len(v) < len(disjoint_rep):
                    disjoint_rep = v
            combined = exact_sub + rel + char_hit
            if disjoint_rep is not None:
                combined.append(disjoint_rep)
            return combined[:limit], len(combined) > limit

        per_key_limit = 256 if len(repeated_keys) == 1 else 32
        assignments: list[dict[object, str]] = [{}]
        overflowed = False
        for rk in repeated_keys:
            p_vals, trunc_rk = _prio_vals(key_opts[rk], per_key_limit)
            overflowed = overflowed or trunc_rk
            next_a: list[dict[object, str]] = []
            for base in assignments:
                for val in p_vals:
                    if len(next_a) >= 256:
                        overflowed = True
                        break
                    d = dict(base)
                    d[rk] = val
                    next_a.append(d)
                if len(next_a) >= 256:
                    break
            assignments = next_a
        for assign in assignments:
            if work_budget is not None:
                work_budget[0] -= 1
                if work_budget[0] < 0:
                    return None
            bound_opts = [
                [assign[key]] if key in assign else opts
                for key, opts in seg_specs
            ]
            w = cls._find_boundary_witness(
                bound_opts, target, mode=mode, work_budget=work_budget
            )
            if work_budget is not None and work_budget[0] < 0:
                return None
            if w is not None:
                return w
        if overflowed:
            return uncorr_w
        return None

    @classmethod
    def _traverse_yaml_matrix_path(
        cls,
        node: tuple,
        path: tuple[str, ...],
        anchors: dict[str, tuple],
        seen: frozenset[str] = frozenset(),
        *,
        skip_self_hosted_arrays: bool = False,
        skip_top_self_hosted_seq: bool = True,
        in_matrix_root: bool = False,
        workflow_inputs: dict[str, list[tuple[str, tuple]]] | None = None,
        matrix_resolver: Callable[[tuple[str, ...]], list[str]] | None = None,
    ) -> list[tuple[int, str]]:
        """Traverse *node* along *path* segments only (skipping sibling keys)."""
        if node[0] == "alias":
            name = node[2]
            if name in seen or name not in anchors:
                return []
            return cls._traverse_yaml_matrix_path(
                anchors[name],
                path,
                anchors,
                seen | {name},
                skip_self_hosted_arrays=skip_self_hosted_arrays,
                skip_top_self_hosted_seq=skip_top_self_hosted_seq,
                in_matrix_root=in_matrix_root,
                workflow_inputs=workflow_inputs,
                matrix_resolver=matrix_resolver,
            )
        if not path:
            return cls._iter_resolved_yaml_scalars(
                node,
                anchors,
                seen,
                skip_self_hosted_arrays=skip_self_hosted_arrays,
                skip_top_self_hosted_seq=skip_top_self_hosted_seq,
                workflow_inputs=workflow_inputs,
                matrix_resolver=matrix_resolver,
            )
        if node[0] == "scalar":
            fj_nodes, fj_fallbacks = cls._expand_fromjson_scalar_to_nodes(
                node[1],
                node[2],
                workflow_inputs,
                anchors,
                for_path_traversal=True,
                matrix_resolver=matrix_resolver,
            )
            if fj_nodes or fj_fallbacks:
                out_fj: list[tuple[int, str]] = list(fj_fallbacks)
                for fj_node in fj_nodes:
                    out_fj.extend(
                        cls._traverse_yaml_matrix_path(
                            fj_node,
                            path,
                            anchors,
                            seen,
                            skip_self_hosted_arrays=skip_self_hosted_arrays,
                            skip_top_self_hosted_seq=skip_top_self_hosted_seq,
                            in_matrix_root=in_matrix_root,
                            workflow_inputs=workflow_inputs,
                            matrix_resolver=matrix_resolver,
                        )
                    )
                return out_fj
            return []
        if node[0] in ("seq", "group"):
            out: list[tuple[int, str]] = []
            for child in node[2]:
                out.extend(
                    cls._traverse_yaml_matrix_path(
                        child,
                        path,
                        anchors,
                        seen,
                        skip_self_hosted_arrays=skip_self_hosted_arrays,
                        skip_top_self_hosted_seq=skip_top_self_hosted_seq,
                        in_matrix_root=False,
                        workflow_inputs=workflow_inputs,
                        matrix_resolver=matrix_resolver,
                    )
                )
            return out
        if node[0] == "map":
            head, tail = path[0], path[1:]
            out = []
            for k, _ln, val in cls._iter_yaml_map_entries(node, anchors, seen):
                if k == head:
                    child_skip_top = (
                        False
                        if (in_matrix_root and not tail and k != "include")
                        else True
                    )
                    out.extend(
                        cls._traverse_yaml_matrix_path(
                            val,
                            tail,
                            anchors,
                            seen,
                            skip_self_hosted_arrays=skip_self_hosted_arrays,
                            skip_top_self_hosted_seq=child_skip_top,
                            in_matrix_root=False,
                            workflow_inputs=workflow_inputs,
                            matrix_resolver=matrix_resolver,
                        )
                    )
            return out
        return []

    @classmethod
    def _collect_matrix_path_scalars(
        cls,
        matrix_node: tuple,
        path: tuple[str, ...],
        anchors: dict[str, tuple],
        seen: frozenset[str] = frozenset(),
        *,
        skip_self_hosted_arrays: bool = False,
        workflow_inputs: dict[str, list[tuple[str, tuple]]] | None = None,
        expand_matrix_scalar: bool = True,
        matrix_resolver: Callable[[tuple[str, ...]], list[str]] | None = None,
    ) -> list[tuple[int, str]]:
        """Collect scalars matching *path* in a GitHub Actions ``matrix`` mapping + ``include``."""
        resolved, seen_after = cls._resolve_yaml_alias_with_seen(
            matrix_node, anchors, seen
        )
        if resolved is None or not path:
            return []
        if resolved[0] == "scalar" and expand_matrix_scalar:
            fj_nodes, fj_fallbacks = cls._expand_fromjson_scalar_to_nodes(
                resolved[1],
                resolved[2],
                workflow_inputs,
                anchors,
                for_path_traversal=True,
                matrix_resolver=matrix_resolver,
            )
            out_fj: list[tuple[int, str]] = list(fj_fallbacks)
            for fj_node in fj_nodes:
                out_fj.extend(
                    cls._collect_matrix_path_scalars(
                        fj_node,
                        path,
                        anchors,
                        seen_after,
                        skip_self_hosted_arrays=skip_self_hosted_arrays,
                        workflow_inputs=workflow_inputs,
                        expand_matrix_scalar=False,
                        matrix_resolver=matrix_resolver,
                    )
                )
            return out_fj
        if resolved[0] != "map":
            return cls._traverse_yaml_matrix_path(
                resolved,
                path,
                anchors,
                seen_after,
                skip_self_hosted_arrays=skip_self_hosted_arrays,
                in_matrix_root=True,
                workflow_inputs=workflow_inputs,
                matrix_resolver=matrix_resolver,
            )
        out = cls._traverse_yaml_matrix_path(
            resolved,
            path,
            anchors,
            seen_after,
            skip_self_hosted_arrays=skip_self_hosted_arrays,
            in_matrix_root=True,
            workflow_inputs=workflow_inputs,
            matrix_resolver=matrix_resolver,
        )
        for k, _ln, val in cls._iter_yaml_map_entries(
            resolved, anchors, seen_after
        ):
            if k == "include":
                out.extend(
                    cls._traverse_yaml_matrix_path(
                        val,
                        path,
                        anchors,
                        seen_after,
                        skip_self_hosted_arrays=skip_self_hosted_arrays,
                        skip_top_self_hosted_seq=True,
                        in_matrix_root=False,
                        workflow_inputs=workflow_inputs,
                        matrix_resolver=matrix_resolver,
                    )
                )
        return out

    _GITHUB_HOSTED_RUNNER_RE = re.compile(
        r"(?<![A-Za-z0-9_.-])(ubuntu|macos|windows)(?:-[A-Za-z0-9._-]+)?(?![A-Za-z0-9_-])",
        re.IGNORECASE,
    )

    @classmethod
    def _strip_expr_comparison_operands(
        cls,
        val_text: str,
        *,
        _scan_steps: Optional[list[int]] = None,
    ) -> str:
        """Strip ``==`` / ``!=`` operand tokens inside ``${{ ... }}`` expressions."""
        if "${{" not in val_text:
            return val_text
        out: list[str] = []
        idx = 0
        length = len(val_text)
        while idx < length:
            expr_start = val_text.find("${{", idx)
            if expr_start == -1:
                out.append(val_text[idx:])
                break
            out.append(val_text[idx:expr_start])
            pos = expr_start + 3
            quote: str | None = None
            while pos < length:
                ch = val_text[pos]
                if quote is not None:
                    if quote == '"' and ch == "\\" and pos + 1 < length:
                        pos += 2
                        continue
                    if ch == quote:
                        if (
                            quote == "'"
                            and pos + 1 < length
                            and val_text[pos + 1] == "'"
                        ):
                            pos += 2
                            continue
                        quote = None
                    pos += 1
                else:
                    if ch in ("'", '"'):
                        quote = ch
                        pos += 1
                    elif val_text[pos : pos + 2] == "}}":
                        break
                    else:
                        pos += 1
            if pos >= length:
                out.append(val_text[expr_start:])
                break

            expr = val_text[expr_start + 3 : pos]
            tokens: list[tuple[str, str]] = []
            ti = 0
            tlen = len(expr)
            while ti < tlen:
                tch = expr[ti]
                if tch in (" ", "\t", "\r", "\n"):
                    start_ws = ti
                    while ti < tlen and expr[ti] in (" ", "\t", "\r", "\n"):
                        ti += 1
                    tokens.append(("WS", expr[start_ws:ti]))
                elif tch in ("'", '"'):
                    q = tch
                    start_s = ti
                    ti += 1
                    while ti < tlen:
                        sch = expr[ti]
                        if q == '"' and sch == "\\" and ti + 1 < tlen:
                            ti += 2
                            continue
                        if sch == q:
                            if q == "'" and ti + 1 < tlen and expr[ti + 1] == "'":
                                ti += 2
                                continue
                            ti += 1
                            break
                        ti += 1
                    tokens.append(("STR", expr[start_s:ti]))
                elif expr[ti : ti + 2] in ("==", "!=", "<=", ">="):
                    tokens.append(("CMP", expr[ti : ti + 2]))
                    ti += 2
                elif expr[ti : ti + 2] in ("&&", "||"):
                    tokens.append(("OP", expr[ti : ti + 2]))
                    ti += 2
                elif tch in ("<", ">"):
                    tokens.append(("CMP", tch))
                    ti += 1
                elif tch in ("!", "(", ")", ","):
                    tokens.append(("OP", tch))
                    ti += 1
                elif tch.isalnum() or tch in ("_", "-"):
                    start_r = ti
                    while ti < tlen:
                        rch = expr[ti]
                        if rch.isalnum() or rch in ("_", "-", "."):
                            ti += 1
                        elif rch == "[":
                            ti += 1
                            bquote: str | None = None
                            while ti < tlen:
                                bch = expr[ti]
                                if bquote is not None:
                                    if (
                                        bquote == '"'
                                        and bch == "\\"
                                        and ti + 1 < tlen
                                    ):
                                        ti += 2
                                        continue
                                    if bch == bquote:
                                        if (
                                            bquote == "'"
                                            and ti + 1 < tlen
                                            and expr[ti + 1] == "'"
                                        ):
                                            ti += 2
                                            continue
                                        bquote = None
                                    ti += 1
                                else:
                                    if bch in ("'", '"'):
                                        bquote = bch
                                        ti += 1
                                    elif bch == "]":
                                        ti += 1
                                        break
                                    else:
                                        ti += 1
                        else:
                            break
                    tokens.append(("REF", expr[start_r:ti]))
                else:
                    tokens.append(("OP", tch))
                    ti += 1

            non_ws_indices = [i for i, (kind, _raw) in enumerate(tokens) if kind != "WS"]
            # Precompute matching `(` <-> `)` and `[` <-> `]` maps in one O(n)
            # stack pass so unmatched delimiters stay O(1) per lookup.
            paren_fwd: dict[int, int] = {}
            paren_bwd: dict[int, int] = {}
            bracket_fwd: dict[int, int] = {}
            bracket_bwd: dict[int, int] = {}
            p_stack: list[int] = []
            b_stack: list[int] = []
            for nws_pos, t_i in enumerate(non_ws_indices):
                if _scan_steps is not None:
                    _scan_steps[0] += 1
                tok = tokens[t_i]
                if tok == ("OP", "("):
                    p_stack.append(nws_pos)
                elif tok == ("OP", ")"):
                    if p_stack:
                        open_pos = p_stack.pop()
                        paren_fwd[open_pos] = nws_pos
                        paren_bwd[nws_pos] = open_pos
                elif tok == ("OP", "["):
                    b_stack.append(nws_pos)
                elif tok == ("OP", "]"):
                    if b_stack:
                        open_pos = b_stack.pop()
                        bracket_fwd[open_pos] = nws_pos
                        bracket_bwd[nws_pos] = open_pos

            stripped_indices: set[int] = set()
            def _strip_call_forward(start_nws: int) -> None:
                start_tok = non_ws_indices[start_nws]
                end_nws = start_nws
                kind_s, _ = tokens[start_tok]
                if kind_s == "REF":
                    if (
                        start_nws + 1 < len(non_ws_indices)
                        and tokens[non_ws_indices[start_nws + 1]] == ("OP", "(")
                    ):
                        close_p = paren_fwd.get(start_nws + 1)
                        if close_p is not None:
                            end_nws = close_p
                elif tokens[start_tok] == ("OP", "("):
                    close_p = paren_fwd.get(start_nws)
                    if close_p is not None:
                        end_nws = close_p
                # Also consume any trailing `.prop` or `[...]` chain on the stripped operand.
                while end_nws + 1 < len(non_ws_indices):
                    if _scan_steps is not None:
                        _scan_steps[0] += 1
                    nxt = tokens[non_ws_indices[end_nws + 1]]
                    if nxt == ("OP", "["):
                        close_b = bracket_fwd.get(end_nws + 1)
                        if close_b is None:
                            break
                        end_nws = close_b
                    elif nxt == ("OP", ".") and end_nws + 2 < len(non_ws_indices) and tokens[non_ws_indices[end_nws + 2]][0] == "REF":
                        end_nws += 2
                    else:
                        break
                stripped_indices.update(
                    range(start_tok, non_ws_indices[end_nws] + 1)
                )

            def _strip_operand_backward(end_nws: int) -> None:
                cur_nws = end_nws
                while cur_nws >= 0:
                    if _scan_steps is not None:
                        _scan_steps[0] += 1
                    cur_tok = tokens[non_ws_indices[cur_nws]]
                    if cur_tok == ("OP", "]"):
                        open_b = bracket_bwd.get(cur_nws)
                        if open_b is None:
                            break
                        cur_nws = open_b - 1
                    elif cur_tok == ("OP", ")"):
                        open_p = paren_bwd.get(cur_nws)
                        if open_p is None:
                            break
                        cur_nws = open_p
                        if cur_nws > 0 and tokens[non_ws_indices[cur_nws - 1]][0] == "REF":
                            cur_nws -= 1
                        break
                    elif cur_tok[0] in ("STR", "REF"):
                        if (
                            cur_nws >= 2
                            and tokens[non_ws_indices[cur_nws - 1]] == ("OP", ".")
                            and tokens[non_ws_indices[cur_nws - 2]] in (("OP", ")"), ("OP", "]"))
                        ):
                            cur_nws -= 2
                            continue
                        break
                    else:
                        break
                start_tok = non_ws_indices[max(0, cur_nws)]
                end_tok = non_ws_indices[end_nws]
                stripped_indices.update(range(start_tok, end_tok + 1))

            for pos_in_nws, tok_idx in enumerate(non_ws_indices):
                if _scan_steps is not None:
                    _scan_steps[0] += 1
                kind, raw_tok = tokens[tok_idx]
                if (
                    kind == "REF"
                    and raw_tok.lower() in ("startswith", "contains", "endswith")
                    and pos_in_nws + 1 < len(non_ws_indices)
                    and tokens[non_ws_indices[pos_in_nws + 1]] == ("OP", "(")
                ):
                    _strip_call_forward(pos_in_nws)
                    continue
                if kind == "CMP":
                    if pos_in_nws > 0:
                        _strip_operand_backward(pos_in_nws - 1)
                    if pos_in_nws + 1 < len(non_ws_indices):
                        _strip_call_forward(pos_in_nws + 1)
                    continue
                if (
                    kind == "REF"
                    and pos_in_nws > 0
                    and tokens[non_ws_indices[pos_in_nws - 1]] == ("OP", "!")
                    and not (
                        pos_in_nws + 1 < len(non_ws_indices)
                        and tokens[non_ws_indices[pos_in_nws + 1]] == ("OP", "(")
                    )
                ):
                    stripped_indices.add(tok_idx)

            rebuilt = "".join(
                "" if i in stripped_indices else raw
                for i, (_kind, raw) in enumerate(tokens)
            )
            out.append("${{" + rebuilt + "}}")
            idx = pos + 2
        return "".join(out)

    @classmethod
    def _yaml_ast_contains_gh_expr(
        cls, node: tuple, anchors: dict[str, tuple], seen: frozenset[str] = frozenset()
    ) -> bool:
        """Return True if any scalar reachable in *node* contains ``${{``."""
        resolved, seen_after = cls._resolve_yaml_alias_with_seen(
            node, anchors, seen
        )
        if resolved is None:
            return False
        if resolved[0] == "scalar":
            return "${{" in resolved[2]
        if resolved[0] in ("seq", "group"):
            return any(
                cls._yaml_ast_contains_gh_expr(c, anchors, seen_after)
                for c in resolved[2]
            )
        if resolved[0] == "map":
            return any(
                cls._yaml_ast_contains_gh_expr(v, anchors, seen_after)
                for _k, _ln, v in cls._iter_yaml_map_entries(
                    resolved, anchors, seen_after
                )
            )
        return False

    @staticmethod
    def _yaml_scalar_typed_value(node: tuple) -> tuple[str, object]:
        """Classify a YAML/JSON scalar AST node into a ``(kind, typed_value)`` pair.

        Follows GitHub Actions' YAML 1.2 Core Schema + JSON type equality so
        quoted strings (``"22.04"``) never match unquoted numbers (``22.04``),
        while equivalent numeric representations (``22`` vs ``22.0``) compare equal.
        """
        val = node[2]
        tag = node[3] if len(node) > 3 else "plain"
        if tag == "quoted":
            return ("str", val)
        if tag == "null":
            return ("null", None)
        if tag == "bool":
            return ("bool", val == "true")
        if tag == "num":
            if "." not in val and "e" not in val and "E" not in val:
                try:
                    return ("num", int(val, 10))
                except ValueError:
                    pass
            try:
                fval = float(val)
                if math.isnan(fval):
                    return ("nan", object())
                return ("num", fval)
            except ValueError:
                return ("str", val)
        if val == "" or val in ("null", "Null", "NULL", "~"):
            return ("null", None)
        if val in ("true", "True", "TRUE"):
            return ("bool", True)
        if val in ("false", "False", "FALSE"):
            return ("bool", False)
        if re.fullmatch(r"[+-]?[0-9]+", val):
            return ("num", int(val, 10))
        if re.fullmatch(r"0o[0-7]+", val):
            return ("num", int(val, 8))
        if re.fullmatch(r"0x[0-9a-fA-F]+", val):
            return ("num", int(val, 16))
        if re.fullmatch(
            r"[+-]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][+-]?[0-9]+)?",
            val,
        ) and ("." in val or "e" in val or "E" in val):
            try:
                fval = float(val)
                if math.isfinite(fval):
                    return ("num", fval)
            except ValueError:
                pass
        if val in (".inf", ".Inf", ".INF", "+.inf", "+.Inf", "+.INF"):
            return ("num", math.inf)
        if val in ("-.inf", "-.Inf", "-.INF"):
            return ("num", -math.inf)
        if val in (".nan", ".NaN", ".NAN"):
            return ("nan", object())
        return ("str", val)

    @classmethod
    def _yaml_ast_values_equal(
        cls,
        node_a: tuple,
        node_b: tuple,
        anchors: dict[str, tuple],
        seen_a: frozenset[str] = frozenset(),
        seen_b: frozenset[str] = frozenset(),
    ) -> bool:
        """Return True when two concrete YAML AST values represent the same matrix value."""
        ra, sa = cls._resolve_yaml_alias_with_seen(node_a, anchors, seen_a)
        rb, sb = cls._resolve_yaml_alias_with_seen(node_b, anchors, seen_b)
        if ra is None or rb is None or ra[0] != rb[0]:
            return False
        if ra[0] == "scalar":
            return cls._yaml_scalar_typed_value(
                ra
            ) == cls._yaml_scalar_typed_value(rb)
        if ra[0] in ("seq", "group"):
            if len(ra[2]) != len(rb[2]):
                return False
            return all(
                cls._yaml_ast_values_equal(ca, cb, anchors, sa, sb)
                for ca, cb in zip(ra[2], rb[2])
            )
        if ra[0] == "map":
            ma = {
                k: v
                for k, _ln, v in cls._iter_yaml_map_entries(ra, anchors, sa)
            }
            mb = {
                k: v
                for k, _ln, v in cls._iter_yaml_map_entries(rb, anchors, sb)
            }
            if ma.keys() != mb.keys():
                return False
            return all(
                cls._yaml_ast_values_equal(ma[k], mb[k], anchors, sa, sb)
                for k in ma
            )
        return False

    @classmethod
    def _expand_concrete_matrix_rows(
        cls, matrix_nodes: list[tuple], anchors: dict[str, tuple]
    ) -> list[tuple] | None:
        """Expand a concrete bounded matrix with ``include``/``exclude``/object axes into per-row AST maps.

        Returns ``None`` when no per-row expansion is needed or when dynamic/oversized
        axes/rules require falling back fail-closed to axis-level evaluation.
        """
        if len(matrix_nodes) != 1:
            return None
        resolved_m = cls._resolve_yaml_alias(matrix_nodes[0], anchors)
        if resolved_m is None or resolved_m[0] != "map":
            return None
        m_ln = resolved_m[1]
        base_axes: list[tuple[str, int, list[tuple]]] = []
        exclude_node: tuple | None = None
        include_node: tuple | None = None
        has_object_axis = False
        for k, k_ln, v_node in cls._iter_yaml_map_entries(resolved_m, anchors):
            if k == "exclude":
                exclude_node = v_node
                continue
            if k == "include":
                include_node = v_node
                continue
            av = cls._resolve_yaml_alias(v_node, anchors)
            if av is None or av[0] != "seq":
                return None
            items = list(av[2])
            for item in items:
                ri = cls._resolve_yaml_alias(item, anchors)
                if ri is not None and ri[0] == "map":
                    has_object_axis = True
            base_axes.append((k, k_ln, items))
        if exclude_node is None and include_node is None and not has_object_axis:
            return None

        # Compute base Cartesian rows (bounded at 256).
        rows: list[dict[str, tuple[int, tuple]]] = []
        if base_axes:
            rows = [{}]
            for k, k_ln, items in base_axes:
                if not items:
                    rows = []
                    break
                if len(rows) * len(items) > 256:
                    return None
                next_rows: list[dict[str, tuple[int, tuple]]] = []
                for row in rows:
                    for item in items:
                        nr = dict(row)
                        nr[k] = (k_ln, item)
                        next_rows.append(nr)
                rows = next_rows

        # Apply exclude rules ONLY to base rows (GitHub Actions semantics).
        maybe_excluded: list[bool] = [False] * len(rows)
        if exclude_node is not None:
            res_ex = cls._resolve_yaml_alias(exclude_node, anchors)
            if res_ex is None or res_ex[0] != "seq":
                return None
            exclude_dicts: list[dict[str, tuple]] = []
            for ex_item in res_ex[2]:
                rex = cls._resolve_yaml_alias(ex_item, anchors)
                if rex is None or rex[0] != "map":
                    return None
                ex_map: dict[str, tuple] = {}
                for ek, _eln, ev in cls._iter_yaml_map_entries(rex, anchors):
                    ex_map[ek] = ev
                if ex_map:
                    exclude_dicts.append(ex_map)
            if exclude_dicts and rows:
                kept_rows: list[dict[str, tuple[int, tuple]]] = []
                kept_maybe_excluded: list[bool] = []
                for row in rows:
                    is_excluded = False
                    row_maybe_excluded = False
                    for ex_map in exclude_dicts:
                        ex_matches = True
                        ex_has_dyn = False
                        for ek, ev in ex_map.items():
                            if ek not in row:
                                ex_matches = False
                                break
                            if cls._yaml_ast_contains_gh_expr(
                                row[ek][1], anchors
                            ) or cls._yaml_ast_contains_gh_expr(ev, anchors):
                                ex_has_dyn = True
                            elif not cls._yaml_ast_values_equal(
                                row[ek][1], ev, anchors
                            ):
                                ex_matches = False
                                break
                        if ex_matches:
                            if not ex_has_dyn:
                                is_excluded = True
                                break
                            row_maybe_excluded = True
                    if not is_excluded:
                        kept_rows.append(row)
                        kept_maybe_excluded.append(row_maybe_excluded)
                rows = kept_rows
                maybe_excluded = kept_maybe_excluded

        # Apply include rules after exclude (merge into matching base rows or append).
        if include_node is not None:
            res_inc = cls._resolve_yaml_alias(include_node, anchors)
            if res_inc is None or res_inc[0] != "seq":
                return None
            base_row_count = len(rows)
            base_keys = {k for k, _k_ln, _items in base_axes}
            for inc_item in res_inc[2]:
                rinc = cls._resolve_yaml_alias(inc_item, anchors)
                if rinc is None or rinc[0] != "map":
                    return None
                inc_map: dict[str, tuple[int, tuple]] = {}
                for ik, iln, iv in cls._iter_yaml_map_entries(rinc, anchors):
                    inc_map[ik] = (iln, iv)
                if not inc_map:
                    continue
                matched_definite = False
                for row_idx in range(base_row_count):
                    row = rows[row_idx]
                    row_matches = True
                    for ik, (_iln, iv) in inc_map.items():
                        if ik not in base_keys:
                            continue
                        if cls._yaml_ast_contains_gh_expr(
                            row[ik][1], anchors
                        ) or cls._yaml_ast_contains_gh_expr(iv, anchors):
                            return None
                        if not cls._yaml_ast_values_equal(
                            row[ik][1], iv, anchors
                        ):
                            row_matches = False
                            break
                    if row_matches:
                        if not maybe_excluded[row_idx]:
                            matched_definite = True
                        for ik, pair in inc_map.items():
                            if ik not in base_keys:
                                row[ik] = pair
                if not matched_definite:
                    if len(rows) >= 512:
                        return None
                    rows.append(dict(inc_map))

        # Wrap each row value in a 1-element seq to match single-item axis AST shape.
        row_ast_nodes: list[tuple] = []
        for row in rows:
            entries = [
                (k, k_ln, ("seq", val_node[1], [val_node]))
                for k, (k_ln, val_node) in row.items()
            ]
            row_ast_nodes.append(("map", m_ln, entries))
        return row_ast_nodes

    @classmethod
    def _is_concrete_matrix_path_absent(
        cls,
        row_node: tuple,
        m_path: tuple[str, ...],
        anchors: dict[str, tuple],
    ) -> bool:
        """Return True when *m_path* is provably undefined on a concrete expanded matrix row."""
        if not m_path or row_node[0] != "map":
            return False
        cur: tuple | None = None
        for k, _ln, v in cls._iter_yaml_map_entries(row_node, anchors):
            if k == m_path[0]:
                cur = v[2][0] if v[0] == "seq" and len(v[2]) == 1 else v
                break
        if cur is None:
            return True
        seen: frozenset[str] = frozenset()
        for seg in m_path[1:]:
            cur, seen = cls._resolve_yaml_alias_with_seen(cur, anchors, seen)
            if cur is None:
                return False
            if cur[0] == "map":
                nxt: tuple | None = None
                for k, _ln, v in cls._iter_yaml_map_entries(cur, anchors, seen):
                    if k == seg:
                        nxt = v
                        break
                if nxt is None:
                    return True
                cur = nxt
            elif cur[0] == "scalar":
                if "${{" in cur[2]:
                    return False
                return True
            else:
                return False
        return False

    @classmethod
    def _collect_workflow_runs_on_scalars(
        cls,
        text: str,
        *,
        skip_self_hosted_arrays: bool = False,
        _work_stats: Optional[dict[str, int]] = None,
    ) -> list[tuple[int, str]]:
        """Resolve all effective ``runs-on`` scalars (incl. aliases, inputs, matrix paths) in a workflow."""
        if _work_stats is not None:
            token = cls._WORK_STATS.set(_work_stats)
            try:
                return cls._collect_workflow_runs_on_scalars(
                    text, skip_self_hosted_arrays=skip_self_hosted_arrays
                )
            finally:
                cls._WORK_STATS.reset(token)
        input_ref_re = re.compile(
            r"\b(?:github\.event\.)?inputs(?:\.([A-Za-z0-9_-]+)|\[\s*(['\"])([A-Za-z0-9_-]+)\2\s*\])",
            re.IGNORECASE,
        )

        root, anchors = cls._parse_yaml_document(text)
        workflow_inputs = cls._collect_workflow_input_values(root, anchors)
        jobs_nodes = cls._find_yaml_mapping_key_nodes(root, "jobs", anchors)
        job_scopes: list[tuple] = []
        for jn in jobs_nodes:
            resolved_jn = cls._resolve_yaml_alias(jn, anchors)
            if resolved_jn is not None and resolved_jn[0] == "map":
                for _job_id, _ln, job_body in cls._iter_yaml_map_entries(
                    resolved_jn, anchors
                ):
                    job_scopes.append(job_body)
        if not job_scopes:
            job_scopes = [root]

        collected: list[tuple[int, str]] = []
        for job_body in job_scopes:
            runs_on_nodes = cls._find_yaml_mapping_key_nodes(
                job_body, "runs-on", anchors
            )
            raw_matrix_nodes = cls._find_yaml_mapping_key_nodes(
                job_body, "matrix", anchors
            )
            concrete_rows = cls._expand_concrete_matrix_rows(
                raw_matrix_nodes, anchors
            )
            if concrete_rows is None:
                matrix_batches: list[list[tuple]] = [raw_matrix_nodes]
                all_rows_excluded = False
            elif concrete_rows:
                matrix_batches = [[row_node] for row_node in concrete_rows]
                all_rows_excluded = False
            else:
                matrix_batches = [[]]
                all_rows_excluded = True

            for matrix_nodes in matrix_batches:
                pending_matrix_paths: list[tuple[str, ...]] = []
                seen_matrix_paths: set[tuple[str, ...]] = set()
                pending_inputs: list[str] = []
                seen_inputs: set[str] = set()
                matrix_path_cache: dict[tuple[str, ...], list[str]] = {}
                resolving_matrix_paths: set[tuple[str, ...]] = set()
                max_matrix_depth = 8

                def _resolve_matrix_path(
                    m_path: tuple[str, ...], _depth: int = 0
                ) -> list[str]:
                    if not resolving_matrix_paths and m_path in matrix_path_cache:
                        return matrix_path_cache[m_path]
                    if m_path in resolving_matrix_paths or _depth >= max_matrix_depth:
                        return []
                    resolving_matrix_paths.add(m_path)
                    try:
                        def _nested_matrix_resolver(
                            sub_path: tuple[str, ...],
                        ) -> list[str]:
                            return _resolve_matrix_path(sub_path, _depth + 1)

                        vals: list[str] = []
                        for m_node in matrix_nodes:
                            for _s_ln, s_txt in cls._collect_matrix_path_scalars(
                                m_node,
                                m_path,
                                anchors,
                                skip_self_hosted_arrays=skip_self_hosted_arrays,
                                workflow_inputs=workflow_inputs,
                                matrix_resolver=_nested_matrix_resolver,
                            ):
                                c_txt = cls._strip_expr_comparison_operands(s_txt)
                                c_segs = cls._split_gh_expr_segments(c_txt)
                                if len(c_segs) > 1:
                                    exp_vals = _expand_interpolated_matrix_scalar(
                                        c_txt, _depth=_depth + 1
                                    )
                                    if exp_vals is not None:
                                        vals.extend(exp_vals)
                                        continue
                                elif len(c_segs) == 1 and c_segs[0][0]:
                                    c_inner = c_segs[0][1].strip()
                                    if "format" in c_inner.lower():
                                        f_dt = [False]
                                        f_vals, f_spans = cls._expand_gh_expr_format_calls(
                                            c_inner,
                                            workflow_inputs,
                                            anchors,
                                            matrix_resolver=_nested_matrix_resolver,
                                            _depth_truncated=f_dt,
                                        )
                                        if f_spans == [(0, len(c_inner))]:
                                            vals.extend(f_vals)
                                            if f_dt[0]:
                                                vals.append(
                                                    "ubuntu-${{ format_depth_cap }}"
                                                )
                                            if input_ref_re.search(c_inner) is not None:
                                                vals.append(c_txt)
                                            continue
                                    m_nested = cls._MATRIX_REF_RE.fullmatch(c_inner)
                                    if m_nested is not None:
                                        n_segs = cls._parse_gh_expr_matrix_path(
                                            m_nested.group(1)
                                        )
                                        if n_segs:
                                            n_vals = _resolve_matrix_path(
                                                n_segs, _depth + 1
                                            )
                                            if n_vals:
                                                vals.extend(n_vals)
                                                continue
                                vals.append(c_txt)
                        uniq = list(dict.fromkeys(vals))
                        if (
                            not uniq
                            and concrete_rows
                            and len(matrix_nodes) == 1
                            and cls._is_concrete_matrix_path_absent(
                                matrix_nodes[0], m_path, anchors
                            )
                        ):
                            uniq = [""]
                    finally:
                        resolving_matrix_paths.discard(m_path)
                    if not resolving_matrix_paths:
                        matrix_path_cache[m_path] = uniq
                    return uniq

                def _is_risky_seg_cand(val: str) -> bool:
                    lv = val.lower()
                    return (
                        "ubuntu" in lv
                        or "22.04" in lv
                        or "${{" in lv.replace("${{ candidate_cap }}", "")
                    )

                def _is_pure_seg_cand_cap(val: str) -> bool:
                    return (
                        "${{ candidate_cap }}" in val
                        and "${{" not in val.replace("${{ candidate_cap }}", "")
                    )

                def _cap_seg_cands(cands: list[str], limit: int = 16) -> list[str]:
                    uniq = list(dict.fromkeys(cands))
                    if len(uniq) <= limit:
                        return uniq
                    risky = [v for v in uniq if _is_risky_seg_cand(v)]
                    safe = [v for v in uniq if not _is_risky_seg_cand(v)]
                    cap_s = "ubuntu-${{ format_depth_cap }}"
                    trunc_s = "${{ candidate_cap }}"
                    if len(risky) >= limit or len(uniq) > 4096:
                        kept = risky[: limit - 1]
                        if cap_s not in kept:
                            kept.append(cap_s)
                        else:
                            kept = risky[:limit]
                        return kept
                    kept = (risky + safe)[: limit - 1]
                    if trunc_s not in kept:
                        kept.append(trunc_s)
                    return kept

                def _resolve_matrix_interp_segment(
                    seg_text: str, *, _depth: int = 0
                ) -> tuple[list[str], list[str], bool]:
                    stripped = seg_text.strip()
                    raw_expr = "${{" + seg_text + "}}"
                    lit_val = cls._decode_gh_expr_str_lit(stripped)
                    if lit_val is not None:
                        return [lit_val], [lit_val], True
                    m_mat = cls._MATRIX_REF_RE.fullmatch(stripped)
                    if m_mat is not None:
                        m_segs = cls._parse_gh_expr_matrix_path(m_mat.group(1))
                        if m_segs:
                            mat_vals = _resolve_matrix_path(m_segs, _depth)
                            if mat_vals:
                                uniq_m = list(dict.fromkeys(mat_vals))
                                real_m = [
                                    v
                                    for v in uniq_m
                                    if not _is_pure_seg_cand_cap(v)
                                ] or uniq_m
                                return _cap_seg_cands(real_m, 16), real_m[:4096], True
                        return [raw_expr], [raw_expr], False

                    fmt_dt = [False]
                    fmt_vals: list[str] = []
                    fmt_spans: list[tuple[int, int]] = []
                    if "format" in stripped.lower():
                        def _seg_matrix_resolver(
                            sub_path: tuple[str, ...],
                        ) -> list[str]:
                            return _resolve_matrix_path(sub_path, _depth)

                        fmt_vals, fmt_spans = cls._expand_gh_expr_format_calls(
                            stripped,
                            workflow_inputs,
                            anchors,
                            matrix_resolver=_seg_matrix_resolver,
                            _depth_truncated=fmt_dt,
                        )
                        if fmt_spans == [(0, len(stripped))]:
                            out_f = list(fmt_vals)
                            if fmt_dt[0]:
                                out_f.append("ubuntu-${{ format_depth_cap }}")
                            if (
                                input_ref_re.search(stripped) is not None
                                and raw_expr not in out_f
                            ):
                                out_f.append(raw_expr)
                            if out_f:
                                uniq_f = list(dict.fromkeys(out_f))
                                real_f = [
                                    v
                                    for v in uniq_f
                                    if not _is_pure_seg_cand_cap(v)
                                ] or uniq_f
                                return _cap_seg_cands(uniq_f, 16), real_f[:4096], True

                    if (
                        cls._MATRIX_REF_RE.search(stripped) is None
                        and not fmt_vals
                        and not fmt_dt[0]
                    ):
                        return [raw_expr], [raw_expr], False

                    cands: list[str] = list(fmt_vals)
                    uncapped_cands: list[str] = []
                    uncapped_cands_seen: set[str] = set()
                    uncapped_seg_overflow = False

                    def _add_uncapped_seg(val: str) -> None:
                        nonlocal uncapped_seg_overflow
                        if _is_pure_seg_cand_cap(val) or val in uncapped_cands_seen:
                            return
                        if len(uncapped_cands) >= 4096:
                            uncapped_seg_overflow = True
                            return
                        uncapped_cands.append(val)
                        uncapped_cands_seen.add(val)

                    for fv in fmt_vals:
                        _add_uncapped_seg(fv)
                    if fmt_dt[0]:
                        cands.append("ubuntu-${{ format_depth_cap }}")
                        _add_uncapped_seg("ubuntu-${{ format_depth_cap }}")
                    outside_parts: list[str] = []
                    idx = 0
                    slen = len(stripped)
                    paren_is_call: list[bool] = []
                    call_depth = 0
                    while idx < slen:
                        in_fmt = False
                        for fs, fe in fmt_spans:
                            if fs <= idx < fe:
                                idx = fe
                                in_fmt = True
                                break
                        if in_fmt:
                            continue
                        c = stripped[idx]
                        if c == "(":
                            prev_s = idx - 1
                            while prev_s >= 0 and stripped[prev_s] in (" ", "\t", "\r", "\n"):
                                prev_s -= 1
                            is_call = prev_s >= 0 and (
                                stripped[prev_s].isalnum() or stripped[prev_s] in ("_", "]")
                            )
                            paren_is_call.append(is_call)
                            if is_call:
                                call_depth += 1
                            outside_parts.append(c)
                            idx += 1
                            continue
                        if c == ")":
                            if paren_is_call:
                                if paren_is_call.pop() and call_depth > 0:
                                    call_depth -= 1
                            outside_parts.append(c)
                            idx += 1
                            continue
                        if c in ("'", '"'):
                            prev_s = idx - 1
                            while prev_s >= 0 and stripped[prev_s] in (" ", "\t", "\r", "\n"):
                                prev_s -= 1
                            is_br = prev_s >= 0 and stripped[prev_s] == "["
                            q_end = idx + 1
                            while q_end < slen:
                                qc = stripped[q_end]
                                if c == '"' and qc == "\\" and q_end + 1 < slen:
                                    q_end += 2
                                    continue
                                if qc == c:
                                    if (
                                        c == "'"
                                        and q_end + 1 < slen
                                        and stripped[q_end + 1] == "'"
                                    ):
                                        q_end += 2
                                        continue
                                    break
                                q_end += 1
                            after_s = q_end + 1
                            while after_s < slen and stripped[after_s] in (" ", "\t", "\r", "\n"):
                                after_s += 1
                            if (
                                is_br
                                and q_end < slen
                                and after_s < slen
                                and stripped[after_s] == "]"
                            ):
                                outside_parts.append(stripped[idx : after_s + 1])
                                idx = after_s + 1
                                continue
                            if q_end < slen:
                                if call_depth == 0:
                                    dec = cls._decode_gh_expr_str_lit(
                                        stripped[idx : q_end + 1]
                                    )
                                    if dec is not None and dec not in cands:
                                        cands.append(dec)
                                    if dec is not None:
                                        _add_uncapped_seg(dec)
                                idx = q_end + 1
                                continue
                        outside_parts.append(c)
                        idx += 1

                    outside_rem = "".join(outside_parts)
                    resolved_mats: set[tuple[str, ...]] = set()
                    for m_suffix in cls._MATRIX_REF_RE.findall(outside_rem):
                        m_segs = cls._parse_gh_expr_matrix_path(m_suffix)
                        if not m_segs:
                            continue
                        mat_vals = _resolve_matrix_path(m_segs, _depth)
                        if mat_vals:
                            resolved_mats.add(m_segs)
                            for mv in mat_vals:
                                _add_uncapped_seg(mv)
                            for mv in _cap_seg_cands(mat_vals, 16):
                                if mv not in cands:
                                    cands.append(mv)
                    if not cands:
                        return [raw_expr], [raw_expr], False

                    def _drop_mat(m: re.Match[str]) -> str:
                        segs = cls._parse_gh_expr_matrix_path(m.group(1))
                        return "" if segs in resolved_mats else m.group(0)

                    leftover = cls._MATRIX_REF_RE.sub(_drop_mat, outside_rem)
                    if (
                        re.search(r"[A-Za-z0-9_]", leftover)
                        or input_ref_re.search(stripped) is not None
                    ):
                        if raw_expr not in cands:
                            cands.append(raw_expr)
                        _add_uncapped_seg(raw_expr)
                    if uncapped_seg_overflow:
                        cap_s = "ubuntu-${{ format_depth_cap }}"
                        if cap_s not in cands:
                            cands.append(cap_s)
                    return _cap_seg_cands(cands, 16), uncapped_cands[:4096] or cands[:4096], True

                def _expand_interpolated_matrix_scalar(
                    cleaned: str, *, _depth: int = 0
                ) -> list[str] | None:
                    segs = cls._split_gh_expr_segments(cleaned)
                    if len(segs) <= 1:
                        return None
                    seg_opts: list[list[str]] = []
                    uncapped_seg_opts: list[list[str]] = []
                    seg_keys: list[tuple[str, ...] | None] = []
                    any_expanded = False
                    for is_expr, seg_text in segs:
                        if not is_expr:
                            seg_opts.append([seg_text])
                            uncapped_seg_opts.append([seg_text])
                            seg_keys.append(None)
                        else:
                            opts, uncapped_opts, changed = (
                                _resolve_matrix_interp_segment(
                                    seg_text, _depth=_depth
                                )
                            )
                            seg_opts.append(opts)
                            uncapped_seg_opts.append(uncapped_opts)
                            m_key = cls._MATRIX_REF_RE.fullmatch(seg_text.strip())
                            seg_keys.append(
                                cls._parse_gh_expr_matrix_path(m_key.group(1))
                                if m_key is not None and changed
                                else None
                            )
                            any_expanded = any_expanded or changed
                    if not any_expanded:
                        return None
                    key_counts: dict[tuple[str, ...], int] = {}
                    for sk in seg_keys:
                        if sk is not None:
                            key_counts[sk] = key_counts.get(sk, 0) + 1
                    repeated_keys = {k for k, cnt in key_counts.items() if cnt > 1}
                    combo_states: list[tuple[str, dict[tuple[str, ...], str]]] = [
                        ("", {})
                    ]
                    combos_overflow = False
                    for sk, opts in zip(seg_keys, seg_opts):
                        next_states: list[tuple[str, dict[tuple[str, ...], str]]] = []
                        step_ov = False
                        for pref, bound in combo_states:
                            if sk in repeated_keys and sk in bound:
                                iter_opts = [bound[sk]]
                            else:
                                iter_opts = opts
                            for opt in iter_opts:
                                if len(next_states) >= 64:
                                    step_ov = True
                                    break
                                if sk in repeated_keys and sk not in bound:
                                    nb = dict(bound)
                                    nb[sk] = opt
                                else:
                                    nb = bound
                                next_states.append((pref + opt, nb))
                            if step_ov:
                                break
                        combo_states = next_states
                        combos_overflow = combos_overflow or step_ov
                    combos = [pref for pref, _b in combo_states]
                    seen_c = set(combos)
                    if combos_overflow and any(
                        any(_is_risky_seg_cand(v) for v in opts) for opts in seg_opts
                    ):
                        prio_opts = [
                            [v for v in opts if _is_risky_seg_cand(v)] or opts
                            for opts in seg_opts
                        ]
                        p_states: list[tuple[str, dict[tuple[str, ...], str]]] = [
                            ("", {})
                        ]
                        p_ov = False
                        for sk, opts in zip(seg_keys, prio_opts):
                            next_p: list[tuple[str, dict[tuple[str, ...], str]]] = []
                            p_step_ov = False
                            for pref, bound in p_states:
                                if sk in repeated_keys and sk in bound:
                                    iter_opts = [bound[sk]]
                                else:
                                    iter_opts = opts
                                for opt in iter_opts:
                                    if len(next_p) >= 64:
                                        p_step_ov = True
                                        break
                                    if sk in repeated_keys and sk not in bound:
                                        nb = dict(bound)
                                        nb[sk] = opt
                                    else:
                                        nb = bound
                                    next_p.append((pref + opt, nb))
                                if p_step_ov:
                                    break
                            p_states = next_p
                            p_ov = p_ov or p_step_ov
                        for pc, _b in p_states:
                            if pc not in seen_c:
                                combos.append(pc)
                                seen_c.add(pc)
                        if p_ov or any(
                            len(p) < len(o) for p, o in zip(prio_opts, seg_opts)
                        ):
                            cap_s = "ubuntu-${{ format_depth_cap }}"
                            if cap_s not in seen_c:
                                combos.append(cap_s)
                                seen_c.add(cap_s)
                    needs_witness = combos_overflow or any(
                        len(u) > len(c) or any("${{ candidate_cap }}" in x for x in c)
                        for u, c in zip(uncapped_seg_opts, seg_opts)
                    )
                    if needs_witness:
                        seg_specs: list[tuple[object, list[str]]] = [
                            (sk, uopts)
                            for sk, uopts in zip(seg_keys, uncapped_seg_opts)
                        ]
                        if _depth == 0:
                            witness_checks: tuple[tuple[str, str], ...] = (
                                ("contains", "ubuntu-22.04"),
                            )
                        else:
                            has_quote_seg = any(
                                '"' in v for opts in uncapped_seg_opts for v in opts
                            )
                            has_json_seg = has_quote_seg or any(
                                ("[" in v or "{" in v)
                                for opts in uncapped_seg_opts
                                for v in opts
                            )
                            witness_checks = cls._UBUNTU_22_04_BOUNDARY_CHECKS
                            if has_quote_seg:
                                witness_checks = (
                                    witness_checks
                                    + cls._UBUNTU_22_04_JSON_QUOTED_CHECKS
                                )
                            if has_json_seg:
                                witness_checks = (
                                    witness_checks
                                    + cls._UBUNTU_22_04_JSON_NUMERIC_CHECKS
                                )
                        for mode, wt in witness_checks:
                            w = cls._find_correlated_boundary_witness(
                                seg_specs, wt, mode=mode
                            )
                            if w is not None and w not in seen_c:
                                combos.append(w)
                                seen_c.add(w)
                    return combos

                def _record_scalar(lineno: int, val_text: str) -> None:
                    cleaned = cls._strip_expr_comparison_operands(val_text)
                    expanded_interp = _expand_interpolated_matrix_scalar(cleaned)
                    if expanded_interp is not None:
                        for ev in expanded_interp:
                            collected.append((lineno, ev))
                    else:
                        collected.append((lineno, cleaned))
                        if "format" in cleaned.lower():
                            for is_expr, seg_text in cls._split_gh_expr_segments(cleaned):
                                if not is_expr or "format" not in seg_text.lower():
                                    continue
                                fmt_dt = [False]
                                fmt_vals, _ = cls._expand_gh_expr_format_calls(
                                    seg_text,
                                    workflow_inputs,
                                    anchors,
                                    matrix_resolver=_resolve_matrix_path,
                                    _depth_truncated=fmt_dt,
                                )
                                for fv in fmt_vals:
                                    collected.append((lineno, fv))
                                if fmt_dt[0]:
                                    collected.append(
                                        (lineno, "ubuntu-${{ format_depth_cap }}")
                                    )
                    for suffix in cls._MATRIX_REF_RE.findall(cleaned):
                        segs = cls._parse_gh_expr_matrix_path(suffix)
                        if segs and segs not in seen_matrix_paths:
                            seen_matrix_paths.add(segs)
                            pending_matrix_paths.append(segs)
                    for dot_in, _q, br_in in input_ref_re.findall(cleaned):
                        inp_name = (dot_in or br_in).lower()
                        if inp_name and inp_name not in seen_inputs:
                            seen_inputs.add(inp_name)
                            pending_inputs.append(inp_name)

                for rn in runs_on_nodes:
                    for s_ln, s_txt in cls._iter_resolved_yaml_scalars(
                        rn,
                        anchors,
                        skip_self_hosted_arrays=skip_self_hosted_arrays,
                        workflow_inputs=workflow_inputs,
                        matrix_resolver=_resolve_matrix_path,
                    ):
                        if all_rows_excluded and cls._MATRIX_REF_RE.search(s_txt):
                            continue
                        _record_scalar(s_ln, s_txt)

                while pending_matrix_paths or pending_inputs:
                    while pending_matrix_paths:
                        m_path = pending_matrix_paths.pop(0)
                        for m_node in matrix_nodes:
                            for s_ln, s_txt in cls._collect_matrix_path_scalars(
                                m_node,
                                m_path,
                                anchors,
                                skip_self_hosted_arrays=skip_self_hosted_arrays,
                                workflow_inputs=workflow_inputs,
                                matrix_resolver=_resolve_matrix_path,
                            ):
                                _record_scalar(s_ln, s_txt)
                    while pending_inputs:
                        inp_name = pending_inputs.pop(0)
                        for sk, inp_node in workflow_inputs.get(inp_name, ()):
                            for s_ln, s_txt in cls._iter_resolved_yaml_scalars(
                                inp_node,
                                anchors,
                                skip_self_hosted_arrays=skip_self_hosted_arrays,
                                skip_top_self_hosted_seq=(sk != "options"),
                                workflow_inputs=workflow_inputs,
                            ):
                                _record_scalar(s_ln, s_txt)
        return collected

    @staticmethod
    def _extract_yaml_line_comment(raw_line: str) -> str:
        """Extract trailing YAML ``# comment`` outside quotes and ``${{ ... }}``."""
        quote: Optional[str] = None
        in_expr = False
        expr_quote: Optional[str] = None
        at_node_start = True
        just_closed_quote = False
        flow_depth = 0
        idx = 0
        length = len(raw_line)
        while idx < length:
            ch = raw_line[idx]
            if quote is not None:
                if quote == '"' and ch == "\\" and idx + 1 < length:
                    idx += 2
                    continue
                if ch == quote:
                    if (
                        quote == "'"
                        and idx + 1 < length
                        and raw_line[idx + 1] == "'"
                    ):
                        idx += 2
                        continue
                    quote = None
                    just_closed_quote = True
                idx += 1
            elif in_expr:
                if expr_quote is not None:
                    if expr_quote == '"' and ch == "\\" and idx + 1 < length:
                        idx += 2
                        continue
                    if ch == expr_quote:
                        if (
                            expr_quote == "'"
                            and idx + 1 < length
                            and raw_line[idx + 1] == "'"
                        ):
                            idx += 2
                            continue
                        expr_quote = None
                    idx += 1
                else:
                    if ch in ("'", '"'):
                        expr_quote = ch
                        idx += 1
                    elif raw_line[idx : idx + 2] == "}}":
                        idx += 2
                        in_expr = False
                    else:
                        idx += 1
            else:
                if ch == "#" and (idx == 0 or raw_line[idx - 1] in (" ", "\t")):
                    return raw_line[idx + 1 :].strip()
                if raw_line[idx : idx + 3] == "${{":
                    in_expr = True
                    expr_quote = None
                    at_node_start = False
                    just_closed_quote = False
                    idx += 3
                    continue
                if ch in (" ", "\t"):
                    idx += 1
                    continue
                if at_node_start:
                    if (
                        idx == 0
                        and raw_line[:3] in ("---", "...")
                        and (length == 3 or raw_line[3] in (" ", "\t"))
                    ):
                        just_closed_quote = False
                        idx = 3
                        continue
                    if ch in ('"', "'"):
                        quote = ch
                        at_node_start = False
                        just_closed_quote = False
                        idx += 1
                        continue
                    if ch in ("-", "?") and (
                        idx + 1 == length or raw_line[idx + 1] in (" ", "\t")
                    ):
                        just_closed_quote = False
                        idx += 1
                        continue
                    if ch in ("&", "!"):
                        just_closed_quote = False
                        if (
                            ch == "!"
                            and idx + 1 < length
                            and raw_line[idx + 1] == "<"
                        ):
                            idx += 2
                            while idx < length and raw_line[idx] not in (
                                ">",
                                " ",
                                "\t",
                            ):
                                idx += 1
                            if idx < length and raw_line[idx] == ">":
                                idx += 1
                            continue
                        idx += 1
                        while idx < length and raw_line[idx] not in (
                            " ",
                            "\t",
                            ",",
                            "]",
                            "}",
                        ):
                            idx += 1
                        continue
                    if ch in ("[", "{"):
                        flow_depth += 1
                        just_closed_quote = False
                        idx += 1
                        continue
                if ch == ":":
                    nxt = raw_line[idx + 1] if idx + 1 < length else ""
                    if (
                        idx + 1 == length
                        or nxt in (" ", "\t")
                        or (
                            (flow_depth > 0 or just_closed_quote)
                            and nxt in (",", "]", "}", "'", '"', "[", "{")
                        )
                    ):
                        at_node_start = True
                        just_closed_quote = False
                        idx += 1
                        continue
                if flow_depth > 0:
                    if ch in ("[", "{"):
                        flow_depth += 1
                        at_node_start = True
                        just_closed_quote = False
                        idx += 1
                        continue
                    if ch == ",":
                        at_node_start = True
                        just_closed_quote = False
                        idx += 1
                        continue
                    if ch in ("]", "}"):
                        flow_depth -= 1
                        at_node_start = False
                        just_closed_quote = False
                        idx += 1
                        continue
                at_node_start = False
                just_closed_quote = False
                idx += 1
        return ""

    @staticmethod
    def _uses_ref_datasources(
        dep_type: str, ref: str, comment: str
    ) -> tuple[str, ...]:
        """Map a GitHub Actions/reusable-workflow ``uses:`` ref + tracking comment to datasources.

        Intentional heuristic trade-offs:
        - Calendar dates/years/short SHAs and bare integers (e.g.
          ``main branch 4``, ``main branch 2024``, ``branch=main 4``) stay on
          ``github-digest`` beside explicit branch cues so bare calendar years
          are not misread as versions, whereas ``v4``, ``4.x``, ``4.2.0``,
          ``^4.2.0``, ``~4.2.0``, and trailing word-prefixed versions such as
          ``release-v4.2.0`` or any ``<word>-v<digit>`` / ``<word>_v<digit>``
          token (e.g. ``main branch foo-v2``) map to
          ``github-releases``/``github-tags``.
        - The broader trailing patterns (``^``/``~`` ranges,
          ``<word>-v<digit>``/``<word>_v<digit>``, and
          ``rel``/``release``/``ver``/``version`` prefixes) are
          position-sensitive and apply only to trailing tokens after the first
          token.
        - Explicit ``refs/heads/...`` refs take precedence over bare trailing
          versions (e.g. ``refs/heads/main v4.2.0``) and yield only to an
          explicit tag override (``tag=...``, ``tag:...``, ``refs/tags/...``).
        - Any first token matching ``common_branch_prefixes`` (e.g.
          ``team/foo note``, ``team/foo pinned``, ``release/v2 tracked``) maps
          to ``github-digest`` unless overridden by a trailing tag/version.
        - ``tracked`` / ``tracking`` otherwise require a known branch name
          (``main``/``gh-pages``/...) or ``refs/heads/...`` so prose like
          ``issue tracking #123``, ``preview note``, or ``edge case`` stays on
          ``github-releases``/``github-tags``.
        """
        token_edge_strip_chars = "()[]{}<>.,:;'\"`\u2018\u2019\u201c\u201d"
        wrapper_strip_chars = token_edge_strip_chars + "@"
        explicit_tag_strip_chars = "()[]{}<>.,;@'\"`\u2018\u2019\u201c\u201d"

        def _has_alnum(text: str) -> bool:
            return any(ch.isalnum() for ch in text)

        def _has_compact_explicit_tag(low: str) -> bool:
            for prefix in ("tag=", "tag:", "refs/tags/"):
                if low.startswith(prefix):
                    target = low[len(prefix) :].strip(wrapper_strip_chars)
                    return _has_alnum(target)
            return False

        def _has_explicit_tag_override(tokens: list[str]) -> bool:
            n_tok = len(tokens)
            for i, tok in enumerate(tokens):
                low = tok.strip(explicit_tag_strip_chars).lower()
                if low.startswith(("tag=", "tag:", "refs/tags/")):
                    if _has_compact_explicit_tag(low):
                        return True
                    if low in ("tag=", "tag:") and i + 1 < n_tok:
                        if _has_alnum(tokens[i + 1].strip(wrapper_strip_chars)):
                            return True
                elif low == "tag" and i + 1 < n_tok:
                    nxt = tokens[i + 1]
                    if nxt in (":", "="):
                        if i + 2 < n_tok and _has_alnum(
                            tokens[i + 2].strip(wrapper_strip_chars)
                        ):
                            return True
                    elif nxt.startswith((":", "=")) and _has_alnum(
                        nxt[1:].strip(wrapper_strip_chars)
                    ):
                        return True
            return False

        def _is_tag_or_version(tok: str) -> bool:
            clean = tok.strip()
            if _has_compact_explicit_tag(clean.lower()):
                return True
            return bool(
                re.fullmatch(
                    r"v?\d[-._A-Za-z0-9+]*", clean, re.IGNORECASE
                )
            )

        def _is_trailing_tag_or_version(tok: str) -> bool:
            clean = tok.strip(wrapper_strip_chars)
            if not clean:
                return False
            if _has_compact_explicit_tag(clean.lower()):
                return True
            if clean[0] in ("^", "~"):
                semver_body = clean[1:]
                if re.fullmatch(
                    r"v\d+[-._A-Za-z0-9+]*|\d+(?:\.(?:\d+|x)[-._A-Za-z0-9+]*)?",
                    semver_body,
                    re.IGNORECASE,
                ):
                    return True
            if re.fullmatch(r"v\d+[-._A-Za-z0-9+]*", clean, re.IGNORECASE):
                return True
            if re.fullmatch(
                r"\d+\.(?:\d+|x)[-._A-Za-z0-9+]*", clean, re.IGNORECASE
            ):
                return True
            if re.fullmatch(
                r"[A-Za-z][A-Za-z0-9._-]*[-_]v\d+[-._A-Za-z0-9+]*",
                clean,
                re.IGNORECASE,
            ):
                return True
            return bool(
                re.fullmatch(
                    r"(?:rel|release|ver|version)[-._]?(?:v\d+[-._A-Za-z0-9+]*|\d+\.(?:\d+|x)[-._A-Za-z0-9+]*)",
                    clean,
                    re.IGNORECASE,
                )
            )

        def _is_branch(tok: str) -> bool:
            clean = tok.strip()
            if (
                not clean
                or _is_tag_or_version(clean)
                or clean.lower().startswith("refs/tags/")
            ):
                return False
            if clean.lower().startswith("refs/heads/"):
                clean = clean[len("refs/heads/") :]
                if not clean:
                    return False
            return bool(
                any(c.isalnum() for c in clean)
                and re.fullmatch(r"[A-Za-z0-9._/-]+", clean)
            )

        tracking_branch_cues = frozenset({"tracked", "tracking"})
        known_branch_names = frozenset({
            "main",
            "master",
            "develop",
            "dev",
            "development",
            "trunk",
            "default",
            "staging",
            "stage",
            "prod",
            "production",
            "canary",
            "nightly",
            "beta",
            "alpha",
            "next",
            "stable",
            "latest",
            "release",
            "releases",
            "head",
            "gh-pages",
            "lts",
            "edge",
            "preview",
        })
        common_branch_prefixes = (
            "release/",
            "releases/",
            "feature/",
            "feat/",
            "hotfix/",
            "fix/",
            "bugfix/",
            "origin/",
            "upstream/",
            "backport/",
            "maint/",
            "support/",
            "team/",
            "lts/",
            "users/",
        )

        if re.fullmatch(r"[0-9a-fA-F]{40}", ref):
            comment_str = comment.strip()
            comment_tokens = comment_str.split()
            if comment_tokens:
                first_tok = comment_tokens[0]
                first_clean = first_tok.strip(token_edge_strip_chars)
                if _is_tag_or_version(first_clean.lstrip("@")):
                    return ("github-releases", "github-tags")
                has_later_explicit_tag = _has_explicit_tag_override(
                    comment_tokens[1:]
                )
                has_later_tag_or_version = has_later_explicit_tag or any(
                    _is_trailing_tag_or_version(tok) for tok in comment_tokens[1:]
                )
                m_branch_prefix = re.match(
                    "^["
                    + re.escape("([{<'\"`\u2018\u2019\u201c\u201d")
                    + r"]*branch(?:\s*[:=]\s*|\s+)(\S+)(?:\s+(.*))?$",
                    comment_str,
                    re.IGNORECASE,
                )
                if m_branch_prefix is not None:
                    branch_target = m_branch_prefix.group(1).strip(
                        token_edge_strip_chars
                    )
                    tail_tokens = (
                        m_branch_prefix.group(2).split()
                        if m_branch_prefix.group(2)
                        else []
                    )
                    target_is_refs_heads = branch_target.lower().startswith(
                        "refs/heads/"
                    )
                    tail_has_explicit_tag = _has_explicit_tag_override(
                        tail_tokens
                    )
                    tail_has_tag = (
                        tail_has_explicit_tag
                        if target_is_refs_heads
                        else (
                            tail_has_explicit_tag
                            or any(
                                _is_trailing_tag_or_version(tok)
                                for tok in tail_tokens
                            )
                        )
                    )
                    if _is_branch(branch_target) and not tail_has_tag:
                        return ("github-digest",)
                is_explicit_refs_heads = first_clean.lower().startswith(
                    "refs/heads/"
                )
                if (
                    is_explicit_refs_heads
                    and _is_branch(first_clean)
                    and not has_later_explicit_tag
                ):
                    return ("github-digest",)
                next_word = ""
                for tok in comment_tokens[1:]:
                    if not _has_alnum(tok):
                        continue
                    next_word = tok.strip(
                        wrapper_strip_chars + "-–—/|=→*"
                    ).lower()
                    break
                # Compact explicit tags and well-formed `branch<sep><name>`
                # forms return above; any key-prefixed first token still
                # reaching here is bare/malformed or already excluded by a
                # later tag or version, so gating the generic-branch fallback
                # on `not has_key_prefix` cannot suppress a real branch
                # classification.
                first_raw_key = first_tok.strip(explicit_tag_strip_chars).lower()
                has_key_prefix = first_raw_key.startswith(
                    ("tag:", "tag=", "branch:", "branch=")
                )
                if (
                    not has_key_prefix
                    and _is_branch(first_clean)
                    and not has_later_tag_or_version
                    and (
                        len(comment_tokens) == 1
                        or first_clean.lower().startswith(common_branch_prefixes)
                        or next_word == "branch"
                        or (
                            next_word in tracking_branch_cues
                            and first_clean.lower() in known_branch_names
                        )
                    )
                ):
                    return ("github-digest",)
        elif ref:
            if _is_tag_or_version(ref):
                return ("github-releases", "github-tags")
            if _is_branch(ref):
                return ("github-digest",)
        return (
            ("github-releases", "github-tags", "git-refs")
            if dep_type == "workflow"
            else ("github-releases", "github-tags")
        )

    @classmethod
    def _extract_action_ref_from_value(
        cls, raw_val: str, trailing_comment: str = ""
    ) -> tuple[str, str, str, str, tuple[str, ...]] | None:
        """Extract ``(owner/repo, dep_type, ref, comment, datasources)`` from ``uses:``."""
        text = cls._decode_yaml_scalar_token(raw_val).strip()
        if not text:
            return None
        token = text.split()[0]
        if token.startswith("./"):
            return None
        if token.lower().startswith("docker://"):
            img_spec = token[len("docker://") :]
            if not img_spec:
                return None
            ref = ""
            body = img_spec
            if "@" in body:
                body, digest = body.split("@", 1)
                ref = f"@{digest}"
            last_slash = body.rfind("/")
            last_colon = body.rfind(":")
            if last_colon > last_slash:
                tag = body[last_colon + 1 :]
                body = body[:last_colon]
                ref = f"{tag}{ref}"
            pkg = body.strip()
            if not pkg:
                return None
            return pkg, "action", ref, trailing_comment.strip(), ("docker",)
        if "@" in token:
            repo, ref = token.split("@", 1)
        else:
            repo, ref = token, ""
        parts = repo.split("/")
        if len(parts) >= 2 and parts[0] and parts[1]:
            dep_type = (
                "workflow" if "/.github/workflows/" in repo else "action"
            )
            comment = trailing_comment.strip()
            datasources = cls._uses_ref_datasources(dep_type, ref, comment)
            return f"{parts[0]}/{parts[1]}", dep_type, ref, comment, datasources
        return None

    @classmethod
    def _collect_workflow_dep_occurrences(
        cls, workflows_dir: Path
    ) -> tuple[
        list[tuple[str, str, str, str]],
        list[tuple[str, str, str, tuple[str, ...], tuple[str, ...]]],
    ]:
        """Collect per-workflow GitHub Actions/workflow and runtime pin occurrences."""
        action_occs: set[tuple[str, str, str, str]] = set()
        runtime_occs: set[
            tuple[str, str, str, tuple[str, ...], tuple[str, ...]]
        ] = set()
        for wf in sorted(workflows_dir.iterdir()):
            if not (wf.is_file() and wf.suffix in (".yml", ".yaml")):
                continue
            wf_path = f".github/workflows/{wf.name}"
            text = wf.read_text(encoding="utf-8")
            raw_lines = text.splitlines()
            root, anchors = cls._parse_yaml_document(text)

            uses_repos: set[str] = set()
            for uses_node in cls._find_yaml_mapping_key_nodes(
                root, "uses", anchors
            ):
                for ln, val_text in cls._iter_resolved_yaml_scalars(
                    uses_node, anchors
                ):
                    trailing_comment = (
                        cls._extract_yaml_line_comment(raw_lines[ln - 1])
                        if 1 <= ln <= len(raw_lines)
                        else ""
                    )
                    parsed_ref = cls._extract_action_ref_from_value(
                        val_text, trailing_comment=trailing_comment
                    )
                    if not parsed_ref:
                        continue
                    pkg, dep_type, _ref, _comment, datasources = parsed_ref
                    uses_repos.add(pkg)
                    for ds in datasources:
                        action_occs.add((wf_path, pkg, dep_type, ds))

            has_python = "actions/setup-python" in uses_repos or bool(
                cls._find_yaml_mapping_key_nodes(root, "python-version", anchors)
            )
            if has_python:
                runtime_occs.add(
                    (
                        wf_path,
                        "python",
                        "python",
                        ("python-version",),
                        ("uses-with", "action-input"),
                    )
                )
                runtime_occs.add(
                    (
                        wf_path,
                        "python",
                        "actions/python-versions",
                        ("github-releases", "github-tags", "python-version"),
                        ("uses-with", "action-input"),
                    )
                )
                runtime_occs.add(
                    (
                        wf_path,
                        "actions/python-versions",
                        "actions/python-versions",
                        ("github-releases", "github-tags"),
                        ("uses-with", "action-input"),
                    )
                )

            has_node = "actions/setup-node" in uses_repos or bool(
                cls._find_yaml_mapping_key_nodes(root, "node-version", anchors)
            )
            if has_node:
                runtime_occs.add(
                    (
                        wf_path,
                        "node",
                        "node",
                        ("node-version",),
                        ("uses-with", "action-input"),
                    )
                )
                runtime_occs.add(
                    (
                        wf_path,
                        "node",
                        "actions/node-versions",
                        ("github-releases", "github-tags", "node-version"),
                        ("uses-with", "action-input"),
                    )
                )
                runtime_occs.add(
                    (
                        wf_path,
                        "actions/node-versions",
                        "actions/node-versions",
                        ("github-releases", "github-tags"),
                        ("uses-with", "action-input"),
                    )
                )

            runs_on_scalars = cls._collect_workflow_runs_on_scalars(
                text, skip_self_hosted_arrays=True
            )
            runner_families = {
                fam.lower()
                for _ln, txt in runs_on_scalars
                for fam in cls._GITHUB_HOSTED_RUNNER_RE.findall(txt)
            }
            for runner_family in sorted(runner_families):
                if runner_family == "ubuntu":
                    runtime_occs.add(
                        (
                            wf_path,
                            "ubuntu",
                            "ubuntu",
                            ("github-runners", "docker"),
                            ("github-runner",),
                        )
                    )
                else:
                    action_occs.add(
                        (
                            wf_path,
                            runner_family,
                            "github-runner",
                            "github-runners",
                        )
                    )
        return sorted(action_occs), sorted(runtime_occs)

    @classmethod
    def _collect_workflow_pinned_actions(cls, workflows_dir: Path) -> set[str]:
        """Extract owner/repo GitHub Actions referenced via ``uses:`` outside comments/block scalars."""
        action_occs, _ = cls._collect_workflow_dep_occurrences(workflows_dir)
        return {
            occ[1] for occ in action_occs if occ[2] in ("action", "workflow")
        }

    @classmethod
    def _step_yaml_flow_delta(
        cls,
        code_part: str,
        *,
        initial_depth: int = 0,
        in_expr: bool = False,
        expr_quote: str | None = None,
    ) -> tuple[int, bool, str | None]:
        """Advance flow depth and multiline ``${{ ... }}`` expression state across one line."""
        depth = initial_depth
        quote: str | None = None
        at_node_start = True
        idx = 0
        length = len(code_part)
        while idx < length:
            ch = code_part[idx]
            if in_expr:
                if expr_quote is not None:
                    if (
                        expr_quote == '"'
                        and ch == "\\"
                        and idx + 1 < length
                    ):
                        idx += 2
                        continue
                    if ch == expr_quote:
                        if (
                            expr_quote == "'"
                            and idx + 1 < length
                            and code_part[idx + 1] == "'"
                        ):
                            idx += 2
                            continue
                        expr_quote = None
                    idx += 1
                else:
                    if ch in ("'", '"'):
                        expr_quote = ch
                        idx += 1
                    elif code_part[idx : idx + 2] == "}}":
                        idx += 2
                        in_expr = False
                        at_node_start = False
                    else:
                        idx += 1
                continue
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
                if code_part[idx : idx + 3] == "${{":
                    idx += 3
                    in_expr = True
                    expr_quote = None
                    continue
                if ch in ("&", "!") and at_node_start:
                    prop_match = (
                        re.match(
                            r"^&[^\s#,\[\]{}]+(?=[ \t,\[\]{}]|$)",
                            code_part[idx:],
                        )
                        if ch == "&"
                        else re.match(
                            r"^!(?:<[^>]+>|[^\s#,\[\]{}]*)(?=[ \t,\[\]{}]|$)",
                            code_part[idx:],
                        )
                    )
                    if prop_match:
                        idx += prop_match.end()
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
        return depth, in_expr, expr_quote

    def _assert_no_deprecated_ubuntu_22_04(
        self,
        workflows_dir: Path,
        *,
        _work_stats: Optional[dict[str, int]] = None,
    ) -> None:
        workflow_files = sorted(
            p
            for p in workflows_dir.iterdir()
            if p.is_file() and p.suffix in (".yml", ".yaml")
        )
        self.assertTrue(
            workflow_files,
            f"Expected workflow files under {workflows_dir}",
        )
        offenders: list[str] = []
        for wf in workflow_files:
            text = wf.read_text(encoding="utf-8")
            raw_lines = text.splitlines()
            flagged_lines: set[int] = set()
            dynamic_ubuntu_re = re.compile(
                r"ubuntu-(?:2(?:2(?:\.0?)?)?)?\$\{\{(?!\s*candidate_cap\s*\}\})"
            )
            depth_cap_re = re.compile(
                r"\$\{\{\s*format_depth_cap\s*\}\}[a-z0-9_.-]*22\.04"
                r"|(?:^|[^a-z0-9_-])u(?:b(?:u(?:n(?:t(?:u)?)?)?)?)?"
                r"\$\{\{\s*format_depth_cap\s*\}\}"
            )
            for lineno, val_text in self._collect_workflow_runs_on_scalars(
                text, _work_stats=_work_stats
            ):
                lower_val = val_text.lower()
                if (
                    "ubuntu-22.04" in lower_val
                    or dynamic_ubuntu_re.search(lower_val)
                    or depth_cap_re.search(lower_val)
                ):
                    flagged_lines.add(lineno)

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

    def test_workflow_inputs_and_yaml_anchors_runner_detection(self):
        """inputs/github.event.inputs defaults/options and YAML scalar/block
        anchors referenced via runs-on fail on ubuntu-22.04 while clean or
        unreferenced/quoted anchors pass."""
        bad_workflows = (
            (
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      runner:\n"
                "        default: ubuntu-22.04\n"
                "jobs:\n"
                "  test:\n"
                "    runs-on: ${{ inputs.runner }}\n"
            ),
            (
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      runner:\n"
                "        type: choice\n"
                "        default: ubuntu-24.04\n"
                "        options:\n"
                "          - ubuntu-24.04\n"
                "          - ubuntu-22.04\n"
                "jobs:\n"
                "  test:\n"
                "    runs-on: ${{ github.event.inputs.runner }}\n"
            ),
            (
                "on:\n"
                "  workflow_call:\n"
                "    inputs:\n"
                "      os:\n"
                "        default: ubuntu-22.04\n"
                "jobs:\n"
                "  test:\n"
                "    runs-on: ${{ inputs['os'] }}\n"
            ),
            (
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      ver:\n"
                "        default: ubuntu-22.04\n"
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        target:\n"
                "          - runner: ${{ inputs.ver }}\n"
                "    runs-on: ${{ matrix.target.runner }}\n"
            ),
            (
                "x-runner: &linux ubuntu-22.04\n"
                "jobs:\n"
                "  test:\n"
                "    runs-on: *linux\n"
            ),
            (
                'x-runner: &linux "ubuntu-22.04"\n'
                "jobs:\n"
                "  test:\n"
                "    runs-on: *linux\n"
            ),
            (
                "x-runner: &linux >-\n"
                "  ubuntu-22.04\n"
                "jobs:\n"
                "  test:\n"
                "    runs-on: *linux\n"
            ),
            (
                "x-base: &base ubuntu-22.04\n"
                "x-alias: &alias *base\n"
                "jobs:\n"
                "  test:\n"
                "    runs-on: [*alias]\n"
            ),
            (
                "x-runners: &runners\n"
                "  - ubuntu-24.04\n"
                "  - ubuntu-22.04\n"
                "jobs:\n"
                "  test:\n"
                "    runs-on: *runners\n"
            ),
        )
        for wf_text in bad_workflows:
            with self.subTest(bad_wf=wf_text.strip()):
                with tempfile.TemporaryDirectory(prefix="wf_anc_bad_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(wf_text, encoding="utf-8")
                    with self.assertRaises(AssertionError):
                        self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        clean_workflow = (
            "on:\n"
            "  workflow_dispatch:\n"
            "    inputs:\n"
            "      runner:\n"
            "        default: ubuntu-24.04\n"
            "        options:\n"
            "          - ubuntu-24.04\n"
            "          - macos-15\n"
            "      unused_note:\n"
            "        default: ubuntu-22.04\n"
            "x-unused: &unused ubuntu-22.04\n"
            "x-ok: &ok_runner >-\n"
            "  ubuntu-24.04\n"
            "jobs:\n"
            "  a:\n"
            "    runs-on: ${{ inputs.runner }}\n"
            "  b:\n"
            "    runs-on: *ok_runner\n"
            "  c:\n"
            "    runs-on: ubuntu-24.04\n"
            "    env:\n"
            '      LITERAL_STAR: "*unused"\n'
            '      LITERAL_AMP: "text &unused ubuntu-22.04"\n'
        )
        with tempfile.TemporaryDirectory(prefix="wf_anc_ok_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(clean_workflow, encoding="utf-8")
            self._assert_no_deprecated_ubuntu_22_04(wf_dir)

    def test_matrix_dotted_and_bracket_path_precision(self):
        """Nested matrix dotted/bracket paths ignore sibling keys (like cache)
        and exclude entries, while catching deprecated runners on the exact path
        across object lists and include entries."""
        clean_workflow = (
            "jobs:\n"
            "  test:\n"
            "    strategy:\n"
            "      matrix:\n"
            "        target:\n"
            "          - runner: ubuntu-24.04\n"
            "            cache: ubuntu-${{ github.sha }}\n"
            "            note: ubuntu-22.04\n"
            "        include:\n"
            "          - target:\n"
            "              runner: ubuntu-24.04\n"
            "              cache: ubuntu-${{ matrix.target.runner }}\n"
            "            note: ubuntu-22.04\n"
            "        exclude:\n"
            "          - target:\n"
            "              runner: ubuntu-22.04\n"
            "    runs-on: ${{ matrix.target.runner }}\n"
            "  deep_bracket:\n"
            "    strategy:\n"
            "      matrix:\n"
            "        cfg:\n"
            "          os:\n"
            "            runner: ubuntu-24.04\n"
            "            legacy_note: ubuntu-22.04\n"
            "    runs-on: ${{ matrix['cfg'].os['runner'] }}\n"
        )
        with tempfile.TemporaryDirectory(prefix="wf_mat_ok_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(clean_workflow, encoding="utf-8")
            self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        bad_workflows = (
            (
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        target:\n"
                "          - runner: ubuntu-24.04\n"
                "            cache: ubuntu-${{ github.sha }}\n"
                "          - runner: ubuntu-22.04\n"
                "    runs-on: ${{ matrix.target.runner }}\n"
            ),
            (
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        target:\n"
                "          runner: ubuntu-22.04\n"
                "          cache: ubuntu-24.04\n"
                "    runs-on: ${{ matrix['target'].runner }}\n"
            ),
            (
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        target:\n"
                "          - runner: ubuntu-24.04\n"
                "        include:\n"
                "          - target:\n"
                "              runner: ubuntu-22.04\n"
                "    runs-on: ${{ MATRIX['target'][\"runner\"] }}\n"
            ),
        )
        for wf_text in bad_workflows:
            with self.subTest(bad_matrix=wf_text.strip()):
                with tempfile.TemporaryDirectory(prefix="wf_mat_bad_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(wf_text, encoding="utf-8")
                    with self.assertRaises(AssertionError):
                        self._assert_no_deprecated_ubuntu_22_04(wf_dir)

    def test_cyclic_yaml_merges_quoted_anchored_tags_and_multiline_plain_scalars(self):
        """Cyclic YAML merge keys terminate cleanly, &anchor/!tag quoted
        multiline scalars preserve node start, and multiline plain scalars
        in runs-on keep subsequent job keys intact."""
        bad_workflows = (
            (
                "x: &m\n"
                "  <<: *m\n"
                "  runs-on: ubuntu-22.04\n"
                "jobs:\n"
                "  t: *m\n"
            ),
            (
                "x: &m1\n"
                "  <<: *m2\n"
                "y: &m2\n"
                "  <<: *m1\n"
                "  runs-on: ubuntu-22.04\n"
                "jobs:\n"
                "  t: *m1\n"
            ),
            (
                "x: &m\n"
                "  <<: [*m]\n"
                "  runs-on: ubuntu-22.04\n"
                "jobs:\n"
                "  t: *m\n"
            ),
            (
                'x-runner: &linux "ubuntu-\\\n'
                '  22.04"\n'
                "jobs:\n"
                "  test:\n"
                "    runs-on: *linux\n"
            ),
            (
                'x-runner: &linux "foo # ubuntu-22.04"\n'
                "jobs:\n"
                "  test:\n"
                "    runs-on: *linux\n"
            ),
            (
                "jobs:\n"
                "  test:\n"
                '    runs-on: !!str "foo # ubuntu-22.04"\n'
            ),
            (
                "jobs:\n"
                "  test:\n"
                "    runs-on: ${{\n"
                "      matrix.os\n"
                "    }}\n"
                "    strategy:\n"
                "      matrix:\n"
                "        os: [ubuntu-22.04]\n"
            ),
            (
                "jobs:\n"
                "  test:\n"
                "    runs-on: ${{\n"
                "      matrix.os\n"
                "      }}\n"
                "    strategy:\n"
                "      matrix:\n"
                "        os: [ubuntu-22.04]\n"
            ),
        )
        for wf_text in bad_workflows:
            with self.subTest(bad_wf=wf_text.strip()):
                with tempfile.TemporaryDirectory(prefix="wf_yaml_bad_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(wf_text, encoding="utf-8")
                    with self.assertRaises(AssertionError):
                        self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        clean_workflow = (
            "base: &b\n"
            "  env:\n"
            "    NOTE: ok\n"
            "left: &l\n"
            "  <<: *b\n"
            "right: &r\n"
            "  <<: *b\n"
            "x-safe: &safe\n"
            "  <<: [*l, *r]\n"
            "  runs-on: ubuntu-24.04\n"
            "jobs:\n"
            "  clean_diamond: *safe\n"
            "  clean_multiline:\n"
            "    runs-on: ${{\n"
            "      matrix.os\n"
            "    }}\n"
            "    strategy:\n"
            "      matrix:\n"
            "        os: [ubuntu-24.04]\n"
            '    env:\n'
            '      TAGGED: !!str "safe # ubuntu-22.04"\n'
            '      URL_TEXT: https://example.com\n'
            '      QUOTED_URL: "https://example.com"\n'
        )
        with tempfile.TemporaryDirectory(prefix="wf_yaml_ok_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(clean_workflow, encoding="utf-8")
            self._assert_no_deprecated_ubuntu_22_04(wf_dir)

    def test_multiline_flow_expr_dotted_anchors_quoted_nospace_and_tagged_keys_and_merge_precedence(self):
        """Multiline ${{ ... }} inside flow sequences/mappings, YAML 1.2 anchors
        with dots/slashes, no-space quoted keys, tagged keys, and YAML merge-key
        override precedence are handled accurately."""
        bad_workflows = (
            (
                "jobs:\n"
                "  test:\n"
                "    runs-on: [\n"
                "      ${{\n"
                "        'self-hosted'\n"
                "      }},\n"
                "      ubuntu-22.04\n"
                "    ]\n"
            ),
            (
                "jobs:\n"
                "  test:\n"
                "    runs-on: [\n"
                "      ${{\n"
                "        'self-hosted'\n"
                "      }}, \"foo # ubuntu-22.04\"\n"
                "    ]\n"
            ),
            (
                "jobs:\n"
                "  test:\n"
                "    runs-on: {\n"
                "      a: ${{\n"
                "        'line 1\n"
                "        line 2'\n"
                "      }},\n"
                "      runs-on: ubuntu-22.04\n"
                "    }\n"
            ),
            (
                "x-runner: &ci.runner ubuntu-22.04\n"
                "jobs:\n"
                "  test:\n"
                "    runs-on: *ci.runner\n"
            ),
            (
                "x-runner: &team/linux.runner >-\n"
                "  ubuntu-22.04\n"
                "jobs:\n"
                "  test:\n"
                "    runs-on: [*team/linux.runner]\n"
            ),
            (
                "jobs:\n"
                "  test:\n"
                '    "runs-on":"ubuntu-22.04"\n'
            ),
            (
                "jobs:\n"
                "  test:\n"
                "    'runs-on':'ubuntu-22.04'\n"
            ),
            (
                "jobs:\n"
                "  test:\n"
                '    !!str "runs-on":"ubuntu-22.04"\n'
            ),
            (
                "jobs:\n"
                "  test:\n"
                "    !!str runs-on: ubuntu-22.04\n"
            ),
            (
                "jobs:\n"
                "  test:\n"
                "    !<tag:yaml.org,2002:str> runs-on: ubuntu-22.04\n"
            ),
            (
                "jobs:\n"
                "  test:\n"
                "    {!!str runs-on: ubuntu-22.04}\n"
            ),
            (
                "x-other: &other\n"
                "  env:\n"
                "    NOTE: ok\n"
                "x-bad: &bad\n"
                "  runs-on: ubuntu-22.04\n"
                "jobs:\n"
                "  test:\n"
                "    <<: [*other, *bad]\n"
            ),
        )
        for wf_text in bad_workflows:
            with self.subTest(bad_wf=wf_text.strip()):
                with tempfile.TemporaryDirectory(prefix="wf_edge_bad_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(wf_text, encoding="utf-8")
                    with self.assertRaises(AssertionError):
                        self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        clean_merge_override = (
            "x-bad: &bad\n"
            "  runs-on: ubuntu-22.04\n"
            "x-good: &good\n"
            "  runs-on: ubuntu-24.04\n"
            "jobs:\n"
            "  child_override_after:\n"
            "    <<: *bad\n"
            "    runs-on: ubuntu-24.04\n"
            "  child_override_before:\n"
            "    runs-on: ubuntu-24.04\n"
            "    <<: *bad\n"
            "  seq_first_wins:\n"
            "    <<: [*good, *bad]\n"
            "  safe_multiline_flow:\n"
            "    runs-on: [\n"
            "      ${{\n"
            "        'self-hosted'\n"
            "      }},\n"
            "      ubuntu-24.04\n"
            "    ]\n"
        )
        with tempfile.TemporaryDirectory(prefix="wf_edge_ok_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(
                clean_merge_override, encoding="utf-8"
            )
            self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        with tempfile.TemporaryDirectory(prefix="wf_action_anchor_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(
                "x-act: &ci.action actions/checkout@v4\n"
                "jobs:\n"
                "  test:\n"
                "    runs-on: ubuntu-24.04\n"
                "    steps:\n"
                "      - uses: *ci.action\n",
                encoding="utf-8",
            )
            self.assertEqual(
                self._collect_workflow_pinned_actions(wf_dir),
                {"actions/checkout"},
            )

    def test_conditional_runs_on_comparison_operands_ignored_and_results_enforced(self):
        """String/input comparison operands in == / != conditions must not trigger
        false positives, while result branches returning ubuntu-22.04 fail."""
        safe_workflows = (
            (
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      os:\n"
                "        default: ubuntu-24.04\n"
                "        options: [ubuntu-24.04, ubuntu-22.04]\n"
                "jobs:\n"
                "  test:\n"
                "    runs-on: ${{ inputs.os == 'ubuntu-22.04' && 'ubuntu-24.04' || 'macos-15' }}\n"
            ),
            (
                "jobs:\n"
                "  test:\n"
                "    runs-on: ${{ inputs.runner != 'ubuntu-22.04' && 'macos-15' || 'ubuntu-24.04' }}\n"
            ),
            (
                "jobs:\n"
                "  test:\n"
                "    runs-on: ${{ 'ubuntu-22.04' == inputs.os && 'ubuntu-24.04' || 'macos-15' }}\n"
            ),
            (
                "jobs:\n"
                "  test:\n"
                "    runs-on: \"${{ inputs.os == 'ubuntu-22.04' && 'ubuntu-24.04' || 'macos-15' }}\"\n"
            ),
            (
                "jobs:\n"
                "  test:\n"
                "    runs-on: self-hosted\n"
            ),
            (
                "jobs:\n"
                "  test:\n"
                "    runs-on: my-custom-macos-runner\n"
            ),
        )
        for wf_text in safe_workflows:
            with self.subTest(safe_wf=wf_text.strip()):
                with tempfile.TemporaryDirectory(prefix="wf_cmp_ok_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(wf_text, encoding="utf-8")
                    self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        bad_workflows = (
            (
                "jobs:\n"
                "  test:\n"
                "    runs-on: ${{ inputs.legacy && 'ubuntu-22.04' || 'ubuntu-24.04' }}\n"
            ),
            (
                "jobs:\n"
                "  test:\n"
                "    runs-on: ${{ matrix.os || 'ubuntu-22.04' }}\n"
            ),
            (
                "jobs:\n"
                "  test:\n"
                "    runs-on: ${{ 'ubuntu-22.04' }}\n"
            ),
            (
                "jobs:\n"
                "  test:\n"
                "    runs-on: ${{ inputs.os == 'ubuntu-22.04' && 'ubuntu-22.04' || 'ubuntu-24.04' }}\n"
            ),
        )
        for wf_text in bad_workflows:
            with self.subTest(bad_wf=wf_text.strip()):
                with tempfile.TemporaryDirectory(prefix="wf_cmp_bad_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(wf_text, encoding="utf-8")
                    with self.assertRaises(AssertionError):
                        self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        # Custom non-hosted runner label and comparison-only 'macos-15' do not emit macos runner dep.
        with tempfile.TemporaryDirectory(prefix="wf_runner_scope_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(
                "jobs:\n"
                "  test:\n"
                "    runs-on: ${{ inputs.os == 'macos-15' && 'my-custom-macos-runner' || 'self-hosted' }}\n",
                encoding="utf-8",
            )
            action_occs, runtime_occs = self._collect_workflow_dep_occurrences(
                wf_dir
            )
            self.assertEqual(action_occs, [])
            self.assertEqual(runtime_occs, [])

    def test_self_hosted_runner_arrays_and_property_names_do_not_emit_hosted_runners(self):
        """Self-hosted runner label arrays containing 'self-hosted' and dotted
        expression property lookups like inputs.macos / matrix.ubuntu must not
        emit hosted-runner occurrences, while actual hosted runners still do."""
        with tempfile.TemporaryDirectory(prefix="wf_self_hosted_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "self.yml").write_text(
                "x-self: &self_win\n"
                "  - self-hosted\n"
                "  - windows\n"
                "  - x64\n"
                "jobs:\n"
                "  win:\n"
                "    runs-on: [self-hosted, windows, x64]\n"
                "  mac:\n"
                "    runs-on:\n"
                "      - self-hosted\n"
                "      - macos\n"
                "      - arm64\n"
                "  lin:\n"
                "    runs-on: [self-hosted, ubuntu, x64]\n"
                "  anchored:\n"
                "    runs-on: *self_win\n"
                "  prop:\n"
                "    runs-on: ${{ inputs.macos && 'custom-runner' || 'self-hosted' }}\n"
                "  mat_prop:\n"
                "    runs-on: ${{ matrix.ubuntu && 'custom-runner' || 'self-hosted' }}\n"
                "  json_self:\n"
                "    runs-on: ${{ fromJSON('[\"self-hosted\", \"windows\", \"x64\"]') }}\n"
                "    steps:\n"
                "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n",
                encoding="utf-8",
            )
            action_occs, runtime_occs = self._collect_workflow_dep_occurrences(
                wf_dir
            )
            self.assertEqual(
                {occ[1] for occ in action_occs}, {"actions/checkout"}
            )
            self.assertEqual(runtime_occs, [])

        for hosted_snippet, expected_pkg, expected_in_runtime in (
            ("runs-on: windows-latest", "windows", False),
            ("runs-on: windows-2025", "windows", False),
            ("runs-on: [ubuntu-24.04]", "ubuntu", True),
            (
                "runs-on: ${{ github.event_name == 'push' && 'windows-latest' || 'self-hosted' }}",
                "windows",
                False,
            ),
            (
                "runs-on: ${{ inputs.use_hosted && 'macos-15' || 'self-hosted' }}",
                "macos",
                False,
            ),
        ):
            with self.subTest(hosted_snippet=hosted_snippet):
                with tempfile.TemporaryDirectory(prefix="wf_hosted_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(
                        f"jobs:\n  test:\n    {hosted_snippet}\n",
                        encoding="utf-8",
                    )
                    action_occs, runtime_occs = (
                        self._collect_workflow_dep_occurrences(wf_dir)
                    )
                    if expected_in_runtime:
                        self.assertIn(expected_pkg, {o[1] for o in runtime_occs})
                    else:
                        self.assertIn(expected_pkg, {o[1] for o in action_occs})

        # Matrix dimension lists and input options containing 'self-hosted'
        # represent distinct job/user choices and must still emit hosted runners.
        for choice_wf, exp_actions, exp_runtimes in (
            (
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        os: [self-hosted, ubuntu-24.04, macos-15]\n"
                "    runs-on: ${{ matrix.os }}\n",
                {"macos"},
                {"ubuntu"},
            ),
            (
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      runner:\n"
                "        options: [self-hosted, ubuntu-24.04, macos-15]\n"
                "jobs:\n"
                "  test:\n"
                "    runs-on: ${{ inputs.runner }}\n",
                {"macos"},
                {"ubuntu"},
            ),
            (
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        os:\n"
                "          - [self-hosted, windows, x64]\n"
                "          - ubuntu-24.04\n"
                "    runs-on: ${{ matrix.os }}\n",
                set(),
                {"ubuntu"},
            ),
            (
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        include:\n"
                "          - os: [self-hosted, windows, x64]\n"
                "          - os: ubuntu-24.04\n"
                "    runs-on: ${{ matrix.os }}\n",
                set(),
                {"ubuntu"},
            ),
            (
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      runner:\n"
                "        default: [self-hosted, windows, x64]\n"
                "jobs:\n"
                "  test:\n"
                "    runs-on: ${{ inputs.runner }}\n",
                set(),
                set(),
            ),
        ):
            with self.subTest(choice_wf=choice_wf.strip()):
                with tempfile.TemporaryDirectory(prefix="wf_choice_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(choice_wf, encoding="utf-8")
                    action_occs, runtime_occs = (
                        self._collect_workflow_dep_occurrences(wf_dir)
                    )
                    self.assertEqual({o[1] for o in action_occs}, exp_actions)
                    self.assertEqual({o[1] for o in runtime_occs}, exp_runtimes)

    def test_matrix_fromjson_runner_extraction(self):
        """fromJSON(...) payloads in strategy.matrix are parsed along remaining
        matrix.* path segments so deprecated runners are caught while sibling
        keys and unrelated dynamic fromJSON expressions do not false-positive."""
        def _nest_fmt(expr: str, depth: int) -> str:
            for _ in range(depth):
                expr = f"format('{{0}}', {expr})"
            return expr

        def _nest_tpl(expr: str, depth: int) -> str:
            for _ in range(depth):
                expr = f"format({expr})"
            return expr

        bad_workflows = (
            (
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        target: ${{ fromJSON('[{\"runner\":\"ubuntu-22.04\",\"cache\":\"ubuntu-24.04\"}]') }}\n"
                "    runs-on: ${{ matrix.target.runner }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix: ${{ fromJSON('{\"target\":[{\"runner\":\"ubuntu-22.04\"}]}') }}\n"
                "    runs-on: ${{ matrix.target.runner }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        target: ${{ fromJSON(inputs.targets || '[{\"runner\":\"ubuntu-22.04\"}]') }}\n"
                "    runs-on: ${{ matrix.target.runner }}\n"
            ),
            (
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      targets:\n"
                "        default: '[{\"runner\":\"ubuntu-22.04\"}]'\n"
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        target: ${{ fromJSON(inputs.targets) }}\n"
                "    runs-on: ${{ matrix.target.runner }}\n"
            ),
            (
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      ver:\n"
                "        default: '22.04'\n"
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        target: ${{ fromJSON(format('[{{\"runner\":\"ubuntu-{0}\"}}]', inputs.ver)) }}\n"
                "    runs-on: ${{ matrix.target.runner }}\n"
            ),
            (
                "on:\n"
                "  workflow_call:\n"
                "    inputs:\n"
                "      version:\n"
                "        default: '24.04'\n"
                "jobs:\n"
                "  build:\n"
                "    runs-on: ubuntu-${{ fromJSON(inputs.version) }}\n"
            ),
            (
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      version:\n"
                "        default: '24.04'\n"
                "jobs:\n"
                "  build:\n"
                "    runs-on: ubuntu-${{ fromJSON(inputs.version) }}\n"
            ),
            (
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      runner-labels:\n"
                "        options:\n"
                "          - '[\"ubuntu-22.04\"]'\n"
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON(inputs['runner-labels'] || '[\"ubuntu-24.04\"]') }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        target-cfg: '[{\"runner\":\"ubuntu-22.04\"}]'\n"
                "    runs-on: ${{ fromJSON(matrix['target-cfg'] || '[{\"runner\":\"ubuntu-24.04\"}]') }}\n"
            ),
            (
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      ver:\n"
                "        default: '24.04'\n"
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON(inputs.use_fmt && format('[\"ubuntu-{0}\"]', inputs.ver) || '[\"ubuntu-22.04\"]') }}\n"
            ),
            (
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      ver:\n"
                "        default: '22.04'\n"
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ inputs.note == 'bad fromJSON(' && fromJSON(format('[\"ubuntu-{0}\"]', inputs.ver)) }}\n"
            ),
            (
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      ver:\n"
                "        default: '24.04'\n"
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        target: ${{ fromJSON(format('[{{\"runner\":\"ubuntu-{0}\"}}]', inputs.ver) || '[{\"runner\":\"ubuntu-22.04\"}]') }}\n"
                "    runs-on: ${{ matrix.target.runner }}\n"
            ),
            (
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      ver:\n"
                "        default: '22.04'\n"
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON(inputs.note == 'bad format(' && format('[\"ubuntu-{0}\"]', inputs.ver)) }}\n"
            ),
            (
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      ver:\n"
                "        default: '22.04'\n"
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON(inputs.note == \"bad format(\" && format('[\"ubuntu-{0}\"]', inputs.ver)) }}\n"
            ),
            (
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      ver:\n"
                "        default: '22.04'\n"
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON(my_format('x') || format('[\"ubuntu-{0}\"]', inputs.ver)) }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: \"${{ fromJSON(format('[\\\"{0}\\\"]', format('ubuntu-{0}', '22.04'))) }}\"\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: \"${{ fromJSON(format(format('[\\\"{0}\\\"]', 'ubuntu-22.04'))) }}\"\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: \"${{ fromJSON(format(unknown_fn(format('[\\\"{0}\\\"]', 'ubuntu-22.04')))) }}\"\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: \"${{ fromJSON(format(unknown_fn('x'), format('[\\\"ubuntu-{0}\\\"]', '22.04'))) }}\"\n"
            ),
            (
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      custom:\n"
                "        default: \"\"\n"
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON(format('[\"{0}\"]', format('{0}', inputs.custom) || 'ubuntu-22.04')) }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON(format(format('{0}', '[\"{0}\"]') && '[\"ubuntu-22.04\"]', 'ubuntu-24.04')) }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON(format('[\"{0}\"]', format('{0}', format('{0}', format('{0}', format('{0}-{1}', 'ubuntu', '22.04')))))) }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        target: ${{ fromJSON(format('[{{\"runner\":\"{0}\"}}]', format('{0}', format('{0}', format('{0}', format('{0}-{1}', 'ubuntu', '22.04')))))) }}\n"
                "    runs-on: ${{ matrix.target.runner }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON(format('[\"{0}\"]', format('{0}', format('{0}', format('{0}', format('{0}{1}-{2}', 'ub', 'untu', '22.04')))))) }}\n"
            ),
            (
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      os:\n"
                "        default: '22.04'\n"
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON(format('[\"{0}\"]', format('{0}', format('{0}', format('{0}', format('ubuntu-{0}', inputs.os)))))) }}\n"
            ),
            (
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      os:\n"
                "        default: '24.04'\n"
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON(format('[\"{0}\"]', "
                + _nest_fmt("format('ubuntu-{0}', inputs.os)", 16)
                + ")) }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON(format('[\"{0}{1}-{2}\"]', "
                + _nest_fmt("'ub'", 4)
                + ", 'untu', '22.04')) }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON(format('[\"{0}-{1}\"]', format('{0}{1}', "
                + _nest_fmt("'ub'", 3)
                + ", 'untu'), '22.04')) }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON(format('[\"{0}{1}-{2}\"]', 'ub', "
                + _nest_fmt("'untu'", 4)
                + ", '22.04')) }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON(format('[\"{0}-{1}\"]', 'ubuntu', "
                + _nest_fmt("'22.04'", 4)
                + ")) }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON(format("
                + _nest_fmt("'[\"ubuntu-{0}\"]'", 4)
                + ", '22.04')) }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON(format("
                + _nest_fmt("'[\"ubuntu-{0}\"]'", 5)
                + " || '[\"macos-15\"]', '22.04')) }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON(format("
                + _nest_tpl("'[\"ubuntu-22.04\"]'", 5)
                + ")) }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON(format("
                + _nest_fmt("'[\"ubuntu-{0}\"]'", 16)
                + ", '22.04')) }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON(format("
                + _nest_fmt("'[\"ubuntu-{0}\"]'", 16)
                + " || '[\"macos-15\"]', '22.04')) }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON(format("
                + _nest_tpl("'[\"ubuntu-22.04\"]'", 16)
                + " || '[\"macos-15\"]')) }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON(format('[\"{0}{1}-{2}\"]', "
                + _nest_fmt("'ub'", 16)
                + ", 'untu', '22.04')) }}\n"
            ),
            (
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      tpl:\n"
                "        default: '\"{0}-{1}\"'\n"
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON(format(inputs.tpl, 'ubuntu', '22.04')) }}\n"
            ),
            (
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      tpl:\n"
                "        default: '\"ubuntu-{0}\"'\n"
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON(format(inputs['tpl'] || '\"macos-{0}\"', '22.04')) }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ inputs.self_hosted && fromJSON('[\"self-hosted\", \"linux\"]') || 'ubuntu-22.04' }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ inputs.use_json && fromJSON('[\"ubuntu-24.04\"]') || 'ubuntu-22.04' }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: ubuntu-${{ fromJSON('\"22.04\"') }}\n"
            ),
            (
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      os:\n"
                "        default: ubuntu-22.04\n"
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ inputs.os }}-${{ fromJSON('\"x64\"') }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        base: [ubuntu-22.04]\n"
                "    runs-on: ${{ matrix.base }}-${{ fromJSON('\"x64\"') }}\n"
            ),
            (
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      arch:\n"
                "        default: x64\n"
                "jobs:\n"
                "  build:\n"
                "    runs-on: ubuntu-22.04-${{ inputs.arch }}-${{ fromJSON('\"x64\"') }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: ubuntu-${{ fromJSON(needs.prep.outputs.ver) }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: ubuntu-22.04-${{ fromJSON(inputs.suffix) }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON('\"ubuntu\"') }}-${{ fromJSON('\"22.04\"') }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON('[\"ubuntu\", \"macos\"]') }}-${{ fromJSON('[\"22.04\", \"15\"]') }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix: ${{ fromJSON('{\"include\": [{\"os\": [\"self-hosted\", \"windows\"]}, {\"os\": \"ubuntu-22.04\"}]}') }}\n"
                "    runs-on: ${{ matrix.os }}\n"
            ),
        )
        for wf_text in bad_workflows:
            with self.subTest(bad_wf=wf_text.strip()):
                with tempfile.TemporaryDirectory(prefix="wf_fj_bad_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(wf_text, encoding="utf-8")
                    with self.assertRaises(AssertionError):
                        self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        clean_workflows = (
            (
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        target: ${{ fromJSON('[{\"runner\":\"ubuntu-24.04\",\"cache\":\"ubuntu-22.04\"}]') }}\n"
                "    runs-on: ${{ matrix.target.runner }}\n"
            ),
            (
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      targets:\n"
                "        default: '[{\"runner\":\"ubuntu-24.04\",\"cache\":\"ubuntu-22.04\"}]'\n"
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        target: ${{ fromJSON(inputs.targets) }}\n"
                "    runs-on: ${{ matrix.target.runner }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: ubuntu-${{ fromJSON('\"24.04\"') }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        target: ${{ fromJSON(needs.prep.outputs.targets) }}\n"
                "    runs-on: ${{ matrix.target.runner }}\n"
            ),
            (
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      ver:\n"
                "        default: '15'\n"
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        target: ${{ fromJSON(format('[{{\"runner\":\"macos-{0}\",\"cache\":\"ubuntu-22.04\"}}]', inputs.ver)) }}\n"
                "    runs-on: ${{ matrix.target.runner }}\n"
            ),
            (
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      ver:\n"
                "        default: '15'\n"
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        target: ${{ fromJSON(inputs.use_fmt && format('[{{\"runner\":\"macos-{0}\",\"cache\":\"ubuntu-22.04\"}}]', inputs.ver) || '[{\"runner\":\"ubuntu-24.04\",\"cache\":\"ubuntu-22.04\"}]') }}\n"
                "    runs-on: ${{ matrix.target.runner }}\n"
            ),
            (
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      ver:\n"
                "        default: '15'\n"
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON(inputs.note == 'bad format(' && format('[\"macos-{0}\"]', inputs.ver)) }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ inputs.note == 'fromJSON(ubuntu-22.04)' && 'ubuntu-24.04' }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: \"${{ fromJSON(format('[\\\"{0}\\\"]', format('ubuntu-{0}', '24.04'))) }}\"\n"
            ),
            (
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      custom:\n"
                "        default: ubuntu-24.04\n"
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON(format('[\"{0}\"]', format('{0}', inputs.custom) || 'ubuntu-24.04')) }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON(format(format('{0}', '[\"{0}\"]') && '[\"ubuntu-24.04\"]', 'ubuntu-24.04')) }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON(format('[\"{0}\"]', format('{0}', format('{0}', format('{0}-{1}', 'ubuntu', '24.04'))))) }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON(format('[\"{0}\"]', format('{0}', format('{0}', format('{0}', format('{0}-{1}', 'macos', '15')))))) }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        target: ${{ fromJSON(format('[{{\"runner\":\"{0}\",\"cache\":\"ubuntu-22.04\",\"other\":\"ubuntu-24.04\"}}]', format('{0}', format('{0}', format('{0}', format('{0}-{1}', 'macos', '15')))))) }}\n"
                "    runs-on: ${{ matrix.target.runner }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        target: ${{ fromJSON(format('[{{\"runner\":\"ubuntu-24.04\",\"cache\":\"{0}\"}}]', format('{0}', format('{0}', format('{0}', format('{0}-{1}', 'ubuntu', '22.04')))))) }}\n"
                "    runs-on: ${{ matrix.target.runner }}\n"
            ),
            (
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      tpl:\n"
                "        default: '\"{0}-{1}\"'\n"
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON(format(inputs.tpl, 'ubuntu', '24.04')) }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ inputs['runner-labels'] == 'ubuntu-22.04' && 'ubuntu-24.04' || 'macos-15' }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON('[\"ubuntu\", \"macos\"]') }}-${{ fromJSON('[\"24.04\", \"15\"]') }}\n"
            ),
            (
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      os:\n"
                "        default: '15'\n"
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON(format('[\"{0}\"]', format('{0}', format('{0}', format('{0}', format('macos-{0}', inputs.os)))))) }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        target: ${{ fromJSON(format('[{{\"runner\":\"ubuntu-24.04\",\"cache\":\"{0}\"}}]', "
                + _nest_fmt("'ubuntu-22.04'", 16)
                + ")) }}\n"
                "    runs-on: ${{ matrix.target.runner }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        target: ${{ fromJSON(format('[{{\"runner\":\"ubuntu-24.04\",\"cache\":\"{0}\"}}]', format("
                + _nest_fmt("'x'", 16)
                + ", '22.04'))) }}\n"
                "    runs-on: ${{ matrix.target.runner }}\n"
            ),
            (
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ fromJSON(format("
                + _nest_fmt("'[\"macos-{0}\"]'", 5)
                + ", '15')) }}\n"
            ),
        )
        for wf_text in clean_workflows:
            with self.subTest(clean_wf=wf_text.strip()):
                with tempfile.TemporaryDirectory(prefix="wf_fj_ok_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(wf_text, encoding="utf-8")
                    self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        # Matrix fromJSON('{"include": ...}') handles self-hosted vs hosted entries accurately.
        with tempfile.TemporaryDirectory(prefix="wf_fj_inc_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix: ${{ fromJSON('{\"include\": [{\"os\": [\"self-hosted\", \"windows\"]}, {\"os\": \"macos-15\"}]}') }}\n"
                "    runs-on: ${{ matrix.os }}\n",
                encoding="utf-8",
            )
            action_occs, runtime_occs = self._collect_workflow_dep_occurrences(
                wf_dir
            )
            self.assertEqual({o[1] for o in action_occs}, {"macos"})
            self.assertEqual(runtime_occs, [])

        # Large 20x20 multi-fromJSON templates stay bounded and still catch ubuntu-22.04.
        twenty_a = json.dumps([f"img-{i}" for i in range(19)] + ["ubuntu-22.04"])
        twenty_b = json.dumps([f"arch-{j}" for j in range(20)])
        with tempfile.TemporaryDirectory(prefix="wf_fj_20x20_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(
                f"jobs:\n  build:\n    runs-on: ${{{{ fromJSON('{twenty_a}') }}}}-${{{{ fromJSON('{twenty_b}') }}}}\n",
                encoding="utf-8",
            )
            with self.assertRaises(AssertionError):
                self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        # Deduplicate before cap (64 duplicates + 22.04) and overflow stub on >64 unique values.
        dup64_json = json.dumps(["24.04"] * 64 + ["22.04"])
        uniq65_json = json.dumps([f"24.04-{i}" for i in range(64)] + ["22.04"])
        for case_name, payload in (("dup64", dup64_json), ("uniq65", uniq65_json)):
            with self.subTest(case=case_name):
                with tempfile.TemporaryDirectory(prefix="wf_fj_cap_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(
                        f"jobs:\n  build:\n    runs-on: ubuntu-${{{{ fromJSON('{payload}') }}}}\n",
                        encoding="utf-8",
                    )
                    with self.assertRaises(AssertionError):
                        self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        # Two-segment composite overflow emits per-option prefix stubs (catching ubuntu-${{ ... }})
        # without false positives on non-ubuntu prefixes.
        ver33_json = json.dumps([f"24.04-{i}" for i in range(32)] + ["22.04"])
        with tempfile.TemporaryDirectory(prefix="wf_fj_2seg_bad_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(
                f"jobs:\n  build:\n    runs-on: ${{{{ fromJSON('[\"ubuntu\", \"macos\"]') }}}}-${{{{ fromJSON('{ver33_json}') }}}}\n",
                encoding="utf-8",
            )
            with self.assertRaises(AssertionError):
                self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        with tempfile.TemporaryDirectory(prefix="wf_fj_2seg_ok_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(
                f"jobs:\n  build:\n    runs-on: ${{{{ fromJSON('[\"macos\", \"windows\"]') }}}}-${{{{ fromJSON('{ver33_json}') }}}}\n",
                encoding="utf-8",
            )
            self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        # Truncated segment 0 (>64 options with trailing ubuntu) combined with a literal -22.04
        # suffix must be caught, while -24.04 remains clean, plus the mirrored ubuntu-${{ ... }}.
        seg0_trunc_ubuntu = json.dumps([f"macos-{i}" for i in range(64)] + ["ubuntu"])
        with tempfile.TemporaryDirectory(prefix="wf_fj_trunc_lit_bad_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(
                f"jobs:\n  build:\n    runs-on: ${{{{ fromJSON('{seg0_trunc_ubuntu}') }}}}-22.04\n",
                encoding="utf-8",
            )
            with self.assertRaises(AssertionError):
                self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        with tempfile.TemporaryDirectory(prefix="wf_fj_trunc_lit_ok_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(
                f"jobs:\n  build:\n    runs-on: ${{{{ fromJSON('{seg0_trunc_ubuntu}') }}}}-24.04\n",
                encoding="utf-8",
            )
            self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        seg1_trunc_ver = json.dumps([str(i) for i in range(64)] + ["22.04"])
        with tempfile.TemporaryDirectory(prefix="wf_fj_trunc_mirror_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(
                f"jobs:\n  build:\n    runs-on: ubuntu-${{{{ fromJSON('{seg1_trunc_ver}') }}}}\n",
                encoding="utf-8",
            )
            with self.assertRaises(AssertionError):
                self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        # 3-segment overflow where middle non-truncated segment precedes literal -22.04 suffix.
        seg1_mid_33 = json.dumps([f"macos-{i}" for i in range(32)] + ["ubuntu"])
        with tempfile.TemporaryDirectory(prefix="wf_fj_3seg_lit_bad_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(
                "jobs:\n  build:\n    runs-on: ${{ fromJSON('[\"\", \"self-hosted-\"]') }}${{ fromJSON('"
                + seg1_mid_33
                + "') }}-22.04\n",
                encoding="utf-8",
            )
            with self.assertRaises(AssertionError):
                self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        with tempfile.TemporaryDirectory(prefix="wf_fj_3seg_lit_ok_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(
                "jobs:\n  build:\n    runs-on: ${{ fromJSON('[\"\", \"self-hosted-\"]') }}${{ fromJSON('"
                + seg1_mid_33
                + "') }}-24.04\n",
                encoding="utf-8",
            )
            self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        # 3- and 4-segment overflows with ubuntu + optional empty/dash separator + -22.04/22.04
        # catch all deprecated variants while keeping safe -24.04 controls clean.
        ub_a10 = json.dumps(["ubuntu"] + [f"x-{i}" for i in range(9)])
        sep_b10 = json.dumps(["", "-a"] + [f"-b{i}" for i in range(8)])
        sep_dash10 = json.dumps(["", "-"] + [f"-b{i}" for i in range(8)])
        ver_c10_bad = json.dumps(["-22.04"] + [f"-24.{i}" for i in range(9)])
        ver_c10_num_bad = json.dumps(["22.04"] + [f"24.{i}" for i in range(9)])
        ver_c10_ok = json.dumps(["-24.04"] + [f"-24.{i}" for i in range(9)])
        for bad_dyn_wf in (
            "jobs:\n  b:\n    runs-on: \"${{ fromJSON('" + ub_a10 + "') }}${{ fromJSON('" + sep_b10 + "') }}-22.04\"\n",
            "jobs:\n  b:\n    runs-on: \"ubuntu${{ fromJSON('" + sep_b10 + "') }}${{ fromJSON('" + ver_c10_bad + "') }}\"\n",
            "jobs:\n  b:\n    runs-on: \"${{ fromJSON('" + ub_a10 + "') }}${{ fromJSON('" + sep_dash10 + "') }}${{ fromJSON('" + ver_c10_num_bad + "') }}\"\n",
        ):
            with self.subTest(bad_dyn_wf=bad_dyn_wf.strip()):
                with tempfile.TemporaryDirectory(prefix="wf_fj_dyn_bad_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(bad_dyn_wf, encoding="utf-8")
                    with self.assertRaises(AssertionError):
                        self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        for ok_dyn_wf in (
            "jobs:\n  b:\n    runs-on: \"${{ fromJSON('" + ub_a10 + "') }}${{ fromJSON('" + sep_b10 + "') }}-24.04\"\n",
            "jobs:\n  b:\n    runs-on: \"ubuntu${{ fromJSON('" + sep_b10 + "') }}${{ fromJSON('" + ver_c10_ok + "') }}\"\n",
        ):
            with self.subTest(ok_dyn_wf=ok_dyn_wf.strip()):
                with tempfile.TemporaryDirectory(prefix="wf_fj_dyn_ok_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(ok_dyn_wf, encoding="utf-8")
                    self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        # Deep 20-level nested format(...) calls terminate rapidly without exponential blowup.
        for label, wf_deep in (
            (
                "tpl_20",
                "jobs:\n  b:\n    runs-on: ${{ fromJSON("
                + _nest_tpl("'[\"macos-15\"]'", 20)
                + ") }}\n",
            ),
            (
                "val_20",
                "jobs:\n  b:\n    runs-on: ${{ fromJSON(format('[\"{0}\"]', "
                + _nest_fmt("'macos-15'", 20)
                + ")) }}\n",
            ),
        ):
            with self.subTest(deep_timing=label):
                with tempfile.TemporaryDirectory(prefix="wf_fj_20deep_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(wf_deep, encoding="utf-8")
                    deep_stats: dict[str, int] = {}
                    t_start = time.monotonic()
                    with self.assertRaises(AssertionError):
                        self._assert_no_deprecated_ubuntu_22_04(
                            wf_dir, _work_stats=deep_stats
                        )
                    self.assertLess(time.monotonic() - t_start, 10.0)
                    self.assertGreater(
                        deep_stats.get("format_depth_truncated", 0), 0
                    )
                    self.assertGreater(deep_stats.get("format_calls", 0), 0)
                    self.assertLessEqual(
                        deep_stats.get("format_max_cands", 0), 64
                    )

        dt_tpl = [False]
        vals_tpl, spans_tpl = self._expand_gh_expr_format_calls(
            _nest_tpl("'[\"macos-15\"]'", 18),
            _depth_truncated=dt_tpl,
        )
        self.assertEqual((vals_tpl, spans_tpl, dt_tpl), ([], [], [True]))
        vals_val, _spans_val = self._expand_gh_expr_format_calls(
            _nest_fmt("'macos-15'", 18),
        )
        self.assertIn("ubuntu-${{ format_depth_cap }}", vals_val)

    def test_predicate_only_inputs_not_collected_as_runners(self):
        """Inputs referenced only inside boolean predicates (startsWith, contains,
        endsWith, ==, !=) are not collected as runner values, while value-position
        inputs still are."""
        clean_workflow = (
            "on:\n"
            "  workflow_dispatch:\n"
            "    inputs:\n"
            "      image:\n"
            "        default: ubuntu-22.04\n"
            "        options: [ubuntu-22.04, ubuntu-24.04]\n"
            "jobs:\n"
            "  a:\n"
            "    runs-on: ${{ startsWith(inputs.image, 'ubuntu') && 'ubuntu-24.04' || 'macos-15' }}\n"
            "  b:\n"
            "    runs-on: ${{ contains(inputs.image, 'ubuntu-22.04') && 'ubuntu-24.04' || 'macos-15' }}\n"
            "  c:\n"
            "    runs-on: ${{ endsWith(inputs.image, '22.04') && 'ubuntu-24.04' || 'macos-15' }}\n"
        )
        with tempfile.TemporaryDirectory(prefix="wf_pred_ok_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(clean_workflow, encoding="utf-8")
            self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        bad_workflow = (
            "on:\n"
            "  workflow_dispatch:\n"
            "    inputs:\n"
            "      image:\n"
            "        default: ubuntu-24.04\n"
            "      runner:\n"
            "        default: ubuntu-22.04\n"
            "jobs:\n"
            "  a:\n"
            "    runs-on: ${{ startsWith(inputs.image, 'ubuntu') && inputs.runner || 'macos-15' }}\n"
        )
        with tempfile.TemporaryDirectory(prefix="wf_pred_bad_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(bad_workflow, encoding="utf-8")
            with self.assertRaises(AssertionError):
                self._assert_no_deprecated_ubuntu_22_04(wf_dir)

    def test_fromjson_indexed_array_detects_hosted_runner_and_blocks_windows_disable(
        self,
    ):
        """Indexing and chained .prop accessors after fromJSON(...) keep decoded
        elements attached so hosted runners mixed with self-hosted are counted."""
        renovate_data = json.loads(
            TestRenovateRuntimePins._RENOVATE_PATH.read_text(encoding="utf-8")
        )
        ren_tester = TestRenovateRuntimePins()
        disable_win_rule = {
            "matchManagers": ["github-actions"],
            "matchPackageNames": ["windows"],
            "enabled": False,
        }
        baseline_steps = (
            "    steps:\n"
            "      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd\n"
            "      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0\n"
            "        with:\n"
            "          python-version: '3.13'\n"
        )

        for label, runner_expr in (
            ("dynamic_input", "fromJSON('[\"self-hosted\", \"windows-2025\"]')[inputs.idx]"),
            ("literal_1", "fromJSON('[\"self-hosted\", \"windows-2025\"]')[1]"),
            ("dot_prop_literal_1", "fromJSON('{\"r\":[\"self-hosted\",\"windows-2025\"]}').r[1]"),
            ("dot_prop_dynamic", "fromJSON('{\"r\":[\"self-hosted\",\"windows-2025\"]}').r[inputs.idx]"),
            ("chained_dot_props", "fromJSON('{\"a\":{\"b\":\"windows-2025\"}}').a.b"),
        ):
            wf = (
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      idx:\n"
                "        default: '0'\n"
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        runner:\n"
                f"          - ${{{{ {runner_expr} }}}}\n"
                "    runs-on: ${{ matrix.runner }}\n"
                + baseline_steps
            )
            with self.subTest(index_case=label):
                scalars = self._collect_workflow_runs_on_scalars(
                    wf, skip_self_hosted_arrays=True
                )
                self.assertIn("windows-2025", [s for _ln, s in scalars])
                with tempfile.TemporaryDirectory(prefix="wf_fj_idx_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(wf, encoding="utf-8")
                    # Non-vacuous baseline: clean renovate_data must pass first.
                    ren_tester._assert_runtime_pins_disabled(
                        renovate_data, workflows_dir=wf_dir
                    )
                    mutated = copy.deepcopy(renovate_data)
                    mutated["packageRules"].append(disable_win_rule)
                    with self.assertRaisesRegex(AssertionError, r"windows"):
                        ren_tester._assert_runtime_pins_disabled(
                            mutated, workflows_dir=wf_dir
                        )

        # Literal index [0] and sibling property `.s` pick ONLY 'self-hosted'
        # (no windows-2025 counted, and disable_win_rule passes cleanly).
        for label, self_hosted_expr in (
            ("literal_0", "fromJSON('[\"self-hosted\", \"windows-2025\"]')[0]"),
            ("dot_prop_sibling", "fromJSON('{\"r\":\"windows-2025\",\"s\":\"self-hosted\"}').s"),
        ):
            wf_sh = (
                "jobs:\n"
                "  build:\n"
                f"    runs-on: ${{{{ {self_hosted_expr} }}}}\n"
                + baseline_steps
            )
            with self.subTest(self_hosted_only=label):
                scalars_sh = self._collect_workflow_runs_on_scalars(
                    wf_sh, skip_self_hosted_arrays=True
                )
                self.assertNotIn("windows-2025", [s for _ln, s in scalars_sh])
                with tempfile.TemporaryDirectory(prefix="wf_fj_sh_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(wf_sh, encoding="utf-8")
                    mutated = copy.deepcopy(renovate_data)
                    mutated["packageRules"].append(disable_win_rule)
                    ren_tester._assert_runtime_pins_disabled(
                        mutated, workflows_dir=wf_dir
                    )

        # Strict O(n) unmatched-delimiter scan in _strip_expr_comparison_operands.
        many_unmatched = "${{ " + ("a == (" * 5000) + " }}"
        scan_steps = [0]
        t0 = time.monotonic()
        self._strip_expr_comparison_operands(
            many_unmatched, _scan_steps=scan_steps
        )
        self.assertGreater(scan_steps[0], 0)
        self.assertLessEqual(scan_steps[0], 4 * len(many_unmatched))
        self.assertLess(time.monotonic() - t0, 5.0)

    def test_predicate_contains_fromjson_and_comparison_format_not_promoted_as_runners(
        self,
    ):
        """fromJSON(...) inside contains(...) and format(...) used only as
        comparison operands are not promoted to runner candidates, while
        value-branch fromJSON/format calls are still enforced."""
        clean_workflow = (
            "on:\n"
            "  workflow_dispatch:\n"
            "    inputs:\n"
            "      old:\n"
            "        default: ubuntu-24.04\n"
            "      os:\n"
            "        default: ubuntu-24.04\n"
            "jobs:\n"
            "  a:\n"
            "    runs-on: ${{ contains(fromJSON('[\"ubuntu-22.04\"]'), inputs.old) && 'ubuntu-24.04' || 'macos-15' }}\n"
            "  b:\n"
            "    runs-on: ${{ inputs.os == format('ubuntu-{0}', '22.04') && 'ubuntu-24.04' || 'macos-15' }}\n"
            "  c:\n"
            "    runs-on: ${{ inputs.os == format('ubuntu-22.04') && 'ubuntu-24.04' || 'macos-15' }}\n"
            "  d:\n"
            "    runs-on: ${{ format('ubuntu-{0}', '22.04') == inputs.os && 'ubuntu-24.04' || 'macos-15' }}\n"
            "  e:\n"
            "    runs-on: ${{ fromJSON(format('[\"{0}\"]', inputs.os == 'ubuntu-22.04' && 'ubuntu-24.04' || 'macos-15')) }}\n"
        )
        with tempfile.TemporaryDirectory(prefix="wf_pred_fj_ok_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(clean_workflow, encoding="utf-8")
            self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        for label, bad_wf in (
            (
                "value_branch_fromjson",
                "jobs:\n  a:\n    runs-on: ${{ inputs.flag && fromJSON('[\"ubuntu-22.04\"]') || 'ubuntu-24.04' }}\n",
            ),
            (
                "value_branch_format",
                "jobs:\n  a:\n    runs-on: ${{ inputs.flag && format('ubuntu-{0}', '22.04') || 'macos-15' }}\n",
            ),
            (
                "quoted_cmp_then_fromjson_format",
                "on:\n  workflow_dispatch:\n    inputs:\n      ver:\n        default: '22.04'\n"
                "jobs:\n  a:\n    runs-on: ${{ inputs.note == 'bad fromJSON(' && fromJSON(format('[\"ubuntu-{0}\"]', inputs.ver)) }}\n",
            ),
        ):
            with self.subTest(bad_case=label):
                with tempfile.TemporaryDirectory(prefix="wf_pred_fj_bad_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(bad_wf, encoding="utf-8")
                    with self.assertRaises(AssertionError):
                        self._assert_no_deprecated_ubuntu_22_04(wf_dir)

    def test_fromjson_format_unquoted_cap_blowup_and_combo_overflow_guards(self):
        """Unquoted format_depth_cap alongside a fallback fails closed, repeated
        placeholder expansion stays bounded below depth 16, and >64 combo
        cross-products prioritize risky runner options without false positives."""
        def _nest_val(inner: str, depth: int) -> str:
            expr = inner
            for _ in range(depth):
                expr = f"format('{{0}}', {expr})"
            return expr

        # (a) Unquoted cap_tok alongside valid fallback `|| '"macos-15"'` must
        # fail closed, while valid JSON containing cap_tok in a sibling key
        # (matrix.cache) stays isolated.
        for label, wf_cap in (
            (
                "outer_or_fallback",
                "jobs:\n  b:\n    runs-on: ${{ fromJSON(format('{0}', "
                + _nest_val("'\"ubuntu-22.04\"'", 17)
                + ") || '\"macos-15\"') }}\n",
            ),
            (
                "inner_arg_or_fallback",
                "jobs:\n  b:\n    runs-on: ${{ fromJSON(format('{0}', "
                + _nest_val("'\"ubuntu-22.04\"'", 17)
                + " || '\"macos-15\"')) }}\n",
            ),
            (
                "array_or_fallback",
                "jobs:\n  b:\n    runs-on: ${{ fromJSON(format('{0}', "
                + _nest_val("'[\"ubuntu-22.04\"]'", 17)
                + ") || '[\"macos-15\"]') }}\n",
            ),
        ):
            with self.subTest(unquoted_cap=label):
                with tempfile.TemporaryDirectory(prefix="wf_fj_ucap_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(wf_cap, encoding="utf-8")
                    with self.assertRaises(AssertionError):
                        self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        # (b) 15-deep repeated-placeholder blowup (8^15) completes fast without
        # allocating gigabytes and fails closed.
        blowup_expr = "'ubuntu-22.04'"
        for _ in range(15):
            blowup_expr = f"format('{{0}}{{0}}{{0}}{{0}}{{0}}{{0}}{{0}}{{0}}', {blowup_expr})"
        vals_blowup, _spans_blowup = self._expand_gh_expr_format_calls(
            blowup_expr
        )
        self.assertTrue(vals_blowup)
        self.assertLessEqual(len(vals_blowup), 64)
        for cand_blowup in vals_blowup:
            self.assertLessEqual(len(cand_blowup), self._FORMAT_MAX_RESULT_LEN)
        wf_blowup = f"jobs:\n  b:\n    runs-on: ${{{{ fromJSON({blowup_expr}) }}}}\n"
        with tempfile.TemporaryDirectory(prefix="wf_fj_blowup_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(wf_blowup, encoding="utf-8")
            blowup_stats: dict[str, int] = {}
            t0 = time.monotonic()
            with self.assertRaises(AssertionError):
                self._assert_no_deprecated_ubuntu_22_04(
                    wf_dir, _work_stats=blowup_stats
                )
            self.assertLess(time.monotonic() - t0, 5.0)
            self.assertGreater(
                blowup_stats.get("format_result_len_capped", 0), 0
            )
            self.assertGreater(blowup_stats.get("format_calls", 0), 0)
            self.assertLessEqual(blowup_stats.get("format_max_cands", 0), 64)
            self.assertLessEqual(
                blowup_stats.get("format_max_result_len", 0),
                self._FORMAT_MAX_RESULT_LEN,
            )

        # (c) 5x16 combo overflow (80 > 64) still catches trailing 'ubuntu' + '22.04',
        # and 3-arg 9x8x1 combo overflow preserves trailing '.04' suffix on all
        # 64 prioritized prefixes, while 8x10 / 9x8x1 pure macos controls pass.
        ver_or = " || ".join([f"'v{i}'" for i in range(15)] + ["'22.04'"])
        wf_combo_bad = (
            "on:\n"
            "  workflow_dispatch:\n"
            "    inputs:\n"
            "      os:\n"
            "        options: [m0, m1, m2, m3, ubuntu]\n"
            "jobs:\n"
            "  b:\n"
            f"    runs-on: ${{{{ fromJSON(format('[\"{{0}}-{{1}}\"]', inputs.os, {ver_or})) }}}}\n"
        )
        with tempfile.TemporaryDirectory(prefix="wf_fj_combo_bad_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(wf_combo_bad, encoding="utf-8")
            with self.assertRaises(AssertionError):
                self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        mac_ver_or = " || ".join(f"'{14 + i}'" for i in range(10))
        wf_combo_ok = (
            "on:\n"
            "  workflow_dispatch:\n"
            "    inputs:\n"
            "      os:\n"
            "        options: [m0, m1, m2, m3, m4, m5, m6, m7]\n"
            "jobs:\n"
            "  b:\n"
            f"    runs-on: ${{{{ fromJSON(format('[\"{{0}}-{{1}}\"]', inputs.os, {mac_ver_or})) }}}}\n"
        )
        with tempfile.TemporaryDirectory(prefix="wf_fj_combo_ok_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(wf_combo_ok, encoding="utf-8")
            self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        opts_3a = " || ".join(["'ub'"] + [f"'x{i}'" for i in range(8)])
        opts_3b = " || ".join([f"'y{i}'" for i in range(7)] + ["'untu-22'"])
        wf_3arg_bad = (
            "jobs:\n"
            "  b:\n"
            f"    runs-on: ${{{{ fromJSON(format('[\"{{0}}{{1}}{{2}}\"]', {opts_3a}, {opts_3b}, '.04')) }}}}\n"
        )
        with tempfile.TemporaryDirectory(prefix="wf_fj_3arg_bad_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(wf_3arg_bad, encoding="utf-8")
            with self.assertRaises(AssertionError):
                self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        opts_3a_ok = " || ".join(["'mac'"] + [f"'x{i}'" for i in range(8)])
        opts_3b_ok = " || ".join([f"'y{i}'" for i in range(7)] + ["'os-15'"])
        wf_3arg_ok = (
            "jobs:\n"
            "  b:\n"
            f"    runs-on: ${{{{ fromJSON(format('[\"{{0}}{{1}}{{2}}\"]', {opts_3a_ok}, {opts_3b_ok}, '')) }}}}\n"
        )
        with tempfile.TemporaryDirectory(prefix="wf_fj_3arg_ok_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(wf_3arg_ok, encoding="utf-8")
            self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        vals_3p, _ = self._expand_gh_expr_format_calls(
            "format('{0}{1}{2}', "
            + " || ".join([f"'safe-{i}-'" for i in range(7)] + [f"'ubuntu-{i}-'" for i in range(9)])
            + ", "
            + " || ".join([f"'ok-{j}'" for j in range(2)] + [f"'22.04-{j}'" for j in range(8)])
            + ", '-end')"
        )
        self.assertGreaterEqual(
            sum(
                1
                for v in vals_3p
                if v.startswith("ubuntu-") and v.endswith("-end")
            ),
            64,
        )

    def test_fromjson_bracket_index_strict_single_literal_decoding(self) -> None:
        """Compound quoted bracket indexes fail closed while single literals narrow."""
        self.assertEqual(self._decode_gh_expr_str_lit("'s'"), "s")
        self.assertEqual(self._decode_gh_expr_str_lit('"s"'), "s")
        self.assertEqual(self._decode_gh_expr_str_lit("''"), "")
        self.assertEqual(self._decode_gh_expr_str_lit('""'), "")
        self.assertEqual(self._decode_gh_expr_str_lit("'a''b'"), "a'b")
        self.assertEqual(self._decode_gh_expr_str_lit('"a\\"b"'), 'a"b')
        for compound in (
            "'x' && 'a'",
            "'' || 'a'",
            "'a''' && 'a'",
            '"x" && "a"',
            '"a\\\\" && "a"',
        ):
            self.assertIsNone(self._decode_gh_expr_str_lit(compound))

        # Compound quoted indexes MUST fall back fail-closed to all map values.
        bad_workflows = (
            (
                "matrix_single_quote_and_index",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        cfg: ${{ fromJSON('{\"a\": {\"r\": \"ubuntu-22.04\"}}')['x' && 'a'] }}\n"
                "    runs-on: ${{ matrix.cfg.r }}\n",
            ),
            (
                "runs_on_format_or_index",
                "jobs:\n"
                "  test:\n"
                "    runs-on: ${{ fromJSON(format('{{\"a\": \"ubuntu-{0}\", \"b\": \"ubuntu-24.04\"}}', '22.04'))['' || 'a'] }}\n",
            ),
            (
                "matrix_double_quote_and_index",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        cfg: ${{ fromJSON('{\"a\": {\"r\": \"ubuntu-22.04\"}}')[\"x\" && \"a\"] }}\n"
                "    runs-on: ${{ matrix.cfg.r }}\n",
            ),
            (
                "matrix_escaped_squote_compound_and_index",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        cfg: ${{ fromJSON('{\"a\": {\"r\": \"ubuntu-22.04\"}}')['a''' && 'a'] }}\n"
                "    runs-on: ${{ matrix.cfg.r }}\n",
            ),
            (
                "matrix_escaped_dquote_backslash_compound",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        cfg: ${{ fromJSON('{\"a\": {\"r\": \"ubuntu-22.04\"}}')[\"a\\\\\" && \"a\"] }}\n"
                "    runs-on: ${{ matrix.cfg.r }}\n",
            ),
            (
                "matrix_escaped_squote_literal_bad_target",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        cfg: ${{ fromJSON('{\"a''b\": {\"r\": \"ubuntu-22.04\"}, \"ok\": {\"r\": \"ubuntu-24.04\"}}')['a''b'] }}\n"
                "    runs-on: ${{ matrix.cfg.r }}\n",
            ),
            (
                "matrix_escaped_dquote_literal_bad_target",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        cfg: ${{ fromJSON('{\"a\\\"b\": {\"r\": \"ubuntu-22.04\"}, \"ok\": {\"r\": \"ubuntu-24.04\"}}')[\"a\\\"b\"] }}\n"
                "    runs-on: ${{ matrix.cfg.r }}\n",
            ),
        )
        for label, yml in bad_workflows:
            with self.subTest(bad_case=label):
                with tempfile.TemporaryDirectory(prefix=f"wf_{label}_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(yml, encoding="utf-8")
                    with self.assertRaises(AssertionError):
                        self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        # Single valid literals (including escaped quotes) still narrow cleanly.
        safe_workflows = (
            (
                "single_quote_literal_narrows",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        cfg: ${{ fromJSON('{\"s\": {\"r\": \"ubuntu-24.04\"}, \"bad\": {\"r\": \"ubuntu-22.04\"}}')['s'] }}\n"
                "    runs-on: ${{ matrix.cfg.r }}\n",
            ),
            (
                "runs_on_format_single_literal_narrows",
                "jobs:\n"
                "  test:\n"
                "    runs-on: ${{ fromJSON(format('{{\"a\": \"ubuntu-{0}\", \"b\": \"ubuntu-24.04\"}}', '22.04'))['b'] }}\n",
            ),
            (
                "double_quote_literal_narrows",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        cfg: ${{ fromJSON('{\"s\": {\"r\": \"ubuntu-24.04\"}, \"bad\": {\"r\": \"ubuntu-22.04\"}}')[\"s\"] }}\n"
                "    runs-on: ${{ matrix.cfg.r }}\n",
            ),
            (
                "escaped_squote_literal_narrows",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        cfg: ${{ fromJSON('{\"a''b\": {\"r\": \"ubuntu-24.04\"}, \"bad\": {\"r\": \"ubuntu-22.04\"}}')['a''b'] }}\n"
                "    runs-on: ${{ matrix.cfg.r }}\n",
            ),
            (
                "escaped_dquote_literal_narrows",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        cfg: ${{ fromJSON('{\"a\\\"b\": {\"r\": \"ubuntu-24.04\"}, \"bad\": {\"r\": \"ubuntu-22.04\"}}')[\"a\\\"b\"] }}\n"
                "    runs-on: ${{ matrix.cfg.r }}\n",
            ),
        )
        for label, yml in safe_workflows:
            with self.subTest(safe_case=label):
                with tempfile.TemporaryDirectory(prefix=f"wf_{label}_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(yml, encoding="utf-8")
                    self._assert_no_deprecated_ubuntu_22_04(wf_dir)

    def test_matrix_context_in_format_and_interpolated_runs_on(self) -> None:
        """Fixed matrix values resolve inside format(...) and interpolated runs-on
        labels while deprecated split family+version and dynamic values fail closed."""
        clean_workflows = (
            (
                "fixed_scalar_ver_format",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        ver: '24.04'\n"
                "    runs-on: ${{ format('ubuntu-{0}', matrix.ver) }}\n",
            ),
            (
                "fixed_list_ver_format",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        ver: ['24.04']\n"
                "    runs-on: ${{ format('ubuntu-{0}', matrix.ver) }}\n",
            ),
            (
                "fixed_list_ver_interp",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        ver: ['24.04']\n"
                "    runs-on: ubuntu-${{ matrix.ver }}\n",
            ),
            (
                "split_family_ver_format_safe",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        os: ['ubuntu']\n"
                "        ver: ['24.04']\n"
                "    runs-on: ${{ format('{0}-{1}', matrix.os, matrix.ver) }}\n",
            ),
            (
                "split_family_ver_interp_safe",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        os: ['ubuntu']\n"
                "        ver: ['24.04']\n"
                "    runs-on: ${{ matrix.os }}-${{ matrix.ver }}\n",
            ),
            (
                "nested_include_format_safe",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        include:\n"
                "          - target:\n"
                "              os: ubuntu\n"
                "              ver: '24.04'\n"
                "    runs-on: ${{ format('{0}-{1}', matrix.target.os, matrix.target.ver) }}\n",
            ),
            (
                "bracket_key_format_safe",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        os-ver: ['24.04']\n"
                "    runs-on: ${{ format('ubuntu-{0}', matrix['os-ver']) }}\n",
            ),
            (
                "bracket_key_interp_safe",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        os-ver: ['24.04']\n"
                "    runs-on: ubuntu-${{ matrix['os-ver'] }}\n",
            ),
            (
                "static_fromjson_matrix_format_safe",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        ver: ${{ fromJSON('[\"24.04\"]') }}\n"
                "    runs-on: ${{ format('ubuntu-{0}', matrix.ver) }}\n",
            ),
            (
                "fromjson_format_matrix_safe",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        ver: ['24.04']\n"
                "    runs-on: ${{ fromJSON(format('[\"ubuntu-{0}\"]', matrix.ver)) }}\n",
            ),
            (
                "mixed_matrix_format_minor_24_safe",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        ver: 24.${{ format('{0}', '04') }}\n"
                "    runs-on: ubuntu-${{ matrix.ver }}\n",
            ),
            (
                "mixed_matrix_nested_minor_24_safe",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        minor: ['04']\n"
                "        ver: 24.${{ matrix.minor }}\n"
                "    runs-on: ubuntu-${{ matrix.ver }}\n",
            ),
            (
                "gt16_non_ubuntu_macos_interp_safe",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        major: ['10','11','12','13','14','15','16','17','18','19','20','21','23','24','25','26','22']\n"
                "    runs-on: macos-${{ matrix.major }}\n",
            ),
            (
                "gt16_non_ubuntu_macos_format_safe",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        major: ['10','11','12','13','14','15','16','17','18','19','20','21','23','24','25','26','22']\n"
                "    runs-on: ${{ format('macos-{0}', matrix.major) }}\n",
            ),
            (
                "benign_9x9_macos_interp_overflow_safe",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        a: ['10','11','12','13','14','15','16','17','18']\n"
                "        b: ['01','02','03','04','05','06','07','08','09']\n"
                "    runs-on: macos-${{ matrix.a }}.${{ matrix.b }}\n",
            ),
        )
        for label, yml in clean_workflows:
            with self.subTest(clean_matrix_case=label):
                with tempfile.TemporaryDirectory(prefix=f"wf_mat_ok_{label}_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(yml, encoding="utf-8")
                    self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        overflow_os = ", ".join([f"'m{i}'" for i in range(8)] + ["'ubuntu'"])
        overflow_ver = ", ".join([f"'v{i}'" for i in range(8)] + ["'22.04'"])
        gt16_majors = "['10','11','12','13','14','15','16','17','18','19','20','21','23','24','25','26','22']"
        nine_majors = "['10','11','12','13','14','15','16','17','22']"
        nine_minors = "['01','02','03','05','06','07','08','09','04']"
        decoy_majors = "['18','19','20','21','23','24','25','ubuntu-24.04','22']"
        decoy_minors = "['01','02','03','05','06','07','08-ubuntu','09','04']"
        bad_workflows = (
            (
                "fixed_ver_22_04_format",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        ver: ['22.04']\n"
                "    runs-on: ${{ format('ubuntu-{0}', matrix.ver) }}\n",
            ),
            (
                "fixed_ver_22_04_interp",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        ver: ['22.04']\n"
                "    runs-on: ubuntu-${{ matrix.ver }}\n",
            ),
            (
                "split_family_ver_format_bad",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        os: ['ubuntu']\n"
                "        ver: ['22.04']\n"
                "    runs-on: ${{ format('{0}-{1}', matrix.os, matrix.ver) }}\n",
            ),
            (
                "split_family_ver_interp_bad",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        os: ['ubuntu']\n"
                "        ver: ['22.04']\n"
                "    runs-on: ${{ matrix.os }}-${{ matrix.ver }}\n",
            ),
            (
                "include_adds_22_04_format",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        ver: ['24.04']\n"
                "        include:\n"
                "          - ver: '22.04'\n"
                "    runs-on: ${{ format('ubuntu-{0}', matrix.ver) }}\n",
            ),
            (
                "include_adds_22_04_interp",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        ver: ['24.04']\n"
                "        include:\n"
                "          - ver: '22.04'\n"
                "    runs-on: ubuntu-${{ matrix.ver }}\n",
            ),
            (
                "dynamic_input_inside_matrix_format",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        ver: ['24.04', '${{ inputs.ver }}']\n"
                "    runs-on: ${{ format('ubuntu-{0}', matrix.ver) }}\n",
            ),
            (
                "dynamic_fromjson_inputs_matrix_format",
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      vers:\n"
                "        default: '[\"24.04\"]'\n"
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        ver: ${{ fromJSON(inputs.vers) }}\n"
                "    runs-on: ${{ format('ubuntu-{0}', matrix.ver) }}\n",
            ),
            (
                "undefined_matrix_ver_format",
                "jobs:\n"
                "  test:\n"
                "    runs-on: ${{ format('ubuntu-{0}', matrix.ver) }}\n",
            ),
            (
                "split_matrix_os_with_runtime_input_ver",
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      ver:\n"
                "        default: '24.04'\n"
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        os: ['ubuntu']\n"
                "    runs-on: ${{ matrix.os }}-${{ inputs.ver }}\n",
            ),
            (
                "matrix_self_cycle_fails_closed",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        ver: ['${{ matrix.ver }}']\n"
                "    runs-on: ubuntu-${{ matrix.ver }}\n",
            ),
            (
                "interp_combo_overflow_catches_trailing_22_04",
                "jobs:\n"
                "  test:\n"
                "    strategy:\n"
                "      matrix:\n"
                f"        os: [{overflow_os}]\n"
                f"        ver: [{overflow_ver}]\n"
                "    runs-on: ${{ matrix.os }}-${{ matrix.ver }}\n",
            ),
            (
                "gt16_split_major_interp_fails_closed",
                "jobs:\n"
                "  j:\n"
                "    strategy:\n"
                "      matrix:\n"
                f"        major: {gt16_majors}\n"
                "    runs-on: ubuntu-${{ matrix.major }}.04\n",
            ),
            (
                "gt16_split_major_format_fails_closed",
                "jobs:\n"
                "  j:\n"
                "    strategy:\n"
                "      matrix:\n"
                f"        major: {gt16_majors}\n"
                "    runs-on: ${{ format('ubuntu-{0}.04', matrix.major) }}\n",
            ),
            (
                "gt16_split_major_fromjson_format_fails_closed",
                "jobs:\n"
                "  j:\n"
                "    strategy:\n"
                "      matrix:\n"
                f"        major: {gt16_majors}\n"
                "    runs-on: ${{ fromJSON(format('[\"ubuntu-{0}.04\"]', matrix.major)) }}\n",
            ),
            (
                "format_combo_overflow_ubuntu_template_fails_closed",
                "jobs:\n"
                "  j:\n"
                "    strategy:\n"
                "      matrix:\n"
                f"        major: {nine_majors}\n"
                f"        minor: {nine_minors}\n"
                "    runs-on: ${{ format('ubuntu-{0}.{1}', matrix.major, matrix.minor) }}\n",
            ),
            (
                "decoy_9x9_interp_overflow_fails_closed",
                "jobs:\n"
                "  j:\n"
                "    strategy:\n"
                "      matrix:\n"
                f"        major: {decoy_majors}\n"
                f"        minor: {nine_minors}\n"
                "    runs-on: ubuntu-${{ matrix.major }}.${{ matrix.minor }}\n",
            ),
            (
                "decoy_9x9_format_overflow_fails_closed",
                "jobs:\n"
                "  j:\n"
                "    strategy:\n"
                "      matrix:\n"
                f"        major: {decoy_majors}\n"
                f"        minor: {nine_minors}\n"
                "    runs-on: ${{ format('ubuntu-{0}.{1}', matrix.major, matrix.minor) }}\n",
            ),
            (
                "decoy_9x9_fromjson_format_overflow_fails_closed",
                "jobs:\n"
                "  j:\n"
                "    strategy:\n"
                "      matrix:\n"
                f"        major: {decoy_majors}\n"
                f"        minor: {nine_minors}\n"
                "    runs-on: ${{ fromJSON(format('[\"ubuntu-{0}.{1}\"]', matrix.major, matrix.minor)) }}\n",
            ),
            (
                "decoy_minor_9x9_interp_overflow_fails_closed",
                "jobs:\n"
                "  j:\n"
                "    strategy:\n"
                "      matrix:\n"
                f"        major: {nine_majors}\n"
                f"        minor: {decoy_minors}\n"
                "    runs-on: ubuntu-${{ matrix.major }}.${{ matrix.minor }}\n",
            ),
            (
                "mixed_matrix_inputs_minor_fails_closed",
                "jobs:\n"
                "  j:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        ver: 22.${{ inputs.minor }}\n"
                "    runs-on: ubuntu-${{ matrix.ver }}\n",
            ),
            (
                "mixed_matrix_nested_minor_22_04_caught",
                "jobs:\n"
                "  j:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        minor: ['04']\n"
                "        ver: 22.${{ matrix.minor }}\n"
                "    runs-on: ubuntu-${{ matrix.ver }}\n",
            ),
            (
                "mixed_matrix_format_minor_22_04_caught",
                "jobs:\n"
                "  j:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        ver: 22.${{ format('{0}', '04') }}\n"
                "    runs-on: ubuntu-${{ matrix.ver }}\n",
            ),
            (
                "mixed_matrix_mutual_cycle_fails_closed",
                "jobs:\n"
                "  j:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        a: 22.${{ matrix.b }}\n"
                "        b: ${{ matrix.a }}\n"
                "    runs-on: ubuntu-${{ matrix.a }}\n",
            ),
        )
        for label, yml in bad_workflows:
            with self.subTest(bad_matrix_case=label):
                with tempfile.TemporaryDirectory(prefix=f"wf_mat_bad_{label}_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(yml, encoding="utf-8")
                    with self.assertRaises(AssertionError):
                        self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        # Verify nested matrix and format values expand directly to concrete ubuntu-22.04.
        for label, nested_yml in (
            (
                "nested_matrix_minor",
                "jobs:\n  j:\n    strategy:\n      matrix:\n"
                "        minor: ['04']\n        ver: 22.${{ matrix.minor }}\n"
                "    runs-on: ubuntu-${{ matrix.ver }}\n",
            ),
            (
                "nested_format_minor",
                "jobs:\n  j:\n    strategy:\n      matrix:\n"
                "        ver: 22.${{ format('{0}', '04') }}\n"
                "    runs-on: ubuntu-${{ matrix.ver }}\n",
            ),
        ):
            with self.subTest(concrete_nested=label):
                vals = [s for _ln, s in self._collect_workflow_runs_on_scalars(nested_yml)]
                self.assertIn("ubuntu-22.04", vals)

        # Split matrix format also surfaces hosted windows runners to Renovate checks.
        renovate_data = json.loads(
            TestRenovateRuntimePins._RENOVATE_PATH.read_text(encoding="utf-8")
        )
        ren_tester = TestRenovateRuntimePins()
        wf_win = (
            "jobs:\n"
            "  build:\n"
            "    strategy:\n"
            "      matrix:\n"
            "        os: ['windows']\n"
            "        ver: ['2025']\n"
            "    runs-on: ${{ format('{0}-{1}', matrix.os, matrix.ver) }}\n"
            "    steps:\n"
            "      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd\n"
            "      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0\n"
            "        with:\n"
            "          python-version: '3.13'\n"
        )
        with tempfile.TemporaryDirectory(prefix="wf_mat_win_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(wf_win, encoding="utf-8")
            ren_tester._assert_runtime_pins_disabled(renovate_data, workflows_dir=wf_dir)
            mutated = copy.deepcopy(renovate_data)
            mutated["packageRules"].append(
                {
                    "matchManagers": ["github-actions"],
                    "matchPackageNames": ["windows"],
                    "enabled": False,
                }
            )
            with self.assertRaisesRegex(AssertionError, r"windows"):
                ren_tester._assert_runtime_pins_disabled(mutated, workflows_dir=wf_dir)

    def test_grouped_fallback_fromjson_indexing_preserves_hosted_runner(self) -> None:
        """Grouped fallback expressions like (override || fromJSON(...))[1] propagate
        trailing index/.prop accessors across grouping parens without dropping hosted slots."""
        renovate_data = json.loads(
            TestRenovateRuntimePins._RENOVATE_PATH.read_text(encoding="utf-8")
        )
        ren_tester = TestRenovateRuntimePins()
        disable_win_rule = {
            "matchManagers": ["github-actions"],
            "matchPackageNames": ["windows"],
            "enabled": False,
        }
        baseline_steps = (
            "    steps:\n"
            "      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd\n"
            "      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0\n"
            "        with:\n"
            "          python-version: '3.13'\n"
        )

        grouped_win_cases = (
            (
                "grouped_or_index_1",
                "(inputs.override || fromJSON('[\"self-hosted\", \"windows-2025\"]'))[1]",
            ),
            (
                "grouped_or_dynamic_index",
                "(inputs.override || fromJSON('[\"self-hosted\", \"windows-2025\"]'))[inputs.idx]",
            ),
            (
                "double_grouped_or_index_1",
                "((inputs.override || fromJSON('[\"self-hosted\", \"windows-2025\"]')))[1]",
            ),
            (
                "grouped_fromjson_first_index_1",
                "(fromJSON('[\"self-hosted\", \"windows-2025\"]') || inputs.fallback)[1]",
            ),
            (
                "grouped_dot_prop_and_index_1",
                "(inputs.override || fromJSON('{\"r\": [\"self-hosted\", \"windows-2025\"]}')).r[1]",
            ),
            (
                "nested_grouped_dot_prop_then_index_1",
                "((inputs.override || fromJSON('{\"r\": [\"self-hosted\", \"windows-2025\"]}')).r || inputs.fallback)[1]",
            ),
            (
                "two_grouped_fromjson_calls_index_1",
                "(fromJSON('[\"self-hosted\", \"windows-2025\"]') || fromJSON('[\"self-hosted\", \"macos-15\"]'))[1]",
            ),
        )
        for label, expr in grouped_win_cases:
            wf = (
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      override:\n"
                "        default: ''\n"
                "      fallback:\n"
                "        default: ''\n"
                "      idx:\n"
                "        default: '0'\n"
                "jobs:\n"
                "  build:\n"
                f"    runs-on: ${{{{ {expr} }}}}\n"
                + baseline_steps
            )
            with self.subTest(grouped_case=label):
                scalars = [
                    s
                    for _ln, s in self._collect_workflow_runs_on_scalars(
                        wf, skip_self_hosted_arrays=True
                    )
                ]
                self.assertIn("windows-2025", scalars)
                if label == "two_grouped_fromjson_calls_index_1":
                    self.assertIn("macos-15", scalars)
                with tempfile.TemporaryDirectory(prefix=f"wf_grp_{label}_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(wf, encoding="utf-8")
                    ren_tester._assert_runtime_pins_disabled(
                        renovate_data, workflows_dir=wf_dir
                    )
                    mutated = copy.deepcopy(renovate_data)
                    mutated["packageRules"].append(disable_win_rule)
                    with self.assertRaisesRegex(AssertionError, r"windows"):
                        ren_tester._assert_runtime_pins_disabled(
                            mutated, workflows_dir=wf_dir
                        )

        # Index [0] resolves strictly to self-hosted (windows-2025 not counted).
        wf_sh_0 = (
            "on:\n"
            "  workflow_dispatch:\n"
            "    inputs:\n"
            "      override:\n"
            "        default: ''\n"
            "jobs:\n"
            "  build:\n"
            "    runs-on: ${{ (inputs.override || fromJSON('[\"self-hosted\", \"windows-2025\"]'))[0] }}\n"
            + baseline_steps
        )
        scalars_0 = [
            s
            for _ln, s in self._collect_workflow_runs_on_scalars(
                wf_sh_0, skip_self_hosted_arrays=True
            )
        ]
        self.assertNotIn("windows-2025", scalars_0)
        with tempfile.TemporaryDirectory(prefix="wf_grp_sh0_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(wf_sh_0, encoding="utf-8")
            mutated = copy.deepcopy(renovate_data)
            mutated["packageRules"].append(disable_win_rule)
            ren_tester._assert_runtime_pins_disabled(mutated, workflows_dir=wf_dir)

        # Grouped fallback also catches deprecated ubuntu-22.04 at [1] while [0]
        # and consumed outer bracket keys do not false-positive.
        wf_bad_u22 = (
            "jobs:\n"
            "  build:\n"
            "    runs-on: ${{ (inputs.override || fromJSON('[\"self-hosted\", \"ubuntu-22.04\"]'))[1] }}\n"
        )
        with tempfile.TemporaryDirectory(prefix="wf_grp_u22_bad_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(wf_bad_u22, encoding="utf-8")
            with self.assertRaises(AssertionError):
                self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        for label, clean_wf in (
            (
                "grouped_u22_slot0_safe",
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ (inputs.override || fromJSON('[\"self-hosted\", \"ubuntu-22.04\"]'))[0] }}\n",
            ),
            (
                "grouped_consumed_u22_key_safe",
                "jobs:\n"
                "  build:\n"
                "    runs-on: ${{ (fromJSON('{\"ubuntu-22.04\": \"ubuntu-24.04\"}'))['ubuntu-22.04'] }}\n",
            ),
        ):
            with self.subTest(grouped_clean=label):
                with tempfile.TemporaryDirectory(prefix=f"wf_{label}_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(clean_wf, encoding="utf-8")
                    self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        # Enclosing function calls are barriers (outer [1] does not apply to arg).
        wf_fn_barrier = (
            "jobs:\n"
            "  build:\n"
            "    runs-on: ${{ join(fromJSON('[\"self-hosted\", \"windows-2025\"]'), ',')[1] }}\n"
        )
        scalars_barrier = [
            s
            for _ln, s in self._collect_workflow_runs_on_scalars(
                wf_fn_barrier, skip_self_hosted_arrays=True
            )
        ]
        self.assertNotIn("windows-2025", scalars_barrier)

        # Path-compressed delimiter scan stays strictly O(n) on deeply nested parens.
        deep_expr = (
            "(" * 2000
            + "inputs.override || fromJSON('[\"self-hosted\", \"windows-2025\"]')"
            + ")" * 2000
            + "[1]"
        )
        walk_steps = [0]
        deep_nodes, _deep_res = self._eval_fromjson_expr_segment(
            1, deep_expr, _delim_walk_steps=walk_steps
        )
        self.assertEqual(walk_steps[0], 1)
        self.assertTrue(deep_nodes)
        wf_deep = f"jobs:\n  build:\n    runs-on: ${{{{ {deep_expr} }}}}\n"
        deep_walk_stats: dict[str, int] = {}
        t0 = time.monotonic()
        scalars_deep = [
            s
            for _ln, s in self._collect_workflow_runs_on_scalars(
                wf_deep,
                skip_self_hosted_arrays=True,
                _work_stats=deep_walk_stats,
            )
        ]
        self.assertLess(time.monotonic() - t0, 5.0)
        self.assertEqual(deep_walk_stats.get("delim_walk_steps"), 1)
        self.assertIn("windows-2025", scalars_deep)

    def test_runtime_inputs_inside_format_preserve_dynamic_ubuntu_rejection(self):
        """Runtime inputs.* inside format(...) retain their dynamic placeholder
        so interpolated ubuntu-* runs-on and matrix scalars still fail closed."""
        bad_workflows = [
            (
                "direct_runs_on_format_input",
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      ver:\n"
                '        default: "24.04"\n'
                "jobs:\n"
                "  build:\n"
                "    runs-on: ubuntu-${{ format('{0}', inputs.ver) }}\n",
            ),
            (
                "matrix_interpolated_format_input",
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      minor:\n"
                '        default: "00"\n'
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        ver:\n"
                "          - \"22.${{ format('{0}', inputs.minor) }}\"\n"
                "    runs-on: ubuntu-${{ matrix.ver }}\n",
            ),
            (
                "matrix_whole_format_input",
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      ver:\n"
                '        default: "24.04"\n'
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        ver:\n"
                "          - \"${{ format('{0}', inputs.ver) }}\"\n"
                "    runs-on: ubuntu-${{ matrix.ver }}\n",
            ),
            (
                "single_expr_format_ubuntu_direct_input",
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      ver:\n"
                "        type: string\n"
                "        default: '24.04'\n"
                "jobs:\n"
                "  t:\n"
                "    runs-on: ${{ format('ubuntu-{0}', inputs.ver) }}\n",
            ),
            (
                "single_expr_format_ubuntu_compound_input",
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      ver:\n"
                "        type: string\n"
                "        default: '24.04'\n"
                "jobs:\n"
                "  t:\n"
                "    runs-on: ${{ format('ubuntu-{0}', inputs.ver || '24.04') }}\n",
            ),
            (
                "fromjson_format_ubuntu_direct_input",
                "on:\n"
                "  workflow_dispatch:\n"
                "    inputs:\n"
                "      ver:\n"
                "        default: '24.04'\n"
                "jobs:\n"
                "  t:\n"
                "    runs-on: ${{ fromJSON(format('[\"ubuntu-{0}\"]', inputs.ver)) }}\n",
            ),
        ]
        for label, wf_text in bad_workflows:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory(prefix=f"wf_inp_fmt_{label}_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(wf_text, encoding="utf-8")
                    with self.assertRaises(AssertionError):
                        self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        clean_choice_runner = (
            "on:\n"
            "  workflow_dispatch:\n"
            "    inputs:\n"
            "      runner:\n"
            "        default: ubuntu-24.04\n"
            "        options:\n"
            "          - ubuntu-24.04\n"
            "          - macos-15\n"
            "jobs:\n"
            "  build:\n"
            "    runs-on: ${{ format('{0}', inputs.runner) }}\n"
        )
        with tempfile.TemporaryDirectory(prefix="wf_inp_fmt_clean_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(clean_choice_runner, encoding="utf-8")
            self._assert_no_deprecated_ubuntu_22_04(wf_dir)

    def test_matrix_path_resolves_fromjson_format_with_nested_matrix_ref(self):
        """_resolve_matrix_path threads matrix_resolver into _collect_matrix_path_scalars
        so fromJSON(format(..., matrix.minor)) resolves cleanly without false positives."""
        clean_wf = (
            "jobs:\n"
            "  build:\n"
            "    strategy:\n"
            "      matrix:\n"
            "        minor: ['04']\n"
            "        ver: ${{ fromJSON(format('[\"24.{0}\"]', matrix.minor)) }}\n"
            "    runs-on: ubuntu-${{ matrix.ver }}\n"
        )
        with tempfile.TemporaryDirectory(prefix="wf_mat_fj_ok_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(clean_wf, encoding="utf-8")
            self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        bad_wf = (
            "jobs:\n"
            "  build:\n"
            "    strategy:\n"
            "      matrix:\n"
            "        minor: ['04']\n"
            "        ver: ${{ fromJSON(format('[\"22.{0}\"]', matrix.minor)) }}\n"
            "    runs-on: ubuntu-${{ matrix.ver }}\n"
        )
        with tempfile.TemporaryDirectory(prefix="wf_mat_fj_bad_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(bad_wf, encoding="utf-8")
            with self.assertRaises(AssertionError):
                self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        bad_inputs_wf = (
            "on:\n"
            "  workflow_dispatch:\n"
            "    inputs:\n"
            "      minor:\n"
            '        default: "04"\n'
            "jobs:\n"
            "  build:\n"
            "    strategy:\n"
            "      matrix:\n"
            "        ver: ${{ fromJSON(format('[\"24.{0}\"]', inputs.minor)) }}\n"
            "    runs-on: ubuntu-${{ matrix.ver }}\n"
        )
        with tempfile.TemporaryDirectory(prefix="wf_mat_fj_inp_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(bad_inputs_wf, encoding="utf-8")
            with self.assertRaises(AssertionError):
                self._assert_no_deprecated_ubuntu_22_04(wf_dir)

    def test_midword_ubuntu_split_across_candidate_cap_and_cartesian_overflow(self):
        """Mid-word ubuntu-22.04 splits across >16 candidate caps and >64
        cartesian overflows are caught via uncapped DP witnesses while clean
        non-ubuntu matrices pass without false positives."""
        self.assertIsNone(
            self._find_substring_witness([["ubuntu-"], [], ["22.04"]], "ubuntu-22.04")
        )
        self.assertIsNone(self._find_substring_witness([], "ubuntu-22.04"))
        self.assertEqual(
            self._find_substring_witness([["ubuntu-"], ["22.04"]], "ubuntu-22.04"),
            "ubuntu-22.04",
        )
        self.assertEqual(
            self._find_substring_witness([["ubuntu-"], ["22.04"]], "UBUNTU-22.04"),
            "ubuntu-22.04",
        )
        items15 = ", ".join(f"a{i:02d}" for i in range(1, 16))
        items16 = ", ".join(f"a{i:02d}" for i in range(1, 17))
        m16 = ", ".join(f"m{i:02d}" for i in range(1, 17))
        m17 = ", ".join(f"m{i:02d}" for i in range(1, 18))
        safe17 = ", ".join(f"'24.04-m{i:02d}'" for i in range(1, 18))
        linux17 = ", ".join(f"linux{i:02d}" for i in range(1, 18))
        decoy20 = ", ".join(f"ubuntu-24.04-r{i:02d}" for i in range(1, 21))
        a8 = ", ".join(f"a{i}" for i in range(1, 9))
        b8 = ", ".join(f"b{i}" for i in range(1, 9))
        bad_cases = [
            (
                "cap16_ubun_tu_22_04",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        p1: [{items16}, ubun]\n"
                f"    runs-on: ${{{{ matrix.p1 }}}}tu-22.04\n",
            ),
            (
                "cap16_ub_untu_22_04",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        p1: [{items16}, untu-]\n"
                f"    runs-on: ub${{{{ matrix.p1 }}}}22.04\n",
            ),
            (
                "cap16_ub_untu_22_0_4",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        p1: [{items16}, 'untu-22.0']\n"
                f"    runs-on: ub${{{{ matrix.p1 }}}}4\n",
            ),
            (
                "cap16_format_ub_untu_22_0_4",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        p1: [{items16}, 'untu-22.0']\n"
                f"    runs-on: ${{{{ format('ub{{0}}4', matrix.p1) }}}}\n",
            ),
            (
                "cap16_ubuntu_dash_22_0_4",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        p1: [{items16}, '-22.0']\n"
                f"    runs-on: ubuntu${{{{ matrix.p1 }}}}4\n",
            ),
            (
                "cap16_ubun_tu_2_2_04",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        p1: [{items16}, 'tu-2']\n"
                f"    runs-on: ubun${{{{ matrix.p1 }}}}2.04\n",
            ),
            (
                "cap16_20_risky_decoys_before_22_04_fragment",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        p1: [{decoy20}, 'untu-22.0']\n"
                f"    runs-on: ub${{{{ matrix.p1 }}}}4\n",
            ),
            (
                "cap16_full_ubuntu_dash_22_04",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        p1: [{items16}, ubuntu]\n"
                f"    runs-on: ${{{{ matrix.p1 }}}}-22.04\n",
            ),
            (
                "overflow_9x9_split_ubuntu_and_22_04",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        a: [{a8}, ubun]\n"
                f"        b: [{b8}, tu-22]\n"
                f"    runs-on: ${{{{ matrix.a }}}}${{{{ matrix.b }}}}.04\n",
            ),
            (
                "overflow_9x9_format_split_ubuntu_and_22_04",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        a: [{a8}, ubun]\n"
                f"        b: [{b8}, tu-22]\n"
                f"    runs-on: ${{{{ format('{{0}}{{1}}.04', matrix.a, matrix.b) }}}}\n",
            ),
            (
                "overflow_9x9_fromjson_format_outer_ubuntu",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        os: [ubuntu]\n"
                f"        a: [{a8}, '22']\n"
                f"        b: [{b8}, '04']\n"
                f"        ver: ${{{{ fromJSON(format('[\"-{{0}}.{{1}}\"]', matrix.a, matrix.b)) }}}}\n"
                f"    runs-on: ${{{{ matrix.os }}}}${{{{ matrix.ver }}}}\n",
            ),
            (
                "overflow_9x9_plain_format_outer_ubuntu",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        os: [ubuntu]\n"
                f"        a: [{a8}, '22']\n"
                f"        b: [{b8}, '04']\n"
                f"        ver: \"${{{{ format('-{{0}}.{{1}}', matrix.a, matrix.b) }}}}\"\n"
                f"    runs-on: ${{{{ matrix.os }}}}${{{{ matrix.ver }}}}\n",
            ),
            (
                "overflow_9x9_format_fragment_22_dot0_outer_4",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        a: [{a8}, '22']\n"
                f"        b: [{b8}, '.0']\n"
                f"        ver: \"${{{{ format('{{0}}{{1}}', matrix.a, matrix.b) }}}}\"\n"
                f"    runs-on: ubuntu-${{{{ matrix.ver }}}}4\n",
            ),
            (
                "overflow_9x9_interp_fragment_22_dot0_outer_4",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        a: [{a8}, '22']\n"
                f"        b: [{b8}, '.0']\n"
                f"        ver: \"${{{{ matrix.a }}}}${{{{ matrix.b }}}}\"\n"
                f"    runs-on: ubuntu-${{{{ matrix.ver }}}}4\n",
            ),
            (
                "overflow_9x9_format_fragment_untu_22_0_outer_ub_4",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        a: [{a8}, 'untu-']\n"
                f"        b: [{b8}, '22.0']\n"
                f"        ver: \"${{{{ format('{{0}}{{1}}', matrix.a, matrix.b) }}}}\"\n"
                f"    runs-on: ub${{{{ matrix.ver }}}}4\n",
            ),
            (
                "cap16_repeated_matrix_tok_with_actual_ubuntu_22_04",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        tok: [{items16}, 'ubuntu-22.04']\n"
                f"    runs-on: ${{{{ matrix.tok }}}}-${{{{ matrix.tok }}}}\n",
            ),
            (
                "cap16_fromjson_format_22_minor17_with_04",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        minor: [{m16}, '04']\n"
                f"        ver: ${{{{ fromJSON(format('[\"22.{{0}}\"]', matrix.minor)) }}}}\n"
                f"    runs-on: ubuntu-${{{{ matrix.ver }}}}\n",
            ),
            (
                "cap16_fromjson_format_2char_22_outer_04",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        major: [{m16}, '22']\n"
                f"        ver: ${{{{ fromJSON(format('[\"{{0}}\"]', matrix.major)) }}}}\n"
                f"    runs-on: ubuntu-${{{{ matrix.ver }}}}.04\n",
            ),
            (
                "cap16_plain_format_2char_22_outer_04",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        major: [{m16}, '22']\n"
                f"        ver: \"${{{{ format('{{0}}', matrix.major) }}}}\"\n"
                f"    runs-on: ubuntu-${{{{ matrix.ver }}}}.04\n",
            ),
            (
                "overflow_9x9_1char_2_plus_2_outer_04",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        a: [{a8}, '2']\n"
                f"        b: [{b8}, '2']\n"
                f"        ver: \"${{{{ matrix.a }}}}${{{{ matrix.b }}}}\"\n"
                f"    runs-on: ubuntu-${{{{ matrix.ver }}}}.04\n",
            ),
            (
                "overflow_9x9_leading_junk_shadowing_format",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        a: [{a8}, 'x-22', '22']\n"
                f"        b: [{b8}, '.04']\n"
                f"        ver: \"${{{{ format('{{0}}{{1}}', matrix.a, matrix.b) }}}}\"\n"
                f"    runs-on: ubuntu-${{{{ matrix.ver }}}}\n",
            ),
            (
                "overflow_9x9_leading_junk_shadowing_fromjson",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        a: [{a8}, 'x-22', '22']\n"
                f"        b: [{b8}, '.04']\n"
                f"        ver: ${{{{ fromJSON(format('[\"{{0}}{{1}}\"]', matrix.a, matrix.b)) }}}}\n"
                f"    runs-on: ubuntu-${{{{ matrix.ver }}}}\n",
            ),
            (
                "overflow_9x9_trailing_junk_shadowing_format",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        a: [{a8}, '22']\n"
                f"        b: [{b8}, '.0-safe', '.0']\n"
                f"        ver: \"${{{{ format('{{0}}{{1}}', matrix.a, matrix.b) }}}}\"\n"
                f"    runs-on: ubuntu-${{{{ matrix.ver }}}}4\n",
            ),
            (
                "overflow_9x9_trailing_junk_shadowing_fromjson",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        a: [{a8}, '22']\n"
                f"        b: [{b8}, '.0-safe', '.0']\n"
                f"        ver: ${{{{ fromJSON(format('[\"{{0}}{{1}}\"]', matrix.a, matrix.b)) }}}}\n"
                f"    runs-on: ubuntu-${{{{ matrix.ver }}}}4\n",
            ),
            (
                "cap16_2key_repeated_1char_2_and_0",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        a: [{items16}, '2']\n"
                f"        b: [{m16}, '0']\n"
                f"    runs-on: ubuntu-${{{{ matrix.a }}}}${{{{ matrix.a }}}}.${{{{ matrix.b }}}}4-${{{{ matrix.b }}}}\n",
            ),
            (
                "cap16_fromjson_format_quotes_in_args_path_a",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        pref: [{items16}, ubun]\n"
                f"        os_arr: ${{{{ fromJSON(format('{{0}}{{1}}{{2}}', '[\"', matrix.pref, '\"]')) }}}}\n"
                f"    runs-on: ${{{{ matrix.os_arr }}}}tu-22.04\n",
            ),
            (
                "cap16_fromjson_nested_interp_json_str_path_b",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        pref: [{items16}, ubun]\n"
                f"        json_str: '[\"${{{{ matrix.pref }}}}\"]'\n"
                f"        os_arr: ${{{{ fromJSON(format('{{0}}', matrix.json_str)) }}}}\n"
                f"    runs-on: ${{{{ matrix.os_arr }}}}tu-22.04\n",
            ),
            (
                "compound_over_4096_union_interp_fail_closed",
                "jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        a: [{', '.join(f'a{i:04d}' for i in range(3000))}]\n"
                f"        b: [{', '.join(f'b{i:04d}' for i in range(2999))}, '22']\n"
                "    runs-on: ubuntu-${{ matrix.a || matrix.b }}.04\n",
            ),
            (
                "compound_over_4096_union_format_fail_closed",
                "jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        a: [{', '.join(f'a{i:04d}' for i in range(3000))}]\n"
                f"        b: [{', '.join(f'b{i:04d}' for i in range(2999))}, '22']\n"
                "    runs-on: ubuntu-${{ format('{0}.04', matrix.a || matrix.b) }}\n",
            ),
            (
                "unquoted_json_numeric_array_overflow",
                "jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        a: [{', '.join(str(i) for i in range(10, 19))}, 22]\n"
                f"        b: [{', '.join(repr(f'{i:02d}') for i in range(1, 11))}, '04']\n"
                "        ver: ${{ fromJSON(format('[{0}.{1}]', matrix.a, matrix.b)) }}\n"
                "    runs-on: ubuntu-${{ matrix.ver }}\n",
            ),
            (
                "unquoted_json_numeric_object_overflow",
                "jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        a: [{', '.join(str(i) for i in range(10, 19))}, 22]\n"
                f"        b: [{', '.join(repr(f'{i:02d}') for i in range(1, 11))}, '04']\n"
                "        ver: ${{ fromJSON(format('{{\"v\": {0}.{1}}}', matrix.a, matrix.b)) }}\n"
                "    runs-on: ubuntu-${{ matrix.ver }}\n",
            ),
            (
                "unquoted_json_numeric_major_22_cap16",
                "jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        major: [{', '.join(str(i) for i in range(1, 17))}, 22]\n"
                "        ver: ${{ fromJSON(format('[{0}]', matrix.major)) }}\n"
                "    runs-on: ubuntu-${{ matrix.ver }}.04\n",
            ),
            (
                "candidate_cap_taint_keeps_sibling_22_04_in_json_array",
                "jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        x: [{', '.join(f'x{i:02d}' for i in range(17))}]\n"
                "        mid: ['p-${{ matrix.x }}', 'm0']\n"
                "        mid2: ['q-${{ matrix.mid }}']\n"
                f"        y: [{', '.join(f'y{i:02d}' for i in range(16))}, '22']\n"
                f"        z: [{', '.join(f'z{i:02d}' for i in range(16))}, '04']\n"
                "        ver: ${{ fromJSON(format('[\"{0}\", \"{1}.{2}\"]', matrix.mid2, matrix.y, matrix.z)) }}\n"
                "    runs-on: ubuntu-${{ matrix.ver }}\n",
            ),
            (
                "nested_in_template_cap16_fails_closed",
                "jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        tpl: [{', '.join(repr(f't{i:02d}-{{0}}') for i in range(1, 17))}, '22.{{0}}']\n"
                "    runs-on: ubuntu-${{ format(format('{0}', matrix.tpl), '04') }}\n",
            ),
            (
                "unquoted_json_numeric_whitespace_delim_indexed",
                "jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        a: [{', '.join(str(i) for i in range(10, 19))}, 22]\n"
                f"        b: [{', '.join(str(i) for i in range(1, 11))}]\n"
                "        ver: ${{ fromJSON(format('[{1}, {0}]', matrix.a, matrix.b))[1] }}\n"
                "    runs-on: ubuntu-${{ matrix.ver }}.04\n",
            ),
            (
                "candidate_cap_list_index_preserved_idx1_fails",
                "jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        x: [{', '.join(f'r{i:02d}' for i in range(1, 18))}]\n"
                "    runs-on: ${{ fromJSON(format('[\"{0}\", \"ubuntu-22.04\"]', matrix.x))[1] }}\n",
            ),
            (
                "empty_string_witness_fromjson_format_cap16",
                "jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        x: [{', '.join(f'r{i:02d}' for i in range(1, 17))}, '']\n"
                "    runs-on: ubuntu-${{ fromJSON(format('[\"{0}\", \"safe\"]', matrix.x))[0] }}22.04\n",
            ),
            (
                "empty_string_witness_plain_format_cap16",
                "jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        x: [{', '.join(f'r{i:02d}' for i in range(1, 17))}, '']\n"
                "        mid: \"${{ format('{0}', matrix.x) }}\"\n"
                "    runs-on: ubuntu-${{ matrix.mid }}22.04\n",
            ),
            (
                "empty_string_witness_9x9_interp_overflow",
                "jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        a: [{a8}, '']\n"
                f"        b: [{b8}, '']\n"
                "        mid: \"${{ matrix.a }}${{ matrix.b }}\"\n"
                "    runs-on: ubuntu-${{ matrix.mid }}22.04\n",
            ),
            (
                "nested_in_template_9x9_combos_overflow_fails_closed",
                "jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        a: [{a8}, '22.']\n"
                f"        b: [{b8}, '{{0}}']\n"
                "    runs-on: ubuntu-${{ format(format('{0}{1}', matrix.a, matrix.b), '04') }}\n",
            ),
            (
                "nested_in_template_combos_overflow_deduped_under_16",
                "jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        a: [{a8}, '22.{{0}}']\n"
                f"        b: [{b8}]\n"
                "    runs-on: ubuntu-${{ format(format('{0}', matrix.a, matrix.b), '04') }}\n",
            ),
        ]
        for label, wf_text in bad_cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory(prefix=f"wf_mid_{label}_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(wf_text, encoding="utf-8")
                    with self.assertRaises(AssertionError):
                        self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        clean_cases = [
            (
                "cap16_clean_24_04",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        p1: [{items16}, custom]\n"
                f"    runs-on: ${{{{ matrix.p1 }}}}-24.04\n",
            ),
            (
                "cap16_clean_debian_dot_04",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        os: [{linux17}]\n"
                f"    runs-on: debian-${{{{ matrix.os }}}}.04\n",
            ),
            (
                "cap16_clean_rocky_04",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        os: [{linux17}]\n"
                f"    runs-on: rocky-${{{{ matrix.os }}}}04\n",
            ),
            (
                "cap16_clean_my_runner_dot_04",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        p1: [{items16}, arm64]\n"
                f"    runs-on: my-runner-${{{{ matrix.p1 }}}}.04\n",
            ),
            (
                "cap16_clean_macos_22_04",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        p1: [{items16}, arm64]\n"
                f"    runs-on: macos-${{{{ matrix.p1 }}}}-22.04\n",
            ),
            (
                "cap16_clean_custom_dot_os_22",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        os: [{linux17}]\n"
                f"    runs-on: custom.${{{{ matrix.os }}}}-22\n",
            ),
            (
                "cap16_clean_self_hosted_custom_dot_os_22",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        os: [{linux17}]\n"
                f"    runs-on: [self-hosted, custom.${{{{ matrix.os }}}}-22]\n",
            ),
            (
                "cap16_clean_format_dot_04",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        p1: [{items16}, arm64]\n"
                f"    runs-on: ${{{{ format('{{0}}.04', matrix.p1) }}}}\n",
            ),
            (
                "overflow_9x9_clean_24_04",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        a: [{a8}, custom]\n"
                f"        b: [{b8}, v2]\n"
                f"    runs-on: ${{{{ matrix.a }}}}-${{{{ matrix.b }}}}-24.04\n",
            ),
            (
                "overflow_9x9_fromjson_format_outer_macos_clean",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        os: [macos]\n"
                f"        a: [{a8}, '22']\n"
                f"        b: [{b8}, '04']\n"
                f"        ver: ${{{{ fromJSON(format('[\"-{{0}}.{{1}}\"]', matrix.a, matrix.b)) }}}}\n"
                f"    runs-on: ${{{{ matrix.os }}}}${{{{ matrix.ver }}}}\n",
            ),
            (
                "repeated_placeholder_format_0_dash_0_clean",
                "jobs:\n  build:\n    strategy:\n      matrix:\n"
                "        tok: ['ubuntu', '22.04']\n"
                "    runs-on: ${{ format('{0}-{0}', matrix.tok) }}\n",
            ),
            (
                "repeated_placeholder_format_ubuntu_0_dot_0_clean",
                "jobs:\n  build:\n    strategy:\n      matrix:\n"
                "        v: ['22', '04']\n"
                "    runs-on: ${{ format('ubuntu-{0}.{0}', matrix.v) }}\n",
            ),
            (
                "repeated_placeholder_format_ubuntu_0_dot_0_17items_clean",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        v: [{items15}, '22', '04']\n"
                f"    runs-on: ${{{{ format('ubuntu-{{0}}.{{0}}', matrix.v) }}}}\n",
            ),
            (
                "repeated_placeholder_format_0_0_clean",
                "jobs:\n  build:\n    strategy:\n      matrix:\n"
                "        p: ['ubuntu-', '22.04']\n"
                "    runs-on: ${{ format('{0}{0}', matrix.p) }}\n",
            ),
            (
                "repeated_placeholder_fromjson_format_0_dot_0_clean",
                "jobs:\n  build:\n    strategy:\n      matrix:\n"
                "        v: ['22', '04']\n"
                "        ver: ${{ fromJSON(format('[\"{0}.{0}\"]', matrix.v)) }}\n"
                "    runs-on: ubuntu-${{ matrix.ver }}\n",
            ),
            (
                "repeated_matrix_interp_tok_17items_clean",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        tok: [{items15}, 'ubuntu', '22.04']\n"
                f"    runs-on: ${{{{ matrix.tok }}}}-${{{{ matrix.tok }}}}\n",
            ),
            (
                "cap16_fromjson_format_24_minor17_clean",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        minor: [{m17}]\n"
                f"        ver: ${{{{ fromJSON(format('[\"24.{{0}}\"]', matrix.minor)) }}}}\n"
                f"    runs-on: ubuntu-${{{{ matrix.ver }}}}\n",
            ),
            (
                "cap16_fromjson_format_whole_minor17_clean",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        minor: [{safe17}]\n"
                f"        ver: ${{{{ fromJSON(format('[\"{{0}}\"]', matrix.minor)) }}}}\n"
                f"    runs-on: ubuntu-${{{{ matrix.ver }}}}\n",
            ),
            (
                "cap16_fromjson_format_2char_22_outer_macos_clean",
                f"jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        major: [{m16}, '22']\n"
                f"        ver: ${{{{ fromJSON(format('[\"{{0}}\"]', matrix.major)) }}}}\n"
                f"    runs-on: macos-${{{{ matrix.ver }}}}.04\n",
            ),
            (
                "unquoted_json_numeric_array_outer_macos_clean",
                "jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        a: [{', '.join(str(i) for i in range(10, 19))}, 22]\n"
                f"        b: [{', '.join(repr(f'{i:02d}') for i in range(1, 11))}, '04']\n"
                "        ver: ${{ fromJSON(format('[{0}.{1}]', matrix.a, matrix.b)) }}\n"
                "    runs-on: macos-${{ matrix.ver }}\n",
            ),
            (
                "candidate_cap_taint_clean_24_04_sibling_passes",
                "jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        x: [{', '.join(f'x{i:02d}' for i in range(17))}]\n"
                "        mid: ['p-${{ matrix.x }}', 'm0']\n"
                "        mid2: ['q-${{ matrix.mid }}']\n"
                f"        y: [{', '.join(f'y{i:02d}' for i in range(8))}, '24']\n"
                f"        z: [{', '.join(f'z{i:02d}' for i in range(8))}, '04']\n"
                "        ver: ${{ fromJSON(format('[\"{0}\", \"{1}.{2}\"]', matrix.mid2, matrix.y, matrix.z)) }}\n"
                "    runs-on: ubuntu-${{ matrix.ver }}\n",
            ),
            (
                "candidate_cap_list_index_preserved_idx0_passes",
                "jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        x: [{', '.join(f'r{i:02d}' for i in range(1, 18))}]\n"
                "    runs-on: ${{ fromJSON(format('[\"{0}\", \"ubuntu-22.04\"]', matrix.x))[0] }}\n",
            ),
            (
                "candidate_cap_stripped_sentinel_no_empty_str_ubuntu_prefix",
                "jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        x: [{', '.join(f'r{i:02d}' for i in range(1, 18))}]\n"
                "    runs-on: ubuntu-${{ fromJSON(format('[\"{0}\", \"safe\"]', matrix.x))[0] }}22.04\n",
            ),
            (
                "candidate_cap_stripped_sentinel_no_empty_str_matrix_mid",
                "jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        x: [{', '.join(f'r{i:02d}' for i in range(1, 18))}]\n"
                "        mid: ${{ fromJSON(format('[\"{0}\", \"safe\"]', matrix.x))[0] }}\n"
                "    runs-on: ubuntu-22.${{ matrix.mid }}04\n",
            ),
        ]
        for label, wf_text in clean_cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory(prefix=f"wf_mid_ok_{label}_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(wf_text, encoding="utf-8")
                    self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        # Direct 2-key >256-combo fail-closed check + 4096-item O(N) performance bound.
        dec_a_bad = [f"ub-{i:02d}" for i in range(16)] + ["xx-ubuntu-22"]
        dec_b_bad = [f"22-{i:02d}" for i in range(16)] + [".04-yy"]
        w_289_bad = self._find_correlated_boundary_witness(
            [
                ("a", dec_a_bad),
                ("b", dec_b_bad),
                (None, ["-"]),
                ("a", dec_a_bad),
                (None, ["-"]),
                ("b", dec_b_bad),
            ],
            "ubuntu-22.04",
            mode="contains",
        )
        self.assertIsNotNone(w_289_bad)
        self.assertIn("ubuntu-22.04", w_289_bad)

        dec_a_ok = [f"ub-{i:02d}" for i in range(17)]
        dec_b_ok = [f"22-{i:02d}" for i in range(17)]
        self.assertIsNone(
            self._find_correlated_boundary_witness(
                [
                    (None, ["ubuntu-24."]),
                    ("a", dec_a_ok),
                    ("a", dec_a_ok),
                    (None, ["-"]),
                    ("b", dec_b_ok),
                    (None, ["-"]),
                    ("b", dec_b_ok),
                ],
                "ubuntu-22.04",
                mode="contains",
            )
        )

        vals_a_4k = [f"x{i:04d}" for i in range(4095)] + ["2"]
        vals_b_4k = [f"y{i:04d}" for i in range(4095)] + ["0"]
        # Measured deterministic cost: 16,395 steps (~2x budget = 35,000).
        budget_4k = [35_000]
        t0_4k = time.monotonic()
        w_4k = self._find_correlated_boundary_witness(
            [
                (None, ["ubuntu-"]),
                ("a", vals_a_4k),
                ("a", vals_a_4k),
                (None, ["."]),
                ("b", vals_b_4k),
                (None, ["4-"]),
                ("b", vals_b_4k),
            ],
            "ubuntu-22.04",
            mode="contains",
            work_budget=budget_4k,
        )
        self.assertGreaterEqual(budget_4k[0], 0)
        self.assertLess(budget_4k[0], 35_000)
        self.assertLess(time.monotonic() - t0_4k, 5.0)
        self.assertEqual(w_4k, "ubuntu-22.04-0")

        # Single-repeated-key 4096x4096 benchmarks (both benign fast-path and
        # non-empty uncorrelated witness with disjoint equivalence collapse).
        benign_a_4k = [f"p{i:04d}" for i in range(4096)]
        benign_b_4k = [f"q{i:04d}" for i in range(4096)]
        # Measured deterministic cost: 12,292 steps (~2x budget = 26,000).
        budget_b1 = [26_000]
        t1_4k = time.monotonic()
        self.assertIsNone(
            self._find_correlated_boundary_witness(
                [
                    (None, ['["']),
                    (0, benign_a_4k),
                    (None, ["-"]),
                    (1, benign_b_4k),
                    (None, ["-"]),
                    (0, benign_a_4k),
                    (None, ['"]']),
                ],
                "ubuntu-22.04",
                mode="contains",
                work_budget=budget_b1,
            )
        )
        self.assertGreaterEqual(budget_b1[0], 0)
        self.assertLess(budget_b1[0], 26_000)
        self.assertLess(time.monotonic() - t1_4k, 5.0)

        ub_a_4k = [f"x{i:04d}" for i in range(4094)] + ["u", "b"]
        ub_b_4k = [f"y{i:04d}" for i in range(4095)] + [""]
        # Measured deterministic cost: 24,585 steps (~2x budget = 52,000).
        budget_b2 = [52_000]
        t2_4k = time.monotonic()
        self.assertIsNone(
            self._find_correlated_boundary_witness(
                [(0, ub_a_4k), (1, ub_b_4k), (0, ub_a_4k)],
                "ub",
                mode="endswith",
                work_budget=budget_b2,
            )
        )
        self.assertGreaterEqual(budget_b2[0], 0)
        self.assertLess(budget_b2[0], 52_000)
        self.assertLess(time.monotonic() - t2_4k, 5.0)

        # Leaf-level candidate_cap stripping keeps valid sibling elements ("22.04").
        fj_nodes_taint, _fj_fb = self._expand_fromjson_scalar_to_nodes(
            1,
            "${{ fromJSON(format('[\"{0}\", \"22.04\"]', matrix.p)) }}",
            matrix_resolver=lambda _p: ["q-p-${{ candidate_cap }}"],
        )
        self.assertEqual(
            {
                s
                for n in fj_nodes_taint
                for _ln, s in self._iter_resolved_yaml_scalars(n, {})
            },
            {"22.04"},
        )

        # Shortest disjoint_rep keeps concrete witnesses within _FORMAT_MAX_RESULT_LEN.
        w_short_disjoint = self._find_correlated_boundary_witness(
            [(0, ["x" * 2000, "x"]), (1, ["ubuntu-22.04"]), (0, ["x" * 2000, "x"])],
            "ubuntu-22.04",
            mode="contains",
        )
        self.assertEqual(w_short_disjoint, "xubuntu-22.04x")
        self.assertLessEqual(len(w_short_disjoint), self._FORMAT_MAX_RESULT_LEN)

    def test_depth_truncated_format_without_matrix_ref_fails_closed(self):
        """Depth-truncated format(...) without any matrix.* ref inside an
        interpolated runs-on scalar still emits ubuntu-${{ format_depth_cap }}."""
        deep_tpl = "'{0}'"
        for _ in range(self._FORMAT_MAX_DEPTH + 2):
            deep_tpl = f"format({deep_tpl}, '{{0}}')"
        for label, wf_text in (
            (
                "literal_prefix",
                "jobs:\n"
                "  build:\n"
                f"    runs-on: self-hosted-${{{{ 'x' || {deep_tpl} }}}}\n",
            ),
            (
                "expanded_matrix_sibling_prefix",
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        prefix: [self-hosted]\n"
                f"    runs-on: ${{{{ matrix.prefix }}}}-${{{{ 'x' || {deep_tpl} }}}}\n",
            ),
        ):
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory(prefix=f"wf_fmt_dt_{label}_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(wf_text, encoding="utf-8")
                    with self.assertRaises(AssertionError):
                        self._assert_no_deprecated_ubuntu_22_04(wf_dir)

    def test_reusable_workflow_json_input_defaults_retain_dynamic_placeholder(self):
        """workflow_call / workflow_dispatch JSON object or array input defaults
        must retain their dynamic placeholder so ubuntu-${{ ... }} fails closed."""
        bad_workflows = [
            (
                "workflow_call_json_object_matrix_field",
                "on:\n"
                "  workflow_call:\n"
                "    inputs:\n"
                "      cfg:\n"
                '        default: \'{"ver": "24.04"}\'\n'
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        cfg: ${{ fromJSON(inputs.cfg) }}\n"
                "    runs-on: ubuntu-${{ matrix.cfg.ver }}\n",
            ),
            (
                "workflow_call_json_array_matrix_field",
                "on:\n"
                "  workflow_call:\n"
                "    inputs:\n"
                "      versions:\n"
                '        default: \'["24.04"]\'\n'
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        ver: ${{ fromJSON(inputs.versions) }}\n"
                "    runs-on: ubuntu-${{ matrix.ver }}\n",
            ),
            (
                "workflow_call_json_object_whole_matrix",
                "on:\n"
                "  workflow_call:\n"
                "    inputs:\n"
                "      cfg:\n"
                '        default: \'{"ver": ["24.04"]}\'\n'
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix: ${{ fromJSON(inputs.cfg) }}\n"
                "    runs-on: ubuntu-${{ matrix.ver }}\n",
            ),
            (
                "workflow_call_json_array_direct_runs_on",
                "on:\n"
                "  workflow_call:\n"
                "    inputs:\n"
                "      versions:\n"
                '        default: \'["24.04"]\'\n'
                "jobs:\n"
                "  build:\n"
                "    runs-on: ubuntu-${{ fromJSON(inputs.versions)[0] }}\n",
            ),
        ]
        for label, wf_text in bad_workflows:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory(prefix=f"wf_call_json_{label}_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(wf_text, encoding="utf-8")
                    with self.assertRaises(AssertionError):
                        self._assert_no_deprecated_ubuntu_22_04(wf_dir)

    def test_matrix_per_row_include_only_and_exclude_semantics(self):
        """Per-row matrix evaluation avoids false cross-row products on
        include-only matrices and honors exclude before include."""
        clean_cases = [
            (
                "include_only_format",
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        include:\n"
                "          - os: ubuntu\n"
                '            ver: "24.04"\n'
                "          - os: linux\n"
                '            ver: "22.04"\n'
                "    runs-on: ${{ format('{0}-{1}', matrix.os, matrix.ver) }}\n",
            ),
            (
                "include_only_interp",
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        include:\n"
                "          - os: ubuntu\n"
                '            ver: "24.04"\n'
                "          - os: linux\n"
                '            ver: "22.04"\n'
                "    runs-on: ${{ matrix.os }}-${{ matrix.ver }}\n",
            ),
            (
                "exclude_removes_ubuntu_22_04",
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        os: [ubuntu, macos]\n"
                '        ver: ["22.04", "24.04"]\n'
                "        exclude:\n"
                "          - os: ubuntu\n"
                '            ver: "22.04"\n'
                "    runs-on: ${{ format('{0}-{1}', matrix.os, matrix.ver) }}\n",
            ),
            (
                "include_merges_extra_keys_into_matching_base_rows",
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        os: [ubuntu, macos]\n"
                "        include:\n"
                "          - os: ubuntu\n"
                '            ver: "24.04"\n'
                "          - os: macos\n"
                '            ver: "22.04"\n'
                "    runs-on: ${{ matrix.os }}-${{ matrix.ver }}\n",
            ),
        ]
        for label, wf_text in clean_cases:
            with self.subTest(clean=label):
                with tempfile.TemporaryDirectory(prefix=f"wf_mat_row_ok_{label}_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(wf_text, encoding="utf-8")
                    self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        bad_cases = [
            (
                "exclude_misses_ubuntu_22_04",
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        os: [ubuntu, macos]\n"
                '        ver: ["22.04", "24.04"]\n'
                "        exclude:\n"
                "          - os: macos\n"
                '            ver: "22.04"\n'
                "    runs-on: ${{ format('{0}-{1}', matrix.os, matrix.ver) }}\n",
            ),
            (
                "include_readds_ubuntu_22_04_after_exclude",
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        os: [ubuntu]\n"
                '        ver: ["22.04", "24.04"]\n'
                "        exclude:\n"
                "          - os: ubuntu\n"
                '            ver: "22.04"\n'
                "        include:\n"
                "          - os: ubuntu\n"
                '            ver: "22.04"\n'
                "    runs-on: ${{ matrix.os }}-${{ matrix.ver }}\n",
            ),
            (
                "include_merges_22_04_onto_ubuntu_base_row",
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        os: [ubuntu, macos]\n"
                "        include:\n"
                "          - os: ubuntu\n"
                '            ver: "22.04"\n'
                "          - os: macos\n"
                '            ver: "24.04"\n'
                "    runs-on: ${{ matrix.os }}-${{ matrix.ver }}\n",
            ),
            (
                "dynamic_exclude_fails_closed",
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        os: [ubuntu]\n"
                '        ver: ["22.04", "24.04"]\n'
                "        exclude:\n"
                "          - os: ubuntu\n"
                "            ver: ${{ inputs.skip_ver }}\n"
                "    runs-on: ${{ matrix.os }}-${{ matrix.ver }}\n",
            ),
        ]
        for label, wf_text in bad_cases:
            with self.subTest(bad=label):
                with tempfile.TemporaryDirectory(prefix=f"wf_mat_row_bad_{label}_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(wf_text, encoding="utf-8")
                    with self.assertRaises(AssertionError):
                        self._assert_no_deprecated_ubuntu_22_04(wf_dir)

    def test_boundary_witness_prefers_shortest_and_fails_closed_when_oversized(self):
        """_find_boundary_witness keeps shortest DP witnesses and
        _collect_format_witnesses fails closed if the shortest witness still
        exceeds _FORMAT_MAX_RESULT_LEN."""
        long_pad = "x" * (self._FORMAT_MAX_RESULT_LEN + 100)
        long_trail = "y" * (self._FORMAT_MAX_RESULT_LEN + 100)
        # Direct DP check: shortest witness wins over earlier 10000-char match.
        self.assertEqual(
            self._find_boundary_witness(
                [[long_pad + "ubu", "ubu"], ["ntu-22."], ["04" + long_trail, "04"]],
                "ubuntu-22.04",
                mode="contains",
            ),
            "ubuntu-22.04",
        )
        items15 = ", ".join(f"a{i:02d}" for i in range(1, 16))
        items16 = ", ".join(f"a{i:02d}" for i in range(1, 17))
        for label, wf_text in (
            (
                "short_witness_beats_earlier_oversized_option",
                "jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        a: [{items15}, '{long_pad}ubu', 'ubu']\n"
                f"        b: [{items15}, '04{long_trail}', '04']\n"
                "    runs-on: ${{ format('{0}ntu-22.{1}', matrix.a, matrix.b) }}\n",
            ),
            (
                "only_matching_witness_oversized_fails_closed",
                "jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        a: [{items16}, '{long_pad}ubun']\n"
                f"        b: [{items16}, 'tu-22']\n"
                "    runs-on: ${{ format('{0}{1}.04', matrix.a, matrix.b) }}\n",
            ),
            (
                "only_matching_witness_oversized_in_template_fails_closed",
                "jobs:\n  build:\n    strategy:\n      matrix:\n"
                f"        a: [{items16}, '{long_pad}22.{{0}}']\n"
                "    runs-on: ubuntu-${{ format(format('{0}', matrix.a), '04') }}\n",
            ),
        ):
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory(prefix=f"wf_bw_len_{label}_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(wf_text, encoding="utf-8")
                    with self.assertRaises(AssertionError):
                        self._assert_no_deprecated_ubuntu_22_04(wf_dir)

    def test_matrix_include_entries_never_merge_into_earlier_appended_includes(self):
        """Include entries only merge into original base rows, never into
        earlier appended include rows (disjoint keys, subsets, or post-base appends)."""
        disjoint_wf = (
            "jobs:\n"
            "  build:\n"
            "    strategy:\n"
            "      matrix:\n"
            "        include:\n"
            "          - os: ubuntu\n"
            '          - ver: "22.04"\n'
            "    runs-on: ${{ matrix.os }}-${{ matrix.ver }}\n"
        )
        base_plus_two_appends_wf = (
            "jobs:\n"
            "  build:\n"
            "    strategy:\n"
            "      matrix:\n"
            "        os: [macos-15]\n"
            "        include:\n"
            "          - os: ubuntu\n"
            "          - os: ubuntu\n"
            '            ver: "24.04"\n'
            '          - ver: "22.04"\n'
            "            os: linux\n"
            "    runs-on: ${{ matrix.os }}-${{ matrix.ver }}\n"
        )
        base_plus_disjoint_appends_wf = (
            "jobs:\n"
            "  build:\n"
            "    strategy:\n"
            "      matrix:\n"
            "        os: [macos-15]\n"
            "        include:\n"
            "          - os: ubuntu\n"
            "            tag: a\n"
            "          - os: ubuntu\n"
            "            tag: b\n"
            '            ver: "24.04"\n'
            "          - os: linux\n"
            '            ver: "22.04"\n'
            "    runs-on: ${{ matrix.os }}-${{ matrix.ver }}\n"
        )
        for label, wf_text in (
            ("disjoint_include_only", disjoint_wf),
            ("base_plus_two_appends", base_plus_two_appends_wf),
            ("base_plus_disjoint_appends", base_plus_disjoint_appends_wf),
        ):
            with self.subTest(clean=label):
                with tempfile.TemporaryDirectory(prefix=f"wf_inc_sep_{label}_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(wf_text, encoding="utf-8")
                    self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        # Subset include-only [{os: ubuntu, ver: "24.04"}, {os: ubuntu}] must
        # remain two separate rows rather than collapsing into one row.
        subset_yaml = (
            "matrix:\n"
            "  include:\n"
            "    - os: ubuntu\n"
            '      ver: "24.04"\n'
            "    - os: ubuntu\n"
        )
        root_ast, anchors = self._parse_yaml_document(subset_yaml)
        m_nodes = [v for k, _ln, v in root_ast[2] if k == "matrix"]
        expanded_rows = self._expand_concrete_matrix_rows(m_nodes, anchors)
        self.assertIsNotNone(expanded_rows)
        self.assertEqual(len(expanded_rows), 2)

        # Base matrix + two appended include entries where the second has matching
        # os must NOT merge into the first appended include row.
        base_and_two_appends_yaml = (
            "matrix:\n"
            "  os: [macos-15]\n"
            "  include:\n"
            "    - os: ubuntu\n"
            "    - os: ubuntu\n"
            '      ver: "22.04"\n'
        )
        root_b2, anchors_b2 = self._parse_yaml_document(base_and_two_appends_yaml)
        m_nodes_b2 = [v for k, _ln, v in root_b2[2] if k == "matrix"]
        expanded_b2 = self._expand_concrete_matrix_rows(m_nodes_b2, anchors_b2)
        self.assertIsNotNone(expanded_b2)
        self.assertEqual(len(expanded_b2), 3)

        # Base matrix + two appended include rows where the second has only a
        # new key (ver: "22.04") merges into the base row (macos), NOT into
        # the first appended row (ubuntu), so ubuntu-22.04 is never produced.
        base_plus_extra_key_wf = (
            "jobs:\n"
            "  build:\n"
            "    strategy:\n"
            "      matrix:\n"
            "        os: [macos]\n"
            "        include:\n"
            "          - os: ubuntu\n"
            '          - ver: "22.04"\n'
            "    runs-on: ${{ matrix.os }}-${{ matrix.ver }}\n"
        )
        with tempfile.TemporaryDirectory(prefix="wf_inc_base_only_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(base_plus_extra_key_wf, encoding="utf-8")
            self._assert_no_deprecated_ubuntu_22_04(wf_dir)

    def test_matrix_exclude_preserves_yaml_scalar_types(self):
        """Matrix exclude/include matching must respect YAML/JSON scalar types
        so numeric 22.04 does not exclude quoted string '22.04' (and vice versa)."""
        for label, wf_text in (
            (
                "string_axis_vs_number_exclude_fails",
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        os: [ubuntu]\n"
                '        ver: ["22.04", "24.04"]\n'
                "        exclude:\n"
                "          - os: ubuntu\n"
                "            ver: 22.04\n"
                "    runs-on: ${{ matrix.os }}-${{ matrix.ver }}\n",
            ),
            (
                "number_axis_vs_string_exclude_fails",
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        os: [ubuntu]\n"
                "        ver: [22.04, 24.04]\n"
                "        exclude:\n"
                "          - os: ubuntu\n"
                '            ver: "22.04"\n'
                "    runs-on: ${{ matrix.os }}-${{ matrix.ver }}\n",
            ),
            (
                "bool_axis_vs_quoted_bool_exclude_fails",
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        legacy: [true, false]\n"
                "        os: [ubuntu-22.04]\n"
                "        exclude:\n"
                '          - legacy: "true"\n'
                "          - legacy: false\n"
                "    runs-on: ${{ matrix.os }}\n",
            ),
        ):
            with self.subTest(bad=label):
                with tempfile.TemporaryDirectory(prefix=f"wf_type_bad_{label}_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(wf_text, encoding="utf-8")
                    with self.assertRaises(AssertionError):
                        self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        for label, wf_text in (
            (
                "string_axis_vs_string_exclude_passes",
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        os: [ubuntu]\n"
                '        ver: ["22.04", "24.04"]\n'
                "        exclude:\n"
                "          - os: ubuntu\n"
                '            ver: "22.04"\n'
                "    runs-on: ${{ matrix.os }}-${{ matrix.ver }}\n",
            ),
            (
                "number_axis_vs_number_exclude_passes",
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        os: [ubuntu]\n"
                "        ver: [22.04, 24.04]\n"
                "        exclude:\n"
                "          - os: ubuntu\n"
                "            ver: 22.04\n"
                "    runs-on: ${{ matrix.os }}-${{ matrix.ver }}\n",
            ),
            (
                "int_vs_float_numeric_exclude_passes",
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        os: [ubuntu]\n"
                "        major: [22, 24]\n"
                "        exclude:\n"
                "          - os: ubuntu\n"
                "            major: 22.0\n"
                "    runs-on: ${{ matrix.os }}-${{ matrix.major }}.04\n",
            ),
        ):
            with self.subTest(clean=label):
                with tempfile.TemporaryDirectory(prefix=f"wf_type_ok_{label}_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(wf_text, encoding="utf-8")
                    self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        # Direct JSON-AST vs YAML-AST scalar type equality checks.
        self.assertFalse(
            self._yaml_ast_values_equal(
                self._json_value_to_yaml_ast("22.04", 1),
                ("scalar", 1, "22.04", "plain"),
                {},
            )
        )
        self.assertTrue(
            self._yaml_ast_values_equal(
                self._json_value_to_yaml_ast(22.04, 1),
                ("scalar", 1, "22.04", "plain"),
                {},
            )
        )
        self.assertTrue(
            self._yaml_ast_values_equal(
                self._json_value_to_yaml_ast(22, 1),
                ("scalar", 1, "22.0", "plain"),
                {},
            )
        )
        self.assertFalse(
            self._yaml_ast_values_equal(
                self._json_value_to_yaml_ast(True, 1),
                ("scalar", 1, "true", "quoted"),
                {},
            )
        )
        self.assertTrue(
            self._yaml_ast_values_equal(
                self._json_value_to_yaml_ast(None, 1),
                ("scalar", 1, "~", "plain"),
                {},
            )
        )

    def test_matrix_include_dynamic_base_key_overlap_fails_closed(self):
        """When an include entry overlaps a base matrix key via a dynamic ${{ ... }}
        expression, per-row expansion must fail closed (return None) so axis-level
        evaluation still rejects reachable ubuntu-22.04 runners."""
        for label, wf_text in (
            (
                "dynamic_include_value_on_base_key",
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        tag: [a]\n"
                "        os: [ubuntu]\n"
                "        include:\n"
                '          - tag: "${{ format(\'{0}\', \'a\') }}"\n'
                '            ver: "22.04"\n'
                "    runs-on: ${{ matrix.os }}-${{ matrix.ver }}\n",
            ),
            (
                "dynamic_base_value_on_overlapping_include_key",
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                '        tag: ["${{ inputs.tag }}"]\n'
                "        os: [ubuntu]\n"
                "        include:\n"
                "          - tag: a\n"
                '            ver: "22.04"\n'
                "    runs-on: ${{ matrix.os }}-${{ matrix.ver }}\n",
            ),
        ):
            with self.subTest(bad=label):
                with tempfile.TemporaryDirectory(prefix=f"wf_inc_dyn_{label}_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(wf_text, encoding="utf-8")
                    with self.assertRaises(AssertionError):
                        self._assert_no_deprecated_ubuntu_22_04(wf_dir)

    def test_matrix_include_matches_only_base_keys_and_overwrites_added_keys(self):
        """Subsequent include entries match against original base_keys only and
        overwrite keys added by earlier include entries rather than splitting rows."""
        bad_wf = (
            "jobs:\n"
            "  build:\n"
            "    strategy:\n"
            "      matrix:\n"
            "        os: [ubuntu]\n"
            "        include:\n"
            "          - a: 1\n"
            "          - a: 2\n"
            '            ver: "22.04"\n'
            "    runs-on: ${{ matrix.os }}-${{ matrix.ver }}\n"
        )
        with tempfile.TemporaryDirectory(prefix="wf_inc_overwrite_bad_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(bad_wf, encoding="utf-8")
            with self.assertRaises(AssertionError):
                self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        clean_wf = (
            "jobs:\n"
            "  build:\n"
            "    strategy:\n"
            "      matrix:\n"
            "        os: [ubuntu]\n"
            "        include:\n"
            "          - a: 1\n"
            "          - a: 2\n"
            '            ver: "24.04"\n'
            "    runs-on: ${{ matrix.os }}-${{ matrix.ver }}\n"
        )
        with tempfile.TemporaryDirectory(prefix="wf_inc_overwrite_ok_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(clean_wf, encoding="utf-8")
            self._assert_no_deprecated_ubuntu_22_04(wf_dir)

    def test_matrix_dynamic_exclude_maybe_excluded_appends_standalone_include(self):
        """When exclude matching encounters ${{ ... }} on either a base row or
        the exclude entry, kept rows are marked maybe_excluded so include entries
        still append standalone rows covering the excluded branch."""
        bad_cases = (
            (
                "dynamic_base_row_concrete_exclude",
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                '        tag: ["${{ format(\'{0}\', \'a\') }}"]\n'
                '        ver: ["24.04"]\n'
                "        exclude:\n"
                "          - tag: a\n"
                "        include:\n"
                "          - extra: x\n"
                "    runs-on: ubuntu-${{ matrix.ver }}22.04\n",
            ),
            (
                "concrete_base_row_dynamic_exclude",
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        tag: [a]\n"
                '        ver: ["24.04"]\n'
                "        exclude:\n"
                '          - tag: "${{ format(\'{0}\', \'a\') }}"\n'
                "        include:\n"
                "          - extra: x\n"
                "    runs-on: ubuntu-${{ matrix.ver }}22.04\n",
            ),
            (
                "multi_row_maybe_excluded_ubuntu_branch",
                "jobs:\n"
                "  build:\n"
                "    strategy:\n"
                "      matrix:\n"
                "        os: [ubuntu, macos]\n"
                '        tag: ["${{ format(\'{0}\', \'a\') }}"]\n'
                '        ver: ["24.04"]\n'
                "        exclude:\n"
                "          - os: ubuntu\n"
                "            tag: a\n"
                "        include:\n"
                "          - os: ubuntu\n"
                "            extra: x\n"
                "    runs-on: ${{ matrix.os }}-${{ matrix.ver }}22.04\n",
            ),
        )
        for label, wf_text in bad_cases:
            with self.subTest(bad=label):
                with tempfile.TemporaryDirectory(prefix=f"wf_dyn_ex_bad_{label}_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(wf_text, encoding="utf-8")
                    with self.assertRaises(AssertionError):
                        self._assert_no_deprecated_ubuntu_22_04(wf_dir)

        clean_wf = (
            "jobs:\n"
            "  build:\n"
            "    strategy:\n"
            "      matrix:\n"
            '        tag: ["${{ format(\'{0}\', \'a\') }}"]\n'
            '        ver: ["24.04"]\n'
            "        exclude:\n"
            "          - tag: a\n"
            "        include:\n"
            "          - extra: x\n"
            "    runs-on: ubuntu-${{ matrix.ver }}24.04\n"
        )
        with tempfile.TemporaryDirectory(prefix="wf_dyn_ex_ok_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(clean_wf, encoding="utf-8")
            self._assert_no_deprecated_ubuntu_22_04(wf_dir)

    def test_format_witness_work_budget_caps_runtime_and_fails_closed(self):
        """Adversarial repeated-key x large-unrepeated format() inputs hit the
        cumulative witness work budget quickly and fail closed rather than hanging."""
        # Direct budget check on _find_correlated_boundary_witness.
        rep_opts = [f"u{i:03d}" for i in range(256)]
        unrep_opts = [f"b{i:04d}" for i in range(1025)]
        tiny_budget = [500]
        w_aborted = self._find_correlated_boundary_witness(
            [(0, rep_opts), (1, unrep_opts), (0, rep_opts)],
            "ubuntu-22.04",
            mode="contains",
            work_budget=tiny_budget,
        )
        self.assertIsNone(w_aborted)
        self.assertLess(tiny_budget[0], 0)

        # End-to-end adversarial workflow: uncorrelated DP finds 'ubuntu-22.04'
        # via ('ubuntu-', '', '22.04') while all 256 correlated assignments fail
        # across 1025 options in b, hitting the 250k cumulative work budget fast.
        a_items = ", ".join(
            ["'ubuntu-'", "'22.04'"] + [f"'u{i:03d}'" for i in range(254)]
        )
        b_items = ", ".join(["''"] + [f"'x{i:04d}'" for i in range(1024)])
        adv_wf = (
            "jobs:\n"
            "  build:\n"
            "    strategy:\n"
            "      matrix:\n"
            f"        a: [{a_items}]\n"
            f"        b: [{b_items}]\n"
            "    runs-on: ${{ format('{0}{1}{0}', matrix.a, matrix.b) }}\n"
        )
        budget_stats: dict[str, int] = {}
        t0 = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="wf_witness_budget_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(adv_wf, encoding="utf-8")
            with self.assertRaises(AssertionError):
                self._assert_no_deprecated_ubuntu_22_04(
                    wf_dir, _work_stats=budget_stats
                )
        self.assertLess(time.monotonic() - t0, 10.0)
        self.assertGreater(budget_stats.get("witness_budget_exhausted", 0), 0)
        self.assertGreater(
            budget_stats.get("witness_work_used", 0),
            self._FORMAT_WITNESS_WORK_BUDGET,
        )
        self.assertLess(
            budget_stats.get("witness_work_used", 0),
            2 * self._FORMAT_WITNESS_WORK_BUDGET,
        )

    def test_yaml_line_comment_ignores_apostrophe_in_plain_scalars(self):
        """Mid-scalar apostrophes and quotes inside unquoted YAML plain scalars
        do not open quoted spans, while real quoted scalars and expressions
        still shield inner `#` characters."""
        cases = [
            ("name: Bob's build # note", "note"),
            # Preserve check: paired mid-scalar apostrophes do not hide trailing `#`.
            ("name: rock 'n' roll # comment", "comment"),
            ("name: Bob's build", ""),
            (
                "uses: actions/checkout@0123456789abcdef0123456789abcdef01234567 # main branch",
                "main branch",
            ),
            (
                "  - uses: 'actions/checkout@0123456789abcdef0123456789abcdef01234567' # main branch",
                "main branch",
            ),
            ("'it''s # inside' # real comment", "real comment"),
            ('"foo \\"bar\\" # inside" # real', "real"),
            ("foo#notacomment", ""),
            ("run: ${{ 'a # b' }} # after expr", "after expr"),
            ("items: ['a # 1', \"b # 2\"] # list comment", "list comment"),
            ('map: {"k":"v # inside"} # flow map comment', "flow map comment"),
            (
                "uses: &ref 'actions/checkout@sha # not comment' # anchor comment",
                "anchor comment",
            ),
            ("uses: !!str 'a # b' # tag comment", "tag comment"),
            ("--- 'a # b' # c", "c"),
            ("... 'a # b' # c", "c"),
            ("--- # doc start", "doc start"),
            ("k: !<tag:yaml.org,2002:str> 'x # y' # z", "z"),
            ("# whole line comment", "whole line comment"),
            ("  # indented comment", "indented comment"),
            ('key: "unterminated # not a comment', ""),
            ('"uses":\'actions/checkout@sha # inner\' # outer', "outer"),
            ("url: https://example.com/Bob's # note", "note"),
        ]
        for raw_line, expected in cases:
            with self.subTest(raw_line=raw_line):
                self.assertEqual(
                    self._extract_yaml_line_comment(raw_line),
                    expected,
                )

    def test_multiword_branch_comment_maps_pinned_sha_to_github_digest_and_links_soak(
        self,
    ):
        """Multi-word branch tracking comments on a 40-hex SHA map to
        github-digest and link per-occurrence soak rules, while version/tag and
        prose comments stay on github-releases/github-tags."""
        sha = "0123456789abcdef0123456789abcdef01234567"
        branch_comments = [
            "main branch",
            "(main) branch",
            "'main' branch",
            '"main" branch',
            "`main` branch",
            "\u2018main\u2019 branch",
            "\u201cmain\u201d branch",
            "main {branch}",
            "main <tracked>",
            "master branch",
            "develop (tracking)",
            "main - tracked",
            "main, tracked",
            "main , tracked",
            "main ; tracked",
            "main -> tracked",
            "main => tracked",
            "main → tracked",
            "main =>tracked",
            "main →tracked",
            "main * tracked",
            "main ( tracked )",
            "main branch 4",
            "main branch 2024",
            "branch=main 4",
            "main branch 2024-01-01",
            "main branch (2024)",
            "main tracked since 2024-01-01",
            "main tracked at 1a2b3c4",
            "branch=main tracked since 2024-01-01",
            "branch=main tracked at 1a2b3c4",
            "refs/heads/main v4.2.0",
            "branch=refs/heads/main v4.2.0",
            "refs/heads/main tag: -",
            "refs/heads/main tag:-",
            "refs/heads/main tag :-",
            "refs/heads/main tag =-",
            "refs/heads/main tag = -",
            "main branch tag=",
            "main branch tag:-",
            "gh-pages tracked",
            "lts tracking",
            "edge tracked",
            "preview tracked",
            "team/foo tracked",
            "team/foo note",
            "team/foo pinned",
            "lts/20 tracked",
            "users/alice tracking",
            "staging tracked",
            "Refs/heads/main tracked",
            "Refs/heads/main (pinned)",
            "Refs/heads/main",
            "release/v1 branch",
            "release/v1 (tracked)",
            "release/v2 tracked",
            "feature/foo tracking",
            "staging branch",
            "staging (branch)",
            "branch=main",
            "branch=main (pinned)",
            "branch:main",
            "branch = main",
            "branch: main",
            "branch main",
            "{branch: main}",
            "<branch: main>",
            "\u2018branch: main\u2019",
            "tag",
        ]
        for comment in branch_comments:
            with self.subTest(branch_comment=comment):
                self.assertEqual(
                    self._extract_action_ref_from_value(
                        f"actions/checkout@{sha}",
                        trailing_comment=comment,
                    ),
                    ("actions/checkout", "action", sha, comment, ("github-digest",)),
                )

        non_branch_comments = [
            "v4.2.0 pinned",
            "v4.2.0 (branch)",
            "tag=v4.2.0 pinned",
            "tag:v4.2.0 pinned",
            "refs/tags/v4.2.0 (release)",
            "refs/tags/",
            "refs/tags/-",
            "tag=",
            "tag:-",
            "tag:",
            "tag:.",
            "(tag:)",
            "TAG:",
            "tag: branch",
            "branch:",
            "branch:.",
            "(branch:)",
            "BRANCH:",
            "actions/checkout v4",
            "owner/repo v4.2.0",
            "owner/repo (v4.2.0)",
            "owner/repo tag=v4.2.0",
            "owner/repo refs/tags/v4.2.0",
            "actions/checkout pinned for security",
            "main v4.2.0",
            "main v4",
            "main 1.2.3",
            "main 'v4.2.0'",
            'main "v4.2.0"',
            "main refs/tags/v4.2.0",
            "main tag=v4.2.0",
            "main pinned v4.2.0",
            "main - v4.2.0",
            "main @ v4.2.0",
            "main @v4.2.0",
            "main # v4.2.0",
            "main branch v4.2.0",
            "main branch 4.2.0",
            "main branch 4.x",
            "main branch ^4.2.0",
            "main branch ~4.2.0",
            "main branch ^v4.2.0",
            "main branch ~v4",
            "main branch release-v4.2.0",
            "main branch rel-1.2.3",
            "main branch ver4.2.0",
            "main branch pkg-v1.2.3",
            "main branch foo-v2",
            "main branch 'v4.2.0'",
            'main branch "v4.2.0"',
            "main branch `v4.2.0`",
            "main branch \u2018v4.2.0\u2019",
            "main branch \u201cv4.2.0\u201d",
            "main branch @v4.2.0",
            "main branch tag:v4.2.0",
            "main {branch} {v4.2.0}",
            "main <branch> <v4.2.0>",
            "main <tracked> <v4.2.0>",
            "main branch {v4.2.0}",
            "main branch <v4.2.0>",
            "main tracked v4.2.0",
            "refs/heads/main refs/tags/v4.2.0",
            "refs/heads/main 'refs/tags/v4.2.0'",
            'refs/heads/main "tag:v4.2.0"',
            "refs/heads/main `tag:v4.2.0`",
            "refs/heads/main tag:v4.2.0",
            "refs/heads/main tag: v4.2.0",
            "refs/heads/main (tag: v4.2.0)",
            "refs/heads/main, tag: v4.2.0",
            "refs/heads/main tag = v4.2.0",
            "refs/heads/main tag :v4.2.0",
            "refs/heads/main tag =v4.2.0",
            "branch=refs/heads/main tag: v4.2.0",
            "branch=refs/heads/main tag :v4.2.0",
            "branch=refs/heads/main tag =v4.2.0",
            "branch: refs/heads/main (tag: v4.2.0)",
            "release/v1 @v4.2.0",
            "release/v1 pinned v4.2.0",
            "branch: v4.2.0",
            "branch:v4.2.0",
            "branch = v4.2.0",
            "branch=v4.2.0",
            "branch v4.2.0",
            "{branch: v4.2.0}",
            "<branch: v4.2.0>",
            "branch=main v4.2.0",
            "branch=main ^4.2.0",
            "branch=main release-v4.2.0",
            "branch=main 'v4.2.0'",
            'branch=main "v4.2.0"',
            "branch=main pinned v4.2.0",
            "branch=main @v4.2.0",
            "issue tracking #123",
            "renovate tracked",
            "dependency tracked",
            "preview note",
            "edge case",
            "next release",
            "stable pin",
            "head commit",
            "dev only",
            "pinned for security",
            "release note",
        ]
        for comment in non_branch_comments:
            with self.subTest(non_branch_comment=comment):
                self.assertEqual(
                    self._extract_action_ref_from_value(
                        f"actions/checkout@{sha}",
                        trailing_comment=comment,
                    ),
                    (
                        "actions/checkout",
                        "action",
                        sha,
                        comment,
                        ("github-releases", "github-tags"),
                    ),
                )

        renovate_data = json.loads(
            TestRenovateRuntimePins._RENOVATE_PATH.read_text(encoding="utf-8")
        )
        ren_tester = TestRenovateRuntimePins()
        digest_override = {
            "matchManagers": ["github-actions"],
            "matchDatasources": ["github-digest"],
            "minimumReleaseAge": "1 day",
        }
        tag_override = {
            "matchManagers": ["github-actions"],
            "matchDatasources": ["github-releases", "github-tags"],
            "minimumReleaseAge": "1 day",
        }

        # Multi-word branch comment `@<sha> # main branch` links to github-digest.
        with tempfile.TemporaryDirectory(prefix="wf_branch_comment_soak_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(
                "jobs:\n"
                "  build:\n"
                "    runs-on: ubuntu-24.04\n"
                "    steps:\n"
                f"      - uses: actions/checkout@{sha} # main branch\n",
                encoding="utf-8",
            )
            ren_tester._assert_github_actions_soak_and_order(renovate_data, wf_dir)
            bad_digest = copy.deepcopy(renovate_data)
            bad_digest["packageRules"].append(digest_override)
            with self.assertRaises(AssertionError):
                ren_tester._assert_github_actions_soak_and_order(bad_digest, wf_dir)

        # Negative control: `@<sha> # v4.2.0 pinned` stays github-releases/github-tags.
        with tempfile.TemporaryDirectory(prefix="wf_tag_comment_soak_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(
                "jobs:\n"
                "  build:\n"
                "    runs-on: ubuntu-24.04\n"
                "    steps:\n"
                f"      - uses: actions/checkout@{sha} # v4.2.0 pinned\n",
                encoding="utf-8",
            )
            ok_digest = copy.deepcopy(renovate_data)
            ok_digest["packageRules"].append(digest_override)
            ren_tester._assert_github_actions_soak_and_order(ok_digest, wf_dir)
            bad_tag = copy.deepcopy(renovate_data)
            bad_tag["packageRules"].append(tag_override)
            with self.assertRaises(AssertionError):
                ren_tester._assert_github_actions_soak_and_order(bad_tag, wf_dir)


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
