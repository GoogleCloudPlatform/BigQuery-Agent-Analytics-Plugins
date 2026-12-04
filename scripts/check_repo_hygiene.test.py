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
import fnmatch
import importlib.util
import json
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

    def test_helpers_pinGitHubActionDigests_in_extends(self):
        """helpers:pinGitHubActionDigests must remain in extends so
        GitHub Actions (actions/*) are still SHA-pinned."""
        data = json.loads(self._RENOVATE_PATH.read_text(encoding="utf-8"))
        self.assertIn("extends", data, "renovate.json must have an extends array")
        self.assertIn(
            "helpers:pinGitHubActionDigests",
            data["extends"],
            "helpers:pinGitHubActionDigests must be in extends",
        )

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

    _REQUIRED_RUNTIME_PIN_NAMES = {
        "python",
        "node",
        "ubuntu",
        "actions/python-versions",
        "actions/node-versions",
    }

    _ALLOWED_SUPPRESSION_MATCHERS = frozenset({
        "matchManagers",
        "matchPackageNames",
        "matchPackagePatterns",
        "matchDepNames",
        "matchDepPatterns",
    })

    @staticmethod
    def _parse_release_age_hours(age: object) -> float | None:
        """Parse a Renovate minimumReleaseAge duration string into hours."""
        if not isinstance(age, str):
            return None
        match = re.fullmatch(
            r"(\d+)\s+(minute|minutes|hour|hours|day|days|week|weeks|month|months)",
            age.strip().lower(),
        )
        if not match:
            return None
        value = int(match.group(1))
        unit = match.group(2).rstrip("s")
        multipliers = {
            "minute": 1.0 / 60.0,
            "hour": 1.0,
            "day": 24.0,
            "week": 7.0 * 24.0,
            "month": 30.0 * 24.0,
        }
        return value * multipliers[unit]

    @staticmethod
    def _rule_matches_github_actions(rule: dict) -> bool:
        """Return True when *rule* applies to the github-actions manager."""
        excluded = rule.get("excludeManagers") or []
        if isinstance(excluded, list) and "github-actions" in excluded:
            return False
        if "matchManagers" not in rule or rule["matchManagers"] is None:
            return True
        managers = rule["matchManagers"]
        return isinstance(managers, list) and "github-actions" in managers

    @staticmethod
    def _compile_regex_literal(entry: str) -> re.Pattern[str] | None:
        """Parse a Renovate ``/pattern/flags`` literal into a compiled regex."""
        match = re.fullmatch(r"/(.*)/([imsx]*)", entry, re.DOTALL)
        if not match:
            return None
        flag_map = {
            "i": re.IGNORECASE,
            "m": re.MULTILINE,
            "s": re.DOTALL,
            "x": re.VERBOSE,
        }
        flags = 0
        for flag_char in match.group(2):
            flags |= flag_map[flag_char]
        return re.compile(match.group(1), flags)

    @classmethod
    def _name_entry_matches(cls, entry: object, pkg: str) -> bool:
        """Match a single Renovate package/dep name entry (exact, glob, or /regex/flags)."""
        if not isinstance(entry, str):
            return False
        regex = cls._compile_regex_literal(entry)
        if regex is not None:
            return regex.search(pkg) is not None
        return fnmatch.fnmatchcase(pkg, entry)

    @classmethod
    def _name_list_matches(cls, entries: object, pkg: str) -> bool:
        """Evaluate a Renovate name list with ``!`` negation semantics."""
        if not isinstance(entries, list) or not entries:
            return False
        negatives = [
            entry[1:]
            for entry in entries
            if isinstance(entry, str) and entry.startswith("!")
        ]
        positives = [
            entry
            for entry in entries
            if not (isinstance(entry, str) and entry.startswith("!"))
        ]
        if any(cls._name_entry_matches(neg, pkg) for neg in negatives):
            return False
        if not positives:
            return True
        return any(cls._name_entry_matches(pos, pkg) for pos in positives)

    @classmethod
    def _pattern_list_matches(cls, patterns: object, pkg: str) -> bool:
        """Evaluate a Renovate regex pattern list against *pkg*."""
        if not isinstance(patterns, list) or not patterns:
            return False
        for pat in patterns:
            if not isinstance(pat, str):
                continue
            regex = cls._compile_regex_literal(pat)
            if regex is not None:
                if regex.search(pkg) is not None:
                    return True
            elif re.search(pat, pkg) is not None:
                return True
        return False

    @classmethod
    def _rule_matches_package(cls, rule: dict, pkg: str) -> bool:
        """Return True when *rule*'s package/dep matchers cover *pkg*."""
        for excl_names_key in ("excludePackageNames", "excludeDepNames"):
            excl_names = rule.get(excl_names_key)
            if excl_names is not None and cls._name_list_matches(excl_names, pkg):
                return False
        for excl_patterns_key in ("excludePackagePatterns", "excludeDepPatterns"):
            excl_patterns = rule.get(excl_patterns_key)
            if excl_patterns is not None and cls._pattern_list_matches(
                excl_patterns, pkg
            ):
                return False

        name_matchers = [
            rule[key]
            for key in ("matchPackageNames", "matchDepNames")
            if key in rule and rule[key] is not None
        ]
        pattern_matchers = [
            rule[key]
            for key in ("matchPackagePatterns", "matchDepPatterns")
            if key in rule and rule[key] is not None
        ]
        if not name_matchers and not pattern_matchers:
            return True
        for names in name_matchers:
            if not cls._name_list_matches(names, pkg):
                return False
        for patterns in pattern_matchers:
            if not cls._pattern_list_matches(patterns, pkg):
                return False
        return True

    @classmethod
    def _is_unrestricted_suppression_rule(cls, rule: dict) -> bool:
        """Return True when an enabled:false rule has no extra narrowing matchers."""
        if rule.get("isVulnerabilityAlert") is True:
            return False
        matcher_keys = {
            key for key in rule if key.startswith(("match", "exclude"))
        }
        return matcher_keys.issubset(cls._ALLOWED_SUPPRESSION_MATCHERS)

    def _assert_runtime_pins_disabled(self, data: dict) -> None:
        """Assert every pinned runtime/package stays effectively enabled:false."""
        rules = data.get("packageRules", [])
        self.assertTrue(rules, "renovate.json must define packageRules")

        found_rule = False
        for rule in rules:
            managers = rule.get("matchManagers") or []
            raw_names = rule.get("matchPackageNames")
            names = set(raw_names) if isinstance(raw_names, list) else set()
            enabled = rule.get("enabled")
            if (
                isinstance(managers, list)
                and "github-actions" in managers
                and self._REQUIRED_RUNTIME_PIN_NAMES.issubset(names)
                and enabled is False
                and self._is_unrestricted_suppression_rule(rule)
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

        # Evaluate Renovate's last-matching-rule enabled state per package,
        # treating missing matchManagers as unrestricted across managers.
        # Narrowed enabled:false rules may not count as suppression, while
        # any enabled:true rule (even narrowed) can still re-enable updates.
        effective_enabled = {pkg: True for pkg in self._REQUIRED_RUNTIME_PIN_NAMES}
        for rule in rules:
            if not self._rule_matches_github_actions(rule):
                continue
            enabled = rule.get("enabled")
            if not isinstance(enabled, bool):
                continue
            if enabled is False and not self._is_unrestricted_suppression_rule(rule):
                continue
            for pkg in self._REQUIRED_RUNTIME_PIN_NAMES:
                if self._rule_matches_package(rule, pkg):
                    effective_enabled[pkg] = enabled

        still_enabled = sorted(
            pkg for pkg, enabled in effective_enabled.items() if enabled is not False
        )
        self.assertEqual(
            still_enabled,
            [],
            "Pinned runtime/package names under github-actions must remain "
            f"effectively enabled:false, but these stayed enabled: {still_enabled}",
        )

    def _assert_github_actions_soak_and_order(self, data: dict) -> None:
        """Assert the general 3-day soak rule, rule order, and no soak bypasses."""
        rules = data.get("packageRules", [])
        self.assertTrue(rules, "renovate.json must define packageRules")

        soak_index = None
        runtime_pin_index = None
        for idx, rule in enumerate(rules):
            matcher_keys = {
                key for key in rule if key.startswith(("match", "exclude"))
            }
            age_hours = self._parse_release_age_hours(rule.get("minimumReleaseAge"))
            if (
                soak_index is None
                and matcher_keys == {"matchManagers"}
                and rule.get("matchManagers") == ["github-actions"]
                and rule.get("isVulnerabilityAlert") is not True
                and rule.get("enabled") is not False
                and age_hours is not None
                and age_hours >= 72.0
                and rule.get("internalChecksFilter") == "strict"
            ):
                soak_index = idx
            managers = rule.get("matchManagers") or []
            raw_names = rule.get("matchPackageNames")
            names = set(raw_names) if isinstance(raw_names, list) else set()
            if (
                isinstance(managers, list)
                and "github-actions" in managers
                and self._REQUIRED_RUNTIME_PIN_NAMES.issubset(names)
                and rule.get("enabled") is False
                and self._is_unrestricted_suppression_rule(rule)
            ):
                runtime_pin_index = idx

        self.assertIsNotNone(
            soak_index,
            "renovate.json must include a general github-actions packageRule "
            "with matchManagers: ['github-actions'] as its only matcher, "
            "minimumReleaseAge >= 3 days, and internalChecksFilter: 'strict'",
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
            if not self._rule_matches_github_actions(later_rule):
                continue
            if later_rule.get("isVulnerabilityAlert") is True:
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
            if (
                "internalChecksFilter" in later_rule
                and later_rule["internalChecksFilter"] != "strict"
            ):
                self.fail(
                    "No later rule matching github-actions (or omitting "
                    "matchManagers) may clear or weaken internalChecksFilter"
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

    def test_soak_guard_rejects_matchDatasources_bypass(self):
        """Adding matchDatasources to the general soak rule narrows it off
        github-tags and must fail the soak guard."""
        data = json.loads(self._RENOVATE_PATH.read_text(encoding="utf-8"))
        mutated = copy.deepcopy(data)
        mutated["packageRules"][0]["matchDatasources"] = ["github-releases"]
        with self.assertRaises(AssertionError):
            self._assert_github_actions_soak_and_order(mutated)

    def test_soak_guard_rejects_shortened_minimumReleaseAge(self):
        """Shortening minimumReleaseAge below 3 days (e.g. '1 hour') must
        fail the soak guard."""
        data = json.loads(self._RENOVATE_PATH.read_text(encoding="utf-8"))
        mutated = copy.deepcopy(data)
        mutated["packageRules"][0]["minimumReleaseAge"] = "1 hour"
        with self.assertRaises(AssertionError):
            self._assert_github_actions_soak_and_order(mutated)

    def test_soak_guard_rejects_later_package_override_and_unrestricted_clear(self):
        """A later rule overriding minimumReleaseAge < 3 days or clearing
        internalChecksFilter (with github-actions or omitted matchManagers)
        must fail the soak guard, while isVulnerabilityAlert:true is allowed."""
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
        ):
            with self.subTest(extra_rule=extra_rule):
                mutated = copy.deepcopy(data)
                mutated["packageRules"].append(extra_rule)
                with self.assertRaises(AssertionError):
                    self._assert_github_actions_soak_and_order(mutated)

        vuln_mutated = copy.deepcopy(data)
        vuln_mutated["packageRules"].append(
            {
                "matchManagers": ["github-actions"],
                "isVulnerabilityAlert": True,
                "minimumReleaseAge": None,
            }
        )
        self._assert_github_actions_soak_and_order(vuln_mutated)

    def test_runner_reenable_guard_rejects_package_only_enable_rule(self):
        """Later package-only, glob, negation, and regex-flag enable rules
        must fail the runner suppression guard, while unrelated matchDepNames
        does not falsely fail."""
        data = json.loads(self._RENOVATE_PATH.read_text(encoding="utf-8"))
        for extra_rule in (
            {"matchPackageNames": ["ubuntu"], "enabled": True},
            {"matchPackageNames": ["ubun*"], "enabled": True},
            {"matchPackageNames": ["!actions/checkout"], "enabled": True},
            {"matchPackageNames": ["/ubuntu/i"], "enabled": True},
        ):
            with self.subTest(extra_rule=extra_rule):
                mutated = copy.deepcopy(data)
                mutated["packageRules"].append(extra_rule)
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
                mutated["packageRules"][1][key] = value
                with self.assertRaises(AssertionError):
                    self._assert_runtime_pins_disabled(mutated)
                with self.assertRaises(AssertionError):
                    self._assert_github_actions_soak_and_order(mutated)

    def test_no_allowedVersions_for_python_or_node(self):
        """No packageRule may use allowedVersions for python or node.
        The python-version and node-version datasources do not support
        range expressions, so allowedVersions is silently ignored and
        updates still queue."""
        data = json.loads(self._RENOVATE_PATH.read_text(encoding="utf-8"))
        rules = data.get("packageRules", [])
        for rule in rules:
            names = rule.get("matchPackageNames", [])
            if "allowedVersions" in rule:
                bad = set(names) & {"python", "node"}
                self.assertFalse(
                    bad,
                    f"Rule for {bad} uses allowedVersions, which is ignored "
                    "by python/node datasources — use enabled:false instead",
                )


class TestWorkflowRunners(unittest.TestCase):
    """Verify GitHub Actions workflows do not use deprecated runner images."""

    _WORKFLOWS_DIR = (
        Path(__file__).resolve().parent.parent / ".github" / "workflows"
    )

    @staticmethod
    def _strip_yaml_comment(line: str) -> str:
        """Strip a trailing YAML ``# ...`` comment outside quoted strings."""
        in_single = False
        in_double = False
        escaped = False
        idx = 0
        length = len(line)
        while idx < length:
            ch = line[idx]
            if in_double:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == '"':
                    in_double = False
                idx += 1
            elif in_single:
                if ch == "'":
                    if idx + 1 < length and line[idx + 1] == "'":
                        idx += 2
                        continue
                    in_single = False
                idx += 1
            else:
                can_open_quote = idx == 0 or line[idx - 1] in (
                    " ",
                    "\t",
                    "[",
                    "{",
                    ",",
                    ":",
                )
                if ch == '"' and can_open_quote:
                    in_double = True
                elif ch == "'" and can_open_quote:
                    in_single = True
                elif ch == "#" and (idx == 0 or line[idx - 1] in (" ", "\t")):
                    return line[:idx]
                idx += 1
        return line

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
        offenders: list[str] = []
        for wf in workflow_files:
            text = wf.read_text(encoding="utf-8")
            for lineno, line in enumerate(text.splitlines(), 1):
                code_part = self._strip_yaml_comment(line)
                if "ubuntu-22.04" in code_part.lower():
                    offenders.append(f"{wf.name}:{lineno}: {line.strip()}")
        self.assertEqual(
            offenders,
            [],
            "Deprecated ubuntu-22.04 found in GitHub Actions workflows "
            "(migrate to ubuntu-24.04):\n" + "\n".join(offenders),
        )

    def test_no_deprecated_ubuntu_22_04(self):
        """No workflow under .github/workflows/ may reference deprecated
        ubuntu-22.04 runners."""
        self._assert_no_deprecated_ubuntu_22_04(self._WORKFLOWS_DIR)

    def test_yaml_comments_referencing_ubuntu_22_04_are_ignored(self):
        """Comments mentioning ubuntu-22.04 outside quotes must be accepted."""
        with tempfile.TemporaryDirectory(prefix="wf_runner_ok_") as tmp:
            wf_dir = Path(tmp)
            (wf_dir / "ci.yml").write_text(
                "name: Bob's workflow  # migrated from ubuntu-22.04\n"
                "jobs:\n"
                "  test:\n"
                "    # runs-on: ubuntu-22.04\n"
                "    runs-on: ubuntu-24.04  # migrated from ubuntu-22.04\n"
                "    env:\n"
                "      NOTE: 'it''s ok'  # migrated from ubuntu-22.04\n",
                encoding="utf-8",
            )
            self._assert_no_deprecated_ubuntu_22_04(wf_dir)

    def test_actual_ubuntu_22_04_fails_with_or_without_quotes_and_comments(self):
        """Actual ubuntu-22.04 runner strings (unquoted or quoted) must fail."""
        for runner_line in (
            "    runs-on: ubuntu-22.04\n",
            '    runs-on: "ubuntu-22.04"  # legacy\n',
            "    runs-on: 'ubuntu-22.04'\n",
            '    runs-on: "ubuntu-22.04 # inside quotes"\n',
            "    runs-on: 'it''s # ubuntu-22.04'\n",
        ):
            with self.subTest(runner_line=runner_line.strip()):
                with tempfile.TemporaryDirectory(prefix="wf_runner_bad_") as tmp:
                    wf_dir = Path(tmp)
                    (wf_dir / "ci.yml").write_text(
                        "jobs:\n  test:\n" + runner_line,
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
