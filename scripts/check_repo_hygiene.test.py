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


_MIN_SOAK_SECONDS = 3 * 24 * 60 * 60
_DURATION_UNIT_SECONDS = {
    "s": 1,
    "sec": 1,
    "secs": 1,
    "second": 1,
    "seconds": 1,
    "m": 60,
    "min": 60,
    "mins": 60,
    "minute": 60,
    "minutes": 60,
    "h": 3600,
    "hr": 3600,
    "hrs": 3600,
    "hour": 3600,
    "hours": 3600,
    "d": 86400,
    "day": 86400,
    "days": 86400,
    "w": 604800,
    "wk": 604800,
    "wks": 604800,
    "week": 604800,
    "weeks": 604800,
}
_ACTION_DATASOURCES = ("github-tags", "github-releases")
_NARROWING_PIN_MATCHERS = frozenset(
    {
        "matchManagers",
        "matchPackageNames",
        "matchPackagePatterns",
        "excludeManagers",
        "excludePackageNames",
        "excludePackagePatterns",
    }
)


def _parse_renovate_duration_seconds(value: object) -> Optional[int]:
    """Parse a Renovate duration string (or 0) into seconds, or None if invalid."""
    if isinstance(value, bool):
        return None
    if value == 0 or value == "0":
        return 0
    if not isinstance(value, str):
        return None
    match = re.fullmatch(r"\s*(\d+)\s*([a-zA-Z]+)\s*", value)
    if not match:
        return None
    unit_seconds = _DURATION_UNIT_SECONDS.get(match.group(2).lower())
    if unit_seconds is None:
        return None
    return int(match.group(1)) * unit_seconds


def _regex_matches(pattern: str, text: str) -> bool:
    """Match a Renovate regex pattern (plain or /expr/flags) against *text*."""
    expr = pattern
    flags = 0
    if pattern.startswith("/") and pattern.rfind("/") > 0:
        last_slash = pattern.rfind("/")
        expr = pattern[1:last_slash]
        flag_str = pattern[last_slash + 1 :]
        if "i" in flag_str:
            flags |= re.IGNORECASE
        if "m" in flag_str:
            flags |= re.MULTILINE
        if "s" in flag_str:
            flags |= re.DOTALL
    try:
        return bool(re.search(expr, text, flags))
    except re.error as exc:
        raise ValueError(f"Invalid regex pattern {pattern!r}: {exc}") from exc


def _package_name_matches_one(pattern: str, package_name: str) -> bool:
    """Match a single Renovate matchPackageNames entry against *package_name*."""
    if pattern.startswith("/") and pattern.rfind("/") > 0:
        return _regex_matches(pattern, package_name)
    if any(ch in pattern for ch in "*?["):
        return fnmatch.fnmatchcase(package_name, pattern)
    return package_name == pattern


def _package_list_matches(patterns: object, package_name: str) -> bool:
    """Match a Renovate matchPackageNames/excludePackageNames list."""
    if not isinstance(patterns, list) or not patterns:
        return False
    positives = [p for p in patterns if isinstance(p, str) and not p.startswith("!")]
    negatives = [p[1:] for p in patterns if isinstance(p, str) and p.startswith("!")]
    if any(_package_name_matches_one(neg, package_name) for neg in negatives):
        return False
    if positives:
        return any(_package_name_matches_one(pos, package_name) for pos in positives)
    return True


def _rule_matcher_keys(rule: dict) -> set[str]:
    return {k for k in rule if k.startswith(("match", "exclude"))}


def _rule_matches_manager(rule: dict, manager: str) -> bool:
    """Return True if *rule* applies to *manager* (missing matchManagers = all)."""
    excluded = rule.get("excludeManagers")
    if isinstance(excluded, list) and manager in excluded:
        return False
    if "matchManagers" not in rule:
        return True
    managers = rule["matchManagers"]
    return isinstance(managers, list) and manager in managers


def _rule_matches_datasource(rule: dict, datasource: str) -> bool:
    """Return True if *rule* applies to *datasource* (missing = all)."""
    excluded = rule.get("excludeDatasources")
    if isinstance(excluded, list) and datasource in excluded:
        return False
    if "matchDatasources" not in rule:
        return True
    datasources = rule["matchDatasources"]
    return isinstance(datasources, list) and datasource in datasources


def _rule_matches_package(rule: dict, package_name: str) -> bool:
    """Return True if *rule* matches *package_name*."""
    if "excludePackageNames" in rule and _package_list_matches(
        rule["excludePackageNames"], package_name
    ):
        return False
    if "excludePackagePatterns" in rule:
        excl_pats = rule["excludePackagePatterns"]
        if isinstance(excl_pats, list) and any(
            isinstance(p, str) and _regex_matches(p, package_name)
            for p in excl_pats
        ):
            return False
    if "matchPackageNames" in rule and not _package_list_matches(
        rule["matchPackageNames"], package_name
    ):
        return False
    if "matchPackagePatterns" in rule:
        match_pats = rule["matchPackagePatterns"]
        if not isinstance(match_pats, list) or not any(
            isinstance(p, str) and _regex_matches(p, package_name)
            for p in match_pats
        ):
            return False
    return True


def _strip_yaml_comment(line: str) -> str:
    """Return *line* with any unquoted YAML comment removed."""
    in_single = False
    in_double = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_single:
            if ch == "'":
                if i + 1 < n and line[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
        elif in_double:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "#" and (i == 0 or line[i - 1] in " \t"):
                return line[:i]
            if ch == "'" and (i == 0 or line[i - 1] in " \t:-[{,?"):
                in_single = True
            elif ch == '"' and (i == 0 or line[i - 1] in " \t:-[{,?"):
                in_double = True
        i += 1
    return line


def _extract_workflow_pinned_actions(workflows_dir: Path) -> set[str]:
    """Extract GitHub Action owner/repo names referenced via uses: in workflows."""
    actions: set[str] = set()
    for wf in sorted(workflows_dir.iterdir()):
        if not (wf.is_file() and wf.suffix in (".yml", ".yaml")):
            continue
        for line in wf.read_text(encoding="utf-8").splitlines():
            code = _strip_yaml_comment(line)
            match = re.search(r'(?:^|\s|-)uses:\s*["\']?([^"\'\s@#]+)', code)
            if not match:
                continue
            ref = match.group(1)
            if ref.startswith("./") or ref.startswith("docker://"):
                continue
            parts = ref.split("/")
            if len(parts) >= 2:
                actions.add(f"{parts[0]}/{parts[1]}")
    return actions


def _find_deprecated_runner_lines(filename: str, text: str) -> list[str]:
    """Return formatted lines referencing deprecated ubuntu-22.04 outside YAML comments."""
    offenders: list[str] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        code = _strip_yaml_comment(line)
        if "ubuntu-22.04" in code.lower():
            offenders.append(f"{filename}:{lineno}: {line.strip()}")
    return offenders


def _find_deprecated_runners(workflows_dir: Path) -> list[str]:
    """Scan all workflow YAML files in *workflows_dir* for deprecated runners."""
    workflow_files = sorted(
        p
        for p in workflows_dir.iterdir()
        if p.is_file() and p.suffix in (".yml", ".yaml")
    )
    if not workflow_files:
        return [f"Expected workflow files under {workflows_dir}"]
    offenders: list[str] = []
    for wf in workflow_files:
        offenders.extend(
            _find_deprecated_runner_lines(wf.name, wf.read_text(encoding="utf-8"))
        )
    return offenders


def _validate_renovate_rules(
    data: dict, pinned_actions: set[str], required_pins: set[str]
) -> list[str]:
    """Validate Renovate soak, ordering, and runtime-pin suppression invariants."""
    errors: list[str] = []
    rules = data.get("packageRules", [])
    if not isinstance(rules, list) or not rules:
        return ["renovate.json must define packageRules"]
    if not pinned_actions:
        return ["Expected at least one pinned GitHub Action in workflows"]

    soak_index: Optional[int] = None
    runtime_pin_index: Optional[int] = None
    for idx, rule in enumerate(rules):
        if not isinstance(rule, dict):
            errors.append(f"packageRules[{idx}] must be an object")
            continue
        matchers = _rule_matcher_keys(rule)
        age = rule.get("minimumReleaseAge")
        if (
            matchers == {"matchManagers"}
            and rule.get("matchManagers") == ["github-actions"]
            and rule.get("enabled") is not False
            and isinstance(age, str)
            and re.sub(r"\s+", " ", age.strip().lower()) == "3 days"
            and rule.get("internalChecksFilter") == "strict"
            and rule.get("minimumReleaseAgeBehaviour", "timestamp-required")
            == "timestamp-required"
        ):
            soak_index = idx
        names = rule.get("matchPackageNames", [])
        if (
            matchers == {"matchManagers", "matchPackageNames"}
            and rule.get("matchManagers") == ["github-actions"]
            and isinstance(names, list)
            and required_pins.issubset(set(names))
            and rule.get("enabled") is False
            and "allowedVersions" not in rule
        ):
            runtime_pin_index = idx

    if soak_index is None:
        errors.append(
            "renovate.json must include a general github-actions packageRule "
            "with matchManagers: ['github-actions'] as the only matcher, "
            "minimumReleaseAge: '3 days', internalChecksFilter: 'strict', "
            "and no laxer minimumReleaseAgeBehaviour"
        )
    else:
        desc = (rules[soak_index].get("description") or "").lower()
        if "routine" not in desc or (
            "vulnerability" not in desc and "security" not in desc
        ):
            errors.append(
                "The general github-actions soak rule description must clarify "
                "that it covers routine updates and note how vulnerability or "
                "security updates are handled immediately"
            )

    if runtime_pin_index is None:
        errors.append(
            "No rule found that disables all required runtime pins under "
            "github-actions with enabled:false"
        )
    if (
        soak_index is not None
        and runtime_pin_index is not None
        and soak_index >= runtime_pin_index
    ):
        errors.append(
            "The general github-actions minimumReleaseAge rule must appear "
            "before the runtime-pin enabled:false rule"
        )

    for action_pkg in sorted(pinned_actions):
        eff_age: object = None
        eff_filter: object = None
        eff_behaviour: object = "timestamp-required"
        for rule in rules:
            if not isinstance(rule, dict):
                continue
            try:
                matches = (
                    _rule_matches_manager(rule, "github-actions")
                    and _rule_matches_datasource(rule, "github-tags")
                    and _rule_matches_package(rule, action_pkg)
                )
            except ValueError as exc:
                errors.append(str(exc))
                matches = False
            if not matches:
                continue
            if "minimumReleaseAge" in rule:
                eff_age = rule["minimumReleaseAge"]
            if "internalChecksFilter" in rule:
                eff_filter = rule["internalChecksFilter"]
            if "minimumReleaseAgeBehaviour" in rule:
                eff_behaviour = rule["minimumReleaseAgeBehaviour"]
        eff_seconds = _parse_renovate_duration_seconds(eff_age)
        if eff_seconds is None or eff_seconds < _MIN_SOAK_SECONDS:
            errors.append(
                f"Effective minimumReleaseAge for pinned action '{action_pkg}' "
                f"must be >= 3 days, got {eff_age!r}"
            )
        if eff_filter != "strict":
            errors.append(
                f"Effective internalChecksFilter for pinned action '{action_pkg}' "
                f"must be 'strict', got {eff_filter!r}"
            )
        if eff_behaviour != "timestamp-required":
            errors.append(
                f"Effective minimumReleaseAgeBehaviour for pinned action "
                f"'{action_pkg}' must be 'timestamp-required', got {eff_behaviour!r}"
            )

    if soak_index is not None:
        for idx, later_rule in enumerate(rules[soak_index + 1 :], soak_index + 1):
            if not isinstance(later_rule, dict):
                continue
            if not _rule_matches_manager(later_rule, "github-actions"):
                continue
            if not any(
                _rule_matches_datasource(later_rule, ds)
                for ds in _ACTION_DATASOURCES
            ):
                continue
            if "minimumReleaseAge" in later_rule:
                later_secs = _parse_renovate_duration_seconds(
                    later_rule["minimumReleaseAge"]
                )
                if later_secs is None or later_secs < _MIN_SOAK_SECONDS:
                    errors.append(
                        f"packageRules[{idx}] weakens minimumReleaseAge for "
                        f"github-actions to {later_rule['minimumReleaseAge']!r}"
                    )
            if (
                "internalChecksFilter" in later_rule
                and later_rule["internalChecksFilter"] != "strict"
            ):
                errors.append(
                    f"packageRules[{idx}] weakens internalChecksFilter for "
                    f"github-actions to {later_rule['internalChecksFilter']!r}"
                )
            if (
                "minimumReleaseAgeBehaviour" in later_rule
                and later_rule["minimumReleaseAgeBehaviour"] != "timestamp-required"
            ):
                errors.append(
                    f"packageRules[{idx}] weakens minimumReleaseAgeBehaviour "
                    f"for github-actions to "
                    f"{later_rule['minimumReleaseAgeBehaviour']!r}"
                )

    for pin_name in sorted(required_pins):
        eff_enabled = True
        for rule in rules:
            if not isinstance(rule, dict):
                continue
            try:
                matches = _rule_matches_manager(
                    rule, "github-actions"
                ) and _rule_matches_package(rule, pin_name)
            except ValueError as exc:
                errors.append(str(exc))
                matches = False
            if not matches:
                continue
            enabled = rule.get("enabled")
            if enabled is True:
                datasources = rule.get("matchDatasources")
                if datasources is None or (
                    isinstance(datasources, list) and len(datasources) > 0
                ):
                    eff_enabled = True
            elif enabled is False:
                if _rule_matcher_keys(rule).issubset(_NARROWING_PIN_MATCHERS):
                    eff_enabled = False
        if eff_enabled is not False:
            errors.append(
                f"Effective enabled state for runtime pin '{pin_name}' must "
                f"remain False, got {eff_enabled!r}"
            )

    return errors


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

    def test_runtime_pins_disabled(self):
        """python, node, and ubuntu must be disabled under github-actions
        via enabled:false — NOT via allowedVersions, which the
        python-version / node-version datasources ignore."""
        data = json.loads(self._RENOVATE_PATH.read_text(encoding="utf-8"))
        pinned_actions = _extract_workflow_pinned_actions(self._WORKFLOWS_DIR)
        errors = _validate_renovate_rules(
            data, pinned_actions, self._REQUIRED_RUNTIME_PIN_NAMES
        )
        self.assertEqual(errors, [], "\n".join(errors))

    def test_github_actions_minimum_release_age_and_rule_order(self):
        """github-actions updates must soak via minimumReleaseAge with
        internalChecksFilter: strict, ordered before the runtime-pin
        enabled:false rule so the later suppression rule still overrides."""
        data = json.loads(self._RENOVATE_PATH.read_text(encoding="utf-8"))
        pinned_actions = _extract_workflow_pinned_actions(self._WORKFLOWS_DIR)
        errors = _validate_renovate_rules(
            data, pinned_actions, self._REQUIRED_RUNTIME_PIN_NAMES
        )
        self.assertEqual(errors, [], "\n".join(errors))

    def test_soak_guard_rejects_bypass_mutations(self):
        """Verify soak guard fails closed against datasource narrowing,
        shortened soak durations, laxer filters, missing description clarity,
        and later action-specific overrides."""
        base = json.loads(self._RENOVATE_PATH.read_text(encoding="utf-8"))
        pinned_actions = _extract_workflow_pinned_actions(self._WORKFLOWS_DIR)

        # 1. Narrowing general soak rule with matchDatasources: ["github-releases"]
        mut_ds = json.loads(json.dumps(base))
        mut_ds["packageRules"][0]["matchDatasources"] = ["github-releases"]
        self.assertTrue(
            _validate_renovate_rules(
                mut_ds, pinned_actions, self._REQUIRED_RUNTIME_PIN_NAMES
            )
        )

        # 2. Shortening soak duration to "1 hour"
        mut_short = json.loads(json.dumps(base))
        mut_short["packageRules"][0]["minimumReleaseAge"] = "1 hour"
        self.assertTrue(
            _validate_renovate_rules(
                mut_short, pinned_actions, self._REQUIRED_RUNTIME_PIN_NAMES
            )
        )

        # 3. Laxer internalChecksFilter or minimumReleaseAgeBehaviour
        mut_filter = json.loads(json.dumps(base))
        mut_filter["packageRules"][0]["internalChecksFilter"] = "flexible"
        self.assertTrue(
            _validate_renovate_rules(
                mut_filter, pinned_actions, self._REQUIRED_RUNTIME_PIN_NAMES
            )
        )
        mut_beh = json.loads(json.dumps(base))
        mut_beh["packageRules"][0]["minimumReleaseAgeBehaviour"] = "timestamp-optional"
        self.assertTrue(
            _validate_renovate_rules(
                mut_beh, pinned_actions, self._REQUIRED_RUNTIME_PIN_NAMES
            )
        )

        # 4. Later rule overriding actions/checkout to 0 days (with & without matchManagers)
        for override_rule in (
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
                "matchPackagePatterns": ["^actions/"],
                "minimumReleaseAge": "1 hour",
            },
        ):
            mut_override = json.loads(json.dumps(base))
            mut_override["packageRules"].append(override_rule)
            self.assertTrue(
                _validate_renovate_rules(
                    mut_override, pinned_actions, self._REQUIRED_RUNTIME_PIN_NAMES
                ),
                f"Expected override {override_rule!r} to be rejected",
            )

        # 5. Description missing routine/vulnerability clarity
        mut_desc = json.loads(json.dumps(base))
        mut_desc["packageRules"][0]["description"] = "Soak all updates for 3 days."
        self.assertTrue(
            _validate_renovate_rules(
                mut_desc, pinned_actions, self._REQUIRED_RUNTIME_PIN_NAMES
            )
        )

    def test_runtime_pin_reenable_guard_rejects_bypass_mutations(self):
        """Verify runtime-pin guard fails on unrestricted/pattern/glob re-enables
        while allowing unrelated managers."""
        base = json.loads(self._RENOVATE_PATH.read_text(encoding="utf-8"))
        pinned_actions = _extract_workflow_pinned_actions(self._WORKFLOWS_DIR)

        for bypass_rule in (
            {"matchPackageNames": ["ubuntu"], "enabled": True},
            {"matchPackagePatterns": ["^python$"], "enabled": True},
            {"matchPackageNames": ["actions/*"], "enabled": True},
            {"matchManagers": ["github-actions"], "enabled": True},
            {"enabled": True},
        ):
            mut = json.loads(json.dumps(base))
            mut["packageRules"].append(bypass_rule)
            self.assertTrue(
                _validate_renovate_rules(
                    mut, pinned_actions, self._REQUIRED_RUNTIME_PIN_NAMES
                ),
                f"Expected re-enable bypass {bypass_rule!r} to be rejected",
            )

        # Unrelated manager rule with enabled:true must still pass.
        ok_mut = json.loads(json.dumps(base))
        ok_mut["packageRules"].append(
            {"matchManagers": ["npm"], "enabled": True}
        )
        self.assertEqual(
            _validate_renovate_rules(
                ok_mut, pinned_actions, self._REQUIRED_RUNTIME_PIN_NAMES
            ),
            [],
        )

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

    def test_no_deprecated_ubuntu_22_04(self):
        """No workflow under .github/workflows/ may reference deprecated
        ubuntu-22.04 runners outside YAML comments."""
        offenders = _find_deprecated_runners(self._WORKFLOWS_DIR)
        self.assertEqual(
            offenders,
            [],
            "Deprecated ubuntu-22.04 found in GitHub Actions workflows "
            "(migrate to ubuntu-24.04):\n" + "\n".join(offenders),
        )

    def test_ignores_ubuntu_22_04_in_yaml_comments(self):
        """YAML comments referencing ubuntu-22.04 must be ignored while
        preserving # characters inside single- and double-quoted strings."""
        clean_yaml = "\n".join(
            [
                "# Previously ubuntu-22.04",
                "jobs:",
                "  build:",
                "    runs-on: ubuntu-24.04  # migrated from ubuntu-22.04",
                '    name: "step #1"  # migrated from ubuntu-22.04',
                "    env:",
                "      A: 'val # not a comment'  # old: ubuntu-22.04",
                "      B: Don't break  # old: ubuntu-22.04",
                '      C: "escaped \\" # quote"  # old: ubuntu-22.04',
                "      D: 'it''s # fine'  # old: ubuntu-22.04",
            ]
        )
        self.assertEqual(
            _find_deprecated_runner_lines("ci.yml", clean_yaml), []
        )

    def test_detects_ubuntu_22_04_outside_yaml_comments(self):
        """Actual ubuntu-22.04 runner references must still be flagged even
        when followed by a comment naming ubuntu-24.04 or inside quotes."""
        bad_lines = [
            "    runs-on: ubuntu-22.04  # ubuntu-24.04",
            '    runs-on: "ubuntu-22.04 # pin"  # ubuntu-24.04',
            "    runs-on: 'ubuntu-22.04 # pin'  # ubuntu-24.04",
            "        os: [ubuntu-22.04, ubuntu-24.04]",
        ]
        for line in bad_lines:
            offenders = _find_deprecated_runner_lines("ci.yml", line)
            self.assertEqual(
                len(offenders),
                1,
                f"Expected deprecated runner to be flagged in: {line!r}",
            )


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
