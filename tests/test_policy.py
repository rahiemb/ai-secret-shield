"""
Tests for the Phase 5 policy engine.
Covers: schema validation, layered loading, lint checks, context-aware patterns.
"""
from __future__ import annotations

import os
import warnings
from pathlib import Path

import pytest
import yaml

from secret_shield.policy import (
    ContextRule,
    LintError,
    Policy,
    _deep_merge,
    _find_project_policy,
    get_effective_deny_patterns,
    get_effective_severity,
    lint_policy,
    load_policy,
)


# ── Helpers ────────────────────────────────────────────────────────────────────

def write_yaml(path: Path, data: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.dump(data), encoding="utf-8")
    return path


# ── Policy schema ──────────────────────────────────────────────────────────────

class TestPolicySchema:
    def test_defaults_are_sensible(self):
        p = Policy()
        assert ".env" in p.deny_patterns
        assert "~/.aws/credentials" in p.deny_patterns
        assert p.allow_patterns == []
        assert p.severity_overrides == {}
        assert p.context_rules == []

    def test_custom_deny_patterns(self):
        p = Policy(deny_patterns=["*.secret", "config.json"])
        assert "*.secret" in p.deny_patterns
        assert ".env" not in p.deny_patterns  # replaced, not merged

    def test_blank_patterns_stripped(self):
        p = Policy(deny_patterns=["  ", ".env", ""])
        assert "  " not in p.deny_patterns
        assert "" not in p.deny_patterns
        assert ".env" in p.deny_patterns

    def test_allow_deny_conflict_warns(self):
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            Policy(deny_patterns=["*.db"], allow_patterns=["*.db"])
        assert any("allow wins" in str(w.message) for w in caught)

    def test_invalid_version_rejected(self):
        with pytest.raises(Exception):
            Policy.model_validate({"version": 99})

    def test_extra_fields_rejected(self):
        with pytest.raises(Exception):
            Policy.model_validate({"unknown_field": "oops"})

    def test_context_rule_valid(self):
        p = Policy(context_rules=[
            ContextRule(
                env_var="APP_ENV",
                env_value="production",
                extra_deny_patterns=["*.bak"],
            )
        ])
        assert p.context_rules[0].env_var == "APP_ENV"


# ── Layered loading ────────────────────────────────────────────────────────────

class TestLoadPolicy:
    def test_empty_dirs_returns_defaults(self, tmp_path):
        """No config files → built-in defaults."""
        policy = load_policy(
            project_root=tmp_path,
            _global_path=tmp_path / "nonexistent.yaml",
        )
        assert ".env" in policy.deny_patterns

    def test_global_config_applied(self, tmp_path):
        global_file = tmp_path / "global.yaml"
        write_yaml(global_file, {"version": 1, "deny_patterns": ["custom-global.key"]})

        policy = load_policy(
            project_root=tmp_path,
            _global_path=global_file,
        )
        assert "custom-global.key" in policy.deny_patterns

    def test_project_overrides_global(self, tmp_path):
        global_file = tmp_path / "global.yaml"
        write_yaml(global_file, {"version": 1, "deny_patterns": ["global.key"]})

        project_file = tmp_path / ".secret-shield.yaml"
        write_yaml(project_file, {"version": 1, "deny_patterns": ["project.key"]})

        policy = load_policy(project_root=tmp_path, _global_path=global_file)
        # project list replaces global list entirely (explicit override)
        assert "project.key" in policy.deny_patterns
        assert "global.key" not in policy.deny_patterns

    def test_project_file_discovered_in_parent(self, tmp_path):
        """Policy file in parent dir is found when starting from a child dir."""
        project_file = tmp_path / ".secret-shield.yaml"
        write_yaml(project_file, {"version": 1, "allow_patterns": ["*/tests/*"]})

        child = tmp_path / "src" / "mymodule"
        child.mkdir(parents=True)

        policy = load_policy(project_root=child, _global_path=tmp_path / "nope.yaml")
        assert "*/tests/*" in policy.allow_patterns

    def test_invalid_policy_raises_value_error(self, tmp_path):
        bad_file = tmp_path / ".secret-shield.yaml"
        write_yaml(bad_file, {"version": 99})

        with pytest.raises(ValueError, match="Invalid policy"):
            load_policy(project_root=tmp_path, _global_path=tmp_path / "nope.yaml")


# ── Deep merge ─────────────────────────────────────────────────────────────────

class TestDeepMerge:
    def test_scalar_override(self):
        result = _deep_merge({"a": 1}, {"a": 2})
        assert result["a"] == 2

    def test_list_replacement(self):
        result = _deep_merge({"a": [1, 2]}, {"a": [3]})
        assert result["a"] == [3]

    def test_dict_recursive_merge(self):
        result = _deep_merge(
            {"nested": {"x": 1, "y": 2}},
            {"nested": {"y": 99}},
        )
        assert result["nested"]["x"] == 1
        assert result["nested"]["y"] == 99

    def test_new_key_added(self):
        result = _deep_merge({"a": 1}, {"b": 2})
        assert result["a"] == 1
        assert result["b"] == 2


# ── Project policy discovery ───────────────────────────────────────────────────

class TestFindProjectPolicy:
    def test_finds_in_current_dir(self, tmp_path):
        f = write_yaml(tmp_path / ".secret-shield.yaml", {"version": 1})
        assert _find_project_policy(tmp_path) == f

    def test_finds_in_parent(self, tmp_path):
        f = write_yaml(tmp_path / ".secret-shield.yaml", {"version": 1})
        child = tmp_path / "a" / "b"
        child.mkdir(parents=True)
        assert _find_project_policy(child) == f

    def test_returns_none_when_absent(self, tmp_path):
        assert _find_project_policy(tmp_path) is None


# ── Linter ─────────────────────────────────────────────────────────────────────

class TestLintPolicy:
    def test_valid_file_no_errors(self, tmp_path):
        f = write_yaml(tmp_path / "policy.yaml", {
            "version": 1,
            "deny_patterns": [".env"],
        })
        assert lint_policy(f) == []

    def test_missing_file_returns_error(self, tmp_path):
        errs = lint_policy(tmp_path / "missing.yaml")
        assert any(e.level == "error" and "not found" in e.message for e in errs)

    def test_invalid_yaml_returns_error(self, tmp_path):
        bad = tmp_path / "policy.yaml"
        bad.write_text("key: [\nbad yaml", encoding="utf-8")
        errs = lint_policy(bad)
        assert any(e.level == "error" and "YAML" in e.message for e in errs)

    def test_empty_deny_patterns_warns(self, tmp_path):
        f = write_yaml(tmp_path / "policy.yaml", {
            "version": 1,
            "deny_patterns": [],
        })
        errs = lint_policy(f)
        assert any(e.level == "warning" and "deny_patterns" in (e.field or "") for e in errs)

    def test_unreachable_severity_override_warns(self, tmp_path):
        f = write_yaml(tmp_path / "policy.yaml", {
            "version": 1,
            "deny_patterns": [".env"],
            "severity_overrides": {"orphan-pattern.key": "WARN"},
        })
        errs = lint_policy(f)
        assert any("severity_overrides" in (e.field or "") for e in errs)

    def test_noop_context_rule_warns(self, tmp_path):
        f = write_yaml(tmp_path / "policy.yaml", {
            "version": 1,
            "deny_patterns": [".env"],
            "context_rules": [{
                "env_var": "APP_ENV",
                "env_value": "production",
                "extra_deny_patterns": [],
            }],
        })
        errs = lint_policy(f)
        assert any("context_rules" in (e.field or "") for e in errs)

    def test_invalid_schema_version_is_error(self, tmp_path):
        f = write_yaml(tmp_path / "policy.yaml", {"version": 42})
        errs = lint_policy(f)
        assert any(e.level == "error" for e in errs)


# ── Context-aware patterns ─────────────────────────────────────────────────────

class TestContextAwarePatterns:
    def test_extra_patterns_applied_when_env_matches(self, monkeypatch):
        monkeypatch.setenv("APP_ENV", "production")
        policy = Policy(
            deny_patterns=[".env"],
            context_rules=[
                ContextRule(
                    env_var="APP_ENV",
                    env_value="production",
                    extra_deny_patterns=["*.bak"],
                )
            ],
        )
        patterns = get_effective_deny_patterns(policy)
        assert "*.bak" in patterns

    def test_extra_patterns_not_applied_when_env_absent(self, monkeypatch):
        monkeypatch.delenv("APP_ENV", raising=False)
        policy = Policy(
            deny_patterns=[".env"],
            context_rules=[
                ContextRule(
                    env_var="APP_ENV",
                    env_value="production",
                    extra_deny_patterns=["*.bak"],
                )
            ],
        )
        patterns = get_effective_deny_patterns(policy)
        assert "*.bak" not in patterns

    def test_downgrade_applied_in_matching_context(self, monkeypatch):
        monkeypatch.setenv("SECRET_SHIELD_ENV", "development")
        policy = Policy(
            deny_patterns=[".env"],
            context_rules=[
                ContextRule(
                    env_var="SECRET_SHIELD_ENV",
                    env_value="development",
                    downgrade_to="WARN",
                )
            ],
        )
        severity = get_effective_severity(".env", policy)
        assert severity == "WARN"

    def test_no_downgrade_when_env_mismatched(self, monkeypatch):
        monkeypatch.delenv("SECRET_SHIELD_ENV", raising=False)
        policy = Policy(
            deny_patterns=[".env"],
            context_rules=[
                ContextRule(
                    env_var="SECRET_SHIELD_ENV",
                    env_value="development",
                    downgrade_to="WARN",
                )
            ],
        )
        severity = get_effective_severity(".env", policy)
        assert severity == "BLOCK"


# ── LintError formatting ───────────────────────────────────────────────────────

class TestLintErrorStr:
    def test_error_with_field(self):
        e = LintError(level="error", field="deny_patterns", message="bad pattern")
        assert "[ERROR]" in str(e)
        assert "[deny_patterns]" in str(e)

    def test_warning_no_field(self):
        e = LintError(level="warning", message="something suspicious")
        assert "[WARNING]" in str(e)
        assert "something suspicious" in str(e)
