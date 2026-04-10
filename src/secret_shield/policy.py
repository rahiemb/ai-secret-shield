"""
Policy Engine for AI Secret Shield.

Layered config resolution order (highest wins):
  1. Project-level  .secret-shield.yaml  (cwd or parents)
  2. Global         ~/.config/secret-shield/policy.yaml
  3. Built-in defaults

Public surface
--------------
  load_policy() -> Policy
  lint_policy(path) -> list[LintError]
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Literal, Optional

import yaml
from platformdirs import user_config_dir
from pydantic import BaseModel, Field, field_validator, model_validator, ValidationError


# ── Schema ────────────────────────────────────────────────────────────────────

SeverityOverride = Literal["BLOCK", "WARN", "INFO", "ALLOW"]

_DEFAULT_DENY_PATTERNS: list[str] = [
    ".env",
    ".env.*",
    "id_rsa",
    "id_ed25519",
    "*.pem",
    "*.key",
    "*.pub",
    "~/.aws/credentials",
    "~/.aws/config",
    "~/.gcp/*",
    "~/.azure/*",
    "*-service-account.json",
    "~/.config/*",
    "~/.npmrc",
    ".netrc",
    "~/.kube/config",
    ".git/config",
    "*.sqlite",
    "*.db",
    "settings_local.py",
    "secrets.yaml",
    "secrets.yml",
]


class SeverityOverrides(BaseModel):
    """Map glob patterns to a non-default severity level."""

    model_config = {"extra": "forbid"}

    overrides: dict[str, SeverityOverride] = Field(
        default_factory=dict,
        description="Pattern → severity. Evaluated after deny/allow lists.",
    )


class ContextRule(BaseModel):
    """Apply stricter or looser rules based on runtime context."""

    model_config = {"extra": "forbid"}

    env_var: str = Field(description="Environment variable name to test (e.g. SECRET_SHIELD_ENV).")
    env_value: str = Field(description="Expected value of that variable (e.g. 'production').")
    extra_deny_patterns: list[str] = Field(
        default_factory=list,
        description="Additional deny patterns active only in this context.",
    )
    downgrade_to: Optional[SeverityOverride] = Field(
        default=None,
        description="Downgrade all BLOCK findings to this level in this context.",
    )


class Policy(BaseModel):
    """Root policy schema for .secret-shield.yaml."""

    model_config = {"extra": "forbid"}

    version: Literal[1] = Field(default=1, description="Schema version — must be 1.")

    deny_patterns: list[str] = Field(
        default_factory=lambda: list(_DEFAULT_DENY_PATTERNS),
        description="Glob patterns that will BLOCK access.",
    )
    allow_patterns: list[str] = Field(
        default_factory=list,
        description="Glob patterns that are unconditionally allowed (override deny).",
    )

    severity_overrides: dict[str, SeverityOverride] = Field(
        default_factory=dict,
        description="Pattern → severity override. Runs after deny/allow evaluation.",
    )

    context_rules: list[ContextRule] = Field(
        default_factory=list,
        description="Context-aware rule sets active only when an env var matches.",
    )

    @field_validator("deny_patterns", "allow_patterns", mode="before")
    @classmethod
    def _no_blank_patterns(cls, v: Any) -> Any:
        if isinstance(v, list):
            cleaned = [p for p in v if isinstance(p, str) and p.strip()]
            return cleaned
        return v

    @field_validator("severity_overrides", mode="before")
    @classmethod
    def _validate_severity_keys(cls, v: Any) -> Any:
        if isinstance(v, dict):
            return {str(k).strip(): val for k, val in v.items() if str(k).strip()}
        return v

    @model_validator(mode="after")
    def _check_allow_deny_conflict(self) -> "Policy":
        deny_set = set(self.deny_patterns)
        allow_set = set(self.allow_patterns)
        conflicts = deny_set & allow_set
        if conflicts:
            import warnings
            warnings.warn(
                f"Patterns appear in both deny_patterns and allow_patterns "
                f"(allow wins): {sorted(conflicts)}",
                UserWarning,
                stacklevel=2,
            )
        return self


# ── Lint errors ───────────────────────────────────────────────────────────────

class LintError(BaseModel):
    """A single policy validation issue."""

    level: Literal["error", "warning"]
    message: str
    field: Optional[str] = None

    def __str__(self) -> str:
        tag = self.level.upper()
        loc = f" [{self.field}]" if self.field else ""
        return f"[{tag}]{loc} {self.message}"


# ── File discovery ─────────────────────────────────────────────────────────────

_PROJECT_FILE_NAME = ".secret-shield.yaml"
_GLOBAL_FILE_NAME = "policy.yaml"
_APP_NAME = "secret-shield"


def _find_project_policy(start: Path | None = None) -> Path | None:
    """Walk up from start (default: cwd) looking for .secret-shield.yaml."""
    directory = (start or Path.cwd()).resolve()
    for candidate in [directory, *directory.parents]:
        policy_file = candidate / _PROJECT_FILE_NAME
        if policy_file.is_file():
            return policy_file
    return None


def _global_policy_path() -> Path:
    """Return ~/.config/secret-shield/policy.yaml (cross-platform)."""
    config_dir = Path(user_config_dir(_APP_NAME))
    return config_dir / _GLOBAL_FILE_NAME


def _load_yaml(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected a YAML mapping at the root, got {type(data).__name__}")
    return data


# ── Merge helpers ──────────────────────────────────────────────────────────────

def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """
    Merge override into base.
    - Lists: override replaces base entirely (explicit is better than implicit).
    - Dicts: merged recursively.
    - Scalars: override wins.
    """
    merged = dict(base)
    for key, value in override.items():
        if key in merged and isinstance(merged[key], dict) and isinstance(value, dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


# ── Public API ─────────────────────────────────────────────────────────────────

def load_policy(
    project_root: Path | None = None,
    *,
    _global_path: Path | None = None,  # injectable for tests
) -> Policy:
    """
    Load and merge policy from all config layers, returning a validated Policy.

    Resolution order (highest priority last, so project overrides global):
      1. Built-in defaults (baked into Pydantic field defaults)
      2. Global config  ~/.config/secret-shield/policy.yaml
      3. Project config .secret-shield.yaml (nearest to cwd or project_root)
    """
    raw: dict[str, Any] = {}

    global_path = _global_path or _global_policy_path()
    if global_path.is_file():
        raw = _deep_merge(raw, _load_yaml(global_path))

    project_path = _find_project_policy(project_root)
    if project_path is not None:
        raw = _deep_merge(raw, _load_yaml(project_path))

    try:
        return Policy.model_validate(raw)
    except ValidationError as exc:
        # Surface friendly errors instead of a raw pydantic traceback
        messages = "; ".join(
            f"{' -> '.join(str(l) for l in e['loc'])}: {e['msg']}" for e in exc.errors()
        )
        raise ValueError(f"Invalid policy configuration: {messages}") from exc


def lint_policy(path: Path) -> list[LintError]:
    """
    Validate a policy file and return a list of LintErrors.
    An empty list means the file is valid.
    """
    errors: list[LintError] = []

    # ── 1. Can we read it? ──────────────────────────────────────────────────
    if not path.exists():
        return [LintError(level="error", message=f"File not found: {path}")]
    if not path.is_file():
        return [LintError(level="error", message=f"Path is not a file: {path}")]

    # ── 2. Valid YAML? ──────────────────────────────────────────────────────
    try:
        raw = _load_yaml(path)
    except yaml.YAMLError as exc:
        return [LintError(level="error", field="(yaml)", message=f"YAML parse error: {exc}")]
    except ValueError as exc:
        return [LintError(level="error", field="(root)", message=str(exc))]

    # ── 3. Valid schema? ────────────────────────────────────────────────────
    try:
        import warnings
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            policy = Policy.model_validate(raw)

        for w in caught:
            if issubclass(w.category, UserWarning):
                errors.append(LintError(level="warning", message=str(w.message)))

    except ValidationError as exc:
        for e in exc.errors():
            loc = " -> ".join(str(l) for l in e["loc"]) if e["loc"] else None
            errors.append(LintError(level="error", field=loc, message=e["msg"]))
        return errors  # schema errors prevent further analysis

    # ── 4. Semantic checks ──────────────────────────────────────────────────
    if not policy.deny_patterns:
        errors.append(LintError(
            level="warning",
            field="deny_patterns",
            message="deny_patterns is empty — no files will be blocked.",
        ))

    for pattern, severity in policy.severity_overrides.items():
        if pattern not in policy.deny_patterns and pattern not in policy.allow_patterns:
            errors.append(LintError(
                level="warning",
                field="severity_overrides",
                message=(
                    f"Pattern '{pattern}' in severity_overrides does not appear in "
                    f"deny_patterns or allow_patterns — it will never be reached."
                ),
            ))

    for i, ctx in enumerate(policy.context_rules):
        if not ctx.extra_deny_patterns and ctx.downgrade_to is None:
            errors.append(LintError(
                level="warning",
                field=f"context_rules[{i}]",
                message=(
                    f"Context rule for {ctx.env_var}={ctx.env_value!r} has no "
                    f"extra_deny_patterns and no downgrade_to — it has no effect."
                ),
            ))

    return errors


def get_effective_deny_patterns(policy: Policy) -> list[str]:
    """
    Return deny patterns active for the current process environment,
    merging in any context_rules whose env_var matches.
    """
    import os
    patterns = list(policy.deny_patterns)
    for rule in policy.context_rules:
        if os.environ.get(rule.env_var) == rule.env_value:
            patterns.extend(rule.extra_deny_patterns)
    return patterns


def get_effective_severity(pattern: str, policy: Policy) -> SeverityOverride:
    """
    Return the effective severity for a matched deny pattern,
    applying any context-level downgrade.
    """
    import os
    base = policy.severity_overrides.get(pattern, "BLOCK")
    for rule in policy.context_rules:
        if os.environ.get(rule.env_var) == rule.env_value and rule.downgrade_to is not None:
            # Only downgrade, never upgrade via context rules
            order = ["INFO", "WARN", "BLOCK", "ALLOW"]
            if order.index(rule.downgrade_to) < order.index(base):
                base = rule.downgrade_to
    return base
