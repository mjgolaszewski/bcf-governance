"""Typed optional self-recovery capability boundary for ordinary runtimes."""

from __future__ import annotations

from importlib import import_module
from pathlib import Path

from .ci_github_api import GitHubAPI
from .ci_github_identity import GitHubControllerError
from .ci_graph_controller_lifecycle import (
    ControllerLifecycleState,
    NonCertifyingReentryContext,
    resolve_controller_lifecycle,
)
from .governance_validation.common import _load_yaml


def reentry_authorization_present(repo_root: Path) -> bool:
    """Select the explicit recovery state without loading optional authority code."""

    path = repo_root / "governance/self-governance-policy.yml"
    if not path.is_file():
        return False
    policy = _load_yaml(path)
    runner = policy.get("runner_security") if isinstance(policy, dict) else None
    if not isinstance(runner, dict):
        raise GitHubControllerError("self-governance runner policy is invalid")
    if "trusted_controller_recovery_reentry" not in runner:
        return False
    return resolve_controller_lifecycle(repo_root, runner).state is ControllerLifecycleState.AUTHENTICATED_RECOVERY_REENTRY


def collect_optional_reentry_context(
    api: GitHubAPI, *, repository: str, repo_root: Path
) -> NonCertifyingReentryContext:
    """Keep optional self-recovery observation separate from ordinary authority."""

    try:
        capability = import_module(".routine_controller_prospective", package=__package__)
    except ModuleNotFoundError as missing:
        raise GitHubControllerError("re-entry qualification requires the self-recovery runtime") from missing
    collect = getattr(capability, "authenticated_reentry_context", None)
    if not callable(collect):
        raise GitHubControllerError("re-entry observation capability is malformed")
    context = collect(api, repository=repository, repo_root=repo_root)
    if type(context) is not NonCertifyingReentryContext:
        raise GitHubControllerError("re-entry observation returned an untyped context")
    return context


def authenticate_optional_normalization(
    api: GitHubAPI, *, repository: str, repo_root: Path,
) -> dict[str, str]:
    """Refuse missing producer authority rather than installing it in adopters."""
    try:
        capability = import_module(".routine_controller_prospective", package=__package__)
    except ModuleNotFoundError as missing:
        raise GitHubControllerError(
            "prospective normalization requires the self-recovery authority runtime"
        ) from missing
    authenticate = getattr(capability, "prospective_normalized_controller_authority", None)
    if not callable(authenticate):
        raise GitHubControllerError("prospective normalization capability is malformed")
    result = authenticate(api, repository=repository, repo_root=repo_root)
    if (not isinstance(result, dict)
            or set(result) != {"controller_commit_sha", "controller_bundle_sha256"}
            or not all(isinstance(value, str) for value in result.values())):
        raise GitHubControllerError("prospective normalization authority is malformed")
    return {str(key): str(value) for key, value in result.items()}
