"""One agent-facing prospective proof and exact-commit push authority."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import routine_controller_capabilities as recovery_capabilities
from .candidate_provider_recovery import (
    execute_candidate_provider_recovery,
    resolve_candidate_provider_recovery,
)
from .ci_candidate_pr import ensure_candidate_pull_request
from .ci_github_api import GitHubAPI
from .ci_github_identity import GitHubControllerError
from .ci_github_values import GitHubValueError, remote_repository
from .ci_graph_contracts import validate_ci_graph
from .ci_graph_post_merge import authored_candidate_title, post_merge_evaluation
from .ci_recovery_frontier import (
    ROOT_RESTORATION_REVIEW_REQUIRED,
    protected_merge_frontier,
    reentry_context_frontier,
    submission_frontier,
)
from .github_protection import load_protection
from .local_pr import (
    BOUNDARY_CHAIN,
    CandidateIdentity,
    LocalPRContext,
    ProspectiveValidationError,
    _candidate_identity,
    _confirm_unchanged,
    _run,
    resolve_local_pr_context,
    run_prospective_train,
)
from .ordinary_protection_projection import validate_ordinary_protection_submission

Runner = Callable[..., Any]
_SAFE_BRANCH = re.compile(r"(?!.*\.\.)(?!.*@\{)[A-Za-z0-9][A-Za-z0-9._/-]*")


@dataclass(frozen=True)
class SubmissionAuthority:
    """Complete lane-scoped authority required by every submit consumer."""

    mode: str
    target: str | None
    lane: str
    repository: str
    repository_id: int
    protection_sha256: str


def _command_error(result: Any) -> str:
    return result.stderr.strip() or result.stdout.strip() or "git push failed"


def _remote_repository(remote_url: str) -> str:
    try:
        return remote_repository(remote_url)
    except GitHubValueError as exc:
        raise ProspectiveValidationError(
            "candidate submission requires an exact GitHub remote"
        ) from exc


def _provider_repository(
    repo_root: Path,
    *,
    remote: str,
    provider_api: GitHubAPI,
    runner: Runner,
) -> tuple[str, int]:
    result = runner(
        ["git", "remote", "get-url", remote], cwd=repo_root
    )
    if result.returncode:
        raise ProspectiveValidationError(
            f"cannot resolve candidate repository remote: {_command_error(result)}"
        )
    repository = _remote_repository(result.stdout)
    observed = provider_api.repository(repository)
    repository_id = observed.get("id") if isinstance(observed, dict) else None
    if (
        not isinstance(repository_id, int)
        or isinstance(repository_id, bool)
        or repository_id <= 0
        or observed.get("full_name") != repository
    ):
        raise ProspectiveValidationError(
            "authenticated provider repository does not match candidate remote"
        )
    return repository, repository_id


def _provider_repository_id(
    provider_api: GitHubAPI, *, repository: str
) -> int:
    observed = provider_api.repository(repository)
    repository_id = observed.get("id") if isinstance(observed, dict) else None
    if (
        not isinstance(repository_id, int)
        or isinstance(repository_id, bool)
        or repository_id <= 0
        or observed.get("full_name") != repository
    ):
        raise ProspectiveValidationError(
            "authenticated provider repository does not match candidate authority"
        )
    return repository_id


def _direct_protection_identity(
    repo_root: Path,
    *,
    repository: str,
    repository_id: int,
    applicability: str,
) -> str:
    graph = repo_root / "governance/ci-graph.yml"
    if not graph.is_file() or graph.is_symlink():
        raise ProspectiveValidationError(
            "direct protected-main submission lacks canonical graph identity"
        )
    payload = {
        "applicability": applicability,
        "graph_sha256": hashlib.sha256(graph.read_bytes()).hexdigest(),
        "lane": "direct_protected_main",
        "repository": repository,
        "repository_id": repository_id,
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def _canonical_inputs(
    repo_root: Path,
    *,
    context: LocalPRContext,
    provider_api: GitHubAPI,
    runner: Runner,
) -> SubmissionAuthority:
    evaluation = post_merge_evaluation(validate_ci_graph(repo_root).graph)
    if evaluation.lane == "direct_protected_main":
        repository, repository_id = _provider_repository(
            repo_root,
            remote=context.remote,
            provider_api=provider_api,
            runner=runner,
        )
    else:
        protection = load_protection(repo_root)
        repository = str(protection["repository"]["full_name"])
        repository_id = _provider_repository_id(
            provider_api, repository=repository
        )
    try:
        applicability = validate_ordinary_protection_submission(
            provider_api,
            repo_root=repo_root,
            repository=repository,
            base_sha=context.base_sha,
        )
    except GitHubControllerError as exc:
        raise ProspectiveValidationError(str(exc)) from exc
    protection_path = repo_root / "governance/github-protection.yml"
    protection_sha256 = (
        _direct_protection_identity(
            repo_root,
            repository=repository,
            repository_id=repository_id,
            applicability=applicability,
        )
        if evaluation.lane == "direct_protected_main"
        else hashlib.sha256(protection_path.read_bytes()).hexdigest()
    )
    return SubmissionAuthority(
        mode=evaluation.mode,
        target=evaluation.target,
        lane=evaluation.lane,
        repository=repository,
        repository_id=repository_id,
        protection_sha256=protection_sha256,
    )


def _push_exact_candidate(
    repo_root: Path,
    *,
    context: LocalPRContext,
    identity: CandidateIdentity,
    runner: Runner,
) -> None:
    branch = context.head_ref
    if branch == "detached-head" or _SAFE_BRANCH.fullmatch(branch) is None:
        raise ProspectiveValidationError("candidate submission requires a safe named branch")
    result = runner(
        ["git", "push", context.remote, f"{identity.commit_sha}:refs/heads/{branch}"],
        cwd=repo_root,
    )
    if result.returncode:
        raise ProspectiveValidationError(
            f"exact candidate push failed: {_command_error(result)}"
        )


def _request_protected_auto_merge(
    *,
    provider_api: GitHubAPI,
    authority: SubmissionAuthority,
    identity: CandidateIdentity,
    pull_request: dict[str, Any],
    prospective_frontier_sha256: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    if pull_request.get("repository_id") != authority.repository_id:
        raise ProspectiveValidationError(
            "candidate pull request repository identity changed after admission"
        )
    frontier = protected_merge_frontier(
        identity={
            "repository": authority.repository,
            "repository_id": str(pull_request["repository_id"]),
            "pull_request": str(pull_request["number"]),
            "base_sha": identity.base_sha,
            "head_sha": identity.commit_sha,
            "tree_sha": identity.tree_sha,
            "protection_sha256": authority.protection_sha256,
        },
        state="prospective_proved",
        certification_identity=f"prospective:{prospective_frontier_sha256}",
    )
    if frontier["action"]["kind"] != "request_provider_auto_merge":
        raise ProspectiveValidationError(
            "proved candidate frontier did not select protected auto-merge"
        )
    try:
        result = provider_api.enable_pull_request_auto_merge(
            authority.repository,
            pull_request["number"],
            node_id=str(pull_request["node_id"]),
            expected_base_sha=identity.base_sha,
            expected_head_sha=identity.commit_sha,
        )
    except ValueError as exc:
        raise ProspectiveValidationError(
            "provider did not bind exact protected auto-merge"
        ) from exc
    if result.get("status") == "certified_clean":
        frontier = protected_merge_frontier(
            identity={
                "repository": authority.repository,
                "repository_id": str(pull_request["repository_id"]),
                "pull_request": str(pull_request["number"]),
                "base_sha": identity.base_sha,
                "head_sha": identity.commit_sha,
                "tree_sha": identity.tree_sha,
                "protection_sha256": authority.protection_sha256,
            },
            state="certified_mergeable",
            certification_identity=f"prospective:{prospective_frontier_sha256}",
        )
        if frontier["action"]["kind"] != "merge_commit":
            raise ProspectiveValidationError(
                "certified candidate frontier did not select a normal merge commit"
            )
        try:
            result = provider_api.merge_clean_pull_request(
                authority.repository,
                pull_request["number"],
                node_id=str(pull_request["node_id"]),
                expected_base_sha=identity.base_sha,
                expected_head_sha=identity.commit_sha,
            )
        except ValueError as exc:
            raise ProspectiveValidationError(
                "provider did not bind exact normal protected merge"
            ) from exc
    return result, frontier


def qualify_recovery_candidate(
    repo_root: Path,
    *,
    context: LocalPRContext,
    identity: CandidateIdentity,
    authority: SubmissionAuthority,
    python_executable: Path,
    provider_api: GitHubAPI,
    remote: str,
) -> dict[str, Any]:
    """Run the complete existing local train without authorizing submission."""

    root = repo_root.resolve()
    observed = recovery_capabilities.collect_optional_reentry_context(
        provider_api, repository=authority.repository, repo_root=root
    )
    if (
        observed.repository_id != str(authority.repository_id)
        or observed.candidate_commit != identity.commit_sha
        or observed.candidate_tree != identity.tree_sha
        or observed.source_commit != context.base_sha
        or identity.base_sha != context.base_sha
    ):
        raise ProspectiveValidationError("recovery qualification subject is not exact")
    # This is the existing complete local path. No recovery identity is passed
    # through the ordinary provider-authority or ordinary proof-cache boundary.
    proof = run_prospective_train(
        root, semantic_intent=authority.mode, evaluation_target=authority.target,
        subject_commit=identity.commit_sha, subject_tree=identity.tree_sha,
        remote=remote, python_executable=python_executable,
        repository=None, provider_api=None,
    )
    boundaries = proof.get("boundaries") if type(proof) is dict else None
    if (
        type(proof) is not dict
        or proof.get("status") != "prospectively_admissible_provider_proof_required"
        or proof.get("subject") != identity.as_dict()
        or proof.get("provider_authority_substituted") is not False
        or type(boundaries) is not list
        or any(type(item) is not dict for item in boundaries)
        or tuple(item.get("id") for item in boundaries) != BOUNDARY_CHAIN
        or any(
            item.get("state") != "provider_required"
            for item in boundaries if item.get("id") in {"certification", "merge"}
        )
        or proof.get("proof_bundle") != {
            "status": "not_persisted", "authority": "local_non_authoritative"
        }
        or proof.get("ephemeral_state") != {
            "scope": "exact_prospective_run", "state": "retired"
        }
    ):
        raise ProspectiveValidationError("recovery qualification returned incomplete or authoritative evidence")
    try:
        proof_digest = hashlib.sha256(
            json.dumps(proof, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
        ).hexdigest()
    except (TypeError, ValueError) as exc:
        raise ProspectiveValidationError("recovery qualification report is not finite JSON") from exc
    after = recovery_capabilities.collect_optional_reentry_context(
        provider_api, repository=authority.repository, repo_root=root
    )
    if after != observed:
        raise ProspectiveValidationError("recovery source or provenance changed during qualification")
    return {
        "schema_version": "1.0",
        "kind": "noncertifying_recovery_qualification",
        "status": ROOT_RESTORATION_REVIEW_REQUIRED,
        "subject": identity.as_dict(),
        "context": observed.as_dict(),
        "frontier": reentry_context_frontier(observed),
        "standard_train": proof,
        "standard_train_sha256": proof_digest,
        "ordinary_submission_performed": False,
        "ordinary_proof_reuse_authorized": False,
    }


def submit_candidate(
    repo_root: Path,
    *,
    semantic_intent: str | None = None,
    python_executable: Path,
    provider_api: GitHubAPI,
    remote: str = "origin",
    runner: Runner = _run,
) -> dict[str, object]:
    """Prove and push only the exact immutable candidate that passed the train."""

    root = repo_root.resolve()
    context = resolve_local_pr_context(root, remote=remote, runner=runner)
    identity = _candidate_identity(root, context, runner=runner)
    authority = _canonical_inputs(
        root,
        context=context,
        provider_api=provider_api,
        runner=runner,
    )
    try:
        candidate_title = authored_candidate_title(
            root, mode=authority.mode, target=authority.target
        )
    except ValueError as exc:
        raise ProspectiveValidationError(str(exc)) from exc
    recovery_identity = {
        "repository": authority.repository,
        "base_sha": identity.base_sha,
        "head_sha": identity.commit_sha,
        "tree_sha": identity.tree_sha,
    }
    initial_frontier = submission_frontier(
        identity=recovery_identity, prospective_proved=False
    )
    if initial_frontier["action"]["kind"] != "run_prospective_and_push":
        raise ProspectiveValidationError(
            "candidate recovery frontier did not select canonical submission"
        )
    if semantic_intent is not None and semantic_intent != authority.mode:
        raise ProspectiveValidationError(
            "submitted semantic intent does not match the canonical exact-main intent"
        )
    if recovery_capabilities.reentry_authorization_present(root):
        return qualify_recovery_candidate(
            root, context=context, identity=identity, authority=authority,
            python_executable=python_executable, provider_api=provider_api,
            remote=remote,
        )
    proof = run_prospective_train(
        root,
        semantic_intent=authority.mode,
        evaluation_target=authority.target,
        subject_commit=identity.commit_sha,
        subject_tree=identity.tree_sha,
        remote=remote,
        python_executable=python_executable,
        repository=authority.repository,
        provider_api=provider_api,
        runner=runner,
    )
    if proof.get("status") != "prospectively_admissible_provider_proof_required":
        raise ProspectiveValidationError(
            "candidate submission requires a complete prospective proof"
        )
    proved_frontier = submission_frontier(
        identity=recovery_identity, prospective_proved=True
    )
    if proved_frontier["action"]["kind"] != "push_exact_candidate":
        raise ProspectiveValidationError(
            "proved candidate recovery frontier did not select exact push"
        )
    _confirm_unchanged(
        root,
        initial_context=context,
        initial_identity=identity,
        remote=remote,
        runner=runner,
    )
    _push_exact_candidate(
        root, context=context, identity=identity, runner=runner
    )
    pull_request = ensure_candidate_pull_request(
        provider_api,
        repository=authority.repository,
        branch=context.head_ref,
        base_ref=context.default_branch,
        base_sha=identity.base_sha,
        head_sha=identity.commit_sha,
        tree_sha=identity.tree_sha,
        title=candidate_title,
        frontier_sha256=str(proved_frontier["frontier_sha256"]),
    )
    provider_frontier = resolve_candidate_provider_recovery(
        provider_api,
        repository=authority.repository,
        pull_request=pull_request,
        base_sha=identity.base_sha,
        head_sha=identity.commit_sha,
        tree_sha=identity.tree_sha,
    )
    provider_action = str(provider_frontier["action"]["kind"])
    if provider_action == "stop":
        raise ProspectiveValidationError(
            "exact candidate provider execution has a terminal failure"
        )
    auto_merge, merge_frontier = _request_protected_auto_merge(
        provider_api=provider_api,
        authority=authority,
        identity=identity,
        pull_request=pull_request,
        prospective_frontier_sha256=str(proved_frontier["frontier_sha256"]),
    )
    provider_retry_submitted = execute_candidate_provider_recovery(
        provider_api,
        repository=authority.repository,
        frontier=provider_frontier,
    )
    return {
        "status": (
            "provider_retry_submitted"
            if provider_retry_submitted
            else "merged"
            if str(auto_merge.get("status", "")).startswith("merged")
            else "submitted"
        ),
        "subject": identity.as_dict(),
        "repository": authority.repository,
        "branch": context.head_ref,
        "semantic_intent": authority.mode,
        "evaluation_target": authority.target,
        "prospective_status": proof["status"],
        "provider_authority_substituted": False,
        "recovery_frontier": proved_frontier,
        "pull_request": pull_request,
        "protected_merge_frontier": merge_frontier,
        "candidate_provider_frontier": provider_frontier,
        "provider_retry_submitted": provider_retry_submitted,
        "auto_merge": auto_merge,
    }
