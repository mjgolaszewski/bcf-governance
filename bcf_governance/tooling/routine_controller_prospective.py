"""Provider-authenticated, non-certifying admission of a pending source normalization."""

from __future__ import annotations

import hashlib
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import yaml
from jsonschema import ValidationError

from .break_glass_recovery import POLICY as RECOVERY_POLICY
from .break_glass_recovery import POLICY_SCHEMA as RECOVERY_POLICY_SCHEMA
from .break_glass_recovery import RECEIPT_SCHEMA, REENTRY_SCHEMA, _load, _safe_archive
from .break_glass_reentry import _authorization, authenticate_projection_receipt
from .ci_github_api import GitHubAPI
from .ci_github_identity import GitHubControllerError, resolve_main
from .ci_graph_controller_lifecycle import (
    ControllerLifecycleState,
    NonCertifyingReentryContext,
    compile_recovery_reentry_context,
    resolve_controller_lifecycle,
)
from .ci_recovery_frontier import reentry_context_frontier
from .ci_self_controller import (
    compile_resolved_self_controller_pin,
    resolve_self_controller_artifact,
)

POLICY = Path("governance/self-governance-policy.yml")
RECEIPT_PREFIX = "bcf-break-glass-recovery-receipt-"


def _clean_candidate_subject(root: Path) -> tuple[str, str]:
    """Observe committed query inputs; this is not an atomic runtime certificate."""

    status = subprocess.run(
        ["git", "status", "--porcelain=v1"], cwd=root, capture_output=True, check=False
    )
    if status.returncode or status.stdout:
        raise GitHubControllerError("re-entry context requires a clean committed candidate")
    values = []
    for revision in ("HEAD", "HEAD^{tree}"):
        result = subprocess.run(
            ["git", "rev-parse", revision], cwd=root,
            capture_output=True, text=True, check=False,
        )
        if result.returncode:
            raise GitHubControllerError("re-entry candidate identity is unavailable")
        values.append(result.stdout.strip())
    return values[0], values[1]


def authenticated_reentry_context(
    api: GitHubAPI, *, repository: str, repo_root: Path
) -> NonCertifyingReentryContext:
    """Authenticate observation context without granting candidate authorization.

    This query does not execute a train, supply ordinary authority, allocate
    semantic evidence, certify, merge, or release. Its frontier keeps protected
    root restoration separate from non-certifying qualification work.
    """

    root = repo_root.resolve()
    candidate_subject = _clean_candidate_subject(root)
    main = resolve_main(api, repository)
    _require_ancestor(root, main.checkout_sha)
    for path in (RECOVERY_POLICY, RECOVERY_POLICY_SCHEMA, RECEIPT_SCHEMA, REENTRY_SCHEMA):
        provider = api.content(repository, path.as_posix(), ref=main.checkout_sha)
        if (root / path).read_bytes() != provider.content:
            raise GitHubControllerError("candidate changed provider-main recovery authority")
    policy = _load(root)
    if (
        repository != policy["repository"]["name"]
        or main.repository_id != policy["repository"]["repository_id"]
        or main.default_branch != policy["repository"]["default_branch"]
    ):
        raise GitHubControllerError("re-entry observation repository is not exact")
    candidate = _policy(_committed_policy(root))
    baseline = _policy(api.content(repository, POLICY.as_posix(), ref=main.checkout_sha).content)
    lifecycle = resolve_controller_lifecycle(root, candidate)
    if lifecycle.state is not ControllerLifecycleState.AUTHENTICATED_RECOVERY_REENTRY:
        raise GitHubControllerError("re-entry observation requires authenticated recovery state")
    authorization = candidate["trusted_controller_recovery_reentry"]
    if authorization["operation_id"] in policy["operation"]["retired_operation_ids"]:
        raise GitHubControllerError("re-entry operation is retired")
    raw = api.artifact_bytes(
        repository, authorization["receipt_artifact"]["id"], maximum_bytes=1_048_576
    )
    with tempfile.TemporaryDirectory(prefix="bcf-prospective-reentry-") as name:
        extracted = Path(name)
        _safe_archive(raw, extracted)
        if [p.relative_to(extracted).as_posix() for p in extracted.rglob("*") if p.is_file()] != ["receipt.json"]:
            raise GitHubControllerError("re-entry receipt inventory is not exact")
        try:
            receipt, artifact, authenticated_main = authenticate_projection_receipt(
                api, root=root, repository=repository, receipt_path=extracted / "receipt.json"
            )
        except ValidationError as exc:
            raise GitHubControllerError("re-entry receipt violates its governed schema") from exc
        receipt_bytes = (extracted / "receipt.json").read_bytes()
    authority = policy["authority"]
    actor = receipt["actor"]
    run = api.run(repository, receipt["probe"]["run_id"])
    provider_actor = run.get("actor", {})
    allowed_actors = {(value["login"], value["user_id"]) for value in authority["authorized_actors"]}
    if (
        (actor["login"], actor["id"]) not in allowed_actors
        or (provider_actor.get("login"), str(provider_actor.get("id"))) != (actor["login"], actor["id"])
        or actor["workflow_id"] != authority["workflow_id"]
        or actor["app_id"] != authority["app_id"]
        or actor["installation_id"] != authority["installation_id"]
        or actor["permission"] != authority["required_actor_permission"]
        or str(run.get("workflow_id")) != authority["workflow_id"]
        or run.get("path") != authority["workflow_path"]
        or run.get("event") != authority["event"]
        or run.get("head_branch") != main.default_branch
        or api.collaborator_permission(repository, actor["login"]).get("permission")
        != authority["required_actor_permission"]
    ):
        raise GitHubControllerError("re-entry receipt producer authority is not exact")
    expected = _authorization(
        root=root, receipt=receipt, receipt_artifact=artifact,
        source_commit=main.checkout_sha, source_tree=main.tree_sha,
        receipt_bytes=receipt_bytes,
    )
    old_pin = baseline.get("trusted_controller_artifact", {})
    old_installation = baseline.get("trusted_controller_installation", {})
    if (
        authenticated_main != main
        or receipt["subject"] != {"commit": main.checkout_sha, "tree": main.tree_sha}
        or receipt["resulting_installed_controller"] != main.checkout_sha
        or receipt["pre_recovery_controller"] != old_pin.get("BCF_BOOTSTRAP_COMMIT_SHA")
        or old_installation.get("installed_commit_sha") != old_pin.get("BCF_BOOTSTRAP_COMMIT_SHA")
        or candidate.get("trusted_controller_artifact") != old_pin
        or candidate.get("trusted_controller_installation") != receipt["controller_confirmation"]
        or authorization != expected
        or receipt["recovery_only"] is not True
        or receipt["governance_certified"] is not False
        or _clean_candidate_subject(root) != candidate_subject
        or resolve_main(api, repository) != main
    ):
        raise GitHubControllerError("re-entry observation custody or source changed")
    context = compile_recovery_reentry_context(
        lifecycle,
        repository_id=main.repository_id,
        operation_id=receipt["operation_id"],
        candidate_commit=candidate_subject[0], candidate_tree=candidate_subject[1],
        source_commit=main.checkout_sha, source_tree=main.tree_sha,
        receipt_artifact_id=str(artifact["id"]),
        receipt_payload_sha256=hashlib.sha256(receipt_bytes).hexdigest(),
        controller_wheel_sha256=receipt["artifact"]["wheel_sha256"],
    )
    return context


def prospective_reentry_observation(
    api: GitHubAPI, *, repository: str, repo_root: Path
) -> dict[str, Any]:
    """Project the authenticated context without changing its authority class."""

    context = authenticated_reentry_context(api, repository=repository, repo_root=repo_root)
    return {"context": context.as_dict(), "frontier": reentry_context_frontier(context)}


def _policy(raw: bytes) -> dict[str, Any]:
    try:
        payload = yaml.safe_load(raw)
        runner = payload["runner_security"]
        if not isinstance(runner, dict):
            raise TypeError("runner policy")
        return runner
    except (UnicodeError, yaml.YAMLError, KeyError, TypeError) as exc:
        raise GitHubControllerError("prospective normalization policy is invalid") from exc


def _committed_policy(root: Path) -> bytes:
    result = subprocess.run(
        ["git", "show", f"HEAD:{POLICY.as_posix()}"],
        cwd=root,
        capture_output=True,
        check=False,
    )
    if result.returncode or result.stdout != (root / POLICY).read_bytes():
        raise GitHubControllerError(
            "prospective normalization policy is not exact committed source"
        )
    return result.stdout


def _require_ancestor(root: Path, main_commit: str) -> None:
    result = subprocess.run(
        ["git", "merge-base", "--is-ancestor", main_commit, "HEAD"],
        cwd=root,
        capture_output=True,
        check=False,
    )
    if result.returncode:
        raise GitHubControllerError(
            "prospective normalization candidate does not descend from current main"
        )


def prospective_normalized_controller_authority(
    api: GitHubAPI, *, repository: str, repo_root: Path
) -> dict[str, str]:
    """Admit exact candidate source from a protected receipt and ordinary N bytes.

    This is a local prospective input only. It does not replace provider main,
    certify a change, grant a merge, or authorize publication.
    """
    root = repo_root.resolve()
    main = resolve_main(api, repository)
    _require_ancestor(root, main.checkout_sha)
    candidate = _policy(_committed_policy(root))
    base_content = api.content(repository, POLICY.as_posix(), ref=main.checkout_sha)
    baseline = _policy(base_content.content)
    pin = candidate.get("trusted_controller_artifact")
    installation = candidate.get("trusted_controller_installation")
    old_pin = baseline.get("trusted_controller_artifact")
    old_installation = baseline.get("trusted_controller_installation")
    if (
        not isinstance(pin, dict)
        or not isinstance(installation, dict)
        or not isinstance(old_pin, dict)
        or not isinstance(old_installation, dict)
    ):
        raise GitHubControllerError("prospective normalization custody is incomplete")
    if (
        pin["BCF_BOOTSTRAP_COMMIT_SHA"] != main.checkout_sha
        or pin["BCF_BOOTSTRAP_TREE_SHA"] != main.tree_sha
        or installation["installed_commit_sha"] != main.checkout_sha
        or installation["subject_commit_sha"] != main.checkout_sha
        or installation["subject_tree_sha"] != main.tree_sha
        or old_pin["BCF_BOOTSTRAP_COMMIT_SHA"] == main.checkout_sha
        or old_installation["installed_commit_sha"] != old_pin["BCF_BOOTSTRAP_COMMIT_SHA"]
        or "trusted_controller_recovery_reentry" in candidate
    ):
        raise GitHubControllerError("candidate is not one exact pending normalization")
    probe_run_id = str(installation["probe_run_id"])
    receipts = [
        artifact
        for artifact in api.artifacts(repository, probe_run_id)
        if str(artifact.get("name", "")).startswith(RECEIPT_PREFIX)
        and artifact.get("expired") is False
    ]
    if len(receipts) != 1:
        raise GitHubControllerError("prospective normalization receipt is absent or ambiguous")
    artifact = receipts[0]
    raw = api.artifact_bytes(repository, artifact["id"], maximum_bytes=1_048_576)
    if artifact.get("digest") != "sha256:" + hashlib.sha256(raw).hexdigest():
        raise GitHubControllerError("prospective normalization receipt digest differs")
    with tempfile.TemporaryDirectory(prefix="bcf-prospective-normalization-") as name:
        extracted = Path(name)
        _safe_archive(raw, extracted)
        files = [
            path.relative_to(extracted).as_posix()
            for path in extracted.rglob("*")
            if path.is_file()
        ]
        if files != ["receipt.json"]:
            raise GitHubControllerError("prospective normalization receipt inventory is not exact")
        receipt, authenticated_artifact, authenticated_main = authenticate_projection_receipt(
            api, root=root, repository=repository, receipt_path=extracted / "receipt.json"
        )
    if (
        str(authenticated_artifact["id"]) != str(artifact["id"])
        or authenticated_main.checkout_sha != main.checkout_sha
        or receipt["pre_recovery_controller"] != old_pin["BCF_BOOTSTRAP_COMMIT_SHA"]
        or receipt["resulting_installed_controller"] != main.checkout_sha
        or receipt["controller_confirmation"] != installation
        or receipt["recovery_only"] is not True
        or receipt["governance_certified"] is not False
    ):
        raise GitHubControllerError(
            "prospective normalization receipt does not bind candidate custody"
        )
    ordinary_subject, ordinary_artifact = resolve_self_controller_artifact(
        api, repository=repository
    )
    if ordinary_subject != {
        "repository_id": main.repository_id,
        "commit_sha": main.checkout_sha,
        "tree_sha": main.tree_sha,
    }:
        raise GitHubControllerError("ordinary controller subject differs from recovery subject")
    ordinary_raw = api.artifact_bytes(repository, ordinary_artifact.artifact_id)
    if ordinary_artifact.provider_digest != "sha256:" + hashlib.sha256(ordinary_raw).hexdigest():
        raise GitHubControllerError("ordinary controller provider digest differs")
    with tempfile.TemporaryDirectory(prefix="bcf-prospective-ordinary-") as name:
        extracted = Path(name)
        _safe_archive(ordinary_raw, extracted)
        compiled = compile_resolved_self_controller_pin(
            subject=ordinary_subject, artifact=ordinary_artifact, artifact_dir=extracted
        )
    if (
        pin != compiled
        or compiled["BCF_BOOTSTRAP_WHEEL_SHA256"] != receipt["artifact"]["wheel_sha256"]
    ):
        raise GitHubControllerError("candidate pin differs from authenticated ordinary controller")
    return {
        "controller_commit_sha": main.checkout_sha,
        "controller_bundle_sha256": compiled["BCF_BOOTSTRAP_WHEEL_SHA256"],
    }
