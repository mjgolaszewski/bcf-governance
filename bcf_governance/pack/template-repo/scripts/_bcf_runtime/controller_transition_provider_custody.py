"""Narrow provider observations for routine controller transition custody."""

from __future__ import annotations

import io
import json
import zipfile
from collections.abc import Mapping
from typing import Any

from .ci_github_api import GitHubAPI
from .ci_github_identity import GitHubControllerError, positive_int
from .ci_self_controller import validate_controller_pin
from .controller_custody import _require_controller_artifact_validity

TRANSITION_REPORT = "controller-transition.json"


def receipt_from_zip(raw: bytes) -> dict[str, Any]:
    """Decode the one-file immutable transition artifact inventory."""

    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            names = archive.namelist()
            if names != [TRANSITION_REPORT]:
                raise GitHubControllerError(
                    "controller transition artifact inventory is not exact"
                )
            value = json.loads(archive.read(TRANSITION_REPORT))
    except (zipfile.BadZipFile, KeyError, json.JSONDecodeError) as exc:
        raise GitHubControllerError("controller transition artifact is unreadable") from exc
    if not isinstance(value, dict):
        raise GitHubControllerError("controller transition report must be an object")
    return value


def github_is_ancestor(
    api: GitHubAPI, repository: str, *, base: str, head: str
) -> bool:
    """Authenticate one exact GitHub ancestry relationship."""

    comparison = api.compare_commits(repository, base=base, head=head)
    base_value = comparison.get("base_commit")
    merge_base = comparison.get("merge_base_commit")
    if not isinstance(base_value, dict) or not isinstance(merge_base, dict):
        raise GitHubControllerError("controller ancestry comparison is incomplete")
    return (
        comparison.get("status") in {"ahead", "identical"}
        and base_value.get("sha") == base
        and merge_base.get("sha") == base
    )


STAGE_JOB_PREFIXES = {
    "bootstrap": "Bootstrap routine controller / ",
    "probe": "Probe routine controller / ",
    "promotion": "Promote routine controller / ",
}


def require_selected_controller_validity(
    api: GitHubAPI, resolved: Mapping[str, Any], *, repository: str, valid_through: str,
) -> None:
    pin = validate_controller_pin(resolved["pin"])
    selected = [
        value for value in api.artifacts(repository, pin["BCF_BOOTSTRAP_RUN_ID"])
        if str(value.get("id")) == pin["BCF_BOOTSTRAP_ARTIFACT_ID"]
        and value.get("name") == pin["BCF_BOOTSTRAP_ARTIFACT_NAME"]
        and value.get("digest") == pin["BCF_BOOTSTRAP_ARTIFACT_DIGEST"]
    ]
    if len(selected) != 1:
        raise GitHubControllerError("controller validity artifact inventory is not exact")
    artifact = selected[0]
    run = artifact.get("workflow_run")
    if not isinstance(run, dict) or (
        str(run.get("id")) != pin["BCF_BOOTSTRAP_RUN_ID"]
        or str(run.get("repository_id")) != pin["BCF_BOOTSTRAP_REPOSITORY_ID"]
        or str(run.get("head_repository_id")) != pin["BCF_BOOTSTRAP_REPOSITORY_ID"]
        or run.get("head_sha") != pin["BCF_BOOTSTRAP_COMMIT_SHA"]
    ):
        raise GitHubControllerError("controller validity artifact subject is not exact")
    if artifact.get("expired") is not False:
        raise GitHubControllerError("controller validity artifact is expired")
    _require_controller_artifact_validity(artifact, valid_through=valid_through)


def stage_proofs(
    jobs: tuple[dict[str, Any], ...],
    *,
    stage: str,
    runners: tuple[str, ...],
    controller_commit: str,
    run_id: str,
    run_attempt: int,
) -> list[dict[str, str]]:
    prefix = STAGE_JOB_PREFIXES[stage]
    selected = {
        str(job.get("name", ""))[len(prefix):]: job
        for job in jobs
        if str(job.get("name", "")).startswith(prefix)
    }
    if set(selected) != set(runners) or any(
        job.get("status") != "completed" or job.get("conclusion") != "success"
        for job in selected.values()
    ):
        raise GitHubControllerError(f"{stage} runner proof inventory is not exactly green")
    return [
        {
            "runner": runner,
            "controller_commit": controller_commit,
            "run_id": run_id,
            "run_attempt": str(run_attempt),
            "job_id": str(positive_int(selected[runner].get("id"), field=f"{stage} job ID")),
        }
        for runner in runners
    ]
