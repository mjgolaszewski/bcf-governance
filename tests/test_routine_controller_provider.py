from __future__ import annotations

import copy
import hashlib
import io
import json
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from bcf_governance.tooling import (
    ci_controller_provider,
    routine_controller_capabilities,
)
from bcf_governance.tooling import (
    routine_controller_materialization as materialization,
)
from bcf_governance.tooling import (
    routine_controller_provider as provider,
)
from bcf_governance.tooling.ci_authority_contracts import authority_role_jobs
from bcf_governance.tooling.ci_authority_pins import compiled_workflow_job_names
from bcf_governance.tooling.ci_github_errors import GitHubAPIError
from bcf_governance.tooling.ci_github_identity import (
    GitHubControllerError,
    MainIdentity,
)
from bcf_governance.tooling.controller_custody import compile_controller_custody
from bcf_governance.tooling.routine_controller_rotation import (
    ALTERNATE_POLICY_LANE_SEQUENCE,
    AUTHORIZE_JOB,
    OUTCOME_JOB,
    RoutineCallbackTopologyError,
    classify_callback_topology,
    skipped_matrix_facades,
    transition_id,
)

ROOT = Path(__file__).resolve().parents[1]
OLD = "1" * 40
NEW = "2" * 40
TREE = "3" * 40
MAIN = MainIdentity("1207503211", "main", NEW, TREE)


def test_ordinary_runtime_missing_recovery_capability_fails_explicitly(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    monkeypatch.setattr(provider, "verify_provider_workflow_authority", lambda *_a, **_k: None)
    expired = GitHubAPIError(
        "GitHub API GET /repos/owner/repo/actions/artifacts/11719527305/zip returned 410"
    )
    monkeypatch.setattr(provider, "resolve_effective_controller",
                        lambda *_a, **_k: (_ for _ in ()).throw(expired))

    def absent(*_args, **_kwargs):
        raise ModuleNotFoundError("producer-only runtime omitted")

    monkeypatch.setattr(routine_controller_capabilities, "import_module", absent)
    with pytest.raises(GitHubControllerError, match="self-recovery authority runtime"):
        provider.effective_controller_authority(object(), repository="owner/repo", repo_root=tmp_path)


def test_prospective_normalization_only_handles_expired_transition_zip(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from bcf_governance.tooling import routine_controller_prospective

    monkeypatch.setattr(provider, "verify_provider_workflow_authority", lambda *_a, **_k: None)
    monkeypatch.setattr(
        routine_controller_prospective,
        "prospective_normalized_controller_authority",
        lambda *_a, **_k: {"controller_commit_sha": NEW, "controller_bundle_sha256": "a" * 64},
    )
    expired = GitHubAPIError(
        "GitHub API GET /repos/owner/repo/actions/artifacts/11719527305/zip returned 410"
    )
    monkeypatch.setattr(
        provider, "resolve_effective_controller", lambda *_a, **_k: (_ for _ in ()).throw(expired)
    )
    assert (
        provider.effective_controller_authority(
            object(), repository="owner/repo", repo_root=tmp_path
        )["controller_commit_sha"]
        == NEW
    )
    with pytest.raises(GitHubAPIError):
        provider.effective_controller_authority(object(), repository="owner/repo")
    unrelated = GitHubAPIError("GitHub API GET /repos/owner/repo/actions/runs/1 returned 410")
    monkeypatch.setattr(
        provider, "resolve_effective_controller", lambda *_a, **_k: (_ for _ in ()).throw(unrelated)
    )
    with pytest.raises(GitHubAPIError):
        provider.effective_controller_authority(
            object(), repository="owner/repo", repo_root=tmp_path
        )


def test_adopter_controller_policy_is_resolved_without_self_authority() -> None:
    paths = [
        "governance/ci-extensions/bcf-controller-rotation.yml",
        "governance/ci-graph.yml",
        "governance/github-protection.yml",
        "governance/trusted-controller-policy.yml",
        "schemas/controller-transition.schema.json",
    ]
    policy = {
        "schema_version": "1.0",
        "runner_security": {
            "trusted_labels": ["Linux", "X64", "fixture", "self-hosted"],
            "trusted_instance_labels": ["fixture-control-1", "fixture-control-2"],
            "trusted_controller_artifact": _pin(OLD),
            "trusted_controller_installation": {
                "schema_version": "1.0",
                "installed_commit_sha": OLD,
                "subject_commit_sha": OLD,
                "subject_tree_sha": TREE,
                "bootstrap_run_id": "1",
                "bootstrap_run_attempt": "1",
                "probe_run_id": "2",
                "probe_run_attempt": "1",
            },
        },
        "rotation_policy_paths": paths,
    }
    graph = {
        "trusted_controller": {
            "kind": "governed_controller_policy",
            "policy_path": "governance/trusted-controller-policy.yml",
        }
    }
    content = {
        "governance/ci-graph.yml": yaml.safe_dump(graph).encode(),
        "governance/trusted-controller-policy.yml": yaml.safe_dump(policy).encode(),
    }

    class API:
        def content(self, _repository: str, path: str, *, ref: str):
            assert ref == NEW
            return SimpleNamespace(content=content[path])

    resolved, policy_paths = ci_controller_provider.source_policy(
        API(), "owner/adopter", ref=NEW
    )

    assert resolved == policy
    assert policy_paths == tuple(paths)
    for path in paths:
        content.setdefault(path, path.encode())
    before = ci_controller_provider.policy_digest(
        API(), "owner/adopter", ref=NEW
    )
    content["governance/github-protection.yml"] = b"changed protection contract"
    assert ci_controller_provider.policy_digest(
        API(), "owner/adopter", ref=NEW
    ) != before


def test_adopter_controller_policy_rejects_foreign_repository(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy = {
        "runner_security": {
            "trusted_controller_artifact": _pin(OLD),
            "trusted_controller_installation": {
                "schema_version": "1.0",
                "installed_commit_sha": OLD,
                "subject_commit_sha": OLD,
                "subject_tree_sha": TREE,
                "bootstrap_run_id": "1",
                "bootstrap_run_attempt": "1",
                "probe_run_id": "2",
                "probe_run_attempt": "1",
            },
            "trusted_instance_labels": ["fixture-control-1", "fixture-control-2"],
        }
    }
    policy["runner_security"]["trusted_controller_artifact"][
        "BCF_BOOTSTRAP_REPOSITORY_ID"
    ] = "999"
    monkeypatch.setattr(
        ci_controller_provider,
        "source_policy",
        lambda *_args, **_kwargs: (policy, ()),
    )
    with pytest.raises(GitHubControllerError, match="another repository"):
        ci_controller_provider.runner_policy(
            object(), "owner/adopter", main=MAIN
        )


def _pin(commit: str = NEW) -> dict[str, str]:
    return {
        "BCF_BOOTSTRAP_ARTIFACT_ID": "20",
        "BCF_BOOTSTRAP_ARTIFACT_NAME": f"bcf-trusted-control-{commit}-1",
        "BCF_BOOTSTRAP_ARTIFACT_DIGEST": "sha256:" + "4" * 64,
        "BCF_BOOTSTRAP_RUN_ID": "10",
        "BCF_BOOTSTRAP_RUN_ATTEMPT": "1",
        "BCF_BOOTSTRAP_COMMIT_SHA": commit,
        "BCF_BOOTSTRAP_TREE_SHA": TREE,
        "BCF_BOOTSTRAP_REPOSITORY_ID": "1207503211",
        "BCF_BOOTSTRAP_WHEEL_SHA256": "6" * 64,
    }


def _resolved(commit: str = OLD, *, source: str = "source_policy") -> dict:
    return {
        "source": source,
        "normalization_subject": commit,
        "subject": {"commit_sha": NEW, "tree_sha": TREE},
        "pin": _pin(commit),
        "transition_ids": [],
    }


def _custody(commit: str = OLD) -> dict:
    return compile_controller_custody(
        _resolved(commit), repository="mjgolaszewski/bcf-governance"
    )


def _authorized() -> dict:
    identity = transition_id(
        repository_id="1207503211",
        installed_commit=OLD,
        subject_commit=NEW,
        subject_tree=TREE,
        artifact_digest="sha256:" + "4" * 64,
    )
    return {
        "schema_version": "1.0",
        "transition_id": identity,
        "state": "authorized",
        "repository": {
            "id": "1207503211",
            "full_name": "mjgolaszewski/bcf-governance",
        },
        "subject": {"commit_sha": NEW, "tree_sha": TREE},
        "authority": {
            "installed_controller_commit": OLD,
            "admission_run_id": "10",
            "admission_run_attempt": "1",
            "implementation_pr": "260",
            "policy_before_sha256": "5" * 64,
            "policy_after_sha256": "5" * 64,
        },
        "artifact": {
            "id": "20",
            "name": f"bcf-trusted-control-{NEW}-1",
            "provider_digest": "sha256:" + "4" * 64,
            "wheel_sha256": "6" * 64,
            "run_id": "10",
            "run_attempt": "1",
            "commit_sha": NEW,
            "tree_sha": TREE,
        },
        "required_runners": [
            "bcf-trusted-control-1",
            "bcf-trusted-control-2",
        ],
        "bootstrap": [],
        "probe": [],
        "promotion": [],
    }


def _alternate() -> dict:
    return {
        "schema_version": "1.0",
        "decision": "alternate_lane_required",
        "transition_class": "protected_policy_change",
        "applicable": False,
        "reason": "authorization_policy_changed",
        "subject": {"commit_sha": NEW, "tree_sha": TREE},
        "admission": {"run_id": "10", "run_attempt": "1"},
        "authority": {
            "installed_controller_commit": OLD,
            "implementation_pr": "260",
            "candidate_commit_sha": "9" * 40,
            "source_main_commit_sha": "7" * 40,
            "policy_before_sha256": "5" * 64,
            "policy_after_sha256": "6" * 64,
        },
        "target": _pin(),
        "alternate_lane": {
            "id": "ordinary_protected_n_n_plus_1",
            "required_sequence": list(ALTERNATE_POLICY_LANE_SEQUENCE),
            "required_initial_state": "ordinary-pending-rotation",
            "required_terminal_state": "ordinary-current",
        },
        "release_authority": False,
    }


def _active() -> dict:
    value = _authorized()
    value["state"] = "active"
    proofs = [
        {
            "runner": runner,
            "controller_commit": NEW,
            "run_id": "30",
            "run_attempt": "1",
            "job_id": str(100 + index),
        }
        for index, runner in enumerate(value["required_runners"], 1)
    ]
    for stage in ("bootstrap", "probe", "promotion"):
        value[stage] = copy.deepcopy(proofs)
    value["activation"] = {
        "transition_id": value["transition_id"],
        "authorizing_controller_commit": OLD,
        "run_id": "30",
        "run_attempt": "1",
    }
    return value


def _transition_zip(value: dict) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(provider.TRANSITION_REPORT, json.dumps(value))
    return buffer.getvalue()


def _callback_outcome(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, value: dict
) -> None:
    path = tmp_path / "controller-rotation-outcome.json"
    path.write_text(json.dumps(value), encoding="utf-8")
    monkeypatch.setenv("BCF_CONTROLLER_CUSTODY_PATH", str(path))


def _rotation_authority() -> dict:
    authority = yaml.safe_load((ROOT / "governance/ci-authority.yml").read_text())
    workflow = authority["workflow_registry"][authority["roles"]["controller_rotation"]]
    raw = (ROOT / workflow["active_path"]).read_bytes()
    workflow["expected_jobs"] = [
        {"job_id": name} for name in compiled_workflow_job_names(raw)
    ]
    workflow["trusted_workflow_sha256"] = hashlib.sha256(raw).hexdigest()
    workflow["trusted_workflow_blob_oid"] = "local-candidate"
    return authority


def test_authorization_binds_protected_merge_policy_and_exact_artifact(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    source = MainIdentity("1207503211", "main", "7" * 40, "8" * 40)
    pull = {"number": 260, "merged_at": "2026-09-23T00:00:00Z"}
    monkeypatch.setattr(provider, "resolve_main", lambda *_args, **_kwargs: MAIN)
    monkeypatch.setattr(
        provider, "resolve_run_subject", lambda *_args, **_kwargs: MAIN
    )
    monkeypatch.setattr(provider, "load_authority", lambda *_args, **_kwargs: {})
    monkeypatch.setattr(provider, "authenticate_role_run", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(
        provider,
        "classify_admission_topology",
        lambda *_args, **_kwargs: SimpleNamespace(
            state=provider.AdmissionTopologyState.PENDING_ROTATION,
            reason="pending_controller_rotation",
        ),
    )
    monkeypatch.setattr(
        provider,
        "resolve_effective_controller",
        lambda *_args, **_kwargs: _resolved(),
    )
    monkeypatch.setattr(
        provider, "authenticate_admission_custody", lambda *_args, **_kwargs: _custody()
    )
    monkeypatch.setattr(
        provider, "compile_self_controller_pin", lambda *_args, **_kwargs: _pin()
    )
    monkeypatch.setattr(
        provider, "_materialize_provider_controller", lambda *_args, **_kwargs: None
    )
    monkeypatch.setattr(
        provider,
        "authenticate_merged_pull",
        lambda *_args, **_kwargs: (
            pull,
            SimpleNamespace(checkout_sha="9" * 40),
            source,
            "feature",
        ),
    )
    monkeypatch.setattr(
        provider, "authenticate_pr_certification", lambda *_args, **_kwargs: ({}, "1", 1)
    )
    monkeypatch.setattr(provider, "_policy_digest", lambda *_args, **_kwargs: "5" * 64)
    monkeypatch.setattr(
        provider,
        "_runner_policy",
        lambda *_args, **_kwargs: (
            _pin(OLD),
            {"installed_commit_sha": OLD},
            ("bcf-trusted-control-1", "bcf-trusted-control-2"),
        ),
    )
    receipt = provider.authorize_transition(
        object(),
        repository="mjgolaszewski/bcf-governance",
        admission_run_id="10",
        admission_run_attempt="1",
        artifact_dir=tmp_path,
    )
    assert receipt == {
        "schema_version": "1.0",
        "decision": "routine_transition_authorized",
        "transition_class": "runtime_only",
        "applicable": True,
        "reason": "pending_controller_rotation",
        "transition": _authorized(),
    }


def test_authorization_closes_current_controller_as_no_transition(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(provider, "resolve_main", lambda *_args, **_kwargs: MAIN)
    monkeypatch.setattr(
        provider, "resolve_run_subject", lambda *_args, **_kwargs: MAIN
    )
    monkeypatch.setattr(provider, "load_authority", lambda *_args, **_kwargs: {})
    monkeypatch.setattr(provider, "authenticate_role_run", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(
        provider,
        "classify_admission_topology",
        lambda *_args, **_kwargs: SimpleNamespace(
            state=provider.AdmissionTopologyState.CERTIFIABLE,
            reason="complete",
        ),
    )
    monkeypatch.setattr(
        provider, "resolve_effective_controller", lambda *_args, **_kwargs: _resolved()
    )
    monkeypatch.setattr(
        provider, "authenticate_admission_custody", lambda *_args, **_kwargs: _custody()
    )
    monkeypatch.setattr(
        provider,
        "compile_self_controller_pin",
        lambda *_args, **_kwargs: pytest.fail(
            "a current topology must not select a controller artifact"
        ),
    )
    monkeypatch.setattr(
        provider,
        "_materialize_provider_controller",
        lambda *_args, **_kwargs: pytest.fail(
            "a current topology must not download controller bytes"
        ),
    )

    result = provider.authorize_transition(
        object(),
        repository="mjgolaszewski/bcf-governance",
        admission_run_id="10",
        admission_run_attempt="1",
        artifact_dir=tmp_path,
    )

    assert result == {
        "schema_version": "1.0",
        "decision": "no_transition",
        "transition_class": "none",
        "applicable": False,
        "reason": "controller_current",
        "subject": {"commit_sha": NEW, "tree_sha": TREE},
        "admission": {"run_id": "10", "run_attempt": "1"},
        "controller_custody": _custody(),
        "release_authority": False,
    }


def test_controller_materialization_accepts_installed_n_provider_directory(
    tmp_path: Path,
) -> None:
    artifact_dir = tmp_path / "provider-controller"
    artifact_dir.mkdir()
    marker = artifact_dir / "SHA256SUMS"
    marker.write_text("installed N provider bytes", encoding="utf-8")

    provider._materialize_provider_controller(
        SimpleNamespace(
            artifact_bytes=lambda *_args, **_kwargs: pytest.fail(
                "pre-materialized provider bytes must not be downloaded again"
            )
        ),
        repository="mjgolaszewski/bcf-governance",
        admission_run_id="10",
        admission_run_attempt="1",
        artifact_dir=artifact_dir,
    )

    assert marker.read_text(encoding="utf-8") == "installed N provider bytes"


def test_controller_materialization_fetches_exact_n_plus_one_provider_artifact(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as payload:
        payload.writestr("SHA256SUMS", "exact inventory")
        payload.writestr("CONTROL-METADATA.json", "{}")
    raw = archive.getvalue()
    artifact = SimpleNamespace(
        artifact_id="20", provider_digest="sha256:" + provider._sha256(raw)
    )
    monkeypatch.setattr(
        provider,
        "resolve_self_controller_artifact",
        lambda *_args, **_kwargs: ({}, artifact),
    )
    api = SimpleNamespace(
        artifact_bytes=lambda repository, artifact_id, maximum_bytes: (
            raw if (
                repository == "mjgolaszewski/bcf-governance"
                and artifact_id == "20"
                and maximum_bytes == 104_857_600
            ) else pytest.fail("provider artifact identity changed")
        )
    )
    artifact_dir = tmp_path / "provider-controller"

    provider._materialize_provider_controller(
        api,
        repository="mjgolaszewski/bcf-governance",
        admission_run_id="10",
        admission_run_attempt="1",
        artifact_dir=artifact_dir,
    )

    assert (artifact_dir / "SHA256SUMS").read_text() == "exact inventory"
    assert (artifact_dir / "CONTROL-METADATA.json").read_text() == "{}"


def test_controller_materialization_rejects_non_directory_preexisting_root(
    tmp_path: Path,
) -> None:
    artifact_dir = tmp_path / "provider-controller"
    artifact_dir.write_text("not a directory", encoding="utf-8")

    with pytest.raises(GitHubControllerError, match="root is not a directory"):
        provider._materialize_provider_controller(
            object(),
            repository="mjgolaszewski/bcf-governance",
            admission_run_id="10",
            admission_run_attempt="1",
            artifact_dir=artifact_dir,
        )


def test_authorization_materializes_policy_change_as_governed_rotation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(provider, "resolve_main", lambda *_args, **_kwargs: MAIN)
    monkeypatch.setattr(
        provider, "resolve_run_subject", lambda *_args, **_kwargs: MAIN
    )
    monkeypatch.setattr(provider, "load_authority", lambda *_args, **_kwargs: {})
    monkeypatch.setattr(provider, "authenticate_role_run", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(
        provider,
        "classify_admission_topology",
        lambda *_args, **_kwargs: SimpleNamespace(
            state=provider.AdmissionTopologyState.PENDING_ROTATION,
            reason="pending_controller_rotation",
        ),
    )
    monkeypatch.setattr(
        provider,
        "resolve_effective_controller",
        lambda *_args, **_kwargs: _resolved(),
    )
    monkeypatch.setattr(
        provider, "authenticate_admission_custody", lambda *_args, **_kwargs: _custody()
    )
    monkeypatch.setattr(
        provider, "compile_self_controller_pin", lambda *_args, **_kwargs: _pin()
    )
    monkeypatch.setattr(
        provider, "_materialize_provider_controller", lambda *_args, **_kwargs: None
    )
    monkeypatch.setattr(
        provider,
        "authenticate_merged_pull",
        lambda *_args, **_kwargs: (
            {"number": 260, "merged_at": "2026-09-23T00:00:00Z"},
            SimpleNamespace(checkout_sha="9" * 40),
            MainIdentity("1207503211", "main", "7" * 40, "8" * 40),
            "feature",
        ),
    )
    monkeypatch.setattr(
        provider, "authenticate_pr_certification", lambda *_args, **_kwargs: ({}, "1", 1)
    )
    monkeypatch.setattr(
        provider,
        "_runner_policy",
        lambda *_args, **_kwargs: (
            _pin(OLD),
            {"installed_commit_sha": OLD},
            ("bcf-trusted-control-1", "bcf-trusted-control-2"),
        ),
    )
    values = iter(("5" * 64, "6" * 64))
    monkeypatch.setattr(provider, "_policy_digest", lambda *_args, **_kwargs: next(values))
    result = provider.authorize_transition(
        object(), repository="mjgolaszewski/bcf-governance",
        admission_run_id="10", admission_run_attempt="1", artifact_dir=tmp_path,
    )
    expected = _authorized()
    expected["authority"]["policy_after_sha256"] = "6" * 64
    assert result == {
        "schema_version": "1.0",
        "decision": "routine_transition_authorized",
        "transition_class": "protected_policy_change",
        "applicable": True,
        "reason": "pending_protected_policy_rotation",
        "transition": expected,
    }


def test_unrelated_noncertifying_topology_cannot_become_no_transition(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(provider, "resolve_main", lambda *_args, **_kwargs: MAIN)
    monkeypatch.setattr(provider, "resolve_run_subject", lambda *_args, **_kwargs: MAIN)
    monkeypatch.setattr(provider, "load_authority", lambda *_args, **_kwargs: {})
    monkeypatch.setattr(provider, "authenticate_role_run", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(
        provider,
        "classify_admission_topology",
        lambda *_args, **_kwargs: SimpleNamespace(
            state=provider.AdmissionTopologyState.NONCERTIFYING,
            reason="producer_inventory_incomplete",
        ),
    )
    monkeypatch.setattr(
        provider,
        "compile_self_controller_pin",
        lambda *_args, **_kwargs: pytest.fail("failed topology selected a target"),
    )
    with pytest.raises(GitHubControllerError, match="producer_inventory_incomplete"):
        provider.authorize_transition(
            object(), repository="mjgolaszewski/bcf-governance",
            admission_run_id="10", admission_run_attempt="1", artifact_dir=tmp_path,
        )


def test_alternate_lane_decision_rejects_ambiguous_or_broadened_routes() -> None:
    route = _alternate()
    assert provider.validate_routine_decision(route) == route
    for mutation in (
        lambda value: value.update(release_authority=True),
        lambda value: value["alternate_lane"].update(id="carry_on"),
        lambda value: value["authority"].update(policy_after_sha256="5" * 64),
        lambda value: value.update(unowned="ambiguous"),
    ):
        candidate = copy.deepcopy(route)
        mutation(candidate)
        with pytest.raises(GitHubControllerError):
            provider.validate_routine_decision(candidate)


def test_installed_n_alternate_decision_materializes_exact_rotation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    source = MainIdentity("1207503211", "main", "7" * 40, "8" * 40)
    monkeypatch.setattr(materialization, "resolve_main", lambda *_args, **_kwargs: MAIN)
    monkeypatch.setattr(materialization, "load_authority", lambda *_args, **_kwargs: {})
    monkeypatch.setattr(materialization, "authenticate_role_run", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(
        materialization, "resolve_effective_controller",
        lambda *_args, **_kwargs: {"pin": _pin(OLD)},
    )
    monkeypatch.setattr(
        materialization, "compile_self_controller_pin", lambda *_args, **_kwargs: _pin()
    )
    monkeypatch.setattr(
        materialization, "authenticate_merged_pull",
        lambda *_args, **_kwargs: (
            {"number": 260, "merged_at": "2026-09-23T00:00:00Z"},
            SimpleNamespace(checkout_sha="9" * 40), source, "feature",
        ),
    )
    monkeypatch.setattr(
        materialization, "authenticate_pr_certification",
        lambda *_args, **_kwargs: ({}, "1", 1),
    )
    values = iter(("5" * 64, "6" * 64))
    monkeypatch.setattr(materialization, "policy_digest", lambda *_args, **_kwargs: next(values))
    monkeypatch.setattr(
        materialization, "runner_policy",
        lambda *_args, **_kwargs: (
            _pin(OLD), {"installed_commit_sha": OLD},
            ("bcf-trusted-control-1", "bcf-trusted-control-2"),
        ),
    )
    result = materialization.materialize_transition_authorization(
        object(), repository="mjgolaszewski/bcf-governance",
        decision=_alternate(), artifact_dir=tmp_path,
    )

    assert result["decision"] == "routine_transition_authorized"
    assert result["transition_class"] == "protected_policy_change"
    assert result["transition"]["authority"]["policy_before_sha256"] != (
        result["transition"]["authority"]["policy_after_sha256"]
    )
    assert result["transition"]["subject"] == _alternate()["subject"]


def test_materialization_rejects_no_transition(tmp_path: Path) -> None:
    no_transition = {
        "schema_version": "1.0", "decision": "no_transition",
        "transition_class": "none", "applicable": False,
        "reason": "controller_current",
        "subject": {"commit_sha": NEW, "tree_sha": TREE},
        "admission": {"run_id": "10", "run_attempt": "1"},
        "controller_custody": _custody(),
        "release_authority": False,
    }
    with pytest.raises(GitHubControllerError, match="requires a rotation decision"):
        materialization.materialize_transition_authorization(
            object(), repository="mjgolaszewski/bcf-governance",
            decision=no_transition, artifact_dir=tmp_path,
        )


def test_current_authorized_decision_materializes_without_reinterpretation(
    tmp_path: Path,
) -> None:
    decision = {
        "schema_version": "1.0", "decision": "routine_transition_authorized",
        "transition_class": "runtime_only", "applicable": True,
        "reason": "pending_controller_rotation", "transition": _authorized(),
    }
    assert materialization.materialize_transition_authorization(
        object(), repository="mjgolaszewski/bcf-governance",
        decision=decision, artifact_dir=tmp_path,
    ) == decision
    mismatched = copy.deepcopy(decision)
    mismatched["transition_class"] = "protected_policy_change"
    mismatched["reason"] = "pending_protected_policy_rotation"
    with pytest.raises(GitHubControllerError, match="differs from exact policy custody"):
        provider.validate_routine_decision(mismatched)


def test_authorization_rejects_self_selection(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(provider, "resolve_main", lambda *_args, **_kwargs: MAIN)
    monkeypatch.setattr(provider, "resolve_run_subject", lambda *_args, **_kwargs: MAIN)
    monkeypatch.setattr(provider, "load_authority", lambda *_args, **_kwargs: {})
    monkeypatch.setattr(provider, "authenticate_role_run", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(
        provider,
        "classify_admission_topology",
        lambda *_args, **_kwargs: SimpleNamespace(
            state=provider.AdmissionTopologyState.PENDING_ROTATION,
            reason="pending_controller_rotation",
        ),
    )
    monkeypatch.setattr(
        provider,
        "resolve_effective_controller",
        lambda *_args, **_kwargs: _resolved(NEW),
    )
    monkeypatch.setattr(
        provider, "authenticate_admission_custody", lambda *_args, **_kwargs: _custody(NEW)
    )
    monkeypatch.setattr(provider, "compile_self_controller_pin", lambda *_args, **_kwargs: _pin())
    monkeypatch.setattr(
        provider, "_materialize_provider_controller", lambda *_args, **_kwargs: None
    )
    with pytest.raises(GitHubControllerError, match="no new target"):
        provider.authorize_transition(
            object(), repository="mjgolaszewski/bcf-governance",
            admission_run_id="10", admission_run_attempt="1", artifact_dir=tmp_path,
        )


class StageAPI:
    def __init__(self, jobs: tuple[dict, ...]) -> None:
        self._jobs = jobs

    def jobs(self, *_args, **_kwargs):
        return self._jobs


def _jobs(prefix: str) -> tuple[dict, ...]:
    return tuple(
        {
            "id": 100 + index,
            "name": prefix + runner,
            "status": "completed",
            "conclusion": "success",
        }
        for index, runner in enumerate(
            ("bcf-trusted-control-1", "bcf-trusted-control-2"), 1
        )
    )


def test_provider_stages_require_exact_green_runner_inventory(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        provider, "resolve_run_subject", lambda *_args, **_kwargs: MAIN
    )
    monkeypatch.setattr(provider, "resolve_main", lambda *_args, **_kwargs: MAIN)
    monkeypatch.setattr(
        provider,
        "load_authority",
        lambda *_args, **_kwargs: {
            "schema_version": "1.1",
            "roles": {"controller_rotation": "rotation"},
            "workflow_registry": {
                "rotation": {
                    "expected_jobs": [
                        {"job_id": prefix + runner}
                        for prefix in provider.STAGE_JOB_PREFIXES.values()
                        for runner in (
                            "bcf-trusted-control-1",
                            "bcf-trusted-control-2",
                        )
                    ]
                }
            },
        },
    )
    monkeypatch.setattr(
        provider,
        "authenticate_role_run",
        lambda *_args, **_kwargs: SimpleNamespace(run_id="30", run_attempt=1),
    )
    installing = provider.advance_provider_transition(
        StageAPI(_jobs(provider.STAGE_JOB_PREFIXES["bootstrap"])),
        repository="mjgolaszewski/bcf-governance",
        receipt=_authorized(),
        stage="bootstrap",
        rotation_run_id="30",
        rotation_run_attempt="1",
    )
    assert installing["state"] == "installing"
    incomplete = _jobs(provider.STAGE_JOB_PREFIXES["bootstrap"])[:1]
    with pytest.raises(GitHubControllerError, match="not exactly green"):
        provider.advance_provider_transition(
            StageAPI(incomplete),
            repository="mjgolaszewski/bcf-governance",
            receipt=_authorized(),
            stage="bootstrap",
            rotation_run_id="30",
            rotation_run_attempt="1",
        )


def test_effective_controller_uses_only_linear_authenticated_chain(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    active = _active()
    assert "transition_class" not in active  # Historical provider receipt shape.
    monkeypatch.setattr(provider, "resolve_main", lambda *_args, **_kwargs: MAIN)
    monkeypatch.setattr(
        provider,
        "_runner_policy",
        lambda *_args, **_kwargs: (
            _pin(OLD),
            {"installed_commit_sha": OLD, "subject_commit_sha": OLD},
            tuple(active["required_runners"]),
        ),
    )
    monkeypatch.setattr(
        provider,
        "load_authority",
        lambda *_args, **_kwargs: {
            "schema_version": "1.1",
            "roles": {"controller_rotation": "rotation"}
        },
    )
    monkeypatch.setattr(provider, "_active_receipts", lambda *_args, **_kwargs: (active,))
    resolved = provider.resolve_effective_controller(
        object(), repository="mjgolaszewski/bcf-governance"
    )
    assert resolved["source"] == "provider_transition"
    assert resolved["pin"]["BCF_BOOTSTRAP_COMMIT_SHA"] == NEW


def test_transition_artifact_inventory_is_closed() -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(provider.TRANSITION_REPORT, json.dumps(_authorized()))
    assert provider._receipt_from_zip(buffer.getvalue())["state"] == "authorized"
    bad = io.BytesIO()
    with zipfile.ZipFile(bad, "w") as archive:
        archive.writestr(provider.TRANSITION_REPORT, json.dumps(_authorized()))
        archive.writestr("extra.json", "{}")
    with pytest.raises(GitHubControllerError, match="inventory"):
        provider._receipt_from_zip(bad.getvalue())


def test_callback_binds_completed_rotation_before_exact_admission_rerun(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    active = _active()
    reruns: list[object] = []
    authority = _rotation_authority()
    expected = [
        value["job_id"] for value in authority_role_jobs(authority, "controller_rotation")
    ]
    api = SimpleNamespace(
        rerun_workflow=lambda _repo, run_id: reruns.append(run_id),
        jobs=lambda *_args, **_kwargs: tuple(
            {"name": name, "conclusion": "skipped" if name.startswith("Commit ") else "success"}
            for name in expected
        ),
    )
    monkeypatch.setattr(provider, "resolve_main", lambda *_args, **_kwargs: MAIN)
    monkeypatch.setattr(
        provider,
        "load_authority",
        lambda *_args, **_kwargs: authority,
    )
    monkeypatch.setattr(
        provider,
        "authenticate_role_run",
        lambda *_args, role, **_kwargs: SimpleNamespace(
            run_id={"controller_rotation_callback": "40", "controller_rotation": "30", "admission": "10"}[role],
            run_attempt=1,
        ),
    )
    monkeypatch.setattr(
        provider,
        "_runner_policy",
        lambda *_args, **_kwargs: (
            _pin(OLD),
            {"installed_commit_sha": OLD, "subject_commit_sha": OLD},
            tuple(active["required_runners"]),
        ),
    )
    scans: list[bool] = []
    monkeypatch.setattr(
        provider,
        "_active_receipts",
        lambda *_args, **_kwargs: (scans.append(True), (active,))[1],
    )
    _callback_outcome(monkeypatch, tmp_path, active)
    result = provider.dispatch_post_rotation_certification(
        api,
        repository="mjgolaszewski/bcf-governance",
        callback_run_id="40",
        callback_run_attempt="1",
        rotation_run_id="30",
        rotation_run_attempt="1",
    )
    assert result["rotation_run_id"] == "30"
    assert result["status"] == "rerun_requested"
    assert result["source_run_id"] == "10"
    assert result["expected_run_attempt"] == 2
    assert result["release_authority"] is False
    assert reruns == ["10"]
    assert scans == [True]


def test_callback_rejects_another_rotation_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    active = _active()
    authority = _rotation_authority()
    monkeypatch.setattr(provider, "resolve_main", lambda *_args, **_kwargs: MAIN)
    monkeypatch.setattr(provider, "load_authority", lambda *_args, **_kwargs: authority)
    monkeypatch.setattr(
        provider,
        "authenticate_role_run",
        lambda *_args, role, **_kwargs: SimpleNamespace(
            run_id="40" if role == "controller_rotation_callback" else "31",
            run_attempt=1,
        ),
    )
    monkeypatch.setattr(
        provider,
        "_resolve_effective_controller_state",
        lambda *_args, **_kwargs: (
            {
                "source": "provider_transition",
                "normalization_subject": OLD,
                "subject": {"commit_sha": NEW, "tree_sha": TREE},
                "pin": _pin(),
                "transition_ids": [active["transition_id"]],
            },
            (active,),
        ),
    )
    _callback_outcome(monkeypatch, tmp_path, active)
    expected = [
        value["job_id"] for value in authority_role_jobs(authority, "controller_rotation")
    ]
    with pytest.raises(GitHubControllerError, match="does not bind"):
        provider.dispatch_post_rotation_certification(
            SimpleNamespace(jobs=lambda *_args, **_kwargs: tuple(
                {"name": name, "conclusion": "skipped" if name.startswith("Commit ") else "success"}
                for name in expected
            )),
            repository="mjgolaszewski/bcf-governance",
            callback_run_id="40",
            callback_run_attempt="1",
            rotation_run_id="31",
            rotation_run_attempt="1",
        )


def test_callback_closes_exact_no_transition_without_rerun(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    authority = _rotation_authority()
    _, _, jobs = _collapsed_no_transition()
    workflow = authority["workflow_registry"][authority["roles"]["controller_rotation"]]
    raw = (ROOT / workflow["active_path"]).read_bytes()
    reruns: list[object] = []
    api = SimpleNamespace(
        jobs=lambda *_args, **_kwargs: tuple(jobs),
        content=lambda *_args, **_kwargs: SimpleNamespace(
            content=raw, blob_oid=workflow["trusted_workflow_blob_oid"]
        ),
        rerun_workflow=lambda *_args, **_kwargs: reruns.append(True),
    )
    monkeypatch.setattr(provider, "resolve_main", lambda *_args, **_kwargs: MAIN)
    monkeypatch.setattr(provider, "load_authority", lambda *_args, **_kwargs: authority)
    monkeypatch.setattr(
        provider,
        "_resolve_effective_controller_state",
        lambda *_args, **_kwargs: (_resolved(), ()),
    )
    monkeypatch.setattr(
        provider,
        "authenticate_role_run",
        lambda *_args, role, **_kwargs: SimpleNamespace(
            run_id="40" if role == "controller_rotation_callback" else "30",
            run_attempt=1,
        ),
    )
    no_transition = {
        "schema_version": "1.0",
        "decision": "no_transition",
        "transition_class": "none",
        "applicable": False,
        "reason": "controller_current",
        "subject": {"commit_sha": NEW, "tree_sha": TREE},
        "admission": {"run_id": "10", "run_attempt": "1"},
        "controller_custody": _custody(),
        "release_authority": False,
    }
    _callback_outcome(monkeypatch, tmp_path, no_transition)
    result = provider.dispatch_post_rotation_certification(
        api,
        repository="mjgolaszewski/bcf-governance",
        callback_run_id="40",
        callback_run_attempt="1",
        rotation_run_id="30",
        rotation_run_attempt="1",
    )
    assert result == {
        "status": "no_transition",
        "dispatched": False,
        "subject": {"commit_sha": NEW, "tree_sha": TREE},
        "rotation_run_id": "30",
        "rotation_run_attempt": 1,
        "release_authority": False,
    }
    assert reruns == []


def test_callback_closes_noncertifying_admission_without_dispatch(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    authority = _rotation_authority()
    expected, facades, jobs = _collapsed_noncertifying()
    workflow = authority["workflow_registry"][authority["roles"]["controller_rotation"]]
    raw = (ROOT / workflow["active_path"]).read_bytes()
    reruns: list[object] = []
    api = SimpleNamespace(
        jobs=lambda *_args, **_kwargs: tuple(jobs),
        content=lambda *_args, **_kwargs: SimpleNamespace(
            content=raw, blob_oid=workflow["trusted_workflow_blob_oid"]
        ),
        rerun_workflow=lambda *_args, **_kwargs: reruns.append(True),
    )
    assert classify_callback_topology(
        expected_jobs=expected, jobs=jobs, skipped_facades=facades
    ) == "admission_noncertifying"
    monkeypatch.setattr(provider, "resolve_main", lambda *_args, **_kwargs: MAIN)
    monkeypatch.setattr(provider, "load_authority", lambda *_args, **_kwargs: authority)
    monkeypatch.setattr(
        provider,
        "_resolve_effective_controller_state",
        lambda *_args, **_kwargs: (_resolved(), ()),
    )
    monkeypatch.setattr(
        provider,
        "authenticate_role_run",
        lambda *_args, role, **_kwargs: SimpleNamespace(
            run_id="40" if role == "controller_rotation_callback" else "30",
            run_attempt=1,
        ),
    )
    _callback_outcome(monkeypatch, tmp_path, _custody())
    assert provider.dispatch_post_rotation_certification(
        api,
        repository="mjgolaszewski/bcf-governance",
        callback_run_id="40",
        callback_run_attempt="1",
        rotation_run_id="30",
        rotation_run_attempt="1",
    ) == {
        "status": "admission_noncertifying",
        "dispatched": False,
        "subject": {"commit_sha": NEW, "tree_sha": TREE},
        "rotation_run_id": "30",
        "rotation_run_attempt": 1,
        "release_authority": False,
    }
    assert reruns == []
    _callback_outcome(monkeypatch, tmp_path, _custody("9" * 40))
    with pytest.raises(GitHubControllerError, match="differs from controller custody"):
        provider.dispatch_post_rotation_certification(
            api,
            repository="mjgolaszewski/bcf-governance",
            callback_run_id="40",
            callback_run_attempt="1",
            rotation_run_id="30",
            rotation_run_attempt="1",
        )


def _collapsed_no_transition() -> tuple[set[str], dict[str, set[str]], list[dict[str, str]]]:
    authority = _rotation_authority()
    workflow = authority["workflow_registry"][authority["roles"]["controller_rotation"]]
    raw = (ROOT / workflow["active_path"]).read_bytes()
    expected = {
        str(value["job_id"])
        for value in authority_role_jobs(authority, "controller_rotation")
    }
    facades = skipped_matrix_facades(raw, expected_jobs=expected)
    definitions = yaml.safe_load(raw)["jobs"]
    jobs = [
        {
            "name": str(value.get("name", source)),
            "conclusion": (
                "success"
                if str(value.get("name", source)) in {AUTHORIZE_JOB, OUTCOME_JOB}
                else "skipped"
            ),
        }
        for source, value in definitions.items()
    ]
    return expected, facades, jobs


def _collapsed_noncertifying() -> tuple[set[str], dict[str, set[str]], list[dict[str, str]]]:
    expected, facades, jobs = _collapsed_no_transition()
    next(value for value in jobs if value["name"] == AUTHORIZE_JOB)[
        "conclusion"
    ] = "skipped"
    return expected, facades, jobs


def test_callback_accepts_exact_provider_collapsed_no_transition() -> None:
    expected, facades, jobs = _collapsed_no_transition()
    assert classify_callback_topology(
        expected_jobs=expected, jobs=jobs, skipped_facades=facades
    ) == "no_transition"


@pytest.mark.parametrize("mutation", ("facade_success", "expanded_laundering", "extra"))
def test_callback_collapsed_no_transition_still_fails_closed(mutation: str) -> None:
    expected, facades, jobs = _collapsed_no_transition()
    facade = next(iter(facades))
    if mutation == "facade_success":
        next(value for value in jobs if value["name"] == facade)["conclusion"] = "success"
    elif mutation == "expanded_laundering":
        jobs.append({"name": next(iter(facades[facade])), "conclusion": "skipped"})
    else:
        jobs.append({"name": "Undeclared rotation job", "conclusion": "skipped"})
    with pytest.raises(RoutineCallbackTopologyError):
        classify_callback_topology(
            expected_jobs=expected, jobs=jobs, skipped_facades=facades
        )


@pytest.mark.parametrize("mutation", ("missing", "extra", "partial"))
def test_callback_rejects_nonexact_no_transition_topology(
    monkeypatch: pytest.MonkeyPatch, mutation: str
) -> None:
    authority = _rotation_authority()
    expected = [
        value["job_id"]
        for value in provider.authority_role_jobs(authority, "controller_rotation")
    ]
    jobs = [
        {
            "name": name,
            "conclusion": (
                "success"
                if name in {AUTHORIZE_JOB, OUTCOME_JOB}
                else "skipped"
            ),
        }
        for name in expected
    ]
    if mutation == "missing":
        jobs.pop()
    elif mutation == "extra":
        jobs.append({"name": "Undeclared rotation job", "conclusion": "skipped"})
    else:
        next(
            value
            for value in jobs
            if str(value["name"]).startswith("Bootstrap routine controller")
        )["conclusion"] = "success"
    monkeypatch.setattr(provider, "resolve_main", lambda *_args, **_kwargs: MAIN)
    monkeypatch.setattr(provider, "load_authority", lambda *_args, **_kwargs: authority)
    monkeypatch.setattr(
        provider,
        "authenticate_role_run",
        lambda *_args, role, **_kwargs: SimpleNamespace(
            run_id="40" if role == "controller_rotation_callback" else "30",
            run_attempt=1,
        ),
    )
    workflow = authority["workflow_registry"][authority["roles"]["controller_rotation"]]
    raw = (ROOT / workflow["active_path"]).read_bytes()
    api = SimpleNamespace(
        jobs=lambda *_args, **_kwargs: tuple(jobs),
        content=lambda *_args, **_kwargs: SimpleNamespace(
            content=raw, blob_oid=workflow["trusted_workflow_blob_oid"]
        ),
    )
    error = "inventory is not exact" if mutation != "partial" else "topology is partial"
    with pytest.raises(GitHubControllerError, match=error):
        provider.dispatch_post_rotation_certification(
            api,
            repository="mjgolaszewski/bcf-governance",
            callback_run_id="40",
            callback_run_attempt="1",
            rotation_run_id="30",
            rotation_run_attempt="1",
        )


@pytest.mark.parametrize("failure", ("digest", "repository", "expired"))
def test_active_transition_artifact_fails_closed_on_provider_custody(
    monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    active = _active()
    if failure == "repository":
        active["repository"]["full_name"] = "other/repository"
    raw = _transition_zip(active)
    artifact = {
        "id": 50,
        "name": provider.TRANSITION_ARTIFACT_PREFIX + active["transition_id"],
        "digest": "sha256:" + provider._sha256(raw),
        "expired": False,
        "workflow_run": {
            "id": 30,
            "repository_id": int(MAIN.repository_id),
            "head_repository_id": int(MAIN.repository_id),
            "head_branch": MAIN.default_branch,
            "head_sha": NEW,
        },
    }
    if failure == "digest":
        artifact["digest"] = "sha256:" + "0" * 64
    if failure == "expired":
        artifact["expired"] = True
    filters: list[dict[str, str]] = []
    api = SimpleNamespace(
        repository_artifacts=lambda _repository, **kwargs: (
            filters.append(kwargs) or (artifact,)
        ),
        artifact_bytes=lambda *_args, **_kwargs: raw,
    )
    monkeypatch.setattr(provider, "_is_ancestor", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(
        provider, "resolve_run_subject", lambda *_args, **_kwargs: MAIN
    )
    monkeypatch.setattr(provider, "load_authority", lambda *_args, **_kwargs: {})
    monkeypatch.setattr(provider, "authenticate_role_run", lambda *_args, **_kwargs: None)
    message = {
        "digest": "bytes do not match",
        "repository": "repository identity",
        "expired": "expired",
    }[failure]
    with pytest.raises(GitHubControllerError, match=message):
        provider._active_receipts(
            api,
            "mjgolaszewski/bcf-governance",
            current=MAIN,
            normalization_subject=OLD,
        )
    assert filters == [{"name_prefix": provider.TRANSITION_ARTIFACT_PREFIX}]


def test_obsolete_transition_artifact_is_excluded_before_expired_bytes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    artifact = {
        "id": 50,
        "name": provider.TRANSITION_ARTIFACT_PREFIX + "a" * 64,
        "expired": False,
        "workflow_run": {
            "id": 30,
            "repository_id": int(MAIN.repository_id),
            "head_repository_id": int(MAIN.repository_id),
            "head_branch": MAIN.default_branch,
            "head_sha": OLD,
        },
    }
    api = SimpleNamespace(
        repository_artifacts=lambda *_a, **_k: (artifact,),
        artifact_bytes=lambda *_a, **_k: (_ for _ in ()).throw(
            GitHubAPIError("obsolete transition ZIP returned 410")
        ),
    )
    monkeypatch.setattr(
        provider, "_is_ancestor",
        lambda _api, _repository, *, base, head: (base, head) in {(OLD, NEW), (OLD, OLD)},
    )
    assert provider._active_receipts(
        api, "mjgolaszewski/bcf-governance", current=MAIN,
        normalization_subject=NEW,
    ) == ()
    with pytest.raises(GitHubAPIError, match="obsolete transition ZIP"):
        provider._active_receipts(
            api, "mjgolaszewski/bcf-governance", current=MAIN,
            normalization_subject=OLD,
        )
# Controller continuity: exact provider retention and explicit operation horizon.
VALIDITY_HORIZON = "2090-01-01T00:00:00Z"


class _ExpiryText(str):
    def replace(self, *_args, **_kwargs):
        raise AssertionError("retention string callback must not execute")


def _validity_transition_api(monkeypatch, *, expiry="2091-01-01T00:00:00Z"):
    active = _active()
    raw = _transition_zip(active)
    artifact = {
        "id": 50,
        "name": provider.TRANSITION_ARTIFACT_PREFIX + active["transition_id"],
        "digest": "sha256:" + provider._sha256(raw),
        "expired": False,
        "workflow_run": {
            "id": 30,
            "repository_id": int(MAIN.repository_id),
            "head_repository_id": int(MAIN.repository_id),
            "head_branch": MAIN.default_branch,
            "head_sha": NEW,
        },
    }
    if expiry != "absent":
        artifact["expires_at"] = expiry
    downloads = []

    def download(*_args, **_kwargs):
        downloads.append(True)
        return raw

    api = SimpleNamespace(
        repository_artifacts=lambda *_a, **_k: (artifact,), artifact_bytes=download
    )
    monkeypatch.setattr(provider, "_is_ancestor", lambda *_a, **_k: True)
    monkeypatch.setattr(provider, "resolve_run_subject", lambda *_a, **_k: MAIN)
    monkeypatch.setattr(provider, "load_authority", lambda *_a, **_k: {})
    monkeypatch.setattr(provider, "authenticate_role_run", lambda *_a, **_k: None)
    return api, artifact, downloads


@pytest.mark.parametrize(
    "expiry",
    (None, True, 0, "bad", "2091-01-01T00:00:00", _ExpiryText("2091-01-01T00:00:00Z")),
)
def test_controller_validity_malformed_expiry_refuses_before_download(
    monkeypatch, expiry
):
    api, _artifact, downloads = _validity_transition_api(monkeypatch, expiry=expiry)
    with pytest.raises(GitHubControllerError, match="expiry"):
        provider._active_receipts(
            api, "mjgolaszewski/bcf-governance", current=MAIN, normalization_subject=OLD
        )
    assert downloads == []


@pytest.mark.parametrize("expiry", ("2089-12-31T23:59:59Z", VALIDITY_HORIZON, "absent"))
def test_controller_validity_short_or_unknown_transition_refuses_before_download(
    monkeypatch, expiry
):
    api, _artifact, downloads = _validity_transition_api(monkeypatch, expiry=expiry)
    with pytest.raises(GitHubControllerError, match="validity|expiry"):
        provider._active_receipts(
            api,
            "mjgolaszewski/bcf-governance",
            current=MAIN,
            normalization_subject=OLD,
            valid_through=VALIDITY_HORIZON,
        )
    assert downloads == []


def test_controller_validity_sufficient_transition_retains_authentication(monkeypatch):
    api, _artifact, downloads = _validity_transition_api(monkeypatch)
    result = provider._active_receipts(
        api,
        "mjgolaszewski/bcf-governance",
        current=MAIN,
        normalization_subject=OLD,
        valid_through=VALIDITY_HORIZON,
    )
    assert result == (_active(),)
    assert downloads == [True]


@pytest.mark.parametrize(
    "horizon", (True, 1, "bad", "2090-01-01T00:00:00", _ExpiryText(VALIDITY_HORIZON))
)
def test_controller_validity_invalid_horizon_precedes_provider_discovery(
    monkeypatch, horizon
):
    def unexpected(*_args, **_kwargs):
        raise AssertionError("provider discovery allocated for invalid horizon")

    monkeypatch.setattr(provider, "_resolve_effective_controller_state", unexpected)
    with pytest.raises(GitHubControllerError, match="validity"):
        provider.resolve_effective_controller(
            SimpleNamespace(),
            repository="mjgolaszewski/bcf-governance",
            valid_through=horizon,
        )


def _validity_selected_api(monkeypatch, *, expiry="2091-01-01T00:00:00Z"):
    resolved = _resolved(NEW)
    seen = []

    def resolve(*_args, **kwargs):
        seen.append(kwargs)
        return resolved, ()

    monkeypatch.setattr(provider, "_resolve_effective_controller_state", resolve)
    pin = resolved["pin"]
    artifact = {
        "id": 20,
        "name": pin["BCF_BOOTSTRAP_ARTIFACT_NAME"],
        "digest": pin["BCF_BOOTSTRAP_ARTIFACT_DIGEST"],
        "expired": False,
        "expires_at": expiry,
        "workflow_run": {
            "id": 10,
            "repository_id": 1207503211,
            "head_repository_id": 1207503211,
            "head_sha": NEW,
        },
    }
    api = SimpleNamespace(artifacts=lambda *_a, **_k: (artifact,))
    return api, artifact, resolved, seen


@pytest.mark.parametrize(
    "failure",
    (
        "expiry",
        "missing",
        "digest",
        "name",
        "repository",
        "head",
        "expired",
        "duplicate",
    ),
)
def test_controller_validity_selected_artifact_keeps_exact_custody(
    monkeypatch, failure
):
    api, artifact, _resolved_value, _seen = _validity_selected_api(monkeypatch)
    if failure == "expiry":
        artifact["expires_at"] = VALIDITY_HORIZON
    elif failure == "missing":
        artifact.pop("expires_at")
    elif failure == "digest":
        artifact["digest"] = "sha256:" + "0" * 64
    elif failure == "name":
        artifact["name"] = "other-artifact"
    elif failure == "repository":
        artifact["workflow_run"]["repository_id"] = 7
    elif failure == "head":
        artifact["workflow_run"]["head_sha"] = OLD
    elif failure == "expired":
        artifact["expired"] = True
    else:
        api.artifacts = lambda *_a, **_k: (artifact, artifact)
    with pytest.raises(GitHubControllerError, match="validity|expiry|artifact"):
        provider.resolve_effective_controller(
            api,
            repository="mjgolaszewski/bcf-governance",
            valid_through=VALIDITY_HORIZON,
        )


def test_controller_validity_selected_artifact_sufficient_and_legacy_shape(monkeypatch):
    api, _artifact, resolved, seen = _validity_selected_api(monkeypatch)
    assert (
        provider.resolve_effective_controller(
            api,
            repository="mjgolaszewski/bcf-governance",
            valid_through=VALIDITY_HORIZON,
        )
        == resolved
    )
    assert seen == [
        {
            "repository": "mjgolaszewski/bcf-governance",
            "valid_through": VALIDITY_HORIZON,
        }
    ]


def test_controller_validity_default_has_no_new_discovery_or_shape(monkeypatch):
    api, _artifact, resolved, seen = _validity_selected_api(monkeypatch)
    api.artifacts = lambda *_a, **_k: (_ for _ in ()).throw(
        AssertionError("legacy new artifact discovery")
    )
    assert (
        provider.resolve_effective_controller(
            api, repository="mjgolaszewski/bcf-governance"
        )
        == resolved
    )
    assert seen == [{"repository": "mjgolaszewski/bcf-governance"}]


def test_controller_validity_cli_forwards_explicit_horizon(monkeypatch, capsys):
    from bcf_governance.tooling import routine_controller_commands as commands

    seen = []
    monkeypatch.setattr(commands, "environment_api", lambda: "api")
    monkeypatch.setattr(commands, "github_output_path", lambda: None)
    monkeypatch.setattr(commands, "github_output", lambda *_a, **_k: None)

    def resolve(api, **kwargs):
        seen.append((api, kwargs))
        return _resolved()

    monkeypatch.setattr(commands, "resolve_effective_controller", resolve)
    commands.run_controller_rotation_command(
        [
            "resolve",
            "--repository",
            "mjgolaszewski/bcf-governance",
            "--valid-through",
            VALIDITY_HORIZON,
        ]
    )
    assert seen == [
        (
            "api",
            {
                "repository": "mjgolaszewski/bcf-governance",
                "valid_through": VALIDITY_HORIZON,
            },
        )
    ]
    assert json.loads(capsys.readouterr().out) == _resolved()
@pytest.mark.parametrize("case", ("transition-short", "selected-short", "sufficient"))
def test_controller_validity_full_chain_producer_consumer_binding(monkeypatch, case):
    transition_expiry = (
        VALIDITY_HORIZON if case == "transition-short" else "2091-01-01T00:00:00Z"
    )
    api, _artifact, downloads = _validity_transition_api(
        monkeypatch, expiry=transition_expiry
    )
    monkeypatch.setattr(provider, "resolve_main", lambda *_a, **_k: MAIN)
    monkeypatch.setattr(
        provider,
        "_runner_policy",
        lambda *_a, **_k: (
            _pin(OLD),
            {"installed_commit_sha": OLD, "subject_commit_sha": OLD},
            {},
        ),
    )
    monkeypatch.setattr(
        provider,
        "load_authority",
        lambda *_a, **_k: {"roles": {"controller_rotation": {}}},
    )
    target = _active()["artifact"]
    selected = {
        "id": int(target["id"]),
        "name": target["name"],
        "digest": target["provider_digest"],
        "expired": False,
        "expires_at": VALIDITY_HORIZON
        if case == "selected-short"
        else "2091-01-01T00:00:00Z",
        "workflow_run": {
            "id": int(target["run_id"]),
            "repository_id": 1207503211,
            "head_repository_id": 1207503211,
            "head_sha": NEW,
        },
    }
    api.artifacts = lambda *_a, **_k: (selected,)
    if case == "sufficient":
        resolved = provider.resolve_effective_controller(
            api,
            repository="mjgolaszewski/bcf-governance",
            valid_through=VALIDITY_HORIZON,
        )
        assert resolved["pin"]["BCF_BOOTSTRAP_COMMIT_SHA"] == NEW
        assert resolved["transition_ids"] == [_active()["transition_id"]]
        assert downloads == [True]
    else:
        with pytest.raises(GitHubControllerError, match="expiry|validity"):
            provider.resolve_effective_controller(
                api,
                repository="mjgolaszewski/bcf-governance",
                valid_through=VALIDITY_HORIZON,
            )
        assert downloads == ([] if case == "transition-short" else [True])


def test_controller_provider_custody_has_one_observation_owner():
    import ast

    from bcf_governance.tooling import controller_transition_provider_custody as custody

    assert provider._require_selected_controller_validity is custody.require_selected_controller_validity
    assert provider._stage_proofs is custody.stage_proofs
    assert provider.STAGE_JOB_PREFIXES is custody.STAGE_JOB_PREFIXES
    provider_tree = ast.parse(Path(provider.__file__).read_text())
    owner_tree = ast.parse(Path(custody.__file__).read_text())
    provider_functions = {node.name for node in provider_tree.body if isinstance(node, ast.FunctionDef)}
    owner_functions = {node.name for node in owner_tree.body if isinstance(node, ast.FunctionDef)}
    assert not {"_require_selected_controller_validity", "_stage_proofs"} & provider_functions
    assert {"require_selected_controller_validity", "stage_proofs"} <= owner_functions
    assert not any(
        isinstance(node, ast.ImportFrom) and node.module == "routine_controller_provider"
        for node in owner_tree.body
    ), "provider custody observations must not depend on their orchestration caller"
