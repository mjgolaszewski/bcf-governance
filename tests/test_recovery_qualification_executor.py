from __future__ import annotations

import dataclasses
import json
from pathlib import Path

import pytest
from test_prospective_reentry_context import context

from bcf_governance.tooling import ci_authority_submit as submit
from bcf_governance.tooling import ci_commands, ci_github_controller
from bcf_governance.tooling import routine_controller_capabilities as capabilities
from bcf_governance.tooling.local_pr import BOUNDARY_CHAIN
from bcf_governance.tooling.local_pr_context import (
    CandidateIdentity,
    LocalPRContext,
    ProspectiveValidationError,
)


@pytest.fixture
def executor(monkeypatch, tmp_path):
    observed = context()
    source = LocalPRContext("official", "main", "a" * 40, "b" * 40, "repair/recovery")
    identity = CandidateIdentity("b" * 40, "d" * 40, "a" * 40)
    authority = submit.SubmissionAuthority("pr", None, "trusted_exact_main", "owner/repo", 101, "f" * 64)
    report = {
        "status": "prospectively_admissible_provider_proof_required",
        "subject": identity.as_dict(),
        "boundaries": [
            {"id": name, "state": "provider_required" if name in {"certification", "merge"} else "proved_non_authoritative"}
            for name in BOUNDARY_CHAIN
        ],
        "provider_authority_substituted": False,
        "proof_bundle": {"status": "not_persisted", "authority": "local_non_authoritative"},
        "ephemeral_state": {"scope": "exact_prospective_run", "state": "retired"},
    }
    calls = []
    observations = [observed, observed]
    monkeypatch.setattr(
        capabilities, "collect_optional_reentry_context",
        lambda *_a, **_k: observations.pop(0), raising=False,
    )

    def train(*args, **kwargs):
        calls.append(kwargs)
        return report

    monkeypatch.setattr(submit, "run_prospective_train", train)
    for name in ("_push_exact_candidate", "ensure_candidate_pull_request", "_request_protected_auto_merge"):
        monkeypatch.setattr(submit, name, lambda *_a, **_k: pytest.fail("recovery qualification cannot publish"))

    def run():
        return submit.qualify_recovery_candidate(
            tmp_path, context=source, identity=identity, authority=authority,
            python_executable=Path("/project/.venv/bin/python"), provider_api=object(),
            remote="official",
        )

    return run, report, calls, observations, observed, source, identity, authority


def test_executor_runs_complete_standard_train_without_ordinary_authority(executor):
    run, report, calls, _observations, observed, _source, _identity, _authority = executor
    result = run()
    assert len(calls) == 1
    assert calls[0]["repository"] is None and calls[0]["provider_api"] is None
    assert calls[0]["semantic_intent"] == "pr"
    assert calls[0]["subject_commit"] == observed.candidate_commit
    assert result["status"] == "protected_root_restoration_review_required"
    assert result["standard_train"] == report
    assert result["context"] == observed.as_dict()
    assert all(value is False for value in result["context"]["authority"].values())
    assert result["ordinary_submission_performed"] is False
    assert result["ordinary_proof_reuse_authorized"] is False


@pytest.mark.parametrize("change", [
    "partial", "wrong_subject", "provider_substitution", "certified", "cache", "live_state", "nonfinite",
])
def test_executor_refuses_partial_or_authority_claiming_result(executor, change):
    run, report, *_rest = executor
    if change == "partial":
        report["boundaries"].pop()
    elif change == "wrong_subject":
        report["subject"]["tree_sha"] = "9" * 40
    elif change == "provider_substitution":
        report["provider_authority_substituted"] = True
    elif change == "certified":
        next(item for item in report["boundaries"] if item["id"] == "certification")["state"] = "proved"
    elif change == "cache":
        report["proof_bundle"]["status"] = "created"
    elif change == "live_state":
        report["ephemeral_state"]["state"] = "active"
    else:
        report["telemetry"] = {"duration": float("nan")}
    with pytest.raises(ProspectiveValidationError):
        run()


def test_executor_refuses_changed_post_train_context(executor):
    run, _report, _calls, observations, observed, *_rest = executor
    observations[1] = dataclasses.replace(observed, candidate_tree="9" * 40)
    with pytest.raises(ProspectiveValidationError):
        run()


def test_executor_stops_on_actual_standard_failure(executor, monkeypatch):
    run, *_rest = executor
    def fail(*_args, **_kwargs):
        raise ProspectiveValidationError("required standard gate failed")
    monkeypatch.setattr(submit, "run_prospective_train", fail)
    with pytest.raises(ProspectiveValidationError, match="required standard gate failed"):
        run()


def test_canonical_submit_routes_reentry_without_publishing(executor, monkeypatch, tmp_path):
    _run, _report, _calls, _observations, _observed, source, identity, authority = executor
    packet = {"status": "protected_root_restoration_review_required"}
    monkeypatch.setattr(submit, "resolve_local_pr_context", lambda *_a, **_k: source)
    monkeypatch.setattr(submit, "_candidate_identity", lambda *_a, **_k: identity)
    monkeypatch.setattr(submit, "_canonical_inputs", lambda *_a, **_k: authority)
    monkeypatch.setattr(submit, "authored_candidate_title", lambda *_a, **_k: "Recover exact source")
    monkeypatch.setattr(capabilities, "reentry_authorization_present", lambda *_a, **_k: True, raising=False)
    monkeypatch.setattr(submit, "qualify_recovery_candidate", lambda *_a, **_k: packet, raising=False)
    monkeypatch.setattr(submit, "run_prospective_train", lambda *_a, **_k: pytest.fail("ordinary proof route selected"))
    assert submit.submit_candidate(tmp_path, python_executable=Path("/project/python"), provider_api=object()) == packet


def test_cli_review_required_status_is_not_success(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(ci_commands, "ensure_local_project_python", lambda *_a, **_k: Path("/project/python"))
    monkeypatch.setattr(ci_github_controller, "environment_api", lambda: object())
    monkeypatch.setattr(ci_commands, "submit_candidate", lambda *_a, **_k: {"status": "protected_root_restoration_review_required"})
    with pytest.raises(SystemExit) as stopped:
        ci_commands.main(["submit", "--repo-root", str(tmp_path), "--format", "json"])
    assert stopped.value.code == 3
    assert json.loads(capsys.readouterr().out)["status"] == "protected_root_restoration_review_required"


def test_post_observation_cannot_change_the_sealed_train_report(executor, monkeypatch):
    import hashlib
    run, report, _calls, _observations, observed, *_rest = executor
    reads = []

    def observe(*_args, **_kwargs):
        reads.append(True)
        if len(reads) == 2:
            report["provider_authority_substituted"] = True
        return observed

    monkeypatch.setattr(capabilities, "collect_optional_reentry_context", observe)
    result = run()
    assert result["standard_train"]["provider_authority_substituted"] is False
    encoded = json.dumps(result["standard_train"], sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    assert result["standard_train_sha256"] == hashlib.sha256(encoded).hexdigest()
