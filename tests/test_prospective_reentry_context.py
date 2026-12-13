from __future__ import annotations

import dataclasses
import hashlib
import json

import pytest

from bcf_governance.tooling import ci_graph_controller_lifecycle as lifecycle
from bcf_governance.tooling import ci_recovery_frontier as frontier
from bcf_governance.tooling.ci_graph_errors import CIGraphError


def facts() -> dict[str, str]:
    return {
        "repository_id": "101",
        "operation_id": "1" * 32,
        "candidate_commit": "b" * 40,
        "candidate_tree": "d" * 40,
        "source_commit": "a" * 40,
        "source_tree": "e" * 40,
        "receipt_artifact_id": "99",
        "receipt_payload_sha256": "f" * 64,
        "controller_wheel_sha256": "2" * 64,
    }


def context(**overrides):
    values = facts() | overrides
    state = lifecycle.ControllerLifecycle(
        lifecycle.ControllerLifecycleState.AUTHENTICATED_RECOVERY_REENTRY,
        "c" * 40,
        "a" * 40,
    )
    return lifecycle.compile_recovery_reentry_context(state, **values)


def test_context_binds_subject_receipt_and_all_non_authority_flags() -> None:
    result = context().as_dict()
    assert result["kind"] == "noncertifying_recovery_reentry_context"
    assert result["candidate"] == {"commit": "b" * 40, "tree": "d" * 40}
    assert result["source"] == {"commit": "a" * 40, "tree": "e" * 40}
    assert result["receipt"] == {"artifact_id": "99", "payload_sha256": "f" * 64}
    assert result["controller_wheel_sha256"] == "2" * 64
    assert result["authority"] == {
        "ordinary_controller": False,
        "semantic_evidence": False,
        "candidate_authorization": False,
        "governance_certification": False,
        "merge": False,
        "release": False,
    }
    digest = result.pop("context_sha256")
    assert digest == hashlib.sha256(
        json.dumps(result, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("repository_id", "0"),
        ("repository_id", True),
        ("receipt_artifact_id", "01"),
        ("operation_id", "1" * 31),
        ("candidate_commit", "B" * 40),
        ("candidate_tree", "d" * 39),
        ("source_tree", None),
        ("receipt_payload_sha256", "f" * 63),
        ("controller_wheel_sha256", "sha256:" + "2" * 64),
    ],
)
def test_context_refuses_inexact_facts(field, value) -> None:
    with pytest.raises(CIGraphError):
        context(**{field: value})


@pytest.mark.parametrize(
    "state",
    [
        lifecycle.ControllerLifecycleState.ORDINARY_CURRENT,
        lifecycle.ControllerLifecycleState.ORDINARY_PENDING_ROTATION,
    ],
)
def test_context_cannot_reclassify_ordinary_lifecycle(state) -> None:
    with pytest.raises(CIGraphError):
        lifecycle.compile_recovery_reentry_context(
            lifecycle.ControllerLifecycle(state, "c" * 40, "a" * 40), **facts()
        )


def test_context_requires_recovered_controller_to_be_exact_source() -> None:
    with pytest.raises(CIGraphError):
        context(source_commit="9" * 40)


def test_context_is_frozen_and_each_projection_is_independent() -> None:
    value = context()
    with pytest.raises(dataclasses.FrozenInstanceError):
        value.candidate_commit = "9" * 40
    first = value.as_dict()
    first["authority"]["merge"] = True
    assert value.as_dict()["authority"]["merge"] is False


def test_direct_context_construction_cannot_collapse_ordinary_and_recovery() -> None:
    value = context()
    with pytest.raises(CIGraphError):
        dataclasses.replace(value, ordinary_target_commit=value.source_commit)


def test_frontier_keeps_qualification_separate_from_root_restoration() -> None:
    value = context()
    result = frontier.reentry_context_frontier(value)
    assert result["operation"] == "recovery_reentry_context"
    assert result["action"]["kind"] == "qualify_noncertifying_recovery_subject"
    assert result["successor"] == "protected_root_restoration_review_required"
    assert result["identity"]["context_sha256"] == value.as_dict()["context_sha256"]
    assert result["release_authority"] is False
    assert "ordinary_or_semantic_authority_not_granted" in result["prerequisites"]
    assert "candidate_authorization_not_granted" in result["prerequisites"]
    assert result["action"]["kind"] not in {"push_exact_candidate", "merge_commit"}


def test_frontier_rejects_untyped_context() -> None:
    with pytest.raises(frontier.RecoveryFrontierError):
        frontier.reentry_context_frontier({"release_authority": False})
