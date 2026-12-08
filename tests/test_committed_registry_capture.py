"""Committed policy capture is single-read, non-authoritative and API-compatible."""

from __future__ import annotations

import copy
import subprocess

import pytest

from bcf_governance.tooling import semantic_authority_contracts as owner
from bcf_governance.tooling import semantic_source_paths as source
from tests.test_committed_registry_loader import registry_case as registry_case


@pytest.fixture
def committed_case(registry_case):
    root, consumer, path, payload, raw = registry_case
    for args in [
        ("init", "-q"),
        ("add", "governance/application-operations.yml"),
        (
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "-qm",
            "policy",
            "--no-gpg-sign",
        ),
    ]:
        subprocess.run(["git", "-c", "core.hooksPath=/dev/null", *args], cwd=root, check=True)
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    tree = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], cwd=root, text=True).strip()
    return root, consumer, path, payload, raw, dict(policy_commit_sha=commit, policy_tree_sha=tree)


def load(case):
    return owner.load_committed_application_operations(case[0], **case[-1])


@pytest.mark.parametrize("working", ["dirty", "missing", "symlink"])
def test_committed_bytes_cannot_be_replaced_by_working_policy(committed_case, working):
    _, _, path, payload, _, _ = committed_case
    if working == "dirty":
        path.write_text("invalid working policy")
    elif working == "missing":
        path.unlink()
    else:
        path.unlink()
        path.symlink_to("missing-policy")
    registry, identity = load(committed_case)
    assert registry.raw == payload
    assert registry.populations == tuple(payload["populations"])
    assert registry.operations == tuple(payload["operations"])
    assert registry.migrations == tuple(payload["migrations"])
    assert all(type(row) is dict for row in (*registry.populations, *registry.operations))
    assert identity["authority"] is False and identity["execution_qualified"] is False
    assert identity["subject"] == {
        "commit_sha": committed_case[-1]["policy_commit_sha"],
        "tree_sha": committed_case[-1]["policy_tree_sha"],
    }
    assert identity["path"] == "governance/application-operations.yml"
    assert "registry_sha256" in identity and "sha256" not in identity


def test_exactly_one_capture_forwards_the_same_bytes(committed_case, monkeypatch):
    root, _, path, payload, _, subject = committed_case
    original = source.committed_regular_blob_capture
    captures = []

    def capture(*args, **kwargs):
        value = original(*args, **kwargs)
        captures.append(value)
        path.write_text("changed after capture")
        return value

    monkeypatch.setattr(source, "committed_regular_blob_capture", capture)
    registry, identity = load(committed_case)
    assert len(captures) == 1 and registry.raw == payload
    assert identity["registry_sha256"] == captures[0][0]["sha256"]
    assert captures[0][0]["sha256"] == owner.sha256_bytes(captures[0][1])
    assert subject["policy_commit_sha"] == identity["subject"]["commit_sha"]


@pytest.mark.parametrize(
    "field,value",
    [
        ("policy_commit_sha", "f" * 40),
        ("policy_tree_sha", "f" * 40),
        ("policy_commit_sha", None),
        ("policy_tree_sha", "not-an-id"),
    ],
)
def test_bad_subject_refuses_before_loading(committed_case, monkeypatch, field, value):
    kwargs = {**committed_case[-1], field: value}

    def forbidden(*_a, **_k):
        pytest.fail("invalid committed subject reached registry loading")

    monkeypatch.setattr(owner, "load_application_operations", forbidden)
    with pytest.raises(owner.SemanticAuthorityError):
        owner.load_committed_application_operations(committed_case[0], **kwargs)


@pytest.mark.parametrize("kind", ["missing", "symlink"])
def test_nonregular_committed_policy_is_typed_refusal(committed_case, kind):
    root, _, path, _, _, _ = committed_case
    path.unlink()
    if kind == "symlink":
        path.symlink_to("elsewhere")
    subprocess.run(["git", "add", "-A"], cwd=root, check=True)
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "-qm",
            "changed",
            "--no-gpg-sign",
        ],
        cwd=root,
        check=True,
    )
    kwargs = {
        "policy_commit_sha": subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=root, text=True
        ).strip(),
        "policy_tree_sha": subprocess.check_output(
            ["git", "rev-parse", "HEAD^{tree}"], cwd=root, text=True
        ).strip(),
    }
    with pytest.raises(owner.SemanticAuthorityError):
        owner.load_committed_application_operations(root, **kwargs)


@pytest.mark.parametrize(
    "defect", ["digest", "bytes", "subject", "path", "authority", "execution", "extra"]
)
def test_inconsistent_capture_refuses(committed_case, monkeypatch, defect):
    root, _, _, _, _, kwargs = committed_case
    identity, raw = source.committed_regular_blob_capture(
        root,
        commit_sha=kwargs["policy_commit_sha"],
        tree_sha=kwargs["policy_tree_sha"],
        path="governance/application-operations.yml",
    )
    identity = copy.deepcopy(identity)
    if defect == "digest":
        identity["sha256"] = "f" * 64
    elif defect == "bytes":
        raw = raw + b"changed"
    elif defect == "subject":
        identity["subject"]["commit_sha"] = "f" * 40
    elif defect == "path":
        identity["path"] = "other.yml"
    elif defect == "authority":
        identity["authority"] = True
    elif defect == "execution":
        identity["execution_qualified"] = True
    else:
        identity["unexpected"] = "value"
    monkeypatch.setattr(source, "committed_regular_blob_capture", lambda *_a, **_k: (identity, raw))
    with pytest.raises(owner.SemanticAuthorityError):
        load(committed_case)


def test_default_loader_keeps_its_existing_dictionary_rows(registry_case):
    root, _, _, payload, _ = registry_case
    registry = owner.load_application_operations(root)
    assert registry.raw == payload and registry.operations == tuple(payload["operations"])
    assert type(registry.operations[0]) is dict
