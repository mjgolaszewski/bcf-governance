"""Exact local reuse must distinguish admissible installed closure changes."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from bcf_governance.tooling import local_proof_bundles as owner

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def environment_case(tmp_path, monkeypatch):
    original_run = subprocess.run
    repo = tmp_path / "repo"
    repo.mkdir()
    original_run(["git", "init", "-q", str(repo)], check=True, capture_output=True)
    (repo / "schemas").mkdir()
    shutil.copy2(ROOT / "schemas/proof-bundle.schema.json", repo / "schemas/proof-bundle.schema.json")
    base = tmp_path / "base-python"
    base.write_bytes(b"same executable bytes")
    selected = tmp_path / "project-venv/bin/python"
    selected.parent.mkdir(parents=True)
    selected.symlink_to(base)
    state = {"version": "1.0", "prefix": str(selected.parent.parent), "failure": None}
    calls = []

    def run(command, **kwargs):
        if str(command[0]) == "git":
            return original_run(command, **kwargs)
        calls.append((list(command), kwargs))
        if list(command)[1:] == ["--version"]:
            return subprocess.CompletedProcess(command, 0, "Python 3.12.14\n", "")
        failure = state["failure"]
        if failure == "timeout":
            raise subprocess.TimeoutExpired(command, kwargs.get("timeout", 30))
        if failure == "exit":
            return subprocess.CompletedProcess(command, 1, "", "unavailable")
        component = {"type": "library", "name": "example", "version": state["version"],
                     "bom-ref": f"pkg:pypi/example@{state['version']}"}
        payload = {"roots": ["example"], "components": [component],
                   "dependencies": [{"ref": component["bom-ref"], "dependsOn": []}]}
        digest = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        response = {"schema_version": "1.0", "prefix": state["prefix"],
                    "inventory": payload, "inventory_sha256": digest}
        if failure == "malformed":
            response["unexpected_authority"] = True
        return subprocess.CompletedProcess(command, 0, json.dumps(response), "")

    monkeypatch.setattr(owner.subprocess, "run", run)

    def identity():
        return owner.proof_identity(
            repository="owner/repo", base_commit="1" * 40, base_tree="2" * 40,
            candidate_commit="3" * 40, candidate_tree="4" * 40,
            evaluation_mode="pr", evaluation_target=None, verification_plan={"same": True},
            controller={"state": "current"}, policy={"same": True},
            toolchain={"admitted_dependency_plan": {"requirements": ["example>=1,<3"],
                       "requires_python": ">=3.11", "source_kind": "governed_requirements_source",
                       "source_sha256": "a" * 64}}, python_executable=selected)

    source = tmp_path / "proof"
    source.mkdir()
    (source / "receipt.json").write_text('{"result":"passed"}\n')
    return repo, selected, state, calls, identity, source


def test_changed_still_admissible_distribution_cannot_restore_same_candidate(environment_case, tmp_path):
    repo, _, state, _, identity, source = environment_case
    first = identity()
    owner.store_proof_bundle(repo, identity=first, source=source)
    state["version"] = "2.0"  # Both versions satisfy exactly the same admitted plan.
    second = identity()
    restored = owner.restore_proof_bundle(repo, identity=second, destination=tmp_path / "restored")
    assert restored is None, "changed installed closure reused the old exact-candidate proof"
    assert owner.identity_digest(first) != owner.identity_digest(second)


def test_unchanged_snapshot_reuses_exact_bundle(environment_case, tmp_path):
    repo, _, _, _, identity, source = environment_case
    first = identity()
    created = owner.store_proof_bundle(repo, identity=first, source=source)
    assert owner.restore_proof_bundle(repo, identity=identity(), destination=tmp_path / "restored") == created


def test_probe_preserves_selected_venv_path_and_uses_closed_isolated_worker(environment_case):
    _, selected, _, calls, identity, _ = environment_case
    identity()
    probes = [(argv, options) for argv, options in calls if argv[1:] != ["--version"]]
    assert probes, "proof admission did not measure the selected installed closure"
    argv, options = probes[0]
    assert argv[0] == str(selected)
    assert "-I" in argv and "-c" in argv
    assert 0 < options["timeout"] <= 30


@pytest.mark.parametrize("failure", ["malformed", "exit", "timeout"])
def test_unknown_snapshot_refuses_reuse_admission(environment_case, failure):
    _, _, state, _, identity, _ = environment_case
    state["failure"] = failure
    with pytest.raises(owner.LocalProofBundleError):
        identity()


def test_wrong_selected_prefix_refuses_reuse_admission(environment_case):
    _, _, state, _, identity, _ = environment_case
    state["prefix"] = "/unrelated/controller-prefix"
    with pytest.raises(owner.LocalProofBundleError):
        identity()


def test_snapshot_movement_refuses_fresh_bundle_storage(environment_case):
    repo, _, state, _, identity, source = environment_case
    admitted = identity()
    state["version"] = "2.0"
    with pytest.raises(owner.LocalProofBundleError):
        owner.store_proof_bundle(repo, identity=admitted, source=source)


def test_legacy_key_cannot_match_measured_route(environment_case, tmp_path):
    repo, _, _, _, identity, source = environment_case
    measured = identity()
    legacy = json.loads(json.dumps(measured))
    legacy["toolchain"] = {key: value for key, value in legacy["toolchain"].items()
                           if key in {"admission", "implementation", "executable_sha256"}}
    # Old schema-compatible historical bytes stay historical, never upgraded by copying.
    if legacy == measured:
        pytest.fail("measured route has no distinct installed-environment binding")
    assert owner.identity_digest(legacy) != owner.identity_digest(measured)


@pytest.mark.parametrize("reverse", [False, True])
def test_dependency_edges_use_distribution_name_order(tmp_path, monkeypatch, reverse):
    from bcf_governance.tooling import dependency_assurance as assurance

    selected = tmp_path / "venv/bin/python"
    names = ["example", "pip", "pip-api"]
    refs = [f"pkg:pypi/{name}@1.0" for name in names]
    children = refs[1:][::-1] if reverse else refs[1:]
    inventory = {"roots": ["example"],
        "components": [{"type": "library", "name": name, "version": "1.0", "bom-ref": ref}
                       for name, ref in zip(names, refs, strict=True)],
        "dependencies": [{"ref": ref, "dependsOn": children if index == 0 else []}
                         for index, ref in enumerate(refs)]}
    payload = {"schema_version": "1.0", "prefix": str(selected.parent.parent),
        "inventory": inventory, "inventory_sha256": hashlib.sha256(
            json.dumps(inventory, sort_keys=True, separators=(",", ":")).encode()).hexdigest()}
    monkeypatch.setattr(subprocess, "run", lambda command, **kwargs:
        subprocess.CompletedProcess(command, 0, json.dumps(payload), ""))
    plan = {"requirements": ["example>=1"], "requires_python": ">=3.11",
            "source_kind": "fixture", "source_sha256": "a" * 64}
    if reverse:
        with pytest.raises(assurance.DependencyAssuranceError):
            assurance.selected_dependency_snapshot(selected, plan)
    else:
        assert assurance.selected_dependency_snapshot(selected, plan)["inventory"] == inventory
