"""Concurrent source ownership at the existing graph-audit command boundary."""
from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

import pytest

from bcf_governance.tooling import ci_graph_commands


def git(root: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()


@pytest.fixture
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    active = tmp_path / "alice"
    active.mkdir()
    git(active, "init", "-b", "alice")
    git(active, "config", "user.name", "Fixture")
    git(active, "config", "user.email", "fixture@example.invalid")
    (active / "bcf_governance").mkdir()
    (active / "bcf_governance/__init__.py").write_text("VALUE = 1\n")
    (active / "docs").mkdir()
    (active / "docs/guide.txt").write_text("guide\n")
    git(active, "add", ".")
    git(active, "commit", "-m", "initial")
    git(active, "remote", "add", "origin", "https://example.invalid/product.git")
    registry = {"version": "1.0", "repository": "https://example.invalid/product.git",
                "discovery_roots": [str(tmp_path)],
                "project_directories": ["bcf_governance"],
                "source_directories": ["bcf_governance", "docs"],
                "copies": [copy(active, "alice")], "refs": []}
    # Preserve the actual CLI consumer and all real source queries, isolating graph compilation.
    monkeypatch.setattr(ci_graph_commands, "audit_ci_graph", lambda _: {"status": "pass"})
    return active, registry


def copy(path: Path, owner: str, state: str = "development") -> dict[str, str]:
    return {"path": str(path), "owner": owner, "purpose": "bounded development",
            "retirement_boundary": "after reviewed integration", "state": state}


def run(active: Path, registry: dict, capsys, *, boundary: str = "checkpoint", owner: str = "alice"):
    path = active.parent / "registry.json"
    path.write_text(json.dumps(registry))
    args = argparse.Namespace(graph_operation="audit", repo_root=active, format="json",
                              source_registry=path, source_boundary=boundary, source_owner=owner)
    code = 0
    try:
        ci_graph_commands.run_graph_command(args)
    except SystemExit as exc:
        code = exc.code
    return code, json.loads(capsys.readouterr().out)["source_continuity"]


def kinds(report: dict) -> set[str]:
    return {x["kind"] for x in report["problems"]}


def test_clean_selected_checkpoint_passes_without_workspace_closure(workspace, capsys):
    active, registry = workspace
    code, report = run(active, registry, capsys)
    assert code == 0 and report["ready"]
    assert report["complete_workspace_reconciliation"] is False
    assert report["deletion_authority"] is False


def test_dirty_unmerged_other_contributor_is_allowed(workspace, capsys):
    active, registry = workspace
    bob = active.parent / "bob"
    git(active, "worktree", "add", "-b", "bob", str(bob))
    (bob / "bcf_governance/__init__.py").write_text("VALUE = 2\n")
    git(bob, "commit", "-am", "bob changes")
    (bob / "docs/guide.txt").write_text("unfinished bob work\n")
    registry["copies"].append(copy(bob, "bob"))
    code, report = run(active, registry, capsys)
    assert code == 0 and report["ready"]
    assert next(x for x in report["copies"] if x["path"] == str(bob))["dirty"]
    assert git(bob, "rev-parse", "HEAD") != git(active, "rev-parse", "HEAD")


def test_unregistered_linked_copy_blocks_checkpoint(workspace, capsys):
    active, registry = workspace
    git(active, "worktree", "add", "--detach", str(active.parent / "unregistered"))
    code, report = run(active, registry, capsys)
    assert code == 1 and "unregistered_copy" in kinds(report)


def test_independent_clone_is_discovered_without_registration(workspace, capsys):
    active, registry = workspace
    subprocess.run(["git", "clone", str(active), str(active.parent / "independent")],
                   check=True, capture_output=True)
    code, report = run(active, registry, capsys)
    assert code == 1 and "unregistered_copy" in kinds(report)


def test_registered_dirty_independent_peer_is_allowed(workspace, capsys):
    active, registry = workspace
    peer = active.parent / "peer"
    subprocess.run(["git", "clone", str(active), str(peer)], check=True, capture_output=True)
    (peer / "docs/guide.txt").write_text("peer work\n")
    registry["copies"].append(copy(peer, "bob"))
    code, report = run(active, registry, capsys)
    assert code == 0 and report["ready"]


def test_selected_dirty_checkout_blocks_its_checkpoint_only(workspace, capsys):
    active, registry = workspace
    (active / "docs/guide.txt").write_text("alice work\n")
    code, report = run(active, registry, capsys)
    assert code == 1 and "selected_checkout_dirty" in kinds(report)
    code, report = run(active, registry, capsys, boundary="development")
    assert code == 0 and report["ready"]


def test_ignored_non_python_source_is_observed(workspace, capsys):
    active, registry = workspace
    (active / ".gitignore").write_text("docs/hidden.txt\n")
    git(active, "add", ".gitignore")
    git(active, "commit", "-m", "ignore")
    (active / "docs/hidden.txt").write_text("unique ignored source\n")
    code, report = run(active, registry, capsys)
    assert code == 1 and "selected_checkout_dirty" in kinds(report)
    assert "docs/hidden.txt" in report["copies"][0]["changed_paths"]


def test_gitless_source_copy_cannot_disappear(workspace, capsys):
    active, registry = workspace
    root = active.parent / "archive"
    (root / "bcf_governance").mkdir(parents=True)
    (root / "bcf_governance/__init__.py").write_text("VALUE = 3\n")
    code, report = run(active, registry, capsys)
    assert code == 1 and "unregistered_copy" in kinds(report)
    registry["copies"].append(copy(root, "bob", "deferred"))
    code, report = run(active, registry, capsys)
    assert code == 0 and report["ready"]


def test_owned_branch_without_worktree_remains_valid(workspace, capsys):
    active, registry = workspace
    git(active, "branch", "later")
    registry["refs"].append({"common_dir": git(active, "rev-parse", "--path-format=absolute", "--git-common-dir"),
                              "ref": "refs/heads/later", "owner": "bob", "purpose": "next work",
                              "retirement_boundary": "after integration"})
    code, report = run(active, registry, capsys)
    assert code == 0 and report["ready"]
    registry["refs"].clear()
    code, report = run(active, registry, capsys)
    assert code == 1 and "unowned_ref" in kinds(report)


def test_private_preservation_ref_must_be_accounted_for(workspace, capsys):
    active, registry = workspace
    git(active, "update-ref", "refs/bcf/saved", "HEAD")
    code, report = run(active, registry, capsys)
    assert code == 1 and "unowned_ref" in kinds(report)


def test_retirement_cannot_consume_peer_source_or_grant_authority(workspace, capsys):
    active, registry = workspace
    code, report = run(active, registry, capsys, boundary="retirement", owner="bob")
    assert code == 1 and not report["deletion_authority"]
    assert {"selected_owner_mismatch", "retirement_authority_absent"} <= kinds(report)
    assert (active / "bcf_governance/__init__.py").read_text() == "VALUE = 1\n"


def test_duplicate_copy_ownership_is_rejected(workspace, capsys):
    active, registry = workspace
    registry["copies"].append(copy(active, "bob"))
    code, report = run(active, registry, capsys)
    assert code == 1 and "invalid_registry" in kinds(report)


def test_ordinary_audit_keeps_its_existing_contract(workspace, capsys):
    active, _ = workspace
    ci_graph_commands.run_graph_command(argparse.Namespace(
        graph_operation="audit", repo_root=active, format="json"))
    assert json.loads(capsys.readouterr().out) == {"status": "pass"}
