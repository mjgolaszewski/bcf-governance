"""Concurrent source ownership at the existing graph-audit command boundary."""
from __future__ import annotations

import argparse
import io
import json
import os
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


def run(active: Path, registry: dict | str, capsys, *, boundary: str = "checkpoint", owner: str = "alice"):
    path = active.parent / "registry.json"
    path.write_text(registry if isinstance(registry, str) else json.dumps(registry))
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


def test_invalid_ownership_refuses_before_graph_work(workspace, capsys, monkeypatch):
    active, registry = workspace
    registry["copies"].append(copy(active, "bob"))
    def forbidden(_root):
        pytest.fail("invalid ownership reached dependent graph work")
    monkeypatch.setattr(ci_graph_commands, "audit_ci_graph", forbidden)
    code, report = run(active, registry, capsys)
    assert code == 1 and "invalid_registry" in kinds(report)


def test_registered_offline_peer_is_protected_without_blocking_alice(workspace, capsys):
    active, registry = workspace
    registry["copies"].append(copy(active.parent / "offline-peer", "bob"))
    code, report = run(active, registry, capsys)
    assert code == 0 and report["ready"]
    assert {x["kind"] for x in report["warnings"]} == {"unavailable_source"}
    assert report["copies"][1]["protected"]


def test_ambient_git_context_cannot_substitute_another_repository(workspace, capsys, monkeypatch):
    active, registry = workspace
    other = active.parent / "other"
    other.mkdir()
    git(other, "init", "-b", "other")
    monkeypatch.setenv("GIT_DIR", str(other / ".git"))
    monkeypatch.setenv("GIT_WORK_TREE", str(other))
    code, report = run(active, registry, capsys)
    assert code == 0 and report["ready"]
    assert report["copies"][0]["head"]


def test_requested_source_owner_without_registry_is_not_silently_ignored(workspace, monkeypatch):
    active, _ = workspace
    def forbidden(_root):
        pytest.fail("incomplete source-control request reached graph work")
    monkeypatch.setattr(ci_graph_commands, "audit_ci_graph", forbidden)
    from bcf_governance.tooling.ci_graph_contracts import CIGraphError
    with pytest.raises(CIGraphError, match="source registry"):
        ci_graph_commands.run_graph_command(argparse.Namespace(
            graph_operation="audit", repo_root=active, format="json",
            source_owner="alice", source_registry=None, source_boundary="checkpoint"))


def test_registered_peer_git_failure_does_not_block_alices_checkpoint(workspace, capsys):
    active, registry = workspace
    peer = active.parent / "private-peer"
    (peer / "bcf_governance").mkdir(parents=True)
    (peer / ".git").write_text("gitdir: unavailable-private-metadata\\n")
    registry["copies"].append(copy(peer, "bob"))
    code, report = run(active, registry, capsys)
    assert code == 0 and report["ready"]
    assert not report["complete_workspace_reconciliation"]
    assert any(x["kind"] == "unavailable_source" for x in report["warnings"])


def test_branch_owner_cannot_conflict_with_registered_peer(workspace, capsys):
    active, registry = workspace
    peer = active.parent / "bob"
    git(active, "worktree", "add", "-b", "bob", str(peer))
    registry["copies"].append(copy(peer, "bob"))
    registry["refs"].append({"common_dir": git(active, "rev-parse", "--path-format=absolute", "--git-common-dir"),
                              "ref": "refs/heads/bob", "owner": "alice", "purpose": "incorrect ownership",
                              "retirement_boundary": "after review"})
    code, report = run(active, registry, capsys)
    assert code == 1 and "ref_owner_collision" in kinds(report)


def attempt(active: Path, identifier: str, ref: str, *, owner="alice", state="active",
            relation="initial", predecessors=None, dispositions=None):
    return {"id": identifier, "owner": owner,
            "common_dir": git(active, "rev-parse", "--path-format=absolute", "--git-common-dir"),
            "ref": ref, "state": state, "relation": relation,
            "predecessors": predecessors or [], "reason": "explicit bounded work decision",
            "dispositions": dispositions or []}


def lineage(registry: dict, attempts: list[dict]) -> None:
    registry["version"] = "1.1"
    registry["workstreams"] = [{"id": "work-1", "contract": "contracts/change.yml",
                                "requirements": ["REQ-1"], "scope": ["operation.example"],
                                "attempts": attempts}]
    for item in attempts:
        registry["refs"].append({key: item[key] for key in ("common_dir", "ref", "owner")}
                                | {"purpose": "bounded work", "retirement_boundary": "after review"})


def test_lineage_allows_one_initial_attempt(workspace, capsys):
    active, registry = workspace
    lineage(registry, [attempt(active, "first", "refs/heads/alice")])
    code, report = run(active, registry, capsys)
    assert code == 0 and report["work_lineage_available"]
    assert report["source_conservation_verified"] is False


def test_silent_same_work_restart_is_rejected(workspace, capsys):
    active, registry = workspace
    git(active, "branch", "abandoned")
    lineage(registry, [attempt(active, "old", "refs/heads/abandoned", state="abandoned"),
                       attempt(active, "new", "refs/heads/alice")])
    code, report = run(active, registry, capsys)
    assert code == 1 and "silent_work_restart" in kinds(report)


def test_other_contributor_can_collaborate_on_same_work(workspace, capsys):
    active, registry = workspace
    peer = active.parent / "bob"
    git(active, "worktree", "add", "-b", "bob", str(peer))
    (peer / "docs/guide.txt").write_text("unfinished collaboration\\n")
    registry["copies"].append(copy(peer, "bob"))
    lineage(registry, [attempt(active, "first", "refs/heads/alice"),
                       attempt(active, "peer", "refs/heads/bob", owner="bob",
                               relation="collaboration", predecessors=["first"])])
    code, report = run(active, registry, capsys)
    assert code == 0 and report["ready"]


def test_explicit_replacement_keeps_exact_predecessor_ref(workspace, capsys):
    active, registry = workspace
    git(active, "branch", "old")
    disposition = {"predecessor": "old", "kind": "retained", "ref": "refs/heads/old",
                   "commit": git(active, "rev-parse", "refs/heads/old")}
    lineage(registry, [attempt(active, "old", "refs/heads/old", state="abandoned"),
                       attempt(active, "new", "refs/heads/alice", relation="replacement",
                               predecessors=["old"], dispositions=[disposition])])
    code, report = run(active, registry, capsys)
    assert code == 0 and report["ready"]
    registry["workstreams"][0]["attempts"][1]["dispositions"][0]["commit"] = "0" * 40
    code, report = run(active, registry, capsys)
    assert code == 1 and "predecessor_retention_mismatch" in kinds(report)


def test_replacement_cannot_use_git_ref_to_cover_dirty_predecessor(workspace, capsys):
    active, registry = workspace
    old = active.parent / "old"
    git(active, "worktree", "add", "-b", "old", str(old))
    (old / "docs/guide.txt").write_text("unique unfinished work\\n")
    registry["copies"].append(copy(old, "alice", "deferred"))
    disposition = {"predecessor": "old", "kind": "retained", "ref": "refs/heads/old",
                   "commit": git(active, "rev-parse", "refs/heads/old")}
    lineage(registry, [attempt(active, "old", "refs/heads/old", state="abandoned"),
                       attempt(active, "new", "refs/heads/alice", relation="replacement",
                               predecessors=["old"], dispositions=[disposition])])
    code, report = run(active, registry, capsys)
    assert code == 1 and "predecessor_dirty_source_unpreserved" in kinds(report)


def test_different_work_id_cannot_hide_same_declared_scope(workspace, capsys):
    active, registry = workspace
    lineage(registry, [attempt(active, "first", "refs/heads/alice")])
    duplicate = dict(registry["workstreams"][0], id="renamed-work")
    registry["workstreams"].append(duplicate)
    code, report = run(active, registry, capsys)
    assert code == 1 and "duplicate_work_identity" in kinds(report)


def test_same_contributor_can_run_explicit_parallel_experiment(workspace, capsys):
    active, registry = workspace
    old = active.parent / "old"
    git(active, "worktree", "add", "-b", "old", str(old))
    (old / "docs/guide.txt").write_text("unfinished original approach\\n")
    registry["copies"].append(copy(old, "alice"))
    lineage(registry, [attempt(active, "old", "refs/heads/old"),
                       attempt(active, "experiment", "refs/heads/alice", relation="experiment",
                               predecessors=["old"])])
    code, report = run(active, registry, capsys)
    assert code == 0 and report["ready"]


def test_distinct_scopes_under_same_requirements_can_progress_independently(workspace, capsys):
    active, registry = workspace
    git(active, "branch", "other-scope")
    lineage(registry, [attempt(active, "first", "refs/heads/alice")])
    second = {"id": "work-2", "contract": "contracts/change.yml", "requirements": ["REQ-1"],
              "scope": ["operation.other"],
              "attempts": [attempt(active, "other", "refs/heads/other-scope", owner="bob")]}
    registry["workstreams"].append(second)
    registry["refs"].append({"common_dir": git(active, "rev-parse", "--path-format=absolute", "--git-common-dir"),
                              "ref": "refs/heads/other-scope", "owner": "bob", "purpose": "other bounded scope",
                              "retirement_boundary": "after integration"})
    code, report = run(active, registry, capsys)
    assert code == 0 and report["ready"]


def test_own_registered_deferred_offline_work_does_not_block_selected_checkpoint(workspace, capsys):
    active, registry = workspace
    registry["copies"].append(copy(active.parent / "offline-own-work", "alice", "deferred"))
    code, report = run(active, registry, capsys)
    assert code == 0 and report["ready"]
    assert not report["complete_workspace_reconciliation"]


def test_registry_cannot_substitute_the_selected_project_identity(workspace, capsys):
    active, registry = workspace
    registry["repository"] = "https://example.invalid/different.git"
    code, report = run(active, registry, capsys)
    assert code == 1 and "repository_identity_mismatch" in kinds(report)


def test_explicit_boundary_without_registry_is_rejected(workspace):
    active, _ = workspace
    from bcf_governance.tooling.ci_graph_contracts import CIGraphError
    with pytest.raises(CIGraphError, match="source registry"):
        ci_graph_commands.run_graph_command(argparse.Namespace(
            graph_operation="audit", repo_root=active, format="json", source_owner=None,
            source_registry=None, source_boundary="retirement"))


def test_retirement_refuses_before_unnecessary_discovery(workspace, capsys, monkeypatch):
    active, registry = workspace
    from bcf_governance.tooling import source_continuity
    def forbidden(*_args):
        pytest.fail("absent retirement authority reached source discovery")
    monkeypatch.setattr(source_continuity, "discover_sources", forbidden)
    code, report = run(active, registry, capsys, boundary="retirement")
    assert code == 1 and "retirement_authority_absent" in kinds(report)


def test_public_cli_refuses_unregistered_source_before_graph_compilation(workspace):
    active, registry = workspace
    root = active.parent / "unregistered-archive"
    (root / "bcf_governance").mkdir(parents=True)
    (root / "bcf_governance/__init__.py").write_text("VALUE = 4\\n")
    registry_path = active.parent / "registry.json"
    registry_path.write_text(json.dumps(registry))
    import sys
    package_parent = Path(ci_graph_commands.__file__).resolve().parents[2]
    program = ("import sys;sys.path.insert(0,sys.argv.pop(1));"
               "from bcf_governance.cli import main;main(sys.argv[1:])")
    result = subprocess.run(
        [sys.executable, "-I", "-c", program, str(package_parent), "ci", "graph", "audit",
         "--repo-root", str(active), "--source-registry", str(registry_path),
         "--source-owner", "alice", "--source-boundary", "checkpoint", "--format", "json"],
        capture_output=True, text=True, timeout=30, check=False,
    )
    assert result.returncode == 1, result.stderr
    report = json.loads(result.stdout)["source_continuity"]
    assert "unregistered_copy" in kinds(report)


def test_selected_clone_origin_with_spaces_keeps_project_identity(workspace, capsys):
    active, registry = workspace
    renamed = active.parent / "alice project"
    active.rename(renamed)
    registry["copies"][0]["path"] = str(renamed)
    peer = renamed.parent / "peer"
    subprocess.run(["git", "clone", str(renamed), str(peer)], check=True, capture_output=True)
    registry["copies"].append(copy(peer, "bob"))
    code, report = run(peer, registry, capsys, owner="bob")
    assert code == 0 and report["ready"]


@pytest.mark.parametrize("version", [[], {}, 1])
def test_non_string_registry_version_has_typed_refusal(workspace, capsys, version):
    active, registry = workspace
    registry["version"] = version
    code, report = run(active, registry, capsys)
    assert code == 1 and "invalid_registry" in kinds(report)


def test_selected_branch_change_during_capture_is_not_a_stable_checkpoint(workspace, capsys, monkeypatch):
    active, registry = workspace
    git(active, "branch", "other")
    registry["refs"].append({"common_dir": git(active, "rev-parse", "--path-format=absolute", "--git-common-dir"),
                              "ref": "refs/heads/other", "owner": "alice", "purpose": "other work",
                              "retirement_boundary": "after review"})
    from bcf_governance.tooling import source_continuity_inventory
    original = source_continuity_inventory._working_blob
    switched = False
    def switch_once(root, path):
        nonlocal switched
        if not switched:
            git(root, "switch", "other")
            switched = True
        return original(root, path)
    monkeypatch.setattr(source_continuity_inventory, "_working_blob", switch_once)
    code, report = run(active, registry, capsys)
    assert switched
    assert code == 1 and "unavailable_source" in kinds(report)


@pytest.mark.parametrize("field", ["version", "repository", "owner", "owner-alias"])
def test_registry_duplicate_json_fields_refuse_before_graph_work(workspace, capsys, monkeypatch, field):
    active, registry = workspace
    raw = json.dumps(registry)
    if field == "version":
        raw = raw.replace('"version": "1.0"', '"version": "1.1", "version": "1.0"')
    elif field == "repository":
        value = json.dumps(registry["repository"])
        raw = raw.replace('"repository": ' + value, '"repository": ' + value + ', "repository": ' + value)
    else:
        key = '"owner"' if field == "owner" else '"\\u006fwner"'
        raw = raw.replace('"owner": "alice"', '"owner": "bob", ' + key + ': "alice"')
    def forbidden(_root):
        pytest.fail("ambiguous registry reached dependent graph work")
    monkeypatch.setattr(ci_graph_commands, "audit_ci_graph", forbidden)
    code, report = run(active, raw, capsys)
    assert code == 1 and "invalid_registry" in kinds(report)


@pytest.mark.parametrize("extra", [0, 1])
def test_registry_byte_limit_preserves_the_exact_valid_boundary(workspace, capsys, extra):
    active, registry = workspace
    raw = json.dumps(registry)
    raw += " " * (8 * 1024**2 + extra - len(raw.encode("utf-8")))
    code, report = run(active, raw, capsys)
    assert code == extra
    assert report["ready"] is (extra == 0)
    if extra:
        assert "invalid_registry" in kinds(report)


def _watch_registry_reads(monkeypatch, path: Path, *, allow_first_unbounded: bool = False):
    """Observe the public I/O port, independently of the registry reader's helper."""
    original = io.open
    reads = []
    class Reader:
        def __init__(self, stream):
            self.stream = stream
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return self.stream.__exit__(*args)
        def __getattr__(self, name):
            return getattr(self.stream, name)
        def read(self, size: int = -1):
            reads.append(size)
            if not (allow_first_unbounded and len(reads) == 1):
                assert 0 <= size <= 8 * 1024**2 + 1, "registry allocated an unbounded payload read"
            return self.stream.read(size)
    def opened(file, mode="r", *args, **kwargs):
        stream = original(file, mode, *args, **kwargs)
        if "r" in mode:
            actual, expected = os.fstat(stream.fileno()), path.stat()
            if (actual.st_dev, actual.st_ino) == (expected.st_dev, expected.st_ino):
                return Reader(stream)
        return stream
    monkeypatch.setattr(io, "open", opened)
    return reads


def test_registry_payload_reads_are_bounded_before_allocation(workspace, capsys, monkeypatch):
    active, registry = workspace
    reads = _watch_registry_reads(monkeypatch, active.parent / "registry.json")
    code, report = run(active, registry, capsys)
    assert code == 0 and report["ready"] and reads


def test_registry_growth_during_capture_has_bounded_typed_refusal(workspace, capsys, monkeypatch):
    active, registry = workspace
    path = active.parent / "registry.json"
    from bcf_governance.tooling import source_continuity
    original = source_continuity.discover_sources
    changed = False
    def grow(*args, **kwargs):
        nonlocal changed
        result = original(*args, **kwargs)
        with path.open("r+b") as stream:
            stream.truncate(8 * 1024**2 + 1)
        changed = True
        return result
    _watch_registry_reads(monkeypatch, path, allow_first_unbounded=True)
    monkeypatch.setattr(source_continuity, "discover_sources", grow)
    code, report = run(active, registry, capsys)
    assert changed and code == 1 and not report["ready"]
    assert kinds(report) & {"registry_changed_during_capture", "registry_unavailable_after_capture"}


def test_registry_identical_bytes_do_not_conceal_file_replacement(workspace, capsys, monkeypatch):
    active, registry = workspace
    path = active.parent / "registry.json"
    from bcf_governance.tooling import source_continuity
    original = source_continuity.discover_sources
    def replace(*args, **kwargs):
        result = original(*args, **kwargs)
        replacement = path.with_suffix(".replacement")
        replacement.write_bytes(path.read_bytes())
        replacement.replace(path)
        return result
    monkeypatch.setattr(source_continuity, "discover_sources", replace)
    code, report = run(active, registry, capsys)
    assert code == 1 and "registry_changed_during_capture" in kinds(report)


def test_registry_symlink_replacement_cannot_be_a_stable_input(workspace, capsys, monkeypatch):
    active, registry = workspace
    path = active.parent / "registry.json"
    target = path.with_suffix(".original")
    target.write_text(json.dumps(registry))
    original = Path.lstat
    changed = False
    def replace(self, *args, **kwargs):
        nonlocal changed
        result = original(self, *args, **kwargs)
        if self == path and not changed:
            path.unlink()
            path.symlink_to(target)
            changed = True
        return result
    monkeypatch.setattr(Path, "lstat", replace)
    code, report = run(active, registry, capsys)
    assert changed and code == 1 and not report["ready"]
    assert kinds(report) & {"invalid_registry", "registry_changed_during_capture", "registry_unavailable_after_capture"}


@pytest.mark.parametrize("malformation", ["deep_json", "cyclic_path"])
def test_malformed_registry_returns_typed_refusal_before_graph(workspace, capsys, monkeypatch, malformation):
    active, registry = workspace
    def forbidden_graph(*args, **kwargs):
        pytest.fail("malformed registry reached graph work")
    monkeypatch.setattr(ci_graph_commands, "audit_ci_graph", forbidden_graph)
    if malformation == "deep_json":
        registry = '{"unexpected":' + '[' * 10000 + '0' + ']' * 10000 + '}'
    else:
        loop = active.parent / "cyclic-source"
        loop.symlink_to(loop.name)
        registry["discovery_roots"].append(str(loop))
    code, report = run(active, registry, capsys)
    assert code == 1 and not report["ready"]
    assert kinds(report) == {"invalid_registry"}
