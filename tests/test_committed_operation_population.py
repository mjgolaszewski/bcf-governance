"""Exact committed population bytes, not mutable fact or runtime authority."""
from __future__ import annotations

from pathlib import Path
import shutil
import subprocess

import pytest

from bcf_governance.tooling import semantic_authority_contracts as owner
from bcf_governance.tooling.semantic_ownership_inventory import discover_python_source


ROOT = Path(__file__).resolve().parents[1]


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()


def commit(root):
    git(root, "add", "--all")
    git(root, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
        "commit", "-qm", "bounded source fixture")
    return {"commit_sha": git(root, "rev-parse", "HEAD"), "tree_sha": git(root, "rev-parse", "HEAD^{tree}")}


@pytest.fixture
def population_case(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q")
    (root / "schemas").mkdir()
    shutil.copy2(ROOT / "schemas/application-operations.schema.json", root / "schemas/application-operations.schema.json")
    source = root / "subject.py"
    source.write_text("def work():\n    return 1\nCOMMANDS = {'work': work}\n")
    subject = commit(root)
    population = {"id": "cli", "adapter": "python_mapping", "source": "subject.py",
                  "symbol": "COMMANDS", "public_only": True}
    return root, source, subject, population


def discover(root, population, subject):
    return owner._discover_population(root, population, source_subject=subject)


@pytest.mark.parametrize("adapter", ["python_mapping", "python_decorators", "python_module_exports", "canonical_yaml_catalog"])
@pytest.mark.parametrize("dirty", ["changed", "missing"])
def test_committed_population_ignores_dirty_working_source(population_case, adapter, dirty):
    root, source, _, population = population_case
    population["adapter"] = adapter
    if adapter == "python_decorators":
        source.write_text("def governed(fn):\n    return fn\n@governed\ndef work():\n    return 1\n")
        population["decorators"] = ["governed"]
    elif adapter == "python_module_exports":
        source.write_text("def work():\n    return 1\n__all__ = ['work']\n")
        population["symbol"] = "__all__"
    elif adapter == "canonical_yaml_catalog":
        source = root / "catalog.yml"
        source.write_text("entries:\n  work: subject.py::work\n")
        population.update(source="catalog.yml", catalog_path=["entries"])
    subject = commit(root) if git(root, "status", "--porcelain") else {
        "commit_sha": git(root, "rev-parse", "HEAD"), "tree_sha": git(root, "rev-parse", "HEAD^{tree}")}
    source.unlink() if dirty == "missing" else source.write_text("entries: {}\n" if adapter == "canonical_yaml_catalog" else "COMMANDS = {}\n")
    assert discover(root, population, subject) == {"work": "subject.py::work"}


def test_import_module_membership_comes_from_selected_tree(population_case):
    root, source, _, population = population_case
    (root / "helpers.py").write_text("def run():\n    return 1\n")
    source.write_text("import helpers\nCOMMANDS = {'work': helpers.run}\n")
    subject = commit(root)
    (root / "helpers.py").unlink()
    assert discover(root, population, subject) == {"work": "helpers.py::run"}


@pytest.mark.parametrize("defect", ["wrong_tree", "missing_commit", "nonregular", "untracked_working_substitute"])
def test_subject_or_exact_path_prerequisite_refuses(population_case, defect):
    root, source, subject, population = population_case
    if defect == "wrong_tree":
        source.write_text("COMMANDS = {}\n")
        later = commit(root)
        subject = {"commit_sha": subject["commit_sha"], "tree_sha": later["tree_sha"]}
    elif defect == "missing_commit":
        subject = {**subject, "commit_sha": "f" * 40}
    elif defect == "nonregular":
        alias = root / "alias.py"
        alias.symlink_to("subject.py")
        subject = commit(root)
        population["source"] = "alias.py"
    else:
        (root / "untracked.py").write_bytes(source.read_bytes())
        population["source"] = "untracked.py"
    with pytest.raises(owner.SemanticAuthorityError):
        discover(root, population, subject)


@pytest.mark.parametrize("adapter", ["python_typed_registrations", "typescript_exports"])
def test_unsupported_committed_adapter_refuses_before_specialized_discovery(population_case, monkeypatch, adapter):
    root, _, subject, population = population_case
    population["adapter"] = adapter

    def forbidden(*_a, **_k):
        pytest.fail("unsupported committed adapter reached specialized discovery")

    monkeypatch.setattr(owner, "_typescript_population", forbidden)
    monkeypatch.setattr(owner, "discover_typed_registrations", forbidden)
    with pytest.raises(owner.SemanticAuthorityError, match="committed|prerequisite|unsupported"):
        discover(root, population, subject)


def test_default_population_keeps_working_tree_behavior(population_case):
    root, source, _, population = population_case
    source.write_text("COMMANDS = {'renamed': work}\n")
    assert owner._discover_population(root, population) == {"renamed": "subject.py::work"}


def test_committed_consumer_forwards_subject_but_grants_no_runtime_credit(population_case):
    root, source, subject, population = population_case
    inventory = discover_python_source(root, source_subject=subject)
    payload = {"schema_version": "1.0", "document": {"kind": "application_operation_registry",
        "id": "example-operations", "version": "1.0.0", "status": "active",
        "path": "governance/application-operations.yml"}, "populations": [population],
        "operations": [{"id": "example.work.v1", "population": "cli", "population_key": "work",
            "family": "example", "bounded_context": "example", "entrypoints": ["subject.py::work"],
            "semantic_kind": "query", "authoritative_read": True, "authoritative_mutation": False,
            "authority_conferral": False, "produces_projection": False, "model_callable": False,
            "allowed_mutation_ports": [], "allowed_authority_ports": [], "non_authoritative_output_effects": []}],
        "migrations": []}
    source.write_text("COMMANDS = {}\n")
    observations = owner._validate_operations(root, payload, inventory)
    assert observations[0]["entrypoint"] == "subject.py::work"
    assert observations[0]["execution_qualified"] is False
    assert observations[0]["effect_contract"] == "published-explicit-effects-v1"


def test_reverse_coverage_cannot_disappear_with_dirty_mapping(population_case):
    root, source, _, population = population_case
    source.write_text("def work():\n    return 1\nCOMMANDS = {'work': work, 'unclassified': work}\n")
    subject = commit(root)
    source.write_text("COMMANDS = {'work': work}\n")
    assert set(discover(root, population, subject)) == {"work", "unclassified"}
