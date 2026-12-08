"""Bounded captured-registry admission; baseline exercises existing loading."""
from __future__ import annotations

import copy
import hashlib
from pathlib import Path
import shutil

import pytest
import yaml

from bcf_governance.tooling import semantic_authority_contracts as owner
from bcf_governance.tooling import ci_github_authority as authority
from bcf_governance.tooling.ci_github_identity import GitHubControllerError


ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def registry_case(tmp_path, monkeypatch):
    candidate, consumer = tmp_path / "candidate", tmp_path / "consumer"
    for root in (candidate, consumer):
        (root / "schemas").mkdir(parents=True)
        shutil.copy2(ROOT / "schemas/application-operations.schema.json", root / "schemas/application-operations.schema.json")
    (candidate / "governance").mkdir()
    payload = {"schema_version": "1.0", "document": {"kind": "application_operation_registry",
        "id": "example-operations", "version": "1.0.0", "status": "active",
        "path": "governance/application-operations.yml"},
        "populations": [{"id": "cli", "adapter": "python_mapping", "source": "subject.py",
                         "symbol": "COMMANDS", "public_only": True}],
        "operations": [{"id": "example.work.v1", "population": "cli", "population_key": "work",
            "family": "example", "bounded_context": "example", "entrypoints": ["subject.py::work"],
            "semantic_kind": "query", "authoritative_read": True, "authoritative_mutation": False,
            "authority_conferral": False, "produces_projection": False, "model_callable": False,
            "allowed_mutation_ports": [], "allowed_authority_ports": [], "non_authoritative_output_effects": []}],
        "migrations": []}
    path = candidate / "governance/application-operations.yml"
    raw = yaml.safe_dump(payload, sort_keys=False).encode()
    path.write_bytes(raw)
    monkeypatch.setattr(owner, "packaged_repo_root", lambda: consumer, raising=False)
    return candidate, consumer, path, payload, raw


def captured(root, raw, digest=None):
    return owner.load_application_operations(root, expected_sha256=digest,
                                             source_bytes=raw)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


@pytest.mark.parametrize("change", ["changed", "missing"])
def test_captured_registry_decodes_same_bound_bytes_despite_working_drift(registry_case, change):
    root, _, path, payload, raw = registry_case
    if change == "missing":
        path.unlink()
    else:
        changed = copy.deepcopy(payload)
        changed["document"]["id"] = "dirty-policy"
        path.write_text(yaml.safe_dump(changed))
    assert captured(root, raw, digest(raw)).raw == payload


@pytest.mark.parametrize("bad", [None, "", True, "A" * 64, "a" * 63, "f" * 64])
def test_bad_capture_digest_is_typed_refusal(registry_case, bad):
    root, _, _, _, raw = registry_case
    with pytest.raises(owner.SemanticAuthorityError):
        captured(root, raw, bad)


@pytest.mark.parametrize("bad", [None, "", "f" * 64])
def test_digest_refusal_precedes_schema_and_structure(registry_case, monkeypatch, bad):
    root, _, _, _, raw = registry_case

    def forbidden(*_a, **_k):
        pytest.fail("schema or structure admission preceded independent digest refusal")

    with monkeypatch.context() as patch:
        patch.setattr(owner, "_schema", forbidden)
        patch.setattr(owner, "_validate_operation_structure", forbidden)
        with pytest.raises(owner.SemanticAuthorityError):
            captured(root, raw, bad)


@pytest.mark.parametrize("kind", ["nonbytes", "duplicate", "unicode"])
def test_capture_requires_unambiguous_exact_bytes(registry_case, kind):
    root, _, _, _, raw = registry_case
    changed = raw.decode() if kind == "nonbytes" else raw + b"schema_version: '1.0'\n" if kind == "duplicate" else b"\xff"
    expected = digest(raw if isinstance(changed, str) else changed)
    with pytest.raises(owner.SemanticAuthorityError):
        captured(root, changed, expected)


def test_permissive_candidate_schema_cannot_accept_invalid_capture(registry_case):
    root, _, path, payload, _ = registry_case
    (root / "schemas/application-operations.schema.json").write_text("{}")
    del payload["document"]["id"]
    raw = yaml.safe_dump(payload).encode()
    path.write_bytes(raw)
    with pytest.raises(owner.SemanticAuthorityError):
        captured(root, raw, digest(raw))


@pytest.mark.parametrize("schema", [None, "false", "{malformed"])
def test_candidate_schema_cannot_reject_valid_capture(registry_case, schema):
    root, _, _, payload, raw = registry_case
    path = root / "schemas/application-operations.schema.json"
    path.unlink() if schema is None else path.write_text(schema)
    assert captured(root, raw, digest(raw)).raw == payload


@pytest.mark.parametrize("defect", ["missing", "malformed", "pack_missing"])
def test_fixed_consumer_schema_failure_never_falls_back(registry_case, monkeypatch, defect):
    root, consumer, _, _, raw = registry_case
    path = consumer / "schemas/application-operations.schema.json"
    if defect == "missing":
        path.unlink()
    elif defect == "malformed":
        path.write_text("{malformed")
    else:
        def unavailable():
            raise GitHubControllerError("executing pack is unavailable")
        monkeypatch.setattr(owner, "packaged_repo_root", unavailable, raising=False)
    with pytest.raises(owner.SemanticAuthorityError):
        captured(root, raw, digest(raw))


def test_default_loader_keeps_authored_candidate_schema(registry_case):
    root, _, path, payload, _ = registry_case
    (root / "schemas/application-operations.schema.json").write_text("{}")
    del payload["document"]["id"]
    path.write_text(yaml.safe_dump(payload))
    assert owner.load_application_operations(root).raw == payload


@pytest.mark.parametrize("package", ["_bcf_runtime", "bcf_governance.tooling"])
def test_fixed_schema_resolver_uses_executing_layout(registry_case, monkeypatch, tmp_path, package):
    root, _, _, payload, raw = registry_case
    if package == "_bcf_runtime":
        module = tmp_path / "portable/_bcf_runtime/ci_github_authority.py"
        resources = module.parent / "resources"
    else:
        module = tmp_path / "installed/bcf_governance/tooling/ci_github_authority.py"
        resources = module.parents[1] / "pack/template-repo"
    module.parent.mkdir(parents=True)
    module.write_text("# Scoped resolver fixture; not an imported runtime.\n")
    (resources / "schemas").mkdir(parents=True)
    for name in ("ci-authority.schema.json", "application-operations.schema.json"):
        shutil.copy2(ROOT / "schemas" / name, resources / "schemas" / name)
    (root / "schemas/application-operations.schema.json").write_text("false")
    with monkeypatch.context() as patch:
        patch.setattr(authority, "__file__", str(module))
        patch.setattr(authority, "__package__", package)
        patch.setattr(owner, "packaged_repo_root", authority.packaged_repo_root, raising=False)
        assert authority.packaged_repo_root() == resources
        assert captured(root, raw, digest(raw)).raw == payload


def test_portable_resolver_requires_authority_schema_marker(registry_case, monkeypatch, tmp_path):
    root, _, _, _, raw = registry_case
    module = tmp_path / "portable/_bcf_runtime/ci_github_authority.py"
    (module.parent / "resources/schemas").mkdir(parents=True)
    module.write_text("# Scoped resolver fixture only.\n")
    shutil.copy2(ROOT / "schemas/application-operations.schema.json",
                 module.parent / "resources/schemas/application-operations.schema.json")
    with monkeypatch.context() as patch:
        patch.setattr(authority, "__file__", str(module))
        patch.setattr(authority, "__package__", "_bcf_runtime")
        patch.setattr(owner, "packaged_repo_root", authority.packaged_repo_root, raising=False)
        with pytest.raises(GitHubControllerError):
            authority.packaged_repo_root()
        with pytest.raises(owner.SemanticAuthorityError):
            captured(root, raw, digest(raw))


@pytest.mark.parametrize("schema", ['{"type":"not-a-schema-type"}', 'null', '[]'])
def test_semantically_invalid_consumer_schema_is_typed_refusal(registry_case, schema):
    root, consumer, _, _, raw = registry_case
    (consumer / "schemas/application-operations.schema.json").write_text(schema)
    with pytest.raises(owner.SemanticAuthorityError, match="schemas"):
        captured(root, raw, digest(raw))


def test_digest_subclass_cannot_override_exact_correspondence(registry_case):
    root, _, _, _, raw = registry_case

    class ForgedDigest(str):
        def __eq__(self, other):
            return True

        def __ne__(self, other):
            return False

    wrong = '0' * 64 if digest(raw) != '0' * 64 else '1' * 64
    with pytest.raises(owner.SemanticAuthorityError, match='digest'):
        captured(root, raw, ForgedDigest(wrong))


def test_digest_subclass_refuses_before_object_hooks_or_schema(registry_case, monkeypatch):
    root, _, _, _, raw = registry_case

    class HookDigest(str):
        def __len__(self):
            pytest.fail('digest object hook executed before admission')

        def __iter__(self):
            pytest.fail('digest object hook executed before admission')

        def __eq__(self, other):
            pytest.fail('digest object hook executed before admission')

        def __ne__(self, other):
            pytest.fail('digest object hook executed before admission')

    def forbidden(*args, **kwargs):
        pytest.fail('schema admission preceded native digest refusal')

    monkeypatch.setattr(owner, '_schema', forbidden)
    with pytest.raises(owner.SemanticAuthorityError, match='digest'):
        captured(root, raw, HookDigest(digest(raw)))
