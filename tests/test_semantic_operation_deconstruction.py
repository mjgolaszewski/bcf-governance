"""Characterize the maintained operation owner before responsibility extraction."""
from __future__ import annotations

import copy
import inspect

import pytest

from bcf_governance.tooling import semantic_authority_contracts as contracts


@pytest.fixture
def operation_case(monkeypatch, tmp_path):
    calls = []
    symbols = {"key": "subject.py::entry"}
    monkeypatch.setattr(contracts, "_schema", lambda *_a: calls.append("schema"))
    monkeypatch.setattr(contracts, "_validate_operation_structure", lambda *_a: calls.append("structure"))

    def discover(*_a):
        calls.append("discover")
        return dict(symbols)

    monkeypatch.setattr(contracts, "_discover_population", discover)
    monkeypatch.setattr(contracts, "_function_for_entrypoint", lambda _r, symbol, functions: functions.get(symbol))
    monkeypatch.setattr(contracts, "validate_operation_effects", lambda *_a, **_k: (2, 3))
    payload = {"populations": [{"id": "population", "adapter": "python_mapping", "source": "subject.py"}],
               "operations": [{"id": "operation", "population": "population", "population_key": "key",
                               "entrypoints": ["subject.py::entry"], "semantic_kind": "query",
                               "authoritative_read": True, "authoritative_mutation": False,
                               "authority_conferral": False, "produces_projection": False,
                               "allowed_mutation_ports": [], "allowed_authority_ports": [],
                               "model_callable": False}]}
    inventory = {"functions": [{"symbol": "subject.py::entry", "calls": []}]}
    return tmp_path, payload, inventory, symbols, calls


def test_public_signature_and_observations_are_maintained(operation_case):
    root, payload, inventory, _, calls = operation_case
    signature = inspect.signature(contracts._validate_operations)
    assert list(signature.parameters) == ["repo_root", "payload", "inventory", "unresolved_dynamic_policy"]
    assert signature.parameters["unresolved_dynamic_policy"].default == "fail_closed"
    assert signature.parameters["unresolved_dynamic_policy"].kind is inspect.Parameter.KEYWORD_ONLY
    assert contracts._validate_operations(root, payload, inventory) == [{
        "operation": "operation", "kind": "query", "entrypoint": "subject.py::entry",
        "write_effect_count": 2, "authority_effect_count": 3,
        "execution_qualified": False, "effect_contract": "published-explicit-effects-v1"}]
    assert calls == ["schema", "structure", "discover"]


@pytest.mark.parametrize("stage", ["schema", "structure"])
def test_admission_failure_precedes_discovery(operation_case, monkeypatch, stage):
    root, payload, inventory, _, calls = operation_case

    def reject(*_a):
        raise contracts.SemanticAuthorityError(stage)

    monkeypatch.setattr(contracts, "_schema" if stage == "schema" else "_validate_operation_structure", reject)
    with pytest.raises(contracts.SemanticAuthorityError, match=stage):
        contracts._validate_operations(root, payload, inventory)
    assert "discover" not in calls


def test_late_contract_helper_patch_controls_discovery(operation_case, monkeypatch):
    root, payload, inventory, _, _ = operation_case
    monkeypatch.setattr(contracts, "_discover_population", lambda *_a: {})
    with pytest.raises(contracts.SemanticAuthorityError, match="is stale") as caught:
        contracts._validate_operations(root, payload, inventory)
    assert type(caught.value) is contracts.SemanticAuthorityError


def test_typed_specialization_does_not_extend_callers_inventory(operation_case, monkeypatch):
    root, payload, inventory, _, _ = operation_case
    payload["populations"][0]["adapter"] = "python_typed_registrations"
    inventory["functions"] = []
    before = copy.deepcopy(inventory)
    bound = {"symbol": "subject.py::entry", "calls": [], "registration_binding": {"dispatch": "ask"}}
    monkeypatch.setattr(contracts, "discover_typed_registrations", lambda *_a: ({"key": bound["symbol"]}, [bound]))
    assert contracts._validate_operations(root, payload, inventory)[0]["kind"] == "query"
    assert inventory == before


def test_typed_error_keeps_shared_exception_class_and_cause(operation_case, monkeypatch):
    root, payload, inventory, _, _ = operation_case
    payload["populations"][0]["adapter"] = "python_typed_registrations"

    def reject(*_a):
        raise contracts.TypedRegistrationError("typed refusal")

    monkeypatch.setattr(contracts, "discover_typed_registrations", reject)
    with pytest.raises(contracts.SemanticAuthorityError, match="typed refusal") as caught:
        contracts._validate_operations(root, payload, inventory)
    assert type(caught.value) is contracts.SemanticAuthorityError
    assert isinstance(caught.value.__cause__, contracts.TypedRegistrationError)


def test_effect_failure_display_cap_preserves_complete_tuple(operation_case, monkeypatch):
    root, payload, inventory, symbols, _ = operation_case
    original = payload["operations"][0]
    payload["operations"] = []
    for index in range(34):
        key = f"key{index:02}"
        symbols[key] = "subject.py::entry"
        payload["operations"].append({**original, "id": key, "population_key": key})
    del symbols["key"]

    def reject(operation, *_a, **_k):
        raise contracts.SemanticOperationEffectError("effect-" + operation["id"])

    monkeypatch.setattr(contracts, "validate_operation_effects", reject)
    with pytest.raises(contracts.SemanticAuthorityError) as caught:
        contracts._validate_operations(root, payload, inventory)
    expected = tuple(f"effect-key{index:02}" for index in range(34))
    assert caught.value.operation_failures == expected
    assert str(caught.value) == "; ".join(expected[:32]) + "; 2 additional failing operations omitted"


def test_reverse_coverage_is_complete_and_precedes_effect_aggregate(operation_case, monkeypatch):
    root, payload, inventory, symbols, _ = operation_case
    symbols.update({"unclassified-z": "subject.py::other", "unclassified-a": "subject.py::other"})

    def reject(*_a, **_k):
        raise contracts.SemanticOperationEffectError("effect failure")

    monkeypatch.setattr(contracts, "validate_operation_effects", reject)
    with pytest.raises(contracts.SemanticAuthorityError) as caught:
        contracts._validate_operations(root, payload, inventory)
    assert str(caught.value) == "unclassified public application operations: population:unclassified-a, population:unclassified-z"
    assert caught.value.operation_failures == ()


def test_operation_validation_has_one_responsibility_owner():
    import ast
    from pathlib import Path
    from bcf_governance.tooling import semantic_authority_operations as operations
    assert contracts._validate_operations is operations._validate_operations
    facade = ast.parse(Path(contracts.__file__).read_text())
    owner = ast.parse(Path(operations.__file__).read_text())
    assert not any(isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                   and node.name == "_validate_operations" for node in facade.body)
    assert [node.name for node in owner.body if isinstance(node, ast.FunctionDef)] == ["_validate_operations"]
