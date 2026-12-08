"""Maintained public-operation validation; no new authority semantics."""
from __future__ import annotations

from pathlib import Path
from typing import Any


def _validate_operations(
    repo_root: Path, payload: dict[str, Any], inventory: dict[str, Any],
    *, unresolved_dynamic_policy: str = "fail_closed",
) -> list[dict[str, Any]]:
    from . import semantic_authority_contracts as contracts
    from .semantic_operation_python import _inventory_source_subject
    try:
        source_subject = _inventory_source_subject(inventory)
    except (TypeError, ValueError) as exc:
        raise contracts.SemanticAuthorityError("operation source population subject is invalid") from exc
    if source_subject is None:
        contracts._schema(repo_root, "application-operations.schema.json", payload)
    else:
        contracts._schema(repo_root, "application-operations.schema.json", payload, consumer_owned=True)
    populations = payload["populations"]
    contracts._validate_operation_structure(payload)
    # Specialize actual lexical handlers only for the explicit closed adapter.
    # Copy the inventory: the caller never receives a fabricated cached graph.
    inventory = {**inventory, "functions": list(inventory.get("functions", []))}
    discovered = {}
    typed_bindings = {}
    for row in populations:
        if source_subject is not None and row["adapter"] in {"python_typed_registrations", "typescript_exports"}:
            raise contracts.SemanticAuthorityError("committed adapter prerequisite is unsupported")
        if row["adapter"] == "python_typed_registrations":
            try:
                entries, bound = contracts.discover_typed_registrations(repo_root, row, inventory)
            except contracts.TypedRegistrationError as exc:
                raise contracts.SemanticAuthorityError(str(exc)) from exc
            discovered[str(row["id"])] = entries
            inventory["functions"].extend(bound)
            typed_bindings.update({item["symbol"]: item["registration_binding"] for item in bound})
        else:
            discovered[str(row["id"])] = contracts._discover_population(repo_root, row, source_subject=source_subject) if source_subject is not None else (
                contracts._discover_population(repo_root, row, inventory)
                if row["adapter"] == "typescript_exports"
                else contracts._discover_population(repo_root, row)
            )
    origin_cache: dict[tuple[int, str, tuple[tuple[str, str], ...]], dict[str, Any]] = {}
    classified: dict[tuple[str, str], str] = {}
    functions = {str(row["symbol"]): row for row in inventory.get("functions", [])}
    observations: list[dict[str, Any]] = []
    operation_failures: list[str] = []
    observation_keys: dict[str, set[str]] = {}
    for operation in payload["operations"]:
        population_id = str(operation["population"])
        key = str(operation["population_key"])
        slot = (population_id, key)
        if slot in classified:
            raise contracts.SemanticAuthorityError(
                f"public operation {population_id}:{key} is multiply classified by {classified[slot]} and {operation['id']}"
            )
        classified[slot] = str(operation["id"])
        actual_symbol = discovered[population_id].get(key)
        if actual_symbol is None:
            raise contracts.SemanticAuthorityError(f"operation {operation['id']} is stale; {population_id}:{key} is not discovered")
        if operation["entrypoints"] != [actual_symbol]:
            raise contracts.SemanticAuthorityError(
                f"operation {operation['id']} entrypoints must exactly match discovered {actual_symbol}"
            )
        kind = str(operation["semantic_kind"])
        binding = typed_bindings.get(actual_symbol)
        if binding is not None:
            query = binding["dispatch"] == "ask"
            if (kind != ("query" if query else "command")
                    or bool(operation["authoritative_read"]) != query
                    or bool(operation["authoritative_mutation"]) == query):
                raise contracts.SemanticAuthorityError(
                    f"operation {operation['id']} classification contradicts actual typed dispatch"
                )
        mutates = bool(operation["authoritative_mutation"])
        confers = bool(operation["authority_conferral"])
        if kind in contracts.READ_ONLY_KINDS and (mutates or confers):
            raise contracts.SemanticAuthorityError(f"{kind} operation {operation['id']} cannot mutate or confer authority")
        if kind == "projection" and not operation["produces_projection"]:
            raise contracts.SemanticAuthorityError(f"projection operation {operation['id']} must construct a read model")
        if kind not in contracts.MUTATING_KINDS and (operation["allowed_mutation_ports"] or operation["allowed_authority_ports"]):
            raise contracts.SemanticAuthorityError(f"non-mutating operation {operation['id']} cannot declare mutation or authority ports")
        if mutates and not operation["allowed_mutation_ports"]:
            raise contracts.SemanticAuthorityError(f"mutating operation {operation['id']} requires a declared mutation port")
        if confers and not operation["allowed_authority_ports"]:
            raise contracts.SemanticAuthorityError(f"authority operation {operation['id']} requires a declared authority port")
        if operation["model_callable"] and confers:
            raise contracts.SemanticAuthorityError(f"model-callable operation {operation['id']} cannot confer authority")
        try:
            function = (contracts._function_for_entrypoint(repo_root, actual_symbol, functions) if source_subject is None else
                        contracts._function_for_entrypoint(repo_root, actual_symbol, functions, source_subject=source_subject))
        except (OSError, UnicodeError, SyntaxError, ValueError, TypeError) as exc:
            raise contracts.SemanticAuthorityError("committed operation entrypoint prerequisite is invalid") from exc
        if function is None:
            raise contracts.SemanticAuthorityError(
                f"operation {operation['id']} entrypoint is absent from the shared source inventory"
            )
        try:
            write_count, authority_count = contracts.validate_operation_effects(
                operation, str(function["symbol"]), inventory,
                unresolved_dynamic_policy=unresolved_dynamic_policy, _origin_cache=origin_cache, experimental_protocols=False, _observation_keys=observation_keys,
                source_modules=tuple(str(row["source"]) for row in populations if row["id"] == population_id),
            )
        except contracts.SemanticOperationEffectError as exc:
            operation_failures.append(str(exc))
            continue
        observations.append({
            "operation": operation["id"], "kind": kind, "entrypoint": actual_symbol,
            "write_effect_count": write_count, "authority_effect_count": authority_count,
            "execution_qualified": False, "effect_contract": "published-explicit-effects-v1",
        })
    missing = sorted(
        f"{population_id}:{key}"
        for population_id, entries in discovered.items()
        for key in entries
        if (population_id, key) not in classified
    )
    if missing:
        raise contracts.SemanticAuthorityError("unclassified public application operations: " + ", ".join(missing))
    if operation_failures:
        omitted = max(0, len(operation_failures) - 32)
        suffix = f"; {omitted} additional failing operations omitted" if omitted else ""
        error = contracts.SemanticAuthorityError("; ".join(operation_failures[:32]) + suffix)
        error.operation_failures = tuple(operation_failures)
        raise error
    return observations
