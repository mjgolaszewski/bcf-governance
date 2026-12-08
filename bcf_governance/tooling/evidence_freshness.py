"""Current-policy freshness admission shared by truth, planning and caches.

These queries grant no receipt qualification. Observation-time binding remains
separate from the existing receipt completion timestamp contract.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml


def receipt_freshness_issues(
    receipt: Mapping[str, Any], *, limits: Iterable[object] = (),
) -> list[str]:
    """Apply the strictest declared limit without trusting receipt omission."""
    required = [value for value in (*limits, receipt.get("freshness_limit_seconds"))
                if value is not None]
    if not required:
        return []
    if any(type(value) is not int or value < 1 for value in required):
        return ["freshness_contract_invalid"]
    timestamp = receipt.get("timestamp")
    if not isinstance(timestamp, str):
        return ["freshness_contract_invalid"]
    try:
        captured = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError:
        return ["timestamp_invalid"]
    if captured.tzinfo is None:
        return ["timestamp_timezone_missing"]
    age = (datetime.now(UTC) - captured).total_seconds()
    if age < 0:
        return ["timestamp_in_future"]
    limit = min(value for value in required if isinstance(value, int))
    return ["evidence_freshness_expired"] if age > limit else []


def current_policy_freshness_issues(
    repo_root: Path, receipt: Mapping[str, Any], *,
    claim_ids: Iterable[str] | None = None,
    claim_model: Mapping[str, Any] | None = None,
) -> list[str]:
    """Resolve current gate/claim limits from the existing source policy only.

    Absence of the optional historical policy file preserves receipt-only
    behavior. Present unreadable or malformed declarations cannot waive expiry.
    """
    path = repo_root / "governance/gate-contracts.yml"
    if path.is_symlink():
        return ["freshness_contract_invalid"]
    if not path.exists():
        return receipt_freshness_issues(receipt)
    try:
        payload = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, yaml.YAMLError):
        return ["freshness_contract_invalid"]
    if not isinstance(payload, dict):
        return ["freshness_contract_invalid"]
    gates = payload.get("gates", {})
    model = payload.get("claim_model", {}) if claim_model is None else claim_model
    claims = model.get("claims", {}) if isinstance(model, Mapping) else None
    if not isinstance(gates, dict) or not isinstance(claims, dict):
        return ["freshness_contract_invalid"]
    raw_ids = receipt.get("claims", []) if claim_ids is None else list(claim_ids)
    if not isinstance(raw_ids, list) or any(not isinstance(value, str) for value in raw_ids):
        return ["freshness_contract_invalid"]
    selected = set(raw_ids)
    gate_id = receipt.get("gate_id")
    # Gate-only historical receipts must still inherit current claim policy.
    if claim_ids is None:
        selected.update(identity for identity, claim in claims.items()
                        if isinstance(claim, dict) and claim.get("legacy_gate") == gate_id)
    limits: list[object] = []
    gate_ids = {gate_id} if isinstance(gate_id, str) else set()
    for identity in selected:
        claim = claims.get(identity, {})
        if not isinstance(claim, dict):
            return ["freshness_contract_invalid"]
        limits.append(claim.get("freshness_limit_seconds"))
        legacy = claim.get("legacy_gate")
        if isinstance(legacy, str):
            gate_ids.add(legacy)
    for identity in gate_ids:
        gate = gates.get(identity, {})
        evidence = gate.get("evidence", {}) if isinstance(gate, dict) else None
        if not isinstance(evidence, dict):
            return ["freshness_contract_invalid"]
        limits.append(evidence.get("freshness_limit_seconds"))
    return receipt_freshness_issues(receipt, limits=limits)
