"""Current policy governs old receipts and acceleration-cache admission."""
from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from bcf_governance.tooling import truth_receipts
from bcf_governance.tooling.local_proof_bundles import (
    identity_digest,
    restore_proof_bundle,
    store_proof_bundle,
)
from tests.test_local_proof_bundles import _identity, _repository

ROOT = Path(__file__).resolve().parents[1]
GATE = "security-dependency-audit"


def _policy(root: Path, *, gate_limit: int | None = None, claim_limit: int | None = None) -> None:
    path = root / "governance/gate-contracts.yml"
    path.parent.mkdir(exist_ok=True)
    shutil.copyfile(ROOT / "governance/gate-contracts.yml", path)
    payload = yaml.safe_load(path.read_text())
    if gate_limit is not None:
        payload["gates"][GATE]["evidence"]["freshness_limit_seconds"] = gate_limit
    if claim_limit is not None:
        payload["claim_model"]["claims"][GATE]["freshness_limit_seconds"] = claim_limit
    path.write_text(yaml.safe_dump(payload), encoding="utf-8")


def _receipt(timestamp: object = "2000-01-01T00:00:00Z", *, limit: int | None = None) -> dict:
    value = {
        "schema_version": "3.0", "kind": "gate", "evidence_id": "audit-old",
        "gate_id": GATE, "claims": [GATE], "producer": {},
        "invocation": {"argv": ["audit"], "cwd": "."}, "subject": {},
        "artifacts": [], "observations": {"exit_code": 0, "execution_tree_clean": True},
        "behavioral_probes": [], "result": "passed", "timestamp": timestamp,
    }
    if limit is not None:
        value["freshness_limit_seconds"] = limit
    return value


def _truth(root: Path, receipt: dict, monkeypatch: pytest.MonkeyPatch) -> dict:
    # Isolate freshness from independent schema/source/artifact qualification.
    # The production receipt consumer, current policy read, and clock stay real.
    for name in ("artifact_issues", "_probe_issues", "_test_issues", "_multi_claim_test_issues",
                 "_qualification_issues", "_environment_issues", "_output_requirement_issues"):
        monkeypatch.setattr(truth_receipts, name, lambda *_args, **_kwargs: [])
    monkeypatch.setattr(truth_receipts, "_subject_issues", lambda *_args: ([], {}))
    path = root / "receipt.json"
    path.write_text(json.dumps(receipt), encoding="utf-8")
    return truth_receipts._receipt_result(
        root, path, receipt, {}, require_negative_control=False,
        tree_independent_allowlist=set(), receipt_schema={}, expected_kinds={GATE: "gate"},
        invocations={GATE: {"argv": ["audit"], "cwd": "."}},
    )


@pytest.mark.parametrize("policy", [{"gate_limit": 60}, {"claim_limit": 60}])
def test_current_policy_refuses_old_receipt_that_omits_limit(tmp_path, monkeypatch, policy):
    _policy(tmp_path, **policy)
    result = _truth(tmp_path, _receipt(), monkeypatch)
    assert result["result"] == "invalid"
    assert any("freshness" in issue for issue in result["issues"])


@pytest.mark.parametrize("stamp", [None, "not-a-time", "2000-01-01T00:00:00", "2999-01-01T00:00:00Z"])
def test_current_limit_requires_valid_nonfuture_aware_timestamp(tmp_path, monkeypatch, stamp):
    _policy(tmp_path, gate_limit=60)
    assert _truth(tmp_path, _receipt(stamp), monkeypatch)["result"] == "invalid"


def test_stricter_receipt_limit_remains_effective(tmp_path, monkeypatch):
    _policy(tmp_path, gate_limit=3600, claim_limit=3600)
    stamp = (datetime.now(UTC) - timedelta(minutes=2)).isoformat()
    result = _truth(tmp_path, _receipt(stamp, limit=60), monkeypatch)
    assert result["result"] == "invalid"
    assert "evidence_freshness_expired" in result["issues"]


def test_no_current_or_receipt_limit_preserves_optional_format(tmp_path, monkeypatch):
    _policy(tmp_path)
    assert _truth(tmp_path, _receipt(), monkeypatch)["result"] == "verified"


def _cache(tmp_path: Path, receipt: dict):
    root = _repository(tmp_path)
    _policy(root, gate_limit=60)
    source = tmp_path / "source"
    (source / GATE).mkdir(parents=True)
    (source / "evidence-session.json").write_text("{}\n", encoding="utf-8")
    (source / GATE / f"{GATE}.evidence.json").write_text(json.dumps(receipt), encoding="utf-8")
    identity = _identity()
    store_proof_bundle(root, identity=identity, source=source)
    return root, identity


@pytest.mark.parametrize("receipt", [_receipt(), _receipt("2999-01-01T00:00:00Z")])
def test_inapplicable_byte_valid_cache_is_miss_before_destination_copy(tmp_path, receipt):
    root, identity = _cache(tmp_path, receipt)
    destination = tmp_path / "restored"
    assert restore_proof_bundle(root, identity=identity, destination=destination) is None
    assert not destination.exists()


def test_fresh_old_format_cache_remains_eligible(tmp_path):
    root, identity = _cache(tmp_path, _receipt(datetime.now(UTC).isoformat()))
    destination = tmp_path / "restored"
    assert restore_proof_bundle(root, identity=identity, destination=destination) is not None
    assert (destination / GATE / f"{GATE}.evidence.json").is_file()


def test_restore_does_not_waive_current_policy_recheck_at_use(tmp_path, monkeypatch):
    root, identity = _cache(tmp_path, _receipt((datetime.now(UTC) - timedelta(seconds=30)).isoformat()))
    destination = tmp_path / "restored"
    assert restore_proof_bundle(root, identity=identity, destination=destination) is not None
    _policy(root, gate_limit=10)
    retained = json.loads((destination / GATE / f"{GATE}.evidence.json").read_text())
    result = _truth(root, retained, monkeypatch)
    assert result["result"] == "invalid"
    assert any("freshness" in issue for issue in result["issues"])


def test_expired_cache_miss_does_not_retire_retained_input(tmp_path):
    root, identity = _cache(tmp_path, _receipt())
    cached = root / ".git/bcf/proof-bundles" / identity_digest(identity)
    receipt_path = cached / "evidence" / GATE / f"{GATE}.evidence.json"
    before = receipt_path.read_bytes()

    assert restore_proof_bundle(root, identity=identity, destination=tmp_path / "restored") is None
    assert receipt_path.read_bytes() == before


def test_fresh_execution_does_not_report_existing_expired_bundle(tmp_path):
    root, identity = _cache(tmp_path, _receipt())
    cached = root / ".git/bcf/proof-bundles" / identity_digest(identity)
    before = (cached / "proof-bundle.json").read_bytes()
    fresh = tmp_path / "fresh"
    (fresh / GATE).mkdir(parents=True)
    (fresh / GATE / f"{GATE}.evidence.json").write_text(
        json.dumps(_receipt(datetime.now(UTC).isoformat())), encoding="utf-8",
    )

    assert store_proof_bundle(root, identity=identity, source=fresh) is None
    assert (cached / "proof-bundle.json").read_bytes() == before
