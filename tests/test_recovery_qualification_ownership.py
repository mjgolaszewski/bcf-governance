from __future__ import annotations

import ast
import importlib
import json
from pathlib import Path

import pytest

from bcf_governance.tooling.local_pr import BOUNDARY_CHAIN
from bcf_governance.tooling.local_pr_context import CandidateIdentity
from bcf_governance.tooling.semantic_ownership_inventory import discover_python_source
from bcf_governance.tooling.semantic_ownership_registry import load_registry
from bcf_governance.tooling.semantic_ownership_scan import evaluate_discovery

ROOT = Path(__file__).resolve().parents[1]
OPERATION = "bcf_governance/tooling/ci_authority_submit.py"
SYMBOL = OPERATION + "::qualify_recovery_candidate"


def findings(root, files):
    inventory = discover_python_source(root, files=[root / name for name in files])
    return [row for row in evaluate_discovery(inventory, load_registry(ROOT))["violations"]
            if row.get("symbol") == SYMBOL and row["kind"] == "downstream_normalization"]


def test_context_consumer_uses_owned_qualification_observation():
    files = [OPERATION]
    owner = ROOT / "bcf_governance/tooling/ci_recovery_qualification.py"
    if owner.exists():
        files.append(owner.relative_to(ROOT).as_posix())
    assert findings(ROOT, files) == []


def test_context_consumer_raw_defaulting_still_fails(tmp_path):
    source = (ROOT / OPERATION).read_text()
    function = next(n for n in ast.parse(source).body if isinstance(n, ast.FunctionDef) and n.name == "qualify_recovery_candidate")
    assignment = next(n for n in function.body if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call)
                      and isinstance(n.value.func, ast.Name) and n.value.func.id == "run_prospective_train")
    lines = source.splitlines(keepends=True)
    lines.insert(assignment.end_lineno, '    proof.get("status")\n')
    target = tmp_path / OPERATION
    target.parent.mkdir(parents=True)
    target.write_text("".join(lines))
    assert findings(tmp_path, [OPERATION])


@pytest.fixture
def observation():
    identity = CandidateIdentity("b" * 40, "d" * 40, "a" * 40)
    report = {"status": "prospectively_admissible_provider_proof_required", "subject": identity.as_dict(),
              "boundaries": [{"id": name, "state": "provider_required" if name in {"certification", "merge"}
                              else "proved_non_authoritative"} for name in BOUNDARY_CHAIN],
              "provider_authority_substituted": False,
              "proof_bundle": {"status": "not_persisted", "authority": "local_non_authoritative"},
              "ephemeral_state": {"scope": "exact_prospective_run", "state": "retired"},
              "extra_observation": {"unknown_measurement": None, "samples": (1, 2)}}
    return identity, report


def test_owned_observation_is_lossless_json_and_detached(observation):
    owner = importlib.import_module("bcf_governance.tooling.ci_recovery_qualification")
    identity, report = observation
    expected = json.loads(json.dumps(report))
    result = owner.compile_train_observation(report, identity=identity)
    assert result.as_dict() == expected
    import hashlib
    assert result.sha256 == hashlib.sha256(json.dumps(expected, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()
    report["boundaries"].clear()
    assert result.as_dict() == expected
    exposed = result.as_dict()
    exposed["subject"].clear()
    assert result.as_dict() == expected


@pytest.mark.parametrize("defect", ["missing", "duplicate", "reordered", "extra", "subject", "authority", "proof", "retirement", "nonfinite", "nonstring_key", "cycle", "unsupported"])
def test_owned_observation_rejects_invalid_report(observation, defect):
    owner = importlib.import_module("bcf_governance.tooling.ci_recovery_qualification")
    identity, report = observation
    if defect == "missing":
        report["boundaries"].pop()
    elif defect == "duplicate":
        report["boundaries"].append(report["boundaries"][0])
    elif defect == "reordered":
        report["boundaries"].reverse()
    elif defect == "extra":
        report["boundaries"].append({"id": "other", "state": "proved"})
    elif defect == "subject":
        report["subject"]["tree_sha"] = "9" * 40
    elif defect == "authority":
        report["provider_authority_substituted"] = True
    elif defect == "proof":
        report["proof_bundle"]["status"] = "created"
    elif defect == "retirement":
        report["ephemeral_state"]["state"] = "active"
    elif defect == "nonfinite":
        report["extra_observation"]["samples"] = [float("inf")]
    elif defect == "nonstring_key":
        report["extra_observation"] = {1: "lost key identity"}
    elif defect == "cycle":
        report["extra_observation"] = report
    else:
        report["extra_observation"] = object()
    with pytest.raises(owner.TrainObservationError):
        owner.compile_train_observation(report, identity=identity)
