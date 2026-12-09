"""Necessary serial body admission; complete envelopes remain separate."""
from pathlib import Path

import pytest
import yaml

from bcf_governance.tooling.ci_graph_defaults import build_reference_ci_graph
from bcf_governance.tooling.ci_graph_errors import CIGraphError
from bcf_governance.tooling.ci_graph_timeouts import validate_gate_job_timeouts


def _policy(root: Path, default=200, overrides=None):
    path = root / "governance/gate-contracts.yml"
    path.parent.mkdir(parents=True)
    path.write_text(yaml.safe_dump({
        "execution_policy": {"default_timeout_seconds": default},
        "gates": {key: {"invocation": {"timeout_seconds": value}}
                  for key, value in (overrides or {}).items()},
    }))


def _graph(minutes, *, kind="gate_group", gates=("first", "second")):
    return {"policy": {"minimum_gate_timeout_headroom_seconds": 60},
            "workflows": [{"id": "verify", "jobs": [{"id": "evidence",
                "timeout_minutes": minutes,
                "executor": {"kind": kind, "gates": list(gates)}}]}]}


@pytest.mark.parametrize("minutes", [5, 6, 7])
def test_serial_bodies_that_individually_fit_still_require_the_sum(tmp_path, minutes):
    _policy(tmp_path)
    with pytest.raises(CIGraphError, match="cannot contain"):
        validate_gate_job_timeouts(tmp_path, _graph(minutes))


def test_serial_body_sum_accepts_first_representable_minute(tmp_path):
    _policy(tmp_path)
    validate_gate_job_timeouts(tmp_path, _graph(8))


def test_serial_body_sum_includes_each_override(tmp_path):
    _policy(tmp_path, overrides={"second": 400})
    with pytest.raises(CIGraphError, match="cannot contain"):
        validate_gate_job_timeouts(tmp_path, _graph(10))
    validate_gate_job_timeouts(tmp_path, _graph(11))


def test_serial_body_sum_checks_sibling_jobs(tmp_path):
    _policy(tmp_path)
    graph = _graph(8)
    graph["workflows"].append(_graph(7)["workflows"][0])
    with pytest.raises(CIGraphError, match="cannot contain"):
        validate_gate_job_timeouts(tmp_path, graph)


def test_absent_policy_preserves_default_body_budget_per_gate(tmp_path):
    with pytest.raises(CIGraphError, match="cannot contain"):
        validate_gate_job_timeouts(tmp_path, _graph(60))
    validate_gate_job_timeouts(tmp_path, _graph(61))


def test_singleton_and_unassigned_shard_keep_existing_floor(tmp_path):
    _policy(tmp_path, overrides={"second": 400})
    validate_gate_job_timeouts(tmp_path, _graph(5, gates=("first",)))
    with pytest.raises(CIGraphError, match="cannot contain"):
        validate_gate_job_timeouts(tmp_path, _graph(4, gates=("first",)))
    validate_gate_job_timeouts(tmp_path, _graph(8, kind="gate_shard"))
    with pytest.raises(CIGraphError, match="cannot contain"):
        validate_gate_job_timeouts(tmp_path, _graph(7, kind="gate_shard"))


@pytest.mark.parametrize("invalid", [True, 0, -1, "200"])
def test_serial_admission_preserves_invalid_body_refusal(tmp_path, invalid):
    _policy(tmp_path, default=invalid)
    with pytest.raises(CIGraphError, match="invalid"):
        validate_gate_job_timeouts(tmp_path, _graph(8))


@pytest.mark.parametrize("profile", ["lite", "standard"])
@pytest.mark.parametrize("version", ["2.0", "3.0"])
def test_fresh_reference_serial_groups_fit_without_enlarging_outer_budget(tmp_path, profile, version):
    gates = ["governance-validate", "architecture-test", "lint", "test",
             "security-secret-scan", "runtime-smoke"]
    graph = build_reference_ci_graph(
        project_id="serial-body-contract", profile=profile,
        profile_contract_version=version, gates=gates,
        candidate_labels=["ubuntu-24.04"], trusted_labels=["self-hosted"],
        candidate_hosted=True, trusted_hosted=False,
    )
    validate_gate_job_timeouts(tmp_path, graph)
    for workflow in graph["workflows"]:
        groups = [job for job in workflow["jobs"] if job["executor"]["kind"] == "gate_group"]
        for job in groups:
            assert job["timeout_minutes"] == 45
            assert 1800 * len(job["executor"]["gates"]) + 300 <= 45 * 60
        if workflow["role"] == "scheduled":
            observed = [gate for job in groups for gate in job["executor"]["gates"]]
            assert observed == gates
            producers = {job["id"] for job in groups}
            truth = next(job for job in workflow["jobs"] if job["executor"]["kind"] == "truth")
            assert set(truth["needs"]) == producers
            assert set(truth["consumes"]) == {artifact for job in groups for artifact in job["produces"]}


@pytest.mark.parametrize(("bounds", "expected"), [
    ([], []),
    ([("a", 200), ("b", 200)], [["a", "b"]]),
    ([("a", 200), ("b", 400)], [["a"], ["b"]]),
    ([("a", 440)], [["a"]]),
])
def test_ordered_reference_partition_uses_each_declared_body(bounds, expected):
    from bcf_governance.tooling.ci_graph_timeouts import partition_gate_body_bounds
    original = list(bounds)
    assert partition_gate_body_bounds(bounds, available_seconds=500, headroom_seconds=60) == expected
    assert bounds == original


@pytest.mark.parametrize("body", [441, True, 0, -1, "200"])
def test_reference_partition_refuses_unrepresentable_or_invalid_singleton(body):
    from bcf_governance.tooling.ci_graph_timeouts import partition_gate_body_bounds
    with pytest.raises(CIGraphError):
        partition_gate_body_bounds([("a", body)], available_seconds=500, headroom_seconds=60)


@pytest.mark.parametrize(("available", "headroom"), [(True, 60), (500, False), (0, 60)])
def test_reference_partition_preserves_invalid_outer_budget_refusal(available, headroom):
    from bcf_governance.tooling.ci_graph_timeouts import partition_gate_body_bounds
    with pytest.raises(CIGraphError, match="invalid"):
        partition_gate_body_bounds([("a", 200)], available_seconds=available, headroom_seconds=headroom)
