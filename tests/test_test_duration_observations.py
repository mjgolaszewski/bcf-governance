from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

import pytest

from bcf_governance.tooling.test_duration_observations import (
    TestDurationObservationError as DurationObservationError,
)
from bcf_governance.tooling.test_duration_observations import (
    compile_test_duration_observations,
    load_test_duration_observations,
    reconcile_test_duration_observations,
)

NODES = ("tests.test_demo::test_a", "tests.test_demo::test_b")


def _git(root: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()


def _fixture(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / "governance/test-manifests").mkdir(parents=True)
    (root / "governance/test-manifests/test.txt").write_text("\n".join(NODES) + "\n")
    (root / "governance/gate-contracts.yml").write_text("schema_version: '1.0'\n")
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.com"], check=True)
    subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(root), "add", "."], check=True)
    subprocess.run(["git", "-C", str(root), "commit", "-qm", "fixture"], check=True)
    return root


def _bundle(root: Path, *, suffix: str, times: tuple[float, float]) -> None:
    common = Path(_git(root, "rev-parse", "--path-format=absolute", "--git-common-dir"))
    bundle = common / "bcf/proof-bundles" / suffix
    evidence = bundle / "evidence/test"
    evidence.mkdir(parents=True)
    commit = _git(root, "rev-parse", "HEAD")
    tree = _git(root, "rev-parse", "HEAD^{tree}")
    policy = hashlib.sha256((root / "governance/gate-contracts.yml").read_bytes()).hexdigest()
    (bundle / "proof-bundle.json").write_text(json.dumps({"bundle_sha256": suffix}))
    (evidence / "test.partition.json").write_text(
        json.dumps(
            {
                "identity": {
                    "subject_commit": commit,
                    "subject_tree": tree,
                    "producer": "test",
                    "policy_sha256": policy,
                },
                "node_inventory": list(NODES),
            }
        )
    )
    (evidence / "test.evidence.json").write_text(
        json.dumps(
            {
                "observations": {
                    "execution_environment": {
                        "selected_interpreter": {"binary_sha256": "f" * 64}
                    }
                }
            }
        )
    )
    (evidence / "test.junit.xml").write_text(
        "<testsuite>"
        f'<testcase classname="tests.test_demo" name="test_a" time="{times[0]}" />'
        f'<testcase classname="tests.test_demo" name="test_b" time="{times[1]}" />'
        "</testsuite>"
    )


def test_reconcile_projects_compact_median_from_exact_ancestor_proofs(tmp_path: Path) -> None:
    root = _fixture(tmp_path)
    _bundle(root, suffix="a" * 64, times=(0.010, 0.040))
    _bundle(root, suffix="b" * 64, times=(0.030, 0.020))

    compiled = compile_test_duration_observations(root)

    assert compiled["status"] == "observed"
    assert compiled["durations_ms"] == [10, 20]
    reconcile_test_duration_observations(root, apply=True)
    assert load_test_duration_observations(root) == {NODES[0]: 10, NODES[1]: 20}
    reconcile_test_duration_observations(root, apply=False)


def test_missing_history_is_typed_absence_and_uses_lexical_fallback(tmp_path: Path) -> None:
    root = _fixture(tmp_path)
    payload = compile_test_duration_observations(root)
    assert payload["status"] == "absent"
    reconcile_test_duration_observations(root, apply=True)
    assert load_test_duration_observations(root) == {}


def test_exact_ancestor_subset_is_retained_for_unchanged_nodes(tmp_path: Path) -> None:
    root = _fixture(tmp_path)
    _bundle(root, suffix="d" * 64, times=(0.010, 0.020))
    manifest = root / "governance/test-manifests/test.txt"
    manifest.write_text(manifest.read_text() + "tests.test_demo::test_new\n")
    subprocess.run(["git", "-C", str(root), "add", "."], check=True)
    subprocess.run(["git", "-C", str(root), "commit", "-qm", "add node"], check=True)

    compiled = compile_test_duration_observations(root)

    assert compiled["status"] == "observed_partial"
    assert compiled["durations_ms"] == [10, 20, 0]
    reconcile_test_duration_observations(root, apply=True)
    assert load_test_duration_observations(root) == {NODES[0]: 10, NODES[1]: 20}
    reconcile_test_duration_observations(root, apply=False)


def test_duration_observation_tampering_fails_closed(tmp_path: Path) -> None:
    root = _fixture(tmp_path)
    _bundle(root, suffix="c" * 64, times=(0.010, 0.020))
    reconcile_test_duration_observations(root, apply=True)
    path = root / "governance/test-duration-observations.json"
    payload = json.loads(path.read_text())
    payload["durations_ms"][0] += 1
    path.write_text(json.dumps(payload))

    with pytest.raises(DurationObservationError, match="identity is invalid"):
        load_test_duration_observations(root)


@pytest.mark.parametrize("raw_time", ["-0.1", "NaN", "Infinity", "-Infinity", "1e309", "not-a-number"])
def test_junit_duration_rejects_invalid_observations(tmp_path: Path, raw_time: str) -> None:
    from bcf_governance.tooling.test_duration_observations import _junit_durations

    report = tmp_path / "junit.xml"
    report.write_text(
        '<testsuite><testcase classname="tests.test_demo" name="test_a" '
        f'time="{raw_time}" /></testsuite>'
    )

    with pytest.raises(DurationObservationError, match="invalid time"):
        _junit_durations(report)


def _diagnostic_source(root: Path) -> Path:
    report = root / "audits/timing.xml"
    report.parent.mkdir()
    report.write_text('<testsuite tests="1" failures="0" errors="0" skipped="0">'
                      '<testcase classname="tests.test_demo" name="test_a" time="0.025" />'
                      '</testsuite>')
    source = {
        "subject_commit": _git(root, "rev-parse", "HEAD"),
        "subject_tree": _git(root, "rev-parse", "HEAD^{tree}"),
        "runtime_provenance": "unknown",
        "reports": [{"path": "audits/timing.xml", "sha256": hashlib.sha256(report.read_bytes()).hexdigest()}],
    }
    path = root / "governance/test-duration-diagnostic-sources.json"
    path.write_text(json.dumps({"schema_version": "1.0", "authority": False, "sources": [source]}, sort_keys=True, separators=(",", ":")) + "\n")
    _git(root, "add", ".")
    _git(root, "commit", "-qm", "retain diagnostic input")
    return path


def test_diagnostic_timing_is_typed_advisory_partial_input(tmp_path: Path) -> None:
    root = _fixture(tmp_path)
    _diagnostic_source(root)
    compiled = compile_test_duration_observations(root)
    assert compiled["status"] == "observed_partial"
    assert compiled["source"]["kind"] == "diagnostic_junit"
    assert compiled["source"]["runtime_provenance"] == "unknown"
    assert "proof_bundle_sha256" not in compiled["source"]
    assert "interpreter_sha256" not in compiled["source"]
    assert compiled["durations_ms"] == [25, 0]
    reconcile_test_duration_observations(root, apply=True)
    assert load_test_duration_observations(root) == {NODES[0]: 25}
    reconcile_test_duration_observations(root, apply=False)
    from bcf_governance.tooling.evidence_scheduling import (
        compile_test_splinter_plan,
        validate_test_splinter_results,
    )

    plan = compile_test_splinter_plan(
        {node: node for node in NODES}, load_test_duration_observations(root), max_splinters=2,
        identity={"subject_commit": "a" * 40, "subject_tree": "b" * 40,
                  "session": "fixture", "policy_sha256": "c" * 64, "producer": "test"},
    )
    observed = {item["id"]: item["nodes"] for item in plan["splinters"]}
    validate_test_splinter_results(plan, observed)
    assert sorted(node for group in observed.values() for node in group) == list(NODES)


def test_diagnostic_projection_cannot_rewrite_even_advisory_weights(tmp_path: Path) -> None:
    root = _fixture(tmp_path)
    _diagnostic_source(root)
    reconcile_test_duration_observations(root, apply=True)
    path = root / "governance/test-duration-observations.json"
    payload = json.loads(path.read_text())
    payload["durations_ms"][0] += 1
    unsigned = {key: value for key, value in payload.items() if key != "observations_sha256"}
    raw = (json.dumps(unsigned, sort_keys=True, separators=(",", ":")) + "\n").encode()
    payload["observations_sha256"] = hashlib.sha256(raw).hexdigest()
    path.write_text(json.dumps(payload))
    with pytest.raises(DurationObservationError, match="differs from its source"):
        load_test_duration_observations(root)


@pytest.mark.parametrize("mutation", ["digest", "tree", "runtime", "path", "foreign", "nonfinite", "count", "duplicate", "failure_tag", "root_failure", "orphan", "aggregate", "huge"])
def test_diagnostic_timing_refuses_invalid_input(tmp_path: Path, mutation: str) -> None:
    root = _fixture(tmp_path)
    path = _diagnostic_source(root)
    payload = json.loads(path.read_text())
    source = payload["sources"][0]
    if mutation == "digest":
        source["reports"][0]["sha256"] = "0" * 64
    elif mutation == "tree":
        source["subject_tree"] = "0" * 40
    elif mutation == "runtime":
        source["runtime_provenance"] = "qualified"
    elif mutation == "path":
        source["reports"][0]["path"] = "../timing.xml"
    else:
        report = root / "audits/timing.xml"
        text = report.read_text()
        if mutation == "foreign":
            text = text.replace("test_a", "test_foreign")
        elif mutation == "nonfinite":
            text = text.replace('time="0.025"', 'time="Infinity"')
        elif mutation == "count":
            text = text.replace('tests="1"', 'tests="2"')
        elif mutation == "failure_tag":
            text = text.replace(' /></testsuite>', '><failure /></testcase></testsuite>')
        elif mutation == "root_failure":
            text = "<testsuites><failure />" + text + "</testsuites>"
        elif mutation == "orphan":
            text = '<testsuites>' + text + '<testcase classname="tests.test_demo" name="test_b" time="1" /></testsuites>'
        elif mutation == "aggregate":
            text = '<testsuites tests="2">' + text + '</testsuites>'
        elif mutation == "huge":
            text = text.replace('time="0.025"', 'time="1e200"')
        else:
            source["reports"].append(dict(source["reports"][0]))
        report.write_text(text)
        source["reports"][0]["sha256"] = hashlib.sha256(report.read_bytes()).hexdigest()
    path.write_text(json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n")
    _git(root, "add", ".")
    _git(root, "commit", "-qm", "invalid diagnostic input")
    with pytest.raises(DurationObservationError):
        compile_test_duration_observations(root)
