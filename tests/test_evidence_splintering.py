from __future__ import annotations

from pathlib import Path

import pytest

from bcf_governance.tooling.evidence_scheduling import (
    compile_test_splinter_plan,
    validate_test_splinter_plan,
    validate_test_splinter_results,
)
from bcf_governance.tooling.runtime_capacity import (
    EXECUTION_STATE_POLICY,
    allocate_child_execution_state,
    allocate_execution_state,
    retire_execution_state,
)

IDENTITY = {
    "subject_commit": "a" * 40,
    "subject_tree": "b" * 40,
    "session": "session-1",
    "policy_sha256": "c" * 64,
    "producer": "test",
}


def _nodes() -> dict[str, str]:
    return {
        "tests.one::test_a": "tests/one.py::test_a",
        "tests.one::test_b": "tests/one.py::test_b",
        "tests.two::test_c": "tests/two.py::test_c",
        "tests.two::test_d": "tests/two.py::test_d",
    }


def test_splinter_plan_is_stable_exact_and_duration_aware() -> None:
    durations = {
        "tests.one::test_a": 40,
        "tests.one::test_b": 30,
        "tests.two::test_c": 20,
        "tests.two::test_d": 10,
    }
    first = compile_test_splinter_plan(
        _nodes(), durations, max_splinters=2, identity=IDENTITY
    )
    second = compile_test_splinter_plan(
        dict(reversed(list(_nodes().items()))),
        dict(reversed(list(durations.items()))),
        max_splinters=2,
        identity=IDENTITY,
    )
    assert first == second
    assert first["duration_source"] == "exact_observations"
    assert [item["estimated_duration_ms"] for item in first["splinters"]] == [50, 50]
    validate_test_splinter_plan(first)
    validate_test_splinter_results(
        first, {item["id"]: item["nodes"] for item in first["splinters"]}
    )


def test_v2_spreads_unknown_costs_without_changing_legacy_default() -> None:
    nodes = {f"tests.demo::test_{index}": f"tests/demo.py::test_{index}" for index in range(8)}
    durations = {next(iter(nodes)): 40000}
    legacy = compile_test_splinter_plan(nodes, durations, max_splinters=4, identity=IDENTITY)
    explicit = compile_test_splinter_plan(nodes, durations, max_splinters=4, identity=IDENTITY,
                                         algorithm="stable_lpt_v1")
    assert legacy == explicit
    plan = compile_test_splinter_plan(nodes, durations, max_splinters=4, identity=IDENTITY,
                                     algorithm="stable_lpt_v2")
    assert plan["algorithm"] == "stable_lpt_v2"
    assert [group["estimated_duration_ms"] for group in plan["splinters"]] == [80000] * 4
    assert [len(group["nodes"]) for group in plan["splinters"]] == [2] * 4
    validate_test_splinter_plan(plan)
    validate_test_splinter_results(plan, {group["id"]: group["nodes"] for group in plan["splinters"]})
    assert plan == compile_test_splinter_plan(dict(reversed(list(nodes.items()))), durations,
                                            max_splinters=4, identity=IDENTITY, algorithm="stable_lpt_v2")


@pytest.mark.parametrize("weights", [{}, {"tests.one::test_a": 2**53 - 1}, {"foreign": 1}])
def test_v2_arbitrary_metrics_preserve_required_population(weights: dict[str, int]) -> None:
    plan = compile_test_splinter_plan(_nodes(), weights, max_splinters=4, identity=IDENTITY,
                                     algorithm="stable_lpt_v2")
    validate_test_splinter_plan(plan)
    validate_test_splinter_results(plan, {group["id"]: group["nodes"] for group in plan["splinters"]})


def test_unsupported_splinter_algorithm_refuses() -> None:
    with pytest.raises(ValueError, match="algorithm"):
        compile_test_splinter_plan(_nodes(), {}, max_splinters=2, identity=IDENTITY, algorithm="unknown")


def test_bad_metrics_and_incompatible_resources_fall_back_monolithically() -> None:
    partial = compile_test_splinter_plan(
        _nodes(),
        {"tests.one::test_a": 1},
        max_splinters=4,
        identity=IDENTITY,
    )
    assert partial["duration_source"] == "partial_observations"
    assert partial["fallback_reason"] is None
    assert len(partial["splinters"]) == 4
    validate_test_splinter_plan(partial)
    invalid = compile_test_splinter_plan(
        _nodes(),
        {"tests.unknown::test_nope": 1},
        max_splinters=4,
        identity=IDENTITY,
    )
    assert invalid["fallback_reason"] == "duration_observations_invalid"
    assert len(invalid["splinters"]) == 1
    incompatible = compile_test_splinter_plan(
        _nodes(), {}, max_splinters=4, identity=IDENTITY, resources_compatible=False
    )
    assert incompatible["fallback_reason"] == "resources_incompatible"
    assert len(incompatible["splinters"]) == 1


@pytest.mark.parametrize("defect", ["overlap", "missing", "extra", "digest"])
def test_splinter_validation_rejects_incomplete_or_mutated_closure(defect: str) -> None:
    plan = compile_test_splinter_plan(
        _nodes(), {}, max_splinters=2, identity=IDENTITY
    )
    observed = {item["id"]: list(item["nodes"]) for item in plan["splinters"]}
    if defect == "overlap":
        observed["splinter-1"].append(observed["splinter-0"][0])
    elif defect == "missing":
        observed["splinter-0"].pop()
    elif defect == "extra":
        observed["splinter-0"].append("tests.extra::test_nope")
    else:
        plan["partition_sha256"] = "0" * 64
        with pytest.raises(ValueError, match="digest"):
            validate_test_splinter_plan(plan)
        return
    with pytest.raises(ValueError, match="overlap|exact node inventory"):
        validate_test_splinter_results(plan, observed)


def test_splinters_receive_unique_owned_state_and_retire_exactly(tmp_path: Path) -> None:
    contract = {
        "execution_state": EXECUTION_STATE_POLICY,
        "runtime_root": ".artifacts/runtime",
        "database": {"storage": "repository_bind_mount"},
    }
    parent = allocate_execution_state(
        tmp_path,
        contract,
        session_id="session-1",
        workload_id="test",
        execution_id="positive",
        invocation={},
    )
    first = allocate_child_execution_state(
        parent.environment(), execution_id="test:splinter-0"
    )
    second = allocate_child_execution_state(
        parent.environment(), execution_id="test:splinter-1"
    )
    assert first is not None and second is not None
    assert first.namespace != second.namespace != parent.namespace
    assert retire_execution_state(first)["removal_verified"] is True
    assert second.root.is_dir()
    assert retire_execution_state(second)["removal_verified"] is True
    assert retire_execution_state(parent)["removal_verified"] is True


def test_self_test_splinters_use_distinct_worktrees_and_locked_toolchains() -> None:
    source = (
        Path(__file__).resolve().parents[1]
        / ".github/scripts/run_self_governance_gate.py"
    ).read_text(encoding="utf-8")
    assert '"worktree", "add", "--quiet",' in source
    assert 'cwd=worktree,' in source
    assert 'Path(temporary.name) / f"pytest-{splinter_id}"' in source
    assert '".github/scripts/bootstrap_test_toolchain.py"' in source
    assert '"worktree", "remove", "--force",' in source


@pytest.fixture
def selector_launcher(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import importlib.util
    import subprocess
    from types import SimpleNamespace

    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location(
        "selector_gate_fixture", root / ".github/scripts/run_self_governance_gate.py"
    )
    assert spec is not None and spec.loader is not None
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    repo = tmp_path / "source"
    repo.mkdir()
    (repo / "pytest.ini").write_text(
        "[pytest]\ndisable_test_id_escaping_and_forfeit_all_rights_to_community_support = True\n",
        encoding="utf-8",
    )
    (repo / "test_selection.py").write_text(
        "import pytest\n"
        "def test_plain(): pass\n"
        "@pytest.mark.parametrize('value', [1, 2], ids=['with space', 'café'])\n"
        "def test_names(value): assert value in (1, 2)\n"
        "@pytest.mark.parametrize('value', [1], ids=['x' * 262144])\n"
        "def test_long(value): assert value == 1\n",
        encoding="utf-8",
    )
    bootstrap = repo / ".github/scripts/bootstrap_test_toolchain.py"
    bootstrap.parent.mkdir(parents=True)
    bootstrap.write_text("# Isolated launcher fixture; no external toolchain allocation.\n")
    policy = repo / "governance/gate-contracts.yml"
    policy.parent.mkdir()
    policy.write_text("gates: {}\n")
    (repo / ".gitignore").write_text(".artifacts/\n")
    for args in (
        ["init", "--quiet"], ["config", "user.email", "fixture@example.invalid"],
        ["config", "user.name", "Fixture"], ["add", "."],
        ["commit", "--quiet", "-m", "exact selector fixture"],
    ):
        subprocess.run(["git", "-c", "core.hooksPath=/dev/null", *args], cwd=repo, check=True)
    monkeypatch.setattr(gate, "REPO_ROOT", repo)
    monkeypatch.setattr(gate, "GATE_CONTRACTS_PATH", policy)
    monkeypatch.setattr(gate, "load_test_duration_observations", lambda _: {})
    monkeypatch.setattr(gate, "toolchain_sha256", lambda *_: "c" * 64)
    monkeypatch.setattr(gate.os, "cpu_count", lambda: 2)
    monkeypatch.delenv("BCF_PRIOR_SPLINTER_PROOF_ROOT", raising=False)
    for name, value in {
        "GITHUB_REPOSITORY": "fixture/repo", "GITHUB_REPOSITORY_ID": "1",
        "GITHUB_RUN_ID": "1", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_JOB": "fixture",
        "BCF_EVIDENCE_SHARD": "fixture",
    }.items():
        monkeypatch.setenv(name, value)
    parent = allocate_execution_state(
        repo,
        {"execution_state": EXECUTION_STATE_POLICY, "runtime_root": ".artifacts/runtime",
         "database": {"storage": "repository_bind_mount"}},
        session_id="selector-fixture", workload_id="test", execution_id="positive",
        invocation={},
    )
    for name, value in parent.environment().items():
        monkeypatch.setenv(name, value)
    temporary = tmp_path / "owned-temporary"
    temporary.mkdir()
    monkeypatch.setattr(gate.tempfile, "tempdir", str(temporary))
    selectors = [
        "test_selection.py::test_plain",
        "test_selection.py::test_names[with space]",
        "test_selection.py::test_names[café]",
        "test_selection.py::test_long[" + "x" * 262144 + "]",
    ]
    nodes = {value.replace("test_selection.py", "test_selection", 1): value for value in selectors}
    monkeypatch.setattr(
        gate, "collect_selector_map", lambda *_, **__: SimpleNamespace(entries=nodes)
    )
    contract = {"splinter": {"algorithm": "stable_lpt_v1", "max_splinters": 1,
                             "minimum_cpus": 1, "report": ".artifacts/test.partition.json"}}
    try:
        yield gate, repo, contract, nodes, selectors
    finally:
        retire_execution_state(parent)


def test_splinter_launcher_executes_oversized_and_exact_selectors(selector_launcher) -> None:
    gate, repo, contract, nodes, selectors = selector_launcher
    junit = repo / ".artifacts/test.xml"
    assert max(len(value.encode("utf-8")) for value in selectors) > 262144
    assert gate._run_test_splinters("test", contract, junit) == 0
    assert set(gate._junit_nodes(junit)) == set(nodes)
    assert not list((repo.parent / "owned-temporary").iterdir())


def test_splinter_launcher_v2_executes_oversized_and_exact_selectors(selector_launcher) -> None:
    selector_launcher[2]["splinter"]["algorithm"] = "stable_lpt_v2"
    test_splinter_launcher_executes_oversized_and_exact_selectors(selector_launcher)


@pytest.mark.parametrize(
    "bad",
    [
        "", "a\nb", "a\rb", "a\0b", 7,
        "a\vb", "a\fb", "a\x1cb", "a\x1db", "a\x1eb", "a\x85b",
        "a\u2028b", "a\u2029b",
    ],
)
def test_splinter_launcher_rejects_ambiguous_selectors_before_allocation(
    selector_launcher, monkeypatch: pytest.MonkeyPatch, bad: object,
    capsys: pytest.CaptureFixture[str],
) -> None:
    gate, repo, contract, nodes, _selectors = selector_launcher
    nodes.clear()
    nodes["test_selection::test_plain"] = bad

    def refuse(*_args, **_kwargs):
        pytest.fail("malformed selector reached allocation or toolchain work")

    monkeypatch.setattr(gate, "toolchain_sha256", refuse)
    monkeypatch.setattr(gate.tempfile, "TemporaryDirectory", refuse)
    monkeypatch.setattr(gate, "allocate_child_execution_state", refuse)
    with pytest.raises((SystemExit, ValueError)) as failure:
        gate._run_test_splinters("test", contract, repo / ".artifacts/test.xml")
    if isinstance(failure.value, SystemExit):
        assert failure.value.code == 1
        assert "selectors must be nonempty single-line strings" in capsys.readouterr().err
    else:
        assert "inventory" in str(failure.value)
