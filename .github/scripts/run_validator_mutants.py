from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
PYTEST = (sys.executable, "-m", "pytest")
TRUTH_TARGETS = {
    "scripts/governance_truth.py",
    "scripts/governance_truth_support.py",
    "scripts/truth_receipts.py",
}
EVIDENCE_TARGETS = {"scripts/governance_evidence.py", "scripts/evidence_claims.py"}
SEMANTIC_TARGETS = {
    "scripts/semantic_authority_contracts.py",
    "scripts/semantic_authority_operations.py",
    "scripts/semantic_derivations.py",
    "scripts/semantic_operation_effects.py",
}


@dataclass(frozen=True)
class Mutant:
    mutant_id: str
    description: str
    search: str
    replace: str
    profiles: tuple[str, ...]
    target_path: str = "scripts/validate_governance_yaml.py"


def _pytest_environment() -> dict[str, str]:
    env = os.environ.copy()
    existing = env.get("PYTHONPATH")
    env["PYTHONPATH"] = str(REPO_ROOT) + (os.pathsep + existing if existing else "")
    return env


MUTANTS = (
    Mutant(
        mutant_id="semantic-family-completeness",
        description="every canonical representation must remain in one semantic family",
        search="    if missing_ids:\n",
        replace="    if False and missing_ids:\n",
        profiles=("high-value", "full"),
        target_path="scripts/semantic_authority_contracts.py",
    ),
    Mutant(
        mutant_id="application-operation-completeness",
        description="every discovered public operation must remain classified",
        search="    if missing:\n        raise contracts.SemanticAuthorityError(\"unclassified public application operations: \" + \", \".join(missing))\n",
        replace="    if False and missing:\n        raise contracts.SemanticAuthorityError(\"unclassified public application operations: \" + \", \".join(missing))\n",
        profiles=("high-value", "full"),
        target_path="scripts/semantic_authority_operations.py",
    ),
    Mutant(
        mutant_id="application-operation-effects",
        description="operation implementations must not bypass declared mutation ports",
        search="    if writes:\n",
        replace="    if False and writes:\n",
        profiles=("high-value", "full"),
        target_path="scripts/semantic_operation_effects.py",
    ),
    Mutant(
        mutant_id="application-operation-port-reachability",
        description="declared operation effect ports must be source-reachable",
        search="    if missing:\n",
        replace="    if False and missing:\n",
        profiles=("high-value", "full"),
        target_path="scripts/semantic_operation_effects.py",
    ),
    Mutant(
        mutant_id="application-operation-transitive-effects",
        description="imported helpers must not conceal operation effects",
        search='            if callee is not None:\n                pending.append((callee, caller_arguments(call), callback_required or bool(call.get("implicit_callback"))))\n',
        replace='            if False and callee is not None:\n                pending.append((callee, caller_arguments(call), callback_required or bool(call.get("implicit_callback"))))\n',
        profiles=("high-value", "full"),
        target_path="scripts/semantic_operation_effects.py",
    ),
    Mutant(
        mutant_id="representation-provenance-parity",
        description="a stale generated projection must remain rejected",
        search="            if source_path.read_bytes() != output_path.read_bytes():\n",
        replace="            if False and source_path.read_bytes() != output_path.read_bytes():\n",
        profiles=("high-value", "full"),
        target_path="scripts/semantic_derivations.py",
    ),
    Mutant(
        mutant_id="representation-provenance-collision",
        description="legacy and explicit provenance cannot own one output",
        search="        if path in projections:\n",
        replace="        if False and path in projections:\n",
        profiles=("high-value", "full"),
        target_path="scripts/semantic_derivations.py",
    ),
    Mutant(
        mutant_id="representation-runtime-role",
        description="runtime derivations require an authorized source-first role",
        search='            if recipe["symbol"] not in authorized_runtime_roles:\n',
        replace='            if False and recipe["symbol"] not in authorized_runtime_roles:\n',
        profiles=("high-value", "full"),
        target_path="scripts/semantic_derivations.py",
    ),
    Mutant(
        mutant_id="audit-code-classification",
        description="declared first-party audit-context code must not be rejected as evidence",
        search=(
            "    elif _is_declared_first_party_code(\n"
            "        repo_root, path, relative_path, code_roots=code_roots\n"
            "    ):\n"
        ),
        replace=(
            "    elif False and _is_declared_first_party_code(\n"
            "        repo_root, path, relative_path, code_roots=code_roots\n"
            "    ):\n"
        ),
        profiles=("high-value", "full"),
        target_path="scripts/governance_validation/audit_artifacts.py",
    ),
    Mutant(
        mutant_id="audit-evidence-custody",
        description="misplaced audit artifacts must not be admitted as unrelated files",
        search=(
            "    else:\n"
            "        kind = AuditArtifactKind.MISPLACED_AUDIT_ARTIFACT\n"
        ),
        replace=(
            "    else:\n"
            "        kind = AuditArtifactKind.UNRELATED\n"
        ),
        profiles=("high-value", "full"),
        target_path="scripts/governance_validation/audit_artifacts.py",
    ),
    Mutant(
        mutant_id="schema-classifier",
        description="schema failures must stay classified as schema failures",
        search='    if "failed structural schema" in message:\n',
        replace='    if "failed structural schema NEVER" in message:\n',
        profiles=("high-value", "full"),
        target_path="scripts/governance_validation/common.py",
    ),
    Mutant(
        mutant_id="placeholder-classifier",
        description="placeholder failures must stay classified separately",
        search='    if "unresolved template placeholders remain" in message:\n',
        replace='    if "unresolved template placeholders remain NEVER" in message:\n',
        profiles=("high-value", "full"),
        target_path="scripts/governance_validation/common.py",
    ),
    Mutant(
        mutant_id="allow-placeholders-report",
        description="allow-placeholders success output must stay marked as skipped",
        search='            "placeholders": "skipped" if allow_placeholders else "pass",\n',
        replace='            "placeholders": "pass",\n',
        profiles=("high-value", "full"),
        target_path="scripts/governance_validation/common.py",
    ),
    Mutant(
        mutant_id="active-phase-report",
        description="success and failure output must continue reporting the active phase",
        search="    return phase_id if isinstance(phase_id, str) and phase_id else None\n",
        replace="    return None\n",
        profiles=("high-value", "full"),
        target_path="scripts/governance_validation/common.py",
    ),
    Mutant(
        mutant_id="semantic-failure-report",
        description="semantic failures must not be reported as passing",
        search='    checks["semantic"] = "fail"\n',
        replace='    checks["semantic"] = "pass"\n',
        profiles=("high-value", "full"),
        target_path="scripts/governance_validation/common.py",
    ),
    Mutant(
        mutant_id="failure-exit-code",
        description="CLI failures must preserve a non-zero exit code",
        search="        raise SystemExit(1) from error\n",
        replace="        raise SystemExit(0) from error\n",
        profiles=("high-value", "full"),
        target_path="scripts/governance_validation/runner.py",
    ),
    Mutant(
        mutant_id="document-path-equality",
        description="document.path must stay exact and repo-relative",
        search="    if document_path != expected_path:\n",
        replace="    if False and document_path != expected_path:\n",
        profiles=("high-value", "full"),
        target_path="scripts/governance_validation/common.py",
    ),
    Mutant(
        mutant_id="release-gate-placeholder-marker",
        description="no-op executable gate contracts must remain rejected",
        search='        if executable in {"true", "false", "echo", "printf", ":"}:\n',
        replace='        if False and executable in {"true", "false", "echo", "printf", ":"}:\n',
        profiles=("high-value", "full"),
        target_path="scripts/governance_validation/evidence_contracts.py",
    ),
    Mutant(
        mutant_id="phase-catalog-set-match",
        description="product spec and build plan phase catalogs must stay aligned",
        search="    if set(product_phase_map) != set(build_phase_map):\n",
        replace="    if False and set(product_phase_map) != set(build_phase_map):\n",
        profiles=("high-value", "full"),
        target_path="scripts/governance_validation/phase_catalog.py",
    ),
    Mutant(
        mutant_id="planned-log-in-completed-release",
        description="completed release trains must not reference planned phase logs",
        search='            if status == "planned":\n',
        replace='            if False and status == "planned":\n',
        profiles=("high-value", "full"),
        target_path="scripts/governance_validation/phase_catalog.py",
    ),
    Mutant(
        mutant_id="memory-active-artifact-sync",
        description="MEMORY active artifacts must stay aligned with the active phase ledger",
        search="        if active_artifacts.get(key) != expected:\n",
        replace="        if False and active_artifacts.get(key) != expected:\n",
        profiles=("high-value", "full"),
        target_path="scripts/governance_validation/phase_catalog.py",
    ),
    Mutant(
        mutant_id="authored-phase-catalog-set-match",
        description="early authored phase catalogs must stay aligned",
        search="    if set(product_phases) != set(build_phases):\n",
        replace="    if False and set(product_phases) != set(build_phases):\n",
        profiles=("high-value", "full"),
        target_path="scripts/governance_validation/authored_phase_state.py",
    ),
    Mutant(
        mutant_id="authored-memory-active-artifact-sync",
        description="early authored MEMORY paths must match the active ledger",
        search="        if artifacts.get(key) != expected:\n",
        replace="        if False and artifacts.get(key) != expected:\n",
        profiles=("high-value", "full"),
        target_path="scripts/governance_validation/authored_phase_state.py",
    ),
    Mutant(
        mutant_id="workitems-cover-deliverables",
        description="phase workitems must keep covering declared phase deliverables",
        search="    if missing_deliverables:\n",
        replace="    if False and missing_deliverables:\n",
        profiles=("high-value", "full"),
        target_path="scripts/governance_validation/phase_artifacts.py",
    ),
    Mutant(
        mutant_id="phase-log-workitem-status-sync",
        description="phase log workitem statuses must stay aligned with the workitem ledger",
        search="    if mismatched_statuses:\n",
        replace="    if False and mismatched_statuses:\n",
        profiles=("high-value", "full"),
        target_path="scripts/governance_validation/phase_artifacts.py",
    ),
    Mutant(
        mutant_id="success-status",
        description="successful compact output must report pass status",
        search='        "status": "pass",\n',
        replace='        "status": "fail",\n',
        profiles=("full",),
        target_path="scripts/governance_validation/common.py",
    ),
    Mutant(
        mutant_id="failure-status",
        description="failed compact output must report fail status",
        search='        "status": "fail",\n',
        replace='        "status": "pass",\n',
        profiles=("full",),
        target_path="scripts/governance_validation/common.py",
    ),
)

TRUTH_MUTANTS = (
    Mutant(
        mutant_id="evidence-untracked-preflight",
        description="non-ignored untracked helpers must block evidence capture",
        search="    if result.returncode or status:\n        raise EvidenceError(\n",
        replace="    if False and (result.returncode or status):\n        raise EvidenceError(\n",
        profiles=("semantic-high-value", "semantic-full"),
        target_path="scripts/evidence_claims.py",
    ),
    Mutant(
        mutant_id="evidence-isolated-positive",
        description="positive gates must execute in a pristine detached tree",
        search=(
            "                repo_root,\n"
            "                worktree,\n"
            "                contract,\n"
            "                runtime_command,\n"
        ),
        replace=(
            "                repo_root,\n"
            "                repo_root,\n"
            "                contract,\n"
            "                runtime_command,\n"
        ),
        profiles=("semantic-high-value", "semantic-full"),
        target_path="scripts/governance_evidence.py",
    ),
    Mutant(
        mutant_id="evidence-typed-oracle",
        description="an arbitrary nonzero exit must not satisfy a diagnostic control",
        search="            and isinstance(pattern, str)\n            and re.search(pattern, value) is not None\n",
        replace="            and isinstance(pattern, str)\n",
        profiles=("semantic-high-value", "semantic-full"),
        target_path="scripts/governance_evidence.py",
    ),
    Mutant(
        mutant_id="evidence-tracked-mutation",
        description="a positive gate that mutates tracked files cannot produce evidence",
        search='            observations["execution_tree_clean"] = not bool(post_status)\n',
        replace='            observations["execution_tree_clean"] = True\n',
        profiles=("semantic-high-value", "semantic-full"),
        target_path="scripts/governance_evidence.py",
    ),
    Mutant(
        mutant_id="truth-all-skipped-suite",
        description="required suites must execute tests and reject all-skipped evidence",
        search='    if counts["executed"] < int(thresholds.get("min_executed", 1)):\n',
        replace='    if False and counts["executed"] < int(thresholds.get("min_executed", 1)):\n',
        profiles=("semantic-high-value", "semantic-full"),
        target_path="scripts/truth_receipts.py",
    ),
    Mutant(
        mutant_id="truth-negative-control",
        description="a semantically inert gate must never verify",
        search='        if not satisfied:\n',
        replace='        if False and not satisfied:\n',
        profiles=("semantic-high-value", "semantic-full"),
        target_path="scripts/truth_receipts.py",
    ),
    Mutant(
        mutant_id="truth-current-head",
        description="old-commit evidence must stale after HEAD changes",
        search='        if subject.get("commit_sha") != current["commit_sha"]:\n',
        replace='        if False and subject.get("commit_sha") != current["commit_sha"]:\n',
        profiles=("semantic-high-value", "semantic-full"),
        target_path="scripts/truth_receipts.py",
    ),
    Mutant(
        mutant_id="truth-current-tree",
        description="internally consistent old-tree hashes must not verify current HEAD",
        search='        if subject.get("tree_sha") != current["tree_sha"]:\n',
        replace='        if False and subject.get("tree_sha") != current["tree_sha"]:\n',
        profiles=("semantic-high-value", "semantic-full"),
        target_path="scripts/truth_receipts.py",
    ),
    Mutant(
        mutant_id="truth-node-binding",
        description="finding proof must bind to an executed test node",
        search='                        (proof_kind == "test_node" and node_id in nodes and control_id in control_ids)\n',
        replace='                        (proof_kind == "test_node" and control_id in control_ids)\n',
        profiles=("semantic-high-value", "semantic-full"),
        target_path="scripts/governance_truth_support.py",
    ),
    Mutant(
        mutant_id="truth-finding-accounting",
        description="review summaries cannot erase discovered corrections",
        search='                if summary.get("findings_total") != findings_by_review[review_id]:\n',
        replace='                if False and summary.get("findings_total") != findings_by_review[review_id]:\n',
        profiles=("semantic-high-value", "semantic-full"),
        target_path="scripts/governance_truth_support.py",
    ),
    Mutant(
        mutant_id="truth-production-environment",
        description="development preflight cannot satisfy production assertions",
        search=(
            "        f\"environment_assertion_{raw.get('name', 'unknown')}_failed\"\n"
            "        for raw in assertions\n"
            '        if not isinstance(raw, dict) or raw.get("satisfied") is not True\n'
        ),
        replace=(
            "        f\"environment_assertion_{raw.get('name', 'unknown')}_failed\"\n"
            "        for raw in assertions\n"
            '        if False and (not isinstance(raw, dict) or raw.get("satisfied") is not True)\n'
        ),
        profiles=("semantic-full",),
        target_path="scripts/truth_receipts.py",
    ),
    Mutant(
        mutant_id="truth-authored-verified",
        description="verified remains computed and absent from authored state taxonomy",
        search='AUTHORED_STATES = {"planned", "active", "blocked", "paused", "completed"}\n',
        replace='AUTHORED_STATES = {"planned", "active", "blocked", "paused", "completed", "verified"}\n',
        profiles=("semantic-full",),
        target_path="scripts/governance_truth.py",
    ),
)

KILLER_NODES = {
    "audit-code-classification": ("tests/test_validate_governance_yaml.py::test_validate_repo_root_admits_declared_first_party_audit_code",),
    "semantic-family-completeness": ("tests/test_semantic_authority.py::test_omitted_family_is_rejected",),
    "application-operation-completeness": ("tests/test_semantic_authority.py::test_unclassified_operation_is_rejected",),
    "application-operation-effects": ("tests/test_semantic_authority.py::test_query_implementation_cannot_hide_a_write",),
    "application-operation-port-reachability": ("tests/test_semantic_authority.py::test_declared_operation_port_must_be_reachable",),
    "application-operation-transitive-effects": ("tests/test_semantic_authority.py::test_query_cannot_hide_a_write_behind_an_imported_helper",),
    "representation-provenance-parity": ("tests/test_semantic_authority.py::test_stale_generated_projection_is_rejected",),
    "representation-provenance-collision": ("tests/test_semantic_authority.py::test_legacy_and_explicit_provenance_cannot_claim_the_same_output",),
    "representation-runtime-role": ("tests/test_semantic_authority.py::test_runtime_derivation_requires_an_authorized_source_first_role",),
    "audit-evidence-custody": ("tests/test_validate_governance_yaml.py::test_validate_repo_root_rejects_audits_outside_audit_root",),
    "evidence-untracked-preflight": ("tests/test_governance_evidence.py::test_capture_rejects_nonignored_untracked_helper_before_execution",),
    "evidence-isolated-positive": ("tests/test_governance_evidence.py::test_ignored_helper_cannot_influence_isolated_positive_execution",),
    "evidence-typed-oracle": ("tests/test_governance_evidence.py::test_arbitrary_crash_does_not_satisfy_typed_diagnostic_oracle",),
    "evidence-tracked-mutation": ("tests/test_governance_evidence.py::test_positive_gate_that_mutates_tracked_file_is_not_evidence",),
    "schema-classifier": ("tests/test_validate_governance_yaml.py::test_validate_repo_root_emits_compact_json_output_for_schema_failure",),
    "placeholder-classifier": ("tests/test_validate_governance_yaml.py::test_validate_template_repo_emits_compact_json_output_for_placeholder_failure",),
    "allow-placeholders-report": ("tests/test_validate_governance_yaml.py::test_validate_template_repo_emits_compact_json_output_with_allowed_placeholders",),
    "active-phase-report": ("tests/test_validate_governance_yaml.py::test_validate_repo_root_emits_compact_json_output",),
    "semantic-failure-report": ("tests/test_validate_governance_yaml.py::test_validate_repo_root_emits_compact_json_output_for_semantic_failure",),
    "failure-exit-code": ("tests/test_validate_governance_yaml.py::test_validate_repo_root_emits_compact_json_output_for_schema_failure",),
    "document-path-equality": ("tests/test_validate_governance_yaml.py::test_validate_repo_root_rejects_document_path_mismatch",),
    "release-gate-placeholder-marker": ("tests/test_validate_governance_yaml.py::test_validate_repo_root_rejects_placeholder_release_gates",),
    "phase-catalog-set-match": (
        "tests/test_validate_governance_yaml.py::test_validate_repo_root_rejects_product_build_phase_mismatch",
        "tests/test_scheduled_phase_owners.py::test_late_catalog_owner_rejects_distinct_phase_populations",
    ),
    "planned-log-in-completed-release": ("tests/test_validate_governance_yaml.py::test_validate_repo_root_rejects_completed_release_train_with_planned_log",),
    "memory-active-artifact-sync": (
        "tests/test_validate_governance_yaml.py::test_validate_repo_root_rejects_stale_memory_active_artifacts",
        "tests/test_scheduled_phase_owners.py::test_late_active_owner_rejects_stale_memory_path",
    ),
    "authored-phase-catalog-set-match": (
        "tests/test_scheduled_phase_owners.py::test_early_catalog_owner_rejects_distinct_phase_populations",
    ),
    "authored-memory-active-artifact-sync": (
        "tests/test_scheduled_phase_owners.py::test_early_memory_owner_rejects_stale_memory_path",
    ),
    "workitems-cover-deliverables": ("tests/test_validate_governance_yaml.py::test_validate_repo_root_rejects_workitems_missing_plan_deliverable",),
    "phase-log-workitem-status-sync": ("tests/test_validate_governance_yaml.py::test_validate_repo_root_rejects_log_workitem_status_drift",),
    "success-status": ("tests/test_validate_governance_yaml.py::test_validate_repo_root_emits_compact_json_output",),
    "failure-status": ("tests/test_validate_governance_yaml.py::test_validate_repo_root_emits_compact_json_output_for_schema_failure",),
    "truth-all-skipped-suite": ("tests/test_governance_truth.py::test_semantic_receipt_mutants_die",),
    "truth-negative-control": ("tests/test_governance_truth.py::test_semantic_receipt_mutants_die",),
    "truth-current-head": ("tests/test_governance_truth.py::test_commit_identity_mismatch_alone_invalidates_receipt",),
    "truth-current-tree": ("tests/test_governance_truth.py::test_tree_identity_mismatch_alone_invalidates_receipt",),
    "truth-node-binding": ("tests/test_governance_truth.py::test_finding_proof_rejects_unexecuted_node_id",),
    "truth-finding-accounting": ("tests/test_governance_truth.py::test_correction_with_zero_finding_summary_fails_accounting",),
    "truth-production-environment": ("tests/test_governance_truth.py::test_semantic_receipt_mutants_die",),
    "truth-authored-verified": ("tests/test_governance_truth.py::test_authored_verified_cannot_be_promoted_by_consistent_yaml",),
}


def _selected_mutants(profile: str) -> tuple[Mutant, ...]:
    return tuple(mutant for mutant in (*MUTANTS, *TRUTH_MUTANTS) if profile in mutant.profiles)


def _copy_runtime_package(temp_dir: Path) -> None:
    package_root = temp_dir / "mutant_runtime"
    package_root.mkdir()
    (package_root / "__init__.py").write_text("\n", encoding="utf-8")
    shutil.copy2(REPO_ROOT / "bcf_governance/_version.py", package_root / "_version.py")
    shutil.copytree(REPO_ROOT / "bcf_governance/tooling", package_root / "tooling")


def _runtime_entrypoint(temp_dir: Path, module_name: str) -> Path:
    temp_scripts = temp_dir / "scripts"
    temp_scripts.mkdir(exist_ok=True)
    entrypoint = temp_scripts / f"{module_name}.py"
    entrypoint.write_text(
        "from pathlib import Path\n"
        "import sys\n"
        "sys.path.insert(0, str(Path(__file__).resolve().parents[1]))\n"
        f"from mutant_runtime.tooling import {module_name} as _implementation\n"
        "globals().update({name: getattr(_implementation, name) "
        "for name in dir(_implementation) if name != '__name__'})\n",
        encoding="utf-8",
    )
    return entrypoint


def _copy_validator_sources(temp_dir: Path) -> Path:
    _copy_runtime_package(temp_dir)
    return _runtime_entrypoint(temp_dir, "validate_governance_yaml")


def _copy_truth_sources(temp_dir: Path) -> Path:
    _copy_runtime_package(temp_dir)
    _runtime_entrypoint(temp_dir, "governance_evidence")
    return _runtime_entrypoint(temp_dir, "governance_truth")


def _target_path(mutant: Mutant, temp_dir: Path) -> Path:
    relative_path = Path(mutant.target_path)
    if relative_path.is_absolute() or ".." in relative_path.parts:
        raise RuntimeError(
            f"mutant {mutant.mutant_id} has unsafe target path {mutant.target_path!r}"
        )
    packaged_target = temp_dir / "mutant_runtime/tooling" / Path(*relative_path.parts[1:])
    target_path = (
        packaged_target
        if relative_path.parts[0] == "scripts" and packaged_target.exists()
        else temp_dir / relative_path
    )
    if not target_path.exists():
        raise RuntimeError(
            f"mutant {mutant.mutant_id} target does not exist: {mutant.target_path}"
        )
    return target_path


def _mutate_source(mutant: Mutant, temp_dir: Path) -> Path:
    if mutant.target_path in TRUTH_TARGETS | EVIDENCE_TARGETS:
        validator_entrypoint = _copy_truth_sources(temp_dir)
        if mutant.target_path in EVIDENCE_TARGETS:
            validator_entrypoint = temp_dir / "scripts/governance_evidence.py"
    elif mutant.target_path in SEMANTIC_TARGETS:
        _copy_runtime_package(temp_dir)
        validator_entrypoint = _runtime_entrypoint(
            temp_dir, "semantic_authority_contracts"
        )
    else:
        validator_entrypoint = _copy_validator_sources(temp_dir)
    target_path = _target_path(mutant, temp_dir)
    source = target_path.read_text(encoding="utf-8")
    occurrences = source.count(mutant.search)
    if occurrences != 1:
        raise RuntimeError(
            f"mutant {mutant.mutant_id} requires exactly one target in "
            f"{mutant.target_path}; found {occurrences}"
        )
    mutated = source.replace(mutant.search, mutant.replace, 1)
    if mutated == source:
        raise RuntimeError(f"mutant {mutant.mutant_id} did not change the validator source")
    target_path.write_text(mutated, encoding="utf-8")
    return validator_entrypoint


def validate_mutant_targets(
    mutants: tuple[Mutant, ...] | None = None,
) -> int:
    """Validate every scheduled mutation against exactly one canonical owner."""

    selected = (*MUTANTS, *TRUTH_MUTANTS) if mutants is None else mutants
    for mutant in selected:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            if mutant.target_path in TRUTH_TARGETS | EVIDENCE_TARGETS:
                _copy_truth_sources(root)
            elif mutant.target_path in SEMANTIC_TARGETS:
                _copy_runtime_package(root)
            else:
                _copy_validator_sources(root)
            target = _target_path(mutant, root)
            occurrences = target.read_text(encoding="utf-8").count(mutant.search)
            if occurrences != 1:
                raise RuntimeError(
                    f"mutant {mutant.mutant_id} requires exactly one target in "
                    f"{mutant.target_path}; found {occurrences}"
                )
    return len(selected)


def _run_tests(mutant: Mutant, mutated_path: Path) -> subprocess.CompletedProcess[str]:
    env = _pytest_environment()
    if mutant.target_path in TRUTH_TARGETS:
        env["BCF_TRUTH_MODULE_PATH"] = str(mutated_path)
        test_paths = KILLER_NODES[mutant.mutant_id]
    elif mutant.target_path in EVIDENCE_TARGETS:
        env["BCF_EVIDENCE_MODULE_PATH"] = str(mutated_path)
        test_paths = KILLER_NODES[mutant.mutant_id]
    elif mutant.target_path in SEMANTIC_TARGETS:
        env["BCF_SEMANTIC_AUTHORITY_MODULE_PATH"] = str(mutated_path)
        test_paths = KILLER_NODES[mutant.mutant_id]
    else:
        env["BCF_VALIDATOR_MODULE_PATH"] = str(mutated_path)
        test_paths = KILLER_NODES[mutant.mutant_id]
    return subprocess.run(
        [*PYTEST, "-q", *test_paths],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
    )


def _git(*arguments: str) -> str:
    return subprocess.run(
        ["git", *arguments],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _write_report(path: Path | None, report: dict[str, object]) -> None:
    if path is None:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    os.replace(temporary, path)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run deterministic validator mutation checks.")
    parser.add_argument(
        "--profile",
        choices=("high-value", "full", "semantic-high-value", "semantic-full"),
        default="high-value",
        help="Mutation profile to execute.",
    )
    parser.add_argument(
        "--mutant",
        choices=tuple(mutant.mutant_id for mutant in (*MUTANTS, *TRUTH_MUTANTS)),
        help="Run one mutant from the selected profile (useful for deterministic sharding).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Write the exact-subject mutation result as JSON.",
    )
    args = parser.parse_args()

    survivors: list[str] = []
    selected = _selected_mutants(args.profile)
    if args.mutant:
        selected = tuple(mutant for mutant in selected if mutant.mutant_id == args.mutant)
        if not selected:
            parser.error(f"mutant {args.mutant!r} is not part of profile {args.profile!r}")
    baseline_nodes = sorted({node for mutant in selected for node in KILLER_NODES[mutant.mutant_id]})
    baseline = subprocess.run(
        [*PYTEST, "-q", *baseline_nodes],
        cwd=REPO_ROOT,
        env=_pytest_environment(),
        capture_output=True,
        text=True,
    )
    report: dict[str, object] = {
        "schema_version": "1.0",
        "kind": "scheduled_mutant_result",
        "subject": {
            "commit_sha": _git("rev-parse", "HEAD"),
            "tree_sha": _git("rev-parse", "HEAD^{tree}"),
            "status_porcelain": _git("status", "--porcelain=v1", "--untracked-files=all"),
        },
        "environment": {
            "python_version": platform.python_version(),
            "python_executable": str(Path(sys.executable).resolve()),
        },
        "profile": args.profile,
        "baseline": {
            "node_ids": baseline_nodes,
            "exit_code": baseline.returncode,
            "status": "passed" if baseline.returncode == 0 else "infrastructure_failure",
        },
        "mutants": [],
    }
    if baseline.returncode != 0:
        report["result"] = "infrastructure_failure"
        _write_report(args.output, report)
        print("mutation baseline failed; no mutant results are valid", file=sys.stderr)
        print(baseline.stdout, file=sys.stderr)
        print(baseline.stderr, file=sys.stderr)
        raise SystemExit(2)

    infrastructure_failures: list[str] = []
    observations: list[dict[str, object]] = []
    for mutant in selected:
        with tempfile.TemporaryDirectory() as temp_dir_name:
            mutated_path = _mutate_source(mutant, Path(temp_dir_name))
            result = _run_tests(mutant, mutated_path)
        print(f"[{mutant.mutant_id}] {mutant.description}")
        if result.returncode == 0:
            survivors.append(mutant.mutant_id)
            status = "survived"
            print("  survived")
        elif result.returncode != 1:
            infrastructure_failures.append(mutant.mutant_id)
            status = "infrastructure_failure"
            print(f"  invalid result (pytest exit {result.returncode})")
        else:
            status = "killed"
            print("  killed by declared test node")
        observations.append(
            {
                "mutant_id": mutant.mutant_id,
                "target_path": mutant.target_path,
                "killer_node_ids": list(KILLER_NODES[mutant.mutant_id]),
                "exit_code": result.returncode,
                "status": status,
            }
        )

    report["mutants"] = observations
    report["summary"] = {
        "expected": len(selected),
        "killed": sum(value["status"] == "killed" for value in observations),
        "survived": len(survivors),
        "infrastructure_failures": len(infrastructure_failures),
    }
    report["result"] = (
        "failed" if survivors else
        "infrastructure_failure" if infrastructure_failures else
        "passed"
    )
    _write_report(args.output, report)

    if survivors:
        print("surviving mutants:", ", ".join(sorted(survivors)), file=sys.stderr)
        raise SystemExit(1)
    if infrastructure_failures:
        print(
            "mutants did not produce expected test failures: "
            + ", ".join(sorted(infrastructure_failures)),
            file=sys.stderr,
        )
        raise SystemExit(2)


if __name__ == "__main__":
    main()
