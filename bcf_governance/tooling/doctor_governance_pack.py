"""Diagnose remaining governance-pack adoption work in a target repository."""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .nested_cli_runtime import cli_arguments

if TYPE_CHECKING:
    from . import validate_governance_yaml as validator
    from .governance_install.runtime_custody import (
        RuntimeCustodyError,
        RuntimeCustodyState,
        inspect_runtime_custody,
    )
    from .runtime_capacity import executing_runtime_version
else:
    try:
        from . import validate_governance_yaml as validator
    except ImportError:  # pragma: no cover - direct standalone execution
        import validate_governance_yaml as validator  # type: ignore[no-redef]

    try:
        from .governance_install.runtime_custody import (
            RuntimeCustodyError,
            RuntimeCustodyState,
            inspect_runtime_custody,
        )
    except ImportError:  # pragma: no cover - direct standalone execution
        from governance_install.runtime_custody import (  # type: ignore[no-redef]
            RuntimeCustodyError,
            RuntimeCustodyState,
            inspect_runtime_custody,
        )

    try:
        from .runtime_capacity import executing_runtime_version
    except ImportError:  # pragma: no cover - direct standalone execution
        from runtime_capacity import executing_runtime_version  # type: ignore[no-redef]

__version__ = executing_runtime_version()


DOCTOR_OUTPUT_FORMATS = {"text", "json"}
PLACEHOLDER_SCAN_EXCLUDE_PARTS = {
    ".git", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".venv",
    "__pycache__", "artifacts", "build", "coverage", "dist", "logs", "node_modules",
}
PLACEHOLDER_SCAN_EXTENSIONS = {".yml", ".yaml", ".json", ".md", ".toml", ".txt"}


def _is_foreign_template_literal(value: str) -> bool:
    """Recognize the disjoint Docker Go-template field grammar."""

    inner = value[2:-2].strip()
    fields = inner[1:].split(".") if inner.startswith(".") else []
    return bool(
        fields
        and all(
            field
            and (field[0].isalpha() or field[0] == "_")
            and field.replace("_", "").isalnum()
            for field in fields
        )
    )


def _placeholder_scan_paths(repo_root: Path) -> list[Path]:
    try:
        result = subprocess.run(
            ["git", "-C", str(repo_root), "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
            check=True,
            capture_output=True,
        )
        return sorted(
            repo_root / relative.decode("utf-8")
            for relative in result.stdout.split(b"\0")
            if relative
        )
    except (FileNotFoundError, subprocess.CalledProcessError, UnicodeDecodeError):
        return sorted(repo_root.rglob("*"))


def _declared_template_vendor_roots(repo_root: Path) -> tuple[Path, ...]:
    manifest_path = repo_root / "governance/artifact-manifest.yml"
    if not manifest_path.is_file() or manifest_path.is_symlink():
        return ()
    payload = validator._load_yaml(manifest_path)
    nested = payload.get("nested_governance")
    vendors = nested.get("declared_vendors", []) if isinstance(nested, dict) else []
    roots: list[Path] = []
    for vendor in vendors:
        if not isinstance(vendor, dict) or vendor.get("refresh_policy") not in {
            "canonical_template_source",
            "generated_exact_copy",
        }:
            continue
        relative = Path(str(vendor.get("path", "")))
        if relative and not relative.is_absolute() and ".." not in relative.parts:
            roots.append(relative)
    return tuple(sorted(set(roots)))


def _scan_placeholders(repo_root: Path) -> list[str]:
    violations: list[str] = []
    excluded_vendors = _declared_template_vendor_roots(repo_root)
    for path in _placeholder_scan_paths(repo_root):
        relative = path.relative_to(repo_root)
        if any(relative.is_relative_to(root) for root in excluded_vendors):
            continue
        if not path.is_file() or any(part in PLACEHOLDER_SCAN_EXCLUDE_PARTS for part in relative.parts):
            continue
        if path.suffix not in PLACEHOLDER_SCAN_EXTENSIONS and path.name not in {"Makefile", "Makefile.fragment"}:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for line_number, line in enumerate(text.splitlines(), start=1):
            for match in validator.PLACEHOLDER_PATTERN.finditer(line):
                if _is_foreign_template_literal(match.group(0)):
                    continue
                violations.append(
                    f"{relative.as_posix()}:{line_number}: {match.group(0)}"
                )
    return violations


def _load_profile(repo_root: Path) -> dict[str, Any] | None:
    profile_path = repo_root / "governance-profile.yml"
    if not profile_path.exists():
        return None
    return validator._load_yaml(profile_path)


def _release_gate_diagnostics(repo_root: Path) -> tuple[list[str], list[str], list[str]]:
    blockers: list[str] = []
    warnings: list[str] = []
    next_actions: list[str] = []

    profile = _load_profile(repo_root)
    gates = validator._release_gates_from_profile(profile)
    makefile_path = validator._release_gate_makefile_path(repo_root)
    if makefile_path is None:
        blockers.append("Makefile or Makefile.fragment is missing release-check")
        next_actions.append("add or merge Makefile.fragment so release-check is defined")
        return blockers, warnings, next_actions

    makefile_display = makefile_path.relative_to(repo_root).as_posix()
    text = makefile_path.read_text(encoding="utf-8")
    lowered = text.lower()
    for marker in validator.RELEASE_GATE_PLACEHOLDER_MARKERS:
        if marker in lowered:
            blockers.append(f"{makefile_display} still contains release-gate placeholder marker {marker!r}")
            next_actions.append(
                f"replace commands marked {marker!r} with executable gate implementations"
            )

    target_bodies = validator._makefile_target_bodies(makefile_path)
    release_check_body = target_bodies.get("release-check")
    if release_check_body is None:
        blockers.append(f"{makefile_display} is missing release-check")
        next_actions.append("define release-check and invoke required release gate targets")
        return blockers, warnings, next_actions

    release_text = "\n".join(release_check_body)
    contract_version = str(profile.get("profile_contract_version", "1.0")) if profile is not None else "1.0"
    if contract_version in {"2.0", "3.0"}:
        captures_typed_evidence = (
            "scripts/capture_governance_shard.py" in release_text
            and "--all-planned" in release_text
        )
        capture_action = "delegate the selective session plan to scripts/capture_governance_shard.py --all-planned"
    else:
        captures_typed_evidence = (
            "governance_evidence.py" in release_text or "bcf evidence run" in release_text
        )
        capture_action = "run required gates through scripts/governance_evidence.py"
    if not captures_typed_evidence:
        blockers.append("release-check does not capture typed gate evidence")
        next_actions.append(capture_action)
    if "governance-truthfulness" not in release_text and "governance_truth.py" not in release_text:
        blockers.append("release-check does not derive computed lifecycle truth")
        next_actions.append("invoke governance-truthfulness after evidence capture")
    for target, gate in sorted(gates.items()):
        status = gate["status"]
        if status in validator.RELEASE_GATE_INACTIVE_STATUSES:
            continue
        target_body = target_bodies.get(target)
        if target_body is None:
            blockers.append(f"release gate target {target} is not defined")
            next_actions.append(f"define {target} in {makefile_display}")
            continue
        commands = validator._meaningful_make_commands(target_body)
        if not commands:
            blockers.append(f"release gate target {target} has no meaningful command")
            next_actions.append(f"replace {target} with a real {gate['command_policy']} command")

    return blockers, warnings, next_actions


def doctor_repo(repo_root: Path) -> dict[str, Any]:
    repo_root = repo_root.resolve()
    blockers: list[str] = []
    warnings: list[str] = []
    next_actions: list[str] = []

    runtime_lock = repo_root / "governance/bcf-runtime-lock.json"
    candidate_qualification = repo_root / "governance/bcf-candidate-qualification.json"
    if runtime_lock.exists() or candidate_qualification.exists():
        try:
            custody = inspect_runtime_custody(repo_root)
        except RuntimeCustodyError as exc:
            blockers.append(str(exc))
            next_actions.append(
                "rerun bcf install --upgrade with exact --release-assets and GITHUB_TOKEN"
            )
        else:
            if custody.version != __version__:
                blockers.append(
                    "runtime_custody_version_mismatch: "
                    f"installed={custody.version} executing={__version__}"
                )
                next_actions.append(
                    "rerun bcf install --upgrade with exact --release-assets and GITHUB_TOKEN"
                )
            if custody.state is RuntimeCustodyState.LEGACY_OVERLAP_EXACT:
                warnings.append(
                    "runtime custody has exact legacy ownership overlap; "
                    "the next authenticated upgrade will preserve and normalize it"
                )
            if custody.state is RuntimeCustodyState.CANDIDATE_QUALIFICATION_EXACT:
                warnings.append(
                    "runtime custody is an exact non-authoritative candidate qualification"
                )

    placeholders = _scan_placeholders(repo_root)
    if placeholders:
        blockers.append(f"{len(placeholders)} unresolved template placeholder(s) remain")
        next_actions.extend(f"replace {entry}" for entry in placeholders[:10])

    gate_blockers, gate_warnings, gate_actions = _release_gate_diagnostics(repo_root)
    blockers.extend(gate_blockers)
    warnings.extend(gate_warnings)
    next_actions.extend(gate_actions)

    try:
        validator.validate_repo_root(repo_root)
    except validator.GovernanceValidationError as exc:
        if str(exc) not in blockers:
            blockers.append(str(exc))

    profile_v2: dict[str, Any] | None = None
    profile = _load_profile(repo_root)
    if isinstance(profile, dict) and str(profile.get("profile_contract_version", "1.0")) in {"2.0", "3.0"}:
        from .profile_contract_v2 import ProfileV2Error, validate_profile_v2_readiness

        selected = profile.get("profile", {}).get("selected")
        try:
            readiness = validate_profile_v2_readiness(
                repo_root, profile=str(selected)
            )
            profile_v2 = readiness.as_dict()
            for capability, state in (
                ("CI authority", readiness.ci_authority),
                ("GitHub topology", readiness.github_topology),
                ("runtime capacity", readiness.runtime_capacity),
            ):
                if state == "absent":
                    warnings.append(
                        f"profile v2 {capability} is project-selected and not configured"
                    )
        except ProfileV2Error as exc:
            blockers.append(f"profile v2 readiness failed: {exc}")
            next_actions.append("repair declared v2 artifacts or revert the promotion through Git")

    status = "fail" if blockers else "warn" if warnings else "pass"
    try:
        distribution = importlib.metadata.distribution("bcf-governance")
        package_source = str(distribution.locate_file(""))
    except importlib.metadata.PackageNotFoundError:
        package_source = str(Path(__file__).resolve().parents[1])
    return {
        "status": status,
        "tooling": {
            "version": __version__,
            "package_source": package_source,
            "public_install": (
                "https://github.com/mjgolaszewski/bcf-governance/releases/"
                f"download/v{__version__}/bcf_governance-{__version__}-py3-none-any.whl"
            ),
        },
        "profile_v2": profile_v2,
        "blockers": blockers,
        "warnings": warnings,
        "next_actions": list(dict.fromkeys(next_actions)),
    }


def _emit_text(report: dict[str, Any]) -> None:
    print(f"doctor-{report['status']}")
    print(f"tooling: bcf {report['tooling']['version']} from {report['tooling']['package_source']}")
    print(f"public install: {report['tooling']['public_install']}")
    if report["blockers"]:
        print("blockers:")
        for blocker in report["blockers"]:
            print(f"- {blocker}")
    if report["warnings"]:
        print("warnings:")
        for warning in report["warnings"]:
            print(f"- {warning}")
    if report["next_actions"]:
        print("next actions:")
        for action in report["next_actions"]:
            print(f"- {action}")


def main(argv: list[str] | None = None) -> None:
    argv = cli_arguments(argv)
    parser = argparse.ArgumentParser(description="Diagnose governance pack adoption gaps.")
    parser.add_argument("--repo-root", type=Path, default=Path.cwd())
    parser.add_argument("--format", choices=sorted(DOCTOR_OUTPUT_FORMATS), default="text")
    parser.add_argument("--compact", action="store_true", help="Use compact JSON with --format json.")
    args = parser.parse_args(argv)

    report = doctor_repo(args.repo_root)
    if args.format == "json":
        separators = (",", ":") if args.compact else None
        indent = None if args.compact else 2
        print(json.dumps(report, indent=indent, separators=separators, sort_keys=True))
    else:
        _emit_text(report)
    if report["status"] == "fail":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
