"""Command line entry point for BCF governance tooling."""

from __future__ import annotations

import argparse
from collections.abc import Callable

from bcf_governance import __version__
from bcf_governance.tooling import (
    check_governance_exposure,
    ci_commands,
    ci_github_commands,
    cleanup_ci_resources,
    cleanup_governance_pack,
    doctor_governance_pack,
    evidence_storage_commands,
    governance_evidence,
    governance_truth_cli,
    interpreter_environment,
    migrate_contracts,
    migrate_governance_evidence,
    preflight,
    profile_governance,
    publish_audit,
    scaffold_governance_artifacts,
    semantic_ownership_scan,
    test_manifests,
    validate_governance_yaml,
)
from bcf_governance.tooling.governance_install import cli as governance_install_cli
from bcf_governance.tooling.nested_cli_runtime import cli_arguments

COMMANDS: dict[str, Callable[[list[str] | None], object]]
COMMANDS = {
    "ci": ci_commands.main,
    "ci-github": ci_github_commands.main,
    "cleanup": cleanup_governance_pack.main,
    "ci-cleanup": cleanup_ci_resources.main,
    "exposure-scan": check_governance_exposure.main,
    "install": governance_install_cli.main,
    "migrate-contract": migrate_contracts.main,
    "environment": interpreter_environment.main,
    "evidence": governance_evidence.main,
    "evidence-store": evidence_storage_commands.main,
    "truth": governance_truth_cli.main,
    "migrate-evidence": migrate_governance_evidence.main,
    "profile": profile_governance.main,
    "preflight": preflight.main,
    "publish-audit": publish_audit.main,
    "reconcile": scaffold_governance_artifacts.reconcile_main,
    "validate": validate_governance_yaml.main,
    "scaffold": scaffold_governance_artifacts.main,
    "semantic-ownership": semantic_ownership_scan.main,
    "test-manifest": test_manifests.main,
    "doctor": doctor_governance_pack.main,
}


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bcf",
        description="BCF governance pack CLI.",
    )
    parser.add_argument("--version", action="version", version=f"bcf {__version__}")
    parser.add_argument(
        "command",
        choices=sorted(COMMANDS),
        help="Command to run.",
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    args = cli_arguments(argv)
    parser = _parser()
    if not args:
        parser.print_help()
        raise SystemExit(2)
    if args[0] in COMMANDS:
        COMMANDS[args[0]](args[1:])
        return
    namespace, remainder = parser.parse_known_args(args)
    COMMANDS[namespace.command](remainder)


if __name__ == "__main__":
    main()
