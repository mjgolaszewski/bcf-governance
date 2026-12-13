"""Operator CLI for CI adoption, local PR parity, and runtime capacity."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping
from pathlib import Path

from .architecture_native_inventory import ArchitectureInventoryError
from .architecture_release_context import released_native_membership
from .architecture_source_components import SourceComponentError
from .automation_commands import adopt_dependabot
from .automation_contracts import AutomationContractError, load_automation_registry
from .bootstrap.contracts import GitHubProviderSettings
from .bootstrap.environment import github_provider_settings as _default_github_provider_settings
from .ci_adopt_github import (
    GithubAdoptionError,
    apply_github_adoption,
    plan_github_adoption,
    render_github_adoption,
)
from .ci_authority_pins import (
    CIAuthorityPinError,
    pin_workflow_authority,
    projected_workflow_paths,
    provider_workflow_ids,
)
from .ci_authority_submit import submit_candidate
from .ci_controller_adoption import adopt_trusted_controller
from .ci_github_api import GitHubAPI
from .ci_github_cli_io import github_output, github_output_path
from .ci_github_identity import GitHubControllerError
from .ci_graph_commands import add_graph_parser, run_graph_command
from .ci_graph_contracts import CIGraphError, validate_ci_graph
from .ci_graph_controller_lifecycle import recovery_builder_route
from .ci_graph_render import apply_ci_graph, check_ci_graph
from .ci_recovery_frontier import ROOT_RESTORATION_REVIEW_REQUIRED
from .ci_self_controller import project_self_controller_pin
from .governance_install.release_custody import ReleaseCustodyError
from .governance_install.runtime_custody import RuntimeCustodyError
from .local_execution_admission import (
    LocalExecutionAdmissionError,
    ensure_local_project_python,
)
from .local_pr import (
    ProspectiveValidationError,
    run_prospective_train,
)
from .local_pr_context import (
    LocalPRError,
    run_local_pr_validation,
)
from .nested_cli_runtime import cli_arguments
from .ordinary_protection_projection import (
    apply_ordinary_protection_projection,
    project_ordinary_protection,
)
from .prospective_candidate_identity import canonical_prospective_inputs
from .release_adopter_qualification import (
    ReleaseQualificationError,
    qualify_release,
)
from .runtime_capacity import (
    RuntimeCapacityError,
    check_runtime_capacity,
    load_runtime_contract,
)
from .trusted_controller_compatibility import (
    TrustedControllerCompatibilityError,
    classify_trusted_controller_applicability,
)

_DEFAULT_REPO_ROOT = Path.cwd()


def _local_pr_command(
    command: tuple[str, ...],
    *,
    repo_root: Path = _DEFAULT_REPO_ROOT,
    project_python: Path | None = None,
) -> tuple[str, ...]:
    if command and command[0] == "--":
        command = command[1:]
    if command:
        return command
    selected_python = str(
        project_python
        or ensure_local_project_python(repo_root, Path(sys.executable))
    )
    return (
        selected_python,
        "scripts/preflight_governance.py",
        "--repo-root",
        ".",
        "--mode",
        "pr",
        "--python",
        selected_python,
        "--format",
        "text",
    )


def _adopt_parser(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    adopt = subparsers.add_parser("adopt", help="Adopt an explicit CI provider topology.")
    providers = adopt.add_subparsers(dest="provider", required=True)
    github = providers.add_parser("github")
    github.add_argument("--repo-root", type=Path, default=Path.cwd())
    github.add_argument("--default-branch", default="main")
    github.add_argument("--candidate-label", action="append")
    github.add_argument("--trusted-label", action="append")
    github.add_argument("--producer-arg", action="append")
    github.add_argument(
        "--repository",
        help="compile the ordinary-adopter protection proposal from exact provider state",
    )
    mode = github.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--apply", action="store_true")
    github.add_argument("--format", choices=("text", "json"), default="text")
    controller = providers.add_parser("trusted-controller")
    controller.add_argument("--repo-root", type=Path, default=Path.cwd())
    controller.add_argument("--config", type=Path, required=True)
    controller_mode = controller.add_mutually_exclusive_group(required=True)
    controller_mode.add_argument("--check", action="store_true")
    controller_mode.add_argument("--apply", action="store_true")
    controller.add_argument("--format", choices=("text", "json"), default="text")


def _automation_parser(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    automation = subparsers.add_parser("automation", help="Validate or adopt trusted automation.")
    operations = automation.add_subparsers(dest="automation_operation", required=True)
    validate = operations.add_parser("validate")
    validate.add_argument("--repo-root", type=Path, default=Path.cwd())
    validate.add_argument("--format", choices=("text", "json"), default="text")
    adopt = operations.add_parser("adopt")
    providers = adopt.add_subparsers(dest="automation_provider", required=True)
    github = providers.add_parser("github")
    github.add_argument("--producer", choices=("dependabot",), required=True)
    github.add_argument("--repository", required=True)
    github.add_argument("--repo-root", type=Path, default=Path.cwd())
    mode = github.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--apply", action="store_true")
    github.add_argument("--format", choices=("text", "json"), default="text")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="BCF CI authority operations.")
    subparsers = parser.add_subparsers(dest="operation", required=True)
    _adopt_parser(subparsers)
    _automation_parser(subparsers)
    add_graph_parser(subparsers)
    project_python = subparsers.add_parser(
        "project-python",
        help="Derive the authenticated project interpreter for generated local surfaces.",
    )
    project_python.add_argument("--repo-root", type=Path, default=Path.cwd())
    local = subparsers.add_parser("local-pr", help="Run exact local PR validation.")
    local.add_argument("--repo-root", type=Path, default=Path.cwd())
    local.add_argument("--remote", default="origin")
    local.add_argument("--python", type=Path)
    local.add_argument("--release-assets", type=Path)
    local.add_argument("--release-template", type=Path)
    local.add_argument("command", nargs=argparse.REMAINDER)
    prospective = subparsers.add_parser(
        "prospective-train",
        help="Derive one exact proof train from typed intent and subject identity.",
    )
    prospective.add_argument("--repo-root", type=Path, default=Path.cwd())
    prospective.add_argument("--remote", default="origin")
    prospective.add_argument(
        "--repository",
        help="resolve the provider-authenticated effective controller for this repository",
    )
    prospective.add_argument("--python", type=Path)
    prospective.add_argument("--release-assets", type=Path)
    prospective.add_argument("--release-template", type=Path)
    prospective.add_argument(
        "--intent",
        choices=("pr", "workitem", "closure"),
        help="optional consistency assertion; canonical intent is derived from the graph",
    )
    prospective.add_argument("--target")
    prospective.add_argument(
        "--subject-commit",
        help="optional consistency assertion; the exact clean commit is derived from Git",
    )
    prospective.add_argument(
        "--subject-tree",
        help="optional consistency assertion; the exact clean tree is derived from Git",
    )
    prospective.add_argument("--format", choices=("text", "json"), default="json")
    qualify = subparsers.add_parser(
        "qualify-release",
        help="qualify exact release assets across the canonical adopter matrix",
    )
    qualify.add_argument("--repo-root", type=Path, default=Path.cwd())
    qualify.add_argument("--repository", required=True)
    qualify.add_argument("--release-assets", type=Path, required=True)
    qualify.add_argument("--release-build-manifest", type=Path, required=True)
    qualify.add_argument("--adopter-root", type=Path, action="append", default=[])
    qualify.add_argument(
        "--adopter-python",
        action="append",
        default=[],
        metavar="OWNER/REPO=PATH",
        help="environmental interpreter provisioning; repository semantics remain canonical",
    )
    qualify.add_argument("--output", type=Path, required=True)
    qualify.add_argument("--format", choices=("text", "json"), default="json")
    submit = subparsers.add_parser(
        "submit",
        help="run the canonical prospective train and push only its exact proved commit",
    )
    submit.add_argument("--repo-root", type=Path, default=Path.cwd())
    submit.add_argument("--remote", default="origin")
    submit.add_argument("--python", type=Path)
    submit.add_argument(
        "--intent",
        choices=("pr", "workitem", "closure"),
        help="optional consistency assertion; canonical intent is derived from the graph",
    )
    submit.add_argument("--format", choices=("text", "json"), default="json")
    runtime = subparsers.add_parser("runtime-check", help="Check capacity before heavy CI.")
    runtime.add_argument("--repo-root", type=Path, default=Path.cwd())
    runtime.add_argument("--contract", type=Path, required=True)
    runtime.add_argument("--owned-containers", type=int, required=True)
    runtime.add_argument("--format", choices=("text", "json"), default="text")
    applicability = subparsers.add_parser(
        "controller-applicability",
        help="Classify exact-main work against one provider-resolved controller.",
    )
    applicability.add_argument("--repo-root", type=Path, default=Path.cwd())
    applicability.add_argument("--target-commit", required=True)
    applicability.add_argument("--github-output", action="store_true")
    applicability.add_argument("--format", choices=("text", "json"), default="json")
    recovery_route = subparsers.add_parser(
        "controller-recovery-route",
        help="Derive non-authoritative exact-main builder routing from recovery custody.",
    )
    recovery_route.add_argument("--repo-root", type=Path, default=Path.cwd())
    recovery_route.add_argument("--output", type=Path)
    recovery_route.add_argument("--github-output", action="store_true")
    recovery_route.add_argument("--format", choices=("text", "json"), default="json")
    pin = subparsers.add_parser(
        "pin-authority", help="Derive exact workflow authority pins from Git."
    )
    pin.add_argument("--repo-root", type=Path, default=Path.cwd())
    pin.add_argument(
        "--authority", type=Path, default=Path("governance/ci-authority.yml")
    )
    pin.add_argument("--definition-commit", required=True)
    pin.add_argument(
        "--repository",
        help="Resolve every workflow ID from this exact provider repository.",
    )
    pin.add_argument(
        "--workflow",
        action="append",
        help="Registry reference to pin; omit to derive every registered workflow.",
    )
    pin_mode = pin.add_mutually_exclusive_group(required=True)
    pin_mode.add_argument("--check", action="store_true")
    pin_mode.add_argument("--apply", action="store_true")
    pin.add_argument("--format", choices=("text", "json"), default="text")
    sync = subparsers.add_parser(
        "sync-self-controller",
        help="Project one mechanically compiled self-controller pin.",
    )
    sync.add_argument("--repo-root", type=Path, default=Path.cwd())
    sync.add_argument("--pin", type=Path, required=True)
    sync.add_argument(
        "--confirmation",
        type=Path,
        help="Provider-compiled installation proof; omit while rotation is pending.",
    )
    sync_mode = sync.add_mutually_exclusive_group(required=True)
    sync_mode.add_argument("--check", action="store_true")
    sync_mode.add_argument("--apply", action="store_true")
    sync.add_argument("--format", choices=("text", "json"), default="text")
    return parser


def _print(payload: Mapping[str, object], output_format: str) -> None:
    if output_format == "json":
        print(json.dumps(payload, sort_keys=True))
    else:
        for key, value in payload.items():
            print(f"{key}: {value}")


def main(
    argv: list[str] | None=None,
    *,
    provider_settings: GitHubProviderSettings | None=None,
) -> None:
    argv = cli_arguments(argv)
    provider_settings = _default_github_provider_settings() if provider_settings is None else provider_settings
    args = _parser().parse_args(argv)
    try:
        if args.operation == "graph":
            run_graph_command(args)
            return
        if args.operation == "automation":
            if args.automation_operation == "validate":
                registry = load_automation_registry(args.repo_root)
                _print(
                    {
                        "status": "valid",
                        "repository": registry["repository"]["full_name"],
                        "active_producers": sum(
                            item["activation_state"] == "active"
                            for item in registry["producers"]
                        ),
                    },
                    args.format,
                )
                return
            token = provider_settings.token()
            dependabot_result = adopt_dependabot(
                GitHubAPI(token=token),
                repo_root=args.repo_root,
                repository=args.repository,
                apply=args.apply,
            )
            _print(dependabot_result.as_dict(), args.format)
            if args.check and dependabot_result.status != "clean":
                raise SystemExit(1)
            return
        if args.operation == "adopt":
            if args.provider == "trusted-controller":
                controller_adoption_result = adopt_trusted_controller(
                    args.repo_root, config=args.config, apply=args.apply
                )
                _print(controller_adoption_result.as_dict(), args.format)
                if args.check and controller_adoption_result.status != "clean":
                    raise SystemExit(1)
                return
            graph_path = args.repo_root / "governance/ci-graph.yml"
            legacy_values = (args.candidate_label, args.trusted_label, args.producer_arg)
            if graph_path.is_file() and not any(legacy_values):
                protection = None
                if args.repository:
                    protection = project_ordinary_protection(
                        GitHubAPI(token=provider_settings.token()),
                        repo_root=args.repo_root,
                        repository=args.repository,
                        apply=False,
                    )
                graph_result = apply_ci_graph(args.repo_root) if args.apply else check_ci_graph(args.repo_root)
                if args.apply and protection is not None:
                    protection = apply_ordinary_protection_projection(
                        repo_root=args.repo_root,
                        projection=protection,
                    )
                changed_paths = set(graph_result.changed_paths)
                if protection is not None:
                    changed_paths.update(protection.changed_paths)
                status = (
                    "clean"
                    if graph_result.status == "clean"
                    and (protection is None or protection.status == "clean")
                    else ("changed" if args.apply else "actionable")
                )
                _print(
                    {"status": status, "changed_paths": sorted(changed_paths)},
                    args.format,
                )
                if args.check and status != "clean":
                    raise SystemExit(1)
                return
            if not all(legacy_values):
                raise CIGraphError(
                    "legacy GitHub adoption requires candidate labels, trusted labels, and producer argv; graph adoption requires governance/ci-graph.yml"
                )
            desired = render_github_adoption(
                default_branch=args.default_branch,
                candidate_labels=tuple(args.candidate_label or ()),
                trusted_labels=tuple(args.trusted_label or ()),
                producer_argv=tuple(args.producer_arg or ()),
            )
            github_adoption_result = (
                apply_github_adoption(args.repo_root.resolve(), desired=desired)
                if args.apply
                else plan_github_adoption(args.repo_root.resolve(), desired=desired)
            )
            _print(
                {"status": github_adoption_result.status, "changed_paths": list(github_adoption_result.changed_paths)},
                args.format,
            )
            return
        if args.operation == "runtime-check":
            contract_path = args.contract
            if not contract_path.is_absolute():
                contract_path = args.repo_root / contract_path
            report = check_runtime_capacity(
                args.repo_root.resolve(),
                load_runtime_contract(contract_path),
                owned_containers=args.owned_containers,
            )
            _print(report.as_dict(), args.format)
            return
        if args.operation == "project-python":
            print(
                ensure_local_project_python(
                    args.repo_root, Path(sys.executable)
                ).absolute()
            )
            return
        if args.operation == "prospective-train":
            project_python = ensure_local_project_python(
                args.repo_root, Path(sys.executable), requested=args.python
            )
            canonical = canonical_prospective_inputs(
                args.repo_root, remote=args.remote
            )
            supplied = {
                "semantic_intent": args.intent,
                "evaluation_target": args.target,
                "subject_commit": args.subject_commit,
                "subject_tree": args.subject_tree,
            }
            for key, value in supplied.items():
                if value is not None and value != canonical[key]:
                    raise ProspectiveValidationError(
                        f"prospective {key} assertion differs from canonical state"
                    )
            provider_api = None
            if args.repository is not None:
                from .ci_github_controller import environment_api

                provider_api = environment_api()
            with released_native_membership(
                args.repo_root.resolve(), assets_root=args.release_assets,
                template_root=args.release_template, provider_settings=provider_settings,
            ):
                train_result = run_prospective_train(
                    args.repo_root,
                    semantic_intent=str(canonical["semantic_intent"]),
                    evaluation_target=canonical["evaluation_target"],
                    subject_commit=str(canonical["subject_commit"]),
                    subject_tree=str(canonical["subject_tree"]),
                    remote=args.remote,
                    python_executable=project_python,
                    repository=args.repository,
                    provider_api=provider_api,
                    progress_sink=lambda event: print(
                        json.dumps(event, sort_keys=True), file=sys.stderr, flush=True
                    ),
                )
            _print(train_result, args.format)
            return
        if args.operation == "qualify-release":
            interpreters: dict[str, Path] = {}
            for raw in args.adopter_python:
                repository, separator, path = raw.partition("=")
                if not separator or not repository or not path or repository in interpreters:
                    raise ReleaseQualificationError(
                        "--adopter-python requires unique OWNER/REPO=PATH values"
                    )
                interpreters[repository] = Path(path)
            producer = {
                "kind": "local",
                "id": "bcf-release-compatibility",
            }
            qualification_result = qualify_release(
                args.repo_root,
                repository=args.repository,
                release_assets=args.release_assets,
                release_build_manifest=args.release_build_manifest,
                adopter_roots=tuple(args.adopter_root),
                adopter_pythons=interpreters,
                producer=producer,
                output=args.output,
            )
            _print(qualification_result, args.format)
            return
        if args.operation == "submit":
            from .ci_github_controller import environment_api

            project_python = ensure_local_project_python(
                args.repo_root, Path(sys.executable), requested=args.python
            )
            submission_result = submit_candidate(
                args.repo_root,
                semantic_intent=args.intent,
                python_executable=project_python,
                provider_api=environment_api(),
                remote=args.remote,
            )
            _print(submission_result, args.format)
            if submission_result.get("status") == ROOT_RESTORATION_REVIEW_REQUIRED:
                raise SystemExit(3)
            return
        if args.operation == "controller-applicability":
            applicability_result = classify_trusted_controller_applicability(
                args.repo_root.resolve(), target_commit=args.target_commit
            ).as_dict()
            if args.github_output:
                github_output(applicability_result, path=github_output_path())
            _print(applicability_result, args.format)
            return
        if args.operation == "controller-recovery-route":
            recovery_result = recovery_builder_route(
                args.repo_root.resolve(), output=args.output
            )
            if args.github_output:
                github_output(recovery_result, path=github_output_path())
            _print(recovery_result, args.format)
            return
        if args.operation == "pin-authority":
            workflows = validate_ci_graph(args.repo_root).workflows
            workflow_paths = {
                str(workflow["id"]): str(workflow["path"])
                for workflow in workflows
            }
            workflow_ids = None
            if args.repository:
                from .ci_github_controller import environment_api

                workflow_ids = provider_workflow_ids(
                    environment_api(),
                    args.repository,
                    projected_workflow_paths(
                        args.repo_root,
                        authority_path=args.authority,
                        workflow_paths=workflow_paths,
                    ),
                )
            authority_result = pin_workflow_authority(
                args.repo_root,
                authority_path=args.authority,
                definition_commit=args.definition_commit,
                references=tuple(args.workflow or ()),
                workflow_paths=workflow_paths,
                workflow_ids=workflow_ids,
                apply=args.apply,
            )
            _print(authority_result.as_dict(), args.format)
            if args.check and authority_result.status != "clean":
                raise SystemExit(1)
            return
        if args.operation == "sync-self-controller":
            payload = json.loads(args.pin.read_text(encoding="utf-8"))
            value = payload.get("trusted_controller_artifact")
            confirmation = None
            if args.confirmation is not None:
                confirmation_payload = json.loads(
                    args.confirmation.read_text(encoding="utf-8")
                )
                confirmation = confirmation_payload.get(
                    "trusted_controller_installation"
                )
            controller_pin_result = project_self_controller_pin(
                args.repo_root,
                pin=value,
                confirmation=confirmation,
                apply=args.apply,
            )
            _print(controller_pin_result.as_dict(), args.format)
            if args.check and controller_pin_result.status != "clean":
                raise SystemExit(1)
            return
        explicit_command = bool(args.command)
        local_project_python = (
            ensure_local_project_python(
                args.repo_root, Path(sys.executable), requested=args.python
            )
            if args.python is not None or not explicit_command
            else None
        )
        command = _local_pr_command(
            tuple(args.command),
            repo_root=args.repo_root,
            project_python=local_project_python,
        )
        with released_native_membership(
            args.repo_root.resolve(), assets_root=args.release_assets,
            template_root=args.release_template, provider_settings=provider_settings,
        ):
            local_validation_result = run_local_pr_validation(
                args.repo_root.resolve(),
                command=command,
                remote=args.remote,
                project_python=local_project_python,
            )
        if local_validation_result.stdout:
            print(local_validation_result.stdout, end="")
        if local_validation_result.stderr:
            print(local_validation_result.stderr, end="", file=sys.stderr)
        raise SystemExit(local_validation_result.returncode)
    except (
        ArchitectureInventoryError, ReleaseCustodyError, RuntimeCustodyError,
        SourceComponentError,
        CIAuthorityPinError,
        AutomationContractError,
        CIGraphError,
        GitHubControllerError,
        GithubAdoptionError,
        LocalExecutionAdmissionError,
        LocalPRError,
        ProspectiveValidationError,
        ReleaseQualificationError,
        RuntimeCapacityError,
        TrustedControllerCompatibilityError,
    ) as exc:
        raise SystemExit(str(exc)) from exc
