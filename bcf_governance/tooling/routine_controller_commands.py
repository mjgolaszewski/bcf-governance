"""CLI adapter for provider-authenticated routine controller rotation."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .ci_github_bundle import write_exclusive
from .ci_github_cli_io import (
    github_output,
    github_output_path,
    required_environment,
)
from .ci_github_controller import environment_api
from .controller_custody import _controller_validity_horizon
from .routine_controller_materialization import materialize_transition_authorization
from .routine_controller_provider import (
    advance_provider_transition,
    authorize_transition,
    dispatch_post_rotation_certification,
    resolve_effective_controller,
)
from .routine_controller_rotation import run_rotation_command


def run_controller_rotation_command(argv: list[str]) -> None:
    """Run the legacy validators or the dormant provider-backed commands."""

    if argv and argv[0] in {"verify", "derive-id"}:
        run_rotation_command(argv)
        return
    parser = argparse.ArgumentParser(
        description="BCF provider-backed controller rotation."
    )
    operations = parser.add_subparsers(dest="operation", required=True)
    authorize = operations.add_parser("authorize")
    authorize.add_argument("--repository", required=True)
    authorize.add_argument("--admission-run-id", required=True)
    authorize.add_argument("--admission-run-attempt", required=True)
    authorize.add_argument("--artifact-dir", type=Path, required=True)
    authorize.add_argument("--output", type=Path, required=True)
    materialize = operations.add_parser("materialize-authorization")
    materialize.add_argument("--repository", required=True)
    materialize.add_argument("--decision", type=Path, required=True)
    materialize.add_argument("--artifact-dir", type=Path, required=True)
    materialize.add_argument("--output", type=Path, required=True)
    advance = operations.add_parser("advance")
    advance.add_argument("--repository", required=True)
    advance.add_argument("--receipt", type=Path, required=True)
    advance.add_argument(
        "--stage", choices=("bootstrap", "probe", "promotion"), required=True
    )
    advance.add_argument("--rotation-run-id", required=True)
    advance.add_argument("--rotation-run-attempt", required=True)
    advance.add_argument("--output", type=Path, required=True)
    resolve = operations.add_parser("resolve")
    resolve.add_argument("--repository", required=True)
    resolve.add_argument("--valid-through", help="Require controller inputs to outlive this timezone-qualified ISO-8601 horizon")
    dispatch = operations.add_parser("dispatch-certification")
    dispatch.add_argument("--repository", required=True)
    dispatch.add_argument("--rotation-run-id", required=True)
    dispatch.add_argument("--rotation-run-attempt", required=True)
    project = operations.add_parser("project-custody")
    project.add_argument("--repository", required=True)
    project.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.operation == "resolve" and args.valid_through is not None:
        _controller_validity_horizon(args.valid_through)
    api = environment_api()
    output_path = github_output_path()
    if args.operation == "authorize":
        result = authorize_transition(
            api,
            repository=args.repository,
            admission_run_id=args.admission_run_id,
            admission_run_attempt=args.admission_run_attempt,
            artifact_dir=args.artifact_dir,
        )
        outputs = {
            "applicable": str(result["applicable"]).lower(),
            "decision": result["decision"],
            "transition_class": result["transition_class"],
        }
        write_exclusive(args.output, result)
        if not result["applicable"]:
            outputs["reason"] = result["reason"]
            if result["decision"] == "alternate_lane_required":
                outputs["alternate_lane"] = result["alternate_lane"]["id"]
    elif args.operation == "materialize-authorization":
        payload = json.loads(args.decision.read_text(encoding="utf-8"))
        result = materialize_transition_authorization(
            api,
            repository=args.repository,
            decision=payload,
            artifact_dir=args.artifact_dir,
        )
        transition = result["transition"]
        write_exclusive(args.output, transition)
        outputs = {
            "applicable": "true",
            "reason": result["reason"],
            "decision": result["decision"],
            "transition_class": result["transition_class"],
            "transition_id": transition["transition_id"],
            **{
                f"target_{key}": str(value)
                for key, value in transition["artifact"].items()
            },
        }
    elif args.operation == "advance":
        payload = json.loads(args.receipt.read_text(encoding="utf-8"))
        result = advance_provider_transition(
            api,
            repository=args.repository,
            receipt=payload,
            stage=args.stage,
            rotation_run_id=args.rotation_run_id,
            rotation_run_attempt=args.rotation_run_attempt,
        )
        write_exclusive(args.output, result)
        outputs = {
            "transition_id": result["transition_id"],
            "state": result["state"],
        }
    elif args.operation == "resolve":
        if args.valid_through is None:
            result = resolve_effective_controller(api, repository=args.repository)
        else:
            result = resolve_effective_controller(api, repository=args.repository, valid_through=args.valid_through)
        outputs = {
            "controller_source": result["source"],
            **{key: str(value) for key, value in result["pin"].items()},
        }
    elif args.operation == "project-custody":
        from .routine_controller_provider import (
            project_effective_controller_custody_observation,
        )

        result = project_effective_controller_custody_observation(
            api, repository=args.repository
        )
        write_exclusive(args.output, result)
        outputs = {"controller_commit_sha": result["controller"]["commit_sha"]}
    else:
        result = dispatch_post_rotation_certification(
            api,
            repository=args.repository,
            callback_run_id=required_environment("GITHUB_RUN_ID"),
            callback_run_attempt=required_environment("GITHUB_RUN_ATTEMPT"),
            rotation_run_id=args.rotation_run_id,
            rotation_run_attempt=args.rotation_run_attempt,
        )
        outputs = result
    github_output(outputs, path=output_path)
    print(json.dumps(result, sort_keys=True))
