"""Scheduled reference workflow projection; source owner supplies constructors."""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from .ci_graph_builders import CANDIDATE_JOB_TIMEOUT_MINUTES
from .ci_graph_timeouts import (
    LEGACY_GATE_TIMEOUT_SECONDS,
    REFERENCE_GATE_HEADROOM_SECONDS,
    partition_gate_body_bounds,
)


def build_scheduled_reference_workflow(
    workflow_id: str,
    path: str,
    display_name: str,
    cron: str,
    scheduled_gates: list[str],
    *,
    artifacts: dict[str, Any],
    commands: dict[str, Any],
    make_preflight_argv: Callable[[list[str]], list[str]],
    job_factory: Callable[..., dict[str, Any]],
) -> dict[str, Any]:
    session_artifact = f"{workflow_id}-session"
    receipt_artifact = f"{workflow_id}-receipts"
    truth_artifact = f"{workflow_id}-truth"
    artifacts.update(
        {
            session_artifact: {
                "path": ".artifacts/bcf/sessions",
                "kind": "session",
                "scope": "run-attempt",
                "retention_days": 30,
            },
            receipt_artifact: {
                "path": ".artifacts/bcf/sessions",
                "kind": "lane-input",
                "scope": "run-attempt",
                "retention_days": 30,
            },
            truth_artifact: {
                "path": ".artifacts/bcf/truth-report.json",
                "kind": "terminal",
                "scope": "run-attempt",
                "retention_days": 30,
            },
        }
    )
    preflight_id = f"{workflow_id}-preflight"
    controls_id = f"{workflow_id}-controls"
    parts = partition_gate_body_bounds(
        [(gate, LEGACY_GATE_TIMEOUT_SECONDS) for gate in scheduled_gates],
        available_seconds=CANDIDATE_JOB_TIMEOUT_MINUTES * 60,
        headroom_seconds=REFERENCE_GATE_HEADROOM_SECONDS,
    )
    producer_ids = [controls_id if index == 0 else f"{controls_id}-part-{index + 1}"
                    for index in range(len(parts))]
    control_jobs = []
    receipt_artifacts = []
    previous = preflight_id
    for index, part in enumerate(parts):
        artifact = receipt_artifact if index == 0 else f"{receipt_artifact}-part-{index + 1}"
        artifacts[artifact] = dict(artifacts[receipt_artifact])
        receipt_artifacts.append(artifact)
        control_jobs.append(job_factory(
            producer_ids[index], producer_ids[index], needs=[previous],
            executor={"kind": "gate_group", "gates": part},
            produces=[artifact], consumes=[session_artifact],
            components=["checkout", "python", "governance-dependencies",
                        "download-evidence", "restore-private-modes"],
        ))
        previous = producer_ids[index]
    preflight_command = f"{workflow_id}-preflight"
    commands[preflight_command] = {
        **commands["preflight"],
        "argv": make_preflight_argv(producer_ids),
    }
    return {
        "id": workflow_id,
        "path": path,
        "display_name": display_name,
        "role": "scheduled",
        "events": [
            {"type": "schedule", "cron": [cron]},
            {"type": "workflow_dispatch"},
        ],
        "permissions": {"contents": "read"},
        "jobs": [
            job_factory(
                preflight_id,
                f"{workflow_id}-cheap-preflight",
                executor={"kind": "command", "command": preflight_command},
                produces=[session_artifact],
            ),
            *control_jobs,
            job_factory(
                f"{workflow_id}-truth",
                f"{workflow_id}-truth",
                needs=producer_ids,
                condition="always",
                executor={"kind": "truth", "command": "truth"},
                produces=[truth_artifact],
                consumes=receipt_artifacts,
                components=[
                    "checkout",
                    "python",
                    "governance-dependencies",
                    "download-evidence",
                    "restore-private-modes",
                ],
            ),
        ],
    }

