"""Scheduled reference workflow projection; source owner supplies constructors."""
from __future__ import annotations

from collections.abc import Callable
from typing import Any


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
    preflight_command = f"{workflow_id}-preflight"
    commands[preflight_command] = {
        **commands["preflight"],
        "argv": make_preflight_argv([controls_id]),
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
            job_factory(
                controls_id,
                f"{workflow_id}-controls",
                needs=[preflight_id],
                executor={"kind": "gate_group", "gates": scheduled_gates},
                produces=[receipt_artifact],
                consumes=[session_artifact],
                components=[
                    "checkout",
                    "python",
                    "governance-dependencies",
                    "download-evidence",
                    "restore-private-modes",
                ],
            ),
            job_factory(
                f"{workflow_id}-truth",
                f"{workflow_id}-truth",
                needs=[controls_id],
                condition="always",
                executor={"kind": "truth", "command": "truth"},
                produces=[truth_artifact],
                consumes=[receipt_artifact],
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

