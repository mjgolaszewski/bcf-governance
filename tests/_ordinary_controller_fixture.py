"""Synthetic ordinary-controller state for tests; never provider custody evidence."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml


def seed_ordinary_controller_fixture(policy_path: Path) -> dict[str, Any]:
    """Keep an ordinary test scenario independent of the checkout lifecycle."""
    raw = policy_path.read_text(encoding="utf-8")
    policy: dict[str, Any] = yaml.safe_load(raw)
    security = policy["runner_security"]
    security.pop("trusted_controller_recovery_reentry", None)
    pin = security["trusted_controller_artifact"]
    installation = security["trusted_controller_installation"]
    installation.update(
        installed_commit_sha=pin["BCF_BOOTSTRAP_COMMIT_SHA"],
        subject_commit_sha=pin["BCF_BOOTSTRAP_COMMIT_SHA"],
        subject_tree_sha=pin["BCF_BOOTSTRAP_TREE_SHA"],
    )
    flow = yaml.safe_dump(
        installation, sort_keys=False, default_flow_style=True, width=1000
    ).strip()
    assert sum(line.startswith("  trusted_controller_installation:") for line in raw.splitlines()) == 1
    lines = [
        "  trusted_controller_installation: " + flow
        if line.startswith("  trusted_controller_installation:") else line
        for line in raw.splitlines()
        if not line.startswith("  trusted_controller_recovery_reentry:")
    ]
    policy_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return policy
