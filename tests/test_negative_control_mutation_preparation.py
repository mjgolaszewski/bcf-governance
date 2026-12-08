from __future__ import annotations

import base64
import subprocess
from pathlib import Path

import pytest
import yaml

from bcf_governance.tooling import governance_evidence, preflight


SOURCE = "VALUE = 'safe'\nOTHER = 'safe'\n"
INVALID_REPLACEMENTS = [
    pytest.param({"replace_base64": "%%%"}, id="invalid-base64"),
    pytest.param({"replace_base64": "/w=="}, id="non-utf8"),
    pytest.param({"replace": "safe"}, id="unchanged-text"),
    pytest.param({"replace_base64": "c2FmZQ=="}, id="unchanged-encoded-text"),
]


def _fixture(repo: Path, replacement: dict[str, str]) -> dict[str, object]:
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / "owner.py").write_text(SOURCE, encoding="utf-8")
    control = {
        "id": "source-change-must-fail",
        "mutation": {"path": "owner.py", "search": "safe", **replacement},
    }
    contracts = repo / "governance/gate-contracts.yml"
    contracts.parent.mkdir()
    contracts.write_text(
        yaml.safe_dump({"gates": {"contract-test": {"negative_controls": [control]}}}),
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    return control


@pytest.mark.parametrize("replacement", INVALID_REPLACEMENTS)
def test_preflight_refuses_invalid_or_ineffective_text_before_execution(
    tmp_path: Path, replacement: dict[str, str],
) -> None:
    repo = tmp_path / "repo"
    _fixture(repo, replacement)
    before = (repo / "owner.py").read_bytes()

    with pytest.raises(preflight.PreflightError, match="source-change-must-fail"):
        preflight._negative_control_targets(repo)

    assert (repo / "owner.py").read_bytes() == before


@pytest.mark.parametrize("replacement", INVALID_REPLACEMENTS)
def test_execution_refuses_invalid_or_ineffective_text_without_writing(
    tmp_path: Path, replacement: dict[str, str],
) -> None:
    repo = tmp_path / "repo"
    control = _fixture(repo, replacement)
    before = (repo / "owner.py").read_bytes()

    assert governance_evidence._apply_negative_control(repo, control) == (False, None)
    assert (repo / "owner.py").read_bytes() == before


@pytest.mark.parametrize(
    "replacement, text",
    [
        ({"replace": "mutant"}, "mutant"),
        ({"replace_base64": base64.b64encode("mūtated".encode()).decode()}, "mūtated"),
    ],
)
def test_admission_and_execution_agree_on_first_occurrence_text_change(
    tmp_path: Path, replacement: dict[str, str], text: str,
) -> None:
    repo = tmp_path / "repo"
    control = _fixture(repo, replacement)

    assert preflight._negative_control_targets(repo) == 1
    assert (repo / "owner.py").read_text(encoding="utf-8") == SOURCE
    assert governance_evidence._apply_negative_control(repo, control) == (True, "owner.py")
    assert (repo / "owner.py").read_text(encoding="utf-8") == SOURCE.replace("safe", text, 1)
