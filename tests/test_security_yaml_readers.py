import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from bcf_governance.tooling.ci_graph_yaml import GraphYAMLError, load_yaml_bytes
from bcf_governance.tooling.preflight import PreflightError, _yaml_syntax_loader
from bcf_governance.tooling.semantic_yaml import SemanticYAMLError, load_unique_mapping


@pytest.mark.parametrize("reader", ["graph", "semantic", "preflight", "compose"])
@pytest.mark.parametrize("raw", [
    b'payload: !!python/object/apply:builtins.str ["unsafe-construction"]\n',
    b'payload: first\npayload: second\n',
])
def test_each_maintained_yaml_boundary_refuses_unsafe_tags_and_duplicate_keys(tmp_path, reader, raw):
    path = tmp_path / "input.yml"
    path.write_bytes(raw)
    with pytest.raises((yaml.YAMLError, GraphYAMLError, SemanticYAMLError, PreflightError)):
        if reader == "graph":
            load_yaml_bytes(raw, source="security-control")
        elif reader == "semantic":
            load_unique_mapping(path)
        else:
            loader = _yaml_syntax_loader("compose.yml" if reader == "compose" else "ordinary.yml")(raw)
            try:
                loader.get_single_data()
            finally:
                loader.dispose()


def test_graph_loader_keeps_yaml12_on_key_and_safe_booleans():
    assert load_yaml_bytes(b'on: {enabled: true, disabled: false}\n', source="workflow") == {
        "on": {"enabled": True, "disabled": False},
    }


@pytest.mark.parametrize("text, expected", [
    ("name: safe\n", {"name": "safe"}),
    ("name: first\nname: second\n", None),
    ('payload: !!python/object/apply:builtins.str ["unsafe"]\n', None),
    ("name: first\n---\nname: second\n", None),
])
def test_semantic_safe_loader_disposes_on_success_and_refusal(monkeypatch, text, expected):
    from bcf_governance.tooling import semantic_yaml

    disposed = []
    original = semantic_yaml._UniqueKeyLoader.dispose

    def dispose(loader):
        disposed.append(loader)
        original(loader)

    monkeypatch.setattr(semantic_yaml._UniqueKeyLoader, "dispose", dispose)
    if expected is None:
        with pytest.raises(SemanticYAMLError):
            semantic_yaml.load_unique_yaml_text(text)
    else:
        assert semantic_yaml.load_unique_yaml_text(text) == expected
    assert len(disposed) == 1


def test_semantic_safe_loader_passes_native_bandit_without_suppression():
    root = Path(__file__).resolve().parents[1]
    scan = subprocess.run(
        [sys.executable, "-m", "bandit", "-ll", "-f", "json", "-q",
         "bcf_governance/tooling/semantic_yaml.py"],
        cwd=root, capture_output=True, text=True, timeout=30, check=False,
    )
    report = json.loads(scan.stdout)
    assert scan.returncode == 0, report["results"]
    assert report["results"] == []
    assert report["errors"] == []
