"""Canonical private-schema projection and real rendered-loader consumption."""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

import pytest

from bcf_governance.tooling import semantic_authority_contracts as executing_owner
from tests.test_committed_registry_loader import registry_case as registry_case


ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def projection_case(tmp_path, monkeypatch):
    script = ROOT / ".github/scripts/build_pack_manifest.py"
    spec = importlib.util.spec_from_file_location("bounded_private_schema_projection", script)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setattr(sys, "path", list(sys.path))
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(module, "build", lambda _root: {"schema_version": "fixture-metadata"})
    (tmp_path / "schemas").mkdir()
    (tmp_path / "schemas/one.json").write_text('{"type":"object"}\n')
    (tmp_path / "schemas/two.json").write_text('{"type":"string"}\n')
    (tmp_path / "bcf_governance/tooling").mkdir(parents=True)
    (tmp_path / "bcf_governance/tooling/owner.py").write_text("# exact source fixture\n")
    (tmp_path / "bcf_governance/_version.py").write_text('__version__ = "fixture"\n')
    roots = [tmp_path / "template-repo", tmp_path / "bcf_governance/pack/template-repo"]
    for root in roots:
        (root / "scripts/_bcf_runtime").mkdir(parents=True)
        (root / "schemas").mkdir()
        (root / "scripts/_bcf_runtime/owner.py").write_bytes((tmp_path / "bcf_governance/tooling/owner.py").read_bytes())
        (root / "scripts/_bcf_runtime/_version.py").write_bytes((tmp_path / "bcf_governance/_version.py").read_bytes())
        for name in ("one.json", "two.json"):
            (root / "schemas" / name).write_bytes((tmp_path / "schemas" / name).read_bytes())
        (root / ".bcf-pack-manifest.json").write_text(json.dumps(module.build(root), indent=2, sort_keys=True) + "\n")
    return module, tmp_path, roots


@pytest.mark.parametrize("which", [0, 1])
@pytest.mark.parametrize("defect", ["missing", "changed", "extra"])
def test_comparator_refuses_private_schema_population_drift(projection_case, which, defect):
    module, canonical, roots = projection_case
    for root in roots:
        private = root / "scripts/_bcf_runtime/resources/schemas"
        private.mkdir(parents=True)
        for name in ("one.json", "two.json"):
            (private / name).write_bytes((canonical / "schemas" / name).read_bytes())
    private = roots[which] / "scripts/_bcf_runtime/resources/schemas"
    if defect == "missing":
        (private / "one.json").unlink()
    elif defect == "changed":
        (private / "one.json").write_text("false")
    else:
        (private / "extra.json").write_text("{}")
    assert f"{roots[which].relative_to(canonical)} private schemas differ from canonical schemas" in module.check()


def test_canonical_projection_creates_exact_private_schema_population(projection_case, monkeypatch):
    module, canonical, roots = projection_case
    monkeypatch.setattr(sys, "argv", ["build_pack_manifest.py"])
    module.main()
    expected = {p.name: p.read_bytes() for p in (canonical / "schemas").glob("*.json")}
    for root in roots:
        private = root / "scripts/_bcf_runtime/resources/schemas"
        assert {p.name: p.read_bytes() for p in private.glob("*.json")} == expected
    assert module.check() == []


@pytest.mark.parametrize("rendered", ["template-repo", "bcf_governance/pack/template-repo"])
def test_actual_rendered_loader_uses_its_generated_schema_resources(registry_case, tmp_path, rendered):
    """Run after canonical projection; no resolver/module-origin monkeypatch."""
    candidate, _, _, payload, raw = registry_case
    (candidate / "schemas/application-operations.schema.json").write_text("false")
    runtime = (ROOT / rendered / "scripts/_bcf_runtime" if rendered == "template-repo"
               else Path(executing_owner.__file__).resolve().parents[1] / "pack/template-repo/scripts/_bcf_runtime")
    expected_schema = ROOT / "schemas/application-operations.schema.json"
    private_schema = runtime / "resources/schemas/application-operations.schema.json"
    assert private_schema.read_bytes() == expected_schema.read_bytes()
    request = tmp_path / "capture.json"
    request.write_text(json.dumps({"candidate": str(candidate), "raw": raw.decode(),
                                   "sha256": hashlib.sha256(raw).hexdigest()}))
    program = (
        "import sys,json;from pathlib import Path;"
        "runtime=Path(sys.argv[1]).resolve();sys.path.insert(0,str(runtime.parent));"
        "from _bcf_runtime import semantic_authority_contracts as owner;"
        "assert Path(owner.__file__).resolve()==runtime/'semantic_authority_contracts.py';"
        "from _bcf_runtime.ci_github_authority import packaged_repo_root;"
        "assert packaged_repo_root()==runtime/'resources';"
        "data=json.loads(Path(sys.argv[2]).read_text());"
        "value=owner.load_application_operations(Path(data['candidate']),"
        "expected_sha256=data['sha256'],source_bytes=data['raw'].encode());"
        "print(json.dumps(value.raw,sort_keys=True))"
    )
    result = subprocess.run([sys.executable, "-I", "-c", program, str(runtime), str(request)],
                            cwd=tmp_path, capture_output=True, text=True, timeout=30, check=False)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == payload
