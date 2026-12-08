"""Regenerate the explicit content-addressed template pack manifest."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))



GENERATED_PATHS = {
    ".github/workflows/governance.yml",
    "Makefile.fragment",
    "governance-profile.yml",
    "governance/evidence-policy.yml",
    "governance/gate-contracts.yml",
}
PRESERVED_REQUIRED_ARTIFACTS = {"README.md", "LICENSE", "CHANGELOG.md", "Makefile"}


def _sync_tree(source: Path, destination: Path, *, suffixes: set[str]) -> None:
    source_files = {
        path.relative_to(source)
        for path in source.rglob("*")
        if path.is_file()
        and "__pycache__" not in path.parts
        and path.suffix in suffixes
    }
    destination_files = {
        path.relative_to(destination)
        for path in destination.rglob("*")
        if path.is_file()
        and "__pycache__" not in path.parts
        and path.suffix in suffixes
        and path.name != "_version.py"
    }
    for relative in sorted(destination_files - source_files):
        (destination / relative).unlink()
    for relative in sorted(source_files):
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source / relative, target)


def _sync_packaged_template(source: Path, destination: Path) -> None:
    excluded = {Path(".bcf-pack-manifest.json")}
    source_files = {
        path.relative_to(source)
        for path in source.rglob("*")
        if path.is_file()
        and not path.is_symlink()
        and path.relative_to(source) not in excluded
        and "__pycache__" not in path.parts
        and path.suffix != ".pyc"
    }
    destination_files = {
        path.relative_to(destination)
        for path in destination.rglob("*")
        if path.is_file()
        and not path.is_symlink()
        and path.relative_to(destination) not in excluded
        and "__pycache__" not in path.parts
        and path.suffix != ".pyc"
    }
    for relative in sorted(destination_files - source_files):
        (destination / relative).unlink()
    for relative in sorted(source_files):
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source / relative, target)


def _historical_retirements(active: set[str]) -> dict[str, list[str]]:
    """Derive all retired ordinary-adopter bytes from authenticated Git history."""

    relative = "template-repo/.bcf-pack-manifest.json"
    history = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "log", "--format=%H", "--", relative],
        capture_output=True,
        text=True,
        check=False,
    )
    if history.returncode or not history.stdout.split():
        raise RuntimeError("pack retirement history is unavailable")
    observed: dict[str, set[str]] = {}
    for commit in history.stdout.split():
        result = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "show", f"{commit}:{relative}"],
            capture_output=True,
            check=False,
        )
        if result.returncode:
            raise RuntimeError("pack retirement history cannot be read")
        try:
            payload = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            raise RuntimeError("pack retirement history is invalid") from exc
        if not isinstance(payload, dict) or not isinstance(payload.get("files"), dict):
            raise RuntimeError("pack retirement history lacks a file inventory")
        for path, entry in payload["files"].items():
            if (
                isinstance(entry, dict)
                and entry.get("installation_scope", "ordinary_adopter")
                == "ordinary_adopter"
                and isinstance(entry.get("sha256"), str)
            ):
                observed.setdefault(path, set()).add(entry["sha256"])
        for path, digests in payload.get("retired_files", {}).items():
            if isinstance(digests, list):
                observed.setdefault(path, set()).update(
                    digest for digest in digests if isinstance(digest, str)
                )
    return {
        path: sorted(digests)
        for path, digests in sorted(observed.items())
        if path not in active
    }


def build(template_root: Path) -> dict[str, object]:
    from bcf_governance.tooling.pack_installation_scope import self_authority_pack_surfaces

    self_only = self_authority_pack_surfaces(REPO_ROOT)
    files = {
        path.relative_to(template_root).as_posix(): {
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "operation": (
                "merge"
                if path.relative_to(template_root).as_posix() == ".gitignore"
                else "preserve"
                if path.relative_to(template_root).as_posix() in PRESERVED_REQUIRED_ARTIFACTS
                else "generate"
                if path.relative_to(template_root).as_posix() in GENERATED_PATHS
                else "copy"
            ),
            **(
                {"profiles": ["regulated"]}
                if path.relative_to(template_root).as_posix()
                in {
                    "governance/MODEL_RISK_AND_PROVENANCE.md",
                    "governance/HOTFIX_LANE.md",
                }
                else {}
            ),
            **(
                {"installation_scope": "self_authority"}
                if path.relative_to(template_root).as_posix() in self_only
                else {}
            ),
        }
        for path in sorted(template_root.rglob("*"))
        if path.is_file()
        and not path.is_symlink()
        and path.name != ".bcf-pack-manifest.json"
        and "__pycache__" not in path.parts
        and path.suffix != ".pyc"
    }
    retirements = _historical_retirements({
        path for path, entry in files.items()
        if entry.get("installation_scope", "ordinary_adopter") == "ordinary_adopter"
    })
    for path, entry in files.items():
        if entry.get("installation_scope") == "self_authority":
            retirements[path] = sorted({*retirements.get(path, []), str(entry["sha256"])})
    return {
        "schema_version": "2.0",
        "files": files,
        "generated": [
            {"path_template": "plans/phase-{NN}-plan.yml", "operation": "generate"},
            {"path_template": "plans/phase-{NN}-workitems.yml", "operation": "generate"},
            {"path_template": "phases/phase-{NN}-log.yml", "operation": "generate"},
        ],
        "retired_files": retirements,
    }


def _tree_bytes(root: Path, *, suffixes: set[str]) -> dict[Path, bytes]:
    return {
        path.relative_to(root): path.read_bytes()
        for path in root.rglob("*")
        if path.is_file()
        and "__pycache__" not in path.parts
        and path.suffix in suffixes
        and path.name != "_version.py"
    }


def check() -> list[str]:
    """Return every mechanically derivable pack surface that is stale."""

    issues: list[str] = []
    template_root = REPO_ROOT / "template-repo"
    packaged_root = REPO_ROOT / "bcf_governance/pack/template-repo"
    if _tree_bytes(
        REPO_ROOT / "bcf_governance/tooling", suffixes={".py", ".mjs"}
    ) != _tree_bytes(template_root / "scripts/_bcf_runtime", suffixes={".py", ".mjs"}):
        issues.append("template private runtime differs from canonical tooling")
    if _tree_bytes(REPO_ROOT / "schemas", suffixes={".json"}) != _tree_bytes(
        template_root / "schemas", suffixes={".json"}
    ):
        issues.append("template schemas differ from canonical schemas")
    for root in (template_root, packaged_root):
        if _tree_bytes(REPO_ROOT / "schemas", suffixes={".json"}) != _tree_bytes(
            root / "scripts/_bcf_runtime/resources/schemas", suffixes={".json"}
        ):
            issues.append(f"{root.relative_to(REPO_ROOT)} private schemas differ from canonical schemas")
    expected_version = (REPO_ROOT / "bcf_governance/_version.py").read_bytes()
    for root in (template_root, packaged_root):
        if (root / "scripts/_bcf_runtime/_version.py").read_bytes() != expected_version:
            issues.append(f"{root.relative_to(REPO_ROOT)} version projection is stale")
        manifest = root / ".bcf-pack-manifest.json"
        expected_manifest = json.dumps(build(root), indent=2, sort_keys=True) + "\n"
        if manifest.read_text(encoding="utf-8") != expected_manifest:
            issues.append(f"{manifest.relative_to(REPO_ROOT)} is stale")
    template_files = {
        path.relative_to(template_root): path.read_bytes()
        for path in template_root.rglob("*")
        if path.is_file()
        and path.name != ".bcf-pack-manifest.json"
        and "__pycache__" not in path.parts
        and path.suffix != ".pyc"
    }
    packaged_files = {
        path.relative_to(packaged_root): path.read_bytes()
        for path in packaged_root.rglob("*")
        if path.is_file()
        and path.name != ".bcf-pack-manifest.json"
        and "__pycache__" not in path.parts
        and path.suffix != ".pyc"
    }
    if template_files != packaged_files:
        issues.append("packaged template differs from canonical template")
    return issues


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.check:
        issues = check()
        if issues:
            raise SystemExit("; ".join(issues))
        return
    version_source = REPO_ROOT / "bcf_governance/_version.py"
    template_root = REPO_ROOT / "template-repo"
    _sync_tree(
        REPO_ROOT / "bcf_governance/tooling",
        template_root / "scripts/_bcf_runtime",
        suffixes={".py", ".mjs"},
    )
    _sync_tree(REPO_ROOT / "schemas", template_root / "schemas", suffixes={".json"})
    _sync_tree(
        REPO_ROOT / "schemas", template_root / "scripts/_bcf_runtime/resources/schemas",
        suffixes={".json"},
    )
    packaged_root = REPO_ROOT / "bcf_governance/pack/template-repo"
    _sync_packaged_template(template_root, packaged_root)
    for root in (template_root, packaged_root):
        (root / "scripts/_bcf_runtime/_version.py").write_bytes(
            version_source.read_bytes()
        )
        manifest = root / ".bcf-pack-manifest.json"
        manifest.write_text(
            json.dumps(build(root), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )


if __name__ == "__main__":
    main()
