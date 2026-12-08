"""Exact installed dependency inventory and advisory-result primitives."""

from __future__ import annotations

import hashlib
import json
import tomllib
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib import metadata
from pathlib import Path
from typing import Any

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

from .native_archive_subject import native_archive_subject as native_archive_subject
from .native_image_files import native_archive_file_population as native_archive_file_population
from .native_loader_closure import native_archive_loader_closure as native_archive_loader_closure


class DependencyAssuranceError(ValueError):
    """Raised when exact dependency assurance cannot be constructed."""


# Controller-owned program: no import of candidate or project-installed BCF.
_CLOSURE_PROBE = r'''
import hashlib,importlib.metadata as m,json,platform,sys
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
plan=json.loads(sys.argv[1]); installed={}
if plan['requires_python'] is not None and not SpecifierSet(plan['requires_python']).contains(platform.python_version(),prereleases=True): raise ValueError('selected Python violates admitted plan')
for dist in m.distributions():
 name=dist.metadata.get('Name')
 if not isinstance(name,str) or not name: continue
 key=canonicalize_name(name)
 if key in installed: raise ValueError('duplicate installed distribution')
 installed[key]=dist
roots=set(); queue=[]; selected={}; extras={}; edges={}
for raw in plan['requirements']:
 req=Requirement(raw)
 if req.marker is not None and not req.marker.evaluate(): continue
 if req.specifier and not req.specifier.contains(installed[canonicalize_name(req.name)].version,prereleases=True): raise ValueError('installed root violates admitted plan')
 name=canonicalize_name(req.name);roots.add(name);queue.append((name,set(req.extras)))
while queue:
 name,active=queue.pop(); previous=extras.setdefault(name,set())
 if name in selected and active <= previous: continue
 previous.update(active); dist=installed[name];selected[name]=dist;required=set()
 for raw in dist.requires or []:
  req=Requirement(raw)
  if req.marker is not None and not any(req.marker.evaluate({'extra':x}) for x in ({''}|previous)): continue
  if req.specifier and not req.specifier.contains(installed[canonicalize_name(req.name)].version,prereleases=True): raise ValueError('installed dependency violates its declaration')
  child=canonicalize_name(req.name);required.add(child);queue.append((child,set(req.extras)))
 edges[name]=required
components=[{'type':'library','name':name,'version':dist.version,'bom-ref':f'pkg:pypi/{name}@{dist.version}'} for name,dist in sorted(selected.items())]
dependencies=[{'ref':f'pkg:pypi/{name}@{selected[name].version}','dependsOn':[f'pkg:pypi/{child}@{selected[child].version}' for child in sorted(children)]} for name,children in sorted(edges.items())]
inventory={'roots':sorted(roots),'components':components,'dependencies':dependencies}
digest=hashlib.sha256(json.dumps(inventory,sort_keys=True,separators=(',',':')).encode()).hexdigest()
output=json.dumps({'schema_version':'1.0','prefix':sys.prefix,'inventory':inventory,'inventory_sha256':digest},sort_keys=True,separators=(',',':'))
if len(output.encode()) > 1024*1024: raise ValueError('dependency snapshot exceeds bound')
print(output)
'''


def selected_dependency_snapshot(python: Path, plan: object) -> dict[str, Any]:
    """Observe selected-prefix versions/edges, not installed file integrity."""
    import subprocess

    from .python_runtime_selection import interpreter_subprocess_environment

    if (not isinstance(plan, dict) or set(plan) != {
            "requirements", "requires_python", "source_kind", "source_sha256"}
            or not isinstance(plan["requirements"], list) or not plan["requirements"]
            or any(not isinstance(value, str) for value in plan["requirements"])
            or not isinstance(plan["source_kind"], str)
            or plan["requires_python"] is not None and not isinstance(plan["requires_python"], str)
            or not isinstance(plan["source_sha256"], str)
            or len(plan["source_sha256"]) != 64
            or any(char not in "0123456789abcdef" for char in plan["source_sha256"])):
        raise DependencyAssuranceError("admitted dependency plan is unavailable")
    try:
        if len(json.dumps(plan).encode()) > 65536:
            raise ValueError("dependency plan exceeds bound")
        for raw in plan["requirements"]:
            Requirement(raw)
        selected = python.absolute()  # Never resolve the venv launcher to base Python.
        result = subprocess.run(
            [str(selected), "-I", "-c", _CLOSURE_PROBE,
             json.dumps(plan, sort_keys=True, separators=(",", ":"))],
            capture_output=True, text=True, check=False, timeout=30,
            env=interpreter_subprocess_environment(selected),
        )
        if result.returncode or len(result.stdout.encode()) > 1024 * 1024:
            raise ValueError("selected dependency observation failed or exceeded bound")

        def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            value: dict[str, Any] = {}
            for key, item in pairs:
                if key in value:
                    raise ValueError("duplicate observation field")
                value[key] = item
            return value

        def reject(value: str) -> Any:
            raise ValueError("nonfinite observation")

        response = json.loads(result.stdout, object_pairs_hook=unique, parse_constant=reject)
        if (not isinstance(response, dict) or set(response) != {
                "schema_version", "prefix", "inventory", "inventory_sha256"}
                or response["schema_version"] != "1.0"
                or response["prefix"] != str(selected.parent.parent)
                or not isinstance(response["inventory"], dict)):
            raise ValueError("selected dependency prefix or envelope differs")
        inventory = response["inventory"]
        if set(inventory) != {"roots", "components", "dependencies"}:
            raise ValueError("invalid dependency inventory")
        roots, components, dependencies = (inventory[key] for key in ("roots", "components", "dependencies"))
        if (not isinstance(roots, list) or not roots or any(not isinstance(x, str) for x in roots)
                or roots != sorted(set(roots)) or not isinstance(components, list)
                or not isinstance(dependencies, list)):
            raise ValueError("invalid dependency population")
        names: list[str] = []
        refs: list[str] = []
        for component in components:
            if (not isinstance(component, dict) or set(component) != {"type", "name", "version", "bom-ref"}
                    or component["type"] != "library"
                    or any(not isinstance(component[key], str) or not component[key] for key in ("name", "version", "bom-ref"))
                    or canonicalize_name(component["name"]) != component["name"]
                    or component["bom-ref"] != f"pkg:pypi/{component['name']}@{component['version']}"):
                raise ValueError("invalid dependency component")
            names.append(component["name"])
            refs.append(component["bom-ref"])
        if names != sorted(set(names)) or not set(roots) <= set(names) or len(dependencies) != len(refs):
            raise ValueError("invalid dependency closure")
        declared = [Requirement(raw) for raw in plan["requirements"]]
        if (not set(roots) <= {canonicalize_name(req.name) for req in declared}
                or not {canonicalize_name(req.name) for req in declared if req.marker is None} <= set(roots)):
            raise ValueError("dependency roots differ from admitted plan")
        versions = {component["name"]: component["version"] for component in components}
        for requirement in declared:
            name = canonicalize_name(requirement.name)
            if name in roots and requirement.specifier and not requirement.specifier.contains(
                    versions[name], prereleases=True):
                raise ValueError("installed root violates admitted requirement")
        reference_order = {ref: index for index, ref in enumerate(refs)}
        for row, ref in zip(dependencies, refs, strict=True):
            if (not isinstance(row, dict) or set(row) != {"ref", "dependsOn"} or row["ref"] != ref
                    or not isinstance(row["dependsOn"], list)
                    or any(not isinstance(x, str) for x in row["dependsOn"])
                    or not set(row["dependsOn"]) <= set(refs)
                    or row["dependsOn"] != sorted(set(row["dependsOn"]), key=reference_order.__getitem__)):
                raise ValueError("invalid dependency edges")
        digest = hashlib.sha256(json.dumps(inventory, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        if digest != response["inventory_sha256"]:
            raise ValueError("dependency inventory digest differs")
        return {"selected_python": str(selected), **response}
    except (OSError, ValueError, TypeError, KeyError, RecursionError, subprocess.TimeoutExpired) as exc:
        raise DependencyAssuranceError("selected dependency snapshot is unavailable") from exc


@dataclass(frozen=True)
class InstalledDependencyInventory:
    roots: tuple[str, ...]
    components: tuple[dict[str, Any], ...]
    dependencies: tuple[dict[str, Any], ...]
    sha256: str

    def payload(self) -> dict[str, Any]:
        return {
            "roots": list(self.roots),
            "components": list(self.components),
            "dependencies": list(self.dependencies),
        }


def _declared_requirements(repo_root: Path) -> list[Requirement]:
    project = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))
    values: list[str] = []
    values.extend(project.get("build-system", {}).get("requires", []))
    values.extend(project.get("project", {}).get("dependencies", []))
    for requirements in project.get("project", {}).get("optional-dependencies", {}).values():
        values.extend(requirements)
    for raw in (repo_root / "requirements-governance.txt").read_text(encoding="utf-8").splitlines():
        stripped = raw.strip()
        if stripped and not stripped.startswith("#"):
            values.append(stripped)
    try:
        return [Requirement(value) for value in values]
    except Exception as exc:
        raise DependencyAssuranceError(f"declared dependency is malformed: {exc}") from exc


def _installed() -> dict[str, metadata.Distribution]:
    result: dict[str, metadata.Distribution] = {}
    for distribution in metadata.distributions():
        name = distribution.metadata.get("Name")
        if isinstance(name, str) and name:
            result[canonicalize_name(name)] = distribution
    return result


def _requirement_applies(requirement: Requirement, active_extras: set[str]) -> bool:
    if requirement.marker is None:
        return True
    return any(
        requirement.marker.evaluate({"extra": extra})
        for extra in ({""} | active_extras)
    )


def collect_installed_inventory(repo_root: Path) -> InstalledDependencyInventory:
    """Derive the exact installed closure of every declared build/runtime root."""

    installed = _installed()
    queue: list[tuple[str, set[str]]] = []
    roots: set[str] = set()
    for requirement in _declared_requirements(repo_root):
        name: str = canonicalize_name(requirement.name)
        roots.add(name)
        queue.append((name, set(requirement.extras)))
    selected: dict[str, metadata.Distribution] = {}
    extras_by_name: dict[str, set[str]] = {}
    edges: dict[str, set[str]] = {}
    while queue:
        name, extras = queue.pop()
        previous = extras_by_name.setdefault(name, set())
        if name in selected and extras <= previous:
            continue
        previous.update(extras)
        distribution = installed.get(name)
        if distribution is None:
            raise DependencyAssuranceError(f"declared dependency is not installed: {name}")
        selected[name] = distribution
        required: set[str] = set()
        for raw in distribution.requires or []:
            requirement = Requirement(raw)
            if not _requirement_applies(requirement, previous):
                continue
            dependency = canonicalize_name(requirement.name)
            required.add(dependency)
            queue.append((dependency, set(requirement.extras)))
        edges[name] = required
    components = tuple(
        {
            "type": "library",
            "name": name,
            "version": distribution.version,
            "bom-ref": f"pkg:pypi/{name}@{distribution.version}",
        }
        for name, distribution in sorted(selected.items())
    )
    dependencies = tuple(
        {
            "ref": f"pkg:pypi/{name}@{selected[name].version}",
            "dependsOn": [
                f"pkg:pypi/{dependency}@{selected[dependency].version}"
                for dependency in sorted(required)
                if dependency in selected
            ],
        }
        for name, required in sorted(edges.items())
    )
    payload = {
        "roots": sorted(roots),
        "components": components,
        "dependencies": dependencies,
    }
    digest = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    return InstalledDependencyInventory(
        roots=tuple(sorted(roots)),
        components=components,
        dependencies=dependencies,
        sha256=digest,
    )


def write_frozen_requirements(
    inventory: InstalledDependencyInventory, output: Path
) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        "".join(
            f"{component['name']}=={component['version']}\n"
            for component in inventory.components
        ),
        encoding="utf-8",
    )


def audit_envelope(
    *,
    inventory: InstalledDependencyInventory,
    scanner_version: str,
    service: str,
    returncode: int,
    raw: dict[str, Any] | None,
    diagnostic: str,
) -> dict[str, Any]:
    """Classify one complete scanner result; ambiguity never becomes clean."""

    dependencies = raw.get("dependencies") if isinstance(raw, dict) else None
    if returncode not in {0, 1} or not isinstance(dependencies, list):
        status = "scanner_failure"
        findings: list[dict[str, Any]] = []
    else:
        findings = [
            {"name": item.get("name"), "version": item.get("version"), "vulnerabilities": vulns}
            for item in dependencies
            if isinstance(item, dict)
            and isinstance((vulns := item.get("vulns")), list)
            and vulns
        ]
        status = "vulnerable" if findings or returncode == 1 else "clean"
        if (status == "clean") != (returncode == 0):
            status = "scanner_failure"
    raw_digest = hashlib.sha256(
        json.dumps(raw, sort_keys=True, separators=(",", ":")).encode()
        if raw is not None
        else b""
    ).hexdigest()
    return {
        "kind": "dependency_advisory_observation",
        "schema_version": "1.0",
        "status": status,
        "scanner": {"name": "pip-audit", "version": scanner_version},
        "advisory_source": {"service": service, "observed_at": datetime.now(UTC).isoformat()},
        "inventory_sha256": inventory.sha256,
        "inventory_component_count": len(inventory.components),
        "raw_result_sha256": raw_digest,
        "raw_result": raw,
        "findings": findings,
        "diagnostic": diagnostic,
    }


def cyclonedx_sbom(inventory: InstalledDependencyInventory) -> dict[str, Any]:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {"properties": [{"name": "bcf:inventory_sha256", "value": inventory.sha256}]},
        "components": list(inventory.components),
        "dependencies": list(inventory.dependencies),
    }


def _native_scan_json(raw: bytes) -> dict[str, Any]:
    """Decode one unambiguous JSON document without accepting hidden fields."""
    def mapping(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate native scan JSON field")
            result[key] = value
        return result
    value = json.loads(raw, object_pairs_hook=mapping,
                       parse_constant=lambda value: (_ for _ in ()).throw(ValueError("nonfinite native JSON")))
    if not isinstance(value, dict):
        raise ValueError("native scan JSON must be an object")
    return value
