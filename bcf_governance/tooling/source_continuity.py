"""Boundary-specific source ownership decisions, without retirement authority."""
from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .source_continuity_inventory import (
    discover_sources,
    observe_copy,
    repository_identity_matches,
)
from .source_work_lineage import evaluate_work_lineage, validate_lineage_metadata

_MAX_REGISTRY_BYTES = 8 * 1024**2


def _read_registry_snapshot(path: Path) -> tuple[bytes, tuple[int, ...]]:
    """Use the existing bounded regular-file admission pattern for both observations."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > _MAX_REGISTRY_BYTES:
            raise ValueError("registry_requires_bounded_regular_file")
        raw = stream.read(_MAX_REGISTRY_BYTES + 1)
        after = os.fstat(stream.fileno())
    fields = ("st_dev", "st_ino", "st_uid", "st_gid", "st_mode", "st_nlink",
              "st_size", "st_mtime_ns", "st_ctime_ns")
    identity = tuple(getattr(before, field) for field in fields)
    if (len(raw) > _MAX_REGISTRY_BYTES or len(raw) != before.st_size
            or any(tuple(getattr(value, field) for field in fields) != identity
                   for value in (after, path.lstat()))):
        raise ValueError("registry_changed_during_admission")
    return raw, identity


def _registry_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_registry_key")
        result[key] = value
    return result


def _strings(value: object) -> list[str]:
    if type(value) is not list or not value or any(type(x) is not str or not x.strip() for x in value):
        raise ValueError("nonempty_string_list_required")
    return value


def _absolute(value: object) -> Path:
    if type(value) is not str or not Path(value).is_absolute():
        raise ValueError("absolute_source_path_required")
    try:
        return Path(value).resolve()
    except RuntimeError as exc:
        raise ValueError("cyclic_source_path") from exc


def _registry(value: object) -> dict[str, Any]:
    fields = {"version", "repository", "discovery_roots", "project_directories",
              "source_directories", "copies", "refs"}
    if (type(value) is not dict or type(value.get("version")) is not str
            or value["version"] not in {"1.0", "1.1"}):
        raise ValueError("registry_shape_or_version")
    if value["version"] == "1.1":
        fields.add("workstreams")
    if set(value) != fields:
        raise ValueError("registry_shape_or_version")
    repository = value["repository"]
    if type(repository) is not str or not repository.strip():
        raise ValueError("repository_required")
    parsed = urlsplit(repository)
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("repository_credentials_or_query")
    roots = [_absolute(x) for x in _strings(value["discovery_roots"])]
    for key in ("project_directories", "source_directories"):
        for item in _strings(value[key]):
            path = Path(item)
            if path.is_absolute() or ".." in path.parts or item in {".", ""}:
                raise ValueError("unsafe_source_directory")
            if key == "project_directories" and len(path.parts) != 1:
                raise ValueError("project_marker_must_be_one_directory")
    if type(value["copies"]) is not list or not value["copies"] or type(value["refs"]) is not list:
        raise ValueError("copy_and_ref_inventory_required")
    copies: dict[Path, dict[str, str]] = {}
    for entry in value["copies"]:
        if type(entry) is not dict or set(entry) != {
            "path", "owner", "purpose", "retirement_boundary", "state"
        } or any(type(x) is not str or not x.strip() for x in entry.values()):
            raise ValueError("copy_shape")
        path = _absolute(entry["path"])
        if path in copies or entry["state"] not in {"development", "validation", "deferred"}:
            raise ValueError("duplicate_copy_or_invalid_state")
        copies[path] = entry
    refs: dict[tuple[str, str], dict[str, str]] = {}
    for entry in value["refs"]:
        if type(entry) is not dict or set(entry) != {
            "common_dir", "ref", "owner", "purpose", "retirement_boundary"
        } or any(type(x) is not str or not x.strip() for x in entry.values()):
            raise ValueError("ref_shape")
        ref_key = (str(_absolute(entry["common_dir"])), entry["ref"])
        if not entry["ref"].startswith("refs/") or ref_key in refs:
            raise ValueError("duplicate_or_invalid_ref")
        refs[ref_key] = entry
    return {**value, "roots": roots, "copy_map": copies, "ref_map": refs}


def source_continuity_decision(repo_root: Path, registry_path: Path, *,
                               boundary: str, owner: str) -> dict[str, Any]:
    """Decide this owner's requested boundary; do not certify peer work or deletion."""
    report: dict[str, Any] = {
        "schema_version": "1.0", "boundary": boundary, "selected_owner": owner,
        "ready": False, "complete_workspace_reconciliation": False,
        "deletion_authority": False, "authority": False,
        "work_lineage_available": False, "source_conservation_verified": False,
        "copies": [], "problems": [], "warnings": [],
        "scope": "Explicit local query, not automatic preflight, provider proof or retirement permission",
    }
    problems: list[dict[str, str]] = report["problems"]
    warnings: list[dict[str, str]] = report["warnings"]
    if boundary not in {"development", "checkpoint", "retirement"} or not owner.strip():
        problems.append({"kind": "invalid_boundary_or_owner"})
        return report
    root = repo_root.resolve()
    try:
        raw, registry_identity = _read_registry_snapshot(registry_path)
        registry = _registry(json.loads(raw, object_pairs_hook=_registry_pairs))
        report["registry_sha256"] = hashlib.sha256(raw).hexdigest()
        report["registry_version"] = registry["version"]
    except (OSError, ValueError, UnicodeError, RecursionError) as exc:
        problems.append({"kind": "invalid_registry", "reason": type(exc).__name__})
        return report
    if registry["version"] == "1.1":
        report["work_lineage_available"] = True
        problems.extend(validate_lineage_metadata(registry["workstreams"], owner))
        if problems:
            return report
    declared = registry["copy_map"]
    selected = declared.get(root)
    if selected is None:
        problems.append({"kind": "selected_copy_unregistered", "path": str(root)})
    elif selected["owner"] != owner:
        problems.append({"kind": "selected_owner_mismatch", "path": str(root)})
    if not any(root == path or path in root.parents for path in registry["roots"]):
        problems.append({"kind": "selected_copy_outside_discovery", "path": str(root)})
    if boundary == "retirement":
        problems.append({"kind": "retirement_authority_absent"})
    if problems:
        return report
    try:
        if not repository_identity_matches(root, registry["repository"]):
            item = {"kind": "repository_identity_mismatch", "path": str(root)}
            (warnings if boundary == "development" else problems).append(item)
            if problems:
                return report
        discovered, discovery_problems = discover_sources(
            registry["roots"], registry["project_directories"], root, registry["repository"]
        )
        for item in discovery_problems:
            path = Path(item["path"])
            peer_owned = any(
                copy_root != root and (entry["owner"] != owner or entry["state"] == "deferred")
                and (path == copy_root or copy_root in path.parents)
                for copy_root, entry in declared.items()
            )
            (warnings if peer_owned else problems).append(item)
    except (OSError, ValueError, UnicodeError) as exc:
        problems.append({"kind": "source_inventory_unavailable", "reason": str(exc)})
        return report
    observed = set(discovered) | set(declared)
    copies: list[dict[str, Any]] = report["copies"]
    branch_owners: dict[tuple[str, str], str] = {}
    for path in sorted(observed):
        registration = declared.get(path)
        if registration is None:
            item = {"kind": "unregistered_copy", "path": str(path)}
            (warnings if boundary == "development" else problems).append(item)
        try:
            fact = observe_copy(path, registry["source_directories"])
        except (OSError, ValueError, UnicodeError) as exc:
            fact = {"path": str(path), "available": False, "error": str(exc)}
        fact["owner"] = registration["owner"] if registration else None
        fact["protected"] = path != root or bool(registration and registration["state"] != "development")
        copies.append(fact)
        if not fact["available"]:
            item = {"kind": "unavailable_source", "path": str(path)}
            # A peer may legitimately keep a private/offline workspace. Never certify or retire it.
            deferred_peer = path != root and registration and (
                registration["owner"] != owner or registration["state"] == "deferred"
            )
            (warnings if deferred_peer else problems).append(item)
        if fact.get("branch") and registration:
            key = (fact["common_dir"], fact["branch"])
            previous = branch_owners.setdefault(key, registration["owner"])
            if previous != registration["owner"]:
                problems.append({"kind": "branch_owner_collision", "path": str(path)})
            registered_ref = registry["ref_map"].get(key)
            if registered_ref and registered_ref["owner"] != registration["owner"]:
                problems.append({"kind": "ref_owner_collision", "path": str(path)})
        if path == root:
            if fact.get("kind") != "git":
                problems.append({"kind": "selected_git_source_unavailable", "path": str(path)})
            if fact.get("dirty") and boundary == "checkpoint":
                problems.append({"kind": "selected_checkout_dirty", "path": str(path)})
    seen_refs: set[tuple[str, str]] = set()
    for fact in copies:
        for ref in fact.get("refs", []):
            name = ref["ref"]
            if name.startswith(("refs/remotes/", "refs/tags/")) or name == "refs/stash":
                continue
            key = (fact["common_dir"], name)
            if key in seen_refs:
                continue
            seen_refs.add(key)
            if key not in branch_owners and key not in registry["ref_map"]:
                item = {"kind": "unowned_ref", "common_dir": key[0], "ref": key[1]}
                (warnings if boundary == "development" else problems).append(item)
    if registry["version"] == "1.1":
        problems.extend(evaluate_work_lineage(registry["workstreams"], copies, root, owner))
    try:
        current_raw, current_identity = _read_registry_snapshot(registry_path)
        if current_raw != raw or current_identity != registry_identity:
            problems.append({"kind": "registry_changed_during_capture"})
    except ValueError:
        problems.append({"kind": "registry_changed_during_capture"})
    except OSError:
        problems.append({"kind": "registry_unavailable_after_capture"})
    report["ready"] = not problems
    report["discovery_exclusions"] = ["environment/cache directory names", "symlink traversal"]
    report["limits"] = [
        "Owned peer dirtiness/history is observational and never certified by this checkpoint",
        "Stash heads are observed; full stash-parent/reflog-only conservation remains separate",
        "Snapshot does not authorize a later mutation or prove unchanged future source",
        "No deleted-source or artifact retirement is performed",
    ]
    return report
