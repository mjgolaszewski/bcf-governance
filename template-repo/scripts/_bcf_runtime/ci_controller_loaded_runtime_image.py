"""Conditional inert-image/file applicability; no native or mapped-memory approval."""
from __future__ import annotations

import hashlib
import json
import re
import stat
from pathlib import Path, PurePosixPath
from typing import Any, NamedTuple

from .ci_controller_loaded_runtime_observer import parse_proc_maps
from .ci_controller_loaded_runtime_parser import parse_loaded_runtime_observation
from .ci_github_bootstrap import _controller_source_bytes
from .ci_github_identity import GitHubControllerError
from .native_image_files import native_archive_file_population
from .native_loader_closure import native_archive_loader_closure
from .semantic_yaml import load_unique_mapping_text

_CAPS = {"max_archive_bytes": 256 * 1024**2, "max_expanded_bytes": 1024**3,
         "max_members": 100000, "max_file_members": 100000,
         "max_elf_files": 512, "max_elf_bytes": 512 * 1024**2}
_KEYS = {*_CAPS, "archive_path", "expected_archive_sha256", "expected_manifest_digest",
         "roots", "search_directories"}


class _LoadedRuntimeImage(NamedTuple):
    members: tuple[tuple[str, int, str], ...]
    closure_json: str
    selection_sha256: str


def _read(path: Path, cap: int) -> bytes:
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_size > cap:
        raise GitHubControllerError("loaded image input is not a bounded regular file")
    return _controller_source_bytes(path, size=before.st_size)



def _paths(value: object) -> tuple[str, ...]:
    if type(value) is not list or not 1 <= len(value) <= 512:
        raise GitHubControllerError("loaded image selection path array is incompatible")
    result = []
    for item in value:
        if (type(item) is not str or len(item.encode("utf-8")) > 4096
                or not item.startswith("/") or "\x00" in item or "\\" in item
                or ".." in PurePosixPath(item).parts or PurePosixPath(item).as_posix() != item
                or item.startswith("//")):
            raise GitHubControllerError("loaded image selection requires canonical absolute paths")
        result.append(item)
    if len(set(result)) != len(result):
        raise GitHubControllerError("loaded image selection paths repeat")
    return tuple(result)


def prepare_loaded_runtime_image(selection_path: Path) -> _LoadedRuntimeImage:
    """Authenticate bounded inert archive inputs before any observer allocation."""
    try:
        raw = _read(selection_path, 32768)
        value = load_unique_mapping_text(raw)
        if type(value) is not dict or set(value) != _KEYS:
            raise GitHubControllerError("loaded image selection fields differ")
        for key, cap in _CAPS.items():
            if type(value[key]) is not int or not 0 < value[key] <= cap:
                raise GitHubControllerError("loaded image selection bound is incompatible: " + key)
        if (type(value["expected_archive_sha256"]) is not str
                or re.fullmatch(r"[a-f0-9]{64}", value["expected_archive_sha256"]) is None
                or type(value["expected_manifest_digest"]) is not str
                or re.fullmatch(r"sha256:[a-f0-9]{64}", value["expected_manifest_digest"]) is None):
            raise GitHubControllerError("loaded image selection digest is incompatible")
        name = value["archive_path"]
        if type(name) is not str or not name or len(name.encode("utf-8")) > 4096 or "\x00" in name:
            raise GitHubControllerError("loaded image archive path is incompatible")
        archive_path = Path(name)
        if not archive_path.is_absolute():
            archive_path = selection_path.parent / archive_path
        roots, search = _paths(value["roots"]), _paths(value["search_directories"])
        archive = _read(archive_path, value["max_archive_bytes"])
        inputs = {key: value[key] for key in ("expected_archive_sha256", "expected_manifest_digest",
                  "max_archive_bytes", "max_expanded_bytes", "max_members")}
        population = native_archive_file_population(archive, max_file_members=value["max_file_members"], **inputs)
        closure = native_archive_loader_closure(archive, roots=roots, search_directories=search,
            max_file_members=value["max_file_members"], max_elf_files=value["max_elf_files"],
            max_elf_bytes=value["max_elf_bytes"], **inputs)
        members = tuple(("/" + row["path"], row["size_bytes"], row["sha256"])
                        for row in population["members"] if row["kind"] == "file")
        return _LoadedRuntimeImage(members, json.dumps(closure, sort_keys=True, separators=(",", ":")),
                                   hashlib.sha256(raw).hexdigest())
    except GitHubControllerError:
        raise
    except (OSError, ValueError, TypeError, KeyError, UnicodeError, RecursionError) as exc:
        raise GitHubControllerError("loaded image preparation failed") from exc


def match_loaded_runtime_image(view: _LoadedRuntimeImage, observation: dict[str, Any]) -> dict[str, Any]:
    """Match every admitted backing path; never equate file bytes with live pages."""
    try:
        if type(view) is not _LoadedRuntimeImage:
            raise GitHubControllerError("loaded image prepared view is incompatible")
        observed = parse_loaded_runtime_observation(json.dumps(observation, sort_keys=True, separators=(",", ":")) + "\n")
        closure = json.loads(view.closure_json)
        members = {path: (size, sha) for path, size, sha in view.members}
        selected = {row["path"]: (row["size_bytes"], row["sha256"]) for row in closure["files"]}
        executable_paths = {
            row["path"] for row in parse_proc_maps(observed["maps_before"])
            if row["role"] == "file" and row["permissions"][2] == "x"
        }
        # The parser independently closes the raw mapping/file population.
        # Each remaining object has one complete image/ELF admission edge.
        for record in observed["files"]:
            identity_bytes = (record["bytes"], record["sha256"])
            for path in record["paths"]:
                if members.get(path) != identity_bytes:
                    raise GitHubControllerError("mapped file differs from selected final image: " + path)
                if path in executable_paths and selected.get(path) != identity_bytes:
                    raise GitHubControllerError("executable mapping is outside selected ELF closure")
        return dict(scope="conditional_loaded_file_applicability", authority=False, execution_qualified=False,
            native_qualified=False, security_qualified=False, model_qualified=False, namespace_qualified=False,
            frame_qualified=False, memory_qualified=False, relocation_qualified=False, runtime_context_qualified=False,
            selection_sha256=view.selection_sha256, selected_closure=closure,
            unobserved_selected_files=sorted(set(selected) - executable_paths),
            mapped_files=observed["files"], unresolved_kernel_mappings=observed["unresolved_kernel_mappings"],
            anonymous_nonexec_changed=observed["anonymous_nonexec_changed"])
    except GitHubControllerError:
        raise
    except (ValueError, TypeError, KeyError, UnicodeError, RecursionError) as exc:
        raise GitHubControllerError("loaded image comparison failed") from exc
