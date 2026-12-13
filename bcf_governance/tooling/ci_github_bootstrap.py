"""Trusted offline controller artifact authentication and installation."""

from __future__ import annotations

import base64
import configparser
import csv
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
import zipfile
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any

from packaging.markers import default_environment
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import InvalidWheelFilename, canonicalize_name, parse_wheel_filename

from .ci_github_api import GitHubAPI
from .ci_github_artifacts import ARTIFACT_EXPANDED_BYTE_LIMIT
from .ci_github_identity import GitHubControllerError, positive_int

if TYPE_CHECKING:
    from .ci_controller_loaded_runtime_image import _LoadedRuntimeImage

_LOADED_RUNTIME_OBSERVER_MEMBER = 'bcf_governance/tooling/ci_controller_loaded_runtime_observer.py'

_SUBJECT_METADATA_FIELDS = {
    "commit_sha",
    "tree_sha",
    "workflow_run_id",
    "workflow_run_attempt",
}
_RUNTIME_METADATA_FIELDS = {
    "extra",
    "implementation_name",
    "implementation_version",
    "os_name",
    "platform_machine",
    "platform_python_implementation",
    "platform_release",
    "platform_system",
    "platform_version",
    "python_full_version",
    "python_version",
    "sys_platform",
}


def _regular(path: Path, label: str) -> Path:
    if path.is_symlink() or not path.is_file():
        raise GitHubControllerError(f"{label} must be a regular file")
    return path


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _wheel_metadata(path: Path) -> tuple[str, str, tuple[Requirement, ...]]:
    try:
        filename_name, filename_version, _, _ = parse_wheel_filename(path.name)
        with zipfile.ZipFile(path) as archive:
            metadata_names = [
                name for name in archive.namelist() if name.endswith(".dist-info/METADATA")
            ]
            if len(metadata_names) != 1:
                raise GitHubControllerError(
                    f"controller dependency wheel metadata is not exact: {path.name}"
                )
            lines = archive.read(metadata_names[0]).decode("utf-8").splitlines()
    except (InvalidWheelFilename, OSError, UnicodeError, zipfile.BadZipFile) as exc:
        raise GitHubControllerError(
            f"controller dependency wheel is invalid: {path.name}"
        ) from exc
    names = [line.partition(":")[2].strip() for line in lines if line.startswith("Name:")]
    versions = [
        line.partition(":")[2].strip() for line in lines if line.startswith("Version:")
    ]
    if len(names) != 1 or len(versions) != 1 or (
        canonicalize_name(names[0]) != canonicalize_name(str(filename_name))
        or versions[0] != str(filename_version)
    ):
        raise GitHubControllerError(
            f"controller dependency wheel identity is invalid: {path.name}"
        )
    try:
        requirements = tuple(
            Requirement(line.partition(":")[2].strip())
            for line in lines
            if line.startswith("Requires-Dist:")
        )
    except InvalidRequirement as exc:
        raise GitHubControllerError(
            f"controller dependency metadata is invalid: {path.name}"
        ) from exc
    return canonicalize_name(names[0]), versions[0], requirements


def _default_marker_environment() -> dict[str, str]:
    """Validate packaging's string-valued runtime marker environment."""
    environment: dict[str, str] = {}
    for name, value in default_environment().items():
        if not isinstance(value, str):
            raise GitHubControllerError("runtime marker environment contains a non-string value")
        environment[name] = value
    return environment


def _marker_environment(root: Path) -> dict[str, str]:
    metadata = controller_metadata(root / "CONTROL-METADATA.json")
    if metadata.get("schema_version") == "1.1":
        if set(metadata) != {"schema_version", *_SUBJECT_METADATA_FIELDS, *_RUNTIME_METADATA_FIELDS}:
            raise GitHubControllerError("controller metadata v1.1 field inventory is not exact")
        environment = _default_marker_environment()
        environment.update({field: metadata[field] for field in _RUNTIME_METADATA_FIELDS})
        return environment
    if metadata.get("schema_version") != "1.0" or set(metadata) != {
        "schema_version",
        *_SUBJECT_METADATA_FIELDS,
    }:
        raise GitHubControllerError("controller metadata schema is unsupported")
    environment = _default_marker_environment()
    environment["extra"] = ""
    return environment


def verify_controller_dependency_closure(root: Path) -> dict[str, str]:
    """Reject a controller wheelhouse that cannot satisfy its own runtime metadata."""

    environment = _marker_environment(root)
    wheels = sorted(root.glob("*.whl"))
    distributions: dict[str, tuple[str, tuple[Requirement, ...]]] = {}
    for wheel in wheels:
        name, version, requirements = _wheel_metadata(wheel)
        if name in distributions:
            raise GitHubControllerError(
                f"controller dependency wheel is duplicated: {name}"
            )
        distributions[name] = (version, requirements)
    for owner, (_, requirements) in sorted(distributions.items()):
        for requirement in requirements:
            if requirement.url is not None:
                raise GitHubControllerError(
                    f"controller dependency uses a direct URL: {owner} -> {requirement.name}"
                )
            if requirement.marker is not None and not requirement.marker.evaluate(environment):
                continue
            dependency = canonicalize_name(requirement.name)
            selected = distributions.get(dependency)
            if selected is None:
                raise GitHubControllerError(
                    f"controller dependency wheel is missing: {owner} -> {dependency}"
                )
            if requirement.specifier and not requirement.specifier.contains(
                selected[0], prereleases=True
            ):
                raise GitHubControllerError(
                    f"controller dependency version is incompatible: {owner} -> {dependency}"
                )
    return {name: value[0] for name, value in sorted(distributions.items())}


def verify_controller_inventory(root: Path) -> tuple[Path, dict[str, str]]:
    if root.is_symlink() or not root.is_dir():
        raise GitHubControllerError("controller artifact root must be a regular directory")
    sums = _regular(root / "SHA256SUMS", "controller checksum inventory")
    declared: dict[str, str] = {}
    for line in sums.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([a-f0-9]{64})  (?:\./)?([A-Za-z0-9_.+-]+)", line)
        if match is None or match.group(2) in declared:
            raise GitHubControllerError("controller checksum inventory is invalid")
        declared[match.group(2)] = match.group(1)
    actual = {
        path.name: path
        for path in root.iterdir()
        if path.name != "SHA256SUMS" and not path.name.startswith(".")
    }
    if set(actual) != set(declared) or any(
        path.is_symlink() or not path.is_file() for path in actual.values()
    ):
        raise GitHubControllerError("controller artifact file inventory is not exact")
    for name, path in actual.items():
        if _sha256(path) != declared[name]:
            raise GitHubControllerError(f"controller artifact digest mismatch: {name}")
    wheels = [path for name, path in actual.items() if name.startswith("bcf_governance-")]
    if len(wheels) != 1 or wheels[0].suffix != ".whl":
        raise GitHubControllerError("controller wheel inventory must contain exactly one wheel")
    verify_controller_dependency_closure(root)
    return wheels[0], declared


def controller_metadata(path: Path) -> dict[str, str]:
    try:
        value = json.loads(_regular(path, "controller metadata").read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise GitHubControllerError("controller metadata is invalid JSON") from exc
    if not isinstance(value, dict) or any(not isinstance(item, str) for item in value.values()):
        raise GitHubControllerError("controller metadata must contain string fields")
    return value


def verify_controller_subject_metadata(
    path: Path, *, commit_sha: str, tree_sha: str, run_id: str, run_attempt: str
) -> dict[str, str]:
    metadata = controller_metadata(path)
    if {field: metadata.get(field) for field in _SUBJECT_METADATA_FIELDS} != {
        "commit_sha": commit_sha,
        "tree_sha": tree_sha,
        "workflow_run_id": run_id,
        "workflow_run_attempt": run_attempt,
    }:
        raise GitHubControllerError("controller metadata is not the selected provider subject")
    _marker_environment(path.parent)
    return metadata


def _safe_root(
    root: Path, tool_cache: Path, commit_sha: str, *, custody_key: str | None = None
) -> Path:
    if tool_cache.is_symlink() or not tool_cache.is_dir():
        raise GitHubControllerError("runner tool cache must be a regular directory")
    base = tool_cache.resolve() / "bcf-governance"
    expected = base / commit_sha
    if custody_key is not None:
        if not re.fullmatch(r"[a-f0-9]{64}", custody_key):
            raise GitHubControllerError("controller custody namespace must be SHA-256")
        for parent in (base, base / "custody-v1"):
            if parent.is_symlink() or parent.exists() and not parent.is_dir():
                raise GitHubControllerError("controller custody parent must be a regular directory")
        expected = base / "custody-v1" / custody_key
    if root != expected or root == tool_cache.resolve():
        raise GitHubControllerError("controller install root escaped the tool cache")
    return expected


def _controller_source_bytes(path: Path, *, size: int | None = None) -> bytes:
    """Capture a finite regular file without following its final link."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or (size is not None and before.st_size != size):
            raise GitHubControllerError('controller installed source file shape differs')
        if before.st_size > ARTIFACT_EXPANDED_BYTE_LIMIT:
            raise GitHubControllerError('controller installed source capture exceeds artifact limit')
        raw = stream.read(before.st_size + 1)
        after = os.fstat(stream.fileno())
        if (len(raw) != before.st_size or
                (before.st_size, before.st_mtime_ns, before.st_ctime_ns) !=
                (after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
            raise GitHubControllerError('controller installed source changed during capture')
        return raw


class _ControllerEntryPointsParser(configparser.ConfigParser):
    """Keep the published console-script slot case-sensitive."""

    def optionxform(self, optionstr: str) -> str:
        return optionstr


def _controller_wheel_source(wheel: Path, digest: str, *, require_cli_entrypoint: bool = False) -> tuple[dict[str, bytes], set[str]]:
    """Derive package bytes from this invocation's authenticated immutable capture."""
    try:
        raw = _controller_source_bytes(wheel)
        if hashlib.sha256(raw).hexdigest() != digest:
            raise GitHubControllerError('controller installed source wheel custody differs')
        expected: dict[str, bytes] = {}
        directories: set[str] = set()
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            names = archive.namelist()
            if len(names) != len(set(names)):
                raise GitHubControllerError('controller installed source wheel has duplicate members')
            if any(member.file_size > ARTIFACT_EXPANDED_BYTE_LIMIT for member in archive.infolist()) or sum(
                member.file_size for member in archive.infolist()
            ) > ARTIFACT_EXPANDED_BYTE_LIMIT:
                raise GitHubControllerError('controller installed source expansion exceeds artifact limit')
            if require_cli_entrypoint:
                entries = [name for name in names if name.endswith('.dist-info/entry_points.txt')]
                if len(entries) != 1:
                    raise GitHubControllerError('controller public console entrypoint is absent or ambiguous')
                parser = _ControllerEntryPointsParser(interpolation=None)
                parser.read_string(archive.read(entries[0]).decode('utf-8'))
                if parser.defaults() or parser.get('console_scripts', 'bcf', fallback=None) != 'bcf_governance.cli:main':
                    raise GitHubControllerError('controller public console entrypoint is unsupported')
            for member in archive.infolist():
                name = member.filename
                if not name.startswith('bcf_governance/'):
                    continue
                path = PurePosixPath(name)
                if path.is_absolute() or '..' in path.parts or path.as_posix() != name.rstrip('/'):
                    raise GitHubControllerError('controller installed source wheel path is unsafe')
                directories.update(str(parent) for parent in path.parents if str(parent) != '.')
                kind = stat.S_IFMT(member.external_attr >> 16)
                if member.is_dir():
                    if kind not in (0, stat.S_IFDIR):
                        raise GitHubControllerError('controller installed source wheel directory is unsafe')
                    directories.add(str(path))
                    continue
                if kind not in (0, stat.S_IFREG):
                    raise GitHubControllerError('controller installed source wheel member is not regular')
                expected[name] = archive.read(member)
        if not expected:
            raise GitHubControllerError('controller installed source wheel package is absent')
        return expected, directories
    except GitHubControllerError:
        raise
    except (OSError, ValueError, UnicodeError, configparser.Error, MemoryError, OverflowError, RuntimeError, zipfile.BadZipFile) as exc:
        raise GitHubControllerError('controller installed source wheel capture failed') from exc


def _verify_installed_controller_source(
    root: Path, captured: tuple[dict[str, bytes], set[str]],
) -> None:
    """Check package applicability only; bytecode/namespace/launch custody is separate."""
    try:
        expected, directories = captured
        if root.resolve() != root.absolute():
            raise GitHubControllerError('controller installed source root contains a link')
        sites = sorted(root.glob('lib/*/site-packages'))
        if len(sites) != 1:
            raise GitHubControllerError('controller installed source site is ambiguous or absent')
        site = sites[0]
        package = site / 'bcf_governance'
        for directory in (root, root / 'lib', site.parent, site, package):
            if not stat.S_ISDIR(directory.lstat().st_mode):
                raise GitHubControllerError('controller installed source directory is unsafe')
        actual = {}
        actual_directories = {'bcf_governance'}
        for path in sorted(package.rglob('*')):
            mode = path.lstat().st_mode
            if stat.S_ISDIR(mode):
                relative = path.relative_to(site).as_posix()
                if relative not in directories and not (
                    path.name == '__pycache__' and path.parent.relative_to(site).as_posix() in directories
                ):
                    raise GitHubControllerError('controller installed source directory population differs')
                if relative in directories:
                    actual_directories.add(relative)
                continue
            if not stat.S_ISREG(mode):
                raise GitHubControllerError('controller installed source member is not regular')
            # Installer-generated bytecode is explicitly outside this source query.
            if path.suffix == '.pyc' and '__pycache__' in path.relative_to(package).parts:
                continue
            actual[path.relative_to(site).as_posix()] = path
        if actual.keys() != expected.keys() or actual_directories != directories:
            raise GitHubControllerError('controller installed source population differs from wheel')
        for name, data in expected.items():
            if _controller_source_bytes(actual[name], size=len(data)) != data:
                raise GitHubControllerError('controller installed source bytes differ from wheel')
    except (OSError, ValueError, MemoryError, OverflowError) as exc:
        raise GitHubControllerError('controller installed source capture failed') from exc


def _atomic_controller_file(path: Path, data: bytes, mode: int) -> None:
    """Replace installer-owned derived bytes without following a target link."""
    descriptor, temporary = tempfile.mkstemp(prefix='.bcf-launch-', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _materialize_source_controller_launcher(root: Path, selected_python: Path) -> None:
    """Own direct console source selection only; no native or descendant proof."""
    try:
        interpreter = root / 'bin/python'
        if (_controller_source_bytes(interpreter.resolve()) !=
                _controller_source_bytes(selected_python)):
            raise GitHubControllerError('controller installed interpreter differs from selection')
        if not stat.S_ISDIR((root / 'bin').lstat().st_mode):
            raise GitHubControllerError('controller installed launcher directory is unsafe')
        launcher = root / 'bin/bcf'
        _regular(launcher, 'controller installed launcher')
        site, = root.glob('lib/*/site-packages')
        record, = site.glob('bcf_governance-*.dist-info/RECORD')
        if (not stat.S_ISDIR(record.parent.lstat().st_mode)
                or record.parent.resolve().parent != site.resolve()):
            raise GitHubControllerError('controller installed metadata directory is unsafe')
        rows = list(csv.reader(io.StringIO(_controller_source_bytes(record).decode('utf-8'))))
        relative = os.path.relpath(launcher, site)
        selected = [row for row in rows if len(row) == 3 and row[0] == relative]
        if len(selected) != 1 or any(len(row) != 3 for row in rows):
            raise GitHubControllerError('controller installed launcher RECORD identity is not exact')
        code = ('import sys;sys.argv[0]=' + repr(str(launcher))
                + ';from bcf_governance.cli import main;raise SystemExit(main())')
        command = [str(interpreter), '-I', '-B', '-X', 'pycache_prefix=' + str(interpreter), '-c', code]
        data = ('#!/bin/sh\nexec ' + shlex.join(command) + ' "$@"\n').encode('utf-8')
        selected[0][1:] = ['sha256=' + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip('='), str(len(data))]
        output = io.StringIO(newline='')
        csv.writer(output, lineterminator='\n').writerows(rows)
        _atomic_controller_file(launcher, data, 0o700)
        _atomic_controller_file(record, output.getvalue().encode('utf-8'), stat.S_IMODE(record.stat().st_mode))
    except GitHubControllerError:
        raise
    except (OSError, ValueError, UnicodeError, csv.Error, MemoryError, OverflowError) as exc:
        raise GitHubControllerError('controller installed source launcher materialization failed') from exc


_RUNTIME_OBSERVER_MEMBER = 'bcf_governance/tooling/ci_controller_runtime_observer.py'


def _observe_current_controller_runtime(
    install_root: Path,
    expected_source: tuple[dict[str, bytes], set[str]],
    *,
    pin: dict[str, str],
) -> dict[str, Any]:
    """Launch authenticated current-N bytes; confer no native or model approval."""
    from .ci_github_bundle import canonical_json
    from .evidence_process_supervisor import OwnedProcessError, run_owned_command

    worker = expected_source[0].get(_RUNTIME_OBSERVER_MEMBER)
    base = dict(authority=False, execution_qualified=False,
                runtime_context_qualified=False, controller=dict(pin))
    if worker is None:
        return {**base, 'status': 'unsupported',
                'reason': 'effective_controller_has_no_v1_runtime_observer'}
    if not 0 < len(worker) <= 262144:
        raise GitHubControllerError('controller runtime observer source exceeds its envelope')
    python = _regular((install_root / 'bin/python').resolve(), 'installed observer Python')
    try:
        result = run_owned_command(
            [str(python), '-I', '-S', '-B', '-X', 'pycache_prefix=' + str(python), '-'],
            cwd=install_root, env={}, input_bytes=worker,
            timeout_seconds=30, cleanup_seconds=10, maximum_output_bytes=65536,
        )
    except (OwnedProcessError, OSError, UnicodeError, ValueError) as exc:
        raise GitHubControllerError('controller runtime observer execution failed') from exc
    if result.returncode != 0 or result.stderr:
        raise GitHubControllerError('controller runtime observer did not complete cleanly')
    try:
        value = json.loads(result.stdout)
    except (TypeError, ValueError, RecursionError) as exc:
        raise GitHubControllerError('controller runtime observer output is invalid') from exc
    if (not isinstance(value, dict) or set(value) != {
            'schema_version', 'kind', 'authority', 'execution_qualified',
            'runtime_context_qualified', 'executable', 'isolation'}
            or value['schema_version'] != '1.0'
            or value['kind'] != 'controller_runtime_bootstrap_observation'
            or any(value[key] is not False for key in (
                'authority', 'execution_qualified', 'runtime_context_qualified'))
            or not isinstance(value['executable'], dict)
            or set(value['executable']) != {'sha256', 'bytes'}
            or not isinstance(value['executable']['sha256'], str)
            or not re.fullmatch(r'[a-f0-9]{64}', value['executable']['sha256'])
            or type(value['executable']['bytes']) is not int
            or not 0 < value['executable']['bytes'] <= 67108864
            or not isinstance(value['isolation'], dict)
            or set(value['isolation']) != {'isolated', 'no_site', 'dont_write_bytecode'}
            or any(type(flag) is not int or flag != 1 for flag in value['isolation'].values())
            or canonical_json(value).decode('utf-8') != result.stdout):
        raise GitHubControllerError('controller runtime observer output is incompatible')
    return {**base, 'status': 'observed', 'worker_sha256': hashlib.sha256(worker).hexdigest(),
            'observation': value}

def _observe_current_loaded_runtime(
    install_root: Path, expected_source: tuple[dict[str, bytes], set[str]], *,
    pin: dict[str, str], image: _LoadedRuntimeImage | None,
) -> dict[str, Any]:
    """Compare an actual process file snapshot, without approving its native state."""
    from .ci_controller_loaded_runtime_image import match_loaded_runtime_image
    from .ci_controller_loaded_runtime_parser import parse_loaded_runtime_observation
    from .evidence_process_supervisor import OwnedProcessError, run_owned_command

    worker = expected_source[0].get(_LOADED_RUNTIME_OBSERVER_MEMBER)
    base = dict(authority=False, execution_qualified=False,
                runtime_context_qualified=False, controller=dict(pin),
                native_policy_selected=False)
    if worker is None:
        return {**base, 'status': 'unsupported',
                'reason': 'effective_controller_has_no_v1_loaded_observer'}
    if not 0 < len(worker) <= 262144 or image is None:
        raise GitHubControllerError('loaded runtime observer source or image selection is incompatible')
    python = _regular((install_root / 'bin/python').resolve(), 'installed observer Python')
    try:
        result = run_owned_command(
            [str(python), '-I', '-S', '-B', '-X', 'pycache_prefix=' + str(python), '-'],
            cwd=install_root, env={}, input_bytes=worker,
            timeout_seconds=30, cleanup_seconds=10, maximum_output_bytes=1048576,
        )
    except (OwnedProcessError, OSError, UnicodeError, ValueError) as exc:
        raise GitHubControllerError('loaded runtime observer execution failed') from exc
    if result.returncode != 0 or result.stderr:
        raise GitHubControllerError('loaded runtime observer did not complete cleanly')
    try:
        value = parse_loaded_runtime_observation(result.stdout)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise GitHubControllerError('loaded runtime observer output is incompatible') from exc
    comparison = match_loaded_runtime_image(image, value)
    return {**base, 'status': 'matched_files_only',
            'worker_sha256': hashlib.sha256(worker).hexdigest(),
            'observation': value, 'image_comparison': comparison}


def install_controller(
    api: GitHubAPI,
    *,
    repository: str,
    artifact_dir: Path,
    artifact_id: object,
    artifact_name: str,
    provider_digest: str,
    producer_run_id: object,
    producer_run_attempt: object,
    repository_id: object,
    commit_sha: str,
    tree_sha: str,
    wheel_sha256: str,
    selected_python: Path,
    tool_cache: Path,
    installation_layout: str = "commit-v1",
    observe_current_runtime: bool = False,
    observe_current_loaded_runtime: bool = False,
    loaded_runtime_selection: Path | None = None,
) -> dict[str, Any]:
    """Authenticate one exact controller artifact and install it without network access."""

    if type(installation_layout) is not str or installation_layout not in {"commit-v1", "custody-v1"}:
        raise GitHubControllerError("controller installation layout is unsupported")
    if type(observe_current_runtime) is not bool:
        raise GitHubControllerError("controller runtime observation request must be boolean")
    if type(observe_current_loaded_runtime) is not bool:
        raise GitHubControllerError("loaded runtime observation request must be boolean")
    if (observe_current_loaded_runtime != (loaded_runtime_selection is not None)
            or observe_current_loaded_runtime and not observe_current_runtime
            or loaded_runtime_selection is not None and not isinstance(loaded_runtime_selection, Path)):
        raise GitHubControllerError("loaded runtime observation requires runtime opt-in and one image selection")
    if not re.fullmatch(r"[a-f0-9]{40}", commit_sha) or not re.fullmatch(
        r"[a-f0-9]{40}", tree_sha
    ):
        raise GitHubControllerError("controller commit and tree must be exact Git identities")
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", provider_digest) or not re.fullmatch(
        r"[a-f0-9]{64}", wheel_sha256
    ):
        raise GitHubControllerError("controller provider and wheel digests must be SHA-256")
    run_id = str(positive_int(producer_run_id, field="controller producer run ID"))
    attempt = positive_int(producer_run_attempt, field="controller producer run attempt")
    expected_repository_id = str(
        positive_int(repository_id, field="controller repository ID")
    )
    effective_pin: dict[str, str] | None = None
    if observe_current_runtime:
        # Selected install inputs are locators, never current-N authority.
        from .ci_self_controller import validate_controller_pin
        from .routine_controller_provider import resolve_effective_controller

        effective_pin = validate_controller_pin(
            resolve_effective_controller(api, repository=repository)["pin"]
        )
        selected_pin = {
            "BCF_BOOTSTRAP_ARTIFACT_ID": str(positive_int(artifact_id, field="controller artifact ID")),
            "BCF_BOOTSTRAP_ARTIFACT_NAME": artifact_name,
            "BCF_BOOTSTRAP_ARTIFACT_DIGEST": provider_digest,
            "BCF_BOOTSTRAP_RUN_ID": run_id,
            "BCF_BOOTSTRAP_RUN_ATTEMPT": str(attempt),
            "BCF_BOOTSTRAP_COMMIT_SHA": commit_sha,
            "BCF_BOOTSTRAP_TREE_SHA": tree_sha,
            "BCF_BOOTSTRAP_REPOSITORY_ID": expected_repository_id,
            "BCF_BOOTSTRAP_WHEEL_SHA256": wheel_sha256,
        }
        if selected_pin != effective_pin:
            raise GitHubControllerError("controller observation selection differs from effective current custody")
    run = api.run(repository, run_id)
    if {
        "run_attempt": int(run.get("run_attempt", 0)),
        "head_sha": str(run.get("head_sha")),
        "head_branch": str(run.get("head_branch")),
        "repository_id": str(run.get("repository", {}).get("id")),
        "head_repository_id": str(run.get("head_repository", {}).get("id")),
    } != {
        "run_attempt": attempt,
        "head_sha": commit_sha,
        "head_branch": "main",
        "repository_id": expected_repository_id,
        "head_repository_id": expected_repository_id,
    }:
        raise GitHubControllerError("controller producer run identity is not exact")
    exact_artifacts = [
        value
        for value in api.artifacts(repository, run_id)
        if str(value.get("id")) == str(artifact_id)
        and value.get("name") == artifact_name
        and value.get("digest") == provider_digest
        and value.get("expired") is False
    ]
    if len(exact_artifacts) != 1:
        raise GitHubControllerError("controller provider artifact identity is not exact")
    wheel, _ = verify_controller_inventory(artifact_dir.resolve())
    if _sha256(wheel) != wheel_sha256:
        raise GitHubControllerError("controller wheel digest does not match custody")
    verify_controller_subject_metadata(
        artifact_dir / "CONTROL-METADATA.json",
        commit_sha=commit_sha,
        tree_sha=tree_sha,
        run_id=run_id,
        run_attempt=str(attempt),
    )
    expected_source = _controller_wheel_source(wheel, wheel_sha256, require_cli_entrypoint=True)
    loaded_image: _LoadedRuntimeImage | None = None
    if observe_current_loaded_runtime and _LOADED_RUNTIME_OBSERVER_MEMBER in expected_source[0]:
        from .ci_controller_loaded_runtime_image import prepare_loaded_runtime_image

        assert loaded_runtime_selection is not None
        loaded_image = prepare_loaded_runtime_image(loaded_runtime_selection)
    python = _regular(selected_python.resolve(), "selected bootstrap Python")
    cache = tool_cache.resolve()
    custody_key = None
    selected_root = cache / "bcf-governance" / commit_sha
    if installation_layout == "custody-v1":
        identity = {
            "layout": installation_layout,
            "repository": repository,
            "repository_id": expected_repository_id,
            "commit_sha": commit_sha,
            "tree_sha": tree_sha,
            "artifact_id": str(positive_int(artifact_id, field="controller artifact ID")),
            "artifact_name": artifact_name,
            "artifact_digest": provider_digest,
            "artifact_run_id": run_id,
            "artifact_run_attempt": str(attempt),
            "wheel_sha256": wheel_sha256,
        }
        custody_key = hashlib.sha256(
            json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        selected_root = cache / "bcf-governance" / "custody-v1" / custody_key
    install_root = _safe_root(selected_root, cache, commit_sha, custody_key=custody_key)
    install_metadata = install_root / "INSTALL-METADATA.json"
    expected_install = {
        "artifact_id": str(artifact_id),
        "artifact_digest": provider_digest,
        "artifact_run_id": run_id,
        "commit_sha": commit_sha,
        "wheel_sha256": wheel_sha256,
    }
    executable = install_root / "bin/bcf"
    if install_root.exists():
        if install_root.is_symlink() or not install_root.is_dir() or (
            controller_metadata(install_metadata) != expected_install
        ):
            raise GitHubControllerError("existing controller installation has stale custody")
        result: dict[str, Any] = {"status": "already_installed", "install_root": str(install_root)}
        _verify_installed_controller_source(install_root, expected_source)
        _materialize_source_controller_launcher(install_root, python)
        if observe_current_runtime:
            assert effective_pin is not None
            if observe_current_loaded_runtime:
                result["runtime_observation"] = _observe_current_loaded_runtime(
                    install_root, expected_source, pin=effective_pin, image=loaded_image
                )
            else:
                result["runtime_observation"] = _observe_current_controller_runtime(
                    install_root, expected_source, pin=effective_pin
                )
        subprocess.run([str(executable), "ci-github", "--help"], check=True)
        return result
    install_root.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    result = {"status": "installed", "install_root": str(install_root)}
    try:
        subprocess.run([str(python), "-m", "venv", str(install_root)], check=True)
        subprocess.run(
            [
                str(install_root / "bin/python"), "-m", "pip", "install",
                "--no-index", "--find-links", str(artifact_dir.resolve()), str(wheel),
            ],
            check=True,
        )
        install_metadata.write_text(
            json.dumps(expected_install, sort_keys=True, separators=(",", ":")) + "\n",
            encoding="utf-8",
        )
        _verify_installed_controller_source(install_root, expected_source)
        _materialize_source_controller_launcher(install_root, python)
        if observe_current_runtime:
            assert effective_pin is not None
            if observe_current_loaded_runtime:
                result["runtime_observation"] = _observe_current_loaded_runtime(
                    install_root, expected_source, pin=effective_pin, image=loaded_image
                )
            else:
                result["runtime_observation"] = _observe_current_controller_runtime(
                    install_root, expected_source, pin=effective_pin
                )
        subprocess.run([str(executable), "ci-github", "--help"], check=True)
    except (OSError, subprocess.CalledProcessError, GitHubControllerError) as exc:
        if install_root.exists() and not install_root.is_symlink():
            shutil.rmtree(install_root)
        if isinstance(exc, GitHubControllerError):
            raise
        raise GitHubControllerError("controller offline installation failed") from exc
    return result
