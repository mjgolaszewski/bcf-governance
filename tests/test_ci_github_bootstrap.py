from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from bcf_governance.tooling.ci_github_bootstrap import (
    _controller_wheel_source,
    _verify_installed_controller_source,
    install_controller,
    verify_controller_dependency_closure,
    verify_controller_inventory,
)
from bcf_governance.tooling.ci_github_identity import GitHubControllerError
from tests._wheel_fixture import write_wheel

COMMIT = "a" * 40
TREE = "b" * 40


class FakeAPI:
    def __init__(self, provider_digest: str) -> None:
        self.provider_digest = provider_digest

    def run(self, repository: str, run_id: object) -> dict[str, object]:
        assert repository == "owner/repo" and str(run_id) == "100"
        return {
            "id": 100,
            "run_attempt": 1,
            "head_sha": COMMIT,
            "head_branch": "main",
            "repository": {"id": 42},
            "head_repository": {"id": 42},
        }

    def artifacts(self, repository: str, run_id: object) -> tuple[dict[str, object], ...]:
        assert repository == "owner/repo" and str(run_id) == "100"
        return ({
            "id": 200,
            "name": f"bcf-trusted-control-{COMMIT}-1",
            "digest": self.provider_digest,
            "expired": False,
        },)


def _artifact(root: Path) -> tuple[Path, str]:
    root.mkdir()
    wheel = root / "bcf_governance-0.7.1-py3-none-any.whl"
    write_wheel(wheel, name="bcf-governance", version="0.7.1")
    metadata = root / "CONTROL-METADATA.json"
    metadata.write_text(json.dumps({
        "schema_version": "1.0",
        "commit_sha": COMMIT,
        "tree_sha": TREE,
        "workflow_run_id": "100",
        "workflow_run_attempt": "1",
    }, sort_keys=True, separators=(",", ":")) + "\n")
    lines = [
        f"{hashlib.sha256(path.read_bytes()).hexdigest()}  ./{path.name}"
        for path in (wheel, metadata)
    ]
    (root / "SHA256SUMS").write_text("\n".join(lines) + "\n")
    return wheel, hashlib.sha256(wheel.read_bytes()).hexdigest()


def _install_fixture_package(wheel: Path, install_root: Path) -> None:
    site = install_root / 'lib/python3.12/site-packages'
    with zipfile.ZipFile(wheel) as archive:
        for name in archive.namelist():
            if not name.endswith('/'):
                target = site / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(archive.read(name))


@pytest.fixture
def cached_controller(tmp_path, monkeypatch):
    artifact = tmp_path / 'artifact'
    wheel, wheel_digest = _artifact(artifact)
    tool_cache = tmp_path / 'tool-cache'
    tool_cache.mkdir()
    calls = []
    real_run = subprocess.run

    def run(command, **kwargs):
        calls.append(command)
        if command[1:3] == ['-m', 'venv']:
            root = Path(command[-1])
            (root / 'bin').mkdir(parents=True)
            (root / 'bin/python').symlink_to(sys.executable)
            (root / 'pyvenv.cfg').write_text('home = ' + str(Path(sys.base_prefix) / 'bin')
                                            + '\ninclude-system-site-packages = false\n')
        elif 'pip' in command:
            root = Path(command[0]).parent.parent
            _install_fixture_package(wheel, root)
            launcher = root / 'bin/bcf'
            launcher.write_text('#!' + sys.executable + '\nimport sys\n'
                                + 'sys.path.insert(0, ' + repr(str(root / 'lib/python3.12/site-packages'))
                                + ')\nimport bcf_governance\n')
            launcher.chmod(0o700)
            record = root / 'lib/python3.12/site-packages/bcf_governance-0.7.1.dist-info/RECORD'
            record.write_text('../../../bin/bcf,,\n')
        else:
            return real_run(command, timeout=3, **kwargs)
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(subprocess, 'run', run)
    arguments = dict(repository='owner/repo', artifact_dir=artifact, artifact_id=200,
                     artifact_name=f'bcf-trusted-control-{COMMIT}-1',
                     provider_digest='sha256:' + 'c' * 64, producer_run_id=100,
                     producer_run_attempt=1, repository_id=42, commit_sha=COMMIT,
                     tree_sha=TREE, wheel_sha256=wheel_digest,
                     selected_python=Path(sys.executable), tool_cache=tool_cache)
    api = FakeAPI(arguments['provider_digest'])
    first = install_controller(api, **arguments)
    assert first['status'] == 'installed'
    calls.clear()
    return api, arguments, tool_cache / 'bcf-governance' / COMMIT, calls


def test_unchanged_cached_controller_reuses_without_reinstall(cached_controller):
    api, arguments, root, calls = cached_controller
    result = install_controller(api, **arguments)
    assert result == {'status': 'already_installed', 'install_root': str(root)}
    assert calls[-1] == [str(root / 'bin/bcf'), 'ci-github', '--help']
    assert len(calls) == 1


def test_linked_metadata_directory_cannot_redirect_owned_record_write(cached_controller, tmp_path):
    api, arguments, root, calls = cached_controller
    site, = root.glob('lib/*/site-packages')
    metadata, = site.glob('bcf_governance-*.dist-info')
    outside = tmp_path / 'outside-metadata'
    metadata.rename(outside)
    metadata.symlink_to(outside, target_is_directory=True)
    before = (outside / 'RECORD').read_bytes(), (root / 'bin/bcf').read_bytes()
    with pytest.raises(GitHubControllerError, match='metadata directory is unsafe'):
        install_controller(api, **arguments)
    assert before == ((outside / 'RECORD').read_bytes(), (root / 'bin/bcf').read_bytes())
    assert calls == []


@pytest.mark.parametrize('shape', ['missing', 'duplicate', 'malformed'])
def test_invalid_launcher_record_refuses_before_write(cached_controller, shape):
    api, arguments, root, calls = cached_controller
    record, = root.glob('lib/*/site-packages/bcf_governance-*.dist-info/RECORD')
    payload = {'missing': 'other,,\n', 'duplicate': '../../../bin/bcf,,\n../../../bin/bcf,,\n',
               'malformed': '../../../bin/bcf,,extra,field\n'}[shape]
    record.write_text(payload)
    before = (root / 'bin/bcf').read_bytes()
    with pytest.raises(GitHubControllerError, match='RECORD identity is not exact'):
        install_controller(api, **arguments)
    assert (root / 'bin/bcf').read_bytes() == before and record.read_text() == payload
    assert calls == []


def test_installed_interpreter_mismatch_refuses_before_launcher_write(cached_controller):
    api, arguments, root, calls = cached_controller
    interpreter = root / 'bin/python'
    interpreter.unlink()
    interpreter.write_text('unselected interpreter')
    before = (root / 'bin/bcf').read_bytes()
    with pytest.raises(GitHubControllerError, match='interpreter differs from selection'):
        install_controller(api, **arguments)
    assert (root / 'bin/bcf').read_bytes() == before and calls == []


@pytest.mark.parametrize('shape', ['missing', 'wrong', 'uppercase', 'defaults', 'duplicate'])
def test_unapproved_public_entrypoint_refuses_before_installed_write(cached_controller, shape):
    api, arguments, root, calls = cached_controller
    wheel, = arguments['artifact_dir'].glob('*.whl')
    with zipfile.ZipFile(wheel) as archive:
        files = {name: archive.read(name) for name in archive.namelist()}
    entry, = [name for name in files if name.endswith('/entry_points.txt')]
    files.pop(entry)
    payload = {'wrong': '[console_scripts]\nbcf = elsewhere:main\n',
               'uppercase': '[console_scripts]\nBCF = bcf_governance.cli:main\n',
               'defaults': '[DEFAULT]\nbcf = bcf_governance.cli:main\n[console_scripts]\n',
               'duplicate': '[console_scripts]\nbcf = bcf_governance.cli:main\nbcf = elsewhere:main\n'}
    if shape != 'missing':
        files[entry] = payload[shape].encode()
    with zipfile.ZipFile(wheel, 'w') as archive:
        for name, raw in files.items():
            archive.writestr(name, raw)
    arguments['wheel_sha256'] = hashlib.sha256(wheel.read_bytes()).hexdigest()
    artifact = arguments['artifact_dir']
    (artifact / 'SHA256SUMS').write_text(''.join(
        hashlib.sha256(path.read_bytes()).hexdigest() + '  ' + path.name + '\n'
        for path in sorted(artifact.iterdir()) if path.name != 'SHA256SUMS'))
    before = (root / 'bin/bcf').read_bytes()
    with pytest.raises(GitHubControllerError, match='controller'):
        install_controller(api, **arguments)
    assert (root / 'bin/bcf').read_bytes() == before and calls == []


def test_partial_launcher_record_failure_stays_failed_and_can_retry(cached_controller, monkeypatch):
    from bcf_governance.tooling import ci_github_bootstrap as bootstrap
    api, arguments, root, calls = cached_controller
    record, = root.glob('lib/*/site-packages/bcf_governance-*.dist-info/RECORD')
    launcher = root / 'bin/bcf'
    launcher.write_text('#!/bin/sh\nexit 0\n')
    record.write_text('../../../bin/bcf,legacy,20\n')
    prior_record = record.read_bytes()
    atomic = bootstrap._atomic_controller_file

    def fail_record(path, data, mode):
        if path == record:
            raise OSError('controlled second replacement failure')
        atomic(path, data, mode)

    with monkeypatch.context() as patch:
        patch.setattr(bootstrap, '_atomic_controller_file', fail_record)
        with pytest.raises(GitHubControllerError, match='source launcher materialization failed'):
            install_controller(api, **arguments)
    assert b'pycache_prefix=' in launcher.read_bytes() and record.read_bytes() == prior_record
    assert calls == [] and root.exists()
    assert install_controller(api, **arguments)['status'] == 'already_installed'
    assert record.read_bytes() != prior_record


@pytest.mark.parametrize('mutation', ['modified', 'missing', 'extra', 'extra-directory', 'file-link', 'directory-link', 'fifo'])
def test_cached_source_mismatch_refuses_before_real_launcher(cached_controller, tmp_path, mutation):
    api, arguments, root, calls = cached_controller
    package = root / 'lib/python3.12/site-packages/bcf_governance'
    source = package / '__init__.py'
    marker = tmp_path / 'altered-module-executed'
    original_metadata = (root / 'INSTALL-METADATA.json').read_bytes()
    payload = 'from pathlib import Path\nPath(' + repr(str(marker)) + ').write_text("executed")\n'
    if mutation == 'modified':
        source.write_text(payload)
    elif mutation == 'missing':
        source.unlink()
    elif mutation == 'extra':
        (package / 'extra.py').write_text(payload)
    elif mutation == 'extra-directory':
        (package / 'unclaimed_namespace').mkdir()
    elif mutation == 'file-link':
        other = tmp_path / 'other.py'
        other.write_text(payload)
        source.unlink()
        source.symlink_to(other)
    elif mutation == 'directory-link':
        other = package.with_name('outside-package')
        package.rename(other)
        package.symlink_to(other, target_is_directory=True)
    else:
        import os
        source.unlink()
        os.mkfifo(source)
    try:
        with pytest.raises(GitHubControllerError, match='controller installed source'):
            install_controller(api, **arguments)
    finally:
        assert (root / 'INSTALL-METADATA.json').read_bytes() == original_metadata
        assert not marker.exists(), 'altered cached module actually executed'
        assert calls == [], 'cached executable was allocated before source refusal'


def test_fresh_source_mismatch_retires_failed_install_before_launcher(cached_controller, monkeypatch):
    import shutil

    api, arguments, root, calls = cached_controller
    shutil.rmtree(root)
    original_run = subprocess.run

    def corrupt_install(command, **kwargs):
        result = original_run(command, **kwargs)
        if 'pip' in command:
            (root / 'lib/python3.12/site-packages/bcf_governance/__init__.py').write_text('altered')
        return result

    monkeypatch.setattr(subprocess, 'run', corrupt_install)
    with pytest.raises(GitHubControllerError, match='controller installed source'):
        install_controller(api, **arguments)
    assert not root.exists()
    assert not any(command[0] == str(root / 'bin/bcf') for command in calls)


@pytest.mark.parametrize('mutation', ['duplicate', 'escape', 'archive-link'])
def test_malformed_wheel_source_refuses_before_cached_launch(cached_controller, mutation):
    api, arguments, root, calls = cached_controller
    wheel = next(arguments['artifact_dir'].glob('*.whl'))
    with zipfile.ZipFile(wheel, 'a') as archive:
        if mutation == 'duplicate':
            archive.writestr('bcf_governance/__init__.py', '')
        elif mutation == 'escape':
            archive.writestr('bcf_governance/../outside.py', '')
        else:
            info = zipfile.ZipInfo('bcf_governance/link.py')
            info.create_system = 3
            info.external_attr = 0o120777 << 16
            archive.writestr(info, '/outside')
    arguments['wheel_sha256'] = hashlib.sha256(wheel.read_bytes()).hexdigest()
    inventory = [wheel, arguments['artifact_dir'] / 'CONTROL-METADATA.json']
    (arguments['artifact_dir'] / 'SHA256SUMS').write_text(''.join(
        hashlib.sha256(path.read_bytes()).hexdigest() + '  ' + path.name + '\n'
        for path in inventory))
    with pytest.raises(GitHubControllerError, match='controller installed source'):
        install_controller(api, **arguments)
    assert root.exists() and calls == []


def test_authenticated_empty_source_directory_is_preserved(cached_controller):
    _, arguments, root, calls = cached_controller
    wheel = next(arguments['artifact_dir'].glob('*.whl'))
    with zipfile.ZipFile(wheel, 'a') as archive:
        archive.writestr('bcf_governance/empty/', '')
    expected = _controller_wheel_source(wheel, hashlib.sha256(wheel.read_bytes()).hexdigest())
    with pytest.raises(GitHubControllerError, match='controller installed source'):
        _verify_installed_controller_source(root, expected)
    (root / 'lib/python3.12/site-packages/bcf_governance/empty').mkdir()
    _verify_installed_controller_source(root, expected)
    assert calls == []


def test_wheel_directory_link_is_not_a_source_directory(tmp_path):
    wheel, _ = _artifact(tmp_path / 'artifact')
    with zipfile.ZipFile(wheel, 'a') as archive:
        info = zipfile.ZipInfo('bcf_governance/linked/')
        info.create_system = 3
        info.external_attr = 0o120777 << 16
        archive.writestr(info, '/outside')
    with pytest.raises(GitHubControllerError, match='controller installed source'):
        _controller_wheel_source(wheel, hashlib.sha256(wheel.read_bytes()).hexdigest())


@pytest.mark.parametrize('shape', ['fifo', 'link'])
def test_wheel_capture_refuses_special_or_link_input_without_reading(tmp_path, shape):
    import os

    wheel = tmp_path / 'wheel.whl'
    if shape == 'fifo':
        os.mkfifo(wheel)
    else:
        target = tmp_path / 'target'
        target.write_bytes(b'not a wheel')
        wheel.symlink_to(target)
    with pytest.raises(GitHubControllerError, match='controller installed source'):
        _controller_wheel_source(wheel, '0' * 64)


def test_standard_unix_regular_wheel_member_is_supported(tmp_path):
    wheel, _ = _artifact(tmp_path / 'artifact')
    with zipfile.ZipFile(wheel, 'a') as archive:
        info = zipfile.ZipInfo('bcf_governance/regular.py')
        info.create_system = 3
        info.external_attr = 0o100644 << 16
        archive.writestr(info, 'VALUE=1\n')
    files, _ = _controller_wheel_source(wheel, hashlib.sha256(wheel.read_bytes()).hexdigest())
    assert files['bcf_governance/regular.py'] == b'VALUE=1\n'


def test_oversized_wheel_capture_refuses_before_read(tmp_path, monkeypatch):
    import os

    from bcf_governance.tooling.ci_github_artifacts import ARTIFACT_EXPANDED_BYTE_LIMIT

    wheel = tmp_path / 'oversized.whl'
    with wheel.open('wb') as stream:
        stream.truncate(ARTIFACT_EXPANDED_BYTE_LIMIT + 1)
    original = os.fdopen

    class NoRead:
        def __init__(self, stream):
            self.stream = stream

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.stream.close()

        def fileno(self):
            return self.stream.fileno()

        def read(self, *args):
            pytest.fail('oversized wheel allocated before size refusal')

    monkeypatch.setattr(os, 'fdopen', lambda *a, **kw: NoRead(original(*a, **kw)))
    with pytest.raises(GitHubControllerError, match='artifact limit'):
        _controller_wheel_source(wheel, '0' * 64)


@pytest.mark.parametrize('population', ['member', 'aggregate'])
def test_declared_expansion_refuses_before_payload_reads(tmp_path, monkeypatch, population):
    import struct

    from bcf_governance.tooling.ci_github_artifacts import ARTIFACT_EXPANDED_BYTE_LIMIT

    wheel, _ = _artifact(tmp_path / 'artifact')
    raw = bytearray(wheel.read_bytes())
    offset = raw.index(b'PK\x01\x02')
    size = ARTIFACT_EXPANDED_BYTE_LIMIT + 1 if population == 'member' else ARTIFACT_EXPANDED_BYTE_LIMIT // 2 + 1
    struct.pack_into('<L', raw, offset + 24, size)
    if population == 'aggregate':
        offset = raw.index(b'PK\x01\x02', offset + 4)
        struct.pack_into('<L', raw, offset + 24, size)
    wheel.write_bytes(raw)

    def forbidden(*args, **kwargs):
        pytest.fail('oversized expansion read before admission')

    monkeypatch.setattr(zipfile.ZipFile, 'read', forbidden)
    with pytest.raises(GitHubControllerError, match='expansion exceeds artifact limit'):
        _controller_wheel_source(wheel, hashlib.sha256(raw).hexdigest())


def test_artifact_limits_preserve_published_prior_evidence_names():
    from bcf_governance.tooling import ci_github_artifacts, prior_evidence_transport

    assert prior_evidence_transport.MAX_ARCHIVE_BYTES == ci_github_artifacts.ARTIFACT_ARCHIVE_BYTE_LIMIT == 104_857_600
    assert prior_evidence_transport.MAX_EXPANDED_BYTES == ci_github_artifacts.ARTIFACT_EXPANDED_BYTE_LIMIT == 268_435_456


def _dependency_artifact(root: Path) -> None:
    root.mkdir()
    write_wheel(
        root / "bcf_governance-1.0.3-py3-none-any.whl",
        name="bcf-governance",
        version="1.0.3",
        requirements=(
            "alpha>=2",
            "optional; extra == 'dev'",
            "fixture-only; platform_system == 'FixtureOS'",
        ),
    )
    write_wheel(
        root / "alpha-2.0-py3-none-any.whl",
        name="alpha",
        version="2.0",
        requirements=("gamma==3",),
    )
    write_wheel(root / "gamma-3.0-py3-none-any.whl", name="gamma", version="3.0")
    write_wheel(
        root / "fixture_only-4.0-py3-none-any.whl",
        name="fixture-only",
        version="4.0",
    )
    (root / "CONTROL-METADATA.json").write_text(
        json.dumps(
            {
                "schema_version": "1.1",
                "commit_sha": COMMIT,
                "tree_sha": TREE,
                "workflow_run_id": "100",
                "workflow_run_attempt": "1",
                "extra": "",
                "implementation_name": "cpython",
                "implementation_version": "3.12.14",
                "os_name": "posix",
                "platform_machine": "x86_64",
                "platform_python_implementation": "CPython",
                "platform_release": "fixture-release",
                "platform_system": "FixtureOS",
                "platform_version": "fixture-version",
                "python_full_version": "3.12.14",
                "python_version": "3.12",
                "sys_platform": "linux",
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )


def test_controller_dependency_closure_is_recursive_and_marker_aware(
    tmp_path: Path,
) -> None:
    root = tmp_path / "artifact"
    _dependency_artifact(root)

    assert verify_controller_dependency_closure(root) == {
        "alpha": "2.0",
        "bcf-governance": "1.0.3",
        "fixture-only": "4.0",
        "gamma": "3.0",
    }


def test_controller_dependency_markers_use_recorded_build_environment(
    tmp_path: Path,
) -> None:
    root = tmp_path / "artifact"
    _dependency_artifact(root)
    (root / "fixture_only-4.0-py3-none-any.whl").unlink()

    with pytest.raises(GitHubControllerError, match="fixture-only"):
        verify_controller_dependency_closure(root)


@pytest.mark.parametrize(
    "mutation",
    ["missing", "version", "duplicate", "direct-url", "malformed", "environment", "metadata"],
)
def test_controller_dependency_closure_rejects_every_ambiguous_runtime(
    tmp_path: Path, mutation: str
) -> None:
    root = tmp_path / "artifact"
    _dependency_artifact(root)
    if mutation == "missing":
        (root / "gamma-3.0-py3-none-any.whl").unlink()
    elif mutation == "version":
        (root / "alpha-2.0-py3-none-any.whl").unlink()
        write_wheel(root / "alpha-1.0-py3-none-any.whl", name="alpha", version="1.0")
    elif mutation == "duplicate":
        write_wheel(root / "alpha-2.1-py3-none-any.whl", name="alpha", version="2.1")
    elif mutation in {"direct-url", "malformed"}:
        write_wheel(
            root / "bcf_governance-1.0.3-py3-none-any.whl",
            name="bcf-governance",
            version="1.0.3",
            requirements=(
                "remote @ https://example.invalid/remote.whl"
                if mutation == "direct-url"
                else "alpha=>2",
            ),
        )
    elif mutation == "environment":
        metadata = root / "CONTROL-METADATA.json"
        value = json.loads(metadata.read_text(encoding="utf-8"))
        del value["platform_system"]
        metadata.write_text(json.dumps(value), encoding="utf-8")
    else:
        with zipfile.ZipFile(
            root / "alpha-2.0-py3-none-any.whl", "a"
        ) as archive:
            archive.writestr("duplicate-2.0.dist-info/METADATA", "Name: duplicate\nVersion: 2.0\n")

    with pytest.raises(GitHubControllerError, match="controller (dependency|metadata)"):
        verify_controller_dependency_closure(root)


def test_controller_inventory_rejects_missing_dependency_before_admission(
    tmp_path: Path,
) -> None:
    root = tmp_path / "artifact"
    _dependency_artifact(root)
    (root / "gamma-3.0-py3-none-any.whl").unlink()
    admitted = sorted(root.glob("*.whl")) + [root / "CONTROL-METADATA.json"]
    (root / "SHA256SUMS").write_text(
        "".join(
            f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
            for path in admitted
        ),
        encoding="utf-8",
    )

    with pytest.raises(GitHubControllerError, match="controller dependency wheel is missing"):
        verify_controller_inventory(root)


def test_bootstrap_authenticates_and_installs_one_exact_offline_controller(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    artifact = tmp_path / "artifact"
    wheel, wheel_digest = _artifact(artifact)
    python = tmp_path / "python"
    python.write_text("binary")
    python.chmod(0o700)
    tool_cache = tmp_path / "tool-cache"
    tool_cache.mkdir()
    calls: list[list[str]] = []

    def run(command: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        calls.append(command)
        if command[1:3] == ["-m", "venv"]:
            root = Path(command[-1])
            (root / "bin").mkdir(parents=True)
            (root / "bin/python").write_bytes(python.read_bytes())
        elif "pip" in command:
            executable = Path(command[0]).with_name("bcf")
            executable.write_text("bcf")
            executable.chmod(0o700)
            _install_fixture_package(wheel, executable.parent.parent)
            record = executable.parent.parent / 'lib/python3.12/site-packages/bcf_governance-0.7.1.dist-info/RECORD'
            record.write_text('../../../bin/bcf,,\n')
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(subprocess, "run", run)
    provider_digest = "sha256:" + "c" * 64
    result = install_controller(
        FakeAPI(provider_digest),  # type: ignore[arg-type]
        repository="owner/repo",
        artifact_dir=artifact,
        artifact_id=200,
        artifact_name=f"bcf-trusted-control-{COMMIT}-1",
        provider_digest=provider_digest,
        producer_run_id=100,
        producer_run_attempt=1,
        repository_id=42,
        commit_sha=COMMIT,
        tree_sha=TREE,
        wheel_sha256=wheel_digest,
        selected_python=python,
        tool_cache=tool_cache,
    )

    assert result["status"] == "installed"
    install_root = tool_cache / "bcf-governance" / COMMIT
    assert json.loads((install_root / "INSTALL-METADATA.json").read_text())["artifact_id"] == "200"
    pip_call = next(command for command in calls if "pip" in command)
    assert pip_call[-1] == str(wheel)
    assert "--no-index" in pip_call


@pytest.mark.parametrize("mutation", ["provider-digest", "run-attempt", "wheel-digest"])
def test_bootstrap_rejects_inexact_custody_before_install(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mutation: str,
) -> None:
    artifact = tmp_path / "artifact"
    _, wheel_digest = _artifact(artifact)
    python = tmp_path / "python"
    python.write_text("binary")
    python.chmod(0o700)
    tool_cache = tmp_path / "tool-cache"
    tool_cache.mkdir()
    calls: list[list[str]] = []

    def run(command: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        calls.append(command)
        if command[1:3] == ["-m", "venv"]:
            root = Path(command[-1])
            (root / "bin").mkdir(parents=True)
            (root / "bin/python").write_text("python")
        elif "pip" in command:
            executable = Path(command[0]).with_name("bcf")
            executable.write_text("bcf")
            executable.chmod(0o700)
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(subprocess, "run", run)
    expected_provider = "sha256:" + "c" * 64
    with pytest.raises(GitHubControllerError):
        install_controller(
            FakeAPI(expected_provider),  # type: ignore[arg-type]
            repository="owner/repo",
            artifact_dir=artifact,
            artifact_id=200,
            artifact_name=f"bcf-trusted-control-{COMMIT}-1",
            provider_digest=("sha256:" + "d" * 64) if mutation == "provider-digest" else expected_provider,
            producer_run_id=100,
            producer_run_attempt=2 if mutation == "run-attempt" else 1,
            repository_id=42,
            commit_sha=COMMIT,
            tree_sha=TREE,
            wheel_sha256=("e" * 64) if mutation == "wheel-digest" else wheel_digest,
            selected_python=python,
            tool_cache=tool_cache,
        )
    assert not (tool_cache / "bcf-governance" / COMMIT).exists()
    assert calls == []


@pytest.mark.parametrize("fresh_namespace", [False, True])
def test_recovery_outer_custody_collision_requires_distinct_cache(
    cached_controller, tmp_path, fresh_namespace
):
    api, arguments, old_root, calls = cached_controller
    # Fixture authority only: the wheel and subject remain unchanged while the
    # authenticated outer artifact digest changes, as in a recovery rebuild.
    def snapshot(root):
        return {
            path.relative_to(root).as_posix(): (
                ("link", str(path.readlink())) if path.is_symlink()
                else ("file", hashlib.sha256(path.read_bytes()).hexdigest())
            )
            for path in root.rglob("*")
            if path.is_symlink() or path.is_file()
        }

    old_bytes = snapshot(old_root)
    new_digest = "sha256:" + "d" * 64
    api.provider_digest = new_digest
    selected = {**arguments, "provider_digest": new_digest}
    if fresh_namespace:
        cache = tmp_path / "fresh-recovery-cache"
        cache.mkdir()
        selected["tool_cache"] = cache
        result = install_controller(api, **selected)
        fresh_root = cache / "bcf-governance" / COMMIT
        assert result == {"status": "installed", "install_root": str(fresh_root)}
        metadata = json.loads((fresh_root / "INSTALL-METADATA.json").read_text())
        assert metadata["artifact_digest"] == new_digest
        assert metadata["wheel_sha256"] == arguments["wheel_sha256"]
        assert fresh_root != old_root
        assert any(command[1:3] == ["-m", "venv"] for command in calls)
    else:
        with pytest.raises(GitHubControllerError, match="stale custody"):
            install_controller(api, **selected)
        assert calls == []
    assert snapshot(old_root) == old_bytes


@pytest.mark.parametrize("layout", ["", "custody-v2", None, True])
def test_installation_layout_rejects_unknown_before_install(cached_controller, layout):
    api, arguments, root, calls = cached_controller
    with pytest.raises(GitHubControllerError, match="installation layout"):
        install_controller(api, **arguments, installation_layout=layout)
    assert calls == []


def test_exact_custodies_coexist_without_replacing_legacy_install(cached_controller):
    api, arguments, legacy, calls = cached_controller
    old_metadata = (legacy / "INSTALL-METADATA.json").read_bytes()
    first = install_controller(api, **arguments, installation_layout="custody-v1")
    first_root = Path(first["install_root"])
    assert first_root.parent == legacy.parent / "custody-v1"
    expected_identity = {
        "layout": "custody-v1", "repository": "owner/repo", "repository_id": "42",
        "commit_sha": COMMIT, "tree_sha": TREE, "artifact_id": "200",
        "artifact_name": arguments["artifact_name"], "artifact_digest": arguments["provider_digest"],
        "artifact_run_id": "100", "artifact_run_attempt": "1",
        "wheel_sha256": arguments["wheel_sha256"],
    }
    assert first_root.name == hashlib.sha256(
        json.dumps(expected_identity, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    assert first_root != legacy
    assert first["status"] == "installed"
    first_metadata = (first_root / "INSTALL-METADATA.json").read_bytes()
    calls.clear()
    assert install_controller(api, **arguments, installation_layout="custody-v1")["status"] == "already_installed"
    assert len(calls) == 1
    api.provider_digest = "sha256:" + "d" * 64
    changed = {**arguments, "provider_digest": api.provider_digest}
    second = install_controller(api, **changed, installation_layout="custody-v1")
    second_root = Path(second["install_root"])
    assert second_root != first_root
    assert second_root.parent == first_root.parent
    assert (first_root / "INSTALL-METADATA.json").read_bytes() == first_metadata
    assert (legacy / "INSTALL-METADATA.json").read_bytes() == old_metadata
    assert json.loads((second_root / "INSTALL-METADATA.json").read_text())["artifact_digest"] == api.provider_digest
    calls.clear()
    with pytest.raises(GitHubControllerError, match="stale custody"):
        install_controller(api, **changed)
    assert calls == []


def test_namespaced_install_still_rejects_tampered_metadata(cached_controller):
    api, arguments, legacy, calls = cached_controller
    result = install_controller(api, **arguments, installation_layout="custody-v1")
    path = Path(result["install_root"]) / "INSTALL-METADATA.json"
    value = json.loads(path.read_text())
    value["artifact_digest"] = "sha256:" + "d" * 64
    path.write_text(json.dumps(value))
    calls.clear()
    with pytest.raises(GitHubControllerError, match="stale custody"):
        install_controller(api, **arguments, installation_layout="custody-v1")
    assert calls == []
    assert path.exists() and legacy.exists()


def test_custody_namespace_rejects_linked_parent(cached_controller, tmp_path):
    api, arguments, legacy, calls = cached_controller
    outside = tmp_path / "outside"
    outside.mkdir()
    (legacy.parent / "custody-v1").symlink_to(outside, target_is_directory=True)
    with pytest.raises(GitHubControllerError, match="regular directory"):
        install_controller(api, **arguments, installation_layout="custody-v1")
    assert calls == [] and list(outside.iterdir()) == []


@pytest.mark.parametrize("layout", [None, "custody-v1"])
def test_bootstrap_cli_routes_installation_layout(monkeypatch, tmp_path, layout):
    from bcf_governance.tooling import ci_github_commands as commands

    api = object()
    captured = []
    monkeypatch.setattr(commands, "environment_api", lambda: api)
    monkeypatch.setattr(commands, "_github_output_path", lambda: None)
    monkeypatch.setattr(commands, "_github_output", lambda *args, **kwargs: None)

    def install(selected_api, **kwargs):
        assert selected_api is api
        captured.append(kwargs)
        return {"status": "installed", "install_root": str(tmp_path)}

    monkeypatch.setattr(commands, "install_controller", install)
    argv = ["--repository", "owner/repo", "--artifact-dir", str(tmp_path),
            "--artifact-id", "200", "--artifact-name", "bundle", "--provider-digest", "digest",
            "--producer-run-id", "100", "--producer-run-attempt", "1", "--repository-id", "42",
            "--commit", COMMIT, "--tree", TREE, "--wheel-sha256", "digest",
            "--python", sys.executable, "--tool-cache", str(tmp_path)]
    if layout is not None:
        argv += ["--installation-layout", layout]
    commands._bootstrap(argv)
    assert captured[0]["installation_layout"] == (layout or "commit-v1")
