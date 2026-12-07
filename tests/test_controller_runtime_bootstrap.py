"""Fixed current-controller worker provenance, never runtime model authority."""
import hashlib
import json
import zipfile
from pathlib import Path

import pytest

from bcf_governance.tooling import ci_github_bootstrap as owner
from bcf_governance.tooling import evidence_process_supervisor, routine_controller_provider
from bcf_governance.tooling.ci_github_identity import GitHubControllerError

pytest_plugins = ('tests.test_ci_github_bootstrap',)

MEMBER = 'bcf_governance/tooling/ci_controller_runtime_observer.py'


def _pin(args):
    return dict(zip((
        'BCF_BOOTSTRAP_ARTIFACT_ID', 'BCF_BOOTSTRAP_ARTIFACT_NAME',
        'BCF_BOOTSTRAP_ARTIFACT_DIGEST', 'BCF_BOOTSTRAP_RUN_ID',
        'BCF_BOOTSTRAP_RUN_ATTEMPT', 'BCF_BOOTSTRAP_COMMIT_SHA',
        'BCF_BOOTSTRAP_TREE_SHA', 'BCF_BOOTSTRAP_REPOSITORY_ID',
        'BCF_BOOTSTRAP_WHEEL_SHA256'),
        (str(args[key]) for key in ('artifact_id', 'artifact_name', 'provider_digest',
         'producer_run_id', 'producer_run_attempt', 'commit_sha', 'tree_sha',
         'repository_id', 'wheel_sha256')), strict=True))


def _effective(monkeypatch, api, args, pin=None):
    def resolve(observed, *, repository):
        assert observed is api and repository == args['repository']
        return {'pin': _pin(args) if pin is None else pin}
    monkeypatch.setattr(routine_controller_provider, 'resolve_effective_controller', resolve)


def _with_worker(fixture, source=None):
    api, args, root, calls = fixture
    wheel = next(args['artifact_dir'].glob('bcf_governance-*.whl'))
    if source is None:
        path = Path(owner.__file__).with_name('ci_controller_runtime_observer.py')
        source = path.read_bytes() if path.exists() else b"print('feature absent')\n"
    with zipfile.ZipFile(wheel) as archive:
        entries = {name: archive.read(name) for name in archive.namelist()}
    entries[MEMBER] = source
    with zipfile.ZipFile(wheel, 'w') as archive:
        for name, value in entries.items():
            archive.writestr(name, value)
    args['wheel_sha256'] = hashlib.sha256(wheel.read_bytes()).hexdigest()
    metadata = args['artifact_dir'] / 'CONTROL-METADATA.json'
    (args['artifact_dir'] / 'SHA256SUMS').write_text(''.join(
        hashlib.sha256(path.read_bytes()).hexdigest() + '  ./' + path.name + '\n'
        for path in (wheel, metadata)))
    site, = root.glob('lib/*/site-packages')
    path = site / MEMBER
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(source)
    install_metadata = root / 'INSTALL-METADATA.json'
    value = json.loads(install_metadata.read_bytes())
    value['wheel_sha256'] = args['wheel_sha256']
    install_metadata.write_text(json.dumps(value))
    return source


def test_actual_current_worker_reports_only_unqualified_executable(cached_controller, monkeypatch):
    api, args, root, _ = cached_controller
    source = _with_worker(cached_controller)
    _effective(monkeypatch, api, args)
    result = owner.install_controller(api, **args, observe_current_runtime=True)
    observation = result['runtime_observation']
    assert result['status'] == 'already_installed'
    assert observation['status'] == 'observed'
    assert observation['controller'] == _pin(args)
    assert observation['worker_sha256'] == hashlib.sha256(source).hexdigest()
    body = observation['observation']
    assert body['executable'] == {'sha256': hashlib.sha256(Path('/proc/self/exe').read_bytes()).hexdigest(),
                                  'bytes': Path('/proc/self/exe').stat().st_size}
    assert body['isolation'] == {'isolated': 1, 'no_site': 1, 'dont_write_bytecode': 1}
    for value in (observation, body):
        assert value['authority'] is value['execution_qualified'] is value['runtime_context_qualified'] is False
        assert 'runtime_context' not in value


def test_old_current_controller_is_unsupported_without_candidate_fallback(cached_controller, monkeypatch):
    api, args, root, _ = cached_controller
    _effective(monkeypatch, api, args)
    marker = root / 'candidate-worker-executed'
    (root / Path(MEMBER).name).write_text('from pathlib import Path\nPath(' + repr(str(marker)) + ').touch()\n')
    monkeypatch.setattr(evidence_process_supervisor, 'run_owned_command',
                        lambda *a, **k: pytest.fail('candidate worker selected'))
    result = owner.install_controller(api, **args, observe_current_runtime=True)
    assert result['runtime_observation']['status'] == 'unsupported'
    assert not marker.exists()


@pytest.mark.parametrize('field', list(_pin(dict(
    artifact_id=200, artifact_name='name', provider_digest='digest', producer_run_id=100,
    producer_run_attempt=1, commit_sha='commit', tree_sha='tree', repository_id=42,
    wheel_sha256='wheel'))))
def test_every_effective_controller_coordinate_is_required(cached_controller, monkeypatch, field):
    api, args, _, calls = cached_controller
    pin = _pin(args)
    pin[field] = ('9' if pin[field].isdigit() else 'd' * 40 if field.endswith(('COMMIT_SHA', 'TREE_SHA'))
                  else 'sha256:' + 'd' * 64 if field.endswith('ARTIFACT_DIGEST')
                  else 'd' * 64 if field.endswith('WHEEL_SHA256') else 'other-name')
    _effective(monkeypatch, api, args, pin)
    with pytest.raises(GitHubControllerError):
        owner.install_controller(api, **args, observe_current_runtime=True)
    assert calls == []


def test_default_bootstrap_retains_return_shape_and_does_not_resolve(cached_controller, monkeypatch):
    api, args, root, _ = cached_controller
    monkeypatch.setattr(routine_controller_provider, 'resolve_effective_controller',
                        lambda *a, **k: pytest.fail('default activated observation'))
    assert owner.install_controller(api, **args) == {
        'status': 'already_installed', 'install_root': str(root)}


@pytest.mark.parametrize('flag', [None, 0, 'true', {}])
def test_nonboolean_request_refuses_before_launch(cached_controller, flag):
    api, args, _, calls = cached_controller
    with pytest.raises(GitHubControllerError, match='boolean'):
        owner.install_controller(api, **args, observe_current_runtime=flag)
    assert calls == []


@pytest.mark.parametrize('source', [
    b"print('not JSON')\n",
    b"print('{\"authority\":false,\"authority\":true}')\n",
    b"print('{\"runtime_context\":{}}')\n",
    b"print('{}')\n",
    b'',
])
def test_bad_worker_refuses_before_public_launcher(cached_controller, monkeypatch, source):
    api, args, _, calls = cached_controller
    _with_worker(cached_controller, source)
    _effective(monkeypatch, api, args)
    with pytest.raises(GitHubControllerError, match='observer'):
        owner.install_controller(api, **args, observe_current_runtime=True)
    assert calls == []


def test_candidate_cwd_module_cannot_shadow_worker_imports(cached_controller, monkeypatch):
    api, args, root, _ = cached_controller
    _with_worker(cached_controller)
    _effective(monkeypatch, api, args)
    marker = root / 'candidate-json-executed'
    (root / 'json.py').write_text('from pathlib import Path\nPath(' + repr(str(marker)) + ').touch()\n')
    result = owner.install_controller(api, **args, observe_current_runtime=True)
    assert result['runtime_observation']['status'] == 'observed'
    assert not marker.exists()


def test_late_wheel_path_replacement_cannot_change_captured_worker(cached_controller, monkeypatch):
    api, args, root, _ = cached_controller
    source = _with_worker(cached_controller)
    _effective(monkeypatch, api, args)
    wheel = next(args['artifact_dir'].glob('bcf_governance-*.whl'))
    original = evidence_process_supervisor.run_owned_command
    def run(command, **kwargs):
        assert kwargs['input_bytes'] == source and kwargs['env'] == {}
        wheel.write_bytes(b'late replaced wheel')
        return original(command, **kwargs)
    monkeypatch.setattr(evidence_process_supervisor, 'run_owned_command', run)
    result = owner.install_controller(api, **args, observe_current_runtime=True)
    assert result['runtime_observation']['worker_sha256'] == hashlib.sha256(source).hexdigest()


def test_real_worker_timeout_refuses_before_launcher(cached_controller, monkeypatch):
    api, args, _, calls = cached_controller
    _with_worker(cached_controller, b'import time\ntime.sleep(60)\n')
    _effective(monkeypatch, api, args)
    original = evidence_process_supervisor.run_owned_command
    def run(command, **kwargs):
        assert kwargs['timeout_seconds'] == 30 and kwargs['cleanup_seconds'] == 10
        kwargs.update(timeout_seconds=0.1, cleanup_seconds=1)
        return original(command, **kwargs)
    monkeypatch.setattr(evidence_process_supervisor, 'run_owned_command', run)
    with pytest.raises(GitHubControllerError, match='observer'):
        owner.install_controller(api, **args, observe_current_runtime=True)
    assert calls == []


@pytest.mark.parametrize('requested', [False, True])
def test_real_bootstrap_cli_connects_optional_observation(cached_controller, monkeypatch,
                                                          tmp_path, capsys, requested):
    from bcf_governance.tooling import ci_github_commands
    api, args, _, _ = cached_controller
    if requested:
        _with_worker(cached_controller)
        _effective(monkeypatch, api, args)
    else:
        monkeypatch.setattr(routine_controller_provider, 'resolve_effective_controller',
                            lambda *a, **k: pytest.fail('default CLI activated observer'))
    output = tmp_path / 'github-output'
    output.touch()
    monkeypatch.setattr(ci_github_commands, 'environment_api', lambda: api)
    monkeypatch.setattr(ci_github_commands, '_github_output_path', lambda: output)
    argv = []
    for flag, key in [('repository', 'repository'), ('artifact-dir', 'artifact_dir'),
                      ('artifact-id', 'artifact_id'), ('artifact-name', 'artifact_name'),
                      ('provider-digest', 'provider_digest'), ('producer-run-id', 'producer_run_id'),
                      ('producer-run-attempt', 'producer_run_attempt'), ('repository-id', 'repository_id'),
                      ('commit', 'commit_sha'), ('tree', 'tree_sha'), ('wheel-sha256', 'wheel_sha256'),
                      ('python', 'selected_python'), ('tool-cache', 'tool_cache')]:
        argv.extend(['--' + flag, str(args[key])])
    if requested:
        argv.append('--observe-current-runtime')
    ci_github_commands._bootstrap(argv)
    result = json.loads(capsys.readouterr().out.splitlines()[-1])
    if requested:
        assert result['runtime_observation']['status'] == 'observed'
        assert result['runtime_observation']['authority'] is False
    else:
        assert set(result) == {'status', 'install_root'}
    assert 'runtime_context' not in output.read_text()


def test_fresh_observer_succeeds_with_same_authenticated_worker(cached_controller, monkeypatch, tmp_path):
    api, args, warm_root, _ = cached_controller
    _with_worker(cached_controller)
    args = {**args, 'tool_cache': tmp_path / 'fresh-tool-cache'}
    args['tool_cache'].mkdir()
    _effective(monkeypatch, api, args)
    result = owner.install_controller(api, **args, observe_current_runtime=True)
    assert result['status'] == 'installed'
    assert result['runtime_observation']['status'] == 'observed'
    assert Path(result['install_root']).is_dir() and warm_root.is_dir()


def test_fresh_observer_failure_preserves_warm_cache(cached_controller, monkeypatch, tmp_path):
    api, args, warm_root, calls = cached_controller
    _with_worker(cached_controller, b"print('{}')\n")
    args = {**args, 'tool_cache': tmp_path / 'fresh-tool-cache'}
    args['tool_cache'].mkdir()
    _effective(monkeypatch, api, args)
    with pytest.raises(GitHubControllerError, match='observer output'):
        owner.install_controller(api, **args, observe_current_runtime=True)
    assert not (args['tool_cache'] / 'bcf-governance' / args['commit_sha']).exists()
    assert warm_root.is_dir()
    assert not any(command[-2:] == ['ci-github', '--help'] for command in calls)
