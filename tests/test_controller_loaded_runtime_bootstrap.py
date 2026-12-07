"""Connected loaded-file mode keeps93defaults and explicit conditional image scope."""
from pathlib import Path

import pytest

from bcf_governance.tooling import ci_controller_loaded_runtime_image as image_owner
from bcf_governance.tooling import ci_github_bootstrap as owner
from bcf_governance.tooling import evidence_process_supervisor
from bcf_governance.tooling.ci_github_identity import GitHubControllerError
from tests import test_controller_loaded_runtime_image as images
from tests import test_controller_runtime_bootstrap as prior

pytest_plugins = ('tests.test_ci_github_bootstrap',)


def add_loaded_worker(fixture, monkeypatch, source=None):
    monkeypatch.setattr(prior, 'MEMBER', owner._LOADED_RUNTIME_OBSERVER_MEMBER)
    if source is None:
        source = Path(owner.__file__).with_name('ci_controller_loaded_runtime_observer.py').read_bytes()
    return prior._with_worker(fixture, source)


@pytest.mark.parametrize('base,loaded,selection', [
    (False, True, Path('/selection.yml')), (True, False, Path('/selection.yml')),
    (True, True, None), (True, True, '/selection.yml'),
    (True, None, None), (True, 0, None), (True, 'true', None),
])
def test_partial_or_nontyped_loaded_request_refuses_before_provider(cached_controller, base, loaded, selection):
    _, args, _, calls = cached_controller
    class NoProvider:
        def __getattr__(self, name):
            pytest.fail('provider contacted before request shape rejection')
    with pytest.raises(GitHubControllerError, match='loaded runtime'):
        owner.install_controller(NoProvider(), **args, observe_current_runtime=base,
                                 observe_current_loaded_runtime=loaded, loaded_runtime_selection=selection)
    assert calls == []


def test_missing_current_loaded_worker_is_unsupported_before_image_read(cached_controller, monkeypatch):
    api, args, _, _ = cached_controller
    prior._effective(monkeypatch, api, args)
    monkeypatch.setattr(image_owner, 'prepare_loaded_runtime_image',
                        lambda *a, **k: pytest.fail('image read without fixed N worker'))
    result = owner.install_controller(api, **args, observe_current_runtime=True,
        observe_current_loaded_runtime=True, loaded_runtime_selection=Path('/does-not-exist.yml'))
    assert result['runtime_observation']['status'] == 'unsupported'
    assert result['runtime_observation']['native_policy_selected'] is False


def test_invalid_image_pin_refuses_before_interpreter_allocation(cached_controller, monkeypatch, tmp_path):
    api, args, _, calls = cached_controller
    add_loaded_worker(cached_controller, monkeypatch)
    prior._effective(monkeypatch, api, args)
    path, policy, _, _ = images.selection(tmp_path)
    import yaml
    policy['expected_archive_sha256'] = '0' * 64
    path.write_text(yaml.safe_dump(policy))
    monkeypatch.setattr(evidence_process_supervisor, 'run_owned_command',
                        lambda *a, **k: pytest.fail('worker launched before image authentication'))
    with pytest.raises(GitHubControllerError, match='loaded image'):
        owner.install_controller(api, **args, observe_current_runtime=True,
            observe_current_loaded_runtime=True, loaded_runtime_selection=path)
    assert calls == []


def test_real_host_files_refuse_unrelated_tiny_image_before_launcher(cached_controller, monkeypatch, tmp_path):
    api, args, _, calls = cached_controller
    add_loaded_worker(cached_controller, monkeypatch)
    prior._effective(monkeypatch, api, args)
    path, _, _, _ = images.selection(tmp_path)
    with pytest.raises(GitHubControllerError, match='mapped file differs'):
        owner.install_controller(api, **args, observe_current_runtime=True,
            observe_current_loaded_runtime=True, loaded_runtime_selection=path)
    assert calls == []


@pytest.mark.parametrize('source', [b"print('{}')\n", b"print('x' * 2097152)\n"])
def test_malformed_or_flooded_loaded_output_refuses(cached_controller, monkeypatch, tmp_path, source):
    api, args, _, calls = cached_controller
    add_loaded_worker(cached_controller, monkeypatch, source)
    prior._effective(monkeypatch, api, args)
    path, _, _, _ = images.selection(tmp_path)
    with pytest.raises(GitHubControllerError, match='loaded runtime observer'):
        owner.install_controller(api, **args, observe_current_runtime=True,
            observe_current_loaded_runtime=True, loaded_runtime_selection=path)
    assert calls == []
