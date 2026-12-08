"""Unexecuted inert image/loaded-file comparison controls; no runtime approval."""
from __future__ import annotations

import copy
import hashlib

import pytest
import yaml
from test_native_image_files import arguments
from test_native_loader_closure import elf

from bcf_governance.tooling.ci_controller_loaded_runtime_image import (
    match_loaded_runtime_image,
    prepare_loaded_runtime_image,
)
from bcf_governance.tooling.ci_github_identity import GitHubControllerError


def selection(tmp_path):
    program, library, config = elf(interpreter='/lib/loader.so'), elf(), b'configuration'
    args = arguments([[('bin', 'directory', None), ('lib', 'directory', None),
                       ('etc', 'directory', None), ('bin/program', 'file', program),
                       ('lib/loader.so', 'file', library), ('etc/config', 'file', config),
                       ('bin/alias', 'symlink', '/bin/program'),
                       ('bin/extra', 'file', elf())]])
    archive = args.pop('archive_bytes')
    (tmp_path / 'image.tar').write_bytes(archive)
    value = dict(args, archive_path='image.tar', roots=['/bin/program'],
                 search_directories=['/lib'], max_elf_files=16, max_elf_bytes=65536)
    path = tmp_path / 'selection.yml'
    path.write_text(yaml.safe_dump(value))
    return path, value, program, config


def observation(program, config=None, *, path='/bin/program'):
    maps = f'1000-2000 r-xp 00000000 08:01 7 {path}\n'
    files = [dict(device_major=8, device_minor=1, inode=7, paths=[path],
                  bytes=len(program), sha256=hashlib.sha256(program).hexdigest())]
    if config is not None:
        maps += '3000-4000 r--p 00000000 08:01 8 /etc/config\n'
        files.append(dict(device_major=8, device_minor=1, inode=8, paths=['/etc/config'],
                          bytes=len(config), sha256=hashlib.sha256(config).hexdigest()))
    maps += ('5000-6000 rw-p 00000000 00:00 0 [heap]\n'
             '7000-8000 r--p 00000000 00:00 0 [vvar]\n'
             '9000-a000 r-xp 00000000 00:00 0 [vdso]\n')
    executable = {k: files[0][k] for k in ('device_major', 'device_minor', 'inode', 'bytes', 'sha256')}
    return dict(schema_version='1.0', kind='controller_loaded_runtime_bootstrap_observation',
        authority=False, execution_qualified=False, runtime_context_qualified=False,
        maps_before=maps, maps_after=maps, files=files, executable=executable,
        isolation=dict(isolated=1, no_site=1, dont_write_bytecode=1),
        anonymous_nonexec_changed=False, unresolved_kernel_mappings=['[vdso]', '[vvar]'])


def test_actual_image_owners_match_all_backing_files_and_leave_unused_pool_unobserved(tmp_path):
    path, _, program, config = selection(tmp_path)
    view = prepare_loaded_runtime_image(path)
    value = observation(program, config)
    before = copy.deepcopy(value)
    result = match_loaded_runtime_image(view, value)
    assert result['scope'] == 'conditional_loaded_file_applicability'
    assert result['unobserved_selected_files'] == ['/lib/loader.so']
    assert result['mapped_files'] == value['files'] and value == before
    assert result['unresolved_kernel_mappings'] == ['[vdso]', '[vvar]']
    assert all(result[k] is False for k in ('authority', 'execution_qualified', 'native_qualified',
        'security_qualified', 'model_qualified', 'namespace_qualified', 'frame_qualified',
        'memory_qualified', 'relocation_qualified', 'runtime_context_qualified'))


@pytest.mark.parametrize('mutation', ['digest', 'size', 'missing-record', 'unknown-path', 'alias', 'outside-closure', 'deleted', 'extra-record'])
def test_mismatched_or_incomplete_actual_files_refuse(tmp_path, mutation):
    path, _, program, config = selection(tmp_path)
    view = prepare_loaded_runtime_image(path)
    value = observation(program, config)
    if mutation == 'digest':
        value['files'][1]['sha256'] = 'f' * 64
    elif mutation == 'size':
        value['files'][1]['bytes'] += 1
    elif mutation == 'missing-record':
        value['files'].pop()
    elif mutation in {'unknown-path', 'alias', 'outside-closure', 'deleted'}:
        other = {'unknown-path': '/missing', 'alias': '/bin/alias',
                 'outside-closure': '/bin/extra', 'deleted': '/bin/program (deleted)'}[mutation]
        value = observation(program if mutation != 'outside-closure' else elf(), path=other)
    else:
        value['files'].append(copy.deepcopy(value['files'][0]))
    with pytest.raises(GitHubControllerError):
        match_loaded_runtime_image(view, value)


def test_anonymous_nonexecuting_movement_remains_explicit(tmp_path):
    path, _, program, _ = selection(tmp_path)
    value = observation(program)
    value['maps_after'] = value['maps_before'].replace('5000-6000', '5000-6800')
    value['anonymous_nonexec_changed'] = True
    result = match_loaded_runtime_image(prepare_loaded_runtime_image(path), value)
    assert result['anonymous_nonexec_changed'] is True


@pytest.mark.parametrize('key,value', [
    ('max_archive_bytes', True), ('max_expanded_bytes', 1024**3 + 1),
    ('max_members', 100001), ('max_file_members', 0), ('max_elf_files', 513),
    ('max_elf_bytes', 512 * 1024**2 + 1), ('roots', ['/bin/../bin/program']),
    ('roots', ['/bin/program', '/bin/program']), ('search_directories', ['/lib/']),
    ('expected_archive_sha256', '0' * 64), ('expected_manifest_digest', 'sha256:' + '0' * 64),
])
def test_invalid_selection_or_archive_subject_refuses_before_observer_allocation(tmp_path, key, value):
    path, policy, _, _ = selection(tmp_path)
    policy[key] = value
    path.write_text(yaml.safe_dump(policy))
    with pytest.raises(GitHubControllerError):
        prepare_loaded_runtime_image(path)


@pytest.mark.parametrize('mutation', ['duplicate', 'unknown', 'oversized', 'selection-link', 'archive-link'])
def test_selection_file_population_is_closed_and_bounded(tmp_path, mutation):
    path, policy, _, _ = selection(tmp_path)
    if mutation == 'duplicate':
        path.write_text(path.read_text() + 'max_members: 10\n')
    elif mutation == 'unknown':
        policy['approved'] = True
        path.write_text(yaml.safe_dump(policy))
    elif mutation == 'oversized':
        path.write_bytes(b' ' * 32769)
    elif mutation == 'selection-link':
        target = tmp_path / 'actual.yml'
        path.rename(target)
        path.symlink_to(target)
    else:
        archive = tmp_path / 'image.tar'
        target = tmp_path / 'actual.tar'
        archive.rename(target)
        archive.symlink_to(target)
    with pytest.raises(GitHubControllerError):
        prepare_loaded_runtime_image(path)
