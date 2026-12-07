"""Draft unit94 controls; not executed by draft author.

Synthetic maps test the transport contract only. The real worker control observes
its own process; image applicability is independently tested by the parent owner.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import sys
from pathlib import Path

import pytest

from bcf_governance.tooling import ci_controller_loaded_runtime_observer as worker
from bcf_governance.tooling.ci_controller_loaded_runtime_parser import (
    parse_loaded_runtime_observation,
)
from bcf_governance.tooling.evidence_process_supervisor import run_owned_command

MAPS = ('1000-2000 r-xp 00000000 08:01 7 /native/python\n'
        '3000-4000 rw-p 00000000 00:00 0 [heap]\n'
        '5000-6000 r--p 00000000 00:00 0 [vvar]\n'
        '7000-8000 r-xp 00000000 00:00 0 [vdso]\n'
        'ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0 [vsyscall]\n')


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n'


def observation():
    record = dict(device_major=8, device_minor=1, inode=7, paths=['/native/python'],
                  bytes=4096, sha256='a' * 64)
    return dict(schema_version='1.0', kind='controller_loaded_runtime_bootstrap_observation',
        authority=False, execution_qualified=False, runtime_context_qualified=False,
        maps_before=MAPS, maps_after=MAPS, files=[record],
        executable={key: record[key] for key in ('device_major', 'device_minor', 'inode', 'bytes', 'sha256')},
        isolation=dict(isolated=1, no_site=1, dont_write_bytecode=1),
        anonymous_nonexec_changed=False,
        unresolved_kernel_mappings=['[vdso]', '[vsyscall]', '[vvar]'])


def test_complete_raw_mapping_and_file_population_is_retained():
    value = observation()
    result = parse_loaded_runtime_observation(canonical(value))
    assert result == value
    assert worker.parse_proc_maps(result['maps_before'])[-1]['role'] == 'kernel'
    assert result['authority'] is result['execution_qualified'] is result['runtime_context_qualified'] is False
    assert 'runtime_context' not in result


def test_nonexecutable_anonymous_movement_is_explicit_not_dropped():
    value = observation()
    value['maps_after'] = MAPS.replace('3000-4000', '3000-4800')
    value['anonymous_nonexec_changed'] = True
    result = parse_loaded_runtime_observation(canonical(value))
    assert result['maps_before'] == MAPS and result['maps_after'] != MAPS
    assert result['anonymous_nonexec_changed'] is True
    value['anonymous_nonexec_changed'] = False
    with pytest.raises(ValueError):
        parse_loaded_runtime_observation(canonical(value))


@pytest.mark.parametrize('fault', ['missing-file', 'extra-file', 'duplicate-file', 'wrong-inode',
    'wrong-path', 'bad-sha', 'bool-size', 'float-coordinate', 'empty-files', 'over-file-budget',
    'wrong-executable', 'bool-isolation', 'kernel-omission', 'qualified', 'extra-field'])
def test_incomplete_or_unqualified_family_cannot_be_admitted(fault):
    value = observation()
    if fault == 'missing-file':
        value['files'] = []
    elif fault == 'extra-file':
        value['files'].append(dict(value['files'][0], inode=8))
    elif fault == 'duplicate-file':
        value['files'].append(copy.deepcopy(value['files'][0]))
    elif fault == 'wrong-inode':
        value['files'][0]['inode'] = 9
    elif fault == 'wrong-path':
        value['files'][0]['paths'] = ['/candidate/python']
    elif fault == 'bad-sha':
        value['files'][0]['sha256'] = 'not a digest'
    elif fault == 'bool-size':
        value['files'][0]['bytes'] = True
    elif fault == 'float-coordinate':
        value['files'][0]['device_major'] = 8.0
    elif fault == 'empty-files':
        value['files'] = None
    elif fault == 'over-file-budget':
        value['files'][0]['bytes'] = worker.MAX_FILE_BYTES + 1
    elif fault == 'wrong-executable':
        value['executable']['inode'] = 9
    elif fault == 'bool-isolation':
        value['isolation']['isolated'] = True
    elif fault == 'kernel-omission':
        value['unresolved_kernel_mappings'].remove('[vvar]')
    elif fault == 'qualified':
        value['authority'] = True
    else:
        value['runtime_context'] = {}
    with pytest.raises(ValueError):
        parse_loaded_runtime_observation(canonical(value))


@pytest.mark.parametrize('line', [
    '2000-3000 rwxp 00000000 00:00 0\n',
    '2000-3000 r-xp 00000000 08:01 8 /native/extra.so (deleted)\n',
    '2000-3000 r-xp 00000000 08:01 8 [unresolved-file]\n',
    '2000-3000 r-xp 00000000 08:01 8 /native/name\\012ambiguous.so\n',
    '2000-3000 r-xp 00000000 00:00 0 [unknown-kernel]\n',
    '1800-1900 r--p 00000000 08:01 7 /native/python\n',
])
def test_unsupported_mapping_semantics_refuse_even_when_snapshots_agree(line):
    value = observation()
    value['maps_before'] = value['maps_after'] = MAPS.replace('3000-4000', line + '3000-4000')
    with pytest.raises(ValueError):
        parse_loaded_runtime_observation(canonical(value))


def test_added_mapped_library_cannot_be_omitted_from_file_records():
    value = observation()
    value['maps_before'] = value['maps_after'] = MAPS.replace('3000-4000',
        '2000-3000 r-xp 00000000 08:01 8 /native/extra.so\n3000-4000')
    with pytest.raises(ValueError, match='population'):
        parse_loaded_runtime_observation(canonical(value))


def test_moving_executable_mapping_refuses():
    value = observation()
    value['maps_after'] = MAPS.replace('1000-2000', '1000-2800')
    value['anonymous_nonexec_changed'] = True
    with pytest.raises(ValueError, match='changed'):
        parse_loaded_runtime_observation(canonical(value))


def test_kernel_row_cannot_be_removed_from_raw_snapshot():
    value = observation()
    value['maps_before'] = value['maps_after'] = MAPS.replace(
        '5000-6000 r--p 00000000 00:00 0 [vvar]\n', '')
    value['unresolved_kernel_mappings'].remove('[vvar]')
    with pytest.raises(ValueError, match='kernel'):
        parse_loaded_runtime_observation(canonical(value))


def test_duplicate_keys_and_noncanonical_encoding_refuse():
    encoded = canonical(observation())
    with pytest.raises(ValueError, match='duplicate'):
        parse_loaded_runtime_observation(encoded.replace('{', '{"authority":false,', 1))
    with pytest.raises(ValueError, match='noncanonical'):
        parse_loaded_runtime_observation(json.dumps(observation()) + '\n')


def test_map_and_output_bounds_refuse_before_interpreting_rows():
    with pytest.raises(ValueError, match='envelope'):
        worker.parse_proc_maps('x' * (worker.MAX_MAP_BYTES + 1) + '\n')
    with pytest.raises(ValueError, match='envelope'):
        parse_loaded_runtime_observation('x' * (worker.MAX_OUTPUT_BYTES + 1))


def test_backing_file_identity_and_remaining_aggregate_budget_precede_read(tmp_path, monkeypatch):
    path = tmp_path / 'mapped-file'
    path.write_bytes(b'x' * 32)
    identity = path.stat()
    coordinates = os.major(identity.st_dev), os.minor(identity.st_dev), identity.st_ino
    monkeypatch.setattr(worker.os, 'read', lambda *a, **k: pytest.fail('invalid file read before admission'))
    with pytest.raises(ValueError, match='identity or size'):
        worker._file_record(coordinates, [str(path)], maximum_bytes=16)
    with pytest.raises(ValueError, match='identity or size'):
        worker._file_record((coordinates[0], coordinates[1], coordinates[2] + 1),
                            [str(path)], maximum_bytes=worker.MAX_FILE_BYTES)


def test_actual_regular_backing_file_digest(tmp_path):
    path = tmp_path / 'mapped-file'
    data = b'actual unchanged backing bytes'
    path.write_bytes(data)
    identity = path.stat()
    record, _ = worker._file_record((os.major(identity.st_dev), os.minor(identity.st_dev), identity.st_ino),
                                 [str(path)], maximum_bytes=worker.MAX_FILE_BYTES)
    assert record['bytes'] == len(data) and record['sha256'] == hashlib.sha256(data).hexdigest()


@pytest.mark.skipif(sys.platform != 'linux', reason='existing observer is Linux scoped')
def test_actual_standalone_worker_uses_owned_sealed_source_and_complete_parser():
    result = run_owned_command([sys.executable, '-I', '-S', '-B', '-X',
        'pycache_prefix=' + str(Path(sys.executable)), '-'], cwd=None, env={},
        input_bytes=Path(worker.__file__).read_bytes(), timeout_seconds=30,
        cleanup_seconds=10, maximum_output_bytes=worker.MAX_OUTPUT_BYTES)
    assert result.returncode == 0 and result.stderr == ''
    value = parse_loaded_runtime_observation(result.stdout)
    assert value['files'] and value['executable']['bytes'] > 0
    assert value['unresolved_kernel_mappings']
    assert value['authority'] is value['runtime_context_qualified'] is False



def test_backing_file_movement_after_hash_is_not_hidden_by_stable_maps(tmp_path):
    path = tmp_path / 'mapped-file'
    path.write_bytes(b'original file')
    original = path.stat()
    identity = os.major(original.st_dev), os.minor(original.st_dev), original.st_ino
    record, metadata = worker._file_record(identity, [str(path)], maximum_bytes=worker.MAX_FILE_BYTES)
    path.write_bytes(b'replaced file')
    os.utime(path, ns=(original.st_atime_ns, original.st_mtime_ns + 1000000000))
    with pytest.raises(ValueError, match='after capture'):
        worker._verify_final_backing_files([record], {identity: metadata})


@pytest.mark.parametrize('count,size', [(129, 1), (5, worker.MAX_FILE_BYTES)])
def test_population_and_aggregate_bounds_are_independently_enforced(count, size):
    value = observation()
    rows = []
    files = []
    for index in range(count):
        start = (index + 1) * 4096
        inode = index + 1
        path = '/native/file' + str(index)
        rows.append(f'{start:x}-{start + 4096:x} r-xp 00000000 08:01 {inode} {path}\n')
        files.append(dict(device_major=8, device_minor=1, inode=inode,
                          paths=[path], bytes=size, sha256='a' * 64))
    rows.extend(['10000000-10001000 r--p 00000000 00:00 0 [vvar]\n',
                 '10002000-10003000 r-xp 00000000 00:00 0 [vdso]\n'])
    value['maps_before'] = value['maps_after'] = ''.join(rows)
    value['files'] = files
    value['executable'] = {key: files[0][key] for key in ('device_major', 'device_minor', 'inode', 'bytes', 'sha256')}
    value['unresolved_kernel_mappings'] = ['[vdso]', '[vvar]']
    with pytest.raises(ValueError, match='population|envelope'):
        parse_loaded_runtime_observation(canonical(value))



def test_parent_retains_independent_raw_line_census_when_decoder_drops_row(monkeypatch):
    from bcf_governance.tooling import ci_controller_loaded_runtime_parser as parser
    original = parser.parse_proc_maps
    def omit(text):
        return [row for row in original(text) if row['role'] != 'anonymous_nonexec']
    monkeypatch.setattr(parser, 'parse_proc_maps', omit)
    with pytest.raises(ValueError, match='raw mapping row population'):
        parser.parse_loaded_runtime_observation(canonical(observation()))


def test_non_utf8_mapped_path_is_unsupported_before_file_capture():
    malformed = MAPS.replace('/native/python', '/native/unsupported\udcff')
    # Construct the actual surrogateescaped value, not its printable spelling.
    malformed = malformed.replace('\\udcff', chr(0xdcff))
    with pytest.raises(ValueError, match='encoding'):
        worker.parse_proc_maps(malformed)


def test_backing_file_final_symlink_cannot_supply_matching_inode(tmp_path, monkeypatch):
    target = tmp_path / 'target'
    target.write_bytes(b'actual backing bytes')
    alias = tmp_path / 'alias'
    alias.symlink_to(target)
    identity = target.stat()
    coordinates = os.major(identity.st_dev), os.minor(identity.st_dev), identity.st_ino
    monkeypatch.setattr(worker.os, 'read', lambda *a, **k: pytest.fail('symlink backing path read'))
    with pytest.raises(OSError):
        worker._file_record(coordinates, [str(alias)], maximum_bytes=worker.MAX_FILE_BYTES)


def test_kernel_empty_path_padding_remains_anonymous_nonexec():
    value = observation()
    value['maps_before'] = value['maps_after'] = MAPS.replace('0 [heap]\n', '0 \n')
    result = parse_loaded_runtime_observation(canonical(value))
    assert worker.parse_proc_maps(result['maps_before'])[1]['role'] == 'anonymous_nonexec'
    assert result['maps_before'].count('0 \n') == 1


def test_literal_file_trailing_space_is_not_discarded():
    value = observation()
    value['maps_before'] = value['maps_after'] = MAPS.replace('/native/python\n', '/native/python \n')
    with pytest.raises(ValueError, match='population'):
        parse_loaded_runtime_observation(canonical(value))
