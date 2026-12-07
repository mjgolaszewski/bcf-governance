"""Pure strict observation admission; archive comparison belongs to the image owner.

Reconstruct raw maps rather than trusting a serialized parsed population. This
module performs no filesystem/process reads and grants no runtime authority.
"""
from __future__ import annotations

import json
import re
from typing import Any

from .ci_controller_loaded_runtime_observer import (
    KERNEL_NAMES,
    MAX_FILE_BYTES,
    MAX_FILES,
    MAX_OUTPUT_BYTES,
    MAX_TOTAL_FILE_BYTES,
    applicable_rows,
    parse_proc_maps,
)


def _closed_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('loaded-file observation has duplicate keys')
        result[key] = value
    return result


def _reject_constant(value: str) -> Any:
    raise ValueError('loaded-file observation has nonfinite JSON')


def _integer(value: object, *, positive: bool = False) -> bool:
    return type(value) is int and (0 < value < 2**64 if positive else 0 <= value < 2**64)


def parse_loaded_runtime_observation(stdout: str) -> dict[str, Any]:
    """Require one canonical closed snapshot; every mapping remains retained."""
    if type(stdout) is not str or len(stdout.encode('utf-8')) > MAX_OUTPUT_BYTES:
        raise ValueError('loaded-file observation output exceeds its envelope')
    try:
        value = json.loads(stdout, object_pairs_hook=_closed_object,
                           parse_constant=_reject_constant)
    except (UnicodeError, RecursionError, TypeError) as exc:
        raise ValueError('loaded-file observation is invalid JSON') from exc
    fields = {'schema_version', 'kind', 'authority', 'execution_qualified', 'runtime_context_qualified',
              'maps_before', 'maps_after', 'files', 'executable', 'isolation',
              'anonymous_nonexec_changed', 'unresolved_kernel_mappings'}
    if type(value) is not dict or set(value) != fields:
        raise ValueError('loaded-file observation fields differ')
    if (value['schema_version'] != '1.0' or value['kind'] != 'controller_loaded_runtime_bootstrap_observation'
            or any(value[key] is not False for key in ('authority', 'execution_qualified', 'runtime_context_qualified'))):
        raise ValueError('loaded-file observation discriminator or qualification differs')
    if (type(value['isolation']) is not dict
            or set(value['isolation']) != {'isolated', 'no_site', 'dont_write_bytecode'}
            or any(type(flag) is not int or flag != 1 for flag in value['isolation'].values())):
        raise ValueError('loaded-file isolation is incompatible')
    before = parse_proc_maps(value['maps_before'])
    after = parse_proc_maps(value['maps_after'])
    if (len(before) != value['maps_before'].count('\n')
            or len(after) != value['maps_after'].count('\n')):
        raise ValueError('complete raw mapping row population differs')
    if applicable_rows(before) != applicable_rows(after):
        raise ValueError('applicable loaded mappings changed')
    if type(value['anonymous_nonexec_changed']) is not bool or value['anonymous_nonexec_changed'] != (before != after):
        raise ValueError('anonymous mapping movement was not retained truthfully')
    kernel = sorted({row['path'] for row in before if row['role'] == 'kernel'})
    if (type(value['unresolved_kernel_mappings']) is not list or value['unresolved_kernel_mappings'] != kernel
            or not set(kernel) <= KERNEL_NAMES):
        raise ValueError('unresolved kernel population differs')
    expected: dict[tuple[int, int, int], set[str]] = {}
    for row in before:
        if row['role'] == 'file':
            identity = (row['device_major'], row['device_minor'], row['inode'])
            expected.setdefault(identity, set()).add(row['path'])
    if type(value['files']) is not list or not 0 < len(expected) <= MAX_FILES or len(value['files']) != len(expected):
        raise ValueError('complete mapped file population differs')
    observed = {}
    total = 0
    for record in value['files']:
        if (type(record) is not dict or set(record) != {'device_major', 'device_minor', 'inode', 'paths', 'bytes', 'sha256'}
                or not _integer(record['device_major']) or record['device_major'] >= 2**32
                or not _integer(record['device_minor']) or record['device_minor'] >= 2**32
                or not _integer(record['inode'], positive=True)
                or not _integer(record['bytes'], positive=True) or record['bytes'] > MAX_FILE_BYTES
                or type(record['sha256']) is not str or re.fullmatch('[a-f0-9]{64}', record['sha256']) is None):
            raise ValueError('mapped file record is incompatible')
        identity = (record['device_major'], record['device_minor'], record['inode'])
        if (identity not in expected or identity in observed or type(record['paths']) is not list
                or record['paths'] != sorted(expected[identity])):
            raise ValueError('mapped file identity/path population differs')
        observed[identity] = record
        total += record['bytes']
    if total > MAX_TOTAL_FILE_BYTES or set(observed) != set(expected):
        raise ValueError('mapped file aggregate population/byte envelope differs')
    if value['files'] != [observed[identity] for identity in sorted(observed)]:
        raise ValueError('mapped file record order is noncanonical')
    executable = value['executable']
    if type(executable) is not dict or set(executable) != {'device_major', 'device_minor', 'inode', 'bytes', 'sha256'}:
        raise ValueError('executing image identity is incompatible')
    if any(not _integer(executable[key], positive=key in {'inode', 'bytes'})
           for key in ('device_major', 'device_minor', 'inode', 'bytes')):
        raise ValueError('executing image coordinate types differ')
    identity = (executable['device_major'], executable['device_minor'], executable['inode'])
    record = observed.get(identity)
    if record is None or executable != {key: record[key] for key in executable}:
        raise ValueError('executing image is outside mapped file population')
    if not any(row['role'] == 'file' and row['permissions'][2] == 'x'
               and (row['device_major'], row['device_minor'], row['inode']) == identity for row in before):
        raise ValueError('executing image has no executable mapping')
    if json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n' != stdout:
        raise ValueError('loaded-file observation encoding is noncanonical')
    return value
