"""Standalone loaded-file observation; no mapped-memory/native/model approval.

A separate fixed member/protocol from the executable-only observer. This module
may be imported for its pure map decoder; only main reads process state.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
from typing import Any

MAX_MAP_BYTES = 262144
MAX_FILES = 128
MAX_FILE_BYTES = 67108864
MAX_TOTAL_FILE_BYTES = 268435456
MAX_OUTPUT_BYTES = 1048576
KERNEL_NAMES = frozenset({'[vdso]', '[vvar]', '[vvar_vclock]', '[vsyscall]'})
_STAT_FIELDS = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_nlink',
                'st_size', 'st_mtime_ns', 'st_ctime_ns')
_MAP = re.compile(r'([0-9a-f]{1,16})-([0-9a-f]{1,16}) ([r-][w-][x-][ps]) ([0-9a-f]{1,16}) ([0-9a-f]{1,8}):([0-9a-f]{1,8}) +([0-9]{1,20})(?: +([^\n]*))?')


def parse_proc_maps(text: str) -> list[dict[str, Any]]:
    """Decode every row, with no ambient reads and no dropped special mappings."""
    if type(text) is not str or not text or not text.endswith('\n'):
        raise ValueError('maps text must contain complete lines')
    if len(text.encode('utf-8', 'surrogateescape')) > MAX_MAP_BYTES or '\0' in text:
        raise ValueError('maps text exceeds its envelope')
    rows = []
    last_end = 0
    for line in text[:-1].split('\n'):
        match = _MAP.fullmatch(line)
        if match is None:
            raise ValueError('maps row shape is unsupported')
        start_text, end_text, permissions, offset_text, major_text, minor_text, inode_text, path = match.groups()
        start, end, offset = int(start_text, 16), int(end_text, 16), int(offset_text, 16)
        major, minor, inode = int(major_text, 16), int(minor_text, 16), int(inode_text)
        path = path or ''
        try:
            path.encode('utf-8', 'strict')
        except UnicodeError as exc:
            raise ValueError('mapped pathname encoding is unsupported') from exc
        if not 0 < start < end < 2**64 or start < last_end or inode >= 2**64:
            raise ValueError('maps range or identity is invalid')
        last_end = end
        # proc pathname escaping cannot distinguish a literal backslash-octal
        # spelling from an escaped newline. Refuse rather than invent a path.
        if '\\' in path or path.endswith(' (deleted)') or len(path) > 4096:
            raise ValueError('maps pathname is deleted or unsupported')
        if inode:
            if not path.startswith('/') or any(part in {'.', '..', ''} for part in path[1:].split('/')):
                raise ValueError('mapped file pathname is unresolved')
            role = 'file'
        elif path in KERNEL_NAMES:
            if major or minor or offset:
                raise ValueError('kernel mapping has contradictory file identity')
            role = 'kernel'
        elif not path or path in {'[heap]', '[stack]'} or re.fullmatch(r'\[stack:[0-9]+\]|\[anon:[^\[\]]+\]|\[anon_shmem:[^\[\]]+\]', path):
            if major or minor or offset or permissions[2] == 'x':
                raise ValueError('anonymous mapping has unresolved executable/file semantics')
            role = 'anonymous_nonexec'
        else:
            raise ValueError('mapping family is unsupported')
        rows.append(dict(start=start, end=end, permissions=permissions, offset=offset,
                         device_major=major, device_minor=minor, inode=inode,
                         path=path, role=role))
    if not {'[vdso]', '[vvar]'} <= {row['path'] for row in rows if row['role'] == 'kernel'}:
        raise ValueError('required unresolved Linux kernel population is missing')
    return rows


def _read_maps() -> str:
    descriptor = os.open('/proc/self/maps', os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        chunks = []
        total = 0
        while True:
            block = os.read(descriptor, min(16384, MAX_MAP_BYTES + 1 - total))
            if not block:
                break
            total += len(block)
            if total > MAX_MAP_BYTES:
                raise ValueError('maps byte envelope exceeded')
            chunks.append(block)
        return b''.join(chunks).decode('utf-8', 'surrogateescape')
    finally:
        os.close(descriptor)


def applicable_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Anonymous non-executable allocations are retained, not applicability facts."""
    return [row for row in rows if row['role'] != 'anonymous_nonexec']


def _identity(value: os.stat_result) -> tuple[int, int, int]:
    return os.major(value.st_dev), os.minor(value.st_dev), value.st_ino


def _file_record(
    identity: tuple[int, int, int], paths: list[str], *, maximum_bytes: int,
) -> tuple[dict[str, Any], tuple[int, ...]]:
    descriptor = os.open(paths[0], os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(descriptor)
        if (_identity(before) != identity or not stat.S_ISREG(before.st_mode)
                or not 0 < before.st_size <= min(MAX_FILE_BYTES, maximum_bytes)):
            raise ValueError('mapped backing file identity or size differs')
        digest = hashlib.sha256()
        total = 0
        while True:
            block = os.read(descriptor, min(1048576, before.st_size + 1 - total))
            if not block:
                break
            total += len(block)
            if total > before.st_size:
                raise ValueError('mapped backing file grew')
            digest.update(block)
        after = os.fstat(descriptor)
        if total != before.st_size or any(getattr(before, field) != getattr(after, field) for field in _STAT_FIELDS):
            raise ValueError('mapped backing file changed during capture')
        for path in paths[1:]:
            alias = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                other = os.fstat(alias)
                if any(getattr(after, field) != getattr(other, field) for field in _STAT_FIELDS):
                    raise ValueError('mapped backing file alias differs')
            finally:
                os.close(alias)
        record = dict(device_major=identity[0], device_minor=identity[1], inode=identity[2],
                      paths=paths, bytes=total, sha256=digest.hexdigest())
        return record, tuple(getattr(after, field) for field in _STAT_FIELDS)
    finally:
        os.close(descriptor)


def _verify_final_backing_files(
    files: list[dict[str, Any]], metadata: dict[tuple[int, int, int], tuple[int, ...]],
) -> None:
    """Detect known file movement after an earlier hash, without asserting atomicity."""
    for record in files:
        identity = (record['device_major'], record['device_minor'], record['inode'])
        for path in record['paths']:
            descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                observed = os.fstat(descriptor)
                if tuple(getattr(observed, field) for field in _STAT_FIELDS) != metadata[identity]:
                    raise ValueError('mapped backing file changed after capture')
            finally:
                os.close(descriptor)


def main() -> None:
    if sys.platform != 'linux' or (sys.flags.isolated, sys.flags.no_site,
                                  sys.flags.dont_write_bytecode) != (1, 1, 1):
        raise ValueError('loaded-file observation requires isolated source-only Linux')
    # Warm extension/provider imports before taking the first map observation.
    hashlib.sha256(b'bootstrap-warmup').hexdigest()
    json.dumps({'warmup': True}, sort_keys=True)
    _MAP.fullmatch('')
    raw_before = _read_maps()
    before = parse_proc_maps(raw_before)
    population: dict[tuple[int, int, int], set[str]] = {}
    for row in before:
        if row['role'] == 'file':
            identity = (row['device_major'], row['device_minor'], row['inode'])
            population.setdefault(identity, set()).add(row['path'])
    if not 0 < len(population) <= MAX_FILES:
        raise ValueError('mapped backing file population exceeds its envelope')
    files = []
    metadata = {}
    total = 0
    for identity, paths in sorted(population.items()):
        record, metadata[identity] = _file_record(identity, sorted(paths), maximum_bytes=MAX_TOTAL_FILE_BYTES - total)
        total += record['bytes']
        if total > MAX_TOTAL_FILE_BYTES:
            raise ValueError('mapped backing file total exceeds its envelope')
        files.append(record)
    executable = _identity(os.stat('/proc/self/exe'))
    selected = [record for record in files if (record['device_major'], record['device_minor'], record['inode']) == executable]
    if len(selected) != 1 or not any(row['role'] == 'file' and row['permissions'][2] == 'x'
            and (row['device_major'], row['device_minor'], row['inode']) == executable for row in before):
        raise ValueError('executing process image is absent from complete mapped files')
    _verify_final_backing_files(files, metadata)
    raw_after = _read_maps()
    after = parse_proc_maps(raw_after)
    if applicable_rows(before) != applicable_rows(after):
        raise ValueError('applicable loaded mappings changed during capture')
    value = dict(schema_version='1.0', kind='controller_loaded_runtime_bootstrap_observation',
        authority=False, execution_qualified=False, runtime_context_qualified=False,
        maps_before=raw_before, maps_after=raw_after, files=files,
        executable={key: selected[0][key] for key in ('device_major', 'device_minor', 'inode', 'bytes', 'sha256')},
        isolation=dict(isolated=sys.flags.isolated, no_site=sys.flags.no_site,
                       dont_write_bytecode=sys.flags.dont_write_bytecode),
        anonymous_nonexec_changed=before != after,
        unresolved_kernel_mappings=sorted({row['path'] for row in before if row['role'] == 'kernel'}))
    output = json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n'
    if len(output.encode('utf-8')) > MAX_OUTPUT_BYTES:
        raise ValueError('loaded-file observation output exceeds its envelope')
    sys.stdout.write(output)


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        reason = str(error) if type(error) is ValueError else type(error).__name__
        sys.stderr.write('loaded-file observation failed: ' + reason[:256] + '\n')
        raise SystemExit(126) from None
