"""Compose authenticated image files into a conditional declared ELF closure."""
from __future__ import annotations

import hashlib
import json
from typing import Any, Never, Unpack

from .native_archive_subject import _ArchiveInputs
from .native_elf_dependencies import elf_dependencies
from .native_image_files import native_archive_file_population


def native_archive_loader_closure(
    archive_bytes: bytes, *, roots: tuple[str, ...], search_directories: tuple[str, ...],
    max_file_members: int, max_elf_files: int, max_elf_bytes: int,
    **archive_inputs: Unpack[_ArchiveInputs],
) -> dict[str, Any]:
    """Close declared edges under explicit directory lookup, without execution.

    The protected caller owns root/lookup selection and archive pins. This is a
    conditional image query: actual launch environment/cache/hwcaps, dlopen,
    relocation/symbol bindings and namespace/frame custody remain unqualified.
    max_elf_bytes bounds all captured image bytes, including non-ELF data.
    """
    from .dependency_assurance import DependencyAssuranceError

    def reject(reason: str) -> Never:
        raise DependencyAssuranceError('native loader ' + reason)

    def absolute(value: str) -> str:
        if (type(value) is not str or not value.startswith('/') or '\0' in value
                or len(value) > 4096 or value == '/' or any(part in {'', '.', '..'} for part in value[1:].split('/'))):
            reject('root or directory path is noncanonical')
        return value

    if (type(roots) is not tuple or not roots or type(search_directories) is not tuple
            or not search_directories or len(roots) > 256 or len(search_directories) > 64
            or type(max_file_members) is not int or not 0 < max_file_members < 2**63
            or type(max_elf_files) is not int or not 0 < max_elf_files <= min(4096, max_file_members)
            or type(max_elf_bytes) is not int or not 0 < max_elf_bytes < 2**63):
        reject('root population or bounds are invalid')
    for declared_path in (*roots, *search_directories):
        absolute(declared_path)
    if len(set(roots)) != len(roots) or len(set(search_directories)) != len(search_directories):
        reject('root or directory population is duplicated')
    population = native_archive_file_population(archive_bytes, max_file_members=max_file_members, **archive_inputs)
    members = {'/' + row['path']: row for row in population['members']}
    origins = tuple(sorted({(row['inode_origin']['layer'], row['inode_origin']['path'])
                           for row in population['members'] if row['kind'] == 'file'}))
    if not origins:
        reject('image has no regular file bytes')
    captured = native_archive_file_population(archive_bytes, max_file_members=max_file_members,
        capture_origins=origins, max_captured_bytes=max_elf_bytes, **archive_inputs)
    if captured['population_sha256'] != population['population_sha256']:
        reject('authenticated final file population changed')
    content = {(row['inode_origin']['layer'], row['inode_origin']['path']): row['content']
               for row in captured['captured_files']}
    if set(content) != set(origins) or len(content) != len(captured['captured_files']):
        reject('captured inode byte population is incomplete or duplicated')

    def resolve(path: str) -> str | None:
        pending = path[1:].split('/')
        current: list[str] = []
        links = 0
        while pending:
            part = pending.pop(0)
            if part in {'', '.'}:
                continue
            if part == '..':
                if not current:
                    reject('image link escapes root')
                current.pop()
                continue
            key = '/' + '/'.join([*current, part])
            row = members.get(key)
            if row is None:
                return None
            if row['kind'] == 'symlink':
                links += 1
                if links > 40:
                    reject('image link resolution is cyclic or unbounded')
                target = row['target']
                if target.startswith('/'):
                    current = []
                pending = target.split('/') + pending
                continue
            if pending and row['kind'] != 'directory':
                reject('image lookup traverses a non-directory')
            current.append(part)
        if not current:
            reject('image root alias is unsupported')
        return '/' + '/'.join(current)

    for directory in search_directories:
        selected = resolve(directory)
        if selected is None or members[selected]['kind'] != 'directory':
            reject('search directory is unresolved')
    queue = list(roots)
    edges: list[dict[str, str]] = []
    files: dict[str, dict[str, Any]] = {}
    names: dict[str, str] = {}
    while queue:
        if len(edges) > 4096:
            reject('dependency edge population exceeds its bound')
        requested = queue.pop(0)
        path = resolve(requested)
        if path is None or members[path]['kind'] != 'file':
            reject('required member is unresolved: ' + requested)
        if path in files:
            continue
        if len(files) >= max_elf_files:
            reject('ELF population exceeds its bound')
        member = members[path]
        origin = member['inode_origin']
        raw = content[(origin['layer'], origin['path'])]
        facts = elf_dependencies(raw, max_bytes=max_elf_bytes)
        if facts['sha256'] != member['sha256'] or facts['size_bytes'] != member['size_bytes']:
            reject('ELF bytes differ from authenticated final inode')
        files[path] = dict(path=path, inode_origin=origin, **facts)
        soname = facts['soname']
        if soname is not None:
            if soname in names and names[soname] != path:
                reject('library identity is ambiguous')
            names[soname] = path
        interpreter = facts['interpreter']
        if interpreter is not None:
            absolute(interpreter)
            target = resolve(interpreter)
            if target is None:
                reject('interpreter is unresolved')
            edges.append(dict(**{'from': path, 'to': target}, kind='interpreter', name=interpreter))
            queue.append(interpreter)
        for needed in facts['needed']:
            candidates = [directory + '/' + needed for directory in search_directories]
            target = next((resolved for candidate in candidates if (resolved := resolve(candidate)) is not None), None)
            if target is None:
                reject('declared dependency is unresolved: ' + needed)
            edges.append(dict(**{'from': path, 'to': target}, kind='needed', name=needed))
            queue.append(target)
    rows = [files[path] for path in sorted(files)]
    binding = dict(roots=list(roots), search_directories=list(search_directories), files=rows, edges=edges,
                   file_population_sha256=population['population_sha256'])
    digest = hashlib.sha256(json.dumps(binding, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return dict(authority=False, native_qualified=False, runtime_context_qualified=False,
        scope='conditional_declared_elf_dependencies_explicit_directories_only',
        archive=population['archive'], closure_sha256=digest, **binding)
