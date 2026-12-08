"""Bounded image file observations; no process namespace or native approval."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import re
import tarfile
from pathlib import PurePosixPath
from typing import Any, NoReturn, NotRequired, TypedDict, Unpack

from .native_archive_subject import _ArchiveInputs as _ArchiveInputs


class _InodeOrigin(TypedDict):
    layer: int
    path: str


class _Member(TypedDict):
    path: str
    mode: int
    uid: int
    gid: int
    mtime: int | str
    kind: str
    size_bytes: NotRequired[int]
    sha256: NotRequired[str]
    inode_origin: NotRequired[_InodeOrigin]
    target: NotRequired[str]
    hardlink_target: NotRequired[str]
    major: NotRequired[int]
    minor: NotRequired[int]
    pax_times: NotRequired[dict[str, str]]
    pax_path: NotRequired[str]
    pax_linkpath: NotRequired[str]
    xattrs: NotRequired[dict[str, str]]


class _CapturedFile(TypedDict):
    inode_origin: _InodeOrigin
    content: bytes
    size_bytes: int
    sha256: str


class _FilePopulation(TypedDict):
    authority: bool
    security_qualified: bool
    runtime_context_qualified: bool
    scope: str
    archive: dict[str, Any]
    members: list[_Member]
    population_sha256: str
    layer_members_checked: int
    captured_files: NotRequired[list[_CapturedFile]]


def native_archive_file_population(
    archive_bytes: bytes, *, max_file_members: int,
    capture_origins: tuple[tuple[int, str], ...] = (), max_captured_bytes: int = 0,
    **archive_inputs: Unpack[_ArchiveInputs],
) -> _FilePopulation:
    """Interpret a supported image subset after exact archive authentication.

    Pins and budgets come from the protected caller. No host extraction or link
    resolution occurs. Unsupported filesystem semantics fail closed; callers
    must separately authenticate launch mounts, loader and namespace custody.
    """
    from .dependency_assurance import DependencyAssuranceError, native_archive_subject

    def reject(message: str) -> NoReturn:
        raise DependencyAssuranceError("native image file " + message)

    def path_name(raw: object, *, directory: bool = False) -> str:
        if type(raw) is not str or not raw or '\x00' in raw:
            reject("path is malformed")
        value = raw[2:] if raw.startswith('./') else raw
        if directory and value in {'', '.'}:
            return '.'
        path = PurePosixPath(value)
        if (not path.parts or path.is_absolute() or '..' in path.parts
                or path.as_posix() != value or value == '.'):
            reject("path is noncanonical or traverses its root")
        return value

    def descendants(path: str) -> tuple[str, ...]:
        return tuple(key for key in entries if key.startswith(path + '/') or path == '.' and key != '.')

    def remove(path: str, *, children_only: bool = False) -> None:
        if path != '.' and path not in entries:
            return
        for key in descendants(path):
            del entries[key]
        if not children_only:
            entries.pop(path, None)

    def parents_are_directories(path: str, *, allow_missing: bool = False) -> None:
        for parent in PurePosixPath(path).parents:
            key = parent.as_posix()
            if key == '.':
                continue
            if key not in entries:
                if allow_missing:
                    continue
                reject("parent directory metadata is absent")
            if entries[key]['kind'] != 'directory':
                reject("member has a non-directory parent")

    def timestamp(value: str) -> int | str:
        match = re.fullmatch(r'(0|[1-9][0-9]{0,18})(?:\.([0-9]{1,9}))?', value)
        if match is None or int(match[1]) >= 2**63 - 1:
            reject("PAX timestamp is unsupported")
        fraction = (match[2] or '').rstrip('0')
        return match[1] + '.' + fraction if fraction else int(match[1])

    def security_attribute(key: str, raw: bytes, member: tarfile.TarInfo) -> str:
        if key == 'security.capability':
            if not (member.isfile() or member.islnk()) or len(raw) < 4:
                reject("capability kind or layout is unsupported")
            flags = int.from_bytes(raw[:4], 'little')
            sizes = {0x01000000: 12, 0x02000000: 20, 0x03000000: 24}
            if (sizes.get(flags & 0xFF000000) != len(raw)
                    or flags & 0x00FFFFFE):
                reject("capability revision or flags are unsupported")
        else:
            default = key == 'system.posix_acl_default'
            if ((default and not member.isdir())
                    or not (member.isfile() or member.isdir() or member.islnk())
                    or len(raw) < 28 or (len(raw) - 4) % 8
                    or int.from_bytes(raw[:4], 'little') != 2):
                reject("ACL kind or layout is unsupported")
            order = []
            permissions = {}
            named = False
            for offset in range(4, len(raw), 8):
                tag = int.from_bytes(raw[offset:offset + 2], 'little')
                permission = int.from_bytes(raw[offset + 2:offset + 4], 'little')
                identity = int.from_bytes(raw[offset + 4:offset + 8], 'little')
                if (tag not in {1, 2, 4, 8, 16, 32} or permission > 7
                        or (tag in {2, 8}) == (identity == 0xFFFFFFFF)):
                    reject("ACL entry is unsupported")
                order.append((tag, identity))
                if tag in {2, 8}:
                    named = True
                else:
                    permissions[tag] = permission
            if (order != sorted(set(order)) or not {1, 4, 32} <= permissions.keys()
                    or named and 16 not in permissions):
                reject("ACL population is incomplete or ambiguous")
            if not default and (
                    (member.mode >> 6) & 7 != permissions[1]
                    or (member.mode >> 3) & 7 != permissions.get(16, permissions[4])
                    or member.mode & 7 != permissions[32]):
                reject("access ACL differs from mode")
        return raw.hex()

    def metadata(member: tarfile.TarInfo, path: str) -> tuple[
        int | str, dict[str, str], str | None, dict[str, str], str | None
    ]:
        pax = member.pax_headers
        times = {}
        xattrs = {}
        recorded_path = None
        recorded_linkpath = None
        supported = {'atime', 'ctime', 'mtime', 'path', 'linkpath', 'SCHILY.xattr.security.capability',
                     'SCHILY.xattr.system.posix_acl_access', 'SCHILY.xattr.system.posix_acl_default'}
        if set(pax) - supported:
            reject("PAX metadata key is unsupported")
        for key, value in pax.items():
            if type(value) is not str or len(value) > 65536:
                reject("PAX metadata value is unsupported")
            if key in {'atime', 'ctime', 'mtime'}:
                timestamp(value)
                times[key] = value
            elif key == 'path':
                value.encode('utf-8')
                effective = value[:-1] if member.isdir() and value.endswith('/') else value
                if path_name(effective, directory=member.isdir()) != path:
                    reject("PAX path differs from member")
                recorded_path = value
            elif key == 'linkpath':
                encoded = value.encode('utf-8')
                if (not (member.issym() or member.islnk()) or not value or '\0' in value
                        or len(encoded) > 65536 or value != member.linkname):
                    reject("PAX link target is unsupported or differs from member")
                recorded_linkpath = value
            else:
                raw = value.encode('utf-8', 'surrogateescape')
                if len(raw) > 65536:
                    reject("PAX attribute exceeds its bound")
                attribute = key.removeprefix('SCHILY.xattr.')
                xattrs[attribute] = security_attribute(attribute, raw, member)
        if 'mtime' in pax:
            modified = timestamp(pax['mtime'])
        else:
            if type(member.mtime) is not int:
                reject("member modification time is unsupported")
            modified = member.mtime
        return modified, times, recorded_path, xattrs, recorded_linkpath

    if type(max_file_members) is not int or not 0 < max_file_members < 2**63 - 1:
        reject("member budget is invalid")
    if (type(capture_origins) is not tuple or type(max_captured_bytes) is not int
            or not 0 <= max_captured_bytes < 2**63 - 1
            or bool(capture_origins) != (max_captured_bytes > 0)):
        reject("capture request or byte budget is invalid")
    for origin in capture_origins:
        if (type(origin) is not tuple or len(origin) != 2 or type(origin[0]) is not int
                or origin[0] < 0 or type(origin[1]) is not str):
            reject("capture origin is malformed")
        if path_name(origin[1]) != origin[1]:
            reject("capture origin path is noncanonical")
    selected = set(capture_origins)
    if len(selected) != len(capture_origins):
        reject("capture origins are duplicated")
    binding = native_archive_subject(archive_bytes, **archive_inputs)
    if any(origin[0] >= len(binding['layers']) for origin in selected):
        reject("capture layer does not exist")
    captured: dict[tuple[int, str], bytes] = {}
    captured_bytes = 0
    entries: dict[str, _Member] = {}
    count = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode='r:') as archive:
            for layer_index, layer in enumerate(binding['layers']):
                name = 'blobs/sha256/' + layer['digest'][7:]
                layer_stream = archive.extractfile(name)
                if layer_stream is None:
                    raise TypeError('authenticated layer has no file stream')
                with layer_stream:
                    compressed = layer_stream.read()
                # The existing owner checked total expanded lengths and diff IDs.
                # Still use a bounded read here rather than unbounded decompress.
                if compressed.startswith(b'\x1f\x8b'):
                    with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as expanded_stream:
                        raw = expanded_stream.read(layer['expanded_bytes'] + 1)
                else:
                    raw = compressed
                if (len(raw) != layer['expanded_bytes']
                        or 'sha256:' + hashlib.sha256(raw).hexdigest() != layer['diff_id']):
                    reject("expanded bytes differ from authenticated layer")
                additions: dict[str, _Member] = {}
                whiteouts: list[str] = []
                names: set[str] = set()
                with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as changes:
                    for member in changes:
                        count += 1
                        if count > max_file_members:
                            reject("member population exceeds its budget")
                        if changes.pax_headers:
                            reject("global PAX metadata scope is unsupported")
                        path = path_name(member.name, directory=member.isdir())
                        if path in names:
                            reject("normalized member path is duplicated")
                        names.add(path)
                        if (member.issparse() or not (
                                member.isfile() or member.isdir() or member.issym() or member.ischr()
                                or member.isblk() or member.islnk())
                                or any(type(value) is not int or not 0 <= value < 2**63 - 1
                                       for value in (member.uid, member.gid, member.mode))
                                or member.mode > 0o7777):
                            reject("member type or metadata is unsupported")
                        modified, times, recorded_path, xattrs, recorded_linkpath = metadata(member, path)
                        base = PurePosixPath(path).name
                        if base.startswith('.wh.'):
                            if xattrs:
                                reject("whiteout security metadata is unsupported")
                            if not member.isfile() or member.size != 0 or base == '.wh.':
                                reject("whiteout is malformed")
                            whiteouts.append(path)
                            continue
                        row: _Member = dict(path=path, mode=member.mode, uid=member.uid,
                                            gid=member.gid, mtime=modified, kind="")
                        if times:
                            row['pax_times'] = times
                        if recorded_path is not None:
                            row['pax_path'] = recorded_path
                        if recorded_linkpath is not None:
                            row['pax_linkpath'] = recorded_linkpath
                        if xattrs:
                            row['xattrs'] = xattrs
                        if member.isfile():
                            if not 0 <= member.size <= len(raw):
                                reject("regular member size is invalid")
                            origin_key = (layer_index, path)
                            if origin_key in selected and member.size > max_captured_bytes - captured_bytes:
                                reject("capture byte budget is exhausted")
                            member_stream = changes.extractfile(member)
                            if member_stream is None:
                                raise TypeError('regular member has no file stream')
                            with member_stream:
                                data = member_stream.read(member.size + 1)
                            if len(data) != member.size:
                                reject("regular member bytes are incomplete")
                            if origin_key in selected:
                                captured[origin_key] = data
                                captured_bytes += len(data)
                            row.update({'kind': 'file', 'size_bytes': len(data),
                                        'sha256': hashlib.sha256(data).hexdigest(),
                                        'inode_origin': {'layer': layer_index, 'path': path}})
                        elif member.islnk():
                            if member.size:
                                reject("hardlink has payload bytes")
                            row.update({'kind': 'hardlink', 'target': path_name(member.linkname)})
                        elif member.issym():
                            if not member.linkname or '\x00' in member.linkname or member.size:
                                reject("symbolic link is malformed")
                            row.update({'kind': 'symlink', 'target': member.linkname})
                        elif member.isdir():
                            if member.size:
                                reject("directory has payload bytes")
                            row['kind'] = 'directory'
                        else:
                            if (member.size or any(type(value) is not int or not 0 <= value < 2**32
                                                   for value in (member.devmajor, member.devminor))):
                                reject("device metadata is malformed")
                            row.update({'kind': 'character_device' if member.ischr() else 'block_device',
                                        'major': member.devmajor, 'minor': member.devminor})
                        additions[path] = row
                    end = changes.offset
                if any(raw[end:]):
                    reject("nonzero layer trailer is ambiguous")
                # Whiteouts apply to lower layers only, regardless of tar order.
                for path in sorted(whiteouts):
                    parents_are_directories(path, allow_missing=True)
                    item = PurePosixPath(path)
                    if item.name == '.wh..wh..opq':
                        remove(item.parent.as_posix(), children_only=True)
                    else:
                        whiteout_target = item.parent / item.name[4:]
                        remove(path_name(whiteout_target.as_posix()))
                for path, row in additions.items():
                    parents_are_directories(path)
                    if row['kind'] == 'hardlink':
                        hardlink_row = entries.get(row['target'])
                        if (row['target'] == path or row['target'].startswith(path + '/')
                                or hardlink_row is None or hardlink_row['kind'] != 'file'
                                or (row['mode'], row['uid'], row['gid'], row['mtime'])
                                != (hardlink_row['mode'], hardlink_row['uid'],
                                    hardlink_row['gid'], hardlink_row['mtime'])
                                or row.get('xattrs', {}) != hardlink_row.get('xattrs', {})):
                            reject("hardlink target or shared metadata is unresolved")
                        hardlink_target = row.pop('target')
                        row.update({'kind': 'file', 'size_bytes': hardlink_row['size_bytes'],
                                    'sha256': hardlink_row['sha256'],
                                    'inode_origin': hardlink_row['inode_origin'].copy(),
                                    'hardlink_target': hardlink_target})
                    if row['kind'] != 'directory' and path in entries and entries[path]['kind'] == 'directory':
                        remove(path)
                    entries[path] = row
        members = [entries[path] for path in sorted(entries)]
        digest = hashlib.sha256(json.dumps(members, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        result: _FilePopulation = dict(authority=False, security_qualified=False, runtime_context_qualified=False,
                                       scope='supported_oci_image_files_only', archive=binding,
                                       members=members, population_sha256=digest, layer_members_checked=count)
        if selected:
            live = {(row['inode_origin']['layer'], row['inode_origin']['path']): row
                    for row in members if row['kind'] == 'file'}
            if set(captured) != selected or not selected.issubset(live):
                reject("capture origin is missing or no longer live")
            files: list[_CapturedFile] = []
            for origin_key in sorted(selected):
                content, row = captured[origin_key], live[origin_key]
                sha = hashlib.sha256(content).hexdigest()
                if len(content) != row['size_bytes'] or sha != row['sha256']:
                    reject("capture bytes differ from final inode")
                files.append(dict(inode_origin=dict(layer=origin_key[0], path=origin_key[1]),
                                  content=content, size_bytes=len(content), sha256=sha))
            result['captured_files'] = files
        return result
    except DependencyAssuranceError:
        raise
    except (OSError, ValueError, TypeError, KeyError, EOFError, tarfile.TarError) as exc:
        raise DependencyAssuranceError("native image file population is malformed or unsupported") from exc
