"""Exact archival metadata is not runtime permission or native approval."""
import hashlib
import io
import json
import struct
import tarfile

import pytest
from test_native_image_files import members, raw_arguments

from bcf_governance.tooling import dependency_assurance as owner


def acl(user=6, group=4, other=4, *, extra=()):
    rows = [(1, user, 0xFFFFFFFF), (4, group, 0xFFFFFFFF), *extra, (32, other, 0xFFFFFFFF)]
    return struct.pack('<I', 2) + b''.join(struct.pack('<HHI', *row) for row in rows)


def capability(bits=1):
    return struct.pack('<IIIII', 0x02000000, bits, 0, 0, 0)


def pax_record(key, value):
    body = key.encode('ascii') + b'=' + value + b'\n'
    length = len(body) + 2
    while length != len(body) + len(str(length)) + 1:
        length = len(body) + len(str(length)) + 1
    return str(length).encode('ascii') + b' ' + body


def capture(rows, *, global_header=False):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        for name, kind, attributes in rows:
            if attributes:
                payload = b''.join(pax_record(key, value) for key, value in attributes.items())
                header = tarfile.TarInfo('PaxHeaders/entry')
                header.type = tarfile.XGLTYPE if global_header else tarfile.XHDTYPE
                header.size = len(payload)
                archive.addfile(header, io.BytesIO(payload))
            entry = tarfile.TarInfo(name)
            entry.mode = 0o755 if kind == 'directory' else 0o644
            if kind == 'directory':
                entry.type = tarfile.DIRTYPE
            elif kind.startswith('link:'):
                entry.type = tarfile.LNKTYPE
                entry.linkname = kind[5:]
            else:
                entry.size = 1
            archive.addfile(entry, io.BytesIO(b'x') if entry.isfile() else None)
    return owner.native_archive_file_population(**raw_arguments([output.getvalue()]))


def test_exact_parent_population_without_pax_is_unchanged():
    result = capture([('file', 'file', {})])
    expected = [dict(path='file', mode=0o644, uid=0, gid=0, mtime=0, kind='file',
                     size_bytes=1, sha256=hashlib.sha256(b'x').hexdigest(),
                     inode_origin=dict(layer=0, path='file'))]
    assert result['members'] == expected
    assert result['population_sha256'] == hashlib.sha256(json.dumps(expected, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def test_precise_times_and_path_keep_archival_facts_only(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    attrs = {'atime': b'17.123456789', 'ctime': b'18',
             'mtime': b'1795520417.247615379', 'path': 'caf\u00e9'.encode()}
    result = capture([('original', 'file', attrs)])
    row = members(result)['caf\u00e9']
    assert row['mtime'] == '1795520417.247615379'
    assert row['pax_times'] == {key: attrs[key].decode() for key in ['atime', 'ctime', 'mtime']}
    assert row['pax_path'] == 'caf\u00e9'
    assert result['authority'] is result['security_qualified'] is result['runtime_context_qualified'] is False
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize('raw,expected', [(b'17', 17), (b'17.000000000', 17),
                                       (b'17.125000000', '17.125'), (b'0.000000001', '0.000000001')])
def test_timestamp_is_exact_canonical_decimal(raw, expected):
    row = members(capture([('file', 'file', {'mtime': raw})]))['file']
    assert row['mtime'] == expected
    assert row['pax_times']['mtime'] == raw.decode()


def test_binary_security_attributes_are_lossless():
    cap = capability()
    access = acl()
    default = acl(7, 5, 5)
    result = capture([
        ('file', 'file', {'SCHILY.xattr.security.capability': cap,
                          'SCHILY.xattr.system.posix_acl_access': access}),
        ('dir', 'directory', {'SCHILY.xattr.system.posix_acl_default': default}),
    ])
    rows = members(result)
    assert rows['file']['xattrs'] == {'security.capability': cap.hex(), 'system.posix_acl_access': access.hex()}
    assert rows['dir']['xattrs'] == {'system.posix_acl_default': default.hex()}
    assert result['security_qualified'] is False


@pytest.mark.parametrize('raw', [struct.pack('<III', 0x01000001, 1, 0),
                               struct.pack('<IIIII', 0x02000001, 1, 0, 0, 0),
                               struct.pack('<IIIIII', 0x03000001, 1, 0, 0, 0, 1000)])
def test_supported_capability_layouts_preserve_every_byte(raw):
    row = members(capture([('file', 'file', {'SCHILY.xattr.security.capability': raw})]))['file']
    assert row['xattrs']['security.capability'] == raw.hex()


def test_named_journal_acls_match_mode_and_preserve_bytes():
    value = acl(7, 5, 5, extra=[(8, 5, 4), (16, 5, 0xFFFFFFFF)])
    row = members(capture([('dir', 'directory', {
        'SCHILY.xattr.system.posix_acl_access': value,
        'SCHILY.xattr.system.posix_acl_default': value,
    })]))['dir']
    assert row['xattrs'] == {'system.posix_acl_access': value.hex(), 'system.posix_acl_default': value.hex()}


def test_security_attribute_erasure_changes_population():
    left = capture([('file', 'file', {'SCHILY.xattr.security.capability': capability(1)})])
    right = capture([('file', 'file', {'SCHILY.xattr.security.capability': capability(2)})])
    assert left['population_sha256'] != right['population_sha256']
    assert members(left)['file']['xattrs']['security.capability'] != members(right)['file']['xattrs']['security.capability']


def test_hardlink_preserves_exact_security_metadata():
    attrs = {'SCHILY.xattr.security.capability': capability()}
    rows = members(capture([('target', 'file', attrs), ('alias', 'link:target', attrs)]))
    assert rows['target']['inode_origin'] == rows['alias']['inode_origin']
    assert rows['target']['xattrs'] == rows['alias']['xattrs']


@pytest.mark.parametrize('alias', [{}, {'SCHILY.xattr.security.capability': capability(2)}])
def test_hardlink_cannot_change_or_omit_shared_security_metadata(alias):
    with pytest.raises(owner.DependencyAssuranceError, match='native image file'):
        capture([('target', 'file', {'SCHILY.xattr.security.capability': capability()}),
                 ('alias', 'link:target', alias)])


@pytest.mark.parametrize('raw', [b'NaN', b'1e3', b'-1', b'01.1', b'1.1234567890', b'9223372036854775807'])
def test_unsupported_timestamp_refuses(raw):
    with pytest.raises(owner.DependencyAssuranceError, match='native image file'):
        capture([('file', 'file', {'mtime': raw})])


@pytest.mark.parametrize('key,value', [
    ('comment', b'unknown'), ('SCHILY.xattr.user.unmodeled', b'x'),
    ('path', b'../escape'), ('path', b'/escape'), ('path', b'bad//path'),
    ('SCHILY.xattr.security.capability', b''),
    ('SCHILY.xattr.security.capability', capability()[:-1]),
    ('SCHILY.xattr.security.capability', struct.pack('<IIIII', 0x02000002, 1, 0, 0, 0)),
    ('SCHILY.xattr.security.capability', struct.pack('<IIIII', 0x04000000, 1, 0, 0, 0)),
    ('SCHILY.xattr.system.posix_acl_access', b''),
    ('SCHILY.xattr.system.posix_acl_access', struct.pack('<I', 1) + acl()[4:]),
    ('SCHILY.xattr.system.posix_acl_access', acl(7, 5, 5)),
    ('SCHILY.xattr.system.posix_acl_access', acl(extra=[(8, 4, 12)])),
    ('SCHILY.xattr.system.posix_acl_default', acl()),
])
def test_unmodeled_or_invalid_metadata_refuses(key, value):
    with pytest.raises(owner.DependencyAssuranceError, match='native image file'):
        capture([('file', 'file', {key: value})])


def test_capability_on_directory_refuses():
    with pytest.raises(owner.DependencyAssuranceError, match='native image file'):
        capture([('dir', 'directory', {'SCHILY.xattr.security.capability': capability()})])


def test_global_pax_scope_remains_unsupported():
    with pytest.raises(owner.DependencyAssuranceError, match='native image file'):
        capture([('file', 'file', {'mtime': b'17'})], global_header=True)
