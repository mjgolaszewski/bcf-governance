"""PAX link targets are inert exact data, never host link resolution."""
import hashlib
import io
import json
import tarfile

import pytest
from test_native_image_files import members, raw_arguments
from test_native_image_pax import capture as capture_pax
from test_native_image_pax import pax_record

from bcf_governance.tooling import dependency_assurance as owner


def linked(raw, *, kind='symlink', target='target', extra=None, include=True):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        entry = tarfile.TarInfo('target')
        entry.mode = 0o644
        entry.size = 1
        archive.addfile(entry, io.BytesIO(b'x'))
        attrs = ({'linkpath': raw} if include else {}) | (extra or {})
        if attrs:
            payload = b''.join(pax_record(key, value) for key, value in attrs.items())
            header = tarfile.TarInfo('PaxHeaders/link')
            header.type, header.size = tarfile.XHDTYPE, len(payload)
            archive.addfile(header, io.BytesIO(payload))
        entry = tarfile.TarInfo('alias')
        entry.mode = 0o644
        if kind in {'symlink', 'hardlink'}:
            entry.type = tarfile.SYMTYPE if kind == 'symlink' else tarfile.LNKTYPE
            entry.linkname = target
        elif kind == 'directory':
            entry.type = tarfile.DIRTYPE
        else:
            entry.size = 1
        archive.addfile(entry, io.BytesIO(b'x') if entry.isfile() else None)
    return owner.native_archive_file_population(**raw_arguments([out.getvalue()]))


@pytest.mark.parametrize('value', ['f\u0151tan\u00fas\u00edtv\u00e1ny.pem', '/etc/ssl/f\u0151tan\u00fas\u00edtv\u00e1ny.crt', '../outside'])
def test_symbolic_linkpath_is_exact_inert_data(value, tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError('host extraction invoked')
    monkeypatch.setattr(tarfile.TarFile, 'extract', forbidden)
    monkeypatch.setattr(tarfile.TarFile, 'extractall', forbidden)
    monkeypatch.chdir(tmp_path)
    result = linked(value.encode())
    row = members(result)['alias']
    assert row['kind'] == 'symlink'
    assert row['target'] == row['pax_linkpath'] == value
    assert result['authority'] is result['security_qualified'] is result['runtime_context_qualified'] is False
    assert not list(tmp_path.iterdir())


def test_hardlink_keeps_current_inode_and_original_annotation():
    result = linked(b'target', kind='hardlink')
    rows = members(result)
    assert rows['alias']['pax_linkpath'] == 'target'
    assert rows['alias']['kind'] == 'file'
    assert rows['alias']['inode_origin'] == rows['target']['inode_origin']
    assert rows['alias']['sha256'] == rows['target']['sha256']


@pytest.mark.parametrize('kind,raw', [
    ('file', b'target'), ('directory', b'target'), ('symlink', b''), ('hardlink', b''),
    ('symlink', b'bad\0name'), ('hardlink', b'bad\0name'), ('symlink', b'bad\xff'),
    ('symlink', b'x' * 65537), ('symlink', ('\u00e9' * 32769).encode()),
    ('hardlink', b'../target'), ('hardlink', b'/target'), ('hardlink', b'absent'),
])
def test_invalid_linkpath_is_refused(kind, raw):
    with pytest.raises(owner.DependencyAssuranceError):
        linked(raw, kind=kind)


def test_binary_charset_and_unknown_pax_are_still_refused():
    for extra in [{'hdrcharset': b'BINARY'}, {'unknown': b'value'}]:
        with pytest.raises(owner.DependencyAssuranceError):
            linked(b'target', extra=extra)


def test_legacy_without_linkpath_has_exact_parent_population():
    result = linked(b'', include=False)
    expected = [dict(path='alias', mode=0o644, uid=0, gid=0, mtime=0, kind='symlink', target='target'),
                dict(path='target', mode=0o644, uid=0, gid=0, mtime=0, kind='file', size_bytes=1,
                     sha256=hashlib.sha256(b'x').hexdigest(), inode_origin=dict(layer=0, path='target'))]
    assert result['members'] == expected
    assert result['population_sha256'] == hashlib.sha256(json.dumps(expected, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def test_linkpath_annotation_is_digest_bound():
    result = linked(b'target')
    rows = result['members']
    assert members(result)['alias']['pax_linkpath'] == 'target'
    before = result['population_sha256']
    del rows[0]['pax_linkpath']
    assert hashlib.sha256(json.dumps(rows, sort_keys=True, separators=(',', ':')).encode()).hexdigest() != before


def test_unicode_hardlink_target_preserves_current_inode():
    value = 'caf\u00e9'
    result = capture_pax([('original', 'file', {'path': value.encode()}),
                          ('alias', 'link:placeholder', {'linkpath': value.encode()})])
    rows = members(result)
    assert rows['alias']['pax_linkpath'] == value
    assert rows['alias']['hardlink_target'] == value
    assert rows['alias']['inode_origin'] == rows[value]['inode_origin']
