"""Image layer file membership is distinct from process/native approval."""
import hashlib
import io
import json
import tarfile

import pytest
from test_native_archive_subject import Case

from bcf_governance.tooling import dependency_assurance as owner


def layer(rows):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode='w') as archive:
        for name, kind, value in rows:
            entry = tarfile.TarInfo(name)
            entry.mode = 0o755 if kind == 'directory' else 0o644
            if kind == 'directory':
                entry.type = tarfile.DIRTYPE
            elif kind == 'symlink':
                entry.type, entry.linkname = tarfile.SYMTYPE, value
            elif kind == 'hardlink':
                entry.type, entry.linkname = tarfile.LNKTYPE, value
            elif kind == 'fifo':
                entry.type = tarfile.FIFOTYPE
            elif kind in {'character_device', 'block_device'}:
                entry.type = tarfile.CHRTYPE if kind == 'character_device' else tarfile.BLKTYPE
                entry.devmajor, entry.devminor = value
            else:
                entry.size = len(value)
            archive.addfile(entry, io.BytesIO(value) if kind == 'file' else None)
    return out.getvalue()


def arguments(layers):
    return raw_arguments([layer(rows) for rows in layers])


def raw_arguments(raw_layers):
    case = Case(compressed=False)
    case.expanded = raw_layers
    case.layer_data = case.expanded
    case.config['rootfs']['diff_ids'] = ['sha256:' + case.sha(raw) for raw in case.expanded]
    args = case.arguments()
    args.pop('sbom_bytes')
    args['max_file_members'] = 100
    return args


def observe(layers, **overrides):
    return owner.native_archive_file_population(**(arguments(layers) | overrides))


def members(result):
    return {row['path']: row for row in result['members']}


def test_ordered_files_metadata_and_subject_are_bound():
    result = observe([[('etc', 'directory', None), ('etc/config', 'file', b'first'),
                       ('link', 'symlink', '/etc/config')], [('etc/config', 'file', b'second')]])
    rows = members(result)
    assert rows['etc/config']['sha256'] == hashlib.sha256(b'second').hexdigest()
    assert rows['etc/config']['size_bytes'] == 6
    assert rows['etc']['kind'] == 'directory'
    assert rows['link']['target'] == '/etc/config'
    assert rows['link']['kind'] == 'symlink'
    assert rows['etc/config']['mode'] == 0o644
    assert rows['etc/config']['uid'] == rows['etc/config']['gid'] == 0
    assert result['authority'] is result['security_qualified'] is result['runtime_context_qualified'] is False
    assert result['scope'] == 'supported_oci_image_files_only'
    raw = json.dumps(result['members'], sort_keys=True, separators=(',', ':')).encode()
    assert result['population_sha256'] == hashlib.sha256(raw).hexdigest()
    assert result['archive']['archive_manifest_digest'].startswith('sha256:')


@pytest.mark.parametrize('marker_first', [True, False])
def test_opaque_whiteout_only_removes_lower_descendants(marker_first):
    upper = [('etc/new', 'file', b'new'), ('etc/.wh..wh..opq', 'file', b'')]
    result = observe([[('etc', 'directory', None), ('etc/old', 'file', b'old')],
                      upper if marker_first else upper[::-1]])
    assert set(members(result)) == {'etc', 'etc/new'}


def test_whiteout_and_type_replacement_retire_obsolete_descendants():
    result = observe([[('etc', 'directory', None), ('etc/old', 'file', b'old'),
                       ('gone', 'file', b'gone')], [('etc', 'file', b'new'), ('.wh.gone', 'file', b'')]])
    assert set(members(result)) == {'etc'}
    assert members(result)['etc']['kind'] == 'file'


def test_whiteout_does_not_erase_same_layer_replacement():
    result = observe([[('old', 'file', b'old')], [('old', 'file', b'new'), ('.wh.old', 'file', b'')]])
    assert members(result)['old']['sha256'] == hashlib.sha256(b'new').hexdigest()


@pytest.mark.parametrize('rows', [
    [('same', 'file', b'a'), ('same', 'file', b'b')],
    [('same', 'file', b'a'), ('./same', 'file', b'b')],
    [('../escape', 'file', b'a')], [('/absolute', 'file', b'a')],
    [('a/../escape', 'file', b'a')], [('bad', 'fifo', None)],
    [('target', 'directory', None), ('alias', 'hardlink', 'target')],
    [('.wh.x', 'file', b'not empty')], [('.wh.', 'file', b'')],
    [('link', 'symlink', 'elsewhere'), ('link/child', 'file', b'a')],
    [('absent/child', 'file', b'a')],
])
def test_unsupported_or_ambiguous_layer_refuses(rows):
    with pytest.raises(owner.DependencyAssuranceError, match='native image file'):
        observe([rows])


@pytest.mark.parametrize('budget', [True, 0, -1, 2**63, '100'])
def test_invalid_file_member_budget_refuses(budget):
    with pytest.raises(owner.DependencyAssuranceError, match='native image file'):
        observe([[('file', 'file', b'a')]], max_file_members=budget)


def test_file_member_budget_counts_all_layers_including_deleted_files():
    with pytest.raises(owner.DependencyAssuranceError, match='native image file'):
        observe([[('a', 'file', b'a')], [('.wh.a', 'file', b'')]], max_file_members=1)


def test_wrong_archive_pin_cannot_supply_a_population():
    with pytest.raises(owner.DependencyAssuranceError, match='native archive'):
        observe([[('a', 'file', b'a')]], expected_archive_sha256='0' * 64)


@pytest.mark.parametrize('attribute,value', [('pax_headers', {'comment': 'unknown'}),
                                           ('uid', -1), ('mode', 0o17777)])
def test_unmodelled_metadata_refuses(attribute, value):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode='w') as archive:
        entry = tarfile.TarInfo('file')
        setattr(entry, attribute, value)
        archive.addfile(entry, io.BytesIO(b''))
    raw = out.getvalue()
    if attribute == 'mode':
        # TarInfo's writer masks mode bits; encode the adverse header directly.
        header = bytearray(raw)
        header[100:108] = b'0017777\0'
        header[148:156] = b'        '
        header[148:156] = ('{:06o}\0 '.format(sum(header[:512]))).encode()
        raw = bytes(header)
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as archive:
        assert getattr(archive.next(), attribute) == value
    with pytest.raises(owner.DependencyAssuranceError, match='native image file'):
        owner.native_archive_file_population(**raw_arguments([raw]))


def test_nonzero_layer_trailer_refuses_even_when_archive_diff_id_matches():
    raw = layer([('file', 'file', b'file')]) + b'undeclared trailing bytes'
    with pytest.raises(owner.DependencyAssuranceError, match='native image file'):
        owner.native_archive_file_population(**raw_arguments([raw]))


def test_same_population_is_deterministic_without_creating_host_paths(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    rows = [[('file', 'file', b'file'), ('external', 'symlink', '/not/a/host/input')]]
    assert observe(rows) == observe(rows)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize('kind', ['character_device', 'block_device'])
def test_device_metadata_is_inert_and_exact(tmp_path, monkeypatch, kind):
    monkeypatch.chdir(tmp_path)
    result = observe([[('dev', 'directory', None), ('dev/probe', kind, (5, 1))]])
    row = members(result)['dev/probe']
    assert (row['kind'], row['major'], row['minor']) == (kind, 5, 1)
    assert not list(tmp_path.iterdir())
    assert result['runtime_context_qualified'] is False


@pytest.mark.parametrize('offset', [329, 337])
def test_negative_device_number_refuses(offset):
    raw = bytearray(layer([('device', 'character_device', (5, 1))]))
    raw[offset:offset + 8] = b'\xff' * 8
    raw[148:156] = b'        '
    raw[148:156] = ('{:06o}\0 '.format(sum(raw[:512]))).encode()
    with pytest.raises(owner.DependencyAssuranceError, match='native image file'):
        owner.native_archive_file_population(**raw_arguments([bytes(raw)]))


@pytest.mark.parametrize('offset', [329, 337])
def test_oversize_device_number_refuses(offset):
    raw = bytearray(layer([('device', 'character_device', (5, 1))]))
    raw[offset:offset + 8] = b'\x80' + (2**32).to_bytes(7, 'big')
    raw[148:156] = b'        '
    raw[148:156] = ('{:06o}\0 '.format(sum(raw[:512]))).encode()
    with pytest.raises(owner.DependencyAssuranceError, match='native image file'):
        owner.native_archive_file_population(**raw_arguments([bytes(raw)]))


def test_device_with_payload_bytes_refuses():
    raw = bytearray(layer([('device', 'character_device', (5, 1))]))
    raw[124:136] = b'00000000001\0'
    raw[512] = ord('x')
    raw[148:156] = b'        '
    raw[148:156] = ('{:06o}\0 '.format(sum(raw[:512]))).encode()
    with pytest.raises(owner.DependencyAssuranceError, match='native image file'):
        owner.native_archive_file_population(**raw_arguments([bytes(raw)]))


def test_hardlink_preserves_old_inode_when_target_path_is_replaced():
    result = observe([[('target', 'file', b'old')],
                      [('alias', 'hardlink', 'target'), ('target', 'file', b'new')]])
    rows = members(result)
    assert rows['alias']['sha256'] == hashlib.sha256(b'old').hexdigest()
    assert rows['target']['sha256'] == hashlib.sha256(b'new').hexdigest()
    assert rows['alias']['inode_origin'] != rows['target']['inode_origin']
    assert rows['alias']['hardlink_target'] == 'target'


def test_regular_hardlinks_share_inode_provenance_without_host_links(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    result = observe([[('target', 'file', b'old'), ('alias', 'hardlink', 'target'),
                       ('alias2', 'hardlink', 'alias')]])
    rows = members(result)
    assert rows['target']['inode_origin'] == rows['alias']['inode_origin'] == rows['alias2']['inode_origin']
    assert rows['alias2']['sha256'] == hashlib.sha256(b'old').hexdigest()
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize('rows', [
    [('alias', 'hardlink', 'missing')],
    [('alias', 'hardlink', 'later'), ('later', 'file', b'new')],
    [('target', 'symlink', '/elsewhere'), ('alias', 'hardlink', 'target')],
    [('target', 'file', b'old'), ('target', 'hardlink', 'target')],
    [('dir', 'directory', None), ('dir/target', 'file', b'old'), ('dir', 'hardlink', 'dir/target')],
])
def test_unresolved_hardlink_target_refuses(rows):
    with pytest.raises(owner.DependencyAssuranceError, match='native image file'):
        observe([rows])


@pytest.mark.parametrize('lower,upper', [
    ([('target', 'file', b'old')], [('target', 'hardlink', 'target')]),
    ([('dir', 'directory', None), ('dir/target', 'file', b'old')],
     [('dir', 'hardlink', 'dir/target')]),
])
def test_hardlink_cannot_target_its_replaced_path_or_descendant(lower, upper):
    with pytest.raises(owner.DependencyAssuranceError, match='native image file'):
        observe([lower, upper])


def test_hardlink_metadata_change_cannot_mutate_shared_inode_implicitly():
    raw = bytearray(layer([('target', 'file', b'old'), ('alias', 'hardlink', 'target')]))
    raw[1024 + 100:1024 + 108] = b'0000600\0'
    raw[1024 + 148:1024 + 156] = b'        '
    raw[1024 + 148:1024 + 156] = ('{:06o}\0 '.format(sum(raw[1024:1536]))).encode()
    with pytest.raises(owner.DependencyAssuranceError, match='native image file'):
        owner.native_archive_file_population(**raw_arguments([bytes(raw)]))


@pytest.mark.parametrize('missing_stream', ['authenticated-layer', 'regular-member'])
def test_absent_file_stream_retains_closed_population_error(monkeypatch, missing_stream):
    original = tarfile.TarFile.extractfile
    observed = []

    def extract(archive, member):
        absent = (
            missing_stream == 'authenticated-layer' and isinstance(member, str)
            and member.startswith('blobs/sha256/')
        ) or (
            missing_stream == 'regular-member' and isinstance(member, tarfile.TarInfo)
            and member.name == 'file'
        )
        if absent:
            observed.append(missing_stream)
            return None
        return original(archive, member)

    monkeypatch.setattr(tarfile.TarFile, 'extractfile', extract)
    with pytest.raises(owner.DependencyAssuranceError) as error:
        observe([[('file', 'file', b'actual')]])
    assert observed == [missing_stream]
    assert str(error.value) == 'native image file population is malformed or unsupported'
    assert isinstance(error.value.__cause__, TypeError)
