"""Selected authenticated inode bytes remain inert, bounded observations."""
import hashlib

import pytest
from test_native_image_files import arguments, observe

from bcf_governance.tooling import dependency_assurance as owner


def test_selected_exact_bytes_do_not_change_legacy_population():
    layers = [[('one', 'file', b'first'), ('two', 'file', b'second')]]
    legacy = observe(layers)
    selected = observe(layers, capture_origins=((0, 'two'),), max_captured_bytes=6)
    capture = selected.pop('captured_files')
    assert selected == legacy
    assert capture == [{'inode_origin': {'layer': 0, 'path': 'two'}, 'content': b'second',
                        'size_bytes': 6, 'sha256': hashlib.sha256(b'second').hexdigest()}]
    assert 'captured_files' not in legacy


def test_multiple_origins_use_exact_aggregate_budget():
    result = observe([[('one', 'file', b'abc'), ('two', 'file', b'de')]],
                     capture_origins=((0, 'one'), (0, 'two')), max_captured_bytes=5)
    assert [row['content'] for row in result['captured_files']] == [b'abc', b'de']


@pytest.mark.parametrize('origins,budget', [
    ([(0, 'one')], 3), (((True, 'one'),), 3), (((-1, 'one'),), 3),
    (((0, '/one'),), 3), (((0, '../one'),), 3), (((0, './one'),), 3),
    (((0, 'one//two'),), 3), (((0, 'one'), (0, 'one')), 6),
    (((0, 'one'),), 0), (((0, 'one'),), True), (((0, 'one'),), -1),
    (((0, 'one'),), '3'), (((0, 'one'),), 2**63), ((), 1),
])
def test_bad_capture_request_refuses_before_archive_owner(monkeypatch, origins, budget):
    args = arguments([[('one', 'file', b'abc')]])
    def forbidden(*args, **kwargs):
        raise AssertionError('invalid capture reached archive interpretation')
    monkeypatch.setattr(owner, 'native_archive_subject', forbidden)
    with pytest.raises(owner.DependencyAssuranceError):
        owner.native_archive_file_population(**args, capture_origins=origins, max_captured_bytes=budget)


@pytest.mark.parametrize('origins,budget', [(((0, 'one'),), 2), (((0, 'one'), (0, 'two')), 4)])
def test_insufficient_aggregate_budget_refuses(origins, budget):
    with pytest.raises(owner.DependencyAssuranceError, match='capture'):
        observe([[('one', 'file', b'abc'), ('two', 'file', b'de')]],
                capture_origins=origins, max_captured_bytes=budget)


@pytest.mark.parametrize('layers,origin', [
    ([[('one', 'file', b'old')], [('one', 'file', b'new')]], (0, 'one')),
    ([[('one', 'file', b'old')], [('.wh.one', 'file', b'')]], (0, 'one')),
    ([[('one', 'file', b'old')]], (1, 'one')),
    ([[('one', 'file', b'old')]], (0, 'absent')),
    ([[('one', 'symlink', 'elsewhere')]], (0, 'one')),
    ([[('one', 'character_device', (1, 3))]], (0, 'one')),
    ([[('one', 'directory', None)]], (0, 'one')),
])
def test_non_live_or_non_regular_origin_refuses(layers, origin):
    with pytest.raises(owner.DependencyAssuranceError, match='capture'):
        observe(layers, capture_origins=(origin,), max_captured_bytes=20)


def test_surviving_hardlink_preserves_deleted_path_inode_bytes():
    result = observe([[('one', 'file', b'old'), ('alias', 'hardlink', 'one')],
                      [('.wh.one', 'file', b'')]], capture_origins=((0, 'one'),), max_captured_bytes=3)
    assert [r['path'] for r in result['members']] == ['alias']
    assert result['captured_files'][0]['content'] == b'old'
    assert result['members'][0]['sha256'] == result['captured_files'][0]['sha256']
    assert result['authority'] is result['security_qualified'] is result['runtime_context_qualified'] is False


def test_capture_budget_refuses_before_selected_payload_open(monkeypatch):
    import tarfile
    original = tarfile.TarFile.extractfile
    def checked(archive, member):
        if isinstance(member, tarfile.TarInfo) and member.name == 'one':
            raise AssertionError('overbudget selected payload was opened')
        return original(archive, member)
    monkeypatch.setattr(tarfile.TarFile, 'extractfile', checked)
    with pytest.raises(owner.DependencyAssuranceError, match='capture byte budget'):
        observe([[('one', 'file', b'abc')]], capture_origins=((0, 'one'),), max_captured_bytes=2)


def test_zero_length_file_capture_is_exact():
    result = observe([[('empty', 'file', b'')]], capture_origins=((0, 'empty'),), max_captured_bytes=1)
    assert result['captured_files'][0]['content'] == b''
    assert result['captured_files'][0]['size_bytes'] == 0
