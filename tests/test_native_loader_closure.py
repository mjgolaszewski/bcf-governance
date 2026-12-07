"""Declared ELF edges derive from authenticated inert image bytes, not a supplied list."""
import struct

import pytest
from test_native_image_files import arguments

from bcf_governance.tooling import dependency_assurance as owner


def elf(*needed, interpreter=None, soname=None):
    """Independent minimal ELF64 fixture with literal expected dependency names."""
    strings = b'\0' + b''.join(name.encode() + b'\0' for name in needed)
    soname_offset = len(strings)
    if soname is not None:
        strings += soname.encode() + b'\0'
    offsets = []
    offset = 1
    for name in needed:
        offsets.append(offset)
        offset += len(name) + 1
    count = 2 + (interpreter is not None)
    dynamic_offset = 64 + count * 56
    dynamic_size = (len(needed) + 3 + (soname is not None)) * 16
    string_offset = dynamic_offset + dynamic_size
    interp_bytes = interpreter.encode() + b'\0' if interpreter else b''
    interp_offset = string_offset + len(strings)
    size = interp_offset + len(interp_bytes)
    header = struct.pack('<16sHHIQQQIHHHHHH', b'\x7fELF\x02\x01\x01' + b'\0'*9,
                         3, 62, 1, 0, 64, 0, 0, 64, 56, count, 0, 0, 0)
    program = struct.pack('<IIQQQQQQ', 1, 5, 0, 0x400000, 0, size, size, 0x1000)
    program += struct.pack('<IIQQQQQQ', 2, 4, dynamic_offset, 0x400000 + dynamic_offset, 0,
                           dynamic_size, dynamic_size, 8)
    if interpreter:
        program = struct.pack('<IIQQQQQQ', 3, 4, interp_offset, 0x400000 + interp_offset, 0,
                              len(interp_bytes), len(interp_bytes), 1) + program
    dynamic = b''.join(struct.pack('<qQ', 1, value) for value in offsets)
    dynamic += struct.pack('<qQ', 5, 0x400000 + string_offset)
    dynamic += struct.pack('<qQ', 10, len(strings))
    if soname is not None:
        dynamic += struct.pack('<qQ', 14, soname_offset)
    dynamic += struct.pack('<qQ', 0, 0)
    return header + program + dynamic + strings + interp_bytes


def image(*, omit_b=False):
    rows = [('bin', 'directory', None), ('lib', 'directory', None),
            ('bin/program', 'file', elf('libA.so', interpreter='/lib/loader.so')),
            ('lib/loader.so', 'file', elf()), ('lib/libA.so', 'file', elf('libB.so'))]
    if not omit_b:
        rows.append(('lib/libB.so', 'file', elf()))
    return arguments([rows])


def observe(**overrides):
    return owner.native_archive_loader_closure(**(image() | dict(roots=('/bin/program',),
        search_directories=('/lib',), max_elf_files=16, max_elf_bytes=65536) | overrides))


def test_recursive_image_dependencies_and_interpreter_are_complete():
    result = observe()
    assert {(row['from'], row['to'], row['kind']) for row in result['edges']} == {
        ('/bin/program', '/lib/loader.so', 'interpreter'),
        ('/bin/program', '/lib/libA.so', 'needed'), ('/lib/libA.so', '/lib/libB.so', 'needed')}
    assert {row['path'] for row in result['files']} == {
        '/bin/program', '/lib/loader.so', '/lib/libA.so', '/lib/libB.so'}
    assert result['authority'] is result['native_qualified'] is result['runtime_context_qualified'] is False


def test_missing_transitive_library_refuses_with_referrers_unchanged():
    with pytest.raises(owner.DependencyAssuranceError, match='unresolved'):
        observe(**image(omit_b=True))


@pytest.mark.parametrize('mutation', ['truncated', 'class', 'machine', 'ph-size', 'ph-overflow',
    'dynamic-address', 'string-address', 'missing-null', 'duplicate-strtab', 'runpath',
    'audit', 'needed-slash', 'overlapping-load'])
def test_malformed_or_unsupported_elf_refuses(mutation):
    from bcf_governance.tooling.native_elf_dependencies import elf_dependencies
    raw = bytearray(elf('libA.so'))
    dynamic = 64 + 2 * 56
    if mutation == 'truncated':
        raw = raw[:63]
    elif mutation == 'class':
        raw[4] = 1
    elif mutation == 'machine':
        struct.pack_into('<H', raw, 18, 183)
    elif mutation == 'ph-size':
        struct.pack_into('<H', raw, 54, 55)
    elif mutation == 'ph-overflow':
        struct.pack_into('<Q', raw, 32, 2**64 - 32)
    elif mutation == 'dynamic-address':
        struct.pack_into('<Q', raw, 64 + 56 + 16, 0x500000)
    elif mutation == 'string-address':
        struct.pack_into('<Q', raw, dynamic + 16 + 8, 0x500000)
    elif mutation == 'missing-null':
        struct.pack_into('<qQ', raw, dynamic + 48, 14, 1)
    elif mutation == 'duplicate-strtab':
        struct.pack_into('<qQ', raw, dynamic, 5, 0x400000)
    elif mutation in {'runpath', 'audit'}:
        struct.pack_into('<qQ', raw, dynamic, 29 if mutation == 'runpath' else 0x6FFFFEFC, 1)
    elif mutation == 'needed-slash':
        raw[-8:-1] = b'lib/A.s'
    elif mutation == 'overlapping-load':
        struct.pack_into('<H', raw, 56, 3)
        struct.pack_into('<IIQQQQQQ', raw, 176, 1, 5, 0, 0x400000, 0, len(raw), len(raw), 0x1000)
    with pytest.raises(owner.DependencyAssuranceError):
        elf_dependencies(bytes(raw), max_bytes=65536)


def test_image_symlink_is_resolved_without_host_lookup():
    rows = [('bin', 'directory', None), ('lib', 'directory', None),
            ('bin/program', 'file', elf('libA.so')),
            ('lib/libA.so', 'symlink', 'actual.so'), ('lib/actual.so', 'file', elf())]
    result = observe(**arguments([rows]))
    assert result['edges'] == [{'from': '/bin/program', 'to': '/lib/actual.so',
                               'kind': 'needed', 'name': 'libA.so'}]


@pytest.mark.parametrize('target', ['cycle.so', '../../outside.so'])
def test_image_link_cycle_or_escape_refuses(target):
    rows = [('bin', 'directory', None), ('lib', 'directory', None),
            ('bin/program', 'file', elf('cycle.so')), ('lib/cycle.so', 'symlink', target)]
    with pytest.raises(owner.DependencyAssuranceError):
        observe(**arguments([rows]))


def test_capture_bound_refuses_before_dependency_credit():
    with pytest.raises(owner.DependencyAssuranceError, match='budget'):
        observe(max_elf_bytes=1)


def test_elf_root_bound_refuses_incomplete_closure():
    with pytest.raises(owner.DependencyAssuranceError, match='population'):
        observe(max_elf_files=1)


def test_image_root_alias_has_typed_refusal():
    rows = [('bin', 'directory', None), ('lib', 'directory', None),
            ('bin/program', 'file', elf()), ('alias', 'symlink', '/')]
    with pytest.raises(owner.DependencyAssuranceError):
        observe(**arguments([rows]), search_directories=('/alias',))


@pytest.mark.parametrize('tag,value', [(30, 1), (0x6FFFFFFB, 0x800)])
def test_loader_search_flags_refuse(tag, value):
    from bcf_governance.tooling.native_elf_dependencies import elf_dependencies
    raw = bytearray(elf('libA.so'))
    struct.pack_into('<qQ', raw, 176, tag, value)
    with pytest.raises(owner.DependencyAssuranceError, match='search flags'):
        elf_dependencies(bytes(raw), max_bytes=65536)


@pytest.mark.parametrize('directories,selected', [(('/one', '/two'), '/one/libA.so'),
                                                  (('/two', '/one'), '/two/libA.so')])
def test_explicit_directory_order_binds_first_match(directories, selected):
    rows = [('bin', 'directory', None), ('one', 'directory', None), ('two', 'directory', None),
            ('bin/program', 'file', elf('libA.so')), ('one/libA.so', 'file', elf('libB.so')),
            ('one/libB.so', 'file', elf()), ('two/libA.so', 'file', elf())]
    result = observe(**arguments([rows]), search_directories=directories)
    assert result['edges'][0]['to'] == selected
    assert ('/one/libB.so' in {row['path'] for row in result['files']}) == (selected == '/one/libA.so')


def test_distinct_soname_definitions_are_ambiguous():
    rows = [('bin', 'directory', None), ('lib', 'directory', None),
            ('bin/program', 'file', elf('libA.so', 'libB.so')),
            ('lib/libA.so', 'file', elf(soname='shared.so')),
            ('lib/libB.so', 'file', elf(soname='shared.so'))]
    with pytest.raises(owner.DependencyAssuranceError, match='ambiguous'):
        observe(**arguments([rows]))


@pytest.mark.parametrize('tag', [0x70000000, 0x70000001, 0x70000003])
def test_x86_plt_metadata_does_not_add_or_remove_dependencies(tag):
    from bcf_governance.tooling.native_elf_dependencies import elf_dependencies
    raw = bytearray(elf('libA.so', soname='self.so'))
    struct.pack_into('<qQ', raw, 176 + 3 * 16, tag, 16)
    assert elf_dependencies(bytes(raw), max_bytes=65536)['needed'] == ['libA.so']


def test_unknown_processor_tag_remains_unsupported():
    from bcf_governance.tooling.native_elf_dependencies import elf_dependencies
    raw = bytearray(elf('libA.so', soname='self.so'))
    struct.pack_into('<qQ', raw, 176 + 3 * 16, 0x70000002, 16)
    with pytest.raises(owner.DependencyAssuranceError, match='unsupported'):
        elf_dependencies(bytes(raw), max_bytes=65536)


@pytest.mark.parametrize('fault', ['omit', 'corrupt'])
def test_capture_movement_cannot_supply_dependency_bytes(monkeypatch, fault):
    from bcf_governance.tooling import native_loader_closure as resolver
    original = resolver.native_archive_file_population
    def capture(*args, **kwargs):
        result = original(*args, **kwargs)
        if 'captured_files' in result:
            rows = result['captured_files']
            if fault == 'omit':
                result['captured_files'] = rows[:-1]
            else:
                rows[0] = dict(rows[0], content=elf('unexpected.so'))
        return result
    monkeypatch.setattr(resolver, 'native_archive_file_population', capture)
    with pytest.raises(owner.DependencyAssuranceError):
        observe()
