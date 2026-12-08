"""Bounded inert ELF64 dependency decoding; no runtime or native approval."""
from __future__ import annotations

import hashlib
import struct
from typing import Any, Never


def elf_dependencies(raw: bytes, *, max_bytes: int) -> dict[str, Any]:
    """Decode a deliberately narrow x86-64 load-time dependency format."""
    from .dependency_assurance import DependencyAssuranceError

    def reject(reason: str) -> Never:
        raise DependencyAssuranceError('native ELF ' + reason)

    def span(offset: int, size: int) -> bytes:
        if offset < 0 or size < 0 or offset > len(raw) or size > len(raw) - offset:
            reject('range exceeds authenticated bytes')
        return raw[offset:offset + size]

    if type(max_bytes) is not int or not 0 < max_bytes < 2**63 or type(raw) is not bytes or len(raw) > max_bytes:
        reject('bytes or bound are invalid')
    if len(raw) < 64:
        reject('header is truncated')
    header = struct.unpack('<16sHHIQQQIHHHHHH', span(0, 64))
    ident, kind, machine, version, _, phoff, _, flags, ehsize, phsize, phnum, _, _, _ = header
    if (ident[:7] != b'\x7fELF\x02\x01\x01' or ident[7] not in (0, 3)
            or any(ident[8:]) or kind not in (2, 3) or machine != 62 or version != 1
            or flags or ehsize != 64 or phsize != 56 or not 0 < phnum <= 512 or phoff < 64):
        reject('ABI or program header format is unsupported')
    span(phoff, phsize * phnum)
    loads: list[tuple[int, int, int]] = []
    dynamic = None
    interpreter = None
    for index in range(phnum):
        ptype, _, offset, address, _, size, memory, alignment = struct.unpack('<IIQQQQQQ', span(phoff + 56 * index, 56))
        if ptype == 0:
            continue
        if ptype not in {1, 2, 3, 4, 6, 7, 0x6474E550, 0x6474E551, 0x6474E552, 0x6474E553}:
            reject('program segment semantics are unsupported')
        span(offset, size)
        if (size > memory or address + memory >= 2**64
                or alignment > 1 and (alignment & (alignment - 1) or (address - offset) % alignment)):
            reject('segment geometry is invalid')
        if ptype == 1:
            if loads and address < loads[-1][0]:
                reject('load segments are unordered')
            loads.append((address, size, offset))
        elif ptype == 2:
            if dynamic is not None or size % 16 or not 0 < size <= 65536:
                reject('dynamic table is duplicated or unsupported')
            dynamic = (offset, size, address)
        elif ptype == 3:
            if interpreter is not None or loads or not 1 < size <= 4096:
                reject('interpreter segment is duplicated or misplaced')
            value = span(offset, size)
            if value[-1:] != b'\0' or b'\0' in value[:-1]:
                reject('interpreter path is unterminated or ambiguous')
            try:
                interpreter = value[:-1].decode('ascii')
            except UnicodeError:
                reject('interpreter path encoding is unsupported')
            if not interpreter.startswith('/'):
                reject('interpreter path is not absolute')
    if not loads or dynamic is None:
        reject('loadable dynamic object is required')

    def mapped(address: int, size: int) -> int:
        matches = [offset + address - base for base, length, offset in loads
                   if base <= address and size <= length - (address - base)]
        if len(matches) != 1:
            reject('virtual address mapping is absent or ambiguous')
        span(matches[0], size)
        return matches[0]

    values: dict[int, list[int]] = {}
    if mapped(dynamic[2], dynamic[1]) != dynamic[0]:
        reject('dynamic table file and virtual addresses disagree')
    terminated = False
    # Known gABI/GNU metadata tags. Unknown extension semantics cannot silently
    # add load-time dependencies. Audit/filter and search modifiers refuse.
    ordinary = set(range(1, 38)) - {15, 29}
    ordinary |= {0x6FFFFEF5, 0x6FFFFFF0, 0x6FFFFFF9, 0x6FFFFFFA,
                 0x6FFFFFFB, 0x6FFFFFFC, 0x6FFFFFFD, 0x6FFFFFFE, 0x6FFFFFFF,
                 0x70000000, 0x70000001, 0x70000003}
    for position in range(dynamic[0], dynamic[0] + dynamic[1], 16):
        tag, value = struct.unpack('<qQ', span(position, 16))
        if terminated:
            if tag or value:
                reject('dynamic table has data after termination')
            continue
        if tag == 0:
            if value:
                reject('dynamic terminator has unsupported payload')
            terminated = True
            continue
        if tag not in ordinary:
            reject('dynamic dependency or search semantics are unsupported: ' + hex(tag))
        values.setdefault(tag, []).append(value)
    if not terminated:
        reject('dynamic table is unterminated')
    if any(len(rows) != 1 for tag, rows in values.items() if tag != 1):
        reject('dynamic singleton is duplicated')
    if 5 not in values or 10 not in values or not 0 < values[10][0] <= max_bytes:
        reject('dynamic string table is absent or unbounded')
    strings = span(mapped(values[5][0], values[10][0]), values[10][0])
    if strings[:1] != b'\0' or strings[-1:] != b'\0':
        reject('dynamic string table is malformed')
    if values.get(30, [0])[0] & 1 or values.get(0x6FFFFFFB, [0])[0] & (0x80 | 0x800 | 0x1000000):
        reject('dynamic loader search flags are unsupported')

    def name(offset: int) -> str:
        if not 0 < offset < len(strings):
            reject('dynamic string offset is invalid')
        end = strings.find(b'\0', offset)
        if end < 0 or end - offset > 4096:
            reject('dynamic name is unterminated or unbounded')
        try:
            result = strings[offset:end].decode('ascii')
        except UnicodeError:
            reject('dynamic name encoding is unsupported')
        if not result or '/' in result or '$' in result or result in {'.', '..'}:
            reject('dynamic library name has unsupported path semantics')
        return result

    needed = [name(offset) for offset in values.get(1, [])]
    if len(needed) > 256 or len(set(needed)) != len(needed):
        reject('needed names are duplicated')
    return dict(sha256=hashlib.sha256(raw).hexdigest(), size_bytes=len(raw),
                interpreter=interpreter, needed=needed,
                soname=name(values[14][0]) if 14 in values else None)
