"""Derive nested BCF CLI commands from the exact executing implementation."""

from __future__ import annotations

import sys
from pathlib import Path

_BOOTSTRAP = (
    "from pathlib import Path;import sys;"
    "root=Path(sys.argv[1]).resolve();"
    "sys.path.insert(0,str(root));"
    "from bcf_governance import cli;"
    "origin=Path(cli.__file__).resolve();"
    "expected=(root/'bcf_governance').resolve();"
    "origin.is_relative_to(expected) or sys.exit("
    "f'nested BCF CLI origin mismatch: {origin} is not under {expected}');"
    "cli.main(sys.argv[2:])"
)


def cli_arguments(argv: object = None) -> list[str]:
    """Snapshot ordinary CLI strings before argument consumption or parser setup."""
    raw = sys.argv if argv is None else argv
    if type(raw) is list:
        values = raw[:]
        if any(type(value) is not str for value in values):
            raise TypeError("CLI arguments must contain only ordinary strings")
        return values[1:] if argv is None else values
    if type(raw) is tuple:
        if any(type(value) is not str for value in raw):
            raise TypeError("CLI arguments must contain only ordinary strings")
        return [value for value in (raw[1:] if argv is None else raw)]
    raise TypeError("CLI arguments must be an ordinary string list or tuple")

def exact_nested_cli_command(*arguments: str) -> list[str]:
    """Bind a child CLI to this module's implementation and interpreter."""

    values = cli_arguments(arguments)
    module_root = Path(__file__).resolve().parents[2]
    return [
        str(Path(sys.executable).absolute()),
        "-I",
        "-c",
        _BOOTSTRAP,
        str(module_root),
        *values,
    ]
