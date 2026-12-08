"""Standalone noncertifying current-controller process observation, protocol1.0.

Execute only from the authenticated controller wheel through isolated sealed
stdin. This observation supplies no native/model/namespace/frame approval.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
import sys

_MAXIMUM_EXECUTABLE_BYTES = 67_108_864


def main() -> None:
    if sys.platform != 'linux' or (sys.flags.isolated, sys.flags.no_site,
                                  sys.flags.dont_write_bytecode) != (1, 1, 1):
        raise ValueError('runtime observation requires isolated source-only Linux execution')
    # This fixed proc endpoint names the actually executing process image. Its
    # file bytes are an observation, not proof of mapped memory or libraries.
    descriptor = os.open('/proc/self/exe', os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= _MAXIMUM_EXECUTABLE_BYTES:
            raise ValueError('runtime executable requires bounded regular bytes')
        digest = hashlib.sha256()
        total = 0
        while chunk := os.read(descriptor, min(1_048_576, before.st_size + 1 - total)):
            total += len(chunk)
            if total > before.st_size:
                raise ValueError('runtime executable size changed')
            digest.update(chunk)
        after = os.fstat(descriptor)
        fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_nlink',
                  'st_size', 'st_mtime_ns', 'st_ctime_ns')
        if total != before.st_size or any(getattr(before, field) != getattr(after, field)
                                         for field in fields):
            raise ValueError('runtime executable identity changed')
    finally:
        os.close(descriptor)
    print(json.dumps({
        'schema_version': '1.0',
        'kind': 'controller_runtime_bootstrap_observation',
        'authority': False,
        'execution_qualified': False,
        'runtime_context_qualified': False,
        'executable': {'sha256': digest.hexdigest(), 'bytes': total},
        'isolation': {'isolated': sys.flags.isolated, 'no_site': sys.flags.no_site,
                      'dont_write_bytecode': sys.flags.dont_write_bytecode},
    }, sort_keys=True, separators=(',', ':')))


if __name__ == '__main__':
    main()
