"""Parent-only environment snapshot for the existing owned process boundary."""
from __future__ import annotations

import json
import os
from collections.abc import Mapping


def command_environment_payload(environment: Mapping[str, str] | None) -> bytes:
    from .bootstrap.environment import child_process_environment
    from .evidence_process_supervisor import OwnedProcessAdmissionError

    values = child_process_environment(environment).snapshot()
    if any(not isinstance(key, str) or not isinstance(value, str)
           or '=' in key or '\0' in key or '\0' in value for key, value in values.items()):
        raise OwnedProcessAdmissionError('owned child environment requires executable string entries')
    payload = json.dumps(values, ensure_ascii=True, separators=(',', ':')).encode('ascii')
    # At most six JSON bytes per executable environment byte; punctuation is
    # covered by the kernel's per-entry equals/NUL accounting.
    if len(payload) > 6 * max(os.sysconf('SC_ARG_MAX'), 131072) + 2:
        raise OwnedProcessAdmissionError('owned child environment exceeds executable envelope')
    return payload
