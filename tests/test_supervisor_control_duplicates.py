"""Ambiguous control bytes cannot admit work or authenticate its completion."""
from __future__ import annotations

import json
import os
import sys
from types import SimpleNamespace

import pytest

from bcf_governance.tooling import evidence_process_supervisor as supervisor


@pytest.mark.parametrize('field', ['type', 'supervisor_pid'])
@pytest.mark.parametrize('same', [False, True], ids=['contradictory', 'identical'])
def test_duplicate_readiness_refuses_before_command(tmp_path, monkeypatch, field, same):
    receive = supervisor._receive
    observed = []

    class ReadinessWire:
        def __init__(self, connection):
            self.connection = connection

        def settimeout(self, timeout):
            self.connection.settimeout(timeout)

        def recv(self, size):
            raw = self.connection.recv(size)
            if b'"type":"ready"' in raw:
                value = json.loads(raw)
                first = value[field] if same else ('not-ready' if field == 'type' else 0)
                raw = ('{' + json.dumps(field) + ':' + json.dumps(first) + ',').encode() + raw[1:]
                observed.append(raw)
            return raw

    monkeypatch.setattr(supervisor, '_receive',
                        lambda connection, deadline: receive(ReadinessWire(connection), deadline))
    marker = tmp_path / 'command-was-allocated'
    with pytest.raises(supervisor.OwnedProcessError, match='cleanup'):
        result = supervisor.run_owned_command(
            [sys.executable, '-I', '-c', 'from pathlib import Path;Path("command-was-allocated").touch()'],
            cwd=tmp_path, env=None, timeout_seconds=2, cleanup_seconds=1)
        assert result.returncode == 0 and marker.exists()
        print('ambiguous readiness accepted ordinary command and its marker', field, same)
    assert observed, 'control never crossed the actual readiness wire'
    assert not marker.exists(), 'ambiguous readiness allocated dependent work'


@pytest.mark.parametrize('field, conflicting', [
    ('type', 'not-started'), ('supervisor_pid', 0), ('command_pid', 0),
    ('quiescent', False), ('returncode', 126), ('reason', 'timeout'),
])
@pytest.mark.parametrize('same', [False, True], ids=['contradictory', 'identical'])
def test_duplicate_completion_cannot_authenticate_terminal(
    tmp_path, monkeypatch, field, conflicting, same,
):
    read = os.read
    observed = []

    def ambiguous(fd, size):
        raw = read(fd, size)
        if b'"type":"complete"' in raw:
            value = json.loads(raw)
            first = value[field] if same else conflicting
            raw = ('{' + json.dumps(field) + ':' + json.dumps(first) + ',').encode() + raw[1:]
            observed.append(raw)
        return raw

    monkeypatch.setattr(supervisor, 'os', SimpleNamespace(**{**vars(os), 'read': ambiguous}))
    with pytest.raises(supervisor.OwnedProcessError, match='cleanup'):
        result = supervisor.run_owned_command(
            [sys.executable, '-I', '-c', 'print("ordinary-command")'],
            cwd=tmp_path, env=None, timeout_seconds=2, cleanup_seconds=1)
        assert result.returncode == 0 and result.stdout == 'ordinary-command\n'
        print('ambiguous completion accepted ordinary zero-exit result', field, same)
    assert observed, 'control never crossed the actual completion pipe'
