"""Unsupported request families cannot allocate a command or gain ordinary success."""
import sys

import pytest

from bcf_governance.tooling import evidence_process_supervisor as owner


@pytest.mark.parametrize('mode', ['extra', 'mixed-cancel', 'null-input', 'extra-cancel'])
def test_unsupported_request_refuses_before_command_allocation(tmp_path, monkeypatch, mode):
    original = owner._send
    observed = []
    def inject(connection, value):
        if isinstance(value, dict) and 'command' in value:
            if mode == 'extra-cancel':
                value = dict(cancel=True, unknown=None)
            else:
                value = dict(value)
                value.update({'unknown': None} if mode == 'extra' else
                             {'cancel': True} if mode == 'mixed-cancel' else {'input': None})
            observed.append(value)
        return original(connection, value)
    monkeypatch.setattr(owner, '_send', inject)
    marker = tmp_path / 'unqualified-command'
    command = [sys.executable, '-I', '-c', 'from pathlib import Path;import sys;Path(sys.argv[1]).write_text("executed")', str(marker)]
    failure = None
    try:
        owner.run_owned_command(command, cwd=tmp_path, env=None, timeout_seconds=2, cleanup_seconds=1)
    except owner.OwnedProcessError as exc:
        failure = exc
    assert observed, 'real request boundary was not exercised'
    assert not marker.exists(), 'unsupported request allocated the command'
    assert failure is not None, 'unsupported request gained ordinary terminal status'


@pytest.mark.parametrize('data', [None, b'ordinary input'])
def test_complete_existing_command_families_preserve_actual_output(tmp_path, data):
    command = [sys.executable, '-I', '-c', 'print("command")']
    if data is not None:
        command = [sys.executable, '-I', '-c', 'import sys;sys.stdout.buffer.write(sys.stdin.buffer.read())']
    result = owner.run_owned_command(command, cwd=tmp_path, env=None, timeout_seconds=2,
                                    cleanup_seconds=1, input_bytes=data)
    assert result.returncode == 0 and result.stderr == ''
    assert result.stdout == ('ordinary input' if data is not None else 'command\n')


def test_exact_cancellation_keeps_existing_refusal_family(tmp_path, monkeypatch):
    original = owner._send
    def cancel(connection, value):
        return original(connection, {'cancel': True} if isinstance(value, dict) and 'command' in value else value)
    monkeypatch.setattr(owner, '_send', cancel)
    result = owner.run_owned_command(['/bin/true'], cwd=tmp_path, env=None, timeout_seconds=2, cleanup_seconds=1)
    assert result.returncode == 126 and 'command was interrupted' in result.stderr


@pytest.mark.parametrize('binding', [None, {}, [0, 0, 0]])
def test_known_bad_input_is_not_downgraded_to_expired_timeout(tmp_path, monkeypatch, binding):
    import time

    original = owner._send
    observed = []
    def inject(connection, value):
        if isinstance(value, dict) and 'command' in value:
            value = dict(value, input=binding)
            observed.append(value)
            time.sleep(0.6)
        return original(connection, value)
    monkeypatch.setattr(owner, '_send', inject)
    with pytest.raises(owner.OwnedProcessError):
        owner.run_owned_command(['/bin/true'], cwd=tmp_path, env=None,
                                timeout_seconds=0.5, cleanup_seconds=2)
    assert observed, 'fixture did not reach actual command request before cutoff'
