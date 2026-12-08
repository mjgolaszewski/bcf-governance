"""Actual native helper initialization is independent of requested child environment."""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from bcf_governance.tooling import evidence_process_supervisor as owner


@pytest.fixture(scope="module")
def native_environment_reporter(tmp_path_factory):
    """Report kernel-delivered bytes without utility dispatch or locale handling.

    This Linux native test fixture requires the host C99 compiler `cc`; a missing
    compiler fails qualification rather than skipping environment contracts.
    """
    directory = tmp_path_factory.mktemp("native-environment-reporter")
    source = directory / "reporter.c"
    executable = directory / "reporter"
    source.write_text(r"""
#include <errno.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>
extern char **environ;
int main(void) {
    for (char **entry = environ; *entry != NULL; ++entry) {
        const char *cursor = *entry;
        size_t remaining = strlen(cursor) + 1;
        while (remaining != 0) {
            ssize_t count = write(STDOUT_FILENO, cursor, remaining);
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) return 1;
            cursor += count;
            remaining -= (size_t)count;
        }
    }
    return 0;
}
""", encoding="ascii")
    compiler = shutil.which("cc")
    assert compiler is not None, "native environment qualification requires C99 compiler cc"
    subprocess.run([compiler, "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror",
                    str(source), "-o", str(executable)],
                   capture_output=True, check=True, timeout=30)
    return executable


def _assert_native_baseline(executable, environment):
    result = subprocess.run([str(executable)], env=environment, capture_output=True,
                            check=True, timeout=3)
    observed = dict(item.split(b"=", 1) for item in result.stdout.split(b"\0") if item)
    expected = {os.fsencode(key): os.fsencode(value) for key, value in environment.items()}
    if observed != expected:
        pytest.fail("native reporter baseline differs; values are not logged")


@pytest.mark.skipif(sys.platform != 'linux', reason='existing owned supervisor Linux scope')
@pytest.mark.skipif(not Path('/lib/x86_64-linux-gnu/libmemusage.so').is_file(),
                    reason='native initializer control requires declared x86 glibc fixture')
def test_requested_preload_initializes_only_requested_child(tmp_path):
    library = Path('/lib/x86_64-linux-gnu/libmemusage.so')
    assert library.is_file(), 'declared native initializer fixture unavailable'
    environment = dict(os.environ, LD_PRELOAD=str(library), LD_DEBUG='libs')
    result = owner.run_owned_command([sys.executable, '-I', '-c', 'import os;print(os.getpid())'],
        cwd=tmp_path, env=environment, timeout_seconds=3, cleanup_seconds=2)
    assert result.returncode == 0
    child = int(result.stdout.strip())
    initializers = set(map(int, re.findall(r'^\s*(\d+):.*calling init:.*libmemusage\.so', result.stderr, re.MULTILINE)))
    print(json.dumps(dict(library=str(library), sha256=hashlib.sha256(library.read_bytes()).hexdigest(),
                          child_pid=child, observed_initializer_pids=sorted(initializers), authority=False)))
    assert initializers == {child}, 'requested loader environment executed in supervisor initialization'


@pytest.mark.parametrize('environment', [{}, {'CUSTOM_VALUE': 'ordinary', 'LC_ALL': 'C'},
    {'UNICODE': 'café', 'SURROGATE': '\udcff', 'EMPTY': '', '': 'empty-name', 'X.Y': 'dot-name'}])
def test_explicit_child_environment_remains_exact(tmp_path, environment, native_environment_reporter):
    _assert_native_baseline(native_environment_reporter, environment)
    result = owner.run_owned_command([str(native_environment_reporter)], cwd=tmp_path, env=environment,
                                     timeout_seconds=3, cleanup_seconds=2, text=False)
    assert result.returncode == 0
    observed = dict(item.split(b'=', 1) for item in result.stdout.split(b'\0') if item)
    expected = {os.fsencode(key): os.fsencode(value) for key, value in environment.items()}
    if observed != expected:
        pytest.fail('explicit requested child environment differs; values are not logged')


def test_inherited_child_environment_is_preserved(tmp_path, monkeypatch, native_environment_reporter):
    monkeypatch.setenv('BCF_ENVIRONMENT_PROBE', 'inherited')
    expected = {os.fsencode(key): os.fsencode(value) for key, value in os.environ.items()}
    result = owner.run_owned_command([str(native_environment_reporter)], cwd=tmp_path, env=None,
                                     timeout_seconds=3, cleanup_seconds=2, text=False)
    assert result.returncode == 0
    observed = dict(item.split(b'=', 1) for item in result.stdout.split(b'\0') if item)
    if observed != expected:
        pytest.fail('inherited requested child environment differs; values are not logged')


def test_requested_executable_uses_child_path(tmp_path, native_environment_reporter):
    executable = tmp_path / 'requested-env'
    executable.symlink_to(native_environment_reporter)
    environment = {'PATH': str(tmp_path), 'CHILD_ONLY': 'preserved'}
    _assert_native_baseline(executable, environment)
    result = owner.run_owned_command(['requested-env'], cwd=tmp_path, env=environment,
                                     timeout_seconds=3, cleanup_seconds=2, text=False)
    assert result.returncode == 0
    observed = dict(item.split(b'=', 1) for item in result.stdout.split(b'\0') if item)
    assert observed == {os.fsencode(key): os.fsencode(value) for key, value in environment.items()}


@pytest.mark.parametrize('payload', [b'[]', b'{"DUP":"first","DUP":"second"}', b'{"A=B":"value"}',
    b'{"KEY":true}', b'{"KEY":"nul\\u0000value"}', b'{'])
def test_sealed_invalid_environment_cannot_allocate_command(tmp_path, monkeypatch, payload):
    original = owner._stage_command_input
    staged = []
    calls = []
    def stage(data, deadline):
        calls.append(True)
        if len(calls) == 1:
            return original(data, deadline)
        binding = original(payload, deadline)
        staged.append(binding)
        return binding
    monkeypatch.setattr(owner, '_stage_command_input', stage)
    marker = tmp_path / 'invalid-environment-command'
    with pytest.raises(owner.OwnedProcessError):
        owner.run_owned_command([sys.executable, '-I', '-c', 'from pathlib import Path;import sys;Path(sys.argv[1]).touch()', str(marker)],
            cwd=tmp_path, env={}, timeout_seconds=2, cleanup_seconds=1)
    assert staged and not marker.exists()
    for descriptor, _, _ in staged:
        with pytest.raises(OSError):
            os.fstat(descriptor)


def test_unsealed_environment_fails_before_readiness(tmp_path, monkeypatch):
    staged = []
    calls = []
    original = owner._stage_command_input
    def stage(data, deadline):
        calls.append(True)
        if len(calls) == 1:
            return original(data, deadline)
        descriptor = os.memfd_create('unsealed-environment', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        os.write(descriptor, data)
        os.lseek(descriptor, 0, os.SEEK_SET)
        identity = os.fstat(descriptor)
        binding = (descriptor, identity.st_dev, identity.st_ino)
        staged.append(binding)
        return binding
    monkeypatch.setattr(owner, '_stage_command_input', stage)
    with pytest.raises(owner.OwnedProcessError):
        owner.run_owned_command(['/bin/true'], cwd=tmp_path, env={}, timeout_seconds=2, cleanup_seconds=1)
    assert staged
    with pytest.raises(OSError):
        os.fstat(staged[0][0])


def test_environment_cannot_alias_stdin_through_duplicate_descriptor(tmp_path, monkeypatch):
    original = owner._stage_command_input
    staged = []
    calls = []
    def stage(data, deadline):
        calls.append(True)
        if len(calls) == 1:
            return original(data, deadline)
        if not staged:
            binding = original(data, deadline)
        else:
            descriptor = os.dup(staged[0][0])
            binding = (descriptor, *staged[0][1:])
        staged.append(binding)
        return binding
    monkeypatch.setattr(owner, '_stage_command_input', stage)
    with pytest.raises(owner.OwnedProcessError):
        owner.run_owned_command(['/bin/true'], cwd=tmp_path, env={}, input_bytes=b'{}', timeout_seconds=2, cleanup_seconds=1)
    assert len(staged) == 2 and staged[0][0] != staged[1][0] and staged[0][1:] == staged[1][1:]


@pytest.mark.parametrize('mode', ['missing', 'coordinates', 'floating'])
def test_new_parent_requires_its_environment_readiness(tmp_path, monkeypatch, mode):
    original = owner._receive
    observed = []
    def receive(connection, deadline):
        value = original(connection, deadline)
        if isinstance(value, dict) and value.get('type') == 'ready':
            assert 'environment' in value
            observed.append(value)
            value = dict(value)
            if mode == 'missing':
                value.pop('environment')
            else:
                value['environment'] = list(value['environment'])
                if mode == 'floating':
                    value['environment'][0] = float(value['environment'][0])
                else:
                    value['environment'][1] += 1
        return value
    monkeypatch.setattr(owner, '_receive', receive)
    with pytest.raises(owner.OwnedProcessError):
        owner.run_owned_command(['/bin/true'], cwd=tmp_path, env={}, timeout_seconds=2, cleanup_seconds=1)
    assert observed


def test_large_valid_environment_uses_sealed_transport(tmp_path, native_environment_reporter):
    environment = {'LARGE_' + str(index): 'x' * 60000 for index in range(20)}
    result = owner.run_owned_command([str(native_environment_reporter)], cwd=tmp_path, env=environment,
                                     timeout_seconds=5, cleanup_seconds=2, text=False)
    assert result.returncode == 0
    observed = dict(item.split(b'=', 1) for item in result.stdout.split(b'\0') if item)
    if observed != {key.encode(): value.encode() for key, value in environment.items()}:
        pytest.fail('large child environment differs; values are not logged')
