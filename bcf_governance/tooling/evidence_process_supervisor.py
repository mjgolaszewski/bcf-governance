"""Ephemeral Linux child-tree custody for one evidence command, not a scheduler."""
from __future__ import annotations

import ctypes
import fcntl
import json
import locale
import math
import os
import selectors
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Literal, Protocol, TypedDict, TypeVar, overload


class OwnedProcessError(RuntimeError):
    """Kernel child custody or its terminal observation is unresolved."""


class OwnedProcessAdmissionError(OwnedProcessError):
    """Command envelope refused before any socket or child allocation."""


class BinaryCommandObservation(Protocol):
    """A consumer-checked binary stdout with independently typed diagnostics.

    Native refusal diagnostics may be text even for a binary command. This
    structural view preserves the actual result object and proves no custody.
    """

    @property
    def returncode(self) -> int: ...

    @property
    def stdout(self) -> bytes: ...

    @property
    def stderr(self) -> bytes | str | None: ...


class _CommandOptions(TypedDict, total=False):
    stdin: int
    env: Mapping[str, str]


class _OutputBudget(TypedDict):
    maximum: int
    captured: int
    exceeded: bool


_NativeLease = tuple[int, int, int, int, "_NativeLease | None", float, float]
_NativeResult = subprocess.CompletedProcess[str] | subprocess.CompletedProcess[bytes]
_Result = TypeVar("_Result")

_native_lease: _NativeLease | None = None
_native_lease_binding = threading.RLock()
# Linux UAPI (linux/fcntl.h), independent of CPython build-header exports.
# Applying and reading these seals on the actual memfd is the kernel proof.
_INPUT_ADD_SEALS = 1033
_INPUT_GET_SEALS = 1034
_INPUT_REQUIRED_SEALS = 0x000F  # SEAL | SHRINK | GROW | WRITE


@contextmanager
def native_lease_custody(
    descriptor: int, *, timeout_seconds: float, cleanup_seconds: float,
) -> Iterator[None]:
    """Bind the acquired lease to native commands in this invoking thread."""
    global _native_lease
    if not _native_lease_binding.acquire(blocking=False):
        raise OwnedProcessError('native lease binding is already active in this process')
    previous = _native_lease
    try:
        identity = os.fstat(descriptor)
        _native_lease = (descriptor, threading.get_ident(), identity.st_dev, identity.st_ino, previous, timeout_seconds, cleanup_seconds)
        yield
    finally:
        _native_lease = previous
        _native_lease_binding.release()


def native_command_is_bound() -> bool:
    """Observe current local binding only; this grants no execution authority."""
    return _native_lease is not None


@overload
def run_admitted_command(command: Sequence[str], *, unbound_runner: Callable[..., _Result],  # noqa: UP047 - retain published Python3.11 syntax
                         capture_output: Literal[True], text: Literal[True],
                         **kwargs: Any) -> _Result | subprocess.CompletedProcess[str]: ...


@overload
def run_admitted_command(command: Sequence[str], *, unbound_runner: None = None,
                         capture_output: Literal[True], text: Literal[True],
                         **kwargs: Any) -> subprocess.CompletedProcess[str]: ...


@overload
def run_admitted_command(command: Sequence[str], *, unbound_runner: Callable[..., _Result],  # noqa: UP047 - retain published Python3.11 syntax
                         **kwargs: Any) -> _Result | _NativeResult: ...


@overload
def run_admitted_command(command: Sequence[str], *, unbound_runner: None = None,
                         capture_output: Literal[True], text: bool = False,
                         **kwargs: Any) -> _NativeResult: ...


@overload
def run_admitted_command(command: Sequence[str], *, unbound_runner: None = None,
                         **kwargs: Any) -> object: ...


def run_admitted_command(command: Sequence[str], *,
                         unbound_runner: Callable[..., object] | None = None,
                         **kwargs: Any) -> object:
    """Use existing native custody when bound; preserve ordinary unbound runners."""
    absolute_deadline = kwargs.pop('absolute_deadline', None)
    maximum_output_bytes = kwargs.pop('maximum_output_bytes', None)
    lease = _native_lease
    if lease is None:
        if maximum_output_bytes is not None:
            raise OwnedProcessAdmissionError('output limit requires bound native custody')
        if absolute_deadline is not None:
            raise OwnedProcessAdmissionError('absolute deadline requires bound native custody')
        if unbound_runner is None:
            return subprocess.run(command, **kwargs)
        return unbound_runner(command, **kwargs)
    if lease[1] != threading.get_ident():
        raise OwnedProcessError('native command cannot consume another thread native lease')
    options = dict(kwargs)
    check = options.pop('check', False)
    capture = options.pop('capture_output', False)
    text = options.pop('text', False)
    cwd = options.pop('cwd', None)
    env = options.pop('env', None)
    timeout = options.pop('timeout', None)
    supplied_input = options.pop('input', None)
    if options or capture is not True or type(text) is not bool or type(check) is not bool:
        raise OwnedProcessError('bound native invocation options require explicit custody support')
    staged_input: bytes | None = None
    if supplied_input is not None:
        if text:
            if not isinstance(supplied_input, str):
                raise TypeError('bound text input must be a string')
            encoding = 'utf-8' if sys.flags.utf8_mode else locale.getencoding()
            supplied_input = supplied_input.encode(encoding)
        elif not isinstance(supplied_input, (bytes, bytearray, memoryview)):
            raise TypeError('bound binary input must be bytes-like')
        staged_input = bytes(supplied_input)
    body = lease[5]
    cleanup = lease[6]
    while lease[4] is not None:
        lease = lease[4]
        body = min(body, lease[5])
        cleanup = min(cleanup, lease[6])
    if timeout is not None:
        if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
                or (isinstance(timeout, float) and not math.isfinite(timeout)) or timeout <= 0):
            raise OwnedProcessError('bound native timeout must be finite positive seconds')
        body = min(body, timeout)
    result = run_owned_command(command, cwd=cwd, env=env, timeout_seconds=body,
                               cleanup_seconds=cleanup, text=text,
                               timeout_raises=True, raise_launch_errors=True, input_bytes=staged_input,
                               absolute_deadline=absolute_deadline,
                               maximum_output_bytes=maximum_output_bytes)
    if check:
        result.check_returncode()
    return result


def _send(connection: socket.socket, value: object) -> None:
    connection.sendall(json.dumps(value, separators=(',', ':')).encode() + b'\n')


def _control_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject ambiguous custody facts before interpreting readiness or terminal."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise OwnedProcessError('child cleanup control frame has duplicate keys')
        result[key] = value
    return result


def _native_lease_coordinates(value: object, expected: list[list[int]]) -> bool:
    """Require exact wire types as well as equality to acquired identities."""
    return (type(value) is list and len(value) == len(expected)
            and all(type(row) is list and len(row) == 3
                    and all(type(coordinate) is int for coordinate in row) for row in value)
            and value == expected)


def _receive(connection: socket.socket, deadline: float) -> object:
    data = b''
    while b'\n' not in data:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise OwnedProcessError('supervisor readiness exhausted the command deadline')
        connection.settimeout(remaining)
        chunk = connection.recv(65536)
        if not chunk:
            raise OwnedProcessError('supervisor channel closed without a message')
        data += chunk
        if len(data) > 4 * 1024 * 1024:
            raise OwnedProcessError('supervisor message exceeds the transport bound')
    line, remainder = data.split(b'\n', 1)
    if remainder:
        raise OwnedProcessError('unexpected extra supervisor message')
    value: object = json.loads(line, object_pairs_hook=_control_object)
    return value


def _terminal_result(value: object, supervisor_pid: int) -> dict[str, Any]:
    if (not isinstance(value, dict)
            or type(value.get('supervisor_pid')) is not int
            or value['supervisor_pid'] != supervisor_pid
            or value.get('quiescent') is not True or type(value.get('returncode')) is not int):
        raise OwnedProcessError('child cleanup completion is missing or unauthenticated')
    fields = {'type', 'supervisor_pid', 'command_pid', 'quiescent', 'returncode', 'reason'}
    if value.get('type') == 'not-started':
        allowed = fields | {'detail'}
        if value.get('reason') == 'launch-error':
            allowed |= {'errno', 'strerror', 'filename'}
        if (set(value) - allowed
                or value.get('command_pid') is not None or 'command_pid' not in value
                or value.get('reason') not in {'launch-error', 'timeout', 'cancelled'}
                or value['returncode'] != 126 or not isinstance(value.get('detail'), str)
                or (value['reason'] != 'launch-error'
                    and any(field in value for field in ('errno', 'strerror', 'filename')))):
            raise OwnedProcessError('unstarted child cleanup completion is unauthenticated')
    elif (set(value) != fields or value.get('type') != 'complete'
            or type(value.get('command_pid')) is not int
            or value['command_pid'] <= 0
            or value['command_pid'] == supervisor_pid
            or value.get('reason') not in {'exit', 'timeout', 'descendants', 'cancelled'}):
        raise OwnedProcessError('exact child cleanup completion is unauthenticated')
    return value


def _observe(
    process: subprocess.Popen[bytes], connection: socket.socket, selector: selectors.BaseSelector,
    buffers: dict[str, list[bytes]], deadline: float,
    output_budget: _OutputBudget | None = None,
) -> dict[str, Any]:
    data = b''
    terminal = None
    while True:
        ended = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise OwnedProcessError('child cleanup exceeded its composed command deadline')
        if ended is not None and not selector.get_map():
            if data:
                raise OwnedProcessError('partial extra child cleanup frame contradicts completion')
            value = _terminal_result(terminal, process.pid)
            if process.wait(timeout=0) != 0:
                raise OwnedProcessError('supervisor failed after child cleanup')
            return value
        for key, _events in selector.select(min(0.02, remaining)):
            try:
                chunk = os.read(key.fd, 65536)
            except ConnectionResetError:
                if key.data != 'control' or output_budget is None or not output_budget['exceeded']:
                    raise
                # Our raced cancellation may close a completed peer with unread
                # input. EOF still requires its actual terminal, exit and pipes.
                chunk = b''
            if not chunk:
                selector.unregister(key.fileobj)
                continue
            if key.data != 'control':
                if output_budget is not None:
                    if output_budget['exceeded']:
                        continue
                    captured = output_budget['captured'] + len(chunk)
                    if captured > output_budget['maximum']:
                        output_budget['exceeded'] = True
                        if terminal is None and ended is None:
                            try:
                                _send(connection, {'cancel': True})
                            except (BrokenPipeError, ConnectionResetError):
                                # A raced closed channel is not terminal proof.
                                pass
                        continue
                    output_budget['captured'] = captured
                buffers[key.data].append(chunk)
                continue
            data += chunk
            if len(data) > 65536:
                raise OwnedProcessError('child cleanup message exceeds its bound')
            while b'\n' in data:
                line, data = data.split(b'\n', 1)
                if terminal is not None:
                    raise OwnedProcessError('duplicate child cleanup completion')
                terminal = _terminal_result(json.loads(line, object_pairs_hook=_control_object), process.pid)


def _stage_command_input(data: object, deadline: float) -> tuple[int, int, int]:
    """Seal finite command stdin before allocation without a writable pipe wait."""
    if not isinstance(data, bytes):
        raise TypeError('owned command input requires bytes')
    descriptor = os.memfd_create('bcf-owned-command-input', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        offset = 0
        view = memoryview(data)
        while offset < len(view):
            if time.monotonic() >= deadline:
                raise OwnedProcessError('command input deadline expired before allocation')
            written = os.write(descriptor, view[offset:])
            if not written:
                raise OwnedProcessError('command input could not make progress')
            offset += written
        os.lseek(descriptor, 0, os.SEEK_SET)
        seals = _INPUT_REQUIRED_SEALS
        fcntl.fcntl(descriptor, _INPUT_ADD_SEALS, seals)
        if fcntl.fcntl(descriptor, _INPUT_GET_SEALS) & seals != seals:
            raise OwnedProcessError('command input kernel seals are incomplete')
        identity = os.fstat(descriptor)
        return (descriptor, identity.st_dev, identity.st_ino)
    except BaseException:
        os.close(descriptor)
        raise


@overload
def run_owned_command(command: Sequence[str], *, cwd: str | Path | None, env: Mapping[str, str] | None,
                      timeout_seconds: float, cleanup_seconds: float,
                      text: Literal[True] = True, timeout_raises: bool = False,
                      raise_launch_errors: bool = False, input_bytes: bytes | None = None,
                      absolute_deadline: float | None = None,
                      maximum_output_bytes: int | None = None,
) -> subprocess.CompletedProcess[str]: ...


@overload
def run_owned_command(command: Sequence[str], *, cwd: str | Path | None, env: Mapping[str, str] | None,
                      timeout_seconds: float, cleanup_seconds: float,
                      text: bool, timeout_raises: bool = False,
                      raise_launch_errors: bool = False, input_bytes: bytes | None = None,
                      absolute_deadline: float | None = None,
                      maximum_output_bytes: int | None = None,
) -> _NativeResult: ...


def run_owned_command(command: Sequence[str], *, cwd: str | Path | None, env: Mapping[str, str] | None,
                      timeout_seconds: float, cleanup_seconds: float,
                      text: bool = True, timeout_raises: bool = False,
                      raise_launch_errors: bool = False, input_bytes: bytes | None = None,
                      absolute_deadline: float | None = None,
                      maximum_output_bytes: int | None = None,
) -> _NativeResult:
    """Hold the supervisor unreaped until its child proof and both output EOFs."""
    lease = _native_lease
    if lease is not None and lease[1] != threading.get_ident():
        raise OwnedProcessError('native command cannot consume another thread native lease')
    leases = []
    while lease is not None:
        leases.append([lease[0], lease[2], lease[3]])
        lease = lease[4]
    lease_arguments = [str(value) for binding in leases for value in binding]
    inherited_descriptors = tuple(binding[0] for binding in leases)
    start = time.monotonic()
    if maximum_output_bytes is not None and (
            type(maximum_output_bytes) is not int or maximum_output_bytes <= 0):
        raise OwnedProcessAdmissionError('command output budget must be a positive integer')
    output_budget: _OutputBudget | None = (None if maximum_output_bytes is None else
        {'maximum': maximum_output_bytes, 'captured': 0, 'exceeded': False})
    if absolute_deadline is None:
        body_deadline = start + timeout_seconds
    else:
        for value in (absolute_deadline, timeout_seconds, cleanup_seconds):
            try:
                valid = type(value) in (int, float) and math.isfinite(value) and value > 0
            except OverflowError:
                valid = False
            if not valid:
                raise OwnedProcessAdmissionError('absolute command envelope must be finite and positive')
        if type(cleanup_seconds) is not int:
            raise OwnedProcessAdmissionError('child cleanup budget must be a positive integer')
        body_deadline = min(start + timeout_seconds, absolute_deadline - cleanup_seconds)
        if time.monotonic() >= body_deadline:
            raise OwnedProcessAdmissionError('absolute command deadline leaves no body and cleanup budget')
    from .evidence_process_environment import command_environment_payload
    environment_payload = command_environment_payload(env)
    try:
        source_descriptor = os.open(__file__, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            source_identity = os.fstat(source_descriptor)
            if not stat.S_ISREG(source_identity.st_mode) or not 0 < source_identity.st_size <= 262144:
                raise OwnedProcessAdmissionError('supervisor source requires bounded regular bytes')
            source_payload = os.read(source_descriptor, 262145)
        finally:
            os.close(source_descriptor)
    except OSError as exc:
        raise OwnedProcessAdmissionError('supervisor source could not be admitted') from exc
    if len(source_payload) != source_identity.st_size or time.monotonic() >= body_deadline:
        raise OwnedProcessAdmissionError('supervisor source bytes or admission deadline changed')
    connection, inherited = socket.socketpair()
    process: subprocess.Popen[bytes] | None = None
    quiescent = False
    buffers: dict[str, list[bytes]] = {'stdout': [], 'stderr': []}
    input_binding = None
    environment_binding = None
    source_binding = None
    try:
        source_binding = _stage_command_input(source_payload, body_deadline)
        if (_verify_payload(source_binding) != len(source_payload)
                or os.pread(source_binding[0], len(source_payload), 0) != source_payload):
            raise OwnedProcessError('staged supervisor source differs from selected bytes')
        inherited_descriptors = (*inherited_descriptors, source_binding[0])
        environment_binding = _stage_command_input(environment_payload, body_deadline)
        inherited_descriptors = (*inherited_descriptors, environment_binding[0])
        if input_bytes is not None:
            input_binding = _stage_command_input(input_bytes, body_deadline)
            inherited_descriptors = (*inherited_descriptors, input_binding[0])
            if time.monotonic() >= body_deadline:
                if timeout_raises:
                    raise subprocess.TimeoutExpired(command, timeout_seconds)
                raise OwnedProcessError('command input deadline expired before allocation')
        try:
            process = subprocess.Popen(
                [sys.executable, '-I', '-S', f'/proc/self/fd/{source_binding[0]}', str(inherited.fileno()),
                 str(body_deadline), str(cleanup_seconds), "--environment",
                 *[str(value) for value in environment_binding], '--source',
                 *[str(value) for value in source_binding], *lease_arguments],
                cwd=cwd, env={}, pass_fds=(inherited.fileno(), *inherited_descriptors),
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
            )
        except OSError as exc:
            if raise_launch_errors:
                raise
            return subprocess.CompletedProcess(command, 126, '',
                f'bcf execution infrastructure failure: {exc}')
        inherited.close()
        ready = _receive(connection, body_deadline + cleanup_seconds)
        expected_ready: dict[str, object] = {'type': 'ready', 'supervisor_pid': process.pid,
            'environment': list(environment_binding), 'source': list(source_binding)}
        if leases:
            expected_ready['native_leases'] = leases
        if (not isinstance(ready, dict) or type(ready.get('supervisor_pid')) is not int
                or ready != expected_ready
                or not _native_lease_coordinates([ready.get('environment')], [list(environment_binding)])
                or not _native_lease_coordinates([ready.get('source')], [list(source_binding)])
                or (leases and not _native_lease_coordinates(ready.get('native_leases'), leases))):
            raise OwnedProcessError('child supervisor could not establish exclusive custody')
        if time.monotonic() >= body_deadline + cleanup_seconds:
            raise OwnedProcessError('no declared readiness cleanup budget remains')
        request: dict[str, object] = {'cancel': True} if time.monotonic() >= body_deadline else {'command': command}
        if input_binding is not None and 'command' in request:
            request['input'] = input_binding
        remaining = body_deadline + cleanup_seconds - time.monotonic()
        if remaining <= 0:
            raise OwnedProcessError('no declared request cleanup budget remains')
        connection.settimeout(remaining)
        _send(connection, request)
        connection.setblocking(False)
        with selectors.DefaultSelector() as selector:
            selector.register(connection, selectors.EVENT_READ, 'control')
            for name in buffers:
                selector.register(getattr(process, name), selectors.EVENT_READ, name)
            try:
                result = _observe(process, connection, selector, buffers,
                                  body_deadline + cleanup_seconds, output_budget)
                quiescent = True
            except BaseException:
                # Cancellation uses the same owner; never kill an unknown child tree.
                try:
                    recovery_deadline = min(body_deadline + cleanup_seconds,
                                            time.monotonic() + cleanup_seconds)
                    remaining = recovery_deadline - time.monotonic()
                    if remaining <= 0:
                        raise OwnedProcessError('no declared cleanup budget remains')
                    connection.settimeout(remaining)
                    _send(connection, {'cancel': True})
                    connection.setblocking(False)
                    _observe(process, connection, selector, buffers, recovery_deadline, output_budget)
                except BaseException as exc:
                    raise OwnedProcessError('interrupted child cleanup remains unresolved') from exc
                raise
        if output_budget is not None and output_budget['exceeded']:
            return subprocess.CompletedProcess(command, 126, '',
                'bcf execution infrastructure failure: command output exceeds declared byte budget')
        if result['reason'] == 'launch-error':
            if raise_launch_errors:
                number, detail, filename = result.get('errno'), result.get('strerror'), result.get('filename')
                if (type(number) is not int or number <= 0 or not isinstance(detail, str)
                        or (filename is not None and not isinstance(filename, str))):
                    raise OwnedProcessError('typed failed-exec facts are missing or contradictory')
                raise OSError(number, detail, filename)
            return subprocess.CompletedProcess(command, 126, '',
                'bcf execution infrastructure failure: ' + result['detail'])
        if result['reason'] == 'timeout' and timeout_raises:
            raise subprocess.TimeoutExpired(command, timeout_seconds,
                output=b''.join(buffers['stdout']), stderr=b''.join(buffers['stderr']))
        if result['reason'] != 'exit':
            reason = {'timeout': 'command timed out', 'descendants': 'command left live descendants',
                      'cancelled': 'command was interrupted'}[result['reason']]
            return subprocess.CompletedProcess(command, 126, '',
                'bcf execution infrastructure failure: ' + reason)
        # Match subprocess text-mode decoding and universal newline semantics.
        if not text:
            return subprocess.CompletedProcess(command, result['returncode'],
                *[b''.join(buffers[name]) for name in ('stdout', 'stderr')])
        encoding = 'utf-8' if sys.flags.utf8_mode else locale.getencoding()
        output = [b''.join(buffers[name]).decode(encoding).replace('\r\n', '\n').replace('\r', '\n')
                  for name in ('stdout', 'stderr')]
        return subprocess.CompletedProcess(command, result['returncode'], *output)
    except (OwnedProcessError, subprocess.TimeoutExpired):
        raise
    except OSError as exc:
        if raise_launch_errors and (quiescent or process is None):
            raise
        raise OwnedProcessError('child cleanup could not be authenticated') from exc
    except UnicodeError as exc:
        if quiescent:
            raise
        raise OwnedProcessError('child cleanup could not be authenticated') from exc
    except Exception as exc:
        raise OwnedProcessError('child cleanup could not be authenticated') from exc
    finally:
        inherited.close()
        connection.close()
        for descriptor in {binding[0] for binding in (input_binding, environment_binding, source_binding)
                           if binding is not None}:
            os.close(descriptor)
        if process is not None:
            for stream in (process.stdout, process.stderr):
                if stream is None:
                    raise OwnedProcessError('owned command output pipe is missing')
                stream.close()


def _subreaper() -> None:
    if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
        raise OwnedProcessError('supervisor requires default SIGCHLD')
    if len(list(Path('/proc/self/task').iterdir())) != 1:
        raise OwnedProcessError('supervisor requires an exclusive single-threaded waiter')
    libc = ctypes.CDLL(None, use_errno=True)
    enabled = ctypes.c_int()
    # Linux uapi/linux/prctl.h: PR_SET_CHILD_SUBREAPER=36, PR_GET_CHILD_SUBREAPER=37.
    if (libc.prctl(36, 1, 0, 0, 0) != 0
            or libc.prctl(37, ctypes.byref(enabled), 0, 0, 0) != 0 or enabled.value != 1):
        raise OwnedProcessError('kernel child subreaper custody is unavailable')


def _reap(command: subprocess.Popen[bytes]) -> bool:
    """ECHILD is kernel proof of an empty owned tree, including adopted orphans."""
    while True:
        try:
            result = os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG)
        except ChildProcessError:
            return True
        if result is None:
            return False
        if result.si_pid == command.pid:
            command.returncode = (result.si_status if result.si_code == os.CLD_EXITED
                                  else -result.si_status)


def _kill_owned_children() -> None:
    # This supervisor has exactly one thread and owns every listed unreaped child.
    # Unlike a host-wide PID scan, foreign process births cannot affect this list.
    raw = Path(f'/proc/self/task/{os.getpid()}/children').read_text()
    children = [int(pid) for pid in raw.split()]
    if not children:
        raise OwnedProcessError('kernel child inventory contradicted live wait ownership')
    for pid in children:
        os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        # Exclusive waiting holds this child identity; no PID can recycle here.
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def _not_started(connection: socket.socket, reason: str, *, detail: str, **facts: object) -> None:
    """Only the guardian's actual empty kernel child set permits this terminal."""
    try:
        os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG)
    except ChildProcessError:
        _send(connection, {'type': 'not-started', 'supervisor_pid': os.getpid(),
            'command_pid': None, 'quiescent': True, 'returncode': 126,
            'reason': reason, 'detail': detail, **facts})
        return
    raise OwnedProcessError('unstarted command still has unresolved kernel child custody')


def _payload_coordinates(binding: object, protected: Sequence[tuple[int, int, int]]) -> tuple[int, int, int]:
    if (not isinstance(binding, (list, tuple)) or len(binding) != 3
            or any(type(value) is not int for value in binding)):
        raise OwnedProcessError('invalid command payload descriptor binding')
    descriptor, device, inode = binding
    if descriptor <= 2 or any(descriptor == row[0] or (device, inode) == row[1:] for row in protected):
        raise OwnedProcessError('command payload cannot expose custody descriptors')
    return descriptor, device, inode


def _verify_payload(binding: tuple[int, int, int]) -> int:
    descriptor, device, inode = binding
    identity = os.fstat(descriptor)
    if ((identity.st_dev, identity.st_ino) != (device, inode) or not stat.S_ISREG(identity.st_mode)
            or fcntl.fcntl(descriptor, _INPUT_GET_SEALS) & _INPUT_REQUIRED_SEALS != _INPUT_REQUIRED_SEALS):
        raise OwnedProcessError('command payload identity or immutable bytes are unbound')
    return identity.st_size


def _read_environment(binding: tuple[int, int, int], deadline: float) -> dict[str, str]:
    descriptor = binding[0]
    try:
        size = _verify_payload(binding)
        if size > 6 * max(os.sysconf('SC_ARG_MAX'), 131072) + 2:
            raise OwnedProcessError('command environment exceeds executable envelope')
        chunks = []
        offset = 0
        while offset < size:
            if time.monotonic() >= deadline:
                raise OwnedProcessError('command environment deadline expired')
            block = os.pread(descriptor, min(65536, size - offset), offset)
            if not block:
                raise OwnedProcessError('command environment bytes are incomplete')
            chunks.append(block)
            offset += len(block)
        if time.monotonic() >= deadline:
            raise OwnedProcessError('command environment deadline expired')
        value = json.loads(b''.join(chunks).decode('utf-8'), object_pairs_hook=_control_object)
        if (type(value) is not dict or any(type(key) is not str or type(item) is not str
                or '=' in key or '\0' in key or '\0' in item for key, item in value.items())):
            raise OwnedProcessError('command environment requires executable string entries')
        if time.monotonic() >= deadline:
            raise OwnedProcessError('command environment deadline expired')
        return value
    finally:
        os.close(descriptor)


def _supervise(
    connection: socket.socket, body_deadline: float, cleanup_seconds: float,
    native_leases: Sequence[tuple[int, int, int]] = (),
    environment_binding: tuple[int, int, int] | None = None,
    source_binding: tuple[int, int, int] | None = None,
) -> None:
    _subreaper()
    ready: dict[str, object] = {'type': 'ready', 'supervisor_pid': os.getpid()}
    for descriptor, device, inode in native_leases:
        identity = os.fstat(descriptor)
        if (identity.st_dev, identity.st_ino) != (device, inode):
            raise OwnedProcessError('inherited native lease identity is contradictory')
    if native_leases:
        ready['native_leases'] = [list(binding) for binding in native_leases]
    control = os.fstat(connection.fileno())
    protected = (*native_leases, (connection.fileno(), control.st_dev, control.st_ino))
    if source_binding is not None:
        source_binding = _payload_coordinates(source_binding, protected)
        size = _verify_payload(source_binding)
        executed = os.stat(__file__)
        if not 0 < size <= 262144 or (executed.st_dev, executed.st_ino) != source_binding[1:]:
            raise OwnedProcessError('executing supervisor source differs from inherited sealed bytes')
        ready['source'] = list(source_binding)
        protected = (*protected, source_binding)
        os.close(source_binding[0])
    if environment_binding is not None:
        environment_binding = _payload_coordinates(environment_binding, protected)
        _verify_payload(environment_binding)
        ready['environment'] = list(environment_binding)
        protected = (*protected, environment_binding)
    _send(connection, ready)
    request = _receive(connection, body_deadline + cleanup_seconds)
    if isinstance(request, dict) and set(request) == {'cancel'} and request['cancel'] is True:
        reason = 'timeout' if time.monotonic() >= body_deadline else 'cancelled'
        _not_started(connection, reason, detail='command cancelled before allocation')
        return
    if (not isinstance(request, dict)
            or set(request) not in ({'command'}, {'command', 'input'})):
        raise OwnedProcessError('invalid owned command request')
    command = request['command']
    if not isinstance(command, list) or not command or not all(isinstance(x, str) for x in command):
        raise OwnedProcessError('invalid owned command')
    input_binding = None
    stdin = None
    if 'input' in request:
        input_binding = _payload_coordinates(request['input'], protected)
        stdin = input_binding[0]
    if time.monotonic() >= body_deadline:
        _not_started(connection, 'timeout', detail='command deadline expired before allocation')
        return
    if input_binding is not None:
        _verify_payload(input_binding)
    child_environment = (_read_environment(environment_binding, body_deadline)
                         if environment_binding is not None else None)
    if time.monotonic() >= body_deadline:
        _not_started(connection, 'timeout', detail='command deadline expired before allocation')
        return
    try:
        command_options: _CommandOptions = {'stdin': stdin} if stdin is not None else {}
        if child_environment is not None:
            command_options['env'] = child_environment
        process = subprocess.Popen(command, start_new_session=True, close_fds=True, **command_options)
    except OSError as exc:
        _not_started(connection, 'launch-error', detail=str(exc),
            errno=exc.errno, strerror=exc.strerror, filename=exc.filename)
        return
    connection.setblocking(False)
    reason = 'exit'
    cleanup_deadline = None
    while True:
        empty = _reap(process)
        if empty:
            if process.returncode is None:
                raise OwnedProcessError('exact command termination was not observed')
            if reason == 'exit' and time.monotonic() >= body_deadline:
                reason = 'timeout'
            _send(connection, {'type': 'complete', 'supervisor_pid': os.getpid(),
                'command_pid': process.pid, 'quiescent': True,
                'returncode': process.returncode, 'reason': reason})
            return
        if cleanup_deadline is None:
            try:
                message = connection.recv(65536)
            except BlockingIOError:
                message = None
            if message is not None:
                reason = 'cancelled'
            elif process.returncode is not None:
                reason = 'descendants'
            elif time.monotonic() >= body_deadline:
                reason = 'timeout'
            if reason != 'exit':
                cleanup_deadline = min(body_deadline + cleanup_seconds,
                                       time.monotonic() + cleanup_seconds)
        if cleanup_deadline is not None:
            if time.monotonic() >= cleanup_deadline:
                raise OwnedProcessError('owned child cleanup deadline exhausted')
            _kill_owned_children()
        time.sleep(0.005)


def _retain_native_custody() -> None:
    """Observe only: exhausted cleanup grants no further signalling authority."""
    while True:
        try:
            os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG)
        except ChildProcessError:
            return
        except OSError:
            # An uncertain observation cannot establish an empty child tree.
            pass
        time.sleep(0.05)


if __name__ == '__main__':
    with socket.socket(fileno=int(sys.argv[1])) as _connection:
        try:
            _arguments = sys.argv[4:]
            _environment = None
            _source = None
            if _arguments and _arguments[0] == '--environment':
                if len(_arguments) < 4:
                    raise OwnedProcessError('inherited environment binding is incomplete')
                _environment = (int(_arguments[1]), int(_arguments[2]), int(_arguments[3]))
                _arguments = _arguments[4:]
            if _arguments and _arguments[0] == '--source':
                if len(_arguments) < 4:
                    raise OwnedProcessError('inherited source binding is incomplete')
                _source = (int(_arguments[1]), int(_arguments[2]), int(_arguments[3]))
                _arguments = _arguments[4:]
            if len(_arguments) % 3:
                raise OwnedProcessError('inherited native lease binding is incomplete')
            _leases = tuple((int(_arguments[offset]), int(_arguments[offset + 1]), int(_arguments[offset + 2]))
                            for offset in range(0, len(_arguments), 3))
            _supervise(_connection, float(sys.argv[2]), int(sys.argv[3]), _leases, _environment, _source)
        except BaseException:
            # Keep the inherited open-file-description lock until kernel proof
            # of no owned children. A failed report remains failure at the caller.
            if len(sys.argv) > 4:
                _retain_native_custody()
            sys.exit(126)
