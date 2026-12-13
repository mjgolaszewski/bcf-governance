"""Installed public dispatchers retain the same enforced native argv context."""

import json
import subprocess

import pytest
import test_installed_evidence_storage as _fixture_owner
from test_installed_evidence_storage import _environment

from bcf_governance import cli

installed_consumer = _fixture_owner.installed_consumer
isolated_python = _fixture_owner.isolated_python
MODULES = {
    name: (fn.__module__.replace("bcf_governance.tooling.", "_bcf_runtime."), fn.__name__)
    for name, fn in cli.COMMANDS.items()
}
PROBE = """import importlib,importlib.util,sys,json,io,contextlib
from pathlib import Path
assert importlib.util.find_spec("bcf_governance") is None
sys.path.insert(0,str(Path("scripts").resolve()))
from _bcf_runtime import nested_cli_runtime as owner
modules=json.loads(sys.argv[1])
assert len(modules)==21
class Value:
 def __init__(self,events):self.events=events
 def __iter__(self):
  self.events.append("iteration")
  return iter(["--help"])
 def __getitem__(self,key):
  self.events.append("index")
  return ["--help"]
class ListSubclass(list):
 def __init__(self,events):
  super().__init__(["--help"])
  self.events=events
 def __getitem__(self,key):
  self.events.append("index")
  return list.__getitem__(self,key)
 def __iter__(self):
  self.events.append("iteration")
  return list.__iter__(self)
class TupleSubclass(tuple):
 def __new__(cls,events):
  value=tuple.__new__(cls,("--help",));value.events=events;return value
 def __getitem__(self,key):
  self.events.append("index")
  return tuple.__getitem__(self,key)
 def __iter__(self):
  self.events.append("iteration")
  return tuple.__iter__(self)
class Word(str):
 def __new__(cls,events):
  value=str.__new__(cls,"--help")
  value.events=events
  return value
 def __hash__(self):
  self.events.append("hash")
  return str.__hash__(self)
 def __getitem__(self,key):
  self.events.append("index")
  return str.__getitem__(self,key)
for name,(module,symbol) in sorted(modules.items()):
 entry=getattr(importlib.import_module(module),symbol)
 for kind in ["sequence","list_subclass","tuple_subclass","list_member","tuple_member"]:
  events=[]
  value={"sequence":lambda:Value(events),"list_subclass":lambda:ListSubclass(events),"tuple_subclass":lambda:TupleSubclass(events),"list_member":lambda:[Word(events)],"tuple_member":lambda:(Word(events),)}[kind]()
  try:
   with contextlib.redirect_stdout(io.StringIO()):entry(value)
  except TypeError:pass
  except BaseException:raise AssertionError("installed non-native CLI argument accepted") from None
  else:raise AssertionError("installed non-native CLI argument accepted")
  assert events==[],"installed CLI invoked unqualified argument callback"
 try:
  with contextlib.redirect_stdout(io.StringIO()):entry(("--help",))
 except SystemExit as error:assert error.code==0
 else:raise AssertionError("installed ordinary help did not preserve exit")
values=["ci","--help"]
snapshot=owner.cli_arguments(values)
values[:]=["changed"]
assert snapshot==["ci","--help"] and type(snapshot) is list
print("installed-cli-argument-context-qualified")
"""


def run(installed_consumer, isolated_python):
    return subprocess.run(
        [str(isolated_python), "-I", "-B", "-c", PROBE, json.dumps(MODULES)],
        cwd=installed_consumer,
        env=_environment(),
        capture_output=True,
        text=True,
    )


def test_installed_public_cli_argument_context(installed_consumer, isolated_python):
    result = run(installed_consumer, isolated_python)
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.strip() == "installed-cli-argument-context-qualified"


@pytest.mark.parametrize(
    "before,after",
    [
        ("if type(raw) is list:", "if isinstance(raw, list):"),
        ("if type(raw) is tuple:", "if isinstance(raw, tuple):"),
        ("if any(type(value) is not str for value in values):", "if False:"),
        ("if any(type(value) is not str for value in raw):", "if False:"),
    ],
    ids=["list-container", "tuple-container", "list-member", "tuple-member"],
)
def test_installed_disabled_argument_predicate_fails_named_control(
    installed_consumer, isolated_python, before, after
):
    path = installed_consumer / "scripts/_bcf_runtime/nested_cli_runtime.py"
    source = path.read_text()
    assert source.count(before) == 1
    path.write_text(source.replace(before, after))
    result = run(installed_consumer, isolated_python)
    assert result.returncode == 1
    assert any(
        message in result.stderr
        for message in (
            "installed non-native CLI argument accepted",
            "installed CLI invoked unqualified argument callback",
        )
    ), result.stdout + result.stderr
