"""Actual helper startup excludes hooks while requested child startup is preserved."""
import json
import subprocess
import sys
import sysconfig
import venv
from pathlib import Path

import pytest

from bcf_governance.tooling import evidence_process_supervisor as owner

PARENT = '''import importlib,json,sys
from pathlib import Path
sys.path[:0]=json.loads(sys.argv[3])
module=importlib.import_module("bcf_governance.tooling.evidence_process_supervisor")
assert Path(module.__file__).resolve()==Path(sys.argv[1]).resolve()
assert not Path(sys.argv[4]).exists(),"parent startup invoked fixture hook"
result=module.run_owned_command(json.loads(sys.argv[2]),cwd=None,env=None,timeout_seconds=3,cleanup_seconds=2)
print(json.dumps(dict(returncode=result.returncode,stdout=result.stdout,stderr=result.stderr)))
'''


@pytest.fixture
def startup(tmp_path):
    environment = tmp_path / 'environment'
    venv.EnvBuilder(with_pip=False).create(environment)
    python = environment / 'bin/python'
    packages = list((environment / 'lib').glob('python*/site-packages'))
    assert len(packages) == 1
    marker = tmp_path / 'startup-marker'
    def invoke(hook, command):
        source = 'import pathlib; pathlib.Path(' + repr(str(marker)) + ').write_text("executed")\n'
        (packages[0] / ('supervisor_probe.pth' if hook == 'pth' else 'sitecustomize.py')).write_text(source)
        result = subprocess.run([str(python), '-I', '-S', '-c', PARENT, str(Path(owner.__file__).resolve()), json.dumps(command), json.dumps([str(Path(owner.__file__).resolve().parents[2]), sysconfig.get_path('purelib')]), str(marker)],
                                capture_output=True, text=True, timeout=20)
        assert result.returncode == 0, result.stdout + result.stderr
        row = json.loads(result.stdout)
        assert row['returncode'] == 0 and row['stderr'] == ''
        return row
    return python, marker, invoke


@pytest.mark.skipif(sys.platform != 'linux', reason='existing kernel owned supervisor is Linux scoped')
@pytest.mark.parametrize('hook', ['pth', 'customize'])
def test_helper_does_not_execute_site_initializers(startup, hook):
    _, marker, invoke = startup
    result = invoke(hook, ['/bin/true'])
    assert result['stdout'] == ''
    assert not marker.exists(), 'supervisor executed site initialization before custody'


@pytest.mark.skipif(sys.platform != 'linux', reason='existing kernel owned supervisor is Linux scoped')
@pytest.mark.parametrize('hook', ['pth', 'customize'])
def test_requested_python_child_preserves_its_site_startup(startup, hook):
    python, marker, invoke = startup
    result = invoke(hook, [str(python), '-I', '-c', 'print("child-payload")'])
    assert result['stdout'] == 'child-payload\n'
    assert marker.read_text() == 'executed'
