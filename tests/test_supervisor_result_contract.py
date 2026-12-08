"""Keep open unbound results and closed native failure diagnostics distinct."""
import ast
from pathlib import Path

from bcf_governance.tooling import evidence_process_supervisor as supervisor


def test_unbound_result_and_omitted_options_are_forwarded_exactly(tmp_path, monkeypatch):
    monkeypatch.setattr(supervisor, '_native_lease', None)
    observed = []
    result = object()

    def runner(command, **options):
        observed.append((command, options))
        return result

    assert supervisor.run_admitted_command(['opaque'], unbound_runner=runner,
                                           cwd=tmp_path, custom_arg='value') is result
    assert observed == [(['opaque'], {'cwd': tmp_path, 'custom_arg': 'value'})]


def test_binary_owned_launch_failure_retains_text_diagnostics(tmp_path):
    result = supervisor.run_owned_command([str(tmp_path / 'missing-command')],
        cwd=tmp_path, env=None, timeout_seconds=2, cleanup_seconds=1, text=False)
    assert result.returncode == 126
    assert result.stdout == ''
    assert isinstance(result.stderr, str)
    assert result.stderr.startswith('bcf execution infrastructure failure: ')


def test_process_owner_preserves_published_python_311_source_grammar():
    source = Path(supervisor.__file__).read_text()
    ast.parse(source, feature_version=(3, 11))
