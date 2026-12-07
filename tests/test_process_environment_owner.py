"""Exact typed capability declaration for the existing process payload owner."""
from pathlib import Path

from bcf_governance.tooling import evidence_process_environment
from bcf_governance.tooling.bootstrap.ownership import CONSUMER_CAPABILITIES
from bcf_governance.tooling.governance_validation.environment_boundaries import (
    inspect_environment_source,
)


def test_existing_process_payload_has_only_process_capability():
    assert CONSUMER_CAPABILITIES['evidence_process_environment.command_environment_payload'] == ('process',)
    source = Path(evidence_process_environment.__file__).read_text()
    assert inspect_environment_source(source, 'evidence_process_environment') == []


def test_missing_exact_owner_restores_actual_source_refusal(monkeypatch):
    monkeypatch.delitem(CONSUMER_CAPABILITIES,
                        'evidence_process_environment.command_environment_payload', raising=False)
    source = Path(evidence_process_environment.__file__).read_text()
    findings = inspect_environment_source(source, 'evidence_process_environment')
    assert any('bootstrap capability has no declared owner' in finding for finding in findings)
    assert any('inward or private bootstrap import has no consumer' in finding for finding in findings)
