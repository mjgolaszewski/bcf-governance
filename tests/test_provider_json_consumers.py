"""Actual JSON consumers reject ambiguous facts after response retirement."""
from io import BytesIO
import pytest
from bcf_governance.tooling import ci_github_api, evidence_storage_github_api, protection_inspection_client
from bcf_governance.tooling.ci_github_api import GitHubAPI, GitHubAPIError
from bcf_governance.tooling.evidence_storage_github_api import GitHubEvidenceAPI
from bcf_governance.tooling.protection_inspection_client import ProtectionInspectionClient

@pytest.mark.parametrize("consumer", ["json", "release", "evidence", "protection"])
@pytest.mark.parametrize("raw", [b'{"id":1,"id":2}', b'{"id":1,"\\u0069d":1}', b'{"value":NaN}', b'{"value":1e9999}', b'"\xff"', b'[' * 20000 + b'0' + b']' * 20000], ids=['duplicate', 'escaped-alias', 'nan', 'overflow', 'encoding', 'recursion'])
def test_consumer_json_refusal_retires_response(monkeypatch, tmp_path, consumer, raw):
    body = BytesIO(raw)
    calls = []
    def opener(request, **kwargs):
        calls.append(request.get_method())
        return body
    url = "https://uploads.github.com/repos/acme/project/releases/1/assets"
    with pytest.raises(GitHubAPIError, match="invalid JSON"):
        if consumer == "json":
            monkeypatch.setattr(ci_github_api, "open_download", opener)
            GitHubAPI(token="fixture")._request("GET", "/repos/acme/project")
        elif consumer == "release":
            monkeypatch.setattr(ci_github_api, "open_download", opener)
            GitHubAPI(token="fixture")._upload_bytes(url, payload=b"fixture", media_type="application/octet-stream")
        elif consumer == "evidence":
            monkeypatch.setattr(evidence_storage_github_api, "open_download", opener)
            source = tmp_path / "input.bin"
            source.write_bytes(b"fixture")
            GitHubEvidenceAPI(token="fixture").upload_evidence_asset(upload_url=url, repository="acme/project", release_id=1, name="input.bin", path=source, maximum_bytes=7)
        else:
            monkeypatch.setattr(protection_inspection_client, "_open_inspection", opener)
            ProtectionInspectionClient(token="fixture", repository="acme/project", repository_id=1, installation_id=2, observed_installation_id=2)._request("GET", "/repos/acme/project")
    assert body.closed
    assert calls == ["GET" if consumer in {"json", "protection"} else "POST"]

@pytest.mark.parametrize("consumer", ["release", "evidence", "protection"])
def test_empty_object_response_remains_invalid(monkeypatch, tmp_path, consumer):
    test_consumer_json_refusal_retires_response(monkeypatch, tmp_path, consumer, b"")
