"""Provider facts must remain unambiguous through the shared decode boundary."""
from io import BytesIO
import math

import pytest

from bcf_governance.tooling import ci_github_api, ci_github_transport as transport
from bcf_governance.tooling.ci_github_api import GitHubAPI, GitHubAPIError
from bcf_governance.tooling.ci_github_identity import resolve_main


@pytest.mark.parametrize('raw', [
    b'{"id":1,"id":2}', b'{"id":1,"id":1}',
    b'{"object":{"sha":"a","sha":"b"}}', b'{"id":1,"\\u0069d":2}',
    b'NaN', b'Infinity', b'-Infinity', b'1e9999', b'-1e9999',
    b'{"value":[NaN]}', b'"\xff"', b'1' * 5000,
], ids=['conflict', 'identical', 'nested', 'escaped-alias', 'nan', 'infinity',
        'negative-infinity', 'overflow', 'negative-overflow', 'nested-nan',
        'encoding', 'integer-limit'])
def test_invalid_provider_json_has_one_typed_boundary(raw):
    with pytest.raises(transport.GitHubTransportError, match='GitHub API returned invalid JSON'):
        transport._parse_json_response(raw)


def test_parser_recursion_failure_retains_typed_boundary():
    with pytest.raises(transport.GitHubTransportError, match='invalid JSON'):
        transport._parse_json_response(b'[' * 20000 + b'0' + b']' * 20000)


@pytest.mark.parametrize(('raw', 'expected'), [
    (b'', None), (b'null', None), (b'false', False), (b'true', True), (b'0', 0),
    (b'1.25', 1.25), (b'{}', {}), (b'[]', []),
    (b'{"\\u0069d":42}', {'id': 42}),
    (b'{"s":"NaN Infinity","v":[1,null,true]}', {'s': 'NaN Infinity', 'v': [1, None, True]}),
])
def test_valid_provider_values_keep_their_types(raw, expected):
    actual = transport._parse_json_response(raw)
    assert actual == expected and type(actual) is type(expected)


def test_negative_zero_keeps_its_sign():
    actual = transport._parse_json_response(b'-0.0')
    assert type(actual) is float and actual == 0 and math.copysign(1, actual) == -1


@pytest.mark.parametrize('method', ['GET', 'POST', 'PATCH', 'DELETE'])
def test_invalid_response_is_not_retried_for_any_method(method):
    calls = []
    def opener(request, **kwargs):
        calls.append(request.get_method())
        return BytesIO(b'{"id":1,"id":2}')
    with pytest.raises(transport.GitHubTransportError, match='invalid JSON'):
        transport.request_json(method=method, api_url='https://api.github.test',
            path='/fixture', token='fixture-token', payload=None, not_found_none=False,
            opener=opener, observations=[])
    assert calls == [method]


def test_ambiguous_repository_never_reaches_main_reference(monkeypatch):
    calls = []
    payloads = [
        b'{"id":1,"id":2,"full_name":"owner/repo","default_branch":"main"}',
        b'{"ref":"refs/heads/main","object":{"type":"commit","sha":"' + b'a' * 40 + b'"}}',
        b'{"sha":"' + b'a' * 40 + b'","tree":{"sha":"' + b'b' * 40 + b'"}}',
    ]
    def opener(request, **kwargs):
        calls.append(request.full_url)
        return BytesIO(payloads[len(calls) - 1])
    monkeypatch.setattr(ci_github_api, 'open_download', opener)
    api = GitHubAPI(token='fixture-token', api_url='https://api.github.test')
    with pytest.raises(GitHubAPIError, match='GitHub API returned invalid JSON'):
        resolve_main(api, 'owner/repo')
    assert calls == ['https://api.github.test/repos/owner/repo']
