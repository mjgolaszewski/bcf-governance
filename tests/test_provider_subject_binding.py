"""Exact request/response subjects at the actual maintained provider consumers."""
from __future__ import annotations

import json
from urllib.error import HTTPError

import pytest

from bcf_governance.tooling import ci_github_api as client
from bcf_governance.tooling.ci_github_api import GitHubAPI, GitHubAPIError
from bcf_governance.tooling.ci_github_identity import resolve_main, resolve_run_subject

SHA = "a" * 40
OTHER = "b" * 40
TREE = "c" * 40
REPOSITORY = "owner/repo"


class Response:
    def __init__(self, payload):
        self.raw = json.dumps(payload).encode()
        self.reads = 0

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, size=-1):
        self.reads += 1
        return self.raw if size < 0 else self.raw[:size]


def install_transport(monkeypatch, routes):
    observed = []

    def opener(request, *, timeout):
        assert timeout == 30
        assert request.get_method() == "GET"
        path = request.full_url.removeprefix("https://api.github.com")
        observed.append(path)
        return Response(routes[path])

    monkeypatch.setattr(client, "open_download", opener)
    return GitHubAPI(token="fixture"), observed


def routes():
    return {
        "/repos/owner/repo": {"id": 42, "default_branch": "main"},
        "/repos/owner/repo/git/ref/heads/main": {
            "ref": "refs/heads/main", "object": {"type": "commit", "sha": SHA},
        },
        f"/repos/owner/repo/git/commits/{SHA}": {"sha": SHA, "tree": {"sha": TREE}},
        "/repos/owner/repo/actions/runs/11": {
            "id": 11, "run_attempt": 1, "head_branch": "main", "head_sha": SHA,
            "repository": {"id": 42}, "head_repository": {"id": 42},
        },
    }


def test_exact_main_and_run_subjects_keep_existing_shapes(monkeypatch):
    api, observed = install_transport(monkeypatch, routes())
    main = resolve_main(api, REPOSITORY)
    run = resolve_run_subject(api, REPOSITORY, run_id=11, run_attempt=1)
    assert main == run
    assert (main.repository_id, main.default_branch, main.checkout_sha, main.tree_sha) == (
        "42", "main", SHA, TREE,
    )
    assert len(observed) == 6


@pytest.mark.parametrize("returned", [OTHER, None, "missing"])
def test_commit_rejects_returned_subject_before_returning_tree(monkeypatch, returned):
    payload = routes()
    record = payload[f"/repos/owner/repo/git/commits/{SHA}"]
    if returned == "missing":
        record.pop("sha")
    else:
        record["sha"] = returned
    api, observed = install_transport(monkeypatch, payload)
    with pytest.raises(GitHubAPIError):
        api.commit(REPOSITORY, SHA)
    assert len(observed) == 1


@pytest.mark.parametrize("returned", ["refs/heads/development", None, "missing"])
def test_reference_rejects_returned_selector_before_target_consumption(monkeypatch, returned):
    payload = routes()
    record = payload["/repos/owner/repo/git/ref/heads/main"]
    if returned == "missing":
        record.pop("ref")
    else:
        record["ref"] = returned
    api, observed = install_transport(monkeypatch, payload)
    with pytest.raises(GitHubAPIError):
        api.reference(REPOSITORY, "heads/main")
    assert len(observed) == 1


def test_reference_keeps_annotated_tag_target_shape(monkeypatch):
    record = {"ref": "refs/tags/v2.3.16", "object": {"type": "tag", "sha": OTHER}}
    api, _ = install_transport(monkeypatch, {"/repos/owner/repo/git/ref/tags/v2.3.16": record})
    assert api.reference(REPOSITORY, "tags/v2.3.16") == record


@pytest.mark.parametrize("consumer", ["main", "run"])
def test_actual_identity_consumer_cannot_pair_requested_commit_with_other_tree(monkeypatch, consumer):
    payload = routes()
    payload[f"/repos/owner/repo/git/commits/{SHA}"] = {"sha": OTHER, "tree": {"sha": TREE}}
    api, observed = install_transport(monkeypatch, payload)
    with pytest.raises(GitHubAPIError):
        if consumer == "main":
            resolve_main(api, REPOSITORY)
        else:
            resolve_run_subject(api, REPOSITORY, run_id=11, run_attempt=1)
    assert len(observed) == 3


def test_actual_main_consumer_refuses_other_branch_before_commit_read(monkeypatch):
    payload = routes()
    payload["/repos/owner/repo/git/ref/heads/main"]["ref"] = "refs/heads/development"
    api, observed = install_transport(monkeypatch, payload)
    with pytest.raises(GitHubAPIError):
        resolve_main(api, REPOSITORY)
    assert observed == ["/repos/owner/repo", "/repos/owner/repo/git/ref/heads/main"]


@pytest.mark.parametrize("coordinate", ["url", "method"])
def test_success_request_drift_refuses_before_body_read(monkeypatch, coordinate):
    response = Response({"sha": SHA, "tree": {"sha": TREE}})
    calls = []

    def opener(request, *, timeout):
        calls.append((request.full_url, request.get_method()))
        if coordinate == "url":
            request.full_url = f"https://api.github.com/repos/owner/repo/git/commits/{OTHER}"
        else:
            request.method = "POST"
        return response

    monkeypatch.setattr(client, "open_download", opener)
    with pytest.raises(GitHubAPIError):
        GitHubAPI(token="fixture").commit(REPOSITORY, SHA)
    assert len(calls) == 1 and response.reads == 0


@pytest.mark.parametrize("coordinate", ["url", "method"])
def test_changed_terminal_get_cannot_become_optional_release_absence(monkeypatch, coordinate):
    def opener(request, *, timeout):
        if coordinate == "url":
            request.full_url = "https://api.github.com/repos/owner/repo/releases/tags/v2.3.15"
        else:
            request.method = "POST"
        raise HTTPError(request.full_url, 404, "fixture absence", {}, None)

    monkeypatch.setattr(client, "open_download", opener)
    with pytest.raises(GitHubAPIError):
        GitHubAPI(token="fixture").optional_release_by_tag(REPOSITORY, "v2.3.16")


def test_exact_terminal_get_preserves_optional_release_absence(monkeypatch):
    def opener(request, *, timeout):
        raise HTTPError(request.full_url, 404, "fixture absence", {}, None)

    monkeypatch.setattr(client, "open_download", opener)
    assert GitHubAPI(token="fixture").optional_release_by_tag(REPOSITORY, "v2.3.16") is None


@pytest.mark.parametrize("coordinate", ["url", "method"])
def test_transient_request_drift_refuses_before_repeat_dispatch(monkeypatch, coordinate):
    calls = []

    def opener(request, *, timeout):
        calls.append((request.full_url, request.get_method()))
        if len(calls) == 1:
            if coordinate == "url":
                request.full_url = f"https://api.github.com/repos/owner/repo/git/commits/{OTHER}"
            else:
                request.method = "POST"
            raise HTTPError(request.full_url, 503, "fixture transient", {}, None)
        return Response({"sha": SHA, "tree": {"sha": TREE}})

    monkeypatch.setattr(client, "open_download", opener)
    with pytest.raises(GitHubAPIError):
        GitHubAPI(token="fixture").commit(REPOSITORY, SHA)
    assert len(calls) == 1
