"""Git object correspondence uses admitted native stdin; SHA256 owns content evidence."""
import subprocess

import pytest

from bcf_governance.tooling import semantic_source_paths as source


def _repo(root):
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    return root


@pytest.mark.parametrize("raw", [b"", b"hello\n", bytes(range(256)), b"x" * (2 * 1024 * 1024)], ids=["empty", "text", "binary", "large"])
def test_native_git_oid_matches_exact_captured_bytes_without_writes(tmp_path, raw):
    root = _repo(tmp_path / "repo")
    before = {p.relative_to(root): p.read_bytes() for p in (root / ".git").rglob("*") if p.is_file()}
    expected = subprocess.run(["git", "hash-object", "--stdin"], cwd=root, input=raw,
                              capture_output=True, check=True).stdout.decode().removesuffix("\n")
    assert source._source_blob_oid(root, raw) == expected
    after = {p.relative_to(root): p.read_bytes() for p in (root / ".git").rglob("*") if p.is_file()}
    assert after == before


@pytest.mark.parametrize("stdout", [b"", b"0" * 40, b"0" * 40 + b"\n\n", b"A" * 40 + b"\n",
                                     b"0" * 64 + b"\n", b" " + b"0" * 40 + b"\n", "0" * 40 + "\n"])
def test_noncanonical_native_git_output_refuses(monkeypatch, tmp_path, stdout):
    monkeypatch.setattr(source, "_source_git", lambda *_a, **_k: subprocess.CompletedProcess([], 0, stdout, b""))
    with pytest.raises(ValueError, match="blob identity"):
        source._source_blob_oid(tmp_path, b"captured")


def test_native_git_failure_refuses(monkeypatch, tmp_path):
    monkeypatch.setattr(source, "_source_git", lambda *_a, **_k: subprocess.CompletedProcess([], 1, b"0" * 40 + b"\n", b"failed"))
    with pytest.raises(ValueError, match="blob identity"):
        source._source_blob_oid(tmp_path, b"captured")


@pytest.mark.parametrize("raw", ["text", bytearray(b"bytes"), None])
def test_native_blob_input_requires_exact_bytes_before_process(monkeypatch, tmp_path, raw):
    def forbidden(*_a, **_k):
        pytest.fail("invalid bytes reached Git")
    monkeypatch.setattr(source, "_source_git", forbidden)
    with pytest.raises(ValueError, match="bytes"):
        source._source_blob_oid(tmp_path, raw)


@pytest.mark.parametrize("args", [("hash-object", "-w", "--stdin"),
                                  ("hash-object", "--stdin", "--path=x.py"),
                                  ("hash-object", "--filters", "--stdin"),
                                  ("cat-file", "--batch")])
def test_binary_input_cannot_reach_another_git_mode(monkeypatch, tmp_path, args):
    def forbidden(*_a, **_k):
        pytest.fail("unqualified input route executed")
    monkeypatch.setattr(source, "run_admitted_command", forbidden)
    assert source._source_git(tmp_path, *args, input_bytes=b"captured").returncode == 2


def test_git_blob_consumers_share_the_correspondence_primitive():
    from bcf_governance.tooling import semantic_ownership_inventory as inventory
    assert inventory._source_blob_oid is source._source_blob_oid


def test_native_blob_query_requires_explicit_input(monkeypatch, tmp_path):
    def forbidden(*_a, **_k):
        pytest.fail("implicit stdin route executed")
    monkeypatch.setattr(source, "run_admitted_command", forbidden)
    assert source._source_git(tmp_path, "hash-object", "--stdin").returncode == 2


def test_git_launch_failure_is_a_typed_missing_identity(monkeypatch, tmp_path):
    def missing(*_a, **_k):
        raise OSError("fixture unavailable Git")
    monkeypatch.setattr(source, "_source_git", missing)
    with pytest.raises(ValueError, match="blob identity") as caught:
        source._source_blob_oid(tmp_path, b"captured")
    assert isinstance(caught.value.__cause__, OSError)


def test_actual_filter_cannot_change_stdin_identity_or_write_repository(tmp_path):
    import shlex
    import sys
    root = _repo(tmp_path / "repo")
    marker = tmp_path / "filter-ran"
    driver = tmp_path / "filter.py"
    driver.write_text("from pathlib import Path\nimport sys\nsys.stdin.buffer.read()\nPath(" + repr(str(marker)) + ").write_text('executed')\nsys.stdout.buffer.write(b'filtered')\n")
    subprocess.run(["git", "config", "filter.fixture.clean", shlex.quote(sys.executable) + " " + shlex.quote(str(driver))], cwd=root, check=True)
    (root / ".gitattributes").write_text("*.py filter=fixture\n")
    raw = b"captured source\n"
    filtered = subprocess.run(["git", "hash-object", "--stdin", "--path=x.py"], cwd=root, input=raw, capture_output=True, check=True).stdout
    assert marker.is_file(), "filter fixture must causally execute on the path-qualified counterfactual"
    marker.unlink()
    before = {p.relative_to(root): p.read_bytes() for p in root.rglob("*") if p.is_file()}
    oid = source._source_blob_oid(root, raw)
    after = {p.relative_to(root): p.read_bytes() for p in root.rglob("*") if p.is_file()}
    assert oid.encode() + b"\n" != filtered
    assert not marker.exists() and before == after


def test_both_consumers_bind_same_bytes_and_preserve_sha256(tmp_path, monkeypatch):
    import hashlib

    from bcf_governance.tooling import semantic_ownership_inventory as inventory
    root = _repo(tmp_path / "repo")
    raw = b"def entry():\n    return 1\n"
    (root / "x.py").write_bytes(raw)
    subprocess.run(["git", "add", "x.py"], cwd=root, check=True)
    subprocess.run(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "input", "--no-gpg-sign"], cwd=root, check=True)
    subject = {"commit_sha": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip(),
               "tree_sha": subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], cwd=root, text=True).strip()}
    original = source._source_blob_oid
    calls = []
    def observe(repo_root, data):
        calls.append(data)
        return original(repo_root, data)
    monkeypatch.setattr(source, "_source_blob_oid", observe)
    monkeypatch.setattr(inventory, "_source_blob_oid", observe)
    identity, captured = source.committed_regular_blob_capture(root, **subject, path="x.py")
    observed = inventory.discover_python_source(root, source_subject=subject)
    assert calls == [raw, raw] and captured == raw
    assert identity["sha256"] == hashlib.sha256(raw).hexdigest() == observed["files"][0]["sha256"]
    def missing(*_a, **_k):
        raise ValueError("fixture missing native identity")
    monkeypatch.setattr(inventory, "_source_blob_oid", missing)
    with monkeypatch.context() as scope:
        def forbidden(*_a, **_k):
            pytest.fail("missing native identity reached AST parsing")
        scope.setattr(inventory.ast, "parse", forbidden)
        with pytest.raises(inventory.SemanticInventoryError, match="unavailable before parsing"):
            inventory.discover_python_source(root, source_subject=subject)
