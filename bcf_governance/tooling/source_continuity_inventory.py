"""Read-only project-source discovery; ownership is evaluated separately."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .semantic_source_paths import _source_blob_oid, _source_git

_EXCLUDED = frozenset({".git", ".venv", "venv", "node_modules", "__pycache__",
                       ".cache", ".mypy_cache", ".pytest_cache", ".ruff_cache"})


def source_git(root: Path, *args: str) -> bytes:
    """Use the existing admitted, conversion-free source query boundary."""
    result = _source_git(root, *args)
    if result.returncode:
        raise ValueError("source_git_unavailable")
    return result.stdout


def _text(root: Path, *args: str) -> str:
    return source_git(root, *args).decode("utf-8").strip()


def _remote_urls(root: Path) -> list[str]:
    """Preserve local-origin whitespace in Git's tab-delimited remote view."""
    urls: list[str] = []
    for line in _text(root, "remote", "-v").splitlines():
        if "\t" not in line:
            raise ValueError("invalid_remote_observation")
        location = line.split("\t", 1)[1]
        if location.endswith(" (fetch)"):
            urls.append(location[:-8])
        elif location.endswith(" (push)"):
            urls.append(location[:-7])
        else:
            raise ValueError("invalid_remote_observation")
    return urls


def repository_identity_matches(root: Path, repository: str) -> bool:
    """Observe configured identity/local clone ancestry, without a provider claim."""
    def key(value: str) -> tuple[str, str] | None:
        if value.startswith("git@") and ":" in value:
            value = "ssh://" + value.replace(":", "/", 1)
        parsed = urlsplit(value)
        if parsed.scheme not in {"https", "http", "ssh"} or not parsed.hostname:
            return None
        return parsed.hostname.lower(), parsed.path.rstrip("/").removesuffix(".git")
    expected = key(repository)
    if expected is None:
        return False
    pending, seen = [root], set()
    while pending:
        current = pending.pop()
        if current in seen:
            continue
        seen.add(current)
        if len(seen) > 32:
            raise ValueError("local_origin_chain_budget_exceeded")
        for url in _remote_urls(current):
            if key(url) == expected:
                return True
            if ":" not in url:
                path = (current / url).resolve()
                if path.is_dir():
                    pending.append(path)
    return False


def _working_blob(root: Path, path: Path) -> tuple[str, str]:
    if path.is_symlink():
        raw, mode = os.fsencode(os.readlink(path)), "120000"
    else:
        before = path.stat()
        if not path.is_file():
            raise ValueError("nonregular_source")
        raw = path.read_bytes()
        after = path.stat()
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns
        ):
            raise ValueError("source_changed_during_capture")
        mode = "100755" if after.st_mode & 0o111 else "100644"
    return _source_blob_oid(root, raw), mode


def observe_copy(root: Path, source_directories: list[str]) -> dict[str, Any]:
    """Observe current source without interpreting peer dirtiness as failure."""
    row: dict[str, Any] = {"path": str(root), "available": root.is_dir(), "dirty": False,
                           "changed_paths": [], "refs": [], "stash_heads": []}
    if not root.is_dir():
        return row
    if not (root / ".git").exists():
        row["kind"] = "gitless"
        return row
    row.update(kind="git", head=_text(root, "rev-parse", "--verify", "HEAD"),
               common_dir=_text(root, "rev-parse", "--path-format=absolute", "--git-common-dir"),
               branch=_text(root, "symbolic-ref", "--quiet", "HEAD")
               if source_git_symbolic(root) else "")
    if _text(root, "rev-parse", "--is-shallow-repository") != "false":
        raise ValueError("shallow_source_history")
    index = source_git(root, "ls-files", "--stage", "-z")
    changed: set[str] = set()
    for record in index.split(b"\0"):
        if not record:
            continue
        meta, raw_path = record.split(b"\t", 1)
        mode, oid, stage = meta.decode("ascii").split()
        name = raw_path.decode("utf-8")
        relative = Path(name)
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("unsafe_source_path")
        path = root / relative
        if stage != "0" or not (path.exists() or path.is_symlink()):
            changed.add(name)
        elif _working_blob(root, path) != (oid, mode):
            changed.add(name)
    staged = source_git(root, "diff", "--cached", "--no-ext-diff", "--no-textconv",
                        "--name-only", "-z", "HEAD")
    changed.update(x.decode("utf-8") for x in staged.split(b"\0") if x)
    untracked = source_git(root, "ls-files", "--others", "--exclude-standard", "-z")
    ignored = source_git(root, "ls-files", "--others", "--ignored", "--exclude-standard",
                         "-z", "--", *source_directories)
    for raw in (untracked, ignored):
        changed.update(x.decode("utf-8") for x in raw.split(b"\0") if x
                       and not set(Path(x.decode("utf-8")).parts).intersection(_EXCLUDED))
    refs = _text(root, "for-each-ref", "--format=%(refname) %(objectname)")
    row["refs"] = [dict(zip(("ref", "oid"), line.split(" ", 1), strict=True))
                   for line in refs.splitlines()]
    stash = _source_git(root, "reflog", "show", "--format=%H", "refs/stash")
    if stash.returncode == 0:
        row["stash_heads"] = stash.stdout.decode("ascii").splitlines()
    row.update(dirty=bool(changed), changed_paths=sorted(changed),
               index_sha256=hashlib.sha256(index).hexdigest())
    branch = _text(root, "symbolic-ref", "--quiet", "HEAD") if source_git_symbolic(root) else ""
    if (row["head"] != _text(root, "rev-parse", "--verify", "HEAD")
            or row["branch"] != branch
            or index != source_git(root, "ls-files", "--stage", "-z")):
        raise ValueError("source_identity_changed_during_capture")
    return row


def source_git_symbolic(root: Path) -> bool:
    result = _source_git(root, "symbolic-ref", "--quiet", "HEAD")
    if result.returncode not in (0, 1):
        raise ValueError("source_branch_unavailable")
    return result.returncode == 0


def discover_sources(roots: list[Path], project_directories: list[str],
                     selected: Path, repository: str) -> tuple[list[Path], list[dict[str, str]]]:
    """Discover independently of copy registration; never silently ignore an I/O gap."""
    candidates: set[Path] = set()
    problems: list[dict[str, str]] = []
    git_roots: set[Path] = set()
    visited: set[Path] = set()
    for root in roots:
        if not root.is_dir() or root.is_symlink():
            problems.append({"kind": "unavailable_discovery", "path": str(root)})
            continue
        def onerror(error: OSError) -> None:
            problems.append({"kind": "unavailable_discovery", "path": str(error.filename)})
        for base, dirs, files in os.walk(root, onerror=onerror, followlinks=False):
            path = Path(base)
            if path in visited:
                dirs[:] = []
                continue
            visited.add(path)
            if len(visited) > 100000:
                raise ValueError("discovery_directory_budget_exceeded")
            if any(name in dirs for name in project_directories):
                candidates.add(path)
            if ".git" in dirs or ".git" in files:
                git_roots.add(path)
            dirs[:] = [name for name in dirs if name not in _EXCLUDED]
    related: set[Path] = {selected}
    selected_common = _text(selected, "rev-parse", "--path-format=absolute", "--git-common-dir")
    pending = set(git_roots)
    # Resolve actual local clone origins to already discovered project roots.
    while pending:
        added: set[Path] = set()
        for path in pending:
            try:
                common = _text(path, "rev-parse", "--path-format=absolute", "--git-common-dir")
                urls = _remote_urls(path)
                if common == selected_common or repository in urls or any(
                    not url.startswith(("https://", "http://", "ssh://", "git@"))
                    and (path / url).resolve() in related for url in urls
                ):
                    added.add(path)
            except (OSError, ValueError, UnicodeError):
                if path in candidates:
                    problems.append({"kind": "unavailable_source", "path": str(path)})
        if not added:
            break
        related.update(added)
        pending -= added
    candidates.update(related)
    # Git discovers linked worktrees even if they are outside the filesystem scope.
    for path in tuple(related):
        raw = source_git(path, "worktree", "list", "--porcelain", "-z")
        for record in raw.split(b"\0"):
            if record.startswith(b"worktree "):
                candidates.add(Path(record[9:].decode("utf-8")))
    return sorted(candidates), problems
