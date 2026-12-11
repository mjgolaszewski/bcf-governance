"""Declared work continuity across contributor branches; never proof equivalence."""
from __future__ import annotations

from pathlib import Path
from typing import Any


def _nonempty(value: object) -> bool:
    return type(value) is str and bool(value.strip())


def _string_list(value: object, *, empty: bool = False) -> bool:
    return (type(value) is list and (empty or bool(value))
            and all(_nonempty(x) for x in value) and len(value) == len(set(value)))


def validate_lineage_metadata(value: object, owner: str) -> list[dict[str, str]]:
    """Reject declared silent restarts before source/graph allocation."""
    problems: list[dict[str, str]] = []
    if type(value) is not list or not value or len(value) > 10000:
        return [{"kind": "invalid_work_lineage"}]
    identities: dict[tuple[str, tuple[str, ...], tuple[str, ...]], set[str]] = {}
    ids: set[str] = set()
    for stream in value:
        if (type(stream) is not dict or set(stream) != {
            "id", "contract", "requirements", "scope", "attempts"
        } or not _nonempty(stream["id"]) or not _nonempty(stream["contract"])
                or not _string_list(stream["requirements"]) or not _string_list(stream["scope"])
                or type(stream["attempts"]) is not list or not stream["attempts"]):
            return [{"kind": "invalid_work_lineage"}]
        if stream["id"] in ids:
            problems.append({"kind": "duplicate_work_identity", "workstream": stream["id"]})
        ids.add(stream["id"])
        attempts: dict[str, dict[str, Any]] = {}
        for item in stream["attempts"]:
            if (type(item) is not dict or set(item) != {
                "id", "owner", "common_dir", "ref", "state", "relation", "predecessors",
                "reason", "dispositions"
            } or not all(_nonempty(item[x]) for x in (
                "id", "owner", "common_dir", "ref", "state", "relation", "reason"
            )) or not _string_list(item["predecessors"], empty=True)
                    or type(item["dispositions"]) is not list):
                return [{"kind": "invalid_work_lineage"}]
            if (item["id"] in attempts or not Path(item["common_dir"]).is_absolute()
                    or not item["ref"].startswith("refs/")
                    or item["state"] not in {"active", "paused", "abandoned", "completed"}
                    or item["relation"] not in {
                        "initial", "collaboration", "experiment", "continuation", "replacement"
                    }):
                return [{"kind": "invalid_work_lineage"}]
            attempts[item["id"]] = item
            for disposition in item["dispositions"]:
                if (type(disposition) is not dict or set(disposition) != {
                    "predecessor", "kind", "ref", "commit"
                } or not all(_nonempty(x) for x in disposition.values())
                        or disposition["kind"] != "retained"):
                    return [{"kind": "invalid_work_lineage"}]
        owners = {x["owner"] for x in attempts.values()}
        identity = (stream["contract"], tuple(sorted(stream["requirements"])),
                    tuple(sorted(stream["scope"])))
        prior_owners = identities.get(identity)
        if prior_owners is not None and owner in prior_owners | owners:
            problems.append({"kind": "duplicate_work_identity", "workstream": stream["id"]})
        identities.setdefault(identity, set()).update(owners)
        if owner not in owners:
            continue
        if sum(x["relation"] == "initial" for x in attempts.values()) != 1:
            problems.append({"kind": "silent_work_restart", "workstream": stream["id"]})
        for item in attempts.values():
            predecessors = item["predecessors"]
            if ((item["relation"] == "initial" and predecessors)
                    or (item["relation"] != "initial" and not predecessors)
                    or any(x not in attempts or x == item["id"] for x in predecessors)):
                problems.append({"kind": "invalid_attempt_predecessor", "attempt": item["id"]})
            if item["relation"] in {"continuation", "replacement"}:
                disposed = [x["predecessor"] for x in item["dispositions"]]
                if sorted(disposed) != sorted(predecessors):
                    problems.append({"kind": "missing_predecessor_disposition", "attempt": item["id"]})
        pending = set(attempts)
        resolved: set[str] = set()
        while pending:
            ready = {key for key in pending if set(attempts[key]["predecessors"]) <= resolved}
            if not ready:
                problems.append({"kind": "cyclic_work_lineage", "workstream": stream["id"]})
                break
            pending -= ready
            resolved |= ready
    return problems


def evaluate_work_lineage(streams: list[dict[str, Any]], copies: list[dict[str, Any]],
                          root: Path, owner: str) -> list[dict[str, str]]:
    """Bind the selected work and retained predecessors to actual observed refs."""
    problems: list[dict[str, str]] = []
    selected = next((x for x in copies if x["path"] == str(root)), {})
    observed: dict[tuple[str, str], str] = {}
    branch_owners: dict[tuple[str, str], str | None] = {}
    for copy in copies:
        for ref in copy.get("refs", []):
            observed[(copy["common_dir"], ref["ref"])] = ref["oid"]
        if copy.get("branch"):
            branch_owners[(copy["common_dir"], copy["branch"])] = copy.get("owner")
    selected_key = (selected.get("common_dir"), selected.get("branch"))
    selected_found = False
    for stream in streams:
        attempts = {x["id"]: x for x in stream["attempts"]}
        if not any(x["owner"] == owner for x in attempts.values()):
            continue
        for item in attempts.values():
            key = (str(Path(item["common_dir"]).resolve()), item["ref"])
            if (key == selected_key and item["owner"] == owner
                    and item["state"] in {"active", "paused"}):
                selected_found = True
            actual_owner = branch_owners.get(key)
            if actual_owner is not None and actual_owner != item["owner"]:
                problems.append({"kind": "attempt_owner_mismatch", "attempt": item["id"]})
            if key not in observed:
                problems.append({"kind": "attempt_source_unavailable", "attempt": item["id"]})
            if item["relation"] not in {"continuation", "replacement"}:
                continue
            for disposition in item["dispositions"]:
                predecessor = attempts[disposition["predecessor"]]
                common = str(Path(predecessor["common_dir"]).resolve())
                previous_key = (common, predecessor["ref"])
                retained_key = (common, disposition["ref"])
                if (observed.get(previous_key) != disposition["commit"]
                        or observed.get(retained_key) != disposition["commit"]):
                    problems.append({"kind": "predecessor_retention_mismatch", "attempt": item["id"]})
                if any((x.get("common_dir"), x.get("branch")) == previous_key
                       and x.get("dirty") for x in copies):
                    problems.append({"kind": "predecessor_dirty_source_unpreserved", "attempt": item["id"]})
    if not selected_found:
        problems.append({"kind": "selected_workstream_missing"})
    return problems
