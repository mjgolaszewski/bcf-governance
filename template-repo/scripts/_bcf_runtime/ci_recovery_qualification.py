"""Own the non-certifying observation of one complete local qualification train."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

from .local_pr import BOUNDARY_CHAIN
from .local_pr_context import CandidateIdentity


class TrainObservationError(ValueError):
    """A local train observation is incomplete, authoritative or not JSON data."""


@dataclass(frozen=True)
class TrainObservation:
    """Detached JSON observation; this carrier grants no execution or trust authority."""

    payload_json: str = field(repr=False)
    sha256: str

    def as_dict(self) -> dict[str, Any]:
        value = json.loads(self.payload_json)
        if not isinstance(value, dict):
            raise TrainObservationError("train observation payload is not an object")
        return value


def compile_train_observation(report: object, *, identity: CandidateIdentity) -> TrainObservation:
    """Validate the producer contract and capture its finite, lossless JSON wire view.

    Tuple observations use the producer's existing JSON-array representation.
    Non-string keys and unsupported objects refuse rather than silently losing identity.
    """
    if not isinstance(report, dict) or type(report) is not dict:
        raise TrainObservationError("recovery qualification returned incomplete or authoritative evidence")
    pending: list[object] = [report]
    visited: set[int] = set()
    while pending:
        value = pending.pop()
        kind = type(value)
        if kind in {dict, list, tuple}:
            if id(value) in visited:
                continue
            visited.add(id(value))
            if isinstance(value, dict):
                if any(type(key) is not str for key in value):
                    raise TrainObservationError("recovery qualification report has non-string keys")
                pending.extend(value.values())
            elif isinstance(value, (list, tuple)):
                pending.extend(value)
        elif kind not in {str, int, float, bool, type(None)}:
            raise TrainObservationError("recovery qualification report has unsupported values")
    boundaries = report.get("boundaries")
    if (
        report.get("status") != "prospectively_admissible_provider_proof_required"
        or report.get("subject") != identity.as_dict()
        or report.get("provider_authority_substituted") is not False
        or type(boundaries) is not list
        or any(type(item) is not dict for item in boundaries)
        or tuple(item.get("id") for item in boundaries) != BOUNDARY_CHAIN
        or any(
            item.get("state") != "provider_required"
            for item in boundaries if item.get("id") in {"certification", "merge"}
        )
        or report.get("proof_bundle") != {"status": "not_persisted", "authority": "local_non_authoritative"}
        or report.get("ephemeral_state") != {"scope": "exact_prospective_run", "state": "retired"}
    ):
        raise TrainObservationError("recovery qualification returned incomplete or authoritative evidence")
    try:
        payload = json.dumps(report, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError, RecursionError) as exc:
        raise TrainObservationError("recovery qualification report is not finite JSON") from exc
    return TrainObservation(payload, hashlib.sha256(payload.encode()).hexdigest())
