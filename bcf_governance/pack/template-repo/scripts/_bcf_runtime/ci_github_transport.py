"""Bounded HTTP transport for the canonical GitHub API client."""

from __future__ import annotations

import json
import math
from collections.abc import Callable
from contextlib import AbstractContextManager
from typing import Any, NoReturn
from urllib.error import HTTPError, URLError
from urllib.request import Request

from .ci_github_downloads import GitHubDownloadKind, build_download_request
from .provider_read import ByteResponse as ByteResponse
from .provider_read import (
    ProviderReadAttempt,
    ProviderReadError,
    open_provider_get,
    retire_provider_error_response,
    valid_provider_byte_limit,
)


class GitHubTransportError(ValueError):
    """A bounded GitHub transport operation failed."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


def request_json(
    *,
    method: str,
    api_url: str,
    path: str,
    token: str,
    payload: dict[str, Any] | None,
    not_found_none: bool,
    opener: Callable[..., AbstractContextManager[ByteResponse]],
    observations: list[ProviderReadAttempt],
) -> Any:
    if not path.startswith("/") or "\n" in path or "\r" in path:
        raise GitHubTransportError("GitHub API path is unsafe")
    body = json.dumps(payload, separators=(",", ":")).encode() if payload is not None else None
    request = Request(
        api_url + path,
        data=body,
        method=method,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "User-Agent": "bcf-governance-trusted-control",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/json",
        },
    )
    try:
        operation = (
            open_provider_get(
                request, timeout=30, opener=opener, observations=observations
            )
            if method == "GET"
            else opener(request, timeout=30)
        )
        with operation as response:
            raw = response.read()
    except HTTPError as exc:
        if method != "GET":
            try:
                retire_provider_error_response(exc)
            except ProviderReadError as cleanup_error:
                raise GitHubTransportError("GitHub API error response cleanup failed") from cleanup_error
        if not_found_none and method == "GET" and exc.code == 404:
            return None
        raise GitHubTransportError(
            f"GitHub API {method} {path} returned {exc.code}", status_code=exc.code
        ) from exc
    except (OSError, URLError, ProviderReadError) as exc:
        raise GitHubTransportError(f"GitHub API {method} {path} failed") from exc
    return _parse_json_response(raw)


def request_bytes(
    *,
    api_url: str,
    path: str,
    token: str,
    kind: GitHubDownloadKind,
    maximum_bytes: int,
    opener: Callable[..., AbstractContextManager[ByteResponse]],
    observations: list[ProviderReadAttempt],
) -> bytes:
    if not path.startswith("/") or "\n" in path or "\r" in path:
        raise GitHubTransportError("GitHub API path is unsafe")
    if not valid_provider_byte_limit(maximum_bytes):
        raise GitHubTransportError("GitHub byte response limit must be positive")
    request = build_download_request(
        api_url=api_url,
        path=path,
        token=token,
        kind=kind,
        user_agent="bcf-governance-trusted-control",
    )
    try:
        with open_provider_get(
            request, timeout=30, opener=opener, observations=observations
        ) as response:
            raw = response.read(maximum_bytes + 1)
    except HTTPError as exc:
        raise GitHubTransportError(f"GitHub API GET {path} returned {exc.code}") from exc
    except (OSError, URLError, ProviderReadError) as exc:
        raise GitHubTransportError(f"GitHub API GET {path} failed") from exc
    if len(raw) > maximum_bytes:
        raise GitHubTransportError("GitHub artifact exceeds the closed size limit")
    return raw


_JSONValue = str | int | float | bool | None | list["_JSONValue"] | dict[str, "_JSONValue"]


def _parse_json_response(raw: bytes | None, *, allow_empty: bool = True) -> _JSONValue:
    """Admit unambiguous finite provider facts after transport custody ends."""
    if not raw:
        if allow_empty:
            return None
        raise GitHubTransportError("GitHub API returned invalid JSON")
    try:
        value: _JSONValue = json.loads(
            raw, object_pairs_hook=_unique_object,
            parse_constant=_reject_json_constant, parse_float=_finite_json_float,
        )
        return value
    except (ValueError, RecursionError, OverflowError) as exc:
        raise GitHubTransportError("GitHub API returned invalid JSON") from exc


def _reject_json_constant(value: str) -> NoReturn:
    raise ValueError("non-finite provider JSON constant")


def _finite_json_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("non-finite provider JSON number")
    return number


def _unique_object(pairs: list[tuple[str, _JSONValue]]) -> dict[str, _JSONValue]:
    result: dict[str, _JSONValue] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate provider JSON key")
        result[key] = value
    return result
