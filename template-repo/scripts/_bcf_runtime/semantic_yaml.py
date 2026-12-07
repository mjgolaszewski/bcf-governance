"""Duplicate-rejecting YAML decoding for governed contracts."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Protocol

import yaml


class SemanticYAMLError(ValueError):
    """Raised when semantic YAML is malformed or ambiguous."""


class _YAMLConstructor(Protocol):
    """The pinned PyYAML constructor API is unannotated in its published stubs."""
    def construct_object(self, node: yaml.Node, deep: bool = False) -> Any: ...
    def dispose(self) -> None: ...


class _UniqueKeyLoader(yaml.SafeLoader):
    def __init__(self, stream: str | bytes) -> None:
        super().__init__(stream)
        self._checked_mapping_nodes: set[int] = set()
        self._merge_key = object()

    def flatten_mapping(self, node: yaml.MappingNode) -> None:
        # Check authored keys once, before SafeLoader expands/reuses merge nodes.
        constructor: _YAMLConstructor = self
        if id(node) not in self._checked_mapping_nodes:
            self._checked_mapping_nodes.add(id(node))
            seen = set()
            for key_node, _ in node.value:
                key = (
                    self._merge_key if key_node.tag == "tag:yaml.org,2002:merge"
                    else constructor.construct_object(key_node)
                )
                if key in seen:
                    raise SemanticYAMLError(f"duplicate YAML key: {key_node.value}")
                seen.add(key)
        super().flatten_mapping(node)


def _mapping(loader: _UniqueKeyLoader, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
    loader.flatten_mapping(node)
    result: dict[Any, Any] = {}
    constructor: _YAMLConstructor = loader
    for key_node, value_node in node.value:
        key = constructor.construct_object(key_node, deep=deep)
        result[key] = constructor.construct_object(value_node, deep=deep)
    return result


_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping
)


def load_unique_yaml_text(text: str | bytes) -> Any:
    """Decode governed YAML without discarding duplicate authored keys."""
    try:
        loader = _UniqueKeyLoader(text)
        constructor: _YAMLConstructor = loader
        try:
            return loader.get_single_data()
        finally:
            constructor.dispose()
    except (UnicodeError, TypeError, yaml.YAMLError, SemanticYAMLError) as exc:
        raise SemanticYAMLError(str(exc)) from exc


def load_unique_mapping_text(text: str | bytes) -> dict[str, Any]:
    """Decode one captured semantic mapping through the existing unique loader."""
    payload = load_unique_yaml_text(text)
    if not isinstance(payload, dict):
        raise SemanticYAMLError("document must contain a mapping")
    return payload


def load_unique_mapping(path: Path) -> dict[str, Any]:
    try:
        return load_unique_mapping_text(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError) as exc:
        raise SemanticYAMLError(str(exc)) from exc


def load_unique_bytes(raw: bytes) -> dict[str, Any]:
    """Decode committed UTF-8 bytes through the existing unique mapping owner."""
    try:
        return load_unique_mapping_text(raw.decode("utf-8"))
    except UnicodeError as exc:
        raise SemanticYAMLError(str(exc)) from exc
