"""Deterministic serialization utilities shared by E2EECS benchmark modules."""

from pathlib import Path
from typing import Any
import json


def _normalize(obj: Any) -> Any:
    if isinstance(obj, bytes):
        return {"__bytes__": obj.hex()}
    if isinstance(obj, set):
        return sorted((_normalize(item) for item in obj), key=lambda item: json.dumps(item, ensure_ascii=False, sort_keys=True))
    if isinstance(obj, Path):
        return str(obj)
    if isinstance(obj, tuple):
        return [_normalize(item) for item in obj]
    if isinstance(obj, list):
        return [_normalize(item) for item in obj]
    if isinstance(obj, dict):
        return {str(_normalize(key)): _normalize(value) for key, value in obj.items()}

    try:
        json.dumps(obj)
        return obj
    except TypeError:
        return str(obj)


def to_bytes(obj: Any) -> bytes:
    """Serialize an object into deterministic UTF-8 JSON bytes."""

    normalized = _normalize(obj)
    return json.dumps(
        normalized,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def byte_size(obj: Any) -> int:
    """Return the byte length of the deterministic JSON representation."""

    return len(to_bytes(obj))


def _restore(obj: Any) -> Any:
    if isinstance(obj, dict):
        if set(obj.keys()) == {"__bytes__"}:
            return bytes.fromhex(obj["__bytes__"])
        return {key: _restore(value) for key, value in obj.items()}
    if isinstance(obj, list):
        return [_restore(item) for item in obj]
    return obj


def from_bytes(data: bytes) -> object:
    """Deserialize UTF-8 JSON bytes and restore encoded bytes objects."""

    return _restore(json.loads(data.decode("utf-8")))
