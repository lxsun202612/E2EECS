"""Fingerprint the deployable phone service and its shared protocol code."""
import hashlib
from pathlib import Path


def device_source_sha256():
    root = Path(__file__).resolve().parents[2]
    digest = hashlib.sha256()
    for subdir in ("device_service", "src/common"):
        files = sorted((root / subdir).rglob("*.py"), key=lambda p: p.as_posix())
        if not files:
            raise ValueError(f"missing phone deployment sources: {subdir}")
        for path in files:
            digest.update(path.relative_to(root).as_posix().encode() + b"\0")
            digest.update(hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).digest())
    return digest.hexdigest()
