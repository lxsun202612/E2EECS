"""Verify the shipped inputs and restore split files without overwriting local changes."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import tempfile

DATA = Path(__file__).resolve().parents[1] / "data"


def under_data(name):
    path = (DATA / name).resolve()
    if not path.is_relative_to(DATA.resolve()):
        raise ValueError(f"Invalid dataset path: {name}")
    return path


def verify(path, info):
    with path.open("rb") as stream:
        if path.stat().st_size != info["size"] or hashlib.file_digest(stream, "sha256").hexdigest() != info["sha256"]:
            raise ValueError(f"Size or SHA-256 mismatch: {path}. No existing file was overwritten.")


def restore(path, info):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        target = Path(tmp) / "assembled"
        with target.open("wb") as stream:
            for name in info["parts"]:
                with gzip.open(under_data(name), "rb") as part:
                    while block := part.read(1024 * 1024):
                        stream.write(block)
                        if stream.tell() > info["size"]:
                            raise ValueError(f"Unexpected size: {name}")
        verify(target, info)
        if path.exists():
            raise FileExistsError(path)
        target.rename(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--all", action="store_true", help="Also restore full Enron derivatives")
    parser.add_argument("--check", action="store_true", help="Verify existing inputs only; fail if missing")
    args = parser.parse_args()
    inputs = json.loads((DATA / "inputs.json").read_text(encoding="utf-8"))
    for name, info in inputs.items():
        if info["parts"] and name != "processed/DB4_pairs.csv" and not args.all:
            continue
        path = under_data(name)
        if info["parts"] and not args.check and not path.exists():
            restore(path, info)
        else:
            verify(path, info)
        print(f"OK  {name}", flush=True)


if __name__ == "__main__":
    main()
