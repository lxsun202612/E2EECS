"""Deployment identity recorded outside timed protocol operations."""
import hashlib
import os
import platform
import sys
import subprocess
from importlib.metadata import version
from pathlib import Path


def revision():
    root = Path(__file__).resolve().parents[2]
    run = subprocess.run(["git", "-c", f"safe.directory={root.as_posix()}",
                          "--git-dir=.git", "--work-tree=.", "rev-parse", "--verify", "HEAD"],
                         cwd=root, capture_output=True)
    return run.stdout.strip().decode("ascii") if run.returncode == 0 else None


def environment():
    source = Path(__file__).resolve().parents[1]
    digest = hashlib.sha256()
    for path in sorted(source.rglob("*.py"), key=lambda p: p.relative_to(source).as_posix()):
        digest.update(path.relative_to(source).as_posix().encode() + b"\0")
        digest.update(hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).digest())
    cpu = platform.processor() or platform.machine()
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.exists():
        cpu = next((line.partition(":")[2].strip() for line in cpuinfo.read_text().splitlines()
                    if line.startswith("model name")), cpu)
    return dict(os=platform.platform(), cpu=cpu, logical_cpus=os.cpu_count(), python=sys.version.split()[0],
                crypto_versions={name:version(name) for name in ("cryptography", "pycryptodome")},
                src_sha256=digest.hexdigest())
