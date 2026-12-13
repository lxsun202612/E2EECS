"""HTTP app for the Android Termux Device service."""

from __future__ import annotations

import argparse
import json
import os
import platform
import subprocess
import sys
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict
from urllib.parse import urlparse

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from device_service.protocol import DeviceProtocolState  # noqa: E402
from src.common.device_identity import device_source_sha256
STARTUP_SOURCE_SHA256 = device_source_sha256()


DEVICE_STATE = DeviceProtocolState()
CONSOLE_LOCK = threading.Lock()


def read_manual_sas(sid):
    # Termux is POSIX. Flush abandoned keystrokes before displaying the next session.
    import select
    import termios
    if not sys.stdin.isatty():
        raise ValueError("manual SAS requires a foreground Termux terminal")
    termios.tcflush(sys.stdin, termios.TCIFLUSH)
    print(f"Session {sid}: enter the matching code from the PC within 90 seconds:", flush=True)
    if not select.select([sys.stdin], [], [], 90)[0]:
        raise ValueError("manual SAS timed out")
    return sys.stdin.readline().strip()


class DeviceRequestHandler(BaseHTTPRequestHandler):
    """Minimal JSON API for the smartphone Device service."""

    server_version = "E2EECSDeviceService/1.0"

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        try:
            if path == "/health":
                self._send_json({"success": True, "result": {"service": "E2EECS Device", "ready": True}})
                return
            if path == "/environment":
                info = collect_environment_info()
                info["device_source_sha256"] = STARTUP_SOURCE_SHA256
                info["manual_console_ready"] = sys.stdin.isatty()
                info["secret_database_enabled"] = getattr(self.server, "secret_database_enabled", False)
                info["sas_mode"] = "manual" if getattr(self.server, "manual_sas", False) else "simulated"
                self._send_json({"success": True, "result": info})
                return
            self._send_json({"success": False, "error": f"unknown endpoint: {path}"}, status=404)
        except Exception as exc:  # pragma: no cover - service boundary
            self._send_json({"success": False, "error": str(exc)}, status=500)

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        try:
            payload = self._read_json()
            if path == "/device/initialize":
                self._send_json(DEVICE_STATE.initialize(payload))
                return
            if path == "/prf-key-rec/start":
                self._send_json(DEVICE_STATE.start(payload))
                return
            if path == "/prf-key-rec/open":
                result = DEVICE_STATE.open(payload)
                self._send_json(result, status=200 if result.get("success") else 400)
                return
            if path == "/prf-key-rec/checksum":
                if getattr(self.server, "manual_sas", False):
                    if set(payload) != {"session_id"} or not re.fullmatch(r"[a-fA-F0-9]{32}-prf", str(payload["session_id"])):
                        raise ValueError("manual SAS accepts only a session identifier")
                    if not CONSOLE_LOCK.acquire(blocking=False):
                        raise ValueError("another manual session awaits confirmation")
                    try:
                        code = read_manual_sas(payload["session_id"])
                    except (OSError, ValueError):
                        DEVICE_STATE.reset(payload)
                        raise
                    finally:
                        CONSOLE_LOCK.release()
                    if not re.fullmatch(r"[a-fA-F0-9]{8}", code):
                        DEVICE_STATE.reset(payload)
                        raise ValueError("manual SAS cancelled or invalid")
                    payload["SumCT"] = code
                result = DEVICE_STATE.checksum(payload)
                self._send_json(result, status=200 if result.get("success") else 400)
                return
            if path == "/prf-key-rec/reset":
                self._send_json(DEVICE_STATE.reset(payload))
                return
            self._send_json({"success": False, "error": f"unknown endpoint: {path}"}, status=404)
        except Exception as exc:  # pragma: no cover - service boundary
            self._send_json({"success": False, "error": str(exc), "device_elapsed_ns": 0}, status=400)

    def log_message(self, format: str, *args: object) -> None:
        return

    def _read_json(self) -> Dict[str, Any]:
        content_length = int(self.headers.get("Content-Length", "0"))
        if not 0 < content_length <= 65536:
            raise ValueError("expected a nonempty protocol message of at most 64 KiB")
        data = self.rfile.read(content_length)
        if not data:
            return {}
        payload = json.loads(data.decode("utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("request body must be a JSON object.")
        return payload

    def _send_json(self, payload: Dict[str, Any], status: int = 200) -> None:
        data = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def collect_environment_info() -> Dict[str, Any]:
    """Collect non-sensitive phone/runtime details required by the benchmark manifest."""

    android_release = _getprop("ro.build.version.release")
    prefix = os.environ.get("PREFIX", "")
    return {
        "phone_manufacturer": _getprop("ro.product.manufacturer") or platform.node(),
        "phone_model": _getprop("ro.product.model") or platform.machine(),
        "phone_soc": _getprop("ro.soc.model") or _getprop("ro.board.platform") or _getprop("ro.hardware"),
        "phone_ram": _read_mem_total(),
        "phone_os_version": android_release or platform.platform(),
        "reported_system_build": _getprop("ro.build.display.id"),
        "android_properties": {
            "ro.build.version.release": android_release,
            "ro.build.version.sdk": _getprop("ro.build.version.sdk"),
            "ro.build.display.id": _getprop("ro.build.display.id"),
        },
        "is_android": bool(android_release or os.environ.get("ANDROID_ROOT")),
        "is_termux": "com.termux" in prefix or bool(os.environ.get("TERMUX_VERSION")),
        "python_version": sys.version.split()[0],
        "python_version_command": _run_command(["python", "--version"]),
        "openssl_version": _run_command(["openssl", "version"]),
        "termux_info": _run_command(["termux-info"]),
        "pip_show": {
            "cryptography": _run_command(["python", "-m", "pip", "show", "cryptography"]),
            "pycryptodome": _run_command(["python", "-m", "pip", "show", "pycryptodome"]),
        },
        "runtime": platform.platform(),
        "cryptographic_library_versions": _crypto_versions(),
    }


def _crypto_versions() -> Dict[str, str]:
    versions: Dict[str, str] = {}
    try:
        import cryptography

        versions["cryptography"] = cryptography.__version__
    except Exception:
        versions["cryptography"] = "unavailable"
    try:
        import Crypto

        versions["pycryptodome"] = getattr(Crypto, "__version__", "unknown")
    except Exception:
        versions["pycryptodome"] = "unavailable"
    return versions


def _getprop(name: str) -> str:
    return _run_command(["getprop", name]).strip()


def _run_command(command: list[str]) -> str:
    try:
        result = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (FileNotFoundError, subprocess.SubprocessError):
        return ""
    output = (result.stdout or result.stderr).strip()
    return output


def _read_mem_total() -> str:
    meminfo = Path("/proc/meminfo")
    try:
        for line in meminfo.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("MemTotal:"):
                return " ".join(line.split()[1:])
    except OSError:
        return ""
    return ""


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run the E2EECS smartphone Device service.")
    parser.add_argument("--host", default="127.0.0.1", choices=("127.0.0.1", "localhost"))
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--manual-sas", action="store_true", help="Read SumCT from the local phone console, never HTTP")
    parser.add_argument("--secret-database", type=Path, help="Persist device secrets in Termux private storage")
    return parser.parse_args()


def main() -> None:
    global DEVICE_STATE
    args = parse_args()
    if args.secret_database:
        os.umask(0o077)
        DEVICE_STATE = DeviceProtocolState(args.secret_database)
    server = ThreadingHTTPServer((args.host, args.port), DeviceRequestHandler)
    server.manual_sas = args.manual_sas
    server.secret_database_enabled = args.secret_database is not None
    print(f"E2EECS Device service listening on http://{args.host}:{args.port}")
    print("Endpoints: /health, /environment, /device/initialize, /prf-key-rec/start, /prf-key-rec/open, /prf-key-rec/checksum, /prf-key-rec/reset")
    server.serve_forever()


if __name__ == "__main__":
    main()
