"""Exercise deployed SSH/phone roles with a caller-selected business document."""
import argparse
import csv
import hashlib
import json
import platform
import uuid
from contextlib import contextmanager
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from src.benchmark.remote_device import RemoteDeviceClient
from src.common.parameters import make_parameters
from src.distributed.client import connect, inspect_deployment
from src.distributed.environment import revision
from src.distributed.index_client import IndexClient
from src.entities.user import User
from src.related_work import css


def css_roundtrip(channel, aid, password, profile):
    pp = css.setup(profile)
    original = css.CSSUserState(aid, password)
    with channel.metrics.timed("AccountRegister", "User"):
        registration = css.account_register_user_step(original, pp)
    channel.call("css_register", profile=profile, request=asdict(registration))
    fresh = css.CSSUserState(aid, password)
    with channel.metrics.timed("PRFKeyRec", "User"):
        start = css.prf_key_rec_user_start(fresh, pp)
    reply = channel.call("css_start", profile=profile, request=asdict(start))
    with channel.metrics.timed("PRFKeyRec", "User"):
        css.prf_key_rec_user_finish(fresh, css.CSSRecoveryResponse(**reply), pp)
    with channel.metrics.timed("KeyGenerate", "User"):
        finish = css.key_generate_user_start(fresh, pp)
    wrapped = channel.call("css_finish", request=asdict(finish))
    with channel.metrics.timed("KeyGenerate", "User"):
        recovered = css.key_generate_user_finish(fresh, css.CSSKeyGenerateResponse(**wrapped), pp)
    if recovered != original.Kmk:
        raise ValueError("CSS recovered master key mismatch")


def business_roundtrip(open_channel, aid, password, data):
    keyword = "acceptance-document"
    with open_channel() as channel:
        user = User(aid,password)
        channel.register(user)
        expected_master = user.state.master_key
        channel.recover(user)
        if user.state.master_key != expected_master:
            raise ValueError("recovery did not reproduce the registered master key")
        channel.upload(user,aid,data)
        IndexClient("Ours",channel,user).build({keyword:[aid]})
        channel.call("index_publish")
    with open_channel() as channel:
        fresh = User(aid,password)
        channel.recover(fresh)
        if fresh.state.master_key != expected_master:
            raise ValueError("fresh-session recovery mismatch")
        channel.call("index_restore")
        result = IndexClient("Ours", channel, fresh).retrieve(keyword)
        if not result.verified or result.result_identifiers != [aid]:
            raise ValueError("authenticated search did not return the uploaded file")
        recovered = result.decrypted_files[aid]
        if recovered != data:
            raise ValueError("business document mismatch")
        return dict(recovered_bytes=len(recovered), recovered_sha256=hashlib.sha256(recovered).hexdigest(),
                    byte_equal=True, fresh_channel_search=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--file", required=True, type=Path)
    parser.add_argument("--device-url", required=True)
    parser.add_argument("--profile", type=int, choices=(128, 256, 512), default=128)
    parser.add_argument("--output-root", type=Path, default=Path("results_local/distributed_preflight"))
    args = parser.parse_args()
    with args.file.open("rb") as source:
        data = source.read(5 * 1024 * 1024 + 1)
    if len(data) > 5 * 1024 * 1024:
        parser.error("maximum business document size is 5 MiB")
    run = uuid.uuid4().hex
    destination = args.output_root / run
    destination.mkdir(parents=True, exist_ok=False)
    params = make_parameters(args.profile)
    phone = RemoteDeviceClient(args.device_url, timeout_seconds=120, manual_sas=True)
    password = uuid.uuid4().hex
    manifest = dict(run_id=run, started_at=datetime.now(timezone.utc).isoformat(), git_head=revision(),
                    profile=args.profile, python=platform.python_version(), purpose="deployment preflight",
                    input_bytes=len(data), input_sha256=hashlib.sha256(data).hexdigest(), success=False)
    columns = ("scheme", "action", "party", "server_service_ns", "device_elapsed_ns",
               "round_trip_ns", "request_body_bytes", "response_body_bytes", "server_compute_ns")
    with (destination / "operations.csv").open("x", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        try:
            phone.health()
            manifest["deployment"] = inspect_deployment(phone, params)
            @contextmanager
            def recorded(scheme):
                with connect(phone, params) as channel:
                    try:
                        yield channel
                    finally:
                        writer.writerows(dict(event, scheme=scheme) for event in channel.events)
                        handle.flush()
            manifest.update(business_roundtrip(lambda:recorded("E2EECS"), run, password, data))
            with recorded("CSS") as channel:
                css_roundtrip(channel, run, password, args.profile)
            manifest["success"] = True
        except Exception as error:
            manifest["error_type"] = type(error).__name__
            raise
        finally:
            (destination / "source_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
            print(destination)


if __name__ == "__main__":
    main()
