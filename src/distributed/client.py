"""PC-owned registration, recovery and file operations on an SSH channel."""
import subprocess
import os
from ipaddress import ip_address
import uuid
from contextlib import contextmanager
from time import perf_counter_ns

from src.benchmark.ours_party_cost import _run_prf_key_recovery
from src.benchmark.party_metrics import MetricsCollector
from src.common import crypto_primitives as crypto
from src.common.serialization import from_bytes, to_bytes
from src.distributed.environment import environment
from src.common.device_identity import device_source_sha256
from src.phase1_account_registration.account_register import prepare_registration
from src.phase3_data_encryption.file_upload import file_upload


class Vault:
    def __init__(self, process, phone, params):
        self.process = process
        self.phone = phone
        self.params = params
        self.events = []
        self.metrics = MetricsCollector()

    def call(self, action, **args):
        data = to_bytes({"action": action, "args": args})
        start = perf_counter_ns()
        self.process.stdin.write(data + b"\n")
        self.process.stdin.flush()
        reply = self.process.stdout.readline()
        elapsed = perf_counter_ns() - start
        if not reply:
            raise ConnectionError("cloud SSH channel closed")
        message = from_bytes(reply)
        if "error" in message:
            if action == "upload" and message["error"] == "file_id_in_use":
                raise FileExistsError("file_id_in_use")
            raise ValueError("cloud rejected " + action)
        self.events.append(dict(action=action, party="Cloud", server_service_ns=message["server_service_ns"],
                                server_compute_ns=message["server_compute_ns"],
                                round_trip_ns=elapsed, request_body_bytes=len(data),
                                response_body_bytes=len(reply.removesuffix(b"\n"))))
        return message["result"]

    def store_secret(self, aid, k):
        self.phone.initialize_secret(aid, self.params.security_parameter, k, params=self.params)

    def store_account_registration(self, aid, c_mk, n_mk, k_mac):
        self.call("register", aid=aid, profile=self.params.security_parameter,
                  record={"Cmk": c_mk, "Nmk": n_mk, "Kmac": k_mac})

    def register(self, user):
        with self.metrics.timed("AccountRegister", "User"):
            k, record = prepare_registration(user, self.params)
        self.store_secret(record["AID"], k)
        self.store_account_registration(record["AID"], record["Cmk"], record["Nmk"], record["Kmac"])

    def recover(self, user):
        params = self.params
        aid = user.state.aid
        metrics = self.metrics
        _run_prf_key_recovery(user, params, self.phone, metrics, uuid.uuid4().hex)
        self.events.append(dict(action="PRFKeyRec", party="HONOR 80",
                                device_elapsed_ns=metrics.accumulated_elapsed_ns("PRFKeyRec", "Device")))
        start = perf_counter_ns()
        hardened = user.state.k_hardened
        kek, mac, verify = (crypto.prf(hardened, label, params) for label in ("kek", "mac", "verify"))
        r1 = crypto.random_scalar(params)
        K1 = crypto.group_pow(params.group_generator, r1, params)
        elapsed = perf_counter_ns() - start
        response = self.call("begin", aid=aid, profile=params.security_parameter, K1=K1)
        start = perf_counter_ns()
        sid, K2 = response["SID"], response["K2"]
        if not crypto.is_group_member(K2, params):
            raise ValueError("invalid server group element")
        tag = crypto.mac_tag(mac, (aid, sid, K1, K2), params)
        elapsed += perf_counter_ns() - start
        response = self.call("finish", T1=tag)
        start = perf_counter_ns()
        if not crypto.mac_verify(mac, (sid, aid, K1, K2), response["T2"], params):
            raise ValueError("invalid server authenticator")
        shared = crypto.group_pow(K2, r1, params)
        sk = crypto.int_to_bytes(shared, params)
        record = from_bytes(crypto.enc_decrypt(crypto.h3_to_key(shared, params), response["Cmk_prime"], params, (aid, sid, "mk-return")))
        master = crypto.senc_decrypt(kek, record["Cmk"], record["Nmk"], (aid, "mk"), params)
        user.set_key_generation_state(hardened, kek, mac, verify, master, sk, sid)
        self.metrics.add_elapsed_ns("KeyGenerate", "User", elapsed + perf_counter_ns() - start)

    def store_uploaded_file(self, aid, sid, identifier, n_fk, n_f, c_fk, c_f):
        self.call("upload", sid=sid, identifier=identifier, record={"Nfk": n_fk, "Nf": n_f, "Cfk": c_fk, "Cf": c_f})

    def upload(self, user, identifier, content):
        file_upload(user, self, self.params, identifier, content, metrics=self.metrics)

    def download(self, user, identifier):
        record = self.call("download", identifier=identifier)
        with self.metrics.timed("FileDecrypt", "User"):
            key = crypto.senc_decrypt(user.state.master_key, record["Cfk"], record["Nfk"],
                                      (user.state.aid, identifier, "fk"), self.params)
            return crypto.senc_decrypt(key, record["Cf"], record["Nf"], (identifier, "file"), self.params)


@contextmanager
def connect(phone, params):
    command = ["ssh", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
               "-o", "ConnectTimeout=8", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=2",
               "e2eecs-cloud", "cd ~/e2eecs && exec .venv/bin/python -m src.distributed.cloud"]
    bind = os.environ.get("E2EECS_SSH_BIND_ADDRESS")
    if bind:
        command[1:1] = ["-b",str(ip_address(bind))]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as process:
        try:
            yield Vault(process, phone, params)
        finally:
            process.stdin.close()
            process.terminate()


def inspect_deployment(phone, params):
    pc = environment()
    with connect(phone, params) as channel:
        server = channel.call("environment")
    if pc["src_sha256"] != server["src_sha256"]:
        raise ValueError("PC and cloud source fingerprints differ; redeploy src")
    device = phone.environment()
    if device.get("device_source_sha256") != device_source_sha256():
        raise ValueError("PC and phone protocol sources differ; redeploy and restart the phone service")
    if phone.manual_sas and device.get("sas_mode") != "manual":
        raise ValueError("device service must run in a foreground Termux session with --manual-sas")
    if phone.manual_sas and (device.get("manual_console_ready") is not True
                             or device.get("secret_database_enabled") is not True):
        raise ValueError("start the phone service in a Termux terminal with --secret-database")
    if not device.get("is_android"):
        raise ValueError("expected an Android Device Service")
    return {"pc": pc, "cloud": server, "device": device}
