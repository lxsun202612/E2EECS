"""Single SSH channel, one authenticated account, transaction per request."""
import os
import sqlite3
import sys
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path
from time import perf_counter_ns

from src.common import crypto_primitives as crypto
from src.common.parameters import make_parameters
from src.common.serialization import from_bytes, to_bytes
from src.related_work import css
from src.distributed.index_service import IndexService
from src.distributed.environment import environment


class CloudChannel:
    sid = "CS"

    def __init__(self, database):
        self.db = database
        self.challenge = None
        self.account = None
        self.compute_ns = 0
        self.css_sessions = {}
        self.css_session = None
        self.css_authenticated_state = None
        self.index = IndexService(database)
        database.executescript("""
            CREATE TABLE IF NOT EXISTS accounts
              (aid TEXT PRIMARY KEY, profile INTEGER NOT NULL, record BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS css_accounts
              (aid TEXT PRIMARY KEY, profile INTEGER NOT NULL, record BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS files
              (aid TEXT, identifier TEXT, payload BLOB NOT NULL, PRIMARY KEY(aid, identifier));
            CREATE UNIQUE INDEX IF NOT EXISTS unique_file_identifier ON files(identifier);
            CREATE TABLE IF NOT EXISTS file_info (
              aid TEXT NOT NULL, identifier TEXT NOT NULL, created_utc TEXT NOT NULL,
              PRIMARY KEY(aid,identifier), FOREIGN KEY(aid,identifier) REFERENCES files(aid,identifier));
        """)

    def register(self, aid, profile, record):
        params = make_parameters(profile)
        with self.computing():
            if (not aid or set(record) != {"Cmk", "Nmk", "Kmac"}
                    or len(record["Nmk"]) != params.aes_nonce_length_bytes
                    or len(record["Kmac"]) != params.prf_output_length_bytes):
                raise ValueError("invalid registration")
        self.db.execute("INSERT INTO accounts VALUES(?,?,?)", (aid, profile, to_bytes(record)))
        return {}

    def begin(self, aid, profile, K1):
        self.account = self.challenge = None
        self.index.session = None
        self.index.reset()
        self.db.execute("DELETE FROM pending")
        params = make_parameters(profile)
        with self.computing():
            if not crypto.is_group_member(K1, params):
                raise ValueError("invalid group element")
        row = self.db.execute("SELECT record FROM accounts WHERE aid=? AND profile=?", (aid, profile)).fetchone()
        if row is None:
            raise ValueError("unknown account or profile")
        with self.computing():
            r2 = crypto.random_scalar(params)
            K2 = crypto.group_pow(params.group_generator, r2, params)
        self.challenge = aid, params, from_bytes(row[0]), r2, K1, K2
        return {"SID": self.sid, "K2": K2}

    def finish(self, T1):
        with self.computing():
            return self.authenticate(T1)

    @contextmanager
    def computing(self):
        started = perf_counter_ns()
        try:
            yield
        finally:
            self.compute_ns += perf_counter_ns() - started

    def authenticate(self, T1):
        challenge, self.challenge = self.challenge, None
        if challenge is None:
            raise ValueError("missing challenge")
        aid, params, record, r2, K1, K2 = challenge
        key = record["Kmac"]
        if not crypto.mac_verify(key, (aid, self.sid, K1, K2), T1, params):
            raise ValueError("authentication failed")
        tag = crypto.mac_tag(key, (self.sid, aid, K1, K2), params)
        shared = crypto.group_pow(K1, r2, params)
        sk = crypto.int_to_bytes(shared, params)
        wrapped = crypto.enc_encrypt(crypto.h3_to_key(shared, params), {k: record[k] for k in ("Cmk", "Nmk")}, params,
                                     aad=(aid, self.sid, "mk-return"))
        self.account = aid
        self.index.session = (aid, self.sid, params, sk)
        return {"T2": tag, "Cmk_prime": wrapped}

    def css_register(self, profile, request):
        state = css.CSSServerState()
        msg = css.CSSRegistrationRequest(**request)
        pp = css.setup(profile)
        with self.computing():
            css.account_register_server_step(state, msg, pp)
        self.db.execute("INSERT INTO css_accounts VALUES(?,?,?)",
                        (msg.aid, profile, to_bytes(asdict(state.AR[msg.aid]))))
        return {}

    def css_start(self, profile, request):
        self.css_authenticated_state = None
        self.css_session = None
        pp = css.setup(profile)
        msg = css.CSSRecoveryRequest(**request)
        row = self.db.execute("SELECT record FROM css_accounts WHERE aid=? AND profile=?",
                              (msg.aid, profile)).fetchone()
        if row is None:
            raise ValueError("unknown CSS account")
        state = css.CSSServerState(AR={msg.aid: css.CSSAccountRecord(**from_bytes(row[0]))},
                                   SR=self.css_sessions)
        with self.computing():
            answer = css.prf_key_rec_server_step(state, msg, pp)
        self.css_session = state, pp
        return asdict(answer)

    def css_finish(self, request):
        session, self.css_session = self.css_session, None
        if session is None:
            raise ValueError("missing CSS challenge")
        state, pp = session
        msg = css.CSSKeyGenerateRequest(**request)
        with self.computing():
            response = css.key_generate_server_step(state, msg, pp)
        self.css_authenticated_state = state
        return asdict(response)

    def upload(self, sid, identifier, record):
        if (self.account is None or sid != self.sid or not identifier
                or set(record) != {"Nfk", "Cfk", "Nf", "Cf"}):
            raise ValueError("unauthenticated or invalid file")
        inserted = self.db.execute(
            "INSERT INTO files VALUES(?,?,?) ON CONFLICT(identifier) DO NOTHING",
            (self.account, identifier, to_bytes(record)),
        )
        if not inserted.rowcount:
            raise FileExistsError("file_id_in_use")
        self.db.execute("INSERT INTO file_info VALUES(?,?,strftime('%Y-%m-%dT%H:%M:%fZ','now'))", (self.account, identifier))
        return {}

    def file_catalog(self):
        if not self.account:
            raise ValueError("authentication required")
        rows = self.db.execute("""SELECT f.identifier,m.created_utc FROM files f
            LEFT JOIN file_info m USING(aid,identifier) WHERE f.aid=? ORDER BY f.rowid""", (self.account,))
        return [{"id": name, "created": created} for name, created in rows]

    def retrieve(self, request):
        result = self.index.search("Ours", request)
        keys, files = {}, {}
        for identifier in result["ids"]:
            record = self.download(identifier)  # Scoped to the authenticated owner.
            keys[identifier] = {k: record[k] for k in ("Nfk", "Cfk")}
            files[identifier] = {k: record[k] for k in ("Nf", "Cf")}
        return {"FIDs": result["ids"], "T_prime": result["tag"],
                "file_key_records": keys, "file_records": files}

    def download(self, identifier):
        if self.account is None:
            raise ValueError("authentication required")
        row = self.db.execute("SELECT payload FROM files WHERE aid=? AND identifier=?",
                              (self.account, identifier)).fetchone()
        if row is None:
            raise ValueError("file unavailable")
        return from_bytes(row[0])


def serve():
    os.umask(0o077)
    directory = Path.home() / ".e2eecs"
    directory.mkdir(mode=0o700, exist_ok=True)
    with sqlite3.connect(directory / "vault-qr-v1.sqlite") as database:
        channel = CloudChannel(database)
        from src.distributed.bulk_cloud import BulkCloud
        bulk = BulkCloud(channel)
        actions = {name: getattr(channel, name) for name in (
            "register", "begin", "finish", "upload", "download", "retrieve", "file_catalog", "css_register", "css_start", "css_finish"
        )}
        actions.update(bulk_begin=bulk.begin,bulk_files=bulk.files,bulk_read=bulk.read_files,
                       bulk_postings=bulk.postings,bulk_commit=bulk.commit)
        actions.update(environment=environment, index_reset=channel.index.reset, index_write=channel.index.write, index_search=channel.index.search,
                       index_snapshot=channel.index.snapshot, index_stage=channel.index.stage, index_merge=channel.index.merge,
                       index_publish=channel.index.publish, index_restore=channel.index.restore)
        for line in sys.stdin.buffer:
            try:
                message = from_bytes(line)
                action = actions[message["action"]]
                channel.compute_ns = 0
                start = perf_counter_ns()
                with database:
                    value = action(**message["args"])
                response = {"result": value, "server_service_ns": perf_counter_ns() - start,
                            "server_compute_ns": channel.compute_ns}
            except FileExistsError:
                response = {"error": "file_id_in_use"}
            except (ValueError, TypeError, KeyError, sqlite3.Error) as error:
                response = {"error": type(error).__name__}
            sys.stdout.buffer.write(to_bytes(response) + b"\n")
            sys.stdout.buffer.flush()


if __name__ == "__main__":
    serve()
