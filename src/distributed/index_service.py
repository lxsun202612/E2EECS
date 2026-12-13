"""SSH-scoped, disk-backed index for an insert-only benchmark round."""
from src.common.search_key import keyword_envelope_key
from src.common import crypto_primitives as crypto
from src.common.serialization import from_bytes, to_bytes
from src.phase4_data_retrieval.keyword_search import (
    _decrypt_index_payload, _recover_identifiers_from_large_set, _strip_padding,
)
from src.related_work.guo2024 import Guo2024Scheme
from src.related_work.hexie2025 import _hash_label, _mask, _xor_bytes


class Entries:
    def __init__(self, db, table):
        self.db, self.table = db, table

    def __getitem__(self, key):
        row = self.db.execute("SELECT v FROM nodes WHERE t=? AND k=?", (self.table, key)).fetchone()
        if row is None:
            raise KeyError("unknown encrypted index address")
        return from_bytes(row[0])

    def __contains__(self, key):
        return self.db.execute("SELECT 1 FROM nodes WHERE t=? AND k=?", (self.table, key)).fetchone() is not None


class IndexService:
    def __init__(self, db):
        self.db = db
        self.guo_cache = {}
        self.session = None
        db.execute("PRAGMA temp_store=FILE")
        db.execute("CREATE TEMP TABLE nodes(t TEXT,k TEXT,v BLOB,PRIMARY KEY(t,k)) WITHOUT ROWID")
        db.execute("CREATE TABLE IF NOT EXISTS vault_nodes(aid TEXT,t TEXT,k TEXT,v BLOB,PRIMARY KEY(aid,t,k)) WITHOUT ROWID")
        db.execute("CREATE TABLE IF NOT EXISTS index_version(aid TEXT PRIMARY KEY, rev INTEGER NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS index_blocks(aid TEXT,label TEXT,k TEXT,PRIMARY KEY(aid,label,k)) WITHOUT ROWID")
        db.execute("CREATE TEMP TABLE pending(label TEXT,t TEXT,k TEXT,v BLOB,PRIMARY KEY(t,k)) WITHOUT ROWID")

    def snapshot(self, labels):
        self.restore()
        aid = self.session[0]
        row = self.db.execute("SELECT rev FROM index_version WHERE aid=?", (aid,)).fetchone()
        return {"rev": row[0] if row else 0,
                "existing": [k for k in labels if k in Entries(self.db, "inverted")]}

    def stage(self, label):
        if not self.session or label not in Entries(self.db, "inverted"):
            raise ValueError("missing index root")
        self.db.execute("INSERT INTO pending SELECT ?,t,k,v FROM nodes", (label,))
        self.reset()
        return {}

    def merge(self, rev):
        if not self.session:
            raise ValueError("session required")
        aid = self.session[0]
        self.db.execute("INSERT OR IGNORE INTO index_version VALUES(?,0)", (aid,))
        if self.db.execute("UPDATE index_version SET rev=rev+1 WHERE aid=? AND rev=?", (aid, rev)).rowcount != 1:
            raise ValueError("concurrent index update; retry")
        self.db.execute("""DELETE FROM vault_nodes WHERE aid=? AND t='forward' AND k IN
            (SELECT k FROM index_blocks WHERE aid=? AND label IN (SELECT label FROM pending))""", (aid, aid))
        self.db.execute("DELETE FROM index_blocks WHERE aid=? AND label IN (SELECT label FROM pending)", (aid,))
        self.db.execute("INSERT INTO vault_nodes SELECT ?,t,k,v FROM pending WHERE t='forward'", (aid,))
        self.db.execute("INSERT OR REPLACE INTO vault_nodes SELECT ?,t,k,v FROM pending WHERE t='inverted'", (aid,))
        self.db.execute("INSERT INTO index_blocks SELECT ?,label,k FROM pending WHERE t='forward'", (aid,))
        self.db.execute("DELETE FROM pending")
        return {}

    def publish(self):
        if not self.session:
            raise ValueError("session required")
        aid = self.session[0]
        self.db.execute("DELETE FROM vault_nodes WHERE aid=?", (aid,))
        self.db.execute("DELETE FROM index_blocks WHERE aid=?", (aid,))
        self.db.execute("INSERT INTO index_version VALUES(?,1) ON CONFLICT(aid) DO UPDATE SET rev=rev+1", (aid,))
        self.db.execute("INSERT INTO vault_nodes SELECT ?,t,k,v FROM nodes", (aid,))
        return {}

    def restore(self):
        if not self.session:
            raise ValueError("session required")
        self.db.execute("DELETE FROM nodes")
        self.db.execute("INSERT INTO nodes SELECT t,k,v FROM vault_nodes WHERE aid=?", (self.session[0],))
        return {}

    def write(self, table, rows):
        if table not in {"inverted", "forward"}:
            raise ValueError("invalid index")
        self.db.executemany("INSERT INTO nodes VALUES (?,?,?)",
                            ((table, k, to_bytes(v)) for k, v in rows))
        return {"count": len(rows)}

    def reset(self):
        self.guo_cache.clear()
        self.db.execute("DELETE FROM nodes")
        return {}

    def search(self, scheme, token):
        entries = Entries(self.db, "inverted")
        if scheme == "Ours":
            if not self.session:
                raise ValueError("session required")
            aid, sid, params, sk = self.session
            keys = from_bytes(crypto.enc_decrypt(keyword_envelope_key(sk, params), token, params, (aid, sid, "search-keys")))
            label = crypto.prf(keys["K1"], 0, params).hex()
            entry = entries[label]
            if entry["kind"] == "small":
                ids = _strip_padding(_decrypt_index_payload(keys["K2"], entry["ciphertext"], params,
                                                           (label, "small-set")))
            else:
                ids = _recover_identifiers_from_large_set(label, keys["K2"], params,
                                                          entry["ciphertext"], Entries(self.db, "forward"))
            return {"ids": sorted(set(ids)), "tag": entry["tag"]}
        if scheme == "Guo2024":
            result, _, _ = Guo2024Scheme().lookup(
                token, entries, Entries(self.db, "forward"), self.guo_cache
            )
            return result
        if scheme not in {"Hexie2025", "Jianding2025"}:
            raise ValueError("unknown scheme")
        key, state = token["mask_key"], token["state"]
        end = bytes([255]) * len(state)
        values, visited = [], set()
        while state != end:
            label = _hash_label(state)
            if label in visited:
                raise ValueError("cycle in index")
            visited.add(label)
            entry = entries[label]
            values.append(entry["ciphertext"])
            state = _xor_bytes(entry["masked_prev"], _mask(key, state, len(state)))
        return {"ciphertexts": values}
