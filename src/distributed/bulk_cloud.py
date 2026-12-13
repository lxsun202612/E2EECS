"""Per-SSH-session staging for encrypted sample imports."""
from src.common.serialization import to_bytes, from_bytes


class BulkCloud:
    def __init__(self, channel):
        self.channel = channel
        self.session = None

    def begin(self):
        c = self.channel
        if not c.account or not c.index.session or self.session:
            raise ValueError("Authenticated fresh session required")
        state = c.index.snapshot([])
        self.session = c.index.session
        self.rev = state["rev"]
        c.db.execute("CREATE TEMP TABLE inbound(id TEXT PRIMARY KEY, payload BLOB NOT NULL)")
        tags = {k: from_bytes(v)["tag"] for k,v in c.db.execute("SELECT k,v FROM nodes WHERE t='inverted'")}
        return {"ids":[r[0] for r in c.db.execute("SELECT identifier FROM files WHERE aid=?",(c.account,))],"tags":tags}

    def checked(self):
        if not self.session or self.session != self.channel.index.session:
            raise ValueError("Import session expired")
        return self.channel

    def files(self, rows):
        c = self.checked()
        for ident, record in rows:
            if not ident.startswith(c.account+"/") or set(record)!={"Nfk","Nf","Cfk","Cf"}:
                raise ValueError("Invalid ciphertext record")
            c.db.execute("INSERT INTO inbound VALUES(?,?)",(ident,to_bytes(record)))
        return len(rows)

    def read_files(self, ids):
        c = self.checked()
        return [c.download(i) for i in ids]

    def postings(self, rows):
        c = self.checked()
        for roots,blocks in rows:
            (label,node), = roots.items()
            c.db.execute("INSERT INTO pending VALUES(?,'inverted',?,?)",(label,label,to_bytes(node)))
            c.db.executemany("INSERT INTO pending VALUES(?,'forward',?,?)",
                             ((label,k,to_bytes(v)) for k,v in blocks.items()))
        return len(rows)

    def commit(self):
        c = self.checked()
        c.db.execute("INSERT INTO files SELECT ?,id,payload FROM inbound",(c.account,))
        c.db.execute("INSERT INTO file_info SELECT ?,id,strftime('%Y-%m-%dT%H:%M:%fZ','now') FROM inbound",(c.account,))
        if c.db.execute("SELECT 1 FROM pending LIMIT 1").fetchone():
            c.index.merge(self.rev)
        self.session = None
        return {}
