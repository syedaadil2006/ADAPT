"""ADAPT storage: SQLite (WAL) with an append-only, HMAC-SHA256 hash-chained ingress vault,
canonical events, transformation lineage, dead-letter queue and the learned synonym registry."""
import contextlib
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
import uuid

GENESIS = "0" * 64

SCHEMA = """
CREATE TABLE IF NOT EXISTS raw_ingress_vault (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    record_id TEXT UNIQUE NOT NULL,
    received_at REAL NOT NULL,
    source TEXT NOT NULL,
    payload TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    previous_hash TEXT NOT NULL,
    chain_hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS vault_sha ON raw_ingress_vault(payload_sha256);
CREATE INDEX IF NOT EXISTS vault_sha ON raw_ingress_vault(payload_sha256);
CREATE TRIGGER IF NOT EXISTS vault_no_update BEFORE UPDATE ON raw_ingress_vault
BEGIN SELECT RAISE(ABORT, 'raw_ingress_vault is append-only'); END;
CREATE TRIGGER IF NOT EXISTS vault_no_delete BEFORE DELETE ON raw_ingress_vault
BEGIN SELECT RAISE(ABORT, 'raw_ingress_vault is append-only'); END;

CREATE TABLE IF NOT EXISTS canonical_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    record_id TEXT UNIQUE NOT NULL,
    timestamp TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    destination_ip TEXT,
    event_type TEXT NOT NULL,
    severity INTEGER,
    user_id TEXT,
    payload_size INTEGER,
    ingested_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS transformation_ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    record_id TEXT NOT NULL,
    tier TEXT NOT NULL,
    mappings TEXT NOT NULL,
    stripped_fields TEXT NOT NULL,
    threats TEXT NOT NULL,
    confidence REAL NOT NULL,
    latency_ms REAL NOT NULL,
    outcome TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS ledger_record ON transformation_ledger(record_id);

CREATE TABLE IF NOT EXISTS dead_letter_queue (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    record_id TEXT UNIQUE NOT NULL,
    reason TEXT NOT NULL,
    auditor_verdict TEXT,
    auditor_findings TEXT,
    status TEXT NOT NULL DEFAULT 'QUARANTINED',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS schema_registry (
    alias TEXT PRIMARY KEY,
    canonical TEXT NOT NULL,
    origin TEXT NOT NULL,
    confidence REAL NOT NULL,
    learned_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS threat_intel (
    indicator TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    malware TEXT,
    feed TEXT NOT NULL,
    first_seen TEXT,
    added_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS vault_meta (
    k TEXT PRIMARY KEY,
    v TEXT NOT NULL,
    tag TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS containment (
    principal TEXT PRIMARY KEY,
    until_ts REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS learned_attacks (
    fp TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    record_id TEXT NOT NULL,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS quorum_votes (
    alias TEXT NOT NULL,
    canonical TEXT NOT NULL,
    field TEXT NOT NULL,
    shape TEXT NOT NULL,
    records TEXT NOT NULL,
    PRIMARY KEY (alias, canonical)
);

CREATE TABLE IF NOT EXISTS intel_hits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    record_id TEXT NOT NULL,
    indicator TEXT NOT NULL,
    field TEXT NOT NULL,
    malware TEXT,
    feed TEXT,
    source TEXT,
    ts REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS api_keys (
    name TEXT PRIMARY KEY,
    key_sha256 TEXT UNIQUE NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('viewer','analyst','admin')),
    created_at REAL NOT NULL,
    revoked_at REAL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    request_id TEXT NOT NULL,
    principal TEXT,
    role TEXT,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    status INTEGER NOT NULL,
    client TEXT,
    latency_ms REAL NOT NULL
);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
"""


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _vault_key() -> bytes:
    """The chain is keyed: without this secret nobody can recompute a valid chain after editing the vault.
    Kept outside the database (env var, else a file beside the code) so a stolen or copied .db does not carry it."""
    env = os.getenv("SRDP_VAULT_KEY", "")
    if env:
        return env.encode()
    path = os.getenv("SRDP_VAULT_KEY_FILE") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "vault.key")
    try:
        with open(path, "x", encoding="ascii") as fh:  # first start only; never overwrites an existing key
            fh.write(secrets.token_hex(32))
    except FileExistsError:
        pass
    with open(path, encoding="ascii") as fh:
        return fh.read().strip().encode()


VAULT_KEY = _vault_key()


def chain_mac(prev: str, digest: str) -> str:
    return hmac.new(VAULT_KEY, (prev + digest).encode(), hashlib.sha256).hexdigest()


def serialize(payload) -> str:
    # Canonical JSON so the same payload always hashes the same.
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class Storage:
    def __init__(self, path: str = "srdp.db"):
        self.path = path
        self.conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        self._depth = 0  # transaction nesting: inner tx() blocks join the outer one
        with self.lock:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA synchronous=NORMAL")
            self.conn.execute("PRAGMA busy_timeout=5000")  # an external reader (backup, sqlite3 CLI) waits instead of failing
            self.conn.executescript(SCHEMA)
            for col in ("suggested_mapping", "agent_consensus_data"):  # additive migration for older databases
                try:
                    self.conn.execute(f"ALTER TABLE dead_letter_queue ADD COLUMN {col} TEXT")
                except sqlite3.OperationalError:
                    pass
            for col in ("suggested_mapping", "agent_consensus_data"):  # additive migration for older databases
                try:
                    self.conn.execute(f"ALTER TABLE dead_letter_queue ADD COLUMN {col} TEXT")
                except sqlite3.OperationalError:
                    pass

    def _q(self, sql, args=()):
        with self.lock:
            return [dict(r) for r in self.conn.execute(sql, args).fetchall()]

    def _x(self, sql, args=()):
        with self.lock:
            return self.conn.execute(sql, args)

    @contextlib.contextmanager
    def tx(self):
        """One write transaction (group commit). Nested calls join the outermost transaction."""
        with self.lock:
            if self._depth:
                self._depth += 1
                try:
                    yield
                finally:
                    self._depth -= 1
                return
            self.conn.execute("BEGIN IMMEDIATE")
            self._depth = 1
            try:
                yield
                self.conn.execute("COMMIT")
            except BaseException:
                self.conn.execute("ROLLBACK")
                raise
            finally:
                self._depth = 0

    # ---- Module 1: vault + Merkle chain -------------------------------------------------
    def vault_append(self, payload, source: str) -> dict:
        text = serialize(payload)
        digest = sha256(text)
        record_id = uuid.uuid4().hex
        with self.tx():
            dup = self.conn.execute(
                "SELECT record_id FROM raw_ingress_vault WHERE payload_sha256=? LIMIT 1", (digest,)).fetchone()
            if dup:  # replay protection: an identical payload is never executed twice
                return {"duplicate_of": dup[0], "payload_sha256": digest}
            row = self.conn.execute(
                "SELECT chain_hash FROM raw_ingress_vault ORDER BY seq DESC LIMIT 1").fetchone()
            prev = row[0] if row else GENESIS
            chain = chain_mac(prev, digest)
            self.conn.execute(
                "INSERT INTO raw_ingress_vault(record_id,received_at,source,payload,payload_sha256,previous_hash,chain_hash)"
                " VALUES (?,?,?,?,?,?,?)",
                (record_id, time.time(), source[:64], text, digest, prev, chain))
        return {"record_id": record_id, "payload_sha256": digest, "previous_hash": prev, "chain_hash": chain}

    def legacy_upto(self) -> int:
        """Sealed boundary of pre-HMAC records. A missing or forged seal means 0: those records then report TAMPERED."""
        rows = self._q("SELECT v, tag FROM vault_meta WHERE k='legacy_upto'")
        if rows and hmac.compare_digest(chain_mac("legacy_upto", rows[0]["v"]), rows[0]["tag"]):
            return int(rows[0]["v"])
        return 0

    def vault_register_legacy(self) -> int:
        """One-time upgrade of a pre-HMAC vault: seals the length of its unbroken plain SHA-256 prefix.
        Deliberately manual (never automatic on open), and refuses to run twice, so tampering can't be blessed later."""
        with self.tx():
            if self.conn.execute("SELECT 1 FROM vault_meta WHERE k='legacy_upto'").fetchone():
                raise ValueError("legacy boundary already registered")
            prev, n = GENESIS, 0
            for seq, digest, prev_hash, chain in self.conn.execute(
                    "SELECT seq, payload_sha256, previous_hash, chain_hash FROM raw_ingress_vault ORDER BY seq"):
                if prev_hash != prev or sha256(prev_hash + digest) != chain:
                    break
                n, prev = seq, chain
            self.conn.execute("INSERT INTO vault_meta(k,v,tag) VALUES ('legacy_upto',?,?)", (str(n), chain_mac("legacy_upto", str(n))))
        return n

    def vault_get(self, record_id: str):
        rows = self._q("SELECT * FROM raw_ingress_vault WHERE record_id=?", (record_id,))
        return rows[0] if rows else None

    def verify_chain(self) -> dict:
        started = time.perf_counter()
        # Records written before the HMAC upgrade carry a plain SHA-256 link. They are accepted only up to the sealed
        # legacy boundary (vault_register_legacy); every later link must be a valid HMAC, so there is no downgrade path.
        prev, checked, broken, legacy, upto = GENESIS, 0, [], 0, self.legacy_upto()
        with self.lock:
            cur = self.conn.execute(
                "SELECT seq, record_id, payload, payload_sha256, previous_hash, chain_hash FROM raw_ingress_vault ORDER BY seq")
            for seq, rid, payload, digest, prev_hash, chain in cur:
                checked += 1
                problems = []
                if sha256(payload) != digest:
                    problems.append("payload hash mismatch")
                if prev_hash != prev:
                    problems.append("broken previous_hash link")
                if hmac.compare_digest(chain_mac(prev_hash, digest), chain):
                    pass
                elif seq <= upto and sha256(prev_hash + digest) == chain:
                    legacy += 1
                else:
                    problems.append("chain hash mismatch")
                if problems:
                    broken.append({"seq": seq, "record_id": rid, "problems": problems})
                prev = chain
        return {"status": "TAMPERED" if broken else "SECURE", "records_checked": checked, "legacy_unkeyed": legacy,
                "head": prev, "broken": broken[:50], "verify_ms": round((time.perf_counter() - started) * 1000, 2)}

    # ---- canonical + lineage ------------------------------------------------------------
    def insert_canonical(self, record_id: str, row: dict):
        self._x("INSERT OR REPLACE INTO canonical_events(record_id,timestamp,source_ip,destination_ip,event_type,"
                "severity,user_id,payload_size,ingested_at) VALUES (?,?,?,?,?,?,?,?,?)",
                (record_id, row["timestamp"], row["source_ip"], row.get("destination_ip"), row["event_type"],
                 row.get("severity"), row.get("user_id"), row.get("payload_size"), time.time()))

    def insert_ledger(self, record_id, tier, mappings, stripped, threats, confidence, latency_ms, outcome):
        self._x("INSERT INTO transformation_ledger(record_id,tier,mappings,stripped_fields,threats,confidence,"
                "latency_ms,outcome,created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                (record_id, tier, json.dumps(mappings), json.dumps(stripped), json.dumps(threats),
                 round(confidence, 4), round(latency_ms, 4), outcome, time.time()))

    # ---- DLQ ----------------------------------------------------------------------------
    def dlq_put(self, record_id: str, reason: str):
        now = time.time()
        self._x("INSERT OR IGNORE INTO dead_letter_queue(record_id,reason,status,created_at,updated_at)"
                " VALUES (?,?,'QUARANTINED',?,?)", (record_id, reason, now, now))

    def dlq_update(self, record_id: str, status: str, verdict=None, findings=None):
        self._x("UPDATE dead_letter_queue SET status=?, auditor_verdict=COALESCE(?,auditor_verdict),"
                " auditor_findings=COALESCE(?,auditor_findings), updated_at=? WHERE record_id=?",
                (status, verdict, json.dumps(findings) if findings is not None else None, time.time(), record_id))

    def dlq_set_consensus(self, record_id: str, suggested_mapping: dict, consensus: dict):
        self._x("UPDATE dead_letter_queue SET suggested_mapping=?, agent_consensus_data=?, updated_at=? WHERE record_id=?",
                (json.dumps(suggested_mapping), json.dumps(consensus, default=str), time.time(), record_id))

    def dlq_set_consensus(self, record_id: str, suggested_mapping: dict, consensus: dict):
        self._x("UPDATE dead_letter_queue SET suggested_mapping=?, agent_consensus_data=?, updated_at=? WHERE record_id=?",
                (json.dumps(suggested_mapping), json.dumps(consensus, default=str), time.time(), record_id))

    def dlq_get(self, record_id: str):
        rows = self._q("SELECT * FROM dead_letter_queue WHERE record_id=?", (record_id,))
        return rows[0] if rows else None

    def dlq_list(self, status=None, limit=100):
        if status:
            return self._q("SELECT * FROM dead_letter_queue WHERE status=? ORDER BY id DESC LIMIT ?", (status, limit))
        return self._q("SELECT * FROM dead_letter_queue ORDER BY id DESC LIMIT ?", (limit,))

    # ---- synonym registry ---------------------------------------------------------------
    def registry_all(self):
        return self._q("SELECT * FROM schema_registry ORDER BY learned_at DESC")

    def registry_put(self, alias, canonical, origin, confidence):
        self._x("INSERT OR REPLACE INTO schema_registry(alias,canonical,origin,confidence,learned_at) VALUES (?,?,?,?,?)",
                (alias, canonical, origin, confidence, time.time()))

    # ---- API keys + audit -----------------------------------------------------------------
    def key_create(self, name, key_sha256, role):
        self._x("INSERT INTO api_keys(name,key_sha256,role,created_at) VALUES (?,?,?,?)", (name, key_sha256, role, time.time()))

    def key_lookup(self, key_sha256):
        rows = self._q("SELECT name, role FROM api_keys WHERE key_sha256=? AND revoked_at IS NULL", (key_sha256,))
        return rows[0] if rows else None

    def key_revoke(self, name) -> bool:
        return self._x("UPDATE api_keys SET revoked_at=? WHERE name=? AND revoked_at IS NULL", (time.time(), name)).rowcount == 1

    def key_list(self):
        return self._q("SELECT name, role, created_at, revoked_at FROM api_keys ORDER BY created_at")

    def audit_write(self, request_id, principal, role, method, path, status, client, latency_ms):
        self._x("INSERT INTO audit_log(ts,request_id,principal,role,method,path,status,client,latency_ms) VALUES (?,?,?,?,?,?,?,?,?)",
                (time.time(), request_id, principal, role, method, path[:256], status, client, round(latency_ms, 3)))

    def audit_list(self, limit=200):
        return self._q("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))

    def backup(self, dest: str) -> dict:
        """Consistent online copy (SQLite backup API): safe while the server is writing; the copy's chain verifies."""
        if os.path.abspath(dest) == os.path.abspath(self.path):
            raise ValueError("backup target is the live database")
        with self.lock:
            out = sqlite3.connect(dest)
            try:
                self.conn.backup(out)
            finally:
                out.close()
        return Storage(dest).verify_chain()

    EXPORTS = {  # bulk exports never include raw vault payloads (they may hold secrets the pipeline redacts)
        "canonical": "SELECT record_id, timestamp, source_ip, destination_ip, event_type, severity, user_id, payload_size, "
                     "ingested_at FROM canonical_events ORDER BY id DESC LIMIT ?",
        "intel_hits": "SELECT record_id, indicator, field, malware, feed, source, ts FROM intel_hits ORDER BY id DESC LIMIT ?",
        "ledger": "SELECT l.record_id, v.source, l.tier, l.outcome, l.confidence, l.latency_ms, l.threats, l.stripped_fields, "
                  "l.created_at FROM transformation_ledger l LEFT JOIN raw_ingress_vault v ON v.record_id=l.record_id "
                  "ORDER BY l.id DESC LIMIT ?",
        "dlq": "SELECT record_id, status, reason, auditor_verdict, suggested_mapping, created_at, updated_at "
               "FROM dead_letter_queue ORDER BY id DESC LIMIT ?",
    }

    def export_rows(self, table: str, limit: int) -> list:
        return self._q(self.EXPORTS[table], (limit,))

    # ---- threat intelligence (malware infrastructure) -------------------------------------
    def intel_upsert(self, rows):
        """rows: (indicator, kind, malware, feed, first_seen)."""
        now = time.time()
        with self.tx():
            self.conn.executemany("INSERT INTO threat_intel(indicator,kind,malware,feed,first_seen,added_at) VALUES (?,?,?,?,?,?) "
                                  "ON CONFLICT(indicator) DO UPDATE SET malware=excluded.malware, feed=excluded.feed",
                                  [(*r, now) for r in rows])

    def intel_all(self):
        return self._q("SELECT indicator, malware, feed FROM threat_intel")

    # ---- auto-containment: suspended API keys survive a restart ----
    def contain_put(self, principal, until_ts):
        self._x("INSERT OR REPLACE INTO containment(principal,until_ts) VALUES (?,?)", (principal, until_ts))

    def contain_drop(self, principal):
        self._x("DELETE FROM containment WHERE principal=?", (principal,))

    def contain_active(self, now) -> dict:
        self._x("DELETE FROM containment WHERE until_ts<=?", (now,))  # expired suspensions are forgotten
        return {r["principal"]: r["until_ts"] for r in self._q("SELECT principal, until_ts FROM containment")}

    # ---- known-attack memory: fingerprints of payloads the swarm confirmed as hostile ----
    def attack_learn(self, fp, kind, record_id) -> bool:
        return self._x("INSERT OR IGNORE INTO learned_attacks(fp,kind,record_id,created_at) VALUES (?,?,?,?)",
                       (fp, kind, record_id, time.time())).rowcount == 1

    def attacks_all(self) -> dict:
        return {r["fp"]: r["kind"] for r in self._q("SELECT fp, kind FROM learned_attacks")}

    # ---- anti-poisoning quorum votes (survive restarts so a half-reached quorum is not silently reset) ----
    def vote_put(self, alias, canonical, cand):
        self._x("INSERT OR REPLACE INTO quorum_votes(alias,canonical,field,shape,records) VALUES (?,?,?,?,?)",
                (alias, canonical, cand["field"], json.dumps(list(cand["shape"])), json.dumps(sorted(cand["records"]))))

    def vote_drop(self, alias, canonical):
        self._x("DELETE FROM quorum_votes WHERE alias=? AND canonical=?", (alias, canonical))

    def votes_all(self) -> dict:
        return {(r["alias"], r["canonical"]): {"field": r["field"], "shape": tuple(json.loads(r["shape"])),
                                               "records": set(json.loads(r["records"]))}
                for r in self._q("SELECT * FROM quorum_votes")}

    def intel_hit(self, record_id, indicator, field, malware, feed, source):
        self._x("INSERT INTO intel_hits(record_id,indicator,field,malware,feed,source,ts) VALUES (?,?,?,?,?,?,?)",
                (record_id, indicator, field, malware, feed, source, time.time()))

    def intel_hits(self, limit=100):
        return self._q("SELECT * FROM intel_hits ORDER BY id DESC LIMIT ?", (limit,))

    def intel_stats(self):
        return {"indicators": self._q("SELECT COUNT(*) n FROM threat_intel")[0]["n"],
                "by_feed": {r["feed"]: r["n"] for r in self._q("SELECT feed, COUNT(*) n FROM threat_intel GROUP BY feed")},
                "hits": self._q("SELECT COUNT(*) n FROM intel_hits")[0]["n"],
                "top_malware": self._q("SELECT malware, COUNT(*) n FROM intel_hits GROUP BY malware ORDER BY n DESC LIMIT 5")}

    def security_counts(self) -> dict:
        """Defensive counters for the telemetry endpoint (distinct records per class of attack)."""
        like = lambda *tags: " OR ".join(f"threats LIKE '%\"{t}:%'" for t in tags)
        one = lambda sql: self._q(sql)[0]["n"]
        return {
            "fast_path_count": one("SELECT COUNT(*) n FROM transformation_ledger WHERE outcome='CANONICAL' AND tier='T1-EXACT'"),
            "blocked_injections": one("SELECT COUNT(DISTINCT record_id) n FROM transformation_ledger WHERE "
                                      + like("prompt_injection", "ai_hijack", "sqli", "xss", "cmdi", "ssrf")),
            "blocked_mass_assignments": one("SELECT COUNT(DISTINCT record_id) n FROM transformation_ledger WHERE " + like("mass_assignment")),
            "ml_flow_attacks_flagged": one("SELECT COUNT(DISTINCT record_id) n FROM transformation_ledger WHERE " + like("ml_flow")),
            "known_attacks_blocked": one("SELECT COUNT(DISTINCT record_id) n FROM transformation_ledger WHERE " + like("learned_attack")),
            "structural_bombs_quarantined": one("SELECT COUNT(DISTINCT record_id) n FROM transformation_ledger WHERE " + like("structural_bomb")),
        }

    def ping(self) -> bool:
        return self._q("SELECT 1 AS n")[0]["n"] == 1

    # ---- read models for API / dashboard ------------------------------------------------
    def record_detail(self, record_id: str) -> dict:
        vault = self.vault_get(record_id)
        canon = self._q("SELECT * FROM canonical_events WHERE record_id=?", (record_id,))
        lineage = self._q("SELECT * FROM transformation_ledger WHERE record_id=? ORDER BY id", (record_id,))
        for row in lineage:
            for k in ("mappings", "stripped_fields", "threats"):
                row[k] = json.loads(row[k])
        dlq = self.dlq_get(record_id)
        return {"record_id": record_id,
                "raw": json.loads(vault["payload"]) if vault else None,
                "vault": {k: vault[k] for k in ("seq", "source", "received_at", "payload_sha256", "previous_hash", "chain_hash")} if vault else None,
                "lineage": lineage, "canonical": canon[0] if canon else None, "dlq": dlq}

    def recent_ledger(self, limit=50):
        rows = self._q("SELECT l.*, v.source FROM transformation_ledger l LEFT JOIN raw_ingress_vault v"
                       " ON v.record_id=l.record_id ORDER BY l.id DESC LIMIT ?", (limit,))
        for row in rows:
            for k in ("mappings", "stripped_fields", "threats"):
                row[k] = json.loads(row[k])
        return rows

    def metrics(self) -> dict:
        one = lambda sql, a=(): self._q(sql, a)[0]["n"]
        return {
            "total_ingested": one("SELECT COUNT(*) n FROM raw_ingress_vault"),
            "canonical_events": one("SELECT COUNT(*) n FROM canonical_events"),
            "auto_healed_drifts": one("SELECT COUNT(*) n FROM transformation_ledger WHERE outcome IN ('CANONICAL','REPLAYED') AND tier!='T1-EXACT'"),
            "replayed_from_dlq": one("SELECT COUNT(*) n FROM transformation_ledger WHERE outcome='REPLAYED'"),
            "attacks_blocked": one("SELECT COUNT(DISTINCT record_id) n FROM transformation_ledger WHERE threats!='[]'"),
            "dlq_quarantined": one("SELECT COUNT(*) n FROM dead_letter_queue WHERE status='QUARANTINED'"),
            "dlq_blocked": one("SELECT COUNT(*) n FROM dead_letter_queue WHERE status='BLOCKED_ADVERSARIAL'"),
            "dlq_human_review": one("SELECT COUNT(*) n FROM dead_letter_queue WHERE status='PENDING_HUMAN_REVIEW'"),
            "duplicates_blocked": one("SELECT COUNT(*) n FROM transformation_ledger WHERE outcome='DUPLICATE'"),
            "dlq_human_review": one("SELECT COUNT(*) n FROM dead_letter_queue WHERE status='PENDING_HUMAN_REVIEW'"),
            "duplicates_blocked": one("SELECT COUNT(*) n FROM transformation_ledger WHERE outcome='DUPLICATE'"),
            "avg_latency_ms": round(self._q("SELECT COALESCE(AVG(latency_ms),0) n FROM (SELECT latency_ms FROM transformation_ledger WHERE outcome!='DUPLICATE' ORDER BY id DESC LIMIT 1000)")[0]["n"], 4),
            "learned_synonyms": one("SELECT COUNT(*) n FROM schema_registry"),
            "intel_hits": one("SELECT COUNT(*) n FROM intel_hits"),
            "intel_indicators": one("SELECT COUNT(*) n FROM threat_intel"),
            "ingest_last_10s": one("SELECT COUNT(*) n FROM raw_ingress_vault WHERE received_at > ?", (time.time() - 10,)),
        }
