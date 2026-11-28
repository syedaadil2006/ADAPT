"""ADAPT FastAPI gateway: ingestion, Merkle vault verification, agentic healing, schema learning,
purple-team chaos injection, live streaming control, n8n SOAR webhooks and the Command Center UI.

Run:   python server.py                      (or: uvicorn server:app --port 8000)
Keys:  python server.py create-key NAME ROLE  (ROLE = viewer | analyst | admin)
       python server.py revoke-key NAME
       python server.py list-keys
Ops:   python server.py backup FILE          (consistent online copy; verifies the copy's hash chain)
       python server.py intel-refresh        (download Feodo C2 + URLhaus malware hosts into the intel table)
"""
import asyncio
import collections
import contextlib
import csv
import io
import json
import logging
import os
import sys
import time
import uuid

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

import real_data_streamer as rds
import receivers as rcv
from agent_swarm import TriClusterSwarm
from auth import ROLES, create_key, ensure_bootstrap_admin, require
from dashboard import DASHBOARD_HTML
from pipeline_engine import CANONICAL, SchemaEngine
from storage import Storage

DB_PATH = os.getenv("SRDP_DB", "srdp.db")
N8N_WEBHOOK_URL = os.getenv("SRDP_N8N_WEBHOOK_URL", "")
AUTO_REMEDIATE = os.getenv("SRDP_AUTO_REMEDIATE", "1") != "0"  # slow path: swarm investigates every quarantined record  # outbound SOAR alerts (e.g. http://localhost:5678/webhook/srdp-alert)
MAX_BODY = int(os.getenv("SRDP_MAX_BODY", str(64 * 1024)))  # refused before the body is read or parsed


class Perimeter:
    """Zero-dependency per-client-IP token bucket with a temporary ban list. Failed authentication costs extra tokens,
    so key brute-forcing is throttled much sooner than ordinary traffic."""

    def __init__(self):
        self.rate = float(os.getenv("SRDP_RATE_LIMIT", "600"))  # requests per window per IP (dashboard ~5/s, CLI stream <=50/s)
        self.window = float(os.getenv("SRDP_RATE_WINDOW", "10"))
        self.ban_after = int(os.getenv("SRDP_BAN_AFTER", "30"))  # throttles within 60 s that turn into a ban
        self.ban_seconds = int(os.getenv("SRDP_BAN_SECONDS", "300"))
        self.auth_fail_cost = float(os.getenv("SRDP_AUTH_FAIL_COST", "10"))
        self.buckets, self.strikes, self.banned, self.last_event = {}, {}, {}, {}
        self.throttled = self.bans = 0

    def check(self, ip: str):
        """None to allow, or (reason, retry_after_seconds)."""
        now = time.monotonic()
        until = self.banned.get(ip)
        if until and until > now:
            self.throttled += 1
            return "client temporarily banned for flooding", int(until - now) + 1
        if len(self.buckets) > 50000:  # bound memory under many-source floods
            self.buckets = {k: v for k, v in self.buckets.items() if now - v[1] < self.window}
        tokens, last = self.buckets.get(ip, (self.rate, now))
        tokens = min(self.rate, tokens + (now - last) * self.rate / self.window)
        if tokens >= 1:
            self.buckets[ip] = [tokens - 1, now]
            return None
        self.buckets[ip] = [tokens, now]
        self.throttled += 1
        strikes = self.strikes.setdefault(ip, collections.deque(maxlen=self.ban_after))
        strikes.append(now)
        if len(strikes) == self.ban_after and now - strikes[0] < 60:
            self.banned[ip] = now + self.ban_seconds
            self.bans += 1
            strikes.clear()
            return "client temporarily banned for flooding", self.ban_seconds
        return "rate limit exceeded", max(1, int((1 - tokens) * self.window / self.rate) + 1)

    def penalize(self, ip: str):
        if ip in self.buckets:
            self.buckets[ip][0] -= self.auth_fail_cost

    def active_bans(self) -> int:
        now = time.monotonic()
        return sum(1 for u in self.banned.values() if u > now)


PERIMETER = Perimeter()


class Containment:
    """Suspends the API key that keeps sending attacks. Keyed on the credential, not the IP: on one machine the
    attacker and the analyst's dashboard share 127.0.0.1, and banning the address would lock the defender out too.
    Only the data plane (ingest) is suspended, so an admin can still see and lift the suspension.
    Suspensions are saved in the database with a wall-clock end time, so a restart is never a free pass.
    shortcut: the strike count inside the 60 s window is in memory only; persist it if restarts become frequent."""

    def __init__(self, storage):
        self.storage = storage
        self.after = int(os.getenv("SRDP_CONTAIN_AFTER", "5"))  # hostile records within the window that trigger it
        self.window = float(os.getenv("SRDP_CONTAIN_WINDOW", "60"))
        self.seconds = int(os.getenv("SRDP_CONTAIN_SECONDS", "300"))
        self.strikes, self.total = {}, 0
        self.suspended = storage.contain_active(time.time())  # who -> wall-clock end, reloaded after a restart

    def left(self, who) -> int:
        until = self.suspended.get(who)
        return int(until - time.time()) + 1 if until and until > time.time() else 0

    def record(self, who, hostile: int) -> bool:
        """Counts hostile records for a key; True when this call suspends it."""
        now = time.monotonic()
        hits = [t for t in self.strikes.get(who, []) if now - t < self.window] + [now] * hostile
        self.strikes[who] = hits[-self.after:]
        if len(hits) >= self.after and not self.left(who):
            self.suspended[who] = time.time() + self.seconds
            self.storage.contain_put(who, self.suspended[who])
            self.strikes[who] = []
            self.total += 1
            return True
        return False

    def release(self, who) -> bool:
        self.strikes.pop(who, None)
        self.storage.contain_drop(who)
        return self.suspended.pop(who, None) is not None

    def active(self) -> list:
        return sorted(w for w in self.suspended if self.left(w))



def _hostile(res: dict) -> bool:
    """An attack attempt: any threat except an ML flow flag (a statistical guess never counts against a sender)."""
    return any(not t.startswith("ml_flow") for t in res.get("threats") or [])
PROBE_PATHS = ("/health", "/ready")
MAX_BATCH = 500
MAX_INFLIGHT = int(os.getenv("SRDP_MAX_INFLIGHT", "256"))  # load shedding: beyond this, ingest answers 503 + Retry-After
LAT_BUCKETS = (0.5, 1, 2, 5, 10, 25, 50, 100, 250, 1000)
PROM = {"records": collections.Counter(), "http": collections.Counter(), "ingest_requests": 0, "shed": 0, "inflight": 0,
        "lat_buckets": [0] * len(LAT_BUCKETS), "lat_sum": 0.0, "lat_count": 0, "intel_hits": 0, "oversize": 0, "schema_drifts": 0, "contained_rejects": 0,
        "unparseable_bombs": 0}
VERSION = "1.1.0"


class JsonFormatter(logging.Formatter):
    def format(self, rec):
        out = {"ts": round(rec.created, 3), "level": rec.levelname, "logger": rec.name, "msg": rec.getMessage()}
        out.update(getattr(rec, "fields", {}))
        return json.dumps(out)


_handler = logging.StreamHandler()
_handler.setFormatter(JsonFormatter())
log = logging.getLogger("srdp")
log.addHandler(_handler)
log.setLevel(os.getenv("SRDP_LOG_LEVEL", "INFO"))
log.propagate = False

storage = Storage(DB_PATH)
CONTAIN = Containment(storage)
engine = SchemaEngine(storage)
healer = TriClusterSwarm(storage, engine, mode=os.getenv("SRDP_SWARM_MODE", "auto"))
STARTED = time.time()
swarm_queue: asyncio.Queue | None = None
@contextlib.asynccontextmanager
async def lifespan(_app):
    global swarm_queue
    loop = asyncio.get_running_loop()
    healer.dispatch = lambda card: loop.call_soon_threadsafe(notify, card)  # swarm runs in worker threads
    swarm_queue = asyncio.Queue(1000)
    swarm_task = loop.create_task(_swarm_worker())
    cfg = rcv.from_env()
    await receivers.start(**cfg)
    if cfg["syslog_port"] or cfg["tail_paths"]:
        log.info("receivers started", extra={"fields": {"syslog": receivers.state["syslog"], "tail": cfg["tail_paths"]}})
    yield
    streamer.stop()
    await receivers.stop()
    swarm_task.cancel()


# Recon blinding: no public schema or docs UI; admins fetch the schema from /api/v1/openapi.json with their key.
app = FastAPI(title="ADAPT", description="Adversarial Defense & Adaptive Pipeline Telemetry", version=VERSION, lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.state.storage = storage
_bg_tasks = set()

viewer, analyst, admin = (Depends(require(r)) for r in ("viewer", "analyst", "admin"))

if len(sys.argv) < 2 or sys.argv[1] not in ("create-key", "revoke-key", "list-keys", "backup", "intel-refresh", "vault-upgrade"):
    _boot = ensure_bootstrap_admin(storage, os.getenv("SRDP_BOOTSTRAP_ADMIN_KEY", ""))
    if _boot and not os.getenv("SRDP_BOOTSTRAP_ADMIN_KEY"):
        # shown once; only the hash is stored
        print(f"\n*** ADAPT first start: admin API key (store it now, it is not shown again):\n    {_boot}\n", flush=True)


# ---------------- middleware: request id, security headers, audit -----------------------------
CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
       "font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")


@app.middleware("http")
async def gateway(request: Request, call_next):
    rid = request.headers.get("x-request-id", "")[:64] or uuid.uuid4().hex
    started = time.perf_counter()
    ip = request.client.host if request.client else "unknown"
    verdict = None if request.url.path in PROBE_PATHS else PERIMETER.check(ip)
    cl = request.headers.get("content-length", "")
    try:
        if verdict:
            response = JSONResponse({"detail": verdict[0]}, 429, headers={"Retry-After": str(verdict[1])})
            if time.monotonic() - PERIMETER.last_event.get(ip, 0) > 5:  # one timeline event per client per 5 s
                PERIMETER.last_event[ip] = time.monotonic()
                healer.events.append({"ts": time.time(), "agent": "GW", "callsign": "PERIMETER", "kind": "THROTTLED",
                                      "text": f"{verdict[0]} ({ip})", "record_id": ""})
                notify({"event": "PERIMETER_THROTTLED", "client": ip, "reason": verdict[0]})
        elif cl.isdigit() and int(cl) > MAX_BODY:  # any endpoint: refuse before a single byte of body is read
            PROM["oversize"] += 1
            response = JSONResponse({"detail": f"payload exceeds {MAX_BODY} bytes"}, 413)
        else:
            response = await call_next(request)
        status = response.status_code
    except Exception:
        log.exception("unhandled error", extra={"fields": {"request_id": rid, "path": request.url.path}})
        response, status = JSONResponse({"detail": "internal error", "request_id": rid}, 500), 500
    ms = (time.perf_counter() - started) * 1000
    response.headers.update({"X-Request-ID": rid, "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
                             "Referrer-Policy": "no-referrer", "Content-Security-Policy": CSP,
                             "Cache-Control": "no-store"})
    if status == 401:
        PERIMETER.penalize(ip)  # failed keys drain the bucket faster: brute force gets throttled, then banned
    p = getattr(request.state, "principal", None) or {}
    data_plane = request.url.path == "/api/v1/ingest"
    PROM["http"][(request.method, status)] += 1
    if data_plane:
        PROM["lat_sum"] += ms
        PROM["lat_count"] += 1
        for i, le in enumerate(LAT_BUCKETS):
            if ms <= le:
                PROM["lat_buckets"][i] += 1
    # Audit every control-plane change and every denial or failure. Successful ingests are already recorded,
    # record by record, in the hash-chained vault, so auditing them again would only double the write cost.
    exporting = request.url.path.startswith(("/api/v1/export/", "/api/v1/reports/"))  # bulk reads are audited
    quiet = (request.method == "GET" or data_plane) and status < 400 and not exporting
    if (not quiet or status in (401, 403)) and status != 429:  # throttles are counted, never written: no audit-table flooding
        await run_in_threadpool(storage.audit_write, rid, p.get("name"), p.get("role"), request.method,
                                request.url.path, status, request.client.host if request.client else None, ms)
    log.log(logging.DEBUG if quiet else logging.INFO, "request",
            extra={"fields": {"request_id": rid, "method": request.method, "path": request.url.path, "status": status,
                              "ms": round(ms, 2), "principal": p.get("name")}})
    return response


# ---------------- n8n outbound notifications ------------------------------------------------
async def _post_n8n(event: dict):
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            await client.post(N8N_WEBHOOK_URL, json=event)
    except httpx.HTTPError:
        pass  # SOAR is best-effort; ingestion must never fail because n8n is down


def notify(event: dict):
    if N8N_WEBHOOK_URL:
        task = asyncio.get_running_loop().create_task(_post_n8n(event))
        _bg_tasks.add(task)
        task.add_done_callback(_bg_tasks.discard)


def _notify_result(res: dict, source: str):
    if res["outcome"] == "QUARANTINED":
        notify({"event": "dlq_quarantine", "record_id": res["record_id"], "reason": res["reason"], "source": source,
                "heal_url": f"/api/v1/agent/investigate-and-heal/{res['record_id']}"})
    elif res["threats"]:
        notify({"event": "attack_stripped", "record_id": res["record_id"], "threats": res["threats"], "source": source})


async def _swarm_worker():
    """Out-of-band slow path: never blocks ingestion; one record at a time (the swarm holds its own lock)."""
    while True:
        rid = await swarm_queue.get()
        try:
            res = await run_in_threadpool(healer.investigate_and_heal, rid)
            if res.get("status") == "BLOCKED_ADVERSARIAL":
                notify({"event": "adversarial_blocked", "record_id": rid,
                        "findings": res.get("audit", {}).get("findings", [])})
        except Exception:
            log.exception("swarm remediation failed", extra={"fields": {"record_id": rid}})


def _after_ingest(res: dict, source: str) -> dict:
    PROM["records"][res["outcome"]] += 1
    if res.get("intel"):  # contact with known malware infrastructure: tell SOAR so a firewall/EDR can block it
        PROM["intel_hits"] += len(res["intel"])
        notify({"event": "threat_intel_match", "record_id": res["record_id"], "source": source, "matches": res["intel"],
                "canonical": res["canonical"]})
    _notify_result(res, source)
    if res.get("drift"):  # a known source changed its field layout
        d = res["drift"]
        PROM["schema_drifts"] += 1
        change = ", ".join([f"+{f}" for f in d["added"][:4]] + [f"-{f}" for f in d["removed"][:4]])
        healer.events.append({"ts": time.time(), "agent": "1A", "callsign": "LEX", "kind": "DRIFT",
                              "text": f"schema drift on {d['source']}: {change}", "record_id": res["record_id"]})
        notify({"event": "schema_drift", "record_id": res["record_id"], **d})
    if res["outcome"] == "QUARANTINED" and res.get("tier") != "T0-LEARNED" and AUTO_REMEDIATE and swarm_queue is not None:
        try:
            swarm_queue.put_nowait(res["record_id"])
            res["swarm"] = "queued"
        except asyncio.QueueFull:
            res["swarm"] = "backlog full; run /api/v1/agent/heal-all"
    return res


async def ingest_one(record, source: str) -> dict:
    return _after_ingest(await run_in_threadpool(engine.ingest, record, source), source)


streamer = rds.Streamer(ingest_one)
receivers = rcv.Receivers(ingest_one)


# ---------------- ingestion + vault -----------------------------------------------------------
@app.post("/api/v1/ingest", dependencies=[analyst])
async def ingest(request: Request, x_source: str = Header("api", max_length=64)):
    who = (getattr(request.state, "principal", None) or {}).get("name")
    left = CONTAIN.left(who)
    if left:  # this credential was contained after repeated attacks
        PROM["contained_rejects"] += 1
        raise HTTPException(403, f"credential suspended for {left}s after repeated attacks from this API key",
                            headers={"Retry-After": str(left)})
    body = bytearray()
    async for chunk in request.stream():  # capped read: chunked uploads without Content-Length are bounded too
        body += chunk
        if len(body) > MAX_BODY:
            PROM["oversize"] += 1
            raise HTTPException(413, f"payload exceeds {MAX_BODY} bytes")
    try:
        data = json.loads(body)
    except RecursionError:  # e.g. 30,000 nested brackets: rejected instead of crashing the parser with a 500
        PROM["unparseable_bombs"] += 1
        raise HTTPException(422, "STRUCTURAL_BOMB_DETECTED: nesting too deep to parse")
    except ValueError:
        raise HTTPException(400, "body must be JSON")
    records = data if isinstance(data, list) else [data]
    if not records or len(records) > MAX_BATCH or not all(isinstance(r, dict) for r in records):
        raise HTTPException(422, f"body must be a JSON object or a list of 1-{MAX_BATCH} objects")
    if PROM["inflight"] >= MAX_INFLIGHT:  # shed load early instead of building an unbounded backlog
        PROM["shed"] += 1
        raise HTTPException(503, "ingest overloaded, retry shortly", headers={"Retry-After": "1"})
    PROM["inflight"] += 1
    PROM["ingest_requests"] += 1
    try:
        raw = await run_in_threadpool(engine.ingest_many, records, x_source)  # one transaction for the batch
    finally:
        PROM["inflight"] -= 1
    results = [_after_ingest(r, x_source) for r in raw]
    hostile = sum(_hostile(r) for r in results)
    if who and hostile and CONTAIN.record(who, hostile):
        healer.events.append({"ts": time.time(), "agent": "3D", "callsign": "HERALD", "kind": "CONTAINED",
                              "text": f"API key '{who}' suspended for {CONTAIN.seconds}s after {CONTAIN.after} attacks",
                              "record_id": ""})
        notify({"event": "attacker_contained", "principal": who, "seconds": CONTAIN.seconds, "source": x_source})
    return results[0] if isinstance(data, dict) else {"count": len(results), "results": results}


class ReleaseRequest(BaseModel):
    principal: str = Field(..., min_length=1, max_length=64)


@app.post("/api/v1/containment/release", dependencies=[admin])
async def containment_release(req: ReleaseRequest):
    """Lift an automatic suspension early (an admin decided the key was not compromised)."""
    return {"principal": req.principal, "released": CONTAIN.release(req.principal), "still_suspended": CONTAIN.active()}


@app.get("/api/v1/vault/verify-chain", dependencies=[viewer])
async def verify_chain():
    return await run_in_threadpool(storage.verify_chain)


@app.get("/api/v1/metrics", dependencies=[viewer])
async def metrics():
    return {**await run_in_threadpool(storage.metrics), "stream": streamer.state, "receivers": receivers.state}


@app.get("/api/v1/ledger", dependencies=[viewer])
async def ledger(limit: int = 50):
    return await run_in_threadpool(storage.recent_ledger, max(1, min(limit, 500)))


@app.get("/api/v1/dlq/pending", dependencies=[viewer])
async def dlq_pending(limit: int = 100):
    """Quarantined and human-review records with the swarm's suggested mapping and consensus report."""
    rows = await run_in_threadpool(lambda: storage.dlq_list("PENDING_HUMAN_REVIEW", max(1, min(limit, 1000))) +
                                   storage.dlq_list("QUARANTINED", max(1, min(limit, 1000))))
    for r in rows:
        for k in ("suggested_mapping", "agent_consensus_data", "auditor_findings"):
            r[k] = json.loads(r[k]) if r.get(k) else None
    return rows


@app.get("/api/v1/dlq", dependencies=[viewer])
async def dlq(status: str | None = None, limit: int = 100):
    return await run_in_threadpool(storage.dlq_list, status, max(1, min(limit, 1000)))


@app.get("/api/v1/records/{record_id}", dependencies=[viewer])
async def record(record_id: str):
    detail = await run_in_threadpool(storage.record_detail, record_id)
    if detail["raw"] is None:
        raise HTTPException(404, "unknown record_id")
    return detail


# ---------------- agentic healing + schema learning ------------------------------------------
@app.post("/api/v1/agent/remediate/{record_id}", dependencies=[analyst])
@app.post("/api/v1/agent/investigate-and-heal/{record_id}", dependencies=[analyst])
async def investigate_and_heal(record_id: str):
    try:
        res = await run_in_threadpool(healer.investigate_and_heal, record_id)
    except KeyError:
        raise HTTPException(404, "record not in dead_letter_queue")
    if res["status"] == "BLOCKED_ADVERSARIAL":
        notify({"event": "adversarial_blocked", "record_id": record_id, "findings": res.get("audit", {}).get("findings", [])})
    return res


@app.get("/api/v1/swarm/state", dependencies=[viewer])
async def swarm_state(events: int = 60):
    """Agents, autonomy mode, counters, conviction and the recent decision timeline for the command center."""
    return {**healer.snapshot(max(1, min(events, 300))), "uptime_s": round(time.time() - STARTED),
            "llm": "advisor" if os.getenv("SRDP_DISABLE_LLM") != "1" else "disabled"}


class ModeRequest(BaseModel):
    mode: str = Field(..., description="auto | gated")


@app.post("/api/v1/swarm/mode", dependencies=[admin])
async def swarm_mode(req: ModeRequest):
    try:
        healer.set_mode(req.mode)
    except ValueError as e:
        raise HTTPException(422, str(e))
    notify({"event": "swarm_mode_changed", "mode": healer.mode})
    return {"mode": healer.mode}


class ReviewRequest(BaseModel):
    action: str = Field(..., description="approve | defer | reject")


@app.post("/api/v1/review/{record_id}")
async def review(record_id: str, req: ReviewRequest, principal: dict = admin):
    """The execution gate. Approving executes the swarm's proposed patch and replays the DLQ."""
    try:
        res = await run_in_threadpool(healer.human_decision, record_id, req.action, principal["name"])
    except KeyError:
        raise HTTPException(404, "record not in dead_letter_queue")
    except ValueError as e:
        raise HTTPException(409 if "awaiting review" in str(e) else 422, str(e))
    notify({"event": "human_decision", "actor": principal["name"], **{k: res[k] for k in ("record_id", "action", "status")}})
    return res


@app.post("/api/v1/agent/heal-all", dependencies=[analyst])
async def heal_all():
    res = await run_in_threadpool(healer.heal_all)
    notify({"event": "heal_cycle_complete", **res})
    return res


class LearnRequest(BaseModel):
    mappings: dict[str, str] = Field(..., description="alias -> canonical field", max_length=50)


@app.post("/api/v1/schema/learn-and-replay", dependencies=[admin])
async def learn_and_replay(req: LearnRequest):
    bad = {k: v for k, v in req.mappings.items() if v not in CANONICAL}
    if bad:
        raise HTTPException(422, f"canonical targets must be one of {CANONICAL}: {bad}")
    return await run_in_threadpool(healer.learn_and_replay, req.mappings, "api")


@app.get("/api/v1/schema/registry", dependencies=[viewer])
async def registry():
    return {"canonical_schema": CANONICAL, "learned": await run_in_threadpool(storage.registry_all)}


# ---------------- purple-team chaos + live streaming -----------------------------------------
class InjectRequest(BaseModel):
    kind: str = Field(..., description="clean | zeek_native | " + " | ".join(rds.CHAOS_KINDS))


@app.post("/api/v1/chaos/inject", dependencies=[analyst])
async def chaos_inject(req: InjectRequest):
    if req.kind == "clean":
        record = rds.canonical_event()
    elif req.kind == "zeek_native":
        record = rds.zeek_conn()
    elif req.kind in rds.CHAOS_KINDS:
        record = rds.mutate(rds.canonical_event(), req.kind)
    else:
        raise HTTPException(422, "unknown kind")
    return await ingest_one(record, f"purple-team:{req.kind}")


class StreamRequest(BaseModel):
    mode: str = "dataset"
    rate: float = Field(5, ge=1, le=50)
    chaos_rate: float = Field(0.0, ge=0, le=1)
    chaos_kinds: list[str] = list(rds.CHAOS_KINDS)


@app.post("/api/v1/stream/start", dependencies=[analyst])
async def stream_start(req: StreamRequest):
    try:
        streamer.start(req.mode, req.rate, req.chaos_rate, req.chaos_kinds)
    except (ValueError, FileNotFoundError) as e:
        raise HTTPException(422, str(e))
    return streamer.state


@app.post("/api/v1/stream/stop", dependencies=[analyst])
async def stream_stop():
    streamer.stop()
    return streamer.state


# ---------------- n8n inbound SOAR webhook -----------------------------------------------------
class N8nCommand(BaseModel):
    action: str = Field(..., description="heal | heal_all | verify_chain | learn | review | stream_stop | metrics")
    record_id: str | None = None
    decision: str | None = None  # for action=review: approve | defer | reject
    mappings: dict[str, str] | None = None


@app.post("/api/v1/webhooks/n8n")
async def n8n_webhook(cmd: N8nCommand, principal: dict = admin):
    if cmd.action == "heal" and cmd.record_id:
        return await investigate_and_heal(cmd.record_id)
    if cmd.action == "heal_all":
        return await heal_all()
    if cmd.action == "verify_chain":
        return await verify_chain()
    if cmd.action == "learn" and cmd.mappings:
        return await learn_and_replay(LearnRequest(mappings=cmd.mappings))
    if cmd.action == "review" and cmd.record_id and cmd.decision:
        return await review(cmd.record_id, ReviewRequest(action=cmd.decision), principal)
    if cmd.action == "stream_stop":
        return await stream_stop()
    if cmd.action == "metrics":
        return await metrics()
    raise HTTPException(422, "unsupported action or missing arguments")


# ---------------- identity + audit ------------------------------------------------------------
@app.get("/api/v1/whoami")
async def whoami(principal: dict = viewer):
    return principal


@app.get("/api/v1/audit", dependencies=[admin])
async def audit(limit: int = 200):
    return await run_in_threadpool(storage.audit_list, max(1, min(limit, 2000)))


@app.get("/api/v1/keys", dependencies=[admin])
async def keys():
    return await run_in_threadpool(storage.key_list)


# ---------------- Command Center + probes -----------------------------------------------------
@app.get("/", response_class=HTMLResponse)
async def dashboard():
    return DASHBOARD_HTML  # static shell only; every data call needs an API key


# ---------------- threat intelligence --------------------------------------------------------
@app.post("/api/v1/intel/refresh", dependencies=[admin])
async def intel_refresh():
    try:
        rows = await run_in_threadpool(rds.fetch_intel)
    except httpx.HTTPError as e:
        raise HTTPException(502, f"intel feeds unreachable: {type(e).__name__}")
    loaded = await run_in_threadpool(engine.add_intel, rows)
    stats = await run_in_threadpool(storage.intel_stats)
    notify({"event": "intel_refreshed", "indicators": stats["indicators"]})
    return {"fetched": len(rows), "loaded": loaded, "excluded_shared_platforms_or_invalid": len(rows) - loaded, **stats}


@app.get("/api/v1/intel/hits", dependencies=[viewer])
async def intel_hits(limit: int = 100):
    return await run_in_threadpool(storage.intel_hits, max(1, min(limit, 1000)))


@app.get("/api/v1/intel/stats", dependencies=[viewer])
async def intel_stats():
    return await run_in_threadpool(storage.intel_stats)


# ---------------- reports + exports ------------------------------------------------------------
@app.get("/api/v1/export/{table}.csv", dependencies=[viewer], response_class=PlainTextResponse)
async def export_csv(table: str, limit: int = 10000):
    if table not in storage.EXPORTS:
        raise HTTPException(404, f"exportable tables: {sorted(storage.EXPORTS)}")
    rows = await run_in_threadpool(storage.export_rows, table, max(1, min(limit, 100000)))
    buf = io.StringIO()
    if rows:
        w = csv.DictWriter(buf, fieldnames=list(rows[0]))
        w.writeheader()
        # neutralise spreadsheet formula injection: attacker-controlled cells must not start with = + - @
        w.writerows({k: ("'" + v if isinstance(v, str) and v[:1] in "=+-@" else v) for k, v in r.items()} for r in rows)
    return PlainTextResponse(buf.getvalue(), media_type="text/csv",
                             headers={"Content-Disposition": f'attachment; filename="adapt-{table}.csv"'})


@app.get("/api/v1/reports/summary", dependencies=[viewer])
async def report_summary(format: str = "json"):
    m = await run_in_threadpool(storage.metrics)
    chain = await run_in_threadpool(storage.verify_chain)
    sw = healer.snapshot(300)
    blocked = await run_in_threadpool(storage.dlq_list, "BLOCKED_ADVERSARIAL", 10)
    pending = await run_in_threadpool(storage.dlq_list, "PENDING_HUMAN_REVIEW", 10)
    learned = await run_in_threadpool(storage.registry_all)
    rep = {"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "version": VERSION, "metrics": m,
           "vault": {k: chain[k] for k in ("status", "records_checked", "head")}, "swarm_mode": sw["mode"],
           "swarm_counters": sw["counters"], "conviction": sw["conviction"],
           "recent_blocked": [{k: r[k] for k in ("record_id", "reason")} for r in blocked],
           "awaiting_review": [{k: r[k] for k in ("record_id", "reason")} for r in pending],
           "learned_synonyms": [{k: r[k] for k in ("alias", "canonical", "origin", "confidence")} for r in learned]}
    if format != "md":
        return rep
    c = rep["swarm_counters"]
    lines = [f"# ADAPT operations report", "", f"Generated {rep['generated_at']} (ADAPT {VERSION})", "",
             "## Health", "", "| Measure | Value |", "|---|---|",
             f"| Vault hash chain | **{rep['vault']['status']}** over {rep['vault']['records_checked']:,} records |",
             f"| Records ingested | {m['total_ingested']:,} |", f"| Canonical events | {m['canonical_events']:,} |",
             f"| Auto-healed drifts | {m['auto_healed_drifts']:,} |", f"| Attacks blocked | {m['attacks_blocked']:,} |",
             f"| Duplicates refused | {m['duplicates_blocked']:,} |",
             f"| DLQ open | {m['dlq_quarantined']} quarantined, {m['dlq_human_review']} awaiting review |",
             f"| Avg processing latency | {m['avg_latency_ms']} ms |", f"| Learned synonyms | {m['learned_synonyms']} |",
             f"| Malware-infrastructure hits | {m['intel_hits']:,} (against {m['intel_indicators']:,} indicators) |", "",
             "## Swarm", "", f"Mode **{rep['swarm_mode'].upper()}** · conviction {rep['conviction']} · decisions {c['decisions']} · "
             f"auto-executed {c['auto_executed']} · human-approved {c['human_approved']} · rejected {c['human_rejected']} · "
             f"blocked {c['blocked']}", "", "## Recently blocked attacks", ""]
    lines += [f"- `{r['record_id'][:12]}` {r['reason']}" for r in rep["recent_blocked"]] or ["- none"]
    hits = await run_in_threadpool(storage.intel_hits, 10)
    lines += ["", "## Contact with known malware infrastructure", ""]
    lines += [f"- `{h['record_id'][:12]}` {h['field']} **{h['indicator']}** ({h['malware']}, {h['feed']}) via {h['source']}"
              for h in hits] or ["- none"]
    lines += ["", "## Awaiting human review", ""]
    lines += [f"- `{r['record_id'][:12]}` {r['reason']}" for r in rep["awaiting_review"]] or ["- none"]
    lines += ["", "## Learned field names", "", "| Alias | Canonical | Taught by | Confidence |", "|---|---|---|---|"]
    lines += [f"| {r['alias']} | {r['canonical']} | {r['origin']} | {r['confidence']:.2f} |" for r in rep["learned_synonyms"]]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown",
                             headers={"Content-Disposition": 'attachment; filename="adapt-report.md"'})


@app.get("/metrics", dependencies=[viewer], response_class=PlainTextResponse)
async def prometheus():
    """Prometheus text exposition (scrape with `authorization: credentials: <viewer key>`)."""
    m = await run_in_threadpool(storage.metrics)
    sw = healer.snapshot(1)
    out = []

    def metric(name, kind, help_, samples):
        out.extend([f"# HELP adapt_{name} {help_}", f"# TYPE adapt_{name} {kind}"])
        for labels, value in samples:
            lab = ",".join(f'{k}="{v}"' for k, v in labels.items())
            out.append(f"adapt_{name}{{{lab}}} {value}" if lab else f"adapt_{name} {value}")

    metric("ingest_records_total", "counter", "Records processed by outcome since start",
           [({"outcome": o}, n) for o, n in sorted(PROM["records"].items())] or [({"outcome": "CANONICAL"}, 0)])
    metric("ingest_requests_total", "counter", "Ingest HTTP requests accepted", [({}, PROM["ingest_requests"])])
    metric("ingest_shed_total", "counter", "Ingest requests rejected with 503 by load shedding", [({}, PROM["shed"])])
    metric("ingest_inflight", "gauge", "Ingest requests being processed now", [({}, PROM["inflight"])])
    buckets = []
    for le, n in zip(LAT_BUCKETS, PROM["lat_buckets"]):
        buckets.append(({"le": le}, n))
    buckets.append(({"le": "+Inf"}, PROM["lat_count"]))
    out.extend(["# HELP adapt_ingest_request_ms Ingest request latency in milliseconds",
                "# TYPE adapt_ingest_request_ms histogram"])
    out += [f'adapt_ingest_request_ms_bucket{{le="{le["le"]}"}} {n}' for le, n in buckets]
    out += [f"adapt_ingest_request_ms_sum {round(PROM['lat_sum'], 3)}", f"adapt_ingest_request_ms_count {PROM['lat_count']}"]
    metric("http_requests_total", "counter", "HTTP requests by method and status",
           [({"method": k[0], "code": k[1]}, n) for k, n in sorted(PROM["http"].items())])
    metric("vault_records", "gauge", "Records in the hash-chained vault", [({}, m["total_ingested"])])
    metric("canonical_events", "gauge", "Canonical rows", [({}, m["canonical_events"])])
    metric("dlq_records", "gauge", "Dead-letter queue by status", [({"status": "QUARANTINED"}, m["dlq_quarantined"]),
           ({"status": "PENDING_HUMAN_REVIEW"}, m["dlq_human_review"]), ({"status": "BLOCKED_ADVERSARIAL"}, m["dlq_blocked"])])
    metric("duplicates_blocked", "gauge", "Exact replays rejected by the vault", [({}, m["duplicates_blocked"])])
    metric("learned_synonyms", "gauge", "Synonyms in the schema registry", [({}, m["learned_synonyms"])])
    metric("intel_indicators", "gauge", "Known malware-infrastructure indicators", [({}, m["intel_indicators"])])
    metric("intel_hits_total", "counter", "Records that touched known malware infrastructure (stored total)", [({}, m["intel_hits"])])
    metric("swarm_decisions_total", "counter", "Swarm consensus decisions since start", [({}, sw["counters"]["decisions"])])
    metric("swarm_queue_depth", "gauge", "Quarantined records waiting for the swarm", [({}, swarm_queue.qsize() if swarm_queue else 0)])
    metric("swarm_mode", "gauge", "1 when the execution gate is GATED", [({}, int(sw["mode"] == "gated"))])
    rv = receivers.state
    metric("receiver_records_total", "counter", "Sensor receiver records by result",
           [({"result": "received"}, rv["received"]), ({"result": "ingested"}, rv["ingested"]), ({"result": "dropped"}, rv["dropped"])])
    metric("receiver_queue_depth", "gauge", "Sensor records waiting to be ingested", [({}, receivers.queue.qsize())])
    metric("stream_running", "gauge", "1 while a stream is running", [({}, int(bool(streamer.state.get("running"))))])
    return "\n".join(out) + "\n"


CHAIN_CACHE = {"ts": 0.0, "status": None}


@app.get("/api/v1/security/telemetry", dependencies=[viewer])
async def security_telemetry():
    """Live defensive counters for the command center."""
    if time.monotonic() - CHAIN_CACHE["ts"] > 10:  # full-chain verification is O(n): never let polling become a DoS
        CHAIN_CACHE.update(ts=time.monotonic(), status=(await run_in_threadpool(storage.verify_chain))["status"])
    m = await run_in_threadpool(storage.metrics)
    c = await run_in_threadpool(storage.security_counts)
    return {"total_ingested": m["total_ingested"], "fast_path_count": c["fast_path_count"],
            "auto_healed_count": m["auto_healed_drifts"], "blocked_injections": c["blocked_injections"],
            "blocked_mass_assignments": c["blocked_mass_assignments"],
            "structural_bombs_defused": c["structural_bombs_quarantined"] + PROM["unparseable_bombs"],
            "oversize_payloads_rejected": PROM["oversize"], "replay_collisions_blocked": m["duplicates_blocked"],
            "perimeter_throttled": PERIMETER.throttled, "perimeter_bans": PERIMETER.bans, "banned_clients": PERIMETER.active_bans(),
            "intel_hits": m["intel_hits"], "ml_flow_attacks_flagged": c["ml_flow_attacks_flagged"],
            "known_attacks_learned": len(engine.attack_fps), "known_attacks_blocked": c["known_attacks_blocked"],
            "schema_drifts_detected": PROM["schema_drifts"],
            "attackers_contained": CONTAIN.total, "contained_keys": CONTAIN.active(), "contained_rejects": PROM["contained_rejects"], "swarm_mode": healer.mode, "quorum_pending": len(healer.candidates),
            "merkle_chain_status": "VALID_INTACT" if CHAIN_CACHE["status"] == "SECURE" else "COMPROMISED"}


@app.get("/api/v1/openapi.json", dependencies=[admin])
async def openapi_schema():
    return app.openapi()


@app.get("/health")
async def health():
    return {"status": "ok", "version": VERSION}


@app.get("/ready")
async def ready():
    try:
        ok = await run_in_threadpool(storage.ping)
    except Exception:
        ok = False
    if not ok:
        return JSONResponse({"status": "unavailable", "database": "down"}, 503)
    return {"status": "ready", "database": "up", "stream": streamer.state["running"]}


def _cli(argv):
    cmd = argv[1]
    if cmd == "create-key" and len(argv) == 4 and argv[3] in ROLES:
        print(create_key(storage, argv[2], argv[3]))
    elif cmd == "revoke-key" and len(argv) == 3:
        print("revoked" if storage.key_revoke(argv[2]) else "no active key with that name")
    elif cmd == "backup" and len(argv) == 3:
        res = storage.backup(argv[2])
        print(f"backup written to {argv[2]}: chain {res['status']} over {res['records_checked']} records")
        sys.exit(0 if res["status"] == "SECURE" else 1)
    elif cmd == "intel-refresh":
        rows = rds.fetch_intel()
        print(f"fetched {len(rows)} indicators, loaded {engine.add_intel(rows)} (shared platforms excluded): {storage.intel_stats()}")
    elif cmd == "vault-upgrade":  # once, on a vault created before the HMAC chain
        print(f"sealed {storage.vault_register_legacy()} pre-HMAC record(s) as legacy; verify: {storage.verify_chain()['status']}")
    elif cmd == "list-keys":
        for k in storage.key_list():
            print(f"{k['name']:<24} {k['role']:<8} {'REVOKED' if k['revoked_at'] else 'active'}")
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    if len(sys.argv) > 1:
        _cli(sys.argv)
    else:
        import uvicorn
        uvicorn.run(app, host=os.getenv("SRDP_HOST", "127.0.0.1"), port=int(os.getenv("SRDP_PORT", "8000")),
                    log_level="warning")
