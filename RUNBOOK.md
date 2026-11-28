# ADAPT operations runbook
*Adversarial Defense & Adaptive Pipeline Telemetry*

Who this is for: whoever is on call for an ADAPT node. Commands assume the project folder; on Windows use
`.venv\Scripts\python.exe` for `python`.

## 0. Everyday operations
| Task | Command |
|---|---|
| Start (local, all data sources) | `.\start.ps1` (port 8010) |
| Start (Docker) | `docker compose up -d --build` (port 8000) |
| Stop | Ctrl+C, or `docker compose down` (data is kept in the `srdp-data` volume) |
| Health | `GET /health` (process up) · `GET /ready` (database reachable; 503 if not) |
| Status at a glance | Dashboard top bar; `GET /api/v1/reports/summary?format=md` |
| Metrics | `GET /metrics` with a viewer key (alert rules: `docs/prometheus-alerts.yml`) |
| Full test suite | `python -m pytest -q` · `python system_test.py [--docker]` |

### Keys
| Task | Command |
|---|---|
| Create | `python server.py create-key NAME viewer\|analyst\|admin` (printed once, only the hash is stored) |
| List | `python server.py list-keys` |
| Revoke | `python server.py revoke-key NAME` (takes effect on the next request) |
| Docker | prefix with `docker compose exec srdp` |

Rotate a key: create the new one, switch the client (n8n, Prometheus, streamer) to it, then revoke the old one.
Never paste keys into tickets or chat; the audit log records which key did what.

## 1. Service down
1. `GET /health`. If it fails, the process is not running: check `docker compose logs srdp` or the console.
2. If `/health` works but `/ready` returns 503, the database is unreachable: check the disk (free space, permissions on
   `SRDP_DB`, or the `srdp-data` volume).
3. Restart. Ingestion is transactional, so nothing half-written survives a crash; clients get errors and should retry.

## 2. Backup and restore
- **Backup (safe while running):** `python server.py backup /path/adapt-YYYYMMDD.db`.
  The command verifies the copy's hash chain and exits non-zero if it is not SECURE.
- Schedule it daily; keep copies off the machine. A backup is also how you **archive**: vault rows are never deleted,
  because deleting them would break the tamper-evident chain.
- **Restore:** stop ADAPT, replace the `SRDP_DB` file with the backup (delete any `-wal`/`-shm` files next to it),
  start ADAPT, then confirm `GET /api/v1/vault/verify-chain` says SECURE.

## 3. Vault shows TAMPERED
First rule out a key problem: a vault verified with a different `SRDP_VAULT_KEY` / `vault.key` reports every keyed record as TAMPERED. A vault from before the HMAC upgrade must be sealed once with `python server.py vault-upgrade` (it refuses to run twice).

This means a record in `raw_ingress_vault` no longer matches its hash, or the chain link is broken. Treat it as a
security incident.
1. **Contain:** stop all streams (dashboard Pause, or n8n `stream_stop`) and revoke any admin keys you do not recognise.
2. **Preserve:** take a backup of the current state *before* changing anything: `python server.py backup evidence.db`
   (it will report TAMPERED; keep it anyway).
3. **Locate:** `GET /api/v1/vault/verify-chain` lists the broken record ids and what failed (payload hash or chain link).
4. **Investigate:** check `GET /api/v1/audit` around the time those records were written, and OS-level access to the
   database file (the append-only triggers block edits through ADAPT, so tampering means direct file access).
5. **Recover:** restore the last backup whose chain verifies, then re-ingest from the source systems if needed.

## 4. Overload (503s)
Ingest answers `503 Retry-After: 1` when more than `SRDP_MAX_INFLIGHT` (default 256) requests are in flight.
- Ask high-volume senders to **batch** (lists of up to 500 records per request): about 10× cheaper than one per request.
- Check `adapt_ingest_request_ms` p95 and the host's CPU. One node handles roughly 3,000–6,500 records/s batched.
- Sensor receivers drop beyond 10,000 queued records (`adapt_receiver_records_total{result="dropped"}`); slow the sender
  or reduce the stream rate.

## 5. Gate backlog
Records pile up in PENDING_HUMAN_REVIEW (dashboard execution gate, or `GET /api/v1/dlq/pending`).
- In GATED mode every proposed patch waits for an admin: review the cards and Approve / Defer / Reject.
- Approving one schema patch also replays every waiting record of the same shape, so start with the newest SCHEMA PATCH.
- Unmappable records (missing source IP and similar) cannot be fixed by approval. Teach a mapping
  (`POST /api/v1/schema/learn-and-replay`) or reject them.
- If you trust the swarm for this source, switch to AUTO (conviction-grade patches then apply themselves).

## 6. Attack spike
Many BLOCKED_ADVERSARIAL records in a short time.
1. `GET /api/v1/reports/summary?format=md` shows recent blocks; the DLQ table shows the reasons.
2. Find the source in the ledger export (`/api/v1/export/ledger.csv`, column `source`) and block it upstream.
3. Nothing reached the canonical tables: blocked records are kept only in the vault for evidence.

## 6b. Malware-infrastructure hit
A record touched a known botnet C2 or malware host (dashboard *Threat intelligence* table, `/api/v1/intel/hits`, n8n event `threat_intel_match`).
1. Identify the internal machine: the other address in the record (`source_ip` when the C2 is the destination).
2. Block the indicator at the firewall or proxy, and isolate the internal machine with your EDR if the contact succeeded.
3. Refresh intel daily: `python server.py intel-refresh` (or the dashboard button). Feeds change hourly.

## 6c. Clients throttled or banned
Dashboard *Perimeter shields* card or `/api/v1/security/telemetry` shows `perimeter_throttled` rising; the timeline shows red `THROTTLED` events.
1. A ban lasts `SRDP_BAN_SECONDS` (default 300) and clears itself; restarting the server also clears all bans.
2. If a legitimate sender is throttled (a fast collector, a load test), raise `SRDP_RATE_LIMIT` for it and restart. Prefer batched ingest (one request, up to 500 records).
3. Many `401`s from one IP before the ban means key brute force: block the IP upstream and rotate keys.

## 6d. ML flow flag
A ledger row carries `ml_flow:attack p=… model=…`. The record was **kept**; the flag is a statistical lead, not proof.
1. Check the probability and the flow's source/destination; correlate with intel hits and other flows from the same host.
2. Expect about 2 % false flags on UNSW-style flows and under 1 % on CIC flows. Raise `SRDP_FLOW_THRESHOLD` (default 0.5) to trade recall for fewer flags.

## 6e. API key contained
Timeline shows a red `CONTAINED` event; the Perimeter shields card lists the key under *Attacker keys contained*.
1. The key sent repeated attack records; its data ingest is suspended for `SRDP_CONTAIN_SECONDS` (default 300 s). Its other access is unchanged.
2. Investigate who holds that key (`python server.py list-keys`). If it is compromised, revoke it: `python server.py revoke-key NAME`.
3. False alarm (e.g. a security test)? Lift it early: `POST /api/v1/containment/release` with `{"principal": "NAME"}` (admin key).

## 7. Exports and reports
| What | Endpoint |
|---|---|
| Operations report | `/api/v1/reports/summary?format=md` (or JSON) |
| Canonical events / ledger / DLQ | `/api/v1/export/{canonical,ledger,dlq}.csv?limit=N` (max 100,000) |

Exports need a viewer key, are recorded in the audit log, never include raw vault payloads, and neutralise spreadsheet
formulas (cells starting with `= + - @` are prefixed with `'`).

## 8. Configuration reference
| Variable | Default | Meaning |
|---|---|---|
| `SRDP_DB` | `srdp.db` | Database file |
| `SRDP_PORT` / `SRDP_HOST` | 8000 / 127.0.0.1 | Bind address |
| `SRDP_BOOTSTRAP_ADMIN_KEY` | (generated) | Admin key created on first start |
| `SRDP_SWARM_MODE` | auto | `gated` makes every patch wait for a human |
| `SRDP_AUTO_REMEDIATE` | 1 | 0 disables the background swarm |
| `SRDP_MAX_INFLIGHT` | 256 | Load-shedding threshold |
| `SRDP_N8N_WEBHOOK_URL` | (none) | Where alerts and review cards are posted |
| `SRDP_SYSLOG_PORT` / `SRDP_TAIL_PATHS` | (off) | Sensor receivers |
| `SRDP_*_PATH` | (none) | Dataset folders for replay modes |
| `SRDP_ABUSECH_KEY` | (none) | ThreatFox / URLhaus API feeds |
| `SRDP_OLLAMA_URL` / `SRDP_OLLAMA_MODEL` / `SRDP_DISABLE_LLM` | local / qwen2.5-coder:3b / unset | Optional LLM advisor |
| `SRDP_RATE_LIMIT` / `SRDP_RATE_WINDOW` | 600 / 10 | Requests per IP per window before `429` |
| `SRDP_BAN_AFTER` / `SRDP_BAN_SECONDS` | 30 / 300 | Throttles within 60 s that trigger a ban, and its length |
| `SRDP_MAX_BODY` | 65536 | Largest accepted request body in bytes |
| `SRDP_MAX_DEPTH` / `SRDP_MAX_KEYS` | 6 / 256 | Structural-bomb limits |
| `SRDP_QUORUM` | 3 | Agreeing records needed before a synonym is learned |
| `SRDP_CONTAIN_AFTER` / `SRDP_CONTAIN_SECONDS` | 5 / 300 | Attack records from one API key within 60 s that suspend it, and for how long |
| `SRDP_FLOW_THRESHOLD` | 0.5 | ML flow-classifier flag threshold |
| `SRDP_VAULT_KEY` | (`vault.key` file) | Secret for the HMAC vault chain. **Back it up with the database**: without it the chain can't be verified. In Docker, set it explicitly or every new container generates a different key |
| `SRDP_LOG_LEVEL` | INFO | DEBUG also logs dashboard polling and successful ingests |
