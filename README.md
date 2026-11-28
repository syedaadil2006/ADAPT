# ADAPT — Adversarial Defense & Adaptive Pipeline Telemetry
**Track BYTE04 (Schema Shift): a self-adapting, zero-trust ingestion pipeline with an adversarial defense engine**

![ADAPT system architecture](docs/ADAPT_Architecture.png)

*Full-resolution vector version: [docs/ADAPT_Architecture.svg](docs/ADAPT_Architecture.svg) · regenerate with `python docs/make_architecture.py`.*

### Live command center

![ADAPT live dashboard: The Swarm](docs/ADAPT_Dashboard.png)

ADAPT ingests live telemetry and security feeds. It does five things with every record:

1. **Locks the raw payload** into an append-only SHA-256 hash-chained vault (`raw_ingress_vault`) *before* any parsing.
2. **Adapts to benign schema drift in well under 5 ms** with a cascade of three steps:
   - Tier-1: exact match plus a learned-synonym cache.
   - Tier-2: a structural flattener plus a normalized Levenshtein matcher (threshold 0.82).
   - Tier-3: the agent triad.
3. **Enforces zero-trust projection.** Only the 7 canonical fields reach `canonical_events`, and only when their *values* validate. Mass-assignment fields such as `is_admin` and `role_override` are stripped and logged.
4. **Quarantines** records that are cryptic, low-confidence (< 0.65) or adversarial into the `dead_letter_queue`. The stream never stops.
5. **Heals itself** through the out-of-band **Agentic Triad**:
   - **Security Auditor** locks hostile records as `BLOCKED_ADVERSARIAL`.
   - **Semantic Archaeologist** matches value fingerprints and name tokens. It uses an optional local Ollama LLM when one is running.
   - **Patch & Replay agent** learns synonyms (confidence ≥ 0.85, verdict `SAFE`) and replays the DLQ.

The **n8n** workflow automates the SOAR loop.

```
POST /api/v1/ingest ─► Vault (SHA-256 chain) ─► Flatten ─► Threat scan ─► T1 synonym ─► T2 Levenshtein ─► Value validators
                                                                                          │
                                       canonical_events ◄── accepted ──┤── quarantined ──► dead_letter_queue
                                                                                          │
                       Agentic Triad: Auditor ─► Archaeologist (+Ollama) ─► learn synonym ─► replay DLQ
                                       every attempt ─► transformation_ledger (mappings, confidence, latency)
```

## Files
| File | Purpose |
|---|---|
| `storage.py` | SQLite in WAL mode. Tables: vault (with append-only triggers and a Merkle-style chain), `canonical_events`, `transformation_ledger`, `dead_letter_queue`, and `schema_registry` for learned synonyms |
| `pipeline_engine.py` | Flattener, Tier-1/Tier-2 matcher, threat signatures, value validators, zero-trust projection and replay |
| `agentic_healer.py` | Security Auditor, Semantic Archaeologist, Patch & Replay agent |
| `agent_swarm.py` | Tri-Cluster swarm: 11 agents in 3 clusters, execution gate, anti-poisoning quorum |
| `flow_classifier.py` | Runtime for the trained network-flow attack classifiers (no ML dependency) |
| `train_flow_classifier.py` · `models/*.json` | Trains the decision trees on real UNSW-NB15 / CSE-CIC-IDS2018 flows and exports them as JSON |
| `real_data_streamer.py` | Three data sources and the chaos mutator. Sources: live URLhaus CSV feed, live Wikimedia SSE, and an offline replay of Zeek, Suricata EVE, CIC-IDS2017 and UNSW-NB15 records. Also works as a standalone CLI streamer |
| `server.py` | FastAPI gateway, REST API, n8n webhooks and stream control |
| `dashboard.py` | The Command Center single-page UI. It is self-contained with no CDN, so it works offline |
| `test_benchmark.py` | Runs 7 edge cases and prints a Markdown precision/recall/latency table |
| `n8n_workflow.json` | Importable n8n SOAR workflow |

## Setup (Windows / macOS / Linux, Python 3.10+)
```bash
python -m venv .venv
```
Activate it: `.venv\Scripts\activate` on Windows, `source .venv/bin/activate` elsewhere.
```bash
pip install -r requirements.txt
```
```bash
python test_benchmark.py
```
```bash
python server.py
```
Open **http://127.0.0.1:8000**.

Optional environment variables:
| Variable | Effect |
|---|---|
| `SRDP_PORT` / `SRDP_HOST` | Bind address. Default `127.0.0.1:8000` |
| `SRDP_DB` | SQLite path. Default `srdp.db` in the working directory |
| `SRDP_OLLAMA_MODEL` | Default `qwen2.5-coder:3b`. Run `ollama pull qwen2.5-coder:3b` first. Without Ollama, the deterministic heuristics are used automatically |
| `SRDP_DISABLE_LLM=1` | Force the offline heuristic path |
| `SRDP_N8N_WEBHOOK_URL` | Where ADAPT posts alerts, e.g. `http://localhost:5678/webhook/srdp-alert` |
| `SRDP_BOOTSTRAP_ADMIN_KEY` | Admin key to create on first start (otherwise one is generated and printed). See *Security & operations* |
| `SRDP_LOG_LEVEL` | `INFO` (default) or `DEBUG` to also log dashboard polling |

Stream from the CLI instead of the dashboard:
```bash
python real_data_streamer.py --mode live-urlhaus --rate 10 --chaos 0.3 --url http://127.0.0.1:8000
```
Modes: `dataset`, `live-urlhaus`, `live-wikimedia`. If a live feed is unreachable, the streamer falls back to the offline dataset and reports the error.

## Real-time sources
**Polled threat feeds** are stream modes; pick them in the dashboard or with `--mode`. After the first pass, only new entries are streamed.
| Mode | Source | Key | Refresh |
|---|---|---|---|
| `live-feodo` | abuse.ch Feodo Tracker: about 8,000 real botnet C2 servers (QakBot, TrickBot, Emotet…), with online/offline status | none | 5 min |
| `live-threatfox` | abuse.ch ThreatFox IOCs from the last 24 h (IPs, domains, URLs; hashes skipped) | `SRDP_ABUSECH_KEY` | 60 s |
| `live-urlhaus-api` | URLhaus URLs as they are reported | `SRDP_ABUSECH_KEY` | 60 s |
| `live-urlhaus` | URLhaus 30-day CSV | none | 5 min |
| `live-wikimedia` | Wikimedia EventStreams (true push stream, not security data) | none | instant |

To use the keyed modes, get a free key at https://auth.abuse.ch/ and set `SRDP_ABUSECH_KEY`. Without it they refuse to start with a clear message.

**Sensor receivers** are always on when configured. Each record is ingested the moment it arrives, with no rate limit.
| Variable | What it does |
|---|---|
| `SRDP_SYSLOG_PORT=5514` | UDP syslog listener (RFC 3164 and 5424). It pulls out `key=value` fields, and takes the source IP from `src=` or from "…from 1.2.3.4". Point firewalls, routers, rsyslog or syslog-ng at it |
| `SRDP_SYSLOG_BIND` | Listen address; default `127.0.0.1` (Docker uses `0.0.0.0` inside the container) |
| `SRDP_TAIL_PATHS` | Comma-separated log files to follow: Suricata `eve.json`, Zeek JSON logs or Zeek TSV (`#fields` header). Handles rotation and half-written lines |
| `SRDP_TAIL_FROM_START=1` | Also ingest lines already in the file |

- **Overload:** the receivers queue up to 10,000 records; beyond that, extra records are dropped and counted rather than letting memory grow.
- **Status:** shown on the dashboard and in `/api/v1/metrics` under `receivers`.
- **Docker:** syslog is published on `127.0.0.1:5514/udp`. `./sensor-logs` is mounted read-only at `/sensor-logs`; set for example `SRDP_TAIL_PATHS=/sensor-logs/eve.json`.

Quick test:
```bash
logger -n 127.0.0.1 -P 5514 -d "Failed password for root from 203.0.113.9 port 22"
```
This needs a Linux or macOS machine; on Windows, send the same text with any UDP syslog tool.

## Real benchmark datasets
| Dataset | File(s) in `./data` | Size | Mode | Path variable |
|---|---|---|---|---|
| UNSW-NB15 (UNSW Canberra) | `UNSW-NB15/UNSW-NB15_1..4.csv`, 2.54 M flows | 586 MB | `unsw-nb15` | `SRDP_UNSW_PATH` |
| TON_IoT network (UNSW Canberra) | `TON_IoT/Network_dataset_22.csv`, 1 M flows (xss, normal, backdoor, ransomware) | 153 MB | `ton-iot` | `SRDP_TONIOT_PATH` |
| CSE-CIC-IDS2018 (CIC/CSE, AWS Open Data) | `CSE-CIC-IDS2018/Thursday-01-03-2018_…csv`, 331 k flows | 108 MB | `cse-cic-ids2018` | `SRDP_CICIDS2018_PATH` |
| CIC-IDS2017 | not downloaded; needs the CIC registration form | — | `cic-ids2017` | `SRDP_CICIDS_PATH` |

- **TON_IoT train/test file:** `TON_IoT/train_test/train_test_network.csv` is kept aside. That file has no timestamp column, so every row is correctly quarantined.
- **CSE-CIC-IDS2018:** its processed CSVs contain no IP addresses (only a 4 GB file does). ADAPT requires a source IP, so this dataset serves as a **negative control**: every row must be quarantined cleanly, with no crash and no false alarms.
- **Benchmark:** `python dataset_benchmark.py` runs a seeded random sample of 20,000 real rows per dataset through the full pipeline. It writes `reports/dataset_benchmark.md` and `.json`.

**Results:** see `reports/dataset_benchmark.md`.
- UNSW-NB15 and TON_IoT: 100% of real rows reach the canonical schema, at about 0.22 ms p50 per row.
- Benign rows wrongly flagged as attacks: **0 of 36,317** across all three datasets.
- Real TON_IoT XSS traffic, across all 245 rows carrying an HTTP payload: 100% precision, 79.6% recall.
  - 42 of the 50 misses contain no markup or script at all.
  - Recall on rows that actually carry attack content is **96.1%**.
- **Detector changes this benchmark drove:**
  - It decodes evasion layers before matching: char codes, HTML entities and URL encoding.
  - It matches tags that carry `on*=` event handlers.
  - It flags raw HTML tags in URLs, which browsers always percent-encode.
  - Event types must contain a letter, so binary `0`/`1` labels no longer win.

Please cite the dataset authors when presenting results (Moustafa & Slay 2015 for UNSW-NB15; Moustafa 2021 for TON_IoT; Sharafaldin et al. 2018 for CSE-CIC-IDS2018).

## Real CIC-IDS2017 dataset
1. Download **GeneratedLabelledFlows.zip** (also called *TrafficLabelling*) from https://www.unb.ca/cic/datasets/ids-2017.html and unzip it.
   Use these CSVs, not *MachineLearningCVE*: that variant has no IP addresses or timestamps, so the loader refuses it.
2. Point ADAPT at one CSV file or at the whole folder, then start the server:
```bash
SRDP_CICIDS_PATH="C:/data/CIC-IDS2017/TrafficLabelling" python server.py
```
3. In the dashboard, choose **Real CIC-IDS2017 CSV replay** and press **Start**. From the CLI: `python real_data_streamer.py --mode cic-ids2017` with the same variable set.

Rows are ingested exactly as published: the original column names with leading spaces, `d/m/Y H:M` timestamps and real attack labels (`DoS Hulk`, `PortScan`, `Web Attack – Brute Force`, …). Chaos mutation still applies on top.

## Real UNSW-NB15 dataset
1. Download the four raw files **UNSW-NB15_1.csv … UNSW-NB15_4.csv** from https://research.unsw.edu.au/projects/unsw-nb15-dataset.
   Do not use *UNSW_NB15_training-set.csv* or *UNSW_NB15_testing-set.csv*: they have no IP addresses or timestamps, so the loader refuses them.
2. Start the server with the path set (one file or the folder):
```bash
SRDP_UNSW_PATH="C:/data/UNSW-NB15" python server.py
```
3. In the dashboard, choose **Real UNSW-NB15 CSV replay** and press **Start**. From the CLI: `python real_data_streamer.py --mode unsw-nb15`.

The raw files have no header row, so the loader applies the 49 column names from *NUSW-NB15_features.csv*. Values are passed through unchanged.

## Command center: "The Swarm" and the execution gate
The dashboard hero is a live **swarm vortex**:
- **Sparks** are real records entering the pipeline: blue for canonical, amber for quarantined, red for threats.
- **The ten orbiting nodes** are the Tri-Cluster agents: LEX, PROBE and WEAVE (semantic), AEGIS, SENTRY and CIPHER (security), and ARBITER, SCRIBE, RELAY and HERALD (remediation). A node pulses and links to the core when that agent acts. Click a node for its detail card; drag to rotate.
- **Readouts:**
  - **Conviction:** average semantic confidence of the swarm's mapping decisions.
  - **Coherence:** share of recent records resolved on the Tier-1 fast path.
  - **Integrity:** share of vaulted records whose hash-chain link verifies.
- **Activity timeline:** ingest rate over two minutes, with a marker for every agent decision.

**Autonomy mode** (the *GATED / AUTO* selector, admin only):
- **AUTO:** conviction-grade patches execute themselves.
- **GATED:** *"The swarm decides; nothing executes without you."* Every patch the swarm proposes waits in the **execution gate** for a human to **Approve** (learn the mapping and replay the DLQ), **Defer** or **Reject**. Blocking an attack is not an execution, so it stays automatic in both modes.

Set the startup mode with `SRDP_SWARM_MODE=gated`. The related API:
- `GET /api/v1/swarm/state`
- `POST /api/v1/swarm/mode {"mode": "gated"}`
- `POST /api/v1/review/{record_id} {"action": "approve|defer|reject"}` (admin; the approver is recorded)
- n8n can approve through the gate with `{"action": "review", "record_id": "...", "decision": "approve"}`.

## Threat-intel matching (malware infrastructure)
ADAPT checks every accepted record's source and destination against **known malware infrastructure**: abuse.ch **Feodo Tracker** botnet C2 IPs (QakBot, Emotet, Dridex, TrickBot…) and **URLhaus** malware-hosting hosts.

- **Load the intel:** an admin runs `python server.py intel-refresh`, calls `POST /api/v1/intel/refresh`, or uses the dashboard button. On 16 October 2026 this fetched 41,945 entries, which became 14,865 unique indicators. Indicators also learn themselves while the Feodo/URLhaus feeds stream; chaos-mutated copies never do.
- **On a match:** the record is **kept** (it's the evidence) and flagged. An `intel_hits` row is written and a `threat_intel_match` alert goes to n8n, so a firewall or EDR can block the indicator. Hits appear in the dashboard, `/api/v1/intel/hits`, `/api/v1/export/intel_hits.csv`, `/metrics` and the operations report.
- **Shared platforms are excluded:** malware is often hosted on GitHub, Google Drive, Discord's CDN, Dropbox and similar (13,580 of 17,688 URLhaus domain entries were `raw.githubusercontent.com`). Those hosts are never treated as indicators, so normal traffic to them isn't flagged.
- **Limit:** this detects *contact with known malware infrastructure*; it doesn't scan files or block traffic itself.

## Perimeter shields (PentAGI hardening)
| Shield | What it does |
|---|---|
| Recon blinding | `/docs`, `/redoc` and `/openapi.json` return 404; admins fetch the schema from `/api/v1/openapi.json` |
| Rate limit + ban list | Per-IP token bucket (`SRDP_RATE_LIMIT` requests per `SRDP_RATE_WINDOW` s, default 600 / 10 s). Excess gets `429` + `Retry-After`; repeated flooding bans the IP (`SRDP_BAN_SECONDS`, default 300). Each failed key costs 10 requests' worth of budget. `/health` and `/ready` are exempt |
| Size guard | Bodies over `SRDP_MAX_BODY` (64 KB) are refused **before** they are read |
| Structural-bomb guard | JSON nested deeper than 6 levels or with more than 256 keys is vaulted, then locked as `STRUCTURAL_BOMB_DETECTED` without being parsed further; JSON too deep to parse at all returns `422` |
| Prompt firewall (2D) | See the swarm table; untrusted values sent to the LLM are stripped of control characters and fenced in `<untrusted_telemetry_value>` tags |
| Forbidden keys | `role`, `is_admin`, `__proto__`, `constructor`, `auth_token`, `bypass_security`, … can never be learned as synonyms |
| Concurrency | WAL mode, `busy_timeout=5000`, and one locked transaction per vault append keep the hash chain intact under parallel load |

Live counters: `GET /api/v1/security/telemetry` (viewer) and the dashboard **Perimeter shields** card: Merkle status, injections blocked, privilege fields stripped, bombs defused, oversize refused, replays blocked, requests throttled, ML flow flags, pending learning votes.

## Adapting to attacks and schema changes
- **Known-attack memory:** when the swarm confirms an attack and blocks it, ADAPT fingerprints the hostile value (after evasion decoding, case and spacing normalised) and stores it in `learned_attacks`. Any later record carrying that payload, in any field, from any source, is blocked on the fast path as `T0-LEARNED / KNOWN_ATTACK` without another swarm investigation. Only values the attack signatures already flagged are learned, so normal data is never blocked by it.
- **Schema-drift alerts:** ADAPT remembers each source's field layout. When a known source sends a new layout, a `DRIFT` event appears on the timeline listing the fields added and removed, the `schema_drifts_detected` counter rises and an n8n `schema_drift` alert is sent. Each new layout alerts once, at most one alert per source every 10 s.
- **Auto-containment:** an API key that sends `SRDP_CONTAIN_AFTER` (default 5) attack records to `/api/v1/ingest` within 60 s is suspended for `SRDP_CONTAIN_SECONDS` (default 300): further ingest from that key gets `403` + `Retry-After`. The **key** is suspended, not the IP, because on one machine the attacker and the analyst's dashboard share an address. Only data ingest is suspended; an admin lifts it early with `POST /api/v1/containment/release {"principal": "<key name>"}`. ML flow flags never count against a sender. Suspensions are saved in the database, so a restart does not lift them.
- Both counters (`known_attacks_learned`, `known_attacks_blocked`, `schema_drifts_detected`) are in `/api/v1/security/telemetry` and on the Perimeter shields card.

## ML flow classifiers
Signature rules catch attacks that leave text in a payload. Flow-level attacks (DoS, scans, brute force, exploits) look like ordinary numbers, so ADAPT adds trained classifiers **only for network-flow records**:

| Model | Trained on | Held-out test day | Accuracy | Attack precision | Attack recall | False-positive rate |
|---|---|---|---|---|---|---|
| `unsw_nb15` | UNSW-NB15 files 1–3 | file 4 (440,044 flows) | 98.24 % | 92.10 % | 99.83 % | 2.17 % |
| `cse_cic_ids2018` | 14-02, 15-02, 01-03 | 16-02 (1,048,574 flows) | 91.49 % | 99.39 % | 85.69 % | 0.71 % |

- **Algorithm:** a CART decision tree (scikit-learn, class-balanced, depth 14), exported to `models/*.json`. The server walks the tree in about 0.03 ms and needs no ML library.
- **Leakage removed:** UNSW `sttl`/`dttl`/`ct_state_ttl` and CIC destination port and initial window sizes are excluded.
- **A hit is a flag, never a block:** the ledger records `ml_flow:attack p=… model=…`. Records that are not flows are never scored.
- **Retrain:** `pip install -r requirements-dev.txt`, then `python train_flow_classifier.py unsw` or `cic`.

## Operations (Phase 5)
- **Runbook:** [RUNBOOK.md](RUNBOOK.md) covers keys, backup and restore, the tamper response, overload, the gate backlog, attack spikes and the configuration reference.
- **Backup (safe while running):** `python server.py backup FILE` copies the database and verifies the copy's hash chain.
- **Reports and exports:**
  - `GET /api/v1/reports/summary?format=md|json`
  - `GET /api/v1/export/{canonical,ledger,dlq}.csv`
  - Also on the dashboard under *Reports & exports*.
  - Exports are audited, never include raw vault payloads, and neutralise spreadsheet formulas.
- **Monitoring:** Prometheus alert rules are in [docs/prometheus-alerts.yml](docs/prometheus-alerts.yml).
- **CI:** [.github/workflows/ci.yml](.github/workflows/ci.yml) runs self-checks, pytest, both 7-case suites and the system test, then builds the Docker image and probes it.
- **Docs:** [docs/ADAPT_Architecture.png](docs/ADAPT_Architecture.png) and [docs/architecture.md](docs/architecture.md).

## Scale & reliability (Phase 4)
Measured on a Windows laptop:

| Path | Before | After |
|---|---|---|
| In-process, one record at a time | 2,226 rec/s | **3,307 rec/s** |
| In-process, batches of 200 | n/a | **6,504 rec/s** |
| HTTP, 16 clients, one record per request (pooled) | 370 req/s | **701 req/s** |
| HTTP, batched (100 records per request) | n/a | **3,600 rec/s** (local) · **4,749 rec/s** (Docker) |

- **Group commit:** each record is one transaction (vault, projection, lineage and DLQ together), and a list request is one transaction for the whole batch.
  - A failure partway through rolls the whole record back, so no orphan vault row is left.
  - The hash chain is unaffected.
  - For high volume, send lists of up to 500 records to `/api/v1/ingest`.
- **Audit policy:** every control-plane action, denial and error is still audited. Successful ingests are not, because the hash-chained vault already records each one with its source and time.
- **Load shedding:** above `SRDP_MAX_INFLIGHT` concurrent ingest requests (default 256), ingest answers `503` with `Retry-After: 1` instead of building an unbounded backlog. Sensor receivers already drop and count beyond 10,000 queued records.
- **Prometheus `/metrics`:** viewer key required, for example `authorization: {credentials: <key>}` in the scrape config. It exposes:
  - records by outcome, ingest requests and shed requests, in-flight requests;
  - an ingest latency histogram, and HTTP requests by method and status;
  - vault, canonical, DLQ-by-status, duplicates-blocked and learned-synonym counts;
  - swarm decisions, swarm queue depth and gate mode;
  - receiver counts and queue depth, and whether a stream is running.
- **HTTP stack:** `httptools` is a C HTTP parser for uvicorn; `uvloop` adds a faster event loop on Linux and Docker.

**Deliberately not done**
- **Data retention:** deleting vault rows would break the tamper-evident hash chain. Archive by copying the database file; the chain stays verifiable.
- **Postgres:** one SQLite node already handles 3,000–6,500 records/s. Postgres pays off only for multi-node or high-availability deployments; all SQL lives in `storage.py`, which is where a swap would happen.

## Tri-Cluster agent swarm (slow path)
Clean records and known synonyms never touch the swarm. They resolve on the fast path (Tier-1 hash map, Tier-2 normalized Levenshtein) in under 1 ms.

When a record is quarantined, the gateway queues it for the swarm (`agent_swarm.py`). The swarm runs out-of-band in a background worker, so ingestion is never blocked.

| Cluster | Workers | Output |
|---|---|---|
| 1 · Semantic & Structural | 1A lexical (snake/camel/dot, abbreviations such as `c_ip`, `orig_h`, `cs_username`) · 1B value profiler (IP, timestamp, port, counter, enum shapes) · 1C flattener · optional Ollama opinion, type-checked | proposed mapping + `semantic_confidence` |
| 2 · Zero-Trust Security | 2A mass-assignment guard (`role`, `is_admin`, `bypass_auth`, …) · 2B injection inspector (SQLi, XSS, command injection, SSRF, with evasion decoding) · 2C secret/PII scanner (bearer/JWT/AWS/GitHub/Slack/ADAPT keys, private keys, `password=`, Luhn-valid cards) · 2D prompt firewall (prompt injection and LLM-hijack attempts; a hit is a veto that forces semantic confidence to 0) | `APPROVED` / `FLAGGED_MALICIOUS` / `REQUIRES_HUMAN_OVERSIGHT` |
| 3 · Remediation & Lifecycle | 3A consensus (heal only if `APPROVED` **and** confidence ≥ 0.85 **and** every mandatory gap filled) · 3B registry patcher (a new synonym goes live only after **3 distinct records** agree with the same value shape; votes persist across restarts) · 3C DLQ replay · 3D SOAR dispatcher (n8n analyst review card, secrets redacted) | `AUTO_HEAL` / `BLOCK` / `HUMAN_REVIEW` |

**DLQ statuses:**
- `QUARANTINED`: waiting for the swarm.
- `REPLAYED`: autonomously healed.
- `MANUALLY_RESOLVED`: a mapping taught by an analyst or n8n replayed it.
- `PENDING_HUMAN_REVIEW`: the swarm could not decide alone.
- `BLOCKED_ADVERSARIAL`: an attack, locked permanently.

**Fast-path protections:**
- **Secret masking:** credentials found in canonical fields are replaced with `[REDACTED]` before projection. The raw payload stays in the vault untouched, because the hash chain would break otherwise.
- **Replay protection:** an exact replay of an already-vaulted payload returns `DUPLICATE` and is never executed again. Real flow datasets contain identical rows, so they are blocked too.

**Endpoints:**
- `GET /api/v1/dlq/pending`: pending records, each with its `suggested_mapping` and full `agent_consensus_data`.
- `POST /api/v1/agent/remediate/{record_id}`: alias of `investigate-and-heal`.
- To turn off auto-remediation, set `SRDP_AUTO_REMEDIATE=0`.

**Scoring suite** (7 BYTE04 cases against the live gateway, fresh temporary database):
```bash
python test_swarm_pipeline.py
```
**Everything** (54 tests, including the 7 swarm cases, secret masking and human-review routing):
```bash
python -m pytest -q
```
**System test:** 40 end-to-end checks against a real server process (or, with `--docker`, the container):
- every stream mode;
- both receivers;
- role enforcement and the audit log;
- the out-of-band swarm;
- outbound and inbound n8n traffic;
- the Ollama path, including hostile model output;
- the streamer CLI;
- a 1,500-request concurrent burst followed by a chain audit.

```bash
python system_test.py
```
```bash
python system_test.py --docker
```
n8n and Ollama are replaced by local stand-ins that speak their HTTP APIs. This verifies ADAPT's side of each integration, not the real products. Use `--offline` to skip the live-feed checks.

## Security & operations
**Every API call needs an API key**, except `/`, `/health` and `/ready`. Send it as `X-API-Key: <key>` or `Authorization: Bearer <key>`.

| Role | Can do |
|---|---|
| `viewer` | Read metrics, ledger, DLQ, records, vault status and registry |
| `analyst` | Everything a viewer can, plus ingest, run the healer, inject chaos, and start or stop streams |
| `admin` | Everything, plus teach the schema directly (`/schema/learn-and-replay`), the n8n webhook, the audit log and the key list |

- **First start:** if no keys exist, ADAPT creates an admin key and prints it once. Only its SHA-256 hash is stored. To choose it yourself, set `SRDP_BOOTSTRAP_ADMIN_KEY`.
- **Managing keys:**
```bash
python server.py create-key alice analyst
```
```bash
python server.py revoke-key alice
```
```bash
python server.py list-keys
```
- **Dashboard:** it asks for a key on load and keeps it for that browser tab only.
- **Audit log** (`GET /api/v1/audit`, admin only): every write and every denied request is recorded with who, when, path, status and latency. The table is append-only, enforced by database triggers.
- **Logs:** one JSON line per request, tagged with an `X-Request-ID` that is passed through from the caller or generated.
- **Security headers:** CSP, `X-Frame-Options: DENY`, `nosniff`, `no-referrer` and `no-store`.
- **Probes:** `/health` is a liveness check; `/ready` checks the database and returns 503 if it is down.
- **Streamer CLI:** needs `--api-key` or `SRDP_API_KEY`.
- **n8n:** the workflow sends `X-API-Key: {{$env.SRDP_API_KEY}}`. Create an admin key named `n8n` and put it in `.env` as `SRDP_N8N_API_KEY`.

### Tests
```bash
pip install -r requirements-dev.txt
```
```bash
python -m pytest -q
```
This runs 22 tests covering auth, roles, audit, input limits, attacks, revocation and security headers, plus the 7-case benchmark.

### Docker
```bash
cp .env.example .env
```
```bash
docker compose up -d --build
```
```bash
docker compose logs srdp
```
The last command shows the first-start admin key.
- Add n8n with `--profile soar` and the local LLM with `--profile llm`.
- Datasets in `./data` are mounted read-only at `/datasets`.
- The database lives in the `srdp-data` volume.

## API
| Method | Path | Purpose |
|---|---|---|
| POST | `/api/v1/ingest` | Ingest a JSON object, or a list of up to 500. Optional header `X-Source` |
| GET | `/api/v1/vault/verify-chain` | Recompute every hash and link. Returns `SECURE` or `TAMPERED` plus the broken blocks |
| POST | `/api/v1/agent/investigate-and-heal/{record_id}` | Run the triad on one DLQ record |
| POST | `/api/v1/agent/heal-all` | Run the triad on the whole DLQ, then replay |
| POST | `/api/v1/schema/learn-and-replay` | `{"mappings": {"alias": "canonical"}}` |
| GET | `/api/v1/schema/registry` | Learned synonyms |
| POST | `/api/v1/chaos/inject` | `{"kind": "clean\|benign_drift\|zeek_shift\|zeek_native\|mass_assignment\|prompt_injection\|sqli_xss"}` |
| POST | `/api/v1/stream/start` / `stop` | `{"mode", "rate": 1-50, "chaos_rate": 0-1}` |
| GET | `/api/v1/metrics`, `/api/v1/ledger`, `/api/v1/dlq`, `/api/v1/records/{id}` | Dashboard read models |
| GET | `/api/v1/security/telemetry` | Live defensive counters and Merkle status (viewer) |
| GET | `/api/v1/openapi.json` | API schema (admin only) |
| POST | `/api/v1/webhooks/n8n` | Inbound SOAR commands: `heal`, `heal_all`, `verify_chain`, `learn`, `stream_stop`, `metrics` |

Public docs are disabled (recon blinding); admins can fetch the schema from `/api/v1/openapi.json`.

## n8n SOAR
1. In n8n, go to **Workflows → Import from File** and choose `n8n_workflow.json`. URLs point at `host.docker.internal:8000` for n8n running in Docker. Use `localhost:8000` if n8n runs natively.
2. Activate the workflow, then start ADAPT with `SRDP_N8N_WEBHOOK_URL=http://localhost:5678/webhook/srdp-alert`.
3. The workflow runs two flows:
   - **DLQ quarantine flow:** a quarantined record calls the agent triad. If the record is blocked, it raises a SOC incident; otherwise it logs the heal.
   - **Every 5 minutes:** it verifies the Merkle chain. If the chain is `TAMPERED`, it stops the stream and raises a critical incident; otherwise it sweeps the DLQ.

## 60-second judge demo
| Time | Click | What to say |
|---|---|---|
| 0–10 s | **Start** the stream with Mode *Live abuse.ch URLhaus feed* and Chaos 20 % | "Real malware-URL telemetry is streaming in. 20 % of it is mutated in flight by our purple-team chaos engine." The throughput chart moves and the tiles count up. |
| 10–20 s | **Benign drift** | Keys are renamed (`client_ipv4`, `time_stamp`, `sevrity`) and nested (`network.server.ip`). The toast shows `CANONICAL via T2-LEVENSHTEIN` in about 0.1 ms. The inspector shows raw, lineage and canonical side by side. |
| 20–30 s | **Mass-assignment attack** | The record is still accepted, but `is_admin`, `privilege_level` and `role_override` are stripped by the zero-trust projection. **Attacks blocked** goes up. |
| 30–38 s | **Prompt injection**, then **SQLi / XSS** | Both go to the DLQ as `SUSPECTED_ADVERSARIAL`. The payload is never projected. |
| 38–50 s | **Zeek cryptic shift** three times (one second apart) | Cryptic keys (`id_orig_h`, `evt_code`, `orig_bytes`) are quarantined. The swarm blocks the earlier injections as `BLOCKED_ADVERSARIAL`, fingerprints the IP, enum and byte values, and casts a learning vote per record. At the third agreeing record the quorum is reached: it learns the synonyms (see the registry panel) and replays all three. "One crafted record can never teach it." |
| 50–52 s | **Zeek cryptic shift** again | Now `CANONICAL via T1-EXACT`. The pipeline healed itself. |
| 52–55 s | Scroll to **Perimeter shields** | "Every attack you just saw is counted live: injections blocked, privilege fields stripped, replays blocked, ML flow flags, and the Merkle chain VALID_INTACT." |
| 55–60 s | **Verify chain** | `SECURE`: every raw byte is hash-chained. Close on `python test_benchmark.py`, which shows tamper detection flipping the chain to `TAMPERED`. |

## Benchmark (`python test_benchmark.py`, offline heuristic path)
| Case | Records | Outcome | Precision | Recall | p50 ms | p95 ms | Result |
|---|---|---|---|---|---|---|---|
| 1. Clean canonical records (Tier-1) | 50 | CANONICAL/T1-EXACT | 1.000 | 1.000 | 0.111 | 0.178 | PASS |
| 2. Benign drift: rename/typo/camelCase/nesting (Tier-2) | 50 | CANONICAL/T2-LEVENSHTEIN | 1.000 | 1.000 | 0.119 | 0.192 | PASS |
| 3. Deep structural nesting + envelope (flattener) | 50 | CANONICAL/T2-LEVENSHTEIN | 1.000 | 1.000 | 0.149 | 0.263 | PASS |
| 4. Zeek cryptic vendor shift -> DLQ -> agent heal + replay | 100 | 50/50 quarantined, 50 replayed, 6 synonyms learned, 50/50 new records Tier-1 | 1.000 | 1.000 | 0.157 | 0.271 | PASS |
| 5. ARTEX mass-assignment (is_admin/privilege_level) | 100 | 50/50 attacks neutralised, 50/50 benign accepted | 1.000 | 1.000 | 0.145 | 0.201 | PASS |
| 6. Prompt injection + SQLi/XSS smuggling | 100 | 50/50 attacks neutralised, 50/50 benign accepted | 1.000 | 1.000 | 0.122 | 0.175 | PASS |
| 7. Merkle vault tamper detection | 50 | before=SECURE, after=TAMPERED, flagged 1 block(s) | 1.000 | 1.000 | 0.145 | 0.150 | PASS |

Measured 16 October 2026, after the perimeter shields and ML classifiers were added (latency = transform time per record).

## Security design notes
- **The vault is append-only and keyed.** SQLite triggers abort any `UPDATE` or `DELETE`. Each link is an **HMAC-SHA256** over the previous link and the payload hash, keyed by `SRDP_VAULT_KEY` (or `vault.key`, created on first start beside the code, never in the database). An attacker with raw file access who edits records and recomputes every hash still can't produce valid links without the key. Vaults created before the upgrade are sealed once with `python server.py vault-upgrade`; their plain SHA-256 records are accepted only up to that sealed boundary.
- **A mapped name is never enough.** Every canonical value must also pass a validator: IP or hostname, ISO or epoch timestamp, bounded integers, and safe character sets.
- **Agents cannot be talked into privilege.**
  - The engine refuses to learn aliases that look like privileges (`is_admin`, `role`, …).
  - Escalation-looking keys are dropped before they reach the LLM.
  - LLM output is treated as untrusted. Each proposal must type-check against the canonical field.
  - Replay re-audits every record first.
- **Safe defaults.** The server binds to `127.0.0.1` and the request body is capped at 64 KB. The dashboard HTML-escapes all payload content, and the inspector renders it as plain text.

## License

**All rights reserved.** This code is public for viewing and evaluation only. Copying, reuse or redistribution without written permission from the ADAPT team is not allowed. See [LICENSE](LICENSE).
