# ADAPT (Adversarial Defense & Adaptive Pipeline Telemetry): system architecture

![ADAPT architecture](architecture.svg)

```mermaid
flowchart LR
  subgraph SRC["Data sources"]
    LIVE["Live feeds<br/>URLhaus · Feodo · Wikimedia<br/>ThreatFox / URLhaus API (key)"]
    DS["Real datasets<br/>UNSW-NB15 · TON_IoT<br/>CSE-CIC-IDS2018 · CIC-IDS2017"]
    SENS["Sensors<br/>Syslog UDP 5514<br/>Suricata / Zeek log tail"]
    API["API clients / Streamer CLI<br/>Purple-team chaos mutator"]
  end

  subgraph GW["FastAPI gateway (server.py)"]
    AUTH["Auth: hashed API keys<br/>viewer · analyst · admin"]
    MW["Middleware: request ID,<br/>security headers, audit log"]
    SHLD["Perimeter shields<br/>rate limit + ban list · 64 KB cap<br/>hidden API docs · JSON-bomb guard"]
    STR["Streamer + Receivers<br/>(asyncio, backpressure)"]
  end

  subgraph FP["Fast path · ~0.2 ms (pipeline_engine.py)"]
    VAULT["1 Vault append<br/>SHA-256 hash chain<br/>duplicate / replay block"]
    FLAT["2 Flatten + attack scan<br/>decode → injection / SQLi / XSS / CMDi / SSRF<br/>prompt hijack · mass-assignment · secrets"]
    ML["ML flow classifiers<br/>decision trees · UNSW-NB15 / CIC-IDS2018<br/>flag only, ~0.03 ms"]
    MAP["3 Tier-1 synonyms<br/>Tier-2 Levenshtein"]
    VAL["4 Value validators<br/>zero-trust projection<br/>secret redaction"]
  end

  subgraph SW["Out-of-band agent swarm (agent_swarm.py)"]
    C1["Cluster 1 · Semantic Architect<br/>Lexical · Value-Profiler · Unroller"]
    C2["Cluster 2 · Security Auditor<br/>Mass-Assign · Injection-Scan · PII-Guard<br/>Prompt-Firewall (veto)"]
    C3["Cluster 3 · Remediation Orchestrator<br/>Consensus · Registry-Patch (3-record quorum)<br/>DLQ-Replay · SOAR"]
    GATE{"Execution gate<br/>AUTO / GATED"}
  end

  subgraph DB["SQLite WAL (storage.py)"]
    T1[("raw_ingress_vault<br/>append-only")]
    T2[("canonical_events")]
    T3[("transformation_ledger")]
    T4[("dead_letter_queue")]
    T5[("schema_registry")]
    T6[("api_keys · audit_log")]
    T7[("quorum_votes · intel")]
  end

  OLL["Ollama LLM (optional)<br/>type-checked advice"]
  N8N["n8n SOAR<br/>alerts · review cards · approvals"]
  UI["Command Center UI<br/>Vortex · Gate · Timeline · Inspector"]
  HUMAN(("Analyst / Admin"))

  LIVE & DS & SENS & API --> STR
  API --> AUTH
  STR --> VAULT
  AUTH --> SHLD --> MW --> VAULT
  VAULT --> T1
  VAULT --> FLAT --> MAP --> VAL
  FLAT --> ML -- ml_flow flag --> T3
  VAL -- accepted --> T2
  VAL -- every attempt --> T3
  VAL -- quarantined --> T4
  T4 -- background queue --> C2 & C1
  C1 <-.-> OLL
  C1 & C2 --> C3 --> GATE
  GATE -- block attack --> T4
  GATE -- AUTO patch --> T5
  GATE -- needs human --> N8N
  GATE -- needs human --> UI
  HUMAN -- approve / defer / reject --> UI
  N8N -- approve / heal / verify --> AUTH
  T5 -. learned synonyms .-> MAP
  T5 -- replay DLQ --> T2
  MW --> T6
  UI <-- REST polling --> AUTH
  C3 -- alerts --> N8N
  C3 -- learning votes --> T7
  UI -- shields card --> SHLD

```
