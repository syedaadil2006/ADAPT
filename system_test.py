"""ADAPT end-to-end system test against a real running server process (fresh temp database, spare ports).

Run:  python system_test.py [--offline] [--docker]
      --offline  skips checks that need the internet
      --docker   runs the same checks against the adapt-srdp container (build it first: docker compose build srdp)

Covers what unit tests cannot: the real HTTP server and lifespan, every stream mode, the syslog and log-tail
receivers, role enforcement and audit, the out-of-band swarm, outbound and inbound n8n traffic (against a local
stand-in that records what ADAPT sends), the Ollama code path (against a local stand-in speaking /api/generate,
including hostile model output), the streamer CLI, and a concurrent ingest burst followed by a chain audit.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx

ROOT = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
ADMIN = "system-test-admin-key"
results: list[tuple[str, bool, str]] = []


def check(name: str, ok, detail: str = ""):
    results.append((name, bool(ok), detail))
    print(f"  {'PASS' if ok else 'FAIL'}  {name}  {detail}", flush=True)


def free_port(kind=socket.SOCK_STREAM) -> int:
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ---------------- local stand-ins for n8n and Ollama -------------------------------------------
class Recorder(BaseHTTPRequestHandler):
    received: list = []
    ollama_calls: list = []

    def log_message(self, *_):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        if self.path == "/api/generate":  # Ollama stand-in
            Recorder.ollama_calls.append(body)
            sample = json.loads(body["prompt"].split("Sample record: ", 1)[1].split(chr(10), 1)[0])
            guess = {}
            for k in sample:
                if k.endswith("orig_h"):
                    guess[k] = "source_ip"      # agrees with the heuristics -> confidence boost
                if k.endswith("orig_p"):
                    guess[k] = "destination_ip"  # wrong type (an int port) -> must be rejected
            guess["is_admin"] = "user_id"        # hostile: not in the sample, privilege key -> must be ignored
            out = {"model": body.get("model"), "response": json.dumps(guess), "done": True}
        else:  # n8n webhook stand-in
            Recorder.received.append(body)
            out = {"ok": True}
        data = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--docker", action="store_true")
    args = ap.parse_args()

    tmp = tempfile.mkdtemp(prefix="srdp-system-")
    mock_port, port, syslog_port = free_port(), free_port(), free_port(socket.SOCK_DGRAM)
    mock = ThreadingHTTPServer(("127.0.0.1", mock_port), Recorder)
    threading.Thread(target=mock.serve_forever, daemon=True).start()
    eve = os.path.join(tmp, "eve.json")
    open(eve, "w").close()
    env = {**os.environ, "SRDP_RATE_LIMIT": "100000", "SRDP_CONTAIN_AFTER": "1000000", "SRDP_PORT": str(port), "SRDP_DB": os.path.join(tmp, "srdp.db"), "SRDP_BOOTSTRAP_ADMIN_KEY": ADMIN,
           "SRDP_N8N_WEBHOOK_URL": f"http://127.0.0.1:{mock_port}/webhook/srdp-alert",
           "SRDP_OLLAMA_URL": f"http://127.0.0.1:{mock_port}", "SRDP_SYSLOG_PORT": str(syslog_port), "SRDP_TAIL_PATHS": eve,
           "SRDP_UNSW_PATH": os.path.join(ROOT, "data", "UNSW-NB15"), "SRDP_TONIOT_PATH": os.path.join(ROOT, "data", "TON_IoT"),
           "SRDP_CICIDS2018_PATH": os.path.join(ROOT, "data", "CSE-CIC-IDS2018"),
           "SRDP_CICIDS_PATH": os.path.join(ROOT, "data", "CIC-IDS2017"), "SRDP_ABUSECH_KEY": ""}
    env.pop("SRDP_DISABLE_LLM", None)
    log = open(os.path.join(tmp, "server.log"), "w")
    cname = f"srdp-systest-{uuid.uuid4().hex[:6]}"
    if args.docker:  # same settings, container paths; the stand-ins are reached through host.docker.internal
        denv = {"SRDP_BOOTSTRAP_ADMIN_KEY": ADMIN, "SRDP_SYSLOG_PORT": "5514", "SRDP_SYSLOG_BIND": "0.0.0.0",
                "SRDP_N8N_WEBHOOK_URL": f"http://host.docker.internal:{mock_port}/webhook/srdp-alert",
                "SRDP_OLLAMA_URL": f"http://host.docker.internal:{mock_port}", "SRDP_TAIL_PATHS": "/sensor/eve.json",
                "SRDP_UNSW_PATH": "/datasets/UNSW-NB15", "SRDP_TONIOT_PATH": "/datasets/TON_IoT",
                "SRDP_CICIDS2018_PATH": "/datasets/CSE-CIC-IDS2018", "SRDP_CICIDS_PATH": "/datasets/CIC-IDS2017"}
        cmd = ["docker", "run", "--rm", "--name", cname, "-p", f"127.0.0.1:{port}:8000", "-p", f"127.0.0.1:{syslog_port}:5514/udp",
               "-v", f"{os.path.join(ROOT, 'data')}:/datasets:ro", "-v", f"{tmp}:/sensor:ro"]
        for k, v in denv.items():
            cmd += ["-e", f"{k}={v}"]
        proc = subprocess.Popen(cmd + ["adapt-srdp"], stdout=log, stderr=subprocess.STDOUT)
        key_cmd = ["docker", "exec", cname, "python", "server.py", "create-key"]
    else:
        proc = subprocess.Popen([PY, "server.py"], cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT)
        key_cmd = [PY, "server.py", "create-key"]
    base = f"http://127.0.0.1:{port}"
    c = httpx.Client(base_url=base, timeout=30)
    A = {"X-API-Key": ADMIN}
    try:
        for _ in range(300):
            try:
                if c.get("/ready").status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.2)
        print("\n[1] server, probes, keys, roles")
        check("server ready", c.get("/ready").json()["database"] == "up")
        analyst = c.post("/api/v1/webhooks/n8n", json={"action": "metrics"}, headers=A).status_code == 200
        keys = {}
        for role in ("viewer", "analyst"):
            keys[role] = subprocess.run(key_cmd + [f"sys-{role}", role], cwd=ROOT, env=env,
                                        capture_output=True, text=True).stdout.strip()
        V, N = {"X-API-Key": keys["viewer"]}, {"X-API-Key": keys["analyst"]}
        check("CLI create-key", keys["viewer"].startswith("srdp_") and keys["analyst"].startswith("srdp_") and analyst)
        check("no key -> 401", c.get("/api/v1/metrics").status_code == 401)
        check("viewer reads, cannot write", c.get("/api/v1/metrics", headers=V).status_code == 200
              and c.post("/api/v1/ingest", json={}, headers=V).status_code == 403)
        check("analyst cannot use admin endpoints", all(c.request(m, p, headers=N, json=b).status_code == 403 for m, p, b in [
            ("POST", "/api/v1/schema/learn-and-replay", {"mappings": {"a": "source_ip"}}), ("GET", "/api/v1/audit", None),
            ("POST", "/api/v1/webhooks/n8n", {"action": "metrics"}), ("GET", "/api/v1/keys", None)]))
        page = c.get("/")
        check("dashboard served with security headers", page.status_code == 200 and "ADAPT Command Center" in page.text
              and "frame-ancestors 'none'" in page.headers.get("content-security-policy", ""))

        print("\n[2] chaos injection + out-of-band swarm + outbound n8n")
        res = {k: c.post("/api/v1/chaos/inject", json={"kind": k}, headers=N).json()
               for k in ("clean", "benign_drift", "zeek_shift", "zeek_native", "mass_assignment", "prompt_injection", "sqli_xss")}
        check("clean/drift/mass-assignment accepted", all(res[k]["outcome"] == "CANONICAL" for k in ("clean", "benign_drift", "mass_assignment")),
              ", ".join(f"{k}={v['outcome']}" for k, v in res.items()))
        check("cryptic + attacks quarantined", all(res[k]["outcome"] == "QUARANTINED" for k in ("zeek_shift", "zeek_native", "prompt_injection", "sqli_xss")))
        for _ in range(2):  # anti-poisoning quorum: 3 agreeing records before a synonym is learned
            time.sleep(0.5)
            for k in ("zeek_shift", "zeek_native"):
                c.post("/api/v1/chaos/inject", json={"kind": k}, headers=N)
        time.sleep(2.5)
        st = {k: c.get(f"/api/v1/records/{res[k]['record_id']}", headers=V).json()["dlq"]["status"]
              for k in ("zeek_shift", "zeek_native", "prompt_injection", "sqli_xss")}
        check("swarm healed cryptic records", st["zeek_shift"] == "REPLAYED" and st["zeek_native"] == "REPLAYED", str(st))
        check("swarm blocked attacks", st["prompt_injection"] == st["sqli_xss"] == "BLOCKED_ADVERSARIAL")
        events = {e.get("event") for e in Recorder.received}
        check("n8n received quarantine/attack/blocked alerts", {"dlq_quarantine", "attack_stripped", "adversarial_blocked"} <= events, str(sorted(events)))

        print("\n[3] Ollama path (stand-in model, including hostile output)")
        zeek_doc = {"ts": time.time(), "uid": "Cx1", "id.orig_h": "192.168.9.9", "id.orig_p": 5050, "svc_name": "ssl",
                    "is_admin": True}
        r = c.post("/api/v1/ingest", json={**zeek_doc, "id.orig_h": "192.168.9.10"}, headers=N).json()
        check("ollama queried by Cluster 1", len(Recorder.ollama_calls) > 0, f"{len(Recorder.ollama_calls)} call(s)")
        prompt_keys = set(json.loads(Recorder.ollama_calls[-1]["prompt"].split("Sample record: ", 1)[1].split(chr(10), 1)[0])) if Recorder.ollama_calls else set()
        check("privilege keys never shown to the LLM", "is_admin" not in prompt_keys)
        reg = {x["alias"]: x["canonical"] for x in c.get("/api/v1/schema/registry", headers=V).json()["learned"]}
        check("hostile/ill-typed LLM mappings rejected", reg.get("id_orig_p") is None and "is_admin" not in reg, str(reg))
        check("privilege key in LLM test record stripped", r["outcome"] in ("CANONICAL", "QUARANTINED") and "mass_assignment:is_admin" in r["threats"])

        print("\n[4] secrets, human review, manual resolution, duplicates")
        sec = c.post("/api/v1/ingest", headers=N, json={"ts": time.time(), "peer_x": "10.7.7.7", "kind_x": "login",
                                                        "auth": "Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123"}).json()
        time.sleep(1.5)
        pend = [p for p in c.get("/api/v1/dlq/pending?limit=1000", headers=V).json() if p["record_id"] == sec["record_id"]]
        check("secret-bearing record -> PENDING_HUMAN_REVIEW", pend and pend[0]["status"] == "PENDING_HUMAN_REVIEW")
        cards = [e for e in Recorder.received if e.get("event") == "analyst_review_required" and e.get("record_id") == sec["record_id"]]
        check("n8n analyst review card sent, secret redacted", cards and "abcdefghijklmnop" not in json.dumps(cards[0]))
        learn = c.post("/api/v1/schema/learn-and-replay", headers=A, json={"mappings": {"peer_x": "source_ip", "kind_x": "event_type"}}).json()
        rec = c.get(f"/api/v1/records/{sec['record_id']}", headers=V).json()
        check("analyst mapping -> MANUALLY_RESOLVED, secret not projected", rec["dlq"]["status"] == "MANUALLY_RESOLVED"
              and "abcdefghijklmnop" not in json.dumps(rec["canonical"]), f"learned {learn['learned']}")
        dup = c.post("/api/v1/ingest", headers=N, json=json.loads(json.dumps(c.get(f"/api/v1/records/{res['clean']['record_id']}", headers=V).json()["raw"]))).json()
        check("exact replay blocked", dup["outcome"] == "DUPLICATE")

        print("\n[5] inbound n8n commands")
        cmds = {a: c.post("/api/v1/webhooks/n8n", headers=A, json={"action": a}).status_code for a in ("verify_chain", "metrics", "heal_all", "stream_stop")}
        q = c.post("/api/v1/ingest", headers=N, json={"ts": time.time(), "blob": "x"}).json()
        heal = c.post("/api/v1/webhooks/n8n", headers=A, json={"action": "heal", "record_id": q["record_id"]})
        check("n8n actions verify_chain/metrics/heal_all/stream_stop/heal", all(v == 200 for v in cmds.values()) and heal.status_code == 200, str(cmds))
        check("n8n bad action -> 422", c.post("/api/v1/webhooks/n8n", headers=A, json={"action": "drop_tables"}).status_code == 422)

        print("\n[6] receivers: syslog (UDP) + log tail")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            for i in range(10):
                s.sendto(f"<38>Oct 15 10:00:{i:02d} bastion sshd[1]: Failed password for root from 203.0.113.{i} port 22".encode(),
                         ("127.0.0.1", syslog_port))
        with open(eve, "a") as fh:
            fh.write(json.dumps({"timestamp": "2026-10-15T10:00:00.000000+0000", "event_type": "alert", "src_ip": "185.220.101.9",
                                 "dest_ip": "10.0.0.5", "alert": {"signature": "ET SCAN", "severity": 1}}) + "\n")
        time.sleep(2)
        rv = c.get("/api/v1/metrics", headers=V).json()["receivers"]
        check("syslog + tail ingested", rv["received"] == rv["ingested"] == 11 and rv["dropped"] == 0, str(rv))

        print("\n[7] every stream mode")
        has_data = lambda d: os.path.isdir(os.path.join(ROOT, "data", d)) and any(
            f.lower().endswith(".csv") for f in os.listdir(os.path.join(ROOT, "data", d)))  # CI has no datasets: expect refusal
        modes_expect = {"dataset": True, "unsw-nb15": has_data("UNSW-NB15"), "ton-iot": has_data("TON_IoT"),
                        "cse-cic-ids2018": has_data("CSE-CIC-IDS2018"), "cic-ids2017": has_data("CIC-IDS2017"),
                        "live-threatfox": False, "live-urlhaus-api": False}
        if not args.offline:
            modes_expect.update({"live-urlhaus": True, "live-wikimedia": True, "live-feodo": True})
        for mode, should_run in modes_expect.items():
            before = c.get("/api/v1/metrics", headers=V).json()["total_ingested"]
            r = c.post("/api/v1/stream/start", headers=N, json={"mode": mode, "rate": 50})
            if not should_run:
                check(f"mode {mode} refused with reason", r.status_code == 422, r.json().get("detail", "")[:70])
                continue
            for _ in range(60):
                time.sleep(0.5)
                m = c.get("/api/v1/metrics", headers=V).json()
                if m["total_ingested"] - before >= 10:
                    break
            check(f"mode {mode} streams", m["total_ingested"] - before >= 10 and not m["stream"]["fallback"],
                  f"+{m['total_ingested'] - before} records, error={m['stream']['error']}")
            c.post("/api/v1/stream/stop", headers=N)

        print("\n[8] streamer CLI")
        cli = subprocess.run([PY, "real_data_streamer.py", "--mode", "dataset", "--rate", "50", "--count", "15", "--url", base,
                              "--api-key", keys["analyst"]], cwd=ROOT, capture_output=True, text=True, timeout=60)
        check("CLI streams with API key", cli.returncode == 0 and cli.stdout.count("\n") >= 14, f"{cli.stdout.count(chr(10))} lines")
        nokey = subprocess.run([PY, "real_data_streamer.py", "--count", "1", "--url", base], cwd=ROOT, capture_output=True, text=True,
                               env={k: v for k, v in os.environ.items() if k != "SRDP_API_KEY"})
        check("CLI refuses without key", nokey.returncode != 0 and "API key" in nokey.stderr)

        print("\n[9] concurrency burst + chain audit")
        def one(i):
            t0 = time.perf_counter()
            r = httpx.post(f"{base}/api/v1/ingest", headers=N, timeout=30, json={
                "timestamp": "2026-10-15T12:00:00Z", "source_ip": f"10.{i // 250}.{i % 250}.1", "event_type": "burst",
                "user_id": f"u{i}-{uuid.uuid4().hex[:6]}", "payload_size": i})
            return r.status_code, r.json().get("outcome"), (time.perf_counter() - t0) * 1000
        t0 = time.perf_counter()
        with cf.ThreadPoolExecutor(16) as ex:
            out = list(ex.map(one, range(1500)))
        wall = time.perf_counter() - t0
        lat = sorted(x[2] for x in out)
        check("1,500 concurrent ingests, 0 errors", all(s == 200 and o == "CANONICAL" for s, o, _ in out),
              f"{1500 / wall:.0f} req/s over HTTP, p50 {lat[750]:.1f} ms, p95 {lat[1425]:.1f} ms")
        def batch(i):
            r = httpx.post(f"{base}/api/v1/ingest", headers=N, timeout=60, json=[{
                "timestamp": "2026-10-15T12:00:00Z", "source_ip": f"10.200.{i}.{j}", "event_type": "batch",
                "user_id": f"b{i}-{j}-{uuid.uuid4().hex[:6]}"} for j in range(100)])
            return r.status_code, r.json().get("count")
        t0 = time.perf_counter()
        with cf.ThreadPoolExecutor(8) as ex:
            bout = list(ex.map(batch, range(40)))
        bwall = time.perf_counter() - t0
        check("4,000 records in 40 batched requests, 0 errors", all(s == 200 and n == 100 for s, n in bout),
              f"{4000 / bwall:.0f} records/s over HTTP (one transaction per batch)")
        prom = c.get("/metrics", headers=V).text
        check("Prometheus metrics expose ingest counters and latency histogram",
              "adapt_ingest_records_total" in prom and "adapt_ingest_request_ms_bucket" in prom)
        chain = c.get("/api/v1/vault/verify-chain", headers=V).json()
        check("vault chain SECURE after burst", chain["status"] == "SECURE", f"{chain['records_checked']} records, {chain['verify_ms']} ms")
        audit = c.get("/api/v1/audit?limit=2000", headers=A).json()
        burst_rows = sum(a["path"] == "/api/v1/ingest" and a["status"] == 200 for a in audit)
        check("audit log keeps control-plane writes and denials, not data-plane ingests",
              any(a["status"] == 403 for a in audit) and any(a["path"].startswith("/api/v1/schema") for a in audit) and burst_rows == 0,
              f"{len(audit)} audit rows, {burst_rows} for successful ingests")

        print("\n[10] n8n workflow file")
        wf = json.load(open(os.path.join(ROOT, "n8n_workflow.json"), encoding="utf-8"))
        names = [n["name"] for n in wf["nodes"]]
        targets = {t["node"] for v in wf["connections"].values() for out in v["main"] for t in out}
        http_nodes = [n for n in wf["nodes"] if n["type"] == "n8n-nodes-base.httpRequest"]
        check("workflow: unique nodes, valid connections", len(names) == len(set(names)) and targets <= set(names) and set(wf["connections"]) <= set(names))
        check("workflow: every HTTP node sends X-API-Key", all(n["parameters"].get("headerParameters", {}).get("parameters", [{}])[0].get("name") == "X-API-Key" for n in http_nodes))
        used = {"/api/v1/" + n["parameters"]["url"].split("/api/v1/")[1].split("'")[0].rstrip("/") for n in http_nodes}
        routes = set(c.get("/api/v1/openapi.json", headers=A).json()["paths"])
        missing = [u for u in used if not any(r == u or r.startswith(u + "/{") for r in routes)]
        check("workflow: every called endpoint exists on the server", not missing, f"{sorted(used)} missing={missing}")
    finally:
        if args.docker:
            subprocess.run(["docker", "stop", cname], capture_output=True)
        proc.terminate()
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()
        mock.shutdown()
        log.close()

    failed = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed" + (f"; server log: {os.path.join(tmp, 'server.log')}" if failed else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
