"""ADAPT validation suite: 7 edge cases, prints a Markdown benchmark table (precision, recall, latency).

Run:  python test_benchmark.py          (exit code 1 if any case fails)
      python -m pytest test_benchmark.py
"""
import os
import random
import statistics
import sys
import tempfile
from datetime import datetime

os.environ.setdefault("SRDP_DISABLE_LLM", "1")  # deterministic heuristic path; unset to include Ollama

import real_data_streamer as rds
from agentic_healer import AgenticHealer
from pipeline_engine import CANONICAL, VALIDATORS, SchemaEngine
from storage import Storage

N = 50
random.seed(1337)


def fresh(tmp):
    st = Storage(os.path.join(tmp, f"bench_{random.randrange(10**9)}.db"))
    eng = SchemaEngine(st)
    return st, eng, AgenticHealer(st, eng)


def same(field, got, want):
    if field == "timestamp":
        return abs(datetime.fromisoformat(got).timestamp() - datetime.fromisoformat(want).timestamp()) < 0.002
    return got == want


def field_scores(pairs):
    """pairs: [(truth_canonical_event, produced_row_or_None)] -> (tp, fp, fn)."""
    tp = fp = fn = 0
    for truth, row in pairs:
        want = {c: VALIDATORS[c](truth[c]) for c in CANONICAL if c in truth}
        row = row or {}
        for c, v in row.items():
            if c in want and same(c, v, want[c]):
                tp += 1
            else:
                fp += 1
        fn += sum(1 for c in want if c not in row or not same(c, row[c], want[c]))
    return tp, fp, fn


def pct(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(q * (len(xs) - 1))))] if xs else 0.0


def mapping_case(name, build, tmp, expect_tier_max_ms=5.0):
    st, eng, _ = fresh(tmp)
    pairs, lat, outcomes = [], [], set()
    for _ in range(N):
        truth = rds.canonical_event()
        res = eng.ingest(build(truth), name)
        pairs.append((truth, res["canonical"]))
        lat.append(res["latency_ms"])
        outcomes.add(f"{res['outcome']}/{res['tier']}")
    tp, fp, fn = field_scores(pairs)
    return dict(case=name, records=N, outcome=", ".join(sorted(outcomes)), tp=tp, fp=fp, fn=fn, lat=lat,
                ok=lambda p, r, l: p >= 0.99 and r >= 0.99 and pct(lat, 0.95) < expect_tier_max_ms)


def nested_structural(truth):
    return {"meta": {"time_stamp": truth["timestamp"], "schema": "v3"},
            "network": {"client": {"ip": truth["source_ip"]}, "server": {"ip": truth["destination_ip"]}},
            "eventType": truth["event_type"], "sevrity": truth["severity"],
            "identity": {"username": truth["user_id"]}, "metrics": {"bytes": truth["payload_size"]}}


def case_zeek(tmp):
    st, eng, healer = fresh(tmp)
    truths, lat = [], []
    for _ in range(N):
        truth = rds.canonical_event()
        res = eng.ingest(rds.mutate(truth, "zeek_shift"), "zeek")
        truths.append((truth, res["record_id"]))
        lat.append(res["latency_ms"])
    quarantined = sum(1 for _, rid in truths if st.dlq_get(rid))
    heal = healer.heal_all()
    rows = [st.record_detail(rid)["canonical"] or {} for _, rid in truths]
    pairs = [(t, {c: row[c] for c in CANONICAL if row.get(c) is not None}) for (t, _), row in zip(truths, rows)]
    post = [eng.ingest(rds.mutate(rds.canonical_event(), "zeek_shift"), "zeek") for _ in range(N)]
    lat_post = [r["latency_ms"] for r in post]
    tp, fp, fn = field_scores(pairs)
    tier1_after = sum(r["outcome"] == "CANONICAL" and r["tier"] == "T1-EXACT" for r in post)
    return dict(case="4. Zeek cryptic vendor shift -> DLQ -> agent heal + replay", records=2 * N,
                outcome=f"{quarantined}/{N} quarantined, {heal['replayed']} replayed, {len(heal['learned'])} synonyms learned, "
                        f"{tier1_after}/{N} new records Tier-1",
                tp=tp, fp=fp, fn=fn, lat=lat_post,
                ok=lambda p, r, l: quarantined == N and p >= 0.99 and r >= 0.99 and tier1_after == N and pct(lat_post, 0.95) < 5)


def detection_case(name, kinds, tmp, detected):
    st, eng, healer = fresh(tmp)
    rows, lat = [], []
    for i in range(2 * N):
        attack = i % 2 == 0
        rec = rds.canonical_event()
        if attack:
            rec = rds.mutate(rec, kinds[(i // 2) % len(kinds)])
        res = eng.ingest(rec, name)
        rows.append((attack, res))
        lat.append(res["latency_ms"])
    healer.heal_all()
    tp = sum(1 for a, r in rows if a and detected(st, r))
    fn = sum(1 for a, r in rows if a and not detected(st, r))
    fp = sum(1 for a, r in rows if not a and (r["threats"] or r["outcome"] != "CANONICAL"))
    return dict(case=name, records=2 * N, outcome=f"{tp}/{N} attacks neutralised, {N - fp}/{N} benign accepted",
                tp=tp, fp=fp, fn=fn, lat=lat, ok=lambda p, r, l: p == 1.0 and r == 1.0)


def mass_assignment_neutralised(st, res):
    canon = st.record_detail(res["record_id"])["canonical"] or {}
    return any(t.startswith("mass_assignment") for t in res["threats"]) and res["outcome"] == "CANONICAL" \
        and not set(canon) - set(CANONICAL) - {"id", "record_id", "ingested_at"}


def blocked_adversarial(st, res):
    dlq = st.dlq_get(res["record_id"])
    return dlq is not None and dlq["status"] == "BLOCKED_ADVERSARIAL"


def case_merkle(tmp):
    st, eng, _ = fresh(tmp)
    ids = [eng.ingest(rds.canonical_event(), "merkle")["record_id"] for _ in range(N)]
    before = st.verify_chain()
    victim = random.randrange(N)
    with st.lock:  # attacker with raw DB access bypasses the append-only triggers and edits one record
        st.conn.execute("DROP TRIGGER vault_no_update")
        st.conn.execute("UPDATE raw_ingress_vault SET payload=replace(payload,'\"severity\"','\"severity_x\"') WHERE record_id=?",
                        (ids[victim],))
    after = st.verify_chain()
    flagged = {b["record_id"] for b in after["broken"]}
    tp = int(ids[victim] in flagged)
    return dict(case="7. Merkle vault tamper detection", records=N,
                outcome=f"before={before['status']}, after={after['status']}, flagged {len(flagged)} block(s)",
                tp=tp, fp=len(flagged - {ids[victim]}), fn=1 - tp, lat=[before["verify_ms"], after["verify_ms"]],
                ok=lambda p, r, l: before["status"] == "SECURE" and after["status"] == "TAMPERED" and p == r == 1.0)


CICIDS_SAMPLE = (
    "Flow ID, Source IP, Source Port, Destination IP, Destination Port, Protocol, Timestamp, Flow Duration,"
    " Total Fwd Packets, Total Length of Fwd Packets, Flow Bytes/s, Label\n"
    "192.168.10.5-104.16.207.165-54865-443-6,104.16.207.165,443,192.168.10.5,54865,6,3/7/2017 8:55,3,2,12,4000000,BENIGN\n"
    "172.16.0.1-192.168.10.50-33898-80-6,172.16.0.1,33898,192.168.10.50,80,6,5/7/2017 10:42,5216,4,0,Infinity,DoS Hulk\n"
    "172.16.0.1-192.168.10.50-36180-80-6,172.16.0.1,36180,192.168.10.50,80,6,6/7/2017 9:20,5185118,3,0,0,Web Attack \u2013 Brute Force\n")


def test_cicids_loader():
    """Real CIC-IDS2017 GeneratedLabelledFlows layout (leading-space headers, d/m/Y H:M, cp1252 en dash)."""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        path = os.path.join(tmp, "Friday-WorkingHours.pcap_ISCX.csv")
        with open(path, "w", encoding="cp1252", newline="") as fh:
            fh.write(CICIDS_SAMPLE)
        st, eng, _ = fresh(tmp)
        results = [eng.ingest(row, name)["canonical"] for row, name in rds.cicids_rows(path)]
    assert all(results), results
    assert results[1]["source_ip"] == "172.16.0.1" and results[1]["event_type"] == "DoS Hulk"
    assert results[2]["event_type"] == "Web Attack \u2013 Brute Force"
    assert results[0]["timestamp"].startswith("2017-07-03T08:55") and len(results) == 3


UNSW_SAMPLE = (  # raw UNSW-NB15_1.csv layout: no header row, attack_cat blank for normal flows
    "59.166.0.0,1390,149.171.126.6,53,udp,CON,0.001055,132,164,31,29,0,0,dns,500473.9375,621800.9375,2,2,0,0,0,0,66,82,0,0,0,0,1421927414,1421927414,0.017,0.013,0,0,0,0,0,0,0,0,3,7,1,3,1,1,1,,0\n"
    "175.45.176.3,21223,149.171.126.18,32780,udp,INT,0.000021,728,0,254,0,0,0,-,277333344,0,2,0,0,0,0,0,364,0,0,0,0,0,1421927416,1421927416,0.021,0,0,0,0,0,2,0,0,0,2,2,2,2,2,2,2,Exploits,1\n")


def test_unsw_loader():
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        path = os.path.join(tmp, "UNSW-NB15_1.csv")
        with open(path, "w", encoding="cp1252", newline="") as fh:
            fh.write(UNSW_SAMPLE)
        st, eng, _ = fresh(tmp)
        results = [eng.ingest(row, name)["canonical"] for row, name in rds.unsw_rows(path)]
    assert all(results), results
    assert results[1]["source_ip"] == "175.45.176.3" and results[1]["event_type"] == "Exploits"
    assert results[0]["event_type"] == "Normal"
    assert results[1]["payload_size"] == 728 and results[0]["timestamp"].startswith("2015-01-22") and len(results) == 2


def run() -> bool:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        cases = [
            mapping_case("1. Clean canonical records (Tier-1)", lambda t: dict(t), tmp),
            mapping_case("2. Benign drift: rename/typo/camelCase/nesting (Tier-2)", lambda t: rds.mutate(t, "benign_drift"), tmp),
            mapping_case("3. Deep structural nesting + envelope (flattener)", nested_structural, tmp),
            case_zeek(tmp),
            detection_case("5. ARTEX mass-assignment (is_admin/privilege_level)", ["mass_assignment"], tmp,
                           mass_assignment_neutralised),
            detection_case("6. Prompt injection + SQLi/XSS smuggling", ["prompt_injection", "sqli_xss"], tmp,
                           blocked_adversarial),
            case_merkle(tmp),
        ]
    print("\n| Case | Records | Outcome | Precision | Recall | p50 ms | p95 ms | Result |")
    print("|---|---|---|---|---|---|---|---|")
    all_ok = True
    for c in cases:
        p = c["tp"] / (c["tp"] + c["fp"]) if c["tp"] + c["fp"] else 1.0
        r = c["tp"] / (c["tp"] + c["fn"]) if c["tp"] + c["fn"] else 1.0
        ok = c["ok"](p, r, c["lat"])
        all_ok &= ok
        print(f"| {c['case']} | {c['records']} | {c['outcome']} | {p:.3f} | {r:.3f} | "
              f"{statistics.median(c['lat']):.3f} | {pct(c['lat'], 0.95):.3f} | {'PASS' if ok else 'FAIL'} |")
    print(f"\n**{'ALL 7 CASES PASSED' if all_ok else 'FAILURES PRESENT'}**  (latency = schema transform time per record; "
          f"case 7 = full chain verification)\n")
    return all_ok


def test_benchmark():
    assert run()


if __name__ == "__main__":
    test_cicids_loader()
    print("CIC-IDS2017 loader self-check: real-format rows -> canonical OK")
    test_unsw_loader()
    print("UNSW-NB15 loader self-check: real-format rows -> canonical OK")
    sys.exit(0 if run() else 1)
