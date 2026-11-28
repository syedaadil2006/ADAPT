"""Benchmark ADAPT on the REAL datasets in ./data and write reports/dataset_benchmark.{md,json}.

Run:  python dataset_benchmark.py [--rows 20000] [--seed 7]

Per dataset, a seeded uniform random sample (reservoir) of real rows goes through the full pipeline
(vault -> flatten -> threat scan -> T1/T2 mapping -> validation -> canonical/DLQ), then the agent triad heals the DLQ.
Reported: acceptance, quarantine reasons, canonical field coverage, latency/throughput and the adversarial-flag
false-positive rate on benign traffic. Where a dataset records HTTP payloads, every row in the full dataset that
carries one is also scanned to measure payload-detection precision and recall against the dataset's labels.
"""
import argparse
import collections
import json
import os
import random
import sys
import tempfile
import time

os.environ.setdefault("SRDP_DISABLE_LLM", "1")

import real_data_streamer as rds
from agentic_healer import AgenticHealer
from pipeline_engine import CANONICAL, SchemaEngine, deep_decode
from storage import Storage

ROOT = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(ROOT, "data")
EN_DASH = "–"

# name, folder, row reader, label column(s), benign labels, web-attack labels, column holding the HTTP payload
DATASETS = [
    ("UNSW-NB15", "UNSW-NB15", lambda p: rds.unsw_rows(p), ("attack_cat",), {"normal"}, set(), None),
    ("TON_IoT", "TON_IoT", lambda p: rds.header_csv_rows(p, "SRDP_TONIOT_PATH", "ton-iot"), ("type",), {"normal"},
     {"xss", "injection"}, "http_uri"),
    ("CSE-CIC-IDS2018", "CSE-CIC-IDS2018", lambda p: rds.header_csv_rows(p, "SRDP_CICIDS2018_PATH", "cse-cic-ids2018"),
     ("Label",), {"benign"}, {"sql injection", "brute force -xss", "brute force -web"}, None),
    ("CIC-IDS2017", "CIC-IDS2017", lambda p: rds.cicids_rows(p), (" Label", "Label"), {"benign"},
     {f"web attack {EN_DASH} xss", f"web attack {EN_DASH} sql injection"}, None),
]


def reservoir(rows, k, rng):
    sample, seen = [], 0
    for item in rows:
        seen += 1
        if len(sample) < k:
            sample.append(item)
        else:
            j = rng.randrange(seen)
            if j < k:
                sample[j] = item
    return sample, seen


def pct(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(q * (len(xs) - 1))))] if xs else 0.0


def label_of(row, cols):
    for c in cols:
        if c in row:
            return (row[c] or "").strip()
    return ""


def hostile_threats(threats):
    return any(not t.startswith("mass_assignment") for t in threats)


def payload_eval(path, reader, label_cols, web, payload_col, engine):
    """Every row in the full dataset that carries an HTTP payload: does the threat scan flag the web attacks?"""
    tp = fp = fn = tn = inert = 0
    missed = []
    for row, _ in reader(path):
        value = (row.get(payload_col) or "").strip()
        if value in ("", "-"):
            continue
        is_attack = label_of(row, label_cols).lower() in web
        flagged = hostile_threats(engine.transform(row)["threats"])
        tp += is_attack and flagged
        fn += is_attack and not flagged
        fp += (not is_attack) and flagged
        tn += (not is_attack) and not flagged
        if is_attack and not flagged:
            # labelled at flow level: many "attack" requests carry no markup/script at all (e.g. ?name=admin/)
            if not any(c in deep_decode(value) for c in "<>\"'`") and "script" not in deep_decode(value).lower():
                inert += 1
            elif len(missed) < 6:
                missed.append(value[:100])
    return {"column": payload_col, "rows_with_payload": tp + fp + fn + tn, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision_pct": round(100 * tp / (tp + fp), 1) if tp + fp else None,
            "recall_pct": round(100 * tp / (tp + fn), 1) if tp + fn else None,
            "missed_without_attack_content": inert,
            "recall_on_attack_content_pct": round(100 * tp / (tp + fn - inert), 1) if tp + fn - inert else None,
            "missed_examples": missed}


def run_dataset(name, folder, reader, label_cols, benign, web, payload_col, n, seed):
    path = os.path.join(DATA, folder)
    if not os.path.isdir(path) or not any(f.lower().endswith(".csv") for f in os.listdir(path)):
        return {"dataset": name, "skipped": f"no CSVs in data/{folder}"}
    t0 = time.perf_counter()
    sample, total = reservoir(reader(path), n, random.Random(seed))
    read_s = time.perf_counter() - t0

    st = Storage(os.path.join(tempfile.mkdtemp(prefix=f"srdp-bench-{folder}-"), "bench.db"))
    eng = SchemaEngine(st)
    healer = AgenticHealer(st, eng)
    lat, results = [], []
    t0 = time.perf_counter()
    for row, src in sample:
        res = eng.ingest(row, src)
        lat.append(res["latency_ms"])
        results.append((label_of(row, label_cols), res))
    ingest_s = time.perf_counter() - t0
    heal = healer.heal_all()
    final = {r["record_id"]: st.dlq_get(r["record_id"]) for _, r in results}

    def hostile(r):
        dlq = final[r["record_id"]]
        return hostile_threats(r["threats"]) or bool(dlq and dlq["status"] == "BLOCKED_ADVERSARIAL")

    accepted = [r for _, r in results if r["outcome"] == "CANONICAL"]
    dups = sum(r["outcome"] == "DUPLICATE" for _, r in results)
    unique = max(1, len(sample) - dups)  # exact repeats are blocked by the vault's replay protection, by design
    replayed = sum(1 for d in final.values() if d and d["status"] == "REPLAYED")
    still = sum(1 for d in final.values() if d and d["status"] == "QUARANTINED")
    benign_rows = [r for lbl, r in results if lbl.lower() in benign and r["outcome"] != "DUPLICATE"]
    web_rows = [r for lbl, r in results if lbl.lower() in web and r["outcome"] != "DUPLICATE"]
    fp = sum(hostile(r) for r in benign_rows)

    return {
        "dataset": name, "rows_in_dataset": total, "rows_sampled": len(sample), "read_seconds": round(read_s, 1),
        "duplicates_blocked": dups, "accepted": len(accepted), "accepted_pct": round(100 * len(accepted) / unique, 2),
        "quarantine_reasons": dict(collections.Counter(r["reason"].split(":")[0] for _, r in results if r["reason"]).most_common()),
        "healer": {"learned": heal["learned"], "replayed": replayed, "blocked": heal["blocked"], "still_quarantined": still},
        "final_canonical_pct": round(100 * (len(accepted) + replayed) / unique, 2),
        "field_coverage_pct": {c: round(100 * sum(c in r["canonical"] for r in accepted) / len(accepted), 1) if accepted else 0.0
                               for c in CANONICAL},
        "latency_ms": {"p50": round(pct(lat, .5), 3), "p95": round(pct(lat, .95), 3), "p99": round(pct(lat, .99), 3)},
        "ingest_rows_per_s": round(len(sample) / ingest_s, 1),
        "labels": dict(collections.Counter(lbl for lbl, _ in results).most_common()),
        "benign_rows": len(benign_rows), "benign_false_positives": fp,
        "benign_fp_rate_pct": round(100 * fp / len(benign_rows), 3) if benign_rows else None,
        "web_attack_rows": len(web_rows), "web_attack_flagged": sum(hostile(r) for r in web_rows),
        "flagged_by_label": dict(collections.Counter(lbl for lbl, r in results if hostile(r)).most_common()),
        "vault": st.verify_chain()["status"],
        "payload_eval": payload_eval(path, reader, label_cols, web, payload_col, eng) if payload_col else None,
    }


def to_markdown(results, n, seed):
    out = ["# ADAPT benchmark on real datasets", "",
           f"Seeded uniform random sample of up to {n:,} real rows per dataset (seed {seed}), full pipeline including "
           "vault writes, then one agent-triad heal pass. Generated by `python dataset_benchmark.py`.", "",
           "| Dataset | Rows in data | Sampled | Exact duplicates blocked | Accepted on ingest* | Canonical after heal* | p50 ms | "
           "p95 ms | Rows/s | Benign false-alarm rate | Vault |",
           "|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in results:
        if "skipped" in r:
            out.append(f"| {r['dataset']} | — | — | — | skipped: {r['skipped']} | | | | | | |")
            continue
        fp = "n/a" if r["benign_fp_rate_pct"] is None else f"{r['benign_fp_rate_pct']}% ({r['benign_false_positives']}/{r['benign_rows']:,})"
        out.append(f"| {r['dataset']} | {r['rows_in_dataset']:,} | {r['rows_sampled']:,} | {r['duplicates_blocked']:,} | {r['accepted_pct']}% | "
                   f"{r['final_canonical_pct']}% | {r['latency_ms']['p50']} | {r['latency_ms']['p95']} | {r['ingest_rows_per_s']:,} | "
                   f"{fp} | {r['vault']} |")
    out += ["", "\\* of unique rows. Exact repeats of an already-vaulted payload are blocked by replay protection "
            "(real flow datasets contain identical rows)."]
    for r in results:
        if "skipped" in r:
            continue
        cov = ", ".join(f"{k} {v}%" for k, v in r["field_coverage_pct"].items())
        out += ["", f"## {r['dataset']}", "",
                f"- **Quarantine reasons:** {r['quarantine_reasons'] or 'none'}",
                f"- **Healer:** learned {r['healer']['learned'] or 'nothing'}; replayed {r['healer']['replayed']}, "
                f"blocked {r['healer']['blocked']}, still quarantined {r['healer']['still_quarantined']}",
                f"- **Canonical field coverage (accepted rows):** {cov}",
                f"- **Labels in sample:** {r['labels']}",
                f"- **Flagged as adversarial, by true label:** {r['flagged_by_label'] or 'none'}",
                f"- p99 latency {r['latency_ms']['p99']} ms; full-file read {r['read_seconds']} s"]
        if r["web_attack_rows"]:
            out.append(f"- **Web-attack flows in sample:** {r['web_attack_rows']:,}, {r['web_attack_flagged']} flagged. Most flows "
                       "belonging to a web attack carry no HTTP payload, so this is not a detection rate; see the payload row below.")
        pe = r["payload_eval"]
        if pe:
            out.append(f"- **Payload detection over the full dataset (every row with a `{pe['column']}` value):** "
                       f"{pe['rows_with_payload']:,} rows; precision {pe['precision_pct']}%, recall {pe['recall_pct']}% "
                       f"(TP {pe['tp']}, FP {pe['fp']}, FN {pe['fn']}, TN {pe['tn']})")
            out.append(f"  - {pe['missed_without_attack_content']} of the {pe['fn']} misses contain no markup or script at all "
                       f"(attack-session requests labelled at flow level); recall on rows that carry attack content: "
                       f"**{pe['recall_on_attack_content_pct']}%**")
            if pe["missed_examples"]:
                out.append("  - Missed rows that do carry attack content (examples): " + "; ".join(f"`{m}`" for m in pe["missed_examples"]))
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--rows", type=int, default=20000)
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()
    results = []
    for name, folder, reader, cols, benign, web, payload_col in DATASETS:
        print(f"... {name}", file=sys.stderr, flush=True)
        results.append(run_dataset(name, folder, reader, cols, benign, web, payload_col, args.rows, args.seed))
    os.makedirs(os.path.join(ROOT, "reports"), exist_ok=True)
    md = to_markdown(results, args.rows, args.seed)
    open(os.path.join(ROOT, "reports", "dataset_benchmark.md"), "w", encoding="utf-8").write(md)
    json.dump(results, open(os.path.join(ROOT, "reports", "dataset_benchmark.json"), "w", encoding="utf-8"), indent=2)
    sys.stdout.reconfigure(encoding="utf-8")
    print(md)


if __name__ == "__main__":
    main()
