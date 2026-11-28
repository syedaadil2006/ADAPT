"""The trained flow classifiers flag real attack flows (UNSW-NB15 and CSE-CIC-IDS2018) without quarantining them on that
basis, and stay silent on records that are not flows."""
import itertools
import os
import uuid

import pytest

from flow_classifier import MODEL_DIR
from real_data_streamer import header_csv_rows, unsw_rows

DATA = os.path.join(os.path.dirname(MODEL_DIR), "data")
UNSW = os.path.join(DATA, "UNSW-NB15", "UNSW-NB15_4.csv")
CIC = os.path.join(DATA, "CSE-CIC-IDS2018", "Friday-16-02-2018_TrafficForML_CICFlowMeter.csv")


def flagged(res, model):
    return any(t.startswith("ml_flow:attack") and t.endswith("model=" + model) for t in res["threats"])


@pytest.mark.skipif(not os.path.exists(UNSW), reason="UNSW-NB15_4.csv absent")
def test_flags_real_unsw_attack_on_fast_path(client, keys):
    N = {"X-API-Key": keys["analyst"]}
    rows = itertools.islice(unsw_rows(UNSW), 200000)
    attack = next(r for r, _ in rows if r["Label"] == "1" and r["attack_cat"] in ("DoS", "Exploits", "Reconnaissance"))
    # first sight of the format pays the one-off Tier-2 key matching; the fast path is measured on the cached format
    client.post("/api/v1/ingest", json={**attack, "nonce": uuid.uuid4().hex}, headers=N)
    a = client.post("/api/v1/ingest", json={**attack, "nonce": uuid.uuid4().hex}, headers=N).json()
    assert a["outcome"] == "CANONICAL" and flagged(a, "unsw_nb15"), a["threats"]
    assert a["latency_ms"] < 5
    plain = client.post("/api/v1/ingest", headers=N, json={"timestamp": "2026-10-16T10:00:00Z", "source_ip": "10.0.0.1",
                                                        "event_type": "login", "sbytes": 99999999, "n": uuid.uuid4().hex}).json()
    assert not any(t.startswith("ml_flow") for t in plain["threats"])
    assert client.get("/api/v1/security/telemetry", headers=N).json()["ml_flow_attacks_flagged"] >= 1


@pytest.mark.skipif(not os.path.exists(CIC), reason="CSE-CIC-IDS2018 Friday-16-02 absent")
def test_flags_real_cic_dos_flow(client, keys):
    N = {"X-API-Key": keys["analyst"]}
    rows = itertools.islice(header_csv_rows(CIC, "SRDP_CICIDS2018_PATH", "cse-cic-ids2018"), 400000)
    dos = next(r for r, _ in rows if r["Label"].startswith("DoS"))
    res = client.post("/api/v1/ingest", json={**dos, "nonce": uuid.uuid4().hex}, headers=N).json()
    # processed IDS2018 rows have no source IP, so they are quarantined for MISSING_MANDATORY, not for the ML flag
    assert flagged(res, "cse_cic_ids2018") and res["reason"].startswith("MISSING_MANDATORY"), res
