"""Tri-Cluster swarm: the 7 BYTE04 scoring cases through the live app, plus secret masking and human-review routing."""
import os
import time

import test_swarm_pipeline as suite


def test_seven_scoring_cases(app_ctx):
    client, keys, server = app_ctx
    rows = suite.run(client, keys["admin"], os.environ["SRDP_DB"])
    assert all(r["ok"] for r in rows), suite.report(rows)


def test_secret_is_masked_on_fast_path(client, keys):
    h = {"X-API-Key": keys["analyst"]}
    r = client.post("/api/v1/ingest", headers=h, json={
        "timestamp": "2026-10-15T11:00:00Z", "source_ip": "10.1.1.1", "event_type": "api_call",
        "user_id": "ghp_" + "a" * 36}).json()
    assert r["outcome"] == "CANONICAL" and r["canonical"]["user_id"] == "[REDACTED]"
    assert any(s["reason"].startswith("secret_redacted:github_token") for s in r["stripped"])


def test_secret_in_quarantined_record_goes_to_human_review(client, keys):
    h = {"X-API-Key": keys["analyst"]}
    r = client.post("/api/v1/ingest", headers=h, json={
        "ts": time.time(), "peer": "10.9.9.9", "note": "Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123"}).json()
    assert r["outcome"] == "QUARANTINED"
    rows = []
    for _ in range(100):
        rows = [x for x in client.get("/api/v1/dlq/pending?limit=1000", headers=h).json() if x["record_id"] == r["record_id"]]
        if rows and rows[0]["status"] == "PENDING_HUMAN_REVIEW":
            break
        time.sleep(0.05)
    card = rows[0]["agent_consensus_data"]["soar_card"]
    assert rows[0]["status"] == "PENDING_HUMAN_REVIEW" and card["security_clearance"] == "REQUIRES_HUMAN_OVERSIGHT"
    assert "abcdefghijklmnop" not in str(card)  # the review card never carries the secret
