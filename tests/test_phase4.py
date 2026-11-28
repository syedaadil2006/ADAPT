"""Phase 4: group commit, atomic records, load shedding, Prometheus metrics, data-plane audit policy."""
import time
import uuid

import pytest


def rec(**kw):
    return {"timestamp": "2026-10-15T12:00:00Z", "source_ip": "10.9.0.1", "event_type": "p4",
            "user_id": f"u-{uuid.uuid4().hex[:8]}", **kw}


def test_metrics_requires_key_and_is_prometheus_text(client, keys):
    assert client.get("/metrics").status_code == 401
    client.post("/api/v1/ingest", json=rec(), headers={"X-API-Key": keys["analyst"]})
    r = client.get("/metrics", headers={"Authorization": f"Bearer {keys['viewer']}"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/plain")
    lines = r.text.splitlines()
    assert any(l.startswith('adapt_ingest_records_total{outcome="CANONICAL"}') for l in lines)
    assert "# TYPE adapt_ingest_request_ms histogram" in lines and "# TYPE adapt_dlq_records gauge" in lines
    buckets = [int(l.split()[-1]) for l in lines if l.startswith("adapt_ingest_request_ms_bucket")]
    assert buckets == sorted(buckets) and buckets[-1] >= 1  # cumulative-style, +Inf holds every request
    for l in lines:  # every sample line is "name{labels} number"
        if not l.startswith("#"):
            float(l.rsplit(" ", 1)[1])


def test_load_shedding_returns_503_with_retry_after(app_ctx, monkeypatch):
    client, keys, server = app_ctx
    monkeypatch.setattr(server, "MAX_INFLIGHT", 0)
    r = client.post("/api/v1/ingest", json=rec(), headers={"X-API-Key": keys["analyst"]})
    assert r.status_code == 503 and r.headers["retry-after"] == "1"
    shed = [l for l in client.get("/metrics", headers={"X-API-Key": keys["viewer"]}).text.splitlines()
            if l.startswith("adapt_ingest_shed_total ")]
    assert shed and int(shed[0].split()[1]) >= 1
    monkeypatch.undo()
    assert client.post("/api/v1/ingest", json=rec(), headers={"X-API-Key": keys["analyst"]}).status_code == 200


def test_record_is_atomic_no_orphan_vault_row(app_ctx, monkeypatch):
    client, keys, server = app_ctx
    before = server.storage.metrics()["total_ingested"]

    def boom(*a, **k):
        raise RuntimeError("disk full")

    monkeypatch.setattr(server.storage, "insert_canonical", boom)
    with pytest.raises(RuntimeError):
        server.engine.ingest(rec(), "p4")
    monkeypatch.undo()
    assert server.storage.metrics()["total_ingested"] == before  # vault write rolled back with the record
    assert server.storage.verify_chain()["status"] == "SECURE"
    # and the storage is usable afterwards (transaction state was reset)
    assert server.engine.ingest(rec(), "p4")["outcome"] == "CANONICAL"


def test_batch_is_one_group_commit(app_ctx):
    client, keys, server = app_ctx
    commits = []
    real = server.storage.conn
    orig = server.storage.tx

    import contextlib

    @contextlib.contextmanager
    def counting():
        outer = server.storage._depth == 0
        with orig():
            yield
        if outer:
            commits.append(1)

    server.storage.tx = counting
    try:
        r = client.post("/api/v1/ingest", json=[rec() for _ in range(50)], headers={"X-API-Key": keys["analyst"]}).json()
    finally:
        server.storage.tx = orig
    assert r["count"] == 50 and all(x["outcome"] == "CANONICAL" for x in r["results"]) and real is server.storage.conn
    assert len(commits) == 1


def test_audit_skips_successful_ingests_but_keeps_denials(client, keys):
    tag = uuid.uuid4().hex[:6]
    client.post("/api/v1/ingest", json=rec(), headers={"X-API-Key": keys["analyst"], "X-Request-ID": f"ok-{tag}"})
    client.post("/api/v1/ingest", json=rec(), headers={"X-API-Key": keys["viewer"], "X-Request-ID": f"denied-{tag}"})
    time.sleep(0.05)
    ids = {a["request_id"] for a in client.get("/api/v1/audit?limit=2000", headers={"X-API-Key": keys["admin"]}).json()}
    assert f"denied-{tag}" in ids and f"ok-{tag}" not in ids
