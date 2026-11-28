"""Phase 5: reports, CSV exports (audited, no raw payloads, formula-safe) and online backup."""
import csv
import io
import os
import tempfile
import uuid

import pytest


def test_exports_require_key_and_are_csv(client, keys):
    assert client.get("/api/v1/export/canonical.csv").status_code == 401
    client.post("/api/v1/ingest", headers={"X-API-Key": keys["analyst"]},
                json={"timestamp": "2026-10-15T12:00:00Z", "source_ip": "10.5.5.5", "event_type": "export_check", "user_id": "e1"})
    r = client.get("/api/v1/export/canonical.csv", headers={"X-API-Key": keys["viewer"]})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    rows = list(csv.DictReader(io.StringIO(r.text)))
    assert rows and {"record_id", "source_ip", "event_type"} <= set(rows[0]) and "payload" not in rows[0]
    assert client.get("/api/v1/export/raw_ingress_vault.csv", headers={"X-API-Key": keys["viewer"]}).status_code == 404


def test_export_neutralises_formula_injection(client, keys):
    tag = uuid.uuid4().hex[:6]
    # "-" passes the user_id validator, so this value really is stored and exported (a "=" value would be rejected earlier)
    r = client.post("/api/v1/ingest", headers={"X-API-Key": keys["analyst"]}, json={
        "timestamp": "2026-10-15T12:00:00Z", "source_ip": "10.5.5.6", "event_type": "login", "user_id": f"-cmd {tag}"}).json()
    assert r["canonical"]["user_id"].startswith("-")
    text = client.get("/api/v1/export/canonical.csv", headers={"X-API-Key": keys["viewer"]}).text
    cells = [c for row in csv.reader(io.StringIO(text)) for c in row]
    assert f"'-cmd {tag}" in cells and not any(c.startswith(("=", "+", "-", "@")) for c in cells)


def test_exports_are_audited(client, keys):
    rid = f"export-{uuid.uuid4().hex[:6]}"
    client.get("/api/v1/export/ledger.csv", headers={"X-API-Key": keys["viewer"], "X-Request-ID": rid})
    audit = client.get("/api/v1/audit?limit=2000", headers={"X-API-Key": keys["admin"]}).json()
    assert any(a["request_id"] == rid and a["principal"] == "t-viewer" for a in audit)


def test_summary_report_json_and_markdown(client, keys):
    h = {"X-API-Key": keys["viewer"]}
    j = client.get("/api/v1/reports/summary", headers=h).json()
    assert j["vault"]["status"] == "SECURE" and "metrics" in j and "swarm_counters" in j
    md = client.get("/api/v1/reports/summary?format=md", headers=h)
    assert md.headers["content-type"].startswith("text/markdown") and "# ADAPT operations report" in md.text
    assert "Vault hash chain | **SECURE**" in md.text


def test_online_backup_copy_verifies_and_refuses_live_target(app_ctx):
    _, _, server = app_ctx
    dest = os.path.join(tempfile.mkdtemp(), "backup.db")
    res = server.storage.backup(dest)
    assert res["status"] == "SECURE" and res["records_checked"] == server.storage.metrics()["total_ingested"]
    with pytest.raises(ValueError):
        server.storage.backup(server.storage.path)
