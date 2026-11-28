"""Threat-intel matching against malware infrastructure (offline: the feed download is faked)."""
import csv
import io
import os
import tempfile
import uuid

import real_data_streamer as rds
from pipeline_engine import SchemaEngine, shared_platform
from storage import Storage

SAMPLE = [("185.220.101.77", "ip", "QakBot", "feodo", "2026-10-01 10:00:00"),
          ("dstats-example.qzz.io", "host", "malware_download", "urlhaus", "2026-10-02 10:00:00"),
          ("raw.githubusercontent.com", "host", "malware_download", "urlhaus", "2026-10-02 10:00:00"),
          ("not a host!!", "host", "x", "urlhaus", None)]


def rec(dst, **kw):
    return {"timestamp": "2026-10-16T09:00:00Z", "src_ip": "10.0.0.20", "dst_ip": dst, "action": "tcp_connect",
            "user": f"u{uuid.uuid4().hex[:6]}", **kw}


def engine():
    return SchemaEngine(Storage(os.path.join(tempfile.mkdtemp(), "intel.db")))


def test_match_flags_but_keeps_the_record():
    e = engine()
    assert e.add_intel(SAMPLE) == 2  # shared platform and invalid host are excluded
    r = e.ingest(rec("185.220.101.77"), "firewall")
    assert r["outcome"] == "CANONICAL"  # contact with a C2 is evidence: never quarantined
    assert r["intel"] == [{"indicator": "185.220.101.77", "field": "destination_ip", "malware": "QakBot", "feed": "feodo"}]
    assert e.ingest(rec("8.8.8.8"), "firewall")["intel"] == []
    assert e.ingest(rec("raw.githubusercontent.com"), "proxy")["intel"] == []  # shared platform never matches
    assert e.storage.intel_stats()["hits"] == 1


def test_intel_survives_restart():
    st = Storage(os.path.join(tempfile.mkdtemp(), "intel.db"))
    SchemaEngine(st).add_intel(SAMPLE)
    assert "dstats-example.qzz.io" in SchemaEngine(st).intel


def test_feeds_teach_indicators_but_chaos_copies_do_not():
    e = engine()
    feodo = rds.feodo_to_event({"first_seen_utc": "2026-10-15 09:12:44", "dst_ip": "50.16.16.211", "dst_port": "443",
                                "c2_status": "online", "last_online": "2026-10-15", "malware": "Emotet"})
    e.ingest(feodo, "live:feodo")
    assert e.intel["50.16.16.211"] == ("Emotet", "live:feodo")
    e.ingest({**feodo, "source_ip": "50.16.16.99", "last_online": "x"}, "live:feodo+chaos:benign_drift")
    assert "50.16.16.99" not in e.intel
    assert e.ingest(rec("50.16.16.211"), "zeek")["intel"][0]["malware"] == "Emotet"


def test_shared_platform_rule():
    assert shared_platform("github.com") and shared_platform("cdn.discordapp.com") and shared_platform("drive.google.com")
    assert not shared_platform("github.com.evil.example") and not shared_platform("notgoogle.com")


def test_api_refresh_hits_export_and_rbac(app_ctx, monkeypatch):
    client, keys, server = app_ctx
    monkeypatch.setattr(server.rds, "fetch_intel", lambda: SAMPLE)
    assert client.post("/api/v1/intel/refresh", headers={"X-API-Key": keys["analyst"]}).status_code == 403
    r = client.post("/api/v1/intel/refresh", headers={"X-API-Key": keys["admin"]}).json()
    assert r["fetched"] == 4 and r["loaded"] == 2 and r["indicators"] >= 2
    res = client.post("/api/v1/ingest", headers={"X-API-Key": keys["analyst"]}, json=rec("dstats-example.qzz.io")).json()
    assert res["outcome"] == "CANONICAL" and res["intel"][0]["feed"] == "urlhaus"
    hits = client.get("/api/v1/intel/hits", headers={"X-API-Key": keys["viewer"]}).json()
    assert hits[0]["record_id"] == res["record_id"] and hits[0]["indicator"] == "dstats-example.qzz.io"
    rows = list(csv.DictReader(io.StringIO(client.get("/api/v1/export/intel_hits.csv", headers={"X-API-Key": keys["viewer"]}).text)))
    assert rows[0]["indicator"] == "dstats-example.qzz.io"
    m = client.get("/metrics", headers={"X-API-Key": keys["viewer"]}).text
    assert "adapt_intel_hits_total" in m and "adapt_intel_indicators" in m
    md = client.get("/api/v1/reports/summary?format=md", headers={"X-API-Key": keys["viewer"]}).text
    assert "Contact with known malware infrastructure" in md and "dstats-example.qzz.io" in md
