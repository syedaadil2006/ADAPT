"""Phase 2: real-time receivers (real UDP socket, real file tailing) and abuse.ch feed adapters."""
import asyncio
import os
import socket
import tempfile

import pytest

import real_data_streamer as rds
import receivers as rcv
from pipeline_engine import SchemaEngine
from storage import Storage


@pytest.fixture()
def engine():
    st = Storage(os.path.join(tempfile.mkdtemp(), "rt.db"))
    return SchemaEngine(st)


def free_udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def wait_for(pred, timeout=5.0):
    for _ in range(int(timeout / 0.05)):
        if pred():
            return True
        await asyncio.sleep(0.05)
    return False


# ---------------- syslog parsing -----------------------------------------------------------
def test_rfc3164_sshd_failure_maps_to_canonical(engine):
    rec = rcv.parse_syslog("<38>Oct 15 10:22:01 bastion sshd[812]: Failed password for root from 203.0.113.9 port 51022 ssh2",
                           "10.0.0.2")
    assert rec["src_ip"] == "203.0.113.9" and rec["app"] == "sshd" and rec["severity"] == 1  # auth.info -> 7-6
    out = engine.transform(rec)
    assert out["accepted"], out["reason"]
    assert out["row"]["source_ip"] == "203.0.113.9" and out["row"]["event_type"] == "syslog:sshd"


def test_rfc5424_firewall_key_values(engine):
    line = ('<134>1 2026-10-15T10:22:01.123Z fw01 pfilter 4412 DENY - action=block src=198.51.100.7 dst=10.0.0.5 '
            'proto=tcp dpt=3389 bytes=60 user="svc_backup"')
    rec = rcv.parse_syslog(line, "10.0.0.1")
    assert rec["action"] == "block" and rec["user"] == "svc_backup" and rec["timestamp"].startswith("2026-10-15T10:22:01")
    row = engine.transform(rec)["row"]
    assert row["source_ip"] == "198.51.100.7" and row["destination_ip"] == "10.0.0.5"
    assert row["event_type"] == "block" and row["payload_size"] == 60 and row["user_id"] == "svc_backup"


def test_unstructured_syslog_without_ip_is_quarantined_not_dropped(engine):
    out = engine.transform(rcv.parse_syslog("<14>kernel: link up", "10.0.0.3"))
    assert not out["accepted"] and "source_ip" in out["reason"]


def test_injection_inside_syslog_is_caught(engine):
    rec = rcv.parse_syslog("<38>Oct 15 10:22:01 web app: login from 203.0.113.9 user=admin' OR '1'='1' --", "10.0.0.2")
    assert engine.transform(rec)["reason"].startswith("SUSPECTED_ADVERSARIAL")


# ---------------- UDP receiver over a real socket ----------------------------------------------
def test_syslog_receiver_end_to_end():
    got = []

    async def sink(rec, src):
        got.append((rec, src))

    async def run():
        port = free_udp_port()
        r = rcv.Receivers(sink)
        await r.start(syslog_port=port)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            for i in range(20):
                s.sendto(f"<38>Oct 15 10:22:{i:02d} bastion sshd[1]: Failed password for root from 203.0.113.{i} port 22".encode(),
                         ("127.0.0.1", port))
        assert await wait_for(lambda: len(got) == 20)
        await r.stop()
        return r.state

    state = asyncio.run(run())
    assert state["received"] == state["ingested"] == 20 and got[0][1] == "syslog:127.0.0.1"
    assert {rec["src_ip"] for rec, _ in got} == {f"203.0.113.{i}" for i in range(20)}


def test_backpressure_drops_instead_of_growing_unbounded(monkeypatch):
    monkeypatch.setattr(rcv, "QUEUE_MAX", 5)

    async def run():
        r = rcv.Receivers(lambda rec, src: asyncio.sleep(0))
        for i in range(12):
            r._offer({"i": i}, "test")
        return r.state

    state = asyncio.run(run())
    assert state["received"] == 12 and state["dropped"] == 7


# ---------------- file tailer (Suricata EVE + Zeek TSV, rotation) ---------------------------------
EVE = ('{"timestamp":"2026-10-15T10:00:0%d.000000+0000","event_type":"alert","src_ip":"185.220.101.%d","dest_ip":"10.0.0.5",'
       '"alert":{"signature":"ET SCAN Nmap","severity":1}}\n')
ZEEK_HEADER = "#separator \\x09\n#path\tconn\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\n"
ZEEK_ROW = "1760522400.%d\tCx%d\t192.168.1.%d\t5000%d\t10.0.0.8\t443\ttcp\tssl\n"


def test_tailer_follows_appends_and_rotation():
    got = []

    async def sink(rec, src):
        got.append((rec, src))

    async def run(tmp):
        eve, conn = os.path.join(tmp, "eve.json"), os.path.join(tmp, "conn.log")
        open(eve, "w").write(EVE % (0, 0))  # pre-existing line: skipped (tail starts at end)
        open(conn, "w").write(ZEEK_HEADER + ZEEK_ROW % (0, 0, 0, 0))
        r = rcv.Receivers(sink)
        await r.start(tail_paths=[eve, conn])
        await asyncio.sleep(0.7)
        with open(eve, "a") as fh:
            fh.write(EVE % (1, 1) + EVE % (2, 2))
            fh.write('{"partial": ')  # unfinished line must wait
        with open(conn, "a") as fh:
            fh.write(ZEEK_ROW % (1, 1, 1, 1))
        assert await wait_for(lambda: len(got) == 3)
        with open(eve, "a") as fh:
            fh.write('"line"}\n')
        assert await wait_for(lambda: len(got) == 4)
        open(eve, "w").write(EVE % (3, 3))  # rotation/truncation: restart from the top
        assert await wait_for(lambda: len(got) == 5)
        await r.stop()

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        asyncio.run(run(tmp))
    recs = [rec for rec, _ in got]
    assert [rec.get("src_ip") for rec in recs if "src_ip" in rec] == ["185.220.101.1", "185.220.101.2", "185.220.101.3"]
    zeek = next(rec for rec in recs if "id.orig_h" in rec)
    assert zeek["id.orig_h"] == "192.168.1.1" and zeek["service"] == "ssl"
    assert {"partial": "line"} in recs


def test_tailed_suricata_line_is_canonical(engine):
    rec = rcv.parse_log_line(EVE % (1, 7), None)
    assert engine.transform(rec)["row"]["source_ip"] == "185.220.101.7"


# ---------------- abuse.ch feed adapters (documented API shapes) ----------------------------------
def test_feodo_adapter(engine):
    ev = rds.feodo_to_event({"first_seen_utc": "2026-10-15 09:12:44", "dst_ip": "50.16.16.211", "dst_port": "443",
                             "c2_status": "online", "last_online": "2026-10-15", "malware": "QakBot"})
    row = engine.transform(ev)["row"]
    assert row["event_type"] == "botnet_c2:QakBot" and row["severity"] == 4 and row["source_ip"] == "50.16.16.211"


def test_threatfox_adapter(engine):
    ioc = {"id": "1501234", "ioc": "91.92.240.12:8080", "ioc_type": "ip:port", "threat_type": "botnet_cc",
           "malware_printable": "Cobalt Strike", "confidence_level": 100, "first_seen": "2026-10-15 08:01:22 UTC", "reporter": "abuse_ch"}
    row = engine.transform(rds.threatfox_to_event(ioc))["row"]
    assert row["source_ip"] == "91.92.240.12" and row["event_type"] == "botnet_cc:Cobalt Strike"
    assert row["timestamp"].startswith("2026-10-15T08:01:22")
    assert rds.threatfox_to_event({**ioc, "ioc_type": "md5_hash", "ioc": "d41d8cd98f00b204e9800998ecf8427e"}) is None
    assert rds.threatfox_to_event({**ioc, "ioc_type": "url", "ioc": "https://evil.example.net/x.exe"})["source_ip"] == "evil.example.net"


def test_urlhaus_api_adapter(engine):
    u = {"id": "3311001", "url": "http://119.180.2.55:43211/i", "url_status": "online", "host": "119.180.2.55",
         "date_added": "2026-10-15 10:40:03 UTC", "threat": "malware_download", "reporter": "lrz_urlhaus"}
    row = engine.transform(rds.urlhaus_api_to_event(u))["row"]
    assert row["source_ip"] == "119.180.2.55" and row["severity"] == 4 and row["timestamp"].startswith("2026-10-15T10:40:03")


def test_keyed_feeds_refuse_to_start_without_key(monkeypatch):
    monkeypatch.setattr(rds, "ABUSECH_KEY", "")

    async def run():
        with pytest.raises(ValueError, match="abuse.ch Auth-Key"):
            rds.Streamer(None).start("live-threatfox")

    asyncio.run(run())
