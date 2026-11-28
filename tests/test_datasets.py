"""Phase 3: real-dataset loaders and real-payload detection. Tests that need the downloaded files skip without them."""
import itertools
import os
import tempfile

import pytest

import real_data_streamer as rds
from pipeline_engine import SchemaEngine, scan_threats
from storage import Storage

DATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")


@pytest.fixture()
def engine():
    return SchemaEngine(Storage(os.path.join(tempfile.mkdtemp(), "ds.db")))


def write(tmp, name, text, encoding="utf-8"):
    path = os.path.join(tmp, name)
    with open(path, "w", encoding=encoding, newline="") as fh:
        fh.write(text)
    return path


TON_HEADER = ("ts,src_ip,src_port,dst_ip,dst_port,proto,service,duration,src_bytes,dst_bytes,conn_state,http_uri,label,type\n")


def test_ton_iot_row_maps_type_not_binary_label(engine):
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        path = write(tmp, "Network_dataset_22.csv", "﻿" + TON_HEADER +
                     "1556363201,192.168.1.35,56786,192.168.1.195,80,tcp,http,0.011,351,1035,SF,-,1,backdoor\n",
                     encoding="utf-8")
        (row, src), = list(rds.header_csv_rows(path, "SRDP_TONIOT_PATH", "ton-iot"))
    assert "src_ip" in row and src == "ton-iot:Network_dataset_22.csv"  # BOM stripped from the first header
    out = engine.transform(row)
    assert out["accepted"]
    assert out["row"]["event_type"] == "backdoor" and out["row"]["payload_size"] == 351
    assert out["row"]["timestamp"].startswith("2019-04-27")


def test_cse_cic_ids2018_repeated_header_skipped_and_no_ip_quarantined(engine):
    head = "Dst Port,Protocol,Timestamp,Flow Duration,Label\n"
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        path = write(tmp, "Thursday-01-03-2018.csv", head + "443,6,01/03/2018 08:17:11,1153,Benign\n" + head +
                     "80,6,01/03/2018 09:00:00,22,Infilteration\n")
        rows = [r for r, _ in rds.header_csv_rows(path, "SRDP_CICIDS2018_PATH", "cse-cic-ids2018")]
    assert [r["Label"] for r in rows] == ["Benign", "Infilteration"]
    out = engine.transform(rows[0])
    assert not out["accepted"] and out["reason"] == "MISSING_MANDATORY: source_ip"


def test_binary_labels_are_not_event_types(engine):
    out = engine.transform({"ts": 1556363201, "src_ip": "10.0.0.1", "label": "1"})
    assert "event_type" not in out["row"]


# Real payloads from TON_IoT Network_dataset_22 (type=xss), reproduced verbatim (truncated).
REAL_XSS = [
    "/<form><button formaction=javascript&colon;alert(286e071f1823b9eb7e181f03aeb358ff)>CLICKME",
    '/dvwa/vulnerabilities/xss_s//<object onbeforeload object onbeforeload="javascript:f425c0baa9ed55cc2f31b6e95d9f',
    "/dvwa/vulnerabilities/xss_s//<SCRIPT FOR=document EVENT=onreadystatechange>ebbfb15360bdd37cbe9e64cff4928b52</S",
    "/<audio src=1 href=1 onerror=\"c4ef8b99034edcad8dbda88750feabad\"></audio>",
    "/dvwa/vulnerabilities/xss_s//</TITLE>7316728a853f31467e6500a7a308f013",
    "/37;51;99;37;52;57;37;52;100;37;52;55;37;50;48;37;53;51;37;53;50;37;52;51;37;51;100;37;50;55;37;51;55;37;51;51",
]
BENIGN_URLS = ["/index.html", "/api/v1/users?id=42&sort=name", "/search?q=a%3Cb&one=1&onion=2", "/dvwa/vulnerabilities/xss_r/?name=admin/",
               "/static/app.js?v=3.2.1", "https://example.org/path/to/page?ref=home#top"]


@pytest.mark.parametrize("uri", REAL_XSS)
def test_real_xss_payloads_detected(uri):
    assert any(t.startswith("xss") for t in scan_threats({"http_uri": uri}))


@pytest.mark.parametrize("uri", BENIGN_URLS)
def test_benign_urls_not_flagged(uri):
    assert scan_threats({"http_uri": uri}) == []


@pytest.mark.parametrize("folder,reader", [
    ("UNSW-NB15", lambda p: rds.unsw_rows(p)),
    ("TON_IoT", lambda p: rds.header_csv_rows(p, "SRDP_TONIOT_PATH", "ton-iot")),
])
def test_real_files_map_cleanly(folder, reader, engine):
    path = os.path.join(DATA, folder)
    if not os.path.isdir(path) or not any(f.endswith(".csv") for f in os.listdir(path)):
        pytest.skip(f"data/{folder} not downloaded")
    outs = [engine.transform(row) for row, _ in itertools.islice(reader(path), 2000)]
    accepted = sum(o["accepted"] for o in outs)
    assert accepted / len(outs) >= 0.99, [o["reason"] for o in outs if not o["accepted"]][:5]
