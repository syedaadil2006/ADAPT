"""Always-on real-time receivers for real sensors. Records are ingested the moment they arrive (no rate limit).

  Syslog (UDP)   SRDP_SYSLOG_PORT=5514  [SRDP_SYSLOG_BIND=127.0.0.1]   RFC 3164 + RFC 5424, key=value extraction
  Log tailer     SRDP_TAIL_PATHS=/var/log/suricata/eve.json,/opt/zeek/logs/current/conn.log
                 Suricata EVE / Zeek JSON lines, or Zeek TSV (#fields header); follows rotation/truncation.
                 SRDP_TAIL_FROM_START=1 also ingests lines already in the file.
"""
import asyncio
import json
import os
import re
from datetime import datetime, timezone

MAX_DATAGRAM = 8192
QUEUE_MAX = 10000  # backpressure: drop (and count) instead of exhausting memory under a UDP flood

PRI = re.compile(r"^<(\d{1,3})>")
RFC5424 = re.compile(r"^1 (\S+) (\S+) (\S+) (\S+) (\S+) (-|(?:\[.*?\])+) ?(.*)$", re.S)
RFC3164 = re.compile(r"^([A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) (\S+) ([^:\[\s]+)(?:\[(\d+)\])?: ?(.*)$", re.S)
KV = re.compile(r"""\b([A-Za-z_][\w.-]{0,40})=("[^"]*"|'[^']*'|[^\s,;]+)""")
FROM_IP = re.compile(r"\bfrom\s+(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{3,39})\b")


def parse_syslog(line: str, peer_ip: str) -> dict:
    """Turn one syslog line into a flat record. Message key=value pairs come first so they win name matching."""
    rec, pri = {}, PRI.match(line)
    body = line[pri.end():] if pri else line
    if pri:
        p = int(pri.group(1))
        rec["facility"], sev = p >> 3, p & 7
    else:
        sev = 6
    m5, m3 = RFC5424.match(body), RFC3164.match(body)
    if m5:
        ts, host, app, _pid, msgid, _sd, msg = m5.groups()
    elif m3:
        ts3, host, app, _pid, msg = m3.groups()
        now = datetime.now(timezone.utc)  # RFC 3164 omits the year
        ts = datetime.strptime(f"{now.year} {ts3}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc).isoformat()
        msgid = "-"
    else:
        ts, host, app, msgid, msg = datetime.now(timezone.utc).isoformat(), "-", "syslog", "-", body
    rec.update({k: v.strip("\"'") for k, v in KV.findall(msg)})
    if not any(k.lower() in ("src", "srcip", "src_ip", "source_ip", "client_ip") for k in rec):
        m = FROM_IP.search(msg)
        if m:
            rec["src_ip"] = m.group(1)
    rec.update({"timestamp": ts if ts != "-" else datetime.now(timezone.utc).isoformat(), "host": host, "app": app,
                "event": f"syslog:{app}" if msgid in ("-", "") else f"{app}:{msgid}", "severity": 7 - sev,
                "message": msg[:2000], "reporter_ip": peer_ip})
    return rec


def parse_log_line(line: str, zeek_fields: list | None) -> dict | None:
    line = line.rstrip("\r\n")
    if not line or line.startswith("#"):
        return None
    if line.startswith("{"):
        try:
            obj = json.loads(line)
        except ValueError:
            return None
        return obj if isinstance(obj, dict) else None
    if zeek_fields:
        vals = line.split("\t")
        if len(vals) == len(zeek_fields):
            return {k: v for k, v in zip(zeek_fields, vals) if v not in ("-", "(empty)")}
    return None


class Receivers:
    def __init__(self, sink):
        self.sink = sink  # async (record, source) -> result
        self.queue = asyncio.Queue(QUEUE_MAX)
        self.tasks, self.transport = [], None
        self.state = {"syslog": None, "tail": [], "received": 0, "ingested": 0, "dropped": 0, "errors": 0, "last_error": None}

    def _offer(self, record, source):
        self.state["received"] += 1
        try:
            self.queue.put_nowait((record, source))
        except asyncio.QueueFull:
            self.state["dropped"] += 1

    async def _worker(self):
        while True:
            record, source = await self.queue.get()
            try:
                await self.sink(record, source)
                self.state["ingested"] += 1
            except Exception as exc:  # one bad record must never stop the receiver
                self.state["errors"] += 1
                self.state["last_error"] = f"{type(exc).__name__}: {exc}"[:200]

    async def start(self, syslog_port: int | None = None, syslog_bind: str = "127.0.0.1", tail_paths=(), from_start=False):
        self.tasks.append(asyncio.create_task(self._worker()))
        if syslog_port:
            outer = self

            class Proto(asyncio.DatagramProtocol):
                def datagram_received(self, data, addr):
                    text = data[:MAX_DATAGRAM].decode("utf-8", errors="replace").strip()
                    if text:
                        outer._offer(parse_syslog(text, addr[0]), f"syslog:{addr[0]}")

            self.transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(Proto, local_addr=(syslog_bind, syslog_port))
            self.state["syslog"] = f"udp://{syslog_bind}:{syslog_port}"
        for path in tail_paths:
            self.tasks.append(asyncio.create_task(self._tail(path, from_start)))
            self.state["tail"].append(path)

    async def _tail(self, path, from_start):
        name, pos, fields = os.path.basename(path), None, None
        while True:
            try:
                size = os.path.getsize(path)
                if pos is None or size < pos:  # first open, or rotated/truncated: start over
                    pos, fields = (0 if (from_start or pos is not None) else size), None
                    if pos:  # starting at the end of a Zeek TSV file still needs its header
                        with open(path, encoding="utf-8", errors="replace") as fh:
                            fields = next((ln.rstrip("\r\n").split("\t")[1:] for ln in fh if ln.startswith("#fields")), None)
                if size > pos:
                    with open(path, encoding="utf-8", errors="replace") as fh:
                        fh.seek(pos)
                        while True:
                            line = fh.readline()
                            if not line.endswith("\n"):
                                break  # partial line: wait for the writer to finish it
                            pos = fh.tell()
                            if line.startswith("#fields"):
                                fields = line.rstrip("\r\n").split("\t")[1:]
                            rec = parse_log_line(line, fields)
                            if rec is not None:
                                self._offer(rec, f"tail:{name}")
            except FileNotFoundError:
                pos = None  # wait for the file to (re)appear
            except OSError as exc:
                self.state["errors"] += 1
                self.state["last_error"] = f"{name}: {exc}"[:200]
            await asyncio.sleep(0.5)

    async def stop(self):
        if self.transport:
            self.transport.close()
        for t in self.tasks:
            t.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)
        self.tasks = []


def from_env() -> dict:
    port = os.getenv("SRDP_SYSLOG_PORT", "")
    return {"syslog_port": int(port) if port.isdigit() else None,
            "syslog_bind": os.getenv("SRDP_SYSLOG_BIND", "127.0.0.1"),
            "tail_paths": [p.strip() for p in os.getenv("SRDP_TAIL_PATHS", "").split(",") if p.strip()],
            "from_start": os.getenv("SRDP_TAIL_FROM_START") == "1"}
