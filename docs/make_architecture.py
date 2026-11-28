"""Draws docs/ADAPT_Architecture.svg (hand-laid-out, dark HUD theme). Render to PNG with docs/render_architecture.js."""
import os
from xml.sax.saxutils import escape

BG, PANEL, CARD, LINE = "#0B0F19", "#0F1626", "#141D30", "#26375A"
CYAN, RED, GREEN, AMBER, VIOLET = "#00F0FF", "#FF3B5C", "#10B981", "#FFB547", "#A78BFA"
TEXT, MUTED = "#E6EDF7", "#8B9BB4"
HEAD = "Bahnschrift, 'Segoe UI', Arial, sans-serif"
BODY = "'Segoe UI', Arial, sans-serif"
MONO = "Consolas, 'Courier New', monospace"

out = []


def rect(x, y, w, h, fill=CARD, stroke=LINE, r=10, sw=1.2, dash=None):
    d = f' stroke-dasharray="{dash}"' if dash else ""
    out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{r}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{d}/>')


def text(x, y, s, size=13, color=TEXT, weight=400, font=BODY, anchor="start", spacing=0):
    ls = f' letter-spacing="{spacing}"' if spacing else ""
    out.append(f'<text x="{x}" y="{y}" font-family="{font}" font-size="{size}" font-weight="{weight}" fill="{color}" '
               f'text-anchor="{anchor}"{ls}>{escape(s)}</text>')


def dot(x, y, r, color):
    out.append(f'<circle cx="{x}" cy="{y}" r="{r}" fill="{color}"/>')


LABELS = []


def panel(x, y, w, h, label, color):
    rect(x, y, w, h, fill=PANEL, stroke=LINE, r=14)
    LABELS.append((x + 18, y + 28, label, color))


def card(x, y, w, h, title, lines, color, num=None, title_size=16):
    rect(x, y, w, h, stroke=color, sw=1.4)
    tx = x + 16
    if num:
        dot(x + 26, y + 27, 13, color)
        text(x + 26, y + 32, num, size=13, color=BG, weight=700, font=HEAD, anchor="middle")
        tx = x + 48
    text(tx, y + 32, title, size=title_size, weight=700, font=HEAD)
    for i, ln in enumerate(lines):
        text(x + 16, y + 60 + i * 21, ln, size=13, color=MUTED)


def arrow(points, color=MUTED, label=None, lx=None, ly=None, dash=None, lcolor=None, anchor="start"):
    d = f' stroke-dasharray="{dash}"' if dash else ""
    pts = " ".join(f"{x},{y}" for x, y in points)
    mid = {MUTED: "m", CYAN: "c", RED: "r", GREEN: "g", AMBER: "a", VIOLET: "v"}[color]
    out.append(f'<polyline points="{pts}" fill="none" stroke="{color}" stroke-width="2"{d} marker-end="url(#{mid})"/>')
    if label:
        text(lx, ly, label, size=12, color=lcolor or color, weight=600, anchor=anchor)


W, H = 1600, 1000
# ---- header ---------------------------------------------------------------------------------------
text(40, 62, "ADAPT", size=40, weight=700, font=HEAD, spacing=1)
text(186, 62, "System Architecture", size=28, color=MUTED, weight=400, font=HEAD)
text(40, 92, "Adversarial Defense & Adaptive Pipeline Telemetry  ·  BYTEATHON 2026 · Track BYTE04: Schema Shift",
     size=14, color=CYAN, font=BODY)
for i, (v, l) in enumerate([("≈1 ms", "p99 per record"), ("~4,000/s", "batched ingest"), ("11", "agents"), ("88/88", "tests pass")]):
    x = 1010 + i * 140
    text(x, 62, v, size=24, weight=700, font=HEAD, color=GREEN if i == 3 else CYAN)
    text(x, 84, l, size=12, color=MUTED)

# ---- column 1: sources ----------------------------------------------------------------------------
panel(30, 120, 250, 710, "DATA SOURCES", CYAN)
sources = [("Live threat feeds", ["abuse.ch URLhaus", "abuse.ch Feodo Tracker", "Wikimedia EventStreams"]),
           ("Research datasets", ["UNSW-NB15 · 2.54 M flows", "TON_IoT · 1.0 M rows", "CSE-CIC-IDS2018 · 3.48 M"]),
           ("Live sensors", ["Syslog · UDP 5514", "Suricata EVE log tail", "Zeek-style records"]),
           ("API & test clients", ["POST /api/v1/ingest", "batches of up to 500", "purple-team chaos console"])]
for i, (t, ls) in enumerate(sources):
    card(46, 158 + i * 166, 218, 150, t, ls, CYAN)

# ---- column 2: gateway ----------------------------------------------------------------------------
panel(300, 120, 250, 710, "GATEWAY  ·  FASTAPI", AMBER)
card(316, 158, 218, 186, "Authentication", ["API keys (SHA-256 stored)", "roles: viewer · analyst ·", "admin, checked per request", "recon blinding: docs hidden"], AMBER)
card(316, 360, 218, 228, "Perimeter shields", ["per-client rate limit + ban", "64 KB cap, before reading", "nesting / key-flood guard", "load shedding on overload", "security headers + CSP"], AMBER)
card(316, 604, 218, 210, "Observability", ["append-only audit log", "security telemetry API", "Prometheus /metrics", "health + readiness probes"], AMBER)
for i in range(4):
    y = 233 + i * 166
    arrow([(264, y), (300, y)], CYAN)

# ---- fast path ------------------------------------------------------------------------------------
panel(570, 120, 690, 330, "FAST PATH  ·  EVERY RECORD, INLINE  ·  ≈1 ms", CYAN)
steps = [("Keyed vault", ["HMAC-SHA256 chain", "raw bytes, before", "parsing", "replay / duplicate", "block"], "1"),
         ("Flatten + scan", ["SQLi · XSS · CMDi ·", "SSRF · prompt hijack", "privilege keys out", "ML flow trees", "(flag only, 0.03 ms)"], "2"),
         ("Field mapper", ["T1 synonym registry", "T2 Levenshtein ≥ 0.82", "value-shape profiling", "learned mappings", "join T1"], "3"),
         ("Validate", ["value validators", "only 7 canonical", "fields leave", "secrets redacted", ""], "4")]
for i, (t, ls, n) in enumerate(steps):
    x = 586 + i * 166
    card(x, 158, 152, 246, t, ls, CYAN if i < 3 else GREEN, num=n, title_size=15)
    if i < 3:
        arrow([(x + 152, 281), (x + 166, 281)], CYAN)
arrow([(550, 281), (586, 281)], AMBER)

# ---- slow path ------------------------------------------------------------------------------------
panel(570, 470, 690, 360, "SLOW PATH  ·  ONLY QUARANTINED RECORDS  ·  IN THE BACKGROUND", RED)
card(1084, 508, 160, 306, "Dead-letter queue", ["quarantined records", "wait here", "", "nothing is dropped", "", "the stream never", "blocks"], RED, title_size=15)
# swarm
rect(770, 508, 296, 306, stroke=VIOLET, sw=1.4)
text(786, 540, "Tri-cluster agent swarm", size=16, weight=700, font=HEAD)
text(1052, 540, "11 agents", size=12, color=VIOLET, weight=700, anchor="end")
clusters = [("SEMANTIC", CYAN, ["1A lexical · 1B value profiler", "1C unroller · local LLM (opt.)"]),
            ("SECURITY", RED, ["2A privilege · 2B injection", "2C secrets · 2D firewall (veto)"]),
            ("REMEDIATION", GREEN, ["3A consensus · 3B quorum of 3", "3C replay · 3D SOAR alerts"])]
for i, (name, col, ls) in enumerate(clusters):
    y = 556 + i * 84
    rect(784, y, 268, 74, fill=PANEL, stroke=col, r=8, sw=1.1)
    dot(800, y + 18, 6, col)
    text(814, y + 23, name, size=12, color=col, weight=700, font=HEAD, spacing=1.5)
    for j, ln in enumerate(ls):
        text(798, y + 44 + j * 18, ln, size=12, color=MUTED)
card(586, 508, 166, 306, "Execution gate", ["AUTO: confident fixes", "apply themselves", "", "GATED: a human", "approves each one", "", "→ BLOCK attacks", "→ HEAL + learn", "→ ask a human"], AMBER)

arrow([(1160, 404), (1160, 508)], RED, "quarantined", 1168, 456)
arrow([(1084, 661), (1066, 661)], RED)
arrow([(770, 661), (752, 661)], VIOLET)
arrow([(669, 508), (669, 462), (918, 462), (918, 404)], GREEN, "learn mapping + replay", 676, 456, lcolor=GREEN)

# ---- column 4: storage ----------------------------------------------------------------------------
panel(1280, 120, 290, 710, "STORAGE  ·  SQLITE (WAL)", GREEN)
tables = [("raw_ingress_vault", "append-only, HMAC-chained", CYAN), ("vault_meta", "sealed legacy boundary", CYAN),
          ("canonical_events", "the 7 clean fields", GREEN), ("transformation_ledger", "lineage of every record", GREEN),
          ("dead_letter_queue", "quarantined + verdicts", RED), ("schema_registry", "learned synonyms", GREEN),
          ("quorum_votes", "learning votes, persisted", VIOLET), ("intel · intel_hits", "malware infrastructure", AMBER),
          ("api_keys · audit_log", "hashed keys, append-only log", AMBER)]
for i, (t, d, c) in enumerate(tables):
    y = 158 + i * 73
    rect(1296, y, 258, 62, stroke=LINE, sw=1)
    out.append(f'<ellipse cx="1318" cy="{y + 22}" rx="9" ry="4" fill="{c}"/><rect x="1309" y="{y + 22}" width="18" height="16" fill="{c}" opacity="0.55"/>'
               f'<ellipse cx="1318" cy="{y + 38}" rx="9" ry="4" fill="{c}"/>')
    text(1338, y + 27, t, size=13, weight=600, font=MONO)
    text(1338, y + 47, d, size=12, color=MUTED)
arrow([(1238, 281), (1280, 281)], GREEN, "accepted", 1244, 272, anchor="start")

# ---- bottom: operators & integrations -----------------------------------------------------------
panel(30, 850, 1540, 120, "OPERATORS & INTEGRATIONS", VIOLET)
ops = [("Command Center UI", "vortex · gate · inspector · shields"), ("Execution gate", "approve · defer · reject"),
       ("n8n SOAR (optional)", "alerts out · commands in"), ("Prometheus", "/metrics + alert rules"),
       ("Reports & exports", "operations report · audited CSV"), ("Ollama (optional)", "local LLM, advice type-checked")]
for i, (t, d) in enumerate(ops):
    x = 46 + i * 254
    rect(x, 886, 240, 70, stroke=LINE, sw=1)
    text(x + 16, 914, t, size=15, weight=700, font=HEAD)
    text(x + 16, 938, d, size=12, color=MUTED)

for lx, ly, label, color in LABELS:
    w = len(label) * 9.6 + 16
    out.append(f'<rect x="{lx - 8}" y="{ly - 16}" width="{w}" height="23" rx="4" fill="{PANEL}"/>')
    text(lx, ly, label, size=12, color=color, weight=700, font=HEAD, spacing=2.2)

markers = "".join(
    f'<marker id="{k}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
    f'<path d="M0,0 L10,5 L0,10 z" fill="{c}"/></marker>'
    for k, c in {"m": MUTED, "c": CYAN, "r": RED, "g": GREEN, "a": AMBER, "v": VIOLET}.items())
svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}">'
       f'<defs>{markers}</defs><rect width="{W}" height="{H}" fill="{BG}"/>' + "".join(out) + "</svg>")
path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ADAPT_Architecture.svg")
open(path, "w", encoding="utf-8").write(svg)
print("wrote", path)
