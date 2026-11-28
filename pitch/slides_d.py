"""Executive summary, data sources, Command Center tour, roadmap."""
from deck_helpers import (CYAN, EMERALD, HEAD, M, MIDDLE, MUTED, PANEL2, RED, TEXT, W, box, card, dot, header,
                          new_slide, stat, text)


def slide_summary(prs):
    s = new_slide(prs, (
        "SCRIPT (about 30 s)\n"
        "In one slide: ADAPT does four things for every record. It adapts to schema drift on a sub-millisecond fast "
        "path. It heals what it can't map, in the background, without dropping anything. It enforces zero trust, so "
        "only seven validated fields ever leave. And it keeps a keyed, tamper-evident record of every raw payload. "
        "The rest of this talk shows how, and then we'll show it running live.\n\n"
        "RUBRIC: Presentation & Clarity (10 pts). This is the map of the talk; keep it brisk."))
    header(s, "EXECUTIVE SUMMARY", "Four guarantees for every record", "Presentation · 10")
    pillars = [("Self-adapting", "Renamed or nested fields are mapped on a fast path at p99 ≈ 1 ms; learned mappings join it.", CYAN),
               ("Self-healing", "Unmappable records go to a dead-letter queue; an 11-agent swarm heals and replays them.", EMERALD),
               ("Zero-trust", "Only 7 canonical, value-validated fields leave. Privilege keys are stripped, never learned.", RED),
               ("Tamper-evident", "Every raw payload is chained into an HMAC-keyed vault before it is parsed.", CYAN)]
    cw = (W - 2 * M - 0.3) / 2
    for i, (t, b, c) in enumerate(pillars):
        card(s, M + (i % 2) * (cw + 0.3), 1.85 + (i // 2) * 2.05, cw, 1.8, t, b, accent=c, body_size=15)
    box(s, M, 6.05, W - 2 * M, 0.9, fill=PANEL2, line=EMERALD)
    text(s, M + 0.4, 6.05, W - 2 * M - 0.8, 0.9, [[("Result:  ", {"color": EMERALD, "bold": True}),
         ("the stream keeps flowing, nothing is lost, and every decision can be explained.", {})]], size=17, anchor=MIDDLE)


def slide_sources(prs):
    s = new_slide(prs, (
        "SCRIPT (about 35 s)\n"
        "ADAPT isn't tested on toy data. It ingests three real research datasets: UNSW-NB15, TON_IoT and "
        "CSE-CIC-IDS2018, millions of labelled network flows. It streams live public threat feeds, abuse.ch URLhaus "
        "and Feodo Tracker, plus Wikimedia's live event stream. And it accepts sensor input directly: syslog over UDP "
        "and a live tail of Suricata or Zeek logs. Every one of those formats arrives with different field names, "
        "which is exactly the drift ADAPT is built to absorb.\n\n"
        "RUBRIC: Technical Approach & Feasibility (15 pts). Stress 'real data, real feeds'."))
    header(s, "REAL DATA, REAL FEEDS", "Built and tested on what SOCs actually ingest", "Technical Approach · 15")
    cols = [("Research datasets", CYAN, ["UNSW-NB15  ·  2.54 M flows", "TON_IoT  ·  1.0 M rows", "CSE-CIC-IDS2018  ·  3.48 M flows"]),
            ("Live public feeds", EMERALD, ["abuse.ch URLhaus  ·  malware URLs", "abuse.ch Feodo  ·  botnet C2 IPs",
                                            "Wikimedia  ·  live event stream"]),
            ("Direct sensor input", RED, ["Syslog over UDP 5514", "Suricata EVE log tail", "Zeek-style records via API"])]
    cw = (W - 2 * M - 0.6) / 3
    for i, (t, c, items) in enumerate(cols):
        x = M + i * (cw + 0.3)
        box(s, x, 1.85, cw, 2.6, line=c)
        dot(s, x + 0.42, 2.27, 0.28, c)
        text(s, x + 0.72, 2.09, cw - 0.95, 0.36, t, size=16, bold=True, font=HEAD, anchor=MIDDLE)
        text(s, x + 0.3, 2.75, cw - 0.6, 2.2, [[("›  ", {"color": c, "bold": True}), (it, {})] for it in items],
             size=15, after=10)
    for i, (v, l) in enumerate([("7M+", "real rows available across the three datasets"),
                                ("100%", "of sampled UNSW-NB15 rows mapped after healing"),
                                ("0.0%", "benign false alarms from the rules on TON_IoT")]):
        stat(s, M + i * 4.13, 4.85, 3.87, 1.6, v, l, color=CYAN if i < 2 else EMERALD, vsize=30)


def slide_console(prs):
    s = new_slide(prs, (
        "SCRIPT (about 35 s)\n"
        "This is the Command Center our analysts use, and it's what you'll see in the demo. The vortex shows the "
        "eleven agents live, with a pulse that travels between the clusters in pipeline order. The execution gate is "
        "where a human approves or rejects each proposed fix. The timeline shows every decision as it happens. The "
        "record inspector puts the raw record, each transformation and the clean result side by side. And the shields "
        "card counts every blocked payload and verifies the vault in real time. It runs in a browser, fully offline.\n\n"
        "RUBRIC: Usability & Real-World Impact (15 pts). Point to each panel during the demo."))
    header(s, "THE SWARM · COMMAND CENTER", "One screen to watch, approve and audit", "Usability · 15")
    panels = [("Live vortex", "all 11 agents and a relay pulse in pipeline order", CYAN),
              ("Execution Gate", "approve, defer or reject each proposed fix", EMERALD),
              ("Decision timeline", "every agent decision as it happens", CYAN),
              ("Record Inspector", "raw  →  transformations  →  clean row", EMERALD),
              ("Perimeter shields card", "blocked payloads, throttles, vault status", RED),
              ("Reports & exports", "operations report and audited CSV", CYAN)]
    cw = (W - 2 * M - 0.6) / 3
    for i, (t, b, c) in enumerate(panels):
        card(s, M + (i % 3) * (cw + 0.3), 1.85 + (i // 3) * 2.0, cw, 1.75, t, b, accent=c, body_size=15)
    box(s, M, 6.05, W - 2 * M, 0.9, fill=PANEL2, line=CYAN)
    text(s, M + 0.4, 6.05, W - 2 * M - 0.8, 0.9, [[("Runs in any browser  ·  ", {"color": CYAN, "bold": True}),
         ("self-contained page, no build step, works fully offline on 127.0.0.1:8010", {})]], size=17, anchor=MIDDLE)


def slide_roadmap(prs):
    s = new_slide(prs, (
        "SCRIPT (about 35 s)\n"
        "We want to be clear about what's next. Today ADAPT runs on one machine over local HTTP. For production we "
        "would add HTTPS and encryption at rest, and move the vault key into a dedicated secrets store. We'd train a "
        "third flow model for CIC-IDS2017, and let the local language model write a plain-English rationale for each "
        "swarm decision, while the rules keep the final say. None of these change the architecture: they plug into "
        "the seams we've already built.\n\n"
        "RUBRIC: Technical Feasibility. Naming limits before judges ask builds credibility."))
    header(s, "WHAT'S NEXT", "A clear path from prototype to production", "Feasibility · 15")
    steps = [("Transport & storage", "HTTPS everywhere and encryption at rest for the database.", CYAN),
             ("Key management", "Move the vault key into a dedicated secrets store, off the host.", EMERALD),
             ("More flow models", "Train a third classifier for the CIC-IDS2017 format.", CYAN),
             ("Explained decisions", "Local LLM writes a plain-English rationale; rules keep the final say.", EMERALD)]
    cw = (W - 2 * M - 0.9) / 4
    for i, (t, b, c) in enumerate(steps):
        x = M + i * (cw + 0.3)
        box(s, x, 1.85, cw, 3.5, line=c)
        text(s, x + 0.3, 2.05, 1.0, 0.6, f"0{i + 1}", size=30, bold=True, color=c, font=HEAD)
        text(s, x + 0.3, 2.8, cw - 0.6, 0.75, t, size=17, bold=True, font=HEAD)
        text(s, x + 0.3, 3.6, cw - 0.6, 1.6, b, size=15, color=MUTED)
    box(s, M, 5.75, W - 2 * M, 1.15, fill=PANEL2, line=EMERALD)
    text(s, M + 0.4, 5.75, W - 2 * M - 0.8, 1.15, [[("No redesign needed:  ", {"color": EMERALD, "bold": True}),
         ("each step plugs into an interface ADAPT already has.", {"color": TEXT})]], size=17, anchor=MIDDLE)
