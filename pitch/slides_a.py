"""Slides 1-4: title, problem, architecture, agent swarm."""
from deck_helpers import (BG, BODY, BOTTOM, CENTER, CYAN, EMERALD, HEAD, LINE, M, MIDDLE, MUTED, OVAL, PANEL,
                          PANEL2, RED, TEXT, W, arrow, box, card, dot, header, new_slide, stat, text)


def slide_title(prs):
    s = new_slide(prs, (
        "SCRIPT (about 30 s)\n"
        "Good afternoon, judges. Every security team depends on data pipelines, and every pipeline breaks the day a "
        "vendor renames a field. The parsers we build to cope can also be manipulated by the data they read. "
        "This is ADAPT: Adversarial Defense and Adaptive Pipeline Telemetry. It locks every raw record in a keyed, "
        "tamper-evident vault, maps messy schemas in under a millisecond, blocks malicious payloads, and heals itself "
        "without dropping a single record. Everything you will see runs live on this laptop, fully offline.\n\n"
        "RUBRIC: Presentation & Clarity (10 pts). One sentence of value, then move straight to the problem."))
    text(s, M, 0.85, 7.6, 0.3, "BYTEATHON 2026 GRAND FINALE  ·  TRACK BYTE04: SCHEMA SHIFT", size=12, color=CYAN,
         bold=True, font=HEAD, spacing=200)
    text(s, M, 1.2, 7.6, 1.65, "ADAPT", size=96, bold=True, font=HEAD)
    text(s, M, 2.85, 7.8, 0.45, "Adversarial Defense & Adaptive Pipeline Telemetry", size=22, color=CYAN, font=HEAD)
    text(s, M, 3.55, 7.2, 1.2, ("Locks raw bytes in a keyed vault, maps messy schemas in under a millisecond, blocks "
                                "malicious payloads, and heals itself without dropping a single record."), size=18)
    for i, (v, l, c) in enumerate([("<1 ms", "p99 fast path", CYAN), ("11", "agents in 3 clusters", CYAN),
                                   ("HMAC", "keyed vault chain", EMERALD), ("0", "crashes under chaos load", EMERALD)]):
        stat(s, M + i * 1.95, 5.05, 1.78, 1.45, v, l, color=c, vsize=28)
    # motif from "The Swarm" UI: three cluster leads on one orbit around the vault
    box(s, 8.75, 1.55, 4.0, 3.9, fill=None, line=LINE, shape=OVAL)
    box(s, 9.75, 2.55, 2.0, 1.9, fill=PANEL2, line=CYAN, shape=OVAL)
    text(s, 9.75, 2.55, 2.0, 1.9, "VAULT", size=14, bold=True, color=CYAN, font=HEAD, align=CENTER, anchor=MIDDLE,
         spacing=200)
    for cx, cy, col, lbl in [(10.75, 1.55, CYAN, "SEMANTIC"), (12.3, 4.3, RED, "SECURITY"),
                             (9.05, 4.3, EMERALD, "REMEDIATION")]:
        dot(s, cx, cy, 0.6, col)
        text(s, cx - 0.85, cy + 0.42, 1.7, 0.3, lbl, size=11, bold=True, color=col, font=HEAD, align=CENTER, spacing=150)
    text(s, M, 6.85, 10.0, 0.3, "Noorul Islam Centre for Higher Education (NICHE)  ·  runs fully offline on 127.0.0.1:8010",
         size=12, color=MUTED)


def slide_problem(prs):
    s = new_slide(prs, (
        "SCRIPT (about 40 s)\n"
        "Schema drift is usually treated as a data-quality nuisance. It is really two failures at once. On the data "
        "side, a renamed or nested field silently breaks a rigid pipeline: records are dropped or mis-mapped, and "
        "nobody notices until a dashboard goes blank. On the security side, the popular fix of putting a language "
        "model on every record adds latency and a new way in: text inside the data can steer the model, payloads can "
        "slip in privilege fields such as is_admin, and a parser that learns can be taught the wrong thing. ADAPT is "
        "designed for both problems at the same time.\n\n"
        "RUBRIC: Problem Understanding & Relevance (10 pts). Name both halves of the problem explicitly."))
    header(s, "THE PROBLEM", "Schema drift breaks data and security", "Problem Understanding · 10")
    cols = [("When a source changes shape", CYAN, [
                "A renamed or nested field silently breaks a rigid pipeline",
                "Records are dropped or mis-mapped, and no one is alerted",
                "Every vendor change needs a code fix and a redeploy"]),
            ("When the parser can be steered", RED, [
                "An LLM on every record adds latency and a new attack surface",
                "Payloads slip in privilege fields such as is_admin: true",
                "A parser that learns can be taught the wrong mapping"])]
    for i, (title, col, items) in enumerate(cols):
        x = M + i * 6.2
        box(s, x, 1.9, 5.95, 3.55)
        dot(s, x + 0.55, 2.45, 0.42, col)
        text(s, x + 0.95, 2.22, 4.8, 0.46, title, size=21, bold=True, font=HEAD, anchor=MIDDLE)
        text(s, x + 0.4, 3.05, 5.2, 2.3, [[("›  ", {"color": col, "bold": True}), (t, {})] for t in items],
             size=17, after=12)
    box(s, M, 5.8, W - 2 * M, 1.05, fill=PANEL2, line=EMERALD)
    text(s, M + 0.4, 5.8, W - 2 * M - 0.8, 1.05, [[("ADAPT's answer:  ", {"color": EMERALD, "bold": True}),
         ("adapt in under a millisecond, heal out-of-band, and never let a record rewrite the rules.", {})]],
         size=18, anchor=MIDDLE)


def slide_architecture(prs):
    s = new_slide(prs, (
        "SCRIPT (about 45 s)\n"
        "The key design decision is decoupling. Every record takes the fast path along the top: the perimeter shields, "
        "then its raw bytes are chained into the vault before anything parses them, then synonym lookup, edit distance "
        "and value-shape matching, then strict validators. Only seven canonical fields can ever leave. That path runs "
        "at a p99 of about one millisecond and about four thousand records a second when batched. A record that can't "
        "be mapped safely is not dropped and does not block the stream: it goes to the dead-letter queue, and the "
        "agent swarm heals it in the background, learns the mapping and replays it.\n\n"
        "RUBRIC: Technical Approach & Feasibility (15 pts). Point to the two lanes as you speak."))
    header(s, "SYSTEM ARCHITECTURE", "Fast path for all, slow path when needed", "Technical Approach · 15")
    text(s, M, 1.78, 8.0, 0.3, "FAST PATH  ·  every record, inline", size=12, bold=True, color=CYAN, font=HEAD, spacing=150)
    steps = [("Sources", "live feeds · real datasets · sensors"), ("Perimeter shields", "rate limit · 64 KB cap · bomb guard"),
             ("Keyed vault", "raw bytes chained before parsing"), ("Adaptive mapper", "synonyms · edit distance · value shape"),
             ("Canonical table", "7 validated fields only")]
    bw, gap, y1 = 2.1, 0.4, 2.15
    for i, (t, sub) in enumerate(steps):
        x = M + i * (bw + gap)
        box(s, x, y1, bw, 1.35, line=EMERALD if i == 4 else CYAN if i in (2, 3) else LINE)
        text(s, x + 0.15, y1 + 0.15, bw - 0.3, 0.4, t, size=15, bold=True, font=HEAD)
        text(s, x + 0.15, y1 + 0.6, bw - 0.3, 0.7, sub, size=12, color=MUTED)
        if i < 4:
            arrow(s, x + bw + 0.04, y1 + 0.68, x + bw + gap - 0.04, y1 + 0.68, color=CYAN)
    text(s, M, 3.95, 9.0, 0.3, "SLOW PATH  ·  only quarantined records, in the background", size=12, bold=True,
         color=RED, font=HEAD, spacing=150)
    xd, xs, y2 = M + 3 * (bw + gap), M + 4 * (bw + gap), 4.35
    arrow(s, xd + bw / 2, y1 + 1.4, xd + bw / 2, y2 - 0.05, color=RED)
    text(s, xd + bw / 2 + 0.12, y1 + 1.6, 1.3, 0.26, "quarantined", size=11, color=RED)
    box(s, xd, y2, bw, 1.15, line=RED)
    text(s, xd + 0.15, y2 + 0.15, bw - 0.3, 0.4, "Dead-letter queue", size=15, bold=True, font=HEAD)
    text(s, xd + 0.15, y2 + 0.55, bw - 0.3, 0.55, "nothing dropped, nothing blocked", size=12, color=MUTED)
    arrow(s, xd + bw + 0.04, y2 + 0.58, xs - 0.04, y2 + 0.58, color=RED)
    box(s, xs, y2, bw, 1.15, line=EMERALD)
    text(s, xs + 0.15, y2 + 0.15, bw - 0.3, 0.4, "11-agent swarm", size=15, bold=True, font=HEAD)
    text(s, xs + 0.15, y2 + 0.55, bw - 0.3, 0.55, "investigates, learns, replays", size=12, color=MUTED)
    arrow(s, xs + bw / 2, y2 - 0.05, xs + bw / 2, y1 + 1.4, color=EMERALD)
    text(s, xs + bw / 2 + 0.12, y1 + 1.6, 1.0, 0.26, "replay", size=11, color=EMERALD)
    text(s, M, 4.35, 6.4, 1.2, [[("Zero-trust projection:  ", {"color": EMERALD, "bold": True}),
         ("only 7 canonical fields reach the clean table, each value-validated. Privilege keys such as is_admin, role "
          "and __proto__ are stripped and can never be learned.", {})]], size=15)
    for i, (v, l) in enumerate([("≈1 ms", "p99 fast-path latency on real datasets"),
                                ("~4,000/s", "records per second, batched over HTTP"),
                                ("0 stalls", "healing never blocks ingestion")]):
        stat(s, M + i * 4.13, 5.85, 3.87, 1.2, v, l, color=CYAN if i < 2 else EMERALD, vsize=26)


def slide_swarm(prs):
    s = new_slide(prs, (
        "SCRIPT (about 45 s)\n"
        "The slow path is an eleven-agent swarm in three clusters, and each agent has one narrow job. The semantic "
        "cluster works out what a field means from its name and from the shape of its values. The security cluster "
        "checks for injected code, privilege fields and exposed secrets, and agent 2D, the prompt firewall, has a "
        "veto: if a payload tries to steer the pipeline, confidence drops to zero. The remediation cluster decides, "
        "and it only learns a new mapping after three separate records agree, so a single crafted record can never "
        "teach it. Every verdict traces back to a rule, which makes it explainable to an auditor.\n\n"
        "RUBRIC: Innovation & Differentiation (20 pts). Land the veto and the quorum: they are the differentiators."))
    header(s, "CORE INNOVATION", "11 agents, every verdict explained", "Innovation · 20")
    clusters = [("SEMANTIC ARCHITECT", CYAN, [("1A Lexical", "field-name tokens and abbreviations"),
                                             ("1B Value profiler", "IP, timestamp and port shapes"),
                                             ("1C Unroller", "flattens nested JSON"),
                                             ("Local LLM (optional)", "advice is type-checked, never trusted")]),
                ("SECURITY AUDITOR", RED, [("2A Privilege guard", "strips privilege fields"),
                                           ("2B Injection scanner", "SQL, script, command and URL payloads"),
                                           ("2C Secret / PII scanner", "keys, tokens and card numbers redacted"),
                                           ("2D Prompt firewall", "veto: confidence forced to 0")]),
                ("REMEDIATION ORCHESTRATOR", EMERALD, [("3A Consensus", "heals only if cleared and ≥ 0.85 confident"),
                                                       ("3B Registry patch", "learns after 3 agreeing records"),
                                                       ("3C DLQ replay", "re-runs every healed record"),
                                                       ("3D SOAR dispatcher", "analyst cards, secrets redacted")])]
    cw = (W - 2 * M - 0.6) / 3
    for i, (name, col, agents) in enumerate(clusters):
        x = M + i * (cw + 0.3)
        box(s, x, 1.85, cw, 3.45, line=col)
        dot(s, x + 0.4, 2.2, 0.3, col)
        text(s, x + 0.7, 2.05, cw - 0.9, 0.3, name, size=13, bold=True, color=col, font=HEAD, spacing=120, anchor=MIDDLE)
        text(s, x + 0.3, 2.6, cw - 0.55, 2.6,
             [[(a, {"bold": True, "size": 14, "color": RED if a.startswith("2D") else TEXT}),
               ("\n" + d, {"size": 12, "color": MUTED})] for a, d in agents], after=7)
    hw = (W - 2 * M - 0.3) / 2
    rows = [("Single-model wrapper", MUTED, "one model decides · can be steered by its input · one bad record can teach it"),
            ("ADAPT swarm", EMERALD, "every verdict traces to a rule · 2D veto · 3-record learning quorum")]
    for i, (label, col, line) in enumerate(rows):
        x = M + i * (hw + 0.3)
        box(s, x, 5.55, hw, 1.3, fill=PANEL2 if i else PANEL, line=col if i else LINE)
        text(s, x + 0.3, 5.7, hw - 0.6, 0.35, label, size=15, bold=True, color=col, font=HEAD)
        text(s, x + 0.3, 6.1, hw - 0.6, 0.7, line, size=14)
