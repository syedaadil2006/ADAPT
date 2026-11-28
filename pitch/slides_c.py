"""Evidence scoreboard and closing impact slides."""
from deck_helpers import (CENTER, CYAN, EMERALD, HEAD, M, MIDDLE, MUTED, PANEL2, W, box, card, header, new_slide,
                          stat, text)


def slide_evidence(prs):
    s = new_slide(prs, (
        "SCRIPT (about 40 s)\n"
        "Claims are cheap, so here is what we measured. Eighty-eight automated tests pass, seven of seven scoring "
        "cases, seven of seven benchmark cases and forty-two of forty-two end-to-end system checks. Under load it "
        "handled fifteen hundred concurrent requests with zero errors and about four thousand records a second "
        "batched. A chaos client threw five hundred and five drifted, corrupted and replayed records at it with zero "
        "crashes, and the vault still verifies secure across fifty-four thousand six hundred and fifty-one records. "
        "Rather than ask you to trust a slide, let me show you.\n\n"
        "DEMO CUE: switch to the browser at 127.0.0.1:8010 (reset the database before the session).\n"
        "1. Start a stream.  2. Click Benign drift: CANONICAL via Tier-2.  3. Click Zeek cryptic shift three times: "
        "the third reaches the learning quorum and all three replay; a fourth goes straight to Tier-1.  "
        "4. Show the Perimeter shields card.  5. Verify chain: SECURE.\n\n"
        "RUBRIC: Validation & Working Implementation (30 pts), the highest weight. Slow down on this slide."))
    header(s, "HARD PROOF", "Measured, not claimed", "Validation · 30")
    tiles = [("88/88", "automated tests passing", CYAN), ("7/7", "official scoring cases", CYAN),
             ("7/7", "benchmark cases", CYAN), ("42/42", "end-to-end system checks", CYAN),
             ("1,500", "concurrent requests, 0 errors", EMERALD), ("~4,000/s", "records per second, batched", EMERALD),
             ("505", "chaos records, 0 crashes", EMERALD), ("54,651", "vault records verified SECURE", EMERALD)]
    tw = (W - 2 * M - 3 * 0.3) / 4
    for i, (v, l, c) in enumerate(tiles):
        stat(s, M + (i % 4) * (tw + 0.3), 1.85 + (i // 4) * 1.75, tw, 1.5, v, l, color=c, vsize=34)
    text(s, M, 5.4, W - 2 * M, 0.35, "Real data:  UNSW-NB15  ·  TON_IoT  ·  CSE-CIC-IDS2018", size=14, color=MUTED)
    box(s, M, 5.9, W - 2 * M, 1.05, fill=PANEL2, line=CYAN)
    text(s, M + 0.4, 5.9, W - 2 * M - 0.8, 1.05,
         [[("LIVE DEMO  →  ", {"color": CYAN, "bold": True, "font": HEAD}),
           ("The Swarm Command Center on 127.0.0.1:8010   ·   ", {}),
           ("“You approve. It executes.”", {"color": EMERALD, "bold": True})]], size=18, anchor=MIDDLE)


def slide_impact(prs):
    s = new_slide(prs, (
        "SCRIPT (about 40 s)\n"
        "What does this mean for a security team on Monday morning? When a vendor renames a field, nothing breaks, "
        "nothing is lost and nobody redeploys. Every decision can be explained: the record inspector shows the raw "
        "record, every transformation and the clean result side by side. The execution gate lets a team run fully "
        "automatic, or approve every change by hand. And it plugs into the tools a SOC already runs: an n8n "
        "workflow, Prometheus metrics, audited exports and an operations runbook. ADAPT keeps the pipeline running "
        "and keeps it honest. Thank you; we're happy to take your questions.\n\n"
        "RUBRIC: Usability & Real-World Impact (15 pts). Leave this slide up during Q&A: every key number is on it."))
    header(s, "REAL-WORLD IMPACT", "Built for the team that runs it", "Usability & Impact · 15")
    cw = (W - 2 * M - 0.6) / 3
    cards = [("Record Inspector", "Raw record, every transformation and the clean row, side by side. Every decision is explainable.", CYAN),
             ("Execution Gate", "AUTO for speed, or GATED so a human approves every patch before it runs.", EMERALD),
             ("SOC-ready", "n8n SOAR workflow, Prometheus metrics, audited CSV exports and an operations runbook.", CYAN)]
    for i, (t, b, c) in enumerate(cards):
        card(s, M + i * (cw + 0.3), 1.85, cw, 2.05, t, b, accent=c, body_size=15)
    text(s, M, 4.15, W - 2 * M, 0.75, [[("Vendor changes a field?  ", {"color": EMERALD, "bold": True}),
         ("No redeploy, no lost records: drift is mapped or healed while the stream keeps flowing.", {})]], size=17)
    box(s, M, 5.15, W - 2 * M, 1.85, fill=PANEL2, line=EMERALD)
    text(s, M, 5.32, W - 2 * M, 0.75, "ADAPT", size=40, bold=True, font=HEAD, align=CENTER)
    text(s, M + 0.3, 6.05, W - 2 * M - 0.6, 0.4,
         "≈1 ms p99   ·   11 agents   ·   keyed vault   ·   99.8% flow-attack recall   ·   0 crashes under chaos",
         size=16, color=CYAN, bold=True, font=HEAD, align=CENTER)
    text(s, M, 6.5, W - 2 * M, 0.35, "Thank you  ·  Questions?", size=15, color=MUTED, align=CENTER)
